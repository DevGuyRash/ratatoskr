//! RFC 9421 Ed25519 holder binding and §4.9 replay policy. Operate on the original URI
//! and authority seen by the client, before proxy rewriting. Keys are pinned out of band.
use crate::{Error, Result};
use data_encoding::BASE64;
use ed25519_dalek::{Signature, Signer};
use http::{HeaderMap, Method, Uri};
use rtk_types::{DurationMs, Timestamp, defaults};
use sfv::{BareItem, Dictionary, ListEntry, Parser};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

pub struct HolderKey(ed25519_dalek::SigningKey);
impl HolderKey {
    pub fn generate(rng: &mut dyn rtk_crypto::Rng) -> Self {
        let mut seed = Zeroizing::new([0; 32]);
        rng.fill_bytes(seed.as_mut());
        Self(ed25519_dalek::SigningKey::from_bytes(&seed))
    }
    /// Load a dedicated holder key from custodial/key-store storage.
    pub fn from_seed(seed: Zeroizing<[u8; 32]>) -> Self {
        Self(ed25519_dalek::SigningKey::from_bytes(&seed))
    }
    pub fn public_key(&self) -> crate::Ed25519VerifyingKey {
        crate::Ed25519VerifyingKey(self.0.verifying_key())
    }
}

pub struct Request<'a> {
    pub method: &'a Method,
    pub uri: &'a Uri,
    pub headers: &'a HeaderMap,
    pub body: &'a [u8],
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    pub signature_input: String,
    pub signature: String,
    pub content_digest: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    pub key_id: String,
    pub nonce: String,
    pub created: Timestamp,
    pub expires: Timestamp,
}
/// Deployment replay policy. The maximum window reuses C1's registered five-minute
/// freshness value. Zero clock skew deliberately accepts no extra replay time; deployments
/// with synchronized clocks need no additional tolerance. These are application policy
/// choices because §4.9 does not mandate a separate HTTP-signature time bound.
#[derive(Clone, Copy, Debug)]
pub struct Policy {
    pub max_window: DurationMs,
    pub skew: DurationMs,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            max_window: defaults::SIGNATURE_FRESHNESS,
            skew: DurationMs::ZERO,
        }
    }
}
/// Bounded cache scoped to a key authorization context. Persist/reload it or rotate the
/// holder session key on restart; never evict unexpired entries to admit another nonce.
pub struct ReplayCache {
    entries: BTreeMap<(String, String), Timestamp>,
    capacity: usize,
}
impl ReplayCache {
    pub fn new(capacity: usize) -> Result<Self> {
        if capacity == 0 {
            return Err(Error::malformed("nonce cache capacity"));
        }
        Ok(Self {
            entries: BTreeMap::new(),
            capacity,
        })
    }
    /// Save in authenticated local storage before acknowledging the protected request.
    /// The record contains public key identifiers, nonces and their absolute expiry only.
    pub fn snapshot(&self) -> Result<Vec<u8>> {
        rtk_codec::to_vec(&self.entries).map_err(|_| Error::malformed("replay cache encoding"))
    }
    /// Reload a trusted snapshot without extending any nonce lifetime. If storage is lost,
    /// rotate the admitted holder/session key instead of creating an empty cache for it.
    pub fn restore(bytes: &[u8], capacity: usize, now: Timestamp) -> Result<Self> {
        let mut cache = Self::new(capacity)?;
        let mut entries: BTreeMap<(String, String), Timestamp> = rtk_codec::from_slice_with_limits(
            bytes,
            rtk_codec::Limits {
                max_size: capacity
                    .saturating_mul(600)
                    .min(rtk_codec::Limits::DEFAULT.max_size),
                max_depth: 8,
                max_seq_len: capacity.max(2),
            },
        )
        .map_err(|_| Error::malformed("replay cache record"))?;
        if entries.len() > capacity
            || entries.keys().any(|(key, nonce)| {
                key.is_empty() || key.len() > 256 || nonce.is_empty() || nonce.len() > 256
            })
        {
            return Err(Error::malformed("replay cache identity"));
        }
        entries.retain(|_, until| now <= *until);
        cache.entries = entries;
        Ok(cache)
    }
    pub(crate) fn accept(
        &mut self,
        proof: &Verified,
        policy: Policy,
        now: Timestamp,
    ) -> Result<()> {
        self.entries.retain(|_, until| now <= *until);
        let key = (proof.key_id.clone(), proof.nonce.clone());
        if self.entries.contains_key(&key) {
            return Err(Error::signature("replayed request"));
        }
        if self.entries.len() >= self.capacity {
            return Err(Error::overloaded("nonce cache full"));
        }
        let until = proof
            .expires
            .checked_add(policy.skew)
            .ok_or_else(|| Error::malformed("replay window overflow"))?;
        self.entries.insert(key, until);
        Ok(())
    }
}

pub fn content_digest(body: &[u8]) -> String {
    format!("sha-256=:{}:", BASE64.encode(&rtk_crypto::sha256(body)))
}

pub fn sign(
    request: &Request<'_>,
    key: &HolderKey,
    key_id: &str,
    nonce: &str,
    created: Timestamp,
    expires: Timestamp,
) -> Result<Proof> {
    if expires <= created {
        return Err(Error::malformed("signature time window"));
    }
    let key_id =
        sfv::StringRef::from_str(key_id).map_err(|_| Error::malformed("signature keyid"))?;
    let nonce = sfv::StringRef::from_str(nonce).map_err(|_| Error::malformed("signature nonce"))?;
    let mut serializer = sfv::ListSerializer::new();
    let mut list = serializer.inner_list();
    for component in ["@method", "@authority", "@path", "@query", "content-digest"] {
        list.bare_item(
            sfv::StringRef::from_str(component).map_err(|_| Error::malformed("component"))?,
        );
    }
    if request.headers.contains_key("authorization") {
        list.bare_item(sfv::string_ref("authorization"));
    }
    list.finish()
        .parameter(
            sfv::key_ref("created"),
            sfv::Integer::try_from((created.as_millis() / 1000) as i64)
                .map_err(|_| Error::malformed("created"))?,
        )
        .parameter(
            sfv::key_ref("expires"),
            sfv::Integer::try_from((expires.as_millis() / 1000) as i64)
                .map_err(|_| Error::malformed("expires"))?,
        )
        .parameter(sfv::key_ref("nonce"), nonce)
        .parameter(sfv::key_ref("keyid"), key_id);
    let params = serializer
        .finish()
        .ok_or_else(|| Error::malformed("signature parameters"))?;
    let signature_input = format!("rtk={params}");
    let digest = content_digest(request.body);
    let mut headers = request.headers.clone();
    headers.insert(
        "content-digest",
        digest
            .parse()
            .map_err(|_| Error::malformed("content digest"))?,
    );
    let request = Request {
        headers: &headers,
        ..*request
    };
    let base = signature_base(&request, &signature_input, "rtk")?;
    let signature = format!(
        "rtk=:{}:",
        BASE64.encode(&key.0.sign(base.as_bytes()).to_bytes())
    );
    Ok(Proof {
        signature_input,
        signature,
        content_digest: digest,
    })
}

impl Proof {
    pub fn insert_into(&self, headers: &mut HeaderMap) -> Result<()> {
        for (name, value) in [
            ("signature-input", &self.signature_input),
            ("signature", &self.signature),
            ("content-digest", &self.content_digest),
        ] {
            headers.insert(
                name,
                value
                    .parse()
                    .map_err(|_| Error::malformed("signature header"))?,
            );
        }
        Ok(())
    }
}

/// Canonical base used by RFC 9421 (also exposed for independent interoperability vectors).
/// This function alone performs neither authorization nor replay verification.
pub fn signature_base(request: &Request<'_>, signature_input: &str, label: &str) -> Result<String> {
    let dictionary = dictionary(signature_input)?;
    let entry = dictionary
        .get(label)
        .ok_or_else(|| Error::malformed("signature label"))?;
    let ListEntry::InnerList(list) = entry else {
        return Err(Error::malformed("signature inner list"));
    };
    if list.items.is_empty() || list.items.len() > 32 {
        return Err(Error::malformed("component count"));
    }
    let mut seen = BTreeSet::new();
    let mut base = String::new();
    for item in &list.items {
        let name = item
            .bare_item
            .as_string()
            .ok_or_else(|| Error::malformed("component name"))?
            .as_str();
        if !item.params.is_empty() || !seen.insert(name) {
            return Err(Error::malformed("duplicate or parameterized component"));
        }
        let value = component(request, name)?;
        base.push_str(&format!("\"{name}\": {value}\n"));
    }
    let mut serializer = sfv::ListSerializer::new();
    serializer.members([entry]);
    let params = serializer
        .finish()
        .ok_or_else(|| Error::malformed("signature params"))?;
    base.push_str(&format!("\"@signature-params\": {params}"));
    Ok(base)
}

/// Strict holder authentication plus body integrity and atomic replay insertion. The caller
/// supplies the expected key id from the authenticated capability, not from the request.
pub fn verify(
    request: &Request<'_>,
    expected_key_id: &str,
    pinned: crate::Ed25519VerifyingKey,
    policy: Policy,
    replay: &mut ReplayCache,
    now: Timestamp,
) -> Result<Verified> {
    if request.body.len() > defaults::INGEST_BODY_DECLARED_MAX as usize {
        return Err(Error::bound(rtk_types::Param::IngestBodyMaxSize));
    }
    let input = combined(request.headers, "signature-input")?;
    let signature = combined(request.headers, "signature")?;
    let dict = dictionary(&input)?;
    let Some(ListEntry::InnerList(list)) = dict.get("rtk") else {
        return Err(Error::malformed("signature label"));
    };
    let names: BTreeSet<_> = list
        .items
        .iter()
        .filter_map(|i| i.bare_item.as_string().map(|s| s.as_str()))
        .collect();
    for required in ["@method", "@authority", "@path", "@query", "content-digest"] {
        if !names.contains(required) {
            return Err(Error::signature("required component missing"));
        }
    }
    if request.headers.contains_key("authorization") && !names.contains("authorization") {
        return Err(Error::signature("capability not covered"));
    }
    if list.params.keys().any(|k| {
        !matches!(
            k.as_str(),
            "created" | "expires" | "nonce" | "keyid" | "alg"
        )
    }) {
        return Err(Error::malformed("unknown signature parameter"));
    }
    if list
        .params
        .get("alg")
        .is_some_and(|v| v.as_string().is_none_or(|v| v.as_str() != "ed25519"))
    {
        return Err(Error::signature("signature algorithm"));
    }
    let integer = |name| -> Result<Timestamp> {
        let value = list
            .params
            .get(name)
            .and_then(BareItem::as_integer)
            .ok_or_else(|| Error::malformed("signature timestamp"))?;
        let value: i64 = value.into();
        let millis = u64::try_from(value)
            .ok()
            .and_then(|n| n.checked_mul(1000))
            .ok_or_else(|| Error::malformed("signature timestamp"))?;
        Ok(Timestamp::from_millis(millis))
    };
    let string = |name| -> Result<String> {
        let value = list
            .params
            .get(name)
            .and_then(BareItem::as_string)
            .ok_or_else(|| Error::malformed("signature parameter"))?
            .as_str();
        if value.is_empty() || value.len() > 256 {
            return Err(Error::malformed("signature parameter length"));
        }
        Ok(value.to_owned())
    };
    let proof = Verified {
        key_id: string("keyid")?,
        nonce: string("nonce")?,
        created: integer("created")?,
        expires: integer("expires")?,
    };
    if proof.key_id != expected_key_id
        || proof.expires <= proof.created
        || proof.expires.saturating_since(proof.created) > policy.max_window
        || proof.created > now.saturating_add(policy.skew)
        || now > proof.expires.saturating_add(policy.skew)
    {
        return Err(Error::signature("holder key or time window"));
    }
    if combined(request.headers, "content-digest")? != content_digest(request.body) {
        return Err(Error::signature("content digest mismatch"));
    }
    let signatures = dictionary(&signature)?;
    let Some(ListEntry::Item(item)) = signatures.get("rtk") else {
        return Err(Error::malformed("signature bytes"));
    };
    if !item.params.is_empty() {
        return Err(Error::malformed("signature parameters"));
    }
    let bytes = item
        .bare_item
        .as_byte_sequence()
        .ok_or_else(|| Error::malformed("signature bytes"))?;
    let signature =
        Signature::from_slice(bytes).map_err(|_| Error::signature("signature length"))?;
    let base = signature_base(request, &input, "rtk")?;
    pinned
        .0
        .verify_strict(base.as_bytes(), &signature)
        .map_err(|_| Error::signature("holder signature"))?;
    replay.accept(&proof, policy, now)?;
    Ok(proof)
}

fn dictionary(text: &str) -> Result<Dictionary> {
    if text.is_empty() || text.len() > 16 * 1024 {
        return Err(Error::malformed("structured header size"));
    }
    Parser::new(text)
        .with_version(sfv::Version::Rfc8941)
        .parse()
        .map_err(|_| Error::malformed("structured header"))
}
fn combined(headers: &HeaderMap, name: &str) -> Result<String> {
    let mut result = String::new();
    for value in headers.get_all(name) {
        if result.len() + value.len() + 2 > 16 * 1024 {
            return Err(Error::malformed("header length"));
        }
        if !result.is_empty() {
            result.push_str(", ");
        }
        result.push_str(
            value
                .to_str()
                .map_err(|_| Error::malformed("header encoding"))?
                .trim_matches([' ', '\t']),
        );
    }
    if result.is_empty() {
        return Err(Error::malformed("missing signature header"));
    }
    Ok(result)
}
fn component(request: &Request<'_>, name: &str) -> Result<String> {
    match name {
        "@method" => Ok(request.method.to_string()),
        "@authority" => {
            let authority = request
                .uri
                .authority()
                .ok_or_else(|| Error::malformed("original authority required"))?;
            if authority.as_str().contains('@') {
                return Err(Error::malformed("userinfo"));
            }
            let mut authority = authority.as_str().to_ascii_lowercase();
            let default = match request.uri.scheme_str() {
                Some("https") => ":443",
                Some("http") => ":80",
                _ => return Err(Error::malformed("URI scheme")),
            };
            if authority.ends_with(default) {
                authority.truncate(authority.len() - default.len());
            }
            Ok(authority)
        }
        "@path" => Ok(if request.uri.path().is_empty() {
            "/"
        } else {
            request.uri.path()
        }
        .to_owned()),
        "@query" => Ok(format!("?{}", request.uri.query().unwrap_or_default())),
        name if !name.starts_with('@')
            && name == name.to_ascii_lowercase()
            && http::header::HeaderName::from_bytes(name.as_bytes()).is_ok() =>
        {
            combined(request.headers, name)
        }
        _ => Err(Error::malformed("unsupported signature component")),
    }
}
