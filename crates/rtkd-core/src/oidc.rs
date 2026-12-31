//! OIDC at the enrollment edge (PRD §4.2, §4.8). The organization signs the
//! provider settings and a single-use encryption key. Only the native client
//! redeems the browser code. The authority fetches public verification keys. The authority receives just the ID token, sealed
//! past the broker. It retains neither the assertion nor a subject directory.
//! What it issues is an ordinary human ticket, still requiring WebAuthn.
use crate::{Error, Result, endpoint::EndpointRuntime, identity, ops::domain};
use data_encoding::{BASE64, BASE64URL_NOPAD as URL};
use rand_core::RngCore;
use rtk_crypto::{KeyClass, OsRng, Signature, StatementClass, X25519Public, X25519Secret};
use rtk_env::log::{Step, note};
use rtk_identity::TicketGrant;
use rtk_types::{DurationMs, HasOutcome, Outcome, Timestamp};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{collections::BTreeMap, num::NonZeroUsize};
use zeroize::Zeroizing;

mod browser;

pub(crate) const NOTICE: &str = "Your organization can read all sign-in details the provider sends, which may include your name and email address. The provider learns when you enroll, and the server sees that an enrollment happens and when.";

const OFFER: StatementClass =
    StatementClass::new("ratatoskr.oidc.offer", KeyClass::IdentityAuthority);
const GRANT: StatementClass =
    StatementClass::new("ratatoskr.oidc.grant", KeyClass::IdentityAuthority);
const TOKEN: &[u8] = b"ratatoskr.oidc.id-token";
const WINDOW: DurationMs = DurationMs::from_secs(600);

fn rejected() -> Error {
    Error::refused(
        Outcome::NotAdmitted,
        "the organization could not verify this sign-in, or it has expired or was used. Start again with --oidc and check the organization's provider settings if this continues",
    )
}
fn unavailable() -> Error {
    Error::refused(
        Outcome::TargetUnavailable,
        "the sign-in provider or the organization is unavailable. Check the connection and try --oidc again",
    )
}
fn disabled() -> Error {
    Error::absent(
        "the organization has not configured sign-in. Ask its operator to check oidc.json or send you a human invitation",
    )
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Provider {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    client_id: String,
    #[serde(default)]
    rs256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    jwks_uri: Option<String>,
}

fn invalid_config() -> Error {
    note!(
        Warn,
        Step::Enrollment,
        "invalid oidc.json, check HTTPS endpoints, client ID and signing key source",
        outcome = Outcome::Malformed
    );
    Error::Explained { outcome: Outcome::Malformed, reason: "The operator must correct oidc.json. Set the issuer, HTTPS endpoints, client ID and exactly one of rs256 or jwks_uri.".into() }
}

impl Provider {
    fn read(runtime: &EndpointRuntime) -> Result<Self> {
        let file = std::fs::read(runtime.state_directory().join("oidc.json")).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                disabled()
            } else {
                invalid_config()
            }
        })?;
        let provider: Self = serde_json::from_slice(&file).map_err(|_| invalid_config())?;
        for url in [
            &provider.issuer,
            &provider.authorization_endpoint,
            &provider.token_endpoint,
        ]
        .into_iter()
        .chain(provider.jwks_uri.iter())
        {
            if url.contains(['?', '#'])
                || url.len() > 2048
                || rtk_net::Destination::parse(url)
                    .map_err(|_| invalid_config())?
                    .protocol()
                    != rtk_net::Protocol::Https
            {
                return Err(invalid_config());
            }
        }
        if provider.client_id.is_empty()
            || provider.client_id.len() > 256
            || provider.rs256.is_empty() != provider.jwks_uri.is_some()
            || provider.rs256.len() > 2048
        {
            return Err(invalid_config());
        }
        if provider.jwks_uri.is_none() {
            let key = BASE64
                .decode(provider.rs256.as_bytes())
                .map_err(|_| invalid_config())?;
            rtk_crypto::oidc_key_parts(&key).map_err(|_| invalid_config())?;
        }
        Ok(provider)
    }

    async fn keys(&self, runtime: &EndpointRuntime) -> Result<Option<KeySet>> {
        let Some(uri) = &self.jwks_uri else {
            return Ok(None);
        };
        let destination = rtk_net::Destination::parse(uri).map_err(|_| invalid_config())?;
        let network = browser::network(runtime, &destination)?;
        let request =
            rtk_net::HttpRequest::new(http::Method::GET, destination, Zeroizing::new(Vec::new()));
        let limits = rtk_net::Limits {
            response_bytes: 128 * 1024,
            absolute: DurationMs::from_secs(5),
            ..Default::default()
        };
        let response = network
            .send(request, limits, rtk_net::SendProgress::default())
            .await
            .map_err(|_| unavailable())?;
        if response.status != http::StatusCode::OK {
            return Err(unavailable());
        }
        let set: KeySet = serde_json::from_slice(&response.body).map_err(|_| rejected())?;
        note!(
            Info,
            Step::Enrollment,
            "read the provider signing keys from the configured HTTPS endpoint"
        );
        Ok(Some(set))
    }
}

#[derive(Deserialize)]
struct KeySet {
    keys: Vec<WebKey>,
}

#[derive(Deserialize)]
struct WebKey {
    kty: String,
    kid: Option<String>,
    alg: Option<String>,
    #[serde(rename = "use")]
    usage: Option<String>,
    key_ops: Option<Vec<String>>,
    n: Option<String>,
    e: Option<String>,
}

impl KeySet {
    fn select(&self, kid: Option<&str>) -> Result<Vec<u8>> {
        let mut candidates = self.keys.iter().filter(|key| {
            key.kty == "RSA"
                && kid.is_none_or(|id| key.kid.as_deref() == Some(id))
                && key.alg.as_deref().is_none_or(|alg| alg == "RS256")
                && key.usage.as_deref().is_none_or(|usage| usage == "sig")
                && key
                    .key_ops
                    .as_ref()
                    .is_none_or(|ops| ops.iter().any(|op| op == "verify"))
        });
        let key = candidates.next().ok_or_else(rejected)?;
        if candidates.next().is_some() {
            return Err(rejected());
        }
        let component = |value: &Option<String>| {
            URL.decode(value.as_deref().ok_or_else(rejected)?.as_bytes())
                .map_err(|_| rejected())
        };
        rtk_crypto::oidc_public_key(&component(&key.n)?, &component(&key.e)?)
            .map_err(|_| rejected())
    }
}

#[derive(Serialize, Deserialize)]
struct Offer {
    provider: Provider,
    id: [u8; 32],
    key: X25519Public,
    issued: Timestamp,
}

fn nonce(key: X25519Public, recipient: X25519Public) -> String {
    URL.encode(&rtk_crypto::sha256(
        &[key.to_bytes(), recipient.to_bytes()].concat(),
    ))
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "oidc", rename_all = "lowercase", deny_unknown_fields)]
pub(crate) enum Request {
    Start,
    Finish {
        id: [u8; 32],
        issued: Timestamp,
        recipient: X25519Public,
        sealed: String,
    },
}

#[derive(Serialize, Deserialize)]
struct Signed<T> {
    value: T,
    signature: Signature,
}

impl<T: Serialize> Signed<T> {
    fn check(self, runtime: &EndpointRuntime, class: StatementClass) -> Result<T> {
        let anchor = &runtime.enrollment()?.anchor;
        let root = anchor.org_root().map_err(domain)?;
        let now = runtime.endpoint().now();
        if !anchor.authorities.iter().any(|cert| {
            cert.verify(&root, now).is_ok()
                && cert.key.verify(class, &self.value, &self.signature).is_ok()
        }) {
            return Err(rejected());
        }
        Ok(self.value)
    }
}

fn encode(value: &impl Serialize) -> Result<String> {
    Ok(BASE64.encode(&rtk_codec::to_vec(value).map_err(domain)?))
}
fn decode<T: DeserializeOwned + Serialize>(text: &str) -> Result<T> {
    if text.len() > 64 * 1024 {
        return Err(rejected());
    }
    rtk_codec::from_slice(&BASE64.decode(text.as_bytes()).map_err(|_| rejected())?)
        .map_err(|_| rejected())
}

/// One process secret for the enrollment poller. A start costs no entry.
/// Only successfully verified offers need replay protection until expiry.
pub(crate) struct Pending {
    seed: Zeroizing<[u8; 32]>,
    used: BTreeMap<[u8; 32], Timestamp>,
    pool: Option<rtk_crypto::ComputePool>,
}

impl Default for Pending {
    fn default() -> Self {
        let mut seed = Zeroizing::new([0; 32]);
        OsRng.fill_bytes(seed.as_mut());
        Self {
            seed,
            used: BTreeMap::new(),
            pool: None,
        }
    }
}

impl Pending {
    // Changing any offer input (including the configured provider) changes
    // the key, so the sealed ID token cannot open under an altered offer.
    fn secret(&self, provider: &Provider, id: [u8; 32], issued: Timestamp) -> Result<X25519Secret> {
        let context = rtk_codec::to_vec(&(provider, id, issued)).map_err(domain)?;
        X25519Secret::for_oidc_offer(&self.seed, &context).map_err(domain)
    }

    pub(crate) async fn answer(
        &mut self,
        runtime: &EndpointRuntime,
        request: Request,
    ) -> serde_json::Value {
        match self.handle(runtime, request).await {
            Ok(answer) => serde_json::json!({"answer":answer}),
            Err(error) => serde_json::json!({"outcome":error.outcome()}),
        }
    }

    async fn handle(&mut self, runtime: &EndpointRuntime, request: Request) -> Result<String> {
        let authority = identity::org_authority(runtime).await?;
        let provider = Provider::read(runtime)?;
        let now = runtime.endpoint().now();
        self.used.retain(|_, expiry| *expiry > now);
        match request {
            Request::Start => {
                let mut id = [0; 32];
                OsRng.fill_bytes(&mut id);
                let key = self.secret(&provider, id, now)?.public_key();
                let value = Offer {
                    provider,
                    id,
                    key,
                    issued: now,
                };
                let signature = authority.sign(OFFER, &value).map_err(domain)?;
                encode(&Signed { value, signature })
            }
            Request::Finish {
                id,
                issued,
                recipient,
                sealed,
            } => {
                let expiry = issued.saturating_add(WINDOW);
                if issued > now || expiry <= now || self.used.contains_key(&id) {
                    return Err(rejected());
                }
                let keys = provider.keys(runtime).await?;
                let now = runtime.endpoint().now();
                if now >= expiry {
                    return Err(rejected());
                }
                let secret = self.secret(&provider, id, issued)?;
                let key = secret.public_key();
                if self.pool.is_none() {
                    self.pool = Some(
                        rtk_crypto::ComputePool::new(NonZeroUsize::MIN, NonZeroUsize::MIN)
                            .map_err(domain)?,
                    );
                }
                let pool = self.pool.as_ref().ok_or_else(unavailable)?;
                pool.submit(move || {
                    let token = rtk_crypto::hpke_open(
                        &secret,
                        TOKEN,
                        &recipient.to_bytes(),
                        &decode(&sealed)?,
                    )
                    .map_err(|_| rejected())?;
                    verify(
                        &provider,
                        keys.as_ref(),
                        &token,
                        &nonce(key, recipient),
                        issued,
                        now,
                    )
                })
                .map_err(domain)?
                .await
                .map_err(domain)??;
                self.used.insert(id, expiry);
                let grant = runtime
                    .endpoint()
                    .issue_enrollment_ticket(
                        recipient,
                        rtk_proto::PrincipalKind::Human,
                        rtk_types::KeyCustody::PrincipalHeld,
                        Some(WINDOW),
                    )
                    .await
                    .map_err(domain)?;
                let value = (key, recipient, grant);
                let signature = authority.sign(GRANT, &value).map_err(domain)?;
                encode(&Signed { value, signature })
            }
        }
    }
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    kid: Option<String>,
    // No JOSE extensions in this profile. Even an explicit null is invalid.
    #[serde(default, deserialize_with = "reject_extension")]
    crit: (),
    #[serde(default, deserialize_with = "reject_extension")]
    b64: (),
}
fn reject_extension<'de, D: serde::Deserializer<'de>>(_: D) -> std::result::Result<(), D::Error> {
    Err(serde::de::Error::custom("unsupported JOSE extension"))
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    Single(String),
    List(Vec<String>),
}
#[derive(Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    aud: Audience,
    azp: Option<String>,
    nonce: String,
    auth_time: u64,
    iat: u64,
    exp: u64,
    nbf: Option<u64>,
}

fn verify(
    provider: &Provider,
    keys: Option<&KeySet>,
    jwt: &[u8],
    expected: &str,
    issued: Timestamp,
    now: Timestamp,
) -> Result<()> {
    let jwt = std::str::from_utf8(jwt).map_err(|_| rejected())?;
    let (input, signature) = jwt.rsplit_once('.').ok_or_else(rejected)?;
    let (header, payload) = input.split_once('.').ok_or_else(rejected)?;
    let decode = |part: &str| URL.decode(part.as_bytes()).map_err(|_| rejected());
    let header = decode(header)?;
    let Header {
        alg,
        kid,
        crit: (),
        b64: (),
    } = serde_json::from_slice(&header).map_err(|_| rejected())?;
    if alg != "RS256" {
        return Err(rejected());
    }
    let key = match keys {
        Some(set) => set.select(kid.as_deref())?,
        None => BASE64
            .decode(provider.rs256.as_bytes())
            .map_err(|_| invalid_config())?,
    };
    rtk_crypto::verify_oidc_rs256(&key, input.as_bytes(), &decode(signature)?)
        .map_err(|_| rejected())?;
    let payload = Zeroizing::new(decode(payload)?);
    let claims: Claims = serde_json::from_slice(&payload).map_err(|_| rejected())?;
    let audience = match &claims.aud {
        Audience::Single(one) => one,
        Audience::List(list) if list.len() == 1 => &list[0],
        _ => return Err(rejected()),
    };
    let seconds = now.as_millis() / 1000;
    let latest = seconds.saturating_add(60);
    let fresh = |time: u64| time <= latest && time.saturating_add(60) >= issued.as_millis() / 1000;
    if claims.iss != provider.issuer
        || audience != &provider.client_id
        || claims.azp.is_some_and(|party| party != provider.client_id)
        || claims.sub.is_empty()
        || claims.sub.len() > 255
        || !claims.sub.is_ascii()
        || claims.nonce != expected
        || claims.exp <= seconds
        || claims.exp <= claims.iat
        || claims.nbf.is_some_and(|start| start > latest)
        || !fresh(claims.iat)
        || !fresh(claims.auth_time)
    {
        return Err(rejected());
    }
    Ok(())
}

async fn ask(runtime: &EndpointRuntime, request: Request) -> Result<String> {
    let reply = identity::ask_authority(runtime, &request)
        .await
        .map_err(|error| match error {
            Error::Refused {
                context: identity::ENROLL_TLS,
                ..
            } => error,
            _ => unavailable(),
        })?;
    if let Some(text) = reply["answer"].as_str() {
        return Ok(text.to_owned());
    }
    Err(
        match serde_json::from_value::<Outcome>(reply["outcome"].clone()) {
            Ok(Outcome::CapabilityAbsent) => disabled(),
            Ok(Outcome::Malformed) => invalid_config(),
            Ok(Outcome::NotAdmitted) => rejected(),
            _ => unavailable(),
        },
    )
}

fn offer(runtime: &EndpointRuntime, text: &str) -> Result<Offer> {
    let offer = decode::<Signed<Offer>>(text.trim())?.check(runtime, OFFER)?;
    if offer.issued.saturating_add(WINDOW) <= runtime.endpoint().now() {
        return Err(rejected());
    }
    Ok(offer)
}

pub(crate) async fn begin(runtime: &EndpointRuntime) -> Result<String> {
    let route = runtime.sign_in_route()?;
    let text = ask(&route, Request::Start).await?;
    offer(&route, &text)?;
    note!(
        Info,
        Step::Enrollment,
        "verified organization handover for a separate human sign-in"
    );
    Ok(text)
}

type Grant = Signed<(X25519Public, X25519Public, TicketGrant)>;
const SAVED: &str = "oidc-grant";

pub(crate) fn forget(state: &std::path::Path) {
    let _ = std::fs::remove_file(state.join(SAVED));
}

/// A grant belongs to this organization and this device. A changed trust
/// anchor or damaged file must not prevent a new sign-in.
pub(crate) fn saved(
    runtime: &EndpointRuntime,
    recipient: &crate::recovery::CodeRecipient,
) -> Result<Option<Zeroizing<String>>> {
    let text = match std::fs::read_to_string(runtime.state_directory().join(SAVED)) {
        Ok(text) => text,
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::InvalidData
            ) =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error.into()),
    };
    let Ok((_, target, grant)) =
        decode::<Grant>(&text).and_then(|grant| grant.check(runtime, GRANT))
    else {
        return Ok(None);
    };
    if target != recipient.public_key() {
        return Ok(None);
    }
    Ok(recipient.invitation(grant).ok())
}

pub(crate) async fn sign_in(
    runtime: &EndpointRuntime,
    handover: Option<&std::path::Path>,
    secret: &crate::recovery::CodeRecipient,
) -> Result<Zeroizing<String>> {
    let recipient = secret.public_key();
    let file = runtime.state_directory().join(SAVED);
    let text = match handover {
        Some(path) => std::fs::read_to_string(path)?,
        None => ask(runtime, Request::Start).await?,
    };
    let Offer {
        provider,
        key,
        id,
        issued,
    } = offer(runtime, &text)?;
    let sealed = browser::authenticate(runtime, &provider, key, recipient).await?;
    let text = ask(
        runtime,
        Request::Finish {
            id,
            issued,
            recipient,
            sealed,
        },
    )
    .await?;
    let (challenge, target, grant) = decode::<Grant>(&text)?.check(runtime, GRANT)?;
    if (challenge, target) != (key, recipient) {
        return Err(rejected());
    }
    let invitation = secret.invitation(grant)?;
    let mut temp = tempfile::NamedTempFile::new_in(runtime.state_directory())?;
    std::io::Write::write_all(&mut temp, text.as_bytes())?;
    temp.as_file().sync_all()?;
    temp.persist(file).map_err(|e| e.error)?;
    Ok(invitation)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn signing_key() -> &'static rcgen::KeyPair {
        static KEY: std::sync::OnceLock<rcgen::KeyPair> = std::sync::OnceLock::new();
        KEY.get_or_init(|| {
            rcgen::KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_2048)
                .unwrap()
        })
    }

    fn sign(claims: &str, header: &[u8]) -> String {
        use rcgen::SigningKey;
        let key = signing_key();
        let input = format!("{}.{}", URL.encode(header), URL.encode(claims.as_bytes()));
        format!(
            "{input}.{}",
            URL.encode(&key.sign(input.as_bytes()).unwrap())
        )
    }

    fn check(claims: &str, header: &[u8]) -> bool {
        let key = signing_key();
        let jwt = sign(claims, header);
        let provider = Provider {
            issuer: "https://issuer.invalid".into(),
            authorization_endpoint: String::new(),
            token_endpoint: String::new(),
            client_id: "members".into(),
            rs256: BASE64.encode(key.public_key_raw()),
            jwks_uri: None,
        };
        let now = Timestamp::from_millis(100_000);
        verify(&provider, None, jwt.as_bytes(), "nonce", now, now).is_ok()
    }

    const HEADER: &[u8] = br#"{"alg":"RS256"}"#;
    const GOOD: &str = r#"{"iss":"https://issuer.invalid","sub":"member","aud":["members"],"azp":"members","nonce":"nonce","iat":100,"auth_time":100,"exp":200}"#;

    #[test]
    fn authentication_must_be_fresh_for_this_offer() {
        assert!(check(GOOD, HEADER));
        assert!(!check(&GOOD.replace(r#""auth_time":100,"#, ""), HEADER));
        for time in [39, 40, 160, 161] {
            let claims = GOOD.replace(r#""auth_time":100"#, &format!(r#""auth_time":{time}"#));
            assert_eq!(check(&claims, HEADER), (40..=160).contains(&time));
        }
    }

    #[test]
    fn escaped_claims_are_read_as_json_strings() {
        assert!(check(
            &GOOD
                .replace('/', r"\/")
                .replace("member", r"m\u0065mber")
                .replace(r#":"nonce""#, r#":"n\u006fnce""#),
            HEADER
        ));
    }

    #[test]
    fn not_before_allows_one_minute_of_clock_skew() {
        for start in [105, 160, 161] {
            let claims = GOOD.replace('{', &format!(r#"{{"nbf":{start},"#));
            assert_eq!(check(&claims, HEADER), start <= 160);
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(48))]

        /// §22.8: the provider's token passes through a browser. Whatever it holds, nothing
        /// panics, and no claim of another issuer, party or person's sign-in is taken.
        #[test]
        fn hostile_claims_never_panic_or_sign_anyone_in(
            field in prop::sample::select(vec!["iss", "sub", "aud", "azp", "nonce", "iat", "exp"]),
            value in prop_oneof![
                Just(serde_json::json!(null)),
                Just(serde_json::json!({})),
                Just(serde_json::json!([])),
                (201_u64..).prop_map(|time| serde_json::json!(time)),
                "é.{0,300}".prop_map(|text| serde_json::json!(text)),
            ],
            raw in prop::collection::vec(any::<u8>(), 0..256),
        ) {
            let mut claims: serde_json::Value = serde_json::from_str(GOOD).unwrap();
            claims[field] = value.clone();
            // An absent `azp` is allowed, and a later expiry is a valid one.
            let allowed = (field == "azp" && value.is_null()) || (field == "exp" && value.is_u64());
            prop_assert_eq!(check(&claims.to_string(), HEADER), allowed);
            prop_assert!(!check(GOOD, &raw));
            prop_assert!(!check(&String::from_utf8_lossy(&raw), HEADER));
        }
    }

    #[tokio::test]
    async fn unused_starts_leave_room_for_another_sign_in() {
        let state = rtk_testkit::private_tempdir().unwrap();
        let runtime = EndpointRuntime::open_as(state.path(), &crate::endpoint::EnrollAs::Person)
            .await
            .unwrap();
        let provider = serde_json::json!({"issuer":"https://issuer.invalid","authorization_endpoint":"https://issuer.invalid/authorize","token_endpoint":"https://issuer.invalid/token","client_id":"members","rs256":BASE64.encode(signing_key().public_key_raw())});
        std::fs::write(state.path().join("oidc.json"), provider.to_string()).unwrap();
        let mut pending = Pending::default();
        for _ in 0..257 {
            pending.handle(&runtime, Request::Start).await.unwrap();
        }
        let text = pending.handle(&runtime, Request::Start).await.unwrap();
        let offer = decode::<Signed<Offer>>(&text).unwrap().value;
        let recipient = X25519Secret::generate(&mut OsRng).public_key();
        let now = offer.issued.as_millis() / 1000;
        let claims = serde_json::json!({"iss":offer.provider.issuer, "sub":"member","aud":"members","nonce":nonce(offer.key,recipient),"iat":now,"auth_time":now,"exp":now+300});
        let jwt = sign(&claims.to_string(), HEADER);
        let envelope =
            rtk_crypto::hpke_seal(&offer.key, TOKEN, &recipient.to_bytes(), jwt.as_bytes())
                .unwrap();
        let finish = |issued| Request::Finish {
            id: offer.id,
            issued,
            recipient,
            sealed: encode(&envelope).unwrap(),
        };
        assert!(
            Pending::default()
                .handle(&runtime, finish(offer.issued))
                .await
                .is_err()
        );
        assert!(
            pending
                .handle(
                    &runtime,
                    finish(Timestamp::from_millis(offer.issued.as_millis() - 1))
                )
                .await
                .is_err()
        );
        let grant = pending
            .handle(&runtime, finish(offer.issued))
            .await
            .unwrap();
        assert_eq!(decode::<Grant>(&grant).unwrap().value.1, recipient);
        assert!(
            pending
                .handle(&runtime, finish(offer.issued))
                .await
                .is_err()
        );
    }

    proptest! {
        #[test]
        fn unrelated_algorithms_cannot_authorize(alg in "[a-zA-Z0-9]{0,16}") {
            prop_assume!(alg != "RS256");
            let header = serde_json::json!({"alg":alg}).to_string();
            prop_assert!(!check(GOOD,header.as_bytes()));
        }
    }
}
