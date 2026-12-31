//! The runtime side of the schema-generated adapter types (§22.8). `build.rs` emits, per
//! adapter schema, a manifest, an operation enum and typed parameter and projection structs
//! that call the checked accessors below; a value that does not fit its declared type is
//! outside the adapter (parameters) or the one fixed typed error (responses). The accessors are
//! called only from generated code, so a build without an adapter of some kind leaves some of
//! them unused.
#![allow(dead_code)]
use crate::error::{Error, Result};
use rtk_secrets::custody::CryptoOutput;
use rtk_secrets::policy::Parameter;
use rtk_types::{EffectClass, MraClass, Outcome, SecretUseDeniedReason};
use std::collections::BTreeMap;

/// Parameters of one use, as `rtk_proto::UseRequest::parameters` carries them.
pub type ParamMap = BTreeMap<String, Parameter>;

/// The digest of one exact use: the secret, the use's name and everything it signs, content by its
/// digest. An attempt commits to it (§10.3), and the custodian compares the use it is asked for.
/// The reservation of a provider call is left out: it is made after the attempt, and the
/// custodian checks it itself.
pub fn use_digest(
    handle: rtk_types::SecretHandleId,
    name: &str,
    parameters: &ParamMap,
) -> Result<[u8; 32]> {
    let signed: BTreeMap<&String, &Parameter> = parameters
        .iter()
        .filter(|(name, _)| *name != "reservation_sha256")
        .collect();
    rtk_proto::tagged_digest("ratatoskr.custody.exact-use/1", &(handle, name, signed))
        .map_err(|_| Outcome::Malformed.into())
}

/// Kinds of bound-use adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdapterKind {
    /// A protocol adapter with custodian-owned authentication and framing.
    Protocol,
    /// Builds an HTTP request from a closed grammar and projects the response.
    Http,
    /// Builds an object in a fixed format and signs or MACs it with the key.
    Crypto,
    /// Decrypts a CCA-secure ciphertext with the key.
    Decrypt,
}

/// Evidence status of an adapter (§22.3, §25 E1). Every adapter starts unreviewed; only a
/// recorded independent review moves it, and only a reviewed adapter's uses may be labeled
/// opaque.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReviewState {
    /// Built, not independently reviewed: it may enforce its grammar, but its uses are labeled
    /// reveal-equivalent (MRA-4) and need the creator's signed acknowledgment.
    Unreviewed,
    /// An independent review is recorded.
    Reviewed,
}

/// Where the custodian places the credential. The custodian performs the injection or the
/// signature itself; an adapter never sees the value and no parameter can influence this.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialPlacement {
    /// One request header, `prefix` followed by the value.
    Header {
        /// The header.
        name: &'static str,
        /// Text before the value, such as `Bearer `.
        prefix: &'static str,
    },
    /// HTTP basic authentication from a `login` value (`user:password`).
    BasicAuth,
    /// The custodian signs or MACs an adapter-built input (SigV4, JWT, git, sshsig, webhooks).
    SignerInput {
        /// The signature scheme.
        scheme: &'static str,
    },
    /// The custodian's TLS client key for the pinned destination.
    TlsClientKey,
    /// A SASL step the custodian computes (SCRAM-SHA-256).
    SaslStep,
    /// The custodian decrypts an adapter-validated ciphertext with the key.
    Decryption,
}

/// Allowed characters of a typed text parameter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Charset {
    /// `[A-Za-z0-9._-]`.
    Id,
    /// Lowercase hexadecimal.
    Hex,
    /// Lowercase hexadecimal groups separated by commas.
    HexList,
    /// An email address (`local@domain` of printable ASCII without spaces).
    Email,
    /// A display name: printable characters and spaces, no `<`, `>` or newline.
    Name,
    /// Any printable text without control characters.
    Printable,
}
impl Charset {
    fn allows(self, value: &str) -> bool {
        match self {
            Self::Id => value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')),
            Self::Hex => value
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            Self::HexList => value.split(',').all(|g| {
                !g.is_empty() && g.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            }),
            Self::Email => {
                value
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && !matches!(b, b'<' | b'>'))
                    && value
                        .split_once('@')
                        .is_some_and(|(l, d)| !l.is_empty() && !d.is_empty())
            }
            Self::Name => !value
                .chars()
                .any(|c| c.is_control() || matches!(c, '<' | '>')),
            Self::Printable => !value.chars().any(char::is_control),
        }
    }
}

/// A typed parameter's declared type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParamType {
    /// Bounded text in a charset.
    Text {
        /// Maximum length in bytes.
        max: i64,
        /// Allowed characters.
        charset: Charset,
    },
    /// A bounded integer.
    Integer {
        /// Minimum.
        min: i64,
        /// Maximum.
        max: i64,
    },
    /// A boolean.
    Boolean,
    /// One of the listed values.
    Enum(&'static [&'static str]),
}

/// One typed parameter of an operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParamSpec {
    /// Its name.
    pub name: &'static str,
    /// Its type.
    pub ty: ParamType,
    /// The creator's policy must pin it to exactly one value (for example a JWT issuer or a
    /// commit author fixed to the principal).
    pub fixed: bool,
}

/// A projected field's declared type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldType {
    /// Bounded text.
    Text {
        /// Maximum length in bytes.
        max: i64,
    },
    /// A bounded integer.
    Integer {
        /// Minimum.
        min: i64,
        /// Maximum.
        max: i64,
    },
    /// A boolean.
    Boolean,
    /// At most `items` texts, each of at most `max` bytes.
    List {
        /// Maximum number of texts.
        items: usize,
        /// Maximum length of one in bytes.
        max: i64,
    },
    /// One of the listed values.
    Enum(&'static [&'static str]),
}

/// How twin gating treats a projected field (§7.11 MRA-2 field release rules).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldRuleSpec {
    /// Released only when it matched byte for byte; `near_uniform_bits` > 0 claims the 2^−m
    /// headline, otherwise only the trivial p_f bound of 1 is justified.
    Compared {
        /// Reviewed collision entropy H2 of the field, or 0.
        near_uniform_bits: u32,
    },
    /// Server time or request identifiers: always dropped under twin gating.
    Volatile,
    /// Per-key metadata: always dropped under twin gating.
    TwinVariant,
    /// Derived from the secret: always dropped.
    SecretDerived,
    /// An issuer-assigned identifier under a declared reviewed scheme.
    Identifier {
        /// The scheme.
        scheme: IdentifierSpec,
        /// Its secret-conditional capacity in bits.
        capacity_bits: u32,
    },
}

/// A reviewed scheme an issuer assigns an identifier by. The field's own type states the value space
/// of all but the last.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentifierSpec {
    /// A random UUID.
    UuidV4,
    /// A counter up to the field's maximum.
    MonotonicInteger,
    /// A server time within the field's range.
    Timestamp,
    /// One of the field's values.
    Enumeration,
    /// The parameter `from` of the same request.
    Recomputed {
        /// The parameter's name.
        from: &'static str,
    },
}

/// One projected response field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldSpec {
    /// Its name.
    pub name: &'static str,
    /// Its type.
    pub ty: FieldType,
    /// Its twin-gating rule.
    pub rule: FieldRuleSpec,
}

/// The fixed method and URL template of an HTTP operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HttpOperation {
    /// The method.
    pub method: &'static str,
    /// The URL template; its only variable parts are typed path parameters.
    pub path: &'static str,
    /// Whether the body is the JSON object of the non-path parameters.
    pub json_body: bool,
}

/// What the two symbols of a credential predicate say. One bit leaves no symbol for a failed call
/// (Appendix G), so the lower one names both of its meanings and never reads as a plain "no".
pub const MATCH: &str = "match";
pub const NO_MATCH: &str = "no match, or the call failed";

/// A deliberately admitted charged credential predicate (C2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PredicateSpec {
    /// The boolean projected field whose value is the predicate.
    pub field: &'static str,
    /// The release is emitted this long after admission.
    pub delay_ms: u64,
}

/// One operation of an adapter's closed set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OperationManifest {
    /// Its name; the policy's use is `bound:<adapter>:<name>`.
    pub name: &'static str,
    /// Its effect class in the operation registry.
    pub effect: EffectClass,
    /// The MRA admission class the review assigned.
    pub class: MraClass,
    /// Whether the operation is safe to execute twice (a read).
    pub safe_idempotent: bool,
    /// What it releases verified under a public key the policy names, whatever answered: it
    /// carries no candidate value (§7.11 Tier L).
    pub verified: bool,
    /// Its typed parameters.
    pub params: &'static [ParamSpec],
    /// A document the operation consumes, bound by `content_sha256`, up to this many bytes.
    pub content_max: Option<u64>,
    /// The cryptographic output disposition, for key adapters.
    pub output: Option<CryptoOutput>,
    /// The fixed HTTP request shape, for HTTP adapters.
    pub http: Option<HttpOperation>,
    /// The typed response projection.
    pub projection: &'static [FieldSpec],
    /// A charged predicate's channel.
    pub predicate: Option<PredicateSpec>,
}

/// An adapter's schema-generated manifest.
#[derive(Clone, Copy, Debug)]
pub struct AdapterManifest {
    /// `secret.adapter.<id>`.
    pub id: &'static str,
    /// The adapter domain a key is bound to.
    pub domain: &'static str,
    /// The adapter kind.
    pub kind: AdapterKind,
    /// The review state recorded with the schema.
    pub review: ReviewState,
    /// The §25 E1 queue position (0: outside the queue).
    pub queue: u8,
    /// Where the credential goes.
    pub placement: CredentialPlacement,
    /// Response size cap.
    pub max_response_bytes: u64,
    /// The reflection declaration.
    pub reflection: &'static str,
    /// What leaks anyway.
    pub leaks: &'static str,
    /// The closed operation set.
    pub operations: &'static [OperationManifest],
    /// The issuer-side authority it declares enumerable (§7.11 AF5), if any.
    pub authority: Option<AuthorityListing>,
}

/// How an adapter lists the issuer-side authority it declares enumerable (§7.11 AF5): a `GET`
/// of `path` at the policy's pinned origin, with the credential where the manifest places it,
/// answering a JSON object whose `list` array holds objects identified by their `id` field.
/// Only identifiers leave the listing; nothing else of the answer is kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthorityListing {
    /// The enumerable authority types (authenticators, grants, memberships) it covers.
    pub types: &'static [&'static str],
    /// The listing path.
    pub path: &'static str,
    /// The array field of the answer.
    pub list: &'static str,
    /// The identifier field of each element.
    pub id: &'static str,
}
impl AuthorityListing {
    /// The listing's request, with the credential.
    pub(crate) fn request(&self) -> super::HttpPlan {
        super::HttpPlan {
            method: ::http::Method::GET,
            path: self.path.to_owned(),
            headers: vec![(
                ::http::header::ACCEPT,
                ::http::HeaderValue::from_static("application/json"),
            )],
            body: Vec::new(),
            credential: true,
        }
    }
}
impl AdapterManifest {
    /// The operation named `name`, or `secret-use-denied: outside adapter`.
    pub fn operation(&self, name: &str) -> Result<&'static OperationManifest> {
        self.operations
            .iter()
            .find(|op| op.name == name)
            .ok_or_else(outside)
    }
}

impl OperationManifest {
    /// Every field the operation releases is a boolean or one of its enumerated values: its
    /// release comes from a public alphabet whatever the destination answers, so it can carry
    /// no candidate value (§7.11 Tier L). Neither can one that verified under the policy's key.
    pub(crate) fn closed_release(&self) -> bool {
        self.verified
            || self
                .projection
                .iter()
                .all(|field| matches!(field.ty, FieldType::Boolean | FieldType::Enum(_)))
    }
    /// The schema's entire response alphabet, including sealed and error symbols, with one
    /// fixed timing bucket. A projection too large for Q_L cannot be made a charged channel.
    /// Appendix G's explicitly declared boolean predicate uses its specified two symbols.
    pub fn charged_alphabet(&self) -> Result<rtk_secrets::ledger::Charge> {
        if self.predicate.is_some() {
            return Ok(rtk_secrets::ledger::Charge::bits(1)?);
        }
        let mut product = 1u64;
        for field in self.projection {
            product = product
                .checked_mul(cardinality(field.ty)?)
                .ok_or_else(alphabet_error)?;
            rtk_secrets::ledger::Charge::alphabet(product, 1)?;
        }
        Ok(rtk_secrets::ledger::Charge::alphabet(
            product.checked_add(2).ok_or_else(alphabet_error)?,
            1,
        )?)
    }

    pub(crate) fn encode_charged(&self, projection: &Projection) -> Result<u64> {
        self.charged_alphabet()?;
        let mut symbol = 0u64;
        let mut stride = 1u64;
        for field in self.projection {
            let value = projection.get(field.name).ok_or_else(fixed_error)?;
            let number = match (field.ty, value) {
                (FieldType::Boolean, ProjectedValue::Boolean(value)) => u64::from(*value),
                (FieldType::Integer { min, max }, ProjectedValue::Integer(value))
                    if (min..=max).contains(value) =>
                {
                    (*value as i128 - min as i128) as u64
                }
                (FieldType::Enum(values), ProjectedValue::Text(value)) => values
                    .iter()
                    .position(|v| *v == value)
                    .ok_or_else(fixed_error)?
                    as u64,
                (FieldType::Text { max }, ProjectedValue::Text(value))
                    if value.len() as i64 <= max =>
                {
                    let mut offset = 0u64;
                    let mut power = 1u64;
                    for _ in 0..value.len() {
                        offset = offset.checked_add(power).ok_or_else(alphabet_error)?;
                        power = power.checked_mul(256).ok_or_else(alphabet_error)?;
                    }
                    let mut n = 0u64;
                    for b in value.bytes() {
                        n = n
                            .checked_mul(256)
                            .and_then(|n| n.checked_add(u64::from(b)))
                            .ok_or_else(alphabet_error)?;
                    }
                    offset.checked_add(n).ok_or_else(alphabet_error)?
                }
                _ => return Err(fixed_error()),
            };
            symbol = symbol
                .checked_add(number.checked_mul(stride).ok_or_else(alphabet_error)?)
                .ok_or_else(alphabet_error)?;
            stride = stride
                .checked_mul(cardinality(field.ty)?)
                .ok_or_else(alphabet_error)?;
        }
        symbol.checked_add(2).ok_or_else(alphabet_error)
    }

    /// Decode the fixed 16-byte charged response into its schema projection. Zero is sealed,
    /// one is the fixed error, and an invalid symbol or timing bucket is malformed.
    pub fn decode_charged(&self, bytes: &[u8]) -> Result<Projection> {
        if bytes.len() != 16 || bytes.get(8..) != Some(&[0; 8]) {
            return Err(Outcome::Malformed.into());
        }
        let first: [u8; 8] = bytes
            .get(..8)
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| Error::from(Outcome::Malformed))?;
        let symbol = u64::from_be_bytes(first);
        if let Some(predicate) = self.predicate {
            if symbol > 1 {
                return Err(Outcome::Malformed.into());
            }
            return Ok(Projection::new(
                self.name,
                vec![(
                    predicate.field,
                    ProjectedValue::Text(if symbol == 1 { MATCH } else { NO_MATCH }.to_owned()),
                )],
            ));
        }
        if symbol == 0 {
            return Err(Outcome::SecretBudgetExhausted.into());
        }
        if symbol == 1 {
            return Err(Outcome::Failed.into());
        }
        if symbol >= self.charged_alphabet()?.factor() || self.predicate.is_some() {
            return Err(Outcome::Malformed.into());
        }
        let mut remaining = symbol - 2;
        let mut fields = Vec::new();
        for field in self.projection {
            let size = cardinality(field.ty)?;
            let mut n = remaining % size;
            remaining /= size;
            let value = match field.ty {
                FieldType::Boolean => ProjectedValue::Boolean(n == 1),
                FieldType::Integer { min, .. } => ProjectedValue::Integer(
                    i64::try_from(min as i128 + n as i128).map_err(|_| fixed_error())?,
                ),
                FieldType::Enum(values) => ProjectedValue::Text(
                    values.get(n as usize).ok_or_else(fixed_error)?.to_string(),
                ),
                FieldType::Text { max } => {
                    let mut len = 0;
                    let mut power = 1u64;
                    while n >= power {
                        n -= power;
                        power = power.checked_mul(256).ok_or_else(alphabet_error)?;
                        len += 1;
                    }
                    if len > max || len > 6 {
                        return Err(Outcome::Malformed.into());
                    }
                    let mut bytes = vec![0; len as usize];
                    for byte in bytes.iter_mut().rev() {
                        *byte = (n % 256) as u8;
                        n /= 256;
                    }
                    ProjectedValue::Text(String::from_utf8(bytes).map_err(|_| fixed_error())?)
                }
                // No list has an alphabet small enough to be charged.
                FieldType::List { .. } => return Err(alphabet_error()),
            };
            fields.push((field.name, value));
        }
        Ok(Projection::new(self.name, fields))
    }
}
fn alphabet_error() -> Error {
    Error::new(
        Outcome::BoundViolated {
            parameter: rtk_types::Param::QL,
        },
        "projected alphabet exceeds Q_L",
    )
}
fn cardinality(ty: FieldType) -> Result<u64> {
    match ty {
        FieldType::Boolean => Ok(2),
        FieldType::Enum(values) if !values.is_empty() => Ok(values.len() as u64),
        FieldType::Integer { min, max } if max >= min => {
            u64::try_from(max as i128 - min as i128 + 1).map_err(|_| alphabet_error())
        }
        FieldType::Text { max } if max >= 0 => {
            let mut count = 1u64;
            let mut power = 1u64;
            for _ in 0..max {
                power = power.checked_mul(256).ok_or_else(alphabet_error)?;
                count = count.checked_add(power).ok_or_else(alphabet_error)?;
                rtk_secrets::ledger::Charge::alphabet(count, 1)?;
            }
            Ok(count)
        }
        _ => Err(alphabet_error()),
    }
}

/// A projected value of a declared type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProjectedValue {
    /// Text.
    Text(String),
    /// An integer.
    Integer(i64),
    /// A boolean.
    Boolean(bool),
    /// Texts, in the order the destination gave them.
    List(Vec<String>),
}
impl ProjectedValue {
    /// The canonical bytes compared under twin gating.
    pub fn canonical(&self) -> Vec<u8> {
        match self {
            Self::Text(s) => s.as_bytes().to_vec(),
            Self::Integer(n) => n.to_string().into_bytes(),
            Self::Boolean(b) => {
                if *b {
                    b"true".to_vec()
                } else {
                    b"false".to_vec()
                }
            }
            // The brackets and quotes keep one list from reading as another.
            Self::List(_) => self.json().to_string().into_bytes(),
        }
    }
    fn json(&self) -> serde_json::Value {
        match self {
            Self::Text(s) => serde_json::Value::from(s.clone()),
            Self::Integer(n) => serde_json::Value::from(*n),
            Self::Boolean(b) => serde_json::Value::from(*b),
            Self::List(texts) => serde_json::Value::from(texts.clone()),
        }
    }
}

/// A response projected through its generated type: only declared fields of declared types.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Projection {
    operation: &'static str,
    fields: Vec<(&'static str, ProjectedValue)>,
}
impl Projection {
    pub(crate) fn new(
        operation: &'static str,
        fields: Vec<(&'static str, ProjectedValue)>,
    ) -> Self {
        Self { operation, fields }
    }
    /// A fixed label supplied by the budget gate, independent of any provider field.
    #[cfg(feature = "adapter-llm")]
    pub(crate) fn unpriced(&mut self) {
        self.fields
            .push(("budget", ProjectedValue::Text("advisory, no bound".into())));
    }
    /// The operation.
    pub fn operation(&self) -> &'static str {
        self.operation
    }
    /// A field's value.
    pub fn get(&self, name: &str) -> Option<&ProjectedValue> {
        self.fields.iter().find(|(n, _)| *n == name).map(|(_, v)| v)
    }
    /// The canonical bytes of every field, for twin comparison.
    pub fn canonical_fields(&self) -> BTreeMap<String, Vec<u8>> {
        self.fields
            .iter()
            .map(|(n, v)| ((*n).to_owned(), v.canonical()))
            .collect()
    }
    /// The JSON object of the fields `keep` allows, in schema order.
    pub fn release(&self, keep: impl Fn(&str) -> bool) -> Vec<u8> {
        let mut object = serde_json::Map::new();
        for (name, value) in &self.fields {
            if keep(name) {
                object.insert((*name).to_owned(), value.json());
            }
        }
        serde_json::to_vec(&serde_json::Value::Object(object)).unwrap_or_default()
    }
}

/// `secret-use-denied: outside adapter`.
pub fn outside() -> Error {
    Error::new(
        Outcome::SecretUseDenied {
            reason: Some(SecretUseDeniedReason::OutsideAdapter),
        },
        "outside the adapter's closed grammar",
    )
}

/// The one fixed typed error a non-matching response becomes. Raw error bodies never return.
pub fn fixed_error() -> Error {
    Error::new(
        Outcome::Failed,
        "response does not match the adapter's projection",
    )
}

pub(crate) fn text(params: &ParamMap, spec: &ParamSpec) -> Result<String> {
    let (max, charset) = match spec.ty {
        ParamType::Text { max, charset } => (max, charset),
        ParamType::Enum(values) => {
            return match params.get(spec.name) {
                Some(Parameter::Text(s)) if values.contains(&s.as_str()) => Ok(s.clone()),
                _ => Err(outside()),
            };
        }
        _ => return Err(outside()),
    };
    match params.get(spec.name) {
        Some(Parameter::Text(s)) if !s.is_empty() && s.len() as i64 <= max && charset.allows(s) => {
            Ok(s.clone())
        }
        _ => Err(outside()),
    }
}

pub(crate) fn integer(params: &ParamMap, spec: &ParamSpec) -> Result<i64> {
    match (spec.ty, params.get(spec.name)) {
        (ParamType::Integer { min, max }, Some(Parameter::Integer(n)))
            if (min..=max).contains(n) =>
        {
            Ok(*n)
        }
        _ => Err(outside()),
    }
}

pub(crate) fn boolean(params: &ParamMap, spec: &ParamSpec) -> Result<bool> {
    match (spec.ty, params.get(spec.name)) {
        (ParamType::Boolean, Some(Parameter::Boolean(b))) => Ok(*b),
        _ => Err(outside()),
    }
}

/// The SHA-256 of an operation's document, as the `content_sha256` parameter names it.
pub(crate) fn content_digest(params: &ParamMap) -> Result<[u8; 32]> {
    let Some(Parameter::Text(hex)) = params.get("content_sha256") else {
        return Err(outside());
    };
    let bytes = data_encoding::HEXLOWER_PERMISSIVE
        .decode(hex.as_bytes())
        .map_err(|_| outside())?;
    bytes.try_into().map_err(|_| outside())
}

/// Percent-encode one URL path segment: only unreserved characters pass unencoded, so a
/// parameter can never introduce a path separator, a query or a fragment.
pub(crate) fn encode_segment(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    if out == "." || out == ".." {
        out = out.replace('.', "%2E");
    }
    out
}

fn bounded(value: &str, max: i64) -> bool {
    value.len() as i64 <= max
        && !value
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
}

#[cfg(feature = "adapter-reference")]
pub(crate) fn project_list(
    object: &serde_json::Map<String, serde_json::Value>,
    spec: &FieldSpec,
) -> Result<Vec<String>> {
    let FieldType::List { items, max } = spec.ty else {
        return Err(fixed_error());
    };
    object
        .get(spec.name)
        .and_then(serde_json::Value::as_array)
        .filter(|texts| texts.len() <= items)
        .ok_or_else(fixed_error)?
        .iter()
        .map(|text| match text.as_str() {
            Some(text) if bounded(text, max) => Ok(text.to_owned()),
            _ => Err(fixed_error()),
        })
        .collect()
}

pub(crate) fn project_text(
    object: &serde_json::Map<String, serde_json::Value>,
    spec: &FieldSpec,
) -> Result<String> {
    let value = object
        .get(spec.name)
        .and_then(serde_json::Value::as_str)
        .ok_or_else(fixed_error)?;
    match spec.ty {
        FieldType::Text { max } if bounded(value, max) => Ok(value.to_owned()),
        FieldType::Enum(values) if values.contains(&value) => Ok(value.to_owned()),
        _ => Err(fixed_error()),
    }
}

pub(crate) fn project_integer(
    object: &serde_json::Map<String, serde_json::Value>,
    spec: &FieldSpec,
) -> Result<i64> {
    let value = object
        .get(spec.name)
        .and_then(serde_json::Value::as_i64)
        .ok_or_else(fixed_error)?;
    match spec.ty {
        FieldType::Integer { min, max } if (min..=max).contains(&value) => Ok(value),
        _ => Err(fixed_error()),
    }
}

pub(crate) fn project_boolean(
    object: &serde_json::Map<String, serde_json::Value>,
    spec: &FieldSpec,
) -> Result<bool> {
    match (spec.ty, object.get(spec.name)) {
        (FieldType::Boolean, Some(serde_json::Value::Bool(b))) => Ok(*b),
        _ => Err(fixed_error()),
    }
}

include!(concat!(env!("OUT_DIR"), "/adapters.rs"));
