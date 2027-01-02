//! Bound-use adapters (§7.11, §17.5, §22.3, §22.8, §25 E1).
//!
//! An adapter turns a credential into a closed set of typed operations. It never sees the
//! credential: [`BoundAdapter::plan`] builds the whole request or object from the operation's
//! schema-generated parameter type, the custodian performs the injection, signature, MAC or
//! decryption at the place [`CredentialPlacement`] names, and [`BoundAdapter::finish`] projects
//! the result through the operation's generated response type. A key adapter builds the object
//! it signs from typed fields in a fixed format, so no raw sign, MAC or decrypt over
//! agent-chosen bytes exists anywhere (Appendix F).
#[cfg(feature = "adapter-aws")]
pub mod aws;
#[cfg(feature = "adapter-ci")]
pub(crate) mod ci;
#[cfg(feature = "adapter-cloud")]
pub mod cloud;
#[cfg(feature = "adapter-git")]
pub mod git;
pub mod harness;
#[cfg(feature = "adapter-http")]
pub mod http;
#[cfg(feature = "adapter-llm")]
pub mod llm;
#[cfg(feature = "adapter-registry")]
pub mod packages;
#[cfg(feature = "adapter-pkcs11")]
pub mod pkcs11;
#[cfg(feature = "adapter-platform")]
pub mod platform;
#[cfg(feature = "adapter-postgres")]
pub mod postgres;
pub mod reflection;
pub(crate) mod registry;
pub mod review;
pub mod schema;
#[cfg(feature = "adapter-http")]
pub mod shlink;
pub mod slack_sockets;
#[cfg(feature = "adapter-ssh")]
pub mod ssh;
pub mod twin_review;

#[cfg(feature = "adapter-crypto")]
pub(crate) mod crypto;
#[cfg(feature = "adapter-decrypt")]
pub(crate) mod decrypt;

use crate::error::Result;
use rtk_proto::ExtKey;
use rtk_secrets::policy::UseClause;
use rtk_types::{PrincipalId, Timestamp};

pub use registry::{
    AdapterEvidence, AdapterStatus, QUEUE, built, observed_capabilities, protocols, review_identity,
};
pub use schema::{
    AdapterKind, AdapterManifest, AuthorityListing, Charset, CredentialPlacement, FieldRuleSpec,
    FieldSpec, FieldType, HttpOperation, IdentifierSpec, OperationManifest, ParamMap, ParamSpec,
    ParamType, PredicateSpec, ProjectedValue, Projection, ReviewState, use_digest,
};

/// A JWT over `header` and `claims`, signed with RS256: how an adapter proves to a provider that it
/// holds the account's key.
#[cfg(any(feature = "adapter-cloud", feature = "adapter-platform-github"))]
fn rs256_jwt(
    key: &rustls::pki_types::PrivateKeyDer<'_>,
    header: &serde_json::Value,
    claims: &serde_json::Value,
) -> Result<zeroize::Zeroizing<String>> {
    use crate::error::Error;
    let signer = rustls::crypto::aws_lc_rs::sign::any_supported_type(key)
        .map_err(|_| Error::denied("RS256 key format"))?
        .choose_scheme(&[rustls::SignatureScheme::RSA_PKCS1_SHA256])
        .ok_or_else(|| Error::from(rtk_types::Outcome::CapabilityAbsent))?;
    let encode = |bytes: &[u8]| data_encoding::BASE64URL_NOPAD.encode(bytes);
    let mut token = zeroize::Zeroizing::new(format!(
        "{}.{}",
        encode(header.to_string().as_bytes()),
        encode(claims.to_string().as_bytes())
    ));
    let signature = signer
        .sign(token.as_bytes())
        .map_err(|_| Error::failed("RS256 signing"))?;
    token.push('.');
    token.push_str(&encode(&signature));
    Ok(token)
}

/// A typed use's parameters as a caller writes them in JSON (§7.11 "Typed parameters"): text,
/// integers and booleans. The gate binds a document by its digest and a provider call by its
/// reservation's (§14.3); the caller names neither.
pub fn typed_parameters(
    given: std::collections::BTreeMap<String, serde_json::Value>,
) -> Result<ParamMap> {
    use rtk_secrets::policy::Parameter;
    let unusable = || crate::Error::malformed("typed secret use parameter");
    given
        .into_iter()
        .map(|(name, value)| {
            if name == "content_sha256" || name == "reservation_sha256" {
                return Err(schema::outside());
            }
            let value = match value {
                serde_json::Value::String(text) => Parameter::Text(text),
                serde_json::Value::Bool(flag) => Parameter::Boolean(flag),
                serde_json::Value::Number(number) => {
                    Parameter::Integer(number.as_i64().ok_or_else(unusable)?)
                }
                _ => return Err(unusable()),
            };
            Ok((name, value))
        })
        .collect()
}

/// What an adapter plans from: the operation, its typed parameters and document, and the
/// creator-signed clause they were admitted under. Never the credential.
pub struct PlanInput<'a> {
    /// A provider-call reservation supplied by the authenticated gate, verified against the
    /// passport and its journaled attempt before planning.
    pub model_reservation: Option<&'a crate::model::ModelReservation>,
    /// The operation.
    pub operation: &'static OperationManifest,
    /// Its parameters (already admitted by the policy clause).
    pub params: &'a ParamMap,
    /// The document bound by `content_sha256`, verified against it.
    pub content: Option<&'a [u8]>,
    /// The policy clause the use was admitted under.
    pub clause: &'a UseClause,
    /// The adapter domain the policy binds a key to.
    pub domain: &'a str,
    /// The caller.
    pub caller: PrincipalId,
    /// Now.
    pub now: Timestamp,
    /// The policy's expiry: no object the gate builds may outlive it.
    pub expires: Timestamp,
    /// The external idempotency key of a journaled E2/E3 use.
    pub ext_key: Option<ExtKey>,
    /// The generation of the claim such a use is made under.
    pub fence: Option<rtk_types::Generation>,
}

/// An HTTP request built entirely by an adapter. Its origin is the policy's pinned destination;
/// only the custodian adds the credential, and only where the manifest places it.
#[derive(Clone)]
pub struct HttpPlan {
    /// The fixed method.
    pub method: ::http::Method,
    /// Path and query from the URL template and typed parameters.
    pub path: String,
    /// Fixed headers the adapter sets (never the credential header).
    pub headers: Vec<(::http::HeaderName, ::http::HeaderValue)>,
    /// The body built from typed parameters.
    pub body: Vec<u8>,
    /// Place the credential per the manifest. A signer's second stage sends without it.
    pub credential: bool,
}

/// The custodian-side step an adapter asks for.
#[derive(Clone)]
pub enum Plan {
    /// Platform session or native file transfer; authentication remains in custody.
    #[cfg(feature = "adapter-platform")]
    Platform(platform::PlatformPlan),
    #[cfg(feature = "adapter-cloud")]
    Assertion(Box<cloud::AssertionPlan>),
    /// A PostgreSQL connection authenticated by custodian-owned SCRAM.
    #[cfg(feature = "adapter-postgres")]
    Postgres(postgres::PostgresPlan),
    /// An SSH service command over a custodian-owned, pinned connection.
    #[cfg(feature = "adapter-ssh")]
    Ssh(ssh::SshPlan),
    /// A login at a PKCS#11 device beside the custodian, whose key signs.
    #[cfg(feature = "adapter-pkcs11")]
    Device(Box<pkcs11::DevicePlan>),
    /// Smart-HTTP with canonical git-object projection.
    #[cfg(feature = "adapter-git")]
    Git(git::GitPlan),
    /// A modeled AWS request re-signed inside the custodian.
    #[cfg(feature = "adapter-aws")]
    Aws(aws::AwsPlan),
    /// Send an HTTP request to the pinned destination.
    Http(HttpPlan),
    /// Sign or MAC exactly these adapter-built bytes with the key, under the manifest's scheme.
    Sign(Vec<u8>),
    /// Verify a MAC tag over adapter-built bytes with the key.
    VerifyMac {
        /// The signed bytes.
        message: Vec<u8>,
        /// The candidate tags.
        tags: Vec<Vec<u8>>,
        /// Whether the secret's own text is the key, not what a Standard Webhooks secret encodes.
        text: bool,
    },
    /// Decrypt an adapter-validated ciphertext with the key.
    Decrypt(Vec<u8>),
}

impl Plan {
    pub(crate) fn uses_network(&self) -> bool {
        match self {
            Self::Http(_) => true,
            #[cfg(feature = "adapter-platform")]
            Self::Platform(plan) => plan.uses_network(),
            #[cfg(feature = "adapter-cloud")]
            Self::Assertion(_) => true,
            #[cfg(feature = "adapter-postgres")]
            Self::Postgres(_) => true,
            #[cfg(feature = "adapter-ssh")]
            Self::Ssh(_) => true,
            #[cfg(feature = "adapter-git")]
            Self::Git(_) => true,
            #[cfg(feature = "adapter-aws")]
            Self::Aws(_) => true,
            _ => false,
        }
    }
}

/// The result of a custodian-side step.
pub enum StepResult<'a> {
    /// The destination's answer (bounded by the manifest's cap).
    Http {
        /// The status code.
        status: u16,
        /// The body.
        body: &'a [u8],
    },
    /// The signature or MAC.
    Signature(&'a [u8]),
    /// Whether a tag verified.
    MacVerdict(bool),
    /// Decrypted plaintext (the key's read right, where the operation returns it).
    Plaintext(&'a [u8]),
}

/// A bound use's answer as JSON. A charged one leaves custody as a fixed-size symbol, which no
/// JSON object looks like: its first byte is zero. `None` for the sealed and the error symbol.
pub fn readable(clause: &UseClause, output: &[u8]) -> Option<Vec<u8>> {
    let rtk_secrets::policy::UseForm::Bound {
        adapter, operation, ..
    } = &clause.form
    else {
        return None;
    };
    if output.first() != Some(&0) {
        return Some(output.to_vec());
    }
    let registry = registry::Registry::compiled();
    let answer = registry
        .get(adapter)?
        .manifest()
        .operation(operation)
        .ok()?
        .decode_charged(output)
        .ok()?;
    Some(answer.release(|_| true))
}

/// Whether the adapter of a bound use can express this request (§7.11 "a closed set of typed
/// operations"). Asked before anything is journaled, reserved or spent; custody plans the same
/// request again when it performs it. Anything but a bound use has no grammar to ask.
pub fn check_grammar(
    clause: &UseClause,
    params: &ParamMap,
    content: Option<&[u8]>,
    now: Timestamp,
    expires: Timestamp,
) -> Result<()> {
    let rtk_secrets::policy::UseForm::Bound {
        adapter,
        operation,
        domain,
    } = &clause.form
    else {
        return Ok(());
    };
    let registry = registry::Registry::compiled();
    let bound = registry
        .get(adapter)
        .ok_or_else(|| crate::Error::from(rtk_types::Outcome::CapabilityAbsent))?;
    let operation = bound.manifest().operation(operation)?;
    if operation.content_max.is_some() != content.is_some()
        || content
            .zip(operation.content_max)
            .is_some_and(|(bytes, max)| bytes.len() as u64 > max)
    {
        return Err(schema::outside());
    }
    let planned = bound.plan(&PlanInput {
        fence: None,
        model_reservation: None,
        operation,
        params,
        content,
        clause,
        domain,
        caller: PrincipalId::from_bytes([0; 16]),
        now,
        expires,
        ext_key: Some(ExtKey([0; 32])),
    });
    match planned {
        // A provider call is priced and reserved only after this.
        Err(error) if error.outcome == rtk_types::Outcome::BudgetDenied => Ok(()),
        planned => planned.map(drop),
    }
}

/// What an adapter does with a step's result.
pub enum Finish {
    /// The output, projected through the operation's generated type.
    Output(Projection),
    /// Send a second, credential-free request (a signature attached to the gate's own effect).
    Http(HttpPlan),
}

/// The bound-use adapter contract (docs/ARCHITECTURE.md §2, `rtk-custodian`).
pub trait BoundAdapter: Send + Sync {
    /// The schema-generated manifest.
    fn manifest(&self) -> &'static AdapterManifest;
    /// Build the whole request or object for an operation from its typed parameters; an
    /// operation or parameter outside the schema is `secret-use-denied: outside adapter`.
    fn plan(&self, input: &PlanInput<'_>) -> Result<Plan>;
    /// Project a step's result; a result that does not match is the one fixed typed error.
    fn finish(&self, input: &PlanInput<'_>, result: StepResult<'_>) -> Result<Finish>;
}

/// One source of installed adapter facts for both admission and the handle's current label.
pub(crate) fn admission_metadata<'a>(
    manifest: &AdapterManifest,
    clause: &UseClause,
    reviewed: bool,
    reflection: &'a rtk_secrets::twin::ReflectionBook,
    twin: Option<&'a rtk_secrets::twin::TwinGate>,
) -> rtk_secrets::machine::AdapterAdmission<'a> {
    let (operation, domain) = match &clause.form {
        rtk_secrets::policy::UseForm::Bound {
            operation, domain, ..
        } => (manifest.operation(operation).ok(), domain.as_str()),
        _ => (None, ""),
    };
    // The key of a GitHub App signs only the assertion that `platform/github.rs` builds here.
    #[cfg(feature = "adapter-platform-github")]
    let app_key = matches!(&clause.form, rtk_secrets::policy::UseForm::Bound { operation, .. }
        if manifest.id == "bridge-platform"
            && platform::github::is_app_key(operation, &clause.parameters));
    #[cfg(not(feature = "adapter-platform-github"))]
    let app_key = false;
    let key_bound = app_key || matches!(manifest.kind, AdapterKind::Crypto | AdapterKind::Decrypt);
    rtk_secrets::machine::AdapterAdmission {
        reviewed,
        reflection,
        grammar_valid: operation.is_some(),
        parameters_safe: true,
        safe_idempotent_read: operation.is_some_and(|op| op.safe_idempotent),
        key_bound,
        crypto_output: if app_key {
            Some(rtk_secrets::custody::CryptoOutput::AttachedSignature)
        } else {
            operation.and_then(|op| op.output)
        },
        signing_authority: if app_key {
            Some((
                "assertions that ask GitHub for tokens of the bridged repository alone".into(),
                "the pinned GitHub App".into(),
            ))
        } else {
            signing_authority(manifest, domain, clause)
        },
        reads_own_verifier: false,
        entire_object_gate_built: key_bound,
        twin,
        issuer_can_mint_twin: false,
        compares_every_call: true,
        issuer_expiring_credentials: manifest.id == "assertion-exchange",
        whole_value_candidate: manifest.id == "webhook-verify",
        closed_release: operation.is_some_and(|op| op.closed_release()),
    }
}

/// Whether a new journaled attempt may repeat a call whose answer was lost: only a whole webhook
/// event whose registration accepts a second delivery, or whose sink keys by the event ID (§17.3).
pub(crate) fn repeats(operation: &OperationManifest, params: &ParamMap) -> bool {
    match operation.name {
        "deliver_keyed_event" => true,
        "deliver_event" => matches!(
            params.get("repeat"),
            Some(rtk_secrets::policy::Parameter::Boolean(true))
        ),
        _ => false,
    }
}

/// The custodian's signature or MAC over adapter-built bytes, under the manifest's scheme.
#[cfg_attr(not(feature = "adapter-crypto"), allow(unused_variables))]
pub(crate) fn sign(
    manifest: &AdapterManifest,
    value: &crate::value::SecretValue,
    domain: &str,
    message: &[u8],
) -> Result<Vec<u8>> {
    #[cfg(feature = "adapter-crypto")]
    return crypto::sign(manifest, value, domain, message);
    #[cfg(not(feature = "adapter-crypto"))]
    Err(crate::Error::new(
        rtk_types::Outcome::CapabilityAbsent,
        "signing adapters not built",
    ))
}

/// Whether one of `tags` is a full MAC of `message` under the key, which is the secret's own `text`
/// or what it encodes.
#[cfg_attr(not(feature = "adapter-crypto"), allow(unused_variables))]
pub(crate) fn verify_mac(
    value: &crate::value::SecretValue,
    message: &[u8],
    tags: &[Vec<u8>],
    text: bool,
) -> bool {
    #[cfg(feature = "adapter-crypto")]
    return crypto::verify_mac(value, message, tags, text);
    #[cfg(not(feature = "adapter-crypto"))]
    false
}

/// Decrypt with the key; every failure is `decrypt-failed`.
#[cfg_attr(not(feature = "adapter-decrypt"), allow(unused_variables))]
pub(crate) fn decrypt(
    manifest: &AdapterManifest,
    value: &crate::value::SecretValue,
    ciphertext: &[u8],
    domain: &str,
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    #[cfg(feature = "adapter-decrypt")]
    return decrypt::decrypt(manifest.id, value, ciphertext, domain);
    #[cfg(not(feature = "adapter-decrypt"))]
    Err(crate::Error::new(
        rtk_types::Outcome::DecryptFailed,
        "decryption adapters not built",
    ))
}

/// The admission input a decryption adapter supplies (`UseContext::decryption`): the format,
/// whether the ciphertext authenticated under the key, and whether its provenance is one this
/// adapter accepts, with the plaintext kept for the use when it authenticated.
pub(crate) type DecryptCheck = (
    (rtk_secrets::custody::DecryptionFormat, bool, bool),
    Option<zeroize::Zeroizing<Vec<u8>>>,
);

/// Check a ciphertext for admission ([`DecryptCheck`]).
pub(crate) fn decrypt_check(
    manifest: &AdapterManifest,
    value: &crate::value::SecretValue,
    ciphertext: &[u8],
    domain: &str,
) -> DecryptCheck {
    #[cfg(feature = "adapter-decrypt")]
    let format = decrypt::format(manifest.id);
    #[cfg(not(feature = "adapter-decrypt"))]
    let format: Option<rtk_secrets::custody::DecryptionFormat> = None;
    let Some(format) = format else {
        return (
            (rtk_secrets::custody::DecryptionFormat::Age, false, false),
            None,
        );
    };
    match decrypt(manifest, value, ciphertext, domain) {
        Ok(plain) => ((format, true, true), Some(plain)),
        Err(_) => ((format, false, true), None),
    }
}

/// What the person confirming a bound use of a key reads: what may be done with it, and as whom.
pub fn authority_of(clause: &UseClause) -> Option<(String, String)> {
    let rtk_secrets::policy::UseForm::Bound {
        adapter, domain, ..
    } = &clause.form
    else {
        return None;
    };
    signing_authority(built(adapter)?, domain, clause)
}

/// The authority statement a key adapter's handle shows.
#[cfg_attr(not(feature = "adapter-crypto"), allow(unused_variables))]
pub(crate) fn signing_authority(
    manifest: &AdapterManifest,
    domain: &str,
    clause: &UseClause,
) -> Option<(String, String)> {
    if manifest.id == "assertion-exchange" {
        return Some(("RFC 7523 assertions for the policy-pinned issuer, account and scope; resulting authority stays in custody".into(), "the pinned provider account".into()));
    }
    #[cfg(feature = "adapter-ssh")]
    if manifest.id == "ssh" {
        return Some((
            if clause.name.ends_with(":host_exec") {
                "host authority: whatever the account's shell may do on that host, new credentials included"
            } else {
                "git service commands on the pinned repository"
            }
            .into(),
            "the pinned SSH account".into(),
        ));
    }
    #[cfg(feature = "adapter-crypto")]
    if let Some(statement) = crypto::signing_authority(manifest, domain, clause) {
        return Some(statement);
    }
    match manifest.kind {
        AdapterKind::Decrypt => Some((
            "everything encrypted to this key".to_owned(),
            "the key holder".to_owned(),
        )),
        _ => None,
    }
}
