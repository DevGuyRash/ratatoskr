//! Bound-use adapters (§7.11, §17.5, §22.3, §22.8, §25 E1).
//!
//! An adapter turns a credential into a closed set of typed operations. It never sees the
//! credential: [`BoundAdapter::plan`] builds the whole request or object from the operation's
//! schema-generated parameter type, the custodian performs the injection, signature, MAC or
//! decryption at the place [`CredentialPlacement`] names, and [`BoundAdapter::finish`] projects
//! the result through the operation's generated response type. A key adapter builds the object
//! it signs from typed fields in a fixed format, so no raw sign, MAC or decrypt over
//! agent-chosen bytes exists anywhere (Appendix F).
pub mod harness;
#[cfg(feature = "adapter-http")]
pub mod http;
pub(crate) mod registry;
pub mod schema;

#[cfg(feature = "adapter-crypto")]
pub(crate) mod crypto;
#[cfg(feature = "adapter-decrypt")]
pub(crate) mod decrypt;

use crate::error::Result;
use rtk_proto::ExtKey;
use rtk_secrets::policy::UseClause;
use rtk_types::{PrincipalId, Timestamp};

pub use registry::{AdapterEvidence, AdapterStatus, QUEUE};
pub use schema::{
    AdapterKind, AdapterManifest, Charset, CredentialPlacement, FieldRuleSpec, FieldSpec,
    FieldType, HttpOperation, OperationManifest, ParamMap, ParamSpec, ParamType, PredicateSpec,
    ProjectedValue, Projection, ReviewState,
};

/// What an adapter plans from: the operation, its typed parameters and document, and the
/// creator-signed clause they were admitted under. Never the credential.
pub struct PlanInput<'a> {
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
}

/// An HTTP request built entirely by an adapter. Its origin is the policy's pinned destination;
/// only the custodian adds the credential, and only where the manifest places it.
#[derive(Clone, Debug)]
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
#[derive(Clone, Debug)]
pub enum Plan {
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
    },
    /// Decrypt an adapter-validated ciphertext with the key.
    Decrypt(Vec<u8>),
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

/// Whether one of `tags` is a full MAC of `message` under the key.
#[cfg_attr(not(feature = "adapter-crypto"), allow(unused_variables))]
pub(crate) fn verify_mac(
    value: &crate::value::SecretValue,
    message: &[u8],
    tags: &[Vec<u8>],
) -> bool {
    #[cfg(feature = "adapter-crypto")]
    return crypto::verify_mac(value, message, tags);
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

/// The authority statement a key adapter's handle shows.
#[cfg_attr(not(feature = "adapter-crypto"), allow(unused_variables))]
pub(crate) fn signing_authority(
    manifest: &AdapterManifest,
    domain: &str,
    clause: &UseClause,
) -> Option<(String, String)> {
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
