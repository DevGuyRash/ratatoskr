//! WASM extension authority, installation and execution (PRD §16; spec 12 §16).
use super::*;
use crate::schema::Via;
use rtk_types::*;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// A host privilege conferred by one `ext:grant:<capability>` request (PRD §16.4). A secret
/// use never hands the extension the value: the custodian's gate makes it (§7.11).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "capability", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ExtensionCapability {
    Metadata,
    Plaintext,
    Output,
    Log,
    State,
    Resources,
    Timer,
    /// One exact HTTPS origin; redirects are never followed (§16.2).
    Network {
        origin: String,
    },
    /// One named use of one secret this device holds (§16.1). It counts only in a grant of the
    /// principal whose device runs the extension.
    SecretUse {
        #[schemars(with = "Via<SecretHandleId>")]
        handle: SecretHandleId,
        use_name: String,
    },
}

/// Sequence a space creator's matching extension rights for a member, keeping the member's
/// other authority. Only the rights the operator's modules define can be conferred.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExtensionAuthorizeRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    #[schemars(with = "Vec<Via<rtk_policy::Right>>")]
    pub rights: Vec<rtk_policy::Right>,
}

/// Start the extension of `namespace` for this endpoint in `space` (PRD §16.4). Installation
/// grants no capability.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExtensionInstallRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    pub namespace: String,
}

/// Stop the extension of `namespace` in `space` and take back what it declared. The operator's
/// module stays in the catalog of this machine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExtensionRemoveRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    pub namespace: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExtensionRemoval {
    #[schemars(with = "Via<RegistrationId>")]
    pub instance: RegistrationId,
    /// Requests whose external call this device began and whose outcome it does not know. Another
    /// device with the extension installed may still finish them.
    #[schemars(with = "Vec<Via<RequestId>>")]
    pub open_effects: Vec<RequestId>,
    /// What to know about them. Absent where none is open.
    pub warning: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExtensionInstallation {
    #[schemars(with = "Via<RegistrationId>")]
    pub instance: RegistrationId,
    #[schemars(with = "Via<Generation>")]
    pub generation: Generation,
    pub namespace: String,
    /// SHA-256 of the installed module, as base64.
    #[serde(with = "base64_bytes")]
    #[schemars(schema_with = "base64_bytes::schema")]
    pub module_hash: Vec<u8>,
    /// Whether the extension receives plaintext, and so is a declared plaintext recipient.
    pub plaintext_recipient: bool,
    /// Every destination the extension was declared with before it could receive anything.
    pub destinations: Vec<String>,
}

/// The grant request and, for network access, who can read saved calls.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ExtensionGrantView {
    #[serde(flatten)]
    pub grant: RequestView,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disclosure: Option<String>,
}

/// Send one signed `ext:grant:<capability>` request (PRD §16.4). It binds the capability to an
/// instance generation, a space, the principal who may use it, and one operation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExtensionGrantRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<ThreadId>")]
    pub thread: ThreadId,
    /// The grant request's own identity; `ext.invoke` and `ext.swap` name grants by it.
    #[schemars(with = "Via<RequestId>")]
    pub request: RequestId,
    #[schemars(with = "Via<RegistrationId>")]
    pub instance: RegistrationId,
    #[schemars(with = "Via<Generation>")]
    pub generation: Generation,
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    pub operation: String,
    pub capability: ExtensionCapability,
    /// When present the grant is consumed by that one invocation and by no other.
    #[schemars(with = "Option<Via<RequestId>>")]
    pub invocation: Option<RequestId>,
    #[schemars(with = "Via<Timestamp>")]
    pub expires_at: Timestamp,
    #[schemars(
        description = "Canonical RCE artifact: CapabilityRef. Signatures and authority are verified by the executor."
    )]
    pub capability_ref: Option<Rce<rtk_proto::CapabilityRef>>,
}

/// Execute the held request for an extension operation under the named grants.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExtensionInvokeRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<RequestId>")]
    pub request: RequestId,
    #[schemars(with = "Vec<Via<RequestId>>")]
    pub grants: Vec<RequestId>,
}

/// Extension output keeps its provenance and the lowest trust floor wherever it goes (§16.2c).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ExtensionTrustFloor {
    External,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExtensionProvenance {
    #[schemars(with = "Via<RegistrationId>")]
    pub instance: RegistrationId,
    #[schemars(with = "Via<Generation>")]
    pub generation: Generation,
    pub namespace: String,
    #[serde(with = "base64_bytes")]
    #[schemars(schema_with = "base64_bytes::schema")]
    pub module_hash: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExtensionOutput {
    pub provenance: ExtensionProvenance,
    pub trust_floor: ExtensionTrustFloor,
    pub kind: Option<String>,
    /// Untrusted bytes; they carry no authority and are never a secret value.
    #[serde(with = "base64_bytes")]
    #[schemars(schema_with = "base64_bytes::schema")]
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExtensionInvocation {
    #[schemars(with = "Via<RequestId>")]
    pub request: RequestId,
    /// The accepted result message that closed the request.
    #[schemars(with = "Option<Via<MessageRef>>")]
    pub completion: Option<MessageRef>,
    /// The extension's call took effect, and what it returned is not available here. The request is
    /// closed. The extension had no answer to work with, so nothing it returned is passed on.
    pub answer_unavailable: bool,
    /// What the extension returned. Absent where the answer to its call is not available.
    pub value: Option<i32>,
    pub output: Vec<ExtensionOutput>,
}

/// Replace the running module of `namespace` with another operator-provisioned module.
/// `grants` are the explicit authorizations for the next generation, including any added
/// capability (PRD §16.4–16.5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExtensionSwapRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    pub namespace: String,
    #[serde(with = "base64_bytes")]
    #[schemars(schema_with = "base64_bytes::schema")]
    pub module_hash: Vec<u8>,
    #[schemars(with = "Vec<Via<RequestId>>")]
    pub grants: Vec<RequestId>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ExtensionSwap {
    #[schemars(with = "Via<Generation>")]
    pub old_generation: Generation,
    /// The generation now running: the new module's, or a fresh one after a rollback.
    #[schemars(with = "Via<Generation>")]
    pub generation: Generation,
    pub rolled_back: bool,
    #[schemars(with = "Option<Via<Outcome>>")]
    pub cause: Option<Outcome>,
    /// External effects the old generation started; the swap revokes none of them.
    pub outstanding_effects: Vec<Rce<rtk_proto::AttemptRecord>>,
}
