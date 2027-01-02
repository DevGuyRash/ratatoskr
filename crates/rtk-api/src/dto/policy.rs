//! Space, retention and discovery operations required by specs 04, 05, 08, 11 and 17.
use super::intent::hex32;
use crate::schema::Via;
use rtk_types::*;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum CryptoProfile {
    #[default]
    Standard,
    LongTermConfidential,
}
impl From<CryptoProfile> for rtk_types::CryptoProfile {
    fn from(profile: CryptoProfile) -> Self {
        match profile {
            CryptoProfile::Standard => Self::Standard,
            CryptoProfile::LongTermConfidential => Self::LongTermConfidential,
        }
    }
}
impl From<rtk_types::CryptoProfile> for CryptoProfile {
    fn from(profile: rtk_types::CryptoProfile) -> Self {
        match profile {
            rtk_types::CryptoProfile::Standard => Self::Standard,
            rtk_types::CryptoProfile::LongTermConfidential => Self::LongTermConfidential,
        }
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum HistoryPolicy {
    #[default]
    None,
    Archive,
    ReShare,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SpaceWitnessPolicy {
    /// Witness public-key identifiers from the configured, authenticated registry.
    pub witnesses: Vec<WitnessKeyId>,
    /// Independent co-signatures required; evaluated against the §3.9 bound by the daemon.
    pub threshold: u32,
}

/// A witness signing-key reference in the authenticated witness registry (§7.6).
/// This is not a controller-key digest and is resolved only against that registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct WitnessKeyId(
    #[serde(with = "hex32")]
    #[schemars(schema_with = "hex32::schema")]
    pub [u8; 32],
);

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum BurnTriggerKind {
    ViewOnce,
    AfterNReads,
    AtTime,
    AfterDuration,
    AfterAck,
    OnOperationalClose,
    OnDisputeClose,
    OnSpaceClose,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeRequest {
    /// Preview or irreversibly apply the time default to existing chat messages.
    /// Omit for future messages only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub existing_messages: Option<ExistingMessages>,
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<Generation>")]
    pub if_generation: Generation,
    #[schemars(with = "Via<RetentionClass>")]
    pub retention: RetentionClass,
    pub allowed_triggers: Vec<BurnTriggerKind>,
    #[schemars(with = "Option<Via<BurnTrigger>>")]
    pub default_burn: Option<BurnTrigger>,
    /// Reduce covered tombstones after all members sign. The authority journal
    /// still retains the deleted headers without their text for recovery.
    pub compact_tombstones: bool,
    pub force_mls_update: bool,
    pub reporting: bool,
    #[schemars(with = "Option<Via<PrincipalId>>")]
    pub auditor: Option<PrincipalId>,
}

/// Applying a shorter timer to existing messages cannot be undone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ExistingMessages {
    Preview,
    ConfirmIrreversible,
}

/// Choose what everything sealed for a space is padded to (PRD §5).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PaddingRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<Generation>")]
    pub if_generation: Generation,
    /// Ascending powers of two from 256 to 65536 bytes. A larger message or attachment is padded
    /// to a multiple of the last one. Null takes the default buckets.
    pub size_buckets: Option<Vec<u32>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LegalHoldRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<Generation>")]
    pub if_generation: Generation,
    #[schemars(with = "Via<DurationMs>")]
    pub floor: DurationMs,
    #[schemars(with = "Option<Via<DurationMs>>")]
    pub ceiling: Option<DurationMs>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SpeakingModeRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<Generation>")]
    pub if_generation: Generation,
    pub hidden_speaking: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ApprovalRevocationResult {
    /// False means the commit point already passed and revocation cannot stop the operation.
    pub stopped: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SubscriptionRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<ThreadId>")]
    pub thread: ThreadId,
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
}

/// One local signal about a principal, with what it rests on (§13.3). It grants and removes no
/// right, and no score is made of it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ReputationInput {
    #[schemars(with = "Via<PrincipalId>")]
    pub subject: PrincipalId,
    /// Who observed it. Only observations that reached this endpoint are represented.
    #[schemars(with = "Via<PrincipalId>")]
    pub observer_principal: PrincipalId,
    /// The device whose endpoint observed it.
    #[schemars(with = "Via<DeviceId>")]
    pub observer: DeviceId,
    #[schemars(with = "Via<MessageRef>")]
    pub evidence: MessageRef,
    pub observation: ReputationObservation,
    #[schemars(with = "Via<Timestamp>")]
    pub observed_at: Timestamp,
    /// Starts at 1000 with evidence or 500 for an attestation alone. Halves every thirty days.
    pub weight_permille: u16,
    /// Without its evidence a signal counts only as its observer's word.
    pub evidence_available: bool,
    /// The observer reports an answer. Only its intended readers get the response reference.
    pub answered: bool,
    #[schemars(with = "Option<Via<MessageRef>>")]
    pub response: Option<MessageRef>,
}
/// The event a signal was derived from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ReputationObservation {
    Bounce,
    DefectReport,
    Quarantine,
    VerifiedReport,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReputationResponseRequest {
    #[schemars(with = "Via<MessageRef>")]
    pub evidence: MessageRef,
    pub response: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HandleIssueRequest {
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    pub handle: String,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HandleRenameRequest {
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    pub from: String,
    pub to: String,
    #[schemars(with = "Option<Via<Timestamp>>")]
    pub forward_until: Option<Timestamp>,
    /// Controller approval of this exact rename, including the deadline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<super::Rce<rtk_proto::ControllerSignature>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ShortenerInput {
    pub origin: String,
    #[schemars(with = "Via<SecretHandleId>")]
    pub credential: SecretHandleId,
    pub max_visits: u64,
    pub tags: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct EvidenceResult {
    /// Native evidence owner model, including exact build/configuration and uncovered cases.
    #[schemars(with = "Via<rtk_labels::EvidenceManifest>")]
    pub manifest: rtk_labels::EvidenceManifest,
    /// Derived separately from the signed manifest for the daemon's selected hosts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extension_runtimes: Vec<ExtensionRuntimeEvidence>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ExtensionRuntimeEvidence {
    pub capability: String,
    pub runtime: String,
    pub evidence: String,
}

/// §25 F4. Sign at either endpoint, verify the two signatures, or publish at the old issuer.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SuccessorAction {
    Prepare,
    Sign,
    Verify,
    Publish,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SuccessorRequest {
    pub action: SuccessorAction,
    pub from: String,
    #[schemars(with = "Via<PrincipalId>")]
    pub from_principal: PrincipalId,
    pub to: String,
    #[schemars(with = "Via<PrincipalId>")]
    pub to_principal: PrincipalId,
    #[schemars(with = "Via<Timestamp>")]
    pub expiry: Timestamp,
    #[schemars(with = "Option<Via<Timestamp>>")]
    pub forward_until: Option<Timestamp>,
    pub proof: Option<super::Rce<rtk_identity::SignedSuccessorAttestation>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SuccessorView {
    pub request: SuccessorRequest,
    pub verified: bool,
    pub statement: String,
}
