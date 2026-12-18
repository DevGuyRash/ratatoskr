use super::intent::hex32;
use super::*;
use crate::schema::Via;
use rtk_types::*;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Create an authorized link; secrets and generated credentials are delivered separately.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LinkCreateRequest {
    /// Caller-private passphrase handoff for L2: the inner factor of the box, never a URL query
    /// or a JSON value. It never leaves the caller's staging namespace and this endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase_transfer: Option<TransferId>,
    /// How many deposits a drop box (`verb = post`) takes: its quota (§13.5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uses: Option<u32>,
    pub shortener: Option<ShortenerInput>,
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<LinkLevel>")]
    pub level: LinkLevel,
    #[schemars(with = "Via<rtk_policy::LinkVerb>")]
    pub verb: rtk_policy::LinkVerb,
    #[schemars(with = "Via<rtk_policy::RetrievalMode>")]
    pub mode: rtk_policy::RetrievalMode,
    #[schemars(with = "Vec<Via<MessageRef>>")]
    pub messages: Vec<MessageRef>,
    #[schemars(with = "Via<Timestamp>")]
    pub expiry: Timestamp,
    #[schemars(with = "Vec<Via<rtk_policy::Right>>")]
    pub rights: Vec<rtk_policy::Right>,
    #[schemars(with = "Option<Via<PrincipalId>>")]
    pub gateway: Option<PrincipalId>,
    #[schemars(with = "Option<Via<ProposalId>>")]
    pub approval: Option<ProposalId>,
}

/// Address a link by its public non-credential ID.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LinkRequest {
    #[schemars(with = "Via<LinkId>")]
    pub link: LinkId,
}

/// Open by public ID with an existing local grant reference, never a credential in a URL.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LinkOpenRequest {
    /// Caller-private handoff of the link's holder factor (its URL with the key in the
    /// fragment), for a link this endpoint did not create.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_transfer: Option<TransferId>,
    /// Caller-private passphrase handoff for an L2 box.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase_transfer: Option<TransferId>,
    #[schemars(with = "Via<LinkId>")]
    pub link: LinkId,
    #[schemars(
        description = "Canonical RCE artifact: CapabilityRef. Signatures and authority are verified by the executor."
    )]
    pub capability_ref: Option<Rce<rtk_proto::CapabilityRef>>,
}

/// Deposit ciphertext in a drop box with scoped send idempotency.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LinkPostRequest {
    /// Caller-private handoff of the drop box's URL with its key fragment, for a box this
    /// endpoint has not opened yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_transfer: Option<TransferId>,
    /// Caller-private passphrase handoff for an L2 drop box.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase_transfer: Option<TransferId>,
    #[schemars(with = "Via<LinkId>")]
    pub link: LinkId,
    #[serde(with = "base64_bytes")]
    #[schemars(schema_with = "base64_bytes::schema")]
    pub ciphertext: Vec<u8>,
    #[schemars(with = "Via<RequestId>")]
    pub idempotency_key: RequestId,
}

/// Public link metadata. Key fragments and bearer credentials never enter this serializable type.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct LinkView {
    /// The creator's private handoff of the shareable URL with its key fragment, available
    /// only in the caller's own staging namespace and only in the reply to the creation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_transfer: Option<TransferId>,
    /// The exact size in bytes of that handoff, which a transfer read must be given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_size: Option<u32>,
    #[schemars(with = "Via<LinkId>")]
    pub link: LinkId,
    #[schemars(with = "Via<LinkLevel>")]
    pub level: LinkLevel,
    #[schemars(with = "Via<rtk_policy::LinkVerb>")]
    pub verb: rtk_policy::LinkVerb,
    #[schemars(with = "Via<rtk_policy::RetrievalMode>")]
    pub mode: rtk_policy::RetrievalMode,
    pub public_url: String,
    #[schemars(with = "Via<Timestamp>")]
    pub expiry: Timestamp,
    #[schemars(with = "Option<Via<ProposalId>>")]
    pub credential_proposal: Option<ProposalId>,
    pub revoked: bool,
}

/// An authenticated paste built from a transient space and snapshot link.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PasteRequest {
    /// Caller-private passphrase handoff: with it the paste is an L2 link.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase_transfer: Option<TransferId>,
    pub content: AttachmentInput,
    pub once: bool,
    #[schemars(with = "Via<Timestamp>")]
    pub expiry: Timestamp,
    #[schemars(with = "Option<Via<ProposalId>>")]
    pub passphrase_proposal: Option<ProposalId>,
}

/// Where the creator read an imported value. No file name or content travels on this API.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SecretInputSource {
    #[default]
    Stdin,
    Terminal,
    File,
}

impl SecretInputSource {
    fn is_stdin(&self) -> bool {
        *self == Self::Stdin
    }
}

/// Prepare direct custodian ingestion using the canonical metadata; the API cannot carry a value.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretPutRequest {
    #[serde(default, skip_serializing_if = "SecretInputSource::is_stdin")]
    pub source: SecretInputSource,
    pub metadata: SecretMetadataInput,
}

/// Custodian handoff only. Completed means the plan exists, not that the value has been ingested.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SecretIngestPlan {
    pub custodian_socket: String,
    #[schemars(with = "Via<RequestId>")]
    pub request: RequestId,
    #[schemars(with = "Option<Via<ProposalId>>")]
    pub proposal: Option<ProposalId>,
}

/// The canonical non-secret handle, never its envelope or value.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SecretView {
    #[schemars(
        description = "Canonical RCE artifact: SecretHandle. Signatures and authority are verified by the executor."
    )]
    pub handle: Rce<SecretHandle>,
}

/// Invoke one named adapter operation by handle; policy refuses raw cryptographic oracles.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretUseRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<RequestId>")]
    pub request: RequestId,
    #[schemars(with = "Via<SecretHandleId>")]
    pub handle: SecretHandleId,
    pub use_name: String,
    pub args: serde_json::Value,
    #[schemars(with = "Via<Timestamp>")]
    pub deadline: Timestamp,
}

/// Projected adapter output and accounted use class; values stay at the custodian.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SecretUseResult {
    #[schemars(with = "Via<SecretHandleId>")]
    pub handle: SecretHandleId,
    pub output: serde_json::Value,
    #[schemars(with = "Via<UseClass>")]
    pub use_class: UseClass,
    #[schemars(with = "Option<Via<AttemptId>>")]
    pub attempt: Option<AttemptId>,
    pub reveal_equivalent: bool,
}

/// Canonical relay request with recipient, narrowing and request ID.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretRelayRequest {
    pub relay: RelayInput,
}

/// Canonical sequenced-budget reservation request.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretReserveRequest {
    #[schemars(with = "Via<rtk_proto::ReserveRequest>")]
    pub reservation: rtk_proto::ReserveRequest,
}

/// Replace public policy metadata using a signed controller decision.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretPolicyRequest {
    #[schemars(with = "Via<SecretHandleId>")]
    pub handle: SecretHandleId,
    #[schemars(
        description = "Canonical RCE artifact: SignedControllerStatement. Signatures and authority are verified by the executor."
    )]
    pub statement: Rce<rtk_proto::SignedControllerStatement>,
}

/// Propose a separated reveal to the confirming device's ephemeral key. The result is a ceremony
/// proposal and, once that device confirmed it, the value sealed to that key: never JSON secret
/// material, and nothing the caller can open.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretRevealRequest {
    #[schemars(with = "Via<SecretHandleId>")]
    pub handle: SecretHandleId,
    #[schemars(with = "Via<PrincipalId>")]
    pub recipient: PrincipalId,
    /// The X25519 public key the confirming device generated for this reveal, as lowercase hex.
    #[serde(with = "hex32")]
    #[schemars(schema_with = "hex32::schema")]
    pub reveal_key: [u8; 32],
}

/// The reveal proposal and, after its ceremony, the value sealed to the confirming device's
/// reveal key: an envelope only that device can open.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SecretRevealView {
    #[schemars(
        description = "Canonical RCE artifact: Proposal. Signatures and authority are verified by the executor."
    )]
    pub proposal: Rce<rtk_proto::Proposal>,
    #[schemars(
        description = "Canonical RCE artifact: SecretEnvelope sealed to reveal_key for the confirming device; absent until that device confirmed the reveal."
    )]
    pub sealed: Option<Rce<rtk_proto::SecretEnvelope>>,
}

/// Register a specific webhook kind with its declared policy and effect scope.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WebhookRegisterRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    pub kind: WebhookKind,
    pub sink_url: Option<String>,
    #[schemars(with = "Option<Via<DeviceId>>")]
    pub device: Option<DeviceId>,
    pub selector: Option<String>,
    #[schemars(with = "Option<Via<Timestamp>>")]
    pub expiry: Option<Timestamp>,
    pub scope: ExternalEffectScope,
    pub stance: WebhookStance,
    pub signing: WebhookSigning,
    pub ingest: Option<IngestProfile>,
    #[schemars(with = "Option<Via<ProposalId>>")]
    pub approval: Option<ProposalId>,
    pub age_recipient: Option<String>,
}

/// Published verifier profile reference and custodian-held signing secret handle.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IngestProfile {
    #[schemars(with = "Via<CapabilityId>")]
    pub profile: CapabilityId,
    pub placement: IngestPlacement,
    #[schemars(with = "Option<Via<SecretHandleId>>")]
    pub verification_handle: Option<SecretHandleId>,
    pub domain: String,
}

/// Public registration state, without signing secrets.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct WebhookView {
    #[schemars(with = "Via<RegistrationId>")]
    pub registration: RegistrationId,
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    pub kind: WebhookKind,
    pub sink_url: Option<String>,
    #[schemars(with = "Via<Generation>")]
    pub generation: Generation,
    pub state: WebhookState,
    /// Only the device that registered the transport receives the origin proof.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge: Option<WebhookChallenge>,
    /// Operator-approved private origin, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internal_exception: Option<String>,
    pub scope: ExternalEffectScope,
    pub stance: WebhookStance,
}

/// Serve the signed token verbatim at the HTTPS well-known URL (§17.3).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct WebhookChallenge {
    pub url: String,
    pub token: String,
}

/// Deliberate redrive rechecks authority and burn; never an automatic retry.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WebhookRedriveRequest {
    #[schemars(with = "Via<RegistrationId>")]
    pub registration: RegistrationId,
    #[schemars(with = "Via<MessageRef>")]
    pub message: MessageRef,
}

/// Rotate by existing secret handle or public key reference, never by secret value.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WebhookRotateRequest {
    #[schemars(with = "Via<RegistrationId>")]
    pub registration: RegistrationId,
    #[schemars(with = "Option<Via<SecretHandleId>>")]
    pub signing_handle: Option<SecretHandleId>,
    pub key: Option<WebhookPublicKey>,
}

/// Public verification material for §17.3's asymmetric webhook signing mode.
/// Compat-HMAC rotations use `signing_handle`, never shared key bytes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "algorithm", rename_all = "kebab-case", deny_unknown_fields)]
pub enum WebhookPublicKey {
    Ed25519 {
        #[serde(with = "hex32")]
        #[schemars(schema_with = "hex32::schema")]
        hex: [u8; 32],
    },
}

/// Attach a declared bridge; authors still need their own opt-in.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BridgeAttachRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    pub platform: Platform,
    #[schemars(with = "Via<rtk_proto::BridgeMode>")]
    pub mode: rtk_proto::BridgeMode,
    pub operator: String,
    pub infrastructure: String,
    #[schemars(with = "Via<E3Stance>")]
    pub stance: E3Stance,
    #[schemars(with = "Option<Via<ProposalId>>")]
    pub approval: Option<ProposalId>,
    /// For relay-sealed mail, the caller's armored OpenPGP certificate. The bridge encrypts only
    /// to the key the caller's live mail-encryption binding names in it (PRD §4.11, §17.6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 1048576))]
    pub relay_certificate: Option<String>,
}

/// A declared bridge attachment and its operator exposure.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct BridgeView {
    #[schemars(with = "Via<RegistrationId>")]
    pub registration: RegistrationId,
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    pub platform: Platform,
    #[schemars(with = "Via<rtk_proto::BridgeMode>")]
    pub mode: rtk_proto::BridgeMode,
    pub operator: String,
    pub infrastructure: String,
}

/// Prepare the two-sided platform-account-linking ceremony.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BridgeLinkRequest {
    #[schemars(with = "Via<RegistrationId>")]
    pub registration: RegistrationId,
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    pub platform_account: String,
    /// Second phase: the proposal the first phase returned. Absent in the first phase, which
    /// asks the bridge to post a one-time code to the platform account.
    #[schemars(with = "Option<Via<ProposalId>>")]
    pub proposal: Option<ProposalId>,
    /// Second phase: the one-time code the platform account received.
    pub code: Option<String>,
    /// Second phase: the confirmation an enrolled device signed over the rendered proposal.
    #[schemars(
        description = "Canonical RCE artifact: Signed<CeremonyConfirmation>. Verified against the principal's enrolled devices."
    )]
    pub confirmation: Option<Rce<rtk_proto::Signed<rtk_proto::CeremonyConfirmation>>>,
}

/// Register the caller's own fixed-schema notices; mention/reply are explicit opt-ins.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NotifyAddRequest {
    pub platform: Platform,
    pub destinations: Vec<NotifySpace>,
    pub mentions: bool,
    pub replies: bool,
    pub sender_alias: bool,
    pub choice: DigestChoice,
    pub cadence: DigestCadence,
    #[schemars(with = "Option<Via<SecretHandleId>>")]
    pub credential: Option<SecretHandleId>,
    /// Where the platform delivers the caller's notices: a mailbox address, a channel or user
    /// ID, an issue number or a phone number, in the platform's own syntax. The caller's own
    /// choice; never taken from a message.
    #[schemars(length(min = 1, max = 256))]
    pub target: String,
}

/// A recipient-chosen local alias; never another principal's display name.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct NotifySpace {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[serde(deserialize_with = "space_alias")]
    #[schemars(length(max = 32))]
    pub space_alias: String,
}

/// Own notification registration and its visible space destinations.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct NotifyView {
    #[schemars(with = "Via<RegistrationId>")]
    pub registration: RegistrationId,
    pub platform: Platform,
    pub destinations: Vec<NotifySpace>,
    pub mentions: bool,
    pub replies: bool,
    pub sender_alias: bool,
    pub cadence: DigestCadence,
}

/// Start the reference gateway only with an explicit operator/infrastructure declaration.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GatewayRequest {
    pub operator: String,
    pub infrastructure: String,
    /// Registered custodian device; authenticated connection details come from daemon configuration.
    #[schemars(with = "Via<DeviceId>")]
    pub custodian: DeviceId,
    /// Explicit IP address and port for the gateway listener.
    pub listen: std::net::SocketAddr,
}

/// Public gateway declaration and delegates, never their credentials.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct GatewayView {
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    pub operator: String,
    pub infrastructure: String,
    #[schemars(with = "Vec<Via<PrincipalId>>")]
    pub delegates: Vec<PrincipalId>,
}

/// Create a scoped delegate with explicit class; credentials use a separate handoff.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DelegateCreateRequest {
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    #[schemars(with = "Via<DelegateClass>")]
    pub class: DelegateClass,
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Vec<Via<rtk_policy::Right>>")]
    pub rights: Vec<rtk_policy::Right>,
    #[schemars(with = "Via<Timestamp>")]
    pub expiry: Timestamp,
}

/// Public delegate scope and the ceremony/credential handoff reference.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DelegateView {
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    #[schemars(with = "Via<DelegateClass>")]
    pub class: DelegateClass,
    #[schemars(with = "Via<ProposalId>")]
    pub credential_proposal: ProposalId,
}

/// Start a call in a space; production availability is governed by call.sframe.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CallStartRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<ThreadId>")]
    pub thread: ThreadId,
    pub hidden_speaking: bool,
}

/// The call announcement identifies the call without duplicating a tier-3 CallId.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CallRequest {
    #[schemars(with = "Via<MessageRef>")]
    pub announcement: MessageRef,
}

/// Public call state, not media keys.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CallView {
    #[schemars(with = "Via<MessageRef>")]
    pub announcement: MessageRef,
    #[schemars(with = "Vec<Via<DeviceId>>")]
    pub participants: Vec<DeviceId>,
    pub active: bool,
    pub hidden_speaking: bool,
    /// Media evidence status. Without the §22.4 review record, surfaces must display
    /// "unproven in this build"; completing a call never upgrades this assurance.
    #[serde(with = "call_assurance")]
    #[schemars(schema_with = "call_assurance::schema")]
    pub assurance: EvidenceStatus,
}

mod call_assurance {
    use rtk_types::EvidenceStatus;
    use serde::{Deserialize, Serialize};

    const ALLOWED: [EvidenceStatus; 6] = [
        EvidenceStatus::Unimplemented,
        EvidenceStatus::ImplementedUnproven,
        EvidenceStatus::Unreviewed,
        EvidenceStatus::Rehearsed,
        EvidenceStatus::ImplementationTested,
        EvidenceStatus::InteropTested,
    ];

    pub fn serialize<S: serde::Serializer>(
        value: &EvidenceStatus,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        if !ALLOWED.contains(value) {
            return Err(serde::ser::Error::custom(
                "call media is unproven in this build",
            ));
        }
        value.serialize(s)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<EvidenceStatus, D::Error> {
        let value = EvidenceStatus::deserialize(d)?;
        if !ALLOWED.contains(&value) {
            return Err(serde::de::Error::custom(
                "call media is unproven in this build",
            ));
        }
        Ok(value)
    }
    pub fn schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({"type":"string","enum":ALLOWED})
    }
}

/// Authorized participant moderation; no caller-provided authority proof booleans.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CallControlRequest {
    #[schemars(with = "Via<MessageRef>")]
    pub announcement: MessageRef,
    #[schemars(with = "Via<DeviceId>")]
    pub device: DeviceId,
    pub muted: bool,
}

/// Propose recording/transcription as declared plaintext reception.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CallRecordRequest {
    #[schemars(with = "Via<MessageRef>")]
    pub announcement: MessageRef,
    #[schemars(with = "Via<PrincipalId>")]
    pub recorder: PrincipalId,
    pub transcribe: bool,
    #[schemars(with = "Option<Via<ProposalId>>")]
    pub approval: Option<ProposalId>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum WebhookKind {
    MemberDelivery,
    Ping,
    Egress,
    Ingest,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ExternalEffectScope {
    Notify,
    Page,
    Deploy,
    Billing,
    Unknown,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum WebhookSigning {
    Ed25519,
    CompatHmac,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum IngestPlacement {
    I1,
    I2,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum DigestChoice {
    EveryMessage,
    MentionsAndReplies,
    Summary,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum DigestCadence {
    Immediate,
    Hourly,
    Daily,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "class", rename_all = "kebab-case")]
pub enum WebhookStance {
    E3AtMostOnce,
    DuplicateTolerant,
    E2 {
        outcome_lookup_url: String,
        #[schemars(with = "Via<DurationMs>")]
        idempotency_window: DurationMs,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Platform {
    Email,
    Slack,
    Github,
    Discord,
    Sms,
    Teams,
    Matrix,
    Telegram,
    Voice,
}
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum WebhookState {
    Proposed,
    PendingChallenge,
    Verified,
    Lapsed,
    Removed,
}
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub enum SecretMode {
    #[serde(rename = "S1")]
    Carry,
    #[serde(rename = "S2-bound")]
    Bound,
    #[serde(rename = "S2-contained")]
    Contained,
    #[serde(rename = "S3")]
    Readable,
}
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SecretBudgetMode {
    None,
    Partitioned,
    Sequenced,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RegistrationKind {
    Link(#[schemars(with = "Via<rtk_policy::LinkVerb>")] rtk_policy::LinkVerb),
    Webhook(WebhookKind),
    Bridge,
    Notify,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RegistrationMode {
    Link(#[schemars(with = "Via<rtk_policy::RetrievalMode>")] rtk_policy::RetrievalMode),
    Bridge(#[schemars(with = "Via<rtk_proto::BridgeMode>")] rtk_proto::BridgeMode),
    Webhook(WebhookStance),
    Notify(DigestCadence),
}
fn space_alias<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let text = String::deserialize(d)?;
    if text.chars().count() <= 32 {
        Ok(text)
    } else {
        Err(serde::de::Error::custom(
            "space alias exceeds 32 characters",
        ))
    }
}
