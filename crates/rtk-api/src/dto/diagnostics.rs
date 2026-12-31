use super::intent::hex32;
use super::*;
use crate::schema::Via;
use rtk_types::*;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Read-only explanation of an authorized target.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExplainRequest {
    pub target: ExplainTarget,
    pub diagram: bool,
}

/// Authorized trace and optional locally rendered Mermaid source; never a secret value.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ExplainResult {
    /// Observations missing from this answer. Empty histories do not establish absence.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unknown: Vec<String>,
    pub target: ExplainTarget,
    /// Kind-specific, authorized metadata from the explain composer; never sealed content,
    /// unpublished consent, capability tokens, private keys or secret values.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<serde_json::Value>,
    pub lifecycle: Vec<TraceStep>,
    pub wake: Option<WakeTrace>,
    /// What each device reported about the message (PRD §9.2). No receipt implies another.
    pub receipts: Vec<ReceiptTrace>,
    pub denials: Vec<DenialTrace>,
    pub budgets: Vec<BudgetTrace>,
    #[serde(deserialize_with = "attempt_traces")]
    pub attempts: Vec<AttemptTrace>,
    #[schemars(
        description = "Canonical RCE artifact: OutcomeRecord. Signatures and authority are verified by the executor."
    )]
    pub outcomes: Vec<Rce<rtk_proto::OutcomeRecord>>,
    #[schemars(
        description = "Canonical RCE artifact: JournalHead. Signatures and authority are verified by the executor."
    )]
    pub authority: Vec<Rce<rtk_proto::JournalHead>>,
    #[schemars(
        description = "Canonical RCE artifact: Signed<Tombstone>. Signatures and burn authorization are verified by the executor."
    )]
    pub burns: Vec<Rce<rtk_proto::Signed<rtk_proto::Tombstone>>>,
    pub delegations: Vec<DelegationTrace>,
    #[schemars(with = "Option<Via<Generation>>")]
    pub generation: Option<Generation>,
    #[schemars(with = "Option<Via<Generation>>")]
    pub role_version: Option<Generation>,
    pub registration: Option<RegistrationTrace>,
    pub secret: Option<SecretTrace>,
    pub controller: Option<ControllerTrace>,
    pub revocation: Option<RevocationTrace>,
    pub key: Option<KeyView>,
    pub bounds: Vec<UnavailableGuarantee>,
    pub mermaid: Option<String>,
}

/// Observed lifecycle stage and timestamp, not an inferred success.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct TraceStep {
    pub stage: TraceStage,
    #[schemars(with = "Via<Timestamp>")]
    pub at: Timestamp,
    #[schemars(with = "Option<Via<Outcome>>")]
    pub outcome: Option<Outcome>,
}

/// One device's receipt: what it observed, through which wake tier, and no more than that.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ReceiptTrace {
    /// The receipt kind as PRD §9.2 names it.
    pub kind: String,
    #[schemars(with = "Via<DeviceId>")]
    pub device: DeviceId,
    #[schemars(with = "Option<Via<WakeTier>>")]
    pub tier: Option<WakeTier>,
    #[schemars(with = "Via<Timestamp>")]
    pub at: Timestamp,
    /// What the receipt establishes.
    pub meaning: String,
}

/// Requested and granted wake are never conflated.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct WakeTrace {
    #[schemars(with = "Via<WakeLevel>")]
    pub requested: WakeLevel,
    #[schemars(with = "Via<WakeLevel>")]
    pub granted: WakeLevel,
    /// For the caller's own message, the reason for a lower wake. A reduction on any device
    /// is reported even if another device admitted the wake (§11.2).
    #[serde(default)]
    #[schemars(with = "Option<Via<Outcome>>")]
    pub outcome: Option<Outcome>,
    #[schemars(with = "Option<Via<WakeTier>>")]
    pub tier: Option<WakeTier>,
}

/// Reason is present only when the underlying consent rule permits disclosure.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DenialTrace {
    #[schemars(with = "Via<Outcome>")]
    pub outcome: Outcome,
    pub published_reason: Option<String>,
    /// Backoff for further work when the accepted wake had to wait for activation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<DurationMs>>")]
    pub retry_after: Option<DurationMs>,
    /// Who answers for it, where that is not this device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meaning: Option<String>,
}

/// Reserved and settled budget accounting.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct BudgetTrace {
    /// Scope of enforcement. A sequencer debit alone says nothing about external spend.
    pub assurance: String,
    pub credentials: String,
    pub disputed: Option<u64>,
    #[schemars(with = "Via<RequestId>")]
    pub request: RequestId,
    pub reserved: u64,
    pub settled: Option<u64>,
    pub unit: String,
}

/// Registration lifecycle and observed disclosure detail.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RegistrationTrace {
    #[schemars(with = "Option<Via<LinkLevel>>")]
    pub level: Option<LinkLevel>,
    pub kind: Option<RegistrationKind>,
    pub mode: Option<RegistrationMode>,
    pub declaration: String,
    pub deliveries: Vec<TraceStep>,
    pub notices: Vec<TraceStep>,
    pub redemptions: u64,
    pub fetches: u64,
    pub coarse_ip_classes: Vec<String>,
    pub revoked: bool,
}

/// Secret explanation is metadata only, including uses, relays, creation and echo records.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SecretTrace {
    #[schemars(
        description = "Canonical RCE artifact: SecretHandle. Signatures and authority are verified by the executor."
    )]
    pub handle: Rce<SecretHandle>,
    pub mode: SecretMode,
    pub budget_mode: SecretBudgetMode,
    pub spending: u64,
    /// Human-readable policy clauses rendered by the evaluator; never token or secret bytes.
    pub policy: String,
    pub uses: Vec<SecretUseTrace>,
    #[schemars(with = "Vec<Via<PrincipalId>>")]
    pub relays: Vec<PrincipalId>,
    #[schemars(with = "Via<rtk_proto::IngestOrigin>")]
    pub creation_path: rtk_proto::IngestOrigin,
    pub echo_records: Vec<SecretEchoTrace>,
}

/// The value or an encoding of it came back from a use and was withheld; never its bytes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SecretEchoTrace {
    #[schemars(with = "Via<Timestamp>")]
    pub at: Timestamp,
    #[schemars(with = "Option<Via<AttemptId>>")]
    pub attempt: Option<AttemptId>,
}

/// Accounted handle use without request/response secret bytes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SecretUseTrace {
    #[schemars(with = "Option<Via<AttemptId>>")]
    pub attempt: Option<AttemptId>,
    #[schemars(with = "Via<UseClass>")]
    pub use_class: UseClass,
    #[schemars(with = "Via<Timestamp>")]
    pub at: Timestamp,
    #[schemars(with = "Option<Via<Outcome>>")]
    pub outcome: Option<Outcome>,
}

/// Canonical public controller set plus pending changes, vetoes and suspect ranges.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ControllerTrace {
    #[schemars(
        description = "Canonical RCE artifact: ControllerSet. Signatures and authority are verified by the executor."
    )]
    pub controller_set: Rce<rtk_proto::ControllerSet>,
    #[schemars(with = "Vec<Via<ProposalId>>")]
    pub pending: Vec<ProposalId>,
    /// Consent changes in force whose text this device cannot read yet.
    #[serde(default)]
    #[schemars(with = "Vec<Via<ProposalId>>")]
    pub unread_consent: Vec<ProposalId>,
    #[schemars(
        description = "Canonical RCE artifact: SignedControllerStatement. Signatures and authority are verified by the executor."
    )]
    pub vetoes: Vec<Rce<rtk_proto::SignedControllerStatement>>,
    pub suspect_ranges: Vec<SuspectRange>,
}

/// A declared suspect interval for a controller key.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SuspectRange {
    pub key: ControllerKeyId,
    #[schemars(with = "Via<Timestamp>")]
    pub start: Timestamp,
    #[schemars(with = "Option<Via<Timestamp>>")]
    pub end: Option<Timestamp>,
}

/// Name the bound or condition behind each unavailable guarantee.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct UnavailableGuarantee {
    #[schemars(with = "Via<CapabilityId>")]
    pub capability: CapabilityId,
    #[schemars(with = "Option<Via<Param>>")]
    pub parameter: Option<Param>,
    pub condition: String,
    #[schemars(with = "Via<Outcome>")]
    pub outcome: Outcome,
}

/// Full arguments of a proposed action; the daemon evaluates them without executing it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PreflightRequest {
    pub action: PreflightAction,
    pub cached_only: bool,
}

/// Advisory, side-effect-free assessment of a named snapshot.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PreflightResult {
    /// The maximum covered by a proposed monetary reservation, in ledger units (§14.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reservation_maximum: Option<u64>,
    /// In the proposed action's space, by guarantee and condition. Null means unobserved.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub conditions: rtk_labels::guarantees::GuaranteeStates,
    /// Observations missing from this answer. Empty histories do not establish absence.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unknown: Vec<String>,
    pub snapshot: PolicySnapshotId,
    pub cached_only: bool,
    pub advisory: bool,
    #[schemars(with = "Via<ConfidentialityLabel>")]
    pub label: ConfidentialityLabel,
    pub open_paths: Vec<String>,
    pub label_history: Vec<LabelHistoryEntry>,
    pub destinations: Vec<String>,
    pub recipients: Vec<RecipientPrediction>,
    #[schemars(with = "Vec<Via<Outcome>>")]
    pub burn_conflicts: Vec<Outcome>,
    pub registration: Option<RegistrationPrediction>,
    pub secrets: Vec<SecretPrediction>,
    /// The most uses all recipients' custodians together allow in the longest window: the sum of
    /// their rates (§7.11). Null when a use has no rate or it is not a secret's preview.
    pub aggregate_rate: Option<super::SecretUseRate>,
    #[schemars(with = "Via<EffectClass>")]
    /// Operation class. Check `unavailable` for store.e1 before relying on E1 durability.
    pub effect: EffectClass,
    pub approval_required: bool,
    pub ceremony_required: bool,
    pub unavailable: Vec<UnavailableGuarantee>,
    /// The andons in force in the action's space (§14.5), which consent does not lift.
    pub andons: Vec<AndonView>,
    /// What an absent member can lose with the selected preset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub absence_warning: Option<String>,
    /// Editable creation request with the effective template policy and resolved defaults (§6.15).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space_creation: Option<SpaceCreateRequest>,
    /// Full resulting template policy, previewed without creating a space.
    #[serde(serialize_with = "super::messaging::visible_policy")]
    #[schemars(with = "Option<Via<rtk_policy::TemplatePolicy>>")]
    pub template_policy: Option<rtk_policy::TemplatePolicy>,
}

/// An earned label at a known sequenced point.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct LabelHistoryEntry {
    #[schemars(with = "Via<Seq>")]
    pub seq: Seq,
    #[schemars(with = "Via<ConfidentialityLabel>")]
    pub label: ConfidentialityLabel,
    /// What this range was encrypted under. A later change does not protect it any better.
    #[serde(default)]
    pub profile: super::CryptoProfile,
    pub reasons: Vec<String>,
}

/// Unpublished consent produces unknown; no hidden-rule reason is exposed.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RecipientPrediction {
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    pub reached: Prediction,
    pub flagged: Prediction,
    #[schemars(with = "Option<Via<WakeLevel>>")]
    pub wake: Option<WakeLevel>,
    #[schemars(with = "Option<Via<Outcome>>")]
    pub outcome: Option<Outcome>,
}

/// Disclosure and author opt-in effects of a proposed registration.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RegistrationPrediction {
    #[schemars(with = "Option<Via<LinkLevel>>")]
    pub level: Option<LinkLevel>,
    pub kind: Option<RegistrationKind>,
    pub mode: Option<RegistrationMode>,
    #[schemars(with = "Vec<Via<PrincipalId>>")]
    pub readers: Vec<PrincipalId>,
    pub disclosure: String,
    #[schemars(with = "Vec<Via<PrincipalId>>")]
    pub withheld_authors: Vec<PrincipalId>,
    pub forbidding_rule: Option<String>,
}

/// Recipient-specific use mode and refusal, never a value.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SecretPrediction {
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    pub mode: SecretMode,
    #[schemars(with = "Option<Via<UseClass>>")]
    pub use_class: Option<UseClass>,
    pub reveal_equivalent: bool,
    #[schemars(with = "Option<Via<Outcome>>")]
    pub outcome: Option<Outcome>,
    /// What the creator can do instead where this recipient can't be given a secret to use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alternative: Option<String>,
}

/// The three distinct revocation consequences required by §4.7 and §21.1.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RevocationTrace {
    pub stopped_immediately: Vec<String>,
    #[schemars(with = "Option<Via<Timestamp>>")]
    pub outstanding_tokens_until: Option<Timestamp>,
    /// Authority still usable during the outstanding-token window.
    pub stops_at_expiry: Vec<String>,
    /// Approvals, reveals and effects already acted on in a compromised-since range.
    pub suspect_range_actions: Vec<String>,
    pub readable_epochs: Vec<EpochExposure>,
    #[schemars(with = "Vec<Via<SecretHandleId>>")]
    pub custodian_held_secrets: Vec<SecretHandleId>,
    #[schemars(with = "Vec<Via<SecretHandleId>>")]
    pub contained_use_secrets: Vec<SecretHandleId>,
    pub disclosures: Vec<LedgerId>,
    pub advice: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct EpochExposure {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    pub epochs: Vec<u64>,
}

/// Digest of the authenticated policy snapshot used by an evaluator, not a timestamp.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct PolicySnapshotId(
    #[serde(with = "hex32")]
    #[schemars(schema_with = "hex32::schema")]
    pub [u8; 32],
);
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Prediction {
    Yes,
    No,
    Unknown,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum TraceStage {
    Accepted,
    Sequenced,
    Delivered,
    Validated,
    Dispatched,
    Injected,
    Acknowledged,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", content = "id", rename_all = "kebab-case")]
pub enum ExplainTarget {
    /// Local ledger, encoded as in budget.get.
    Budget(Rce<rtk_delivery::BudgetId>),
    Request(#[schemars(with = "Via<RequestId>")] RequestId),
    Message(#[schemars(with = "Via<MessageRef>")] MessageRef),
    Wake(#[schemars(with = "Via<MessageRef>")] MessageRef),
    Revocation(RevocationId),
    Device(#[schemars(with = "Via<DeviceId>")] DeviceId),
    Controller(#[schemars(with = "Via<PrincipalId>")] PrincipalId),
    Key(ControllerKeyId),
    Link(#[schemars(with = "Via<LinkId>")] LinkId),
    Webhook(#[schemars(with = "Via<RegistrationId>")] RegistrationId),
    Bridge(#[schemars(with = "Via<RegistrationId>")] RegistrationId),
    Notify(#[schemars(with = "Via<RegistrationId>")] RegistrationId),
    Secret(#[schemars(with = "Via<SecretHandleId>")] SecretHandleId),
    /// Continue the local secret history at this inclusive ledger sequence.
    SecretLedger {
        #[schemars(with = "Via<SecretHandleId>")]
        handle: SecretHandleId,
        after: u64,
    },
    #[schemars(
        description = "Canonical RCE artifact: Locator. Signatures and authority are verified by the executor."
    )]
    Locator(Rce<rtk_proto::Locator>),
    JoinRequest(#[schemars(with = "Via<RequestId>")] RequestId),
    Consent(#[schemars(with = "Via<PrincipalId>")] PrincipalId),
    Disclosure(LedgerId),
    Bound(#[schemars(with = "Via<Param>")] Param),
}
/// Reuses the exact execution DTO. No second preflight argument grammar exists.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
#[serde(tag = "operation", content = "arguments", deny_unknown_fields)]
pub enum PreflightAction {
    // Only the Reserve command is a spend.
    #[serde(rename = "budget.apply")]
    Budget(BudgetRequest),
    #[serde(rename = "message.send")]
    Send(MessageSendRequest),
    #[serde(rename = "link.create")]
    Link(LinkCreateRequest),
    #[serde(rename = "webhook.register")]
    Webhook(WebhookRegisterRequest),
    #[serde(rename = "bridge.attach")]
    Bridge(BridgeAttachRequest),
    #[serde(rename = "notify.add")]
    Notify(NotifyAddRequest),
    #[serde(rename = "secret.put")]
    Secret(SecretPutRequest),
    #[serde(rename = "secret.use")]
    SecretUse(SecretUseRequest),
    #[serde(rename = "space.create")]
    Space(SpaceCreateRequest),
    #[serde(rename = "template.apply")]
    Template(TemplateApplyRequest),
    #[serde(rename = "request.submit")]
    Request(RequestSubmitRequest),
}

impl<'de> Deserialize<'de> for PreflightAction {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use crate::{OperationId, registry::RequestEnvelope};
        let envelope = <RequestEnvelope as Deserialize>::deserialize(deserializer)?;
        let arguments = envelope.arguments.get();
        match envelope.operation {
            OperationId::BudgetApply => serde_json::from_str(arguments).map(Self::Budget),
            OperationId::MessageSend => serde_json::from_str(arguments).map(Self::Send),
            OperationId::LinkCreate => serde_json::from_str(arguments).map(Self::Link),
            OperationId::WebhookRegister => serde_json::from_str(arguments).map(Self::Webhook),
            OperationId::BridgeAttach => serde_json::from_str(arguments).map(Self::Bridge),
            OperationId::NotifyAdd => serde_json::from_str(arguments).map(Self::Notify),
            OperationId::SecretPut => serde_json::from_str(arguments).map(Self::Secret),
            OperationId::SecretUse => serde_json::from_str(arguments).map(Self::SecretUse),
            OperationId::SpaceCreate => serde_json::from_str(arguments).map(Self::Space),
            OperationId::TemplateApply => serde_json::from_str(arguments).map(Self::Template),
            OperationId::RequestSubmit => serde_json::from_str(arguments).map(Self::Request),
            _ => return Err(serde::de::Error::custom("unsupported preflight operation")),
        }
        .map_err(serde::de::Error::custom)
    }
}

/// The stance actually chosen for this attempt, not inferred from its effect class.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AttemptTrace {
    #[schemars(
        description = "Canonical RCE artifact: AttemptRecord. Signatures and authority are verified by the executor."
    )]
    pub record: Rce<rtk_proto::AttemptRecord>,
    #[schemars(with = "Option<Via<E3Stance>>")]
    pub stance: Option<E3Stance>,
}
fn attempt_traces<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<AttemptTrace>, D::Error> {
    let traces = Vec::<AttemptTrace>::deserialize(d)?;
    for trace in &traces {
        let record = trace.record.decode().map_err(serde::de::Error::custom)?;
        if (record.effect_class == EffectClass::E3) != trace.stance.is_some() {
            return Err(serde::de::Error::custom(
                "E3 attempts require a stance; other classes have none",
            ));
        }
    }
    Ok(traces)
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DelegationTrace {
    #[schemars(with = "Via<RequestId>")]
    pub request: RequestId,
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    #[schemars(with = "Option<Via<Generation>>")]
    pub role_version: Option<Generation>,
    #[schemars(with = "Via<Generation>")]
    pub generation: Generation,
}
