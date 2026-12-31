//! Metadata-only explanations (§21.1). Gathering, signature verification and access checks
//! belong to the SDK/broker. Never supply a payload, raw URL credential, private consent
//! manifest, policy token, or secret value as a display field.
use crate::{
    Error, SnapshotId,
    consent::ConsentView,
    preflight::{SecretMode, WebhookKind},
};
use rtk_labels::{Bounds, ConditionId, LabelDecision, LabelHistory, RenderedLabel};
use rtk_proto::{ControllerKeyId, LedgerId, RevocationId};
use rtk_types::*;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExplainKind {
    Request,
    Message,
    Wake,
    Revocation,
    Device,
    Controller,
    Key,
    Link,
    Webhook,
    Bridge,
    Notify,
    Secret,
    Locator,
    JoinRequest,
    Consent,
    Disclosure,
    Bound,
}

/// No locator ciphertext or bearer capability is used as a diagnostic identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct LocatorId([u8; 32]);
impl LocatorId {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Target {
    Request(RequestId),
    Message(MessageRef),
    Wake(MessageRef),
    Revocation(RevocationId),
    Device(DeviceId),
    Controller(PrincipalId),
    Key(ControllerKeyId),
    Link(LinkId),
    Webhook(RegistrationId),
    Bridge(RegistrationId),
    Notify(RegistrationId),
    Secret(SecretHandleId),
    Locator(LocatorId),
    JoinRequest(RequestId),
    Consent(PrincipalId),
    Disclosure(LedgerId),
    Bound(Option<Param>),
}
impl Target {
    pub fn kind(&self) -> ExplainKind {
        match self {
            Self::Request(_) => ExplainKind::Request,
            Self::Message(_) => ExplainKind::Message,
            Self::Wake(_) => ExplainKind::Wake,
            Self::Revocation(_) => ExplainKind::Revocation,
            Self::Device(_) => ExplainKind::Device,
            Self::Controller(_) => ExplainKind::Controller,
            Self::Key(_) => ExplainKind::Key,
            Self::Link(_) => ExplainKind::Link,
            Self::Webhook(_) => ExplainKind::Webhook,
            Self::Bridge(_) => ExplainKind::Bridge,
            Self::Notify(_) => ExplainKind::Notify,
            Self::Secret(_) => ExplainKind::Secret,
            Self::Locator(_) => ExplainKind::Locator,
            Self::JoinRequest(_) => ExplainKind::JoinRequest,
            Self::Consent(_) => ExplainKind::Consent,
            Self::Disclosure(_) => ExplainKind::Disclosure,
            Self::Bound(_) => ExplainKind::Bound,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Stage {
    Accepted,
    Sequenced,
    Delivered,
    Validated,
    Dispatched,
    Injected,
    Acknowledged,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LifecycleEvent {
    pub stage: Stage,
    pub at: Timestamp,
    pub outcome: Option<Outcome>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WakeTrace {
    pub recipient: PrincipalId,
    pub grant: rtk_wake::WakeGrant,
    pub tier: Option<WakeTier>,
    pub at: Timestamp,
}
/// Recipient-policy denials share one shape across consent, roles and rate limits.
/// Only a rule reference explicitly permitted by `reveal` may accompany the outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum Denial {
    Outcome(Outcome),
    Recipient {
        outcome: Outcome,
        revealed_rule: Option<rtk_policy::RuleRef>,
    },
}
impl Denial {
    /// Projects only the permitted denial metadata, never the manifest or consent decision.
    pub fn from_consent(view: &ConsentView) -> Option<Self> {
        view.outcome().map(|outcome| match view.revealed_rule() {
            Some(rule) => Self::Recipient {
                outcome: outcome.clone(),
                revealed_rule: Some(rule.clone()),
            },
            None => Self::Outcome(outcome.clone()).normalized(),
        })
    }

    fn normalized(&self) -> Self {
        match self {
            Self::Outcome(outcome)
            | Self::Recipient {
                outcome,
                revealed_rule: None,
            } => match outcome {
                Outcome::DeclinedByRecipientPolicy
                | Outcome::WakeDenied {
                    reason: Some(WakeReason::RecipientPolicy),
                }
                | Outcome::NotNotifiedRecipientPolicy => Self::Recipient {
                    outcome: outcome.clone(),
                    revealed_rule: None,
                },
                _ => Self::Outcome(outcome.clone()),
            },
            other => other.clone(),
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AttemptTrace {
    pub position: Seq,
    pub record: rtk_proto::AttemptRecord,
    pub stance: E3Stance,
    /// None is `started`, not success. This record holds only a sealed-details reference.
    pub outcome: Option<rtk_proto::OutcomeRecord>,
    /// Includes `outcome-unknown: evidence-gap`, independently of an earlier coarse outcome.
    pub recovery: Option<Outcome>,
    pub reconciliation: Option<rtk_proto::ReconciliationRecord>,
    pub duplicates: u64,
}
/// An authority document can contain private rules. Only its category crosses this boundary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AuthorityTrace {
    pub position: Seq,
    pub generation: Generation,
    pub at: Timestamp,
    #[serde(serialize_with = "serialize_category")]
    pub category: rtk_proto::AuthorityCategory,
}
// Exhaustive by design: a new authority category must receive an explicit metadata-only name.
fn serialize_category<S: serde::Serializer>(
    v: &rtk_proto::AuthorityCategory,
    s: S,
) -> Result<S::Ok, S::Error> {
    s.serialize_str(authority_category(*v))
}

/// Public, content-free name for the journal category (§19).
pub fn authority_category(v: rtk_proto::AuthorityCategory) -> &'static str {
    match v {
        rtk_proto::AuthorityCategory::Revocation => "revocation",
        rtk_proto::AuthorityCategory::RoleDowngrade => "role-downgrade",
        rtk_proto::AuthorityCategory::ControllerSet => "controller-set",
        rtk_proto::AuthorityCategory::Burn => "burn",
        rtk_proto::AuthorityCategory::DeviceRemoval => "device-removal",
        rtk_proto::AuthorityCategory::Generation => "generation",
        rtk_proto::AuthorityCategory::Visibility => "visibility",
        rtk_proto::AuthorityCategory::SequencerGeneration => "sequencer-generation",
        rtk_proto::AuthorityCategory::KtHead => "kt-head",
        rtk_proto::AuthorityCategory::OrgRoot => "org-root",
        rtk_proto::AuthorityCategory::LinkEnd => "link-end",
        rtk_proto::AuthorityCategory::RegistrationRemoval => "registration-removal",
        rtk_proto::AuthorityCategory::ConsentFilter => "consent-filter",
        rtk_proto::AuthorityCategory::RequestForceClose => "request-force-close",
    }
}
impl AuthorityTrace {
    pub fn from_event(
        event: &rtk_proto::AuthorityEvent,
        position: Seq,
        generation: Generation,
        at: Timestamp,
    ) -> Self {
        Self {
            position,
            generation,
            at,
            category: event.category(),
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BurnTrace {
    pub message: MessageRef,
    pub at: Timestamp,
    pub authorization: rtk_proto::BurnAuthorization,
    pub outcome: Outcome,
}
#[derive(Clone, Debug, Serialize)]
pub struct LabelTrace {
    pub decision: LabelDecision,
    pub history: LabelHistory,
    pub lines: RenderedLabel,
}
impl LabelTrace {
    pub fn evaluate(snapshot: &crate::preflight::PolicySnapshot) -> Self {
        let mut decision = rtk_labels::labels::evaluate(&snapshot.labels.inputs, snapshot.now);
        rtk_labels::combinations::apply_reductions(&mut decision, &snapshot.combinations);
        if let Some(position) = snapshot.labels.history.current_position() {
            snapshot.labels.history.qualify_current(
                &snapshot.labels.inputs,
                position.epoch,
                &mut decision,
            );
        }
        let lines = decision.render_lines(
            &snapshot.labels.history,
            &snapshot.labels.inventory,
            &snapshot.labels.exported_objects,
        );
        Self {
            decision,
            history: snapshot.labels.history.clone(),
            lines,
        }
    }
}
#[derive(Clone, Debug, Default, Serialize)]
pub struct Trace {
    /// Supplied in observed order, not inferred from a final status.
    pub lifecycle: Vec<LifecycleEvent>,
    pub wake: Vec<WakeTrace>,
    pub denials: Vec<Denial>,
    pub reservations: Vec<rtk_delivery::Reservation>,
    pub attempts: Vec<AttemptTrace>,
    pub authority: Vec<AuthorityTrace>,
    /// In chain order, retaining the authority in force for each delegation (§12.2).
    pub delegations: Vec<DelegationTrace>,
    pub burns: Vec<BurnTrace>,
    pub authority_generation: Option<Generation>,
    pub role_version: Option<Generation>,
    pub labels: Option<LabelTrace>,
}

/// Metadata from the authenticated role governing one link in a delegation chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DelegationTrace {
    pub parent: PrincipalId,
    pub delegate: PrincipalId,
    pub space: Option<SpaceId>,
    pub role: String,
    pub role_version: u64,
    pub authority_generation: Generation,
}
impl DelegationTrace {
    /// Gathering verifies the role document; diagnostic projection omits its other contents.
    pub fn from_role(
        parent: PrincipalId,
        delegate: PrincipalId,
        role: &rtk_policy::RoleDocument,
    ) -> Self {
        Self {
            parent,
            delegate,
            space: role.space,
            role: role.role_id.clone(),
            role_version: role.version,
            authority_generation: role.authority_generation,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct RequestReport {
    pub id: RequestId,
    pub state: rtk_delivery::RequestState,
    pub final_outcome: Option<Outcome>,
    /// Repeated ambiguous calls, including a possible keyed duplicate (§21.3).
    pub possible_duplicates: u64,
    /// Verified decisions, separate from the execution result (§10.3).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub reconciliations: Vec<ReconciliationReport>,
}

/// The effect decision, without the sealed note or the ceremony material.
#[derive(Clone, Debug, Serialize)]
pub struct ReconciliationReport {
    pub attempt: Option<AttemptId>,
    pub resolution: rtk_proto::Resolution,
    pub at: Timestamp,
}
#[derive(Clone, Debug, Serialize)]
pub struct MessageReport {
    pub disclosures: rtk_labels::ux::DisclosureAnswer,
    pub message: MessageRef,
    pub kind: Kind,
    pub burn: rtk_proto::HeaderBurnClass,
}
#[derive(Clone, Debug, Serialize)]
pub struct WakeReport {
    pub message: MessageRef,
}

/// Observed scope, rather than a claim that asynchronous propagation already completed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum Cutoff {
    Sessions(DeviceId),
    Tokens(DeviceId),
    Claims(DeviceId),
    Space(SpaceId),
    Custodian(DeviceId),
    Link(LinkId),
    Registration(RegistrationId),
    SecretPolicy(SecretHandleId),
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ExpiringCutoff {
    pub scope: Cutoff,
    pub at: Timestamp,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SpacePropagation {
    pub space: SpaceId,
    pub remove_position: Option<Seq>,
    pub epoch: Option<u64>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum Escaped {
    Epochs {
        space: SpaceId,
        first: u64,
        last: u64,
    },
    CustodianHeld(SecretHandleId),
    ContainedUse(SecretHandleId),
    Disclosure(LedgerId),
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum SuspectRemedy {
    NarrowAuthority,
    RevertControllerSet,
    Quarantine,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SuspectAction {
    pub proposal: ProposalId,
    pub sequenced_at: Timestamp,
    pub compromised_since: Timestamp,
    pub remedy: SuspectRemedy,
}
#[derive(Clone, Debug, Serialize)]
pub struct RevocationReport {
    record: rtk_identity::RevocationRecord,
    pub kt_position: Option<Seq>,
    pub propagation: Vec<SpacePropagation>,
    pub stopped: Vec<Cutoff>,
    pub stops_at: Vec<ExpiringCutoff>,
    pub already_escaped: Vec<Escaped>,
    pub suspect_actions: Vec<SuspectAction>,
    /// Secrets that may have echoed or ever allowed contained use: rotate at their source.
    pub rotate_at_source: BTreeSet<SecretHandleId>,
}
impl RevocationReport {
    /// Identity enforces journal-first commitment before any cutoff can be reported.
    /// The remaining lists are authenticated observations, not inferred propagation success.
    pub fn new(record: rtk_identity::RevocationRecord) -> Result<Self, Error> {
        rtk_identity::revocation_effects(&record).map_err(|e| Error(e.outcome()))?;
        Ok(Self {
            record,
            kt_position: None,
            propagation: Vec::new(),
            stopped: Vec::new(),
            stops_at: Vec::new(),
            already_escaped: Vec::new(),
            suspect_actions: Vec::new(),
            rotate_at_source: BTreeSet::new(),
        })
    }

    pub fn record(&self) -> &rtk_identity::RevocationRecord {
        &self.record
    }
}
#[derive(Clone, Debug, Serialize)]
pub struct DeviceReport {
    pub declared: Option<rtk_identity::DeviceClasses>,
    pub enforcement_scope: Option<&'static str>,
    pub id: DeviceId,
    pub principal: PrincipalId,
    pub events: Vec<DeviceEvent>,
    pub revoked_at: Option<Timestamp>,
}
/// Only the matching device's verified receipt metadata, never the identity record.
#[derive(Clone, Debug, Serialize)]
pub struct DeviceEvent {
    pub position: u64,
    pub at: Timestamp,
    pub category: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct ControllerKey {
    pub id: ControllerKeyId,
    pub separation: ControllerSeparation,
}
/// Local evidence of an action in a space (§4.11). No arguments, content or sealed values.
#[derive(Clone, Debug, Serialize, serde::Deserialize)]
pub struct ControllerAction {
    pub signers: Vec<ControllerKeyId>,
    pub space: SpaceId,
    pub sequence: Seq,
    pub at: Timestamp,
    pub action: ControllerUse,
}

#[derive(Clone, Debug, Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ControllerUse {
    Approval {
        request: RequestId,
    },
    Reveal {
        handle: SecretHandleId,
        generation: Generation,
        device: DeviceId,
    },
}

#[derive(Clone, Debug, Serialize)]
pub struct ControllerReport {
    pub actions: Vec<ControllerAction>,
    pub principal: PrincipalId,
    pub version: u64,
    pub keys: Vec<ControllerKey>,
    pub use_threshold: u8,
    pub change_threshold: u8,
    pub class: ControllerSeparation,
    pub pending: Vec<rtk_identity::PendingChange>,
    pub vetoes: Vec<ProposalId>,
    pub suspect_actions: Vec<SuspectAction>,
}
impl ControllerReport {
    /// Reuses identity's CC classifier; rejects missing, extra or repeated key observations.
    pub fn new(
        principal: PrincipalId,
        set: &rtk_proto::ControllerSet,
        keys: &[rtk_identity::ControllerKeyInfo],
    ) -> Result<Self, Error> {
        let expected: BTreeSet<_> = set
            .keys()
            .iter()
            .map(|k| k.id().map_err(|e| Error(e.outcome())))
            .collect::<Result<_, _>>()?;
        let displayed: Vec<_> = keys
            .iter()
            .map(|k| {
                Ok(ControllerKey {
                    id: k.key.id().map_err(|e| Error(e.outcome()))?,
                    separation: k.separation,
                })
            })
            .collect::<Result<_, Error>>()?;
        let actual: BTreeSet<_> = displayed.iter().map(|k| k.id).collect();
        if expected != actual || actual.len() != keys.len() {
            return Err(Error(Outcome::Malformed));
        }
        let class = rtk_identity::controller_set_class(keys, set.use_threshold())
            .ok_or(Error(Outcome::Malformed))?;
        Ok(Self {
            principal,
            actions: Vec::new(),
            version: set.version(),
            keys: displayed,
            use_threshold: set.use_threshold(),
            change_threshold: set.change_threshold(),
            class,
            pending: Vec::new(),
            vetoes: Vec::new(),
            suspect_actions: Vec::new(),
        })
    }
}
#[derive(Clone, Debug, Serialize)]
pub struct KeyReport {
    id: ControllerKeyId,
    roles: Vec<rtk_proto::BindingRole>,
    binding_expiry: Option<Timestamp>,
    external_status_at: Option<Timestamp>,
    /// None for native keys, inactive bindings or stale inputs; freshness is not asserted.
    external_status_fresh: Option<bool>,
    revoked_at: Option<Timestamp>,
}
impl KeyReport {
    pub fn native(
        id: ControllerKeyId,
        roles: Vec<rtk_proto::BindingRole>,
        revoked_at: Option<Timestamp>,
    ) -> Self {
        Self {
            id,
            roles,
            binding_expiry: None,
            external_status_at: None,
            external_status_fresh: None,
            revoked_at,
        }
    }

    /// Projects a verified role binding using identity's freshness and lifetime rules.
    pub fn from_binding(
        binding: &rtk_identity::ExternalRoleBinding,
        now: Timestamp,
        polling_bound: DurationMs,
        kt_head_at: Timestamp,
        kt_max_staleness: DurationMs,
    ) -> Result<Self, Error> {
        let external_status_fresh =
            match binding.state(now, polling_bound, now, kt_head_at, kt_max_staleness) {
                Ok(rtk_identity::BindingState::Live) => Some(true),
                Ok(rtk_identity::BindingState::ExternalStatusStale) => Some(false),
                Ok(_) | Err(rtk_identity::IdentityError::PolicyInputStale) => None,
                Err(error) => return Err(Error(error.outcome())),
            };
        Ok(Self {
            id: binding.key().id().map_err(|e| Error(e.outcome()))?,
            roles: vec![binding.role()],
            binding_expiry: Some(binding.expiry()),
            external_status_at: binding.status_high_water(),
            external_status_fresh,
            revoked_at: binding.revoked_at(),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum RegistrationState {
    Pending,
    Live,
    Paused,
    Revoked,
    Expired,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CoarseIpClass {
    Oblivious,
    Public,
    Private,
    Loopback,
    Unknown,
}
#[derive(Clone, Debug, Serialize)]
pub struct DeliveryObservation {
    pub at: Timestamp,
    pub attempt: Option<AttemptId>,
    pub outcome: Outcome,
}
#[derive(Clone, Debug, Serialize)]
pub struct RegistrationReport {
    pub state: RegistrationState,
    pub declared_at: Option<Seq>,
    pub declaration: Vec<rtk_labels::inventory::Destination>,
    pub readers: Vec<rtk_proto::RecipientClass>,
    pub deliveries: Vec<DeliveryObservation>,
    pub notices: Vec<DeliveryObservation>,
    pub redemptions: BTreeMap<CoarseIpClass, u64>,
    pub ledger: Vec<DisclosureReport>,
    pub last_attempt: Option<AttemptTrace>,
    pub revoked_at: Option<Timestamp>,
    pub expiry: Option<Timestamp>,
}
/// Fetch and redemption observations cannot establish successful decryption.
#[derive(Clone, Debug, Serialize)]
pub struct LinkReport {
    pub id: LinkId,
    pub level: LinkLevel,
    pub verb: rtk_policy::LinkVerb,
    pub retrieval: rtk_policy::RetrievalMode,
    pub registration: RegistrationReport,
    pub fetches: BTreeMap<CoarseIpClass, u64>,
}
#[derive(Clone, Debug, Serialize)]
pub struct WebhookReport {
    pub id: RegistrationId,
    pub kind: WebhookKind,
    pub registration: RegistrationReport,
}
#[derive(Clone, Debug, Serialize)]
pub struct BridgeReport {
    pub id: RegistrationId,
    pub mode: rtk_proto::BridgeMode,
    pub registration: RegistrationReport,
}
#[derive(Clone, Debug, Serialize)]
pub struct NotifyReport {
    pub id: RegistrationId,
    pub registration: RegistrationReport,
}

/// No lower-tier secret policy type exists yet. These are display fields only, never an
/// executable Biscuit policy. The parallel secrets crate will supply the observations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SecretBudgetMode {
    None,
    Partitioned,
    Sequenced,
}
pub use crate::UseRate;
#[derive(Clone, Debug, Serialize)]
pub struct CustodianRate {
    pub custodian: DeviceId,
    pub rate: UseRate,
}
#[derive(Clone, Debug, Serialize)]
pub struct SecretBudget {
    pub mode: SecretBudgetMode,
    pub count: Option<u64>,
    pub spent: u64,
    pub remaining_as_of: Timestamp,
    pub rates: Vec<CustodianRate>,
    pub aggregate_rate: Option<UseRate>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum RevealPolicy {
    Never,
    Controller,
    HumanRecipient,
}
#[derive(Clone, Debug, Serialize)]
pub struct SecretPolicy {
    pub generation: Generation,
    pub expiry: Timestamp,
    pub allowed_uses: Vec<rtk_types::HandleUse>,
    pub destinations: Vec<rtk_labels::inventory::DestinationId>,
    pub relay_to: BTreeSet<PrincipalId>,
    pub max_relay_depth: u32,
    pub reveal: RevealPolicy,
}
#[derive(Clone, Debug, Serialize)]
pub enum UseCharge {
    Uncounted,
    Slice { id: [u8; 16], ordinal: u64 },
    Register { slot: Seq },
}
/// Use output is deliberately projected away, even if an adapter accidentally echoed a value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum UseOutcome {
    Done {
        ledger_ordinal: u64,
        echo_detected: bool,
    },
    Reported(Outcome),
}
impl UseOutcome {
    pub fn from_result(result: &rtk_proto::UseResult) -> Self {
        match result {
            rtk_proto::UseResult::Done {
                ledger_ordinal,
                echo_detected,
                ..
            } => Self::Done {
                ledger_ordinal: *ledger_ordinal,
                echo_detected: *echo_detected,
            },
            rtk_proto::UseResult::Refused(outcome) => Self::Reported(outcome.clone()),
        }
    }
}
#[derive(Clone, Debug, Serialize)]
pub struct SecretUse {
    pub at: Timestamp,
    pub class: UseClass,
    pub destination: Option<rtk_labels::inventory::DestinationId>,
    /// The admitted origin, executable digest or adapter domain from the signed use ledger.
    pub destination_label: String,
    pub charge: UseCharge,
    pub outcome: UseOutcome,
    pub reveal_equivalent: bool,
    pub attempt: Option<AttemptId>,
}
#[derive(Clone, Debug, Serialize)]
pub struct SecretRelay {
    pub to: PrincipalId,
    pub at: Timestamp,
    pub transferred_uses: Option<u64>,
    pub depth: u32,
}
pub use rtk_proto::IngestOrigin as CreationPath;
#[derive(Clone, Debug, Serialize)]
pub struct EchoRecord {
    pub at: Timestamp,
    pub attempt: Option<AttemptId>,
}
impl EchoRecord {
    /// Records `secret-echo-detected` without storing the reflected bytes or their encoding.
    pub fn from_result(
        result: &rtk_proto::UseResult,
        at: Timestamp,
        attempt: Option<AttemptId>,
    ) -> Option<Self> {
        match result {
            rtk_proto::UseResult::Done {
                echo_detected: true,
                ..
            } => Some(Self { at, attempt }),
            _ => None,
        }
    }
}
#[derive(Clone, Debug, Serialize)]
pub struct SecretReport {
    pub handle: SecretHandle,
    pub mode: SecretMode,
    pub budget: SecretBudget,
    pub policy: SecretPolicy,
    pub uses: Vec<SecretUse>,
    pub relays: Vec<SecretRelay>,
    pub creation: CreationPath,
    pub importer: PrincipalId,
    pub echoes: Vec<EchoRecord>,
    /// The four claims stay separate; evidence gating is performed by rtk-labels.
    pub containment: rtk_labels::GuaranteeView,
    /// One for each class the policy's uses have, in the order of the uses.
    pub opacity: Vec<rtk_labels::GuaranteeView>,
    pub use_policy_and_pinning: rtk_labels::GuaranteeView,
    pub budget_guarantee: rtk_labels::GuaranteeView,
}
#[derive(Clone, Debug, Serialize)]
pub struct LocatorReport {
    pub id: LocatorId,
    pub target: Option<MessageRef>,
    pub resolution: Option<Outcome>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum JoinRequestStatus {
    Pending,
    Admitted,
    NotAdmitted,
}
#[derive(Clone, Debug, Serialize)]
pub struct JoinRequestReport {
    pub id: RequestId,
    pub requester: PrincipalId,
    pub status: JoinRequestStatus,
}
#[derive(Clone, Debug, Serialize)]
pub struct DisclosureReport {
    pub intent: rtk_proto::DisclosureIntent,
    pub state: rtk_proto::DisclosureState,
    pub destination: rtk_labels::DetailView,
    pub revoked_at: Option<Timestamp>,
}
impl DisclosureReport {
    /// `detail` is already authorized and retention-filtered with `rtk_labels::ledger::detail_view`.
    pub fn from_entry(
        entry: &rtk_labels::ledger::LedgerEntry,
        detail: rtk_labels::DetailView,
    ) -> Self {
        Self {
            intent: entry.intent().clone(),
            state: entry.state(),
            destination: detail,
            revoked_at: entry.revoked_at(),
        }
    }
}
#[derive(Clone, Debug, Serialize)]
pub struct BoundReport {
    pub by_space: BTreeMap<SpaceId, rtk_labels::guarantees::GuaranteeStates>,
    /// Per readable space, whether the requested bound holds. None means unobserved.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub observations: BTreeMap<SpaceId, Option<bool>>,
    pub parameter: Option<Param>,
    pub guarantees: Vec<Result<rtk_labels::GuaranteeView, Outcome>>,
}
impl BoundReport {
    pub fn evaluate(
        parameter: Option<Param>,
        bounds: &Bounds,
        unmet: &BTreeMap<String, BTreeSet<ConditionId>>,
    ) -> Self {
        Self {
            parameter,
            by_space: BTreeMap::new(),
            observations: BTreeMap::new(),
            guarantees: crate::preflight::evaluate_bounds(bounds, unmet),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Item {
    Request(RequestReport),
    Message(MessageReport),
    Wake(WakeReport),
    Revocation(RevocationReport),
    Device(DeviceReport),
    Controller(ControllerReport),
    Key(KeyReport),
    Link(LinkReport),
    Webhook(WebhookReport),
    Bridge(BridgeReport),
    Notify(NotifyReport),
    Secret(Box<SecretReport>),
    Locator(LocatorReport),
    JoinRequest(JoinRequestReport),
    Consent(ConsentView),
    Disclosure(DisclosureReport),
    Bound(BoundReport),
}
impl Item {
    pub fn target(&self) -> Target {
        match self {
            Self::Request(r) => Target::Request(r.id),
            Self::Message(r) => Target::Message(r.message),
            Self::Wake(r) => Target::Wake(r.message),
            Self::Revocation(r) => Target::Revocation(r.record.id),
            Self::Device(r) => Target::Device(r.id),
            Self::Controller(r) => Target::Controller(r.principal),
            Self::Key(r) => Target::Key(r.id),
            Self::Link(r) => Target::Link(r.id),
            Self::Webhook(r) => Target::Webhook(r.id),
            Self::Bridge(r) => Target::Bridge(r.id),
            Self::Notify(r) => Target::Notify(r.id),
            Self::Secret(r) => Target::Secret(r.handle.id()),
            Self::Locator(r) => Target::Locator(r.id),
            Self::JoinRequest(r) => Target::JoinRequest(r.id),
            Self::Consent(r) => Target::Consent(r.principal()),
            Self::Disclosure(r) => Target::Disclosure(r.intent.ledger_id),
            Self::Bound(r) => Target::Bound(r.parameter),
        }
    }
}
/// Established by the assembler's authorization checks for this particular object. `Object`
/// means permitted metadata, not merely current membership (secret-use ledgers need narrower
/// creator/recipient access). This is not a user-supplied option or an authorization token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Visibility {
    Hidden,
    Metadata,
    Object,
    DisclosureInspector,
}
#[derive(Clone, Debug, Serialize)]
pub struct ExplainReport {
    snapshot_id: SnapshotId,
    at: Timestamp,
    target: Target,
    trace: Trace,
    detail: Option<Item>,
}
impl ExplainReport {
    pub fn snapshot_id(&self) -> SnapshotId {
        self.snapshot_id
    }
    pub fn target(&self) -> &Target {
        &self.target
    }
    pub fn trace(&self) -> &Trace {
        &self.trace
    }
    pub fn detail(&self) -> Option<&Item> {
        self.detail.as_ref()
    }
}
/// Identical outcome for an unknown or inaccessible item, including opaque locator and
/// join-request lookups. Call this also when gathering finds no object.
pub fn unavailable(kind: ExplainKind) -> Error {
    Error(match kind {
        ExplainKind::Locator => Outcome::NotVisible,
        ExplainKind::JoinRequest => Outcome::NotAdmitted,
        _ => Outcome::NotFound,
    })
}
/// Assemble a read-only report. No sealed content has a field in either the input or output.
/// Non-members with metadata access get only the item's identifier and visible lifecycle.
pub fn assemble(
    snapshot_id: SnapshotId,
    at: Timestamp,
    visibility: Visibility,
    item: &Item,
    trace: &Trace,
) -> Result<ExplainReport, Error> {
    let target = item.target();
    // A consent publication may be a sealed space projection (§12.9); header-only
    // metadata access does not grant access to that projection. Gathering uses Object
    // access only after checking the caller may see its published scope.
    let metadata_allowed = matches!(
        target,
        Target::Request(_) | Target::Message(_) | Target::Wake(_)
    );
    if visibility == Visibility::Hidden
        || (visibility == Visibility::Metadata && !metadata_allowed)
        || (visibility == Visibility::DisclosureInspector
            && !matches!(target, Target::Disclosure(_)))
    {
        return Err(unavailable(target.kind()));
    }
    if matches!(item, Item::Locator(r) if r.resolution == Some(Outcome::NotVisible)) {
        return Err(unavailable(ExplainKind::Locator));
    }
    let (trace, detail) = if visibility == Visibility::Metadata {
        (
            Trace {
                lifecycle: trace.lifecycle.clone(),
                ..Trace::default()
            },
            None,
        )
    } else if visibility == Visibility::DisclosureInspector {
        (Trace::default(), Some(item.clone()))
    } else {
        let item = item.clone();
        let mut trace = trace.clone();
        trace.denials = trace.denials.iter().map(Denial::normalized).collect();
        // A join request denial never distinguishes the cause, including for its requester.
        if matches!(item, Item::JoinRequest(_)) {
            trace = Trace {
                lifecycle: trace.lifecycle,
                denials: trace
                    .denials
                    .iter()
                    .map(|_| Denial::Outcome(Outcome::NotAdmitted))
                    .collect(),
                ..Trace::default()
            };
            for event in &mut trace.lifecycle {
                // Preserve the observed stages/times and successful queue receipt. Denial
                // causes belong only in the uniform denial list, never in progress fields.
                if event.outcome != Some(Outcome::DurablyQueued) {
                    event.outcome = None;
                }
            }
        }
        (trace, Some(item))
    };
    Ok(ExplainReport {
        snapshot_id,
        at,
        target,
        trace,
        detail,
    })
}
