//! Security UX answers are typed decisions, not presentation-only strings (§20).
use crate::inventory::CryptographicMembershipInventory;
use crate::labels::{LabelDecision, LabelHistory};
use crate::ledger::{BrokerObservationView, DisclosureEntryView, ExportedObjects};
use rtk_types::{
    AttemptId, ConfidentialityLabel, EnforcementClass, EvidenceStatus, Outcome, PrincipalId,
    Timestamp, UseClass,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum QuestionId {
    #[serde(rename = "UX-1")]
    Ux1,
    #[serde(rename = "UX-2")]
    Ux2,
    #[serde(rename = "UX-3")]
    Ux3,
    #[serde(rename = "UX-4")]
    Ux4,
    #[serde(rename = "UX-5")]
    Ux5,
    #[serde(rename = "UX-6")]
    Ux6,
    #[serde(rename = "UX-7")]
    Ux7,
    #[serde(rename = "UX-8")]
    Ux8,
    #[serde(rename = "UX-9")]
    Ux9,
    #[serde(rename = "UX-10")]
    Ux10,
    #[serde(rename = "UX-11")]
    Ux11,
    #[serde(rename = "UX-12")]
    Ux12,
    #[serde(rename = "UX-13")]
    Ux13,
    #[serde(rename = "UX-14")]
    Ux14,
    #[serde(rename = "UX-15")]
    Ux15,
    #[serde(rename = "UX-16")]
    Ux16,
    #[serde(rename = "UX-17")]
    Ux17,
    #[serde(rename = "UX-18")]
    Ux18,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MembershipEvent {
    NewPrincipal,
    NewDeviceApprovedByD2,
    RecoveredWithRecoveryKey,
    IdentityReissuedNoContinuity,
}
impl MembershipEvent {
    pub fn render(self, org: Option<&str>) -> String {
        match self {
            Self::NewPrincipal => "new principal".into(),
            Self::NewDeviceApprovedByD2 => "new device (approved by D2)".into(),
            Self::RecoveredWithRecoveryKey => "recovered with recovery key".into(),
            Self::IdentityReissuedNoContinuity => format!(
                "identity re-issued by {}, no continuity",
                org.unwrap_or("the organization")
            ),
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreSendAnswer {
    pub changes: Vec<String>,
    pub paused: bool,
    pub requires_ceremony: bool,
    pub bridge_question: Option<String>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfidentialityAnswer {
    pub roster: CryptographicMembershipInventory,
    /// No assurance label is emitted when a required security bound is unavailable.
    pub label: Option<ConfidentialityLabel>,
    pub label_text: String,
    pub open_paths: Vec<String>,
    pub history: String,
    pub declared_destinations: String,
    pub exported_objects: String,
    pub operator_statement: Vec<String>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConversationAnswer {
    Direct {
        peer: String,
        text: String,
    },
    BridgedPair {
        user: String,
        bridge: String,
        platform: String,
        text: String,
    },
}
impl ConversationAnswer {
    pub fn direct(peer: impl Into<String>) -> Self {
        let peer = peer.into();
        Self::Direct {
            text: format!("locked to you and {peer}"),
            peer,
        }
    }
    pub fn bridged(
        user: impl Into<String>,
        bridge: impl Into<String>,
        platform: impl Into<String>,
    ) -> Self {
        let (user, bridge, platform) = (user.into(), bridge.into(), platform.into());
        Self::BridgedPair {
            text: format!(
                "bridged conversation with {user} through {bridge} on {platform}; the bridge operator and {platform} read everything here"
            ),
            user,
            bridge,
            platform,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Visibility {
    Private,
    Unlisted { holders: Vec<String> },
    Listed { card: String },
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkAnswer {
    pub level: String,
    pub verb: String,
    pub retrieval_mode: String,
    pub expiry: Timestamp,
    pub uses: String,
    pub shortener_sees_clicks: bool,
    pub readers: String,
    pub host_proof_paths: Vec<String>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretAnswer {
    pub mode: String,
    pub use_class: String,
    pub custodian_class: String,
    pub attestation: String,
    pub enforcement_paths: Vec<String>,
    pub bits_spent: u32,
    pub bits_remaining: Option<u32>,
    pub lifetime_cap: u32,
    pub wording: String,
    pub destination_holds_value: bool,
    pub use_ledger: Vec<SecretUseEntry>,
    pub recorded_echoes: Vec<SecretEcho>,
}

/// Content-free use-ledger facts from rtk-secrets/rtk-custodian; never the value or an echo's bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretUseEntry {
    pub attempt: Option<AttemptId>,
    pub at: Timestamp,
    pub use_name: String,
    pub destination: String,
    pub use_class: UseClass,
    pub enforcement: EnforcementClass,
    pub outcome: Outcome,
    pub reveal_equivalent: bool,
    pub wording: SecretUseWording,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EchoDetection {
    Raw,
    Base64,
    Hex,
    UrlEncoded,
    ReflectedFunction,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretEcho {
    pub attempt: Option<AttemptId>,
    pub at: Timestamp,
    pub adapter: String,
    pub destination: String,
    pub detection: EchoDetection,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretAnswerInput {
    pub mode: String,
    pub use_class: String,
    pub custodian_class: String,
    pub attestation: String,
    pub enforcement_paths: Vec<String>,
    pub bits_spent: u32,
    pub bits_remaining: Option<u32>,
    pub lifetime_cap: u32,
    pub wording: SecretUseWording,
    pub use_ledger: Vec<SecretUseEntry>,
    pub recorded_echoes: Vec<SecretEcho>,
}
impl SecretAnswer {
    pub fn from_input(input: SecretAnswerInput) -> Self {
        let destination_holds_value = matches!(
            &input.wording,
            SecretUseWording::TwinGatedBearerRead { .. }
                | SecretUseWording::OtherBearer
                | SecretUseWording::PassThrough
                | SecretUseWording::BareBearer
        );
        let wording = input.wording.render();
        Self {
            mode: input.mode,
            use_class: input.use_class,
            custodian_class: input.custodian_class,
            attestation: input.attestation,
            enforcement_paths: input.enforcement_paths,
            bits_spent: input.bits_spent,
            bits_remaining: input.bits_remaining,
            lifetime_cap: input.lifetime_cap,
            wording,
            destination_holds_value,
            use_ledger: input.use_ledger,
            recorded_echoes: input.recorded_echoes,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbabilityBound {
    pub numerator: u64,
    pub denominator: u64,
}
impl ProbabilityBound {
    pub fn new(numerator: u64, denominator: u64) -> Option<Self> {
        (denominator != 0 && numerator <= denominator).then_some(Self {
            numerator,
            denominator,
        })
    }
    fn render(self) -> String {
        format!("{}/{}", self.numerator, self.denominator)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecretUseWording {
    Veiled { q_l: u32 },
    KeyBound,
    TwinGatedBearerRead { m: u32, p_f: ProbabilityBound },
    OtherBearer,
    PassThrough,
    KeyAdapter { objects: String, principal: String },
    BareBearer,
}
impl SecretUseWording {
    pub fn render(&self) -> String {
        match self {
            Self::Veiled { q_l } => format!("never given to your agent; it can learn at most {q_l} bits about the live value through charged channels"),
            Self::KeyBound => "never given to your agent; the destination never holds the key".into(),
            Self::TwinGatedBearerRead { m, p_f } => format!("never given to your agent; if the destination reflects it per request without singling out one of the two keys, your agent's chance of learning {m} bits before detection is at most 2^−{m} for a near-uniform projected field, and in general at most p_f = {} for that field, shown on the handle. A destination holds the bearer value and can return a function of it, or disclose it, undetected. The destination holds the value.", p_f.render()),
            Self::OtherBearer => "never given to your agent; secret from it only if the destination does not reflect it (reviewed, not tested). The destination holds the value.".into(),
            Self::PassThrough => "never given to your agent, but not secret from it if it tries. The destination holds the value.".into(),
            Self::KeyAdapter { objects, principal } => format!("your agent can cause the gate to sign {objects} as {principal} within budget"),
            Self::BareBearer => "the destination holds the value and independently exercisable authority until the issuer expires or revokes it".into(),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControllerSeparation {
    Cc1,
    Cc2,
    Cc3,
}
impl ControllerSeparation {
    pub fn render(self) -> &'static str {
        match self {
            Self::Cc1 => "CC-1: a separate device confirms the decision.",
            Self::Cc2 => "CC-2: a hardware authenticator confirms the decision.",
            Self::Cc3 => "CC-3: the agent and controller share a trust boundary.",
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentAnswer {
    pub rules: Vec<String>,
    pub disclosed_to_host: Vec<String>,
    pub role_growth: Vec<String>,
    pub bridge_opt_ins: Vec<String>,
    pub controller_separation: ControllerSeparation,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControllerAnswer {
    pub controllers: Vec<String>,
    pub threshold: u64,
    pub pending_objection_until: Option<Timestamp>,
    pub text: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyAnswer {
    pub keys: Vec<KeyMaterialView>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyRole {
    Device,
    Controller,
    RecoverySigner,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRoleView {
    pub role: KeyRole,
    /// Native roles without an external binding have no binding expiry.
    pub binding_expiry: Option<Timestamp>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExternalKeyStatus {
    NotApplicable,
    Missing,
    Fresh {
        checked_at: Timestamp,
        fresh_until: Timestamp,
    },
    Stale {
        last_checked_at: Timestamp,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyRevocation {
    Active,
    Revoked {
        at: Timestamp,
        compromised_since: Option<Timestamp>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationDirection {
    pub statement_digest: [u8; 32],
    pub verified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityAttestationView {
    pub principal: PrincipalId,
    pub principal_to_key: Option<AttestationDirection>,
    pub key_to_principal: Option<AttestationDirection>,
}
impl IdentityAttestationView {
    pub fn two_way_verified(&self) -> bool {
        self.principal_to_key.as_ref().is_some_and(|d| d.verified)
            && self.key_to_principal.as_ref().is_some_and(|d| d.verified)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyMaterialView {
    pub material: rtk_proto::KeyMaterial,
    pub roles: Vec<KeyRoleView>,
    pub external_status: ExternalKeyStatus,
    pub revocation: KeyRevocation,
    pub identity_attestations: Vec<IdentityAttestationView>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisclosureAnswer {
    pub endpoint_declarations: Vec<DisclosureEntryView>,
    pub broker_observations: Vec<BrokerObservationView>,
    pub metadata_notice: String,
    pub limits: String,
}
impl DisclosureAnswer {
    /// Supply only entries authorized by the per-object visibility gate. Observations are
    /// filtered to those entries, so a message-scoped answer cannot reveal unrelated receipts.
    pub fn new(
        entries: Vec<DisclosureEntryView>,
        observations: Vec<BrokerObservationView>,
    ) -> Self {
        let observations = observations
            .into_iter()
            .filter(|observation| {
                entries
                    .iter()
                    .any(|entry| match observation.receipt.statement.subject() {
                        rtk_proto::ReceiptSubject::Effect { attempt_id, .. } => {
                            *attempt_id == entry.intent.attempt_id
                        }
                        rtk_proto::ReceiptSubject::Link { link, .. } => {
                            entry.exported_object
                                == Some(crate::ledger::ExportedObjectId::Link(*link))
                        }
                        _ => false,
                    })
            })
            .collect();
        Self {
            endpoint_declarations: entries,
            broker_observations: observations,
            metadata_notice: crate::ledger::LEDGER_METADATA_NOTICE.into(),
            limits: crate::ledger::LEDGER_LIMITS.into(),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerificationAnswer {
    Missing,
    Stale,
    Contradicted,
}
impl VerificationAnswer {
    pub fn automation_paused(self) -> bool {
        matches!(self, Self::Contradicted)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BurnAnswer {
    pub accepted: bool,
    pub warning: Option<String>,
    pub outcome: Option<Outcome>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationAnswer {
    pub stopped_now: bool,
    pub stops_at: Option<Timestamp>,
    pub already_escaped: Vec<String>,
    pub rotate_at_source: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LossAnswer {
    pub statement: String,
    pub requires_acknowledgment: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnknownAnswer {
    pub attempts: Vec<String>,
    pub evidence_gap: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuaranteeAnswer {
    pub available: bool,
    pub assurance: Option<String>,
    pub reason: Option<String>,
    pub evidence: EvidenceStatus,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TypedAnswer {
    Membership(MembershipEvent),
    PreSend(PreSendAnswer),
    Confidentiality(ConfidentialityAnswer),
    Conversation(ConversationAnswer),
    Visibility(Visibility),
    Disclosure(DisclosureAnswer),
    Link(LinkAnswer),
    Secret(SecretAnswer),
    Consent(ConsentAnswer),
    ConsentSelfLoosening {
        separation: ControllerSeparation,
        allowed: bool,
    },
    Controller(ControllerAnswer),
    Keys(KeyAnswer),
    Verification(VerificationAnswer),
    Burn(BurnAnswer),
    Revocation(RevocationAnswer),
    Loss(LossAnswer),
    OutcomeUnknown(UnknownAnswer),
    Guarantee(GuaranteeAnswer),
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityAnswer {
    question: QuestionId,
    answer: TypedAnswer,
}
impl SecurityAnswer {
    pub fn guarantee(view: &crate::guarantees::GuaranteeView) -> Self {
        Self {
            question: QuestionId::Ux18,
            answer: TypedAnswer::Guarantee(GuaranteeAnswer {
                available: !view.is_unavailable(),
                assurance: view.assurance.map(|level| level.to_string()),
                reason: view
                    .unavailable
                    .as_ref()
                    .map(|unavailable| unavailable.reason.clone()),
                evidence: view.evidence,
            }),
        }
    }
    pub fn membership(event: MembershipEvent) -> Self {
        Self {
            question: QuestionId::Ux1,
            answer: TypedAnswer::Membership(event),
        }
    }
    pub fn pre_send(a: PreSendAnswer) -> Self {
        Self {
            question: QuestionId::Ux2,
            answer: TypedAnswer::PreSend(a),
        }
    }
    pub fn confidentiality(
        label: &LabelDecision,
        history: &LabelHistory,
        declared: String,
        objects: &ExportedObjects,
        roster: &CryptographicMembershipInventory,
    ) -> Self {
        Self {
            question: QuestionId::Ux3,
            answer: TypedAnswer::Confidentiality(ConfidentialityAnswer {
                roster: roster.clone(),
                label: label.presentable_label(),
                label_text: label.render(),
                open_paths: label
                    .open_paths
                    .iter()
                    .map(|p| p.description.clone())
                    .collect(),
                history: history.render(),
                declared_destinations: declared,
                exported_objects: objects.render(),
                operator_statement: label.operator_statements.clone(),
            }),
        }
    }
    pub fn question(&self) -> QuestionId {
        self.question
    }
    pub fn answer(&self) -> &TypedAnswer {
        &self.answer
    }
    pub fn conversation(answer: ConversationAnswer) -> Self {
        Self {
            question: QuestionId::Ux4,
            answer: TypedAnswer::Conversation(answer),
        }
    }
    pub fn link(answer: LinkAnswer) -> Self {
        Self {
            question: QuestionId::Ux7,
            answer: TypedAnswer::Link(answer),
        }
    }
    pub fn secret(answer: SecretAnswer) -> Self {
        Self {
            question: QuestionId::Ux8,
            answer: TypedAnswer::Secret(answer),
        }
    }
    pub fn consent(answer: ConsentAnswer) -> Self {
        Self {
            question: QuestionId::Ux9,
            answer: TypedAnswer::Consent(answer),
        }
    }
    pub fn consent_self_loosening(separation: ControllerSeparation, allowed: bool) -> Self {
        Self {
            question: QuestionId::Ux10,
            answer: TypedAnswer::ConsentSelfLoosening {
                separation,
                allowed,
            },
        }
    }
    pub fn controller(mut answer: ControllerAnswer) -> Self {
        if answer.controllers.len() == 1 {
            answer.text = "Controller takeover: one key.".into();
        }
        Self {
            question: QuestionId::Ux11,
            answer: TypedAnswer::Controller(answer),
        }
    }
    pub fn keys(answer: KeyAnswer) -> Self {
        Self {
            question: QuestionId::Ux12,
            answer: TypedAnswer::Keys(answer),
        }
    }
    pub fn burn(answer: BurnAnswer) -> Self {
        Self {
            question: QuestionId::Ux14,
            answer: TypedAnswer::Burn(answer),
        }
    }
    pub fn revocation(answer: RevocationAnswer) -> Self {
        Self {
            question: QuestionId::Ux15,
            answer: TypedAnswer::Revocation(answer),
        }
    }
    pub fn loss(answer: LossAnswer) -> Self {
        Self {
            question: QuestionId::Ux16,
            answer: TypedAnswer::Loss(answer),
        }
    }
    pub fn outcome_unknown(answer: UnknownAnswer) -> Self {
        Self {
            question: QuestionId::Ux17,
            answer: TypedAnswer::OutcomeUnknown(answer),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreSendInput {
    pub changes: Vec<String>,
    pub hold: bool,
    pub confirmed: bool,
    pub bridge: bool,
}

/// A typed pre-send result. `hold` with no confirmation is a ceremony, and bridge growth always
/// asks whether this user's messages may cross.
pub fn pre_send(input: PreSendInput) -> SecurityAnswer {
    SecurityAnswer::pre_send(PreSendAnswer {
        changes: input.changes,
        paused: input.hold && !input.confirmed,
        requires_ceremony: input.hold && !input.confirmed,
        bridge_question: input
            .bridge
            .then(|| "May your own messages cross this bridge? Silence means no.".into()),
    })
}
pub fn visibility(v: Visibility) -> SecurityAnswer {
    SecurityAnswer {
        question: QuestionId::Ux5,
        answer: TypedAnswer::Visibility(v),
    }
}
pub fn disclosure(answer: DisclosureAnswer) -> SecurityAnswer {
    SecurityAnswer {
        question: QuestionId::Ux6,
        answer: TypedAnswer::Disclosure(answer),
    }
}
pub fn verification(v: VerificationAnswer) -> SecurityAnswer {
    SecurityAnswer {
        question: QuestionId::Ux13,
        answer: TypedAnswer::Verification(v),
    }
}
