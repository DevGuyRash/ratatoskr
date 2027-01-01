//! The eighteen security answers of PRD §20 as typed data, with the words a person reads.
//!
//! A driver supplies facts it established and names those it could not. Nothing here fills a
//! missing fact with a reassuring value: [`SecurityAnswer::not_established`] carries the gaps,
//! and any frontend renders them with the answer.
use crate::guarantees::GuaranteeView;
use crate::inventory::{CryptographicMembershipInventory, PlaintextInventory};
use crate::labels::LabelHistory;
use crate::ledger::{BrokerObservationView, DisclosureEntryView, ExportedObjects};
use rtk_types::{
    AttemptId, ConfidentialityLabel, ControllerSeparation, CustodianClass, DeviceId, EffectClass,
    EnforcementClass, EvidenceStatus, LinkId, OrgId, Outcome, PrincipalId, ProposalId, RequestId,
    SecretHandleId, SpaceId, Timestamp, UseClass,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// A question of the §20 table, in its order.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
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

/// How a device came to act for its principal: four events, never merged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum MembershipEvent {
    NewPrincipal,
    NewDevice {
        #[schemars(with = "String")]
        approved_by: DeviceId,
    },
    RecoveredWithRecoveryKey,
    IdentityReissued {
        #[schemars(with = "String")]
        org: OrgId,
    },
}
impl MembershipEvent {
    pub fn render(self) -> String {
        match self {
            Self::NewPrincipal => "new principal".into(),
            Self::NewDevice { approved_by } => format!("new device (approved by {approved_by})"),
            Self::RecoveredWithRecoveryKey => "recovered with recovery key".into(),
            Self::IdentityReissued { org } => {
                format!("identity re-issued by {org}, no continuity")
            }
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MembershipAnswer {
    #[schemars(with = "String")]
    pub principal: PrincipalId,
    #[schemars(with = "String")]
    pub device: DeviceId,
    pub event: MembershipEvent,
    /// When the device's certificate was signed.
    #[schemars(with = "u64")]
    pub at: Timestamp,
}

/// What grew since this endpoint last acknowledged the space (§4.3, §7.5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PreSendAnswer {
    #[schemars(with = "String")]
    pub space: SpaceId,
    /// Exactly what changed, one line each.
    pub changes: Vec<String>,
    /// Sending is paused until the proposals below are confirmed.
    pub paused: bool,
    /// The decisions to confirm in a ceremony before sending resumes.
    #[schemars(with = "Vec<String>")]
    pub proposals: Vec<ProposalId>,
    /// Bridges added since, each of which asks whether the user's own messages may cross it.
    pub bridges: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RosterEntry {
    #[schemars(with = "String")]
    pub principal: PrincipalId,
    #[schemars(with = "String")]
    pub device: DeviceId,
    /// How it was admitted, and whether the host could have admitted it alone.
    pub admission: String,
    pub admission_host_satisfiable: bool,
    #[schemars(with = "String")]
    pub custodian_class: CustodianClass,
    /// Who holds the device's key.
    pub key_custody: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConfidentialityAnswer {
    #[schemars(with = "String")]
    pub space: SpaceId,
    /// No label is given when a required security bound is unavailable.
    #[schemars(with = "Option<String>")]
    pub label: Option<ConfidentialityLabel>,
    pub label_text: String,
    pub open_paths: Vec<String>,
    pub history: String,
    /// The MLS roster at `epoch`.
    pub epoch: u64,
    pub roster: Vec<RosterEntry>,
    pub declared_destinations: String,
    pub exported_objects: String,
    pub file_visibility: String,
    pub operator_statement: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ConversationAnswer {
    /// Locked to the reader and one other principal.
    Direct {
        #[schemars(with = "String")]
        peer: PrincipalId,
    },
    BridgedPair {
        user: String,
        #[schemars(with = "String")]
        bridge: PrincipalId,
        platform: String,
    },
    /// Locked to the reader alone.
    NoteToSelf,
    /// Not a two-person conversation, whatever its size now: more members can be admitted.
    Group {
        #[schemars(with = "u32")]
        members: usize,
    },
}
impl ConversationAnswer {
    pub fn render(&self) -> String {
        match self {
            Self::Direct { peer } => format!("locked to you and {peer}"),
            Self::BridgedPair {
                user,
                bridge,
                platform,
            } => format!(
                "bridged conversation with {user} through {bridge} on {platform}; the bridge operator and {platform} read everything here"
            ),
            Self::NoteToSelf => "locked to you alone".into(),
            Self::Group { members } => format!(
                "a group of {members} member{}, not locked to two people: more members can be admitted",
                if *members == 1 { "" } else { "s" }
            ),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Visibility {
    /// A space that is in no directory and has no handle.
    Private,
    /// Found only by someone given one of these live L0 handles.
    Unlisted {
        #[schemars(with = "Vec<String>")]
        handles: Vec<LinkId>,
    },
    /// In the directory, with the card exactly as the public sees it.
    Listed { card: Box<PublicCard> },
    /// The asking principal, who is in no directory and has no handle.
    PrincipalPrivate,
    /// The asking principal, whom only somebody who knows its handle can find.
    PrincipalUnlisted,
}
/// A directory card's public fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PublicCard {
    pub name: String,
    pub description: String,
    pub capabilities: Vec<String>,
    pub accepted_operations: Vec<String>,
    pub wake_tier: Option<String>,
    pub gateway: Option<String>,
    pub handle: Option<String>,
    /// The platforms it is bridged to, each with its mode.
    pub bridges: Option<Vec<String>>,
    pub webhooks: Option<u32>,
    pub notify_registrations: Option<u32>,
    #[schemars(with = "Option<String>")]
    pub label: Option<ConfidentialityLabel>,
    pub label_history: String,
    pub join_mode: Option<String>,
    #[schemars(with = "String")]
    pub owner: PrincipalId,
    #[schemars(with = "u64")]
    pub issued_at: Timestamp,
}
impl Visibility {
    pub fn render(&self) -> String {
        match self {
            Self::Private => "Private: only its members and the host know it exists.".into(),
            Self::PrincipalPrivate => {
                "Private: only members of your spaces and the host know you exist.".into()
            }
            Self::PrincipalUnlisted => {
                "Unlisted: reachable by whoever knows your handle; no search finds you.".into()
            }
            Self::Unlisted { handles } => format!(
                "Unlisted: reachable by whoever was given one of its {} live L0 handle{}; no search finds it.",
                handles.len(),
                if handles.len() == 1 { "" } else { "s" }
            ),
            Self::Listed { card } => {
                format!(
                    "Listed: the card {:?} is public unless the operator suppresses it.",
                    card.name
                )
            }
        }
    }
}

/// The `path` of an egress webhook's delivery.
const WEBHOOK: &str = "webhook";
/// What an endpoint declared it sent out of the group, and what the broker saw of it (§7.10).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DisclosureLine {
    /// The ledger entry, in hex, as `explain disclosure` names it.
    pub ledger: String,
    /// What left: this message, a range that includes it, or the space.
    pub object: String,
    pub path: String,
    pub recipient_class: String,
    pub host_operated: bool,
    /// `possible` is an exposure that may have happened, never a harmless state.
    pub state: String,
    #[schemars(with = "u64")]
    pub at: Timestamp,
    #[schemars(with = "Option<u64>")]
    pub expiry: Option<Timestamp>,
    #[schemars(with = "Option<u64>")]
    pub revoked_at: Option<Timestamp>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DisclosureAnswer {
    pub declared: Vec<DisclosureLine>,
    pub observed_by_broker: Vec<String>,
    pub limits: Vec<String>,
}
impl DisclosureAnswer {
    /// Human-readable exposures and limits without opening any message body.
    pub fn summary(&self) -> String {
        let mut lines = Vec::new();
        for line in self.declared.iter().filter(|line| line.left()) {
            if line.path == WEBHOOK {
                lines.push(format!(
                    "{}: Emitted to {} at {}. Not recallable. ({})",
                    line.object,
                    line.recipient_class,
                    when(line.at),
                    line.state
                ));
                continue;
            }
            lines.push(format!(
                "{} via {} to {} at {} ({}).",
                line.object,
                line.path,
                line.recipient_class,
                when(line.at),
                line.state
            ));
        }
        for line in &self.declared {
            if !line.left() {
                lines.push(format!(
                    "{} via {} at {} ({}).",
                    line.object,
                    line.path,
                    when(line.at),
                    line.state
                ));
            }
            if let Some(end) = line.revoked_at {
                lines.push(format!(
                    "{} was revoked at {}. Earlier copies may remain.",
                    line.path,
                    when(end)
                ));
            }
        }
        if lines.is_empty() {
            lines.push(
                "The ledger here records nothing that took this message out of the group.".into(),
            );
        }
        lines.extend(self.observed_by_broker.iter().cloned());
        lines.extend(self.limits.iter().cloned());
        lines.join("\n")
    }

    /// Supply only entries authorized by the per-object visibility gate. Observations are
    /// filtered to those entries, so a message-scoped answer cannot reveal unrelated receipts.
    pub fn new(entries: &[DisclosureEntryView], observations: Vec<BrokerObservationView>) -> Self {
        let observed_by_broker = observations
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
            .map(|observation| observation.statement)
            .collect();
        Self {
            declared: entries.iter().map(DisclosureLine::new).collect(),
            observed_by_broker,
            limits: vec![
                crate::ledger::LEDGER_METADATA_NOTICE.into(),
                crate::ledger::LEDGER_LIMITS.into(),
            ],
        }
    }
}
impl DisclosureLine {
    fn new(entry: &DisclosureEntryView) -> Self {
        let intent = &entry.intent;
        Self {
            ledger: hex(intent.ledger_id.as_bytes()),
            object: match &intent.object {
                rtk_proto::DisclosedObject::Message(message) => {
                    format!("message {}", message.seq.0)
                }
                rtk_proto::DisclosedObject::ThreadRange { from, to, .. } => {
                    format!("messages {} to {} of a thread", from.0, to.0)
                }
                rtk_proto::DisclosedObject::Space => "the space".into(),
            },
            path: match &intent.path {
                rtk_proto::DisclosurePath::Link(level) => format!("link {level}"),
                rtk_proto::DisclosurePath::HostEnlistment(service) => format!("host service enrollment ({service:?})"),
                rtk_proto::DisclosurePath::HostIngest => "host-terminated inbound event".into(),
                rtk_proto::DisclosurePath::Webhook => WEBHOOK.into(),
                rtk_proto::DisclosurePath::Bridge(mode) => format!("bridge ({mode})"),
                rtk_proto::DisclosurePath::Notify(event) => format!("notify notice ({event})"),
                rtk_proto::DisclosurePath::Projection => "projection".into(),
                rtk_proto::DisclosurePath::Snapshot => "snapshot".into(),
                rtk_proto::DisclosurePath::ReportPreserve => "preserved locally for report".into(),
                rtk_proto::DisclosurePath::Report => "report".into(),
                rtk_proto::DisclosurePath::Archive => "archive".into(),
                rtk_proto::DisclosurePath::GatewayRead => "gateway read".into(),
                rtk_proto::DisclosurePath::CallRecording => "call recording".into(),
                rtk_proto::DisclosurePath::SecretCarry=>"sealed gift, original space and log position, signed status and deletion updates".into(),
                rtk_proto::DisclosurePath::CallForwarding(_) => "call forwarding".into(),
                rtk_proto::DisclosurePath::Backup => "user backup".into(),
            },
            recipient_class: match intent.recipient_class {
                rtk_proto::RecipientClass::LinkHolders => "link holders",
                rtk_proto::RecipientClass::NamedSink => "a named sink",
                rtk_proto::RecipientClass::NamedPlatform => "a named platform",
                rtk_proto::RecipientClass::Custodian => "a custodian",
                rtk_proto::RecipientClass::Gateway => "a gateway and its operator",
            }
            .into(),
            host_operated: intent.host_operated,
            state: match entry.state {
                rtk_proto::DisclosureState::Authorized => "authorized",
                rtk_proto::DisclosureState::Possible => "possible",
                rtk_proto::DisclosureState::Acknowledged => "acknowledged",
                rtk_proto::DisclosureState::Rejected => "rejected",
                rtk_proto::DisclosureState::NotOccurred => "not-occurred",
                rtk_proto::DisclosureState::EndpointClaimed => "endpoint-claimed",
            }
            .into(),
            at: intent.time,
            expiry: intent.expiry,
            revoked_at: entry.revoked_at,
        }
    }
    fn left(&self) -> bool {
        matches!(
            self.state.as_str(),
            "possible" | "acknowledged" | "endpoint-claimed"
        )
    }
}
/// A time as a person reads it, to the minute, in UTC.
pub fn when(at: Timestamp) -> String {
    let minutes = at.as_millis() / 60_000;
    // Civil date from days since 1970-01-01, counted in years that begin in March.
    let days = minutes / 1440 + 719_468;
    let (era, day) = (days / 146_097, days % 146_097);
    let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let of_year = day - (365 * year + year / 4 - year / 100);
    let shifted = (5 * of_year + 2) / 153;
    let month = if shifted < 10 {
        shifted + 3
    } else {
        shifted - 9
    };
    format!(
        "{:04}-{month:02}-{:02} {:02}:{:02} UTC",
        era * 400 + year + u64::from(month <= 2),
        of_year - (153 * shifted + 2) / 5 + 1,
        minutes % 1440 / 60,
        minutes % 60,
    )
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The link panel (§13.5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LinkAnswer {
    #[schemars(with = "String")]
    pub link: LinkId,
    pub level: String,
    pub verb: String,
    pub retrieval_mode: String,
    #[schemars(with = "u64")]
    pub expiry: Timestamp,
    /// Whether the link is served now. If unknown, someone may still be able to open it.
    pub live: Option<bool>,
    pub uses_allowed: Option<u32>,
    pub redemptions: Option<u64>,
    pub fetches: Option<u64>,
    pub shortener_sees_clicks: Option<String>,
    /// Who can read what it opens.
    pub readers: String,
    /// The opening paths on which the host cannot read it; empty when there is none.
    pub host_proof_paths: Vec<String>,
}

/// One allowed use of a secret and the class that decides what an agent can learn from it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SecretUseLine {
    pub name: String,
    #[schemars(with = "String")]
    pub class: UseClass,
    #[schemars(with = "String")]
    pub enforcement: EnforcementClass,
}
/// Content-free use-ledger facts; never the value or an echo's bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SecretUseEntry {
    #[schemars(with = "Option<String>")]
    pub attempt: Option<AttemptId>,
    #[schemars(with = "u64")]
    pub at: Timestamp,
    pub use_name: String,
    pub destination: String,
    #[schemars(with = "Option<String>")]
    pub class: Option<UseClass>,
    /// Absent for a performed use; the typed refusal or failure otherwise.
    #[schemars(with = "Option<String>")]
    pub outcome: Option<Outcome>,
    pub reveal_equivalent: bool,
    /// The scrubber matched the value in the response to this use.
    pub echo_detected: bool,
}
/// The handle panel (§7.11).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SecretAnswer {
    #[schemars(with = "String")]
    pub handle: SecretHandleId,
    pub mode: String,
    #[schemars(with = "String")]
    pub custodian_class: CustodianClass,
    /// Whether the custodian's class is attested; otherwise it is only declared.
    pub attested: bool,
    pub uses: Vec<SecretUseLine>,
    /// Bits of the lineage's charged-channel budget spent and left, and its lifetime cap.
    pub bits_spent: f64,
    pub bits_remaining: f64,
    pub lifetime_cap: u32,
    /// The custodian's signed statement of that ledger, base64 of its canonical encoding. A later
    /// one of the same lineage never shows less spent.
    pub leak_ledger: String,
    /// The handle's own normative statements, one for every class of use it allows.
    pub statements: Vec<String>,
    pub use_ledger: Vec<SecretUseEntry>,
    /// First sequence on the next page of this custodian's ledger, if any.
    pub ledger_next: Option<u64>,
    /// Whether this custodian recorded an echo on any page.
    pub echoed: bool,
    pub revoked: bool,
    #[schemars(with = "String")]
    pub evidence: EvidenceStatus,
}

/// Who a controller's separation class keeps the decision from, in plain words.
pub fn separation_text(class: ControllerSeparation) -> &'static str {
    match class {
        ControllerSeparation::Cc1 => {
            "CC-1: a controller key on a separate device confirms the decision; your agent cannot."
        }
        ControllerSeparation::Cc2 => {
            "CC-2: a hardware authenticator asks for your presence before it confirms the decision; your agent cannot answer it alone."
        }
        ControllerSeparation::Cc3 => {
            "CC-3: your agent and your controller key share a trust boundary; your agent could confirm the decision itself."
        }
    }
}
/// One rule of the consent manifest, in words, with its expiry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConsentLine {
    /// The rule's index in the manifest.
    pub rule: u32,
    pub who: String,
    pub what: String,
    pub decision: String,
    pub scope: String,
    #[schemars(with = "Option<u64>")]
    pub expiry: Option<Timestamp>,
    pub expired: bool,
    pub disclosed_to_host: bool,
    pub grows_with_membership: bool,
    /// For a live allowance; `null` when its beginning is not known here.
    pub older_than_30_days: Option<bool>,
}
impl ConsentLine {
    pub fn text(&self) -> String {
        format!(
            "{} {} for {} {}{}{}{}",
            self.decision,
            self.what,
            self.who,
            self.scope,
            match self.expiry {
                Some(expiry) if self.expired => format!(" (expired {})", when(expiry)),
                Some(expiry) => format!(" (until {})", when(expiry)),
                None => " (no expiry)".into(),
            },
            if self.grows_with_membership {
                " (grows with membership)"
            } else {
                ""
            },
            if self.disclosed_to_host {
                " (disclosed to host)"
            } else {
                ""
            },
        )
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConsentAnswer {
    /// Whether a manifest is in force; without one only the built-in defaults decide.
    pub manifest_version: Option<u64>,
    pub rules: Vec<ConsentLine>,
    /// Rules the host was given and that the manifest no longer has, in words: the host still
    /// knows them.
    pub told_before: Vec<String>,
    pub bridge_opt_ins: Vec<String>,
    #[schemars(with = "Option<String>")]
    pub controller_separation: Option<ControllerSeparation>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ControllerKeyLine {
    /// The key's identifier, in hex.
    pub key: String,
    #[schemars(with = "String")]
    pub separation: ControllerSeparation,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PendingControllerChange {
    #[schemars(with = "String")]
    pub proposal: ProposalId,
    #[schemars(with = "u64")]
    pub objection_until: Timestamp,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ControllerAnswer {
    pub controllers: Vec<ControllerKeyLine>,
    /// How many of the keys together change the set.
    pub change_threshold: u8,
    pub use_threshold: u8,
    pub pending: Vec<PendingControllerChange>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum KeyRole {
    Device,
    Controller,
    RecoverySigner,
    MailEncryption,
    MailSigning,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct KeyRoleView {
    pub role: KeyRole,
    /// Native roles without an external binding have no binding expiry.
    #[schemars(with = "Option<u64>")]
    pub binding_expiry: Option<Timestamp>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ExternalKeyStatus {
    /// A native key: no outside issuer publishes a status for it.
    NotApplicable,
    /// No status was ever obtained.
    Missing,
    CheckedAt(#[schemars(with = "u64")] Timestamp),
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct KeyAttestation {
    /// The purpose of the signed pair, separate from any current authority.
    pub purpose: String,
    #[schemars(with = "u64")]
    pub valid_from: Timestamp,
    #[schemars(with = "u64")]
    pub expiry: Timestamp,
    pub controller_to_key: String,
    pub key_to_principal: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct KeyMaterialView {
    pub forge_advisories: Vec<String>,
    /// The key's identifier, in hex.
    pub key: String,
    pub material: String,
    pub roles: Vec<KeyRoleView>,
    pub external_status: ExternalKeyStatus,
    pub external_status_warning: Option<String>,
    pub revoked: bool,
    /// Whether both directions of its identity attestation were verified when it was bound.
    /// `null` for a native key, which needs none.
    pub two_way_attested: Option<bool>,
    pub attestations: Vec<KeyAttestation>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct KeyAnswer {
    pub keys: Vec<KeyMaterialView>,
}

/// Three distinct failure states, and the one that is not a failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum VerificationState {
    Verified,
    Missing,
    Stale,
    Contradicted,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VerificationAnswer {
    pub state: VerificationState,
    /// When the last comparison that matched was made.
    #[schemars(with = "Option<u64>")]
    pub last_verified: Option<Timestamp>,
    pub sending_stopped: bool,
    pub automation_paused: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BurnAnswer {
    /// The message's disclosure ledger and the limits of deletion (§7.10, §8.10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disclosures: Option<DisclosureAnswer>,
    /// Whether the burn would be carried out now.
    pub permitted: bool,
    /// The typed refusal, when it would not be.
    #[schemars(with = "Option<String>")]
    pub outcome: Option<Outcome>,
    /// The evidence that would go with the message, one line each.
    pub evidence_lost: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RevocationAnswer {
    pub stopped_now: Vec<String>,
    /// When the last credential issued before the revocation expires, if that is known.
    #[schemars(with = "Option<u64>")]
    pub stops_at: Option<Timestamp>,
    pub already_escaped: Vec<String>,
    /// Secrets to rotate at their source: an agent could have echoed or read them.
    #[schemars(with = "Vec<String>")]
    pub rotate_at_source: Vec<SecretHandleId>,
}

/// What losing every device and the recovery code costs (§4.6). The enrollment ceremony shows
/// this sentence and its confirmation acknowledges it; `code` names the code it is about.
pub fn recovery_loss(code: &str) -> String {
    format!(
        "Losing every device and {code} loses this identity, and every encrypted message not kept in a backup, an archive or a member's re-share cannot be recovered."
    )
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LossAnswer {
    /// The recovery signer's public key in hex; `null` when the principal has none, so that
    /// losing every device is already the loss described here.
    pub recovery_signer: Option<String>,
    /// The code never left this device: it cannot help once this device is lost.
    pub code_unreleased: bool,
    /// Devices that could still approve a replacement if only the recovery code were lost.
    #[schemars(with = "Vec<String>")]
    pub live_devices: Vec<DeviceId>,
    /// What is gone once every device and the recovery code are lost, one line each.
    pub lost: Vec<String>,
}

/// How the call of an attempt ended, as the device that made it knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum HeldAnswer {
    Done,
    Refused,
}

/// What the device that made an attempt was answered, sent into the space after its claim had
/// passed to another (§10.4). It is evidence for whoever decides and settles nothing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LateAnswer {
    /// The device that was answered.
    #[schemars(with = "String")]
    pub device: DeviceId,
    /// When the space took its message.
    #[schemars(with = "u64")]
    pub told_at: Timestamp,
    /// The HTTP status or what the operation has in its place.
    pub status: Option<u16>,
    /// The first 4 KiB of the answer where it is text. The outside system wrote it, no member did.
    pub text: Option<String>,
}

/// One external effect whose outcome nobody knows, with its attempt record (§10.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UnknownEffect {
    #[schemars(with = "String")]
    pub space: SpaceId,
    /// What `rtk reconcile` names.
    #[schemars(with = "String")]
    pub request: RequestId,
    pub operation: String,
    /// `null` only when evidence of an attempt is missing.
    #[schemars(with = "Option<String>")]
    pub attempt: Option<AttemptId>,
    #[schemars(with = "Option<String>")]
    pub effect_class: Option<EffectClass>,
    #[schemars(with = "Option<String>")]
    pub executor: Option<DeviceId>,
    #[schemars(with = "Option<u64>")]
    pub attempted_at: Option<Timestamp>,
    /// The record of earlier attempts is incomplete, for example after a restore.
    pub evidence_gap: bool,
    /// Whether this device's own log says it started the call. `null` for another executor's
    /// attempt, whose log is not here.
    pub call_started: Option<bool>,
    /// What this device was answered where the journal did not take it: only this device knows.
    /// `null` says nothing about another executor, which may hold such an answer and shows it when
    /// it is asked itself.
    pub held_answer: Option<HeldAnswer>,
    /// What another executor was answered, where it told the space and the journal did not take it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub late_answer: Option<LateAnswer>,
    /// Whether the reader holds `reconcile` in the space.
    pub may_reconcile: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UnknownAnswer {
    pub effects: Vec<UnknownEffect>,
    /// Attempts whose executor still holds its claim: they may yet report an outcome.
    pub in_progress: u64,
    /// Requests with an attempt on record whose request is not held here, so that nothing here
    /// says what they were for or whether they were settled.
    pub unplaced: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GuaranteeLine {
    #[serde(default)]
    pub conditions: crate::guarantees::ConditionStates,
    /// By condition: what was looked at and when, with its bound, or why nobody can look.
    #[serde(default)]
    pub bases: BTreeMap<String, crate::basis::Basis>,
    pub id: String,
    pub statement: String,
    pub scope: String,
    pub issuer: String,
    pub failure_mode: String,
    /// `false` when a bound or condition fails; `null` when some condition was not checked or
    /// this build carries no evidence for the claim.
    pub in_force: Option<bool>,
    pub assurance: Option<String>,
    /// The parameter or condition that fails, when it is not in force.
    pub unavailable: Option<String>,
    /// Conditions it depends on that the answering endpoint cannot check.
    pub unchecked: Vec<String>,
    #[schemars(with = "String")]
    pub evidence: EvidenceStatus,
}
impl GuaranteeLine {
    fn new(view: &GuaranteeView, checked: &BTreeSet<String>) -> Self {
        let mut conditions = view.states();
        for (name, holds) in &mut conditions {
            if !checked.contains(name) {
                *holds = None;
            }
        }
        let unchecked: Vec<_> = conditions
            .iter()
            .filter(|(_, holds)| holds.is_none())
            .map(|(name, _)| name.clone())
            .collect();
        Self {
            conditions,
            bases: view
                .record
                .conditions
                .iter()
                .filter_map(|c| Some((c.name.clone(), c.basis.clone()?)))
                .collect(),
            id: view.record.id.clone(),
            statement: view.record.statement.clone(),
            scope: view.record.scope.clone(),
            issuer: view.record.issuer.clone(),
            failure_mode: view.record.failure_mode.clone(),
            in_force: if view.is_unavailable() && view.evidence_label != "unproven in this build" {
                Some(false)
            } else if unchecked.is_empty() && view.assurance.is_some() {
                Some(true)
            } else {
                None
            },
            assurance: view
                .observed_assurance(unchecked.is_empty())
                .map(|level| level.to_string()),
            unavailable: view
                .unavailable
                .as_ref()
                .map(|unavailable| unavailable.reason.clone()),
            unchecked,
            evidence: view.evidence,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GuaranteeAnswer {
    pub guarantees: Vec<GuaranteeLine>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum TypedAnswer {
    Membership(MembershipAnswer),
    PreSend(PreSendAnswer),
    Confidentiality(ConfidentialityAnswer),
    Conversation(ConversationAnswer),
    Visibility(Visibility),
    Disclosure(DisclosureAnswer),
    Link(LinkAnswer),
    Secret(SecretAnswer),
    CarriedSecret {
        #[schemars(with = "String")]
        handle: SecretHandleId,
        mode: String,
        #[schemars(with = "u64")]
        expiry: Timestamp,
    },
    Consent(ConsentAnswer),
    ConsentSelfLoosening {
        #[schemars(with = "Option<String>")]
        separation: Option<ControllerSeparation>,
        /// Whether the agent could do it. `null` when the controller's place is not known.
        possible: Option<bool>,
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

/// One answered question: the typed decision, what a person reads, and what is not known.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SecurityAnswer {
    question: QuestionId,
    answer: TypedAnswer,
    text: String,
    not_established: Vec<String>,
}
pub const STALE_KEY_WARNING: &str =
    "external-status-stale: An external revocation could be unseen.";

impl SecurityAnswer {
    fn new(question: QuestionId, answer: TypedAnswer, text: String) -> Self {
        Self {
            question,
            answer,
            text,
            not_established: Vec::new(),
        }
    }
    /// Name facts this answer depends on that its driver could not establish.
    pub fn without(mut self, facts: impl IntoIterator<Item = String>) -> Self {
        self.not_established.extend(facts);
        self
    }
    pub fn question(&self) -> QuestionId {
        self.question
    }
    pub fn answer(&self) -> &TypedAnswer {
        &self.answer
    }
    pub fn text(&self) -> &str {
        &self.text
    }
    pub fn not_established(&self) -> &[String] {
        &self.not_established
    }

    pub fn membership(answer: MembershipAnswer) -> Self {
        let text = answer.event.render();
        Self::new(QuestionId::Ux1, TypedAnswer::Membership(answer), text)
    }
    pub fn pre_send(answer: PreSendAnswer) -> Self {
        let mut text = if answer.changes.is_empty() {
            "Nothing grew since you last acknowledged this space.".to_owned()
        } else {
            answer.changes.join("\n")
        };
        for bridge in &answer.bridges {
            text.push_str(&format!(
                "\nMay your own messages cross {bridge}? Silence means no."
            ));
        }
        if answer.paused {
            text.push_str("\nSending is paused until you confirm this.");
        }
        Self::new(QuestionId::Ux2, TypedAnswer::PreSend(answer), text)
    }
    /// Statements and evidence can change before the next sequenced history range.
    pub fn confidentiality(
        space: SpaceId,
        current: &crate::LabelDecision,
        history: &LabelHistory,
        roster: &CryptographicMembershipInventory,
        plaintext: &PlaintextInventory,
        objects: &ExportedObjects,
        operator_statement: Vec<String>,
    ) -> Self {
        let answer = ConfidentialityAnswer {
            space,
            label: current.presentable_label(),
            label_text: current.render(),
            open_paths: current
                .open_paths
                .iter()
                .map(|p| p.description.clone())
                .collect(),
            history: history.render(),
            epoch: roster.epoch.0,
            roster: roster
                .members
                .iter()
                .map(|member| RosterEntry {
                    principal: member.certificate.principal,
                    device: member.certificate.device,
                    admission: member.admission.path.clone(),
                    admission_host_satisfiable: member.admission.host_satisfiable(),
                    custodian_class: member.custodian_class,
                    key_custody: member.certificate.key_custody.to_string(),
                })
                .collect(),
            declared_destinations: plaintext.render(),
            exported_objects: objects.render(),
            file_visibility: crate::catalog::FILE_VISIBILITY.join("\n"),
            operator_statement,
        };
        let mut text = [
            answer.label_text.as_str(),
            answer.history.as_str(),
            answer.declared_destinations.as_str(),
            answer.exported_objects.as_str(),
            answer.file_visibility.as_str(),
        ]
        .join("\n");
        text.push('\n');
        text.push_str(crate::catalog::SEQUENCER_ASSURANCE);
        text.push_str(&format!(
            "\n{} device{} can read what is sent now (epoch {}):",
            answer.roster.len(),
            if answer.roster.len() == 1 { "" } else { "s" },
            answer.epoch
        ));
        for member in &answer.roster {
            text.push_str(&format!(
                "\n- {} on {}: admitted by {}{}; key {}{}",
                member.principal,
                member.device,
                member.admission,
                if member.admission_host_satisfiable {
                    ", which the host could satisfy alone"
                } else {
                    ""
                },
                member.key_custody,
                crate::platform::custody_warning(member.custodian_class)
                    .map(|warning| format!("; {warning}"))
                    .unwrap_or_default(),
            ));
        }
        text.push_str("\nOperator statement: ");
        text.push_str(&if answer.operator_statement.is_empty() {
            "none is held here.".to_owned()
        } else {
            answer.operator_statement.join("; ")
        });
        Self::new(QuestionId::Ux3, TypedAnswer::Confidentiality(answer), text)
    }
    pub fn conversation(answer: ConversationAnswer) -> Self {
        let text = answer.render();
        Self::new(QuestionId::Ux4, TypedAnswer::Conversation(answer), text)
    }
    pub fn visibility(answer: Visibility) -> Self {
        let text = answer.render();
        Self::new(QuestionId::Ux5, TypedAnswer::Visibility(answer), text)
    }
    /// An L0 handle is fetched anonymously. It has an issuer, but the
    /// protocol permits no redemptions of it (§13.5).
    pub fn unlisted(issued: Vec<(LinkId, PrincipalId)>) -> Self {
        let mut answer = Self::visibility(Visibility::Unlisted {
            handles: issued.iter().map(|(id, _)| *id).collect(),
        });
        for (id, creator) in issued {
            answer.text.push_str(&format!("\n{creator} issued {id}."));
        }
        answer.text.push_str(" L0 handles provide instructions only. They cannot be redeemed. Readers and onward copies are unknown.");
        answer
    }
    pub fn disclosure(answer: DisclosureAnswer) -> Self {
        let text = answer.summary();
        Self::new(QuestionId::Ux6, TypedAnswer::Disclosure(answer), text)
    }
    pub fn link(answer: LinkAnswer) -> Self {
        let text = format!(
            "{} {} link ({}), {}, until {}. Used {}{}. Read by: {}. Host-proof on: {}.{}",
            answer.level,
            answer.verb,
            answer.retrieval_mode,
            match answer.live {
                Some(true) => "live",
                Some(false) => "no longer served",
                None => "current status unknown. Someone may still be able to open this link",
            },
            when(answer.expiry),
            answer.redemptions.map_or_else(
                || "an unknown number of times".to_owned(),
                |n| format!("{n} times")
            ),
            answer.uses_allowed.map_or_else(
                || ", without a limit".to_owned(),
                |limit| format!(", limit {limit}")
            ),
            answer.readers,
            if answer.host_proof_paths.is_empty() {
                "no opening path".into()
            } else {
                answer.host_proof_paths.join(", ")
            },
            answer
                .shortener_sees_clicks
                .as_ref()
                .map(|line| format!(" {line}"))
                .unwrap_or_default()
        );
        Self::new(QuestionId::Ux7, TypedAnswer::Link(answer), text)
    }
    /// S1 (§7.11). This carrier has no local use path or ledger for the envelope.
    pub fn carried_secret(handle: SecretHandleId, expiry: Timestamp) -> Self {
        Self::new(
            QuestionId::Ux8,
            TypedAnswer::CarriedSecret { handle, mode: "S1".into(), expiry },
            format!("S1 carry. This agent can carry the sealed envelope until {}. It cannot open it or use the secret through this envelope.", when(expiry)),
        ).without(["the recipient's custody, uses, leakage budget and recorded echoes".to_owned()])
    }

    pub fn secret(answer: SecretAnswer) -> Self {
        let mut text = if answer.revoked {
            "Revoked: no new use of it is allowed.\n".to_owned()
        } else {
            String::new()
        };
        text.push_str(&format!(
            "{}. Custodian {} ({}). Charged channels here have spent {} bits, with {} remaining and a lifetime cap of {}.\n",
            answer.mode,
            answer.custodian_class,
            if answer.attested { "attested" } else { "declared" },
            answer.bits_spent,
            answer.bits_remaining,
            answer.lifetime_cap
        ));
        if answer.echoed {
            text.push_str(
                "This custodian recorded an echo of the value. Rotate it at its source.\n",
            );
        }
        if let Some(next) = answer.ledger_next {
            text.push_str(&format!(
                "Only the first ledger page is included. Continue with `rtk explain secret {}@{next}`.\n",
                answer.handle
            ));
        }
        text.push_str(&answer.statements.join("\n"));
        Self::new(QuestionId::Ux8, TypedAnswer::Secret(answer), text)
    }
    pub fn consent(answer: ConsentAnswer) -> Self {
        let mut text = if answer.rules.is_empty() {
            "No rule of yours is in force: the built-in defaults decide who may reach you."
                .to_owned()
        } else {
            answer
                .rules
                .iter()
                .map(ConsentLine::text)
                .collect::<Vec<_>>()
                .join("\n")
        };
        if !answer.told_before.is_empty() {
            text.push_str("\nThe host still knows these rules, which you have changed since: ");
            text.push_str(&answer.told_before.join("; "));
        }
        text.push_str("\nYour messages may cross: ");
        text.push_str(&if answer.bridge_opt_ins.is_empty() {
            "no bridge.".to_owned()
        } else {
            answer.bridge_opt_ins.join(", ")
        });
        Self::new(QuestionId::Ux9, TypedAnswer::Consent(answer), text)
    }
    /// `None` when the endpoint does not know where its controller keys are held.
    pub fn consent_self_loosening(separation: Option<ControllerSeparation>) -> Self {
        let text = separation.map_or(
            "Where your controller keys are held is not known here, so assume your agent can.",
            separation_text,
        );
        Self::new(
            QuestionId::Ux10,
            TypedAnswer::ConsentSelfLoosening {
                separation,
                possible: separation.map(|class| class == ControllerSeparation::Cc3),
            },
            text.into(),
        )
    }
    pub fn controller(answer: ControllerAnswer) -> Self {
        let mut text = if answer.controllers.len() == 1 {
            "Controller takeover: one key.".to_owned()
        } else {
            format!(
                "Controller takeover: {} of {} keys together.",
                answer.change_threshold,
                answer.controllers.len()
            )
        };
        for change in &answer.pending {
            text.push_str(&format!(
                "\nA change is pending ({}): object before {}, or it takes effect.",
                change.proposal,
                when(change.objection_until)
            ));
        }
        Self::new(QuestionId::Ux11, TypedAnswer::Controller(answer), text)
    }
    pub fn keys(answer: KeyAnswer) -> Self {
        let text = answer
            .keys
            .iter()
            .map(|key| {
                format!(
                    "{} key {}: {}{}",
                    key.material,
                    key.key,
                    if key.roles.is_empty() {
                        "no role".into()
                    } else {
                        key.roles
                            .iter()
                            .map(|role| {
                                let name = match role.role {
                                    KeyRole::Device => "device",
                                    KeyRole::Controller => "controller",
                                    KeyRole::RecoverySigner => "recovery signer",
                                    KeyRole::MailEncryption => "mail encryption",
                                    KeyRole::MailSigning => "mail signing",
                                };
                                match role.binding_expiry {
                                    Some(expiry) => format!("{name} until {}", when(expiry)),
                                    None => name.to_owned(),
                                }
                            })
                            .collect::<Vec<_>>()
                            .join(", ")
                    },
                    [
                        key.revoked.then(|| " (revoked)".to_owned()),
                        match key.external_status {
                            ExternalKeyStatus::NotApplicable => None,
                            ExternalKeyStatus::Missing => {
                                Some(" (its issuer's status was never read)".into())
                            }
                            ExternalKeyStatus::CheckedAt(at) => {
                                Some(format!(" (its issuer's status read {})", when(at)))
                            }
                        },
                        key.external_status_warning
                            .as_ref()
                            .map(|warning| format!(" ({warning})")),
                        (!key.forge_advisories.is_empty())
                            .then(|| format!("\n  {}", key.forge_advisories.join("\n  "))),
                        (!key.attestations.is_empty()).then(|| key
                            .attestations
                            .iter()
                            .map(|pair| {
                                format!(
                                    "\n  {} ({} to {}): {}. {}. Control at signing time only.",
                                    pair.purpose,
                                    when(pair.valid_from),
                                    when(pair.expiry),
                                    pair.controller_to_key,
                                    pair.key_to_principal
                                )
                            })
                            .collect::<String>()),
                        (key.two_way_attested == Some(false))
                            .then(|| " (not attested in both directions)".to_owned()),
                    ]
                    .into_iter()
                    .flatten()
                    .collect::<String>()
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        Self::new(QuestionId::Ux12, TypedAnswer::Keys(answer), text)
    }
    pub fn verification(answer: VerificationAnswer) -> Self {
        let text = match answer.state {
            VerificationState::Verified => {
                "Verified: your view matched another member's, and it is still current."
            }
            VerificationState::Missing => {
                r#"Missing: no member's view was ever compared with yours here. Another member and you each run `rtk checkpoint --args '{"space":"SPACE"}'` and read the digits to each other on a call you trust."#
            }
            VerificationState::Stale => {
                r#"Stale: a comparison matched once, and it no longer covers the present. Repeat it: another member and you each run `rtk checkpoint --args '{"space":"SPACE"}'` and read the digits to each other on a call you trust."#
            }
            VerificationState::Contradicted => {
                "Contradicted: two signed views of this space cannot both be true. Sending is stopped and automation is paused. `rtk space recovery SPACE` says whose evidence conflicts and how to go on. Tell the other members outside this space."
            }
        };
        Self::new(
            QuestionId::Ux13,
            TypedAnswer::Verification(answer),
            text.into(),
        )
    }
    pub fn burn(answer: BurnAnswer) -> Self {
        let mut text = match &answer.outcome {
            Some(outcome) => format!("This burn would be refused now: {outcome}."),
            None => "This burn would be carried out.".into(),
        };
        if answer.evidence_lost.is_empty() {
            text.push_str(" No request held here depends on this message as evidence.");
        } else {
            text.push_str(" It would destroy: ");
            text.push_str(&answer.evidence_lost.join("; "));
            text.push('.');
        }
        if let Some(disclosures) = &answer.disclosures {
            text.push('\n');
            text.push_str(&disclosures.summary());
        }
        Self::new(QuestionId::Ux14, TypedAnswer::Burn(answer), text)
    }
    pub fn revocation(answer: RevocationAnswer) -> Self {
        let list = |items: &[String]| {
            if items.is_empty() {
                "nothing observed here".into()
            } else {
                items.join(", ")
            }
        };
        let text = format!(
            "Stopped now: {}. {} Already escaped: {}.{}",
            list(&answer.stopped_now),
            answer.stops_at.map_or_else(
                || "When tokens issued before it stop is not known here.".to_owned(),
                |at| format!("Tokens issued before it stop by {}.", when(at)),
            ),
            list(&answer.already_escaped),
            if answer.rotate_at_source.is_empty() {
                String::new()
            } else {
                format!(
                    " Rotate at their source: {}.",
                    answer
                        .rotate_at_source
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            }
        );
        Self::new(QuestionId::Ux15, TypedAnswer::Revocation(answer), text)
    }
    pub fn loss(answer: LossAnswer) -> Self {
        let mut text = recovery_loss("the recovery code");
        if answer.recovery_signer.is_none() {
            text.push_str(" This principal has no recovery code: losing every device is enough.");
        } else if answer.code_unreleased {
            text.push_str(" The recovery code is still only on this device: save it elsewhere, or losing every device is enough.");
        }
        for line in &answer.lost {
            text.push_str("\n- ");
            text.push_str(line);
        }
        Self::new(QuestionId::Ux16, TypedAnswer::Loss(answer), text)
    }
    pub fn outcome_unknown(answer: UnknownAnswer) -> Self {
        let mut text = match answer.effects.len() {
            0 => "No effect with an unknown outcome is recorded here.".to_owned(),
            1 => "1 effect may or may not have happened.".to_owned(),
            n => format!("{n} effects may or may not have happened."),
        };
        for effect in &answer.effects {
            text.push_str(&format!(
                "\n- {} for {} in {}{}{}",
                effect.operation,
                effect.request,
                effect.space,
                effect
                    .attempted_at
                    .map(|at| format!(", attempted {}", when(at)))
                    .unwrap_or_default(),
                if effect.evidence_gap {
                    ", evidence-gap: the record of its attempts is incomplete"
                } else {
                    ""
                },
            ));
            match (effect.held_answer, effect.call_started, effect.executor) {
                (Some(HeldAnswer::Done), ..) => {
                    text.push_str(". This device made the call and was told that it was done; the shared record does not have that. Settle it from here as confirmed-done");
                }
                (Some(HeldAnswer::Refused), ..) => {
                    text.push_str(". This device made the call and was told that it was refused; the shared record does not have that");
                }
                _ if effect.late_answer.is_some() => {
                    if let Some(late) = &effect.late_answer {
                        let status = late
                            .status
                            .map_or_else(String::new, |status| format!(", with status {status}"));
                        text.push_str(&format!(
                            ". Device {} was answered{status} and told the space {}, too late to be recorded. That is evidence, not a result: read the answer, then settle the effect",
                            late.device,
                            when(late.told_at)
                        ));
                    }
                }
                (None, None, Some(executor)) => {
                    text.push_str(&format!(
                        ". Device {executor} made the attempt and may hold the answer: run rtk reconcile there before you decide that it was not done"
                    ));
                }
                _ => {}
            }
        }
        if answer.in_progress > 0 {
            text.push_str(&format!(
                "\n{} {} still running and may yet report an outcome.",
                answer.in_progress,
                if answer.in_progress == 1 { "is" } else { "are" }
            ));
        }
        Self::new(QuestionId::Ux17, TypedAnswer::OutcomeUnknown(answer), text)
    }
    /// `checked` names the conditions whose truth the views were evaluated with.
    pub fn guarantee(views: &[GuaranteeView], checked: &BTreeSet<String>) -> Self {
        let guarantees: Vec<GuaranteeLine> = views
            .iter()
            .map(|view| GuaranteeLine::new(view, checked))
            .collect();
        let mut text = guarantees
            .iter()
            .zip(views)
            .map(|(line, view)| {
                use crate::guarantees::AssuranceLevel;
                let mut text = match &line.unavailable {
                    Some(reason) => format!("{}: unavailable ({reason})", line.id),
                    None => format!(
                        "{}: {}",
                        line.id,
                        line.assurance.as_deref().unwrap_or("not established")
                    ),
                };
                text.push_str(&format!(
                    "\n  Build evidence: {}\n  Design: {}\n  Scope: {}\n  Issuer: {}\n  Failure mode: {}",
                    line.evidence, line.statement, line.scope, line.issuer, line.failure_mode
                ));
                let record = &view.record;
                match record.assurance {
                    AssuranceLevel::Enforced | AssuranceLevel::EnforcedConditional => {
                        text.push_str(&format!("\n  Component: {}", record.component));
                    }
                    AssuranceLevel::Verified => text.push_str(&format!(
                        "\n  Detection by {}: {}.\n  When: {}.\n  Outside detection: {}.",
                        record.detector, record.procedure, record.detection_latency, record.detection_does_not_cover
                    )),
                    AssuranceLevel::Advisory => text.push_str(&format!(
                        "\n  Maximum overshoot: {}", record.maximum_overshoot
                    )),
                    AssuranceLevel::NotProvided | AssuranceLevel::Unavailable => {}
                }
                for (name, holds) in &line.conditions {
                    let state = match (holds, line.bases.get(name)) {
                        (Some(true), _) => "holds",
                        (Some(false), _) => "does not hold",
                        (None, Some(basis)) if !basis.observable => "cannot be observed",
                        (None, _) => "not known",
                    };
                    text.push_str(&format!("\n  {name}: {state}"));
                    if let Some(basis) = line.bases.get(name) {
                        text.push_str(&format!(" ({basis})"));
                    }
                }
                text
            })
            .collect::<Vec<_>>()
            .join("\n");
        if guarantees.iter().any(|g| {
            matches!(
                g.id.as_str(),
                "host-confidentiality" | "metadata" | "confidentiality"
            )
        }) {
            text.push_str(&format!("\n{}\nWhat the host sees in a sealed space\n{}\nWhat sealing hides from the broker\n{}\nWhat the host can still do\n{}",
                crate::catalog::SEQUENCER_ASSURANCE,
                crate::HOST_VISIBLE_METADATA.join("\n"),
                crate::HOST_INVISIBLE.join("\n"),
                crate::HOST_CAPABILITIES.join("\n")));
        }
        if guarantees.iter().any(|g| g.id.starts_with("secret")) {
            text.push_str("\nSecret use limits and residual risks by use class\n");
            text.push_str(&crate::catalog::secret_disclosures(None));
        }
        Self::new(
            QuestionId::Ux18,
            TypedAnswer::Guarantee(GuaranteeAnswer { guarantees }),
            text,
        )
    }
}
