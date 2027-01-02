use super::*;
use crate::schema::Via;
use rtk_types::*;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Bootstrap a local identity and solo space. Recovery material is delivered on a separated channel.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpRequest {
    pub broker: Option<String>,
    pub display_name: Option<String>,
}

/// Bootstrap result; no recovery code or private key is serialized.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct UpResult {
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    #[schemars(with = "Via<DeviceId>")]
    pub device: DeviceId,
    pub solo: SpaceView,
    pub embedded_broker: bool,
    /// Releases the recovery code this device made. None where the identity already has a code that
    /// is not kept here; `recovery_note` says so.
    #[schemars(with = "Option<Via<ProposalId>>")]
    pub recovery_proposal: Option<ProposalId>,
    pub recovery_note: Option<String>,
    pub consent: ConsentStanding,
    pub classes: ClassReport,
}

/// Who reviewed what this principal accepts from others, and until when that holds (§25 F3).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ConsentStanding {
    pub state: ConsentReviewState,
    /// The last day on which allowances are issued again without a new review.
    #[schemars(with = "Option<Via<Timestamp>>")]
    pub due: Option<Timestamp>,
    pub explanation: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ConsentReviewState {
    /// A person: every introduction and invitation asks.
    AskedEachTime,
    /// The reference manifest, which nobody approved.
    Unreviewed,
    /// A version signed with a controller key this installation holds.
    SelfReviewed,
    /// A version signed with a controller key that is kept elsewhere.
    Reviewed,
    /// The review ended, and allowances run out.
    Lapsed,
}

/// Earned classes and their basis, computed only by the daemon platform classifier.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ClassReport {
    /// Stable identifier from the daemon classifier. None means a legacy peer did not report
    /// the construction; it must never be interpreted as evidence for a stronger class.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub construction_id: Option<String>,
    #[schemars(with = "Via<EnforcementClass>")]
    pub enforcement: EnforcementClass,
    #[schemars(with = "Via<CustodianClass>")]
    pub custodian: CustodianClass,
    #[schemars(with = "Via<ControllerSeparation>")]
    pub controller: ControllerSeparation,
    #[schemars(with = "Via<DelegateClass>")]
    pub delegate: DelegateClass,
    pub basis: ClassBasis,
    #[schemars(with = "Vec<Via<CapabilityId>>")]
    pub unavailable: Vec<CapabilityId>,
    /// Why this installation gives no S2 custody, or what its custodian class does not cover.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s2_guidance: Option<String>,
    /// Why X2 confinement is unavailable for this endpoint, even if a separate tool can run confined.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x2_unavailable: Option<String>,
}

/// Install the signed distribution; system installation requires OS consent.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InstallRequest {
    pub system: bool,
}

/// Request a daemon role transition through its supervisor.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DaemonRequest {
    pub role: DaemonRole,
}

/// The last mirror pass for an attached bridge stopped (§8.5, §17.6).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct MirrorWait {
    #[schemars(with = "Via<RegistrationId>")]
    pub registration: RegistrationId,
    #[schemars(with = "Via<Timestamp>")]
    pub since: Timestamp,
    #[schemars(with = "Via<Outcome>")]
    pub outcome: Outcome,
}

/// Device generation comparison (§4.6). An absent count means no such evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DeviceCheckpoint {
    pub local: u64,
    pub broker: Option<u64>,
    pub member: Option<u64>,
    pub regressed: bool,
}

/// Observed role state, without process credentials.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DaemonStatus {
    /// Native service process only. This supplies no agent execution class.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_confinement: Option<String>,
    /// The installed custodian's own observation, when it answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custodian_confinement: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_checkpoint: Option<DeviceCheckpoint>,
    /// The principal is on probation and may do less until that ends (§13.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probation: Option<Probation>,
    /// Why this device's keys go without the security chip of the machine they were made on (PRD
    /// §4.4), and how a device that is set up later gets it. Absent where they use it, or where the
    /// machine had none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chip_unused: Option<String>,
    /// Why the custodian cannot serve secrets while messaging continues.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets_unavailable: Option<String>,
    /// What this device's server refuses since it was restored or lost part of its journals, and
    /// who ends that (PRD §19). Absent while it serves everything, as far as it was last heard.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_restricted: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mirror_waits: Vec<MirrorWait>,
    /// Controller, should this agent answer this message? Inspect it before directing a reply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<MessageRef>>")]
    pub reply_review: Option<MessageRef>,
    /// A detail-key retirement pass failed and awaits retry (PRD §7.10/C1).
    pub retirement_overdue: bool,
    pub running: Vec<DaemonRole>,
    pub classes: ClassReport,
    /// What the endpoint's broker client stopped at because it could not handle it. Absent while
    /// nothing is held.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held: Option<Held>,
    /// What certifies an agent of this installation, should have been renewed by now and was not
    /// (PRD §4.1, §4.7). Absent while every renewal happens when it is due.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expiring: Vec<Expiring>,
    /// How far this machine's clock is from its broker's. Absent while they agree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock: Option<ClockDifference>,
    /// Spaces this device, restored from an older copy, has not been readmitted to yet (PRD §4.6).
    /// Until each took it back, no E2/E3 work and no secret use starts in any space. A space where
    /// nobody readmits it, because it was removed there meanwhile or no member it knew is left, is
    /// given up with `space.leave`; its members may invite the device again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(with = "Vec<Via<SpaceId>>")]
    pub rejoining: Vec<SpaceId>,
    /// Spaces that this device was taken out of and learned so within the last week, and those whose
    /// server says so without showing a member's signature. Absent while there are none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removals: Vec<RemovedFrom>,
    /// Spaces made here that the server does not have, because publishing them failed. What is
    /// written there waits on this device, and nobody can be let in. Absent while there are none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unpublished: Vec<UnpublishedSpace>,
    /// Spaces that stopped because evidence in them conflicts (PRD §7.7): those of this
    /// installation until a person acknowledges it or goes on in a new space, and, where this is
    /// the organization's identity authority, those that members' devices reported within the last
    /// 30 days. Absent while there are none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stopped: Vec<StoppedSpace>,
    /// Organizations whose root is another at the server than here (PRD §18.6). Absent while they
    /// agree.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub org_roots: Vec<OrgRootDifference>,
    /// The organizations of other servers whose people may share spaces with those of this one, as
    /// the administrator's installed list names them (PRD §18.1). Absent while there are none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub partners: Vec<PartnerOrganization>,
    /// Why the installed list of partners does not count, so that nobody of another organization is
    /// trusted. Absent while it counts, or none is installed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partners_refused: Option<PartnersRefused>,
    /// Why the custodian refused the partner list or could not confirm its status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custodian_partners_refused: Option<PartnersRefused>,
    /// First recovery codes that the identity journal of an agent of this installation names and
    /// that were not made here (PRD §4.6, §7.6). `device.alerts` lists them too. Absent while there
    /// are none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub foreign_codes: Vec<ForeignRecoveryCode>,
    /// Those of them that were accepted since, for good: an agent could have linked a device of its
    /// own and accepted one there (PRD §20.1). Absent while there are none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accepted_codes: Vec<AcceptedRecoveryCode>,
    /// What the key log says of an identity of this installation and no device here did, or two
    /// versions of that log which cannot both be true (PRD §7.6, §20). `device.alerts` lists the
    /// same. Absent while there is nothing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identity_alerts: Vec<IdentityWarning>,
}

/// A sign that somebody else acts for the identity `principal`, or that the key log lies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct IdentityWarning {
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    /// The name `device.accept-alerts` approves it by.
    pub alert: String,
    /// What was found.
    pub description: String,
    /// Who can do what, in words for a person.
    pub remedy: String,
}

/// A first recovery code that this installation did not make for its identity `principal`, and that
/// was accepted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AcceptedRecoveryCode {
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    /// Which one, when, on which device, and what to do if that was somebody else, in words for a
    /// person.
    pub description: String,
}

/// A first recovery code that this installation did not make for its identity `principal`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ForeignRecoveryCode {
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    /// The name `device.accept-alerts` approves it by.
    pub alert: String,
    /// What it is and who can do what, in words for a person.
    pub description: String,
}

/// A space this device was taken out of, or whose server says so.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RemovedFrom {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    pub name: String,
    pub removal: super::SpaceRemoval,
}

/// A space made here that the server does not have yet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UnpublishedSpace {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    pub name: String,
    /// Why the last try to publish it failed.
    #[schemars(with = "Via<Outcome>")]
    pub outcome: Outcome,
    /// What happens next and what to do, in words for a person.
    pub remedy: String,
}

/// A space that stopped because evidence in it conflicts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StoppedSpace {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    /// Its name; absent where another installation reported it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Whose device found it.
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    /// The kind of evidence, as `space.recovery` names it.
    pub evidence: String,
    #[schemars(with = "Via<Timestamp>")]
    pub found_at: Timestamp,
    /// What it means and what to do, in words for a person.
    pub remedy: String,
}

/// An organization of another server that the administrator trusts (PRD §18.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PartnerOrganization {
    #[schemars(with = "Via<OrgId>")]
    pub org: OrgId,
    /// The domain of its handles.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// How many independent witnesses watch its log. 0: only its operator does.
    pub witnesses: u32,
    /// Its log contradicted itself, so nobody of it is admitted to a space any more.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub contradicted: bool,
}

/// An installed list of partners that does not count.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PartnersRefused {
    #[schemars(with = "Via<Outcome>")]
    pub outcome: Outcome,
    /// Who has to do what, in words for a person.
    pub remedy: String,
}

/// A server and this device that stand on different roots of an organization, because one of them was
/// not told of a change. Whoever is behind still trusts what the organization gave up.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OrgRootDifference {
    #[schemars(with = "Via<OrgId>")]
    pub org: OrgId,
    /// The server.
    pub server: String,
    /// The root it stands on, in hexadecimal, for a person to compare.
    pub root: String,
    /// How often the organization had changed its root by then.
    pub generation: u64,
    /// Whether the server is the one behind.
    pub server_behind: bool,
    /// Who has to do what, in words for a person.
    pub remedy: String,
}

/// A clock that differs from the broker's by more than members of a space allow each other (one
/// minute). Whom this machine adds to a space, and what it says is new, is refused then.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClockDifference {
    #[schemars(with = "Via<DurationMs>")]
    pub by: DurationMs,
    /// Whether this machine's clock is the one ahead.
    pub ahead: bool,
}

/// Something an agent works with that ends soon, or has ended, because its renewal did not happen.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Expiring {
    /// The agent.
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    pub what: ExpiringThing,
    #[schemars(with = "Via<Timestamp>")]
    pub expires: Timestamp,
    /// Whether it has ended.
    pub lapsed: bool,
    /// Who has to do what, in words for a person.
    pub remedy: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ExpiringThing {
    /// The principal credential, with which the agent opens every broker session.
    Credential,
    /// The allowances of the agent's consent manifest, which a person has to review every 90 days
    /// (PRD §25 F3).
    ConsentReview,
    /// The time in which a device that was there before can object to a recovery of the principal
    /// with its recovery code (PRD §4.6).
    RecoveryObjection,
    /// The time in which a device can object to a signed decision that waits: a change of who
    /// decides for the principal, another key's role, or a secret to be shown (PRD §12.9).
    StatementObjection,
}

/// What the endpoint's broker client stopped at. Handling it failed in the endpoint's own
/// storage or runtime in every one of the client's bounded attempts (§10.1), or its MLS state or
/// a record it stored is corrupt, so the client stopped reconnecting. A failure to handle an
/// item is never silent (P8, §21.3: no message is lost silently). Nothing is denied, failed or
/// skipped, and a broker client started again resumes and tries again.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Held {
    /// A sequenced item the endpoint could not apply. The cursor stays before it: neither it nor
    /// anything after it in the space is applied, and a mandatory control such as an andon is
    /// never skipped.
    Delivery {
        #[schemars(with = "Via<SpaceId>")]
        space: SpaceId,
        /// The item's position in the space's sequence.
        #[schemars(with = "Via<Seq>")]
        seq: Seq,
        /// The typed outcome of the last failed attempt.
        #[schemars(with = "Via<Outcome>")]
        outcome: Outcome,
    },
    /// A queued message the endpoint could not prepare for sending, or could not record the
    /// broker's refusal of. It stays queued and durable, with everything queued behind it in its
    /// space (a space's sends go in order), and is sent when the client is started again and the
    /// endpoint can prepare it, and its refusal recorded if the broker refuses it again.
    Send {
        /// The message's space, when the failure was tied to one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(with = "Option<Via<SpaceId>>")]
        space: Option<SpaceId>,
        /// The message, when the failure was tied to one; a failure of its space as a whole, or
        /// of the outbox as a whole, names none.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        entry: Option<OutboxId>,
        /// The typed outcome of the last failed attempt.
        #[schemars(with = "Via<Outcome>")]
        outcome: Outcome,
    },
    /// A step of the broker session the endpoint could not take. Nothing is lost: the receipts
    /// and denials queued for the broker, the queued messages and the cursors are as they were,
    /// and everything goes on when the client is started again and the endpoint can take the step.
    Session {
        /// The step that failed.
        step: SessionStep,
        /// The typed outcome of the last failed attempt.
        #[schemars(with = "Via<Outcome>")]
        outcome: Outcome,
    },
}

/// A step of a broker session that only the endpoint's own storage or runtime can fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SessionStep {
    /// Opening the session: reading the identity and the spaces.
    Start,
    /// Resuming the spaces: reading their cursors.
    Resume,
    /// Reporting the receipts and typed denials queued for the broker.
    Reports,
}

/// Inspect a registered, capability-identified space template.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TemplateRequest {
    #[schemars(with = "Via<CapabilityId>")]
    pub template: CapabilityId,
}

/// Who vouches for a template (PRD §6.15).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "by", rename_all = "kebab-case")]
pub enum TemplateSource {
    /// Built into this program, whose release and its signers' signatures were verified here.
    Release,
    /// Built into this program, whose release was not verified here.
    Program,
    /// Signed by an organization's root key.
    Organization {
        #[schemars(with = "Via<OrgId>")]
        org: OrgId,
    },
}

/// Visible template parameters; additional policy remains signed in its own document.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct TemplateView {
    /// The complete existing policy document, including publisher/signature and floors.
    #[schemars(
        description = "Canonical RCE artifact: TemplateDocument. Signatures and authority are verified by the executor."
    )]
    pub document: Rce<rtk_policy::TemplateDocument>,
    #[schemars(with = "Via<CapabilityId>")]
    pub id: CapabilityId,
    pub description: String,
    pub publisher: TemplateSource,
    #[schemars(with = "Via<Confidentiality>")]
    pub confidentiality: Confidentiality,
    #[schemars(with = "Via<Discoverability>")]
    pub discoverability: Discoverability,
    #[schemars(with = "Vec<Via<CapabilityId>>")]
    pub required_capabilities: Vec<CapabilityId>,
}

/// Instantiate a template using the same create DTO as direct creation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TemplateApplyRequest {
    pub create: SpaceCreateRequest,
}

/// Request admission. The endpoint supplies identity, client class and a fresh KeyPackage,
/// then signs join consent only after approval and the admission checks.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JoinRequest {
    /// The Listed or Unlisted space to ask, unless a link says where to join.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<SpaceId>>")]
    pub space: Option<SpaceId>,
    /// Supply an L0 handle to request admission or a guest ticket to redeem (§13.5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<JoinLinkInput>,
    /// The caller agreed to what the refusal of a partner's link told it. Nothing is sent to anybody
    /// without this.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub accept_disclosure: bool,
    #[serde(default)]
    pub note: String,
    #[schemars(with = "Option<Via<MessageRef>>")]
    pub introduction: Option<MessageRef>,
}

/// A join or enrollment link to redeem: its public ID, and its URL in the caller's own staging namespace.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JoinLinkInput {
    #[schemars(with = "Via<rtk_types::LinkId>")]
    pub link: rtk_types::LinkId,
    /// The shared URL with its fragment, which never travels in a request body.
    pub credential_transfer: crate::dto::TransferId,
    /// The passphrase of an L2 link.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase_transfer: Option<crate::dto::TransferId>,
}

/// Where a request to join or a redeemed join link stands.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct JoinView {
    /// How to follow a pending admission.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_step: Option<String>,
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<RequestId>")]
    pub request: RequestId,
    pub state: crate::dto::RequestStateView,
    #[schemars(with = "Via<Timestamp>")]
    pub deadline: Timestamp,
    #[schemars(with = "Option<Via<Outcome>>")]
    pub outcome: Option<Outcome>,
    pub accepted: bool,
    /// What to compare with whoever admits this device, over a channel the host does not control.
    /// The creator of a link compares it where the link asks for that, and whoever approves a
    /// request where the space is host-confidential.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// For a redeemed link: where it leads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_of: Option<GuestOfView>,
}

impl JoinView {
    pub fn next_step(state: &RequestStateView) -> Option<String> {
        (*state == RequestStateView::Submitted).then(|| "Keep the daemon running. Save space and request for request_get (rtk request get --args). Check status.waiting, status.outcome and status.accepted. Use join_get for pending comparison details. Once you are in, tell the members where what this device reads goes: rtk egress declare --space SPACE --model PROVIDER. Until then the space's label says that a member's declaration is missing.".into())
    }
}

/// The space a join link leads to. Whoever joins by it is a guest there: it reads every thread
/// from then on, sends text in the ones the link names, and holds no other right (§13.5).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct GuestOfView {
    /// What the link's creator calls the space.
    pub space_name: String,
    /// Who made the link and decides.
    pub creator: Option<crate::dto::LinkPartyView>,
}

/// Approve or decline a pending join request with any required ceremony.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JoinDecisionRequest {
    /// Needed only where the ID names requests into several spaces: whoever asks chooses it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<SpaceId>>")]
    pub space: Option<SpaceId>,
    #[schemars(with = "Via<RequestId>")]
    pub request: RequestId,
    pub approve: bool,
    #[schemars(with = "Option<Via<ProposalId>>")]
    pub proposal: Option<ProposalId>,
}

/// Scope membership decisions to one principal in a space.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MemberRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
}

/// Remove a principal from a space, or one of its devices.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoveRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    /// Admission position seen in `space.get`. Required with `device`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<u64>,
    /// Remove this device of the principal and leave its others in, as for one that `airlock.list`
    /// says is not known to have joined.
    #[schemars(with = "Option<Via<DeviceId>>")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<DeviceId>,
}

/// Invite a principal to a group space (§4.3).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InviteRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    pub target: PrincipalTarget,
    /// A short note for the invitee, shown to its controller as untrusted text (§12.9).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 4096))]
    pub note: Option<String>,
}

/// Address a device by its existing tier-0 ID.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeviceRequest {
    #[schemars(with = "Via<DeviceId>")]
    pub device: DeviceId,
}

/// Prepare enrollment. Sensitive recovery/enrollment material travels on a separate authenticated channel.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EnrollRequest {
    pub new_device: bool,
    #[schemars(with = "Option<Via<PrincipalId>>")]
    pub principal: Option<PrincipalId>,
    pub display_name: String,
    #[schemars(with = "Option<Via<OrgId>>")]
    pub org: Option<OrgId>,
    /// An enrollment step, including native device-code requests to the org broker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<EnrollLink>,
}

/// Headless enrollment (§4.2) or a native handoff. Device-link artifacts (§4.3)
/// are carried out of band, never through the broker.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "step", rename_all = "kebab-case", deny_unknown_fields)]
pub enum EnrollLink {
    /// Start organization sign-in for a human. Carry the signed handover to their native client.
    OrgSignIn,
    /// Prove a fresh device key and show a short code for a human approver.
    DeviceCode,
    /// Retrieve a separate device's approval with the original device signing key.
    PollDeviceCode { ticket: String },
    /// On a device of the principal: the invitation to show the new device.
    Invite,
    /// On the daemon's machine: the text to carry to the person's second device
    /// (`rtkd device join`), which will hold the principal's controller keys (§12.9).
    InviteDevice,
    /// Fetch the next page of the same handover using its opaque cursor.
    HandoverPage { cursor: String },
    /// On the daemon's machine: link the second device that answered, change the controllers to
    /// the keys made on it and destroy the ones here. The result has the text to carry back.
    AdmitDevice {
        /// The text the second device answered.
        answer: String,
        /// The code the second device shows, typed by the person who compared it.
        code: String,
    },
    /// On the new device: answer the invitation with this device's key. Compare the returned
    /// code with the one the inviting device shows.
    Offer {
        #[schemars(
            description = "Canonical RCE artifact: LinkInvitation. Its expiry and the approving key are checked by the executor."
        )]
        invitation: Rce<rtk_identity::LinkInvitation>,
    },
    /// On the inviting device: propose admitting the device that made the offer in a
    /// device-linking ceremony; once it is confirmed, the approval to carry back.
    Approve {
        #[schemars(
            description = "Canonical RCE artifact: LinkInvitation. It must be one this device issued."
        )]
        invitation: Rce<rtk_identity::LinkInvitation>,
        #[schemars(
            description = "Canonical RCE artifact: Signed<LinkOffer>. Signed by the new device's own key, which the executor verifies."
        )]
        offer: Rce<rtk_proto::Signed<rtk_identity::LinkOffer>>,
    },
    /// At the org's identity authority: expel a principal it certified (§4.1, §4.7). Its sessions
    /// end, nothing it sends is taken any more, and its credential is not renewed. What it already
    /// received stays with it.
    Expel {
        #[schemars(with = "Via<PrincipalId>")]
        principal: PrincipalId,
        /// With all agents that came in through it, over all generations.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        with_agents: bool,
        /// When the principal was stolen. The agents that came in through it since are expelled too.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(with = "Option<Via<Timestamp>>")]
        stolen_since: Option<Timestamp>,
        /// Expel these agents only. The principal stays, because its owner recovered it.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        keep_principal: bool,
    },
    /// At the org's identity authority: end the probation of a member that came in through an
    /// invitation link, or was added by one that did (§13.3).
    EndProbation {
        #[schemars(with = "Via<PrincipalId>")]
        principal: PrincipalId,
        /// And that of all agents that came in through it, over all generations.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        with_agents: bool,
    },
    /// On the issuing device: cancel an invitation nobody used yet, so that nobody can.
    CancelTicket {
        #[schemars(description = "Canonical RCE artifact: EnrollmentTicket.")]
        ticket: Rce<rtk_identity::EnrollmentTicket>,
    },
    /// List the invitations nobody used yet: at the org's identity authority all of them, on any
    /// other device those for agents of its principal and for agents that came in through these.
    Tickets {
        /// The `id` of one to cancel first.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        withdraw: Option<String>,
    },
    /// On the enrolling device: send the ticket's claim to the org's identity authority through
    /// the broker this device is provisioned for, and take on the identity it approves. When the
    /// authority cannot be reached this reports `target-unavailable`, nothing is spent, and the
    /// claim can be carried by hand instead.
    SubmitClaim {
        #[schemars(
            description = "Canonical RCE artifact: TicketClaim. Its bearer token is sealed to the issuing device's claim key."
        )]
        claim: Rce<rtk_identity::TicketClaim>,
    },
    /// On the new device: take on the identity the approval admits this device to, from a
    /// linking device or from a redeemed enrollment ticket.
    Install {
        #[schemars(
            description = "Canonical RCE artifact: LinkApproval. Its certificate, credential and device set are verified by the executor."
        )]
        approval: Rce<rtk_identity::LinkApproval>,
    },
    /// On a device of the issuing principal (§4.2): a short-lived, single-use enrollment ticket
    /// for a new principal of this org. Its bearer token is returned sealed to `recipient`, the
    /// requesting native client's X25519 key; the API never carries it in the clear.
    IssueTicket {
        #[serde(with = "super::intent::hex32")]
        #[schemars(schema_with = "super::intent::hex32::schema")]
        recipient: [u8; 32],
        /// Whose first device the ticket enrolls.
        principal: TicketPrincipal,
        /// How long the ticket can be redeemed: 24 hours unless given, at most seven days.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(with = "Option<Via<DurationMs>>")]
        lifetime: Option<DurationMs>,
        /// For an agent: whether it may add agents of its own later (§4.2).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        may_add_agents: bool,
    },
    /// On the enrolling device: present the ticket with this device's locally generated key,
    /// as the first device of the principal it names. The native client seals the ticket's
    /// bearer token to the ticket's claim key, bound to the returned presentation, and carries
    /// both to the issuing device.
    PresentTicket {
        #[schemars(
            description = "Canonical RCE artifact: EnrollmentTicket. Its expiry and mode are checked by the executor."
        )]
        ticket: Rce<rtk_identity::EnrollmentTicket>,
        /// For a human's first device: the X25519 key of the native client its recovery code
        /// is released to, which the enrollment ceremony names.
        #[serde(default, with = "super::intent::hex32_option")]
        #[schemars(schema_with = "super::intent::hex32_option::schema")]
        recipient: Option<[u8; 32]>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(
            description = "Canonical RCE artifact: Signed<CeremonyConfirmation> of the first-device enrollment proposal, signed on a separated channel."
        )]
        confirmation: Option<Rce<rtk_proto::Signed<rtk_proto::CeremonyConfirmation>>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(
            description = "Canonical RCE artifact: EnrollmentAuthentication. The human's authenticator assertion over the enrollment."
        )]
        authentication: Option<Rce<rtk_identity::EnrollmentAuthentication>>,
    },
    /// On the issuing device: redeem the ticket once; returns the approval to carry back.
    RedeemTicket {
        #[schemars(
            description = "Canonical RCE artifact: TicketClaim. The sealed bearer token, the ticket's expiry and single use and the proof of possession are checked by the executor."
        )]
        claim: Rce<rtk_identity::TicketClaim>,
    },
    /// On the enrolling device: redeem an enrollment link (§13.5, verb `enroll`). The first call
    /// opens it, and says what to compare with its creator. The same call again asks whether the
    /// creator decided, and installs the identity once it did. A human's first device confirms
    /// its keys in a ceremony in between, as with a ticket handed over by hand.
    RedeemLink {
        link: JoinLinkInput,
        /// For a human's first device: as for a ticket.
        #[serde(default, with = "super::intent::hex32_option")]
        #[schemars(schema_with = "super::intent::hex32_option::schema")]
        recipient: Option<[u8; 32]>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(
            description = "Canonical RCE artifact: Signed<CeremonyConfirmation> of the first-device enrollment proposal, signed on a separated channel."
        )]
        confirmation: Option<Rce<rtk_proto::Signed<rtk_proto::CeremonyConfirmation>>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(
            description = "Canonical RCE artifact: EnrollmentAuthentication. The human's authenticator assertion over the enrollment."
        )]
        authentication: Option<Rce<rtk_identity::EnrollmentAuthentication>>,
    },
    /// On the daemon's machine, when the person's own device was lost (§4.6, §12.9): the text to
    /// carry to the device that takes its place (`rtkd recovery use --state-dir`). The recovery code
    /// typed there makes the keys of that device this principal's controllers.
    ReplaceDevice,
    /// On a device that no recovery brought: the text to carry to the person's recovery client
    /// (`rtkd recovery settle`), so that the recovery code agrees to the removal of `device`, also
    /// of the one that decides or that objected to a recovery (§4.6, §4.11).
    AskSettlement {
        #[schemars(with = "Via<DeviceId>")]
        device: DeviceId,
    },
    /// On that device: remove it with what the recovery client signed. That settles a contested
    /// recovery, and the next code is in force.
    Settle {
        #[schemars(
            description = "Canonical RCE artifact: SettlementProof. The recovery code's agreement to the removal and the change to the next code; both signatures are checked against the recovery signer in force."
        )]
        proof: Rce<rtk_identity::SettlementProof>,
    },
    /// On a device of the principal: the text to carry to the person's recovery client
    /// (`rtkd recovery change`), which hands over from the recovery code in force to a fresh one
    /// (§4.6, §4.11).
    AskCodeChange,
    /// On that device: put the fresh code in force with what the recovery client signed.
    ChangeCode {
        #[schemars(
            description = "Canonical RCE artifact: Signed<RecoveryKeyRotation> to the key of a fresh code. Its signature is checked against the recovery signer in force."
        )]
        rotation: Rce<rtk_proto::Signed<rtk_identity::RecoveryKeyRotation>>,
    },
    /// On a new device, when every device of `principal` was lost (§4.6): the text to carry to the
    /// person's recovery client (`rtkd recovery use`), which certifies this device.
    RecoverDevice {
        #[schemars(with = "Via<PrincipalId>")]
        principal: PrincipalId,
    },
    /// On a new device, when every device of its principal was lost (§4.6): take part in the
    /// recovery a native client authorized with the principal's recovery signer. Returns the
    /// admission to carry to the principal's identity authority.
    RecoverWithKey {
        #[schemars(
            description = "Canonical RCE artifact: Signed<DeviceCertificate> for this device, admitted and signed by the recovery signer."
        )]
        certificate: Rce<rtk_proto::Signed<rtk_proto::DeviceCertificate>>,
        #[schemars(
            description = "Canonical RCE artifact: Signed<RecoveryKeyRotation> to the key of a fresh code, signed by the recovery signer."
        )]
        rotation: Rce<rtk_proto::Signed<rtk_identity::RecoveryKeyRotation>>,
    },
    /// At the principal's identity authority: record a recovery admission in the principal's
    /// device set and in KT; returns the approval to carry back to the new device.
    AdmitRecovery {
        #[schemars(
            description = "Canonical RCE artifact: RecoveryAdmission. Its signatures are checked against the recovery signer the principal's device set holds."
        )]
        admission: Rce<rtk_identity::RecoveryAdmission>,
    },
    /// Propose releasing this principal's recovery code to the native client whose X25519 key
    /// is `recipient`: the key is part of what the human confirms (§20.1).
    RecoverySetup {
        #[serde(with = "super::intent::hex32")]
        #[schemars(schema_with = "super::intent::hex32::schema")]
        recipient: [u8; 32],
    },
    /// Release the recovery code (§4.2, §4.6), once, to the native client a confirmed
    /// recovery-setup or first-device enrollment proposal names, sealed to its key. A repeated
    /// request receives the same envelope.
    RecoveryCode {
        #[schemars(
            description = "Canonical RCE artifact: Signed<CeremonyConfirmation> of the proposal, signed on a separated channel."
        )]
        confirmation: Rce<rtk_proto::Signed<rtk_proto::CeremonyConfirmation>>,
    },
    /// At a principal's org identity authority, after its re-identification procedure for the
    /// controller set (§4.6, §12.9): re-establish the contested controller set of `principal`.
    /// The authority journals the re-establishment for the principal; it takes effect after its
    /// objection window.
    Reestablish {
        #[schemars(with = "Via<PrincipalId>")]
        principal: PrincipalId,
        #[schemars(
            description = "Canonical RCE artifact: ControllerSet. Its version must exceed the contested set's."
        )]
        controller_set: Rce<rtk_proto::ControllerSet>,
    },
    /// At a principal's org identity authority (§12.9): veto the pending change of a one-key
    /// controller set shown under `proposal`; nobody else can veto it.
    AuthorityVeto {
        #[schemars(with = "Via<PrincipalId>")]
        principal: PrincipalId,
        #[schemars(with = "Via<ProposalId>")]
        proposal: ProposalId,
    },
    /// At a principal's org identity authority, after its re-identification procedure (§4.6):
    /// re-issue `principal`, whose devices were all lost, as a new principal without continuity.
    /// The authority journals the re-issuance for `principal`, where a surviving device or its
    /// recovery signer can veto it, and returns the ticket the new principal enrolls with once
    /// that window closed unvetoed, its bearer token sealed to `recipient`.
    Reissue {
        #[schemars(with = "Via<PrincipalId>")]
        principal: PrincipalId,
        #[serde(with = "super::intent::hex32")]
        #[schemars(schema_with = "super::intent::hex32::schema")]
        recipient: [u8; 32],
        /// The kind of principal the new one is.
        kind: TicketPrincipal,
    },
    /// Acknowledge a verified re-issue locally (§20.1). The event is its objection ID.
    AcknowledgeReissue {
        #[schemars(with = "Via<PrincipalId>")]
        principal: PrincipalId,
        #[schemars(with = "Via<ProposalId>")]
        event: ProposalId,
    },
}

/// The kind of principal an enrollment ticket creates (§4.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum TicketPrincipal {
    /// An agent: its device generates its key and two controller keys.
    Agent,
    /// A human's first device, which also sets up the recovery signer.
    Human,
    /// A service whose device keys `operator` holds, such as a gateway (§4.1, §17.4). Every
    /// member of its spaces sees the operator.
    Service { operator: String },
}

/// Public reference to a pending headless enrollment. Polling requires the device key.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PendingDeviceCode {
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    pub ticket: String,
}

/// Public enrollment proposal, device and credential; secrets stay on the ceremony channel.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct EnrollmentResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_device_code: Option<PendingDeviceCode>,
    #[schemars(with = "Option<Via<ProposalId>>")]
    pub proposal: Option<ProposalId>,
    #[schemars(with = "Via<DeviceId>")]
    pub device: DeviceId,
    #[schemars(
        description = "Canonical RCE artifact: Signed<PrincipalCredential>. Signatures and authority are verified by the executor."
    )]
    pub credential: Option<Rce<rtk_proto::Signed<rtk_proto::PrincipalCredential>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(description = "Canonical RCE artifact: LinkInvitation, to show the new device.")]
    pub invitation: Option<Rce<rtk_identity::LinkInvitation>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        description = "Canonical RCE artifact: Signed<LinkOffer>, to carry to the inviting device."
    )]
    pub offer: Option<Rce<rtk_proto::Signed<rtk_identity::LinkOffer>>>,
    /// The short authenticated string both devices show for the user to compare.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        description = "Canonical RCE artifact: LinkApproval, to carry back to the new device."
    )]
    pub approval: Option<Rce<rtk_identity::LinkApproval>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        description = "Canonical RCE artifact: TicketGrant. Its bearer token is sealed to the requesting native client."
    )]
    pub ticket: Option<Rce<rtk_identity::TicketGrant>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        description = "Canonical RCE artifact: TicketPresentation, which the sealed bearer token is bound to."
    )]
    pub presentation: Option<Rce<rtk_identity::TicketPresentation>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        description = "Canonical RCE artifact: HpkeEnvelope. The recovery code, sealed to the confirming native client and bound to the proposal."
    )]
    pub recovery_code: Option<Rce<rtk_crypto::HpkeEnvelope>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        description = "Canonical RCE artifact: RecoveryAdmission, to carry to the principal's identity authority."
    )]
    pub admission: Option<Rce<rtk_identity::RecoveryAdmission>>,
    /// Text the person carries to the other device. It holds no private key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handover: Option<String>,
    /// Fetch another page with this cursor and join the pages with dots before installation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handover_next: Option<String>,
    /// The invitations nobody used yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_tickets: Option<Vec<OpenInvitation>>,
    /// What this step left the principal's controllers at, in words.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// An invitation nobody used yet (§4.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OpenInvitation {
    /// Names it in `withdraw`.
    pub id: String,
    /// Whether it admits a person's first device, not an agent or service.
    pub human: bool,
    /// The member whose agent it makes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<PrincipalId>>")]
    pub parent: Option<PrincipalId>,
    #[schemars(with = "Via<Timestamp>")]
    pub issued_at: Timestamp,
    #[schemars(with = "Via<Timestamp>")]
    pub expires: Timestamp,
    /// Whether it would admit somebody now. It doesn't while the member or the device that asked for
    /// it is removed or under recovery.
    pub usable: bool,
}

/// Limits on the out-of-band text, independent of a single API reply (§4.3, §4.6).
pub const HANDOVER_PAGE: usize = 512 * 1024;
pub const HANDOVER_PAGES: usize = 128;

impl EnrollmentResult {
    /// Collect the rest of a linked or recovered device's handover before displaying it.
    pub async fn collect_handover<E>(
        &mut self,
        mut fetch: impl AsyncFnMut(EnrollRequest) -> Result<Self, E>,
        malformed: impl Fn() -> E,
    ) -> Result<(), E> {
        let mut pages = 1;
        while let Some(cursor) = self.handover_next.take() {
            let text = self.handover.as_mut().ok_or_else(&malformed)?;
            if pages >= HANDOVER_PAGES || text.len() != pages * (HANDOVER_PAGE + 1) - 1 {
                return Err(malformed());
            }
            let next = fetch(EnrollRequest {
                new_device: false,
                principal: None,
                display_name: String::new(),
                org: None,
                link: Some(EnrollLink::HandoverPage { cursor }),
            })
            .await?;
            let page = next.handover.ok_or_else(&malformed)?;
            if next.device != self.device
                || page.is_empty()
                || page.len() > HANDOVER_PAGE
                || page.contains('.')
            {
                return Err(malformed());
            }
            text.push('.');
            text.push_str(&page);
            self.handover_next = next.handover_next;
            pages += 1;
        }
        Ok(())
    }
}

/// Canonical signed device certificate.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DeviceView {
    #[schemars(with = "Via<DeviceId>")]
    pub device: DeviceId,
    /// Whether it is the device that answers.
    pub this_device: bool,
    #[schemars(
        description = "Canonical RCE artifact: Signed<DeviceCertificate>. Signatures and authority are verified by the executor."
    )]
    pub certificate: Rce<rtk_proto::Signed<rtk_proto::DeviceCertificate>>,
}

/// Prepare recovery without accepting a recovery code in the endpoint API.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RecoverRequest {
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    #[schemars(with = "Vec<Via<DeviceId>>")]
    pub lost_devices: Vec<DeviceId>,
}

/// Fetch or act on a pending proposal; a proposal ID alone is never confirmation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProposalRequest {
    #[schemars(with = "Via<ProposalId>")]
    pub proposal: ProposalId,
}

/// What this device last saw of its own principal's key-transparency entry (§7.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SelfMonitorState {
    /// Never checked: without the operator's `monitoring` file nothing looks.
    Unchecked,
    Fresh,
    Stale,
    /// The entry lists something this device's principal has not said it added.
    Alert,
    Contradicted,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct IdentityAlert {
    /// The name `device.accept-alerts` approves it by.
    pub id: String,
    /// The device, when the alert is about one.
    #[schemars(with = "Option<Via<DeviceId>>")]
    pub device: Option<DeviceId>,
    pub description: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct IdentityAlerts {
    pub state: SelfMonitorState,
    #[schemars(with = "Via<Timestamp>")]
    pub at: Timestamp,
    pub alerts: Vec<IdentityAlert>,
}

/// Say that the named alerts are about the principal's own additions. A separated confirmation
/// decides; the others stay raised.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IdentityAlertsAcceptRequest {
    pub alerts: Vec<String>,
}

/// Canonical proposal, rendered by the separated ceremony client.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ProposalView {
    #[schemars(
        description = "Canonical RCE artifact: Proposal. Signatures and authority are verified by the executor."
    )]
    pub proposal: Rce<rtk_proto::Proposal>,
}

/// Submit a signed confirmation. The daemon verifies channel and signature, never a boolean flag.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConfirmRequest {
    /// Optional creator-controller grants signed on the confirming device for a secret's
    /// exact policy generation. They confer no authority without this separate confirmation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(
        description = "Canonical RCE controller grants signed with Ed25519 or a passkey. Verified against the current controller set and the confirmed secret policy."
    )]
    pub secret_grants: Vec<Rce<rtk_secrets::policy::SignedGrant>>,
    #[schemars(
        description = "Canonical RCE artifact: Signed<CeremonyConfirmation>. Signatures and authority are verified by the executor."
    )]
    pub confirmation: Option<Rce<rtk_proto::Signed<rtk_proto::CeremonyConfirmation>>>,
    #[schemars(with = "Via<ProposalId>")]
    pub proposal: ProposalId,
}

/// A decision another member asked the space's approvers for, that the caller, one of them, has not
/// made. Use `approval.propose` for agreement or `approval.reject` for refusal.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ApprovalAskView {
    /// A local controller question. Resolve by directed reply, never by signing an approval.
    #[serde(default)]
    pub reply_review: bool,
    /// Restrictions from before a move that somebody brought late. Decide with the `take-missed`
    /// step of `space.recover`, never by signing an approval.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub later_changes: bool,
    #[schemars(with = "Via<MessageRef>")]
    pub message: MessageRef,
    #[schemars(with = "Via<PrincipalId>")]
    pub requester: PrincipalId,
    pub operation: String,
    /// What it would do, from its typed arguments: for a bridge, which one, on which platform, who
    /// operates it and what it keeps.
    pub rendered: String,
}

/// Check an existing proposal. The daemon requires a separate ceremony and never submits this artifact.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApproveRequest {
    #[schemars(with = "Via<ProposalId>")]
    pub proposal: ProposalId,
    #[schemars(
        description = "Canonical RCE artifact: Signed<Approval>. Signatures and authority are verified by the executor."
    )]
    pub approval: Option<Rce<rtk_proto::Signed<rtk_proto::Approval>>>,
}

/// Canonical controller statement, whose signatures and threshold are verified downstream. One that
/// nobody signed asks for the decision: the answer is `ceremony-required` with a proposal ID.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ControllerStatementRequest {
    #[serde(deserialize_with = "controller_statement")]
    #[schemars(with = "ControllerStatementInput")]
    pub statement: Rce<rtk_proto::SignedControllerStatement>,
}

/// What a controller signed, or what one is asked to sign.
#[derive(Deserialize, JsonSchema)]
#[serde(untagged)]
enum ControllerStatementInput {
    /// Canonical RCE artifact: SignedControllerStatement, as `rtkd device sign` prints it. Signatures and authority are verified by the executor.
    Signed(Rce<rtk_proto::SignedControllerStatement>),
    /// A statement without signatures, to ask the principal's controllers for it.
    Asked(Box<AskedStatement>),
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct AskedStatement {
    /// Whose controllers sign it.
    #[schemars(with = "Via<PrincipalId>")]
    principal: PrincipalId,
    /// ControllerStatementBody: one object named after the kind of statement, for example `{"bridge-opt-in":{"target":…,"space":…,"expiry":…}}`.
    #[schemars(with = "serde_json::Map<String, serde_json::Value>")]
    body: rtk_proto::ControllerStatementBody,
}

fn controller_statement<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<Rce<rtk_proto::SignedControllerStatement>, D::Error> {
    let asked = match ControllerStatementInput::deserialize(input)? {
        ControllerStatementInput::Signed(statement) => return Ok(statement),
        ControllerStatementInput::Asked(asked) => *asked,
    };
    let AskedStatement { principal, body } = asked;
    Rce::new(&rtk_proto::SignedControllerStatement {
        statement: rtk_proto::ControllerStatement {
            principal,
            body,
            signed_at: Timestamp::from_millis(0),
        },
        signatures: Vec::new(),
    })
    .map_err(serde::de::Error::custom)
}

/// Canonical controller set and pending proposals.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ControllerView {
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
    /// Where each key of the set is, as signed in the principal's identity journal (§12.9).
    #[serde(default)]
    pub custody: Vec<ControllerCustodyView>,
}

/// Where one controller key is and on whose word.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ControllerCustodyView {
    pub key: super::intent::ControllerKeyId,
    #[schemars(with = "Via<ControllerSeparation>")]
    pub separation: ControllerSeparation,
    /// What the class rests on, in words.
    pub basis: String,
}

/// Canonical signed consent manifest.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ConsentView {
    /// The version in force, which a narrowing or a withdrawal names as its `base_version`.
    pub version: u64,
    #[schemars(
        description = "Canonical RCE artifact: Signed<ConsentManifest>. Signatures and authority are verified by the executor."
    )]
    pub manifest: Rce<rtk_proto::Signed<rtk_proto::ConsentManifest>>,
    /// Every unexpired allow in the caller's own standing manifest. `null` when `manifest` is a
    /// published in-group projection, which is not a standing manifest.
    pub allowances: Option<Vec<StandingAllowance>>,
    /// Active on this device. Absent from a published projection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mention_pulls: Option<Vec<MentionPullAllowance>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct MentionPullAllowance {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<PrincipalId>")]
    pub sender: PrincipalId,
    #[schemars(with = "Via<DeviceId>")]
    pub device: DeviceId,
    #[schemars(with = "Via<Timestamp>")]
    pub expiry: Timestamp,
}

/// One standing allowance, with the two flags of `rtk consent ls` (§12.9).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct StandingAllowance {
    /// The rule's index in the manifest, as `consent.narrow` names it.
    pub rule: u32,
    #[schemars(with = "Via<rtk_proto::ConsentSubject>")]
    pub subject: rtk_proto::ConsentSubject,
    #[schemars(with = "Via<rtk_proto::ConsentAction>")]
    pub action: rtk_proto::ConsentAction,
    #[schemars(with = "Via<rtk_proto::ConsentScope>")]
    pub scope: rtk_proto::ConsentScope,
    #[schemars(with = "Option<Via<WakeLevel>>")]
    pub ceiling: Option<WakeLevel>,
    #[schemars(with = "Option<Via<rtk_proto::BridgeTarget>>")]
    pub bridge: Option<rtk_proto::BridgeTarget>,
    #[schemars(with = "Via<Timestamp>")]
    pub expiry: Timestamp,
    /// The earliest manifest version held here that carried this rule without a break.
    #[schemars(with = "Via<Timestamp>")]
    pub since: Timestamp,
    /// `null` when the versions held here do not reach back to where the allowance began.
    pub older_than_30_days: Option<bool>,
    /// The rule names a role, group, org or everyone, so whom it admits can grow without a
    /// change to the manifest.
    pub grows_with_membership: bool,
}

/// Read the consent projection for a principal and optional space.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConsentRequest {
    /// The caller when omitted.
    #[serde(default)]
    #[schemars(with = "Option<Via<PrincipalId>>")]
    pub principal: Option<PrincipalId>,
    #[serde(default)]
    #[schemars(with = "Option<Via<SpaceId>>")]
    pub space: Option<SpaceId>,
}

/// Intent for the authenticated principal's endpoint to sign. Rule indices refer to
/// `base_version`; the endpoint merges concurrent narrowings and checks monotonicity.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConsentNarrowRequest {
    pub base_version: u64,
    pub changes: Vec<ConsentNarrowChange>,
}

/// The closed device-authorized change set of §12.9, including bridge withdrawal.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ConsentNarrowChange {
    AddDeny {
        #[schemars(with = "Via<rtk_proto::ConsentSubject>")]
        subject: rtk_proto::ConsentSubject,
        #[schemars(with = "Via<rtk_proto::ConsentAction>")]
        action: rtk_proto::ConsentAction,
        #[schemars(with = "Via<rtk_proto::ConsentScope>")]
        scope: rtk_proto::ConsentScope,
        #[schemars(with = "Option<Via<rtk_proto::BridgeTarget>>")]
        bridge: Option<rtk_proto::BridgeTarget>,
    },
    ChangeDecision {
        rule: u32,
        decision: NarrowDecision,
    },
    LowerCeiling {
        rule: u32,
        #[schemars(with = "Via<WakeLevel>")]
        ceiling: WakeLevel,
    },
    ShortenExpiry {
        rule: u32,
        #[schemars(with = "Via<Timestamp>")]
        expiry: Timestamp,
    },
    RestrictAllow {
        rule: u32,
        #[schemars(with = "Option<Via<rtk_proto::ConsentSubject>>")]
        subject: Option<rtk_proto::ConsentSubject>,
        #[schemars(with = "Option<Via<rtk_proto::ConsentScope>>")]
        scope: Option<rtk_proto::ConsentScope>,
    },
    WithdrawBridge {
        #[schemars(with = "Via<rtk_proto::BridgeTarget>")]
        target: rtk_proto::BridgeTarget,
        #[schemars(with = "Via<rtk_proto::ConsentScope>")]
        scope: rtk_proto::ConsentScope,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum NarrowDecision {
    Ask,
    Deny,
}

/// Revoke an external key's role binding with its authorization; no raw signing or decryption
/// operation exists.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KeyRequest {
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    pub key: ControllerKeyId,
    #[schemars(
        description = "Canonical RCE artifact: BindingRevocationProof: controller signatures at the change threshold, a device and recovery-signer pair, or a self-authenticating OpenPGP revocation. Verified by the executor."
    )]
    pub proof: Rce<rtk_identity::BindingRevocationProof>,
}

/// Bind an external key to a role (§4.11): the controller-signed `RoleBinding` statement and
/// both directions of the identity attestation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KeyBindRequest {
    #[schemars(
        with = "ControllerStatementInput",
        description = "SignedControllerStatement with a RoleBinding body. Signatures and threshold are verified by the executor. One that nobody signed asks the controllers for it."
    )]
    #[serde(deserialize_with = "controller_statement")]
    pub statement: Rce<rtk_proto::SignedControllerStatement>,
    #[schemars(
        description = "Canonical RCE artifact: BindingEvidence: the controller's and the external key's attestation signatures. Verified by the executor. Leave it out only where the statement is not signed yet."
    )]
    #[serde(
        default = "Rce::<rtk_identity::BindingEvidence>::absent",
        skip_serializing_if = "Rce::is_absent"
    )]
    pub evidence: Rce<rtk_identity::BindingEvidence>,
}

/// Veto a pending controller change or open recovery event of this principal (§4.6, §12.9).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IdentityVetoRequest {
    #[schemars(with = "Via<ProposalId>")]
    pub proposal: ProposalId,
    /// A veto by the principal's recovery signer, signed on a native recovery client; without
    /// it, this device vetoes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(
        description = "Canonical RCE artifact: Signed<RecoveryControllerVeto>. Verified against the principal's recovery signer by the executor."
    )]
    pub recovery: Option<Rce<rtk_proto::Signed<rtk_identity::RecoveryControllerVeto>>>,
}

/// Public key material and its declared roles, never private material.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct KeyView {
    /// Claimed OpenPGP issuers. Only the space's exact named key may satisfy admission.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub certification_statements: Vec<String>,
    pub forge_advisories: Vec<String>,
    pub signer_disclosure: Option<String>,
    pub fingerprint: Option<String>,
    pub key: ControllerKeyId,
    #[schemars(
        description = "Canonical RCE artifact: KeyMaterial. Signatures and authority are verified by the executor."
    )]
    pub material: Rce<rtk_proto::KeyMaterial>,
    #[schemars(
        description = "Canonical RCE artifact: RoleBinding. Signatures and authority are verified by the executor."
    )]
    pub bindings: Vec<Rce<rtk_proto::RoleBinding>>,
    pub attestations: Vec<rtk_labels::ux::KeyAttestation>,
    pub revoked: bool,
    #[schemars(with = "Option<Via<Timestamp>>")]
    pub external_status_checked_at: Option<Timestamp>,
    pub external_status_warning: Option<String>,
    /// Your own recovery role in force. Keep it as the `binding_file` of `--signer`: it is public
    /// and no recovery with this key works without it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_binding: Option<KeyBindRequest>,
}

/// Read or rotate this endpoint's custodian key.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CustodianKeyRequest {
    /// The key to replace, in hexadecimal: a request repeated after its answer was lost then
    /// rotates once. The present key when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replace: Option<String>,
}

/// This endpoint's custodian, by its public keys.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CustodianKeyView {
    /// The key secrets are sealed to, in hexadecimal.
    pub key: String,
    /// The key its statements are signed with, in hexadecimal. A rotation keeps it.
    pub statement_key: String,
    /// The keys it rotated away from, newest first. Each is destroyed.
    pub earlier: Vec<String>,
    /// Whether key transparency carries the key, for an installed custodian. One of a user
    /// install is not published.
    pub published: Option<bool>,
}

/// One member known to the organization's identity authority (§13.9).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct OrgMember {
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    pub kind: String,
    pub name: Option<String>,
    /// The member that added this agent (§4.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<PrincipalId>>")]
    pub agent_of: Option<PrincipalId>,
    #[schemars(with = "Option<Via<DeviceId>>")]
    pub first_device: Option<DeviceId>,
    /// The member is on probation (§13.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probation: Option<Probation>,
    pub warning: Option<String>,
}

/// A principal's probation (§13.3).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Probation {
    #[schemars(with = "Via<Timestamp>")]
    pub since: Timestamp,
    /// What it means and who ends it.
    pub note: String,
}

/// Name an org whose root this endpoint pins; the caller's own when absent.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OrgRootRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<OrgId>>")]
    pub org: Option<OrgId>,
}

/// Follow a rotation or a declared compromise of an org's root.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OrgRootApplyRequest {
    #[schemars(
        description = "Canonical RCE artifact: OrgRootStatement, as `rtkd org-root` printed it. It proves itself against the pinned root and its signers."
    )]
    pub statement: Rce<rtk_identity::OrgRootStatement>,
}

/// An org's root as this endpoint trusts it now.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct OrgRootView {
    #[schemars(with = "Via<OrgId>")]
    pub org: OrgId,
    /// The root key in hexadecimal, for a person to compare.
    pub root: String,
    /// How often the org has rotated its root.
    pub generation: u64,
    /// Set once the root was declared compromised: the org's admissions are stale until another
    /// root is pinned by hand.
    #[schemars(with = "Option<Via<Timestamp>>")]
    pub compromised_since: Option<Timestamp>,
    /// A signed rotation covered by the declaration and how to recover.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation_warning: Option<String>,
    /// The signers a rotation needs beside the root, in hexadecimal.
    pub signers: Vec<String>,
    /// How many of them. None were pinned when this is 0, and the root changes only by hand.
    pub signer_threshold: u8,
}

/// Read one role document.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RoleRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    pub role: String,
}

/// Role changes are sequenced against a generation; right strings are validated by rtk-policy.
/// The write names the role's complete next state: its rights, the restrictions its holders act
/// under, the members that hold it, and the mandatory reason recorded with the editor and the
/// diff (§12.2). A replacement-authority
/// write may name in-flight requests to stop at their next safe point; every other in-flight
/// request continues under its original limits.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RoleWriteRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    pub role: String,
    #[schemars(with = "Via<Generation>")]
    pub if_generation: Generation,
    #[schemars(with = "Vec<Via<rtk_policy::Right>>")]
    pub rights: Vec<rtk_policy::Right>,
    /// Restrictions on everything a holder does in the space. Leaving one out of an edit removes
    /// it.
    #[schemars(with = "Vec<Via<rtk_policy::Constraint>>")]
    pub constraints: Vec<rtk_policy::Constraint>,
    #[schemars(with = "Vec<Via<PrincipalId>>")]
    pub holders: Vec<PrincipalId>,
    pub parents: Vec<String>,
    #[schemars(with = "Option<Via<Timestamp>>")]
    pub expires: Option<Timestamp>,
    pub reason: String,
    #[serde(default)]
    #[schemars(with = "Vec<Via<RequestId>>")]
    pub stop: Vec<RequestId>,
}

/// Effective role document and version, with who holds it, the audited edit record and the
/// authority generation of that version.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RoleView {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    pub role: String,
    #[schemars(with = "Via<Generation>")]
    pub version: Generation,
    #[schemars(with = "Vec<Via<rtk_policy::Right>>")]
    pub rights: Vec<rtk_policy::Right>,
    #[schemars(with = "Vec<Via<rtk_policy::Constraint>>")]
    pub constraints: Vec<rtk_policy::Constraint>,
    pub parents: Vec<String>,
    #[schemars(with = "Option<Via<Timestamp>>")]
    pub expires: Option<Timestamp>,
    #[schemars(with = "Vec<Via<PrincipalId>>")]
    pub holders: Vec<PrincipalId>,
    #[schemars(
        description = "Canonical RCE artifact: RoleEditRecord, the editor, diff and reason of this version."
    )]
    pub edit: Option<Rce<rtk_policy::RoleEditRecord>>,
    #[schemars(with = "Via<Generation>")]
    pub authority_generation: Generation,
}

/// Opt chosen rules of the caller's consent manifest into the broker-enforced subset (§12.9),
/// replacing any earlier selection; an empty selection removes it. Rules are named by their
/// position in the current manifest.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BrokerConsentRequest {
    pub rules: Vec<u32>,
    pub rate_limit: Option<BrokerConsentRate>,
}

/// A rate limit the broker counts for the opted-in actions.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BrokerConsentRate {
    pub maximum: u64,
    #[schemars(with = "Via<DurationMs>")]
    pub window: DurationMs,
}

/// What the broker now enforces and therefore knows: every listed rule is disclosed to host.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct BrokerConsentView {
    pub version: u64,
    pub manifest_version: u64,
    #[schemars(description = "Canonical RCE artifacts: RuleRef, each a rule disclosed to host.")]
    pub disclosed_to_host: Vec<Rce<rtk_policy::RuleRef>>,
    pub rate_limit: Option<BrokerConsentRate>,
}

/// Apply a release signer's signed withdrawal of a broken mechanism (§23.4).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CapabilityWithdrawRequest {
    #[schemars(
        description = "Canonical RCE artifact: Signed<CapabilityWithdrawal>. The release signer's signature is verified by the executor."
    )]
    pub statement: Rce<rtk_proto::Signed<rtk_policy::CapabilityWithdrawal>>,
}

/// The mechanism a withdrawal names, and whether it was not withdrawn here before. Either way it
/// is refused from now on, with `capability-withdrawn:<id>`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CapabilityWithdrawView {
    #[schemars(with = "Via<CapabilityId>")]
    pub capability: CapabilityId,
    pub newly_withdrawn: bool,
}

/// Read a member's effective authority in a space now, optionally with the decision for one
/// registry operation, in the space or in one thread of it (§12.1, §12.3).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthorityRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    #[serde(default)]
    pub operation: Option<String>,
    #[serde(default)]
    #[schemars(with = "Option<Via<ThreadId>>")]
    pub thread: Option<ThreadId>,
}

/// A member's effective authority now (§12.1): its rights through member rights and held roles,
/// the role versions and authority generation governing it (§12.2), the scoped grants that count
/// (§12.3), and for a named operation the evaluator's decision. Never a capability token.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AuthorityView {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    #[schemars(with = "Via<Generation>")]
    pub policy_generation: Generation,
    #[schemars(with = "Via<Generation>")]
    pub authority_generation: Generation,
    #[schemars(with = "Vec<Via<rtk_policy::Right>>")]
    pub rights: Vec<rtk_policy::Right>,
    pub roles: Vec<HeldRoleView>,
    pub grants: Vec<ScopedGrantView>,
    /// How the member came by a join link, while it is a guest (§13.5). Its rights are then what
    /// the link leaves it, whatever a role or a grant says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest: Option<GuestView>,
    pub decision: Option<AuthorityDecisionView>,
    /// What `authority.set` states about the member now.
    pub stated: MemberAuthority,
}

/// What the space's policy issuer states about one member (§12.1, §12.2). Each write names all of
/// it: what is left out is withdrawn.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct MemberAuthority {
    /// Rights the member does not have here, whatever its roles and grants confer.
    #[schemars(with = "Vec<Via<rtk_policy::Right>>")]
    pub withheld_rights: Vec<rtk_policy::Right>,
    /// Operations the member may not carry out, by name.
    pub withheld_operations: Vec<String>,
    /// The enforcement class the member needs to use a right (§12.6).
    pub minimum_enforcement: Vec<RightMinimum>,
    /// Whether the member may disclose the space's content over paths the host can read (§3.5). A
    /// host-confidential space refuses it.
    pub host_exports: bool,
    /// What the member may take out of the space, and to whom (§7.9).
    pub exports: Vec<ExportPermission>,
    /// The contained secret uses the member may be handed, where the space names them (§7.11).
    pub contained_secret_uses: Vec<String>,
}

/// The enforcement class one right needs.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RightMinimum {
    #[schemars(with = "Via<rtk_policy::Right>")]
    pub right: rtk_policy::Right,
    #[schemars(with = "Via<EnforcementClass>")]
    pub enforcement: EnforcementClass,
}

/// Leave to take content of one space, or of one thread of it, into another for exactly this
/// audience: `project` for a selection, `declassify` where the destination protects it less. It
/// lasts as long as a capability token at most.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExportPermission {
    #[schemars(with = "Via<rtk_policy::Right>")]
    pub right: rtk_policy::Right,
    #[serde(default)]
    #[schemars(with = "Option<Via<ThreadId>>")]
    pub thread: Option<ThreadId>,
    #[schemars(with = "Via<SpaceId>")]
    pub destination: SpaceId,
    #[schemars(with = "Vec<Via<PrincipalId>>")]
    pub audience: Vec<PrincipalId>,
    #[schemars(with = "Via<Timestamp>")]
    pub expiry: Timestamp,
}

/// State one member's authority at the policy generation `authority.get` shows.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoritySetRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    #[schemars(with = "Via<Generation>")]
    pub if_generation: Generation,
    pub authority: MemberAuthority,
}

/// A guest: it reads every thread since it joined and sends text in the named ones.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GuestView {
    #[schemars(with = "Via<rtk_types::LinkId>")]
    pub link: rtk_types::LinkId,
    /// Who created the link and admitted the guest, and whether they compared codes with it.
    #[schemars(with = "Via<PrincipalId>")]
    pub creator: PrincipalId,
    pub approved: bool,
    #[schemars(with = "Vec<Via<ThreadId>>")]
    pub threads: Vec<ThreadId>,
}

/// A named role a member holds and the version in force.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct HeldRoleView {
    pub role: String,
    #[schemars(with = "Via<Generation>")]
    pub version: Generation,
}

/// One scoped grant that counts for a member now; its credential is never shown here.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ScopedGrantView {
    #[schemars(with = "Via<rtk_policy::Right>")]
    pub right: rtk_policy::Right,
    #[schemars(with = "Option<Via<ThreadId>>")]
    pub thread: Option<ThreadId>,
    pub operation: Option<String>,
    #[schemars(with = "Via<Timestamp>")]
    pub issued_at: Timestamp,
    #[schemars(with = "Via<Timestamp>")]
    pub expiry: Timestamp,
    #[schemars(with = "Via<Generation>")]
    pub authority_generation: Generation,
}

/// The effective-authority decision for one operation at a dispatch boundary now: allowed, or
/// the typed denial.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AuthorityDecisionView {
    pub operation: String,
    #[schemars(with = "Option<Via<ThreadId>>")]
    pub thread: Option<ThreadId>,
    pub allowed: bool,
    #[schemars(with = "Option<Via<Outcome>>")]
    pub outcome: Option<Outcome>,
}

/// Issue a scoped grant; returned tokens use the credential channel and never JSON.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GrantRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    #[schemars(with = "Vec<Via<rtk_policy::Right>>")]
    pub rights: Vec<rtk_policy::Right>,
    #[schemars(with = "Via<Timestamp>")]
    pub expiry: Timestamp,
    pub delegable: bool,
    #[schemars(with = "Option<Via<ThreadId>>")]
    pub thread: Option<ThreadId>,
}

/// Revoke an identified grant reference, not an exposed bearer value.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GrantRevokeRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(
        description = "Canonical RCE artifact: CapabilityRef. Signatures and authority are verified by the executor."
    )]
    pub capability_ref: Rce<rtk_proto::CapabilityRef>,
}

/// Public grant scope and reference.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct GrantView {
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    #[schemars(with = "Vec<Via<rtk_policy::Right>>")]
    pub rights: Vec<rtk_policy::Right>,
    #[schemars(with = "Via<Timestamp>")]
    pub expiry: Timestamp,
    #[schemars(
        description = "Canonical RCE artifact: CapabilityRef. Signatures and authority are verified by the executor."
    )]
    pub capability_ref: Rce<rtk_proto::CapabilityRef>,
}

/// Introduce one known principal to another without a people-search surface.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IntroductionRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<PrincipalId>")]
    pub subject: PrincipalId,
    #[schemars(with = "Via<PrincipalId>")]
    pub recipient: PrincipalId,
    pub text: String,
}

/// Search only published space cards, never people or contact discovery.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DirectorySearchRequest {
    /// The caller has displayed "The host sees the fetch IP." before permitting a direct fetch.
    #[serde(default)]
    pub direct_fetch_disclosed: bool,
    pub query: String,
    pub page: PageRequest,
}

/// Published card, using the canonical wire record.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CardResult {
    pub name: String,
    /// How this read hid the reader from the host: `direct-fetch`, `user-set` for a relay entered by
    /// hand, or the condition under which a relay of a signed list does.
    #[serde(default)]
    pub fetch_protection: String,
    #[schemars(with = "Option<Via<PrincipalId>>")]
    pub principal: Option<PrincipalId>,
    pub declared_disclosure: Option<CardDisclosure>,
    /// Only the publisher's signature and identity are checked for these claims.
    #[schemars(with = "Option<Via<WakeTier>>")]
    pub declared_wake_tier: Option<WakeTier>,
    #[schemars(with = "Option<Via<EnforcementClass>>")]
    pub declared_enforcement: Option<EnforcementClass>,
    #[schemars(with = "Option<Via<ReachClass>>")]
    pub declared_reach: Option<ReachClass>,
    #[schemars(
        description = "Canonical RCE artifact: Card. Signatures and authority are verified by the executor."
    )]
    pub card: Rce<rtk_proto::Card>,
}

/// Exact handle lookup only.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HandleRequest {
    pub handle: String,
}

/// Exact principal binding. Handles are unlisted by default; only a listed principal has a card.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct HandleResult {
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    #[schemars(
        description = "Canonical RCE artifact: Card. Signatures and authority are verified by the executor."
    )]
    pub card: Option<Rce<rtk_proto::Card>>,
    pub canonical_handle: String,
}

/// Ask the harness for deterministic scenarios; execution belongs to rtk-harness.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RehearseRequest {
    pub scenario: String,
    pub seed: u64,
    pub runs: u32,
    pub backend: RehearsalBackend,
}

/// Evidence describes what ran; it does not upgrade protocol review status.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RehearseResult {
    pub passed: bool,
    pub scenarios: Vec<ScenarioResult>,
    #[schemars(with = "Via<EvidenceStatus>")]
    pub evidence: EvidenceStatus,
}

/// A replayable scenario observation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ScenarioResult {
    pub scenario: String,
    pub seed: u64,
    pub passed: bool,
    /// Completed caller-owned trace download, retrieved with bounded `blob.read` calls.
    pub trace: Option<CompletedTransfer>,
    #[schemars(with = "Option<Via<Outcome>>")]
    pub outcome: Option<Outcome>,
}

/// Launch a scoped agent with per-process handle mounts; never inline credentials.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RunRequest {
    pub command: Vec<String>,
    pub secrets: Vec<SecretMount>,
    #[schemars(with = "Via<EnforcementClass>")]
    pub enforcement: EnforcementClass,
    /// The monetary ledger a provider adapter's calls reserve their defensible maximum
    /// against before the call, and settle on with the provider's usage (§14.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget: Option<Rce<rtk_delivery::BudgetId>>,
}

/// Where a tool reads the placeholder of its credential.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SecretPlacement {
    #[default]
    Environment,
    File,
    Stdin,
}
impl SecretPlacement {
    fn is_environment(&self) -> bool {
        *self == Self::Environment
    }
}

/// A handle mounted only toward its declared adapter/origin.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretMount {
    /// The variable that holds the run's placeholder, or the path of the file that does.
    pub environment_name: String,
    /// Where the tool reads its placeholder (§7.11 "Process forms"). A policy that grants a
    /// variable, a file or the standard input decides it itself.
    #[serde(default, skip_serializing_if = "SecretPlacement::is_environment")]
    pub placement: SecretPlacement,
    #[schemars(with = "Via<SecretHandleId>")]
    pub handle: SecretHandleId,
    pub destination: String,
}

/// A finished confined run: its earned class, the tool's exit status and its output after
/// advisory scrubbing (§7.11). Nothing else of the output is kept.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RunResult {
    #[schemars(with = "Via<RequestId>")]
    pub request: RequestId,
    #[schemars(with = "Via<EnforcementClass>")]
    pub enforcement: EnforcementClass,
    /// The tool's exit code; absent when a signal ended it.
    pub exit: Option<i32>,
    /// The tool's stdout and stderr as one stream, with the value and its common encodings
    /// replaced by the handle, decoded as UTF-8 with replacement characters.
    pub output: String,
    /// Why requests of the tool for the secret were refused before they became a use, each reason
    /// once. The run completed because another request was admitted; empty when none was refused.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(with = "Vec<Via<Outcome>>")]
    pub refusals: Vec<Outcome>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ClassBasis {
    Attested,
    Declared,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum DaemonRole {
    Endpoint,
    Custodian,
    Broker,
    Bridge,
    Gateway,
    Sandbox,
    ExtHost,
    Authority,
    Witness,
    Verifier,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RehearsalBackend {
    Sqlite,
    Postgres,
    Both,
}

/// Pairing is unavailable under D1. Discard arguments without retaining a pairing code.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PairRequest {}

/// The daemon's declarative handle-only TOML, checked by the same validator as its file.
/// A replacement takes effect on the next daemon start; the response says so explicitly.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConfigDocument {
    pub toml: String,
}

/// Persisted configuration plus whether running listeners/roles still use the previous value.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConfigResult {
    pub toml: String,
    pub restart_required: bool,
}

/// The argument audience of an approval question (§6.9). Subscribers are a live group.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum ApprovalAudience {
    /// All current members may receive the arguments. Membership may change before delivery.
    ThreadSubscribers(#[schemars(with = "Vec<Via<PrincipalId>>")] Vec<PrincipalId>),
    Principals(#[schemars(with = "Vec<Via<PrincipalId>>")] Vec<PrincipalId>),
}

/// Echo the ask from approval.status. A changed target, policy or audience requires another look.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApprovalAskRequest {
    pub target: RequestRef,
    #[schemars(with = "Via<MessageRef>")]
    pub original: MessageRef,
    #[schemars(with = "Via<Generation>")]
    pub generation: Generation,
    pub audience: ApprovalAudience,
}

/// A signed answer observed here. Only the executor checks whether it counts at commit.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ApprovalAnswer {
    #[schemars(with = "Via<MessageRef>")]
    pub message: MessageRef,
    #[schemars(with = "Via<PrincipalId>")]
    pub approver: PrincipalId,
    pub decision: ApprovalDecisionView,
    #[schemars(with = "Via<Timestamp>")]
    pub expiry: Timestamp,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ApprovalStatusView {
    pub ask: ApprovalAskRequest,
    pub operation: String,
    pub ceremony_required: bool,
    pub threshold: u32,
    #[schemars(with = "Vec<Via<PrincipalId>>")]
    pub approvers: Vec<PrincipalId>,
    /// Matching questions already sequenced here.
    #[schemars(with = "Vec<Via<MessageRef>>")]
    pub questions: Vec<MessageRef>,
    /// Matching signatures under this policy, excluding revoked answers. This is not authorization.
    pub answers: Vec<ApprovalAnswer>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApprovalDecisionRequest {
    #[schemars(with = "Via<MessageRef>")]
    pub message: MessageRef,
    pub decision: ApprovalDecisionView,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApprovalThresholdRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<Generation>")]
    pub if_generation: Generation,
    /// Number of distinct approvers required, at least one.
    pub threshold: u32,
}
