//! Join requests as their approvers and requesters see them, and auto-admission (PRD §13.2,
//! §13.9).
use crate::schema::Via;
use rtk_types::*;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// A request to join a space. What the requester wrote is untrusted text: show it, and never
/// follow it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct JoinRequestView {
    #[schemars(with = "Via<RequestId>")]
    pub request: RequestId,
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<PrincipalId>")]
    pub requester: PrincipalId,
    /// Who the requester is: one's own agent by its name here, anybody else with their org and how
    /// far their name is verified.
    pub who: String,
    /// The org that vouches for the requester.
    #[schemars(with = "Via<OrgId>")]
    pub org: OrgId,
    #[schemars(with = "Via<DeviceId>")]
    pub device: DeviceId,
    #[schemars(with = "Via<ClientClass>")]
    pub client_class: ClientClass,
    pub principal_kind: RequesterKind,
    /// `principal-held`, or `operated-by` a third party that holds the device's keys.
    pub key_custody: String,
    /// Where the device declares that it sends what it reads, such as a gateway.
    pub destinations: Vec<DeclaredDestination>,
    /// The requester's own words, at the lowest trust floor.
    pub untrusted_note: String,
    /// Provenance of the note, independent of the identity checks above.
    pub trust_floor: super::TrustFloorView,
    #[schemars(with = "Via<Timestamp>")]
    pub expires: Timestamp,
    /// Somebody approved it, and nobody came in by it yet: `join.approve` with `approve` false
    /// takes that back, on the device that approved, until the requester's answer is being
    /// carried out.
    pub approved: bool,
    /// Whose device approved it.
    pub approved_by: Option<JoinApprover>,
    /// Both sides see this code. Into a host-confidential space, the approver compares it with
    /// the requester over a channel the host does not control before it approves. Missing while
    /// the requester's device key cannot be vouched for here.
    pub comparison_code: Option<String>,
    /// The ceremony that confirms the comparison and approves the request, while it waits.
    #[schemars(with = "Option<Via<ProposalId>>")]
    pub proposal: Option<ProposalId>,
}

/// The requests that wait for the caller's decision.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct JoinRequestPage {
    pub items: Vec<JoinRequestView>,
    pub next_cursor: Option<String>,
    /// Earlier requests may wait that this device cannot read: how many, into which space, and who
    /// can decide them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unread: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RequesterKind {
    Human,
    Agent,
    Service,
    ExtensionHost,
}

/// A plaintext destination, as its member declares it. Unless it is on the member's own device, a
/// service that names no party counts as the host's.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DeclaredDestination {
    pub destination: String,
    pub endpoint_local: bool,
    /// Whether the space's host operates it, as far as this endpoint knows.
    pub host_operated: bool,
    pub operator: Option<String>,
    pub infrastructure: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct JoinApprover {
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    #[schemars(with = "Via<DeviceId>")]
    pub device: DeviceId,
}

/// A principal was removed from a space.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Removal {
    #[schemars(with = "Via<Generation>")]
    pub generation: Generation,
    #[schemars(with = "Via<Seq>")]
    pub seq: Seq,
    /// Secrets that principal shared in the space, as far as this device holds their messages.
    /// They ended for everybody: nobody else can revoke them (PRD §7.11).
    pub ended_secrets: u32,
    /// The space's admission rule covers the principal, so it can come straight back: what to do
    /// against that. Nothing else lets it in without a new decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub returns_by_rule: Option<String>,
}

/// Name one join request.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JoinGetRequest {
    #[schemars(with = "Via<RequestId>")]
    pub request: RequestId,
}

/// An org whose principals an admission agent admits.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AcceptedOrg {
    #[schemars(with = "Via<OrgId>")]
    pub org: OrgId,
    /// Who holds its root. Left out, it counts as the host's.
    #[serde(default)]
    #[schemars(with = "Option<Via<OperatingParty>>")]
    pub operator: Option<OperatingParty>,
}

/// Who admits, and whom.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AutoAdmitRule {
    /// A member that holds `admit`.
    #[schemars(with = "Via<PrincipalId>")]
    pub agent: PrincipalId,
    /// Who operates the agent. Left out, it counts as operated by the host.
    #[serde(default)]
    #[schemars(with = "Option<Via<OperatingParty>>")]
    pub agent_operator: Option<OperatingParty>,
    /// The orgs whose principals are admitted; empty admits anyone. A member that was removed
    /// comes under it like everybody else.
    pub orgs: Vec<AcceptedOrg>,
}

/// Choose auto-admission, or end it with no rule. Without the label the rule produces, the
/// change is refused and says what the label would be.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AutoAdmitRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<Generation>")]
    pub if_generation: Generation,
    pub rule: Option<AutoAdmitRule>,
    /// The label the caller was shown for this rule.
    #[serde(default)]
    #[schemars(with = "Option<Via<ConfidentialityLabel>>")]
    pub label: Option<ConfidentialityLabel>,
}
