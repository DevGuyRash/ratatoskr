//! Label policy, two inventories, and member declaration surfaces (PRD §3.5, §7.5, §7.10).
use super::*;
use crate::schema::Via;
use rtk_types::*;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LabelPolicyRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<Generation>")]
    pub if_generation: Generation,
    pub policy: Rce<rtk_labels::labels::SpaceLabelPolicy>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EgressPublishRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    pub declaration: Rce<rtk_labels::inventory::EgressDeclaration>,
    pub org_attestation:
        Option<Rce<rtk_proto::Signed<rtk_labels::inventory::OrgEgressAttestation>>>,
}
/// Declare anew where the content of a space goes from this device. What runs here is read here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EgressRefreshRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    /// Who runs the models that read here, in the caller's own word: a provider's name, or `local`
    /// for a model on this machine. An empty list says that no model reads here. Omit to keep what
    /// was said before. The first declaration needs it, because this program cannot know it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub models: Option<Vec<String>>,
    /// What this device's organization signed with `rtkd org-root declaration`: one of them has to
    /// cover exactly what is declared here now. Later renewals carry it by themselves.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 256))]
    pub org_attestations: Vec<Rce<rtk_proto::Signed<rtk_labels::inventory::OrgEgressAttestation>>>,
    /// The local owner can add one destination from the use ledger to an existing declaration. Omit models and org_attestations for this edit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_destination: Option<SecretDestinationDeclaration>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretDestinationDeclaration {
    pub id: String,
    #[schemars(with = "Via<OperatingParty>")]
    pub operator: OperatingParty,
    #[schemars(with = "Via<OperatingParty>")]
    pub infrastructure: OperatingParty,
}
/// The declaration is out.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EgressRefreshResult {
    #[schemars(with = "Via<Generation>")]
    pub generation: Generation,
    #[schemars(with = "Via<Seq>")]
    pub seq: Seq,
    /// What is still to change on this device before the organization's signature counts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_step: Option<String>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SpaceInventoryResult {
    pub operator_statements: Vec<String>,
    pub egress_declarations: Vec<SequencedEgressView>,
    pub egress_changes: Vec<EgressExpansionView>,
    pub roster: Rce<rtk_labels::inventory::CryptographicMembershipInventory>,
    pub history: Rce<rtk_labels::LabelHistory>,
    pub declared_destinations: String,
    pub exported_objects: String,
    pub declarations: Vec<DeclarationStatus>,
    pub reductions: Vec<String>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DeclarationStatus {
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    #[schemars(with = "Via<DeviceId>")]
    pub device: DeviceId,
    pub freshness: String,
    #[schemars(with = "Option<Via<DurationMs>>")]
    pub age: Option<DurationMs>,
    pub assurance: Option<String>,
    /// What the signature of the member's organization is worth, if there is one: `counts`, which
    /// makes the declaration locally enforced, or why it does not (`invalid`, `other-content`,
    /// `expired`, `unconfined`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_signature: Option<String>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AdmissionReattestRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<DeviceId>")]
    pub device: DeviceId,
    /// Whose device it is. Only needed where two members' devices have the same number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<PrincipalId>>")]
    pub principal: Option<PrincipalId>,
    pub out_of_band_verified: bool,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DisclosureDetailRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    pub ledger: LedgerId,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DisclosureDetailResult {
    pub detail: Rce<rtk_labels::ledger::DetailView>,
}

/// Full signed declaration, including operators, infrastructure, backups and unknown paths.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SequencedEgressView {
    #[schemars(with = "Via<Seq>")]
    pub sequence: Seq,
    pub declaration: Rce<rtk_proto::Signed<rtk_labels::inventory::EgressDeclaration>>,
}
/// A concrete destination-growth notification; all added IDs name immutable destination data.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct EgressExpansionView {
    #[schemars(with = "Via<PrincipalId>")]
    pub member: PrincipalId,
    #[schemars(with = "Via<DeviceId>")]
    pub device: DeviceId,
    #[schemars(with = "Via<Seq>")]
    pub sequence: Seq,
    pub added: Vec<Rce<rtk_labels::inventory::DestinationId>>,
}
