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
