//! Caller-authored intent. The daemon resolves keys, computes digests, canonicalizes and signs.
use super::*;
use crate::schema::Via;
use rtk_types::*;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct QuoteInput {
    #[schemars(with = "Via<rtk_proto::Excerpt>")]
    pub excerpt: rtk_proto::Excerpt,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResultInput {
    #[schemars(with = "Via<RequestId>")]
    pub request: RequestId,
    #[schemars(with = "Via<rtk_proto::ResultStatus>")]
    pub status: rtk_proto::ResultStatus,
    /// Validated against the submitted operation's result schema before canonical encoding.
    pub output: serde_json::Value,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegisterInput {
    pub register: String,
    pub value: serde_json::Value,
    #[schemars(with = "Option<Via<Seq>>")]
    pub if_seq: Option<Seq>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "kind",
    content = "value",
    rename_all = "kebab-case",
    deny_unknown_fields
)]
pub enum EvidenceRef {
    Message(#[schemars(with = "Via<MessageRef>")] MessageRef),
    ArtifactHash(
        #[serde(with = "hex32")]
        #[schemars(schema_with = "hex32::schema")]
        [u8; 32],
    ),
    #[schemars(
        description = "Canonical RCE artifact: Locator. Signatures and authority are verified by the executor."
    )]
    Locator(Rce<rtk_proto::Locator>),
    TestOutput(#[schemars(with = "Via<MessageRef>")] MessageRef),
}

/// Metadata only; recipient custodian devices and keys are resolved and checked by the daemon.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretMetadataInput {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    pub display_name: String,
    #[schemars(with = "Via<SecretKind>")]
    pub kind: SecretKind,
    #[schemars(with = "Via<rtk_proto::IngestOrigin>")]
    pub origin: rtk_proto::IngestOrigin,
    pub declared_entropy_bits: Option<u32>,
    /// Creator tag used with org policy to determine the F2 custody floor.
    #[serde(default)]
    pub production: bool,
    /// Creator declaration that the issuer permits minting authority (F2 hard floor).
    #[serde(default)]
    pub creator_declares_minting: bool,
    /// Creator intent; the creator's endpoint signs after the custodian validates the clauses,
    /// with a ceremony where §20.1 requires one.
    pub policy: SecretPolicyInput,
    #[schemars(with = "Vec<Via<PrincipalId>>")]
    pub recipients: Vec<PrincipalId>,
    /// Optional device ID per recipient. A named device has no fallback.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[schemars(with = "BTreeMap<String, Via<DeviceId>>")]
    pub recipient_devices: BTreeMap<PrincipalId, DeviceId>,
    pub value_len: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RelayInput {
    #[schemars(with = "Via<SecretHandleId>")]
    pub handle: SecretHandleId,
    #[schemars(with = "Via<rtk_proto::RelayTarget>")]
    pub to: rtk_proto::RelayTarget,
    pub uses: Option<u32>,
    /// Optional policy ceiling, intersected with the original by the relaying custodian.
    pub narrowing: Option<SecretPolicyInput>,
    #[schemars(with = "Via<RequestId>")]
    pub request_id: RequestId,
}

/// The use-policy clause set (§7.11). No signing key, Biscuit bytes or secret value
/// is supplied by a surface. Custodians validate destinations, rates, recipient classes,
/// budgets and acknowledgments before the creator's endpoint signs the initial policy
/// (ceremony where §20.1 requires one). Relaying custodians enforce attenuation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretPolicyInput {
    #[serde(default)]
    pub bound_uses: Vec<BoundUseInput>,
    #[serde(default)]
    pub contained_uses: Vec<ContainedUseInput>,
    #[serde(default)]
    pub veiled_uses: Vec<VeiledUseInput>,
    #[serde(default)]
    #[schemars(with = "Vec<Via<rtk_proto::RelayTarget>>")]
    pub relay_to: Vec<rtk_proto::RelayTarget>,
    /// Creator-stated maximum relay depth, checked by the relaying custodian (§7.11).
    #[serde(default)]
    pub max_relay_depth: u32,
    /// Who approves each relay (§6.9): one of these has to, and must hold `approval:sign` in the
    /// secret's space. Empty: nobody has to.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(with = "Vec<Via<PrincipalId>>")]
    pub relay_approvers: Vec<PrincipalId>,
    pub budget: SecretBudgetInput,
    #[schemars(with = "Via<Timestamp>")]
    pub expiry: Timestamp,
    #[serde(default)]
    pub reveal: SecretRevealPolicy,
    #[serde(default)]
    pub acknowledgments: Vec<SecretAcknowledgment>,
    /// Exactly one registered adapter domain for a key secret.
    pub adapter_domain: Option<String>,
    /// Require every mediated response to be charged to the lineage's Q_L budget (§7.11).
    #[serde(default)]
    pub require_charged: bool,
    /// D3: twin-gate bearer reads where possible, charge other bearer uses, and refuse pass-through; key-bound MRA-1 needs neither twin nor charge.
    #[serde(default)]
    pub high_value: bool,
    /// Require a currently verified attested custodian class; refuse a declared-only class (F2).
    #[serde(default)]
    pub require_attested: bool,
    /// Optional lower lifetime leakage ceiling; cannot mint budget.
    #[serde(default, deserialize_with = "leakage_ceiling")]
    #[schemars(range(max = 48))]
    pub q_l: Option<u32>,
}

fn leakage_ceiling<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u32>, D::Error> {
    let ceiling = Option::<u32>::deserialize(d)?;
    if ceiling.is_some_and(|bits| bits > rtk_types::defaults::Q_L_CAP_BITS) {
        return Err(serde::de::Error::custom("invalid lifetime leakage ceiling"));
    }
    Ok(ceiling)
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BoundUseInput {
    pub adapter: String,
    pub operation: String,
    /// Closed constraints intersected with the registered adapter's parameter grammar.
    pub parameters: BTreeMap<String, SecretParameterRule>,
    pub charged: bool,
    #[schemars(with = "Option<Via<SecretHandleId>>")]
    pub twin: Option<SecretHandleId>,
    /// Where the adapter's operation goes: the exact origin of a network adapter, or the
    /// executable a key adapter's object returns to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<SecretDestination>,
    /// The per-custodian rate; required while the use is reveal-equivalent (an unreviewed
    /// adapter's, §25 E1), as it is for every contained use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate: Option<SecretUseRate>,
}

/// Policy rules supported by the custodian; no caller-supplied patterns or schema references.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum SecretParameterRule {
    Integer { min: i64, max: i64 },
    Text { max_bytes: u32 },
    Enumeration { values: Vec<String> },
    Boolean {},
}

// Each tagged rule uses a remote derive to deserialize the original enum after
// object validation. Calling the enum's own Deserialize here would recurse.
impl<'de> Deserialize<'de> for SecretParameterRule {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(
            remote = "SecretParameterRule",
            tag = "kind",
            rename_all = "kebab-case",
            deny_unknown_fields
        )]
        enum Fields {
            Integer { min: i64, max: i64 },
            Text { max_bytes: u32 },
            Enumeration { values: Vec<String> },
            Boolean {},
        }
        let json = crate::registry::object_json(deserializer)?;
        Fields::deserialize(&mut serde_json::Deserializer::from_str(json.get()))
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ContainedUseInput {
    pub form: ContainedForm,
    pub destination: SecretDestination,
    /// Mandatory rate for every contained use, checked against §3.9 by the custodian.
    pub rate: SecretUseRate,
}

#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ContainedForm {
    HttpHeader { name: String },
    HttpBasic {},
    FormFill { field: String },
    Env { name: String },
    File { path: String },
    Stdin {},
}

impl<'de> Deserialize<'de> for ContainedForm {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(
            remote = "ContainedForm",
            tag = "kind",
            rename_all = "kebab-case",
            deny_unknown_fields
        )]
        enum Fields {
            HttpHeader { name: String },
            HttpBasic {},
            FormFill { field: String },
            Env { name: String },
            File { path: String },
            Stdin {},
        }
        let json = crate::registry::object_json(deserializer)?;
        Fields::deserialize(&mut serde_json::Deserializer::from_str(json.get()))
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum SecretDestination {
    Origin {
        origin: String,
        method: Option<String>,
        path_prefix: Option<String>,
    },
    Executable {
        #[serde(with = "hex32")]
        #[schemars(schema_with = "hex32::schema")]
        digest: [u8; 32],
        /// Exact permitted argument vector, including order.
        arguments: Vec<String>,
    },
}

impl<'de> Deserialize<'de> for SecretDestination {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(
            remote = "SecretDestination",
            tag = "kind",
            rename_all = "kebab-case",
            deny_unknown_fields
        )]
        enum Fields {
            Origin {
                origin: String,
                method: Option<String>,
                path_prefix: Option<String>,
            },
            Executable {
                #[serde(with = "hex32")]
                digest: [u8; 32],
                /// Exact permitted argument vector, including order.
                arguments: Vec<String>,
            },
        }
        let json = crate::registry::object_json(deserializer)?;
        Fields::deserialize(&mut serde_json::Deserializer::from_str(json.get()))
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VeiledUseInput {
    pub form: VeiledForm,
    #[serde(with = "hex32")]
    #[schemars(schema_with = "hex32::schema")]
    pub executable_digest: [u8; 32],
    /// Exact permitted argument vector, including order.
    pub arguments: Vec<String>,
    /// The declared alphabet of each release: 2^bits symbols, of which `sealed` and the error
    /// symbol are two; every release is charged this many bits (§7.11 C1, CI-5).
    #[schemars(range(min = 2, max = 16))]
    pub alphabet_bits: u8,
}

#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum VeiledForm {
    Env { name: String },
    File { path: String },
    Stdin {},
}

impl<'de> Deserialize<'de> for VeiledForm {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(
            remote = "VeiledForm",
            tag = "kind",
            rename_all = "kebab-case",
            deny_unknown_fields
        )]
        enum Fields {
            Env { name: String },
            File { path: String },
            Stdin {},
        }
        let json = crate::registry::object_json(deserializer)?;
        Fields::deserialize(&mut serde_json::Deserializer::from_str(json.get()))
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretUseRate {
    pub uses: u32,
    #[schemars(with = "Via<DurationMs>")]
    pub per: DurationMs,
}

#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
#[serde(tag = "mode", rename_all = "kebab-case", deny_unknown_fields)]
pub enum SecretBudgetInput {
    /// Keep the previous partitioned allocation and debit all prior spending.
    Carry {
        /// More uses for these recipients. More than the secret was first given, counted since the
        /// last addition with two signatures, need a second one (§7.11): another controller's of
        /// yours, or that of somebody who may share secrets in the space, who is asked.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        add: Vec<SecretBudgetSlice>,
    },
    None {},
    Sequenced {
        uses: u64,
    },
    Partitioned {
        uses: u64,
        slices: Vec<SecretBudgetSlice>,
    },
}

impl<'de> Deserialize<'de> for SecretBudgetInput {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(
            remote = "SecretBudgetInput",
            tag = "mode",
            rename_all = "kebab-case",
            deny_unknown_fields
        )]
        enum Fields {
            Carry {
                #[serde(default)]
                add: Vec<SecretBudgetSlice>,
            },
            None {},
            Sequenced {
                uses: u64,
            },
            Partitioned {
                uses: u64,
                slices: Vec<SecretBudgetSlice>,
            },
        }
        let json = crate::registry::object_json(deserializer)?;
        Fields::deserialize(&mut serde_json::Deserializer::from_str(json.get()))
            .map_err(serde::de::Error::custom)
    }
}

/// Creator-stated allocation; the endpoint resolves the recipient's custodian key.
/// The executor checks recipient coverage, unique custodians and the total use count.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretBudgetSlice {
    #[schemars(with = "Via<PrincipalId>")]
    pub recipient: PrincipalId,
    pub size: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SecretRevealPolicy {
    #[default]
    Never,
    Controller,
    HumanRecipient,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub enum SecretAcknowledgment {
    #[serde(rename = "acknowledged: reveal-equivalent")]
    RevealEquivalent,
    #[serde(rename = "acknowledged: reviewed-not-tested")]
    ReviewedNotTested,
    #[serde(rename = "accept-unevidenced-recovery")]
    AcceptUnevidencedRecovery,
    /// Allow SC-2 only for signing-key, ssh-key, certificate or production secrets; never override the decryption or authority-minting hard floor (F2).
    #[serde(rename = "acknowledged: same-host-custody")]
    SameHostCustody,
}

/// Lowercase hexadecimal text for the protocol's 16-byte RevocationId.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct RevocationId(
    #[serde(with = "hex16")]
    #[schemars(schema_with = "hex16::schema")]
    pub [u8; 16],
);
impl From<rtk_proto::RevocationId> for RevocationId {
    fn from(id: rtk_proto::RevocationId) -> Self {
        Self(*id.as_bytes())
    }
}
impl From<RevocationId> for rtk_proto::RevocationId {
    fn from(id: RevocationId) -> Self {
        Self::from_bytes(id.0)
    }
}

/// Lowercase hexadecimal text for the protocol's 32-byte ControllerKeyId.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct ControllerKeyId(
    #[serde(with = "hex32")]
    #[schemars(schema_with = "hex32::schema")]
    pub [u8; 32],
);
impl From<rtk_proto::ControllerKeyId> for ControllerKeyId {
    fn from(id: rtk_proto::ControllerKeyId) -> Self {
        Self(*id.as_bytes())
    }
}
impl From<ControllerKeyId> for rtk_proto::ControllerKeyId {
    fn from(id: ControllerKeyId) -> Self {
        Self::from_bytes(id.0)
    }
}

/// Lowercase hexadecimal text for the 16-byte ID of an entry in the endpoint's outbox, which is
/// also the idempotency key its send carries on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct OutboxId(
    #[serde(with = "hex16")]
    #[schemars(schema_with = "hex16::schema")]
    pub [u8; 16],
);

/// Lowercase hexadecimal text for the protocol's 16-byte LedgerId.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct LedgerId(
    #[serde(with = "hex16")]
    #[schemars(schema_with = "hex16::schema")]
    pub [u8; 16],
);
impl From<rtk_proto::LedgerId> for LedgerId {
    fn from(id: rtk_proto::LedgerId) -> Self {
        Self(*id.as_bytes())
    }
}
impl From<LedgerId> for rtk_proto::LedgerId {
    fn from(id: LedgerId) -> Self {
        Self::from_bytes(id.0)
    }
}

/// Caller-owned staging transfer, distinct from a message request's idempotency key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct TransferId(
    #[serde(with = "hex16")]
    #[schemars(schema_with = "hex16::schema")]
    pub [u8; 16],
);

/// An endpoint-local reminder (§6.10), named only on the device that holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct ReminderId(
    #[serde(with = "hex16")]
    #[schemars(schema_with = "hex16::schema")]
    pub [u8; 16],
);

mod hex16 {
    use serde::Deserialize;
    pub fn serialize<S: serde::Serializer>(bytes: &[u8; 16], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&data_encoding::HEXLOWER.encode(bytes))
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<[u8; 16], D::Error> {
        let text = String::deserialize(d)?;
        if text.len() != 32 {
            return Err(serde::de::Error::custom("wrong ID length"));
        }
        data_encoding::HEXLOWER
            .decode(text.as_bytes())
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| serde::de::Error::custom("invalid lowercase hex ID"))
    }
    pub fn schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({"type":"string","pattern":"^[0-9a-f]{32}$"})
    }
}

/// An optional 32-byte value as lowercase hex.
pub(super) mod hex32_option {
    use serde::{Deserialize, Serialize};
    #[derive(Serialize, Deserialize)]
    #[serde(transparent)]
    struct Hex(#[serde(with = "super::hex32")] [u8; 32]);
    pub fn serialize<S: serde::Serializer>(
        bytes: &Option<[u8; 32]>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        bytes.map(Hex).serialize(s)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        d: D,
    ) -> Result<Option<[u8; 32]>, D::Error> {
        Ok(Option::<Hex>::deserialize(d)?.map(|hex| hex.0))
    }
    pub fn schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        let _ = generator;
        schemars::json_schema!({"type":["string","null"],"pattern":"^[0-9a-f]{64}$"})
    }
}

pub(super) mod hex32 {
    use serde::Deserialize;
    pub fn serialize<S: serde::Serializer>(bytes: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&data_encoding::HEXLOWER.encode(bytes))
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let text = String::deserialize(d)?;
        if text.len() != 64 {
            return Err(serde::de::Error::custom("wrong ID length"));
        }
        data_encoding::HEXLOWER
            .decode(text.as_bytes())
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| serde::de::Error::custom("invalid lowercase hex ID"))
    }
    pub fn schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({"type":"string","pattern":"^[0-9a-f]{64}$"})
    }
}
