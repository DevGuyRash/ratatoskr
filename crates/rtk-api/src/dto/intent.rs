//! Caller-authored intent. The daemon resolves keys, computes digests, canonicalizes and signs.
use super::*;
use crate::schema::Via;
use rtk_types::*;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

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
    /// Existing creator-signed Biscuit policy, in padded RFC 4648 base64. Never a value.
    #[serde(with = "base64_bytes")]
    #[schemars(schema_with = "base64_bytes::schema")]
    pub policy: Vec<u8>,
    #[schemars(with = "Vec<Via<PrincipalId>>")]
    pub recipients: Vec<PrincipalId>,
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
    /// Existing Biscuit attenuation block, in padded RFC 4648 base64.
    #[serde(with = "base64_bytes")]
    #[schemars(schema_with = "base64_bytes::schema")]
    pub narrowing: Vec<u8>,
    #[schemars(with = "Via<RequestId>")]
    pub request_id: RequestId,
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

mod hex32 {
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
