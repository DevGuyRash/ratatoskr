use crate::{ApiError, ErrorKind, schema::Via};
use rtk_types::*;
use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{borrow::Cow, marker::PhantomData};

/// Local HTTP envelope limit, including JSON expansion of binary wire records.
/// Bulk bundles and attachments use local file references, never inline unbounded JSON.
pub const MAX_JSON_BYTES: usize = 8 * 1024 * 1024;
/// Maximum page size requested with `PageRequest`.
pub const MAX_PAGE_ITEMS: u32 = 256;

/// A canonical, non-secret protocol document transported as a JSON byte array.
/// This preserves the existing signed bytes and validators rather than defining
/// another wire record. No Serialize implementation exists for secret values.
pub struct Rce<T> {
    bytes: Vec<u8>,
    marker: PhantomData<fn() -> T>,
}
impl<T: Serialize + DeserializeOwned> Rce<T> {
    pub fn new(value: &T) -> Result<Self, ApiError> {
        let bytes = rtk_codec::to_vec(value).map_err(|_| ApiError::new(ErrorKind::InvalidInput))?;
        Self::from_bytes(bytes)
    }
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, ApiError> {
        rtk_codec::from_slice::<T>(&bytes).map_err(|_| ApiError::new(ErrorKind::InvalidInput))?;
        Ok(Self {
            bytes,
            marker: PhantomData,
        })
    }
    pub fn decode(&self) -> Result<T, ApiError> {
        rtk_codec::from_slice(&self.bytes).map_err(|_| ApiError::new(ErrorKind::InvalidInput))
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}
impl<T> Clone for Rce<T> {
    fn clone(&self) -> Self {
        Self {
            bytes: self.bytes.clone(),
            marker: PhantomData,
        }
    }
}
impl<T> std::fmt::Debug for Rce<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rce")
            .field("type", &std::any::type_name::<T>())
            .field("len", &self.bytes.len())
            .finish()
    }
}
impl<T> PartialEq for Rce<T> {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}
impl<T> Eq for Rce<T> {}
impl<T> Serialize for Rce<T> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.bytes.serialize(serializer)
    }
}
impl<'de, T: Serialize + DeserializeOwned> Deserialize<'de> for Rce<T> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::from_bytes(Vec::<u8>::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}
impl<T> JsonSchema for Rce<T> {
    fn schema_name() -> Cow<'static, str> {
        format!(
            "Rce_{}",
            std::any::type_name::<T>().replace([':', '<', '>', ' ', ','], "_")
        )
        .into()
    }
    fn schema_id() -> Cow<'static, str> {
        format!("rtk-api::Rce<{}>", std::any::type_name::<T>()).into()
    }
    fn json_schema(g: &mut SchemaGenerator) -> Schema {
        let mut schema = Vec::<u8>::json_schema(g);
        schema.insert(
            "description".into(),
            format!(
                "Canonical RCE bytes of {}; validated by rtk-codec on decode.",
                std::any::type_name::<T>()
            )
            .into(),
        );
        schema.insert(
            "maxItems".into(),
            rtk_codec::Limits::DEFAULT.max_size.into(),
        );
        schema
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Empty {}

/// Typed response state; a denial is not confused with a successfully completed DTO.
/// `Reported` preserves nonterminal outcomes such as durably-queued and wake downgrades.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "status", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Reply<T> {
    Completed {
        result: T,
    },
    Reported {
        #[schemars(with = "Via<Outcome>")]
        outcome: Outcome,
        result: Option<T>,
        #[schemars(with = "Option<Via<ProposalId>>")]
        proposal_id: Option<ProposalId>,
        #[schemars(with = "Option<Via<DurationMs>>")]
        retry_after: Option<DurationMs>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
}
impl<T> Reply<T> {
    pub fn outcome(&self) -> Option<&Outcome> {
        match self {
            Self::Completed { .. } => None,
            Self::Reported { outcome, .. } => Some(outcome),
        }
    }
    pub fn exit_code(&self) -> u8 {
        self.outcome().map_or(0, crate::outcomes::exit_code)
    }
    pub fn refused(outcome: Outcome) -> Result<Self, ApiError> {
        if matches!(outcome, Outcome::CeremonyRequired | Outcome::Overloaded) {
            return Err(ApiError::new(ErrorKind::InvalidInput));
        }
        Ok(Self::Reported {
            outcome,
            result: None,
            proposal_id: None,
            retry_after: None,
            reason: None,
        })
    }
    pub fn ceremony(proposal_id: ProposalId) -> Self {
        Self::Reported {
            outcome: Outcome::CeremonyRequired,
            result: None,
            proposal_id: Some(proposal_id),
            retry_after: None,
            reason: None,
        }
    }
}

/// Same envelope on HTTP, MCP structured output and CLI --json. No transport rewrites
/// the result or typed outcome; operation/schema mismatches are protocol errors.
#[derive(Clone, Debug, PartialEq, Deserialize, JsonSchema)]
pub struct Response<T> {
    pub operation: crate::OperationId,
    #[schemars(with = "Via<CapabilityId>")]
    pub schema: CapabilityId,
    pub reply: Reply<T>,
}

impl<T: Serialize> Serialize for Response<T> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let reply = serde_json::to_value(&self.reply).map_err(serde::ser::Error::custom)?;
        let value =
            serde_json::json!({"operation":self.operation, "schema":self.schema, "reply":reply});
        let bytes = serde_json::to_vec(&value).map_err(serde::ser::Error::custom)?;
        self.operation
            .spec()
            .validate_response(&bytes)
            .map_err(serde::ser::Error::custom)?;
        value.serialize(serializer)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PageRequest {
    #[schemars(with = "Option<Via<SpaceId>>")]
    pub space: Option<SpaceId>,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(deserialize_with = "page_limit")]
    #[schemars(range(min = 1, max = 256))]
    pub limit: u32,
}
impl Default for PageRequest {
    fn default() -> Self {
        Self {
            space: None,
            cursor: None,
            limit: MAX_PAGE_ITEMS,
        }
    }
}
pub(crate) fn page_limit<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    let value = u32::deserialize(d)?;
    if (1..=MAX_PAGE_ITEMS).contains(&value) {
        Ok(value)
    } else {
        Err(serde::de::Error::custom(
            "page limit must be between 1 and 256",
        ))
    }
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SpaceRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MessageRequest {
    #[schemars(with = "Via<MessageRef>")]
    pub message: MessageRef,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RequestRef {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<RequestId>")]
    pub request: RequestId,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PrincipalRequest {
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegistrationRequest {
    #[schemars(with = "Via<RegistrationId>")]
    pub registration: RegistrationId,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretRequest {
    #[schemars(with = "Via<SecretHandleId>")]
    pub handle: SecretHandleId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Committed {
    #[schemars(with = "Via<Generation>")]
    pub generation: Generation,
    #[schemars(with = "Via<Seq>")]
    pub seq: Seq,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum PrincipalTarget {
    Id {
        #[schemars(with = "Via<PrincipalId>")]
        principal: PrincipalId,
    },
    Handle {
        handle: String,
    },
}
