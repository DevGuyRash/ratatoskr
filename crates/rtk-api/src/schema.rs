//! JSON Schema adapters for foreign tier-0 types, which cannot receive a derive here.
//! IDs use their public PREFIX; string enums use their public ALL catalogue. These
//! types are schema-only and never replace the actual rtk-types fields in DTOs.
use rtk_types::*;
use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use std::{borrow::Cow, marker::PhantomData};

pub(crate) struct Via<T>(PhantomData<T>);
pub(crate) trait WireSchema {
    fn schema(generator: &mut SchemaGenerator) -> Schema;
}
impl<T: WireSchema> JsonSchema for Via<T> {
    fn schema_name() -> Cow<'static, str> {
        std::any::type_name::<T>()
            .rsplit("::")
            .next()
            .unwrap_or("WireType")
            .into()
    }
    fn schema_id() -> Cow<'static, str> {
        std::any::type_name::<T>().into()
    }
    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        T::schema(generator)
    }
}
macro_rules! ids {
    ($($ty:ty),* $(,)?) => { $(impl WireSchema for $ty {
        fn schema(_: &mut SchemaGenerator) -> Schema {
            // 128-bit IDs have three final significant base32 bits; 256-bit IDs have one.
            let n = std::mem::size_of::<$ty>();
            let pattern = if n == 16 { format!("^{}:[a-z2-7]{{25}}[aeimquy4]$", <$ty>::PREFIX) }
                else { format!("^{}:[a-z2-7]{{51}}[aq]$", <$ty>::PREFIX) };
            json_schema!({"type":"string", "pattern":pattern})
        }
    })* };
}
ids!(
    PrincipalId,
    DeviceId,
    SpaceId,
    ThreadId,
    RequestId,
    OrgId,
    SecretHandleId,
    LinkId,
    RegistrationId,
    AttemptId,
    ProposalId,
    LineageId,
    EffectId,
    HeaderDigest
);
macro_rules! enums {
    ($($ty:ty),* $(,)?) => { $(impl WireSchema for $ty {
        fn schema(_: &mut SchemaGenerator) -> Schema {
            json_schema!({"type":"string", "enum": <$ty>::ALL.iter().map(|v| v.to_string()).collect::<Vec<_>>()})
        }
    })* };
}
enums!(
    WakeLevel,
    WakeReason,
    OpClass,
    EffectClass,
    E3Stance,
    Discoverability,
    Confidentiality,
    EnforcementClass,
    CustodianClass,
    ControllerSeparation,
    DelegateClass,
    WakeTier,
    ReachClass,
    LinkLevel,
    MraClass,
    SecretKind,
    EvidenceStatus,
    ConfidentialityLabel,
    Param
);
macro_rules! integers {
    ($($ty:ty),*) => { $(impl WireSchema for $ty { fn schema(g: &mut SchemaGenerator) -> Schema { u64::json_schema(g) } })* };
}
integers!(Seq, Generation, Timestamp, DurationMs);
impl WireSchema for CapabilityId {
    fn schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({"type":"string", "minLength":1, "maxLength":128, "pattern":"^[a-z](?:[a-z0-9_/-]|\\.[a-z0-9_/-])*\\.?[a-z0-9]$|^[a-z]$"})
    }
}
impl WireSchema for Outcome {
    fn schema(_: &mut SchemaGenerator) -> Schema {
        crate::outcomes::schema(&crate::outcomes::OutcomeFamily::ALL)
    }
}
impl WireSchema for UseClass {
    fn schema(_: &mut SchemaGenerator) -> Schema {
        let values: Vec<_> = MraClass::ALL
            .iter()
            .copied()
            .map(UseClass::Mediated)
            .chain(std::iter::once(UseClass::Veiled))
            .collect();
        json_schema!({"type":"string", "enum": values})
    }
}
#[derive(JsonSchema)]
#[allow(dead_code)]
struct MessageReference {
    #[schemars(with = "Via<SpaceId>")]
    space: SpaceId,
    #[schemars(with = "Via<Seq>")]
    seq: Seq,
    #[schemars(with = "Via<HeaderDigest>")]
    header_digest: HeaderDigest,
}
impl WireSchema for MessageRef {
    fn schema(g: &mut SchemaGenerator) -> Schema {
        MessageReference::json_schema(g)
    }
}
// Kind's extension spelling is defined by the canonical tier-0 parser.
impl WireSchema for Kind {
    fn schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({"type":"string", "maxLength":128, "anyOf":[
            {"enum":Kind::CORE.iter().map(Kind::as_str).collect::<Vec<_>>()},
            {"pattern":"^[a-z0-9][a-z0-9-]*(\\.[a-z0-9][a-z0-9-]*)+$"}
        ]})
    }
}

macro_rules! serde_enums {
    ($ty:ty; $($variant:path),+ $(,)?) => { impl WireSchema for $ty {
        fn schema(_: &mut SchemaGenerator) -> Schema {
            // Adding a foreign unit variant must update this schema at compile time.
            const _: fn($ty) = |value| match value { $($variant => (),)+ };
            json_schema!({"enum": [$($variant),+]})
        }
    } };
}
serde_enums!(rtk_policy::LinkVerb; rtk_policy::LinkVerb::View, rtk_policy::LinkVerb::Post, rtk_policy::LinkVerb::JoinGuest, rtk_policy::LinkVerb::Enroll);
serde_enums!(rtk_policy::RetrievalMode; rtk_policy::RetrievalMode::Repeatable, rtk_policy::RetrievalMode::Once);
serde_enums!(rtk_proto::BridgeMode; rtk_proto::BridgeMode::Notify, rtk_proto::BridgeMode::Mirror, rtk_proto::BridgeMode::RelaySealed);
