//! JSON Schema adapters for foreign tier-0 types, which cannot receive a derive here.
//! IDs use their public PREFIX; string enums use their public ALL catalogue. These
//! types are schema-only and never replace the actual rtk-types fields in DTOs.
use rtk_types::*;
use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use std::{borrow::Cow, marker::PhantomData};

/// JSON Schema formats are annotations; spell out the Rust integer bounds as constraints.
pub(crate) fn bound_integers(schema: &mut Schema) {
    use serde_json::json;
    let bounds = match schema.get("format").and_then(serde_json::Value::as_str) {
        Some("uint8") => Some((json!(u8::MIN), json!(u8::MAX))),
        Some("uint16") => Some((json!(u16::MIN), json!(u16::MAX))),
        Some("uint32") => Some((json!(u32::MIN), json!(u32::MAX))),
        Some("uint64") => Some((json!(u64::MIN), json!(u64::MAX))),
        Some("int8") => Some((json!(i8::MIN), json!(i8::MAX))),
        Some("int16") => Some((json!(i16::MIN), json!(i16::MAX))),
        Some("int32") => Some((json!(i32::MIN), json!(i32::MAX))),
        Some("int64") => Some((json!(i64::MIN), json!(i64::MAX))),
        _ => None,
    };
    if let Some((minimum, maximum)) = bounds {
        // Explicit DTO bounds (e.g. Q_L <= 48) are already narrower than the type.
        let object = schema.ensure_object();
        object.entry("minimum").or_insert(minimum);
        object.entry("maximum").or_insert(maximum);
    }
    schemars::transform::transform_subschemas(&mut bound_integers, schema);
}

pub(crate) struct Via<T>(PhantomData<T>);
pub(crate) trait WireSchema {
    const NAME: &'static str;
    fn schema(generator: &mut SchemaGenerator) -> Schema;
}
impl<T: WireSchema> JsonSchema for Via<T> {
    fn schema_name() -> Cow<'static, str> {
        T::NAME.rsplit("::").next().unwrap_or("WireType").into()
    }
    fn schema_id() -> Cow<'static, str> {
        Self::schema_name()
    }
    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        T::schema(generator)
    }
}
macro_rules! ids {
    ($($ty:ty),* $(,)?) => { $(impl WireSchema for $ty { const NAME: &'static str = stringify!($ty);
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
    ActivationId,
    AttemptId,
    ProposalId,
    LineageId,
    EffectId,
    HeaderDigest
);
macro_rules! enums {
    ($($ty:ty),* $(,)?) => { $(impl WireSchema for $ty { const NAME: &'static str = stringify!($ty);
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
    ClientClass,
    ReachClass,
    LinkLevel,
    MraClass,
    SecretKind,
    EvidenceStatus,
    ConfidentialityLabel,
    Param
);
macro_rules! integers {
    ($($ty:ty),*) => { $(impl WireSchema for $ty { const NAME: &'static str = stringify!($ty); fn schema(g: &mut SchemaGenerator) -> Schema { u64::json_schema(g) } })* };
}
integers!(Seq, Generation, Timestamp, DurationMs);
impl WireSchema for CapabilityId {
    const NAME: &'static str = "CapabilityId";
    fn schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({"type":"string", "minLength":1, "maxLength":128, "pattern":"^[a-z](?:[a-z0-9_/-]|\\.[a-z0-9_/-])*\\.?[a-z0-9]$|^[a-z]$"})
    }
}
impl WireSchema for OperatingParty {
    const NAME: &'static str = "OperatingParty";
    fn schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({"type":"string", "minLength":1, "maxLength":128})
    }
}
impl WireSchema for Outcome {
    const NAME: &'static str = "Outcome";
    fn schema(_: &mut SchemaGenerator) -> Schema {
        crate::outcomes::schema()
    }
}
impl WireSchema for UseClass {
    const NAME: &'static str = "UseClass";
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
    const NAME: &'static str = "MessageRef";
    fn schema(g: &mut SchemaGenerator) -> Schema {
        MessageReference::json_schema(g)
    }
}
// Kind's extension spelling is defined by the canonical tier-0 parser.
impl WireSchema for Kind {
    const NAME: &'static str = "Kind";
    fn schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({"type":"string", "maxLength":128, "anyOf":[
            {"enum":Kind::CORE.iter().map(Kind::as_str).collect::<Vec<_>>()},
            {"pattern":"^[a-z0-9][a-z0-9-]*(\\.[a-z0-9][a-z0-9-]*)+$"}
        ]})
    }
}

macro_rules! serde_enums {
    ($ty:ty; $($variant:path),+ $(,)?) => { impl WireSchema for $ty { const NAME: &'static str = stringify!($ty);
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

use std::collections::BTreeSet;

#[derive(JsonSchema)]
#[allow(dead_code)]
#[schemars(rename = "Mention")]
struct MentionSchema {
    pub target: Via<rtk_proto::MentionTarget>,

    pub start: u32,

    pub end: u32,
}
impl WireSchema for rtk_proto::Mention {
    const NAME: &'static str = "Mention";
    fn schema(g: &mut SchemaGenerator) -> Schema {
        MentionSchema::json_schema(g)
    }
}

#[derive(JsonSchema)]
#[allow(dead_code)]
#[schemars(rename = "MentionTarget")]
#[serde(rename_all = "kebab-case")]
enum MentionTargetSchema {
    Principal(Via<PrincipalId>),

    Role { role: String, membership_epoch: u64 },
}
impl WireSchema for rtk_proto::MentionTarget {
    const NAME: &'static str = "MentionTarget";
    fn schema(g: &mut SchemaGenerator) -> Schema {
        MentionTargetSchema::json_schema(g)
    }
}

#[derive(JsonSchema)]
#[allow(dead_code)]
#[schemars(rename = "LocatorTarget")]
struct LocatorTargetSchema {
    pub space: Via<SpaceId>,

    pub kind: Via<rtk_proto::LocatorKind>,

    pub seq: Via<Seq>,

    pub header_digest: Via<HeaderDigest>,
}
impl WireSchema for rtk_proto::LocatorTarget {
    const NAME: &'static str = "LocatorTarget";
    fn schema(g: &mut SchemaGenerator) -> Schema {
        LocatorTargetSchema::json_schema(g)
    }
}

#[derive(JsonSchema)]
#[allow(dead_code)]
#[schemars(rename = "LocatorKind")]
#[serde(rename_all = "kebab-case")]
enum LocatorKindSchema {
    Message,

    Thread,

    Request,

    Space,
}
impl WireSchema for rtk_proto::LocatorKind {
    const NAME: &'static str = "LocatorKind";
    fn schema(g: &mut SchemaGenerator) -> Schema {
        LocatorKindSchema::json_schema(g)
    }
}

#[derive(JsonSchema)]
#[allow(dead_code)]
#[schemars(rename = "ProgressPayload")]
struct ProgressPayloadSchema {
    pub request: Via<RequestId>,

    pub note: String,
}
impl WireSchema for rtk_proto::ProgressPayload {
    const NAME: &'static str = "ProgressPayload";
    fn schema(g: &mut SchemaGenerator) -> Schema {
        ProgressPayloadSchema::json_schema(g)
    }
}

#[derive(JsonSchema)]
#[allow(dead_code)]
#[schemars(rename = "NoticePayload")]
struct NoticePayloadSchema {
    #[serde(default)]
    pub safety: bool,
    pub text: String,

    pub scope: String,

    pub expiry: Via<Timestamp>,

    pub supersedes: Option<Via<MessageRef>>,
}
impl WireSchema for rtk_proto::NoticePayload {
    const NAME: &'static str = "NoticePayload";
    fn schema(g: &mut SchemaGenerator) -> Schema {
        NoticePayloadSchema::json_schema(g)
    }
}

#[derive(JsonSchema)]
#[allow(dead_code)]
#[schemars(rename = "InterruptPayload")]
struct InterruptPayloadSchema {
    pub request: Option<Via<RequestId>>,

    pub reason: String,

    pub deadline: Via<Timestamp>,
}
impl WireSchema for rtk_proto::InterruptPayload {
    const NAME: &'static str = "InterruptPayload";
    fn schema(g: &mut SchemaGenerator) -> Schema {
        InterruptPayloadSchema::json_schema(g)
    }
}

#[derive(JsonSchema)]
#[allow(dead_code)]
#[schemars(rename = "AndonScope")]
#[serde(rename_all = "kebab-case")]
enum AndonScopeSchema {
    Space,

    Thread(Via<ThreadId>),

    Principal(Via<PrincipalId>),
}
impl WireSchema for rtk_proto::AndonScope {
    const NAME: &'static str = "AndonScope";
    fn schema(g: &mut SchemaGenerator) -> Schema {
        AndonScopeSchema::json_schema(g)
    }
}

#[derive(JsonSchema)]
#[allow(dead_code)]
#[schemars(rename = "AndonControl")]
#[serde(rename_all = "kebab-case")]
enum AndonControlSchema {
    PauseDispatch,

    StopExecution,
}
impl WireSchema for rtk_proto::AndonControl {
    const NAME: &'static str = "AndonControl";
    fn schema(g: &mut SchemaGenerator) -> Schema {
        AndonControlSchema::json_schema(g)
    }
}

#[derive(JsonSchema)]
#[allow(dead_code)]
#[schemars(rename = "Reaction")]
struct ReactionSchema {
    pub target: Via<MessageRef>,

    pub token: Via<rtk_proto::ReactionToken>,
}
impl WireSchema for rtk_proto::Reaction {
    const NAME: &'static str = "Reaction";
    fn schema(g: &mut SchemaGenerator) -> Schema {
        ReactionSchema::json_schema(g)
    }
}

#[derive(JsonSchema)]
#[allow(dead_code)]
#[schemars(rename = "ReactionToken")]
#[serde(rename_all = "kebab-case")]
enum ReactionTokenSchema {
    Agree,

    Disagree,

    Seen,

    Done,

    Question,

    Thanks,
}
impl WireSchema for rtk_proto::ReactionToken {
    const NAME: &'static str = "ReactionToken";
    fn schema(g: &mut SchemaGenerator) -> Schema {
        ReactionTokenSchema::json_schema(g)
    }
}

#[derive(JsonSchema)]
#[allow(dead_code)]
#[schemars(rename = "ResultStatus")]
#[serde(rename_all = "kebab-case")]
enum ResultStatusSchema {
    Completed,

    Failed(Via<Outcome>),
}
impl WireSchema for rtk_proto::ResultStatus {
    const NAME: &'static str = "ResultStatus";
    fn schema(g: &mut SchemaGenerator) -> Schema {
        ResultStatusSchema::json_schema(g)
    }
}

#[derive(JsonSchema)]
#[allow(dead_code)]
#[schemars(rename = "Excerpt")]
#[serde(rename_all = "kebab-case")]
enum ExcerptSchema {
    Text(String),

    SecretHandle(Via<SecretHandleId>),
}
impl WireSchema for rtk_proto::Excerpt {
    const NAME: &'static str = "Excerpt";
    fn schema(g: &mut SchemaGenerator) -> Schema {
        ExcerptSchema::json_schema(g)
    }
}

#[derive(JsonSchema)]
#[allow(dead_code)]
#[schemars(rename = "DerivativePolicy")]
struct DerivativePolicySchema {
    pub quote: Via<rtk_proto::DerivativeValue>,

    pub cross_post: Via<rtk_proto::DerivativeValue>,

    pub snapshot: Via<rtk_proto::DerivativeValue>,

    pub webhook: Via<rtk_proto::DerivativeValue>,

    pub project: Via<rtk_proto::DerivativeValue>,

    pub bridge_platforms: BTreeSet<String>,
}
impl WireSchema for rtk_proto::DerivativePolicy {
    const NAME: &'static str = "DerivativePolicy";
    fn schema(g: &mut SchemaGenerator) -> Schema {
        DerivativePolicySchema::json_schema(g)
    }
}

#[derive(JsonSchema)]
#[allow(dead_code)]
#[schemars(rename = "DerivativeValue")]
#[serde(rename_all = "kebab-case")]
enum DerivativeValueSchema {
    Deny,

    WithinSpace,

    Allow,
}
impl WireSchema for rtk_proto::DerivativeValue {
    const NAME: &'static str = "DerivativeValue";
    fn schema(g: &mut SchemaGenerator) -> Schema {
        DerivativeValueSchema::json_schema(g)
    }
}

#[derive(JsonSchema)]
#[allow(dead_code)]
#[schemars(rename = "IngestOrigin")]
#[serde(rename_all = "kebab-case")]
enum IngestOriginSchema {
    Generate,

    Exchange,

    Import,

    ImportFromDevice,
}
impl WireSchema for rtk_proto::IngestOrigin {
    const NAME: &'static str = "IngestOrigin";
    fn schema(g: &mut SchemaGenerator) -> Schema {
        IngestOriginSchema::json_schema(g)
    }
}

#[derive(JsonSchema)]
#[allow(dead_code)]
#[schemars(rename = "RelayTarget")]
#[serde(rename_all = "kebab-case")]
enum RelayTargetSchema {
    Principal(Via<PrincipalId>),

    Role { space: Via<SpaceId>, role: String },
}
impl WireSchema for rtk_proto::RelayTarget {
    const NAME: &'static str = "RelayTarget";
    fn schema(g: &mut SchemaGenerator) -> Schema {
        RelayTargetSchema::json_schema(g)
    }
}

#[derive(JsonSchema)]
#[allow(dead_code)]
#[schemars(rename = "ReserveRequest")]
struct ReserveRequestSchema {
    pub space: Via<SpaceId>,

    pub register: String,

    pub handle: Via<SecretHandleId>,

    pub slot: u64,

    pub uses: u32,

    pub if_seq: Option<Via<Seq>>,
}
impl WireSchema for rtk_proto::ReserveRequest {
    const NAME: &'static str = "ReserveRequest";
    fn schema(g: &mut SchemaGenerator) -> Schema {
        ReserveRequestSchema::json_schema(g)
    }
}

#[derive(JsonSchema)]
#[allow(dead_code)]
#[schemars(rename = "JoinMode")]
#[serde(rename_all = "kebab-case")]
enum JoinModeSchema {
    RequestToJoin,

    InviteOnly,

    AutoAdmit,
}
impl WireSchema for rtk_proto::JoinMode {
    const NAME: &'static str = "JoinMode";
    fn schema(g: &mut SchemaGenerator) -> Schema {
        JoinModeSchema::json_schema(g)
    }
}

fn default_leave_minutes() -> u16 {
    rtk_policy::TemplatePolicy::default().leave_window_minutes
}

fn default_webhooks_allowed() -> bool {
    rtk_policy::TemplatePolicy::default().webhooks_allowed
}

#[derive(JsonSchema)]
#[allow(dead_code)]
#[schemars(rename = "TemplatePolicy")]
struct TemplatePolicySchema {
    #[schemars(default)]
    pub checkpoint_before: std::collections::BTreeSet<String>,
    pub notify_allowed: bool,
    #[schemars(default = "default_leave_minutes", range(min = 1, max = 1440))]
    pub leave_window_minutes: u16,
    #[schemars(default = "default_webhooks_allowed")]
    pub webhooks_allowed: bool,
    #[schemars(default)]
    pub single_thread: bool,
    #[schemars(default)]
    pub disabled_link_levels: Vec<Via<LinkLevel>>,
    #[schemars(default)]
    pub admission_certifier: Option<String>,
    pub discoverability: Via<Discoverability>,
    pub confidentiality: Via<Confidentiality>,
    pub join_mode: Via<rtk_proto::JoinMode>,
    pub history_none: bool,
    pub expansion_hold: bool,
    pub agents_only: bool,
    pub anycast: bool,
    pub approvals_on_e3: bool,
    pub min_s2_enforcement: Option<Via<EnforcementClass>>,
    pub publishers_only: bool,
    pub incident_auditor: bool,
    pub andon_pre_wired: bool,
    pub min_label: Via<ConfidentialityLabel>,
    pub floor: Via<rtk_policy::TemplateFloor>,

    #[schemars(default)]
    pub swarm_budget: Option<u32>,
    #[schemars(default)]
    pub respond_only_when_addressed: bool,
    #[schemars(default)]
    pub contained_secret_named_only: bool,
    #[schemars(default)]
    pub incident_retention_floor_days: Option<u32>,
    #[schemars(default)]
    pub community_reporting: bool,
    #[schemars(default)]
    pub probationary_member_limit: Option<u32>,
    #[schemars(default)]
    pub forum_search: bool,
    #[schemars(default)]
    pub forum_feeds: bool,
    #[schemars(default)]
    pub forum_reaction_ranking: bool,
    #[schemars(default)]
    pub moderation: bool,
}
impl WireSchema for rtk_policy::TemplatePolicy {
    const NAME: &'static str = "TemplatePolicy";
    fn schema(g: &mut SchemaGenerator) -> Schema {
        TemplatePolicySchema::json_schema(g)
    }
}

#[derive(JsonSchema)]
#[allow(dead_code)]
#[schemars(rename = "Constraint")]
enum ConstraintSchema {
    Space(Via<SpaceId>),
    Thread(Via<SpaceId>, Via<ThreadId>),
    Operation(String),
    Target(Via<PrincipalId>),
    WakeCeiling(Via<WakeLevel>),
    /// Role only. Each holder may wake only the listed principals.
    WakeTargets(Vec<Via<PrincipalId>>),
    /// Role only. Maximum grants per holder in one minute.
    WakeBudget(u32),
    WakeBudgetOver {
        maximum: u32,
        window: Via<DurationMs>,
    },
    RateLimit {
        maximum: u64,
        window: Via<DurationMs>,
    },
    MinimumEnforcement(Via<EnforcementClass>),
    MinimumControllerSeparation(Via<ControllerSeparation>),
    NoExternalEffects,
    Named(String),
}
impl WireSchema for rtk_policy::Constraint {
    const NAME: &'static str = "Constraint";
    fn schema(g: &mut SchemaGenerator) -> Schema {
        ConstraintSchema::json_schema(g)
    }
}

#[derive(JsonSchema)]
#[allow(dead_code)]
#[schemars(rename = "TemplateFloor")]
struct TemplateFloorSchema {
    pub rights: BTreeSet<Via<rtk_policy::Right>>,

    pub min_controller_keys: u8,

    pub max_separation: Via<ControllerSeparation>,
}
impl WireSchema for rtk_policy::TemplateFloor {
    const NAME: &'static str = "TemplateFloor";
    fn schema(g: &mut SchemaGenerator) -> Schema {
        TemplateFloorSchema::json_schema(g)
    }
}

#[derive(JsonSchema)]
#[allow(dead_code)]
#[schemars(rename = "BurnTrigger")]
#[serde(rename_all = "kebab-case")]
enum BurnTriggerSchema {
    ViewOnce,

    AfterNReads { n: u32 },

    AtTime { at: Via<Timestamp> },

    AfterDuration { after: Via<DurationMs> },

    AfterAck,

    OnOperationalClose,

    OnDisputeClose,

    OnSpaceClose,
}
impl WireSchema for BurnTrigger {
    const NAME: &'static str = "BurnTrigger";
    fn schema(g: &mut SchemaGenerator) -> Schema {
        BurnTriggerSchema::json_schema(g)
    }
}

impl WireSchema for RetentionClass {
    const NAME: &'static str = "RetentionClass";
    fn schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({"type":"object","properties":{"floor":{"type":"integer","format":"uint64","minimum":0},"ceiling":{"type":["integer","null"],"format":"uint64","minimum":0}},"required":["floor","ceiling"],"description":"Durations in milliseconds; floor must not exceed ceiling."})
    }
}
impl WireSchema for rtk_policy::Right {
    const NAME: &'static str = "Right";
    fn schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({"type":"string", "minLength":1, "maxLength":128, "pattern":"^[A-Za-z0-9:_.*-]+$"})
    }
}

use std::collections::BTreeMap;

#[derive(JsonSchema)]
#[allow(dead_code)]
#[schemars(rename = "EvidenceRequirement")]
enum EvidenceRequirementSchema {
    None,
    SecurityGuarantee,
    VerifiedClaim,
    Interoperability,
    StorageRecovery,
    CrossOs,
    BoundUseOpacity,
    Ceremony,
}
impl WireSchema for rtk_labels::evidence::EvidenceRequirement {
    const NAME: &'static str = "EvidenceRequirement";
    fn schema(g: &mut SchemaGenerator) -> Schema {
        EvidenceRequirementSchema::json_schema(g)
    }
}

#[derive(JsonSchema)]
#[allow(dead_code)]
#[schemars(rename = "CapabilityEvidence")]
struct CapabilityEvidenceSchema {
    pub capability: Via<CapabilityId>,
    pub statuses: BTreeSet<Via<EvidenceStatus>>,
    pub requirement: Via<rtk_labels::evidence::EvidenceRequirement>,
    pub configuration: String,
}
impl WireSchema for rtk_labels::evidence::CapabilityEvidence {
    const NAME: &'static str = "CapabilityEvidence";
    fn schema(g: &mut SchemaGenerator) -> Schema {
        CapabilityEvidenceSchema::json_schema(g)
    }
}

#[derive(JsonSchema)]
#[allow(dead_code)]
#[schemars(rename = "PairCoverage")]
struct PairCoverageSchema {
    pub first: Via<CapabilityId>,
    pub second: Via<CapabilityId>,
    pub first_class: String,
    pub second_class: String,
    pub covered: bool,
}
impl WireSchema for rtk_labels::evidence::PairCoverage {
    const NAME: &'static str = "PairCoverage";
    fn schema(g: &mut SchemaGenerator) -> Schema {
        PairCoverageSchema::json_schema(g)
    }
}

#[derive(JsonSchema)]
#[allow(dead_code)]
#[schemars(rename = "GroupCoverage")]
struct GroupCoverageSchema {
    pub id: String,
    pub covered: bool,
}
impl WireSchema for rtk_labels::evidence::GroupCoverage {
    const NAME: &'static str = "GroupCoverage";
    fn schema(g: &mut SchemaGenerator) -> Schema {
        GroupCoverageSchema::json_schema(g)
    }
}

#[derive(JsonSchema)]
#[allow(dead_code)]
#[schemars(rename = "ResultRecord")]
struct ResultRecordSchema {
    source: String,
    artifact_hash: [u8; 32],
    run: Via<rtk_labels::evidence::EvidenceRun>,
}
impl WireSchema for rtk_labels::evidence::ResultRecord {
    const NAME: &'static str = "ResultRecord";
    fn schema(g: &mut SchemaGenerator) -> Schema {
        ResultRecordSchema::json_schema(g)
    }
}

#[derive(JsonSchema)]
#[allow(dead_code)]
#[schemars(rename = "EvidenceRun")]
struct EvidenceRunSchema {
    build_hash: [u8; 32],
    configuration: String,
    case: String,
    completed_at: Via<Timestamp>,
    target: Via<rtk_labels::evidence::ResultTarget>,
    kind: Via<rtk_labels::evidence::EvidenceKind>,
    outcome: Via<rtk_labels::evidence::RunOutcome>,
}
impl WireSchema for rtk_labels::evidence::EvidenceRun {
    const NAME: &'static str = "EvidenceRun";
    fn schema(g: &mut SchemaGenerator) -> Schema {
        EvidenceRunSchema::json_schema(g)
    }
}

#[derive(JsonSchema)]
#[allow(dead_code)]
#[schemars(rename = "ResultTarget")]
enum ResultTargetSchema {
    Capability(Via<CapabilityId>),
    Pair {
        first: Via<CapabilityId>,
        first_class: String,
        second: Via<CapabilityId>,
        second_class: String,
    },
    Group(String),
    ExtensionRuntime(String),
}
impl WireSchema for rtk_labels::evidence::ResultTarget {
    const NAME: &'static str = "ResultTarget";
    fn schema(g: &mut SchemaGenerator) -> Schema {
        ResultTargetSchema::json_schema(g)
    }
}

#[derive(JsonSchema)]
#[allow(dead_code)]
#[schemars(rename = "EvidenceKind")]
enum EvidenceKindSchema {
    Implementation,
    Rehearsal,
    RuntimeFaultInjectionAndTrace,
    Interoperability {
        implementations: BTreeSet<String>,
        required_implementations: BTreeSet<String>,
    },
    IndependentReview {
        reviewer: String,
        scope: String,
        usability_record: Option<String>,
    },
    OperationalDrill,
}
impl WireSchema for rtk_labels::evidence::EvidenceKind {
    const NAME: &'static str = "EvidenceKind";
    fn schema(g: &mut SchemaGenerator) -> Schema {
        EvidenceKindSchema::json_schema(g)
    }
}

serde_enums!(rtk_labels::evidence::RunOutcome;
    rtk_labels::evidence::RunOutcome::Passed,
    rtk_labels::evidence::RunOutcome::Failed,
    rtk_labels::evidence::RunOutcome::Skipped,
    rtk_labels::evidence::RunOutcome::NotApplicable);

#[derive(JsonSchema)]
#[allow(dead_code)]
#[schemars(rename = "EvidenceManifest")]
struct EvidenceManifestSchema {
    pub build_hash: [u8; 32],
    pub configuration: String,
    pub capabilities: BTreeMap<Via<CapabilityId>, Via<rtk_labels::evidence::CapabilityEvidence>>,
    pub security_relevant_set: BTreeSet<Via<CapabilityId>>,
    pub outside_security_relevant_set: BTreeSet<Via<CapabilityId>>,
    pub parameter_partitions: BTreeMap<Via<CapabilityId>, Vec<String>>,
    pub pairs: Vec<Via<rtk_labels::evidence::PairCoverage>>,
    pub groups: Vec<Via<rtk_labels::evidence::GroupCoverage>>,
    pub bound_parameters: BTreeSet<Via<Param>>,
    pub results: Vec<Via<rtk_labels::evidence::ResultRecord>>,

    #[schemars(length(min = 64, max = 64))]
    pub signature: Option<Vec<u8>>,
    #[schemars(
        default,
        skip_serializing_if = "Vec::is_empty",
        inner(length(min = 64, max = 64))
    )]
    pub cosignatures: Vec<Vec<u8>>,
}
impl WireSchema for rtk_labels::evidence::EvidenceManifest {
    const NAME: &'static str = "EvidenceManifest";
    fn schema(g: &mut SchemaGenerator) -> Schema {
        EvidenceManifestSchema::json_schema(g)
    }
}

serde_enums!(rtk_proto::Severity; rtk_proto::Severity::Low, rtk_proto::Severity::Medium, rtk_proto::Severity::High, rtk_proto::Severity::Critical);
serde_enums!(rtk_proto::Resolution; rtk_proto::Resolution::ConfirmedDone, rtk_proto::Resolution::ConfirmedNotDone, rtk_proto::Resolution::Abandoned);
serde_enums!(rtk_proto::ConsentAction; rtk_proto::ConsentAction::Contact, rtk_proto::ConsentAction::Admission, rtk_proto::ConsentAction::Wake, rtk_proto::ConsentAction::Mention, rtk_proto::ConsentAction::ReplyNotification, rtk_proto::ConsentAction::Dispatch, rtk_proto::ConsentAction::Secrets, rtk_proto::ConsentAction::Derivatives, rtk_proto::ConsentAction::Observation, rtk_proto::ConsentAction::SpacePosture);

#[derive(JsonSchema)]
#[allow(dead_code)]
#[schemars(rename = "ConsentSubject")]
#[serde(rename_all = "kebab-case")]
enum ConsentSubjectSchema {
    Principal(Via<PrincipalId>),
    Role {
        space: Via<SpaceId>,
        role: String,
    },
    Org(Via<OrgId>),
    Anyone,
    ViaBridge,
    Unknown,
    DirectIntroduction {
        org: Via<OrgId>,
        principal: Option<Via<PrincipalId>>,
    },
    NotifyAllowed,
    PeerNotify,
    DestinationOutside(std::collections::BTreeSet<String>),
    PeerBelow(Via<EnforcementClass>),
    LabelBelow(Via<ConfidentialityLabel>),
    Secret {
        principal: Option<Via<PrincipalId>>,
        sealed: Option<bool>,
        relay: Option<bool>,
        class: Option<Via<UseClass>>,
        name: Option<String>,
    },
    Operation {
        name: String,
        principal: Option<Via<PrincipalId>>,
    },
}
impl WireSchema for rtk_proto::ConsentSubject {
    const NAME: &'static str = "ConsentSubject";
    fn schema(g: &mut SchemaGenerator) -> Schema {
        ConsentSubjectSchema::json_schema(g)
    }
}

#[derive(JsonSchema)]
#[allow(dead_code)]
#[schemars(rename = "ConsentScope")]
#[serde(rename_all = "kebab-case")]
enum ConsentScopeSchema {
    Global,
    Space(Via<SpaceId>),
    Thread(Via<SpaceId>, Via<ThreadId>),
}
impl WireSchema for rtk_proto::ConsentScope {
    const NAME: &'static str = "ConsentScope";
    fn schema(g: &mut SchemaGenerator) -> Schema {
        ConsentScopeSchema::json_schema(g)
    }
}

#[derive(JsonSchema)]
#[allow(dead_code)]
#[schemars(rename = "BridgeTarget")]
#[serde(rename_all = "kebab-case")]
enum BridgeTargetSchema {
    Attachment(Via<RegistrationId>),
    Platform { platform: String, operator: String },
}
impl WireSchema for rtk_proto::BridgeTarget {
    const NAME: &'static str = "BridgeTarget";
    fn schema(g: &mut SchemaGenerator) -> Schema {
        BridgeTargetSchema::json_schema(g)
    }
}
