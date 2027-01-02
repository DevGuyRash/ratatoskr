use super::CryptoProfile;
use super::*;
use crate::schema::Via;
use rtk_types::*;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

// The signed encoding omits webhooks_allowed when true for compatibility.
// Show its value on the editable JSON surface without changing signed bytes.
pub(super) fn visible_policy<S: serde::Serializer>(
    policy: &Option<rtk_policy::TemplatePolicy>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    if serializer.is_human_readable()
        && let Some(policy) = policy
    {
        let mut value = serde_json::to_value(policy).map_err(serde::ser::Error::custom)?;
        value["leave_window_minutes"] = policy.leave_window_minutes.into();
        value["webhooks_allowed"] = policy.webhooks_allowed.into();
        return value.serialize(serializer);
    }
    policy.serialize(serializer)
}

/// Absence limits shown before creating a Keep little space.
pub const KEEP_LITTLE_WARNING: &str = "Anyone away for more than a day misses the message forever. Anyone away for more than a week must be let in again.";

/// Create a space from a capability-identified template; policy is evaluated by the daemon.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SpaceCreateRequest {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub external_rejoin: bool,
    pub name: String,
    #[schemars(with = "Via<CapabilityId>")]
    pub template: CapabilityId,
    #[schemars(with = "Via<Confidentiality>")]
    pub confidentiality: Confidentiality,
    #[schemars(with = "Via<Discoverability>")]
    pub discoverability: Discoverability,
    #[schemars(with = "Vec<Via<CapabilityId>>")]
    pub required_capabilities: Vec<CapabilityId>,
    /// Require proof for these capabilities from every member, in addition to support.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(with = "Vec<Via<CapabilityId>>")]
    pub required_proven: Vec<CapabilityId>,
    #[schemars(with = "Option<Via<RetentionClass>>")]
    pub retention: Option<RetentionClass>,
    /// Use a private sealed team, no history, zero floor, seven-day ceiling and deletion on acknowledgment or after one day. Conflicting settings are refused.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub keep_little: bool,
    /// Default triggers from the first message, as for thread creation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_burn: Option<BurnChoice>,
    /// Full edited template policy; evaluated together with the explicit constraints above.
    #[serde(serialize_with = "super::messaging::visible_policy")]
    #[schemars(with = "Option<Via<rtk_policy::TemplatePolicy>>")]
    pub policy: Option<rtk_policy::TemplatePolicy>,
    #[serde(default)]
    pub profile: CryptoProfile,
    #[serde(default)]
    pub history_policy: HistoryPolicy,
    #[serde(default)]
    #[schemars(with = "Vec<Via<PrincipalId>>")]
    pub archive_custodians: Vec<PrincipalId>,
    pub witnesses: Option<SpaceWitnessPolicy>,
    #[schemars(with = "Option<Via<DurationMs>>")]
    pub kt_max_staleness: Option<DurationMs>,
    #[serde(default)]
    pub verified_within: Option<VerifiedWithinPolicy>,
}

/// How recently a member must have verified the space with another member before it sends content
/// there (PRD §7.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum VerifiedWithinPolicy {
    /// Within `kt_max_staleness` in a host-confidential space, and no requirement elsewhere.
    ByLabel,
    /// No requirement.
    Off,
    /// Within this many milliseconds.
    Within(#[schemars(with = "Via<DurationMs>")] DurationMs),
}

/// One device of a member. Null declarations are unknown. Signatures authenticate
/// the declaration and do not establish the remote platform or its current availability.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct MemberClassView {
    /// What this endpoint knows about an outstanding Welcome.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join_notice: Option<String>,
    /// First position at which we saw this stay. Supply with device on removal.
    #[serde(default)]
    pub since: u64,
    /// Status of the comparison with this device. Null for the local device.
    pub comparison: Option<VerificationView>,
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    /// The member that added this agent (§4.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<PrincipalId>>")]
    pub agent_of: Option<PrincipalId>,
    #[schemars(with = "Via<DeviceId>")]
    pub device: DeviceId,
    /// Established by MLS membership for this endpoint alone, never for its delegates.
    #[schemars(with = "Via<ReachClass>")]
    pub endpoint_reach: ReachClass,
    #[schemars(with = "Option<Via<EnforcementClass>>")]
    pub declared_enforcement: Option<EnforcementClass>,
    #[schemars(with = "Option<Via<WakeTier>>")]
    pub declared_wake_tier: Option<WakeTier>,
    #[schemars(with = "Option<Via<CustodianClass>>")]
    pub declared_custody: Option<CustodianClass>,
    /// "secret custody: none" for a device that no secret is given to (§7.11).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_custody: Option<String>,
}

/// A member kept the same principal through this rename (§25 F4).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct HandleChangeView {
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    pub from: String,
    pub to: String,
    pub initiator: String,
    #[schemars(with = "Via<Timestamp>")]
    pub at: Timestamp,
}

/// A self-removal still awaiting a peer commit (§12.9).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PendingLeave {
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    #[schemars(with = "Via<Timestamp>")]
    pub due_at: Timestamp,
    pub overdue: bool,
}

/// Current visible space and its earned label.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SpaceView {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub handle_changes: Vec<HandleChangeView>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_leaves: Vec<PendingLeave>,
    /// Current space floor and ceiling (§8.3).
    #[serde(default)]
    #[schemars(with = "Via<RetentionClass>")]
    pub retention: RetentionClass,
    #[serde(default)]
    #[schemars(with = "Vec<Via<BurnTrigger>>")]
    pub default_burn: Vec<BurnTrigger>,
    #[schemars(with = "Option<Via<PrincipalId>>")]
    pub auditor: Option<PrincipalId>,
    /// Changes seen on this device, in policy order.
    #[serde(default)]
    pub retention_changes: Vec<String>,
    #[serde(default)]
    pub member_classes: Vec<MemberClassView>,
    /// Full applied template policy (§6.15). Older daemons omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(serialize_with = "super::messaging::visible_policy")]
    #[schemars(with = "Option<Via<rtk_policy::TemplatePolicy>>")]
    pub template_policy: Option<rtk_policy::TemplatePolicy>,
    /// Current claim followed by declared destinations, immutable history and exported objects.
    #[serde(default)]
    pub label_text: String,
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    /// Who made the space and signed its policy. A bridge's operator names them beside the ID.
    /// Older daemons omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<PrincipalId>>")]
    pub creator: Option<PrincipalId>,
    pub name: String,
    #[schemars(with = "Via<Confidentiality>")]
    pub confidentiality: Confidentiality,
    /// What the space encrypts under now. `label_text` says what the profile protects against.
    #[serde(default)]
    pub profile: CryptoProfile,
    #[schemars(with = "Via<Discoverability>")]
    pub discoverability: Discoverability,
    #[schemars(with = "Via<ConfidentialityLabel>")]
    pub label: ConfidentialityLabel,
    #[schemars(with = "Via<Generation>")]
    pub policy_generation: Generation,
    #[schemars(with = "Vec<Via<CapabilityId>>")]
    pub required_capabilities: Vec<CapabilityId>,
    pub confirmation: SpaceConfirmation,
    /// Why this device's agents start nothing in the space, if this device may have missed a change
    /// there. People read and write as before.
    pub agents_held: Option<String>,
    /// What the members are not told of this device: where what it reads goes. Says what follows for
    /// the space's label, and what to run. Shown when one space is asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undeclared: Option<String>,
    pub verification: SpaceVerification,
    /// Set once the space is closed (PRD §8.4). Nothing new is sent or admitted there. What its
    /// members hold stays readable under the space's retention policy.
    pub closed: Option<SpaceClosed>,
    /// Whether this member was removed. It sends and receives nothing there any more.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub removed: bool,
    /// How this device was taken out of the space, or that the server says so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removal: Option<SpaceRemoval>,
    /// What everything sealed for the space is padded to, in bytes (PRD §5).
    pub size_buckets: Vec<u32>,
    /// Who has to leave and is still a member: whoever was revoked (PRD §4.7), and a bridge whose
    /// attachment ended (§17.6), if this device was there when that let it in. A member removes
    /// somebody revoked by itself once its daemon is online, and a bridge only where it may and was
    /// there too. Until then nobody who never met somebody revoked can join. Empty in
    /// the answer to a change of the space.
    #[serde(default)]
    pub leaving: Vec<RevokedMember>,
    /// The members nobody new can be introduced to. While there is one, only people who know it can
    /// join. Shown when one space is asked for.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub introductions_held: Vec<IntroductionHoldView>,
    /// Local owner only. Secret-use destinations missing from this device's declaration.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secret_destination_gaps: Vec<String>,
    /// Why the local comparison could not be completed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<Outcome>>")]
    pub secret_destination_check: Option<Outcome>,
}

/// What this device knows of having been taken out of a space.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SpaceRemoval {
    /// Whether a member signed it and this device checked that. Otherwise only the server says so,
    /// and this device still counts as a member.
    pub signed: bool,
    /// Who removed it, or ended the space by leaving. Nobody is named where only the server speaks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<PrincipalId>>")]
    pub by: Option<PrincipalId>,
    /// When, by the server's clock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<Timestamp>>")]
    pub at: Option<Timestamp>,
    /// What happened, what of it is certain, and what a person can do, in words.
    pub meaning: String,
}

/// A device that has to leave a space.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RevokedMember {
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    #[schemars(with = "Via<DeviceId>")]
    pub device: DeviceId,
    pub reason: RevokedReason,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RevokedReason {
    /// The person or agent removed this device from their own.
    DeviceRemoved,
    /// Their organization expelled them.
    Expelled,
    /// It is a bridge whose attachment to the space ended. It carries nothing any more, and can read
    /// the space until it is out.
    AttachmentEnded,
}

/// A member nobody new can be introduced to (PRD §4.3, §7.6).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct IntroductionHoldView {
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    pub reason: IntroductionHoldReason,
    /// What ends it.
    pub way_out: String,
}

/// Why nobody new can be introduced to a member.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum IntroductionHoldReason {
    /// The key-transparency log does not list a device it has here.
    DeviceNotListed,
    /// The log was not read for it yet.
    LogNotRead,
    /// The root of its org was declared compromised, or is not pinned here.
    OrgNotTrusted,
}

/// Who closed a space, and when its signed close statement was sequenced.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SpaceClosed {
    #[schemars(with = "Via<PrincipalId>")]
    pub by: PrincipalId,
    #[schemars(with = "Via<Timestamp>")]
    pub at: Timestamp,
}

/// What this endpoint's comparison with other members says about the space (PRD §7.7), and what
/// the space's `verified_within` makes of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SpaceVerification {
    pub state: VerificationView,
    /// When the last comparison agreed.
    #[schemars(with = "Option<Via<Timestamp>>")]
    pub verified_at: Option<Timestamp>,
    /// The time within which this device must have verified the space to send content there.
    #[schemars(with = "Option<Via<DurationMs>>")]
    pub required_within: Option<DurationMs>,
    /// Content waits, `verification-stale`, until a comparison agrees again.
    pub content_held: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum VerificationView {
    Verified,
    Unchecked,
    Stale,
    Contradicted,
}

/// How sure this endpoint is that it holds the space's roles, grants, restrictions and call state
/// as the members do (PRD §7.7). Work continues either way.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum SpaceConfirmation {
    Confirmed,
    /// The member that admitted this device handed it the state, and no other member has
    /// confirmed it yet.
    Unchecked {
        #[schemars(with = "Via<PrincipalId>")]
        source: PrincipalId,
        #[schemars(with = "Via<Seq>")]
        since: Seq,
    },
}

/// Sequenced policy change; locked memberships cannot be unlocked here.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SpaceUpdateRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<Generation>")]
    pub if_generation: Generation,
    #[schemars(with = "Option<Via<Confidentiality>>")]
    pub confidentiality: Option<Confidentiality>,
    #[schemars(with = "Option<Via<Discoverability>>")]
    pub discoverability: Option<Discoverability>,
    #[schemars(with = "Option<Via<RetentionClass>>")]
    pub retention: Option<RetentionClass>,
    #[schemars(with = "Option<Vec<Via<CapabilityId>>>")]
    pub required_capabilities: Option<Vec<CapabilityId>>,
    /// Require proof for these capabilities from every member, in addition to support.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(with = "Vec<Via<CapabilityId>>")]
    pub required_proven: Vec<CapabilityId>,
    #[schemars(with = "Option<Via<rtk_policy::TemplatePolicy>>")]
    pub policy: Option<rtk_policy::TemplatePolicy>,
    pub profile: Option<CryptoProfile>,
    pub history_policy: Option<HistoryPolicy>,
    #[schemars(with = "Option<Vec<Via<PrincipalId>>>")]
    pub archive_custodians: Option<Vec<PrincipalId>>,
    pub witnesses: Option<SpaceWitnessPolicy>,
    #[schemars(with = "Option<Via<DurationMs>>")]
    pub kt_max_staleness: Option<DurationMs>,
    #[serde(default)]
    pub verified_within: Option<VerifiedWithinPolicy>,
    /// The caller was told that listing this transparent space makes public what is said in it
    /// from then on. Without it such a change is refused and says so.
    #[serde(default)]
    pub goes_public: bool,
    /// Who may write which register, as the complete table (PRD §6.13). A register it does not
    /// name can be written by every member that may send.
    #[serde(default)]
    pub register_writers: Option<std::collections::BTreeMap<String, RegisterWriters>>,
    /// The rights a message from a linked platform account may carry above a guest's, as the
    /// complete list (PRD §17.6). `wake:normal` lets it wake the members it mentions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linked_ceiling: Option<Vec<String>>,
}

/// The holders of the named roles and the named members; each still needs `send` (PRD §6.13).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegisterWriters {
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    #[schemars(with = "Vec<Via<PrincipalId>>")]
    pub principals: Vec<PrincipalId>,
}

/// Create an opaque thread with sealed title and optional retention.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ThreadCreateRequest {
    /// Replace the space default for this thread. An empty trigger list turns it off.
    pub default_burn: Option<BurnChoice>,
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    pub title: String,
    #[schemars(with = "Option<Via<RetentionClass>>")]
    pub retention: Option<RetentionClass>,
}

/// Address an existing thread.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ThreadRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<ThreadId>")]
    pub thread: ThreadId,
}

/// A thread visible to this member.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ThreadView {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<ThreadId>")]
    pub thread: ThreadId,
    /// Empty for a thread this member knows only by its messages: it was named before the member
    /// joined, or its title burned.
    pub title: String,
}

/// A direct target, or a source whose authenticated pair lock determines the peer (§6.11).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged, deny_unknown_fields)]
#[schemars(extend("type" = "object"))]
pub enum DmRequest {
    Direct {
        target: PrincipalTarget,
        #[serde(default)]
        new: bool,
        /// A short note for the recipient, shown to its controller as untrusted text (§12.9).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[schemars(length(max = 4096))]
        note: Option<String>,
    },
    FromBridged {
        #[schemars(with = "Via<SpaceId>")]
        from_bridged: SpaceId,
    },
}

/// Plaintext attachment for endpoint encryption. The caller reads files and uploads bytes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AttachmentInput {
    /// Additional absolute deadline for a message attachment (§8.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<Timestamp>>")]
    pub expires_at: Option<Timestamp>,
    /// Instead of `expires_at`: how long the file lasts once the message is accepted (§7.9).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<DurationMs>>")]
    pub expires_after: Option<DurationMs>,
    pub name: String,
    pub media_type: String,
    pub source: AttachmentSource,
}

/// Inline bytes, a caller-owned completed upload, or an authorized stored attachment.
/// Upload IDs are resolved only inside the authenticated peer/client staging namespace.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum AttachmentSource {
    Inline {
        #[serde(with = "base64_bytes")]
        #[schemars(schema_with = "base64_bytes::schema")]
        data: Vec<u8>,
    },
    Staged {
        upload: TransferId,
    },
    Stored {
        #[schemars(with = "Via<MessageRef>")]
        message: MessageRef,
        index: u32,
    },
}

/// Send prose with sealed references. The endpoint creates franking/effect keys, never the surface.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MessageSendRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Option<Via<ThreadId>>")]
    pub thread: Option<ThreadId>,
    pub text: String,
    #[schemars(with = "Via<RequestId>")]
    pub idempotency_key: RequestId,
    #[schemars(with = "Option<Via<MessageRef>>")]
    pub reply_to: Option<MessageRef>,
    /// Whether a reply leaves without a person behind it (PRD §6.7 rule 6): `true` for one the
    /// caller sends on its own, `false` for one a person asked for. Unset, an agent's reply is
    /// automatic unless it answers a human. Automatic replies stop at `max-auto-reply-depth`,
    /// where the agent asks its controller.
    #[serde(default)]
    pub automatic: Option<bool>,
    pub quote: Option<QuoteInput>,
    #[serde(default)]
    #[schemars(with = "Vec<Via<rtk_proto::Mention>>")]
    pub mentions: Vec<rtk_proto::Mention>,
    /// Roles to mention, each by the text that covers it. `@all` is everybody in the space and
    /// needs `mention:all`. The endpoint records the membership epoch in force (PRD §6.8).
    #[serde(default)]
    pub role_mentions: Vec<RoleMention>,
    /// Explicit delivery audience visible to the broker (§6.8). Empty uses thread subscribers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(with = "Vec<Via<PrincipalId>>")]
    pub audience: Vec<PrincipalId>,
    #[serde(default)]
    #[schemars(
        description = "Canonical RCE artifact: Locator. Signatures and authority are verified by the executor."
    )]
    pub refs: Vec<Rce<rtk_proto::Locator>>,
    #[serde(default)]
    pub attachments: Vec<AttachmentInput>,
    #[serde(default)]
    #[schemars(with = "Via<WakeLevel>")]
    pub wake: WakeLevel,
    #[serde(default)]
    #[schemars(with = "Vec<Via<PrincipalId>>")]
    pub wake_targets: Vec<PrincipalId>,
    #[schemars(with = "Option<Via<RetentionClass>>")]
    pub retention: Option<RetentionClass>,
    pub burn: Option<MessageBurnChoice>,
    #[schemars(with = "Option<Via<rtk_proto::DerivativePolicy>>")]
    pub derivative_policy: Option<rtk_proto::DerivativePolicy>,
}

/// When a message burns (PRD §8.3, §8.4), on top of what the space's default already requires.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BurnChoice {
    #[schemars(with = "Vec<Via<BurnTrigger>>")]
    pub triggers: Vec<BurnTrigger>,
    /// Accept a trigger that may fire before the space's retention floor: the message is then
    /// hidden from every view at once and deleted at the floor. Without this such a send is
    /// refused.
    #[serde(default)]
    pub hide_until_floor: bool,
}

impl From<BurnChoice> for rtk_proto::HeaderBurnClass {
    fn from(choice: BurnChoice) -> Self {
        Self {
            triggers: BurnClass::new(choice.triggers),
            hide_until_floor: choice.hide_until_floor,
        }
    }
}

/// When a message burns (PRD §8.3, §8.4), on top of what the space's default already requires.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MessageBurnChoice {
    /// Same-space request for a message's operational or dispute close trigger.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<RequestId>>")]
    pub request: Option<RequestId>,
    #[schemars(with = "Vec<Via<BurnTrigger>>")]
    pub triggers: Vec<BurnTrigger>,
    /// Accept a trigger that may fire before the space's retention floor: the message is then
    /// hidden from every view at once and deleted at the floor. Without this such a send is
    /// refused.
    #[serde(default)]
    pub hide_until_floor: bool,
}

/// A role mention before the endpoint resolves it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RoleMention {
    /// With a wake and no explicit targets, wake every eligible holder. Requires wake:multicast.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub multicast: bool,
    pub role: String,
    /// First byte of the text it covers, and one past the last.
    pub start: u32,
    pub end: u32,
}

/// Result for an explicitly mentioned principal (PRD §6.8).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct MentionReport {
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    /// Refusals are uniform unless the recipient chose to disclose its rule.
    #[schemars(with = "Option<Via<Outcome>>")]
    pub outcome: Option<Outcome>,
    /// What to send with `subscription.request` to offer the member the thread. Sending it is
    /// a separate act that the host can see.
    pub offer: Option<SubscriptionRequest>,
    /// The recipient's explanation, only with explicit disclosure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AddressedOnlyRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    pub enabled: bool,
}

/// Allow a member's mentions to reach the caller in threads it does not follow, or stop that.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MentionPullRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<PrincipalId>")]
    pub principal: PrincipalId,
    pub allow: bool,
}

/// An open offer to follow a thread. It grants nothing: `thread.follow` takes it and
/// `thread.unfollow` declines it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SubscriptionOffer {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<ThreadId>")]
    pub thread: ThreadId,
    #[schemars(with = "Via<PrincipalId>")]
    pub offered_by: PrincipalId,
}

/// What the participants of a quorum do (PRD §6.6).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "kind",
    content = "value",
    rename_all = "kebab-case",
    deny_unknown_fields
)]
pub enum QuorumTarget {
    /// Acknowledge this message of the caller's, or say they acted on it.
    Message(#[schemars(with = "Via<MessageRef>")] MessageRef),
    /// Claim this request.
    Request(#[schemars(with = "Via<RequestId>")] RequestId),
    /// Claim a direct child of this request in the same space.
    Children(#[schemars(with = "Via<RequestId>")] RequestId),
}

/// Send a message that wakes its targets once enough members have acted.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct QuorumArrangeRequest {
    /// Evaluate locally without telling the broker the condition.
    #[serde(default)]
    pub private: bool,
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    /// Chosen by the caller. Arranging the same one again reads how it stands.
    #[schemars(with = "Via<RequestId>")]
    pub quorum: RequestId,
    pub target: QuorumTarget,
    /// How many of `participants` it takes.
    pub required: u32,
    #[schemars(with = "Vec<Via<PrincipalId>>")]
    pub participants: Vec<PrincipalId>,
    #[schemars(with = "Via<Timestamp>")]
    pub deadline: Timestamp,
    #[schemars(with = "Via<WakeLevel>")]
    pub wake: WakeLevel,
    #[schemars(with = "Vec<Via<PrincipalId>>")]
    pub wake_targets: Vec<PrincipalId>,
    /// The message sent when the condition is met. The host does not see it before that.
    pub text: String,
}

/// A quorum wake as it stands.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct QuorumView {
    /// Evaluate locally without telling the broker the condition.
    #[serde(default)]
    pub private: bool,
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<RequestId>")]
    pub quorum: RequestId,
    pub target: QuorumTarget,
    pub required: u32,
    #[schemars(with = "Vec<Via<PrincipalId>>")]
    pub participants: Vec<PrincipalId>,
    /// The participants counted so far.
    #[schemars(with = "Vec<Via<PrincipalId>>")]
    pub arrived: Vec<PrincipalId>,
    #[schemars(with = "Via<Timestamp>")]
    pub deadline: Timestamp,
    #[schemars(with = "Via<WakeLevel>")]
    pub wake: WakeLevel,
    #[schemars(with = "Vec<Via<PrincipalId>>")]
    pub wake_targets: Vec<PrincipalId>,
    /// `fired` or `expired-unmet`, or why the message could not be sent once it fired. Nothing
    /// while it is pending.
    #[schemars(with = "Option<Via<Outcome>>")]
    pub outcome: Option<Outcome>,
}

/// Set or clear the caller's quiet hours (PRD §11.2). The broker computes wake grants from them,
/// so the host learns them.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct QuietHoursRequest {
    /// The agent of this installation they are for; only the installation's owner names one.
    #[serde(default)]
    #[schemars(with = "Option<Via<PrincipalId>>")]
    pub principal: Option<PrincipalId>,
    pub hours: Option<QuietHours>,
}

/// One stretch of every day on the caller's own clock.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct QuietHours {
    /// `HH:MM`, the first quiet minute.
    pub from: String,
    /// `HH:MM`, the first minute after it. Before `from` when the stretch passes midnight.
    pub until: String,
    /// The clock, in minutes east of UTC. It is fixed: set the hours again when daylight saving
    /// time starts or ends.
    pub utc_offset_minutes: i16,
    /// The highest wake that still gets through; `none` withholds every wake.
    #[serde(default)]
    #[schemars(with = "Via<WakeLevel>")]
    pub ceiling: WakeLevel,
}

/// The quiet hours in force for the caller.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct QuietHoursView {
    /// What this device applies: the choice made here.
    pub hours: Option<QuietHours>,
    pub broker: BrokerQuietHours,
}

/// What the broker applies: the latest choice of any device of the principal.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum BrokerQuietHours {
    /// The broker could not be asked. It is told of a choice made here once it can be.
    Unknown,
    Applied {
        hours: Option<QuietHours>,
    },
}

/// A message.send retry can be identified before it has a sequenced reference.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged, deny_unknown_fields)]
pub enum MessageSendResult {
    Accepted(SendResult),
    Queued {
        #[schemars(with = "Via<RequestId>")]
        idempotency_key: RequestId,
    },
}

/// Sequenced message and the separately reported wake result.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SendResult {
    /// Keep this key with the original arguments for message.send retries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<RequestId>>")]
    pub idempotency_key: Option<RequestId>,
    #[schemars(with = "Via<MessageRef>")]
    pub message: MessageRef,
    #[schemars(with = "Via<WakeLevel>")]
    pub requested: WakeLevel,
    #[schemars(with = "Via<WakeLevel>")]
    pub granted: WakeLevel,
    #[schemars(with = "Option<Via<Outcome>>")]
    pub wake_outcome: Option<Outcome>,
}

/// Attachment metadata; content is read by message reference and index.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AttachmentInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<Timestamp>>")]
    pub expires_at: Option<Timestamp>,
    /// This use has ended. The authenticated body can still supply the key for a report.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub erased: bool,
    pub index: u32,
    pub name: String,
    pub media_type: String,
    pub size: u64,
}

/// Read a bounded attachment range after the domain burn/visibility gates.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AttachmentReadRequest {
    #[schemars(with = "Via<MessageRef>")]
    pub message: MessageRef,
    pub index: u32,
    pub offset: u64,
    #[serde(deserialize_with = "blob_length")]
    #[schemars(range(min = 1, max = 4194304))]
    pub length: u32,
}

/// Decrypted attachment range; offset allows explicit caller-controlled continuation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AttachmentChunk {
    pub offset: u64,
    #[serde(with = "base64_bytes")]
    #[schemars(schema_with = "base64_bytes::schema")]
    pub data: Vec<u8>,
    pub complete: bool,
}

/// Text edits supersede an existing message; requests cannot be edited.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MessageEditRequest {
    #[schemars(with = "Via<MessageRef>")]
    pub message: MessageRef,
    pub text: String,
    #[schemars(with = "Via<RequestId>")]
    pub idempotency_key: RequestId,
    /// As for a message that is sent: an edit of a message that another agent has answered counts
    /// as a reply to that answer, and `false` says that a person asked for it.
    #[serde(default)]
    pub automatic: Option<bool>,
}

/// Re-encrypt selected messages into another space with provenance and author consent.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MessageCopyRequest {
    /// Require explicit approval for a separate export that can outlive the source under destination policy.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub separate_export: bool,
    #[schemars(with = "Vec<Via<MessageRef>>")]
    pub sources: Vec<MessageRef>,
    #[schemars(with = "Via<SpaceId>")]
    pub destination: SpaceId,
    #[schemars(with = "Option<Via<ThreadId>>")]
    pub thread: Option<ThreadId>,
    #[schemars(with = "Via<RequestId>")]
    pub idempotency_key: RequestId,
}

/// Share earlier messages of a space with members who joined after them (PRD §7.3).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReshareRequest {
    /// Messages of one space whose history policy is `re-share`.
    #[schemars(with = "Vec<Via<MessageRef>>")]
    pub messages: Vec<MessageRef>,
    /// Threads of that space whose titles to share: the newcomers see nothing older than
    /// themselves, titles included.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub threads: Vec<ThreadRequest>,
    /// The newcomers, who are members of that space.
    #[schemars(with = "Vec<Via<PrincipalId>>")]
    pub to: Vec<PrincipalId>,
    #[schemars(with = "Via<RequestId>")]
    pub idempotency_key: RequestId,
}

/// Create a derived space and re-encrypt selected source messages.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ForkRequest {
    pub create: SpaceCreateRequest,
    #[schemars(with = "Vec<Via<MessageRef>>")]
    pub sources: Vec<MessageRef>,
}

/// Record an explicit member acknowledgment, or the claim that the member acted.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AckRequest {
    #[schemars(with = "Via<MessageRef>")]
    pub message: MessageRef,
    /// Say `acted-upon` instead of `acknowledged-by-agent` (PRD §9.2). Neither implies the other.
    #[serde(default)]
    pub acted_upon: bool,
    /// Keep a moderator-only copy of each reportable message this acknowledgment may burn, including the displaced register value (§9.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preserve_for_report: Option<bool>,
}

/// Read or long-poll a bounded page. A stream uses exactly these parameters.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InboxRequest {
    pub page: PageRequest,
    #[schemars(with = "Via<DurationMs>")]
    pub wait: DurationMs,
    pub mentioned: bool,
    pub replied_to: bool,
}

/// Validated inbox items; a cursor does not grant authority.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct InboxPage {
    /// Pending admission decisions, without the requester's text or any wake.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission_notice: Option<String>,
    pub messages: Vec<MessageView>,
    pub next_cursor: Option<String>,
}

/// Address a request to the current holders of one space role.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RoleAddress {
    pub name: String,
    /// Wake all eligible holders. Requires wake:multicast.
    #[serde(default)]
    pub multicast: bool,
}

/// A maximum to reserve on the space sequencer, in the ledger's integer units.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RequestBudget {
    pub ledger: String,
    pub amount: u64,
}

/// Submit a named domain operation; args are checked by the domain registry, including extension schemas.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RequestSubmitRequest {
    /// Required for work addressed to other members in a swarm.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_claim: Option<RequestBudget>,
    /// Instead of targets, address a role. A wake selects one worker by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<RoleAddress>,
    /// Require evidence to remain independently reproducible through dispute closure (§8.4).
    #[serde(default)]
    pub independently_reproducible_evidence: bool,
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<ThreadId>")]
    pub thread: ThreadId,
    #[schemars(with = "Via<RequestId>")]
    pub request: RequestId,
    pub operation: String,
    pub args: serde_json::Value,
    #[schemars(
        description = "Canonical RCE artifact: CapabilityRef. Signatures and authority are verified by the executor."
    )]
    pub capability_ref: Option<Rce<rtk_proto::CapabilityRef>>,
    #[schemars(with = "Option<Via<RequestId>>")]
    pub parent_request: Option<RequestId>,
    #[schemars(with = "Via<Timestamp>")]
    pub deadline: Timestamp,
    #[schemars(with = "Via<WakeLevel>")]
    pub wake: WakeLevel,
    #[schemars(with = "Vec<Via<PrincipalId>>")]
    pub targets: Vec<PrincipalId>,
    #[schemars(with = "Via<RequestId>")]
    pub idempotency_key: RequestId,
}

/// Operational lifecycle, acceptance and dispute are separate observations.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RequestView {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<RequestId>")]
    pub request: RequestId,
    pub state: RequestStateView,
    #[schemars(with = "Via<Timestamp>")]
    pub deadline: Timestamp,
    #[schemars(with = "Option<Via<MessageRef>>")]
    pub result: Option<MessageRef>,
    #[schemars(with = "Option<Via<Outcome>>")]
    pub outcome: Option<Outcome>,
    pub accepted: bool,
    /// Broker receipt on submission when a wake was requested (§11.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wake: Option<WakeTrace>,
    /// For a request to join: what its next step waits for. Once it ended: what asking again has to
    /// wait for, if that helps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting: Option<String>,
}

/// Acquire, renew or release work under a fencing generation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClaimRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<RequestId>")]
    pub request: RequestId,
    #[schemars(with = "Option<Via<Generation>>")]
    pub generation: Option<Generation>,
    #[schemars(with = "Via<DurationMs>")]
    pub lease: DurationMs,
}

/// The last observed device fence for work that is still open.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ClaimView {
    #[schemars(with = "Via<DeviceId>")]
    pub device: DeviceId,
    #[schemars(with = "Via<Generation>")]
    pub generation: Generation,
    #[schemars(with = "Via<Timestamp>")]
    pub expires: Timestamp,
}

/// One valid claim generation, with an explicit lease expiry.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ClaimResult {
    #[schemars(with = "Via<RequestId>")]
    pub request: RequestId,
    #[schemars(with = "Via<PrincipalId>")]
    pub executor: PrincipalId,
    #[schemars(with = "Via<Generation>")]
    pub generation: Generation,
    #[schemars(with = "Via<Timestamp>")]
    pub expires: Timestamp,
}

/// Return the canonical result payload under the claim generation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResultRequest {
    /// Optional conversational target, independent of the request being completed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Via<MessageRef>>")]
    pub reply_to: Option<MessageRef>,
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<Generation>")]
    pub generation: Generation,
    pub result: ResultInput,
}

/// Requester or named authority accepts with evidence; acceptance does not prove correctness.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AcceptRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<RequestId>")]
    pub request: RequestId,
    pub evidence: Vec<EvidenceRef>,
}

/// Open or resolve an accountable dispute.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DisputeRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<RequestId>")]
    pub request: RequestId,
    pub reason: String,
    pub evidence: Vec<EvidenceRef>,
}

/// Cancel a request tree with cooperative cleanup, not an assertion that effects were undone.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CancelRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<RequestId>")]
    pub request: RequestId,
    pub reason: String,
}

/// A structured defect report (§11.8). It goes to the space's owner role, whoever holds it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DefectReportRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    /// The space's main thread when omitted.
    #[serde(default)]
    #[schemars(with = "Option<Via<ThreadId>>")]
    pub thread: Option<ThreadId>,
    /// What is defective.
    pub target: String,
    /// Steps to reproduce.
    pub steps: Vec<String>,
    pub observed: String,
    pub expected: String,
    #[schemars(with = "Via<rtk_proto::Severity>")]
    pub severity: rtk_proto::Severity,
    /// What makes two reports the same defect. Derived from `target` and `observed` when omitted.
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[schemars(with = "Via<RequestId>")]
    pub idempotency_key: RequestId,
}

/// Resolve a request's outstanding attempt. An explicit attempt must belong to the request.
/// The endpoint derives the effect, next epoch, device and timestamp from authenticated
/// state and signs the reconciliation record.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReconcileRequest {
    #[schemars(with = "Via<RequestId>")]
    pub request: RequestId,
    #[schemars(with = "Option<Via<AttemptId>>")]
    pub attempt: Option<AttemptId>,
    #[schemars(with = "Via<rtk_proto::Resolution>")]
    pub resolution: rtk_proto::Resolution,
    pub note: String,
}

/// Canonical reaction; never carries operation authority.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReactionRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<rtk_proto::Reaction>")]
    pub reaction: rtk_proto::Reaction,
}

/// Progress on a request; sealed content only.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProgressRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<rtk_proto::ProgressPayload>")]
    pub progress: rtk_proto::ProgressPayload,
}

/// Post a scoped, expiring notice or its superseding version.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NoticeRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<rtk_proto::NoticePayload>")]
    pub notice: rtk_proto::NoticePayload,
}

/// Set a reminder on this device (§6.10). It fires here only, with no failover.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReminderSetRequest {
    #[schemars(with = "Via<Timestamp>")]
    pub at: Timestamp,
    pub note: String,
}

/// A reminder this device holds: when it is due, and once it fired, when and whether late
/// (it came due while the device was not running, or fired over a minute after it was due).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ReminderView {
    pub reminder: ReminderId,
    #[schemars(with = "Via<Timestamp>")]
    pub at: Timestamp,
    pub note: String,
    #[schemars(with = "Option<Via<Timestamp>>")]
    pub fired_at: Option<Timestamp>,
    pub late: bool,
}

/// Whose work an andon holds (§14.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum AndonScope {
    /// The whole space's.
    Space,
    /// One member's.
    Principal(#[schemars(with = "Via<PrincipalId>")] PrincipalId),
}

/// Whom one andon command names. It holds single members: whoever gets the role later is not held.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum AndonTarget {
    /// The whole space, whoever joins it later included.
    Space,
    /// One member.
    Principal(#[schemars(with = "Via<PrincipalId>")] PrincipalId),
    /// Several members, 256 at most.
    Principals(#[schemars(with = "Vec<Via<PrincipalId>>")] Vec<PrincipalId>),
    /// Whoever holds this named role now.
    Role(String),
}

/// Pause new work or stop work that runs, or lift that again, for everybody named or nobody.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AndonRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<rtk_proto::AndonControl>")]
    pub control: rtk_proto::AndonControl,
    pub scope: AndonTarget,
    pub raised: bool,
}

/// Whom an andon command was sent out for. It holds once `andon.list` shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AndonSent {
    pub scopes: Vec<AndonScope>,
}

/// One scope's andon in force (§14.5): which of the two controls are raised.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AndonView {
    pub scope: AndonScope,
    /// No new work starts.
    pub pause_dispatch: bool,
    /// Work already running is interrupted.
    pub stop_execution: bool,
}

/// The andons in force in a space, as far as this endpoint has received it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AndonsInForce {
    pub andons: Vec<AndonView>,
    /// Who got a role after a control was raised for it from this device, and is not held by it.
    pub joined_later: Vec<AndonJoinedLater>,
}

/// Members who hold a role now and are not held by a control that was raised for the role before.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AndonJoinedLater {
    pub role: String,
    #[schemars(with = "Via<rtk_proto::AndonControl>")]
    pub control: rtk_proto::AndonControl,
    #[schemars(with = "Vec<Via<PrincipalId>>")]
    pub principals: Vec<PrincipalId>,
}

/// Cooperative two-phase interrupt, with a required deadline.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InterruptRequest {
    #[schemars(with = "Via<PrincipalId>")]
    pub target: PrincipalId,
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<rtk_proto::InterruptPayload>")]
    pub interrupt: rtk_proto::InterruptPayload,
}

/// Request burn with the canonical authorization; no deletion is claimed by this DTO.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BurnRequest {
    #[schemars(with = "Via<MessageRef>")]
    pub message: MessageRef,
    /// Whether to keep, before the burn, a copy only the space's declared moderator can open, so
    /// that the message can still be reported (§9.4). Where that is possible and this is absent,
    /// nothing burns and the answer asks for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preserve_for_report: Option<bool>,
}

/// What a burn did, and what is known of the copies that left Ratatoskr. Repeat the burn to read
/// the latest.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct BurnResult {
    /// When this burn ends a credential the caller gave.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advice: Option<String>,
    /// The message's disclosure ledger and limits of deletion, when readable here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disclosures: Option<rtk_labels::ux::DisclosureAnswer>,
    #[schemars(with = "Via<Generation>")]
    pub generation: Generation,
    #[schemars(with = "Via<Seq>")]
    pub seq: Seq,
    /// One for each bridge that mirrors the space.
    pub copies: Vec<BurnCopyView>,
}

/// The copy a bridge may have made of a burned message.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct BurnCopyView {
    #[schemars(with = "Via<RegistrationId>")]
    pub registration: RegistrationId,
    pub platform: Platform,
    pub state: BurnCopyState,
    /// The same in words, with what happens to files.
    pub statement: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum BurnCopyState {
    /// The bridge has not said anything yet. It may hold no copy.
    Unknown,
    /// The platform took the request to delete it.
    Requested,
    /// The bridge has not succeeded, and keeps asking.
    Unfinished,
    /// The platform refused to delete it.
    Refused,
    /// The platform takes nothing back.
    Kept,
}

/// Request a signed chain checkpoint for the space.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CheckpointRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
}

/// Canonical signed checkpoint for independent verification.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CheckpointResult {
    #[schemars(
        description = "Canonical RCE artifact: Signed<Checkpoint>. Signatures and authority are verified by the executor."
    )]
    pub checkpoint: Rce<rtk_proto::Signed<rtk_proto::Checkpoint>>,
}

/// Read a followed register or its history.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StateReadRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    pub register: String,
    #[schemars(with = "Option<Via<Seq>>")]
    pub after: Option<Seq>,
    #[serde(deserialize_with = "page_limit")]
    #[schemars(range(min = 1, max = 256))]
    pub limit: u32,
}

/// A followed register to read with state.read (§6.13, §11.7).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct FollowedRegisterRef {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    pub register: String,
}

/// Compare-and-set register write; the wire record owns the value and CAS token.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StateWriteRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    pub write: RegisterInput,
}

/// Pass this receipt to state.result on the writing endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StateWriteReceipt {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    pub entry: OutboxId,
}

/// Current or historical register version.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct StateValue {
    /// This version depends on a comparison against an unseen register value.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unseen_base: bool,
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    pub register: String,
    #[schemars(with = "Via<Seq>")]
    pub seq: Seq,
    #[schemars(with = "Via<PrincipalId>")]
    pub author: PrincipalId,
    pub value: ValueView,
}

/// Seal a locator to an object visible to this member.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LocateRequest {
    #[schemars(with = "Via<rtk_proto::LocatorTarget>")]
    pub target: rtk_proto::LocatorTarget,
    pub web: bool,
}

/// Non-authorizing opaque locator and optional home-broker URL.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct LocateResult {
    #[schemars(
        description = "Canonical RCE artifact: Locator. Signatures and authority are verified by the executor."
    )]
    pub locator: Rce<rtk_proto::Locator>,
    pub url: Option<String>,
}

/// Resolve uniformly; unknown or invisible targets both return not-visible.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LocatorResolveRequest {
    #[schemars(
        description = "Canonical RCE artifact: Locator. Signatures and authority are verified by the executor."
    )]
    pub locator: Rce<rtk_proto::Locator>,
}

/// Where a locator opens at the holder's endpoint (§6.12): a message in place (an edited one at
/// its latest version, with `edited` naming the located original), a thread, or a space. Private,
/// unknown and burned targets are typed refusals, never a result.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum LocatorView {
    Message {
        message: Box<MessageView>,
        #[schemars(with = "Option<Via<MessageRef>>")]
        edited: Option<MessageRef>,
    },
    Thread {
        thread: ThreadView,
    },
    Space {
        space: Box<SpaceView>,
    },
}

/// Export bundles as caller-owned staged bytes; callers write files or render QR parts.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BundleExportRequest {
    #[schemars(with = "Vec<Via<SpaceId>>")]
    pub spaces: Vec<SpaceId>,
    #[schemars(with = "Option<Via<Seq>>")]
    pub after: Option<Seq>,
    pub include_outbox: bool,
    /// Stage encoded QR parts instead of bundle files. Each part retains its sequence metadata.
    #[serde(default)]
    pub qr: bool,
    /// For QR only. Release the previous parts and pass its next_cursor unchanged. Start again on bundle-stale.
    pub cursor: Option<String>,
}

impl BundleExportRequest {
    /// Shared by raw API refusals and the CLI when it follows a cursor internally.
    pub const RESTART_QR: &'static str =
        "The conversation changed. Discard the partial QR export and begin again.";
}

/// Import ordered bundle files or the encoded parts of one QR sequence, never caller-reassembled bytes.
/// The executor uses staging receipt times for the ten-minute reassembly timeout and
/// validates part metadata, byte/item limits and completeness before applying anything.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BundleImportRequest {
    #[serde(deserialize_with = "bundle_uploads")]
    #[schemars(length(min = 1, max = 256), extend("uniqueItems" = true))]
    pub uploads: Vec<TransferId>,
}

fn bundle_uploads<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<TransferId>, D::Error> {
    let uploads = Vec::<TransferId>::deserialize(d)?;
    if !(1..=rtk_types::defaults::BUNDLE_MAX_QR_PARTS as usize).contains(&uploads.len()) {
        return Err(serde::de::Error::custom("invalid bundle upload count"));
    }
    let mut seen = std::collections::BTreeSet::new();
    if uploads.iter().any(|id| !seen.insert(id.0)) {
        return Err(serde::de::Error::custom("duplicate bundle upload"));
    }
    Ok(uploads)
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct BundleWait {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    #[schemars(with = "Via<Seq>")]
    pub position: Seq,
    pub count: u64,
}

/// Bundle progress and exact per-item outcomes, including stale history.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct BundleResult {
    pub waiting: Vec<BundleWait>,
    pub accepted: u64,
    pub history: u64,
    pub rejected: u64,
    #[schemars(with = "Vec<Via<Outcome>>")]
    pub outcomes: Vec<Outcome>,
}

/// Franked report, prepared by the endpoint and sent only to the named moderator.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReportRequest {
    #[schemars(with = "Vec<Via<MessageRef>>")]
    pub messages: Vec<MessageRef>,
    /// Messages of the same space that show what surrounded the reported ones. The moderator sees
    /// them marked as context, and each is verified on its own.
    #[schemars(with = "Vec<Via<MessageRef>>")]
    #[serde(default)]
    pub context: Vec<MessageRef>,
    #[schemars(with = "Via<PrincipalId>")]
    pub moderator: PrincipalId,
    pub reason: String,
}

/// Local authorized message search. This is never people or contact discovery.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchRequest {
    #[schemars(with = "Option<Via<SpaceId>>")]
    pub space: Option<SpaceId>,
    pub query: String,
    pub page: PageRequest,
}

/// Search the posts of a transparent space at its broker (PRD §6.10, §13.1). The broker reads the
/// query. A sealed space is never searched there.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SpaceSearchRequest {
    #[schemars(with = "Via<SpaceId>")]
    pub space: SpaceId,
    /// Every word of it occurs in a post found; empty finds every post.
    pub query: String,
    #[serde(default)]
    pub order: PostOrderView,
    #[schemars(range(min = 1, max = 50))]
    pub limit: u32,
    /// `next_cursor` of the page before.
    pub cursor: Option<String>,
}

/// The order a search at the broker answers in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum PostOrderView {
    /// Newest first.
    #[default]
    Newest,
    /// Most reactions first, over the posts with a reaction, in a Listed space (PRD §6.9).
    Reactions,
}

/// A post the broker found.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PostView {
    #[schemars(with = "Via<MessageRef>")]
    pub message: MessageRef,
    #[schemars(with = "Via<ThreadId>")]
    pub thread: ThreadId,
    #[schemars(with = "Via<DeviceId>")]
    pub device: DeviceId,
    /// The author, once its device's signatures verified under a key this endpoint authenticated.
    /// Absent for a device this endpoint knows nothing about, or not that it changed its key: who
    /// wrote the post, and that it says this, is then only the broker's word.
    #[schemars(with = "Option<Via<PrincipalId>>")]
    pub author: Option<PrincipalId>,
    pub text: String,
    #[schemars(with = "Via<Timestamp>")]
    pub at: Timestamp,
    /// The broker's count of the reactions to the post, in a Listed space.
    pub reactions: std::collections::BTreeMap<String, u32>,
}

/// Hide a post of a transparent space from the broker's search and feed, or show it again, as a
/// moderator the broker's operator named (PRD §13.1). A member who holds `burn` removes a post
/// everywhere with `burn` instead.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MessageModerateRequest {
    #[schemars(with = "Via<MessageRef>")]
    pub message: MessageRef,
    pub hidden: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RequestStateView {
    Submitted,
    OperationallyClosed,
    Accepted,
    Lapsed,
    Disputed,
    DisputeClosed,
}

impl From<rtk_delivery::RequestState> for RequestStateView {
    fn from(state: rtk_delivery::RequestState) -> Self {
        match state {
            rtk_delivery::RequestState::Submitted => Self::Submitted,
            rtk_delivery::RequestState::OperationallyClosed => Self::OperationallyClosed,
            rtk_delivery::RequestState::Accepted => Self::Accepted,
            rtk_delivery::RequestState::Lapsed => Self::Lapsed,
            rtk_delivery::RequestState::Disputed => Self::Disputed,
            rtk_delivery::RequestState::DisputeClosed => Self::DisputeClosed,
        }
    }
}

/// The ID is caller-chosen for idempotency, scoped to authenticated peer and client token.
/// The daemon accepts contiguous chunks, checks quotas, seals on `complete`, and expires
/// abandoned transfers. It never interprets a transfer ID or payload as a filesystem path.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BlobWriteRequest {
    pub upload: TransferId,
    pub offset: u64,
    #[serde(with = "base64_bytes")]
    #[schemars(schema_with = "base64_bytes::schema")]
    pub data: Vec<u8>,
    pub complete: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BlobRequest {
    pub upload: TransferId,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BlobReadRequest {
    pub upload: TransferId,
    pub offset: u64,
    #[serde(deserialize_with = "blob_length")]
    #[schemars(range(min = 1, max = 4194304))]
    pub length: u32,
}
fn blob_length<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    let length = u32::deserialize(d)?;
    if (1..=MAX_BINARY_BYTES as u32).contains(&length) {
        Ok(length)
    } else {
        Err(serde::de::Error::custom("invalid transfer range"))
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct BlobStatus {
    pub upload: TransferId,
    pub size: u64,
    pub complete: bool,
}

/// A finished caller-owned download; incomplete staging status belongs to `BlobStatus`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CompletedTransfer {
    pub upload: TransferId,
    pub size: u64,
    #[serde(with = "complete_transfer")]
    #[schemars(with = "bool", extend("const" = true))]
    pub complete: bool,
}

mod complete_transfer {
    use serde::Deserialize;

    pub fn serialize<S: serde::Serializer>(complete: &bool, s: S) -> Result<S::Ok, S::Error> {
        if !complete {
            return Err(serde::ser::Error::custom("transfer is incomplete"));
        }
        s.serialize_bool(true)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
        if !bool::deserialize(d)? {
            return Err(serde::de::Error::custom("transfer is incomplete"));
        }
        Ok(true)
    }
}
