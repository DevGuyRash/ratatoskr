//! Sequenced space administration and thread retention (§6.1, §6.11, §8.2–§8.4).
use crate::endpoint::{Ctx, with_mls};
use crate::space::{self, SpaceRecord};
use crate::state_control::Author;
use crate::{Compose, Endpoint, OutboxId, Result, SdkError, SpaceKind, SpacePolicy};
use rtk_env::log::{Step, note};
use rtk_mls::{Group, GroupPolicy};
use rtk_policy::{TemplateDocument, TemplatePolicy};
use rtk_proto::{ControlPayload, HeaderBurnClass, Payload, Signed};
use rtk_types::{
    BurnClass, BurnTrigger, DeviceId, DurationMs, Generation, Outcome, PrincipalId, RetentionClass,
    Seq, SpaceId, ThreadId, Timestamp,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) use rtk_proto::custody::POLICY_CONTROL as CONTROL;
const PENDING: &str = "space-policy-pending";
const THREAD_BURN: &str = "thread-default-burn";
const THREAD_RETENTION: &str = "thread-retention-policy";
const NATIVE_COMMIT: &str = "native-space-commit";
/// Last signed space revision this device gave the broker or was refused for good.
/// The signed statement travels with the space, even after restore or handover.
/// Broker generations also count unrelated changes, so cannot serve as this receipt.
const SETTLED: &str = "settled-space-policy";
/// Where a header last claimed a higher retention floor, by space, until this device compared the
/// broker's envelope with the one that holds here.
const FLOOR_CLAIMED: &str = "claimed-retention-floor";
/// How long one round takes at most over the commits that were cut off.
const FINISHING: std::time::Duration = std::time::Duration::from_secs(30);
/// Pending commits the daemon retries concurrently per pass.
pub(crate) const NATIVE_RETRIES: usize = 8;
/// How long the removal of a device from its spaces keeps whoever decided it waiting, in all of them
/// together. Whoever asked the daemon gives up after a minute, and the revocation came before this.
const TAKING_OUT: std::time::Duration = std::time::Duration::from_secs(20);
/// The admissions that [`Endpoint::admit_native`] began, by the digest of their invitation.
const NATIVE_ADMISSION: &str = "native-admission";
#[derive(Clone, Debug, Serialize, Deserialize)]
struct NativeCommit {
    carrier: Option<OutboxId>,
}

/// What became of revoked devices in the spaces they were in ([`Endpoint::take_out_revoked`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TakenOut {
    /// The last commit that removed one.
    pub at: Option<Seq>,
    /// Spaces where at least one removal is still unconfirmed.
    pub left: BTreeSet<SpaceId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum TriggerKind {
    ViewOnce,
    AfterNReads,
    AtTime,
    AfterDuration,
    AfterAck,
    OnOperationalClose,
    OnDisputeClose,
    OnSpaceClose,
}
fn trigger_kind(trigger: BurnTrigger) -> TriggerKind {
    match trigger {
        BurnTrigger::ViewOnce => TriggerKind::ViewOnce,
        BurnTrigger::AfterNReads { .. } => TriggerKind::AfterNReads,
        BurnTrigger::AtTime { .. } => TriggerKind::AtTime,
        BurnTrigger::AfterDuration { .. } => TriggerKind::AfterDuration,
        BurnTrigger::AfterAck => TriggerKind::AfterAck,
        BurnTrigger::OnOperationalClose => TriggerKind::OnOperationalClose,
        BurnTrigger::OnDisputeClose => TriggerKind::OnDisputeClose,
        BurnTrigger::OnSpaceClose => TriggerKind::OnSpaceClose,
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionOptions {
    pub allowed_triggers: BTreeSet<TriggerKind>,
    pub compact_tombstones: bool,
    pub force_mls_update: bool,
    pub reporting: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreationOptions {
    pub name: String,
    pub policy: Option<TemplatePolicy>,
    pub confidentiality: rtk_types::Confidentiality,
    pub discoverability: rtk_types::Discoverability,
    pub retention: Option<RetentionClass>,
    /// The triggers for content from generation one (§8.2–§8.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_burn: Option<HeaderBurnClass>,
    pub group: GroupPolicy,
    pub witness_k: Option<u64>,
    pub kt_max_staleness: Option<DurationMs>,
    pub verified_within: Option<crate::VerifiedWithin>,
}
#[derive(Clone, Debug, Default)]
pub struct PolicyChange {
    /// Replace the eligible brokers of a space. An empty set clears the policy.
    pub successors: Option<BTreeSet<rtk_proto::BrokerId>>,
    /// Group administrators may choose a threshold above a bare majority.
    pub succession_quorum: Option<usize>,
    /// Irreversibly add the new time default to the already seen chat history.
    pub tighten_existing: bool,
    pub labels: Option<rtk_labels::labels::SpaceLabelPolicy>,
    pub policy: Option<TemplatePolicy>,
    pub confidentiality: Option<rtk_types::Confidentiality>,
    pub discoverability: Option<rtk_types::Discoverability>,
    pub retention: Option<RetentionClass>,
    pub group: Option<GroupPolicy>,
    pub retention_options: Option<RetentionOptions>,
    pub default_burn: Option<HeaderBurnClass>,
    pub auditor: Option<Option<PrincipalId>>,
    pub witness_k: Option<u64>,
    pub kt_max_staleness: Option<DurationMs>,
    pub verified_within: Option<crate::VerifiedWithin>,
    /// How many distinct named approvers an operation that needs approval requires (§6.9).
    pub approval_threshold: Option<usize>,
    /// Size-padding buckets (§5); an empty list takes the default ones.
    pub size_buckets: Option<Vec<u32>>,
    /// Who may write which register (§6.13): the complete table.
    pub register_writers: Option<BTreeMap<String, crate::RegisterWriters>>,
    /// The rights messages from linked platform accounts may carry (§17.6): the complete set.
    pub linked_ceiling: Option<BTreeSet<rtk_policy::Right>>,
    /// The auto-admit rule to set, with the label its author was shown for it (§13.2). It sets
    /// the join mode with it; any other join mode ends the rule.
    pub auto_admit: Option<(crate::AutoAdmitRule, rtk_types::ConfidentialityLabel)>,
    /// Directory card fields to change (§13.1).
    pub card: Option<crate::CardEdit>,
    /// Whoever makes a transparent space Listed was told that what is said in it from then on is
    /// public. Without it the change is refused.
    pub goes_public: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Change {
    base: Generation,
    policy: SpacePolicy,
    group: GroupPolicy,
    statement: Signed<space::PolicyStatement>,
}

/// The most registers one space restricts.
const MAX_RESTRICTED_REGISTERS: usize = 256;

/// Whether a space can be what `policy` and `group` say, for whoever makes, changes or is asked to
/// join it.
pub(crate) fn policy_shape(ctx: &Ctx<'_>, policy: &SpacePolicy, group: &GroupPolicy) -> Result<()> {
    // PC-13 also applies before a fork can request approval or a policy can be queued.
    rtk_mls::suite_of(group.profile)?;
    if policy.tightenings.iter().any(|r| !r.valid()) {
        return Err(Outcome::PolicyDenied.into());
    }
    if !group.required_proven.is_empty() {
        crate::withdrawal::require_usable(ctx.tx, &group.required_proven)?;
    }
    rtk_proto::check_unattested(&group.required_proven)?;
    policy
        .labels
        .validate()
        .map_err(|e| SdkError::from(rtk_types::HasOutcome::outcome(&e)))?;
    policy.policy.floor.check()?;
    policy.policy.leave_window()?;
    if policy.policy.swarm_budget.is_some_and(|claims| claims != 1) {
        return Err(SdkError::BudgetAmount);
    }
    crate::auto_admit::check_shape(policy)?;
    if let Some(plan) = &policy.succession {
        plan.validate(&space::admission_lock(group))
            .map_err(|e| SdkError::from(rtk_types::HasOutcome::outcome(&e)))?;
    }
    crate::transparent::check_agreement(policy, group)?;
    policy.policy.check_feed()?;
    // The policy says what newcomers and later members see, and the group does it (§7.3).
    if policy.kind == SpaceKind::Group
        && policy.policy.history_none != matches!(group.history, rtk_mls::HistoryPolicy::None)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    if policy.name.trim().is_empty()
        || policy.name.len() > 256
        || policy.name.chars().any(char::is_control)
    {
        return Err(Outcome::Malformed.into());
    }
    if !matches!(group.membership, rtk_mls::MembershipLock::Unlocked)
        && (policy.policy.discoverability != rtk_types::Discoverability::Private
            || policy.policy.confidentiality != rtk_types::Confidentiality::Sealed)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    rtk_types::defaults::Param::KtMaxStaleness.check(rtk_types::defaults::Value::Duration(
        policy.kt_max_staleness,
    ))?;
    policy.verified_within.check()?;
    if !policy.policy.valid_checkpoint_names() {
        return Err(Outcome::Malformed.into());
    }
    if !rtk_proto::SizeBucket::valid(policy.padding()) {
        return Err(Outcome::PolicyDenied.into());
    }
    policy.card.check()?;
    rtk_types::defaults::Param::KtWitnessK
        .check(rtk_types::defaults::Value::Count(policy.witness_k))?;
    if policy.register_writers.len() > MAX_RESTRICTED_REGISTERS
        || policy.register_writers.iter().any(|(register, writers)| {
            !crate::ops::is_register_name(register)
                || writers.roles.len() > crate::governance::MAX_ROLES
                || writers.principals.len() > crate::governance::MAX_HOLDERS
        })
    {
        return Err(Outcome::Malformed.into());
    }
    if policy
        .linked_ceiling
        .iter()
        .any(|right| !rtk_policy::LINKED_CEILING.contains(&right.as_str()))
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let envelope = policy.envelope()?;
    envelope.validate_audit_floor(policy.auditor)?;
    if let Some(options) = &policy.retention_options {
        let example = options.allowed_triggers.iter().map(|kind| match kind {
            TriggerKind::ViewOnce => BurnTrigger::ViewOnce,
            TriggerKind::AfterNReads => BurnTrigger::AfterNReads { n: 1 },
            TriggerKind::AtTime => BurnTrigger::AtTime {
                at: rtk_types::Timestamp::from_millis(0),
            },
            TriggerKind::AfterDuration => BurnTrigger::AfterDuration {
                after: DurationMs::ZERO,
            },
            TriggerKind::AfterAck => BurnTrigger::AfterAck,
            TriggerKind::OnOperationalClose => BurnTrigger::OnOperationalClose,
            TriggerKind::OnDisputeClose => BurnTrigger::OnDisputeClose,
            TriggerKind::OnSpaceClose => BurnTrigger::OnSpaceClose,
        });
        envelope.validate_allowed(&BurnClass::new(example))?;
    }
    Ok(())
}
/// Keep the disclosure across unrelated revisions. A new floor must describe
/// the actual transition from its signed predecessor, not an author's assertion.
fn lowered_from(
    now: &SpacePolicy,
    next: &SpacePolicy,
) -> Option<(rtk_types::ControllerSeparation, u8)> {
    let old = &now.policy.floor;
    let new = &next.policy.floor;
    if old.max_separation == new.max_separation
        && old.min_controller_keys == new.min_controller_keys
    {
        now.lowered_from
    } else {
        (!new.is_at_least(old)).then_some((old.max_separation, old.min_controller_keys))
    }
}

/// Only groups label a lowered separation floor (§25 F1). Policy shape still
/// requires every covered right and two keys. Product checks are independent.
fn check_policy_change(now: &SpacePolicy, next: &SpacePolicy) -> Result<()> {
    if now.policy.single_thread != next.policy.single_thread
        || next.lowered_from != lowered_from(now, next)
        || (now.kind != SpaceKind::Group && next.lowered_from.is_some())
    {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(())
}
fn administers(policy: &SpacePolicy, principal: PrincipalId, at: rtk_types::Timestamp) -> bool {
    policy.holds_at(principal, "space:admin", at)
        || (policy.kind == SpaceKind::Solo && policy.creator == principal)
}
fn require_admin(ctx: &Ctx<'_>, record: &SpaceRecord) -> Result<()> {
    space::require_sendable(record)?;
    if !administers(&record.policy, ctx.principal()?, ctx.now) {
        return Err(Outcome::PolicyDenied.into());
    }
    crate::succession::require_ready(ctx, record.space)
}
/// The join mode of a space being listed without one being chosen: request-to-join (§13.2),
/// where the space so far only took invitations.
fn listed_join_mode(current: rtk_proto::JoinMode) -> rtk_proto::JoinMode {
    match current {
        rtk_proto::JoinMode::InviteOnly => rtk_policy::listed_space_join_mode(),
        chosen => chosen,
    }
}

/// Whether `author` may change the space from `record` to `next`. Every step into or out of
/// Listed, and every edit of a listed card, takes `list` (§13.9). A change of that and nothing
/// else takes no more. A direct space's creator may name its eligible successors.
/// Other changes take administration of the space.
fn require_author(
    record: &SpaceRecord,
    next: &SpacePolicy,
    group: &GroupPolicy,
    author: PrincipalId,
    at: rtk_types::Timestamp,
) -> Result<()> {
    use rtk_types::Discoverability::{Listed, Unlisted};
    let current = &record.policy;
    let (from, to) = (current.policy.discoverability, next.policy.discoverability);
    let listing = (to == Listed) != (from == Listed) || (to == Listed && next.card != current.card);
    if listing && !current.holds_at(author, "list", at) {
        return Err(Outcome::PolicyDenied.into());
    }
    if administers(current, author, at) {
        return Ok(());
    }
    let mut expected = current.clone();
    expected.generation = next.generation;
    expected.policy.discoverability = to;
    expected.card = next.card.clone();
    // Neither principal has general administrative rights in a direct space.
    // Its creator can publish the eligible list. Both still have to sign a move.
    if current.creator == author
        && matches!(current.kind, SpaceKind::Direct { .. })
        && next.succession != current.succession
        && *group == record.group
    {
        let mut named = current.clone();
        named.generation = next.generation;
        named.succession.clone_from(&next.succession);
        if named == *next {
            return Ok(());
        }
    }
    let step = to == Listed || (from, to) == (Listed, Unlisted);
    if listing && step && *group == record.group && *next == expected {
        return Ok(());
    }
    Err(Outcome::PolicyDenied.into())
}
fn pending_key(space: SpaceId, device: DeviceId) -> Vec<u8> {
    [space.as_bytes().as_slice(), device.as_bytes()].concat()
}

/// Apply C1 before validating a newly selected default or set of allowed triggers.
fn apply_burn_ceiling(ctx: &Ctx<'_>, policy: &mut SpacePolicy) -> Result<()> {
    // Validate allowed triggers against the ceiling this policy will carry (§8.3).
    if policy.retention_ceiling.is_none()
        && (!policy.default_burn.triggers.triggers().is_empty()
            || policy
                .retention_options
                .as_ref()
                .is_some_and(|options| !options.allowed_triggers.is_empty()))
    {
        policy.retention_ceiling = Some(rtk_retention::policy::default_ceiling(
            policy.retention_floor,
            ctx.operational()?.burn_ceiling,
        )?);
    }
    Ok(())
}

fn plan_named(
    ctx: &mut Ctx<'_>,
    template: TemplateDocument,
    kind: SpaceKind,
    options: CreationOptions,
) -> Result<space::ProposedSpace> {
    let explicit = options.policy.is_some();
    if let Some(asked) = &options.policy {
        // The axes would quietly take the feed out again.
        asked.check_feed()?;
    }
    let mut policy = options.policy.unwrap_or_else(|| template.policy.clone());
    policy.set_axes(options.confidentiality, options.discoverability);
    if !explicit && options.discoverability == rtk_types::Discoverability::Listed {
        policy.join_mode = listed_join_mode(policy.join_mode);
    }
    policy.history_none = matches!(options.group.history, rtk_mls::HistoryPolicy::None);
    let auditor = policy
        .incident_auditor
        .then(|| ctx.principal())
        .transpose()?;
    let mut planned = space::plan_edited_space(ctx, template, kind, auditor, Some(policy))?;
    planned.policy.name = options.name;
    if let Some(retention) = options.retention {
        planned.policy.retention_floor = retention.floor();
        planned.policy.retention_ceiling = retention.ceiling();
    }
    if let Some(default) = options.default_burn {
        planned.policy.default_burn = default;
    }
    planned.group.external_rejoin = options.group.external_rejoin;
    planned.group.profile = options.group.profile;
    planned.group.history = options.group.history;
    planned.group.required.extend(options.group.required);
    planned
        .group
        .required_proven
        .extend(options.group.required_proven);
    if !options.group.witness_keys.is_empty() {
        planned.group.witness_keys = options.group.witness_keys;
    }
    if let Some(k) = options.witness_k {
        planned.policy.witness_k = k;
    }
    if let Some(age) = options.kt_max_staleness {
        planned.policy.kt_max_staleness = age;
    }
    if let Some(within) = options.verified_within {
        planned.policy.verified_within = within;
    }
    apply_burn_ceiling(ctx, &mut planned.policy)?;
    planned
        .policy
        .envelope()?
        .validate_default(&planned.policy.default_burn, ctx.now)?;
    policy_shape(ctx, &planned.policy, &planned.group)?;
    space::require_creator_floor(ctx, &planned.policy)?;
    planned.statement = Signed::sign(
        space::PolicyStatement {
            generation: Generation(1),
            space: planned.space,
            creator_device: ctx.inner.device,
            digest: space::policy_digest(&planned.policy)?,
        },
        ctx.inner.keys().signing(),
    )?;
    Ok(planned)
}
pub(crate) fn create_named(
    ctx: &mut Ctx<'_>,
    template: TemplateDocument,
    kind: SpaceKind,
    options: CreationOptions,
    pending: bool,
) -> Result<SpaceId> {
    let planned = plan_named(ctx, template, kind, options)?;
    let space = space::materialize(ctx, planned)?;
    if pending {
        let mut record = space::load(ctx.tx, space)?;
        record.state = crate::SpaceState::PendingPublication;
        space::store(ctx.tx, &record)?;
    }
    Ok(space)
}

impl Endpoint {
    /// Plan exactly what creation would apply without materializing a group (§6.15).
    pub async fn preview_named_space(
        &self,
        template: TemplateDocument,
        kind: SpaceKind,
        options: CreationOptions,
    ) -> Result<(CreationOptions, rtk_types::ConfidentialityLabel)> {
        self.inspect(move |ctx| {
            let planned = plan_named(ctx, template, kind, options)?;
            let creator = ctx.identity()?.certificate.statement.clone();
            crate::withdrawal::require_mandatory(ctx.tx)?;
            crate::withdrawal::require_usable(ctx.tx, &planned.group.required)?;
            crate::endpoint::with_mls_read(ctx, |_, validation| {
                Group::check_creation(&creator, &planned.group, validation)?;
                Ok(())
            })?;
            let earned_label = space::earned_label(
                ctx,
                planned.space,
                &planned.policy,
                &planned.group,
                &[creator],
                0,
            )?
            .label;
            let policy = planned.policy;
            let retention = RetentionClass::new(policy.retention_floor, policy.retention_ceiling)
                .ok_or(Outcome::PolicyDenied)?;
            Ok((
                CreationOptions {
                    name: policy.name,
                    confidentiality: policy.policy.confidentiality,
                    discoverability: policy.policy.discoverability,
                    policy: Some(policy.policy),
                    default_burn: (!policy.default_burn.triggers.is_none())
                        .then_some(policy.default_burn),
                    retention: Some(retention),
                    group: planned.group,
                    witness_k: Some(policy.witness_k),
                    kt_max_staleness: Some(policy.kt_max_staleness),
                    verified_within: Some(policy.verified_within),
                },
                earned_label,
            ))
        })
        .await
    }

    pub async fn check_space_administration(&self, space: SpaceId) -> Result<()> {
        self.run(move |ctx| require_admin(ctx, &space::load(ctx.tx, space)?))
            .await
    }
    pub async fn prepare_outgoing_invitation(
        &self,
        invitation: Signed<crate::Invitation>,
    ) -> Result<rtk_proto::Proposal> {
        self.run(move |ctx| {
            if invitation.statement.inviter != ctx.principal()? {
                return Err(Outcome::PolicyDenied.into());
            }
            invitation.verify(&ctx.inner.keys().verifying_key())?;
            let proposal = crate::ceremony::proposal(
                invitation.statement.invitee,
                &crate::TypedDecision::OutgoingInvitation {
                    invitation: Box::new(invitation),
                },
                ctx.now,
                ctx.now.saturating_add(ctx.operational()?.airlock_window),
            )?;
            crate::ceremony::keep(ctx.tx, &proposal)?;
            Ok(proposal)
        })
        .await
    }
    /// Forks that do not weaken confidentiality, discoverability, retention or a locked
    /// audience execute immediately. Declassification requires authority and a separated
    /// approval (§6.6, §6.9).
    /// Attachment-bearing seed drafts remain held until the destination is published and
    /// [`complete_held_files`](Self::complete_held_files) finishes their uploads.
    pub async fn fork_space(
        &self,
        sources: Vec<rtk_types::MessageRef>,
        template: TemplateDocument,
        options: CreationOptions,
        pending_publication: bool,
    ) -> Result<SpaceId> {
        let planned = self
            .run(move |ctx| plan_named(ctx, template, SpaceKind::Group, options))
            .await?;
        self.change_disclosing(move |ctx| {
            if sources.is_empty() || sources.len() > 64 {
                return Err(Outcome::Malformed.into());
            }
            let certificate = ctx.identity()?.certificate.statement.clone();
            let destination_label = space::earned_label(
                ctx,
                planned.space,
                &planned.policy,
                &planned.group,
                &[certificate],
                0,
            )?
            .label;
            let audience = BTreeSet::from([ctx.principal()?]);
            let mut weaker = false;
            for source in &sources {
                let record = space::load(ctx.tx, source.space)?;
                space::require_sendable(&record)?;
                if !record.policy.holds_at(ctx.principal()?, "project", ctx.now) {
                    return Err(Outcome::PolicyDenied.into());
                }
                let source_weaker = crate::derivation::requires_declassification(
                    ctx,
                    &[*source],
                    &planned.policy,
                    planned.space,
                    destination_label,
                    &audience,
                )?;
                crate::derivation::export_floor(ctx, &record, true, source_weaker)?;
                if source_weaker {
                    weaker = true;
                    if !record
                        .policy
                        .holds_at(ctx.principal()?, "declassify", ctx.now)
                    {
                        return Err(Outcome::PolicyDenied.into());
                    }
                    crate::identity_journal::require_high_risk(ctx)?;
                }
                crate::dispatch::retention_gate(ctx, *source)?.map_err(SdkError::Outcome)?;
            }
            if weaker {
                let proposal = crate::ceremony::proposal(
                    ctx.principal()?,
                    &crate::TypedDecision::SpaceFork {
                        sources,
                        destination: planned.space,
                        policy: Box::new(planned.policy.clone()),
                        group: planned.group.clone(),
                    },
                    ctx.now,
                    ctx.now.saturating_add(DurationMs::from_days(1)),
                )?;
                crate::ceremony::keep(ctx.tx, &proposal)?;
                ctx.tx
                    .put("prepared-space-fork", proposal.id.as_bytes(), &planned)?;
                ctx.tx.put(
                    "prepared-fork-publication",
                    proposal.id.as_bytes(),
                    &pending_publication,
                )?;
                return Ok(Err(proposal.id));
            }
            let destination = space::materialize(ctx, planned)?;
            crate::derivation::seed_fork(ctx, sources, destination)?;
            if pending_publication {
                let mut record = space::load(ctx.tx, destination)?;
                record.state = crate::SpaceState::PendingPublication;
                space::store(ctx.tx, &record)?;
            }
            Ok(Ok(destination))
        })
        .await?
        .map_err(SdkError::CeremonyRequired)
    }
    /// Apply caller choices to a verified template before the first MLS group exists. The
    /// release document stays unchanged; the creator signs the resulting policy.
    pub async fn create_named_space(
        &self,
        template: TemplateDocument,
        kind: SpaceKind,
        options: CreationOptions,
    ) -> Result<SpaceId> {
        self.run_changed(move |ctx| create_named(ctx, template, kind, options, false))
            .await
    }
    /// Hold the group out of the session's resume set until its broker creation is acknowledged.
    pub async fn create_pending_named_space(
        &self,
        template: TemplateDocument,
        kind: SpaceKind,
        options: CreationOptions,
    ) -> Result<SpaceId> {
        self.run(move |ctx| create_named(ctx, template, kind, options, true))
            .await
    }
    pub(crate) async fn activate_published_space(&self, space: SpaceId) -> Result<()> {
        self.run_changed(move |ctx| {
            let mut record = space::load(ctx.tx, space)?;
            if record.state == crate::SpaceState::PendingPublication {
                if let Some(plan) = &record.policy.recovery {
                    crate::contradiction::require_consistent_broker(ctx, plan.source)?;
                }
                if record.policy.creator != ctx.principal()? {
                    return Err(Outcome::PolicyDenied.into());
                }
                record.state = crate::SpaceState::Active;
                space::store(ctx.tx, &record)?;
            }
            crate::native_broker::published(ctx.tx, space)
        })
        .await
    }

    /// Full currently applied group policy; changes preserve its immutable membership lock.
    pub async fn managed_group_policy(&self, space: SpaceId) -> Result<GroupPolicy> {
        self.run(move |ctx| Ok(space::load(ctx.tx, space)?.group))
            .await
    }
    pub async fn managed_policy(&self, space: SpaceId) -> Result<SpacePolicy> {
        self.run(move |ctx| Ok(space::load(ctx.tx, space)?.policy))
            .await
    }

    /// Whether `change` would make public what is said in `space` from then on.
    pub async fn goes_public(&self, space: SpaceId, change: &PolicyChange) -> Result<bool> {
        let listed = change
            .discoverability
            .or(change.policy.as_ref().map(|policy| policy.discoverability))
            == Some(rtk_types::Discoverability::Listed);
        self.run(move |ctx| {
            let policy = space::load(ctx.tx, space)?.policy;
            Ok(listed
                && policy.policy.confidentiality == rtk_types::Confidentiality::Transparent
                && !crate::transparent::is_public(&policy))
        })
        .await
    }

    /// Queue a complete signed policy revision. CAS and administration are checked at both
    /// queue and sequence time. A changed GroupContext is applied only with its MLS commit.
    pub async fn change_space_policy(
        &self,
        space: SpaceId,
        base: Generation,
        options: PolicyChange,
    ) -> Result<(OutboxId, Generation)> {
        self.run_changed(move |ctx| {
            if options
                .successors
                .as_ref()
                .is_some_and(|ids| !ids.is_empty())
            {
                crate::succession::require_naming(ctx.tx, space)?;
            }
            let mut record = space::load(ctx.tx, space)?;
            space::require_sendable(&record)?;
            crate::succession::require_ready(ctx, space)?;
            let me = ctx.principal()?;
            if record.policy.generation != base {
                return Err(Outcome::PolicyInputStale.into());
            }
            // A change of this device's own that is on its way moves the generation this one is made on.
            if record.pending_commit.is_some()
                || crate::outbox::generation_in_flight(ctx.tx, space)?
            {
                return Err(Outcome::CasConflict.into());
            }
            let mut next = record.policy.clone();
            next.generation = base
                .next()
                .ok_or(SdkError::Outcome(Outcome::PolicyDenied))?;
            if options.succession_quorum.is_some()
                && (next.kind != SpaceKind::Group
                    || options.successors.as_ref().is_none_or(BTreeSet::is_empty))
            {
                return Err(Outcome::PolicyDenied.into());
            }
            if let Some(brokers) = options.successors {
                let group = if !brokers.is_empty() && next.kind == SpaceKind::Group {
                    let principals = crate::succession::administrators(ctx, &record, ctx.now)?;
                    let required = options
                        .succession_quorum
                        .unwrap_or(principals.len() / 2 + 1);
                    Some(rtk_broker::succession::AdministratorVote {
                        principals,
                        required,
                    })
                } else {
                    None
                };
                next.succession = (!brokers.is_empty()).then_some(rtk_broker::succession::Plan {
                    origin: crate::sequencer::key(ctx, space)?,
                    brokers,
                    group,
                    pair: None,
                });
            }
            if let Some(buckets) = options.size_buckets {
                next.buckets = buckets;
            }
            let explicit = options.policy.is_some();
            if let Some(labels) = options.labels {
                next.labels = labels;
            }
            if let Some(policy) = options.policy {
                policy.check_feed()?;
                next.policy = policy;
            }
            next.policy.set_axes(
                options
                    .confidentiality
                    .unwrap_or(next.policy.confidentiality),
                options
                    .discoverability
                    .unwrap_or(next.policy.discoverability),
            );
            if crate::transparent::is_public(&next)
                && !crate::transparent::is_public(&record.policy)
                && !options.goes_public
            {
                return Err(Outcome::PolicyDenied.into());
            }
            if let Some(value) = options.retention {
                next.retention_floor = value.floor();
                next.retention_ceiling = value.ceiling();
            }
            if let Some(value) = options.retention_options {
                next.retention_options = Some(value);
            }
            if options.tighten_existing {
                let class = options.default_burn.as_ref().ok_or(Outcome::PolicyDenied)?;
                let [trigger] = class.triggers.triggers() else {
                    return Err(Outcome::PolicyDenied.into());
                };
                let rule = rtk_retention::policy::Tightening {
                    through: record.cursor,
                    trigger: *trigger,
                };
                if !rule.valid() {
                    return Err(Outcome::PolicyDenied.into());
                }
                next.tightenings.push(rule);
            }
            if let Some(value) = options.default_burn {
                next.default_burn = value;
            }
            if let Some(value) = options.auditor {
                next.auditor = value;
            }
            if let Some(value) = options.witness_k {
                next.witness_k = value;
            }
            if let Some(value) = options.kt_max_staleness {
                next.kt_max_staleness = value;
            }
            if let Some(value) = options.verified_within {
                next.verified_within = value;
            }
            if let Some(value) = options.approval_threshold {
                // At least one approver, and no more than the space can name.
                if value == 0 || value > next.rights.len() {
                    return Err(Outcome::PolicyDenied.into());
                }
                next.approval_threshold = value;
            }
            if let Some(value) = options.register_writers {
                // Judged here alone: members apply the table as it was sequenced.
                if value
                    .values()
                    .flat_map(|writers| &writers.roles)
                    .any(|role| !next.roles.contains_key(role))
                {
                    return Err(Outcome::NotFound.into());
                }
                next.register_writers = value;
            }
            if let Some(value) = options.linked_ceiling {
                next.linked_ceiling = value;
            }
            let lists = |policy: &TemplatePolicy| {
                policy.discoverability == rtk_types::Discoverability::Listed
            };
            // How people join is the administrators' to decide, not that of `list` alone.
            if !explicit
                && lists(&next.policy)
                && !lists(&record.policy.policy)
                && administers(&record.policy, me, ctx.now)
            {
                next.policy.join_mode = listed_join_mode(next.policy.join_mode);
            }
            if let Some(edit) = options.card {
                next.card.edit(edit)?;
            }
            let stated = options.auto_admit.as_ref().map(|(_, label)| *label);
            if let Some((rule, _)) = options.auto_admit {
                next.policy.join_mode = rtk_proto::JoinMode::AutoAdmit;
                next.auto_admit = Some(rule);
            } else if next.policy.join_mode != rtk_proto::JoinMode::AutoAdmit {
                next.auto_admit = None;
            }
            let mut group = options.group.unwrap_or_else(|| record.group.clone());
            // A policy edit replaces user requirements. Every space still needs its controls.
            group.required.insert(space::control_requirement()?);
            let mut before_hold = record.policy.clone();
            before_hold.generation = next.generation;
            before_hold.retention_floor = next.retention_floor;
            before_hold.retention_ceiling = next.retention_ceiling;
            let protective = next == before_hold
                && group == record.group
                && next.retention_floor >= record.policy.retention_floor
                && (next.retention_floor > record.policy.retention_floor
                    || match (next.retention_ceiling, record.policy.retention_ceiling) {
                        (Some(new), Some(old)) => new <= old,
                        (Some(_), None) | (None, None) => true,
                        _ => false,
                    });
            if !protective {
                crate::facts::require_fresh_in(ctx, space)?;
            }
            next.policy.history_none = matches!(group.history, rtk_mls::HistoryPolicy::None);
            if group.membership != record.group.membership {
                return Err(Outcome::PolicyDenied.into());
            }
            if next.policy.confidentiality != record.policy.policy.confidentiality {
                return Err(Outcome::PolicyDenied.into());
            }
            let principals: Vec<_> = next.rights.keys().copied().collect();
            for principal in principals {
                let rights = space::expected_rights(&next, principal);
                next.rights.insert(principal, rights);
            }
            apply_burn_ceiling(ctx, &mut next)?;
            next.lowered_from = lowered_from(&record.policy, &next);
            policy_shape(ctx, &next, &group)?;
            check_policy_change(&record.policy, &next)?;
            crate::auto_admit::choose(ctx, &record, &next, stated)?;
            next.envelope()?
                .validate_default(&next.default_burn, ctx.now)?;
            if next.retention_options.as_ref().is_some_and(|options| {
                next.default_burn
                    .triggers
                    .triggers()
                    .iter()
                    .any(|trigger| !options.allowed_triggers.contains(&trigger_kind(*trigger)))
            }) {
                return Err(Outcome::PolicyDenied.into());
            }
            rtk_retention::policy::RetentionDisclosure {
                envelope: next.envelope()?,
                auditor: next.auditor,
                compact_tombstones: next
                    .retention_options
                    .as_ref()
                    .is_some_and(|o| o.compact_tombstones),
                force_mls_update_after_burn: next
                    .retention_options
                    .as_ref()
                    .is_none_or(|o| o.force_mls_update),
                reporting_enabled: next
                    .retention_options
                    .as_ref()
                    .map_or(next.policy.community_reporting, |o| o.reporting),
            }
            .validate_content_audit(
                &space::roster(ctx, space)?
                    .iter()
                    .map(|c| c.principal)
                    .collect(),
            )?;
            require_author(&record, &next, &group, me, ctx.now)?;
            crate::withdrawal::require_usable(ctx.tx, &group.required)?;
            // Members keep their own record of who may do what (`keep_governance`).
            next.clear_governance();
            let statement = Signed::sign(
                space::PolicyStatement {
                    generation: next.generation,
                    space,
                    creator_device: ctx.inner.device,
                    digest: space::policy_digest(&next)?,
                },
                ctx.inner.keys().signing(),
            )?;
            let change = Change {
                base,
                policy: next,
                group: group.clone(),
                statement,
            };
            let body = rtk_codec::to_vec(&change)?;
            if body.len() > MAX_CHANGE {
                return Err(Outcome::Malformed.into());
            }
            let mut compose = Compose::new(
                space,
                record.main_thread,
                Payload::Control(ControlPayload::Domain {
                    name: CONTROL.into(),
                    body,
                }),
            );
            if let Some(raise) = raised_floor(&record.policy, &change.policy)? {
                compose.state_change = Some((raise, Generation(0)));
            }
            let carrier = crate::outbox::queue(ctx, compose)?;
            crate::outbox::note_change(ctx, space, carrier)?;
            let outbox = if group != record.group {
                crate::outbox::require_lasting(ctx, &record, "space:admin")?;
                crate::outbox::prepare_membership(ctx, space, Some(carrier))?;
                record = space::load(ctx.tx, space)?;
                let header = crate::outbox::commit_header(ctx, &mut record)?;
                let keys = ctx.inner.keys();
                let signer = keys.mls();
                let commit = with_mls(ctx, |p, v| {
                    Ok(Group::from_space(space).update_policy(p, signer, &header, &group, v)?)
                })?;
                let id = crate::outbox::queue_commit(
                    ctx,
                    space,
                    header,
                    commit,
                    space::CommitPurpose::Update,
                )?;
                crate::outbox::commit_rests_on(ctx, &record, id, Some("space:admin"), None)?;
                ctx.tx.put(
                    NATIVE_COMMIT,
                    &id.0,
                    &NativeCommit {
                        carrier: Some(carrier),
                    },
                )?;
                record.pending_commit = Some(id);
                space::store(ctx.tx, &record)?;
                id
            } else {
                carrier
            };
            Ok((outbox, change.policy.generation))
        })
        .await
    }

    pub async fn create_retained_thread(
        &self,
        space: SpaceId,
        title: String,
        retention: Option<RetentionClass>,
    ) -> Result<ThreadId> {
        self.create_thread_with_policy(space, title, retention, None)
            .await
    }

    /// Create a thread with its own envelope and optional replacement default (§8.2).
    pub async fn create_thread_with_policy(
        &self,
        space: SpaceId,
        title: String,
        retention: Option<RetentionClass>,
        default_burn: Option<HeaderBurnClass>,
    ) -> Result<ThreadId> {
        self.run_changed(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            space::require_sendable(&record)?;
            if !record.policy.holds_at(ctx.principal()?, "send", ctx.now)
                || !record.policy.holds_at(ctx.principal()?, "read", ctx.now)
            {
                return Err(Outcome::PolicyDenied.into());
            }
            if title.trim().is_empty() || title.len() > 4096 {
                return Err(Outcome::Malformed.into());
            }
            if let Some(value) = retention {
                check_thread_retention(&record.policy, value)?;
            }
            let thread = ThreadId::from_bytes(ctx.random());
            let announcement = space::ThreadAnnouncement {
                thread,
                title,
                default_burn,
            };
            ctx.tx.put(
                crate::store::kind::THREAD,
                &space::thread_key(space, thread),
                &announcement,
            )?;
            if let Some(retention) = retention {
                ctx.tx.put(
                    THREAD_RETENTION,
                    &space::thread_key(space, thread),
                    &retention,
                )?;
            }
            record_default(ctx, &record, &announcement, retention)?;
            let (name, body) = match retention {
                Some(retention) => (
                    space::RETAINED_THREAD_CONTROL,
                    rtk_codec::to_vec(&space::RetainedThreadAnnouncement {
                        announcement,
                        retention,
                    })?,
                ),
                None => (space::THREAD_CONTROL, rtk_codec::to_vec(&announcement)?),
            };
            crate::outbox::queue(
                ctx,
                Compose::new(
                    space,
                    record.main_thread,
                    Payload::Control(ControlPayload::Domain {
                        name: name.into(),
                        body,
                    }),
                ),
            )?;
            Ok(thread)
        })
        .await
    }
    pub async fn managed_member_devices(
        &self,
        space: SpaceId,
        principal: PrincipalId,
        removing: bool,
    ) -> Result<Vec<DeviceId>> {
        self.run(move |ctx| {
            let devices = managed_devices(ctx, space, principal, removing)?;
            if devices.is_empty() {
                return Err(Outcome::NotFound.into());
            }
            Ok(devices)
        })
        .await
    }
    /// Synchronize the broker generation after the sealed policy/MLS commit is accepted.
    ///
    /// A shared deadline of 15 seconds covers acknowledgment and readiness for subsequent writes.
    pub async fn publish_managed_policy(
        &self,
        client: &crate::BrokerClient,
        space: SpaceId,
    ) -> Result<()> {
        let budget = std::time::Duration::from_secs(15);
        tokio::time::timeout(budget, async {
            match self.publish_revision(client, space, budget).await {
                // Another publisher may win between reading and writing. Compare
                // again at the new fence before reporting an uncertain result.
                Err(SdkError::Outcome(Outcome::PolicyInputStale)) => {
                    self.publish_revision(client, space, budget).await
                }
                result => result,
            }
        })
        .await
        .map_err(|_| SdkError::Outcome(Outcome::TimedOut))?
    }

    async fn publish_revision(
        &self,
        client: &crate::BrokerClient,
        space: SpaceId,
        budget: std::time::Duration,
    ) -> Result<()> {
        let claim = self
            .run(move |ctx| floor_to_compare(ctx, &space::load(ctx.tx, space)?))
            .await?;
        let snapshot: rtk_broker::retention_policy::Current = client
            .request(&rtk_broker::retention_policy::Read { space }, budget)
            .await?;
        if snapshot.space != space {
            return Err(Outcome::PolicyInputStale.into());
        }
        snapshot
            .policy
            .validate(space)
            .map_err(|_| SdkError::from(Outcome::Malformed))?;
        self.await_policy_notice(space, snapshot.policy.generation)
            .await?;
        let prepared = self
            .run(move |ctx| {
                crate::contradiction::require_whole(ctx.tx, space)?;
                let record = space::load(ctx.tx, space)?;
                let revision = record.policy_statement.statement.generation;
                let stored = snapshot.policy;
                // A readmission can supply the fence without its policy notice.
                // Never replace an authenticated policy at the same generation.
                if stored.generation != space::header_generation(ctx.tx, &record)?
                    || ctx
                        .tx
                        .get::<rtk_broker::SpacePolicy>(
                            crate::join::BROKER_POLICY,
                            space.as_bytes(),
                        )?
                        .is_some_and(|old| old.generation == stored.generation && old != stored)
                {
                    return Err(Outcome::PolicyInputStale.into());
                }
                let retention = record.policy.envelope()?.retention;
                // A listing change must preserve the broker's role assignments and budget slices.
                let mut policy = stored.clone();
                policy.tightenings.clone_from(&record.policy.tightenings);
                policy.visibility = record.policy.policy.discoverability;
                policy.confidentiality = record.policy.policy.confidentiality;
                policy.webhooks = record.policy.policy.webhooks_allowed;
                policy.succession = record.policy.succession.clone();
                let mut policy = crate::local_broker::project_rights(ctx, &record, &policy)?;
                crate::custody_evidence::anchor(ctx, &record, &mut policy)?;
                crate::join::apply_listing(ctx, &record, Some(&stored), &mut policy)?;
                if snapshot.retention == Some(retention) && stored == policy {
                    ctx.tx.put(SETTLED, space.as_bytes(), &revision)?;
                    floor_compared(ctx.tx, space, claim)?;
                    return Ok(None);
                }
                // The broker fences on its own generation, which a listing or floor change
                // advances without a sealed policy revision: publish its successor.
                policy.generation = stored.generation.next().ok_or(Outcome::PolicyDenied)?;
                Ok(Some((policy, retention, revision, record.cursor)))
            })
            .await?;
        let Some((policy, retention, change, through)) = prepared else {
            return Ok(());
        };
        let generation = policy.generation;
        let frame = client
            .domain_request(
                rtk_proto::caps::SIGNATURE_BINDING
                    .parse()
                    .map_err(|_| SdkError::Outcome(Outcome::Malformed))?,
                "retention.policy".into(),
                rtk_broker::retention_policy::Change {
                    policy: rtk_broker::wire::PolicyChange { space, policy },
                    retention,
                    through: Some(through),
                },
            )
            .await?;
        let _: rtk_broker::wire::AuthorityAck = frame.open()?;
        self.settle_publication(space, change, claim).await?;
        self.await_policy_notice(space, generation).await
    }

    // A broker read or acknowledgment alone cannot advance the local write fence.
    async fn await_policy_notice(&self, space: SpaceId, generation: Generation) -> Result<()> {
        let mut changes = self.changes();
        loop {
            let observed = self
                .run(move |ctx| {
                    let record = space::load(ctx.tx, space)?;
                    space::header_generation(ctx.tx, &record)
                })
                .await?;
            if observed >= generation {
                return Ok(());
            }
            changes
                .changed()
                .await
                .map_err(|_| SdkError::Outcome(Outcome::TargetUnavailable))?;
        }
    }
    /// Publish applied revisions (§6.1, §8.3) even when another device wrote
    /// them. Wait until caught up, so a later decision takes precedence. A
    /// queued or refused proposal never replaces a sequenced revision.
    /// Returns how many publications still await a retry on this device.
    pub async fn publish_finished_changes(&self, client: &crate::BrokerClient) -> Result<usize> {
        let mut changes = self
            .run(|ctx| {
                let mut changes = Vec::new();
                let me = ctx.principal()?;
                for record in space::all(ctx.tx)? {
                    let space = record.space;
                    let revision = record.policy_statement.statement.generation;
                    let claim = floor_to_compare(ctx, &record)?;
                    // Creation publishes the initial policy separately.
                    if !record.is_operational()
                        || claim.is_none()
                            && (revision == Generation(1)
                                || ctx.tx.get::<Generation>(SETTLED, space.as_bytes())?
                                    == Some(revision))
                    {
                        continue;
                    }
                    if !administers(&record.policy, me, ctx.now)
                        && !record.policy.holds_at(me, "list", ctx.now)
                    {
                        continue;
                    }
                    changes.push((space, revision, claim));
                }
                Ok(changes)
            })
            .await?;
        let made = changes.len();
        changes.retain(|(space, ..)| self.inner.read_to_end.contains(space, None));
        let mut left = made - changes.len();
        for (space, change, claim) in changes {
            let Err(error) = self.publish_managed_policy(client, space).await else {
                continue;
            };
            let outcome = rtk_types::HasOutcome::outcome(&error);
            let refused = publication_refused(&outcome);
            note!(
                Warn,
                Step::Outbox,
                "the broker was not given a changed space policy",
                space,
                outcome,
                refused
            );
            match refused {
                true => self.settle_publication(space, change, claim).await?,
                false => left += 1,
            }
        }
        Ok(left)
    }
    /// An answer for an older snapshot cannot settle a newer revision.
    async fn settle_publication(
        &self,
        space: SpaceId,
        change: Generation,
        claim: Option<Seq>,
    ) -> Result<()> {
        self.run(move |ctx| {
            floor_compared(ctx.tx, space, claim)?;
            if let Some(record) = space::find(ctx.tx, space)?
                && record.policy_statement.statement.generation == change
            {
                ctx.tx.put(SETTLED, space.as_bytes(), &change)?;
            }
            Ok(())
        })
        .await
    }
}

/// Whether the broker answers `outcome` for good when it is given a changed space policy: this device
/// does not give it that policy again.
pub fn publication_refused(outcome: &Outcome) -> bool {
    matches!(
        outcome,
        Outcome::PolicyDenied
            | Outcome::NotAdmitted
            | Outcome::NotFound
            | Outcome::BudgetDenied
            | Outcome::Malformed
    )
}

fn check_thread_retention(policy: &SpacePolicy, retention: RetentionClass) -> Result<()> {
    if retention.floor() < policy.retention_floor
        || policy
            .retention_ceiling
            .is_some_and(|ceiling| retention.ceiling().is_none_or(|value| value > ceiling))
    {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(())
}
pub(crate) fn default_burn(
    tx: &crate::store::Tx<'_>,
    record: &SpaceRecord,
    thread: ThreadId,
) -> Result<HeaderBurnClass> {
    Ok(tx
        .get(THREAD_BURN, &space::thread_key(record.space, thread))?
        .unwrap_or_else(|| record.policy.default_burn.clone()))
}

// Keep the policy when the announcement's title burns, just like the thread envelope.
fn record_default(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    announcement: &space::ThreadAnnouncement,
    retention: Option<RetentionClass>,
) -> Result<()> {
    let Some(class) = &announcement.default_burn else {
        return Ok(());
    };
    let key = space::thread_key(record.space, announcement.thread);
    if announcement.thread == record.main_thread
        || ctx.tx.exists(crate::store::kind::THREAD_ORIGIN, &key)?
    {
        return Err(Outcome::PolicyDenied.into());
    }
    check_send(record, class)?;
    let mut envelope = thread_envelope(ctx.tx, record, announcement.thread)?;
    if let Some(retention) = retention {
        envelope.retention = retention;
    }
    envelope.validate_default(class, ctx.now)?;
    ctx.tx.put(THREAD_BURN, &key, class)
}

/// What a thread has in place of the space's defaults. Whoever comes in later writes under it too,
/// and learns the title only if somebody shares the announcement (§7.3, §8.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ThreadRules {
    thread: ThreadId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    default_burn: Option<HeaderBurnClass>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retention: Option<RetentionClass>,
}

pub(crate) fn thread_rules(tx: &crate::store::Tx<'_>, space: SpaceId) -> Result<Vec<ThreadRules>> {
    let mut rules = BTreeMap::<ThreadId, (Option<HeaderBurnClass>, Option<RetentionClass>)>::new();
    let of = |key: &[u8]| {
        let thread = key.get(space.as_bytes().len()..).unwrap_or_default();
        let thread = thread.try_into().map(ThreadId::from_bytes);
        thread.map_err(|_| crate::store::corrupt("thread rules"))
    };
    for (key, class) in tx.scan::<HeaderBurnClass>(THREAD_BURN, space.as_bytes())? {
        rules.entry(of(&key)?).or_default().0 = Some(class);
    }
    for (key, class) in tx.scan::<RetentionClass>(THREAD_RETENTION, space.as_bytes())? {
        rules.entry(of(&key)?).or_default().1 = Some(class);
    }
    Ok(rules
        .into_iter()
        .map(|(thread, (default_burn, retention))| ThreadRules {
            thread,
            default_burn,
            retention,
        })
        .collect())
}

pub(crate) fn install_thread_rules(
    tx: &crate::store::Tx<'_>,
    space: SpaceId,
    rules: &[ThreadRules],
) -> Result<()> {
    for rules in rules {
        let key = space::thread_key(space, rules.thread);
        if let Some(class) = &rules.default_burn {
            tx.put(THREAD_BURN, &key, class)?;
        }
        if let Some(class) = &rules.retention {
            tx.put(THREAD_RETENTION, &key, class)?;
        }
    }
    Ok(())
}

pub(crate) fn thread_envelope(
    tx: &crate::store::Tx<'_>,
    record: &SpaceRecord,
    thread: ThreadId,
) -> Result<rtk_retention::policy::Envelope> {
    in_thread(tx, record.space, record.policy.envelope()?, thread)
}

/// What the rules `envelope` of `space` are in `thread`.
fn in_thread(
    tx: &crate::store::Tx<'_>,
    space: SpaceId,
    mut envelope: rtk_retention::policy::Envelope,
    thread: ThreadId,
) -> Result<rtk_retention::policy::Envelope> {
    if let Some(retention) =
        tx.get::<RetentionClass>(THREAD_RETENTION, &space::thread_key(space, thread))?
    {
        envelope.retention = rtk_retention::policy::live_retention(envelope.retention, retention);
    }
    Ok(envelope)
}

/// A sent object's stricter class stays anchored to its own sequencing timestamp. Later
/// legal holds are resolved by the same retention rule used at the broker (§8.2–§8.3).
pub(crate) fn message_envelope(
    tx: &crate::store::Tx<'_>,
    record: &SpaceRecord,
    header: &rtk_proto::PublicHeader,
) -> Result<rtk_retention::policy::Envelope> {
    envelope_under(tx, record.policy.envelope()?, header)
}

/// [`message_envelope`] under the rules `envelope` of the message's space.
pub(crate) fn envelope_under(
    tx: &crate::store::Tx<'_>,
    envelope: rtk_retention::policy::Envelope,
    header: &rtk_proto::PublicHeader,
) -> Result<rtk_retention::policy::Envelope> {
    // A control has the ceiling of its thread in its header, unless all have to read it: then it names
    // none and lasts as long as the space lets ([`crate::state_control::lasts`]).
    let mut envelope = match header.kind {
        rtk_types::Kind::Control => envelope,
        _ => in_thread(tx, header.space, envelope, header.thread)?,
    };
    envelope.retention =
        rtk_retention::policy::live_retention(envelope.retention, header.retention_class);
    Ok(envelope)
}

/// What `held` passes on to whatever is made of it: how long it lives now, which its header alone does
/// not say (§6.6, §8.8).
pub(crate) fn source_class(
    tx: &crate::store::Tx<'_>,
    record: &SpaceRecord,
    held: &crate::receive::MessageRecord,
) -> Result<rtk_retention::derivatives::SourceClass> {
    let header = &held.header.statement;
    Ok(rtk_retention::derivatives::SourceClass {
        source: held.reference(),
        sequenced_at: held.annotation.statement.delivered_at,
        burn: rtk_retention::policy::timed_class(
            &record.policy.tightenings,
            held.reference().seq,
            header,
        ),
        retention: message_envelope(tx, record, header)?.retention,
    })
}

pub(crate) fn apply_thread(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    sender: PrincipalId,
    name: &str,
    body: &[u8],
    message: rtk_types::MessageRef,
    history_only: bool,
) -> Result<()> {
    let (announcement, retention) = space::decode_retained_thread(name, body)?;
    if announcement.title.len() > 4096 {
        return Err(Outcome::Malformed.into());
    }
    if !history_only {
        if !record.policy.holds_at(sender, "send", ctx.now)
            || !record.policy.holds_at(sender, "read", ctx.now)
        {
            return Err(Outcome::PolicyDenied.into());
        }
        if let Some(retention) = retention {
            check_thread_retention(&record.policy, retention)?;
            let key = space::thread_key(record.space, announcement.thread);
            if let Some(previous) = ctx.tx.get::<RetentionClass>(THREAD_RETENTION, &key)?
                && previous != retention
            {
                return Err(Outcome::PolicyDenied.into());
            }
        }
        record_default(ctx, record, &announcement, retention)?;
        if let Some(retention) = retention {
            ctx.tx.put(
                THREAD_RETENTION,
                &space::thread_key(record.space, announcement.thread),
                &retention,
            )?;
        }
    }
    space::record_thread(
        ctx.tx,
        record.space,
        &rtk_codec::to_vec(&announcement)?,
        message,
    )
}

/// Take a thread's title and its own retention from `copy`, in which a member shared the
/// announcement `original` (§7.3). A thread that has a title here keeps both.
pub(crate) fn record_shared_thread(
    tx: &crate::store::Tx<'_>,
    space: SpaceId,
    (announcement, retention): &(space::ThreadAnnouncement, Option<RetentionClass>),
    original: rtk_types::MessageRef,
    copy: rtk_types::MessageRef,
) -> Result<()> {
    if space::load(tx, space)?.policy.policy.single_thread {
        return Err(Outcome::PolicyDenied.into());
    }
    let key = space::thread_key(space, announcement.thread);
    if tx.exists(crate::store::kind::THREAD, &key)? {
        return Ok(());
    }
    if let Some(class) = &announcement.default_burn
        && !tx.exists(THREAD_BURN, &key)?
        && announcement.thread != space::load(tx, space)?.main_thread
    {
        tx.put(THREAD_BURN, &key, class)?;
    }
    // The members' locators name the original (§6.12).
    if !tx.exists(crate::store::kind::THREAD_ORIGIN, &key)? {
        tx.put(crate::store::kind::THREAD_ORIGIN, &key, &original)?;
    }
    if let Some(retention) = retention
        && !tx.exists(THREAD_RETENTION, &key)?
    {
        tx.put(THREAD_RETENTION, &key, retention)?;
    }
    space::record_thread(tx, space, &rtk_codec::to_vec(announcement)?, copy)
}

pub(crate) fn check_send(record: &SpaceRecord, class: &HeaderBurnClass) -> Result<()> {
    if let Some(options) = &record.policy.retention_options
        && class
            .triggers
            .triggers()
            .iter()
            .any(|trigger| !options.allowed_triggers.contains(&trigger_kind(*trigger)))
    {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(())
}

fn raised_floor(
    current: &SpacePolicy,
    next: &SpacePolicy,
) -> Result<Option<rtk_proto::StateChange>> {
    let floor = next.envelope()?.retention.floor();
    Ok((floor > current.envelope()?.retention.floor())
        .then_some(rtk_proto::StateChange::RaiseRetentionFloor(floor)))
}

/// The policy that the change `body` makes of `current`.
pub(crate) fn after(current: &SpacePolicy, body: &[u8]) -> Result<SpacePolicy> {
    let change: Change = rtk_codec::from_slice(body)?;
    Ok(keep_governance(current, change.policy))
}

/// The broker cannot read a policy change, so it keeps whatever floor a header claims until an
/// administrator publishes an envelope that was chosen after it (§8.3). A change that is void here
/// brings no revision to publish, such as the later of two that were made at once. So a claim itself
/// has every administrator's device compare, and the broker drops what no member shows.
pub(crate) fn floor_claimed(
    tx: &crate::store::Tx<'_>,
    message: rtk_types::MessageRef,
    claim: Option<rtk_proto::StateChange>,
) -> Result<()> {
    if matches!(claim, Some(rtk_proto::StateChange::RaiseRetentionFloor(_))) {
        tx.put(FLOOR_CLAIMED, message.space.as_bytes(), &message.seq)?;
    }
    Ok(())
}

/// The claim that this device can compare now. While it may have missed a change, it cannot say that
/// the claimed floor is void.
fn floor_to_compare(ctx: &Ctx<'_>, record: &SpaceRecord) -> Result<Option<Seq>> {
    if !administers(&record.policy, ctx.principal()?, ctx.now)
        || crate::missed::any(ctx.tx, record.space)?
    {
        return Ok(None);
    }
    ctx.tx.get(FLOOR_CLAIMED, record.space.as_bytes())
}

fn floor_compared(tx: &crate::store::Tx<'_>, space: SpaceId, claim: Option<Seq>) -> Result<()> {
    if claim.is_some() && tx.get(FLOOR_CLAIMED, space.as_bytes())? == claim {
        note!(
            Info,
            Step::Broker,
            "the broker's retention envelope was compared after a claimed floor",
            space
        );
        tx.delete(FLOOR_CLAIMED, space.as_bytes())?;
    }
    Ok(())
}

/// The rules that the body of a change names, for somebody who reads it outside the space.
pub(crate) fn named_rules(body: &[u8]) -> Result<(SpacePolicy, GroupPolicy)> {
    let change: Change = rtk_codec::from_slice(body)?;
    Ok((change.policy, change.group))
}

pub(crate) fn apply(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    author: &Author,
    seq: rtk_types::Seq,
    body: &[u8],
    claim: Option<rtk_proto::StateChange>,
) -> Result<()> {
    let change: Change = rtk_codec::from_slice(body)?;
    let mut record = space::load(ctx.tx, space)?;
    let sender = author.principal;
    if change.base != record.policy.generation {
        return Err(Outcome::PolicyInputStale.into());
    }
    let device = change.statement.statement.creator_device;
    author.made(&change.statement, sender, device)?;
    check_change(ctx, space, &change)?;
    if raised_floor(&record.policy, &change.policy)? != claim {
        return Err(Outcome::HeaderMismatch.into());
    }
    let next = keep_governance(&record.policy, change.policy.clone());
    require_author(&record, &next, &change.group, sender, ctx.now)?;
    if change.group == record.group {
        crate::space_archive::changed(&record, ctx.tx, seq, &next, &change.group.history)?;
        crate::transparent::policy_changed(ctx, space, (&record.policy, &next), device)?;
        record.policy = next;
        record.policy_statement = change.statement;
        space::store(ctx.tx, &record)
    } else {
        ctx.tx.put(
            PENDING,
            &pending_key(space, crate::chain::slot(ctx.tx, space, sender, device)?),
            &change,
        )
    }
}
/// The most a policy change encodes to.
const MAX_CHANGE: usize = 32 * 1024;

/// Everything about a policy change that does not depend on when it is read, but whose it is: it
/// continues its base for this very space, keeps its shape, says nothing about who is a member or
/// what they may do, and is exactly what its statement names.
fn check_change(ctx: &Ctx<'_>, space: SpaceId, change: &Change) -> Result<()> {
    let record = space::load(ctx.tx, space)?;
    if Some(change.policy.generation) != change.base.next() {
        return Err(Outcome::PolicyInputStale.into());
    }
    if !change
        .policy
        .tightenings
        .starts_with(&record.policy.tightenings)
        || change.policy.tightenings.len() > record.policy.tightenings.len() + 1
        || (change.policy.tightenings != record.policy.tightenings
            && change.policy.tightenings.last().is_some_and(|rule| {
                rule.through > record.cursor
                    || change.policy.default_burn.triggers.triggers() != [rule.trigger]
            }))
        || change.policy.creator != record.policy.creator
        || change.policy.kind != record.policy.kind
        || change.group.membership != record.group.membership
        || change.group.is_transparent() != record.group.is_transparent()
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let mut own = change.policy.clone();
    own.clear_governance();
    if own != change.policy || rtk_codec::to_vec(change)?.len() > MAX_CHANGE {
        return Err(Outcome::Malformed.into());
    }
    policy_shape(ctx, &change.policy, &change.group)?;
    check_policy_change(&record.policy, &change.policy)?;
    space::check_policy(ctx, space, &change.policy, &change.statement.statement)
}

/// A change by `device` in a handed state that still waits for its commit.
pub(crate) fn verify_pending(
    ctx: &Ctx<'_>,
    space: SpaceId,
    (slot, roster): (DeviceId, &[rtk_proto::DeviceCertificate]),
    change: &Change,
) -> Result<()> {
    // The statement names the device number alone. Where two people share it, the key says whose
    // it is.
    let mut by = None;
    for member in roster {
        if crate::chain::slot_of(ctx.tx, space, member)? == slot {
            by = Some(member);
        }
    }
    if !by.is_some_and(|member| {
        member.device == change.statement.statement.creator_device
            && (roster.iter().filter(|m| m.device == member.device).count() == 1
                || change.statement.verify(&member.device_key).is_ok())
    }) {
        return Err(Outcome::HeaderMismatch.into());
    }
    check_change(ctx, space, change)?;
    space::verify_policy(ctx, space, &change.policy, &change.statement)
}

/// Whether `of` is a member of `space`. Somebody else there can have the same device number.
fn holds(ctx: &mut Ctx<'_>, space: SpaceId, of: (PrincipalId, DeviceId)) -> Result<bool> {
    Ok(space::roster(ctx, space)?
        .iter()
        .any(|member| (member.principal, member.device) == of))
}

/// Drop the changes in `space` whose commit can no longer follow: their device left, or another
/// revision took the generation they continue.
pub(crate) fn drop_abandoned(
    ctx: &Ctx<'_>,
    space: SpaceId,
    roster: &[rtk_proto::DeviceCertificate],
) -> Result<()> {
    let generation = space::load(ctx.tx, space)?.policy.generation;
    let roster = crate::chain::placed(ctx.tx, space, roster)?;
    for (device, change) in pending_changes(ctx.tx, space)? {
        if change.base != generation || roster.iter().all(|member| member.device != device) {
            ctx.tx.delete(PENDING, &pending_key(space, device))?;
        }
    }
    Ok(())
}

/// The policy changes sequenced in `space` whose group commit has not followed yet, by the place
/// of the device that makes them.
pub(crate) fn pending_changes(
    tx: &crate::store::Tx<'_>,
    space: SpaceId,
) -> Result<BTreeMap<DeviceId, Change>> {
    tx.scan::<Change>(PENDING, space.as_bytes())?
        .into_iter()
        .map(|(key, change)| {
            let device = crate::store::exact(&key[16..], "pending policy change key")?;
            Ok((DeviceId::from_bytes(device), change))
        })
        .collect()
}

/// Make `changes` the ones pending in `space`.
pub(crate) fn replace_pending(
    tx: &crate::store::Tx<'_>,
    space: SpaceId,
    changes: &BTreeMap<DeviceId, Change>,
) -> Result<()> {
    tx.delete_prefix(PENDING, space.as_bytes())?;
    for (device, change) in changes {
        tx.put(PENDING, &pending_key(space, *device), change)?;
    }
    Ok(())
}

/// A policy change replaces the policy bundle, never what changes only by its own sequenced,
/// signed controls (§12.2): who is a member, the authority snapshots, named roles, grants,
/// revocations, replacement authority, issuer keys and the moderator. Its author's copy of those says nothing.
fn keep_governance(
    current: &space::SpacePolicy,
    mut next: space::SpacePolicy,
) -> space::SpacePolicy {
    next.rights = current
        .rights
        .keys()
        .map(|member| (*member, space::expected_rights(&next, *member)))
        .collect();
    next.authority = current.authority.clone();
    next.roles = current.roles.clone();
    next.grants = current.grants.clone();
    next.grant_wake_bounds = current.grant_wake_bounds.clone();
    next.replacement = current.replacement.clone();
    next.revoked = current.revoked.clone();
    next.unsequenced = current.unsequenced.clone();
    next.departed = current.departed.clone();
    next.issuers = current.issuers.clone();
    next.reporting = current.reporting.clone();
    next.changes = current.changes.clone();
    next
}
pub(crate) fn check_commit(
    tx: &crate::store::Tx<'_>,
    record: &SpaceRecord,
    at: rtk_types::Timestamp,
    summary: &rtk_mls::CommitSummary,
) -> Result<()> {
    if summary.previous_policy != summary.policy {
        if !record
            .policy
            .holds_at(summary.committer.principal, "space:admin", at)
            && !(record.policy.kind == SpaceKind::Solo
                && record.policy.creator == summary.committer.principal)
        {
            return Err(Outcome::PolicyDenied.into());
        }
        let change: Change = tx
            .get(
                PENDING,
                &pending_key(
                    record.space,
                    crate::chain::slot_of(tx, record.space, &summary.committer)?,
                ),
            )?
            .ok_or(SdkError::Outcome(Outcome::PolicyDenied))?;
        // Whatever makes the change count was sequenced before its commit, so nothing is worth
        // waiting for. The sequencer refuses a commit that another change overtook.
        if change.base != record.policy.generation || change.group != summary.policy {
            return Err(Outcome::PolicyDenied.into());
        }
    }
    Ok(())
}
/// A verified MLS key refresh that changed neither the roster nor policy (§18.4).
pub(crate) const RENEWAL: &str = "space-key-renewal";

pub(crate) fn commit_applied(
    ctx: &Ctx<'_>,
    record: &mut SpaceRecord,
    committer: &rtk_proto::DeviceCertificate,
    seq: rtk_types::Seq,
    group: &GroupPolicy,
    renewal: bool,
) -> Result<()> {
    let device = committer.device;
    let key = pending_key(
        record.space,
        crate::chain::slot_of(ctx.tx, record.space, committer)?,
    );
    if let Some(change) = ctx.tx.get::<Change>(PENDING, &key)?
        && change.group == *group
    {
        if change.base != record.policy.generation {
            return Err(Outcome::PolicyInputStale.into());
        }
        let next = keep_governance(&record.policy, change.policy);
        crate::space_archive::changed(record, ctx.tx, seq, &next, &change.group.history)?;
        crate::transparent::policy_changed(ctx, record.space, (&record.policy, &next), device)?;
        record.policy = next;
        record.group = change.group;
        record.policy_statement = change.statement;
        ctx.tx.delete(PENDING, &key)?;
    } else if renewal && *group == record.group {
        // Remember this at merge time. A later inspection cannot recover
        // the verified summary from the ciphertext after epoch erasure.
        ctx.tx.put(
            RENEWAL,
            &crate::store::seq_key(record.space, record.cursor),
            &(),
        )?;
    }
    Ok(())
}

pub(crate) fn native_commit(tx: &crate::store::Tx<'_>, id: OutboxId) -> Result<bool> {
    tx.exists(NATIVE_COMMIT, &id.0)
}
/// This device's commit under way in `space`, if only [`Endpoint::commit_native_change`] sends it.
/// Until the broker answers it for good, nothing else that this device does there goes out.
fn pending_native(tx: &crate::store::Tx<'_>, space: SpaceId) -> Result<Option<OutboxId>> {
    Ok(match space::load(tx, space)?.pending_commit {
        Some(id) if native_commit(tx, id)? => Some(id),
        _ => None,
    })
}
/// Queue the removal of `device`, or find the one that is under way.
pub(crate) fn queue_removal(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    principal: PrincipalId,
    device: DeviceId,
) -> Result<OutboxId> {
    let slot = crate::chain::slot(ctx.tx, space, principal, device)?;
    if let Some(id) = pending_native(ctx.tx, space)? {
        let entry = crate::outbox::load(ctx.tx, id)?
            .ok_or_else(|| crate::store::missing("pending commit entry"))?;
        if let crate::outbox::EntryKind::Commit(purpose) = entry.kind
            && matches!(*purpose, space::CommitPurpose::Remove { device: target } if target == slot)
        {
            return Ok(id);
        }
    }
    let id = space::remove_device(ctx, space, principal, device)?;
    ctx.tx
        .put(NATIVE_COMMIT, &id.0, &NativeCommit { carrier: None })?;
    Ok(id)
}

fn managed_devices(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    principal: PrincipalId,
    removing: bool,
) -> Result<Vec<DeviceId>> {
    let record = space::load(ctx.tx, space)?;
    space::require_sendable(&record)?;
    let me = ctx.principal()?;
    if removing && me != principal && !record.policy.holds_at(me, "space:admin", ctx.now) {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(space::roster(ctx, space)?
        .into_iter()
        .filter(|c| c.principal == principal)
        .map(|c| c.device)
        .collect())
}

// Each order covers exactly one admission. Consuming the row in the same transaction
// as the Remove also retires it when another member acted, including a replacement Add.
const ORDERED: &str = "ordered-member-removal";

#[derive(Serialize, Deserialize)]
struct OrderedRemoval {
    joined: Seq,
    principal: PrincipalId,
    device: DeviceId,
    since: Option<Seq>,
}

pub(crate) fn clear_order(
    tx: &crate::store::Tx<'_>,
    space: SpaceId,
    device: DeviceId,
) -> Result<()> {
    tx.delete(ORDERED, &pending_key(space, device))
}

fn resume_order(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<Option<OutboxId>> {
    let record = space::load(ctx.tx, space)?;
    if record.pending_commit.is_some() || !record.is_operational() {
        return Ok(None);
    }
    let me = ctx.principal()?;
    let members = space::roster(ctx, space)?;
    for (key, order) in ctx.tx.scan::<OrderedRemoval>(ORDERED, space.as_bytes())? {
        if record.joined_at != order.joined
            || (me != order.principal && !record.policy.holds_at(me, "space:admin", ctx.now))
            || !members
                .iter()
                .any(|m| (m.principal, m.device) == (order.principal, order.device))
            || crate::acknowledgment::member_since(
                ctx.tx,
                space,
                crate::chain::slot(ctx.tx, space, order.principal, order.device)?,
            )? != order.since
        {
            ctx.tx.delete(ORDERED, &key)?;
            continue;
        }
        return queue_removal(ctx, space, order.principal, order.device).map(Some);
    }
    Ok(None)
}

impl Endpoint {
    /// Freeze the admissions the operator saw and queue the first Remove in one transaction.
    /// Maintenance can finish an interrupted order, never a later stay of the same device.
    pub async fn order_removal(
        &self,
        space: SpaceId,
        principal: PrincipalId,
        only: Option<(DeviceId, Seq)>,
    ) -> Result<Vec<(DeviceId, Option<Seq>)>> {
        self.run_changed(move |ctx| {
            let devices = managed_devices(ctx, space, principal, true)?;
            let mut members = Vec::new();
            for device in devices
                .into_iter()
                .filter(|d| only.is_none_or(|(id, _)| id == *d))
            {
                if device == ctx.inner.device && ctx.principal()? == principal {
                    return Err(Outcome::PolicyDenied.into());
                }
                let slot = crate::chain::slot(ctx.tx, space, principal, device)?;
                let since = crate::acknowledgment::member_since(ctx.tx, space, slot)?;
                if let Some((_, expected)) = only
                    && space::seen_since(ctx.tx, &space::load(ctx.tx, space)?, slot)? != expected
                {
                    rtk_env::log::note!(
                        Refused,
                        rtk_env::log::Step::Admission,
                        "removal names a different admission of this device",
                        space,
                        device,
                        expected
                    );
                    return Err(Outcome::CasConflict.into());
                }
                members.push((device, since));
            }
            if let Some(&(first, _)) = members.first() {
                crate::permission::end(ctx, space, crate::permission::Which::Person(principal))?;
                let joined = space::load(ctx.tx, space)?.joined_at;
                queue_removal(ctx, space, principal, first)?;
                for &(device, since) in &members {
                    ctx.tx.put(
                        ORDERED,
                        &pending_key(space, crate::chain::slot(ctx.tx, space, principal, device)?),
                        &OrderedRemoval {
                            joined,
                            principal,
                            device,
                            since,
                        },
                    )?;
                }
            }
            Ok(members)
        })
        .await
    }

    /// Whether the order still covers any of the given devices.
    pub async fn removal_pending(&self, space: SpaceId, devices: Vec<DeviceId>) -> Result<bool> {
        self.run(move |ctx| {
            Ok(ctx
                .tx
                .scan::<OrderedRemoval>(ORDERED, space.as_bytes())?
                .iter()
                .any(|(_, order)| devices.contains(&order.device)))
        })
        .await
    }

    /// Queue a native broker removal atomically with its wire-binding marker. The generic
    /// outbox driver cannot send this commit as an ordinary application message.
    pub async fn queue_native_removal(&self, space: SpaceId, device: DeviceId) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            let owner = space::unique_owner(ctx, space, device)?.ok_or(Outcome::NotFound)?;
            queue_removal(ctx, space, owner, device)
        })
        .await
    }
    /// The commit that let `device` into `space`, if this endpoint was there then. What was decided
    /// about a member holds for that admission, not for a later one of the same device.
    pub async fn admitted_at(&self, space: SpaceId, device: DeviceId) -> Result<Option<Seq>> {
        self.run(move |ctx| crate::acknowledgment::member_since(ctx.tx, space, device))
            .await
    }
    /// [`Self::queue_native_removal`] of the device that was admitted at `since`. `None` once it is
    /// out. One that somebody let in again meanwhile is not removed: `cas-conflict`.
    pub async fn queue_removal_of(
        &self,
        space: SpaceId,
        device: DeviceId,
        since: Option<Seq>,
    ) -> Result<Option<OutboxId>> {
        self.queue_member_removal(space, None, device, since).await
    }
    /// Match both the principal and the original admission on each retry.
    pub async fn queue_member_removal(
        &self,
        space: SpaceId,
        principal: Option<PrincipalId>,
        device: DeviceId,
        since: Option<Seq>,
    ) -> Result<Option<OutboxId>> {
        self.run_changed(move |ctx| {
            space::require_sendable(&space::load(ctx.tx, space)?)?;
            let owner = match principal {
                Some(p)
                    if space::roster(ctx, space)?
                        .iter()
                        .any(|m| m.principal == p && m.device == device) =>
                {
                    p
                }
                None => match space::unique_owner(ctx, space, device)? {
                    Some(p) => p,
                    None => return Ok(None),
                },
                Some(_) => return Ok(None),
            };
            let slot = crate::chain::slot(ctx.tx, space, owner, device)?;
            if crate::acknowledgment::member_since(ctx.tx, space, slot)? != since {
                return Err(Outcome::CasConflict.into());
            }
            queue_removal(ctx, space, owner, device).map(Some)
        })
        .await
    }
    /// Send a managed membership or GroupContext commit over the existing authenticated
    /// control channel. A lost acknowledgment preserves its frozen idempotency key for retry.
    pub async fn commit_native_change(
        &self,
        client: &crate::BrokerClient,
        id: OutboxId,
    ) -> Result<rtk_types::Seq> {
        let one = crate::endpoint::shared_lock(&self.inner.commit_locks, id);
        let _one = one.lock().await;
        self.send_native_change(client, id).await
    }
    /// Whether the change that `commit` makes may happen yet, although the call that waited for it
    /// failed: the broker gave no final answer, and [`Self::finish_native_changes`] sends it again.
    pub async fn is_undecided(&self, commit: OutboxId) -> Result<bool> {
        self.run(move |ctx| {
            let entry = crate::outbox::load(ctx.tx, commit)?;
            let refused = entry
                .is_none_or(|entry| matches!(entry.state, crate::outbox::EntryState::Failed(_)));
            Ok(!refused && native_commit(ctx.tx, commit)?)
        })
        .await
    }
    /// Send every commit of this device again whose fate it never learned, because the answer was
    /// lost or took too long, or this program stopped first. It is the same sealed commit, so one that
    /// the broker took after all counts once. One that a call is waiting for is left to that, and an
    /// admission to the introduction that made it. What a call would have done after its commit is
    /// not done here. What is left after [`FINISHING`] waits for the next time.
    pub async fn finish_native_changes(&self, client: &crate::BrokerClient) -> Result<()> {
        self.finish_pending(client, None).await
    }

    /// Limit the daemon's concurrent retries, rotating only among actual pending
    /// commits. Each settlement lets departure processing recheck the space.
    pub(crate) async fn finish_pending(
        &self,
        client: &crate::BrokerClient,
        news: Option<&tokio::sync::mpsc::Sender<crate::departure::Affected>>,
    ) -> Result<()> {
        let limited = news.is_some();
        let only = client.successor_space;
        let left = self
            .run(move |ctx| {
                let mut left = Vec::new();
                for record in space::all(ctx.tx)? {
                    if !crate::succession::maintains(ctx.tx, only, record.space)? {
                        continue;
                    }
                    if let Some(id) = pending_native(ctx.tx, record.space)?
                        && !crate::contact::admits_with(ctx, record.space, id)?
                    {
                        left.push((record.space, Some(id)));
                    } else if record.pending_commit.is_none()
                        && !ctx
                            .tx
                            .scan::<OrderedRemoval>(ORDERED, record.space.as_bytes())?
                            .is_empty()
                    {
                        left.push((record.space, None));
                    }
                }
                if limited && left.len() > NATIVE_RETRIES {
                    const LAST: &[u8] = b"native-retry-last";
                    let after = ctx.tx.get::<SpaceId>(crate::store::kind::SINGLETON, LAST)?;
                    left.sort_by_key(|(space, _)| (Some(*space) <= after, *space));
                    left.truncate(NATIVE_RETRIES);
                    if let Some((space, _)) = left.last() {
                        ctx.tx.put(crate::store::kind::SINGLETON, LAST, space)?;
                    }
                }
                Ok(left)
            })
            .await?;
        // Side by side, so that one that gets no answer again keeps no other space waiting.
        let finished = left.into_iter().map(async |(space, id)| {
            let id = match id {
                Some(id) => id,
                None => match self
                    .run_changed(move |ctx| {
                        if !crate::succession::maintains(ctx.tx, only, space)? {
                            return Ok(None);
                        }
                        resume_order(ctx, space)
                    })
                    .await
                {
                    Ok(Some(id)) => id,
                    Ok(None) => return,
                    Err(error) => {
                        note!(
                            Warn,
                            Step::Outbox,
                            "could not resume member removal",
                            space,
                            outcome = rtk_types::HasOutcome::outcome(&error)
                        );
                        return;
                    }
                },
            };
            let one = crate::endpoint::shared_lock(&self.inner.commit_locks, id);
            let Ok(_one) = one.try_lock() else {
                return;
            };
            match self.send_native_change(client, id).await {
                Ok(_) => note!(
                    Info,
                    Step::Outbox,
                    "finished a change of a space that was cut off",
                    space
                ),
                Err(error) => {
                    note!(
                        Warn,
                        Step::Outbox,
                        "a change of a space that was cut off was refused or is not finished",
                        space,
                        outcome = rtk_types::HasOutcome::outcome(&error)
                    );
                }
            }
            if let Some(news) = news {
                let _ = news.send([space].into()).await;
            }
        });
        let _ = tokio::time::timeout(FINISHING, futures::future::join_all(finished)).await;
        Ok(())
    }
    /// Take this principal's revoked devices out of the spaces they are in, as far as that goes
    /// within [`TAKING_OUT`]. The spaces go side by side, so that one whose broker does not answer
    /// keeps none of the others waiting. The revocation stands without it, and what is left here
    /// follows in the rounds of maintenance (§4.7).
    pub async fn take_out_revoked(
        &self,
        client: &crate::BrokerClient,
        members: impl IntoIterator<Item = (SpaceId, DeviceId)>,
    ) -> TakenOut {
        let mut spaces: BTreeMap<SpaceId, Vec<DeviceId>> = BTreeMap::new();
        for (space, device) in members {
            spaces.entry(space).or_default().push(device);
        }
        let limit = tokio::time::Instant::now() + TAKING_OUT;
        let spaces = spaces.into_iter().map(async |(space, devices)| {
            let mut taken = TakenOut::default();
            for device in devices {
                let removal = async {
                    let commit = self
                        .run_changed(move |ctx| {
                            let owner = ctx.principal()?;
                            if !holds(ctx, space, (owner, device))? {
                                return Err(Outcome::NotFound.into());
                            }
                            queue_removal(ctx, space, owner, device)
                        })
                        .await?;
                    self.commit_native_change(client, commit).await
                };
                let outcome = match tokio::time::timeout_at(limit, removal).await {
                    Ok(Ok(at)) => {
                        taken.at = Some(at);
                        continue;
                    }
                    Ok(Err(error)) => rtk_types::HasOutcome::outcome(&error),
                    Err(_) => Outcome::TimedOut,
                };
                // Another member knows of the revocation by now, and may have been first.
                let inside = self.run(move |ctx| {
                    let of = (ctx.principal()?, device);
                    holds(ctx, space, of)
                });
                if inside.await.unwrap_or(true) {
                    rtk_env::log::note!(
                        Warn,
                        rtk_env::log::Step::Admission,
                        "revoked device still awaits space removal",
                        space,
                        device,
                        outcome
                    );
                    taken.left.insert(space);
                }
            }
            taken
        });
        let spaces = futures::future::join_all(spaces).await;
        TakenOut {
            at: spaces.iter().filter_map(|taken| taken.at).next_back(),
            left: spaces.into_iter().flat_map(|taken| taken.left).collect(),
        }
    }
    async fn send_native_change(
        &self,
        client: &crate::BrokerClient,
        id: OutboxId,
    ) -> Result<rtk_types::Seq> {
        let marker = self
            .run(move |ctx| ctx.tx.get::<NativeCommit>(NATIVE_COMMIT, &id.0))
            .await?;
        let Some(marker) = marker else {
            return client
                .wait_accepted(id, std::time::Duration::from_secs(20))
                .await;
        };
        if let Some(carrier) = marker.carrier {
            client
                .wait_accepted(carrier, std::time::Duration::from_secs(20))
                .await?;
        }
        // Its header follows what this device signed before it, which may still be tried again. Of
        // that, whatever is refused takes the commit with it.
        let signed_before = async || {
            self.run(move |ctx| crate::outbox::signed_before(ctx, id))
                .await
        };
        while let Some(earlier) = signed_before().await? {
            let settled = client
                .wait_accepted(earlier, std::time::Duration::from_secs(20))
                .await;
            if let Err(error) = settled
                && signed_before().await? == Some(earlier)
            {
                return Err(error);
            }
        }
        let commit = self
            .run(move |ctx| {
                // The marker binds this endpoint's own commit entry, which is there.
                let entry = crate::outbox::load(ctx.tx, id)?
                    .ok_or_else(|| crate::store::missing("native commit entry"))?;
                if let crate::outbox::EntryState::Accepted { seq, .. } = entry.state {
                    return Ok(Err(seq));
                }
                let crate::outbox::EntryState::Prepared {
                    header,
                    mls,
                    generation,
                } = entry.state
                else {
                    return Err(Outcome::PolicyInputStale.into());
                };
                let crate::outbox::EntryKind::Commit(purpose) = entry.kind else {
                    return Err(crate::store::corrupt("native commit entry"));
                };
                let sealed = rtk_proto::SendMessage {
                    file_instruction: None,
                    audit: None,
                    header,
                    mls,
                    device_generation: generation,
                    parent_proof: None,
                };
                crate::native_broker::membership_commit(ctx, id, *purpose, sealed).map(Ok)
            })
            .await?;
        let commit = match commit {
            Ok(commit) => commit,
            Err(seq) => {
                self.run(move |ctx| ctx.tx.delete(NATIVE_COMMIT, &id.0))
                    .await?;
                return Ok(seq);
            }
        };
        let accepted: rtk_proto::SendAccepted = match client
            .request(&commit, std::time::Duration::from_secs(20))
            .await
        {
            Ok(accepted) => accepted,
            Err(error) => {
                let outcome = rtk_types::HasOutcome::outcome(&error);
                if matches!(
                    outcome,
                    Outcome::PolicyDenied
                        | Outcome::PolicyInputStale
                        | Outcome::NotFound
                        | Outcome::EpochStale
                        | Outcome::HeaderMismatch
                        | Outcome::SignatureInvalid
                ) {
                    self.run_changed(move |ctx| {
                        // Whoever else sent it may have had the same answer and made a new one since.
                        if let Some(mut entry) = crate::outbox::load(ctx.tx, id)?
                            && matches!(entry.state, crate::outbox::EntryState::Prepared { .. })
                        {
                            if !matches!(outcome, Outcome::EpochStale | Outcome::PolicyInputStale)
                                && let crate::outbox::EntryKind::Commit(purpose) = &entry.kind
                                && let space::CommitPurpose::Remove { device } = **purpose
                            {
                                clear_order(ctx.tx, entry.space, device)?;
                            }
                            crate::outbox::unlink_refused(ctx, &entry)?;
                            space::commit_refused(ctx, &entry)?;
                            entry.state = crate::outbox::EntryState::Failed(outcome);
                            crate::outbox::store(ctx.tx, &entry)?;
                            ctx.tx.delete(NATIVE_COMMIT, &id.0)?;
                        }
                        Ok(())
                    })
                    .await?;
                }
                return Err(error);
            }
        };
        self.run_changed(move |ctx| {
            let space = accepted.annotation.statement.space;
            accepted
                .receipt
                .verify(&crate::sequencer::key(ctx, space)?)?;
            crate::receive::take(
                ctx,
                crate::receive::Sequenced::Accepted {
                    id,
                    annotation: accepted.annotation,
                },
            )?;
            Ok(())
        })
        .await?;
        let seq = client
            .wait_accepted(id, std::time::Duration::from_secs(20))
            .await?;
        self.run(move |ctx| ctx.tx.delete(NATIVE_COMMIT, &id.0))
            .await?;
        Ok(seq)
    }
}

impl Endpoint {
    /// Resolve witness identifiers only against the authenticated installation registry.
    /// Request arguments never add trust anchors.
    pub async fn management_witnesses(
        &self,
        ids: Vec<[u8; 32]>,
        threshold: u64,
    ) -> Result<Vec<rtk_crypto::VerifyingKey>> {
        self.run(move |ctx| {
            rtk_types::defaults::Param::KtWitnessK
                .check(rtk_types::defaults::Value::Count(threshold))?;
            let unique: BTreeSet<_> = ids.iter().copied().collect();
            if ids.len() > 256
                || unique.len() != ids.len()
                || threshold > ids.len() as u64
                || threshold > u8::MAX as u64
            {
                return Err(Outcome::PolicyDenied.into());
            }
            let mut keys = Vec::with_capacity(ids.len());
            for id in ids {
                let record = ctx
                    .inner
                    .trust
                    .kt
                    .witnesses
                    .witnesses
                    .iter()
                    .find(|record| record.public_key.to_bytes() == id)
                    .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
                record.verify_declaration()?;
                keys.push(rtk_crypto::VerifyingKey::from_bytes(&id)?);
            }
            Ok(keys)
        })
        .await
    }
}
pub(crate) fn bind_admission(ctx: &Ctx<'_>, pending: crate::PendingAdmission) -> Result<()> {
    let entry =
        crate::outbox::load(ctx.tx, pending.commit)?.ok_or(SdkError::Outcome(Outcome::NotFound))?;
    if !matches!(entry.kind, crate::outbox::EntryKind::Commit(ref purpose) if matches!(**purpose, space::CommitPurpose::Add { .. }))
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let carrier = crate::outbox::entries(ctx.tx, entry.space)?
        .into_iter()
        .filter(|prior| prior.order < entry.order)
        .max_by_key(|prior| prior.order)
        .map(|prior| prior.id);
    ctx.tx
        .put(NATIVE_COMMIT, &pending.commit.0, &NativeCommit { carrier })
}

impl Endpoint {
    /// Bind an already validated pending admission to the native membership operation before
    /// connecting a transport driver. Consent and admission were checked by `admit` already.
    pub async fn bind_native_admission(&self, pending: crate::PendingAdmission) -> Result<()> {
        self.run(move |ctx| bind_admission(ctx, pending)).await
    }
    /// [`admit`](Self::admit) and [`bind_native_admission`](Self::bind_native_admission) in one step,
    /// kept by the invitation: whoever stops right after it finds the admission again.
    pub async fn admit_native(&self, offer: crate::JoinOffer) -> Result<crate::PendingAdmission> {
        self.admit_native_for(offer, None).await
    }
    /// Like [`Self::admit_native`], binding an Add made for a bridge to that registration.
    pub async fn admit_native_for(
        &self,
        offer: crate::JoinOffer,
        bridge: Option<rtk_types::RegistrationId>,
    ) -> Result<crate::PendingAdmission> {
        self.run_changed(move |ctx| {
            let invitation = space::invitation_digest(&offer.invitation)?;
            let pending = space::admit_device(ctx, offer, false, bridge)?;
            bind_admission(ctx, pending)?;
            ctx.tx.put(NATIVE_ADMISSION, &invitation, &pending)?;
            Ok(pending)
        })
        .await
    }
    /// The last admission that [`admit_native`](Self::admit_native) began by `invitation`.
    pub async fn native_admission(
        &self,
        invitation: &Signed<crate::Invitation>,
    ) -> Result<Option<crate::PendingAdmission>> {
        let invitation = space::invitation_digest(invitation)?;
        self.run(move |ctx| ctx.tx.get(NATIVE_ADMISSION, &invitation))
            .await
    }
    /// Whoever was admitted by `invitation` has their Welcome: nobody goes on with the admission.
    pub async fn forget_native_admission(
        &self,
        invitation: &Signed<crate::Invitation>,
    ) -> Result<()> {
        let invitation = space::invitation_digest(invitation)?;
        self.run(move |ctx| ctx.tx.delete(NATIVE_ADMISSION, &invitation))
            .await
    }
}

pub(crate) const LEAVE_CONTROL: &str = "rtk-sdk.leave-request";
const LEAVING: &str = "incoming-space-leave";
/// The device that a commit of this device removes because it asked to leave, by outbox entry.
const SELF_REMOVE: &str = "automatic-self-remove";
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LeaveRequest {
    pub(crate) due_at: Timestamp,
    principal: PrincipalId,
    devices: BTreeSet<DeviceId>,
}
/// When this device tries again to remove a member that asked to leave, after the sequencer refused
/// its commit: by space and principal.
const LEAVING_REFUSED: &str = "incoming-space-leave-refused";
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct RefusedRemoval {
    times: u32,
    at: Timestamp,
}
impl RefusedRemoval {
    const FIRST: DurationMs = DurationMs::from_secs(2);
    const LONGEST: DurationMs = DurationMs::from_mins(10);

    /// How long to wait after the last refusal: twice as long after each, up to a limit (§10.1).
    fn wait(self) -> DurationMs {
        let doubled = 1_u64 << self.times.saturating_sub(1).min(16);
        let wait = Self::FIRST.as_millis().saturating_mul(doubled);
        DurationMs::from_millis(wait.min(Self::LONGEST.as_millis()))
    }
    /// A clock set back since does not make the wait longer.
    fn is_over(self, now: Timestamp) -> bool {
        now < self.at || now.saturating_since(self.at) >= self.wait()
    }
}
fn leave_key(space: SpaceId, principal: PrincipalId) -> Vec<u8> {
    [space.as_bytes().as_slice(), principal.as_bytes()].concat()
}

/// Whether a member of `space` asked to leave it and is not removed yet.
pub(crate) fn anyone_leaving(tx: &crate::store::Tx<'_>, space: SpaceId) -> Result<bool> {
    tx.any_with_prefix(LEAVING, space.as_bytes())
}

/// The requests to leave `space` that a commit has yet to carry out, by principal.
pub(crate) fn leaving(
    tx: &crate::store::Tx<'_>,
    space: SpaceId,
) -> Result<BTreeMap<PrincipalId, LeaveRequest>> {
    Ok(tx
        .scan::<LeaveRequest>(LEAVING, space.as_bytes())?
        .into_iter()
        .map(|(_, request)| (request.principal, request))
        .collect())
}

/// The spaces this device is leaving, because its principal asked to and until it is out, and how
/// far it has read each: its stay there began before that.
pub(crate) fn leaving_here(ctx: &mut Ctx<'_>) -> Result<BTreeMap<SpaceId, Seq>> {
    let mut spaces = BTreeMap::new();
    if !ctx.tx.any_with_prefix(LEAVING, &[])? {
        return Ok(spaces);
    }
    // The requests of a space that this device stays in are for the pass that carries them out,
    // which names the space where one cannot be read.
    for record in space::all(ctx.tx)? {
        if record.state == crate::SpaceState::Leaving
            && leaving(ctx.tx, record.space)?
                .values()
                .any(|request| request.devices.contains(&ctx.inner.device))
        {
            spaces.insert(record.space, record.cursor);
        }
    }
    Ok(spaces)
}

/// Forget what a commit that `removes` devices and leaves `roster` carried out of the requests to
/// leave: each device's with its own removal, so that one which comes back while another device of
/// its principal still waits is not taken out again.
pub(crate) fn drop_left(
    tx: &crate::store::Tx<'_>,
    space: SpaceId,
    roster: &[rtk_proto::DeviceCertificate],
    removes: &[rtk_proto::DeviceCertificate],
) -> Result<()> {
    for (principal, mut request) in leaving(tx, space)? {
        let among = |devices: &[rtk_proto::DeviceCertificate], device: &DeviceId| {
            devices
                .iter()
                .any(|member| member.principal == principal && member.device == *device)
        };
        let asked = request.devices.len();
        request
            .devices
            .retain(|device| among(roster, device) && !among(removes, device));
        if request.devices.len() == asked {
            continue;
        }
        let key = leave_key(space, principal);
        tx.delete(LEAVING_REFUSED, &key)?;
        if request.devices.is_empty() {
            tx.delete(LEAVING, &key)?;
        } else {
            tx.put(LEAVING, &key, &request)?;
        }
    }
    Ok(())
}

/// Whether each handed request to leave is one its principal could have made: it carries no
/// signature of its own, so a second holder's word stands for the rest ([`crate::newcomer`]).
pub(crate) fn check_leaving(
    leaving: &BTreeMap<PrincipalId, LeaveRequest>,
    roster: &[rtk_proto::DeviceCertificate],
) -> Result<()> {
    let sound = leaving.iter().all(|(principal, request)| {
        *principal == request.principal
            && roster
                .iter()
                .any(|member| request.devices.contains(&member.device))
            && roster.iter().all(|member| {
                member.principal == *principal || !request.devices.contains(&member.device)
            })
    });
    if sound {
        Ok(())
    } else {
        Err(Outcome::HeaderMismatch.into())
    }
}

/// Make `leaving` the requests to leave `space`.
pub(crate) fn replace_leaving(
    tx: &crate::store::Tx<'_>,
    space: SpaceId,
    leaving: &BTreeMap<PrincipalId, LeaveRequest>,
) -> Result<()> {
    tx.delete_prefix(LEAVING, space.as_bytes())?;
    for (principal, request) in leaving {
        tx.put(LEAVING, &leave_key(space, *principal), request)?;
    }
    Ok(())
}
impl Endpoint {
    /// Whether this principal administers `space` and nobody else of its other members does: once
    /// it left, nobody could. Nothing is said of a space it is not at work in.
    pub async fn administers_alone(&self, space: SpaceId) -> Result<bool> {
        self.run(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            let me = ctx.principal()?;
            let administers = |member| administers(&record.policy, member, ctx.now);
            let mut others = record.policy.rights.keys().filter(|member| **member != me);
            Ok(record.state == crate::SpaceState::Active
                && record.policy.kind == SpaceKind::Group
                && administers(me)
                && record.policy.rights.len() > 1
                && !others.any(|member| administers(*member)))
        })
        .await
    }

    /// Request removal by another committer. MLS cannot create a commit that removes its own
    /// signing leaf; a leave remains pending until a peer sequences that Remove.
    pub async fn request_space_leave(&self, space: SpaceId) -> Result<OutboxId> {
        self.run_changed(move |ctx| leave(ctx, space)).await
    }
}
/// The entry with which this device asked to leave `space`, in this stay or an earlier one.
pub(crate) fn own_leave(ctx: &Ctx<'_>, space: SpaceId) -> Result<Option<OutboxId>> {
    let key = rtk_codec::to_vec(&(space, ctx.principal()?))?;
    ctx.tx.get("outgoing-space-leave", &key)
}

/// [`Endpoint::request_space_leave`] inside a transaction.
pub(crate) fn leave(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<OutboxId> {
    let mut record = space::load(ctx.tx, space)?;
    let principal = ctx.principal()?;
    let key = rtk_codec::to_vec(&(space, principal))?;
    // Asked again before a peer committed it, this is the same leave. One from an earlier
    // stay is over: this device was removed then and has joined again.
    if record.state == crate::SpaceState::Leaving
        && let Some(id) = ctx.tx.get("outgoing-space-leave", &key)?
    {
        return Ok(id);
    }
    space::require_sendable(&record)?;
    // A commit that goes out by itself may have been sequenced without this device knowing, and the
    // leave would take its place in the chain.
    if let Some(commit) = record.pending_commit
        && native_commit(ctx.tx, commit)?
    {
        return Err(Outcome::CasConflict.into());
    }
    let devices: BTreeSet<_> = space::roster(ctx, space)?
        .iter()
        .filter(|device| device.principal == principal)
        .map(|device| device.device)
        .collect();
    if devices.is_empty() {
        return Err(Outcome::NotFound.into());
    }
    crate::outbox::cancel_unsent(ctx, space)?;
    let request = LeaveRequest {
        principal,
        devices,
        due_at: ctx.now.saturating_add(record.policy.policy.leave_window()?),
    };
    let id = crate::outbox::queue(
        ctx,
        Compose::new(
            space,
            record.main_thread,
            Payload::Control(ControlPayload::Domain {
                name: LEAVE_CONTROL.into(),
                body: rtk_codec::to_vec(&request)?,
            }),
        ),
    )?;
    ctx.tx.put("outgoing-space-leave", &key, &id)?;
    // The leaver must authorize the peer's Remove too, including before its own
    // leave control is echoed back (§12.9).
    ctx.tx
        .put(LEAVING, &leave_key(space, principal), &request)?;
    crate::outbox::prepare_space(ctx, space)?;
    record = space::load(ctx.tx, space)?;
    record.state = crate::SpaceState::Leaving;
    space::store(ctx.tx, &record)?;
    Ok(id)
}
pub(crate) fn apply_leave(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    members: &[rtk_proto::DeviceCertificate],
    author: &Author,
    body: &[u8],
) -> Result<()> {
    let sender = author.principal;
    let mut request: LeaveRequest = rtk_codec::from_slice(body)?;
    if request.principal != sender || request.devices.is_empty() || request.devices.len() > 256 {
        return Err(Outcome::PolicyDenied.into());
    }
    let expected: BTreeSet<_> = members
        .iter()
        .filter(|member| member.principal == sender)
        .map(|member| member.device)
        .collect();
    if expected != request.devices {
        return Err(Outcome::PolicyDenied.into());
    }
    // No sender may extend the policy window, and a replay cannot restart it.
    let key = leave_key(space, sender);
    let window = space::load(ctx.tx, space)?.policy.policy.leave_window()?;
    request.due_at = request.due_at.min(ctx.now.saturating_add(window));
    if let Some(previous) = ctx.tx.get::<LeaveRequest>(LEAVING, &key)? {
        request.due_at = request.due_at.min(previous.due_at);
    } else {
        ctx.tx.delete(LEAVING_REFUSED, &key)?;
    }
    ctx.tx.put(LEAVING, &key, &request)?;
    if sender == ctx.principal()? {
        crate::outbox::cancel_unsent(ctx, space)?;
        let mut record = space::load(ctx.tx, space)?;
        record.state = crate::SpaceState::Leaving;
        return space::store(ctx.tx, &record);
    }
    Ok(())
}

/// Only devices named when this person asked to leave are due for removal.
pub(crate) fn leaving_devices(
    tx: &crate::store::Tx<'_>,
    space: SpaceId,
    principal: PrincipalId,
) -> Result<BTreeSet<DeviceId>> {
    Ok(tx
        .get::<LeaveRequest>(LEAVING, &leave_key(space, principal))?
        .map(|request| request.devices)
        .unwrap_or_default())
}

pub(crate) fn self_remove_requested(
    tx: &crate::store::Tx<'_>,
    space: SpaceId,
    principal: PrincipalId,
    device: DeviceId,
) -> Result<bool> {
    Ok(leaving_devices(tx, space, principal)?.contains(&device))
}

/// Consume authenticated self-removes on the transport driver's ordinary outbox pass. Any
/// remaining member can commit them, including one without administrative removal rights.
pub(crate) fn queue_self_removes(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    let record = space::load(ctx.tx, space)?;
    if !record.is_operational() || record.pending_commit.is_some() {
        return Ok(());
    }
    // The roster loads the space's MLS group, so read it only where somebody is leaving.
    let mut due = Vec::new();
    for (principal, request) in leaving(ctx.tx, space)? {
        let key = leave_key(space, principal);
        match ctx.tx.get::<RefusedRemoval>(LEAVING_REFUSED, &key)? {
            None => due.push((request, 0)),
            Some(refused)
                if refused.is_over(ctx.now)
                    || refused.at < request.due_at && ctx.now >= request.due_at =>
            {
                due.push((request, refused.times));
            }
            Some(_) => {}
        }
    }
    if due.is_empty() {
        return Ok(());
    }
    let members = space::roster(ctx, space)?;
    due.sort_by_key(|(request, _)| request.due_at);
    for (request, refused) in due {
        let remaining = members
            .iter()
            .filter(|member| {
                member.principal == request.principal && request.devices.contains(&member.device)
            })
            .collect::<Vec<_>>();
        // Each device asks the sequencer for itself: after a refusal it is another one's turn.
        let turn = usize::try_from(refused).unwrap_or(0) % remaining.len().max(1);
        if let Some(member) = remaining.get(turn) {
            let id = space::remove_device(ctx, space, member.principal, member.device)?;
            let slot = crate::chain::slot(ctx.tx, space, member.principal, member.device)?;
            ctx.tx.put(SELF_REMOVE, &id.0, &slot)?;
            return Ok(());
        }
    }
    Ok(())
}

/// The sequencer refused this device's commit `id`. If that was to remove a member that asked to
/// leave, the next try waits: every pass over the outbox would make another one otherwise.
pub(crate) fn self_remove_refused(ctx: &Ctx<'_>, space: SpaceId, id: OutboxId) -> Result<()> {
    let Some(device) = ctx.tx.get::<DeviceId>(SELF_REMOVE, &id.0)? else {
        return Ok(());
    };
    ctx.tx.delete(SELF_REMOVE, &id.0)?;
    for (principal, request) in leaving(ctx.tx, space)? {
        if request
            .devices
            .iter()
            .map(|d| crate::chain::slot(ctx.tx, space, principal, *d))
            .collect::<Result<Vec<_>>>()?
            .contains(&device)
        {
            let key = leave_key(space, principal);
            let before = ctx.tx.get::<RefusedRemoval>(LEAVING_REFUSED, &key)?;
            let times = before.map_or(0, |before| before.times).saturating_add(1);
            let refused = RefusedRemoval { times, at: ctx.now };
            ctx.tx.put(LEAVING_REFUSED, &key, &refused)?;
        }
    }
    Ok(())
}

pub(crate) async fn self_remove_frame(
    endpoint: &Endpoint,
    id: OutboxId,
    message: &rtk_proto::SendMessage,
    corr: u64,
) -> Result<Option<rtk_proto::Frame>> {
    let device = endpoint
        .run(move |ctx| ctx.tx.get::<DeviceId>(SELF_REMOVE, &id.0))
        .await?;
    device
        .map(|device| {
            rtk_proto::Frame::wrap(
                corr,
                &rtk_broker::wire::MembershipCommit {
                    device_generation: message.device_generation,
                    header: message.header.clone(),
                    mls: message.mls.clone(),
                    adds: vec![],
                    removes: vec![device],
                    welcome: vec![],
                    rotation: None,
                    consents: vec![],
                    permissions: vec![],
                    rests_on: None,
                },
            )
            .map_err(SdkError::from)
        })
        .transpose()
}
