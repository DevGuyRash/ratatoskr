//! Sequenced, creator-authorized authority snapshots (§12.1). They narrow or replace the
//! current role/grant/restriction facts; every action boundary reads the same current snapshot.
use crate::endpoint::Ctx;
use crate::governance::Conferral;
use crate::space::SpaceRecord;
use crate::{Endpoint, OutboxId, Result, SdkError};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_policy::{
    Boundary, Constraint, InheritedConstraints, MandatoryRestrictions, MemberDeclaration,
    OperationRegistry, OperationRequest, Right, ScopedGrant, SpaceMinimums,
};
use rtk_proto::{ControlPayload, DeviceCertificate, Payload, Signed, Statement};
use rtk_types::{DeviceId, Generation, Outcome, PrincipalId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// A disclosure grant scoped to this snapshot's source space, an optional source thread,
/// and an exact destination audience (§7.9). A bare role right does not supply this scope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportGrant {
    pub right: Right,
    pub source_thread: Option<rtk_types::ThreadId>,
    pub destination: SpaceId,
    pub audience: BTreeSet<PrincipalId>,
    pub issued_at: Timestamp,
    pub expiry: Timestamp,
}
impl ExportGrant {
    fn validate(&self, now: Timestamp, longest: rtk_types::DurationMs) -> Result<()> {
        if !matches!(self.right.as_str(), "project" | "declassify")
            || self.issued_at > now.saturating_add(crate::governance::CLOCK_SKEW)
            || self.expiry <= self.issued_at
            || self.expiry.saturating_since(self.issued_at) > longest
            || self.audience.is_empty()
            || self.audience.len() > 1024
        {
            return Err(Outcome::PolicyDenied.into());
        }
        Ok(())
    }
}

/// Current scoped policy inputs. Missing class declarations confer no class-qualified rights.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityRules {
    /// Replacement role rights; `None` retains the template's initial rights.
    pub rights: Option<BTreeSet<Right>>,
    /// Current scoped grants, checked by `rtk-policy` at use time.
    pub grants: Vec<ScopedGrant>,
    #[serde(default)]
    pub export_grants: Vec<ExportGrant>,
    /// Constraints inherited by all this member's delegated operations.
    pub inherited: InheritedConstraints,
    /// Mandatory restrictions, including policy revocations and andon.
    pub restrictions: MandatoryRestrictions,
    /// Declaration assembled by the platform classifier, when available.
    pub member: Option<MemberDeclaration>,
    /// Required enforcement floors.
    pub minimums: SpaceMinimums,
    /// Whether this member's authority is revoked.
    pub revoked: bool,
    #[serde(default)]
    pub contained_secret_uses: BTreeSet<String>,
    /// Explicit sequenced permission for this member to use host-readable disclosure paths.
    #[serde(default)]
    pub host_exports: bool,
}
impl Default for AuthorityRules {
    fn default() -> Self {
        Self {
            rights: None,
            grants: Vec::new(),
            export_grants: Vec::new(),
            inherited: InheritedConstraints::new(BTreeSet::new()),
            restrictions: MandatoryRestrictions::default(),
            member: None,
            minimums: SpaceMinimums::default(),
            revoked: false,
            contained_secret_uses: BTreeSet::new(),
            host_exports: false,
        }
    }
}
/// A complete authority revision signed by the space's policy issuer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthoritySnapshot {
    /// Space scope.
    pub space: SpaceId,
    /// Principal whose authority changes.
    pub principal: PrincipalId,
    /// Issuer's active device.
    pub issuer: DeviceId,
    /// Monotonic space policy generation.
    pub generation: Generation,
    /// Signed observation time.
    pub at: Timestamp,
    /// The current inputs.
    pub rules: AuthorityRules,
}

/// The caller-visible authority projection for one member of a space (§12.1, §12.2, §21.1).
/// This is intentionally metadata only: capability tokens and private controller material never
/// leave the endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorityView {
    /// The space policy generation.
    pub generation: Generation,
    /// The rights the member holds now, through its member rights and the roles it holds.
    pub rights: BTreeSet<Right>,
    /// The scoped grants that count for it now: its sequenced authority's and live grants.
    pub grants: Vec<ScopedGrant>,
    /// The named roles it holds, each with the version in force.
    pub roles: Vec<(String, Generation)>,
    /// The space's authority generation (§12.2).
    pub authority_generation: Generation,
    /// The join link it came by and the threads it may send in, while it is a guest (§13.5).
    pub guest: Option<crate::Guest>,
    /// For an operation the caller named, the effective-authority decision at a dispatch
    /// boundary now: `None` when it is allowed, else the typed denial.
    pub decision: Option<(String, Option<Outcome>)>,
    /// What the policy issuer's snapshot states about the member.
    pub rules: AuthorityRules,
}

/// An action a member may take in a space without a capability token: a registry operation, in
/// the space or in one thread of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorityAction {
    pub operation: String,
    pub thread: Option<rtk_types::ThreadId>,
}
impl Statement for AuthoritySnapshot {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.authority", KeyClass::Device)
    }
}
pub(crate) use rtk_proto::custody::AUTHORITY_CONTROL as CONTROL;

pub(crate) fn verify(
    ctx: &Ctx<'_>,
    space: SpaceId,
    creator: PrincipalId,
    signed: &Signed<AuthoritySnapshot>,
) -> Result<()> {
    if !crate::governance::signed_by(ctx, creator, |key| Ok(signed.verify(key).map(|_| ())?))?
        && !crate::succession::agreed_snapshot(ctx, space, signed)?
    {
        return Err(Outcome::PolicyDenied.into());
    }
    check(ctx, space, &signed.statement)
}
/// Everything about a snapshot but whose it is.
fn check(ctx: &Ctx<'_>, space: SpaceId, value: &AuthoritySnapshot) -> Result<()> {
    if value.space != space
        || value.at > ctx.now.saturating_add(crate::governance::CLOCK_SKEW)
        || value.generation <= Generation(1)
        || value.rules.grants.len() > 1024
        || value.rules.export_grants.len() > 1024
        || value.rules.contained_secret_uses.len() > 64
        || value
            .rules
            .contained_secret_uses
            .iter()
            .any(|n| n.is_empty() || n.len() > 128)
    {
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    for grant in &value.rules.export_grants {
        // Every member judges the space's rules alike, so by the registry's bound.
        grant.validate(
            value.at,
            rtk_types::SecurityBounds::default().longest_token(true),
        )?;
    }
    Ok(())
}
/// Check `rules` for `principal` and return what they newly confer on it, which the template
/// floor then judges. A narrowing needs no permission to remove authority.
fn validate_rules(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    principal: PrincipalId,
    rules: &AuthorityRules,
) -> Result<BTreeMap<PrincipalId, BTreeSet<Right>>> {
    if rules.host_exports
        && record.policy.policy.min_label == rtk_types::ConfidentialityLabel::HostConfidential
    {
        return Err(Outcome::PolicyDenied.into());
    }
    if !record.policy.concerns(principal) {
        return Err(Outcome::PolicyDenied.into());
    }
    let mut policy = std::borrow::Cow::Borrowed(&record.policy);
    if !policy.rights.contains_key(&principal) {
        // What the person would have on coming in now.
        crate::governance::arrived(policy.to_mut(), principal, None);
    }
    let previous = policy.rights_at(principal, ctx.now);
    let mut granted = rules.rights.clone().unwrap_or_else(|| previous.clone());
    for grant in &rules.grants {
        if matches!(
            grant.target,
            rtk_policy::GrantTarget::TemplatePublisher { .. }
        ) || grant.grantee != principal
            || grant.issued_at > ctx.now.saturating_add(crate::governance::CLOCK_SKEW)
        {
            return Err(Outcome::PolicyDenied.into());
        }
        ScopedGrant::new(
            &OperationRegistry::core(),
            grant.grantee,
            grant.right.clone(),
            grant.target.clone(),
            grant.issued_at,
            grant.expiry,
            grant.authority_generation,
        )?;
        granted.insert(grant.right.clone());
    }
    for grant in &rules.export_grants {
        grant.validate(ctx.now, ctx.bounds()?.longest_token(true))?;
        granted.insert(grant.right.clone());
    }
    if rules.revoked {
        return Ok(BTreeMap::new());
    }
    granted.retain(|right| !previous.iter().any(|old| old.covers(right)));
    if !granted.is_empty() {
        crate::join_link::require_no_guest(&record.policy, principal)?;
    }
    Ok(BTreeMap::from([(principal, granted)]))
}

/// Whether any of `granted` is a right the space's template sets a floor for (§25 F1).
fn floored(record: &SpaceRecord, granted: &BTreeSet<Right>) -> bool {
    record.policy.kind == crate::SpaceKind::Group
        && granted.iter().any(|right| {
            record
                .policy
                .policy
                .floor
                .rights
                .iter()
                .any(|floor| right.covers(floor) || floor.covers(right))
        })
}

/// The org-signed postures the receivers of a conferral judge the template floor by: one for
/// every device in the space of each principal it brings a floor right. A device whose posture
/// this endpoint does not hold is a stale input, never a pass, but where the space asks for no
/// separation: there its controller keys are counted here, from its credential. A root of the org
/// the space has not seen is sequenced ahead of the conferral.
pub(crate) fn postures(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    roster: &[DeviceCertificate],
    conferred: &BTreeMap<PrincipalId, BTreeSet<Right>>,
) -> Result<Vec<Signed<crate::MemberPosture>>> {
    let floor = record.policy.policy.floor.clone();
    let mut postures = Vec::new();
    for member in roster {
        if !conferred
            .get(&member.principal)
            .is_some_and(|rights| floored(record, rights))
        {
            continue;
        }
        let facts = crate::facts::load(ctx.tx, member.principal)?.ok_or(Outcome::NotAdmitted)?;
        match crate::posture::signed(
            ctx.tx,
            &ctx.inner.trust,
            (member.principal, member.device),
            ctx.now,
        )? {
            Some(posture) => postures.push(posture),
            None if floor.without_separation() => {
                crate::posture::enough_keys(&floor, &facts)?;
                continue;
            }
            None => return Err(Outcome::PolicyInputStale.into()),
        }
        crate::trust::tell(ctx, record.space, facts.credential.statement.org)?;
    }
    Ok(postures)
}

/// The template floor (§25 F1) for rights newly conferred: when any of them is a floor right,
/// every device the principal has in the space needs a posture that meets the floor at the
/// sequenced time, among those the conferral presents.
pub(crate) fn check_floor(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    roster: &[DeviceCertificate],
    conferred: &BTreeMap<PrincipalId, BTreeSet<Right>>,
    postures: &[Signed<crate::MemberPosture>],
) -> Result<()> {
    for (principal, rights) in conferred {
        if !floored(record, rights) {
            continue;
        }
        let mut devices = roster
            .iter()
            .filter(|member| member.principal == *principal)
            .peekable();
        if devices.peek().is_none() {
            return Err(Outcome::SeparationRequired.into());
        }
        for member in devices {
            let presented = postures.iter().find(|posture| {
                let of = &posture.statement;
                (of.principal, of.device) == (member.principal, member.device)
            });
            let device = (*principal, member.device);
            check_device_floor(ctx, record, device, rights, presented, ctx.now)?;
        }
    }
    Ok(())
}

/// The template floor for `rights` of one device, by the posture `presented` for it, at the
/// sequenced time `at`.
pub(crate) fn check_device_floor(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    device: (PrincipalId, DeviceId),
    rights: &BTreeSet<Right>,
    presented: Option<&Signed<crate::MemberPosture>>,
    at: Timestamp,
) -> Result<()> {
    if !floored(record, rights) {
        return Ok(());
    }
    let floor = &record.policy.policy.floor;
    // An absent declaration stands for the weakest class, which such a space accepts. The keys are
    // counted from the credential held here, and it may be this endpoint that has an old one.
    if presented.is_none() && floor.without_separation() {
        let facts = crate::facts::load(ctx.tx, device.0)?.ok_or(Outcome::NotAdmitted)?;
        return crate::posture::enough_keys(floor, &facts).inspect_err(|_| ctx.unjudged.set(true));
    }
    let presented = presented.ok_or(Outcome::SeparationRequired)?;
    let posture = crate::posture::presented(ctx, presented, device, at)?;
    if posture.controllers.len() < usize::from(floor.min_controller_keys)
        || posture.declaration.controller_separation > floor.max_separation
    {
        return Err(Outcome::SeparationRequired.into());
    }
    Ok(())
}
impl AuthorityAction {
    fn request(&self, space: SpaceId) -> OperationRequest {
        OperationRequest {
            space: Some(space),
            thread: self.thread,
            ..OperationRequest::new(self.operation.clone(), Vec::new())
        }
    }
}

fn rules_of(
    record: &SpaceRecord,
    principal: PrincipalId,
) -> Option<std::borrow::Cow<'_, AuthorityRules>> {
    record.policy.rules(principal)
}

/// Role restrictions apply to activation, never to ordinary delivery. Intersect
/// every live role, including inherited roles, before projecting to the broker (§11.3).
pub(crate) fn role_limits(
    policy: &crate::space::SpacePolicy,
    principal: PrincipalId,
    now: Timestamp,
) -> rtk_wake::WakeBounds {
    let rules = policy.rules(principal);
    let inherited = rules.iter().flat_map(|rules| rules.inherited.as_set());
    let roles = policy
        .roles_of(principal, Some(now))
        .flat_map(|role| &role.constraints);
    bounds(inherited.chain(roles))
}

fn bounds<'a>(constraints: impl Iterator<Item = &'a Constraint>) -> rtk_wake::WakeBounds {
    let mut result = rtk_wake::WakeBounds::default();
    for constraint in constraints {
        let mut limit = rtk_wake::WakeBounds::default();
        match constraint {
            Constraint::WakeCeiling(level) => limit.ceiling = Some(*level),
            Constraint::WakeTargets(allowed) => limit.targets = Some(allowed.clone()),
            Constraint::WakeBudget(maximum) => limit.maximum = Some(*maximum),
            Constraint::WakeBudgetOver { maximum, window } => {
                limit.maximum = Some(*maximum);
                limit.window = Some(*window);
            }
            _ => continue,
        }
        result.intersect(&limit);
    }
    result
}

/// A borrowed level can be justified by any one grant. Each is bounded by its
/// signed terms, subsequent tightening and the issuer's current restrictions.
pub(crate) fn wake_limits(
    policy: &crate::space::SpacePolicy,
    principal: PrincipalId,
    now: Timestamp,
) -> rtk_broker::policy::WakeLimits {
    use rtk_types::WakeLevel;
    let mut limits = rtk_broker::policy::WakeLimits {
        direct: role_limits(policy, principal, now),
        ..Default::default()
    };
    if policy.grants.is_empty() {
        return limits;
    }
    let rules = policy.rules(principal);
    let inherited = rtk_wake::WakeBounds {
        targets: bounds(rules.iter().flat_map(|rules| rules.inherited.as_set())).targets,
        ..Default::default()
    };
    for (level, names) in [
        (WakeLevel::Normal, &["wake:normal", "wake:urgent"][..]),
        (WakeLevel::Urgent, &["wake:urgent"]),
        (WakeLevel::Interrupt, &["interrupt", "wake:interrupt"]),
    ] {
        let direct = names
            .iter()
            .any(|name| policy.exercises(principal, name, now));
        if direct && limits.direct.targets.is_none() {
            continue;
        }
        for issuance in policy.live_issuances(principal, now) {
            let Some(id) = issuance.revocation.first() else {
                continue;
            };
            for grant in &issuance.grants {
                if !matches!(grant.target, rtk_policy::GrantTarget::Space(_))
                    || grant.issued_at.is_ahead_of(now)
                    || now > grant.expiry
                    || !names.iter().any(|name| {
                        policy.permitted(principal, name)
                            && Right::new(*name).is_ok_and(|right| grant.right.covers(&right))
                    })
                {
                    continue;
                }
                let mut bounds = role_limits(policy, issuance.issuer, now);
                bounds.intersect(&inherited);
                if let Some(issued) = &issuance.wake_bounds {
                    bounds.intersect(issued);
                }
                if let Some(kept) = policy.grant_wake_bounds.get(id) {
                    bounds.intersect(kept);
                }
                // Name the signed right, not its index, current bounds or fallback level.
                let key = [id.as_slice(), grant.right.as_str().as_bytes()].concat();
                let sources = limits.borrowed.entry(level).or_default();
                sources.direct = direct;
                sources.loans.push(rtk_wake::WakeLoan {
                    id: rtk_wake::WakeLoanId(rtk_crypto::sha256(&key)),
                    bounds,
                    expiry: grant.expiry,
                });
            }
        }
    }
    limits
}

/// Project only changes in effective limits. Re-evaluate at each live role's end
/// so that expiry of a child also releases any limits it alone inherited.
pub(crate) fn wake_schedule(
    record: &SpaceRecord,
    principal: PrincipalId,
    now: Timestamp,
) -> BTreeMap<Timestamp, rtk_broker::policy::WakeLimits> {
    let initial = wake_limits(&record.policy, principal, now);
    if initial == rtk_broker::policy::WakeLimits::default() && record.policy.grants.is_empty() {
        return BTreeMap::new();
    }
    let mut steps = BTreeMap::from([(Timestamp::from_millis(0), initial)]);
    let mut ends: BTreeSet<_> = record
        .policy
        .roles_of(principal, Some(now))
        .filter_map(|role| role.expires)
        .collect();
    for issuance in record.policy.live_issuances(principal, now) {
        ends.extend(
            issuance
                .grants
                .iter()
                .map(|g| {
                    g.expiry
                        .saturating_add(rtk_types::DurationMs::from_millis(1))
                })
                .filter(|end| *end > now),
        );
        ends.extend(
            record
                .policy
                .roles_of(issuance.issuer, Some(now))
                .filter_map(|role| role.expires),
        );
    }
    for end in ends {
        let limits = wake_limits(&record.policy, principal, end);
        if steps
            .last_key_value()
            .is_none_or(|(_, prior)| *prior != limits)
        {
            steps.insert(end, limits);
        }
    }
    if steps.len() == 1 && steps.values().all(|v| v == &Default::default()) {
        steps.clear();
    }
    steps
}

/// Every restriction `principal` acts under in the space whatever it does: those it inherited and
/// those of the roles it holds (§12.2, §14.9).
pub(crate) fn constraints_on(
    record: &SpaceRecord,
    principal: PrincipalId,
    now: Timestamp,
) -> BTreeSet<Constraint> {
    rules_of(record, principal)
        .into_iter()
        .flat_map(|rules| rules.inherited.as_set().clone())
        .chain(
            record
                .policy
                .roles_of(principal, Some(now))
                .flat_map(|role| &role.constraints)
                // A role caps the grant (§11.2), never delivery. Independently
                // inherited ceilings above still constrain operation authority.
                .filter(|c| {
                    !matches!(
                        c,
                        Constraint::WakeCeiling(_)
                            | Constraint::WakeTargets(_)
                            | Constraint::WakeBudget(_)
                            | Constraint::WakeBudgetOver { .. }
                    )
                })
                .cloned(),
        )
        .collect()
}

/// The mandatory restrictions on `principal` at `boundary`: its sequenced ones and the andon in
/// force (§12.1). A pause stops new work, so it does not reach the boundaries of running work.
pub(crate) fn restrictions_on(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    principal: PrincipalId,
    boundary: Boundary,
) -> Result<MandatoryRestrictions> {
    let mut restrictions = rules_of(record, principal)
        .map(|rules| rules.restrictions.clone())
        .unwrap_or_default();
    restrictions.authority_generation = record.policy.authority_generation();
    let andon = crate::andon::in_force(ctx.tx, record.space, principal)?;
    restrictions.pause_dispatch |= andon.pause_dispatch;
    restrictions.stop_execution |= andon.stop_execution;
    if matches!(
        boundary,
        Boundary::ToolCall
            | Boundary::ExternalCall
            | Boundary::AttemptJournal
            | Boundary::EgressDelivery
    ) {
        restrictions.pause_dispatch = false;
    }
    Ok(restrictions)
}

/// Whether `principal` may exercise `right` in the space at `ctx.now`, by the inputs every member
/// holds: its rights and the grants for the whole space, less what its sequenced restrictions and
/// constraints take away. This is how a sequenced change of the space's own state is judged; it
/// starts no work, so an andon does not enter here.
pub(crate) fn may(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    principal: PrincipalId,
    right: &Right,
) -> Result<bool> {
    may_at(record, principal, right, ctx.now)
}

pub(crate) fn may_at(
    record: &SpaceRecord,
    principal: PrincipalId,
    right: &Right,
    at: Timestamp,
) -> Result<bool> {
    if !record.policy.holds_at(principal, right.as_str(), at) {
        return Ok(false);
    }
    let rules = rules_of(record, principal);
    let operation = OperationRequest {
        space: Some(record.space),
        ..OperationRequest::new(right.as_str(), Vec::new())
    };
    Ok(!rules
        .as_ref()
        .is_some_and(|rules| rules.restrictions.stops(right.as_str()))
        && InheritedConstraints::new(constraints_on(record, principal, at)).permits(
            &operation,
            rules.as_ref().and_then(|rules| rules.member.as_ref()),
            rtk_types::EffectClass::E1,
        ))
}

/// Whether what restricts `issuer` itself leaves it able to stand behind `operation` at
/// `boundary`: authority it passed on is never wider than its own (§12.1). `kept` are the
/// restrictions it issued under.
pub(crate) fn issuer_permits(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    issuer: PrincipalId,
    kept: &BTreeSet<Constraint>,
    operation: &OperationRequest,
    boundary: Boundary,
    member: Option<&MemberDeclaration>,
) -> Result<bool> {
    let mut constraints = constraints_on(record, issuer, ctx.now);
    constraints.extend(kept.iter().cloned());
    Ok(
        !restrictions_on(ctx, record, issuer, boundary)?.stops(&operation.op)
            && InheritedConstraints::new(constraints).permits(
                operation,
                member,
                ctx.inner.registry.resolve(&operation.op).effect_class,
            ),
    )
}

/// The scoped grants that count for `operation` of `principal` now: those of its sequenced
/// authority snapshot and the live sequenced grants whose issuers could take it themselves
/// (§12.3).
pub(crate) fn grants_for(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    principal: PrincipalId,
    operation: &OperationRequest,
    boundary: Boundary,
    member: Option<&MemberDeclaration>,
) -> Result<Vec<ScopedGrant>> {
    let mut grants = rules_of(record, principal)
        .map(|rules| rules.grants.clone())
        .unwrap_or_default();
    for issuance in record.policy.live_issuances(principal, ctx.now) {
        // A principal's inventory is shared. Local action and preflight must use this device.
        if principal == ctx.principal()?
            && !issuance.held_by(record, ctx.inner.keys().verifying_key())?
        {
            continue;
        }
        if issuer_permits(
            ctx,
            record,
            issuance.issuer,
            &issuance.constraints,
            operation,
            boundary,
            member,
        )? && crate::facts::is_active(ctx, issuance.issuer, issuance.device)?
        {
            grants.extend(issuance.grants.iter().cloned());
        }
    }
    Ok(grants)
}

/// Use the declaration of the actual device, respecting any class pinned by the space.
pub(crate) fn device_member(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    device: DeviceId,
    rules: &AuthorityRules,
) -> Result<Option<MemberDeclaration>> {
    let declared = crate::posture::enforced(ctx, principal, device)?.map(|p| p.declaration);
    if rules
        .member
        .as_ref()
        .is_some_and(|expected| Some(expected) != declared.as_ref())
    {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(declared)
}

/// Immutable inputs from the same transaction as the role table (§12.1, §22.8).
pub(crate) struct DecisionFacts {
    grants: Vec<ScopedGrant>,
    restrictions: MandatoryRestrictions,
    inherited: InheritedConstraints,
    declared: Option<MemberDeclaration>,
    minimums: Option<SpaceMinimums>,
    revoked: bool,
    boundary: Boundary,
    now: Timestamp,
}

impl DecisionFacts {
    pub(crate) fn read(
        ctx: &Ctx<'_>,
        record: &SpaceRecord,
        principal: PrincipalId,
        operation: &OperationRequest,
        boundary: Boundary,
        device: Option<DeviceId>,
        lineage: Option<rtk_types::RequestId>,
    ) -> Result<Self> {
        let rules = rules_of(record, principal).unwrap_or_default();
        let declared = if let Some(device) = device {
            if record.policy.kind == crate::SpaceKind::Group {
                crate::posture::floor(
                    ctx.tx,
                    ctx.now,
                    &ctx.inner.trust,
                    &record.policy.policy,
                    principal,
                    device,
                    &ctx.inner.registry.resolve(&operation.op).required_rights,
                )?;
            }
            device_member(ctx, principal, device, &rules)?
        } else {
            rules.member.clone()
        };
        let member = declared.as_ref();
        let mut inherited = constraints_on(record, principal, ctx.now);
        if let Some(request) = lineage {
            inherited.extend(
                crate::safety::constraints(ctx, record.space, request)?
                    .as_set()
                    .iter()
                    .cloned(),
            );
        }

        Ok(Self {
            grants: grants_for(ctx, record, principal, operation, boundary, member)?,
            restrictions: restrictions_on(ctx, record, principal, boundary)?,
            inherited: InheritedConstraints::new(inherited),
            declared,
            // The broker projects a principal. Only the endpoint knows the spending device.
            minimums: (device.is_some() || !matches!(boundary, Boundary::BudgetReservation))
                .then(|| rules.minimums.clone()),
            revoked: rules.revoked,
            boundary,
            now: ctx.now,
        })
    }

    pub(crate) fn evaluate(
        &self,
        registry: &OperationRegistry,
        record: &SpaceRecord,
        principal: PrincipalId,
        operation: &OperationRequest,
    ) -> rtk_policy::AuthorizationDecision {
        let mut rights = record.policy.rights_at(principal, self.now);
        // A guest's `send` is in the threads its link names (§13.5).
        if operation.op == "send"
            && record.policy.is_guest(principal)
            && operation.thread.is_some_and(|thread| {
                let kind = rtk_types::Kind::Text;
                record.policy.posts(principal, &kind, thread, self.now)
            })
        {
            rights.extend(rtk_policy::guest_rights());
        }
        rtk_policy::effective_authority(&rtk_policy::AuthorityInput {
            registry,
            principal,
            operation,
            role_rights: &rights,
            grants: &self.grants,
            token: None,
            inherited: &self.inherited,
            restrictions: &self.restrictions,
            member: self.declared.as_ref(),
            space_minimums: self.minimums.as_ref(),
            consent: None,
            revoked: self.revoked,
            boundary: self.boundary,
            now: self.now,
        })
    }
}

/// Apply a sequenced authority snapshot, checked as every member checks it at the sequenced time:
/// made by the device of the space's creator that sent it, the next generation, its rules valid and
/// what it newly confers within the template floor.
pub(crate) fn apply(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    author: &crate::state_control::Author,
    body: &[u8],
) -> Result<crate::state_control::Effect> {
    let Conferral {
        statement: signed,
        postures,
    } = rtk_codec::from_slice::<Conferral<AuthoritySnapshot>>(body)?;
    let mut record = crate::space::load(ctx.tx, space)?;
    let creator = record.policy.creator;
    let statement = &signed.statement;
    author.made(&signed, creator, statement.issuer)?;
    check(ctx, space, statement)?;
    let conferred = validate_rules(ctx, &record, statement.principal, &statement.rules)?;
    let roster = crate::space::roster(ctx, space)?;
    check_floor(ctx, &record, &roster, &conferred, &postures)?;
    // Another revision took this generation first: void everywhere, and nothing waits for it.
    if Some(statement.generation) != record.policy.generation.next() {
        return Err(Outcome::CasConflict.into());
    }
    let listed = |rules: &AuthorityRules| rules.grants.len() + rules.export_grants.len();
    let held = record.policy.authority.get(&statement.principal);
    let adds = conferred.values().any(|rights| !rights.is_empty())
        || listed(&statement.rules) > held.map_or(0, |held| listed(&held.statement.rules));
    record.policy.generation = statement.generation;
    record
        .policy
        .departed
        .snapshots
        .remove(&statement.principal);
    record.policy.authority.insert(statement.principal, signed);
    // A narrowed issuer's grants stop here, as a role tightening's do (§12.2).
    crate::governance::prune_grants(&mut record.policy, ctx.now);
    crate::space::store(ctx.tx, &record)?;
    Ok(if adds {
        crate::state_control::Effect::Added
    } else {
        crate::state_control::Effect::Bounded
    })
}
impl Endpoint {
    /// Read the effective authority inputs for a member. The projection is derived from the
    /// authenticated space policy and the latest sequenced snapshot; it never exposes a token.
    pub async fn authority_view(
        &self,
        space: SpaceId,
        principal: PrincipalId,
    ) -> Result<AuthorityView> {
        self.authority(space, principal, None).await
    }

    /// The effective authority of a member of a space now (§12.1), and for `operation`, the
    /// decision of the same evaluator every boundary runs: its rights through member rights and
    /// held roles, the scoped grants that count, the mandatory restrictions and andon state in
    /// force, its revocation, and the space's minimum classes. Readable by members.
    pub async fn authority(
        &self,
        space: SpaceId,
        principal: PrincipalId,
        action: Option<AuthorityAction>,
    ) -> Result<AuthorityView> {
        let (record, now, evaluation) = self
            .run(move |ctx| {
                let record = crate::space::load(ctx.tx, space)?;
                if !record.policy.rights.contains_key(&ctx.principal()?) {
                    return Err(Outcome::NotVisible.into());
                }
                if !record.policy.rights.contains_key(&principal) {
                    return Err(Outcome::NotFound.into());
                }
                let evaluation = if let Some(action) = action {
                    let operation = action.request(space);
                    let facts = DecisionFacts::read(
                        ctx,
                        &record,
                        principal,
                        &operation,
                        Boundary::Dispatch,
                        None,
                        None,
                    )?;
                    Some((action.operation, operation, facts))
                } else {
                    None
                };
                Ok((record, ctx.now, evaluation))
            })
            .await?;
        // Evaluating the immutable snapshot holds neither the database nor the RNG lock.
        // A later action still rechecks authority in its own transaction.
        let inner = self.inner.clone();
        self.pool
            .submit(move || -> Result<_> {
                rtk_env::failpoint!("endpoint.authority_snapshot")?;
                let decision = evaluation.map(|(name, operation, facts)| {
                    let decision = facts.evaluate(&inner.registry, &record, principal, &operation);
                    (
                        name,
                        (!decision.allowed)
                            .then(|| decision.outcome.unwrap_or(Outcome::PolicyDenied)),
                    )
                });
                Ok(AuthorityView {
                    guest: record.policy.guest(principal).cloned(),
                    rules: rules_of(&record, principal)
                        .unwrap_or_default()
                        .into_owned(),
                    generation: record.policy.generation,
                    rights: record.policy.rights_at(principal, now),
                    grants: rules_of(&record, principal)
                        .into_iter()
                        .flat_map(|rules| rules.grants.clone())
                        .chain(
                            record
                                .policy
                                .live_issuances(principal, now)
                                .flat_map(|issuance| issuance.grants.iter().cloned()),
                        )
                        .collect(),
                    roles: record
                        .policy
                        .roles
                        .values()
                        .map(|signed| &signed.statement)
                        .filter(|edit| {
                            edit.holders.contains(&principal)
                                && !record.policy.lapsed(&edit.role, principal)
                        })
                        .map(|edit| (edit.role.clone(), edit.version))
                        .collect(),
                    authority_generation: record.policy.authority_generation(),
                    decision,
                })
            })?
            .await?
    }

    /// As the space's policy issuer, change what `principal`'s authority snapshot states, made at the
    /// policy generation `base`. What `change` leaves alone stays as it is.
    pub async fn change_authority(
        &self,
        space: SpaceId,
        principal: PrincipalId,
        base: Generation,
        change: impl FnOnce(&mut AuthorityRules, Timestamp) + Send + 'static,
    ) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            if record.policy.generation != base
                || crate::outbox::generation_in_flight(ctx.tx, space)?
            {
                return Err(Outcome::CasConflict.into());
            }
            let mut rules = rules_of(&record, principal)
                .unwrap_or_default()
                .into_owned();
            change(&mut rules, ctx.now);
            queue_authority(ctx, space, principal, rules)
        })
        .await
    }

    /// Publish a new role/grant/restriction snapshot as the space's policy issuer. It becomes
    /// effective only at its sequenced position, and is carried in subsequent invitations.
    pub async fn publish_authority(
        &self,
        space: SpaceId,
        principal: PrincipalId,
        rules: AuthorityRules,
    ) -> Result<OutboxId> {
        self.run_changed(move |ctx| queue_authority(ctx, space, principal, rules))
            .await
    }

    /// Apply the stale-authority gate before a service starts an effect, uses a secret, or
    /// creates an exposure. Service adapters call it again at the actual action boundary.
    /// Whether the authority feeds should be read again
    /// ([`refresh_authority`](crate::BrokerClient::refresh_authority)) for this endpoint to stay
    /// ready: before they are too old to act on, not after.
    pub async fn authority_due(&self) -> Result<bool> {
        self.run(|ctx| crate::facts::authority_due(ctx.tx, ctx.now))
            .await
    }
    /// Whether a partner's broker has to be asked again
    /// ([`follow_partners`](crate::BrokerClient::follow_partners)) for the spaces it sequences.
    pub async fn partners_due(&self) -> Result<bool> {
        self.run(|ctx| {
            if !crate::succession::awaited(ctx)?.is_empty() {
                return Ok(true);
            }
            for partner in crate::sequencer::partners(ctx)? {
                if !crate::sequencer::is_compared(ctx, &partner)
                    || crate::facts::partner_due(ctx.tx, ctx.now, &partner)?
                    || crate::sequencer::is_open(ctx, &partner)
                    || !crate::rejoin::held_with(ctx, &partner)?.is_empty()
                {
                    return Ok(true);
                }
            }
            Ok(false)
        })
        .await
    }
    pub async fn require_fresh_authority(&self) -> Result<()> {
        self.run(|ctx| {
            crate::recovery_evidence::require_ready(ctx)?;
            crate::facts::require_fresh_authority(ctx.tx, ctx.now)
        })
        .await
    }

    /// [`Self::require_fresh_authority`] for something that starts in `space`, whose own server's
    /// word has to be current too where a partner sequences it (§5.1, §18.1).
    pub async fn require_fresh_authority_in(&self, space: SpaceId) -> Result<()> {
        self.run(move |ctx| {
            crate::recovery_evidence::require_ready(ctx)?;
            crate::facts::require_fresh_in(ctx, space)
        })
        .await
    }
}

/// Sign and queue one complete authority revision as the space's policy issuer.
pub(crate) fn queue_authority(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    principal: PrincipalId,
    rules: AuthorityRules,
) -> Result<OutboxId> {
    crate::facts::require_fresh_in(ctx, space)?;
    let record = crate::space::load(ctx.tx, space)?;
    if ctx.principal()? != record.policy.creator || !record.policy.concerns(principal) {
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    let conferred = validate_rules(ctx, &record, principal, &rules)?;
    let roster = crate::space::roster(ctx, space)?;
    let postures = postures(ctx, &record, &roster, &conferred)?;
    check_floor(ctx, &record, &roster, &conferred, &postures)?;
    let statement = Signed::sign(
        AuthoritySnapshot {
            space,
            principal,
            issuer: ctx.inner.device,
            generation: Generation(
                record
                    .policy
                    .generation
                    .0
                    .checked_add(1)
                    .ok_or(SdkError::Outcome(Outcome::PolicyDenied))?,
            ),
            at: ctx.now,
            rules,
        },
        ctx.inner.keys().signing(),
    )?;
    let id = crate::outbox::queue(
        ctx,
        crate::Compose::new(
            space,
            record.main_thread,
            Payload::Control(ControlPayload::Domain {
                name: CONTROL.into(),
                body: rtk_codec::to_vec(&Conferral {
                    statement,
                    postures,
                })?,
            }),
        ),
    )?;
    crate::outbox::note_change(ctx, space, id)?;
    Ok(id)
}

impl Endpoint {
    /// Add `added` to a member's rights as the space's policy issuer, at both layers that
    /// decide an operation: the sealed authority snapshot, which keeps every other part of the
    /// member's current authority (grants, restrictions, inherited constraints), and the
    /// sequencer's header-level role document, which every endpoint intersects with it (the
    /// stricter of the two wins). The snapshot passes the same floor checks as any other
    /// authority revision.
    pub async fn extend_authority(
        &self,
        client: &crate::BrokerClient,
        space: SpaceId,
        principal: PrincipalId,
        added: BTreeSet<Right>,
    ) -> Result<OutboxId> {
        let granted = crate::local_broker::broker_rights(&added);
        let change = self
            .run(move |ctx| {
                let record = crate::space::load(ctx.tx, space)?;
                if ctx.principal()? != record.policy.creator
                    || !record.policy.rights.contains_key(&principal)
                {
                    return Err(SdkError::Outcome(Outcome::PolicyDenied));
                }
                if granted.is_empty() {
                    return Ok(None);
                }
                let mut policy = ctx
                    .tx
                    .get::<rtk_broker::SpacePolicy>("native-broker-policy", space.as_bytes())?
                    .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
                let mut held = policy
                    .assignments
                    .get(&principal)
                    .unwrap_or(&policy.default_roles)
                    .clone();
                let role = format!("extension-{principal}");
                held.insert(role.clone());
                policy.roles.entry(role).or_default().extend(granted);
                policy.assignments.insert(principal, held);
                policy.generation = Generation(
                    policy
                        .generation
                        .0
                        .checked_add(1)
                        .ok_or(SdkError::Outcome(Outcome::Malformed))?,
                );
                Ok(Some(rtk_broker::wire::PolicyChange { space, policy }))
            })
            .await?;
        if let Some(change) = change {
            let _: rtk_broker::wire::AuthorityAck = client
                .request(&change, std::time::Duration::from_secs(10))
                .await?;
            self.run_changed(move |ctx| {
                if let Some(old) = ctx
                    .tx
                    .get::<rtk_broker::SpacePolicy>("native-broker-policy", space.as_bytes())?
                {
                    crate::succession::past::publishing(ctx.tx, space, &old)?;
                }
                ctx.tx
                    .put("native-broker-policy", space.as_bytes(), &change.policy)
            })
            .await?;
        }
        self.run_changed(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            let mut rules = rules_of(&record, principal)
                .unwrap_or_default()
                .into_owned();
            let mut rights = record.policy.rights_at(principal, ctx.now);
            rights.extend(added);
            rules.rights = Some(rights);
            queue_authority(ctx, space, principal, rules)
        })
        .await
    }
}
