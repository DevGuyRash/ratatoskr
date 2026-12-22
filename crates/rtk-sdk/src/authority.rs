//! Sequenced, creator-authorized authority snapshots (§12.1). They narrow or replace the
//! current role/grant/restriction facts; every action boundary reads the same current snapshot.
use crate::endpoint::Ctx;
use crate::space::SpaceRecord;
use crate::{Endpoint, OutboxId, Result, SdkError};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_policy::{
    InheritedConstraints, MandatoryRestrictions, MemberDeclaration, Right, ScopedGrant,
    SpaceMinimums,
};
use rtk_proto::{ControlPayload, Payload, Signed, Statement};
use rtk_types::{DeviceId, Generation, Outcome, PrincipalId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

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
    fn validate(&self, now: Timestamp) -> Result<()> {
        if !matches!(self.right.as_str(), "project" | "declassify")
            || self.issued_at > now
            || self.expiry <= self.issued_at
            || self.expiry.saturating_since(self.issued_at)
                > rtk_types::defaults::CAPABILITY_TOKEN_LIFETIME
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
    /// For an operation the caller named, the effective-authority decision at a dispatch
    /// boundary now: `None` when it is allowed, else the typed denial.
    pub decision: Option<(String, Option<Outcome>)>,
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
pub(crate) const CONTROL: &str = "rtk-sdk.authority";

pub(crate) fn verify(
    ctx: &Ctx<'_>,
    space: SpaceId,
    creator: PrincipalId,
    signed: &Signed<AuthoritySnapshot>,
) -> Result<()> {
    let value = &signed.statement;
    let key = crate::facts::device_key(ctx.tx, ctx.now, &ctx.inner.trust, creator, value.issuer)?;
    signed.verify(&key)?;
    if value.space != space
        || value.at > ctx.now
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
        grant.validate(value.at)?;
    }
    Ok(())
}
fn validate_rules(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    principal: PrincipalId,
    rules: &AuthorityRules,
) -> Result<()> {
    if rules.host_exports
        && record.policy.policy.min_label == rtk_types::ConfidentialityLabel::HostConfidential
    {
        return Err(Outcome::PolicyDenied.into());
    }
    if !record.policy.rights.contains_key(&principal) {
        return Err(Outcome::PolicyDenied.into());
    }
    let mut granted = rules
        .rights
        .clone()
        .unwrap_or_else(|| record.policy.rights_of(principal));
    for grant in &rules.grants {
        if grant.grantee != principal || grant.issued_at > ctx.now {
            return Err(Outcome::PolicyDenied.into());
        }
        ScopedGrant::new(
            &ctx.inner.registry,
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
        grant.validate(ctx.now)?;
        granted.insert(grant.right.clone());
    }
    if !rules.revoked && record.policy.kind == crate::SpaceKind::Group {
        // A narrowing never needs renewed permission to remove authority. Check the floor
        // only for newly conferred rights; expired local evidence must not veto restrictions.
        let previous = record.policy.rights_of(principal);
        granted.retain(|right| !previous.iter().any(|old| old.covers(right)));
        require_floor(ctx, record, principal, &granted)?;
    }
    Ok(())
}

/// The template floor (§25 F1) for rights newly conferred on `principal` in a space: when any of
/// them is a floor right, every active device of the principal must have a current posture that
/// meets the floor. An unknown posture is a stale input, never a pass.
pub(crate) fn require_floor(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    principal: PrincipalId,
    granted: &BTreeSet<Right>,
) -> Result<()> {
    if !granted.iter().any(|right| {
        record
            .policy
            .policy
            .floor
            .rights
            .iter()
            .any(|floor| right.covers(floor) || floor.covers(right))
    }) {
        return Ok(());
    }
    let facts = crate::facts::load(ctx.tx, principal)?
        .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
    for device in facts
        .device_set_with_trust(ctx.now, &ctx.inner.trust)?
        .active_devices()
    {
        if crate::posture::current(ctx.tx, &ctx.inner.trust, device, ctx.now)?.is_none() {
            return Err(Outcome::PolicyInputStale.into());
        }
        crate::posture::floor(
            ctx.tx,
            ctx.now,
            &ctx.inner.trust,
            &record.policy.policy,
            principal,
            device,
            granted,
        )?;
    }
    Ok(())
}
impl AuthorityAction {
    fn request(&self, space: SpaceId) -> rtk_policy::OperationRequest {
        rtk_policy::OperationRequest {
            space: Some(space),
            thread: self.thread,
            ..rtk_policy::OperationRequest::new(self.operation.clone(), Vec::new())
        }
    }
}

/// The scoped grants that count for `principal` now: those of its sequenced authority snapshot
/// and the live sequenced grants (§12.3).
fn grants_of(ctx: &Ctx<'_>, record: &SpaceRecord, principal: PrincipalId) -> Vec<ScopedGrant> {
    let mut grants = record
        .policy
        .authority
        .get(&principal)
        .map(|snapshot| snapshot.statement.rules.grants.clone())
        .unwrap_or_default();
    grants.extend(record.policy.live_grants(principal, ctx.now));
    grants
}

/// Effective authority (§12.1) for an action of `principal` in a space that no capability token
/// carries: its rights now through member rights and held roles, the scoped grants that count,
/// its sequenced restrictions with the andon state in force, its revocation, its current
/// declaration and the space's minimum classes, at `boundary`, now.
pub(crate) fn decide(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    principal: PrincipalId,
    operation: &rtk_policy::OperationRequest,
    boundary: rtk_policy::Boundary,
) -> Result<rtk_policy::AuthorizationDecision> {
    let defaults = AuthorityRules::default();
    let rules = record
        .policy
        .authority
        .get(&principal)
        .map_or(&defaults, |snapshot| &snapshot.statement.rules);
    let role_rights = record.policy.rights_at(principal, ctx.now);
    let grants = grants_of(ctx, record, principal);
    let mut restrictions = rules.restrictions.clone();
    restrictions.authority_generation = record.policy.authority_generation();
    let andon = crate::andon::in_force(ctx.tx, record.space, principal)?;
    restrictions.pause_dispatch |= andon.pause_dispatch;
    restrictions.stop_execution |= andon.stop_execution;
    let declared = rules.member.clone();
    Ok(rtk_policy::effective_authority(
        &rtk_policy::AuthorityInput {
            registry: &ctx.inner.registry,
            principal,
            operation,
            role_rights: &role_rights,
            grants: &grants,
            token: None,
            inherited: &rules.inherited,
            restrictions: &restrictions,
            member: declared.as_ref(),
            space_minimums: Some(&rules.minimums),
            consent: None,
            revoked: rules.revoked,
            boundary,
            now: ctx.now,
        },
    ))
}

pub(crate) fn check_update(ctx: &Ctx<'_>, record: &SpaceRecord, bytes: &[u8]) -> Result<()> {
    let signed: Signed<AuthoritySnapshot> = rtk_codec::from_slice(bytes)?;
    verify(ctx, record.space, record.policy.creator, &signed)?;
    validate_rules(
        ctx,
        record,
        signed.statement.principal,
        &signed.statement.rules,
    )?;
    if signed.statement.generation.0 != record.policy.generation.0.saturating_add(1) {
        return Err(Outcome::PolicyInputStale.into());
    }
    Ok(())
}
pub(crate) fn apply(ctx: &mut Ctx<'_>, record: &mut SpaceRecord, body: &[u8]) -> Result<()> {
    let signed: Signed<AuthoritySnapshot> = rtk_codec::from_slice(body)?;
    verify(ctx, record.space, record.policy.creator, &signed)?;
    validate_rules(
        ctx,
        record,
        signed.statement.principal,
        &signed.statement.rules,
    )?;
    if signed.statement.generation.0 != record.policy.generation.0.saturating_add(1) {
        return Err(SdkError::Outcome(Outcome::PolicyInputStale));
    }
    record.policy.generation = signed.statement.generation;
    let principal = signed.statement.principal;
    let at = signed.statement.at;
    record.policy.authority.insert(principal, signed);
    // A narrowed issuer's grants stop here, as a role tightening's do (§12.2).
    crate::governance::prune_grants(ctx, &mut record.policy, at)?;
    crate::space::store(ctx.tx, record)?;
    #[cfg(feature = "calls")]
    crate::calls::rights_changed(ctx, record, principal)?;
    Ok(())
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
        self.run(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            if !record.policy.rights.contains_key(&ctx.principal()?) {
                return Err(Outcome::NotVisible.into());
            }
            if !record.policy.rights.contains_key(&principal) {
                return Err(Outcome::NotFound.into());
            }
            crate::authority_admission::require_established(ctx, space)?;
            let decision = match action {
                Some(action) => {
                    let decision = decide(
                        ctx,
                        &record,
                        principal,
                        &action.request(space),
                        rtk_policy::Boundary::Dispatch,
                    )?;
                    Some((
                        action.operation,
                        (!decision.allowed)
                            .then(|| decision.outcome.unwrap_or(Outcome::PolicyDenied)),
                    ))
                }
                None => None,
            };
            Ok(AuthorityView {
                generation: record.policy.generation,
                rights: record.policy.rights_at(principal, ctx.now),
                grants: grants_of(ctx, &record, principal),
                roles: record
                    .policy
                    .roles
                    .values()
                    .map(|signed| &signed.statement)
                    .filter(|edit| edit.holders.contains(&principal))
                    .map(|edit| (edit.role.clone(), edit.version))
                    .collect(),
                authority_generation: record.policy.authority_generation(),
                decision,
            })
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
    pub async fn require_fresh_authority(&self) -> Result<()> {
        self.run(|ctx| {
            crate::recovery_evidence::require_ready(ctx)?;
            crate::facts::require_fresh_authority(ctx.tx, ctx.now)
        })
        .await
    }
}

/// Sign and queue one complete authority revision as the space's policy issuer.
fn queue_authority(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    principal: PrincipalId,
    rules: AuthorityRules,
) -> Result<OutboxId> {
    crate::facts::require_fresh_authority(ctx.tx, ctx.now)?;
    let record = crate::space::load(ctx.tx, space)?;
    crate::authority_admission::require_established(ctx, space)?;
    if ctx.principal()? != record.policy.creator || !record.policy.rights.contains_key(&principal) {
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    validate_rules(ctx, &record, principal, &rules)?;
    let snapshot = Signed::sign(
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
    crate::outbox::queue(
        ctx,
        crate::Compose::new(
            space,
            record.main_thread,
            Payload::Control(ControlPayload::Domain {
                name: CONTROL.into(),
                body: rtk_codec::to_vec(&snapshot)?,
            }),
        ),
    )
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
        let granted = added.clone();
        let change = self
            .run(move |ctx| {
                let record = crate::space::load(ctx.tx, space)?;
                if ctx.principal()? != record.policy.creator
                    || !record.policy.rights.contains_key(&principal)
                {
                    return Err(SdkError::Outcome(Outcome::PolicyDenied));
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
                held.insert(EXTENSION_ROLE.to_owned());
                policy
                    .roles
                    .entry(EXTENSION_ROLE.to_owned())
                    .or_default()
                    .extend(granted);
                policy.assignments.insert(principal, held);
                policy.generation = Generation(
                    policy
                        .generation
                        .0
                        .checked_add(1)
                        .ok_or(SdkError::Outcome(Outcome::Malformed))?,
                );
                Ok(rtk_broker::wire::PolicyChange { space, policy })
            })
            .await?;
        let _: rtk_broker::wire::AuthorityAck = client
            .request(&change, std::time::Duration::from_secs(10))
            .await?;
        self.run_changed(move |ctx| {
            ctx.tx
                .put("native-broker-policy", space.as_bytes(), &change.policy)
        })
        .await?;
        self.run_changed(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            let mut rules = record
                .policy
                .authority
                .get(&principal)
                .map(|snapshot| snapshot.statement.rules.clone())
                .unwrap_or_default();
            let mut rights = record.policy.rights_of(principal);
            rights.extend(added);
            rules.rights = Some(rights);
            queue_authority(ctx, space, principal, rules)
        })
        .await
    }
}

/// The sequencer's role document for the rights an operator's extension operations need.
const EXTENSION_ROLE: &str = "extension";
