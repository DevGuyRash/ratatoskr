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

/// The caller-visible authority projection for one member of a space. This is intentionally
/// metadata only: capability tokens and private controller material never leave the endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorityView {
    pub generation: Generation,
    pub rights: BTreeSet<Right>,
    pub grants: Vec<ScopedGrant>,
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
                &granted,
            )?;
        }
    }
    Ok(())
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
    record.policy.authority.insert(principal, signed);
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
        self.run(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            let rights = record.policy.rights_of(principal);
            let grants = record
                .policy
                .authority
                .get(&principal)
                .map(|snapshot| snapshot.statement.rules.grants.clone())
                .unwrap_or_default();
            Ok(AuthorityView {
                generation: record.policy.generation,
                rights,
                grants,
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
