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

/// Current scoped policy inputs. Missing class declarations confer no class-qualified rights.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityRules {
    /// Replacement role rights; `None` retains the template's initial rights.
    pub rights: Option<BTreeSet<Right>>,
    /// Current scoped grants, checked by `rtk-policy` at use time.
    pub grants: Vec<ScopedGrant>,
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
}
impl Default for AuthorityRules {
    fn default() -> Self {
        Self {
            rights: None,
            grants: Vec::new(),
            inherited: InheritedConstraints::new(BTreeSet::new()),
            restrictions: MandatoryRestrictions::default(),
            member: None,
            minimums: SpaceMinimums::default(),
            revoked: false,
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
    let key = crate::facts::device_key(ctx.tx, ctx.now, creator, value.issuer)?;
    signed.verify(&key)?;
    if value.space != space
        || value.at > ctx.now
        || value.generation <= Generation(1)
        || value.rules.grants.len() > 1024
    {
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    Ok(())
}
pub(crate) fn apply(ctx: &Ctx<'_>, record: &mut SpaceRecord, body: &[u8]) -> Result<()> {
    let signed: Signed<AuthoritySnapshot> = rtk_codec::from_slice(body)?;
    verify(ctx, record.space, record.policy.creator, &signed)?;
    if signed.statement.generation.0 != record.policy.generation.0.saturating_add(1) {
        return Err(SdkError::Outcome(Outcome::PolicyInputStale));
    }
    record.policy.generation = signed.statement.generation;
    record
        .policy
        .authority
        .insert(signed.statement.principal, signed);
    crate::space::store(ctx.tx, record)
}
impl Endpoint {
    /// Publish a new role/grant/restriction snapshot as the space's policy issuer. It becomes
    /// effective only at its sequenced position, and is carried in subsequent invitations.
    pub async fn publish_authority(
        &self,
        space: SpaceId,
        principal: PrincipalId,
        rules: AuthorityRules,
    ) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            crate::facts::require_fresh_authority(ctx.tx, ctx.now)?;
            let record = crate::space::load(ctx.tx, space)?;
            if ctx.principal()? != record.policy.creator
                || !record.policy.rights.contains_key(&principal)
            {
                return Err(SdkError::Outcome(Outcome::PolicyDenied));
            }
            if record.policy.kind == crate::SpaceKind::Group {
                let granted = rules
                    .rights
                    .clone()
                    .unwrap_or_else(|| record.policy.rights_of(principal));
                for member in crate::space::roster(ctx, space)?
                    .iter()
                    .filter(|m| m.principal == principal)
                {
                    crate::posture::floor(
                        ctx.tx,
                        ctx.now,
                        &record.policy.policy,
                        principal,
                        member.device,
                        &granted,
                    )?;
                }
            }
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
                ctx.inner.keys.signing(),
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
        })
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
