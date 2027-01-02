//! Endpoint-owned governance mutations (PRD §12.2 role edits, §12.3 scoped grants, §12.9
//! consent and controller statements).
//!
//! The local API is only a transport surface.  These methods keep the authority, consent,
//! capability and controller checks in the SDK transaction that owns the endpoint state.  The
//! daemon maps its DTOs to these typed methods and never edits governance records itself.
//!
//! Named roles and scoped grants are part of the space's policy bundle: each role's current
//! signed version and each live grant are sequenced in the space, carried in invitations, and
//! read by every boundary through [`SpacePolicy`]. A role confers its rights (and its parents')
//! on the principals that hold it; a tightening (a right or a holder removed) therefore applies
//! at the next boundary of every outstanding grant and in-flight action, because a grant counts
//! only while its issuer still holds what it granted. A loosening applies to what is sequenced
//! after it; signed tokens and grants keep exactly the rights they carry. Replacement authority
//! advances the space's authority generation: tokens and grants from before it are refused,
//! except that requests in flight when it was sequenced continue under their original limits
//! unless the operator named them to stop at their next safe point.

use crate::endpoint::Ctx;
use crate::space::{self, SpacePolicy, SpaceRecord};
use crate::state_control::{Author, Effect};
use crate::store::{Tx, kind, seq_key};
use crate::{Endpoint, Result, SdkError};
use rtk_crypto::{KeyClass, StatementClass, VerifyingKey};
use rtk_policy::{Constraint, GrantTarget, OperationRegistry, Right, ScopedGrant};
use rtk_proto::{
    CapabilityRef, ConsentManifest, ControllerSet, ControllerStatementBody, DeviceCertificate,
    Signed, SignedControllerStatement,
};
use rtk_types::{DeviceId, Generation, Outcome, PrincipalId, RequestId, Seq, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Which role mutation the caller requested.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RoleMutation {
    /// Add a role at the next authority generation.
    Create,
    /// Replace a role at the caller-provided generation.
    Edit,
    /// Issue explicit replacement authority for the next generation.
    ReplaceAuthority,
}

/// A named role as the governance API shows it (§12.2): its current version, the rights it
/// grants, the principals that hold it, and the editor, reason and authority generation of this
/// version. Role rights are separate from every member's authority snapshot: editing a named role
/// never rewrites the editor's own rights.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleRecord {
    pub space: SpaceId,
    pub role: String,
    pub version: Generation,
    pub rights: BTreeSet<Right>,
    pub parents: Vec<String>,
    pub expires: Option<Timestamp>,
    pub holders: BTreeSet<PrincipalId>,
    /// Restrictions on everything its holders do in the space.
    pub constraints: BTreeSet<Constraint>,
    /// The audited record of this version: editor, diff and reason.
    pub edit: Option<rtk_policy::RoleEditRecord>,
    /// The authority generation this version was issued under.
    pub authority_generation: Generation,
}

/// What a role write asks for: the role's complete next state (§12.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleWrite {
    pub role: String,
    /// The version the caller read (0 to create).
    pub expected: Generation,
    pub rights: BTreeSet<Right>,
    /// Restrictions on everything its holders do in the space (§12.2).
    pub constraints: BTreeSet<Constraint>,
    pub holders: BTreeSet<PrincipalId>,
    pub parents: Vec<String>,
    pub expires: Option<Timestamp>,
    /// Mandatory: every edit records its reason.
    pub reason: String,
    /// Replacement authority only: the in-flight requests to stop at their next safe point and
    /// resume under the new generation; every other in-flight request continues under its
    /// original limits.
    pub stop: BTreeSet<RequestId>,
}

/// One sequenced version of a named role (§12.2), signed by its editor's device: the role's
/// complete new state with the editor's reason, so every member derives the same audited diff.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleEdit {
    pub space: SpaceId,
    pub editor: PrincipalId,
    pub issuer: DeviceId,
    pub issued_at: Timestamp,
    pub role: String,
    pub version: Generation,
    pub rights: BTreeSet<Right>,
    pub constraints: BTreeSet<Constraint>,
    pub holders: BTreeSet<PrincipalId>,
    pub parents: Vec<String>,
    pub expires: Option<Timestamp>,
    pub mutation: RoleMutation,
    pub reason: String,
    /// The space authority generation this version is issued under; replacement authority
    /// issues the next one.
    pub authority_generation: Generation,
    /// Replacement authority only: in-flight requests stopped at their next safe point.
    pub stop: BTreeSet<RequestId>,
}

impl rtk_proto::Statement for RoleEdit {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.role-edit/3", KeyClass::Device)
    }
}

/// Replacement authority in force in a space (§12.2): the generation the latest emergency
/// loosening issued, where it was sequenced, and every in-flight request an operator stopped
/// under a replacement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Replacement {
    pub generation: Generation,
    pub since: Seq,
    pub stop: BTreeSet<RequestId>,
}

/// A scoped grant sequenced in its space (§12.3), signed by the issuing device: one grant per
/// right, all for one grantee, target and lifetime, with the holder-bound capability that
/// carries them and that capability's revocation identifiers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantIssuance {
    pub space: SpaceId,
    pub issuer: PrincipalId,
    pub device: DeviceId,
    pub grants: Vec<ScopedGrant>,
    pub capability: CapabilityRef,
    pub revocation: Vec<Vec<u8>>,
    /// The issuer's own restrictions when it issued the grant. They stay on the grant when the
    /// issuer's are loosened later: a loosening never changes a signed delegation (§12.2).
    pub constraints: BTreeSet<Constraint>,
    /// Only the wake rights of this signed grant are subject to these limits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wake_bounds: Option<rtk_wake::WakeBounds>,
}

/// What members that left held by name in the space (§12.2). A role or an authority snapshot is a
/// signed document and stays as it is; what it conferred on a principal that left counts for
/// nothing when the principal returns, until somebody who may confers it again.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Departed {
    /// By role, the holders its current version names that left since it was written.
    pub roles: BTreeMap<String, BTreeSet<PrincipalId>>,
    /// The principals whose current authority snapshot is from before they left.
    pub snapshots: BTreeSet<PrincipalId>,
}
impl Departed {
    pub(crate) fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

impl rtk_proto::Statement for GrantIssuance {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.grant-issuance/2", KeyClass::Device)
    }
}

/// The most named roles one space holds.
pub(crate) const MAX_ROLES: usize = 64;
/// The most principals one role names.
pub(crate) const MAX_HOLDERS: usize = 1024;
/// The most rights one role or grant names.
const MAX_RIGHTS: usize = 128;
/// The most restrictions one role or grant names.
const MAX_CONSTRAINTS: usize = 64;
/// The most principals a handed state names.
const MAX_MEMBERS: usize = 4096;
/// The most live sequenced grants one space holds.
pub(crate) const MAX_GRANTS: usize = 256;
/// The most capability identifiers one space reserves for its sequenced grants, live and revoked.
pub(crate) const MAX_REVOKED: usize = 4096;
/// The most identifiers of tokens without a sequenced grant one member keeps revoked at a time.
pub(crate) const MAX_UNSEQUENCED: usize = 128;
/// The most in-flight requests one replacement stops.
const MAX_STOPPED: usize = 256;

/// A sequenced statement that confers rights, with the org-signed postures of the devices whose
/// holders it brings over the template floor (§25 F1), so that every member judges the floor
/// alike instead of by what it happened to record itself.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(bound(
    serialize = "T: rtk_proto::Statement + Serialize",
    deserialize = "T: rtk_proto::Statement + serde::de::DeserializeOwned"
))]
pub(crate) struct Conferral<T> {
    pub statement: Signed<T>,
    pub postures: Vec<Signed<crate::MemberPosture>>,
}

/// Let `policy` say what it will once this device's own change of authority `name` is sequenced, as far
/// as the change can take a right away.
pub(crate) fn anticipate(policy: &mut SpacePolicy, name: &str, bytes: &[u8]) -> Result<()> {
    match name {
        ROLE_CONTROL => {
            let role = rtk_codec::from_slice::<Conferral<RoleEdit>>(bytes)?.statement;
            if role.statement.mutation == RoleMutation::ReplaceAuthority {
                // Every grant from before it ends.
                policy.replacement = Some(Replacement {
                    generation: role.statement.authority_generation,
                    since: rtk_types::Seq(u64::MAX),
                    stop: role.statement.stop.clone(),
                });
            }
            policy.roles.insert(role.statement.role.clone(), role);
        }
        GRANT_REVOKE_CONTROL => {
            let revoked: rtk_proto::Signed<GrantRevocation> = rtk_codec::from_slice(bytes)?;
            let ids = &revoked.statement.ids;
            policy
                .grants
                .retain(|grant| !grant.statement.revocation.iter().any(|id| ids.contains(id)));
        }
        crate::authority::CONTROL => {
            type Snapshot = Conferral<crate::authority::AuthoritySnapshot>;
            let snapshot = rtk_codec::from_slice::<Snapshot>(bytes)?.statement;
            policy
                .authority
                .insert(snapshot.statement.principal, snapshot);
        }
        _ => {}
    }
    Ok(())
}

pub(crate) use rtk_proto::custody::{GRANT_CONTROL, GRANT_REVOKE_CONTROL, ROLE_CONTROL};
const ROLE_AUDIT: &str = "role-edit-audit";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct GrantRevocation {
    space: SpaceId,
    issuer: DeviceId,
    ids: Vec<Vec<u8>>,
}

impl rtk_proto::Statement for GrantRevocation {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.grant-revocation", KeyClass::Device)
    }
}

/// One live sequenced grant as `grant.list` shows it: the grantee, the rights and expiry, and
/// the holder-bound capability reference (never an unbound bearer).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantRecord {
    pub space: SpaceId,
    pub issuer: PrincipalId,
    pub principal: PrincipalId,
    pub rights: BTreeSet<Right>,
    pub target: GrantTarget,
    pub expiry: Timestamp,
    pub authority_generation: Generation,
    pub capability: CapabilityRef,
}

pub use crate::identity_journal::ControllerWrite;

/// The controller set in force: the credential's set as the principal's identity journal
/// changed it (§12.9).
pub(crate) fn current_controller_set(ctx: &Ctx<'_>) -> Result<ControllerSet> {
    crate::identity_journal::current_controller_set(ctx)
}

fn require_right(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    principal: PrincipalId,
    right: &str,
) -> Result<()> {
    if crate::authority::may(ctx, record, principal, &Right::new(right)?)? {
        Ok(())
    } else {
        Err(SdkError::Outcome(Outcome::PolicyDenied))
    }
}

fn target(space: SpaceId, thread: Option<rtk_types::ThreadId>) -> GrantTarget {
    match thread {
        Some(thread) => GrantTarget::Thread(space, thread),
        None => GrantTarget::Space(space),
    }
}

/// The members of `record`'s space that hold the named role `role` now, directly or through a role
/// that inherits it.
pub(crate) fn holders(
    ctx: &mut Ctx<'_>,
    record: &space::SpaceRecord,
    role: &str,
) -> Result<BTreeSet<PrincipalId>> {
    Ok(space::shown_roster(ctx, record.space)?
        .into_iter()
        .map(|member| member.principal)
        .filter(|principal| {
            record
                .policy
                .roles_of(*principal, Some(ctx.now))
                .any(|held| held.role == role)
        })
        .collect())
}

impl Endpoint {
    /// Sequence the next version of a named role after checking the editor's current right
    /// (`role:create` to create it, `role:edit` to edit it or replace its authority). The write
    /// takes effect at its sequenced position at every member (§11.3, §12.2).
    pub async fn write_role(
        &self,
        space: SpaceId,
        write: RoleWrite,
        mutation: RoleMutation,
    ) -> Result<crate::OutboxId> {
        self.run_changed(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            let principal = ctx.principal()?;
            crate::facts::require_fresh_in(ctx, space)?;
            require_right(ctx, &record, principal, mutation.right())?;
            let prior = current_role(ctx, &record, &write.role)?;
            if prior.as_ref().map_or(Generation(0), |prior| prior.version) != write.expected {
                return Err(SdkError::Outcome(Outcome::CasConflict));
            }
            match (mutation, &prior) {
                (RoleMutation::Create, Some(_)) => return Err(Outcome::CasConflict.into()),
                (RoleMutation::Edit | RoleMutation::ReplaceAuthority, None) => {
                    return Err(Outcome::NotFound.into());
                }
                _ => {}
            }
            let current = record.policy.authority_generation();
            let edit = RoleEdit {
                space,
                editor: principal,
                issuer: ctx.inner.device,
                issued_at: ctx.now,
                role: write.role,
                version: Generation(write.expected.0.saturating_add(1)),
                rights: write.rights,
                constraints: write.constraints,
                holders: write.holders,
                parents: write.parents,
                expires: write.expires,
                mutation,
                reason: write.reason,
                authority_generation: match mutation {
                    RoleMutation::ReplaceAuthority => Generation(current.0.saturating_add(1)),
                    _ => current,
                },
                stop: write.stop,
            };
            let roster = space::roster(ctx, space)?;
            let conferred = conferred_by_role(ctx, &record, &edit);
            let postures = crate::authority::postures(ctx, &record, &roster, &conferred)?;
            check_role_edit(ctx, &record, &roster, &edit, prior.as_ref(), &postures)?;
            let statement = Signed::sign(edit, ctx.inner.keys().signing())?;
            let id = crate::outbox::queue(
                ctx,
                crate::Compose::new(
                    space,
                    record.main_thread,
                    rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                        name: ROLE_CONTROL.into(),
                        body: rtk_codec::to_vec(&Conferral {
                            statement,
                            postures,
                        })?,
                    }),
                ),
            )?;
            crate::outbox::note_change(ctx, space, id)?;
            Ok(id)
        })
        .await
    }

    /// Mint a holder-bound Biscuit grant after checking the issuer's grant right and that it
    /// holds every right it grants, and sequence it in the space so every member's boundaries
    /// (and the grantee's endpoint, which receives the capability) know it (§12.3). This is
    /// local issuance for a space without a native broker; published spaces use
    /// [crate::BrokerClient::issue_grant] so the current sequencer can fence the operation.
    /// For the sequencing and broker status use [`Self::issue_grant_with_publication`].
    pub async fn issue_grant(
        &self,
        space: SpaceId,
        principal: PrincipalId,
        holder: VerifyingKey,
        rights: BTreeSet<Right>,
        expiry: Timestamp,
        thread: Option<rtk_types::ThreadId>,
    ) -> Result<CapabilityRef> {
        self.mint_grant(space, principal, holder, rights, expiry, thread, None)
            .await
            .map(|(capability, _)| capability)
    }

    #[allow(clippy::too_many_arguments)]
    async fn mint_grant(
        &self,
        space: SpaceId,
        principal: PrincipalId,
        holder: VerifyingKey,
        rights: BTreeSet<Right>,
        expiry: Timestamp,
        thread: Option<rtk_types::ThreadId>,
        fence: Option<(rtk_types::Seq, Generation, u64)>,
    ) -> Result<(CapabilityRef, crate::OutboxId)> {
        self.run_changed(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            let issuer = ctx.principal()?;
            crate::facts::require_fresh_in(ctx, space)?;
            require_right(ctx, &record, issuer, "grant:issue")?;
            space::require_sendable(&record)?;
            match fence {
                Some((applied, policy, membership))
                    if record.cursor < applied
                        || record.policy.generation != policy
                        || record.membership_generation != membership =>
                {
                    return Err(Outcome::PolicyInputStale.into());
                }
                None if space::broker_generation(ctx.tx, space)?.is_some() => {
                    return Err(Outcome::Fenced.into());
                }
                _ => {}
            }
            if rights.is_empty()
                || rights.len() > MAX_RIGHTS
                || expiry <= ctx.now
                || !record.policy.rights.contains_key(&principal)
            {
                return Err(SdkError::Outcome(Outcome::PolicyDenied));
            }
            let grant_target = target(space, thread);
            let authority_generation = record.policy.authority_generation();
            let mut grants = Vec::with_capacity(rights.len());
            for right in &rights {
                grants.push(ScopedGrant::new(
                    &ctx.inner.registry,
                    principal,
                    right.clone(),
                    grant_target.clone(),
                    ctx.now,
                    expiry,
                    authority_generation,
                )?);
            }
            // PC-09. Report a violated security bound first: the registry's from ScopedGrant,
            // then the one this deployment chose.
            crate::capability::require_lifetime(ctx, &rights, ctx.now, expiry)?;
            // The local issuer still declines grants beyond its one-hour policy.
            if expiry.saturating_since(ctx.now) > ctx.bounds()?.capability_token_lifetime() {
                return Err(Outcome::PolicyDenied.into());
            }
            let constraints = crate::authority::constraints_on(&record, issuer, ctx.now);
            let roster = space::roster(ctx, space)?;
            let (token, root) = crate::capability::mint(
                ctx,
                &record,
                crate::capability::Mint {
                    holder,
                    rights: rights.clone(),
                    expires: expiry,
                    threads: thread.into_iter().collect(),
                    constraints: constraints.clone(),
                },
            )?;
            let capability = CapabilityRef(token.to_bytes());
            let issuance = GrantIssuance {
                space,
                issuer,
                device: ctx.inner.device,
                wake_bounds: grant_bounds(&record, issuer, &rights, ctx.now),
                grants,
                revocation: token.revocation_ids(root)?,
                capability: capability.clone(),
                constraints,
            };
            let conferred = BTreeMap::from([(principal, rights)]);
            let conferred = newly(&record, conferred, ctx.now);
            let postures = crate::authority::postures(ctx, &record, &roster, &conferred)?;
            let signer = crate::capability::issuer(ctx, &record, &token)?;
            check_grant_issuance(ctx, &record, &roster, &issuance, signer, &postures)?;
            let statement = Signed::sign(issuance, ctx.inner.keys().signing())?;
            let id = crate::outbox::queue(
                ctx,
                crate::Compose::new(
                    space,
                    record.main_thread,
                    rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                        name: GRANT_CONTROL.into(),
                        body: rtk_codec::to_vec(&Conferral {
                            statement,
                            postures,
                        })?,
                    }),
                ),
            )?;
            crate::outbox::note_change(ctx, space, id)?;
            Ok((capability, id))
        })
        .await
    }

    /// Record a capability revocation by the token's stable Biscuit revocation identifiers.
    /// Every later authority check consults this endpoint-local set before accepting the token,
    /// and every member drops the sequenced grant it carried when the revocation reaches it.
    pub async fn revoke_grant(&self, space: SpaceId, capability: CapabilityRef) -> Result<()> {
        self.queue_grant_revocation(space, capability)
            .await
            .map(|_| ())
    }

    /// Return the sequenced control's handle so the daemon can align header rights (§11.3).
    pub async fn queue_grant_revocation(
        &self,
        space: SpaceId,
        capability: CapabilityRef,
    ) -> Result<crate::OutboxId> {
        self.run_changed(move |ctx| {
            let (_, token) = crate::capability::request_token(&capability, ctx.inner.device)
                .map_err(|_| SdkError::Outcome(Outcome::Malformed))?;
            let record = space::load(ctx.tx, space)?;
            require_right(ctx, &record, ctx.principal()?, "grant:issue")?;
            let root = crate::capability::issuer(ctx, &record, &token)?.root;
            let ids = token.revocation_ids(root)?;
            if ids.is_empty() {
                return Err(SdkError::Outcome(Outcome::Malformed));
            }
            let until = ctx.now.saturating_add(LONGEST_TOKEN);
            forget_expired_marks(ctx)?;
            for id in &ids {
                ctx.tx.put(kind::GRANT_REVOKED, id, &until)?;
            }
            let signed = rtk_proto::Signed::sign(
                GrantRevocation {
                    space,
                    issuer: ctx.inner.device,
                    ids,
                },
                ctx.inner.keys().signing(),
            )?;
            let id = crate::outbox::queue(
                ctx,
                crate::Compose::new(
                    space,
                    record.main_thread,
                    rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                        name: GRANT_REVOKE_CONTROL.into(),
                        body: rtk_codec::to_vec(&signed)?,
                    }),
                ),
            )?;
            crate::outbox::note_change(ctx, space, id)?;
            Ok(id)
        })
        .await
    }

    /// Recorded deadlines of this principal's grants outstanding at revocation
    /// (§4.7). A device must have held the key the capability was bound to.
    /// These are observations, never a claim that no other token exists.
    pub async fn grant_expiries_at(
        &self,
        space: SpaceId,
        device: Option<DeviceId>,
        at: Timestamp,
    ) -> Result<BTreeSet<Timestamp>> {
        self.run(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            let me = ctx.principal()?;
            let facts =
                crate::facts::load(ctx.tx, me)?.ok_or(SdkError::Outcome(Outcome::NotFound))?;
            let mut deadlines = BTreeSet::new();
            for signed in &record.policy.grants {
                let issuance = &signed.statement;
                let Some(grant) = issuance.grants.first() else {
                    continue;
                };
                if grant.grantee != me || grant.issued_at.is_ahead_of(at) || grant.expiry <= at {
                    continue;
                }
                if let Some(device) = device {
                    let token = capability_of(issuance)?;
                    let issuer = crate::capability::certified(&record, &token)?;
                    let claims = grant_claims(&record, issuance, issuer)?;
                    if !facts
                        .keys_of(device)
                        .any(|key| key.to_bytes() == claims.holder)
                    {
                        continue;
                    }
                }
                deadlines.insert(grant.expiry);
            }
            Ok(deadlines)
        })
        .await
    }

    /// The live sequenced grants of one space this principal issued or holds. The capability
    /// bytes are holder-bound references, not an authority shortcut: every use still verifies
    /// the token, the revocation feed and the issuer's current rights.
    pub async fn grant_records(&self, space: SpaceId) -> Result<Vec<GrantRecord>> {
        self.run(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            let me = ctx.principal()?;
            let revoked = crate::facts::marks(ctx.tx)?.revoked;
            let mut records: Vec<_> = record
                .policy
                .grants
                .iter()
                .map(|signed| &signed.statement)
                .filter(|issuance| issuance.issuer == me || issuance.grantee() == Some(me))
                .filter(|issuance| !issuance.revocation.iter().any(|id| revoked.contains(id)))
                .filter_map(|issuance| {
                    let first = issuance.grants.first()?;
                    (first.expiry > ctx.now).then(|| GrantRecord {
                        space,
                        issuer: issuance.issuer,
                        principal: first.grantee,
                        rights: issuance.grants.iter().map(|g| g.right.clone()).collect(),
                        target: first.target.clone(),
                        expiry: first.expiry,
                        authority_generation: first.authority_generation,
                        capability: issuance.capability.clone(),
                    })
                })
                .collect();
            records.sort_by_key(|record| (record.expiry, record.principal));
            Ok(records)
        })
        .await
    }

    /// Read the committed role documents for a space.
    pub async fn role_records(&self, space: SpaceId) -> Result<Vec<RoleRecord>> {
        self.run(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            record
                .policy
                .roles
                .values()
                .map(|signed| role_of(ctx, &record.policy, &signed.statement))
                .collect()
        })
        .await
    }

    /// Read one committed role document.
    pub async fn role_record(&self, space: SpaceId, role: String) -> Result<RoleRecord> {
        self.run(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            current_role(ctx, &record, &role)?.ok_or(SdkError::Outcome(Outcome::NotFound))
        })
        .await
    }

    /// The members of `space` that hold the named role `role` now, directly or through a role
    /// that inherits it. Nobody where the space has no such role.
    pub async fn role_members(
        &self,
        space: SpaceId,
        role: String,
    ) -> Result<BTreeSet<PrincipalId>> {
        self.run(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            holders(ctx, &record, &role)
        })
        .await
    }

    /// Local starting point for a restriction, even when signing a public
    /// consent artifact is disabled (§12.9, §23.4).
    pub async fn consent_for_narrowing(&self) -> Result<ConsentManifest> {
        self.run(|ctx| in_force(ctx)).await
    }

    /// Replace this endpoint's consent manifest with a device-authorized monotone narrowing.
    pub async fn narrow_consent(&self, manifest: ConsentManifest) -> Result<()> {
        self.run_changed(move |ctx| {
            let principal = ctx.principal()?;
            if manifest.principal != principal {
                return Err(SdkError::Outcome(Outcome::PolicyDenied));
            }
            install_narrowing(ctx, &manifest)?;
            crate::blocks::tell(ctx, None)
        })
        .await?;
        self.reconsider_airlock().await;
        Ok(())
    }

    /// Apply a routine controller statement at this endpoint: a controller-signed narrowing or
    /// an `ask` answer, under the set's use threshold (§12.9, F1). Set changes, vetoes and
    /// high-risk statements are authority events: they go through
    /// [`submit_controller_statement`](Self::submit_controller_statement) and the principal's
    /// sequencer, and are refused here with `journal-unavailable`.
    pub async fn apply_controller_statement(
        &self,
        statement: SignedControllerStatement,
    ) -> Result<ControllerWrite> {
        self.run_changed(move |ctx| apply_routine(ctx, statement))
            .await
    }

    /// How long a decision one of this principal's controllers signs now can take to come into force
    /// and be carried out: the objection window of its credential, and two days (§3.9, §12.9).
    pub async fn settling_time(&self) -> Result<rtk_types::DurationMs> {
        self.run(|ctx| crate::approval::settling_time(ctx)).await
    }

    /// Read the controller set in force, as the principal's identity journal changed it.
    pub async fn controller_set(&self) -> Result<ControllerSet> {
        self.run(|ctx| current_controller_set(ctx)).await
    }

    /// The stable public IDs of the statements and recovery events waiting out an objection
    /// window; a device vetoes one by its ID.
    pub async fn pending_controller_changes(&self) -> Result<Vec<rtk_types::ProposalId>> {
        self.run(|ctx| {
            let state = crate::identity_journal::settle(ctx)?;
            let mut pending: Vec<_> = state
                .pending()
                .map(|record| crate::identity_journal::proposal_id(&record.digest))
                .chain(state.recoveries.iter().filter_map(|record| {
                    matches!(record.state, rtk_identity::RecoveryState::WindowOpen { .. })
                        .then(|| record.event.as_ref()?.digest().ok())
                        .flatten()
                        .map(|digest| crate::identity_journal::proposal_id(&digest))
                }))
                .collect();
            pending.sort_unstable();
            Ok(pending)
        })
        .await
    }

    /// Until when the controllers' statement `body` waits out its objection window, if it does.
    pub async fn waits_for_objections(
        &self,
        body: ControllerStatementBody,
    ) -> Result<Option<Timestamp>> {
        self.run(move |ctx| {
            let state = crate::identity_journal::settle(ctx)?;
            Ok(state
                .pending()
                .filter(|record| *record.statement.statement.body.opened() == body)
                .find_map(|record| match &record.state {
                    rtk_identity::StatementState::Pending(change) => Some(change.window_ends),
                    _ => None,
                }))
        })
        .await
    }

    /// Whether this principal's identity journal holds anything: a controller set is exposed
    /// only once a governance operation used it.
    pub async fn controller_activity(&self) -> Result<bool> {
        self.run(|ctx| {
            Ok(!ctx
                .tx
                .scan_after::<crate::identity_journal::IdentityNotice>(
                    kind::IDENTITY_JOURNAL,
                    ctx.principal()?.as_bytes(),
                    None,
                    1,
                )?
                .is_empty())
        })
        .await
    }

    /// Resolve the current device key for a member principal so a scoped grant can be bound to
    /// the recipient's proof-of-possession key rather than to an unbound bearer.
    pub async fn member_device_key(
        &self,
        space: SpaceId,
        principal: PrincipalId,
    ) -> Result<VerifyingKey> {
        self.run(move |ctx| {
            let members = crate::space::roster(ctx, space)?;
            members
                .into_iter()
                .find(|member| member.principal == principal)
                .map(|member| member.device_key)
                .ok_or(SdkError::Outcome(Outcome::NotAdmitted))
        })
        .await
    }
}

/// Apply a sequenced revocation from `author`: the grants the identifiers name stop at this position
/// at every member. A token that no sequenced grant carries (`grant_capability` mints such) is kept
/// revoked for its revoker, who has a limited number of those at a time: a member can exhaust only
/// its own allowance with identifiers that name nothing.
pub(crate) fn apply_grant_revocation(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    author: &Author,
    seq: Seq,
    bytes: &[u8],
) -> Result<()> {
    let at = ctx.now;
    let mut current = space::load(ctx.tx, space)?;
    let signed: rtk_proto::Signed<GrantRevocation> = rtk_codec::from_slice(bytes)?;
    let value = &signed.statement;
    if value.space != space || value.ids.is_empty() || value.ids.len() > 1024 {
        return Err(SdkError::Outcome(Outcome::Malformed));
    }
    author.made(&signed, author.principal, value.issuer)?;
    require_right(ctx, &current, author.principal, "grant:issue")?;
    if value.ids.iter().any(|id| id.is_empty() || id.len() > 128) {
        return Err(SdkError::Outcome(Outcome::Malformed));
    }
    let (named, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut current.policy.grants)
        .into_iter()
        .partition(|grant| {
            let ids = &grant.statement.revocation;
            ids.iter().any(|id| value.ids.contains(id))
        });
    current.policy.grants = kept;
    current.policy.forget_expired(at);
    if named.is_empty() {
        let known: BTreeSet<&Vec<u8>> = current.policy.all_revoked().map(|(id, _)| id).collect();
        let new: Vec<_> = value
            .ids
            .iter()
            .filter(|id| !known.contains(id))
            .cloned()
            .collect();
        let until = at.saturating_add(LONGEST_TOKEN);
        let own = current
            .policy
            .unsequenced
            .entry(author.principal)
            .or_default();
        own.extend(new.iter().map(|id| (id.clone(), until)));
        if own.len() > MAX_UNSEQUENCED {
            return Err(Outcome::Overloaded.into());
        }
        remember_revoked(ctx, (space, seq), new.into_iter().map(|id| (id, until)))?;
        current.policy.unsequenced.retain(|_, own| !own.is_empty());
    } else {
        let ended = retire(&mut current.policy, named, at);
        remember_revoked(ctx, (space, seq), ended.into_iter())?;
        crate::dispatch::realign_windows(ctx, &current)?;
    }
    if value.issuer == ctx.inner.device {
        // From here on its place in the log decides, as for everybody else's.
        for id in &value.ids {
            ctx.tx.delete(kind::GRANT_REVOKED, id)?;
        }
    }
    space::store(ctx.tx, &current)
}

/// The longest any capability lives, whatever its rights (§3.9).
const LONGEST_TOKEN: rtk_types::DurationMs = rtk_types::DurationMs::from_hours(24);

/// End `grants` at `at`: their identifiers stay revoked in the space until no token they name can be
/// live. There is always room, because they were reserved when the grant was sequenced
/// ([`SpacePolicy::reserved`]): a tightening is never refused for a limit. That is all that is kept of
/// a grant that ended because something else changed: where that change is undone, so is this. What
/// somebody revoked is for the caller to remember, which gets the identifiers back.
///
/// What was made of one capability shares its first identifier. So all grants of it end together, also
/// where one comes after its revocation ([`retire_with`]), and the space never holds a grant beside its own
/// revocation ([`verify_held`]).
fn retire(
    policy: &mut SpacePolicy,
    grants: Vec<Signed<GrantIssuance>>,
    at: Timestamp,
) -> Vec<(Vec<u8>, Timestamp)> {
    policy.forget_expired(at);
    let ids: BTreeSet<_> = (grants.iter())
        .flat_map(|grant| grant.statement.revocation.iter().cloned())
        .collect();
    let (shared, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut policy.grants)
        .into_iter()
        .partition(|grant| grant.statement.revocation.iter().any(|id| ids.contains(id)));
    policy.grants = kept;
    let mut ended = BTreeMap::new();
    for (id, expiry) in grants
        .into_iter()
        .chain(shared)
        .map(|grant| grant.statement)
        .flat_map(|grant| {
            let expiry = first_expiry(&grant);
            grant.revocation.into_iter().map(move |id| (id, expiry))
        })
        .filter(|(_, expiry)| *expiry > at)
    {
        let until = ended.entry(id).or_insert(expiry);
        *until = expiry.max(*until);
    }
    policy.revoked.extend(ended.clone());
    ended.into_iter().collect()
}

#[cfg(feature = "test-support")]
impl Endpoint {
    /// Fill the normal grant reservation with unrelated, live revocations for a capacity test.
    pub async fn fill_grant_reservation(&self, space: SpaceId) -> Result<()> {
        self.run(move |ctx| {
            let mut record = space::load(ctx.tx, space)?;
            let until = ctx.now.saturating_add(LONGEST_TOKEN);
            for n in record.policy.reserved()..MAX_REVOKED {
                record
                    .policy
                    .revoked
                    .insert((n as u64).to_be_bytes().to_vec(), until);
            }
            space::store(ctx.tx, &record)
        })
        .await
    }
}

/// End what shares the capability of `late`, a grant that was revoked before it came, as if it had come
/// before that. Its first identifier stays revoked, so that nothing made of that capability counts later
/// either. Each revoked attenuation can identify at most one root. Its slot outside the grant
/// budget covers that root too. A full grant budget must never turn a tightening into a no-op.
fn retire_with(
    policy: &mut SpacePolicy,
    late: &GrantIssuance,
    at: Timestamp,
) -> Result<Vec<(Vec<u8>, Timestamp)>> {
    let (shared, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut policy.grants)
        .into_iter()
        .partition(|grant| {
            let ids = &grant.statement.revocation;
            ids.iter().any(|id| late.revocation.contains(id))
        });
    policy.grants = kept;
    let mut ended = retire(policy, shared, at);
    let (Some(first), until) = (late.revocation.first(), first_expiry(late)) else {
        return Err(Outcome::Malformed.into());
    };
    let known = (policy.all_revoked()).any(|(id, held)| id == first && *held >= until);
    if until > at && !known {
        if !policy.revoked.contains_key(first) && policy.reserved() >= MAX_REVOKED {
            // Keep the matching reservation at least as long as the extra identifier, including
            // when a grant was dated ahead of the sequencer within the clock tolerance.
            for (id, expires) in policy.unsequenced.values_mut().flatten() {
                if late.revocation.contains(id) {
                    *expires = (*expires).max(until);
                    break;
                }
            }
        }
        policy.revoked.insert(first.clone(), until);
        ended.push((first.clone(), until));
    }
    Ok(ended)
}

/// Remember the identifiers that somebody revoked in the log of a space at a position, until no token they
/// name can be live. Every boundary reads them beside the authority's revocation feed.
fn remember_revoked(
    ctx: &Ctx<'_>,
    (space, seq): (SpaceId, Seq),
    ids: impl Iterator<Item = (Vec<u8>, Timestamp)>,
) -> Result<()> {
    forget_expired_marks(ctx)?;
    for (id, until) in ids {
        let key = [seq_key(space, seq).as_slice(), &id].concat();
        ctx.tx.put(kind::GRANT_REVOKED_AT, &key, &until)?;
    }
    Ok(())
}
fn forget_expired_marks(ctx: &Ctx<'_>) -> Result<()> {
    for of in [kind::GRANT_REVOKED, kind::GRANT_REVOKED_AT] {
        for (key, until) in ctx.tx.scan::<Timestamp>(of, &[])? {
            if until <= ctx.now {
                ctx.tx.delete(of, &key)?;
            }
        }
    }
    Ok(())
}
/// Every identifier revoked by this device, or by somebody in the log of a space it read.
pub(crate) fn revoked_here(tx: &Tx<'_>) -> Result<BTreeSet<Vec<u8>>> {
    let own = tx.scan::<Timestamp>(kind::GRANT_REVOKED, &[])?;
    let read = tx.scan::<Timestamp>(kind::GRANT_REVOKED_AT, &[])?;
    // Behind the space and the position.
    let read = read.into_iter().map(|(key, _)| key[24..].to_vec());
    Ok(own.into_iter().map(|(id, _)| id).chain(read).collect())
}

/// The capability of a live, unrevoked sequenced grant to `principal` in `record`'s space whose
/// rights cover every one of `required`, issued by a principal that still holds `grant:issue`
/// (§12.3).
pub(crate) fn held_capability(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    principal: PrincipalId,
    required: &BTreeSet<Right>,
) -> Result<Option<CapabilityRef>> {
    let revoked = crate::facts::marks(ctx.tx)?.revoked;
    for issuance in record.policy.live_issuances(principal, ctx.now) {
        if issuance.held_by(record, ctx.inner.keys().verifying_key())?
            && !issuance.revocation.iter().any(|id| revoked.contains(id))
            && issuance.grants.iter().all(|grant| grant.expiry > ctx.now)
            && required.iter().all(|right| {
                issuance
                    .grants
                    .iter()
                    .any(|grant| grant.right.covers(right))
            })
            && crate::facts::is_active(ctx, issuance.issuer, issuance.device)?
        {
            return Ok(Some(issuance.capability.clone()));
        }
    }
    Ok(None)
}

impl RoleMutation {
    /// The right a role write needs: `role:create` to create a role, `role:edit` otherwise.
    pub(crate) fn right(self) -> &'static str {
        match self {
            RoleMutation::Create => "role:create",
            RoleMutation::Edit | RoleMutation::ReplaceAuthority => "role:edit",
        }
    }
}

/// A sequenced role version with its audited record, as this endpoint applied it, with the holders
/// that did not leave the space since.
fn role_of(ctx: &Ctx<'_>, policy: &SpacePolicy, value: &RoleEdit) -> Result<RoleRecord> {
    Ok(RoleRecord {
        space: value.space,
        role: value.role.clone(),
        version: value.version,
        rights: value.rights.clone(),
        constraints: value.constraints.clone(),
        parents: value.parents.clone(),
        expires: value.expires,
        holders: value
            .holders
            .iter()
            .filter(|holder| !policy.lapsed(&value.role, **holder))
            .copied()
            .collect(),
        edit: audit(ctx.tx, value)?,
        authority_generation: value.authority_generation,
    })
}

fn first_expiry(issuance: &GrantIssuance) -> Timestamp {
    issuance
        .grants
        .first()
        .map_or(Timestamp::from_millis(0), |grant| grant.expiry)
}

impl GrantIssuance {
    /// Whether this device can exercise the grant itself, without a further delegation.
    pub(crate) fn held_by(&self, record: &SpaceRecord, key: VerifyingKey) -> Result<bool> {
        let token = capability_of(self)?;
        let issuer = crate::capability::certified(record, &token)?;
        Ok(token.claims(issuer.root)?.holder == key.to_bytes())
    }

    /// The one principal every grant of this issuance is for.
    pub(crate) fn grantee(&self) -> Option<PrincipalId> {
        let first = self.grants.first()?.grantee;
        self.grants
            .iter()
            .all(|grant| grant.grantee == first)
            .then_some(first)
    }
}

fn audit_key(space: SpaceId, role: &str, version: Generation) -> Vec<u8> {
    [
        space.as_bytes().as_slice(),
        &version.0.to_be_bytes(),
        role.as_bytes(),
    ]
    .concat()
}

/// Where this device read each version of a role, by space, role and version.
const ROLE_BINDING: &str = "role-binding-seq";

/// The sequenced edit itself, where this member saw it rather than joining later.
pub(crate) fn binding_seq(
    tx: &Tx<'_>,
    space: SpaceId,
    name: &str,
    version: Generation,
) -> Result<Option<Seq>> {
    tx.get(ROLE_BINDING, &audit_key(space, name, version))
}

/// A role's current version.
pub(crate) fn current_role(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    role: &str,
) -> Result<Option<RoleRecord>> {
    record
        .policy
        .roles
        .get(role)
        .map(|signed| role_of(ctx, &record.policy, &signed.statement))
        .transpose()
}

/// How far ahead of the sequencer a signer's clock may run before its statement is refused.
/// Every member compares the signed time with the sequenced one, never with its own clock.
pub(crate) const CLOCK_SKEW: rtk_types::DurationMs = rtk_types::defaults::SIGNER_LEAD;

fn valid_constraints(edit: &RoleEdit) -> bool {
    edit.constraints.len() <= MAX_CONSTRAINTS && !edit.constraints.iter().any(|c| matches!(c, Constraint::WakeBudgetOver { window, .. } if *window == rtk_types::DurationMs::ZERO))
}

fn validate_role_fields(record: &SpaceRecord, edit: &RoleEdit, now: Timestamp) -> Result<()> {
    let parents = &edit.parents;
    let unique_parents: BTreeSet<&str> = parents.iter().map(String::as_str).collect();
    if edit.role.is_empty()
        || edit.role.len() > 128
        || parents.len() > 32
        || parents
            .iter()
            .any(|parent| parent.is_empty() || parent.len() > 128 || *parent == edit.role)
        || unique_parents.len() != parents.len()
        || !valid_constraints(edit)
    {
        return Err(SdkError::Outcome(Outcome::Malformed));
    }
    if edit.issued_at > now.saturating_add(CLOCK_SKEW) {
        return Err(SdkError::Outcome(Outcome::PolicyInputStale));
    }
    if edit.expires.is_some_and(|expires| expires <= now) {
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    if parents
        .iter()
        .any(|parent| !record.policy.roles.contains_key(parent))
    {
        return Err(SdkError::Outcome(Outcome::NotFound));
    }
    Ok(())
}

/// The rights each member would hold through named roles with `edit` in force and does not hold
/// now.
fn conferred_by_role(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    edit: &RoleEdit,
) -> BTreeMap<PrincipalId, BTreeSet<Right>> {
    let mut after = record.policy.role_table();
    after.insert(edit.role.as_str(), edit);
    let conferred = record
        .policy
        .rights
        .keys()
        .map(|member| {
            // The new version names its holders afresh.
            let left = |role: &str| role != edit.role && record.policy.lapsed(role, *member);
            let rights = held_roles(&after, *member, &left, Some(ctx.now))
                .flat_map(|role| role.rights.iter().cloned())
                .collect();
            (*member, rights)
        })
        .collect();
    newly(record, conferred, ctx.now)
}

/// What `conferred` adds to what each principal holds at `now`.
fn newly(
    record: &SpaceRecord,
    mut conferred: BTreeMap<PrincipalId, BTreeSet<Right>>,
    now: Timestamp,
) -> BTreeMap<PrincipalId, BTreeSet<Right>> {
    for (member, rights) in &mut conferred {
        let before = record.policy.rights_at(*member, now);
        rights.retain(|right| !before.iter().any(|old| old.covers(right)));
    }
    conferred.retain(|_, rights| !rights.is_empty());
    conferred
}

/// Every check a role version must pass, at its editor before it is queued and at every member
/// when it is sequenced: its fields, its version and authority generation against the current
/// role, holders who are members or agreed to be, the template floor for every right a holder
/// newly receives, and the audited diff with its mandatory reason. Returns that diff.
fn check_role_edit(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    roster: &[DeviceCertificate],
    edit: &RoleEdit,
    prior: Option<&RoleRecord>,
    postures: &[Signed<crate::MemberPosture>],
) -> Result<rtk_policy::RoleEditRecord> {
    validate_role_fields(record, edit, ctx.now)?;
    // Somebody who agreed and is still to enter keeps the role that the group began with while the
    // role is only narrowed. The checks below of what a holder newly receives need a member.
    let keeps = |holder: &PrincipalId| {
        record.policy.concerns(*holder) && prior.is_some_and(|prior| prior.holders.contains(holder))
    };
    if edit.space != record.space
        || edit.rights.len() > MAX_RIGHTS
        || edit.holders.len() > MAX_HOLDERS
        || edit.stop.len() > MAX_STOPPED
        || (prior.is_none() && record.policy.roles.len() >= MAX_ROLES)
        || edit
            .holders
            .iter()
            .any(|holder| !record.policy.rights.contains_key(holder) && !keeps(holder))
    {
        return Err(Outcome::PolicyDenied.into());
    }
    for holder in &edit.holders {
        crate::join_link::require_no_guest(&record.policy, *holder)?;
    }
    match (edit.mutation, prior) {
        (RoleMutation::Create, Some(_)) => return Err(Outcome::CasConflict.into()),
        (RoleMutation::Edit | RoleMutation::ReplaceAuthority, None) => {
            return Err(Outcome::NotFound.into());
        }
        _ => {}
    }
    let current = record.policy.authority_generation();
    let generation_ok = match edit.mutation {
        RoleMutation::ReplaceAuthority => Some(edit.authority_generation) == current.next(),
        RoleMutation::Create | RoleMutation::Edit => {
            edit.authority_generation == current && edit.stop.is_empty()
        }
    };
    if !generation_ok {
        return Err(Outcome::PolicyInputStale.into());
    }
    let audit = rtk_policy::role_edit_record(
        prior.map(|prior| rtk_policy::RoleState {
            version: prior.version.0,
            rights: &prior.rights,
            constraints: &prior.constraints,
            holders: &prior.holders,
            parents: &prior.parents,
            expires: prior.expires,
        }),
        rtk_policy::RoleState {
            version: edit.version.0,
            rights: &edit.rights,
            constraints: &edit.constraints,
            holders: &edit.holders,
            parents: &edit.parents,
            expires: edit.expires,
        },
        edit.editor,
        &edit.reason,
        edit.issued_at,
        Vec::new(),
    )
    .map_err(|error| {
        SdkError::Outcome(match error {
            rtk_policy::PolicyError::PolicyDenied => Outcome::CasConflict,
            _ => Outcome::Malformed,
        })
    })?;
    if !matches!(
        audit.kind(),
        rtk_policy::RoleEditKind::Tightening | rtk_policy::RoleEditKind::Noop
    ) {
        if edit
            .holders
            .iter()
            .any(|holder| !record.policy.rights.contains_key(holder))
        {
            return Err(Outcome::PolicyDenied.into());
        }
        require_released(ctx, record.space, edit.editor)?;
    }
    let conferred = conferred_by_role(ctx, record, edit);
    require_delegated(ctx, record, edit.editor, &conferred)?;
    crate::authority::check_floor(ctx, record, roster, &conferred, postures)?;
    Ok(audit)
}

/// A role that somebody of another org than the space's creator issues reaches no further than
/// what the space's policy gives that person (§18.6): whoever may write roles there still hands on
/// only the rights they hold. The creator's org decides whose space it is, as for its witnesses
/// ([`crate::partner::admission_log`]), so that every member judges alike.
fn require_delegated(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    editor: PrincipalId,
    conferred: &BTreeMap<PrincipalId, BTreeSet<Right>>,
) -> Result<()> {
    if editor == record.policy.creator || conferred.values().all(BTreeSet::is_empty) {
        return Ok(());
    }
    let org = |principal| {
        crate::facts::load(ctx.tx, principal)?
            .map(|facts| facts.credential.statement.org)
            .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))
    };
    if org(editor)? == org(record.policy.creator)?
        || conferred
            .values()
            .flatten()
            .all(|right| record.policy.holds_at(editor, right.as_str(), ctx.now))
    {
        return Ok(());
    }
    Err(Outcome::PolicyDenied.into())
}

/// An andon in force for `principal` is a mandatory restriction on what it may confer (§12.1,
/// §14.5): nobody widens authority under one. Narrowing it stays possible.
fn require_released(ctx: &Ctx<'_>, space: SpaceId, principal: PrincipalId) -> Result<()> {
    if crate::andon::in_force(ctx.tx, space, principal)?.engaged() {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(())
}

/// Apply one signed, sequenced role version, checked as every member checks it at the sequenced
/// time (`ctx.now`): signed by the device that sent it, whose principal holds the right it needs, at the next
/// version of the role, passing [`check_role_edit`]. Every member keeps the audited diff, and from
/// this position on derives every holder's rights and restrictions from it.
pub(crate) fn apply_role_edit(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    author: &Author,
    seq: Seq,
    bytes: &[u8],
) -> Result<Effect> {
    let Conferral {
        statement: signed,
        postures,
    } = rtk_codec::from_slice::<Conferral<RoleEdit>>(bytes)?;
    let mut record = space::load(ctx.tx, space)?;
    let edit = &signed.statement;
    if edit.space != space {
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    author.made(&signed, edit.editor, edit.issuer)?;
    require_right(ctx, &record, author.principal, edit.mutation.right())?;
    let prior = current_role(ctx, &record, &edit.role)?;
    let expected = prior.as_ref().map_or(Generation(1), |prior| {
        Generation(prior.version.0.saturating_add(1))
    });
    if edit.version != expected {
        return Err(Outcome::CasConflict.into());
    }
    let roster = space::roster(ctx, space)?;
    let audit = check_role_edit(ctx, &record, &roster, edit, prior.as_ref(), &postures)?;
    // What an issuer stopped holding before this position (a role that expired) is cut first.
    prune_grants(&mut record.policy, ctx.now);
    keep_audit(ctx.tx, edit, &audit)?;
    ctx.tx.put(
        ROLE_BINDING,
        &audit_key(space, &edit.role, edit.version),
        &seq,
    )?;
    if edit.mutation == RoleMutation::ReplaceAuthority {
        let mut stop = record
            .policy
            .replacement
            .take()
            .map(|replacement| replacement.stop)
            .unwrap_or_default();
        stop.extend(edit.stop.iter().copied());
        record.policy.replacement = Some(Replacement {
            generation: edit.authority_generation,
            since: seq,
            stop,
        });
    }
    let role = edit.role.clone();
    crate::mention::keep_holders(ctx.tx, space, &record.policy, &role)?;
    // An existing loan may add targets to the holder's own list. A subsequent
    // narrowing of that list also binds outstanding loans (§12.2).
    let mut old_targets = BTreeMap::new();
    for signed in &record.policy.grants {
        if let Some(holder) = signed.statement.grantee()
            && let Some(id) = signed.statement.revocation.first()
        {
            old_targets
                .entry(holder)
                .or_insert_with(|| {
                    (
                        crate::authority::role_limits(&record.policy, holder, ctx.now).targets,
                        Vec::new(),
                    )
                })
                .1
                .push(id.clone());
        }
    }
    record.policy.departed.roles.remove(&role);
    record.policy.roles.insert(role, signed);
    for (holder, (old, ids)) in old_targets {
        let Some(targets) = crate::authority::role_limits(&record.policy, holder, ctx.now).targets
        else {
            continue;
        };
        if old.is_some_and(|prior| prior.is_subset(&targets)) {
            continue;
        }
        let cap = rtk_wake::WakeBounds {
            targets: Some(targets),
            ..Default::default()
        };
        for id in ids {
            record
                .policy
                .grant_wake_bounds
                .entry(id)
                .or_default()
                .intersect(&cap);
        }
    }
    prune_grants(&mut record.policy, ctx.now);
    crate::dispatch::realign_windows(ctx, &record)?;
    space::store(ctx.tx, &record)?;
    Ok(match audit.kind() {
        rtk_policy::RoleEditKind::Tightening | rtk_policy::RoleEditKind::Noop => Effect::Bounded,
        _ => Effect::Added,
    })
}

/// A tightening reaches every outstanding grant (§12.2): each sequenced grant whose issuer no
/// longer holds `grant:issue` and every right it granted at `at` is dropped, and its capability
/// revoked, at this sequenced position at every member. A later loosening does not restore it;
/// only a grant issued afterward has the loosened authority.
pub(crate) fn prune_grants(policy: &mut SpacePolicy, at: Timestamp) {
    let mut kept = Vec::with_capacity(policy.grants.len());
    let mut ended = Vec::new();
    for signed in std::mem::take(&mut policy.grants) {
        let issuance = &signed.statement;
        if first_expiry(issuance) <= at {
            // An expired grant counts nowhere; it is simply no longer carried.
        } else if policy.stands_behind(issuance, at) {
            kept.push(signed);
        } else {
            ended.push(signed);
        }
    }
    policy.grants = kept;
    retire(policy, ended, at);
    remember_wake_bounds(policy, at);
}

/// A later role edit cannot undo an earlier tightening of an outstanding
/// grant (§12.2). Keep only the intersection for grants that still exist.
fn remember_wake_bounds(policy: &mut SpacePolicy, at: Timestamp) {
    let mut retained = BTreeMap::new();
    for signed in &policy.grants {
        let grant = &signed.statement;
        let Some(id) = grant.revocation.first() else {
            continue;
        };
        if !grant
            .grants
            .iter()
            .any(|g| g.right.as_str().starts_with("wake:") || g.right.as_str() == "interrupt")
        {
            continue;
        }
        let mut limits = crate::authority::role_limits(policy, grant.issuer, at);
        if let Some(previous) = policy.grant_wake_bounds.get(id) {
            limits.intersect(previous);
        }
        if limits != Default::default() {
            retained.insert(id.clone(), limits);
        }
    }
    policy.grant_wake_bounds = retained;
}

/// Every check a grant issuance must pass, at its issuer before it is queued and at every member
/// when it is sequenced: one grantee who is a member, at most one grant per right, all for one
/// target and lifetime within the bound, issued under the current authority generation, by an
/// issuer that holds `grant:issue` and every right it grants under its own restrictions, to a
/// grantee that meets the template floor (§12.3, §25 F1).
fn check_grant_issuance(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    roster: &[DeviceCertificate],
    issuance: &GrantIssuance,
    issuer: crate::capability::Issuer,
    postures: &[Signed<crate::MemberPosture>],
) -> Result<()> {
    let policy = &record.policy;
    let (grantee, rights) = check_grant_record(record, issuance, issuer)?;
    if !policy.rights.contains_key(&grantee) {
        return Err(Outcome::Malformed.into());
    }
    crate::join_link::require_no_guest(policy, grantee)?;
    for grant in &issuance.grants {
        if grant.authority_generation != policy.authority_generation()
            || grant.issued_at > ctx.now.saturating_add(CLOCK_SKEW)
        {
            return Err(Outcome::PolicyDenied.into());
        }
    }
    let holder = grant_claims(record, issuance, issuer)?.holder;
    if !roster
        .iter()
        .any(|m| m.principal == grantee && m.device_key.to_bytes() == holder)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let own = crate::authority::constraints_on(record, issuance.issuer, ctx.now);
    if let Some(required) = grant_bounds(record, issuance.issuer, &rights, ctx.now)
        && !issuance
            .wake_bounds
            .as_ref()
            .is_some_and(|held| held.tightens(&required))
    {
        return Err(Outcome::PolicyDenied.into());
    }
    if !policy.stands_behind(issuance, ctx.now) || !own.is_subset(&issuance.constraints) {
        return Err(Outcome::PolicyDenied.into());
    }
    require_released(ctx, record.space, issuance.issuer)?;
    let conferred = newly(record, BTreeMap::from([(grantee, rights)]), ctx.now);
    crate::authority::check_floor(ctx, record, roster, &conferred, postures)
}

fn grants_wake(rights: &BTreeSet<Right>) -> bool {
    ["wake:normal", "wake:urgent", "wake:interrupt", "interrupt"]
        .iter()
        .any(|name| covers(rights, name))
}

/// A ceiling attached to a wake right must survive loosening (§12.2). Keep it
/// on the signed grant without turning it into a restriction on unrelated sends.
fn grant_bounds(
    record: &SpaceRecord,
    issuer: PrincipalId,
    rights: &BTreeSet<Right>,
    now: Timestamp,
) -> Option<rtk_wake::WakeBounds> {
    if !grants_wake(rights) {
        return None;
    }
    let limits = crate::authority::role_limits(&record.policy, issuer, now);
    (limits != Default::default()).then_some(limits)
}

/// What a grant record must be wherever it is read: one grantee, one right per grant, one target
/// and lifetime within the bound, and exactly what the capability it carries says (§12.3), so
/// that revoking or using the one is revoking or using the other.
fn check_grant_record(
    record: &SpaceRecord,
    issuance: &GrantIssuance,
    issuer: crate::capability::Issuer,
) -> Result<(PrincipalId, BTreeSet<Right>)> {
    let (Some(first), Some(grantee)) = (issuance.grants.first(), issuance.grantee()) else {
        return Err(Outcome::Malformed.into());
    };
    let rights: BTreeSet<Right> = issuance.grants.iter().map(|g| g.right.clone()).collect();
    if issuance.space != record.space
        || issuance.grants.len() > MAX_RIGHTS
        || rights.len() != issuance.grants.len()
        || issuance.revocation.is_empty()
        || issuance.revocation.len() > 64
        || issuance.constraints.len() > MAX_CONSTRAINTS
        || issuance
            .revocation
            .iter()
            .any(|id| id.is_empty() || id.len() > 128)
    {
        return Err(Outcome::Malformed.into());
    }
    for grant in &issuance.grants {
        // The bound depends on what the core registry says a right does, never on what an
        // endpoint registered beside it, so that every member bounds a grant alike.
        ScopedGrant::new(
            &OperationRegistry::core(),
            grant.grantee,
            grant.right.clone(),
            grant.target.clone(),
            grant.issued_at,
            grant.expiry,
            grant.authority_generation,
        )?;
        if grant.target != first.target
            || grant.issued_at != first.issued_at
            || grant.expiry != first.expiry
            || grant.authority_generation != first.authority_generation
        {
            return Err(Outcome::PolicyDenied.into());
        }
    }
    let claims = grant_claims(record, issuance, issuer)?;
    if claims.rights != rights
        || claims.constraints != issuance.constraints
        || Some(&claims.scopes) != target_scopes(record.space, &first.target).as_ref()
        || claims.authority_generation != first.authority_generation
        || claims.expires.as_millis() / 1000 != first.expiry.as_millis() / 1000
    {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok((grantee, rights))
}

fn capability_of(issuance: &GrantIssuance) -> Result<rtk_policy::CapabilityToken> {
    rtk_policy::CapabilityToken::from_bytes(issuance.capability.0.clone())
        .map_err(|_| SdkError::Outcome(Outcome::Malformed))
}

/// The claims of the capability a grant carries, signed by `issuer`, which must be the grant's: the
/// space's root for the creator, or the key that the issuer's own device certified.
fn grant_claims(
    record: &SpaceRecord,
    issuance: &GrantIssuance,
    issuer: crate::capability::Issuer,
) -> Result<rtk_policy::CapabilityClaims> {
    let token = capability_of(issuance)?;
    let its_own = match issuer.member {
        Some(member) => member == (issuance.issuer, issuance.device),
        None => record.policy.creator == issuance.issuer,
    };
    if !its_own || token.revocation_ids(issuer.root)? != issuance.revocation {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(token.claims(issuer.root)?)
}

/// The token scopes that say what `target` says, where a token can say it.
fn target_scopes(space: SpaceId, target: &GrantTarget) -> Option<BTreeSet<String>> {
    match target {
        GrantTarget::Space(named) if *named == space => {
            Some(crate::capability::scopes(space, None))
        }
        GrantTarget::Thread(named, thread) if *named == space => {
            Some(crate::capability::scopes(space, Some(*thread)))
        }
        _ => None,
    }
}

/// Apply one signed, sequenced grant issuance, checked as every member checks it at the sequenced
/// time: from this position on, the grantee's boundaries count it while it is live, its issuer
/// still stands behind it, and it is not revoked.
pub(crate) fn apply_grant_issuance(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    author: &Author,
    seq: Seq,
    bytes: &[u8],
) -> Result<()> {
    let Conferral {
        statement: signed,
        postures,
    } = rtk_codec::from_slice::<Conferral<GrantIssuance>>(bytes)?;
    let mut record = space::load(ctx.tx, space)?;
    let issuance = &signed.statement;
    if issuance.space != space {
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    author.made(&signed, issuance.issuer, issuance.device)?;
    let roster = space::roster(ctx, space)?;
    let issuer = crate::capability::certified(&record, &capability_of(issuance)?);
    // The certificate of the key may be what this device went on without, or an earlier one by which
    // this one was void for the others. Nothing certifies the space's own key. Where the issuer may not
    // grant this, it is void whoever certified the key.
    let (own, certified) = match &issuer {
        Ok(issuer) => match issuer.member {
            None => (true, None),
            Some(member) if member == (issuance.issuer, issuance.device) => {
                let at = crate::capability::certified_at(ctx.tx, space, &record.policy, member)?;
                (false, at)
            }
            Some(_) => (false, None),
        },
        Err(_) => (false, None),
    };
    if !own
        && record.policy.stands_behind(issuance, ctx.now)
        && crate::missed::lacks_key_of(ctx.tx, space, (issuance.device, certified), seq)?
    {
        ctx.unjudged.set(true);
    }
    let issuer = issuer?;
    check_grant_issuance(ctx, &record, &roster, issuance, issuer, &postures)?;
    record.policy.forget_expired(ctx.now);
    // A grant that can never count again is not carried: expired at this sequenced position, or
    // revoked in this space already. Every member decides this from the same sequenced inputs.
    let at = ctx.now;
    let grants = &mut record.policy.grants;
    grants.retain(|held| first_expiry(&held.statement) > at);
    if record.policy.revokes(issuance) {
        let ended = retire_with(&mut record.policy, issuance, at)?;
        rtk_env::log::note!(
            Info,
            rtk_env::log::Step::Policy,
            "prior revocation ends a late grant and its siblings",
            space,
            seq
        );
        crate::dispatch::realign_windows(ctx, &record)?;
        remember_revoked(ctx, (space, seq), ended.into_iter())?;
        return space::store(ctx.tx, &record);
    }
    if first_expiry(issuance) <= at
        || record
            .policy
            .grants
            .iter()
            .any(|held| held.statement.revocation == issuance.revocation)
    {
        return space::store(ctx.tx, &record);
    }
    if record.policy.grants.len() >= MAX_GRANTS
        || record.policy.reserved() + issuance.revocation.len() > MAX_REVOKED
    {
        return Err(Outcome::Overloaded.into());
    }
    record.policy.grants.push(signed);
    crate::dispatch::realign_windows(ctx, &record)?;
    space::store(ctx.tx, &record)
}

/// Every named role, grant and issuer certificate in a state this newly admitted device was
/// handed, checked as a receiver of each checks it, except for what only the log shows
/// ([`crate::newcomer`]): each is signed by a device its signer's authenticated history has,
/// names this space, keeps its bounds and says what the capability it carries says.
pub(crate) fn verify_held(ctx: &Ctx<'_>, space: SpaceId, policy: &SpacePolicy) -> Result<()> {
    let mismatch = || SdkError::Outcome(Outcome::HeaderMismatch);
    let mut record = space::load(ctx.tx, space)?;
    record.policy = policy.clone();
    if policy.roles.len() > MAX_ROLES
        || policy.grants.len() > MAX_GRANTS
        || policy.reserved()
            > MAX_REVOKED
                + policy
                    .unsequenced
                    .values()
                    .map(BTreeMap::len)
                    .sum::<usize>()
        || policy
            .unsequenced
            .values()
            .any(|own| own.len() > MAX_UNSEQUENCED)
        || policy.rights.len() > MAX_MEMBERS
    {
        return Err(Outcome::Malformed.into());
    }
    for (device, signed) in &policy.issuers {
        let key = &signed.statement;
        let place = rtk_proto::qualified_device(key.principal, key.device);
        if (key.device != *device && place != *device)
            || !signed_by(ctx, key.principal, |signer| {
                Ok(signed.verify(signer).map(|_| ())?)
            })?
            || key.space != space
        {
            return Err(mismatch());
        }
    }
    // As at each certificate: one key has one issuer.
    let roots: Vec<_> = policy
        .issuers
        .values()
        .map(|signed| signed.statement.root)
        .chain([policy.capability_root])
        .collect();
    if (1..roots.len()).any(|index| roots[index..].contains(&roots[index - 1])) {
        return Err(mismatch());
    }
    let mut generation = Generation(1);
    for (name, signed) in &policy.roles {
        let edit = &signed.statement;
        generation = generation.max(edit.authority_generation);
        if *name != edit.role
            || edit.space != space
            || edit.version == Generation(0)
            || edit.rights.len() > MAX_RIGHTS
            || !valid_constraints(edit)
            || edit.holders.len() > MAX_HOLDERS
            || edit
                .parents
                .iter()
                .any(|parent| !policy.roles.contains_key(parent))
            || !signed_by(ctx, edit.editor, |key| {
                Ok(signed.verify(key).map(|_| ())?)
            })?
        {
            return Err(mismatch());
        }
    }
    if policy.authority_generation() != generation {
        return Err(mismatch());
    }
    for signed in &policy.grants {
        let issuance = &signed.statement;
        // No member holds both: whichever came later ended the grant.
        if policy.revokes(issuance) {
            return Err(mismatch());
        }
        if !signed_by(ctx, issuance.issuer, |key| {
            Ok(signed.verify(key).map(|_| ())?)
        })? {
            return Err(mismatch());
        }
        let issuer = crate::capability::certified(&record, &capability_of(issuance)?)?;
        let (grantee, _) = check_grant_record(&record, issuance, issuer)?;
        let holder = grant_claims(&record, issuance, issuer)?.holder;
        // A grantee that left may be unknown here; its grant counts for no member then.
        if let Some(facts) = crate::facts::load(ctx.tx, grantee)?
            && !facts.keys().any(|key| key.to_bytes() == holder)
        {
            return Err(mismatch());
        }
    }
    crate::join_link::verify_held(ctx, space, policy)
}

/// Whether the state `now` can have come from what this device knew of the same space when it stopped:
/// nothing in it is older, and whoever signed a role or a policy new to this device held the right to,
/// in a state it knew or by documents already accepted here. Grants are not asked for that: the members
/// keep one whose issuer's right ran out, and it counts only while its issuer could give it
/// ([`SpacePolicy::stands_behind`]). By the same rule a grant in `now` shows that whoever got it was
/// entitled, if it is for the whole space and nobody took it back.
///
/// That is the state it `held`. Where it had a hole, it may have taken a change for valid that lost
/// against the missing one, and what followed from that: a new authority generation, or that somebody's
/// grants ended. So `now` may refute what is held, by other content under the same number, though never by
/// a lower one. Then the last state that the device `shared` with the others counts in its place
/// ([`crate::missed::shared`]).
///
/// A device that returns to a space takes its state from one member. What the log would have shown
/// it, who was entitled to each change, it cannot see any more, so this member could hand itself a
/// role. A chain whose middle nobody holds any more (a role somebody entitled gave, changed again by
/// its holder) is refused as well: then the device stays stopped.
pub(crate) fn continues(
    ctx: &Ctx<'_>,
    shared: Option<(&SpacePolicy, &Signed<space::PolicyStatement>)>,
    (held, read): (&SpacePolicy, &Signed<space::PolicyStatement>),
    (new, statement): (&SpacePolicy, &Signed<space::PolicyStatement>),
) -> Result<bool> {
    let at = ctx.now;
    let (old, last) = shared.unwrap_or((held, read));
    if new.generation < held.generation
        || held.roles.iter().any(|(name, role)| {
            new.roles
                .get(name)
                .is_none_or(|new| new.statement.version < role.statement.version)
        })
        || held.authority.iter().any(|(principal, snapshot)| {
            new.authority
                .get(principal)
                .is_none_or(|new| new.statement.generation < snapshot.statement.generation)
        })
    {
        return Ok(false);
    }
    let newer = |old: Generation, new: Generation, same: bool| new > old || new == old && same;
    let ended = |id: &Vec<u8>| new.all_revoked().any(|(held, _)| held == id);
    if new.creator != old.creator
        || new.capability_root != old.capability_root
        || new.generation < old.generation
        || new.authority_generation() < old.authority_generation()
        || old
            .all_revoked()
            .any(|(id, until)| *until > at && !ended(id))
        || !old.roles.iter().all(|(name, held)| {
            new.roles.get(name).is_some_and(|role| {
                newer(held.statement.version, role.statement.version, role == held)
            })
        })
        || !old.authority.iter().all(|(principal, held)| {
            new.authority.get(principal).is_some_and(|snapshot| {
                newer(
                    held.statement.generation,
                    snapshot.statement.generation,
                    snapshot == held,
                )
            })
        })
    {
        return Ok(false);
    }
    // Nor may a departure be forgotten: what a member that left held by name would count again.
    let remembers = |old: &SpacePolicy| {
        old.departed.snapshots.iter().all(|principal| {
            new.departed.snapshots.contains(principal)
                || new.authority.get(principal) != old.authority.get(principal)
        }) && old.departed.roles.iter().all(|(role, left)| {
            let kept = new.departed.roles.get(role);
            new.roles.get(role) != old.roles.get(role)
                || kept.is_some_and(|kept| kept.is_superset(left))
        })
    };
    if !remembers(old) || !remembers(held) {
        return Ok(false);
    }
    // A role can have loosened since it restricted a loan. Only a new
    // capability starts without the old one's accumulated limits (§12.2).
    let keeps_limits = |prior: &SpacePolicy| {
        prior.grants.iter().all(|signed| {
            let grant = &signed.statement;
            let Some(id) = grant.revocation.first() else {
                return true;
            };
            first_expiry(grant) < at
                || prior.grant_wake_bounds.get(id).is_none_or(|bound| {
                    ended(id)
                        || new
                            .grant_wake_bounds
                            .get(id)
                            .is_some_and(|next| next.tightens(bound))
                })
        })
    };
    if !keeps_limits(old) || !keeps_limits(held) {
        return Ok(false);
    }
    // Snapshots are the creator's alone, and were checked to be. Whoever joined since has a
    // member's default rights until a document says otherwise.
    // What anybody revoked shows nothing, whether this device read it or the state says it.
    let mut revoked = crate::facts::marks_in(ctx, statement.statement.space)?.revoked;
    revoked.extend(
        [old, new]
            .iter()
            .flat_map(|of| of.all_revoked().map(|(id, _)| id.clone())),
    );
    let stands = |grant: &Signed<GrantIssuance>| {
        let ids = &grant.statement.revocation;
        !ids.iter().any(|id| revoked.contains(id))
    };
    let given = |grant: &&Signed<GrantIssuance>| {
        let mut grants = grant.statement.grants.iter();
        stands(grant)
            && grants.all(|grant| grant.authority_generation >= new.authority_generation())
    };
    // What this device holds counts, unless the new state refutes it: a role of the same version with other
    // content was an edit that lost. Then the shared one counts. A grant that such an edit ended here needs
    // no such step, because the new state still has it.
    let mut base = space::load(ctx.tx, statement.statement.space)?;
    base.policy = held.clone();
    for (name, role) in &held.roles {
        let new = new.roles.get(name);
        if new == Some(role) || new.is_none_or(|new| new.statement.version > role.statement.version)
        {
            continue;
        }
        base.policy.roles.remove(name);
        if let Some(role) = old.roles.get(name) {
            base.policy.roles.insert(name.clone(), role.clone());
            let left = old.departed.roles.get(name).into_iter().flatten();
            let known = base.policy.departed.roles.entry(name.clone()).or_default();
            known.extend(left);
        }
    }
    base.policy.authority = new.authority.clone();
    for principal in new.rights.keys() {
        arrived(&mut base.policy, *principal, None);
    }
    base.policy.grants.retain(stands);
    let grants = new.grants.iter().filter(given);
    base.policy.grants.extend(grants.cloned());
    // No older grant counts any more.
    let current = held.authority_generation().min(new.authority_generation());
    // Somebody may have been entitled by what counted before, or by what counts now: a later document may
    // have ended the right an earlier one was written under. The second of these is what is shown so far.
    let mut states = [base.clone(), base];
    let mut roles: Vec<_> = new.roles.iter().collect();
    roles.retain(|(name, role)| held.roles.get(*name) != Some(*role));
    let entitled = |states: &mut [SpaceRecord; 2], principal, right, under: Generation| {
        let right = Right::new(right).map_err(|_| Outcome::Malformed)?;
        for state in states {
            state.policy.replacement = Some(Replacement {
                generation: under.max(current),
                since: Seq(0),
                stop: BTreeSet::new(),
            });
            if crate::authority::may(ctx, state, principal, &right)? {
                return Ok(true);
            }
        }
        Ok::<_, SdkError>(false)
    };
    while !roles.is_empty() {
        let mut left = Vec::new();
        for (name, role) in &roles {
            let edit = &role.statement;
            // Nor does a grant older than the generation the edit was made under. A replacement is made
            // under the one before it.
            let mut under = edit.authority_generation;
            if edit.mutation == RoleMutation::ReplaceAuthority {
                under = Generation(under.0.saturating_sub(1));
            }
            if entitled(&mut states, edit.editor, edit.mutation.right(), under)? {
                let shown = &mut states[1].policy.roles;
                shown.insert((*name).clone(), (*role).clone());
            } else {
                left.push((*name, *role));
            }
        }
        if left.len() == roles.len() {
            return Ok(false);
        }
        roles = left;
    }
    states[1].policy.departed = new.departed.clone();
    states[1].policy.changes = new.changes.clone();
    if statement != last && statement != read {
        let device = statement.statement.creator_device;
        let later = statement.statement.generation > last.statement.generation;
        let Some(author) = crate::facts::signed_by(ctx.tx, device, statement)?.filter(|_| later)
        else {
            return Ok(false);
        };
        return entitled(&mut states, author, "space:admin", current);
    }
    Ok(true)
}

/// This device took `new` for what it `held`, and knew `shared` from before its first hole. Forget where
/// it read each version of a role since that is another one now: it read an edit that lost.
pub(crate) fn forget_bindings(
    tx: &Tx<'_>,
    space: SpaceId,
    (shared, held): (&SpacePolicy, &SpacePolicy),
    new: &SpacePolicy,
) -> Result<()> {
    for (name, role) in &held.roles {
        if new.roles.get(name) == Some(role) {
            continue;
        }
        let from = shared
            .roles
            .get(name)
            .map_or(0, |role| role.statement.version.0);
        for version in from.saturating_add(1)..=role.statement.version.0 {
            tx.delete(ROLE_BINDING, &audit_key(space, name, Generation(version)))?;
        }
    }
    Ok(())
}

/// The audited record of a role version this endpoint applied or was given.
pub(crate) fn audit(tx: &Tx<'_>, edit: &RoleEdit) -> Result<Option<rtk_policy::RoleEditRecord>> {
    tx.get(ROLE_AUDIT, &audit_key(edit.space, &edit.role, edit.version))
}

/// Keep the audited record of a role version.
pub(crate) fn keep_audit(
    tx: &Tx<'_>,
    edit: &RoleEdit,
    audit: &rtk_policy::RoleEditRecord,
) -> Result<()> {
    tx.put(
        ROLE_AUDIT,
        &audit_key(edit.space, &edit.role, edit.version),
        audit,
    )
}

/// `policy` with only the named roles and grants whose signer this endpoint can authenticate: what
/// an invitation's copy may justify its inviter by.
pub(crate) fn authentic(ctx: &Ctx<'_>, mut policy: SpacePolicy) -> Result<SpacePolicy> {
    for (name, signed) in std::mem::take(&mut policy.roles)
        .into_iter()
        .take(MAX_ROLES)
    {
        if signed_by(ctx, signed.statement.editor, |key| {
            Ok(signed.verify(key).map(|_| ())?)
        })? {
            policy.roles.insert(name, signed);
        }
    }
    for signed in std::mem::take(&mut policy.grants)
        .into_iter()
        .take(MAX_GRANTS)
    {
        if signed_by(ctx, signed.statement.issuer, |key| {
            Ok(signed.verify(key).map(|_| ())?)
        })? {
            policy.grants.push(signed);
        }
    }
    Ok(policy)
}

/// Whether `verify` accepts a key `principal` certified for one of its devices at any time: a
/// document stays authentic when the device that signed it has rotated its key or left. No
/// recorded history is no signature; a fault of this endpoint's own storage is an error.
pub(crate) fn signed_by(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    verify: impl Fn(&VerifyingKey) -> Result<()>,
) -> Result<bool> {
    let Some(facts) = crate::facts::load(ctx.tx, principal)? else {
        return Ok(false);
    };
    for key in facts.keys() {
        if crate::receive::verdict(verify(key))?.is_ok() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The live sequenced grant a verified capability carries, if it carries one. A capability attenuated
/// from a grant's appends its own identifiers to the grant's and is still that grant.
pub(crate) fn issuance<'a>(
    record: &'a SpaceRecord,
    revocation: &[Vec<u8>],
) -> Option<&'a GrantIssuance> {
    record
        .policy
        .grants
        .iter()
        .map(|held| &held.statement)
        .find(|issuance| revocation.starts_with(&issuance.revocation))
}

/// Whether replacement authority still lets a capability of `generation` count (§12.2): it
/// refuses one minted under an older authority generation. A request that was in flight when the
/// replacement was sequenced continues under its original limits, unless the operator named it to
/// stop at its next safe point; this check is that safe point. A stopped request's work resumes
/// under the new generation as a child request with a new capability.
pub(crate) fn require_generation(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    generation: Generation,
    request: Option<RequestId>,
) -> Result<()> {
    let Some(replacement) = &record.policy.replacement else {
        return Ok(());
    };
    if generation >= replacement.generation {
        return Ok(());
    }
    if let Some(request) = request
        && !replacement.stop.contains(&request)
        && crate::request::load(ctx.tx, record.space, request)?
            .is_some_and(|held| held.annotation.statement.seq < replacement.since)
    {
        return Ok(());
    }
    Err(Outcome::PolicyDenied.into())
}

/// Whether `rights` covers the named right.
pub(crate) fn covers(rights: &BTreeSet<Right>, name: &str) -> bool {
    Right::new(name).is_ok_and(|required| rights.iter().any(|right| right.covers(&required)))
}

/// The roles of `roles` that `principal` holds, with their parents, while each is live at `now`,
/// without those that no longer count for it by name (`lapsed`).
/// Without a time, a role that expires counts nowhere.
fn held_roles<'a>(
    roles: &BTreeMap<&str, &'a RoleEdit>,
    principal: PrincipalId,
    lapsed: &dyn Fn(&str) -> bool,
    now: Option<Timestamp>,
) -> impl Iterator<Item = &'a RoleEdit> + use<'a> {
    let live = |edit: &RoleEdit| {
        edit.expires
            .is_none_or(|expires| now.is_some_and(|now| now < expires))
    };
    let mut pending: Vec<&str> = roles
        .values()
        .filter(|edit| edit.holders.contains(&principal) && !lapsed(&edit.role))
        .map(|edit| edit.role.as_str())
        .collect();
    let mut seen: BTreeMap<&str, &'a RoleEdit> = BTreeMap::new();
    while let Some(name) = pending.pop() {
        if let Some(edit) = roles.get(name).copied()
            && live(edit)
            && seen.insert(edit.role.as_str(), edit).is_none()
        {
            pending.extend(edit.parents.iter().map(String::as_str));
        }
    }
    seen.into_values()
}

impl SpacePolicy {
    /// The space's current authority generation (§12.2): the one the latest replacement issued.
    pub(crate) fn authority_generation(&self) -> Generation {
        self.replacement
            .as_ref()
            .map_or(Generation(1), |replacement| replacement.generation)
    }

    /// The current version of every named role, by name.
    fn role_table(&self) -> BTreeMap<&str, &RoleEdit> {
        self.roles
            .iter()
            .map(|(name, signed)| (name.as_str(), &signed.statement))
            .collect()
    }

    /// The named roles `principal` holds, with their parents, while each is live at `now`.
    pub(crate) fn roles_of(
        &self,
        principal: PrincipalId,
        now: Option<Timestamp>,
    ) -> impl Iterator<Item = &RoleEdit> {
        held_roles(
            &self.role_table(),
            principal,
            &|role| self.lapsed(role, principal),
            now,
        )
    }

    /// What holding `role` confers at `now`, by itself and by its parents.
    pub(crate) fn conferred_by(&self, role: &str, now: Timestamp) -> BTreeSet<Right> {
        let mut rights = BTreeSet::new();
        let mut seen = BTreeSet::new();
        let mut pending = vec![role];
        while let Some(name) = pending.pop() {
            if let Some(edit) = self.roles.get(name).map(|signed| &signed.statement)
                && edit.expires.is_none_or(|end| now < end)
                && seen.insert(name)
            {
                rights.extend(edit.rights.iter().cloned());
                pending.extend(edit.parents.iter().map(String::as_str));
            }
        }
        rights
    }

    /// Whether `principal` left the space since `role`'s current version named it as a holder.
    pub(crate) fn lapsed(&self, role: &str, principal: PrincipalId) -> bool {
        self.departed
            .roles
            .get(role)
            .is_some_and(|gone| gone.contains(&principal))
    }

    /// The issuer's rules for `principal` as they count now. Those from before it last left, and
    /// those for a guest, keep what they took from it and confer nothing: its rights are the member's default ones, less
    /// whatever the rules had already withheld of those.
    pub(crate) fn rules(
        &self,
        principal: PrincipalId,
    ) -> Option<std::borrow::Cow<'_, crate::authority::AuthorityRules>> {
        use std::borrow::Cow;
        let rules = &self.authority.get(&principal)?.statement.rules;
        if !self.departed.snapshots.contains(&principal) && !self.is_guest(principal) {
            return Some(Cow::Borrowed(rules));
        }
        let rights = rules.rights.as_ref().map(|given| {
            space::expected_rights(self, principal)
                .into_iter()
                .filter(|right| given.iter().any(|given| given.covers(right)))
                .collect()
        });
        Some(Cow::Owned(crate::authority::AuthorityRules {
            rights,
            grants: Vec::new(),
            export_grants: Vec::new(),
            contained_secret_uses: BTreeSet::new(),
            host_exports: false,
            ..rules.clone()
        }))
    }

    /// Every identifier revoked in the space, with the time until which it is kept.
    pub(crate) fn all_revoked(&self) -> impl Iterator<Item = (&Vec<u8>, &Timestamp)> {
        self.revoked
            .iter()
            .chain(self.unsequenced.values().flatten())
    }

    /// Whether somebody revoked what `grant` carries, before it came or after.
    fn revokes(&self, grant: &GrantIssuance) -> bool {
        self.all_revoked()
            .any(|(id, _)| grant.revocation.contains(id))
    }

    fn forget_expired(&mut self, at: Timestamp) {
        self.revoked.retain(|_, until| *until > at);
        for own in self.unsequenced.values_mut() {
            own.retain(|_, until| *until > at);
        }
        self.unsequenced.retain(|_, own| !own.is_empty());
    }

    /// The identifiers reserved for sequenced grants, live and revoked.
    fn reserved(&self) -> usize {
        self.revoked.len()
            + self
                .grants
                .iter()
                .map(|grant| grant.statement.revocation.len())
                .sum::<usize>()
    }

    /// Whether the issuer of a sequenced grant still stands behind it at `now`: it holds
    /// `grant:issue` and every right it granted, none of them denied to it. A tightening of the
    /// issuer reaches every grant it issued this way (§12.2).
    fn stands_behind(&self, issuance: &GrantIssuance, now: Timestamp) -> bool {
        self.exercises(issuance.issuer, "grant:issue", now)
            && issuance
                .grants
                .iter()
                .all(|grant| self.exercises(issuance.issuer, grant.right.as_str(), now))
    }

    /// The sequenced grants to `principal` that count at `now`: issued under the current
    /// authority generation, by an issuer that still stands behind them. Their target and
    /// lifetime, and what restricts their issuer's own actions, are the evaluator's to check at
    /// the boundary.
    pub(crate) fn live_issuances(
        &self,
        principal: PrincipalId,
        now: Timestamp,
    ) -> impl Iterator<Item = &GrantIssuance> {
        let generation = self.authority_generation();
        let guest = self.is_guest(principal);
        self.grants
            .iter()
            .filter(move |_| !guest)
            .map(|signed| &signed.statement)
            .filter(move |issuance| {
                issuance.grantee() == Some(principal)
                    && issuance
                        .grants
                        .iter()
                        .all(|grant| grant.authority_generation >= generation)
                    && self.stands_behind(issuance, now)
            })
    }
}

/// Follow the roster after a commit that took out the leaves in `removes` (§12.2). A device whose
/// leaf is gone certifies no key any more, and the grants it issued under that key end with it, also
/// where its principal made the space: only what stands under the space's own key stays;
/// one readmitted with a fresh leaf (§4.6) certifies a key anew. A principal that lost its last
/// device leaves the table of members, the grants to it end, and what roles and an authority
/// snapshot conferred on it by name lapses.
pub(crate) fn follow_roster(
    policy: &mut SpacePolicy,
    roster: &[DeviceCertificate],
    removes: &[DeviceCertificate],
    at: Timestamp,
) {
    policy.issuers.retain(|_, issuer| {
        let of = (issuer.statement.principal, issuer.statement.device);
        let is_its = |member: &DeviceCertificate| (member.principal, member.device) == of;
        roster.iter().any(is_its) && !removes.iter().any(is_its)
    });
    crate::reporting::follow_roster(policy, roster);
    let left: BTreeSet<PrincipalId> = removes
        .iter()
        .map(|removed| removed.principal)
        .filter(|left| roster.iter().all(|member| member.principal != *left))
        .collect();
    crate::join_link::drop_lapsed(policy, at);
    for principal in &left {
        crate::join_link::departed(policy, *principal);
        lapse(policy, *principal);
        policy.rights.remove(principal);
    }
    let (kept, ended): (Vec<_>, Vec<_>) =
        std::mem::take(&mut policy.grants)
            .into_iter()
            .partition(|grant| {
                let grant = &grant.statement;
                (policy.issuer(grant.issuer, grant.device).is_some()
                    || crate::capability::under_space(policy, grant))
                    && grant
                        .grantee()
                        .is_none_or(|grantee| !left.contains(&grantee))
            });
    policy.grants = kept;
    retire(policy, ended, at);
}

/// `principal` joins, with the rights a member has by default unless it is one already. With a
/// `redemption` it comes by a join link, as that link's guest (§13.5).
pub(crate) fn arrived(
    policy: &mut SpacePolicy,
    principal: PrincipalId,
    redemption: Option<&Signed<rtk_links::ticket::Redemption>>,
) {
    if let Some(redemption) = redemption {
        crate::join_link::arrived(policy, &redemption.statement);
    }
    let rights = space::expected_rights(policy, principal);
    policy.rights.entry(principal).or_insert(rights);
}

fn lapse(policy: &mut SpacePolicy, principal: PrincipalId) {
    for (name, role) in &policy.roles {
        if role.statement.holders.contains(&principal) {
            policy
                .departed
                .roles
                .entry(name.clone())
                .or_default()
                .insert(principal);
        }
    }
    if policy.authority.contains_key(&principal) {
        policy.departed.snapshots.insert(principal);
    }
}

/// Require this principal's controller set to have signed `statement` at its use threshold.
pub(crate) fn require_use_threshold(
    ctx: &Ctx<'_>,
    statement: &SignedControllerStatement,
) -> Result<()> {
    let set = current_controller_set(ctx)?;
    require_use_from(ctx, &set, statement)
}

pub(crate) fn require_use_from(
    ctx: &Ctx<'_>,
    set: &ControllerSet,
    statement: &SignedControllerStatement,
) -> Result<()> {
    let count = signatures(ctx, set, statement)?;
    if count == 0 || count < usize::from(set.use_threshold()) {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(())
}

/// Whether enough controllers of its principal, this endpoint's own or another member, signed the
/// high-risk `statement` for it to count at once (F1): two keys, or the use threshold if that is
/// higher, of the set its identity journal put in force here, or of its credential's where no journal
/// entry was read.
pub(crate) fn counts_at_once(ctx: &Ctx<'_>, statement: &SignedControllerStatement) -> Result<bool> {
    let principal = statement.statement.principal;
    let set = match crate::identity_journal::set_in_force(ctx.tx, principal)? {
        Some(set) => Some(set),
        None => crate::facts::load(ctx.tx, principal)?
            .and_then(|facts| facts.credential.statement.controller_set),
    };
    let Some(set) = set else { return Ok(false) };
    let count = crate::receive::verdict(signatures(ctx, &set, statement))?.unwrap_or(0);
    Ok(rtk_identity::effective_without_window(
        &set,
        &statement.statement.body,
        count,
    ))
}

/// How many keys of `set` signed `statement`.
fn signatures(
    ctx: &Ctx<'_>,
    set: &ControllerSet,
    statement: &SignedControllerStatement,
) -> Result<usize> {
    Ok(signers(ctx, set, statement)?.len())
}

fn signers(
    ctx: &Ctx<'_>,
    set: &ControllerSet,
    statement: &SignedControllerStatement,
) -> Result<Vec<rtk_proto::ControllerKeyId>> {
    // The statement is of now, so a revoked key signs none, whatever later date a clock that ran
    // ahead gave the revocation (§4.7).
    let mut bindings = crate::identity_bindings::live(ctx, statement.statement.principal)?;
    bindings.retain(|binding| binding.revocation().is_none());
    Ok(rtk_identity::valid_controller_signers(
        set,
        statement,
        &bindings,
        ctx.now,
        ctx.now,
        crate::facts::marks(ctx.tx)?
            .kt_at
            .unwrap_or(Timestamp::from_millis(0)),
        ctx.bounds()?.kt_max_staleness(),
        Some(ctx.inner.webauthn()),
    )?)
}

// Both device and controller narrowings have the same effect at every delivery boundary.
pub(crate) fn install_narrowing(ctx: &mut Ctx<'_>, manifest: &ConsentManifest) -> Result<()> {
    let old = in_force(ctx)?;
    rtk_policy::validate_narrowing(&old, manifest)?;
    crate::consent::changing(ctx)?;
    crate::consent_review::narrows(ctx, manifest)?;
    crate::identity_bindings::retain_manifest(ctx, &old)?;
    let denied = crate::consent_review::denied_here(ctx, Some(&old), manifest)?;
    crate::blocks::decided(ctx, &denied)?;
    crate::blocks::edited(ctx, &old, manifest)?;
    ctx.tx.put(kind::SINGLETON, b"consent-manifest", manifest)
}

/// A routine controller statement at this endpoint: a narrowing or an `ask` answer, signed by
/// the set's use threshold. Everything else is an authority event of the principal's journal.
fn apply_routine(
    ctx: &mut Ctx<'_>,
    statement: SignedControllerStatement,
) -> Result<ControllerWrite> {
    let principal = ctx.principal()?;
    if statement.statement.principal != principal {
        return Err(SdkError::Outcome(Outcome::NotAdmitted));
    }
    if !matches!(
        statement.statement.body,
        ControllerStatementBody::ConsentNarrow(_) | ControllerStatementBody::AskAnswer { .. }
    ) {
        return Err(Outcome::JournalUnavailable.into());
    }
    require_use_threshold(ctx, &statement)?;
    match &statement.statement.body {
        ControllerStatementBody::AskAnswer { proposal, answer } => {
            let held = crate::ceremony::pending(ctx.tx, *proposal)?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            if held.principal != principal {
                return Err(Outcome::PolicyDenied.into());
            }
            let space = match crate::ceremony::decision(&held)? {
                crate::TypedDecision::Incoming(inquiry) => {
                    if inquiry.answer(*proposal, *answer) != statement.statement.body {
                        return Err(Outcome::JournalUnavailable.into());
                    }
                    crate::consent_ask::decide(ctx, &held, &inquiry, *answer)?;
                    return Ok(ControllerWrite::Applied);
                }
                crate::ceremony::TypedDecision::AirlockAsk(value) => value.space,
                crate::ceremony::TypedDecision::IntroductionAccept(value) => value.space,
                _ => return Err(Outcome::Malformed.into()),
            };
            crate::space::answer_airlock(ctx, space, *proposal, *answer)?;
        }
        ControllerStatementBody::ConsentNarrow(manifest) => {
            install_narrowing(ctx, manifest)?;
            crate::blocks::tell(ctx, None)?;
        }
        _ => return Err(Outcome::JournalUnavailable.into()),
    }
    Ok(ControllerWrite::Applied)
}

/// The manifest in force. Without one, an empty version 0 stands for the defaults of §12.9,
/// which decide whatever no rule says: a first restriction starts from it.
fn in_force(ctx: &Ctx<'_>) -> Result<ConsentManifest> {
    Ok(crate::ops::consent_config(ctx.tx)?
        .0
        .unwrap_or(ConsentManifest {
            principal: ctx.principal()?,
            version: 0,
            base_version: None,
            rules: Vec::new(),
            issued_at: ctx.now,
        }))
}

/// F3 requires a separated key among those that actually signed the
/// opt-in. The deployment declaration binds each location to a key ID.
pub(crate) fn bridge_signer(ctx: &Ctx<'_>, statement: &SignedControllerStatement) -> Result<()> {
    if ctx.identity()?.credential.statement.kind != rtk_proto::PrincipalKind::Agent {
        return Ok(());
    }
    match statement.statement.body.opened() {
        ControllerStatementBody::BridgeOptIn { target, expiry, .. } => {
            crate::consent_review::bounded_opt_in(ctx, target, *expiry)?
        }
        ControllerStatementBody::ConsentReplace(next)
        | ControllerStatementBody::ConsentLoosen(next)
        | ControllerStatementBody::ConsentReset { manifest: next, .. } => {
            let old = in_force(ctx)?;
            let mut added = false;
            for rule in &next.rules {
                if rule.decision() == rtk_proto::ConsentDecision::Allow
                    && let Some(target) = rule.bridge()
                    && !old.rules.contains(rule)
                {
                    crate::consent_review::bounded_opt_in(
                        ctx,
                        target,
                        rule.expiry().ok_or(Outcome::PolicyDenied)?,
                    )?;
                    added = true;
                }
            }
            if !added {
                return Ok(());
            }
        }
        _ => return Ok(()),
    }
    let posture = crate::posture::current(
        ctx.tx,
        &ctx.inner.trust,
        (ctx.principal()?, ctx.inner.device),
        ctx.now,
    )?
    .ok_or(Outcome::SeparationRequired)?;
    // Applying a journal entry already runs inside settle. Replay only
    // the controller facts here, without applying the entry again.
    let set = crate::identity_journal::state_of(ctx, ctx.principal()?)?
        .controller_set
        .ok_or(Outcome::SeparationRequired)?;
    let signed = signers(ctx, &set, statement)?;
    if !posture.controllers.iter().any(|location| {
        !location.on_agent_host
            && matches!(
                location.separation,
                rtk_types::ControllerSeparation::Cc1 | rtk_types::ControllerSeparation::Cc2
            )
            && location.key.id().is_ok_and(|id| signed.contains(&id))
    }) {
        return Err(Outcome::SeparationRequired.into());
    }
    Ok(())
}

/// Refuse a statement whose local effect could not apply now: a loosening or replacement that
/// was made from another decision than the one in force fails its compare-and-set before it is
/// journaled (§12.9), and an agent's allowance or opt-in that lasts too long is no version at all.
pub(crate) fn check_effect(ctx: &Ctx<'_>, statement: &SignedControllerStatement) -> Result<()> {
    bridge_signer(ctx, statement)?;
    match statement.statement.body.opened() {
        ControllerStatementBody::ConsentLoosen(manifest)
        | ControllerStatementBody::ConsentReplace(manifest) => {
            crate::consent_review::replacement(ctx, manifest)?;
        }
        ControllerStatementBody::ConsentReset { follows, manifest } => {
            if *follows != crate::identity_journal::last_consent(ctx, ctx.principal()?, None)? {
                return Err(Outcome::CasConflict.into());
            }
            crate::consent_review::starts_anew(ctx, manifest, ctx.now)?;
        }
        ControllerStatementBody::BridgeOptIn { target, expiry, .. } => {
            crate::consent_review::bounded_opt_in(ctx, target, *expiry)?;
        }
        ControllerStatementBody::LiftThread { .. } => check_lift(ctx, statement)?,
        ControllerStatementBody::DerivativeLoosen { space, base, value } => {
            crate::derivation::check_base(ctx, *space, *base, *value)?;
        }
        ControllerStatementBody::DerivativeRelax { target, .. } => {
            let held = crate::receive::message(ctx.tx, target.space, target.seq)?
                .ok_or(Outcome::NotFound)?;
            if held.sender != ctx.principal()? || held.reference() != *target || !held.has_content()
            {
                return Err(Outcome::PolicyDenied.into());
            }
        }
        ControllerStatementBody::MentionPull { .. } => return Err(Outcome::PolicyDenied.into()),
        _ => {}
    }
    Ok(())
}

/// The local effect of a controller statement that took effect (§12.9): a consent narrowing,
/// loosening or replacement, a bridge opt-in, a derivative relaxation. A set change takes
/// effect through the replayed controller set, a role binding through the binding store, and a
/// reveal through the secret path that verifies its window; none has another local effect.
pub(crate) fn apply_effect(ctx: &Ctx<'_>, statement: &SignedControllerStatement) -> Result<()> {
    bridge_signer(ctx, statement)?;
    match statement.statement.body.opened() {
        // Routine statements go through apply_routine, never journal replay.
        ControllerStatementBody::ConsentNarrow(_) => return Err(Outcome::JournalUnavailable.into()),
        ControllerStatementBody::ConsentLoosen(manifest)
        | ControllerStatementBody::ConsentReplace(manifest) => {
            // The journal and our sealed copy can arrive in either order.
            // A still missing version is not a permanent CAS failure.
            let next = match crate::consent_review::replacement(ctx, manifest) {
                Err(SdkError::Outcome(Outcome::CasConflict))
                    if manifest.base_version.unwrap_or(0) > in_force(ctx)?.version =>
                {
                    return Err(Outcome::PolicyInputStale.into());
                }
                result => result?,
            };
            put_in_force(ctx, statement, next)?;
        }
        ControllerStatementBody::BridgeOptIn {
            target,
            space,
            expiry,
        } => {
            crate::consent_review::bounded_opt_in(ctx, target, *expiry)?;
            let manifest = in_force(ctx)?;
            let rule = rtk_proto::ConsentRule::new(
                rtk_proto::ConsentSubject::ViaBridge,
                rtk_proto::ConsentAction::Derivatives,
                rtk_proto::ConsentDecision::Allow,
                None,
                space.map_or(
                    rtk_proto::ConsentScope::Global,
                    rtk_proto::ConsentScope::Space,
                ),
                Some(*expiry),
                false,
                Some(target.clone()),
                None,
            )?;
            crate::identity_bindings::retain_manifest(ctx, &manifest)?;
            let mut next = manifest;
            next.base_version = Some(next.version);
            next.version = next.version.saturating_add(1);
            next.issued_at = ctx.now;
            crate::consent_review::lift_withdrawals(ctx, statement, &rule, &mut next.rules)?;
            next.rules.push(rule);
            ctx.tx.put(kind::SINGLETON, b"consent-manifest", &next)?;
        }
        ControllerStatementBody::DerivativeRelax { .. }
        | ControllerStatementBody::LiftThread { .. }
        | ControllerStatementBody::DerivativeLoosen { .. } => {
            crate::derivation::schedule(ctx, statement)?;
        }
        ControllerStatementBody::RoleBinding(_) => {
            crate::identity_bindings::install_authorized(ctx, statement)?;
        }
        // The one is not known here, and the other counts by its place in the journal ([`start_anew`]).
        ControllerStatementBody::ConsentSealed(_)
        | ControllerStatementBody::ConsentReset { .. } => {
            return Err(Outcome::PolicyInputStale.into());
        }
        ControllerStatementBody::ControllerChange { .. }
        | ControllerStatementBody::Veto { .. }
        | ControllerStatementBody::AskAnswer { .. }
        | ControllerStatementBody::MentionPull { .. }
        | ControllerStatementBody::RevealAllow { .. }
        | ControllerStatementBody::DispatchAllow { .. }
        | ControllerStatementBody::Approval { .. }
        | ControllerStatementBody::Reveal { .. } => {}
    }
    Ok(())
}

/// Put `next` in force as `statement`, with the denials that its controller cannot have seen. What it
/// replaces is kept, also where that is no version yet: a statement that turns out to be signed with a
/// compromised key leads back to it (§4.11).
fn put_in_force(
    ctx: &Ctx<'_>,
    statement: &SignedControllerStatement,
    next: ConsentManifest,
) -> Result<()> {
    let next = crate::consent_review::keep_denials(ctx, statement, next)?;
    crate::consent::changing(ctx)?;
    crate::identity_bindings::retain_manifest(ctx, &in_force(ctx)?)?;
    ctx.tx.put(kind::SINGLETON, b"consent-manifest", &next)?;
    crate::consent_review::reviewed(ctx, &next, statement.statement.signed_at)
}

/// A late opening after rollback can only add restrictions (§4.11).
pub(crate) fn restore_refusals(ctx: &Ctx<'_>, signed: &ConsentManifest) -> Result<()> {
    let held = in_force(ctx)?;
    let mut next = held.clone();
    for rule in &signed.rules {
        if rule.decision() == rtk_proto::ConsentDecision::Deny && !next.rules.contains(rule) {
            next.rules.push(rule.clone());
        }
    }
    if next.rules != held.rules {
        crate::consent::changing(ctx)?;
        next.base_version = Some(held.version);
        next.version = held.version.saturating_add(1);
        next.issued_at = ctx.now;
        crate::identity_bindings::retain_manifest(ctx, &held)?;
        ctx.tx.put(kind::SINGLETON, b"consent-manifest", &next)?;
    }
    Ok(())
}

/// How many versions fit between two that start anew.
const VERSIONS_AFTER: u32 = 20;

/// Put `manifest` in force, with which `statement`, journaled at `position` at the time `at`, starts
/// this principal's consent anew (§12.9). Its signer could not name the version before it, and devices
/// may have counted differently until then. The place in the journal gives them all the same number to
/// go on from, above any they had.
pub(crate) fn start_anew(
    ctx: &Ctx<'_>,
    statement: &SignedControllerStatement,
    manifest: &ConsentManifest,
    position: u64,
    at: rtk_types::Timestamp,
) -> Result<()> {
    bridge_signer(ctx, statement)?;
    crate::consent_review::starts_anew(ctx, manifest, at)?;
    let held = in_force(ctx)?.version;
    let next = ConsentManifest {
        version: position
            .saturating_mul(1 << VERSIONS_AFTER)
            .max(held.saturating_add(1)),
        base_version: Some(held),
        ..manifest.clone()
    };
    put_in_force(ctx, statement, next)
}

pub(crate) const NARROWING_CONTROL: &str = "rtk-sdk.derivative-narrowing";
const NARROWING_PROJECTION: &str = "derivative-narrowing-projection";
fn derivative_rules(manifest: &ConsentManifest, space: SpaceId) -> Vec<rtk_proto::ConsentRule> {
    manifest
        .rules
        .iter()
        .filter(|rule| {
            rule.action() == rtk_proto::ConsentAction::Derivatives
                && rule.decision() != rtk_proto::ConsentDecision::Allow
                && match rule.scope() {
                    rtk_proto::ConsentScope::Global => true,
                    rtk_proto::ConsentScope::Space(s) | rtk_proto::ConsentScope::Thread(s, _) => {
                        s == space
                    }
                }
        })
        .cloned()
        .collect()
}
// The space-wide refusal is a complete projection even when a thread list no
// longer fits. It refuses every copy the individual rules could refuse.
fn closes_space(rule: &rtk_proto::ConsentRule) -> bool {
    rule.decision() == rtk_proto::ConsentDecision::Deny
        && *rule.subject() == rtk_proto::ConsentSubject::Anyone
        && !matches!(rule.scope(), rtk_proto::ConsentScope::Thread(..))
        && rule.bridge().is_none()
        && rule.expiry().is_none()
}

pub(crate) fn publish_narrowing(
    ctx: &mut Ctx<'_>,
    old: Option<&ConsentManifest>,
    manifest: &ConsentManifest,
) -> Result<()> {
    for record in crate::space::all(ctx.tx)? {
        if record.is_operational() {
            let rules = derivative_rules(manifest, record.space);
            if rules
                .iter()
                .any(|rule| old.is_none_or(|held| !held.rules.contains(rule)))
            {
                publish_in(ctx, &record, manifest, rules)?;
            }
        }
    }
    Ok(())
}

/// Publish restrictions made before creating or joining the space.
pub(crate) fn share_restrictions(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    let held = in_force(ctx)?;
    let rules = derivative_rules(&held, space);
    let prefix = branch(space, held.principal, ctx.inner.device);
    if rules.is_empty() {
        return Ok(());
    }
    for prior in narrowings(ctx.tx, space, &prefix)? {
        let effective = prior.remaining(ctx, space)?;
        if rules.iter().all(|r| effective.rules.contains(r)) {
            return Ok(());
        }
    }
    publish_in(ctx, &space::load(ctx.tx, space)?, &held, rules)?;
    Ok(())
}

fn publish_in(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    manifest: &ConsentManifest,
    mut rules: Vec<rtk_proto::ConsentRule>,
) -> Result<()> {
    // A controller can change the private base. A device statement cannot
    // lift an earlier refusal, so sign those again with the new restriction.
    let prefix = branch(record.space, manifest.principal, ctx.inner.device);
    for held in narrowings(ctx.tx, record.space, &prefix)? {
        for rule in held.remaining(ctx, record.space)?.rules {
            if !rules.contains(&rule) {
                rules.push(rule);
            }
        }
    }
    if let Some(all) = rules.iter().find(|rule| closes_space(rule)) {
        rules = vec![all.clone()];
    }
    let projection = rtk_proto::Signed::sign(
        ConsentManifest {
            rules,
            ..manifest.clone()
        },
        ctx.inner.keys().signing(),
    )?;
    let body = rtk_codec::to_vec(&projection)?;
    if body.len() > MAX_NARROWING {
        return Err(SdkError::CopyRestrictionTooLarge);
    }
    crate::outbox::queue(
        ctx,
        crate::Compose::new(
            record.space,
            record.main_thread,
            rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                name: NARROWING_CONTROL.into(),
                body,
            }),
        ),
    )?;
    Ok(())
}
/// The highest version of `principal`'s consent manifest that the members of a space this endpoint
/// knows hold (§12.9 "Rollback"): they refuse a later one that is not above it.
pub(crate) fn highest_narrowing(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<u64> {
    let held = ctx
        .tx
        .scan::<rtk_proto::Signed<ConsentManifest>>(NARROWING_PROJECTION, &[])?;
    let own = held.iter().map(|(_, projection)| &projection.statement);
    let versions = own.filter(|manifest| manifest.principal == principal);
    Ok(versions.map(|manifest| manifest.version).max().unwrap_or(0))
}
/// An independently signed branch of an author's consent (§12.9). Keep the key with it:
/// a new member may never meet a departed author, and their entire identity history has
/// no bound suitable for a Welcome. The signed handoff vouches for the old leaf in that case.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Narrowing {
    pub(crate) seq: Seq,
    pub(crate) device: DeviceId,
    key: VerifyingKey,
    // KT introductions may still end at the key that signed this rotation.
    rotation: Option<rtk_identity::DeviceKeyRotation>,
    signed: Signed<ConsentManifest>,
}

// The bound applies to the sealed control at its position, independent of other authors,
// drafts, membership changes and missing controls. It also bounds the cost of rule pairing.
const MAX_NARROWING: usize = 16 * 1024;
const MAX_BRANCHES: usize = 4;

// Positions for one signer, including statements that could be void at the
// four-branch limit. A recovered earlier position can change that decision.
const POSITIONS: &str = "copy-restriction-positions";

/// A position is useful for recovery even after this device has been let in again.
/// It can only name the signed copy policy, never the control's original body.
const PUBLISHED: &str = "sequenced-copy-restriction";

pub(crate) fn published(tx: &Tx<'_>, space: SpaceId, seq: Seq) -> Result<Option<Narrowing>> {
    tx.get(PUBLISHED, &seq_key(space, seq))
}

pub(crate) fn has_narrowing(
    tx: &Tx<'_>,
    space: SpaceId,
    seq: Seq,
    gap: &crate::missed::MissingRestriction,
) -> Result<bool> {
    match published(tx, space, seq)? {
        Some(held) => held.answers(space, gap),
        None => Ok(false),
    }
}

fn branch(space: SpaceId, author: PrincipalId, device: DeviceId) -> Vec<u8> {
    [
        space.as_bytes().as_slice(),
        author.as_bytes(),
        device.as_bytes(),
    ]
    .concat()
}

impl Narrowing {
    fn verified(&self, space: SpaceId) -> Result<bool> {
        let manifest = &self.signed.statement;
        Ok(rtk_codec::to_vec(&self.signed)?.len() <= MAX_NARROWING
            && self.signed.verify(&self.key).is_ok()
            && manifest.rules == derivative_rules(manifest, space))
    }

    // This evidence travels beside the signed projection. A repair may
    // omit it or attach a rotation for another device, principal or key.
    fn valid_rotation(&self) -> Option<&rtk_identity::DeviceKeyRotation> {
        self.rotation.as_ref().filter(|rotation| {
            rotation.device == self.device
                && rotation.new_key == self.key
                && rotation.verify(self.author()).is_ok()
        })
    }

    /// Check continuity at use. An incomplete local key history must never roll
    /// back delivery or admission. The signed handoff names a departed device's key.
    fn known(&self, facts: &crate::PrincipalFacts) -> bool {
        let mut keys = facts.keys_of(self.device).peekable();
        keys.peek().is_none()
            || keys.any(|key| *key == self.key)
            || self
                .valid_rotation()
                .is_some_and(|r| facts.keys_of(self.device).any(|key| *key == r.old_key))
    }

    fn covers(&self, other: &Self) -> bool {
        let old = &other.signed.statement;
        let new = &self.signed.statement;
        if new == old || new.rules.iter().any(closes_space) {
            return true;
        }
        // New asks can replace private allows that were never published.
        // Keeping every earlier restriction verbatim is sufficient in that case.
        if new.version > old.version && old.rules.iter().all(|rule| new.rules.contains(rule)) {
            return true;
        }
        let mut next = new.clone();
        next.base_version = Some(old.version);
        rtk_policy::validate_narrowing(old, &next).is_ok()
    }

    pub(crate) fn author(&self) -> PrincipalId {
        self.signed.statement.principal
    }

    fn branch(&self, space: SpaceId) -> Vec<u8> {
        branch(space, self.author(), self.device)
    }

    fn position(&self, space: SpaceId) -> Vec<u8> {
        let mut key = self.branch(space);
        key.extend_from_slice(&self.seq.0.to_be_bytes());
        key
    }

    /// Decide in log order. Even at the limit a covering successor fits.
    fn consider(self, active: &mut Vec<Self>) -> bool {
        if active
            .iter()
            .any(|old| old.covers(&self) && !self.covers(old))
        {
            return true;
        }
        active.retain(|old| !self.covers(old));
        if active.len() == MAX_BRANCHES {
            return false;
        }
        active.push(self);
        true
    }

    /// The header, when available, decides a conflict. Key hints are not
    /// signed policy. Keep useful continuity evidence on a repeated statement.
    pub(crate) fn keep(&self, tx: &Tx<'_>, space: SpaceId, proven: bool) -> Result<bool> {
        if !self.verified(space)? {
            return Err(Outcome::HeaderMismatch.into());
        }
        let mut entry = self.clone();
        entry.rotation = self.valid_rotation().cloned();
        let key = seq_key(space, self.seq);
        let prefix = self.branch(space);
        let mut active = narrowings(tx, space, &prefix)?;
        let previous = published(tx, space, self.seq)?;
        if let Some(old) = &previous {
            if old.device == self.device && old.signed == self.signed {
                if old.rotation.is_none() && entry.rotation.is_some() {
                    tx.put(PUBLISHED, &key, &entry)?;
                }
                return Ok(true);
            }
            if !proven {
                return Ok(false);
            }
            tx.delete(POSITIONS, &old.position(space))?;
            if old.branch(space) != prefix {
                replay(tx, space, &old.branch(space))?;
            }
        }
        tx.put(PUBLISHED, &key, &entry)?;
        let position = self.position(space);
        tx.put(POSITIONS, &position, &self.seq)?;
        if previous.is_some()
            || !tx
                .scan_after::<Seq>(POSITIONS, &prefix, Some(&position), 1)?
                .is_empty()
        {
            replay(tx, space, &prefix)?;
            return Ok(true);
        }
        let accepted = entry.consider(&mut active);
        if accepted {
            save_branches(tx, space, &prefix, &active)?;
        }
        Ok(accepted)
    }
}

fn save_branches(tx: &Tx<'_>, space: SpaceId, prefix: &[u8], active: &[Narrowing]) -> Result<()> {
    tx.delete_prefix(NARROWING_PROJECTION, prefix)?;
    for entry in active {
        tx.put(NARROWING_PROJECTION, &entry.position(space), &entry.signed)?;
    }
    Ok(())
}

/// Only late recovery needs to revisit the log. Read one device's positions
/// in bounded batches and retain at most four statements during replay.
fn replay(tx: &Tx<'_>, space: SpaceId, prefix: &[u8]) -> Result<()> {
    let mut active = Vec::new();
    history(tx, space, prefix, |held| {
        held.consider(&mut active);
        Ok(())
    })?;
    save_branches(tx, space, prefix, &active)
}

/// When a statement is missing, which branches fit after it is provisional.
/// Hand over the state just before the gap and the subsequent publications,
/// omitting the branches that are already on the main list.
pub(crate) fn pending_replay(
    tx: &Tx<'_>,
    space: SpaceId,
    author: PrincipalId,
    device: DeviceId,
    first: Seq,
    mut send: impl FnMut(Narrowing) -> Result<()>,
) -> Result<()> {
    let prefix = branch(space, author, device);
    if tx
        .last::<Seq>(POSITIONS, &prefix)?
        .is_none_or(|(_, last)| last < first)
    {
        return Ok(());
    }
    let mut before = Vec::new();
    let mut include = |held: Narrowing| -> Result<()> {
        if !tx.exists(NARROWING_PROJECTION, &held.position(space))? {
            send(held)?;
        }
        Ok(())
    };
    history(tx, space, &prefix, |held| {
        if held.seq < first {
            held.consider(&mut before);
        } else {
            include(held)?;
        }
        Ok(())
    })?;
    for held in before {
        include(held)?;
    }
    Ok(())
}

fn history(
    tx: &Tx<'_>,
    space: SpaceId,
    prefix: &[u8],
    mut visit: impl FnMut(Narrowing) -> Result<()>,
) -> Result<()> {
    let mut after = None;
    loop {
        let batch = tx.scan_after::<Seq>(POSITIONS, prefix, after.as_deref(), 128)?;
        if batch.is_empty() {
            break;
        }
        for (position, seq) in batch {
            let damaged = || crate::store::corrupt("copy restriction history");
            let held = published(tx, space, seq)?.ok_or_else(damaged)?;
            if held.position(space) != position || !held.verified(space)? {
                return Err(damaged());
            }
            visit(held)?;
            after = Some(position);
        }
    }
    Ok(())
}

/// The request ID of a narrowing commits to just the signed projection. A holder
/// can therefore answer a gap after admission without forwarding the old message,
/// its opening, or anything else in its sealed body (§7.3). The random outbox ID
/// keeps repeated publications independent.
pub(crate) fn narrowing_id(space: SpaceId, nonce: [u8; 16], bytes: &[u8]) -> Result<RequestId> {
    let digest = rtk_proto::tagged_digest(
        "ratatoskr.sdk.derivative-narrowing",
        &(space, nonce, serde_bytes::Bytes::new(bytes)),
    )?;
    let mut id = [0; 16];
    id.copy_from_slice(&digest[..16]);
    Ok(RequestId::from_bytes(id))
}

impl Narrowing {
    pub(crate) fn answers(
        &self,
        space: SpaceId,
        gap: &crate::missed::MissingRestriction,
    ) -> Result<bool> {
        Ok(self.device == gap.device
            && self.author() == gap.author
            && narrowing_id(space, gap.nonce, &rtk_codec::to_vec(&self.signed)?)? == gap.request)
    }
}

pub(crate) fn apply_narrowing(
    ctx: &Ctx<'_>,
    at: rtk_types::MessageRef,
    sender: PrincipalId,
    header: &rtk_proto::PublicHeader,
    bytes: &[u8],
) -> Result<bool> {
    let device = header.sender_device;
    if bytes.len() > MAX_NARROWING {
        return Err(Outcome::Overloaded.into());
    }
    if narrowing_id(at.space, header.idempotency_key.0, bytes)? != header.request_id {
        return Err(Outcome::HeaderMismatch.into());
    }
    let signed: Signed<ConsentManifest> = rtk_codec::from_slice(bytes)?;
    if signed.statement.principal != sender {
        return Err(Outcome::PolicyDenied.into());
    }
    let facts = crate::facts::load(ctx.tx, sender)?.ok_or(Outcome::NotAdmitted)?;
    let key = facts
        .keys_of(device)
        .find(|key| signed.verify(key).is_ok())
        .copied()
        .ok_or(Outcome::SignatureInvalid)?;
    let rotation = facts
        .rotations
        .into_iter()
        .map(|entry| entry.rotation)
        .find(|r| r.device == device && r.new_key == key);
    let entry = Narrowing {
        rotation,
        seq: at.seq,
        device,
        key,
        signed,
    };
    entry.keep(ctx.tx, at.space, true)
}

pub(crate) fn narrowings(tx: &Tx<'_>, space: SpaceId, prefix: &[u8]) -> Result<Vec<Narrowing>> {
    let mut found = Vec::new();
    for (row, signed) in tx.scan::<Signed<ConsentManifest>>(NARROWING_PROJECTION, prefix)? {
        let damaged = || crate::store::corrupt("derivative narrowing");
        let suffix = row.get(48..).ok_or_else(damaged)?;
        let seq = Seq(u64::from_be_bytes(crate::store::exact(
            suffix,
            "narrowing position",
        )?));
        let held = published(tx, space, seq)?.ok_or_else(damaged)?;
        if row != held.position(space) || signed != held.signed || !held.verified(space)? {
            return Err(damaged());
        }
        found.push(held);
    }
    Ok(found)
}

fn restrictions(tx: &Tx<'_>, space: SpaceId, author: PrincipalId) -> Result<Vec<Narrowing>> {
    let prefix = [space.as_bytes().as_slice(), author.as_bytes()].concat();
    let held = narrowings(tx, space, &prefix)?;
    if !held.is_empty()
        && crate::facts::load(tx, author)?
            .is_some_and(|facts| held.iter().any(|entry| !entry.known(&facts)))
    {
        return Err(Outcome::PolicyInputStale.into());
    }
    Ok(held)
}

pub(crate) const LIFT_CONTROL: &str = "rtk-sdk.lift-thread";
const LIFTS: &str = "copy-thread-releases";

/// A release is kept separately from the signed restriction. Replaying earlier
/// controls must never turn the release into permission for a later position.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Lift {
    pub(crate) at: Seq,
    published: Timestamp,
    decision: SignedControllerStatement,
}

impl Lift {
    pub(crate) fn keep(&self, tx: &Tx<'_>, space: SpaceId) -> Result<()> {
        let ControllerStatementBody::LiftThread {
            space: named,
            position,
            ..
        } = *self.decision.statement.body.opened()
        else {
            return Err(Outcome::Malformed.into());
        };
        if named != space || position >= self.at || rtk_codec::to_vec(self)?.len() > MAX_NARROWING {
            return Err(Outcome::PolicyDenied.into());
        }
        let mut key = seq_key(space, position);
        key.extend_from_slice(&self.decision.digest()?);
        tx.put(LIFTS, &key, self)
    }
}

pub(crate) fn lifts(tx: &Tx<'_>, space: SpaceId, position: Seq) -> Result<Vec<Lift>> {
    Ok(tx
        .scan::<Lift>(LIFTS, &seq_key(space, position))?
        .into_iter()
        .map(|(_, lift)| lift)
        .collect())
}

impl Narrowing {
    fn digest(&self) -> Result<[u8; 32]> {
        Ok(rtk_proto::tagged_digest(
            "ratatoskr.sdk.copy-base",
            &self.signed,
        )?)
    }

    // Verification is at use, also for a handoff. The signing set and any
    // objection window may be learned only after the sealed control arrives.
    fn remaining(&self, ctx: &Ctx<'_>, space: SpaceId) -> Result<ConsentManifest> {
        let mut held = self.signed.statement.clone();
        for lift in lifts(ctx.tx, space, self.seq)? {
            let ControllerStatementBody::LiftThread {
                space: named,
                thread,
                position,
                digest,
                ..
            } = *lift.decision.statement.body.opened()
            else {
                continue;
            };
            if named != space
                || position != self.seq
                || digest != self.digest()?
                || lift.decision.statement.principal != self.author()
                || lift.at <= position
            {
                continue;
            }
            if counts_at_once(ctx, &lift.decision)?
                || crate::identity_journal::unopposed(
                    ctx,
                    &lift.decision,
                    lift.published.min(ctx.now),
                )?
            {
                held.rules
                    .retain(|rule| rule.scope() != rtk_proto::ConsentScope::Thread(space, thread));
            }
        }
        Ok(held)
    }
}

fn lift_body(
    ctx: &Ctx<'_>,
    space: SpaceId,
    thread: rtk_types::ThreadId,
) -> Result<ControllerStatementBody> {
    let author = ctx.principal()?;
    let record = space::load(ctx.tx, space)?;
    let scope = rtk_proto::ConsentScope::Thread(space, thread);
    if crate::missed::may_have_forbidden_copies(ctx.tx, space, author, true)? {
        return Err(Outcome::PolicyInputStale.into());
    }
    if derivative_rules(&in_force(ctx)?, space)
        .iter()
        .any(|r| r.scope() == scope)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    for held in restrictions(ctx.tx, space, author)? {
        if held
            .remaining(ctx, space)?
            .rules
            .iter()
            .any(|r| r.scope() == scope)
        {
            return Ok(ControllerStatementBody::LiftThread {
                space,
                generation: record.policy.generation,
                thread,
                position: held.seq,
                digest: held.digest()?,
            });
        }
    }
    Err(Outcome::NotFound.into())
}

fn check_lift(ctx: &Ctx<'_>, decision: &SignedControllerStatement) -> Result<()> {
    let ControllerStatementBody::LiftThread { space, thread, .. } =
        *decision.statement.body.opened()
    else {
        return Err(Outcome::Malformed.into());
    };
    match lift_body(ctx, space, thread) {
        Ok(expected)
            if decision.statement.principal == ctx.principal()?
                && &expected == decision.statement.body.opened() =>
        {
            Ok(())
        }
        Ok(_) | Err(SdkError::Outcome(Outcome::NotFound)) => Err(Outcome::CasConflict.into()),
        Err(error) => Err(error),
    }
}

pub(crate) fn queue_lift(
    ctx: &mut Ctx<'_>,
    decision: SignedControllerStatement,
) -> Result<crate::OutboxId> {
    crate::identity_journal::require_high_risk(ctx)?;
    check_lift(ctx, &decision)?;
    if !counts_at_once(ctx, &decision)?
        && !crate::identity_journal::unopposed(ctx, &decision, ctx.now)?
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let ControllerStatementBody::LiftThread { space, .. } = *decision.statement.body.opened()
    else {
        return Err(Outcome::Malformed.into());
    };
    let body = rtk_codec::to_vec(&decision)?;
    if body.len() + 32 > MAX_NARROWING {
        return Err(SdkError::CopyRestrictionTooLarge);
    }
    let thread = space::load(ctx.tx, space)?.main_thread;
    crate::outbox::queue(
        ctx,
        crate::Compose::new(
            space,
            thread,
            rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                name: LIFT_CONTROL.into(),
                body,
            }),
        ),
    )
}

pub(crate) fn apply_lift(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    sender: PrincipalId,
    at: Seq,
    published: Timestamp,
    bytes: &[u8],
) -> Result<()> {
    let decision: SignedControllerStatement = rtk_codec::from_slice(bytes)?;
    let ControllerStatementBody::LiftThread { generation, .. } = *decision.statement.body.opened()
    else {
        return Err(Outcome::Malformed.into());
    };
    if !counts_at_once(ctx, &decision)?
        && !crate::identity_journal::unopposed(ctx, &decision, published)?
    {
        return Err(Outcome::PolicyDenied.into());
    }
    if decision.statement.principal != sender || generation != record.policy.generation {
        return Err(Outcome::CasConflict.into());
    }
    Lift {
        at,
        published,
        decision,
    }
    .keep(ctx.tx, record.space)
}

impl Endpoint {
    /// After removing a private thread restriction, review the first matching
    /// published restriction. Sign and submit through Self::widen_derivative_consent.
    pub async fn thread_release(
        &self,
        space: SpaceId,
        thread: rtk_types::ThreadId,
    ) -> Result<ControllerStatementBody> {
        self.run(move |ctx| lift_body(ctx, space, thread)).await
    }

    /// All signed branches. Copies require agreement of every branch (§12.9).
    pub async fn derivative_narrowings(
        &self,
        space: SpaceId,
        principal: PrincipalId,
    ) -> Result<Vec<Signed<ConsentManifest>>> {
        self.run(move |ctx| {
            crate::space::load(ctx.tx, space)?;
            Ok(restrictions(ctx.tx, space, principal)?
                .into_iter()
                .map(|held| held.signed)
                .collect())
        })
        .await
    }

    /// The single sequenced projection. No single signature represents concurrent
    /// branches. Use [Self::derivative_narrowings] in that case.
    pub async fn derivative_narrowing(
        &self,
        space: SpaceId,
        principal: PrincipalId,
    ) -> Result<Option<Signed<ConsentManifest>>> {
        let mut held = self.derivative_narrowings(space, principal).await?;
        if held.len() > 1 {
            return Err(Outcome::CasConflict.into());
        }
        Ok(held.pop())
    }
}
/// What an author says about derivatives of its messages: what holds for the space in general, or the
/// rules that narrow it, for a thread for example. Neither takes the place of the other.
#[derive(Clone, Copy)]
pub(crate) enum Said {
    Decision,
    Narrowing,
}
/// Where the newest statement of each kind was sequenced that this device read, by space, author, kind
/// and the author's device.
const CONSENT_SAID: &str = "derivative-consent-said-by";
fn said_key(space: SpaceId, author: PrincipalId, said: Said) -> Vec<u8> {
    let mut key = space.as_bytes().to_vec();
    key.extend_from_slice(author.as_bytes());
    key.push(said as u8);
    key
}
pub(crate) fn consent_said(
    tx: &Tx<'_>,
    at: rtk_types::MessageRef,
    author: PrincipalId,
    device: DeviceId,
    said: Said,
) -> Result<()> {
    let mut key = said_key(at.space, author, said);
    key.extend_from_slice(device.as_bytes());
    let before: Option<Seq> = tx.get(CONSENT_SAID, &key)?;
    let newest = before.map_or(at.seq, |before| before.max(at.seq));
    tx.put(CONSENT_SAID, &key, &newest)
}
/// Whether `author` said both anew after `missed`, a control of its `device` that this one never read.
/// It cannot tell which of the two that was. Only the device that sent it is sure to have known it: the
/// author's others may have spoken before they read it, or renewed a permission by themselves.
pub(crate) fn said_anew(
    tx: &Tx<'_>,
    space: SpaceId,
    author: PrincipalId,
    device: DeviceId,
    missed: Seq,
) -> Result<bool> {
    for said in [Said::Decision, Said::Narrowing] {
        let mut key = said_key(space, author, said);
        key.extend_from_slice(device.as_bytes());
        let at: Option<Seq> = tx.get(CONSENT_SAID, &key)?;
        if at.is_none_or(|at| at < missed) {
            return Ok(false);
        }
    }
    Ok(true)
}
/// Whether the narrowing `author` published allows a copy of a message in `thread`, which `leaves` the
/// space or stays in it.
pub(crate) fn derivative_narrowing_gate(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    author: PrincipalId,
    thread: rtk_types::ThreadId,
    leaves: bool,
) -> Result<()> {
    // The author may have narrowed it, and this device never read that.
    if crate::missed::may_have_forbidden_copies(ctx.tx, record.space, author, leaves)? {
        return Err(Outcome::PolicyInputStale.into());
    }
    let mut projections = restrictions(ctx.tx, record.space, author)?
        .into_iter()
        .map(|held| held.remaining(ctx, record.space))
        .collect::<Result<Vec<_>>>()?;
    // Private policy applies here immediately, even before the control is sequenced.
    if author == ctx.principal()? {
        projections.push(in_force(ctx)?);
    }
    // Intersect the results, not the signatures. The private common base need not be
    // available here, and one device can never relax another device's restriction.
    for projection in projections {
        let world = crate::consent::world(ctx, record, ctx.principal()?, Some(thread))?;
        // With no matching restriction this projection adds nothing to the derivative decision.
        let decision = rtk_policy::ruled_consent(
            ctx.now,
            &projection,
            rtk_proto::ConsentAction::Derivatives,
            &world,
            rtk_proto::PrincipalKind::Human,
            None,
        );
        if decision.is_some_and(|rule| !rule.is_allow()) {
            return Err(Outcome::DeclinedByRecipientPolicy.into());
        }
    }
    Ok(())
}

/// What remains after the local grant transaction (§12.3).
#[derive(Debug)]
pub enum GrantPublication {
    /// No separate header update is needed for this grant.
    NoProjection,
    /// The grant is in the outbox and has not been confirmed yet.
    Queued,
    /// The grant may have reached the sequencer. Keep its original reference.
    Unconfirmed(Outcome),
    /// The grant was sequenced but the broker projection is pending.
    BrokerPending(SdkError),
    /// The broker projection is current.
    Published,
}

impl crate::BrokerClient {
    /// Fence issuance against the current sequencer, then recheck the issuer's
    /// rights and authority generations in the transaction that records the grant (§12.1, §18.4).
    /// For the sequencing and broker status use [`Self::issue_grant_with_publication`].
    pub async fn issue_grant(
        &self,
        space: SpaceId,
        principal: PrincipalId,
        holder: VerifyingKey,
        rights: BTreeSet<Right>,
        expiry: Timestamp,
        thread: Option<rtk_types::ThreadId>,
    ) -> Result<CapabilityRef> {
        self.issue_grant_with_publication(space, principal, holder, rights, expiry, thread)
            .await
            .map(|(capability, _)| capability)
    }

    /// Return the reference even if a wake grant still awaits sequencing or its broker
    /// projection. A pending update is no reason to mint the same grant twice.
    pub async fn issue_grant_with_publication(
        &self,
        space: SpaceId,
        principal: PrincipalId,
        holder: VerifyingKey,
        rights: BTreeSet<Right>,
        expiry: Timestamp,
        thread: Option<rtk_types::ThreadId>,
    ) -> Result<(CapabilityRef, GrantPublication)> {
        let (applied, policy, membership) = self
            .endpoint
            .run(move |ctx| {
                let record = space::load(ctx.tx, space)?;
                require_right(ctx, &record, ctx.principal()?, "grant:issue")?;
                space::require_sendable(&record)?;
                Ok((
                    record.cursor,
                    record.policy.generation,
                    record.membership_generation,
                ))
            })
            .await?;
        let ack: rtk_broker::wire::Accepted = self
            .request(
                &rtk_broker::wire::GrantFence { space, applied },
                std::time::Duration::from_secs(10),
            )
            .await?;
        if ack.seq != Some(applied) {
            return Err(Outcome::Fenced.into());
        }
        let align = thread.is_none() && grants_wake(&rights);
        let (capability, queued) = self
            .endpoint
            .mint_grant(
                space,
                principal,
                holder,
                rights,
                expiry,
                thread,
                Some((applied, policy, membership)),
            )
            .await?;
        if !align {
            return Ok((capability, GrantPublication::NoProjection));
        }
        if self
            .wait_accepted(queued, std::time::Duration::from_secs(20))
            .await
            .is_err()
        {
            match self.endpoint.outbox_status(queued).await {
                Ok(crate::OutboxStatus::Queued | crate::OutboxStatus::Held(_)) => {
                    return Ok((capability, GrantPublication::Queued));
                }
                // An exhausted transmission may still settle or be redriven after a read.
                Ok(crate::OutboxStatus::Failed(outcome @ Outcome::OutcomeUnknown { .. })) => {
                    return Ok((capability, GrantPublication::Unconfirmed(outcome)));
                }
                Err(_) => {
                    return Ok((
                        capability,
                        GrantPublication::Unconfirmed(Outcome::OutcomeUnknown { reason: None }),
                    ));
                }
                Ok(crate::OutboxStatus::Failed(outcome)) => return Err(outcome.into()),
                Ok(crate::OutboxStatus::Accepted { .. }) => {}
            }
        }
        let status = match self.endpoint.align_broker_rights(self, space).await {
            Ok(_) => GrantPublication::Published,
            Err(error) => GrantPublication::BrokerPending(error),
        };
        Ok((capability, status))
    }
}
