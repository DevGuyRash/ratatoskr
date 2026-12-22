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
use crate::store::kind;
use crate::{Endpoint, Result, SdkError};
use rtk_crypto::{KeyClass, StatementClass, VerifyingKey};
use rtk_policy::{GrantTarget, Right, ScopedGrant};
use rtk_proto::{
    CapabilityRef, ConsentManifest, ControllerSet, ControllerStatementBody, Signed,
    SignedControllerStatement,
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
    /// The audited record of this version: editor, diff and reason. A version written before
    /// audited role edits has none, and no holders.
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
        StatementClass::new("ratatoskr.sdk.role-edit/2", KeyClass::Device)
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
}

impl rtk_proto::Statement for GrantIssuance {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.grant-issuance", KeyClass::Device)
    }
}

/// The most named roles one space holds.
pub(crate) const MAX_ROLES: usize = 64;
/// The most principals one role names.
pub(crate) const MAX_HOLDERS: usize = 1024;
/// The most rights one role or grant names.
const MAX_RIGHTS: usize = 128;
/// The most live sequenced grants one space holds.
pub(crate) const MAX_GRANTS: usize = 256;
/// The most revoked capability identifiers one space keeps until their tokens expire.
pub(crate) const MAX_REVOKED: usize = 4096;
/// The most in-flight requests one replacement stops.
const MAX_STOPPED: usize = 256;

/// A role without holders in this endpoint's store: one a pre-audit `rtk-sdk.role` control left
/// (its layout is unchanged, so those records keep decoding), or a carried version this
/// endpoint could not justify. It confers nothing and orders the role's next version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LegacyRoleRecord {
    space: SpaceId,
    role: String,
    version: Generation,
    rights: BTreeSet<Right>,
    parents: Vec<String>,
    expires: Option<Timestamp>,
}

/// The pre-audit role control (`rtk-sdk.role`). Members still apply one in sequence, so a
/// history that holds one decodes and orders the same everywhere; it confers nothing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct RoleUpdate {
    space: SpaceId,
    editor: PrincipalId,
    issuer: DeviceId,
    issued_at: Timestamp,
    role: String,
    version: Generation,
    rights: BTreeSet<Right>,
    parents: Vec<String>,
    expires: Option<Timestamp>,
    mutation: RoleMutation,
}

impl LegacyRoleRecord {
    /// Whether this is the record of role `name` in `space`.
    pub(crate) fn names(&self, space: SpaceId, name: &str) -> bool {
        self.space == space && self.role == name
    }
}

impl rtk_proto::Statement for RoleUpdate {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.role-update", KeyClass::Device)
    }
}

pub(crate) const ROLE_CONTROL: &str = "rtk-sdk.role";
pub(crate) const ROLE_EDIT_CONTROL: &str = "rtk-sdk.role/2";
pub(crate) const GRANT_CONTROL: &str = "rtk-sdk.grant";
pub(crate) const GRANT_REVOKE_CONTROL: &str = "rtk-sdk.grant-revoke";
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

fn require_right(record: &SpaceRecord, principal: PrincipalId, right: &str) -> Result<()> {
    if record.policy.holds(principal, right) {
        Ok(())
    } else {
        Err(SdkError::Outcome(Outcome::PolicyDenied))
    }
}

fn target(
    space: SpaceId,
    thread: Option<rtk_types::ThreadId>,
    request: Option<rtk_types::RequestId>,
) -> GrantTarget {
    match (thread, request) {
        (Some(thread), Some(request)) => GrantTarget::OperationThread {
            space,
            thread,
            op: format!("request:{request}"),
        },
        (Some(thread), None) => GrantTarget::Thread(space, thread),
        (None, Some(request)) => GrantTarget::Operation {
            space,
            op: format!("request:{request}"),
        },
        (None, None) => GrantTarget::Space(space),
    }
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
            crate::facts::require_fresh_authority(ctx.tx, ctx.now)?;
            crate::authority_admission::require_established(ctx, space)?;
            require_right(&record, principal, mutation.right())?;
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
            check_role_edit(ctx, &record, &edit, prior.as_ref())?;
            let signed = Signed::sign(edit, ctx.inner.keys().signing())?;
            crate::outbox::queue(
                ctx,
                crate::Compose::new(
                    space,
                    record.main_thread,
                    rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                        name: ROLE_EDIT_CONTROL.into(),
                        body: rtk_codec::to_vec(&signed)?,
                    }),
                ),
            )
        })
        .await
    }

    /// Mint a holder-bound Biscuit grant after checking the issuer's grant right and that it
    /// holds every right it grants, and sequence it in the space so every member's boundaries
    /// (and the grantee's endpoint, which receives the capability) know it (§12.3). This is
    /// local issuance for a space without a native broker; published spaces use
    /// [crate::BrokerClient::issue_grant] so the current sequencer can fence the operation.
    #[allow(clippy::too_many_arguments)]
    pub async fn issue_grant(
        &self,
        space: SpaceId,
        principal: PrincipalId,
        holder: VerifyingKey,
        rights: BTreeSet<Right>,
        expiry: Timestamp,
        thread: Option<rtk_types::ThreadId>,
        request: Option<rtk_types::RequestId>,
    ) -> Result<CapabilityRef> {
        self.mint_grant(
            space, principal, holder, rights, expiry, thread, request, None,
        )
        .await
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
        request: Option<rtk_types::RequestId>,
        fence: Option<(rtk_types::Seq, Generation, u64)>,
    ) -> Result<CapabilityRef> {
        self.run_changed(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            let issuer = ctx.principal()?;
            crate::facts::require_fresh_authority(ctx.tx, ctx.now)?;
            crate::authority_admission::require_established(ctx, space)?;
            if !covers(&record.policy.rights_at(issuer, ctx.now), "grant:issue") {
                return Err(SdkError::Outcome(Outcome::PolicyDenied));
            }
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
                || expiry.saturating_since(ctx.now) > rtk_types::defaults::CAPABILITY_TOKEN_LIFETIME
                || !record.policy.rights.contains_key(&principal)
            {
                return Err(SdkError::Outcome(Outcome::PolicyDenied));
            }
            let grant_target = target(space, thread, request);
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
            let sealed = record
                .issuer
                .as_ref()
                .ok_or(SdkError::Outcome(Outcome::PolicyDenied))?;
            let seed = crate::keys::open_local(
                ctx.inner.keystore.as_ref(),
                sealed,
                crate::space::ISSUER_INFO,
                space.as_bytes(),
            )?;
            let seed =
                zeroize::Zeroizing::<[u8; 32]>::new(crate::store::exact(&seed, "issuer seed")?);
            let issuer_key = rtk_policy::CapabilityIssuer::from_bytes(&seed);
            let mut claims = rtk_policy::CapabilityClaims::new(
                format!("space:{}", space.to_bare_string()),
                format!("space:{}", space.to_bare_string()),
                holder.to_bytes(),
                rights.clone(),
                ctx.now,
                expiry,
            );
            claims.scopes.insert(format!("space:{space}"));
            claims.authority_generation = authority_generation;
            if let Some(thread) = thread {
                claims.scopes.insert(format!("thread:{thread}"));
            }
            if let Some(request) = request {
                claims.scopes.insert(format!("request:{request}"));
            }
            let token = issuer_key.mint(&ctx.inner.registry, ctx.now, &claims, &mut *ctx.rng)?;
            let capability = CapabilityRef(token.to_bytes());
            let issuance = GrantIssuance {
                space,
                issuer,
                device: ctx.inner.device,
                grants,
                revocation: token.revocation_ids(record.policy.capability_root)?,
                capability: capability.clone(),
            };
            check_grant_issuance(ctx, &record, &issuance)?;
            let signed = Signed::sign(issuance, ctx.inner.keys().signing())?;
            crate::outbox::queue(
                ctx,
                crate::Compose::new(
                    space,
                    record.main_thread,
                    rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                        name: GRANT_CONTROL.into(),
                        body: rtk_codec::to_vec(&signed)?,
                    }),
                ),
            )?;
            Ok(capability)
        })
        .await
    }

    /// Record a capability revocation by the token's stable Biscuit revocation identifiers.
    /// Every later authority check consults this endpoint-local set before accepting the token,
    /// and every member drops the sequenced grant it carried when the revocation reaches it.
    pub async fn revoke_grant(&self, space: SpaceId, capability: CapabilityRef) -> Result<()> {
        self.run_changed(move |ctx| {
            let token = rtk_policy::CapabilityToken::from_bytes(capability.0.clone())
                .map_err(|_| SdkError::Outcome(Outcome::Malformed))?;
            let record = space::load(ctx.tx, space)?;
            crate::authority_admission::require_established(ctx, space)?;
            require_right(&record, ctx.principal()?, "grant:issue")?;
            let root = record.policy.capability_root;
            let ids = token.revocation_ids(root)?;
            if ids.is_empty() {
                return Err(SdkError::Outcome(Outcome::Malformed));
            }
            for id in &ids {
                ctx.tx.put(kind::GRANT_REVOKED, id, &())?;
            }
            let signed = rtk_proto::Signed::sign(
                GrantRevocation {
                    space,
                    issuer: ctx.inner.device,
                    ids,
                },
                ctx.inner.keys().signing(),
            )?;
            crate::outbox::queue(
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
            Ok(())
        })
        .await
    }

    /// The live sequenced grants of one space this principal issued or holds. The capability
    /// bytes are holder-bound references, not an authority shortcut: every use still verifies
    /// the token, the revocation feed and the issuer's current rights.
    pub async fn grant_records(&self, space: SpaceId) -> Result<Vec<GrantRecord>> {
        self.run(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            crate::authority_admission::require_established(ctx, space)?;
            let me = ctx.principal()?;
            let revoked = revoked_grants(ctx)?;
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
            crate::authority_admission::require_established(ctx, space)?;
            let mut roles: BTreeMap<String, RoleRecord> = BTreeMap::new();
            for (_key, legacy) in ctx
                .tx
                .scan::<LegacyRoleRecord>(kind::ROLE, space.as_bytes())?
            {
                if legacy.space == space {
                    roles.insert(legacy.role.clone(), legacy.into());
                }
            }
            for signed in record.policy.roles.values() {
                let role = role_of(ctx, &signed.statement)?;
                roles.insert(role.role.clone(), role);
            }
            Ok(roles.into_values().collect())
        })
        .await
    }

    /// Read one committed role document.
    pub async fn role_record(&self, space: SpaceId, role: String) -> Result<RoleRecord> {
        self.run(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            crate::authority_admission::require_established(ctx, space)?;
            current_role(ctx, &record, &role)?.ok_or(SdkError::Outcome(Outcome::NotFound))
        })
        .await
    }

    /// Replace this endpoint's consent manifest with a device-authorized monotone narrowing.
    pub async fn narrow_consent(&self, manifest: ConsentManifest) -> Result<()> {
        self.run_changed(move |ctx| {
            let principal = ctx.principal()?;
            if manifest.principal != principal {
                return Err(SdkError::Outcome(Outcome::PolicyDenied));
            }
            let old = ctx
                .tx
                .get::<ConsentManifest>(kind::SINGLETON, b"consent-manifest")?
                .unwrap_or(ConsentManifest {
                    principal,
                    version: 0,
                    base_version: None,
                    rules: Vec::new(),
                    issued_at: ctx.now,
                });
            rtk_policy::validate_narrowing(&old, &manifest)?;
            publish_narrowing(ctx, &old, &manifest)?;
            ctx.tx.put(kind::SINGLETON, b"consent-manifest", &manifest)
        })
        .await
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

pub(crate) fn apply_grant_revocation(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    sender: PrincipalId,
    at: Timestamp,
    bytes: &[u8],
) -> Result<()> {
    let signed: rtk_proto::Signed<GrantRevocation> = rtk_codec::from_slice(bytes)?;
    let value = &signed.statement;
    if value.space != record.space || value.ids.is_empty() || value.ids.len() > 1024 {
        return Err(SdkError::Outcome(Outcome::Malformed));
    }
    let key = crate::facts::device_key(ctx.tx, ctx.now, &ctx.inner.trust, sender, value.issuer)?;
    signed.verify(&key)?;
    require_right(record, sender, "grant:issue")?;
    if value.ids.iter().any(|id| id.is_empty() || id.len() > 128) {
        return Err(SdkError::Outcome(Outcome::Malformed));
    }
    // The grant the capability carried stops at this sequenced position at every member, and
    // the space keeps its identifiers until no token they name can still be live.
    let mut current = space::load(ctx.tx, record.space)?;
    let latest = at.saturating_add(rtk_types::defaults::CAPABILITY_TOKEN_LIFETIME);
    let mut revoked = Vec::with_capacity(value.ids.len());
    for id in &value.ids {
        let expiry = current
            .policy
            .grants
            .iter()
            .find(|grant| grant.statement.revocation.contains(id))
            .map_or(latest, |grant| first_expiry(&grant.statement));
        revoked.push((id.clone(), expiry));
    }
    current.policy.grants.retain(|grant| {
        !grant
            .statement
            .revocation
            .iter()
            .any(|id| value.ids.contains(id))
    });
    keep_revoked(ctx, &mut current.policy, revoked, at)?;
    space::store(ctx.tx, &current)
}

/// Record revoked capability identifiers in the space (until the latest expiry of a token they
/// can name) and in this endpoint's revocation set, and forget the ones whose tokens have all
/// expired at `at`. Every member does this at the same sequenced position with the same inputs.
fn keep_revoked(
    ctx: &Ctx<'_>,
    policy: &mut SpacePolicy,
    ids: Vec<(Vec<u8>, Timestamp)>,
    at: Timestamp,
) -> Result<()> {
    policy.revoked.retain(|_, expiry| *expiry > at);
    for (id, expiry) in ids {
        ctx.tx.put(kind::GRANT_REVOKED, &id, &())?;
        if expiry > at {
            let kept = policy.revoked.entry(id).or_insert(expiry);
            *kept = (*kept).max(expiry);
        }
    }
    if policy.revoked.len() > MAX_REVOKED {
        return Err(Outcome::Overloaded.into());
    }
    Ok(())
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
    let revoked = revoked_grants(ctx)?;
    Ok(record
        .policy
        .grants
        .iter()
        .map(|signed| &signed.statement)
        .filter(|issuance| issuance.grantee() == Some(principal))
        .filter(|issuance| !issuance.revocation.iter().any(|id| revoked.contains(id)))
        .filter(|issuance| {
            covers(
                &record.policy.rights_at(issuance.issuer, ctx.now),
                "grant:issue",
            )
        })
        .find(|issuance| {
            issuance.grants.iter().all(|grant| grant.expiry > ctx.now)
                && required.iter().all(|right| {
                    issuance
                        .grants
                        .iter()
                        .any(|grant| grant.right.covers(right))
                })
        })
        .map(|issuance| issuance.capability.clone()))
}

pub(crate) fn revoked_grants(ctx: &Ctx<'_>) -> Result<Vec<Vec<u8>>> {
    let entries = ctx
        .tx
        .scan_after::<()>(kind::GRANT_REVOKED, &[], None, 4097)?;
    if entries.len() > 4096 {
        return Err(Outcome::Overloaded.into());
    }
    Ok(entries.into_iter().map(|(id, ())| id).collect())
}

impl RoleMutation {
    /// The right a role write needs: `role:create` to create a role, `role:edit` otherwise.
    fn right(self) -> &'static str {
        match self {
            RoleMutation::Create => "role:create",
            RoleMutation::Edit | RoleMutation::ReplaceAuthority => "role:edit",
        }
    }
}

impl From<LegacyRoleRecord> for RoleRecord {
    fn from(value: LegacyRoleRecord) -> Self {
        Self {
            space: value.space,
            role: value.role,
            version: value.version,
            rights: value.rights,
            parents: value.parents,
            expires: value.expires,
            holders: BTreeSet::new(),
            edit: None,
            authority_generation: Generation(1),
        }
    }
}

/// A sequenced role version with its audited record, as this endpoint applied it.
fn role_of(ctx: &Ctx<'_>, value: &RoleEdit) -> Result<RoleRecord> {
    Ok(RoleRecord {
        space: value.space,
        role: value.role.clone(),
        version: value.version,
        rights: value.rights.clone(),
        parents: value.parents.clone(),
        expires: value.expires,
        holders: value.holders.clone(),
        edit: ctx.tx.get(
            ROLE_AUDIT,
            &audit_key(value.space, &value.role, value.version),
        )?,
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
    /// The one principal every grant of this issuance is for.
    pub(crate) fn grantee(&self) -> Option<PrincipalId> {
        let first = self.grants.first()?.grantee;
        self.grants
            .iter()
            .all(|grant| grant.grantee == first)
            .then_some(first)
    }
}

fn role_key(space: SpaceId, role: &str) -> Vec<u8> {
    [space.as_bytes().as_slice(), role.as_bytes()].concat()
}

fn audit_key(space: SpaceId, role: &str, version: Generation) -> Vec<u8> {
    [
        space.as_bytes().as_slice(),
        &version.0.to_be_bytes(),
        role.as_bytes(),
    ]
    .concat()
}

fn legacy_role(ctx: &Ctx<'_>, space: SpaceId, role: &str) -> Result<Option<LegacyRoleRecord>> {
    ctx.tx.get(kind::ROLE, &role_key(space, role))
}

/// A role's current version: the sequenced one in the policy bundle, or else a pre-audit record.
fn current_role(ctx: &Ctx<'_>, record: &SpaceRecord, role: &str) -> Result<Option<RoleRecord>> {
    if let Some(signed) = record.policy.roles.get(role) {
        return role_of(ctx, &signed.statement).map(Some);
    }
    Ok(legacy_role(ctx, record.space, role)?.map(RoleRecord::from))
}

fn validate_role_fields(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    role: &str,
    parents: &[String],
    expires: Option<Timestamp>,
    at: Timestamp,
) -> Result<()> {
    let unique_parents: BTreeSet<&str> = parents.iter().map(String::as_str).collect();
    if role.is_empty()
        || role.len() > 128
        || parents.len() > 32
        || parents
            .iter()
            .any(|parent| parent.is_empty() || parent.len() > 128 || parent == role)
        || unique_parents.len() != parents.len()
    {
        return Err(SdkError::Outcome(Outcome::Malformed));
    }
    if at > ctx.now {
        return Err(SdkError::Outcome(Outcome::PolicyInputStale));
    }
    if expires.is_some_and(|expires| expires <= at) {
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    for parent in parents {
        if current_role(ctx, record, parent)?.is_none() {
            return Err(SdkError::Outcome(Outcome::NotFound));
        }
    }
    Ok(())
}

/// Every check a role version must pass, at its editor before it is queued and at every member
/// when it is sequenced: its fields, its version and authority generation against the current
/// role, holders who are members, the template floor for every right a holder newly receives,
/// and the audited diff with its mandatory reason. Returns that diff.
fn check_role_edit(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    edit: &RoleEdit,
    prior: Option<&RoleRecord>,
) -> Result<rtk_policy::RoleEditRecord> {
    validate_role_fields(
        ctx,
        record,
        &edit.role,
        &edit.parents,
        edit.expires,
        edit.issued_at,
    )?;
    if edit.space != record.space
        || edit.rights.len() > MAX_RIGHTS
        || edit.holders.len() > MAX_HOLDERS
        || edit.stop.len() > MAX_STOPPED
        || (prior.is_none() && record.policy.roles.len() >= MAX_ROLES)
        || edit
            .holders
            .iter()
            .any(|holder| !record.policy.rights.contains_key(holder))
    {
        return Err(Outcome::PolicyDenied.into());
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
    let no_constraints = BTreeSet::new();
    let audit = rtk_policy::role_edit_record(
        prior.map(|prior| rtk_policy::RoleState {
            version: prior.version.0,
            rights: &prior.rights,
            constraints: &no_constraints,
            holders: &prior.holders,
        }),
        rtk_policy::RoleState {
            version: edit.version.0,
            rights: &edit.rights,
            constraints: &no_constraints,
            holders: &edit.holders,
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
    if record.policy.kind == crate::SpaceKind::Group {
        // Whoever newly receives a template-floor right through this version must meet the
        // floor (§25 F1); a narrowing never needs it.
        let mut after = record.policy.role_table();
        after.insert(edit.role.as_str(), edit);
        for member in record.policy.rights.keys() {
            let before = record.policy.rights_at(*member, edit.issued_at);
            let newly: BTreeSet<Right> = rights_through(&after, *member, Some(edit.issued_at))
                .into_iter()
                .filter(|right| !before.iter().any(|old| old.covers(right)))
                .collect();
            if !newly.is_empty() {
                crate::authority::require_floor(ctx, record, *member, &newly)?;
            }
        }
    }
    Ok(audit)
}

/// A sequenced role version as every member checks it before applying it: signed by a device
/// of its editor, who holds the right it needs, at the next version of the role, passing
/// [`check_role_edit`]. Validation runs this at step 4, so an input that is not here yet (a
/// holder's posture) holds the item back instead of voiding it at one member only.
pub(crate) fn verify_role_edit(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    sender: PrincipalId,
    bytes: &[u8],
) -> Result<(Signed<RoleEdit>, rtk_policy::RoleEditRecord)> {
    let signed: Signed<RoleEdit> = rtk_codec::from_slice(bytes)?;
    let edit = &signed.statement;
    if edit.space != record.space || edit.editor != sender {
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    let key = crate::facts::device_key(ctx.tx, ctx.now, &ctx.inner.trust, sender, edit.issuer)?;
    signed.verify(&key)?;
    require_right(record, sender, edit.mutation.right())?;
    let prior = current_role(ctx, record, &edit.role)?;
    let expected = prior.as_ref().map_or(Generation(1), |prior| {
        Generation(prior.version.0.saturating_add(1))
    });
    if edit.version != expected {
        return Err(Outcome::CasConflict.into());
    }
    let audit = check_role_edit(ctx, record, edit, prior.as_ref())?;
    Ok((signed, audit))
}

/// Apply one signed, sequenced role version. This is called from the normal MLS control path,
/// so every member validates the same editor, version, generation, holders, parents and expiry,
/// keeps the audited diff, and from this position on derives every holder's rights from it.
pub(crate) fn apply_role_edit(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    sender: PrincipalId,
    (seq, at): (Seq, Timestamp),
    bytes: &[u8],
) -> Result<()> {
    let mut record = space::load(ctx.tx, record.space)?;
    let (signed, audit) = verify_role_edit(ctx, &record, sender, bytes)?;
    // What an issuer stopped holding before this position (a role that expired) is cut first.
    prune_grants(ctx, &mut record.policy, at)?;
    let edit = &signed.statement;
    ctx.tx.put(
        ROLE_AUDIT,
        &audit_key(record.space, &edit.role, edit.version),
        &audit,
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
    record.policy.roles.insert(role, signed);
    prune_grants(ctx, &mut record.policy, at)?;
    space::store(ctx.tx, &record)
}

/// A tightening reaches every outstanding grant (§12.2): each sequenced grant whose issuer no
/// longer holds `grant:issue` and every right it granted at `at` is dropped, and its capability
/// revoked, at this sequenced position at every member. A later loosening does not restore it;
/// only a grant issued afterward has the loosened authority.
pub(crate) fn prune_grants(ctx: &Ctx<'_>, policy: &mut SpacePolicy, at: Timestamp) -> Result<()> {
    let mut kept = Vec::with_capacity(policy.grants.len());
    let mut revoked = Vec::new();
    for signed in std::mem::take(&mut policy.grants) {
        let issuance = &signed.statement;
        let held = policy.rights_at(issuance.issuer, at);
        if first_expiry(issuance) <= at {
            // An expired grant counts nowhere; it is simply no longer carried.
        } else if covers(&held, "grant:issue")
            && issuance
                .grants
                .iter()
                .all(|grant| held.iter().any(|right| right.covers(&grant.right)))
        {
            kept.push(signed);
        } else {
            let expiry = first_expiry(issuance);
            revoked.extend(issuance.revocation.iter().map(|id| (id.clone(), expiry)));
        }
    }
    policy.grants = kept;
    keep_revoked(ctx, policy, revoked, at)
}

/// Apply one pre-audit role control. It is checked as before and recorded as a role without
/// holders, so it confers no right; its version still orders later edits of that role.
pub(crate) fn apply_role_update(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    sender: PrincipalId,
    bytes: &[u8],
) -> Result<()> {
    let signed: rtk_proto::Signed<RoleUpdate> = rtk_codec::from_slice(bytes)?;
    let update = &signed.statement;
    if update.space != record.space || update.editor != sender {
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    let key = crate::facts::device_key(ctx.tx, ctx.now, &ctx.inner.trust, sender, update.issuer)?;
    signed.verify(&key)?;
    require_right(record, sender, update.mutation.right())?;
    validate_role_fields(
        ctx,
        record,
        &update.role,
        &update.parents,
        update.expires,
        update.issued_at,
    )?;
    let prior = current_role(ctx, record, &update.role)?;
    match update.mutation {
        RoleMutation::Create if prior.is_some() => return Err(Outcome::CasConflict.into()),
        RoleMutation::Edit | RoleMutation::ReplaceAuthority if prior.is_none() => {
            return Err(Outcome::NotFound.into());
        }
        _ => {}
    }
    let expected_version = prior.map_or(Generation(1), |prior| {
        Generation(prior.version.0.saturating_add(1))
    });
    if update.version != expected_version || record.policy.roles.contains_key(&update.role) {
        return Err(Outcome::CasConflict.into());
    }
    ctx.tx.put(
        kind::ROLE,
        &role_key(record.space, &update.role),
        &LegacyRoleRecord {
            space: record.space,
            role: update.role.clone(),
            version: update.version,
            rights: update.rights.clone(),
            parents: update.parents.clone(),
            expires: update.expires,
        },
    )
}

/// Every check a grant issuance must pass, at its issuer before it is queued and at every member
/// when it is sequenced: one grantee who is a member, at most one grant per right, all for one
/// target and lifetime within the bound, issued under the current authority generation, by an
/// issuer that holds `grant:issue` and every right it grants (§12.3).
fn check_grant_issuance(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    issuance: &GrantIssuance,
) -> Result<()> {
    let policy = &record.policy;
    let Some(first) = issuance.grants.first() else {
        return Err(Outcome::Malformed.into());
    };
    let rights: BTreeSet<&Right> = issuance.grants.iter().map(|grant| &grant.right).collect();
    if issuance.grants.len() > MAX_RIGHTS
        || rights.len() != issuance.grants.len()
        || issuance.revocation.is_empty()
        || issuance.revocation.len() > 64
        || issuance
            .revocation
            .iter()
            .any(|id| id.is_empty() || id.len() > 128)
        || issuance.grantee().is_none()
        || !policy.rights.contains_key(&first.grantee)
    {
        return Err(Outcome::Malformed.into());
    }
    for grant in &issuance.grants {
        // Every grant revalidates its lifetime bound for its right.
        ScopedGrant::new(
            &ctx.inner.registry,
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
            || grant.authority_generation != policy.authority_generation()
            || grant.issued_at > ctx.now
        {
            return Err(Outcome::PolicyDenied.into());
        }
    }
    // The record must describe the capability it carries, under the space's root: the same
    // rights, generation and expiry, and the revocation identifiers the token itself has, so
    // revoking the capability ends every record of it (§12.3).
    let token = rtk_policy::CapabilityToken::from_bytes(issuance.capability.0.clone())
        .map_err(|_| SdkError::Outcome(Outcome::Malformed))?;
    let claims = token
        .claims(policy.capability_root)
        .map_err(|_| SdkError::Outcome(Outcome::PolicyDenied))?;
    let ids = token
        .revocation_ids(policy.capability_root)
        .map_err(|_| SdkError::Outcome(Outcome::PolicyDenied))?;
    if ids != issuance.revocation
        || claims.rights != rights.iter().map(|right| (*right).clone()).collect()
        || claims.authority_generation != first.authority_generation
        || claims.expires.as_millis() / 1000 != first.expiry.as_millis() / 1000
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let held = policy.rights_at(issuance.issuer, first.issued_at);
    if !covers(&held, "grant:issue")
        || !issuance
            .grants
            .iter()
            .all(|grant| held.iter().any(|right| right.covers(&grant.right)))
    {
        return Err(Outcome::PolicyDenied.into());
    }
    if policy.kind == crate::SpaceKind::Group {
        // A grant newly conferring a template-floor right needs its holder to meet the floor,
        // as a role does (§25 F1).
        let before = policy.rights_at(first.grantee, first.issued_at);
        let newly: BTreeSet<Right> = issuance
            .grants
            .iter()
            .map(|grant| grant.right.clone())
            .filter(|right| !before.iter().any(|old| old.covers(right)))
            .collect();
        crate::authority::require_floor(ctx, record, first.grantee, &newly)?;
    }
    Ok(())
}

/// A sequenced grant issuance as every member checks it before applying it (at validation
/// step 4 and again when applying): signed by a device of its issuer, passing
/// [`check_grant_issuance`].
pub(crate) fn verify_grant_issuance(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    sender: PrincipalId,
    bytes: &[u8],
) -> Result<Signed<GrantIssuance>> {
    let signed: Signed<GrantIssuance> = rtk_codec::from_slice(bytes)?;
    let issuance = &signed.statement;
    if issuance.space != record.space || issuance.issuer != sender {
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    let key = crate::facts::device_key(ctx.tx, ctx.now, &ctx.inner.trust, sender, issuance.device)?;
    signed.verify(&key)?;
    check_grant_issuance(ctx, record, issuance)?;
    Ok(signed)
}

/// Apply one signed, sequenced grant issuance: from this position on, the grantee's boundaries
/// count it while it is live, its issuer still holds what it granted, and it is not revoked.
pub(crate) fn apply_grant_issuance(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    sender: PrincipalId,
    at: Timestamp,
    bytes: &[u8],
) -> Result<()> {
    let mut record = space::load(ctx.tx, record.space)?;
    let signed = verify_grant_issuance(ctx, &record, sender, bytes)?;
    let issuance = &signed.statement;
    // A grant that can never count again is not carried: expired at this sequenced position, or
    // revoked in this space already. Every member decides this from the same sequenced inputs.
    let revoked = &record.policy.revoked;
    record.policy.grants.retain(|held| {
        first_expiry(&held.statement) > at
            && !held
                .statement
                .revocation
                .iter()
                .any(|id| revoked.contains_key(id))
    });
    if issuance
        .revocation
        .iter()
        .any(|id| record.policy.revoked.contains_key(id))
        || first_expiry(issuance) <= at
        || record
            .policy
            .grants
            .iter()
            .any(|held| held.statement.revocation == issuance.revocation)
    {
        return space::store(ctx.tx, &record);
    }
    if record.policy.grants.len() >= MAX_GRANTS {
        return Err(Outcome::Overloaded.into());
    }
    record.policy.grants.push(signed);
    space::store(ctx.tx, &record)
}

/// The named roles and grants a policy carried into this endpoint in an invitation, kept as the
/// newcomer's provisional view until the members present at its admission agree on the space's
/// authority state (see [`crate::authority_admission`]). A role version or grant is kept when a
/// recorded device of its editor or issuer signed it for this space; the view establishes
/// nothing, and every authority-dependent operation is refused until the agreed state replaces
/// it.
pub(crate) fn carried(
    ctx: &Ctx<'_>,
    space: SpaceId,
    mut policy: SpacePolicy,
) -> Result<SpacePolicy> {
    let mut roles = BTreeMap::new();
    for (name, signed) in std::mem::take(&mut policy.roles)
        .into_iter()
        .take(MAX_ROLES)
    {
        let edit = &signed.statement;
        if name == edit.role
            && edit.space == space
            && signed_by(ctx, edit.editor, edit.issuer, |key| {
                signed.verify(key).map(|_| ()).map_err(Into::into)
            })?
        {
            roles.insert(name, signed);
        }
    }
    policy.roles = roles;
    let mut grants = Vec::new();
    for signed in std::mem::take(&mut policy.grants) {
        let issuance = &signed.statement;
        if grants.len() < MAX_GRANTS
            && issuance.space == space
            && signed_by(ctx, issuance.issuer, issuance.device, |key| {
                signed.verify(key).map(|_| ()).map_err(Into::into)
            })?
        {
            grants.push(signed);
        }
    }
    policy.grants = grants;
    if policy.revoked.len() > MAX_REVOKED {
        return Err(Outcome::Malformed.into());
    }
    Ok(policy)
}

/// The audited record of a role version this endpoint applied or was given.
pub(crate) fn audit(
    ctx: &Ctx<'_>,
    space: SpaceId,
    edit: &RoleEdit,
) -> Result<Option<rtk_policy::RoleEditRecord>> {
    ctx.tx
        .get(ROLE_AUDIT, &audit_key(space, &edit.role, edit.version))
}

/// Keep the audited record of a role version.
pub(crate) fn keep_audit(
    ctx: &Ctx<'_>,
    edit: &RoleEdit,
    audit: &rtk_policy::RoleEditRecord,
) -> Result<()> {
    ctx.tx.put(
        ROLE_AUDIT,
        &audit_key(edit.space, &edit.role, edit.version),
        audit,
    )
}

/// The pre-audit role records of a space, by role.
pub(crate) fn legacy_roles(
    ctx: &Ctx<'_>,
    space: SpaceId,
) -> Result<BTreeMap<String, LegacyRoleRecord>> {
    Ok(ctx
        .tx
        .scan::<LegacyRoleRecord>(kind::ROLE, space.as_bytes())?
        .into_iter()
        .filter(|(_, record)| record.space == space)
        .map(|(_, record)| (record.role.clone(), record))
        .collect())
}

/// Make `roles` the pre-audit role records of a space.
pub(crate) fn replace_legacy_roles(
    ctx: &Ctx<'_>,
    space: SpaceId,
    roles: &BTreeMap<String, LegacyRoleRecord>,
) -> Result<()> {
    for name in legacy_roles(ctx, space)?.keys() {
        ctx.tx.delete(kind::ROLE, &role_key(space, name))?;
    }
    for (name, record) in roles {
        ctx.tx.put(kind::ROLE, &role_key(space, name), record)?;
    }
    Ok(())
}

impl From<&RoleEdit> for LegacyRoleRecord {
    fn from(edit: &RoleEdit) -> Self {
        Self {
            space: edit.space,
            role: edit.role.clone(),
            version: edit.version,
            rights: edit.rights.clone(),
            parents: edit.parents.clone(),
            expires: edit.expires,
        }
    }
}

/// Whether `verify` accepts the key of `device`, a device of `principal` this endpoint
/// recorded. A device it has no record of is no signature; a fault of its own storage is an
/// error, never "not signed".
fn signed_by(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    device: DeviceId,
    verify: impl FnOnce(&VerifyingKey) -> Result<()>,
) -> Result<bool> {
    match crate::facts::device_key(ctx.tx, ctx.now, &ctx.inner.trust, principal, device) {
        Ok(key) => Ok(verify(&key).is_ok()),
        Err(error) if crate::receive::item_error(&error) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Whether a verified capability still counts at this boundary (§12.2). A capability that carries
/// a sequenced grant counts only while the grant's issuer still holds `grant:issue` and every
/// right it granted: a tightening of the issuer reaches it at its next use. Replacement authority
/// refuses a capability minted under an older authority generation. A request that was in
/// flight when the replacement was sequenced continues under its original limits, unless the
/// operator named it to stop at its next safe point; this check is that safe point. A stopped
/// request's work resumes under the new generation as a child request with a new capability.
pub(crate) fn require_live_capability(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    generation: Generation,
    revocation: &[Vec<u8>],
    request: Option<RequestId>,
) -> Result<()> {
    if let Some(issuance) = record
        .policy
        .grants
        .iter()
        .map(|held| &held.statement)
        .find(|issuance| issuance.revocation == revocation)
    {
        let issuer = record.policy.rights_at(issuance.issuer, ctx.now);
        if !covers(&issuer, "grant:issue")
            || !issuance
                .grants
                .iter()
                .all(|grant| issuer.iter().any(|right| right.covers(&grant.right)))
        {
            return Err(Outcome::PolicyDenied.into());
        }
    }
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

/// The rights `principal` holds through the roles of `roles` it holds, with their parents'.
fn rights_through(
    roles: &BTreeMap<&str, &RoleEdit>,
    principal: PrincipalId,
    now: Option<Timestamp>,
) -> BTreeSet<Right> {
    let live = |edit: &RoleEdit| {
        edit.expires
            .is_none_or(|expires| now.is_some_and(|now| now < expires))
    };
    let mut pending: Vec<&str> = roles
        .values()
        .filter(|edit| edit.holders.contains(&principal))
        .map(|edit| edit.role.as_str())
        .collect();
    let mut seen = BTreeSet::new();
    let mut rights = BTreeSet::new();
    while let Some(name) = pending.pop() {
        if seen.len() >= MAX_ROLES || !seen.insert(name) {
            continue;
        }
        let Some(edit) = roles.get(name) else {
            continue;
        };
        if !live(edit) {
            continue;
        }
        rights.extend(edit.rights.iter().cloned());
        pending.extend(edit.parents.iter().map(String::as_str));
    }
    rights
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

    /// The rights `principal` holds through the named roles it holds, with each role's parents'
    /// rights, while the role is live at `now`. Without a time, a role that expires confers
    /// nothing, so no time-free decision ever counts an expired role.
    pub(crate) fn role_rights(
        &self,
        principal: PrincipalId,
        now: Option<Timestamp>,
    ) -> BTreeSet<Right> {
        if self.roles.is_empty() {
            return BTreeSet::new();
        }
        rights_through(&self.role_table(), principal, now)
    }

    /// The sequenced grants to `principal` that count at `now`: issued under the current
    /// authority generation, by an issuer that still holds `grant:issue` and the right it
    /// granted (a tightening of the issuer reaches every grant it issued). Their target and
    /// lifetime are the evaluator's to check at the boundary.
    pub(crate) fn live_grants(&self, principal: PrincipalId, now: Timestamp) -> Vec<ScopedGrant> {
        let generation = self.authority_generation();
        let mut live = Vec::new();
        for issuance in self.grants.iter().map(|signed| &signed.statement) {
            if issuance.grantee() != Some(principal) {
                continue;
            }
            let issuer = self.rights_at(issuance.issuer, now);
            if !covers(&issuer, "grant:issue") {
                continue;
            }
            live.extend(
                issuance
                    .grants
                    .iter()
                    .filter(|grant| {
                        grant.authority_generation >= generation
                            && issuer.iter().any(|right| right.covers(&grant.right))
                    })
                    .cloned(),
            );
        }
        live
    }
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
    let set = current_controller_set(ctx)?;
    let count = rtk_identity::valid_controller_signature_count(
        &set,
        &statement,
        &crate::identity_bindings::live(ctx, principal)?,
        ctx.now,
        ctx.now,
        crate::facts::marks(ctx.tx)?
            .kt_at
            .unwrap_or(Timestamp::from_millis(0)),
        rtk_types::defaults::KT_MAX_STALENESS,
        ctx.inner.webauthn(),
    )?;
    if count == 0 || count < usize::from(set.use_threshold()) {
        return Err(Outcome::PolicyDenied.into());
    }
    match &statement.statement.body {
        ControllerStatementBody::AskAnswer { proposal, answer } => {
            let held = crate::ceremony::pending(ctx.tx, *proposal)?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            if held.principal != principal {
                return Err(Outcome::PolicyDenied.into());
            }
            let space = match crate::ceremony::decision(&held)? {
                crate::ceremony::TypedDecision::AirlockAsk(value) => value.space,
                crate::ceremony::TypedDecision::IntroductionAccept(value) => value.space,
                _ => return Err(Outcome::Malformed.into()),
            };
            crate::space::answer_airlock(ctx, space, *proposal, *answer)?;
        }
        _ => apply_effect(ctx, &statement)?,
    }
    Ok(ControllerWrite::Applied)
}

/// Refuse a statement whose local effect could not apply now: a loosening or replacement that
/// names a manifest version other than the one in force fails its compare-and-set before it is
/// journaled (§12.9).
pub(crate) fn check_effect(ctx: &Ctx<'_>, statement: &SignedControllerStatement) -> Result<()> {
    let current = || -> Result<ConsentManifest> {
        ctx.tx
            .get::<ConsentManifest>(kind::SINGLETON, b"consent-manifest")?
            .ok_or(SdkError::Outcome(Outcome::NotFound))
    };
    match &statement.statement.body {
        ControllerStatementBody::ConsentLoosen(manifest) => {
            rtk_policy::compare_and_set_loosen(&current()?, manifest.clone())?;
        }
        ControllerStatementBody::ConsentReplace(manifest) => {
            let old = current()?;
            if manifest.principal != old.principal || manifest.base_version != Some(old.version) {
                return Err(SdkError::Outcome(Outcome::CasConflict));
            }
        }
        _ => {}
    }
    Ok(())
}

/// The local effect of a controller statement that took effect (§12.9): a consent narrowing,
/// loosening or replacement, a bridge opt-in, a derivative relaxation. A set change takes
/// effect through the replayed controller set, a role binding through the binding store, and a
/// reveal through the secret path that verifies its window; none has another local effect.
pub(crate) fn apply_effect(ctx: &Ctx<'_>, statement: &SignedControllerStatement) -> Result<()> {
    let principal = statement.statement.principal;
    match &statement.statement.body {
        ControllerStatementBody::ConsentNarrow(manifest) => {
            let old = ctx
                .tx
                .get::<ConsentManifest>(kind::SINGLETON, b"consent-manifest")?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            rtk_policy::validate_narrowing(&old, manifest)?;
            ctx.tx.put(kind::SINGLETON, b"consent-manifest", manifest)?;
        }
        ControllerStatementBody::ConsentLoosen(manifest) => {
            let old = ctx
                .tx
                .get::<ConsentManifest>(kind::SINGLETON, b"consent-manifest")?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            let replacement = rtk_policy::compare_and_set_loosen(&old, manifest.clone())?;
            crate::identity_bindings::retain_manifest(ctx, &old)?;
            ctx.tx
                .put(kind::SINGLETON, b"consent-manifest", &replacement)?;
        }
        ControllerStatementBody::ConsentReplace(manifest) => {
            let old = ctx
                .tx
                .get::<ConsentManifest>(kind::SINGLETON, b"consent-manifest")?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            if manifest.principal != old.principal || manifest.base_version != Some(old.version) {
                return Err(SdkError::Outcome(Outcome::CasConflict));
            }
            crate::identity_bindings::retain_manifest(ctx, &old)?;
            ctx.tx.put(kind::SINGLETON, b"consent-manifest", manifest)?;
        }
        ControllerStatementBody::BridgeOptIn {
            target,
            space,
            expiry,
        } => {
            let manifest = ctx
                .tx
                .get::<ConsentManifest>(kind::SINGLETON, b"consent-manifest")?
                .unwrap_or(ConsentManifest {
                    principal,
                    version: 0,
                    base_version: None,
                    rules: Vec::new(),
                    issued_at: ctx.now,
                });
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
            next.rules.push(rule);
            ctx.tx.put(kind::SINGLETON, b"consent-manifest", &next)?;
        }
        ControllerStatementBody::DerivativeRelax { target, policy } => {
            ctx.tx.put(
                kind::DERIVATIVE_RELAX,
                &rtk_proto::tagged_digest("ratatoskr.derivative-relax", target)?,
                policy,
            )?;
        }
        ControllerStatementBody::RoleBinding(_) => {
            crate::identity_bindings::install_authorized(ctx, statement)?;
        }
        ControllerStatementBody::ControllerChange { .. }
        | ControllerStatementBody::Veto { .. }
        | ControllerStatementBody::AskAnswer { .. }
        | ControllerStatementBody::Reveal { .. } => {}
    }
    Ok(())
}

pub(crate) const NARROWING_CONTROL: &str = "rtk-sdk.derivative-narrowing";
const NARROWING_PROJECTION: &str = "derivative-narrowing-projection";
fn derivative_rules(manifest: &ConsentManifest, space: SpaceId) -> Vec<rtk_proto::ConsentRule> {
    manifest
        .rules
        .iter()
        .filter(|rule| {
            rule.action() == rtk_proto::ConsentAction::Derivatives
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
fn publish_narrowing(
    ctx: &mut Ctx<'_>,
    old: &ConsentManifest,
    manifest: &ConsentManifest,
) -> Result<()> {
    for record in crate::space::all(ctx.tx)? {
        let rules = derivative_rules(manifest, record.space);
        if rules == derivative_rules(old, record.space) {
            continue;
        }
        let projection = rtk_proto::Signed::sign(
            ConsentManifest {
                rules,
                ..manifest.clone()
            },
            ctx.inner.keys().signing(),
        )?;
        ctx.tx.put(
            NARROWING_PROJECTION,
            &rtk_codec::to_vec(&(record.space, manifest.principal))?,
            &projection,
        )?;
        crate::outbox::queue(
            ctx,
            crate::Compose::new(
                record.space,
                record.main_thread,
                rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                    name: NARROWING_CONTROL.into(),
                    body: rtk_codec::to_vec(&projection)?,
                }),
            ),
        )?;
    }
    Ok(())
}
pub(crate) fn apply_narrowing(
    ctx: &Ctx<'_>,
    space: SpaceId,
    sender: PrincipalId,
    device: DeviceId,
    bytes: &[u8],
) -> Result<()> {
    let projection: rtk_proto::Signed<ConsentManifest> = rtk_codec::from_slice(bytes)?;
    projection.verify(&crate::facts::device_key(
        ctx.tx,
        ctx.now,
        &ctx.inner.trust,
        sender,
        device,
    )?)?;
    let manifest = &projection.statement;
    if manifest.principal != sender || manifest.rules != derivative_rules(manifest, space) {
        return Err(Outcome::PolicyDenied.into());
    }
    let key = rtk_codec::to_vec(&(space, sender))?;
    if let Some(prior) = ctx
        .tx
        .get::<rtk_proto::Signed<ConsentManifest>>(NARROWING_PROJECTION, &key)?
    {
        let facts = crate::facts::load(ctx.tx, sender)?
            .ok_or_else(|| crate::store::corrupt("derivative narrowing signer"))?;
        if !facts.chain.iter().any(|entry| {
            prior
                .verify(&entry.certificate.statement.device_key)
                .is_ok()
        }) {
            return Err(crate::store::corrupt("derivative narrowing"));
        }
        if prior == projection {
            return Ok(());
        }
        let mut next = manifest.clone();
        next.base_version = Some(prior.statement.version);
        rtk_policy::validate_narrowing(&prior.statement, &next)?;
    }
    ctx.tx.put(NARROWING_PROJECTION, &key, &projection)
}
impl Endpoint {
    /// Only the sequenced derivative rules for this space, without the author's private manifest.
    pub async fn derivative_narrowing(
        &self,
        space: SpaceId,
        principal: PrincipalId,
    ) -> Result<Option<rtk_proto::Signed<ConsentManifest>>> {
        self.run(move |ctx| {
            crate::space::load(ctx.tx, space)?;
            let projection: Option<rtk_proto::Signed<ConsentManifest>> = ctx.tx.get(
                NARROWING_PROJECTION,
                &rtk_codec::to_vec(&(space, principal))?,
            )?;
            if let Some(projection) = &projection {
                let facts = crate::facts::load(ctx.tx, principal)?
                    .ok_or_else(|| crate::store::corrupt("derivative narrowing signer"))?;
                if !facts.chain.iter().any(|entry| {
                    projection
                        .verify(&entry.certificate.statement.device_key)
                        .is_ok()
                }) {
                    return Err(crate::store::corrupt("derivative narrowing"));
                }
            }
            Ok(projection)
        })
        .await
    }
}
pub(crate) fn derivative_narrowing_gate(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    author: PrincipalId,
    thread: rtk_types::ThreadId,
) -> Result<()> {
    if let Some(projection) = ctx.tx.get::<rtk_proto::Signed<ConsentManifest>>(
        NARROWING_PROJECTION,
        &rtk_codec::to_vec(&(record.space, author))?,
    )? {
        let facts = crate::facts::load(ctx.tx, author)?
            .ok_or_else(|| crate::store::corrupt("derivative narrowing signer"))?;
        if !facts.chain.iter().any(|entry| {
            projection
                .verify(&entry.certificate.statement.device_key)
                .is_ok()
        }) {
            return Err(crate::store::corrupt("derivative narrowing"));
        }
        let world = crate::consent::world(ctx, record, ctx.principal()?, Some(thread))?;
        // With no matching restriction this projection adds nothing to the derivative decision.
        let decision = rtk_policy::evaluate_private_consent(
            ctx.now,
            Some(&projection.statement),
            rtk_proto::ConsentAction::Derivatives,
            &world,
            rtk_proto::PrincipalKind::Human,
            None,
        );
        if !decision.is_allow() {
            return Err(Outcome::DeclinedByRecipientPolicy.into());
        }
    }
    Ok(())
}

impl crate::BrokerClient {
    /// Fence issuance against the current sequencer, then recheck the issuer's
    /// rights and authority generations in the transaction that records the grant (§12.1, §18.4).
    #[allow(clippy::too_many_arguments)]
    pub async fn issue_grant(
        &self,
        space: SpaceId,
        principal: PrincipalId,
        holder: VerifyingKey,
        rights: BTreeSet<Right>,
        expiry: Timestamp,
        thread: Option<rtk_types::ThreadId>,
        request: Option<rtk_types::RequestId>,
    ) -> Result<CapabilityRef> {
        let (applied, policy, membership) = self
            .endpoint
            .run(move |ctx| {
                let record = space::load(ctx.tx, space)?;
                require_right(&record, ctx.principal()?, "grant:issue")?;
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
        self.endpoint
            .mint_grant(
                space,
                principal,
                holder,
                rights,
                expiry,
                thread,
                request,
                Some((applied, policy, membership)),
            )
            .await
    }
}
