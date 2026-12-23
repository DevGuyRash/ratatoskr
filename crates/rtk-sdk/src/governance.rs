//! Endpoint-owned governance mutations.
//!
//! The local API is only a transport surface.  These methods keep the authority, consent,
//! capability and controller checks in the SDK transaction that owns the endpoint state.  The
//! daemon maps its DTOs to these typed methods and never edits governance records itself.

use crate::endpoint::Ctx;
use crate::space::{self, SpaceRecord};
use crate::store::kind;
use crate::{Endpoint, Result, SdkError};
use rtk_crypto::{KeyClass, StatementClass, VerifyingKey};
use rtk_policy::{GrantTarget, Right, ScopedGrant};
use rtk_proto::{
    CapabilityRef, ConsentManifest, ControllerSet, ControllerStatementBody,
    SignedControllerStatement,
};
use rtk_types::{DeviceId, Generation, Outcome, PrincipalId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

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

/// The durable role projection used by the governance API. Role rights are separate from every
/// member's authority snapshot: editing a named role never rewrites the editor's own rights.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleRecord {
    pub space: SpaceId,
    pub role: String,
    pub version: Generation,
    pub rights: BTreeSet<Right>,
    pub parents: Vec<String>,
    pub expires: Option<Timestamp>,
}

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

impl rtk_proto::Statement for RoleUpdate {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.role-update", KeyClass::Device)
    }
}

pub(crate) const ROLE_CONTROL: &str = "rtk-sdk.role";
pub(crate) const GRANT_REVOKE_CONTROL: &str = "rtk-sdk.grant-revoke";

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

/// Endpoint-local metadata for one issued grant. The credential remains a typed capability
/// reference; this record is the durable index used by `grant.list` and revocation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantRecord {
    pub space: SpaceId,
    pub principal: PrincipalId,
    pub rights: BTreeSet<Right>,
    pub expiry: Timestamp,
    pub capability: CapabilityRef,
    pub revoked: bool,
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
    /// Publish a role/authority revision after checking the caller's current role right.
    #[allow(clippy::too_many_arguments)]
    pub async fn write_role(
        &self,
        space: SpaceId,
        role: String,
        expected: Generation,
        rights: BTreeSet<Right>,
        parents: Vec<String>,
        expires: Option<Timestamp>,
        mutation: RoleMutation,
    ) -> Result<crate::OutboxId> {
        self.run_changed(move |ctx| {
            if role.is_empty() || role.len() > 128 {
                return Err(SdkError::Outcome(Outcome::Malformed));
            }
            let record = space::load(ctx.tx, space)?;
            let principal = ctx.principal()?;
            crate::facts::require_fresh_authority(ctx.tx, ctx.now)?;
            let required = match mutation {
                RoleMutation::Create => "role:create",
                RoleMutation::Edit => "role:edit",
                RoleMutation::ReplaceAuthority => "role:edit",
            };
            require_right(&record, principal, required)?;
            validate_role_fields(ctx, space, &role, &parents, expires, ctx.now)?;
            let prior = role_record(ctx, space, &role)?;
            if matches!(mutation, RoleMutation::Create) && expected != Generation(0) {
                return Err(SdkError::Outcome(Outcome::CasConflict));
            }
            if matches!(
                mutation,
                RoleMutation::Edit | RoleMutation::ReplaceAuthority
            ) && prior.as_ref().is_none_or(|prior| prior.version != expected)
            {
                return Err(SdkError::Outcome(Outcome::CasConflict));
            }
            let version = match mutation {
                RoleMutation::Create if prior.is_some() => {
                    return Err(SdkError::Outcome(Outcome::CasConflict));
                }
                RoleMutation::Create => Generation(1),
                RoleMutation::Edit | RoleMutation::ReplaceAuthority => prior
                    .as_ref()
                    .map(|record| Generation(record.version.0.saturating_add(1)))
                    .ok_or(SdkError::Outcome(Outcome::NotFound))?,
            };
            let update = RoleUpdate {
                space,
                editor: principal,
                issuer: ctx.inner.device,
                issued_at: ctx.now,
                role: role.clone(),
                version,
                rights: rights.clone(),
                parents: parents.clone(),
                expires,
                mutation,
            };
            let signed = rtk_proto::Signed::sign(update, ctx.inner.keys().signing())?;
            crate::outbox::queue(
                ctx,
                crate::Compose::new(
                    space,
                    record.main_thread,
                    rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                        name: ROLE_CONTROL.into(),
                        body: rtk_codec::to_vec(&signed)?,
                    }),
                ),
            )
        })
        .await
    }

    /// Local issuance for a space without a native broker. Published spaces use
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
        self.run(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            let issuer = ctx.principal()?;
            require_right(&record, issuer, "grant:issue")?;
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
            if expiry <= ctx.now
                || expiry.saturating_since(ctx.now) > rtk_types::defaults::CAPABILITY_TOKEN_LIFETIME
            {
                return Err(SdkError::Outcome(Outcome::PolicyDenied));
            }
            let grant_target = target(space, thread, request);
            let authority_generation = record.policy.generation;
            for right in &rights {
                ScopedGrant::new(
                    &ctx.inner.registry,
                    principal,
                    right.clone(),
                    grant_target.clone(),
                    ctx.now,
                    expiry,
                    authority_generation,
                )?;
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
            if let Some(thread) = thread {
                claims.scopes.insert(format!("thread:{thread}"));
            }
            if let Some(request) = request {
                claims.scopes.insert(format!("request:{request}"));
            }
            let token = issuer_key.mint(&ctx.inner.registry, ctx.now, &claims, &mut *ctx.rng)?;
            let capability = CapabilityRef(token.to_bytes());
            let key = grant_key(space, &capability)?;
            ctx.tx.put(
                kind::GRANT,
                &key,
                &GrantRecord {
                    space,
                    principal,
                    rights,
                    expiry,
                    capability: capability.clone(),
                    revoked: false,
                },
            )?;
            Ok(capability)
        })
        .await
    }

    /// Record a capability revocation by the token's stable Biscuit revocation identifiers.
    /// Every later authority check consults this endpoint-local set before accepting the token.
    pub async fn revoke_grant(&self, space: SpaceId, capability: CapabilityRef) -> Result<()> {
        self.run_changed(move |ctx| {
            let token = rtk_policy::CapabilityToken::from_bytes(capability.0.clone())
                .map_err(|_| SdkError::Outcome(Outcome::Malformed))?;
            let record = space::load(ctx.tx, space)?;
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
            let key = grant_key(space, &capability)?;
            if let Some(mut record) = ctx.tx.get::<GrantRecord>(kind::GRANT, &key)? {
                record.revoked = true;
                ctx.tx.put(kind::GRANT, &key, &record)?;
            }
            Ok(())
        })
        .await
    }

    /// Return the durable grant metadata for one space. The capability bytes are references, not
    /// an authority shortcut; every use still verifies the token and the revocation feed.
    pub async fn grant_records(&self, space: SpaceId) -> Result<Vec<GrantRecord>> {
        self.run(move |ctx| {
            let mut records = Vec::new();
            for (_key, record) in ctx.tx.scan::<GrantRecord>(kind::GRANT, space.as_bytes())? {
                if record.space == space && !record.revoked {
                    records.push(record);
                }
            }
            records.sort_by_key(|record| (record.expiry, record.principal));
            Ok(records)
        })
        .await
    }

    /// Read the committed role documents for a space.
    pub async fn role_records(&self, space: SpaceId) -> Result<Vec<RoleRecord>> {
        self.run(move |ctx| {
            let mut records = Vec::new();
            for (_key, record) in ctx.tx.scan::<RoleRecord>(kind::ROLE, space.as_bytes())? {
                if record.space == space {
                    records.push(record);
                }
            }
            records.sort_by(|left, right| left.role.cmp(&right.role));
            Ok(records)
        })
        .await
    }

    /// Read one committed role document.
    pub async fn role_record(&self, space: SpaceId, role: String) -> Result<RoleRecord> {
        self.run(move |ctx| {
            role_record(ctx, space, &role)?.ok_or(SdkError::Outcome(Outcome::NotFound))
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
    for id in &value.ids {
        if id.is_empty() || id.len() > 128 {
            return Err(SdkError::Outcome(Outcome::Malformed));
        }
        ctx.tx.put(kind::GRANT_REVOKED, id, &())?;
    }
    Ok(())
}

fn grant_key(space: SpaceId, capability: &CapabilityRef) -> Result<Vec<u8>> {
    let digest = rtk_proto::tagged_digest("ratatoskr.sdk.grant", capability)?;
    Ok([space.as_bytes().as_slice(), digest.as_slice()].concat())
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

pub(crate) fn redistribute_grant_revocations(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    let record = crate::space::load(ctx.tx, space)?;
    if !record.policy.holds(ctx.principal()?, "grant:issue") {
        return Ok(());
    }
    for ids in revoked_grants(ctx)?.chunks(1024) {
        let signed = rtk_proto::Signed::sign(
            GrantRevocation {
                space,
                issuer: ctx.inner.device,
                ids: ids.to_vec(),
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
    }
    Ok(())
}

fn role_key(space: SpaceId, role: &str) -> Vec<u8> {
    [space.as_bytes().as_slice(), role.as_bytes()].concat()
}

fn role_record(ctx: &Ctx<'_>, space: SpaceId, role: &str) -> Result<Option<RoleRecord>> {
    ctx.tx.get(kind::ROLE, &role_key(space, role))
}

fn validate_role_fields(
    ctx: &Ctx<'_>,
    space: SpaceId,
    role: &str,
    parents: &[String],
    expires: Option<Timestamp>,
    at: Timestamp,
) -> Result<()> {
    let unique_parents: BTreeSet<&str> = parents.iter().map(String::as_str).collect();
    if parents.len() > 32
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
        if role_record(ctx, space, parent)?.is_none() {
            return Err(SdkError::Outcome(Outcome::NotFound));
        }
    }
    Ok(())
}

/// Apply one signed, sequenced role document. This is called from the normal MLS control path,
/// so every member validates the same editor, generation, parent and expiry constraints.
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
    let required = match update.mutation {
        RoleMutation::Create => "role:create",
        RoleMutation::Edit | RoleMutation::ReplaceAuthority => "role:edit",
    };
    require_right(record, sender, required)?;
    validate_role_fields(
        ctx,
        record.space,
        &update.role,
        &update.parents,
        update.expires,
        update.issued_at,
    )?;
    let prior = ctx
        .tx
        .get::<RoleRecord>(kind::ROLE, &role_key(record.space, &update.role))?;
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
    if update.version != expected_version {
        return Err(Outcome::CasConflict.into());
    }
    ctx.tx.put(
        kind::ROLE,
        &role_key(record.space, &update.role),
        &RoleRecord {
            space: record.space,
            role: update.role.clone(),
            version: update.version,
            rights: update.rights.clone(),
            parents: update.parents.clone(),
            expires: update.expires,
        },
    )
}

/// Require this principal's controller set to have signed `statement` at its use threshold.
pub(crate) fn require_use_threshold(
    ctx: &Ctx<'_>,
    statement: &SignedControllerStatement,
) -> Result<()> {
    let set = current_controller_set(ctx)?;
    let count = rtk_identity::valid_controller_signature_count(
        &set,
        statement,
        &crate::identity_bindings::live(ctx, statement.statement.principal)?,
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
    Ok(())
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
            crate::consent_review::reviewed(ctx, &replacement, statement.statement.signed_at)?;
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
            crate::consent_review::reviewed(ctx, manifest, statement.statement.signed_at)?;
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
