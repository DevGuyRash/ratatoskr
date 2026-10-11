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
use rtk_identity::{ControllerEvaluation, PendingChange};
use rtk_policy::{GrantTarget, Right, ScopedGrant};
use rtk_proto::{
    CapabilityRef, ConsentManifest, ControllerSet, ControllerStatementBody,
    SignedControllerStatement,
};
use rtk_types::{DeviceId, DurationMs, Generation, Outcome, PrincipalId, SpaceId, Timestamp};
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
    generation: Generation,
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

/// The result of an authority write.  The returned projection is metadata only; the signed
/// authority snapshot is carried by the normal SDK outbox and becomes effective when sequenced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorityWrite {
    /// The new authority generation.
    pub generation: Generation,
    /// The effective rights in the new snapshot.
    pub rights: BTreeSet<Right>,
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

/// The result of a controller statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControllerWrite {
    /// The statement was applied immediately.
    Applied,
    /// One valid controller signature opened the objection window.
    Pending(PendingChange),
    /// The statement was vetoed or did not pass the current policy.
    Vetoed,
}

const CONTROLLER_WINDOW: DurationMs = DurationMs::from_hours(72);

fn current_controller_set(ctx: &Ctx<'_>) -> Result<ControllerSet> {
    if let Some(set) = ctx.tx.get(kind::CONTROLLER, b"current")? {
        return Ok(set);
    }
    ctx.identity()?
        .credential
        .statement
        .controller_set
        .ok_or(SdkError::Outcome(Outcome::NotFound))
}

fn store_controller_set(ctx: &Ctx<'_>, set: &ControllerSet) -> Result<()> {
    ctx.tx.put(kind::CONTROLLER, b"current", set)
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
    ) -> Result<AuthorityWrite> {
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
            if record.policy.generation != expected {
                return Err(SdkError::Outcome(Outcome::PolicyInputStale));
            }
            validate_role_fields(ctx, space, &role, &parents, expires, ctx.now)?;
            let prior = role_record(ctx, space, &role)?;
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
            if ctx.tx.exists(kind::ROLE_PENDING, &role_key(space, &role))? {
                return Err(SdkError::Outcome(Outcome::PolicyInputStale));
            }
            let generation = Generation(
                record
                    .policy
                    .generation
                    .0
                    .checked_add(1)
                    .ok_or(SdkError::Outcome(Outcome::PolicyDenied))?,
            );
            let update = RoleUpdate {
                space,
                editor: principal,
                issuer: ctx.inner.device,
                generation,
                issued_at: ctx.now,
                role: role.clone(),
                version,
                rights: rights.clone(),
                parents: parents.clone(),
                expires,
                mutation,
            };
            let signed = rtk_proto::Signed::sign(update, ctx.inner.keys.signing())?;
            Ok(AuthorityWrite {
                generation,
                rights: rights.clone(),
            })
            .and_then(|result| {
                ctx.tx.put(
                    kind::ROLE_PENDING,
                    &role_key(space, &role),
                    &RoleRecord {
                        space,
                        role,
                        version,
                        rights,
                        parents,
                        expires,
                    },
                )?;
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
                )?;
                Ok(result)
            })
        })
        .await
    }

    /// Mint a holder-bound Biscuit grant after checking the issuer's grant right and scope.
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
        self.run(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            let issuer = ctx.principal()?;
            require_right(&record, issuer, "grant:issue")?;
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
            let seed: [u8; 32] = seed
                .as_slice()
                .try_into()
                .map_err(|_| SdkError::Invalid("issuer seed"))?;
            let issuer_key = rtk_policy::CapabilityIssuer::from_bytes(&seed);
            let mut claims = rtk_policy::CapabilityClaims::new(
                format!("space:{space}"),
                format!("principal:{principal}"),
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
                ctx.inner.keys.signing(),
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

    /// Read the committed and locally pending role documents for a space.
    pub async fn role_records(&self, space: SpaceId) -> Result<Vec<RoleRecord>> {
        self.run(move |ctx| {
            let mut records = Vec::new();
            for (_key, record) in ctx.tx.scan::<RoleRecord>(kind::ROLE, space.as_bytes())? {
                if record.space == space {
                    records.push(record);
                }
            }
            for (_key, record) in ctx
                .tx
                .scan::<RoleRecord>(kind::ROLE_PENDING, space.as_bytes())?
            {
                if record.space == space {
                    records.retain(|current| current.role != record.role);
                    records.push(record);
                }
            }
            records.sort_by(|left, right| left.role.cmp(&right.role));
            Ok(records)
        })
        .await
    }

    /// Read one committed or pending role document.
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
            ctx.tx.put(kind::SINGLETON, b"consent-manifest", &manifest)
        })
        .await
    }

    /// Apply a controller-signed statement.  Signature counting, CAS, threshold and the
    /// objection-window decision all come from `rtk-identity`; manifest semantics come from
    /// `rtk-policy`.
    pub async fn apply_controller_statement(
        &self,
        statement: SignedControllerStatement,
    ) -> Result<ControllerWrite> {
        self.run_changed(move |ctx| apply_controller_statement(ctx, statement))
            .await
    }

    /// Read the current controller set, including a locally applied newer version.
    pub async fn controller_set(&self) -> Result<ControllerSet> {
        self.run(|ctx| current_controller_set(ctx)).await
    }

    /// Return the stable public IDs for controller statements waiting out an objection window.
    pub async fn pending_controller_changes(&self) -> Result<Vec<rtk_types::ProposalId>> {
        self.run(|ctx| {
            let mut pending = Vec::new();
            for (key, _change) in ctx
                .tx
                .scan::<PendingChange>(kind::CONTROLLER_PENDING, &[])?
            {
                let digest: [u8; 32] = key
                    .as_slice()
                    .try_into()
                    .map_err(|_| SdkError::Invalid("controller digest"))?;
                pending.push(rtk_types::ProposalId::from_bytes(
                    digest[..16]
                        .try_into()
                        .map_err(|_| SdkError::Invalid("controller proposal"))?,
                ));
            }
            pending.sort_unstable();
            Ok(pending)
        })
        .await
    }

    /// Whether this endpoint has exposed a controller set through an applied statement or an
    /// objection-window proposal.  A freshly bootstrapped daemon keeps the set private until a
    /// governance operation actually uses it.
    pub async fn controller_activity(&self) -> Result<bool> {
        self.run(|ctx| {
            Ok(!ctx
                .tx
                .scan::<PendingChange>(kind::CONTROLLER_PENDING, &[])?
                .is_empty()
                || !ctx
                    .tx
                    .scan::<SignedControllerStatement>(kind::CONTROLLER_STATEMENT, &[])?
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
    let key = crate::facts::device_key(ctx.tx, ctx.now, sender, value.issuer)?;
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

fn role_key(space: SpaceId, role: &str) -> Vec<u8> {
    [space.as_bytes().as_slice(), role.as_bytes()].concat()
}

fn role_record(ctx: &Ctx<'_>, space: SpaceId, role: &str) -> Result<Option<RoleRecord>> {
    Ok(ctx
        .tx
        .get(kind::ROLE_PENDING, &role_key(space, role))?
        .or(ctx.tx.get(kind::ROLE, &role_key(space, role))?))
}

fn reject_role_update(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    role: &str,
    error: SdkError,
) -> Result<()> {
    // A locally queued role is only a speculative projection. Once its signed control is
    // rejected by the member validation path, remove that projection so a later retry can use
    // the real role/version rather than a permanent phantom.
    ctx.tx.delete(kind::ROLE_PENDING, &role_key(space, role))?;
    Err(error)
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
    let key = crate::facts::device_key(ctx.tx, ctx.now, sender, update.issuer)?;
    signed.verify(&key)?;
    let required = match update.mutation {
        RoleMutation::Create => "role:create",
        RoleMutation::Edit | RoleMutation::ReplaceAuthority => "role:edit",
    };
    if let Err(error) = require_right(record, sender, required) {
        return reject_role_update(ctx, record.space, &update.role, error);
    }
    let expected_generation = match record.policy.generation.0.checked_add(1).map(Generation) {
        Some(generation) => generation,
        None => {
            return reject_role_update(
                ctx,
                record.space,
                &update.role,
                SdkError::Outcome(Outcome::PolicyDenied),
            );
        }
    };
    if update.generation != expected_generation {
        return reject_role_update(
            ctx,
            record.space,
            &update.role,
            SdkError::Outcome(Outcome::PolicyInputStale),
        );
    }
    if let Err(error) = validate_role_fields(
        ctx,
        record.space,
        &update.role,
        &update.parents,
        update.expires,
        update.issued_at,
    ) {
        return reject_role_update(ctx, record.space, &update.role, error);
    }
    let prior = ctx
        .tx
        .get::<RoleRecord>(kind::ROLE, &role_key(record.space, &update.role))?;
    match update.mutation {
        RoleMutation::Create if prior.is_some() => {
            return reject_role_update(
                ctx,
                record.space,
                &update.role,
                SdkError::Outcome(Outcome::CasConflict),
            );
        }
        RoleMutation::Edit | RoleMutation::ReplaceAuthority if prior.is_none() => {
            return reject_role_update(
                ctx,
                record.space,
                &update.role,
                SdkError::Outcome(Outcome::NotFound),
            );
        }
        _ => {}
    }
    let expected_version = prior.map_or(Generation(1), |prior| {
        Generation(prior.version.0.saturating_add(1))
    });
    if update.version != expected_version {
        return reject_role_update(
            ctx,
            record.space,
            &update.role,
            SdkError::Outcome(Outcome::PolicyInputStale),
        );
    }
    let next = record.clone();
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
    )?;
    ctx.tx
        .delete(kind::ROLE_PENDING, &role_key(record.space, &update.role))?;
    crate::space::store(ctx.tx, &next)
}

fn apply_controller_statement(
    ctx: &mut Ctx<'_>,
    statement: SignedControllerStatement,
) -> Result<ControllerWrite> {
    let principal = ctx.principal()?;
    if statement.statement.principal != principal {
        return Err(SdkError::Outcome(Outcome::NotAdmitted));
    }
    let set = current_controller_set(ctx)?;
    let count = rtk_identity::valid_controller_signature_count(
        &set,
        &statement,
        &[],
        ctx.now,
        ctx.now,
        ctx.now,
        rtk_types::defaults::KT_MAX_STALENESS,
        None,
    )?;
    if count == 0 {
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    let digest = statement.digest()?;
    match &statement.statement.body {
        ControllerStatementBody::ControllerChange { .. } => {
            let device_set = crate::facts::load(ctx.tx, principal)?
                .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?
                .device_set(ctx.now)?;
            let pending: Vec<PendingChange> = ctx
                .tx
                .scan(kind::CONTROLLER_PENDING, &[])?
                .into_iter()
                .map(|(_, value)| value)
                .collect();
            let evaluation = rtk_identity::evaluate_controller_change(
                &set,
                &statement,
                principal,
                ctx.now,
                ctx.now,
                CONTROLLER_WINDOW,
                &[],
                None,
                None,
                None,
                &device_set,
                &pending,
                &[],
                ctx.now,
                rtk_types::defaults::KT_MAX_STALENESS,
                None,
            )?;
            return match evaluation {
                ControllerEvaluation::Applied(next) => {
                    store_controller_set(ctx, &next)?;
                    ctx.tx
                        .put(kind::CONTROLLER_STATEMENT, &digest, &statement)?;
                    Ok(ControllerWrite::Applied)
                }
                ControllerEvaluation::Pending(change) => {
                    ctx.tx.put(kind::CONTROLLER_PENDING, &digest, &change)?;
                    Ok(ControllerWrite::Pending(change))
                }
                ControllerEvaluation::Vetoed | ControllerEvaluation::Deadlocked => {
                    Ok(ControllerWrite::Vetoed)
                }
            };
        }
        ControllerStatementBody::Veto { change } => {
            if count < 1 {
                return Err(SdkError::Outcome(Outcome::PolicyDenied));
            }
            ctx.tx.delete(kind::CONTROLLER_PENDING, change)?;
            ctx.tx
                .put(kind::CONTROLLER_STATEMENT, &digest, &statement)?;
            return Ok(ControllerWrite::Applied);
        }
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
            if count < usize::from(set.use_threshold()) {
                return Err(SdkError::Outcome(Outcome::CeremonyRequired));
            }
            let replacement = rtk_policy::compare_and_set_loosen(&old, manifest.clone())?;
            ctx.tx
                .put(kind::SINGLETON, b"consent-manifest", &replacement)?;
        }
        ControllerStatementBody::ConsentReplace(manifest) => {
            if count < usize::from(set.use_threshold()) {
                return Err(SdkError::Outcome(Outcome::CeremonyRequired));
            }
            let old = ctx
                .tx
                .get::<ConsentManifest>(kind::SINGLETON, b"consent-manifest")?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            if manifest.principal != old.principal || manifest.base_version != Some(old.version) {
                return Err(SdkError::Outcome(Outcome::CasConflict));
            }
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
        ControllerStatementBody::AskAnswer { .. }
        | ControllerStatementBody::RoleBinding(_)
        | ControllerStatementBody::Reveal { .. } => {}
    }
    if count < usize::from(set.use_threshold()) {
        return Ok(ControllerWrite::Pending(PendingChange {
            principal,
            digest,
            base_version: set.version(),
            proposed_at: ctx.now,
            window_ends: rtk_identity::objection_window_end(ctx.now, CONTROLLER_WINDOW)?,
            signers: Vec::new(),
        }));
    }
    ctx.tx
        .put(kind::CONTROLLER_STATEMENT, &digest, &statement)?;
    Ok(ControllerWrite::Applied)
}
