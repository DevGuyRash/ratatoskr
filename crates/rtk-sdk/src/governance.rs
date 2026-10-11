//! Endpoint-owned governance mutations.
//!
//! The local API is only a transport surface.  These methods keep the authority, consent,
//! capability and controller checks in the SDK transaction that owns the endpoint state.  The
//! daemon maps its DTOs to these typed methods and never edits governance records itself.

use crate::authority::AuthorityRules;
use crate::endpoint::Ctx;
use crate::space::{self, SpaceRecord};
use crate::store::kind;
use crate::{Endpoint, Result, SdkError};
use rtk_crypto::VerifyingKey;
use rtk_identity::{ControllerEvaluation, PendingChange};
use rtk_policy::{GrantTarget, Right, ScopedGrant};
use rtk_proto::{
    CapabilityRef, ConsentManifest, ControllerSet, ControllerStatementBody,
    SignedControllerStatement,
};
use rtk_types::{DurationMs, Generation, Outcome, PrincipalId, SpaceId, Timestamp};
use std::collections::BTreeSet;

/// Which role mutation the caller requested.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoleMutation {
    /// Add a role at the next authority generation.
    Create,
    /// Replace a role at the caller-provided generation.
    Edit,
    /// Issue explicit replacement authority for the next generation.
    ReplaceAuthority,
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
        _parents: Vec<String>,
        _expires: Option<Timestamp>,
        mutation: RoleMutation,
    ) -> Result<AuthorityWrite> {
        self.run_changed(move |ctx| {
            if role.is_empty() || role.len() > 128 {
                return Err(SdkError::Outcome(Outcome::Malformed));
            }
            let record = space::load(ctx.tx, space)?;
            let principal = ctx.principal()?;
            let required = match mutation {
                RoleMutation::Create => "role:create",
                RoleMutation::Edit => "role:edit",
                RoleMutation::ReplaceAuthority => "role:edit",
            };
            require_right(&record, principal, required)?;
            if record.policy.generation != expected {
                return Err(SdkError::Outcome(Outcome::PolicyInputStale));
            }
            let old = record.policy.rights_of(principal);
            let rules = AuthorityRules {
                rights: Some(rights.clone()),
                ..AuthorityRules::default()
            };
            let generation = queue_authority(ctx, record, principal, rules)?;
            // A replacement authority is an explicit policy decision, never a silent mutation
            // of an existing delegation chain.  The generation check above is the CAS boundary;
            // the signed snapshot carries the new generation to every member.
            let _ = mutation;
            let _ = old;
            Ok(AuthorityWrite { generation, rights })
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
                format!("space:{}", space.to_bare_string()),
                format!("space:{}", space.to_bare_string()),
                holder.to_bytes(),
                rights,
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
            Ok(CapabilityRef(token.to_bytes()))
        })
        .await
    }

    /// Record a capability revocation by the token's stable Biscuit revocation identifiers.
    /// Every later authority check consults this endpoint-local set before accepting the token.
    pub async fn revoke_grant(&self, space: SpaceId, capability: CapabilityRef) -> Result<()> {
        self.run_changed(move |ctx| {
            let token = rtk_policy::CapabilityToken::from_bytes(capability.0)
                .map_err(|_| SdkError::Outcome(Outcome::Malformed))?;
            let record = space::load(ctx.tx, space)?;
            require_right(&record, ctx.principal()?, "grant:issue")?;
            let root = record.policy.capability_root;
            let ids = token.revocation_ids(root)?;
            if ids.is_empty() {
                return Err(SdkError::Outcome(Outcome::Malformed));
            }
            for id in ids {
                ctx.tx.put(kind::GRANT_REVOKED, &id, &())?;
            }
            Ok(())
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

fn queue_authority(
    ctx: &mut Ctx<'_>,
    record: SpaceRecord,
    principal: PrincipalId,
    rules: AuthorityRules,
) -> Result<Generation> {
    crate::facts::require_fresh_authority(ctx.tx, ctx.now)?;
    let generation = Generation(
        record
            .policy
            .generation
            .0
            .checked_add(1)
            .ok_or(SdkError::Outcome(Outcome::PolicyDenied))?,
    );
    let snapshot = crate::authority::AuthoritySnapshot {
        space: record.space,
        principal,
        issuer: ctx.inner.device,
        generation,
        at: ctx.now,
        rules,
    };
    let signed = rtk_proto::Signed::sign(snapshot, ctx.inner.keys.signing())?;
    crate::outbox::queue(
        ctx,
        crate::Compose::new(
            record.space,
            record.main_thread,
            rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                name: crate::authority::CONTROL.into(),
                body: rtk_codec::to_vec(&signed)?,
            }),
        ),
    )?;
    Ok(generation)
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
