//! Persistent, value-free recovery proposal for local enrollment. The code is generated on the
//! enrolling device and released once, after a separated ceremony, only to the native client
//! that confirmed it, sealed to that client's key: never serialized into an agent's API answer.
use crate::endpoint::Ctx;
use crate::store::kind;
use crate::{Endpoint, RecoverySetupDecision, Result, SdkError, TypedDecision};
use rtk_crypto::{HpkeEnvelope, VerifyingKey, X25519Public};
use rtk_identity::BackupKeyBinding;
use rtk_proto::{CeremonyConfirmation, Signed};
use rtk_types::{DurationMs, Outcome, PrincipalId, ProposalId};

const RECOVERY: &[u8] = b"enrollment-recovery";
/// The accepted presentation of a person's first device.
const FIRST_DEVICE: &[u8] = b"first-device-presentation";
/// The recovery signer the org's authority has recorded.
const RECORDED: &[u8] = b"recovery-signer-recorded";
/// What the recovery code said its principal's backups are sealed to (§7.9).
const BACKUP_KEY: &[u8] = b"recovery-backup-key";
/// The HPKE context of a recovery code released to the native client that confirmed it.
pub const RECOVERY_CODE_CONTEXT: &[u8] = b"ratatoskr.recovery-code.handoff";

/// A recovery code sealed to the native client its proposal names, and bound to that proposal.
pub struct ReleasedCode {
    pub proposal: ProposalId,
    pub code: HpkeEnvelope,
}

/// The backup code of its own that its person named last, and the recovery signer in force then.
const BACKUP_CODE: &[u8] = b"backup-code";

/// A backup code that signs for itself. The external recovery key that granted it need not count any
/// more for the paper to open backups, but a role that was revoked names nothing.
#[derive(serde::Serialize, serde::Deserialize)]
struct OwnCode {
    binding: Signed<BackupKeyBinding>,
    beside: Option<VerifyingKey>,
}

/// What a principal's backups can be sealed to on this device (§7.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackupRecipient {
    /// The key of the recovery code in force, which its holder has.
    Code(X25519Public),
    /// The key of a backup code of its own, which its holder has and which recovers nothing.
    Own(X25519Public),
    /// The code is still sealed on this device: nobody could open the backup once it is lost.
    Unwritten,
    /// The recovery signer in force never said what to seal to here. A code says so when it is typed
    /// into the recovery client. A signer that only signs names a backup code there.
    Unknown,
}

impl BackupRecipient {
    /// The key to seal to, where a person holds what opens it.
    pub fn key(self) -> Option<X25519Public> {
        match self {
            Self::Code(key) | Self::Own(key) => Some(key),
            Self::Unwritten | Self::Unknown => None,
        }
    }
}

/// The marker of the recovery signer this endpoint generated for `principal`.
fn marker(principal: PrincipalId) -> Vec<u8> {
    [RECOVERY, principal.as_bytes()].concat()
}

/// Keep the original signed registration independently of journal-derived facts.
fn registration(principal: PrincipalId) -> Vec<u8> {
    [b"recovery-registration/".as_slice(), principal.as_bytes()].concat()
}

/// Generate `principal`'s recovery signer on this device (§4.2, §4.6), once: its code stays
/// sealed under the endpoint wrap key until a separated ceremony hands it to the human. Returns
/// the signer's public key and whether it was generated now.
pub(crate) fn generate(ctx: &mut Ctx<'_>, principal: PrincipalId) -> Result<(VerifyingKey, bool)> {
    if let Some(key) = ctx
        .tx
        .get::<VerifyingKey>(kind::SINGLETON, &marker(principal))?
    {
        return Ok((key, false));
    }
    let bytes = zeroize::Zeroizing::new(ctx.random::<16>());
    let code = rtk_identity::RecoveryCode::from_bytes(bytes.as_ref())?;
    let key = code.verifying_key();
    ctx.tx.put(
        kind::SINGLETON,
        BACKUP_KEY,
        &code.bind_backup_key(principal)?,
    )?;
    let sealed = crate::keys::seal_local(
        ctx.inner.keystore.as_ref(),
        ctx.rng,
        RECOVERY,
        principal.as_bytes(),
        bytes.as_ref(),
    )?;
    ctx.tx.put("recovery-code", principal.as_bytes(), &sealed)?;
    ctx.tx.put(kind::SINGLETON, &marker(principal), &key)?;
    Ok((key, true))
}

/// The recovery signer this device made for `principal`.
pub(crate) fn made_here(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<Option<VerifyingKey>> {
    ctx.tx.get(kind::SINGLETON, &marker(principal))
}

/// Whether the recovery code this device generated for `principal` was never handed over.
pub(crate) fn unreleased(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<bool> {
    ctx.tx.exists("recovery-code", principal.as_bytes())
}

impl Endpoint {
    /// Idempotently create a recovery signer and keep its code sealed under the endpoint wrap
    /// key until a separated ceremony hands it to the human. The proposal contains no code.
    /// `None` where the principal has a code that this device does not hold: it was handed over, or
    /// made on another device or by a recovery. Nor is there one while the journal goes by a code that
    /// nobody confirmed: the one made here counts for nobody then.
    pub async fn prepare_recovery_handoff(&self) -> Result<Option<ProposalId>> {
        self.run(move |ctx| {
            let principal = ctx.principal()?;
            if crate::first_code::foreign(ctx)?.is_some() {
                return Ok(None);
            }
            let made = ctx
                .tx
                .get::<VerifyingKey>(kind::SINGLETON, &marker(principal))?;
            let current = in_force(ctx, principal)?;
            let key = match (made, current) {
                (Some(made), current)
                    if current.is_none_or(|current| current == made)
                        && unreleased(ctx, principal)? =>
                {
                    made
                }
                (None, None) => {
                    let mut facts = crate::facts::load(ctx.tx, principal)?
                        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
                    if facts.recovery_key.is_some() {
                        return Err(Outcome::PolicyDenied.into());
                    }
                    // Only the first device, while it is alone, binds a signer (§4.6).
                    if facts.chain.len() != 1 {
                        return Ok(None);
                    }
                    let (key, _) = generate(ctx, principal)?;
                    facts.recovery_key = Some(key);
                    let binding = Signed::sign(
                        crate::RecoveryBinding {
                            principal,
                            key,
                            bound_at: facts.next_change_at(ctx.now),
                        },
                        ctx.inner.keys().signing(),
                    )?;
                    ctx.tx
                        .put(kind::SINGLETON, &registration(principal), &binding)?;
                    facts.recovery_binding = Some(binding);
                    facts.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?;
                    ctx.tx.put(kind::PEER, principal.as_bytes(), &facts)?;
                    key
                }
                _ => return Ok(None),
            };
            Ok(Some(setup(ctx, principal, key, None)?.id))
        })
        .await
    }

    /// Whether a recovery code can bring this principal back.
    pub async fn is_recoverable(&self) -> Result<bool> {
        Ok(self.recovery_signer().await?.is_some())
    }

    /// The recovery signer in force on this device, for checking a proposed handoff.
    pub async fn recovery_signer(&self) -> Result<Option<VerifyingKey>> {
        self.run(|ctx| in_force(ctx, ctx.principal()?)).await
    }

    /// Whether the authority acknowledged the same *first* code that the
    /// device history starts from. Ordinary rotations leave this unchanged.
    /// None means this endpoint has no acknowledgment to compare.
    pub async fn recovery_registration_matches(&self) -> Result<Option<bool>> {
        self.run(|ctx| {
            let Some(registered) = ctx.tx.get::<VerifyingKey>(kind::SINGLETON, RECORDED)? else {
                return Ok(None);
            };
            let facts = crate::facts::load(ctx.tx, ctx.principal()?)?;
            Ok(facts
                .and_then(|f| f.recovery_key)
                .map(|key| key == registered))
        })
        .await
    }

    /// The binding of the recovery signer this device made, while its org's authority has not
    /// recorded it.
    pub async fn recovery_binding_owed(&self) -> Result<Option<Signed<crate::RecoveryBinding>>> {
        self.run(move |ctx| {
            let principal = ctx.principal()?;
            let Some(facts) = crate::facts::load(ctx.tx, principal)? else {
                return Ok(None);
            };
            let first = facts
                .chain
                .first()
                .is_some_and(|entry| entry.certificate.statement.device == ctx.inner.device);
            if !first || ctx.tx.exists(kind::SINGLETON, RECORDED)? {
                return Ok(None);
            }
            if let Some(binding) = facts.recovery_binding
                && crate::first_code::is_accepted(ctx, binding.statement.key)?
            {
                return Ok(Some(binding));
            }
            ctx.tx.get(kind::SINGLETON, &registration(principal))
        })
        .await
    }

    /// On a person's own device that is about to be linked: make the recovery code that will take the
    /// place of the one the agent's machine made (§4.6, §12.9). It stays sealed here until the person
    /// has it on paper.
    pub async fn make_recovery_code(&self, principal: PrincipalId) -> Result<VerifyingKey> {
        self.run(move |ctx| generate(ctx, principal).map(|(key, _)| key))
            .await
    }

    /// Seal this principal's backups from now on to the key `binding` names (§7.9): the last one
    /// named counts. Refused (`signature-invalid`) unless the recovery signer in force signed it, or a
    /// live external recovery key (§4.11). With `on_this_computer` a backup code that nobody else
    /// vouches for is taken too, as long as nothing better is known: any program of the account can
    /// name one, so an installed service never takes it. An older one than the one that counts is
    /// `policy-denied`.
    pub async fn bind_backup_key(
        &self,
        binding: Signed<BackupKeyBinding>,
        on_this_computer: bool,
    ) -> Result<()> {
        self.run(move |ctx| {
            let principal = ctx.principal()?;
            let (known, held) = recipient(ctx)?;
            let statement = &binding.statement;
            if held.as_ref() == Some(&binding) {
                return Ok(());
            }
            if statement.made_at.is_some_and(|at| at.is_ahead_of(ctx.now)) {
                return Err(Outcome::PolicyDenied.into());
            }
            let older = held
                .as_ref()
                .is_some_and(|held| held.statement.made_at > statement.made_at);
            let Some(code) = &statement.code else {
                if !names(ctx, &binding)? {
                    return Err(Outcome::SignatureInvalid.into());
                }
                // A recovery code may take the place of a backup code. A signer that made two backup
                // codes means the newer one.
                if older && statement.made_at.is_some() {
                    return Err(Outcome::PolicyDenied.into());
                }
                ctx.tx.delete(kind::SINGLETON, BACKUP_CODE)?;
                return ctx.tx.put(kind::SINGLETON, BACKUP_KEY, &binding);
            };
            if statement.principal != principal || binding.verify(&code.signer).is_err() {
                return Err(Outcome::SignatureInvalid.into());
            }
            let beside = in_force(ctx, principal)?;
            if code.role.is_some() {
                let counts = match beside {
                    Some(signer) => usable(ctx, principal, signer)?,
                    None => true,
                };
                if !counts || !granted(ctx, &binding, false)? {
                    return Err(Outcome::SignatureInvalid.into());
                }
            } else if !on_this_computer {
                return Err(Outcome::SignatureInvalid.into());
            } else if known.key().is_some()
                && held.as_ref().is_none_or(|held| !vouched_by_nobody(held))
            {
                return Err(Outcome::PolicyDenied.into());
            }
            if older {
                return Err(Outcome::PolicyDenied.into());
            }
            ctx.tx
                .put(kind::SINGLETON, BACKUP_CODE, &OwnCode { binding, beside })
        })
        .await
    }

    /// What this principal's backups can be sealed to here now.
    pub async fn backup_recipient(&self) -> Result<BackupRecipient> {
        self.run(|ctx| Ok(recipient(ctx)?.0)).await
    }

    /// Who said so, for a custodian that checks it again.
    pub async fn backup_key_binding(&self) -> Result<Option<Signed<BackupKeyBinding>>> {
        self.run(|ctx| Ok(recipient(ctx)?.1)).await
    }

    /// The code this device made that is in force and that nobody wrote down yet. One that never came
    /// into force is destroyed.
    pub async fn unsaved_recovery_code(&self) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
        self.run(|ctx| {
            let principal = ctx.principal()?;
            if !unreleased(ctx, principal)? || crate::first_code::foreign(ctx)?.is_some() {
                return Ok(None);
            }
            let key = ctx
                .tx
                .get::<VerifyingKey>(kind::SINGLETON, &marker(principal))?
                .ok_or_else(|| crate::store::corrupt("recovery code"))?;
            if in_force(ctx, principal)? != Some(key) {
                ctx.tx.delete("recovery-code", principal.as_bytes())?;
                return Ok(None);
            }
            open(ctx, principal, key).map(Some)
        })
        .await
    }

    /// The person has that code on paper: destroy it here.
    pub async fn recovery_code_saved(&self) -> Result<()> {
        self.run(|ctx| {
            let principal = ctx.principal()?;
            ctx.tx.delete("recovery-code", principal.as_bytes())
        })
        .await
    }

    /// Whether the code of a person's own device that is linked now takes the place of the one made
    /// here ([`Self::replace_unreleased_code`]), or of the one that is made before that.
    pub async fn replaces_code_on_link(&self) -> Result<bool> {
        self.run(|ctx| {
            let principal = ctx.principal()?;
            if crate::first_code::foreign(ctx)?.is_some() {
                return Ok(false);
            }
            if made_here(ctx, principal)?.is_some() {
                return unwritten(ctx, principal);
            }
            // Only the first device, while it is alone, binds a signer (§4.6).
            Ok(crate::facts::load(ctx.tx, principal)?
                .is_some_and(|facts| facts.recovery_key.is_none() && facts.chain.len() == 1))
        })
        .await
    }

    /// On the agent's machine: put `next`, the code of the person's own device, in the place of the
    /// one made here, and destroy that. Nobody ever wrote it down, and whoever can read this
    /// machine's key store could recover with it. Whether there was one; a code that was handed over
    /// stays the person's. Nothing changes while the journal goes by a code that nobody confirmed:
    /// nobody would accept `next` in the place of one that does not count.
    pub async fn replace_unreleased_code(
        &self,
        client: &crate::BrokerClient,
        next: VerifyingKey,
        backup_key: Option<Signed<BackupKeyBinding>>,
    ) -> Result<bool> {
        let replaced = self
            .run(move |ctx| {
                let principal = ctx.principal()?;
                if crate::first_code::foreign(ctx)?.is_some() || !unreleased(ctx, principal)? {
                    return Ok(false);
                }
                let key = ctx
                    .tx
                    .get::<VerifyingKey>(kind::SINGLETON, &marker(principal))?
                    .ok_or_else(|| crate::store::corrupt("recovery code"))?;
                if in_force(ctx, principal)? != Some(key) {
                    ctx.tx.delete("recovery-code", principal.as_bytes())?;
                    return Ok(false);
                }
                let rotation = rtk_identity::RecoveryKeyRotation {
                    role: None,
                    controllers: None,
                    principal,
                    new_key: next,
                    backup_key: backup_key.map(Box::new),
                    old_key: Some(key),
                    rotated_at: ctx.now,
                };
                let keys = ctx.inner.keys();
                let device_signature = keys
                    .signing()
                    .sign(rtk_identity::DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation)?;
                let code = rtk_identity::RecoveryCode::from_bytes(&open(ctx, principal, key)?)
                    .map_err(|_| crate::store::corrupt("recovery code"))?;
                let change = rtk_identity::DeviceSetChange::RecoveryRotated {
                    rotation: Signed {
                        signature: code.sign(&rotation)?,
                        statement: rotation,
                    },
                    device_signature,
                    signer: keys.verifying_key(),
                };
                crate::device_history::hear(ctx, change.clone())?;
                if in_force(ctx, principal)? != Some(next) {
                    return Err(Outcome::PolicyInputStale.into());
                }
                crate::identity_journal::journal_device_set(ctx, change)?;
                ctx.tx.delete("recovery-code", principal.as_bytes())?;
                Ok(true)
            })
            .await?;
        self.submit_device_set_changes(client).await?;
        Ok(replaced)
    }

    /// The org's authority recorded the recovery signer `key`.
    pub async fn recovery_binding_recorded(&self, key: VerifyingKey) -> Result<()> {
        self.run(move |ctx| ctx.tx.put(kind::SINGLETON, RECORDED, &key))
            .await
    }

    /// The recovery-setup proposal for releasing this principal's recovery code to the native
    /// client whose key is `recipient` (§20.1): the key is part of what the human confirms, so
    /// the code can be sealed to no other.
    pub async fn prepare_recovery_handoff_to(&self, recipient: X25519Public) -> Result<ProposalId> {
        self.run(move |ctx| {
            let principal = ctx.principal()?;
            let key = ctx
                .tx
                .get::<VerifyingKey>(kind::SINGLETON, &marker(principal))?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            if crate::first_code::foreign(ctx)?.is_some() || in_force(ctx, principal)? != Some(key)
            {
                return Err(Outcome::NotFound.into());
            }
            // The proposal ID binds both the signer and the exact recipient. Even
            // after expiry, a fresh confirmation can retrieve that same envelope.
            let id = setup(ctx, principal, key, Some(recipient))?.id;
            if !unreleased(ctx, principal)?
                && !ctx.tx.exists(kind::RECOVERY_HANDOFF, id.as_bytes())?
            {
                return Err(Outcome::NotFound.into());
            }
            Ok(id)
        })
        .await
    }

    /// Release the recovery code to the native client its confirmed proposal names: a
    /// recovery-setup proposal or a human's first-device enrollment, either naming the native
    /// client's key. The code is sealed to that key, bound to the proposal, and the sealed code
    /// is kept, so a repeated request with a valid confirmation receives the same envelope and
    /// no request can redirect it.
    pub async fn seal_recovery_handoff(
        &self,
        confirmation: Signed<CeremonyConfirmation>,
    ) -> Result<HpkeEnvelope> {
        self.run(move |ctx| {
            let principal = ctx.principal()?;
            let id = confirmation.statement.proposal;
            let proposal = crate::ceremony::pending(ctx.tx, id)?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            let (key, recipient) = match crate::ceremony::decision(&proposal)? {
                TypedDecision::RecoverySetup(RecoverySetupDecision {
                    key,
                    recipient: Some(recipient),
                }) => (key, recipient),
                TypedDecision::FirstDeviceEnrollment(decision) => {
                    (decision.recovery_key, decision.recipient)
                }
                _ => return Err(Outcome::PolicyDenied.into()),
            };
            crate::ceremony::complete_own(
                ctx,
                &proposal,
                &confirmation,
                crate::ceremony::Separation::Required,
            )?;
            seal(ctx, principal, id, key, &recipient)
        })
        .await
    }

    /// The recovery code of this device's own first enrollment, sealed to the native client the
    /// person confirmed it for (§4.2, §4.6). `None` when this is no person's first device.
    ///
    /// Nobody can have declared this device's class before it exists, so what stands in for that
    /// is the passkey's signature over the enrollment: a user-verification step that signs the
    /// decision (§20.1, CC-2). It is the one in the presentation the org's authority accepted,
    /// and it is checked here again. The same envelope is returned every time.
    pub async fn first_device_recovery_code(&self) -> Result<Option<ReleasedCode>> {
        self.run(move |ctx| {
            let Some(presentation) = ctx
                .tx
                .get::<rtk_identity::TicketPresentation>(kind::SINGLETON, FIRST_DEVICE)?
            else {
                return Ok(None);
            };
            let principal = ctx.principal()?;
            let refused = || SdkError::Outcome(Outcome::PolicyDenied);
            let ceremony = presentation.ceremony.ok_or_else(refused)?;
            let authentication = presentation.authentication.ok_or_else(refused)?;
            let TypedDecision::FirstDeviceEnrollment(decision) =
                crate::ceremony::decision(&ceremony.proposal)?
            else {
                return Err(refused());
            };
            let id = ceremony.proposal.id;
            authentication.verify(
                &rtk_identity::FirstDeviceAuthentication {
                    ticket: decision.ticket,
                    principal,
                    device: decision.device,
                    device_key: decision.device_key,
                    controllers: decision.controllers,
                    recovery_key: decision.recovery_key,
                    proposal: id,
                },
                Some(ctx.inner.webauthn()),
            )?;
            Ok(Some(ReleasedCode {
                proposal: id,
                code: seal(
                    ctx,
                    principal,
                    id,
                    decision.recovery_key,
                    &decision.recipient,
                )?,
            }))
        })
        .await
    }

    /// Native ceremony handoff, once only, to the in-process native client that confirmed a
    /// recovery-setup proposal naming no other client. The caller owns display/backup on the
    /// verified separated device. Shared-shell or agent-driven confirmations cannot release
    /// the code.
    pub async fn take_recovery_handoff(
        &self,
        confirmation: Signed<CeremonyConfirmation>,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        self.run(move |ctx| {
            let principal = ctx.principal()?;
            let proposal = crate::ceremony::pending(ctx.tx, confirmation.statement.proposal)?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            let TypedDecision::RecoverySetup(RecoverySetupDecision {
                key,
                recipient: None,
            }) = crate::ceremony::decision(&proposal)?
            else {
                return Err(Outcome::PolicyDenied.into());
            };
            crate::ceremony::complete_own(
                ctx,
                &proposal,
                &confirmation,
                crate::ceremony::Separation::Required,
            )?;
            require_current(ctx, principal, key)?;
            take(ctx, principal, key)
        })
        .await
    }
}

/// Keep the recovery-setup proposal for `key`, naming `recipient` when the code is released
/// through an API.
fn setup(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    key: VerifyingKey,
    recipient: Option<X25519Public>,
) -> Result<rtk_proto::Proposal> {
    let proposal = crate::ceremony::proposal(
        principal,
        &TypedDecision::RecoverySetup(RecoverySetupDecision { key, recipient }),
        ctx.now,
        ctx.now.saturating_add(DurationMs::from_days(1)),
    )?;
    match crate::ceremony::pending(ctx.tx, proposal.id)? {
        Some(held) if held.expiry > ctx.now => Ok(held),
        _ => {
            crate::ceremony::keep(ctx.tx, &proposal)?;
            Ok(proposal)
        }
    }
}

/// Keep the presentation the org's authority accepted for a person's first device.
pub(crate) fn enrolled(
    ctx: &Ctx<'_>,
    presentation: &rtk_identity::TicketPresentation,
) -> Result<()> {
    let principal = presentation.certificate.statement.principal;
    if let Some(binding) = crate::identity_ticket::binding_of(principal, presentation)
        && made_here(ctx, principal)? == Some(binding.statement.key)
    {
        if presentation.ceremony.is_some() {
            // Both issuers commit the human's first signer with the ticket.
            // Keep that acknowledgment across an interrupted transcription.
            ctx.tx
                .put(kind::SINGLETON, RECORDED, &binding.statement.key)?;
        } else {
            ctx.tx
                .put(kind::SINGLETON, &registration(principal), &binding)?;
        }
    }
    if presentation.ceremony.is_some() {
        ctx.tx.put(kind::SINGLETON, FIRST_DEVICE, presentation)?;
    }
    Ok(())
}

/// The recovery code of `key`, sealed to `recipient` once and for all.
fn seal(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    proposal: ProposalId,
    key: VerifyingKey,
    recipient: &X25519Public,
) -> Result<HpkeEnvelope> {
    require_current(ctx, principal, key)?;
    if let Some(sealed) = ctx
        .tx
        .get::<HpkeEnvelope>(kind::RECOVERY_HANDOFF, proposal.as_bytes())?
    {
        return Ok(sealed);
    }
    let code = take(ctx, principal, key)?;
    let sealed =
        rtk_crypto::hpke_seal(recipient, RECOVERY_CODE_CONTEXT, proposal.as_bytes(), &code)?;
    ctx.tx
        .put(kind::RECOVERY_HANDOFF, proposal.as_bytes(), &sealed)?;
    Ok(sealed)
}

fn require_current(ctx: &Ctx<'_>, principal: PrincipalId, key: VerifyingKey) -> Result<()> {
    // The journal can change between proposal, confirmation and retry.
    if crate::first_code::foreign(ctx)?.is_some() || in_force(ctx, principal)? != Some(key) {
        rtk_env::log::note!(
            Refused,
            rtk_env::log::Step::Enrollment,
            "recovery handoff no longer names the confirmed signer",
            principal
        );
        return Err(Outcome::NotAdmitted.into());
    }
    Ok(())
}

/// The recovery signer in force for `principal`, as this endpoint knows it.
pub(crate) fn in_force(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<Option<VerifyingKey>> {
    let facts =
        crate::facts::load(ctx.tx, principal)?.ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    Ok(facts
        .device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?
        .recovery_key())
}

/// What backups are sealed to, and the word that says so: a backup code that an external recovery key
/// granted, else what the recovery signer in force named last, else a backup code made on this
/// computer.
pub(crate) fn recipient(
    ctx: &Ctx<'_>,
) -> Result<(BackupRecipient, Option<Signed<BackupKeyBinding>>)> {
    let principal = ctx.principal()?;
    let facts =
        crate::facts::load(ctx.tx, principal)?.ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    let own = ctx.tx.get::<OwnCode>(kind::SINGLETON, BACKUP_CODE)?;
    if let Some(own) = &own
        && own
            .binding
            .statement
            .code
            .as_ref()
            .is_some_and(|code| code.role.is_some())
    {
        // A new recovery code ends it, as it ends what the signer before it said.
        let signer = in_force(ctx, principal)?;
        let counts = match signer {
            Some(signer) => usable(ctx, principal, signer)?,
            None => true,
        };
        if signer == own.beside && counts && granted(ctx, &own.binding, true)? {
            return Ok((
                BackupRecipient::Own(own.binding.statement.key),
                Some(own.binding.clone()),
            ));
        }
    }
    // A change made on another device carries the new signer's own binding.
    let mut named: Option<Signed<BackupKeyBinding>> = None;
    for binding in [
        facts
            .recovery_changes
            .last()
            .and_then(|change| change.rotation.statement.backup_key.as_deref().cloned()),
        ctx.tx.get(kind::SINGLETON, BACKUP_KEY)?,
    ]
    .into_iter()
    .flatten()
    {
        // What a signer said ends with it.
        if names(ctx, &binding)?
            && named
                .as_ref()
                .is_none_or(|held| held.statement.made_at < binding.statement.made_at)
        {
            named = Some(binding);
        }
    }
    let missing = match named {
        Some(binding) if !unwritten(ctx, principal)? => {
            let key = binding.statement.key;
            let known = match binding.statement.made_at {
                Some(_) => BackupRecipient::Own(key),
                None => BackupRecipient::Code(key),
            };
            return Ok((known, Some(binding)));
        }
        Some(_) => BackupRecipient::Unwritten,
        None => BackupRecipient::Unknown,
    };
    Ok(match own {
        Some(own) if vouched_by_nobody(&own.binding) => (
            BackupRecipient::Own(own.binding.statement.key),
            Some(own.binding),
        ),
        _ => (missing, None),
    })
}

/// Whether only the computer it was made on takes this backup code.
fn vouched_by_nobody(binding: &Signed<BackupKeyBinding>) -> bool {
    binding
        .statement
        .code
        .as_ref()
        .is_some_and(|code| code.role.is_none())
}

/// Whether an external recovery key of this principal granted the backup code of `binding`. Once it
/// did, `expired` lets the code go on after the role ended by itself. One that was revoked may have
/// been in somebody else's hands.
fn granted(ctx: &Ctx<'_>, binding: &Signed<BackupKeyBinding>, expired: bool) -> Result<bool> {
    use rtk_identity::BindingState;
    let bounds = ctx.bounds()?;
    let mut counts = false;
    for role in crate::identity_bindings::live(ctx, ctx.principal()?)? {
        if !binding.statement.granted_by(&role).unwrap_or(false) {
            continue;
        }
        let head = crate::facts::marks(ctx.tx)?
            .kt_at
            .ok_or(Outcome::PolicyInputStale)?;
        match role.state(
            ctx.now,
            bounds.external_key_status_polling(),
            ctx.now,
            head,
            bounds.kt_max_staleness(),
        )? {
            BindingState::Live | BindingState::ExternalStatusStale => counts = true,
            BindingState::Expired => counts |= expired,
            BindingState::Revoked | BindingState::Suspect => return Ok(false),
        }
    }
    Ok(counts)
}

/// Whether the recovery code in force is the one this device made and nobody has on paper yet.
fn unwritten(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<bool> {
    let made = ctx
        .tx
        .get::<VerifyingKey>(kind::SINGLETON, &marker(principal))?;
    Ok(made.is_some() && made == in_force(ctx, principal)? && unreleased(ctx, principal)?)
}

/// Whether the recovery code in force signed `binding` for this principal. While a recovery is
/// contested the code it brought may be a thief's, and one that was thrown out stays the last in the
/// chain (§4.6): neither says anything here.
fn names(ctx: &Ctx<'_>, binding: &Signed<BackupKeyBinding>) -> Result<bool> {
    let principal = ctx.principal()?;
    let Some(signer) = in_force(ctx, principal)? else {
        return Ok(false);
    };
    if binding.statement.principal != principal || binding.verify(&signer).is_err() {
        return Ok(false);
    }
    usable(ctx, principal, signer)
}

/// Whether the signer in force can be used for backups despite any recovery objections.
pub(crate) fn usable(ctx: &Ctx<'_>, principal: PrincipalId, signer: VerifyingKey) -> Result<bool> {
    let state = crate::identity_journal::state_of(ctx, principal)?;
    Ok(state.contested_recovery().is_none() && !state.void_codes.contains(&signer))
}

/// Open and consume the sealed recovery code of `key`.
fn take(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    key: VerifyingKey,
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let bytes = open(ctx, principal, key)?;
    ctx.tx.delete("recovery-code", principal.as_bytes())?;
    Ok(bytes)
}

/// The sealed recovery code of `key`.
fn open(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    key: VerifyingKey,
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let sealed: crate::SealedLocal = ctx
        .tx
        .get("recovery-code", principal.as_bytes())?
        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
    let bytes = crate::keys::open_local(
        ctx.inner.keystore.as_ref(),
        &sealed,
        RECOVERY,
        principal.as_bytes(),
    )?;
    let code = rtk_identity::RecoveryCode::from_bytes(&bytes)
        .map_err(|_| crate::store::corrupt("recovery code"))?;
    if code.verifying_key() != key {
        return Err(crate::store::corrupt("recovery code"));
    }
    Ok(bytes)
}
