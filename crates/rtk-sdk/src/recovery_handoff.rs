//! Persistent, value-free recovery proposal for local enrollment. The code is generated on the
//! enrolling device and released once, after a separated ceremony, only to the native client
//! that confirmed it, sealed to that client's key: never serialized into an agent's API answer.
use crate::endpoint::Ctx;
use crate::store::kind;
use crate::{Endpoint, Result, SdkError, TypedDecision};
use rtk_crypto::{HpkeEnvelope, VerifyingKey, X25519Public};
use rtk_proto::{CeremonyConfirmation, Signed};
use rtk_types::{DurationMs, Outcome, PrincipalId, ProposalId};

const RECOVERY: &[u8] = b"enrollment-recovery";
/// The HPKE context of a recovery code released to the native client that confirmed it.
pub const RECOVERY_CODE_CONTEXT: &[u8] = b"ratatoskr.recovery-code.handoff";

/// The marker of the recovery signer this endpoint generated for `principal`.
fn marker(principal: PrincipalId) -> Vec<u8> {
    [RECOVERY, principal.as_bytes()].concat()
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
    let key = rtk_identity::RecoveryCode::from_bytes(bytes.as_ref())?.verifying_key();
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

impl Endpoint {
    /// Idempotently create a recovery signer and keep its code sealed under the endpoint wrap
    /// key until a separated ceremony hands it to the human. The proposal contains no code.
    pub async fn prepare_recovery_handoff(&self) -> Result<ProposalId> {
        self.run(move |ctx| {
            let principal = ctx.principal()?;
            let key = match generate(ctx, principal)? {
                (key, false) => key,
                (key, true) => {
                    let mut facts = crate::facts::load(ctx.tx, principal)?
                        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
                    if facts.recovery_key.is_some() || facts.chain.len() != 1 {
                        return Err(Outcome::PolicyDenied.into());
                    }
                    facts.recovery_key = Some(key);
                    facts.recovery_binding = Some(Signed::sign(
                        crate::RecoveryBinding {
                            principal,
                            key,
                            bound_at: ctx.now,
                        },
                        ctx.inner.keys.signing(),
                    )?);
                    facts.device_set(ctx.now)?;
                    ctx.tx.put(kind::PEER, principal.as_bytes(), &facts)?;
                    key
                }
            };
            let proposal = crate::ceremony::proposal(
                principal,
                &TypedDecision::RecoverySetup { key },
                ctx.now,
                ctx.now.saturating_add(DurationMs::from_days(1)),
            )?;
            if crate::ceremony::pending(ctx.tx, proposal.id)?.is_none_or(|p| p.expiry <= ctx.now) {
                crate::ceremony::keep(ctx.tx, &proposal)?;
            }
            Ok(proposal.id)
        })
        .await
    }

    /// [`take_recovery_handoff`](Self::take_recovery_handoff) for a native client reached
    /// through an API that carries no secret: the code, sealed to `recipient`, the native
    /// client's own key, bound to the proposal.
    pub async fn seal_recovery_handoff(
        &self,
        confirmation: Signed<CeremonyConfirmation>,
        recipient: X25519Public,
    ) -> Result<HpkeEnvelope> {
        let proposal = confirmation.statement.proposal;
        let code = self.take_recovery_handoff(confirmation).await?;
        Ok(rtk_crypto::hpke_seal(
            &recipient,
            RECOVERY_CODE_CONTEXT,
            proposal.as_bytes(),
            &code,
        )?)
    }

    /// Native ceremony handoff, once only. The caller owns display/backup on the verified
    /// separated device. Shared-shell or agent-driven confirmations cannot release the code.
    pub async fn take_recovery_handoff(
        &self,
        confirmation: Signed<CeremonyConfirmation>,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        self.run(move |ctx| {
            let principal = ctx.principal()?;
            let proposal = crate::ceremony::pending(ctx.tx, confirmation.statement.proposal)?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            let TypedDecision::RecoverySetup { key } = crate::ceremony::decision(&proposal)? else {
                return Err(Outcome::PolicyDenied.into());
            };
            let facts = crate::facts::load(ctx.tx, principal)?
                .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
            crate::ceremony::complete(
                &proposal,
                &confirmation,
                &facts.device_set(ctx.now)?,
                crate::ceremony::Separation::Required,
                ctx.now,
            )?;
            crate::ceremony::separated_device(ctx, principal, confirmation.statement.device)?;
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
            if rtk_identity::RecoveryCode::from_bytes(&bytes)?.verifying_key() != key {
                return Err(Outcome::SignatureInvalid.into());
            }
            ctx.tx.delete("recovery-code", principal.as_bytes())?;
            Ok(bytes)
        })
        .await
    }
}
