//! Persistent, value-free recovery proposal for local enrollment. Code delivery belongs to a
//! conforming native ceremony client and cannot be serialized into the agent's API response.
use crate::store::kind;
use crate::{Endpoint, Result, SdkError, TypedDecision};
use rtk_proto::{CeremonyConfirmation, Signed};
use rtk_types::{DurationMs, Outcome, ProposalId};

const RECOVERY: &[u8] = b"enrollment-recovery";

impl Endpoint {
    /// Idempotently create a recovery signer and keep its code sealed under the endpoint wrap
    /// key until a separated ceremony hands it to the human. The proposal contains no code.
    pub async fn prepare_recovery_handoff(&self) -> Result<ProposalId> {
        self.run(move |ctx| {
            let principal = ctx.principal()?;
            let key = match ctx
                .tx
                .get::<rtk_crypto::VerifyingKey>(kind::SINGLETON, RECOVERY)?
            {
                Some(key) => key,
                None => {
                    let bytes = zeroize::Zeroizing::new(ctx.random::<16>());
                    let code = rtk_identity::RecoveryCode::from_bytes(bytes.as_ref())?;
                    let key = code.verifying_key();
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
                    facts.device_set_with_trust(ctx.now, &ctx.inner.trust)?;
                    ctx.tx.put(kind::PEER, principal.as_bytes(), &facts)?;
                    let sealed = crate::keys::seal_local(
                        ctx.inner.keystore.as_ref(),
                        ctx.rng,
                        RECOVERY,
                        principal.as_bytes(),
                        bytes.as_ref(),
                    )?;
                    ctx.tx.put("recovery-code", principal.as_bytes(), &sealed)?;
                    ctx.tx.put(kind::SINGLETON, RECOVERY, &key)?;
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
                &facts.device_set_with_trust(ctx.now, &ctx.inner.trust)?,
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
            // The proposal and the sealed code are both this endpoint's own records: a code that
            // does not yield the key the proposal was made for was damaged in storage.
            let code = rtk_identity::RecoveryCode::from_bytes(&bytes)
                .map_err(|_| crate::store::corrupt("recovery code"))?;
            if code.verifying_key() != key {
                return Err(crate::store::corrupt("recovery code"));
            }
            ctx.tx.delete("recovery-code", principal.as_bytes())?;
            Ok(bytes)
        })
        .await
    }
}
