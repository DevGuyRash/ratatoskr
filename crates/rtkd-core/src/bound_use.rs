//! The endpoint side of a bound use (PRD §7.11): a passport signed by the endpoint's own
//! execution cell, the creator-policy token held for this endpoint, and the gate facts as the
//! endpoint's SDK states them. The custodian decides; this never sees the credential. The
//! workers that use a sealed credential of their own (bridge and notify transports, the link
//! shortener) share it.
use crate::{Error, Result, custody::CustodianPeer, ops::DispatchContext, secret_state};
use rand_core::OsRng;
use rtk_crypto::{KeyClass, SigningKey};
use rtk_custodian::{
    CellKind,
    protocol::{AcceptFacts, GateAnswer, GateCall, GateFacts, UseCall},
};
use rtk_proto::{Signed, UseEffect, UseRequest};
use rtk_secrets::policy::UseClause;
use rtk_types::{DurationMs, HasOutcome, Outcome, SecretHandleId, Timestamp};
use std::collections::BTreeSet;

/// A cell attestation lasts this long and is renewed a minute before it lapses.
const CELL_LIFETIME: DurationMs = DurationMs::from_mins(15);

/// The custodian as a use reaches it: the daemon's custodian peer, or a platform transport's
/// gate.
pub(crate) trait UseGate: Send + Sync {
    fn ask(&self, call: GateCall) -> impl Future<Output = Result<GateAnswer>> + Send;
}

impl UseGate for CustodianPeer {
    async fn ask(&self, call: GateCall) -> Result<GateAnswer> {
        self.gate(call).await
    }
}

struct Cell {
    key: SigningKey,
    attestation: Vec<u8>,
    valid_until: Timestamp,
}

/// One endpoint process's bound uses: its execution cell, and the handles it has handed the
/// custodian. It holds nothing of the daemon, which every call is given.
#[derive(Default)]
pub(crate) struct BoundUses {
    cell: tokio::sync::Mutex<Option<Cell>>,
    /// Handles the custodian was handed in this process; it keeps them across restarts.
    held: tokio::sync::Mutex<BTreeSet<SecretHandleId>>,
    /// The uses whose controller's grant is on the custodian's record (PRD §7.11 D4).
    #[cfg(feature = "notify")]
    granted: std::sync::Mutex<BTreeSet<(SecretHandleId, String)>>,
}

impl BoundUses {
    #[cfg(feature = "notify")]
    pub(crate) fn recorded(&self, use_: &(SecretHandleId, String)) -> bool {
        self.granted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(use_)
    }
    #[cfg(feature = "notify")]
    pub(crate) fn record(&self, use_: (SecretHandleId, String)) {
        self.granted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(use_);
    }
    /// The custodian holds the credential an activation made. Activation leaves the secret
    /// message with this endpoint, and a custodian answers a use only for a handle it was handed
    /// (PRD §7.11 S1: the creator's endpoint delivers the message to its own custodian). Handing
    /// it over again is the custodian's no-op, so this is done once for each handle a process
    /// uses and again after a restart.
    async fn hold(
        &self,
        context: &DispatchContext,
        gate: &impl UseGate,
        handle: SecretHandleId,
        record: &secret_state::Record,
    ) -> Result<()> {
        let mut held = self.held.lock().await;
        if held.contains(&handle) {
            return Ok(());
        }
        let payload = record
            .payload
            .clone()
            .ok_or_else(|| Error::refused(Outcome::CeremonyRequired, "credential activation"))?;
        let runtime = context.endpoint()?;
        match gate
            .ask(GateCall::Accept {
                payload,
                facts: AcceptFacts {
                    creator_root: record.creator.root,
                    space: record.space,
                    sequencer: Some(runtime.endpoint().secret_sequencer_key()),
                    twin_of: None,
                    origin: rtk_proto::IngestOrigin::Import,
                    relay_signers: Vec::new(),
                    activation: None,
                },
            })
            .await
            .map_err(|error| Error::refused(error.outcome(), "credential acceptance"))?
        {
            GateAnswer::Accepted(_) => {}
            GateAnswer::Refused(outcome) => {
                return Err(Error::refused(outcome, "credential acceptance"));
            }
            _ => return Err(Error::malformed("credential acceptance reply")),
        }
        held.insert(handle);
        Ok(())
    }

    /// The endpoint's execution cell, registered with the custodian and renewed before it
    /// lapses. An unconfined endpoint is not an isolated cell: the custodian rates its
    /// custody accordingly (PRD §17.5).
    async fn cell(
        &self,
        context: &DispatchContext,
        gate: &impl UseGate,
        now: Timestamp,
    ) -> Result<(SigningKey, Vec<u8>)> {
        let mut slot = self.cell.lock().await;
        if let Some(cell) = slot.as_ref()
            && now.saturating_add(DurationMs::from_mins(1)) < cell.valid_until
        {
            return Ok((cell.key.clone(), cell.attestation.clone()));
        }
        let runtime = context.endpoint()?;
        let key = SigningKey::generate(&mut OsRng, KeyClass::Session);
        let valid_until = now.saturating_add(CELL_LIFETIME);
        let answer = gate
            .ask(GateCall::RegisterCell {
                kind: CellKind::Execution,
                principal: runtime.principal(),
                key: key.verifying_key(),
                valid_until,
                need_bits: 0,
            })
            .await
            .map_err(|error| Error::refused(error.outcome(), "execution cell"))?;
        let GateAnswer::Cell { attestation, .. } = answer else {
            return Err(match answer {
                GateAnswer::Refused(outcome) => Error::refused(outcome, "execution cell"),
                _ => Error::malformed("execution cell reply"),
            });
        };
        *slot = Some(Cell {
            key: key.clone(),
            attestation: attestation.clone(),
            valid_until,
        });
        Ok((key, attestation))
    }

    /// The signed call for one use of the clause `name` of the secret `handle`, with the
    /// adapter's parameters in their RCE encoding, and the secret's record.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn call(
        &self,
        context: &DispatchContext,
        gate: &impl UseGate,
        handle: SecretHandleId,
        name: &str,
        parameters: Vec<u8>,
        content: Option<Vec<u8>>,
        effect: UseEffect,
        space: Option<(rtk_types::SpaceId, rtk_types::RequestId)>,
    ) -> Result<(UseCall, secret_state::Record)> {
        let runtime = context.endpoint()?;
        let endpoint = runtime.endpoint();
        let record = secret_state::load(&context.state_dir, handle)?;
        self.hold(context, gate, handle, &record).await?;
        let clause: &UseClause = record
            .policy
            .uses
            .iter()
            .find(|clause| clause.name == name)
            .ok_or_else(|| Error::denied("credential has no such use"))?;
        if endpoint
            .secret_is_revoked(handle)
            .await
            .map_err(|error| Error::refused(error.outcome(), "credential revocation"))?
        {
            return Err(Error::refused(
                Outcome::SecretUseDenied { reason: None },
                "credential revoked",
            ));
        }
        let state = endpoint
            .secret_gate_state(record.space, "secret:use".into())
            .await
            .map_err(|error| Error::refused(error.outcome(), "credential gate facts"))?;
        let now = endpoint.now();
        let (key, attestation) = self.cell(context, gate, now).await?;
        let mut nonce = [0; 32];
        rand_core::RngCore::fill_bytes(&mut OsRng, &mut nonce);
        let (space, request_id) = space.unwrap_or_else(|| {
            let mut id = [0; 16];
            rand_core::RngCore::fill_bytes(&mut OsRng, &mut id);
            (record.space, rtk_types::RequestId::from_bytes(id))
        });
        let passport = Signed::sign(
            UseRequest {
                handle,
                use_name: clause.name.clone(),
                parameters,
                space,
                request_id,
                effect,
                clause: clause.name.clone(),
                nonce,
                cell_key: key.verifying_key(),
                attestation,
            },
            &key,
        )
        .map_err(|error| Error::refused(error.outcome(), "credential passport"))?;
        let token = secret_state::credential(
            runtime.policy_keys(false).await?.as_ref(),
            &record,
            key.verifying_key().to_bytes(),
            now,
        )?;
        let call = UseCall {
            passport,
            token,
            facts: GateFacts {
                model_reservation: None,
                caller_is_agent: state.caller_is_agent,
                enforcement: context.classes.enforcement,
                authority_allowed: state.authority_allowed,
                approvals_satisfied: state.approvals_satisfied,
                andon_clear: state.andon_clear,
                revoked: state.revoked,
                revocation_as_of: state.revocation_as_of,
                grant: record
                    .grants
                    .iter()
                    .find(|grant| grant.grant.statement.use_name == clause.name)
                    .cloned(),
            },
            content: content.map(Into::into),
            register: None,
        };
        Ok((call, record))
    }
}
