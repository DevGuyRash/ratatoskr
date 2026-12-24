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
    protocol::{GateAnswer, GateCall, GateFacts, UseCall},
};
use rtk_proto::{Signed, UseEffect, UseRequest};
use rtk_secrets::policy::UseClause;
use rtk_types::{DurationMs, HasOutcome, Outcome, SecretHandleId, Timestamp};
use std::collections::{BTreeMap, BTreeSet};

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

/// The platform credential `handle`, created here or received from whoever holds the account.
pub(crate) async fn usable(
    context: &DispatchContext,
    handle: SecretHandleId,
) -> Result<secret_state::Usable> {
    let runtime = context.endpoint()?;
    secret_state::Usable::load(
        &context.state_dir,
        handle,
        runtime.principal(),
        runtime.endpoint(),
    )
    .await
}

/// Refuse a use of `clause` where the space asks for a higher enforcement class than this device
/// declares, or than `path`, the class this one use really has: a tool that `rtk run` confined has
/// X2, and a use this daemon makes for an unconfined caller or a worker X1 (§6.15, §12.6).
pub(crate) async fn require_path(
    endpoint: &rtk_sdk::Endpoint,
    space: rtk_types::SpaceId,
    clause: &UseClause,
    path: rtk_types::EnforcementClass,
) -> Result<()> {
    require_member(endpoint, space).await?;
    let limits = endpoint
        .secret_delivery_constraints(space)
        .await
        .map_err(|error| Error::refused(error.outcome(), "the space's limits on secrets"))?;
    limits
        .admits(path, &clause.name, clause.class)
        .map_err(|outcome| {
            let reason = if outcome == Outcome::PolicyDenied {
                "this space allows a contained use only where its authority names it for the member"
            } else {
                "this space takes secrets only where what uses them is confined"
            };
            Error::refused(outcome, reason)
        })
}

/// Refuse a space that takes secrets only for members of a higher enforcement class than this
/// device declares (§6.15, §12.6): nothing of it could use one there.
pub(crate) async fn require_member(
    endpoint: &rtk_sdk::Endpoint,
    space: rtk_types::SpaceId,
) -> Result<()> {
    endpoint
        .require_secret_enforcement(space)
        .await
        .map_err(|error| {
            Error::refused(
                error.outcome(),
                "this space takes secrets only for members whose agents are confined, and this device does not declare that",
            )
        })
}

struct Cell {
    key: SigningKey,
    attestation: Vec<u8>,
    valid_until: Timestamp,
}

/// One process's bound uses: the execution cell of each agent it acts for, and the handles it has
/// handed the custodian. It holds nothing of the daemon, which every call is given.
#[derive(Default)]
pub(crate) struct BoundUses {
    /// A cell is registered for one principal, whose uses alone it performs.
    cells: tokio::sync::Mutex<BTreeMap<rtk_types::PrincipalId, Cell>>,
    /// The generations the custodian was handed in this process; it keeps them across restarts.
    held: tokio::sync::Mutex<BTreeSet<(SecretHandleId, rtk_types::Generation)>>,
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
        gate: &impl UseGate,
        handle: SecretHandleId,
        record: &secret_state::Usable,
    ) -> Result<()> {
        let mut held = self.held.lock().await;
        let generation = (handle, record.policy.generation);
        if held.contains(&generation) {
            return Ok(());
        }
        let payload = record
            .payload
            .clone()
            .ok_or_else(|| Error::refused(Outcome::CeremonyRequired, "credential activation"))?;
        match gate
            .ask(GateCall::Accept {
                payload,
                facts: record.facts.clone(),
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
        held.insert(generation);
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
        let principal = context.endpoint()?.principal();
        let mut cells = self.cells.lock().await;
        if let Some(cell) = cells.get(&principal)
            && now.saturating_add(DurationMs::from_mins(1)) < cell.valid_until
        {
            return Ok((cell.key.clone(), cell.attestation.clone()));
        }
        let key = SigningKey::generate(&mut OsRng, KeyClass::Session);
        let valid_until = now.saturating_add(CELL_LIFETIME);
        let answer = gate
            .ask(GateCall::RegisterCell {
                kind: CellKind::Execution,
                principal,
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
        cells.insert(
            principal,
            Cell {
                key: key.clone(),
                attestation: attestation.clone(),
                valid_until,
            },
        );
        Ok((key, attestation))
    }

    /// The signed call for one use of the clause `name` of the secret `handle`, with the
    /// adapter's parameters in their RCE encoding, and the secret's record. `behalf` is this
    /// endpoint's own delegate that asked for it, which the use ledger names.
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
        behalf: Option<rtk_types::PrincipalId>,
    ) -> Result<(UseCall, secret_state::Usable)> {
        let runtime = context.endpoint()?;
        let endpoint = runtime.endpoint();
        let record = usable(context, handle).await?;
        let clause: &UseClause = record
            .policy
            .uses
            .iter()
            .find(|clause| clause.name == name)
            .ok_or_else(|| Error::denied("credential has no such use"))?;
        require_path(endpoint, record.space, clause, context.classes.enforcement).await?;
        crate::secret_ends::require_standing(&runtime, record.gift).await?;
        self.hold(gate, handle, &record).await?;
        // Once: the lock it takes may be held while something waits for the broker.
        if !record.facts.held_before {
            secret_state::note_held(&context.state_dir, handle, record.policy.generation).await?;
        }
        let state = endpoint
            .secret_use_state(record.gift)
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
                on_behalf_of: behalf,
            },
            &key,
        )
        .map_err(|error| Error::refused(error.outcome(), "credential passport"))?;
        let revoked = runtime.revoked_among(record.sources.clone()).await?;
        let token = record.credential(
            runtime.policy_keys(false).await?.as_ref(),
            runtime.principal(),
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
                revoked: [state.revoked, revoked].concat(),
                revocation_as_of: state.revocation_as_of,
                grant: record.grant(&clause.name).cloned(),
            },
            content: content.map(Into::into),
            register: None,
        };
        Ok((call, record))
    }
}
