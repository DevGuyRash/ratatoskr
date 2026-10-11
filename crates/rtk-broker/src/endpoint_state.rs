//! Native device startup comparison, shared with gateway endpoints.
use crate::{BrokerError, BrokerResult, context::Shared};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_proto::{Frame, Scope, Signed, Statement};
use rtk_store::{ApplyTxn, JournalApplier, JournalKind, JournalStore, PrimaryStore, StateTable};
use rtk_types::{Outcome, SpaceId};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Clone, Serialize, Deserialize)]
pub struct DeviceState {
    pub device: rtk_types::DeviceId,
    pub generation: u64,
    pub epochs: Vec<(SpaceId, u64)>,
}
impl Statement for DeviceState {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.device-state", KeyClass::Device)
    }
}
#[derive(Serialize, Deserialize)]
pub struct StartupQuery {
    pub nonce: [u8; 32],
    pub local: Signed<DeviceState>,
}
impl Statement for StartupQuery {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.startup-query", KeyClass::Device)
    }
}
#[derive(Serialize, Deserialize)]
pub struct EpochObservation {
    pub space: SpaceId,
    pub epoch: u64,
    pub queued_handshakes: u64,
}
#[derive(Serialize, Deserialize)]
pub struct StartupEvidence {
    pub device: rtk_types::DeviceId,
    pub nonce: [u8; 32],
    pub generation: u64,
    pub at: rtk_types::Timestamp,
    pub epochs: Vec<EpochObservation>,
}
impl Statement for StartupEvidence {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.startup-evidence", KeyClass::Broker)
    }
}

pub(crate) async fn handle<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &crate::Caller,
    frame: &Frame,
) -> BrokerResult<Frame>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    shared.journals.require_not_fail_closed()?;
    if shared.is_revoked(caller.principal, caller.device).await? {
        return Err(BrokerError::refused(Outcome::NotAdmitted));
    }
    let state_key = crate::wire::state_key("sdk-device-state", caller.device.as_bytes());
    let scope = Scope::Principal(caller.principal);
    let lock = shared.scope_lock(scope);
    let _guard = lock.lock().await;
    let body = if matches!(frame.op.as_str(), "endpoint.register" | "gateway.register") {
        let signed: Signed<DeviceState> = crate::wire::decode(&frame.body)?;
        let state = signed.verify(&caller.key)?;
        if state.device != caller.device || state.epochs.len() > 1024 {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        let mut tx = shared
            .journals
            .primary
            .begin_apply(JournalKind::Authority, scope, None)
            .await?;
        let prior = tx
            .get(state_key)
            .await?
            .map(|b| crate::wire::decode::<Signed<DeviceState>>(&b))
            .transpose()?;
        if prior
            .as_ref()
            .is_some_and(|p| p.statement.generation > state.generation)
        {
            return Ok(Frame {
                cap: frame.cap.clone(),
                op: frame.op.clone(),
                corr: frame.corr,
                body: rtk_codec::to_vec(&())?,
            });
        }
        tx.put(state_key, rtk_codec::to_vec(&signed)?).await?;
        tx.commit().await?;
        rtk_codec::to_vec(&())?
    } else {
        let signed: Signed<StartupQuery> = crate::wire::decode(&frame.body)?;
        let query = signed.verify(&caller.key)?;
        let local = query.local.verify(&caller.key)?;
        if local.device != caller.device || local.epochs.len() > 1024 {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        let mut tx = shared
            .journals
            .primary
            .begin_apply(JournalKind::Authority, scope, None)
            .await?;
        let registered = tx
            .get(state_key)
            .await?
            .map(|bytes| crate::wire::decode::<Signed<DeviceState>>(&bytes))
            .transpose()?;
        let sent: Option<u64> = tx
            .get(crate::wire::state_key(
                "sdk-device-generation",
                caller.device.as_bytes(),
            ))
            .await?
            .map(|bytes| crate::wire::decode(&bytes))
            .transpose()?;
        let generation = match registered {
            Some(prior) => prior.statement.generation.max(sent.unwrap_or(0)),
            None if local.epochs.is_empty() && local.generation == 0 => sent.unwrap_or(0),
            None => return Err(BrokerError::refused(Outcome::PolicyInputStale)),
        };
        drop(tx);
        let mut epochs = Vec::new();
        for (space, _) in &local.epochs {
            let roster = roster(shared, *space).await?;
            if !roster.members.contains_key(&caller.device) {
                return Err(BrokerError::not_found());
            }
            epochs.push(EpochObservation {
                space: *space,
                epoch: roster.epoch,
                queued_handshakes: 0,
            });
        }
        let evidence = StartupEvidence {
            device: local.device,
            nonce: query.nonce,
            generation,
            at: shared.now(),
            epochs,
        };
        let key = shared.keys.signing().clone();
        let signed = shared
            .journals
            .compute()
            .submit(move || Signed::sign(evidence, &key))?
            .await??;
        rtk_codec::to_vec(&signed)?
    };
    Ok(Frame {
        cap: frame.cap.clone(),
        op: frame.op.clone(),
        corr: frame.corr,
        body,
    })
}

/// Remember the sender's committed ratchet generation before acknowledging an application
/// message or commit. An older generation cannot lower the register on retry.
pub(crate) async fn observe<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &crate::Caller,
    generation: u64,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let scope = Scope::Principal(caller.principal);
    let lock = shared.scope_lock(scope);
    let _guard = lock.lock().await;
    let key = crate::wire::state_key("sdk-device-generation", caller.device.as_bytes());
    let mut tx = shared
        .journals
        .primary
        .begin_apply(JournalKind::Authority, scope, None)
        .await?;
    let prior: u64 = tx
        .get(key)
        .await?
        .map(|b| crate::wire::decode(&b))
        .transpose()?
        .unwrap_or(0);
    if generation > prior {
        tx.put(key, rtk_codec::to_vec(&generation)?).await?;
    }
    tx.commit().await?;
    Ok(())
}

async fn roster<P, J>(shared: &Shared<P, J>, space: SpaceId) -> BrokerResult<crate::wire::Roster>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let mut tx = shared
        .journals
        .primary
        .begin_apply(JournalKind::Authority, Scope::Space(space), None)
        .await?;
    let bytes = tx
        .get_sequenced(StateTable::Registers, crate::space::roster_key())
        .await?
        .ok_or_else(BrokerError::not_found)?;
    crate::wire::decode(&bytes)
}
