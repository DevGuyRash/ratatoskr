//! Native device startup comparison, shared with gateway endpoints.
use crate::wire::LogRecord;
use crate::{BrokerError, BrokerResult, context::Shared};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_proto::{Frame, Scope, Signed, Statement};
use rtk_store::{ApplyTxn, JournalApplier, JournalKind, JournalStore, PrimaryStore, StateTable};
use rtk_types::{DeviceId, Outcome, Seq, SpaceId};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Record a rollback floor with the sequencer of just one space (§4.6, §18.4).
/// This does not replace the signed device registration held at home.
pub const OBSERVE_SPACE: &str = "endpoint.space-generation";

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

/// The same two durable observations for startup and a disconnected ballot.
pub(crate) async fn observed_generation<T: ApplyTxn>(
    tx: &mut T,
    device: DeviceId,
) -> BrokerResult<(Option<u64>, Option<u64>)> {
    let registered = tx
        .get(crate::wire::state_key(
            "sdk-device-state",
            device.as_bytes(),
        ))
        .await?
        .map(|bytes| crate::wire::decode::<Signed<DeviceState>>(&bytes))
        .transpose()?;
    let sent: Option<u64> = tx
        .get(crate::wire::state_key(
            "sdk-device-generation",
            device.as_bytes(),
        ))
        .await?
        .map(|bytes| crate::wire::decode(&bytes))
        .transpose()?;
    Ok((registered.map(|state| state.statement.generation), sent))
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
    if frame.op == OBSERVE_SPACE {
        let signed: Signed<DeviceState> = crate::wire::decode(&frame.body)?;
        let state = signed.verify(&caller.key)?;
        let [(space, _)] = state.epochs.as_slice() else {
            return Err(BrokerError::refused(Outcome::Fenced));
        };
        if state.device != caller.device {
            return Err(BrokerError::refused(Outcome::NotAdmitted));
        }
        crate::session::member_of(shared, caller, *space).await?;
        observe(shared, caller, state.generation).await?;
        return Ok(Frame {
            body: rtk_codec::to_vec(&())?,
            ..frame.clone()
        });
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
        let (registered, sent) = observed_generation(&mut tx, caller.device).await?;
        let generation = match registered {
            Some(prior) => prior.max(sent.unwrap_or(0)),
            None if local.epochs.is_empty() && local.generation == 0 => sent.unwrap_or(0),
            // A device registers with its home broker alone. A peer's device is told what it sent
            // here, which is all this broker knows of it (§18.1).
            None if homed_elsewhere(shared, caller) => sent.unwrap_or(0),
            // It did something and is not registered: this broker was put back from a copy that is
            // older than the device (§19). Told so, the device holds its work until its person
            // takes the loss (§4.6).
            None if local.generation > 0 => sent.unwrap_or(0),
            None => return Err(BrokerError::refused(Outcome::PolicyInputStale)),
        };
        drop(tx);
        let mut epochs = Vec::new();
        for (space, epoch) in &local.epochs {
            epochs.push(observe_epoch(shared, *space, caller.device, *epoch).await?);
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

/// Whether a peer homes the caller's org.
fn homed_elsewhere<P, J>(shared: &Shared<P, J>, caller: &crate::Caller) -> bool
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    shared
        .federation
        .as_ref()
        .is_some_and(|federation| federation.home_of(caller.org).is_some())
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

/// The space's epoch, and how many commits past `local`, the epoch `device` is in, still wait for it
/// (PRD §4.6 step 1). Those before its cursor it had read, so they do not explain an older copy of
/// its state. A device that was removed while it was away is told of its own stay: it learns of the
/// removal from the log, which it reads only after this comparison.
///
/// Only receipts for messages move the cursor. A copy that is older by nothing but commits it had
/// received therefore passes for a device that was off, and reads them again. It sent nothing under
/// the newer state, so it repeats no key. A commit the device made itself counts as sent: its
/// generation is recorded, and finds the copy out.
async fn observe_epoch<P, J>(
    shared: &Shared<P, J>,
    space: SpaceId,
    device: DeviceId,
    local: u64,
) -> BrokerResult<EpochObservation>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let primary = &shared.journals.primary;
    // A space this broker lost, or lost this device's joining of, is not ahead of the device. The
    // answer is the same for a space the device never was in, and holds up no other one.
    let unknown = EpochObservation {
        space,
        epoch: 0,
        queued_handshakes: 0,
    };
    let roster = match roster(shared, space).await {
        Err(BrokerError::Refused(Outcome::NotFound)) => return Ok(unknown),
        roster => roster?,
    };
    let read = primary.read_cursor(space, device).await?.unwrap_or(Seq(0));
    // A stay it has not read to its end comes first, also when it was added again since.
    let member = roster.members.get(&device);
    let left = match roster.departed.get(&device) {
        Some(left) => Some(left.clone()),
        None if member.is_none_or(|entry| read < entry.joined_at) => primary
            .read_register(space, crate::wire::departure_key(device))
            .await?
            .map(|bytes| crate::wire::decode::<crate::wire::Departure>(&bytes))
            .transpose()?,
        None => None,
    };
    let (joined_at, until) = match (&left, member) {
        (Some(left), _) if read < left.until => (left.entry.joined_at, Some(left.until)),
        (_, Some(entry)) => (entry.joined_at, None),
        (Some(left), None) => (left.entry.joined_at, Some(left.until)),
        (None, None) => return Ok(unknown),
    };
    let mut observed = EpochObservation {
        space,
        epoch: roster.epoch,
        queued_handshakes: 0,
    };
    if roster.epoch <= local {
        return Ok(observed);
    }
    let mut after = read.max(joined_at);
    'log: loop {
        let items = primary
            .read_space_from(space, Seq(after.0.saturating_add(1)), PAGE)
            .await?;
        let Some(last) = items.last() else { break };
        after = last.seq;
        for item in &items {
            if until.is_some_and(|until| item.seq > until) {
                break 'log;
            }
            if let LogRecord::Commit(commit) = LogRecord::decode(&item.ciphertext)?
                && commit.epoch >= local
            {
                observed.queued_handshakes += 1;
                if until == Some(item.seq) {
                    observed.epoch = commit.epoch.saturating_add(1);
                }
            }
        }
    }
    Ok(observed)
}

/// How much of a space's log one step of the comparison reads.
const PAGE: usize = 128;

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
