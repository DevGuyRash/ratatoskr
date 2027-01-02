//! Native device startup comparison, shared with gateway endpoints.
use crate::wire::{CommitRecord, LogRecord};
use crate::{BrokerError, BrokerResult, context::Shared};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_proto::{Frame, Scope, Signed, Statement};
use rtk_store::{ApplyTxn, JournalApplier, JournalKind, JournalStore, PrimaryStore};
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
    if shared.caller_revoked(caller).await? {
        return Err(BrokerError::refused(Outcome::NotAdmitted));
    }
    if frame.op == REJOIN_POINT {
        return rejoin_point(shared, caller, frame).await;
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
    if frame.op == "endpoint.checkpoint" {
        return exchange(shared, caller, frame).await;
    }
    let state_key = crate::wire::state_key("sdk-device-state", caller.device.as_bytes());
    let scope = Scope::Principal(caller.principal);
    let lock = shared.scope_lock(scope);
    let guard = lock.lock().await;
    let body = if frame.op == "endpoint.register" {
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
        drop(guard);
        let mut epochs = Vec::new();
        for (space, epoch) in &local.epochs {
            epochs.push(observe_epoch(shared, *space, caller, *epoch).await?);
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
/// its state. A device that was removed while it was away, or readmitted (§4.6 step 4), is told of the
/// stay it is in: it learns of its end from the log, which it reads only after this comparison, and
/// takes up the next stay after that.
///
/// Message receipts move the cursor. The separate signed device generation
/// covers commits the device received as well as those it made itself.
async fn observe_epoch<P, J>(
    shared: &Shared<P, J>,
    space: SpaceId,
    caller: &crate::Caller,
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
    // Startup precedes reading the commit that confirms a rotation. Match the
    // space reader's keys for both the current stay and a stay that ended.
    let device = roster.slot(caller.principal, caller.device);
    let matches = |entry: &crate::wire::RosterEntry| {
        entry.matches_caller(caller, crate::wire::MemberKey::CurrentOrPrevious)
    };
    let read = primary.read_cursor(space, device).await?.unwrap_or(Seq(0));
    // A stay it has not read to its end comes first, also when it was added again since.
    let member = roster.members.get(&device).filter(|entry| matches(entry));
    let left = match roster.departed.get(&device) {
        Some(left) => Some(left.clone()),
        None if member.is_none_or(|entry| read < entry.joined_at) => primary
            .read_register(space, crate::wire::departure_key(device))
            .await?
            .map(|bytes| crate::wire::decode::<crate::wire::Departure>(&bytes))
            .transpose()?,
        None => None,
    };
    let left = left.filter(|left| matches(&left.entry));
    let mut unread = None;
    for stay in left.iter().flat_map(crate::wire::Departure::stays) {
        // The epoch says more than the cursor, which no commit moves: a device that is past the commit
        // that ended the stay took it up again since.
        if read < stay.until && !past(primary, space, stay.until, local).await? {
            unread = Some(stay);
            break;
        }
    }
    let (joined_at, until) = match (unread, member, &left) {
        (Some(stay), ..) => (stay.joined_at, Some(stay.until)),
        (None, Some(entry), _) => (entry.joined_at, None),
        (None, None, Some(left)) => (left.entry.joined_at, Some(left.until)),
        (None, None, None) => return Ok(unknown),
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
                if commit.removes.contains(&device) {
                    observed.epoch = commit.epoch.saturating_add(1);
                    break 'log;
                }
            }
        }
    }
    Ok(observed)
}

/// Whether `local` is an epoch after the one that the commit at `seq` ended.
async fn past<P: PrimaryStore>(
    primary: &P,
    space: SpaceId,
    seq: Seq,
    local: u64,
) -> BrokerResult<bool> {
    let commit = commit_at(primary, space, seq).await?;
    Ok(commit.is_some_and(|commit| commit.epoch < local))
}

/// The commit at `seq`, if one is there.
pub(crate) async fn commit_at<P: PrimaryStore>(
    primary: &P,
    space: SpaceId,
    seq: Seq,
) -> BrokerResult<Option<CommitRecord>> {
    let item = primary.read_space_from(space, seq, 1).await?;
    let item = item.first().filter(|item| item.seq == seq);
    let record = item.map(|item| LogRecord::decode(&item.ciphertext));
    Ok(match record.transpose()? {
        Some(LogRecord::Commit(commit)) => Some(commit),
        _ => None,
    })
}

/// How much of a space's log one step of the comparison reads.
const PAGE: usize = 128;

async fn roster<P, J>(shared: &Shared<P, J>, space: SpaceId) -> BrokerResult<crate::wire::Roster>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    // Startup compares committed snapshots. It does not mutate the roster
    // or need the sequencer row held across a concurrent journal append.
    let bytes = shared
        .journals
        .primary
        .read_register(space, crate::space::roster_key())
        .await?
        .ok_or_else(BrokerError::not_found)?;
    crate::wire::decode(&bytes)
}

/// One cached statement per direction between current members. This is a relay, never
/// an update to the startup register. A reader need not wait for the other device.
async fn exchange<P, J>(
    shared: &Shared<P, J>,
    caller: &crate::Caller,
    frame: &Frame,
) -> BrokerResult<Frame>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let signed: Signed<rtk_proto::GenerationExchange> = crate::wire::decode(&frame.body)?;
    let query = signed.verify(&caller.key)?;
    let current = query.current.verify(&caller.key)?;
    let space = current.space;
    let roster = roster(shared, space).await?;
    let members = &roster.members;
    let other = query.recipient;
    if current.device != caller.device
        || current.observer != caller.device
        || other == caller.device
        || !roster
            .member(caller.principal, caller.device)
            .is_some_and(|m| m.matches_caller(caller, crate::wire::MemberKey::Current))
    {
        return Err(BrokerError::refused(Outcome::NotAdmitted));
    }
    let peer = members.get(&other).ok_or_else(BrokerError::not_found)?;
    let key = |from, to| -> BrokerResult<_> {
        Ok(crate::wire::state_key(
            "endpoint-checkpoint",
            &rtk_codec::to_vec(&(space, from, to))?,
        ))
    };
    let primary = &shared.journals.primary;
    let scope = Scope::Principal(caller.principal);
    let own = key(caller.device, other)?;
    let prior = primary.state(JournalKind::Authority, scope, own).await?;
    if prior.as_ref() != Some(&frame.body) {
        let lock = shared.scope_lock(scope);
        let _guard = lock.lock().await;
        let mut tx = primary
            .begin_apply(JournalKind::Authority, scope, None)
            .await?;
        tx.put(own, frame.body.clone()).await?;
        tx.commit().await?;
    }
    let answer = primary
        .state(
            JournalKind::Authority,
            Scope::Principal(peer.principal),
            key(other, caller.device)?,
        )
        .await?;
    Ok(Frame {
        body: answer.unwrap_or_default(),
        ..frame.clone()
    })
}

/// A member publishes its signed public tree or asks for the current epoch (§4.6).
pub const REJOIN_POINT: &str = "endpoint.rejoin-point";

#[derive(Clone, Serialize, Deserialize)]
pub struct RejoinQuery {
    pub space: SpaceId,
    pub point: Option<Signed<rtk_proto::RejoinPoint>>,
}
impl Statement for RejoinQuery {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.rejoin-query", KeyClass::Device)
    }
}

/// Like the generation exchange, this cache grants no rights. Check the current
/// roster on reads as well as writes. Each member can overwrite only its own copy.
async fn rejoin_point<P, J>(
    shared: &Shared<P, J>,
    caller: &crate::Caller,
    frame: &Frame,
) -> BrokerResult<Frame>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let signed: Signed<RejoinQuery> = crate::wire::decode(&frame.body)?;
    let query = signed.verify(&caller.key)?;
    let space = query.space;
    let roster = roster(shared, space).await?;
    let member = roster
        .member(caller.principal, caller.device)
        .filter(|m| m.matches_caller(caller, crate::wire::MemberKey::Current))
        .ok_or_else(BrokerError::not_found)?;
    let policy = shared
        .journals
        .authority_state(Scope::Space(space), crate::journal::policy_key())
        .await?
        .ok_or_else(BrokerError::not_found)?;
    if !crate::wire::decode::<crate::policy::SpacePolicy>(&policy)?.external_rejoin {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    }
    let key = |device: DeviceId| {
        crate::wire::state_key(
            "public-rejoin-point",
            &[space.as_bytes().as_slice(), device.as_bytes()].concat(),
        )
    };
    let primary = &shared.journals.primary;
    let epoch = roster.epoch;
    let body = if let Some(point) = &query.point {
        let report = point.verify(&caller.key)?;
        let mut seen = std::collections::BTreeSet::new();
        if report.space != space
            || report.epoch != epoch
            || report.certificate != member.certificate.statement
            || report.members.len() != roster.members.len()
            || !report.members.iter().all(|m| {
                seen.insert((m.principal, m.device))
                    && roster
                        .member(m.principal, m.device)
                        .is_some_and(|held| held.certificate.statement == *m)
            })
        {
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Admission,
                "rejoin checkpoint differs from sequenced membership",
                space,
                epoch
            );
            return Err(BrokerError::refused(Outcome::EpochStale));
        }
        let scope = Scope::Principal(caller.principal);
        let lock = shared.scope_lock(scope);
        let _guard = lock.lock().await;
        let mut tx = primary
            .begin_apply(JournalKind::Authority, scope, None)
            .await?;
        tx.put(key(caller.device), rtk_codec::to_vec(point)?)
            .await?;
        tx.commit().await?;
        rtk_env::log::note!(
            Info,
            rtk_env::log::Step::Admission,
            "stored public rejoin checkpoint",
            space,
            epoch
        );
        rtk_codec::to_vec(&())?
    } else {
        let mut found = None;
        // Prefer the returning device's own signed copy, then peers who
        // joined earliest and are most likely to be in its saved roster.
        let mut peers: Vec<_> = roster.members.iter().collect();
        peers.sort_by_key(|(_, peer)| {
            (
                peer.principal != caller.principal
                    || peer.certificate.statement.device != caller.device,
                peer.joined_at,
            )
        });
        for (_, peer) in peers {
            if let Some(bytes) = primary
                .state(
                    JournalKind::Authority,
                    Scope::Principal(peer.principal),
                    key(peer.certificate.statement.device),
                )
                .await?
            {
                let point: Signed<rtk_proto::RejoinPoint> = crate::wire::decode(&bytes)?;
                if point.statement.epoch == epoch
                    && point.statement.space == space
                    && point.statement.certificate == peer.certificate.statement
                {
                    found = Some(point);
                    break;
                }
            }
        }
        rtk_codec::to_vec(&(epoch, found))?
    };
    Ok(Frame {
        body,
        ..frame.clone()
    })
}
