//! Introductions between principals that need share no space (PRD §12.9, §13.3), and invitations
//! to a group space, which go to somebody outside it (§4.3): the sender leaves a
//! sealed invitation for one principal, and the two answer each other through it until the join is
//! made or refused. The broker sees who writes to whom and when, and nothing else.
//!
//! An introduction is kept in its recipient's authority scope, whose lock serializes every step.
//! It lapses with the airlock window (14 days), and an ended one keeps only its tombstone until
//! then, so a refused introduction cannot be sent again within the window.
use crate::context::{Caller, Shared};
use crate::wire::{
    Accepted, IntroductionCards, IntroductionContent, IntroductionStep, IntroductionSummary,
    Introductions, decode, ops, state_key,
};
use crate::{BrokerError, BrokerResult};
use rtk_proto::{DedupKey, Frame, Scope};
use rtk_store::{ApplyTxn, JournalApplier, JournalKind, JournalStore, PrimaryStore};
use rtk_types::{
    DeviceId, DurationMs, HasOutcome, IntroductionId, Outcome, PrincipalId, Timestamp,
};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use std::collections::BTreeMap;
use std::sync::Arc;

const WINDOW: DurationMs = DurationMs::from_days(14);
/// Introductions one principal's airlock holds, as its endpoint does (§15.2).
const MAX_HELD: usize = 128;
/// Introductions one principal's scope keeps, tombstones included.
const MAX_KEPT: usize = 1024;
/// How many of those places one sender, and one org, may take: waiting, and in all (§13.3). No
/// stranger, and no single org, closes a principal to everyone else.
const SENDER_SHARE: (usize, usize) = (8, 32);
const ORG_SHARE: (usize, usize) = (32, 256);
/// Devices of one principal whose cards are kept.
const MAX_CARDS: usize = 64;

#[derive(Clone, Serialize, Deserialize)]
struct Introduction {
    sender: PrincipalId,
    /// Tells the two sides apart where a principal brings in another device of its own.
    sender_device: DeviceId,
    expires: Timestamp,
    introduction: Option<ByteBuf>,
    answer: Option<ByteBuf>,
    welcome: Option<ByteBuf>,
    ended: bool,
    /// The recipient said that it took the Welcome.
    joined: bool,
    /// The digest of the Welcome that was handed over: repeating it stays accepted after the end.
    welcomed: Option<[u8; 32]>,
}

type Index = BTreeMap<IntroductionId, IntroductionEntry>;
/// What the index says of an introduction, so a list reads no content.
#[derive(Clone, Copy, Serialize, Deserialize)]
struct IntroductionEntry {
    summary: IntroductionSummary,
    expires: Timestamp,
    org: rtk_types::OrgId,
}

/// A step introduces the members of a space to whoever joins it, so it may take a frame but for the
/// eighth that its envelope and the rest of an answer have.
fn step_limit(max_frame: usize) -> usize {
    max_frame - max_frame / 8
}

fn index_key() -> DedupKey {
    state_key("introduction-index", &[])
}
fn introduction_key(id: IntroductionId) -> DedupKey {
    state_key("introduction", id.as_bytes())
}
fn cards_key() -> DedupKey {
    state_key("introduction-cards", &[])
}
/// The org of the principal whose cards these are.
fn org_key() -> DedupKey {
    state_key("introduction-org", &[])
}
fn card_key(device: DeviceId) -> DedupKey {
    state_key("introduction-card", device.as_bytes())
}

async fn read<T: serde::de::DeserializeOwned + Serialize, X: ApplyTxn>(
    txn: &mut X,
    key: DedupKey,
) -> BrokerResult<Option<T>> {
    txn.get(key).await?.map(|bytes| decode(&bytes)).transpose()
}

pub(crate) async fn handle<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &Caller,
    frame: &Frame,
) -> BrokerResult<Frame>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    shared.journals.require_not_fail_closed()?;
    if shared.caller_revoked(caller).await? {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    }
    let accepted = Accepted {
        seq: None,
        data: None,
    };
    Ok(match frame.op.as_str() {
        ops::INTRODUCTION_PUBLISH => {
            publish(shared, caller, frame.open()?).await?;
            Frame::wrap(0, &accepted)?
        }
        ops::INTRODUCTION_CARD_READ => {
            let request: crate::wire::IntroductionCardRead = frame.open()?;
            Frame::wrap(0, &cards(shared, caller, request.principal).await?)?
        }
        ops::INTRODUCTION_SUBMIT => {
            submit(shared, caller, frame.open()?).await?;
            Frame::wrap(0, &accepted)?
        }
        ops::INTRODUCTION_LIST => Frame::wrap(0, &list(shared, caller).await?)?,
        _ => {
            let request: crate::wire::IntroductionRead = frame.open()?;
            Frame::wrap(0, &content(shared, caller, request).await?)?
        }
    })
}

/// The space a frame between brokers names when it is about none: an introduction is addressed to an
/// org. A peer from before introductions crossed brokers finds no such space and answers
/// `target-unavailable`.
pub(crate) const NO_SPACE: rtk_types::SpaceId = rtk_types::SpaceId::from_bytes([0; 16]);

/// Whether `frame` is an introduction on its way to its recipient's broker.
pub(crate) fn crosses(frame: &Frame) -> bool {
    frame.is::<crate::wire::IntroductionAcross>()
}

/// Serve a principal of a peer's org, which writes to one homed here (§18.1). The limits and
/// refusals are those of every sender, and whoever is not homed here is as unknown as anybody else.
pub(crate) async fn from_peer<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &Caller,
    request: crate::wire::AcrossRequest,
) -> BrokerResult<Frame>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    use crate::wire::AcrossRequest;
    let frame = match &request {
        AcrossRequest::Cards(read) => Frame::wrap(0, read)?,
        AcrossRequest::Submit(submit) => Frame::wrap(0, submit)?,
        AcrossRequest::Read(read) => Frame::wrap(0, read)?,
    };
    handle(shared, caller, &frame).await
}

async fn publish<P, J>(
    shared: &Shared<P, J>,
    caller: &Caller,
    request: crate::wire::IntroductionCardPublish,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if request.card.is_empty() || request.card.len() > shared.limits.max_frame_bytes / 4 {
        return Err(BrokerError::refused(Outcome::Malformed));
    }
    let scope = Scope::Principal(caller.principal);
    let lock = shared.scope_lock(scope);
    let _guard = lock.lock().await;
    // Checking other devices can call the enrollment service or repair this
    // very scope. Do that before taking its writer, then re-read the card list
    // under the fence so a second broker cannot lose a concurrent publication.
    let (mut txn, mut devices, removed) = loop {
        let mut removed = std::collections::BTreeSet::new();
        let head = shared
            .journals
            .primary
            .applied_head(JournalKind::Authority, scope)
            .await?;
        let before: Vec<DeviceId> = shared
            .journals
            .authority_state(scope, cards_key())
            .await?
            .map(|bytes| decode(&bytes))
            .transpose()?
            .unwrap_or_default();
        if !before.contains(&caller.device) {
            for &device in &before {
                if shared
                    .revoked_in(caller.principal, device, Some(caller.org))
                    .await?
                {
                    removed.insert(device);
                }
            }
        }
        let mut txn = shared
            .journals
            .primary
            .begin_apply(JournalKind::Authority, scope, None)
            .await?;
        let devices: Vec<DeviceId> = read(&mut txn, cards_key()).await?.unwrap_or_default();
        if devices == before && txn.head() == head && !shared.journals.needs_repair(scope) {
            break (txn, devices, removed);
        }
    };
    if !devices.contains(&caller.device) {
        let mut kept = Vec::new();
        for device in devices {
            if removed.contains(&device) {
                txn.delete(card_key(device)).await?;
            } else {
                kept.push(device);
            }
        }
        devices = kept;
        if devices.len() >= MAX_CARDS {
            return Err(BrokerError::refused(Outcome::Overloaded));
        }
        devices.push(caller.device);
        txn.put(cards_key(), rtk_codec::to_vec(&devices)?).await?;
    }
    txn.put(card_key(caller.device), request.card).await?;
    txn.put(org_key(), rtk_codec::to_vec(&caller.org)?).await?;
    txn.commit().await?;
    Ok(())
}

async fn cards<P, J>(
    shared: &Shared<P, J>,
    caller: &Caller,
    principal: PrincipalId,
) -> BrokerResult<IntroductionCards>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if !shared.limiter.allow_identity(
        "introduction-cards",
        caller,
        shared.rates.lookups,
        &shared.rates,
        shared.now(),
    ) {
        return Err(BrokerError::Overloaded {
            retry_after: DurationMs::from_millis(shared.rates.lookups.per_ms),
        });
    }
    let scope = Scope::Principal(principal);
    let state = async |key| shared.journals.authority_state(scope, key).await;
    let devices: Vec<DeviceId> = match state(cards_key()).await? {
        Some(bytes) => decode(&bytes)?,
        None => Vec::new(),
    };
    let mut cards = Vec::new();
    let mut size = 0;
    for device in devices {
        if shared.is_revoked(principal, device).await? {
            continue;
        }
        if let Some(card) = state(card_key(device)).await? {
            size += card.len();
            if size > shared.limits.max_frame_bytes / 2 {
                break;
            }
            cards.push((device, ByteBuf::from(card)));
        }
    }
    if cards.is_empty() {
        return Err(BrokerError::not_found());
    }
    Ok(IntroductionCards { cards })
}

async fn submit<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &Caller,
    request: crate::wire::IntroductionSubmit,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let bytes = match &request.step {
        IntroductionStep::FromMember { sealed: bytes, .. }
        | IntroductionStep::FromPartnerSpace { sealed: bytes, .. }
        | IntroductionStep::Introduce(bytes)
        | IntroductionStep::Answer(bytes)
        | IntroductionStep::Refuse(bytes)
        | IntroductionStep::Welcome(bytes) => Some(bytes),
        IntroductionStep::Joined | IntroductionStep::End => None,
    };
    if bytes.is_some_and(|b| b.is_empty() || b.len() > step_limit(shared.limits.max_frame_bytes)) {
        return Err(BrokerError::refused(Outcome::Malformed));
    }
    let (step, common) = match request.step {
        IntroductionStep::FromMember {
            shared_space,
            sealed,
        } => (
            IntroductionStep::Introduce(sealed),
            Some((shared_space, shared.broker_id())),
        ),
        IntroductionStep::FromPartnerSpace {
            shared_space,
            sequencer,
            sealed,
        } => (
            IntroductionStep::Introduce(sealed),
            Some((shared_space, sequencer)),
        ),
        step => (step, None),
    };
    let introducing = matches!(step, IntroductionStep::Introduce(_));
    let mut verified_member = false;
    if introducing
        && let Some((space, sequencer)) = common
        && request.recipient != caller.principal
        && shared
            .consent_filter(request.recipient)
            .await?
            .is_some_and(|filter| filter.closed_to_introductions)
    {
        // Never trust a sender-supplied classification. Check both parties on a
        // current roster before taking the recipient's mailbox lock.
        let closed = || BrokerError::refused(Outcome::DeclinedByRecipientPolicy);
        let uniform = |error: BrokerError| match error.outcome() {
            Outcome::NotFound => closed(),
            _ => error,
        };

        if sequencer != shared.broker_id() {
            let federation = shared.federation.as_ref().ok_or_else(closed)?;
            federation
                .shared_membership(
                    sequencer,
                    space,
                    caller,
                    request.recipient,
                    shared.keys.verifying_key(),
                )
                .await
                .map_err(uniform)?;
            rtk_env::log::note!(
                Debug,
                rtk_env::log::Step::Introductions,
                "sequencer confirmed both members for a closed recipient",
                space
            );
        } else {
            let (evidence, required) =
                crate::identity::co_member(shared, caller, space, request.recipient)
                    .await
                    .map_err(uniform)?;
            crate::identity::verify_local_membership(
                shared,
                request.recipient,
                space,
                evidence,
                required,
            )
            .await
            .map_err(uniform)?;
        }
        verified_member = true;
    }
    let scope = Scope::Principal(request.recipient);
    let lock = shared.scope_lock(scope);
    let _guard = lock.lock().await;
    let filter = if introducing {
        shared.consent_filter(request.recipient).await?
    } else {
        None
    };
    let now = shared.now();
    let mut txn = shared
        .journals
        .primary
        .begin_apply(JournalKind::Authority, scope, None)
        .await?;
    let mut index: Index = read(&mut txn, index_key()).await?.unwrap_or_default();
    let lapsed: Vec<IntroductionId> = index
        .iter()
        .filter(|(_, entry)| entry.expires <= now)
        .map(|(id, _)| *id)
        .collect();
    for id in lapsed {
        index.remove(&id);
        txn.delete(introduction_key(id)).await?;
    }
    let key = introduction_key(request.id);
    let held = if index.contains_key(&request.id) {
        read::<Introduction, _>(&mut txn, key).await?
    } else {
        None
    };
    let introduction = match (held, step) {
        (Some(held), IntroductionStep::Introduce(bytes)) => {
            if held.sender != caller.principal {
                return Err(BrokerError::not_found());
            }
            if held.ended || held.introduction.as_ref() != Some(&bytes) {
                return Err(BrokerError::refused(Outcome::CasConflict));
            }
            return Ok(());
        }
        (None, IntroductionStep::Introduce(bytes)) => {
            let org: Option<rtk_types::OrgId> = read(&mut txn, org_key()).await?;
            // On probation it introduces itself to no stranger (§13.3): to nobody of another
            // organization, nor to a principal this broker knows nothing of, which the refusal
            // doesn't tell apart.
            if caller.probationary
                && request.recipient != caller.principal
                && org != Some(caller.org)
            {
                return Err(BrokerError::refused(Outcome::PolicyDenied));
            }
            // A principal that publishes no card here cannot be reached here (§13.9: uniform).
            if read::<Vec<DeviceId>, _>(&mut txn, cards_key())
                .await?
                .is_none_or(|devices| devices.is_empty())
            {
                return Err(BrokerError::not_found());
            }
            // Count only a new submission. Retrying an accepted step does not
            // spend another slot, and answers to it are never introductions.
            if let Some(filter) = filter {
                let world = rtk_policy::ConsentWorld {
                    shared_space: verified_member,
                    sender: Some(caller.principal),
                    sender_org: Some(caller.org),
                    sender_kind: Some(caller.credential.statement.kind),
                    ..Default::default()
                };
                if shared
                    .consent_ceiling(filter, now, rtk_proto::ConsentAction::Contact, world)
                    .await?
                    .is_none()
                {
                    return Err(BrokerError::refused(Outcome::DeclinedByRecipientPolicy));
                }
            }
            let (category, rate) = if org == Some(caller.org) {
                ("introduction-in-org", shared.rates.introductions_in_org)
            } else {
                ("introduction", shared.rates.introductions)
            };
            if !shared
                .limiter
                .allow_identity(category, caller, rate, &shared.rates, now)
            {
                return Err(BrokerError::Overloaded {
                    retry_after: DurationMs::from_millis(rate.per_ms),
                });
            }
            let full = |share: (usize, usize), of: &dyn Fn(&IntroductionEntry) -> bool| {
                let kept = index.values().filter(|entry| of(entry));
                let waiting = kept.clone().filter(|entry| !entry.summary.ended).count();
                waiting >= share.0 || kept.count() >= share.1
            };
            if full(SENDER_SHARE, &|entry| {
                entry.summary.sender == caller.principal
            }) || full(ORG_SHARE, &|entry| entry.org == caller.org)
                || full((MAX_HELD, MAX_KEPT), &|_| true)
            {
                return Err(BrokerError::refused(Outcome::Overloaded));
            }
            Introduction {
                sender: caller.principal,
                sender_device: caller.device,
                expires: now.saturating_add(WINDOW),
                introduction: Some(bytes),
                answer: None,
                welcome: None,
                ended: false,
                joined: false,
                welcomed: None,
            }
        }
        (None, _) => return Err(BrokerError::not_found()),
        (Some(mut held), step) => {
            let recipient = is_recipient(caller, request.recipient, &held);
            if !recipient && caller.principal != held.sender {
                return Err(BrokerError::not_found());
            }
            match step {
                IntroductionStep::Answer(bytes) if recipient && !held.ended => {
                    if held.welcomed.is_some() && held.answer.as_ref() != Some(&bytes) {
                        return Err(BrokerError::refused(Outcome::CasConflict));
                    }
                    held.answer = Some(bytes);
                }
                IntroductionStep::Refuse(bytes)
                    if recipient && !held.ended && held.welcomed.is_some() =>
                {
                    held.answer = Some(bytes);
                    held.welcome = None;
                }
                IntroductionStep::Welcome(bytes)
                    if !recipient && held.welcomed == Some(rtk_crypto::sha256(&bytes)) =>
                {
                    return Ok(());
                }
                IntroductionStep::Welcome(bytes)
                    if !recipient && !held.ended && held.answer.is_some() =>
                {
                    if held.welcome.as_ref().is_some_and(|old| *old != bytes) {
                        return Err(BrokerError::refused(Outcome::CasConflict));
                    }
                    held.welcomed = Some(rtk_crypto::sha256(&bytes));
                    held.welcome = Some(bytes);
                }
                IntroductionStep::Joined if recipient && held.joined => return Ok(()),
                IntroductionStep::Joined if recipient && !held.ended && held.welcome.is_some() => {
                    held.introduction = None;
                    held.answer = None;
                    held.welcome = None;
                    held.ended = true;
                    held.joined = true;
                }
                IntroductionStep::End if held.ended => return Ok(()),
                // It was added before it could say no: its sender has to hear that it refuses the
                // Welcome, or the device stays in the group (§4.3).
                IntroductionStep::End if recipient && held.welcomed.is_some() => {
                    return Err(BrokerError::refused(Outcome::CasConflict));
                }
                IntroductionStep::End => {
                    held.introduction = None;
                    held.answer = None;
                    held.welcome = None;
                    held.ended = true;
                }
                _ => return Err(BrokerError::refused(Outcome::PolicyDenied)),
            }
            held
        }
    };
    let org = index.get(&request.id).map_or(caller.org, |entry| entry.org);
    index.insert(
        request.id,
        IntroductionEntry {
            summary: IntroductionSummary {
                id: request.id,
                sender: introduction.sender,
                answered: introduction.answer.is_some(),
                welcomed: introduction.welcome.is_some(),
                ended: introduction.ended,
            },
            expires: introduction.expires,
            org,
        },
    );
    txn.put(key, rtk_codec::to_vec(&introduction)?).await?;
    txn.put(index_key(), rtk_codec::to_vec(&index)?).await?;
    txn.commit().await?;
    Ok(())
}

/// Whether the caller is on the receiving side of `held`.
fn is_recipient(caller: &Caller, recipient: PrincipalId, held: &Introduction) -> bool {
    caller.principal == recipient && caller.device != held.sender_device
}

async fn list<P, J>(shared: &Shared<P, J>, caller: &Caller) -> BrokerResult<Introductions>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let now = shared.now();
    let index: Index = shared
        .journals
        .authority_state(Scope::Principal(caller.principal), index_key())
        .await?
        .map(|bytes| decode(&bytes))
        .transpose()?
        .unwrap_or_default();
    Ok(Introductions {
        introductions: index
            .into_values()
            .filter(|entry| entry.expires > now)
            .map(|entry| entry.summary)
            .collect(),
    })
}

async fn content<P, J>(
    shared: &Shared<P, J>,
    caller: &Caller,
    request: crate::wire::IntroductionRead,
) -> BrokerResult<IntroductionContent>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let held: Introduction = shared
        .journals
        .authority_state(
            Scope::Principal(request.recipient),
            introduction_key(request.id),
        )
        .await?
        .map(|bytes| decode(&bytes))
        .transpose()?
        .ok_or_else(BrokerError::not_found)?;
    let recipient = is_recipient(caller, request.recipient, &held);
    if held.expires <= shared.now() || (!recipient && caller.principal != held.sender) {
        return Err(BrokerError::not_found());
    }
    Ok(IntroductionContent {
        introduction: held.introduction.filter(|_| recipient),
        answer: held.answer.filter(|_| !recipient),
        welcome: held.welcome.filter(|_| recipient),
        ended: held.ended,
        joined: held.joined,
    })
}
