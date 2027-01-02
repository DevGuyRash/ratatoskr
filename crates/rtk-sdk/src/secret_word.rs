//! The word a creator keeps on the secrets it gave (PRD §7.11 "Revoke and burn", §3.9, §18.5): how
//! a holder learns that one is over although the space's broker keeps silent about it.
//!
//! The authority journal alone cannot show that. The broker signs what it says of it, and one that
//! leaves an entry out signs that nothing is missing. So the device that made a secret says in the
//! space itself which of its secrets stand and which are over: at once when that changes, and
//! again every [`RENEWED`] while one stands. A holder uses another device's secret only on a word
//! that names it and is no older than [`SECRET_WORD_LASTS`].
//!
//! * **An entry left out of the journal** changes nothing: the word says the same end, sealed.
//! * **A word left out as well** breaks its sender's chain with the next message of that device
//!   (§8.6). The space is `contradicted` then, and uses wait. One that arrives without its content
//!   leaves the chain whole, so it takes the word before it along ([`unread`]).
//! * **Everything of that device left out** lets its last word run out. The age counts from the
//!   maker's own clock and never from later than the delivery, so holding a word back makes it older.
//!   One dated well after its delivery vouches for nothing: its maker's clock is wrong.
//!
//! A word states what is, not what changed. One that a crash kept back, or that a holder could not
//! read, is made good by the next.
//!
//! Any device of the creator can end a secret. The one that does says so itself, and an end from any
//! of them wins over the maker's word. The maker vouches only for what it has read lately itself, so
//! silence towards the maker runs out as well. What is left: a broker that signs to the maker that
//! nothing happened, and hides from the holders everything the ending device sends, keeps the secret
//! in use until it expires. So does one that hides a burn by somebody else from everybody.
//!
//! Only the device that made the secret can proceed without that word. Losing
//! that device leaves its copies waiting once its last word runs out.
use crate::endpoint::Ctx;
use crate::outbox::{self, EntryState};
use crate::secret_standing::{self, SecretEnd, SecretGift};
use crate::space::SpaceRecord;
use crate::store::Tx;
use crate::{Compose, Endpoint, OutboxId, Result};
use rtk_proto::{Audience, ControlPayload, Payload, PublicHeader};
use rtk_types::{
    DeviceId, DurationMs, Generation, Kind, PrincipalId, SecretHandleId, SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub(crate) const CONTROL: &str = "rtk-sdk.secret-word/1";
/// How old a maker's word may be for a use of its secret: a computer that is off over a weekend
/// takes nothing from whoever uses the secret meanwhile.
pub const SECRET_WORD_LASTS: DurationMs = DurationMs::from_days(3);
/// How often it is given again while a secret stands.
const RENEWED: DurationMs = DurationMs::from_hours(4);

/// The latest word on a secret by the device that made it: by space, handle and that device.
const HEARD: &str = "secret-word-heard";
/// By the same key: how far that device itself said the secret is over.
const END_HEARD: &str = "secret-end-heard";
/// The last word this device gave, by space.
const GIVEN: &str = "secret-word-given";
/// The secrets this device ended, whichever device of its principal made them.
const ENDED_HERE: &str = "secret-ended-here";

/// The parts of a word waiting for a local record to become readable.
const RETRY: &str = "secret-word-retry";

#[derive(Clone, Copy, Serialize, Deserialize)]
enum Claim {
    End(Option<Generation>),
    Stands(Generation, Option<Timestamp>),
}

/// What one device knows of its principal's secrets in a space.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct State {
    /// The generation of each secret that stands. The ones before it are over.
    stands: BTreeMap<SecretHandleId, Generation>,
    /// The secrets that are over: for good, or only up to a generation.
    ended: BTreeMap<SecretHandleId, Option<Generation>>,
}
#[derive(Serialize, Deserialize)]
struct Word {
    at: Timestamp,
    state: State,
}
#[derive(Serialize, Deserialize)]
struct Last {
    at: Timestamp,
    /// When this state was said first.
    since: Timestamp,
    state: State,
    sent: OutboxId,
}

/// What there is to say in a space now.
enum Due {
    Nothing,
    /// The word is on its way.
    Sent(OutboxId),
    /// This device has not read the space's feed and log lately, so it does not know what stands.
    Unread,
    Now(State),
}

/// The device comes last: [`unread`] finds the rows of a sender by it.
fn heard_key(
    space: SpaceId,
    handle: SecretHandleId,
    (maker, device): (PrincipalId, DeviceId),
) -> Vec<u8> {
    [
        space.as_bytes().as_slice(),
        handle.as_bytes(),
        maker.as_bytes(),
        device.as_bytes(),
    ]
    .concat()
}
fn ended_key(space: SpaceId, handle: SecretHandleId) -> Vec<u8> {
    [space.as_bytes().as_slice(), handle.as_bytes()].concat()
}

/// This device came into the space, or founded it: no word of an earlier stay counts.
pub(crate) fn joined(tx: &Tx<'_>, space: SpaceId) -> Result<()> {
    tx.delete_prefix(RETRY, space.as_bytes())?;
    tx.delete_prefix(HEARD, space.as_bytes())?;
    tx.delete_prefix(END_HEARD, space.as_bytes())?;
    tx.delete(GIVEN, space.as_bytes())
}

/// Whether the word `body` says of any secret that it is over.
pub(crate) fn names_an_end(body: &[u8]) -> bool {
    rtk_codec::from_slice::<Word>(body).is_ok_and(|word| !word.state.ended.is_empty())
}

/// This device ends the secret `handle` of its principal's in `space`.
pub(crate) fn ended_here(ctx: &Ctx<'_>, space: SpaceId, handle: SecretHandleId) -> Result<()> {
    ctx.tx.put(ENDED_HERE, &ended_key(space, handle), &())
}

/// Whether the device that made `gift` gave its word lately that this generation stands.
pub(crate) fn vouched(ctx: &Ctx<'_>, gift: &SecretGift) -> Result<bool> {
    let heard: Option<(Generation, Timestamp)> = ctx.tx.get(
        HEARD,
        &heard_key(gift.space, gift.handle, (gift.creator, gift.device)),
    )?;
    Ok(heard.is_some_and(|(generation, at)| {
        generation == gift.generation
            && at <= ctx.now.saturating_add(crate::governance::CLOCK_SKEW)
            && ctx.now.saturating_since(at) <= SECRET_WORD_LASTS
    }))
}

/// Take in the word of `device`, delivered at `delivered`. It ends only what `sender` gave, and
/// vouches only for what that same device made.
pub(crate) fn receive(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    from: (PrincipalId, DeviceId),
    delivered: Timestamp,
    bytes: &[u8],
) -> Result<()> {
    let Word { at, state } = rtk_codec::from_slice(bytes)?;
    let ahead = at > delivered.saturating_add(crate::governance::CLOCK_SKEW);
    let at = (!ahead).then_some(at.min(delivered));
    let ended = state
        .ended
        .into_iter()
        .map(|(h, through)| (h, Claim::End(through)));
    let stands = state
        .stands
        .into_iter()
        .map(|(h, generation)| (h, Claim::Stands(generation, at)));
    for (handle, claim) in ended.chain(stands) {
        if crate::secret_proof::apart(ctx, |ctx| hear(ctx, space, from, handle, claim))?.is_none() {
            let entry = (space, from, handle, claim);
            let digest = rtk_proto::tagged_digest("ratatoskr.secret.word-retry", &entry)?;
            let renewal = u8::from(matches!(claim, Claim::Stands(..)));
            let key = [
                space.as_bytes().as_slice(),
                from.1.as_bytes(),
                &[renewal],
                &digest,
            ]
            .concat();
            ctx.tx.put(RETRY, &key, &entry)?;
        }
    }
    Ok(())
}

fn hear(
    ctx: &Ctx<'_>,
    space: SpaceId,
    (sender, device): (PrincipalId, DeviceId),
    handle: SecretHandleId,
    claim: Claim,
) -> Result<()> {
    let gifts = secret_standing::gifts(ctx, space, handle)?;
    let mut given = gifts.iter().filter(|row| row.gift.creator == sender);
    let key = heard_key(space, handle, (sender, device));
    match claim {
        Claim::End(through) => {
            if given.next().is_some() {
                secret_standing::revoked(ctx, space, handle, sender, through)?;
                ctx.tx.put(END_HEARD, &key, &through)?;
            }
        }
        Claim::Stands(generation, at) => {
            if !given.any(|row| row.gift.device == device) {
                return Ok(());
            }
            if let Some(before) = generation.0.checked_sub(1).filter(|before| *before > 0) {
                secret_standing::revoked(ctx, space, handle, sender, Some(Generation(before)))?;
            }
            if let Some(at) = at {
                // A bundle or a delayed renewal may be older than what is known.
                let known: Option<(Generation, Timestamp)> = ctx.tx.get(HEARD, &key)?;
                if known.is_none_or(|known| known < (generation, at)) {
                    ctx.tx.put(HEARD, &key, &(generation, at))?;
                }
            }
        }
    }
    Ok(())
}

/// What `header` announces came without content that can be read. If it is a control for everybody, as
/// a word is, it may have ended what its sender's last one vouched for: that one counts no more.
pub(crate) fn unread(ctx: &Ctx<'_>, header: &PublicHeader) -> Result<()> {
    if header.kind != Kind::Control || header.audience != Audience::ThreadSubscribers {
        return Ok(());
    }
    // A delayed renewal of this device must not restore the word the gap invalidated.
    let prefix = [
        header.space.as_bytes().as_slice(),
        header.sender_device.as_bytes(),
        &[1],
    ]
    .concat();
    ctx.tx.delete_prefix(RETRY, &prefix)?;
    let heard: Vec<(Vec<u8>, (Generation, Timestamp))> =
        ctx.tx.scan(HEARD, header.space.as_bytes())?;
    for (key, _) in heard {
        if key.ends_with(header.sender_device.as_bytes()) {
            ctx.tx.delete(HEARD, &key)?;
        }
    }
    Ok(())
}

/// What this device has to say of its principal's secrets in `space`: of each it made, and of each
/// it ended, that went to another device and that one may still hold.
fn state(ctx: &Ctx<'_>, space: SpaceId) -> Result<State> {
    let mut state = State::default();
    for (handle, given) in secret_standing::given_by(ctx, space, ctx.principal()?)? {
        let Some(newest) = given.last().map(|newest| newest.gift) else {
            continue;
        };
        let made_here = secret_standing::made_here(ctx, &newest)?;
        let held_elsewhere = given.iter().any(|given| {
            ctx.now < given.gift.expires
                && (given.onward || given.recipients.iter().any(|to| *to != given.gift.device))
        });
        if !held_elsewhere || !made_here && !ctx.tx.exists(ENDED_HERE, &ended_key(space, handle))? {
            continue;
        }
        let end = match secret_standing::end(ctx, &newest, &given) {
            Ok(end) => end,
            // Nothing is said of it. The ends of the others go out all the same.
            Err(error) => {
                rtk_env::log::note!(
                    Warn,
                    rtk_env::log::Step::Delivery,
                    "whether a given secret stands cannot be told",
                    space,
                    handle,
                    outcome = rtk_types::HasOutcome::outcome(&error)
                );
                continue;
            }
        };
        match end {
            Some(SecretEnd::Outside) => {}
            Some(SecretEnd::Revoked { .. }) => {
                state.ended.insert(handle, None);
            }
            Some(_) => {
                state.ended.insert(handle, Some(newest.generation));
            }
            // What this device gave before it came back into the space is over for its holders
            // already, by the roster they read.
            None if made_here
                && secret_standing::stayed(
                    ctx,
                    space,
                    (newest.creator, newest.device),
                    newest.after,
                )? =>
            {
                state.stands.insert(handle, newest.generation);
            }
            None => {}
        }
    }
    Ok(state)
}

fn due(ctx: &Ctx<'_>, record: &SpaceRecord) -> Result<Due> {
    let state = state(ctx, record.space)?;
    if state == State::default() {
        return Ok(Due::Nothing);
    }
    let last: Option<Last> = ctx.tx.get(GIVEN, record.space.as_bytes())?;
    if let Some(last) = &last
        && last.state == state
    {
        let entry = outbox::load(ctx.tx, last.sent)?.map(|entry| entry.state);
        if matches!(
            entry,
            Some(EntryState::Queued | EntryState::Prepared { .. })
        ) {
            return Ok(Due::Sent(last.sent));
        }
        // A time that has not come was this clock's while it ran ahead.
        let within = |from: Timestamp, long: DurationMs| {
            from <= ctx.clock && ctx.clock.saturating_since(from) < long
        };
        // Once nothing stands, it is repeated for as long as an earlier word may still count.
        let settled = state.stands.is_empty() && !within(last.since, SECRET_WORD_LASTS);
        if !matches!(entry, Some(EntryState::Failed(_))) && (within(last.at, RENEWED) || settled) {
            return Ok(Due::Nothing);
        }
    }
    let recent = secret_standing::read_lately(ctx, record)?;
    if state.stands.is_empty() || recent {
        return Ok(Due::Now(state));
    }
    // An end waits for nothing.
    let ends = State {
        stands: BTreeMap::new(),
        ended: state.ended,
    };
    let said = last.map(|last| last.state.ended).unwrap_or_default();
    Ok(if ends.ended == said {
        Due::Unread
    } else {
        Due::Now(ends)
    })
}

/// Give this device's word in `space` where it changed or is due. Returns the one that is on its
/// way, and whether it is new. A word the space's rules refuse now is tried again with the next.
pub(crate) fn give(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<Option<(OutboxId, bool)>> {
    let Some(record) = crate::space::find(ctx.tx, space)?.filter(SpaceRecord::is_operational)
    else {
        return Ok(None);
    };
    let state = match due(ctx, &record)? {
        Due::Nothing | Due::Unread => return Ok(None),
        Due::Sent(sent) => return Ok(Some((sent, false))),
        Due::Now(state) => state,
    };
    let at = ctx.clock;
    let since = ctx
        .tx
        .get::<Last>(GIVEN, space.as_bytes())?
        .filter(|last| last.state == state && last.since <= at)
        .map_or(at, |last| last.since);
    let word = Word { at, state };
    let compose = Compose::new(
        space,
        record.main_thread,
        Payload::Control(ControlPayload::Domain {
            name: CONTROL.into(),
            body: rtk_codec::to_vec(&word)?,
        }),
    );
    match crate::receive::verdict(outbox::queue(ctx, compose))? {
        Ok(sent) => {
            if !word.state.ended.is_empty() {
                outbox::go_first(ctx.tx, space)?;
            }
            let last = Last {
                at,
                since,
                state: word.state,
                sent,
            };
            ctx.tx.put(GIVEN, space.as_bytes(), &last)?;
            Ok(Some((sent, true)))
        }
        Err(outcome) => {
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Delivery,
                "the word on given secrets waits",
                space,
                outcome
            );
            Ok(None)
        }
    }
}

impl Endpoint {
    /// Keep this device's word on the secrets it gave, in every space it gave one in. A driver
    /// calls this periodically: without it, whoever uses one of them has to stop after a while.
    /// Returns the words that are on their way.
    pub async fn vouch_for_secrets(&self) -> Result<Vec<OutboxId>> {
        let given = self
            .run(|ctx| {
                ctx.recover_records(RETRY, |ctx, key| {
                    let (space, from, handle, claim) =
                        ctx.tx.require(RETRY, key, "delayed word")?;
                    hear(ctx, space, from, handle, claim)?;
                    ctx.tx.delete(RETRY, key)
                })?;
                let mut given = crate::secret_proof::keep(ctx)?
                    .into_iter()
                    .map(|id| (id, true))
                    .collect::<Vec<_>>();
                for space in secret_standing::spaces_given_in(ctx, ctx.principal()?)? {
                    given.extend(give(ctx, space)?);
                }
                Ok(given)
            })
            .await?;
        if given.iter().any(|(_, new)| *new) {
            self.notify();
        }
        Ok(given.into_iter().map(|(word, _)| word).collect())
    }

    /// Whether [`vouch_for_secrets`](Self::vouch_for_secrets) has something to say only once this
    /// device has read its spaces' feeds and logs again: it vouches for nothing it may have missed
    /// the end of.
    pub async fn vouching_waits(&self) -> Result<bool> {
        self.run(|ctx| {
            if crate::secret_proof::waits_for_read(ctx)? {
                return Ok(true);
            }
            for space in secret_standing::spaces_given_in(ctx, ctx.principal()?)? {
                if let Some(record) = crate::space::find(ctx.tx, space)?
                    && record.is_operational()
                    && matches!(due(ctx, &record)?, Due::Unread)
                {
                    return Ok(true);
                }
            }
            Ok(false)
        })
        .await
    }

    /// Whether the device that made `gift`, this one or another, said itself that the secret is over
    /// for good. Only then is it sure that it vouches for it no more, whatever the broker says.
    pub async fn secret_end_confirmed(&self, gift: SecretGift) -> Result<bool> {
        self.run(move |ctx| {
            let key = heard_key(gift.space, gift.handle, (gift.creator, gift.device));
            Ok(secret_standing::made_here(ctx, &gift)?
                || ctx.tx.get::<Option<Generation>>(END_HEARD, &key)? == Some(None))
        })
        .await
    }

    /// When the device that made `gift` said last that it stands, as far as this device heard.
    pub async fn secret_last_vouched(&self, gift: SecretGift) -> Result<Option<Timestamp>> {
        self.run(move |ctx| {
            let key = heard_key(gift.space, gift.handle, (gift.creator, gift.device));
            let heard: Option<(Generation, Timestamp)> = ctx.tx.get(HEARD, &key)?;
            Ok(heard.map(|(_, at)| at))
        })
        .await
    }
}
