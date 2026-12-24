//! The word a creator keeps on the secrets it gave (PRD §7.11 "Revoke and burn", §3.9, §18.5): how
//! a holder learns that one is over although the space's broker keeps silent about it.
//!
//! The authority journal alone cannot show that. The broker signs what it says of it, and one that
//! leaves an entry out signs that nothing is missing. So the device that made a secret says in the
//! space itself which of its secrets stand and which are over: at once when that changes, and
//! again every [`RENEWED`] while one stands. A holder uses somebody else's secret only on a word
//! that names it and is no older than [`LASTS`].
//!
//! * **An entry left out of the journal** changes nothing: the word says the same end, sealed.
//! * **A word left out as well** breaks its sender's chain with the next message of that device
//!   (§8.6). The space is `contradicted` then, and uses wait.
//! * **Everything of that device left out** lets its last word run out. The age counts from the
//!   maker's own clock and never from later than the delivery, so holding a word back makes it older.
//!
//! A word states what is, not what changed. One that a crash kept back, or that a holder could not
//! read, is made good by the next.
//!
//! What it does not reach: an end that another device of the creator asked for, or a burn by
//! somebody else, that the broker hides from the maker too. The maker goes on vouching then, until
//! the secret expires. A person's own other devices apply the word and need none to go on using a
//! secret, or a lost device would take the person's own secrets with it.
use crate::endpoint::Ctx;
use crate::outbox::{self, EntryState};
use crate::secret_standing::{self, GivenSecret, SecretEnd, SecretGift};
use crate::store::Tx;
use crate::{Compose, Endpoint, OutboxId, Result};
use rtk_proto::{ControlPayload, Payload};
use rtk_types::{
    DeviceId, DurationMs, Generation, PrincipalId, SecretHandleId, SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub(crate) const CONTROL: &str = "rtk-sdk.secret-word/1";
/// How old a maker's word may be for a use of its secret: a computer that is off over a weekend
/// takes nothing from whoever uses the secret meanwhile.
const LASTS: DurationMs = DurationMs::from_days(3);
/// How often it is given again while a secret stands.
const RENEWED: DurationMs = DurationMs::from_hours(4);

/// The latest word on a secret by the device that made it: by space, handle and that device.
const HEARD: &str = "secret-word-heard";
/// The last word this device gave, by space.
const GIVEN: &str = "secret-word-given";
/// The secrets this device ended, whichever device of its principal made them.
const ENDED_HERE: &str = "secret-ended-here";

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
    state: State,
    sent: OutboxId,
}

fn heard_key(space: SpaceId, handle: SecretHandleId, device: DeviceId) -> Vec<u8> {
    [
        space.as_bytes().as_slice(),
        handle.as_bytes(),
        device.as_bytes(),
    ]
    .concat()
}
fn ended_key(space: SpaceId, handle: SecretHandleId) -> Vec<u8> {
    [space.as_bytes().as_slice(), handle.as_bytes()].concat()
}

/// This device came into the space, or founded it: no word of an earlier stay counts.
pub(crate) fn joined(tx: &Tx<'_>, space: SpaceId) -> Result<()> {
    tx.delete_prefix(HEARD, space.as_bytes())?;
    tx.delete(GIVEN, space.as_bytes())
}

/// This device ends the secret `handle` of its principal's in `space`.
pub(crate) fn ended_here(ctx: &Ctx<'_>, space: SpaceId, handle: SecretHandleId) -> Result<()> {
    ctx.tx.put(ENDED_HERE, &ended_key(space, handle), &())
}

/// Whether the device that made `gift` gave its word lately that this generation stands.
pub(crate) fn vouched(ctx: &Ctx<'_>, gift: &SecretGift) -> Result<bool> {
    let heard: Option<(Generation, Timestamp)> = ctx
        .tx
        .get(HEARD, &heard_key(gift.space, gift.handle, gift.device))?;
    Ok(heard.is_some_and(|(generation, at)| {
        generation == gift.generation
            && at <= ctx.now.saturating_add(crate::governance::CLOCK_SKEW)
            && ctx.now.saturating_since(at) <= LASTS
    }))
}

/// Take in the word of `device`, delivered at `delivered`. It ends only what `sender` gave, and
/// vouches only for what that same device made.
pub(crate) fn receive(
    ctx: &Ctx<'_>,
    space: SpaceId,
    (sender, device): (PrincipalId, DeviceId),
    delivered: Timestamp,
    bytes: &[u8],
) -> Result<()> {
    let Word { at, state } = rtk_codec::from_slice(bytes)?;
    let at = at.min(delivered);
    let given = secret_standing::given_by(ctx, space, sender)?;
    for (handle, through) in state.ended {
        if given.contains_key(&handle) {
            secret_standing::revoked(ctx, space, handle, sender, through)?;
        }
    }
    for (handle, generation) in state.stands {
        let made = |given: &GivenSecret| given.gift.device == device;
        if !given.get(&handle).is_some_and(|all| all.iter().any(made)) {
            continue;
        }
        if let Some(before) = generation.0.checked_sub(1).filter(|before| *before > 0) {
            secret_standing::revoked(ctx, space, handle, sender, Some(Generation(before)))?;
        }
        // One read from a bundle may be older than what is known.
        let key = heard_key(space, handle, device);
        let known: Option<(Generation, Timestamp)> = ctx.tx.get(HEARD, &key)?;
        if known.is_none_or(|known| known < (generation, at)) {
            ctx.tx.put(HEARD, &key, &(generation, at))?;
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
        let made_here = newest.device == ctx.inner.device;
        let held_elsewhere = given.iter().any(|given| {
            ctx.now < given.gift.expires
                && given.recipients.iter().any(|to| *to != given.gift.device)
        });
        if !held_elsewhere || !made_here && !ctx.tx.exists(ENDED_HERE, &ended_key(space, handle))? {
            continue;
        }
        match secret_standing::end(ctx, &newest, &given)? {
            Some(SecretEnd::Outside) => {}
            Some(SecretEnd::Revoked { .. }) => {
                state.ended.insert(handle, None);
            }
            Some(_) => {
                state.ended.insert(handle, Some(newest.generation));
            }
            // What this device gave before it came back into the space is over for its holders.
            None if made_here
                && secret_standing::stayed(ctx, space, newest.device, newest.after)? =>
            {
                state.stands.insert(handle, newest.generation);
            }
            None if made_here => {
                state.ended.insert(handle, Some(newest.generation));
            }
            None => {}
        }
    }
    Ok(state)
}

/// Give this device's word in `space` where it changed or is due. Returns the one that is on its
/// way. A word the space's rules refuse now is tried again with the next.
pub(crate) fn give(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<Option<OutboxId>> {
    let Some(record) = crate::space::find(ctx.tx, space)?.filter(|record| record.is_operational())
    else {
        return Ok(None);
    };
    let state = state(ctx, space)?;
    if state == State::default() {
        ctx.tx.delete(GIVEN, space.as_bytes())?;
        return Ok(None);
    }
    if let Some(last) = ctx.tx.get::<Last>(GIVEN, space.as_bytes())?
        && last.state == state
    {
        let entry = outbox::load(ctx.tx, last.sent)?.map(|entry| entry.state);
        if matches!(
            entry,
            Some(EntryState::Queued | EntryState::Prepared { .. })
        ) {
            return Ok(Some(last.sent));
        }
        // A time that has not come was this clock's while it ran ahead.
        let recent = last.at <= ctx.clock && ctx.clock.saturating_since(last.at) < RENEWED;
        if !matches!(entry, Some(EntryState::Failed(_))) && (recent || state.stands.is_empty()) {
            return Ok(None);
        }
    }
    let word = Word {
        at: ctx.clock,
        state,
    };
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
            let Word { at, state } = word;
            ctx.tx
                .put(GIVEN, space.as_bytes(), &Last { at, state, sent })?;
            Ok(Some(sent))
        }
        Err(outcome) => {
            tracing::warn!(target: "rtk_sdk", outcome = %outcome, "the word on given secrets waits");
            Ok(None)
        }
    }
}

impl Endpoint {
    /// Keep this device's word on the secrets it gave, in every space it gave one in. A driver
    /// calls this periodically: without it, whoever uses one of them has to stop after a while.
    /// Returns the words that are on their way.
    pub async fn vouch_for_secrets(&self) -> Result<Vec<OutboxId>> {
        let sent = self
            .run(|ctx| {
                let mut sent = Vec::new();
                for space in secret_standing::spaces_given_in(ctx, ctx.principal()?)? {
                    sent.extend(give(ctx, space)?);
                }
                Ok(sent)
            })
            .await?;
        if !sent.is_empty() {
            self.notify();
        }
        Ok(sent)
    }
}
