//! Messages that this device cannot judge yet, because it lacks something that others have seen: a
//! change of the space's rules that a quote was written under (PRD §6.7 rule 8, §8.3), or the
//! device whose signature a shared copy brings along (§7.3). A refusal would be final and wrong. The
//! message waits, shown as withheld, and is judged like any other once this device knows more.
//!
//! What waits goes with whatever ends the message, and a quote that its target takes along ends the
//! wait of its reply.
use rtk_env::log::{Step, note};
use rtk_types::{DeviceId, HasOutcome, MessageRef, Outcome};
use serde::{Deserialize, Serialize};

use crate::endpoint::Ctx;
use crate::receive::{self, MessageRecord, MessageStatus};
use crate::store::{Tx, kind, seq_key};
use crate::{InboxState, Result};

const SET_ASIDE: &str = "set-aside";

/// What this device has to learn first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Awaits {
    /// The changes of the space that it missed.
    Changes,
    /// Whose this device is.
    Device(DeviceId),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Waiting {
    message: MessageRef,
    awaits: Awaits,
    bundle: Option<InboxState>,
}

pub(crate) fn put(
    ctx: &Ctx<'_>,
    message: MessageRef,
    awaits: Awaits,
    bundle: Option<InboxState>,
    plaintext: &[u8],
) -> Result<()> {
    note!(
        Info,
        Step::Message,
        "a message waits until this device knows more",
        space = message.space,
        seq = message.seq,
        author_device_unknown = matches!(awaits, Awaits::Device(_))
    );
    let waiting = Waiting {
        message,
        awaits,
        bundle,
    };
    let key = seq_key(message.space, message.seq);
    ctx.tx
        .put_with_secret(SET_ASIDE, &key, &waiting, Some(plaintext))
}

/// The message ends, or is judged.
pub(crate) fn forget(tx: &Tx<'_>, message: MessageRef) -> Result<()> {
    tx.delete(SET_ASIDE, &seq_key(message.space, message.seq))
}

/// The message that `reply` quotes burned. What waits here holds the quote and is signed as a whole,
/// so it goes, and the reply stays refused.
pub(crate) fn quote_burned(tx: &Tx<'_>, reply: MessageRef) -> Result<()> {
    let key = seq_key(reply.space, reply.seq);
    if !tx.exists(SET_ASIDE, &key)? {
        return Ok(());
    }
    forget(tx, reply)?;
    if let Some(mut held) = tx.get::<MessageRecord>(kind::MESSAGE, &key)? {
        held.status = MessageStatus::Denied(Outcome::TargetBurned);
        held.refused_at = Some(3);
        held.erase_frame();
        tx.put(kind::MESSAGE, &key, &held)?;
        receive::queue_denial(tx, reply, Outcome::TargetBurned)?;
    }
    Ok(())
}

/// Judge what waited for something this device knows by now. A driver calls this periodically.
pub(crate) fn settle(ctx: &mut Ctx<'_>) -> Result<()> {
    for (key, waiting) in ctx.tx.scan::<Waiting>(SET_ASIDE, &[])? {
        let message = waiting.message;
        let known = match waiting.awaits {
            Awaits::Changes => !crate::missed::any(ctx.tx, message.space)?,
            Awaits::Device(device) => crate::facts::principal_of(ctx.tx, device)?.is_some(),
        };
        if !known {
            continue;
        }
        let held = receive::held(ctx.tx, message)?;
        // A space this device is out of, or that stopped, judges nothing.
        if !crate::space::find(ctx.tx, message.space)?.is_some_and(|record| record.is_followed()) {
            continue;
        }
        let Some(plaintext) = ctx.tx.get_secret(SET_ASIDE, &key)? else {
            forget(ctx.tx, message)?;
            continue;
        };
        forget(ctx.tx, message)?;
        ctx.tx.raw().execute_batch("SAVEPOINT set_aside")?;
        let judged = receive::judge_withheld(ctx, held, &plaintext, waiting.bundle.clone());
        match receive::verdict(judged) {
            Ok(Ok(())) => note!(
                Info,
                Step::Message,
                "a message that waited was judged",
                space = message.space,
                seq = message.seq
            ),
            // One that still cannot be judged holds up no other.
            Ok(Err(outcome)) => {
                ctx.tx.raw().execute_batch("ROLLBACK TO set_aside")?;
                ctx.tx
                    .put_with_secret(SET_ASIDE, &key, &waiting, Some(&plaintext))?;
                note!(
                    Debug,
                    Step::Message,
                    "a message waits on",
                    space = message.space,
                    seq = message.seq,
                    outcome = outcome.outcome()
                );
            }
            Err(error) => return Err(error),
        }
        ctx.tx.raw().execute_batch("RELEASE set_aside")?;
    }
    Ok(())
}
