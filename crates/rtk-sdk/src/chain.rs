//! Sender chains at the receiving endpoint (§8.6, §9.1): one chain per sending device per
//! space, `L_n = H(L_{n−1} ‖ n ‖ signed_header_n)`, verified for every authenticated header this
//! endpoint takes in sequence order (delivered, header-only, or from a bundle). A header whose
//! `prev_link` is not the chain's current link means an earlier message of that sender was
//! suppressed, reordered or forked: the evidence is kept and the space is `contradicted`
//! (§7.7). The link commits to signed headers only, never to plaintext.
//!
//! Where a chain starts: at genesis for a device whose first message in the space this endpoint
//! sees from the start (the space's creator, a device added by a commit this endpoint
//! processed); from the committer-signed checkpoint carried in a Welcome for devices that sent
//! before this endpoint joined.
//!
//! An honest sender may sign two messages for one place: it takes one the broker never answered for
//! out of its chain, and the broker puts that one in order after all. Nothing is missing then, and
//! nobody is at fault. A header that joins on to an earlier link of its sender therefore stands
//! beside the chain; the chain goes on with whichever side is longer.

use rtk_proto::{ChainHead, ChainLink, Checkpoint, SignedHeader};
use rtk_types::{DeviceId, Outcome, Seq, SpaceId};
use serde::{Deserialize, Serialize};

use crate::endpoint::Ctx;
use crate::error::{Result, SdkError};
use crate::store::{Tx, kind, seq_key};

/// One sender's chain head in one space.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ChainState {
    pub position: u64,
    pub link: ChainLink,
}

impl ChainState {
    pub(crate) const GENESIS: ChainState = ChainState {
        position: 0,
        link: ChainLink::GENESIS,
    };
}

fn chain_key(space: SpaceId, device: DeviceId) -> Vec<u8> {
    let mut key = space.as_bytes().to_vec();
    key.extend_from_slice(device.as_bytes());
    key
}

pub(crate) fn load(tx: &Tx<'_>, space: SpaceId, device: DeviceId) -> Result<Option<ChainState>> {
    tx.get(kind::SENDER_CHAIN, &chain_key(space, device))
}

/// Every link of a sender this device has seen, by `space ‖ device ‖ link`.
const LINK: &str = "sender-chain-link";
#[derive(Clone, Copy, Serialize, Deserialize)]
struct Known {
    position: u64,
    /// Whether it stands beside the chain.
    beside: bool,
}
fn link_key(space: SpaceId, device: DeviceId, link: &ChainLink) -> Vec<u8> {
    let mut key = chain_key(space, device);
    key.extend_from_slice(&link.0);
    key
}
fn known(tx: &Tx<'_>, space: SpaceId, device: DeviceId, link: &ChainLink) -> Result<Option<Known>> {
    tx.get(LINK, &link_key(space, device, link))
}
fn know(
    tx: &Tx<'_>,
    space: SpaceId,
    device: DeviceId,
    state: &ChainState,
    beside: bool,
) -> Result<()> {
    tx.put(
        LINK,
        &link_key(space, device, &state.link),
        &Known {
            position: state.position,
            beside,
        },
    )
}

/// Start a device's chain at genesis unless it already has one (a re-added device continues).
pub(crate) fn start(tx: &Tx<'_>, space: SpaceId, device: DeviceId) -> Result<()> {
    if load(tx, space, device)?.is_none() {
        know(tx, space, device, &ChainState::GENESIS, false)?;
        tx.put(
            kind::SENDER_CHAIN,
            &chain_key(space, device),
            &ChainState::GENESIS,
        )?;
    }
    Ok(())
}

/// How far back a device can still say what its sender chains were.
const REMEMBERED: u64 = 256;
/// What each recent item changed in a space's chains: the sender's head before it.
const STEP: &str = "sender-chain-step";
/// The position a space's chains start at here, where that is not the beginning.
const START: &str = "sender-chain-start";

/// Start chains from a checkpoint's heads.
pub(crate) fn start_from(tx: &Tx<'_>, space: SpaceId, heads: &[ChainHead]) -> Result<()> {
    for head in heads {
        let state = ChainState {
            position: head.position,
            link: head.link,
        };
        know(tx, space, head.sender, &state, false)?;
        tx.put(kind::SENDER_CHAIN, &chain_key(space, head.sender), &state)?;
    }
    Ok(())
}

/// Every known chain head of a space, for a checkpoint.
pub(crate) fn heads(tx: &Tx<'_>, space: SpaceId) -> Result<Vec<ChainHead>> {
    let all: Vec<(Vec<u8>, ChainState)> = tx.scan(kind::SENDER_CHAIN, space.as_bytes())?;
    let mut heads = Vec::new();
    for (key, state) in all {
        let device: [u8; 16] =
            crate::store::exact(key.get(16..32).unwrap_or_default(), "sender chain key")?;
        if state.position > 0 {
            heads.push(ChainHead {
                sender: DeviceId::from_bytes(device),
                position: state.position,
                link: state.link,
            });
        }
    }
    heads.sort_by_key(|head| head.sender);
    Ok(heads)
}

/// The chain heads of a space after everything up to `position` and nothing later, or `None` when
/// this device was not there or no longer remembers.
pub(crate) fn heads_at(
    tx: &Tx<'_>,
    space: SpaceId,
    position: Seq,
) -> Result<Option<Vec<ChainHead>>> {
    let cursor = crate::space::load(tx, space)?.cursor;
    let start = tx.get::<Seq>(START, space.as_bytes())?.unwrap_or(Seq(0));
    if position > cursor || position < start || cursor.0.saturating_sub(position.0) >= REMEMBERED {
        return Ok(None);
    }
    let mut now: std::collections::BTreeMap<DeviceId, ChainHead> = heads(tx, space)?
        .into_iter()
        .map(|head| (head.sender, head))
        .collect();
    let later = tx.scan_after::<(DeviceId, ChainState)>(
        STEP,
        space.as_bytes(),
        Some(&seq_key(space, position)),
        usize::MAX,
    )?;
    for (_, (sender, before)) in later.into_iter().rev() {
        if before.position == 0 {
            now.remove(&sender);
        } else {
            now.insert(
                sender,
                ChainHead {
                    sender,
                    position: before.position,
                    link: before.link,
                },
            );
        }
    }
    Ok(Some(now.into_values().collect()))
}

/// The authenticator of the group's current epoch.
pub(crate) fn authenticator(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<[u8; 32]> {
    let authenticator = crate::endpoint::with_mls(ctx, |p, _| {
        Ok(rtk_mls::Group::from_space(space).epoch_authenticator(p)?)
    })?;
    authenticator
        .get(..32)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(SdkError::Invalid("epoch authenticator"))
}

/// How an authenticated header joins on to its sender's chain, with where it stands itself.
enum Joins {
    /// It is the next one.
    Next(ChainState),
    /// It joins on to an earlier link.
    Beside(ChainState),
    /// It joins on to nothing this device has seen, or it was here before.
    Not(ChainState),
}

fn joins(tx: &Tx<'_>, state: &ChainState, header: &SignedHeader) -> Result<Joins> {
    let statement = &header.statement;
    let (space, sender) = (statement.space, statement.sender_device);
    let after = |position: u64| -> Result<ChainState> {
        let position = position
            .checked_add(1)
            .ok_or_else(|| crate::store::corrupt("sender chain position"))?;
        Ok(ChainState {
            position,
            link: statement.prev_link.next(position, header)?,
        })
    };
    if statement.prev_link == state.link {
        return after(state.position).map(Joins::Next);
    }
    if let Some(earlier) = known(tx, space, sender, &statement.prev_link)? {
        let stands = after(earlier.position)?;
        // One left out is alone beside the chain. A second one there that does not make that side
        // the longer one comes from a sender that goes on in two ways, as a copied device does.
        if (!earlier.beside || stands.position > state.position)
            && known(tx, space, sender, &stands.link)?.is_none()
        {
            return Ok(Joins::Beside(stands));
        }
    }
    after(state.position).map(Joins::Not)
}

/// Where its sender's chain stands once `header` is taken.
pub(crate) fn after(tx: &Tx<'_>, header: &SignedHeader) -> Result<ChainState> {
    let statement = &header.statement;
    let state = load(tx, statement.space, statement.sender_device)?.unwrap_or(ChainState::GENESIS);
    Ok(match joins(tx, &state, header)? {
        Joins::Beside(stands) if stands.position <= state.position => state,
        Joins::Next(stands) | Joins::Beside(stands) | Joins::Not(stands) => stands,
    })
}

/// Take the next authenticated header of its sender at sequence `seq`. One that joins on to nothing
/// keeps the two conflicting artifacts as evidence and contradicts the space; the chain then follows
/// the header it received. With `outdated`, the item was sealed for an epoch that was over, which
/// the broker has to refuse: what this device cannot place then was signed before it joined, and
/// says nothing about the chain. Had it been the next one, the one after it shows the gap.
pub(crate) fn append(
    ctx: &mut Ctx<'_>,
    seq: Seq,
    header: &SignedHeader,
    outdated: bool,
) -> Result<()> {
    let statement = &header.statement;
    let (space, sender) = (statement.space, statement.sender_device);
    let state = load(ctx.tx, space, sender)?.unwrap_or(ChainState::GENESIS);
    let (stands, beside) = match joins(ctx.tx, &state, header)? {
        Joins::Next(stands) => (stands, false),
        Joins::Beside(stands) => {
            tracing::info!(target: "rtk_sdk", "a message its sender had left out was sequenced after all");
            (stands, true)
        }
        Joins::Not(_)
            if outdated && known(ctx.tx, space, sender, &statement.prev_link)?.is_none() =>
        {
            return Ok(());
        }
        Joins::Not(stands) => {
            tracing::warn!(target: "rtk_sdk", "sender chain gap or fork; space contradicted");
            ctx.tx.put(
                kind::CHAIN_EVIDENCE,
                &seq_key(space, seq),
                &(state, header.clone()),
            )?;
            if let Some(principal) = crate::facts::principal_of(ctx.tx, sender)? {
                crate::contradiction::concerns(ctx, space, principal)?;
            }
            crate::space::contradict_with(ctx, space, "sender-chain-gap")?;
            (stands, false)
        }
    };
    let next = after(ctx.tx, header)?;
    let leads = next.link == stands.link;
    know(ctx.tx, space, sender, &stands, !leads)?;
    if beside && leads {
        // The side it stands on is the chain from here on.
        let before = ChainState {
            position: stands.position - 1,
            link: statement.prev_link,
        };
        know(ctx.tx, space, sender, &before, false)?;
    }
    ctx.tx.put(STEP, &seq_key(space, seq), &(sender, state))?;
    if let Some(old) = seq.0.checked_sub(REMEMBERED) {
        ctx.tx.delete(STEP, &seq_key(space, Seq(old)))?;
    }
    crate::space_archive::sequenced(ctx.tx, space, seq, sender, stands.position)?;
    ctx.tx
        .put(kind::SENDER_CHAIN, &chain_key(space, sender), &next)?;
    if beside && sender == ctx.inner.device {
        crate::outbox::follow_members(ctx, space, header, next)?;
    }
    Ok(())
}

/// The checkpoint a committer signs into a Welcome: every sender chain head of the space at the
/// commit's position and the epoch the commit produced (§9.1).
pub(crate) fn checkpoint(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    position: Seq,
    own: ChainHead,
) -> Result<rtk_proto::Signed<Checkpoint>> {
    let mut heads: Vec<ChainHead> = heads(ctx.tx, space)?
        .into_iter()
        .filter(|head| head.sender != own.sender)
        .collect();
    if own.position > 0 {
        heads.push(own);
    }
    heads.sort_by_key(|head| head.sender);
    let epoch = crate::endpoint::with_mls(ctx, |p, v| {
        Ok(rtk_mls::Group::from_space(space).info(p, v)?.epoch)
    })?;
    let epoch_authenticator = authenticator(ctx, space)?;
    Ok(rtk_proto::Signed::sign(
        Checkpoint {
            space,
            position,
            chain_heads: heads,
            epoch,
            epoch_authenticator,
            signer: ctx.inner.device,
        },
        ctx.inner.keys().signing(),
    )?)
}

/// The joiner's check of a Welcome's checkpoint: signed by the inviting device, for this space
/// and the commit's position, at the epoch joined, with the group's own epoch authenticator.
pub(crate) fn accept_checkpoint(
    ctx: &mut Ctx<'_>,
    checkpoint: &rtk_proto::Signed<Checkpoint>,
    inviter_key: &rtk_crypto::VerifyingKey,
    space: SpaceId,
    position: Seq,
) -> Result<()> {
    let statement = checkpoint.verify(inviter_key)?;
    let (epoch, authenticator) = crate::endpoint::with_mls(ctx, |p, v| {
        let group = rtk_mls::Group::from_space(space);
        Ok((group.info(p, v)?.epoch, group.epoch_authenticator(p)?))
    })?;
    let ordered = statement
        .chain_heads
        .windows(2)
        .all(|pair| pair[0].sender < pair[1].sender);
    if statement.space != space
        || statement.position != position
        || statement.epoch != epoch
        || authenticator.get(..32) != Some(&statement.epoch_authenticator[..])
        || !ordered
    {
        return Err(SdkError::Outcome(Outcome::HeaderMismatch));
    }
    // Nothing of an earlier stay in the space joins on to these heads.
    ctx.tx.delete_prefix(STEP, space.as_bytes())?;
    ctx.tx.put(START, space.as_bytes(), &position)?;
    start_from(ctx.tx, space, &statement.chain_heads)
}
