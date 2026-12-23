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
    const GENESIS: ChainState = ChainState {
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

/// Start a device's chain at genesis unless it already has one (a re-added device continues).
pub(crate) fn start(tx: &Tx<'_>, space: SpaceId, device: DeviceId) -> Result<()> {
    if load(tx, space, device)?.is_none() {
        tx.put(
            kind::SENDER_CHAIN,
            &chain_key(space, device),
            &ChainState::GENESIS,
        )?;
    }
    Ok(())
}

/// Start chains from a checkpoint's heads.
pub(crate) fn start_from(tx: &Tx<'_>, space: SpaceId, heads: &[ChainHead]) -> Result<()> {
    for head in heads {
        tx.put(
            kind::SENDER_CHAIN,
            &chain_key(space, head.sender),
            &ChainState {
                position: head.position,
                link: head.link,
            },
        )?;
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

/// Take the next authenticated header of its sender at sequence `seq`. A broken link keeps the
/// two conflicting artifacts as evidence and contradicts the space; the chain then follows the
/// header it received.
pub(crate) fn append(ctx: &mut Ctx<'_>, seq: Seq, header: &SignedHeader) -> Result<()> {
    let statement = &header.statement;
    let key = chain_key(statement.space, statement.sender_device);
    let state =
        load(ctx.tx, statement.space, statement.sender_device)?.unwrap_or(ChainState::GENESIS);
    let position = state
        .position
        .checked_add(1)
        .ok_or_else(|| crate::store::corrupt("sender chain position"))?;
    if statement.prev_link != state.link {
        tracing::warn!(target: "rtk_sdk", "sender chain gap or fork; space contradicted");
        ctx.tx.put(
            kind::CHAIN_EVIDENCE,
            &seq_key(statement.space, seq),
            &(state, header.clone()),
        )?;
        crate::space::contradict_with(ctx, statement.space, "sender-chain-gap")?;
    }
    let next = ChainState {
        position,
        link: statement.prev_link.next(position, header)?,
    };
    crate::space_archive::sequenced(
        ctx.tx,
        statement.space,
        seq,
        statement.sender_device,
        position,
    )?;
    ctx.tx.put(kind::SENDER_CHAIN, &key, &next)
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
    let (epoch, authenticator) = crate::endpoint::with_mls(ctx, |p, v| {
        let group = rtk_mls::Group::from_space(space);
        let epoch = group.info(p, v)?.epoch;
        Ok((epoch, group.epoch_authenticator(p)?))
    })?;
    let epoch_authenticator: [u8; 32] = authenticator
        .get(..32)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(SdkError::Invalid("epoch authenticator"))?;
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
    start_from(ctx.tx, space, &statement.chain_heads)
}
