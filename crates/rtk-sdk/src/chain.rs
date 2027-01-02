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

use rtk_broker::wire::qualified_device;
use rtk_proto::{ChainHead, ChainLink, Checkpoint, SignedHeader};
use rtk_types::{DeviceId, Outcome, PrincipalId, Seq, SpaceId};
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

/// Where a space keeps what it knows of one member's device ([`slot`]).
pub(crate) fn member_key(
    tx: &Tx<'_>,
    space: SpaceId,
    principal: PrincipalId,
    device: DeviceId,
) -> Result<Vec<u8>> {
    Ok(chain_key(space, slot(tx, space, principal, device)?))
}

// A signed header names the device number. The MLS leaf and device
// signature establish which principal's independent chain it advances.
const FIRST: &str = "chain-first-principal";
/// Under the slots of everybody who came in under a number after its first holder.
const LATER: &str = "chain-later-principal";

pub(crate) fn slot(
    tx: &Tx<'_>,
    space: SpaceId,
    principal: PrincipalId,
    device: DeviceId,
) -> Result<DeviceId> {
    Ok(
        match tx.get::<PrincipalId>(FIRST, &chain_key(space, device))? {
            Some(first) if first != principal => qualified_device(principal, device),
            Some(_) => device,
            None => {
                let own = qualified_device(principal, device);
                if tx.exists(LATER, &chain_key(space, own))? {
                    own
                } else {
                    device
                }
            }
        },
    )
}

/// The place of `member` in the space.
pub(crate) fn slot_of(
    tx: &Tx<'_>,
    space: SpaceId,
    member: &rtk_proto::DeviceCertificate,
) -> Result<DeviceId> {
    slot(tx, space, member.principal, member.device)
}

/// `roster` with each member's place where the device number was, for a comparison with what is filed
/// by place. These certificates verify nothing.
pub(crate) fn placed(
    tx: &Tx<'_>,
    space: SpaceId,
    roster: &[rtk_proto::DeviceCertificate],
) -> Result<Vec<rtk_proto::DeviceCertificate>> {
    roster
        .iter()
        .map(|member| {
            Ok(rtk_proto::DeviceCertificate {
                device: slot_of(tx, space, member)?,
                ..member.clone()
            })
        })
        .collect()
}

/// This device's own place in the space.
pub(crate) fn own_slot(ctx: &Ctx<'_>, space: SpaceId) -> Result<DeviceId> {
    slot(ctx.tx, space, ctx.principal()?, ctx.inner.device)
}

/// The chains that are not filed under the sender's device number, for whoever joins.
fn later_holders(tx: &Tx<'_>, space: SpaceId) -> Result<Vec<DeviceId>> {
    let mut slots = Vec::new();
    for (key, ()) in tx.scan::<()>(LATER, space.as_bytes())? {
        let slot: [u8; 16] =
            crate::store::exact(key.get(16..32).unwrap_or_default(), "later device holder")?;
        slots.push(DeviceId::from_bytes(slot));
    }
    Ok(slots)
}

/// What the committer's checkpoint says of them, before this device files anybody's chain.
pub(crate) fn learn_later(tx: &Tx<'_>, space: SpaceId, checkpoint: &Checkpoint) -> Result<()> {
    for slot in &checkpoint.later_holders {
        tx.put(LATER, &chain_key(space, *slot), &())?;
    }
    Ok(())
}

/// Since when a member device has its present key, as far as this device saw.
const KEY_SINCE: &str = "member-key-since";

/// Since when the device at `slot` is here with `key`. `None` if it has another one, or none.
pub(crate) fn key_since(
    tx: &Tx<'_>,
    space: SpaceId,
    slot: DeviceId,
    key: &rtk_crypto::VerifyingKey,
) -> Result<Option<Seq>> {
    Ok(tx
        .get::<(rtk_crypto::VerifyingKey, Seq)>(KEY_SINCE, &chain_key(space, slot))?
        .filter(|(held, _)| held == key)
        .map(|(_, since)| since))
}

/// `at` is the position that showed them like this, or the beginning for whoever was there before.
/// The first holder retains the pre-existing chain through departures,
/// readmissions and rotations. A Welcome supplies the same ordered leaves.
pub(crate) fn remember(
    tx: &Tx<'_>,
    space: SpaceId,
    members: &[rtk_proto::DeviceCertificate],
    at: Seq,
) -> Result<()> {
    for member in members {
        let key = chain_key(space, member.device);
        let slot = slot(tx, space, member.principal, member.device)?;
        let place = chain_key(space, slot);
        if tx
            .get::<(rtk_crypto::VerifyingKey, Seq)>(KEY_SINCE, &place)?
            .is_none_or(|(held, _)| held != member.device_key)
        {
            tx.put(KEY_SINCE, &place, &(member.device_key, at))?;
        }
        if slot != member.device {
            tx.put(LATER, &chain_key(space, slot), &())?;
        } else if !tx.exists(FIRST, &key)? {
            tx.put(FIRST, &key, &member.principal)?;
        }
    }
    Ok(())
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

/// Recent positions can be answered without walking authenticated headers.
const REMEMBERED: u64 = 256;
/// What each recent item changed in a space's chains: the sender's head before it.
const STEP: &str = "sender-chain-step";
/// The position a space's chains start at here, where that is not the beginning.
const START: &str = "sender-chain-start";
const ADMISSION: &str = "sender-chain-admission";

/// The checkpoint whose signer and MLS authenticator were checked while
/// accepting this stay's Welcome. No pre-admission messages are disclosed.
pub(crate) fn admission(
    tx: &Tx<'_>,
    space: SpaceId,
) -> Result<Option<rtk_broker::succession::fresh::Admission>> {
    tx.get(ADMISSION, space.as_bytes())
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

/// The position this device's chains of `space` start at: it holds what came after.
pub(crate) fn began_at(tx: &Tx<'_>, space: SpaceId) -> Result<Seq> {
    Ok(tx.get(START, space.as_bytes())?.unwrap_or(Seq(0)))
}

/// The chain heads of a space after everything up to `position` and nothing later, or `None` when
/// this device was not there or no longer remembers.
pub(crate) fn heads_at(
    tx: &Tx<'_>,
    space: SpaceId,
    position: Seq,
) -> Result<Option<Vec<ChainHead>>> {
    let cursor = crate::space::load(tx, space)?.cursor;
    let start = began_at(tx, space)?;
    if position > cursor || position < start {
        return Ok(None);
    }
    let mut now: std::collections::BTreeMap<DeviceId, ChainHead> = heads(tx, space)?
        .into_iter()
        .map(|head| (head.sender, head))
        .collect();
    if cursor.0 - position.0 >= REMEMBERED {
        // The rolling cache is an optimization. For an older checkpoint,
        // walk the intact local journal backwards. Each authenticated
        // header names its predecessor. Verify the link against the known
        // successor before moving back. Broker notices advance no chain.
        for n in (position.0 + 1..=cursor.0).rev() {
            let seq = Seq(n);
            let Some(at) = crate::receive::shown(tx, space, seq)? else {
                return Ok(None);
            };
            let Some((sender, index)) = crate::space_archive::sender_position(tx, space, seq)?
            else {
                let Some(notice) = tx.get::<rtk_broker::wire::NoticeDeliver>(
                    crate::native_broker::NOTICE,
                    &seq_key(space, seq),
                )?
                else {
                    return Ok(None);
                };
                if notice.annotation != at {
                    return Ok(None);
                }
                continue;
            };
            let (Some(row), Some(next)) = (
                crate::receive::message(tx, space, seq)?,
                now.get_mut(&sender),
            ) else {
                return Ok(None);
            };
            let header = &row.header;
            let previous = header.statement.prev_link;
            if index == 0
                || next.position != index
                || slot(tx, space, row.sender, header.statement.sender_device)? != sender
                || header.statement.space != space
                || at.statement.space != space
                || at.statement.seq != seq
                || header.digest()? != at.statement.header_digest
                || previous.next(index, header)? != next.link
            {
                return Ok(None);
            }
            if index == 1 {
                if previous != ChainLink::GENESIS {
                    return Ok(None);
                }
                now.remove(&sender);
            } else {
                next.position = index - 1;
                next.link = previous;
            }
        }
        return Ok(Some(now.into_values().collect()));
    }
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
    let authenticator = crate::endpoint::with_space_mls(ctx, space, |p, _| {
        Ok(rtk_mls::Group::from_space(space).epoch_authenticator(p)?)
    })?;
    authenticator
        .get(..32)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(SdkError::Invalid("epoch authenticator"))
}

/// Take the next authenticated header of its sender at sequence `seq`. A broken link keeps the
/// two conflicting artifacts as evidence and contradicts the space; the chain then follows the
/// header it received.
pub(crate) fn append(
    ctx: &mut Ctx<'_>,
    seq: Seq,
    header: &SignedHeader,
    principal: PrincipalId,
) -> Result<()> {
    let statement = &header.statement;
    let sender = slot(ctx.tx, statement.space, principal, statement.sender_device)?;
    let key = chain_key(statement.space, sender);
    let state = load(ctx.tx, statement.space, sender)?.unwrap_or(ChainState::GENESIS);
    let position = state
        .position
        .checked_add(1)
        .ok_or_else(|| crate::store::corrupt("sender chain position"))?;
    if statement.prev_link != state.link {
        rtk_env::log::note!(
            Refused,
            rtk_env::log::Step::Journal,
            "sender chain gap or fork",
            space = statement.space,
            seq,
            principal,
            device = statement.sender_device
        );
        ctx.tx.put(
            kind::CHAIN_EVIDENCE,
            &seq_key(statement.space, seq),
            &(state, header.clone()),
        )?;
        crate::contradiction::concerns(ctx, statement.space, principal)?;
        crate::space::contradict_with(ctx, statement.space, "sender-chain-gap")?;
    }
    let next = ChainState {
        position,
        link: statement.prev_link.next(position, header)?,
    };
    ctx.tx
        .put(STEP, &seq_key(statement.space, seq), &(sender, state))?;
    if let Some(old) = seq.0.checked_sub(REMEMBERED) {
        ctx.tx.delete(STEP, &seq_key(statement.space, Seq(old)))?;
    }
    crate::space_archive::sequenced(ctx.tx, statement.space, seq, sender, position)?;
    ctx.tx.put(kind::SENDER_CHAIN, &key, &next)
}

/// The authenticated Add at the start of this stay survives later epochs (§4.6, §7.7).
pub(crate) fn readmission(
    ctx: &Ctx<'_>,
    space: SpaceId,
) -> Result<Option<Box<rtk_proto::SignedAnnotation>>> {
    let joined = crate::space::load(ctx.tx, space)?.joined_at;
    Ok(crate::receive::shown(ctx.tx, space, joined)?
        .filter(|item| item.statement.readmitted == Some(ctx.inner.device))
        .map(Box::new))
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
    let epoch = crate::endpoint::with_space_mls(ctx, space, |p, v| {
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
            readmission: readmission(ctx, space)?,
            burns: None,
            later_holders: later_holders(ctx.tx, space)?,
        },
        ctx.inner.keys().signing(),
    )?)
}

/// The joiner's check of a Welcome's checkpoint: signed by the inviting device, for this space
/// and the commit's position, at the epoch joined, with the group's own epoch authenticator.
pub(crate) fn accept_checkpoint(
    ctx: &mut Ctx<'_>,
    checkpoint: &rtk_proto::Signed<Checkpoint>,
    header: &SignedHeader,
    inviter_key: &rtk_crypto::VerifyingKey,
    space: SpaceId,
    position: Seq,
) -> Result<()> {
    let statement = checkpoint.verify(inviter_key)?;
    let (epoch, authenticator) = crate::endpoint::with_space_mls(ctx, space, |p, v| {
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
    ctx.tx.put(
        ADMISSION,
        space.as_bytes(),
        &rtk_broker::succession::fresh::Admission {
            checkpoint: checkpoint.clone(),
            header: header.clone(),
        },
    )?;
    start_from(ctx.tx, space, &statement.chain_heads)
}
