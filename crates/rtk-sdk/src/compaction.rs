//! Reduce what a burned message leaves to its place and its link in the sender's chain, in a space
//! that chose `compact-tombstones` (PRD §8.6). It takes a checkpoint of every member that covers the
//! message, each checked against the chains of this device when it came. From then on those
//! checkpoints prove the range, and its headers and burn authorizations are gone here.
use std::collections::BTreeMap;

use rtk_env::log::{Step, note};
use rtk_proto::{
    Checkpoint, CompactTombstone, DeviceCertificate, Signed, SignedAnnotation, Tombstone,
};
use rtk_types::{HasOutcome, PrincipalId, Seq, SpaceId};
use serde::{Deserialize, Serialize};

use crate::endpoint::Ctx;
use crate::space::SpaceRecord;
use crate::store::{kind, seq_key};
use crate::{Endpoint, Result};

/// The latest checkpoint of each member that agrees with this device, by space and principal.
const SIGNED: &str = "covering-checkpoint";
/// What proves the compacted range of a space.
const COVERAGE: &str = "compact-coverage";

/// A checkpoint with the certificate and the key that signed it, which its device may have changed
/// since (§4.5).
#[derive(Clone, Serialize, Deserialize)]
struct Covering {
    checkpoint: Signed<Checkpoint>,
    signer: DeviceCertificate,
}

/// Up to where the messages of a space are compacted, and every member's word for it.
#[derive(Serialize, Deserialize)]
struct Coverage {
    position: Seq,
    checkpoints: Vec<Covering>,
}

pub(crate) fn chosen(record: &SpaceRecord) -> bool {
    let options = record.policy.retention_options.as_ref();
    options.is_some_and(|options| options.compact_tombstones)
}

fn key(space: SpaceId, principal: PrincipalId) -> Vec<u8> {
    [space.as_bytes().as_slice(), principal.as_bytes()].concat()
}

/// `signer` signed `checkpoint`. Keep it if it says of the chains what this device holds, at the
/// position and in the epoch it names.
pub(crate) fn signed(
    ctx: &Ctx<'_>,
    signer: &DeviceCertificate,
    checkpoint: &Signed<Checkpoint>,
) -> Result<()> {
    let theirs = &checkpoint.statement;
    let space = theirs.space;
    if !chosen(&crate::space::load(ctx.tx, space)?) {
        return Ok(());
    }
    let key = key(space, signer.principal);
    let held: Option<Covering> = ctx.tx.get(SIGNED, &key)?;
    if held.is_some_and(|held| held.checkpoint.statement.position >= theirs.position)
        || crate::verification::authenticator_at(ctx.tx, space, theirs.epoch)?
            != Some(theirs.epoch_authenticator)
        || crate::chain::heads_at(ctx.tx, space, theirs.position)?.as_ref()
            != Some(&theirs.chain_heads)
    {
        return Ok(());
    }
    ctx.tx.put(
        SIGNED,
        &key,
        &Covering {
            checkpoint: checkpoint.clone(),
            signer: signer.clone(),
        },
    )
}

/// What `tombstone` leaves, if its message is done with here: verified, gone with everything made
/// of it, and in the chain that this device followed.
fn reduced(ctx: &Ctx<'_>, tombstone: &Signed<Tombstone>) -> Result<Option<CompactTombstone>> {
    let message = tombstone.statement.message_ref()?;
    let (space, seq) = (message.space, message.seq);
    let key = seq_key(space, seq);
    let annotation: Option<SignedAnnotation> = ctx.tx.get("burn-annotation", &key)?;
    let verified = crate::facts::verify_tombstone_with(ctx, tombstone, annotation.as_ref());
    if !matches!(crate::receive::verdict(verified)?, Ok(Some(_))) {
        return Ok(None);
    }
    if let Some(held) = crate::receive::message(ctx.tx, space, seq)?
        && (held.status != crate::receive::MessageStatus::Burned
            || crate::burn::remaining(ctx.tx, &held)?)
    {
        return Ok(None);
    }
    if crate::derivation::pending_deletion(ctx, message)? {
        return Ok(None);
    }
    let header = &tombstone.statement.signed_header;
    let shown = crate::receive::shown(ctx.tx, space, seq)?;
    let place = crate::space_archive::sender_position(ctx.tx, space, seq)?;
    Ok(match (shown, place) {
        (Some(shown), Some((sender, index)))
            if shown.statement.header_digest == header.digest()?
                && sender == header.statement.sender_device =>
        {
            Some(CompactTombstone {
                seq,
                link: header.statement.prev_link.next(index, header)?,
            })
        }
        _ => None,
    })
}

/// Compact what every member of the space covers. One that has not signed holds up the space, and a
/// message that is not done with here holds up only itself.
fn compact(ctx: &mut Ctx<'_>, record: &SpaceRecord) -> Result<usize> {
    let space = record.space;
    let tombstones = ctx
        .tx
        .scan::<Signed<Tombstone>>("burn-tombstone", space.as_bytes())?;
    if tombstones.is_empty() {
        return Ok(0);
    }
    let me = ctx.principal()?;
    let mut checkpoints = BTreeMap::new();
    for member in crate::space::roster(ctx, space)? {
        if member.principal == me || checkpoints.contains_key(&member.principal) {
            continue;
        }
        let held: Option<Covering> = ctx.tx.get(SIGNED, &key(space, member.principal))?;
        let Some(held) = held else {
            return Ok(0);
        };
        checkpoints.insert(member.principal, held);
    }
    let own = Covering {
        checkpoint: crate::verification::own_checkpoint(ctx, space)?,
        signer: ctx.identity()?.certificate.statement,
    };
    checkpoints.insert(me, own);
    let covered = checkpoints
        .values()
        .map(|held| held.checkpoint.statement.position)
        .min()
        .unwrap_or(Seq(0));
    let mut count = 0;
    for (key, tombstone) in tombstones {
        if tombstone.statement.seq > covered {
            continue;
        }
        let Some(left) = reduced(ctx, &tombstone)? else {
            continue;
        };
        ctx.tx.put("compact-tombstone", &key, &left)?;
        ctx.tx.delete("burn-tombstone", &key)?;
        ctx.tx.delete("burn-annotation", &key)?;
        ctx.tx.delete("native-burn-notice", &key)?;
        crate::request_close::compact(ctx.tx, &key)?;
        ctx.tx.delete(kind::MESSAGE, &key)?;
        count += 1;
    }
    if count > 0 {
        let coverage = Coverage {
            position: covered,
            checkpoints: checkpoints.into_values().collect(),
        };
        ctx.tx.put(COVERAGE, space.as_bytes(), &coverage)?;
        note!(
            Info,
            Step::Message,
            "headers of burned messages were reduced under every member's checkpoint",
            space,
            seq = covered,
            count
        );
    }
    Ok(count)
}

impl Endpoint {
    /// Reduce the burned messages of every space that chose it, as far as all its members have signed
    /// checkpoints ([`Self::exchange_comparisons`] exchanges them). A driver calls this periodically.
    pub async fn compact_tombstones(&self) -> Result<usize> {
        self.run_changed(|ctx| {
            let mut count = 0;
            for record in crate::space::all(ctx.tx)? {
                if !chosen(&record) || !record.is_followed() {
                    continue;
                }
                match crate::receive::verdict(compact(ctx, &record))? {
                    Ok(reduced) => count += reduced,
                    Err(outcome) => note!(
                        Warn,
                        Step::Message,
                        "headers of burned messages are kept for now",
                        space = record.space,
                        outcome = outcome.outcome()
                    ),
                }
            }
            Ok(count)
        })
        .await
    }
}
