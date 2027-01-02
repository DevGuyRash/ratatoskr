//! Reduce what a burned message leaves to its place and its link in the sender's chain, in a space
//! that chose `compact-tombstones` (PRD §8.6). It takes a checkpoint of every member that covers the
//! message, each checked against the chains of this device when it came. From then on those
//! checkpoints prove the range, and its headers and burn authorizations are gone here.
//!
//! The sequencer reduces what it holds when every device of the space signed that it needs no proof
//! of the range any more. It proposes the range, and a device answers for what came after it joined:
//! a checkpoint does not say which messages were deleted, and another device of the same person may
//! not have seen them yet.
use std::collections::BTreeMap;

use rtk_broker::compact::{COMPACT, Open, Submit};
use rtk_env::log::{Step, note};
use rtk_proto::{
    BurnNotice, Checkpoint, CompactSigner, CompactTombstone, Compaction, DeviceCertificate, Signed,
    SignedAnnotation, Tombstone,
};
use rtk_types::{HasOutcome, MessageRef, Outcome, PrincipalId, Seq, SpaceId};
use serde::{Deserialize, Serialize};

use crate::endpoint::Ctx;
use crate::space::SpaceRecord;
use crate::store::{kind, seq_key};
use crate::{BrokerClient, Endpoint, Result};

/// The latest checkpoint of each member that agrees with this device, by space and principal.
const SIGNED: &str = "covering-checkpoint";
/// What proves the compacted range of a space.
const COVERAGE: &str = "compact-coverage";
/// Deletions told without a proof of which a copy was restored here, until somebody vouches for them.
const UNPROVEN: &str = "burn-unproven";
/// The link of a message whose tombstone was reduced here.
const REDUCED: &str = "compact-tombstone";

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
    let held = crate::receive::message(ctx.tx, space, seq)?;
    if let Some(held) = &held
        && (held.status != crate::receive::MessageStatus::Burned
            || crate::burn::remaining(ctx.tx, held)?)
    {
        return Ok(None);
    }
    if crate::derivation::pending_deletion(ctx, message)? {
        return Ok(None);
    }
    let header = &tombstone.statement.signed_header;
    let device = header.statement.sender_device;
    let principal = match held {
        Some(held) => held.sender,
        None => {
            let Some(signer) =
                crate::facts::signer(ctx.tx, device, |key| header.verify(key).is_ok())?
            else {
                return Ok(None);
            };
            signer
        }
    };
    let slot = crate::chain::slot(ctx.tx, space, principal, device)?;
    let shown = crate::receive::shown(ctx.tx, space, seq)?;
    let place = crate::space_archive::sender_position(ctx.tx, space, seq)?;
    Ok(match (shown, place) {
        (Some(shown), Some((sender, index)))
            if shown.statement.header_digest == header.digest()? && sender == slot =>
        {
            Some(CompactTombstone {
                seq,
                link: header.statement.prev_link.next(index, header)?,
            })
        }
        _ => None,
    })
}

/// Keep only `left` of the message at `key`.
fn reduce(ctx: &Ctx<'_>, key: &[u8], left: &CompactTombstone) -> Result<()> {
    ctx.tx.put(REDUCED, key, left)?;
    ctx.tx.delete("burn-tombstone", key)?;
    ctx.tx.delete("burn-annotation", key)?;
    ctx.tx.delete("native-burn-notice", key)?;
    crate::acknowledgment::forget(ctx.tx, key)?;
    crate::request_close::compact(ctx.tx, key)?;
    ctx.tx.delete(kind::MESSAGE, key)
}

/// What is left here of the burned message at `seq`, once its proof was checked and all of it is gone.
fn settled_link(ctx: &Ctx<'_>, space: SpaceId, seq: Seq) -> Result<Option<rtk_proto::ChainLink>> {
    let key = seq_key(space, seq);
    if let Some(left) = ctx.tx.get::<CompactTombstone>(REDUCED, &key)? {
        return Ok(Some(left.link));
    }
    let tombstone: Option<Signed<Tombstone>> = ctx.tx.get("burn-tombstone", &key)?;
    Ok(match tombstone {
        Some(tombstone) => reduced(ctx, &tombstone)?.map(|left| left.link),
        None => None,
    })
}

/// This device's agreement to `proposed`, if it holds the same and needs no proof of it any more.
fn agree(
    ctx: &Ctx<'_>,
    space: SpaceId,
    proposed: &Compaction,
) -> Result<std::result::Result<CompactSigner, Outcome>> {
    let record = crate::space::load(ctx.tx, space)?;
    if proposed.space != space || !proposed.is_ordered() || !chosen(&record) {
        return Ok(Err(Outcome::PolicyDenied));
    }
    let Some(heads) = crate::chain::heads_at(ctx.tx, space, proposed.through)? else {
        return Ok(Err(Outcome::PolicyInputStale));
    };
    if !proposed.chain_heads.iter().all(|head| heads.contains(head)) {
        return Ok(Err(Outcome::TargetMismatch));
    }
    let from = crate::chain::began_at(ctx.tx, space)?;
    for record in proposed.records.iter().filter(|record| record.seq > from) {
        match settled_link(ctx, space, record.seq)? {
            Some(link) if link == record.link => {}
            Some(_) => return Ok(Err(Outcome::HeaderMismatch)),
            None => return Ok(Err(Outcome::PolicyInputStale)),
        }
    }
    let statement = proposed.statement(from, ctx.inner.device)?;
    Ok(Ok(CompactSigner {
        certificate: ctx.identity()?.certificate,
        statement: Signed::sign(statement, ctx.inner.keys().signing())?,
    }))
}

/// A deletion was told without its proof. A copy that a backup or an archive brought back is not
/// given up on the sequencer's word alone: it waits for [`settle`]. True: it waits.
pub(crate) fn wait_for_word(ctx: &Ctx<'_>, notice: &BurnNotice) -> Result<bool> {
    let target = MessageRef {
        space: notice.space,
        seq: notice.seq,
        header_digest: notice.header_digest,
    };
    let restored = crate::backup::holds(ctx.tx, target)? || crate::archive::holds(ctx.tx, target)?;
    if restored {
        ctx.tx
            .put(UNPROVEN, &seq_key(notice.space, notice.seq), notice)?;
    }
    Ok(restored)
}

/// Whether the device that `signer` names signed `compaction`, under a key it has or had.
fn signed_by(ctx: &Ctx<'_>, compaction: &Compaction, signer: &CompactSigner) -> Result<bool> {
    let named = &signer.certificate.statement;
    let said = &signer.statement.statement;
    if *said != compaction.statement(said.from, named.device)? {
        return Ok(false);
    }
    let keys = crate::facts::device_keys_at(
        ctx.tx,
        ctx.now,
        &ctx.inner.trust,
        named.principal,
        named.device,
    );
    let keys = crate::receive::verdict(keys)?.unwrap_or_default();
    Ok(crate::facts::verify_with_one(&signer.statement, &keys).is_ok())
}

/// Whether this device can go by the word of `signers` that the message at `seq` was deleted by
/// right: another device of the same person checked it, or somebody who is in the space today.
fn vouched(
    ctx: &mut Ctx<'_>,
    compaction: &Compaction,
    signers: &[CompactSigner],
    seq: Seq,
) -> Result<bool> {
    let me = ctx.principal()?;
    let present: std::collections::BTreeSet<_> = crate::space::shown_roster(ctx, compaction.space)?
        .into_iter()
        .map(|member| member.principal)
        .collect();
    let mut found = false;
    for signer in signers {
        let named = &signer.certificate.statement;
        if signer.statement.statement.from >= seq
            || named.principal != me && !present.contains(&named.principal)
            || !signed_by(ctx, compaction, signer)?
        {
            continue;
        }
        if named.principal == me {
            return Ok(true);
        }
        found = true;
    }
    Ok(found)
}

/// The sequencer reduced the tombstones of a range on the word of `signers`. Reduce the same here,
/// and give up restored copies of what they say was deleted.
pub(crate) fn settle(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    compaction: &Compaction,
    signers: &[CompactSigner],
) -> Result<std::result::Result<(), Outcome>> {
    if compaction.space != space || !compaction.is_ordered() {
        return Err(Outcome::Malformed.into());
    }
    let device = ctx.inner.device;
    let principal = ctx.principal()?;
    let from = crate::chain::began_at(ctx.tx, space)?;
    // What the sequencer says this device signed counts only with the signature.
    let mut asked = false;
    for signer in signers {
        asked |= signer.certificate.statement.principal == principal
            && signer.certificate.statement.device == device
            && signed_by(ctx, compaction, signer)?;
    }
    let mut count = 0;
    for record in &compaction.records {
        let key = seq_key(space, record.seq);
        if let Some(notice) = ctx.tx.get::<BurnNotice>(UNPROVEN, &key)? {
            if vouched(ctx, compaction, signers, record.seq)? {
                ctx.tx.delete(UNPROVEN, &key)?;
                crate::receive::apply_burn_notice(ctx, &notice)?;
            } else {
                note!(
                    Warn,
                    Step::Message,
                    "a restored copy stays: nobody known here vouches for its deletion",
                    space,
                    seq = record.seq
                );
            }
        }
        if record.seq <= from {
            continue;
        }
        let link = settled_link(ctx, space, record.seq)?;
        if link.is_none() && !asked && !ctx.tx.exists("burn-tombstone", &key)? {
            // It was in the space, was not asked, and cannot check the deletion any more (§8.6).
            crate::space::contradict_with(ctx, space, "burn-proof-withheld")?;
            return Ok(Err(Outcome::PolicyDenied));
        }
        if link == Some(record.link) && !ctx.tx.exists(REDUCED, &key)? {
            reduce(ctx, &key, record)?;
            count += 1;
        }
    }
    if count > 0 {
        note!(
            Info,
            Step::Message,
            "headers of burned messages were reduced with the sequencer's",
            space,
            seq = compaction.through,
            count
        );
    }
    Ok(Ok(()))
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
        reduce(ctx, &key, &left)?;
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

impl BrokerClient {
    /// Answer what the sequencers of the spaces that chose it propose to reduce. A driver calls this
    /// periodically, after [`Endpoint::compact_tombstones`].
    pub async fn agree_to_compact(&self) -> Result<()> {
        let spaces = self
            .endpoint
            .run(|ctx| {
                Ok(crate::space::all(ctx.tx)?
                    .into_iter()
                    .filter(|record| chosen(record) && record.is_followed())
                    .map(|record| record.space)
                    .collect::<Vec<_>>())
            })
            .await?;
        for space in spaces {
            if let Err(error) = self.agree_in(space).await {
                note!(
                    Warn,
                    Step::Message,
                    "the sequencer could not be answered about reducing tombstones",
                    space,
                    outcome = error.outcome()
                );
            }
        }
        Ok(())
    }

    async fn agree_in(&self, space: SpaceId) -> Result<()> {
        let open = self.ask_compaction(space, None).await?;
        let Some(proposed) = open.proposal.filter(|_| !open.answered) else {
            return Ok(());
        };
        let through = proposed.through;
        let answer = self
            .endpoint
            .run(move |ctx| agree(ctx, space, &proposed))
            .await?;
        match answer {
            Ok(signed) => {
                let open = self.ask_compaction(space, Some(signed)).await?;
                note!(
                    Info,
                    Step::Message,
                    "agreed to reduce the tombstones of a range",
                    space,
                    seq = through,
                    missing = open.missing
                );
            }
            // It asks again with the next round.
            Err(Outcome::PolicyInputStale) => note!(
                Info,
                Step::Message,
                "the tombstones of a range are still needed here",
                space,
                seq = through
            ),
            Err(outcome) => note!(
                Warn,
                Step::Message,
                "the sequencer proposes to reduce something else than this device holds",
                space,
                seq = through,
                outcome
            ),
        }
        Ok(())
    }

    async fn ask_compaction(&self, space: SpaceId, signed: Option<CompactSigner>) -> Result<Open> {
        let frame = self
            .domain_request(
                rtk_proto::caps::SIGNATURE_BINDING
                    .parse()
                    .map_err(|_| crate::SdkError::Invalid("capability"))?,
                COMPACT.into(),
                Submit { space, signed },
            )
            .await?;
        Ok(frame.open()?)
    }
}
