//! Authenticated peer comparisons and preserved fork evidence (§7.7, §9.1, §18.5).
use crate::endpoint::{Ctx, Endpoint};
use crate::store::{Tx, kind};
use crate::{OutboxId, Result, SdkError};
use rtk_kt::{ComparisonArtifacts, VerificationState};
use rtk_proto::{Checkpoint, DeviceCertificate, Signed};
use rtk_types::{DeviceId, Outcome, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

pub(crate) const CONTROL: &str = "rtk-sdk.comparison";
const PEER: &str = "peer-checkpoint";
const VIEW: &str = "verification-view";
const OWN: &str = "own-checkpoint";
pub(crate) const KT_NOTE: &[u8] = b"known-kt-checkpoint";

/// Admission proofs and explicit checkpoint refreshes share one monotonic log anchor (§7.6).
pub(crate) fn known_kt_head(tx: &Tx<'_>) -> Result<Option<rtk_kt::CheckpointNote>> {
    let verified: Option<rtk_kt::CheckpointNote> =
        tx.get(kind::SINGLETON, b"verified-kt-checkpoint")?;
    let known: Option<rtk_kt::CheckpointNote> = tx.get(kind::SINGLETON, KT_NOTE)?;
    Ok([verified, known]
        .into_iter()
        .flatten()
        .max_by_key(|note| note.head().size))
}

/// Authenticate any same-position disagreement across the two retained sources and input.
/// The owning KT evaluator verifies both log signatures before constructing fork evidence.
pub(crate) fn kt_conflict(
    tx: &Tx<'_>,
    trust: &crate::KtTrust,
    input: &rtk_kt::CheckpointNote,
    now: Timestamp,
) -> Result<Option<(rtk_kt::CheckpointNote, rtk_kt::CheckpointNote)>> {
    let mut notes = vec![input.clone()];
    for key in [KT_NOTE, b"verified-kt-checkpoint"] {
        if let Some(note) = tx.get::<rtk_kt::CheckpointNote>(kind::SINGLETON, key)? {
            for previous in &notes {
                if note.head().size == previous.head().size
                    && note.head().root != previous.head().root
                    && let rtk_kt::KtFreshness::Contradicted { left, right } =
                        rtk_kt::evaluate_freshness(
                            &note,
                            Some(previous),
                            &[],
                            &trust.witnesses,
                            now,
                            rtk_types::defaults::KT_MAX_STALENESS,
                            &trust.origin,
                            &trust.log_key,
                        )?
                {
                    return Ok(Some((left, right)));
                }
            }
            notes.push(note);
        }
    }
    Ok(None)
}

#[derive(Clone, Serialize, Deserialize)]
struct Compared {
    at: Timestamp,
    left: ComparisonArtifacts,
    right: ComparisonArtifacts,
    left_device: DeviceCertificate,
    right_device: DeviceCertificate,
}
fn key(space: SpaceId, device: DeviceId) -> Vec<u8> {
    let mut key = space.as_bytes().to_vec();
    key.extend_from_slice(device.as_bytes());
    key
}
fn compare(ctx: &Ctx<'_>, pair: &Compared, now: Timestamp) -> Result<VerificationState> {
    let trust = &ctx.inner.trust.kt;
    Ok(rtk_kt::compare_views(
        &VerificationState::Unchecked,
        &pair.left,
        &pair.left_device,
        &pair.right,
        &pair.right_device,
        &trust.witnesses,
        &trust.log_key,
        &trust.origin,
        now,
        crate::space::load(ctx.tx, pair.left.checkpoint.statement.space)?
            .policy
            .kt_max_staleness,
    )?)
}
pub(crate) fn state(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<VerificationState> {
    let compared = compared_state(ctx, space)?;
    // A comparison agrees on epochs, chains and KT. What a newcomer was told of the space's own
    // state is not among them: until another holder confirms it, the space is unchecked here.
    if !matches!(compared, VerificationState::Contradicted { .. })
        && crate::newcomer::confirmation(ctx, space)? != crate::StateConfirmation::Confirmed
    {
        return Ok(VerificationState::Unchecked);
    }
    Ok(compared)
}
fn compared_state(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<VerificationState> {
    match ctx.tx.get::<Compared>(VIEW, space.as_bytes())? {
        Some(pair) => {
            let state = compare(ctx, &pair, pair.at)?;
            if matches!(state, VerificationState::Verified { .. }) {
                let epoch = crate::endpoint::with_mls_read(ctx, |p, v| {
                    Ok(rtk_mls::Group::from_space(space).info(p, v)?.epoch)
                })?;
                if epoch != pair.left.checkpoint.statement.epoch {
                    return Ok(VerificationState::Stale {
                        last_verified: Some(pair.at),
                    });
                }
            }
            Ok(rtk_kt::refresh_state(
                &state,
                ctx.now,
                crate::space::load(ctx.tx, space)?.policy.kt_max_staleness,
            ))
        }
        None => Ok(VerificationState::Unchecked),
    }
}
pub(crate) fn note(tx: &Tx<'_>) -> Result<rtk_kt::CheckpointNote> {
    tx.get(kind::SINGLETON, KT_NOTE)?
        .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))
}
fn own_checkpoint(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<Signed<Checkpoint>> {
    let record = crate::space::load(ctx.tx, space)?;
    let head = crate::chain::load(ctx.tx, space, ctx.inner.device)?;
    let checkpoint = crate::chain::checkpoint(
        ctx,
        space,
        record.cursor,
        rtk_proto::ChainHead {
            sender: ctx.inner.device,
            position: head.map_or(0, |head| head.position),
            link: head.map_or(rtk_proto::ChainLink::GENESIS, |head| head.link),
        },
    )?;
    ctx.tx.put(
        OWN,
        &crate::store::seq_key(space, record.cursor),
        &checkpoint,
    )?;
    Ok(checkpoint)
}
fn own(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<ComparisonArtifacts> {
    Ok(ComparisonArtifacts {
        checkpoint: own_checkpoint(ctx, space)?,
        kt_checkpoint: note(ctx.tx)?,
    })
}

pub(crate) fn observe(ctx: &mut Ctx<'_>, remote: ComparisonArtifacts) -> Result<VerificationState> {
    let space = remote.checkpoint.statement.space;
    let previous = state(ctx, space)?;
    if matches!(previous, VerificationState::Contradicted { .. }) {
        return Ok(previous);
    }
    let device = remote.checkpoint.statement.signer;
    let roster = crate::space::roster(ctx, space)?;
    let certificate = roster
        .iter()
        .find(|c| c.device == device)
        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?
        .clone();
    remote.checkpoint.verify(&certificate.device_key)?;
    let prior: Option<ComparisonArtifacts> = ctx.tx.get(PEER, &key(space, device))?;
    // Compare two claims from the same signer first: this can attribute equivocation, unlike
    // a mere mismatch between independent peers.
    let pair = match prior {
        Some(left) => Compared {
            at: ctx.now,
            left,
            right: remote.clone(),
            left_device: certificate.clone(),
            right_device: certificate.clone(),
        },
        None => Compared {
            at: ctx.now,
            left: own(ctx, space)?,
            right: remote.clone(),
            left_device: ctx.identity()?.certificate.statement,
            right_device: certificate.clone(),
        },
    };
    let mut result = compare(ctx, &pair, ctx.now)?;
    let mut compared = pair;
    if !matches!(result, VerificationState::Contradicted { .. }) {
        compared = Compared {
            at: ctx.now,
            left: own(ctx, space)?,
            right: remote.clone(),
            left_device: ctx.identity()?.certificate.statement,
            right_device: certificate,
        };
        result = compare(ctx, &compared, ctx.now)?;
    }
    ctx.tx.put(VIEW, space.as_bytes(), &compared)?;
    ctx.tx.put(PEER, &key(space, device), &remote)?;
    if matches!(result, VerificationState::Contradicted { .. }) {
        crate::space::contradict_with(ctx, space, "authenticated-peer-comparison")?;
    }
    Ok(result)
}

impl Endpoint {
    /// Snapshot the accepted sender chains and current epoch, excluding unsent prepared
    /// headers. The signed checkpoint is retained for agreement on pre-fork recovery state.
    pub async fn checkpoint(&self, space: SpaceId) -> Result<Signed<Checkpoint>> {
        self.run(move |ctx| Ok(own(ctx, space)?.checkpoint)).await
    }
    /// Sign the local sender-chain checkpoint (§9.1). This artifact does not claim a
    /// witnessed KT view; callers needing peer-comparison evidence use `comparison`.
    pub async fn chain_checkpoint(&self, space: SpaceId) -> Result<Signed<Checkpoint>> {
        self.run(move |ctx| own_checkpoint(ctx, space)).await
    }

    /// The peer-comparison artifacts a different member can verify through `rtk-kt`.
    pub async fn comparison(&self, space: SpaceId) -> Result<ComparisonArtifacts> {
        self.run(move |ctx| own(ctx, space)).await
    }
    /// Compare a peer's signed view. Cryptographic contradictions are retained and stop the
    /// space; a later matching view never clears them.
    pub async fn compare_peer(&self, remote: ComparisonArtifacts) -> Result<VerificationState> {
        self.run_changed(move |ctx| observe(ctx, remote)).await
    }
    /// Publish the comparison as a sealed protocol control, never model input.
    pub async fn send_checkpoint(&self, space: SpaceId) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            let view = own(ctx, space)?;
            let record = crate::space::load(ctx.tx, space)?;
            crate::outbox::queue(
                ctx,
                crate::Compose::new(
                    space,
                    record.main_thread,
                    rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                        name: CONTROL.into(),
                        body: rtk_codec::to_vec(&view)?,
                    }),
                ),
            )
        })
        .await
    }
    /// Current comparison status, including preserved authenticated evidence when contradicted.
    pub async fn peer_verification(&self, space: SpaceId) -> Result<VerificationState> {
        self.run(move |ctx| state(ctx, space)).await
    }
}
