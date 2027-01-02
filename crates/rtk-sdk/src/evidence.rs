//! Bounded replay of authenticated execution evidence (§10.3–§10.4, §19).
use crate::endpoint::{Ctx, Endpoint};
use crate::{Result, SdkError};
pub use rtk_broker::endpoint_evidence::EvidenceHead;
use rtk_proto::{EvidenceEvent, JournalEntry, JournalHead, Scope, Signed};
use rtk_types::{Generation, HasOutcome, Outcome, RequestId, SpaceId, Timestamp, UnknownReason};
use tokio::sync::OwnedMutexGuard;

pub(crate) type ReplayLocks = crate::endpoint::SharedLocks<SpaceId>;

impl crate::BrokerClient {
    async fn evidence_page(
        &self,
        space: SpaceId,
        nonce: [u8; 32],
        after: u64,
    ) -> Result<(
        Vec<JournalEntry>,
        Signed<EvidenceHead>,
        rtk_crypto::VerifyingKey,
    )> {
        let frame = self
            .domain_request(
                rtk_proto::caps::SIGNATURE_BINDING
                    .parse()
                    .map_err(|_| SdkError::from(Outcome::Malformed))?,
                "endpoint.evidence".into(),
                rtk_broker::endpoint_evidence::SyncRequest {
                    space,
                    nonce,
                    after,
                },
            )
            .await?;
        let page: rtk_broker::endpoint_evidence::EvidencePage = rtk_codec::from_slice(&frame.body)?;
        let proof: Signed<EvidenceHead> = rtk_codec::from_slice(&rtk_codec::to_vec(&page.head)?)?;
        let sequencer = self
            .endpoint
            .run(move |ctx| crate::sequencer::key(ctx, space))
            .await?;
        let statement = proof.verify(&sequencer)?;
        if statement.space != space || statement.nonce != nonce {
            return Err(Outcome::SignatureInvalid.into());
        }
        Ok((page.entries, proof, sequencer))
    }

    /// Stage only decoded evidence, checking every link before using the signed end.
    /// Bound the disposable copy independently of the durable recovery path.
    pub(crate) async fn diagnostic_replay(&self, space: SpaceId) -> Result<DiagnosticReplay> {
        let (nonce, heads, known) = self
            .endpoint
            .run(move |ctx| {
                Ok((
                    ctx.random(),
                    appointed(ctx.tx, space)?,
                    last_read(ctx, space)?,
                ))
            })
            .await?;
        // Keep only the voted positions and their immediate successors. Recheck
        // the current appointments at application, as with durable replay.
        let needed: std::collections::BTreeSet<_> = heads
            .iter()
            .flat_map(|head| [head.position, head.position.saturating_add(1)])
            .collect();
        let mut checkpoints = std::collections::BTreeMap::new();
        let known = known.map(|known| known.statement.head);
        let mut holds_known = known.is_none();
        let mut cursor = JournalHead::genesis(Scope::Space(space));
        let mut events = Vec::new();
        let mut remaining = 64 * 1024 * 1024_usize;
        loop {
            let (entries, proof, _) = self.evidence_page(space, nonce, cursor.position).await?;
            if entries.len() > 128 {
                return Err(Outcome::Overloaded.into());
            }
            cursor = rtk_proto::verify_chain(&cursor, &entries)?;
            for entry in &entries {
                if needed.contains(&entry.position()) {
                    checkpoints.insert(entry.position(), entry.head());
                }
                holds_known |= known.is_some_and(|known| {
                    known.position == entry.position() && known.hash == entry.hash()
                });
                if let Some(event) =
                    rtk_broker::endpoint_evidence::evidence_event(entry).map_err(|_| gap())?
                {
                    remaining = remaining
                        .checked_sub(entry.body().len())
                        .ok_or(SdkError::from(Outcome::Overloaded))?;
                    events.push((rtk_types::Seq(entry.position()), event));
                }
            }
            if cursor.position == proof.statement.head.position {
                if !holds_known {
                    return Err(gap());
                }
                if let Some(known) = &known {
                    check_generation(known, &proof.statement.head)?;
                }
                return Ok(DiagnosticReplay {
                    nonce,
                    cursor,
                    proof,
                    events,
                    checkpoints,
                });
            }
            if entries.is_empty() || cursor.position > proof.statement.head.position {
                return Err(Outcome::JournalUnavailable.into());
            }
        }
    }

    /// Replay a space's journal from genesis through its authenticated head (§10.3, §19).
    /// This is O(space history) and writes recovered evidence and approval consumption to
    /// the endpoint store. Concurrent replays of a space share a lock.
    pub async fn synchronize_evidence(&self, space: SpaceId) -> Result<()> {
        self.replay_space(space).await.map(drop)
    }

    async fn replay_space(&self, space: SpaceId) -> Result<OwnedMutexGuard<()>> {
        let locks = &self.endpoint.inner.evidence_locks;
        let replay = crate::endpoint::shared_lock(locks, space)
            .lock_owned()
            .await;
        let nonce = self.endpoint.begin_evidence_replay(space).await?;
        let mut after = 0;
        loop {
            let (entries, proof, sequencer) = self.evidence_page(space, nonce, after).await?;
            let statement = &proof.statement;
            self.endpoint.inner.observe_clock(&sequencer, statement.at);
            let head = self.endpoint.replay_evidence(space, entries).await?;
            if head.position == statement.head.position {
                self.endpoint.finish_evidence_replay(proof, None).await?;
                return Ok(replay);
            }
            if head.position <= after {
                return Err(Outcome::JournalUnavailable.into());
            }
            after = head.position;
        }
    }
}

const CURSOR: &str = "evidence-cursor";
const NONCE: &str = "evidence-challenge";
const COMPLETE: &str = "evidence-complete";
/// The signed end of the last journal that was read whole. Every later one has to hold it.
const LAST_COMPLETE: &str = "evidence-last-signed";
const PLACE: &str = "attempt-position";
// Installed by the same transaction as the sequencer switch. Preserve
// the prefixes across restarts and subsequent longer journal replays.
const APPOINTED: &str = "evidence-appointments";
const PENDING: &str = "evidence-pending";
pub(crate) const OUTCOME: &str = "recovered-outcome";
pub(crate) const ATTEMPT: &str = "recovered-attempt";

impl crate::BrokerClient {
    /// Whether the evidence of `request` is known to be complete: `space`'s journal was replayed
    /// to its present head just now, and the broker holds no gap mark for the request. A broker
    /// that cannot be asked, or does not know the question, establishes nothing.
    pub(crate) async fn evidence_is_whole(&self, space: SpaceId, request: RequestId) -> bool {
        self.whole_evidence(space, request).await.is_some()
    }

    /// Keep the completed replay available to the decision that checks its
    /// attempts. The next replay clears COMPLETE before reading its first page.
    pub(crate) async fn whole_evidence(
        &self,
        space: SpaceId,
        request: RequestId,
    ) -> Option<OwnedMutexGuard<()>> {
        let unread = |error: crate::SdkError| {
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Journal,
                "whether the evidence of a request is whole could not be read",
                space,
                request,
                outcome = rtk_types::HasOutcome::outcome(&error)
            );
        };
        let replay = self.replay_space(space).await.map_err(unread).ok()?;
        let frame = self
            .domain_request(
                rtk_proto::caps::SIGNATURE_BINDING.parse().ok()?,
                rtk_broker::endpoint_evidence::EVIDENCE_GAP.into(),
                rtk_broker::endpoint_evidence::GapRequest { space, request },
            )
            .await
            .map_err(unread)
            .ok()?;
        let gap = rtk_codec::from_slice::<bool>(&frame.body).ok()?;
        (!gap).then_some(replay)
    }
}

/// The replay that last showed an attempt, by its challenge. Rows of [`ATTEMPT`] stay when a later
/// journal leaves the attempt out, so a row alone does not say that the present one holds it.
const SHOWN: &str = "attempt-shown";
// Keep the last journaled decision separate from sealed copies. A replacement
// may recover a response only against this replay's authenticated decision.
const SETTLED: &str = "extension-settled";
pub(crate) fn outcome_decision(status: rtk_proto::OutcomeStatus) -> Option<rtk_proto::Resolution> {
    use rtk_proto::{OutcomeStatus, Resolution};
    match status {
        OutcomeStatus::Done => Some(Resolution::ConfirmedDone),
        OutcomeStatus::FailedDefinite => Some(Resolution::ConfirmedNotDone),
        OutcomeStatus::Unknown => None,
    }
}

fn remember_settlement(
    ctx: &Ctx<'_>,
    space: SpaceId,
    attempt: rtk_types::AttemptId,
    decision: rtk_proto::Resolution,
) -> Result<()> {
    let nonce: [u8; 32] = ctx.tx.get(NONCE, space.as_bytes())?.ok_or_else(gap)?;
    ctx.tx
        .put(SETTLED, &outcome_key(space, attempt), &(nonce, decision))
}

pub(crate) fn settlement(
    ctx: &Ctx<'_>,
    space: SpaceId,
    attempt: rtk_types::AttemptId,
) -> Result<Option<rtk_proto::Resolution>> {
    let Some(head) = ctx.tx.get::<EvidenceHead>(COMPLETE, space.as_bytes())? else {
        return Ok(None);
    };
    Ok(ctx
        .tx
        .get::<([u8; 32], rtk_proto::Resolution)>(SETTLED, &outcome_key(space, attempt))?
        .filter(|(nonce, _)| *nonce == head.nonce)
        .map(|(_, decision)| decision))
}

/// Whether the last completed replay holds the attempt.
pub(crate) fn holds(ctx: &Ctx<'_>, space: SpaceId, attempt: rtk_types::AttemptId) -> Result<bool> {
    let proof: Option<EvidenceHead> = ctx.tx.get(COMPLETE, space.as_bytes())?;
    let shown: Option<[u8; 32]> = ctx.tx.get(SHOWN, &outcome_key(space, attempt))?;
    Ok(proof.is_some_and(|head| shown == Some(head.nonce)))
}
/// Whether the last completed replay reaches past the place the journal once gave the attempt, and
/// does not hold it: the journal was replaced by another one.
pub(crate) fn omits(ctx: &Ctx<'_>, space: SpaceId, attempt: rtk_types::AttemptId) -> Result<bool> {
    let proof: Option<EvidenceHead> = ctx.tx.get(COMPLETE, space.as_bytes())?;
    let place: Option<rtk_types::Seq> = ctx.tx.get(PLACE, &outcome_key(space, attempt))?;
    Ok(match (proof, place) {
        (Some(head), Some(place)) => place.0 <= head.head.position && !holds(ctx, space, attempt)?,
        _ => false,
    })
}
pub(crate) fn outcome_key(space: SpaceId, attempt: rtk_types::AttemptId) -> Vec<u8> {
    let mut key = space.as_bytes().to_vec();
    key.extend_from_slice(attempt.as_bytes());
    key
}

/// Use the most recent complete signed snapshot, including while offline.
pub(crate) fn marked(
    ctx: &Ctx<'_>,
    space: SpaceId,
) -> Result<std::collections::BTreeSet<RequestId>> {
    Ok(ctx
        .tx
        .get::<Signed<EvidenceHead>>(LAST_COMPLETE, space.as_bytes())?
        .map(|head| head.statement.gaps)
        .unwrap_or_default())
}

/// A human took the journal that ends at `shown` in place of the one this device read up to
/// `known`. What was placed behind its end has lost that place, so that [`omits`] sees it is
/// missing. Where the broker showed the former journal again meanwhile, nothing was replaced.
pub(crate) fn replaced(
    tx: &crate::store::Tx<'_>,
    known: &Signed<EvidenceHead>,
    shown: &Signed<EvidenceHead>,
) -> Result<()> {
    let space = shown.statement.space;
    let last: Option<Signed<EvidenceHead>> = tx.get(LAST_COMPLETE, space.as_bytes())?;
    if last.is_some_and(|last| last.statement.head != known.statement.head) {
        return Ok(());
    }
    let end = rtk_types::Seq(shown.statement.head.position);
    for (key, place) in tx.scan::<rtk_types::Seq>(PLACE, space.as_bytes())? {
        if place > end {
            tx.put(PLACE, &key, &end)?;
        }
    }
    resume_in(tx, space)?;
    tx.put(LAST_COMPLETE, space.as_bytes(), shown)
}

fn gap() -> SdkError {
    SdkError::Outcome(Outcome::OutcomeUnknown {
        reason: Some(UnknownReason::EvidenceGap),
    })
}
fn appointed(tx: &crate::store::Tx<'_>, space: SpaceId) -> Result<Vec<JournalHead>> {
    Ok(tx.get(APPOINTED, space.as_bytes())?.unwrap_or_default())
}

/// Reject a known rollback before asking for approval. A longer head alone
/// proves no ancestry. Check that at replay before accepting any events.
pub(crate) fn check_appointment(
    tx: &crate::store::Tx<'_>,
    space: SpaceId,
    offered: JournalHead,
) -> Result<()> {
    if offered.position == 0 && offered.hash != rtk_proto::EntryHash::GENESIS {
        return Err(rtk_broker::succession::HistoryGap::Evidence { position: 0 }.into());
    }
    let last = tx.get::<Signed<EvidenceHead>>(LAST_COMPLETE, space.as_bytes())?;
    for head in last
        .map(|proof| proof.statement.head)
        .into_iter()
        .chain(appointed(tx, space)?)
    {
        if offered.position < head.position
            || offered.generation < head.generation
            || (offered.position == head.position && offered.hash != head.hash)
        {
            return Err(rtk_broker::succession::HistoryGap::Evidence {
                position: head.position,
            }
            .into());
        }
    }
    Ok(())
}

pub(crate) fn install_appointment(
    tx: &crate::store::Tx<'_>,
    space: SpaceId,
    mut head: JournalHead,
    generation: Generation,
) -> Result<()> {
    // The incoming lease is already fenced at g+1, even if the journal
    // received no new entries. Invalidate any unfinished old-key replay.
    resume_in(tx, space)?;
    head.generation = generation;
    let mut heads = appointed(tx, space)?;
    if let Some(last) = tx.get::<Signed<EvidenceHead>>(LAST_COMPLETE, space.as_bytes())?
        && last.statement.head.position < head.position
    {
        heads.push(last.statement.head);
    }
    heads.push(head);
    tx.put(APPOINTED, space.as_bytes(), &heads)
}

/// The staging rows are an authenticated consecutive chain from genesis.
/// Its length and final signature cannot establish that it contains an
/// earlier head. Compare the actual row at each retained position.
fn verify_prefix(
    ctx: &Ctx<'_>,
    value: &EvidenceHead,
    entry: impl Fn(u64) -> Result<JournalHead>,
) -> Result<()> {
    let space = value.space;
    for head in appointed(ctx.tx, space)? {
        if head.position > value.head.position || head.generation > value.head.generation {
            return Err(gap());
        }
        if head.position != 0 {
            let prior = entry(head.position)?;
            if prior.hash != head.hash || prior.generation > head.generation {
                return Err(gap());
            }
        } else if head.hash != rtk_proto::EntryHash::GENESIS {
            return Err(gap());
        }
        if head.position < value.head.position
            && entry(head.position + 1)?.generation < head.generation
        {
            return Err(gap());
        }
    }
    Ok(())
}

/// A restarted process must read the journal again; persisted completeness cannot prove that
/// no work happened after a whole-machine snapshot.
pub(crate) fn resume(tx: &crate::store::Tx<'_>) -> Result<()> {
    tx.delete_prefix(COMPLETE, &[])?;
    tx.delete_prefix(NONCE, &[])?;
    tx.delete_prefix(PENDING, &[])
}
/// The same for one space.
pub(crate) fn resume_in(tx: &crate::store::Tx<'_>, space: SpaceId) -> Result<()> {
    tx.delete(COMPLETE, space.as_bytes())?;
    tx.delete(NONCE, space.as_bytes())?;
    tx.delete_prefix(PENDING, space.as_bytes())
}
/// Whether `space`'s journal was read to its end since the replays were last discarded ([`resume`],
/// [`resume_in`]).
pub(crate) fn complete(ctx: &Ctx<'_>, space: SpaceId) -> Result<bool> {
    let proof: Option<EvidenceHead> = ctx.tx.get(COMPLETE, space.as_bytes())?;
    Ok(proof.is_some_and(|head| !head.at.is_ahead_of(ctx.now)))
}
/// The same, and later than `since`: what came at that very moment may be missing.
pub(crate) fn complete_after(ctx: &Ctx<'_>, space: SpaceId, since: Timestamp) -> Result<bool> {
    let proof: Option<EvidenceHead> = ctx.tx.get(COMPLETE, space.as_bytes())?;
    Ok(proof.is_some_and(|head| !head.at.is_ahead_of(ctx.now) && head.at > since))
}
/// The sequencer lists every still-open claim of this device. Only a complete
/// reading after expiry can settle its absence. No gap may cover this request.
pub(crate) fn closed_since(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
    expiry: Timestamp,
) -> Result<bool> {
    let proof: Option<EvidenceHead> = ctx.tx.get(COMPLETE, space.as_bytes())?;
    let closed = proof.is_some_and(|head| {
        head.at > expiry
            && !head.at.is_ahead_of(ctx.now)
            && !head.gaps.contains(&request)
            && !head.claims.contains_key(&request)
    });
    if closed {
        rtk_env::log::note!(
            Debug,
            rtk_env::log::Step::Journal,
            "complete replay no longer lists the expired claim",
            space,
            request,
            expiry
        );
    }
    Ok(closed)
}

pub(crate) fn covers(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
    claim: Generation,
) -> Result<bool> {
    let proof: Option<EvidenceHead> = ctx.tx.get(COMPLETE, space.as_bytes())?;
    Ok(proof.is_some_and(|head| {
        !head.gaps.contains(&request)
            && head.claims.get(&request) == Some(&claim)
            && !head.at.is_ahead_of(ctx.now)
    }))
}
/// A statement kept as evidence may use any key in its device's authenticated continuity
/// chain (§4.5, §10.3). A later rotation neither invalidates the old evidence nor makes a new
/// key's records corrupt. Only a verified old-key signature extends that chain.
pub(crate) fn historical_signer<T: rtk_proto::Statement>(
    ctx: &Ctx<'_>,
    device: rtk_types::DeviceId,
    signed: &Signed<T>,
) -> Result<rtk_crypto::VerifyingKey> {
    let principal = crate::facts::signed_by(ctx.tx, device, signed)?
        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    let facts =
        crate::facts::load(ctx.tx, principal)?.ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    historical_signer_in(&facts, device, signed)
}

/// Verify through facts the caller already selected for the declared principal (§4.5, §7.5).
/// A per-member inventory read must not rediscover that principal by scanning every peer.
pub(crate) fn historical_signer_in<T: rtk_proto::Statement>(
    facts: &crate::PrincipalFacts,
    device: rtk_types::DeviceId,
    signed: &Signed<T>,
) -> Result<rtk_crypto::VerifyingKey> {
    let initial = facts
        .entry(device)
        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?
        .certificate
        .statement
        .device_key;
    let mut key = initial;
    if signed.verify(&key).is_ok() {
        return Ok(key);
    }
    for record in facts
        .rotations
        .iter()
        .filter(|record| record.rotation.device == device)
    {
        let rotation = &record.rotation;
        if rotation.old_key != key || rotation.verify(facts.principal()).is_err() {
            return Err(crate::store::corrupt("device key continuity"));
        }
        key = rotation.new_key;
        if signed.verify(&key).is_ok() {
            return Ok(key);
        }
    }
    // Let the caller classify an invalid signature as wire input or a damaged stored row.
    Ok(initial)
}

impl Endpoint {
    /// Begin a complete replay. The returned challenge is bound into the service's final
    /// signed head; pages begin at genesis and contain at most 128 entries each.
    pub async fn begin_evidence_replay(&self, space: SpaceId) -> Result<[u8; 32]> {
        self.run(move |ctx| {
            crate::space::load(ctx.tx, space)?;
            let nonce = ctx.random();
            ctx.tx.delete_prefix(PENDING, space.as_bytes())?;
            ctx.tx.delete(COMPLETE, space.as_bytes())?;
            ctx.tx.put(NONCE, space.as_bytes(), &nonce)?;
            ctx.tx.put(
                CURSOR,
                space.as_bytes(),
                &JournalHead::genesis(Scope::Space(space)),
            )?;
            Ok(nonce)
        })
        .await
    }
    /// Verify and apply the next bounded journal page. Signatures are checked against the
    /// historical device chain, so subsequent revocation cannot erase execution evidence.
    pub async fn replay_evidence(
        &self,
        space: SpaceId,
        entries: Vec<JournalEntry>,
    ) -> Result<JournalHead> {
        if entries.len() > 128 {
            return Err(Outcome::Overloaded.into());
        }
        self.run(move |ctx| {
            if !ctx.tx.exists(NONCE, space.as_bytes())? {
                return Err(gap());
            }
            let cursor = ctx.tx.get(CURSOR, space.as_bytes())?.ok_or_else(gap)?;
            let next = rtk_proto::verify_chain(&cursor, &entries)?;
            for entry in &entries {
                rtk_broker::endpoint_evidence::evidence_event(entry).map_err(|_| gap())?;
                ctx.tx.put(
                    PENDING,
                    &crate::store::seq_key(space, rtk_types::Seq(entry.position())),
                    entry,
                )?;
            }
            ctx.tx.put(CURSOR, space.as_bytes(), &next)?;
            Ok(next)
        })
        .await
    }
    /// Complete replay only at the authenticated head, in a journal that holds the head this device
    /// read last. Another journal stops the space. Optional independently witnessed evidence is
    /// verified through `rtk-kt`.
    pub async fn finish_evidence_replay(
        &self,
        signed: Signed<EvidenceHead>,
        witnessed: Option<rtk_kt::WitnessedJournalHead>,
    ) -> Result<()> {
        let signed = self
            .run(move |ctx| {
                let sequencer = crate::sequencer::key(ctx, signed.statement.space)?;
                let value = signed.verify(&sequencer)?;
                let nonce: Option<[u8; 32]> = ctx.tx.get(NONCE, value.space.as_bytes())?;
                let cursor: JournalHead = ctx
                    .tx
                    .get(CURSOR, value.space.as_bytes())?
                    .ok_or_else(gap)?;
                check_head(ctx, value, nonce, cursor)?;
                verify_prefix(ctx, value, |position| {
                    ctx.tx
                        .get::<JournalEntry>(
                            PENDING,
                            &crate::store::seq_key(value.space, rtk_types::Seq(position)),
                        )?
                        .map(|entry| entry.head())
                        .ok_or_else(gap)
                })?;
                if let Some(known) = last_read(ctx, value.space)? {
                    let position = rtk_types::Seq(known.statement.head.position);
                    let instead = ctx
                        .tx
                        .get::<JournalEntry>(
                            PENDING,
                            &crate::store::seq_key(value.space, position),
                        )?
                        .map(|entry| entry.hash());
                    if instead != Some(known.statement.head.hash) {
                        crate::contradiction::other_evidence(ctx, known, signed, instead)?;
                        // The stop has to be kept, so this is no error of the transaction.
                        return Ok(None);
                    }
                    check_generation(&known.statement.head, &value.head)?;
                }
                if let Some(witnessed) = witnessed {
                    // A journal is witnessed by the witnesses of its own broker's log.
                    let log = match crate::sequencer::partner(ctx.tx, value.space)? {
                        Some(partner) => {
                            crate::partner::log_of(ctx.tx, &ctx.inner.trust, partner.org)?
                        }
                        None => crate::partner::OrgLog::own(&ctx.inner.trust),
                    };
                    let trust = &log.kt;
                    rtk_kt::check_journal_mirror(
                        rtk_kt::JournalKind::Evidence,
                        &witnessed,
                        &value.head,
                        &trust.witnesses,
                        &trust.origin,
                        &trust.log_key,
                        ctx.now,
                    )?;
                }
                Ok(Some(signed))
            })
            .await?
            .ok_or_else(|| {
                self.notify();
                gap()
            })?;
        let mut after = None;
        loop {
            let signed = signed.clone();
            let from = after.take();
            let next = self
                .run(move |ctx| {
                    let value = &signed.statement;
                    let nonce: Option<[u8; 32]> = ctx.tx.get(NONCE, value.space.as_bytes())?;
                    let cursor: JournalHead = ctx
                        .tx
                        .get(CURSOR, value.space.as_bytes())?
                        .ok_or_else(gap)?;
                    if nonce != Some(value.nonce)
                        || cursor.position != value.head.position
                        || cursor.hash != value.head.hash
                    {
                        return Err(gap());
                    }
                    let page = ctx.tx.scan_after::<JournalEntry>(
                        PENDING,
                        value.space.as_bytes(),
                        from.as_deref(),
                        128,
                    )?;
                    if page.is_empty() {
                        ctx.tx.put(COMPLETE, value.space.as_bytes(), value)?;
                        ctx.tx.put(LAST_COMPLETE, value.space.as_bytes(), &signed)?;
                        crate::missed::evidence_read(ctx.tx, value.space)?;
                        ctx.tx.delete(NONCE, value.space.as_bytes())?;
                        ctx.tx.delete_prefix(PENDING, value.space.as_bytes())?;
                        return Ok(None);
                    }
                    let mut last = None;
                    for (key, entry) in page {
                        if let Some(event) = rtk_broker::endpoint_evidence::evidence_event(&entry)
                            .map_err(|_| gap())?
                        {
                            apply_event(ctx, value.space, event, rtk_types::Seq(entry.position()))?;
                        } else if let Some(response) =
                            rtk_broker::endpoint_evidence::ping_response(&entry)
                                .map_err(|_| gap())?
                        {
                            ctx.tx.put(PING, &key, &response)?;
                        }
                        last = Some(key);
                    }
                    Ok(last)
                })
                .await?;
            match next {
                Some(key) => after = Some(key),
                None => return Ok(()),
            }
        }
    }
}

fn check_head(
    ctx: &Ctx<'_>,
    value: &EvidenceHead,
    nonce: Option<[u8; 32]>,
    cursor: JournalHead,
) -> Result<()> {
    if nonce != Some(value.nonce)
        || value.head.scope != Scope::Space(value.space)
        || cursor.position != value.head.position
        || cursor.hash != value.head.hash
        || cursor.generation > value.head.generation
        || !value
            .at
            .is_fresh(ctx.now, ctx.bounds()?.revocation_feed_freshness())
    {
        return Err(gap());
    }
    Ok(())
}
/// The journal holds what this device read, but its broker lost the generation it had then.
fn check_generation(known: &JournalHead, shown: &JournalHead) -> Result<()> {
    if known.generation > shown.generation {
        return Err(gap());
    }
    Ok(())
}

/// The end of the journal this device read last, unless nothing was in it.
fn last_read(ctx: &Ctx<'_>, space: SpaceId) -> Result<Option<Signed<EvidenceHead>>> {
    Ok(ctx
        .tx
        .get::<Signed<EvidenceHead>>(LAST_COMPLETE, space.as_bytes())?
        .filter(|known| known.statement.head.position > 0))
}

pub(crate) struct DiagnosticReplay {
    nonce: [u8; 32],
    cursor: JournalHead,
    proof: Signed<EvidenceHead>,
    events: Vec<(rtk_types::Seq, EvidenceEvent)>,
    checkpoints: std::collections::BTreeMap<u64, JournalHead>,
}

impl DiagnosticReplay {
    pub(crate) fn apply(self, ctx: &Ctx<'_>, space: SpaceId) -> Result<()> {
        let value = self.proof.verify(&crate::sequencer::key(ctx, space)?)?;
        if value.space != space {
            return Err(gap());
        }
        check_head(ctx, value, Some(self.nonce), self.cursor)?;
        verify_prefix(ctx, value, |position| {
            self.checkpoints.get(&position).copied().ok_or_else(gap)
        })?;
        ctx.tx.delete(COMPLETE, space.as_bytes())?;
        ctx.tx.put(NONCE, space.as_bytes(), &value.nonce)?;
        for (position, event) in self.events {
            apply_event(ctx, space, event, position)?;
        }
        ctx.tx.put(COMPLETE, space.as_bytes(), value)?;
        ctx.tx.delete(NONCE, space.as_bytes())
    }
}

// No event leaves staging until its containing hash chain and signed head have verified.
pub(crate) const PING: &str = "broker-observed-ping";

fn apply_event(
    ctx: &Ctx<'_>,
    space: SpaceId,
    event: EvidenceEvent,
    position: rtk_types::Seq,
) -> Result<()> {
    match event {
        EvidenceEvent::Attempt(event) => {
            let record = event.record();
            record.verify(&historical_signer(ctx, record.statement.executor, record)?)?;
            // Historical signatures and the authenticated journal survive content gaps.
            // Derivation can be cross-checked only when this endpoint knows the request.
            if crate::request::load(ctx.tx, space, record.statement.request_id)?.is_some()
                && !crate::effect::steps::belongs(
                    ctx,
                    space,
                    record.statement.request_id,
                    record.statement.attempt_id,
                    record.statement.effect_id,
                )?
            {
                return Err(gap());
            }
            if let Some(intent) = event.disclosure() {
                intent.verify(&historical_signer(ctx, record.statement.executor, intent)?)?;
                crate::effect::record_disclosure(ctx, intent)?;
            }
            crate::label_state::record_event(ctx, space, &EvidenceEvent::Attempt(event.clone()))?;
            crate::effect::replay::changed(ctx.tx, space, record.statement.request_id);
            crate::effect::record_attempt(ctx, ATTEMPT, record)?;
            let key = outcome_key(space, record.statement.attempt_id);
            ctx.tx.put(PLACE, &key, &position)?;
            let nonce: [u8; 32] = ctx.tx.get(NONCE, space.as_bytes())?.ok_or_else(gap)?;
            ctx.tx.put(SHOWN, &key, &nonce)?;
            crate::approval::restore_consumption(
                ctx.tx,
                event.approvals(),
                space,
                record.statement.request_id,
            )?;
        }
        EvidenceEvent::Outcome(outcome) => {
            outcome.verify(&historical_signer(
                ctx,
                outcome.statement.executor,
                &outcome,
            )?)?;
            if crate::request::load(ctx.tx, space, outcome.statement.request_id)?.is_some()
                && !crate::effect::steps::belongs(
                    ctx,
                    space,
                    outcome.statement.request_id,
                    outcome.statement.attempt_id,
                    outcome.statement.effect_id,
                )?
            {
                return Err(gap());
            }
            crate::label_state::record_event(ctx, space, &EvidenceEvent::Outcome(outcome.clone()))?;
            // Project the terminal fact for PB5 only. A definite refusal
            // does not append a reconciliation or authorize another epoch.
            if let Some(decision) = outcome_decision(outcome.statement.status) {
                remember_settlement(ctx, space, outcome.statement.attempt_id, decision)?;
            }
            crate::effect::replay::changed(ctx.tx, space, outcome.statement.request_id);
            ctx.tx.put(
                OUTCOME,
                &outcome_key(space, outcome.statement.attempt_id),
                &outcome,
            )?;
        }
        EvidenceEvent::Reconciliation(record) => {
            record.verify(&historical_signer(
                ctx,
                record.statement.reconciler,
                &record,
            )?)?;
            // An ordinary resolution must follow the attempt in this authenticated
            // journal. A surviving copy on this endpoint cannot fill that gap.
            if record.statement.ceremony.is_none() {
                let shown: Option<[u8; 32]> = ctx
                    .tx
                    .get(SHOWN, &outcome_key(space, record.statement.attempt_id))?;
                let nonce: [u8; 32] = ctx.tx.get(NONCE, space.as_bytes())?.ok_or_else(gap)?;
                if shown != Some(nonce) {
                    return crate::effect::record_former_decision(ctx, space, &record);
                }
            }
            // Reconciliation authority is current policy, unlike the historical fact that an
            // attempt happened. A retired reconciler cannot resolve an effect, but must not
            // prevent the authenticated journal from completing (§10.3–10.4, §19).
            if let Err(error) = crate::effect::apply_reconciliation(ctx, space, &record) {
                match error.outcome() {
                    Outcome::NotAdmitted | Outcome::PolicyDenied => {
                        // Whoever decided may not decide any more, but it was decided: a token
                        // must not decide otherwise (§20.1).
                        crate::effect::record_former_decision(ctx, space, &record)?;
                        rtk_env::log::note!(
                            Info,
                            rtk_env::log::Step::Journal,
                            "ignored a historical reconciliation",
                            space,
                            outcome = error.outcome()
                        );
                    }
                    _ => return Err(error),
                }
            } else {
                remember_settlement(
                    ctx,
                    space,
                    record.statement.attempt_id,
                    record.statement.resolution,
                )?;
            }
        }
        EvidenceEvent::ApprovalConsumption(consumption) => {
            crate::approval::restore_consumption(
                ctx.tx,
                &[consumption.approval].into_iter().collect(),
                space,
                consumption.request_id,
            )?;
        }
    }
    Ok(())
}
