//! Closure authority for new members without message history (PRD §6.5, §7.3, §8.4, §8.6).
//! Only the recipient's signed Welcome carries these headers. They never enter history,
//! the request inbox, or the space-wide digest.
use std::collections::{BTreeMap, BTreeSet};

use rtk_proto::{SignedAnnotation, SignedHeader};
use rtk_retention::request::{RequestParties, RequestTimeline};
use rtk_types::{BurnTrigger, DeviceId, Kind, Outcome, PrincipalId, RequestId, Seq, SpaceId};
use serde::{Deserialize, Serialize};

use super::{DEPENDENT, PARTIES, TIMELINE, dependent_key};
use crate::Result;
use crate::endpoint::Ctx;
use crate::store::Tx;

pub(super) const ORIGIN: &str = "request-original-pool";
pub(super) const PROOF: &str = "request-authority-header";
type Pool = BTreeSet<DeviceId>;
pub(crate) type Requests = BTreeMap<RequestId, Evidence>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Evidence {
    initial: Pool,
    parties: RequestParties,
    timeline: RequestTimeline,
    steps: Vec<Proof>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Proof {
    pub(crate) header: SignedHeader,
    pub(crate) annotation: SignedAnnotation,
    pub(crate) sender: PrincipalId,
}

pub(super) fn remember(
    tx: &Tx<'_>,
    annotation: &SignedAnnotation,
    header: &SignedHeader,
    sender: PrincipalId,
) -> Result<()> {
    let h = &header.statement;
    tx.put(
        PROOF,
        &dependent_key(h.space, h.subject_request(), annotation.statement.seq),
        &Proof {
            header: header.clone(),
            annotation: annotation.clone(),
            sender,
        },
    )
}

/// Keep the Welcome bounded. Omit whole requests, never a prefix of a lease or closure.
pub(crate) fn capture(
    ctx: &Ctx<'_>,
    space: SpaceId,
    recipient: PrincipalId,
    at: rtk_types::Timestamp,
    room: usize,
) -> Result<Requests> {
    let record = crate::space::load(ctx.tx, space)?;
    let mut requests = Requests::new();
    let mut left = room.min(128 * 1024);
    let mut after = None;
    loop {
        let page = ctx.tx.scan_after::<(RequestId, Pool)>(
            ORIGIN,
            space.as_bytes(),
            after.as_deref(),
            32,
        )?;
        if page.is_empty() {
            break;
        }
        'request: for (key, (id, initial)) in page {
            after = Some(key.clone());
            let Some(parties) = ctx.tx.get::<RequestParties>(PARTIES, &key)? else {
                continue;
            };
            let timeline = ctx
                .tx
                .get::<RequestTimeline>(TIMELINE, &key)?
                .unwrap_or_default();
            if timeline
                .closes_at(BurnTrigger::OnDisputeClose)?
                .is_some_and(|end| end <= at)
                && ctx
                    .tx
                    .scan_after::<()>(DEPENDENT, &key, None, 1)?
                    .is_empty()
            {
                continue;
            }
            let mut steps = Vec::new();
            let mut cursor = None;
            let mut size = rtk_codec::to_vec(&initial)?.len();
            loop {
                let proofs = ctx
                    .tx
                    .scan_after::<Proof>(PROOF, &key, cursor.as_deref(), 16)?;
                if proofs.is_empty() {
                    break;
                }
                for (position, proof) in proofs {
                    if !crate::ops::addressed(ctx.tx, &record, &proof.header.statement, recipient)?
                    {
                        continue 'request;
                    }
                    size += rtk_codec::to_vec(&proof)?.len();
                    if size > left {
                        continue 'request;
                    }
                    steps.push(proof);
                    cursor = Some(position);
                }
            }
            if steps
                .first()
                .is_none_or(|proof| proof.header.statement.kind != Kind::Request)
            {
                continue;
            }
            let evidence = Evidence {
                initial,
                parties,
                timeline,
                steps,
            };
            let size = rtk_codec::to_vec(&(id, &evidence))?.len();
            if size <= left {
                left -= size;
                requests.insert(id, evidence);
            }
        }
    }
    Ok(requests)
}

/// Replace the authority of an earlier stay. Keep its timeline for already held messages.
/// An inconsistent or incomplete request cannot authorize accepting dependent content.
pub(crate) fn install(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    commit: Seq,
    requests: &Requests,
) -> Result<()> {
    ctx.tx.delete_prefix(PARTIES, space.as_bytes())?;
    for (&id, evidence) in requests {
        ctx.tx.raw().execute_batch("SAVEPOINT request_evidence")?;
        if crate::receive::verdict(replay(ctx, space, commit, id, evidence))?.is_ok() {
            ctx.tx.raw().execute_batch("RELEASE request_evidence")?;
        } else {
            ctx.tx
                .raw()
                .execute_batch("ROLLBACK TO request_evidence; RELEASE request_evidence")?;
        }
    }
    Ok(())
}

fn replay(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    commit: Seq,
    id: RequestId,
    evidence: &Evidence,
) -> Result<()> {
    let key = crate::request::key(space, id);
    let record = crate::space::load(ctx.tx, space)?;
    let me = ctx.principal()?;
    if let Some((_, pool)) = ctx.tx.get::<(RequestId, Pool)>(ORIGIN, &key)?
        && pool != evidence.initial
    {
        return Err(Outcome::HeaderMismatch.into());
    }
    let old = ctx
        .tx
        .scan_after::<Proof>(PROOF, &key, None, evidence.steps.len() + 1)?;
    if old
        .iter()
        .map(|(_, p)| p)
        .ne(evidence.steps.iter().take(old.len()))
    {
        return Err(Outcome::HeaderMismatch.into());
    }
    if let Some(held) = crate::request::load(ctx.tx, space, id)?
        && evidence
            .steps
            .first()
            .is_none_or(|origin| origin.header != held.header)
    {
        return Err(Outcome::HeaderMismatch.into());
    }
    ctx.tx.delete_prefix(PROOF, &key)?;
    ctx.tx.delete(TIMELINE, &key)?;
    let mut prev = Seq(0);
    for proof in &evidence.steps {
        let h = &proof.header.statement;
        let a = &proof.annotation.statement;
        if h.space != space
            || h.subject_request() != id
            || a.space != space
            || (prev == Seq(0)) != (h.kind == Kind::Request)
            || a.seq <= prev
            || a.seq >= commit
            || a.delivered_at > ctx.now
            || a.header_digest != proof.header.digest()?
            || !crate::ops::addressed(ctx.tx, &record, h, me)?
            || crate::receive::shown(ctx.tx, space, a.seq)?
                .is_some_and(|known| !known.statement.same_item(a))
        {
            return Err(Outcome::HeaderMismatch.into());
        }
        crate::sequencer::verify_item(ctx, &proof.annotation)?;
        let keys = crate::facts::device_keys_at(
            ctx.tx,
            a.delivered_at,
            &ctx.inner.trust,
            proof.sender,
            h.sender_device,
        )?;
        crate::facts::verify_with_one(&proof.header, &keys)?;
        super::apply(
            ctx,
            &proof.annotation,
            &proof.header,
            proof.sender,
            false,
            Some(&evidence.initial),
        )?;
        if !ctx.tx.exists(PROOF, &dependent_key(space, id, a.seq))? {
            return Err(Outcome::HeaderMismatch.into());
        }
        prev = a.seq;
    }
    if ctx.tx.get::<RequestParties>(PARTIES, &key)? != Some(evidence.parties)
        || ctx
            .tx
            .get::<RequestTimeline>(TIMELINE, &key)?
            .unwrap_or_default()
            != evidence.timeline
    {
        return Err(Outcome::HeaderMismatch.into());
    }
    Ok(())
}
