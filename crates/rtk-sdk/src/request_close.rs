//! Burns that follow a request's closure (PRD §6.5, §8.4 `on-operational-close` and
//! `on-dispute-close`, §8.6).
//!
//! What this endpoint still shows is decided by the request's own lifecycle, which it derives from
//! the sealed statements. The sequencer sees only the state changes that signed headers claim, so
//! a tombstone is checked against those. Where the two differ, because a named authority accepted
//! or an operator force-closed, a tombstone from the sequencer deletes nothing here and the
//! lifecycle decides alone.
use rtk_proto::{PublicHeader, SignedAnnotation, SignedHeader, Tombstone};
use rtk_retention::integrity::RequestClosure;
use rtk_retention::request::RequestTimeline;
use rtk_types::{BurnTrigger, HeaderDigest, RequestId, Seq, SpaceId, Timestamp};

use crate::Result;
use crate::receive::MessageRecord;
use crate::store::Tx;

const TIMELINE: &str = "request-timeline";
const STATEMENT: &str = "request-close-statement";

fn statement_key(space: SpaceId, request: RequestId, header: HeaderDigest) -> Vec<u8> {
    let mut key = crate::request::key(space, request).to_vec();
    key.extend_from_slice(header.as_bytes());
    key
}

/// Keep a state change that was sequenced and accepted here.
pub(crate) fn record(
    tx: &Tx<'_>,
    annotation: &SignedAnnotation,
    header: &SignedHeader,
) -> Result<()> {
    let Some(change) = header.statement.claimed_state_change else {
        return Ok(());
    };
    let (space, request) = (header.statement.space, header.statement.subject_request());
    let key = crate::request::key(space, request);
    let before = tx
        .get::<RequestTimeline>(TIMELINE, &key)?
        .unwrap_or_default();
    let mut timeline = before;
    let annotated = &annotation.statement;
    timeline.record(change, annotated.header_digest, annotated.delivered_at);
    if timeline == before {
        return Ok(());
    }
    tx.put(TIMELINE, &key, &timeline)?;
    tx.put(
        STATEMENT,
        &statement_key(space, request, annotated.header_digest),
        &annotated.seq,
    )
}

/// When `trigger` fired for a message with `header`, if the request it belongs to closed by `now`.
pub(crate) fn fired_at(
    tx: &Tx<'_>,
    header: &PublicHeader,
    trigger: BurnTrigger,
    now: Timestamp,
) -> Result<Option<Timestamp>> {
    let request = header.subject_request();
    let timeline = tx
        .get::<RequestTimeline>(TIMELINE, &crate::request::key(header.space, request))?
        .unwrap_or_default();
    let stated = timeline.closes_at(trigger)?.filter(|at| *at <= now);
    let Some(held) = crate::request::load(tx, header.space, request)? else {
        return Ok(stated);
    };
    let mut lifecycle = crate::request_lifecycle::ensure(tx, &held)?;
    Ok(match trigger {
        // A dead-lettered request burned its inputs even if it is redriven afterwards.
        BurnTrigger::OnOperationalClose => stated.or(lifecycle.closed_at().filter(|at| *at <= now)),
        _ => {
            lifecycle.tick(now.max(lifecycle.observed_at()))?;
            lifecycle.terminal().then_some(now)
        }
    })
}

/// The closure `tombstone` claims for `held`, with the statements that make it up, as this
/// endpoint's own log tells it. `None` when the log does not say the same.
pub(crate) fn closure(
    tx: &Tx<'_>,
    held: &MessageRecord,
    tombstone: &Tombstone,
) -> Result<Option<(RequestClosure, Vec<MessageRecord>)>> {
    let header = &held.header.statement;
    let request = header.subject_request();
    let Some(timeline) =
        tx.get::<RequestTimeline>(TIMELINE, &crate::request::key(header.space, request))?
    else {
        return Ok(None);
    };
    let classes = &header.burn_class.triggers;
    for trigger in [BurnTrigger::OnOperationalClose, BurnTrigger::OnDisputeClose] {
        if !classes.triggers().contains(&trigger) {
            continue;
        }
        let Some(closure) = timeline.closure(request, trigger, tombstone.time)? else {
            continue;
        };
        if closure.authorization() != tombstone.burn_authorization
            || fired_at(tx, header, trigger, tombstone.time)?.is_none()
        {
            continue;
        }
        let mut statements = Vec::new();
        for digest in &closure.transitions {
            let Some(seq) =
                tx.get::<Seq>(STATEMENT, &statement_key(header.space, request, *digest))?
            else {
                return Ok(None);
            };
            match crate::receive::message(tx, header.space, seq)? {
                Some(statement) => statements.push(statement),
                None => return Ok(None),
            }
        }
        return Ok(Some((closure, statements)));
    }
    Ok(None)
}
