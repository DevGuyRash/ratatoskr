//! Authenticated evidence-journal replay shared by native and gateway endpoints (§4.6, §19).
use crate::{BrokerError, BrokerResult, context::Shared};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_proto::{Frame, Scope, Signed, Statement};
use rtk_store::{JournalApplier, JournalStore, PrimaryStore};
use rtk_types::{Outcome, SpaceId};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// A bounded sync request, authenticated by the member's session and device signature.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SyncRequest {
    pub space: SpaceId,
    pub nonce: [u8; 32],
    pub after: u64,
}
impl Statement for SyncRequest {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.gateway.sync-request/1", KeyClass::Device)
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EvidenceHead {
    pub space: SpaceId,
    pub nonce: [u8; 32],
    pub head: rtk_proto::JournalHead,
    pub at: rtk_types::Timestamp,
    pub claims: std::collections::BTreeMap<rtk_types::RequestId, rtk_types::Generation>,
}
impl Statement for EvidenceHead {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.evidence-head", KeyClass::Broker)
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EvidencePage {
    pub entries: Vec<rtk_proto::JournalEntry>,
    pub head: Signed<EvidenceHead>,
}

/// Decode the broker's recorded evidence domains without inventing a second effect evaluator.
/// E1 ledger settlements contain no external attempt; their approvals remain broker-owned.
pub fn evidence_event(
    entry: &rtk_proto::JournalEntry,
) -> BrokerResult<Option<rtk_proto::EvidenceEvent>> {
    if let Ok(event) = rtk_proto::EvidenceEvent::from_body(entry.body()) {
        if event.dedup_key()? != entry.dedup_key() {
            return Err(BrokerError::refused(Outcome::Malformed));
        }
        return Ok(Some(event));
    }
    let envelope: crate::e1::Envelope = crate::wire::decode(entry.body())?;
    if crate::e1::key(envelope.e1.item.dedup_key) != entry.dedup_key() {
        return Err(BrokerError::refused(Outcome::Malformed));
    }
    Ok(None)
}
async fn sync_rights<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: crate::Caller,
    space: SpaceId,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let (reply, response) = tokio::sync::oneshot::channel();
    crate::space::handle(shared, space).submit(
        crate::space::Command::Rights { caller, reply },
        rtk_types::DurationMs::from_secs(1),
    )?;
    let rights = response
        .await
        .map_err(|_| BrokerError::refused(Outcome::TargetUnavailable))??;
    if !crate::policy::holds(&rights, "read") {
        return Err(BrokerError::not_found());
    }
    Ok(())
}
/// The existing evidence-journal replay, also used by native endpoint resynchronization.
pub(crate) async fn handle<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &crate::Caller,
    frame: &Frame,
) -> BrokerResult<Frame>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if shared.journals.mode() != crate::ServingMode::Serving {
        return Err(BrokerError::refused(Outcome::OutcomeUnknown {
            reason: Some(rtk_types::UnknownReason::EvidenceGap),
        }));
    }
    let signed: Signed<SyncRequest> = crate::wire::decode(&frame.body)?;
    let query = signed.verify(&caller.key)?;
    sync_rights(shared, caller.clone(), query.space).await?;
    let head = shared
        .journals
        .evidence
        .head(Scope::Space(query.space))
        .await?;
    if query.after > head.position {
        return Err(BrokerError::refused(Outcome::JournalUnavailable));
    }
    let entries = shared
        .journals
        .evidence
        .read_from(
            Scope::Space(query.space),
            query.after.saturating_add(1),
            128,
        )
        .await?
        .into_iter()
        .take_while(|e| e.position() <= head.position)
        .collect();
    let mut claims = std::collections::BTreeMap::new();
    for (space, claim) in shared
        .journals
        .primary
        .claims_since(rtk_types::Timestamp::UNIX_EPOCH)
        .await?
    {
        if space == query.space {
            claims
                .entry(claim.request)
                .and_modify(|generation: &mut rtk_types::Generation| {
                    *generation = (*generation).max(claim.generation)
                })
                .or_insert(claim.generation);
        }
    }
    if claims.len() > 4096 {
        return Err(BrokerError::refused(Outcome::Overloaded));
    }
    let head = EvidenceHead {
        space: query.space,
        nonce: query.nonce,
        head,
        at: shared.now(),
        claims,
    };
    let key = shared.keys.signing().clone();
    let head = shared
        .journals
        .compute()
        .submit(move || Signed::sign(head, &key))?
        .await??;
    Ok(Frame {
        cap: frame.cap.clone(),
        op: frame.op.clone(),
        corr: frame.corr,
        body: rtk_codec::to_vec(&EvidencePage { entries, head })?,
    })
}
