//! Authenticated evidence-journal replay shared by native and gateway endpoints (§4.6, §19).
use crate::{BrokerError, BrokerResult, context::Shared};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_proto::{Frame, Scope, Signed, Statement};
use rtk_store::{ApplyTxn, JournalApplier, JournalKind, JournalStore, PrimaryStore};
use rtk_types::{Outcome, SpaceId};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, sync::Arc};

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
/// Signed replay and claim snapshot. The primary's outstanding restore
/// marks remain authoritative even after missing journal objects return.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceHead {
    pub space: SpaceId,
    pub nonce: [u8; 32],
    pub head: rtk_proto::JournalHead,
    pub at: rtk_types::Timestamp,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub gaps: BTreeSet<rtk_types::RequestId>,
    pub claims: std::collections::BTreeMap<rtk_types::RequestId, rtk_types::Generation>,
}
impl Statement for EvidenceHead {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.evidence-head", KeyClass::Broker)
    }
}
/// Asks whether a request is still marked (§19 step 4), including while
/// an incomplete evidence journal prevents the broker recording its marks.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GapRequest {
    pub space: SpaceId,
    pub request: rtk_types::RequestId,
}
impl Statement for GapRequest {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.endpoint.evidence-gap/1", KeyClass::Device)
    }
}
pub const EVIDENCE_GAP: &str = "endpoint.evidence-gap";
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EvidencePage {
    pub entries: Vec<rtk_proto::JournalEntry>,
    pub head: Signed<EvidenceHead>,
}

/// §9.2. From the verified journal chain, a signed 2xx observation. A ping
/// reports aggregate activity, so it is never evidence against one message.
pub fn ping_response(
    entry: &rtk_proto::JournalEntry,
) -> BrokerResult<Option<(rtk_types::RegistrationId, rtk_types::Timestamp)>> {
    Ok(crate::ping_hook::Evidence::from_entry(entry)?.and_then(|event| event.response()))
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
    // Restore marks advance the chain. The endpoint asks for the current
    // decision through EVIDENCE_GAP, which also sees later reconciliation.
    if crate::journal::gap_record(entry)?.is_some()
        || crate::ping_hook::Evidence::from_entry(entry)?.is_some()
    {
        return Ok(None);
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
fn relevant_claims(
    claims: impl IntoIterator<Item = rtk_store::SeqClaim>,
    executor: rtk_types::DeviceId,
) -> std::collections::BTreeMap<rtk_types::RequestId, rtk_types::Generation> {
    let mut relevant = std::collections::BTreeMap::new();
    for claim in claims {
        if claim.generation.0 != 0 && claim.closed_at.is_none() && claim.executor == executor {
            relevant
                .entry(claim.request)
                .and_modify(|generation: &mut rtk_types::Generation| {
                    *generation = (*generation).max(claim.generation)
                })
                .or_insert(claim.generation);
        }
    }
    relevant
}

/// Whether the request is marked, or this broker cannot show its evidence journal complete at all.
pub(crate) async fn gap<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &crate::Caller,
    frame: &Frame,
) -> BrokerResult<Frame>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let signed: Signed<GapRequest> = crate::wire::decode(&frame.body)?;
    let query = signed.verify(&caller.key)?;
    sync_rights(shared, caller.clone(), query.space).await?;
    let marked = shared.journals.mode() != crate::ServingMode::Serving
        || shared
            .journals
            .primary
            .state(
                JournalKind::Evidence,
                Scope::Space(query.space),
                rtk_store::evidence_gap_id(query.request),
            )
            .await?
            .is_some();
    Ok(Frame {
        cap: frame.cap.clone(),
        op: frame.op.clone(),
        corr: frame.corr,
        body: rtk_codec::to_vec(&marked)?,
    })
}

/// The existing evidence-journal replay, also used by native endpoint resynchronization.
pub(crate) async fn handle<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &crate::Caller,
    frame: &Frame,
    visibility: &crate::session::Visibility,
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
    visibility.established().await;
    // Taken first: what is appended from here on may be missing below, and the proof must not cover it.
    let at = shared.now();
    let mut head = shared
        .journals
        .evidence
        .head(Scope::Space(query.space))
        .await?;
    if query.after > head.position {
        return Err(BrokerError::refused(Outcome::JournalUnavailable));
    }
    let entries: Vec<rtk_proto::JournalEntry> = shared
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
    // Claim evidence is needed only for work that can still resume on this endpoint. Closed
    // claims are already represented by their terminal evidence, and claims held by another
    // device cannot authorize this caller after a restore. Compute the bounded final-page
    // summary only once; intermediate journal pages carry no duplicate claim inventory.
    let final_page = entries
        .last()
        .is_none_or(|entry| entry.position() >= head.position);
    let mut gaps = std::collections::BTreeSet::new();
    let claims = if final_page {
        let mut tx = shared
            .journals
            .primary
            .begin_apply(JournalKind::Evidence, Scope::Space(query.space), None)
            .await?;
        // A reader can reconcile another holder's request. Include the same
        // outstanding decisions for everyone allowed to replay this space,
        // but keep the claim proof specific to the requesting device.
        let all = tx.claims().await?;
        // The backup may predate a claim whose mark was in a returned journal.
        gaps.extend(rtk_store::locked_evidence_marks(&mut tx).await?.into_keys());
        // Somebody else's device can have the same number. Its key tells its claims apart.
        let roster: Option<crate::wire::Roster> = tx
            .get_sequenced(rtk_store::StateTable::Registers, crate::space::roster_key())
            .await?
            .map(|bytes| crate::wire::decode(&bytes))
            .transpose()?;
        let others: BTreeSet<_> = roster
            .iter()
            .flat_map(|roster| roster.members.values())
            .filter(|entry| {
                entry.principal != caller.principal
                    && entry.certificate.statement.device == caller.device
            })
            .map(|entry| entry.key().to_bytes())
            .collect();
        drop(tx);
        // Nor what came before a claim that was made since. The caller goes on reading to this head.
        head = shared
            .journals
            .evidence
            .head(Scope::Space(query.space))
            .await?;
        relevant_claims(
            all.into_iter()
                .filter(|claim| !others.contains(&claim.executor_key.to_bytes())),
            caller.device,
        )
    } else {
        std::collections::BTreeMap::new()
    };
    let head = EvidenceHead {
        space: query.space,
        nonce: query.nonce,
        head,
        at,
        gaps,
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

#[cfg(test)]
mod tests {
    use super::relevant_claims;
    use rtk_crypto::{KeyClass, OsRng, SigningKey};
    use rtk_store::SeqClaim;
    use rtk_types::{DeviceId, EffectClass, Generation, RequestId, Timestamp};

    #[test]
    fn closed_claim_history_does_not_overload_evidence_summary() {
        let executor = DeviceId::from_bytes([2; 16]);
        let key = SigningKey::generate(&mut OsRng, KeyClass::Device).verifying_key();
        let mut claims = Vec::with_capacity(4098);
        for index in 0..4097u64 {
            let mut request = [0; 16];
            request[..8].copy_from_slice(&index.to_be_bytes());
            claims.push(SeqClaim {
                request: RequestId::from_bytes(request),
                generation: Generation(1),
                executor,
                executor_key: key,
                effect_class: EffectClass::E1,
                claimable_at: Timestamp::UNIX_EPOCH,
                closed_at: Some(Timestamp::from_millis(1)),
            });
        }
        assert!(relevant_claims(claims, executor).is_empty());
    }

    #[test]
    fn active_claim_history_is_filtered_to_the_calling_executor_without_a_count_cap() {
        let executor = DeviceId::from_bytes([4; 16]);
        let key = SigningKey::generate(&mut OsRng, KeyClass::Device).verifying_key();
        let claims = (0..4097u64).map(|index| {
            let mut request = [0; 16];
            request[..8].copy_from_slice(&index.to_be_bytes());
            SeqClaim {
                request: RequestId::from_bytes(request),
                generation: Generation(1),
                executor,
                executor_key: key,
                effect_class: EffectClass::E1,
                claimable_at: Timestamp::UNIX_EPOCH,
                closed_at: None,
            }
        });
        assert_eq!(relevant_claims(claims, executor).len(), 4097);
    }

    #[test]
    fn active_claims_drop_foreign_executor_even_at_a_newer_generation() {
        let executor = DeviceId::from_bytes([6; 16]);
        let foreign = DeviceId::from_bytes([7; 16]);
        let key = SigningKey::generate(&mut OsRng, KeyClass::Device).verifying_key();
        let request = RequestId::from_bytes([8; 16]);
        let own = SeqClaim {
            request,
            generation: Generation(1),
            executor,
            executor_key: key,
            effect_class: EffectClass::E1,
            claimable_at: Timestamp::UNIX_EPOCH,
            closed_at: None,
        };
        let mut foreign_claim = own.clone();
        foreign_claim.executor = foreign;
        assert!(relevant_claims([foreign_claim.clone()], executor).is_empty());
        foreign_claim.generation = Generation(2);
        assert!(relevant_claims([foreign_claim.clone()], executor).is_empty());
        let claims = relevant_claims([own, foreign_claim], executor);
        assert_eq!(claims, [(request, Generation(1))].into());
    }
}
