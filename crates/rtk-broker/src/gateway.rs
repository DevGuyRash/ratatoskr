//! Authenticated L3 handlers installed by the normal broker launcher. LinkStore owns
//! serving, consumption, fencing and replay decisions; the broker supplies live authority.
use crate::context::Shared;
use crate::{BrokerError, BrokerResult, FrameService, ServiceRequest};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_links::{
    gateway::{PostRequest, ReadRequest},
    machine::ActionFacts,
    serving::{BrokerSigner, LinkStore, PendingDeposits},
};
use rtk_proto::{Frame, Refused, Scope, Signed, Statement};
use rtk_store::{ApplyTxn, JournalApplier, JournalKind, JournalStore, PrimaryStore, StateTable};
use rtk_types::{HasOutcome, Outcome, SpaceId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::{Arc, OnceLock, Weak};

pub const CAPABILITY: &str = "link.l3";
pub const READ: &str = "gateway.read";
pub const POST: &str = "gateway.post";
pub const CREATE: &str = "link.create";
pub const INSPECT: &str = "gateway.inspect";

/// A device-signed package transports the claim, receiver-encrypted deposit and receiver's
/// signed screening. It contains neither the reader's bearer nor plaintext. The receiver
/// certificate is obtained from the current broker roster, not supplied as authority here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayPost {
    pub claim: Signed<PostRequest>,
    pub deposit: rtk_links::dropbox::Deposit,
    pub screened: rtk_links::dropbox::ScreenedDeposit,
}
impl Statement for GatewayPost {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.gateway.post-package/1", KeyClass::Device)
    }
}

pub(crate) struct Handler<P, J> {
    shared: OnceLock<Weak<Shared<P, J>>>,
    pending: PendingDeposits,
}
pub(crate) fn register<P, J>(router: &mut crate::router::Router) -> BrokerResult<Arc<Handler<P, J>>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let handler = Arc::new(Handler {
        shared: OnceLock::new(),
        pending: PendingDeposits::default(),
    });
    for op in [
        READ,
        POST,
        CREATE,
        INSPECT,
        "gateway.register",
        "gateway.startup",
        "gateway.evidence",
    ] {
        router.register(
            CAPABILITY
                .parse()
                .map_err(|_| BrokerError::Failed("gateway capability"))?,
            op,
            handler.clone(),
        )?;
    }
    Ok(handler)
}
impl<P, J> Handler<P, J>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    pub(crate) fn attach(&self, shared: &Arc<Shared<P, J>>) -> BrokerResult<()> {
        self.shared
            .set(Arc::downgrade(shared))
            .map_err(|_| BrokerError::Failed("gateway handler already attached"))
    }
    async fn process(&self, request: &ServiceRequest) -> BrokerResult<Frame> {
        let shared = self
            .shared
            .get()
            .and_then(Weak::upgrade)
            .ok_or(BrokerError::refused(Outcome::TargetUnavailable))?;
        shared.journals.require_not_fail_closed()?;
        if shared
            .is_revoked(request.caller.principal, request.caller.device)
            .await?
        {
            return Err(BrokerError::not_found());
        }
        if matches!(
            request.frame.op.as_str(),
            "gateway.register" | "gateway.startup"
        ) {
            return crate::endpoint_state::handle(&shared, &request.caller, &request.frame).await;
        }
        if request.frame.op == "gateway.evidence" {
            return sync_evidence(&shared, request).await;
        }
        let (space, link) = match request.frame.op.as_str() {
            READ => {
                let r: Signed<ReadRequest> = crate::wire::decode(&request.frame.body)?;
                (r.statement.space, r.statement.link)
            }
            POST => {
                let r: Signed<GatewayPost> = crate::wire::decode(&request.frame.body)?;
                (
                    r.statement.claim.statement.space,
                    r.statement.claim.statement.link,
                )
            }
            INSPECT => {
                let r: Signed<LinkLookup> = crate::wire::decode(&request.frame.body)?;
                r.verify(&request.caller.key)?;
                (r.statement.space, r.statement.link)
            }
            CREATE => {
                let r: Signed<rtk_links::wire::CreateRequest> =
                    crate::wire::decode(&request.frame.body)?;
                let d = r.statement.record.declaration();
                (d.space, d.link)
            }
            _ => return Err(BrokerError::refused(Outcome::CapabilityAbsent)),
        };
        // Loading the ordinary space actor repairs its scope and acquires its lease; it also
        // checks current membership. No independent gateway sequencer or policy is introduced.
        let (reply, response) = tokio::sync::oneshot::channel();
        crate::space::handle(&shared, space).submit(
            crate::space::Command::Rights {
                caller: request.caller.clone(),
                reply,
            },
            rtk_types::DurationMs::from_millis(shared.limits.retry_after_ms),
        )?;
        let rights = response
            .await
            .map_err(|_| BrokerError::refused(Outcome::TargetUnavailable))??;
        if !crate::policy::holds(&rights, "read") {
            return Err(BrokerError::not_found());
        }
        let lease = shared
            .leases
            .held(Scope::Space(space))
            .ok_or(BrokerError::refused(Outcome::Fenced))?;
        let restore = if shared.journals.mode() == crate::ServingMode::Serving {
            rtk_store::RestoreDecision::Serve
        } else {
            return Err(BrokerError::refused(Outcome::JournalUnavailable));
        };
        let store = LinkStore {
            primary: &shared.journals.primary,
            authority: &shared.journals.authority,
            space,
            lease,
            restore: &restore,
            clock: shared.clock.as_ref(),
            pending_deposits: &self.pending,
            apply: crate::journal::apply_authority::<P::ApplyTxn>,
        };
        let signer = BrokerSigner {
            id: shared.broker_id(),
            key: shared.keys.signing(),
            compute: shared.journals.compute().clone(),
        };
        let body = match request.frame.op.as_str() {
            INSPECT => {
                let row = store
                    .inspect(link)
                    .await
                    .map_err(|e| BrokerError::from_outcome(&e))?;
                if row.declaration().level != rtk_types::LinkLevel::L3
                    || row
                        .declaration()
                        .gateway
                        .as_ref()
                        .is_none_or(|g| g.principal != request.caller.principal)
                {
                    return Err(BrokerError::not_found());
                }
                rtk_codec::to_vec(&row)?
            }
            CREATE => {
                let signed: Signed<rtk_links::wire::CreateRequest> =
                    crate::wire::decode(&request.frame.body)?;
                let declaration = signed.statement.record.declaration();
                if declaration.level != rtk_types::LinkLevel::L3
                    || declaration.creator != request.caller.principal
                {
                    return Err(BrokerError::not_found());
                }
                // Only an actually journaled attempt supplies a creation ledger. Client-provided
                // attempt bytes alone never satisfy write-before-effect.
                let mut ledger = rtk_labels::DisclosureLedger::new(space);
                let mut history = rtk_labels::LabelHistory::new();
                let event =
                    rtk_proto::EvidenceEvent::Attempt(Box::new(signed.statement.attempt.clone()));
                let committed = shared
                    .journals
                    .evidence
                    .find_dedup(Scope::Space(space), event.dedup_key()?)
                    .await?
                    .ok_or(BrokerError::refused(Outcome::JournalUnavailable))?;
                if committed.body() != event.to_body()? {
                    return Err(BrokerError::refused(Outcome::JournalUnavailable));
                }
                ledger
                    .replay(event, rtk_types::Seq(committed.position()), &mut history)
                    .map_err(|e| BrokerError::from_outcome(&e))?;
                store
                    .create_request(
                        signed,
                        request.caller.certificate.statement.clone(),
                        ledger,
                        &signer.compute,
                    )
                    .await
                    .map_err(|e| BrokerError::from_outcome(&e))?;
                rtk_codec::to_vec(&link)?
            }
            READ => {
                let signed: Signed<ReadRequest> = crate::wire::decode(&request.frame.body)?;
                let row = store
                    .inspect(link)
                    .await
                    .map_err(|e| BrokerError::from_outcome(&e))?;
                let facts = facts(&shared, row.declaration()).await?;
                let permit = store
                    .authorize_gateway(
                        signed,
                        request.caller.certificate.statement.clone(),
                        async { Ok(facts) },
                        &signer,
                    )
                    .await
                    .map_err(|e| BrokerError::from_outcome(&e))?;
                rtk_codec::to_vec(&permit)?
            }
            POST => {
                let signed: Signed<GatewayPost> = crate::wire::decode(&request.frame.body)?;
                let key = request.caller.key;
                let package = shared
                    .journals
                    .compute()
                    .submit(move || signed.verify(&key).cloned())?
                    .await??;
                let row = store
                    .inspect(link)
                    .await
                    .map_err(|e| BrokerError::from_outcome(&e))?;
                let facts = facts(&shared, row.declaration()).await?;
                let receiver = roster(&shared, space)
                    .await?
                    .members
                    .get(&package.screened.receipt.statement.device)
                    .ok_or_else(BrokerError::not_found)?
                    .certificate
                    .statement
                    .clone();
                if shared
                    .is_revoked(receiver.principal, receiver.device)
                    .await?
                {
                    return Err(BrokerError::not_found());
                }
                let permit = store
                    .deposit_gateway(
                        package.claim,
                        request.caller.certificate.statement.clone(),
                        &package.deposit,
                        |_, _| async { Ok((package.screened, receiver)) },
                        async { Ok(facts) },
                        &signer,
                    )
                    .await
                    .map_err(|e| BrokerError::from_outcome(&e))?;
                rtk_codec::to_vec(&permit)?
            }
            _ => return Err(BrokerError::refused(Outcome::CapabilityAbsent)),
        };
        Ok(Frame {
            cap: request.frame.cap.clone(),
            op: request.frame.op.clone(),
            corr: request.frame.corr,
            body,
        })
    }
}
async fn roster<P, J>(shared: &Shared<P, J>, space: SpaceId) -> BrokerResult<crate::wire::Roster>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let mut tx = shared
        .journals
        .primary
        .begin_apply(JournalKind::Authority, Scope::Space(space), None)
        .await?;
    let bytes = tx
        .get_sequenced(StateTable::Registers, crate::space::roster_key())
        .await?
        .ok_or_else(BrokerError::not_found)?;
    crate::wire::decode(&bytes)
}
async fn facts<P, J>(
    shared: &Shared<P, J>,
    d: &rtk_links::machine::Declaration,
) -> BrokerResult<ActionFacts>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    shared.journals.settle(Scope::Space(d.space)).await?;
    let ended = shared
        .journals
        .authority_state(
            Scope::Space(d.space),
            crate::journal::link_ended_key(d.link),
        )
        .await?
        .is_some();
    let creator = roster(shared, d.space)
        .await?
        .members
        .get(&d.device)
        .is_some_and(|m| m.principal == d.creator);
    let revoked = shared.is_revoked(d.creator, d.device).await?;
    let mut burned = false;
    if let rtk_proto::ApprovalScope::Resolved(sources) = &d.scope {
        for (seq, _) in sources {
            burned |= shared
                .journals
                .authority_state(Scope::Space(d.space), crate::journal::burn_key(*seq))
                .await?
                .is_some();
        }
    }
    Ok(ActionFacts {
        creator_authorized: creator && !revoked && !ended,
        revoked_capabilities: BTreeSet::new(),
        visible: true,
        rate_allowed: true,
        burned,
        // Author consent, token revocation and delegate scope are private endpoint checks,
        // attested by the named gateway's signed request. Never inferred from a bearer here.
        author_allows: true,
        delegate_authorized: true,
        burn_synchronized: true,
    })
}
impl<P, J> FrameService for Handler<P, J>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    fn handle(&self, request: ServiceRequest) -> crate::Pending<'_, Vec<Frame>> {
        Box::pin(async move {
            let release = tokio::time::Instant::now() + std::time::Duration::from_millis(25);
            let result = self.process(&request).await;
            tokio::time::sleep_until(release).await;
            match result {
                Ok(frame) => vec![frame],
                Err(error) => Frame::wrap(
                    request.frame.corr,
                    &Refused {
                        outcome: error.outcome(),
                    },
                )
                .into_iter()
                .collect(),
            }
        })
    }
}

// SDK-owned wire statements. The broker is earlier in tier 3, so it consumes their
// canonical schema here without linking the SDK. The SDK's process integration verifies
// these signatures as its public DeviceState/StartupEvidence types.
pub use crate::endpoint_state::{DeviceState, EpochObservation, StartupEvidence, StartupQuery};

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

fn relevant_claims(
    claims: impl IntoIterator<Item = rtk_store::SeqClaim>,
    executor: rtk_types::DeviceId,
) -> std::collections::BTreeMap<rtk_types::RequestId, rtk_types::Generation> {
    let mut relevant = std::collections::BTreeMap::new();
    for claim in claims {
        if claim.closed_at.is_none() && claim.executor == executor {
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

async fn sync_evidence<P, J>(
    shared: &Arc<Shared<P, J>>,
    request: &ServiceRequest,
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
    let signed: Signed<SyncRequest> = crate::wire::decode(&request.frame.body)?;
    let query = signed.verify(&request.caller.key)?;
    sync_rights(shared, request.caller.clone(), query.space).await?;
    let head = shared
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
    let claims = if final_page {
        let mut tx = shared
            .journals
            .primary
            .begin_apply(JournalKind::Evidence, Scope::Space(query.space), None)
            .await?;
        let claims = tx.claims().await?;
        drop(tx);
        relevant_claims(claims, request.caller.device)
    } else {
        std::collections::BTreeMap::new()
    };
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
        cap: request.frame.cap.clone(),
        op: request.frame.op.clone(),
        corr: request.frame.corr,
        body: rtk_codec::to_vec(&EvidencePage { entries, head })?,
    })
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LinkLookup {
    pub space: SpaceId,
    pub link: rtk_types::LinkId,
}
impl Statement for LinkLookup {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.gateway.link-lookup/1", KeyClass::Device)
    }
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
