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
pub(crate) async fn roster<P, J>(
    shared: &Shared<P, J>,
    space: SpaceId,
) -> BrokerResult<crate::wire::Roster>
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

pub use crate::endpoint_evidence::{EvidenceHead, EvidencePage, SyncRequest, evidence_event};

async fn sync_evidence<P, J>(
    shared: &Arc<Shared<P, J>>,
    request: &ServiceRequest,
) -> BrokerResult<Frame>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    crate::endpoint_evidence::handle(shared, &request.caller, &request.frame).await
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

/// Metadata-only inspection after the session has checked the caller's current read right.
pub(crate) async fn diagnostic<P, J>(
    shared: &Arc<Shared<P, J>>,
    space: SpaceId,
    link: rtk_types::LinkId,
) -> BrokerResult<crate::wire::LinkDiagnostic>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let lease = shared
        .leases
        .held(Scope::Space(space))
        .ok_or(BrokerError::refused(Outcome::Fenced))?;
    if shared.journals.mode() != crate::ServingMode::Serving {
        return Err(BrokerError::refused(Outcome::JournalUnavailable));
    }
    let pending = PendingDeposits::default();
    let restore = rtk_store::RestoreDecision::Serve;
    let store = LinkStore {
        primary: &shared.journals.primary,
        authority: &shared.journals.authority,
        space,
        lease,
        restore: &restore,
        clock: shared.clock.as_ref(),
        pending_deposits: &pending,
        apply: crate::journal::apply_authority::<P::ApplyTxn>,
    };
    let row = store
        .inspect(link)
        .await
        .map_err(|error| BrokerError::from_outcome(&error))?;
    Ok(crate::wire::LinkDiagnostic {
        declaration: rtk_codec::to_vec(row.declaration())?,
        revoked: row.state(shared.clock.now()) == rtk_links::machine::State::Revoked,
        fetches: row.fetches(),
        redemptions: row.redemptions() as u64,
        ip_classes: row
            .ip_classes()
            .iter()
            .map(|(class, count)| (class.as_str().into(), *count))
            .collect(),
    })
}
