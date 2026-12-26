//! Authenticated L3 handlers installed by the normal broker launcher. LinkStore owns
//! serving, consumption, fencing and replay decisions; the broker supplies live authority.
use crate::context::Shared;
use crate::links::deposits::{MAX_CIPHERTEXT, Posters};
use crate::{BrokerError, BrokerResult, FrameService, ServiceRequest};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_links::{
    gateway::{PostAnswer, PostRequest, ReadRequest},
    machine::ActionFacts,
    queue::{PostResult, Standing},
    serving::BrokerSigner,
};
use rtk_proto::{Frame, Refused, Scope, Signed, Statement};
use rtk_store::{ApplyTxn, JournalApplier, JournalKind, JournalStore, PrimaryStore, StateTable};
use rtk_types::{HasOutcome, Outcome, SpaceId};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, OnceLock, Weak};

pub const CAPABILITY: &str = "link.l3";
pub const READ: &str = "gateway.read";
pub const POST: &str = "gateway.post";
/// Asks how a post stands. Its body is the post's own claim.
pub const STANDING: &str = "gateway.post-standing";
pub const CREATE: &str = "link.create";
pub const INSPECT: &str = "gateway.inspect";

/// A device-signed package transports the gateway's claim and the deposit it sealed to the box's
/// receiver. It contains neither the reader's bearer nor plaintext.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayPost {
    pub claim: Signed<PostRequest>,
    pub deposit: rtk_links::dropbox::Deposit,
}
impl Statement for GatewayPost {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.gateway.post-package/1", KeyClass::Device)
    }
}

pub(crate) struct Handler<P, J> {
    shared: OnceLock<Weak<Shared<P, J>>>,
    posters: Arc<Posters>,
}
pub(crate) fn register<P, J>(
    router: &mut crate::router::Router,
    posters: Arc<Posters>,
) -> BrokerResult<Arc<Handler<P, J>>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let handler = Arc::new(Handler {
        shared: OnceLock::new(),
        posters,
    });
    for op in [
        READ,
        POST,
        STANDING,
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
            STANDING => {
                let r: Signed<PostRequest> = crate::wire::decode(&request.frame.body)?;
                (r.statement.space, r.statement.link)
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
        let restore = rtk_store::RestoreDecision::Serve;
        let store = crate::links::store(&shared, space, &restore)?;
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
                if !shared.limiter.allow_identity(
                    "links.create",
                    &request.caller,
                    shared.rates.link_creations,
                    &shared.rates,
                    shared.now(),
                ) {
                    return Err(BrokerError::refused(Outcome::Overloaded));
                }
                let ledger =
                    crate::links::creation_ledger(&shared.journals.evidence, &signed.statement)
                        .await?;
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
                if package.deposit.ciphertext.len() > MAX_CIPHERTEXT {
                    return Err(BrokerError::not_found());
                }
                let claim = package.claim.statement.clone();
                // The frames of a session are answered in their order. Waiting here for the
                // receiver would hold up everything else between this gateway and its broker, so
                // the gateway asks how its post stands.
                let posted = store
                    .post_through_gateway(
                        package.claim,
                        request.caller.certificate.statement.clone(),
                        package.deposit,
                        &facts,
                        &signer,
                    )
                    .await
                    .map_err(|e| BrokerError::from_outcome(&e))?;
                self.posters.note(space);
                let unknown = || BrokerError::refused(Outcome::OutcomeUnknown { reason: None });
                let standing = match posted {
                    PostResult::Refused => return Err(BrokerError::not_found()),
                    PostResult::InDoubt => return Err(unknown()),
                    PostResult::Stands(_, standing) => standing,
                };
                // It is there, whatever keeps this broker from saying how it stands.
                let answer = answer(&store, claim, Some(standing), &signer)
                    .await
                    .map_err(|_| unknown())?;
                rtk_codec::to_vec(&answer)?
            }
            STANDING => {
                let signed: Signed<PostRequest> = crate::wire::decode(&request.frame.body)?;
                let key = request.caller.key;
                let claim = shared
                    .journals
                    .compute()
                    .submit(move || signed.verify(&key).cloned())?
                    .await??;
                let standing = store
                    .gateway_standing(&claim, request.caller.principal)
                    .await
                    .map_err(|e| BrokerError::from_outcome(&e))?;
                rtk_codec::to_vec(&answer(&store, claim, standing, &signer).await?)?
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
/// What the gateway is told of the post that `claim` names.
async fn answer<P, J>(
    store: &rtk_links::serving::LinkStore<'_, P, J>,
    claim: PostRequest,
    standing: Option<Standing>,
    signer: &BrokerSigner<'_>,
) -> BrokerResult<PostAnswer>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    Ok(match standing {
        None => PostAnswer::Gone,
        Some(Standing::Waiting) => PostAnswer::Waiting,
        Some(Standing::Redeemed { redemption, .. }) => PostAnswer::Redeemed(
            store
                .post_permit(claim, redemption, signer)
                .await
                .map_err(|e| BrokerError::from_outcome(&e))?,
        ),
    })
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
    let mut facts = crate::links::facts(shared, d).await?;
    // The named gateway attests its private checks with the signed claim.
    facts.delegate_authorized = true;
    Ok(facts)
}
impl<P, J> FrameService for Handler<P, J>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    fn handle(&self, request: ServiceRequest) -> crate::Pending<'_, Vec<Frame>> {
        Box::pin(async move {
            let operation = self.process(&request);
            let result = match request.frame.op.as_str() {
                READ | INSPECT => crate::links::lookup_frame(operation, Outcome::NotFound).await,
                POST | STANDING => {
                    crate::links::lookup_frame(operation, Outcome::TargetUnavailable).await
                }
                _ => operation.await,
            };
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
    let restore = rtk_store::RestoreDecision::Serve;
    let store = crate::links::store(shared, space, &restore)?;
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
