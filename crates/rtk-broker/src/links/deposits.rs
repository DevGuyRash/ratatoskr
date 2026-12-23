//! Drop-box deposits on the broker (PRD §13.5, §13.8): the public `POST` that carries age
//! ciphertext, and the receiving endpoint's four lifecycle ops (see [`rtk_links::deposits`]).
//!
//! A poster's request is admitted under the link's quota and the bearer credential, becomes a
//! durable [`Job`], and stays open while the receiving endpoint screens it. Nothing is
//! redeemed, receipted or served to the poster until the receiver's screened message is in
//! hand; the receiver's message is sequenced afterwards and the poster is told where it landed.
use super::{Handler, facts};
use crate::context::Shared;
use crate::{BrokerError, BrokerResult, ServiceRequest};
use rtk_links::{
    deposits::{
        DepositCommitted, DepositLanded, DepositPoll, DepositReject, DepositResult, DepositScreen,
        DepositStatus, DepositTask, MAX_TASKS, SecretDepositSubmission,
    },
    dropbox::{Deposit, DepositCredential, ScreenedDeposit},
    machine::LinkRecord,
    serving::{BrokerSigner, LinkStore, Method, ServeRequest},
};
use rtk_proto::{DedupKey, Scope, Signed};
use rtk_store::{ApplyTxn, JournalApplier, JournalKind, JournalStore, PrimaryStore, StateTable};
use rtk_types::{HasOutcome, LinkId, Outcome, RequestId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// How long the broker waits for the receiving endpoint to screen a deposit.
const SCREEN_WAIT: Duration = Duration::from_secs(25);
/// How long the poster waits after the redemption for the message to be sequenced.
const LAND_WAIT: Duration = Duration::from_secs(30);
/// Live jobs one space keeps; completed and expired ones are retired to make room.
const MAX_LIVE_JOBS: usize = 128;
/// Deposits being screened at once, across the broker.
const MAX_SCREENING: usize = 128;
/// Live jobs one link keeps, so that one holder of a box's URL cannot take the whole space's.
const MAX_LINK_JOBS: usize = 8;
/// The response to a deposit that was redeemed but has not yet landed in the space.
pub(crate) const PENDING_CONTENT: &str = rtk_links::deposits::PENDING_CONTENT;
/// The most ciphertext a deposit carries (one broker frame, with room for the envelope).
const MAX_CIPHERTEXT: usize = 700 * 1024;
/// The most job bytes one poll returns.
const MAX_POLL_BYTES: usize = 768 * 1024;

#[derive(Clone, Serialize, Deserialize)]
struct Job {
    task: DepositTask,
    ordinal: u32,
    expires: Timestamp,
    failed: Option<Outcome>,
    landed: Option<rtk_proto::SignedAnnotation>,
}

/// What the receiving endpoint answered: its screened message, or why it refuses the deposit.
type Answer = Result<(ScreenedDeposit, rtk_proto::DeviceCertificate), Outcome>;

struct Pending {
    link: LinkId,
    screen: Option<tokio::sync::oneshot::Sender<Answer>>,
    landed: Arc<tokio::sync::Notify>,
}

/// The in-flight rendezvous between a poster's open request and the receiver's screening.
#[derive(Default)]
pub(super) struct Slots(Arc<Mutex<BTreeMap<[u8; 32], Pending>>>);

struct Reservation {
    id: [u8; 32],
    slots: Arc<Mutex<BTreeMap<[u8; 32], Pending>>>,
}
impl Drop for Reservation {
    fn drop(&mut self) {
        if let Ok(mut slots) = self.slots.lock() {
            slots.remove(&self.id);
        }
    }
}

fn job_key(id: [u8; 32]) -> DedupKey {
    DedupKey(id)
}
fn jobs_key(space: SpaceId) -> BrokerResult<DedupKey> {
    Ok(DedupKey(rtk_proto::tagged_digest(
        "ratatoskr.link.deposit-jobs/1",
        &space,
    )?))
}
fn job_id(link: LinkId, request: RequestId) -> BrokerResult<[u8; 32]> {
    Ok(rtk_proto::tagged_digest(
        "ratatoskr.link.deposit-request/1",
        &(link, request),
    )?)
}

async fn load_job<P, J>(shared: &Shared<P, J>, space: SpaceId, id: [u8; 32]) -> BrokerResult<Job>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let lease = shared
        .leases
        .held(Scope::Space(space))
        .ok_or(BrokerError::refused(Outcome::Fenced))?;
    let mut tx = shared
        .journals
        .primary
        .begin_apply(JournalKind::Authority, Scope::Space(space), Some(lease))
        .await?;
    let bytes = tx
        .get_sequenced(StateTable::Registers, job_key(id))
        .await?
        .ok_or_else(BrokerError::not_found)?;
    crate::wire::decode(&bytes)
}

async fn save_job<P, J>(shared: &Shared<P, J>, space: SpaceId, job: &Job) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let lease = shared
        .leases
        .held(Scope::Space(space))
        .ok_or(BrokerError::refused(Outcome::Fenced))?;
    let mut tx = shared
        .journals
        .primary
        .begin_apply(JournalKind::Authority, Scope::Space(space), Some(lease))
        .await?;
    let mut ids: BTreeSet<[u8; 32]> = tx
        .get_sequenced(StateTable::Registers, jobs_key(space)?)
        .await?
        .map(|bytes| crate::wire::decode(&bytes))
        .transpose()?
        .unwrap_or_default();
    // The records stay for authenticated receipt replay; only live work is polled, so a
    // finished or timed-out job never exhausts new deposits.
    let mut retired = Vec::new();
    let mut same_link = 0;
    for id in &ids {
        let inactive = match tx
            .get_sequenced(StateTable::Registers, job_key(*id))
            .await?
        {
            None => true,
            Some(bytes) => {
                let old: Job = crate::wire::decode(&bytes)?;
                let inactive =
                    old.landed.is_some() || old.failed.is_some() || old.expires <= shared.now();
                if !inactive && old.task.declaration.link == job.task.declaration.link {
                    same_link += 1;
                }
                inactive
            }
        };
        if inactive {
            retired.push(*id);
        }
    }
    for id in retired {
        ids.remove(&id);
    }
    let active = job.landed.is_none() && job.failed.is_none() && job.expires > shared.now();
    if active
        && !ids.contains(&job.task.id)
        && (ids.len() >= MAX_LIVE_JOBS || same_link >= MAX_LINK_JOBS)
    {
        return Err(BrokerError::refused(Outcome::Overloaded));
    }
    if active {
        ids.insert(job.task.id);
    } else {
        ids.remove(&job.task.id);
    }
    tx.put_sequenced(
        StateTable::Registers,
        jobs_key(space)?,
        rtk_codec::to_vec(&ids)?,
    )
    .await?;
    tx.put_sequenced(
        StateTable::Registers,
        job_key(job.task.id),
        rtk_codec::to_vec(job)?,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

fn require_receiver(job: &Job, request: &ServiceRequest, link: LinkId) -> BrokerResult<()> {
    if job.task.declaration.link != link || job.task.deposit.receiver != request.caller.principal {
        return Err(BrokerError::not_found());
    }
    Ok(())
}

async fn status<P: JournalApplier, J: JournalStore>(
    store: &LinkStore<'_, P, J>,
    job: &Job,
    now: Timestamp,
) -> BrokerResult<DepositResult> {
    if let Some(bytes) = store
        .deposit_outbox(job.task.declaration.link, job.ordinal)
        .await
        .map_err(|e| BrokerError::from_outcome(&e))?
    {
        let screened: ScreenedDeposit = crate::wire::decode(&bytes)?;
        // The ordinal was reserved, not taken: after this job gave it up, another deposit may
        // have been redeemed under it.
        if screened.header.statement.request_id != job.task.request
            || screened.receipt.statement.deposit_digest
                != job
                    .task
                    .deposit
                    .digest()
                    .map_err(|e| BrokerError::from_outcome(&e))?
        {
            return Ok(unredeemed(job, now));
        }
        let receipt = store
            .redemption_receipt(job.task.declaration.link, job.ordinal)
            .await
            .map_err(|e| BrokerError::from_outcome(&e))?
            .ok_or(BrokerError::refused(Outcome::JournalUnavailable))?;
        return Ok(DepositResult::Committed {
            ordinal: job.ordinal,
            receipt,
        });
    }
    Ok(unredeemed(job, now))
}

fn unredeemed(job: &Job, now: Timestamp) -> DepositResult {
    if let Some(outcome) = &job.failed {
        DepositResult::Failed(outcome.clone())
    } else if job.expires <= now {
        DepositResult::Failed(Outcome::TimedOut)
    } else {
        DepositResult::Pending
    }
}

impl<P, J> Handler<P, J>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    /// The five lifecycle ops of a receiving endpoint. Each is bound to the caller being the
    /// deposit's receiver, so another member of the space can neither read nor answer a task.
    pub(super) async fn deposit_op(
        &self,
        shared: &Arc<Shared<P, J>>,
        request: &ServiceRequest,
        restore: &rtk_store::RestoreDecision,
    ) -> BrokerResult<Vec<u8>> {
        let caller = &request.caller;
        match request.frame.op.as_str() {
            rtk_links::deposits::POLL => {
                let q = super::verified::<DepositPoll>(request)?;
                let _ = self.member_store(shared, caller, q.space, restore).await?;
                let lease = shared
                    .leases
                    .held(Scope::Space(q.space))
                    .ok_or(BrokerError::refused(Outcome::Fenced))?;
                let mut tx = shared
                    .journals
                    .primary
                    .begin_apply(JournalKind::Authority, Scope::Space(q.space), Some(lease))
                    .await?;
                let ids: BTreeSet<[u8; 32]> = tx
                    .get_sequenced(StateTable::Registers, jobs_key(q.space)?)
                    .await?
                    .map(|b| crate::wire::decode(&b))
                    .transpose()?
                    .unwrap_or_default();
                let mut tasks = Vec::new();
                let mut bytes = 0usize;
                for id in ids {
                    let Some(raw) = tx.get_sequenced(StateTable::Registers, job_key(id)).await?
                    else {
                        continue;
                    };
                    let job: Job = crate::wire::decode(&raw)?;
                    if job.task.deposit.receiver != caller.principal
                        || job.landed.is_some()
                        || job.failed.is_some()
                        || job.expires <= shared.now()
                    {
                        continue;
                    }
                    // A large task that does not fit must not hide the smaller ones.
                    if !tasks.is_empty() && bytes.saturating_add(raw.len()) > MAX_POLL_BYTES {
                        continue;
                    }
                    bytes += raw.len();
                    tasks.push(job.task);
                    if tasks.len() == MAX_TASKS {
                        break;
                    }
                }
                Ok(rtk_codec::to_vec(&tasks)?)
            }
            rtk_links::deposits::SCREEN => {
                let q = super::verified::<DepositScreen>(request)?;
                let _ = self.member_store(shared, caller, q.space, restore).await?;
                let job = load_job(shared, q.space, q.task).await?;
                require_receiver(&job, request, q.link)?;
                if job.failed.is_some()
                    || job.expires <= shared.now()
                    || q.screened.header.statement.request_id != job.task.request
                {
                    return Err(BrokerError::not_found());
                }
                q.screened
                    .verify(
                        &job.task.declaration,
                        &job.task.deposit,
                        &caller.certificate.statement,
                    )
                    .map_err(|e| BrokerError::from_outcome(&e))?;
                let sender = self
                    .slots
                    .0
                    .lock()
                    .map_err(|_| BrokerError::Failed("deposit screening lock"))?
                    .get_mut(&q.task)
                    .and_then(|pending| pending.screen.take())
                    .ok_or_else(BrokerError::not_found)?;
                sender
                    .send(Ok((q.screened, caller.certificate.statement.clone())))
                    .map_err(|_| BrokerError::refused(Outcome::TargetUnavailable))?;
                Ok(rtk_codec::to_vec(&())?)
            }
            rtk_links::deposits::REJECT => {
                let q = super::verified::<DepositReject>(request)?;
                let store = self.member_store(shared, caller, q.space, restore).await?;
                let mut job = load_job(shared, q.space, q.task).await?;
                require_receiver(&job, request, q.link)?;
                if matches!(
                    status(&store, &job, shared.now()).await?,
                    DepositResult::Committed { .. }
                ) {
                    return Err(BrokerError::not_found());
                }
                job.failed = Some(q.outcome.clone());
                save_job(shared, q.space, &job).await?;
                // A poster still waiting on this task is told now.
                if let Some(sender) = self
                    .slots
                    .0
                    .lock()
                    .map_err(|_| BrokerError::Failed("deposit screening lock"))?
                    .get_mut(&q.task)
                    .and_then(|pending| pending.screen.take())
                {
                    let _ = sender.send(Err(q.outcome));
                }
                Ok(rtk_codec::to_vec(&())?)
            }
            rtk_links::deposits::STATUS => {
                let q = super::verified::<DepositStatus>(request)?;
                let store = self.member_store(shared, caller, q.space, restore).await?;
                let job = load_job(shared, q.space, q.task).await?;
                require_receiver(&job, request, q.link)?;
                Ok(rtk_codec::to_vec(
                    &status(&store, &job, shared.now()).await?,
                )?)
            }
            rtk_links::deposits::LANDED => {
                let q = super::verified::<DepositLanded>(request)?;
                let store = self.member_store(shared, caller, q.space, restore).await?;
                let mut job = load_job(shared, q.space, q.task).await?;
                require_receiver(&job, request, q.link)?;
                let DepositResult::Committed { .. } = status(&store, &job, shared.now()).await?
                else {
                    return Err(BrokerError::not_found());
                };
                let bytes = store
                    .deposit_outbox(q.link, job.ordinal)
                    .await
                    .map_err(|e| BrokerError::from_outcome(&e))?
                    .ok_or_else(BrokerError::not_found)?;
                let screened: ScreenedDeposit = crate::wire::decode(&bytes)?;
                let annotation = q.annotation.verify(&shared.keys.verifying_key())?;
                if annotation.space != q.space
                    || annotation.seq.0 == 0
                    || annotation.header_digest != screened.header.digest()?
                {
                    return Err(BrokerError::not_found());
                }
                if job.landed.as_ref().is_some_and(|old| old != &q.annotation) {
                    return Err(BrokerError::not_found());
                }
                job.landed = Some(q.annotation);
                save_job(shared, q.space, &job).await?;
                if let Some(pending) = self
                    .slots
                    .0
                    .lock()
                    .map_err(|_| BrokerError::Failed("deposit screening lock"))?
                    .get(&q.task)
                {
                    pending.landed.notify_one();
                }
                Ok(rtk_codec::to_vec(&())?)
            }
            _ => Err(BrokerError::refused(Outcome::CapabilityAbsent)),
        }
    }

    /// `POST` of age ciphertext (or, for a secret box, a [`SecretDepositSubmission`]) with the
    /// descriptor's bearer credential (§13.5). Every refusal is the uniform not-found.
    pub(super) async fn public_deposit(
        &self,
        shared: &Arc<Shared<P, J>>,
        store: &LinkStore<'_, P, J>,
        signer: &BrokerSigner<'_>,
        row: LinkRecord,
        request: crate::router::LinkRequest,
    ) -> BrokerResult<crate::router::LinkResponse> {
        let d = row.declaration();
        let factor = request
            .authorization
            .as_deref()
            .and_then(|value| value.strip_prefix("Bearer "))
            .ok_or_else(BrokerError::not_found)?;
        let factor = DepositCredential::parse(factor).map_err(|e| BrokerError::from_outcome(&e))?;
        rtk_links::deposits::require_credential(&row, &factor)
            .map_err(|e| BrokerError::from_outcome(&e))?;
        let (deposit, authorization) = if d.receiver.as_ref().is_some_and(|r| r.secret) {
            let submission: SecretDepositSubmission = crate::wire::decode(&request.body)?;
            if submission.deposit.link != d.link {
                return Err(BrokerError::not_found());
            }
            (submission.deposit, Some(submission.authorization))
        } else {
            (
                Deposit::from_age(d, None, request.body.to_vec())
                    .map_err(|e| BrokerError::from_outcome(&e))?,
                None,
            )
        };
        // A retry names its deposit by content, so the same ciphertext is the same request.
        let request_id = RequestId::from_bytes(
            rtk_crypto::sha256(
                &[
                    b"ratatoskr.link.deposit-id/1".as_slice(),
                    &deposit
                        .digest()
                        .map_err(|e| BrokerError::from_outcome(&e))?,
                ]
                .concat(),
            )[..16]
                .try_into()
                .map_err(|_| BrokerError::Failed("deposit request id"))?,
        );
        let committed = self
            .accept_deposit(
                shared,
                store,
                signer,
                row,
                deposit,
                authorization,
                request_id,
                &factor,
            )
            .await?;
        Ok(match committed {
            Some(committed) => crate::router::LinkResponse {
                content_type: "application/vnd.ratatoskr.deposit-receipt".into(),
                body: rtk_codec::to_vec(&committed)?.into(),
            },
            // Redeemed, so no uniform not-found: the poster must not take it for a refusal.
            None => crate::router::LinkResponse {
                content_type: PENDING_CONTENT.into(),
                body: Default::default(),
            },
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn accept_deposit(
        &self,
        shared: &Arc<Shared<P, J>>,
        store: &LinkStore<'_, P, J>,
        signer: &BrokerSigner<'_>,
        row: LinkRecord,
        deposit: Deposit,
        authorization: Option<Signed<rtk_links::dropbox::DepositorAuthorization>>,
        request_id: RequestId,
        factor: &DepositCredential,
    ) -> BrokerResult<Option<DepositCommitted>> {
        let d = row.declaration();
        deposit
            .check(d)
            .map_err(|error| BrokerError::from_outcome(&error))?;
        let digest = deposit
            .digest()
            .map_err(|e| BrokerError::from_outcome(&e))?;
        if deposit.secret != authorization.is_some()
            || authorization.as_ref().is_some_and(|a| {
                a.statement.link != d.link
                    || Some(a.statement.depositor) != deposit.depositor
                    || a.statement.digest != digest
            })
        {
            return Err(BrokerError::not_found());
        }
        if deposit.ciphertext.len() > MAX_CIPHERTEXT {
            return Err(BrokerError::refused(Outcome::Overloaded));
        }
        let id = job_id(d.link, request_id)?;
        let earlier = match load_job(shared, d.space, id).await {
            Ok(job) => {
                if job.task.deposit != deposit
                    || job.task.declaration != *d
                    || job.task.authorization != authorization
                {
                    return Err(BrokerError::not_found());
                }
                Some(job)
            }
            Err(error) if error.outcome() == Outcome::NotFound => None,
            Err(error) => return Err(error),
        };
        let (sender, receiver) = tokio::sync::oneshot::channel();
        let landed = Arc::new(tokio::sync::Notify::new());
        {
            let mut slots = self
                .slots
                .0
                .lock()
                .map_err(|_| BrokerError::Failed("deposit screening lock"))?;
            if slots.len() >= MAX_SCREENING || slots.values().any(|pending| pending.link == d.link)
            {
                return Err(BrokerError::refused(Outcome::Overloaded));
            }
            slots.insert(
                id,
                Pending {
                    link: d.link,
                    screen: Some(sender),
                    landed: landed.clone(),
                },
            );
        }
        let _reservation = Reservation {
            id,
            slots: self.slots.0.clone(),
        };
        let committed_before = match &earlier {
            Some(job) => matches!(
                status(store, job, shared.now()).await?,
                DepositResult::Committed { .. }
            ),
            None => false,
        };
        // Only a redeemed job is replayed. One that was refused, or that lapsed because the
        // receiver was away, reserved nothing: the same ciphertext is tried afresh.
        let job = match earlier {
            Some(job) if committed_before => job,
            _ => Job {
                task: DepositTask {
                    authorization,
                    id,
                    declaration: d.clone(),
                    deposit: deposit.clone(),
                    request: request_id,
                },
                // Read under this link's reservation: no other deposit can take it meanwhile.
                ordinal: store
                    .inspect(d.link)
                    .await
                    .map_err(|error| BrokerError::from_outcome(&error))?
                    .redemptions()
                    .checked_add(1)
                    .ok_or(BrokerError::refused(Outcome::Overloaded))?,
                // A secret value waits for its custodian; plain content only for a screen.
                expires: if deposit.secret {
                    d.expiry
                } else {
                    shared
                        .now()
                        .saturating_add(rtk_types::DurationMs::from_secs(30))
                        .min(d.expiry)
                },
                failed: None,
                landed: None,
            },
        };
        save_job(shared, d.space, &job).await?;
        match status(store, &job, shared.now()).await? {
            DepositResult::Failed(outcome) => return Err(BrokerError::refused(outcome)),
            DepositResult::Committed { .. } => {}
            DepositResult::Pending => {
                let screening = async move {
                    tokio::time::timeout(SCREEN_WAIT, receiver)
                        .await
                        .map_err(|_| {
                            rtk_links::Error::new(Outcome::TimedOut, "receiver screening timeout")
                        })?
                        .map_err(|_| {
                            rtk_links::Error::new(
                                Outcome::TargetUnavailable,
                                "receiver screening disconnected",
                            )
                        })?
                        .map_err(|outcome| {
                            rtk_links::Error::new(outcome, "the receiver refused the deposit")
                        })
                };
                let current = facts(shared, d).await?;
                let result = store
                    .deposit(
                        ServeRequest {
                            link: d.link,
                            method: Method::Post,
                            authorization: None,
                            gateway: None,
                            ip: rtk_links::machine::IpClass::Unknown,
                        },
                        &deposit,
                        |_, _| screening,
                        Some(factor),
                        async { Ok(current) },
                        signer,
                    )
                    .await;
                if let Err(error) = result {
                    // The domain transaction may already have committed: resolve the exact
                    // reserved ordinal before the endpoint is allowed to drop its held message.
                    if !matches!(
                        status(store, &job, shared.now()).await?,
                        DepositResult::Committed { .. }
                    ) {
                        if deposit.secret
                            && matches!(
                                error.outcome(),
                                Outcome::TimedOut | Outcome::TargetUnavailable
                            )
                        {
                            return Err(BrokerError::refused(Outcome::OutcomeUnknown {
                                reason: None,
                            }));
                        }
                        let mut job = job.clone();
                        job.failed = Some(error.outcome());
                        save_job(shared, d.space, &job).await?;
                        return Err(BrokerError::from_outcome(&error));
                    }
                }
            }
        }
        // The deposit is redeemed. Whatever happens from here, it is not a refusal.
        let deadline = tokio::time::Instant::now() + LAND_WAIT;
        loop {
            let notified = landed.notified();
            let Ok(job) = load_job(shared, d.space, id).await else {
                return Ok(None);
            };
            if let Some(annotation) = job.landed.clone() {
                let Ok(DepositResult::Committed { receipt, .. }) =
                    status(store, &job, shared.now()).await
                else {
                    return Ok(None);
                };
                return Ok(Some(DepositCommitted {
                    annotation,
                    receipt,
                }));
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return Ok(None);
            }
        }
    }
}
