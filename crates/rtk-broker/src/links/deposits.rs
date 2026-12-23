//! Drop-box deposits on the broker (PRD §13.5, §13.8): the public `POST` that carries age
//! ciphertext, and the receiving endpoint's ops (see [`rtk_links::deposits`]).
//!
//! A `POST` is admitted under the box's bearer credential and queued for the receiver
//! ([`rtk_links::queue`]). Its poster then waits to be told what became of it, beside the queue:
//! it holds no worker and no place in anything the receiver does, and when it goes away the
//! deposit is still the receiver's to take or refuse.
use super::{Handler, facts, store};
use crate::context::Shared;
use crate::router::{LinkAnswer, LinkRequest, LinkResponse};
use crate::{BrokerError, BrokerResult, ServiceRequest};
use rtk_links::{
    deposits::{
        self, DepositAccept, DepositCommitted, DepositFetch, DepositLanded, DepositPoll,
        DepositReject, PENDING_CONTENT, SecretDepositSubmission,
    },
    dropbox::{Deposit, DepositCredential, DepositorAuthorization},
    machine::LinkRecord,
    queue::{Admission, Posting, Standing},
    serving::BrokerSigner,
};
use rtk_proto::Signed;
use rtk_store::{JournalApplier, JournalStore, PrimaryStore, RestoreDecision};
use rtk_types::{LinkId, Outcome, SpaceId};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::Instant;

/// How long a poster waits for the receiving endpoint to take the deposit.
const SCREEN_WAIT: Duration = Duration::from_secs(25);
/// How long it waits after the redemption for the message to be sequenced.
const LAND_WAIT: Duration = Duration::from_secs(30);
/// Posters waiting at once: across the broker, and on one deposit.
const MAX_POSTERS: usize = 1024;
const MAX_DEPOSIT_POSTERS: usize = 8;
/// The most ciphertext a deposit carries (one broker frame, with room for the envelope).
pub(crate) const MAX_CIPHERTEXT: usize = 700 * 1024;

/// How often what lapsed is deleted in the spaces that deposits wait in, whether or not their
/// receiver still asks.
const SWEEP: Duration = Duration::from_secs(10 * 60);

/// The waiting posters of each deposit: its link, and what wakes them.
type ByDeposit = BTreeMap<[u8; 32], (LinkId, Weak<Notify>)>;

/// The posters waiting to be told what became of their deposits.
#[derive(Default)]
pub(crate) struct Posters {
    waiting: Mutex<ByDeposit>,
    /// The spaces that deposits may wait in.
    spaces: Mutex<BTreeSet<SpaceId>>,
}

impl Posters {
    fn join(&self, link: LinkId, id: [u8; 32]) -> BrokerResult<Arc<Notify>> {
        let mut posters = self.waiting.lock().unwrap_or_else(|e| e.into_inner());
        posters.retain(|_, (_, notify)| notify.strong_count() > 0);
        let waiting = |notify: &Weak<Notify>| notify.strong_count();
        if posters.values().map(|(_, n)| waiting(n)).sum::<usize>() >= MAX_POSTERS
            || posters
                .get(&id)
                .is_some_and(|(_, notify)| waiting(notify) >= MAX_DEPOSIT_POSTERS)
        {
            return Err(BrokerError::refused(Outcome::Overloaded));
        }
        if let Some(notify) = posters.get(&id).and_then(|(_, notify)| notify.upgrade()) {
            return Ok(notify);
        }
        let notify = Arc::new(Notify::new());
        posters.insert(id, (link, Arc::downgrade(&notify)));
        Ok(notify)
    }

    /// Have whoever waits on the deposits that `of` names look again.
    fn wake(&self, of: impl Fn(&[u8; 32], LinkId) -> bool) {
        let posters = self.waiting.lock().unwrap_or_else(|e| e.into_inner());
        for (id, (link, notify)) in posters.iter() {
            if of(id, *link)
                && let Some(notify) = notify.upgrade()
            {
                notify.notify_waiters();
            }
        }
    }

    /// Something waits in `space`.
    fn note(&self, space: SpaceId) {
        let mut spaces = self.spaces.lock().unwrap_or_else(|e| e.into_inner());
        spaces.insert(space);
    }

    fn take_spaces(&self) -> BTreeSet<SpaceId> {
        std::mem::take(&mut *self.spaces.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// `link` ended: nothing waits on it any more.
    pub(super) fn wake_link(&self, link: LinkId) {
        self.wake(|_, of| of == link);
    }
}

/// A posted deposit whose poster waits for its end.
pub(crate) struct Posted {
    pub space: SpaceId,
    pub id: [u8; 32],
    pub secret: bool,
    notify: Arc<Notify>,
}

impl Posted {
    pub(crate) fn new(
        posters: &Posters,
        space: SpaceId,
        link: LinkId,
        id: [u8; 32],
        secret: bool,
    ) -> BrokerResult<Self> {
        posters.note(space);
        Ok(Self {
            space,
            id,
            secret,
            notify: posters.join(link, id)?,
        })
    }

    /// Wait until `done` has an answer for where the deposit stands, or `wait` is over.
    async fn until<P, J, T>(
        &self,
        shared: &Shared<P, J>,
        wait: Duration,
        mut done: impl FnMut(Option<Standing>) -> Option<T>,
    ) -> BrokerResult<Option<T>>
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        let deadline = Instant::now() + wait;
        loop {
            let changed = self.notify.notified();
            tokio::pin!(changed);
            // Registered before looking, so that no change falls between the two.
            changed.as_mut().enable();
            let standing = store(shared, self.space, &RestoreDecision::Serve)?
                .deposit_standing(self.id)
                .await
                .map_err(|e| BrokerError::from_outcome(&e))?;
            if let Some(answer) = done(standing) {
                return Ok(Some(answer));
            }
            if tokio::time::timeout_at(deadline, changed).await.is_err() {
                return Ok(None);
            }
        }
    }

    /// Wait for the receiver to take the deposit: its redemption, `None` if nothing was or will
    /// be redeemed, or [`Standing::Waiting`] for a secret whose receiver is away and may still
    /// take it. Plain content is screened while its poster waits, so it is withdrawn instead.
    pub(crate) async fn screened<P, J>(
        &self,
        shared: &Shared<P, J>,
    ) -> BrokerResult<Option<Standing>>
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        let taken = |standing| match standing {
            Some(Standing::Waiting) => None,
            other => Some(other),
        };
        if let Some(standing) = self.until(shared, SCREEN_WAIT, taken).await? {
            return Ok(standing);
        }
        if !self.secret {
            let withdrawn = store(shared, self.space, &RestoreDecision::Serve)?
                .withdraw_deposit(None, self.id)
                .await
                .map_err(|e| BrokerError::from_outcome(&e))?;
            if withdrawn {
                return Ok(None);
            }
        }
        // It may have been taken or refused, or its link may have ended, at the last moment.
        Ok(self.until(shared, Duration::ZERO, Some).await?.flatten())
    }

    /// What the poster is told in the end. The deposit is in the queue, so only its receiver or
    /// its link's end makes it a refusal, never a fault here.
    async fn answer<P, J>(self, shared: &Shared<P, J>) -> BrokerResult<LinkAnswer>
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        match self.screened(shared).await? {
            None => return Ok(LinkAnswer::NotFound),
            Some(Standing::Waiting) => return Ok(LinkAnswer::Served(pending())),
            Some(Standing::Redeemed { .. }) => {}
        }
        // The deposit is redeemed. Whatever happens from here, it is not a refusal.
        let landed = self
            .until(shared, LAND_WAIT, |standing| match standing {
                Some(Standing::Redeemed {
                    receipt,
                    landed: Some(annotation),
                    ..
                }) => Some(DepositCommitted {
                    annotation,
                    receipt,
                }),
                _ => None,
            })
            .await;
        Ok(match landed {
            Ok(Some(committed)) => LinkAnswer::Served(LinkResponse {
                content_type: "application/vnd.ratatoskr.deposit-receipt".into(),
                body: rtk_codec::to_vec(&committed)?.into(),
            }),
            _ => LinkAnswer::Served(pending()),
        })
    }
}

/// What a poster is told of an error, wherever it arose. A poster takes "not found" for the word
/// that nothing was or will be redeemed, and may then seal its content again, which is another
/// deposit. So only a verdict on the deposit or its link says that.
///
/// The ways out of a `POST` whose credential was verified, and what each is told:
///
/// | Where it ends | The poster is told |
/// |---|---|
/// | the submission does not decode, names another link, is too large or no age file | not found |
/// | its depositor is not in the log, did not sign it, or is revoked | not found |
/// | the link ended, is used up or its facts refuse it | not found |
/// | the box, the member or the space has no place left | busy |
/// | the log, the facts, the lease or the store cannot be read, or the compute pool is full | busy |
/// | the commit of the queue may or may not have happened | pending |
/// | queued, and no place left to wait for the answer | pending |
/// | queued, and the broker stops, or a fault keeps it from looking | pending |
/// | queued, and refused or withdrawn, or its link ended | not found |
/// | queued, and nobody took the secret in time | pending |
/// | redeemed, and not yet in the space | pending |
/// | redeemed and in the space | the receipt |
///
/// "Busy" is about this request: it did nothing, and the same ciphertext may be posted again.
pub(super) fn told(outcome: Outcome) -> LinkAnswer {
    match outcome {
        Outcome::OutcomeUnknown { .. } => LinkAnswer::Served(pending()),
        Outcome::NotFound
        | Outcome::PolicyDenied
        | Outcome::Malformed
        | Outcome::SignatureInvalid => LinkAnswer::NotFound,
        _ => LinkAnswer::Busy,
    }
}

/// Neither a refusal nor a receipt: the poster must take it for neither.
pub(super) fn pending() -> LinkResponse {
    LinkResponse {
        content_type: PENDING_CONTENT.into(),
        body: Default::default(),
    }
}

impl<P, J> Handler<P, J>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    /// Delete what lapses in every space, until the broker stops. A receiver that is gone, or away
    /// for long after its box expired, asks for nothing any more, and a restart of this broker
    /// forgets who posted where: what the store holds is read once at the start.
    pub(super) async fn sweep(self: Arc<Self>, shared: Weak<Shared<P, J>>) {
        let mut recovered = false;
        loop {
            {
                let Some(shared) = shared.upgrade() else {
                    return;
                };
                if !recovered && let Ok(scopes) = shared.journals.authority.scopes().await {
                    recovered = true;
                    for scope in scopes {
                        if let rtk_proto::Scope::Space(space) = scope {
                            self.posters.note(space);
                        }
                    }
                }
                self.sweep_once(&shared).await;
            }
            tokio::time::sleep(SWEEP).await;
        }
    }

    async fn sweep_once(&self, shared: &Arc<Shared<P, J>>) {
        for space in self.posters.take_spaces() {
            let first = rtk_links::queue::first_lapse(&shared.journals.primary, space).await;
            match first {
                // Whoever queues something here from now on notes the space again.
                Ok(None) => continue,
                Ok(Some(at)) if at <= shared.now() => {
                    // After a restart nobody holds the space's lease yet.
                    if let Err(error) = self.drop_lapsed(shared, space).await {
                        tracing::warn!(%space, %error, "lapsed deposits not deleted");
                    }
                }
                Ok(Some(_)) => {}
                Err(error) => {
                    tracing::warn!(%space, %error, "waiting deposits not read");
                }
            }
            self.posters.note(space);
        }
    }

    async fn drop_lapsed(&self, shared: &Arc<Shared<P, J>>, space: SpaceId) -> BrokerResult<()> {
        self.warm(shared, space).await?;
        store(shared, space, &RestoreDecision::Serve)?
            .drop_lapsed()
            .await
            .map_err(|e| BrokerError::from_outcome(&e))
    }

    /// The ops of a receiving endpoint. Each is bound to the caller being the deposit's
    /// receiver, so another member of the space can neither read nor answer a task.
    pub(super) async fn deposit_op(
        &self,
        shared: &Arc<Shared<P, J>>,
        request: &ServiceRequest,
        signer: &BrokerSigner<'_>,
    ) -> BrokerResult<Vec<u8>> {
        let caller = &request.caller;
        let restore = RestoreDecision::Serve;
        let refused = |e: rtk_links::Error| BrokerError::from_outcome(&e);
        match request.frame.op.as_str() {
            deposits::POLL => {
                let q = super::verified::<DepositPoll>(request)?;
                let store = self.member_store(shared, caller, q.space, &restore).await?;
                let heads = store
                    .waiting_deposits(caller.principal)
                    .await
                    .map_err(refused)?;
                if !heads.is_empty() {
                    self.posters.note(q.space);
                }
                Ok(rtk_codec::to_vec(&heads)?)
            }
            deposits::FETCH => {
                let q = super::verified::<DepositFetch>(request)?;
                let store = self.member_store(shared, caller, q.space, &restore).await?;
                let task = store
                    .waiting_deposit(caller.principal, q.link, q.task)
                    .await
                    .map_err(refused)?;
                Ok(rtk_codec::to_vec(&task)?)
            }
            deposits::ACCEPT => {
                let q = super::verified::<DepositAccept>(request)?;
                let store = self.member_store(shared, caller, q.space, &restore).await?;
                if q.acceptance.statement.link != q.link {
                    return Err(BrokerError::not_found());
                }
                let row = store.inspect(q.link).await.map_err(refused)?;
                let mut facts = facts(shared, row.declaration()).await?;
                // An L3 deposit is in the queue on its gateway's word that the reader's
                // credential and the gateway's own facts allowed it.
                facts.delegate_authorized = true;
                let result = store
                    .accept_deposit(
                        q.task,
                        q.acceptance,
                        caller.certificate.statement.clone(),
                        &facts,
                        signer,
                    )
                    .await
                    .map_err(refused)?;
                // If this used the link up, whatever else waited on it is gone.
                self.posters.wake_link(q.link);
                Ok(rtk_codec::to_vec(&result)?)
            }
            deposits::REJECT => {
                let q = super::verified::<DepositReject>(request)?;
                let store = self.member_store(shared, caller, q.space, &restore).await?;
                store
                    .withdraw_deposit(Some(caller.principal), q.task)
                    .await
                    .map_err(refused)?;
                self.posters.wake(|id, _| *id == q.task);
                Ok(rtk_codec::to_vec(&())?)
            }
            deposits::LANDED => {
                let q = super::verified::<DepositLanded>(request)?;
                let store = self.member_store(shared, caller, q.space, &restore).await?;
                store
                    .land_deposit(
                        q.task,
                        &caller.certificate.statement,
                        &q.header,
                        q.annotation,
                        signer,
                    )
                    .await
                    .map_err(refused)?;
                self.posters.wake(|id, _| *id == q.task);
                Ok(rtk_codec::to_vec(&())?)
            }
            _ => Err(BrokerError::refused(Outcome::CapabilityAbsent)),
        }
    }

    /// `POST` of age ciphertext (or, for a secret box, a [`SecretDepositSubmission`]) with the
    /// descriptor's bearer credential (§13.5). [`told`] says what each error is answered with.
    pub(super) async fn public_deposit(
        &self,
        shared: &Arc<Shared<P, J>>,
        signer: &BrokerSigner<'_>,
        row: LinkRecord,
        request: LinkRequest,
    ) -> BrokerResult<LinkAnswer> {
        let d = row.declaration();
        let factor = request
            .authorization
            .as_deref()
            .and_then(|value| value.strip_prefix("Bearer "))
            .ok_or_else(BrokerError::not_found)?;
        let factor = DepositCredential::parse(factor).map_err(|e| BrokerError::from_outcome(&e))?;
        // Checked before any work on what the caller sent.
        deposits::require_credential(&row, &factor).map_err(|e| BrokerError::from_outcome(&e))?;
        let posting = if d.receiver.as_ref().is_some_and(|r| r.secret) {
            let submission: SecretDepositSubmission = crate::wire::decode(&request.body)?;
            known_depositor(shared, &submission.authorization).await?;
            Posting {
                deposit: submission.deposit,
                authorization: Some(submission.authorization),
                introduction: Some(submission.introduction),
            }
        } else {
            Posting {
                deposit: Deposit::from_age(d, None, request.body.to_vec())
                    .map_err(|e| BrokerError::from_outcome(&e))?,
                authorization: None,
                introduction: None,
            }
        };
        if posting.deposit.link != d.link || posting.deposit.ciphertext.len() > MAX_CIPHERTEXT {
            return Err(BrokerError::not_found());
        }
        let secret = posting.deposit.secret;
        let facts = facts(shared, d).await?;
        let (id, _) = store(shared, d.space, &RestoreDecision::Serve)?
            .post_deposit(
                posting,
                Admission::Bearer(&factor),
                super::ip_class(request.client),
                &facts,
                signer,
            )
            .await
            .map_err(|e| BrokerError::from_outcome(&e))?;
        // From here on the deposit is the receiver's to take: nothing that goes wrong is told as
        // a refusal.
        let Ok(posted) = Posted::new(&self.posters, d.space, d.link, id, secret) else {
            return Ok(LinkAnswer::Served(pending()));
        };
        let shared = shared.clone();
        Ok(LinkAnswer::Later {
            answer: Box::pin(async move {
                posted
                    .answer(&shared)
                    .await
                    .unwrap_or_else(|_| LinkAnswer::Served(pending()))
            }),
            meanwhile: pending(),
        })
    }
}

/// A secret deposit names its depositor, whom the receiver has to authenticate against the log
/// this broker serves. One the log does not show, or whose device did not sign, can never be
/// imported, so it takes no place in the box.
async fn known_depositor<P, J>(
    shared: &Arc<Shared<P, J>>,
    authorization: &Signed<DepositorAuthorization>,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let DepositorAuthorization {
        depositor, device, ..
    } = authorization.statement;
    let kt = shared.kt.clone();
    let authorization = authorization.clone();
    let signed = crate::space::run_compute(shared, move || {
        Ok(kt.entry(depositor)?.is_some_and(|entry| {
            entry
                .devices
                .iter()
                .filter(|certificate| certificate.device == device)
                .any(|certificate| authorization.verify(&certificate.device_key).is_ok())
        }))
    })
    .await?;
    if !signed || shared.is_revoked(depositor, device).await? {
        return Err(BrokerError::not_found());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only a verdict on the deposit or its link is told as one: a poster that believes it seals
    /// its content again.
    #[test]
    fn a_fault_is_never_told_as_a_refusal() {
        for verdict in [
            Outcome::NotFound,
            Outcome::PolicyDenied,
            Outcome::Malformed,
            Outcome::SignatureInvalid,
        ] {
            assert!(matches!(told(verdict), LinkAnswer::NotFound));
        }
        for fault in [
            Outcome::JournalUnavailable,
            Outcome::Fenced,
            Outcome::Overloaded,
            Outcome::TargetUnavailable,
            Outcome::Failed,
        ] {
            assert!(matches!(told(fault), LinkAnswer::Busy));
        }
        let LinkAnswer::Served(answer) = told(Outcome::OutcomeUnknown { reason: None }) else {
            panic!("a commit that may have happened is pending")
        };
        assert_eq!(answer.content_type, PENDING_CONTENT);
    }
}
