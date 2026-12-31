//! Join and enrollment tickets on the broker (PRD §13.5, §13.8; docs/notes/join-links.md): the
//! public `POST` that redeems one, and the ops of the device that created it. The store owns the
//! reservation ([`rtk_links::tickets`]); this module binds it to the caller, to the action-time
//! facts, and to the exchange a join continues in.
use super::{Handler, facts, verified};
use crate::context::Shared;
use crate::{BrokerError, BrokerResult, ServiceRequest};
use rtk_links::{
    LinkVerb,
    machine::{IpClass, LinkRecord},
    serving::{BrokerSigner, LinkStore},
    tickets::{
        ANSWER, CONSUME, POLL, REFUSE, TicketConsume, TicketPoll, TicketRefuse, TicketReply,
        TicketSubmission,
    },
};
use rtk_store::{JournalApplier, JournalStore, PrimaryStore};
use rtk_types::{LinkId, Outcome, SpaceId};
use std::sync::Arc;

impl<P, J> Handler<P, J>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    /// Reserve the ticket for the redeemer, and open the exchange a join continues in: the
    /// redeemer's authenticated session and the link's creator, and nobody else, use it.
    pub(super) async fn redeem_ticket(
        &self,
        shared: &Arc<Shared<P, J>>,
        store: &LinkStore<'_, P, J>,
        signer: &BrokerSigner<'_>,
        row: &LinkRecord,
        submission: TicketSubmission,
        ip: IpClass,
    ) -> BrokerResult<Vec<u8>> {
        let refused = |error: rtk_links::Error| BrokerError::from_outcome(&error);
        let redemption = submission.redemption.statement.clone();
        let declaration = row.declaration();
        if redemption.link != declaration.link {
            return Err(BrokerError::not_found());
        }
        let facts = facts(shared, declaration).await?;
        let mut reservation = store
            .reserve_ticket(submission, ip, async { Ok(facts) }, &signer.compute)
            .await
            .map_err(refused)?;
        // Revocation can precede removal from the roster. A recorded reply still
        // wins, even after revocation, and only its original holder can fetch it.
        if declaration.verb == LinkVerb::Enroll
            && matches!(
                reservation.answer,
                rtk_links::tickets::TicketAnswer::Consumed { reply: None }
            )
            && shared
                .is_revoked(declaration.creator, declaration.device)
                .await?
        {
            reservation.answer = rtk_links::tickets::TicketAnswer::OutcomeUnknown;
        }
        if declaration.verb == LinkVerb::JoinGuest {
            // A prior reservation may have answered without a new store commit.
            rtk_links::serving::begin_effect();
            rtk_env::failpoint!("broker.before_open_exchange")
                .map_err(|_| BrokerError::refused(Outcome::TargetUnavailable))?;
            let (reply, response) = tokio::sync::oneshot::channel();
            crate::space::handle(shared, declaration.space).submit(
                crate::space::Command::OpenJoinExchange {
                    request: redemption.exchange().map_err(refused)?,
                    requester: (redemption.principal, redemption.device),
                    approver: (declaration.creator, declaration.device),
                    expires: reservation.until,
                    reply,
                },
                rtk_types::DurationMs::from_millis(shared.limits.retry_after_ms),
            )?;
            response
                .await
                .map_err(|_| BrokerError::refused(Outcome::TargetUnavailable))??;
        }
        Ok(rtk_codec::to_vec(&reservation.answer)?)
    }

    /// The redemption of a device that holds a session: its own, and nobody else's. The redeemer
    /// is no member, so nothing but the uniform not-found tells it about the space.
    pub(super) async fn redeem_in_session(
        &self,
        shared: &Arc<Shared<P, J>>,
        request: &ServiceRequest,
        restore: &rtk_store::RestoreDecision,
        signer: &BrokerSigner<'_>,
    ) -> BrokerResult<Vec<u8>> {
        use rtk_links::tickets::{RELAY, TicketKey, TicketRelay};
        let remote = request.frame.op == RELAY;
        let submission = if remote {
            let relay = verified::<TicketRelay>(request)?;
            if relay.route.broker != signer.id {
                return Err(BrokerError::not_found());
            }
            let secret = self.ticket_key.clone();
            if relay.sealed.is_none() {
                if !shared.limiter.allow_identity(
                    "links.ticket-key",
                    &request.caller,
                    shared.rates.link_fetches,
                    &shared.rates,
                    shared.now(),
                ) {
                    return Err(BrokerError::not_found());
                }
                let key = shared.keys.signing().clone();
                let answer = signer
                    .compute
                    .submit(move || {
                        rtk_proto::Signed::sign(
                            TicketKey {
                                route: relay.route,
                                key: secret.public_key(),
                            },
                            &key,
                        )
                    })?
                    .await??;
                return Ok(rtk_codec::to_vec(&answer)?);
            }
            // A restart between the two messages retires the key. The
            // redeemer will fetch another one for the same reservation.
            signer
                .compute
                .submit(move || relay.open(&secret))?
                .await?
                .map_err(|_| BrokerError::not_found())?
        } else {
            verified::<TicketSubmission>(request)?
        };
        if submission.partner.is_some() {
            return Err(BrokerError::not_found());
        }
        let redemption = &submission.redemption.statement;
        let caller = &request.caller;
        if redemption.principal != caller.principal
            || redemption.device != caller.device
            || redemption.public_key != caller.key
            || !shared.limiter.allow_identity(
                "links.redeem",
                caller,
                shared.rates.link_fetches,
                &shared.rates,
                shared.now(),
            )
        {
            return Err(BrokerError::not_found());
        }
        if !super::permit_fetch(shared, redemption.link) {
            return Err(BrokerError::not_found());
        }
        let space = self.space_of(shared, redemption.link).await?;
        self.warm(shared, space).await?;
        let store = super::store(shared, space, restore)?;
        let row = store
            .inspect(redemption.link)
            .await
            .map_err(|error| BrokerError::from_outcome(&error))?;
        if remote && row.declaration().verb != LinkVerb::JoinGuest {
            return Err(BrokerError::not_found());
        }
        self.redeem_ticket(shared, &store, signer, &row, submission, IpClass::Unknown)
            .await
    }

    /// The store for what a link's creator finishes, which it can after it left the space. The store
    /// knows it by the link, and takes no new use from a creator that is no member.
    async fn creators_store<'a>(
        &self,
        shared: &'a Arc<Shared<P, J>>,
        space: SpaceId,
        restore: &'a rtk_store::RestoreDecision,
    ) -> BrokerResult<LinkStore<'a, P, J>> {
        self.warm(shared, space).await?;
        super::store(shared, space, restore)
    }

    /// The ops of the device that created a ticket. The store answers for that device's links only.
    /// Those that ask for no membership take as long whatever they find.
    pub(super) async fn ticket_op(
        &self,
        shared: &Arc<Shared<P, J>>,
        request: &ServiceRequest,
        restore: &rtk_store::RestoreDecision,
        signer: &BrokerSigner<'_>,
    ) -> BrokerResult<Vec<u8>> {
        let caller = &request.caller;
        let refused = |error: rtk_links::Error| BrokerError::from_outcome(&error);
        let open = |space: SpaceId| self.member_store(shared, caller, space, restore);
        match request.frame.op.as_str() {
            POLL => {
                let poll = verified::<TicketPoll>(request)?;
                let store = open(poll.space).await?;
                let waiting = store
                    .waiting_tickets(caller.device, poll.after)
                    .await
                    .map_err(refused)?;
                Ok(rtk_codec::to_vec(&waiting)?)
            }
            CONSUME => {
                let consume = verified::<TicketConsume>(request)?;
                let grant = &consume.consume.statement;
                let store = self.creators_store(shared, grant.space, restore).await?;
                let link: LinkId = grant.redemption.link;
                let row = store.inspect(link).await.map_err(refused)?;
                if row.declaration().device != caller.device {
                    return Err(BrokerError::not_found());
                }
                let facts = facts(shared, row.declaration()).await?;
                store
                    .consume_ticket(
                        consume,
                        caller.certificate.statement.clone(),
                        async { Ok(facts) },
                        signer,
                    )
                    .await
                    .map_err(refused)?;
                Ok(rtk_codec::to_vec(&())?)
            }
            ANSWER => {
                let answer = verified::<TicketReply>(request)?;
                let store = self.creators_store(shared, answer.space, restore).await?;
                store
                    .answer_ticket(answer, caller.device)
                    .await
                    .map_err(refused)?;
                Ok(rtk_codec::to_vec(&())?)
            }
            REFUSE => {
                let refuse = verified::<TicketRefuse>(request)?;
                let store = open(refuse.space).await?;
                let kept_out = store
                    .refuse_ticket(&refuse, caller.device)
                    .await
                    .map_err(refused)?;
                Ok(rtk_codec::to_vec(&kept_out)?)
            }
            _ => Err(BrokerError::refused(Outcome::CapabilityAbsent)),
        }
    }
}
