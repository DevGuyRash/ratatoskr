//! Signed acceptance records and burned evidence citations (PRD §6.5, §8.4, §8.7).
use crate::endpoint::Ctx;
use crate::{Compose, Endpoint, OutboxId, Result, SdkError};
use rtk_delivery::{
    AcceptanceEvidence, AcceptanceStatement, CloseReason, LifecycleEvent, RequestLifecycle,
    RequestState,
};
use rtk_proto::{ControlPayload, Payload, Signed};
use rtk_types::{Generation, MessageRef, Outcome, PrincipalId, RequestId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub(crate) const CONTROL: &str = "rtk-sdk.acceptance";
const ACCEPTED: &str = "request-acceptance";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceCitation {
    pub evidence: AcceptanceEvidence,
    pub available: bool,
    pub attestation: Option<String>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptanceView {
    pub statement: Signed<AcceptanceStatement>,
    pub evidence: Vec<EvidenceCitation>,
    pub dispute_closed: bool,
}

fn lifecycle(ctx: &Ctx<'_>, space: SpaceId, request: RequestId) -> Result<RequestLifecycle> {
    let held = crate::request::require(ctx.tx, space, request)?;
    let at = held.annotation.statement.delivered_at;
    let mut lifecycle = RequestLifecycle::submit(request, Generation(1), at, held.deadline)?;
    if let Some((_, result)) = held.result {
        let result = crate::receive::message(ctx.tx, space, result.seq)?
            .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
        lifecycle.apply(
            LifecycleEvent::OperationalClose {
                reason: CloseReason::Completed,
                at: result.annotation.statement.delivered_at,
            },
            Ok(()),
        )?;
    }
    Ok(lifecycle)
}

pub(crate) fn receive(
    ctx: &Ctx<'_>,
    carrier: MessageRef,
    sender: PrincipalId,
    device: rtk_types::DeviceId,
    bytes: &[u8],
) -> Result<()> {
    let signed: Signed<AcceptanceStatement> = rtk_codec::from_slice(bytes)?;
    let carrier = crate::receive::message(ctx.tx, carrier.space, carrier.seq)?
        .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
    if signed.statement.authority != sender
        || signed.statement.at > carrier.annotation.statement.delivered_at
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let request = signed.statement.request;
    let space = carrier.header.statement.space;
    let held = crate::request::require(ctx.tx, space, request)?;
    let key = crate::facts::device_key(ctx.tx, ctx.now, sender, device)?;
    let policy = crate::space::load(ctx.tx, space)?;
    let eligible = if sender == held.requester || policy.policy.holds(sender, "accept") {
        BTreeSet::from([sender])
    } else {
        BTreeSet::new()
    };
    let mut lifecycle = lifecycle(ctx, space, request)?;
    lifecycle.accept(
        signed.clone(),
        &key,
        sender,
        &eligible,
        carrier.annotation.statement.delivered_at,
    )?;
    let storage_key = crate::request::key(space, request);
    if let Some(old) = ctx
        .tx
        .get::<(Signed<AcceptanceStatement>, Timestamp)>(ACCEPTED, &storage_key)?
    {
        if old.0 != signed {
            return Err(Outcome::CasConflict.into());
        }
    } else {
        ctx.tx.put(
            ACCEPTED,
            &storage_key,
            &(signed, carrier.annotation.statement.delivered_at),
        )?;
    }
    Ok(())
}

impl Endpoint {
    pub async fn accept_result(
        &self,
        space: SpaceId,
        request: RequestId,
        evidence: Vec<AcceptanceEvidence>,
    ) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            let held = crate::request::require(ctx.tx, space, request)?;
            let principal = ctx.principal()?;
            let record = crate::space::load(ctx.tx, space)?;
            let eligible =
                if held.requester == principal || record.policy.holds(principal, "accept") {
                    BTreeSet::from([principal])
                } else {
                    BTreeSet::new()
                };
            let mut lifecycle = lifecycle(ctx, space, request)?;
            let acceptance = Signed::sign(
                AcceptanceStatement {
                    request,
                    generation: Generation(1),
                    authority: principal,
                    evidence,
                    at: ctx.now,
                },
                ctx.inner.keys.signing(),
            )?;
            lifecycle.accept(
                acceptance.clone(),
                &ctx.inner.keys.verifying_key(),
                principal,
                &eligible,
                ctx.now,
            )?;
            crate::outbox::queue(
                ctx,
                Compose::new(
                    space,
                    held.header.statement.thread,
                    Payload::Control(ControlPayload::Domain {
                        name: CONTROL.into(),
                        body: rtk_codec::to_vec(&acceptance)?,
                    }),
                ),
            )
        })
        .await
    }

    pub async fn acceptance_evidence(
        &self,
        space: SpaceId,
        request: RequestId,
    ) -> Result<Option<AcceptanceView>> {
        self.run(move |ctx| {
            let Some((signed, accepted_at)) =
                ctx.tx.get::<(Signed<AcceptanceStatement>, Timestamp)>(
                    ACCEPTED,
                    &crate::request::key(space, request),
                )?
            else {
                return Ok(None);
            };
            let mut lifecycle = lifecycle(ctx, space, request)?;
            let facts = crate::facts::load(ctx.tx, signed.statement.authority)?
                .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
            let device = facts
                .chain
                .iter()
                .find(|entry| {
                    signed
                        .verify(&entry.certificate.statement.device_key)
                        .is_ok()
                })
                .ok_or(SdkError::Outcome(Outcome::SignatureInvalid))?;
            lifecycle.accept(
                signed.clone(),
                &device.certificate.statement.device_key,
                signed.statement.authority,
                &BTreeSet::from([signed.statement.authority]),
                accepted_at,
            )?;
            let closed = lifecycle.tick(ctx.now)? == RequestState::DisputeClosed;
            let mut evidence = Vec::new();
            for item in &signed.statement.evidence {
                let target = match item {
                    AcceptanceEvidence::Message(reference)
                    | AcceptanceEvidence::TestOutput(reference) => Some(*reference),
                    _ => None,
                };
                let burned = match target {
                    Some(target) => {
                        crate::facts::burn_notice(ctx.tx, target.space, target.seq)?
                            .is_some_and(|n| n.header_digest == target.header_digest)
                            || crate::receive::message(ctx.tx, target.space, target.seq)?
                                .is_some_and(|m| {
                                    m.reference() == target
                                        && m.status == crate::receive::MessageStatus::Burned
                                })
                    }
                    None => false,
                };
                evidence.push(EvidenceCitation {
                    evidence: item.clone(),
                    available: match target {
                        Some(target) => {
                            !burned
                                && crate::receive::message(ctx.tx, target.space, target.seq)?
                                    .is_some_and(|m| m.reference() == target && m.has_content())
                        }
                        None => false,
                    },
                    attestation: burned.then(|| {
                        rtk_retention::derivatives::burned_citation(
                            &signed.statement.authority.to_string(),
                            signed.statement.at,
                        )
                    }),
                });
            }
            Ok(Some(AcceptanceView {
                statement: signed,
                evidence,
                dispute_closed: closed,
            }))
        })
        .await
    }

    /// Evaluate the PRD acceptance contract before request creation, through the same pure
    /// retention checker used by envelopes. The request lane supplies its evidence classes.
    pub async fn check_acceptance_contract(
        &self,
        space: SpaceId,
        thread: rtk_types::ThreadId,
        request_deadline: Timestamp,
        independently_reproducible: bool,
    ) -> Result<()> {
        self.run(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            let envelope = crate::space_management::thread_envelope(ctx.tx, &record, thread)?;
            let mut contract = rtk_retention::policy::AcceptanceContract::c1(request_deadline);
            contract.independently_reproducible = independently_reproducible;
            contract.check(&envelope, &record.policy.default_burn, ctx.now)?;
            Ok(())
        })
        .await
    }
}
