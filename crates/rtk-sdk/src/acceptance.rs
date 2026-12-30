//! Signed acceptance records and burned evidence citations (PRD §6.5, §8.4, §8.7).
use crate::endpoint::Ctx;
use crate::{Endpoint, OutboxId, Result, SdkError};
use rtk_delivery::{
    AcceptanceEvidence, AcceptanceStatement, CloseReason, LifecycleEvent, RequestLifecycle,
    RequestState,
};
use rtk_proto::Signed;
use rtk_types::{Generation, MessageRef, Outcome, PrincipalId, RequestId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub(crate) const CONTROL: &str = "rtk-sdk.acceptance";
const ACCEPTED: &str = "request-acceptance";

pub(crate) fn contract(
    ctx: &Ctx<'_>,
    request_deadline: Timestamp,
    independently_reproducible: bool,
) -> Result<rtk_retention::policy::AcceptanceContract> {
    Ok(rtk_retention::policy::AcceptanceContract {
        independently_reproducible,
        request_deadline,
        windows: ctx.operational()?.closing_windows(),
    })
}

pub(crate) fn check_creation(
    ctx: &Ctx<'_>,
    space: SpaceId,
    thread: rtk_types::ThreadId,
    request_deadline: Timestamp,
    independently_reproducible: bool,
) -> Result<()> {
    let record = crate::space::load(ctx.tx, space)?;
    let envelope = crate::space_management::thread_envelope(ctx.tx, &record, thread)?;
    let contract = contract(ctx, request_deadline, independently_reproducible)?;
    contract.check(
        &envelope,
        &crate::space_management::default_burn(ctx.tx, &record, thread)?,
        ctx.now,
    )?;
    Ok(())
}

// Preserve the exact cited version even when the ordinary locator UI would open an edit.
fn cited_message(ctx: &Ctx<'_>, item: &AcceptanceEvidence) -> Result<Option<MessageRef>> {
    match item {
        AcceptanceEvidence::Message(target) | AcceptanceEvidence::TestOutput(target) => {
            Ok(Some(*target))
        }
        AcceptanceEvidence::ArtifactHash(_) => Ok(None),
        AcceptanceEvidence::Locator(locator) => {
            let target = match crate::ops::open_locator(ctx, locator) {
                Ok(target) => target,
                // A historical signature survives withdrawal. The citation now has no
                // resolvable target, which is not evidence of a burn.
                Err(SdkError::Outcome(
                    Outcome::NotVisible | Outcome::CapabilityWithdrawn { .. },
                )) => return Ok(None),
                Err(error) => return Err(error),
            };
            if target.seq.0 == 0
                || target.kind == rtk_proto::LocatorKind::Space
                || crate::space::find(ctx.tx, target.space)?
                    .is_none_or(|record| record.state == crate::space::SpaceState::Removed)
            {
                return Ok(None);
            }
            Ok(Some(MessageRef {
                space: target.space,
                seq: target.seq,
                header_digest: target.header_digest,
            }))
        }
    }
}

pub(crate) fn check_evidence(
    ctx: &Ctx<'_>,
    request: &crate::request::RequestRecord,
    evidence: &[AcceptanceEvidence],
    at: Timestamp,
    creating: bool,
) -> Result<()> {
    if !ctx
        .tx
        .get::<bool>(
            "request-evidence-contract",
            &crate::request::key(request.space, request.request_id()),
        )?
        .unwrap_or(false)
    {
        return Ok(());
    }
    // Acceptance starts the actual dispute window. Use each citation's original sequencing
    // time, so an old message's lifetime cannot restart when it is selected as evidence.
    let contract = rtk_retention::policy::AcceptanceContract {
        independently_reproducible: true,
        request_deadline: at,
        windows: rtk_types::ClosingWindows {
            acceptance: rtk_types::DurationMs::ZERO,
            dispute: request.header.statement.closing_windows().dispute,
        },
    };
    for item in evidence {
        let Some(target) = cited_message(ctx, item)? else {
            if creating && matches!(item, AcceptanceEvidence::Locator(_)) {
                return Err(Outcome::BurnConflictsAcceptanceContract.into());
            }
            continue;
        };
        let held = crate::receive::message(ctx.tx, target.space, target.seq)?
            .filter(|held| held.reference() == target)
            .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
        if creating && !held.has_content() {
            return Err(Outcome::BurnConflictsAcceptanceContract.into());
        }
        let space = crate::space::load(ctx.tx, target.space)?;
        let header = &held.header.statement;
        if header
            .burn_class
            .triggers
            .triggers()
            .contains(&rtk_types::BurnTrigger::OnDisputeClose)
            && (target.space != request.space
                || (header.request_id != request.request_id()
                    && header.parent_request != Some(request.request_id())))
        {
            return Err(Outcome::BurnConflictsAcceptanceContract.into());
        }
        let envelope = crate::space_management::message_envelope(ctx.tx, &space, header)?;
        contract.check(
            &envelope,
            &held.header.statement.burn_class,
            held.annotation.statement.delivered_at,
        )?;
        if let Some(tombstone) = ctx.tx.get::<Signed<rtk_proto::Tombstone>>(
            "burn-tombstone",
            &crate::store::seq_key(target.space, target.seq),
        )? && tombstone.statement.time < contract.retain_until()?
        {
            return Err(Outcome::BurnConflictsAcceptanceContract.into());
        }
    }
    Ok(())
}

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

#[derive(Clone, Serialize, Deserialize)]
struct LifecycleInputs {
    submitted: Timestamp,
    deadline: Timestamp,
    closed: Option<Timestamp>,
    #[serde(default)]
    windows: rtk_types::ClosingWindows,
}
impl LifecycleInputs {
    fn build(&self, request: RequestId, generation: Generation) -> Result<RequestLifecycle> {
        let mut lifecycle =
            RequestLifecycle::submit(request, generation, self.submitted, self.deadline)?
                .closing_within(self.windows);
        if let Some(at) = self.closed {
            lifecycle.apply(
                LifecycleEvent::OperationalClose {
                    reason: CloseReason::Completed,
                    at,
                },
                Ok(()),
            )?;
        }
        Ok(lifecycle)
    }
}
#[derive(Serialize, Deserialize)]
struct Accepted {
    signed: Signed<AcceptanceStatement>,
    signer: rtk_crypto::VerifyingKey,
    at: Timestamp,
    lifecycle: LifecycleInputs,
}
fn lifecycle_inputs(ctx: &Ctx<'_>, space: SpaceId, request: RequestId) -> Result<LifecycleInputs> {
    let held = crate::request::require(ctx.tx, space, request)?;
    let closed = match held.result {
        Some((_, result)) => Some(
            crate::receive::message(ctx.tx, space, result.seq)?
                .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?
                .annotation
                .statement
                .delivered_at,
        ),
        None => None,
    };
    Ok(LifecycleInputs {
        submitted: held.annotation.statement.delivered_at,
        deadline: held.deadline,
        closed,
        windows: held.header.statement.closing_windows(),
    })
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
    record(
        ctx,
        carrier.header.statement.space,
        sender,
        device,
        signed,
        carrier.annotation.statement.delivered_at,
    )
}

/// Both shipped acceptance controls retain the same evidence and advance the owning lifecycle.
pub(crate) fn record(
    ctx: &Ctx<'_>,
    space: SpaceId,
    sender: PrincipalId,
    device: rtk_types::DeviceId,
    signed: Signed<AcceptanceStatement>,
    at: Timestamp,
) -> Result<()> {
    let request = signed.statement.request;
    let held = crate::request::require(ctx.tx, space, request)?;
    crate::request_lifecycle::authorize(
        ctx,
        &held,
        sender,
        device,
        &crate::request_lifecycle::Change::Accept(signed.clone()),
        at,
    )?;
    let key = crate::facts::device_keys_at(ctx.tx, at, &ctx.inner.trust, sender, device)?
        .into_iter()
        .find(|key| signed.verify(key).is_ok())
        .ok_or(SdkError::Outcome(Outcome::SignatureInvalid))?;
    let inputs = lifecycle_inputs(ctx, space, request)?;
    check_evidence(ctx, &held, &signed.statement.evidence, at, false)?;
    let mut lifecycle = crate::request_lifecycle::load(ctx, &held)?;
    lifecycle.accept(signed.clone(), &key, sender, &BTreeSet::from([sender]), at)?;
    let storage_key = crate::request::key(space, request);
    if let Some(old) = ctx.tx.get::<Accepted>(ACCEPTED, &storage_key)? {
        if old.signed != signed {
            return Err(Outcome::CasConflict.into());
        }
    } else {
        ctx.tx.put(
            ACCEPTED,
            &storage_key,
            &Accepted {
                signed,
                signer: key,
                at,
                lifecycle: inputs,
            },
        )?;
    }
    crate::request_lifecycle::store(ctx, space, &lifecycle)
}

/// The requests `message` is evidence for, one line each: accepted results that cite it, and a
/// request with an acceptance contract that it states or answers (§8.4).
pub(crate) fn evidence_in(ctx: &Ctx<'_>, message: MessageRef) -> Result<Vec<String>> {
    let mut lines = Vec::new();
    // Acceptances are filed under the request space, which need not be the
    // evidence space. Compare the full message reference across all held pages.
    let mut after = None;
    loop {
        let page = ctx
            .tx
            .scan_after::<Accepted>(ACCEPTED, &[], after.as_deref(), 64)?;
        if page.is_empty() {
            break;
        }
        for (key, accepted) in page {
            after = Some(key);
            let statement = &accepted.signed.statement;
            for item in &statement.evidence {
                if cited_message(ctx, item)? != Some(message) {
                    continue;
                }
                lines.push(format!(
                    "evidence that {} accepted the result of request {}",
                    statement.authority, statement.request
                ));
                break;
            }
        }
    }
    let held = crate::receive::held(ctx.tx, message)?;
    let request = held.header.statement.request_id;
    if let Some(record) = crate::request::load(ctx.tx, message.space, request)?
        && ctx
            .tx
            .get::<bool>(
                "request-evidence-contract",
                &crate::request::key(message.space, request),
            )?
            .unwrap_or(false)
    {
        if record.message() == message {
            lines.push(format!(
                "the text of request {request}, which needs evidence"
            ));
        } else if record.result.is_some_and(|(_, result)| result == message) {
            lines.push(format!(
                "the result of request {request}, which needs evidence"
            ));
        }
    }
    Ok(lines)
}

impl Endpoint {
    pub async fn accept_result(
        &self,
        space: SpaceId,
        request: RequestId,
        evidence: Vec<AcceptanceEvidence>,
    ) -> Result<OutboxId> {
        self.accept_request(space, request, evidence).await
    }

    pub async fn acceptance_evidence(
        &self,
        space: SpaceId,
        request: RequestId,
    ) -> Result<Option<AcceptanceView>> {
        self.run(move |ctx| {
            let Some(accepted) = ctx
                .tx
                .get::<Accepted>(ACCEPTED, &crate::request::key(space, request))?
            else {
                return Ok(None);
            };
            let signed = accepted.signed;
            let mut lifecycle = accepted
                .lifecycle
                .build(request, signed.statement.generation)?;
            lifecycle.accept(
                signed.clone(),
                &accepted.signer,
                signed.statement.authority,
                &BTreeSet::from([signed.statement.authority]),
                accepted.at,
            )?;
            let held = crate::request::require(ctx.tx, space, request)?;
            let mut lifecycle = crate::request_lifecycle::load(ctx, &held)?;
            let closed = lifecycle.tick(ctx.now.max(lifecycle.observed_at()))?
                == RequestState::DisputeClosed;
            let mut evidence = Vec::new();
            for item in &signed.statement.evidence {
                let (available, burned) = match cited_message(ctx, item)? {
                    Some(target) => match crate::dispatch::retention_gate(ctx, target)? {
                        Ok(()) => (
                            crate::receive::message(ctx.tx, target.space, target.seq)?.is_some_and(
                                |m| {
                                    m.has_content()
                                        && m.header
                                            .statement
                                            .retention_class
                                            .attachment_deadline()
                                            .is_none_or(|at| ctx.clock < at)
                                },
                            ) && !ctx.tx.exists(
                                crate::attachment::ERASED,
                                &crate::store::seq_key(target.space, target.seq),
                            )?,
                            false,
                        ),
                        Err(Outcome::TargetBurned | Outcome::BurnedBeforeDelivery) => (false, true),
                        Err(_) => (false, false),
                    },
                    None => (false, false),
                };
                evidence.push(EvidenceCitation {
                    evidence: item.clone(),
                    available,
                    attestation: burned.then(|| {
                        rtk_retention::derivatives::burned_citation(
                            signed.statement.authority.to_string(),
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
            check_creation(
                ctx,
                space,
                thread,
                request_deadline,
                independently_reproducible,
            )
        })
        .await
    }
}
