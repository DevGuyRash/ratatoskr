//! Durable requester and approver handoffs and diagnostic status (PRD §13.9, §17.5, §21.1).
//! The database owns progress;
//! a service owns polling and supplies its current broker session.
use crate::endpoint::Ctx;
use crate::identity_card::HANDOFF;
use crate::space::{self, PendingAdmission};
use crate::{BrokerClient, Endpoint, JoinHandoff, Result};
use rtk_types::{DeviceId, HasOutcome, Outcome, PrincipalId, RequestId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, sync::Arc, time::Duration};
use tokio::{sync::watch, task::JoinSet};

const FLOW: &str = "join-flow";
const SUBJECT: &str = "join-request-subject";
const DECLINED: &[u8] = b"ratatoskr.join.declined";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum JoinStatus {
    Pending,
    Admitted,
    NotAdmitted,
    Failed(Outcome),
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinProgress {
    pub space: SpaceId,
    pub request: RequestId,
    pub expires: Timestamp,
    pub status: JoinStatus,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
enum AfterSend {
    Offer,
    Welcome,
    Complete,
    Declined,
    Failed(Outcome),
}
#[derive(Clone, Debug, Serialize, Deserialize)]
enum Phase {
    Submit(Vec<u8>),
    Invitation,
    Consent(Box<rtk_proto::Signed<crate::Invitation>>),
    Send {
        recipient: PrincipalId,
        payload: Vec<u8>,
        next: AfterSend,
    },
    Offer {
        requester: PrincipalId,
    },
    Commit {
        requester: PrincipalId,
        pending: PendingAdmission,
    },
    Welcome,
    Done,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Flow {
    progress: JoinProgress,
    phase: Phase,
    /// Whom this side introduced to the newcomer already.
    introduced: BTreeSet<PrincipalId>,
    /// Whether the approver's invitation may have left this device.
    #[serde(default)]
    sent: bool,
}
fn store(ctx: &Ctx<'_>, flow: &Flow) -> Result<()> {
    ctx.tx.put(FLOW, flow.progress.request.as_bytes(), flow)
}
/// Marks an approval that was taken back before anybody came in by it.
const WITHDRAWN: &str = "join-approval-withdrawn";
pub(crate) fn withdrawn(ctx: &Ctx<'_>, request: RequestId) -> Result<bool> {
    ctx.tx.exists(WITHDRAWN, request.as_bytes())
}
/// What this endpoint decided about a request that others wait for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Decision {
    None,
    /// Approved, and the requester's answer is not here yet: it can still be taken back.
    Approved,
    /// The requester's answer is being carried out.
    Admitting,
    /// Another device approved it, and only that one takes it back.
    Elsewhere(PrincipalId, DeviceId),
    Final,
}
pub(crate) fn decision(ctx: &Ctx<'_>, space: SpaceId, request: RequestId) -> Result<Decision> {
    // An exchange about a request into another space that has the same ID is not about this one.
    let Some(flow) = ctx
        .tx
        .get::<Flow>(FLOW, request.as_bytes())?
        .filter(|flow| flow.progress.space == space)
    else {
        return Ok(match elsewhere(ctx, space, request)? {
            None => Decision::None,
            Some(by) if by.approved => Decision::Elsewhere(by.principal, by.device),
            Some(_) => Decision::Final,
        });
    };
    if matches!(flow.phase, Phase::Commit { .. }) {
        return Ok(Decision::Admitting);
    }
    let open = matches!(
        flow.phase,
        Phase::Offer { .. }
            | Phase::Send {
                next: AfterSend::Offer,
                ..
            }
    );
    Ok(if open && !withdrawn(ctx, request)? {
        Decision::Approved
    } else {
        Decision::Final
    })
}

/// The sealed control in which an approver tells the others who may decide what it decided.
pub(crate) const DECISION_CONTROL: &str = "rtk-sdk.join-decision";
/// What another device decided, by space and request.
const ELSEWHERE: &str = "join-decision-elsewhere";
#[derive(Serialize, Deserialize)]
struct DecisionNotice {
    request: RequestId,
    approved: bool,
}
#[derive(Serialize, Deserialize)]
struct Elsewhere {
    principal: PrincipalId,
    device: DeviceId,
    approved: bool,
}
fn elsewhere(ctx: &Ctx<'_>, space: SpaceId, request: RequestId) -> Result<Option<Elsewhere>> {
    ctx.tx
        .get(ELSEWHERE, &crate::join::request_key(space, request))
}
/// Tell the other devices that may decide requests into `space` what this one decided.
fn announce(ctx: &mut Ctx<'_>, space: SpaceId, request: RequestId, approved: bool) -> Result<()> {
    let record = space::load(ctx.tx, space)?;
    let others: BTreeSet<_> = space::roster(ctx, space)?
        .into_iter()
        .filter(|member| member.device != ctx.inner.device)
        .map(|member| member.principal)
        .filter(|principal| may_decide(ctx, &record, *principal))
        .collect();
    if others.is_empty() || !record.is_operational() {
        return Ok(());
    }
    let mut compose = crate::Compose::new(
        space,
        record.main_thread,
        rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
            name: DECISION_CONTROL.into(),
            body: rtk_codec::to_vec(&DecisionNotice { request, approved })?,
        }),
    );
    compose.audience = rtk_proto::Audience::Principals(others);
    crate::outbox::queue(ctx, compose).map(drop)
}
fn may_decide(ctx: &Ctx<'_>, record: &space::SpaceRecord, principal: PrincipalId) -> bool {
    ["admit", "invite"]
        .iter()
        .any(|right| record.policy.holds_at(principal, right, ctx.now))
}
/// Keep what another approver says it decided. It is for this device's reader alone: nobody is
/// admitted or refused by it, and the broker holds the exchange to the first decision anyway.
pub(crate) fn apply_decision(
    ctx: &Ctx<'_>,
    space: SpaceId,
    (principal, device): (PrincipalId, DeviceId),
    bytes: &[u8],
) -> Result<()> {
    let notice: DecisionNotice = rtk_codec::from_slice(bytes)?;
    let record = space::load(ctx.tx, space)?;
    let held = elsewhere(ctx, space, notice.request)?;
    if !may_decide(ctx, &record, principal) || held.is_some_and(|held| held.device != device) {
        return Err(Outcome::PolicyDenied.into());
    }
    if crate::join::find(ctx, Some(space), notice.request)?.is_none() {
        return Ok(());
    }
    ctx.tx.put(
        ELSEWHERE,
        &crate::join::request_key(space, notice.request),
        &Elsewhere {
            principal,
            device,
            approved: notice.approved,
        },
    )
}

/// Keep an undecided request as decided: nobody is let in by it any more.
fn settle(ctx: &Ctx<'_>, asked: &crate::join::PendingJoinRequest) -> Result<()> {
    // An exchange that runs under the same ID for another space goes on.
    if running(ctx, asked.request)? {
        return ctx.tx.delete(
            crate::store::kind::JOIN_REQUEST,
            &crate::join::request_key(asked.space, asked.request),
        );
    }
    let mut flow = Flow {
        progress: JoinProgress {
            space: asked.space,
            request: asked.request,
            expires: asked.expires,
            status: JoinStatus::NotAdmitted,
        },
        phase: Phase::Done,
        introduced: BTreeSet::new(),
        sent: false,
    };
    ctx.tx.put(
        SUBJECT,
        asked.request.as_bytes(),
        &(asked.space, asked.requester),
    )?;
    terminal(ctx, &mut flow, JoinStatus::NotAdmitted)
}
fn running(ctx: &Ctx<'_>, request: RequestId) -> Result<bool> {
    let flow = ctx.tx.get::<Flow>(FLOW, request.as_bytes())?;
    Ok(flow.is_some_and(|flow| flow.progress.status == JoinStatus::Pending))
}
/// `device` came into `space`, by whatever way and whoever let it in: what it still asks for
/// there needs no decision any more.
pub(crate) fn came_in(ctx: &Ctx<'_>, space: SpaceId, device: DeviceId) -> Result<()> {
    let asked = ctx.tx.scan::<crate::join::PendingJoinRequest>(
        crate::store::kind::JOIN_REQUEST,
        space.as_bytes(),
    )?;
    for (_, asked) in asked {
        if asked.device == device
            && matches!(
                decision(ctx, space, asked.request)?,
                Decision::None | Decision::Elsewhere(..)
            )
        {
            settle(ctx, &asked)?;
        }
    }
    Ok(())
}
/// End the requests of `principal` into `space`, or of everybody, whether they wait for a decision
/// or were approved. One that waits is kept as decided, so that it does not come in again.
pub(crate) fn end_requests(
    ctx: &Ctx<'_>,
    space: SpaceId,
    principal: Option<PrincipalId>,
) -> Result<()> {
    let asked = ctx
        .tx
        .scan::<crate::join::PendingJoinRequest>(crate::store::kind::JOIN_REQUEST, &[])?;
    for (_, asked) in asked {
        if asked.space != space || principal.is_some_and(|gone| gone != asked.requester) {
            continue;
        }
        match decision(ctx, asked.space, asked.request)? {
            Decision::Approved => ctx.tx.put(WITHDRAWN, asked.request.as_bytes(), &())?,
            Decision::None | Decision::Elsewhere(..) => settle(ctx, &asked)?,
            Decision::Admitting | Decision::Final => {}
        }
    }
    Ok(())
}
/// The handoff of an invitation, and whom it introduces to the newcomer.
fn invitation_payload(
    ctx: &mut Ctx<'_>,
    invitation: rtk_proto::Signed<crate::Invitation>,
) -> Result<(Vec<u8>, BTreeSet<PrincipalId>)> {
    let cards = crate::identity_card::for_invitation(ctx, &invitation.statement, HANDOFF)?;
    let introduced = cards.iter().map(crate::IdentityCard::principal).collect();
    let payload = rtk_codec::to_vec(&JoinHandoff::Invitation(invitation, cards))?;
    Ok((payload, introduced))
}
fn terminal(ctx: &Ctx<'_>, flow: &mut Flow, status: JoinStatus) -> Result<()> {
    flow.progress.status = status;
    flow.phase = Phase::Done;
    crate::join::forget_own(ctx, flow.progress.request)?;
    ctx.tx.delete(
        ELSEWHERE,
        &crate::join::request_key(flow.progress.space, flow.progress.request),
    )?;
    ctx.tx.delete(WITHDRAWN, flow.progress.request.as_bytes())?;
    ctx.tx.delete(
        crate::store::kind::JOIN_REQUEST,
        &crate::join::request_key(flow.progress.space, flow.progress.request),
    )?;
    store(ctx, flow)
}

/// Take an approval back. A requester that may hold the invitation is refused with its offer; one
/// that cannot is declined instead of invited.
fn withdraw(ctx: &mut Ctx<'_>, space: SpaceId, request: RequestId) -> Result<()> {
    announce(ctx, space, request, false)?;
    if let Some(mut flow) = ctx.tx.get::<Flow>(FLOW, request.as_bytes())?
        && !flow.sent
        && let Phase::Send { payload, next, .. } = &mut flow.phase
    {
        *payload = DECLINED.to_vec();
        *next = AfterSend::Declined;
        return store(ctx, &flow);
    }
    ctx.tx.put(WITHDRAWN, request.as_bytes(), &())
}

/// Read the durable handoff's actual status, including after the airlock entry was removed.
pub(crate) fn explain_request(
    ctx: &Ctx<'_>,
    request: RequestId,
) -> Result<rtk_explain::explain::JoinRequestReport> {
    let flow: Option<Flow> = ctx.tx.get(FLOW, request.as_bytes())?;
    let space = flow.as_ref().map(|flow| flow.progress.space);
    let pending = crate::join::find(ctx, space, request)?;
    let subject: Option<(SpaceId, PrincipalId)> = ctx.tx.get(SUBJECT, request.as_bytes())?;
    let (space, requester) = subject
        .or_else(|| pending.as_ref().map(|p| (p.space, p.requester)))
        .ok_or(Outcome::NotAdmitted)?;
    let me = ctx.principal()?;
    if requester != me {
        let record = space::load(ctx.tx, space)?;
        if !record.policy.holds_at(me, "admit", ctx.now)
            && !record.policy.holds_at(me, "invite", ctx.now)
        {
            return Err(Outcome::NotAdmitted.into());
        }
    }
    let status = match flow {
        Some(flow) => match flow.progress.status {
            JoinStatus::Pending if flow.progress.expires > ctx.now && !withdrawn(ctx, request)? => {
                rtk_explain::explain::JoinRequestStatus::Pending
            }
            JoinStatus::Admitted => rtk_explain::explain::JoinRequestStatus::Admitted,
            _ => rtk_explain::explain::JoinRequestStatus::NotAdmitted,
        },
        None if pending.is_some_and(|p| p.expires > ctx.now) => {
            rtk_explain::explain::JoinRequestStatus::Pending
        }
        None => rtk_explain::explain::JoinRequestStatus::NotAdmitted,
    };
    Ok(rtk_explain::explain::JoinRequestReport {
        id: request,
        requester,
        status,
    })
}

impl Endpoint {
    /// Store the exact sealed submission before any broker write. A retry resumes these bytes.
    pub async fn queue_join_submission(&self, bytes: Vec<u8>) -> Result<JoinProgress> {
        self.run_changed(move |ctx| {
            let request: crate::join::SealedJoinRequest = rtk_codec::from_slice(&bytes)?;
            if request.request == RequestId::from_bytes([0; 16])
                || request.sealed.requester != ctx.principal()?
                || request.sealed.device != ctx.inner.device
            {
                return Err(Outcome::PolicyDenied.into());
            }
            if ctx.tx.exists(FLOW, request.request.as_bytes())? {
                return Err(Outcome::CasConflict.into());
            }
            if ctx
                .tx
                .scan::<Flow>(FLOW, &[])?
                .into_iter()
                .filter(|(_, f)| matches!(f.progress.status, JoinStatus::Pending))
                .count()
                >= 128
            {
                return Err(Outcome::Overloaded.into());
            }
            ctx.tx.put(
                SUBJECT,
                request.request.as_bytes(),
                &(request.sealed.key.space, request.sealed.requester),
            )?;
            let flow = Flow {
                progress: JoinProgress {
                    space: request.sealed.key.space,
                    request: request.request,
                    expires: ctx.now.saturating_add(ctx.operational()?.airlock_window),
                    status: JoinStatus::Pending,
                },
                phase: Phase::Submit(bytes),
                introduced: BTreeSet::new(),
                sent: false,
            };
            store(ctx, &flow)?;
            Ok(flow.progress)
        })
        .await
    }
    /// Persist a decision and its signed invitation before submitting it. Repeated approvals
    /// resume the existing exchange instead of making a second invitation or MLS commit. A
    /// decline takes an earlier approval back until the requester's answer is being carried out,
    /// when it is too late: `cas-conflict`.
    pub async fn queue_join_decision(&self, request: RequestId, approve: bool) -> Result<()> {
        self.decide_join(None, request, approve).await
    }
    /// [`queue_join_decision`](Self::queue_join_decision) about the request into `space`, for an
    /// ID that names requests into several.
    pub async fn decide_join(
        &self,
        space: Option<SpaceId>,
        request: RequestId,
        approve: bool,
    ) -> Result<()> {
        self.run_changed(move |ctx| {
            let pending = crate::join::pending_request(ctx, space, request)?;
            match decision(ctx, pending.space, request)? {
                // Exchanges go by their ID: this one starts when the other is over.
                Decision::None if running(ctx, request)? => {
                    return Err(Outcome::CasConflict.into());
                }
                Decision::None => {}
                Decision::Approved if approve => return Ok(()),
                Decision::Approved => return withdraw(ctx, pending.space, request),
                Decision::Admitting if approve => return Ok(()),
                Decision::Admitting | Decision::Elsewhere(..) => {
                    return Err(Outcome::CasConflict.into());
                }
                // Somebody else declined it.
                Decision::Final if elsewhere(ctx, pending.space, request)?.is_some() => {
                    return Err(Outcome::CasConflict.into());
                }
                Decision::Final => return Err(Outcome::NotAdmitted.into()),
            }
            announce(ctx, pending.space, request, approve)?;
            let mut introduced = BTreeSet::new();
            let (payload, next) = if approve {
                let invitation =
                    space::invite_requested(ctx, pending.space, pending.requester, pending.intent)?;
                let (payload, cards) = invitation_payload(ctx, invitation)?;
                introduced = cards;
                (payload, AfterSend::Offer)
            } else {
                (DECLINED.to_vec(), AfterSend::Declined)
            };
            ctx.tx.put(
                SUBJECT,
                request.as_bytes(),
                &(pending.space, pending.requester),
            )?;
            store(
                ctx,
                &Flow {
                    progress: JoinProgress {
                        space: pending.space,
                        request,
                        expires: pending.expires,
                        status: JoinStatus::Pending,
                    },
                    phase: Phase::Send {
                        recipient: pending.requester,
                        payload,
                        next,
                    },
                    introduced,
                    sent: false,
                },
            )
        })
        .await
    }
    /// How a decision of this device's went, once the broker has it. `None` while it is on its way.
    pub async fn sent_join_decision(&self, request: RequestId) -> Result<Option<JoinStatus>> {
        self.run(move |ctx| {
            let flow = ctx.tx.get::<Flow>(FLOW, request.as_bytes())?;
            Ok(flow
                .filter(|flow| !matches!(flow.phase, Phase::Send { .. }))
                .map(|flow| flow.progress.status))
        })
        .await
    }
    /// Durable progress for the existing request read view. Lapse and decline have the same
    /// public result (§13.9), while an actual failed validation retains its typed outcome.
    pub async fn join_progress(&self, request: RequestId) -> Result<Option<JoinProgress>> {
        self.run(move |ctx| {
            let Some(mut flow) = ctx.tx.get::<Flow>(FLOW, request.as_bytes())? else {
                return Ok(None);
            };
            if flow.progress.status == JoinStatus::Pending && flow.progress.expires <= ctx.now {
                terminal(ctx, &mut flow, JoinStatus::NotAdmitted)?;
            }
            if withdrawn(ctx, request)? {
                flow.progress.status = JoinStatus::NotAdmitted;
            }
            Ok(Some(flow.progress))
        })
        .await
    }
    /// Read from KT, again when what is held ages, the entries the pending exchanges are about to
    /// be judged by: the requester's own, and at the approver that of whoever it admits (§4.3).
    /// `source` is asked for only when there is something to read, and one entry that cannot be
    /// read holds up its own exchange alone.
    async fn refresh_join_evidence(
        &self,
        source: impl std::future::Future<Output = Option<crate::KtSource>>,
    ) -> Result<()> {
        let stale = self
            .run(|ctx| {
                let mut stale = std::collections::BTreeSet::new();
                for (_, flow) in ctx.tx.scan::<Flow>(FLOW, &[])? {
                    if flow.progress.status != JoinStatus::Pending {
                        continue;
                    }
                    let (principal, device) = match &flow.phase {
                        Phase::Offer { requester } => {
                            let progress = &flow.progress;
                            let asked =
                                crate::join::find(ctx, Some(progress.space), progress.request)?;
                            let Some(asked) = asked else { continue };
                            (*requester, asked.device)
                        }
                        Phase::Submit(_) | Phase::Invitation | Phase::Consent(_) => {
                            (ctx.principal()?, ctx.inner.device)
                        }
                        _ => continue,
                    };
                    let trust = &ctx.inner.trust;
                    let half = rtk_types::DurationMs::from_millis(
                        rtk_types::defaults::KT_MAX_STALENESS.as_millis() / 2,
                    );
                    let Some(facts) = crate::facts::load(ctx.tx, principal)? else {
                        continue;
                    };
                    if crate::receive::verdict(
                        facts.kt_evidence(ctx.tx, device, &trust.kt, trust, ctx.now, half),
                    )?
                    .is_err()
                    {
                        stale.insert(principal);
                    }
                }
                Ok(stale)
            })
            .await?;
        if stale.is_empty() {
            return Ok(());
        }
        let Some(source) = source.await else {
            return Ok(());
        };
        for principal in stale {
            if let Err(error) = self.refresh_principal_kt(&source, principal).await {
                tracing::debug!(%principal, outcome = %error.outcome(), "join evidence not refreshed");
            }
        }
        Ok(())
    }
    /// Advance the pending exchanges once. It is safe to call after reopening the endpoint or
    /// reconnecting its broker session; no phase depends on a process-local flag.
    pub async fn drive_pending_joins(&self, client: &BrokerClient) -> Result<()> {
        self.admit_by_rule().await?;
        let flows = self
            .run(|ctx| {
                Ok(ctx
                    .tx
                    .scan::<Flow>(FLOW, &[])?
                    .into_iter()
                    .map(|(_, f)| f)
                    .filter(|f| f.progress.status == JoinStatus::Pending)
                    .collect::<Vec<_>>())
            })
            .await?;
        for flow in flows {
            let request = flow.progress.request;
            let requester = match &flow.phase {
                Phase::Offer { requester } | Phase::Commit { requester, .. } => Some(*requester),
                _ => None,
            };
            // The broker takes a step of an exchange once, and `cas-conflict` says that the exchange
            // is over: somebody else decided, or the other side ended it.
            let (sends, answers) = match &flow.phase {
                Phase::Send { next, .. } => (true, matches!(next, AfterSend::Welcome)),
                _ => (false, false),
            };
            let result = self.advance_join(client, flow).await;
            if let Err(error) = result {
                let outcome = error.outcome();
                let over = sends && outcome == Outcome::CasConflict;
                if waits_for_retry(&error) && !over {
                    tracing::debug!(%request, %outcome, "join waits for retry");
                } else {
                    self.run_changed(move |ctx| {
                        if let Some(mut flow) = ctx.tx.get::<Flow>(FLOW, request.as_bytes())? {
                            let status = if outcome == Outcome::NotFound
                                || outcome == Outcome::NotAdmitted
                                || (over && answers)
                            {
                                JoinStatus::NotAdmitted
                            } else {
                                JoinStatus::Failed(outcome.clone())
                            };
                            if let Some(recipient) = requester {
                                flow.phase = Phase::Send {
                                    recipient,
                                    payload: DECLINED.to_vec(),
                                    next: AfterSend::Failed(outcome),
                                };
                                store(ctx, &flow)?;
                            } else {
                                terminal(ctx, &mut flow, status)?;
                            }
                        }
                        Ok(())
                    })
                    .await?;
                }
            }
        }
        Ok(())
    }
    async fn advance_join(&self, client: &BrokerClient, mut flow: Flow) -> Result<()> {
        if flow.progress.expires <= self.now() {
            return self
                .run_changed(move |ctx| terminal(ctx, &mut flow, JoinStatus::NotAdmitted))
                .await;
        }
        let space = flow.progress.space;
        let request = flow.progress.request;
        let invites = matches!(
            flow.phase,
            Phase::Send {
                next: AfterSend::Offer,
                ..
            }
        );
        if invites && !flow.sent {
            flow.sent = true;
            let sending = flow.clone();
            let stands = self
                .run(move |ctx| {
                    let stands = decision(ctx, space, request)? == Decision::Approved;
                    if stands {
                        store(ctx, &sending)?;
                    }
                    Ok(stands)
                })
                .await?;
            if !stands {
                return Ok(());
            }
        }
        match &flow.phase {
            Phase::Submit(bytes) => {
                client
                    .join_request(
                        space,
                        request,
                        bytes.clone(),
                        None,
                        None,
                        Duration::from_secs(5),
                    )
                    .await?;
                flow.phase = Phase::Invitation;
            }
            Phase::Send {
                recipient,
                payload,
                next,
            } => {
                client
                    .join_request(
                        space,
                        request,
                        Vec::new(),
                        Some(payload.clone()),
                        Some(*recipient),
                        Duration::from_secs(5),
                    )
                    .await?;
                flow.phase = match next {
                    AfterSend::Offer => Phase::Offer {
                        requester: *recipient,
                    },
                    AfterSend::Welcome => Phase::Welcome,
                    AfterSend::Complete => {
                        flow.progress.status = JoinStatus::Admitted;
                        Phase::Done
                    }
                    AfterSend::Declined => {
                        flow.progress.status = JoinStatus::NotAdmitted;
                        Phase::Done
                    }
                    AfterSend::Failed(outcome) => {
                        flow.progress.status = JoinStatus::Failed(outcome.clone());
                        Phase::Done
                    }
                };
            }
            Phase::Invitation | Phase::Offer { .. } | Phase::Welcome => {
                let Some(bytes) = client
                    .join_request(
                        space,
                        request,
                        Vec::new(),
                        None,
                        None,
                        Duration::from_secs(5),
                    )
                    .await?
                else {
                    return Ok(());
                };
                return self
                    .run_changed(move |ctx| {
                        if bytes == DECLINED {
                            return terminal(ctx, &mut flow, JoinStatus::NotAdmitted);
                        }
                        let handoff: JoinHandoff = rtk_codec::from_slice(&bytes)?;
                        match (&flow.phase, handoff) {
                            (Phase::Invitation, JoinHandoff::Invitation(invitation, cards))
                                if invitation.statement.space == space
                                    && invitation.statement.invitee == ctx.principal()? =>
                            {
                                for card in cards {
                                    card.take(ctx)?;
                                }
                                match space::consider(ctx, invitation.clone())? {
                                    crate::JoinDecision::Offer(offer) => {
                                        flow.phase = Phase::Send {
                                            recipient: offer.invitation.statement.inviter,
                                            payload: rtk_codec::to_vec(&JoinHandoff::Offer(
                                                *offer,
                                            ))?,
                                            next: AfterSend::Welcome,
                                        };
                                    }
                                    crate::JoinDecision::Held { .. } => {
                                        flow.phase = Phase::Consent(Box::new(invitation))
                                    }
                                    crate::JoinDecision::Declined => {
                                        flow.phase = Phase::Send {
                                            recipient: invitation.statement.inviter,
                                            payload: DECLINED.to_vec(),
                                            next: AfterSend::Declined,
                                        }
                                    }
                                }
                            }
                            (Phase::Offer { requester }, JoinHandoff::Offer(offer))
                                if offer.invitation.statement.space == space
                                    && offer.invitation.statement.invitee == *requester =>
                            {
                                let requester = *requester;
                                // What was approved is the KeyPackage the request named.
                                let asked =
                                    crate::join::pending_request(ctx, Some(space), request)?;
                                if offer.consent.statement.key_package_ref != asked.key_package {
                                    return Err(Outcome::NotAdmitted.into());
                                }
                                let pending = space::admit(ctx, offer)?;
                                flow.phase = Phase::Commit { requester, pending };
                            }
                            (Phase::Welcome, JoinHandoff::Welcome(welcome))
                                if welcome.invitation.statement.space == space =>
                            {
                                space::accept_welcome(ctx, welcome)?;
                                return terminal(ctx, &mut flow, JoinStatus::Admitted);
                            }
                            (_, JoinHandoff::Declined) => {
                                return terminal(ctx, &mut flow, JoinStatus::NotAdmitted);
                            }
                            _ => return Err(Outcome::Malformed.into()),
                        }
                        store(ctx, &flow)
                    })
                    .await;
            }
            Phase::Commit { requester, pending } => {
                let requester = *requester;
                let pending = *pending;
                if let crate::OutboxStatus::Failed(outcome) =
                    self.outbox_status(pending.commit).await?
                {
                    return Err(outcome.into());
                }
                let mut welcome = self.welcome(pending).await?;
                if !flow.introduced.is_empty() {
                    let introduced = flow.introduced.clone();
                    welcome = self
                        .run(move |ctx| {
                            space::introduce(ctx, &mut welcome, &introduced, HANDOFF)?;
                            Ok(welcome)
                        })
                        .await?;
                }
                flow.phase = Phase::Send {
                    recipient: requester,
                    payload: rtk_codec::to_vec(&JoinHandoff::Welcome(welcome))?,
                    next: AfterSend::Complete,
                };
                // The approver is done once its Welcome is durably handed off; only the requester
                // can claim to have accepted it. Preserve a pending status until that send succeeds.
            }
            Phase::Consent(invitation) => {
                let invitation = (**invitation).clone();
                return self
                    .run_changed(move |ctx| {
                        let pending = ctx
                            .tx
                            .scan::<space::PendingJoin>(crate::store::kind::JOIN, &[])?
                            .into_iter()
                            .map(|(_, p)| p)
                            .find(|p| p.invitation.as_ref() == Some(&invitation));
                        if let Some(pending) = pending {
                            let offer = crate::JoinOffer {
                                egress: ctx.tx.get(
                                    "prepared-join-egress",
                                    invitation.statement.space.as_bytes(),
                                )?,
                                permission: space::journal_permission(
                                    ctx,
                                    &invitation,
                                    &pending.consent,
                                )?,
                                invitation: invitation.clone(),
                                key_package: pending.key_package,
                                consent: pending.consent,
                                certificate: ctx.identity()?.certificate,
                            };
                            flow.phase = Phase::Send {
                                recipient: invitation.statement.inviter,
                                payload: rtk_codec::to_vec(&JoinHandoff::Offer(offer))?,
                                next: AfterSend::Welcome,
                            };
                            store(ctx, &flow)?;
                        }
                        Ok(())
                    })
                    .await;
            }
            Phase::Done => return Ok(()),
        }
        self.run_changed(move |ctx| {
            if matches!(flow.phase, Phase::Done) {
                let status = flow.progress.status.clone();
                terminal(ctx, &mut flow, status)
            } else {
                store(ctx, &flow)
            }
        })
        .await
    }
}

/// Whether a step of a join exchange that failed leaves it pending, to be taken again at the next
/// tick until the exchange lapses: the broker or the network was not there, an input has not
/// arrived, or this endpoint's own storage or runtime failed, which says nothing about the
/// exchange (it is not declined, and the other side is not told so). Any other outcome ends it.
fn waits_for_retry(error: &crate::SdkError) -> bool {
    !crate::receive::item_error(error)
        || matches!(
            error.outcome(),
            Outcome::DurablyQueued
                | Outcome::TargetUnavailable
                | Outcome::TimedOut
                | Outcome::Overloaded
                | Outcome::OutcomeUnknown { .. }
                | Outcome::PolicyInputStale
                | Outcome::CasConflict
        )
}

/// One owned polling task for an endpoint's durable exchanges. Dropping it stops that task;
/// `close` also observes task completion. Stored work survives either shutdown.
pub struct JoinDriver {
    stop: watch::Sender<bool>,
    tasks: JoinSet<()>,
}
impl JoinDriver {
    /// Reacquire the service's current client on every tick, and where it reads KT when an
    /// exchange needs an entry. An unavailable session pauses polling; replacing a session does
    /// not strand the endpoint's durable exchanges.
    pub fn start<F, Fut, Kt>(endpoint: Endpoint, mut client: F) -> Self
    where
        F: FnMut() -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Option<(Arc<BrokerClient>, Kt)>> + Send,
        Kt: std::future::Future<Output = Option<crate::KtSource>> + Send,
    {
        let (stop, mut receiver) = watch::channel(false);
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(2));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = receiver.changed() => break,
                    _ = tick.tick() => {
                        tokio::select! {
                            _ = receiver.changed() => break,
                            result = async {
                                let Some((client, kt)) = client().await else {
                                    return Ok(());
                                };
                                endpoint.refresh_join_evidence(kt).await?;
                                endpoint.drive_pending_joins(&client).await
                            } => if let Err(error) = result {
                                tracing::warn!(outcome = %error.outcome(), "join progress could not be stored");
                            }
                        }
                    }
                }
            }
        });
        Self { stop, tasks }
    }
    pub async fn close(mut self) {
        let _ = self.stop.send(true);
        while self.tasks.join_next().await.is_some() {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SdkError;

    /// A join exchange ends for a verdict on it and waits through a fault of this endpoint's own
    /// storage or runtime, which is no verdict: the next tick takes the step again.
    #[test]
    fn a_fault_of_this_endpoint_leaves_a_join_pending_and_a_verdict_ends_it() {
        let waits = [
            SdkError::Store(rtk_store::StoreError::Backend("medium".into())),
            SdkError::Store(rtk_store::StoreError::Invalid(
                "stored join-flow record does not decode".into(),
            )),
            SdkError::Mls(rtk_mls::Error::Storage(rtk_mls::KvError::Corrupt)),
            SdkError::Failpoint("endpoint.apply_delivery".into()),
            SdkError::Outcome(Outcome::TargetUnavailable),
            SdkError::Outcome(Outcome::PolicyInputStale),
        ];
        for error in waits {
            assert!(waits_for_retry(&error), "{error}");
        }
        let ends = [
            SdkError::Outcome(Outcome::PolicyDenied),
            SdkError::Outcome(Outcome::NotAdmitted),
            SdkError::Outcome(Outcome::Malformed),
        ];
        for error in ends {
            assert!(!waits_for_retry(&error), "{error}");
        }
    }
}
