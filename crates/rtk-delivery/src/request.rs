//! Request admission, per-request outcomes, acceptance and dispute closure (§6.5).
use crate::{DeliveryError, EffectClassification, Result};
use rtk_crypto::{KeyClass, StatementClass, VerifyingKey};
use rtk_proto::{Signed, Statement};
use rtk_types::{
    ClosingWindows, DurationMs, EffectClass, Generation, HasOutcome, Outcome, PrincipalId,
    RequestId, Timestamp,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
pub const ACCEPTANCE_DEADLINE: DurationMs = rtk_types::defaults::ACCEPTANCE_DEADLINE;
/// Tolerate bounded signer clock skew; lifecycle deadlines still use sequenced time (§6.5).
pub const ACCEPTANCE_CLOCK_SKEW: DurationMs = DurationMs::from_mins(5);
pub const DISPUTE_WINDOW: DurationMs = rtk_types::defaults::DISPUTE_WINDOW;
#[derive(Clone, Copy, Debug)]
pub struct RequestAdmission {
    pub classification: EffectClassification,
    pub header_effect_class: Option<EffectClass>,
    pub effect_key_present: bool,
    pub deadline: Option<Timestamp>,
    pub now: Timestamp,
    pub root_authorized: bool,
    pub is_root: bool,
}
pub fn validate_request_admission(a: RequestAdmission) -> Result<EffectClassification> {
    let deadline = a.deadline.ok_or(Outcome::Malformed)?;
    if deadline <= a.now {
        return Err(Outcome::TimedOut.into());
    }
    if a.is_root && !a.root_authorized {
        return Err(Outcome::PolicyDenied.into());
    }
    if a.header_effect_class != Some(a.classification.class()) {
        return Err(Outcome::HeaderMismatch.into());
    }
    if a.classification.class() != EffectClass::E1 && !a.effect_key_present {
        return Err(Outcome::Malformed.into());
    }
    Ok(a.classification)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RequestState {
    Submitted,
    OperationallyClosed,
    Accepted,
    Lapsed,
    Disputed,
    DisputeClosed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CloseReason {
    Completed,
    Cancelled,
    DeadLettered,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AcceptanceEvidence {
    Message(rtk_types::MessageRef),
    ArtifactHash([u8; 32]),
    Locator(rtk_proto::Locator),
    TestOutput(rtk_types::MessageRef),
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptanceStatement {
    pub request: RequestId,
    pub generation: Generation,
    pub authority: PrincipalId,
    pub evidence: Vec<AcceptanceEvidence>,
    pub at: Timestamp,
}
impl Statement for AcceptanceStatement {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.request-acceptance", KeyClass::Device)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifecycleEvent {
    OperationalClose { reason: CloseReason, at: Timestamp },
    Dispute { at: Timestamp },
    ResolveDispute { at: Timestamp },
    Tick { now: Timestamp },
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestLifecycle {
    request_id: RequestId,
    generation: Generation,
    deadline: Timestamp,
    state: RequestState,
    close_reason: Option<CloseReason>,
    closed_at: Option<Timestamp>,
    acceptance: Option<Signed<AcceptanceStatement>>,
    acceptance_deadline: Option<Timestamp>,
    dispute_deadline: Option<Timestamp>,
    last_at: Timestamp,
    outcome: Option<Outcome>,
    #[serde(default)]
    windows: ClosingWindows,
}
impl RequestLifecycle {
    pub fn submit(
        request: RequestId,
        generation: Generation,
        submitted_at: Timestamp,
        deadline: Timestamp,
    ) -> Result<Self> {
        if deadline <= submitted_at {
            return Err(Outcome::TimedOut.into());
        }
        Ok(Self {
            request_id: request,
            generation,
            deadline,
            state: RequestState::Submitted,
            close_reason: None,
            closed_at: None,
            acceptance: None,
            acceptance_deadline: None,
            dispute_deadline: None,
            last_at: submitted_at,
            outcome: Some(Outcome::DurablyQueued),
            windows: ClosingWindows::default(),
        })
    }
    /// The same request with the windows its header states (§6.5).
    pub fn closing_within(mut self, windows: ClosingWindows) -> Self {
        self.windows = windows;
        self
    }
    pub const fn state(&self) -> RequestState {
        self.state
    }
    /// When the request closed operationally, unless it was redriven since.
    pub const fn closed_at(&self) -> Option<Timestamp> {
        self.closed_at
    }
    pub const fn accepted(&self) -> bool {
        self.acceptance.is_some()
    }
    pub const fn id(&self) -> RequestId {
        self.request_id
    }
    /// Latest applied event/tick. Drivers may clamp a local preview to this observed time;
    /// sequenced transitions still use the sequencer's original timestamp (§6.5).
    pub const fn observed_at(&self) -> Timestamp {
        self.last_at
    }
    pub const fn deadline(&self) -> Timestamp {
        self.deadline
    }
    pub const fn acceptance_deadline(&self) -> Option<Timestamp> {
        self.acceptance_deadline
    }
    pub const fn dispute_deadline(&self) -> Option<Timestamp> {
        self.dispute_deadline
    }
    pub fn outcome_at(&self, now: Timestamp) -> Option<Outcome> {
        if self.state == RequestState::Submitted
            && now >= self.deadline
            && self.outcome == Some(Outcome::DurablyQueued)
        {
            Some(Outcome::TimedOut)
        } else {
            self.outcome.clone()
        }
    }
    /// The driver supplies the current authority/claim decision for sequenced lifecycle writes.
    pub fn apply(
        &mut self,
        event: LifecycleEvent,
        authority: core::result::Result<(), Outcome>,
    ) -> Result<RequestState> {
        authority?;
        let now = match event {
            LifecycleEvent::Tick { now } => now,
            LifecycleEvent::OperationalClose { at, .. }
            | LifecycleEvent::Dispute { at }
            | LifecycleEvent::ResolveDispute { at } => at,
        };
        self.tick(now)?;
        match event {
            LifecycleEvent::OperationalClose { reason, at } => {
                if self.state != RequestState::Submitted {
                    return Err(Outcome::PolicyDenied.into());
                }
                let deadline = at
                    .checked_add(self.windows.acceptance)
                    .ok_or(Outcome::Malformed)?;
                let dispute = deadline
                    .checked_add(self.windows.dispute)
                    .ok_or(Outcome::Malformed)?;
                self.state = RequestState::OperationallyClosed;
                self.close_reason = Some(reason);
                self.closed_at = Some(at);
                self.acceptance_deadline = Some(deadline);
                self.dispute_deadline = Some(dispute);
            }
            LifecycleEvent::Dispute { .. } => {
                if !matches!(
                    self.state,
                    RequestState::OperationallyClosed
                        | RequestState::Accepted
                        | RequestState::Lapsed
                ) {
                    return Err(Outcome::PolicyDenied.into());
                }
                self.state = RequestState::Disputed;
            }
            LifecycleEvent::ResolveDispute { .. } => {
                if self.state != RequestState::Disputed {
                    return Err(Outcome::PolicyDenied.into());
                }
                self.state = RequestState::DisputeClosed;
            }
            LifecycleEvent::Tick { .. } => {}
        }
        Ok(self.state)
    }
    /// `principal` and the named acceptance authorities are authenticated driver inputs; the
    /// domain-separated device signature and request/generation binding are verified here.
    pub fn accept(
        &mut self,
        signed: Signed<AcceptanceStatement>,
        key: &VerifyingKey,
        principal: PrincipalId,
        eligible: &BTreeSet<PrincipalId>,
        now: Timestamp,
    ) -> Result<()> {
        self.tick(now)?;
        let a = signed
            .verify(key)
            .map_err(|e| DeliveryError::from(e.outcome()))?;
        if self.state != RequestState::OperationallyClosed
            || self.close_reason != Some(CloseReason::Completed)
            || a.request != self.request_id
            || a.generation != self.generation
            || a.authority != principal
            || !eligible.contains(&principal)
            || a.evidence.is_empty()
            || a.at > now.saturating_add(ACCEPTANCE_CLOCK_SKEW)
            || self
                .closed_at
                .is_none_or(|at| a.at.saturating_add(ACCEPTANCE_CLOCK_SKEW) < at)
        {
            return Err(Outcome::PolicyDenied.into());
        }
        self.dispute_deadline = Some(
            now.checked_add(self.windows.dispute)
                .ok_or(Outcome::Malformed)?,
        );
        self.acceptance = Some(signed);
        self.state = RequestState::Accepted;
        Ok(())
    }
    pub fn tick(&mut self, now: Timestamp) -> Result<RequestState> {
        if now < self.last_at {
            return Err(Outcome::Malformed.into());
        }
        self.last_at = now;
        if self.state == RequestState::OperationallyClosed
            && self.acceptance_deadline.is_some_and(|t| now >= t)
        {
            self.state = RequestState::Lapsed;
        }
        if matches!(self.state, RequestState::Accepted | RequestState::Lapsed)
            && self.dispute_deadline.is_some_and(|t| now >= t)
        {
            self.state = RequestState::DisputeClosed;
        }
        Ok(self.state)
    }
    pub fn record_outcome(&mut self, outcome: Outcome) -> Result<()> {
        if self.state == RequestState::DisputeClosed {
            return Err(Outcome::PolicyDenied.into());
        }
        self.outcome = Some(outcome);
        Ok(())
    }
    /// Deliberate, reauthorized DLQ handling restarts this lifecycle within its original deadline (§10.1).
    pub fn redrive(&mut self, now: Timestamp) -> Result<()> {
        if now >= self.deadline {
            return Err(Outcome::TimedOut.into());
        }
        if self.close_reason != Some(CloseReason::DeadLettered)
            || self.acceptance.is_some()
            || self.state == RequestState::Disputed
            || self.state == RequestState::DisputeClosed
        {
            return Err(Outcome::PolicyDenied.into());
        }
        self.generation = self.generation.next().ok_or(Outcome::Fenced)?;
        self.state = RequestState::Submitted;
        self.close_reason = None;
        self.closed_at = None;
        self.acceptance_deadline = None;
        self.dispute_deadline = None;
        self.outcome = Some(Outcome::DurablyQueued);
        self.last_at = now;
        Ok(())
    }
    pub const fn generation(&self) -> Generation {
        self.generation
    }
    pub fn terminal(&self) -> bool {
        self.state == RequestState::DisputeClosed
    }
}
#[derive(Clone, Debug, Default)]
pub struct RequestBook {
    requests: BTreeMap<RequestId, RequestLifecycle>,
}
impl RequestBook {
    pub fn insert(&mut self, request: RequestLifecycle) -> Result<()> {
        if self.requests.contains_key(&request.id()) {
            return Err(Outcome::CasConflict.into());
        }
        self.requests.insert(request.id(), request);
        Ok(())
    }
    pub fn get(&self, id: RequestId) -> Option<&RequestLifecycle> {
        self.requests.get(&id)
    }
    pub fn get_mut(&mut self, id: RequestId) -> Option<&mut RequestLifecycle> {
        self.requests.get_mut(&id)
    }
    pub fn outcome(&self, id: RequestId, now: Timestamp) -> Result<Option<Outcome>> {
        Ok(self
            .requests
            .get(&id)
            .ok_or(Outcome::NotFound)?
            .outcome_at(now))
    }
}
