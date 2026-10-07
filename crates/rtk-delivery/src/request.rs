use rtk_types::{DurationMs, EffectClass, Outcome, RequestId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::effect::{EffectClassification, OperationDescriptor, classify_operation};
use crate::error::{DeliveryError, Result};

/// The mandatory request acceptance deadline (§6.5).
pub const ACCEPTANCE_DEADLINE: DurationMs = DurationMs::from_days(14);
/// The dispute window D (§6.5).
pub const DISPUTE_WINDOW: DurationMs = DurationMs::from_days(30);

/// Inputs to the typed request admission check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestAdmission<'a> {
    /// Operation descriptor, if the registry knows it.
    pub descriptor: Option<&'a OperationDescriptor>,
    /// Effect class claimed by the public header.
    pub header_effect_class: Option<EffectClass>,
    /// Whether the sealed body carries an effect key.
    pub effect_key_present: bool,
    /// Request deadline.
    pub deadline: Timestamp,
    /// Current decision time.
    pub now: Timestamp,
    /// Whether a root request has the explicit `request:root` right.
    pub root_authorized: bool,
    /// Whether this is a root request.
    pub is_root: bool,
}

/// Validate the request fields that delivery can decide without consulting policy or storage.
pub fn validate_request_admission(input: RequestAdmission<'_>) -> Result<EffectClassification> {
    if input.deadline <= input.now {
        return Err(DeliveryError::Outcome(Outcome::TimedOut));
    }
    if input.is_root && !input.root_authorized {
        return Err(DeliveryError::Outcome(Outcome::PolicyDenied));
    }
    let classification = classify_operation(input.descriptor)?;
    let expected = match classification {
        EffectClassification::E1 => Some(EffectClass::E1),
        EffectClassification::E2 => Some(EffectClass::E2),
        EffectClassification::E3(_) => Some(EffectClass::E3),
    };
    if input.header_effect_class != expected {
        return Err(DeliveryError::Outcome(Outcome::HeaderMismatch));
    }
    if expected.is_some_and(|class| class != EffectClass::E1) && !input.effect_key_present {
        return Err(DeliveryError::Outcome(Outcome::Malformed));
    }
    Ok(classification)
}

/// Request lifecycle states.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RequestState {
    /// The operation has been submitted.
    Submitted,
    /// Work ended operationally but has not been accepted or disputed.
    OperationallyClosed,
    /// A requester or named authority accepted the result.
    Accepted,
    /// The acceptance deadline passed without acceptance.
    Lapsed,
    /// A dispute is open.
    Disputed,
    /// The dispute was resolved or its window closed.
    DisputeClosed,
}

/// Why a request became operationally closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CloseReason {
    /// The operation completed.
    Completed,
    /// It was cancelled.
    Cancelled,
    /// It reached the dead-letter queue.
    DeadLettered,
}

/// Evidence attached to an acceptance. The lifecycle stores only a stable reference; the
/// referenced message, locator, artifact hash, or test output remains in the protocol layer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptanceEvidence {
    /// A stable evidence reference.
    pub reference: String,
}

/// Events that advance a request lifecycle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LifecycleEvent {
    /// Close operational work.
    OperationalClose { reason: CloseReason, at: Timestamp },
    /// Signed acceptance with evidence.
    Accept {
        evidence: AcceptanceEvidence,
        at: Timestamp,
    },
    /// Open a dispute.
    Dispute { at: Timestamp },
    /// Resolve an open dispute.
    ResolveDispute { at: Timestamp },
    /// Evaluate acceptance/dispute timers.
    Tick { now: Timestamp },
}

/// A pure request lifecycle record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestLifecycle {
    /// Request identity.
    pub request_id: RequestId,
    /// The request deadline. It is never optional.
    pub deadline: Timestamp,
    /// Current state.
    pub state: RequestState,
    /// Operational close reason, once closed.
    pub close_reason: Option<CloseReason>,
    /// Time operational work closed.
    pub operationally_closed_at: Option<Timestamp>,
    /// Acceptance evidence, once accepted.
    pub acceptance: Option<AcceptanceEvidence>,
    /// Acceptance deadline, derived at operational close.
    pub acceptance_deadline: Option<Timestamp>,
    /// End of the dispute window.
    pub dispute_deadline: Option<Timestamp>,
}

impl RequestLifecycle {
    /// Submit a request. `deadline` must be explicit and after submission.
    pub fn submit(
        request_id: RequestId,
        submitted_at: Timestamp,
        deadline: Timestamp,
    ) -> Result<Self> {
        if deadline <= submitted_at {
            return Err(DeliveryError::Outcome(Outcome::TimedOut));
        }
        Ok(Self {
            request_id,
            deadline,
            state: RequestState::Submitted,
            close_reason: None,
            operationally_closed_at: None,
            acceptance: None,
            acceptance_deadline: None,
            dispute_deadline: None,
        })
    }

    /// Whether the request's execution deadline has elapsed. This is an outcome annotation and
    /// does not silently close the lifecycle.
    pub fn timed_out(&self, now: Timestamp) -> bool {
        now >= self.deadline && matches!(self.state, RequestState::Submitted)
    }

    /// Return the deadline outcome when it has elapsed.
    pub fn outcome_at(&self, now: Timestamp) -> Option<Outcome> {
        self.timed_out(now).then_some(Outcome::TimedOut)
    }

    /// Apply one lifecycle event.
    pub fn apply(&mut self, event: LifecycleEvent) -> Result<RequestState> {
        match event {
            LifecycleEvent::OperationalClose { reason, at } => {
                if self.state != RequestState::Submitted {
                    return Err(DeliveryError::Invalid("request is not submitted"));
                }
                self.state = RequestState::OperationallyClosed;
                self.close_reason = Some(reason);
                self.operationally_closed_at = Some(at);
                let acceptance_deadline = at.saturating_add(ACCEPTANCE_DEADLINE);
                self.acceptance_deadline = Some(acceptance_deadline);
                self.dispute_deadline = Some(acceptance_deadline.saturating_add(DISPUTE_WINDOW));
            }
            LifecycleEvent::Accept { evidence, at } => {
                if self.state != RequestState::OperationallyClosed
                    || self
                        .acceptance_deadline
                        .is_none_or(|deadline| at > deadline)
                {
                    return Err(DeliveryError::Invalid("acceptance is outside its window"));
                }
                self.acceptance = Some(evidence);
                self.state = RequestState::Accepted;
                let base = self.operationally_closed_at.unwrap_or(at);
                self.dispute_deadline = Some(base.max(at).saturating_add(DISPUTE_WINDOW));
            }
            LifecycleEvent::Dispute { at } => {
                let allowed = match self.state {
                    RequestState::OperationallyClosed => self
                        .acceptance_deadline
                        .is_some_and(|deadline| at <= deadline),
                    RequestState::Accepted | RequestState::Lapsed => {
                        self.dispute_deadline.is_some_and(|deadline| at <= deadline)
                    }
                    _ => false,
                };
                if !allowed {
                    return Err(DeliveryError::Invalid(
                        "request is outside its dispute window",
                    ));
                }
                self.state = RequestState::Disputed;
            }
            LifecycleEvent::ResolveDispute { .. } => {
                if self.state != RequestState::Disputed {
                    return Err(DeliveryError::Invalid("request is not disputed"));
                }
                self.state = RequestState::DisputeClosed;
            }
            LifecycleEvent::Tick { now } => {
                self.tick(now)?;
            }
        }
        Ok(self.state)
    }

    /// Apply timer transitions. A cancelled/dead-lettered request lapses unless disputed before
    /// the acceptance deadline. Acceptance and lapse both close after D.
    pub fn tick(&mut self, now: Timestamp) -> Result<RequestState> {
        match self.state {
            RequestState::OperationallyClosed
                if self
                    .acceptance_deadline
                    .is_some_and(|deadline| now > deadline) =>
            {
                self.state = RequestState::Lapsed;
                self.dispute_deadline = Some(now.saturating_add(DISPUTE_WINDOW));
            }
            RequestState::Accepted | RequestState::Lapsed
                if self.dispute_deadline.is_some_and(|deadline| now > deadline) =>
            {
                self.state = RequestState::DisputeClosed;
            }
            _ => {}
        }
        Ok(self.state)
    }

    /// Whether a state is terminal.
    pub const fn terminal(&self) -> bool {
        matches!(self.state, RequestState::DisputeClosed)
    }
}

/// A `wait-for` dependency and its deadline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DependencyWait {
    /// The dependency's message reference digest, represented by a stable opaque ID.
    pub dependency: rtk_types::MessageRef,
    /// Deadline for arrival.
    pub deadline: Timestamp,
}

/// Result of evaluating a dependency wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DependencyStatus {
    Waiting,
    Satisfied,
    Missing,
    Burned,
}

/// Evaluate a `wait-for` dependency.
pub fn dependency_status(
    wait: DependencyWait,
    now: Timestamp,
    arrived: bool,
    burned: bool,
) -> DependencyStatus {
    if burned {
        DependencyStatus::Burned
    } else if arrived {
        DependencyStatus::Satisfied
    } else if now > wait.deadline {
        DependencyStatus::Missing
    } else {
        DependencyStatus::Waiting
    }
}
