use std::collections::{BTreeMap, BTreeSet};

use rtk_proto::{AndonControl, AndonScope, NoticePayload};
use rtk_types::{DurationMs, MessageRef, Outcome, PrincipalId, RetentionClass, Timestamp};
use serde::{Deserialize, Serialize};

use crate::error::{DeliveryError, Result};

/// Four-state cooperative cancellation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CancellationState {
    Requested,
    Acknowledged,
    Stopped,
    CleanedUp,
    ForceClosed,
}

/// One cleanup obligation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupStep {
    /// Description rendered to an operator.
    pub description: String,
    /// Deadline for the cleanup step.
    pub deadline: Timestamp,
    /// Whether completed.
    pub complete: bool,
}

/// Cancellation record propagated to child requests.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cancellation {
    /// Target request.
    pub request_id: rtk_types::RequestId,
    /// Current state.
    pub state: CancellationState,
    /// Cleanup obligations.
    pub cleanup: Vec<CleanupStep>,
    /// Force-close description of outstanding work.
    pub outstanding: Vec<String>,
}

impl Cancellation {
    /// Start a cancellation.
    pub fn new(request_id: rtk_types::RequestId) -> Self {
        Self {
            request_id,
            state: CancellationState::Requested,
            cleanup: Vec::new(),
            outstanding: Vec::new(),
        }
    }
    /// Acknowledge receipt.
    pub fn acknowledge(&mut self) -> Result<()> {
        self.transition(CancellationState::Acknowledged)
    }
    /// Stop at the next cooperative boundary.
    pub fn stop(&mut self) -> Result<()> {
        self.transition(CancellationState::Stopped)
    }
    /// Mark cleanup complete when all obligations are complete.
    pub fn cleanup(&mut self) -> Result<()> {
        if self.cleanup.iter().any(|step| !step.complete) {
            return Err(DeliveryError::Invalid("cleanup obligations remain"));
        }
        self.transition(CancellationState::CleanedUp)
    }
    /// Operator force-close. Outstanding unknown effects remain visible.
    pub fn force_close(&mut self, outstanding: impl IntoIterator<Item = String>) {
        self.outstanding = outstanding.into_iter().collect();
        self.state = CancellationState::ForceClosed;
    }
    fn transition(&mut self, next: CancellationState) -> Result<()> {
        let valid = matches!(
            (self.state, next),
            (
                CancellationState::Requested,
                CancellationState::Acknowledged
            ) | (CancellationState::Acknowledged, CancellationState::Stopped)
                | (CancellationState::Stopped, CancellationState::CleanedUp)
        );
        if !valid {
            return Err(DeliveryError::Invalid("invalid cancellation transition"));
        }
        self.state = next;
        Ok(())
    }
}

/// Scope of an andon restriction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum AndonTarget {
    Space,
    Thread(rtk_types::ThreadId),
    Principal(PrincipalId),
}

impl From<AndonScope> for AndonTarget {
    fn from(scope: AndonScope) -> Self {
        match scope {
            AndonScope::Space => Self::Space,
            AndonScope::Thread(id) => Self::Thread(id),
            AndonScope::Principal(id) => Self::Principal(id),
        }
    }
}

/// Mandatory andon restrictions, outside recipient consent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Andon {
    paused: BTreeSet<AndonTarget>,
    stopped: BTreeSet<AndonTarget>,
}

impl Andon {
    /// Raise or clear one restriction.
    pub fn set(&mut self, target: AndonTarget, control: AndonControl, raised: bool) {
        let set = match control {
            AndonControl::PauseDispatch => &mut self.paused,
            AndonControl::StopExecution => &mut self.stopped,
        };
        if raised {
            set.insert(target);
        } else {
            set.remove(&target);
        }
    }
    /// Whether new work may start.
    pub fn allows_dispatch(&self, target: AndonTarget) -> bool {
        !self.paused.contains(&AndonTarget::Space) && !self.paused.contains(&target)
    }
    /// Whether an in-flight call may cross its next boundary.
    pub fn allows_execution(&self, target: AndonTarget) -> bool {
        !self.stopped.contains(&AndonTarget::Space) && !self.stopped.contains(&target)
    }
}

/// A two-phase cooperative interrupt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum InterruptState {
    Notified,
    SafePointReached,
    ReportedCouldNot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CooperativeInterrupt {
    /// Request being interrupted.
    pub request: Option<rtk_types::RequestId>,
    /// Deadline.
    pub deadline: Timestamp,
    /// Current phase.
    pub state: InterruptState,
}

impl CooperativeInterrupt {
    /// Create a notified interrupt.
    pub const fn notified(request: Option<rtk_types::RequestId>, deadline: Timestamp) -> Self {
        Self {
            request,
            deadline,
            state: InterruptState::Notified,
        }
    }
    /// Reach a safe point.
    pub fn safe_point(&mut self, now: Timestamp) -> Result<()> {
        if now > self.deadline {
            return Err(DeliveryError::Outcome(Outcome::ExpiredUnacknowledged));
        }
        self.state = InterruptState::SafePointReached;
        Ok(())
    }
    /// Report inability to stop safely.
    pub fn report_could_not(&mut self, now: Timestamp) -> Result<()> {
        if now > self.deadline {
            return Err(DeliveryError::Outcome(Outcome::ExpiredUnacknowledged));
        }
        self.state = InterruptState::ReportedCouldNot;
        Ok(())
    }
    /// Whether the deadline has elapsed without a report.
    pub fn deadline_missed(&self, now: Timestamp) -> bool {
        now > self.deadline && matches!(self.state, InterruptState::Notified)
    }
}

/// A notice with NOTAM supersession and cancellation semantics.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notice {
    /// Stable notice ID.
    pub id: MessageRef,
    /// Payload rendered to recipients.
    pub payload: NoticePayload,
    /// Author.
    pub author: PrincipalId,
    /// Whether cancelled.
    pub cancelled: bool,
    /// Whether this is a pin.
    pub pin: bool,
}

/// Active notices with supersession/cancellation.
#[derive(Clone, Debug, Default)]
pub struct NoticeBoard {
    notices: BTreeMap<MessageRef, Notice>,
}

impl NoticeBoard {
    /// Add a notice and apply its supersede reference.
    pub fn add(&mut self, notice: Notice) {
        if let Some(previous) = notice.payload.supersedes {
            self.notices.remove(&previous);
        }
        self.notices.insert(notice.id, notice);
    }
    /// Cancel a notice authored by the principal.
    pub fn cancel(&mut self, id: MessageRef, author: PrincipalId, is_admin: bool) -> Result<()> {
        let notice = self
            .notices
            .get_mut(&id)
            .ok_or(DeliveryError::Outcome(Outcome::NotFound))?;
        if notice.author != author && !is_admin {
            return Err(DeliveryError::Outcome(Outcome::PolicyDenied));
        }
        notice.cancelled = true;
        Ok(())
    }
    /// Return currently active, unexpired notices.
    pub fn active(&self, now: Timestamp) -> impl Iterator<Item = &Notice> {
        self.notices
            .values()
            .filter(move |notice| !notice.cancelled && notice.payload.expiry > now)
    }
}

/// Trust floor for taint lineage. Lower values are less trusted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum TrustFloor {
    External,
    BridgeAsserted,
    HostAsserted,
    MemberVerified,
}

/// Taint lineage carried by a derived message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaintLineage {
    /// Source references.
    pub derived_from: BTreeSet<MessageRef>,
    /// Lowest trust among sources.
    pub trust_floor: TrustFloor,
    /// Strictest retention inherited from sources.
    pub retention: RetentionClass,
}

impl TaintLineage {
    /// Derive lineage from source records.
    pub fn derive(sources: impl IntoIterator<Item = Self>) -> Option<Self> {
        let mut iter = sources.into_iter();
        let first = iter.next()?;
        let mut result = first;
        for source in iter {
            result.derived_from.extend(source.derived_from);
            result.trust_floor = result.trust_floor.min(source.trust_floor);
            result.retention = strictest_retention(result.retention, source.retention);
        }
        Some(result)
    }
}

fn strictest_retention(a: RetentionClass, b: RetentionClass) -> RetentionClass {
    let floor = a.floor().max(b.floor());
    let ceiling = match (a.ceiling(), b.ceiling()) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (x, None) | (None, x) => x,
    };
    RetentionClass::new(floor, ceiling).unwrap_or(a)
}

/// Coalescing wake window.
#[derive(Clone, Debug)]
pub struct WakeCoalescer {
    window: DurationMs,
    pending: Vec<MessageRef>,
    opened: Option<Timestamp>,
}

impl WakeCoalescer {
    /// Create a coalescer.
    pub const fn new(window: DurationMs) -> Self {
        Self {
            window,
            pending: Vec::new(),
            opened: None,
        }
    }
    /// Add a message; returns a wake batch when the previous window has closed.
    pub fn push(&mut self, now: Timestamp, message: MessageRef) -> Option<Vec<MessageRef>> {
        let expired = self
            .opened
            .is_some_and(|opened| now.saturating_since(opened) >= self.window);
        let flushed = if expired {
            Some(core::mem::take(&mut self.pending))
        } else {
            None
        };
        if expired || self.opened.is_none() {
            self.opened = Some(now);
        }
        self.pending.push(message);
        flushed.filter(|batch| !batch.is_empty())
    }
    /// Flush a pending batch.
    pub fn flush(&mut self) -> Option<Vec<MessageRef>> {
        if self.pending.is_empty() {
            None
        } else {
            self.opened = None;
            Some(core::mem::take(&mut self.pending))
        }
    }
}

/// Compute an endpoint dispatch level as the minimum of all four constraints.
pub fn dispatch_level(
    requested: rtk_types::WakeLevel,
    granted: rtk_types::WakeLevel,
    consent: rtk_types::WakeLevel,
    role: rtk_types::WakeLevel,
) -> rtk_types::WakeLevel {
    [requested, granted, consent, role]
        .into_iter()
        .min()
        .unwrap_or(rtk_types::WakeLevel::None)
}
