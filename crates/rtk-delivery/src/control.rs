//! Cancellation, mandatory andon, cooperative interrupts, notices and taint (§14.4–14.8).
use crate::{DeliveryError, Result};
use rtk_proto::{AndonControl, AndonScope, NoticePayload};
use rtk_types::{
    AttemptId, BurnClass, MessageRef, Outcome, PrincipalId, RequestId, RetentionClass, SpaceId,
    ThreadId, Timestamp,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CancellationState {
    Requested,
    Acknowledged,
    Stopped,
    CleanedUp,
    ForceClosed,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupStep {
    pub request: RequestId,
    pub deadline: Timestamp,
    pub completed_at: Option<Timestamp>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForceCloseRecord {
    pub request: RequestId,
    pub outstanding_cleanup: Vec<RequestId>,
    pub completed_late: BTreeMap<RequestId, Timestamp>,
    pub unknown_attempts: BTreeSet<AttemptId>,
    pub at: Timestamp,
}
/// What this endpoint can establish about its own paid calls (§14.3).
/// A request reaching Stopped or CleanedUp is not a provider acknowledgement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GenerationStop {
    /// Cancellation closed admission before dispatch.
    Stopped,
    /// The provider may have accepted work. Usage alone cannot establish when it stopped.
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cancellation {
    /// Local observation on safety.get only. Absent without a local reservation record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_generation: Option<GenerationStop>,
    /// Unfinished steps at or past their deadlines, as of this endpoint's observation (§14.4).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub overdue_cleanup: BTreeSet<RequestId>,
    request: RequestId,
    state: CancellationState,
    cleanup: Vec<CleanupStep>,
    unknown_attempts: BTreeSet<AttemptId>,
    force_close: Option<ForceCloseRecord>,
}
impl Cancellation {
    pub fn new(request: RequestId, cleanup: Vec<CleanupStep>) -> Self {
        Self {
            request,
            local_generation: None,
            overdue_cleanup: BTreeSet::new(),
            state: CancellationState::Requested,
            cleanup,
            unknown_attempts: BTreeSet::new(),
            force_close: None,
        }
    }
    pub const fn state(&self) -> CancellationState {
        self.state
    }
    pub fn acknowledge(&mut self) -> Result<()> {
        self.transition(CancellationState::Acknowledged)
    }
    pub fn stop(&mut self) -> Result<()> {
        self.transition(CancellationState::Stopped)
    }
    /// Record the first completion time, even when it is late. Persist the changed projection
    /// on `TimedOut` too: it records real completion without claiming the deadline was met.
    /// Replaying a completion never changes its time or its timeliness.
    pub fn force_close_record(&self) -> Option<&ForceCloseRecord> {
        self.force_close.as_ref()
    }
    pub fn complete_cleanup(&mut self, request: RequestId, now: Timestamp) -> Result<()> {
        if self.state != CancellationState::Stopped {
            return Err(Outcome::PolicyDenied.into());
        }
        let s = self
            .cleanup
            .iter_mut()
            .find(|s| s.request == request)
            .ok_or(Outcome::NotFound)?;
        self.overdue_cleanup.remove(&request);
        if *s.completed_at.get_or_insert(now) >= s.deadline {
            return Err(Outcome::TimedOut.into());
        }
        Ok(())
    }
    /// The driver evaluates this at cleanup deadlines even when no worker result arrives.
    /// Expiry never asserts completion or automatically force-closes the request.
    pub fn expired_cleanup(&self, now: Timestamp) -> impl Iterator<Item = &CleanupStep> {
        self.cleanup
            .iter()
            .filter(move |step| step.completed_at.is_none() && now >= step.deadline)
    }
    /// A deadline can expire without another report. Never infer a stop or completion.
    pub fn observe_cleanup(&mut self, now: Timestamp) {
        self.overdue_cleanup = self.expired_cleanup(now).map(|step| step.request).collect();
    }
    pub fn cleanup(&mut self, now: Timestamp) -> Result<()> {
        if self.state != CancellationState::Stopped {
            return Err(Outcome::PolicyDenied.into());
        }
        if self.expired_cleanup(now).next().is_some()
            || self
                .cleanup
                .iter()
                .any(|s| s.completed_at.is_some_and(|at| at >= s.deadline))
        {
            return Err(Outcome::TimedOut.into());
        }
        if self.cleanup.iter().any(|s| s.completed_at.is_none()) {
            return Err(Outcome::PolicyDenied.into());
        }
        self.transition(CancellationState::CleanedUp)
    }
    pub fn force_close(
        &mut self,
        operator_authority: core::result::Result<(), Outcome>,
        now: Timestamp,
    ) -> Result<ForceCloseRecord> {
        operator_authority?;
        if matches!(
            self.state,
            CancellationState::CleanedUp | CancellationState::ForceClosed
        ) {
            return Err(Outcome::PolicyDenied.into());
        }
        let r = ForceCloseRecord {
            request: self.request,
            outstanding_cleanup: self
                .cleanup
                .iter()
                .filter(|s| s.completed_at.is_none())
                .map(|s| s.request)
                .collect(),
            completed_late: self
                .cleanup
                .iter()
                .filter_map(|s| {
                    s.completed_at
                        .filter(|at| *at >= s.deadline)
                        .map(|at| (s.request, at))
                })
                .collect(),
            unknown_attempts: self.unknown_attempts.clone(),
            at: now,
        };
        self.force_close = Some(r.clone());
        self.state = CancellationState::ForceClosed;
        Ok(r)
    }
    pub fn record_unknown_attempt(&mut self, attempt: AttemptId) -> Result<()> {
        if matches!(
            self.state,
            CancellationState::CleanedUp | CancellationState::ForceClosed
        ) {
            return Err(Outcome::PolicyDenied.into());
        }
        self.unknown_attempts.insert(attempt);
        Ok(())
    }
    fn transition(&mut self, next: CancellationState) -> Result<()> {
        if !matches!(
            (self.state, next),
            (
                CancellationState::Requested,
                CancellationState::Acknowledged
            ) | (CancellationState::Acknowledged, CancellationState::Stopped)
                | (CancellationState::Stopped, CancellationState::CleanedUp)
        ) {
            return Err(DeliveryError::Invalid("invalid cancellation transition"));
        }
        self.state = next;
        Ok(())
    }
}
/// Request ancestry supplies propagation and boundary gates. A cancellation blocks new child work
/// immediately, without consulting consent. The caller journals a force-close authority event.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CancellationTree {
    parents: BTreeMap<RequestId, Option<RequestId>>,
    children: BTreeMap<RequestId, BTreeSet<RequestId>>,
    cancellations: BTreeMap<RequestId, Cancellation>,
}
impl CancellationTree {
    /// The root and all descendants together (§14.4).
    pub const MAX_REQUESTS: usize = 65_536;

    /// Restore an active, independently stored request subtree (§14.4, §15.3).
    pub fn from_rows(
        rows: Vec<(RequestId, Option<RequestId>, Option<Cancellation>)>,
    ) -> Result<Self> {
        if rows.len() > Self::MAX_REQUESTS {
            return Err(Outcome::Overloaded.into());
        }
        let mut tree = Self::default();
        for (id, parent, cancellation) in rows {
            if tree.parents.insert(id, parent).is_some() || parent == Some(id) {
                return Err(Outcome::CasConflict.into());
            }
            if let Some(parent) = parent {
                tree.children.entry(parent).or_default().insert(id);
            }
            if let Some(cancellation) = cancellation {
                if cancellation.request != id {
                    return Err(Outcome::Malformed.into());
                }
                tree.cancellations.insert(id, cancellation);
            }
        }
        for id in tree.parents.keys() {
            let mut current = Some(*id);
            for depth in 0..=tree.parents.len() {
                let Some(id) = current else {
                    break;
                };
                if depth == tree.parents.len() {
                    return Err(Outcome::Malformed.into());
                }
                current = *tree.parents.get(&id).ok_or(Outcome::DependencyMissing)?;
            }
        }
        Ok(tree)
    }
    /// Storage projection: one row per request, with its own cancellation evidence (§14.4).
    pub fn rows(
        &self,
    ) -> impl Iterator<Item = (RequestId, Option<RequestId>, Option<&Cancellation>)> {
        self.parents
            .iter()
            .map(|(id, parent)| (*id, *parent, self.cancellations.get(id)))
    }
    /// Add a newly admitted request to the active projection. The driver must first reject reused
    /// request IDs through its durable request admission/deduplication state, including IDs removed
    /// by `retire`. `RequestBook::insert` supplies this check for the in-memory request projection.
    /// Admission and this update must commit in the same transaction.
    pub fn add(&mut self, id: RequestId, parent: Option<RequestId>) -> Result<()> {
        if self.parents.len() >= Self::MAX_REQUESTS {
            return Err(Outcome::Overloaded.into());
        }
        if self.parents.contains_key(&id) || parent == Some(id) {
            return Err(Outcome::CasConflict.into());
        }
        if let Some(p) = parent {
            if !self.parents.contains_key(&p) {
                return Err(Outcome::DependencyMissing.into());
            }
            self.check_boundary(p)?;
        }
        self.parents.insert(id, parent);
        if let Some(parent) = parent {
            self.children.entry(parent).or_default().insert(id);
        }
        Ok(())
    }
    pub fn cancel(
        &mut self,
        id: RequestId,
        authorized: core::result::Result<(), Outcome>,
    ) -> Result<Vec<RequestId>> {
        authorized?;
        if !self.parents.contains_key(&id) {
            return Err(Outcome::NotFound.into());
        }
        let mut work = vec![id];
        let mut at = 0;
        while let Some(parent) = work.get(at).copied() {
            if let Some(children) = self.children.get(&parent) {
                work.extend(children.iter().copied());
            }
            at += 1;
        }
        for r in &work {
            self.cancellations
                .entry(*r)
                .or_insert_with(|| Cancellation::new(*r, Vec::new()));
        }
        Ok(work)
    }
    pub fn check_boundary(&self, id: RequestId) -> Result<()> {
        if !self.parents.contains_key(&id) {
            return Err(Outcome::NotFound.into());
        }
        if self.cancellations.contains_key(&id) {
            Err(Outcome::PolicyDenied.into())
        } else {
            Ok(())
        }
    }
    pub fn cancellation(&self, id: RequestId) -> Option<&Cancellation> {
        self.cancellations.get(&id)
    }
    pub fn cancellation_mut(&mut self, id: RequestId) -> Option<&mut Cancellation> {
        self.cancellations.get_mut(&id)
    }

    /// Retire a leaf from the active projection after dispute closure. The driver retains any
    /// historical records in storage; active descendants and unfinished cleanup must remain here.
    /// Retirement does not release the request ID for reuse: retain its request admission/dedup
    /// record so a replay is rejected before `add` can recreate an uncancelled entry.
    pub fn retire(&mut self, request: &crate::RequestLifecycle) -> Result<()> {
        let id = request.id();
        if !request.terminal()
            || self
                .children
                .get(&id)
                .is_some_and(|children| !children.is_empty())
            || self.cancellations.get(&id).is_some_and(|c| {
                !matches!(
                    c.state(),
                    CancellationState::CleanedUp | CancellationState::ForceClosed
                )
            })
        {
            return Err(Outcome::PolicyDenied.into());
        }
        let parent = self.parents.remove(&id).ok_or(Outcome::NotFound)?;
        if let Some(parent) = parent
            && let Some(children) = self.children.get_mut(&parent)
        {
            children.remove(&id);
            if children.is_empty() {
                self.children.remove(&parent);
            }
        }
        self.children.remove(&id);
        self.cancellations.remove(&id);
        Ok(())
    }

    pub fn add_cleanup(&mut self, id: RequestId, step: CleanupStep) -> Result<()> {
        let cancellation = self.cancellations.get_mut(&id).ok_or(Outcome::NotFound)?;
        if matches!(
            cancellation.state(),
            CancellationState::CleanedUp | CancellationState::ForceClosed
        ) {
            return Err(Outcome::PolicyDenied.into());
        }
        cancellation.cleanup.push(step);
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecutionScope {
    pub space: SpaceId,
    pub thread: ThreadId,
    pub principal: PrincipalId,
}
#[derive(Clone, Debug, Default)]
pub struct Andon {
    restrictions: Vec<(SpaceId, AndonScope, AndonControl)>,
}
impl Andon {
    pub fn set(
        &mut self,
        space: SpaceId,
        scope: AndonScope,
        control: AndonControl,
        raised: bool,
        authority: core::result::Result<(), Outcome>,
    ) -> Result<()> {
        authority?;
        self.restrictions
            .retain(|r| *r != (space, scope.clone(), control));
        if raised {
            self.restrictions.push((space, scope, control));
        }
        Ok(())
    }
    fn active(&self, target: ExecutionScope, control: AndonControl) -> bool {
        self.restrictions.iter().any(|(space, scope, c)| {
            *space == target.space
                && *c == control
                && match scope {
                    AndonScope::Space => true,
                    AndonScope::Thread(t) => *t == target.thread,
                    AndonScope::Principal(p) => *p == target.principal,
                }
        })
    }
    pub fn allows_dispatch(&self, target: ExecutionScope) -> bool {
        !self.active(target, AndonControl::PauseDispatch)
            && !self.active(target, AndonControl::StopExecution)
    }
    pub fn allows_execution(&self, target: ExecutionScope) -> bool {
        !self.active(target, AndonControl::StopExecution)
    }
    pub fn check_secret_use(&self, target: ExecutionScope) -> Result<()> {
        if self.active(target, AndonControl::PauseDispatch)
            || self.active(target, AndonControl::StopExecution)
        {
            Err(Outcome::SecretUseDenied { reason: None }.into())
        } else {
            Ok(())
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum InterruptState {
    Notified,
    Acknowledged,
    SafePointReached,
    ReportedCouldNot,
    DeadlineMissed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CooperativeInterrupt {
    request: Option<RequestId>,
    deadline: Timestamp,
    state: InterruptState,
}
impl CooperativeInterrupt {
    pub fn notify(
        request: Option<RequestId>,
        deadline: Timestamp,
        now: Timestamp,
        interrupt_right: bool,
        consent: core::result::Result<(), Outcome>,
        tier: rtk_types::WakeTier,
    ) -> Result<Self> {
        if !interrupt_right {
            return Err(Outcome::PolicyDenied.into());
        }
        consent?;
        if tier == rtk_types::WakeTier::C {
            return Err(Outcome::UnsupportedForRecipient.into());
        }
        if now >= deadline {
            return Err(Outcome::TimedOut.into());
        }
        Ok(Self {
            request,
            deadline,
            state: InterruptState::Notified,
        })
    }
    pub const fn state(&self) -> InterruptState {
        self.state
    }
    pub fn acknowledge(&mut self, now: Timestamp) -> Result<()> {
        self.check(now)?;
        if self.state != InterruptState::Notified {
            return Err(Outcome::PolicyDenied.into());
        }
        self.state = InterruptState::Acknowledged;
        Ok(())
    }
    pub fn safe_point(&mut self, now: Timestamp) -> Result<()> {
        self.check(now)?;
        self.state = InterruptState::SafePointReached;
        Ok(())
    }
    pub fn report_could_not(&mut self, now: Timestamp) -> Result<()> {
        self.check(now)?;
        self.state = InterruptState::ReportedCouldNot;
        Ok(())
    }
    fn check(&mut self, now: Timestamp) -> Result<()> {
        if !matches!(
            self.state,
            InterruptState::Notified | InterruptState::Acknowledged
        ) {
            return Err(Outcome::PolicyDenied.into());
        }
        if now >= self.deadline {
            self.state = InterruptState::DeadlineMissed;
            return Err(Outcome::TimedOut.into());
        }
        Ok(())
    }
    pub fn tick(&mut self, now: Timestamp) -> Option<Outcome> {
        if matches!(
            self.state,
            InterruptState::Notified | InterruptState::Acknowledged
        ) && now >= self.deadline
        {
            self.state = InterruptState::DeadlineMissed;
            Some(Outcome::TimedOut)
        } else {
            None
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notice {
    pub id: MessageRef,
    pub payload: NoticePayload,
    pub author: PrincipalId,
    pub pin: bool,
    pub burn: BurnClass,
    pub retention: RetentionClass,
}
#[derive(Clone, Debug, Default)]
pub struct NoticeBoard {
    notices: BTreeMap<MessageRef, Notice>,
    inactive: BTreeSet<MessageRef>,
    expiries: BTreeSet<(Timestamp, MessageRef)>,
}
impl NoticeBoard {
    /// A safety-class post requires both rights, including when replacing a pin.
    pub fn may_post(payload: &NoticePayload, post_right: bool, admin: bool) -> bool {
        post_right && (!payload.safety || admin)
    }

    pub fn add(
        &mut self,
        notice: Notice,
        post_right: bool,
        admin: bool,
        now: Timestamp,
    ) -> Result<()> {
        while self
            .expiries
            .first()
            .is_some_and(|(expiry, _)| now >= *expiry)
        {
            if let Some((_, id)) = self.expiries.pop_first() {
                self.notices.remove(&id);
                self.inactive.remove(&id);
            }
        }
        if self.notices.len() >= 65_536 {
            return Err(Outcome::Overloaded.into());
        }
        if !Self::may_post(&notice.payload, post_right, admin) {
            return Err(Outcome::PolicyDenied.into());
        }
        if notice.payload.expiry <= now {
            return Err(Outcome::TimedOut.into());
        }
        if self.notices.contains_key(&notice.id) {
            return Err(Outcome::CasConflict.into());
        }
        if let Some(previous) = notice.payload.supersedes {
            let old = self.notices.get(&previous).ok_or(Outcome::NotFound)?;
            if old.id.space != notice.id.space
                || old.id.seq >= notice.id.seq
                || (!admin && old.author != notice.author)
            {
                return Err(Outcome::PolicyDenied.into());
            }
            self.inactive.insert(previous);
        }
        self.expiries.insert((notice.payload.expiry, notice.id));
        self.notices.insert(notice.id, notice);
        Ok(())
    }
    pub fn cancel(&mut self, id: MessageRef, author: PrincipalId, admin: bool) -> Result<()> {
        let notice = self.notices.get(&id).ok_or(Outcome::NotFound)?;
        if notice.author != author && !(notice.pin && admin) {
            return Err(Outcome::PolicyDenied.into());
        }
        self.inactive.insert(id);
        Ok(())
    }
    pub fn burn(&mut self, id: MessageRef) {
        self.inactive.remove(&id);
        if let Some(notice) = self.notices.remove(&id) {
            self.expiries.remove(&(notice.payload.expiry, id));
        }
    }
    /// Drivers select the scopes applicable to a spawn/resume/join briefing; exactly that active set
    /// is returned, including non-waivable safety notices.
    pub fn active<'a>(
        &'a self,
        now: Timestamp,
        space: SpaceId,
        scopes: &'a BTreeSet<String>,
    ) -> impl Iterator<Item = &'a Notice> {
        self.notices.values().filter(move |n| {
            n.id.space == space
                && !self.inactive.contains(&n.id)
                && now < n.payload.expiry
                && scopes.contains(&n.payload.scope)
        })
    }
}
pub use rtk_proto::TrustFloor;
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaintLineage {
    pub derived_from: BTreeSet<MessageRef>,
    pub trust_floor: TrustFloor,
    pub retention: RetentionClass,
    pub burn: BurnClass,
}
impl TaintLineage {
    pub fn derive(sources: &[(MessageRef, Self)]) -> Result<Self> {
        let (_, first) = sources.first().ok_or(Outcome::DependencyMissing)?;
        let mut result = first.clone();
        let mut triggers = result.burn.triggers().to_vec();
        for (reference, source) in sources {
            result.derived_from.insert(*reference);
            result
                .derived_from
                .extend(source.derived_from.iter().copied());
            result.trust_floor = result.trust_floor.min(source.trust_floor);
            let ceiling = match (result.retention.ceiling(), source.retention.ceiling()) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            result.retention = RetentionClass::new(
                result.retention.floor().max(source.retention.floor()),
                ceiling,
            )
            .ok_or(Outcome::BurnConflictsRetentionFloor)?;
            triggers.extend_from_slice(source.burn.triggers());
        }
        result.burn = BurnClass::new(triggers);
        Ok(result)
    }
}
