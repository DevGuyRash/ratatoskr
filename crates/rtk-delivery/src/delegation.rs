use std::collections::{BTreeMap, BTreeSet};

use rtk_types::{EffectClass, Outcome, RequestId};

use crate::error::{DeliveryError, Result};

/// A monotone delegation constraint. The policy layer supplies the meaning; delivery preserves
/// the set and refuses any attenuation that would remove a prior constraint.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub struct Constraint(pub String);

/// Accumulated inherited constraints for a request and its descendants.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct InheritedConstraints(BTreeSet<Constraint>);

impl InheritedConstraints {
    /// Empty root constraints.
    pub fn new() -> Self {
        Self::default()
    }
    /// Add constraints monotonically.
    pub fn add(&mut self, constraints: impl IntoIterator<Item = Constraint>) {
        self.0.extend(constraints);
    }
    /// Union with another chain's constraints.
    pub fn union(&self, extra: &Self) -> Self {
        let mut result = self.clone();
        result.0.extend(extra.0.iter().cloned());
        result
    }
    /// Whether a constraint is inherited.
    pub fn contains(&self, constraint: &Constraint) -> bool {
        self.0.contains(constraint)
    }
    /// Stable briefing view.
    pub fn as_strings(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(|constraint| constraint.0.as_str())
    }
    /// Number of constraints.
    pub fn len(&self) -> usize {
        self.0.len()
    }
    /// Empty predicate.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Delegation constraints carried into the current hop.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DelegationChain {
    effective: InheritedConstraints,
}

impl DelegationChain {
    /// A root authority with no inherited constraints.
    pub fn root() -> Self {
        Self::default()
    }
    /// Add one attenuation. Constraints can only be added.
    pub fn attenuate(
        &mut self,
        constraints: impl IntoIterator<Item = Constraint>,
    ) -> InheritedConstraints {
        let added: Vec<_> = constraints.into_iter().collect();
        self.effective.add(added.iter().cloned());
        self.effective.clone()
    }
    /// Reject a proposed child that drops an inherited constraint.
    pub fn validate_child(&self, child: &InheritedConstraints) -> Result<()> {
        if self.effective.0.is_subset(&child.0) {
            Ok(())
        } else {
            Err(DeliveryError::Outcome(Outcome::PolicyDenied))
        }
    }
    /// Effective constraints.
    pub fn effective(&self) -> &InheritedConstraints {
        &self.effective
    }
}

/// Per-step guarantees only: no workflow-wide exactly-once claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum WorkflowStepState {
    Pending,
    Executing,
    Done,
    Failed,
    OutcomeUnknown,
    Cancelling,
    Compensated,
    Cancelled,
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WorkflowStep {
    pub request: RequestId,
    pub effect_class: EffectClass,
    pub compensation: Option<RequestId>,
    pub dependencies: BTreeSet<RequestId>,
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Workflow {
    steps: BTreeMap<RequestId, WorkflowStep>,
    states: BTreeMap<RequestId, WorkflowStepState>,
    executing_generations: BTreeMap<RequestId, rtk_types::Generation>,
    started: BTreeSet<RequestId>,
    cancelled: BTreeSet<RequestId>,
}
impl Workflow {
    pub fn new(steps: Vec<WorkflowStep>) -> Result<Self> {
        let mut map = BTreeMap::new();
        for step in steps {
            if map.insert(step.request, step).is_some() {
                return Err(Outcome::CasConflict.into());
            }
        }
        for step in map.values() {
            if matches!(step.effect_class, EffectClass::E2 | EffectClass::E3)
                && step.compensation.is_none()
            {
                return Err(Outcome::PolicyDenied.into());
            }
            if step.dependencies.contains(&step.request)
                || step.dependencies.iter().any(|d| !map.contains_key(d))
                || step
                    .compensation
                    .is_some_and(|id| id == step.request || !map.contains_key(&id))
            {
                return Err(Outcome::DependencyMissing.into());
            }
        }
        let mut done = BTreeSet::new();
        loop {
            let prior = done.len();
            for step in map.values() {
                if step.dependencies.is_subset(&done) {
                    done.insert(step.request);
                }
            }
            if done.len() == map.len() {
                break;
            }
            if done.len() == prior {
                return Err(Outcome::PolicyDenied.into());
            }
        }
        let states = map
            .keys()
            .map(|id| (*id, WorkflowStepState::Pending))
            .collect();
        Ok(Self {
            steps: map,
            states,
            executing_generations: BTreeMap::new(),
            started: BTreeSet::new(),
            cancelled: BTreeSet::new(),
        })
    }
    pub fn state(&self, id: RequestId) -> Option<WorkflowStepState> {
        self.states.get(&id).copied()
    }
    pub fn ready(&self, id: RequestId) -> bool {
        if self.state(id) != Some(WorkflowStepState::Pending) {
            return false;
        }
        let owners: BTreeSet<_> = self
            .steps
            .values()
            .filter(|step| step.compensation == Some(id))
            .map(|step| step.request)
            .collect();
        if !owners.is_empty()
            && !owners.iter().any(|owner| {
                self.started.contains(owner)
                    && self.state(*owner) == Some(WorkflowStepState::Cancelling)
            })
        {
            return false;
        }
        self.steps.get(&id).is_some_and(|step| {
            step.dependencies.iter().all(|dependency| {
                self.state(*dependency) == Some(WorkflowStepState::Done)
                    || (owners.contains(dependency)
                        && self.state(*dependency) == Some(WorkflowStepState::Cancelling))
            })
        })
    }
    pub fn begin(
        &mut self,
        id: RequestId,
        authority: core::result::Result<(), Outcome>,
        claim: &crate::ClaimCoordinator,
        holder: rtk_types::DeviceId,
        generation: rtk_types::Generation,
        now: rtk_types::Timestamp,
    ) -> Result<()> {
        authority?;
        if claim.request_id() != id {
            return Err(Outcome::Fenced.into());
        }
        claim.check(holder, generation, now)?;
        if !self.ready(id) {
            return Err(Outcome::DependencyMissing.into());
        }
        self.started.insert(id);
        self.states.insert(id, WorkflowStepState::Executing);
        self.executing_generations.insert(id, generation);
        Ok(())
    }

    /// A replacement claimant may resume a step left executing by a dead executor. The new
    /// claim must carry a strictly newer fencing generation than the recorded execution.
    pub fn resume(
        &mut self,
        id: RequestId,
        authority: core::result::Result<(), Outcome>,
        claim: &crate::ClaimCoordinator,
        holder: rtk_types::DeviceId,
        generation: rtk_types::Generation,
        now: rtk_types::Timestamp,
    ) -> Result<()> {
        authority?;
        if claim.request_id() != id {
            return Err(Outcome::Fenced.into());
        }
        claim.check(holder, generation, now)?;
        if self.state(id) != Some(WorkflowStepState::Executing)
            || self
                .executing_generations
                .get(&id)
                .is_none_or(|old| generation <= *old)
        {
            return Err(Outcome::Fenced.into());
        }
        self.executing_generations.insert(id, generation);
        Ok(())
    }
    /// Every execution boundary uses the generation that actually began or resumed this step.
    /// Taking over a request claim alone cannot continue the previous claimant's workflow step.
    pub fn check_execution(
        &self,
        id: RequestId,
        claim: &crate::ClaimCoordinator,
        holder: rtk_types::DeviceId,
        generation: rtk_types::Generation,
        now: rtk_types::Timestamp,
    ) -> Result<()> {
        if self.state(id) != Some(WorkflowStepState::Executing) {
            return Err(Outcome::DependencyMissing.into());
        }
        if claim.request_id() != id || self.executing_generations.get(&id) != Some(&generation) {
            return Err(Outcome::Fenced.into());
        }
        claim.check(holder, generation, now)
    }
    pub fn finish(&mut self, id: RequestId, outcome: Option<Outcome>) -> Result<()> {
        if self.state(id) != Some(WorkflowStepState::Executing) {
            return Err(DeliveryError::Invalid("workflow step is not executing"));
        }
        let state = match outcome {
            None => WorkflowStepState::Done,
            Some(Outcome::OutcomeUnknown { .. }) => WorkflowStepState::OutcomeUnknown,
            Some(_) => WorkflowStepState::Failed,
        };
        self.states.insert(id, state);
        self.executing_generations.remove(&id);
        Ok(())
    }
    /// The resolution is supplied only after its evidence-journal commit; it unblocks dependent
    /// requests or permits a deliberately claimed rerun of the same step.
    pub fn reconciled(&mut self, id: RequestId, resolution: rtk_proto::Resolution) -> Result<()> {
        if self.state(id) != Some(WorkflowStepState::OutcomeUnknown) {
            return Err(Outcome::PolicyDenied.into());
        }
        self.states.insert(
            id,
            match resolution {
                rtk_proto::Resolution::ConfirmedDone if self.cancelled.contains(&id) => {
                    WorkflowStepState::Cancelling
                }
                rtk_proto::Resolution::ConfirmedNotDone if self.cancelled.contains(&id) => {
                    WorkflowStepState::Cancelled
                }
                rtk_proto::Resolution::ConfirmedDone => WorkflowStepState::Done,
                rtk_proto::Resolution::ConfirmedNotDone => WorkflowStepState::Pending,
                rtk_proto::Resolution::Abandoned => WorkflowStepState::Failed,
            },
        );
        Ok(())
    }
    pub fn cancel(&mut self, id: RequestId) -> Result<Vec<RequestId>> {
        if !self.steps.contains_key(&id) {
            return Err(Outcome::NotFound.into());
        }
        let compensators: BTreeSet<_> = self
            .steps
            .values()
            .filter_map(|step| step.compensation)
            .collect();
        let mut affected = BTreeSet::from([id]);
        loop {
            let n = affected.len();
            for step in self.steps.values() {
                if !compensators.contains(&step.request)
                    && !step.dependencies.is_disjoint(&affected)
                {
                    affected.insert(step.request);
                }
            }
            if n == affected.len() {
                break;
            }
        }
        for id in &affected {
            if !self.cancelled.insert(*id) {
                continue;
            }
            let prior = self.state(*id).ok_or(Outcome::NotFound)?;
            let state = if prior == WorkflowStepState::OutcomeUnknown {
                WorkflowStepState::OutcomeUnknown
            } else if prior == WorkflowStepState::Executing
                && self.steps.get(id).is_some_and(|step| {
                    matches!(step.effect_class, EffectClass::E2 | EffectClass::E3)
                })
            {
                WorkflowStepState::OutcomeUnknown
            } else if !self.started.contains(id) || self.compensation(*id).is_none() {
                WorkflowStepState::Cancelled
            } else {
                WorkflowStepState::Cancelling
            };
            self.states.insert(*id, state);
        }
        Ok(affected.into_iter().collect())
    }
    pub fn compensation(&self, id: RequestId) -> Option<RequestId> {
        self.steps.get(&id).and_then(|step| step.compensation)
    }
    pub fn compensated(&mut self, id: RequestId) -> Result<()> {
        let compensation = self.compensation(id).ok_or(Outcome::NotFound)?;
        if self.state(compensation) != Some(WorkflowStepState::Done)
            || self.state(id) != Some(WorkflowStepState::Cancelling)
        {
            return Err(Outcome::PolicyDenied.into());
        }
        self.states.insert(id, WorkflowStepState::Compensated);
        Ok(())
    }
}
