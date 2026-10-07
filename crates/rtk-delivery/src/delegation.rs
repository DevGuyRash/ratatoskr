use std::collections::{BTreeMap, BTreeSet};

use rtk_types::{EffectClass, Outcome, RequestId};

use crate::error::{DeliveryError, Result};

/// A monotone delegation constraint. The policy layer supplies the meaning; delivery preserves
/// the set and refuses any attenuation that would remove a prior constraint.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Constraint(pub String);

/// Accumulated inherited constraints for a request and its descendants.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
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

/// One attenuation in a delegation chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelegationStep {
    /// Constraints carried into this hop.
    pub constraints: InheritedConstraints,
}

/// Ordered delegation chain.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DelegationChain {
    steps: Vec<DelegationStep>,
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
        self.steps.push(DelegationStep {
            constraints: self.effective.clone(),
        });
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
    /// Chain depth.
    pub fn depth(&self) -> usize {
        self.steps.len()
    }
}

/// Durable workflow step state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkflowStepState {
    Pending,
    Executing,
    Done,
    Failed,
    OutcomeUnknown,
    Blocked,
    Cancelling,
    Compensated,
}

/// One workflow step. External steps must declare a compensation step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkflowStep {
    /// Step name.
    pub id: String,
    /// Effect class.
    pub effect_class: EffectClass,
    /// Compensation step ID, required for E2/E3.
    pub compensation: Option<String>,
    /// Request backing the step.
    pub request: RequestId,
    /// State.
    pub state: WorkflowStepState,
}

/// Minimal durable workflow graph. Drivers persist each transition and re-check capability at
/// every execution boundary.
#[derive(Clone, Debug, Default)]
pub struct Workflow {
    steps: BTreeMap<String, WorkflowStep>,
    dependencies: BTreeMap<String, BTreeSet<String>>,
}

impl Workflow {
    /// Add a step, refusing external work without a compensation declaration.
    pub fn add_step(
        &mut self,
        step: WorkflowStep,
        depends_on: impl IntoIterator<Item = String>,
    ) -> Result<()> {
        if matches!(step.effect_class, EffectClass::E2 | EffectClass::E3)
            && step.compensation.is_none()
        {
            return Err(DeliveryError::Outcome(Outcome::PolicyDenied));
        }
        if self.steps.contains_key(&step.id) {
            return Err(DeliveryError::Outcome(Outcome::CasConflict));
        }
        self.dependencies
            .insert(step.id.clone(), depends_on.into_iter().collect());
        self.steps.insert(step.id.clone(), step);
        Ok(())
    }
    /// Begin a step when all dependencies are done.
    pub fn begin(&mut self, id: &str, capability_current: bool) -> Result<()> {
        if !capability_current {
            return Err(DeliveryError::Outcome(Outcome::PolicyDenied));
        }
        let deps_done = self.dependencies.get(id).is_none_or(|deps| {
            deps.iter().all(|dep| {
                self.steps
                    .get(dep)
                    .is_some_and(|step| step.state == WorkflowStepState::Done)
            })
        });
        if !deps_done {
            if let Some(step) = self.steps.get_mut(id) {
                step.state = WorkflowStepState::Blocked;
            }
            return Err(DeliveryError::Outcome(Outcome::PolicyDenied));
        }
        let step = self
            .steps
            .get_mut(id)
            .ok_or(DeliveryError::Outcome(Outcome::NotFound))?;
        if step.state != WorkflowStepState::Pending {
            return Err(DeliveryError::Invalid("workflow step is not pending"));
        }
        step.state = WorkflowStepState::Executing;
        Ok(())
    }
    /// Finish a step and block dependents on an unknown outcome.
    pub fn finish(&mut self, id: &str, outcome: Option<Outcome>) -> Result<()> {
        let step = self
            .steps
            .get_mut(id)
            .ok_or(DeliveryError::Outcome(Outcome::NotFound))?;
        step.state = match outcome {
            None => WorkflowStepState::Done,
            Some(Outcome::OutcomeUnknown { .. }) => WorkflowStepState::OutcomeUnknown,
            Some(_) => WorkflowStepState::Failed,
        };
        if step.state == WorkflowStepState::OutcomeUnknown {
            let blocked: Vec<_> = self
                .dependencies
                .iter()
                .filter(|(_, deps)| deps.contains(id))
                .map(|(name, _)| name.clone())
                .collect();
            for dependent in blocked {
                if let Some(next) = self.steps.get_mut(&dependent) {
                    next.state = WorkflowStepState::Blocked;
                }
            }
        }
        Ok(())
    }
    /// Request cooperative cancellation of a step.
    pub fn cancel(&mut self, id: &str) -> Result<()> {
        let step = self
            .steps
            .get_mut(id)
            .ok_or(DeliveryError::Outcome(Outcome::NotFound))?;
        step.state = WorkflowStepState::Cancelling;
        Ok(())
    }
    /// Read a step.
    pub fn step(&self, id: &str) -> Option<&WorkflowStep> {
        self.steps.get(id)
    }
}
