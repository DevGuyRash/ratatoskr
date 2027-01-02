//! A service's observations for device standing (PRD §12.6, §17.5). The last run
//! remains visible in adapter.status even after its evidence has gone away.
use super::*;
use std::collections::BTreeSet;
use std::sync::{OnceLock, Weak};

#[derive(Default)]
pub(super) struct Installed {
    watching: OnceLock<(Weak<DispatchContext>, CancellationToken)>,
    observations: Mutex<Observations>,
}

#[derive(Default)]
struct Observations {
    seen: BTreeMap<PrincipalId, starter::Container>,
    outside: BTreeSet<PrincipalId>,
}

impl Installed {
    pub(super) fn watch(&self, context: &Arc<DispatchContext>, stop: CancellationToken) {
        let _ = self.watching.set((Arc::downgrade(context), stop));
    }

    pub(super) fn forget(&self, principal: PrincipalId) {
        if self
            .observations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .seen
            .remove(&principal)
            .is_some()
        {
            note!(
                Change,
                Step::Agent,
                "a new launch needs fresh confinement evidence",
                principal
            );
        }
    }

    pub(super) fn observe(&self, agent: &Agent, process: &Process) {
        let Process::Session {
            container: Some(container),
            ..
        } = process
        else {
            return;
        };
        let principal = agent.runtime.principal();
        let mut state = self
            .observations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !state.outside.contains(&principal) {
            state.seen.insert(principal, container.clone());
            note!(
                Change,
                Step::Agent,
                "the installed keeper observed confinement",
                principal
            );
        }
    }

    // This can happen even before the worker starts. A later confined invocation
    // cannot account for an independent client of the same device.
    pub(super) fn outside(&self, principal: PrincipalId) {
        let mut state = self
            .observations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.seen.remove(&principal);
        if state.outside.insert(principal) {
            note!(
                Change,
                Step::Agent,
                "a caller acted for this agent outside confinement",
                principal
            );
        }
    }

    pub(super) async fn confines(&self, runtime: &EndpointRuntime) -> bool {
        let Some((context, stop)) = self.watching.get() else {
            return false;
        };
        let Some(context) = context.upgrade() else {
            return false;
        };
        let (Ok(active), Ok(written), Ok(primary)) = (
            context.config.active(),
            context.config.written(),
            context.endpoint(),
        ) else {
            return false;
        };
        if active.agent() != written.agent() || active.agents() != written.agents() {
            return false;
        }
        // Every agent gets its own device at enrollment. Include every binding of
        // this device, even one made after the worker started.
        let mut agents = context.agents.endpoints().await;
        if matches!(primary.enrolls_as(), crate::endpoint::EnrollAs::Agent) {
            agents.push(primary);
        }
        let state = self
            .observations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut found = false;
        for agent in agents
            .iter()
            .filter(|agent| agent.device() == runtime.device())
        {
            found |= agent.principal() == runtime.principal();
            if !state
                .seen
                .get(&agent.principal())
                .is_some_and(starter::Container::current)
            {
                return false;
            }
        }
        found && !stop.is_cancelled()
    }
}
