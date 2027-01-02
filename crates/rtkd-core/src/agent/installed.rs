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
    seen: BTreeMap<PrincipalId, Evidence>,
    outside: BTreeSet<PrincipalId>,
}

enum Evidence {
    Container(starter::Container),
    Keeper(starter::Reach),
}
impl Evidence {
    fn current(&self) -> bool {
        match self {
            Self::Container(container) => container.current(),
            Self::Keeper(reach) => reach.current(),
        }
    }
}

impl Agent {
    pub(super) fn configured(mut self, obstacle: Option<String>) -> (Self, Option<String>) {
        let Host::Session(reach) = &self.host else {
            return (self, obstacle);
        };
        if !reach.installed() {
            return (self, obstacle);
        }
        self.installation = Some(reach.clone());
        let principal = self.runtime.principal();
        let configured = reach.configure(principal, self.name.as_deref(), &mut self.config);
        if obstacle.is_some() || configured.is_err() {
            // No alternative delivery for a program the service cannot safely place.
            self.config.file_drop = None;
            note!(
                Refused,
                Step::Agent,
                "the installed agent configuration is invalid",
                principal
            );
            return (self, obstacle.or_else(|| configured.err()));
        }
        if matches!(configured, Ok(true)) {
            self.host = Host::Here;
            note!(
                Change,
                Step::Agent,
                "the installation will start this agent confined",
                from = false,
                to = true,
                principal
            );
        }
        (self, None)
    }

    pub(super) async fn check_list(&self) -> std::result::Result<(), String> {
        let Some(reach) = &self.installation else {
            return Ok(());
        };
        if self.host.is_here() {
            reach
                .check_absent(self.runtime.principal(), self.name.clone())
                .await?;
            // In a virtual machine it has none of this computer's directories.
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            crate::service::Service::Endpoint
                .check_agent_workspace(
                    self.config
                        .workspace
                        .as_deref()
                        .ok_or("missing agent workspace")?,
                )
                .map_err(|_| "the installed agent workspace is no longer private")?;
        }
        if !reach.current() {
            return Err("agents-endpoint.toml changed or cannot be read; check it and restart the endpoint service".into());
        }
        Ok(())
    }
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
                from = true,
                to = false,
                principal
            );
        }
    }

    pub(super) fn observe(&self, agent: &Agent, process: &Process) {
        let evidence = match (process, &agent.installation) {
            (
                Process::Session {
                    container: Some(container),
                    ..
                },
                _,
            ) => Evidence::Container(container.clone()),
            (Process::Here(_), Some(reach)) => Evidence::Keeper(reach.clone()),
            _ => return,
        };
        let principal = agent.runtime.principal();
        let mut state = self
            .observations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !state.outside.contains(&principal) {
            state.seen.insert(principal, evidence);
            note!(
                Change,
                Step::Agent,
                "the installed keeper observed confinement",
                from = false,
                to = true,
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
                from = false,
                to = true,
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
        if matches!(primary.enrolls_as(), crate::endpoint::EnrollAs::Agent)
            || active.agent().is_some()
        {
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
                .is_some_and(Evidence::current)
            {
                return false;
            }
        }
        found && !stop.is_cancelled()
    }
}
