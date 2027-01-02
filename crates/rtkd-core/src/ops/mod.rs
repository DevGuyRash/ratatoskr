//! Local API dispatch (§17.5). Validate the operation before applying caller policy or
//! routing to a domain handler. Streaming reads reuse the API server's change feed.
#![cfg(any(unix, windows))]

use crate::api::ApiCaller;
use crate::{Error, Result, config::ConfigStore, endpoint::EndpointRuntime};
use crate::{custody::CustodianPeer, process::ProcessRole};
use rtk_api::{OperationId, Request};
use rtk_types::{HasOutcome, Outcome};
use serde_json::Value;
use std::{path::PathBuf, sync::Arc};
use tokio::sync::watch;

pub mod adapter;
mod airlock;
mod archive;
mod backup;
pub(crate) use backup::parse_backup;
pub(crate) mod bridge;
mod call;
pub mod config;
pub mod daemon;
pub mod delegate;
pub mod device;
pub mod diagnostics;
mod directory;
pub mod extension;
pub mod gateway;
pub mod governance;
pub mod handle;
pub mod integration;
pub mod key;
mod labels;
pub mod link;
pub mod message;
pub mod notification;
pub(crate) mod notify;
mod rehearse;
#[cfg(all(feature = "opaque", feature = "notify"))]
pub(crate) use notify::saved_preferences;
pub(crate) use recovery::DEVICE_LOSS;
mod custodian;
mod org_root;
mod pair_succession;
mod recovery;
mod reminder;
mod reports;
pub mod request;
pub mod secret;
mod security;
pub mod space;
pub mod thread;
pub mod transfer;
pub mod up;
mod webhook;
pub mod withdrawal;

/// One owner per endpoint for join exchanges, appointed sessions, link duties and reconciliation.
pub struct Drivers {
    joins: rtk_sdk::JoinDriver,
    stop: tokio_util::sync::CancellationToken,
    successors: tokio_util::task::AbortOnDropHandle<()>,
    links: tokio_util::task::AbortOnDropHandle<()>,
    reconciler: tokio_util::task::AbortOnDropHandle<()>,
}

/// Shared state made available to every family module.
#[derive(Clone)]
pub struct DispatchContext {
    pub endpoint: Option<Arc<EndpointRuntime>>,
    pub config: ConfigStore,
    pub classes: rtk_api::dto::ClassReport,
    pub running: Vec<rtk_api::dto::DaemonRole>,
    pub peers: Vec<(ProcessRole, crate::supervisor::RoleHandle)>,
    pub custodian: Option<CustodianPeer>,
    pub state_dir: PathBuf,
    pub embedded_broker: bool,
    pub gateway: Arc<gateway::Manager>,
    /// The local delegates of every endpoint this daemon serves (§12.5).
    pub delegates: crate::delegates::Delegates,
    pub join_driver:
        Arc<tokio::sync::Mutex<std::collections::BTreeMap<rtk_types::DeviceId, Drivers>>>,
    pub changes: watch::Sender<u64>,
    /// The daemon-owned registry is retained for the lifetime of the local API.  Keeping the
    /// registry here lets operation code mint and revoke distinct agent credentials without
    /// replacing the registry held by the transport.
    pub tokens: rtk_ipc::TokenRegistry,
    /// Per-agent endpoints and the bootstrap token's administration authority.
    pub agents: crate::api::AgentDirectory,
    /// Authenticated caller, retained for caller-owned staging and idempotency namespaces.
    pub caller: Option<ApiCaller>,
    pub lifecycle: daemon::Lifecycle,
}

impl DispatchContext {
    /// This context as each local agent has it: with the agent's endpoint and state directory, as
    /// for a call it makes itself.
    #[cfg(feature = "notify")]
    pub(crate) async fn of_agents(&self) -> Vec<Arc<Self>> {
        let agents = self.agents.bindings().await.into_iter();
        agents
            .map(|(endpoint, state_dir)| {
                Arc::new(Self {
                    endpoint: Some(endpoint),
                    state_dir,
                    caller: None,
                    ..self.clone()
                })
            })
            .collect()
    }

    /// A run borrows its principal's endpoint, never the authority to end its gifts.
    async fn require_secret_owner(&self) -> Result<()> {
        if let Some(caller) = self.caller
            && (self.agents.run(caller.token).await.is_some()
                || !self.tokens.is_active(caller.token))
        {
            return Err(Error::denied("a run cannot end the principal's secret"));
        }
        Ok(())
    }

    /// Whether this work is for somebody whom the custodian of an ordinary install is kept from: an
    /// agent that the launcher confined, or anybody while every agent of this account is confined
    /// ([`crate::custody::ConfinedPeer`]). The custodian runs as its own user there, and a confined agent
    /// reaches neither its process nor its files (§17.5 "Linux, user install").
    pub(crate) async fn confined(&self) -> Option<crate::custody::Confined> {
        if !matches!(self.custodian, Some(CustodianPeer::Local(_))) {
            return None;
        }
        if let Some(confined) = crate::custody::Confined::of(&self.classes) {
            return Some(confined);
        }
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        if let Some(peer) = self.lifecycle.confinement.get() {
            return peer.holds().await;
        }
        None
    }

    /// A program that the launcher does not confine acts here as the agent `who`.
    pub(crate) fn unconfined_agent(&self, principal: rtk_types::PrincipalId, who: &str) {
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        self.lifecycle.adapters.outside(principal);
        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        )))]
        let _ = principal;
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        if let Some(peer) = self.lifecycle.confinement.get() {
            peer.unconfined(who);
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        )))]
        let _ = who;
    }

    /// The daemon's own part in work somebody asked it for: what it does later by itself is judged by
    /// what everybody on this device can reach.
    #[cfg(all(any(unix, windows), feature = "notify"))]
    pub(crate) fn own(&self) -> Self {
        let mut own = self.clone();
        own.caller = None;
        if own.in_containers()
            || matches!(own.custodian, Some(CustodianPeer::Local(_)))
                && crate::custody::Confined::of(&own.classes).is_some()
        {
            own.classes.custodian = rtk_types::CustodianClass::Sc3;
            own.classes.enforcement = rtk_types::EnforcementClass::X1;
        }
        own
    }

    /// Whether the services of this installation have containers of their own.
    pub(crate) fn in_containers(&self) -> bool {
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        if let Some(CustodianPeer::Service(peer)) = &self.custodian {
            return peer.in_containers();
        }
        false
    }

    /// Whether an agent asks whose own construction nobody here saw. The operator is none.
    async fn by_unseen_agent(&self) -> bool {
        match self.classes.enforcement {
            rtk_types::EnforcementClass::X2 => false,
            rtk_types::EnforcementClass::X0 => true,
            _ => match self.caller {
                Some(caller) => !self.agents.is_owner(caller.token).await,
                None => false,
            },
        }
    }

    /// The classes in force now toward whoever asks. A system install verifies its custodian's
    /// construction afresh (§17.5), so damage, or a repair, shows at the next question.
    pub async fn current_classes(&self) -> rtk_api::dto::ClassReport {
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        if let Some(CustodianPeer::Service(peer)) = &self.custodian {
            let beside = peer.in_containers() && self.by_unseen_agent().await;
            match peer
                .classes(self.lifecycle.veiled_unavailable(), beside)
                .await
            {
                Ok(classes) => return classes,
                Err(error) => rtk_env::log::note!(
                    Warn,
                    rtk_env::log::Step::Custodian,
                    "the installed custodian's class could not be read",
                    outcome = error.outcome()
                ),
            }
        }
        #[cfg(feature = "remote-custodian")]
        if let Some(CustodianPeer::Remote(remote)) = &self.custodian {
            return remote.classes(self.classes.clone());
        }
        let mut classes = self.classes.clone();
        if self.custodian.is_some()
            && let Ok(veiled) = "secret.veiled".parse::<rtk_types::CapabilityId>()
        {
            classes.unavailable.retain(|id| id != &veiled);
            if self.lifecycle.veiled_unavailable() {
                classes.unavailable.push(veiled);
            }
        }
        if let Some(class) = self
            .custodian
            .as_ref()
            .and_then(CustodianPeer::published_class)
        {
            classes.custodian = class;
        }
        if self.confined().await.is_some() {
            classes.custodian = rtk_types::CustodianClass::Sc2;
            classes.construction_id = Some(rtk_labels::platform::LINUX_CONFINEMENT.into());
            classes.s2_guidance = None;
            classes
                .unavailable
                .retain(|id| !id.as_str().starts_with("secret.s2."));
            return classes;
        }
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        if let Some(peer) = self.lifecycle.confinement.get()
            && let Some(reason) = peer.shortfall().await
        {
            let guidance = classes.s2_guidance.unwrap_or_default();
            classes.s2_guidance = Some(format!(
                "{guidance} It is refused to the daemon itself, for sharing, webhooks and bridges, because {reason}."
            ).trim_start().to_owned());
        }
        classes
    }
    /// Exercise authenticated dispatch as an activated run in an in-process
    /// deployment, using the same binding and withdrawal as the agent worker.
    #[cfg(feature = "test-support")]
    pub async fn dispatch_as_run(self: &Arc<Self>, request: Request) -> Result<Value> {
        let class = rtk_adapters::activation::RunClass::UNCONFINED;
        self.dispatch_as_run_at(class, request).await
    }

    /// The same for a run that the launcher measured `class` of.
    #[cfg(feature = "test-support")]
    pub async fn dispatch_as_run_at(
        self: &Arc<Self>,
        class: rtk_adapters::activation::RunClass,
        request: Request,
    ) -> Result<Value> {
        let binding = crate::api::RunBinding {
            endpoint: self.endpoint()?,
            state_dir: self.state_dir.clone(),
            class: watch::channel(Some(class)).1,
        };
        let token = self.agents.lend_run(&self.tokens, binding).await?;
        let caller = ApiCaller {
            uid: rtk_ipc::current_user_id(),
            token: token.id(),
            frontend: None,
            administrator: false,
            person: false,
        };
        let result =
            dispatch_with_caller(Some(caller), request.operation(), request, self.clone()).await;
        self.agents.withdraw_run(&self.tokens, token.id()).await;
        result
    }

    /// End the background owners of every endpoint, and wait until none holds its runtime any more.
    pub async fn close_joins(&self) {
        let drivers = std::mem::take(&mut *self.join_driver.lock().await);
        for (_, mut driver) in drivers {
            driver.stop.cancel();
            driver.joins.close().await;
            let _ = driver.successors.await;
            crate::endpoint::end(&mut driver.links).await;
            crate::endpoint::end(&mut driver.reconciler).await;
        }
    }
    /// This context as a background task of its own may hold it: a request's context is gone
    /// with the request, and the map that owns the task must not be kept alive by it.
    fn for_owned_task(&self) -> Self {
        Self {
            caller: None,
            join_driver: Default::default(),
            ..self.clone()
        }
    }
    /// This context as the installation's other agent `endpoint` acts in it, with its records in
    /// `state_dir`. All agents of an installation share its custodian, which tells them apart by
    /// the principal that each call, cell and policy names (§4.9, §7.11).
    pub(crate) fn acting_as(&self, endpoint: Arc<EndpointRuntime>, state_dir: PathBuf) -> Self {
        Self {
            endpoint: Some(endpoint),
            state_dir,
            ..self.clone()
        }
    }
    /// Start the installation and any agents with durable appointments.
    /// Each may have to come back without a session at home (§§4.9, 18.4).
    pub async fn resume_endpoints(&self) {
        self.resume_joins().await;
        for agent in self.agents.endpoints().await {
            if agent
                .endpoint()
                .succession_routes()
                .await
                .is_ok_and(|spaces| !spaces.is_empty())
            {
                self.resume_joins_of(agent).await;
            }
        }
    }
    pub async fn resume_joins(&self) {
        if let Ok(endpoint) = self.endpoint() {
            self.resume_joins_of(endpoint).await;
        }
    }
    /// Keep the join exchanges of `endpoint` moving while this daemon runs.
    pub(crate) async fn resume_joins_of(&self, endpoint: Arc<EndpointRuntime>) {
        let mut drivers = self.join_driver.lock().await;
        let device = endpoint.device();
        if drivers.contains_key(&device) {
            return;
        }
        // The home service can be gone at startup (§18.4). A durable
        // appointment also needs the reconciler and link duties. Each
        // operation still obtains its own live client, including joins.
        if endpoint.sequencer().await.is_err()
            && !endpoint
                .endpoint()
                .succession_routes()
                .await
                .is_ok_and(|routes| !routes.is_empty())
        {
            return;
        }
        // Whoever asks, the duties are those of `endpoint`, with its own records.
        let duties = Arc::new(match self.agents.runtime_of(endpoint.principal()).await {
            Some((agent, state_dir)) => self.for_owned_task().acting_as(agent, state_dir),
            None => self.for_owned_task(),
        });
        let stop = self.lifecycle.shutdown.child_token();
        let successors = tokio_util::task::AbortOnDropHandle::new(tokio::spawn({
            let runtime = endpoint.clone();
            let stop = stop.clone();
            async move { runtime.follow_successors(stop).await }
        }));
        let driver = rtk_sdk::JoinDriver::start(endpoint.endpoint().clone(), move || {
            let endpoint = endpoint.clone();
            async move {
                let unable = |error: Error| {
                    rtk_env::log::note!(
                        Debug,
                        rtk_env::log::Step::Admission,
                        "requests to join wait for the server or its log",
                        outcome = rtk_types::HasOutcome::outcome(&error)
                    );
                };
                let client = endpoint.sequencer().await.map_err(unable).ok()?;
                // Without the log an exchange waits: nothing else says who the others are.
                let kt = endpoint.kt_reader().await.map_err(unable).ok()?;
                Some((client, Some(kt)))
            }
        });
        let links = tokio_util::task::AbortOnDropHandle::new(tokio::spawn({
            let duties = duties.clone();
            async move {
                tokio::join!(
                    crate::link_duties::run(duties.clone()),
                    recovery::late_duties(duties)
                );
            }
        }));
        let reconciler =
            tokio_util::task::AbortOnDropHandle::new(tokio::spawn(crate::reconciler::run(duties)));
        drivers.insert(
            device,
            Drivers {
                joins: driver,
                stop,
                successors,
                links,
                reconciler,
            },
        );
    }
    pub fn endpoint(&self) -> Result<Arc<EndpointRuntime>> {
        self.lifecycle.require_endpoint()?;
        // Check optional peers only on the operations that need them.
        for (role, peer) in &self.peers {
            if !matches!(
                role,
                ProcessRole::Authority | ProcessRole::Broker | ProcessRole::Custodian
            ) {
                peer.check()?;
            }
        }
        self.endpoint
            .clone()
            .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "endpoint assembly"))
    }
}

pub fn unavailable(operation: OperationId, reason: &'static str) -> Result<Value> {
    crate::api::reported(operation, Outcome::TargetUnavailable, None, Some(reason))
}

fn audience_confirmation(proposal: rtk_types::ProposalId) -> String {
    format!(
        "Sending is paused for a change in membership or plaintext destinations. Review it with `rtk confirm {proposal}` or `proposal.get`. Take the proposal to `rtkd device confirm` on your separate deciding device. If you accept, return its signed answer with `rtk confirm --args @FILE` or `confirm`. The saved submission resumes automatically. This does not opt you into a bridge."
    )
}

pub fn domain(error: impl HasOutcome) -> Error {
    match (error.proposal(), error.explanation()) {
        (Some(proposal), _) => Error::Ceremony(proposal),
        (None, Some(reason)) => {
            let outcome = error.outcome();
            match error.retry_after() {
                Some(retry_after) => Error::Passing {
                    outcome,
                    reason,
                    retry_after,
                },
                None => Error::Explained { outcome, reason },
            }
        }
        (None, None) => {
            let outcome = error.outcome();
            let reason = plainly(&outcome);
            Error::refused(outcome, reason)
        }
    }
}

const CLOCK_HINT: &str = "The last broker reply showed the clocks more than a minute apart. Check both clocks and run `rtk daemon status`. If the clocks are right, wait for the device to catch up.";

/// What a person can do about `outcome` where whoever refused said nothing more. It holds for every
/// operation, so one that knows better says so itself.
fn plainly(outcome: &Outcome) -> &'static str {
    match outcome {
        Outcome::PolicyDenied => {
            "Check your rights with `rtk authority get` using space and your principal, then preflight the action. Private recipient rules cannot be disclosed."
        }
        Outcome::SeparationRequired => {
            "Check who may decide first. Where a human must approve, an agent cannot qualify by adding a device. The eligible person confirms on a separate device with `rtkd device confirm`."
        }
        Outcome::NotFound => {
            "nothing was found under what you named. Check the ID, and whether you act as the agent it belongs to (`--agent NAME`)"
        }
        Outcome::TargetUnavailable => {
            "Check `rtk daemon status`. The target is unreachable. This alone proves neither persistence nor delivery. Check history or request get before retrying with the same key."
        }
        Outcome::PolicyInputStale => {
            "this device has not heard the latest from its server, and decides nothing on what may be out of date. It catches up by itself while it is connected, which `rtk daemon status` shows. Repeat this in a minute"
        }
        Outcome::CasConflict => {
            "this was changed since you read it: read it again, and repeat this with what it says now"
        }
        Outcome::EpochStale => {
            "the device may have missed a change. Refresh the space and check the operation's status before trying again. For a request, use `rtk request get`. If it says `epoch-stale`, cancel the old request before submitting it with a new key"
        }
        Outcome::TimedOut | Outcome::OutcomeUnknown { .. } => {
            "The effect may have happened. Check `rtk request get` with space and request and inspect `rtk reconcile` including not_established. Never repeat an unresolved external effect."
        }
        Outcome::Fenced => request::FENCED,
        Outcome::DurablyQueued => {
            "Saved locally. Broker acknowledgment is unconfirmed. Keep the daemon running and check history or request get with the original IDs."
        }
        Outcome::NoWillingExecutor => {
            "Everyone eligible declined. If the audience changes, submit a new request with a new key. Where the request asked for an effect outside, first make sure at the outside system itself that it did not happen. An empty `rtk reconcile` does not show that, and a new key would do it a second time."
        }
        Outcome::DeclinedByExecutor => {
            "This executor declined. Check request get for a replacement or no-willing-executor."
        }
        Outcome::CapabilityWithdrawn { .. } => {
            "Support was withdrawn. Check the named capability with the operator before trying again."
        }
        Outcome::UnsupportedRequirement { .. } | Outcome::UnsupportedRequirementUnqualified => {
            "Check the space requirements with rtk space get and compare the named requirement with session support and evidence. Do not drop required evidence."
        }
        Outcome::CapabilityAbsent => {
            "Check this build and the selected session with the operator. Verify that the needed driver is installed and its evidence available."
        }
        Outcome::JournalUnavailable => {
            "The server or this device cannot record this decision now, so it was not carried out. `rtk daemon status` shows under `server_restricted` whether the server refuses everything of the kind until its operator acts. Otherwise repeat it in a minute with the same key."
        }
        Outcome::BrokerRecordRegressed => {
            "The server's record is older than what this device or another member saw. Work with outside effects stops until a person decides: read `rtk space recovery` for the space, and ask whoever runs the server whether it was restored."
        }
        Outcome::CeremonyRequired => {
            "Give the proposal ID to the named human approver for confirmation on their own device. Resume the original operation with that proposal where requested."
        }
        _ => "nothing more is known than this outcome",
    }
}

/// What a person is told who has no device to decide on.
pub(crate) const NEEDS_DEVICE: &str = "You decide this on a device of yours that your agents cannot reach, and none is known here. If you linked one just now, wait a minute and repeat this. Otherwise run `rtk enroll --add-device` here and `rtkd device join` on another machine of yours, then repeat this.";

/// What whoever asks for an approval is told that too few people could give.
#[cfg(feature = "notify")]
pub(crate) const NO_PERSON_APPROVES: &str = "a person other than you has to approve this, an agent's approval does not count, and too few people here hold `approval:sign`: grant it to one first";

/// The refusal of a decision this principal has no device to make on (PRD §20.1): it says what they
/// need, where a proposal's ID would be one they can do nothing with.
pub(crate) async fn needs_device(
    operation: OperationId,
    runtime: &EndpointRuntime,
) -> Result<Option<Value>> {
    if runtime
        .endpoint()
        .has_confirming_device(runtime.principal())
        .await
        .map_err(domain)?
    {
        return Ok(None);
    }
    crate::api::reported(
        operation,
        Outcome::SeparationRequired,
        None,
        Some(NEEDS_DEVICE),
    )
    .map(Some)
}

/// Route an exhaustive typed request to exactly one family module.
pub async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    dispatch_with_caller(None, operation, request, context).await
}

type Dispatched = std::pin::Pin<Box<dyn Future<Output = Result<Value>> + Send>>;
/// The work of one operation, built off the stack of whoever dispatches it. Held in place, the
/// futures of all operations together take half of a worker thread's stack in a debug build, and
/// starting an installation needs the rest.
#[inline(never)]
fn apart<F>(work: impl FnOnce() -> F) -> Dispatched
where
    F: Future<Output = Result<Value>> + Send + 'static,
{
    Box::pin(work())
}

/// Dispatch an authenticated request while retaining the caller identity at the daemon seam.
/// The legacy three-argument wrapper above is kept for in-process callers that already perform
/// their own authentication; the real local API executor uses this function.
pub async fn dispatch_with_caller(
    caller: Option<ApiCaller>,
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let scoped = apart(move || dispatch_scoped(caller, operation, request, context));
    if operation == OperationId::Preflight {
        // Include frontend space-label checks in the same read-only scope.
        rtk_sdk::Endpoint::preview_reads(scoped).await
    } else {
        scoped.await
    }
}

async fn dispatch_scoped(
    caller: Option<ApiCaller>,
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    if request.operation() != operation {
        return Err(Error::malformed("operation mismatch"));
    }
    if let Some(caller) = caller
        && !context.tokens.is_active(caller.token)
    {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "local API token revoked",
        ));
    }
    let mut activated = None;
    let context = if let Some(caller) = caller {
        let mut scoped = (*context).clone();
        scoped.caller = Some(caller);
        if let Some(mut run) = context.agents.run(caller.token).await {
            let class = (*run
                .class
                .wait_for(Option::is_some)
                .await
                .map_err(|_| Error::denied("agent run ended before classification"))?)
            .ok_or_else(|| Error::denied("missing agent run class"))?;
            if !context.tokens.is_active(caller.token) {
                return Err(Error::denied("agent run ended"));
            }
            // An activated agent acts for the principal that was woken, at the class its run
            // really has (PRD §12.6).
            activated = Some(run.endpoint.principal());
            if class.enforcement != rtk_types::EnforcementClass::X2 {
                context.unconfined_agent(
                    run.endpoint.principal(),
                    &run.endpoint.principal().to_string(),
                );
            }
            scoped.endpoint = Some(run.endpoint);
            scoped.state_dir = run.state_dir;
            scoped.classes.enforcement = class.enforcement;
            scoped.classes.custodian = class.custodian;
        } else if let Some((endpoint, state_dir)) = context.agents.endpoint(caller.token).await {
            // An agent that the launcher confines has a credential of its run, never this one. With
            // `up` the operator makes the agent.
            if operation != OperationId::Up {
                context.unconfined_agent(
                    endpoint.principal(),
                    &crate::api::agent_name(&state_dir)
                        .unwrap_or_else(|| endpoint.principal().to_string()),
                );
            }
            scoped.endpoint = Some(endpoint);
            scoped.state_dir = state_dir;
        } else if context.agents.is_managed().await && !context.agents.is_owner(caller.token).await
        {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "local API token has no agent binding",
            ));
        }
        if (matches!(
            operation,
            OperationId::RequestForceClose
                | OperationId::BudgetApply
                | OperationId::OrgRootMembers
                | OperationId::ConfigSet
                | OperationId::Install
                | OperationId::DaemonStart
                | OperationId::DaemonStop
                | OperationId::GatewayInstall
                | OperationId::GatewayExamine
                | OperationId::GatewayStart
                | OperationId::GatewayStop
                | OperationId::SecretBackup
                | OperationId::CustodianRotate
                | OperationId::BackupCreate
                | OperationId::BackupRestore
                | OperationId::BackupRead
                | OperationId::BackupManage
                | OperationId::SecretRestore
        ) || delegate::for_gateway(&request))
            && !matches!(&request, Request::BudgetApply(input) if matches!(input.command.decode(), Ok(rtk_delivery::BudgetCommand::SelfReport { .. })))
            && context.agents.is_managed().await
            && !context.agents.is_owner(caller.token).await
        {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "daemon administration",
            ));
        }
        if let Some(frontend) = caller.frontend {
            let arguments =
                serde_json::to_value(&request).map_err(|_| Error::malformed("request"))?;
            let mut spaces = std::collections::BTreeSet::new();
            referenced_spaces(&arguments, &mut spaces);
            let proposal = match &request {
                Request::ProposalGet(input) => Some(input.proposal),
                Request::Confirm(input) => Some(input.proposal),
                _ => None,
            };
            if let Some(proposal) = proposal {
                if let Some(record) = secret::find_proposal(&scoped.state_dir, proposal)? {
                    if record.principal != scoped.endpoint()?.principal() {
                        return Err(Error::refused(
                            Outcome::NotVisible,
                            "secret activation principal",
                        ));
                    }
                    spaces.insert(record.space);
                } else {
                    let pending = scoped
                        .endpoint()?
                        .endpoint()
                        .proposal(proposal)
                        .await
                        .map_err(domain)?;
                    let decision = rtk_sdk::proposal_decision(&pending.proposal).map_err(domain)?;
                    referenced_spaces(
                        &serde_json::to_value(decision)
                            .map_err(|_| Error::malformed("proposal decision"))?,
                        &mut spaces,
                    );
                }
            }
            if (matches!(&request, Request::Explain(input) if matches!(input.target, rtk_api::dto::ExplainTarget::Bound(_)))
                || matches!(
                    operation,
                    OperationId::SpaceList
                        | OperationId::ThreadList
                        | OperationId::MessageSearch
                        | OperationId::Inbox
                        | OperationId::InboxWatch
                        | OperationId::InboxHook
                        | OperationId::RoleList
                        | OperationId::GrantList
                        | OperationId::LinkList
                        | OperationId::SecretList
                        | OperationId::WebhookList
                        | OperationId::BridgeList
                        | OperationId::BridgeProposals
                        | OperationId::ApprovalList
                        | OperationId::NotifyList
                        | OperationId::StateList
                        | OperationId::NoticeList
                        | OperationId::SubscriptionList
                        | OperationId::QuorumList
                        | OperationId::CallList
                        | OperationId::ReportList
                ))
                && spaces.is_empty()
            {
                spaces.extend(
                    scoped
                        .endpoint()?
                        .endpoint()
                        .spaces()
                        .await
                        .map_err(domain)?,
                );
            }
            for space in spaces {
                frontend.require_space(
                    scoped
                        .endpoint()?
                        .endpoint()
                        .space_info(space)
                        .await
                        .map_err(domain)?
                        .label,
                )?;
            }
        }
        Arc::new(scoped)
    } else {
        context
    };
    use OperationId::*;
    withdrawal::local(&context, &request).await?;
    if matches!(operation, ProposalGet | Confirm)
        && let Some(answer) = secret::ceremony(operation, &request, context.clone()).await?
    {
        return Ok(answer);
    }
    if let Request::Confirm(input) = &request
        && input.confirmation.is_some()
    {
        let endpoint = context.endpoint()?;
        let proposal = endpoint
            .endpoint()
            .proposal(input.proposal)
            .await
            .map_err(domain)?;
        let decision = rtk_sdk::proposal_decision(&proposal.proposal).map_err(domain)?;
        // Recording a call starts media at this endpoint, so the call driver completes it.
        #[cfg(feature = "calls")]
        if matches!(decision, rtk_sdk::TypedDecision::CallRecording(_)) {
            return apart(move || call::dispatch(operation, request, context)).await;
        }
        if let rtk_sdk::TypedDecision::SpaceFork { destination, .. } = decision {
            let confirmation = input
                .confirmation
                .as_ref()
                .ok_or_else(|| Error::malformed("fork confirmation"))?
                .decode()
                .map_err(domain)?;
            endpoint
                .endpoint()
                .approve_with_ceremony(input.proposal, confirmation)
                .await
                .map_err(domain)?;
            if let Ok(client) = endpoint.sequencer().await {
                endpoint
                    .endpoint()
                    .publish_space(&client, destination)
                    .await
                    .map_err(domain)?;
                endpoint
                    .endpoint()
                    .complete_held_files(
                        destination,
                        rtk_proto::MAX_BUNDLE_LEN as u64,
                        client.as_ref(),
                    )
                    .await
                    .map_err(domain)?;
                client.flush();
            }
            let info = endpoint
                .endpoint()
                .space_info(destination)
                .await
                .map_err(domain)?;
            return crate::api::completed(
                operation,
                rtk_api::dto::Committed {
                    generation: info.policy_generation,
                    seq: info.cursor,
                },
            );
        }
    }
    if operation != Preflight {
        context.resume_joins().await;
    }
    if let Request::RequestGet(input) = &request
        && let Some(value) = governance::join_read(&context, input).await?
    {
        return Ok(value);
    }
    let joins = context.clone();
    let result = match operation {
        ExtAuthorize | ExtInstall | ExtGrant | ExtInvoke | ExtSwap | ExtRemove => {
            apart(move || extension::dispatch(operation, request, context))
        }
        SpaceInventory | SpaceLabelsSet | EgressPrepareJoin | EgressPublish | EgressRefresh
        | EgressAcknowledge | AdmissionReattest | DisclosureDetail => {
            apart(move || labels::dispatch(operation, request, context))
        }
        AdapterStatus | AdapterHooks | InboxHook | InboxPresented => {
            apart(move || adapter::dispatch(operation, request, context))
        }
        ConfigGet | ConfigSet => apart(move || config::dispatch(operation, request, context)),
        DaemonStart | DaemonStop | DaemonStatus | Install => {
            apart(move || daemon::dispatch(operation, request, context))
        }
        Up => apart(move || up::dispatch(operation, request, context)),
        DirectoryCard | DirectoryList | DirectoryEdit | DirectoryUnlist => {
            apart(move || directory::dispatch(operation, request, context))
        }
        AvailabilityDeclare | AvailabilityList => {
            apart(move || directory::availability(operation, request, context))
        }
        DeviceList | DeviceGet | DeviceRevoke | DeviceRotate | DeviceAlerts
        | DeviceAcceptAlerts | Enroll | Recover => {
            apart(move || device::dispatch(operation, request, context))
        }
        CustodianGet | CustodianRotate => {
            apart(move || custodian::dispatch(operation, request, context))
        }
        OrgRootGet | OrgRootMembers | OrgRootApply => {
            apart(move || org_root::dispatch(operation, request, context))
        }
        KeyList | KeyBind | KeyRevoke => apart(move || key::dispatch(operation, request, context)),
        HandleSuccessor | HandleReserve | HandleIssue | HandleApprove | HandleRename
        | HandleResolve => apart(move || handle::dispatch(operation, request, context)),
        SpaceCreate
        | SpaceList
        | SpaceGet
        | SpaceUpdate
        | SpaceAutoAdmit
        | SpaceLeave
        | SpaceClose
        | SpaceInvite
        | SpaceInviteWithdraw
        | SpaceRemove
        | SpaceFork
        | SpaceSearch
        | SpacePolicySetEnvelope
        | SpacePolicySetThreshold
        | SpacePolicySetPadding
        | SpaceLegalHoldApply
        | Dm
        | TemplateList
        | TemplateGet
        | TemplateApply => apart(move || space::dispatch(operation, request, context)),
        ThreadCreate | ThreadList | ThreadFollow | ThreadUnfollow => {
            apart(move || thread::dispatch(operation, request, context))
        }
        MessageSend | MessageRead | MessageEdit | MessageCrossPost | MessageReshare
        | MessageSearch | MessageModerate | AttachmentRead | Inbox | InboxWatch | Ack
        | ReactionSend | ProgressSend | IntroductionSend | Burn | BurnOwnCopy | Checkpoint
        | ApprovalAsk | ApprovalStatus | ApprovalDecide | ApprovalReject | ApprovalList
        | ApprovalPropose | ApprovalRevoke => {
            apart(move || message::dispatch(operation, request, context))
        }
        AirlockList | AirlockDecline => {
            apart(move || airlock::dispatch(operation, request, context))
        }
        ArchiveRead | ArchiveRotate => {
            apart(move || archive::dispatch(operation, request, context))
        }
        BackupCreate | BackupRestore | BackupRead | BackupManage => {
            apart(move || backup::dispatch(operation, request, context))
        }
        ReminderSet | ReminderList => {
            apart(move || reminder::dispatch(operation, request, context))
        }
        Report | ReportOffer | ReportDeclare | ReportRecipients | ReportPreserve | ReportList
        | ReportRead => apart(move || reports::dispatch(operation, request, context)),
        SpaceSuccession | SpaceRecovery | SpaceRecover => {
            apart(move || recovery::dispatch(operation, request, context))
        }
        NoticePost | NoticeCancel | NoticeList | DefectReport | MentionResults | MentionPull
        | SubscriptionList | SubscriptionRequest | QuorumArrange | QuorumList | QuietHoursSet
        | QuietHoursGet | AddressedOnly | ReputationInspect | ReputationRespond => {
            apart(move || notification::dispatch(operation, request, context))
        }
        BudgetApply
        | BudgetGet
        | BudgetBinding
        | InterruptReports
        | SafetyApply
        | SafetyGet
        | RequestForceClose
        | RequestForceCloseGet
        | RequestConstraintsAdd
        | RequestConstraintsGet
        | MessageLineage
        | MessageDerived
        | Summarize
        | DerivativeConsentPublish
        | ConsentPublish
        | Floor
        | CoordinationApply
        | CoordinationGet
        | WaitFor
        | HandlingBegin
        | HandlingReport
        | HandlingGet
        | RequestSubmit
        | RequestGet
        | RequestCancel
        | RequestDispute
        | RequestResolve
        | RequestRedrive
        | OutboxRedrive
        | Claim
        | ClaimRenew
        | ClaimRelease
        | Result
        | Accept
        | Reconcile => apart(move || request::dispatch(operation, request, context)),
        SecretPut | SecretList | SecretGet | SecretUse | SecretRelay | SecretForward
        | SecretReserve | SecretPolicy | SecretRetire | SecretRevoke | SecretReveal
        | SecretBackup | SecretRestore | Run => {
            apart(move || secret::dispatch(operation, request, context))
        }
        RoleList
        | RoleGet
        | AuthorityGet
        | AuthoritySet
        | RoleCreate
        | RoleEdit
        | RoleReplaceAuthority
        | GrantIssue
        | GrantRevoke
        | GrantList
        | ConsentList
        | ConsentNarrow
        | ConsentLoosen
        | ConsentReplace
        | ConsentBridgeOptIn
        | ConsentWithdraw
        | ConsentAnswer
        | ConsentDerivativeRelax
        | ControllerGet
        | ControllerChange
        | ControllerVeto
        | ControllerRevert
        | IdentityVeto
        | Approve
        | Confirm
        | ProposalGet
        | Join
        | JoinApprove
        | JoinList
        | JoinGet
        | Andon
        | AndonList
        | Interrupt => apart(move || governance::dispatch(operation, request, context)),
        LinkCreate | LinkGet | LinkList | LinkOpen | LinkRedeem | LinkPost | LinkRevoke | Paste
        | Locate | LocatorResolve | LocatorRotate => {
            apart(move || link::dispatch(operation, request, context))
        }
        CapabilityWithdraw => apart(move || withdrawal::dispatch(operation, request, context)),
        ConsentBrokerFilter => {
            apart(move || governance::broker_consent(operation, request, context))
        }
        GatewayInstall | GatewayExamine | GatewayStart | GatewayStatus | GatewayStop => {
            apart(move || gateway::dispatch(request, context))
        }
        DelegateCreate | DelegateList | DelegateRevoke => {
            apart(move || delegate::dispatch(request, context))
        }
        WebhookRegister | WebhookGet | WebhookList | WebhookRemove | WebhookVerify
        | WebhookRotate | WebhookRedrive | BridgeAttach | BridgeDetach | BridgeList
        | BridgeLink | BridgeUnlink | BridgeProposals | BridgeConfirm | DirectorySearch => {
            apart(move || integration::dispatch(operation, request, context))
        }
        ContactSet | ContactList => apart(move || notify::contacts(operation, request, context)),
        NotifyAdd | NotifyRemove | NotifyList => {
            apart(move || notify::dispatch(operation, request, context))
        }
        CallList | CallMediaStatus | CallAudioWrite | CallAudioRead | CallVideoWrite
        | CallVideoRead | CallSpeechRead | CallStart | CallJoin | CallLeave | CallEnd
        | CallMute | CallRecord | CallSetSpeakingMode => {
            apart(move || call::dispatch(operation, request, context))
        }
        BlobWrite | BlobRead | BlobRemove | BundleExport | BundleImport => {
            apart(move || transfer::dispatch(operation, request, context))
        }
        SecurityAnswer => apart(move || security::dispatch(operation, request, context)),
        StateList | StateRead | StateWrite | StateResult | StateWriters | StateHistory
        | StateWatch | Evidence | Explain | Preflight | Rehearse | Pair => {
            apart(move || diagnostics::dispatch(operation, request, context))
        }
    };
    let result = result.await.map_err(|error| {
        // A stale input can have other causes. Keep specific refusals and give the
        // measured difference as additional context only for the generic diagnosis.
        if error.outcome() == Outcome::PolicyInputStale
            && error.reason() == Some(plainly(&Outcome::PolicyInputStale))
            && joins
                .endpoint
                .as_ref()
                .is_some_and(|host| host.endpoint().clock_difference().is_some())
        {
            return Error::refused(Outcome::PolicyInputStale, CLOCK_HINT);
        }
        error
    });
    let result = match result {
        Err(Error::Ceremony(id))
            if matches!(operation, EgressPublish | EgressRefresh | AdmissionReattest) =>
        {
            crate::api::reported(
                operation,
                Outcome::CeremonyRequired,
                Some(id),
                Some(&audience_confirmation(id)),
            )
        }
        other => other,
    };
    let result = on_probation(result, joins.endpoint.as_ref()).await;
    if operation != Preflight {
        joins.resume_joins().await;
    }
    // §6.7 rule 6: an agent whose automatic replies stop asks its controller.
    if let Some(principal) = activated
        && matches!(
            operation,
            OperationId::MessageSend | OperationId::MessageEdit | OperationId::Result
        )
        && let Ok(answer) = &result
        && answer["reply"]["reason"] == message::REPLIES_STOPPED
    {
        joins
            .lifecycle
            .adapters
            .needs_controller(principal, message::REPLIES_STOPPED);
    }
    result
}

/// Where a refusal can come from this principal's own probation, say so and who ends it (§13.3).
async fn on_probation(
    result: Result<Value>,
    runtime: Option<&Arc<EndpointRuntime>>,
) -> Result<Value> {
    let limits = |outcome: &Outcome| {
        matches!(
            outcome,
            Outcome::PolicyDenied | Outcome::WakeDenied { .. } | Outcome::Overloaded
        )
    };
    let refused = match &result {
        Err(Error::Refused { outcome, .. } | Error::Explained { outcome, .. }) => limits(outcome),
        Err(_) => false,
        Ok(answer) => [
            &answer["reply"]["outcome"],
            &answer["reply"]["result"]["wake_outcome"],
        ]
        .into_iter()
        .filter_map(|said| serde_json::from_value(said.clone()).ok())
        .any(|said| limits(&said)),
    };
    let Some(runtime) = runtime.filter(|_| refused) else {
        return result;
    };
    let Ok(Some(own)) = runtime.endpoint().own_probation().await else {
        return result;
    };
    let own = own.to_string();
    let with = |said: Option<&str>| match said {
        Some(said) if said.contains(&own) => said.to_owned(),
        Some(said) => format!("{said} {own}"),
        None => own.clone(),
    };
    match result {
        Err(error) => Err(Error::Explained {
            outcome: error.outcome(),
            reason: with(error.reason()),
        }),
        Ok(mut answer) => {
            answer["reply"]["reason"] = with(answer["reply"]["reason"].as_str()).into();
            Ok(answer)
        }
    }
}

fn referenced_spaces(value: &Value, spaces: &mut std::collections::BTreeSet<rtk_types::SpaceId>) {
    match value {
        Value::Object(fields) => {
            for (name, value) in fields {
                if matches!(name.as_str(), "space" | "space_id" | "from_bridged")
                    && let Ok(space) = serde_json::from_value::<rtk_types::SpaceId>(value.clone())
                {
                    spaces.insert(space);
                }
                referenced_spaces(value, spaces);
            }
        }
        Value::Array(items) => {
            for item in items {
                referenced_spaces(item, spaces);
            }
        }
        _ => {}
    }
}

fn comparison_view(
    comparison: &rtk_kt::VerificationState,
) -> (rtk_api::dto::VerificationView, Option<rtk_types::Timestamp>) {
    use rtk_api::dto::VerificationView as View;
    use rtk_kt::VerificationState;
    match comparison {
        VerificationState::Verified { at } => (View::Verified, Some(*at)),
        VerificationState::Unchecked => (View::Unchecked, None),
        VerificationState::Stale { last_verified } => (View::Stale, *last_verified),
        VerificationState::Contradicted { .. } => (View::Contradicted, None),
    }
}

fn verification_view(info: &rtk_sdk::SpaceInfo) -> rtk_api::dto::SpaceVerification {
    use rtk_api::dto::VerificationView as View;
    let (state, verified_at) = comparison_view(&info.verification);
    // Every kind of conflicting evidence stops a space, not a comparison's alone, and none of it
    // may look like an offline or stale state (§7.7).
    let (state, verified_at) = if info.state == rtk_sdk::SpaceState::Contradicted {
        (View::Contradicted, None)
    } else {
        (state, verified_at)
    };
    rtk_api::dto::SpaceVerification {
        state,
        verified_at,
        required_within: info.verified_within,
        content_held: info.content_held,
    }
}

/// What a server's word that it knows no such member is worth (PRD §4.6, §7.7).
pub(crate) const ONLY_THE_SERVER_SAYS: &str = "The server answers that it knows no such space, or not this device in it. Only the server says so: this device has seen no removal that a member signed. Either the server lost its record, or you were removed and it does not show the proof, or it is lying. Ask a member of the space. Until this is settled this device still counts as a member, and nothing you write there goes out.";

/// How this device was taken out of a space, with what of it is certain.
pub(crate) fn removal_view(removal: &rtk_sdk::Removal) -> rtk_api::dto::SpaceRemoval {
    use rtk_sdk::RemovalCause as Cause;
    let rtk_sdk::Removal::Signed(signed) = removal else {
        return rtk_api::dto::SpaceRemoval {
            signed: false,
            by: None,
            at: None,
            meaning: ONLY_THE_SERVER_SAYS.into(),
        };
    };
    let what = match signed.cause {
        Cause::Left => {
            "You asked to leave this space, and a member's device signed the change that took you out."
        }
        Cause::Removed => {
            "A member removed this device from the space and signed that. This device checked the signature, and that the member was allowed to."
        }
        Cause::OwnDevice => {
            "Another of your devices removed this one from the space and signed that. If that was not you, check your devices."
        }
        Cause::Ended => {
            "The other side left this conversation and signed that, which ends it for both."
        }
    };
    rtk_api::dto::SpaceRemoval {
        signed: true,
        by: Some(signed.by),
        at: Some(signed.at),
        meaning: format!(
            "{what} The time is the server's word. What this device received before stays readable here. To come back you need a new invitation."
        ),
    }
}

pub fn space_view(info: &rtk_sdk::SpaceInfo) -> rtk_api::dto::SpaceView {
    rtk_api::dto::SpaceView {
        secret_destination_gaps: Vec::new(),
        secret_destination_check: None,
        handle_changes: info.handle_changes.iter().map(|change| rtk_api::dto::HandleChangeView {
            principal: change.principal, from: change.from.clone(), to: change.to.clone(),
            initiator: change.initiator.clone(), at: change.at,
        }).collect(),
        pending_leaves: info.pending_leaves.iter().map(|(&principal, &(due_at, overdue))|
            rtk_api::dto::PendingLeave { principal, due_at, overdue }).collect(),
        member_classes: info.member_classes.iter().map(|row| rtk_api::dto::MemberClassView {
            since: row.since.0,
            join_notice: row.join_notice.clone(),
            comparison: row.comparison.as_ref().map(|state| comparison_view(state).0),
            principal: row.principal, agent_of: row.agent_of, device: row.device, endpoint_reach: row.endpoint_reach,
            declared_enforcement: row.declared_enforcement, declared_wake_tier: row.declared_wake_tier,
            declared_custody: row.declared_custody,
            secret_custody: row.declared_custody
                .and_then(rtk_labels::platform::custody_warning)
                .map(str::to_owned),
        }).collect(),
        retention: info.retention,
        auditor: info.auditor,
        default_burn: info.default_burn.clone(),
        retention_changes: info.retention_changes.clone(),
        template_policy: Some(info.template_policy.clone()),
        label_text: info.label_text.clone(),
        space: info.space,
        creator: Some(info.creator),
        name: info.name.clone(),
        confidentiality: info.confidentiality,
        profile: info.profile.into(),
        discoverability: info.discoverability,
        label: info.label,
        policy_generation: info.policy_generation,
        required_capabilities: info.required_capabilities.clone(),
        confirmation: match info.confirmation {
            rtk_sdk::StateConfirmation::Confirmed => rtk_api::dto::SpaceConfirmation::Confirmed,
            rtk_sdk::StateConfirmation::Unchecked { source, since } => {
                rtk_api::dto::SpaceConfirmation::Unchecked { source, since }
            }
        },
        agents_held: info.agents_held.then(|| if info.only_inviter {
            "This device never read something that was sent in this space, or was let in again and only one member told it how things stand. It may have been an emergency stop. So its agents start nothing here. You can read and write as before, but it lets no other device back in, and may be unable to change the members or the policy for up to a week. By itself it asks the other members for what it missed. If that can't be had any more, nobody can let this device in again, because only you may invite here, and its agents stay held. Then agree over another channel who goes on, and one of you runs `rtk space recover` with the step `propose` and names them in `members`. That starts a new space, where a stop has to be raised again. If you give a second member `invite` there beforehand, this can't happen to you again.".into()
        } else {
            "This device never read something that was sent in this space, or was let in again and only one member told it how things stand. It may have been an emergency stop. So its agents start nothing here. You can read and write as before, but it lets no other device back in, and may be unable to change the members or the policy for up to a week. By itself it asks the other members for what it missed. If that can't be had any more, it asks a member who may invite to let it in again, and its agents go on once a second member confirms the state. If it knew of a stop that it is no longer told of, that also ends when somebody who may do so lifts the stop once more. If nobody can let it in, agree over another channel who goes on, then one of you runs `rtk space recover` with the step `propose` and names them in `members`. That starts a new space, where a stop has to be raised again.".into()
        }),
        undeclared: None,
        verification: verification_view(info),
        introductions_held: Vec::new(),
        size_buckets: info.size_buckets.clone(),
        removed: info.state == rtk_sdk::SpaceState::Removed,
        removal: info.removal.as_ref().map(removal_view),
        closed: info.closed.map(|closed| rtk_api::dto::SpaceClosed {
            by: closed.closer,
            at: closed.at,
        }),
        leaving: Vec::new(),
    }
}
