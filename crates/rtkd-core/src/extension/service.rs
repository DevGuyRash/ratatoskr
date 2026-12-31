//! The extension service of one endpoint (PRD §16.1–16.7; spec 12 §16).
//!
//! Each (space, namespace) gets its own instance in its own sandboxed `rtkd ext-host` process,
//! so plaintext of one space never shares a process, handle table or state blob with another's.
//! The endpoint process never loads extension code. It authorizes, declares and records; the
//! child meters and executes.
use super::catalog::{Catalog, PinnedPackage, grant_name};
use super::effect::{Admitted, AdmittedGrant, Looked, looked_up, perform};
use crate::{
    Error, Result,
    process::ProcessRole,
    supervisor::{ChildSpec, RestartPolicy, RoleHandle, RoleState, Supervisor, SupervisorPlan},
};
use rtk_labels::inventory::{Destination, DestinationKind, Placement};
use rtk_policy::Right;
use rtk_proto::OutcomeStatus;
use rtk_sdk::{BrokerClient, EffectRunner, Endpoint};
use rtk_types::{
    DeviceId, Generation, HasOutcome, MessageRef, Outcome, PrincipalId, RegistrationId, RequestId,
    SpaceId,
};
use rtk_wasm::{
    Capability, Declaration, ExtensionPackage, Grant, GrantAuthority, InstanceCheckpoint,
    InvocationInput, InvocationResult, InvocationScope, SwapStatus,
    ipc::{Command, EffectAnswer, Response, decode_response, encode_command},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};
use zeroize::Zeroizing;

const BROKER_WAIT: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(10);
/// More grants than this are not one invocation's authority.
const MAX_GRANTS: usize = 64;
/// How long shutdown waits for the broker to sequence the retirement of a declaration.
const SHUTDOWN_WAIT: Duration = Duration::from_secs(10);
/// How long a swap waits for the old generation's requests to end before it retires what only
/// they could use.
const SETTLE_WAIT: Duration = Duration::from_secs(15);
/// How long the child may keep a grant that was presented for one request.
const GRANT_WINDOW: rtk_types::DurationMs = rtk_types::DurationMs::from_secs(60);

/// What survives a restart of one instance: the generation it must exceed, the module it was
/// running, the state it committed, the destinations it declared (so a crash cannot leave a
/// plaintext recipient declared that no longer exists), and the requests that began an external
/// effect that is not known to be finished (so neither a restart nor a later swap loses them).
#[derive(Clone, Default, Serialize, Deserialize)]
struct State {
    generation: Generation,
    // An automatic daemon restart can finish already journaled host work.
    // Removals and swaps retire that permission.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    continuations_from: Option<Generation>,
    module_hash: Option<[u8; 32]>,
    checkpoint: Option<InstanceCheckpoint>,
    declared: Vec<Destination>,
    outstanding: Vec<Outstanding>,
}
/// A request that began an external effect under `generation`. It is recorded before the
/// effect is attempted, so the effect cannot outlive the memory of it.
#[derive(Clone, Copy, Serialize, Deserialize)]
struct Outstanding {
    generation: Generation,
    request: RequestId,
}
/// An instance starts no effect while this many of its earlier ones are unfinished, as it holds
/// no more grants than `MAX_GRANTS` for one invocation: an operator has that many to reconcile.
const MAX_OUTSTANDING: usize = 64;

fn domain(error: impl HasOutcome) -> Error {
    Error::refused(error.outcome(), "extension")
}

/// What `ext.install` reports.
pub struct Installation {
    pub instance: RegistrationId,
    pub namespace: String,
    pub declaration: Declaration,
}

/// A running, installed instance: which incarnation of its child holds which generation.
#[derive(Clone)]
struct Live {
    pid: u32,
    incarnation: u32,
    package: PinnedPackage,
    declaration: Declaration,
}
struct Instance {
    id: RegistrationId,
    space: SpaceId,
    supervisor: tokio::sync::Mutex<Option<Supervisor>>,
    role: RoleHandle,
    /// Serializes install, swap and shutdown; an invocation never takes it.
    lifecycle: Arc<tokio::sync::Mutex<()>>,
    live: Mutex<Option<Live>>,
    running: Mutex<Running>,
}
/// Requests running now, so a swap can wait for them and name the effects they started, and
/// whether a swap has begun and no new request may start (§16.5 step 2).
#[derive(Default)]
struct Running {
    quiescing: bool,
    requests: std::collections::BTreeSet<RequestId>,
    /// Cancels the host calls of this generation's requests that outlive a swap's drain.
    cancel: tokio_util::sync::CancellationToken,
}
/// A running request, and the cancellation of the generation it was admitted under.
struct Active<'a>(&'a Instance, RequestId, tokio_util::sync::CancellationToken);
/// Lets new requests start again when a swap ends, however it ends.
struct Resume<'a>(&'a Instance);
impl Drop for Resume<'_> {
    fn drop(&mut self) {
        let mut running = self.0.running.lock().unwrap_or_else(|e| e.into_inner());
        running.quiescing = false;
        // Requests admitted from now on are not the ones this swap may have cancelled.
        running.cancel = tokio_util::sync::CancellationToken::new();
    }
}
impl Instance {
    /// Admit a request unless a swap is quiescing this instance. The check and the insertion
    /// are one step, so a request is either waited for by the swap or refused.
    fn admit(&self, request: RequestId) -> Result<Active<'_>> {
        let mut running = self.running.lock().unwrap_or_else(|e| e.into_inner());
        if running.quiescing {
            return Err(Error::refused(
                Outcome::Overloaded,
                "extension is being swapped",
            ));
        }
        running.requests.insert(request);
        Ok(Active(self, request, running.cancel.clone()))
    }
}
impl Drop for Active<'_> {
    fn drop(&mut self) {
        self.0
            .running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .requests
            .remove(&self.1);
    }
}
impl Instance {
    async fn exchange(&self, command: Command) -> Result<Response> {
        let frame = encode_command(&command).map_err(domain)?;
        let reply = self.role.call(frame.to_vec()).await?;
        decode_response(&reply).map_err(domain)
    }
    async fn unit(&self, command: Command) -> Result<()> {
        match self.exchange(command).await? {
            Response::Ok => Ok(()),
            Response::Refused(error) => Err(domain(error)),
            _ => Err(Error::malformed("extension control reply")),
        }
    }
    /// The instance as it is installed in the child that is running now, or `None` when that
    /// child has been replaced since: a replaced child holds no installation at all.
    fn running(&self) -> Option<Live> {
        let live = self
            .live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()?;
        matches!(
            self.role.state(),
            RoleState::Running { pid, incarnation, .. }
                if pid == live.pid && incarnation == live.incarnation
        )
        .then_some(live)
    }
}

/// The extensions an operator provisioned for one endpoint, and their running instances.
pub struct Extensions {
    catalog: Arc<Catalog>,
    executable: PathBuf,
    state_dir: PathBuf,
    clock: Arc<dyn rtk_env::Clock>,
    pub(super) network: rtk_net::Network,
    instances: tokio::sync::Mutex<BTreeMap<(SpaceId, String), Arc<Instance>>>,
    /// Whether stale declarations from a previous process were retired.
    recovered: tokio::sync::Mutex<bool>,
    /// Held while one instance's durable record is read, changed and written, so concurrent
    /// invocations and lifecycle steps never overwrite one another's fields.
    records: tokio::sync::Mutex<()>,
    /// Held while this device's declaration for a space is read, changed and published, so
    /// lifecycle steps of different instances never overwrite one another's publication.
    declaring: tokio::sync::Mutex<()>,
}

/// Why a request or a grant starts nothing now, in words where waiting or asking again helps
/// (§14.9, §16.4).
fn unverified(error: &rtk_sdk::SdkError, what: &str) -> Error {
    let outcome = error.outcome();
    let reason = match outcome {
        Outcome::PolicyInputStale => format!(
            "a constraint on this {what} may not have reached this device, or its view of what was revoked is too old. Nothing was run. Try again once the device has caught up"
        ),
        Outcome::EpochStale => format!(
            "this {what} was made before something this device missed for good, so nobody can tell it whether the {what} was restricted since. Nothing was run. Make the {what} again"
        ),
        Outcome::Malformed => format!(
            "the arguments of this {what} do not match the schema the extension declares. Nothing was run"
        ),
        _ => {
            return Error::refused(
                outcome,
                if what == "grant" {
                    "extension grant authority"
                } else {
                    "extension request authority"
                },
            );
        }
    };
    Error::Explained { outcome, reason }
}

impl Extensions {
    pub(crate) fn new(
        catalog: Arc<Catalog>,
        executable: PathBuf,
        state_dir: PathBuf,
    ) -> Result<Self> {
        let clock: Arc<dyn rtk_env::Clock> = Arc::new(rtk_env::SystemClock);
        Ok(Self {
            network: catalog.network(clock.clone())?,
            catalog,
            executable,
            state_dir,
            clock,
            instances: Default::default(),
            recovered: Default::default(),
            records: Default::default(),
            declaring: Default::default(),
        })
    }

    pub(crate) fn runtime(&self) -> rtk_wasm::Runtime {
        self.catalog.provision().runtime
    }

    pub(crate) fn conferrable_rights(&self) -> std::collections::BTreeSet<Right> {
        self.catalog.conferrable_rights()
    }

    fn instance_id(device: DeviceId, space: SpaceId, namespace: &str) -> Result<RegistrationId> {
        let digest = rtk_proto::tagged_digest(
            "ratatoskr.extension.instance/1",
            &(device, space, namespace),
        )
        .map_err(domain)?;
        let mut id = [0; 16];
        id.copy_from_slice(&digest[..16]);
        Ok(RegistrationId::from_bytes(id))
    }

    async fn state(endpoint: &Endpoint, space: SpaceId, id: RegistrationId) -> Result<State> {
        match endpoint.extension_record(space, id).await.map_err(domain)? {
            None => Ok(State::default()),
            Some(bytes) => rtk_codec::from_slice::<State>(&bytes)
                .map_err(|_| Error::malformed("extension instance record")),
        }
    }
    async fn store(
        endpoint: &Endpoint,
        space: SpaceId,
        id: RegistrationId,
        state: &State,
    ) -> Result<()> {
        let bytes = Zeroizing::new(
            rtk_codec::to_vec(state).map_err(|_| Error::malformed("extension instance record"))?,
        );
        endpoint
            .store_extension_record(space, id, bytes)
            .await
            .map_err(domain)
    }
    /// Change one instance's durable record, one writer at a time.
    async fn update<T>(
        &self,
        endpoint: &Endpoint,
        space: SpaceId,
        id: RegistrationId,
        change: impl FnOnce(&mut State) -> T,
    ) -> Result<T> {
        let _records = self.records.lock().await;
        let mut state = Self::state(endpoint, space, id).await?;
        let changed = change(&mut state);
        Self::store(endpoint, space, id, &state).await?;
        Ok(changed)
    }

    /// Retire the declarations an earlier process left behind, one record at a time: a record
    /// that cannot be retired now stays recorded for the next attempt and does not stop the pass.
    async fn recover(&self, endpoint: &Endpoint, client: &BrokerClient) {
        let mut recovered = self.recovered.lock().await;
        if *recovered {
            return;
        }
        let Ok(instances) = endpoint.extension_instances().await else {
            return;
        };
        // An instance this process already holds owns its record, including what it declared.
        let owned: std::collections::BTreeSet<RegistrationId> = self
            .instances
            .lock()
            .await
            .values()
            .map(|instance| instance.id)
            .collect();
        let mut clean = true;
        for (space, id) in instances.into_iter().filter(|(_, id)| !owned.contains(id)) {
            if let Err(error) = self.settle(endpoint, client, space, id, &[]).await {
                clean = false;
                rtk_env::log::failure(rtk_env::log::Step::Extension, &error.outcome());
            }
        }
        *recovered = clean;
    }

    /// Declare `added` for the instance before anything that needs it can run, and retire
    /// nothing: what it declared stays declared. The record comes first, so a failure between
    /// the record and the publication leaves a record that a later start retires and not a
    /// declaration nobody owns.
    async fn declare_added(
        &self,
        endpoint: &Endpoint,
        client: &BrokerClient,
        instance: &Instance,
        added: &[Destination],
        keeps_state: bool,
    ) -> Result<()> {
        let _declaring = self.declaring.lock().await;
        self.update(endpoint, instance.space, instance.id, |state| {
            state.declared = merged(&state.declared, added)
        })
        .await?;
        declare(
            endpoint,
            client,
            instance.space,
            &[],
            added,
            // State is where a module keeps the plaintext that it receives.
            added
                .iter()
                .find(|d| keeps_state && d.kind == DestinationKind::PlaintextExtension)
                .map(|d| d.id),
        )
        .await
    }

    /// What the other instances of this endpoint in `space` declare, from their records. A
    /// destination is one entry of the member's declaration whoever needs it, so it may be
    /// retired only when none of them does.
    async fn declared_by_others(
        endpoint: &Endpoint,
        space: SpaceId,
        except: RegistrationId,
    ) -> Result<Vec<Destination>> {
        let mut all = Vec::new();
        for (other_space, id) in endpoint.extension_instances().await.map_err(domain)? {
            if other_space == space && id != except {
                all = merged(&all, &Self::state(endpoint, space, id).await?.declared);
            }
        }
        Ok(all)
    }

    /// Settle the instance on exactly `keep`: retire what it declared beyond that, except what
    /// another instance still declares.
    async fn settle(
        &self,
        endpoint: &Endpoint,
        client: &BrokerClient,
        space: SpaceId,
        id: RegistrationId,
        keep: &[Destination],
    ) -> Result<()> {
        let _declaring = self.declaring.lock().await;
        self.settle_declared(endpoint, client, space, id, keep)
            .await
    }

    /// [`Self::settle`] under the `declaring` lock the caller holds.
    async fn settle_declared(
        &self,
        endpoint: &Endpoint,
        client: &BrokerClient,
        space: SpaceId,
        id: RegistrationId,
        keep: &[Destination],
    ) -> Result<()> {
        let held = Self::state(endpoint, space, id).await?.declared;
        let others = Self::declared_by_others(endpoint, space, id).await?;
        let retire: Vec<Destination> = held
            .into_iter()
            .filter(|destination| {
                !keep.iter().any(|kept| kept.id == destination.id)
                    && !others.iter().any(|other| other.id == destination.id)
            })
            .collect();
        if !retire.is_empty() {
            declare(endpoint, client, space, &retire, &[], None).await?;
        }
        self.update(endpoint, space, id, |state| state.declared = keep.to_vec())
            .await
    }

    /// [`Self::settle`] for a caller that has already decided its outcome: a failure leaves the
    /// declaration at the superset it is, to be retired by the next lifecycle step.
    async fn retire_quietly(
        &self,
        endpoint: &Endpoint,
        client: &BrokerClient,
        instance: &Instance,
        keep: &[Destination],
    ) {
        if let Err(error) = self
            .settle(endpoint, client, instance.space, instance.id, keep)
            .await
        {
            rtk_env::log::failure(rtk_env::log::Step::Extension, &error.outcome());
        }
    }

    /// Wait for the requests running under the generation being replaced to end.
    async fn wait_idle(&self, instance: &Instance) -> bool {
        let until = tokio::time::Instant::now() + SETTLE_WAIT;
        while tokio::time::Instant::now() < until {
            if instance
                .running
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .requests
                .is_empty()
            {
                return true;
            }
            tokio::time::sleep(POLL).await;
        }
        false
    }

    /// Install the namespace's initial module in `space`, or report the running installation.
    /// The module is declared as a plaintext recipient, with its egress endpoints, before it is
    /// told it is declared; installation itself confers no capability (PRD §16.4).
    pub async fn install(
        &self,
        endpoint: &Endpoint,
        client: &BrokerClient,
        principal: PrincipalId,
        space: SpaceId,
        namespace: &str,
    ) -> Result<Installation> {
        // Where the sandbox cannot be built, or the operator chose a runtime this build lacks,
        // the refusal is `capability-absent`, never a weaker place to run (§16.6, §16.7).
        if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            return Err(Error::absent("extension process isolation"));
        }
        self.runtime()
            .host()
            .map_err(|error| Error::refused(error.outcome(), "extension runtime"))?;
        require_install_right(endpoint, space, principal).await?;
        self.recover(endpoint, client).await;
        let instance = self.instance(endpoint.device(), space, namespace).await?;
        let _lifecycle = instance.lifecycle.lock().await;
        let held = self.instances.lock().await;
        if !held
            .get(&(space, namespace.to_owned()))
            .is_some_and(|kept| Arc::ptr_eq(kept, &instance))
        {
            return Err(Error::refused(
                Outcome::CasConflict,
                "the extension was removed meanwhile; install it again",
            ));
        }
        drop(held);
        if let Some(live) = instance.running() {
            return Ok(Installation {
                instance: instance.id,
                namespace: namespace.to_owned(),
                declaration: live.declaration,
            });
        }
        self.start_instance(endpoint, client, namespace, &instance)
            .await
    }

    async fn start_instance(
        &self,
        endpoint: &Endpoint,
        client: &BrokerClient,
        namespace: &str,
        instance: &Instance,
    ) -> Result<Installation> {
        instance.role.clone().start().await?;
        let result = self
            .install_locked(endpoint, client, namespace, instance)
            .await;
        if result.is_err() {
            // A child that took part in a failed installation is never reused: the next
            // attempt starts a fresh process under a fresh generation.
            let _ = instance.role.clone().stop().await;
        }
        result
    }

    async fn install_locked(
        &self,
        endpoint: &Endpoint,
        client: &BrokerClient,
        namespace: &str,
        instance: &Instance,
    ) -> Result<Installation> {
        let space = instance.space;
        // The generation is durable before anything is installed under it, so a grant made
        // for an earlier incarnation can never match this one (PRD §16.4).
        let (generation, module_hash, checkpoint) = self
            .update(endpoint, space, instance.id, |state| {
                state.generation.next().map(|next| {
                    if state.module_hash.is_some() {
                        state.continuations_from.get_or_insert(state.generation);
                    } else {
                        state.continuations_from = Some(next);
                    }
                    state.generation = next;
                    (next, state.module_hash, state.checkpoint.clone())
                })
            })
            .await?
            .ok_or_else(|| Error::refused(Outcome::Fenced, "extension generation"))?;
        let pinned = match module_hash {
            Some(hash) => self.catalog.by_hash(namespace, &hash),
            None => self.catalog.initial(namespace),
        }
        .ok_or_else(|| Error::refused(Outcome::NotFound, "extension module"))?
        .clone();
        let RoleState::Running {
            pid, incarnation, ..
        } = instance.role.clone().wait_running().await?
        else {
            return Err(Error::refused(
                Outcome::TargetUnavailable,
                "extension process",
            ));
        };
        let declaration = match instance
            .exchange(Command::Install {
                runtime: Some(self.runtime()),
                instance: instance.id,
                package: pinned.package.clone(),
                pin: pinned.pin,
                budgets: self.catalog.provision().budgets,
                generation,
            })
            .await?
        {
            Response::Installed(declaration) => declaration,
            Response::Refused(error) => return Err(domain(error)),
            _ => return Err(Error::malformed("extension install reply")),
        };
        if let Some(checkpoint) = checkpoint {
            instance
                .unit(Command::RestoreCheckpoint(checkpoint))
                .await?;
        }
        let added = destinations(space, &pinned.package, &declaration)?;
        self.update(endpoint, space, instance.id, |state| {
            state.module_hash = Some(pinned.pin)
        })
        .await?;
        self.declare_added(
            endpoint,
            client,
            instance,
            &added,
            pinned.package.manifest.state.is_some(),
        )
        .await?;
        // What an earlier incarnation declared and this module does not is retired now.
        self.settle(endpoint, client, space, instance.id, &added)
            .await?;
        instance.unit(Command::Declare(declaration.clone())).await?;
        *instance.live.lock().unwrap_or_else(|e| e.into_inner()) = Some(Live {
            pid,
            incarnation,
            package: pinned,
            declaration: declaration.clone(),
        });
        Ok(Installation {
            instance: instance.id,
            namespace: namespace.to_owned(),
            declaration,
        })
    }

    async fn instance(
        &self,
        device: DeviceId,
        space: SpaceId,
        namespace: &str,
    ) -> Result<Arc<Instance>> {
        if self.catalog.initial(namespace).is_none() {
            return Err(Error::refused(Outcome::NotFound, "extension namespace"));
        }
        let mut instances = self.instances.lock().await;
        if let Some(instance) = instances.get(&(space, namespace.to_owned())) {
            return Ok(instance.clone());
        }
        if instances.len() >= 32 {
            return Err(Error::refused(Outcome::Overloaded, "extension instances"));
        }
        let supervisor = Supervisor::start_in(
            SupervisorPlan {
                executable: self.executable.clone(),
                children: vec![ChildSpec {
                    role: ProcessRole::ExtHost,
                    required: true,
                }],
            },
            RestartPolicy {
                start_timeout: Duration::from_secs(15),
                call_timeout: Duration::from_secs(30),
                ..Default::default()
            },
            self.clock.clone(),
            self.state_dir.clone(),
        )?;
        let instance = Arc::new(Instance {
            id: Self::instance_id(device, space, namespace)?,
            space,
            role: supervisor.role(ProcessRole::ExtHost)?,
            supervisor: tokio::sync::Mutex::new(Some(supervisor)),
            lifecycle: Default::default(),
            live: Default::default(),
            running: Default::default(),
        });
        instances.insert((space, namespace.to_owned()), instance.clone());
        Ok(instance)
    }
}

/// A grant request that verified now, as the child will be told of it.
struct Granted {
    source: RequestId,
    authority: GrantAuthority,
    grant: Grant,
}

/// What `ext.swap` is asked to do.
pub struct SwapPlan {
    pub space: SpaceId,
    pub namespace: String,
    /// The pinned module to run next.
    pub module_hash: [u8; 32],
    /// The grant requests that authorize the next generation.
    pub grants: Vec<RequestId>,
}

/// What `ext.swap` returns: the generation now running and every external attempt of the old
/// generation that is not known to be finished.
pub struct Swapped {
    pub old_generation: Generation,
    pub generation: Generation,
    /// Why the swap rolled back, if it did.
    pub cause: Option<Outcome>,
    pub effects: Vec<rtk_proto::AttemptRecord>,
}

/// What `ext.invoke` returns: the guest's value and tagged output, and the result message that
/// closed the request. No guest's result where its call took effect and the answer is not available.
pub struct Invocation {
    pub result: Option<InvocationResult>,
    pub completion: Option<MessageRef>,
}

impl Extensions {
    async fn running(&self, space: SpaceId, namespace: &str) -> Result<(Arc<Instance>, Live)> {
        let instance = self
            .instances
            .lock()
            .await
            .get(&(space, namespace.to_owned()))
            .cloned()
            .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "extension not installed"))?;
        let live = instance.running().ok_or_else(|| {
            Error::refused(Outcome::TargetUnavailable, "extension process was replaced")
        })?;
        Ok((instance, live))
    }

    /// Verify each named `ext:grant:<capability>` request now and turn it into the child's
    /// grant. Every grant is bound to this instance, its current generation, this space, the
    /// request's own sender and operation; a one-invocation grant is spent here, durably.
    #[allow(clippy::too_many_arguments)]
    async fn grants(
        endpoint: &Endpoint,
        instance: &Instance,
        live: &Live,
        requester: PrincipalId,
        operation: Option<&rtk_types::ExtensionKind>,
        invocation: Option<RequestId>,
        sources: &[RequestId],
        generation: Generation,
    ) -> Result<Vec<Granted>> {
        let mut seen = std::collections::BTreeSet::new();
        if sources.len() > MAX_GRANTS || !sources.iter().all(|source| seen.insert(*source)) {
            return Err(Error::malformed("extension grants"));
        }
        let mut grants = Vec::new();
        let mut spent = Vec::new();
        for source in sources {
            let held = endpoint
                .verified_grant(
                    instance.space,
                    *source,
                    operation.map(|operation| (operation.to_string(), Vec::new())),
                )
                .await
                .map_err(|error| unverified(&error, "grant"))?;
            let grant: Grant = rtk_codec::from_slice(&held.arguments)
                .map_err(|_| Error::malformed("extension grant"))?;
            let manifest = &live.package.package.manifest;
            if held.operation != format!("ext:grant:{}", grant_name(&grant.capability))
                || grant.instance != instance.id
                || grant.generation != generation
                || grant.space != instance.space
                || grant.principal != requester
                || operation.is_some_and(|operation| &grant.operation != operation)
                || grant
                    .invocation
                    .is_some_and(|bound| Some(bound) != invocation)
                || !manifest.capabilities.contains(&grant.capability)
                || manifest.operation(&grant.operation).is_err()
                || endpoint.now() >= grant.expires_at
            {
                return Err(Error::denied("extension grant scope"));
            }
            if let Capability::Network { origin } = &grant.capability {
                let canonical = rtk_net::Origin::parse(origin)
                    .map(|parsed| parsed.as_str() == origin && origin.starts_with("https://"))
                    .unwrap_or(false);
                if !canonical {
                    return Err(Error::denied("extension network origin"));
                }
            }
            // Nobody else lends out what this device's principal holds (§7.11, §16.1).
            if matches!(grant.capability, Capability::SecretUse { .. })
                && held.requester
                    != endpoint
                        .identity()
                        .await
                        .map_err(domain)?
                        .certificate
                        .statement
                        .principal
            {
                return Err(Error::denied(
                    "the use of a secret is granted only by the principal whose device holds it",
                ));
            }
            if let Some(bound) = grant.invocation {
                spent.push((*source, bound));
            }
            grants.push(Granted {
                source: *source,
                authority: GrantAuthority {
                    space: grant.space,
                    principal: grant.principal,
                    operations: [grant.operation.clone()].into(),
                    capabilities: [grant.capability.clone()].into(),
                    expires_at: grant.expires_at,
                },
                grant,
            });
        }
        // Only a complete, verified set spends anything.
        for (source, bound) in spent {
            endpoint
                .consume_extension_grant(instance.space, source, bound)
                .await
                .map_err(|error| Error::refused(error.outcome(), "extension grant spent"))?;
        }
        Ok(grants)
    }

    /// Execute the held request for an extension operation (PRD §16.2–16.4). The request's
    /// own authority is the only authority the guest has, plus the grants named here.
    pub async fn invoke(
        &self,
        context: &Arc<crate::ops::DispatchContext>,
        endpoint: &Endpoint,
        client: &BrokerClient,
        space: SpaceId,
        request: RequestId,
        sources: Vec<RequestId>,
    ) -> Result<Invocation> {
        self.recover(endpoint, client).await;
        let held = endpoint
            .verified_request(space, request)
            .await
            .map_err(|error| unverified(&error, "request"))?;
        let operation: rtk_types::ExtensionKind = held
            .operation
            .parse()
            .map_err(|_| Error::refused(Outcome::NotFound, "extension operation"))?;
        let (instance, live) = self.running(space, operation.namespace()).await?;
        let descriptor = live
            .package
            .package
            .manifest
            .operation(&operation)
            .map_err(domain)?
            .clone();
        // The registry the request was authorized under must be the module's own definition.
        if held.effect_class != descriptor.effective_class()
            || held.e3_stance != descriptor.effective_stance()
        {
            return Err(Error::denied("extension operation definition"));
        }
        let grants = Self::grants(
            endpoint,
            &instance,
            &live,
            held.requester,
            Some(&operation),
            Some(request),
            &sources,
            live.declaration.generation,
        )
        .await?;
        let origin = rtk_proto::ExtensionOrigin {
            operation: operation.clone(),
            module: Some((live.declaration.module_hash, live.declaration.generation)),
        };
        let runner = EffectRunner::for_extension(endpoint.clone(), origin.clone());
        let current = endpoint
            .request_snapshot(space, request)
            .await
            .map_err(domain)?
            .ok_or_else(|| Error::refused(Outcome::NotAdmitted, "extension request"))?;
        // A request that is invoked again, to finish an effect left open, may find its own claim
        // lapsed: nothing could be recorded under that one.
        let lapsed = current
            .claim_expires_at
            .is_none_or(|until| until <= endpoint.now());
        if lapsed
            || current
                .claim
                .is_none_or(|claim| claim.0 != endpoint.device())
        {
            let generation = current
                .claim
                .map_or(Some(Generation(1)), |claim| claim.1.next())
                .ok_or_else(|| Error::refused(Outcome::Fenced, "extension claim generation"))?;
            runner
                .claim(client, space, request, generation)
                .await
                .map_err(|error| Error::refused(error.outcome(), "extension claim"))?;
        }
        // The commit point: from here the request's approvals are spent.
        endpoint
            .authorize_tool(
                held.message,
                held.operation.clone(),
                held.arguments.to_vec(),
            )
            .await
            .map_err(|error| Error::refused(error.outcome(), "extension request authority"))?;
        // The child learns each grant as spent on this one request and for a short window, so
        // nothing a request presented can authorize another, and a grant revoked afterwards is
        // never found alive. Other requests keep running: nothing is revoked here.
        let until = endpoint.now().saturating_add(GRANT_WINDOW);
        let admitted = Admitted {
            origin: origin.clone(),
            instance: instance.id,
            generation: live.declaration.generation,
            scope: InvocationScope {
                space,
                principal: held.requester,
                request,
                operation: operation.clone(),
            },
            message: held.message,
            operation: descriptor,
            grants: grants
                .iter()
                .map(|granted| AdmittedGrant {
                    source: granted.source,
                    capability: granted.grant.capability.clone(),
                    expires_at: granted.grant.expires_at.min(until),
                })
                .collect(),
        };
        let active = instance.admit(request)?;
        for mut granted in grants {
            granted.grant.invocation = Some(request);
            granted.grant.expires_at = granted.grant.expires_at.min(until);
            granted.authority.expires_at = granted.authority.expires_at.min(until);
            instance
                .unit(Command::Grant {
                    authority: granted.authority,
                    grant: granted.grant,
                })
                .await?;
        }
        let input = if live
            .package
            .package
            .manifest
            .capabilities
            .contains(&Capability::Plaintext)
        {
            InvocationInput::Endpoint {
                header: None,
                plaintext: Zeroizing::new(held.arguments.to_vec()),
            }
        } else {
            InvocationInput::Empty
        };
        match instance
            .exchange(Command::Invoke {
                scope: admitted.scope.clone(),
                input,
            })
            .await?
        {
            Response::Started(id) if id == request => {}
            Response::Refused(error) => return Err(domain(error)),
            _ => return Err(Error::malformed("extension invoke reply")),
        }
        let mut performed = false;
        // The same claim backs either host call. A local credential operation has no external attempt.
        let mut used = false;
        // The invocation's wall clock covers the time it is blocked in a host call (§16.3). The
        // child enforces it on the guest; this is the same bound on the work done for the guest
        // here, which would otherwise outlive the invocation by as long as the remote end takes.
        let deadline = tokio::time::Instant::now()
            + Duration::from_millis(
                self.catalog
                    .provision()
                    .budgets
                    .invocation
                    .wall_clock
                    .as_millis(),
            );
        let collecting = async {
            loop {
                match instance.exchange(Command::Collect { request }).await? {
                    Response::Pending(id) if id == request => tokio::time::sleep(POLL).await,
                    Response::Effect { request: id, call } if id == request => {
                        let answer = if used || std::mem::replace(&mut performed, true) {
                            EffectAnswer::Refused(Outcome::PolicyDenied)
                        } else if let Err(error) = self
                            .begin_effect(endpoint, &instance, admitted.generation, request)
                            .await
                        {
                            // Nothing is attempted that the record of it could not be kept for.
                            EffectAnswer::Refused(error.outcome())
                        } else {
                            // An effect cut off here stays in the journal as it stood: the
                            // attempt is acknowledged before the first byte, and its outcome is
                            // unknown until it is reconciled.
                            tokio::select! {
                                biased;
                                _ = tokio::time::sleep_until(deadline) => {
                                    EffectAnswer::Refused(Outcome::ExtensionBudgetExceeded {
                                        axis: rtk_types::MeterAxis::WallClock,
                                    })
                                }
                                // A swap whose drain this request outlived cancels its
                                // outstanding host call (§16.5 step 2).
                                _ = active.2.cancelled() => EffectAnswer::Refused(Outcome::TimedOut),
                                answer = perform(
                                    endpoint,
                                    client,
                                    &self.network,
                                    &admitted,
                                    call,
                                ) => answer,
                            }
                        };
                        instance.unit(Command::Effect { request, answer }).await?;
                    }
                    Response::SecretUse { request: id, call } if id == request => {
                        let answer = if performed || std::mem::replace(&mut used, true) {
                            EffectAnswer::Refused(Outcome::PolicyDenied)
                        } else if let Err(error) = self
                            .begin_effect(endpoint, &instance, admitted.generation, request)
                            .await
                        {
                            EffectAnswer::Refused(error.outcome())
                        } else {
                            tokio::select! {
                                biased;
                                _ = tokio::time::sleep_until(deadline) => {
                                    EffectAnswer::Refused(Outcome::ExtensionBudgetExceeded {
                                        axis: rtk_types::MeterAxis::WallClock,
                                    })
                                }
                                _ = active.2.cancelled() => EffectAnswer::Refused(Outcome::TimedOut),
                                answer = super::effect::use_secret(
                                    context,
                                    endpoint,
                                    &admitted,
                                    call,
                                ) => answer,
                            }
                        };
                        instance.unit(Command::Effect { request, answer }).await?;
                    }
                    Response::Completed(result) => return Ok(result),
                    Response::Refused(error) => return Err(domain(error)),
                    _ => return Err(Error::malformed("extension collect reply")),
                }
            }
        };
        // The child enforces the wall-clock budget. This bound covers a child that does not: it
        // is killed, which is the hard backstop for a host that cannot be cancelled (§16.3, §16.6).
        let patience = std::time::Duration::from_millis(
            self.catalog
                .provision()
                .budgets
                .invocation
                .wall_clock
                .as_millis(),
        ) + std::time::Duration::from_secs(40);
        let finished = tokio::time::timeout(patience, collecting).await;
        if finished.is_err() {
            let _ = instance.role.clone().stop().await;
        }
        // However the invocation ended, the record of its effect is brought up to date: it
        // stays while the journal does not show the effect finished, so a refusal or a lost
        // process does not lose it.
        if performed || used {
            self.settle_effect(endpoint, &instance, request).await;
            if used {
                performed = runner
                    .journaled_attempt(space, request)
                    .await
                    .map_err(domain)?
                    .is_some();
            }
            // A private projection is absent from the posted result even when the guest got it.
            if (!used || !matches!(&finished, Ok(Ok(_))))
                && let Some(completion) = endpoint
                    .result_without_answer(space, request)
                    .await
                    .map_err(domain)?
            {
                self.checkpoint(endpoint, &instance).await?;
                return Ok(Invocation {
                    result: None,
                    completion: Some(completion),
                });
            }
        }
        let result = match finished {
            Ok(result) => result?,
            Err(_) => return Err(Error::refused(Outcome::TimedOut, "extension invocation")),
        };
        // Exported logs are a declared destination; nothing else reaches tracing (§16.2d). What
        // the process says about its logs decides nothing: the module this endpoint verified must
        // declare the destination and the invocation must hold an unexpired log grant.
        let logs = if admitted.holds(&Capability::Log, endpoint.now()) {
            result.logs_for_export(
                &live.package.package.manifest,
                "tracing",
                self.catalog.provision().budgets.invocation.output,
            )
        } else {
            Err(rtk_wasm::Error::Refused(Outcome::PolicyDenied))
        };
        if let Ok(logs) = logs {
            for log in logs {
                rtk_env::log::note!(
                    Debug,
                    rtk_env::log::Step::Extension,
                    "extension emitted a diagnostic",
                    development_detail = log.to_string()
                );
            }
        }
        // Like the logs above: what the process hands over counts only under a grant this
        // endpoint admitted.
        if admitted.holds(&Capability::Output, endpoint.now())
            && live
                .package
                .package
                .manifest
                .output_destinations
                .contains(super::defects::DESTINATION)
        {
            for sent in
                super::defects::dispatch(endpoint, &origin, space, held.thread, request, &result)
                    .await?
            {
                client
                    .wait_accepted(sent, BROKER_WAIT)
                    .await
                    .map_err(domain)?;
            }
        }
        // What the module emitted under one of its kinds is a message of that kind (§6.1).
        if admitted.holds(&Capability::Output, endpoint.now()) {
            self.send_kinds(endpoint, client, &live, &origin, &held, request, &result)
                .await?;
        }
        if !performed {
            let body = rtk_codec::to_vec(&(result.value, &result.output))
                .map_err(|_| Error::malformed("extension output"))?;
            let outbox = endpoint
                .send_extension_result(space, held.thread, request, origin, body)
                .await
                .map_err(domain)?;
            client
                .wait_accepted(outbox, BROKER_WAIT)
                .await
                .map_err(domain)?;
        }
        let completion = endpoint
            .request_snapshot(space, request)
            .await
            .map_err(domain)?
            .and_then(|snapshot| snapshot.result)
            .map(|(_, message)| message);
        // What the guest committed survives a restart of the extension process.
        let kept = self.checkpoint(endpoint, &instance).await;
        if performed && completion.is_none() {
            // The attempt is journaled and its outcome is not known: the reconciler owns it.
            return Err(Error::refused(
                Outcome::OutcomeUnknown { reason: None },
                "extension external effect",
            ));
        }
        kept?;
        Ok(Invocation {
            result: Some(result),
            completion,
        })
    }

    /// Send each output that names a kind the verified manifest declares as a message of that kind.
    /// Each is queued once for its place in the request's output, so a repeated invocation sends
    /// none twice.
    #[allow(clippy::too_many_arguments)]
    async fn send_kinds(
        &self,
        endpoint: &Endpoint,
        client: &BrokerClient,
        live: &Live,
        origin: &rtk_proto::ExtensionOrigin,
        held: &rtk_sdk::VerifiedRequest,
        request: RequestId,
        result: &InvocationResult,
    ) -> Result<()> {
        let space = held.message.space;
        for (index, output) in result.output.iter().enumerate() {
            let Some(kind) = &output.kind else { continue };
            // The process names the kind; only the manifest this endpoint verified declares it.
            if !live.package.package.manifest.kinds.contains(kind) {
                return Err(Error::denied("extension message kind"));
            }
            let intent =
                rtk_proto::tagged_digest("ratatoskr.extension.message/1", &(request, index as u64))
                    .map_err(domain)?;
            let mut key = [0; 16];
            key.copy_from_slice(&intent[..16]);
            let sent = endpoint
                .send_extension_message(
                    space,
                    held.thread,
                    request,
                    origin.clone(),
                    kind.clone(),
                    output.bytes.to_vec(),
                    RequestId::from_bytes(key),
                    intent,
                )
                .await
                .map_err(domain)?;
            client
                .wait_accepted(sent, BROKER_WAIT)
                .await
                .map_err(domain)?;
            rtk_env::log::note!(
                Info,
                rtk_env::log::Step::Extension,
                "extension message sent",
                space = space,
                request = request,
                instance = live.declaration.instance,
                output = index
            );
        }
        Ok(())
    }

    /// Replace the running module of `namespace` with another provisioned one (PRD §16.5):
    /// validate, quiesce, revoke, migrate, then activate under a new generation, or roll back to
    /// the old module and its pre-migration state under a fresh one. `sources` are the grant
    /// requests that authorize the next generation, including any capability the new module adds.
    pub async fn swap(
        &self,
        endpoint: &Endpoint,
        client: &BrokerClient,
        principal: PrincipalId,
        plan: SwapPlan,
    ) -> Result<Swapped> {
        let SwapPlan {
            space,
            namespace,
            module_hash,
            grants: sources,
        } = plan;
        let namespace = namespace.as_str();
        require_install_right(endpoint, space, principal).await?;
        let (instance, _) = self.running(space, namespace).await?;
        let _lifecycle = instance.lifecycle.lock().await;
        // A removal or another swap may have gone first.
        let live = instance.running().ok_or_else(|| {
            Error::refused(Outcome::TargetUnavailable, "extension process was replaced")
        })?;
        // The pinned catalog is the only source of code; a hash it does not hold is not found.
        let candidate = self
            .catalog
            .by_hash(namespace, &module_hash)
            .ok_or_else(|| Error::refused(Outcome::NotFound, "extension module"))?
            .clone();
        if candidate.pin == live.package.pin {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "extension already running",
            ));
        }
        let old_generation = live.declaration.generation;
        let next = old_generation
            .next()
            .ok_or_else(|| Error::refused(Outcome::Fenced, "extension generation"))?;
        let rollback = next
            .next()
            .ok_or_else(|| Error::refused(Outcome::Fenced, "extension generation"))?;
        // Every grant is bound to the next generation, so none issued for the running one
        // carries over, and a capability the new module adds needs its own (§16.4).
        let granted = Self::grants(
            endpoint,
            &instance,
            &Live {
                package: candidate.clone(),
                ..live.clone()
            },
            principal,
            None,
            None,
            &sources,
            next,
        )
        .await?;
        // A capability the running module lacks is never implied by the update (§16.4): refuse
        // before anything is declared or stopped.
        let live_capabilities = &live.package.package.manifest.capabilities;
        for added in candidate
            .package
            .manifest
            .capabilities
            .difference(live_capabilities)
        {
            if !granted
                .iter()
                .any(|granted| &granted.grant.capability == added)
            {
                return Err(Error::denied("extension capability expansion"));
            }
        }
        let grants: Vec<(GrantAuthority, Grant)> = granted
            .into_iter()
            .map(|granted| (granted.authority, granted.grant))
            .collect();
        let declaration = Declaration::for_module(
            instance.id,
            next,
            &candidate.package.manifest,
            candidate.pin,
        );
        let old_destinations = destinations(space, &live.package.package, &live.declaration)?;
        let new_destinations = destinations(space, &candidate.package, &declaration)?;
        // The next generation can never reuse a number an earlier incarnation held, even if
        // this process dies mid-swap; the old module stays recorded until the swap is known.
        self.update(endpoint, space, instance.id, |state| {
            state.generation = state.generation.max(rollback)
        })
        .await?;
        // Declared before the new module can hold the capability that needs declaring, and kept
        // beside the old module's: the old generation is still running, and may still receive
        // plaintext and export logs, until the swap has activated and its requests have ended.
        self.declare_added(
            endpoint,
            client,
            &instance,
            &new_destinations,
            candidate.package.manifest.state.is_some(),
        )
        .await?;
        // Validated and declared. From here no new request may start under the generation being
        // replaced (§16.5 step 2); the guard lets them start again however this ends.
        let _resume = self.quiesce(&instance).await;
        let mut report = match instance
            .exchange(Command::Swap {
                package: candidate.package.clone(),
                pin: candidate.pin,
                grants,
                declaration: Some(declaration.clone()),
                // Whatever outlived the drain is cancelled promptly.
                quiesce: rtk_types::DurationMs::from_secs(1),
            })
            .await
        {
            Ok(Response::Swapped(report)) => report,
            Ok(Response::Refused(error)) => {
                // Nothing changed in the process: the old module is still the one running, so
                // the old declaration is what stands, and what only the candidate needed goes.
                self.retire_quietly(endpoint, client, &instance, &old_destinations)
                    .await;
                return Err(domain(error));
            }
            other => {
                // The process may or may not have swapped. It is never kept: its replacement
                // starts from the record, which still names the module that was running.
                let _ = instance.role.clone().stop().await;
                *instance.live.lock().unwrap_or_else(|e| e.into_inner()) = None;
                return Err(match other {
                    Err(error) => error,
                    Ok(_) => Error::malformed("extension swap reply"),
                });
            }
        };
        let finished = async {
            // Grants given to the swap prove the expansion was authorized; they do not stay live.
            // Each request presents its own, so the next generation starts with none.
            if matches!(report.status, SwapStatus::Activated) {
                for capability in candidate.package.manifest.capabilities.clone() {
                    instance.unit(Command::Revoke(capability)).await?;
                }
            }
            // The effects an earlier generation began stay in the attempt journal: the swap does
            // not revoke them, and the report names each one whose outcome is still unknown
            // (§16.5). They are read from the instance's record and the journal, so the loss of
            // the extension process does not lose them. What the process still keeps for an
            // effect the journal shows settled is released, not reported.
            report.effects =
                Self::release_settled(endpoint, &instance, std::mem::take(&mut report.effects))
                    .await?;
            for (generation, attempt) in self.outstanding_effects(endpoint, &instance).await? {
                if !report
                    .effects
                    .iter()
                    .any(|seen| seen.attempt.attempt_id == attempt.attempt_id)
                {
                    report.effects.push(rtk_wasm::EffectReport {
                        generation,
                        attempt,
                        status: OutcomeStatus::Unknown,
                        outcome: Some(Outcome::OutcomeUnknown { reason: None }),
                    });
                }
            }
            let activated = matches!(report.status, SwapStatus::Activated);
            let (package, destinations_now, module_hash_now) = if activated {
                (candidate.clone(), new_destinations.clone(), candidate.pin)
            } else {
                (live.package.clone(), old_destinations, live.package.pin)
            };
            let declaration_now = Declaration::for_module(
                instance.id,
                report.generation,
                &package.package.manifest,
                package.pin,
            );
            // The running module, its migrated state and its declarations become durable in one
            // record, so a restart never pairs a module with another module's state.
            if !activated {
                // The old module is back under a fresh generation with no grants; the child
                // takes its own declaration again, which the inventory already carries.
                instance
                    .unit(Command::Declare(declaration_now.clone()))
                    .await?;
            }
            let checkpoint = Self::settled_checkpoint(endpoint, &instance).await?;
            self.update(endpoint, space, instance.id, |state| {
                state.module_hash = Some(module_hash_now);
                state.continuations_from = Some(report.generation);
                state.checkpoint = Some(checkpoint);
            })
            .await?;
            // What only the generation that is gone could use is retired once its requests have
            // ended. If one does not end in time the union stays declared, which says more than
            // is needed and never less, and the next lifecycle step retires the excess.
            if self.wait_idle(&instance).await {
                self.retire_quietly(endpoint, client, &instance, &destinations_now)
                    .await;
            }
            *instance.live.lock().unwrap_or_else(|e| e.into_inner()) = Some(Live {
                package,
                declaration: declaration_now,
                ..live
            });
            Ok::<_, Error>(())
        }
        .await;
        if let Err(error) = finished {
            // The child runs a module this process could not settle: never keep it. The record
            // still names the module that was running, which is what the next start installs.
            let _ = instance.role.clone().stop().await;
            *instance.live.lock().unwrap_or_else(|e| e.into_inner()) = None;
            return Err(error);
        }
        Ok(Swapped {
            old_generation: report.old_generation,
            generation: report.generation,
            cause: match &report.status {
                SwapStatus::Activated => None,
                SwapStatus::RolledBack { cause } => Some(cause.outcome()),
            },
            effects: report
                .effects
                .into_iter()
                .map(|effect| effect.attempt)
                .collect(),
        })
    }

    /// Start no new request, let the running ones finish, then cancel what is left. An effect
    /// already journaled stays in the journal as it stood. Requests start again when the guard
    /// goes.
    async fn quiesce<'a>(&self, instance: &'a Instance) -> Resume<'a> {
        let running = || instance.running.lock().unwrap_or_else(|e| e.into_inner());
        running().quiescing = true;
        let resume = Resume(instance);
        let allowed = self
            .catalog
            .provision()
            .budgets
            .invocation
            .wall_clock
            .min(rtk_types::DurationMs::from_secs(10));
        // Let the requests that are running finish: they may be waiting on this process for an
        // effect, which the child cannot be told of while it is busy.
        let until =
            tokio::time::Instant::now() + std::time::Duration::from_millis(allowed.as_millis());
        while !running().requests.is_empty() && tokio::time::Instant::now() < until {
            tokio::time::sleep(POLL).await;
        }
        running().cancel.cancel();
        resume
    }

    /// Remove the extension of `namespace` from `space`: stop its process, take back what it
    /// declared and forget the module and the state it kept there, so that a later installation
    /// starts from the operator's catalog. The operator's module stays in the catalog, and an
    /// effect it began stays in the journal and the reconciliation inbox. An extension that this
    /// daemon has not started again since a restart is removed the same way.
    ///
    /// Whoever runs this endpoint may stop what runs on it: no right in the space is asked for,
    /// and the process has ended before `client`, the broker session, is waited for. Without a
    /// session what it declared stands until this is asked again.
    ///
    /// Returns with the instance the requests whose calls it leaves open. Its removal ends only
    /// what this endpoint may still send for them: another one with the extension installed learns
    /// nothing of it, and may go on under its own claim (§10.4).
    pub async fn remove(
        &self,
        endpoint: &Endpoint,
        client: impl Future<Output = Result<Arc<BrokerClient>>>,
        space: SpaceId,
        namespace: &str,
    ) -> Result<(RegistrationId, Vec<RequestId>)> {
        let id = Self::instance_id(endpoint.device(), space, namespace)?;
        let key = (space, namespace.to_owned());
        let instances = self.instances.lock().await;
        let Some(instance) = instances.get(&key).cloned() else {
            let held = Self::state(endpoint, space, id).await?;
            if held.module_hash.is_none() && held.declared.is_empty() {
                return Err(Error::refused(Outcome::NotFound, "extension installation"));
            }
            let open = Self::left_open(endpoint, space, &held).await?;
            // Nothing of it runs. It is forgotten before the map is free for a first
            // installation, which writes its own record; the broker is waited for after that.
            self.forget(endpoint, space, id).await?;
            drop(instances);
            let taken_back = async {
                let client = client.await?;
                let _declaring = self.declaring.lock().await;
                // An installation that came meanwhile declares next, and settles what is left.
                if self.instances.lock().await.contains_key(&key) {
                    return Ok(());
                }
                self.settle_declared(endpoint, &client, space, id, &[])
                    .await
            };
            return taken_back
                .await
                .map_err(still_declared)
                .map(|()| (id, open));
        };
        drop(instances);
        let lifecycle = instance.lifecycle.lock().await;
        let resume = self.quiesce(&instance).await;
        instance.role.clone().stop().await?;
        *instance.live.lock().unwrap_or_else(|e| e.into_inner()) = None;
        let open =
            Self::left_open(endpoint, space, &Self::state(endpoint, space, id).await?).await?;
        self.forget(endpoint, space, id).await?;
        let taken_back = async { self.settle(endpoint, &*client.await?, space, id, &[]).await };
        taken_back.await.map_err(still_declared)?;
        // Its place is free for another extension.
        self.instances.lock().await.remove(&key);
        if let Some(supervisor) = instance.supervisor.lock().await.take() {
            let _ = supervisor.shutdown().await;
        }
        drop((resume, lifecycle));
        Ok((id, open))
    }

    /// The requests of `state` whose external effect has no known end.
    async fn left_open(
        endpoint: &Endpoint,
        space: SpaceId,
        state: &State,
    ) -> Result<Vec<RequestId>> {
        let runner = EffectRunner::new(endpoint.clone());
        let mut open = Vec::new();
        for entry in &state.outstanding {
            if runner
                .unreconciled_attempt(space, entry.request)
                .await
                .map_err(domain)?
                .is_some()
            {
                open.push(entry.request);
            }
        }
        Ok(open)
    }

    /// Forget an instance that no longer runs, so that no start of the daemon installs it again.
    async fn forget(&self, endpoint: &Endpoint, space: SpaceId, id: RegistrationId) -> Result<()> {
        self.update(endpoint, space, id, |state| {
            state.module_hash = None;
            state.checkpoint = None;
        })
        .await
    }

    /// What the guest has committed, once no invocation is running.
    async fn take_checkpoint(instance: &Instance) -> Result<InstanceCheckpoint> {
        match instance.exchange(Command::Checkpoint).await? {
            Response::Checkpoint(checkpoint) => Ok(checkpoint),
            Response::Refused(error) => Err(domain(error)),
            _ => Err(Error::malformed("extension checkpoint reply")),
        }
    }

    /// The process's checkpoint without the reports of effects the journal shows settled, which
    /// the process is told to release: a restart does not bring them back.
    async fn settled_checkpoint(
        endpoint: &Endpoint,
        instance: &Instance,
    ) -> Result<InstanceCheckpoint> {
        let mut checkpoint = Self::take_checkpoint(instance).await?;
        let InstanceCheckpoint::V1 { effects, .. } = &mut checkpoint;
        *effects = Self::release_settled(endpoint, instance, std::mem::take(effects)).await?;
        Ok(checkpoint)
    }

    /// Keep the reports of effects whose attempt the journal still shows unreconciled, and tell
    /// the process to release the others (§16.5): a reconciled effect is neither reported by a
    /// later swap nor counted against the reports the process may keep. The journal, not the
    /// process, decides.
    async fn release_settled(
        endpoint: &Endpoint,
        instance: &Instance,
        reports: Vec<rtk_wasm::EffectReport>,
    ) -> Result<Vec<rtk_wasm::EffectReport>> {
        let runner = EffectRunner::new(endpoint.clone());
        let mut standing = Vec::new();
        for report in reports {
            let open = runner
                .unreconciled_attempt(instance.space, report.attempt.request_id)
                .await
                .map_err(domain)?
                .is_some_and(|open| open.statement.attempt_id == report.attempt.attempt_id);
            if open {
                standing.push(report);
            } else {
                // A release that does not arrive leaves the report with the process, and the
                // next checkpoint releases it again.
                let _ = instance
                    .unit(Command::AcknowledgeEffect(report.attempt.attempt_id))
                    .await;
            }
        }
        Ok(standing)
    }

    /// Record what the guest committed so a restarted process resumes from it.
    async fn checkpoint(&self, endpoint: &Endpoint, instance: &Instance) -> Result<()> {
        let checkpoint = Self::settled_checkpoint(endpoint, instance).await?;
        self.update(endpoint, instance.space, instance.id, |state| {
            // One that was removed while its last invocation ended keeps nothing.
            if state.module_hash.is_some() {
                state.checkpoint = Some(checkpoint)
            }
        })
        .await
    }

    /// Record that `request` is about to begin an external effect under `generation`. This
    /// comes before the effect, so no failure, cancellation or loss of the extension process can
    /// separate the effect from the instance that began it.
    async fn begin_effect(
        &self,
        endpoint: &Endpoint,
        instance: &Instance,
        generation: Generation,
        request: RequestId,
    ) -> Result<()> {
        // A full record may hold effects a reconciler has settled since: the journal decides
        // what still counts, so reconciling frees room without a swap (§10.3, §16.5).
        if Self::state(endpoint, instance.space, instance.id)
            .await?
            .outstanding
            .len()
            >= MAX_OUTSTANDING
        {
            self.outstanding_effects(endpoint, instance).await?;
        }
        self.update(endpoint, instance.space, instance.id, |state| {
            if state.outstanding.iter().any(|seen| seen.request == request) {
                return Ok(());
            }
            if state.outstanding.len() >= MAX_OUTSTANDING {
                return Err(Error::refused(Outcome::Overloaded, "extension effects"));
            }
            state.outstanding.push(Outstanding {
                generation,
                request,
            });
            Ok(())
        })
        .await?
    }

    /// Drop `request` from the record once the journal shows its effect settled or never begun.
    /// An effect that is not known to be finished stays recorded.
    async fn settle_effect(&self, endpoint: &Endpoint, instance: &Instance, request: RequestId) {
        let runner = EffectRunner::new(endpoint.clone());
        if matches!(
            runner.unreconciled_attempt(instance.space, request).await,
            Ok(None)
        ) {
            let _ = self
                .update(endpoint, instance.space, instance.id, |state| {
                    state.outstanding.retain(|seen| seen.request != request)
                })
                .await;
        }
    }

    /// Every external effect this instance began whose outcome is not known, each with the
    /// generation that began it, as the journal has it. A recorded request the journal shows
    /// settled, or that never became an attempt, is dropped from the record, unless it is still
    /// running: its attempt may not have reached the journal yet.
    async fn outstanding_effects(
        &self,
        endpoint: &Endpoint,
        instance: &Instance,
    ) -> Result<Vec<(Generation, rtk_proto::AttemptRecord)>> {
        let runner = EffectRunner::new(endpoint.clone());
        let recorded = Self::state(endpoint, instance.space, instance.id)
            .await?
            .outstanding;
        let running = instance
            .running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .requests
            .clone();
        let mut unfinished = Vec::new();
        let mut settled = std::collections::BTreeSet::new();
        for entry in recorded {
            match runner
                .unreconciled_attempt(instance.space, entry.request)
                .await
                .map_err(domain)?
            {
                Some(attempt) => unfinished.push((entry.generation, attempt.statement)),
                None if !running.contains(&entry.request) => {
                    settled.insert(entry.request);
                }
                None => {}
            }
        }
        if !settled.is_empty() {
            self.update(endpoint, instance.space, instance.id, |state| {
                state
                    .outstanding
                    .retain(|seen| !settled.contains(&seen.request))
            })
            .await?;
        }
        Ok(unfinished)
    }

    /// Serialize the continuation with removal and swap. Only the host
    /// can finish the exact journaled attempt (§10, §16.4). A restarted
    /// child gets a fresh generation and none of the old guest's handles.
    pub(super) async fn continuation(
        &self,
        endpoint: &Endpoint,
        client: &BrokerClient,
        permit: &rtk_sdk::EffectPermit,
        admitted: &Admitted,
    ) -> Result<tokio::sync::OwnedMutexGuard<()>> {
        let space = permit.space;
        let namespace = admitted.operation.name.namespace();
        let fenced = || Error::refused(Outcome::Fenced, "extension installation");
        if admitted.instance != Self::instance_id(permit.executor, space, namespace)? {
            return Err(fenced());
        }
        let id = Self::instance_id(endpoint.device(), space, namespace)?;
        let eligible = |state: &State| {
            state.module_hash.is_some()
                // Only the grant issuer's installation uses this counter.
                && (permit.executor != endpoint.device()
                    || (admitted.generation >= state.continuations_from.unwrap_or(state.generation)
                        && admitted.generation <= state.generation
                        && state.outstanding.iter().any(|entry| {
                            entry.request == permit.request && entry.generation == admitted.generation
                        })))
        };
        if !eligible(&Self::state(endpoint, space, id).await?) {
            return Err(fenced());
        }
        self.recover(endpoint, client).await;
        let instance = self.instance(endpoint.device(), space, namespace).await?;
        let guard = instance.lifecycle.clone().lock_owned().await;
        let state = Self::state(endpoint, space, id).await?;
        if !eligible(&state)
            || !self
                .instances
                .lock()
                .await
                .get(&(space, namespace.to_owned()))
                .is_some_and(|held| Arc::ptr_eq(held, &instance))
        {
            return Err(fenced());
        }
        if instance.running().is_none() {
            if instance
                .live
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_some()
            {
                return Err(fenced());
            }
            let principal = endpoint
                .identity()
                .await
                .map_err(domain)?
                .certificate
                .statement
                .principal;
            require_install_right(endpoint, space, principal).await?;
            self.start_instance(endpoint, client, namespace, &instance)
                .await?;
        }
        let live = instance.running().ok_or_else(fenced)?;
        if Some(live.package.pin) != state.module_hash
            || live
                .package
                .package
                .manifest
                .operation(&admitted.operation.name)
                .map_err(domain)?
                != &admitted.operation
        {
            return Err(fenced());
        }
        Ok(guard)
    }

    /// The provisioned operation `name`, if its outcomes can be looked up.
    pub(crate) fn e2_operation(&self, name: &str) -> Option<&rtk_wasm::OperationDescriptor> {
        let name: rtk_types::ExtensionKind = name.parse().ok()?;
        let module = self.catalog.initial(name.namespace())?;
        let operation = module.package.manifest.operation(&name).ok()?;
        operation.outcome_lookup.is_some().then_some(operation)
    }

    /// What the system that `operation` calls shows of the call made under `permit`, asked by its
    /// key alone. It is the daemon's question about its own attempt: the extension takes no part,
    /// and needs neither to run nor to be installed any more.
    pub(crate) async fn looked_up(
        &self,
        operation: &rtk_wasm::OperationDescriptor,
        permit: &rtk_sdk::EffectPermit,
        endpoint: &Endpoint,
        client: &BrokerClient,
    ) -> Looked {
        let answer = looked_up(self, operation, permit).await;
        if matches!(answer, Looked::Missing)
            && let Err(outcome) =
                super::effect::resume(endpoint, client, self, operation, permit).await
        {
            tracing::debug!(%outcome, "extension continuation deferred");
        }
        answer
    }

    /// What that system shows of the effect whose key `permit` carries, for the runner that is
    /// deciding whether to make the call again. Nothing is resumed here.
    #[cfg(feature = "notify")]
    pub(crate) async fn shown_by_key(
        &self,
        operation: &rtk_wasm::OperationDescriptor,
        permit: &rtk_sdk::EffectPermit,
    ) -> Looked {
        looked_up(self, operation, permit).await
    }

    /// The caller already holds the original request lock. Never enter
    /// continuation or issue a new permit under an appointment.
    pub(crate) async fn original_receipt(
        &self,
        operation: &rtk_wasm::OperationDescriptor,
        permit: &rtk_sdk::EffectPermit,
    ) -> Option<rtk_sdk::Shown> {
        match looked_up(self, operation, permit).await {
            Looked::Shown(shown) => Some(shown),
            Looked::Missing | Looked::Unanswered => None,
        }
    }

    /// Stop every instance and retire what it declared. A declaration that cannot be retired
    /// now stays in its record and is retired by the next process.
    pub async fn shutdown(&self, endpoint: &Endpoint, client: Option<&BrokerClient>) {
        let instances = std::mem::take(&mut *self.instances.lock().await);
        for instance in instances.into_values() {
            let _lifecycle = instance.lifecycle.lock().await;
            let _ = instance.exchange(Command::Shutdown).await;
            if let Some(supervisor) = instance.supervisor.lock().await.take() {
                let _ = supervisor.shutdown().await;
            }
            if let Some(client) = client {
                let retired = tokio::time::timeout(
                    SHUTDOWN_WAIT,
                    self.settle(endpoint, client, instance.space, instance.id, &[]),
                )
                .await
                .unwrap_or_else(|_| {
                    Err(Error::refused(
                        Outcome::TimedOut,
                        "extension declaration cleanup",
                    ))
                });
                if let Err(error) = retired {
                    rtk_env::log::failure(rtk_env::log::Step::Extension, &error.outcome());
                }
            }
        }
    }
}

fn still_declared(error: Error) -> Error {
    Error::refused(
        error.outcome(),
        "the extension is stopped and removed here; remove it again to take back what it declared",
    )
}

async fn require_install_right(
    endpoint: &Endpoint,
    space: SpaceId,
    principal: PrincipalId,
) -> Result<()> {
    let required = Right::new("ext:install").map_err(domain)?;
    let view = endpoint
        .authority_view(space, principal)
        .await
        .map_err(domain)?;
    if view.rights.iter().any(|right| right.covers(&required)) {
        Ok(())
    } else {
        Err(Error::denied("extension install right"))
    }
}

/// The inventory identity of a network origin the extension is declared to reach.
pub(super) fn fetch_service(
    origin: &str,
) -> std::result::Result<rtk_labels::inventory::DestinationId, Outcome> {
    destination(origin.to_owned(), DestinationKind::FetchService)
        .map(|destination| destination.id)
        .map_err(|error| error.outcome())
}

/// Every destination of either list once.
fn merged(first: &[Destination], second: &[Destination]) -> Vec<Destination> {
    let mut all = first.to_vec();
    for item in second {
        if !all.iter().any(|kept| kept.id == item.id) {
            all.push(item.clone());
        }
    }
    all
}

fn destination(name: String, kind: DestinationKind) -> Result<Destination> {
    let mut destination = Destination {
        id: rtk_labels::inventory::DestinationId([0; 16]),
        name,
        kind,
        placement: Placement::EndpointLocal,
    };
    destination.id = destination.expected_id().map_err(domain)?;
    Ok(destination)
}

/// The member's declaration of this module: the plaintext recipient itself when it receives
/// plaintext, and every destination its manifest and capabilities can carry data to (§16.2a).
fn destinations(
    space: SpaceId,
    package: &ExtensionPackage,
    declaration: &Declaration,
) -> Result<Vec<Destination>> {
    let manifest = &package.manifest;
    let mut list = Vec::new();
    if declaration.plaintext_recipient {
        let hash: String = declaration
            .module_hash
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        list.push(destination(
            format!("{} {hash}", manifest.namespace),
            DestinationKind::PlaintextExtension,
        )?);
    }
    for name in &declaration.destinations {
        let kind = if manifest.log_destinations.contains(name) {
            DestinationKind::Telemetry
        } else if manifest.output_destinations.contains(name) {
            DestinationKind::Projection { space }
        } else {
            DestinationKind::FetchService
        };
        list.push(destination(name.clone(), kind)?);
    }
    Ok(list)
}

/// Replace `removed` with `added` in this device's signed declaration for `space`, keeping
/// everything else the member declared, and wait until the broker has sequenced it.
async fn declare(
    endpoint: &Endpoint,
    client: &BrokerClient,
    space: SpaceId,
    removed: &[Destination],
    added: &[Destination],
    persisting: Option<rtk_labels::inventory::DestinationId>,
) -> Result<()> {
    let outbox = endpoint
        .update_egress_destinations(
            space,
            removed.iter().map(|d| d.id).collect(),
            added.to_vec(),
            persisting,
        )
        .await
        .map_err(domain)?;
    client
        .wait_accepted(outbox, BROKER_WAIT)
        .await
        .map_err(domain)?;
    Ok(())
}
