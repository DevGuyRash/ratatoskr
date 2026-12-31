//! The registry's operations for programs of other languages (PRD §17.5: "Every surface reaches the
//! same typed operations, with the same typed outcomes").
//!
//! A client opened here from a state directory carries them out in this process, as the caller's
//! device. A client of a running daemon asks its local API, the way `rtk` does. Both take the
//! registry's own request (`{"operation": …, "arguments": …}`) and return its own answer.
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use rtk_api::{OperationId, Request};
use rtk_cli::{SurfaceClient, SurfaceError, SurfaceStream};
use rtk_env::log::{self, Step};
use rtk_types::{HasOutcome, Outcome};
use rtkd_core::endpoint::EndpointRuntime;
use rtkd_core::ops::DispatchContext;
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::{Mutex, watch};
use zeroize::Zeroizing;

use crate::Client;

/// Longest a daemon may take over one answer, as `rtk` allows it.
const DEADLINE: Duration = Duration::from_secs(60);

/// Where a client's operations are carried out.
#[derive(Clone)]
pub(crate) enum Operations {
    InProcess(Arc<DispatchContext>),
    Daemon(SurfaceClient),
}

/// An endpoint this library opened, with what its operations need.
pub(crate) struct InProcess {
    pub(crate) runtime: Arc<EndpointRuntime>,
    pub(crate) context: Arc<DispatchContext>,
}

impl InProcess {
    pub(crate) async fn open(state: &Path) -> Result<Self, Outcome> {
        use rtkd_core::platform::{ClassContext, HostProbe, Platform, class_report, classify};
        // From here on this program's executable is never taken for `rtkd`.
        rtkd_core::process::embed();
        let outcome = |error: rtkd_core::Error| {
            log::failure(Step::Attach, &error.outcome());
            error.outcome()
        };
        let runtime = Arc::new(EndpointRuntime::open(state).await.map_err(outcome)?);
        let one = std::num::NonZeroUsize::MIN;
        let pool = rtk_crypto::ComputePool::new(one, one.saturating_add(15))
            .map_err(|_| Outcome::Failed)?;
        let path = state.join("daemon.toml");
        let active = match path.try_exists() {
            Ok(false) => Default::default(),
            Ok(true) => rtkd_core::config::DaemonConfig::load(&path).map_err(outcome)?,
            Err(_) => return Err(Outcome::Failed),
        };
        // The broker this installation joined, if it did. The caller may bring a connector instead.
        if let Some(broker) = active.broker_endpoint()
            && runtime.endpoint().identity().await.is_ok()
            && let Err(error) = runtime.start_remote_broker(broker).await
        {
            log::failure(Step::Broker, &error.outcome());
        }
        let state = path.parent().ok_or(Outcome::Malformed)?;
        let signers = active.release_signers(state).map_err(outcome)?;
        let config = rtkd_core::config::ConfigStore::open(path, active, Arc::new(pool))
            .map_err(outcome)?
            .with_release_signers(signers);
        // Nothing separates this process from the caller's program, and no custodian runs in it.
        let report = classify(
            &HostProbe::unsupported(Platform::current()),
            ClassContext::default(),
        );
        let context = Arc::new(DispatchContext {
            endpoint: Some(runtime.clone()),
            config,
            classes: class_report(&report, true).map_err(outcome)?,
            running: vec![rtk_api::dto::DaemonRole::Endpoint],
            peers: vec![],
            custodian: None,
            state_dir: state.to_owned(),
            embedded_broker: false,
            gateway: Default::default(),
            delegates: Default::default(),
            join_driver: Default::default(),
            changes: watch::channel(0).0,
            tokens: rtk_ipc::TokenRegistry::new(),
            agents: Default::default(),
            caller: None,
            lifecycle: Default::default(),
        });
        context.resume_joins().await;
        log::note!(Info, Step::Attach, "endpoint opened in a host program");
        Ok(Self { runtime, context })
    }
}

/// Which daemon to ask. Without `state_dir` the environment says it, as it does for `rtk`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DaemonAddress {
    #[serde(default)]
    state_dir: Option<std::path::PathBuf>,
    /// The installation's agent to act as; without it, its first principal.
    #[serde(default)]
    agent: Option<String>,
}

impl DaemonAddress {
    pub(crate) async fn connect(self) -> Result<SurfaceClient, Outcome> {
        let refused = |error: SurfaceError| {
            log::failure(Step::Client, &error.outcome());
            error.outcome()
        };
        let socket = rtk_cli::socket_from_environment(self.state_dir.as_deref());
        if self.state_dir.is_none()
            && let Some(client) = SurfaceClient::from_environment(&socket).map_err(refused)?
        {
            // The credential names who acts already.
            return match self.agent {
                None => Ok(client),
                Some(_) => Err(Outcome::Malformed),
            };
        }
        let state = rtk_cli::daemon_state_for_socket(&socket, self.state_dir.as_deref(), true)
            .map_err(refused)?;
        let agent = self.agent.as_deref().map(|name| rtk_cli::session::Agent {
            name,
            create: false,
            ticket: None,
        });
        // A library starts no daemon: that would take over its host's signals.
        let (client, _) = rtk_cli::session::connect(&state, agent, None)
            .await
            .map_err(refused)?;
        Ok(client)
    }
}

/// The outcome an answer reports, or `None` when the operation completed.
pub(crate) fn outcome(answer: &Value) -> Result<Option<Outcome>, Outcome> {
    match &answer["reply"]["outcome"] {
        Value::Null => Ok(None),
        reported => serde_json::from_value(reported.clone())
            .map(Some)
            .map_err(|_| Outcome::OutcomeUnknown { reason: None }),
    }
}

impl Operations {
    /// Carry `request` out on the client's own runtime. The calling thread belongs to the host
    /// program and may have a small stack.
    pub(crate) async fn call(
        self,
        request: Request,
        secret: Option<Zeroizing<Vec<u8>>>,
    ) -> Result<Value, Outcome> {
        let context = rtk_api::operation_context(request.operation(), log::Context::client());
        tokio::spawn(context.scope(async move { self.carry_out(request, secret).await }))
            .await
            .unwrap_or(Err(Outcome::OutcomeUnknown { reason: None }))
    }

    async fn carry_out(
        &self,
        request: Request,
        secret: Option<Zeroizing<Vec<u8>>>,
    ) -> Result<Value, Outcome> {
        let operation = request.operation();
        if secret.is_some()
            && !matches!(
                operation,
                OperationId::SecretPut | OperationId::SecretRestore
            )
        {
            return Err(Outcome::Malformed);
        }
        let answer = match self {
            Self::InProcess(context) => {
                match rtkd_core::ops::dispatch(operation, request, context.clone()).await {
                    Ok(answer) => answer,
                    Err(error) => {
                        rtkd_core::api::refusal(operation, &error).map_err(|e| e.outcome())?
                    }
                }
            }
            Self::Daemon(client) => {
                let arguments = request.arguments_json().map_err(|e| e.outcome())?;
                let deadline = rtk_cli::call_deadline(operation, DEADLINE);
                let bytes = client
                    .call(operation.spec(), &arguments, deadline)
                    .await
                    .map_err(|error| error.outcome())?;
                serde_json::from_slice(&bytes)
                    .map_err(|_| Outcome::OutcomeUnknown { reason: None })?
            }
        };
        let answer = match secret {
            Some(secret) => rtk_cli::command::ingest_secret(operation, answer, secret, None).await,
            None => answer,
        };
        if let Some(outcome) = outcome(&answer)? {
            log::note!(
                Refused,
                Step::Api,
                "operation returned a refusal to the host program",
                outcome = outcome
            );
        }
        Ok(answer)
    }
}

/// The answers of a streaming operation, one after another.
pub(crate) struct AnswerStream {
    client: Arc<Client>,
    source: Mutex<Source>,
    cancelled: watch::Sender<bool>,
}

enum Source {
    Daemon(Box<SurfaceStream>),
    /// The authorized read, repeated whenever this endpoint changes, as the local API does it.
    InProcess {
        operations: Operations,
        request: Box<Request>,
        changes: watch::Receiver<u64>,
        last: Option<Value>,
    },
}

impl Source {
    /// Only waiting ends at `until`: a read that has begun is finished, so no change is lost.
    async fn next(&mut self, until: tokio::time::Instant) -> Result<Option<Value>, Outcome> {
        match self {
            Self::Daemon(stream) => {
                let Ok(answer) = tokio::time::timeout_at(until, stream.next_response()).await
                else {
                    return Ok(None);
                };
                let bytes = answer
                    .map_err(|error| error.outcome())?
                    .ok_or(Outcome::TargetUnavailable)?;
                serde_json::from_slice(&bytes)
                    .map(Some)
                    .map_err(|_| Outcome::OutcomeUnknown { reason: None })
            }
            Self::InProcess {
                operations,
                request,
                changes,
                last,
            } => loop {
                if last.is_some() {
                    match tokio::time::timeout_at(until, changes.changed()).await {
                        Ok(changed) => changed.map_err(|_| Outcome::TargetUnavailable)?,
                        Err(_) => return Ok(None),
                    }
                }
                let answer = operations.clone().call((**request).clone(), None).await?;
                if last.as_ref() != Some(&answer) {
                    *last = Some(answer.clone());
                    return Ok(Some(answer));
                }
            },
        }
    }
}

impl AnswerStream {
    pub(crate) async fn open(
        client: Arc<Client>,
        operations: Operations,
        request: Request,
    ) -> Result<Self, Outcome> {
        let spec = request.operation().spec();
        if !spec.streaming {
            return Err(Outcome::Malformed);
        }
        let source = match &operations {
            Operations::Daemon(daemon) => {
                let arguments = request.arguments_json().map_err(|e| e.outcome())?;
                let stream = daemon
                    .open_stream(spec, &arguments, DEADLINE)
                    .await
                    .map_err(|error| error.outcome())?;
                Source::Daemon(Box::new(stream))
            }
            Operations::InProcess(context) => Source::InProcess {
                changes: context
                    .endpoint()
                    .map_err(|error| error.outcome())?
                    .endpoint()
                    .changes(),
                operations,
                request: Box::new(request),
                last: None,
            },
        };
        client.streams.fetch_add(1, Ordering::AcqRel);
        Ok(Self {
            client,
            source: Mutex::new(source),
            cancelled: watch::channel(false).0,
        })
    }

    /// The next answer, or `None` when none came within `wait`. Waiting again loses nothing.
    pub(crate) fn next(&self, wait: Duration) -> Result<Option<Value>, Outcome> {
        let mut source = self.source.try_lock().map_err(|_| Outcome::Overloaded)?;
        let mut cancelled = self.cancelled.subscribe();
        self.client.runtime.block_on(async {
            let until = tokio::time::Instant::now() + wait;
            tokio::select! {
                biased;
                _ = cancelled.wait_for(|cancelled| *cancelled) => Err(Outcome::TargetUnavailable),
                answer = source.next(until) => answer,
            }
        })
    }

    pub(crate) fn cancel(&self) {
        self.cancelled.send_replace(true);
    }

    /// Whether nobody waits for an answer, so that the stream may end.
    pub(crate) fn idle(&self) -> bool {
        self.source.try_lock().is_ok()
    }
}

impl Drop for AnswerStream {
    fn drop(&mut self) {
        self.client.streams.fetch_sub(1, Ordering::Release);
    }
}
