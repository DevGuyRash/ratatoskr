//! The `rtkd ext-host` protocol over authenticated `rtk-ipc`.
//!
//! One instance per connection/process. Invoke acknowledges admission; Collect
//! collects a completed ticket or returns Pending. Thus a supervisor can send Swap while an invocation is running.
//! No generic system calls, key files, device keys or MLS state cross this interface.
use crate::*;
use rtk_crypto::VerifyingKey;
use rtk_types::{DurationMs, HasOutcome, Outcome, RegistrationId, RequestId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

// Serde constructs sensitive byte vectors directly into an erasing owner.
pub(crate) mod erased_bytes {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;
    pub fn serialize<S: Serializer>(
        bytes: &Zeroizing<Vec<u8>>,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_bytes(bytes)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Zeroizing<Vec<u8>>, D::Error> {
        serde_bytes::ByteBuf::deserialize(deserializer)
            .map(|bytes| Zeroizing::new(bytes.into_vec()))
    }
}

/// One external network effect a guest asked for. The supervisor, which holds the original
/// request's authority and the journal key, authorizes it, journals it and performs it.
#[derive(Serialize, Deserialize)]
pub struct EffectCall {
    pub context: EffectContext,
    pub network: NetworkRequest,
}
/// The supervisor's answer to an [`EffectCall`]: the finished effect, or a typed refusal.
#[derive(Serialize, Deserialize)]
pub enum EffectAnswer {
    Executed(GatewayExecution),
    Refused(Outcome),
    /// What a gated use returned, as JSON, without the credential (§7.11).
    Used(#[serde(with = "erased_bytes")] Zeroizing<Vec<u8>>),
}
/// One use of a credential a guest asked for. The supervisor asks its custodian's gate.
#[derive(Serialize, Deserialize)]
pub struct SecretCall {
    pub context: EffectContext,
    pub secret: SecretRequest,
}

#[derive(Serialize, Deserialize)]
pub enum Command {
    Install {
        /// The daemon's active catalog, which may differ from a newer file
        /// read by a freshly launched child (§16.7).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        runtime: Option<Runtime>,
        instance: RegistrationId,
        package: ExtensionPackage,
        pin: [u8; 32],
        budgets: Budgets,
        /// Made durable by the native owner before this installation, so a restarted
        /// instance never reuses a generation that earlier grants were bound to.
        generation: rtk_types::Generation,
    },
    Declare(Declaration),
    Grant {
        authority: GrantAuthority,
        grant: Grant,
    },
    Revoke(Capability),
    Invoke {
        scope: InvocationScope,
        input: InvocationInput,
    },
    Collect {
        request: RequestId,
    },
    Swap {
        package: ExtensionPackage,
        pin: [u8; 32],
        grants: Vec<(GrantAuthority, Grant)>,
        declaration: Option<Declaration>,
        quiesce: DurationMs,
    },
    AcknowledgeEffect(rtk_types::AttemptId),
    /// Snapshot committed state and unreconciled effects once no invocation is running.
    Checkpoint,
    /// Seed a freshly installed, unused generation of the same module with a snapshot.
    RestoreCheckpoint(InstanceCheckpoint),
    /// Answer the effect a [`Response::Effect`] delivered for `request`.
    Effect {
        request: RequestId,
        answer: EffectAnswer,
    },
    Shutdown,
}
#[derive(Serialize, Deserialize)]
pub enum Response {
    Installed(Declaration),
    Ok,
    Started(RequestId),
    /// The invocation still owns its ticket; control commands remain serviceable.
    Pending(RequestId),
    /// The running invocation is waiting for the supervisor to perform this effect; answer it
    /// with [`Command::Effect`]. It is delivered once.
    Effect {
        request: RequestId,
        call: EffectCall,
    },
    /// As [`Response::Effect`], for a credential's use.
    SecretUse {
        request: RequestId,
        call: SecretCall,
    },
    Completed(InvocationResult),
    Swapped(SwapReport),
    Checkpoint(InstanceCheckpoint),
    Refused(Error),
    Stopped,
}

pub fn decode_command(bytes: &[u8]) -> Result<Command> {
    rtk_codec::from_slice_with_limits(bytes, wire_limits())
        .map_err(|_| Error::Invalid(Invalid::Wire))
}
pub fn decode_response(bytes: &[u8]) -> Result<Response> {
    rtk_codec::from_slice_with_limits(bytes, wire_limits())
        .map_err(|_| Error::Invalid(Invalid::Wire))
}
pub fn encode_command(command: &Command) -> Result<Zeroizing<Vec<u8>>> {
    bounded_encode(command)
}
pub fn encode_response(response: &Response) -> Result<Zeroizing<Vec<u8>>> {
    bounded_encode(response)
}
fn bounded_encode<T: Serialize>(value: &T) -> Result<Zeroizing<Vec<u8>>> {
    let bytes =
        Zeroizing::new(rtk_codec::to_vec(value).map_err(|_| Error::Invalid(Invalid::Wire))?);
    if bytes.len() > rtk_ipc::MAX_FRAME_SIZE {
        return Err(Error::Invalid(Invalid::Wire));
    }
    Ok(bytes)
}
fn wire_limits() -> rtk_codec::Limits {
    rtk_codec::Limits {
        max_size: rtk_ipc::MAX_FRAME_SIZE,
        max_depth: 32,
        max_seq_len: 4096,
    }
}

/// Services and signer are supervisor policy, never guest-provided fields. The
/// daemon invokes this only AFTER sandbox setup, before giving this process any
/// plaintext. The loop owns and joins every blocking invocation on every exit.
#[cfg(any(unix, windows))]
pub async fn run_host_loop(
    mut stream: rtk_ipc::AuthenticatedStream,
    tokens: rtk_ipc::TokenRegistry,
    host: std::sync::Arc<dyn ExtensionHost>,
    signer: VerifyingKey,
    mut services: HostServices,
    isolated: IsolatedProcess,
) -> Result<()> {
    // Without a gateway of its own, every external effect is performed by the supervisor on
    // this connection, so this process needs neither a network nor a journal key.
    let effects = Effects::default();
    services
        .gateway
        .get_or_insert_with(|| std::sync::Arc::new(SupervisorGateway(effects.clone())));
    let mut instance: Option<ExtensionInstance> = None;
    let mut tasks: BTreeMap<RequestId, tokio::task::JoinHandle<Result<InvocationResult>>> =
        BTreeMap::new();
    let result = async {
        loop {
            let bytes = Zeroizing::new(
                stream
                    .recv()
                    .await
                    .map_err(|e| Error::Refused(e.outcome()))?,
            );
            if !tokens.is_active(stream.token_id()) {
                return Err(Error::Refused(Outcome::PolicyDenied));
            }
            let command = decode_command(&bytes)?;
            let response = match command {
                Command::Shutdown => {
                    if let Some(inst) = &instance {
                        inst.stop()?;
                    }
                    let mut failed = false;
                    for (_, worker) in std::mem::take(&mut tasks) {
                        failed |= worker.await.is_err();
                    }
                    if failed {
                        return Err(Error::Host);
                    }
                    Response::Stopped
                }
                Command::Install {
                    runtime,
                    instance: id,
                    package,
                    pin,
                    budgets,
                    generation,
                } => {
                    if runtime != Some(host.runtime()) {
                        Response::Refused(Error::Refused(Outcome::PolicyInputStale))
                    } else if instance.is_some() {
                        Response::Refused(Error::Refused(Outcome::PolicyDenied))
                    } else if budgets.invocation.output > rtk_ipc::MAX_FRAME_SIZE as u64 / 2 {
                        Response::Refused(Error::Invalid(Invalid::Limits))
                    } else {
                        match compile(&host, package, signer, pin, Placement::Isolated(isolated))
                            .await
                            .and_then(|module| {
                                ExtensionInstance::install_at_generation(
                                    id,
                                    module,
                                    Placement::Isolated(isolated),
                                    budgets,
                                    services.clone(),
                                    generation,
                                )
                            }) {
                            Ok(inst) => {
                                let declaration = inst.declaration()?;
                                instance = Some(inst);
                                Response::Installed(declaration)
                            }
                            Err(e) => Response::Refused(e),
                        }
                    }
                }
                command => {
                    let Some(inst) = instance.as_ref() else {
                        stream
                            .send(&encode_response(&Response::Refused(Error::Refused(
                                Outcome::CapabilityAbsent,
                            )))?)
                            .await
                            .map_err(|e| Error::Refused(e.outcome()))?;
                        continue;
                    };
                    match command {
                        Command::Checkpoint => match inst.checkpoint() {
                            Ok(state) => Response::Checkpoint(state),
                            Err(error) => Response::Refused(error),
                        },
                        Command::RestoreCheckpoint(state) => unit(inst.restore_checkpoint(state)),
                        Command::Declare(d) => unit(inst.acknowledge_declaration(d)),
                        Command::Grant { authority, grant } => unit(inst.grant(&authority, grant)),
                        Command::Revoke(c) => unit(inst.revoke(&c)),
                        Command::AcknowledgeEffect(id) => unit(inst.acknowledge_effect(id)),
                        Command::Invoke { scope, input } => {
                            if tasks.len() >= inst.inner.budgets.instance.concurrency as usize
                                || tasks.contains_key(&scope.request)
                            {
                                Response::Refused(Error::budget(MeterAxis::Concurrency))
                            } else {
                                let request = scope.request;
                                let inst = inst.clone();
                                match inst.prepare(scope, input) {
                                    Ok(prepared) => {
                                        tasks.insert(
                                            request,
                                            tokio::task::spawn_blocking(move || {
                                                inst.run_prepared(prepared)
                                            }),
                                        );
                                        Response::Started(request)
                                    }
                                    Err(e) => Response::Refused(e),
                                }
                            }
                        }
                        Command::Collect { request }
                            if tasks.get(&request).is_some_and(|task| !task.is_finished()) =>
                        {
                            match effects.deliver(request) {
                                Some(Asked::Network(call)) => Response::Effect { request, call },
                                Some(Asked::Secret(call)) => Response::SecretUse { request, call },
                                None => Response::Pending(request),
                            }
                        }
                        Command::Collect { request } => match tasks.remove(&request) {
                            None => Response::Refused(Error::Refused(Outcome::NotFound)),
                            Some(task) => {
                                let finished = task.await.map_err(|_| Error::Host)?;
                                effects.forget(request);
                                match finished {
                                    Ok(out) => Response::Completed(out),
                                    Err(e) => Response::Refused(e),
                                }
                            }
                        },
                        Command::Effect { request, answer } => {
                            unit(effects.answer(request, answer))
                        }
                        Command::Swap {
                            package,
                            pin,
                            grants,
                            declaration,
                            quiesce,
                        } => match compile(
                            &host,
                            package,
                            signer,
                            pin,
                            Placement::Isolated(isolated),
                        )
                        .await
                        {
                            Err(e) => Response::Refused(e),
                            Ok(module) => {
                                let inst = inst.clone();
                                match tokio::task::spawn_blocking(move || {
                                    inst.hot_swap(module, grants, declaration, quiesce)
                                })
                                .await
                                .map_err(|_| Error::Host)?
                                {
                                    Ok(report) => Response::Swapped(report),
                                    Err(e) => Response::Refused(e),
                                }
                            }
                        },
                        Command::Install { .. } | Command::Shutdown => {
                            return Err(Error::Invalid(Invalid::Wire));
                        }
                    }
                }
            };
            let stopped = matches!(response, Response::Stopped);
            let bytes =
                encode_response(&response).or_else(|e| encode_response(&Response::Refused(e)))?;
            stream
                .send(&bytes)
                .await
                .map_err(|e| Error::Refused(e.outcome()))?;
            if stopped {
                return Ok(());
            }
        }
    }
    .await;
    if let Some(inst) = &instance {
        inst.stop()?;
    }
    let mut cleanup = Ok(());
    for (_, task) in tasks {
        if task.await.is_err() {
            cleanup = Err(Error::Host);
        }
    }
    result.and(cleanup)
}
#[cfg(any(unix, windows))]
fn unit(result: Result<()>) -> Response {
    match result {
        Ok(()) => Response::Ok,
        Err(e) => Response::Refused(e),
    }
}

#[cfg(any(unix, windows))]
async fn compile(
    host: &std::sync::Arc<dyn ExtensionHost>,
    package: ExtensionPackage,
    signer: VerifyingKey,
    pin: [u8; 32],
    placement: Placement,
) -> Result<CompiledExtension> {
    let host = host.clone();
    tokio::task::spawn_blocking(move || host.compile(&package, &signer, pin, placement))
        .await
        .map_err(|_| Error::Host)?
}

/// The effects this process has asked its supervisor to perform, one per request: the attempt
/// journal is per request, so a second external call in one invocation is refused.
#[cfg(any(unix, windows))]
#[derive(Clone, Default)]
struct Effects(std::sync::Arc<std::sync::Mutex<BTreeMap<RequestId, Waiting>>>);
#[cfg(any(unix, windows))]
enum Asked {
    Network(EffectCall),
    Secret(SecretCall),
}
#[cfg(any(unix, windows))]
struct Waiting {
    call: Option<Asked>,
    reply: Option<tokio::sync::oneshot::Sender<EffectAnswer>>,
}
#[cfg(any(unix, windows))]
impl Effects {
    fn map(&self) -> std::sync::MutexGuard<'_, BTreeMap<RequestId, Waiting>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
    /// The call a running invocation is waiting on, handed over once.
    fn deliver(&self, request: RequestId) -> Option<Asked> {
        self.map().get_mut(&request)?.call.take()
    }
    fn answer(&self, request: RequestId, answer: EffectAnswer) -> Result<()> {
        let reply = self
            .map()
            .get_mut(&request)
            .and_then(|waiting| waiting.reply.take())
            .ok_or(Error::Refused(Outcome::NotFound))?;
        // A guest that was cancelled while the supervisor worked no longer listens.
        let _ = reply.send(answer);
        Ok(())
    }
    fn forget(&self, request: RequestId) {
        self.map().remove(&request);
    }
    /// Hand `call` to the supervisor and wait for its answer.
    async fn ask(&self, request: RequestId, call: Asked) -> Result<EffectAnswer> {
        let (reply, answer) = tokio::sync::oneshot::channel();
        {
            let mut waiting = self.map();
            if waiting.contains_key(&request) {
                return Err(Error::Refused(Outcome::PolicyDenied));
            }
            waiting.insert(
                request,
                Waiting {
                    call: Some(call),
                    reply: Some(reply),
                },
            );
        }
        answer.await.map_err(|_| Error::Cancelled)
    }
}
#[cfg(any(unix, windows))]
struct SupervisorGateway(Effects);
#[cfg(any(unix, windows))]
impl HostGateway for SupervisorGateway {
    fn execute<'a>(
        &'a self,
        context: &'a EffectContext,
        request: EffectRequest<'a>,
    ) -> Option<HostFuture<'a, GatewayExecution>> {
        Some(Box::pin(async move {
            let EffectRequest::Network(network) = request else {
                // A credential's use goes through `gate` (§16.1).
                return Err(Error::Refused(Outcome::CapabilityAbsent));
            };
            // The call travels in one frame to the supervisor.
            if network.body.len() + network.destination.len() > rtk_ipc::MAX_FRAME_SIZE / 2 {
                return Err(Error::Invalid(Invalid::Limits));
            }
            let call = Asked::Network(EffectCall {
                context: context.clone(),
                network: network.clone(),
            });
            match self.0.ask(context.scope.request, call).await? {
                EffectAnswer::Executed(execution) => Ok(execution),
                EffectAnswer::Refused(outcome) => Err(Error::Refused(outcome)),
                EffectAnswer::Used(_) => Err(Error::Invalid(Invalid::Wire)),
            }
        }))
    }
    fn gate<'a>(
        &'a self,
        context: &'a EffectContext,
        request: &'a SecretRequest,
    ) -> Option<HostFuture<'a, Zeroizing<Vec<u8>>>> {
        Some(Box::pin(async move {
            if request.parameters.len() > rtk_ipc::MAX_FRAME_SIZE / 2 {
                return Err(Error::Invalid(Invalid::Limits));
            }
            let call = Asked::Secret(SecretCall {
                context: context.clone(),
                secret: request.clone(),
            });
            match self.0.ask(context.scope.request, call).await? {
                EffectAnswer::Used(output) => Ok(output),
                EffectAnswer::Refused(outcome) => Err(Error::Refused(outcome)),
                EffectAnswer::Executed(_) => Err(Error::Invalid(Invalid::Wire)),
            }
        }))
    }
    fn begin<'a>(
        &'a self,
        _: &'a EffectContext,
        _: EffectRequest<'a>,
    ) -> HostFuture<'a, JournaledAttempt> {
        Box::pin(async { Err(Error::Refused(Outcome::PolicyDenied)) })
    }
    fn finish<'a>(
        &'a self,
        _: &'a JournaledAttempt,
        _: rtk_proto::OutcomeStatus,
    ) -> HostFuture<'a, ()> {
        Box::pin(async { Err(Error::Refused(Outcome::PolicyDenied)) })
    }
    fn use_secret<'a>(
        &'a self,
        _: &'a EffectContext,
        _: &'a SecretRequest,
        _: &'a JournaledAttempt,
    ) -> HostFuture<'a, Zeroizing<Vec<u8>>> {
        Box::pin(async { Err(Error::Refused(Outcome::CapabilityAbsent)) })
    }
}
