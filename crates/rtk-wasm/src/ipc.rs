//! The `rtkd ext-host` protocol over authenticated `rtk-ipc`.
//!
//! One instance per connection/process. Invoke acknowledges admission; Collect
//! joins a ticket. Thus a supervisor can send Swap while an invocation is running.
//! No generic system calls, key files, device keys or MLS state cross this interface.
use crate::*;
use rtk_crypto::VerifyingKey;
use rtk_types::{DurationMs, HasOutcome, Outcome, RegistrationId, RequestId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::{Zeroize, Zeroizing};

#[derive(Serialize, Deserialize)]
pub enum InputRecord {
    Empty,
    Broker(Box<rtk_proto::PublicHeader>),
    Endpoint {
        header: Option<Box<rtk_proto::PublicHeader>>,
        #[serde(with = "serde_bytes")]
        plaintext: Vec<u8>,
    },
}
impl InputRecord {
    fn into_input(mut self) -> InvocationInput {
        match &mut self {
            Self::Empty => InvocationInput::Empty,
            Self::Broker(h) => InvocationInput::Broker((**h).clone()),
            Self::Endpoint { header, plaintext } => InvocationInput::Endpoint {
                header: header.take().map(|h| *h),
                plaintext: Zeroizing::new(std::mem::take(plaintext)),
            },
        }
    }
}
impl Drop for InputRecord {
    fn drop(&mut self) {
        if let Self::Endpoint { plaintext, .. } = self {
            plaintext.zeroize();
        }
    }
}

#[derive(Serialize, Deserialize)]
pub enum Command {
    Install {
        instance: RegistrationId,
        package: ExtensionPackage,
        pin: [u8; 32],
        budgets: Budgets,
    },
    Declare(Declaration),
    Grant {
        authority: GrantAuthority,
        grant: Grant,
    },
    Revoke(Capability),
    Invoke {
        scope: InvocationScope,
        input: InputRecord,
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
    Shutdown,
}
#[derive(Serialize, Deserialize)]
pub struct OutputRecord {
    pub provenance: Provenance,
    pub trust_floor: TrustFloor,
    pub kind: Option<rtk_types::ExtensionKind>,
    #[serde(with = "serde_bytes")]
    pub bytes: Vec<u8>,
}
impl Drop for OutputRecord {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}
#[derive(Serialize, Deserialize)]
pub struct InvocationReply {
    pub value: i32,
    pub output: Vec<OutputRecord>,
    pub logs: Vec<String>,
    pub usage: Usage,
}
impl Drop for InvocationReply {
    fn drop(&mut self) {
        for log in &mut self.logs {
            log.zeroize();
        }
    }
}
#[derive(Serialize, Deserialize)]
pub enum Response {
    Installed(Declaration),
    Ok,
    Started(RequestId),
    Completed(InvocationReply),
    Swapped(SwapReport),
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
#[cfg(unix)]
pub async fn run_host_loop(
    mut stream: rtk_ipc::AuthenticatedUnixStream,
    tokens: rtk_ipc::TokenRegistry,
    host: std::sync::Arc<dyn ExtensionHost>,
    signer: VerifyingKey,
    services: HostServices,
    sandbox_constructed: bool,
) -> Result<()> {
    let isolated = IsolatedProcess::from_authenticated_supervisor(&stream, sandbox_constructed)?;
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
                    instance: id,
                    package,
                    pin,
                    budgets,
                } => {
                    if instance.is_some() {
                        Response::Refused(Error::Refused(Outcome::PolicyDenied))
                    } else if budgets.invocation.output > rtk_ipc::MAX_FRAME_SIZE as u64 / 2 {
                        Response::Refused(Error::Invalid(Invalid::Limits))
                    } else {
                        match compile(&host, package, signer, pin, Placement::Isolated(isolated))
                            .await
                            .and_then(|module| {
                                ExtensionInstance::install(
                                    id,
                                    module,
                                    Placement::Isolated(isolated),
                                    budgets,
                                    services.clone(),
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
                                match inst.prepare(scope, input.into_input()) {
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
                        Command::Collect { request } => match tasks.remove(&request) {
                            None => Response::Refused(Error::Refused(Outcome::NotFound)),
                            Some(task) => match task.await.map_err(|_| Error::Host)? {
                                Ok(out) => Response::Completed(InvocationReply {
                                    value: out.value,
                                    output: out
                                        .output
                                        .into_iter()
                                        .map(|mut o| OutputRecord {
                                            provenance: o.provenance,
                                            trust_floor: o.trust_floor,
                                            kind: o.kind,
                                            bytes: std::mem::take(&mut *o.bytes),
                                        })
                                        .collect(),
                                    logs: out.logs,
                                    usage: out.usage,
                                }),
                                Err(e) => Response::Refused(e),
                            },
                        },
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
#[cfg(unix)]
fn unit(result: Result<()>) -> Response {
    match result {
        Ok(()) => Response::Ok,
        Err(e) => Response::Refused(e),
    }
}

#[cfg(unix)]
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
