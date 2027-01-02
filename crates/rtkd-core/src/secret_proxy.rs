//! Custodian-owned proxy transport. Only credential-free requests, passports and scrubbed
//! results cross the supervisor channel; the loopback listener retains its network namespace.
//! The confined tool's output socket is handed to the custodian's session with the listener, so
//! its stdout and stderr reach the endpoint only scrubbed (§7.11 scrubbing, §17.5).
use crate::{
    Error, Result,
    custody::control::{self, WAIT, read, write},
};
use rtk_crypto::VerifyingKey;
use rtk_custodian::{
    Custodian, UseLedgerEntry,
    protocol::{UseAnswer, UseCall},
    sidecar::{EgressProxy, ProxyInfo, ProxyPermit, ToolConnections, authorization_channel},
};
use rtk_env::log::{Step, note};
use rtk_ipc::{ClientToken, LocalStream, PeerListener, TokenRegistry};
use rtk_proto::Signed;
use rtk_types::{Outcome, SecretHandleId, Timestamp};
use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use std::net::TcpListener;
use std::{future::Future, path::Path, sync::Arc};
use tokio::sync::Mutex;
#[cfg(not(target_os = "linux"))]
use {
    crate::sandbox::{
        SandboxRequest, ToolBootstrap,
        machine::{Machine, Runtime},
    },
    std::net::SocketAddr,
};

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct ProxyRequest {
    pub on_behalf_of: Option<rtk_types::PrincipalId>,
    pub handle: SecretHandleId,
    pub use_name: String,
    pub cell_key: VerifyingKey,
    pub expires: Timestamp,
}
/// A tool request awaiting the gate's decision. The request itself stays in custody (§17.5):
/// the gate learns its origin and digests for the exact passport content and the journaled
/// approval, and for a typed use the parameters the tool asked for.
#[derive(Serialize, Deserialize)]
pub(crate) struct ProxyUse {
    /// The clause the request is for: the session's own, or the operation a typed use names.
    pub use_name: String,
    pub origin: String,
    pub content_digest: Option<[u8; 32]>,
    pub approval_digest: Option<[u8; 32]>,
    /// What a person has to confirm of this very request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change: Option<Box<rtk_custodian::protocol::AuthorityChange>>,
    pub parameters: Option<rtk_custodian::adapter::ParamMap>,
    pub credential_required: bool,
}
/// The tool's stdout and stderr as its session scrubbed them, and the use-ledger records of the
/// value's echoes: in what the tool sent, and in the output itself.
#[derive(Serialize, Deserialize)]
pub(crate) struct ScrubbedOutput {
    #[serde(with = "serde_bytes")]
    pub output: Vec<u8>,
    pub echoes: Vec<Signed<UseLedgerEntry>>,
    /// The refusal the run ends with ([`rtk_custodian::sidecar::ToolOutput::refused`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<Outcome>,
    /// Why requests for the credential never became a `ProxyUse`, each reason once.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refusals: Vec<Outcome>,
    /// How the tool ended, where the custodian holds its machine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit: Option<i32>,
}
/// What the custodian's session tells the gate: a request needing its one decision, or, once
/// the tool's output ended, that output scrubbed (or why it is withheld). The session then ends.
#[derive(Serialize, Deserialize)]
pub(crate) enum ProxyEvent {
    Use(ProxyUse),
    Output(Box<std::result::Result<ScrubbedOutput, Outcome>>),
}
#[derive(Serialize, Deserialize)]
enum Decision {
    /// Run a sequenced use's checks for this exact pending request, performing nothing.
    Preflight(Box<UseCall>),
    Permit(Box<UseCall>),
    Refuse(Outcome),
}

#[derive(Clone)]
pub(crate) struct ProxyConnection {
    pub info: ProxyInfo,
    stream: Arc<Mutex<LocalStream>>,
}
impl ProxyConnection {
    /// Let the tool in the custodian's machine start.
    #[cfg(not(target_os = "linux"))]
    pub async fn release(&self, bootstrap: &ToolBootstrap) -> Result<()> {
        write(&mut *self.stream.lock().await, bootstrap).await
    }
    /// Open the session with the confined tool's proxy listener and its output socket; the gate
    /// keeps neither, and reads the tool's output only from the session, scrubbed.
    #[cfg(target_os = "linux")]
    pub async fn connect(
        socket: &Path,
        custodian_uid: u32,
        token: ClientToken,
        listener: TcpListener,
        output: std::os::unix::net::UnixStream,
    ) -> Result<Self> {
        let stream = control::connect(socket, custodian_uid, token).await?;
        let std_stream = stream.into_std()?;
        let std_stream = tokio::task::spawn_blocking(move || {
            std_stream.set_nonblocking(false)?;
            std_stream.set_write_timeout(Some(WAIT))?;
            crate::descriptor::send(&std_stream, &listener)?;
            crate::descriptor::send_output(&std_stream, &output)?;
            drop((listener, output));
            std_stream.set_nonblocking(true)?;
            Ok::<_, Error>(std_stream)
        })
        .await
        .map_err(|_| Error::refused(Outcome::Failed, "proxy descriptor task"))??;
        let mut stream = LocalStream::from_std(std_stream)?;
        let answer: std::result::Result<ProxyInfo, Outcome> = read(&mut stream, WAIT).await?;
        let info = answer.map_err(|outcome| Error::refused(outcome, "proxy session"))?;
        Ok(Self {
            info,
            stream: Arc::new(Mutex::new(stream)),
        })
    }
    pub async fn next_event(&self) -> Result<ProxyEvent> {
        // No use is in progress here, so an ended session leaves none in doubt.
        read(&mut *self.stream.lock().await, WAIT)
            .await
            .map_err(|error| match error {
                Error::Ipc(rtk_ipc::IpcError::UnexpectedEof) => Error::refused(
                    Outcome::TargetUnavailable,
                    "the custodian ended the tool's session",
                ),
                error => error,
            })
    }
    pub async fn authorize(
        &self,
        call: UseCall,
        gate: Option<control::Gate<'_>>,
    ) -> Result<UseAnswer> {
        let mut stream = self.stream.lock().await;
        write(&mut stream, &Decision::Permit(Box::new(call))).await?;
        // A lost or unreadable reply after sending the permit cannot prove
        // whether the custodian performed the use.
        control::receive(&mut stream, self.info.request_deadline(), gate)
            .await
            .map_err(|error| match error {
                Error::Refused {
                    outcome: Outcome::TimedOut,
                    ..
                } => error,
                _ => Error::refused(
                    Outcome::OutcomeUnknown { reason: None },
                    "proxy use completion",
                ),
            })
    }
    /// A sequenced use's reserve preflight for the pending request, whose content only the
    /// custodian's session holds: `None` when this use's winner is already held in custody.
    pub async fn preflight(&self, call: UseCall) -> Result<Option<UseAnswer>> {
        let mut stream = self.stream.lock().await;
        write(&mut stream, &Decision::Preflight(Box::new(call))).await?;
        let answer: std::result::Result<Option<UseAnswer>, Outcome> =
            read(&mut stream, WAIT).await?;
        answer.map_err(|outcome| Error::refused(outcome, "sequenced use preflight"))
    }
    pub async fn refuse(&self, outcome: Outcome) -> Result<()> {
        write(&mut *self.stream.lock().await, &Decision::Refuse(outcome)).await
    }
}

/// A tool that waits in a machine the custodian started, before it has a session.
#[cfg(not(target_os = "linux"))]
pub(crate) struct MachineSession {
    stream: LocalStream,
}
#[cfg(not(target_os = "linux"))]
impl MachineSession {
    pub async fn connect(
        socket: &Path,
        custodian_uid: u32,
        token: ClientToken,
    ) -> Result<(Self, crate::sandbox::SandboxEvidence)> {
        let mut stream = control::connect(socket, custodian_uid, token).await?;
        let started: std::result::Result<SocketAddr, (Outcome, String)> =
            read(&mut stream, MACHINE).await?;
        started.map_err(|(outcome, reason)| Error::Explained { outcome, reason })?;
        Ok((
            Self { stream },
            crate::sandbox::SandboxEvidence::seen_by_custodian(),
        ))
    }
    /// Open the tool's session. The tool still waits, for [`ProxyConnection::release`].
    pub async fn open(mut self, request: &ProxyRequest) -> Result<ProxyConnection> {
        write(&mut self.stream, request).await?;
        let answer: std::result::Result<ProxyInfo, Outcome> = read(&mut self.stream, WAIT).await?;
        Ok(ProxyConnection {
            info: answer.map_err(|outcome| Error::refused(outcome, "proxy session"))?,
            stream: Arc::new(Mutex::new(self.stream)),
        })
    }
}
/// How long a machine may take to start, and its gate to prepare the session meanwhile.
#[cfg(not(target_os = "linux"))]
const MACHINE: std::time::Duration = std::time::Duration::from_secs(180);
/// How long the word of a tool's end may take after its output ended.
#[cfg(not(target_os = "linux"))]
const END: std::time::Duration = std::time::Duration::from_secs(5);

/// What a session is opened for: a tool whose descriptors the gate hands over, or one to start.
#[cfg(target_os = "linux")]
pub(crate) type Asked = ProxyRequest;
#[cfg(not(target_os = "linux"))]
pub(crate) type Asked = SandboxRequest;

pub(crate) struct ProxyServer {
    listener: PeerListener,
    tokens: TokenRegistry,
    custodian: Custodian,
    request: Asked,
}
impl ProxyServer {
    pub async fn bind(
        socket: &Path,
        uid: u32,
        tokens: TokenRegistry,
        custodian: Custodian,
        request: Asked,
    ) -> Result<Self> {
        Ok(Self {
            listener: PeerListener::bind(socket, uid).await?,
            tokens,
            custodian,
            request,
        })
    }
    pub async fn run(self, shutdown: impl Future<Output = ()>) -> Result<()> {
        tokio::pin!(shutdown);
        let work = async {
            #[cfg_attr(target_os = "linux", expect(unused_mut))]
            let mut stream = control::accept(&self.listener, &self.tokens).await?;
            #[cfg(not(target_os = "linux"))]
            let (mut machine, request, connections) = start(&mut stream, self.request).await?;
            #[cfg(target_os = "linux")]
            let request = self.request;
            #[cfg(target_os = "linux")]
            let std_stream = stream.into_std()?;
            #[cfg(target_os = "linux")]
            let (std_stream, listener, output) = tokio::task::spawn_blocking(move || {
                std_stream.set_nonblocking(false)?;
                std_stream.set_read_timeout(Some(WAIT))?;
                let listener = crate::descriptor::receive(&std_stream)?;
                let output = crate::descriptor::receive_output(&std_stream)?;
                std_stream.set_nonblocking(true)?;
                Ok::<_, Error>((std_stream, listener, output))
            })
            .await
            .map_err(|_| Error::refused(Outcome::Failed, "proxy descriptor task"))??;
            #[cfg(target_os = "linux")]
            let connections =
                ToolConnections::Listener(tokio::net::TcpListener::from_std(listener)?);
            #[cfg(target_os = "linux")]
            let mut stream = LocalStream::from_std(std_stream)?;
            let (send, mut requests) = authorization_channel();
            let custodian = self.custodian.clone();
            let proxy = EgressProxy::new(
                self.custodian,
                connections,
                request.handle,
                request.use_name,
                request.cell_key,
                request.expires,
                request.on_behalf_of,
                send,
            )
            .await;
            let proxy = match proxy {
                Ok(proxy) => proxy,
                Err(error) => {
                    write(
                        &mut stream,
                        &std::result::Result::<ProxyInfo, Outcome>::Err(error.outcome),
                    )
                    .await?;
                    return Ok(());
                }
            };
            write(
                &mut stream,
                &std::result::Result::<ProxyInfo, Outcome>::Ok(proxy.info().clone()),
            )
            .await?;
            let completion_wait = proxy.info().request_deadline();
            // Only this session reads the tool's stdout and stderr; they leave it scrubbed.
            let collector = proxy.output_collector();
            #[cfg(target_os = "linux")]
            let output = tokio::net::UnixStream::from_std(output)?;
            #[cfg(not(target_os = "linux"))]
            let output = machine.release(&read(&mut stream, WAIT).await?).await?;
            let collecting = collector.collect(output);
            tokio::pin!(collecting);
            let serve = proxy.serve(std::future::pending());
            tokio::pin!(serve);
            loop {
                let pending = tokio::select! {
                    result = &mut serve => { result.map_err(super::custody::domain)?; break; },
                    collected = &mut collecting => {
                        #[cfg(target_os = "linux")]
                        let exit = None;
                        #[cfg(not(target_os = "linux"))]
                        let exit = end(&mut machine).await;
                        let event = ProxyEvent::Output(Box::new(
                            collected
                                .map(|collected| ScrubbedOutput {
                                    output: collected.output,
                                    echoes: collected.echoes,
                                    refused: collected.refused,
                                    refusals: collected.refusals,
                                    exit,
                                })
                                .map_err(|error| error.outcome),
                        ));
                        write(&mut stream, &event).await?;
                        break;
                    },
                    pending = requests.recv() => match pending { Some(pending) => pending, None => break },
                };
                write(
                    &mut stream,
                    &ProxyEvent::Use(ProxyUse {
                        use_name: pending.use_name.clone(),
                        origin: pending.origin.clone(),
                        content_digest: pending.content_digest,
                        approval_digest: pending.approval_digest,
                        change: pending.change.clone().map(Box::new),
                        parameters: pending.parameters.clone(),
                        credential_required: pending.credential_required,
                    }),
                )
                .await?;
                // Preflights for this request run here, where its content is; then its one
                // decision follows.
                let decision = loop {
                    match read(&mut stream, WAIT).await? {
                        Decision::Preflight(mut call) => {
                            let answer = if pending.credential_required
                                && call.passport.statement.use_name == pending.use_name
                                && call.content.is_none()
                            {
                                call.content = pending.content.clone().map(Into::into);
                                custodian
                                    .preflight_reserve(*call)
                                    .await
                                    .map_err(|error| error.outcome)
                            } else {
                                Err(Outcome::HeaderMismatch)
                            };
                            write(&mut stream, &answer).await?;
                        }
                        Decision::Refuse(outcome) => break Err(outcome),
                        Decision::Permit(call) => break Ok(call),
                    }
                };
                match decision {
                    Err(outcome) => {
                        let _ = pending
                            .authorize
                            .send(Err(rtk_custodian::Error::from(outcome)));
                    }
                    Ok(call) => {
                        let refused = |outcome| UseAnswer {
                            result: rtk_proto::UseResult::Refused(outcome),
                            ledger: None,
                            reserve: None,
                            retry_ready: false,
                            before_call: false,
                        };
                        let answer = async {
                            if pending
                                .authorize
                                .send(Ok(ProxyPermit::Credential(call)))
                                .is_err()
                            {
                                // The tool went away before the handler received permission.
                                refused(Outcome::TargetUnavailable)
                            } else {
                                match tokio::time::timeout(completion_wait, pending.completed).await
                                {
                                    Ok(Ok(answer)) => answer,
                                    Ok(Err(_)) => refused(Outcome::OutcomeUnknown { reason: None }),
                                    Err(_) => refused(Outcome::TimedOut),
                                }
                            }
                        };
                        control::complete(&mut stream, pending.ready, answer).await?;
                    }
                }
            }
            Ok::<_, Error>(())
        };
        // A session disconnect or timeout closes only that session, never the custodian role.
        tokio::select! {
            () = &mut shutdown => {},
            ended = work => if let Err(error) = ended {
                note!(Warn, Step::Tool, "a tool's session ended early", outcome = rtk_types::HasOutcome::outcome(&error));
            },
        }
        Ok(())
    }
}

/// Start the asked program in a machine and say so, then take the session the gate opens for it.
#[cfg(not(target_os = "linux"))]
async fn start(
    stream: &mut LocalStream,
    program: SandboxRequest,
) -> Result<(Machine, ProxyRequest, ToolConnections)> {
    use rtk_types::HasOutcome;
    let started = match Runtime::of_daemon() {
        Ok(runtime) => runtime.launch(program).await,
        Err(error) => Err(error),
    };
    let mut machine = match started {
        Ok(machine) => machine,
        Err(error) => {
            let reason = error.reason().unwrap_or("virtual machine").to_owned();
            let refused = (error.outcome(), reason);
            write(stream, &std::result::Result::<SocketAddr, _>::Err(refused)).await?;
            return Err(error);
        }
    };
    let address = machine.address();
    write(
        stream,
        &std::result::Result::<_, (Outcome, String)>::Ok(address),
    )
    .await?;
    let opened = machine
        .connections()
        .ok_or_else(|| Error::malformed("machine started twice"))?;
    let request = read(stream, MACHINE).await?;
    Ok((
        machine,
        request,
        ToolConnections::Machine { address, opened },
    ))
}

/// The exit code of the machine's program, whose output has ended.
#[cfg(not(target_os = "linux"))]
async fn end(machine: &mut Machine) -> Option<i32> {
    let ended = async {
        loop {
            match machine.try_wait() {
                Ok(None) => tokio::time::sleep(std::time::Duration::from_millis(20)).await,
                Ok(Some(ended)) => return ended.code,
                Err(_) => return None,
            }
        }
    };
    let code = tokio::time::timeout(END, ended).await.ok().flatten();
    machine.terminate().await;
    code
}
