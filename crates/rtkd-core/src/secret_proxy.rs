//! Custodian-owned proxy transport. Only credential-free requests, passports and scrubbed
//! results cross the supervisor channel; the loopback listener retains its network namespace.
//! The confined tool's output socket is handed to the custodian's session with the listener, so
//! its stdout and stderr reach the endpoint only scrubbed (§7.11 scrubbing, §17.5).
use crate::{Error, Result};
use rtk_crypto::VerifyingKey;
use rtk_custodian::{
    Custodian, UseLedgerEntry,
    protocol::{UseAnswer, UseCall},
    sidecar::{EgressProxy, ProxyInfo, ProxyPermit, authorization_channel},
};
use rtk_ipc::{ClientToken, TokenRegistry, UnixPeerListener};
use rtk_proto::Signed;
use rtk_types::{Outcome, SecretHandleId, Timestamp};
use serde::{Deserialize, Serialize};
use std::{future::Future, net::TcpListener, path::Path, sync::Arc, time::Duration};
use tokio::{net::UnixStream, sync::Mutex};

const WAIT: Duration = Duration::from_secs(30);

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct ProxyRequest {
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

async fn write<T: Serialize>(stream: &mut UnixStream, value: &T) -> Result<()> {
    let bytes = rtk_codec::to_vec(value).map_err(super::custody::domain)?;
    tokio::time::timeout(
        WAIT,
        rtk_ipc::write_frame(stream, &bytes, rtk_custodian::protocol::MAX_CALL_BYTES),
    )
    .await
    .map_err(|_| Error::refused(Outcome::TimedOut, "proxy control write"))??;
    Ok(())
}
async fn read<T: for<'de> Deserialize<'de> + Serialize>(stream: &mut UnixStream) -> Result<T> {
    let bytes = tokio::time::timeout(
        WAIT,
        rtk_ipc::read_frame(stream, rtk_custodian::protocol::MAX_CALL_BYTES),
    )
    .await
    .map_err(|_| Error::refused(Outcome::TimedOut, "proxy control read"))??;
    rtk_codec::from_slice_with_limits(
        &bytes,
        rtk_codec::Limits {
            max_size: rtk_custodian::protocol::MAX_CALL_BYTES,
            max_depth: 48,
            max_seq_len: 65536,
        },
    )
    .map_err(|_| Error::malformed("proxy control record"))
}

#[derive(Clone)]
pub(crate) struct ProxyConnection {
    pub info: ProxyInfo,
    stream: Arc<Mutex<UnixStream>>,
}
impl ProxyConnection {
    /// Open the session with the confined tool's proxy listener and its output socket; the gate
    /// keeps neither, and reads the tool's output only from the session, scrubbed.
    pub async fn connect(
        socket: &Path,
        custodian_uid: u32,
        token: ClientToken,
        listener: TcpListener,
        output: std::os::unix::net::UnixStream,
    ) -> Result<Self> {
        let mut stream = UnixStream::connect(socket).await?;
        if rtk_ipc::peer_credentials(&stream)?.uid != custodian_uid {
            return Err(Error::denied("proxy peer"));
        }
        rtk_ipc::write_frame(
            &mut stream,
            token.authorization_header().as_str().as_bytes(),
            256,
        )
        .await?;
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
        let mut stream = UnixStream::from_std(std_stream)?;
        let answer: std::result::Result<ProxyInfo, Outcome> = read(&mut stream).await?;
        let info = answer.map_err(|outcome| Error::refused(outcome, "proxy session"))?;
        Ok(Self {
            info,
            stream: Arc::new(Mutex::new(stream)),
        })
    }
    pub async fn next_event(&self) -> Result<ProxyEvent> {
        // No use is in progress here, so an ended session leaves none in doubt.
        read(&mut *self.stream.lock().await)
            .await
            .map_err(|error| match error {
                Error::Ipc(rtk_ipc::IpcError::UnexpectedEof) => Error::refused(
                    Outcome::TargetUnavailable,
                    "the custodian ended the tool's session",
                ),
                error => error,
            })
    }
    pub async fn authorize(&self, call: UseCall) -> Result<UseAnswer> {
        let mut stream = self.stream.lock().await;
        write(&mut stream, &Decision::Permit(Box::new(call))).await?;
        // A lost or unreadable reply after sending the permit cannot prove
        // whether the custodian performed the use.
        read(&mut stream).await.map_err(|error| match error {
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
        let answer: std::result::Result<Option<UseAnswer>, Outcome> = read(&mut stream).await?;
        answer.map_err(|outcome| Error::refused(outcome, "sequenced use preflight"))
    }
    pub async fn refuse(&self, outcome: Outcome) -> Result<()> {
        write(&mut *self.stream.lock().await, &Decision::Refuse(outcome)).await
    }
}

pub(crate) struct ProxyServer {
    listener: UnixPeerListener,
    tokens: TokenRegistry,
    custodian: Custodian,
    request: ProxyRequest,
}
impl ProxyServer {
    pub async fn bind(
        socket: &Path,
        uid: u32,
        tokens: TokenRegistry,
        custodian: Custodian,
        request: ProxyRequest,
    ) -> Result<Self> {
        Ok(Self {
            listener: UnixPeerListener::bind(socket, uid).await?,
            tokens,
            custodian,
            request,
        })
    }
    pub async fn run(self, shutdown: impl Future<Output = ()>) -> Result<()> {
        tokio::pin!(shutdown);
        let work = async {
            let (mut stream, _) = tokio::time::timeout(WAIT, self.listener.accept())
                .await
                .map_err(|_| Error::refused(Outcome::TimedOut, "proxy accept"))??;
            let token = rtk_ipc::read_secret_frame(&mut stream, 256).await?;
            let header =
                std::str::from_utf8(&token).map_err(|_| Error::denied("proxy authentication"))?;
            self.tokens.verify_authorization(header)?;
            drop(token);
            let std_stream = stream.into_std()?;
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
            let mut stream = UnixStream::from_std(std_stream)?;
            let (send, mut requests) = authorization_channel();
            let custodian = self.custodian.clone();
            let proxy = EgressProxy::new(
                self.custodian,
                tokio::net::TcpListener::from_std(listener)?,
                self.request.handle,
                self.request.use_name,
                self.request.cell_key,
                self.request.expires,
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
            // Only this session reads the tool's stdout and stderr; they leave it scrubbed.
            let collector = proxy.output_collector();
            let output = UnixStream::from_std(output)?;
            let collecting = collector.collect(output);
            tokio::pin!(collecting);
            let serve = proxy.serve(std::future::pending());
            tokio::pin!(serve);
            loop {
                let pending = tokio::select! {
                    result = &mut serve => { result.map_err(super::custody::domain)?; break; },
                    collected = &mut collecting => {
                        let event = ProxyEvent::Output(Box::new(
                            collected
                                .map(|collected| ScrubbedOutput {
                                    output: collected.output,
                                    echoes: collected.echoes,
                                    refused: collected.refused,
                                    refusals: collected.refusals,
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
                        parameters: pending.parameters.clone(),
                        credential_required: pending.credential_required,
                    }),
                )
                .await?;
                // Preflights for this request run here, where its content is; then its one
                // decision follows.
                let decision = loop {
                    match read(&mut stream).await? {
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
                            before_call: false,
                        };
                        let answer = if pending
                            .authorize
                            .send(Ok(ProxyPermit::Credential(call)))
                            .is_err()
                        {
                            // The tool went away before the handler received permission.
                            refused(Outcome::TargetUnavailable)
                        } else {
                            match tokio::time::timeout(WAIT, pending.completed).await {
                                Ok(Ok(answer)) => answer,
                                Ok(Err(_)) => refused(Outcome::OutcomeUnknown { reason: None }),
                                Err(_) => refused(Outcome::TimedOut),
                            }
                        };
                        write(&mut stream, &answer).await?;
                    }
                }
            }
            Ok::<_, Error>(())
        };
        // A session disconnect or timeout closes only that session, never the custodian role.
        tokio::select! {
            () = &mut shutdown => {},
            ended = work => if let Err(error) = ended {
                tracing::warn!(target: "rtk_service", %error, "a tool's session ended early");
            },
        }
        Ok(())
    }
}
