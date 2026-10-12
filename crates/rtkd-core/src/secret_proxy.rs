//! Custodian-owned proxy transport. Only credential-free requests, passports and scrubbed
//! results cross the supervisor channel; the loopback listener retains its network namespace.
use crate::{Error, Result};
use rtk_crypto::VerifyingKey;
use rtk_custodian::{
    Custodian,
    protocol::{UseAnswer, UseCall},
    sidecar::{EgressProxy, HttpUse, ProxyInfo, ProxyPermit, authorization_channel},
};
use rtk_ipc::{ClientToken, TokenRegistry, UnixPeerListener};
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
#[derive(Serialize, Deserialize)]
pub(crate) struct ProxyUse {
    pub request: HttpUse,
    pub credential_required: bool,
}
#[derive(Serialize, Deserialize)]
enum Decision {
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
    pub async fn connect(socket: &Path, token: ClientToken, listener: TcpListener) -> Result<Self> {
        let mut stream = UnixStream::connect(socket).await?;
        if rtk_ipc::peer_credentials(&stream)?.uid != nix::unistd::geteuid().as_raw() {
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
    pub async fn pending(&self) -> Result<ProxyUse> {
        read(&mut *self.stream.lock().await).await
    }
    pub async fn authorize(&self, call: UseCall) -> Result<UseAnswer> {
        let mut stream = self.stream.lock().await;
        write(&mut stream, &Decision::Permit(Box::new(call))).await?;
        read(&mut stream).await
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
            let (std_stream, listener) = tokio::task::spawn_blocking(move || {
                std_stream.set_nonblocking(false)?;
                std_stream.set_read_timeout(Some(WAIT))?;
                let listener = crate::descriptor::receive(&std_stream)?;
                std_stream.set_nonblocking(true)?;
                Ok::<_, Error>((std_stream, listener))
            })
            .await
            .map_err(|_| Error::refused(Outcome::Failed, "proxy descriptor task"))??;
            let mut stream = UnixStream::from_std(std_stream)?;
            let (send, mut requests) = authorization_channel();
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
            let serve = proxy.serve(std::future::pending());
            tokio::pin!(serve);
            loop {
                let pending = tokio::select! {
                    result = &mut serve => { result.map_err(super::custody::domain)?; break; },
                    pending = requests.recv() => match pending { Some(pending) => pending, None => break },
                };
                write(
                    &mut stream,
                    &ProxyUse {
                        request: pending.request,
                        credential_required: pending.credential_required,
                    },
                )
                .await?;
                match read(&mut stream).await? {
                    Decision::Refuse(outcome) => {
                        let _ = pending
                            .authorize
                            .send(Err(rtk_custodian::Error::from(outcome)));
                    }
                    Decision::Permit(call) => {
                        let _ = pending.authorize.send(Ok(ProxyPermit::Credential(call)));
                        let answer = tokio::time::timeout(WAIT, pending.completed)
                            .await
                            .map_err(|_| Error::refused(Outcome::TimedOut, "proxy use completion"))?
                            .map_err(|_| {
                                Error::refused(
                                    Outcome::OutcomeUnknown { reason: None },
                                    "proxy use completion",
                                )
                            })?;
                        write(&mut stream, &answer).await?;
                    }
                }
            }
            Ok::<_, Error>(())
        };
        // A session disconnect or timeout closes only that session, never the custodian role.
        tokio::select! { () = &mut shutdown => {}, _ = work => {} }
        Ok(())
    }
}
