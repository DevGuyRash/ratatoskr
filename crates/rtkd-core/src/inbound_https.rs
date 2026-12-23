//! The HTTPS listener of a process that takes requests from outside the host (PRD §17.3 I-1,
//! §7.6 witnesses): TLS 1.3 ends here, in the process that reads the request, so whatever carries
//! the connection to it sees only its server name, addresses and sizes.
use crate::{Error, Result};
use axum::Router;
use rtk_types::Outcome;
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio::{net::TcpListener, task::JoinSet};
use tokio_rustls::rustls;
use tokio_util::sync::CancellationToken;

/// Connections served at once; more wait in the listener's own queue.
const CONNECTIONS: usize = 32;

/// Where an operator lets this process listen, and the certificate it presents. The certificate is
/// for a name the operator controls: the host of a broker could obtain one for a name of its own
/// (PRD §17.3 I-1).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerConfig {
    pub listen: SocketAddr,
    /// The certificate chain and its PKCS#8 key, in PEM. The key file must be the process's own.
    pub certificate: PathBuf,
    pub key: PathBuf,
}
impl ListenerConfig {
    /// Read the certificate as it is now. A renewed certificate is presented to the next
    /// connection once the caller installs it.
    #[cfg(all(any(unix, windows), feature = "notify"))]
    pub(crate) fn tls(&self) -> Result<Arc<rustls::ServerConfig>> {
        let identity = rtk_net::tls::TlsIdentity::from_files(&self.certificate, &self.key)?;
        rtk_net::tls::server_config(&identity, None, Arc::new(rtk_env::SystemClock)).map_err(
            |error| {
                Error::refused(
                    rtk_types::HasOutcome::outcome(&error),
                    "listener certificate",
                )
            },
        )
    }
}
/// Serve `router` until `cancel`. `tls` gives the configuration each connection is accepted with.
pub(crate) async fn serve(
    listener: TcpListener,
    tls: impl Fn() -> Arc<rustls::ServerConfig>,
    router: Router,
    cancel: CancellationToken,
) -> Result<()> {
    let mut tasks = JoinSet::new();
    let result = loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break Ok(()),
            Some(result) = tasks.join_next(), if !tasks.is_empty() => { if result.is_err() { break Err(Error::refused(Outcome::Failed, "HTTPS connection task")); } },
            accepted = listener.accept(), if tasks.len() < CONNECTIONS => {
                let (stream, _) = match accepted { Ok(value) => value, Err(error) => break Err(error.into()) };
                let tls = tokio_rustls::TlsAcceptor::from(tls()); let router = router.clone(); let cancel = cancel.clone();
                tasks.spawn(async move {
                    let connection = async {
                        let stream = match tokio::time::timeout(Duration::from_secs(5), tls.accept(stream)).await { Ok(Ok(stream)) => stream, _ => return };
                        let mut builder = hyper::server::conn::http1::Builder::new();
                        builder.timer(hyper_util::rt::TokioTimer::new()).header_read_timeout(Duration::from_secs(10)).max_buf_size(32 * 1024);
                        let _ = builder.serve_connection(hyper_util::rt::TokioIo::new(stream), hyper_util::service::TowerToHyperService::new(router)).with_upgrades().await;
                    };
                    // HTTP state is discarded on cancellation/deadline, never resumed in place. A
                    // connection its handler upgraded is the handler's from then on.
                    tokio::select! { _ = cancel.cancelled() => {}, _ = tokio::time::timeout(Duration::from_secs(30), connection) => {} }
                });
            },
        }
    };
    cancel.cancel();
    tasks.shutdown().await;
    result
}
