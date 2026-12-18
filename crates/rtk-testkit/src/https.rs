//! Serving an axum router over TLS 1.3 on a loopback port (shared by the fakes).

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::{Extension, Router};
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::TlsAcceptor;

use crate::tls::TestCa;

/// A running HTTPS server; dropping it stops the server and every open connection.
pub(crate) struct HttpsServer {
    addr: SocketAddr,
    task: JoinHandle<()>,
    spki: [u8; 32],
}

impl HttpsServer {
    /// Serves `router` on `127.0.0.1:<ephemeral>` with a certificate issued by `ca`.
    pub(crate) async fn start(ca: &TestCa, router: Router) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind a loopback port");
        let addr = listener.local_addr().expect("bound address");
        let certificate = ca.issue_localhost();
        let spki = rtk_net::tls::SpkiPin::from_certificate(certificate.chain()[0].as_ref())
            .expect("test certificate SPKI")
            .0;
        let acceptor = TlsAcceptor::from(Arc::new(certificate.server_config()));
        let task = tokio::spawn(accept_loop(listener, acceptor, router));
        Self { addr, task, spki }
    }

    /// `https://127.0.0.1:<port>`.
    pub(crate) fn base_url(&self) -> String {
        format!("https://{}", self.addr)
    }
    pub(crate) fn spki(&self) -> [u8; 32] {
        self.spki
    }
}

/// Closes the connection a request arrived on, without a response. Every request carries one
/// (a handler takes `Extension<CloseConnection>`).
#[derive(Clone)]
pub(crate) struct CloseConnection(Arc<Notify>);

impl CloseConnection {
    /// Closes the connection; the handler that calls it never answers.
    pub(crate) fn now(&self) {
        self.0.notify_one();
    }
}

impl Drop for HttpsServer {
    fn drop(&mut self) {
        // Aborting the accept loop drops its JoinSet, which aborts every connection task.
        self.task.abort();
    }
}

async fn accept_loop(listener: TcpListener, acceptor: TlsAcceptor, router: Router) {
    let mut connections = JoinSet::new();
    loop {
        while connections.try_join_next().is_some() {}
        let tcp = match listener.accept().await {
            Ok((tcp, _peer)) => tcp,
            Err(_) => {
                // Transient accept failures (for example EMFILE): back off briefly.
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            }
        };
        // A TLS ticket and the first response can be separate short writes.
        // Avoid measuring the peer's delayed ACK timer in loopback workloads.
        tcp.set_nodelay(true).expect("disable Nagle on loopback");
        let acceptor = acceptor.clone();
        let close = Arc::new(Notify::new());
        let service = TowerToHyperService::new(
            router
                .clone()
                .layer(Extension(CloseConnection(Arc::clone(&close)))),
        );
        connections.spawn(async move {
            let Ok(tls) = acceptor.accept(tcp).await else {
                return;
            };
            let serve = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(tls), service);
            // A connection error only ends this connection; the client sees it. Closing it on
            // request drops the socket mid-request, so the client gets no response.
            tokio::select! {
                _ = serve => {}
                () = close.notified() => {}
            }
        });
    }
}
