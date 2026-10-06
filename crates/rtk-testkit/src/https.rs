//! Serving an axum router over TLS 1.3 on a loopback port (shared by the fakes).

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::TlsAcceptor;

use crate::tls::TestCa;

/// A running HTTPS server; dropping it stops the server and every open connection.
pub(crate) struct HttpsServer {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl HttpsServer {
    /// Serves `router` on `127.0.0.1:<ephemeral>` with a certificate issued by `ca`.
    pub(crate) async fn start(ca: &TestCa, router: Router) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind a loopback port");
        let addr = listener.local_addr().expect("bound address");
        let acceptor = TlsAcceptor::from(Arc::new(ca.issue_localhost().server_config()));
        let task = tokio::spawn(accept_loop(listener, acceptor, router));
        Self { addr, task }
    }

    /// `https://127.0.0.1:<port>`.
    pub(crate) fn base_url(&self) -> String {
        format!("https://{}", self.addr)
    }

    pub(crate) fn addr(&self) -> SocketAddr {
        self.addr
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
        let acceptor = acceptor.clone();
        let service = TowerToHyperService::new(router.clone());
        connections.spawn(async move {
            let Ok(tls) = acceptor.accept(tcp).await else {
                return;
            };
            // A connection error only ends this connection; the client sees it.
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(tls), service)
                .await;
        });
    }
}
