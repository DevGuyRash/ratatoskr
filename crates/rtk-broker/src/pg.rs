//! PostgreSQL connection pools over TLS 1.3 (`rtk-store-pg` refuses any TCP session that is not
//! TLS 1.3). The server certificate must chain to the configured CA; nothing else is trusted.

use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use deadpool_postgres::{Manager, Pool, Runtime};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_postgres::tls::{ChannelBinding, MakeTlsConnect, TlsConnect, TlsStream};
use tokio_postgres::{Config, Socket};

use crate::error::{BrokerError, BrokerResult};

/// A pool of `size` connections for `conninfo`, verifying the server against the CA in `ca`.
pub fn pool(conninfo: &str, ca: &Path, size: usize) -> BrokerResult<Pool> {
    let pem = std::fs::read(ca)
        .map_err(|e| BrokerError::Config(format!("cannot read {}: {e}", ca.display())))?;
    let mut roots = Vec::new();
    for cert in CertificateDer::pem_slice_iter(&pem) {
        roots.push(cert.map_err(|_| BrokerError::Config("malformed CA certificate".into()))?);
    }
    pool_with_roots(conninfo, roots, size)
}

/// A pool trusting exactly `roots`.
pub fn pool_with_roots(
    conninfo: &str,
    roots: Vec<CertificateDer<'static>>,
    size: usize,
) -> BrokerResult<Pool> {
    let mut config: Config = conninfo
        .parse()
        .map_err(|_| BrokerError::Config("malformed PostgreSQL connection string".into()))?;
    config.ssl_mode(tokio_postgres::config::SslMode::Require);
    let mut store = rustls::RootCertStore::empty();
    for root in roots {
        store
            .add(root)
            .map_err(|_| BrokerError::Config("unusable CA certificate".into()))?;
    }
    if store.is_empty() {
        return Err(BrokerError::Config("no CA certificate configured".into()));
    }
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|_| BrokerError::Config("TLS 1.3 unavailable".into()))?
    .with_root_certificates(store)
    .with_no_client_auth();
    Pool::builder(Manager::new(config, Connector(Arc::new(tls))))
        .max_size(size)
        .runtime(Runtime::Tokio1)
        .build()
        .map_err(|_| BrokerError::Config("cannot build PostgreSQL pool".into()))
}

#[derive(Clone)]
struct Connector(Arc<rustls::ClientConfig>);

struct Connect {
    config: Arc<rustls::ClientConfig>,
    name: rustls::pki_types::ServerName<'static>,
}

/// A TLS stream to PostgreSQL.
pub struct Stream(tokio_rustls::client::TlsStream<Socket>);

impl MakeTlsConnect<Socket> for Connector {
    type Stream = Stream;
    type TlsConnect = Connect;
    type Error = std::io::Error;
    fn make_tls_connect(&mut self, domain: &str) -> Result<Connect, Self::Error> {
        Ok(Connect {
            config: self.0.clone(),
            name: domain
                .to_owned()
                .try_into()
                .map_err(std::io::Error::other)?,
        })
    }
}

impl TlsConnect<Socket> for Connect {
    type Stream = Stream;
    type Error = std::io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Stream, std::io::Error>> + Send>>;
    fn connect(self, socket: Socket) -> Self::Future {
        Box::pin(async move {
            tokio_rustls::TlsConnector::from(self.config)
                .connect(self.name, socket)
                .await
                .map(Stream)
        })
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_read(cx, buf)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().0).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }
}

impl TlsStream for Stream {
    fn channel_binding(&self) -> ChannelBinding {
        ChannelBinding::none()
    }
}
