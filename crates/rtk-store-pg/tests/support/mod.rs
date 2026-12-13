#![allow(dead_code)]
pub mod promotion;
use deadpool_postgres::{Manager, Pool, Runtime};
use rtk_testkit::{PgCluster, TestCa};
use std::future::Future;
use std::io::Write;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_postgres::tls::{ChannelBinding, MakeTlsConnect, TlsConnect, TlsStream};
use tokio_postgres::{Config, Socket};

#[derive(Clone)]
struct Connector(
    Arc<rustls::ClientConfig>,
    Option<Arc<std::sync::atomic::AtomicBool>>,
);
struct Connect {
    config: Arc<rustls::ClientConfig>,
    name: rustls::pki_types::ServerName<'static>,
    loss: Option<Arc<std::sync::atomic::AtomicBool>>,
}
struct Stream {
    inner: tokio_rustls::client::TlsStream<Socket>,
    loss: Option<Arc<std::sync::atomic::AtomicBool>>,
    awaiting_commit: bool,
    discarded: Vec<u8>,
}
impl MakeTlsConnect<Socket> for Connector {
    type Stream = Stream;
    type TlsConnect = Connect;
    type Error = std::io::Error;
    fn make_tls_connect(&mut self, domain: &str) -> Result<Connect, Self::Error> {
        Ok(Connect {
            config: self.0.clone(),
            loss: self.1.clone(),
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
                .map(|inner| Stream {
                    inner,
                    loss: self.loss,
                    awaiting_commit: false,
                    discarded: Vec::new(),
                })
        })
    }
}
impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if !this.awaiting_commit {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        // Consume the real server's CommandComplete then disconnect without relaying it.
        let mut bytes = [0u8; 8192];
        let mut read = ReadBuf::new(&mut bytes);
        match Pin::new(&mut this.inner).poll_read(cx, &mut read) {
            Poll::Ready(Ok(())) => {
                this.discarded.extend_from_slice(read.filled());
                if this.discarded.windows(7).any(|b| b == b"COMMIT\0") {
                    Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        "lost commit acknowledgement",
                    )))
                } else if read.filled().is_empty() || this.discarded.len() > 65536 {
                    Poll::Ready(Err(std::io::Error::other("commit response missing")))
                } else {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            }
            other => other,
        }
    }
}
impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = result
            && buf[..n].windows(7).any(|b| b == b"COMMIT\0")
            && this
                .loss
                .as_ref()
                .is_some_and(|f| f.swap(false, std::sync::atomic::Ordering::SeqCst))
        {
            this.awaiting_commit = true;
        }
        result
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
impl TlsStream for Stream {
    fn channel_binding(&self) -> ChannelBinding {
        ChannelBinding::none()
    }
}

pub struct TlsPools {
    ca: TestCa,
}
impl TlsPools {
    pub async fn configure(cluster: &mut PgCluster) -> Self {
        Self::configure_primary(cluster, false).await
    }
    pub async fn configure_primary(cluster: &mut PgCluster, asynchronous: bool) -> Self {
        let ca = TestCa::new();
        let cert = ca.issue_localhost();
        let dir = cluster.primary().data_dir().to_owned();
        let name = cluster.primary().name().to_owned();
        cluster.stop(&name).await;
        if asynchronous {
            std::fs::OpenOptions::new()
                .append(true)
                .open(dir.join("postgresql.conf"))
                .unwrap()
                .write_all(b"\nsynchronous_standby_names = ''\n")
                .unwrap();
        }
        std::fs::write(dir.join("server.crt"), cert.cert_pem()).unwrap();
        let key = dir.join("server.key");
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options
            .open(key)
            .unwrap()
            .write_all(cert.key_pem().as_bytes())
            .unwrap();
        std::fs::OpenOptions::new()
            .append(true)
            .open(dir.join("postgresql.conf"))
            .unwrap()
            .write_all(b"\nssl=on\nssl_min_protocol_version='TLSv1.3'\n")
            .unwrap();
        cluster.restart(&name).await;
        Self { ca }
    }
    pub fn pool_with_commit_loss(
        &self,
        mut config: Config,
        loss: Arc<std::sync::atomic::AtomicBool>,
    ) -> Pool {
        config.ssl_mode(tokio_postgres::config::SslMode::Require);
        Pool::builder(Manager::new(
            config,
            Connector(Arc::new(self.ca.client_config()), Some(loss)),
        ))
        .max_size(4)
        .runtime(Runtime::Tokio1)
        .build()
        .unwrap()
    }
    pub fn pool(&self, mut config: Config, size: usize) -> Pool {
        config.ssl_mode(tokio_postgres::config::SslMode::Require);
        Pool::builder(Manager::new(
            config,
            Connector(Arc::new(self.ca.client_config()), None),
        ))
        .max_size(size)
        .runtime(Runtime::Tokio1)
        .build()
        .unwrap()
    }
}

impl TlsPools {
    pub fn root(&self) -> Vec<u8> {
        self.ca.cert_der().to_vec()
    }
}
pub fn pool_from_root(mut config: Config, root: Vec<u8>) -> Pool {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(root))
        .unwrap();
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    config
        .ssl_mode(tokio_postgres::config::SslMode::Require)
        .options("-c lock_timeout=250ms");
    Pool::builder(Manager::new(config, Connector(Arc::new(tls), None)))
        .max_size(4)
        .runtime(Runtime::Tokio1)
        .build()
        .unwrap()
}
