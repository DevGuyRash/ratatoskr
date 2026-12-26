//! The in-test broker over PostgreSQL: a temporary rtk-testkit cluster serving TLS 1.3 only
//! (the PostgreSQL backend refuses cleartext), the primary store and the execution-evidence
//! journal in separate databases.

use std::future::Future;
use std::io::Write;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use deadpool_postgres::{Manager, Pool, Runtime};
use rtk_store_pg::{PostgresJournalStore, PostgresPrimaryStore};
use rtk_testkit::{PgCluster, TestCa};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_postgres::tls::{ChannelBinding, MakeTlsConnect, TlsConnect, TlsStream};
use tokio_postgres::{Config, Socket};

use super::{Pki, TestBroker};

pub type PgBroker = TestBroker<PostgresPrimaryStore, PostgresJournalStore>;

/// A broker over a fresh PostgreSQL cluster, or `None` when PostgreSQL is absent and
/// `RTK_ALLOW_SKIP_PG=1` allows skipping (the skip is reported). Keep the cluster alive as long
/// as the broker.
pub async fn broker(pki: &Pki) -> Option<(PgBroker, PgCluster)> {
    let (primary, journal, cluster) = stores().await?;
    let broker = TestBroker::new(
        pki.broker.clone(),
        primary,
        journal,
        pki.clock.clone(),
        pki.pool.clone(),
    );
    Some((broker, cluster))
}

/// The TLS stores without a test broker, for a real WSS server.
pub async fn stores() -> Option<(PostgresPrimaryStore, PostgresJournalStore, PgCluster)> {
    let (cluster, tls) = tls_cluster().await?;
    let primary_db = cluster.create_database().await;
    let journal_db = cluster.create_database().await;
    let primary = PostgresPrimaryStore::from_pool(pool(cluster.config(&primary_db), &tls))
        .await
        .unwrap();
    let journal =
        PostgresJournalStore::from_pool(pool(cluster.config(&journal_db), &tls), &primary)
            .await
            .unwrap();
    Some((primary, journal, cluster))
}

/// The real broker has separate authority and evidence journals (§19).
pub async fn broker_stores() -> Option<(
    PostgresPrimaryStore,
    PostgresJournalStore,
    PostgresJournalStore,
    PgCluster,
)> {
    let (cluster, tls) = tls_cluster().await?;
    let primary_db = cluster.create_database().await;
    let primary = PostgresPrimaryStore::from_pool(pool(cluster.config(&primary_db), &tls))
        .await
        .unwrap();
    let authority_db = cluster.create_database().await;
    let evidence_db = cluster.create_database().await;
    let open = |db: &str| PostgresJournalStore::from_pool(pool(cluster.config(db), &tls), &primary);
    let authority = open(&authority_db).await.unwrap();
    let evidence = open(&evidence_db).await.unwrap();
    Some((primary, authority, evidence, cluster))
}

async fn tls_cluster() -> Option<(PgCluster, Arc<rustls::ClientConfig>)> {
    let mut cluster = match PgCluster::start().await {
        Ok(cluster) => cluster,
        Err(skip) => {
            skip.report();
            return None;
        }
    };
    let ca = TestCa::new();
    let cert = ca.issue_localhost();
    let dir = cluster.primary().data_dir().to_owned();
    cluster.stop("primary").await;
    std::fs::write(dir.join("server.crt"), cert.cert_pem()).unwrap();
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(dir.join("server.key"))
        .unwrap()
        .write_all(cert.key_pem().as_bytes())
        .unwrap();
    std::fs::OpenOptions::new()
        .append(true)
        .open(dir.join("postgresql.conf"))
        .unwrap()
        .write_all(b"\nssl=on\nssl_min_protocol_version='TLSv1.3'\n")
        .unwrap();
    cluster.restart("primary").await;
    let tls = Arc::new(ca.client_config());
    Some((cluster, tls))
}

fn pool(mut config: Config, tls: &Arc<rustls::ClientConfig>) -> Pool {
    config.ssl_mode(tokio_postgres::config::SslMode::Require);
    Pool::builder(Manager::new(config, Connector(tls.clone())))
        .max_size(8)
        .runtime(Runtime::Tokio1)
        .build()
        .unwrap()
}

#[derive(Clone)]
struct Connector(Arc<rustls::ClientConfig>);

struct Connect {
    config: Arc<rustls::ClientConfig>,
    name: rustls::pki_types::ServerName<'static>,
}

struct Stream(tokio_rustls::client::TlsStream<Socket>);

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
