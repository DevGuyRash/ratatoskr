//! PostgreSQL connection pools over TLS 1.3 (`rtk-store-pg` refuses any TCP session that is not
//! TLS 1.3). The server certificate must chain to the configured CA; nothing else is trusted. The
//! broker has no password to give and shows a client certificate instead.

use std::error::Error as _;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use deadpool_postgres::{ConfigConnectImpl, Manager, ManagerConfig, Pool, PoolError, Runtime};
use rtk_env::log::{Step, note};
use rtk_net::tls::TlsIdentity;
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_postgres::tls::{ChannelBinding, MakeTlsConnect, TlsConnect, TlsStream};
use tokio_postgres::{Config, Socket};

use crate::config::ClientCertificate;
use crate::error::{BrokerError, BrokerResult};
use crate::launch::{certificates, read};

/// A pool of `size` connections, once the server has let the broker in. Relative paths start at
/// `directory`. A server that cannot be reached is the
/// caller's to judge, but one that turns the broker away needs its operator.
pub async fn open(
    directory: &Path,
    conninfo: &str,
    ca: &Path,
    client: Option<&ClientCertificate>,
    size: usize,
) -> BrokerResult<Pool> {
    let roots = certificates(&read(&directory.join(ca))?, "CA certificate")?;
    let client = client.map(|client| ClientCertificate {
        tls_cert: directory.join(&client.tls_cert),
        tls_key: directory.join(&client.tls_key),
    });
    let advice = match &client {
        None => "Name a certificate and its key beside conninfo: \
                 client = { tls_cert = \"broker.pem\", tls_key = \"broker.key\" }"
            .to_owned(),
        Some(client) => format!(
            "The broker shows it {}. The server's ssl_ca_file must hold the issuer of that \
             certificate, and its common name must be the database user or be mapped to it in \
             pg_ident.conf",
            client.tls_cert.display()
        ),
    };
    let pool = build(conninfo, roots, client, size)?;
    if let Err(PoolError::Backend(error)) = pool.get().await
        && let Some(reason) = refusal(&error)
    {
        return Err(BrokerError::Config(format!(
            "the PostgreSQL server of \"{conninfo}\" does not let this broker in: {reason}. {advice}"
        )));
    }
    Ok(pool)
}

/// A pool trusting exactly `roots`, with an optional client certificate.
pub fn pool_with_roots(
    conninfo: &str,
    roots: Vec<CertificateDer<'static>>,
    client: Option<&ClientCertificate>,
    size: usize,
) -> BrokerResult<Pool> {
    build(conninfo, roots, client.cloned(), size)
}

fn build(
    conninfo: &str,
    roots: Vec<CertificateDer<'static>>,
    client: Option<ClientCertificate>,
    size: usize,
) -> BrokerResult<Pool> {
    let mut config: Config = conninfo
        .parse()
        .map_err(|_| BrokerError::Config("malformed PostgreSQL connection string".into()))?;
    let connector = connector(&mut config, roots, client)?;
    connector.config().map_err(|e| {
        BrokerError::Config(format!("unusable client certificate for PostgreSQL: {e}"))
    })?;
    let manager = Manager::from_connect(
        config,
        Login(ConfigConnectImpl { tls: connector }),
        ManagerConfig::default(),
    );
    Pool::builder(manager)
        .max_size(size)
        .runtime(Runtime::Tokio1)
        .build()
        .map_err(|_| BrokerError::Config("cannot build PostgreSQL pool".into()))
}

/// How `config` speaks TLS 1.3 from now on, and nothing else.
fn connector(
    config: &mut Config,
    roots: Vec<CertificateDer<'static>>,
    client: Option<ClientCertificate>,
) -> BrokerResult<Connector> {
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
    Ok(Connector {
        tls: Arc::new(tls),
        client,
    })
}

/// The TLS of [`pool_with_roots`] for a process that can open neither a connection nor a file by
/// name: it is handed each connection, and the client certificate with it.
pub struct Handed(Connector);

impl Handed {
    /// `config` speaks TLS alone from now on, to servers that chain to `roots`.
    pub fn new(config: &mut Config, roots: Vec<CertificateDer<'static>>) -> BrokerResult<Self> {
        connector(config, roots, None).map(Self)
    }
    /// How one connection to the server `name` is secured.
    pub fn connection(&self, name: &str, client: Option<TlsIdentity>) -> std::io::Result<Connect> {
        let config = match client {
            Some(identity) => self.0.showing(&identity)?,
            None => self.0.tls.clone(),
        };
        Connect::to(config, name)
    }
}

/// Why the server turned this broker away, if it did. Anything else, such as a server that is
/// starting or out of reach, may pass by itself.
fn refusal(error: &tokio_postgres::Error) -> Option<String> {
    if let Some(answer) = error.as_db_error() {
        // Class 28: invalid authorization specification.
        return answer
            .code()
            .code()
            .starts_with("28")
            .then(|| answer.message().to_owned());
    }
    let source = error.source()?;
    if let Some(error) = source.downcast_ref::<std::io::Error>() {
        // TLS 1.3 lets the client finish first, so this arrives with the first answer.
        return match error.get_ref()?.downcast_ref()? {
            rustls::Error::AlertReceived(alert) => {
                Some(format!("it ended the TLS session with {alert:?}"))
            }
            _ => None,
        };
    }
    (source.to_string() == "password missing").then(|| "it asks for a password".into())
}

/// Every connection of a pool begins here, so a certificate that runs out while the broker serves
/// is named in its log.
struct Login(ConfigConnectImpl<Connector>);

impl deadpool_postgres::Connect for Login {
    fn connect(
        &self,
        config: &Config,
    ) -> Pin<Box<dyn Future<Output = Result<Session, tokio_postgres::Error>> + Send + '_>> {
        let connecting = self.0.connect(config);
        Box::pin(async move {
            connecting.await.inspect_err(|error| {
                if refusal(error).is_some() {
                    note!(
                        Refused,
                        Step::Connect,
                        "the PostgreSQL server does not accept this broker's certificate or role",
                        certificate = self.0.tls.client.is_some()
                    );
                }
            })
        })
    }
}

type Session = (tokio_postgres::Client, tokio::task::JoinHandle<()>);

#[derive(Clone)]
struct Connector {
    tls: Arc<rustls::ClientConfig>,
    client: Option<ClientCertificate>,
}

impl Connector {
    /// The settings for one connection, with the certificate as its files hold it now.
    fn config(&self) -> std::io::Result<Arc<rustls::ClientConfig>> {
        let Some(client) = &self.client else {
            return Ok(self.tls.clone());
        };
        self.showing(&TlsIdentity::from_files(&client.tls_cert, &client.tls_key)?)
    }
    fn showing(&self, identity: &TlsIdentity) -> std::io::Result<Arc<rustls::ClientConfig>> {
        let identity = identity.certified().map_err(std::io::Error::other)?;
        let mut config = (*self.tls).clone();
        config.client_auth_cert_resolver = Arc::new(rustls::sign::SingleCertAndKey::from(identity));
        Ok(Arc::new(config))
    }
}

/// The TLS of one connection to PostgreSQL.
pub struct Connect {
    config: Arc<rustls::ClientConfig>,
    name: rustls::pki_types::ServerName<'static>,
}
impl Connect {
    fn to(config: Arc<rustls::ClientConfig>, name: &str) -> std::io::Result<Self> {
        let name = name.to_owned().try_into().map_err(std::io::Error::other)?;
        Ok(Self { config, name })
    }
}

/// A TLS stream to PostgreSQL.
pub struct Stream<S = Socket>(tokio_rustls::client::TlsStream<S>);

impl MakeTlsConnect<Socket> for Connector {
    type Stream = Stream;
    type TlsConnect = Connect;
    type Error = std::io::Error;
    fn make_tls_connect(&mut self, domain: &str) -> Result<Connect, Self::Error> {
        let config = self.config().inspect_err(|_| {
            note!(
                Refused,
                Step::Connect,
                "the client certificate for PostgreSQL or its key can no longer be read",
                certificate = true
            );
        })?;
        Connect::to(config, domain)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> TlsConnect<S> for Connect {
    type Stream = Stream<S>;
    type Error = std::io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Stream<S>, std::io::Error>> + Send>>;
    fn connect(self, socket: S) -> Self::Future {
        Box::pin(async move {
            tokio_rustls::TlsConnector::from(self.config)
                .connect(self.name, socket)
                .await
                .map(Stream)
        })
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Stream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Stream<S> {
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

impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream for Stream<S> {
    fn channel_binding(&self) -> ChannelBinding {
        ChannelBinding::none()
    }
}
