//! What a process in capability mode has done for it (PRD §17.5 "FreeBSD": Capsicum for the
//! program's own processes).
//!
//! In that mode the kernel refuses every global name: a path, the address of a peer, another
//! process. What the process holds it keeps using. For the few names it needs while it works it
//! starts a second process of the same program and account before it enters, and asks that one.
//! The second process reads no key and runs nothing it is given. It answers only [`Ask`]: it opens
//! a connection, resolves a name, makes a socket in a new directory of the service's own, and reads
//! what the administrator configured. It ends with the process that started it.
//!
//! Each request has a connection of its own, handed over on the one channel between the two. So
//! requests wait for nobody, and one that is dropped ends what was done for it.
use crate::{
    Error, Result,
    custody::whole,
    descriptor::{receive_tagged, send_tagged},
    service::{Installation, Service},
};
use rtk_env::log::Step;
use rtk_net::{Dns, SystemDns};
use rtk_types::{HasOutcome, Outcome};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    fs::File,
    future::Future,
    io::{self, Read, Write},
    net::{IpAddr, SocketAddr},
    os::{
        fd::{AsFd, OwnedFd},
        unix::net::UnixStream,
    },
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, Mutex, OnceLock, PoisonError},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, Interest};

/// The tag of a request's connection, and of what is handed back on it.
const REQUEST: u8 = b'Q';
const GIVEN: u8 = b'G';
const MAX_MESSAGE: usize = 1024 * 1024;

#[derive(Serialize, Deserialize)]
enum Ask {
    /// Nothing. The connection ends when the second process does.
    Stay,
    Resolve(String),
    Connect {
        address: SocketAddr,
        source: Option<IpAddr>,
    },
    /// The sandbox launcher's socket.
    Launcher,
    /// A server of the PostgreSQL store that the custodian's own network file names, by its place.
    Database(usize),
    /// The client certificate that file names for the store, or its key.
    DatabaseCertificate {
        key: bool,
    },
    /// Whether the installation and the custodian's own directory are as they were installed.
    Whole,
    /// What the administrator configured for the service.
    Configured(String),
    /// The next file of the log.
    Segment,
    /// A new directory for sockets. It lasts as long as the connection, which takes the next two.
    Room(String),
    Listen {
        name: String,
        accounts: Vec<u32>,
    },
    /// A file that every account can read, whose content the asking process writes.
    Readable(String),
}
#[derive(Serialize, Deserialize)]
enum Told {
    Done,
    /// A descriptor follows.
    Given,
    Created(u64),
    Addresses(Vec<IpAddr>),
    Room(PathBuf),
    Bytes(Option<Vec<u8>>),
    Refused(Outcome, String),
}

fn frame<T: Serialize>(message: &T) -> Result<Vec<u8>> {
    let mut bytes = vec![0; 4];
    serde_json::to_writer(&mut bytes, message).map_err(|_| Error::malformed("outside request"))?;
    let length = u32::try_from(bytes.len() - 4)
        .ok()
        .filter(|length| *length as usize <= MAX_MESSAGE)
        .ok_or_else(|| Error::malformed("outside request"))?;
    bytes[..4].copy_from_slice(&length.to_be_bytes());
    Ok(bytes)
}
fn length(prefix: [u8; 4]) -> Result<usize> {
    Some(u32::from_be_bytes(prefix) as usize)
        .filter(|length| *length <= MAX_MESSAGE)
        .ok_or_else(|| Error::malformed("outside request"))
}
async fn read<T: DeserializeOwned>(stream: &mut tokio::net::UnixStream) -> Result<T> {
    let mut prefix = [0; 4];
    stream.read_exact(&mut prefix).await?;
    let mut bytes = vec![0; length(prefix)?];
    stream.read_exact(&mut bytes).await?;
    serde_json::from_slice(&bytes).map_err(|_| Error::malformed("outside request"))
}
async fn descriptor(stream: &tokio::net::UnixStream) -> Result<OwnedFd> {
    Ok(stream
        .async_io(Interest::READABLE, || receive_tagged(stream, GIVEN))
        .await?)
}

/// The asking side.
pub(crate) struct Outside {
    channel: Mutex<UnixStream>,
}
static HELD: OnceLock<Outside> = OnceLock::new();

/// Who does it for this process, if it is one that asks.
pub(crate) fn held() -> Option<&'static Outside> {
    HELD.get()
}

/// Start the second process of the custodian of `service`. From here on this process asks it.
#[cfg(target_os = "freebsd")]
pub(crate) fn start(service: Service) -> Result<&'static Outside> {
    let (near, far) = UnixStream::pair()?;
    // It ends when `near` does. This process never waits for it, and ends when it is gone.
    std::process::Command::new(crate::process::program()?)
        .args(["custodian", "--outside", "--service", &service.name()])
        .stdin(OwnedFd::from(far))
        .stdout(std::process::Stdio::null())
        .spawn()?;
    Ok(HELD.get_or_init(|| Outside::over(near)))
}

/// For a test that is itself the second process.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn beside(channel: UnixStream) -> &'static Outside {
    HELD.get_or_init(|| Outside::over(channel))
}

impl Outside {
    fn over(channel: UnixStream) -> Self {
        Self {
            channel: Mutex::new(channel),
        }
    }
    fn open(&self) -> Result<UnixStream> {
        let (near, far) = UnixStream::pair()?;
        let channel = self.channel.lock().unwrap_or_else(PoisonError::into_inner);
        send_tagged(&*channel, far.as_fd(), REQUEST)?;
        Ok(near)
    }
    async fn begin(&self, ask: &Ask) -> Result<Lease> {
        let stream = self.open()?;
        stream.set_nonblocking(true)?;
        let mut lease = Lease(tokio::net::UnixStream::from_std(stream)?);
        lease.0.write_all(&frame(ask)?).await?;
        Ok(lease)
    }
    async fn given(&self, ask: &Ask) -> Result<OwnedFd> {
        self.begin(ask).await?.given().await
    }
    /// For callers that wait for a file as it is. The second process answers without waiting for
    /// anybody else.
    fn now(&self, ask: &Ask) -> Result<(Told, UnixStream)> {
        let mut stream = self.open()?;
        stream.write_all(&frame(ask)?)?;
        let mut prefix = [0; 4];
        stream.read_exact(&mut prefix)?;
        let mut bytes = vec![0; length(prefix)?];
        stream.read_exact(&mut bytes)?;
        let told =
            serde_json::from_slice(&bytes).map_err(|_| Error::malformed("outside answer"))?;
        match told {
            Told::Refused(outcome, reason) => Err(Error::Explained { outcome, reason }),
            told => Ok((told, stream)),
        }
    }

    /// Until the second process is gone.
    pub async fn ended(&self) {
        if let Ok(mut lease) = self.begin(&Ask::Stay).await {
            let _ = lease.0.read(&mut [0]).await;
        }
    }
    pub async fn launcher(&self) -> Result<tokio::net::UnixStream> {
        local(self.given(&Ask::Launcher).await?)
    }
    pub async fn whole(&self) -> Result<()> {
        match self.begin(&Ask::Whole).await?.told().await? {
            Told::Done => Ok(()),
            _ => Err(Error::malformed("outside answer")),
        }
    }
    pub fn configured(&self, kind: &str) -> Result<Option<Vec<u8>>> {
        match self.now(&Ask::Configured(kind.into()))? {
            (Told::Bytes(bytes), _) => Ok(bytes),
            _ => Err(Error::malformed("outside answer")),
        }
    }
    /// The next file of this process's log, and when it was made.
    pub fn segment(&self) -> Result<(u64, File)> {
        match self.now(&Ask::Segment)? {
            (Told::Created(at), stream) => Ok((at, receive_tagged(&stream, GIVEN)?.into())),
            _ => Err(Error::malformed("outside answer")),
        }
    }
    pub async fn room(&self, prefix: &str) -> Result<OutsideRoom> {
        let mut lease = self.begin(&Ask::Room(prefix.into())).await?;
        match lease.told().await? {
            Told::Room(path) => Ok(OutsideRoom { lease, path }),
            _ => Err(Error::malformed("outside answer")),
        }
    }
}

/// One request's connection.
struct Lease(tokio::net::UnixStream);
impl Lease {
    async fn told(&mut self) -> Result<Told> {
        match read(&mut self.0).await? {
            Told::Refused(outcome, reason) => Err(Error::Explained { outcome, reason }),
            told => Ok(told),
        }
    }
    async fn given(&mut self) -> Result<OwnedFd> {
        match self.told().await? {
            Told::Given => descriptor(&self.0).await,
            _ => Err(Error::malformed("outside answer")),
        }
    }
}

/// A directory the second process made. It is removed when this is dropped.
pub(crate) struct OutsideRoom {
    lease: Lease,
    path: PathBuf,
}
impl OutsideRoom {
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub async fn listen(
        &mut self,
        name: &str,
        accounts: &[u32],
    ) -> Result<rtk_ipc::UnixPeerListener> {
        let ask = Ask::Listen {
            name: name.into(),
            accounts: accounts.to_vec(),
        };
        self.lease.0.write_all(&frame(&ask)?).await?;
        let listener = self.lease.given().await?;
        Ok(rtk_ipc::UnixPeerListener::from_descriptor(
            listener, accounts,
        )?)
    }
    pub async fn readable(&mut self, name: &str) -> Result<File> {
        self.lease
            .0
            .write_all(&frame(&Ask::Readable(name.into()))?)
            .await?;
        Ok(self.lease.given().await?.into())
    }
}

fn local(descriptor: OwnedFd) -> Result<tokio::net::UnixStream> {
    let stream = UnixStream::from(descriptor);
    stream.set_nonblocking(true)?;
    Ok(tokio::net::UnixStream::from_std(stream)?)
}
fn remote(descriptor: OwnedFd) -> io::Result<tokio::net::TcpStream> {
    let stream = std::net::TcpStream::from(descriptor);
    stream.set_nonblocking(true)?;
    tokio::net::TcpStream::from_std(stream)
}

type Answered<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The network of a process that asks. What it may reach, its own policy decides as everywhere:
/// it checks each address it was told before it asks for a connection to it.
impl Dns for &'static Outside {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
    ) -> Answered<'a, std::result::Result<Vec<IpAddr>, rtk_net::Error>> {
        Box::pin(async move {
            let asked = async { self.begin(&Ask::Resolve(host.into())).await?.told().await };
            match asked.await {
                Ok(Told::Addresses(addresses)) => Ok(addresses),
                _ => Err(rtk_net::Error::new(rtk_net::ErrorKind::Dns)),
            }
        })
    }
    fn connect(
        &self,
        address: SocketAddr,
        source: Option<IpAddr>,
    ) -> Answered<'_, io::Result<tokio::net::TcpStream>> {
        Box::pin(async move {
            let given = self
                .given(&Ask::Connect { address, source })
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::ConnectionRefused))?;
            remote(given)
        })
    }
}

/// The servers of the PostgreSQL store for a process that asks. TLS, where they are on another
/// machine, ends in this process.
#[cfg(feature = "postgres")]
pub(crate) struct Servers {
    pub outside: &'static Outside,
    pub tls: Option<rtk_broker::pg::Handed>,
    /// Whether they know the custodian by a certificate.
    pub certificate: bool,
}
#[cfg(feature = "postgres")]
impl Servers {
    /// As its files hold it now.
    async fn identity(&self) -> Result<Option<rtk_net::tls::TlsIdentity>> {
        if !self.certificate {
            return Ok(None);
        }
        let file = async |key| {
            let ask = Ask::DatabaseCertificate { key };
            Ok::<File, Error>(self.outside.given(&ask).await?.into())
        };
        let identity =
            rtk_net::tls::TlsIdentity::from_opened(file(false).await?, file(true).await?)?;
        Ok(Some(identity))
    }
    async fn secured(&self, name: &str) -> Result<Option<rtk_broker::pg::Connect>> {
        let Some(tls) = &self.tls else {
            return Ok(None);
        };
        Ok(Some(tls.connection(name, self.identity().await?)?))
    }
}
#[cfg(feature = "postgres")]
fn driven<C>(
    (client, connection): (tokio_postgres::Client, C),
) -> (tokio_postgres::Client, tokio::task::JoinHandle<()>)
where
    C: Future<Output = std::result::Result<(), tokio_postgres::Error>> + Send + 'static,
{
    (client, tokio::spawn(async move { drop(connection.await) }))
}
#[cfg(feature = "postgres")]
impl deadpool_postgres::Connect for Servers {
    fn connect(
        &self,
        config: &tokio_postgres::Config,
    ) -> Answered<
        '_,
        std::result::Result<
            (tokio_postgres::Client, tokio::task::JoinHandle<()>),
            tokio_postgres::Error,
        >,
    > {
        use tokio_postgres::{NoTls, config::Host};
        let config = config.clone();
        Box::pin(async move {
            let hosts = config.get_hosts();
            for (place, host) in hosts.iter().enumerate() {
                let Ok(given) = self.outside.given(&Ask::Database(place)).await else {
                    continue;
                };
                let opened = match host {
                    Host::Tcp(name) => {
                        let Ok(stream) = remote(given) else { continue };
                        let secured = match self.secured(name).await {
                            Ok(secured) => secured,
                            Err(error) => {
                                rtk_env::log::note!(
                                    Refused,
                                    Step::Connect,
                                    "the client certificate for PostgreSQL or its key cannot be used",
                                    outcome = error.outcome()
                                );
                                continue;
                            }
                        };
                        match secured {
                            Some(tls) => config.connect_raw(stream, tls).await.map(driven),
                            None => config.connect_raw(stream, NoTls).await.map(driven),
                        }
                    }
                    Host::Unix(_) => {
                        let Ok(stream) = local(given) else { continue };
                        config.connect_raw(stream, NoTls).await.map(driven)
                    }
                };
                if opened.is_ok() || place + 1 == hosts.len() {
                    return opened;
                }
            }
            // No server answers. What the library says of that has no constructor, so it is asked
            // for a server that is not there.
            let (closed, _) = tokio::io::duplex(1);
            config
                .connect_raw(closed, NoTls)
                .await
                .map(|(client, _)| (client, tokio::spawn(async {})))
        })
    }
}

/// What the second process answers for.
struct Office {
    service: Service,
    /// Where new directories for sockets go, and the log.
    runtime: PathBuf,
    state: PathBuf,
    installation: Option<Arc<Installation>>,
    dns: Option<SystemDns>,
}

/// The process entry: `rtkd custodian --outside --service NAME`, with the channel as its input.
#[cfg(target_os = "freebsd")]
pub async fn run(service: Service) -> Result<()> {
    let installation = Arc::new(Installation::for_service(service)?);
    if rtk_ipc::current_user_id() != installation.custodian_uid(service)? {
        return Err(Error::denied(
            "an installed custodian runs only as its own user",
        ));
    }
    installation.verify_self()?;
    let channel = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
    let runtime = service
        .custodian_socket()
        .parent()
        .ok_or_else(|| Error::malformed("custodian runtime directory"))?
        .to_owned();
    let office = Office {
        service,
        runtime,
        state: service.custodian_state(),
        installation: Some(installation),
        // Without name resolution a custodian still serves what needs no network.
        dns: SystemDns::new().ok(),
    };
    serve(channel, Arc::new(office)).await
}

async fn serve(channel: UnixStream, office: Arc<Office>) -> Result<()> {
    channel.set_nonblocking(true)?;
    let channel = tokio::net::UnixStream::from_std(channel)?;
    loop {
        let request = channel
            .async_io(Interest::READABLE, || receive_tagged(&channel, REQUEST))
            .await;
        let stream = match request {
            Ok(request) => local(request)?,
            // The process that asks has ended.
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        let office = office.clone();
        tokio::spawn(async move {
            // A request that was dropped is no failure of either process.
            if let Err(error) = office.attend(stream).await {
                rtk_env::log::note!(
                    Debug,
                    Step::Ipc,
                    "a request of the custodian ended early",
                    outcome = error.outcome()
                );
            }
        });
    }
}

/// `name` in `directory`, if it is a name and no path.
fn within(directory: &Path, name: &str) -> Result<PathBuf> {
    let plain = |byte: u8| byte.is_ascii_lowercase() || byte == b'.' || byte == b'-';
    if name.is_empty() || name.starts_with('.') || !name.bytes().all(plain) {
        return Err(Error::denied("a name outside its directory"));
    }
    Ok(directory.join(name))
}

impl Office {
    async fn attend(&self, mut stream: tokio::net::UnixStream) -> Result<()> {
        let ask: Ask = read(&mut stream).await?;
        if let Ask::Room(prefix) = &ask {
            return self.keep(stream, prefix).await;
        }
        let mut gone = [0];
        let answered = tokio::select! {
            answered = self.answer(ask) => answered,
            // Whoever asked says nothing more. So this is the end of the connection.
            _ = stream.read(&mut gone) => return Ok(()),
        };
        reply(&mut stream, answered).await
    }

    async fn answer(&self, ask: Ask) -> Result<(Told, Option<OwnedFd>)> {
        let given = |descriptor: OwnedFd| (Told::Given, Some(descriptor));
        Ok(match ask {
            Ask::Stay => std::future::pending().await,
            Ask::Resolve(host) => {
                let dns = self
                    .dns
                    .as_ref()
                    .ok_or_else(|| Error::absent("this host's name resolution settings"))?;
                let addresses = dns
                    .resolve(&host)
                    .await
                    .map_err(|error| Error::refused(error.outcome(), "name resolution"))?;
                (Told::Addresses(addresses), None)
            }
            Ask::Connect { address, source } => {
                let stream = rtk_net::connect_directly(address, source).await?;
                given(stream.into_std()?.into())
            }
            #[cfg(not(target_os = "freebsd"))]
            Ask::Launcher => return Err(Error::absent("this system has no launcher service")),
            #[cfg(target_os = "freebsd")]
            Ask::Launcher => {
                let stream = rtk_ipc::connect_stream(crate::service::launcher_socket()).await?;
                given(stream.into_std()?.into())
            }
            Ask::Database(place) => given(database(&self.state, place).await?),
            Ask::DatabaseCertificate { key } => given(database_certificate(&self.state, key)?),
            Ask::Whole => {
                let (installation, service) = (self.installation.clone(), self.service);
                let installation =
                    installation.ok_or_else(|| Error::absent("this is no installed service"))?;
                tokio::task::spawn_blocking(move || whole(&installation, service))
                    .await
                    .map_err(|_| Error::refused(Outcome::Failed, "installation check"))??;
                (Told::Done, None)
            }
            Ask::Configured(kind) => {
                if ![
                    "broker",
                    "kt-trust",
                    "partner-orgs",
                    "backup-key",
                    "import-device",
                ]
                .contains(&kind.as_str())
                {
                    return Err(Error::denied("this configuration is not the custodian's"));
                }
                let bytes = crate::service::configuration(self.service, &kind)?;
                (Told::Bytes(bytes), None)
            }
            Ask::Segment => {
                let (at, file) = rtk_crypto::log::next_segment(&self.state)?;
                (Told::Created(at), Some(file.into()))
            }
            Ask::Room(_) | Ask::Listen { .. } | Ask::Readable(_) => {
                return Err(Error::malformed("outside request"));
            }
        })
    }

    /// Hold a directory for as long as `stream` lasts, and make what is asked for in it.
    async fn keep(&self, mut stream: tokio::net::UnixStream, prefix: &str) -> Result<()> {
        within(&self.runtime, prefix)?;
        let made = tempfile::Builder::new()
            .prefix(prefix)
            .tempdir_in(&self.runtime);
        let directory = match made {
            Ok(directory) => directory,
            Err(error) => return reply(&mut stream, Err(error.into())).await,
        };
        let told = Told::Room(directory.path().to_owned());
        reply(&mut stream, Ok((told, None))).await?;
        // It ends with the first read that finds nobody there.
        while let Ok(ask) = read(&mut stream).await {
            let made = make(directory.path(), ask).await;
            let made = made.map(|descriptor| (Told::Given, Some(descriptor)));
            reply(&mut stream, made).await?;
        }
        Ok(())
    }
}

async fn make(directory: &Path, ask: Ask) -> Result<OwnedFd> {
    use std::os::unix::fs::PermissionsExt;
    match ask {
        Ask::Listen { name, accounts } => {
            let path = within(directory, &name)?;
            let listener = rtk_ipc::UnixPeerListener::bind_for(path, &accounts).await?;
            Ok(listener.into_descriptor()?)
        }
        Ask::Readable(name) => {
            let file = rtk_crypto::private_fs::create(within(directory, &name)?)?;
            file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
            Ok(file.into())
        }
        _ => Err(Error::malformed("outside request")),
    }
}

async fn reply(
    stream: &mut tokio::net::UnixStream,
    answered: Result<(Told, Option<OwnedFd>)>,
) -> Result<()> {
    let (told, descriptor) = answered.unwrap_or_else(|error| {
        let reason = error.reason().unwrap_or("outside request").to_owned();
        (Told::Refused(error.outcome(), reason), None)
    });
    stream.write_all(&frame(&told)?).await?;
    if let Some(descriptor) = descriptor {
        stream
            .async_io(Interest::WRITABLE, || {
                send_tagged(&*stream, descriptor.as_fd(), GIVEN)
            })
            .await?;
    }
    Ok(())
}

/// Connect to the server at `place` in the custodian's own network file.
#[cfg(feature = "postgres")]
async fn database(state: &Path, place: usize) -> Result<OwnedFd> {
    use tokio_postgres::config::Host;
    let provision = crate::custody::network_provision(state)?.unwrap_or_default();
    let (config, _) = provision
        .database()?
        .ok_or_else(|| Error::absent("this custodian has no PostgreSQL store"))?;
    let missing = || Error::absent("this custodian's PostgreSQL store has no such server");
    let ports = config.get_ports();
    let port = ports
        .get(place)
        .or_else(|| ports.first())
        .copied()
        .unwrap_or(5432);
    let connecting = async {
        Ok::<OwnedFd, Error>(match config.get_hosts().get(place).ok_or_else(missing)? {
            Host::Tcp(name) => {
                let stream = match config.get_hostaddrs().get(place) {
                    Some(address) => tokio::net::TcpStream::connect((*address, port)).await?,
                    None => tokio::net::TcpStream::connect((name.as_str(), port)).await?,
                };
                stream.set_nodelay(true)?;
                stream.into_std()?.into()
            }
            Host::Unix(directory) => {
                let socket = directory.join(format!(".s.PGSQL.{port}"));
                tokio::net::UnixStream::connect(socket)
                    .await?
                    .into_std()?
                    .into()
            }
        })
    };
    match config.get_connect_timeout() {
        Some(limit) => tokio::time::timeout(*limit, connecting)
            .await
            .map_err(|_| Error::refused(Outcome::TimedOut, "PostgreSQL connection"))?,
        None => connecting.await,
    }
}
/// The certificate that file names for the custodian, or its key. Only the custodian reads them.
fn database_certificate(state: &Path, key: bool) -> Result<OwnedFd> {
    let provision = crate::custody::network_provision(state)?.unwrap_or_default();
    let client = provision
        .postgres
        .and_then(|database| database.client)
        .ok_or_else(|| Error::absent("this custodian's PostgreSQL store names no certificate"))?;
    let path = if key { client.tls_key } else { client.tls_cert };
    Ok(rtk_net::tls::open_identity_file(&path, key)?.into())
}
#[cfg(not(feature = "postgres"))]
async fn database(_: &Path, _: usize) -> Result<OwnedFd> {
    Err(Error::absent("PostgreSQL custodian store is not built"))
}

#[cfg(test)]
pub(crate) mod tests;
