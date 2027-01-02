//! A forwarder that somebody other than the starter of a call runs (PRD §6.14: "run by the
//! broker's operator or anyone else"), and how a starter's daemon reaches it.
//!
//! The operator runs `rtk-forwarder init`, `grant` for each person who may use it, and `serve`.
//! A grant is one line of text that the person puts into a private file and names in
//! `calls.forwarder_access`. It holds the address, the certificate to expect there, a secret and
//! the operator's name; the operator keeps only the secret's digest. A call's announcement carries
//! the name, so that everybody reads who will see them connect before they join (PRD P12).
//!
//! The starter's daemon stays the only controller of its call: over one TLS 1.3 connection for
//! each call it sends the commands it would send to a forwarder of its own ([`crate::ipc`]). The
//! forwarding ends with that connection. The operator learns [`RelayedCall`], packet timing and
//! sizes (§3.7), and no key: a forwarder ends the connection of a controller that sends one.
//!
//! [`RelayedCall`]: crate::machine::RelayedCall
use crate::{
    Error,
    ipc::Response,
    link::{self, Link},
    process::{self, Role},
};
use rtk_crypto::{
    KeyClass, OsRng, Signature, SigningKey, StatementClass, VerifyingKey, private_fs,
    rand_core::RngCore, sha256,
};
use rtk_env::SystemClock;
use rtk_types::OperatingParty;
use serde::{Deserialize, Serialize};
use std::{
    ffi::OsString,
    io::{Read, Write},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, Weak},
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{OwnedSemaphorePermit, Semaphore},
    task::JoinSet,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use zeroize::Zeroizing;

const SETTINGS: &str = "forwarder.rce";
const CERTIFICATE: &str = "forwarder.der";
const KEY: &str = "forwarder.key";
/// One file for each grant, under the name its operator gave it: the digest of its secret.
const GRANTS: &str = "grants";
/// The first word of a grant: `rtk-forwarder1 ADDRESS:PORT CERTIFICATE SECRET OPERATOR`.
const GRANT: &str = "rtk-forwarder1";
const SECRET_BYTES: usize = 32;
const MAX_FILE_BYTES: u64 = 16 * 1024;

const MAX_CALLS: usize = 64;
const OBSERVATION: &str =
    "In visible mode the forwarder sees speaking activity and video stream sizes and times.";
const STATEMENT: &str = "logging.rce";
const DOMAIN: StatementClass = StatementClass::new("ratatoskr.forwarder-logging", KeyClass::Broker);

/// Operator assertion for the outside service (§3.7, §6.14). Its key is pinned
/// by the grant, independently of membership. No outside identity proof is implied.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Logging {
    operator: OperatingParty,
    address: IpAddr,
    certificate: [u8; 32],
    keeps_packet_metadata: bool,
    key: VerifyingKey,
    signature: Signature,
}
impl Logging {
    pub fn verify(&self, address: IpAddr) -> Result<(), Error> {
        if address != self.address {
            return Err(Error::PolicyDenied);
        }
        self.key
            .verify(
                DOMAIN,
                &(
                    &self.operator,
                    self.address,
                    self.certificate,
                    self.keeps_packet_metadata,
                    OBSERVATION,
                ),
                &self.signature,
            )
            .map_err(|_| Error::PolicyDenied)
    }
    pub fn operator(&self) -> &OperatingParty {
        &self.operator
    }
    pub fn description(&self) -> String {
        let retention = if self.keeps_packet_metadata {
            "keeps packet metadata"
        } else {
            "keeps no packet metadata"
        };
        format!("Signed operator statement (advisory) — {retention}. {OBSERVATION}")
    }
}

struct Quotas<K: Ord>(Mutex<std::collections::BTreeMap<K, Weak<Semaphore>>>);
impl<K: Ord> Quotas<K> {
    fn new() -> Self {
        Self(Mutex::new(Default::default()))
    }
    fn take(&self, key: K, limit: usize) -> Result<OwnedSemaphorePermit, Error> {
        let mut counts = self.0.lock().map_err(|_| Error::Transport)?;
        counts.retain(|_, slots| slots.strong_count() != 0);
        let entry = counts.entry(key).or_default();
        let slots = entry.upgrade().unwrap_or_else(|| {
            let slots = Arc::new(Semaphore::new(limit));
            *entry = Arc::downgrade(&slots);
            slots
        });
        slots.try_acquire_owned().map_err(|_| Error::Full)
    }
}
/// Calls, and connections that have not shown a grant yet.
const MAX_CONNECTIONS: usize = 256;
/// How long a new connection may take to show its grant.
const GREETING: Duration = Duration::from_secs(10);
/// A starter's daemon says something every few seconds. One that is silent for this long is gone.
pub(crate) const SILENCE: Duration = Duration::from_secs(30);

/// Where a forwarder is reached, as its operator set it up.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    /// Who runs it, as every member of a call that it forwards reads.
    pub operator: OperatingParty,
    /// The address that daemons and participants reach.
    pub address: IpAddr,
    /// The address its sockets bind: another one behind address translation.
    pub bind: IpAddr,
    /// The TCP port for daemons.
    pub port: u16,
    /// The first and last UDP port for calls, of which each takes one. Without them the system
    /// picks one that is free.
    pub media_ports: Option<(u16, u16)>,
}
impl Settings {
    fn check(&self) -> Result<(), Error> {
        if self.address.is_unspecified()
            || self.address.is_multicast()
            || self.bind.is_multicast()
            || self.address.is_ipv4() != self.bind.is_ipv4()
            || self.port == 0
            || self
                .media_ports
                .is_some_and(|(first, last)| first == 0 || first > last)
        {
            return Err(Error::Malformed);
        }
        Ok(())
    }
    fn load(directory: &Path) -> Result<Self, Error> {
        let bytes = read(&directory.join(SETTINGS))?;
        let settings: Self = rtk_codec::from_slice(&bytes).map_err(|_| Error::Malformed)?;
        settings.check()?;
        Ok(settings)
    }
    /// A socket for one call, and the address its participants send to.
    pub(crate) async fn socket(&self) -> Result<(UdpSocket, SocketAddr), Error> {
        let (first, last) = self.media_ports.unwrap_or((0, 0));
        for port in first..=last {
            match UdpSocket::bind((self.bind, port)).await {
                Ok(socket) => {
                    let port = socket.local_addr()?.port();
                    return Ok((socket, (self.address, port).into()));
                }
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {}
                Err(error) => return Err(error.into()),
            }
        }
        Err(Error::Full)
    }
}

/// Read one of this module's files, which only its owner may read.
fn read(path: &Path) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut bytes = Zeroizing::new(Vec::new());
    private_fs::open(path)?
        .take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(Error::Malformed);
    }
    Ok(bytes)
}
fn create(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let mut file = private_fs::create(path)?;
    file.write_all(bytes)?;
    Ok(file.sync_all()?)
}

/// Set up a forwarder in `directory`, which must not hold one yet.
pub fn init(directory: &Path, settings: &Settings) -> Result<(), Error> {
    settings.check()?;
    let failed = |_: rcgen::Error| Error::Transport;
    let key = rcgen::KeyPair::generate().map_err(failed)?;
    let mut certificate =
        rcgen::CertificateParams::new(vec![settings.address.to_string()]).map_err(failed)?;
    certificate
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Ratatoskr call forwarder");
    // Every grant carries this one certificate, so it lives as long as the forwarder.
    certificate.not_before = rcgen::date_time_ymd(2025, 1, 1);
    certificate.not_after = rcgen::date_time_ymd(2055, 1, 1);
    let certificate = certificate.self_signed(&key).map_err(failed)?;
    rtk_ipc::ensure_secure_socket_dir(directory)?;
    create(&directory.join(KEY), &Zeroizing::new(key.serialize_der()))?;
    create(&directory.join(CERTIFICATE), certificate.der())?;
    rtk_ipc::ensure_secure_socket_dir(directory.join(GRANTS))?;
    let signing = SigningKey::generate(&mut OsRng, KeyClass::Broker);
    let digest = sha256(certificate.der());
    let logging = Logging {
        operator: settings.operator.clone(),
        address: settings.address,
        certificate: digest,
        keeps_packet_metadata: false,
        key: signing.verifying_key(),
        signature: signing
            .sign(
                DOMAIN,
                &(
                    &settings.operator,
                    settings.address,
                    digest,
                    false,
                    OBSERVATION,
                ),
            )
            .map_err(|_| Error::Transport)?,
    };
    create(
        &directory.join(STATEMENT),
        &rtk_codec::to_vec(&logging).map_err(|_| Error::Malformed)?,
    )?;
    let settings = rtk_codec::to_vec(settings).map_err(|_| Error::Malformed)?;
    create(&directory.join(SETTINGS), &settings)
}

fn grant_path(directory: &Path, name: &str) -> Result<PathBuf, Error> {
    let plain = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-';
    if name.is_empty() || name.len() > 64 || !name.bytes().all(plain) {
        return Err(Error::Malformed);
    }
    // The ending keeps a name like `con` a file name on Windows as well.
    Ok(directory.join(GRANTS).join(format!("{name}.grant")))
}

/// Let one more person use the forwarder, under a `name` for the operator's own use. The text is
/// shown once: it cannot be made again from what the forwarder keeps.
pub fn grant(directory: &Path, name: &str) -> Result<Zeroizing<String>, Error> {
    let settings = Settings::load(directory)?;
    let mut secret = Zeroizing::new([0; SECRET_BYTES]);
    OsRng
        .try_fill_bytes(&mut *secret)
        .map_err(|_| Error::Transport)?;
    let access = Access {
        address: (settings.address, settings.port).into(),
        certificate: read(&directory.join(CERTIFICATE))?.to_vec(),
        secret,
        logging: rtk_codec::from_slice(&read(&directory.join(STATEMENT))?)
            .map_err(|_| Error::Malformed)?,
    };
    create(&grant_path(directory, name)?, &sha256(&*access.secret))?;
    access.text()
}

/// Withdraw a grant for new and running calls.
pub fn revoke(directory: &Path, name: &str) -> Result<(), Error> {
    Ok(std::fs::remove_file(grant_path(directory, name)?)?)
}

fn granted(directory: &Path, digest: [u8; 32]) -> Result<PathBuf, Error> {
    for entry in std::fs::read_dir(directory.join(GRANTS))? {
        // One that was revoked meanwhile is no longer there to read.
        let path = entry?.path();
        if read(&path).is_ok_and(|kept| kept.as_slice() == digest) {
            return Ok(path);
        }
    }
    Err(Error::PolicyDenied)
}

/// What a grant lets a daemon do: control calls at one forwarder.
pub struct Access {
    address: SocketAddr,
    certificate: Vec<u8>,
    secret: Zeroizing<[u8; SECRET_BYTES]>,
    logging: Logging,
}
impl Access {
    fn text(&self) -> Result<Zeroizing<String>, Error> {
        let encode = |bytes: &[u8]| Zeroizing::new(data_encoding::BASE64URL_NOPAD.encode(bytes));
        Ok(Zeroizing::new(format!(
            "{GRANT} {} {} {} {}",
            self.address,
            *encode(&self.certificate),
            *encode(&*self.secret),
            *encode(&rtk_codec::to_vec(&self.logging).map_err(|_| Error::Malformed)?)
        )))
    }
    pub fn parse(text: &str) -> Result<Self, Error> {
        let mut words = text.split_whitespace();
        let mut next = || words.next().ok_or(Error::Malformed);
        let decode = |word: &str| {
            data_encoding::BASE64URL_NOPAD
                .decode(word.as_bytes())
                .map(Zeroizing::new)
                .map_err(|_| Error::Malformed)
        };
        if next()? != GRANT {
            return Err(Error::Malformed);
        }
        let address: SocketAddr = next()?.parse().map_err(|_| Error::Malformed)?;
        let certificate = decode(next()?)?.to_vec();
        let bytes = decode(next()?)?;
        let logging: Logging =
            rtk_codec::from_slice(&decode(next()?)?).map_err(|_| Error::Malformed)?;
        logging.verify(address.ip())?;
        if logging.certificate != sha256(&certificate) {
            return Err(Error::PolicyDenied);
        }
        if words.next().is_some() || bytes.len() != SECRET_BYTES {
            return Err(Error::Malformed);
        }
        let mut secret = Zeroizing::new([0; SECRET_BYTES]);
        secret.copy_from_slice(&bytes);
        Ok(Self {
            address,
            certificate,
            secret,
            logging,
        })
    }
    /// The one address at which this forwarder takes the media of its calls.
    pub fn address(&self) -> IpAddr {
        self.address.ip()
    }
    /// Who runs the forwarder, by their own word.
    pub fn operator(&self) -> &OperatingParty {
        self.logging.operator()
    }
    pub fn logging(&self) -> &Logging {
        &self.logging
    }
    /// Read a grant from the file its holder keeps it in, which nobody else may read.
    pub fn from_file(path: &Path) -> Result<Self, Error> {
        let bytes = read(path)?;
        Self::parse(std::str::from_utf8(&bytes).map_err(|_| Error::Malformed)?)
    }
    /// Connect for one call and show the grant.
    pub(crate) async fn connect(&self) -> Result<Link, Error> {
        let url = format!("https://{}", self.address);
        let unreachable = |_: rtk_net::Error| Error::Unreachable;
        let network = rtk_net::Network::https(
            std::slice::from_ref(&url),
            std::slice::from_ref(&self.certificate),
            &[(url.clone(), vec![self.address.ip()])],
            Arc::new(SystemClock),
        )
        .map_err(|_| Error::Malformed)?;
        let mut stream = network
            .connect_https(
                rtk_net::Destination::parse(&url).map_err(|_| Error::Malformed)?,
                link::limits(),
                rtk_net::SendProgress::default(),
            )
            .await
            .map_err(unreachable)?;
        stream
            .begin_operation(link::limits(), rtk_net::SendProgress::default())
            .map_err(unreachable)?;
        let mut link = Link::Forwarder(Box::new(stream));
        link.send(&*self.secret).await?;
        match Response::decode(&link.recv().await?)? {
            Response::Ack => Ok(link),
            Response::Refused { outcome, .. } => Err(Error::Peer(outcome)),
            _ => Err(Error::Malformed),
        }
    }
}

/// Serve the forwarder in `directory` until `stop`. Every call ends with it.
pub async fn serve(directory: PathBuf, stop: impl Future<Output = ()>) -> Result<(), Error> {
    let settings = Arc::new(Settings::load(&directory)?);
    let failed = |_: rtk_net::Error| Error::Malformed;
    let identity = rtk_net::tls::TlsIdentity::from_pkcs8(
        vec![read(&directory.join(CERTIFICATE))?.to_vec().into()],
        read(&directory.join(KEY))?,
    )
    .map_err(failed)?;
    let tls =
        rtk_net::tls::server_config(&identity, None, Arc::new(SystemClock)).map_err(failed)?;
    let acceptor = TlsAcceptor::from(tls);
    let listener = TcpListener::bind((settings.bind, settings.port)).await?;
    let calls = Arc::new(Semaphore::new(MAX_CALLS));
    let people = Arc::new(Quotas::new());
    let peers = Quotas::new();
    let mut tasks = JoinSet::new();
    tokio::pin!(stop);
    loop {
        tokio::select! {
            () = &mut stop => break,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            accepted = listener.accept(), if tasks.len() < MAX_CONNECTIONS => {
                let stream = match accepted {
                    Ok((stream, _)) => stream,
                    Err(error) if rtk_net::retryable_accept(&error) => {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                    Err(error) => return Err(error.into()),
                };
                let Ok(peer) = stream.peer_addr() else { continue };
                let Ok(connection) = peers.take(peer.ip(), 16) else {
                    rtk_env::log::note!(Refused, rtk_env::log::Step::Media, "forwarder connection quota reached", limit = 16);
                    continue;
                };
                let people = people.clone();
                let (directory, settings) = (directory.clone(), settings.clone());
                let (acceptor, calls) = (acceptor.clone(), calls.clone());
                tasks.spawn(async move {
                    let _connection = connection;
                    let admitted = tokio::time::timeout(
                        GREETING,
                        admit(stream, acceptor, directory, calls, people),
                    );
                    if let Ok(Ok((stream, _call, _person, path, digest))) = admitted.await {
                        // Its end, for whatever reason, is the end of that one call.
                        let link = Link::Starter(Box::new(stream));
                        tokio::select! {
                            _ = process::run(Role::Forwarder, link, Some(&settings)) => {}
                            () = revoked(path, digest) => {
                                rtk_env::log::note!(Refused, rtk_env::log::Step::Media, "forwarding ended because the grant is gone", revoked = true);
                            }
                        }
                    }
                });
            }
        }
    }
    tasks.shutdown().await;
    Ok(())
}

async fn revoked(path: PathBuf, digest: [u8; 32]) {
    loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let file = path.clone();
        if !matches!(
            tokio::task::spawn_blocking(
                move || read(&file).is_ok_and(|kept| kept.as_slice() == digest)
            )
            .await,
            Ok(true)
        ) {
            return;
        }
    }
}

async fn admit(
    stream: TcpStream,
    acceptor: TlsAcceptor,
    directory: PathBuf,
    calls: Arc<Semaphore>,
    people: Arc<Quotas<[u8; 32]>>,
) -> Result<
    (
        TlsStream<TcpStream>,
        OwnedSemaphorePermit,
        OwnedSemaphorePermit,
        PathBuf,
        [u8; 32],
    ),
    Error,
> {
    stream.set_nodelay(true)?;
    let mut stream = acceptor.accept(stream).await?;
    let secret = rtk_ipc::read_secret_frame(&mut stream, SECRET_BYTES).await?;
    let digest = sha256(&secret);
    let admitted = tokio::task::spawn_blocking(move || granted(&directory, digest))
        .await
        .map_err(|_| Error::Transport)?
        .and_then(|path| {
            let person = people.take(digest, 4)?;
            let call = calls.try_acquire_owned().map_err(|_| Error::Full)?;
            Ok((call, person, path))
        });
    let response = match &admitted {
        Ok(_) => Response::Ack,
        Err(error) => {
            rtk_env::log::note!(
                Refused,
                rtk_env::log::Step::Media,
                "forwarder grant or capacity refused",
                outcome = rtk_types::HasOutcome::outcome(error)
            );
            process::refused(error)
        }
    };
    link::write(&mut stream, &response.encode()?).await?;
    let (call, person, path) = admitted?;
    Ok((stream, call, person, path, digest))
}

const HELP: &str = "\
Forwards the encrypted media of calls. It holds no key to them.

  rtk-forwarder init DIR --operator NAME --address IP --port PORT [--bind IP]
                     [--media-ports FIRST-LAST]
      Set up a forwarder that daemons reach at IP on TCP port PORT, and participants on the UDP
      ports from FIRST to LAST, one for each call (without --media-ports the system picks them).
      --bind is the address of this machine, if a router translates IP to it.
      Everybody in a call reads NAME before they join: say who you are.
  rtk-forwarder grant DIR NAME
      Print the access of one more person. They put the line into a file that only they can read
      and name it in their daemon's configuration, as calls.forwarder_access.
  rtk-forwarder revoke DIR NAME
      End calls under this grant and accept no new ones.
  rtk-forwarder serve DIR
      Forward calls until it is stopped.
";

/// Run the command that an operator typed.
pub fn command(args: Vec<OsString>) -> Result<(), Error> {
    let words: Vec<&str> = args
        .iter()
        .map(|arg| arg.to_str().ok_or(Error::Malformed))
        .collect::<Result<_, _>>()?;
    match words[..] {
        ["--help" | "-h"] => print!("{HELP}"),
        ["init", directory, ref options @ ..] => init(Path::new(directory), &settings(options)?)?,
        ["grant", directory, name] => println!("{}", *grant(Path::new(directory), name)?),
        ["revoke", directory, name] => revoke(Path::new(directory), name)?,
        ["serve", directory] => tokio::runtime::Builder::new_multi_thread()
            .thread_stack_size(rtk_env::STACK)
            .enable_all()
            .build()?
            .block_on(serve(directory.into(), async {
                // Without a way to be told, it runs until its process is ended.
                if tokio::signal::ctrl_c().await.is_err() {
                    std::future::pending::<()>().await;
                }
            }))?,
        _ => return Err(Error::Malformed),
    }
    Ok(())
}

fn settings(options: &[&str]) -> Result<Settings, Error> {
    fn once<T: std::str::FromStr>(slot: &mut Option<T>, value: &str) -> Result<(), Error> {
        let value = value.parse().map_err(|_| Error::Malformed)?;
        match slot.replace(value) {
            None => Ok(()),
            Some(_) => Err(Error::Malformed),
        }
    }
    let (mut operator, mut address, mut bind, mut port) = (None, None, None, None);
    let mut media_ports = None;
    let (pairs, rest) = options.as_chunks::<2>();
    if !rest.is_empty() {
        return Err(Error::Malformed);
    }
    for [option, value] in pairs {
        match *option {
            "--operator" => once(&mut operator, value)?,
            "--address" => once(&mut address, value)?,
            "--bind" => once(&mut bind, value)?,
            "--port" => once(&mut port, value)?,
            "--media-ports" if media_ports.is_none() => {
                let (first, last) = value.split_once('-').ok_or(Error::Malformed)?;
                let port = |text: &str| text.parse::<u16>().map_err(|_| Error::Malformed);
                media_ports = Some((port(first)?, port(last)?));
            }
            _ => return Err(Error::Malformed),
        }
    }
    let address = address.ok_or(Error::Malformed)?;
    Ok(Settings {
        operator: operator.ok_or(Error::Malformed)?,
        address,
        bind: bind.unwrap_or(address),
        port: port.ok_or(Error::Malformed)?,
        media_ports,
    })
}
