//! PRD §4.9 and §5: one bounded ACME HTTP-01 owner, durable recovery, renewal alerts,
//! and atomic TLS replacement. A private state key wraps account/order/certificate state,
//! including initial issuance and recovery when no valid serving identity exists.

use crate::{
    Destination, InternalDestination, Network, NetworkPolicy, Protocol, SystemDns,
    acme::{AcmeAccount, AcmeCredentials, CertificateLifecycle},
    error::{Error, ErrorKind, Result},
    tls::{ClientTls, ServerTls, TlsIdentity, TrustRoots},
};
use instant_acme::{ChallengeType, OrderStatus};
use rand_core::OsRng;
use rtk_crypto::{AeadKey, AeadNonce, ComputePool};
use rtk_env::Clock;
use rtk_types::DurationMs;
use rustls::pki_types::{CertificateDer, pem::PemObject};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

const ATTEMPT_BUDGET: Duration = Duration::from_secs(120);
const RETRY_DELAY: Duration = Duration::from_secs(60);
const MAX_RETRY_DELAY: Duration = Duration::from_secs(3600);
const MAX_STATE: usize = 1024 * 1024;

/// Public settings only. Account credentials and certificate keys live in encrypted state.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcmeConfig {
    pub directory: String,
    pub domains: Vec<String>,
    #[serde(default)]
    pub contacts: Vec<String>,
    pub accept_terms: bool,
    pub state_dir: PathBuf,
    /// The operator maps the public HTTP-01 port to this bounded challenge listener.
    pub http_listen: SocketAddr,
    /// Optional private ACME CA and explicit internal-address allowance (§17.3).
    pub ca_file: Option<PathBuf>,
    #[serde(default)]
    pub internal_addresses: Vec<IpAddr>,
}

pub struct CertificateRenewal {
    config: AcmeConfig,
    network: Network,
    lifecycle: CertificateLifecycle,
    store: Arc<SealedState>,
    pool: Arc<ComputePool>,
    challenges: Arc<RwLock<BTreeMap<String, String>>>,
}
impl CertificateRenewal {
    /// Startup is synchronous; the service's bounded compute pool owns later key/file work.
    pub fn new(
        config: AcmeConfig,
        bootstrap: Option<&TlsIdentity>,
        clients: Option<TrustRoots>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self> {
        let directory = Destination::parse(&config.directory)?;
        if directory.protocol() != Protocol::Https
            || config.domains.is_empty()
            || config.domains.len() > 100
            || config.contacts.len() > 16
            || config.contacts.iter().any(|c| c.len() > 1024)
            || config.internal_addresses.len() > 128
        {
            return Err(Error::new(ErrorKind::AcmeConfiguration));
        }
        // Validate before opening state or starting a task, using the same canonical host rules
        // as AcmeAccount::order. IP identifiers are not supported by this HTTP-01 owner.
        for domain in &config.domains {
            let d = Destination::parse(&format!("https://{domain}/"))?;
            if d.host() != domain || d.host().parse::<IpAddr>().is_ok() {
                return Err(Error::new(ErrorKind::InvalidDestination));
            }
        }
        let roots = match &config.ca_file {
            Some(path) => TrustRoots::Private(
                CertificateDer::pem_slice_iter(&std::fs::read(path).map_err(io_error)?)
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(|_| Error::new(ErrorKind::InvalidTlsConfiguration))?,
            ),
            None => TrustRoots::Public,
        };
        let mut policy = NetworkPolicy::default();
        policy
            .allowed_ports
            .insert((Protocol::Https, directory.port()));
        if !config.internal_addresses.is_empty() {
            policy.internal_destinations.push(InternalDestination {
                origin: directory.origin().clone(),
                addresses: config.internal_addresses.iter().copied().collect(),
            });
        }
        if !config.accept_terms {
            return Err(Error::new(ErrorKind::AcmeConfiguration));
        }
        let tls = ClientTls::new(roots, None, None, clock.clone())?;
        let network = Network::new(policy, Arc::new(SystemDns::new()?), tls);
        let store = Arc::new(
            SealedState::open(&config.state_dir, bootstrap).map_err(|error| {
                if error.kind == ErrorKind::Acme {
                    Error::new(ErrorKind::AcmeState)
                } else {
                    error
                }
            })?,
        );
        let saved = store
            .read("identity")
            .map_err(|_| Error::new(ErrorKind::AcmeState))?;
        let saved_identity = saved
            .as_ref()
            .map(|data| decode_identity(data).map_err(|_| Error::new(ErrorKind::AcmeState)))
            .transpose()?;
        let lifecycle =
            CertificateLifecycle::pending(saved_identity.as_ref().or(bootstrap), clients, clock)?;
        let pool = ComputePool::new(std::num::NonZeroUsize::MIN, std::num::NonZeroUsize::MIN)
            .map_err(|_| Error::new(ErrorKind::Acme))?;
        Ok(Self {
            config,
            network,
            lifecycle,
            store,
            pool: Arc::new(pool),
            challenges: Default::default(),
        })
    }
    pub fn tls(&self) -> ServerTls {
        ServerTls::Managed(self.lifecycle.clone())
    }

    /// The caller owns this future in its task tracker/JoinSet. Cancellation drops all ACME
    /// I/O and joins every challenge connection; no detached retry or timer survives it.
    pub async fn run(mut self, stop: CancellationToken) {
        let mut retry_delay = RETRY_DELAY;
        loop {
            if stop.is_cancelled() {
                return;
            }
            if self.lifecycle.due() {
                let attempt = async {
                    let listener = TcpListener::bind(self.config.http_listen)
                        .await
                        .map_err(io_error)?;
                    let challenge_stop = CancellationToken::new();
                    let mut tasks = JoinSet::new();
                    tasks.spawn(serve_challenges(
                        listener,
                        self.challenges.clone(),
                        challenge_stop.clone(),
                    ));
                    let result = tokio::select! {
                        biased;
                        () = stop.cancelled() => None,
                        result = tokio::time::timeout(ATTEMPT_BUDGET, self.renew()) => Some(result.map_err(|_| Error::new(ErrorKind::Deadline)).and_then(|r| r)),
                    };
                    challenge_stop.cancel();
                    while tasks.join_next().await.is_some() {}
                    if let Ok(mut challenges) = self.challenges.write() {
                        challenges.clear();
                    }
                    result.unwrap_or(Ok(()))
                };
                let delay = match attempt.await {
                    Err(error) => {
                        let alert = self.lifecycle.renewal_failed();
                        eprintln!(
                            "certificate renewal failed ({:?}); serving current until {:?}",
                            error.kind, alert.serving_current_until
                        );
                        let delay = retry_delay;
                        retry_delay = retry_delay.saturating_mul(2).min(MAX_RETRY_DELAY);
                        delay
                    }
                    Ok(()) => {
                        retry_delay = RETRY_DELAY;
                        RETRY_DELAY
                    }
                };
                if stop.is_cancelled() {
                    return;
                }
                tokio::select! { () = stop.cancelled() => return, () = tokio::time::sleep(delay) => {} }
            } else {
                tokio::select! { () = stop.cancelled() => return, () = tokio::time::sleep(self.lifecycle.next_check()) => {} }
            }
        }
    }

    async fn read(&self, name: &'static str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let store = self.store.clone();
        self.pool
            .submit(move || store.read(name))
            .map_err(compute_error)?
            .await
            .map_err(compute_error)?
    }
    async fn write(&self, name: &'static str, data: Zeroizing<Vec<u8>>) -> Result<()> {
        let store = self.store.clone();
        self.pool
            .submit(move || store.write(name, &data))
            .map_err(compute_error)?
            .await
            .map_err(compute_error)?
    }
    async fn renew(&mut self) -> Result<()> {
        let account = match self.read("account").await? {
            Some(data) => {
                AcmeAccount::restore(self.network.clone(), &AcmeCredentials::from_storage(data)?)
                    .await?
            }
            None => {
                let contacts: Vec<_> = self.config.contacts.iter().map(String::as_str).collect();
                let (account, credentials) = AcmeAccount::create(
                    self.network.clone(),
                    Destination::parse(&self.config.directory)?,
                    &contacts,
                    self.config.accept_terms,
                )
                .await?;
                self.write(
                    "account",
                    Zeroizing::new(credentials.as_bytes_for_storage().to_vec()),
                )
                .await?;
                account
            }
        };
        let pending = match self.read("order").await? {
            Some(data) if !data.is_empty() => data,
            _ => {
                let domains = self.config.domains.clone();
                let (csr, key) = self
                    .pool
                    .submit(move || {
                        let key =
                            rcgen::KeyPair::generate().map_err(|_| Error::new(ErrorKind::Acme))?;
                        let mut params = rcgen::CertificateParams::new(domains)
                            .map_err(|_| Error::new(ErrorKind::Acme))?;
                        params.distinguished_name = rcgen::DistinguishedName::new();
                        let csr = params
                            .serialize_request(&key)
                            .map_err(|_| Error::new(ErrorKind::Acme))?;
                        Ok::<_, Error>((csr.der().to_vec(), Zeroizing::new(key.serialize_der())))
                    })
                    .map_err(compute_error)?
                    .await
                    .map_err(compute_error)??;
                let order = account.order(&self.config.domains).await?;
                let pending = pack(&[order.url().as_bytes(), &csr, &key])?;
                // An interrupted attempt resumes this URL and this CSR/key, never a new order.
                self.write("order", pending.clone()).await?;
                pending
            }
        };
        let fields = unpack(&pending, 3)?;
        let url = std::str::from_utf8(fields[0]).map_err(|_| Error::new(ErrorKind::Acme))?;
        let mut order = account.resume_order(Destination::parse(url)?).await?;
        if order.status().await? == OrderStatus::Invalid {
            self.write("order", Zeroizing::new(Vec::new())).await?;
            return Err(Error::new(ErrorKind::Acme));
        }
        let challenges = order.challenges(ChallengeType::Http01).await?;
        {
            let mut map = self
                .challenges
                .write()
                .map_err(|_| Error::new(ErrorKind::Acme))?;
            for challenge in &challenges {
                if challenge.token.is_empty()
                    || challenge.token.len() > 512
                    || !challenge
                        .token
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                {
                    return Err(Error::new(ErrorKind::Acme));
                }
                map.insert(challenge.token.clone(), challenge.key_authorization.clone());
            }
        }
        for challenge in challenges {
            order
                .challenge_ready(&challenge.identifier, ChallengeType::Http01)
                .await?;
        }
        let identity = match order
            .finish(
                fields[1],
                Zeroizing::new(fields[2].to_vec()),
                DurationMs::from_millis(ATTEMPT_BUDGET.as_millis() as u64),
            )
            .await
        {
            Ok(identity) => identity,
            Err(error) => {
                if error.kind == ErrorKind::InvalidTlsConfiguration {
                    self.write("order", Zeroizing::new(Vec::new())).await?;
                }
                return Err(error);
            }
        };
        // Validate the complete replacement (including retained proxy/client authentication)
        // before committing it. Persistence precedes the single atomic publication.
        let mut next = self.lifecycle.clone();
        let validation = (|| -> Result<rtk_types::Timestamp> {
            let (before, after) = crate::acme::validity(&identity)?;
            let current = self.lifecycle.expires_at()?;
            if current.is_some_and(|current| after <= current) || before >= after {
                return Err(Error::new(ErrorKind::InvalidTlsConfiguration));
            }
            let _ = CertificateLifecycle::with_client_roots(
                &identity,
                next.client_roots(),
                next.clock(),
            )?;
            use x509_parser::prelude::FromDer;
            let (_, leaf) = x509_parser::certificate::X509Certificate::from_der(
                identity
                    .certificates()
                    .first()
                    .ok_or_else(|| Error::new(ErrorKind::InvalidTlsConfiguration))?,
            )
            .map_err(|_| Error::new(ErrorKind::InvalidTlsConfiguration))?;
            let names = leaf
                .subject_alternative_name()
                .map_err(|_| Error::new(ErrorKind::InvalidTlsConfiguration))?
                .ok_or_else(|| Error::new(ErrorKind::InvalidTlsConfiguration))?;
            if self.config.domains.iter().any(|domain| !names.value.general_names.iter().any(|name| matches!(name, x509_parser::extensions::GeneralName::DNSName(name) if name.eq_ignore_ascii_case(domain)))) { return Err(Error::new(ErrorKind::InvalidTlsConfiguration)); }
            Ok(after)
        })();
        let after = match validation {
            Ok(after) => after,
            Err(error) => {
                // An issued unusable certificate is terminal for this order. Preserve the
                // serving configuration and retry with a fresh order, rather than pinning
                // every future attempt to the same invalid certificate.
                self.write("order", Zeroizing::new(Vec::new())).await?;
                return Err(error);
            }
        };
        let certs = pack(
            &identity
                .certificates()
                .iter()
                .map(|cert| cert.as_ref())
                .collect::<Vec<_>>(),
        )?;
        self.write("identity", pack(&[identity.key_bytes(), &certs])?)
            .await?;
        next.install(&identity)
            .map_err(|_| Error::new(ErrorKind::InvalidTlsConfiguration))?;
        self.write("order", Zeroizing::new(Vec::new())).await?;
        tracing::info!(expires = ?after, "certificate renewed");
        Ok(())
    }
}

fn compute_error(_: impl std::fmt::Display) -> Error {
    Error::new(ErrorKind::Acme)
}
fn io_error(_: std::io::Error) -> Error {
    Error::new(ErrorKind::Acme)
}

struct SealedState {
    dir: PathBuf,
    key: AeadKey,
    _lock: std::fs::File,
}
impl SealedState {
    fn open(dir: &Path, bootstrap: Option<&TlsIdentity>) -> Result<Self> {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(dir).map_err(io_error)?;
        let metadata = std::fs::symlink_metadata(dir).map_err(io_error)?;
        if !metadata.is_dir() {
            return Err(Error::new(ErrorKind::AcmeState));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o077 != 0 {
                return Err(Error::new(ErrorKind::AcmeState));
            }
        }
        let mut options = std::fs::OpenOptions::new();
        options.create(true).truncate(false).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let lock = options.open(dir.join("owner.lock")).map_err(io_error)?;
        lock.try_lock()
            .map_err(|_| Error::new(ErrorKind::AcmeStateLocked))?;
        let key_path = dir.join("state.key");
        let mut key = Zeroizing::new([0; 32]);
        match std::fs::File::open(&key_path) {
            Ok(mut file) => {
                let metadata = file.metadata().map_err(io_error)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if metadata.permissions().mode() & 0o077 != 0 {
                        return Err(Error::new(ErrorKind::AcmeStateKey));
                    }
                }
                if !metadata.is_file() || metadata.len() != 32 {
                    return Err(Error::new(ErrorKind::AcmeStateKey));
                }
                file.read_exact(&mut *key)
                    .map_err(|_| Error::new(ErrorKind::AcmeStateKey))?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                // Preserve existing encrypted state when upgrading from bootstrap-key wrapping.
                let legacy = ["identity", "account", "order"]
                    .iter()
                    .any(|name| dir.join(name).exists());
                if legacy {
                    let bootstrap = bootstrap.ok_or_else(|| Error::new(ErrorKind::AcmeStateKey))?;
                    rtk_crypto::hkdf_sha256(
                        b"ratatoskr.acme.state/1",
                        bootstrap.key_bytes(),
                        b"account-order-certificate",
                        &mut *key,
                    )
                    .map_err(|_| Error::new(ErrorKind::AcmeStateKey))?;
                } else {
                    rand_core::RngCore::try_fill_bytes(&mut OsRng, &mut *key)
                        .map_err(|_| Error::new(ErrorKind::EntropyUnavailable))?;
                }
                if legacy {
                    let check = AeadKey::from_bytes(key.clone());
                    for name in ["identity", "account", "order"] {
                        if dir.join(name).exists() {
                            let mut bytes = Vec::new();
                            std::fs::File::open(dir.join(name))
                                .map_err(io_error)?
                                .take((MAX_STATE + 1) as u64)
                                .read_to_end(&mut bytes)
                                .map_err(io_error)?;
                            if bytes.len() < 12 || bytes.len() > MAX_STATE {
                                return Err(Error::new(ErrorKind::AcmeState));
                            }
                            let nonce = AeadNonce(
                                bytes[..12]
                                    .try_into()
                                    .map_err(|_| Error::new(ErrorKind::AcmeState))?,
                            );
                            check
                                .open(&nonce, name.as_bytes(), &bytes[12..])
                                .map_err(|_| Error::new(ErrorKind::AcmeState))?;
                        }
                    }
                }
                let mut file = tempfile::NamedTempFile::new_in(dir).map_err(io_error)?;
                file.write_all(&*key).map_err(io_error)?;
                file.as_file().sync_all().map_err(io_error)?;
                file.persist_noclobber(&key_path)
                    .map_err(|e| io_error(e.error))?;
                std::fs::File::open(dir)
                    .and_then(|f| f.sync_all())
                    .map_err(io_error)?;
            }
            Err(_) => return Err(Error::new(ErrorKind::AcmeStateKey)),
        }
        Ok(Self {
            dir: dir.to_owned(),
            key: AeadKey::from_bytes(key),
            _lock: lock,
        })
    }
    fn read(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let file = match std::fs::File::open(self.dir.join(name)) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(io_error(error)),
        };
        let mut data = Vec::new();
        file.take((MAX_STATE + 1) as u64)
            .read_to_end(&mut data)
            .map_err(io_error)?;
        if data.len() > MAX_STATE || data.len() < 12 {
            return Err(Error::new(ErrorKind::Acme));
        }
        let nonce = AeadNonce(
            data[..12]
                .try_into()
                .map_err(|_| Error::new(ErrorKind::Acme))?,
        );
        self.key
            .open(&nonce, name.as_bytes(), &data[12..])
            .map(Some)
            .map_err(|_| Error::new(ErrorKind::Acme))
    }
    fn write(&self, name: &str, data: &[u8]) -> Result<()> {
        if data.len() > MAX_STATE - 64 {
            return Err(Error::new(ErrorKind::Acme));
        }
        let mut nonce = AeadNonce([0; 12]);
        rand_core::RngCore::try_fill_bytes(&mut OsRng, &mut nonce.0)
            .map_err(|_| Error::new(ErrorKind::EntropyUnavailable))?;
        let ciphertext = self
            .key
            .seal(&nonce, name.as_bytes(), data)
            .map_err(|_| Error::new(ErrorKind::Acme))?;
        let mut file = tempfile::NamedTempFile::new_in(&self.dir).map_err(io_error)?;
        file.write_all(&nonce.0).map_err(io_error)?;
        file.write_all(&ciphertext).map_err(io_error)?;
        file.as_file().sync_all().map_err(io_error)?;
        file.persist(self.dir.join(name))
            .map_err(|e| io_error(e.error))?;
        std::fs::File::open(&self.dir)
            .and_then(|f| f.sync_all())
            .map_err(io_error)
    }
}
fn pack(parts: &[&[u8]]) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    for part in parts {
        if part.len() > MAX_STATE
            || bytes.len().saturating_add(part.len()).saturating_add(4) > MAX_STATE
        {
            return Err(Error::new(ErrorKind::Acme));
        }
        bytes.extend_from_slice(&(part.len() as u32).to_le_bytes());
        bytes.extend_from_slice(part);
    }
    Ok(bytes)
}
fn unpack(mut bytes: &[u8], max: usize) -> Result<Vec<&[u8]>> {
    let mut parts = Vec::new();
    while !bytes.is_empty() {
        if parts.len() >= max || bytes.len() < 4 {
            return Err(Error::new(ErrorKind::Acme));
        }
        let len = u32::from_le_bytes(
            bytes[..4]
                .try_into()
                .map_err(|_| Error::new(ErrorKind::Acme))?,
        ) as usize;
        let (part, rest) = bytes[4..]
            .split_at_checked(len)
            .ok_or_else(|| Error::new(ErrorKind::Acme))?;
        parts.push(part);
        bytes = rest;
    }
    if parts.len() != max {
        return Err(Error::new(ErrorKind::Acme));
    }
    Ok(parts)
}
fn decode_identity(bytes: &[u8]) -> Result<TlsIdentity> {
    let fields = unpack(bytes, 2)?;
    // Certificates have a separate bounded sequence, with no secret allocation.
    let mut chain_bytes = fields[1];
    let mut certs = Vec::new();
    while !chain_bytes.is_empty() {
        if certs.len() >= 16 || chain_bytes.len() < 4 {
            return Err(Error::new(ErrorKind::Acme));
        }
        let len = u32::from_le_bytes(
            chain_bytes[..4]
                .try_into()
                .map_err(|_| Error::new(ErrorKind::Acme))?,
        ) as usize;
        let (cert, rest) = chain_bytes[4..]
            .split_at_checked(len)
            .ok_or_else(|| Error::new(ErrorKind::Acme))?;
        certs.push(CertificateDer::from(cert.to_vec()));
        chain_bytes = rest;
    }
    TlsIdentity::from_pkcs8(certs, Zeroizing::new(fields[0].to_vec()))
}

async fn serve_challenges(
    listener: TcpListener,
    challenges: Arc<RwLock<BTreeMap<String, String>>>,
    stop: CancellationToken,
) {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            () = stop.cancelled() => break,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
            accepted = listener.accept(), if tasks.len() < 16 => {
                let Ok((mut socket, _)) = accepted else { break; };
                let challenges = challenges.clone();
                tasks.spawn(async move {
                    let _ = tokio::time::timeout(Duration::from_secs(5), async {
                        let mut request = Vec::new();
                        while request.len() < 4096 && !request.ends_with(b"\r\n\r\n") {
                            let byte = socket.read_u8().await?;
                            request.push(byte);
                        }
                        let complete = request.ends_with(b"\r\n\r\n");
                        let request = std::str::from_utf8(&request).unwrap_or("");
                        let mut words = request.lines().next().unwrap_or("").split_whitespace();
                        let method = words.next();
                        let token = words.next().and_then(|path| path.strip_prefix("/.well-known/acme-challenge/"));
                        let body = if complete && method == Some("GET") { challenges.read().ok().and_then(|map| token.and_then(|token| map.get(token).cloned())) } else { None };
                        let status = if body.is_some() { "200 OK" } else { "404 Not Found" };
                        let body = body.unwrap_or_default();
                        let hsts = crate::tls::HSTS_VALUE;
                        socket.write_all(format!("HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nStrict-Transport-Security: {hsts}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await?;
                        socket.shutdown().await
                    }).await;
                });
            }
        }
    }
    tasks.shutdown().await;
}
