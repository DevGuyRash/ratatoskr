//! C2SP witness role with independent TLS and durable pins/heads (PRD §7.6; spec 05 §7.6).
use crate::{Error, Result, supervisor::RoleContext};
use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, State},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use rtk_crypto::{ComputePool, FileKeyStore, KeyStore, OsRng, X25519Secret};
use rtk_env::Clock;
use rtk_kt::{
    AddCheckpointRequest, AddCheckpointResponse, NoteRole, SqliteStore, TransparencyPublicKey,
    TransparencySigningKey, UniformWitnessPolicy, Witness, WitnessRecord,
};
use rtk_store::{EndpointStore, StoreError};
use rtk_types::{HasOutcome, Outcome};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    path::Path as FsPath,
    sync::{Arc, Mutex},
};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

const MAX_REGISTRATIONS: usize = 65_536;
const SEED_KEY: &str = "rtkd.witness.c2sp-seed";
const DECLARATION_KEY: &str = "rtkd.witness.declaration";
const OPERATOR_KEY: &str = "rtkd.witness.operator";
const STOPPED: &str = "stopped.json";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessLogRegistration {
    pub origin: String,
    pub key: TransparencyPublicKey,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessConfiguration {
    pub record: WitnessRecord,
    pub initial_log: WitnessLogRegistration,
    pub listen: SocketAddr,
    /// Public certificate chain only; the role reads its private 0600 TLS key locally.
    pub certificates: Vec<Vec<u8>>,
}

/// The C2SP key of a witness or a release log: derived for `name` from a secret in the role's own
/// encrypted key store, which is made on first use.
pub(crate) fn note_signer(
    directory: &FsPath,
    name: &str,
    role: NoteRole,
    stored: &str,
    salt: &[u8],
) -> Result<(Arc<FileKeyStore>, TransparencySigningKey)> {
    let keys = crate::custody::key_store(directory)?;
    let agreement = match keys.agreement_key(stored).map_err(domain)? {
        Some(key) => key,
        None => {
            let key = X25519Secret::generate(&mut OsRng);
            keys.put_agreement_key(stored, &key).map_err(domain)?;
            key
        }
    };
    let shared = agreement
        .diffie_hellman(&agreement.public_key())
        .map_err(domain)?;
    let mut seed = Zeroizing::new([0; 32]);
    rtk_crypto::hkdf_sha256(salt, shared.as_ref(), name.as_bytes(), seed.as_mut())
        .map_err(domain)?;
    let signer = TransparencySigningKey::from_seed(name, role, &seed).map_err(domain)?;
    Ok((keys, signer))
}

fn signer(directory: &FsPath, name: &str) -> Result<(Arc<FileKeyStore>, TransparencySigningKey)> {
    note_signer(
        directory,
        name,
        NoteRole::Witness,
        SEED_KEY,
        b"ratatoskr.role.witness.c2sp-seed/1",
    )
}

/// The facts a witness operator declares and signs (§25 A2, A3).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessDeclaration {
    pub name: String,
    pub operator: String,
    pub infrastructure: String,
    /// The public HTTPS address of this witness, with the port it listens on.
    pub endpoint: String,
    pub independence: rtk_kt::IndependenceStatement,
}

/// Sign `declaration` with a key of this witness, write the configuration `rtkd witness` runs
/// with, and return the record that others pin. The operator puts the TLS key beside it as
/// `witness/tls-key.der`.
///
/// `logs` are registered before anybody can reach the witness. Registration is open and the first
/// key for an origin stays, so a log whose name is known could otherwise be taken by a stranger.
pub fn configure_witness(
    state: &FsPath,
    declaration: WitnessDeclaration,
    logs: Vec<WitnessLogRegistration>,
    listen: SocketAddr,
    certificates: Vec<Vec<u8>>,
) -> Result<WitnessRecord> {
    let initial_log = logs
        .first()
        .cloned()
        .ok_or_else(|| Error::malformed("a witness needs a log"))?;
    // A pin is for good, so a key given for the wrong log would end that log. An authority or a
    // release log names its key after itself; a broker's key has one name for all of its logs.
    if logs
        .iter()
        .any(|log| log.key.name() != log.origin && log.key.name() != rtk_broker::KT_KEY_NAME)
    {
        return Err(Error::denied("this key belongs to another log"));
    }
    let directory = state.join("witness");
    let (keys, signer) = signer(&directory, &declaration.name)?;
    let key = match keys.signing_key(DECLARATION_KEY).map_err(domain)? {
        Some(key) => key,
        None => {
            let key = rtk_crypto::SigningKey::generate(&mut OsRng, rtk_crypto::KeyClass::Witness);
            keys.put_signing_key(DECLARATION_KEY, &key)
                .map_err(domain)?;
            key
        }
    };
    let record = WitnessRecord {
        name: declaration.name,
        public_key: signer.public_key(),
        declared_operator: declaration.operator,
        declared_infrastructure: declaration.infrastructure,
        cosigning_endpoint: declaration.endpoint,
        independence: declaration.independence,
        declaration_key: key.verifying_key(),
        declaration_signature: None,
    }
    .sign_declaration(&key)
    .map_err(domain)?;
    record.verify_declaration().map_err(domain)?;
    let registry = EndpointStore::open(directory.join("registrations.db")).map_err(domain)?;
    for log in &logs {
        let key = rtk_codec::to_vec(&log.key).map_err(domain)?;
        let origin = log.origin.as_bytes();
        let pinned: Vec<u8> = registry
            .with_txn(|tx| {
                tx.execute(
                    "INSERT INTO endpoint_kv(key,value) VALUES(?1,?2) ON CONFLICT(key) DO NOTHING",
                    [origin, key.as_slice()],
                )
                .map_err(sql)?;
                tx.query_row(
                    "SELECT value FROM endpoint_kv WHERE key=?1",
                    [origin],
                    |row| row.get(0),
                )
                .map_err(sql)
            })
            .map_err(domain)?;
        if pinned != key {
            return Err(Error::denied("this log is registered with another key"));
        }
    }
    let configuration = rtk_codec::to_vec(&WitnessConfiguration {
        record: record.clone(),
        initial_log,
        listen,
        certificates,
    })
    .map_err(domain)?;
    std::fs::write(directory.join("configuration.rce"), configuration)?;
    Ok(record)
}

/// A witness operator's statement and the key it is signed with (§25 A2).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessStatement {
    pub operator_statement: rtk_kt::SignedOperatorStatement,
    pub operator_key: rtk_crypto::VerifyingKey,
}

/// Sign `statement` with this operator's own key, made on first use. It has to be about the
/// witness configured in `state`.
pub fn witness_statement(
    state: &FsPath,
    statement: rtk_kt::OperatorStatement,
) -> Result<WitnessStatement> {
    let directory = state.join("witness");
    let configuration: WitnessConfiguration =
        rtk_codec::from_slice(&std::fs::read(directory.join("configuration.rce"))?)
            .map_err(|_| Error::malformed("witness configuration"))?;
    if statement.operator != configuration.record.declared_operator
        || statement.independence != configuration.record.independence
        || !statement.roles.contains(&rtk_kt::OperatorRole::KtWitness)
    {
        return Err(Error::denied(
            "the statement does not repeat the operator and independence of the declaration, or lacks the role `kt-witness`",
        ));
    }
    let keys = crate::custody::key_store(&directory)?;
    let key = match keys.signing_key(OPERATOR_KEY).map_err(domain)? {
        Some(key) => key,
        None => {
            let key = rtk_crypto::SigningKey::generate(&mut OsRng, rtk_crypto::KeyClass::Broker);
            keys.put_signing_key(OPERATOR_KEY, &key).map_err(domain)?;
            key
        }
    };
    Ok(WitnessStatement {
        operator_key: key.verifying_key(),
        operator_statement: rtk_kt::sign_operator_statement(statement, &key).map_err(domain)?,
    })
}

/// Why a witness signs nothing for a log any more. Everybody can read it at `policy`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoppedLog {
    pub reason: String,
    pub since: rtk_types::Timestamp,
}

/// Stop signing for the log `origin`, or resume when `reason` is absent. A running witness follows
/// at its next request. The other logs go on (§7.6, §25 A2).
pub fn stop_witnessing(
    state: &FsPath,
    origin: &str,
    reason: Option<String>,
    now: rtk_types::Timestamp,
) -> Result<()> {
    rtk_kt::LogHead::empty(origin).map_err(domain)?;
    let directory = state.join("witness");
    if !directory.join("configuration.rce").is_file() {
        return Err(Error::refused(Outcome::NotFound, "a configured witness"));
    }
    let mut stopped = stopped(&directory)?;
    match reason {
        Some(reason) => {
            if reason.trim().is_empty()
                || reason.len() > 512
                || reason.chars().any(char::is_control)
            {
                return Err(Error::malformed(
                    "the reason is published: 1 to 512 characters",
                ));
            }
            stopped.insert(origin.to_owned(), StoppedLog { reason, since: now });
        }
        None => {
            stopped
                .remove(origin)
                .ok_or_else(|| Error::refused(Outcome::NotFound, "a stopped log of this name"))?;
        }
    }
    let bytes = serde_json::to_vec(&stopped).map_err(|_| Error::malformed("stopped logs"))?;
    let mut file = tempfile::NamedTempFile::new_in(&directory)?;
    std::io::Write::write_all(&mut file, &bytes)?;
    file.as_file().sync_all()?;
    file.persist(directory.join(STOPPED)).map_err(|e| e.error)?;
    rtk_crypto::private_fs::sync_directory(&directory)?;
    Ok(())
}

fn stopped(directory: &FsPath) -> Result<BTreeMap<String, StoppedLog>> {
    match std::fs::read(directory.join(STOPPED)) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|_| Error::refused(Outcome::Failed, "the list of stopped witness logs")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(error) => Err(error.into()),
    }
}

/// Provision the encrypted witness key and return only its public C2SP key for the operator's
/// signed WitnessRecord. The key namespace is disjoint from endpoint/custodian key namespaces.
pub async fn witness_public_key(state: &FsPath, name: &str) -> Result<TransparencyPublicKey> {
    #[cfg(windows)]
    rtk_ipc::ensure_secure_socket_dir(state)?;
    let directory = state.join("witness");
    let name = name.to_owned();
    let pool = crate::custody::pool()?;
    pool.submit(move || signer(&directory, &name).map(|(_, key)| key.public_key()))
        .map_err(domain)?
        .await
        .map_err(domain)?
}

struct WitnessState {
    directory: std::path::PathBuf,
    witness: Witness<SqliteStore>,
    registry: EndpointStore,
    registrations: BTreeMap<String, TransparencyPublicKey>,
    _keys: Arc<FileKeyStore>,
}
impl WitnessState {
    /// Follow what the operator stopped or resumed. An unreadable list signs nothing.
    fn follow_stops(&mut self) -> Result<BTreeMap<String, StoppedLog>> {
        let stopped = stopped(&self.directory)?;
        self.witness.set_stopped(stopped.keys().cloned().collect());
        Ok(stopped)
    }
}
#[derive(Clone)]
struct Shared {
    state: Arc<Mutex<WitnessState>>,
    pool: Arc<ComputePool>,
    clock: Arc<dyn Clock>,
    cancel: CancellationToken,
}
impl Shared {
    async fn add(&self, bytes: Vec<u8>) -> Result<AddCheckpointResponse> {
        let request = AddCheckpointRequest::parse(&bytes).map_err(domain)?;
        let state = self.state.clone();
        let now = self.clock.now();
        let cancel = self.cancel.clone();
        self.pool
            .submit(move || {
                let mut state = state
                    .lock()
                    .map_err(|_| Error::refused(Outcome::Failed, "witness state lock"))?;
                if cancel.is_cancelled() {
                    return Err(Error::refused(
                        Outcome::TargetUnavailable,
                        "witness stopped",
                    ));
                }
                state.follow_stops()?;
                Ok(state.witness.add_checkpoint(&request, now))
            })
            .map_err(domain)?
            .await
            .map_err(domain)?
    }
    async fn register(&self, registration: WitnessLogRegistration) -> Result<()> {
        let state = self.state.clone();
        let now = self.clock.now();
        let cancel = self.cancel.clone();
        self.pool.submit(move || {
            let mut state = state.lock().map_err(|_| Error::refused(Outcome::Failed, "witness state lock"))?;
            if cancel.is_cancelled() { return Err(Error::refused(Outcome::TargetUnavailable, "witness stopped")); }
            if state.registrations.len() >= MAX_REGISTRATIONS && !state.registrations.contains_key(&registration.origin) {
                return Err(Error::refused(Outcome::Overloaded, "witness registration registry"));
            }
            state.follow_stops()?;
            state.witness.register_deployment(&registration.origin, registration.key.clone(), now).map_err(domain)?;
            let encoded = rtk_codec::to_vec(&registration.key).map_err(domain)?;
            if let Err(error) = state.registry.with_txn(|tx| {
                tx.execute("INSERT INTO endpoint_kv(key,value) VALUES(?1,?2) ON CONFLICT(key) DO NOTHING", [&registration.origin.as_bytes(), &encoded.as_slice()]).map_err(sql)?;
                Ok(())
            }) {
                // A pin must be confirmed durable before any caller may use it. If durability
                // is unknown, stop admission until a new incarnation reloads the actual registry.
                cancel.cancel(); return Err(domain(error));
            }
            state.registrations.insert(registration.origin, registration.key);
            Ok(())
        }).map_err(domain)?.await.map_err(domain)?
    }
    async fn stopped(&self) -> Result<BTreeMap<String, StoppedLog>> {
        let state = self.state.clone();
        self.pool
            .submit(move || {
                state
                    .lock()
                    .map_err(|_| Error::refused(Outcome::Failed, "witness state lock"))?
                    .follow_stops()
            })
            .map_err(domain)?
            .await
            .map_err(domain)?
    }
    async fn latest(&self, hash: Vec<u8>) -> Result<Vec<u8>> {
        let state = self.state.clone();
        self.pool
            .submit(move || {
                let state = state
                    .lock()
                    .map_err(|_| Error::refused(Outcome::Failed, "witness state lock"))?;
                let origin = state
                    .registrations
                    .keys()
                    .find(|origin| rtk_crypto::sha256(origin.as_bytes()).as_slice() == hash)
                    .ok_or_else(|| Error::refused(Outcome::NotFound, "witness origin"))?;
                state
                    .witness
                    .latest_cosigned(origin)
                    .map_err(domain)?
                    .map(|note| note.as_bytes().to_vec())
                    .ok_or_else(|| Error::refused(Outcome::NotFound, "witness checkpoint"))
            })
            .map_err(domain)?
            .await
            .map_err(domain)?
    }
}
fn sql(error: impl std::fmt::Display) -> StoreError {
    StoreError::Backend(error.to_string())
}
fn domain(error: impl HasOutcome) -> Error {
    Error::refused(error.outcome(), "witness role")
}

pub async fn witness(mut context: RoleContext) -> Result<()> {
    let directory = context
        .state_directory
        .as_ref()
        .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "witness state directory"))?
        .join("witness");
    let pool = crate::custody::pool()?;
    let clock: Arc<dyn Clock> = Arc::new(rtk_env::SystemClock);
    let setup_directory = directory.clone();
    let (configuration, state, tls, prefix) = pool
        .submit(move || -> Result<_> {
            let path = setup_directory.join("configuration.rce");
            let metadata = std::fs::symlink_metadata(&path)?;
            if !metadata.is_file() || metadata.len() > 256 * 1024 {
                return Err(Error::malformed("witness configuration file"));
            }
            let configuration: WitnessConfiguration = rtk_codec::from_slice_with_limits(
                &std::fs::read(path)?,
                rtk_codec::Limits {
                    max_size: 256 * 1024,
                    max_depth: 32,
                    max_seq_len: 4096,
                },
            )
            .map_err(domain)?;
            configuration.record.verify_declaration().map_err(domain)?;
            let endpoint = url::Url::parse(&configuration.record.cosigning_endpoint)
                .map_err(|_| Error::malformed("witness endpoint"))?;
            let destination = rtk_net::Destination::parse(&configuration.record.cosigning_endpoint)
                .map_err(domain)?;
            let prefix = endpoint.path().trim_end_matches('/').to_owned();
            if destination.protocol() != rtk_net::Protocol::Https
                || destination.port() != configuration.listen.port()
                || endpoint.query().is_some()
                || endpoint.fragment().is_some()
                || prefix.len() > 128
                || !prefix
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/_-.".contains(&b))
                || configuration.certificates.is_empty()
                || configuration.certificates.len() > 8
            {
                return Err(Error::malformed("witness TLS endpoint binding"));
            }
            let (keys, signing) = signer(&setup_directory, &configuration.record.name)?;
            let mut witness = Witness::new(
                configuration.record.clone(),
                signing,
                configuration.initial_log.key.clone(),
                &configuration.initial_log.origin,
                SqliteStore::open(setup_directory.join("heads.db")).map_err(domain)?,
                UniformWitnessPolicy::default(),
            )
            .map_err(domain)?;
            let registry =
                EndpointStore::open(setup_directory.join("registrations.db")).map_err(domain)?;
            let registrations = registry
                .with_txn(|tx| {
                    let mut query = tx
                        .prepare("SELECT key,value FROM endpoint_kv ORDER BY key LIMIT 65537")
                        .map_err(sql)?;
                    let mut rows = query.query([]).map_err(sql)?;
                    let mut entries = BTreeMap::new();
                    while let Some(row) = rows.next().map_err(sql)? {
                        if entries.len() >= MAX_REGISTRATIONS {
                            return Err(StoreError::Backend(
                                "witness registration registry limit".into(),
                            ));
                        }
                        let origin: Vec<u8> = row.get(0).map_err(sql)?;
                        let value: Vec<u8> = row.get(1).map_err(sql)?;
                        let origin = String::from_utf8(origin).map_err(sql)?;
                        let key = rtk_codec::from_slice_with_limits(
                            &value,
                            rtk_codec::Limits {
                                max_size: 4096,
                                max_depth: 8,
                                max_seq_len: 4096,
                            },
                        )
                        .map_err(sql)?;
                        entries.insert(origin, key);
                    }
                    Ok(entries)
                })
                .map_err(domain)?;
            witness
                .restore_deployments(registrations.clone())
                .map_err(domain)?;
            let mut registrations = registrations;
            if registrations
                .get(&configuration.initial_log.origin)
                .is_some_and(|key| key != &configuration.initial_log.key)
            {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "witness initial log pin changed",
                ));
            }
            registrations.insert(
                configuration.initial_log.origin.clone(),
                configuration.initial_log.key.clone(),
            );
        let initial_key = rtk_codec::to_vec(&configuration.initial_log.key).map_err(domain)?;
        registry.with_txn(|tx| {
            tx.execute("INSERT INTO endpoint_kv(key,value) VALUES(?1,?2) ON CONFLICT(key) DO NOTHING", [&configuration.initial_log.origin.as_bytes(), &initial_key.as_slice()]).map_err(sql)?;
            Ok(())
        }).map_err(domain)?;
            let key_path = setup_directory.join("tls-key.der");
            use std::io::Read;
            let key_file = rtk_crypto::private_fs::open(key_path).map_err(|e| {
                if e.kind() == std::io::ErrorKind::PermissionDenied { Error::denied("witness TLS key file") }
                else { e.into() }
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if key_file.metadata()?.permissions().mode() & 0o777 != 0o600 {
                    return Err(Error::denied("witness TLS key file"));
                }
            }
            let mut key_bytes = Zeroizing::new(Vec::with_capacity(64 * 1024 + 1));
            key_file.take(64 * 1024 + 1).read_to_end(&mut key_bytes)?;
            if key_bytes.len() > 64 * 1024 {
                return Err(Error::denied("witness TLS key file"));
            }
            let identity = rtk_net::tls::TlsIdentity::from_pkcs8(
                configuration
                    .certificates
                    .iter()
                    .cloned()
                    .map(Into::into)
                    .collect(),
                key_bytes,
            )
            .map_err(domain)?;
            Ok((
                configuration,
                WitnessState {
                    directory: setup_directory.clone(),
                    witness,
                    registry,
                    registrations,
                    _keys: keys,
                },
                identity,
                prefix,
            ))
        })
        .map_err(domain)?
        .await
        .map_err(domain)??;
    let tls = rtk_net::tls::server_config(&tls, None, clock.clone()).map_err(domain)?;
    let listener = TcpListener::bind(configuration.listen).await?;
    let shared = Shared {
        state: Arc::new(Mutex::new(state)),
        pool,
        clock,
        cancel: context.cancellation.clone(),
    };
    let router = Router::new()
        .route(&format!("{prefix}/add-checkpoint"), post(add_checkpoint))
        .route(&format!("{prefix}/register"), post(register))
        .route(&format!("{prefix}/{{origin}}/checkpoint"), get(latest))
        .route(&format!("{prefix}/policy"), get(policy))
        .layer(DefaultBodyLimit::max(20_000))
        .with_state(shared.clone());
    context.ready()?;
    let http =
        crate::inbound_https::serve(listener, move || tls.clone(), router, shared.cancel.clone());
    tokio::pin!(http);
    let mut http_finished = false;
    let result = loop {
        tokio::select! {
            biased;
            _ = shared.cancel.cancelled() => break Ok(()),
            result = &mut http => { http_finished = true; break result; },
            received = context.channel.recv() => {
                match received {
                    Ok(bytes) if bytes == b"policy" => {
                        let policy = rtk_codec::to_vec(&UniformWitnessPolicy::default()).map_err(domain)?;
                        if let Err(error) = context.channel.send(&policy).await { break Err(error.into()); }
                    },
                    Ok(_) => break Err(Error::malformed("witness supervisor command")),
                    Err(error) => break Err(error.into()),
                }
            },
        }
    };
    shared.cancel.cancel();
    let cleanup = if http_finished { Ok(()) } else { http.await };
    result.and(cleanup)
}

fn response(status: http::StatusCode, content_type: &'static str, bytes: Vec<u8>) -> Response {
    let mut response =
        (status, [(http::header::CONTENT_TYPE, content_type)], bytes).into_response();
    rtk_net::tls::insert_hsts(response.headers_mut());
    response
}
async fn add_checkpoint(
    State(shared): State<Shared>,
    body: std::result::Result<Bytes, axum::extract::rejection::BytesRejection>,
) -> Response {
    let Ok(body) = body else {
        return http::StatusCode::BAD_REQUEST.into_response();
    };
    match shared.add(body.to_vec()).await {
        Ok(answer) => match answer.wire_body() {
            Ok((kind, bytes)) => response(
                http::StatusCode::from_u16(answer.status as u16)
                    .unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR),
                kind,
                bytes,
            ),
            Err(_) => http::StatusCode::SERVICE_UNAVAILABLE.into_response(),
        },
        Err(error) if error.outcome() == Outcome::Malformed => {
            http::StatusCode::BAD_REQUEST.into_response()
        }
        Err(_) => http::StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}
async fn register(State(shared): State<Shared>, body: Bytes) -> Response {
    let registration: WitnessLogRegistration = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => return http::StatusCode::BAD_REQUEST.into_response(),
    };
    match shared.register(registration).await {
        Ok(()) => http::StatusCode::OK.into_response(),
        Err(error) => response(
            http::StatusCode::SERVICE_UNAVAILABLE,
            "text/plain; charset=utf-8",
            format!("{}\n", error.outcome()).into_bytes(),
        ),
    }
}
async fn latest(State(shared): State<Shared>, Path(origin): Path<String>) -> Response {
    if origin.len() != 64 {
        return http::StatusCode::BAD_REQUEST.into_response();
    }
    let hash = match data_encoding::HEXLOWER.decode(origin.as_bytes()) {
        Ok(value) => value,
        Err(_) => return http::StatusCode::BAD_REQUEST.into_response(),
    };
    match shared.latest(hash).await {
        Ok(note) => response(http::StatusCode::OK, "text/plain; charset=utf-8", note),
        Err(error) if error.outcome() == Outcome::NotFound => {
            http::StatusCode::NOT_FOUND.into_response()
        }
        Err(_) => http::StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}
async fn policy(State(shared): State<Shared>) -> Response {
    let Ok(stopped) = shared.stopped().await else {
        return http::StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    // By the hash that `checkpoint` uses. The name of a private server is not this witness's to
    // tell, and whoever watches that log knows it.
    let stopped: Vec<_> = stopped
        .into_iter()
        .map(|(origin, stop)| {
            serde_json::json!({
                "log_sha256": data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(origin.as_bytes())),
                "reason": stop.reason,
                "since": stop.since,
            })
        })
        .collect();
    let limits = UniformWitnessPolicy::default();
    let policy = serde_json::json!({
        "registrations_per_day": limits.registrations_per_day,
        "checkpoints_per_log_per_minute": limits.checkpoints_per_log_per_minute,
        "retained_registrations": MAX_REGISTRATIONS,
        "refusal_policy": "malformed, unknown origin, log-key change, rate limit, capacity, inconsistency, unavailable durable storage or stopped by the operator for a published reason",
        "stopped_logs": stopped,
    });
    match serde_json::to_vec(&policy) {
        Ok(bytes) => response(http::StatusCode::OK, "application/json", bytes),
        Err(_) => http::StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// Change all registrations made under the outgoing key together. The
/// witness's heads and consistency checks stay in place (§7.6).
pub(crate) fn follow_server_keys(state: &FsPath, change: &rtk_broker::KeyChange) -> Result<()> {
    let directory = state.join("witness");
    let path = directory.join("configuration.rce");
    if std::fs::symlink_metadata(&path)?.len() > 256 * 1024 {
        return Err(Error::malformed("witness configuration file"));
    }
    let mut config: WitnessConfiguration =
        rtk_codec::from_slice(&std::fs::read(path)?).map_err(domain)?;
    config.record.verify_declaration().map_err(domain)?;
    let (_hold, key) = signer(&directory, &config.record.name)?;
    if key.public_key() != config.record.public_key || change.log.name() != rtk_broker::KT_KEY_NAME
    {
        return Err(Error::denied("witness or broker log key mismatch"));
    }
    let old = rtk_codec::to_vec(&change.previous_log).map_err(domain)?;
    let new = rtk_codec::to_vec(&change.log).map_err(domain)?;
    let registry = EndpointStore::open(directory.join("registrations.db")).map_err(domain)?;
    let initial = config.initial_log.key == change.previous_log;
    registry
        .with_txn(|tx| {
            tx.execute(
                "UPDATE endpoint_kv SET value=?1 WHERE value=?2",
                [new.as_slice(), old.as_slice()],
            )
            .map_err(sql)?;
            let matched: bool = if initial {
                tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM endpoint_kv WHERE key=?1 AND value=?2)",
                    [config.initial_log.origin.as_bytes(), new.as_slice()],
                    |row| row.get(0),
                )
                .map_err(sql)
            } else {
                tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM endpoint_kv WHERE value=?1)",
                    [new.as_slice()],
                    |row| row.get(0),
                )
                .map_err(sql)
            }?;
            if !matched {
                return Err(StoreError::Refused(Outcome::PolicyDenied));
            }
            Ok(())
        })
        .map_err(domain)?;
    if initial {
        config.initial_log.key = change.log.clone();
        crate::connection::replace(
            &directory,
            "configuration.rce",
            &rtk_codec::to_vec(&config).map_err(domain)?,
        )?;
    }
    Ok(())
}
