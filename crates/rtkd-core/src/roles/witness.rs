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
    time::Duration,
};
use tokio::{net::TcpListener, task::JoinSet};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

const MAX_REGISTRATIONS: usize = 65_536;
const SEED_KEY: &str = "rtkd.witness.c2sp-seed";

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

fn signer(directory: &FsPath, name: &str) -> Result<(Arc<FileKeyStore>, TransparencySigningKey)> {
    let keys = crate::custody::key_store(directory)?;
    let agreement = match keys.agreement_key(SEED_KEY).map_err(domain)? {
        Some(key) => key,
        None => {
            let key = X25519Secret::generate(&mut OsRng);
            keys.put_agreement_key(SEED_KEY, &key).map_err(domain)?;
            key
        }
    };
    let shared = agreement
        .diffie_hellman(&agreement.public_key())
        .map_err(domain)?;
    let mut seed = Zeroizing::new([0; 32]);
    rtk_crypto::hkdf_sha256(
        b"ratatoskr.role.witness.c2sp-seed/1",
        shared.as_ref(),
        name.as_bytes(),
        seed.as_mut(),
    )
    .map_err(domain)?;
    let signer =
        TransparencySigningKey::from_seed(name, NoteRole::Witness, &seed).map_err(domain)?;
    Ok((keys, signer))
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
    witness: Witness<SqliteStore>,
    registry: EndpointStore,
    registrations: BTreeMap<String, TransparencyPublicKey>,
    _keys: Arc<FileKeyStore>,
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
            #[cfg(unix)]
            let key_file = {
                use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
                let file = std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
                    .open(key_path)?;
                let metadata = file.metadata()?;
                if !metadata.is_file() || metadata.permissions().mode() & 0o777 != 0o600 {
                    return Err(Error::denied("witness TLS key file"));
                }
                file
            };
            #[cfg(windows)]
            let key_file = rtk_crypto::private_fs::open(key_path)?;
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
    let http = serve(
        listener,
        tokio_rustls::TlsAcceptor::from(tls),
        router,
        shared.cancel.clone(),
    );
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

async fn serve(
    listener: TcpListener,
    tls: tokio_rustls::TlsAcceptor,
    router: Router,
    cancel: CancellationToken,
) -> Result<()> {
    let mut tasks = JoinSet::new();
    let result = loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break Ok(()),
            Some(result) = tasks.join_next(), if !tasks.is_empty() => { if result.is_err() { break Err(Error::refused(Outcome::Failed, "witness TLS task")); } },
            accepted = listener.accept(), if tasks.len() < 32 => {
                let (stream, _) = match accepted { Ok(value) => value, Err(error) => break Err(error.into()) };
                let tls = tls.clone(); let router = router.clone(); let cancel = cancel.clone();
                tasks.spawn(async move {
                    let connection = async {
                        let stream = match tokio::time::timeout(Duration::from_secs(5), tls.accept(stream)).await { Ok(Ok(stream)) => stream, _ => return };
                        let mut builder = hyper::server::conn::http1::Builder::new();
                        builder.timer(hyper_util::rt::TokioTimer::new()).header_read_timeout(Duration::from_secs(10)).max_buf_size(32 * 1024);
                        let _ = builder.serve_connection(hyper_util::rt::TokioIo::new(stream), hyper_util::service::TowerToHyperService::new(router)).await;
                    };
                    // HTTP state is discarded on cancellation/deadline, never resumed in place.
                    tokio::select! { _ = cancel.cancelled() => {}, _ = tokio::time::timeout(Duration::from_secs(30), connection) => {} }
                });
            },
        }
    };
    cancel.cancel();
    tasks.shutdown().await;
    result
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
async fn policy() -> Response {
    let policy = serde_json::json!({"registrations_per_day":UniformWitnessPolicy::default().registrations_per_day,"checkpoints_per_log_per_minute":UniformWitnessPolicy::default().checkpoints_per_log_per_minute,"retained_registrations":MAX_REGISTRATIONS,"refusal_policy":"malformed, unknown origin, log-key change, rate limit, capacity, inconsistency or unavailable durable storage"});
    match serde_json::to_vec(&policy) {
        Ok(bytes) => response(http::StatusCode::OK, "application/json", bytes),
        Err(_) => http::StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
