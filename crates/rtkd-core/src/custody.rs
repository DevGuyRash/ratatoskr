//! Assembly of the real `rtkd custodian` role (§7.11, §17.5). Keys and value-bearing IPC
//! are opened only in the child. The supervisor exchanges public metadata and gate calls.
use crate::{
    Error, Result,
    supervisor::{RoleContext, RoleHandle, token_from_entropy},
};
use rand_core::RngCore;
use rtk_crypto::{ComputePool, FileKeyStore, MachineId, MachineKey, Unlock};
use rtk_custodian::{
    CellBackend, ConformanceInput, Custodian, CustodianConfig, StoreConfig,
    protocol::{CustodianIdentity, GateAnswer, GateCall},
    serve::{CreatorTokens, ServeConfig},
};
use rtk_env::{Clock, SystemClock};
use rtk_ipc::{ClientToken, TokenRegistry};
use rtk_secrets::custody::Conformance;
use rtk_types::{CustodianClass, HasOutcome, Outcome, PrincipalId};
use serde::{Deserialize, Serialize};
use std::{
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{sync::oneshot, task::JoinSet};
use zeroize::Zeroizing;

const MAX_CREATORS: usize = 32;
const CREATOR_LEASE: Duration = Duration::from_secs(3600);

#[derive(Serialize, Deserialize)]
enum Command {
    Describe,
    Gate(Box<GateCall>),
    Creator(PrincipalId),
    HttpCreator(PrincipalId),
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CustodianInfo {
    pub identity: CustodianIdentity,
    pub conformance: rtk_proto::Signed<rtk_custodian::ConformanceStatement>,
}
#[derive(Serialize, Deserialize)]
enum Answer {
    Description(Box<CustodianInfo>),
    Gate(Box<GateAnswer>),
    Creator(PathBuf),
    Refused(Outcome),
}
fn domain(error: impl HasOutcome) -> Error {
    Error::refused(error.outcome(), "custodian service")
}
fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    rtk_codec::to_vec(value).map_err(domain)
}
fn decode<T: for<'a> Deserialize<'a> + Serialize>(bytes: &[u8]) -> Result<T> {
    rtk_codec::from_slice_with_limits(
        bytes,
        rtk_codec::Limits {
            max_size: rtk_ipc::MAX_FRAME_SIZE,
            max_depth: 48,
            max_seq_len: 65536,
        },
    )
    .map_err(domain)
}

/// Non-value-bearing gate handle. Liveness is checked by the supervisor on every call and a
/// lost response is never retried. Creator credentials have no Debug/Serialize implementation.
#[derive(Clone)]
pub struct CustodianPeer(pub RoleHandle);
impl CustodianPeer {
    pub async fn describe(&self) -> Result<CustodianInfo> {
        match decode(&self.0.call(encode(&Command::Describe)?).await?)? {
            Answer::Description(info) => Ok(*info),
            Answer::Refused(outcome) => Err(Error::refused(outcome, "custodian description")),
            _ => Err(Error::malformed("custodian description reply")),
        }
    }
    pub async fn gate(&self, request: GateCall) -> Result<GateAnswer> {
        match decode(
            &self
                .0
                .call(encode(&Command::Gate(Box::new(request)))?)
                .await?,
        )? {
            Answer::Gate(answer) => Ok(*answer),
            Answer::Refused(outcome) => Err(Error::refused(outcome, "custodian gate")),
            _ => Err(Error::malformed("custodian gate reply")),
        }
    }
    /// Bind an ingest connection to an already authenticated creating principal. This is a
    /// gate-only method; the HTTP layer must resolve the principal from its own enrollment.
    /// A distinct registry per creator lease avoids shared agent credentials or token import.
    pub async fn creator(&self, principal: PrincipalId) -> Result<CreatorConnection> {
        self.creator_channel(principal, false).await
    }
    /// A direct HTTP ingestion lease served by the custodian child. The returned credential
    /// authenticates only this principal's metadata and upload requests; it grants no gate use.
    pub async fn http_creator(&self, principal: PrincipalId) -> Result<CreatorConnection> {
        self.creator_channel(principal, true).await
    }
    async fn creator_channel(
        &self,
        principal: PrincipalId,
        http: bool,
    ) -> Result<CreatorConnection> {
        let mut seed = Zeroizing::new([0; 32]);
        rand_core::OsRng
            .try_fill_bytes(&mut *seed)
            .map_err(|_| Error::refused(Outcome::Failed, "creator token entropy"))?;
        let (_, token) = token_from_entropy(seed.clone())?;
        let mut bytes = encode(&if http {
            Command::HttpCreator(principal)
        } else {
            Command::Creator(principal)
        })?;
        bytes.extend_from_slice(&*seed);
        match decode(&self.0.call(bytes).await?)? {
            Answer::Creator(socket) => Ok(CreatorConnection { socket, token }),
            Answer::Refused(outcome) => Err(Error::refused(outcome, "creator lease")),
            _ => Err(Error::malformed("creator lease reply")),
        }
    }
}
/// The caller streams directly to this socket with `rtk_custodian::serve::put_secret`.
/// Neither method routes value bytes through the endpoint or the supervisor.
pub struct CreatorConnection {
    socket: PathBuf,
    token: ClientToken,
}
impl CreatorConnection {
    pub fn socket(&self) -> &Path {
        &self.socket
    }
    pub fn token(&self) -> &ClientToken {
        &self.token
    }
}

pub(crate) fn pool() -> Result<Arc<ComputePool>> {
    Ok(Arc::new(
        ComputePool::new(
            NonZeroUsize::new(2).expect("two workers"),
            NonZeroUsize::new(32).expect("bounded queue"),
        )
        .map_err(domain)?,
    ))
}
pub(crate) fn key_store(path: &Path) -> Result<Arc<FileKeyStore>> {
    rtk_ipc::ensure_secure_socket_dir(path)?;
    let machine = MachineId::detect().map_err(domain)?;
    let key = MachineKey::load_or_create(&path.join("machine.key")).map_err(domain)?;
    let file = path.join("keys.rce");
    let store = if file.exists() {
        FileKeyStore::open(&file, Unlock::MachineKey(&key), &machine)
    } else {
        FileKeyStore::create(
            &file,
            Unlock::MachineKey(&key),
            Default::default(),
            &machine,
        )
    }
    .map_err(domain)?;
    Ok(Arc::new(store))
}

/// The managed custodian body, invoked only after synchronous role bootstrap in `main`.
pub async fn run(mut context: RoleContext) -> Result<()> {
    let directory = context
        .state_directory
        .as_ref()
        .ok_or_else(|| Error::malformed("custodian state directory"))?
        .join("custodian");
    let compute = pool()?;
    let store_directory = directory.clone();
    let (keys, build_digest) = compute
        .submit(move || {
            let keys = key_store(&store_directory)?;
            let digest = rtk_crypto::sha256(&std::fs::read(std::env::current_exe()?)?);
            Ok::<_, Error>((keys, digest))
        })
        .map_err(domain)?
        .await
        .map_err(domain)??;
    let clock = Arc::new(SystemClock);
    let conformance = ConformanceInput {
        issued_at: clock.now(),
        facts: Conformance {
            claimed: CustodianClass::Sc3,
            signed_build_statement: true,
            kt_digest_bound: false,
            every_construction_listed: true,
            reproducible_harness_pass: false,
            pinned_vendor_attestation: false,
            key_build_binding: false,
            attested_until: None,
        },
        build_digest,
        constructions: vec!["none".into()],
    };
    let custodian = Custodian::open(CustodianConfig {
        deployment_keys: None,
        verifier: None,
        store: StoreConfig::Sqlite(directory.join("custodian.db")),
        key_store: keys,
        clock: clock.clone(),
        network: Some(rtk_custodian::NetworkConfig {
            policy: rtk_net::NetworkPolicy::default(),
            dns: Arc::new(rtk_net::SystemDns::new().map_err(domain)?),
            roots: rtk_net::tls::TrustRoots::Public,
            clock,
        }),
        compute,
        conformance,
        cells: CellBackend::Unavailable,
        rng: Box::new(rand_core::OsRng),
        gate_minted_lifetime: CustodianConfig::DEFAULT_GATE_MINTED_LIFETIME,
        reviewed_adapters: Default::default(),
    })
    .await
    .map_err(domain)?;
    let info = CustodianInfo {
        identity: custodian.identity(),
        conformance: custodian.statement().map_err(domain)?,
    };
    let gate = context.runtime_directory.join("gate.sock");
    let unused_ingest = context.runtime_directory.join("reserved-ingest.sock");
    let stop_service = context.cancellation.clone();
    let serve = rtk_custodian::serve::serve(
        custodian.clone(),
        ServeConfig {
            ingest_socket: unused_ingest,
            use_socket: gate.clone(),
            ingest_uid: context.supervisor_uid,
            ingest_tokens: TokenRegistry::new(),
            gate_uid: context.supervisor_uid,
            gate_tokens: context.tokens.clone(),
            creators: CreatorTokens::default(),
        },
        stop_service.cancelled(),
    );
    tokio::pin!(serve);
    let ready = async {
        loop {
            if let Ok(answer) =
                rtk_custodian::serve::gate(&gate, &context.token, &GateCall::Conformance).await
            {
                if matches!(answer, GateAnswer::Conformance(_)) {
                    return Ok(());
                }
                return Err(Error::refused(Outcome::Failed, "custodian gate readiness"));
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::select! { result = &mut serve => return result.map_err(domain), result = ready => result? }
    context.ready()?;
    let mut creators = JoinSet::new();
    let result = {
        let work = async {
            loop {
                let bytes = tokio::select! {
                    _ = context.cancellation.cancelled() => break,
                    Some(result) = creators.join_next(), if !creators.is_empty() => { result.map_err(|_| Error::refused(Outcome::Failed, "creator server task"))??; continue; },
                    bytes = context.channel.recv() => Zeroizing::new(bytes?),
                };
                let command = decode::<Command>(&bytes);
                let answer = match command {
                    Ok(Command::Describe) => Answer::Description(Box::new(info.clone())),
                    Ok(Command::Gate(call)) => Answer::Gate(Box::new(
                        rtk_custodian::serve::gate(&gate, &context.token, &call)
                            .await
                            .map_err(domain)?,
                    )),
                    _ => {
                        // The credential seed is a raw suffix, deliberately outside serialized DTOs.
                        let split = bytes.len().saturating_sub(32);
                        let command = decode::<Command>(&bytes[..split]);
                        let http = matches!(&command, Ok(Command::HttpCreator(_)));
                        match command {
                            Ok(Command::Creator(principal) | Command::HttpCreator(principal))
                                if bytes.len() >= 32 && creators.len() < MAX_CREATORS =>
                            {
                                let mut seed = Zeroizing::new([0; 32]);
                                seed.copy_from_slice(&bytes[split..]);
                                let (tokens, token) = token_from_entropy(seed)?;
                                let directory = tempfile::Builder::new()
                                    .prefix("creator-")
                                    .tempdir_in(&context.runtime_directory)?;
                                let socket = directory.path().join("ingest.sock");
                                if http {
                                    let cancel = context.cancellation.child_token();
                                    let server = crate::ingest_http::HttpIngest::bind(
                                        &socket,
                                        context.supervisor_uid,
                                        tokens,
                                        principal,
                                        custodian.clone(),
                                        cancel.clone(),
                                    )
                                    .await?;
                                    creators.spawn(async move {
                                        let result = server.run(CREATOR_LEASE).await;
                                        cancel.cancel();
                                        drop(directory);
                                        result
                                    });
                                    context
                                        .channel
                                        .send(&encode(&Answer::Creator(socket))?)
                                        .await?;
                                    continue;
                                }
                                let internal_gate = directory.path().join("gate.sock");
                                let bindings = CreatorTokens::default();
                                bindings.bind(token.id(), principal);
                                let (ready, waiter) = oneshot::channel();
                                let gate_token = context.token.clone();
                                let config = ServeConfig {
                                    ingest_socket: socket.clone(),
                                    use_socket: internal_gate.clone(),
                                    ingest_uid: context.supervisor_uid,
                                    ingest_tokens: tokens.clone(),
                                    gate_uid: context.supervisor_uid,
                                    gate_tokens: context.tokens.clone(),
                                    creators: bindings,
                                };
                                let custodian = custodian.clone();
                                let cancel = context.cancellation.child_token();
                                creators.spawn(async move {
                                let server = rtk_custodian::serve::serve(custodian, config, async { tokio::select! { _ = cancel.cancelled() => {}, _ = tokio::time::sleep(CREATOR_LEASE) => {} } });
                                tokio::pin!(server);
                                let readiness = async { loop { if rtk_custodian::serve::gate(&internal_gate, &gate_token, &GateCall::Conformance).await.is_ok() { break; } tokio::time::sleep(Duration::from_millis(10)).await; } };
                                tokio::select! { result = &mut server => result.map_err(domain)?, _ = readiness => { let _ = ready.send(()); server.await.map_err(domain)?; } }
                                drop(directory); Ok::<_, Error>(())
                            });
                                // Creator tasks are independent of the main gate server and ready before
                                // their socket is published. No value frame enters this control channel.
                                waiter.await.map_err(|_| {
                                    Error::refused(Outcome::TargetUnavailable, "creator listener")
                                })?;
                                Answer::Creator(socket)
                            }
                            Ok(Command::Creator(_) | Command::HttpCreator(_)) => {
                                Answer::Refused(Outcome::Overloaded)
                            }
                            _ => Answer::Refused(Outcome::Malformed),
                        }
                    }
                };
                context.channel.send(&encode(&answer)?).await?;
            }
            Ok::<_, Error>(())
        };
        tokio::pin!(work);
        tokio::select! { result = &mut work => result, result = &mut serve => result.map_err(domain) }
    };
    context.cancellation.cancel();
    while creators.join_next().await.is_some() {}
    result
}
