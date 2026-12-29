//! Gateway custody (PRD §17.5, B2). The local child receives startup seeds over an
//! inherited pipe. Remote custody uses the pinned, mutually authenticated use API.
use crate::{Error, Result};
use rtk_sdk::services::{
    crypto::{self, ComputePool, KeyStore},
    custodian,
    env::{Clock, SystemClock},
    ipc,
    types::{CustodianClass, HasOutcome, Outcome, PrincipalId},
};
use std::{
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;
#[derive(Clone)]
pub struct CustodianClient(Peer);

#[derive(Clone)]
enum Peer {
    Local {
        socket: PathBuf,
        token: Arc<ipc::ClientToken>,
    },
    Remote(Arc<Remote>),
}

type Publication = Option<([u8; 32], custodian::protocol::CustodianIdentity)>;
struct Remote {
    client: custodian::remote::RemoteClient,
    published: std::sync::Mutex<Publication>,
}
impl Remote {
    fn standing(&self) -> std::sync::MutexGuard<'_, Publication> {
        self.published
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl CustodianClient {
    pub fn remote(config: &custodian::RemoteConfig) -> Result<Self> {
        let (client, _) = config.open().map_err(|e| Error::new(e.outcome, e.reason))?;
        Ok(Self(Peer::Remote(Arc::new(Remote {
            client,
            published: Default::default(),
        }))))
    }

    pub(crate) fn identity(&self) -> Option<custodian::protocol::CustodianIdentity> {
        match &self.0 {
            Peer::Remote(remote) => remote
                .standing()
                .as_ref()
                .map(|(_, identity)| identity.clone()),
            _ => None,
        }
    }

    /// The class the member inventory may state. A configured machine alone earns nothing.
    pub fn class(&self) -> CustodianClass {
        match &self.0 {
            Peer::Remote(remote) if remote.standing().is_some() => CustodianClass::Sc1,
            _ => CustodianClass::Sc3,
        }
    }

    /// Journal the device certificate for the organization's authority to publish.
    /// A changed statement or failed refresh withdraws the old class immediately.
    pub(crate) async fn refresh(
        &self,
        endpoint: &rtk_sdk::Endpoint,
        broker: &rtk_sdk::BrokerClient,
    ) -> Result<()> {
        let Peer::Remote(remote) = &self.0 else {
            return Ok(());
        };
        *remote.standing() = None;
        let (_, seen) = remote
            .client
            .call(custodian::protocol::GateCall::Conformance, None)
            .await
            .map_err(|e| Error::new(e.outcome, e.reason))?;
        let identity = &seen.identity;
        let accepted = seen.accepted_digest().ok();
        let class = if accepted.is_some() {
            CustodianClass::Sc1
        } else {
            CustodianClass::Sc3
        };
        let digest = seen
            .statement
            .statement
            .digest()
            .map_err(|e| Error::from(e.outcome()))?;
        endpoint
            .certify_custodian(
                identity.custodian_key,
                identity.statement_key,
                identity.earlier.clone(),
                class,
                digest,
            )
            .await?;
        endpoint.state_custodian(broker).await?;
        if endpoint.custodian_in_log(broker).await? {
            *remote.standing() = accepted.map(|digest| (digest, seen.identity));
        }
        Ok(())
    }

    pub async fn call(
        &self,
        call: &custodian::protocol::GateCall,
    ) -> Result<custodian::protocol::GateAnswer> {
        match &self.0 {
            Peer::Local { socket, token } => tokio::time::timeout(
                Duration::from_secs(30),
                custodian::serve::gate(socket, token, call),
            )
            .await
            .map_err(|_| Error::from(Outcome::TargetUnavailable))?
            .map_err(|e| Error::from(e.outcome())),
            Peer::Remote(remote) => {
                let digest = remote.standing().as_ref().map(|(digest, _)| *digest);
                if call.needs_class() && digest.is_none() {
                    return Err(Outcome::UnsupportedForRecipient.into());
                }
                let response = remote.client.call(call.clone(), digest).await;
                if !matches!(&response, Ok((_, seen)) if seen.accepted_digest().ok() == digest) {
                    *remote.standing() = None;
                }
                response
                    .map(|(answer, _)| answer)
                    .map_err(|e| Error::new(e.outcome, e.reason))
            }
        }
    }
    pub async fn conformance(
        &self,
    ) -> Result<rtk_sdk::services::proto::Signed<custodian::ConformanceStatement>> {
        match self
            .call(&custodian::protocol::GateCall::Conformance)
            .await?
        {
            custodian::protocol::GateAnswer::Conformance(value) => Ok(value),
            custodian::protocol::GateAnswer::Refused(outcome) => Err(outcome.into()),
            _ => Err(Outcome::Malformed.into()),
        }
    }
}
pub struct CustodianProcess {
    pub(crate) child: tokio::process::Child,
    client: CustodianClient,
    input: Option<tokio::process::ChildStdin>,
}
impl CustodianProcess {
    pub async fn spawn(executable: &Path, state: &Path, principal: PrincipalId) -> Result<Self> {
        secure_dir(state)?;
        let mut seed = Zeroizing::new([0u8; 64]);
        crypto::rand_core::RngCore::fill_bytes(&mut crypto::OsRng, &mut *seed);
        let gate_seed = Zeroizing::new(
            seed[..32]
                .try_into()
                .map_err(|_| Error::from(Outcome::Malformed))?,
        );
        let (_, token) = rtk_sdk::services::bootstrap_ipc_token(&gate_seed)
            .map_err(|e| Error::from(e.outcome()))?;
        let mut command = tokio::process::Command::new(executable);
        #[cfg(windows)]
        command.creation_flags(0x200); // CREATE_NEW_PROCESS_GROUP
        let mut child = command
            .arg("custodian")
            .arg(state)
            .arg(principal.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| {
                Error::new(
                    Outcome::TargetUnavailable,
                    "custodian process did not start",
                )
            })?;
        let client = CustodianClient(Peer::Local {
            socket: state.join("use.sock"),
            token: Arc::new(token),
        });
        let mut stdin = child.stdin.take().ok_or(Outcome::TargetUnavailable)?;
        if stdin.write_all(seed.as_slice()).await.is_err() {
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err(Error::from(Outcome::TargetUnavailable));
        }
        drop(seed);
        let mut process = Self {
            child,
            client,
            input: Some(stdin),
        };
        let ready = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if process
                    .child
                    .try_wait()
                    .map_err(|_| Error::from(Outcome::TargetUnavailable))?
                    .is_some()
                {
                    return Err(Error::from(Outcome::TargetUnavailable));
                }
                if let Ok(statement) = process.client.conformance().await {
                    if statement.statement.earned_once_published != CustodianClass::Sc3 {
                        return Err(Error::from(Outcome::PolicyDenied));
                    }
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await;
        match ready {
            Ok(Ok(())) => Ok(process),
            _ => {
                process.shutdown().await;
                Err(Outcome::TargetUnavailable.into())
            }
        }
    }
    pub fn client(&self) -> CustodianClient {
        self.client.clone()
    }
    pub async fn shutdown(mut self) {
        drop(self.input.take());
        let _ = self.child.kill().await;
        let _ = self.child.wait().await;
    }
}
#[cfg(windows)]
pub(crate) fn secure_dir(path: &Path) -> Result<()> {
    crypto::private_fs::directory(path).map_err(|_| Error::from(Outcome::PolicyDenied))
}

#[cfg(unix)]
pub(crate) fn secure_dir(path: &Path) -> Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(path)
        .map_err(|_| Error::new(Outcome::Failed, "private directory unavailable"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if std::fs::symlink_metadata(path)
            .map_err(|_| Error::from(Outcome::PolicyDenied))?
            .file_type()
            .is_symlink()
            || std::fs::metadata(path)
                .map_err(|_| Error::from(Outcome::PolicyDenied))?
                .permissions()
                .mode()
                & 0o077
                != 0
        {
            return Err(Error::new(
                Outcome::PolicyDenied,
                "private directory permissions",
            ));
        }
    }
    Ok(())
}
pub(crate) fn keystore(dir: &Path) -> Result<Arc<dyn KeyStore>> {
    secure_dir(dir)?;
    let unlock = crypto::MachineKey::load_or_create(&dir.join("machine.key"))
        .map_err(|e| Error::new(e.outcome(), "machine unlock key unavailable"))?;
    let machine = crypto::MachineId::detect()
        .map_err(|e| Error::new(e.outcome(), "machine identity unavailable"))?;
    let path = dir.join("keys");
    let keys = if path.exists() {
        crypto::FileKeyStore::open(&path, crypto::Unlock::MachineKey(&unlock), &machine)
    } else {
        crypto::FileKeyStore::create(
            &path,
            crypto::Unlock::MachineKey(&unlock),
            crypto::Argon2Params::default(),
            &machine,
        )
    }
    .map_err(|e| Error::new(e.outcome(), "key store could not be opened"))?;
    Ok(Arc::new(keys))
}
/// Binary child entry. Same-user custody is SC-3; no stronger class is asserted.
pub async fn run_custodian(state: PathBuf, principal: PrincipalId) -> Result<()> {
    let mut seed = Zeroizing::new([0u8; 64]);
    tokio::io::stdin()
        .read_exact(seed.as_mut())
        .await
        .map_err(|_| Error::from(Outcome::PolicyDenied))?;
    let gate_seed = Zeroizing::new(
        seed[..32]
            .try_into()
            .map_err(|_| Error::from(Outcome::Malformed))?,
    );
    let (gates, _) =
        rtk_sdk::services::bootstrap_ipc_token(&gate_seed).map_err(|e| Error::from(e.outcome()))?;
    let ingest_seed = Zeroizing::new(
        seed[32..]
            .try_into()
            .map_err(|_| Error::from(Outcome::Malformed))?,
    );
    let (ingests, ingest) = rtk_sdk::services::bootstrap_ipc_token(&ingest_seed)
        .map_err(|e| Error::from(e.outcome()))?;
    drop(seed);
    let creators = custodian::serve::CreatorTokens::default();
    creators.bind(ingest.id(), principal);
    let pool = Arc::new(
        ComputePool::new(
            2.try_into().map_err(|_| Error::from(Outcome::Malformed))?,
            64.try_into().map_err(|_| Error::from(Outcome::Malformed))?,
        )
        .map_err(|e| Error::from(e.outcome()))?,
    );
    let clock = Arc::new(SystemClock);
    let key_dir = state.join("custody");
    let keys = pool.submit(move || keystore(&key_dir))?.await??;
    let binary = std::env::current_exe().map_err(|_| Error::from(Outcome::Failed))?;
    let build = tokio::fs::read(binary)
        .await
        .map_err(|_| Error::from(Outcome::Failed))?;
    let metadata = state.join("metadata.db");
    let now = clock.now();
    let (build_digest, issued_at) = pool
        .submit(move || -> Result<_> {
            use rusqlite::OptionalExtension;
            let digest = crypto::sha256(&build);
            let store = rtk_sdk::services::store::EndpointStore::open(metadata)?;
            let issued = store.with_txn(|tx| {
                let previous: Option<Vec<u8>> = tx
                    .query_row(
                        "SELECT value FROM endpoint_kv WHERE key=?1",
                        [digest.as_slice()],
                        |row| row.get(0),
                    )
                    .optional()
                    .map_err(|_| {
                        rtk_sdk::services::store::StoreError::Refused(Outcome::JournalUnavailable)
                    })?;
                if let Some(bytes) = previous {
                    return rtk_sdk::services::codec::from_slice(&bytes).map_err(|_| {
                        rtk_sdk::services::store::StoreError::Refused(Outcome::Malformed)
                    });
                }
                let bytes = rtk_sdk::services::codec::to_vec(&now).map_err(|_| {
                    rtk_sdk::services::store::StoreError::Refused(Outcome::Malformed)
                })?;
                tx.execute(
                    "INSERT INTO endpoint_kv(key,value) VALUES(?1,?2)",
                    rusqlite::params![digest.as_slice(), bytes],
                )
                .map_err(|_| {
                    rtk_sdk::services::store::StoreError::Refused(Outcome::JournalUnavailable)
                })?;
                Ok(now)
            })?;
            Ok((digest, issued))
        })?
        .await??;
    let conformance = custodian::ConformanceInput {
        issued_at,
        facts: rtk_sdk::services::custody::Conformance {
            claimed: CustodianClass::Sc3,
            signed_build_statement: false,
            kt_digest_bound: false,
            every_construction_listed: false,
            reproducible_harness_pass: false,
            pinned_vendor_attestation: false,
            key_build_binding: false,
            attested_until: None,
        },
        build_digest,
        constructions: vec!["separate process, same user; SC-3".into()],
    };
    let service = custodian::Custodian::open(custodian::CustodianConfig {
        deployment_keys: None,
        verifier: custodian::verifier::Installation::load(&state, pool.clone(), clock.clone())
            .map_err(|e| Error::from(e.outcome()))?,
        store: custodian::StoreConfig::Sqlite(state.join("custodian.db")),
        key_store: keys,
        clock,
        network: None,
        compute: pool,
        conformance,
        cells: custodian::CellBackend::Unavailable,
        rng: Box::new(crypto::OsRng),
        gate_minted_lifetime: custodian::CustodianConfig::DEFAULT_GATE_MINTED_LIFETIME,
        designations: custodian::Designations::load(&state)
            .map_err(|e| Error::from(e.outcome()))?,
        reviewed_adapters: Default::default(),
    })
    .await
    .map_err(|e| Error::from(e.outcome()))?;
    // This separate process has no independent broker provision. It
    // provides conformance, never authority to use on a gateway timestamp.
    service.stand_apart();
    #[cfg(unix)]
    for name in ["ingest.sock", "use.sock"] {
        let path = state.join(name);
        if path.exists() {
            std::fs::remove_file(path).map_err(|_| Error::from(Outcome::Failed))?;
        }
    }
    let uid = ipc::current_user_id();
    custodian::serve::serve(
        service,
        custodian::serve::ServeConfig {
            ingest_socket: state.join("ingest.sock"),
            use_socket: state.join("use.sock"),
            ingest_uid: uid,
            ingest_tokens: ingests,
            gate_uid: uid,
            gate_tokens: gates,
            creators,
        },
        async {
            tokio::select! { _=tokio::signal::ctrl_c()=>{}, _=parent_closed()=>{} }
        },
    )
    .await
    .map_err(|e| Error::from(e.outcome()))
}

// The owned inherited pipe reports EOF even when the gateway
// is killed and cannot run Drop. No background stdin reader can outlive shutdown.
async fn parent_closed() {
    #[cfg(windows)]
    let mut pipe = tokio::io::stdin();
    #[cfg(unix)]
    let Ok(mut pipe) = tokio::net::unix::pipe::OpenOptions::new().open_receiver("/dev/stdin")
    else {
        return;
    };
    let mut byte = [0u8; 1];
    let _ = pipe.read(&mut byte).await;
}

impl rtk_sdk::secret_driver::Gate for CustodianClient {
    async fn ask(
        &self,
        call: custodian::protocol::GateCall,
    ) -> rtk_sdk::Result<custodian::protocol::GateAnswer> {
        self.call(&call).await.map_err(|error| error.outcome.into())
    }
}
