//! B2's separate custodian process. Startup seeds travel once through an inherited pipe;
//! the gateway gets only public conformance and a per-client IPC credential, never values.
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
pub struct CustodianClient {
    socket: PathBuf,
    token: Arc<ipc::ClientToken>,
}
impl CustodianClient {
    pub async fn call(
        &self,
        call: &custodian::protocol::GateCall,
    ) -> Result<custodian::protocol::GateAnswer> {
        tokio::time::timeout(
            Duration::from_secs(30),
            custodian::serve::gate(&self.socket, &self.token, call),
        )
        .await
        .map_err(|_| Error::from(Outcome::TargetUnavailable))?
        .map_err(|e| Error::from(e.outcome()))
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
        let token = ipc::TokenRegistry::new()
            .mint(&mut crypto::SeededRng::from_seed(*gate_seed))
            .map_err(|e| Error::from(e.outcome()))?;
        let mut child = tokio::process::Command::new(executable)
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
        let client = CustodianClient {
            socket: state.join("use.sock"),
            token: Arc::new(token),
        };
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
                    if statement.statement.earned != CustodianClass::Sc3 {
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
    let gates = ipc::TokenRegistry::new();
    let gate_seed = Zeroizing::new(
        seed[..32]
            .try_into()
            .map_err(|_| Error::from(Outcome::Malformed))?,
    );
    gates
        .mint(&mut crypto::SeededRng::from_seed(*gate_seed))
        .map_err(|e| Error::from(e.outcome()))?;
    let ingests = ipc::TokenRegistry::new();
    let ingest_seed = Zeroizing::new(
        seed[32..]
            .try_into()
            .map_err(|_| Error::from(Outcome::Malformed))?,
    );
    let ingest = ingests
        .mint(&mut crypto::SeededRng::from_seed(*ingest_seed))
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
        verifier: None,
        store: custodian::StoreConfig::Sqlite(state.join("custodian.db")),
        key_store: keys,
        clock,
        network: None,
        compute: pool,
        conformance,
        cells: custodian::CellBackend::Unavailable,
        rng: Box::new(crypto::OsRng),
        gate_minted_lifetime: custodian::CustodianConfig::DEFAULT_GATE_MINTED_LIFETIME,
        reviewed_adapters: Default::default(),
    })
    .await
    .map_err(|e| Error::from(e.outcome()))?;
    for name in ["ingest.sock", "use.sock"] {
        let path = state.join(name);
        if path.exists() {
            std::fs::remove_file(path).map_err(|_| Error::from(Outcome::Failed))?;
        }
    }
    let uid = nix::unistd::Uid::effective().as_raw();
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

// Safe AsyncFd over the inherited pipe: EOF stops the custodian even when the gateway
// is killed and cannot run Drop. No background stdin reader can outlive shutdown.
async fn parent_closed() {
    let Ok(file) = std::fs::File::open("/dev/stdin") else {
        return;
    };
    use nix::fcntl::{FcntlArg, OFlag, fcntl};
    let Ok(flags) = fcntl(&file, FcntlArg::F_GETFL) else {
        return;
    };
    if fcntl(
        &file,
        FcntlArg::F_SETFL(OFlag::from_bits_truncate(flags) | OFlag::O_NONBLOCK),
    )
    .is_err()
    {
        return;
    }
    let Ok(pipe) = tokio::io::unix::AsyncFd::new(file) else {
        return;
    };
    loop {
        let Ok(mut ready) = pipe.readable().await else {
            return;
        };
        let mut byte = [0u8; 1];
        match ready.try_io(|fd| std::io::Read::read(&mut fd.get_ref(), &mut byte)) {
            Ok(_) => return,
            Err(_) => continue,
        }
    }
}
