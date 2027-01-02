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
use rtk_types::{CustodianClass, HasOutcome, Outcome, PrincipalId, SecretHandleId, Timestamp};
use serde::{Deserialize, Serialize};
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
mod administration;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
mod confined;
#[cfg(all(any(unix, windows), any(feature = "notify", feature = "egress-proxy")))]
pub(crate) mod control;
#[cfg(all(test, target_os = "linux"))]
mod nameless;
mod room;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
mod service;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub(crate) use administration::{pin_recovery, restore_installed};
mod successor;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub use confined::ConfinedPeer;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub use service::gateway_service;
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
pub(crate) use service::whole;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub use service::{ServicePeer, run_service};
pub use successor::succeed;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub use successor::succeed_installed;
#[cfg(feature = "remote-custodian")]
pub mod remote_host;
use std::{
    collections::BTreeMap,
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::sync::{mpsc, oneshot};
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use zeroize::Zeroizing;

const MAX_CREATORS: usize = 32;
const CREATOR_LEASE: Duration = Duration::from_secs(3600);
/// The longest authorization code, with its PKCE verifier, an exchange stages.
pub(crate) const MAX_CODE_BYTES: usize = 4096;
/// How many exchanges may wait for their activation at once.
const MAX_STAGED_CODES: usize = 32;
/// How long an uploaded authorization code waits for its activation: an activation proposal's
/// own lifetime. Issuers expire codes sooner.
const CODE_LIFETIME: Duration = Duration::from_secs(15 * 60);

/// The OAuth 2.0 authorization-code redemption an `exchange` creation performs (§7.11).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExchangeTarget {
    /// The second independently signed policy in the activation decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub companion: Option<Box<rtk_secrets::policy::UsePolicy>>,
    /// The issuer's token endpoint.
    pub token_url: String,
    /// The OAuth client identifier.
    pub client_id: String,
    /// The redirect URI the code was issued for.
    pub redirect_uri: String,
    /// Where the issuer closes an exchange whose end nobody knows, if it offers that.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settlement_url: Option<String>,
}

/// Authorization codes uploaded for `exchange` creations (§7.11 "exchange", §10.6), held in the
/// custodian child until the activation that journals the exchange redeems them. Each is taken
/// once, the set is bounded in size and age, and nothing of it is persisted.
#[derive(Clone, Default)]
pub(crate) struct StagedCodes(Arc<tokio::sync::Mutex<BTreeMap<SecretHandleId, StagedCode>>>);
struct StagedCode {
    second: Option<Box<StagedCode>>,
    code: Zeroizing<String>,
    verifier: Option<Zeroizing<String>>,
    staged: tokio::time::Instant,
}
impl StagedCodes {
    /// Hold the uploaded `code [LF code_verifier]` for the exchange `request` creates.
    pub(crate) async fn stage(
        &self,
        request: &rtk_proto::IngestRequest,
        value: Zeroizing<Vec<u8>>,
    ) -> rtk_custodian::protocol::IngestAnswer {
        use rtk_custodian::protocol::IngestAnswer;
        let Ok(bundle) = rtk_custodian::PolicyBundle::decode(&request.policy) else {
            return IngestAnswer::Refused(Outcome::Malformed);
        };
        let Ok(text) = std::str::from_utf8(&value) else {
            return IngestAnswer::Refused(Outcome::Malformed);
        };
        fn parse(text: &str) -> Option<StagedCode> {
            let (code, verifier) = match text.split_once('\n') {
                Some((code, verifier)) => (code, Some(verifier)),
                None => (text, None),
            };
            // RFC 6749 §4.1.2: a code is visible ASCII; RFC 7636 §4.1: a verifier is 43 to 128
            // unreserved characters.
            if code.is_empty()
                || !code.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
                || verifier.is_some_and(|verifier| {
                    !(43..=128).contains(&verifier.len())
                        || !verifier.bytes().all(|b| {
                            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
                        })
                })
            {
                return None;
            }

            Some(StagedCode {
                second: None,
                code: Zeroizing::new(code.to_owned()),
                verifier: verifier.map(|v| Zeroizing::new(v.to_owned())),
                staged: tokio::time::Instant::now(),
            })
        }
        let wants_pair = bundle.policy.uses.iter().any(|c| c.twin.is_some());
        let (first, second) = if wants_pair {
            let Some((first, other)) = text.split_once("\n\n") else {
                return IngestAnswer::Refused(Outcome::Malformed);
            };
            let Some(other) = parse(other) else {
                return IngestAnswer::Refused(Outcome::Malformed);
            };
            (first, Some(Box::new(other)))
        } else {
            (text, None)
        };
        let Some(mut staged) = parse(first) else {
            return IngestAnswer::Refused(Outcome::Malformed);
        };
        if second.as_ref().is_some_and(|s| s.code == staged.code) {
            return IngestAnswer::Refused(Outcome::Malformed);
        }
        staged.second = second;
        let mut codes = self.0.lock().await;
        codes.retain(|_, staged| staged.staged.elapsed() < CODE_LIFETIME);
        let handle = bundle.policy.handle;
        if codes.len() >= MAX_STAGED_CODES && !codes.contains_key(&handle) {
            return IngestAnswer::Refused(Outcome::Overloaded);
        }
        codes.insert(handle, staged);
        IngestAnswer::PendingActivation {
            exposure: vec![
                "the authorization code reached only the custodian; once activated, the issuer and the custodian alone see the value".to_owned(),
            ],
        }
    }
    /// The code staged for `handle`, once. A retry under an already bound key needs none.
    async fn take(&self, handle: SecretHandleId) -> Option<StagedCode> {
        let mut codes = self.0.lock().await;
        codes.retain(|_, staged| staged.staged.elapsed() < CODE_LIFETIME);
        codes.remove(&handle)
    }
}

/// Refuse `operation` because a use lacks the creator's grant. `ceremony-required` names the
/// `proposal` that somebody can confirm (§20.1); where none waits, the use is denied.
#[cfg(any(test, all(any(unix, windows), feature = "egress-proxy")))]
pub(crate) fn ungranted(
    operation: rtk_api::OperationId,
    proposal: Option<rtk_types::ProposalId>,
) -> Result<serde_json::Value> {
    let reason = Some(grant_confirmation(proposal)?);
    crate::api::reported(operation, Outcome::CeremonyRequired, proposal, reason)
}
#[cfg(any(
    test,
    feature = "notify",
    all(any(unix, windows), feature = "egress-proxy")
))]
pub(crate) fn grant_confirmation(proposal: Option<rtk_types::ProposalId>) -> Result<&'static str> {
    proposal.map(|_| "creator's grant").ok_or_else(no_grant)
}
#[cfg(any(
    test,
    feature = "notify",
    all(any(unix, windows), feature = "egress-proxy")
))]
fn no_grant() -> Error {
    Error::refused(
        Outcome::SecretUseDenied { reason: None },
        "the secret's creator has not granted this use, or the custodian does not take the grant",
    )
}

/// Where a custody backup opened with its own key waits for the custodian's next start.
const RESTORE_FILE: &str = "restore.rce";
/// Written once the original store is wholly set aside for a restore.
const RESTORE_STARTED: &str = "restore.started";
/// The custodian's SQLite store files.
const STORE_FILES: [&str; 3] = ["custodian.db", "custodian.db-wal", "custodian.db-shm"];

/// The custody backup staged for a restore (§7.9, §7.11 "Backups"), held in the custodian child
/// until the CLI streams its key; a newer one replaces it. Opening it writes it,
/// sealed under the restored identity's own keys, where the custodian adopts it on its next
/// start, and then restarts the custodian.
#[derive(Clone)]
pub(crate) struct Restores {
    staged: Arc<tokio::sync::Mutex<Option<(rtk_types::RequestId, rtk_proto::CustodyBackup)>>>,
    directory: Arc<room::Kept>,
    keys: Arc<FileKeyStore>,
    /// Only a user install accepts a restore through the operator’s ingest socket.
    replaceable: bool,
    restart: CancellationToken,
    sessions: TaskTracker,
}
impl Restores {
    /// Hold `backup` for a restore, in place of any staged before.
    pub(crate) async fn stage(
        &self,
        backup: rtk_proto::CustodyBackup,
    ) -> std::result::Result<rtk_types::RequestId, Outcome> {
        if !self.replaceable {
            return Err(Outcome::CapabilityAbsent);
        }
        let mut id = [0; 16];
        rand_core::OsRng
            .try_fill_bytes(&mut id)
            .map_err(|_| Outcome::Failed)?;
        let id = rtk_types::RequestId::from_bytes(id);
        *self.staged.lock().await = Some((id, backup));
        Ok(id)
    }
    /// Open the backup staged as `id` with its own key, keep it for the next start, and
    /// restart the custodian, which then adopts it. Refused (`policy-denied`) while the
    /// custodian holds a secret: a restore replaces its whole store. The custodian stops,
    /// together with that check, before the restore is kept, and takes no secret until the
    /// restart has adopted it: the next start adopts a kept restore before serving anything.
    pub(crate) async fn open(
        &self,
        custodian: &Custodian,
        id: rtk_types::RequestId,
        seed: Zeroizing<Vec<u8>>,
    ) -> rtk_custodian::protocol::IngestAnswer {
        use rtk_custodian::protocol::IngestAnswer;
        let Some((_, backup)) = self
            .staged
            .lock()
            .await
            .take_if(|(staged, _)| *staged == id)
        else {
            return IngestAnswer::Refused(Outcome::NotFound);
        };
        self.adopt(custodian, backup, seed).await
    }

    /// Called directly by the installed administrator channel, never staged for an agent.
    async fn adopt(
        &self,
        custodian: &Custodian,
        backup: rtk_proto::CustodyBackup,
        seed: Zeroizing<Vec<u8>>,
    ) -> rtk_custodian::protocol::IngestAnswer {
        use rtk_custodian::protocol::IngestAnswer;
        let Ok(seed) = <&[u8; 32]>::try_from(seed.as_slice()) else {
            return IngestAnswer::Refused(Outcome::Malformed);
        };
        let restored = match rtk_custodian::backup::RestoredCustody::open(
            &backup,
            seed,
            self.keys.as_ref(),
            &mut rand_core::OsRng,
        ) {
            Ok(restored) => restored,
            Err(error) => return IngestAnswer::Refused(error.outcome),
        };
        if let Err(error) = custodian.stop_for_restore().await {
            return IngestAnswer::Refused(error.outcome);
        }
        let written = (|| -> Result<()> {
            let bytes = rtk_codec::to_vec(&restored).map_err(domain)?;
            self.directory.replace(RESTORE_FILE, &bytes)
        })();
        if let Err(error) = written {
            custodian.resume_without_restore().await;
            return IngestAnswer::Refused(error.outcome());
        }
        self.restart_soon();
        IngestAnswer::Restored {
            custodian: restored.custodian(),
        }
    }

    /// Restart the custodian once the answer to this request went out.
    fn restart_soon(&self) {
        let restart = self.restart.clone();
        self.sessions.spawn(async move {
            tokio::select! {
                () = restart.cancelled() => return,
                () = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
            restart.cancel();
        });
    }
}

/// The store a restore replaces, whichever it is: files in the custodian's directory, or the
/// custodian's tables in its PostgreSQL database.
enum Replaced<'a> {
    Files(&'a Path),
    #[cfg(feature = "postgres")]
    Tables(deadpool_postgres::Pool),
}
impl<'a> Replaced<'a> {
    fn of(store: &StoreConfig, directory: &'a Path) -> Self {
        #[cfg(feature = "postgres")]
        if let StoreConfig::Postgres(pool) = store {
            return Self::Tables(pool.clone());
        }
        let _ = store;
        Self::Files(directory)
    }
    async fn set_aside(&self) -> Result<()> {
        match self {
            Self::Files(directory) => set_aside(directory),
            #[cfg(feature = "postgres")]
            Self::Tables(pool) => rtk_custodian::replaced_store::set_aside(pool)
                .await
                .map_err(domain),
        }
    }
    async fn put_back(&self) -> Result<()> {
        match self {
            Self::Files(directory) => put_back(directory),
            #[cfg(feature = "postgres")]
            Self::Tables(pool) => rtk_custodian::replaced_store::put_back(pool)
                .await
                .map_err(domain),
        }
    }
    /// The aside copy, then the marker: a crash before the restore itself is removed restores
    /// again from the original being aside, or from nothing.
    async fn discard_aside(&self) -> Result<()> {
        match self {
            Self::Files(directory) => {
                for name in STORE_FILES {
                    remove_if_present(&aside(directory, name))?;
                }
                Ok(remove_if_present(&directory.join(RESTORE_STARTED))?)
            }
            #[cfg(feature = "postgres")]
            Self::Tables(pool) => rtk_custodian::replaced_store::discard_aside(pool)
                .await
                .map_err(domain),
        }
    }
}

/// Open the custodian, adopting a restored custody backup when one waits (§7.9, §7.11
/// "Backups"): the store the custodian had is set aside while it is restored into a new one,
/// and put back if the restore fails. See [`set_aside`] and [`put_back`] for why no crash
/// loses the original store or opens a partial restored one as live.
async fn open_custodian(config: CustodianConfig, directory: &Path) -> Result<Custodian> {
    let pending = directory.join(RESTORE_FILE);
    let replaced = Replaced::of(&config.store, directory);
    let bytes = match std::fs::read(&pending) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            replaced.put_back().await?;
            return Custodian::open(config).await.map_err(domain);
        }
        Err(error) => return Err(error.into()),
    };
    let restored: rtk_custodian::backup::RestoredCustody =
        rtk_codec::from_slice(&bytes).map_err(Error::unreadable("restored custody backup"))?;
    replaced.set_aside().await?;
    match Custodian::open_restored(config, &restored).await {
        Ok(custodian) => {
            replaced.discard_aside().await?;
            remove_if_present(&pending)?;
            rtk_crypto::private_fs::sync_directory(directory)?;
            Ok(custodian)
        }
        Err(error) => {
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Custodian,
                "custody backup not restored; the custodian keeps its store",
                outcome = error.outcome
            );
            // The original first, and only then the restore.
            replaced.put_back().await?;
            remove_if_present(&pending)?;
            rtk_crypto::private_fs::sync_directory(directory)?;
            Err(domain(error))
        }
    }
}

fn aside(directory: &Path, name: &str) -> PathBuf {
    directory.join(format!("{name}.before-restore"))
}

fn remove_if_present(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// Make room for a restore. Until the marker is written nothing of the restore exists, so a
/// file still in place is the original's (a crash part-way through moving them leaves some in
/// place) and is moved aside too; the marker then records that the original is wholly aside,
/// so anything in place after it is a restore's own, partial until it succeeds, and goes.
fn set_aside(directory: &Path) -> Result<()> {
    let marker = directory.join(RESTORE_STARTED);
    if marker.exists() {
        for name in STORE_FILES {
            remove_if_present(&directory.join(name))?;
        }
    } else {
        for name in STORE_FILES {
            if directory.join(name).exists() {
                std::fs::rename(directory.join(name), aside(directory, name))?;
            }
        }
        rtk_crypto::private_fs::sync_directory(directory)?;
        std::fs::File::create(&marker)?.sync_all()?;
    }
    rtk_crypto::private_fs::sync_directory(directory)?;
    Ok(())
}

/// Put an original store that is aside back in place, over whatever partial restored store is
/// there, and clear the marker.
fn put_back(directory: &Path) -> Result<()> {
    if STORE_FILES
        .iter()
        .any(|name| aside(directory, name).exists())
    {
        for name in STORE_FILES {
            remove_if_present(&directory.join(name))?;
            if aside(directory, name).exists() {
                std::fs::rename(aside(directory, name), directory.join(name))?;
            }
        }
    }
    remove_if_present(&directory.join(RESTORE_STARTED))?;
    rtk_crypto::private_fs::sync_directory(directory)?;
    Ok(())
}

#[cfg(test)]
mod refusals {
    use super::*;
    use rtk_api::OperationId;

    /// The answer the caller gets, as the API makes it of an error.
    fn told(answer: Result<serde_json::Value>) -> serde_json::Value {
        answer
            .or_else(|error| {
                let (outcome, proposal) = (error.outcome(), error.proposal());
                crate::api::reported(OperationId::Run, outcome, proposal, error.reason())
            })
            .unwrap()["reply"]
            .take()
    }

    /// `ceremony-required` names what somebody can confirm; without that, a missing grant is still
    /// called one and not a malformed answer.
    #[test]
    fn a_missing_grant_is_named_with_and_without_a_proposal() {
        let proposal = rtk_types::ProposalId::from_bytes([7; 16]);
        let waits = told(ungranted(OperationId::Run, Some(proposal)));
        assert_eq!(waits["outcome"], "ceremony-required", "{waits}");
        assert_eq!(waits["proposal_id"], serde_json::json!(proposal));
        let missing = told(ungranted(OperationId::Run, None));
        assert_eq!(missing["outcome"], "secret-use-denied", "{missing}");
        let reason = missing["reason"].as_str().unwrap();
        assert!(reason.contains("has not granted this use"), "{missing}");
    }
}

#[cfg(all(test, feature = "postgres"))]
mod shared_database {
    use super::*;

    /// A database on another machine is reached over TLS 1.3 with the custodian's certificate, or
    /// not at all.
    #[tokio::test]
    async fn a_remote_database_is_reached_with_the_custodians_certificate_alone() {
        let mut cluster = match rtk_testkit::PgCluster::start().await {
            Ok(cluster) => cluster,
            Err(skip) => return skip.report(),
        };
        let (servers, clients) = (rtk_testkit::TestCa::new(), rtk_testkit::TestCa::new());
        cluster
            .require_certificates(&servers.issue_localhost(), &clients)
            .await;
        let database = cluster.create_database().await;
        let dir = tempfile::tempdir().unwrap();
        let shown = clients.issue_client("postgres");
        let client = rtk_broker::config::ClientCertificate {
            tls_cert: dir.path().join("client.pem"),
            tls_key: dir.path().join("client-key.pem"),
        };
        std::fs::write(&client.tls_cert, shown.cert_pem()).unwrap();
        use std::io::Write;
        rtk_crypto::private_fs::create(&client.tls_key)
            .unwrap()
            .write_all(shown.key_pem().as_bytes())
            .unwrap();
        let session = async |client, beside: Option<&Path>| {
            let provision = NetworkProvision {
                ca: servers.cert_der().to_vec(),
                destinations: vec![],
                postgres: Some(CustodianDatabase {
                    connection: format!(
                        "host=localhost hostaddr=127.0.0.1 port={} user=postgres dbname={database} connect_timeout=10",
                        cluster.primary().port()
                    ),
                    ca: None,
                    client,
                }),
                ports: Vec::new(),
                bounds: Default::default(),
            };
            let store = match beside {
                None => provision.store(),
                // The process beside it reads the same file.
                #[cfg(any(target_os = "linux", target_os = "freebsd"))]
                Some(state) => {
                    let bytes = rtk_codec::to_vec(&provision).unwrap();
                    std::fs::write(Path::new(state).join(NETWORK_FILE), bytes).unwrap();
                    let (outside, _) = crate::outside::tests::both(state);
                    provision.store_from(outside)
                }
                #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
                Some(_) => unreachable!("only a custodian on FreeBSD has one"),
            };
            let Some(StoreConfig::Postgres(pool)) = store.unwrap() else {
                panic!("the custodian keeps its state in PostgreSQL");
            };
            let row = pool
                .get()
                .await
                .ok()?
                .query_one(
                    "SELECT version FROM pg_stat_ssl WHERE pid = pg_backend_pid()",
                    &[],
                )
                .await
                .unwrap();
            row.get::<_, Option<String>>(0)
        };
        let secured = Some("TLSv1.3");
        assert_eq!(
            session(Some(client.clone()), None).await.as_deref(),
            secured
        );
        assert_eq!(session(None, None).await, None);
        // A custodian that can name nothing reaches it through the process beside it.
        if cfg!(any(target_os = "linux", target_os = "freebsd")) {
            let state = Some(dir.path());
            assert_eq!(session(Some(client), state).await.as_deref(), secured);
            assert_eq!(session(None, state).await, None);
        }
    }
}

#[cfg(test)]
mod restore_steps {
    use super::*;

    fn write(directory: &Path, name: &str, contents: &str) {
        std::fs::write(directory.join(name), contents).unwrap();
    }
    fn read(directory: &Path, name: &str) -> Option<String> {
        std::fs::read_to_string(directory.join(name)).ok()
    }

    /// A crash part-way through moving the original aside: the WAL still in place is the
    /// original's, and is moved aside, never deleted.
    #[test]
    fn an_interrupted_move_keeps_the_original_wal() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        write(d, "custodian.db.before-restore", "original db");
        write(d, "custodian.db-wal", "original wal");
        set_aside(d).unwrap();
        assert_eq!(
            read(d, "custodian.db-wal.before-restore").as_deref(),
            Some("original wal")
        );
        assert_eq!(
            read(d, "custodian.db.before-restore").as_deref(),
            Some("original db")
        );
        assert!(read(d, "custodian.db-wal").is_none());
        // The restore then fails: the original is back, whole.
        write(d, "custodian.db", "partial restore");
        put_back(d).unwrap();
        assert_eq!(read(d, "custodian.db").as_deref(), Some("original db"));
        assert_eq!(read(d, "custodian.db-wal").as_deref(), Some("original wal"));
        assert!(!d.join(RESTORE_STARTED).exists());
    }

    /// A crash after the original was wholly aside: what is in place is the restore's partial
    /// store, and goes; the original stays aside for the retry.
    #[test]
    fn a_partial_restored_store_never_replaces_the_original() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        write(d, "custodian.db", "original db");
        set_aside(d).unwrap();
        write(d, "custodian.db", "partial restore");
        set_aside(d).unwrap();
        assert!(read(d, "custodian.db").is_none());
        assert_eq!(
            read(d, "custodian.db.before-restore").as_deref(),
            Some("original db")
        );
    }

    /// A crash on a failed restore's path after its restore record was dropped, or before the
    /// original was put back: the next start puts the original back rather than deleting it,
    /// and never opens the partial store as live.
    #[test]
    fn a_start_without_a_restore_puts_the_original_back() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        write(d, "custodian.db", "original db");
        set_aside(d).unwrap();
        write(d, "custodian.db", "partial restore");
        put_back(d).unwrap();
        assert_eq!(read(d, "custodian.db").as_deref(), Some("original db"));
        assert!(read(d, "custodian.db.before-restore").is_none());
    }
}

/// Operator-selected destinations and private CA for a custodian deployment. Values and
/// passwords are forbidden here. The endpoint may use these public pins when signing policy.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct NetworkProvision {
    /// The CA of `destinations`, and empty without them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ca: Vec<u8>,
    /// The only servers the custodian reaches, where there are any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub destinations: Vec<PinnedDestination>,
    /// What the operator opens beside HTTPS on 443 at public servers, each as `smtps:465` (PRD
    /// §17.3). A port is open to the protocol it is named with only. Not beside `destinations`,
    /// which open their own.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<String>,
    pub postgres: Option<CustodianDatabase>,
    /// The security bounds that this custodian is held to where they differ from the shipped ones
    /// (§3.9): durations in milliseconds.
    #[serde(default)]
    pub bounds: rtk_types::SecurityBounds,
}
/// The custodians' shared PostgreSQL database. A server on another machine is reached over TLS 1.3
/// alone.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodianDatabase {
    pub connection: String,
    /// The CA certificate the server's must chain to, where it isn't [`NetworkProvision::ca`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<Vec<u8>>,
    /// The certificate and key the server knows the custodian by, with absolute paths.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<rtk_broker::config::ClientCertificate>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PinnedDestination {
    pub origin: String,
    pub addresses: Vec<std::net::IpAddr>,
    pub spki: [u8; 32],
}
pub(crate) const NETWORK_FILE: &str = "custodian-network.rce";

/// The most destinations, and the most ports, a [`NETWORK_FILE`] names.
const MAX_NETWORK: usize = 32;

/// What the custodian whose [`NETWORK_FILE`] is in `state` cannot reach of `origins` until its
/// operator opens the port (PRD §17.3).
pub(crate) fn closed_ports<'a>(
    state: &Path,
    origins: impl IntoIterator<Item = &'a str>,
) -> Result<Option<ClosedPorts>> {
    let provision = network_provision(state)?.unwrap_or_default();
    if !provision.destinations.is_empty() {
        return Ok(None);
    }
    let open = provision.open_ports()?.allowed_ports;
    let mut missing = Vec::new();
    for origin in origins {
        let target = rtk_net::Destination::parse(origin).map_err(domain)?;
        let port = (target.protocol(), target.port());
        if !open.contains(&port) && !missing.contains(&port) {
            missing.push(port);
        }
    }
    let closed = !missing.is_empty();
    Ok(closed.then_some(ClosedPorts {
        ports: provision.ports,
        missing,
    }))
}

/// The ports a custodian's operator has not opened, and the ones they have.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ClosedPorts {
    ports: Vec<String>,
    pub(crate) missing: Vec<(rtk_net::Protocol, u16)>,
}
impl ClosedPorts {
    /// The refusal, with the line the file needs.
    pub(crate) fn refusal(&self) -> Error {
        let named = |(protocol, port): &(rtk_net::Protocol, u16)| {
            format!("\"{}:{port}\"", protocol.scheme())
        };
        let line: Vec<_> = self
            .ports
            .iter()
            .map(|port| format!("\"{port}\""))
            .chain(self.missing.iter().map(named))
            .collect();
        Error::Explained {
            outcome: Outcome::PolicyDenied,
            reason: format!(
                "the custodian reaches port 443 alone until its operator opens others. Its network file ({NETWORK_FILE}, see `rtk operator show custodian-network`) needs the line \"ports\": [{}]; then restart the custodian",
                line.join(", ")
            ),
        }
    }
}

impl NetworkProvision {
    /// The destinations the custodian may reach and the only CA it trusts for them.
    fn policy(&self) -> Result<(rtk_net::NetworkPolicy, rtk_net::tls::TrustRoots)> {
        if self.destinations.is_empty() && !self.ports.is_empty() {
            if !self.ca.is_empty() {
                return Err(Error::malformed(
                    "a custodian's own CA is for `destinations`, and its network file has none",
                ));
            }
            return Ok((self.open_ports()?, rtk_net::tls::TrustRoots::Public));
        }
        if !self.ports.is_empty() {
            return Err(Error::malformed(
                "a custodian's network file has `destinations`, which open their own ports, or `ports`, not both",
            ));
        }
        if self.destinations.is_empty() || self.destinations.len() > MAX_NETWORK {
            return Err(Error::malformed("custodian destination bounds"));
        }
        let mut policy = rtk_net::NetworkPolicy::default();
        for destination in &self.destinations {
            let origin = rtk_net::Origin::parse(&destination.origin).map_err(domain)?;
            let target = rtk_net::Destination::parse(&destination.origin).map_err(domain)?;
            policy
                .allowed_ports
                .insert((target.protocol(), target.port()));
            policy.allowed_origins.insert(origin.clone());
            policy
                .internal_destinations
                .push(rtk_net::InternalDestination {
                    origin,
                    addresses: destination.addresses.iter().copied().collect(),
                });
        }
        let roots = rtk_net::tls::TrustRoots::Private(vec![self.ca.clone().into()]);
        Ok((policy, roots))
    }

    /// Public servers on 443, and on the ports the operator opened.
    fn open_ports(&self) -> Result<rtk_net::NetworkPolicy> {
        if self.ports.len() > MAX_NETWORK {
            return Err(Error::malformed("custodian port bounds"));
        }
        let mut policy = rtk_net::NetworkPolicy::default();
        for named in &self.ports {
            let port = named.split_once(':').and_then(|(scheme, port)| {
                let number: u16 = port.parse().ok().filter(|number| *number != 0)?;
                (number.to_string() == port)
                    .then_some((rtk_net::Protocol::from_scheme(scheme)?, number))
            });
            policy.allowed_ports.insert(port.ok_or_else(|| {
                Error::malformed("a custodian's `ports` are named like `smtps:465`")
            })?);
        }
        Ok(policy)
    }

    /// How its PostgreSQL store is reached, when it names one.
    #[cfg(feature = "postgres")]
    pub(crate) fn database(&self) -> Result<Option<(tokio_postgres::Config, &CustodianDatabase)>> {
        let Some(database) = &self.postgres else {
            return Ok(None);
        };
        let config: tokio_postgres::Config = database
            .connection
            .parse()
            .map_err(|_| Error::malformed("custodian PostgreSQL configuration"))?;
        if config.get_password().is_some() {
            return Err(Error::denied(
                "custodian configuration cannot hold a password",
            ));
        }
        Ok(Some((config, database)))
    }

    /// Its PostgreSQL store, when it names one.
    pub(crate) fn store(&self) -> Result<Option<StoreConfig>> {
        #[cfg(all(feature = "postgres", any(target_os = "linux", target_os = "freebsd")))]
        if let Some(outside) = crate::outside::held() {
            return self.store_from(outside);
        }
        #[cfg(feature = "postgres")]
        {
            let Some((config, database)) = self.database()? else {
                return Ok(None);
            };
            if elsewhere(&config) {
                return rtk_broker::pg::pool_with_roots(
                    &database.connection,
                    vec![self.database_root(database).into()],
                    database.client.as_ref(),
                    8,
                )
                .map(|pool| Some(StoreConfig::Postgres(pool)))
                .map_err(domain);
            }
            // A socket on this machine carries no TLS.
            pooled(deadpool_postgres::Manager::new(
                config,
                tokio_postgres::NoTls,
            ))
        }
        #[cfg(not(feature = "postgres"))]
        match &self.postgres {
            Some(_) => Err(Error::absent("PostgreSQL custodian store is not built")),
            None => Ok(None),
        }
    }
    /// The same store, whose servers only the process beside this one can reach.
    #[cfg(all(feature = "postgres", any(target_os = "linux", target_os = "freebsd")))]
    fn store_from(&self, outside: &'static crate::outside::Outside) -> Result<Option<StoreConfig>> {
        let Some((mut config, database)) = self.database()? else {
            return Ok(None);
        };
        let tls = if elsewhere(&config) {
            let roots = vec![self.database_root(database).into()];
            Some(rtk_broker::pg::Handed::new(&mut config, roots).map_err(domain)?)
        } else {
            None
        };
        let servers = crate::outside::Servers {
            outside,
            tls,
            certificate: database.client.is_some(),
        };
        pooled(deadpool_postgres::Manager::from_connect(
            config,
            servers,
            deadpool_postgres::ManagerConfig::default(),
        ))
    }
    #[cfg(feature = "postgres")]
    fn database_root(&self, database: &CustodianDatabase) -> Vec<u8> {
        database.ca.as_ref().unwrap_or(&self.ca).clone()
    }
}
/// Whether a server of `config` is reached over a network, and so with TLS.
#[cfg(feature = "postgres")]
fn elsewhere(config: &tokio_postgres::Config) -> bool {
    use tokio_postgres::config::Host;
    !config.get_hostaddrs().is_empty()
        || config.get_hosts().iter().any(|host| match host {
            Host::Tcp(_) => true,
            #[cfg(unix)]
            Host::Unix(_) => false,
        })
}
#[cfg(feature = "postgres")]
fn pooled(manager: deadpool_postgres::Manager) -> Result<Option<StoreConfig>> {
    deadpool_postgres::Pool::builder(manager)
        .max_size(8)
        .build()
        .map(|pool| Some(StoreConfig::Postgres(pool)))
        .map_err(|_| Error::malformed("custodian PostgreSQL pool"))
}

/// Whether the network file in `state` is one a custodian starts with.
pub(crate) fn check_network(state: &Path) -> Result<()> {
    let provision =
        network_provision(state)?.ok_or_else(|| Error::malformed("custodian network provision"))?;
    let (_, roots) = provision.policy()?;
    rtk_net::tls::ClientTls::new(roots, None, None, Arc::new(SystemClock)).map_err(domain)?;
    provision.store().map(drop)
}

pub(crate) fn network_provision(state: &Path) -> Result<Option<NetworkProvision>> {
    match std::fs::read(state.join(NETWORK_FILE)) {
        Ok(bytes) => decode_network_provision(&bytes).map(Some),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}
pub(crate) fn decode_network_provision(bytes: &[u8]) -> Result<NetworkProvision> {
    rtk_codec::from_slice_with_limits(
        bytes,
        rtk_codec::Limits {
            max_size: 64 * 1024,
            max_depth: 16,
            max_seq_len: 65536,
        },
    )
    .map_err(Error::unreadable("custodian network provision"))
}

#[derive(Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
enum Command {
    Describe,
    Gate(Box<GateCall>),
    Creator(PrincipalId),
    HttpCreator(PrincipalId),
    Activate {
        creator: rtk_custodian::protocol::CreatorContext,
        handle: rtk_types::SecretHandleId,
        confirmation: rtk_proto::Signed<rtk_proto::CeremonyConfirmation>,
        device_key: rtk_crypto::VerifyingKey,
        grants: Vec<rtk_secrets::policy::SignedGrant>,
        evidence: rtk_custodian::ingest::Delivery,
    },
    Generate {
        approval: Option<rtk_custodian::ingest::CreationApproval>,
        creator: rtk_custodian::protocol::CreatorContext,
        request: rtk_proto::IngestRequest,
        spec: rtk_custodian::protocol::GenerateSpec,
    },
    Exchange {
        approval: Option<rtk_custodian::ingest::CreationApproval>,
        creator: rtk_custodian::protocol::CreatorContext,
        request: rtk_proto::IngestRequest,
        companion: Option<Box<rtk_proto::IngestRequest>>,
        target: ExchangeTarget,
        attempt: rtk_types::AttemptId,
        ext_key: rtk_proto::ExtKey,
    },
    /// Have the issuer close the key of an exchange whose end nobody knows (§10.6).
    CloseExchange {
        principal: PrincipalId,
        ext_key: rtk_proto::ExtKey,
        settlement_url: String,
        client_id: String,
    },
    IsolatedCell {
        principal: PrincipalId,
        key: rtk_crypto::VerifyingKey,
        valid_until: rtk_types::Timestamp,
        /// The bits its largest charged answer needs (CI-1′).
        need_bits: u32,
    },
    AcceptInCell {
        payload: rtk_proto::SecretPayload,
        facts: rtk_custodian::protocol::AcceptFacts,
        cell: rtk_secrets::CellId,
    },
    #[cfg(all(any(unix, windows), feature = "egress-proxy"))]
    Proxy(crate::secret_proxy::Asked),
    #[cfg(all(target_os = "linux", feature = "notify"))]
    Veiled(Box<rtk_custodian::protocol::UseCall>),
    /// Provisioning is separate from signing a rotation. An installed
    /// custodian requires independent evidence of the current certificate.
    Provision {
        principal: PrincipalId,
        device: rtk_types::DeviceId,
        key: rtk_crypto::VerifyingKey,
        rotations: Vec<rtk_identity::DeviceKeyRotation>,
        evidence: Option<Box<rtk_custodian::KeyEvidence>>,
    },
    /// Make the custodian key that will follow the one in force (§4.5).
    NextKey,
    /// Put it in force, on the certifying device's word.
    RotateKey(Box<rtk_custodian::KeyRotation>),
    /// The age recipient deposits of one secret drop box are sealed to (§13.5).
    DropBoxRecipient {
        drop_box: [u8; 32],
    },
    /// Import one posted deposit; the value is opened only here.
    ImportDeposit {
        creator: rtk_custodian::protocol::CreatorContext,
        request: rtk_proto::IngestRequest,
        drop_box: [u8; 32],
        depositor: PrincipalId,
        #[serde(with = "serde_bytes")]
        ciphertext: Vec<u8>,
    },
    /// An opt-in custody backup for the holder of this recovery key (§7.9, §7.11 "Backups").
    Backup {
        recovery: rtk_crypto::X25519Public,
        rotations: Vec<rtk_proto::Signed<rtk_identity::RecoveryKeyRotation>>,
        declaration: String,
        /// The secrets that may go in, as the daemon found them to stand.
        standing: rtk_custodian::backup::Standing,
    },
    /// Whose feed of revocations to read, from an endpoint that runs its own broker: nobody else
    /// could say. What an administrator pinned stays, and so does the first key told.
    OwnBroker(rtk_crypto::VerifyingKey),
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CustodianInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_confinement: Option<String>,
    pub identity: CustodianIdentity,
    pub conformance: rtk_proto::Signed<rtk_custodian::ConformanceStatement>,
    /// Its word that no agent reaches the session of the person who decides here, where an
    /// administrator installed it so.
    pub apart: Option<rtk_proto::Signed<rtk_identity::AgentsApart>>,
    /// Whether veiled uses can run in this custodian's T-CELL (§7.11).
    pub t_cell: rtk_custodian::TCellStatus,
    /// The cores its L cells run on, which no E cell may run on (§7.11 T-CELL).
    pub cell_cores: Vec<usize>,
    /// In a container of its own: the volume its keys are on, by which its client knows that it has
    /// not mounted the same (§17.5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<String>,
    /// In an installed service: who named the broker whose feed of revocations it reads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub feed_named_by: Option<FeedNamedBy>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FeedNamedBy {
    Administrator,
    /// The service, for the broker it runs itself.
    Service,
}
impl CustodianInfo {
    /// Why veiled use is unavailable here, when it is.
    pub fn veiled_unavailable(&self) -> Option<&str> {
        match &self.t_cell {
            rtk_custodian::TCellStatus::Unavailable { reason } => Some(reason),
            _ => None,
        }
    }
}
#[derive(Serialize, Deserialize)]
enum Answer {
    Description(Box<CustodianInfo>),
    Backup(
        Box<(
            rtk_proto::CustodyBackup,
            rtk_custodian::backup::BackupCoverage,
        )>,
    ),
    NextKey(rtk_crypto::X25519Public),
    Gate(Box<GateAnswer>),
    Creator(PathBuf),
    Ingest(Box<rtk_custodian::protocol::IngestAnswer>),
    Refused(Outcome),
    /// A secret drop box's age recipient.
    Recipient(String),
    /// What an issuer said about a closed key.
    ExchangeEnd(rtk_custodian::protocol::ExchangeEnd),
}
pub(crate) fn domain(error: impl HasOutcome) -> Error {
    Error::refused(error.outcome(), "custodian service")
}
fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    rtk_codec::to_vec(value).map_err(domain)
}
pub(crate) fn decode<T: for<'a> Deserialize<'a> + Serialize>(bytes: &[u8]) -> Result<T> {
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

/// Non-value-bearing gate handle: the `rtkd custodian` child, or a remote custodian's use API.
/// Liveness of the child is checked by the supervisor on every call and a lost response is never
/// retried. Creator credentials have no Debug/Serialize implementation.
#[derive(Clone)]
pub enum CustodianPeer {
    /// The custodian child this daemon supervises.
    Local(RoleHandle),
    /// The custodian a system install runs as its own service under a dedicated user (§17.5
    /// "Linux, system install": SC-2 while that construction verifies).
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    Service(Arc<ServicePeer>),
    /// A remote custodian (§17.5 "Any platform, remote custodian": SC-1), reached only through
    /// its mutually authenticated use API.
    #[cfg(feature = "remote-custodian")]
    Remote(Arc<RemoteCustodian>),
}
fn lifecycle_call(call: &GateCall) -> bool {
    matches!(
        call,
        GateCall::Burn { .. }
            | GateCall::Revoke { .. }
            | GateCall::Retire { .. }
            | GateCall::FinishImport { .. }
    )
}

impl CustodianPeer {
    /// Whether this custodian ingests from a local creator: only one on this host does
    /// (§17.5: a remote custodian's ingest stays on its own host).
    pub fn ingests_locally(&self) -> Result<()> {
        match self {
            Self::Local(_) => Ok(()),
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            Self::Service(_) => Ok(()),
            #[cfg(feature = "remote-custodian")]
            Self::Remote(_) => Err(Error::refused(
                Outcome::CapabilityAbsent,
                "a remote custodian takes no value here. For import use secret put --at-custodian and enter the value on its machine",
            )),
        }
    }
    /// The class this custodian's KT entry states toward any caller, where it does not wait for a
    /// maintenance round to check an installation: SC-3 for one that runs as its agents' own user
    /// (§17.5), and what a remote one earns.
    pub(crate) fn published_class(&self) -> Option<CustodianClass> {
        match self {
            Self::Local(_) => Some(CustodianClass::Sc3),
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            Self::Service(_) => None,
            #[cfg(feature = "remote-custodian")]
            Self::Remote(remote) => Some(remote.earned()),
        }
    }
    /// Why this custodian's class is withheld, if it is. A remote custodian's SC-1 rests on its
    /// running on another machine than the agents (§17.5), and on what its principal published.
    #[cfg(any(
        feature = "remote-custodian",
        all(any(unix, windows), feature = "notify")
    ))]
    pub(crate) fn withheld(&self) -> Option<&'static str> {
        match self {
            Self::Local(_) => None,
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            Self::Service(_) => None,
            #[cfg(feature = "remote-custodian")]
            Self::Remote(remote) => remote.shortfall(),
        }
    }
    /// What the person is told when this custodian refused a use with `outcome`.
    #[cfg(any(feature = "notify", all(any(unix, windows), feature = "egress-proxy")))]
    pub(crate) fn refusal(&self, outcome: Outcome) -> Error {
        match (self, outcome) {
            #[cfg(feature = "remote-custodian")]
            (Self::Remote(remote), Outcome::PolicyInputStale) if remote.standing().clocks_apart => {
                Error::refused(
                    Outcome::PolicyInputStale,
                    "the clocks of this machine and of the custodian's are more than a minute apart; set both right",
                )
            }
            (_, Outcome::PolicyInputStale) => Error::refused(
                Outcome::PolicyInputStale,
                "the custodian needs current evidence before use. Check the revocation feed from the space server, the partner connection and both clocks",
            ),
            (_, Outcome::CeremonyRequired) => no_grant(),
            (_, outcome) => Error::refused(outcome, "custodian refused the secret use"),
        }
    }
    /// Whether this custodian has a network file of its own that this daemon cannot read. An
    /// installed one takes the same copy as its daemon.
    pub(crate) fn names_own_network(&self) -> bool {
        match self {
            Self::Local(_) => false,
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            Self::Service(_) => false,
            #[cfg(feature = "remote-custodian")]
            Self::Remote(_) => true,
        }
    }
    /// Refuse a custodian on another machine whose operator did not set it up for this bridge: it
    /// would take credentials for any use (§17.5). One on this host was started as a bridge's.
    pub(crate) async fn require_bridge(&self, principal: PrincipalId) -> Result<()> {
        #[cfg(feature = "remote-custodian")]
        if let Self::Remote(remote) = self
            && remote.standing().bridge != Some(principal)
        {
            remote.describe().await?;
            if remote.standing().bridge != Some(principal) {
                return Err(Error::denied(
                    "run rtkd remote-custodian bridge for this bridge on the custodian's machine and restart it",
                ));
            }
        }
        #[cfg(not(feature = "remote-custodian"))]
        let _ = principal;
        Ok(())
    }
    /// Whether this custodian stands apart from this daemon and so takes no key on its word
    /// (`Custodian::takes_named_keys`).
    pub(crate) fn stands_apart(&self) -> bool {
        match self {
            Self::Local(_) => false,
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            Self::Service(_) => true,
            #[cfg(feature = "remote-custodian")]
            Self::Remote(remote) => !remote.vouched,
        }
    }
    /// An installed custodian can also check a creator-only import against
    /// the device admitted by its administrator after the service started.
    pub(crate) fn needs_import_evidence(&self, principal: PrincipalId) -> Result<bool> {
        match self {
            Self::Local(_) => Ok(false),
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            Self::Service(peer) => Ok(crate::service::import_device(peer.service)?
                .is_none_or(|pin| pin.principal != principal)),
            #[cfg(feature = "remote-custodian")]
            Self::Remote(_) => Ok(true),
        }
    }

    /// Refuse what this custodian will even with evidence ([`rtk_custodian::KeyEvidence`]): one
    /// apart from this daemon for which root pinned no organization and log checks no key.
    pub(crate) fn checks_named_keys(&self) -> Result<()> {
        #[cfg(feature = "remote-custodian")]
        if let Self::Remote(peer) = self
            && peer.standing().checks_keys
        {
            return Ok(());
        }
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        if let Self::Service(peer) = self
            && peer.checks_keys()
        {
            return Ok(());
        }
        if !self.stands_apart() {
            return Ok(());
        }
        Err(Error::absent(
            "this custodian stands apart from the daemon and was given no organization and log to check whose key it is named, so it seals to no other and reveals nothing; read the value at its source, where it was issued",
        ))
    }
    /// One command to the custodian on this host, for what only it can do: ingest from a local
    /// creator, confined cells and the egress proxy. A remote custodian takes gate calls only.
    async fn command(&self, frame: Vec<u8>) -> Result<Vec<u8>> {
        // The frame can end with a credential seed.
        let mut frame = Zeroizing::new(frame);
        self.ingests_locally()?;
        match self {
            Self::Local(handle) => handle.call(std::mem::take(&mut *frame)).await,
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            Self::Service(peer) => peer.call(&frame).await,
            #[cfg(feature = "remote-custodian")]
            Self::Remote(_) => Err(Error::malformed("custodian command")),
        }
    }
    /// The user this host's custodian runs as: what every connection to it must find.
    fn uid(&self) -> u32 {
        match self {
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            Self::Service(peer) => peer.custodian_uid(),
            _ => rtk_ipc::current_user_id(),
        }
    }
    pub async fn activate(
        &self,
        creator: rtk_custodian::protocol::CreatorContext,
        handle: rtk_types::SecretHandleId,
        confirmation: rtk_proto::Signed<rtk_proto::CeremonyConfirmation>,
        device_key: rtk_crypto::VerifyingKey,
        grants: Vec<rtk_secrets::policy::SignedGrant>,
        evidence: rtk_custodian::ingest::Delivery,
    ) -> Result<rtk_custodian::protocol::IngestAnswer> {
        #[cfg(feature = "remote-custodian")]
        if matches!(self, Self::Remote(_)) {
            return match self
                .gate(GateCall::ActivateEntry {
                    creator,
                    handle,
                    confirmation,
                    device_key,
                    grants,
                    evidence,
                })
                .await?
            {
                GateAnswer::Activated(answer) => Ok(*answer),
                GateAnswer::Refused(outcome) => Err(Error::refused(outcome, "remote activation")),
                _ => Err(Error::malformed("remote activation reply")),
            };
        }
        match decode(
            &self
                .command(encode(&Command::Activate {
                    creator,
                    handle,
                    confirmation,
                    device_key,
                    grants,
                    evidence,
                })?)
                .await?,
        )? {
            Answer::Ingest(answer) => Ok(*answer),
            Answer::Refused(outcome) => Err(Error::refused(outcome, "custodian activation")),
            _ => Err(Error::malformed("custodian activation reply")),
        }
    }
    /// `exchange` (§7.11, §10.6 E3): under the journaled attempt and its external key, the
    /// custodian redeems the authorization code the creator uploaded to it and seals the
    /// credential the issuer returns. Neither the code nor the credential crosses here.
    pub async fn exchange(
        &self,
        creator: rtk_custodian::protocol::CreatorContext,
        requests: (
            rtk_proto::IngestRequest,
            Option<Box<rtk_proto::IngestRequest>>,
        ),
        approval: Option<rtk_custodian::ingest::CreationApproval>,
        target: ExchangeTarget,
        attempt: rtk_types::AttemptId,
        ext_key: rtk_proto::ExtKey,
    ) -> Result<rtk_custodian::protocol::IngestAnswer> {
        match decode(
            &self
                .command(encode(&Command::Exchange {
                    approval,
                    creator,
                    request: requests.0,
                    companion: requests.1,
                    target,
                    attempt,
                    ext_key,
                })?)
                .await?,
        )? {
            Answer::Ingest(answer) => Ok(*answer),
            Answer::Refused(outcome) => Err(Error::refused(outcome, "custodian exchange")),
            _ => Err(Error::malformed("custodian exchange reply")),
        }
    }
    /// How the call `principal` made under `ext_key` ended, by the custodian's own record. It
    /// calls nobody (§10.2).
    pub async fn attempted(
        &self,
        principal: PrincipalId,
        ext_key: rtk_proto::ExtKey,
    ) -> Result<rtk_custodian::protocol::AttemptReport> {
        match self
            .gate(GateCall::Attempted { principal, ext_key })
            .await?
        {
            GateAnswer::Attempted(report) => Ok(report),
            GateAnswer::Refused(outcome) => Err(Error::refused(outcome, "custodian attempt")),
            _ => Err(Error::malformed("custodian attempt reply")),
        }
    }
    /// Have the issuer of an exchange close its key, where nobody knows how it ended (§10.6).
    pub async fn close_exchange(
        &self,
        principal: PrincipalId,
        ext_key: rtk_proto::ExtKey,
        settlement_url: String,
        client_id: String,
    ) -> Result<rtk_custodian::protocol::ExchangeEnd> {
        match decode(
            &self
                .command(encode(&Command::CloseExchange {
                    principal,
                    ext_key,
                    settlement_url,
                    client_id,
                })?)
                .await?,
        )? {
            Answer::ExchangeEnd(end) => Ok(end),
            Answer::Refused(outcome) => Err(Error::refused(outcome, "custodian settlement")),
            _ => Err(Error::malformed("custodian settlement reply")),
        }
    }
    /// The age recipient of one secret drop box, whose identity only the custodian holds.
    pub async fn drop_box_recipient(&self, drop_box: [u8; 32]) -> Result<String> {
        match decode(
            &self
                .command(encode(&Command::DropBoxRecipient { drop_box })?)
                .await?,
        )? {
            Answer::Recipient(recipient) => Ok(recipient),
            Answer::Refused(outcome) => Err(Error::refused(outcome, "custodian drop box")),
            _ => Err(Error::malformed("custodian drop box reply")),
        }
    }
    /// Import one deposit of a secret drop box (§13.5): the custodian opens it and holds it
    /// pending the creator's activation. A refusal in the answer is about the deposit; an error
    /// means that the custodian could not decide.
    pub async fn import_deposit(
        &self,
        creator: rtk_custodian::protocol::CreatorContext,
        request: rtk_proto::IngestRequest,
        drop_box: [u8; 32],
        depositor: PrincipalId,
        ciphertext: Vec<u8>,
    ) -> Result<rtk_custodian::protocol::IngestAnswer> {
        match decode(
            &self
                .command(encode(&Command::ImportDeposit {
                    creator,
                    request,
                    drop_box,
                    depositor,
                    ciphertext,
                })?)
                .await?,
        )? {
            Answer::Ingest(answer) => Ok(*answer),
            Answer::Refused(outcome) => Err(Error::refused(outcome, "custodian import")),
            _ => Err(Error::malformed("custodian import reply")),
        }
    }
    /// `generate` (§7.11): the custodian creates the value under the creator's signed policy
    /// and answers with the sealed payload and the value's public part, never the value.
    pub async fn generate(
        &self,
        creator: rtk_custodian::protocol::CreatorContext,
        request: rtk_proto::IngestRequest,
        spec: rtk_custodian::protocol::GenerateSpec,
        approval: Option<rtk_custodian::ingest::CreationApproval>,
    ) -> Result<rtk_custodian::protocol::IngestAnswer> {
        match decode(
            &self
                .command(encode(&Command::Generate {
                    approval,
                    creator,
                    request,
                    spec,
                })?)
                .await?,
        )? {
            Answer::Ingest(answer) => Ok(*answer),
            Answer::Refused(outcome) => Err(Error::refused(outcome, "custodian generation")),
            _ => Err(Error::malformed("custodian generation reply")),
        }
    }
    pub async fn isolated_cell(
        &self,
        _confined: impl Into<Confined>,
        principal: PrincipalId,
        key: rtk_crypto::VerifyingKey,
        valid_until: rtk_types::Timestamp,
        need_bits: u32,
    ) -> Result<(rtk_secrets::CellId, Vec<u8>)> {
        match decode(
            &self
                .command(encode(&Command::IsolatedCell {
                    principal,
                    key,
                    valid_until,
                    need_bits,
                })?)
                .await?,
        )? {
            Answer::Gate(answer) => match *answer {
                GateAnswer::Cell { cell, attestation } => Ok((cell, attestation)),
                GateAnswer::Refused(outcome) => {
                    Err(Error::refused(outcome, "isolated execution cell"))
                }
                _ => Err(Error::malformed("isolated cell reply")),
            },
            _ => Err(Error::malformed("isolated cell reply")),
        }
    }
    pub async fn accept_in_cell(
        &self,
        payload: rtk_proto::SecretPayload,
        facts: rtk_custodian::protocol::AcceptFacts,
        cell: rtk_secrets::CellId,
    ) -> Result<rtk_types::SecretHandle> {
        match decode(
            &self
                .command(encode(&Command::AcceptInCell {
                    payload,
                    facts,
                    cell,
                })?)
                .await?,
        )? {
            Answer::Gate(answer) => match *answer {
                GateAnswer::Accepted(handle) => Ok(handle),
                GateAnswer::Refused(outcome) => {
                    Err(Error::refused(outcome, "confined secret delivery"))
                }
                _ => Err(Error::malformed("confined secret delivery reply")),
            },
            _ => Err(Error::malformed("confined secret delivery reply")),
        }
    }
    #[cfg(all(target_os = "linux", feature = "egress-proxy"))]
    pub(crate) async fn proxy(
        &self,
        request: crate::secret_proxy::ProxyRequest,
        listener: std::net::TcpListener,
        output: std::os::unix::net::UnixStream,
    ) -> Result<crate::secret_proxy::ProxyConnection> {
        let (socket, token) = self.control(Command::Proxy(request)).await?;
        crate::secret_proxy::ProxyConnection::connect(&socket, self.uid(), token, listener, output)
            .await
    }
    /// Have the custodian start `request`'s program in a machine without a network. Its output goes
    /// to the custodian alone, so this process never has it unscrubbed.
    #[cfg(all(
        any(target_os = "macos", target_os = "freebsd", windows),
        feature = "egress-proxy"
    ))]
    pub(crate) async fn machine(
        &self,
        request: crate::sandbox::SandboxRequest,
    ) -> Result<(
        crate::secret_proxy::MachineSession,
        crate::sandbox::SandboxEvidence,
    )> {
        let (socket, token) = self.control(Command::Proxy(request)).await?;
        crate::secret_proxy::MachineSession::connect(&socket, self.uid(), token).await
    }

    #[cfg(all(any(unix, windows), any(feature = "notify", feature = "egress-proxy")))]
    async fn control(&self, command: Command) -> Result<(PathBuf, ClientToken)> {
        let mut seed = Zeroizing::new([0; 32]);
        rand_core::OsRng
            .try_fill_bytes(&mut *seed)
            .map_err(|_| Error::refused(Outcome::Failed, "session entropy"))?;
        let (_, token) = token_from_entropy(seed.clone())?;
        // The frame ends with the raw seed, so it is zeroized wherever it is dropped.
        let mut bytes = Zeroizing::new(encode(&command)?);
        bytes.extend_from_slice(&*seed);
        match decode(&self.command(std::mem::take(&mut *bytes)).await?)? {
            Answer::Creator(socket) => Ok((socket, token)),
            Answer::Refused(outcome) => Err(Error::refused(outcome, "custodian session")),
            _ => Err(Error::malformed("custodian session reply")),
        }
    }

    #[cfg(all(target_os = "linux", feature = "notify"))]
    pub(crate) async fn veiled(
        &self,
        call: rtk_custodian::protocol::UseCall,
        gate: control::Gate<'_>,
    ) -> Result<GateAnswer> {
        let (socket, token) = self.control(Command::Veiled(Box::new(call))).await?;
        let mut stream = control::connect(&socket, self.uid(), token).await?;
        control::receive(
            &mut stream,
            rtk_custodian::cells::VEILED_USE_WAIT,
            Some(gate),
        )
        .await
        .map(GateAnswer::Use)
    }
    /// Whether this custodian takes on the keys and secrets of a backup, for the caller of this
    /// daemon's API. An installed one does not: whoever asks may be an agent of the operator's
    /// account with a custody of its own making. The custodian refuses it itself.
    pub fn replaces_custody(&self) -> Result<()> {
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        if let Self::Service(_) = self {
            return Err(Error::refused(
                Outcome::SeparationRequired,
                crate::service::administrator!(
                    " restores an empty installed custodian: ",
                    "recovery restore-custody --service SERVICE --backup FILE --key-file KEY",
                    ". Keep the key from `rtkd recovery open-backup` private to the administrator, away from agents"
                ),
            ));
        }
        Ok(())
    }
    /// The custodian's opt-in backup of its keys and held secrets, sealed for the holder of
    /// `recovery`, with the secrets in it and their spaces (§7.9, §7.11 "Backups"). An installed
    /// custodian checks the signer from device admission and each handover since.
    pub async fn backup(
        &self,
        recovery: rtk_crypto::X25519Public,
        rotations: Vec<rtk_proto::Signed<rtk_identity::RecoveryKeyRotation>>,
        declaration: String,
        standing: rtk_custodian::backup::Standing,
    ) -> Result<(
        rtk_proto::CustodyBackup,
        rtk_custodian::backup::BackupCoverage,
    )> {
        #[cfg(feature = "remote-custodian")]
        if matches!(self, Self::Remote(_)) {
            return match self
                .gate(GateCall::BackupCustody {
                    recovery,
                    declaration,
                    standing,
                })
                .await?
            {
                GateAnswer::CustodyBackup(backup) => Ok(*backup),
                GateAnswer::Refused(outcome) => Err(Error::refused(
                    outcome,
                    "remote custody backup requires a locally pinned recovery key",
                )),
                _ => Err(Error::malformed("remote custody backup reply")),
            };
        }
        match decode(
            &self
                .command(encode(&Command::Backup {
                    recovery,
                    rotations,
                    declaration,
                    standing,
                })?)
                .await?,
        )? {
            Answer::Backup(backup) => Ok(*backup),
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            Answer::Refused(Outcome::CapabilityAbsent) if matches!(self, Self::Service(_)) => {
                Err(Error::refused(
                    Outcome::CapabilityAbsent,
                    "the installed custodian cannot verify this recovery code. Finish device admission with the original answer and comparison code, then check the identity journal and retry",
                ))
            }
            Answer::Refused(outcome) => Err(Error::refused(outcome, "custody backup")),
            _ => Err(Error::malformed("custody backup reply")),
        }
    }
    /// Pin the installation's device before exposing its local API. The
    /// service installation also verifies its authority and log declaration.
    pub async fn provision(&self, runtime: &crate::endpoint::EndpointRuntime) -> Result<()> {
        #[cfg(feature = "remote-custodian")]
        if matches!(self, Self::Remote(_)) {
            return Ok(());
        }
        let endpoint = runtime.endpoint();
        let evidence = if self.stands_apart() {
            self.checks_named_keys()?;
            Some(Box::new(
                crate::ops::secret::recipients::evidence(
                    runtime,
                    runtime.principal(),
                    runtime.device(),
                )
                .await?,
            ))
        } else {
            None
        };
        let rotations = endpoint
            .device_rotations(runtime.principal())
            .await
            .map_err(domain)?;
        let command = Command::Provision {
            principal: runtime.principal(),
            device: runtime.device(),
            key: endpoint.device_key(),
            rotations,
            evidence,
        };
        match decode(&self.command(encode(&command)?).await?)? {
            Answer::Description(_) => Ok(()),
            Answer::Refused(outcome) => Err(Error::refused(outcome, "custodian certifying device")),
            _ => Err(Error::malformed("custodian provisioning reply")),
        }
    }

    /// Rotate this custodian's key (§4.5): it makes the next one, `endpoint`'s device certifies
    /// it, and the custodian seals everything it holds again to it and destroys the old one.
    /// Repeating it after a lost answer rotates once more, which loses nothing.
    pub async fn rotate(
        &self,
        runtime: &crate::endpoint::EndpointRuntime,
        unopened: Vec<(rtk_secrets::policy::UsePolicy, rtk_proto::SecretEnvelope)>,
    ) -> Result<CustodianInfo> {
        let endpoint = runtime.endpoint();
        let refused = |outcome| {
            let reason = match outcome {
                Outcome::Overloaded => "a secret is in use or the rotation is too large",
                Outcome::DecryptFailed | Outcome::PolicyDenied => {
                    "cannot carry every envelope through rotation; check the certifying device and reissue or retire affected secrets"
                }
                _ => "custodian key rotation",
            };
            Error::refused(outcome, reason)
        };
        let present = self.describe().await?;
        #[cfg(feature = "remote-custodian")]
        let remote = if let Self::Remote(_) = self {
            self.checks_named_keys()?;
            let evidence = crate::ops::secret::recipients::evidence(
                runtime,
                runtime.principal(),
                runtime.device(),
            )
            .await?;
            let rotations = endpoint
                .device_rotations(runtime.principal())
                .await
                .map_err(domain)?;
            Some(move |rotation| GateCall::RotateCustodian {
                evidence: Box::new(evidence.clone()),
                rotations: rotations.clone(),
                rotation,
            })
        } else {
            None
        };
        let next = match self {
            #[cfg(feature = "remote-custodian")]
            Self::Remote(_) => {
                let ask = remote
                    .as_ref()
                    .ok_or_else(|| Error::malformed("remote rotation"))?;
                match self.gate(ask(None)).await? {
                    GateAnswer::NextCustodianKey(next) => next,
                    GateAnswer::Refused(outcome) => return Err(refused(outcome)),
                    _ => return Err(Error::malformed("remote rotation proposal")),
                }
            }
            _ => match decode(&self.command(encode(&Command::NextKey)?).await?)? {
                Answer::NextKey(next) => next,
                Answer::Refused(outcome) => return Err(refused(outcome)),
                _ => return Err(Error::malformed("next custodian key reply")),
            },
        };
        let [old, new] = endpoint
            .certify_rotation(
                present.identity.custodian_key,
                next,
                present.conformance.statement.earned_once_published,
            )
            .await
            .map_err(domain)?;
        let rotation = rtk_custodian::KeyRotation {
            unopened,
            old,
            new,
            device_key: endpoint.device_key(),
        };
        #[cfg(feature = "remote-custodian")]
        if let Some(ask) = remote {
            return match self.gate(ask(Some(Box::new(rotation)))).await? {
                GateAnswer::Done => self.describe().await,
                GateAnswer::Refused(outcome) => Err(refused(outcome)),
                _ => Err(Error::malformed("remote rotation reply")),
            };
        }
        match decode(
            &self
                .command(encode(&Command::RotateKey(Box::new(rotation)))?)
                .await?,
        )? {
            Answer::Description(info) => Ok(*info),
            Answer::Refused(outcome) => Err(refused(outcome)),
            _ => Err(Error::malformed("custodian key rotation reply")),
        }
    }
    pub async fn describe(&self) -> Result<CustodianInfo> {
        #[cfg(feature = "remote-custodian")]
        if let Self::Remote(remote) = self {
            return remote.describe().await;
        }
        match decode(&self.command(encode(&Command::Describe)?).await?)? {
            Answer::Description(info) => Ok(*info),
            Answer::Refused(outcome) => Err(Error::refused(outcome, "custodian description")),
            _ => Err(Error::malformed("custodian description reply")),
        }
    }
    pub async fn gate(&self, request: GateCall) -> Result<GateAnswer> {
        #[cfg(feature = "remote-custodian")]
        if let Self::Remote(remote) = self {
            if request.needs_class()
                && let Some(reason) = self.withheld()
            {
                return Err(Error::refused(Outcome::UnsupportedForRecipient, reason));
            }
            return remote.call(request).await;
        }
        // Ends and uses never occupy the application stream. Platform
        // posts already use their destination key.
        if let Self::Local(role) = self
            && lifecycle_call(&request)
        {
            return decode(&role.end_call(encode(&request)?).await?);
        }
        if let (Self::Local(role), GateCall::Use(call)) = (self, &request) {
            let key = rtk_crypto::sha256(call.passport.statement.handle.as_bytes());
            return decode(&role.platform_call(key, encode(&request)?).await?);
        }
        let reads_feed = matches!(&request, GateCall::Feed { .. });
        let command = encode(&Command::Gate(Box::new(request)))?;
        let ask = async || match decode(&self.command(command.clone()).await?)? {
            Answer::Gate(answer) => Ok(*answer),
            Answer::Refused(outcome) => Err(Error::refused(outcome, "custodian gate")),
            _ => Err(Error::malformed("custodian gate reply")),
        };
        let answer = ask().await?;
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        if let Self::Service(peer) = self
            && reads_feed
            && matches!(&answer, GateAnswer::Refused(Outcome::PolicyInputStale))
            && peer.name_own_broker().await?
        {
            return ask().await;
        }
        Ok(answer)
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
        // The frame ends with the raw seed, so it is zeroized wherever it is dropped.
        let mut bytes = Zeroizing::new(encode(&if http {
            Command::HttpCreator(principal)
        } else {
            Command::Creator(principal)
        })?);
        bytes.extend_from_slice(&*seed);
        match decode(&self.command(std::mem::take(&mut *bytes)).await?)? {
            Answer::Creator(socket) => Ok(CreatorConnection {
                socket,
                token,
                uid: self.uid(),
                hands_off: matches!(self, Self::Local(_)),
            }),
            Answer::Refused(outcome) => Err(Error::refused(outcome, "creator lease")),
            _ => Err(Error::malformed("creator lease reply")),
        }
    }
}
/// The §17.5 row a custodian on another machine constructs, as `rtk_labels::platform` names it.
pub use rtk_custodian::REMOTE;

/// The separate creator channel, only on the machine running remote-custodian serve.
fn entry_socket(state: &Path) -> Result<PathBuf> {
    let socket = state.join("remote-custodian/entry.sock");
    #[cfg(unix)]
    std::os::unix::net::SocketAddr::from_pathname(&socket).map_err(|_| {
        Error::malformed(
            "the entry socket path is too long. Choose a shorter --state-dir for the custodian",
        )
    })?;
    Ok(socket)
}

/// Open the local entry channel as the OS user running the remote custodian.
/// Neither the credential nor the socket name comes from the daemon.
pub async fn connect_entry(state: &Path) -> Result<rtk_ipc::AuthenticatedStream> {
    let socket = entry_socket(state)?;
    let seed = crate::user_service::read_token(&socket.with_extension("token"))?;
    let (_, token) = token_from_entropy(seed)?;
    Ok(rtk_ipc::connect_local(socket, &token).await?)
}

/// Whoever a cell acts for is kept from this custodian and the daemon, although both run as the same
/// user (§17.5 "Linux, user install"): an agent that the launcher confined, or the daemon itself while
/// every agent of the account is ([`ConfinedPeer`]).
#[derive(Clone, Copy, Debug)]
pub struct Confined(());
impl From<&crate::sandbox::SandboxEvidence> for Confined {
    fn from(_: &crate::sandbox::SandboxEvidence) -> Self {
        Self(())
    }
}
impl Confined {
    /// From the class that the launcher measured for whoever asks.
    pub(crate) fn of(asker: &rtk_api::dto::ClassReport) -> Option<Self> {
        (asker.enforcement == rtk_types::EnforcementClass::X2
            && asker.custodian == CustodianClass::Sc2)
            .then_some(Self(()))
    }
}

/// A custodian that a stronger class than SC-3 is claimed for. The class is in force only once
/// this device's principal publishes the custodian's statement in KT (§25 F2), so each identity
/// maintenance round certifies it and reads the entry back.
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows,
    feature = "remote-custodian"
))]
#[derive(Clone)]
pub enum Separated {
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    Service(Arc<ServicePeer>),
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    Confined(Arc<ConfinedPeer>),
    #[cfg(feature = "remote-custodian")]
    Remote(Arc<RemoteCustodian>),
}
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows,
    feature = "remote-custodian"
))]
impl Separated {
    pub(crate) fn carries(&self, info: &CustodianInfo) -> bool {
        match self {
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            Self::Service(peer) => peer.carries(info.identity.custodian_key),
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            Self::Confined(peer) => peer.carries(info.identity.custodian_key),
            #[cfg(feature = "remote-custodian")]
            Self::Remote(peer) => peer
                .established()
                .is_some_and(|digest| info.conformance.statement.digest().ok() == Some(digest)),
        }
    }
    pub(crate) async fn certify(&self, endpoint: &rtk_sdk::Endpoint) -> Result<()> {
        match self {
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            Self::Service(peer) => peer.certify(endpoint).await,
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            Self::Confined(peer) => peer.certify(endpoint).await,
            #[cfg(feature = "remote-custodian")]
            Self::Remote(remote) => remote.certify(endpoint).await,
        }
    }
    /// Record whether the principal's current KT entry carries what [`Self::certify`] certified.
    pub(crate) fn publication(&self, published: bool) {
        match self {
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            Self::Service(peer) => peer.publication(published),
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            Self::Confined(peer) => peer.publication(published),
            #[cfg(feature = "remote-custodian")]
            Self::Remote(remote) => remote.publication(published),
        }
    }
}

/// A remote custodian selected by configuration (§17.5 "Any platform, remote custodian"): the
/// existing use API over mutually authenticated TLS 1.3 with pinned SPKIs. At every call the
/// custodian's signed conformance statement is verified against the configured identity, and
/// both machines are compared. It is SC-1 only while the statement earns that, the machines are
/// two, and the principal's KT entry carries the statement; otherwise it is reported as SC-3,
/// and both sides refuse S2. Ingest and cells stay on the custodian's own host.
#[cfg(feature = "remote-custodian")]
pub struct RemoteCustodian {
    config: crate::config::RemoteCustodian,
    client: tokio::sync::OnceCell<rtk_custodian::remote::RemoteClient>,
    /// Whether a test's custodian vouches for the keys this daemon names.
    vouched: bool,
    standing: std::sync::Mutex<Standing>,
}
/// What the last exchange and the last maintenance round showed.
#[cfg(feature = "remote-custodian")]
struct Standing {
    checks_keys: bool,
    /// The bridge it serves alone, as its last answer said.
    bridge: Option<PrincipalId>,
    /// The digest of the statement that earns SC-1 from here, or why there is none.
    accepted: std::result::Result<[u8; 32], &'static str>,
    /// The digest this device certified last for the principal's KT entry.
    certified: Option<[u8; 32]>,
    /// The digest the principal's KT entry was last seen to publish.
    published: Option<[u8; 32]>,
    /// Whether the clocks of the two machines were too far apart.
    clocks_apart: bool,
}
#[cfg(feature = "remote-custodian")]
impl RemoteCustodian {
    /// Reach the custodian `config` names. One that does not answer now, or whose place somebody
    /// without its keys took, leaves the daemon without S2 until it answers: no call is sent to
    /// anybody else. Only a configuration that cannot be used is an error.
    pub async fn connect(config: &crate::config::RemoteCustodian) -> Result<Self> {
        let remote = Self::configured(config.clone());
        remote.client().await?;
        if let Err(error) = remote.describe().await {
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Custodian,
                "the remote custodian does not answer",
                outcome = error.outcome()
            );
        }
        Ok(remote)
    }
    /// Select this remote before opening its files. A missing file can
    /// then be restored while the daemon is serving messages. There is
    /// never a local fallback.
    pub fn configured(config: crate::config::RemoteCustodian) -> Self {
        Self {
            config,
            client: Default::default(),
            standing: std::sync::Mutex::new(Standing {
                checks_keys: false,
                bridge: None,
                accepted: Err("the remote custodian has not answered with its own keys yet"),
                certified: None,
                published: None,
                clocks_apart: false,
            }),
            vouched: false,
        }
    }

    async fn client(&self) -> Result<&rtk_custodian::remote::RemoteClient> {
        self.client
            .get_or_try_init(|| async {
                let config = self.config.clone();
                let (client, _) = tokio::task::spawn_blocking(move || config.open())
                    .await
                    .map_err(|_| {
                        Error::refused(Outcome::Failed, "opening the remote custodian connection")
                    })?
                    .map_err(|error| Error::refused(error.outcome(), error.reason))?;
                Ok(client)
            })
            .await
    }

    /// Let it seal to the keys this daemon names, as a fixture whose custodian vouches for them.
    #[cfg(feature = "test-support")]
    pub fn assume_vouched(mut self) -> Self {
        self.vouched = true;
        self
    }
    fn standing(&self) -> std::sync::MutexGuard<'_, Standing> {
        self.standing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    /// One gate call. A lost answer is never asked for again.
    async fn call(&self, call: GateCall) -> Result<GateAnswer> {
        Ok(self.exchange(call).await?.0)
    }
    async fn exchange(&self, call: GateCall) -> Result<(GateAnswer, rtk_custodian::remote::Seen)> {
        let published = self.established();
        let (answer, seen) = self
            .client()
            .await?
            .call(call, published)
            .await
            .map_err(|error| Error::refused(error.outcome(), "the remote custodian"))?;
        let accepted = seen.accepted_digest();
        let mut standing = self.standing();
        standing.accepted = accepted;
        standing.checks_keys = seen.checks_keys;
        standing.bridge = seen.bridge;
        standing.clocks_apart = seen.clocks_apart;
        drop(standing);
        Ok((answer, seen))
    }
    /// The digest of a statement that is accepted and published, if they are one.
    fn established(&self) -> Option<[u8; 32]> {
        let standing = self.standing();
        standing
            .accepted
            .ok()
            .filter(|digest| standing.published == Some(*digest))
    }
    /// Why SC-1 is not in force now, if it is not.
    pub fn shortfall(&self) -> Option<&'static str> {
        let standing = self.standing();
        match standing.accepted {
            Err(reason) => Some(reason),
            Ok(digest) if standing.published != Some(digest) => Some(
                "the custodian's conformance digest is not in this principal's key-transparency entry yet",
            ),
            Ok(_) => None,
        }
    }
    /// `classes` as this custodian changes them: they were found without it, at SC-3.
    pub fn classes(&self, mut classes: rtk_api::dto::ClassReport) -> rtk_api::dto::ClassReport {
        match self.shortfall() {
            None => {
                classes.custodian = CustodianClass::Sc1;
                classes.construction_id = Some(REMOTE.to_owned());
                classes.s2_guidance = None;
                classes
                    .unavailable
                    .retain(|id| !id.to_string().starts_with("secret.s2."));
            }
            Some(reason) => {
                classes.s2_guidance = Some(format!("SC-1 is not in force: {reason}"));
            }
        }
        classes
    }
    /// The class the last exchange earned, for the KT entry to state.
    fn earned(&self) -> CustodianClass {
        match self.standing().accepted {
            Ok(_) => CustodianClass::Sc1,
            Err(_) => CustodianClass::Sc3,
        }
    }
    async fn certify(&self, endpoint: &rtk_sdk::Endpoint) -> Result<()> {
        let info = self.describe().await?;
        let class = self.earned();
        let digest = info.conformance.statement.digest().map_err(domain)?;
        self.standing().certified = Some(digest);
        endpoint
            .certify_custodian(
                info.identity.custodian_key,
                info.identity.statement_key,
                info.identity.earlier.clone(),
                class,
                digest,
            )
            .await
            .map_err(domain)
    }
    /// Record whether the principal's current KT entry carries what [`Self::certify`] certified.
    fn publication(&self, published: bool) {
        let mut standing = self.standing();
        standing.published = standing.certified.filter(|_| published);
    }
    /// As if a maintenance round had certified the statement of the last exchange and read it back.
    #[cfg(feature = "test-support")]
    pub fn assume_published(&self) {
        let mut standing = self.standing();
        standing.published = standing.accepted.ok();
    }
    /// The custodian's identity and its verified statement. Veiled cells run beside a
    /// custodian on the agent's host; this daemon has none.
    async fn describe(&self) -> Result<CustodianInfo> {
        let seen = self.exchange(GateCall::Conformance).await?.1;
        Ok(CustodianInfo {
            service_confinement: None,
            identity: seen.identity,
            conformance: seen.statement,
            // Where the agents of this computer are is nothing another one can see.
            apart: None,
            t_cell: rtk_custodian::TCellStatus::Unavailable {
                reason: "T-CELL unavailable: veiled cells run beside a custodian on this host, and this daemon's custodian is remote".to_owned(),
            },
            cell_cores: Vec::new(),
            volume: None,
            feed_named_by: None,
        })
    }
}

/// The caller streams directly to this socket with `rtk_custodian::serve::put_secret`.
/// Neither method routes value bytes through the endpoint or the supervisor.
pub struct CreatorConnection {
    socket: PathBuf,
    token: ClientToken,
    uid: u32,
    hands_off: bool,
}
impl CreatorConnection {
    /// The custodian's user, which a connection to the socket must find.
    pub(crate) fn uid(&self) -> u32 {
        self.uid
    }
    /// Whether this process leaves the token beside the socket for the creator. A system
    /// install's custodian leaves it there itself: the directory is its own.
    pub(crate) fn hands_off(&self) -> bool {
        self.hands_off
    }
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
    key_store_under(path, MachineKey::load_or_create, None)
}
fn key_store_under(
    path: &Path,
    machine_key: fn(&Path) -> std::result::Result<MachineKey, rtk_crypto::KeyStoreError>,
    external: Option<rtk_crypto::Passphrase>,
) -> Result<Arc<FileKeyStore>> {
    key_store_named(path, machine_key, "keys.rce", external)
}
pub(crate) fn key_store_named(
    path: &Path,
    machine_key: fn(&Path) -> std::result::Result<MachineKey, rtk_crypto::KeyStoreError>,
    name: &str,
    external: Option<rtk_crypto::Passphrase>,
) -> Result<Arc<FileKeyStore>> {
    rtk_ipc::ensure_secure_socket_dir(path)?;
    let machine = MachineId::detect().map_err(domain)?;
    let key;
    let unlock = if let Some(secret) = external.as_ref() {
        Unlock::Passphrase(secret)
    } else {
        key = machine_key(&path.join("machine.key")).map_err(domain)?;
        Unlock::MachineKey(&key)
    };
    let file = path.join(name);
    let store = if file.try_exists()? {
        FileKeyStore::open(&file, unlock, &machine)
    } else {
        FileKeyStore::create(&file, unlock, Default::default(), &machine)
    }
    .map_err(|error| {
        if external.is_some() && matches!(error, rtk_crypto::KeyStoreError::UnlockFailed) {
            Error::refused(error.outcome(), "the external key could not unlock this custodian. Restore its original key and state")
        } else {
            domain(error)
        }
    })?;
    Ok(Arc::new(store))
}

/// T-CELL where this host constructs it (§7.11): the cell init lies beside `rtkd`, and its bytes
/// must be those that the installation's release channel accepted. The operator provisions veiled
/// programs under `custodian/veiled`, one directory per SHA-256.
fn cells(directory: &Path) -> CellBackend {
    #[cfg(all(feature = "cell-hypervisor", target_os = "linux"))]
    if let (Ok(executable), Some(state)) = (crate::process::program(), directory.parent()) {
        return match crate::user_service::accepted_cell_init(state) {
            Ok(digest) => CellBackend::hypervisor_signed(
                &executable.with_file_name(crate::ops::daemon::CELL_INIT),
                &directory.join("veiled"),
                digest,
            ),
            Err(error) => {
                rtk_env::log::note!(
                    Warn,
                    rtk_env::log::Step::Custodian,
                    "T-CELL unavailable: no released cell init is installed",
                    outcome = error.outcome()
                );
                CellBackend::Unconstructed(format!(
                    "no released cell init is installed ({})",
                    error.outcome()
                ))
            }
        };
    }
    let _ = directory;
    CellBackend::Unavailable
}

/// An opened custodian and what its command loop serves beside it.
struct Opened {
    custodian: Custodian,
    info: CustodianInfo,
    restores: Restores,
}

/// Open the custodian whose state is in `state`. `conformance` states what this installation's
/// construction earns, given the digest of the running executable. `installed` is the T-CELL of a
/// system install. `restart` ends the role, for a restore the next start adopts.
/// The store of the custodian in `directory`: its own file, or the database it was given.
fn store_of(provision: Option<&NetworkProvision>, directory: &Path) -> Result<StoreConfig> {
    Ok(provision
        .map(NetworkProvision::store)
        .transpose()?
        .flatten()
        .unwrap_or_else(|| StoreConfig::Sqlite(directory.join("custodian.db"))))
}

async fn open_role(
    state: &Path,
    installed: Option<CellBackend>,
    external: Option<rtk_crypto::Passphrase>,
    conformance: impl FnOnce([u8; 32]) -> ConformanceInput,
    restart: CancellationToken,
) -> Result<Opened> {
    let provision = network_provision(state)?;
    let directory = state.join("custodian");
    let store = store_of(provision.as_ref(), &directory)?;
    successor::begin(&store, &directory).await?;
    let compute = pool()?;
    let store_directory = directory.clone();
    // An installed custodian's account on Windows has its own data protection (§17.5).
    #[cfg(windows)]
    let machine_key = if installed.is_some() {
        MachineKey::load_or_create_protected
    } else {
        MachineKey::load_or_create
    };
    #[cfg(not(windows))]
    let machine_key = MachineKey::load_or_create;
    let (keys, build_digest) = compute
        .submit(move || {
            let keys = key_store_under(&store_directory, machine_key, external)?;
            let digest =
                crate::process::file_digest(std::fs::File::open(crate::process::program()?)?)?;
            Ok::<_, Error>((keys, digest))
        })
        .map_err(domain)?
        .await
        .map_err(domain)??;
    let clock = Arc::new(SystemClock);
    let (network_policy, roots) = match &provision {
        Some(provision) => provision.policy()?,
        None => (
            rtk_net::NetworkPolicy::default(),
            rtk_net::tls::TrustRoots::Public,
        ),
    };
    let conformance = conformance(build_digest);
    let replaceable = installed.is_none();
    let custodian = open_custodian(
        CustodianConfig {
            deployment_keys: None,
            verifier: rtk_custodian::verifier::Installation::load(
                &directory,
                compute.clone(),
                clock.clone(),
            )
            .map_err(domain)?,
            store,
            key_store: keys.clone(),
            clock: clock.clone(),
            network: Some(rtk_custodian::NetworkConfig {
                policy: network_policy,
                dns: names()?,
                roots,
                clock,
            }),
            compute,
            conformance,
            cells: installed.unwrap_or_else(|| cells(&directory)),
            rng: Box::new(rand_core::OsRng),
            bounds: provision
                .as_ref()
                .map(|provision| provision.bounds)
                .unwrap_or_default(),
            designations: rtk_custodian::Designations::load(&directory).map_err(domain)?,
            reviewed_adapters: rtk_custodian::adapter::review::Reviews::load(&directory)
                .map_err(domain)?,
        },
        &directory,
    )
    .await?;
    custodian
        .judge_reflection(&directory)
        .await
        .map_err(domain)?;
    let restores = Restores {
        staged: Default::default(),
        directory: Arc::new(room::Kept::open(&directory)?),
        keys,
        replaceable,
        restart,
        sessions: TaskTracker::new(),
    };
    Ok(Opened {
        info: describe(&custodian)?,
        custodian,
        restores,
    })
}

/// The next file of an installed custodian's log. The process beside it makes the file for one that
/// opens none.
pub fn next_segment(
    directory: &Path,
    files: &rtk_env::log::Files,
) -> std::io::Result<(u64, std::fs::File)> {
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    if let Some(outside) = crate::outside::held() {
        return outside
            .segment()
            .map_err(|error| std::io::Error::other(error.to_string()));
    }
    rtk_env::log::segment(directory, files)
}

/// Who resolves names and opens connections for a custodian: this process, or the one beside it.
fn names() -> Result<Arc<dyn rtk_net::Dns>> {
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    if let Some(outside) = crate::outside::held() {
        return Ok(Arc::new(outside));
    }
    Ok(Arc::new(rtk_net::SystemDns::new().map_err(|error| {
        Error::refused(error.outcome(), "this host's name resolution settings")
    })?))
}

fn describe(custodian: &Custodian) -> Result<CustodianInfo> {
    Ok(CustodianInfo {
        service_confinement: rtk_ipc::service_confinement(),
        identity: custodian.identity(),
        conformance: custodian.statement().map_err(domain)?,
        apart: None,
        t_cell: custodian.t_cell(),
        cell_cores: custodian.cell_cores(),
        #[cfg(target_os = "linux")]
        volume: crate::service::container::custody_volume(),
        #[cfg(not(target_os = "linux"))]
        volume: None,
        feed_named_by: None,
    })
}

/// The commands a custodian on this host answers, over whichever authenticated channel its
/// client has: the supervisor's private stream, or a system install's control socket.
struct Calls {
    custodian: Custodian,
    /// What the custodian says of itself. Only a key rotation changes it.
    info: std::sync::RwLock<Arc<CustodianInfo>>,
    codes: StagedCodes,
    restores: Restores,
    runtime_directory: PathBuf,
    /// The user the gate runs as, and the one a local creator streams a value as.
    gate_uid: u32,
    creator_uid: u32,
    /// The gate's credential on a creator's listener.
    tokens: TokenRegistry,
    token: ClientToken,
    /// Whether this is a system install's custodian. It leaves a creator's token beside its socket,
    /// because the client cannot write to its directory, and it never replaces its keys: what asks
    /// for that may be an agent of the operator's account, which SC-2 is against (§17.5). For the
    /// same reason it seals a backup only to the key that root gave it (§7.9).
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    installed: Option<administration::Administered>,
    cancellation: CancellationToken,
    failed: Option<mpsc::Sender<Error>>,
}
impl Calls {
    /// Own a creator's or proxy's session until it ends, and report one that failed.
    fn session(&self, session: impl Future<Output = Result<()>> + Send + 'static) {
        let failed = self.failed.clone();
        let context = rtk_env::log::Context::current();
        self.restores.sessions.spawn(async move {
            // What the session does with a secret stays out of the log. How it ended does not.
            if let Err(error) = context.sealed().scope(session).await {
                context.enter(|| {
                    rtk_env::log::note!(
                        Warn,
                        rtk_env::log::Step::Custodian,
                        "a custodian session failed",
                        outcome = error.outcome()
                    )
                });
                // The personal role exits on the first failure. Never block its shutdown
                // waiting for a second receive once it has begun joining these sessions.
                if let Some(failed) = failed {
                    let _ = failed.try_send(error);
                }
            }
        });
    }
    async fn stop(&self) {
        self.cancellation.cancel();
        self.restores.sessions.close();
        self.restores.sessions.wait().await;
    }

    fn info(&self) -> Arc<CustodianInfo> {
        self.info
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// The device the administrator of an installed service admitted, for the person's decisions
    /// this custodian checks itself (§17.5).
    fn admitted(&self) -> Result<Option<rtk_custodian::ingest::ImportDevice>> {
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        if let Some(installed) = &self.installed {
            return crate::service::import_device(installed.service);
        }
        Ok(None)
    }

    async fn answer(&self, bytes: &[u8]) -> Result<Answer> {
        use rtk_env::log::{self, Context, Step};
        let command = decode::<Command>(bytes);
        if matches!(&command, Ok(Command::Gate(_))) {
            return Context::current()
                .sealed()
                .scope(self.answer_inner(command, bytes))
                .await;
        }
        let answer = log::observe(Step::Custodian, None, self.answer_inner(command, bytes)).await?;
        if let Answer::Refused(outcome) = &answer {
            log::note!(
                Refused,
                Step::Custodian,
                "custodian rejected the command",
                outcome
            );
        }
        Ok(answer)
    }

    async fn answer_inner(&self, command: Result<Command>, bytes: &[u8]) -> Result<Answer> {
        Ok(match command {
            Ok(Command::Describe) => {
                let mut info = (*self.info()).clone();
                #[cfg(any(
                    target_os = "linux",
                    target_os = "macos",
                    target_os = "freebsd",
                    windows
                ))]
                if let Some(installed) = &self.installed {
                    if installed.agents_apart() {
                        info.apart = self.custodian.agents_apart().ok();
                    }
                    info.feed_named_by = installed.feed_named_by()?;
                }
                Answer::Description(Box::new(info))
            }
            Ok(Command::Provision {
                principal,
                device,
                key,
                rotations,
                evidence,
            }) => {
                let provisioned = if self.restores.replaceable {
                    self.custodian
                        .provision_device(principal, device, key, &rotations)
                        .await
                } else if let Some(evidence) = evidence.filter(|proof| {
                    proof.named.statement.principal == principal
                        && proof.named.statement.device == device
                        && proof.named.statement.key == key
                }) {
                    self.custodian
                        .provision_named_device(&evidence, &rotations)
                        .await
                } else {
                    return Ok(Answer::Refused(Outcome::PolicyInputStale));
                };
                match provisioned {
                    Ok(()) => Answer::Description(Box::new((*self.info()).clone())),
                    Err(error) => Answer::Refused(error.outcome),
                }
            }
            Ok(Command::OwnBroker(key)) => {
                let installed: Option<()> = None;
                #[cfg(any(
                    target_os = "linux",
                    target_os = "macos",
                    target_os = "freebsd",
                    windows
                ))]
                let installed = installed.or(self
                    .installed
                    .as_ref()
                    .map(|installed| installed.take_own_broker(&self.custodian, key))
                    .transpose()?);
                match installed {
                    Some(()) => Answer::Description(Box::new((*self.info()).clone())),
                    None => Answer::Refused(Outcome::PolicyDenied),
                }
            }
            Ok(Command::NextKey) => match self.custodian.next_key().await {
                Ok(next) => Answer::NextKey(next),
                Err(error) => Answer::Refused(error.outcome),
            },
            Ok(Command::RotateKey(rotation)) => match self.custodian.rotate_key(&rotation).await {
                Ok(_) => {
                    let info = describe(&self.custodian)?;
                    *self
                        .info
                        .write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) =
                        Arc::new(info.clone());
                    Answer::Description(Box::new(info))
                }
                Err(error) => {
                    rtk_env::log::note!(
                        Warn,
                        rtk_env::log::Step::Custodian,
                        "the custodian key was not rotated",
                        outcome = error.outcome
                    );
                    Answer::Refused(error.outcome)
                }
            },
            Ok(Command::Gate(call)) => {
                #[cfg(any(feature = "adapter-cloud", feature = "adapter-aws"))]
                if matches!(&*call, rtk_custodian::protocol::GateCall::Use(asked)
                    if asked.facts.confirmed.is_some()
                        || asked.passport.statement.use_name == rtk_custodian::settle::ISSUE)
                {
                    self.custodian.admit_import_device(self.admitted()?);
                }
                Answer::Gate(Box::new(
                    rtk_custodian::serve::answer_gate(&self.custodian, *call).await,
                ))
            }
            Ok(Command::Activate {
                creator,
                handle,
                confirmation,
                device_key,
                grants,
                evidence,
            }) => {
                let admitted = self.admitted()?;
                Answer::Ingest(Box::new(
                    self.custodian
                        .activate_delivery(
                            &creator,
                            handle,
                            &confirmation,
                            &device_key,
                            &grants,
                            &evidence,
                            admitted.as_ref(),
                        )
                        .await,
                ))
            }
            Ok(Command::DropBoxRecipient { drop_box }) => {
                match self.custodian.drop_box_recipient(&drop_box) {
                    Ok(recipient) => Answer::Recipient(recipient),
                    Err(error) => Answer::Refused(error.outcome),
                }
            }
            Ok(Command::ImportDeposit {
                creator,
                request,
                drop_box,
                depositor,
                ciphertext,
            }) => match self
                .custodian
                .import_deposit(&creator, request, &drop_box, depositor, &ciphertext)
                .await
            {
                Ok(answer) => Answer::Ingest(Box::new(answer)),
                Err(error) => Answer::Refused(error.outcome),
            },
            Ok(Command::Generate {
                approval,
                creator,
                request,
                spec,
            }) => Answer::Ingest(Box::new(
                self.custodian
                    .generate_confirmed(&creator, request, spec, approval.as_ref())
                    .await,
            )),
            Ok(Command::Exchange {
                approval,
                creator,
                request,
                companion,
                target,
                attempt,
                ext_key,
            }) => {
                let staged = match rtk_custodian::PolicyBundle::decode(&request.policy) {
                    Ok(bundle) => self.codes.take(bundle.policy.handle).await,
                    Err(_) => None,
                };
                let mut staged = staged;
                let second = staged.as_mut().and_then(|s| s.second.take());
                let twin = companion.map(|request| {
                    Box::new(rtk_custodian::protocol::TwinExchange {
                        request: *request,
                        code: second.as_ref().map_or("", |s| s.code.as_str()).into(),
                        code_verifier: second
                            .as_ref()
                            .and_then(|s| s.verifier.as_ref())
                            .map(|s| s.as_str().into()),
                    })
                });
                let (code, code_verifier) = staged.map_or_else(
                    || (String::new().into(), None),
                    |staged| {
                        (
                            staged.code.as_str().into(),
                            staged.verifier.map(|verifier| verifier.as_str().into()),
                        )
                    },
                );
                Answer::Ingest(Box::new(
                    self.custodian
                        .exchange_confirmed(
                            &creator,
                            request,
                            rtk_custodian::protocol::ExchangeSpec {
                                token_url: target.token_url,
                                client_id: target.client_id,
                                code,
                                redirect_uri: target.redirect_uri,
                                code_verifier,
                                twin,
                                attempt_id: attempt,
                                ext_key,
                                settlement_url: target.settlement_url,
                            },
                            approval.as_ref(),
                        )
                        .await,
                ))
            }
            Ok(Command::CloseExchange {
                principal,
                ext_key,
                settlement_url,
                client_id,
            }) => match self
                .custodian
                .close_exchange(principal, ext_key, &settlement_url, &client_id)
                .await
            {
                Ok(end) => Answer::ExchangeEnd(end),
                Err(error) => Answer::Refused(error.outcome),
            },
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            Ok(Command::Backup {
                recovery,
                ref rotations,
                ..
            }) if self
                .installed
                .as_ref()
                .is_some_and(|installed| !installed.seals_to(recovery, rotations)) =>
            {
                Answer::Refused(Outcome::CapabilityAbsent)
            }
            Ok(Command::Backup {
                recovery,
                declaration,
                standing,
                ..
            }) => match self
                .custodian
                .backup_custody(recovery, &declaration, &standing)
                .await
            {
                Ok(backup) => Answer::Backup(Box::new(backup)),
                Err(error) => Answer::Refused(error.outcome),
            },
            Ok(Command::IsolatedCell {
                principal,
                key,
                valid_until,
                need_bits,
            }) => Answer::Gate(Box::new(
                self.custodian
                    .register_isolated_execution(principal, key, valid_until, need_bits)
                    .await
                    .map_or_else(
                        |error| GateAnswer::Refused(error.outcome()),
                        |(cell, attestation)| GateAnswer::Cell { cell, attestation },
                    ),
            )),
            Ok(Command::AcceptInCell {
                payload,
                facts,
                cell,
            }) => Answer::Gate(Box::new(
                self.custodian
                    .accept_in_cell(payload, facts, cell)
                    .await
                    .map_or_else(
                        |error| GateAnswer::Refused(error.outcome()),
                        GateAnswer::Accepted,
                    ),
            )),
            _ => {
                // The credential seed is a raw suffix, deliberately outside serialized DTOs.
                let Some((command, seed)) = bytes.split_last_chunk::<32>() else {
                    return Ok(Answer::Refused(Outcome::Malformed));
                };
                self.open_session(decode::<Command>(command), Zeroizing::new(*seed))
                    .await?
            }
        })
    }

    async fn open_session(
        &self,
        command: Result<Command>,
        seed: Zeroizing<[u8; 32]>,
    ) -> Result<Answer> {
        let room = self.restores.sessions.len() < MAX_CREATORS;
        Ok(match command {
            #[cfg(all(target_os = "linux", feature = "notify"))]
            Ok(Command::Veiled(call)) => {
                if !room {
                    return Ok(Answer::Refused(Outcome::Overloaded));
                }
                let (tokens, _) = token_from_entropy(seed)?;
                let mut directory = room::Room::open(&self.runtime_directory, "cell-").await?;
                let socket = directory.path().join("control.sock");
                let listener = directory.listen("control.sock", &[self.gate_uid]).await?;
                let custodian = self.custodian.clone();
                let cancel = self.cancellation.child_token();
                self.session(async move {
                    let work = async {
                        let mut stream = control::accept(&listener, &tokens).await?;
                        let (gate, ready) = oneshot::channel();
                        control::complete(
                            &mut stream,
                            Some(ready),
                            custodian.use_with_gate(*call, gate),
                        )
                        .await
                    };
                    // A disconnect ends only this session. The use task still
                    // owns any admitted call until its scheduled release.
                    tokio::select! {
                        () = cancel.cancelled() => {},
                        // How a veiled use ended can depend on the sealed value: it is not logged.
                        _ = work => {},
                    }
                    drop(directory);
                    Ok(())
                });
                Answer::Creator(socket)
            }
            #[cfg(all(any(unix, windows), feature = "egress-proxy"))]
            Ok(Command::Proxy(request)) if room => {
                let (tokens, _) = token_from_entropy(seed)?;
                let mut directory = room::Room::open(&self.runtime_directory, "proxy-").await?;
                let socket = directory.path().join("control.sock");
                let server = crate::secret_proxy::ProxyServer::new(
                    directory.listen("control.sock", &[self.gate_uid]).await?,
                    tokens,
                    self.custodian.clone(),
                    request,
                );
                let cancel = self.cancellation.child_token();
                self.session(async move {
                    let result = server.run(cancel.cancelled()).await;
                    drop(directory);
                    result
                });
                Answer::Creator(socket)
            }
            Ok(Command::HttpCreator(principal)) if room => {
                let (tokens, token) = token_from_entropy(seed)?;
                let mut directory = room::Room::open(&self.runtime_directory, "creator-").await?;
                let socket = directory.path().join("ingest.sock");
                let cancel = self.cancellation.child_token();
                let users = crate::ingest_http::Users {
                    gate: self.gate_uid,
                    creator: self.creator_uid,
                };
                let server = crate::ingest_http::HttpIngest::new(
                    directory
                        .listen("ingest.sock", &[users.gate, users.creator])
                        .await?,
                    users,
                    tokens,
                    principal,
                    self.custodian.clone(),
                    self.codes.clone(),
                    self.restores.clone(),
                    cancel.clone(),
                );
                #[cfg(any(
                    target_os = "linux",
                    target_os = "macos",
                    target_os = "freebsd",
                    windows
                ))]
                if self.installed.is_some() {
                    service::hand_off(&mut directory, &socket, &token, self.creator_uid).await?;
                }
                self.session(async move {
                    let result = server.run(CREATOR_LEASE).await;
                    cancel.cancel();
                    drop((directory, token));
                    result
                });
                Answer::Creator(socket)
            }
            // This listener serves one user, so a system install's creator uses the HTTP one.
            Ok(Command::Creator(principal)) if room && self.gate_uid == self.creator_uid => {
                let (tokens, token) = token_from_entropy(seed)?;
                let directory = room::Room::open(&self.runtime_directory, "creator-").await?;
                let socket = directory.path().join("ingest.sock");
                let internal_gate = directory.path().join("gate.sock");
                let bindings = CreatorTokens::default();
                bindings.bind(token.id(), principal);
                let (ready, waiter) = oneshot::channel();
                let gate_token = self.token.clone();
                let config = ServeConfig {
                    ingest_socket: socket.clone(),
                    use_socket: internal_gate.clone(),
                    ingest_uid: self.creator_uid,
                    ingest_tokens: tokens.clone(),
                    gate_uid: self.gate_uid,
                    gate_tokens: self.tokens.clone(),
                    creators: bindings,
                };
                let custodian = self.custodian.clone();
                let cancel = self.cancellation.child_token();
                self.session(async move {
                    let server = rtk_custodian::serve::serve(custodian, config, async {
                        tokio::select! {
                            _ = cancel.cancelled() => {},
                            _ = tokio::time::sleep(CREATOR_LEASE) => {},
                        }
                    });
                    tokio::pin!(server);
                    let readiness = async {
                        while rtk_custodian::serve::gate(
                            &internal_gate,
                            &gate_token,
                            &GateCall::Conformance,
                        )
                        .await
                        .is_err()
                        {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                    };
                    tokio::select! {
                        result = &mut server => result.map_err(domain)?,
                        () = readiness => {
                            let _ = ready.send(());
                            server.await.map_err(domain)?;
                        }
                    }
                    drop(directory);
                    Ok(())
                });
                // The listener is ready before its socket is published. No value frame enters
                // this control channel.
                waiter
                    .await
                    .map_err(|_| Error::refused(Outcome::TargetUnavailable, "creator listener"))?;
                Answer::Creator(socket)
            }
            Ok(Command::Creator(_)) if room => Answer::Refused(Outcome::CapabilityAbsent),
            Ok(Command::Creator(_) | Command::HttpCreator(_)) => {
                Answer::Refused(Outcome::Overloaded)
            }
            _ => Answer::Refused(Outcome::Malformed),
        })
    }
}

/// The statement of a custodian whose class rests on the release signers' `record` that the
/// harness proved `construction` with exactly this build (§25 F2): the same document at every
/// start of the same build, so that its digest stays the published one. Without the record it
/// states SC-3.
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows,
    feature = "remote-custodian"
))]
fn recorded(
    record: Result<rtk_sdk::installation::ConformanceRecord>,
    class: CustodianClass,
    construction: &str,
    build_digest: [u8; 32],
) -> ConformanceInput {
    if let Err(error) = &record {
        rtk_env::log::note!(
            Warn,
            rtk_env::log::Step::Custodian,
            "this custodian states SC-3",
            outcome = error.outcome()
        );
    }
    let proved = record.is_ok();
    ConformanceInput {
        issued_at: record
            .map(|record| record.conformance.issued_at)
            .unwrap_or_default(),
        facts: Conformance {
            claimed: if proved { class } else { CustodianClass::Sc3 },
            signed_build_statement: proved,
            // The statement is of the class once it is published. Until the client reports that it
            // is, the custodian withholds the class (`establish_conformance`).
            kt_digest_bound: true,
            every_construction_listed: true,
            reproducible_harness_pass: proved,
            pinned_vendor_attestation: false,
            key_build_binding: false,
            attested_until: None,
        },
        build_digest,
        constructions: vec![if proved { construction } else { "none" }.into()],
    }
}

/// When this build's statement was first made here: KT carries its digest, so a restart of the
/// same build states the same thing.
fn stated_at(state: &Path, build: [u8; 32]) -> Timestamp {
    let path = state.join("custodian").join("conformance-stated.rce");
    let held = std::fs::read(&path)
        .ok()
        .and_then(|bytes| rtk_codec::from_slice::<([u8; 32], Timestamp)>(&bytes).ok());
    if let Some((stated, at)) = held
        && stated == build
    {
        return at;
    }
    let now = SystemClock.now();
    let kept = rtk_codec::to_vec(&(build, now))
        .map_err(domain)
        .and_then(|bytes| Ok(std::fs::write(&path, bytes)?));
    if let Err(error) = kept {
        rtk_env::log::note!(
            Warn,
            rtk_env::log::Step::Custodian,
            "this custodian's statement changes at its next start",
            outcome = error.outcome()
        );
    }
    now
}

/// What a user install's custodian states: it runs as the agents' own user (§17.5).
pub(crate) fn user_install(issued_at: Timestamp, build_digest: [u8; 32]) -> ConformanceInput {
    ConformanceInput {
        issued_at,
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
    }
}

/// The managed custodian body, invoked only after synchronous role bootstrap in `main`.
pub async fn run(mut context: RoleContext) -> Result<()> {
    let state = context
        .state_directory
        .clone()
        .ok_or_else(|| Error::malformed("custodian state directory"))?;
    let Opened {
        custodian,
        info,
        restores,
    } = open_role(
        &state,
        None,
        None,
        |build| {
            #[cfg(target_os = "linux")]
            match confined::record(&state, build) {
                Ok(record) => {
                    return recorded(
                        Ok(record),
                        CustodianClass::Sc2,
                        rtk_custodian::CONFINEMENT,
                        build,
                    );
                }
                Err(error) => {
                    rtk_env::log::note!(
                        Info,
                        rtk_env::log::Step::Custodian,
                        "this custodian states SC-3",
                        outcome = error.outcome()
                    );
                }
            }
            user_install(stated_at(&state, build), build)
        },
        context.cancellation.clone(),
    )
    .await?;
    if context.bridge {
        custodian.serve_bridge();
    }
    match crate::endpoint::load_remote_provision(&state)? {
        Some(provision) => {
            let state = state.clone();
            crate::partners::pin_at_start(
                &custodian,
                &provision,
                move || crate::partners::installed(&state),
                context.cancellation.clone(),
            )
            .await?;
        }
        None => custodian
            .pin_feed(rtk_sdk::local_broker::key(&state.join("broker")).map_err(domain)?)
            .map_err(domain)?,
    }
    let (failed, mut failures) = mpsc::channel(1);
    let calls = Calls {
        custodian: custodian.clone(),
        info: std::sync::RwLock::new(Arc::new(info)),
        codes: StagedCodes::default(),
        restores,
        runtime_directory: context.runtime_directory.clone(),
        gate_uid: context.supervisor_uid,
        creator_uid: context.supervisor_uid,
        tokens: context.tokens.clone(),
        token: context.token.clone(),
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        installed: None,
        cancellation: context.cancellation.clone(),
        failed: Some(failed),
    };
    context.ready_with(Some(custodian.clone()))?;
    let result = {
        let platforms =
            futures::future::try_join_all(context.platforms.into_iter().enumerate().map(
                |(index, mut stream)| {
                    let custodian = custodian.clone();
                    async move {
                        loop {
                            let (diagnostics, frame) = stream.recv_call().await?;
                            let request: GateCall = decode(&frame)?;
                            let answer = match request {
                                GateCall::Use(call)
                                    if index < crate::supervisor::PLATFORM_LIMIT =>
                                {
                                    GateAnswer::Use(
                                        diagnostics
                                            .sealed()
                                            .scope(custodian.use_secret(*call))
                                            .await,
                                    )
                                }
                                end if index == crate::supervisor::PLATFORM_LIMIT
                                    && lifecycle_call(&end) =>
                                {
                                    Box::pin(rtk_custodian::serve::answer_gate(&custodian, end))
                                        .await
                                }
                                _ => return Err::<(), _>(Error::malformed("custody stream")),
                            };
                            stream.send(&encode(&answer)?).await?;
                        }
                    }
                },
            ));
        let work = async {
            loop {
                let bytes = tokio::select! {
                    _ = context.cancellation.cancelled() => break,
                    Some(error) = failures.recv() => return Err(error),
                    bytes = context.channel.recv_call() => bytes?,
                };
                let (diagnostics, bytes) = bytes;
                let answer = diagnostics.scope(calls.answer(&bytes)).await?;
                context.channel.send(&encode(&answer)?).await?;
            }
            Ok::<_, Error>(())
        };
        tokio::pin!(work);
        // AF5 (§7.11): the custodian lists enumerable issuer authority for as long as it runs.
        let monitor = custodian.run_authority_monitor(context.cancellation.cancelled());
        tokio::pin!(monitor);
        tokio::select! {
            // Each branch owns its streams until incarnation shutdown. As on
            // monitor loss, an interrupted attempt is recovered from custody.
            result = &mut work => result,
            result = platforms => result.map(drop),
            () = &mut monitor => Ok(()),
        }
    };
    calls.stop().await;
    result
}
