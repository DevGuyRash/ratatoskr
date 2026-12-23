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
use rtk_types::{CustodianClass, HasOutcome, Outcome, PrincipalId, SecretHandleId};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{sync::oneshot, task::JoinSet};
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
    /// The issuer's token endpoint.
    pub token_url: String,
    /// The OAuth client identifier.
    pub client_id: String,
    /// The redirect URI the code was issued for.
    pub redirect_uri: String,
}

/// Authorization codes uploaded for `exchange` creations (§7.11 "exchange", §10.6), held in the
/// custodian child until the activation that journals the exchange redeems them. Each is taken
/// once, the set is bounded in size and age, and nothing of it is persisted.
#[derive(Clone, Default)]
pub(crate) struct StagedCodes(Arc<tokio::sync::Mutex<BTreeMap<SecretHandleId, StagedCode>>>);
struct StagedCode {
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
            return IngestAnswer::Refused(Outcome::Malformed);
        }
        let mut codes = self.0.lock().await;
        codes.retain(|_, staged| staged.staged.elapsed() < CODE_LIFETIME);
        let handle = bundle.policy.handle;
        if codes.len() >= MAX_STAGED_CODES && !codes.contains_key(&handle) {
            return IngestAnswer::Refused(Outcome::Overloaded);
        }
        codes.insert(
            handle,
            StagedCode {
                code: Zeroizing::new(code.to_owned()),
                verifier: verifier.map(|verifier| Zeroizing::new(verifier.to_owned())),
                staged: tokio::time::Instant::now(),
            },
        );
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

/// Where a custody backup opened with its recovery key waits for the custodian's next start.
const RESTORE_FILE: &str = "restore.rce";
/// Written once the original store is wholly set aside for a restore.
const RESTORE_STARTED: &str = "restore.started";
/// The custodian's SQLite store files.
const STORE_FILES: [&str; 3] = ["custodian.db", "custodian.db-wal", "custodian.db-shm"];

/// The custody backup staged for a restore (§7.9, §7.11 "Backups"), held in the custodian child
/// until the CLI streams the recovery key for it; a newer one replaces it. Opening it writes it,
/// sealed under the restored identity's own keys, where the custodian adopts it on its next
/// start, and then restarts the custodian.
#[derive(Clone)]
pub(crate) struct Restores {
    staged: Arc<tokio::sync::Mutex<Option<(rtk_types::RequestId, rtk_proto::CustodyBackup)>>>,
    directory: PathBuf,
    keys: Arc<FileKeyStore>,
    restart: tokio_util::sync::CancellationToken,
}
impl Restores {
    /// Hold `backup` for a restore, in place of any staged before.
    pub(crate) async fn stage(
        &self,
        backup: rtk_proto::CustodyBackup,
    ) -> std::result::Result<rtk_types::RequestId, Outcome> {
        let mut id = [0; 16];
        rand_core::OsRng
            .try_fill_bytes(&mut id)
            .map_err(|_| Outcome::Failed)?;
        let id = rtk_types::RequestId::from_bytes(id);
        *self.staged.lock().await = Some((id, backup));
        Ok(id)
    }
    /// Open the backup staged as `id` with the recovery seed, keep it for the next start, and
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
        let Ok(seed) = <[u8; 32]>::try_from(seed.as_slice()) else {
            return IngestAnswer::Refused(Outcome::Malformed);
        };
        let seed = Zeroizing::new(seed);
        let restored = match rtk_custodian::backup::RestoredCustody::open(
            &backup,
            &seed,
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
            let mut file = tempfile::NamedTempFile::new_in(&self.directory)?;
            std::io::Write::write_all(&mut file, &bytes)?;
            file.as_file().sync_all()?;
            file.persist(self.directory.join(RESTORE_FILE))
                .map_err(|error| Error::Io(error.error))?;
            std::fs::File::open(&self.directory)?.sync_all()?;
            Ok(())
        })();
        if let Err(error) = written {
            custodian.resume_without_restore().await;
            return IngestAnswer::Refused(error.outcome());
        }
        // The answer goes out before the custodian restarts and adopts the restored identity.
        let restart = self.restart.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            restart.cancel();
        });
        IngestAnswer::Restored {
            custodian: restored.custodian(),
        }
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
        match store {
            StoreConfig::Sqlite(_) => Self::Files(directory),
            #[cfg(feature = "postgres")]
            StoreConfig::Postgres(pool) => Self::Tables(pool.clone()),
        }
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
        rtk_codec::from_slice(&bytes).map_err(|_| Error::malformed("restored custody backup"))?;
    replaced.set_aside().await?;
    match Custodian::open_restored(config, &restored).await {
        Ok(custodian) => {
            replaced.discard_aside().await?;
            remove_if_present(&pending)?;
            rtk_crypto::private_fs::sync_directory(directory)?;
            Ok(custodian)
        }
        Err(error) => {
            tracing::warn!(outcome = %error.outcome, "custody backup not restored; the custodian keeps its store");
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
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NetworkProvision {
    pub ca: Vec<u8>,
    pub destinations: Vec<PinnedDestination>,
    pub postgres: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PinnedDestination {
    pub origin: String,
    pub addresses: Vec<std::net::IpAddr>,
    pub spki: [u8; 32],
}
pub(crate) fn network_provision(state: &Path) -> Result<Option<NetworkProvision>> {
    match std::fs::read(state.join("custodian-network.rce")) {
        Ok(bytes) => rtk_codec::from_slice_with_limits(
            &bytes,
            rtk_codec::Limits {
                max_size: 64 * 1024,
                max_depth: 16,
                max_seq_len: 65536,
            },
        )
        .map(Some)
        .map_err(|_| Error::malformed("custodian network provision")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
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
        grants: Vec<rtk_proto::Signed<rtk_secrets::policy::ControllerGrant>>,
    },
    Generate {
        creator: rtk_custodian::protocol::CreatorContext,
        request: rtk_proto::IngestRequest,
        spec: rtk_custodian::protocol::GenerateSpec,
    },
    Exchange {
        creator: rtk_custodian::protocol::CreatorContext,
        request: rtk_proto::IngestRequest,
        target: ExchangeTarget,
        attempt: rtk_types::AttemptId,
        ext_key: rtk_proto::ExtKey,
    },
    #[cfg(target_os = "linux")]
    IsolatedCell {
        principal: PrincipalId,
        key: rtk_crypto::VerifyingKey,
        valid_until: rtk_types::Timestamp,
    },
    #[cfg(target_os = "linux")]
    AcceptInCell {
        payload: rtk_proto::SecretPayload,
        facts: rtk_custodian::protocol::AcceptFacts,
        cell: rtk_secrets::CellId,
    },
    #[cfg(all(target_os = "linux", feature = "egress-proxy"))]
    Proxy(crate::secret_proxy::ProxyRequest),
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
    /// An opt-in custody backup sealed to this recovery key (§7.9, §7.11 "Backups").
    Backup {
        recovery: rtk_crypto::X25519Public,
        declaration: String,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CustodianInfo {
    pub identity: CustodianIdentity,
    pub conformance: rtk_proto::Signed<rtk_custodian::ConformanceStatement>,
    /// Whether veiled uses can run in this custodian's T-CELL (§7.11).
    pub t_cell: rtk_custodian::TCellStatus,
    /// The cores its L cells run on, which no E cell may run on (§7.11 T-CELL).
    pub cell_cores: Vec<usize>,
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
            Vec<(SecretHandleId, rtk_types::SpaceId)>,
        )>,
    ),
    Gate(Box<GateAnswer>),
    Creator(PathBuf),
    Ingest(Box<rtk_custodian::protocol::IngestAnswer>),
    Refused(Outcome),
    /// A secret drop box's age recipient.
    Recipient(String),
}
pub(crate) fn domain(error: impl HasOutcome) -> Error {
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

/// Non-value-bearing gate handle: the `rtkd custodian` child, or a remote custodian's use API.
/// Liveness of the child is checked by the supervisor on every call and a lost response is never
/// retried. Creator credentials have no Debug/Serialize implementation.
#[derive(Clone)]
pub enum CustodianPeer {
    /// The custodian child this daemon supervises.
    Local(RoleHandle),
    /// A remote custodian (§17.5 "Any platform, remote custodian": SC-1), reached only through
    /// its mutually authenticated use API.
    #[cfg(feature = "remote-custodian")]
    Remote(Arc<RemoteCustodian>),
}
impl CustodianPeer {
    /// Whether this custodian ingests from a local creator: only one on this host does
    /// (§17.5: a remote custodian's ingest stays on its own host).
    pub fn ingests_locally(&self) -> Result<()> {
        self.local().map(|_| ())
    }
    /// The supervised child, for what only a custodian on this host can do: ingest from a local
    /// creator, confined cells and the egress proxy. A remote custodian takes gate calls only.
    fn local(&self) -> Result<&RoleHandle> {
        match self {
            Self::Local(handle) => Ok(handle),
            #[cfg(feature = "remote-custodian")]
            Self::Remote(_) => Err(Error::refused(
                Outcome::CapabilityAbsent,
                "a remote custodian takes gate calls only; its ingest and cells stay on its own host",
            )),
        }
    }
    pub async fn activate(
        &self,
        creator: rtk_custodian::protocol::CreatorContext,
        handle: rtk_types::SecretHandleId,
        confirmation: rtk_proto::Signed<rtk_proto::CeremonyConfirmation>,
        device_key: rtk_crypto::VerifyingKey,
        grants: Vec<rtk_proto::Signed<rtk_secrets::policy::ControllerGrant>>,
    ) -> Result<rtk_custodian::protocol::IngestAnswer> {
        match decode(
            &self
                .local()?
                .call(encode(&Command::Activate {
                    creator,
                    handle,
                    confirmation,
                    device_key,
                    grants,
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
        request: rtk_proto::IngestRequest,
        target: ExchangeTarget,
        attempt: rtk_types::AttemptId,
        ext_key: rtk_proto::ExtKey,
    ) -> Result<rtk_custodian::protocol::IngestAnswer> {
        match decode(
            &self
                .local()?
                .call(encode(&Command::Exchange {
                    creator,
                    request,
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
    /// The age recipient of one secret drop box, whose identity only the custodian holds.
    pub async fn drop_box_recipient(&self, drop_box: [u8; 32]) -> Result<String> {
        match decode(
            &self
                .local()?
                .call(encode(&Command::DropBoxRecipient { drop_box })?)
                .await?,
        )? {
            Answer::Recipient(recipient) => Ok(recipient),
            Answer::Refused(outcome) => Err(Error::refused(outcome, "custodian drop box")),
            _ => Err(Error::malformed("custodian drop box reply")),
        }
    }
    /// Import one deposit of a secret drop box (§13.5): the custodian opens it and holds it
    /// pending the creator's activation.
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
                .local()?
                .call(encode(&Command::ImportDeposit {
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
    ) -> Result<rtk_custodian::protocol::IngestAnswer> {
        match decode(
            &self
                .local()?
                .call(encode(&Command::Generate {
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
    #[cfg(target_os = "linux")]
    pub async fn isolated_cell(
        &self,
        child: &mut crate::sandbox::SandboxChild,
        principal: PrincipalId,
        key: rtk_crypto::VerifyingKey,
        valid_until: rtk_types::Timestamp,
    ) -> Result<(rtk_secrets::CellId, Vec<u8>)> {
        child.evidence()?;
        match decode(
            &self
                .local()?
                .call(encode(&Command::IsolatedCell {
                    principal,
                    key,
                    valid_until,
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
    #[cfg(target_os = "linux")]
    pub async fn accept_in_cell(
        &self,
        payload: rtk_proto::SecretPayload,
        facts: rtk_custodian::protocol::AcceptFacts,
        cell: rtk_secrets::CellId,
    ) -> Result<rtk_types::SecretHandle> {
        match decode(
            &self
                .local()?
                .call(encode(&Command::AcceptInCell {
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
        let mut seed = Zeroizing::new([0; 32]);
        rand_core::OsRng
            .try_fill_bytes(&mut *seed)
            .map_err(|_| Error::refused(Outcome::Failed, "proxy entropy"))?;
        let (_, token) = token_from_entropy(seed.clone())?;
        // The frame ends with the raw seed, so it is zeroized wherever it is dropped.
        let mut bytes = Zeroizing::new(encode(&Command::Proxy(request))?);
        bytes.extend_from_slice(&*seed);
        match decode(&self.local()?.call(std::mem::take(&mut *bytes)).await?)? {
            Answer::Creator(socket) => {
                crate::secret_proxy::ProxyConnection::connect(&socket, token, listener, output)
                    .await
            }
            Answer::Refused(outcome) => Err(Error::refused(outcome, "custodian proxy")),
            _ => Err(Error::malformed("custodian proxy reply")),
        }
    }
    /// The custodian's opt-in backup of its keys and held secrets, sealed to `recovery`, with
    /// the secrets in it and their spaces (§7.9, §7.11 "Backups").
    pub async fn backup(
        &self,
        recovery: rtk_crypto::X25519Public,
        declaration: String,
    ) -> Result<(
        rtk_proto::CustodyBackup,
        Vec<(SecretHandleId, rtk_types::SpaceId)>,
    )> {
        match decode(
            &self
                .local()?
                .call(encode(&Command::Backup {
                    recovery,
                    declaration,
                })?)
                .await?,
        )? {
            Answer::Backup(backup) => Ok(*backup),
            Answer::Refused(outcome) => Err(Error::refused(outcome, "custody backup")),
            _ => Err(Error::malformed("custody backup reply")),
        }
    }
    pub async fn describe(&self) -> Result<CustodianInfo> {
        #[cfg(feature = "remote-custodian")]
        if let Self::Remote(remote) = self {
            return remote.describe().await;
        }
        match decode(&self.local()?.call(encode(&Command::Describe)?).await?)? {
            Answer::Description(info) => Ok(*info),
            Answer::Refused(outcome) => Err(Error::refused(outcome, "custodian description")),
            _ => Err(Error::malformed("custodian description reply")),
        }
    }
    pub async fn gate(&self, request: GateCall) -> Result<GateAnswer> {
        #[cfg(feature = "remote-custodian")]
        if let Self::Remote(remote) = self {
            return remote.client.call(&request).await.map_err(domain);
        }
        match decode(
            &self
                .local()?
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
        // The frame ends with the raw seed, so it is zeroized wherever it is dropped.
        let mut bytes = Zeroizing::new(encode(&if http {
            Command::HttpCreator(principal)
        } else {
            Command::Creator(principal)
        })?);
        bytes.extend_from_slice(&*seed);
        match decode(&self.local()?.call(std::mem::take(&mut *bytes)).await?)? {
            Answer::Creator(socket) => Ok(CreatorConnection { socket, token }),
            Answer::Refused(outcome) => Err(Error::refused(outcome, "creator lease")),
            _ => Err(Error::malformed("creator lease reply")),
        }
    }
}
/// A remote custodian selected by configuration (§17.5 "Any platform, remote custodian"): the
/// existing use API over mutually authenticated TLS 1.3 with pinned SPKIs. Every call is preceded
/// by the custodian's signed conformance statement, verified against the configured identity and
/// required to have earned SC-1; ingest and cells stay on the custodian's own host.
#[cfg(feature = "remote-custodian")]
pub struct RemoteCustodian {
    client: rtk_custodian::remote::RemoteClient,
    identity: CustodianIdentity,
}
#[cfg(feature = "remote-custodian")]
impl RemoteCustodian {
    /// Connect as `config` names and verify the custodian's SC-1 statement before any use.
    pub async fn connect(config: &crate::config::RemoteCustodian) -> Result<Self> {
        let read = |path: &Path| std::fs::read(path).map_err(Error::from);
        let target = rtk_net::Destination::parse(&config.endpoint).map_err(domain)?;
        let origin = rtk_net::Origin::parse(&config.endpoint).map_err(domain)?;
        let mut policy = rtk_net::NetworkPolicy::default();
        policy
            .allowed_ports
            .insert((target.protocol(), target.port()));
        policy.allowed_origins.insert(origin.clone());
        policy
            .internal_destinations
            .push(rtk_net::InternalDestination {
                origin,
                addresses: config.addresses.iter().copied().collect(),
            });
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let network = rtk_custodian::NetworkConfig {
            policy,
            dns: Arc::new(rtk_net::SystemDns::new().map_err(domain)?),
            roots: rtk_net::tls::TrustRoots::Private(vec![read(&config.ca)?.into()]),
            clock,
        };
        let identity = rtk_net::tls::TlsIdentity::from_pkcs8(
            vec![read(&config.client_certificate)?.into()],
            Zeroizing::new(read(&config.client_key)?),
        )
        .map_err(domain)?;
        let pin = |hex: &str| -> Result<rtk_net::tls::SpkiPin> {
            let bytes: [u8; 32] = data_encoding::HEXLOWER_PERMISSIVE
                .decode(hex.as_bytes())
                .ok()
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or_else(|| Error::malformed("remote custodian SPKI pin"))?;
            Ok(rtk_net::tls::SpkiPin(bytes))
        };
        let (active, backups) = config
            .spki
            .split_first()
            .ok_or_else(|| Error::malformed("remote custodian SPKI pins"))?;
        let pins = rtk_net::tls::SpkiPins::new(
            pin(active)?,
            backups.iter().map(|hex| pin(hex)).collect::<Result<_>>()?,
        )
        .map_err(domain)?;
        let expected = config.identity()?;
        let client = rtk_custodian::remote::RemoteClient::new(
            network,
            &config.endpoint,
            &identity,
            pins,
            expected.clone(),
        )
        .map_err(domain)?;
        let remote = Self {
            client,
            identity: expected,
        };
        remote.describe().await?;
        Ok(remote)
    }
    /// The custodian's identity and its verified SC-1 statement. Veiled cells run beside a
    /// custodian on the agent's host; this daemon has none.
    async fn describe(&self) -> Result<CustodianInfo> {
        let conformance = self.client.conformance().await.map_err(domain)?;
        Ok(CustodianInfo {
            identity: self.identity.clone(),
            conformance,
            t_cell: rtk_custodian::TCellStatus::Unavailable {
                reason: "T-CELL unavailable: veiled cells run beside a custodian on this host, and this daemon's custodian is remote".to_owned(),
            },
            cell_cores: Vec::new(),
        })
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

/// T-CELL where this host constructs it (§7.11): the cell init ships beside `rtkd` under its
/// own release-signed distribution artifact, which is checked against the configured release
/// signers before the init is used, and the operator provisions veiled programs under
/// `custodian/veiled`, one directory per SHA-256.
fn cells(directory: &Path) -> CellBackend {
    #[cfg(all(feature = "cell-hypervisor", target_os = "linux"))]
    if let Ok(executable) = std::env::current_exe() {
        return match signed_cell_init(directory) {
            Ok(digest) => CellBackend::hypervisor_signed(
                &executable.with_file_name(crate::ops::daemon::CELL_INIT),
                &directory.join("veiled"),
                digest,
            ),
            Err(error) => {
                tracing::warn!(outcome = %error.outcome(), "T-CELL unavailable: the cell init has no valid signed distribution artifact");
                CellBackend::Unconstructed(format!(
                    "the cell init has no valid signed distribution artifact ({}: {})",
                    crate::ops::daemon::CELL_INIT_DISTRIBUTION,
                    error.outcome()
                ))
            }
        };
    }
    let _ = directory;
    CellBackend::Unavailable
}

/// The digest the cell init's signed distribution artifact names, verified against the release
/// signers this daemon's configuration trusts.
#[cfg(all(feature = "cell-hypervisor", target_os = "linux"))]
fn signed_cell_init(custodian: &Path) -> Result<[u8; 32]> {
    use rtk_env::Clock;
    let state = custodian
        .parent()
        .ok_or_else(|| Error::malformed("custodian state directory"))?;
    let artifact: rtk_proto::Signed<rtk_sdk::installation::DistributionArtifact> =
        rtk_codec::from_slice(&std::fs::read(
            state.join(crate::ops::daemon::CELL_INIT_DISTRIBUTION),
        )?)
        .map_err(|_| Error::refused(Outcome::SignatureInvalid, "cell init distribution"))?;
    let config = crate::config::DaemonConfig::from_toml(&std::fs::read_to_string(
        state.join("daemon.toml"),
    )?)?;
    let digest = artifact.statement.sha256;
    rtk_sdk::installation::DistributionArtifact::check(
        &artifact,
        crate::ops::daemon::CELL_INIT,
        digest,
        rtk_env::SystemClock.now(),
        config.release_signers(),
    )
    .map_err(domain)?;
    Ok(digest)
}

/// The managed custodian body, invoked only after synchronous role bootstrap in `main`.
pub async fn run(mut context: RoleContext) -> Result<()> {
    let state = context
        .state_directory
        .as_ref()
        .ok_or_else(|| Error::malformed("custodian state directory"))?;
    let provision = network_provision(state)?;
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
    let mut network_policy = rtk_net::NetworkPolicy::default();
    let roots = match &provision {
        Some(provision) => {
            if provision.destinations.is_empty() || provision.destinations.len() > 32 {
                return Err(Error::malformed("custodian destination bounds"));
            }
            for destination in &provision.destinations {
                let origin = rtk_net::Origin::parse(&destination.origin).map_err(domain)?;
                let target = rtk_net::Destination::parse(&destination.origin).map_err(domain)?;
                network_policy
                    .allowed_ports
                    .insert((target.protocol(), target.port()));
                network_policy.allowed_origins.insert(origin.clone());
                network_policy
                    .internal_destinations
                    .push(rtk_net::InternalDestination {
                        origin,
                        addresses: destination.addresses.iter().copied().collect(),
                    });
            }
            rtk_net::tls::TrustRoots::Private(vec![provision.ca.clone().into()])
        }
        None => rtk_net::tls::TrustRoots::Public,
    };
    let store = match provision
        .as_ref()
        .and_then(|provision| provision.postgres.as_ref())
    {
        None => StoreConfig::Sqlite(directory.join("custodian.db")),
        Some(dsn) => {
            #[cfg(feature = "postgres")]
            {
                let config: tokio_postgres::Config = dsn
                    .parse()
                    .map_err(|_| Error::malformed("custodian PostgreSQL configuration"))?;
                if config.get_password().is_some() {
                    return Err(Error::denied(
                        "custodian configuration cannot hold a password",
                    ));
                }
                let manager = deadpool_postgres::Manager::new(config, tokio_postgres::NoTls);
                StoreConfig::Postgres(
                    deadpool_postgres::Pool::builder(manager)
                        .max_size(8)
                        .build()
                        .map_err(|_| Error::malformed("custodian PostgreSQL pool"))?,
                )
            }
            #[cfg(not(feature = "postgres"))]
            {
                let _ = dsn;
                return Err(Error::absent("PostgreSQL custodian store is not built"));
            }
        }
    };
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
    let custodian = open_custodian(
        CustodianConfig {
            deployment_keys: None,
            verifier: None,
            store,
            key_store: keys.clone(),
            clock: clock.clone(),
            network: Some(rtk_custodian::NetworkConfig {
                policy: network_policy,
                dns: Arc::new(rtk_net::SystemDns::new().map_err(domain)?),
                roots,
                clock,
            }),
            compute,
            conformance,
            cells: cells(&directory),
            rng: Box::new(rand_core::OsRng),
            gate_minted_lifetime: CustodianConfig::DEFAULT_GATE_MINTED_LIFETIME,
            reviewed_adapters: Default::default(),
        },
        &directory,
    )
    .await?;
    let restores = Restores {
        staged: Default::default(),
        directory: directory.clone(),
        keys,
        restart: context.cancellation.clone(),
    };
    let info = CustodianInfo {
        identity: custodian.identity(),
        conformance: custodian.statement().map_err(domain)?,
        t_cell: custodian.t_cell(),
        cell_cores: custodian.cell_cores(),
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
    let codes = StagedCodes::default();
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
                    Ok(Command::Activate {
                        creator,
                        handle,
                        confirmation,
                        device_key,
                        grants,
                    }) => Answer::Ingest(Box::new(
                        custodian
                            .activate(&creator, handle, &confirmation, &device_key, &grants)
                            .await,
                    )),
                    Ok(Command::DropBoxRecipient { drop_box }) => {
                        match custodian.drop_box_recipient(&drop_box) {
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
                    }) => Answer::Ingest(Box::new(
                        custodian
                            .import_deposit(&creator, request, &drop_box, depositor, &ciphertext)
                            .await,
                    )),
                    Ok(Command::Generate {
                        creator,
                        request,
                        spec,
                    }) => {
                        Answer::Ingest(Box::new(custodian.generate(&creator, request, spec).await))
                    }
                    Ok(Command::Exchange {
                        creator,
                        request,
                        target,
                        attempt,
                        ext_key,
                    }) => {
                        let staged = match rtk_custodian::PolicyBundle::decode(&request.policy) {
                            Ok(bundle) => codes.take(bundle.policy.handle).await,
                            Err(_) => None,
                        };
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
                            custodian
                                .exchange(
                                    &creator,
                                    request,
                                    rtk_custodian::protocol::ExchangeSpec {
                                        token_url: target.token_url,
                                        client_id: target.client_id,
                                        code,
                                        redirect_uri: target.redirect_uri,
                                        code_verifier,
                                        twin: None,
                                        attempt_id: attempt,
                                        ext_key,
                                    },
                                )
                                .await,
                        ))
                    }
                    Ok(Command::Backup {
                        recovery,
                        declaration,
                    }) => match custodian.backup_custody(recovery, &declaration).await {
                        Ok(backup) => Answer::Backup(Box::new(backup)),
                        Err(error) => Answer::Refused(error.outcome),
                    },
                    #[cfg(target_os = "linux")]
                    Ok(Command::IsolatedCell {
                        principal,
                        key,
                        valid_until,
                    }) => Answer::Gate(Box::new(
                        custodian
                            .register_isolated_execution(principal, key, valid_until, 0)
                            .await
                            .map_or_else(
                                |error| GateAnswer::Refused(error.outcome()),
                                |(cell, attestation)| GateAnswer::Cell { cell, attestation },
                            ),
                    )),
                    #[cfg(target_os = "linux")]
                    Ok(Command::AcceptInCell {
                        payload,
                        facts,
                        cell,
                    }) => Answer::Gate(Box::new(
                        custodian
                            .accept_in_cell(payload, facts, cell)
                            .await
                            .map_or_else(
                                |error| GateAnswer::Refused(error.outcome()),
                                GateAnswer::Accepted,
                            ),
                    )),
                    _ => {
                        // The credential seed is a raw suffix, deliberately outside serialized DTOs.
                        let split = bytes.len().saturating_sub(32);
                        let command = decode::<Command>(&bytes[..split]);
                        let http = matches!(&command, Ok(Command::HttpCreator(_)));
                        match command {
                            #[cfg(all(target_os = "linux", feature = "egress-proxy"))]
                            Ok(Command::Proxy(request))
                                if bytes.len() >= 32 && creators.len() < MAX_CREATORS =>
                            {
                                let mut seed = Zeroizing::new([0; 32]);
                                seed.copy_from_slice(&bytes[split..]);
                                let (tokens, _) = token_from_entropy(seed)?;
                                let directory = tempfile::Builder::new()
                                    .prefix("proxy-")
                                    .tempdir_in(&context.runtime_directory)?;
                                let socket = directory.path().join("control.sock");
                                let server = crate::secret_proxy::ProxyServer::bind(
                                    &socket,
                                    context.supervisor_uid,
                                    tokens,
                                    custodian.clone(),
                                    request,
                                )
                                .await?;
                                let cancel = context.cancellation.child_token();
                                creators.spawn(async move {
                                    let result = server.run(cancel.cancelled()).await;
                                    drop(directory);
                                    result
                                });
                                Answer::Creator(socket)
                            }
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
                                        codes.clone(),
                                        restores.clone(),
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
        // AF5 (§7.11): the custodian lists enumerable issuer authority for as long as it runs.
        let monitor = custodian.run_authority_monitor(context.cancellation.cancelled());
        tokio::pin!(monitor);
        tokio::select! {
            result = &mut work => result,
            result = &mut serve => result.map_err(domain),
            () = &mut monitor => Ok(()),
        }
    };
    context.cancellation.cancel();
    while creators.join_next().await.is_some() {}
    result
}
