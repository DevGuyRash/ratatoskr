//! Building a broker from its configuration: the binary's path. The concrete store types are
//! chosen here, at startup; everything else is generic over the store traits.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

use rtk_env::{Clock, SystemClock};
use rtk_kt::OperatorStatement;
use rtk_net::tls::TlsIdentity;
use rtk_proto::BrokerId;
use rtk_store::{
    JournalApplier, JournalStore, PrimaryStore, SpacePlacement, SqliteJournalStore,
    SqlitePrimaryStore, SqliteShardRouter,
};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use zeroize::Zeroizing;

use crate::broker::BrokerBuilder;
use crate::config::{
    BrokerConfig, JournalTarget, JournalTargets, LeaseConfig, OperatorConfig, StoreConfig,
};
use crate::error::{BrokerError, BrokerResult};
use crate::journal::{RestoreReport, ServingMode};
use crate::keys::BrokerKeys;
use crate::lease::Leases;
use crate::place;
use crate::push::{FCM_ENDPOINT, Fcm, ProviderPush};
use crate::wire::{TrustAnchor, decode};

/// The KT checkpoint signer's key name.
pub const KT_KEY_NAME: &str = "rtk.broker.kt";
/// The KT log's origin, which endpoints pin.
pub const KT_ORIGIN: &str = "rtk.broker/kt/1";

type Stop = Box<dyn FnOnce() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send>;

/// A broker started from its configuration.
pub struct Launched {
    /// The address it listens on.
    pub local_addr: SocketAddr,
    /// Its broker ID.
    pub broker_id: BrokerId,
    /// What its startup repair and restore check found.
    pub report: RestoreReport,
    /// What shows that its state was a copy when it started, if anything did (§19).
    pub copied: Option<place::Copied>,
    stop: Stop,
    /// Released once everything stopped.
    held: Option<place::Held>,
    personal: Option<place::Personal>,
}

impl Launched {
    /// The serving mode it started in.
    pub fn mode(&self) -> ServingMode {
        self.report.mode
    }

    /// Stop it and wait for every task to end.
    pub async fn shutdown(self) {
        (self.stop)().await;
        drop(self.held);
    }
}

/// The signed operator statement's content from the configuration (§3.8): retention per
/// metadata category, storage encryption, backup retention *B*, roles, legal-demand policy and
/// transparency-report cadence.
pub fn operator_statement(config: &OperatorConfig) -> OperatorStatement {
    OperatorStatement {
        operator: config.operator.clone(),
        jurisdiction: config.jurisdiction.clone(),
        independence: config.independence.clone(),
        client_ip_retention: config.client_ip_retention.clone(),
        session_log_retention: format!(
            "{}. {} (up to seven days)",
            config.session_log_retention,
            rtk_env::log::NOTICE
        ),
        audit_log_retention: config.audit_log_retention.clone(),
        delivery_record_retention: config.delivery_record_retention.clone(),
        link_webhook_log_retention: config.link_webhook_log_retention.clone(),
        join_request_retention: config.join_request_retention.clone(),
        call_metadata_retention: config.call_metadata_retention.clone(),
        roles: config.roles.iter().copied().collect(),
        encryption_layer: config.encryption_layer,
        at_rest_encryption: config.at_rest_encryption.clone(),
        backup_retention_ms: config
            .backup_retention_days
            .and_then(|days| days.checked_mul(86_400_000)),
        legal_demand_policy: config.legal_demand_policy.clone(),
        transparency_report_cadence: config.transparency_report_cadence.clone(),
        gateway_configs: config.gateway_configs.clone(),
    }
}

pub(crate) fn read(path: &std::path::Path) -> BrokerResult<Vec<u8>> {
    std::fs::read(path)
        .map_err(|e| BrokerError::Config(format!("cannot read {}: {e}", path.display())))
}

fn tls_identity(
    config: &BrokerConfig,
) -> BrokerResult<(Option<TlsIdentity>, Option<rtk_net::tls::TrustRoots>)> {
    let cert_path = config.state_path(&config.server.tls_cert);
    let identity = if config.acme.is_some()
        && !cert_path
            .try_exists()
            .map_err(|e| BrokerError::Config(format!("TLS certificate: {e}")))?
    {
        None
    } else {
        let identity =
            TlsIdentity::from_files(&cert_path, &config.state_path(&config.server.tls_key))
                .map_err(|e| {
                    BrokerError::Config(format!("unusable TLS certificate or key: {e}"))
                })?;
        Some(identity)
    };
    let clients = config
        .server
        .proxy_ca
        .as_ref()
        .or(config.server.client_ca.as_ref());
    let clients = match clients {
        None => None,
        Some(path) => Some(rtk_net::tls::TrustRoots::Private(certificates(
            &read(&config.state_path(path))?,
            "client CA certificate",
        )?)),
    };
    Ok((identity, clients))
}

pub(crate) fn certificates(pem: &[u8], what: &str) -> BrokerResult<Vec<CertificateDer<'static>>> {
    let mut certificates = Vec::new();
    for cert in CertificateDer::pem_slice_iter(pem) {
        certificates.push(cert.map_err(|_| BrokerError::Config(format!("malformed {what}")))?);
    }
    Ok(certificates)
}

pub(crate) fn peer_key(text: &str) -> BrokerResult<rtk_crypto::VerifyingKey> {
    data_encoding::HEXLOWER_PERMISSIVE
        .decode(text.as_bytes())
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .and_then(|bytes| rtk_crypto::VerifyingKey::from_bytes(&bytes).ok())
        .ok_or_else(|| BrokerError::Config("a peer key must be 64 hex digits".into()))
}

/// The federation settings from the configuration's `[federation]` section.
pub(crate) fn federation(
    config: &BrokerConfig,
) -> BrokerResult<Option<crate::federation::FederationSettings>> {
    let Some(federation) = &config.federation else {
        return Ok(None);
    };
    let identity = TlsIdentity::from_files(
        &config.state_path(&federation.tls_cert),
        &config.state_path(&federation.tls_key),
    )
    .map_err(|e| BrokerError::Config(format!("unusable federation certificate or key: {e}")))?;
    let mut peers = Vec::new();
    for peer in &federation.peers {
        let key = peer_key(&peer.key)?;
        let orgs = peer
            .orgs
            .iter()
            .map(|org| org.parse::<rtk_types::OrgId>())
            .collect::<Result<_, _>>()
            .map_err(|_| BrokerError::Config("a peer org must be an org: ID".into()))?;
        peers.push(crate::federation::Peer {
            key,
            name: peer.name.clone(),
            address: peer.address,
            roots: certificates(&read(&config.state_path(&peer.ca))?, "peer CA certificate")?,
            kt: match &peer.kt {
                Some(path) => decode(&read(&config.state_path(path))?)?,
                None => Default::default(),
            },
            orgs,
            handle_domains: peer
                .handle_domains
                .iter()
                .map(|domain| domain.to_ascii_lowercase())
                .collect(),
        });
    }
    Ok(Some(crate::federation::FederationSettings {
        listen: federation.listen,
        identity,
        peers,
    }))
}

/// The witnessing configuration, as the JSON an operator writes or as RCE.
pub(crate) fn witnessing(
    path: &std::path::Path,
) -> BrokerResult<crate::witnessing::JournalWitnessing> {
    let bytes = read(path)?;
    if path
        .extension()
        .is_some_and(|extension| extension == "json")
    {
        serde_json::from_slice(&bytes)
            .map_err(|error| BrokerError::Config(format!("journal witnessing: {error}")))
    } else {
        decode(&bytes)
    }
}

fn trust(config: &BrokerConfig) -> BrokerResult<Vec<TrustAnchor>> {
    config
        .trust
        .anchors
        .iter()
        .map(|path| decode::<TrustAnchor>(&read(&config.state_path(path))?))
        .collect()
}

/// Start a broker from `config`. `restored` marks a start after loading the primary from a
/// backup (§19). A state that is a copy for any other reason ([`crate::place`]) starts the same
/// way, at every start until one finds the journals complete.
pub async fn launch(config: &BrokerConfig, restored: bool) -> BrokerResult<Launched> {
    launch_with_enrollment(config, restored, None).await
}

/// Reconcile a restored broker whose journals lay beside its database (§19 step 3): nothing can show
/// what happened after the copy was made, so a person has to take that loss. Without `code` nothing
/// changes, and [`RestoreReport::acceptance`] is what the person repeats. With it, every request
/// that may have had an effect is journaled as an evidence gap, the state becomes the server, and
/// the next ordinary start serves. Journals that show that something is missing are never accepted.
///
/// Nobody reaches the broker meanwhile: it listens on a loopback port that nobody knows.
pub async fn accept_loss(
    config: &BrokerConfig,
    restored: bool,
    code: Option<&str>,
) -> BrokerResult<RestoreReport> {
    let mut config = config.clone();
    config.server.listen = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
    config.acme = None;
    config.federation = None;
    config.state.acceptance = Some(match code {
        Some(code) => crate::Acceptance::Code(code.to_owned()),
        None => crate::Acceptance::Ask,
    });
    let launched = launch(&config, restored).await?;
    let report = launched.report.clone();
    launched.shutdown().await;
    Ok(report)
}

/// Start the ordinary broker with an optional supervised device-code service (§4.2).
pub async fn launch_with_enrollment(
    config: &BrokerConfig,
    restored: bool,
    enrollment: Option<Arc<dyn crate::DeviceCodeService>>,
) -> BrokerResult<Launched> {
    launch_with(config, restored, enrollment, None).await
}

/// [`launch`] with an operator-installed header policy (§16.1). The runtime that executes the
/// policy belongs to a later tier, so the daemon assembler builds it and passes it in.
pub async fn launch_with_metadata(
    config: &BrokerConfig,
    restored: bool,
    metadata: Option<Arc<dyn crate::metadata::MetadataExtension>>,
) -> BrokerResult<Launched> {
    launch_with(config, restored, None, metadata).await
}

async fn launch_with(
    config: &BrokerConfig,
    restored: bool,
    enrollment: Option<Arc<dyn crate::DeviceCodeService>>,
    metadata: Option<Arc<dyn crate::metadata::MetadataExtension>>,
) -> BrokerResult<Launched> {
    let directory = &config.state.dir;
    #[cfg(windows)]
    let created = rtk_crypto::private_fs::directory(directory);
    #[cfg(not(windows))]
    let created = std::fs::create_dir_all(directory);
    created.map_err(|e| {
        BrokerError::Config(format!(
            "cannot create state directory {}: {e}",
            directory.display()
        ))
    })?;
    let held = hold(directory).await?;
    config.check_primary_layout().await?;
    let personal = if config.state.embedded {
        place::embedded_machine(directory, true)?;
        if !crate::keys::has_seed(directory)
            && (restored
                || matches!(
                    place::standing(directory).map_err(unusable)?,
                    place::Standing::Copy(_)
                ))
        {
            return Err(BrokerError::Config(format!(
                "restore the original broker.seed in {}",
                directory.display()
            )));
        }
        Some(place::personal(
            directory,
            restored,
            config.state.progress_dir.as_deref(),
        )?)
    } else {
        None
    };
    let mut copied = standing(config, restored)?;
    if let Some(personal) = &personal {
        personal.remember(directory)?;
    }
    let statement = operator_statement(&config.operator);
    if !config.state.embedded && !statement.storage().qualified() {
        tracing::warn!(target: "rtk_service", "§19 storage: unqualified. Declare volume or storage-layer encryption and a backup retention bound.");
    }
    let mut launched = launch_stores(
        config,
        &mut copied,
        enrollment,
        metadata,
        personal.as_ref().map(|p| p.records.as_path()),
    )
    .await?;
    if copied.is_some() && launched.mode() == ServingMode::Serving {
        // Nothing is missing from it, so it is the server.
        if config.state.embedded {
            place::withdraw(directory).map_err(unusable)?;
        } else {
            claim(directory)?;
        }
        crate::mirror::boundary("claimed")?;
    }
    launched.copied = copied;
    launched.held = Some(held);
    launched.personal = personal;
    Ok(launched)
}

fn unusable(error: std::io::Error) -> BrokerError {
    BrokerError::Config(format!("the state's claim to its place: {error}"))
}

/// Run alone on a state directory. A broker that was just told to stop gets the time for it.
pub(crate) async fn hold(directory: &std::path::Path) -> BrokerResult<place::Held> {
    place::hold_for_start(directory)
        .await
        .map_err(|e| BrokerError::Config(format!("cannot lock {}: {e}", directory.display())))?
        .ok_or_else(|| {
            BrokerError::Config(format!(
                "a broker already runs on {}. Stop it before trying to start another.",
                directory.display()
            ))
        })
}

fn claim(directory: &std::path::Path) -> BrokerResult<()> {
    directory
        .canonicalize()
        .and_then(|path| place::claim(directory, &path))
        .map_err(unusable)
}

impl BrokerConfig {
    /// Check every configured primary before claiming a directory, declaring
    /// a restore, starting the operator or initializing any of the shards.
    pub async fn check_primary_layout(&self) -> BrokerResult<()> {
        match &self.store {
            StoreConfig::Sqlite { path, spaces } => {
                for file in
                    std::iter::once(path).chain(spaces.iter().filter_map(|s| s.database.as_ref()))
                {
                    SqlitePrimaryStore::check_layout(&self.state_path(file))?;
                }
            }
            #[cfg(feature = "postgres")]
            StoreConfig::Postgres {
                conninfo,
                ca,
                client,
                ..
            } => {
                let pool =
                    crate::pg::open(&self.state.dir, conninfo, ca, client.as_ref(), 1).await?;
                rtk_store_pg::PostgresPrimaryStore::check_layout(&pool).await?;
            }
            #[cfg(not(feature = "postgres"))]
            StoreConfig::Postgres { .. } => {
                return Err(BrokerError::Config(
                    "PostgreSQL needs the `postgres` feature".into(),
                ));
            }
        }
        Ok(())
    }
}

/// What shows that the state of this broker is a copy, if anything does. A directory that never
/// held a broker is claimed for the one that starts.
fn standing(config: &BrokerConfig, restored: bool) -> BrokerResult<Option<place::Copied>> {
    use place::{Copied, Standing};
    let directory = config.state.dir.as_path();
    let claim_error = |error: std::io::Error| {
        if config.state.embedded {
            BrokerError::Config(format!(
                "cannot access the restore marker in {}: {error}. Check permissions and free space before retrying. {}",
                directory.display(),
                place::advice(directory)
            ))
        } else {
            unusable(error)
        }
    };
    match place::standing(directory).map_err(claim_error)? {
        Standing::Moved(moved) => Err(BrokerError::Config(format!(
            "this server was moved into {} by a final backup; run it where that was restored",
            moved.to.display()
        ))),
        _ if restored => {
            place::declare_copy(directory).map_err(claim_error)?;
            Ok(Some(Copied::Declared))
        }
        Standing::Here => Ok(None),
        Standing::Copy(why) => Ok(Some(why)),
        // A personal installation can move. Compare its durable counters when opening
        // the SQLite stores below, before startup repair can make the databases newer.
        Standing::Unclaimed if config.state.embedded => Ok(None),
        Standing::Unclaimed if holds_database(directory)? => Ok(Some(Copied::Unknown)),
        Standing::Unclaimed => {
            claim(directory)?;
            Ok(None)
        }
    }
}

pub(crate) const NEEDS_POSTGRES: &str = "a SQLite primary keeps both journals in SQLite or in an \
     object store: PostgreSQL journals need a PostgreSQL primary, whose cluster their independence \
     is judged against";

/// Why journals beside a PostgreSQL primary prove nothing after a restore (§19, §25 C3).
#[cfg(feature = "postgres")]
pub(crate) const NOT_INDEPENDENT: &str = "the journals need a second PostgreSQL cluster, never the \
     one that holds the primary, with synchronous_commit = on and synchronous_standby_names = \
     'ANY 1 (...)', or an object store";

/// A server on PostgreSQL whose journals no restore could rely on still serves, as one on SQLite
/// does. Its operator learns that at each start and not first from a restore.
#[cfg(feature = "postgres")]
fn warn_dependent<J: rtk_store::JournalStore>(journals: &[BrokerResult<J>; 2]) {
    use rtk_env::log::{Step, note};
    if journals
        .iter()
        .flatten()
        .any(|journal| journal.qualification() == rtk_store::Qualification::LocalOnly)
    {
        note!(
            Warn,
            Step::Broker,
            "a restore cannot rely on these journals: they need an object store or a second \
             PostgreSQL cluster with a synchronous quorum"
        );
    }
}

/// Any database shows that a broker ran here. The log's alone would not do: it is rebuilt from the
/// authority journal when it is missing.
fn holds_database(directory: &std::path::Path) -> BrokerResult<bool> {
    for entry in std::fs::read_dir(directory).map_err(unusable)? {
        if entry
            .map_err(unusable)?
            .path()
            .extension()
            .is_some_and(|end| end == "db")
        {
            return Ok(true);
        }
    }
    Ok(false)
}

async fn launch_stores(
    config: &BrokerConfig,
    copied: &mut Option<place::Copied>,
    enrollment: Option<Arc<dyn crate::DeviceCodeService>>,
    metadata: Option<Arc<dyn crate::metadata::MetadataExtension>>,
    records: Option<&std::path::Path>,
) -> BrokerResult<Launched> {
    if enrollment.is_some() && config.server.proxy_ca.is_some() {
        return Err(BrokerError::Config(
            "device codes require direct TLS".into(),
        ));
    }
    #[cfg(not(feature = "acme"))]
    if config.acme.is_some() {
        return Err(BrokerError::refused(rtk_types::Outcome::CapabilityAbsent));
    }
    #[cfg(not(feature = "ohttp"))]
    if config.oblivious_gateway.is_some() {
        return Err(BrokerError::refused(rtk_types::Outcome::CapabilityAbsent));
    }

    match (&config.store, config.journal.targets()?) {
        (StoreConfig::Sqlite { path, spaces }, targets) => {
            let primary = sqlite_primary(config, path, spaces, records, copied).await?;
            let restored = copied.is_some();
            match targets {
                JournalTargets::ObjectStore(store) => {
                    let journals = crate::object_store::serving_journals(
                        config,
                        store,
                        primary.object_journal_index(),
                        restored,
                        Arc::new(SystemClock),
                    )
                    .await?;
                    start(
                        config, primary, journals, false, restored, enrollment, metadata,
                    )
                    .await
                }
                JournalTargets::Separate {
                    authority: JournalTarget::Sqlite { path: a },
                    evidence: JournalTarget::Sqlite { path: e },
                } => {
                    let journals = sqlite_journals(config, a, e, records, copied).await?;
                    let restored = copied.is_some();
                    start(
                        config, primary, journals, false, restored, enrollment, metadata,
                    )
                    .await
                }
                JournalTargets::Separate { .. } => Err(BrokerError::Config(NEEDS_POSTGRES.into())),
            }
        }
        #[cfg(feature = "postgres")]
        (
            StoreConfig::Postgres {
                conninfo,
                ca,
                client,
                spaces,
            },
            targets,
        ) => {
            let restored = copied.is_some();
            let pool = async |size| {
                crate::pg::open(&config.state.dir, conninfo, ca, client.as_ref(), size).await
            };
            let weights = spaces
                .iter()
                .map(|entry| (entry.space, entry.weight))
                .collect();
            let primary =
                rtk_store_pg::PostgresPrimaryStore::with_weights(pool(16).await?, weights).await?;
            match targets {
                JournalTargets::ObjectStore(store) => {
                    let journals = crate::object_store::serving_journals(
                        config,
                        store,
                        Arc::new(rtk_store_pg::PostgresObjectIndex(pool(4).await?)),
                        restored,
                        Arc::new(SystemClock),
                    )
                    .await?;
                    start(
                        config, primary, journals, true, restored, enrollment, metadata,
                    )
                    .await
                }
                JournalTargets::Separate {
                    authority: a @ JournalTarget::Postgres { .. },
                    evidence: e @ JournalTarget::Postgres { .. },
                } => {
                    let journals = pg_journals(config, [a, e], &primary).await?;
                    warn_dependent(&journals);
                    start(
                        config, primary, journals, true, restored, enrollment, metadata,
                    )
                    .await
                }
                JournalTargets::Separate {
                    authority: JournalTarget::Sqlite { path: a },
                    evidence: JournalTarget::Sqlite { path: e },
                } => {
                    let journals = sqlite_journals(config, a, e, records, copied).await?;
                    warn_dependent(&journals);
                    let restored = copied.is_some();
                    start(
                        config, primary, journals, true, restored, enrollment, metadata,
                    )
                    .await
                }
                JournalTargets::Separate { .. } => Err(BrokerError::Config(
                    "both journals must use the same backend".into(),
                )),
            }
        }
        #[cfg(not(feature = "postgres"))]
        (StoreConfig::Postgres { .. }, _) => Err(BrokerError::Config(
            "PostgreSQL needs the `postgres` feature".into(),
        )),
    }
}

/// Persist the same declaration as `--restored` before the first broker write. A second
/// restart must not clear it just because the counters have since caught up.
fn notice_rollback(
    config: &BrokerConfig,
    copied: &mut Option<place::Copied>,
    older: bool,
) -> BrokerResult<()> {
    if older && copied.is_none() {
        tracing::warn!(target: "rtk_service", "embedded broker files have gone backwards, starting as restored");
        *copied = standing(config, true)?;
    }
    Ok(())
}

/// The shared database, and the databases of the spaces the operator set apart (§15.2).
async fn sqlite_primary(
    config: &BrokerConfig,
    path: &std::path::Path,
    spaces: &[crate::config::SpaceStore],
    records: Option<&std::path::Path>,
    copied: &mut Option<place::Copied>,
) -> BrokerResult<SqliteShardRouter> {
    let open = |path: &std::path::Path, name: String| {
        open_sqlite(
            config,
            config.state_path(path),
            false,
            move |path| match records {
                Some(dir) => SqlitePrimaryStore::open_observed(path, &dir.join(name)),
                None => SqlitePrimaryStore::open(path).map(|db| (db, false)),
            },
        )
    };
    let (shared, older) = open(path, "primary".into()).await?;
    notice_rollback(config, copied, older)?;
    let mut placements = std::collections::BTreeMap::new();
    for entry in spaces {
        let database = match &entry.database {
            Some(path) => {
                let (db, older) =
                    open(path, data_encoding::HEXLOWER.encode(entry.space.as_bytes())).await?;
                notice_rollback(config, copied, older)?;
                Some(db)
            }
            None => None,
        };
        placements.insert(
            entry.space,
            SpacePlacement {
                database,
                weight: entry.weight,
            },
        );
    }
    Ok(SqliteShardRouter::new(vec![shared])?.with_placements(placements)?)
}

pub(crate) async fn sqlite_journals(
    config: &BrokerConfig,
    authority: &std::path::Path,
    evidence: &std::path::Path,
    records: Option<&std::path::Path>,
    copied: &mut Option<place::Copied>,
) -> BrokerResult<[BrokerResult<SqliteJournalStore>; 2]> {
    let open = |path: &std::path::Path, name: &'static str| {
        open_sqlite(
            config,
            config.state_path(path),
            true,
            move |path| match records {
                Some(dir) => SqliteJournalStore::open_observed(path, &dir.join(name)),
                None => SqliteJournalStore::open(path).map(|db| (db, false)),
            },
        )
    };
    let mut observe = |result| -> BrokerResult<BrokerResult<SqliteJournalStore>> {
        match result {
            Ok((store, older)) => {
                notice_rollback(config, copied, older)?;
                Ok(Ok(store))
            }
            Err(BrokerError::Failed(_) | BrokerError::Refused(rtk_types::Outcome::Failed)) => Ok(
                Err(BrokerError::refused(rtk_types::Outcome::JournalUnavailable)),
            ),
            Err(error) => Err(error),
        }
    };
    Ok([
        observe(open(authority, "authority").await)?,
        observe(open(evidence, "evidence").await)?,
    ])
}

/// Serialize first-open WAL setup across broker processes sharing SQLite. SQLite's WAL-mode
/// transition happens before the backend installs busy_timeout, so simultaneous first starts
/// otherwise fail with SQLITE_BUSY before the sequencer's transaction fencing can run.
async fn open_sqlite<T>(
    config: &BrokerConfig,
    path: std::path::PathBuf,
    journal: bool,
    open: impl FnOnce(&std::path::Path) -> rtk_store::StoreResult<T>,
) -> BrokerResult<T> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    // On Linux this lock and SQLite's own do not see each other. LockFileEx on Windows and flock on
    // macOS exclude SQLite from a file that another handle of this very process has locked.
    #[cfg(not(target_os = "linux"))]
    let lock_path = {
        let mut name = path.as_os_str().to_owned();
        name.push(".init-lock");
        std::path::PathBuf::from(name)
    };
    #[cfg(target_os = "linux")]
    let lock_path = &path;
    let lock = options.open(lock_path).map_err(|e| {
        if journal && !config.state.embedded {
            return BrokerError::refused(rtk_types::Outcome::JournalUnavailable);
        }
        BrokerError::Config(format!(
            "cannot open SQLite database {}: {e}",
            path.display()
        ))
    })?;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        match lock.try_lock() {
            Ok(()) => break,
            Err(std::fs::TryLockError::WouldBlock) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
            Err(_) => return Err(BrokerError::Failed("SQLite initialization lock")),
        }
    }
    let store = open(&path).map_err(|error| {
        match error {
            rtk_store::StoreError::Progress { path, reason } => {
                place::progress_error(&config.state.dir, &path, reason)
            }
            rtk_store::StoreError::Backend(_) if config.state.embedded => BrokerError::Config(format!(
                "cannot open SQLite database {}: {error}. Check free space, quota, permissions and database integrity before retrying.",
                path.display()
            )),
            other => BrokerError::from(other),
        }
    })?;
    drop(lock);
    Ok(store)
}

#[cfg(feature = "postgres")]
pub(crate) async fn pg_journals(
    config: &BrokerConfig,
    targets: [&JournalTarget; 2],
    primary: &rtk_store_pg::PostgresPrimaryStore,
) -> BrokerResult<[BrokerResult<rtk_store_pg::PostgresJournalStore>; 2]> {
    let open = async |target: &JournalTarget| {
        let JournalTarget::Postgres {
            conninfo,
            ca,
            client,
        } = target
        else {
            return Err(BrokerError::Config(
                "both journals must use the same backend".into(),
            ));
        };
        let pool = crate::pg::open(&config.state.dir, conninfo, ca, client.as_ref(), 8).await?;
        rtk_store_pg::PostgresJournalStore::from_pool(pool, primary)
            .await
            .map_err(BrokerError::from)
    };
    Ok([open(targets[0]).await, open(targets[1]).await])
}

async fn start<P, J>(
    config: &BrokerConfig,
    primary: P,
    journals: [BrokerResult<J>; 2],
    postgres: bool,
    restored: bool,
    enrollment: Option<Arc<dyn crate::DeviceCodeService>>,
    metadata: Option<Arc<dyn crate::metadata::MetadataExtension>>,
) -> BrokerResult<Launched>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let [authority, evidence] = journals.map(crate::launch_store::Opened::journal);
    let (authority, evidence) = (authority?, evidence?);
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let keys = BrokerKeys::load_or_create(&config.state.dir, KT_KEY_NAME)?;
    let holder = keys.broker_id();
    let leases = match &config.lease {
        LeaseConfig::Single => Leases::single(holder),
        #[cfg(feature = "raft")]
        LeaseConfig::Raft {
            members,
            former,
            path,
            ttl_ms,
        } => {
            let ids = |listed: &[String]| {
                listed
                    .iter()
                    .map(|id| {
                        data_encoding::HEXLOWER
                            .decode(id.as_bytes())
                            .ok()
                            .and_then(|bytes| bytes.try_into().ok())
                            .map(rtk_proto::BrokerId::from_bytes)
                            .ok_or_else(|| {
                                BrokerError::Config("a Raft member ID must be 64 hex digits".into())
                            })
                    })
                    .collect::<BrokerResult<std::collections::BTreeSet<_>>>()
            };
            let (members, former) = (ids(members)?, ids(former)?);
            if !members.contains(&holder) {
                return Err(BrokerError::Config(format!(
                    "`members` of [lease] does not name this broker. Its member ID is {}, and its \
                     key for `[[federation.peers]]` of the others is {}",
                    data_encoding::HEXLOWER.encode(holder.as_bytes()),
                    data_encoding::HEXLOWER.encode(&keys.verifying_key().to_bytes())
                )));
            }
            if !members.is_disjoint(&former) {
                return Err(BrokerError::Config(
                    "`former` of [lease] names a broker that `members` names too".into(),
                ));
            }
            Leases::raft(
                holder,
                clock.clone(),
                config.state_path(path),
                crate::raft::Members {
                    now: members,
                    former,
                },
                rtk_types::DurationMs::from_millis(*ttl_ms),
            )
        }
        #[cfg(not(feature = "raft"))]
        LeaseConfig::Raft { .. } => {
            return Err(BrokerError::refused(rtk_types::Outcome::CapabilityAbsent));
        }
        #[cfg(feature = "postgres")]
        LeaseConfig::Postgres {
            conninfo,
            ca,
            client,
            ttl_ms,
        } => {
            let pool = crate::pg::open(&config.state.dir, conninfo, ca, client.as_ref(), 4).await?;
            Leases::postgres(
                holder,
                clock.clone(),
                pool,
                rtk_types::DurationMs::from_millis(*ttl_ms),
            )
            .await?
        }
        #[cfg(not(feature = "postgres"))]
        LeaseConfig::Postgres { .. } => {
            return Err(BrokerError::Config(
                "the PostgreSQL lease needs the `postgres` feature".into(),
            ));
        }
    };
    let fcm = match &config.push.fcm_credentials {
        Some(path) => {
            use std::io::Read;
            let mut account = Zeroizing::new(Vec::new());
            let invalid =
                || BrokerError::Config("FCM: expected a private service account file".into());
            rtk_crypto::private_fs::open(config.state_path(path))
                .map_err(|_| invalid())?
                .take(128 * 1024 + 1)
                .read_to_end(&mut account)
                .map_err(|_| invalid())?;
            if account.len() > 128 * 1024 {
                return Err(invalid());
            }
            Some(Fcm::new(
                &account,
                Fcm::network(clock.clone())?,
                FCM_ENDPOINT,
                clock.clone(),
            )?)
        }
        None => None,
    };
    let apns = match &config.push.apns_credentials {
        Some(path) => Some(crate::push::Apns::new(
            config.state_path(path),
            config
                .push
                .apns_topic
                .as_deref()
                .ok_or_else(|| BrokerError::Config("APNs: apns_topic is required".into()))?,
            Fcm::network(clock.clone())?,
            crate::push::APNS_ENDPOINT,
        )?),
        None => None,
    };
    let push = Arc::new(ProviderPush::new(apns, fcm));
    let (identity, clients) = tls_identity(config)?;
    #[cfg(feature = "acme")]
    let renewal = config
        .acme
        .clone()
        .map(|mut acme| {
            acme.state_dir = config.state_path(&acme.state_dir);
            acme.ca_file = acme.ca_file.map(|path| config.state_path(&path));
            rtk_net::renewal::CertificateRenewal::new(
                acme,
                identity.as_ref(),
                clients.clone(),
                clock.clone(),
            )
            .map_err(|error| BrokerError::Config(format!("ACME startup: {error}")))
        })
        .transpose()?;
    // A managed lifecycle can restore a renewed certificate after the bootstrap expires.
    #[cfg(feature = "acme")]
    let tls = match &renewal {
        Some(owner) => owner.tls(),
        None => rtk_net::tls::server_config(
            identity
                .as_ref()
                .ok_or_else(|| BrokerError::Config("TLS certificate absent".into()))?,
            clients,
            clock.clone(),
        )
        .map_err(|_| BrokerError::Config("unusable TLS configuration".into()))?
        .into(),
    };
    #[cfg(not(feature = "acme"))]
    let tls = rtk_net::tls::server_config(
        identity
            .as_ref()
            .ok_or_else(|| BrokerError::Config("TLS certificate absent".into()))?,
        clients,
        clock.clone(),
    )
    .map_err(|_| BrokerError::Config("unusable TLS configuration".into()))?;
    let broker = BrokerBuilder::new(
        primary,
        authority,
        evidence,
        keys,
        leases,
        clock.clone(),
        tls,
        config.server.listen,
        operator_statement(&config.operator),
        push,
        config.state.dir.clone(),
    )
    .member_network(
        rtk_net::Network::https(&[], &[], &[], clock.clone())
            .and_then(|network| {
                network.with_sink_policy(
                    &config.webhooks.allowed_origins,
                    &config.webhooks.denied_origins,
                    config.webhooks.source_address,
                )
            })
            .map_err(|e| BrokerError::from_outcome(&e))?,
    )
    .limits(config.limits)
    .rates(config.rate)
    .trust(trust(config)?)
    .allowed_origins(config.server.allowed_origins.clone())
    .behind_proxy(config.server.proxy_ca.is_some())
    .kt_origin(KT_ORIGIN)
    .member_operated_log(config.state.member_operated_log)
    .restored(restored)
    .acceptance(config.state.acceptance.clone())
    .embedded(config.state.embedded)
    .postgres(postgres)
    .enrollment(enrollment)
    .suppressed_cards(config.suppressed_cards.clone())
    .moderators(config.operator.moderators.iter().copied());
    let broker = match metadata {
        Some(extension) => broker.metadata_extension(extension),
        None => broker,
    };
    #[cfg(feature = "acme")]
    let broker = match renewal {
        Some(owner) => broker.certificate_renewal(owner),
        None => broker,
    };
    #[cfg(feature = "ohttp")]
    let broker = match &config.oblivious_gateway {
        Some(gateway) => {
            if gateway.seeds.len() > 3 {
                return Err(BrokerError::Config("too many daily gateway seeds".into()));
            }
            let origin = rtk_net::Origin::parse(&gateway.broker_origin)
                .map_err(|_| BrokerError::Config("gateway broker origin".into()))?;
            let mut gateways = Vec::new();
            for day in &gateway.seeds {
                let seed_path = config.state_path(&day.seed_file);
                let seed = crate::keys::read_seed(&seed_path).map_err(|_| {
                    BrokerError::Config("expected a private 32-byte gateway seed".into())
                })?;
                let now = rtk_types::Timestamp::from_millis(
                    day.utc_day
                        .checked_mul(86_400_000)
                        .ok_or_else(|| BrokerError::Config("gateway day".into()))?,
                );
                let gateway = rtk_net::oblivious::Gateway::new(
                    rtk_net::oblivious::UtcDay::at(now),
                    origin.clone(),
                    rtk_net::oblivious::GatewaySeed::from_storage(seed),
                )
                .map_err(|_| BrokerError::Config("gateway key".into()))?;
                let digest = rtk_crypto::sha256(gateway.configuration());
                let current = config
                    .operator
                    .gateway_configs
                    .iter()
                    .filter(|c| {
                        c.utc_day == day.utc_day && c.broker == *holder.as_bytes() && !c.revoked
                    })
                    .collect::<Vec<_>>();
                if current.len() != 1
                    || current[0].key_config_digest != digest
                    || rtk_net::Destination::parse(&current[0].gateway)
                        .map_err(|_| BrokerError::Config("gateway endpoint".into()))?
                        .url()
                        .split('?')
                        .next()
                        .is_none_or(|url| !url.ends_with("/v1/ohttp"))
                {
                    return Err(BrokerError::Config(
                        "gateway seed must match its daily operator statement".into(),
                    ));
                }
                gateways.push(gateway);
            }
            if gateway.relay_lookups.values().any(|rate| rate.per_ms == 0) {
                return Err(BrokerError::Config(
                    "relay lookup windows must be positive".into(),
                ));
            }
            broker.oblivious_gateways(gateways).relay_lookups(gateway)?
        }
        None => broker,
    };
    let broker = match &config.operator.inclusion {
        Some(path) => {
            let bytes = read(&config.state_path(path))?;
            match decode(&bytes) {
                Ok(release) => broker.operator_release(release),
                Err(_) => broker.operator_inclusion(decode(&bytes)?),
            }
        }
        None => broker,
    };
    let broker = match &config.journal.witnessed_heads {
        Some(path) => broker.witnessed_heads(decode(&read(&config.state_path(path))?)?),
        None => broker,
    };
    let broker = match federation(config)? {
        Some(settings) => broker.federation(settings),
        None => broker,
    };
    // Decode every operator file before opening the listener. A conflicting persisted entry
    // can still be found only after loading the hosted log; that failure must stop the broker.
    let entries: Vec<rtk_kt::KtEntry> = config
        .state
        .bootstrap_kt
        .iter()
        .map(|path| decode(&read(&config.state_path(path))?))
        .collect::<BrokerResult<_>>()?;
    let broker = match &config.journal.witnessing {
        Some(path) => broker.journal_witnessing(witnessing(&config.state_path(path))?),
        None => broker,
    };
    let trace = if rtk_env::JsonLinesSink::requested() {
        let sink = rtk_env::JsonLinesSink::create_run(
            &config.state.dir.join("broker-decisions.jsonl"),
            |path| rtk_crypto::private_fs::create(path),
        )
        .map_err(|error| BrokerError::Config(format!("decision trace: {error}")))?;
        Some(Arc::new(sink))
    } else {
        None
    };
    let broker = broker.start().await?;
    if let Some(trace) = trace {
        broker.trace_decisions(trace);
    }
    let bootstrap = async {
        if !entries.is_empty() && !broker.restore_report().kt_complete {
            // A fail-closed broker still serves cursor reads (§19 step 3).
            tracing::warn!("the KT log is not complete: its bootstrap entries wait for a start");
            return Ok(());
        }
        for entry in entries {
            let principal = entry.principal;
            match broker.kt_entry(principal).await? {
                Some(existing) if existing != entry => {
                    return Err(BrokerError::Config(
                        "bootstrap KT entry conflicts with the hosted principal".into(),
                    ));
                }
                Some(_) => {}
                None => {
                    if entry.devices.iter().any(|device| {
                        matches!(device.admitted_by, rtk_proto::Admitter::RecoverySigner(_))
                    }) {
                        tracing::warn!(%principal, "a bootstrap_kt file names a device that came with a recovery code: it is listed on the operator's word alone, and this broker tells nobody of that recovery");
                    }
                    broker
                        .kt_append(
                            rtk_kt::LookupIdentifier::Principal(principal),
                            entry,
                            clock.now(),
                        )
                        .await?;
                }
            }
        }
        Ok(())
    }
    .await;
    if let Err(error) = bootstrap {
        broker.shutdown().await;
        return Err(error);
    }
    let local_addr = broker.local_addr();
    let broker_id = broker.broker_id();
    let report = broker.restore_report().clone();
    Ok(Launched {
        local_addr,
        broker_id,
        report,
        copied: None,
        held: None,
        personal: None,
        stop: Box::new(move || Box::pin(async move { broker.shutdown().await })),
    })
}
