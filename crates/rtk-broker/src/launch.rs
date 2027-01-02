//! Building a broker from its configuration: the binary's path. The concrete store types are
//! chosen here, at startup; everything else is generic over the store traits.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

use crate::succession::fresh;
use futures::FutureExt;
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
    stood_down: Option<tokio_util::sync::CancellationToken>,
    /// Released once everything stopped.
    held: Option<place::Held>,
    personal: Option<place::Personal>,
}

impl Launched {
    /// The serving mode it started in.
    pub fn mode(&self) -> ServingMode {
        self.report.mode
    }

    /// Ends once another node of the same appointed cluster may serve instead of this one (§18.4).
    /// It accepts nothing more then. Started again, it stands by. Never ends for any other broker.
    pub async fn stood_down(&self) {
        match &self.stood_down {
            Some(lost) => lost.cancelled().await,
            None => std::future::pending().await,
        }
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
    let backups=config.backup_retention_days.map_or_else(||"Backup retention is unknown".to_owned(),|days|format!("broker backups may retain ciphertext and file associations for up to {days} days after removal"));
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
        delivery_record_retention: format!(
            "{}. {} {}. Sequencing, storage, transfers and recovery here are operated by {}.",
            config.delivery_record_retention,
            crate::blob::FILE_DISCLOSURE,
            backups,
            config.operator
        ),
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

fn replacements(config: &BrokerConfig) -> BrokerResult<Vec<crate::LogSource>> {
    let mut servers = Vec::new();
    for server in &config.replacements {
        let ca = match &server.ca {
            None => Vec::new(),
            Some(path) => {
                let what = "CA certificate of a replacement";
                let found = certificates(&read(&config.state_path(path))?, what)?;
                let [ca] = found.as_slice() else {
                    return Err(BrokerError::Config(format!("name exactly one {what}")));
                };
                ca.to_vec()
            }
        };
        servers.push(crate::LogSource {
            origin: server.origin.clone(),
            ca,
            addresses: server.addresses.clone(),
        });
    }
    Ok(servers)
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
    crate::partner_keys::install(
        &config.state.dir.join(crate::mirror::DIRECTORY),
        federation
            .peers
            .iter()
            .flat_map(|peer| &peer.key_changes)
            .map(|file| config.state_path(file)),
    )?;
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

/// The partners' homes for an offline step, each by the key it is known to use now.
fn partner_homes(
    config: &BrokerConfig,
) -> BrokerResult<Vec<crate::succession::switch::PartnerHome>> {
    let Some(settings) = federation(config)? else {
        return Ok(Vec::new());
    };
    let followed =
        crate::partner_keys::PartnerKeys::open(&config.state.dir.join(crate::mirror::DIRECTORY))?;
    Ok(settings
        .peers
        .into_iter()
        .filter(|peer| !peer.orgs.is_empty())
        .map(|peer| {
            let key = followed.with(|known| known.newest(peer.key));
            (key, peer.orgs.into_iter().collect())
        })
        .collect())
}

/// The partners' servers that stand in for others, with the key of the lost one (§18.4).
fn stand_ins(
    config: Option<&crate::config::FederationConfig>,
) -> BrokerResult<Vec<(rtk_crypto::VerifyingKey, rtk_crypto::VerifyingKey)>> {
    config
        .into_iter()
        .flat_map(|federation| &federation.peers)
        .filter_map(|peer| Some((&peer.key, peer.replaces.as_ref()?)))
        .map(|(new, lost)| Ok((peer_key(new)?, peer_key(lost)?)))
        .collect()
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
    config.check_journals()?;
    config.check_primary_layout().await?;
    let personal = if config.state.successor.is_some() {
        succession_progress(config)?
    } else if config.state.embedded {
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
        rtk_env::log::note!(
            Warn,
            rtk_env::log::Step::Storage,
            "storage is unqualified: declare volume or storage-layer encryption and a backup retention bound"
        );
    }
    let Opened::Service(mut launched) = launch_stores(
        config,
        &mut copied,
        personal.as_ref().map(|p| p.records.as_path()),
        Job::Serve {
            enrollment,
            metadata,
        },
    )
    .await?
    else {
        return Err(BrokerError::Failed("expected broker service"));
    };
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
    Ok(*launched)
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

/// One PostgreSQL database of a deployment. Where it is stays out: the record goes to others.
#[cfg(feature = "postgres")]
#[derive(Clone, Debug, serde::Serialize)]
pub struct PostgresEvidence {
    /// The parts of the configuration that name it.
    pub used_for: Vec<&'static str>,
    /// What it says of itself.
    pub server: rtk_store_pg::ServerDescription,
}

impl BrokerConfig {
    /// The PostgreSQL servers this deployment runs on, as they run now (§22.2): what each is used
    /// for, its version and its settings. Empty for a deployment without PostgreSQL.
    #[cfg(feature = "postgres")]
    pub async fn describe_postgres(&self) -> BrokerResult<Vec<PostgresEvidence>> {
        let mut uses = std::collections::BTreeMap::new();
        let mut used = |conninfo, ca, client, what| {
            uses.entry((conninfo, ca, client))
                .or_insert_with(Vec::new)
                .push(what);
        };
        if let StoreConfig::Postgres {
            conninfo,
            ca,
            client,
            ..
        } = &self.store
        {
            used(conninfo, ca, client.as_ref(), "store");
        }
        if let JournalTargets::Separate {
            authority,
            evidence,
        } = self.journal.targets()?
        {
            for (target, what) in [
                (authority, "journal.authority"),
                (evidence, "journal.evidence"),
            ] {
                if let JournalTarget::Postgres {
                    conninfo,
                    ca,
                    client,
                } = target
                {
                    used(conninfo, ca, client.as_ref(), what);
                }
            }
        }
        if let LeaseConfig::Postgres {
            conninfo,
            ca,
            client,
            ..
        } = &self.lease
        {
            used(conninfo, ca, client.as_ref(), "lease");
        }
        let mut found = Vec::new();
        for ((conninfo, ca, client), used_for) in uses {
            let pool = crate::pg::open(&self.state.dir, conninfo, ca, client, 1).await?;
            found.push(PostgresEvidence {
                used_for,
                server: rtk_store_pg::describe_server(&pool).await?,
            });
        }
        Ok(found)
    }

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
        // An unavailable journal still follows the existing recovery policy.
        // An incompatible journal must stop startup before any primary is upgraded.
        if let JournalTargets::Separate {
            authority,
            evidence,
        } = self.journal.targets()?
        {
            for target in [authority, evidence] {
                let check = match target {
                    JournalTarget::Sqlite { path } => {
                        SqliteJournalStore::check_layout(&self.state_path(path))
                    }
                    #[cfg(feature = "postgres")]
                    JournalTarget::Postgres {
                        conninfo,
                        ca,
                        client,
                    } => {
                        let Ok(pool) =
                            crate::pg::open(&self.state.dir, conninfo, ca, client.as_ref(), 1)
                                .await
                        else {
                            continue;
                        };
                        rtk_store_pg::PostgresJournalStore::check_layout(&pool).await
                    }
                    #[cfg(not(feature = "postgres"))]
                    JournalTarget::Postgres { .. } => continue,
                };
                if let Err(
                    error @ (rtk_store::StoreError::Newer(_)
                    | rtk_store::StoreError::IncompatibleJournal),
                ) = check
                {
                    return Err(error.into());
                }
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
pub(crate) fn holds_database(directory: &std::path::Path) -> BrokerResult<bool> {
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

type CheckRotation = Box<dyn FnOnce(&crate::ServerKeyRotation) -> BrokerResult<()> + Send + Sync>;

// Both operator steps use the configured stores and their ordinary opening
// rules. They never start a listener or run the home broker's services.
enum Job {
    Serve {
        enrollment: Option<Arc<dyn crate::DeviceCodeService>>,
        metadata: Option<Arc<dyn crate::metadata::MetadataExtension>>,
    },
    Inspect(
        rtk_types::SpaceId,
        Option<Box<fresh::Assembly>>,
        rtk_delivery::VoterSelection,
    ),
    Install(Box<crate::succession::Appointment>),
    /// Agree to take over a space whose server left no stores.
    Rebuild(Box<Rebuild>),
    Retire(Box<rtk_proto::Signed<crate::succession::RetireVote>>),
    Open(Box<rtk_proto::Signed<fresh::Opening>>),
    ChangeKeys(Option<std::path::PathBuf>, CheckRotation),
}
/// A member's account of a space whose server is lost with its stores (§18.4).
pub struct Rebuild {
    pub report: rtk_proto::Signed<crate::succession::lost::LostReport>,
    /// The lost server's configuration, where its authority journal can still be read.
    pub former: Option<Box<BrokerConfig>>,
    /// The server that answers for the organizer's organization now.
    pub home: Option<rtk_crypto::VerifyingKey>,
}
enum Opened {
    Changed(Box<crate::ServerKeyRotation>),
    Service(Box<Launched>),
    Offer(
        Box<rtk_proto::Signed<crate::succession::Offer>>,
        Option<rtk_types::SpaceId>,
    ),
    Certified(Box<crate::succession::fresh::Inspection>),
    Installed,
    Retired(Box<rtk_proto::Signed<rtk_delivery::Retirement>>),
    Receipt(Box<rtk_proto::Signed<fresh::Receipt>>),
}

// Changing the configuration to a standalone replacement must not
// discard observations made when the original server was personal.
fn succession_progress(config: &BrokerConfig) -> BrokerResult<Option<place::Personal>> {
    let dir = &config.state.dir;
    if config.state.embedded
        || config.state.progress_dir.is_some()
        || dir.join("progress-owner").try_exists().map_err(unusable)?
    {
        // A personal server that takes conversations over without stores begins its own counters.
        let fresh = config.state.embedded && !holds_database(dir)?;
        if !fresh && !crate::keys::has_seed(dir) {
            return Err(BrokerError::Config("Restore the original personal broker.seed to check its progress before succession.".into()));
        }
        place::embedded_machine(dir, fresh)?;
        let personal = place::personal(dir, false, config.state.progress_dir.as_deref())?;
        if fresh {
            personal.remember(dir)?;
        }
        return Ok(Some(personal));
    }
    Ok(None)
}

async fn offline(config: &BrokerConfig, job: Job) -> BrokerResult<Opened> {
    if config.state.successor.is_none() {
        return Err(BrokerError::refused(rtk_types::Outcome::CapabilityAbsent));
    }
    let _held = hold(&config.state.dir).await?;
    config.check_journals()?;
    config.check_primary_layout().await?;
    let mut copied = standing(config, false)?;
    if copied.is_some() {
        return Err(BrokerError::refused(rtk_types::Outcome::Fenced));
    }
    tls_identity(config)?;
    if trust(config)?.is_empty() {
        return Err(BrokerError::refused(rtk_types::Outcome::NotAdmitted));
    }
    let personal = succession_progress(config)?;
    launch_stores(
        config,
        &mut copied,
        personal.as_ref().map(|p| p.records.as_path()),
        job,
    )
    .await
}

/// Replace the signing and log keys of a stopped server, or of one node of a stopped cluster
/// (§7.6). The change says what the old key had vouched for, so the stores have to be whole.
/// `cluster` is the new `cluster.seed` that the first node's change made; that node gives none. The
/// nodes of a cluster that took conversations over share no such file, so it is the first node's new
/// `broker.seed` there.
/// The caller holds the broker's directory, so that nothing serves from it meanwhile.
/// Check that the exact signed transition can be published before retiring either signer.
pub async fn change_keys(
    config: &BrokerConfig,
    cluster: Option<&std::path::Path>,
    _held: &place::Held,
    check: impl FnOnce(&crate::ServerKeyRotation) -> BrokerResult<()> + Send + Sync + 'static,
) -> BrokerResult<crate::ServerKeyRotation> {
    config.check_primary_layout().await?;
    let mut copied = standing(config, false)?;
    if copied.is_some() {
        return Err(BrokerError::refused(rtk_types::Outcome::Fenced));
    }
    let personal = succession_progress(config)?;
    let job = Job::ChangeKeys(cluster.map(std::path::Path::to_path_buf), Box::new(check));
    match launch_stores(
        config,
        &mut copied,
        personal.as_ref().map(|p| p.records.as_path()),
        job,
    )
    .await?
    {
        Opened::Changed(change) => Ok(*change),
        _ => Err(BrokerError::Failed("expected a key change")),
    }
}

/// The replacement operator attests to this exact, currently recoverable tip (§18.4).
pub async fn succession_offer(
    config: &BrokerConfig,
    space: rtk_types::SpaceId,
) -> BrokerResult<rtk_proto::Signed<crate::succession::Offer>> {
    Ok(succession_status(config, space).await?.0)
}

/// Return the agreed destination on a second inspection after restart.
pub async fn succession_status(
    config: &BrokerConfig,
    space: rtk_types::SpaceId,
) -> BrokerResult<(
    rtk_proto::Signed<crate::succession::Offer>,
    Option<rtk_types::SpaceId>,
)> {
    selected_succession(config, space, Default::default()).await
}

/// Agree to take over a space whose server left no stores, from one member's account. Nothing opens
/// before the members compared, appointed and agreed (§18.4).
pub async fn rebuild_succession(
    config: &BrokerConfig,
    rebuild: Rebuild,
) -> BrokerResult<rtk_proto::Signed<crate::succession::Offer>> {
    match offline(config, Job::Rebuild(Box::new(rebuild))).await? {
        Opened::Offer(offer, _) => Ok(*offer),
        _ => Err(BrokerError::Failed("expected succession offer")),
    }
}

/// What a lost server's authority journal still says. Its primary store is not needed.
async fn lost_journal(
    config: &BrokerConfig,
    report: &crate::succession::lost::LostReport,
) -> BrokerResult<crate::succession::lost::JournalFindings> {
    use crate::succession::lost::read_journal;
    match config.journal.targets()? {
        JournalTargets::ObjectStore(store) => {
            let [authority, _] =
                crate::object_store::journals(config, store, true, Arc::new(SystemClock)).await?;
            read_journal(&authority?, report).await
        }
        JournalTargets::Separate {
            authority: JournalTarget::Sqlite { path },
            ..
        } => {
            let path = config.state_path(path);
            if !path.is_file() {
                return Err(BrokerError::refused(rtk_types::Outcome::NotFound));
            }
            read_journal(&SqliteJournalStore::open(path)?, report).await
        }
        #[cfg(feature = "postgres")]
        JournalTargets::Separate {
            authority:
                JournalTarget::Postgres {
                    conninfo,
                    ca,
                    client,
                },
            ..
        } => {
            let pool = crate::pg::open(&config.state.dir, conninfo, ca, client.as_ref(), 1).await?;
            rtk_store_pg::PostgresJournalStore::check_layout(&pool).await?;
            read_journal(
                &rtk_store_pg::PostgresJournalStore::of_lost_server(pool),
                report,
            )
            .await
        }
        #[cfg(not(feature = "postgres"))]
        JournalTargets::Separate { .. } => Err(BrokerError::Config(
            "PostgreSQL needs the `postgres` feature".into(),
        )),
    }
}

/// Choose the intended quorum for an intact appointment. An empty
/// selection uses the first threshold of eligible principals in ID order.
pub async fn selected_succession(
    config: &BrokerConfig,
    space: rtk_types::SpaceId,
    selection: rtk_delivery::VoterSelection,
) -> BrokerResult<(
    rtk_proto::Signed<crate::succession::Offer>,
    Option<rtk_types::SpaceId>,
)> {
    match offline(config, Job::Inspect(space, None, selection)).await? {
        Opened::Offer(proposal, agreed) => Ok((*proposal, agreed)),
        _ => Err(BrokerError::Failed("expected succession offer")),
    }
}

/// Check a fresh appointment against the original stores (§18.4). This
/// never changes the holder or authorizes service under either space ID.
pub async fn check_fresh_appointment(
    config: &BrokerConfig,
    certificate: crate::succession::fresh::Certificate,
) -> BrokerResult<crate::succession::fresh::Inspection> {
    inspect_assembly(
        config,
        fresh::Assembly {
            certificate,
            agreements: Vec::new(),
        },
    )
    .await
}

/// Save only a complete set of agreements to the exact decision. A quorum
/// certificate alone is for inspection and cannot reserve a roster.
pub async fn accept_fresh_agreements(
    config: &BrokerConfig,
    assembly: fresh::Assembly,
) -> BrokerResult<fresh::Inspection> {
    if assembly.agreements.is_empty() {
        return Err(BrokerError::refused(rtk_types::Outcome::PolicyDenied));
    }
    inspect_assembly(config, assembly).await
}

async fn inspect_assembly(
    config: &BrokerConfig,
    assembly: fresh::Assembly,
) -> BrokerResult<fresh::Inspection> {
    let space = assembly.certificate.offer.statement.proposal.space;
    match offline(
        config,
        Job::Inspect(space, Some(Box::new(assembly)), Default::default()),
    )
    .await?
    {
        Opened::Certified(plan) => Ok(*plan),
        _ => Err(BrokerError::Failed("expected verified appointment")),
    }
}

/// Open the certified successor and close its source. Retry with exactly
/// the same organizer statement after an interruption.
pub async fn open_successor(
    config: &BrokerConfig,
    opening: rtk_proto::Signed<fresh::Opening>,
) -> BrokerResult<rtk_proto::Signed<fresh::Receipt>> {
    match offline(config, Job::Open(Box::new(opening))).await? {
        Opened::Receipt(receipt) => Ok(*receipt),
        _ => Err(BrokerError::Failed("expected successor receipt")),
    }
}

/// Permanently exclude a decision before the signer votes again (§18.4).
pub async fn retire_vote(
    config: &BrokerConfig,
    request: rtk_proto::Signed<crate::succession::RetireVote>,
) -> BrokerResult<rtk_proto::Signed<rtk_delivery::Retirement>> {
    match offline(config, Job::Retire(Box::new(request))).await? {
        Opened::Retired(receipt) => Ok(*receipt),
        _ => Err(BrokerError::Failed("expected retirement receipt")),
    }
}

/// Install both members' decision before the new process serves (§18.4).
pub async fn take_over(
    config: &BrokerConfig,
    decision: crate::succession::Appointment,
) -> BrokerResult<()> {
    match offline(config, Job::Install(Box::new(decision))).await? {
        Opened::Installed => Ok(()),
        _ => Err(BrokerError::Failed("expected appointment")),
    }
}

async fn launch_stores(
    config: &BrokerConfig,
    copied: &mut Option<place::Copied>,
    records: Option<&std::path::Path>,
    job: Job,
) -> BrokerResult<Opened> {
    if config.state.successor.is_some() {
        successor_settings(config, &job)?;
    }
    if matches!(
        &job,
        Job::Serve {
            enrollment: Some(_),
            ..
        }
    ) && config.server.proxy_ca.is_some()
    {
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
                    open(config, primary, journals, false, restored, job).await
                }
                JournalTargets::Separate {
                    authority: JournalTarget::Sqlite { path: a },
                    evidence: JournalTarget::Sqlite { path: e },
                } => {
                    let journals = sqlite_journals(config, a, e, records, copied).await?;
                    let restored = copied.is_some();
                    open(config, primary, journals, false, restored, job).await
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
                    open(config, primary, journals, true, restored, job).await
                }
                JournalTargets::Separate {
                    authority: a @ JournalTarget::Postgres { .. },
                    evidence: e @ JournalTarget::Postgres { .. },
                } => {
                    let journals = pg_journals(config, [a, e], &primary).await?;
                    warn_dependent(&journals);
                    open(config, primary, journals, true, restored, job).await
                }
                JournalTargets::Separate {
                    authority: JournalTarget::Sqlite { path: a },
                    evidence: JournalTarget::Sqlite { path: e },
                } => {
                    let journals = sqlite_journals(config, a, e, records, copied).await?;
                    warn_dependent(&journals);
                    let restored = copied.is_some();
                    open(config, primary, journals, true, restored, job).await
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

/// Fail before any transfer over settings that would otherwise prevent the configured successor
/// from starting after installation.
fn successor_settings(config: &BrokerConfig, job: &Job) -> BrokerResult<()> {
    let dir = &config.state.dir;
    if let Some(witnessing) = own_witnessing(config)?
        && dir
            .canonicalize()
            .is_ok_and(|state| witnessing.retained_heads.starts_with(state))
    {
        return Err(BrokerError::Config(
            "witnessed heads must be retained outside primary state and backups".into(),
        ));
    }
    if let JournalTargets::ObjectStore(store) = config.journal.targets()?
        && store.key.is_none()
        && crate::object_store::seed_directory(config).is_none()
    {
        // Objects carry keys that come from the first server's seed (§19). Only journals that
        // begin here may begin with a new one.
        if !matches!(job, Job::Rebuild(_)) || dir.join("audit.db").exists() {
            return Err(BrokerError::Config(format!(
                "the objects of these journals are authenticated with a key from the broker.seed \
                 of the server that first wrote them, and {} holds none. Name its directory in \
                 state.former_seed, or name the key itself in journal.object_store.key, as \
                 `rtk-broker --export-journal-key` writes it",
                dir.display()
            )));
        }
        BrokerKeys::load_or_create(dir, KT_KEY_NAME)?;
    }
    Ok(())
}

fn own_witnessing(
    config: &BrokerConfig,
) -> BrokerResult<Option<crate::witnessing::JournalWitnessing>> {
    config
        .journal
        .witnessing
        .as_ref()
        .map(|path| witnessing(&config.state_path(path)))
        .transpose()
}

/// The file with the heads that the former server's witnesses signed.
fn former_heads(config: &BrokerConfig) -> Option<std::path::PathBuf> {
    config.state.successor?;
    let path = config.journal.witnessed_heads.as_ref()?;
    Some(config.state_path(path))
}

/// Persist the same declaration as `--restored` before the first broker write. A second
/// restart must not clear it just because the counters have since caught up.
fn notice_rollback(
    config: &BrokerConfig,
    copied: &mut Option<place::Copied>,
    older: bool,
) -> BrokerResult<()> {
    if older && copied.is_none() {
        rtk_env::log::note!(
            Warn,
            rtk_env::log::Step::Storage,
            "embedded broker files have gone backwards, starting as restored"
        );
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
            rtk_store::StoreError::Backend(_) | rtk_store::StoreError::Medium { .. }
                if config.state.embedded => BrokerError::Config(format!(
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

// The two optional services each come from a different assembler (enrollment, the header policy).
async fn open<P, J>(
    config: &BrokerConfig,
    primary: P,
    journals: [BrokerResult<J>; 2],
    postgres: bool,
    restored: bool,
    job: Job,
) -> BrokerResult<Opened>
where
    P: JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if restored && config.state.successor.is_some() {
        return Err(BrokerError::refused(rtk_types::Outcome::Fenced));
    }
    if let Job::Serve {
        enrollment,
        metadata,
    } = job
    {
        return start(
            config, primary, journals, postgres, restored, enrollment, metadata,
        )
        .await
        .map(|running| Opened::Service(Box::new(running)));
    }
    let [authority, evidence] = journals;
    let (authority, evidence) = (authority?, evidence?);
    let recovery = crate::partner_return::Start::read(&primary, &evidence).await?;
    recovery.require_finished(Some(&config.state.dir))?;
    if let Job::ChangeKeys(cluster, check) = job {
        let directory = config.signing_directory();
        let keys = BrokerKeys::load_or_create(&directory, KT_KEY_NAME)?;
        let former = crate::blob::succession::Files::new(
            &config.state.dir,
            config.state.former_seed.as_deref(),
            &keys,
        )?
        .former_keys()?;
        let journals = crate::journal::Journals::new(
            primary,
            authority,
            evidence,
            Arc::new(rtk_crypto::ComputePool::new(
                std::num::NonZeroUsize::MIN,
                std::num::NonZeroUsize::MIN,
            )?),
            tokio_util::task::TaskTracker::new(),
        )
        .with_former(former);
        let now = SystemClock.now();
        let (report, pending) = journals
            .restore(false, false, None, &recovery, None, now)
            .await?;
        if report.mode != ServingMode::Serving || pending.is_some() {
            return Err(BrokerError::refused(rtk_types::Outcome::JournalUnavailable));
        }
        let witnessing = own_witnessing(config)?;
        let mut audit = crate::audit::AuditStore::open(crate::witnessing::audit_database(
            witnessing.as_ref(),
            &config.state.dir,
            former_heads(config).as_deref(),
        )?)?;
        keys.audit_history(&mut audit);
        let mut appointed = Vec::new();
        if config.state.successor.is_some() {
            crate::succession::audit_terms(&journals, &keys, &mut audit).await?;
            if let Some(given) = &cluster {
                // The first node asked the stores already. They hold nothing that is this node's.
                let change = keys.adopt(&directory, given, witnessing.as_ref(), &audit, now)?;
                return Ok(Opened::Changed(Box::new(change)));
            }
            appointed = crate::succession::own_keys::before_change(&journals, &keys).await?;
            if appointed.is_empty() {
                return Err(BrokerError::refused(rtk_types::Outcome::Fenced));
            }
        }
        let cut = everything_vouched(&journals, &keys).await?;
        let pages = crate::succession::own_keys::custody_pages(&journals, &appointed).await?;
        let change = keys.rotate_beside(
            &directory,
            cluster.as_deref(),
            witnessing.as_ref(),
            audit,
            &cut,
            crate::keys::Words { appointed, pages },
            now,
            check,
        )?;
        change.verify()?;
        return Ok(Opened::Changed(Box::new(change)));
    }
    let mut keys = BrokerKeys::load_or_create(&config.signing_directory(), KT_KEY_NAME)?;
    // Taken over without stores, this server starts a record of its own, and continues no other.
    let first = matches!(job, Job::Rebuild(_)) || crate::succession::lost::any_kept(config);
    if first {
        crate::keys::load_or_create_seed(&config.state.dir.join("member-feed.key"))?;
    }
    keys.recover_member_projection(&config.state.dir)?;
    let heads = former_heads(config);
    let file = crate::witnessing::audit_database(
        own_witnessing(config)?.as_ref(),
        &config.state.dir,
        heads.as_deref(),
    )?;
    if !first && !file.is_file() {
        return Err(BrokerError::Failed("missing original signed audit log"));
    }
    let mut audit = crate::audit::AuditStore::open(file)?;
    let files = crate::blob::succession::Files::new(
        &config.state.dir,
        config.state.former_seed.as_deref(),
        &keys,
    )?;
    let compute = Arc::new(rtk_crypto::ComputePool::new(
        std::num::NonZeroUsize::MIN,
        std::num::NonZeroUsize::MIN,
    )?);
    let journals = crate::journal::Journals::new(
        primary,
        authority,
        evidence,
        compute,
        tokio_util::task::TaskTracker::new(),
    )
    .with_former(files.former_keys()?);
    let witnessed = match &heads {
        Some(path) => {
            let witnessed: crate::WitnessedHeads = decode(&read(path)?)?;
            crate::witnessing::verify_former_audit(
                &audit,
                path,
                &witnessed,
                &journals.former,
                SystemClock.now(),
            )?;
            Some(witnessed)
        }
        None => None,
    };
    let (report, pending) = journals
        .restore(
            false,
            false,
            None,
            &recovery,
            witnessed.as_ref(),
            SystemClock.now(),
        )
        .await?;
    if first && witnessed.is_some() && report.mode != ServingMode::Serving {
        return Err(BrokerError::Config(
            "journal.witnessed_heads names what the lost server's journals held, and the journals \
             here began without it. Remove it. What can still be read of a lost journal goes in \
             with the former server's configuration"
                .into(),
        ));
    }
    if report.mode != ServingMode::Serving || pending.is_some() {
        return Err(BrokerError::refused(rtk_types::Outcome::JournalUnavailable));
    }
    recovery
        .check_start(&journals.primary, &journals.evidence, false)
        .await?;
    match job {
        Job::Rebuild(rebuild) => {
            let Rebuild {
                report,
                former,
                home,
            } = *rebuild;
            let found = match former {
                Some(former) => Some(lost_journal(&former, &report.statement).await?),
                None => None,
            };
            let offer = crate::succession::lost::take(
                &journals,
                &keys,
                config,
                report,
                found,
                home,
                SystemClock.now(),
            )
            .boxed()
            .await?;
            Ok(Opened::Offer(Box::new(offer), None))
        }
        Job::Inspect(space, submitted, selection) => {
            if let Some(kept) = crate::succession::lost::kept(config, &keys, space)? {
                let path = config
                    .signing_directory()
                    .join(format!("members-{space}.rce"));
                let mut prior = fresh::accepted(&path, &keys, space)?;
                if let Some(saved) = &prior
                    && crate::succession::was_retired(&journals.primary, &saved.plan.statement)
                        .await?
                {
                    prior = None;
                }
                let Some(assembly) = submitted else {
                    let destination = prior.map(|accepted| accepted.plan.destination);
                    return Ok(Opened::Offer(Box::new(kept.offer), destination));
                };
                let now = SystemClock.now();
                let (plan, devices) = crate::succession::lost::verify(&kept, &assembly)?;
                if crate::succession::was_retired(&journals.primary, &plan.statement).await? {
                    return Err(BrokerError::refused(rtk_types::Outcome::Fenced));
                }
                if !assembly.agreements.is_empty() {
                    let repeated = match &prior {
                        Some(prior) if prior.plan != plan => {
                            return Err(BrokerError::refused(rtk_types::Outcome::CasConflict));
                        }
                        Some(prior) => prior.assembly.agreements == assembly.agreements,
                        None => false,
                    };
                    if !repeated {
                        plan.verify_agreements(&devices, &assembly.agreements, now)?;
                        let record = fresh::Accepted {
                            plan: plan.clone(),
                            assembly: (*assembly).clone(),
                            at: now,
                        };
                        let receipt = rtk_proto::Signed::sign(record, keys.signing())?;
                        crate::witnessing::persist(&path, &crate::wire::encode(&receipt)?)?;
                    }
                }
                let work = crate::succession::lost::work(
                    &kept.offer.statement,
                    &plan,
                    &assembly.agreements,
                    &keys,
                    now,
                )?;
                let signed = rtk_proto::Signed::sign(work, keys.signing())?;
                return Ok(Opened::Certified(Box::new((plan, vec![signed]))));
            }
            let path = config
                .signing_directory()
                .join(format!("members-{space}.rce"));
            let mut prior = fresh::accepted(&path, &keys, space)?;
            if let Some(saved) = &prior
                && crate::succession::was_retired(&journals.primary, &saved.plan.statement).await?
            {
                prior = None;
            }
            let destination = prior.as_ref().map(|a| a.plan.destination);
            let (mut offer, policy, devices, signers) = crate::succession::inspect(
                &journals,
                space,
                &keys,
                SystemClock.now(),
                &mut audit,
                &files,
                submitted.as_deref().map(|a| &a.certificate),
            )
            .await?;
            if let Some(assembly) = submitted {
                if let Some(first) = assembly.certificate.ballots.first()
                    && crate::succession::was_retired(
                        &journals.primary,
                        &first.vote.statement.decision,
                    )
                    .await?
                {
                    return Err(BrokerError::refused(rtk_types::Outcome::Fenced));
                }
                let held = &assembly.certificate.offer.statement;
                if held.proposal != offer.proposal || held.epoch != offer.epoch {
                    return Err(BrokerError::refused(rtk_types::Outcome::Fenced));
                }
                let now = offer.checked_at;
                let (plan, accepted) = journals
                    .compute()
                    .submit(move || -> BrokerResult<_> {
                        let plan = assembly.certificate.verify(&policy, &devices, &signers)?;
                        if assembly.agreements.is_empty() {
                            return Ok((plan, None));
                        }
                        if let Some(previous) = prior {
                            if previous.plan != plan {
                                return Err(BrokerError::refused(rtk_types::Outcome::CasConflict));
                            }
                            if previous.assembly.agreements == assembly.agreements {
                                // The persisted receipt dates the approvals. A
                                // reply lost before expiry is still retrievable.
                                plan.verify_agreements(
                                    &devices,
                                    &assembly.agreements,
                                    previous.at,
                                )?;
                                return Ok((plan, None));
                            }
                        }
                        plan.verify_agreements(&devices, &assembly.agreements, now)?;
                        let record = fresh::Accepted {
                            plan: plan.clone(),
                            assembly: *assembly,
                            at: now,
                        };
                        Ok((plan, Some(record)))
                    })?
                    .await??;
                let mut work =
                    fresh::original_work(&journals.evidence, offer.proposal.evidence, &plan)
                        .await?;
                work.changes = keys.as_named(&plan.statement.new_broker)?.since;
                let signed = journals
                    .compute()
                    .submit(move || -> BrokerResult<_> {
                        let signed = work
                            .pages()
                            .into_iter()
                            .map(|page| rtk_proto::Signed::sign(page, keys.signing()))
                            .collect::<Result<Vec<_>, _>>()?;
                        if let Some(record) = accepted {
                            let receipt = rtk_proto::Signed::sign(record, keys.signing())?;
                            crate::witnessing::persist(&path, &crate::wire::encode(&receipt)?)?;
                        }
                        Ok(signed)
                    })?
                    .await??;
                return Ok(Opened::Certified(Box::new((plan, signed))));
            }
            offer.proposal.selection.attempt = selection.attempt;
            if !selection.voters.is_empty() {
                offer.proposal.selection.voters = selection.voters;
            }
            offer.proposal.statement(&policy, &devices)?;
            let signed = journals
                .compute()
                .submit(move || rtk_proto::Signed::sign(offer, keys.signing()))?
                .await??;
            Ok(Opened::Offer(Box::new(signed), destination))
        }
        Job::Open(opening) => {
            let path = config
                .signing_directory()
                .join(format!("members-{}.rce", opening.statement.source));
            let source = opening.statement.source;
            if let Some(kept) = crate::succession::lost::kept(config, &keys, source)? {
                crate::succession::lost::open(
                    &journals,
                    &keys,
                    &kept,
                    fresh::accepted(&path, &keys, source)?,
                    &partner_homes(config)?,
                    (*opening).clone(),
                    SystemClock.now(),
                )
                .boxed()
                .await?;
            }
            let receipt = crate::succession::switch::open(
                &journals,
                &keys,
                &SystemClock,
                &mut audit,
                &files,
                &path,
                &partner_homes(config)?,
                *opening,
            )
            .boxed()
            .await?;
            Ok(Opened::Receipt(Box::new(receipt)))
        }
        Job::Retire(request) => {
            let space = request.statement.0.statement.decision.space;
            let kept = crate::succession::lost::kept(config, &keys, space)?;
            let receipt = crate::succession::retire_vote(&journals, &keys, kept.as_ref(), *request)
                .boxed()
                .await?;
            Ok(Opened::Retired(Box::new(receipt)))
        }
        Job::Install(decision) => {
            let leases = Leases::single(keys.broker_id());
            crate::succession::start(
                &journals,
                &leases,
                &keys,
                Some(*decision),
                &SystemClock,
                &mut audit,
                &files,
            )
            .await?;
            Ok(Opened::Installed)
        }
        Job::Serve { .. } | Job::ChangeKeys(..) => {
            Err(BrokerError::Failed("expected offline action"))
        }
    }
}

/// Every position and journal head that this stopped server's key stands for ([`crate::cut`]).
async fn everything_vouched<P, J>(
    journals: &crate::journal::Journals<P, J>,
    keys: &BrokerKeys,
) -> BrokerResult<crate::cut::Cut>
where
    P: JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    use crate::cut::{Cut, CutItem, Vouched};
    let mut vouched = Vec::new();
    let mut scopes = journals.authority.scopes().await?;
    scopes.extend(journals.evidence.scopes().await?);
    scopes.sort_unstable();
    scopes.dedup();
    for scope in scopes {
        for (head, of) in [
            (
                journals.authority.head(scope).await?,
                Vouched::Authority as fn(_) -> _,
            ),
            (journals.evidence.head(scope).await?, Vouched::Evidence),
        ] {
            if head.position != 0 {
                vouched.push(of(head));
            }
        }
        let rtk_proto::Scope::Space(space) = scope else {
            continue;
        };
        let mut next = rtk_types::Seq(1);
        loop {
            let page = journals.primary.read_space_from(space, next, 256).await?;
            let Some(last) = page.last() else {
                break;
            };
            next = rtk_types::Seq(last.seq.0 + 1);
            for row in page {
                let record = crate::wire::LogRecord::decode(&row.ciphertext)?;
                vouched.push(Vouched::Item(CutItem {
                    space,
                    seq: row.seq,
                    generation: row.generation,
                    digest: record.digest()?,
                    at: record.accepted_at(),
                    epoch: match &record {
                        crate::wire::LogRecord::Message(m) => m.epoch,
                        crate::wire::LogRecord::Commit(c) => c.epoch,
                        crate::wire::LogRecord::Notice(n) => n.epoch,
                    },
                }));
            }
        }
    }
    Ok(Cut::new(keys.verifying_key(), vouched))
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
    let signing = config.signing_directory();
    let mut keys = BrokerKeys::load_or_create(&signing, KT_KEY_NAME)?;
    if config.state.successor.is_some() && config.lease != LeaseConfig::Single {
        keys.join_cluster(&signing)?;
        crate::cluster_node::require_files(&config.state.dir)?;
    }
    let holder = keys.node_id();
    #[cfg(feature = "ohttp")]
    let appointed = keys.broker_id();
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
            let holder = keys.member_id();
            if !members.contains(&holder) {
                return Err(BrokerError::Config(format!(
                    "`members` of [lease] does not name this broker. Its member ID is {}, and its \
                     key for `[[federation.peers]]` of the others is {}",
                    data_encoding::HEXLOWER.encode(holder.as_bytes()),
                    data_encoding::HEXLOWER.encode(&keys.node_signing().verifying_key().to_bytes())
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
    let leases = leases.led(&keys)?;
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
        signing,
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
    .bounds(config.security_bounds()?)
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
    let broker = if config.state.successor.is_some() {
        broker
            .surviving_files(config.state.dir.clone())
            .former_seed(config.state.former_seed.clone())
            .former_heads(former_heads(config))
    } else {
        broker
    };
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
                        c.utc_day == day.utc_day && c.broker == *appointed.as_bytes() && !c.revoked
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
        Some(settings) => broker
            .federation(settings)
            .stand_ins(stand_ins(config.federation.as_ref())?),
        None => broker,
    };
    let broker = broker.replacements(replacements(config)?);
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
            rtk_env::log::note!(Warn, rtk_env::log::Step::Journal, "the KT log is not complete: its bootstrap entries wait for a start");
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
                        rtk_env::log::note!(Warn, rtk_env::log::Step::Journal, "a bootstrap_kt file names a device that came with a recovery code: it is listed on the operator's word alone, and this broker tells nobody of that recovery", principal);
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
        stood_down: broker.lead_lost(),
        local_addr,
        broker_id,
        report,
        copied: None,
        held: None,
        personal: None,
        stop: Box::new(move || Box::pin(async move { broker.shutdown().await })),
    })
}
