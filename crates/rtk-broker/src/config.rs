//! The broker's TOML configuration and the bounded operational limits it sets.
//!
//! Configuration never holds a secret value (architecture §3.1 rule 10): TLS keys, the broker's
//! key seed and database credentials live in files the configuration names, and a PostgreSQL
//! connection string that carries a password is refused.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use rtk_types::DurationMs;
use serde::{Deserialize, Serialize};

use crate::error::{BrokerError, BrokerResult};

/// The operator explicitly publishes this root-signed list (§18.1).
pub const PUBLIC_PARTNERS: &str = "public-partner-orgs.rce";
pub const PARTNER_LIST_PATH: &str = "/v1/partner-orgs";
pub const MAX_PARTNER_LIST: usize = 1024 * 1024;

/// The whole configuration file.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrokerConfig {
    // A direct start can read the old file before it waits for a journal move.
    #[serde(skip)]
    source: Option<PathBuf>,
    /// Unnumbered operator files use the original grammar.
    #[serde(default)]
    pub format_version: Option<u32>,
    /// Operator limits for the broker's outgoing webhooks.
    #[serde(default)]
    pub webhooks: WebhookConfig,
    /// Directory subjects suppressed by this operator (§13.3), including later revisions.
    #[serde(default)]
    pub suppressed_cards: Vec<rtk_proto::CardSubject>,
    /// Network listener and TLS.
    pub server: ServerConfig,
    /// Where the broker keeps its key seed and local databases.
    pub state: StateConfig,
    /// The primary store.
    pub store: StoreConfig,
    /// The authority and execution-evidence journals.
    #[serde(default)]
    pub journal: JournalConfig,
    /// The sequencer lease coordinator.
    #[serde(default)]
    pub lease: LeaseConfig,
    /// Bounded operational limits.
    #[serde(default)]
    pub limits: Limits,
    /// The security bounds this server is held to where they differ from the shipped ones (§3.9),
    /// written as in a daemon's configuration: `kt-max-staleness` for the logs of partners' orgs and
    /// `dedup-retention` for the events of webhooks it takes in for members.
    #[serde(default)]
    pub bounds: std::collections::BTreeMap<rtk_types::Param, String>,
    /// Rate limits and abuse controls (§13.3).
    #[serde(default)]
    pub rate: RateLimits,
    /// Pinned org roots the broker authenticates principals against.
    #[serde(default)]
    pub trust: TrustConfig,
    /// The operator statement this broker publishes (§3.8).
    pub operator: OperatorConfig,
    /// Content-free push providers.
    #[serde(default)]
    pub push: PushConfig,
    /// Peering with other brokers (§18), when this broker federates.
    pub federation: Option<FederationConfig>,
    /// Servers that took single conversations over (§18.4). Readers of a copy ask them through
    /// this server whether the original was deleted (§8.8).
    #[serde(default)]
    pub replacements: Vec<Replacement>,
    /// Automatic HTTP-01 certificate renewal (§4.9, §5); paths resolve under state.dir.
    #[cfg(feature = "acme")]
    pub acme: Option<rtk_net::renewal::AcmeConfig>,
    #[cfg(not(feature = "acme"))]
    pub acme: Option<toml::Value>,
    /// Daily gateway seeds and public broker origin for anonymous OHTTP reads (§5, A4).
    pub oblivious_gateway: Option<ObliviousGatewayConfig>,
}

impl BrokerConfig {
    /// Parse a configuration file's text.
    pub fn parse(text: &str) -> BrokerResult<Self> {
        let config: BrokerConfig =
            toml::from_str(text).map_err(|e| BrokerError::Config(e.message().to_owned()))?;
        config.validate()?;
        Ok(config)
    }

    /// Read and parse the configuration at `path`.
    pub fn load(path: &Path) -> BrokerResult<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| BrokerError::Config(format!("cannot read {}: {e}", path.display())))?;
        let mut config = Self::parse(&text)?;
        config.source = Some(path.to_owned());
        // A personal broker.toml travels with the installation. A separate
        // authority/enrollment-broker.toml intentionally lives elsewhere.
        if config.state.embedded && path.ends_with("broker.toml") {
            let directory = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let named = &config.state.dir;
            let reason = match crate::place::same_directory(directory, named) {
                Ok(true) => return Ok(config),
                Ok(false) => "different folder".to_owned(),
                Err(error) => error.to_string(),
            };
            return Err(BrokerError::Config(format!(
                "{} names {} in [state] dir ({reason}). Set dir to the absolute path of {} before starting this installation. {}",
                path.display(),
                named.display(),
                directory.display(),
                crate::place::advice(directory)
            )));
        }
        Ok(config)
    }

    /// Check the journal selection again under the state directory lock.
    pub(crate) fn check_journals(&self) -> BrokerResult<()> {
        if let Some(path) = &self.source
            && Self::load(path)?.journal.targets()? != self.journal.targets()?
        {
            rtk_env::log::note!(
                Refused,
                rtk_env::log::Step::Broker,
                "the configured journals changed while waiting for the broker lock",
                object_store = self.journal.object_store.is_some()
            );
            return Err(BrokerError::Config(
                "the journals changed, restart with the current configuration".into(),
            ));
        }
        Ok(())
    }

    /// The security bounds that `[bounds]` states. One that this server follows nothing of is refused,
    /// so that no setting is without effect.
    pub fn security_bounds(&self) -> BrokerResult<rtk_types::SecurityBounds> {
        use rtk_types::Param;
        let mut chosen = rtk_types::SecurityBounds::default();
        for (parameter, text) in &self.bounds {
            if !matches!(parameter, Param::KtMaxStaleness | Param::DedupRetention) {
                return Err(BrokerError::Config(format!(
                    "bounds.{parameter}: the server follows no setting of this bound; remove it"
                )));
            }
            let value = parameter.read(text).ok_or_else(|| {
                BrokerError::Config(format!("bounds.{parameter} is no value with a unit"))
            })?;
            chosen
                .set(*parameter, value)
                .map_err(|outcome| BrokerError::Config(format!("bounds: {outcome}")))?;
        }
        Ok(chosen)
    }

    fn validate(&self) -> BrokerResult<()> {
        match self.format_version {
            None | Some(1) => {}
            Some(0) => return Err(BrokerError::Config("invalid configuration format".into())),
            Some(_) => {
                return Err(
                    rtk_store::StoreError::Newer("This broker configuration".into()).into(),
                );
            }
        }
        self.limits.validate()?;
        self.security_bounds()?;
        if self
            .operator
            .backup_retention_days
            .is_some_and(|days| days > rtk_kt::StorageDeclaration::MAX_DAYS)
        {
            return Err(BrokerError::Config(
                "operator.backup_retention_days must be between 0 and 36525".into(),
            ));
        }
        rtk_kt::validate_gateway_configs(&self.operator.gateway_configs)
            .map_err(|_| BrokerError::Config("invalid daily gateway configurations".into()))?;
        if self.oblivious_gateway.is_some()
            && !self.operator.roles.contains(&rtk_kt::OperatorRole::Gateway)
        {
            return Err(BrokerError::Config(
                "the OHTTP gateway role must be declared".into(),
            ));
        }
        let JournalConfig {
            authority,
            evidence,
            object_store,
            ..
        } = &self.journal;
        if matches!(self.store, StoreConfig::Postgres { .. })
            && authority.is_none()
            && evidence.is_none()
            && object_store.is_none()
        {
            return Err(BrokerError::Config(
                "a broker on PostgreSQL keeps its journals in a second PostgreSQL cluster that \
                 shares nothing with the first: name one database there in [journal.authority] and \
                 another in [journal.evidence]. An object store in [journal.object_store] is the \
                 alternative"
                    .into(),
            ));
        }
        match self.journal.targets()? {
            JournalTargets::ObjectStore(store) => {
                if store.key.is_none() && self.lease != LeaseConfig::Single {
                    return Err(BrokerError::Config(format!(
                        "the brokers of a cluster share their object-store journals, so \
                         journal.object_store.key must name the same key on every node. {MAKE_KEY}"
                    )));
                }
            }
            JournalTargets::Separate {
                authority,
                evidence,
            } => {
                for target in [authority, evidence] {
                    if let JournalTarget::Postgres { conninfo, .. } = target {
                        refuse_password(conninfo)?;
                    }
                }
                if authority == evidence {
                    return Err(BrokerError::Config(
                        "the authority and evidence journals must be separate stores".into(),
                    ));
                }
            }
        }
        if let StoreConfig::Postgres { conninfo, .. } = &self.store {
            refuse_password(conninfo)?;
        }
        if self.server.proxy_ca.is_some() && self.server.client_ca.is_some() {
            return Err(BrokerError::Config(
                "client certificates end at the reverse proxy: set proxy_ca or client_ca".into(),
            ));
        }
        {
            let (path, spaces) = match &self.store {
                StoreConfig::Sqlite { path, spaces } => (Some(path), spaces),
                StoreConfig::Postgres { spaces, .. } => (None, spaces),
            };
            let mut seen = std::collections::BTreeSet::new();
            for entry in spaces {
                if !seen.insert(entry.space) {
                    return Err(BrokerError::Config(format!(
                        "{} is stored in two ways",
                        entry.space
                    )));
                }
                if path.is_none() && entry.database.is_some() {
                    return Err(BrokerError::Config("database files require SQLite".into()));
                }
                if path.is_some() && entry.database.as_ref() == path {
                    return Err(BrokerError::Config(format!(
                        "{} already uses the shared database; name a database of its own",
                        entry.space
                    )));
                }
            }
        }
        if let LeaseConfig::Postgres { conninfo, .. } = &self.lease {
            refuse_password(conninfo)?;
        }
        Ok(())
    }

    /// Resolve a path from the configuration against the state directory.
    pub fn signing_directory(&self) -> PathBuf {
        self.state.successor.map_or_else(
            || self.state.dir.clone(),
            |n| self.state.dir.join(format!("sequencer-{n}")),
        )
    }
    pub fn state_path(&self, path: &Path) -> PathBuf {
        if path.is_absolute() {
            path.to_owned()
        } else {
            self.state.dir.join(path)
        }
    }
}

fn refuse_password(conninfo: &str) -> BrokerResult<()> {
    let lowered = conninfo.to_ascii_lowercase();
    if lowered.contains("password") || lowered.contains(":@") || lowered.contains("passfile") {
        return Err(BrokerError::Config(
            "a database connection string must not carry a password. Name a TLS client certificate \
             beside it: client = { tls_cert = \"broker.pem\", tls_key = \"broker.key\" }"
                .into(),
        ));
    }
    Ok(())
}

/// OHTTP gateway serving uses exactly the daily keys named by the operator statement.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObliviousGatewayConfig {
    /// KT requests per declared relay egress address, including misses (§13.3).
    #[serde(default)]
    pub relay_lookups: std::collections::BTreeMap<std::net::IpAddr, Rate>,
    pub broker_origin: String,
    pub seeds: Vec<DailyGatewaySeed>,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DailyGatewaySeed {
    pub utc_day: u64,
    pub seed_file: PathBuf,
}

/// Destination policy for webhook challenges, ping and member delivery (§17.3).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WebhookConfig {
    /// Empty allows all otherwise eligible public HTTPS origins.
    pub allowed_origins: Vec<String>,
    /// Takes precedence over the allowed list.
    pub denied_origins: Vec<String>,
    /// Local bind address, with no fallback.
    pub source_address: Option<std::net::IpAddr>,
}

/// The TLS listener.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// The address to listen on.
    pub listen: SocketAddr,
    /// The certificate chain (PEM).
    pub tls_cert: PathBuf,
    /// The PKCS#8 private key (PEM).
    pub tls_key: PathBuf,
    /// Browser `Origin` values allowed to open sessions; empty refuses every browser.
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    /// The CA (PEM) of the TLS-terminating reverse proxy the broker sits behind, if any. The
    /// listener then accepts only connections authenticated with a client certificate from it,
    /// and session proofs carry no TLS exporter (it would bind only to the proxy): the
    /// session-key proof of possession carries the authentication (§4.9).
    pub proxy_ca: Option<PathBuf>,
    /// The CA (PEM) whose client certificates every connection must present, for a sequencer
    /// that serves its own local network over mutually authenticated TLS (§5.1). Sessions keep
    /// their TLS exporter binding. Not together with `proxy_ca`.
    #[serde(default)]
    pub client_ca: Option<PathBuf>,
}

/// Broker state.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateConfig {
    /// A fresh signing-key directory below the same surviving server state.
    /// The original server omits this. Each replacement takes a new number.
    pub successor: Option<std::num::NonZeroU32>,
    /// The directory holding the former server's `broker.seed` if that no longer lies in `dir`.
    /// A replacement needs it once, while it is installed, to take over the attachments of
    /// earlier messages (§18.4). Without it they are withheld and the rest goes on.
    #[serde(default)]
    pub former_seed: Option<PathBuf>,
    /// The directory holding `broker.seed` and relative database paths.
    pub dir: PathBuf,
    /// RCE-encoded principal KT entries installed by an operator before first service use.
    /// It is the operator's own word: a device in it that came with a recovery code is listed although
    /// this broker announced that recovery to nobody (§4.6).
    #[serde(default)]
    pub bootstrap_kt: Vec<PathBuf>,
    /// The members of its spaces operate this broker, and its KT log has no independent
    /// witness (§5.1, §7.6): the broker dates its own checkpoints.
    #[serde(default)]
    pub member_operated_log: bool,
    /// This broker runs inside a member's own daemon (§5.1). Restored without independent journals,
    /// it still lets messages flow; a server for others leaves this out and does not.
    #[serde(default)]
    pub embedded: bool,
    /// Optional root outside personal server backups (§19).
    pub progress_dir: Option<PathBuf>,
    /// Set for one start by [`crate::accept_loss`], and by no configuration file.
    #[serde(skip)]
    pub(crate) acceptance: Option<crate::journal::Acceptance>,
}

/// How one hot space is stored apart from the others (§15.2).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpaceStore {
    /// The space.
    pub space: rtk_types::SpaceId,
    /// Its own database file, with its own writer. The space moves there when this broker next
    /// acquires its lease and stays there from then on, with or without this entry; it is never
    /// moved back into a database it left. Every database belongs in the same backup.
    #[serde(default)]
    pub database: Option<PathBuf>,
    /// Its share of its database's writer, relative to 1 for every other space.
    #[serde(default = "default_weight")]
    pub weight: std::num::NonZeroU16,
}

fn default_weight() -> std::num::NonZeroU16 {
    std::num::NonZeroU16::MIN
}

/// The TLS certificate a PostgreSQL server knows the broker by, in place of a password. Both files
/// are read for each connection, so they can be renewed in place.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientCertificate {
    /// The certificate chain (PEM).
    pub tls_cert: PathBuf,
    /// The owner-only PKCS#8 private key (PEM).
    pub tls_key: PathBuf,
}

/// The primary store.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "backend", rename_all = "kebab-case", deny_unknown_fields)]
pub enum StoreConfig {
    /// SQLite in WAL mode, one writer per database.
    Sqlite {
        /// The database file (relative paths resolve against the state directory).
        path: PathBuf,
        /// Spaces with a database or a writer share of their own (§15.2).
        #[serde(default)]
        spaces: Vec<SpaceStore>,
    },
    /// PostgreSQL under the §19 fencing construction, over TLS 1.3.
    Postgres {
        /// A `tokio-postgres` connection string without a password.
        conninfo: String,
        /// The CA certificate (PEM) the server's certificate must chain to.
        ca: PathBuf,
        /// The certificate the broker shows that server.
        #[serde(default)]
        client: Option<ClientCertificate>,
        /// Relative shares of sequenced writer admission (§15.2).
        #[serde(default)]
        spaces: Vec<SpaceStore>,
    },
}

/// The two journals: either both in one object store, or each in the store named for it.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalConfig {
    /// The authority journal (§19), unless an object store holds both.
    #[serde(default)]
    pub authority: Option<JournalTarget>,
    /// The execution-evidence journal (§10.3), unless an object store holds both.
    #[serde(default)]
    pub evidence: Option<JournalTarget>,
    /// The object store that holds both journals (§25 C3).
    #[serde(default)]
    pub object_store: Option<ObjectStoreConfig>,
    /// The journals' last witnessed heads (an RCE-encoded [`crate::WitnessedHeads`]), kept apart
    /// from the broker, to check the journals against at start (§19).
    #[serde(default)]
    pub witnessed_heads: Option<PathBuf>,
    /// The public witness policy and network, and the external retention path, for the periodic
    /// driver: a `.json` file, or RCE.
    #[serde(default)]
    pub witnessing: Option<PathBuf>,
}

/// Where a valid configuration keeps the journals.
#[derive(PartialEq, Eq)]
pub(crate) enum JournalTargets<'a> {
    ObjectStore(&'a ObjectStoreConfig),
    Separate {
        authority: &'a JournalTarget,
        evidence: &'a JournalTarget,
    },
}

impl JournalConfig {
    pub(crate) fn targets(&self) -> BrokerResult<JournalTargets<'_>> {
        match (&self.authority, &self.evidence, &self.object_store) {
            (None, None, Some(store)) => Ok(JournalTargets::ObjectStore(store)),
            (Some(authority), Some(evidence), None) => Ok(JournalTargets::Separate {
                authority,
                evidence,
            }),
            _ => Err(BrokerError::Config(
                "name either [journal.object_store], which holds both journals, or both \
                 [journal.authority] and [journal.evidence]"
                    .into(),
            )),
        }
    }
}

/// An S3-compatible object store holding both journals, under `<endpoint>/authority` and
/// `<endpoint>/evidence` (§25 C3). The store must offer conditional writes, versioning and
/// compliance-mode object locks: the broker probes for them at every start. It cannot probe who
/// else holds the primary's storage, credentials or backups, or where a write is durable, so
/// the operator states those facts here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectStoreConfig {
    /// The bucket and any prefix, as a path-style `https` URL.
    pub endpoint: String,
    /// The region requests are signed for.
    pub region: String,
    /// The owner-only file holding the access-key ID, the secret access key and an optional
    /// session token, one per line. It is read for each request, so it can be rotated in place.
    pub credentials: PathBuf,
    /// The owner-only file with the key the journals' objects are authenticated with, as 64 hex
    /// digits. The brokers of a cluster share their journals and so this key; a single broker
    /// needs none, because it derives one from its seed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<PathBuf>,
    /// The CA (PEM) the store's certificate chains to; the public roots when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<PathBuf>,
    /// The addresses of a store on a private network, which are otherwise refused (§17.3).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<std::net::IpAddr>,
    /// How long each written version stays locked, in days: at least the operator's
    /// `backup_retention_days` + 7.
    pub retention_days: u64,
    /// The distinct failure domains that durably hold a write before the store acknowledges it.
    pub synchronous_ack_domains: std::collections::BTreeSet<String>,
    /// What the primary store uses.
    pub primary: rtk_store::StoreResources,
    /// What this object store uses. It may share nothing with the primary.
    pub journal: rtk_store::StoreResources,
}

impl ObjectStoreConfig {
    /// The longest backup retention the lock covers (§25 C3). Only the operator knows the actual policy.
    pub fn backup_retention_days(&self) -> u64 {
        self.retention_days.saturating_sub(7)
    }
}

/// One journal store.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(tag = "backend", rename_all = "kebab-case", deny_unknown_fields)]
pub enum JournalTarget {
    /// A local SQLite journal; never independent (restores over it fail closed).
    Sqlite {
        /// The database file.
        path: PathBuf,
    },
    /// A PostgreSQL journal; independent only on a separate cluster with a synchronous quorum.
    Postgres {
        /// A `tokio-postgres` connection string without a password.
        conninfo: String,
        /// The CA certificate (PEM).
        ca: PathBuf,
        /// The certificate the broker shows that server.
        #[serde(default)]
        client: Option<ClientCertificate>,
    },
}

/// Where the key file of a cluster's object-store journals comes from.
pub(crate) const MAKE_KEY: &str = "If a single broker already wrote these journals, export the key \
     they carry with `rtk-broker --export-journal-key STATE_DIR journal.key`. For new journals make \
     one with `(umask 077; openssl rand -hex 32 > journal.key)`. Copy the file to each node, but \
     never into the bucket";

/// The sequencer lease coordinator (§18.3).
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(tag = "coordinator", rename_all = "kebab-case", deny_unknown_fields)]
pub enum LeaseConfig {
    /// One broker sequences every space it serves; each start is a new acquisition.
    #[default]
    Single,
    /// Consensus-backed leases over the pinned peer connections. Every node lists the same
    /// broker IDs; the lexicographically first node initializes the durable group once.
    Raft {
        /// Hex broker IDs (SHA-256 of each member's broker signing key), including this broker.
        members: Vec<String>,
        /// Hex broker IDs of members that are gone for good, whose places `members` gives to
        /// others. The majority of the rest takes them out; they are never listened to again.
        #[serde(default)]
        former: Vec<String>,
        /// Local durable Raft state; never shared between members.
        path: PathBuf,
        /// Lease duration; renewals require the Raft majority.
        #[serde(default = "default_lease_ttl")]
        ttl_ms: u64,
    },
    /// A lease row per space in PostgreSQL, renewed while held.
    Postgres {
        /// A `tokio-postgres` connection string without a password.
        conninfo: String,
        /// The CA certificate (PEM).
        ca: PathBuf,
        /// The certificate the broker shows that server.
        #[serde(default)]
        client: Option<ClientCertificate>,
        /// How long an unrenewed lease stays valid.
        #[serde(default = "default_lease_ttl")]
        ttl_ms: u64,
    },
}

fn default_lease_ttl() -> u64 {
    10_000
}

/// Bounded operational limits. Every channel and buffer in the broker is sized from these.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    /// The largest encoded frame or frame batch accepted.
    pub max_frame_bytes: usize,
    /// The largest HTTPS request body accepted.
    pub max_body_bytes: usize,
    /// TLS plus session handshake deadline.
    pub handshake_timeout_ms: u64,
    /// A connection that sends nothing for this long is closed.
    pub idle_timeout_ms: u64,
    /// A send to a slow client that does not complete in this time closes the connection.
    pub write_timeout_ms: u64,
    /// How long a session lasts before it must be re-established.
    pub session_ttl_ms: u64,
    /// The bounded replay window for HTTPS request proofs (§4.9).
    pub replay_window_ms: u64,
    /// Nonces remembered per session within the replay window.
    pub nonce_cache: usize,
    /// Concurrent connections.
    pub max_connections: usize,
    /// Pending requests in a space actor's mailbox before `overloaded`.
    pub space_mailbox: usize,
    /// Accepted messages awaiting fan-out before `overloaded` (the sequencer queue limit).
    pub space_queue_limit: usize,
    /// Undelivered pointers queued for one recipient before it switches to catch-up (§15.2).
    pub recipient_queue_limit: usize,
    /// Live deliveries buffered per connection before it is moved to catch-up reads.
    pub subscription_buffer: usize,
    /// Items read per catch-up page.
    pub catch_up_page: usize,
    /// The delay `overloaded` asks the sender to wait.
    pub retry_after_ms: u64,
    /// The largest request hop count accepted (§6.4).
    pub max_hops: u32,
    /// How long a join request may wait for a decision (§13.9).
    pub airlock_window_ms: u64,
    /// Maximum claim lease length (§14.2). Longer requests are refused, never silently shortened.
    pub claim_lease_ms: u64,
    /// A long-poll waits at most this long.
    pub long_poll_ms: u64,
    /// Bounded compute pool threads (0: available parallelism).
    pub compute_threads: usize,
    /// Bounded compute pool queue.
    pub compute_queue: usize,
    /// Wake coalescing window per recipient (§11.5).
    pub wake_window_ms: u64,
    /// Wakes a sender may cause per window (§11.5).
    pub wake_sender_budget: u32,
    /// Wakes a recipient may receive per window (§11.5).
    pub wake_recipient_budget: u32,
    /// The wake budget window.
    pub wake_budget_window_ms: u64,
    /// The most ciphertext chunks one attachment may have (each at most a frame).
    pub max_blob_chunks: u32,
    /// Jobs each worker pool (webhooks, bridges, notify, links) runs at once (§15.1).
    pub pool_workers: usize,
    /// Jobs each worker pool holds waiting before `overloaded`.
    pub pool_queue: usize,
    /// Places in a pool (running or waiting) one sink, platform or link may hold.
    pub pool_per_sink: usize,
}

/// Default request ancestry limit for spaces and sequencers (§6.4).
pub const DEFAULT_MAX_HOPS: u32 = 8;

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_frame_bytes: 1 << 20,
            max_body_bytes: 4 << 20,
            handshake_timeout_ms: 10_000,
            idle_timeout_ms: 120_000,
            write_timeout_ms: 10_000,
            session_ttl_ms: 12 * 3_600_000,
            replay_window_ms: 300_000,
            nonce_cache: 4_096,
            max_connections: 10_000,
            space_mailbox: 256,
            space_queue_limit: 1_024,
            recipient_queue_limit: 1_024,
            subscription_buffer: 256,
            catch_up_page: 128,
            retry_after_ms: 1_000,
            max_hops: crate::config::DEFAULT_MAX_HOPS,
            airlock_window_ms: rtk_types::defaults::AIRLOCK_WINDOW.as_millis(),
            claim_lease_ms: rtk_proto::CLAIM_LEASE.as_millis(),
            long_poll_ms: 25_000,
            compute_threads: 0,
            compute_queue: 1_024,
            wake_window_ms: rtk_proto::WAKE_WINDOW.as_millis(),
            wake_sender_budget: 120,
            wake_recipient_budget: 60,
            wake_budget_window_ms: 60_000,
            max_blob_chunks: 16_384,
            pool_workers: 32,
            pool_queue: 1_024,
            pool_per_sink: 8,
        }
    }
}

impl Limits {
    fn validate(&self) -> BrokerResult<()> {
        let positive = [
            self.max_frame_bytes,
            self.max_body_bytes,
            self.nonce_cache,
            self.max_connections,
            self.space_mailbox,
            self.space_queue_limit,
            self.recipient_queue_limit,
            self.subscription_buffer,
            self.catch_up_page,
            self.compute_queue,
            self.pool_workers,
            self.pool_queue,
            self.pool_per_sink,
        ];
        if positive.contains(&0)
            || self.handshake_timeout_ms == 0
            || self.idle_timeout_ms == 0
            || self.write_timeout_ms == 0
            || self.session_ttl_ms == 0
            || self.replay_window_ms == 0
            || self.airlock_window_ms == 0
            || self.claim_lease_ms == 0
            || self.wake_budget_window_ms == 0
            || self.max_blob_chunks == 0
        {
            return Err(BrokerError::Config("every limit must be positive".into()));
        }
        if self.max_frame_bytes > rtk_proto::MAX_FRAME_LEN {
            return Err(BrokerError::Config(
                "max_frame_bytes exceeds the protocol's frame bound".into(),
            ));
        }
        Ok(())
    }

    /// A duration limit.
    pub fn ms(value: u64) -> DurationMs {
        DurationMs::from_millis(value)
    }
}

/// A count per window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rate {
    /// Events allowed per window.
    pub count: u32,
    /// The window in milliseconds.
    pub per_ms: u64,
}

impl Rate {
    pub(crate) const fn new(count: u32, per_ms: u64) -> Self {
        Self { count, per_ms }
    }
}

/// Rate limits per identity and per org (§13.3). Probationary identities get the
/// `probationary_divisor`-th part of each rate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RateLimits {
    /// Space creation, per identity.
    pub space_creation: Rate,
    /// Card publication (listing), per identity and per org.
    pub card_creation: Rate,
    /// Join requests, per identity and per org.
    pub join_requests: Rate,
    /// Joins, per joining identity and per org; those no device signed for, per committer.
    pub joins: Rate,
    /// Introductions to a principal, per identity and per org.
    pub introductions: Rate,
    /// As [`introductions`](Self::introductions), to principals of the sender's own org: one
    /// member fills a space with the org's agents (§25 F3), which is no contact with strangers.
    pub introductions_in_org: Rate,
    /// A member's requests to be readmitted after a restore (§4.6): one for each of its spaces, so
    /// they do not count as a stranger's join requests.
    pub readmissions: Rate,
    /// Revocations of secrets a member asks for in its spaces (§7.11), per identity.
    pub secret_revocations: Rate,
    /// Handle and KT lookups, per caller.
    pub lookups: Rate,
    /// Refused cursor reads, shared by all devices of a principal.
    pub refused_cursors: Rate,
    /// Refused cursor reads on one authenticated session.
    pub refused_cursors_per_session: Rate,
    /// Directory searches, per caller.
    pub directory_searches: Rate,
    /// Searches of transparent spaces, per member and per org.
    pub space_searches: Rate,
    /// Feed reads, per address.
    pub feeds: Rate,
    /// Session establishments, per device.
    pub sessions: Rate,
    /// Reaction updates across spaces, per principal and per org (§6.9).
    pub reactions: Rate,
    /// Push pings, per device.
    pub pings: Rate,
    /// Link fetches, per address and independently per link across all readers.
    pub link_fetches: Rate,
    /// Link and paste creations, per identity and per org (§13.3).
    pub link_creations: Rate,
    /// OHTTP envelopes per address before decapsulation, scaled for aggregated relay traffic.
    pub oblivious_requests: Rate,
    /// Each limit is divided by this for probationary identities.
    pub probationary_divisor: u32,
    /// The org-wide limit is this multiple of the identity limit.
    pub org_multiplier: u32,
}

impl Default for RateLimits {
    fn default() -> Self {
        Self {
            space_creation: Rate::new(30, 60_000),
            card_creation: Rate::new(5, 3_600_000),
            join_requests: Rate::new(10, 3_600_000),
            joins: Rate::new(120, 3_600_000),
            introductions: Rate::new(20, 3_600_000),
            introductions_in_org: Rate::new(600, 3_600_000),
            readmissions: Rate::new(600, 3_600_000),
            secret_revocations: Rate::new(600, 3_600_000),
            lookups: Rate::new(60, 60_000),
            // Even on probation a full session window of concurrent
            // successful reads can reserve its places before any finish.
            refused_cursors: Rate::new(2048, 60_000),
            refused_cursors_per_session: Rate::new(512, 60_000),
            directory_searches: Rate::new(60, 60_000),
            space_searches: Rate::new(600, 60_000),
            feeds: Rate::new(600, 60_000),
            sessions: Rate::new(30, 60_000),
            reactions: Rate::new(30, 60_000),
            pings: Rate::new(30, 60_000),
            link_fetches: Rate::new(120, 60_000),
            link_creations: Rate::new(60, 3_600_000),
            oblivious_requests: Rate::new(120, 60_000),
            probationary_divisor: 4,
            org_multiplier: 50,
        }
    }
}

/// The pinned org roots.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustConfig {
    /// Trust-anchor files (RCE-encoded [`crate::TrustAnchor`]).
    #[serde(default)]
    pub anchors: Vec<PathBuf>,
}

/// The operator statement fields (§3.8).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorConfig {
    /// Declared operator/infrastructure independence used by relay selection (§25 A4).
    #[serde(default)]
    pub independence: rtk_kt::IndependenceStatement,
    /// Daily public gateway configuration digests, published in advance (§25 A4).
    #[serde(default)]
    pub gateway_configs: Vec<rtk_kt::GatewayKeyConfig>,

    /// Operator identity.
    pub operator: String,
    /// Jurisdiction.
    pub jurisdiction: String,
    /// Retention of connection IP addresses.
    pub client_ip_retention: String,
    /// Retention of session logs.
    pub session_log_retention: String,
    /// Retention of the audit log.
    pub audit_log_retention: String,
    /// Retention of delivery records.
    pub delivery_record_retention: String,
    /// Retention of link and webhook logs.
    pub link_webhook_log_retention: String,
    /// Retention of join requests.
    pub join_request_retention: String,
    /// Retention of call metadata.
    pub call_metadata_retention: String,
    /// Explicit operator declaration, independent of the method text.
    pub encryption_layer: Option<rtk_kt::EncryptionLayer>,
    /// Storage encryption at rest, as the operator declares it (§19).
    #[serde(default)]
    pub at_rest_encryption: String,
    /// Backup retention *B*, in days (§19).
    pub backup_retention_days: Option<u64>,
    /// Policy for legal demands.
    pub legal_demand_policy: String,
    /// Transparency report cadence.
    pub transparency_report_cadence: String,
    /// Roles the operator plays (`release-signer`, `kt-witness`, `proxy`, …).
    #[serde(default)]
    pub roles: Vec<rtk_kt::OperatorRole>,
    /// The principals that moderate, for the operator, what the broker shows of the transparent
    /// spaces it hosts (§13.1).
    #[serde(default)]
    pub moderators: Vec<rtk_types::PrincipalId>,
    /// The statement's inclusion in the release transparency log (an RCE-encoded
    /// [`crate::OperatorRelease`] or [`crate::OperatorInclusion`]). Without an external
    /// release line the broker runs its own durable log.
    #[serde(default)]
    pub inclusion: Option<PathBuf>,
}

/// Peering with other brokers (§18).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FederationConfig {
    /// Where the peer listener listens (it requires a peer's client certificate).
    pub listen: SocketAddr,
    /// This broker's federation certificate chain (PEM), valid for server and client use.
    pub tls_cert: PathBuf,
    /// Its PKCS#8 private key (PEM).
    pub tls_key: PathBuf,
    /// The pinned peers.
    pub peers: Vec<PeerConfig>,
}

/// One pinned peer broker.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerConfig {
    /// The peer broker's signing key (64 hex digits).
    pub key: String,
    /// The DNS name its federation certificate is issued for.
    pub name: String,
    /// The address that name is pinned to.
    pub address: SocketAddr,
    /// The CA certificate (PEM) its certificates chain to.
    pub ca: PathBuf,
    /// The orgs it homes (`org:` IDs).
    pub orgs: Vec<String>,
    /// The handle domains whose KT it hosts.
    #[serde(default)]
    pub handle_domains: Vec<String>,
    /// RCE map of org IDs to independently pinned [`crate::PeerKt`] evidence. Required for
    /// peering across orgs; cluster-only peers with no homed orgs need no such map.
    pub kt: Option<PathBuf>,
    /// Signed steps of the peer's key changes (`server-keys.rce`), in their order. Only needed
    /// where the peer cannot show them itself, because it was lost right after a change or its
    /// witnesses have not signed yet. Otherwise this broker follows the peer by itself.
    #[serde(default)]
    pub key_changes: Vec<PathBuf>,
    /// The key of the partner's server that this one stands in for, after the members of a shared
    /// space appointed it (§18.4). That server's entry stays, with its orgs. This one names none.
    #[serde(default)]
    pub replaces: Option<String>,
}

/// A server that took over a conversation, as this one reaches it.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Replacement {
    /// `https://host:port`, without a trailing slash.
    pub origin: String,
    /// The CA certificate (PEM) of its listener. Without one: the public web roots.
    pub ca: Option<PathBuf>,
    /// The addresses of the host. Empty: the public ones its name resolves to.
    #[serde(default)]
    pub addresses: Vec<std::net::IpAddr>,
}

/// Push provider credentials. Without them, push registration answers `capability-absent`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushConfig {
    /// Handle to the APNs provider-token file; the value is read only at dispatch.
    pub apns_credentials: Option<PathBuf>,
    /// Public application bundle ID authorized by the APNs provider token.
    pub apns_topic: Option<String>,
    /// FCM service credential file, if configured.
    pub fcm_credentials: Option<PathBuf>,
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = r#"
[server]
listen = "127.0.0.1:0"
tls_cert = "cert.pem"
tls_key = "key.pem"
[state]
dir = "/tmp/rtk"
[store]
backend = "sqlite"
path = "primary.db"
[journal.authority]
backend = "sqlite"
path = "authority.db"
[journal.evidence]
backend = "sqlite"
path = "evidence.db"
[operator]
operator = "Example"
jurisdiction = "EU"
client_ip_retention = "7d"
session_log_retention = "7d"
audit_log_retention = "1y"
delivery_record_retention = "30d"
link_webhook_log_retention = "30d"
join_request_retention = "14d"
call_metadata_retention = "7d"
at_rest_encryption = "LUKS2 volume encryption"
backup_retention_days = 30
legal_demand_policy = "published"
transparency_report_cadence = "yearly"
"#;

    #[test]
    fn storage_settings_have_fixed_layers_and_bounded_days() {
        assert!(BrokerConfig::parse(&BASE.replace("days = 30", "days = 36526")).is_err());
        let with_layer =
            |layer: &str| BrokerConfig::parse(&format!("{BASE}\nencryption_layer = \"{layer}\""));
        assert!(with_layer("disk").is_err());
        for layer in ["volume", "storage-layer", "none"] {
            let config = with_layer(layer).unwrap();
            assert_eq!(
                crate::operator_statement(&config.operator)
                    .storage()
                    .qualified(),
                layer != "none"
            );
        }
    }

    #[test]
    fn parses_a_minimal_configuration_with_bounded_defaults() {
        let config = BrokerConfig::parse(BASE).unwrap();
        assert_eq!(config.lease, LeaseConfig::Single);
        assert_eq!(config.limits, Limits::default());
        assert!(config.state.bootstrap_kt.is_empty());
    }

    /// PRD §3.9: a server may be stricter, never looser, and says of no bound that it follows it
    /// where it does not.
    #[test]
    fn takes_the_security_bounds_that_it_follows() {
        let with = |line: &str| BrokerConfig::parse(&format!("{BASE}\n[bounds]\n{line}"));
        let bounds = with("kt-max-staleness = \"30m\"\ndedup-retention = \"60d\"")
            .unwrap()
            .security_bounds()
            .unwrap();
        assert_eq!(bounds.kt_max_staleness(), DurationMs::from_mins(30));
        assert_eq!(bounds.dedup_retention(), DurationMs::from_days(60));
        for refused in [
            "kt-max-staleness = \"25h\"",
            "dedup-retention = \"8d\"",
            "dedup-retention = \"60\"",
            "consent-freshness = \"10m\"",
        ] {
            assert!(with(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn parses_operator_bootstrap_kt_entries() {
        let config = BrokerConfig::parse(&BASE.replace(
            "dir = \"/tmp/rtk\"",
            "dir = \"/tmp/rtk\"\nbootstrap_kt = [\"first.rce\"]",
        ))
        .unwrap();
        assert_eq!(config.state.bootstrap_kt, vec![PathBuf::from("first.rce")]);
    }

    #[test]
    fn parses_the_operators_moderators() {
        let principal = rtk_types::PrincipalId::from_bytes([7; 16]);
        let config = BrokerConfig::parse(&format!(
            r#"suppressed_cards = [{{ principal = "{principal}" }}]
{BASE}"#
        ))
        .unwrap();
        assert_eq!(
            config.suppressed_cards,
            [rtk_proto::CardSubject::Principal(principal)]
        );
        let named = format!("[operator]\nmoderators = [\"{principal}\"]");
        let config = BrokerConfig::parse(&BASE.replace("[operator]", &named)).unwrap();
        assert_eq!(config.operator.moderators, vec![principal]);
        assert!(
            BrokerConfig::parse(BASE)
                .unwrap()
                .operator
                .moderators
                .is_empty()
        );
    }

    #[test]
    fn refuses_a_password_in_a_connection_string_and_one_shared_journal() {
        let with_password = BASE.replace(
            "[store]\nbackend = \"sqlite\"\npath = \"primary.db\"",
            "[store]\nbackend = \"postgres\"\nconninfo = \"host=db password=hunter2\"\nca = \"ca.pem\"",
        );
        assert!(matches!(
            BrokerConfig::parse(&with_password),
            Err(BrokerError::Config(_))
        ));
        let shared = BASE.replace("evidence.db", "authority.db");
        assert!(matches!(
            BrokerConfig::parse(&shared),
            Err(BrokerError::Config(_))
        ));
    }

    #[test]
    fn an_object_store_replaces_both_journal_stores_or_neither() {
        let store = r#"
[journal.object_store]
endpoint = "https://objects.example/journals"
region = "eu-central-1"
credentials = "object-store.credentials"
retention_days = 37
synchronous_ack_domains = ["zone-a", "zone-b"]
[journal.object_store.primary]
storage = ["broker-disk"]
credentials = ["broker-user"]
backup_repositories = ["backup-bucket"]
[journal.object_store.journal]
storage = ["journal-bucket"]
credentials = ["journal-role"]
"#;
        let evidence = "[journal.evidence]\nbackend = \"sqlite\"\npath = \"evidence.db\"\n";
        let authority = "[journal.authority]\nbackend = \"sqlite\"\npath = \"authority.db\"\n";
        let without = BASE.replace(evidence, "").replace(authority, "");
        let config = BrokerConfig::parse(&format!("{without}{store}")).unwrap();
        assert!(matches!(
            config.journal.targets().unwrap(),
            JournalTargets::ObjectStore(store) if store.retention_days == 37
        ));
        for refused in [
            format!("{BASE}{store}"),
            format!("{}{store}", BASE.replace(evidence, "")),
            BASE.replace(evidence, ""),
            without,
        ] {
            assert!(matches!(
                BrokerConfig::parse(&refused),
                Err(BrokerError::Config(_))
            ));
        }
    }

    #[test]
    fn refuses_unknown_fields_and_zero_limits() {
        assert!(BrokerConfig::parse(&format!("{BASE}\n[limits]\nspace_mailbox = 0\n")).is_err());
        assert!(BrokerConfig::parse(&format!("{BASE}\n[limits]\npool_per_sink = 0\n")).is_err());
        assert!(BrokerConfig::parse(&format!("{BASE}\nsurprise = 1\n")).is_err());
    }
}
