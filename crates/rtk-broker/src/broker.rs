//! Assembling and running a broker over any primary store and journal store.

use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::Arc;

use bytes::Bytes;
use rtk_crypto::{ComputePool, VerifyingKey};
use rtk_env::Clock;
use rtk_env::log::{Step, note};
use rtk_kt::{LogAppend, LookupIdentifier, OperatorStatement, SignedOperatorStatement};
use rtk_proto::{BrokerId, Scope};
use rtk_store::{ApplyTxn, JournalApplier, JournalKind, JournalStore, PrimaryStore};
use rtk_types::{CapabilityId, DurationMs, Outcome, Timestamp};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::config::{Limits, RateLimits};
use crate::context::Shared;
use crate::directory::Directory;
use crate::error::{BrokerError, BrokerResult};
use crate::journal::{Journals, RestoreReport, ServingMode, policy_key};
use crate::keys::BrokerKeys;
use crate::lease::Leases;
use crate::limits::RateLimiter;
use crate::push::{PushDispatcher, Registrations};
use crate::router::{FrameService, Router};
use crate::server::{Server, serve};
use crate::session::Sessions;
use crate::wire::{TrustAnchor, decode};

/// Everything a broker is built from.
pub struct BrokerBuilder<P, J> {
    appointment: Option<crate::succession::Appointment>,
    storage: Option<PathBuf>,
    former_seed: Option<PathBuf>,
    former_heads: Option<PathBuf>,
    replacements: Vec<crate::LogSource>,
    primary: P,
    authority: J,
    evidence: J,
    keys: BrokerKeys,
    leases: Leases,
    clock: Arc<dyn Clock>,
    limits: Limits,
    bounds: rtk_types::SecurityBounds,
    rates: RateLimits,
    relay_lookups: std::collections::BTreeMap<std::net::IpAddr, crate::config::Rate>,
    trust: Vec<TrustAnchor>,
    operator: OperatorStatement,
    tls: rtk_net::tls::ServerTls,
    #[cfg(feature = "ohttp")]
    oblivious_gateways: Vec<Arc<rtk_net::oblivious::Gateway>>,
    #[cfg(feature = "acme")]
    renewal: Option<rtk_net::renewal::CertificateRenewal>,
    listen: SocketAddr,
    allowed_origins: Vec<String>,
    push: Arc<dyn PushDispatcher>,
    member_network: Option<rtk_net::Network>,
    router: Router,
    state_dir: PathBuf,
    kt_origin: String,
    restored: bool,
    file_fence: Option<rtk_types::Timestamp>,
    acceptance: Option<crate::journal::Acceptance>,
    embedded: bool,
    postgres: bool,
    behind_proxy: bool,
    member_operated_log: bool,
    federation: Option<crate::federation::FederationSettings>,
    stand_ins: Vec<(rtk_crypto::VerifyingKey, rtk_crypto::VerifyingKey)>,
    enrollment: Option<Arc<dyn crate::DeviceCodeService>>,
    links: Option<Arc<dyn crate::router::LinkService>>,
    witnessed: Option<crate::journal::WitnessedHeads>,
    inclusion: Option<crate::OperatorRelease>,
    witnessing: Option<crate::witnessing::JournalWitnessing>,
    secret_revocations: Option<Arc<dyn crate::router::SecretRevocations>>,
    metadata: Option<Arc<dyn crate::metadata::MetadataExtension>>,
    suppressed_cards: Vec<rtk_proto::CardSubject>,
    moderators: std::collections::BTreeSet<rtk_types::PrincipalId>,
}

/// The operator statement's inclusion in the release transparency log (§3.8), as that log's
/// operator returned it for this broker's statement: endpoints check it against a fresh,
/// witnessed head of the log ([`rtk_kt::verify_operator_statement`]). A private deployment
/// without a supplied proof publishes through its own release log.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OperatorInclusion {
    /// The release log's origin.
    pub origin: String,
    /// A checkpoint of the release log that includes the statement.
    pub checkpoint: rtk_kt::CheckpointNote,
    /// The statement digest's position in the log.
    pub log_index: u64,
    /// Its inclusion proof under the checkpoint.
    #[serde(with = "serde_bytes")]
    pub inclusion_proof: Vec<u8>,
}

/// An earlier entry of the log a broker's statements are in (§3.8), for a monitor that was away
/// while it was added.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OperatorEntry {
    pub log_index: u64,
    /// What the log committed to: the digest, for a statement.
    #[serde(with = "serde_bytes")]
    pub leaf: Vec<u8>,
    /// Its inclusion proof under the checkpoint of the statement in force.
    #[serde(with = "serde_bytes")]
    pub inclusion_proof: Vec<u8>,
    /// The broker's statement there. `None` where it says that the entry is not one of its own, or
    /// no longer has it.
    pub statement: Option<SignedOperatorStatement>,
}

impl<P, J> BrokerBuilder<P, J>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    /// A builder over `primary` and the two journals (which must be separate stores), keeping
    /// its KT log and attachment chunks under `state_dir`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        primary: P,
        authority: J,
        evidence: J,
        keys: BrokerKeys,
        leases: Leases,
        clock: Arc<dyn Clock>,
        tls: impl Into<rtk_net::tls::ServerTls>,
        listen: SocketAddr,
        operator: OperatorStatement,
        push: Arc<dyn PushDispatcher>,
        state_dir: PathBuf,
    ) -> Self {
        Self {
            appointment: None,
            storage: None,
            former_seed: None,
            former_heads: None,
            replacements: Vec::new(),
            primary,
            authority,
            evidence,
            keys,
            leases,
            clock,
            limits: Limits::default(),
            bounds: rtk_types::SecurityBounds::default(),
            rates: RateLimits::default(),
            relay_lookups: Default::default(),
            trust: Vec::new(),
            operator,
            tls: tls.into(),
            #[cfg(feature = "ohttp")]
            oblivious_gateways: Vec::new(),
            #[cfg(feature = "acme")]
            renewal: None,
            listen,
            allowed_origins: Vec::new(),
            push,
            member_network: None,
            router: Router::default(),
            secret_revocations: None,
            metadata: None,
            suppressed_cards: Vec::new(),
            moderators: Default::default(),
            state_dir,
            kt_origin: "rtk.broker/kt".to_owned(),
            restored: false,
            file_fence: None,
            acceptance: None,
            embedded: false,
            postgres: false,
            behind_proxy: false,
            member_operated_log: false,
            federation: None,
            stand_ins: Vec::new(),
            enrollment: None,
            links: None,
            witnessed: None,
            inclusion: None,
            witnessing: None,
        }
    }

    /// Supply operator-pinned roots and network policy for §17.3 member transport.
    pub fn member_network(mut self, network: rtk_net::Network) -> Self {
        self.member_network = Some(network);
        self
    }

    pub(crate) fn enrollment(mut self, service: Option<Arc<dyn crate::DeviceCodeService>>) -> Self {
        self.enrollment = service;
        self
    }

    #[cfg(feature = "ohttp")]
    pub(crate) fn relay_lookups(
        mut self,
        gateway: &crate::config::ObliviousGatewayConfig,
    ) -> crate::BrokerResult<Self> {
        for (address, &rate) in &gateway.relay_lookups {
            if self
                .relay_lookups
                .insert(address.to_canonical(), rate)
                .is_some()
            {
                return Err(crate::BrokerError::Config("duplicate relay address".into()));
            }
        }
        Ok(self)
    }

    /// Serve anonymous fetches through the same handlers as direct reads (§5, A4).
    #[cfg(feature = "ohttp")]
    pub fn oblivious_gateways(mut self, gateways: Vec<rtk_net::oblivious::Gateway>) -> Self {
        self.oblivious_gateways = gateways.into_iter().map(Arc::new).collect();
        self
    }

    /// Own one certificate lifecycle in the broker task tracker (§4.9, §5).
    #[cfg(feature = "acme")]
    pub fn certificate_renewal(mut self, renewal: rtk_net::renewal::CertificateRenewal) -> Self {
        self.tls = renewal.tls();
        self.renewal = Some(renewal);
        self
    }

    /// Serve the operator statement's inclusion in the release transparency log (§3.8). It must
    /// include this broker's statement, or the broker does not start.
    pub fn operator_inclusion(mut self, inclusion: OperatorInclusion) -> Self {
        self.inclusion = Some(crate::OperatorRelease {
            inclusion,
            consistency: Default::default(),
            earlier: Vec::new(),
        });
        self
    }
    pub(crate) fn operator_release(mut self, release: crate::OperatorRelease) -> Self {
        self.inclusion = Some(release);
        self
    }
    pub fn journal_witnessing(
        mut self,
        configuration: crate::witnessing::JournalWitnessing,
    ) -> Self {
        self.witnessing = Some(configuration);
        self
    }

    /// Check the journals against their last witnessed heads at start (§19): a journal behind
    /// one (or a head that does not verify) starts the broker fail-closed.
    pub fn witnessed_heads(mut self, heads: crate::journal::WitnessedHeads) -> Self {
        self.witnessed = Some(heads);
        self
    }

    /// Serve link fetches on `/l/<id>` through `service` (§13.4); without one every link
    /// fetch gets the uniform not-found.
    pub fn links(mut self, service: Arc<dyn crate::router::LinkService>) -> Self {
        self.links = Some(service);
        self
    }

    /// Install the secret owner/custodian's entitlement check for local and peered revocations.
    pub fn secret_revocations(
        mut self,
        service: Arc<dyn crate::router::SecretRevocations>,
    ) -> Self {
        self.secret_revocations = Some(service);
        self
    }

    /// Run an operator-installed policy over the public header of every message before the
    /// broker sequences it (§16.1). The extension never receives message content.
    pub fn metadata_extension(
        mut self,
        extension: Arc<dyn crate::metadata::MetadataExtension>,
    ) -> Self {
        self.metadata = Some(extension);
        self
    }

    /// The principals that moderate, for the operator, what the broker shows of the transparent
    /// spaces it hosts (§13.1).
    pub fn moderators(
        mut self,
        moderators: impl IntoIterator<Item = rtk_types::PrincipalId>,
    ) -> Self {
        self.moderators = moderators.into_iter().collect();
        self
    }

    /// Suppress these subjects from this broker's public directory (§13.3).
    pub fn suppressed_cards(mut self, subjects: Vec<rtk_proto::CardSubject>) -> Self {
        self.suppressed_cards = subjects;
        self
    }

    /// Peer with other brokers (§18).
    pub fn federation(mut self, settings: crate::federation::FederationSettings) -> Self {
        self.federation = Some(settings);
        self
    }

    /// The peers that took over a space from another one, each with the key of that one (§18.4).
    pub fn stand_ins(
        mut self,
        replaces: Vec<(rtk_crypto::VerifyingKey, rtk_crypto::VerifyingKey)>,
    ) -> Self {
        self.stand_ins = replaces;
        self
    }

    /// Operational limits.
    pub fn limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// The security bounds of this deployment (§3.9).
    pub fn bounds(mut self, bounds: rtk_types::SecurityBounds) -> Self {
        self.bounds = bounds;
        self
    }

    /// Rate limits.
    pub fn rates(mut self, rates: RateLimits) -> Self {
        self.rates = rates;
        self
    }

    /// Pinned org roots.
    pub fn trust(mut self, trust: Vec<TrustAnchor>) -> Self {
        self.trust = trust;
        self
    }

    /// Browser origins allowed to open WSS sessions.
    pub fn allowed_origins(mut self, origins: Vec<String>) -> Self {
        self.allowed_origins = origins;
        self
    }

    /// The space members operate this broker and its log has no independent witness: its own
    /// co-signer dates each checkpoint (§5.1, §7.6), for endpoints that pinned
    /// [`BrokerKeys::member_operated_witnesses`].
    pub fn member_operated_log(mut self, member_operated: bool) -> Self {
        self.member_operated_log = member_operated;
        self
    }

    /// The KT log's origin name.
    pub fn kt_origin(mut self, origin: impl Into<String>) -> Self {
        self.kt_origin = origin.into();
        self
    }

    /// Start as a restore from a backup (§19): a journal that cannot prove its completeness
    /// (including any `LocalOnly` journal) makes the broker fail closed.
    pub fn restored(mut self, restored: bool) -> Self {
        self.restored = restored;
        self
    }

    /// When the former writer was fenced (§19). Without evidence of that
    /// cut, preservation starts at the beginning of this restore.
    pub fn restored_after_fencing(mut self, at: rtk_types::Timestamp) -> Self {
        self.restored = true;
        self.file_fence = Some(at);
        self
    }

    /// What the operator says to a loss that journals beside the database cannot rule out (§19).
    pub(crate) fn acceptance(mut self, acceptance: Option<crate::journal::Acceptance>) -> Self {
        self.acceptance = acceptance;
        self
    }

    /// Run inside a member's own daemon (§5.1): restored over journals without an independent store,
    /// it keeps messages flowing for its owner and refuses effects and authority changes.
    pub fn embedded(mut self, embedded: bool) -> Self {
        self.embedded = embedded;
        self
    }

    /// Serve behind a TLS-terminating reverse proxy (§4.9): `tls` must require the proxy's
    /// client certificate, and session proofs then carry no TLS exporter.
    pub fn behind_proxy(mut self, behind_proxy: bool) -> Self {
        self.behind_proxy = behind_proxy;
        self
    }

    /// Offer the PostgreSQL fencing capability (`store.postgres.fenced`).
    pub fn postgres(mut self, postgres: bool) -> Self {
        self.postgres = postgres;
        self
    }

    /// Register a service for `(cap, op)` (links, webhooks, federation). The capability must be
    /// registered and active (§23.4); the broker then offers it in negotiation, and the service
    /// receives the frames of sessions that selected it.
    pub fn service(
        mut self,
        cap: CapabilityId,
        op: &str,
        service: Arc<dyn FrameService>,
    ) -> BrokerResult<Self> {
        self.router.register(cap, op, service)?;
        Ok(self)
    }

    /// Start on the surviving stores of a space after the former server
    /// was lost (§18.4). This requires exclusive operation of the deployment.
    pub fn succeed(mut self, appointment: crate::succession::Appointment) -> Self {
        self.appointment = Some(appointment);
        self
    }

    /// A replacement uses its own keys and the surviving audit and blob files.
    pub fn surviving_files(mut self, root: PathBuf) -> Self {
        self.storage = Some(root);
        self
    }

    /// The witnessed heads that a former server retained, with its audit log beside them.
    pub(crate) fn former_heads(mut self, file: Option<PathBuf>) -> Self {
        self.former_heads = file;
        self
    }

    /// Where the former server's `broker.seed` is, if not with its other files.
    pub fn former_seed(mut self, directory: Option<PathBuf>) -> Self {
        self.former_seed = directory;
        self
    }

    /// Servers that took single conversations over and admit only their members (§18.4). This one
    /// asks them on behalf of a reader who has a copy whether its original was deleted (§8.8).
    pub fn replacements(mut self, servers: Vec<crate::LogSource>) -> Self {
        self.replacements = servers;
        self
    }

    /// Repair and check the journals, then serve.
    pub fn start(self) -> futures::future::BoxFuture<'static, BrokerResult<Broker<P, J>>> {
        // Keep the layout of journal repair and succession out of every
        // caller that embeds a broker, including the daemon's startup task.
        Box::pin(self.start_inner())
    }

    async fn start_inner(mut self) -> BrokerResult<Broker<P, J>> {
        if self.leases.renew_interval().is_some() && !self.keys.cluster {
            return Err(BrokerError::Config(
                "a cluster needs the same private 32-byte cluster.seed in each state directory"
                    .into(),
            ));
        }
        let durability = self.primary.primary_durability().await?;
        log_durability(durability);
        if let Some(configuration) = &self.witnessing {
            match std::fs::read(&configuration.retained_heads) {
                Ok(bytes) => {
                    let retained: crate::WitnessedHeads = decode(&bytes)?;
                    if retained.policy != configuration.policy
                        || retained.origin != configuration.origin
                        || retained.log_key != self.keys.retained_log(&bytes, false)
                    {
                        if self.storage.is_some() {
                            return Err(BrokerError::Config(
                                "the retained heads of journal.witnessing are another server's. \
                                 Witnesses know a log by its origin and one key, so a server that \
                                 takes conversations over needs a witnessing file of its own, with \
                                 a new origin and another retained_heads. Name the former server's \
                                 heads in journal.witnessed_heads"
                                    .into(),
                            ));
                        }
                        return Err(BrokerError::Config(
                            "retained journal witness trust changed".into(),
                        ));
                    }
                    self.witnessed = Some(retained);
                }
                // A restore without them proves nothing, so it ends fail-closed and still lets
                // members read (§19 step 3).
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    if self.restored {
                        note!(
                            Warn,
                            Step::Journal,
                            "no retained witnessed heads show the journals complete"
                        );
                    }
                }
                Err(error) => {
                    return Err(BrokerError::Config(format!(
                        "retained witnessed heads unavailable: {error}"
                    )));
                }
            }
        }
        let threads = NonZeroUsize::new(self.limits.compute_threads)
            .or_else(|| std::thread::available_parallelism().ok())
            .unwrap_or(NonZeroUsize::MIN);
        let queue = NonZeroUsize::new(self.limits.compute_queue).unwrap_or(NonZeroUsize::MIN);
        let compute = Arc::new(ComputePool::new(threads, queue)?);
        let tracker = TaskTracker::new();
        let journals = Journals::new(
            self.primary,
            self.authority,
            self.evidence,
            compute,
            tracker.clone(),
        )
        .with_former(
            crate::blob::succession::Files::new(
                self.storage.as_ref().unwrap_or(&self.state_dir),
                self.former_seed.as_deref(),
                &self.keys,
            )?
            .former_keys()?,
        );
        let mut recovery =
            crate::partner_return::Start::read(&journals.primary, &journals.evidence).await?;
        if self.appointment.is_some() || self.storage.is_some() {
            if self.restored {
                return Err(BrokerError::refused(rtk_types::Outcome::Fenced));
            }
            recovery.require_finished(Some(self.storage.as_deref().unwrap_or(&self.state_dir)))?;
        }
        let pending = self.state_dir.join(crate::mirror::PENDING);
        let noted = pending
            .try_exists()
            .map_err(|e| BrokerError::Config(e.to_string()))?;
        if noted {
            let recovered = crate::mirror::read_heads(&pending).map_err(|_| {
                BrokerError::Config("cannot read partner-recovery.rce. Restore the intact recovery note or repeat the return on a fresh backup copy".into())
            })?;
            let old = self.witnessed.as_ref().ok_or_else(|| {
                BrokerError::Config(
                    "restore the independent witnessed heads before continuing the partner return"
                        .into(),
                )
            })?;
            if recovered.origin != old.origin
                || !self.keys.is_own_log(&recovered.log_key)
                || recovered.policy != old.policy
            {
                return Err(BrokerError::Config("partner-recovery.rce has a different journal identity. Preserve both checkpoints and recover from verified copies".into()));
            }
            recovered.check_extension(None, self.clock.now())?;
            recovery.note = Some(recovered);
        }
        let start = self.clock.now();
        // A replay can commit both sides of a raised then lowered floor.
        // Keep the original cut through interrupted replay and retries.
        let cut = crate::wire::state_key("file-restore-cut", b"");
        // Journals returned from a partner are ahead of this primary, as after a restore.
        let files_restored = self.restored || recovery.pending().is_some();
        let authority = rtk_store::JournalKind::Authority;
        let mut backups = std::collections::BTreeMap::new();
        let mut file_start = self.file_fence.unwrap_or(start);
        if files_restored {
            for (_, scope) in journals.registry().await? {
                if let rtk_proto::Scope::Space(space) = scope {
                    let changes: rtk_retention::policy::AttachmentFloors = journals
                        .primary
                        .read_register(space, crate::blob::floors_key())
                        .await?
                        .as_deref()
                        .map(decode)
                        .transpose()?
                        .unwrap_or_default();
                    backups.insert(space, changes.checkpoint());
                }
            }
            let mut tx = journals
                .primary
                .begin_apply(authority, Scope::Deployment, None)
                .await?;
            if let Some(bytes) = tx.get(cut).await? {
                (file_start, backups) = decode(&bytes)?;
            } else {
                tx.put(cut, crate::wire::encode(&(file_start, &backups))?)
                    .await?;
            }
            tx.commit().await?;
        } else if !self.postgres
            && journals
                .primary
                .state(authority, Scope::Deployment, cut)
                .await?
                .is_some()
        {
            // The disk was run elsewhere as a copy and is back in its place
            // (`crate::place`). A later restore takes its own cut. In a shared
            // primary the cut may belong to another server's restore.
            let mut tx = journals
                .primary
                .begin_apply(authority, Scope::Deployment, None)
                .await?;
            tx.delete(cut).await?;
            tx.commit().await?;
        }
        let (mut report, pending_gaps) = journals
            .restore(
                self.restored,
                self.embedded,
                self.acceptance.as_ref(),
                &recovery,
                self.witnessed.as_ref(),
                self.clock.now(),
            )
            .await?;
        let gap_report = self.state_dir.join(crate::mirror::GAP_REPORT);
        let listed = gap_report
            .try_exists()
            .map_err(|e| BrokerError::Config(e.to_string()))?;
        // Only journals that are whole can show that a list has become empty.
        if pending_gaps.is_some()
            || listed && report.mode == ServingMode::Serving
            || !report.evidence_gaps.is_empty() && (self.restored || listed)
        {
            let mut list = String::new();
            for (space, gap) in &report.evidence_gaps {
                list.push_str(&format!(
                    "evidence-gap space={space} request={} outcome={}\n",
                    gap.request_id, gap.outcome
                ));
            }
            crate::witnessing::persist(&gap_report, list.as_bytes())?;
        }
        for (kind, scope, failure) in &report.failures {
            journal_problem(*kind, *scope, failure);
        }
        for (space, gap) in &report.evidence_gaps {
            note!(
                Warn,
                Step::Journal,
                "evidence gap",
                space,
                request = gap.request_id,
                outcome = gap.outcome
            );
        }
        for (space, missing) in &report.closed_spaces {
            note!(
                Warn,
                Step::Journal,
                "the restored history of a space is incomplete or conflicts with the journal; it is only read",
                space,
                missing
            );
        }
        for (kind, scope) in &report.unwitnessed {
            note!(
                Warn,
                Step::Journal,
                "restored a scope newer than the witnessed heads",
                evidence = *kind == JournalKind::Evidence,
                space = scope.space(),
                principal = scope.principal(),
                org = scope.org()
            );
        }
        note!(
            Info,
            Step::Journal,
            "journals checked",
            serving = report.mode == ServingMode::Serving,
            fail_closed = report.mode == ServingMode::FailClosed
        );
        std::fs::create_dir_all(&self.state_dir).map_err(|e| {
            BrokerError::Config(format!("cannot create {}: {e}", self.state_dir.display()))
        })?;
        let kt = crate::kt::KtLog::open(
            &self.state_dir.join(crate::kt::DATABASE),
            &self.kt_origin,
            self.keys.kt_vrf(),
            self.restored,
        )?;
        let storage = self.storage.as_ref().unwrap_or(&self.state_dir);
        if self.storage.is_some() {
            self.keys.recover_member_projection(storage)?;
        }
        let files =
            crate::blob::succession::Files::new(storage, self.former_seed.as_deref(), &self.keys)?;
        if files_restored && report.mode == ServingMode::Serving {
            report.files = files
                .store
                .reconcile(&journals.primary, backups, file_start, self.clock.now())
                .await?;
            let mut tx = journals
                .primary
                .begin_apply(authority, Scope::Deployment, None)
                .await?;
            tx.delete(cut).await?;
            tx.commit().await?;
            note!(
                Warn,
                Step::Storage,
                "restore gap in file uses",
                withheld = report.files.withheld,
                missing = report.files.missing,
                deferred_until = report.files.deferred_until
            );
        }
        let mut audit = crate::audit::AuditStore::open(crate::witnessing::audit_database(
            self.witnessing.as_ref(),
            storage,
            self.former_heads.as_deref(),
        )?)?;
        self.keys.audit_history(&mut audit);
        // The votes fix the generation that an interrupted move finishes at. Every node finishes it
        // the same way, and whichever leads goes on above it.
        let fixed = self
            .leases
            .needs_lead()
            .then(|| Leases::single(self.keys.broker_id()));
        let (appointed, archive) = crate::succession::start(
            &journals,
            fixed.as_ref().unwrap_or(&self.leases),
            &self.keys,
            self.appointment,
            self.clock.as_ref(),
            &mut audit,
            &files,
        )
        .await?;
        let blobs = files.store;
        if self.storage.is_some() && appointed.is_empty() {
            return Err(BrokerError::refused(rtk_types::Outcome::Fenced));
        }
        let audit_check = audit.clone();
        let audit_configuration = self.witnessing.clone();
        // The journals' heads and the directory are signed with one log key.
        let former: Option<crate::WitnessedHeads> = self
            .former_heads
            .as_deref()
            .map(|file| crate::wire::decode(&crate::launch::read(file)?))
            .transpose()?;
        let (log_key, seen_by) = former.map(|heads| (heads.log_key, heads.policy)).unzip();
        let home_log = crate::partner_keys::HomeLog {
            origin: self.kt_origin.clone(),
            key: log_key,
            witnesses: seen_by
                .or_else(|| self.witnessing.as_ref().map(|config| config.policy.clone())),
        };
        let keys = Arc::new(self.keys);
        let audit_keys = keys.clone();
        let audit_now = self.clock.now();
        journals
            .compute()
            .submit(move || {
                crate::witnessing::verify_audit(
                    &audit_check,
                    audit_configuration.as_ref(),
                    &audit_keys,
                    audit_now,
                )
            })?
            .await??;
        let publisher = self
            .witnessing
            .map(|config| {
                crate::witnessing::Publisher::open(
                    config,
                    &self.state_dir,
                    self.clock.clone(),
                    &keys,
                )
                .map(Arc::new)
            })
            .transpose()?;
        let statement: SignedOperatorStatement =
            rtk_kt::sign_operator_statement(self.operator, keys.signing())?;
        let operator = crate::operator::Publication::open(
            &self.state_dir,
            &keys,
            &statement,
            self.inclusion,
            publisher.is_some(),
            self.clock.now(),
        )?;
        let own_statement = crate::wire::Forwarder {
            key: keys.signing().verifying_key(),
            statement,
        };
        let statement = Bytes::from(rtk_codec::to_vec(&own_statement.statement)?);
        let (push_queue, push_rx) = crate::push::PushQueue::new(PUSH_QUEUE);
        // Before any session can start its admission check, establish the
        // boundary between standing at admission and subsequent applications.
        let watch_from = journals
            .primary
            .revocations(None, 1)
            .await?
            .first()
            .map_or(0, |row| row.0);
        let sessions = Arc::new(Sessions::new(self.limits.max_connections));
        let routes = self.router;
        #[cfg(feature = "gateway-links")]
        let (routes, gateway, link_service) = {
            let mut routes = routes;
            let posters = Arc::<crate::links::deposits::Posters>::default();
            let gateway = crate::gateway::register::<P, J>(&mut routes, posters.clone())?;
            let link_service = crate::links::register::<P, J>(&mut routes, posters)?;
            (routes, gateway, link_service)
        };
        let router = Arc::new(routes);
        let partner_keys = Arc::new(crate::partner_keys::PartnerKeys::open(
            &self.state_dir.join(crate::mirror::DIRECTORY),
        )?);
        let federation = match self.federation {
            Some(settings) => {
                let clock = self.clock.clone();
                let sessions = sessions.clone();
                let router = router.clone();
                let followed = partner_keys.clone();
                let node = keys.node_id();
                let prepared = journals.compute().submit(move || {
                    crate::federation::Federation::new(
                        settings,
                        clock,
                        self.bounds.kt_max_staleness(),
                        sessions,
                        router,
                        own_statement,
                        node,
                        followed,
                        &self.stand_ins,
                    )
                })?;
                Some(Arc::new(prepared.await??))
            }
            None => None,
        };
        // Bind both listeners before launching tasks, so a bind failure leaves nothing
        // running. Failures after task startup cancel and await the tracked tasks. A node that
        // may have to stand by has no claim to the server's addresses before it leads.
        let listen = self.listen;
        let bind = async || {
            rtk_ipc::listen(listen)
                .await
                .map_err(|e| BrokerError::Config(format!("cannot listen on {listen}: {e}")))
        };
        let stands_by = self.leases.needs_lead();
        let mut bound = None;
        if !stands_by {
            bound = Some(bind().await?);
        }
        let (mut peer_listener, mut federation_addr) = (None, None);
        if let Some(federation) = &federation
            && (!stands_by || self.leases.is_cluster())
        {
            let (listener, addr) = crate::federation::bind(federation).await?;
            (peer_listener, federation_addr) = (Some(listener), Some(addr));
        }
        let sources = crate::projection::Sources::new(self.replacements, &self.clock)?;
        let shared = Arc::new(Shared {
            sources,
            appointed,
            home_words: Default::default(),
            archive,
            operator,
            trace: Default::default(),
            enrollment: self.enrollment,
            enrollment_relay: Default::default(),
            secret_revocations: self.secret_revocations,
            metadata: self
                .metadata
                .map(crate::metadata::Policies::new)
                .transpose()?,
            moderators: self.moderators,
            journals,
            keys,
            limits: self.limits,
            bounds: self.bounds,
            rates: self.rates,
            leases: self.leases,
            clock: self.clock,
            hub: crate::hub::Hub::recorded(self.state_dir.join("device-duplicates"))?,
            registry: crate::policy::registry(),
            directory: Directory::new(self.suppressed_cards),
            push: self.push,
            member_hooks: crate::member_hook::Service::new(
                self.member_network,
                self.limits,
                &sessions,
            )?,
            push_queue,
            push_registrations: Registrations::default(),
            limiter: RateLimiter::new(100_000),
            trust: self.trust,
            tracker,
            cancel: CancellationToken::new(),
            revoked: Default::default(),
            consent: Default::default(),
            scope_locks: Default::default(),
            spaces: Default::default(),
            retention_deadlines: Default::default(),
            retention_retry_delay: Default::default(),
            retention_changed: Default::default(),
            kt: Arc::new(kt),
            partner_keys,
            home_log,
            publisher,
            mirror_directory: self.state_dir.join(crate::mirror::DIRECTORY),
            state_directory: self.state_dir,
            audit,
            blobs,
            federation,
            pools: crate::pool::Pools::new(
                self.limits.pool_workers,
                self.limits.pool_queue,
                self.limits.pool_per_sink,
                DurationMs::from_millis(self.limits.retry_after_ms),
            ),
            offer: crate::session::broker_offer(self.postgres, router.capabilities()),
        });
        crate::org_root::check(&shared).await?;
        #[cfg(feature = "gateway-links")]
        {
            gateway.attach(&shared)?;
            link_service.attach(&shared)?;
        }
        #[cfg(feature = "raft")]
        if let Err(error) = shared
            .leases
            .start_raft(
                &shared.journals.primary,
                shared.federation.as_ref(),
                shared.journals.compute().clone(),
                shared.tracker.clone(),
                shared.cancel.clone(),
            )
            .await
        {
            shared.cancel.cancel();
            shared.tracker.close();
            shared.tracker.wait().await;
            return Err(error);
        }
        // Whoever gives this start up while it waits for a majority ends its links too.
        let given_up = shared.cancel.clone().drop_guard();
        let led = async {
            if let Some(listener) = bound {
                return Ok(listener);
            }
            // Only the node that leads has a listener, so whatever stands in front of the nodes
            // finds the one that serves. The links between them carry their agreement meanwhile.
            if let Some(peers) = peer_listener.take() {
                crate::federation::link_members(&shared, peers);
            }
            shared.leases.take_lead().await?;
            if let Some(federation) = &shared.federation
                && !shared.leases.is_cluster()
            {
                let (listener, addr) = crate::federation::bind(federation).await?;
                (peer_listener, federation_addr) = (Some(listener), Some(addr));
            }
            bind().await
        };
        let listener = match led.await {
            Ok(listener) => listener,
            Err(error) => {
                shared.cancel.cancel();
                shared.tracker.close();
                shared.tracker.wait().await;
                return Err(error);
            }
        };
        let local_addr = listener.address;
        if let Some(interval) = shared.leases.renew_interval() {
            let (renewer, ends) = (shared.clone(), sessions.clone());
            shared.tracker.spawn(async move {
                let period = std::time::Duration::from_millis(interval.as_millis());
                loop {
                    tokio::select! {
                        () = tokio::time::sleep(period) => {}
                        () = renewer.cancel.cancelled() => return,
                    }
                    for scope in renewer.leases.renew().await {
                        if let Scope::Space(space) = scope {
                            let active = renewer
                                .spaces
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .get(&space)
                                .cloned();
                            if let Some(handle) = active {
                                handle.signal_lease_loss();
                            }
                        }
                    }
                    if !renewer.leases.leads() {
                        note!(
                            Warn,
                            Step::Broker,
                            "this node no longer leads its cluster and accepts nothing more, start it again and it stands by"
                        );
                        renewer.journals.close(Outcome::Fenced);
                        ends.end_all(&renewer);
                        return;
                    }
                }
            });
        }
        let begin = async {
            let marks = pending_gaps.filter(|_| report.mode == ServingMode::Serving);
            let (begun, fenced_head) = crate::partner_return::finish(
                &shared,
                &mut recovery,
                self.restored,
                marks,
                &mut peer_listener,
            )
            .await?;
            if noted && report.mode == ServingMode::Serving {
                std::fs::remove_file(&pending)
                    .or_else(|error| match error.kind() {
                        // Another directory began this return.
                        std::io::ErrorKind::NotFound => Ok(()),
                        _ => Err(error),
                    })
                    .and_then(|()| rtk_crypto::private_fs::sync_directory(&shared.state_directory))
                    .map_err(|e| BrokerError::Config(format!(
                        "cannot retire partner-recovery.rce: {e}. Repair the state directory and retry ordinary startup"
                    )))?;
            }
            Ok((begun, fenced_head))
        };
        let (begun, fenced_head) = match begin.await {
            Ok(begun) => begun,
            Err(error) => {
                shared.cancel.cancel();
                shared.tracker.close();
                shared.tracker.wait().await;
                return Err(error);
            }
        };
        given_up.disarm();
        crate::tenure::watch(&shared, &sessions, self.restored, begun);
        report.kt_complete = rtk_env::failpoint!("broker.initial_kt_recovery").is_ok()
            && crate::kt::recover(&shared, fenced_head).await;
        // A missing suffix needs another read even if the audit sweep is
        // blocked. Finish each recovery under the scope lock before stopping.
        if shared.kt.incomplete() {
            let owner = shared.clone();
            shared.tracker.spawn(async move {
                while owner.kt.incomplete() {
                    tokio::select! {
                        () = owner.cancel.cancelled() => break,
                        () = tokio::time::sleep(std::time::Duration::from_secs(1)) => {}
                    }
                    crate::kt::recover(&owner, None).await;
                }
            });
        }
        crate::kt::keep_key_changes(&shared);
        crate::witnessing::start(&shared);
        rebuild_directory(&shared).await;
        if shared.keys.cluster {
            // Another node takes in changes too, and tells no one of them.
            let shared = shared.clone();
            shared.tracker.clone().spawn(async move {
                loop {
                    tokio::select! {
                        () = shared.cancel.cancelled() => break,
                        () = tokio::time::sleep(DIRECTORY_REFRESH) => {}
                    }
                    rebuild_directory(&shared).await;
                }
            });
        }
        shared.tracker.spawn(crate::device_sessions::run(
            shared.clone(),
            sessions.clone(),
        ));
        shared.tracker.spawn(crate::blob::run(shared.clone()));
        let push_rx = Arc::new(tokio::sync::Mutex::new(push_rx));
        for _ in 0..PUSH_WORKERS.get() {
            shared
                .tracker
                .spawn(push_worker(shared.clone(), push_rx.clone()));
        }
        #[cfg(feature = "acme")]
        if let Some(renewal) = self.renewal {
            shared.tracker.spawn(renewal.run(shared.cancel.clone()));
        }
        // Recover dormant wakes before admitting members or peers. A late startup seed
        // must not overwrite the deadline already owned by a live actor (PRD §8.1).
        if let Err(error) = crate::space::start_retention(&shared).await {
            shared.cancel.cancel();
            shared.tracker.close();
            shared.tracker.wait().await;
            return Err(error);
        }
        let server = Arc::new(Server {
            shared: shared.clone(),
            sessions: sessions.clone(),
            router,
            tls: self.tls,
            relay_lookups: self.relay_lookups,
            #[cfg(feature = "ohttp")]
            oblivious_gateways: self.oblivious_gateways,
            allowed_origins: self.allowed_origins,
            behind_proxy: self.behind_proxy,
            member_operated_log: self.member_operated_log,
            // A broker with the ordinary link service built in serves `/l/<id>` itself unless
            // the assembler supplied another service.
            #[cfg(feature = "gateway-links")]
            links: self.links.or_else(|| {
                let service: Arc<dyn crate::router::LinkService> = link_service.clone();
                Some(service)
            }),
            #[cfg(not(feature = "gateway-links"))]
            links: self.links,
            statement,
        });
        for kind in [
            rtk_store::JournalKind::Authority,
            rtk_store::JournalKind::Evidence,
        ] {
            shared
                .tracker
                .spawn(crate::journal::recover_pending(shared.clone(), kind));
        }
        shared.tracker.spawn(
            sessions
                .clone()
                .watch_revocations(shared.clone(), watch_from),
        );
        if shared.enrollment.is_some() {
            shared
                .tracker
                .spawn(sessions.clone().watch_authority(shared.clone()));
        }
        if durability != rtk_store::Durability::Local {
            // Announce idle topology changes too. Admission, status and signed
            // offers read the store directly, never this monitor's last sample.
            let primary = shared.journals.primary.clone();
            let cancel = shared.cancel.clone();
            shared.tracker.spawn(async move {
                let mut last = Some(durability);
                loop {
                    let observed = tokio::select! {
                        () = cancel.cancelled() => return,
                        result = async {
                            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                            primary.primary_durability().await
                        } => result.ok(),
                    };
                    if last != observed {
                        match observed {
                            Some(current) => log_durability(current),
                            None => note!(Warn, Step::Storage, "primary durability unknown"),
                        }
                        last = observed;
                    }
                }
            });
        }
        shared.tracker.spawn(crate::unproven::run_proven(
            shared.clone(),
            sessions.clone(),
        ));
        shared.tracker.spawn(serve(server, listener));
        crate::federation::start(&shared, peer_listener);
        note!(
            Info,
            Step::Listener,
            "broker serving",
            broker = shared.broker_id(),
            port = local_addr.port()
        );
        Ok(Broker {
            shared,
            sessions,
            local_addr,
            federation_addr,
            report,
        })
    }
}

fn log_durability(durability: rtk_store::Durability) {
    use rtk_store::Durability;
    macro_rules! say {
        ($level:ident, $sentence:literal) => {
            note!(
                $level,
                Step::Storage,
                $sentence,
                e1 = durability.supports_e1()
            )
        };
    }
    match durability {
        Durability::Local => say!(Info, "the primary is local storage"),
        Durability::Standalone => say!(Info, "the primary shows no replication"),
        Durability::SynchronousQuorum => say!(Info, "the primary has a synchronous quorum"),
        Durability::AsyncOnly => say!(
            Warn,
            "the primary may lose acknowledged writes on a failover"
        ),
        Durability::Unflushed => {
            say!(Warn, "the primary may lose acknowledged writes on a crash")
        }
    }
}

/// Say what a check of the journals found, without the name of a damaged object.
fn journal_problem(kind: JournalKind, scope: Scope, failure: &rtk_store::RestoreFailure) {
    use rtk_store::RestoreFailure;
    macro_rules! say {
        ($sentence:literal) => {
            note!(
                Warn,
                Step::Journal,
                $sentence,
                evidence = kind == JournalKind::Evidence,
                space = scope.space(),
                principal = scope.principal(),
                org = scope.org()
            )
        };
    }
    match failure {
        RestoreFailure::Unavailable => say!("a journal cannot be read"),
        RestoreFailure::UnavailableObject(_) => say!("an object of a journal cannot be read"),
        RestoreFailure::MissingRecovery(_) => {
            say!("a journal lacks a recovery that the primary records as completed")
        }
        RestoreFailure::HashChainGap => say!("a journal's hash chain has a gap"),
        RestoreFailure::Forged(_) => {
            say!("an object of a journal is not this broker's, or not for its place")
        }
        RestoreFailure::BehindWitness => say!("a journal is behind its last witnessed head"),
        RestoreFailure::LocalOnly => {
            say!("a restored journal has no independent store that shows it complete")
        }
    }
}

/// Push workers: provider calls never run on a space actor or a connection task (§15.1).
pub(crate) const PUSH_WORKERS: std::num::NonZeroUsize = std::num::NonZeroUsize::new(4).unwrap();
/// Pings waiting for a worker.
const PUSH_QUEUE: usize = 1_024;

async fn push_worker<P, J>(
    shared: Arc<Shared<P, J>>,
    queue: Arc<tokio::sync::Mutex<tokio::sync::mpsc::Receiver<crate::push::PushPing>>>,
) where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    loop {
        let ping = tokio::select! {
            ping = async { queue.lock().await.recv().await } => ping,
            () = shared.cancel.cancelled() => None,
        };
        let Some(ping) = ping else { return };
        shared.push_queue.taken(ping.device);
        let sent = tokio::select! {
            sent = shared.push.ping(ping) => sent,
            () = shared.cancel.cancelled() => return,
        };
        if let Err(outcome) = sent {
            note!(
                Debug,
                Step::Delivery,
                "push ping not sent",
                principal = ping.device.0,
                device = ping.device.1,
                outcome
            );
        }
    }
}

/// How often a node of a cluster reads what the others listed and unlisted.
const DIRECTORY_REFRESH: std::time::Duration = std::time::Duration::from_secs(30);

/// Re-list every Listed space and principal from the applied authority journal.
async fn rebuild_directory<P, J>(shared: &Arc<Shared<P, J>>)
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let scopes = match shared.journals.authority.scopes().await {
        Ok(scopes) => scopes,
        Err(error) => {
            note!(
                Error,
                Step::Discovery,
                "the directory lists nothing until the next start",
                outcome = rtk_types::HasOutcome::outcome(&error),
                development_detail = rtk_env::log::causes(&error)
            );
            return;
        }
    };
    let skipped = |scope: Scope, outcome: Outcome| {
        note!(
            Warn,
            Step::Discovery,
            "not listed in the directory",
            space = scope.space(),
            principal = scope.principal(),
            outcome
        )
    };
    for scope in scopes {
        if let Scope::Principal(principal) = scope {
            match crate::authority::principal_listing(shared, principal).await {
                Ok((visibility, Some(stored))) => shared.directory.project(
                    rtk_proto::CardSubject::Principal(principal),
                    visibility,
                    Some(stored.card),
                ),
                Ok((_, None)) => {}
                Err(error) => skipped(scope, rtk_types::HasOutcome::outcome(&error)),
            }
            continue;
        }
        let Scope::Space(space) = scope else { continue };
        let bytes = match shared.journals.authority_state(scope, policy_key()).await {
            Ok(Some(bytes)) => bytes,
            Ok(None) => continue,
            Err(error) => {
                skipped(scope, rtk_types::HasOutcome::outcome(&error));
                continue;
            }
        };
        match decode::<crate::policy::SpacePolicy>(&bytes) {
            Ok(policy) => shared.directory.project(
                rtk_proto::CardSubject::Space(space),
                policy.visibility,
                policy.card,
            ),
            Err(error) => skipped(scope, rtk_types::HasOutcome::outcome(&error)),
        }
    }
}

/// A running broker.
pub struct Broker<P, J> {
    shared: Arc<Shared<P, J>>,
    sessions: Arc<Sessions>,
    local_addr: SocketAddr,
    federation_addr: Option<SocketAddr>,
    report: RestoreReport,
}

impl<P, J> Drop for Broker<P, J> {
    fn drop(&mut self) {
        self.shared.cancel.cancel();
    }
}

impl<P, J> Broker<P, J>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    /// Whether the hosted webhook pool is cooling down this registration (§15.3).
    pub fn webhook_breaker_open(&self, id: rtk_types::RegistrationId) -> bool {
        self.shared
            .member_hooks
            .workers()
            .breaker_open(id, self.shared.now())
    }

    /// Opt into local §15.4 decision observations for this instance and its clones.
    /// Returns false if already attached. Supply a fast, non-reentrant sink: records
    /// describe decisions inside transactions, including those later rolled back.
    pub fn trace_decisions(&self, sink: Arc<dyn rtk_env::TraceSink>) -> bool {
        self.shared.trace.set(sink).is_ok()
    }

    /// The trusted hosted-service interface for durable lifecycle changes and replay.
    pub fn authority(&self) -> crate::router::Authority {
        crate::context::authority(&self.shared)
    }
    /// Catch up the signed audit log before reading. A collector interrupted by
    /// shutdown returns target-unavailable and resumes on the next start.
    pub async fn audit_records(
        &self,
        scope: Scope,
        from: u64,
    ) -> BrokerResult<Vec<rtk_proto::Signed<rtk_retention::audit::AuditRecord>>> {
        crate::audit::collect(&self.shared).await?;
        let audit = self.shared.audit.clone();
        crate::space::run_compute(&self.shared, move || audit.read(scope, from, 256)).await
    }

    /// The sequencer's persisted transport outcome for one device's copy (§8.5). Intended for
    /// trusted service/report assembly; a cursor recovery read does not claim a live delivery.
    pub async fn delivery_outcome(
        &self,
        target: rtk_types::MessageRef,
        device: rtk_types::DeviceId,
    ) -> BrokerResult<Option<rtk_retention::copy::CopyState>> {
        let (reply, response) = tokio::sync::oneshot::channel();
        crate::space::handle(&self.shared, target.space).submit(
            crate::space::Command::DeliveryState {
                target,
                device,
                reply,
            },
            rtk_types::DurationMs::from_millis(self.shared.limits.retry_after_ms),
        )?;
        response
            .await
            .map_err(|_| BrokerError::refused(rtk_types::Outcome::TargetUnavailable))?
    }

    /// The durable head to checkpoint or mirror through `rtk-kt`. The witness driver retains
    /// the resulting `WitnessedJournalHead` outside this primary and supplies it through
    /// `BrokerBuilder::witnessed_heads` when starting a restored broker.
    pub async fn journal_head(
        &self,
        kind: rtk_store::JournalKind,
        scope: rtk_proto::Scope,
    ) -> BrokerResult<rtk_proto::JournalHead> {
        let journal = match kind {
            rtk_store::JournalKind::Authority => &self.shared.journals.authority,
            rtk_store::JournalKind::Evidence => &self.shared.journals.evidence,
        };
        Ok(journal.head(scope).await?)
    }
    pub async fn checkpoint_journals(&self) -> BrokerResult<crate::WitnessedHeads> {
        self.shared
            .publisher
            .as_ref()
            .ok_or_else(|| BrokerError::refused(rtk_types::Outcome::CapabilityAbsent))?
            .publish(&self.shared)
            .await
    }

    /// The address it listens on.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// The address its peer listener listens on, when it federates.
    pub fn federation_addr(&self) -> Option<SocketAddr> {
        self.federation_addr
    }

    /// Attach a socketless session for a device homed here (§17.3: the member delivery webhook;
    /// bridge posting and notify delivery likewise), authenticated like any session by the
    /// device's certificate and its principal's credential and subscribed from `cursors`. The
    /// frames a WSS session would carry go to `sink`, in order, inside `class`'s worker pool.
    /// Refused `device-duplicate` while the device has a live session; it ends when the device
    /// connects, is revoked, its pool has no room, the sink gives up, or it is closed, and a new
    /// one resumes from the member's cursors.
    pub async fn attach_sink(
        &self,
        class: crate::pool::PoolClass,
        certificate: rtk_proto::Signed<rtk_proto::DeviceCertificate>,
        credential: rtk_proto::Signed<rtk_proto::PrincipalCredential>,
        cursors: Vec<rtk_proto::Cursor>,
        sink: Arc<dyn crate::router::FrameSink>,
    ) -> BrokerResult<crate::sink::SinkSession> {
        crate::sink::attach(
            &self.shared,
            &self.sessions,
            class,
            certificate,
            credential,
            cursors,
            sink,
        )
        .await
    }

    /// Whether a link to `peer` is up.
    pub fn peered(&self, peer: BrokerId) -> bool {
        self.shared.federation.as_ref().is_some_and(|federation| {
            federation
                .named(peer)
                .is_some_and(|peer| federation.is_linked(peer))
        })
    }

    /// Refresh an org's witnessed KT checkpoint for a pinned peer. The log key and witness
    /// policy remain operator-pinned; changed heads need a valid consistency proof.
    pub async fn peer_checkpoint(
        &self,
        peer: BrokerId,
        org: rtk_types::OrgId,
        checkpoint: rtk_kt::CheckpointNote,
        consistency: Vec<u8>,
    ) -> BrokerResult<()> {
        let peer = self
            .shared
            .federation
            .as_ref()
            .and_then(|federation| federation.named(peer))
            .unwrap_or(peer);
        crate::peer_trust::take(&self.shared, peer, org, checkpoint, consistency).await
    }

    /// Proof for the members that this broker committed their appointment (§18.4).
    pub async fn installed(
        &self,
        space: rtk_types::SpaceId,
    ) -> BrokerResult<rtk_proto::Signed<crate::succession::Installed>> {
        Ok(crate::succession::proof(&self.shared, space).await?.1)
    }

    pub(crate) fn lead_lost(&self) -> Option<CancellationToken> {
        self.shared.leases.lead_lost().cloned()
    }

    /// Its broker ID.
    pub fn broker_id(&self) -> BrokerId {
        self.shared.broker_id()
    }

    /// Its signing key (endpoints pin it as the sequencer key).
    pub fn verifying_key(&self) -> VerifyingKey {
        self.shared.keys.verifying_key()
    }

    /// What the startup repair and restore check found (the restore report, §19).
    pub fn restore_report(&self) -> &RestoreReport {
        &self.report
    }

    /// Current primary durability. Independent journal qualification is separate.
    pub async fn primary_durability(&self) -> BrokerResult<rtk_store::Durability> {
        Ok(self.shared.journals.primary.primary_durability().await?)
    }

    /// The serving mode.
    pub fn serving_mode(&self) -> ServingMode {
        self.shared.journals.mode()
    }

    /// Record an identity authority's signed enrollment status before issuing a link-enrolled
    /// principal's credential. The journal is the commit point; updates end existing sessions
    /// so they must authenticate again under the new status.
    pub async fn principal_status(
        &self,
        status: rtk_proto::Signed<crate::wire::PrincipalStatus>,
    ) -> BrokerResult<crate::wire::AuthorityAck> {
        crate::authority::principal_status(
            &self.shared,
            &self.sessions,
            crate::wire::PrincipalStatusSubmit { status },
        )
        .await
    }

    /// Append a principal's state to the hosted KT log (the identity authority's path).
    pub async fn kt_append(
        &self,
        identifier: LookupIdentifier,
        entry: rtk_kt::KtEntry,
        at: Timestamp,
    ) -> BrokerResult<LogAppend> {
        crate::kt::publish(
            &self.shared,
            crate::kt::Replaces::Any,
            identifier,
            entry,
            at,
        )
        .await
    }

    /// Read an operator-provisioned principal entry for idempotent startup bootstrap.
    pub async fn kt_entry(
        &self,
        principal: rtk_types::PrincipalId,
    ) -> BrokerResult<Option<rtk_kt::KtEntry>> {
        crate::kt::held(&self.shared, principal).await
    }

    /// The current KT checkpoint's signer key.
    pub fn kt_log_key(&self) -> rtk_kt::TransparencyPublicKey {
        self.shared.keys.kt_log().public_key()
    }

    /// The KT VRF public key.
    pub fn kt_vrf_key(&self) -> rtk_kt::VrfPublicKey {
        self.shared.keys.kt_vrf().public_key()
    }

    /// Stop accepting work, cancel every task, and wait for them to end. Every task ends on
    /// cancellation (each wait it makes is cancellable or bounded), so this returns only once
    /// none is left; a task still running after each ten seconds is reported.
    pub async fn shutdown(&self) {
        self.shared.cancel.cancel();
        self.sessions.end_all(&self.shared);
        self.shared.leases.stop();
        self.shared.tracker.close();
        while tokio::time::timeout(
            std::time::Duration::from_secs(10),
            self.shared.tracker.wait(),
        )
        .await
        .is_err()
        {
            note!(
                Warn,
                Step::Process,
                "broker tasks are still ending",
                tasks = self.shared.tracker.len()
            );
        }
    }

    /// The number of broker tasks still running (none after [`Broker::shutdown`]).
    pub fn task_count(&self) -> usize {
        self.shared.tracker.len()
    }
}
