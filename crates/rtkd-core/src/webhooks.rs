//! This endpoint's own webhooks (PRD §17.3 "Egress webhook" and "Ingest webhook", §25 C1 and E4).
//!
//! Egress: messages a selector matches leave as signed plaintext to a sink the space approved.
//! Every delivery is one journaled effect of the `EffectRunner` (docs/ARCHITECTURE.md §3.4), so its
//! attempt and disclosure are durable before the first byte, and everything the space and the
//! author allow is decided again between connecting and sending. The broker never learns a sink.
//!
//! A `compat-hmac` registration's secret is a custodian's, which signs only what it sends itself
//! (§7.11), so its deliveries leave from there, under the same effect and the same last check.
//!
//! What a registration needs across restarts is one private file. Its signing seeds are wrapped to
//! the endpoint's key store, and a message's words stay in its sealed request, with the exact
//! bytes of a delivery beside the record only from its first attempt until its last.
use crate::{
    Error, Result,
    endpoint::EndpointRuntime,
    notify_worker::{BoundUse, Custody, Used},
    ops::{DispatchContext, domain},
};
use rtk_delivery::{AuthorizationDecision, EgressAuthorization, RetryDecision, authorize_egress};
use rtk_env::Clock;
use rtk_env::log::{Step, note};
use rtk_proto::{DisclosedObject, DisclosurePath, LedgerId, RecipientClass};
use rtk_sdk::{
    BrokerClient, CallResult, Disclosure, EffectOutcome, EffectPermit, EffectRunner,
    EffectStanding, Endpoint, ExternalDeclaration, ExternalResponse, ExternalSystem, LookupAnswer,
    OutboundEvent, SdkError,
};
use rtk_secrets::policy::Parameter;
use rtk_types::{
    BurnClass, BurnTrigger, DurationMs, E3Stance, EffectClass, Generation, HasOutcome, Kind,
    MessageRef, Outcome, PrincipalId, RegistrationId, RequestId, SecretHandleId, Seq, SpaceId,
    Timestamp, defaults,
};
use rtk_webhooks::{
    Ed25519SigningKey, SigningMode, WebhookSigner,
    event::{Content, Egress as EgressEvent, EventId, FrozenEvent},
    registration::{Registration, Stance, State},
    selector::Selector,
    signing::NoMac,
    workers::{WorkerLimits, Workers},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    future::Future,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock, PoisonError, Weak},
    time::Duration,
};
use tokio_util::sync::CancellationToken;

mod content;
pub(crate) mod ingest;

const TICK: Duration = Duration::from_secs(3);
/// Message rows one round reads; the cursor resumes where it stopped.
const SCAN: usize = 64;
/// Deliveries waiting for one sink. Reading of new messages stops at it.
const WAITING: usize = 256;
/// Messages waiting for one author's decision about webhooks, and for all authors' together. They
/// wait beside the others, and past this they are skipped and reported, so an author who decides
/// nothing neither holds up anyone else nor fills the record.
const UNDECIDED: usize = 256;
const UNDECIDED_TOTAL: usize = 4096;
/// How long a message waits before its author's decision, or a feed, is looked at again.
const DEFERRAL: DurationMs = DurationMs::from_secs(30);
/// Finished deliveries kept for the registrant to read.
const REPORTED: usize = 256;
/// How long one request's capability and lease are relied on before the next attempt gets its own.
const REQUEST_LIFETIME: DurationMs = DurationMs::from_mins(25);
/// The most messages one approval covers.
pub(crate) const REACH: u64 = 100_000;

/// One registration served by this endpoint.
#[derive(Serialize, Deserialize)]
pub(crate) enum Hook {
    Egress(Box<Egress>),
    Ingest(Box<ingest::Ingest>),
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Egress {
    pub registration: Registration,
    /// What the space was asked to approve, and whether it did.
    pub approval: rtk_sdk::EgressWebhook,
    pub proposal: rtk_types::ProposalId,
    pub declared: bool,
    pub removed: bool,
    pub keys: Vec<Key>,
    /// The `compat-hmac` secret the space is asked about, before the registration is made.
    pub signing_handle: Option<SecretHandleId>,
    pub age_recipient: Option<String>,
    pub cursor: Seq,
    /// Messages of the approval's reach already used.
    pub spent: u64,
    pub jobs: Vec<Job>,
    /// When a delivery was confirmed, including by reconciliation (§21.1).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delivered: Vec<(Timestamp, EventId, u64)>,
    /// Requests that may still be sequenced after their delivery lets go of them.
    /// Once accepted, the job itself tracks the copy until it is erased.
    pub authored: Vec<(RequestId, Timestamp)>,
    /// The devices that were members when the space was last told of the registration.
    pub told: BTreeSet<rtk_types::DeviceId>,
}
/// A signing key, newest first. A retired one signs beside the current one until every event that
/// could have been queued under it is final (§17.3 "Key rotation").
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Key {
    pub generation: Generation,
    pub material: Material,
    pub retired: Option<Timestamp>,
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) enum Material {
    Ed25519 {
        public: [u8; 32],
        seed: rtk_crypto::HpkeEnvelope,
    },
    /// `compat-hmac`: a secret the sink shares, which only the custodian that holds it signs with.
    Shared(SecretHandleId),
}
impl Key {
    pub(crate) fn public(&self) -> Option<[u8; 32]> {
        match self.material {
            Material::Ed25519 { public, .. } => Some(public),
            Material::Shared(_) => None,
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Job {
    pub message: MessageRef,
    pub event: EventId,
    pub queued: Timestamp,
    /// Fixed at first dead letter, capped by the original E2 retention promise.
    redrive_until: Option<Timestamp>,
    digest: Option<[u8; 32]>,
    prior_duplicates: u64,
    pub state: JobState,
    pub reason: Option<Outcome>,
    /// When the state was reached, or for a waiting one, when it is next due.
    pub at: Timestamp,
    pub failures: u32,
    /// All requests for this event stay in the same journal, even if a different solo
    /// becomes the default. Absent on records written before the space was saved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    carrier: Option<SpaceId>,
    /// The request that carries the current attempt, and when a new one is needed.
    pub request: Option<(RequestId, Timestamp)>,
    /// Whether that request discloses to a sink the host runs.
    pub hosted: bool,
    /// Its words are kept here: in the request, and from the first attempt as the exact event.
    pub kept: bool,
    pub author: PrincipalId,
    /// It waits for its author's decision, which nobody else's message waits for.
    pub undecided: bool,
    /// Earlier requests of a delivery that may be repeated, whose attempts may have arrived. If
    /// nothing says later that the event was delivered, these are what is unknown about it.
    pub arrived: Vec<RequestId>,
}
impl Job {
    async fn carrier(&self, runtime: &EndpointRuntime) -> Result<SpaceId> {
        if let Some(space) = self.carrier {
            return Ok(space);
        }
        // Recover an older record from the request itself. A missing attempt log in
        // today's default space would otherwise look like permission to send again.
        let mut found = None;
        for request in self
            .arrived
            .iter()
            .copied()
            .chain(self.request.map(|r| r.0))
        {
            if let Some(space) = request_home(runtime.endpoint(), request).await?
                && found
                    .replace(space)
                    .is_some_and(|previous| previous != space)
            {
                return Err(Error::refused(
                    Outcome::CasConflict,
                    "webhook journals disagree",
                ));
            }
        }
        match found {
            Some(space) => Ok(space),
            None if self.state == JobState::Unknown || !self.arrived.is_empty() => Err(
                Error::refused(Outcome::PolicyInputStale, "missing webhook journal"),
            ),
            None => Ok(runtime.ensure_solo().await?.0),
        }
    }
}

/// A request written before its space was recorded, or sequenced after its job ended.
async fn request_home(endpoint: &Endpoint, request: RequestId) -> Result<Option<SpaceId>> {
    let mut found = None;
    for space in endpoint.spaces().await.map_err(domain)? {
        match endpoint.request_message(space, request).await {
            Ok(_) => {
                if endpoint.space_info(space).await.map_err(domain)?.kind
                    == rtk_sdk::SpaceKind::Solo
                    && found.replace(space).is_some()
                {
                    return Err(Error::refused(
                        Outcome::CasConflict,
                        "ambiguous webhook request",
                    ));
                }
            }
            Err(SdkError::Outcome(Outcome::NotFound)) => {}
            Err(error) => return Err(domain(error)),
        }
    }
    Ok(found)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum JobState {
    Waiting,
    Unknown,
    Rejected,
    Skipped,
    Dead,
}

/// The sealed argument of a delivery's request: what the message was when it was selected.
#[derive(Serialize, Deserialize)]
struct Plan {
    message: MessageRef,
    event: EventId,
    created: Timestamp,
    author: PrincipalId,
    kind: Kind,
    text: content::Rendered,
    attachments: Vec<String>,
    burn: BurnClass,
}

/// The operations an egress delivery runs as, one per stance the space can approve.
pub fn operation_descriptors() -> Result<Vec<rtk_policy::OperationDescriptor>> {
    [
        ("once", EffectClass::E3, E3Stance::AtMostOnce),
        ("tolerant", EffectClass::E3, E3Stance::AtLeastOnce),
        ("keyed", EffectClass::E2, E3Stance::AtMostOnce),
    ]
    .into_iter()
    .map(|(name, class, stance)| {
        let op = format!("rtk.webhooks.egress.{name}");
        rtk_policy::OperationDescriptor::new(
            &op,
            "rtk.webhooks.egress/1",
            [rtk_policy::Right::new(&op).map_err(domain)?],
            rtk_types::OpClass::Act,
            class,
            stance,
            false,
            false,
        )
        .map_err(domain)
    })
    .collect()
}
fn operation(stance: &Stance) -> &'static str {
    match stance {
        Stance::AtMostOnce | Stance::ShortWindow { .. } => crate::reconciler::WEBHOOK_ONCE,
        Stance::DuplicateTolerant => "rtk.webhooks.egress.tolerant",
        Stance::E2 { .. } => "rtk.webhooks.egress.keyed",
    }
}

pub(crate) fn directory(state: &Path) -> Result<PathBuf> {
    let directory = state.join("webhooks");
    rtk_ipc::ensure_secure_socket_dir(&directory)?;
    Ok(directory)
}
const PARTIAL: &str = ".partial-";
/// Held while a file is written, so that a sweep takes only what a crash left.
static WRITING: Mutex<()> = Mutex::new(());
/// Delete what a crash left half written: it may hold a message's words, and nothing names it.
fn sweep(state: &Path) -> Result<()> {
    let _writing = WRITING.lock().unwrap_or_else(PoisonError::into_inner);
    for entry in std::fs::read_dir(directory(state)?)? {
        let entry = entry?;
        if entry.file_name().to_string_lossy().starts_with(PARTIAL) {
            std::fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}
pub(crate) fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let parent = path
        .parent()
        .ok_or_else(|| Error::malformed("webhook state path"))?;
    let _writing = WRITING.lock().unwrap_or_else(PoisonError::into_inner);
    // A temporary file is private from creation.
    let mut file = tempfile::Builder::new()
        .prefix(PARTIAL)
        .tempfile_in(parent)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|error| Error::Io(error.error))?;
    rtk_crypto::private_fs::sync_directory(parent)?;
    Ok(())
}
pub(crate) fn load(state: &Path, id: RegistrationId) -> Result<Option<Hook>> {
    match std::fs::read(
        state
            .join("webhooks")
            .join(format!("{}.rce", id.to_bare_string())),
    ) {
        Ok(bytes) => rtk_codec::from_slice_with_limits(
            &bytes,
            rtk_codec::Limits {
                max_size: 8 * 1024 * 1024,
                max_depth: 48,
                max_seq_len: 65536,
            },
        )
        .map(Some)
        // One from before a change of layout says so: it is to be registered again.
        .map_err(Error::unreadable("webhook registration record")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}
pub(crate) fn save(state: &Path, id: RegistrationId, hook: &Hook) -> Result<()> {
    write(
        &directory(state)?.join(format!("{}.rce", id.to_bare_string())),
        &rtk_codec::to_vec(hook).map_err(domain)?,
    )
}
pub(crate) fn store(state: &Path, hook: &Egress) -> Result<()> {
    save(state, hook.id(), &Hook::Egress(Box::new(hook.clone())))
}
/// Every registration this endpoint serves.
pub(crate) fn registrations(state: &Path) -> Result<Vec<RegistrationId>> {
    let entries = match std::fs::read_dir(state.join("webhooks")) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    let mut ids = Vec::new();
    for entry in entries {
        if let Some(id) = entry?
            .file_name()
            .to_str()
            .and_then(|name| name.strip_suffix(".rce"))
            .and_then(|name| RegistrationId::from_bare_str(name).ok())
        {
            ids.push(id);
        }
    }
    ids.sort();
    Ok(ids)
}
/// A registration's record changes one step at a time, whoever changes it.
pub(crate) async fn exclusive(
    state: &Path,
    id: RegistrationId,
) -> tokio::sync::OwnedMutexGuard<()> {
    type Locks = Mutex<BTreeMap<PathBuf, Weak<tokio::sync::Mutex<()>>>>;
    static LOCKS: OnceLock<Locks> = OnceLock::new();
    let lock = {
        let mut locks = LOCKS
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        locks.retain(|_, lock| lock.strong_count() != 0);
        let path = state.join(id.to_string());
        match locks.get(&path).and_then(Weak::upgrade) {
            Some(lock) => lock,
            None => {
                let lock = Arc::new(tokio::sync::Mutex::new(()));
                locks.insert(path, Arc::downgrade(&lock));
                lock
            }
        }
    };
    lock.lock_owned().await
}

/// The network a sink is reached through: the operator's own policy, never a registration's.
pub(crate) fn network(context: &DispatchContext) -> Result<rtk_net::Network> {
    let config = context.config.webhooks()?;
    let ca = config
        .ca
        .iter()
        .map(std::fs::read)
        .collect::<std::io::Result<Vec<_>>>()?;
    let origins: Vec<String> = config
        .internal
        .iter()
        .map(|sink| sink.origin.clone())
        .collect();
    let internal: Vec<_> = config
        .internal
        .into_iter()
        .map(|sink| (sink.origin, sink.addresses))
        .collect();
    rtk_net::Network::https(&origins, &ca, &internal, Arc::new(rtk_env::SystemClock))
        .and_then(|network| {
            network.with_sink_policy(
                &config.allowed_origins,
                &config.denied_origins,
                config.source_address,
            )
        })
        .map_err(domain)
}

impl Key {
    /// A fresh key of `registration`, whose seed only this endpoint's key store opens.
    pub(crate) async fn generate(
        runtime: &EndpointRuntime,
        registration: RegistrationId,
        generation: Generation,
    ) -> Result<Self> {
        let mut seed = zeroize::Zeroizing::new([0u8; 32]);
        rand_core::RngCore::fill_bytes(&mut rtk_crypto::OsRng, &mut *seed);
        let public = signer(&seed).verifying_key().to_bytes();
        let keys = runtime.policy_keys(true).await?;
        Ok(Self {
            generation,
            material: Material::Ed25519 {
                public,
                seed: crate::secret_state::wrap_webhook(&keys, registration, &seed)?,
            },
            retired: None,
        })
    }
    /// The next key of `registration`: made here, or for `compat-hmac`, the secret its registrant
    /// put in custody for exactly this sink.
    pub(crate) async fn next(
        context: &DispatchContext,
        runtime: &EndpointRuntime,
        config: &rtk_webhooks::registration::Config,
        generation: Generation,
        handle: Option<SecretHandleId>,
    ) -> Result<Self> {
        match (config.signing_mode, handle) {
            (SigningMode::Ed25519, None) => Self::generate(runtime, config.id, generation).await,
            (SigningMode::CompatHmac, Some(handle)) => {
                shared_secret(context, config, handle).await?;
                Ok(Self {
                    generation,
                    material: Material::Shared(handle),
                    retired: None,
                })
            }
            (SigningMode::Ed25519, Some(_)) => Err(Error::malformed(
                "a signing key is generated where it signs, never supplied",
            )),
            (SigningMode::CompatHmac, None) => Err(Error::malformed(
                "compat-hmac signs with a secret in custody, named by its handle",
            )),
        }
    }
    async fn open(
        &self,
        runtime: &EndpointRuntime,
        registration: RegistrationId,
    ) -> Result<WebhookSigner> {
        let Material::Ed25519 { public, seed } = &self.material else {
            return Err(Error::denied("a shared secret signs in custody"));
        };
        let keys = runtime.policy_keys(false).await?;
        let seed = crate::secret_state::open_webhook(&keys, registration, seed)?;
        let key = signer(&seed);
        if key.verifying_key().to_bytes() != *public {
            return Err(Error::refused(
                Outcome::SignatureInvalid,
                "webhook signing key binding",
            ));
        }
        Ok(WebhookSigner::Ed25519(key))
    }
}
fn signer(seed: &[u8; 32]) -> Ed25519SigningKey {
    Ed25519SigningKey::generate(&mut rtk_crypto::SeededRng::from_seed(*seed))
}

/// The custodian operation a `compat-hmac` delivery is, under its stance's effect class.
fn delivery_use(stance: &Stance) -> &'static str {
    match stance {
        Stance::E2 { .. } => "deliver_keyed_event",
        _ => "deliver_event",
    }
}
/// A `compat-hmac` secret must be fit for its one purpose before anyone is asked to approve it:
/// bound to this sink's origin and path, and never to be shown again (§17.3, §7.11).
pub(crate) async fn shared_secret(
    context: &DispatchContext,
    config: &rtk_webhooks::registration::Config,
    handle: SecretHandleId,
) -> Result<()> {
    use rtk_secrets::policy::{Destination, ParameterRule, Reveal};
    let record = crate::bound_use::usable(context, handle).await?;
    let clause =
        crate::notify_worker::permitted(&record, "webhook-v1", delivery_use(&config.stance))?;
    let sink = rtk_net::Destination::parse(&config.sink_url).map_err(domain)?;
    let path = path(&sink);
    let bound = matches!(&clause.destination, Destination::Origin { origin, .. }
            if *origin == sink.origin().as_str())
        && matches!(clause.parameters.get("path"), Some(ParameterRule::Enumeration(paths))
            if paths.len() == 1 && paths.contains(path));
    if !bound {
        return Err(Error::denied("the secret signs for another sink"));
    }
    if record.policy.reveal != Reveal::Never {
        return Err(Error::denied(
            "a webhook secret is shown once, when it is made: its policy must be reveal never",
        ));
    }
    usable_custody(context).await
}
/// This endpoint uses a webhook's secret itself, and a custodian it can drive refuses every such
/// use (§7.11, §17.5): say so before anyone is told of a webhook that could never work.
pub(crate) async fn usable_custody(context: &DispatchContext) -> Result<()> {
    // Whoever asks for the webhook, the daemon signs its deliveries.
    let classes = context.own().current_classes().await;
    if classes.custodian == rtk_types::CustodianClass::Sc3
        || classes.enforcement == rtk_types::EnforcementClass::X0
    {
        return Err(Error::refused(
            Outcome::UnsupportedForRecipient,
            "a webhook's shared secret needs a custodian under its own service identity: use a system install, an ordinary Linux install that confines every agent (`rtk daemon status` says what is missing), or a key pair (ed25519)",
        ));
    }
    Ok(())
}
/// What follows the origin in a sink's URL.
fn path(sink: &rtk_net::Destination) -> &str {
    sink.url()
        .strip_prefix(sink.origin().as_str())
        .filter(|path| !path.is_empty())
        .unwrap_or("/")
}

impl Egress {
    async fn delivered(&mut self, endpoint: &Endpoint, carrier: SpaceId, job: &Job) -> Result<()> {
        let mut duplicates = 0;
        if self.registration.config().stance == Stance::DuplicateTolerant
            && let Some((request, _)) = job.request
        {
            duplicates = job.prior_duplicates.saturating_add(
                EffectRunner::new(endpoint.clone())
                    .duplicates(carrier, request)
                    .await
                    .map_err(domain)?,
            );
        }
        self.delivered
            .push((endpoint.now(), job.event.clone(), duplicates));
        self.delivered
            .drain(..self.delivered.len().saturating_sub(REPORTED));
        Ok(())
    }

    /// The key deliveries are signed with. A sink that verifies several signatures gets one of
    /// each generation. A custodian signs with one secret at a time, so a rotated `compat-hmac`
    /// secret takes over once the origin has proven itself again, which its owner does after the
    /// sink accepts both.
    fn shared(&self) -> Option<SecretHandleId> {
        let earlier = self.registration.rotation_pending() && self.keys.len() > 1;
        match self.keys.get(usize::from(earlier))?.material {
            Material::Shared(handle) => Some(handle),
            Material::Ed25519 { .. } => None,
        }
    }
    pub(crate) fn signs_with(&self, handle: SecretHandleId) -> bool {
        self.keys
            .iter()
            .any(|key| matches!(key.material, Material::Shared(held) if held == handle))
    }
    fn id(&self) -> RegistrationId {
        self.registration.config().id
    }
    fn source(&self) -> String {
        format!(
            "ratatoskr:principal/{}",
            self.registration.config().registrant
        )
    }
    /// What a sink that is a Ratatoskr deployment itself registers this sender with (§25 E4), signed
    /// by `signer`. Encrypted events have no signed time that such a sink could read, so there is no
    /// profile of them.
    pub(crate) fn sender_profile(
        &self,
        signer: &rtk_crypto::SigningKey,
    ) -> Result<Option<rtk_webhooks::ingest::Published>> {
        if self.age_recipient.is_some() {
            return Ok(None);
        }
        let mode = self.registration.config().signing_mode;
        rtk_webhooks::ingest::SenderProfile::ratatoskr(self.source(), mode)
            .publish(signer)
            .map(Some)
            .map_err(domain)
    }
    fn event_path(&self, state: &Path, event: &EventId) -> Result<PathBuf> {
        let name = data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(event.as_str().as_bytes()));
        Ok(directory(state)?.join(format!("{}-{name}.event", self.id().to_bare_string())))
    }
    /// Keep what is waiting, unknown or can be redriven, and the newest of the rest.
    fn trim(&mut self) {
        let ended = |job: &Job| match job.state {
            JobState::Rejected | JobState::Skipped => true,
            JobState::Dead => !job.kept,
            JobState::Waiting | JobState::Unknown => false,
        };
        let mut finished = self.jobs.iter().filter(|job| ended(job)).count();
        self.jobs.retain(|job| {
            let drop = finished > REPORTED && ended(job);
            finished -= usize::from(drop);
            !drop
        });
    }
}

pub struct WebhookWorker {
    stop: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}
impl WebhookWorker {
    /// Serve the endpoint's webhooks. `gate` is its custodian, which judges a provider's
    /// signature where the provider shares a secret.
    pub fn start<G: rtk_bridges::transport::Gate + 'static>(
        context: Arc<DispatchContext>,
        gate: G,
    ) -> Self {
        Self::serving(context, gate, true)
    }
    /// The same for a local agent of an installation, whose own worker has the listener for both.
    pub(crate) fn start_for_agent<G: rtk_bridges::transport::Gate + 'static>(
        context: Arc<DispatchContext>,
        gate: G,
    ) -> Self {
        Self::serving(context, gate, false)
    }
    fn serving<G: rtk_bridges::transport::Gate + 'static>(
        context: Arc<DispatchContext>,
        gate: G,
        listens: bool,
    ) -> Self {
        let stop = CancellationToken::new();
        let stopping = stop.clone();
        let task = tokio::spawn(async move {
            tokio::select! {
                () = run(context.clone(), Arc::new(gate), listens, stopping.clone()) => {}
                () = retire_pings(&context) => {}
            }
        });
        Self { stop, task }
    }
    /// Stop admitting rounds. A delivery in progress finishes.
    pub async fn shutdown(self) {
        self.stop.cancel();
        let _ = self.task.await;
    }
}

// Run independently of delivery. Shutdown cancels pending journal reads.
// The SDK remembers only completed spaces, so an interrupted pass can retry.
async fn retire_pings(context: &DispatchContext) {
    loop {
        let pass = async {
            let runtime = context.endpoint()?;
            if !runtime
                .endpoint()
                .withdrawals()
                .await
                .map_err(crate::ops::domain)?
                .iter()
                .any(|w| w.statement.capability.as_str() == "webhook.ping")
            {
                return Ok::<_, Error>(false);
            }
            runtime
                .sequencer()
                .await?
                .retire_withdrawn_pings()
                .await
                .map_err(crate::ops::domain)?;
            Ok(true)
        };
        if matches!(pass.await, Ok(true)) {
            return std::future::pending().await;
        }
        tokio::time::sleep(TICK).await;
    }
}

async fn run<G: rtk_bridges::transport::Gate + 'static>(
    context: Arc<DispatchContext>,
    gate: Arc<G>,
    listens: bool,
    stop: CancellationToken,
) {
    let compute = match compute() {
        Ok(compute) => compute,
        Err(error) => {
            note!(
                Error,
                Step::Worker,
                "webhooks do not start: no signing pool",
                outcome = error.outcome()
            );
            return;
        }
    };
    let custody = Arc::new(crate::notify_worker::SecretUse::new(
        context.clone(),
        gate.clone(),
    ));
    if let Err(error) = sweep(&context.state_dir) {
        note!(
            Warn,
            Step::Storage,
            "unfinished webhook files not deleted",
            outcome = error.outcome()
        );
    }
    let mut listener = ingest::Listener::default();
    let mut ticker = tokio::time::interval(TICK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            () = stop.cancelled() => break,
            _ = ticker.tick() => {}
        }
        if listens {
            listener.keep(&context, &gate, &custody).await;
        }
        if let Err(error) = custody.tell_rejections(false).await {
            note!(
                Debug,
                Step::Custodian,
                "rejected signatures not yet on record",
                outcome = error.outcome()
            );
        }
        let ids = match registrations(&context.state_dir) {
            Ok(ids) => ids,
            Err(error) => {
                note!(
                    Warn,
                    Step::Storage,
                    "webhook registrations unreadable; tried again next tick",
                    retry = TICK,
                    outcome = error.outcome()
                );
                continue;
            }
        };
        // Each registration is its own: a slow sink holds up nobody else's.
        use futures::StreamExt;
        futures::stream::iter(ids)
            .for_each_concurrent(8, |id| {
                let (context, compute, stop) = (&context, &compute, &stop);
                let custody: &dyn Custody = custody.as_ref();
                async move {
                    if stop.is_cancelled() {
                        return;
                    }
                    if let Err(error) = Box::pin(round(context, custody, compute, id, stop)).await {
                        // No endpoint or broker yet is the normal state of a starting daemon.
                        note!(
                            Debug,
                            Step::Delivery,
                            "webhook round deferred",
                            registration = id,
                            outcome = error.outcome()
                        );
                    }
                }
            })
            .await;
    }
    listener.shutdown().await;
    if let Err(error) = custody.tell_rejections(true).await {
        note!(
            Warn,
            Step::Custodian,
            "rejected signatures stay on the custodian's record alone",
            outcome = error.outcome()
        );
    }
}

/// Everything one round of a registration works with.
struct Round<'a> {
    context: &'a DispatchContext,
    /// Where a `compat-hmac` secret signs. Only a delivery needs it.
    custody: Option<&'a dyn Custody>,
    runtime: Arc<EndpointRuntime>,
    client: Arc<BrokerClient>,
    network: rtk_net::Network,
    compute: Arc<rtk_crypto::ComputePool>,
}
fn compute() -> Result<Arc<rtk_crypto::ComputePool>> {
    Ok(Arc::new(
        rtk_crypto::ComputePool::new(
            1.try_into()
                .map_err(|_| Error::malformed("webhook worker"))?,
            64.try_into()
                .map_err(|_| Error::malformed("webhook queue"))?,
        )
        .map_err(domain)?,
    ))
}

/// Send what is due, then what the space has said since.
async fn round(
    context: &DispatchContext,
    custody: &dyn Custody,
    compute: &Arc<rtk_crypto::ComputePool>,
    id: RegistrationId,
    stop: &CancellationToken,
) -> Result<()> {
    let runtime = context.endpoint()?;
    let client = runtime.sequencer().await?;
    // Sealing takes the record's guard for each event, as it does for the listener.
    if let Some(Hook::Ingest(ingest)) = load(&context.state_dir, id)? {
        if !ingest.removed
            && runtime.endpoint().now() < ingest.expires
            && let Some(declared) = &ingest.declared
            && let Some(told) = redeclare(&runtime, &client, &ingest.told, declared).await
        {
            let _guard = exclusive(&context.state_dir, id).await;
            if let Some(Hook::Ingest(mut held)) = load(&context.state_dir, id)? {
                held.told = told;
                save(&context.state_dir, id, &Hook::Ingest(held))?;
            }
        }
        if !ingest.host {
            ingest::seal(context, &runtime, &client, &ingest).await?;
        } else if !ingest.removed && runtime.endpoint().now() < ingest.expires {
            ingest::collect(context, &ingest, stop).await?;
        }
        return Ok(());
    }
    {
        let _guard = exclusive(&context.state_dir, id).await;
        let Some(Hook::Egress(mut hook)) = load(&context.state_dir, id)? else {
            return Ok(());
        };
        if !hook.declared || hook.removed && hook.jobs.is_empty() && hook.authored.is_empty() {
            return Ok(());
        }
        // Burns first, whatever else holds this registration up: what burned is neither sent nor
        // kept.
        let synchronized = client.synchronize_burns().await;
        if tidy(context, &runtime, &mut hook).await? {
            store(&context.state_dir, &hook)?;
        }
        synchronized.map_err(domain)?;
        if hook.removed {
            return Ok(());
        }
        if registration_status(&runtime, &client, hook.registration.config().space, id)
            .await?
            .removed
        {
            return retire(context, &runtime, &client, *hook).await;
        }
        let now = runtime.endpoint().now();
        let mut changed = false;
        let config = hook.registration.config();
        let declared = rtk_webhooks::records::Declared {
            registration: config.clone(),
            approval_text: config.approval_text().map_err(domain)?,
            internal_exception: hook
                .registration
                .internal_exception()
                .map(ToOwned::to_owned),
        };
        if let Some(told) = redeclare(&runtime, &client, &hook.told, &declared).await {
            hook.told = told;
            changed = true;
        }
        if hook.registration.challenge_due(now)
            && hook.registration.pending_challenge(now).is_none()
        {
            challenge(&runtime, &mut hook, now)?;
            changed = true;
        }
        // The sink serves a token that names the new key before the old one stops signing. A delivery
        // whose outcome nobody knows may still be sent again.
        let unproven = hook.registration.rotation_pending();
        let oldest = hook
            .jobs
            .iter()
            .filter(|job| matches!(job.state, JobState::Waiting | JobState::Unknown))
            .map(|job| job.queued)
            .min();
        let before = hook.keys.len();
        hook.keys.retain(|key| {
            key.retired.is_none_or(|retired| {
                unproven
                    || now < retired.saturating_add(defaults::RETRY_HORIZON)
                    || oldest.is_some_and(|queued| queued < retired)
            })
        });
        changed |= before != hook.keys.len();
        if changed {
            store(&context.state_dir, &hook)?;
        }
        if hook.registration.state(now) != State::Verified {
            // Paused until the origin proves itself again; the cursor waits with it.
            return Ok(());
        }
    }
    let round = Round {
        context,
        custody: Some(custody),
        network: network(context)?,
        runtime,
        client,
        compute: compute.clone(),
    };
    round.reconsider(id).await?;
    round.select(id).await?;
    let mut after = None;
    while !stop.is_cancelled() {
        // One delivery at a time, with the record free between them for whoever waits.
        let _guard = exclusive(&context.state_dir, id).await;
        let Some(Hook::Egress(mut hook)) = load(&context.state_dir, id)? else {
            break;
        };
        if hook.removed {
            break;
        }
        let now = round.runtime.endpoint().now();
        let Some(index) = hook.jobs.iter().position(|job| {
            after.is_none_or(|after| job.message.seq > after)
                && match job.state {
                    JobState::Waiting => job.at <= now,
                    JobState::Unknown => job.kept,
                    _ => false,
                }
        }) else {
            break;
        };
        after = Some(hook.jobs[index].message.seq);
        round.deliver(&mut hook, index).await?;
    }
    Ok(())
}

/// Tell the space of a registration again when someone has joined since it was last told: they can
/// read neither the declaration nor, without it, who vouches for what the registration brings in
/// (PRD §17.3). The members it has now told, if that changed. It holds up nothing: a registrant who
/// has not confirmed yet that the audience grew (§4.3) says it once they have.
async fn redeclare(
    runtime: &EndpointRuntime,
    client: &BrokerClient,
    told: &BTreeSet<rtk_types::DeviceId>,
    declared: &rtk_webhooks::records::Declared,
) -> Option<BTreeSet<rtk_types::DeviceId>> {
    let said = async {
        let endpoint = runtime.endpoint();
        let space = declared.registration.space;
        let members = endpoint.member_devices(space).await.map_err(domain)?;
        // The authority journal ends a registration before its registrant's own record does.
        if members.is_subset(told)
            || registration_status(runtime, client, space, declared.registration.id)
                .await?
                .removed
        {
            return Ok(None);
        }
        let thread = endpoint
            .space_position(space)
            .await
            .map_err(domain)?
            .main_thread;
        endpoint
            .send(rtk_sdk::Compose::new(
                space,
                thread,
                rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                    name: "webhook-declared".into(),
                    body: rtk_codec::to_vec(declared).map_err(domain)?,
                }),
            ))
            .await
            .map_err(domain)?;
        Ok::<_, Error>(Some(members))
    };
    said.await.unwrap_or_else(|error| {
        note!(
            Debug,
            Step::Delivery,
            "webhook declaration not repeated",
            space = declared.registration.space,
            registration = declared.registration.id,
            outcome = error.outcome()
        );
        None
    })
}

/// What the authority journal says of a registration, and how far its space has got.
pub(crate) async fn registration_status(
    runtime: &EndpointRuntime,
    client: &BrokerClient,
    space: SpaceId,
    registration: RegistrationId,
) -> Result<rtk_broker::wire::NotifyStatus> {
    let after = runtime
        .endpoint()
        .space_position(space)
        .await
        .map_err(domain)?
        .cursor;
    client
        .request(
            &rtk_broker::wire::WebhookGet {
                space,
                registration,
                after,
            },
            Duration::from_secs(30),
        )
        .await
        .map_err(domain)
}

/// Challenge the sink's origin (§17.3): the owner serves the token it is shown there.
pub(crate) fn challenge(
    runtime: &EndpointRuntime,
    hook: &mut Egress,
    now: Timestamp,
) -> Result<()> {
    let key = hook.keys.first().and_then(|key| match key.material {
        Material::Ed25519 { public, .. } => Some(public),
        Material::Shared(_) => None,
    });
    hook.registration
        .challenge(
            runtime.bridge_signer()?.as_ref(),
            key,
            &mut rtk_crypto::OsRng,
            now,
        )
        .map(drop)
        .map_err(domain)
}

/// End a removed registration: its sink leaves the declared recipients, and nothing of what it
/// was still to send is kept.
pub(crate) async fn retire(
    context: &DispatchContext,
    runtime: &EndpointRuntime,
    client: &BrokerClient,
    mut hook: Egress,
) -> Result<()> {
    let id = hook.id();
    let destination = hook.registration.inventory_destination().map_err(domain)?;
    let published = runtime
        .endpoint()
        .publish_bridge_destination(hook.registration.config().space, destination, true)
        .await
        .map_err(domain)?;
    client
        .wait_accepted(published, Duration::from_secs(30))
        .await
        .map_err(domain)?;
    // A delivery that may have happened stays, for whoever reconciles it.
    let mut unknown = Vec::new();
    for mut job in std::mem::take(&mut hook.jobs) {
        if job.state != JobState::Unknown || job.kept {
            let ended = let_go(context, runtime, &mut hook, job, Outcome::NotFound).await?;
            let Some(left) = ended.filter(|job| job.state == JobState::Unknown) else {
                continue;
            };
            job = left;
        }
        unknown.push(job);
    }
    hook.jobs = unknown;
    hook.removed = true;
    save(&context.state_dir, id, &Hook::Egress(Box::new(hook)))
}
/// What is known of a delivery that nobody repeats any more: of its last request, and of each
/// earlier one that may have arrived once the later ones are known not to have. The one still
/// unknown becomes the job's own, for a reconciler to name.
async fn settle(runner: &EffectRunner, carrier: SpaceId, job: &mut Job) -> Result<EffectStanding> {
    loop {
        let standing = match job.request {
            Some((request, _)) => runner.hand_over(carrier, request).await.map_err(domain)?,
            None => EffectStanding::NotDone,
        };
        if matches!(standing, EffectStanding::NotDone | EffectStanding::Ended)
            && let Some(earlier) = job.arrived.pop()
        {
            job.request = Some((earlier, job.at));
            continue;
        }
        return Ok(standing);
    }
}
/// Drop what a finished delivery carried: its file here, and its request on every device (PRD §8).
async fn forget(
    context: &DispatchContext,
    runtime: &EndpointRuntime,
    carrier: SpaceId,
    hook: &Egress,
    job: &Job,
) -> Result<()> {
    match std::fs::remove_file(hook.event_path(&context.state_dir, &job.event)?) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
        _ => {}
    }
    match job.request {
        Some((request, _)) => drop_request(runtime, carrier, request).await.map(drop),
        None => Ok(()),
    }
}
/// Drop the request that carries a message, which holds its words, here and on the member's other
/// devices. Whether it was there: one never authored is not, nor is one still on its way.
async fn drop_request(
    runtime: &EndpointRuntime,
    carrier: SpaceId,
    request: RequestId,
) -> Result<bool> {
    let endpoint = runtime.endpoint();
    let copy = match endpoint.request_message(carrier, request).await {
        Ok(copy) => copy,
        Err(SdkError::Outcome(Outcome::NotFound)) => return Ok(false),
        Err(error) => return Err(domain(error)),
    };
    match endpoint.burn_local(copy).await {
        Ok(()) | Err(SdkError::Outcome(Outcome::TargetBurned)) => {}
        Err(error) => return Err(domain(error)),
    }
    // They got it like any message of this member's, so the space has to say that it burned.
    let devices = endpoint.space_info(carrier).await.map_err(domain)?.devices;
    if devices.len() > 1 {
        let burn = endpoint.request_burn(copy).await.map_err(domain)?;
        let client = runtime.sequencer().await?;
        client.burn(burn).await.map_err(domain)?;
    }
    Ok(true)
}

/// Drop what `job` carried, everywhere this endpoint keeps it, because `reason` says it is never to
/// be sent again. What is left to report of it, if anything: a delivery that may have happened
/// stays open for whoever reconciles it.
async fn let_go(
    context: &DispatchContext,
    runtime: &EndpointRuntime,
    hook: &mut Egress,
    mut job: Job,
    reason: Outcome,
) -> Result<Option<Job>> {
    let endpoint = runtime.endpoint();
    let carrier = job.carrier(runtime).await?;
    let runner = EffectRunner::new(endpoint.clone());
    if let Some((request, _)) = job.request {
        runner.hand_over(carrier, request).await.map_err(domain)?;
    }
    forget(context, runtime, carrier, hook, &job).await?;
    job.kept = false;
    job.at = endpoint.now();
    match settle(&runner, carrier, &mut job).await? {
        EffectStanding::Done => {
            hook.delivered(endpoint, carrier, &job).await?;
            return Ok(None);
        }
        EffectStanding::Started | EffectStanding::AwaitsReconciler => {
            job.state = JobState::Unknown;
            job.reason = Some(Outcome::OutcomeUnknown { reason: None });
        }
        EffectStanding::NotDone | EffectStanding::Ended => {
            job.state = JobState::Skipped;
            job.reason = Some(reason);
        }
    }
    Ok(Some(job))
}
/// Bring the record to what holds now, whatever state its jobs are in: what burned is dropped, a
/// dead letter whose redrive window passed too (§25 C1), and a delivery that can no longer be sent
/// ends with its reconciler's word. Whether anything changed.
async fn tidy(
    context: &DispatchContext,
    runtime: &EndpointRuntime,
    hook: &mut Egress,
) -> Result<bool> {
    let endpoint = runtime.endpoint();
    let mut changed = false;
    let mut kept = Vec::with_capacity(hook.jobs.len());
    for mut job in hook.jobs.clone() {
        if !job.kept {
            if job.state == JobState::Unknown {
                let carrier = job.carrier(runtime).await?;
                let held = job.request;
                let runner = EffectRunner::new(endpoint.clone());
                match settle(&runner, carrier, &mut job).await? {
                    EffectStanding::Started | EffectStanding::AwaitsReconciler => {
                        changed |= job.request != held;
                    }
                    EffectStanding::Done => {
                        hook.delivered(endpoint, carrier, &job).await?;
                        changed = true;
                        continue;
                    }
                    // It did not happen, and what it carried is gone: burned, or no longer the
                    // registrant's to send.
                    EffectStanding::NotDone | EffectStanding::Ended => {
                        changed = true;
                        job.state = JobState::Skipped;
                        job.reason = Some(match endpoint.message_facts(job.message).await {
                            Err(SdkError::Outcome(outcome)) => outcome,
                            _ => Outcome::PolicyDenied,
                        });
                        job.at = endpoint.now();
                    }
                }
            }
            kept.push(job);
            continue;
        }
        let gone = match endpoint.message_facts(job.message).await {
            Err(SdkError::Outcome(
                outcome @ (Outcome::TargetBurned
                | Outcome::BurnedBeforeDelivery
                | Outcome::NotVisible),
            )) => Some(outcome),
            _ => None,
        };
        let expired = job.state == JobState::Dead
            && job.redrive_until.is_none_or(|end| endpoint.now() >= end);
        if let Some(reason) = gone {
            changed = true;
            kept.extend(let_go(context, runtime, hook, job, reason).await?);
        } else if expired {
            changed = true;
            let carrier = job.carrier(runtime).await?;
            forget(context, runtime, carrier, hook, &job).await?;
            job.kept = false;
            kept.push(job);
        } else {
            kept.push(job);
        }
    }
    hook.jobs = kept;
    hook.trim();
    let mut authored = Vec::new();
    for (request, at) in std::mem::take(&mut hook.authored) {
        let carries = |job: &Job| job.kept && job.request.is_some_and(|(held, _)| held == request);
        if !hook.jobs.iter().any(carries) {
            let dropped = match request_home(endpoint, request).await? {
                Some(carrier) => drop_request(runtime, carrier, request).await?,
                None => false,
            };
            // A request nobody sequenced by now expired long ago.
            if dropped || endpoint.now() >= at.saturating_add(DurationMs::from_days(1)) {
                changed = true;
                continue;
            }
        }
        authored.push((request, at));
    }
    hook.authored = authored;
    Ok(changed)
}

/// Whether `space` allows webhooks, and this member holds every one of `rights` there now, by an
/// authority it knows to be current (PRD §4.7, §17.3): what a registration of its own may still do.
pub(crate) async fn authorized(
    runtime: &EndpointRuntime,
    space: SpaceId,
    rights: impl IntoIterator<Item = &'static str>,
) -> std::result::Result<(), Outcome> {
    let endpoint = runtime.endpoint();
    let view = async {
        if !endpoint.webhooks_allowed(space).await? {
            return Err(SdkError::Outcome(Outcome::PolicyDenied));
        }
        endpoint.authority_view(space, runtime.principal()).await
    }
    .await
    .map_err(|error| error.outcome())?;
    // What is known to be gone is gone, however old the rest of what is known.
    if !rights.into_iter().all(|right| holds(&view.rights, right)) {
        return Err(Outcome::PolicyDenied);
    }
    endpoint
        .require_fresh_authority_in(space)
        .await
        .map_err(|error| error.outcome())
}

impl Round<'_> {
    fn endpoint(&self) -> &Endpoint {
        self.runtime.endpoint()
    }

    /// Ask once for each author whose messages wait for their decision, however many wait.
    async fn reconsider(&self, id: RegistrationId) -> Result<()> {
        let _guard = exclusive(&self.context.state_dir, id).await;
        let Some(Hook::Egress(mut hook)) = load(&self.context.state_dir, id)? else {
            return Ok(());
        };
        let now = self.endpoint().now();
        let mut asked = BTreeMap::new();
        for job in &mut hook.jobs {
            if job.state != JobState::Waiting
                || !job.undecided
                || job.at > now
                // Past its horizon it ends by itself.
                || now >= job.queued.saturating_add(defaults::RETRY_HORIZON)
            {
                continue;
            }
            let answer = match asked.entry(job.author) {
                Entry::Occupied(held) => held.into_mut(),
                Entry::Vacant(none) => {
                    // A burn awaiting the log concerns only this message. Do not reuse that
                    // answer for other messages by the same author.
                    if self.endpoint().message_facts(job.message).await.is_err() {
                        continue;
                    }
                    none.insert(
                        self.endpoint()
                            .webhook_consent(job.message)
                            .await
                            .map_err(|error| error.outcome()),
                    )
                }
            };
            match answer {
                Err(outcome @ (Outcome::PolicyStaleSyncRequired | Outcome::PolicyInputStale)) => {
                    job.reason = Some(outcome.clone());
                    job.at = now.saturating_add(DEFERRAL);
                }
                // Each is judged by itself now.
                _ => job.undecided = false,
            }
        }
        if asked.is_empty() {
            return Ok(());
        }
        store(&self.context.state_dir, &hook)
    }

    /// Queue what was said since the cursor and the selector matches.
    async fn select(&self, id: RegistrationId) -> Result<()> {
        let _guard = exclusive(&self.context.state_dir, id).await;
        let Some(Hook::Egress(mut hook)) = load(&self.context.state_dir, id)? else {
            return Ok(());
        };
        let config = hook.registration.config().clone();
        if hook.removed {
            return Ok(());
        }
        let selector: Selector = config.selector.parse().map_err(domain)?;
        let mut carrier = None;
        let rows = self
            .endpoint()
            .deliverable_after(config.space, hook.cursor, SCAN)
            .await
            .map_err(domain)?;
        for row in rows {
            let waiting = hook
                .jobs
                .iter()
                .filter(|job| job.state == JobState::Waiting && !job.undecided)
                .count();
            if waiting >= WAITING {
                break;
            }
            let now = self.endpoint().now();
            if !row.commit && selector.matches(row.thread, row.author, &row.kind) {
                if carrier.is_none() {
                    carrier = Some(self.runtime.ensure_solo().await?.0);
                }
                let mut job = Job {
                    message: row.message,
                    event: EventId::egress(config.id, row.message, config.sink_generation)
                        .map_err(domain)?,
                    queued: now,
                    redrive_until: None,
                    digest: None,
                    prior_duplicates: 0,
                    state: JobState::Waiting,
                    reason: None,
                    at: now,
                    failures: 0,
                    carrier,
                    request: None,
                    hosted: false,
                    kept: false,
                    author: row.author,
                    undecided: false,
                    arrived: Vec::new(),
                };
                // Judged as one more message of the approval's reach.
                hook.spent += 1;
                match self.allowed(&hook, row.message).await? {
                    AuthorizationDecision::Authorized => {}
                    AuthorizationDecision::Deferred(outcome) => {
                        job.reason = Some(outcome);
                        job.at = now.saturating_add(DEFERRAL);
                        // It waits for its author's decision by itself; others' messages go on.
                        job.undecided = self.endpoint().message_facts(row.message).await.is_ok()
                            && matches!(
                                self.endpoint()
                                    .webhook_consent(row.message)
                                    .await
                                    .map_err(|error| error.outcome()),
                                Err(Outcome::PolicyStaleSyncRequired | Outcome::PolicyInputStale)
                            );
                        let undecided = |of: &dyn Fn(&Job) -> bool| {
                            hook.jobs
                                .iter()
                                .filter(|job| job.state == JobState::Waiting && job.undecided)
                                .filter(|job| of(job))
                                .count()
                        };
                        if job.undecided
                            && (undecided(&|job| job.author == row.author) >= UNDECIDED
                                || undecided(&|_| true) >= UNDECIDED_TOTAL)
                        {
                            hook.spent -= 1;
                            job.state = JobState::Skipped;
                        }
                    }
                    AuthorizationDecision::Rejected(outcome) => {
                        hook.spent -= 1;
                        job.state = JobState::Skipped;
                        job.reason = Some(outcome);
                    }
                }
                hook.jobs.push(job);
            }
            hook.cursor = row.message.seq;
            hook.trim();
            store(&self.context.state_dir, &hook)?;
        }
        Ok(())
    }

    /// Every gate of §17.3's egress flow, as it stands now.
    async fn allowed(&self, hook: &Egress, message: MessageRef) -> Result<AuthorizationDecision> {
        let endpoint = self.endpoint();
        let config = hook.registration.config();
        let facts = endpoint.message_facts(message).await;
        let (view_limited, burn) = match &facts {
            Ok(facts) => (facts.view_limited, Ok(())),
            Err(error) => (false, Err(error.outcome())),
        };
        let author_consent = if view_limited || burn.is_err() {
            Ok(())
        } else {
            self.endpoint()
                .webhook_consent(message)
                .await
                .map_err(|error| error.outcome())
        };
        let authority = match &facts {
            Ok(facts)
                if endpoint
                    .webhooks_allowed(config.space)
                    .await
                    .map_err(domain)? =>
            {
                endpoint
                    .webhook_authority(config.space, facts.thread, config.scope)
                    .await
                    .map_err(|error| error.outcome())
            }
            Ok(_) => Err(Outcome::PolicyDenied),
            Err(_) => Ok(()),
        };
        let authority = authority.and(
            endpoint
                .require_fresh_authority_in(config.space)
                .await
                .map_err(|e| e.outcome()),
        );
        // Whose sink it is can change without the sink: the host may turn out to run it (§3.5).
        let host = endpoint
            .host_disclosure(config.space, config.placement())
            .await
            .map(drop)
            .map_err(|error| error.outcome());
        let network = reachable(&self.network, &config.sink_url).await;
        let now = endpoint.now();
        Ok(authorize_egress(&EgressAuthorization {
            registration: hook
                .registration
                .may_deliver(now)
                .map_err(|error| error.outcome()),
            approval: if now < hook.approval.config.expires
                && hook.spent <= hook.approval.reach_bound
            {
                Ok(())
            } else {
                Err(Outcome::PolicyDenied)
            },
            per_principal_burn: view_limited,
            author_consent,
            authority: authority.and(host),
            budget: Ok(()),
            burn,
            network,
        }))
    }
    /// One attempt of one delivery, and what it leaves the job as.
    async fn deliver(&self, hook: &mut Egress, index: usize) -> Result<()> {
        let id = hook.id();
        let state = &self.context.state_dir;
        let now = self.endpoint().now();
        let runner = EffectRunner::new(self.endpoint().clone());
        let stance = hook.registration.config().stance.clone();
        let once = !matches!(stance, Stance::DuplicateTolerant | Stance::E2 { .. });
        let mut job = hook.jobs[index].clone();
        let carrier = job.carrier(&self.runtime).await?;
        job.carrier = Some(carrier);
        let standing = match job.request {
            Some((request, _)) => runner.standing(carrier, request).await.map_err(domain)?,
            None => EffectStanding::NotDone,
        };
        match standing {
            // The sink may have acted, and at most once means nobody guesses: only a reconciler's
            // word moves it on, whatever its gates say now.
            EffectStanding::Started | EffectStanding::AwaitsReconciler if once => {
                return self.unknown(hook, index, job).await;
            }
            // How it ended is on record, and there is nothing left to decide about it.
            EffectStanding::Done | EffectStanding::Ended => {}
            EffectStanding::NotDone
            | EffectStanding::Started
            | EffectStanding::AwaitsReconciler => {
                if job.state == JobState::Unknown {
                    // A reconciler says it did not happen: it is tried afresh.
                    job.state = JobState::Waiting;
                    job.queued = now;
                    job.failures = 0;
                }
                let mut horizon = job.queued.saturating_add(defaults::RETRY_HORIZON);
                if let Some(end) = job.redrive_until {
                    horizon = horizon.min(end);
                }
                if now >= horizon && (job.failures > 0 || job.redrive_until.is_some()) {
                    return self.finish(hook, index, job, JobState::Dead, None).await;
                }
                match self.allowed(hook, job.message).await? {
                    AuthorizationDecision::Authorized => job.undecided = false,
                    AuthorizationDecision::Deferred(outcome) => {
                        if now >= horizon {
                            return self
                                .finish(hook, index, job, JobState::Dead, Some(outcome))
                                .await;
                        }
                        job.reason = Some(outcome);
                        job.at = now.saturating_add(DEFERRAL);
                        hook.jobs[index] = job;
                        return store(state, hook);
                    }
                    AuthorizationDecision::Rejected(outcome) => {
                        return self
                            .finish(hook, index, job, JobState::Skipped, Some(outcome))
                            .await;
                    }
                }
                let carried = job.request.is_some_and(|(_, until)| now < until);
                if !carried {
                    self.replace(&mut job).await?;
                    // Named before it is authored, so nothing that holds the words is ever unknown
                    // to the record.
                    let mut bytes = [0u8; 16];
                    rand_core::RngCore::fill_bytes(&mut rtk_crypto::OsRng, &mut bytes);
                    let request = RequestId::from_bytes(bytes);
                    job.request = Some((request, now.saturating_add(REQUEST_LIFETIME)));
                    job.kept = true;
                    hook.authored.push((request, now));
                    hook.jobs[index] = job.clone();
                    store(state, hook)?;
                    if let Err(error) = self.submit(hook, &job, request, now).await {
                        let outcome = error.outcome();
                        if matches!(outcome, Outcome::BoundViolated { .. } | Outcome::Malformed) {
                            return self
                                .finish(hook, index, job, JobState::Skipped, Some(outcome))
                                .await;
                        }
                        return Err(error);
                    }
                    // Accepted and claimed. It cannot appear late, and the job owns its erasure.
                    hook.authored.pop();
                }
                let config = hook.registration.config();
                job.hosted = self
                    .endpoint()
                    .host_disclosure(config.space, config.placement())
                    .await
                    .map_err(domain)?;
            }
        }
        hook.jobs[index] = job.clone();
        store(state, hook)?;
        let Some((request, _)) = job.request else {
            return Ok(());
        };
        if let Some(digest) = job.digest
            && restore_event(hook, state, &job, digest).is_err()
        {
            return self
                .finish(
                    hook,
                    index,
                    job,
                    JobState::Skipped,
                    Some(Outcome::TargetMismatch),
                )
                .await;
        }
        let sink = Sink {
            prepared: OnceLock::new(),
            round: self,
            hook,
            job: &job,
            refusal: Mutex::new(None),
        };
        let result = runner.run(&self.client, carrier, request, &sink).await;
        let prepared_digest = sink.prepared.get().map(FrozenEvent::digest);
        let refusal = sink
            .refusal
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner);
        job.digest = prepared_digest.or(job.digest);
        // The log says how a call ended even where the run could not get it on record: an answer is
        // lost with the broker as easily as with the sink.
        let standing = runner.standing(carrier, request).await.map_err(domain)?;
        match (result, standing) {
            (
                Ok(
                    EffectOutcome::Done { .. }
                    | EffectOutcome::DoneWithoutAnswer { .. }
                    | EffectOutcome::Recovered { .. },
                ),
                _,
            )
            | (_, EffectStanding::Done) => {
                note!(
                    Debug,
                    Step::Delivery,
                    "webhook delivered",
                    registration = id,
                    seq = job.message.seq,
                    failures = job.failures
                );
                forget(self.context, &self.runtime, carrier, hook, &job).await?;
                hook.delivered(self.endpoint(), carrier, &job).await?;
                hook.jobs.remove(index);
                store(state, hook)
            }
            (Ok(EffectOutcome::FailedDefinite { .. }), _) => {
                self.finish(
                    hook,
                    index,
                    job,
                    JobState::Rejected,
                    Some(refusal.unwrap_or(Outcome::Failed)),
                )
                .await
            }
            (Ok(EffectOutcome::Abandoned), _) | (_, EffectStanding::Ended) => {
                self.finish(hook, index, job, JobState::Rejected, refusal)
                    .await
            }
            (_, EffectStanding::Started | EffectStanding::AwaitsReconciler) if once => {
                self.unknown(hook, index, job).await
            }
            (Ok(EffectOutcome::OutcomeUnknown { reason }), _) => {
                self.retry(hook, index, job, Outcome::OutcomeUnknown { reason })
                    .await
            }
            (Err(error), _) => {
                let outcome = error.outcome();
                // Nothing of it happened, or it may happen twice. Past a refusal of its own, this
                // request can no longer carry it; the event stays the same in the next.
                if !matches!(
                    outcome,
                    Outcome::TargetUnavailable
                        | Outcome::JournalUnavailable
                        | Outcome::DurablyQueued
                ) {
                    self.replace(&mut job).await?;
                }
                if refusal == Some(Outcome::Overloaded) {
                    // A worker limit or open breaker prevented the attempt. No sink failure.
                    job.at = now.saturating_add(DurationMs::from_secs(TICK.as_secs()));
                    job.reason = refusal;
                    hook.jobs[index] = job;
                    return store(state, hook);
                }
                self.retry(hook, index, job, refusal.unwrap_or(outcome))
                    .await
            }
        }
    }

    /// Leave a delivery that may have happened to whoever reconciles it.
    async fn unknown(&self, hook: &mut Egress, index: usize, mut job: Job) -> Result<()> {
        let carrier = job.carrier(&self.runtime).await?;
        if let Some((request, _)) = job.request {
            EffectRunner::new(self.endpoint().clone())
                .hand_over(carrier, request)
                .await
                .map_err(domain)?;
        }
        if job.state == JobState::Unknown {
            return Ok(());
        }
        job.state = JobState::Unknown;
        job.reason = Some(Outcome::OutcomeUnknown { reason: None });
        job.at = self.endpoint().now();
        hook.jobs[index] = job;
        store(&self.context.state_dir, hook)
    }

    async fn retry(
        &self,
        hook: &mut Egress,
        index: usize,
        mut job: Job,
        reason: Outcome,
    ) -> Result<()> {
        let now = self.endpoint().now();

        job.failures = job.failures.saturating_add(1);
        match rtk_delivery::retry_after(
            hook.registration.retry_policy(),
            job.failures,
            now,
            job.queued,
            &mut rtk_crypto::OsRng,
        )
        .map_err(domain)?
        {
            RetryDecision::RetryAt(at) => {
                note!(
                    Info,
                    Step::Delivery,
                    "webhook delivery failed and is repeated",
                    registration = hook.id(),
                    seq = job.message.seq,
                    failures = job.failures,
                    retry_at = at,
                    outcome = reason
                );
                job.reason = Some(reason);
                job.at = at;
                hook.jobs[index] = job;
                store(&self.context.state_dir, hook)
            }
            _ => {
                note!(
                    Warn,
                    Step::Delivery,
                    "webhook delivery given up",
                    registration = hook.id(),
                    seq = job.message.seq,
                    failures = job.failures,
                    outcome = reason
                );
                self.finish(hook, index, job, JobState::Dead, Some(reason))
                    .await
            }
        }
    }
    /// Let go of the request that carried a delivery so far, and remember if it may have arrived.
    async fn replace(&self, job: &mut Job) -> Result<()> {
        let carrier = job.carrier(&self.runtime).await?;
        job.carrier = Some(carrier);
        let Some((request, _)) = job.request.take() else {
            return Ok(());
        };
        let standing = EffectRunner::new(self.endpoint().clone())
            .standing(carrier, request)
            .await
            .map_err(domain)?;
        if matches!(
            standing,
            EffectStanding::Started | EffectStanding::AwaitsReconciler
        ) {
            let duplicates = EffectRunner::new(self.endpoint().clone())
                .duplicates(carrier, request)
                .await
                .map_err(domain)?;
            job.prior_duplicates = job
                .prior_duplicates
                .saturating_add(duplicates)
                .saturating_add(1);
            job.arrived.push(request);
        }
        drop_request(&self.runtime, carrier, request)
            .await
            .map(drop)
    }
    async fn finish(
        &self,
        hook: &mut Egress,
        index: usize,
        mut job: Job,
        state: JobState,
        reason: Option<Outcome>,
    ) -> Result<()> {
        // A dead letter keeps its exact bytes: a redrive sends the same event.
        if state != JobState::Dead {
            // One that may have arrived is not reported as if it had not, whatever ends it.
            let reason = reason.or(job.reason.clone()).unwrap_or(Outcome::Failed);
            match let_go(self.context, &self.runtime, hook, job, reason).await? {
                Some(mut left) => {
                    if left.state != JobState::Unknown {
                        left.state = state;
                    }
                    hook.jobs[index] = left;
                }
                None => {
                    hook.jobs.remove(index);
                }
            }
            hook.trim();
            return store(&self.context.state_dir, hook);
        }
        let now = self.endpoint().now();
        job.redrive_until.get_or_insert(
            now.min(job.queued.saturating_add(defaults::RETRY_HORIZON))
                .saturating_add(defaults::REDRIVE_WINDOW),
        );
        job.state = state;
        job.reason = reason.or(job.reason);
        job.at = self.endpoint().now();
        hook.jobs[index] = job;
        hook.trim();
        store(&self.context.state_dir, hook)
    }

    /// Author the request that carries the next attempt.
    async fn submit(
        &self,
        hook: &Egress,
        job: &Job,
        request: RequestId,
        now: Timestamp,
    ) -> Result<()> {
        let endpoint = self.endpoint();
        let config = hook.registration.config();
        let carrier = job.carrier(&self.runtime).await?;
        let view = endpoint.bridge_message(job.message).await.map_err(domain)?;
        let mut attachments = Vec::new();
        for (index, _) in &view.attachments {
            let locator = endpoint.create_locator(job.message).await.map_err(domain)?;
            attachments.push(format!("{locator}#attachment-{index}"));
        }
        // Who vouches for what came from outside is this endpoint's own reading of it.
        let external = match &view.payload {
            rtk_proto::Payload::External(payload) => Some(
                endpoint
                    .external(
                        job.message,
                        view.facts.author,
                        view.facts.at,
                        payload.clone(),
                    )
                    .await
                    .map_err(domain)?,
            ),
            _ => None,
        };
        let plan = Plan {
            message: job.message,
            event: job.event.clone(),
            created: view.facts.at,
            author: view.facts.author,
            kind: view.facts.kind,
            text: content::render(view.payload, external)
                .ok_or_else(|| Error::malformed("webhook message kind"))?,
            attachments,
            burn: view.facts.burn,
        };
        // An event over the size limit is reported, never cut: decided before anything is sent.
        drop(plan.freeze(hook, LedgerId::from_bytes([0; 16]))?);
        // The request lives in the note-to-self space, which its identity must name; the message
        // itself is inside the sealed arguments.
        let identity = MessageRef {
            space: carrier,
            seq: Seq(0),
            header_digest: rtk_types::HeaderDigest::from_bytes(rtk_crypto::sha256(
                &rtk_codec::to_vec(&("rtk-webhooks.carried", job.message)).map_err(domain)?,
            )),
        };
        let args = OutboundEvent {
            registration: config.id,
            message: identity,
            generation: config.sink_generation,
        }
        .arguments(&rtk_codec::to_vec(&plan).map_err(domain)?)
        .map_err(domain)?;
        endpoint
            .submit_outbound(
                &self.client,
                carrier,
                self.runtime.principal(),
                operation(&config.stance).into(),
                args,
                request,
                now,
            )
            .await
            .map_err(domain)
    }
}

impl Plan {
    fn freeze(&self, hook: &Egress, ledger: LedgerId) -> Result<FrozenEvent> {
        let recipient = hook
            .age_recipient
            .as_deref()
            .map(rtk_webhooks::event::recipient)
            .transpose()
            .map_err(domain)?;
        let provenance = format!("member:{}", self.author);
        FrozenEvent::egress(
            EgressEvent {
                id: self.event.clone(),
                source: &hook.source(),
                created: self.created,
                message: self.message,
                ledger,
                provenance: &provenance,
                kind: &self.kind,
                content: match &self.text {
                    content::Rendered::Words(text) => Content::Text(text),
                    content::Rendered::Secret(handle) => Content::Secret(*handle),
                },
                attachment_handles: &self.attachments,
                burn: &self.burn,
                burn_by: burn_by(&self.burn, self.created),
            },
            recipient.as_ref(),
        )
        .map_err(domain)
    }
}
/// When a burn-classed message is due to be gone, as advice to the sink (§17.3): its own time
/// where it has one, and otherwise the end of the longest any burn-classed message is kept.
fn burn_by(burn: &BurnClass, created: Timestamp) -> Option<Timestamp> {
    if burn.is_none() {
        return None;
    }
    burn.triggers()
        .iter()
        .filter_map(|trigger| match trigger {
            BurnTrigger::AtTime { at } => Some(*at),
            BurnTrigger::AfterDuration { after } => Some(created.saturating_add(*after)),
            _ => None,
        })
        .min()
        .or_else(|| Some(created.saturating_add(DurationMs::from_days(30))))
}
/// Whether the network policy lets this endpoint call `sink`. A refused address may change. A name
/// that does not resolve now says nothing about the sink: the attempt resolves it again and is
/// repeated while nothing reached it (PRD §17.3 `rejected`, "retried automatically").
async fn reachable(network: &rtk_net::Network, sink: &str) -> std::result::Result<(), Outcome> {
    let checked = async {
        network
            .validate(
                rtk_net::Destination::parse(sink)?,
                rtk_net::Limits::default(),
            )
            .await
    };
    match checked.await.map_err(|error| error.outcome()) {
        Ok(_) | Err(Outcome::TargetUnavailable) => Ok(()),
        Err(outcome) => Err(outcome),
    }
}
pub(crate) fn holds(rights: &std::collections::BTreeSet<rtk_policy::Right>, right: &str) -> bool {
    rtk_policy::Right::new(right)
        .is_ok_and(|required| rights.iter().any(|held| held.covers(&required)))
}

/// What a sink's status says happened (§17.3 "Egress delivery state machine").
fn answered(status: u16) -> CallResult {
    let response = ExternalResponse {
        status: Some(status),
        body: Vec::new(),
    };
    match status {
        200..=299 => CallResult::Done(response),
        // These say the sink did nothing.
        status if rtk_delivery::webhook_refusal(status) => CallResult::Refused(response),
        _ => CallResult::Ambiguous(response),
    }
}
/// Nothing left this endpoint: for good when the message is `withheld`, or until the next try.
fn not_sent(withheld: Option<Outcome>) -> CallResult {
    match withheld {
        Some(outcome) => CallResult::Refused(ExternalResponse {
            status: None,
            body: outcome.to_string().into_bytes(),
        }),
        None => CallResult::NotSent,
    }
}

fn restore_event(hook: &Egress, state: &Path, job: &Job, digest: [u8; 32]) -> Result<FrozenEvent> {
    let bytes = std::fs::read(hook.event_path(state, &job.event)?)?;
    let event = FrozenEvent::restore(&bytes, digest).map_err(domain)?;
    if event.id() != &job.event || event.message() != Some(job.message) {
        return Err(Error::refused(Outcome::TargetMismatch, "webhook event"));
    }
    Ok(event)
}

/// The sink as an external system of the effect machine.
struct Sink<'a> {
    prepared: OnceLock<FrozenEvent>,
    round: &'a Round<'a>,
    hook: &'a Egress,
    job: &'a Job,
    /// Why this endpoint, rather than the sink, stopped the last call.
    refusal: Mutex<Option<Outcome>>,
}
impl Sink<'_> {
    fn stopped(&self, outcome: Outcome) {
        *self.refusal.lock().unwrap_or_else(PoisonError::into_inner) = Some(outcome);
    }
    /// The exact bytes of this event: made once, on its first attempt, and written before they
    /// are sent, so every retry and redrive repeats them. The ledger entry they name is the one
    /// that attempt made.
    fn frozen(&self, ledger: LedgerId, args: &[u8]) -> Result<FrozenEvent> {
        let state = &self.round.context.state_dir;
        if let Some(digest) = self.job.digest {
            return restore_event(self.hook, state, self.job, digest);
        }
        let path = self.hook.event_path(state, &self.job.event)?;
        let (_, plan) = OutboundEvent::decode_arguments(args).map_err(domain)?;
        let plan: Plan =
            rtk_codec::from_slice(&plan).map_err(|_| Error::malformed("webhook plan"))?;
        if plan.message != self.job.message || plan.event != self.job.event {
            return Err(Error::refused(Outcome::TargetMismatch, "webhook plan"));
        }
        let event = plan.freeze(self.hook, ledger)?;
        write(&path, &event.snapshot().map_err(domain)?)?;
        // The registration lock spans the run. Persist the expected digest independently
        // so a missing or changed file can never be mistaken for a fresh event.
        let mut hook = self.hook.clone();
        let job = hook
            .jobs
            .iter_mut()
            .find(|job| job.event == self.job.event)
            .ok_or_else(|| Error::malformed("webhook job"))?;
        job.digest = Some(event.digest());
        store(state, &hook)?;
        Ok(event)
    }
    /// Recovery checks the commitment before call(), without freezing a new event.
    fn prepared_event(&self) -> Result<&FrozenEvent> {
        if let Some(event) = self.prepared.get() {
            return Ok(event);
        }
        let digest = self
            .job
            .digest
            .ok_or_else(|| Error::malformed("missing webhook digest"))?;
        let restored = restore_event(self.hook, &self.round.context.state_dir, self.job, digest)?;
        Ok(self.prepared.get_or_init(|| restored))
    }
    /// The use of the shared secret that delivers `event`.
    fn wanted(&self, event: &FrozenEvent) -> Option<BoundUse> {
        let config = self.hook.registration.config();
        let sink = rtk_net::Destination::parse(&config.sink_url).ok()?;
        let mut parameters = vec![
            ("path", Parameter::Text(path(&sink).to_owned())),
            ("msg_id", Parameter::Text(event.id().as_str().to_owned())),
        ];
        let operation = delivery_use(&config.stance);
        if operation == "deliver_event" {
            let repeat = config.stance == Stance::DuplicateTolerant;
            parameters.push(("repeat", Parameter::Boolean(repeat)));
        }
        Some(BoundUse::new(
            "webhook-v1",
            operation,
            parameters,
            event.bytes().to_vec(),
        ))
    }
    /// A `compat-hmac` delivery: the custodian signs the whole event with the shared secret and
    /// sends it, and says only what the sink answered (§7.11 "Where the output goes").
    async fn through_custody(
        &self,
        permit: &EffectPermit,
        handle: SecretHandleId,
        event: &FrozenEvent,
        recheck: impl Future<Output = rtk_webhooks::Result<()>> + Send,
        withheld: &Mutex<Option<Outcome>>,
        slot: rtk_webhooks::workers::Permit,
    ) -> CallResult {
        let round = self.round;
        let Some(custody) = round.custody else {
            self.stopped(Outcome::CapabilityAbsent);
            return CallResult::NotSent;
        };
        let Some(wanted) = self.wanted(event) else {
            self.stopped(Outcome::Malformed);
            return CallResult::NotSent;
        };
        let Ok(policy) = round.context.config.webhooks() else {
            return CallResult::NotSent;
        };
        let used = custody
            .webhook(
                handle,
                wanted,
                permit,
                crate::notify_worker::WebhookCheck {
                    internal: self.hook.registration.internal_exception().is_some(),
                    source: policy.source_address,
                    check: Box::pin(recheck),
                },
            )
            .await;
        if let Some(reason) = withheld
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        {
            self.stopped(reason.clone());
            return not_sent(Some(reason));
        }
        let unknown = || {
            CallResult::Ambiguous(ExternalResponse {
                status: None,
                body: Vec::new(),
            })
        };
        let result = match used {
            Used::Done(output) => output
                .get("status")
                .and_then(serde_json::Value::as_u64)
                .and_then(|status| u16::try_from(status).ok())
                .map_or_else(unknown, answered),
            // The one answer that is not a status: a redirect, which nobody follows.
            Used::Unknown | Used::Refused(Outcome::Failed) => unknown(),
            Used::Refused(outcome) => {
                self.stopped(outcome);
                CallResult::NotSent
            }
        };
        slot.complete(
            matches!(result, CallResult::Done(_)),
            round.endpoint().now(),
        );
        result
    }
    async fn signers(&self) -> Result<Vec<WebhookSigner>> {
        let mut signers = Vec::new();
        for key in &self.hook.keys {
            signers.push(key.open(&self.round.runtime, self.hook.id()).await?);
        }
        Ok(signers)
    }
}
impl ExternalSystem for Sink<'_> {
    fn declaration(&self) -> ExternalDeclaration {
        let config = self.hook.registration.config();
        let keyed = match &config.stance {
            Stance::E2 {
                idempotency_window, ..
            } => Some(*idempotency_window),
            _ => None,
        };
        ExternalDeclaration {
            durable_external_keys: keyed.is_some(),
            external_lookup: keyed.is_some(),
            external_retention: keyed.unwrap_or(DurationMs::ZERO),
            duplicate_tolerant: config.stance == Stance::DuplicateTolerant,
        }
    }
    fn target(&self) -> &str {
        &self.hook.registration.config().sink_url
    }
    fn disclosure(&self) -> Option<Disclosure> {
        Some(Disclosure {
            object: DisclosedObject::Message(self.job.message),
            path: DisclosurePath::Webhook,
            recipient_class: RecipientClass::NamedSink,
            host_operated: self.job.hosted,
            expiry: None,
        })
    }
    fn webhook_evidence(
        &self,
        ledger: LedgerId,
        args: &[u8],
    ) -> rtk_sdk::Result<Option<rtk_proto::WebhookEvidence>> {
        let event = match self.prepared.get() {
            Some(event) => event,
            None => {
                let frozen = self
                    .frozen(ledger, args)
                    .map_err(|e| SdkError::Outcome(e.outcome()))?;
                self.prepared.get_or_init(|| frozen)
            }
        };
        let evidence = rtk_proto::WebhookEvidence {
            payload_digest: event.digest(),
            internal_exception: self.hook.registration.internal_exception().is_some(),
        };
        Ok(Some(evidence))
    }
    async fn uses(&self, _: Option<LedgerId>, _: &str, _: &[u8]) -> Option<[u8; 32]> {
        let handle = self.hook.shared()?;
        self.wanted(self.prepared_event().ok()?)?.digest(handle)
    }
    async fn call(&self, permit: &EffectPermit, _: &str, _: &[u8]) -> CallResult {
        let round = self.round;
        let config = self.hook.registration.config();
        let shared = self.hook.shared();
        let prepared = async {
            let event = self.prepared_event()?;
            let signers = if shared.is_some() {
                Vec::new()
            } else {
                self.signers().await?
            };
            let slot = round
                .runtime
                .webhook_workers
                .acquire_sink(config, round.endpoint().now())
                .map_err(domain)?;
            Ok::<_, Error>((event, signers, slot))
        }
        .await;
        let (event, signers, slot) = match prepared {
            Ok(prepared) => prepared,
            Err(error) => {
                self.stopped(error.outcome());
                return CallResult::NotSent;
            }
        };
        let progress = rtk_net::SendProgress::default();
        let withheld = Mutex::new(None);
        // The last moment a burn or a withdrawal still counts.
        let recheck = async {
            let refused = |outcome: Outcome| {
                rtk_webhooks::Error::new(outcome, "authorization changed before send")
            };
            if self.hook.removed
                || registration_status(&round.runtime, &round.client, config.space, config.id)
                    .await
                    .map_err(|error| refused(error.outcome()))?
                    .removed
            {
                *withheld.lock().unwrap_or_else(PoisonError::into_inner) =
                    Some(Outcome::PolicyDenied);
                return Err(refused(Outcome::PolicyDenied));
            }
            round
                .client
                .synchronize_burns()
                .await
                .map_err(|error| refused(error.outcome()))?;
            match round.allowed(self.hook, self.job.message).await {
                Ok(AuthorizationDecision::Authorized) => Ok(()),
                Ok(AuthorizationDecision::Rejected(outcome)) => {
                    *withheld.lock().unwrap_or_else(PoisonError::into_inner) =
                        Some(outcome.clone());
                    Err(refused(outcome))
                }
                Ok(AuthorizationDecision::Deferred(outcome)) => Err(refused(outcome)),
                Err(error) => Err(refused(error.outcome())),
            }
        };
        if let Some(handle) = shared {
            return self
                .through_custody(permit, handle, event, recheck, &withheld, slot)
                .await;
        }
        let result = rtk_webhooks::send::Sender {
            network: &round.network,
            compute: &round.compute,
            clock: &EndpointClock(round.endpoint()),
            mac: &NoMac,
        }
        .post(
            &self.hook.registration,
            event,
            &signers.iter().collect::<Vec<_>>(),
            &progress,
            // Connected, nothing sent.
            recheck,
        )
        .await;
        let now = round.endpoint().now();
        let healthy = result
            .as_ref()
            .is_ok_and(|status| (200..300).contains(status));
        let withheld = withheld
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner);
        if withheld.is_none() {
            slot.complete(healthy, now);
        }
        match result {
            Ok(status) => answered(status),
            Err(error) if !progress.first_byte_written() => {
                self.stopped(error.outcome());
                not_sent(withheld)
            }
            Err(_) => CallResult::Ambiguous(ExternalResponse {
                status: progress.response_status(),
                body: Vec::new(),
            }),
        }
    }
    async fn lookup(&self, _: &EffectPermit) -> LookupAnswer {
        let Stance::E2 { lookup_url, .. } = &self.hook.registration.config().stance else {
            return LookupAnswer::Unknown;
        };
        let Ok(_permit) = self
            .round
            .runtime
            .webhook_workers
            .acquire_sink(self.hook.registration.config(), self.round.endpoint().now())
        else {
            return LookupAnswer::Unknown;
        };
        match rtk_webhooks::send::lookup(
            &self.round.network,
            &self.hook.registration,
            lookup_url,
            &self.job.event,
        )
        .await
        {
            Ok((rtk_delivery::LookupResult::Found, _)) => LookupAnswer::Found(ExternalResponse {
                status: Some(200),
                body: Vec::new(),
            }),
            Ok((rtk_delivery::LookupResult::NotFound, _)) => LookupAnswer::NotFound,
            _ => LookupAnswer::Unknown,
        }
    }
}

/// The one clock this endpoint decides by.
pub(crate) struct EndpointClock<'a>(pub &'a Endpoint);
impl Clock for EndpointClock<'_> {
    fn now(&self) -> Timestamp {
        self.0.now()
    }
}

/// One endpoint shares the same sink limits across challenges, lookups and sends.
pub(crate) fn worker_pool() -> Result<Workers> {
    Workers::new(WorkerLimits {
        total: 16,
        per_sink: 1,
        per_registrant: 16,
        max_sinks: 1024,
        requests_per_minute: 120,
        breaker_failures: 5,
        breaker_cooldown: DurationMs::from_secs(30),
    })
    .map_err(domain)
}

/// Put a dead letter back in the queue, once its gates have all been decided again (§25 C1:
/// deliberate, and for 7 days).
pub(crate) async fn redrive(
    context: &DispatchContext,
    id: RegistrationId,
    message: MessageRef,
) -> Result<()> {
    let runtime = context.endpoint()?;
    let client = runtime.sequencer().await?;
    let _guard = exclusive(&context.state_dir, id).await;
    let Some(Hook::Egress(mut hook)) = load(&context.state_dir, id)? else {
        return Err(Error::refused(Outcome::NotFound, "egress webhook"));
    };
    let found = hook.jobs.iter().position(|job| job.message == message);
    let index = match found {
        Some(index) if hook.jobs[index].state == JobState::Dead => index,
        Some(index) if hook.jobs[index].reason == Some(Outcome::TargetBurned) => {
            return Err(Error::refused(Outcome::TargetBurned, "webhook redrive"));
        }
        _ => return Err(Error::refused(Outcome::NotFound, "dead-lettered event")),
    };
    let now = runtime.endpoint().now();
    if hook.removed
        || registration_status(&runtime, &client, hook.registration.config().space, id)
            .await?
            .removed
        || hook.jobs[index].redrive_until.is_none_or(|end| now >= end)
    {
        return Err(Error::denied("webhook redrive window"));
    }
    client.synchronize_burns().await.map_err(domain)?;
    let round = Round {
        context,
        custody: None,
        network: network(context)?,
        runtime,
        client,
        compute: compute()?,
    };
    match round.allowed(&hook, message).await? {
        AuthorizationDecision::Authorized => {}
        AuthorizationDecision::Deferred(outcome) | AuthorizationDecision::Rejected(outcome) => {
            return Err(Error::refused(outcome, "webhook redrive"));
        }
    }
    let mut job = hook.jobs[index].clone();
    // The same event, in a retry horizon of its own. What was tried before may have arrived.
    round.replace(&mut job).await?;
    job.state = JobState::Waiting;
    job.reason = None;
    job.queued = now;
    job.at = now;
    job.failures = 0;
    hook.jobs[index] = job;
    save(&context.state_dir, id, &Hook::Egress(hook))
}

#[cfg(test)]
mod tests {
    use super::reachable;
    use rtk_types::Outcome;
    use std::sync::Arc;

    /// A name that does not resolve is retried like anything else that kept an attempt from
    /// leaving. A disallowed DNS answer stops this attempt before any connection.
    #[tokio::test]
    async fn a_refused_address_blocks_the_current_attempt() {
        let network = |answers: Vec<Vec<std::net::IpAddr>>| {
            rtk_net::Network::new(
                rtk_net::NetworkPolicy::default(),
                rtk_testkit::FakeDns::new(answers),
                rtk_net::tls::ClientTls::new(
                    rtk_net::tls::TrustRoots::Public,
                    None,
                    None,
                    Arc::new(rtk_env::SystemClock),
                )
                .unwrap(),
            )
        };
        let sink = "https://hooks.example.org/in";
        assert_eq!(reachable(&network(Vec::new()), sink).await, Ok(()));
        let public = vec!["93.184.215.14".parse().unwrap()];
        assert_eq!(reachable(&network(vec![public]), sink).await, Ok(()));
        let private = vec!["10.0.0.7".parse().unwrap()];
        assert_eq!(
            reachable(&network(vec![private]), sink).await,
            Err(Outcome::PolicyDenied)
        );
    }
}
