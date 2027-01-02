//! The endpoint: its key store, private database, clock, randomness and trust anchors (§4.1,
//! §4.2, §4.4), and the one way work runs: a transaction on the compute pool.

use rtk_env::log::{Step, note};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use rtk_crypto::{ComputePool, KeyStore, Rng, SigningKey, VerifyingKey};
use rtk_env::Clock;
use rtk_identity::{
    EnrollmentProof, EnrollmentTicket, EnrollmentToken, IdentityAuthorityKeyCertificate, OrgRoot,
};
use rtk_mls::{ApprovedProfiles, Provider, RustCrypto};
use rtk_policy::OperationRegistry;
use rtk_proto::{Admitter, DeviceCertificate, PrincipalCredential, Signed};
use rtk_store::EndpointStore;
use rtk_types::{
    CapabilityId, DeviceId, DurationMs, HasOutcome, Outcome, PrincipalId, SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::error::{Result, SdkError};
use crate::facts::{self, PrincipalFacts};
use crate::keys::{DeviceKeys, SealedLocal};
use crate::rejoin::{self, StartupState};
use crate::store::{Db, Tx, kind};

/// What an endpoint needs that is not its own state.
pub struct EndpointConfig {
    /// Where the device key, the local wrap key and the monotonic state counter live.
    pub keystore: Arc<dyn KeyStore>,
    /// The only source of decision time.
    pub clock: Arc<dyn Clock>,
    /// The only source of randomness (`OsRng` in production, a seeded RNG in tests).
    pub rng: Box<dyn Rng + Send>,
    /// The bounded pool every transaction and every CPU-bound crypto step runs on.
    pub pool: Arc<ComputePool>,
    /// The release-attested approved MLS suites.
    pub profiles: ApprovedProfiles,
    /// Pinned keys.
    pub trust: TrustAnchors,
    /// The deployment's operation registry: the core operations and the namespaced extension
    /// operations it declares, each with its classes (§6.4, §10.2). Members of a space check
    /// each other's headers against it, so they share one.
    pub operations: OperationRegistry,
    /// Wake budgets at this endpoint (§11.5).
    pub wake: crate::dispatch::WakeLimits,
}

/// Keys the endpoint trusts without asking anyone.
#[derive(Clone, Debug)]
pub struct TrustAnchors {
    /// The pinned log and witnesses of the orgs in `org_roots`. A partner org keeps its own
    /// ([`Endpoint::trust_partners`]).
    pub kt: crate::facts::KtTrust,
    /// The pinned roots of this endpoint's own org, and of others whose people are in the same
    /// log; credentials verify through their identity-authority certificates.
    pub org_roots: Vec<OrgRoot>,
    /// The home broker's key: it signs annotations, broker receipts and session challenges.
    pub broker: VerifyingKey,
    /// Release signers, beside those of [`Endpoint::configure_release_signers`].
    pub release_signers: Vec<VerifyingKey>,
}

/// This device's installed identity: its certificate, who signed it, and its principal's
/// credential with the identity-authority key that issued it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    /// The device certificate.
    pub certificate: Signed<DeviceCertificate>,
    /// The key that signed the certificate (the admitting device or recovery signer).
    pub certificate_signer: VerifyingKey,
    /// The principal credential.
    pub credential: Signed<PrincipalCredential>,
    /// The identity-authority key that signed the credential, certified by a pinned root.
    pub authority: IdentityAuthorityKeyCertificate,
}

/// The persisted device record: its ID, the sealed MLS seed, and the monotonic state
/// generation registered with the broker at every send and commit (§4.6).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct LocalDevice {
    pub device: DeviceId,
    pub seed: SealedLocal,
    pub generation: u64,
}

pub(crate) const DUPLICATE: &[u8] = b"device-duplicate";
pub(crate) const LOCAL: &[u8] = b"local";
pub(crate) const IDENTITY: &[u8] = b"identity";
// This key alias exists only while device creation has not returned successfully. It lets
// startup distinguish an unpublished key from a lost database belonging to a live device.
const CREATING_KEY: &str = "rtk-sdk.creating-device";

/// Verified §7.5 declarations and authenticated input digests, keyed by space and device.
type VerifiedEgressCache =
    BTreeMap<(SpaceId, DeviceId), ([u8; 32], rtk_labels::inventory::SequencedDeclaration)>;

/// Locks by what they guard, each there while somebody holds or awaits it.
pub(crate) type SharedLocks<K> = Mutex<BTreeMap<K, Weak<tokio::sync::Mutex<()>>>>;

/// The lock of `key`, which everybody who asks for it meanwhile shares.
pub(crate) fn shared_lock<K: Ord>(locks: &SharedLocks<K>, key: K) -> Arc<tokio::sync::Mutex<()>> {
    let mut locks = locks.lock().unwrap_or_else(PoisonError::into_inner);
    locks.retain(|_, lock| lock.strong_count() != 0);
    if let Some(lock) = locks.get(&key).and_then(Weak::upgrade) {
        return lock;
    }
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    locks.insert(key, Arc::downgrade(&lock));
    lock
}

pub(crate) struct Inner {
    pub native_calls: Arc<std::sync::atomic::AtomicUsize>,
    // Never inherit another frontend's approval by opening its device database.
    pub ceremony_client: std::sync::atomic::AtomicBool,
    pub consent_trace: std::sync::OnceLock<Arc<rtk_env::MemorySink>>,
    pub trace: std::sync::OnceLock<Arc<dyn rtk_env::TraceSink>>,
    pub db: Db,
    pub keystore: Arc<dyn KeyStore>,
    /// The device keys in use: replaced once a device-key rotation completes (§4.5).
    keys: std::sync::RwLock<Arc<DeviceKeys>>,
    /// Only the authenticated driver owns its ephemeral signing key.
    pub session_key: Mutex<Weak<rtk_crypto::SigningKey>>,
    pub device: DeviceId,
    pub clock: Arc<dyn Clock>,
    rng: Mutex<Box<dyn Rng + Send>>,
    pub crypto: RustCrypto,
    pub profiles: ApprovedProfiles,
    pub supported: BTreeSet<CapabilityId>,
    pub registry: OperationRegistry,
    pub trust: crate::server_keys::Trust,
    pub changes: watch::Sender<u64>,
    pub route_change: watch::Sender<()>,
    pub successors_compared: Mutex<BTreeMap<SpaceId, VerifyingKey>>,
    pub startup: Mutex<StartupState>,
    /// Set when a broker's record was found behind this endpoint's state.
    pub regressed: std::sync::atomic::AtomicBool,
    pub async_only: std::sync::atomic::AtomicBool,
    /// Last measured offset from the home broker in milliseconds, for diagnostics only.
    clock_ahead: std::sync::atomic::AtomicI64,
    /// Completed source reads belong to live sessions and one membership.
    pub read_to_end: crate::client::AppliedReads,
    duplicate: std::sync::atomic::AtomicBool,
    pub retirement_overdue: std::sync::atomic::AtomicBool,
    pub verified_egress: Mutex<VerifiedEgressCache>,
    /// One execution lock per effect, shared by every runner of this endpoint.
    pub effect_locks: crate::effect::EffectLocks,
    /// The steps whose calls are under way.
    pub step_receipts: crate::effect::steps::Receipts,
    /// A reader needs a burn head that covers a quoted reply (§6.7).
    pub quote_sync: tokio::sync::Notify,
    /// One complete evidence replay per space, shared by every endpoint client.
    pub evidence_locks: crate::evidence::ReplayLocks,
    /// Current broker session, without keeping its driver alive.
    pub disclosure_session: Mutex<Option<crate::client::DisclosureSession>>,
    /// One speculative MLS application opening at a time per group.
    pub openings: SharedLocks<SpaceId>,
    #[cfg(feature = "test-support")]
    pub opened: std::sync::OnceLock<Box<dyn Fn(SpaceId) + Send + Sync>>,
    /// One sender at a time for each commit that `commit_native_change` sends.
    pub commit_locks: SharedLocks<crate::OutboxId>,
    /// One member reader across endpoint clones. Only daemon maintenance may queue behind it.
    pub member_reader: tokio::sync::Mutex<()>,
    pub member_maintenance: tokio::sync::Mutex<()>,
    /// Outbound registrations share one policy generation per carrier space.
    pub outbound_policy_locks: SharedLocks<rtk_types::SpaceId>,
    /// One caller at a time takes the steps of a space's admission key (§13.9).
    pub admission_locks: SharedLocks<SpaceId>,
    /// Wake state that lasts across dispatches.
    pub wake: Mutex<crate::dispatch::WakeRuntime>,
    /// The spaces whose agent was told that they are public and has not written there since. After
    /// a restart it is told again.
    pub told_public: Mutex<BTreeSet<SpaceId>>,
    /// When the pending quorum wakes are read next (§6.6).
    pub quorum: Mutex<crate::quorum::QuorumClock>,
    /// The adopted WebAuthn verifier, when the deployment supplies one (§4.11).
    pub webauthn: std::sync::OnceLock<Arc<dyn rtk_identity::WebAuthnVerifier + Send + Sync>>,
    /// Where the log of each partner org is read, with the entry it was made for (§18.1).
    pub partner_sources:
        Mutex<BTreeMap<rtk_types::OrgId, (crate::provision::Connection, crate::KtSource)>>,
    /// The partners' brokers this process compared its state with (`crate::sequencer`).
    pub partners_compared: Mutex<std::collections::BTreeSet<rtk_proto::BrokerId>>,
    /// Those that answered and refused their feeds, when they were last asked.
    pub partners_unfed: Mutex<std::collections::BTreeSet<rtk_proto::BrokerId>>,
    /// How far a round about each space of a partner's got, where it ended before it was through.
    pub partners_reached: Mutex<BTreeMap<rtk_proto::BrokerId, SpaceId>>,
    /// Timers due before this instant were missed during downtime (§6.10).
    pub opened_at: Timestamp,
}

impl Inner {
    /// Only after verifying a dated answer to this device's nonce. A partner's time
    /// must not replace the home broker's. Keep the observation even on refusal.
    pub(crate) fn observe_clock(&self, signer: &VerifyingKey, at: Timestamp) {
        if signer == &self.trust.broker {
            let own = self.clock.now().as_millis();
            let by = i64::try_from(own.abs_diff(at.as_millis())).unwrap_or(i64::MAX);
            self.clock_ahead.store(
                if own >= at.as_millis() { by } else { -by },
                std::sync::atomic::Ordering::Relaxed,
            );
        }
    }

    /// The adopted WebAuthn verifier the deployment supplied for the passkeys of its relying party.
    /// Without one their statements and bindings are refused, and only what a security key signed
    /// for Ratatoskr's own programs is verified (§4.11).
    pub(crate) fn webauthn(&self) -> &dyn rtk_identity::WebAuthnVerifier {
        match self.webauthn.get() {
            Some(verifier) => verifier.as_ref(),
            None => &rtk_identity::SecurityKeysOnly,
        }
    }

    pub(crate) fn live_key(&self) -> Option<Arc<rtk_crypto::SigningKey>> {
        self.session_key
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .upgrade()
    }

    /// The device keys in use now.
    pub(crate) fn keys(&self) -> Arc<DeviceKeys> {
        self.keys
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Take the keys of a completed device-key rotation into use (§4.5).
    pub(crate) fn replace_keys(&self, keys: DeviceKeys) {
        *self.keys.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(keys);
    }
}

/// One endpoint. Cheap to clone; every clone shares the same database and keys.
#[derive(Clone)]
pub struct Endpoint {
    pub(crate) inner: Arc<Inner>,
    pub(crate) delegate: Option<Arc<crate::DelegateContext>>,
    custody: Arc<crate::CustodyObservations>,
    // Worker jobs retain Inner, never their own pool. Cancelling the last caller must not
    // make a worker drop and join the ComputePool thread it is currently running on.
    pub(crate) pool: Arc<ComputePool>,
}

/// One live endpoint transaction with everything a decision needs.
pub(crate) struct Ctx<'a> {
    pub inner: &'a Inner,
    pub preview: Option<Preview>,
    pub custody: Arc<crate::CustodyObservations>,
    pub tx: &'a Tx<'a>,
    /// The time to judge by: this device's own, or an item's while that is judged at the time the
    /// sequencer gave it.
    pub now: Timestamp,
    /// This device's own time, whatever `now` is.
    pub clock: Timestamp,
    pub rng: &'a mut dyn Rng,
    /// Publish a startup transition only after its corresponding database transaction commits.
    pub startup_change: std::cell::Cell<Option<StartupState>>,
    /// Update the E2/E3 hold in commit order, even if the caller stops waiting.
    pub regression_change: &'a std::cell::Cell<Option<bool>>,
    pub delegate: Option<Arc<crate::DelegateContext>>,
    /// Set where this endpoint passes over what may be a control of a space's state for a reason of
    /// its own: it could not read it, or does not know the key it was signed with. Other members may
    /// have applied it.
    pub unjudged: std::cell::Cell<bool>,
    /// Prior private choices to put in space order before this transaction commits.
    pub consent_before: std::cell::RefCell<Option<crate::consent::DecisionRules>>,
    /// Whether a gap in what this endpoint read of a space is being repaired
    /// ([`crate::derivation::repairing`]).
    pub repairing: std::cell::Cell<bool>,
    /// Whether waiting items may be tried now ([`crate::receive::retry_waiting`]).
    pub waiting: std::cell::Cell<crate::receive::Waiting>,
    pub opening: Option<crate::opening::Opening>,
    pub disclosures: crate::derivation::Disclosures,
    /// Transaction-local permission to start an agreed group or drain
    /// its exact signed prefix after a live startup comparison (§18.4).
    pub recovery_start: Option<SpaceId>,
}

impl Ctx<'_> {
    pub(crate) fn retry_after(
        &mut self,
        policy: rtk_delivery::RetryPolicy,
        failures: u32,
        started: Timestamp,
    ) -> rtk_delivery::Result<rtk_delivery::RetryDecision> {
        let Some(sink) = self.inner.trace.get() else {
            return rtk_delivery::retry_after(policy, failures, self.now, started, self.rng);
        };
        let mut samples = Vec::new();
        let result = rtk_delivery::retry_with_samples(policy, failures, self.now, started, || {
            let sample = self.rng.next_u64();
            samples.push(sample);
            Some(sample)
        });
        let input = rtk_delivery::trace::Input::Retry {
            policy,
            failures,
            started,
            samples,
        };
        sink.record(rtk_env::TraceRecord::new(
            input.machine(),
            rtk_codec::to_vec(&input).unwrap_or_default(),
            rtk_delivery::trace::encode(&result).unwrap_or_default(),
            self.now,
        ));
        result
    }

    /// Isolate each independent recovery item. Snapshot keys before modifying rows
    /// so a failed decode or write cannot undo other work or skip the next key.
    /// The log names the caller, whose records these are.
    #[track_caller]
    pub(crate) fn recover_records(
        &mut self,
        kind: &'static str,
        mut recover: impl FnMut(&mut Self, &[u8]) -> Result<()>,
    ) -> Result<()> {
        let keys = self
            .tx
            .raw()
            .prepare("SELECT key FROM sdk_records WHERE kind=?1 ORDER BY key")?
            .query_map([kind], |row| row.get::<_, Vec<u8>>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for key in keys {
            self.tx.raw().execute_batch("SAVEPOINT recover_record")?;
            if let Err(error) = recover(self, &key) {
                self.tx.raw().execute_batch("ROLLBACK TO recover_record")?;
                note!(
                    Warn,
                    Step::Storage,
                    "endpoint record remains held: recovering it failed",
                    outcome = error.outcome()
                );
            }
            self.tx.raw().execute_batch("RELEASE recover_record")?;
        }
        Ok(())
    }

    /// The installed identity, or `not-admitted` before enrollment completes.
    pub fn identity(&self) -> Result<Identity> {
        self.tx
            .get(kind::SINGLETON, IDENTITY)?
            .ok_or(SdkError::Outcome(Outcome::NotAdmitted))
    }

    pub fn principal(&self) -> Result<PrincipalId> {
        Ok(self.identity()?.certificate.statement.principal)
    }

    pub fn local(&self) -> Result<LocalDevice> {
        self.tx
            .get(kind::SINGLETON, LOCAL)?
            .ok_or_else(|| crate::store::missing("device record"))
    }

    /// Advance and return the monotonic state generation (§4.6): written here, then the key
    /// store's counter catches up after the transaction commits.
    pub fn next_generation(&self) -> Result<u64> {
        let mut local = self.local()?;
        local.generation = local
            .generation
            .checked_add(1)
            .ok_or_else(|| crate::store::corrupt("state generation"))?;
        self.tx.put(kind::SINGLETON, LOCAL, &local)?;
        Ok(local.generation)
    }

    pub fn random<const N: usize>(&mut self) -> [u8; N] {
        let mut bytes = [0u8; N];
        self.rng.fill_bytes(&mut bytes);
        bytes
    }
}

/// Run `apply` with the MLS provider over this transaction and the validation inputs: the
/// certificate check authenticates a certificate against the recorded device-set chain of its
/// principal (§4.3 check (a)).
pub(crate) fn with_mls<T>(
    ctx: &mut Ctx<'_>,
    apply: impl FnOnce(&Provider<'_, &Tx<'_>>, &rtk_mls::Validation<'_>) -> Result<T>,
) -> Result<T> {
    crate::recovery_evidence::require_ready(ctx)?;
    with_mls_read(ctx, apply)
}

/// The same MLS transaction gate for an operation confined to this one group.
pub(crate) fn with_space_mls<T>(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    apply: impl FnOnce(&Provider<'_, &Tx<'_>>, &rtk_mls::Validation<'_>) -> Result<T>,
) -> Result<T> {
    with_space_mls_judged(ctx, space, |_, p, v| apply(p, v))
}

/// [`with_space_mls`] for a commit whose admissions are judged by what this endpoint holds. MLS has
/// the endpoint's randomness meanwhile, and judging draws none.
pub(crate) fn with_space_mls_judged<T>(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    apply: impl FnOnce(&Ctx<'_>, &Provider<'_, &Tx<'_>>, &rtk_mls::Validation<'_>) -> Result<T>,
) -> Result<T> {
    crate::succession::require_ready(ctx, space)?;
    with_mls_judged(ctx, apply)
}

/// Inspect public group state while startup comparison is pending. Callers must not encrypt,
/// decrypt, or merge through this path.
pub(crate) fn with_mls_read<T>(
    ctx: &mut Ctx<'_>,
    apply: impl FnOnce(&Provider<'_, &Tx<'_>>, &rtk_mls::Validation<'_>) -> Result<T>,
) -> Result<T> {
    with_mls_judged(ctx, |_, p, v| apply(p, v))
}

fn with_mls_judged<T>(
    ctx: &mut Ctx<'_>,
    apply: impl FnOnce(&Ctx<'_>, &Provider<'_, &Tx<'_>>, &rtk_mls::Validation<'_>) -> Result<T>,
) -> Result<T> {
    let tx = ctx.tx;
    let now = ctx.now;
    let inner = ctx.inner;
    let check = |cert: &DeviceCertificate| facts::check_certificate(tx, now, &inner.trust, cert);
    let v = rtk_mls::Validation {
        now,
        supported: &inner.supported,
        profiles: &inner.profiles,
        verify_certificate: &check,
    };
    // A type without a size: nothing is allocated, and nothing leaks.
    let lent = std::mem::replace(&mut ctx.rng, Box::leak(Box::new(rtk_crypto::OsRng)));
    let result = apply(ctx, &Provider::new(&inner.crypto, &mut *lent, tx), &v);
    ctx.rng = lent;
    result
}

/// The capabilities this build supports: every active mandatory-security capability plus the
/// space-required ones this library implements.
pub(crate) fn supported() -> BTreeSet<CapabilityId> {
    let mut ids: BTreeSet<CapabilityId> = rtk_proto::mandatory()
        .map(|def| def.capability_id())
        .collect();
    for extra in [
        rtk_types::capabilities::SPACE_CONTROLS,
        "space.direct",
        rtk_types::capabilities::SPACE_BRIDGED_PAIR,
        rtk_types::capabilities::FILE_USE,
        rtk_types::capabilities::WAKE_JOIN,
        rtk_types::capabilities::SPACE_TRANSPARENT,
        "locator",
        "register",
        "reporting.franking",
        "template.team",
        "consent.manifest",
        "consent.bridge-opt-in",
        rtk_types::capabilities::BRIDGE_PLATFORMS,
        "webhook.ping",
        "secret.s1",
        #[cfg(feature = "secret-driver")]
        "secret.s2.bound",
        #[cfg(feature = "secret-driver")]
        "secret.s2.contained",
        #[cfg(feature = "secret-driver")]
        "secret.budget.partitioned",
        #[cfg(feature = "secret-driver")]
        "secret.budget.sequenced",
        #[cfg(feature = "gateway")]
        "reach.r1",
        "link.l0",
        "link.l1",
        "link.l2",
        // Every member can inspect and end an L3 link; only a gateway serves one.
        "link.l3",
    ] {
        if let Some(def) = rtk_types::capabilities::lookup(extra)
            && !def.is_withdrawn()
        {
            ids.insert(def.capability_id());
        }
    }
    #[cfg(feature = "secret-driver")]
    for def in rtk_types::capabilities::all() {
        if let Some(adapter) = def.id().strip_prefix("secret.adapter.")
            && !def.is_withdrawn()
            && rtk_custodian::adapter::built(adapter).is_some()
        {
            ids.insert(def.capability_id());
        }
    }
    #[cfg(feature = "calls")]
    if let Some(def) = rtk_types::capabilities::lookup("call.sframe") {
        ids.insert(def.capability_id());
    }
    ids
}

/// Install `identity` as this device's own, and record its principal's device set where none is held.
pub(crate) fn install(
    ctx: &Ctx<'_>,
    identity: &Identity,
    proof: Option<facts::KtProof>,
) -> Result<()> {
    let certificate = identity
        .certificate
        .verify(&identity.certificate_signer)?
        .clone();
    if certificate.device != ctx.inner.device
        || certificate.device_key != ctx.inner.keys().verifying_key()
    {
        return Err(SdkError::Outcome(Outcome::SignatureInvalid));
    }
    let credential = crate::trust::verify_credential(
        ctx.tx,
        &ctx.inner.trust,
        &identity.credential,
        &identity.authority,
        ctx.now,
    )?;
    if credential.principal_id != certificate.principal {
        return Err(SdkError::Outcome(Outcome::NotAdmitted));
    }
    if proof.is_some() && ctx.tx.exists(kind::SINGLETON, IDENTITY)? {
        let existing = ctx.identity()?;
        if existing != *identity {
            return Err(Outcome::PolicyDenied.into());
        }
    }
    let sponsored = proof.is_some();
    let facts = PrincipalFacts {
        credential: identity.credential.clone(),
        authority: identity.authority.clone(),
        chain: vec![facts::ChainEntry {
            proof: rtk_identity::DeviceProof::Enrollment,
            certificate: identity.certificate.clone(),
            signer: identity.certificate_signer,
        }],
        recovery_key: None,
        recovery_binding: None,
        recovery_changes: Vec::new(),
        kt: proof.into_iter().collect(),
        removals: Vec::new(),
        rotations: Vec::new(),
    };
    match facts::load(ctx.tx, credential.principal_id)? {
        Some(_) if !sponsored => {}
        _ => facts::record(ctx.tx, &ctx.inner.trust, ctx.now, facts)?,
    }
    crate::blocks::installed(ctx, credential.principal_id)?;
    ctx.tx.put(kind::SINGLETON, IDENTITY, identity)
}

#[derive(Clone, Copy)]
pub(crate) enum Preview {
    Evidence,
    Cached,
    Current(rtk_proto::CursorEnd),
}

tokio::task_local! {
    static PREVIEW: Preview;
}

impl Endpoint {
    pub(crate) fn observing(&self, custody: Arc<crate::CustodyObservations>) -> Self {
        Self {
            custody,
            ..self.clone()
        }
    }

    /// Scope the endpoint reads of a §21.5 diagnostic, including nested driver lookups.
    /// Only covers SDK transactions awaited here, never spawned tasks or external I/O.
    pub async fn preview_reads<F: std::future::Future>(reads: F) -> F::Output {
        if PREVIEW.try_with(|_| ()).is_ok() {
            reads.await
        } else {
            PREVIEW.scope(Preview::Cached, reads).await
        }
    }

    pub(crate) async fn simulate_evidence<T: Send + 'static>(
        &self,
        apply: impl FnOnce(&mut Ctx<'_>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        PREVIEW.scope(Preview::Evidence, self.run(apply)).await
    }

    /// Require the transaction that evaluates the action to cover the observed log head.
    pub(crate) async fn preview_at<F: std::future::Future>(
        head: rtk_proto::CursorEnd,
        reads: F,
    ) -> F::Output {
        PREVIEW.scope(Preview::Current(head), reads).await
    }

    pub(crate) async fn inspect<T, F>(&self, apply: F) -> Result<T>
    where
        F: FnOnce(&mut Ctx<'_>) -> Result<T> + Send + 'static,
        T: Send + 'static,
    {
        Self::preview_reads(self.run(apply)).await
    }

    /// Create a new device in an empty endpoint database: generate its device key on this
    /// device (§4.1), keep it in the key store, and seal the MLS signer's seed to the key store's
    /// wrap key. Refused when the database or keystore already holds a device.
    pub async fn create(store: EndpointStore, config: EndpointConfig) -> Result<Endpoint> {
        Self::initialize(store, config, false).await
    }

    /// Open a committed device or finish an interrupted first creation. A missing database
    /// never authorizes replacement of an already published device key.
    pub async fn open_or_create(store: EndpointStore, config: EndpointConfig) -> Result<Endpoint> {
        let endpoint = Self::initialize(store, config, true).await?;
        endpoint.resume_server_keys().await?;
        endpoint.recover().await?;
        Ok(endpoint)
    }

    /// What a stopped process left unfinished: reserved budgets, and handling attempts whose
    /// handler died with it (§10.1).
    async fn recover(&self) -> Result<()> {
        self.recover_monetary_budgets().await?;
        // Both open paths now have the device keys needed to retire a spent
        // view. Restored snapshots already discarded uncertain views at rejoin.
        let resume = self.startup_state() == StartupState::Synchronizing;
        self.run_changed(move |ctx| {
            crate::outbox::recover_starts(ctx)?;
            crate::handling::recover(ctx)?;
            if resume {
                crate::dispatch::recover_claims(ctx)?;
            }
            Ok(())
        })
        .await
    }

    async fn initialize(
        store: EndpointStore,
        mut config: EndpointConfig,
        resume: bool,
    ) -> Result<Endpoint> {
        install_operations(&mut config.operations)?;
        let EndpointConfig {
            pool,
            keystore,
            clock,
            rng,
            profiles,
            trust,
            operations,
            wake,
        } = config;
        let worker_keystore = keystore.clone();
        let worker_clock = clock.clone();
        let worker_trust = trust.clone();
        let (db, keys, device, rng, startup) = pool
            .submit(move || -> Result<_> {
                // Serialize initial publication of a keystore's one device key. Ordinary
                // transactions use a per-device gate, never this initialization lock.
                static CREATE: Mutex<()> = Mutex::new(());
                let _creation = CREATE.lock().unwrap_or_else(PoisonError::into_inner);
                let mut rng = rng;
                let keystore = worker_keystore;
                let existing = keystore.signing_key(crate::keys::DEVICE_KEY)?;
                if !resume && existing.is_some() {
                    return Err(Outcome::CasConflict.into());
                }
                let mut id = [0u8; 16];
                rng.fill_bytes(&mut id);
                let device = DeviceId::from_bytes(id);
                let (keys, seed) = DeviceKeys::generate(&mut *rng)?;
                let public = keys.verifying_key().to_bytes();
                let had_wrap = keystore.agreement_key(crate::keys::WRAP_KEY)?.is_some();
                if resume {
                    let db = Db::new(
                        store.clone(),
                        existing.as_ref().map_or(public, |key| key.verifying_key().to_bytes()),
                    )?;
                    let local = db.txn(|tx| {
                        let local: Option<LocalDevice> = tx.get(kind::SINGLETON, LOCAL)?;
                        if local.is_none() {
                            let has_data: bool = tx.raw().query_row(
                                "SELECT EXISTS(SELECT 1 FROM sdk_records WHERE kind != ?1 OR key != ?2) OR EXISTS(SELECT 1 FROM mls_kv)",
                                rusqlite::params![kind::SINGLETON, crate::store::RECORD_VERSION_KEY],
                                |row| row.get(0),
                            )?;
                            if has_data {
                                return Err(Outcome::PolicyDenied.into());
                            }
                        }
                        Ok(local)
                    })?;
                    if let Some(local) = local {
                        let keys = DeviceKeys::load(keystore.as_ref(), &local.seed)?;
                        let startup = db.txn(|tx| {
                            rejoin::startup(tx, keystore.as_ref(), &worker_trust, worker_clock.now())
                        })?;
                        keystore.remove(CREATING_KEY)?;
                        return Ok((db, keys, local.device, rng, startup));
                    }
                    if let Some(existing) = existing {
                        let pending = keystore.signing_key(CREATING_KEY)?;
                        if pending.as_ref().map(SigningKey::verifying_key)
                            != Some(existing.verifying_key())
                        {
                            return Err(Outcome::CasConflict.into());
                        }
                        keystore.remove(crate::keys::DEVICE_KEY)?;
                    }
                    keystore.remove(CREATING_KEY)?;
                }
                let db = Db::new(store, public)?;
                let created = db.txn(|tx| {
                    if tx.exists(kind::SINGLETON, LOCAL)? {
                        return Err(SdkError::Outcome(Outcome::CasConflict));
                    }
                    keystore.put_signing_key(CREATING_KEY, keys.signing())?;
                    let seed = keys.persist(keystore.as_ref(), &mut *rng, &seed)?;
                    rtk_env::failpoint!("endpoint.created_keys")?;
                    tx.put(
                        kind::SINGLETON,
                        LOCAL,
                        &LocalDevice {
                            device,
                            seed,
                            generation: keystore.state_counter(),
                        },
                    )?;
                    Ok((keys, device))
                });
                let (keys, device) = match created {
                    Ok(value) => value,
                    Err(error) => {
                        // Keystore publication is outside SQLite. Remove only this attempt's
                        // keys, and only after observing that no local device committed. A
                        // post-commit failure leaves the durable device available to open().
                        let mut recorded = None;
                        let _ = db.txn(|tx| {
                            recorded = Some(tx.exists(kind::SINGLETON, LOCAL)?);
                            Ok(())
                        });
                        if recorded == Some(false)
                            && keystore
                                .signing_key(crate::keys::DEVICE_KEY)?
                                .is_some_and(|k| k.verifying_key().to_bytes() == public)
                        {
                            keystore.remove(crate::keys::DEVICE_KEY)?;
                            keystore.remove(CREATING_KEY)?;
                            if !had_wrap {
                                keystore.remove(crate::keys::WRAP_KEY)?;
                            }
                        }
                        return Err(error);
                    }
                };
                rtk_env::failpoint!("endpoint.initialized")?;
                keystore.remove(CREATING_KEY)?;
                note!(Info, Step::Storage, "created a new endpoint device", device = device);
                Ok((db, keys, device, rng, StartupState::NotEnrolled))
            })?
            .await??;
        Ok(Endpoint::assemble(
            db,
            keys,
            device,
            EndpointConfig {
                pool,
                keystore,
                clock,
                rng,
                profiles,
                trust,
                operations,
                wake,
            },
            startup,
        ))
    }

    /// Open an existing endpoint: reload the device key from the key store, rebuild the MLS
    /// signer from its sealed seed, and run the startup check of safe rejoin (§4.6).
    pub async fn open(store: EndpointStore, mut config: EndpointConfig) -> Result<Endpoint> {
        install_operations(&mut config.operations)?;
        let pool = config.pool.clone();
        let keystore = config.keystore.clone();
        let clock = config.clock.clone();
        let trust = config.trust.clone();
        let (db, keys, device, startup) = pool
            .submit(move || -> Result<_> {
                let device_key = keystore
                    .signing_key(crate::keys::DEVICE_KEY)?
                    .ok_or(SdkError::Outcome(Outcome::NotFound))?;
                let db = Db::new(store, device_key.verifying_key().to_bytes())?;
                let now = clock.now();
                let (keys, device, startup) = db.txn(|tx| {
                    let local: LocalDevice = tx
                        .get(kind::SINGLETON, LOCAL)?
                        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
                    let keys = DeviceKeys::load(keystore.as_ref(), &local.seed)?;
                    let startup = rejoin::startup(tx, keystore.as_ref(), &trust, now)?;
                    Ok((keys, local.device, startup))
                })?;
                Ok((db, keys, device, startup))
            })?
            .await??;
        let endpoint = Endpoint::assemble(db, keys, device, config, startup);
        let regressed = endpoint
            .run(|ctx| crate::contradiction::held(ctx.tx))
            .await?;
        endpoint.set_regressed(regressed);
        endpoint.resume_server_keys().await?;
        endpoint.recover().await?;
        Ok(endpoint)
    }

    fn assemble(
        db: Db,
        keys: DeviceKeys,
        device: DeviceId,
        config: EndpointConfig,
        startup: StartupState,
    ) -> Endpoint {
        let (changes, _) = watch::channel(0);
        let opened_at = config.clock.now();
        Endpoint {
            pool: config.pool,
            delegate: None,
            custody: Arc::default(),
            inner: Arc::new(Inner {
                native_calls: Default::default(),
                ceremony_client: Default::default(),
                consent_trace: Default::default(),
                trace: Default::default(),
                db,
                keystore: config.keystore,
                keys: std::sync::RwLock::new(Arc::new(keys)),
                device,
                clock: config.clock,
                rng: Mutex::new(config.rng),
                crypto: RustCrypto::default(),
                profiles: config.profiles,
                supported: supported(),
                registry: config.operations,
                trust: crate::server_keys::Trust::new(config.trust),
                changes,
                route_change: watch::channel(()).0,
                successors_compared: Default::default(),
                startup: Mutex::new(startup),
                retirement_overdue: std::sync::atomic::AtomicBool::new(false),
                verified_egress: Mutex::new(BTreeMap::new()),
                regressed: std::sync::atomic::AtomicBool::new(false),
                async_only: Default::default(),
                clock_ahead: std::sync::atomic::AtomicI64::new(0),
                read_to_end: Default::default(),
                session_key: Default::default(),
                duplicate: std::sync::atomic::AtomicBool::new(false),
                effect_locks: Default::default(),
                step_receipts: Default::default(),
                quote_sync: Default::default(),
                evidence_locks: Default::default(),
                openings: Default::default(),
                #[cfg(feature = "test-support")]
                opened: Default::default(),
                commit_locks: Default::default(),
                member_reader: Default::default(),
                member_maintenance: Default::default(),
                outbound_policy_locks: Default::default(),
                admission_locks: Default::default(),
                disclosure_session: Default::default(),
                wake: Mutex::new(crate::dispatch::WakeRuntime::new(config.wake)),
                told_public: Default::default(),
                quorum: Default::default(),
                webauthn: std::sync::OnceLock::new(),
                partner_sources: Default::default(),
                partners_compared: Default::default(),
                partners_unfed: Default::default(),
                partners_reached: Default::default(),
                opened_at,
            }),
        }
    }

    /// How far this machine's clock is from the broker's and whether it is ahead, when that is more
    /// than the minute members allow each other: what this device dates is refused then, and what
    /// others say looks stale or not yet valid to it.
    pub fn clock_difference(&self) -> Option<(DurationMs, bool)> {
        let ahead = self
            .inner
            .clock_ahead
            .load(std::sync::atomic::Ordering::Relaxed);
        let by = DurationMs::from_millis(ahead.unsigned_abs());
        (by > rtk_types::defaults::CLOCK_LEAD).then_some((by, ahead > 0))
    }

    /// Supply the adopted WebAuthn verifier that checks passkey assertions (§4.11). Without
    /// one, every decision that needs a passkey assertion verified is refused
    /// `capability-absent`. A verifier is supplied once; a second is refused.
    pub fn set_webauthn_verifier(
        &self,
        verifier: Arc<dyn rtk_identity::WebAuthnVerifier + Send + Sync>,
    ) -> Result<()> {
        self.inner
            .webauthn
            .set(verifier)
            .map_err(|_| SdkError::Outcome(Outcome::CasConflict))
    }

    pub(crate) async fn duplicate_held(&self) -> Result<bool> {
        let inner = self.inner.clone();
        self.pool
            .submit(move || inner.db.txn(|tx| inner.is_duplicate(tx)))?
            .await?
    }

    /// §4.4. Stop all handles immediately, including when persisting the hold fails.
    pub(crate) async fn hold_duplicate(&self) -> Result<()> {
        let inner = self.inner.clone();
        inner
            .duplicate
            .store(true, std::sync::atomic::Ordering::Release);
        self.notify();
        self.pool
            .submit(move || inner.db.txn(|tx| tx.put(kind::SINGLETON, DUPLICATE, &true)))?
            .await?
    }

    /// Run `apply` in one endpoint transaction on the compute pool. Closure errors roll back;
    /// storage uncertainty must be resolved from durable state, never treated as rollback.
    pub(crate) async fn run<T, F>(&self, apply: F) -> Result<T>
    where
        F: FnOnce(&mut Ctx<'_>) -> Result<T> + Send + 'static,
        T: Send + 'static,
    {
        let inner = self.inner.clone();
        let delegate = self.delegate.clone();
        let own = delegate.is_none();
        let custody = self.custody.clone();
        let preview = PREVIEW.try_with(|head| *head).ok();
        self.pool
            .submit(move || {
                let result = inner.transaction(preview, |ctx| {
                    ctx.delegate = delegate;
                    ctx.custody = custody;
                    apply(ctx)
                });
                if preview.is_none()
                    && own
                    && let Err(crate::SdkError::AudienceChanged(space, text)) = &result
                {
                    inner.transaction(None, |ctx| crate::egress::reported(ctx, *space, text))?;
                }
                // The next session asks the server what the replaced key had vouched for.
                if preview.is_none()
                    && let Err(crate::SdkError::RetiredSigner { space, seq }) = &result
                {
                    inner.transaction(None, |ctx| crate::server_keys::ask(ctx, *space, *seq))?;
                }
                // Save only the question after the refused send has rolled back (§6.7).
                if preview.is_none()
                    && let Err(crate::SdkError::ReplyStopped(target)) = &result
                {
                    inner.transaction(None, |ctx| crate::ops::ask_controller(ctx, *target))?;
                }
                result
            })?
            .await?
    }

    /// Like [`run`](Self::run), and wakes anyone watching [`changes`](Self::changes) afterwards.
    pub(crate) async fn run_changed<T, F>(&self, apply: F) -> Result<T>
    where
        F: FnOnce(&mut Ctx<'_>) -> Result<T> + Send + 'static,
        T: Send + 'static,
    {
        if PREVIEW.try_with(|_| ()).is_ok() {
            return Err(Outcome::PolicyDenied.into());
        }
        let result = self.run(apply).await;
        self.notify();
        result
    }

    pub(crate) fn notify(&self) {
        self.inner.changes.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// A signal that changes whenever the inbox, outbox or space state changed.
    pub fn changes(&self) -> watch::Receiver<u64> {
        self.inner.changes.subscribe()
    }

    /// This device.
    pub fn device(&self) -> DeviceId {
        self.inner.device
    }

    /// This device's public key.
    pub fn device_key(&self) -> VerifyingKey {
        self.inner.keys().verifying_key()
    }

    /// The transparency log this endpoint pins.
    pub fn kt_trust(&self) -> &crate::KtTrust {
        &self.inner.trust.kt
    }

    /// The decision time now.
    pub fn now(&self) -> Timestamp {
        self.inner.clock.now()
    }

    /// Wait until this device's clock has reached `date`, from which on something counts that another
    /// machine signed for this one. The two clocks may differ by a minute; one that is further
    /// behind is refused, and says so.
    pub(crate) async fn reach(&self, date: Timestamp) -> Result<()> {
        loop {
            let now = self.now();
            if date <= now {
                return Ok(());
            }
            if date.is_ahead_of(now) {
                return Err(SdkError::ClocksApart);
            }
            // In short steps, so that a clock that is set right meanwhile is noticed.
            let left = date.saturating_since(now).as_millis().min(500);
            tokio::time::sleep(std::time::Duration::from_millis(left)).await;
        }
    }

    /// Opt into local §15.4 decision observations for this instance and its clones.
    /// Returns false if already attached. Supply a fast, non-reentrant sink: records
    /// describe decisions inside transactions, including those later rolled back.
    pub fn trace_decisions(&self, sink: Arc<dyn rtk_env::TraceSink>) -> bool {
        self.inner.trace.set(sink).is_ok()
    }

    /// Share the ordinary decision stream with service drivers of this endpoint.
    pub fn decision_trace(&self) -> Option<&Arc<dyn rtk_env::TraceSink>> {
        self.inner.trace.get()
    }

    /// Capture private rules and evaluation facts only for a disposable in-memory rehearsal.
    /// Never send this stream to the ordinary daemon trace file.
    pub fn trace_private_consent(&self, sink: Arc<rtk_env::MemorySink>) -> bool {
        self.inner.consent_trace.set(sink).is_ok()
    }

    /// Share the endpoint's injected clock with public service drivers, without retaining
    /// the endpoint's compute-pool owner inside one of that pool's jobs.
    pub fn clock(&self) -> Arc<dyn Clock> {
        self.inner.clock.clone()
    }

    /// The state the startup check of safe rejoin left the endpoint in.
    pub fn startup_state(&self) -> StartupState {
        *self
            .inner
            .startup
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn set_startup(&self, state: StartupState) {
        *self
            .inner
            .startup
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = state;
    }

    pub(crate) fn keys(&self) -> Arc<DeviceKeys> {
        self.inner.keys()
    }

    /// The proof of possession an enrollment ticket asks for (§4.2): this device's locally
    /// generated key signs the ticket's ID.
    pub fn enrollment_proof(
        &self,
        ticket: &EnrollmentTicket,
        token: &EnrollmentToken,
    ) -> Result<EnrollmentProof> {
        Ok(EnrollmentProof::sign(
            ticket,
            token,
            self.inner.device,
            self.inner.keys().signing(),
        )?)
    }

    /// Sign this device's first certificate. Linking another device requires its signed offer.
    pub async fn certify_device(
        &self,
        certificate: DeviceCertificate,
    ) -> Result<Signed<DeviceCertificate>> {
        let device = self.inner.device;
        let key = self.device_key();
        self.run(move |ctx| {
            if certificate.admitted_by != Admitter::Device(device) || certificate.device != device {
                return Err(SdkError::Outcome(Outcome::PolicyDenied));
            }
            if certificate.device_key != key {
                return Err(SdkError::Outcome(Outcome::SignatureInvalid));
            }
            Ok(Signed::sign(certificate, ctx.inner.keys().signing())?)
        })
        .await
    }

    /// Install this device's identity once enrollment has produced its certificate and its
    /// principal's credential. Both are checked against this device's key and the pinned roots,
    /// and the principal's own device set is recorded as authenticated facts.
    pub async fn install_identity(&self, identity: Identity) -> Result<()> {
        self.install_enrollment(identity, None).await
    }

    /// Install a device-code or parent-ticket certificate, or one the org's enrollment service
    /// admitted for an agent the org manages (§4.2). The authority
    /// confirmation travels with the exact principal lookup and pinned log checkpoint.
    pub async fn install_sponsored_identity(
        &self,
        certificate: Signed<DeviceCertificate>,
        credential: Signed<PrincipalCredential>,
        authority: IdentityAuthorityKeyCertificate,
        proof: facts::KtProof,
    ) -> Result<()> {
        let entry = &proof.lookup.entry;
        if !entry.credentials.contains(&credential.statement) {
            return Err(Outcome::NotAdmitted.into());
        }
        let signer = match certificate.statement.admitted_by {
            Admitter::Device(id) if id != certificate.statement.device => entry
                .sponsored_admission()
                .map(|admission| admission.statement.signer),
            Admitter::OrgEnrollment(org) if org == credential.statement.org => Some(authority.key),
            _ => None,
        }
        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
        self.install_enrollment(
            Identity {
                certificate,
                credential,
                certificate_signer: signer,
                authority,
            },
            Some(proof),
        )
        .await
    }

    async fn install_enrollment(
        &self,
        identity: Identity,
        proof: Option<facts::KtProof>,
    ) -> Result<()> {
        self.run_changed(move |ctx| install(ctx, &identity, proof))
            .await?;
        self.enrolled();
        Ok(())
    }

    /// This endpoint has an identity now.
    pub(crate) fn enrolled(&self) {
        if self.startup_state() == StartupState::NotEnrolled {
            self.set_startup(StartupState::Normal);
        }
    }

    /// The installed identity.
    pub async fn identity(&self) -> Result<Identity> {
        self.run(|ctx| ctx.identity()).await
    }

    /// Record authenticated identity facts about a principal (its credential and device-set
    /// chain from KT, with KT inclusion evidence for its devices). What they say beyond what is
    /// recorded counts behind the principal's identity journal, as far as it checks there. Facts that
    /// say only less are refused, and those with another first device or first recovery code.
    pub async fn record_principal(&self, mut facts: PrincipalFacts) -> Result<()> {
        let org = facts.credential.statement.org;
        self.run_changed(move |ctx| {
            crate::credential_renewal::from_lookup(ctx, &mut facts)?;
            match crate::device_history::take_card(ctx, facts, |facts| {
                facts::record(ctx.tx, &ctx.inner.trust, ctx.now, facts)
            }) {
                Ok(()) => {
                    crate::receive::retry_waiting(ctx)?;
                    Ok(Ok(()))
                }
                Err(SdkError::Kt(rtk_kt::KtError::Contradicted)) => {
                    crate::transparency::conflict_found(ctx, org)?;
                    Ok(Err(Outcome::PolicyDenied))
                }
                Err(error) => Err(error),
            }
        })
        .await?
        .map_err(SdkError::Outcome)
    }

    /// Apply an authenticated device-set removal. Every later admission, message, approval
    /// and tool-call check sees the revoked device; older snapshots cannot resurrect it.
    pub async fn record_device_removal(
        &self,
        removal: Signed<rtk_identity::DeviceSetRemoval>,
        signer: VerifyingKey,
    ) -> Result<()> {
        self.run_changed(move |ctx| {
            let mut facts = facts::load(ctx.tx, removal.statement.principal)?
                .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
            facts.removals.push(crate::facts::DeviceRemoval {
                after_certificates: facts.chain.len(),
                removal,
                signer,
                signed_after: None,
            });
            facts::record(ctx.tx, &ctx.inner.trust, ctx.now, facts)
        })
        .await
    }

    /// Add a recovery-verifier change authorized by the previous recovery key and an active
    /// device. A device approval alone cannot replace an enrolled recovery verifier.
    pub async fn record_recovery_change(
        &self,
        rotation: Signed<rtk_identity::RecoveryKeyRotation>,
        device_signature: rtk_crypto::Signature,
        signer: VerifyingKey,
    ) -> Result<()> {
        self.run_changed(move |ctx| {
            let mut facts = facts::load(ctx.tx, rotation.statement.principal)?
                .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
            facts.require_room(&rtk_identity::DeviceSetChange::RecoveryRotated {
                rotation: rotation.clone(),
                device_signature,
                signer,
            })?;
            facts.recovery_changes.push(crate::facts::RecoveryChange {
                after_certificates: facts.chain.len(),
                rotation,
                device_signature,
                signer,
            });
            facts::record(ctx.tx, &ctx.inner.trust, ctx.now, facts)?;
            ctx.next_generation()?;
            Ok(())
        })
        .await
    }

    /// Apply a real KT checkpoint through the pinned log/witness verifier. Its freshness ends
    /// at the witnesses' attested expiry; a repeated checkpoint never starts a new lifetime.
    pub async fn apply_kt_checkpoint(
        &self,
        checkpoint: rtk_kt::CheckpointNote,
        consistency: Vec<u8>,
    ) -> Result<()> {
        self.run_changed(move |ctx| {
            let log = crate::partner::OrgLog::own(&ctx.inner.trust);
            let max_age = ctx.bounds()?.kt_max_staleness();
            let Some(head) =
                crate::transparency::judge_checkpoint(ctx, &log, &checkpoint, &consistency)?
            else {
                return Ok(Err(Outcome::PolicyDenied));
            };
            let mut marks = facts::stored_marks(ctx.tx)?;
            marks.kt = Some(rtk_proto::KtTreeHead {
                tree_size: head.head().size,
                root_hash: head.head().root,
            });
            marks.kt_at = Some(Timestamp::from_millis(
                head.expires_at()
                    .as_millis()
                    .saturating_sub(max_age.as_millis()),
            ));
            marks.kt_witnesses = head.counted() as u64;
            marks.observed = head.observations().to_vec();
            facts::put_marks(ctx.tx, &marks)?;
            crate::verification::keep_verified(ctx.tx, &log, &checkpoint)?;
            crate::verification::witnessed(ctx.tx, marks.kt_witnesses)?;
            crate::transparency::checkpoint_received(ctx)?;
            crate::verification::judge_waiting(ctx)?;
            crate::bundle::release_synchronized(ctx)?;
            crate::receive::retry_waiting(ctx)?;
            Ok(Ok(()))
        })
        .await?
        .map_err(SdkError::Outcome)
    }

    /// Record a device-signed admission claim bound to its KeyPackage and policy generation
    /// (§4.3 check (c)). The signature authenticates the committer; the endpoint's sealed policy
    /// and MLS roster decide whether that device may admit the candidate when the Add is applied.
    pub async fn record_committer_admission(
        &self,
        admission: Signed<rtk_identity::CommitterAdmission>,
    ) -> Result<()> {
        self.run_changed(move |ctx| {
            facts::record_committer_admission(ctx, ctx.now, admission)?;
            crate::receive::retry_waiting(ctx)
        })
        .await
    }

    /// Apply authority feed heads (revocations, burns, KT) obtained from an authoritative
    /// source. Heads never move backwards.
    pub async fn apply_feeds(&self, feeds: Signed<crate::facts::AuthorityFeeds>) -> Result<()> {
        self.run_changed(move |ctx| {
            facts::apply_feeds(ctx, feeds)?;
            crate::receive::retry_waiting(ctx)
        })
        .await
    }

    /// Apply a space's burn feed from this endpoint's cursor and the broker-signed head that
    /// confirms it (§8.5). A gap or fork moves the space to `contradicted` (§7.7).
    pub async fn apply_burn_feed(
        &self,
        space: rtk_types::SpaceId,
        entries: Vec<facts::BurnFeedEntry>,
        head: Signed<rtk_retention::feed::BurnFeedHead>,
    ) -> Result<()> {
        let applied = self
            .run_changed(move |ctx| facts::apply_burn_feed(ctx, space, &entries, &head))
            .await;
        if let Err(SdkError::Retention(rtk_retention::Error::Contradicted(reason))) = &applied {
            note!(
                Error,
                Step::Message,
                "burn feed contradicted; the space stops",
                space,
                development_detail = reason.to_string()
            );
            self.run_changed(move |ctx| crate::space::contradict(ctx, space))
                .await?;
        }
        if !applied? {
            return Err(Outcome::BrokerRecordRegressed.into());
        }
        Ok(())
    }

    /// The D1 pairing gate: pairing codes are unavailable in this build (§22.3), with the
    /// exact typed refusal naming the missing review record; the capability is never offered.
    pub fn pair(&self) -> Result<()> {
        rtk_identity::pairing()?;
        Ok(())
    }
}

impl Inner {
    fn is_duplicate(&self, tx: &Tx<'_>) -> Result<bool> {
        Ok(self.duplicate.load(std::sync::atomic::Ordering::Acquire)
            || tx.get::<bool>(kind::SINGLETON, DUPLICATE)? == Some(true))
    }

    pub(crate) fn maintain_disclosure_details(&self) -> Result<()> {
        rtk_env::failpoint!("endpoint.maintain_disclosure_details")?;
        let mut rng = self.rng.lock().unwrap_or_else(PoisonError::into_inner);
        crate::ledger_retention::maintain(self, self.clock.now(), &mut **rng)
    }
    fn transaction<T>(
        &self,
        preview: Option<Preview>,
        apply: impl FnOnce(&mut Ctx<'_>) -> Result<T>,
    ) -> Result<T> {
        let mut rng = self.rng.lock().unwrap_or_else(PoisonError::into_inner);
        // Read only once it is this transaction's turn: what the one before it stored would
        // otherwise be dated after `now`, and fresh authority would count as stale.
        let now = self.clock.now();
        let durable_generation = std::cell::Cell::new(None);
        let startup_change = std::cell::Cell::new(None);
        let regression_change = std::cell::Cell::new(None);
        let result = self.db.transaction(preview, |tx| {
            rejoin::require_unsuspected(tx)?;
            if self.is_duplicate(tx)? {
                return Err(Outcome::DeviceDuplicate.into());
            }
            let mut ctx = Ctx {
                inner: self,
                preview,
                tx,
                now,
                clock: now,
                rng: &mut **rng,
                startup_change: std::cell::Cell::new(None),
                regression_change: &regression_change,
                delegate: None,
                custody: Arc::default(),
                unjudged: std::cell::Cell::new(false),
                consent_before: Default::default(),
                repairing: std::cell::Cell::default(),
                waiting: std::cell::Cell::default(),
                opening: None,
                disclosures: Default::default(),
                recovery_start: None,
            };
            if ctx.preview.is_some() {
                return apply(&mut ctx);
            }
            crate::attachment::expire(tx, now)?;
            // Bounded cleanup participates in ordinary endpoint activity, including reads
            // after an offline interval. No expired backup remains an idempotency response.
            crate::backup::purge_expired(&mut ctx)?;
            crate::effect::replay::expire(&ctx)?;
            let value = apply(&mut ctx);
            // Also catch up a generation committed by an earlier transaction whose reply was
            // lost. Reading it does not retry that transaction's mutation.
            if value.is_ok() {
                crate::consent::sequence_change(&mut ctx)?;
                crate::effect::replay::finish(&ctx)?;
                durable_generation.set(
                    tx.get::<LocalDevice>(kind::SINGLETON, LOCAL)?
                        .map(|v| v.generation),
                );
            }
            startup_change.set(ctx.startup_change.get());
            value
        });
        let result = rtk_env::log::transaction(result);
        let committed = result.is_ok()
            || matches!(
                &result,
                Err(SdkError::Store(
                    rtk_store::StoreError::CommittedCheckpointPending
                ))
            );
        if preview.is_none()
            && let Some(hold) = regression_change.get()
        {
            if committed {
                self.regressed
                    .store(hold, std::sync::atomic::Ordering::Release);
            } else if matches!(&result, Err(SdkError::Store(e)) if e.may_have_committed()) {
                self.regressed
                    .store(true, std::sync::atomic::Ordering::Release);
            }
        }
        drop(rng);
        if committed && let Some(generation) = durable_generation.get() {
            catch_up_counter(self.keystore.as_ref(), generation).map_err(|_| {
                // The database already committed; a keystore failure cannot undo the write.
                SdkError::Outcome(Outcome::OutcomeUnknown { reason: None })
            })?;
        }
        if committed && let Some(state) = startup_change.get() {
            *self.startup.lock().unwrap_or_else(PoisonError::into_inner) = state;
        } else if startup_change.get().is_some()
            && matches!(&result, Err(SdkError::Store(e)) if e.may_have_committed())
        {
            // A lost commit reply cannot authorize using a possibly restored ratchet. A new
            // authenticated startup comparison recovers the durable state.
            *self.startup.lock().unwrap_or_else(PoisonError::into_inner) =
                StartupState::Synchronizing;
        }
        result
    }
}

/// The key store's monotonic counter follows the database generation and never leads it, so a
/// counter ahead of the database is the sign of a restored database (§4.6). The database
/// commits first; a crash before the counter catches up leaves the counter behind, which is
/// not mistaken for a restore.
pub(crate) fn catch_up_counter(keystore: &dyn KeyStore, generation: u64) -> Result<()> {
    // Several handles can observe the same committed generation after an uncertain reply.
    // Serialize this short read/increment sequence so they cannot overshoot that generation.
    static COUNTERS: Mutex<()> = Mutex::new(());
    let _counter = COUNTERS.lock().unwrap_or_else(PoisonError::into_inner);
    while keystore.state_counter() < generation {
        keystore.advance_state_counter()?;
    }
    Ok(())
}

fn install_operations(registry: &mut OperationRegistry) -> Result<()> {
    registry.register(rtk_policy::OperationDescriptor::new(
        crate::GATEWAY_READ,
        "rtk-sdk.gateway-read/1",
        [rtk_policy::Right::new("read")?],
        rtk_types::OpClass::Inform,
        rtk_types::EffectClass::E1,
        rtk_types::E3Stance::AtMostOnce,
        false,
        false,
    )?)?;
    for (op, right) in [
        (crate::backup::BACKUP_OPERATION, "read"),
        (crate::reporting::REPORT_OPERATION, "report"),
    ] {
        let descriptor = rtk_policy::OperationDescriptor::new(
            op,
            format!("{op}/1"),
            [rtk_policy::Right::new(right)?],
            rtk_types::OpClass::Act,
            rtk_types::EffectClass::E2,
            rtk_types::E3Stance::AtMostOnce,
            false,
            false,
        )?;
        if let Some(old) = registry
            .descriptors()
            .find(|d| d.op_name == descriptor.op_name)
        {
            if old != &descriptor {
                return Err(Outcome::PolicyDenied.into());
            }
            continue;
        }
        registry.register(descriptor)?;
    }
    crate::links::register_operations(registry)
}
