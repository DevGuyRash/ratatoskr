//! The custodian service: keys, durable anchored state, the bootstrap V, adapters, cells and the
//! network, behind the ingest and use APIs.
//!
//! Concurrency (§15.1): every decision runs against the committed state under one commit lock
//! and commits before any external action, so the decrement of a partitioned slice is exact and
//! a sequenced budget serializes at the space's register, not here. Everything slow — policy
//! token and passport verification, envelope opening, adapter I/O, twin pairs — runs outside
//! that lock, so uses of different handles proceed in parallel. CPU-bound cryptography runs on
//! the injected `ComputePool`, never on the I/O executor.
use crate::adapter::registry::Registry;
use crate::cells::CellBackend;
use crate::commit::{Changes, Durable, Txn};
use crate::error::{Error, Result};
use crate::keys::CustodianKeys;
use crate::protocol::CustodianIdentity;
use crate::state::State;
use crate::store::{Store, StoreConfig};
use rtk_crypto::{ComputePool, KeyStore, Rng};
use rtk_env::Clock;
use rtk_env::log::{Step, note};
use rtk_secrets::custody::Custody;
use rtk_types::{Outcome, Timestamp};
use std::sync::{Arc, Mutex, MutexGuard};

/// What the custodian needs from its process (`rtkd custodian` assembles it).
pub struct CustodianConfig {
    /// For a deployment with several custodians, every member uses the same `store`
    /// and deployment key store. Its own `key_store` holds only its distinct identity
    /// and known counter. None creates an independent, single-custodian deployment.
    pub deployment_keys: Option<Arc<dyn KeyStore>>,
    /// Online V-set selected at first open; None is the explicitly labeled local bootstrap.
    pub verifier: Option<crate::verifier::VerifierConfig>,
    /// Where the anchored state lives.
    pub store: StoreConfig,
    /// The platform key store holding the custodian's wrapping key (the §4.4 key file in
    /// production).
    pub key_store: Arc<dyn KeyStore>,
    /// Time; decisions read it only through this.
    pub clock: Arc<dyn Clock>,
    /// The only outbound path (rtk-net): adapters, exchange, webhook delivery. `None` refuses
    /// every use that needs the network with `capability-absent`.
    pub network: Option<crate::net::NetworkConfig>,
    /// The bounded pool for CPU-bound cryptography.
    pub compute: Arc<ComputePool>,
    /// The platform classifier's verified construction facts and this build's digest
    /// (§17.5, §25 F2).
    pub conformance: crate::conformance::ConformanceInput,
    /// The veiled-use cell backend (T-CELL).
    pub cells: CellBackend,
    /// Randomness for keys, nonces, IDs and the twin request order.
    pub rng: Box<dyn Rng + Send>,
    /// The deployment's security bounds (§3.9). A custodian follows the lifetime of gate-minted
    /// credentials, the cadence of the authority monitor, the margin, `N_try` and `N_import`.
    pub bounds: rtk_types::SecurityBounds,
    /// Operator-installed origin and issuer scope classifications (§25 F2).
    pub designations: crate::Designations,
    /// The independent reviews the release threshold accepted for this build (§22.3, §22.4). A
    /// component without one is `unreviewed`: an adapter's uses are then admitted only as signed
    /// MRA-4 and never labeled opaque, and counts are called unproven.
    pub reviewed_adapters: crate::adapter::review::Reviews,
}

pub(crate) struct Inner {
    #[cfg(feature = "test-support")]
    pub trace: std::sync::OnceLock<Arc<dyn rtk_env::TraceSink>>,
    #[cfg(feature = "adapter-reference")]
    pub test_read: std::sync::OnceLock<crate::adapter::twin_review::Review>,
    #[cfg(feature = "adapter-platform")]
    pub platform_sessions: crate::adapter::platform::Sessions,
    #[cfg(feature = "adapter-platform")]
    pub platform_staged: crate::adapter::platform::staged::Staged,
    pub verifier: Option<crate::verifier::VerifierConfig>,
    pub keys: Arc<CustodianKeys>,
    key_store: Arc<dyn KeyStore>,
    /// The hardware that `key_store` counts with, if there is one.
    pub counter: Option<Arc<crate::counter::HardwareCounter>>,
    pub store: Store,
    pub durable: Arc<tokio::sync::Mutex<Durable>>,
    commits: Mutex<tokio::task::JoinSet<()>>,
    pub clock: Arc<dyn Clock>,
    pub network: Option<crate::net::NetworkConfig>,
    pub compute: Arc<ComputePool>,
    pub conformance: crate::conformance::ConformanceInput,
    /// Whether the class the conformance facts earn is withheld for now
    /// ([`Custodian::establish_conformance`]).
    conformance_withheld: std::sync::atomic::AtomicBool,
    /// It is installed apart from its endpoint ([`Custodian::stand_apart`]).
    pub(crate) apart: std::sync::atomic::AtomicBool,
    /// The device the service administrator admitted for its own decisions, where one is.
    #[cfg(any(feature = "adapter-cloud", feature = "adapter-aws"))]
    pub(crate) import_device: std::sync::RwLock<Option<crate::ingest::ImportDevice>>,
    /// Installed by the process owner before serving the daemon.
    pub feed_key: std::sync::OnceLock<rtk_crypto::VerifyingKey>,
    /// The endpoint itself named `feed_key` ([`Custodian::pin_own_feed`]).
    pub feed_is_own: std::sync::atomic::AtomicBool,
    pub partners: std::sync::OnceLock<crate::feed::Partners>,
    pub partner_refusal: Mutex<Option<Outcome>>,
    /// Whether it serves a bridge, and which one alone where its operator named it.
    pub(crate) bridge: std::sync::OnceLock<Option<crate::ServedBridge>>,
    /// Approved locally for wrapping remote custody backups.
    #[cfg(feature = "remote-custodian")]
    pub remote_backup: std::sync::OnceLock<rtk_crypto::X25519Public>,
    /// What root pinned to check named keys with ([`Custodian::pin_keys`]).
    pub pins: std::sync::RwLock<Option<crate::KeyPins>>,
    /// The spaces followed to another server, as the committed state has them.
    pub followed: std::sync::RwLock<crate::follow::Spaces>,
    pub server_keys: std::sync::RwLock<Vec<rtk_broker::ServerKeyRotation>>,
    #[cfg(feature = "test-support")]
    recipients_vouched: std::sync::atomic::AtomicBool,
    pub cells: CellBackend,
    /// The PINs their device refused. Held while a device is logged in to.
    #[cfg(all(feature = "adapter-pkcs11", target_os = "linux"))]
    pub refused_pins: tokio::sync::Mutex<
        std::collections::BTreeSet<(rtk_types::SecretHandleId, rtk_types::Generation)>,
    >,
    pub designations: crate::Designations,
    pub adapters: Registry,
    pub bounds: rtk_types::SecurityBounds,
    // Runtime-owned, bounded uses finish durable writes even when their caller disconnects.
    pub generations: crate::model::Generations,
    pub webhooks: crate::net::Waiting,
    pub use_tasks: Mutex<tokio::task::JoinSet<()>>,
    pub veiled: crate::cells::VeiledCore,
    pub cell_uses:
        Mutex<std::collections::BTreeMap<[u8; 32], std::sync::Weak<tokio::sync::Mutex<()>>>>,
    #[cfg(feature = "remote-custodian")]
    pub entries: crate::remote::Entries,
    pub in_flight: Mutex<std::collections::BTreeSet<[u8; 32]>>,
    /// The recipient key made to follow the one in force, until its device certifies it (§4.5).
    pub next_recipient:
        tokio::sync::Mutex<Option<(crate::keys::Recipient, crate::keys::WrappedSeeds)>>,
    rng: Mutex<Box<dyn Rng + Send>>,
}

/// A running custodian. Cheap to clone; every clone is the same custodian.
#[derive(Clone)]
pub struct Custodian {
    pub(crate) inner: Arc<Inner>,
}

impl Custodian {
    /// Open or create the custodian's state, verify it against the anchored head, and detect
    /// this custodian's own restoration (§4.6) before it serves anything: a database older than
    /// the key store's monotonic counter discards every partitioned slice this custodian holds
    /// and marks its leakage ledgers unverifiable. A charged release a crash left open is then
    /// settled: committed as `sealed` if it never committed (its reservation stays charged) and
    /// emitted from its stored bytes.
    pub async fn open(config: CustodianConfig) -> Result<Self> {
        Self::open_with(config, None, None).await
    }

    /// The same with a counter in hardware in the place of the key store's own (§25 A3).
    pub async fn open_counted(
        config: CustodianConfig,
        counter: crate::counter::HardwareCounter,
    ) -> Result<Self> {
        if config.deployment_keys.is_some() {
            return Err(Error::new(
                Outcome::CapabilityAbsent,
                "a hardware counter belongs to one custodian; a deployment counts with its verifiers",
            ));
        }
        Self::open_with(config, None, Some(Arc::new(counter))).await
    }

    /// Open a custodian that adopts a restored custody backup's identity (§7.9, §7.11
    /// "Backups") and holds its secrets again. Only a store without state can adopt one.
    pub async fn open_restored(
        config: CustodianConfig,
        restored: &crate::backup::RestoredCustody,
    ) -> Result<Self> {
        if config.deployment_keys.is_some() {
            return Err(Error::new(
                Outcome::CapabilityAbsent,
                "a deployment member is not restored from a custody backup",
            ));
        }
        let custodian = Self::open_with(config, Some(restored), None).await?;
        let held = custodian.restore_held(restored).await?;
        note!(
            Info,
            Step::Custodian,
            "custodian restored from a custody backup",
            held
        );
        Ok(custodian)
    }

    async fn open_with(
        config: CustodianConfig,
        restored: Option<&crate::backup::RestoredCustody>,
        counter: Option<Arc<crate::counter::HardwareCounter>>,
    ) -> Result<Self> {
        let CustodianConfig {
            deployment_keys,
            verifier,
            store,
            key_store,
            clock,
            network,
            compute,
            conformance,
            cells,
            mut rng,
            bounds,
            designations,
            reviewed_adapters,
        } = config;
        let bounds = bounds.for_these(rtk_types::CUSTODIAN_BOUNDS)?;
        crate::authority::check_cadence(bounds.orp_monitor_cadence())?;
        let store = Store::open(store).await?;
        let key_store = match &counter {
            Some(counter) => Arc::new(crate::counter::Counted {
                keys: key_store,
                counter: counter.clone(),
            }),
            None => key_store,
        };
        let counter_store = deployment_keys.clone().unwrap_or_else(|| key_store.clone());
        // A concurrent writer may advance the counter after our read snapshot starts.
        let known_counter = counter_store.state_counter();
        let loaded = store.load().await?;
        if restored.is_some() && (loaded.seeds.is_some() || loaded.head.is_some()) {
            return Err(Error::new(
                Outcome::PolicyDenied,
                "a custody backup is restored only into a custodian without state",
            ));
        }
        let keys = match &loaded.seeds {
            Some(wrapped) => {
                let wrapped = rtk_codec::from_slice(wrapped).map_err(Error::unreadable)?;
                let keys = CustodianKeys::unwrap(
                    &wrapped,
                    deployment_keys.as_deref().unwrap_or(key_store.as_ref()),
                    rng.as_mut(),
                )?;
                if deployment_keys.is_some() {
                    keys.member(key_store.as_ref(), rng.as_mut())?
                } else {
                    keys
                }
            }
            None if loaded.head.is_none() => {
                let (keys, wrapped) = match restored {
                    Some(restored) => (
                        CustodianKeys::unwrap(
                            restored.wrapped(),
                            key_store.as_ref(),
                            rng.as_mut(),
                        )?,
                        restored.wrapped().clone(),
                    ),
                    None => CustodianKeys::generate(
                        deployment_keys.as_deref().unwrap_or(key_store.as_ref()),
                        rng.as_mut(),
                    )?,
                };
                let keys = if deployment_keys.is_some() {
                    keys.member(key_store.as_ref(), rng.as_mut())?
                } else {
                    keys
                };
                let first = counter_store.state_counter() + 1;
                let (mut durable, head) =
                    Durable::genesis(&keys, first, verifier.as_ref().map(|v| v.set.clone()))?;
                durable
                    .init(&store, head, rtk_codec::to_vec(&wrapped)?)
                    .await?;
                advance_counter(counter_store.as_ref(), first)?;
                durable.state.hold_to(&bounds)?;
                let inner = Arc::new(Inner {
                    #[cfg(feature = "test-support")]
                    trace: Default::default(),
                    counter,
                    #[cfg(feature = "adapter-platform")]
                    platform_sessions: Default::default(),
                    #[cfg(feature = "adapter-platform")]
                    platform_staged: Default::default(),
                    #[cfg(feature = "adapter-reference")]
                    test_read: Default::default(),
                    #[cfg(all(feature = "adapter-pkcs11", target_os = "linux"))]
                    refused_pins: Default::default(),
                    verifier,
                    keys: Arc::new(keys),
                    key_store: counter_store,
                    store,
                    durable: Arc::new(tokio::sync::Mutex::new(durable)),
                    commits: Mutex::new(tokio::task::JoinSet::new()),
                    clock,
                    network,
                    compute,
                    conformance,
                    conformance_withheld: Default::default(),
                    apart: Default::default(),
                    #[cfg(any(feature = "adapter-cloud", feature = "adapter-aws"))]
                    import_device: Default::default(),
                    bridge: Default::default(),
                    #[cfg(feature = "remote-custodian")]
                    remote_backup: Default::default(),
                    pins: Default::default(),
                    followed: Default::default(),
                    server_keys: Default::default(),
                    feed_key: Default::default(),
                    feed_is_own: Default::default(),
                    partners: Default::default(),
                    partner_refusal: Default::default(),
                    #[cfg(feature = "test-support")]
                    recipients_vouched: Default::default(),
                    cells,
                    designations,
                    adapters: Registry::with_reviews(reviewed_adapters),
                    bounds,
                    generations: Default::default(),
                    webhooks: Default::default(),
                    use_tasks: Mutex::new(tokio::task::JoinSet::new()),
                    veiled: Default::default(),
                    cell_uses: Mutex::new(std::collections::BTreeMap::new()),
                    #[cfg(feature = "remote-custodian")]
                    entries: Default::default(),
                    in_flight: Mutex::new(std::collections::BTreeSet::new()),
                    next_recipient: Default::default(),
                    rng: Mutex::new(rng),
                });
                note!(Info, Step::Custodian, "custodian created with new keys");
                return Ok(Self { inner });
            }
            None => return Err(Error::malformed("custodian store has state but no keys")),
        };
        let head = loaded
            .head
            .ok_or_else(|| Error::malformed("custodian store has keys but no head"))?;
        let mut durable = Durable::load(
            &keys,
            head,
            loaded.records,
            loaded
                .verifier
                .ok_or_else(|| Error::malformed("missing V state"))?,
        )?;
        durable.state.hold_to(&bounds)?;
        let expected_set = match &verifier {
            Some(v) => v.set.id,
            None => crate::commit::verifier_set(&keys)?.id,
        };
        if durable.verifier.epoch().config != expected_set {
            return Err(Outcome::EpochStale.into());
        }
        let restored = durable.counter < known_counter;
        if restored && (keys.shared_deployment() || verifier.as_ref().is_some_and(|v| v.installed))
        {
            durable.halted = Some(Outcome::PolicyDenied);
        }
        // During handover only the command may resume. Settlement would
        // require another write against the retiring set.
        let halted = durable.halted.is_some() || durable.handover.is_some();
        let followed = std::sync::RwLock::new(durable.state.meta.followed.clone());
        let server_keys = std::sync::RwLock::new(durable.state.meta.server_keys.clone());
        let inner = Arc::new(Inner {
            #[cfg(feature = "test-support")]
            trace: Default::default(),
            counter,
            #[cfg(feature = "adapter-platform")]
            platform_sessions: Default::default(),
            #[cfg(feature = "adapter-platform")]
            platform_staged: Default::default(),
            #[cfg(feature = "adapter-reference")]
            test_read: Default::default(),
            #[cfg(all(feature = "adapter-pkcs11", target_os = "linux"))]
            refused_pins: Default::default(),
            verifier,
            keys: Arc::new(keys),
            key_store: counter_store,
            store,
            durable: Arc::new(tokio::sync::Mutex::new(durable)),
            commits: Mutex::new(tokio::task::JoinSet::new()),
            clock,
            network,
            compute,
            conformance,
            conformance_withheld: Default::default(),
            apart: Default::default(),
            #[cfg(any(feature = "adapter-cloud", feature = "adapter-aws"))]
            import_device: Default::default(),
            bridge: Default::default(),
            #[cfg(feature = "remote-custodian")]
            remote_backup: Default::default(),
            pins: Default::default(),
            followed,
            server_keys,
            feed_key: Default::default(),
            feed_is_own: Default::default(),
            partners: Default::default(),
            partner_refusal: Default::default(),
            #[cfg(feature = "test-support")]
            recipients_vouched: Default::default(),
            cells,
            designations,
            adapters: Registry::with_reviews(reviewed_adapters),
            bounds,
            generations: Default::default(),
            webhooks: Default::default(),
            use_tasks: Mutex::new(tokio::task::JoinSet::new()),
            veiled: Default::default(),
            cell_uses: Mutex::new(std::collections::BTreeMap::new()),
            #[cfg(feature = "remote-custodian")]
            entries: Default::default(),
            in_flight: Mutex::new(std::collections::BTreeSet::new()),
            next_recipient: Default::default(),
            rng: Mutex::new(rng),
        });
        let custodian = Self { inner };
        if !halted {
            let mut current = custodian.inner.durable.lock().await;
            custodian.refresh_deployment(&mut current).await?;
            custodian.keys().destroy_replaced(custodian.key_store())?;
        }
        if restored && !halted {
            // The database is older than the key store's counter: it was restored from an
            // earlier state. Every partitioned slice held here may already be spent: they are
            // discarded. Every passport, reservation preflight and sequenced winner held here may
            // already have been used: their cells end, and the count commands of a new epoch
            // match no winner proved before, so a new execution spends new allowance. An E3
            // effect admitted and not finished in the restored state may have been performed
            // since: with no authoritative evidence that it was not, it is `outcome-unknown`,
            // never resumed (§7.11, §10.3). Finished results still answer their retries, and an
            // E2 effect keeps its idempotency key's conditional retry. Every Tier L lineage's
            // comparisons end, under the durable mark this sets: what N_try spent, and whether a
            // comparison found the value, is unknown, and the bound holds for the lineage's
            // lifetime (§7.11 Tier L, bounds table). The fingerprint register is stale, rolled
            // back below its anchored head: under the same mark nothing is registered, received,
            // activated or minted against it again (§7.11, the fingerprint register), since this
            // build recovers no authoritative history. A later restore of any earlier state is
            // detected again. An ordinary restart changes none of this.
            note!(
                Warn,
                Step::Custodian,
                "custodian restored from an earlier state: discarding its slices"
            );
            let now = custodian.now();
            let keys = custodian.inner.keys.clone();
            custodian
                .transact(|txn, durable| {
                    for id in txn.handle_ids() {
                        if let Some(record) = txn.handle_mut(&id) {
                            let me = keys.named_in(&record.bundle.policy);
                            record.state.discard_restored_slices(me);
                        }
                    }
                    for id in durable.state.cells.keys() {
                        if let Some(cell) = txn.cell_mut(id) {
                            cell.destroyed = true;
                        }
                    }
                    for key in durable.state.preflights.keys() {
                        txn.remove_preflight(*key);
                    }
                    for key in durable.state.attempts.keys() {
                        if let Some(binding) = txn.attempt_mut(key)
                            && binding.class == rtk_proto::ExternalClass::E3
                            && binding.release.is_none()
                            && matches!(
                                binding.stage,
                                crate::state::AttemptStage::Journaled
                                    | crate::state::AttemptStage::Calling
                                    | crate::state::AttemptStage::RetryReady
                            )
                        {
                            binding.stage = crate::state::AttemptStage::OutcomeUnknown;
                        }
                    }
                    let meta = txn.meta_mut();
                    meta.restored_at = Some(now);
                    meta.count_epoch = known_counter;
                    Ok(())
                })
                .await?;
        }
        if !halted {
            // CI-4′: a release reserved before a crash is settled before anything else runs.
            custodian.settle_open_releases().await?;
            custodian.settle_open_uses().await?;
            custodian.settle_pending_twins().await?;
            custodian.discard_closed_issuance().await?;
        }
        Ok(custodian)
    }

    /// The endpoint found itself restored at `at` (§4.6 step 2). A snapshot of the whole machine
    /// brings this custodian's counter back with its store, so it sees nothing itself: every slice
    /// it holds is discarded on the endpoint's word. Told again of the same restoration, it keeps
    /// what it was given since.
    pub async fn endpoint_restored(&self, at: Timestamp) -> Result<()> {
        let told = |last: Option<Timestamp>| last.is_some_and(|last| last >= at);
        if self
            .read(|state, _| Ok(told(state.meta.endpoint_restored_at)))
            .await?
        {
            return Ok(());
        }
        let keys = self.keys();
        self.transact(|txn, _| {
            if told(txn.meta().endpoint_restored_at) {
                return Ok(());
            }
            for id in txn.handle_ids() {
                if let Some(record) = txn.handle_mut(&id) {
                    let me = keys.named_in(&record.bundle.policy);
                    record.state.discard_restored_slices(me);
                }
            }
            txn.meta_mut().endpoint_restored_at = Some(at);
            Ok(())
        })
        .await?;
        note!(
            Warn,
            Step::Custodian,
            "the endpoint was restored from an earlier state: discarded its slices",
            at
        );
        Ok(())
    }

    /// §7.11 (the fingerprint register): a register rolled back below its anchored head is
    /// detected, and the custodian halts rather than minting against it. Every registration,
    /// receipt, activation and mint first checks the durable restore mark; this build recovers
    /// no authoritative history, so once set they stay refused, with the outcome a halted
    /// custodian gives (`policy-denied`).
    pub(crate) fn register_current(state: &crate::state::State) -> Result<()> {
        if state.meta.restored_at.is_some() {
            return Err(Error::new(
                Outcome::PolicyDenied,
                "restored custodian: its fingerprint register is stale",
            ));
        }
        Ok(())
    }

    /// Remove abandoned sealed issuer results once the issuance book proves their
    /// closures terminal (§7.11). Keep the book and every charge. Returns the count removed.
    pub async fn discard_closed_issuance(&self) -> Result<usize> {
        let now = self.now();
        self.transact(|txn, durable| {
            let state = &durable.state.issuance;
            let mut removed = 0;
            for handle in state.quarantined.keys() {
                if state
                    .book
                    .closure_closed_for(issued_authority(handle)?, now)
                {
                    txn.issuance_mut().quarantined.remove(handle);
                    removed += 1;
                }
            }
            Ok(removed)
        })
        .await
    }

    /// The custodian's public identity.
    pub fn identity(&self) -> CustodianIdentity {
        CustodianIdentity {
            custodian_key: self.inner.keys.custodian_key(),
            statement_key: self.inner.keys.statement_key(),
            earlier: self.inner.keys.earlier_keys(),
        }
    }

    /// The custodian keys' public parts and backup policy.
    pub fn keys(&self) -> &CustodianKeys {
        &self.inner.keys
    }

    /// The custody class and basis this custodian can honestly report now (§25 F2).
    pub fn custody(&self) -> Custody {
        if self.conformance_withheld() || self.inner.conformance.toward_confined_only() {
            return Custody {
                class: rtk_types::CustodianClass::Sc3,
                basis: rtk_secrets::custody::ClassBasis::Declared,
            };
        }
        self.inner.conformance.facts.evaluate(self.now())
    }

    /// Whether this custodian takes a key on its endpoint's word: another custodian's, at the
    /// secret's creation or by a relay, or a confirming device's, by a reveal. One that stands apart
    /// from its endpoint does not, whose breach must not open a value (§7.11 zero-trust table). One
    /// that runs as its endpoint's own user (SC-3) keeps nothing from it anyway.
    ///
    /// Being apart decides, not the class in force, which others withhold and grant.
    pub(crate) fn takes_named_keys(&self) -> bool {
        #[cfg(feature = "test-support")]
        if self
            .inner
            .recipients_vouched
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return true;
        }
        (self.inner.conformance.facts.claimed == rtk_types::CustodianClass::Sc3
            || self.inner.conformance.toward_confined_only())
            && !self.stands_apart()
    }

    /// Refuse what rests on a key nobody showed evidence for: everything where [`crate::named`]
    /// checks none.
    pub(crate) fn releases_to_named_keys(&self) -> Result<()> {
        if self.takes_named_keys() {
            return Ok(());
        }
        Err(Error::new(
            Outcome::CapabilityAbsent,
            "a custodian apart from its endpoint cannot verify whose key it was named",
        ))
    }

    pub(crate) fn stands_apart(&self) -> bool {
        self.inner.apart.load(std::sync::atomic::Ordering::Acquire)
    }

    /// This custodian is installed to stand apart from its endpoint, whatever class it can state:
    /// an installation whose record does not cover its build states SC-3 and still guards what it
    /// took in before. There is no way back.
    pub fn stand_apart(&self) {
        self.inner
            .apart
            .store(true, std::sync::atomic::Ordering::Release);
    }

    /// The device the service administrator admitted ([`Custodian::activate_delivery`]), for the
    /// decisions this custodian checks inside a use. Only the installed service may supply it.
    #[cfg(any(feature = "adapter-cloud", feature = "adapter-aws"))]
    pub fn admit_import_device(&self, device: Option<crate::ingest::ImportDevice>) {
        *self
            .inner
            .import_device
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = device;
    }

    /// The admitted device, where it is one of `principal`.
    #[cfg(any(feature = "adapter-cloud", feature = "adapter-aws"))]
    pub(crate) fn admitted_device(
        &self,
        principal: rtk_types::PrincipalId,
    ) -> Option<crate::ingest::ImportDevice> {
        self.inner
            .import_device
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .filter(|pin| pin.principal == principal)
    }

    /// Take the keys this custodian's endpoint names for theirs, as a test's fixtures stand for
    /// recipients somebody verified.
    #[cfg(feature = "test-support")]
    pub fn vouch_for_recipients(&self) {
        self.inner
            .recipients_vouched
            .store(true, std::sync::atomic::Ordering::Release);
    }

    /// Whether this custodian must establish its construction and has not
    /// ([`Self::establish_conformance`]). A confined cell then lifts nothing either: what the
    /// cell is confined from is not known to be separate from it.
    pub(crate) fn conformance_withheld(&self) -> bool {
        self.inner
            .conformance_withheld
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Hold back, or grant again, the class this custodian's conformance facts earn. A
    /// system install's custodian states the class its verified construction earns, and reports
    /// SC-3 until that statement's digest is in the custodian key's KT entry and whenever its
    /// construction no longer verifies (§25 F2, §17.5). It can never raise the class.
    pub fn establish_conformance(&self, established: bool) {
        self.inner
            .conformance_withheld
            .store(!established, std::sync::atomic::Ordering::Release);
    }

    /// Capability observations come from the whole admitted operation set, so selecting
    /// another clause cannot hide a key's minting/decryption floor.
    pub(crate) fn observed_capabilities(
        &self,
        policy: &rtk_secrets::policy::UsePolicy,
    ) -> rtk_secrets::custody::CapabilityEvidence {
        let mut evidence = crate::adapter::observed_capabilities(policy);
        self.inner
            .designations
            .classify(&policy.uses, &mut evidence);
        evidence
    }

    /// Reclassify the issuer's observations for this exact generation after a policy change.
    pub(crate) fn held_capabilities(
        &self,
        state: &State,
        record: &crate::state::HandleRecord,
    ) -> rtk_secrets::custody::CapabilityEvidence {
        let mut evidence = self.observed_capabilities(&record.bundle.policy);
        evidence.issuer_scope_mints |= self
            .inner
            .designations
            .held_scope_mints(state, record.version);
        evidence
    }

    /// Every adapter in this build and every §25 E1 queue entry, with its evidence status and
    /// the label its uses carry.
    pub fn adapters(&self) -> Vec<crate::adapter::AdapterEvidence> {
        self.inner.adapters.evidence()
    }

    /// Whether veiled uses can run here: T-CELL, as this host constructs it (§7.11).
    pub fn t_cell(&self) -> crate::TCellStatus {
        self.inner.cells.status()
    }

    /// The CPUs this custodian's L cells run on, every hardware thread of their physical core:
    /// the launcher keeps E cells off them (§7.11 T-CELL: "L cells run on cores not shared with
    /// E cells").
    pub fn cell_cores(&self) -> Vec<usize> {
        self.inner.cells.cores()
    }

    /// This custodian's signed conformance statement for its build (§25 F2).
    pub fn statement(&self) -> Result<rtk_proto::Signed<crate::conformance::ConformanceStatement>> {
        self.conformance_statement(&self.inner.conformance)
    }

    /// Whether this custodian stopped committing (fenced off, or its records do not match its
    /// anchored head), with the typed outcome every operation then returns.
    pub async fn halted(&self) -> Option<Outcome> {
        self.inner.durable.lock().await.halted.clone()
    }

    /// The supervisor must reach the same lock as a caller. While somebody
    /// holds that lock, a growing snapshot or a vote under way also proves
    /// forward progress. A store that hangs shows neither.
    pub async fn wait_responsive(&self) {
        let scanning = async {
            #[cfg(feature = "postgres")]
            if let crate::store::Store::Postgres(_, progress) = &self.inner.store {
                return progress.notified().await;
            }
            std::future::pending().await
        };
        let voting = async {
            match &self.inner.verifier {
                Some(config) => config.client.voting().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = scanning => {},
            () = voting => {},
            _ = self.inner.durable.lock() => {},
        }
    }

    /// Take over the anchored head from a previous holder: compare-and-set its fencing token to
    /// the next value. After this, every commit the previous holder attempts is `fenced`.
    pub async fn take_over(&self) -> Result<u64> {
        let mut durable = self.inner.durable.lock().await;
        if self.installed() {
            self.refresh_deployment(&mut durable).await?;
        }
        // Re-read the head and records another holder may have written.
        let loaded = self.inner.store.load().await?;
        let head = loaded
            .head
            .ok_or_else(|| Error::malformed("custodian store has no head"))?;
        let known = durable.anchor.head();
        if head.counter < durable.counter
            || head.counter < self.inner.key_store.state_counter()
            || head.anchored.sequence < known.sequence
            || head.anchored.fencing < known.fencing
            || head.anchored.epoch < known.epoch
            || (head.anchored.sequence == known.sequence && head.anchored != *known)
        {
            durable.halted = Some(Outcome::PolicyDenied);
            return Err(Error::new(
                Outcome::PolicyDenied,
                "rollback or fork below known anchor",
            ));
        }
        let mut fresh = Durable::load(
            &self.inner.keys,
            head,
            loaded.records,
            loaded
                .verifier
                .ok_or_else(|| Error::malformed("missing V state"))?,
        )?;
        if let Some(outcome) = fresh.halted.clone() {
            return Err(Error::new(
                outcome,
                "records do not match the anchored head",
            ));
        }
        fresh.state.hold_to(&self.inner.bounds)?;
        let counter = self.next_counter(&durable).max(fresh.counter + 1);
        let prepared = {
            let mut rng = self.rng();
            fresh.prepare_takeover(&self.inner.keys, counter, rng.as_mut())?
        };
        fresh
            .write(&self.inner.store, prepared.authorize(self).await?)
            .await?;
        self.advance_key_store(counter);
        let fencing = fresh.anchor.head().fencing;
        *durable = fresh;
        Ok(fencing)
    }

    pub(crate) fn now(&self) -> Timestamp {
        self.inner.clock.now()
    }

    pub(crate) fn uptime(&self) -> rtk_types::Uptime {
        self.inner.clock.uptime()
    }

    pub(crate) fn key_store(&self) -> &dyn KeyStore {
        self.inner.key_store.as_ref()
    }

    pub(crate) fn rng(&self) -> MutexGuard<'_, Box<dyn Rng + Send>> {
        self.inner
            .rng
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn random<const N: usize>(&self) -> [u8; N] {
        let mut out = [0u8; N];
        self.rng().fill_bytes(&mut out);
        out
    }

    /// Once the write starts, the lock belongs to the task that will also
    /// publish its result. A disconnected client only drops the receiver.
    /// The lock admits one commit at a time. False asks for a fresh decision.
    async fn commit_changes(
        &self,
        mut durable: tokio::sync::OwnedMutexGuard<Durable>,
        changes: Changes,
    ) -> Result<bool> {
        if changes.is_empty() {
            return Ok(true);
        }
        let (send, receive) = tokio::sync::oneshot::channel();
        {
            let mut commits = self
                .inner
                .commits
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while commits.try_join_next().is_some() {}
            let owner = self.clone();
            commits.spawn(async move {
                let result = match owner.commit_with(&mut durable, changes, None).await {
                    Err(error) if owner.retry_head(&mut durable, &error) => Ok(false),
                    committed => committed.map(|()| true),
                };
                let _ = send.send(result);
            });
        }
        receive
            .await
            .map_err(|_| Error::unknown("custodian commit task"))?
    }

    /// [`Self::commit_changes`], replacing the wrapped key seeds in the same store transaction
    /// when `seeds` holds new ones.
    pub(crate) async fn commit_with(
        &self,
        durable: &mut Durable,
        changes: Changes,
        seeds: Option<Vec<u8>>,
    ) -> Result<()> {
        let counter = self.next_counter(durable);
        let prepared = {
            let mut rng = self.rng();
            durable.prepare_commit(&self.inner.keys, changes, seeds, counter, rng.as_mut())?
        };
        let Some(prepared) = prepared else {
            return Ok(());
        };
        let result = match prepared.authorize(self).await {
            Ok(prepared) => durable.write(&self.inner.store, prepared).await,
            Err(error) => Err(error),
        };
        if let Err(error) = result {
            if matches!(error.outcome, Outcome::OutcomeUnknown { .. }) {
                durable.uncertain = true;
            }
            if error.reason == crate::store::HEAD_MOVED && !self.inner.keys.shared_deployment() {
                note!(
                    Error,
                    Step::Custodian,
                    "the anchored head moved under this custodian: halting",
                    outcome = Outcome::Fenced
                );
                durable.halted = Some(Outcome::Fenced);
                return Err(Outcome::Fenced.into());
            }
            return Err(error);
        }
        self.advance_key_store(counter);
        Ok(())
    }

    pub(crate) fn next_counter(&self, durable: &Durable) -> u64 {
        durable.counter.max(self.inner.key_store.state_counter()) + 1
    }

    /// Advance the key store's counter to a value a committed head records. A failure here
    /// leaves the key store behind the database, which is never mistaken for a restoration.
    pub(crate) fn advance_key_store(&self, counter: u64) {
        if let Err(e) = advance_counter(self.inner.key_store.as_ref(), counter) {
            note!(
                Error,
                Step::Custodian,
                "custodian key store counter not advanced; it stays behind the database",
                counter,
                outcome = rtk_types::HasOutcome::outcome(&e)
            );
        }
    }

    /// Run `decide` against the committed state under the commit lock and commit what it
    /// staged, whether it succeeded or refused: a refusal still persists what must survive it
    /// (passport tombstones, use-ledger records of refused attempts).
    pub(crate) async fn transact<T>(
        &self,
        mut decide: impl FnMut(&mut Txn<'_>, &Durable) -> Result<T>,
    ) -> Result<T> {
        for _ in 0..64 {
            let mut durable = self.inner.durable.clone().lock_owned().await;
            self.refresh_deployment(&mut durable).await?;
            let (result, changes) = {
                let mut txn = Txn::new(&durable.state);
                let result = decide(&mut txn, &durable);
                (result, txn.finish())
            };
            if self.commit_changes(durable, changes).await? {
                return result;
            }
        }
        Err(Error::new(
            Outcome::Overloaded,
            "deployment write contention",
        ))
    }

    /// Recompute V commands and decisions under the winning head after a CAS race.
    pub(crate) async fn transact_v<T>(
        &self,
        mut commands: impl FnMut(
            &State,
            &rtk_secrets::epoch::VerifierState,
        ) -> Result<Vec<([u8; 32], Option<rtk_secrets::ReleaseId>)>>,
        mut decide: impl FnMut(
            &mut Txn<'_>,
            &Durable,
            &mut std::collections::VecDeque<(
                rtk_secrets::epoch::Authorization,
                rtk_secrets::epoch::QuorumEvidence,
            )>,
        ) -> Result<T>,
    ) -> Result<T> {
        // Keep the epoch vote and staged transaction off the caller's stack.
        Box::pin(async move {
            for _ in 0..64 {
                let mut durable = self.inner.durable.clone().lock_owned().await;
                self.refresh_deployment(&mut durable).await?;
                let mut verifier = durable.verifier.clone();
                // §7.11 E-INV. The clock proposes an hourly boundary. Only V can
                // advance the deployment epoch. Stage it with the protected write,
                // so neither a restart nor a losing CAS grants a second allowance.
                let hour =
                    self.now().as_millis() / rtk_types::DurationMs::from_hours(1).as_millis();
                if hour > verifier.epoch().counter {
                    let command = verifier.epoch_command(hour)?;
                    if let Some(config) = self.inner.verifier.as_ref().filter(|v| v.installed) {
                        // This ballot only approves the step. No V changes epoch until
                        // the signed step accompanies a durably prepared anchor.
                        let request = crate::verifier::AuthorizeRequest {
                            custodian: self.keys().custodian_key(),
                            id: rtk_secrets::AuthorizationId(self.random()),
                            epoch: verifier.epoch(),
                            command,
                            release: None,
                            anchor: None,
                            advance_to: Some(hour),
                        };
                        let keys = self.inner.keys.clone();
                        let step = self
                            .compute(move || rtk_proto::Signed::sign(request, keys.device()))
                            .await??;
                        let (authorization, proof) = config
                            .client
                            .collect(
                                step.clone(),
                                &mut verifier,
                                Some(&mut Vec::new()),
                                durable.step.as_ref(),
                                false,
                            )
                            .await?;
                        verifier.redeem(&authorization, command, Some(&proof))?;
                        verifier.advance_epoch(hour, Some(&proof))?;
                        let mut txn = Txn::new(&durable.state);
                        txn.verifier = Some(verifier);
                        txn.step = Some(step);
                        let changes = txn.finish();
                        self.commit_changes(durable, changes).await?;
                        continue;
                    }
                    let (authorization, proof) = self
                        .authorize_v(&mut verifier, command, None, None, None)
                        .await?;
                    verifier.redeem(&authorization, command, Some(&proof))?;
                    verifier.advance_epoch(hour, Some(&proof))?;
                }
                let commands = commands(&durable.state, &verifier)?;
                let mut grants = std::collections::VecDeque::new();
                for (command, release) in commands {
                    grants.push_back(
                        self.authorize_v(
                            &mut verifier,
                            command,
                            release,
                            None,
                            durable.step.as_ref(),
                        )
                        .await?,
                    );
                }
                let (result, changes) = {
                    let mut txn = Txn::new(&durable.state);
                    txn.verifier = Some(verifier);
                    let result = decide(&mut txn, &durable, &mut grants);
                    (result, txn.finish())
                };
                if self.commit_changes(durable, changes).await? {
                    return result;
                }
            }
            Err(Error::new(
                Outcome::Overloaded,
                "deployment write contention",
            ))
        })
        .await
    }

    fn retry_head(&self, durable: &mut Durable, error: &Error) -> bool {
        if error.reason == crate::store::HEAD_MOVED && self.inner.keys.shared_deployment() {
            // Nothing was published. Refresh verifies the fence and rollback anchor
            // before any retry; an actual takeover remains permanently fenced.
            durable.halted = None;
            true
        } else {
            false
        }
    }

    /// Read the committed state.
    pub(crate) async fn read<T>(&self, f: impl FnOnce(&State, &Durable) -> Result<T>) -> Result<T> {
        let mut durable = self.inner.durable.lock().await;
        self.refresh_deployment(&mut durable).await?;
        f(&durable.state, &durable)
    }

    /// All members read the single anchored deployment register before deciding.
    /// A losing CAS published nothing and can be retried from the new head; a
    /// takeover or rollback still fences/halts the member permanently.
    pub(crate) async fn refresh_deployment(&self, durable: &mut Durable) -> Result<()> {
        if let Some(outcome) = &durable.halted {
            return Err(Error::new(outcome.clone(), "custodian halted"));
        }
        if !durable.uncertain && !self.inner.keys.shared_deployment() && !self.installed() {
            return Ok(());
        }
        // The pending write, full snapshot and quorum futures would otherwise
        // occupy space in every nested read, including local-only operations.
        // The installed caller waits ten seconds. Bound the whole refresh, including
        // repeated reads and the vote to finish another member's prepared write.
        let limit = std::time::Duration::from_secs(8);
        let refresh = Box::pin(self.refresh_snapshot(durable));
        match tokio::time::timeout(limit, refresh).await {
            Ok(result) => result?,
            Err(_) => {
                // Dropping the wait cannot recall a COMMIT. Serialize the next read
                // with it before trusting anything in memory. This call never began.
                durable.uncertain = true;
                rtk_env::log::note!(
                    Refused,
                    rtk_env::log::Step::Custodian,
                    "deployment snapshot refresh exceeded its total wait, retry after reading the committed head",
                    limit = limit,
                    outcome = Outcome::Overloaded
                );
                return Err(Error::new(Outcome::Overloaded, "deployment snapshot wait"));
            }
        }
        if durable.handover.is_some() {
            return Err(Outcome::EpochStale.into());
        }
        Ok(())
    }

    async fn refresh_snapshot(&self, durable: &mut Durable) -> Result<()> {
        for _ in 0..64 {
            let counter = self.inner.key_store.state_counter();
            let head = self.inner.store.head(durable.uncertain).await?;
            let Some(head) = head else {
                durable.halted = Some(Outcome::Malformed);
                return Err(Error::malformed("deployment head missing"));
            };
            if !durable.uncertain && head.counter >= counter && head == durable.head_record() {
                return Ok(());
            }
            // Never authorize an intent against unchecked records, even if
            // its predecessor is the head already in memory.
            let loaded = self.inner.store.load().await?;
            let head = loaded
                .head
                .clone()
                .ok_or_else(|| Error::malformed("deployment head missing"))?;
            if let Err(error) = self.replace_snapshot(durable, counter, head.clone(), loaded) {
                // A key store that does not answer says nothing of the snapshot, which the next
                // call reads again.
                if error.reason != crate::error::KEY_STORE {
                    durable.halted = Some(error.outcome.clone());
                }
                return Err(error);
            }
            if head.pending.is_none() {
                return Ok(());
            }
            match self.finish_pending(durable, head).await {
                Ok(()) => {}
                Err(error) if matches!(error.outcome, Outcome::OutcomeUnknown { .. }) => {
                    // A peer may have completed it. A new snapshot is authoritative.
                    durable.uncertain = true;
                    if self
                        .inner
                        .store
                        .head(true)
                        .await?
                        .is_none_or(|h| h.anchored == *durable.anchor.head())
                    {
                        return Err(Error::unknown("prepared commit awaiting confirmation"));
                    }
                }
                Err(error) if error.outcome == Outcome::SecretBudgetUnreachable => {
                    return Err(Error::unknown(crate::commit::AWAITING_VERIFIERS));
                }
                Err(error) => return Err(error),
            }
        }
        Err(Error::new(
            Outcome::Overloaded,
            "deployment write contention",
        ))
    }

    fn replace_snapshot(
        &self,
        durable: &mut Durable,
        counter: u64,
        head: crate::store::HeadRecord,
        loaded: crate::store::Loaded,
    ) -> Result<()> {
        let known = durable.anchor.head();
        if head.anchored.fencing != known.fencing {
            return Err(Outcome::Fenced.into());
        }
        if head.counter < durable.counter
            || head.counter < counter
            || head.anchored.sequence < known.sequence
            || head.anchored.epoch < known.epoch
            || (head.anchored.sequence == known.sequence && head.anchored != *known)
        {
            return Err(Error::policy("deployment register rollback"));
        }
        let mut fresh = Durable::load(
            self.keys(),
            head,
            loaded.records,
            loaded
                .verifier
                .ok_or_else(|| Error::malformed("deployment V missing"))?,
        )?;
        if let Some(outcome) = fresh.halted.clone() {
            return Err(outcome.into());
        }
        fresh.state.hold_to(&self.inner.bounds)?;
        if fresh.verifier.epoch() != fresh.anchor.head().epoch
            || fresh.verifier.epoch().config != durable.verifier.epoch().config
        {
            return Err(Outcome::EpochStale.into());
        }
        if fresh.state.meta.custodian != self.keys().custodian_key() {
            let bytes = loaded
                .seeds
                .ok_or_else(|| Error::malformed("missing rotated seeds"))?;
            let wrapped = rtk_codec::from_slice(&bytes).map_err(Error::unreadable)?;
            let keys = CustodianKeys::unwrap(&wrapped, self.key_store(), self.rng().as_mut())?;
            if keys.custodian_key() != fresh.state.meta.custodian
                || keys.statement_key() != self.keys().statement_key()
            {
                return Err(Error::policy("rotated keys disagree with anchored state"));
            }
            keys.destroy_replaced(self.key_store())?;
            self.keys().recover_recipient(&keys);
        }
        self.advance_key_store(fresh.counter);
        *durable = fresh;
        Ok(())
    }

    /// Run CPU-bound cryptography on the compute pool.
    pub(crate) async fn compute<T: Send + 'static>(
        &self,
        job: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T> {
        Ok(self.inner.compute.submit(job)?.await?)
    }
}

/// Bring the key store's monotonic counter up to `target`.
fn advance_counter(store: &dyn KeyStore, target: u64) -> Result<()> {
    while store.state_counter() < target {
        store.advance_state_counter()?;
    }
    Ok(())
}

/// The authority named by a sealed child in the issuance book (§7.11).
pub(crate) fn issued_authority(
    handle: &rtk_types::SecretHandleId,
) -> Result<rtk_secrets::AuthorityHandleId> {
    Ok(rtk_secrets::AuthorityHandleId(rtk_proto::tagged_digest(
        "ratatoskr.secret.issued-authority",
        handle,
    )?))
}
