use super::network;
use rtk_delivery::{EffectChecks, EgressAuthorization, JournalResult};
use rtk_proto::{AuthorityEvent, BrokerId, DedupKey, EvidenceEvent, Scope};
use rtk_store::*;
use rtk_types::*;
use rtk_webhooks::{dispatcher::*, event::*, registration::*, workers::*, *};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

pub fn space() -> SpaceId {
    SpaceId::from_bytes([1; 16])
}
pub fn device() -> DeviceId {
    DeviceId::from_bytes([2; 16])
}
pub fn principal() -> PrincipalId {
    PrincipalId::from_bytes([3; 16])
}
pub use super::compute;
pub fn executor() -> Executor {
    Executor {
        device: device(),
        signer: Arc::new(rtk_crypto::SigningKey::generate(
            &mut rtk_crypto::SeededRng::from_u64(11),
            rtk_crypto::KeyClass::Device,
        )),
        effect_key: Arc::new(rtk_crypto::EffectKey::from_bytes([5; 32])),
    }
}
pub fn worker_limits() -> WorkerLimits {
    WorkerLimits {
        total: 4,
        per_sink: 2,
        per_registrant: 4,
        max_sinks: 10,
        requests_per_minute: 100,
        breaker_failures: 2,
        breaker_cooldown: DurationMs::from_secs(30),
    }
}
pub fn config(url: &str, kind: registration::Kind, number: u8) -> Config {
    Config {
        id: RegistrationId::from_bytes([number; 16]),
        kind,
        registrant: principal(),
        device: device(),
        space: space(),
        operator: None,
        infrastructure: None,
        space_handle: "opaque".into(),
        sink_url: url.into(),
        sink_generation: Generation(1),
        capability: rtk_proto::CapabilityRef(vec![1]),
        scope: EffectScope::Notify,
        stance: Stance::AtMostOnce,
        selector: "all".into(),
        expires: super::now().saturating_add(DurationMs::from_days(60)),
        signing_mode: SigningMode::Ed25519,
    }
}
pub fn checks() -> RegistrationChecks {
    RegistrationChecks {
        right: Ok(()),
        space_allows: Ok(()),
        standing_approval: Ok(()),
        scope_right_and_approval: Ok(()),
        own_device: true,
    }
}
pub fn event(reg: &Registration, n: u8) -> FrozenEvent {
    let message = MessageRef {
        space: space(),
        seq: Seq(n as u64),
        header_digest: HeaderDigest::from_bytes([n; 32]),
    };
    if reg.config().kind == registration::Kind::Ping {
        FrozenEvent::ping(
            EventId::new(format!("ping_{n}")).unwrap(),
            "https://broker.example/",
            super::now(),
            cloudevents::PingData {
                subscription: "sub".into(),
                space: "opaque".into(),
                cursor: Some(n as u64),
                kind: None,
                wake_granted: None,
            },
            false,
        )
        .unwrap()
    } else {
        FrozenEvent::egress(
            Egress {
                id: EventId::egress(reg.config().id, message, reg.config().sink_generation)
                    .unwrap(),
                source: "https://endpoint.example/",
                created: super::now(),
                message,
                ledger: rtk_proto::LedgerId([n; 16]),
                provenance: "member",
                kind: &rtk_types::Kind::Text,
                content: Content::Text("message text"),
                attachment_handles: &[],
                burn: &BurnClass::none(),
                burn_by: None,
            },
            None,
        )
        .unwrap()
    }
}
pub struct Fixture {
    pub ca: rtk_testkit::TestCa,
    pub origin: network::Origin,
    pub clock: Arc<rtk_env::ManualClock>,
    pub dispatcher: Dispatcher,
    pub executor: Executor,
    pub host: TestHost,
    pub trace: Arc<rtk_env::MemorySink>,
}
impl Fixture {
    pub async fn new() -> Self {
        Self::at(space(), device()).await
    }
    pub async fn at(target: SpaceId, recipient: DeviceId) -> Self {
        let ca = rtk_testkit::TestCa::new();
        let clock = Arc::new(rtk_env::ManualClock::new(super::now()));
        let origin = network::Origin::start(&ca, clock.clone()).await;
        let net = network::network(&ca, &[&origin.url], clock.clone());
        let pool = compute();
        let host = TestHost::at(pool.clone(), target, recipient).await;
        let trace = Arc::new(rtk_env::MemorySink::new());
        Self {
            ca,
            origin,
            clock: clock.clone(),
            dispatcher: Dispatcher {
                network: net,
                workers: Workers::new(worker_limits()).unwrap(),
                clock,
                compute: pool,
                trace: trace.clone(),
            },
            executor: Executor {
                device: recipient,
                ..executor()
            },
            host,
            trace,
        }
    }
    pub async fn registration(&self, kind: registration::Kind, number: u8) -> Registration {
        self.with_config(config(&self.origin.url, kind, number))
            .await
    }
    pub async fn with_config(&self, config: Config) -> Registration {
        let mut reg =
            Registration::propose(config, checks(), &self.dispatcher.network, self.clock.now())
                .await
                .unwrap();
        reg.publish(&self.host, self.clock.now()).await.unwrap();
        self.challenge(&mut reg).await;
        reg
    }
    pub async fn challenge(&self, reg: &mut Registration) {
        let class = if reg.config().kind == registration::Kind::Egress {
            rtk_crypto::KeyClass::Device
        } else {
            rtk_crypto::KeyClass::Broker
        };
        let key = rtk_crypto::SigningKey::generate(&mut rtk_crypto::SeededRng::from_u64(3), class);
        self.origin.install(
            reg.challenge(
                &key,
                None,
                &mut rtk_crypto::SeededRng::from_u64(4),
                self.clock.now(),
            )
            .unwrap(),
        );
        reg.verify_challenge(
            &self.dispatcher.network,
            &self.dispatcher.workers,
            self.clock.as_ref(),
        )
        .await
        .unwrap();
    }
    pub async fn job(
        &self,
        reg: &Registration,
        n: u8,
        keys: &mut rotation::SigningKeys,
    ) -> DeliveryJob {
        let event = event(reg, n);
        let generation = keys.queue(event.id().clone()).unwrap();
        let job = DeliveryJob::new(
            reg,
            event,
            RequestId::from_bytes([n; 16]),
            generation,
            self.clock.now(),
        )
        .unwrap();
        self.host.admit(&job, &self.executor).await;
        job
    }
}
use rtk_env::Clock;

/// Test assembler uses two real SQLite journals and the production commit/apply protocol.
/// SQLite is a local durability fixture; it is never relabeled as a production independent C3 store.
pub struct TestHost {
    space: SpaceId,
    device: DeviceId,
    pub primary: SqlitePrimaryStore,
    pub outbox: SqlitePrimaryStore,
    pub declarations: Mutex<Vec<rtk_proto::ControlPayload>>,
    pub receipts: Mutex<Vec<rtk_proto::ReceiptKind>>,
    pub controls: Mutex<Vec<rtk_proto::ControlPayload>>,
    seal_key: age::x25519::Identity,
    pub evidence: SqliteJournalStore,
    pub authority: SqliteJournalStore,
    pub lease: SequencerLease,
    pub compute: Arc<rtk_crypto::ComputePool>,
    pub unavailable: AtomicBool,
    pub burn: Mutex<Option<Outcome>>,
    pub consent: Mutex<Option<Outcome>>,
    pub deny_after_journal: AtomicBool,
    pub details_unavailable: AtomicBool,
    pub details_calls: AtomicUsize,
    pub fail_saves_after_outcome: AtomicBool,
    pub reports_unavailable: AtomicBool,
    pub current_unavailable: AtomicBool,
    pub fail_current_after_details: AtomicBool,
    pub burn_on_current: AtomicUsize,
    pub current_calls: AtomicUsize,
    pub expired_deadline: AtomicBool,
    pub lease_expires: Mutex<Timestamp>,
    pub evidence_gap: AtomicBool,
    pub selector_matches: AtomicBool,
    _dir: tempfile::TempDir,
}
impl TestHost {
    pub async fn new(compute: Arc<rtk_crypto::ComputePool>) -> Self {
        Self::at(compute, space(), device()).await
    }
    async fn at(compute: Arc<rtk_crypto::ComputePool>, space: SpaceId, device: DeviceId) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let primary = SqlitePrimaryStore::open(dir.path().join("primary.db")).unwrap();
        let outbox = SqlitePrimaryStore::open(dir.path().join("endpoint.db")).unwrap();
        let evidence = SqliteJournalStore::open(dir.path().join("evidence.db")).unwrap();
        let authority = SqliteJournalStore::open(dir.path().join("authority.db")).unwrap();
        let lease = SequencerLease::new(Generation(1), BrokerId([1; 32]));
        primary.ensure_space(space).await.unwrap();
        outbox.ensure_space(space).await.unwrap();
        outbox
            .advance_generation(space, lease.generation, lease.holder)
            .await
            .unwrap();
        primary
            .advance_generation(space, lease.generation, lease.holder)
            .await
            .unwrap();
        evidence
            .advance_generation(Scope::Space(space), lease.generation, lease.holder)
            .await
            .unwrap();
        authority
            .advance_generation(Scope::Space(space), lease.generation, lease.holder)
            .await
            .unwrap();
        Self {
            space,
            device,
            primary,
            outbox,
            declarations: Mutex::new(Vec::new()),
            receipts: Mutex::new(Vec::new()),
            controls: Mutex::new(Vec::new()),
            seal_key: rtk_crypto::classic_age_identity(),
            evidence,
            authority,
            lease,
            compute,
            unavailable: AtomicBool::new(false),
            burn: Mutex::new(None),
            consent: Mutex::new(None),
            deny_after_journal: AtomicBool::new(false),
            details_unavailable: AtomicBool::new(false),
            details_calls: AtomicUsize::new(0),
            fail_saves_after_outcome: AtomicBool::new(false),
            reports_unavailable: AtomicBool::new(false),
            current_unavailable: AtomicBool::new(false),
            fail_current_after_details: AtomicBool::new(false),
            burn_on_current: AtomicUsize::new(0),
            current_calls: AtomicUsize::new(0),
            expired_deadline: AtomicBool::new(false),
            lease_expires: Mutex::new(Timestamp::from_millis(u64::MAX)),
            evidence_gap: AtomicBool::new(false),
            selector_matches: AtomicBool::new(true),
            _dir: dir,
        }
    }
    pub async fn admit(&self, job: &DeliveryJob, executor: &Executor) {
        let mut tx = self
            .primary
            .begin_apply(
                JournalKind::Evidence,
                Scope::Space(self.space),
                Some(self.lease),
            )
            .await
            .unwrap();
        tx.put_claim(SeqClaim {
            request: job.request(),
            generation: Generation(1),
            executor: self.device,
            executor_key: executor.signer.verifying_key(),
            effect_class: job.machine().effect().classification().class(),
            claimable_at: super::now(),
            closed_at: None,
        })
        .await
        .unwrap();
        tx.put(
            device_key_id(self.device),
            executor.signer.verifying_key().to_bytes().to_vec(),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    fn seal(&self, bytes: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let encryptor = age::Encryptor::with_recipients(std::iter::once(
            &self.seal_key.to_public() as &dyn age::Recipient,
        ))
        .unwrap();
        let mut ciphertext = Vec::new();
        let mut stream = encryptor.wrap_output(&mut ciphertext).unwrap();
        stream.write_all(bytes).unwrap();
        stream.finish().unwrap();
        ciphertext
    }
    pub async fn observation(&self, seq: Seq) -> Observation {
        use std::io::Read;
        let rows = self
            .primary
            .read_space_from(self.space, seq, 1)
            .await
            .unwrap();
        assert_eq!(rows[0].seq, seq);
        let decryptor = age::Decryptor::new(rows[0].ciphertext.as_slice()).unwrap();
        let mut stream = decryptor
            .decrypt(std::iter::once(&self.seal_key as &dyn age::Identity))
            .unwrap();
        let mut plaintext = zeroize::Zeroizing::new(Vec::new());
        stream.read_to_end(&mut plaintext).unwrap();
        rtk_codec::from_slice(&plaintext).unwrap()
    }
    pub async fn record_count(&self) -> u64 {
        self.evidence
            .head(Scope::Space(self.space))
            .await
            .unwrap()
            .position
    }
}
fn store_error(error: StoreError) -> Error {
    Error::new(error.outcome(), "test store")
}
impl RegistrationJournal for TestHost {
    async fn declare(&self, declaration: &rtk_proto::ControlPayload) -> Result<()> {
        let rtk_proto::ControlPayload::Domain { name, body } = declaration else {
            panic!("domain declaration required")
        };
        assert_eq!(name, "webhook-declared");
        let declared: records::Declared = rtk_codec::from_slice(body).unwrap();
        let config = &declared.registration;
        if self.unavailable.load(Ordering::SeqCst) {
            return Err(Error::new(Outcome::JournalUnavailable, "test unavailable"));
        }
        let mut tx = self
            .primary
            .sequenced(self.space, self.lease)
            .await
            .map_err(store_error)?;
        tx.put(
            StateTable::Registers,
            DedupKey(rtk_crypto::sha256(config.id.as_bytes())),
            self.seal(&rtk_codec::to_vec(declaration).unwrap()),
        )
        .await
        .map_err(store_error)?;
        tx.commit().await.map_err(store_error)?;
        self.declarations.lock().unwrap().push(declaration.clone());
        Ok(())
    }
    async fn remove(&self, event: &AuthorityEvent) -> Result<()> {
        if self.unavailable.load(Ordering::SeqCst) {
            return Err(Error::new(Outcome::JournalUnavailable, "test unavailable"));
        }
        commit_authority_event(
            &self.primary,
            &self.authority,
            self.lease,
            event,
            |_| Box::pin(async { Ok(()) }),
            &|tx, entry| {
                Box::pin(async move { tx.put(entry.dedup_key(), entry.body().to_vec()).await })
            },
        )
        .await
        .map_err(store_error)?;
        Ok(())
    }
}
impl Host for TestHost {
    async fn current(
        &self,
        _: &Registration,
        _: &FrozenEvent,
        _: Timestamp,
    ) -> Result<Authorization> {
        if self.current_unavailable.load(Ordering::SeqCst) {
            return Err(Error::new(Outcome::Overloaded, "test policy unavailable"));
        }
        let call = self.current_calls.fetch_add(1, Ordering::SeqCst) + 1;
        if self.burn_on_current.load(Ordering::SeqCst) == call {
            *self.burn.lock().unwrap() = Some(Outcome::BurnedBeforeDelivery);
        }
        let burn = self.burn.lock().unwrap().clone().map_or(Ok(()), Err);
        let consent = self.consent.lock().unwrap().clone().map_or(Ok(()), Err);
        Ok(Authorization {
            selector_matches: self.selector_matches.load(Ordering::SeqCst),
            egress: EgressAuthorization {
                registration: Ok(()),
                approval: Ok(()),
                per_principal_burn: false,
                author_consent: consent.clone(),
                authority: Ok(()),
                budget: Ok(()),
                burn: burn.clone(),
                network: Ok(()),
            },
            checks: EffectChecks {
                authority: Ok(()),
                budget: Ok(()),
                burn,
                consent,
                current_holder: self.device,
                claim_generation: Generation(1),
                lease_expires: *self.lease_expires.lock().unwrap(),
                deadline: if self.expired_deadline.load(Ordering::SeqCst) {
                    Timestamp::UNIX_EPOCH
                } else {
                    Timestamp::from_millis(u64::MAX)
                },
                evidence_complete: !self.evidence_gap.load(Ordering::SeqCst),
                broker_regressed: false,
            },
            approvals: Default::default(),
            host_operated_sink: false,
        })
    }
    async fn journal(
        &self,
        event: &EvidenceEvent,
        job: Option<&DeliveryJob>,
        _: Option<&str>,
    ) -> JournalResult {
        if self.unavailable.load(Ordering::SeqCst) {
            return JournalResult::Unavailable;
        }
        if let Some(job) = job {
            let payload = job.event();
            let key = DedupKey(rtk_crypto::sha256(payload.id().as_str().as_bytes()));
            let mut tx = self.outbox.sequenced(self.space, self.lease).await.unwrap();
            let bytes = rtk_codec::to_vec(&(payload.digest(), payload.bytes())).unwrap();
            if let Some(prior) = tx.get(StateTable::LedgerSlices, key).await.unwrap() {
                assert_eq!(prior, bytes);
            }
            tx.put(StateTable::LedgerSlices, key, bytes).await.unwrap();
            tx.commit().await.unwrap();
        }
        let result = commit_evidence_event(
            &self.primary,
            &self.evidence,
            self.space,
            self.lease,
            event,
            self.compute.clone(),
            |_| Box::pin(async { Ok(()) }),
            &|tx, entry| {
                Box::pin(async move { tx.put(entry.dedup_key(), entry.body().to_vec()).await })
            },
        )
        .await;
        if matches!(event, EvidenceEvent::Attempt(_))
            && self.deny_after_journal.load(Ordering::SeqCst)
        {
            *self.burn.lock().unwrap() = Some(Outcome::BurnedBeforeDelivery);
        }
        match result {
            Ok(_) => JournalResult::DurableApplied,
            Err(StoreError::Fenced) => JournalResult::Fenced,
            Err(error) => panic!("unexpected journal error: {error}"),
        }
    }
    async fn seal_details(&self, _: &FrozenEvent, observation: &Observation) -> Result<Seq> {
        if self.details_unavailable.load(Ordering::SeqCst) {
            return Err(Error::new(
                Outcome::JournalUnavailable,
                "test details unavailable",
            ));
        }
        if self.fail_current_after_details.load(Ordering::SeqCst) {
            self.current_unavailable.store(true, Ordering::SeqCst);
        }
        assert!(
            self.record_count().await > 0,
            "journal must precede HTTP observation"
        );
        let mut tx = self
            .primary
            .sequenced(self.space, self.lease)
            .await
            .map_err(store_error)?;
        // Sealing is deliberately non-idempotent: the Host contract allows a fresh message
        // each time. A dispatcher must persist its selected details sequence before append.
        let call = self.details_calls.fetch_add(1, Ordering::SeqCst) as u64;
        let key = DedupKey(rtk_crypto::sha256(
            &rtk_codec::to_vec(&(observation, call)).unwrap(),
        ));
        let item = tx
            .append_ciphertext(key, self.seal(&rtk_codec::to_vec(observation).unwrap()))
            .await
            .map_err(store_error)?;
        tx.commit().await.map_err(store_error)?;
        Ok(item.seq)
    }
    async fn save(
        &self,
        job: &DeliveryJob,
        receipt: Option<rtk_proto::ReceiptKind>,
        control: Option<rtk_proto::ControlPayload>,
    ) -> Result<()> {
        if self.fail_saves_after_outcome.load(Ordering::SeqCst) && self.record_count().await >= 2 {
            return Err(Error::new(
                Outcome::JournalUnavailable,
                "crash after outcome append",
            ));
        }
        if (receipt.is_some() || control.is_some())
            && self.reports_unavailable.load(Ordering::SeqCst)
        {
            return Err(Error::new(
                Outcome::JournalUnavailable,
                "report store unavailable",
            ));
        }
        let mut tx = self
            .outbox
            .sequenced(self.space, self.lease)
            .await
            .map_err(store_error)?;
        tx.put(
            StateTable::Registers,
            DedupKey(*job.machine().event_id().as_bytes()),
            job.snapshot()?.to_vec(),
        )
        .await
        .map_err(store_error)?;
        let reports = [
            receipt
                .as_ref()
                .map(|value| ("webhook.delivered", rtk_codec::to_vec(value).unwrap())),
            control.as_ref().map(|value| {
                let rtk_proto::ControlPayload::Domain { name, .. } = value else {
                    panic!("domain control required")
                };
                (name.as_str(), rtk_codec::to_vec(value).unwrap())
            }),
        ];
        let mut inserted = [false; 2];
        for (index, report) in reports.into_iter().enumerate() {
            if let Some((name, bytes)) = report {
                let key = DedupKey(rtk_crypto::sha256(
                    &rtk_codec::to_vec(&(job.event().id(), name)).unwrap(),
                ));
                if tx
                    .get(StateTable::Registers, key)
                    .await
                    .map_err(store_error)?
                    .is_none()
                {
                    tx.put(StateTable::Registers, key, self.seal(&bytes))
                        .await
                        .map_err(store_error)?;
                    inserted[index] = true;
                }
            }
        }
        tx.commit().await.map_err(store_error)?;
        if let Some(receipt) = receipt.filter(|_| inserted[0]) {
            self.receipts.lock().unwrap().push(receipt);
        }
        if let Some(control) = control.filter(|_| inserted[1]) {
            self.controls.lock().unwrap().push(control);
        }
        Ok(())
    }
}
