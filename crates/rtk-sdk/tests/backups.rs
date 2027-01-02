mod common;
#[path = "common/damage.rs"]
mod damage;
use common::{Member, Pki, WAIT};
use damage::{DamagedBody, DamagedCall};
use rtk_crypto::{AeadKey, Passphrase, SeededRng, X25519Secret};
use rtk_policy::{Right, SpaceTemplate};
use rtk_proto::{Audience, HeaderBurnClass, Payload, PrincipalKind, SecretPayload, TextPayload};
use rtk_sdk::{
    BACKUP_OPERATION, BackupEnvelope, BackupPlan, BrokerClient, Compose, EffectOutcome,
    EffectRunner, ExternalSystem, RequestSpec, SdkError, SpaceKind,
};
use rtk_types::{BurnClass, BurnTrigger, DurationMs, Generation, HasOutcome, Outcome, WakeLevel};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

async fn backups<P, J>(
    pki: &Pki,
    broker: &common::TestBroker<P, J>,
    fault: bool,
    clock: Option<&rtk_env::ManualClock>,
    lookup_clock: Option<std::sync::Arc<AdvanceAfterRead>>,
) where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let mut alice = Member::enroll(pki, 6301, PrincipalKind::Human).await;
    broker.serve_evidence();
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let text = |value: &str| {
        Compose::new(
            space,
            thread,
            Payload::Text(TextPayload {
                text: value.into(),
                supersedes: None,
            }),
        )
    };
    let id = alice
        .endpoint
        .send(text("user backup history canary"))
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let retained = alice.endpoint.sent_ref(id).await.unwrap();
    let mut burns = text("must never be backed up");
    burns.burn = Some(HeaderBurnClass {
        triggers: BurnClass::new([BurnTrigger::AfterDuration {
            after: DurationMs::from_days(1),
        }]),
        hide_until_floor: false,
    });
    let id = alice.endpoint.send(burns).await.unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let excluded = alice.endpoint.sent_ref(id).await.unwrap();
    let handle = rtk_types::SecretHandle::new(
        rtk_types::SecretHandleId::from_bytes([19; 16]),
        "partitioned custody reference".into(),
        rtk_types::SecretKind::Token,
        Vec::new(),
        None,
        pki.now().saturating_add(DurationMs::from_days(1)),
        Vec::new(),
    );
    let id = alice
        .endpoint
        .send(Compose::new(
            space,
            thread,
            Payload::Secret(SecretPayload {
                handle,
                envelopes: Vec::new(),
                policy: vec![1, 2, 3],
                authority: None,
            }),
        ))
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let secret = alice.endpoint.sent_ref(id).await.unwrap();
    let recovery = X25519Secret::generate(&mut SeededRng::from_u64(6302));
    let plan = BackupPlan {
        space,
        history: vec![retained, excluded, secret],
        recovery: Some(recovery.public_key()),
        expires: pki.now().saturating_add(DurationMs::from_days(2)),
    };
    let passphrase = Passphrase::generate(&mut SeededRng::from_u64(6303), 128).unwrap();
    // §4.11: enabling host retrieval must respect a space that does not grant host export.
    let remote = alice
        .endpoint
        .create_portable_backup(
            plan.clone(),
            Some(Passphrase::new(passphrase.expose_secret().to_owned())),
            None,
            true,
        )
        .await;
    assert_eq!(
        remote.err().unwrap().outcome(),
        rtk_types::Outcome::PolicyDenied
    );
    let passphrase_copy = Passphrase::new(passphrase.expose_secret().to_owned());
    // PRD §3.9: the deployment's own cost for what a passphrase wraps.
    let mut costly = rtk_types::SecurityBounds::default();
    for (parameter, value) in [
        (
            rtk_types::Param::Argon2idMemory,
            rtk_types::defaults::Value::Bytes(64 << 20),
        ),
        (
            rtk_types::Param::Argon2idPasses,
            rtk_types::defaults::Value::Count(4),
        ),
    ] {
        costly.set(parameter, value).unwrap();
    }
    alice
        .endpoint
        .configure_security_bounds(costly)
        .await
        .unwrap();
    let system = alice
        .endpoint
        .backup_system(plan.clone())
        .unwrap()
        .with_passphrase(passphrase)
        .with_prf(AeadKey::from_bytes(Zeroizing::new([29; 32])));
    let system = UncertainBackup {
        inner: system,
        fault,
        permit: std::sync::Mutex::new(None),
        lookups: std::sync::atomic::AtomicU64::new(0),
    };
    let capability = alice
        .endpoint
        .grant_capability(
            space,
            alice.endpoint.device_key(),
            [Right::new("read").unwrap()].into_iter().collect(),
            DurationMs::from_mins(10),
        )
        .await
        .unwrap();
    let (id, request) = alice
        .endpoint
        .request(RequestSpec {
            space,
            thread,
            op: BACKUP_OPERATION.into(),
            args: rtk_codec::to_vec(&plan).unwrap(),
            capability,
            deadline: pki.now().saturating_add(DurationMs::from_mins(10)),
            parent: None,
            audience: Audience::ThreadSubscribers,
            wake: WakeLevel::None,
            wake_targets: BTreeSet::new(),
        })
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let runner = EffectRunner::new(alice.endpoint.clone());
    runner
        .claim(&a, space, request, Generation(1))
        .await
        .unwrap();
    // A held request that does not open is a fault of Alice's own storage, not a verdict on the
    // request, wherever it is met: in the checks before the call, and in the adapter's own check
    // of the permit during it. Neither fails the request for good; the run is held back, and
    // the request runs once the medium reads.
    let held = alice.endpoint.sent_ref(id).await.unwrap();
    let damage = DamagedBody::undecodable(&alice, held);
    let error = runner.run(&a, space, request, &system).await.unwrap_err();
    assert!(matches!(error, SdkError::Store(_)), "{error:?}");
    damage.lift();
    let during = DamagedCall {
        inner: &system.inner,
        damage: Box::new(|| DamagedBody::undecodable(&alice, held)),
    };
    let error = runner.run(&a, space, request, &during).await.unwrap_err();
    drop(during);
    assert_eq!(error.outcome(), Outcome::TargetUnavailable, "{error:?}");
    // So is a message of the history that the backup keeps, and that the storage does not
    // return: the backup is not made without it, as if the message had been left out.
    let during = DamagedCall {
        inner: &system.inner,
        damage: Box::new(|| DamagedBody::missing(&alice, retained)),
    };
    let error = runner.run(&a, space, request, &during).await.unwrap_err();
    drop(during);
    assert_eq!(error.outcome(), Outcome::TargetUnavailable, "{error:?}");
    let EffectOutcome::Done { response, .. } =
        runner.run(&a, space, request, &system).await.unwrap()
    else {
        panic!("backup should complete")
    };
    assert!(
        !response
            .body
            .windows(b"user backup history canary".len())
            .any(|b| b == b"user backup history canary")
    );
    if fault {
        assert_eq!(
            system.lookups.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "an uncertain local export is recovered by its original external key"
        );
    }
    // PRD P8: a completed, unexpired local artifact that storage loses has no burn evidence.
    // The effect stays completed, and the same artifact is returned once storage reads again.
    let permit = system.permit.lock().unwrap().unwrap();
    let damage = DamagedBody::taken_out(&alice, "backup-effect", permit.ext_key.0.to_vec());
    assert_eq!(
        system.lookup(&permit).await,
        rtk_sdk::LookupAnswer::NotFound
    );
    let error = runner.run(&a, space, request, &system).await.unwrap_err();
    assert_eq!(error.outcome(), Outcome::TargetUnavailable, "{error:?}");
    damage.lift();
    let EffectOutcome::Done {
        response: recovered,
        ..
    } = runner.run(&a, space, request, &system).await.unwrap()
    else {
        panic!("restored artifact should remain completed")
    };
    assert_eq!(recovered, response);
    let envelope: BackupEnvelope = rtk_codec::from_slice(&response.body).unwrap();
    // A different revision must be refused before any key or ciphertext is used.
    let mut newer = response.body.clone();
    let tag = b"\x06format\x01";
    let at = newer.windows(tag.len()).position(|w| w == tag).unwrap();
    newer[at + tag.len() - 1] = 2;
    let error = rtk_codec::from_slice::<BackupEnvelope>(&newer).unwrap_err();
    assert!(error.is_from_newer());
    // PRD P8: an oversized unexpired input is malformed, with no claim that it burned.
    let mut oversized = envelope.clone();
    oversized.ciphertext.resize(16 * 1024 * 1024 + 1, 0);
    let error = alice
        .endpoint
        .open_backup_with_prf(oversized, AeadKey::from_bytes(Zeroizing::new([29; 32])))
        .await
        .err()
        .expect("oversized backup must be refused");
    assert_eq!(error.outcome(), Outcome::Malformed);
    let restored = alice
        .endpoint
        .open_backup(envelope.clone(), recovery)
        .await
        .unwrap();
    assert_eq!(restored.messages(), vec![retained]);
    assert!(!restored.metadata.custody_included);
    assert_eq!(
        restored.metadata.identity.credential.statement.principal_id,
        alice.principal
    );
    let wrap = envelope.passphrase_wrap.as_ref().unwrap();
    assert_eq!((wrap.params.memory_kib, wrap.params.passes), (64 * 1024, 4));
    let by_passphrase = alice
        .endpoint
        .open_backup_with_passphrase(envelope.clone(), passphrase_copy)
        .await
        .unwrap();
    assert_eq!(by_passphrase.messages(), vec![retained]);
    let by_prf = alice
        .endpoint
        .open_backup_with_prf(
            envelope.clone(),
            AeadKey::from_bytes(Zeroizing::new([29; 32])),
        )
        .await
        .unwrap();
    assert_eq!(by_prf.messages(), vec![retained]);
    opens_without_a_code(&alice, &envelope, retained).await;
    alice.endpoint.burn_local(retained).await.unwrap();
    // PRD 8.10 explicitly states that an already-taken backup survives until its own expiry.
    assert!(
        matches!(restored.body(retained,pki.now()).unwrap().payload,Payload::Text(t)if t.text=="user backup history canary")
    );
    assert_eq!(
        restored.body(retained, plan.expires).unwrap_err().outcome(),
        Outcome::TargetBurned
    );
    assert_eq!(
        restored.body(excluded, pki.now()).unwrap_err().outcome(),
        Outcome::NotFound
    );
    if let Some(clock) = clock {
        let permit = system.permit.lock().unwrap().unwrap();
        assert!(matches!(
            system.lookup(&permit).await,
            rtk_sdk::LookupAnswer::Found(_)
        ));
        clock.set(plan.expires);
        // Ordinary endpoint activity purges the expired cache even without asking for it.
        alice.endpoint.space_info(space).await.unwrap();
        assert_eq!(system.lookup(&permit).await, rtk_sdk::LookupAnswer::Burned);
        assert_eq!(
            runner
                .run(&a, space, request, &system)
                .await
                .unwrap_err()
                .outcome(),
            Outcome::TargetBurned
        );
        assert!(
            !alice
                .snapshot()
                .windows(envelope.ciphertext.len())
                .any(|bytes| bytes == envelope.ciphertext),
            "expired backup ciphertext is absent from caches and execution history"
        );
    }
    a.close().await;
    if let Some(clock) = lookup_clock {
        // P8, §7.9: the lookup's decision uses one captured time. Expiry immediately after
        // that read cannot turn this transaction's retained artifact into an unknown key.
        // This clock belongs only to the lookup endpoint: the live broker and any already
        // queued work of its former client must not consume the armed read.
        let mut config = pki.config(alice.keystore.clone(), 6304);
        config.clock = clock.clone();
        // Finish startup comparison before arming the lookup's single clock read.
        alice.reopen_with_config(pki, config).await;
        let lookup_endpoint = &alice.endpoint;
        let lookup_system = lookup_endpoint.backup_system(plan.clone()).unwrap();
        let permit = system.permit.lock().unwrap().unwrap();
        clock.advance_to.store(
            plan.expires.as_millis(),
            std::sync::atomic::Ordering::SeqCst,
        );
        let rtk_sdk::LookupAnswer::Found(found) = lookup_system.lookup(&permit).await else {
            panic!("the artifact was live at the lookup's captured time")
        };
        assert_eq!(found, response);
        // The lookup advanced the offline endpoint to expiry. A successful preview
        // must leave cleanup (including the durable generation) to ordinary activity.
        let before = alice.snapshot();
        lookup_endpoint
            .preflight_send(rtk_sdk::SendPreviewInput {
                attachment_deadlines: vec![],
                space,
                thread: Some(thread),
                wake: rtk_types::WakeLevel::None,
                wake_targets: Default::default(),
                burn: None,
                reply_to: None,
                quote: None,
            })
            .await
            .unwrap();
        assert!(alice.snapshot() == before);
        let parameter = rtk_types::Param::BurnSyncMaxStaleness;
        let explanation = lookup_endpoint
            .explain_metadata(rtk_explain::explain::Target::Bound(Some(parameter)))
            .await
            .unwrap();
        let Some(rtk_explain::explain::Item::Bound(bound)) = explanation.detail() else {
            panic!("expected the burn bound");
        };
        let burn = &bound.by_space[&space]["burn-and-expiry"];
        assert_eq!(
            burn["endpoints sync within the configured freshness bound"],
            Some(false)
        );
        assert_eq!(bound.observations.get(&space), Some(&Some(false)));
        assert!(bound.guarantees.iter().flatten().any(|view| {
            view.record.id == "burn-and-expiry"
                && view
                    .unavailable
                    .as_ref()
                    .and_then(|reason| reason.outcome.as_ref())
                    == Some(&Outcome::BoundViolated { parameter })
        }));
        assert!(alice.snapshot() == before);

        assert_eq!(
            lookup_system.lookup(&permit).await,
            rtk_sdk::LookupAnswer::Burned
        );
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backups_on_sqlite() {
    let pki = common::system_pki();
    let _serial = FAILPOINTS.lock().await;
    backups(&pki, &pki.sqlite_broker(), false, None, None).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backups_on_postgresql() {
    let _serial = FAILPOINTS.lock().await;
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    backups(&pki, &broker, false, None, None).await;
}

/// §7.9: a backup from before every backup had a code still opens with its passphrase. Nothing makes
/// such a one any more, and changing it does not either.
async fn opens_without_a_code(
    alice: &Member,
    genuine: &BackupEnvelope,
    message: rtk_types::MessageRef,
) {
    let recovery = X25519Secret::generate(&mut SeededRng::from_u64(6302));
    let key = genuine.unwrap_key(&recovery).unwrap();
    let sealing = AeadKey::from_bytes(Zeroizing::new(key.as_slice().try_into().unwrap()));
    let nonce = rtk_crypto::AeadNonce(genuine.nonce);
    let bound = rtk_codec::to_vec(&(1_u32, &genuine.plan)).unwrap();
    let plaintext = sealing.open(&nonce, &bound, &genuine.ciphertext).unwrap();
    let mut rng = SeededRng::from_u64(6304);
    let phrase = Passphrase::generate(&mut rng, 128).unwrap();
    let phrase = || Passphrase::new(phrase.expose_secret().to_owned());
    let mut old = genuine.clone();
    old.plan.recovery = None;
    let bound = rtk_codec::to_vec(&(1_u32, &old.plan)).unwrap();
    let cost = genuine.passphrase_wrap.as_ref().unwrap().params;
    old.passphrase_wrap =
        Some(rtk_crypto::wrap_with_passphrase(&mut rng, &phrase(), cost, &bound, &key).unwrap());
    (old.recovery_wrap, old.prf_wrap) = (None, None);
    old.ciphertext = sealing.seal(&nonce, &bound, &plaintext).unwrap();

    let endpoint = &alice.endpoint;
    let opened = endpoint.open_backup_with_passphrase(old.clone(), phrase());
    assert_eq!(opened.await.unwrap().messages(), vec![message]);
    let made = endpoint
        .create_backup(old.plan.clone(), Some(phrase()))
        .await;
    assert_eq!(made.err().unwrap().outcome(), Outcome::Malformed);
    let next = Passphrase::generate(&mut rng, 128).unwrap();
    let changed = endpoint
        .change_backup(old, Some(phrase()), None, Some(next), None)
        .await;
    assert_eq!(changed.err().unwrap().outcome(), Outcome::CapabilityAbsent);
}

static FAILPOINTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
struct UncertainBackup {
    inner: rtk_sdk::BackupSystem,
    fault: bool,
    permit: std::sync::Mutex<Option<rtk_sdk::EffectPermit>>,
    lookups: std::sync::atomic::AtomicU64,
}
impl rtk_sdk::ExternalSystem for UncertainBackup {
    fn declaration(&self) -> rtk_sdk::ExternalDeclaration {
        self.inner.declaration()
    }
    fn target(&self) -> &str {
        self.inner.target()
    }
    fn disclosure(&self) -> Option<rtk_sdk::Disclosure> {
        self.inner.disclosure()
    }
    async fn call(
        &self,
        permit: &rtk_sdk::EffectPermit,
        op: &str,
        args: &[u8],
    ) -> rtk_sdk::CallResult {
        *self.permit.lock().unwrap() = Some(*permit);
        if self.fault {
            rtk_env::failpoints::set("endpoint.after_commit", rtk_env::failpoints::Action::Error);
        }
        let result = self.inner.call(permit, op, args).await;
        if self.fault {
            rtk_env::failpoints::remove("endpoint.after_commit");
            assert!(
                matches!(result, rtk_sdk::CallResult::Ambiguous(_)),
                "a committed backup must not be recorded as failed-definite"
            );
        }
        result
    }
    async fn lookup(&self, permit: &rtk_sdk::EffectPermit) -> rtk_sdk::LookupAnswer {
        self.lookups
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.lookup(permit).await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backup_with_a_lost_commit_reply_is_recovered_by_lookup() {
    let _serial = FAILPOINTS.lock().await;
    let pki = common::system_pki();
    backups(&pki, &pki.sqlite_broker(), true, None, None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expired_backup_is_purged_from_idempotency_and_execution_history() {
    use rtk_env::Clock;
    let _serial = FAILPOINTS.lock().await;
    let clock = rtk_env::ManualClock::new(rtk_env::SystemClock.now());
    let pki = Pki::new(std::sync::Arc::new(clock.clone()));
    backups(&pki, &pki.sqlite_broker(), false, Some(&clock), None).await;
}

/// The injected time for the PRD P8/§7.9 boundary test: advance just after its next read.
struct AdvanceAfterRead {
    time: rtk_env::ManualClock,
    advance_to: std::sync::atomic::AtomicU64,
}

impl rtk_env::Clock for AdvanceAfterRead {
    fn now(&self) -> rtk_types::Timestamp {
        let captured = self.time.now();
        let next = self.advance_to.swap(0, std::sync::atomic::Ordering::SeqCst);
        if next != 0 {
            self.time.set(rtk_types::Timestamp::from_millis(next));
        }
        captured
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backup_lookup_uses_one_time_for_expiry_and_artifact_read() {
    use rtk_env::Clock;
    let _serial = FAILPOINTS.lock().await;
    let now = rtk_env::SystemClock.now();
    let pki = Pki::new(std::sync::Arc::new(rtk_env::ManualClock::new(now)));
    let clock = std::sync::Arc::new(AdvanceAfterRead {
        time: rtk_env::ManualClock::new(now),
        advance_to: std::sync::atomic::AtomicU64::new(0),
    });
    backups(&pki, &pki.sqlite_broker(), false, None, Some(clock)).await;
}

/// Whoever holds the public recovery key can write a backup of this principal: here one made of a
/// genuine backup whose plaintext `edit` changed, sealed again under a key of the writer's own.
fn rewritten(
    genuine: &BackupEnvelope,
    recovery: &X25519Secret,
    edit: impl FnOnce(&mut Vec<u8>),
) -> BackupEnvelope {
    use rtk_crypto::AeadNonce;
    const INFO: &[u8] = b"ratatoskr.endpoint-backup";
    let bound = rtk_codec::to_vec(&(1_u32, &genuine.plan)).unwrap();
    let key = rtk_crypto::hpke_open(
        recovery,
        INFO,
        &bound,
        genuine.recovery_wrap.as_ref().unwrap(),
    )
    .unwrap();
    let key = AeadKey::from_bytes(Zeroizing::new(key.as_slice().try_into().unwrap()));
    let nonce = AeadNonce(genuine.nonce);
    let mut plaintext = key.open(&nonce, &bound, &genuine.ciphertext).unwrap();
    edit(&mut plaintext);
    let own = [31; 32];
    let mut forged = genuine.clone();
    let public = genuine.plan.recovery.unwrap();
    forged.recovery_wrap = Some(rtk_crypto::hpke_seal(&public, INFO, &bound, &own).unwrap());
    forged.ciphertext = AeadKey::from_bytes(Zeroizing::new(own))
        .seal(&nonce, &bound, &plaintext)
        .unwrap();
    forged
}

/// A backup proves neither who wrote it nor that it is current (§7.9, §12.9). On a replacement
/// device it brings back what the controller refused, whatever manifest that one starts with, and
/// allows nothing; it shows no text its author did not sign; and a message's own ceiling still ends
/// the copy (§8).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backup_restores_no_allowance_no_altered_text_and_nothing_past_its_ceiling() {
    use rtk_env::Clock;
    use rtk_proto::{ConsentAction, ConsentDecision, ConsentRule, ConsentScope, ConsentSubject};
    let _serial = FAILPOINTS.lock().await;
    let clock = rtk_env::ManualClock::new(rtk_env::SystemClock.now());
    let pki = Pki::new(std::sync::Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    let mut alice = Member::enroll(&pki, 6321, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 6322, PrincipalKind::Human).await;
    let mallory = Member::enroll(&pki, 6323, PrincipalKind::Human).await;
    for other in [&bob, &mallory] {
        common::introduce(&alice, other).await;
    }
    let deny = |action| {
        let whom = ConsentSubject::Principal(mallory.principal);
        let global = ConsentScope::Global;
        let decision = ConsentDecision::Deny;
        ConsentRule::new(
            whom, action, decision, None, global, None, false, None, None,
        )
        .unwrap()
    };
    let refused = [ConsentAction::Contact, ConsentAction::Admission].map(deny);
    let keep = [
        ConsentAction::Contact,
        ConsentAction::Admission,
        ConsentAction::Dispatch,
        ConsentAction::Wake,
    ];
    alice.narrow_consent(&pki, refused.to_vec(), &keep).await;

    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let day = DurationMs::from_days(1);
    let mut history = Vec::new();
    for (text, ceiling) in [
        ("kept", None),
        ("burned passage", None),
        ("one day", Some(day)),
    ] {
        let (text, supersedes) = (text.into(), None);
        let payload = Payload::Text(TextPayload { text, supersedes });
        let mut compose = Compose::new(space, thread, payload);
        if ceiling.is_some() {
            compose.retention = rtk_types::RetentionClass::new(DurationMs::ZERO, ceiling);
        }
        let id = alice.endpoint.send(compose).await.unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        history.push(alice.endpoint.sent_ref(id).await.unwrap());
    }
    let target = history[1];
    for text in ["surviving reply", "another reply"] {
        let id = alice
            .endpoint
            .reply(target, thread, text.into(), Some("burned passage".into()))
            .await
            .unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        history.push(alice.endpoint.sent_ref(id).await.unwrap());
    }
    alice.endpoint.burn_local(target).await.unwrap();
    // Keep a separate intact message for the ordinary signature check.
    let id = alice
        .endpoint
        .send(Compose::new(
            space,
            thread,
            Payload::Text(TextPayload {
                text: "the original".into(),
                supersedes: None,
            }),
        ))
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    history.push(alice.endpoint.sent_ref(id).await.unwrap());
    let recovery = || X25519Secret::generate(&mut SeededRng::from_u64(6324));
    let plan = BackupPlan {
        space,
        history,
        recovery: Some(recovery().public_key()),
        expires: pki.now().saturating_add(DurationMs::from_days(20)),
    };
    let genuine = alice
        .endpoint
        .create_backup(plan, None)
        .await
        .unwrap()
        .envelope;
    let backup = rewritten(&genuine, &recovery(), |plaintext| {
        assert!(!plaintext.windows(14).any(|w| w == b"burned passage"));
        let at = plaintext
            .windows(13)
            .position(|w| w == b"another reply")
            .unwrap();
        plaintext[at] = b'A';
        let (from, to) = (b"the original", b"the ORIGINAL");
        let at = plaintext.windows(from.len()).rposition(|w| w == from);
        plaintext[at.unwrap()..][..to.len()].copy_from_slice(to);
    });

    // One replacement device starts without a manifest, the other with one that allows everybody.
    for (seed, starts_open) in [(6325, false), (6326, true)] {
        let second = alice.link_device(&pki, seed).await;
        if !starts_open {
            let forget = "DELETE FROM sdk_records WHERE kind = 'singleton' AND key = ?1";
            let manifest = b"consent-manifest".as_slice();
            let database = rusqlite::Connection::open(&second.db).unwrap();
            assert_eq!(database.execute(forget, [manifest]).unwrap(), 1);
        }
        let opened = second.endpoint.open_backup(backup.clone(), recovery());
        let restored = second.endpoint.restore_backup(opened.await.unwrap()).await;
        let restored = restored.unwrap();
        assert_eq!((restored.consent, restored.messages), (true, 3));

        // Alice's backed-up manifest allowed everybody but Mallory. Mallory is turned away again
        // on both. Bob's invitation is decided as it was before the restore: by the manifest that
        // allows him, or by the default, which asks the controller.
        for (inviter, blocked) in [(&bob, false), (&mallory, true)] {
            common::introduce(inviter, &second).await;
            let endpoint = &inviter.endpoint;
            let template = pki.template(SpaceTemplate::Team);
            let team = endpoint.create_space(template, SpaceKind::Group).await;
            let invitation = endpoint.invite(team.unwrap(), second.principal).await;
            let decision = second
                .endpoint
                .consider_invitation(invitation.unwrap())
                .await
                .unwrap();
            assert!(
                match decision {
                    rtk_sdk::JoinDecision::Declined => blocked,
                    rtk_sdk::JoinDecision::Held { .. } => !blocked && !starts_open,
                    rtk_sdk::JoinDecision::Offer(_) => !blocked && starts_open,
                },
                "blocked: {blocked}, starts open: {starts_open}"
            );
        }
        let shown = async || -> Vec<String> {
            let held = second.endpoint.restored_messages(None, 16).await.unwrap();
            assert!(held.iter().all(|message| message.body.reply.is_none()));
            held.into_iter()
                .map(|message| match message.body.payload {
                    Payload::Text(text) => text.text,
                    other => panic!("a text: {other:?}"),
                })
                .collect()
        };
        assert_eq!(shown().await, ["kept", "one day", "surviving reply"]);
        if starts_open {
            clock.advance(day);
            assert_eq!(shown().await, ["kept", "surviving reply"]);
        }
    }
    a.close().await;
}

/// §7.9, §12.5: a restored message still says that a delegate wrote it for its author.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_message_names_the_delegate_that_wrote_it() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let mut alice = Member::enroll(&pki, 6341, PrincipalKind::Human).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    let template = pki.template(SpaceTemplate::Solo);
    let space = alice.endpoint.create_space(template, SpaceKind::Solo).await;
    let space = space.unwrap();
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let delegate = common::local_delegate(&alice.endpoint, space, thread, pki.now()).await;
    let own = alice.endpoint.send_text(space, thread, "mine".into()).await;
    let helped = alice
        .endpoint
        .as_local_delegate(delegate, rtk_types::RequestId::from_bytes([1; 16]))
        .await
        .unwrap()
        .send_text(space, thread, "my helper's".into())
        .await;
    let mut history = Vec::new();
    for id in [own.unwrap(), helped.unwrap()] {
        a.wait_accepted(id, WAIT).await.unwrap();
        history.push(alice.endpoint.sent_ref(id).await.unwrap());
    }
    let recovery = || X25519Secret::generate(&mut SeededRng::from_u64(6344));
    let plan = BackupPlan {
        space,
        history,
        recovery: Some(recovery().public_key()),
        expires: pki.now().saturating_add(DurationMs::from_days(20)),
    };
    let backup = alice.endpoint.create_backup(plan, None).await.unwrap();
    assert!(broker.evidence_entries(space).await.iter().any(|entry| {
        matches!(rtk_proto::EvidenceEvent::from_body(entry.body()), Ok(rtk_proto::EvidenceEvent::Attempt(event)) if event.disclosure().is_some_and(|d| d.statement.path == rtk_proto::DisclosurePath::Backup))
    }));
    let second = alice.link_device(&pki, 6345).await;
    let opened = second
        .endpoint
        .open_backup(backup.envelope, recovery())
        .await;
    let restored = second.endpoint.restore_backup(opened.unwrap()).await;
    assert_eq!(restored.unwrap().messages, 2);
    let held = second.endpoint.restored_messages(None, 16).await.unwrap();
    let writers: Vec<_> = held
        .iter()
        .map(|held| (held.sender, held.on_behalf_of))
        .collect();
    assert_eq!(
        writers,
        [(alice.principal, None), (alice.principal, Some(delegate))]
    );
    #[cfg(feature = "surface")]
    {
        use rtk_api::dto::CopyAttribution;
        let copies: Vec<_> = held
            .into_iter()
            .map(|message| {
                let view = second.endpoint.archived_view(message.into()).unwrap();
                (view.on_behalf_of, view.copy_attribution)
            })
            .collect();
        assert_eq!(
            copies,
            [
                (None, Some(CopyAttribution::Unknown)),
                (Some(delegate), Some(CopyAttribution::AuthorSigned)),
            ]
        );
    }
    a.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backup_keeps_a_peer_after_a_full_page_of_comparisons() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 4301, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 4302, PrincipalKind::Human).await;
    common::introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = common::direct_space(&pki, &alice, &a, &bob).await;
    common::eventually(&alice.endpoint, || async {
        alice.endpoint.space_info(space).await.unwrap().cursor
            == bob.endpoint.space_info(space).await.unwrap().cursor
    })
    .await;
    let peer = bob.endpoint.comparison(space).await.unwrap();
    alice.endpoint.compare_peer(peer.clone()).await.unwrap();
    // Fill the earlier page with a different signed view without enrolling thousands of peers.
    let filler = rtk_codec::to_vec(&alice.endpoint.comparison(space).await.unwrap()).unwrap();
    {
        let mut db = rusqlite::Connection::open(&alice.db).unwrap();
        let tx = db.transaction().unwrap();
        for index in 0..4096_u64 {
            tx.execute(
                "INSERT INTO sdk_records(kind,key,value) VALUES ('peer-checkpoint',?1,?2)",
                rusqlite::params![index.to_be_bytes().as_slice(), &filler],
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }
    let recovery = X25519Secret::generate(&mut SeededRng::from_u64(6302));
    let plan = BackupPlan {
        space,
        history: vec![],
        recovery: Some(recovery.public_key()),
        expires: pki.now().saturating_add(DurationMs::from_days(2)),
    };
    let backup = alice.endpoint.create_backup(plan, None).await.unwrap();
    let opened = alice
        .endpoint
        .open_backup(backup.envelope, recovery)
        .await
        .unwrap();
    assert!(opened.metadata.verification.contains(&peer));
    alice.endpoint.restore_backup(opened).await.unwrap();
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restoring_an_older_backup_republishes_the_learned_copy_ban_above_its_generation() {
    use common::consent::online;
    use rtk_proto::DerivativeValue;
    let _serial = FAILPOINTS.lock().await;
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let owner = Member::enroll(&pki, 6411, PrincipalKind::Human).await;
    let mut author = Member::enroll(&pki, 6412, PrincipalKind::Human).await;
    common::introduce(&owner, &author).await;
    let a = online(&broker, &owner).await;
    let b = online(&broker, &author).await;
    let space = owner
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    common::join(&pki, &owner, &a, &author, space).await;
    let recovery = X25519Secret::generate(&mut SeededRng::from_u64(6413));
    let plan = BackupPlan {
        space,
        history: Vec::new(),
        recovery: Some(recovery.public_key()),
        expires: pki.now().saturating_add(DurationMs::from_days(1)),
    };
    let backup = author.endpoint.create_backup(plan, None).await.unwrap();
    for (_, id) in backup.disclosed {
        b.wait_accepted(id, WAIT).await.unwrap();
    }
    for value in [DerivativeValue::WithinSpace, DerivativeValue::Deny] {
        let id = author
            .endpoint
            .publish_derivative_consent(space, value)
            .await
            .unwrap();
        b.wait_accepted(id, WAIT).await.unwrap();
    }
    let replacement = author.link_device(&pki, 6414).await;
    common::introduce(&owner, &replacement).await;
    let endpoint = &replacement.endpoint;
    let opened = endpoint
        .open_backup(backup.envelope, recovery)
        .await
        .unwrap();
    endpoint.restore_backup(opened).await.unwrap();
    let c = online(&broker, &replacement).await;
    common::confirm_growth(&owner, space).await;
    common::join(&pki, &owner, &a, &replacement, space).await;
    common::eventually(&owner.endpoint, || async {
        let held = owner
            .endpoint
            .consent_projections(space, [author.principal].into())
            .await
            .unwrap();
        held.fresh(author.principal, space, pki.now(), DurationMs::from_days(1))
            .is_some_and(|p| {
                p.cg == 3 && p.value == DerivativeValue::Deny && p.bridge_attachments.is_empty()
            })
    })
    .await;
    a.close().await;
    b.close().await;
    c.close().await;
}

/// PRD §7.9 and §8.3. A backup has no MLS state. Its restored history may be
/// here before the first Welcome carries the signed policy, or arrive later.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_history_timer_reaches_restored_text_on_either_side_of_the_first_welcome() {
    use rtk_env::Clock;
    let _serial = FAILPOINTS.lock().await;
    let clock = rtk_env::ManualClock::new(rtk_env::SystemClock.now());
    let pki = Pki::new(std::sync::Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    let mut alice = Member::enroll(&pki, 6351, PrincipalKind::Human).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let other = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let say = async |space, text: &str| {
        let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
        let id = alice
            .endpoint
            .send_text(space, thread, text.into())
            .await
            .unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        alice.endpoint.sent_ref(id).await.unwrap()
    };
    let target = say(space, "before the timer").await;
    let control = say(other, "keep this").await;
    let recovery = || X25519Secret::generate(&mut SeededRng::from_u64(6354));
    let backup = alice
        .endpoint
        .create_backup(
            BackupPlan {
                space,
                history: vec![target, control],
                recovery: Some(recovery().public_key()),
                expires: pki.now().saturating_add(DurationMs::from_days(20)),
            },
            None,
        )
        .await
        .unwrap()
        .envelope;
    let after = DurationMs::from_hours(1);
    let before = alice
        .endpoint
        .space_info(space)
        .await
        .unwrap()
        .policy_generation;
    let (id, generation) = alice
        .endpoint
        .change_space_policy(
            space,
            before,
            rtk_sdk::space_management::PolicyChange {
                tighten_existing: true,
                default_burn: Some(HeaderBurnClass {
                    triggers: BurnClass::new([BurnTrigger::AfterDuration { after }]),
                    hide_until_floor: false,
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    common::eventually(&alice.endpoint, || async {
        alice
            .endpoint
            .space_info(space)
            .await
            .unwrap()
            .policy_generation
            == generation
    })
    .await;
    let mut replacements = Vec::new();
    for (seed, restore_first) in [(6352, true), (6353, false)] {
        let phone = alice.link_device(&pki, seed).await;
        let client = BrokerClient::start(phone.endpoint.clone(), broker.connector());
        client.connected(WAIT).await.unwrap();
        let opened = phone
            .endpoint
            .open_backup(backup.clone(), recovery())
            .await
            .unwrap();
        if restore_first {
            assert_eq!(
                phone
                    .endpoint
                    .restore_backup(opened)
                    .await
                    .unwrap()
                    .messages,
                2
            );
            common::join(&pki, &alice, &a, &phone, space).await;
        } else {
            common::join(&pki, &alice, &a, &phone, space).await;
            phone.endpoint.restore_backup(opened).await.unwrap();
        }
        client.close().await;
        replacements.push(phone);
    }
    a.close().await;
    clock.advance(DurationMs::from_hours(2));
    for phone in replacements {
        let held = phone.endpoint.restored_messages(None, 16).await.unwrap();
        assert_eq!(
            held.iter().map(|m| m.message).collect::<Vec<_>>(),
            [control]
        );
    }
}
