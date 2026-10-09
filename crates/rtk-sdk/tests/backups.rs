mod common;
use common::{Member, Pki, WAIT};
use rtk_crypto::{AeadKey, Passphrase, SeededRng, X25519Secret};
use rtk_policy::{Right, SpaceTemplate};
use rtk_proto::{Audience, HeaderBurnClass, Payload, PrincipalKind, SecretPayload, TextPayload};
use rtk_sdk::{
    BACKUP_OPERATION, BackupEnvelope, BackupPlan, BrokerClient, Compose, EffectOutcome,
    EffectRunner, RequestSpec, SpaceKind,
};
use rtk_types::{BurnClass, BurnTrigger, DurationMs, Generation, HasOutcome, Outcome, WakeLevel};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

async fn backups<P, J>(pki: &Pki, broker: &common::TestBroker<P, J>, fault: bool)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let alice = Member::enroll(pki, 6301, PrincipalKind::Human).await;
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
        recovery: recovery.public_key(),
        expires: pki.now().saturating_add(DurationMs::from_days(2)),
    };
    let passphrase = Passphrase::generate(&mut SeededRng::from_u64(6303), 128).unwrap();
    let passphrase_copy = Passphrase::new(passphrase.expose_secret().to_owned());
    let system = alice
        .endpoint
        .backup_system(plan.clone())
        .unwrap()
        .with_passphrase(passphrase)
        .with_prf(AeadKey::from_bytes(Zeroizing::new([29; 32])));
    let system = UncertainBackup {
        inner: system,
        fault,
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
    let envelope: BackupEnvelope = rtk_codec::from_slice(&response.body).unwrap();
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
    let by_passphrase = alice
        .endpoint
        .open_backup_with_passphrase(envelope.clone(), passphrase_copy)
        .await
        .unwrap();
    assert_eq!(by_passphrase.messages(), vec![retained]);
    let by_prf = alice
        .endpoint
        .open_backup_with_prf(envelope, AeadKey::from_bytes(Zeroizing::new([29; 32])))
        .await
        .unwrap();
    assert_eq!(by_prf.messages(), vec![retained]);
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
    a.close().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backups_on_sqlite() {
    let pki = common::system_pki();
    let _serial = FAILPOINTS.lock().await;
    backups(&pki, &pki.sqlite_broker(), false).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backups_on_postgresql() {
    let _serial = FAILPOINTS.lock().await;
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    backups(&pki, &broker, false).await;
}

static FAILPOINTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
struct UncertainBackup {
    inner: rtk_sdk::BackupSystem,
    fault: bool,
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
    backups(&pki, &pki.sqlite_broker(), true).await;
}
