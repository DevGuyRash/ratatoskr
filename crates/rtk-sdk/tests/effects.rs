//! The EffectRunner (§10.3, architecture §3.4): an E2 effect against a conforming external
//! system, crashed at each persistence boundary PB1–PB5 in turn and resumed after a restart,
//! is carried out exactly once, on both broker storage backends; an E3 `at-most-once` effect is
//! never retried silently (AT-CAN-04); a replacement executor takes over a crashed executor's
//! claim from its sealed attempt copy without duplicating the effect (§10.4).
//!
//! The safety of the runner itself: concurrent runners of one effect call the external system
//! once; an ambiguous E2 answer is looked up by its key; an E3 `at-least-once` ambiguity is
//! retried and counted; a replacement executor with no evidence of earlier attempts never
//! executes, and a reconciler's journaled resolution decides; a restored executor treats every
//! effect it touched as an evidence gap; an operation needing approval runs only with a named
//! approver's approval (consumed at the commit point), and one needing a human only after a
//! completed ceremony from a verified client.
//!
//! Failpoints are process-wide, so the tests in this binary take one lock.

mod common;
#[path = "common/damage.rs"]
mod damage;
#[path = "common/retry.rs"]
mod retry;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use common::{
    CHARGE_E2, DEPLOY_E2, Member, NOTIFY_E3, PAYOUT_E2, PING_E3, Pki, WAIT, direct_space,
    eventually, introduce, loopback_network, port_of,
};
use rtk_env::failpoints::{self, Action};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_net::Limits;
use rtk_policy::Right;
use rtk_policy::SpaceTemplate;
use rtk_proto::{
    ApprovalDecision, Audience, CeremonyChannel, CeremonyDecision, PrincipalKind, Resolution,
    ResultStatus,
};
use rtk_sdk::{
    BrokerClient, EffectOutcome, EffectRunner, EffectTarget, ExternalDeclaration, ExternalResponse,
    HttpSystem, RequestSpec, SdkError, SpaceKind,
};
use rtk_testkit::{Disposition, ExternalFake, ExternalMode, TestCa};
use rtk_types::{
    DurationMs, Generation, HasOutcome, Outcome, RequestId, SpaceId, Timestamp, UnknownReason,
    WakeLevel,
};

static FAILPOINTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// PRD §4.6, §10.3 PB5: even a transport that prepares the result immediately registers
/// the generation containing the effect's final log entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn preparing_a_result_at_its_first_notification_includes_the_final_effect_write() {
    use rtk_sdk::ExternalSystem;
    use std::{
        future::Future,
        sync::{Mutex, mpsc},
        task::{Context, Poll, Wake, Waker},
    };

    struct Artifact {
        inner: HttpSystem,
        lookup: Mutex<
            Option<(
                tokio::sync::oneshot::Sender<()>,
                tokio::sync::oneshot::Receiver<()>,
            )>,
        >,
    }
    impl ExternalSystem for Artifact {
        fn declaration(&self) -> ExternalDeclaration {
            self.inner.declaration()
        }
        fn target(&self) -> &str {
            self.inner.target()
        }
        fn disclosure(&self) -> Option<rtk_sdk::Disclosure> {
            Some(rtk_sdk::Disclosure {
                object: rtk_proto::DisclosedObject::Space,
                path: rtk_proto::DisclosurePath::Archive,
                recipient_class: rtk_proto::RecipientClass::NamedSink,
                host_operated: false,
                expiry: None,
            })
        }
        async fn call(
            &self,
            permit: &rtk_sdk::EffectPermit,
            op: &str,
            args: &[u8],
        ) -> rtk_sdk::CallResult {
            self.inner.call(permit, op, args).await
        }
        async fn lookup(&self, permit: &rtk_sdk::EffectPermit) -> rtk_sdk::LookupAnswer {
            let gate = self.lookup.lock().unwrap().take();
            if let Some((entered, release)) = gate {
                entered.send(()).unwrap();
                release.await.unwrap();
            }
            self.inner.lookup(permit).await
        }
    }
    // A public change observer can be scheduled before the caller resumes. Hold that
    // notification until the transport has prepared its first result batch.
    struct PrepareFirst {
        entered: Mutex<Option<tokio::sync::oneshot::Sender<mpsc::SyncSender<()>>>>,
    }
    impl Wake for PrepareFirst {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            if let Some(entered) = self.entered.lock().unwrap().take() {
                let (release, wait) = mpsc::sync_channel(1);
                entered.send(release).unwrap();
                wait.recv_timeout(WAIT).unwrap();
            }
        }
    }

    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        pki,
        alice: _alice,
        bob,
        a,
        b,
        space,
        request,
    } = pair(CHARGE_E2, 4971).await;
    let ca = TestCa::new();
    let fake = ExternalFake::start(
        &ca,
        ExternalMode::Conforming {
            retention: Duration::from_secs(30 * 24 * 3600),
        },
    )
    .await;
    let system = Arc::new(Artifact {
        inner: HttpSystem::new(
            loopback_network(&ca, pki.clock.clone(), &[port_of(&fake.effect_url())]),
            Limits::default(),
            e2_target(&fake),
        ),
        lookup: Mutex::new(None),
    });
    let runner = EffectRunner::new(bob.endpoint.clone());
    failpoints::set("executor.pb4", Action::Error);
    let stopped = runner.run(&b, space, request, &*system).await;
    failpoints::remove("executor.pb4");
    assert!(stopped.is_err());
    b.close().await;

    // The control-only client cannot prepare the result ahead of this public driver.
    let b = BrokerClient::start_bootstrap(bob.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    let (entered, lookup_entered) = tokio::sync::oneshot::channel();
    let (release_lookup, release) = tokio::sync::oneshot::channel();
    *system.lookup.lock().unwrap() = Some((entered, release));
    let running = system.clone();
    let task = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
        let result = runner.run(&b, space, request, &*running).await;
        b.close().await;
        result
    }));
    tokio::time::timeout(WAIT, lookup_entered)
        .await
        .unwrap()
        .unwrap();
    let mut changes = bob.endpoint.changes();
    let changed = changes.changed();
    tokio::pin!(changed);
    let (entered, result_queued) = tokio::sync::oneshot::channel();
    let waker = Waker::from(Arc::new(PrepareFirst {
        entered: Mutex::new(Some(entered)),
    }));
    assert!(matches!(
        changed.as_mut().poll(&mut Context::from_waker(&waker)),
        Poll::Pending
    ));
    release_lookup.send(()).unwrap();
    let release = tokio::time::timeout(WAIT, result_queued)
        .await
        .unwrap()
        .unwrap();
    let (_, send) = bob
        .endpoint
        .outbox_batch(128)
        .await
        .unwrap()
        .into_iter()
        .find(|(_, send)| {
            send.header.statement.kind == rtk_types::Kind::Result
                && send.header.statement.parent_request == Some(request)
        })
        .expect("the public transport sees the final result");
    let registered_generation = send.device_generation;
    // Stop after the final effect write, before processing the delivery can advance
    // the generation again for unrelated outbound messages.
    failpoints::set("executor.pb5", Action::Error);
    release.try_send(()).unwrap();
    let stopped = tokio::time::timeout(WAIT, task).await.unwrap().unwrap();
    failpoints::remove("executor.pb5");
    assert!(stopped.is_err());
    let committed_generation = bob
        .endpoint
        .device_state()
        .await
        .unwrap()
        .statement
        .generation;
    let accepted: rtk_proto::SendAccepted = broker
        .sequence_raw(bob.device, send.clone())
        .await
        .open()
        .unwrap();
    bob.endpoint
        .process_delivery(rtk_proto::Deliver {
            annotation: accepted.annotation,
            header: send.header,
            mls: send.mls,
        })
        .await
        .unwrap();
    let b = BrokerClient::start_bootstrap(bob.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    let result = EffectRunner::new(bob.endpoint.clone())
        .run(&b, space, request, &*system)
        .await
        .unwrap();
    b.close().await;
    assert!(matches!(result, rtk_sdk::EffectOutcome::Done { .. }));
    assert_eq!(
        fake.counts().requests,
        1,
        "resuming never repeats the effect"
    );
    a.close().await;
    drop(broker);
    assert_eq!(
        registered_generation, committed_generation,
        "a completed result registers the final rollback-sensitive generation"
    );
}

/// The broker shows `endpoint` a whole journal of `space` that holds `entries`.
async fn shows(
    pki: &Pki,
    endpoint: &rtk_sdk::Endpoint,
    (space, request): (SpaceId, RequestId),
    entries: Vec<rtk_proto::JournalEntry>,
) -> rtk_sdk::Result<()> {
    let nonce = endpoint.begin_evidence_replay(space).await?;
    let head = endpoint.replay_evidence(space, entries).await?;
    let proof = rtk_sdk::EvidenceHead {
        gaps: Default::default(),
        space,
        nonce,
        head,
        at: pki.now(),
        claims: [(request, Generation(1))].into(),
    };
    let proof = rtk_proto::Signed::sign(proof, &pki.broker).unwrap();
    endpoint.finish_evidence_replay(proof, None).await
}

/// A valid journal of `space` with this many entries and no attempt.
fn other_journal(space: SpaceId, request: RequestId, entries: u8) -> Vec<rtk_proto::JournalEntry> {
    let mut head = rtk_proto::JournalHead::genesis(rtk_proto::Scope::Space(space));
    (0..entries)
        .map(|n| {
            let event =
                rtk_proto::EvidenceEvent::ApprovalConsumption(rtk_proto::ApprovalConsumption {
                    approval: rtk_proto::ApprovalDigest([n; 32]),
                    request_id: request,
                    consumer: rtk_types::DeviceId::from_bytes([9; 16]),
                    time: Timestamp::UNIX_EPOCH,
                });
            let entry = rtk_proto::JournalEntry::after(
                &head,
                Generation(1),
                event.dedup_key().unwrap(),
                event.to_body().unwrap(),
            )
            .unwrap();
            head = entry.head();
            entry
        })
        .collect()
}

/// PRD §4.6, §7.7: a journal that does not hold what this device read there contradicts the space,
/// however long it is. A person can take it for an honest restore. Then the space goes on with what
/// was sent meanwhile, and the attempt that only the lost journal showed is an evidence gap.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_decides_about_a_replaced_evidence_journal() {
    let _guard = FAILPOINTS.lock().await;
    for (n, longer) in [true, false].into_iter().enumerate() {
        let pki = common::system_pki();
        let broker = pki.sqlite_broker();
        let seed = 3961 + 10 * n as u64;
        let alice = Member::enroll(&pki, seed, PrincipalKind::Human).await;
        let bob = Member::enroll(&pki, seed + 1, PrincipalKind::Human).await;
        introduce(&alice, &bob).await;
        let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
        let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
        a.connected(WAIT).await.unwrap();
        b.connected(WAIT).await.unwrap();
        let space = direct_space(&pki, &alice, &a, &bob).await;
        let request = effect_request(&alice, &[&bob], &a, space, NOTIFY_E3, 7).await;
        let runner = EffectRunner::new(bob.endpoint.clone());
        runner
            .claim(&b, space, request, Generation(1))
            .await
            .unwrap();
        let ca = TestCa::new();
        let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
        fake.queue(Disposition::DropAfter);
        let system = HttpSystem::new(
            loopback_network(&ca, pki.clock.clone(), &[port_of(&fake.effect_url())]),
            Limits::default(),
            e3_target(&fake),
        );
        let outcome = runner.run(&b, space, request, &system).await.unwrap();
        assert_eq!(outcome, EffectOutcome::OutcomeUnknown { reason: None });
        broker.replay_evidence(&bob.endpoint, space).await;
        let read = broker.evidence_entries(space).await.len();
        let of = (space, request);

        let other = other_journal(space, request, if longer { read as u8 + 2 } else { 0 });
        shows(&pki, &bob.endpoint, of, other.clone())
            .await
            .unwrap_err();
        let state = async || bob.endpoint.space_info(space).await.unwrap().state;
        assert_eq!(state().await, rtk_sdk::SpaceState::Contradicted);
        let (fork, seen) = bob
            .endpoint
            .trouble(space)
            .await
            .unwrap()
            .contradiction
            .unwrap();
        assert_eq!(
            (fork.kind.as_str(), seen),
            (rtk_sdk::EVIDENCE_CONFLICT, None)
        );
        assert!(matches!(
            fork.response,
            Some(rtk_sdk::ForkResponse::BrokerSuccession { .. })
        ));
        // It keeps reading, so nothing is missing when it goes on.
        let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
        let sent = alice
            .endpoint
            .send_text(space, thread, "sent while it was stopped".into());
        let sent = sent.await.unwrap();
        let seq = a.wait_accepted(sent, WAIT).await.unwrap();
        eventually(&bob.endpoint, || async {
            let inbox = bob.endpoint.inbox().await.unwrap();
            inbox.iter().any(|entry| entry.message.seq == seq)
        })
        .await;

        let what = rtk_sdk::Acknowledge::Contradiction(space);
        let proposal = bob.endpoint.propose_acknowledgment(what).await.unwrap();
        let shown = bob.endpoint.proposal(proposal).await.unwrap().text;
        assert!(shown.contains("go on in this space?"), "{shown}");
        bob.endpoint
            .confirm_recovery(proposal, common::confirmed(&bob, proposal).await)
            .await
            .unwrap();
        assert_eq!(state().await, rtk_sdk::SpaceState::Active);
        let present = other_journal(space, request, other.len() as u8 + 1);
        shows(&pki, &bob.endpoint, of, present).await.unwrap();
        assert_eq!(state().await, rtk_sdk::SpaceState::Active);
        let unknown = bob.endpoint.unknown_effects(Some(space)).await.unwrap();
        let effect = unknown.effects.iter().find(|e| e.request == request);
        assert!(effect.unwrap().evidence_gap, "longer: {longer}");
        let sent = bob.endpoint.send_text(space, thread, "going on".into());
        let sent = sent.await.unwrap();
        b.wait_accepted(sent, WAIT).await.unwrap();

        // The journal it took is the one that counts from now on.
        let former = broker.evidence_entries(space).await;
        shows(&pki, &bob.endpoint, of, former).await.unwrap_err();
        assert_eq!(state().await, rtk_sdk::SpaceState::Contradicted);
        assert_eq!(fake.counts().requests, 1);
        a.close().await;
        b.close().await;
    }
}

async fn authenticated_replay<P, J>(pki: &Pki, broker: &common::TestBroker<P, J>)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let alice = Member::enroll(pki, 3951, PrincipalKind::Human).await;
    let bob = Member::enroll(pki, 3952, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = direct_space(pki, &alice, &a, &bob).await;
    let request = effect_request(&alice, &[&bob], &a, space, NOTIFY_E3, 7).await;
    let runner = EffectRunner::new(bob.endpoint.clone());
    runner
        .claim(&b, space, request, Generation(1))
        .await
        .unwrap();
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
    let system = HttpSystem::new(
        loopback_network(&ca, pki.clock.clone(), &[port_of(&fake.effect_url())]),
        Limits::default(),
        e3_target(&fake),
    );
    assert!(matches!(
        runner.run(&b, space, request, &system).await.unwrap(),
        EffectOutcome::Done { .. }
    ));
    let nonce = bob.endpoint.begin_evidence_replay(space).await.unwrap();
    let mut head = rtk_proto::JournalHead::genesis(rtk_proto::Scope::Space(space));
    head.position = 1;
    head.hash = rtk_proto::EntryHash([7; 32]);
    let incomplete = rtk_proto::Signed::sign(
        rtk_sdk::EvidenceHead {
            gaps: Default::default(),
            space,
            nonce,
            head,
            at: pki.now(),
            claims: [(request, Generation(1))].into_iter().collect(),
        },
        &pki.broker,
    )
    .unwrap();
    assert_eq!(
        bob.endpoint
            .finish_evidence_replay(incomplete, None)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::OutcomeUnknown {
            reason: Some(UnknownReason::EvidenceGap)
        }
    );
    broker.replay_evidence(&bob.endpoint, space).await;
    let database = rusqlite::Connection::open(&bob.db).unwrap();
    let effect = rtk_crypto::effect_id(&space, &request, b"");
    for kind in ["attempt-copy", "recovered-attempt"] {
        let key: Vec<u8> = database
            .query_row(
                "SELECT key FROM sdk_records WHERE kind=?1 AND substr(key,1,32)=?2",
                rusqlite::params![kind, effect.as_bytes().as_slice()],
                |r| r.get(0),
            )
            .unwrap();
        let damaged = damage::DamagedBody::record_changed(
            &bob,
            kind,
            key,
            damage::alter_signature::<rtk_proto::AttemptRecord>,
        );
        let error = runner.known_attempts(space, request).await.unwrap_err();
        assert!(matches!(error, SdkError::Store(_)), "{kind}: {error:?}");
        damaged.lift();
        assert_eq!(
            runner.known_attempts(space, request).await.unwrap().len(),
            1
        );
    }
    let key: Vec<u8> = database
        .query_row(
            "SELECT key FROM sdk_records WHERE kind='recovered-attempt' AND substr(key,1,32)=?1",
            [effect.as_bytes().as_slice()],
            |r| r.get(0),
        )
        .unwrap();
    let damaged = damage::DamagedBody::record_changed(&bob, "recovered-attempt", key, |bytes| {
        let mut signed: rtk_proto::Signed<rtk_proto::AttemptRecord> =
            rtk_codec::from_slice(bytes).unwrap();
        signed.statement.request_id = RequestId::from_bytes([95; 16]);
        *bytes = rtk_codec::to_vec(&signed).unwrap();
    });
    let error = runner.attempt_records(space, request).await.unwrap_err();
    assert!(matches!(error, SdkError::Store(_)), "{error:?}");
    damaged.lift();
    assert_eq!(
        runner.attempt_records(space, request).await.unwrap().len(),
        1
    );
    let (key, outcome): (Vec<u8>, Vec<u8>) = database
        .query_row(
            "SELECT key,value FROM sdk_records WHERE kind='recovered-outcome'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let damaged = damage::DamagedBody::record_changed(
        &bob,
        "recovered-outcome",
        key,
        damage::alter_signature::<rtk_proto::OutcomeRecord>,
    );
    let error = runner.run(&b, space, request, &system).await.unwrap_err();
    assert!(matches!(error, SdkError::Store(_)), "{error:?}");
    damaged.lift();
    assert!(matches!(
        runner.run(&b, space, request, &system).await.unwrap(),
        EffectOutcome::Done { .. }
    ));
    let key = [space.as_bytes().as_slice(), request.as_bytes()].concat();
    let damaged = damage::DamagedBody::record_changed(&bob, "attempt", key, |bytes| {
        let at = bytes
            .windows(outcome.len())
            .position(|b| b == outcome)
            .unwrap();
        let mut altered = outcome.clone();
        damage::alter_signature::<rtk_proto::OutcomeRecord>(&mut altered);
        bytes.splice(at..at + outcome.len(), altered);
    });
    let error = runner.attempts(space, request).await.unwrap_err();
    assert!(matches!(error, SdkError::Store(_)), "{error:?}");
    damaged.lift();
    assert_eq!(runner.attempts(space, request).await.unwrap().len(), 1);
    assert!(matches!(
        runner.run(&b, space, request, &system).await.unwrap(),
        EffectOutcome::Done { .. }
    ));
    assert_eq!(fake.counts().requests, 1);
    // Revoking the original executor cannot erase the attempts a replacement must consult.
    use rtk_crypto::KeyStore;
    let key = bob
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let removal = rtk_proto::Signed::sign(
        rtk_identity::DeviceSetRemoval {
            ground: None,
            principal: bob.principal,
            device: bob.device,
            removed_at: pki.now(),
        },
        &key,
    )
    .unwrap();
    alice
        .endpoint
        .record_device_removal(removal, key.verifying_key())
        .await
        .unwrap();
    broker.replay_evidence(&alice.endpoint, space).await;
    assert_eq!(
        EffectRunner::new(alice.endpoint.clone())
            .known_attempts(space, request)
            .await
            .unwrap()
            .len(),
        1
    );
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn authenticated_evidence_replay_on_sqlite() {
    let _serial = FAILPOINTS.lock().await;
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    authenticated_replay(&pki, &broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn authenticated_evidence_replay_on_postgresql() {
    let _serial = FAILPOINTS.lock().await;
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    authenticated_replay(&pki, &broker).await;
}

const BOUNDARIES: [&str; 5] = [
    "executor.pb1",
    "executor.pb2",
    "executor.pb3",
    "executor.pb4",
    "executor.pb5",
];

fn e2_target(fake: &ExternalFake) -> EffectTarget {
    EffectTarget {
        effect_url: fake.effect_url(),
        lookup_url: Some(fake.outcome_url("")),
        declaration: ExternalDeclaration {
            durable_external_keys: true,
            external_lookup: true,
            external_retention: DurationMs::from_days(30),
            duplicate_tolerant: false,
        },
    }
}

/// Alice asks for one charge; Bob holds the request once it passed his validation pipeline.
async fn charge_request(
    alice: &Member,
    bob: &Member,
    a: &BrokerClient,
    space: SpaceId,
    amount: u32,
) -> RequestId {
    effect_request(alice, &[bob], a, space, CHARGE_E2, amount).await
}

/// Alice asks for one `op` effect; every member of `holders` holds the request once it passed
/// their validation pipeline.
async fn effect_request(
    alice: &Member,
    holders: &[&Member],
    a: &BrokerClient,
    space: SpaceId,
    op: &str,
    amount: u32,
) -> RequestId {
    let audience = Audience::ThreadSubscribers;
    effect_request_to(alice, holders, a, space, op, amount, audience).await
}

async fn effect_request_to(
    alice: &Member,
    holders: &[&Member],
    a: &BrokerClient,
    space: SpaceId,
    op: &str,
    amount: u32,
    audience: Audience,
) -> RequestId {
    let info = alice.endpoint.space_info(space).await.unwrap();
    let capability = alice
        .endpoint
        .grant_capability(
            space,
            alice.endpoint.device_key(),
            BTreeSet::from([Right::new(op).unwrap()]),
            DurationMs::from_mins(30),
        )
        .await
        .unwrap();
    let (id, request) = alice
        .endpoint
        .request(RequestSpec {
            space,
            thread: info.main_thread,
            op: op.into(),
            args: rtk_codec::to_vec(&amount).unwrap(),
            capability,
            deadline: alice
                .endpoint
                .now()
                .saturating_add(DurationMs::from_hours(1)),
            parent: None,
            audience,
            wake: WakeLevel::Normal,
            wake_targets: holders.iter().map(|m| m.principal).collect(),
        })
        .await
        .unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    for holder in holders {
        eventually(&holder.endpoint, || async {
            holder
                .endpoint
                .inbox()
                .await
                .unwrap()
                .iter()
                .any(|entry| entry.message.seq == seq && entry.kind == rtk_types::Kind::Request)
        })
        .await;
    }
    request
}

/// The PB1–PB5 schedule against one broker: for each boundary a fresh request, a crash there
/// (the failpoint fires, the client goes away and the endpoint is reopened from its database),
/// then the same run resumes from the local attempt log.
async fn crash_at_each_boundary<P, J>(pki: &Pki, broker: &common::TestBroker<P, J>)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    broker.serve_evidence();
    let ca = TestCa::new();
    let fake = ExternalFake::start(
        &ca,
        ExternalMode::Conforming {
            retention: Duration::from_secs(30 * 24 * 3600),
        },
    )
    .await;
    let network = loopback_network(&ca, pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let target = e2_target(&fake);
    let system = HttpSystem::new(network.clone(), Limits::default(), target.clone());
    let alice = Member::enroll(pki, 41, PrincipalKind::Human).await;
    let mut bob = Member::enroll(pki, 42, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let mut b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = direct_space(pki, &alice, &a, &bob).await;

    for (index, boundary) in BOUNDARIES.iter().enumerate() {
        let request = charge_request(&alice, &bob, &a, space, 100 + index as u32).await;
        let runner = EffectRunner::new(bob.endpoint.clone());
        runner
            .claim(&b, space, request, Generation(1))
            .await
            .unwrap();
        let before = fake.counts();

        failpoints::set(boundary, Action::Error);
        let crashed = runner.run(&b, space, request, &system).await;
        failpoints::remove(boundary);
        assert!(
            crashed.is_err(),
            "{boundary}: the run stops at the boundary"
        );

        // Restart: the process state is gone; the database and key store remain.
        b.close().await;
        bob.reopen(pki).await;
        broker.replay_evidence(&bob.endpoint, space).await;
        bob.endpoint.complete_resync().await.unwrap();
        b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
        b.connected(WAIT).await.unwrap();
        let runner = EffectRunner::new(bob.endpoint.clone());
        let outcome = runner.run(&b, space, request, &system).await.unwrap();
        let EffectOutcome::Done { result, .. } = outcome else {
            panic!("{boundary}: the effect completes, got {outcome:?}");
        };
        let after = fake.counts();
        assert_eq!(
            after.performed - before.performed,
            1,
            "{boundary}: exactly one effect"
        );
        assert_eq!(after.duplicates, 0, "{boundary}: no duplicate");
        // The requester sees the sequenced result.
        eventually(&alice.endpoint, || async {
            alice.endpoint.request_result(space, request).await.unwrap()
                == Some(ResultStatus::Completed)
        })
        .await;
        assert_eq!(result.space, space);
        // Running it again changes nothing.
        let again = runner.run(&b, space, request, &system).await.unwrap();
        assert!(matches!(again, EffectOutcome::Done { .. }));
        assert_eq!(fake.counts().performed, after.performed);
    }
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_e2_effect_crashed_at_each_boundary_happens_exactly_once_on_sqlite() {
    let _serial = FAILPOINTS.lock().await;
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    crash_at_each_boundary(&pki, &broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_e2_effect_crashed_at_each_boundary_happens_exactly_once_on_postgresql() {
    let _serial = FAILPOINTS.lock().await;
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    crash_at_each_boundary(&pki, &broker).await;
}

fn e3_target(fake: &ExternalFake) -> EffectTarget {
    EffectTarget {
        effect_url: fake.effect_url(),
        lookup_url: None,
        declaration: ExternalDeclaration {
            durable_external_keys: false,
            external_lookup: false,
            external_retention: DurationMs::ZERO,
            duplicate_tolerant: false,
        },
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_e3_at_most_once_effect_is_never_retried_silently_after_a_crash() {
    let _serial = FAILPOINTS.lock().await;
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
    let network = loopback_network(&ca, pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let target = e3_target(&fake);
    let system = HttpSystem::new(network.clone(), Limits::default(), target.clone());
    let alice = Member::enroll(&pki, 51, PrincipalKind::Human).await;
    let mut bob = Member::enroll(&pki, 52, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let mut b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = direct_space(&pki, &alice, &a, &bob).await;

    // AT-CAN-04: at PB1 the attempt was never journaled, so it proceeds; at PB2 and PB3 the
    // call is not provably absent, so the step is `outcome-unknown` for the reconciler and the
    // external system sees no second call; at PB4 and PB5 the outcome was recorded.
    let expected = [
        ("executor.pb1", true, 1),
        ("executor.pb2", false, 0),
        ("executor.pb3", false, 1),
        ("executor.pb4", true, 1),
        ("executor.pb5", true, 1),
    ];
    for (index, (boundary, done, calls)) in expected.into_iter().enumerate() {
        let request =
            effect_request(&alice, &[&bob], &a, space, NOTIFY_E3, 200 + index as u32).await;
        let runner = EffectRunner::new(bob.endpoint.clone());
        runner
            .claim(&b, space, request, Generation(1))
            .await
            .unwrap();
        let before = fake.counts().requests;
        failpoints::set(boundary, Action::Error);
        assert!(runner.run(&b, space, request, &system).await.is_err());
        failpoints::remove(boundary);
        b.close().await;
        bob.reopen(&pki).await;
        broker.replay_evidence(&bob.endpoint, space).await;
        bob.endpoint.complete_resync().await.unwrap();
        b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
        b.connected(WAIT).await.unwrap();
        let runner = EffectRunner::new(bob.endpoint.clone());
        let outcome = runner.run(&b, space, request, &system).await.unwrap();
        assert_eq!(
            matches!(outcome, EffectOutcome::Done { .. }),
            done,
            "{boundary}: {outcome:?}"
        );
        if !done {
            assert_eq!(outcome, EffectOutcome::OutcomeUnknown { reason: None });
            // Asking again never re-executes it.
            assert_eq!(
                runner.run(&b, space, request, &system).await.unwrap(),
                EffectOutcome::OutcomeUnknown { reason: None }
            );
        }
        let attempts = runner.attempt_records(space, request).await.unwrap();
        let attempt = &attempts.last().unwrap().statement;
        let claims = bob
            .endpoint
            .effect_receipts(space, attempt.attempt_id)
            .await
            .unwrap();
        assert_eq!(claims.len(), usize::from(!done), "{boundary}");
        if !done {
            assert_eq!(
                claims[0].statement.kind(),
                rtk_proto::ReceiptKind::OutcomeUnknown
            );
            assert_eq!(
                claims[0].statement.issuer(),
                rtk_proto::Issuer::Device(bob.device)
            );
        }
        assert_eq!(fake.counts().requests - before, calls, "{boundary}");
    }
    assert_eq!(fake.counts().duplicates, 0);
    a.close().await;
    b.close().await;
}

/// §12.9, F3: the operator's list says what an agent executes for others. What the agent asks of
/// its own endpoint runs without being listed. What it carries for a delegate does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_executes_its_own_request_and_not_its_delegates_unlisted_one() {
    let _serial = FAILPOINTS.lock().await;
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
    let network = loopback_network(&ca, pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let system = HttpSystem::new(network, Limits::default(), e3_target(&fake));
    let feeds = pki.feeds(1);
    let held = rtk_types::KeyCustody::PrincipalHeld;
    let agent = Member::enroll_undecided(&pki, 61, PrincipalKind::Agent, feeds, held, false).await;
    agent
        .endpoint
        .set_agent_policy(rtk_policy::AgentConsentPolicy {
            own_org: Some(pki.org),
            ..Default::default()
        })
        .await
        .unwrap();
    agent.endpoint.install_reference_consent().await.unwrap();
    let client = BrokerClient::start(agent.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let space = agent
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let runner = EffectRunner::new(agent.endpoint.clone());

    let own = effect_request(&agent, &[], &client, space, NOTIFY_E3, 1).await;
    runner
        .claim(&client, space, own, Generation(1))
        .await
        .unwrap();
    let outcome = runner.run(&client, space, own, &system).await.unwrap();
    assert!(matches!(outcome, EffectOutcome::Done { .. }), "{outcome:?}");

    // A delegate acts within what its member may do itself (§12.5), and starting a request is a right
    // of its own: both let this request through, so that only the list is left to stop it.
    let role = rtk_sdk::RoleWrite {
        role: "pager".into(),
        expected: Generation(0),
        rights: [Right::new(NOTIFY_E3).unwrap()].into(),
        constraints: Default::default(),
        holders: [agent.principal].into(),
        parents: Vec::new(),
        expires: None,
        reason: "it pages for us".into(),
        stop: Default::default(),
    };
    let role = agent
        .endpoint
        .write_role(space, role, rtk_sdk::RoleMutation::Create)
        .await
        .unwrap();
    client.wait_accepted(role, WAIT).await.unwrap();
    let capability = agent
        .endpoint
        .grant_capability(
            space,
            agent.endpoint.device_key(),
            [NOTIFY_E3, "request:root"]
                .map(|right| Right::new(right).unwrap())
                .into(),
            DurationMs::from_mins(30),
        )
        .await
        .unwrap();
    let delegate = agent.endpoint.delegate(rtk_sdk::DelegateContext::new(
        rtk_types::PrincipalId::from_bytes([73; 16]),
        rtk_policy::CapabilityToken::from_bytes(capability.0.clone()).unwrap(),
        agent.endpoint.device_key(),
        // A local delegate: a bearer credential never carries an outside operation (§17.4).
        false,
        RequestId::from_bytes([74; 16]),
    ));
    let (id, carried) = delegate
        .request(
            RequestId::from_bytes([75; 16]),
            RequestSpec {
                space,
                thread: agent.endpoint.space_info(space).await.unwrap().main_thread,
                op: NOTIFY_E3.into(),
                args: rtk_codec::to_vec(&2u32).unwrap(),
                capability,
                deadline: agent
                    .endpoint
                    .now()
                    .saturating_add(DurationMs::from_hours(1)),
                parent: None,
                audience: Audience::ThreadSubscribers,
                wake: WakeLevel::None,
                wake_targets: BTreeSet::new(),
            },
        )
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    let declined = match runner.claim(&client, space, carried, Generation(1)).await {
        Ok(_) => runner
            .run(&client, space, carried, &system)
            .await
            .unwrap_err(),
        Err(error) => error,
    };
    assert_eq!(declined.outcome(), Outcome::DeclinedByExecutor);
    assert_eq!(fake.counts().requests, 1);
    client.close().await;
}

/// A team space where Bob and Carol both hold Alice's requests; Carol is the replacement.
/// What happens between the first executor's end and the work of its replacement.
#[derive(Clone, Copy, PartialEq)]
enum Between {
    Nothing,
    /// The first executor recorded the outcome before it stopped.
    Recorded,
    /// The answer to the first lookup is lost.
    LostLookup,
    /// Before anybody takes the request, the replacement misses a limit on another one for good, is let
    /// into the space again and takes this one up no more.
    RefusedFirst,
    /// The replacement misses a limit on the request for good and is let into the space again.
    Return,
    /// The same, and the first executor died before its call.
    ReturnUncalled,
}
impl Between {
    fn returns(self) -> bool {
        matches!(self, Between::Return | Between::ReturnUncalled)
    }
}

async fn takeover(
    op: &str,
    target: impl Fn(&ExternalFake) -> EffectTarget,
    mode: ExternalMode,
    between: Between,
) {
    // The clock starts behind real time so leases can expire without running ahead of the
    // system clock OpenMLS checks lifetimes against.
    let start = SystemClock.now().as_millis() - DurationMs::from_mins(30).as_millis();
    let clock = ManualClock::new(Timestamp::from_millis(start));
    let pki = Pki::new(Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    takeover_at(&pki, &clock, &broker, op, target, mode, between).await;
}

/// Keep a copy of a POST in transit across takeover (§10.4).
struct DelayedCopy<'a> {
    system: &'a HttpSystem,
    sent: std::sync::OnceLock<(rtk_sdk::EffectPermit, Vec<u8>)>,
}
impl rtk_sdk::ExternalSystem for DelayedCopy<'_> {
    fn declaration(&self) -> ExternalDeclaration {
        self.system.declaration()
    }
    fn target(&self) -> &str {
        self.system.target()
    }
    async fn call(
        &self,
        permit: &rtk_sdk::EffectPermit,
        op: &str,
        args: &[u8],
    ) -> rtk_sdk::CallResult {
        self.sent.set((*permit, args.to_vec())).unwrap();
        self.system.call(permit, op, args).await
    }
    async fn lookup(&self, permit: &rtk_sdk::EffectPermit) -> rtk_sdk::LookupAnswer {
        self.system.lookup(permit).await
    }
}

async fn takeover_at<P, J>(
    pki: &Pki,
    clock: &ManualClock,
    broker: &common::TestBroker<P, J>,
    op: &str,
    target: impl Fn(&ExternalFake) -> EffectTarget,
    mode: ExternalMode,
    between: Between,
) where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let transient_lookup = between == Between::LostLookup;
    if op == CHARGE_E2 {
        broker.serve_evidence();
    }
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, mode).await;
    let port = broker.listen_wss(&ca).await;
    let network = loopback_network(&ca, pki.clock.clone(), &[port, port_of(&fake.effect_url())]);
    let destination = rtk_net::Destination::parse(&format!("wss://127.0.0.1:{port}/")).unwrap();
    let connector =
        || rtk_sdk::WssConnector::new(network.clone(), destination.clone(), Limits::default());
    let target = target(&fake);
    let system = HttpSystem::new(network.clone(), Limits::default(), target.clone());
    let alice = Member::enroll(pki, 55, PrincipalKind::Human).await;
    let bob = Member::enroll(pki, 56, PrincipalKind::Agent).await;
    let mut carol = Member::enroll(pki, 57, PrincipalKind::Agent).await;
    introduce(&alice, &bob).await;
    introduce(&alice, &carol).await;
    introduce(&bob, &carol).await;
    let a = BrokerClient::start(alice.endpoint.clone(), connector());
    let b = BrokerClient::start(bob.endpoint.clone(), connector());
    let mut c = BrokerClient::start(carol.endpoint.clone(), connector());
    for client in [&a, &b, &c] {
        client.connected(WAIT).await.unwrap();
    }
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    common::join(pki, &alice, &a, &bob, space).await;
    common::join(pki, &alice, &a, &carol, space).await;
    // Bob saw Carol join; his agent policy acknowledges the growth before he sends again.
    let epoch = alice.endpoint.space_info(space).await.unwrap().epoch;
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().epoch == epoch
    })
    .await;
    bob.endpoint
        .acknowledge_membership(space, None)
        .await
        .unwrap();
    let request = effect_request(&alice, &[&bob, &carol], &a, space, op, 7).await;

    let mut others = Vec::new();
    if between == Between::RefusedFirst {
        for amount in 8..11 {
            others.push(effect_request(&alice, &[&bob, &carol], &a, space, op, amount).await);
        }
        // The device itself held a lease but never started this effect.
        // After expiry, the complete listing no longer includes the claim.
        if op == CHARGE_E2 {
            EffectRunner::new(carol.endpoint.clone())
                .claim(&c, space, others[1], Generation(1))
                .await
                .unwrap();
        }
        c.close().await;
        if op == CHARGE_E2 {
            clock.advance(DurationMs::from_mins(11));
            for member in [&alice, &bob, &carol] {
                member.endpoint.apply_feeds(pki.feeds(2)).await.unwrap();
            }
        }
        miss_a_limit(pki, broker, (&alice, &a), &carol, (space, others[0])).await;
        c = BrokerClient::start(carol.endpoint.clone(), connector());
        c.connected(WAIT).await.unwrap();
        let_in_again((&alice, &a), &carol, space).await;
        released(&carol, space).await;
        // Carol speaks for herself, and Alice reads that nobody knows what became of it.
        for refused in others.iter().copied().chain([request]) {
            eventually(&alice.endpoint, || async {
                assert!(carol.endpoint.next_dispatch().await.unwrap().is_none());
                carol.endpoint.drive_rejoin(&c).await.unwrap();
                answer(&alice, space, refused).await.is_some()
            })
            .await;
            assert_eq!(answer(&alice, space, refused).await, UNKNOWN);
            assert_eq!(outcome_of(&alice, space, refused).await, UNKNOWN);
        }
        // Of the first the journal says nothing. For the second the server marks that something is missing
        // from the journal, and of the third a person says that it is done.
        broker.mark_evidence_gap(others[1]);
        let done = Resolution::ConfirmedDone;
        reconcile(&alice, &a, space, others[2], done).await.unwrap();
        let epoch = alice.endpoint.space_info(space).await.unwrap().epoch;
        eventually(&bob.endpoint, || async {
            bob.endpoint.space_info(space).await.unwrap().epoch == epoch
        })
        .await;
        let growth = bob.endpoint.acknowledge_membership(space, None);
        growth.await.unwrap();
    }

    // Bob claims and runs; he dies after the call and before recording its outcome.
    let runner = EffectRunner::new(bob.endpoint.clone());
    runner
        .claim(&b, space, request, Generation(1))
        .await
        .unwrap();
    let delayed = DelayedCopy {
        system: &system,
        sent: Default::default(),
    };
    let fenced = op == CHARGE_E2 && between == Between::Nothing;
    if fenced {
        fake.require_generation(Generation(1));
    }
    let mut b = Some(b);
    if transient_lookup {
        b.take().unwrap().close().await;
        crash_executor(
            (&bob, pki.now()),
            (space, request),
            (&ca, port),
            &target,
            &broker.evidence_entries(space).await,
            "executor.pb3",
            false,
        )
        .await;
        broker.replay_evidence(&carol.endpoint, space).await;
    } else {
        let end = match between {
            Between::ReturnUncalled => "executor.pb2",
            Between::Recorded => "executor.pb4",
            _ => "executor.pb3",
        };
        failpoints::set(end, Action::Error);
        let sent = b.as_ref().unwrap();
        let stopped = if fenced {
            runner.run(sent, space, request, &delayed).await
        } else {
            runner.run(sent, space, request, &system).await
        };
        assert!(stopped.is_err());
        failpoints::remove(end);
    }
    let performed = u64::from(between != Between::ReturnUncalled);
    assert_eq!(fake.counts().performed, performed);
    let mut replacement = EffectRunner::new(carol.endpoint.clone());
    // Carol has Bob's sealed attempt copy.
    eventually(&carol.endpoint, || async {
        replacement
            .known_attempts(space, request)
            .await
            .unwrap()
            .len()
            == 1
    })
    .await;
    if let Some(b) = b {
        b.close().await;
    }

    if between.returns() {
        c.close().await;
        miss_a_limit(pki, broker, (&alice, &a), &carol, (space, request)).await;
        c = BrokerClient::start(carol.endpoint.clone(), connector());
        c.connected(WAIT).await.unwrap();
        let_in_again((&alice, &a), &carol, space).await;
        // Bob is back for a moment and says what the state is, but does not go on with his work.
        let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
        released(&carol, space).await;
        b.close().await;
    }

    // Bob's lease runs out; Carol takes the claim at the next fencing generation.
    clock.advance(DurationMs::from_mins(11));
    let position = if between == Between::RefusedFirst && op == CHARGE_E2 {
        3
    } else {
        2
    };
    carol
        .endpoint
        .apply_feeds(pki.feeds(position))
        .await
        .unwrap();
    if between == Between::RefusedFirst {
        // Bob's claim of the one he began lapsed. Whatever Alice reads of the journal, before the requests are
        // over and after, she is not told to ask for one of them again.
        eventually(&alice.endpoint, || async {
            let seen = alice.endpoint.request_snapshot(space, request).await;
            seen.unwrap().unwrap().claim.is_some()
        })
        .await;
        for cancelled in [false, true] {
            for asked in others.iter().copied().filter(|_| cancelled) {
                let cancel = rtk_delivery::SafetyCommand::Cancel {
                    request: asked,
                    cleanup: Vec::new(),
                    reason: "nobody knows".into(),
                };
                let cancel = alice.endpoint.safety_control(space, cancel).await.unwrap();
                a.wait_accepted(cancel, WAIT).await.unwrap();
                assert_ne!(outcome_of(&alice, space, asked).await, STALE);
            }
            clock.advance(DurationMs::from_secs(1));
            a.synchronize_evidence(space).await.unwrap();
            alice.endpoint.drive_rejoin(&a).await.unwrap();
            for asked in others.iter().copied() {
                assert_ne!(outcome_of(&alice, space, asked).await, STALE);
                assert_eq!(answer(&alice, space, asked).await, UNKNOWN);
            }
            assert_eq!(outcome_of(&alice, space, request).await, UNKNOWN);
        }
    }
    replacement
        .claim(&c, space, request, Generation(2))
        .await
        .unwrap();
    if fenced {
        use rtk_sdk::{CallResult, ExternalSystem};
        fake.require_generation(Generation(2));
        let (permit, args) = delayed.sent.get().unwrap();
        assert_eq!(permit.claim_generation, Generation(1));
        let stale = system.call(permit, op, args).await;
        assert!(matches!(
            stale,
            CallResult::Refused(ExternalResponse {
                status: Some(403),
                ..
            })
        ));
        assert_eq!(fake.counts().requests, 2);
        assert_eq!(fake.counts().replayed, 0, "fencing precedes key replay");
    }
    if transient_lookup {
        broker.replay_evidence(&carol.endpoint, space).await;
        let unknown = replacement
            .run(&c, space, request, &LoseLookup(&system))
            .await
            .unwrap();
        assert!(matches!(unknown, EffectOutcome::OutcomeUnknown { .. }));
        assert_eq!(fake.counts().lookups, 1);
        c.close().await;
        carol.reopen(pki).await;
        broker.replay_evidence(&carol.endpoint, space).await;
        carol.endpoint.complete_resync().await.unwrap();
        c = BrokerClient::start(carol.endpoint.clone(), connector());
        c.connected(WAIT).await.unwrap();
        replacement = EffectRunner::new(carol.endpoint.clone());
    }
    if between == Between::ReturnUncalled {
        broker.replay_evidence(&carol.endpoint, space).await;
    }
    let outcome = replacement.run(&c, space, request, &system).await.unwrap();
    if between == Between::Recorded {
        // The sealed details may not have come here. The key finds the answer then.
        let EffectOutcome::Done { response, result } = outcome else {
            panic!("{outcome:?}")
        };
        assert_eq!(response.body, br#"{"outcome":1}"#);
        assert_eq!(fake.counts().requests, 1);
        let told = delivered(&alice, space, request, result).await;
        assert_eq!(told.status, ResultStatus::Completed);
        assert!(!told.output_unavailable);
        assert_eq!(told.output, br#"{"outcome":1}"#);
        a.close().await;
        c.close().await;
        return;
    }
    let repeated = op == CHARGE_E2 && mode == ExternalMode::NonConforming;
    assert_eq!(fake.counts().performed, performed + u64::from(repeated));
    assert_eq!(fake.counts().duplicates, u64::from(repeated));
    if between.returns() {
        let given = carol.endpoint.next_dispatch().await.unwrap();
        assert!(given.is_none(), "{given:?}");
        assert_ne!(answer(&alice, space, request).await, STALE);
    }
    match op {
        _ if between == Between::ReturnUncalled => {
            // The other system knows nothing of it. That is no leave to try again for a request that
            // may have been withdrawn, and a reconciler says what holds.
            assert_eq!(outcome, EffectOutcome::OutcomeUnknown { reason: None });
            assert_eq!(fake.counts().lookups, 1);
            let not_done = Resolution::ConfirmedNotDone;
            reconcile(&alice, &a, space, request, not_done)
                .await
                .unwrap();
            // Now Carol answers. Asked again, it would be another effect.
            eventually(&alice.endpoint, || async {
                assert!(carol.endpoint.next_dispatch().await.unwrap().is_none());
                answer(&alice, space, request).await.is_some()
            })
            .await;
            assert_eq!(answer(&alice, space, request).await, UNKNOWN);
            assert_eq!(outcome_of(&alice, space, request).await, UNKNOWN);
            let refused = replacement.run(&c, space, request, &system).await;
            assert!(!matches!(refused, Ok(EffectOutcome::Done { .. })));
            assert_eq!(fake.counts().requests, 0);
        }
        CHARGE_E2 => {
            // E2: the same `ext_key` finds the outcome by lookup, and Carol completes it.
            assert!(matches!(outcome, EffectOutcome::Done { .. }));
            assert_eq!(fake.counts().lookups, if transient_lookup { 2 } else { 1 });
            if transient_lookup {
                assert!(matches!(
                    replacement.run(&c, space, request, &system).await.unwrap(),
                    EffectOutcome::Done { .. }
                ));
                assert_eq!(fake.counts().performed, 1);
                assert_eq!(fake.counts().lookups, 2);
            }
            eventually(&alice.endpoint, || async {
                alice.endpoint.request_result(space, request).await.unwrap()
                    == Some(ResultStatus::Completed)
            })
            .await;
            // Neither claimant asked for an explanation before running.
            // The result delivered to the sender carries the same count as
            // the replacement's durable log, including after a negative GET.
            assert_eq!(
                replacement.duplicates(space, request).await.unwrap(),
                u64::from(repeated)
            );
            let message = alice.endpoint.request_trace_message(request).await.unwrap();
            let report = alice
                .endpoint
                .explain_message(message, false, Some(request))
                .await
                .unwrap();
            let Some(rtk_explain::explain::Item::Request(detail)) = report.detail() else {
                panic!("request detail missing")
            };
            assert_eq!(detail.possible_duplicates, u64::from(repeated));
            if repeated {
                use rtk_testkit::ExternalRequest::{Lookup, Send};
                assert!(
                    matches!(fake.requests().as_slice(), [Send(Some(a)), Lookup(b), Send(Some(c))] if a == b && b == c)
                );
                a.close().await;
                c.close().await;
                return;
            }
            broker.replay_evidence(&carol.endpoint, space).await;
            let attempts = replacement.attempt_records(space, request).await.unwrap();
            let outcomes = replacement.outcome_records(space, request).await.unwrap();
            assert_eq!((attempts.len(), outcomes.len()), (1, 1));
            let attempt = &attempts[0].statement;
            let outcome = outcomes[0].verify(&carol.endpoint.device_key()).unwrap();
            assert_eq!(
                (attempt.executor, attempt.claim_generation),
                (bob.device, Generation(1))
            );
            assert_eq!(
                (outcome.executor, outcome.claim_generation),
                (carol.device, Generation(2))
            );
            assert_eq!(outcome.attempt_id, attempt.attempt_id);
            assert_eq!(outcome.status, rtk_proto::OutcomeStatus::Done);
        }
        _ => {
            // E3 `at-most-once`: Bob's journaled attempt has no outcome, so the step is
            // `outcome-unknown` for the reconciler; Carol never calls again. Where the server
            // shows no journal, his sealed copy does not replace it: `evidence-gap`.
            let shown = between.returns() || between == Between::RefusedFirst;
            let reason = (!shown).then_some(UnknownReason::EvidenceGap);
            assert_eq!(outcome, EffectOutcome::OutcomeUnknown { reason });
            assert_eq!(fake.counts().requests, 1);
        }
    }
    a.close().await;
    c.close().await;
}

const UNKNOWN: Option<Outcome> = Some(Outcome::OutcomeUnknown { reason: None });
const STALE: Option<Outcome> = Some(Outcome::EpochStale);
/// What `alice` reads of her `request`.
async fn outcome_of(alice: &Member, space: SpaceId, request: RequestId) -> Option<Outcome> {
    let seen = alice.endpoint.request_snapshot(space, request).await;
    seen.unwrap().unwrap().outcome
}

/// What became of `alice`'s `request` by the word of whoever answered it, or nothing.
async fn answer(alice: &Member, space: SpaceId, request: RequestId) -> Option<Outcome> {
    let seen = alice.endpoint.request_snapshot(space, request).await;
    let work = seen.unwrap().unwrap().message;
    match alice.endpoint.request_result(space, request).await.unwrap() {
        Some(ResultStatus::Failed(outcome)) => Some(outcome),
        Some(ResultStatus::Completed) => None,
        None => alice.endpoint.denial(work?).await.unwrap(),
    }
}

/// Alice limits `request`, and `device`, whose client is stopped, goes on without having read that. Then
/// somebody joins, so no copy closes the gap any more.
async fn miss_a_limit<P, J>(
    pki: &Pki,
    broker: &common::TestBroker<P, J>,
    (alice, a): (&Member, &BrokerClient),
    device: &Member,
    (space, request): (SpaceId, RequestId),
) where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    broker.serve_evidence();
    let limits = [rtk_policy::Constraint::Named("not any more".into())].into();
    let less = alice
        .endpoint
        .add_request_constraints(space, request, limits);
    let missing = a.wait_accepted(less.await.unwrap(), WAIT).await.unwrap();
    let dave = Member::enroll(pki, 58, PrincipalKind::Human).await;
    introduce(alice, &dave).await;
    introduce(device, &dave).await;
    let d = BrokerClient::start(dave.endpoint.clone(), broker.connector());
    d.connected(WAIT).await.unwrap();
    common::join(pki, alice, a, &dave, space).await;
    d.close().await;
    let from = device.endpoint.space_info(space).await.unwrap().cursor;
    for mut item in broker.log(space).await {
        let seq = item.annotation.statement.seq;
        if seq > from {
            if seq == missing {
                item.mls.clear();
            }
            device.endpoint.process_delivery(item).await.unwrap();
        }
    }
    common::confirm_growth(device, space).await;
}

/// `device` is let in again after that.
async fn let_in_again((alice, a): (&Member, &BrokerClient), device: &Member, space: SpaceId) {
    eventually(&device.endpoint, || async {
        let asked = device.endpoint.rejoin_request(space, alice.principal);
        asked.await.is_ok()
    })
    .await;
    let request = device.endpoint.rejoin_request(space, alice.principal);
    let pending = alice.endpoint.readmit(request.await.unwrap()).await;
    let pending = pending.unwrap();
    a.wait_accepted(pending.commit, WAIT).await.unwrap();
    eventually(&device.endpoint, || async {
        let info = device.endpoint.space_info(space).await.unwrap();
        info.state == rtk_sdk::SpaceState::Contradicted
    })
    .await;
    let welcome = alice.endpoint.welcome(pending).await.unwrap();
    device.endpoint.accept_welcome(welcome).await.unwrap();
    common::confirm_growth(device, space).await;
}

/// Somebody who lacks nothing agreed with the state `device` was handed, and it works again.
async fn released(device: &Member, space: SpaceId) {
    eventually(&device.endpoint, || async {
        !device.endpoint.space_info(space).await.unwrap().agents_held
    })
    .await;
}

const KEEPS_KEYS: ExternalMode = ExternalMode::Conforming {
    retention: Duration::from_secs(30 * 24 * 3600),
};

/// Asked again, the charge would be another effect with another key, which the other system does not
/// recognize. So the outcome of the first is looked up although the request is old (§10.3, §10.4).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_executor_that_returned_finds_an_e2_outcome_without_duplicating_it() {
    let _serial = FAILPOINTS.lock().await;
    let between = Between::Return;
    Box::pin(takeover(CHARGE_E2, e2_target, KEEPS_KEYS, between)).await;
}

/// A device that was let in again takes up nothing old, and cannot say what others did. So nobody is told
/// to ask for an effect outside again, whatever is known of it, and each happens once at most (§10.3).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_is_told_to_ask_for_an_effect_outside_again() {
    let _serial = FAILPOINTS.lock().await;
    let first = Between::RefusedFirst;
    Box::pin(takeover(CHARGE_E2, e2_target, KEEPS_KEYS, first)).await;
    let forgets = ExternalMode::NonConforming;
    Box::pin(takeover(NOTIFY_E3, e3_target, forgets, first)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_executor_that_returned_hands_an_unknown_e3_outcome_to_the_reconciler() {
    let _serial = FAILPOINTS.lock().await;
    let (mode, between) = (ExternalMode::NonConforming, Between::Return);
    Box::pin(takeover(NOTIFY_E3, e3_target, mode, between)).await;
}

/// A device that was let in again reads what others did before it answers for an old request. Removed
/// before it has, it is told nothing more about the space, and does not go on asking.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_device_asks_for_no_more_evidence() {
    let pki = Pki::new(Arc::new(SystemClock));
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 55, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 56, PrincipalKind::Agent).await;
    let carol = Member::enroll(&pki, 57, PrincipalKind::Agent).await;
    introduce(&alice, &bob).await;
    introduce(&alice, &carol).await;
    introduce(&bob, &carol).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    // Whom Carol believes, besides Alice, that nothing is missing any more.
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    let c = BrokerClient::start(carol.endpoint.clone(), broker.connector());
    for client in [&a, &b, &c] {
        client.connected(WAIT).await.unwrap();
    }
    let template = pki.template(SpaceTemplate::Team);
    let created = alice.endpoint.create_space(template, SpaceKind::Group);
    let space = created.await.unwrap();
    common::join(&pki, &alice, &a, &bob, space).await;
    common::join(&pki, &alice, &a, &carol, space).await;
    let request = effect_request(&alice, &[&carol], &a, space, NOTIFY_E3, 7).await;
    c.close().await;
    miss_a_limit(&pki, &broker, (&alice, &a), &carol, (space, request)).await;
    let c = BrokerClient::start(carol.endpoint.clone(), broker.connector());
    c.connected(WAIT).await.unwrap();
    let_in_again((&alice, &a), &carol, space).await;
    released(&carol, space).await;
    // It would have to say what became of the request, and has not read the evidence.
    assert!(carol.endpoint.next_dispatch().await.unwrap().is_none());
    assert_eq!(answer(&alice, space, request).await, None);

    let removed = alice
        .endpoint
        .remove_device(space, carol.device)
        .await
        .unwrap();
    a.wait_accepted(removed, WAIT).await.unwrap();
    eventually(&carol.endpoint, || async {
        let info = carol.endpoint.space_info(space).await.unwrap();
        info.state == rtk_sdk::SpaceState::Removed
    })
    .await;
    carol.endpoint.drive_rejoin(&c).await.unwrap();
    for client in [a, b, c] {
        client.close().await;
    }
}

/// Looking an outcome up starts nothing, also where the other system says that it knows of none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_executor_that_returned_does_not_try_an_old_effect_again() {
    let _serial = FAILPOINTS.lock().await;
    let between = Between::ReturnUncalled;
    Box::pin(takeover(CHARGE_E2, e2_target, KEEPS_KEYS, between)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replacement_executor_finds_an_e2_outcome_by_lookup_without_duplicating_it() {
    let _serial = FAILPOINTS.lock().await;
    takeover(
        CHARGE_E2,
        e2_target,
        ExternalMode::Conforming {
            retention: Duration::from_secs(30 * 24 * 3600),
        },
        Between::Nothing,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replacement_reports_the_duplicate_when_the_provider_forgot_its_key() {
    let _serial = FAILPOINTS.lock().await;
    let forgets = ExternalMode::NonConforming;
    takeover(CHARGE_E2, e2_target, forgets, Between::Nothing).await;
}

/// §19 step 4. Restoring a missing journal reopens lookup, never a POST.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_marked_e2_recovers_by_key_only_on_positive_evidence() {
    use rtk_testkit::ExternalRequest::{Lookup, Send};
    let _serial = FAILPOINTS.lock().await;
    for found in [true, false] {
        let t = team(3180, PrincipalKind::Agent).await;
        t.broker.serve_evidence();
        let ca = TestCa::new();
        let mode = if found {
            ExternalMode::Conforming {
                retention: Duration::from_secs(30 * 86400),
            }
        } else {
            ExternalMode::NonConforming
        };
        let fake = ExternalFake::start(&ca, mode).await;
        let network = loopback_network(&ca, t.pki.clock.clone(), &[port_of(&fake.effect_url())]);
        let system = HttpSystem::new(network, Limits::default(), e2_target(&fake));
        let space = t.space;
        let request =
            effect_request(&t.alice, &[&t.bob, &t.carol], &t.a, space, CHARGE_E2, 7).await;
        let first = EffectRunner::new(t.bob.endpoint.clone());
        first
            .claim(&t.b, space, request, Generation(1))
            .await
            .unwrap();
        failpoints::set("executor.pb3", Action::Error);
        let interrupted = first.run(&t.b, space, request, &system).await;
        failpoints::remove("executor.pb3");
        assert!(interrupted.is_err());
        t.b.close().await;
        t.broker.mark_evidence_gap(request);
        t.clock.advance(DurationMs::from_mins(11));
        let endpoint = &t.carol.endpoint;
        endpoint.apply_feeds(t.pki.feeds(2)).await.unwrap();
        let next = EffectRunner::new(endpoint.clone());
        next.claim(&t.c, space, request, Generation(2))
            .await
            .unwrap();
        let result = next.run(&t.c, space, request, &system).await.unwrap();
        assert!(matches!(fake.requests().as_slice(), [Send(Some(a)), Lookup(b)] if a == b));
        if found {
            assert!(matches!(result, EffectOutcome::Done { .. }));
        } else {
            assert_eq!(
                result,
                EffectOutcome::OutcomeUnknown {
                    reason: Some(rtk_types::UnknownReason::EvidenceGap)
                }
            );
        }
        t.c.synchronize_evidence(space).await.unwrap();
        let inbox = endpoint.unknown_effects(Some(space)).await.unwrap();
        assert_eq!(
            inbox
                .effects
                .iter()
                .any(|e| e.request == request && e.evidence_gap),
            !found
        );
        t.a.close().await;
        t.c.close().await;
    }
}

/// §21.3. Two executors stop after their POSTs and the provider
/// retains neither key. The third has no local log of either call.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_third_executor_reports_both_possible_e2_duplicates() {
    use rtk_testkit::ExternalRequest::{Lookup, Send};
    let _serial = FAILPOINTS.lock().await;
    let t = team(3181, PrincipalKind::Agent).await;
    t.broker.serve_evidence();
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
    let network = loopback_network(&ca, t.pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let system = HttpSystem::new(network, Limits::default(), e2_target(&fake));
    let space = t.space;
    let request = effect_request(&t.alice, &[&t.bob, &t.carol], &t.a, space, CHARGE_E2, 7).await;
    for (member, client, generation) in [(&t.bob, &t.b, 1), (&t.carol, &t.c, 2)] {
        if generation == 2 {
            member.endpoint.apply_feeds(t.pki.feeds(2)).await.unwrap();
        }
        let runner = EffectRunner::new(member.endpoint.clone());
        runner
            .claim(client, space, request, Generation(generation))
            .await
            .unwrap();
        failpoints::set("executor.pb3", Action::Error);
        let result = runner.run(client, space, request, &system).await;
        failpoints::remove("executor.pb3");
        assert!(result.is_err());
        assert_eq!(fake.counts().performed, generation);
        t.clock.advance(DurationMs::from_mins(11));
    }
    let endpoint = &t.alice.endpoint;
    endpoint.apply_feeds(t.pki.feeds(2)).await.unwrap();
    let runner = EffectRunner::new(endpoint.clone());
    runner
        .claim(&t.a, space, request, Generation(3))
        .await
        .unwrap();
    let EffectOutcome::Done { result, .. } =
        runner.run(&t.a, space, request, &system).await.unwrap()
    else {
        panic!("the third executor completes the charge")
    };
    assert!(
        matches!(fake.requests().as_slice(), [Send(Some(a)), Lookup(b), Send(Some(c)), Lookup(d), Send(Some(e))] if a == b && b == c && c == d && d == e)
    );
    assert_eq!(fake.counts().duplicates, 2);
    let rtk_proto::Payload::Result(payload) =
        endpoint.visible_message(result).await.unwrap().payload
    else {
        panic!("result missing")
    };
    assert_eq!(payload.possible_duplicates, 2);
    let message = endpoint.request_trace_message(request).await.unwrap();
    let report = endpoint
        .explain_message(message, false, Some(request))
        .await
        .unwrap();
    let Some(rtk_explain::explain::Item::Request(detail)) = report.detail() else {
        panic!("request detail missing")
    };
    assert_eq!(detail.possible_duplicates, 2);
    t.a.close().await;
    t.b.close().await;
    t.c.close().await;
}

/// §19, §21.3. A complete replay does not retire a restore mark.
/// Without that mark the successor can deliver the recorded result.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replacement_reports_tolerated_e3_duplicates_unless_restore_requires_confirmation() {
    let _serial = FAILPOINTS.lock().await;
    for marked in [true, false] {
        let t = team(3191, PrincipalKind::Agent).await;
        t.broker.serve_evidence();
        let ca = TestCa::new();
        let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
        let network = loopback_network(&ca, t.pki.clock.clone(), &[port_of(&fake.effect_url())]);
        let system = HttpSystem::new(network, Limits::default(), e3_tolerant_target(&fake));
        let space = t.space;
        let request = effect_request(&t.alice, &[&t.bob, &t.carol], &t.a, space, PING_E3, 7).await;
        let first = EffectRunner::new(t.bob.endpoint.clone());
        first
            .claim(&t.b, space, request, Generation(1))
            .await
            .unwrap();
        fake.queue(Disposition::FailAfter(503));
        // Stop at each outcome append. The first is ambiguous, the
        // second definite, neither one has a queued result.
        for count in 1..=2 {
            failpoints::set("executor.pb4", Action::Error);
            let interrupted = first.run(&t.b, space, request, &system).await;
            failpoints::remove("executor.pb4");
            assert!(interrupted.is_err());
            assert_eq!(fake.counts().performed, count);
        }
        assert_eq!(fake.counts().performed, 2);
        t.b.close().await;
        if marked {
            t.broker.mark_evidence_gap(request);
        }
        t.clock.advance(DurationMs::from_mins(11));
        t.carol.endpoint.apply_feeds(t.pki.feeds(2)).await.unwrap();
        let endpoint = &t.carol.endpoint;
        let next = EffectRunner::new(endpoint.clone());
        next.claim(&t.c, space, request, Generation(2))
            .await
            .unwrap();
        t.c.synchronize_evidence(space).await.unwrap();
        let inbox = endpoint.unknown_effects(Some(space)).await.unwrap();
        assert_eq!(
            inbox
                .effects
                .iter()
                .any(|e| e.request == request && e.evidence_gap),
            marked
        );
        let ended = next.run(&t.c, space, request, &system).await.unwrap();
        assert_eq!(fake.counts().performed, 2);
        if marked {
            assert_eq!(
                ended,
                EffectOutcome::OutcomeUnknown {
                    reason: Some(UnknownReason::EvidenceGap)
                }
            );
        } else {
            let EffectOutcome::Done { result, .. } = ended else {
                panic!("missing delivery")
            };
            let rtk_proto::Payload::Result(payload) =
                endpoint.visible_message(result).await.unwrap().payload
            else {
                panic!("missing result")
            };
            assert_eq!(payload.possible_duplicates, 1);
            let message = endpoint.request_trace_message(request).await.unwrap();
            let report = endpoint
                .explain_message(message, false, Some(request))
                .await
                .unwrap();
            let Some(rtk_explain::explain::Item::Request(detail)) = report.detail() else {
                panic!("missing explanation")
            };
            assert_eq!(detail.possible_duplicates, 1);
        }
        t.a.close().await;
        t.c.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replacement_executor_hands_an_unknown_e3_outcome_to_the_reconciler() {
    let _serial = FAILPOINTS.lock().await;
    let (mode, between) = (ExternalMode::NonConforming, Between::Nothing);
    takeover(NOTIFY_E3, e3_target, mode, between).await;
}

// The HTTPS lookup reaches the provider, but its answer is lost at the adapter boundary.
struct LoseLookup<'a>(&'a HttpSystem);
impl rtk_sdk::ExternalSystem for LoseLookup<'_> {
    fn declaration(&self) -> ExternalDeclaration {
        self.0.declaration()
    }
    fn target(&self) -> &str {
        self.0.target()
    }
    async fn call(
        &self,
        permit: &rtk_sdk::EffectPermit,
        op: &str,
        args: &[u8],
    ) -> rtk_sdk::CallResult {
        self.0.call(permit, op, args).await
    }
    async fn lookup(&self, permit: &rtk_sdk::EffectPermit) -> rtk_sdk::LookupAnswer {
        let _lost = self.0.lookup(permit).await;
        rtk_sdk::LookupAnswer::Unknown
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replacement_delivers_the_answer_of_an_effect_the_journal_shows_as_done() {
    let _serial = FAILPOINTS.lock().await;
    let clock = ManualClock::new(Timestamp::from_millis(
        SystemClock.now().as_millis() - DurationMs::from_mins(30).as_millis(),
    ));
    let pki = Pki::new(Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    Box::pin(takeover_at(
        &pki,
        &clock,
        &broker,
        CHARGE_E2,
        e2_target,
        ExternalMode::Conforming {
            retention: Duration::from_secs(30 * 24 * 3600),
        },
        Between::Recorded,
    ))
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_e2_replacement_resumes_after_a_lost_lookup_on_sqlite() {
    let _serial = FAILPOINTS.lock().await;
    let clock = ManualClock::new(Timestamp::from_millis(
        SystemClock.now().as_millis() - DurationMs::from_mins(30).as_millis(),
    ));
    let pki = Pki::new(Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    Box::pin(takeover_at(
        &pki,
        &clock,
        &broker,
        CHARGE_E2,
        e2_target,
        ExternalMode::Conforming {
            retention: Duration::from_secs(30 * 24 * 3600),
        },
        Between::LostLookup,
    ))
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_e2_replacement_resumes_after_a_lost_lookup_on_postgresql() {
    let _serial = FAILPOINTS.lock().await;
    let clock = ManualClock::new(Timestamp::from_millis(
        SystemClock.now().as_millis() - DurationMs::from_mins(30).as_millis(),
    ));
    let pki = Pki::new(Arc::new(clock.clone()));
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    Box::pin(takeover_at(
        &pki,
        &clock,
        &broker,
        CHARGE_E2,
        e2_target,
        ExternalMode::Conforming {
            retention: Duration::from_secs(30 * 24 * 3600),
        },
        Between::LostLookup,
    ))
    .await;
}

fn e3_tolerant_target(fake: &ExternalFake) -> EffectTarget {
    EffectTarget {
        effect_url: fake.effect_url(),
        lookup_url: None,
        declaration: ExternalDeclaration {
            durable_external_keys: false,
            external_lookup: false,
            external_retention: DurationMs::ZERO,
            duplicate_tolerant: true,
        },
    }
}

/// The attempts an executor knows of an effect come from its own log of the request and the
/// copies other executors sent. A log it cannot read is a fault of its storage, not a request it
/// never ran: the attempts it reports, and the attempt a reconciler's resolution names, are not
/// chosen from what is left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_attempt_log_is_not_an_absent_one() {
    let _serial = FAILPOINTS.lock().await;
    let p = pair(NOTIFY_E3, 351).await;
    let runner = EffectRunner::new(p.bob.endpoint.clone());
    // Bob's claim opened his log of the request.
    let database = rusqlite::Connection::open(&p.bob.db).unwrap();
    database.busy_timeout(Duration::from_secs(5)).unwrap();
    database
        .execute_batch(
            "CREATE TEMP TABLE kept AS SELECT kind, key, value FROM sdk_records WHERE kind='attempt'",
        )
        .unwrap();
    let damaged = database
        .execute(
            "UPDATE sdk_records SET value=x'ffff' WHERE kind='attempt'",
            [],
        )
        .unwrap();
    assert!(damaged > 0, "an attempt log to damage");
    let error = runner.known_attempts(p.space, p.request).await.unwrap_err();
    assert_eq!(error.outcome(), Outcome::Failed);
    database
        .execute(
            "UPDATE sdk_records SET value=(SELECT value FROM kept
                WHERE kept.kind=sdk_records.kind AND kept.key=sdk_records.key)
             WHERE kind='attempt'",
            [],
        )
        .unwrap();
    assert_eq!(
        runner.known_attempts(p.space, p.request).await.unwrap(),
        Vec::new()
    );
    p.a.close().await;
    p.b.close().await;
}

/// A direct space of Alice and Bob, connected, with Alice's `op` request held by Bob and claimed
/// by him at the first generation.
struct Pair<P = rtk_store::SqlitePrimaryStore, J = rtk_store::SqliteJournalStore> {
    broker: common::TestBroker<P, J>,
    pki: Pki,
    alice: Member,
    bob: Member,
    a: BrokerClient,
    b: BrokerClient,
    space: SpaceId,
    request: RequestId,
}

async fn pair(op: &str, seed: u64) -> Pair {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    pair_at(pki, broker, op, seed).await
}

async fn pair_at<P, J>(
    pki: Pki,
    broker: common::TestBroker<P, J>,
    op: &str,
    seed: u64,
) -> Pair<P, J>
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let alice = Member::enroll(&pki, seed, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, seed + 1, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = direct_space(&pki, &alice, &a, &bob).await;
    let request = effect_request(&alice, &[&bob], &a, space, op, 9).await;
    EffectRunner::new(bob.endpoint.clone())
        .claim(&b, space, request, Generation(1))
        .await
        .unwrap();
    Pair {
        broker,
        pki,
        alice,
        bob,
        a,
        b,
        space,
        request,
    }
}

struct DelayedSystem {
    inner: HttpSystem,
    entered: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    release: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
}
impl rtk_sdk::ExternalSystem for DelayedSystem {
    fn declaration(&self) -> ExternalDeclaration {
        if let Some(entered) = self.entered.lock().unwrap().take() {
            entered.send(()).unwrap();
            tokio::task::block_in_place(|| {
                let (lock, changed) = &*self.release;
                let guard = lock.lock().unwrap();
                let (_guard, waited) = changed
                    .wait_timeout_while(guard, WAIT, |released| !*released)
                    .unwrap();
                assert!(!waited.timed_out());
            });
        }
        self.inner.declaration()
    }
    fn target(&self) -> &str {
        self.inner.target()
    }
    async fn call(
        &self,
        permit: &rtk_sdk::EffectPermit,
        op: &str,
        args: &[u8],
    ) -> rtk_sdk::CallResult {
        assert!(
            matches!(permit.custodian_effect(), rtk_proto::UseEffect::Journaled { class: rtk_proto::ExternalClass::E3, attempt_id, ext_key, claim_generation } if attempt_id == permit.attempt && ext_key == permit.ext_key && claim_generation == Some(permit.claim_generation))
        );
        self.inner.call(permit, op, args).await
    }
    async fn lookup(&self, permit: &rtk_sdk::EffectPermit) -> rtk_sdk::LookupAnswer {
        self.inner.lookup(permit).await
    }
}

async fn stale_execution_plan<P, J>(mut p: Pair<P, J>)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let first = EffectRunner::new(p.bob.endpoint.clone());
    p.bob.reopen(&p.pki).await; // a separate Endpoint, with a separate in-process lock table
    p.broker.replay_evidence(&p.bob.endpoint, p.space).await;
    p.bob.endpoint.complete_resync().await.unwrap();
    let second = EffectRunner::new(p.bob.endpoint.clone());
    let client = BrokerClient::start(p.bob.endpoint.clone(), p.broker.connector());
    client.connected(WAIT).await.unwrap();
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
    let network = loopback_network(&ca, p.pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let plain = HttpSystem::new(network.clone(), Limits::default(), e3_target(&fake));
    let (entered, ready) = tokio::sync::oneshot::channel();
    let release = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let delayed = DelayedSystem {
        inner: HttpSystem::new(network, Limits::default(), e3_target(&fake)),
        entered: std::sync::Mutex::new(Some(entered)),
        release: release.clone(),
    };
    let (space, request) = (p.space, p.request);
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(async move {
        let result = second.run(&client, space, request, &delayed).await;
        client.close().await;
        result
    });
    tokio::time::timeout(WAIT, ready).await.unwrap().unwrap();
    // The second runner has read the old empty log. The first completes before it resumes.
    let winning = DelayedSystem {
        inner: plain,
        entered: std::sync::Mutex::new(None),
        release: release.clone(),
    };
    let first_result = first.run(&p.b, space, request, &winning).await;
    *release.0.lock().unwrap() = true;
    release.1.notify_all();
    let stale = tokio::time::timeout(WAIT, tasks.join_next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(first_result.unwrap(), EffectOutcome::Done { .. }));
    let stale = stale.unwrap_err();
    assert_eq!(stale.outcome(), Outcome::CasConflict, "{stale:?}");
    assert!(matches!(
        first.run(&p.b, space, request, &winning).await.unwrap(),
        EffectOutcome::Done { .. }
    ));
    assert_eq!(fake.counts().performed, 1);
    p.a.close().await;
    p.b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn separately_opened_executors_cannot_overwrite_an_attempt_on_sqlite() {
    let _serial = FAILPOINTS.lock().await;
    stale_execution_plan(pair(NOTIFY_E3, 4011).await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn separately_opened_executors_cannot_overwrite_an_attempt_on_postgresql() {
    let _serial = FAILPOINTS.lock().await;
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    stale_execution_plan(pair_at(pki, broker, NOTIFY_E3, 4011).await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_runners_of_one_effect_call_the_external_system_exactly_once() {
    let _serial = FAILPOINTS.lock().await;
    let p = pair(NOTIFY_E3, 301).await;
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
    let network = loopback_network(&ca, p.pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let system = HttpSystem::new(network, Limits::default(), e3_target(&fake));
    // Four runners, each constructed on its own over the same endpoint, race one E3
    // `at-most-once` effect.
    let runners: Vec<EffectRunner> = (0..4)
        .map(|_| EffectRunner::new(p.bob.endpoint.clone()))
        .collect();
    let outcomes = futures::future::join_all(
        runners
            .iter()
            .map(|runner| runner.run(&p.b, p.space, p.request, &system)),
    )
    .await;
    for outcome in outcomes {
        assert!(matches!(outcome.unwrap(), EffectOutcome::Done { .. }));
    }
    let counts = fake.counts();
    assert_eq!(counts.requests, 1, "one call reached the external system");
    assert_eq!(counts.performed, 1);
    assert_eq!(counts.duplicates, 0);
    let mut changed = e3_target(&fake);
    changed.effect_url.push_str("/another-destination");
    let changed = HttpSystem::new(
        loopback_network(&ca, p.pki.clock.clone(), &[port_of(&fake.effect_url())]),
        Limits::default(),
        changed,
    );
    assert_eq!(
        runners[0]
            .run(&p.b, p.space, p.request, &changed)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(fake.counts().requests, 1);
    p.a.close().await;
    p.b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ambiguous_e2_answer_is_looked_up_by_its_key_instead_of_left_unknown() {
    let _serial = FAILPOINTS.lock().await;
    let p = pair(CHARGE_E2, 311).await;
    let ca = TestCa::new();
    let fake = ExternalFake::start(
        &ca,
        ExternalMode::Conforming {
            retention: Duration::from_secs(30 * 24 * 3600),
        },
    )
    .await;
    let network = loopback_network(&ca, p.pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let system = HttpSystem::new(network, Limits::default(), e2_target(&fake));
    // The system performs the effect, then answers 503: ambiguous.
    fake.queue(Disposition::FailAfter(503));
    let runner = EffectRunner::new(p.bob.endpoint.clone());
    let outcome = runner.run(&p.b, p.space, p.request, &system).await.unwrap();
    assert!(
        matches!(outcome, EffectOutcome::Done { .. }),
        "the lookup by the same ext_key found it: {outcome:?}"
    );
    let counts = fake.counts();
    assert_eq!(counts.performed, 1);
    assert_eq!(counts.lookups, 1);
    // Running it again calls nothing.
    let again = runner.run(&p.b, p.space, p.request, &system).await.unwrap();
    assert!(matches!(again, EffectOutcome::Done { .. }));
    assert_eq!(fake.counts().requests, 1);
    eventually(&p.alice.endpoint, || async {
        p.alice
            .endpoint
            .request_result(p.space, p.request)
            .await
            .unwrap()
            == Some(ResultStatus::Completed)
    })
    .await;
    p.a.close().await;
    p.b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ambiguous_at_least_once_e3_effect_is_retried_and_the_duplicate_counted() {
    let _serial = FAILPOINTS.lock().await;
    let p = pair(PING_E3, 321).await;
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
    let network = loopback_network(&ca, p.pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let system = HttpSystem::new(network, Limits::default(), e3_tolerant_target(&fake));
    fake.queue(Disposition::FailAfter(503));
    fake.queue(Disposition::FailAfter(503));
    let runner = EffectRunner::new(p.bob.endpoint.clone());
    let outcome = runner.run(&p.b, p.space, p.request, &system).await.unwrap();
    assert!(matches!(outcome, EffectOutcome::Done { .. }), "{outcome:?}");
    assert_eq!(fake.counts().performed, 3, "retried after both ambiguities");
    assert_eq!(
        runner.duplicates(p.space, p.request).await.unwrap(),
        2,
        "every possible duplicate is counted and reported"
    );
    assert_eq!(runner.attempts(p.space, p.request).await.unwrap().len(), 3);
    p.a.close().await;
    p.b.close().await;
}

/// The gateway uses at-most-once adapters. Exercise its shared status reader
/// with an operation that permits a second attempt after an ambiguous answer.
#[cfg(feature = "secret-driver")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_later_refusal_cannot_settle_an_earlier_attempt() {
    let _serial = FAILPOINTS.lock().await;
    let p = pair(PING_E3, 321).await;
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
    let network = loopback_network(&ca, p.pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let limits = Limits {
        absolute: DurationMs::from_secs(2),
        ..Limits::default()
    };
    let system = HttpSystem::new(network, limits, e3_tolerant_target(&fake));
    fake.queue(Disposition::DelayAfter(Duration::from_secs(3)));
    fake.queue(Disposition::FailBefore(422));
    let runner = EffectRunner::new(p.bob.endpoint.clone());
    runner.run(&p.b, p.space, p.request, &system).await.unwrap();
    assert_eq!(fake.counts().requests, 2);
    assert_eq!(fake.counts().performed, 1);
    assert_eq!(runner.attempts(p.space, p.request).await.unwrap().len(), 2);
    assert_eq!(
        rtk_sdk::secret_driver::bound::recorded(&runner, p.space, p.request)
            .await
            .0,
        Outcome::OutcomeUnknown { reason: None }
    );
    p.a.close().await;
    p.b.close().await;
}

/// §10.2, §10.4. How the first attempt ended says nothing about the second, which a person allowed
/// and which stopped right behind its call. Nobody makes a third, whenever the first one's outcome
/// came into the journal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_older_outcome_does_not_repeat_or_settle_the_latest_attempt() {
    use rtk_crypto::KeyStore;
    use rtk_proto::OutcomeStatus;
    let _serial = FAILPOINTS.lock().await;
    let late = [OutcomeStatus::FailedDefinite, OutcomeStatus::Done];
    for (seed, late) in (3361..)
        .step_by(10)
        .zip([None].into_iter().chain(late.map(Some)))
    {
        let t = team(seed, PrincipalKind::Agent).await;
        t.broker.serve_evidence();
        let ca = TestCa::new();
        let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
        let network = loopback_network(&ca, t.pki.clock.clone(), &[port_of(&fake.effect_url())]);
        let system = HttpSystem::new(network, Limits::default(), e3_target(&fake));
        let space = t.space;
        let request =
            effect_request(&t.alice, &[&t.bob, &t.carol], &t.a, space, NOTIFY_E3, 7).await;
        let bob = EffectRunner::new(t.bob.endpoint.clone());
        bob.claim(&t.b, space, request, Generation(1))
            .await
            .unwrap();
        fake.queue(Disposition::FailBefore(422));
        let boundary = if late.is_none() {
            "executor.pb4"
        } else {
            "executor.pb3"
        };
        failpoints::set(boundary, Action::Error);
        let first = bob.run(&t.b, space, request, &system).await;
        failpoints::remove(boundary);
        assert!(first.is_err(), "{first:?}");
        let attempt = bob
            .journaled_attempt(space, request)
            .await
            .unwrap()
            .unwrap()
            .statement;
        t.a.synchronize_evidence(space).await.unwrap();
        reconcile(&t.alice, &t.a, space, request, Resolution::ConfirmedNotDone)
            .await
            .unwrap();
        t.b.synchronize_evidence(space).await.unwrap();
        failpoints::set("executor.pb3", Action::Error);
        let second = bob.run(&t.b, space, request, &system).await;
        failpoints::remove("executor.pb3");
        assert!(second.is_err(), "{second:?}");
        assert_eq!((fake.counts().requests, fake.counts().performed), (2, 1));
        if let Some(status) = late {
            let key = t
                .bob
                .keystore
                .signing_key(rtk_sdk::DEVICE_KEY)
                .unwrap()
                .unwrap();
            let outcome = rtk_proto::OutcomeRecord {
                attempt_id: attempt.attempt_id,
                effect_id: attempt.effect_id,
                request_id: request,
                claim_generation: attempt.claim_generation,
                executor: attempt.executor,
                time: t.clock.now(),
                status,
                // Its sealed details have not come here.
                details_seq: Some(rtk_types::Seq(999)),
                disclosure_state: None,
            };
            let outcome = rtk_proto::Signed::sign(outcome, &key).unwrap();
            t.broker
                .journal_evidence(space, rtk_proto::EvidenceEvent::Outcome(outcome))
                .await;
        }
        t.b.synchronize_evidence(space).await.unwrap();
        let again = bob.run(&t.b, space, request, &system).await.unwrap();
        assert_eq!(
            fake.counts().requests,
            2,
            "{late:?}: its own device {again:?}"
        );
        assert!(
            matches!(again, EffectOutcome::OutcomeUnknown { .. }),
            "{late:?}: {again:?}"
        );
        t.clock.advance(DurationMs::from_mins(11));
        t.carol.endpoint.apply_feeds(t.pki.feeds(2)).await.unwrap();
        let carol = EffectRunner::new(t.carol.endpoint.clone());
        carol
            .claim(&t.c, space, request, Generation(2))
            .await
            .unwrap();
        let taken_over = carol.run(&t.c, space, request, &system).await.unwrap();
        assert_eq!(fake.counts().requests, 2, "{late:?}: {taken_over:?}");
        assert!(
            matches!(taken_over, EffectOutcome::OutcomeUnknown { .. }),
            "{late:?}: {taken_over:?}"
        );
        t.a.close().await;
        t.b.close().await;
        t.c.close().await;
    }
}

struct CrashBeforeRetry(HttpSystem, bool);
impl rtk_sdk::ExternalSystem for CrashBeforeRetry {
    fn declaration(&self) -> ExternalDeclaration {
        self.0.declaration()
    }
    fn target(&self) -> &str {
        self.0.target()
    }
    async fn call(
        &self,
        permit: &rtk_sdk::EffectPermit,
        op: &str,
        args: &[u8],
    ) -> rtk_sdk::CallResult {
        let answer = self.0.call(permit, op, args).await;
        if self.1 {
            failpoints::set("executor.pb1", Action::Crash);
        }
        answer
    }
    async fn lookup(&self, permit: &rtk_sdk::EffectPermit) -> rtk_sdk::LookupAnswer {
        self.0.lookup(permit).await
    }
}

async fn crash_executor(
    (member, now): (&Member, Timestamp),
    (space, request): (SpaceId, RequestId),
    (ca, port): (&TestCa, u16),
    target: &EffectTarget,
    evidence: &[rtk_proto::JournalEntry],
    boundary: &str,
    on_retry: bool,
) -> tempfile::TempDir {
    let dir = common::process::snapshot(member, now);
    std::fs::write(dir.path().join("ca.der"), ca.cert_der()).unwrap();
    std::fs::write(
        dir.path().join("evidence"),
        rtk_codec::to_vec(evidence).unwrap(),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("effect"),
        rtk_codec::to_vec(&(space, request, port, target, on_retry)).unwrap(),
    )
    .unwrap();
    let child = common::process::child("effect_attempt_process_child", dir.path(), boundary).await;
    assert!(!child.status.success());
    let stderr = String::from_utf8_lossy(&child.stderr);
    assert!(
        stderr
            .lines()
            .any(|line| line == format!("rtk failpoint {boundary}: crash")),
        "expected crash at {boundary}: {stderr}"
    );
    dir
}

#[tokio::test]
async fn effect_attempt_process_child() {
    let Some(dir) = std::env::var_os("RTK_SDK_PROCESS_FIXTURE") else {
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    let (endpoint, pki) = common::process::open(&dir).await;
    let (space, request, broker_port, target, on_retry): (
        SpaceId,
        RequestId,
        u16,
        EffectTarget,
        bool,
    ) = rtk_codec::from_slice(&std::fs::read(dir.join("effect")).unwrap()).unwrap();
    let entries = rtk_codec::from_slice(&std::fs::read(dir.join("evidence")).unwrap()).unwrap();
    let nonce = endpoint.begin_evidence_replay(space).await.unwrap();
    let head = endpoint.replay_evidence(space, entries).await.unwrap();
    endpoint
        .finish_evidence_replay(
            rtk_proto::Signed::sign(
                rtk_sdk::EvidenceHead {
                    gaps: Default::default(),
                    space,
                    nonce,
                    head,
                    at: pki.now(),
                    claims: [(request, Generation(1))].into(),
                },
                &pki.broker,
            )
            .unwrap(),
            None,
        )
        .await
        .unwrap();
    endpoint.complete_resync().await.unwrap();
    let network = common::loopback_network_cert(
        std::fs::read(dir.join("ca.der")).unwrap().into(),
        pki.clock.clone(),
        &[broker_port, port_of(&target.effect_url)],
    );
    let connector = rtk_sdk::WssConnector::new(
        network.clone(),
        rtk_net::Destination::parse(&format!("wss://127.0.0.1:{broker_port}/")).unwrap(),
        Limits::default(),
    );
    let client = BrokerClient::start(endpoint.clone(), connector);
    client.connected(WAIT).await.unwrap();
    let point = std::env::var("RTK_SDK_PROCESS_FAILPOINT").unwrap();
    if !on_retry {
        failpoints::set(&point, Action::Crash);
    }
    let system = CrashBeforeRetry(
        HttpSystem::new(network, Limits::default(), target),
        on_retry,
    );
    EffectRunner::new(endpoint)
        .run(&client, space, request, &system)
        .await
        .unwrap();
    panic!("effect did not crash");
}

// §21.3. A fresh executor process dies at the actual write boundary. Keep the
// service and its observation counters alive across both crash and recovery.
async fn process_boundaries<P, J>(pki: Pki, broker: common::TestBroker<P, J>)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    broker.serve_evidence();
    let ca = TestCa::new();
    let port = broker.listen_wss(&ca).await;
    for (kind, op) in [CHARGE_E2, NOTIFY_E3, PING_E3].into_iter().enumerate() {
        for (index, &boundary) in BOUNDARIES.iter().enumerate() {
            let seed = 12000 + (kind * 100 + index * 2) as u64;
            let p = pair_at(Pki::new(pki.clock.clone()), broker.clone(), op, seed).await;
            let mode = if op == CHARGE_E2 {
                ExternalMode::Conforming {
                    retention: Duration::from_secs(30 * 24 * 3600),
                }
            } else {
                ExternalMode::NonConforming
            };
            let fake = ExternalFake::start(&ca, mode).await;
            let target = match op {
                CHARGE_E2 => e2_target(&fake),
                NOTIFY_E3 => e3_target(&fake),
                PING_E3 => e3_tolerant_target(&fake),
                _ => unreachable!(),
            };
            p.b.close().await;
            let dir = crash_executor(
                (&p.bob, p.pki.now()),
                (p.space, p.request),
                (&ca, port),
                &target,
                &broker.evidence_entries(p.space).await,
                boundary,
                false,
            )
            .await;
            // PB1 precedes the journal, PB2 precedes the external request, PB3
            // precedes the durable result. PB4 and PB5 have the result already.
            let called = index >= 2;
            let ambiguous = matches!(boundary, "executor.pb2" | "executor.pb3");
            assert_eq!(
                fake.counts().performed,
                u64::from(called),
                "{op} {boundary}"
            );
            // A send admitted before the crash can be due after the snapshot time.
            // A frozen recovery clock would leave that send queued indefinitely.
            let (endpoint, _) =
                common::process::open_with_pki(dir.path(), Pki::new(pki.clock.clone())).await;
            broker.replay_evidence(&endpoint, p.space).await;
            endpoint.complete_resync().await.unwrap();
            // The reconciliation inbox names the effect as soon as the endpoint is back,
            // before anything runs it again: its attempt is journaled and nobody recorded how
            // it ended. The two boundaries with a recorded result or no journaled attempt do
            // not appear.
            let inbox = endpoint.unknown_effects(None).await.unwrap();
            assert_eq!(inbox.in_progress, 0, "{op} {boundary}");
            assert_eq!(
                inbox
                    .effects
                    .iter()
                    .map(|effect| (effect.space, effect.request, effect.evidence_gap))
                    .collect::<Vec<_>>(),
                if ambiguous {
                    vec![(p.space, p.request, false)]
                } else {
                    vec![]
                },
                "{op} {boundary}"
            );
            for effect in &inbox.effects {
                assert_eq!(effect.operation, op);
                assert!(effect.attempt.is_some() && effect.attempted_at.is_some());
                assert_eq!(effect.executor, Some(endpoint.device()));
                if called {
                    assert_eq!(effect.call_started, Some(true), "{op} {boundary}");
                }
            }
            let b = BrokerClient::start(endpoint.clone(), broker.connector());
            b.connected(WAIT).await.unwrap();
            let system = HttpSystem::new(
                loopback_network(&ca, pki.clock.clone(), &[port_of(&fake.effect_url())]),
                Limits::default(),
                target,
            );
            let runner = EffectRunner::new(endpoint.clone());
            let unknown = ambiguous && op == NOTIFY_E3;
            let retry = ambiguous && op == PING_E3;
            for _ in 0..2 {
                let outcome = runner
                    .run(&b, p.space, p.request, &system)
                    .await
                    .unwrap_or_else(|error| panic!("{op} {boundary}: {}", error.outcome()));
                if unknown {
                    assert_eq!(
                        outcome,
                        EffectOutcome::OutcomeUnknown { reason: None },
                        "{op} {boundary}"
                    );
                } else {
                    assert!(
                        matches!(outcome, EffectOutcome::Done { .. }),
                        "{op} {boundary}: {outcome:?}"
                    );
                }
                let expected = if unknown {
                    u64::from(called)
                } else {
                    1 + u64::from(retry && called)
                };
                assert_eq!(fake.counts().performed, expected, "{op} {boundary}");
                assert_eq!(fake.counts().requests, expected, "{op} {boundary}");
                assert_eq!(
                    runner.duplicates(p.space, p.request).await.unwrap(),
                    u64::from(retry),
                    "{op} {boundary}"
                );
            }
            // The conforming fake returns Found only for the original external key.
            // A blind repeat would issue a second POST, even if the fake deduplicated it.
            if op == CHARGE_E2 {
                assert_eq!(fake.counts().lookups, u64::from(ambiguous), "{boundary}");
            }
            assert_eq!(
                fake.counts().duplicates,
                u64::from(retry && called),
                "{op} {boundary}"
            );
            // A PB2 retry is a possible duplicate to the executor even when this fake
            // knows the first call never reached it.
            let pending = endpoint.unknown_effects(None).await.unwrap();
            assert_eq!(
                pending
                    .effects
                    .iter()
                    .map(|effect| (effect.space, effect.request, effect.evidence_gap))
                    .collect::<Vec<_>>(),
                if unknown {
                    vec![(p.space, p.request, false)]
                } else {
                    vec![]
                },
                "{op} {boundary}"
            );
            let explain = |endpoint: rtk_sdk::Endpoint| async move {
                let message = endpoint.request_trace_message(p.request).await.unwrap();
                let report = endpoint
                    .explain_message(message, false, Some(p.request))
                    .await
                    .unwrap();
                let Some(rtk_explain::explain::Item::Request(detail)) = report.detail() else {
                    panic!("request detail missing")
                };
                assert_eq!(
                    detail.possible_duplicates,
                    u64::from(retry),
                    "{op} {boundary}"
                );
                assert_eq!(
                    detail.final_outcome,
                    unknown.then_some(Outcome::OutcomeUnknown { reason: None }),
                    "{op} {boundary}"
                );
            };
            explain(endpoint.clone()).await;
            if !unknown {
                eventually(&p.alice.endpoint, || async {
                    p.alice
                        .endpoint
                        .request_result(p.space, p.request)
                        .await
                        .unwrap()
                        == Some(ResultStatus::Completed)
                })
                .await;
                // The requester has only the delivered result, not the executor's local log.
                explain(p.alice.endpoint.clone()).await;
            }
            b.close().await;
            p.a.close().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn executor_process_boundaries_sqlite() {
    let _serial = FAILPOINTS.lock().await;
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    Box::pin(process_boundaries(pki, broker)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn executor_process_boundaries_postgres() {
    let _serial = FAILPOINTS.lock().await;
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    Box::pin(process_boundaries(pki, broker)).await;
}

async fn repeated_duplicates<P, J>(p: Pair<P, J>)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
    fake.queue(Disposition::FailAfter(503));
    fake.queue(Disposition::FailAfter(503));
    let port = p.broker.listen_wss(&ca).await;
    p.b.close().await;
    let dir = crash_executor(
        (&p.bob, p.pki.now()),
        (p.space, p.request),
        (&ca, port),
        &e3_tolerant_target(&fake),
        &p.broker.evidence_entries(p.space).await,
        "executor.pb1",
        true,
    )
    .await;
    assert_eq!(fake.counts().performed, 1);
    let (endpoint, pki) = common::process::open(dir.path()).await;
    p.broker.replay_evidence(&endpoint, p.space).await;
    endpoint.complete_resync().await.unwrap();
    let network = loopback_network(&ca, pki.clock.clone(), &[port, port_of(&fake.effect_url())]);
    let b = BrokerClient::start(
        endpoint.clone(),
        rtk_sdk::WssConnector::new(
            network.clone(),
            rtk_net::Destination::parse(&format!("wss://127.0.0.1:{port}/")).unwrap(),
            Limits::default(),
        ),
    );
    b.connected(WAIT).await.unwrap();
    let runner = EffectRunner::new(endpoint);
    assert_eq!(runner.duplicates(p.space, p.request).await.unwrap(), 1);
    let system = HttpSystem::new(network, Limits::default(), e3_tolerant_target(&fake));
    assert!(matches!(
        runner.run(&b, p.space, p.request, &system).await.unwrap(),
        EffectOutcome::Done { .. }
    ));
    assert_eq!(fake.counts().performed, 3);
    assert_eq!(runner.attempts(p.space, p.request).await.unwrap().len(), 3);
    assert_eq!(
        runner.duplicates(p.space, p.request).await.unwrap(),
        2,
        "two ambiguous calls followed by success have two possible duplicates"
    );
    assert!(matches!(
        runner.run(&b, p.space, p.request, &system).await.unwrap(),
        EffectOutcome::Done { .. }
    ));
    assert_eq!(fake.counts().performed, 3);
    assert_eq!(runner.duplicates(p.space, p.request).await.unwrap(), 2);
    b.close().await;
    drop(runner);
    let (endpoint, _pki) = common::process::open(dir.path()).await;
    assert_eq!(
        EffectRunner::new(endpoint)
            .duplicates(p.space, p.request)
            .await
            .unwrap(),
        2
    );
    p.a.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repeated_e3_duplicates_survive_a_retry_process_crash_on_sqlite() {
    let _serial = FAILPOINTS.lock().await;
    let pki = Pki::new(Arc::new(ManualClock::new(SystemClock.now())));
    let broker = pki.sqlite_broker();
    Box::pin(repeated_duplicates(
        pair_at(pki, broker, PING_E3, 8101).await,
    ))
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repeated_e3_duplicates_survive_a_retry_process_crash_on_postgresql() {
    let _serial = FAILPOINTS.lock().await;
    let pki = Pki::new(Arc::new(ManualClock::new(SystemClock.now())));
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    Box::pin(repeated_duplicates(
        pair_at(pki, broker, PING_E3, 8101).await,
    ))
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recovered_refusal_follows_the_live_refusal_path() {
    let _serial = FAILPOINTS.lock().await;
    let mut p = pair(NOTIFY_E3, 335).await;
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
    let network = loopback_network(&ca, p.pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let system = HttpSystem::new(network, Limits::default(), e3_target(&fake));
    let snapshot = p.bob.snapshot();
    fake.queue(Disposition::FailBefore(422));
    let runner = EffectRunner::new(p.bob.endpoint.clone());
    let live = runner.run(&p.b, p.space, p.request, &system).await.unwrap();
    assert!(matches!(
        live,
        EffectOutcome::FailedDefinite {
            result: Some(_),
            earlier_open: false,
            ..
        }
    ));
    drop(runner);
    p.b.close().await;
    p.bob.restore(&p.pki, &snapshot).await;
    p.bob.endpoint.apply_feeds(p.pki.feeds(2)).await.unwrap();
    p.broker.replay_evidence(&p.bob.endpoint, p.space).await;
    let b = BrokerClient::start(p.bob.endpoint.clone(), p.broker.connector());
    let runner = EffectRunner::new(p.bob.endpoint.clone());
    let recovered = runner.run(&b, p.space, p.request, &system).await.unwrap();
    assert_eq!(fake.counts().requests, 1);
    assert!(
        matches!(
            recovered,
            EffectOutcome::FailedDefinite {
                result: None,
                earlier_open: false,
                ..
            }
        ),
        "{recovered:?}"
    );
    p.a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_executor_never_re_executes_an_effect_it_touched_before_the_restore() {
    let _serial = FAILPOINTS.lock().await;
    let mut p = pair(NOTIFY_E3, 331).await;
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
    let network = loopback_network(&ca, p.pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let system = HttpSystem::new(network, Limits::default(), e3_target(&fake));
    // A snapshot taken after the claim, before the effect ran.
    let snapshot = p.bob.snapshot();
    let runner = EffectRunner::new(p.bob.endpoint.clone());
    assert!(matches!(
        runner.run(&p.b, p.space, p.request, &system).await.unwrap(),
        EffectOutcome::Done { .. }
    ));
    assert_eq!(fake.counts().performed, 1);

    // Restored from the snapshot: its log shows the claim and no attempt.
    p.b.close().await;
    p.bob.restore(&p.pki, &snapshot).await;
    assert_eq!(
        p.bob.endpoint.startup_state(),
        rtk_sdk::StartupState::Restored
    );
    p.bob.endpoint.apply_feeds(p.pki.feeds(2)).await.unwrap();
    assert!(
        p.bob.endpoint.complete_resync().await.is_err(),
        "feed freshness does not establish execution-evidence recovery"
    );
    p.broker.replay_evidence(&p.bob.endpoint, p.space).await;
    // No new attempt starts before the space is rejoined, whatever evidence is back (§4.6 step
    // 5). What the journal already settled is recovered meanwhile.
    assert_eq!(
        p.bob
            .endpoint
            .complete_resync()
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    assert!(p.bob.endpoint.resync_pending().await.unwrap());
    let broker = p.pki.sqlite_broker();
    let b = BrokerClient::start(p.bob.endpoint.clone(), broker.connector());
    let runner = EffectRunner::new(p.bob.endpoint.clone());
    let outcome = runner.run(&b, p.space, p.request, &system).await.unwrap();
    assert!(
        matches!(outcome, EffectOutcome::Recovered { record } if record.statement.status == rtk_proto::OutcomeStatus::Done)
    );
    assert_eq!(fake.counts().requests, 1, "never executed again");
    assert_eq!(
        p.bob.endpoint.unknown_effects(None).await.unwrap().effects,
        Vec::new(),
        "the complete journal resolves the lost local outcome"
    );
    p.a.close().await;
    b.close().await;
}

/// A team space of Alice (owner), Bob and Carol, connected, under a manual clock that starts
/// behind real time.
/// PRD §15.4: the pure attempt decides a recorded resolution as this endpoint did.
fn resolution_replays(records: &[rtk_env::TraceRecord]) {
    let mut records = records
        .iter()
        .filter(|record| record.machine == "runtime.reconcile");
    let record = records.next().expect("the endpoint recorded the decision");
    let input: rtk_delivery::trace::Input = rtk_codec::from_slice(&record.input).unwrap();
    let decision = input.settled(record.at).unwrap().unwrap();
    assert_eq!(decision, record.decision);
}

/// Reconcile as `member`, a person: where the evidence is incomplete, with the confirmation of a
/// verified client on a separate device.
async fn reconcile(
    member: &Member,
    client: &BrokerClient,
    space: SpaceId,
    request: RequestId,
    resolution: Resolution,
) -> rtk_sdk::Result<()> {
    let runner = EffectRunner::new(member.endpoint.clone());
    let trace = Arc::new(rtk_env::MemorySink::new());
    let traced = member.endpoint.trace_decisions(trace.clone());
    let proposal = match runner
        .reconcile(client, space, request, resolution, String::new())
        .await
    {
        Err(SdkError::CeremonyRequired(proposal)) => proposal,
        other => {
            if traced && other.is_ok() {
                resolution_replays(&trace.take());
            }
            return other;
        }
    };
    member
        .endpoint
        .verify_client_release(
            common::release::reviewed(3),
            common::release::update(3, member.endpoint.now(), &[1, 2]),
            0,
        )
        .await?;
    let rendered = member.endpoint.proposal(proposal).await?;
    assert!(rendered.text.contains("evidence-gap"), "{}", rendered.text);
    // Asking again leaves what a person is about to confirm as it is.
    let again = runner
        .reconcile(client, space, request, resolution, String::new())
        .await;
    assert!(matches!(again, Err(SdkError::CeremonyRequired(same)) if same == proposal));
    assert_eq!(
        member.endpoint.proposal(proposal).await?.digest,
        rendered.digest
    );
    // A shell the agent shares decides nothing (§20.1).
    let sign = async |channel| {
        member
            .endpoint
            .confirm_proposal(
                rendered.proposal.clone(),
                CeremonyDecision::Confirm,
                channel,
            )
            .await
    };
    let shell = sign(CeremonyChannel::SharedShell).await?;
    let refused = runner
        .reconcile_evidence_gap(client, proposal, shell)
        .await
        .unwrap_err();
    assert_eq!(refused.outcome(), Outcome::SeparationRequired);
    let separate = sign(CeremonyChannel::SeparateDevice).await?;
    runner
        .reconcile_evidence_gap(client, proposal, separate.clone())
        .await?;
    // The confirmation is used up with the resolution it made.
    let twice = runner
        .reconcile_evidence_gap(client, proposal, separate)
        .await
        .unwrap_err();
    assert_eq!(twice.outcome(), Outcome::NotFound);
    Ok(())
}

struct Team {
    broker: common::SqliteBroker,
    clock: common::OffClock,
    pki: Pki,
    alice: Member,
    bob: Member,
    carol: Member,
    a: BrokerClient,
    b: BrokerClient,
    c: BrokerClient,
    space: SpaceId,
}

async fn team(seed: u64, carol_kind: PrincipalKind) -> Team {
    // It runs: the members change the space's epoch at the same time, and a send that this refuses
    // goes again a moment later. A test can still pass time, and stay behind the system's.
    let clock = common::OffClock::new(-1_800_000);
    let pki = Pki::new(Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, seed, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, seed + 1, PrincipalKind::Agent).await;
    let carol = Member::enroll(&pki, seed + 2, carol_kind).await;
    introduce(&alice, &bob).await;
    introduce(&alice, &carol).await;
    introduce(&bob, &carol).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    let c = BrokerClient::start(carol.endpoint.clone(), broker.connector());
    for client in [&a, &b, &c] {
        client.connected(WAIT).await.unwrap();
    }
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    common::join(&pki, &alice, &a, &bob, space).await;
    common::join(&pki, &alice, &a, &carol, space).await;
    let epoch = alice.endpoint.space_info(space).await.unwrap().epoch;
    for member in [&bob, &carol] {
        eventually(&member.endpoint, || async {
            member.endpoint.space_info(space).await.unwrap().epoch == epoch
        })
        .await;
        member
            .endpoint
            .acknowledge_membership(space, None)
            .await
            .ok();
    }
    Team {
        broker,
        clock,
        pki,
        alice,
        bob,
        carol,
        a,
        b,
        c,
        space,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replacement_without_evidence_of_earlier_attempts_never_executes_until_reconciled() {
    let _serial = FAILPOINTS.lock().await;
    for ambiguous in [false, true] {
        after_unrecorded_attempt(ambiguous).await;
    }
}

async fn after_unrecorded_attempt(ambiguous: bool) {
    let t = team(341, PrincipalKind::Agent).await;
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
    let network = loopback_network(&ca, t.pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let system = HttpSystem::new(network, Limits::default(), e3_target(&fake));
    let request = effect_request(&t.alice, &[&t.bob, &t.carol], &t.a, t.space, NOTIFY_E3, 3).await;
    // Bob holds the first claim; whatever he did, Carol received no evidence of it.
    EffectRunner::new(t.bob.endpoint.clone())
        .claim(&t.b, t.space, request, Generation(1))
        .await
        .unwrap();
    t.b.close().await;
    t.clock.advance(DurationMs::from_mins(11));
    for member in [&t.alice, &t.carol] {
        member.endpoint.apply_feeds(t.pki.feeds(2)).await.unwrap();
    }
    let replacement = EffectRunner::new(t.carol.endpoint.clone());
    replacement
        .claim(&t.c, t.space, request, Generation(2))
        .await
        .unwrap();
    // Missing copies are not evidence that nothing happened.
    let outcome = replacement
        .run(&t.c, t.space, request, &system)
        .await
        .unwrap();
    assert_eq!(
        outcome,
        EffectOutcome::OutcomeUnknown {
            reason: Some(UnknownReason::EvidenceGap)
        }
    );
    assert_eq!(
        fake.counts().requests,
        0,
        "never executed on missing evidence"
    );

    // Carol's human learns of the gap and says so. That runs nothing, and settles nothing.
    let gaps = async || {
        t.carol
            .endpoint
            .trouble(t.space)
            .await
            .unwrap()
            .evidence_gaps
    };
    assert_eq!(gaps().await, vec![(request, None)]);
    let proposal = t
        .carol
        .endpoint
        .propose_acknowledgment(rtk_sdk::Acknowledge::EvidenceGap(t.space, request))
        .await
        .unwrap();
    let confirmation = common::confirmed(&t.carol, proposal).await;
    // Only a separated device says so.
    let mut shell = confirmation.statement.clone();
    shell.channel = rtk_proto::CeremonyChannel::SharedShell;
    let key = rtk_crypto::KeyStore::signing_key(&*t.carol.keystore, rtk_sdk::DEVICE_KEY).unwrap();
    let shell = rtk_proto::Signed::sign(shell, &key.unwrap()).unwrap();
    let refused = t.carol.endpoint.confirm_recovery(proposal, shell).await;
    assert_eq!(refused.unwrap_err().outcome(), Outcome::SeparationRequired);
    assert_eq!(gaps().await, vec![(request, None)]);
    t.carol
        .endpoint
        .confirm_recovery(proposal, confirmation)
        .await
        .unwrap();
    assert!(matches!(gaps().await[..], [(held, Some(_))] if held == request));
    assert_eq!(
        replacement
            .run(&t.c, t.space, request, &system)
            .await
            .unwrap(),
        outcome
    );
    assert_eq!(fake.counts().requests, 0);

    // A member without `reconcile` cannot resolve it; the owner can, journal-first.
    let refused = replacement
        .reconcile(
            &t.c,
            t.space,
            request,
            Resolution::ConfirmedNotDone,
            String::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyDenied);
    reconcile(
        &t.alice,
        &t.a,
        t.space,
        request,
        Resolution::ConfirmedNotDone,
    )
    .await
    .unwrap();
    // Confirmed not done: one deliberate re-run under the next attempt epoch, once the journal
    // shows that nothing else was decided meanwhile.
    t.broker.serve_evidence();
    if ambiguous {
        fake.queue(Disposition::FailAfter(503));
    }
    eventually(&t.carol.endpoint, || async {
        let result = replacement.run(&t.c, t.space, request, &system).await;
        if ambiguous {
            matches!(result, Ok(EffectOutcome::OutcomeUnknown { reason: None }))
        } else {
            matches!(result, Ok(EffectOutcome::Done { .. }))
        }
    })
    .await;
    assert_eq!(fake.counts().performed, 1);
    let endpoint = &t.carol.endpoint;
    let message = endpoint.request_trace_message(request).await.unwrap();
    let explanation = endpoint
        .explain_message(message, false, Some(request))
        .await
        .unwrap();
    let Some(rtk_explain::explain::Item::Request(report)) = explanation.detail() else {
        panic!("missing request report")
    };
    assert_eq!(report.reconciliations.len(), 1);
    assert_eq!(report.reconciliations[0].attempt, None);
    assert_eq!(
        report.reconciliations[0].resolution,
        Resolution::ConfirmedNotDone
    );
    assert_eq!(
        report.final_outcome,
        ambiguous.then_some(Outcome::OutcomeUnknown { reason: None })
    );
    t.a.close().await;
    t.c.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approval_expiring_after_prepare_cannot_reach_the_external_call() {
    let _serial = FAILPOINTS.lock().await;
    let t = team(4021, PrincipalKind::Human).await;
    let ca = TestCa::new();
    let fake = ExternalFake::start(
        &ca,
        ExternalMode::Conforming {
            retention: Duration::from_secs(30 * 24 * 3600),
        },
    )
    .await;
    let system = HttpSystem::new(
        loopback_network(&ca, t.pki.clock.clone(), &[port_of(&fake.effect_url())]),
        Limits::default(),
        e2_target(&fake),
    );
    let request = effect_request(&t.alice, &[&t.bob, &t.carol], &t.a, t.space, DEPLOY_E2, 4).await;
    let runner = EffectRunner::new(t.bob.endpoint.clone());
    runner
        .claim(&t.b, t.space, request, Generation(1))
        .await
        .unwrap();
    let ask = t
        .carol
        .endpoint
        .approval_request(t.space, request)
        .await
        .unwrap();
    let approval = t
        .carol
        .endpoint
        .approve(
            ask,
            ApprovalDecision::Approve,
            t.pki.now().saturating_add(DurationMs::from_mins(1)),
        )
        .await
        .unwrap();
    let seq = t.c.wait_accepted(approval, WAIT).await.unwrap();
    eventually(&t.bob.endpoint, || async {
        t.bob.endpoint.space_info(t.space).await.unwrap().cursor >= seq
    })
    .await;
    failpoints::set("executor.pb1", Action::Error);
    let prepared = runner.run(&t.b, t.space, request, &system).await;
    failpoints::remove("executor.pb1");
    assert!(matches!(prepared, Err(SdkError::Failpoint(_))));
    t.clock.advance(DurationMs::from_mins(2));
    t.bob.endpoint.apply_feeds(t.pki.feeds(2)).await.unwrap();
    assert_eq!(
        runner
            .run(&t.b, t.space, request, &system)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(fake.counts().requests, 0);
    t.a.close().await;
    t.b.close().await;
    t.c.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_operation_needing_approval_runs_only_with_a_named_approvers_approval() {
    let _serial = FAILPOINTS.lock().await;
    // Where no person has to decide, an agent's approval counts as anybody's (§6.9).
    for approver in [PrincipalKind::Human, PrincipalKind::Agent] {
        approved_operation(approver).await;
    }
}
async fn approved_operation(approver: PrincipalKind) {
    let t = team(351, approver).await;
    let ca = TestCa::new();
    let fake = ExternalFake::start(
        &ca,
        ExternalMode::Conforming {
            retention: Duration::from_secs(30 * 24 * 3600),
        },
    )
    .await;
    let network = loopback_network(&ca, t.pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let system = HttpSystem::new(network, Limits::default(), e2_target(&fake));
    let request = effect_request(&t.alice, &[&t.bob, &t.carol], &t.a, t.space, DEPLOY_E2, 4).await;
    let runner = EffectRunner::new(t.bob.endpoint.clone());
    runner
        .claim(&t.b, t.space, request, Generation(1))
        .await
        .unwrap();
    // No approval: refused before anything is journaled or called.
    let refused = runner
        .run(&t.b, t.space, request, &system)
        .await
        .unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyDenied);
    assert_eq!(fake.counts().requests, 0);
    assert!(runner.attempts(t.space, request).await.unwrap().is_empty());

    // The requester's own approval does not count.
    let ask = t
        .alice
        .endpoint
        .approval_request(t.space, request)
        .await
        .unwrap();
    let expiry = t
        .alice
        .endpoint
        .now()
        .saturating_add(DurationMs::from_mins(20));
    let own = t
        .alice
        .endpoint
        .approve(ask, ApprovalDecision::Approve, expiry)
        .await
        .unwrap();
    t.a.wait_accepted(own, WAIT).await.unwrap();
    // The server's clock may be a little ahead of the machine that acts (§3.9).
    let ahead = t.clock.now().saturating_add(DurationMs::from_secs(50));
    // Carol, a named approver, approves the same request with another amount. An approval is for
    // the exact arguments it was given for (PC-78), so this one lets nothing run.
    let mut other = t
        .carol
        .endpoint
        .approval_request(t.space, request)
        .await
        .unwrap();
    other.args = rtk_codec::to_vec(&5u32).unwrap();
    let other = t
        .carol
        .endpoint
        .approve(other, ApprovalDecision::Approve, expiry)
        .await
        .unwrap();
    let seq = t.c.wait_accepted(other, WAIT).await.unwrap();
    eventually(&t.bob.endpoint, || async {
        t.bob.endpoint.space_info(t.space).await.unwrap().cursor >= seq
    })
    .await;
    let news = common::Pki::feeds_at(&t.pki.broker, ahead, 2);
    t.bob.endpoint.apply_feeds(news).await.unwrap();
    let refused = runner
        .run(&t.b, t.space, request, &system)
        .await
        .unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyDenied);
    assert_eq!(fake.counts().requests, 0);
    // She approves the exact request.
    let ask = t
        .carol
        .endpoint
        .approval_request(t.space, request)
        .await
        .unwrap();
    let approval = t
        .carol
        .endpoint
        .approve(ask, ApprovalDecision::Approve, expiry)
        .await
        .unwrap();
    let seq = t.c.wait_accepted(approval, WAIT).await.unwrap();
    eventually(&t.bob.endpoint, || async {
        t.bob.endpoint.space_info(t.space).await.unwrap().cursor >= seq
    })
    .await;
    let ahead = t.clock.now().saturating_add(DurationMs::from_secs(50));
    let news = common::Pki::feeds_at(&t.pki.broker, ahead, 3);
    t.bob.endpoint.apply_feeds(news).await.unwrap();
    let outcome = runner.run(&t.b, t.space, request, &system).await.unwrap();
    assert!(matches!(outcome, EffectOutcome::Done { .. }), "{outcome:?}");
    assert_eq!(fake.counts().performed, 1);
    // Consumed at the commit point: the same approval never authorizes again.
    let held = t
        .bob
        .endpoint
        .inbox()
        .await
        .unwrap()
        .into_iter()
        .find(|entry| entry.kind == rtk_types::Kind::Request)
        .unwrap()
        .message;
    let tool = t
        .bob
        .endpoint
        .authorize_tool(held, DEPLOY_E2.into(), rtk_codec::to_vec(&4u32).unwrap())
        .await
        .unwrap_err();
    assert_eq!(tool.outcome(), Outcome::PolicyDenied);
    t.a.close().await;
    t.b.close().await;
    t.c.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn approval_revocation_stops_before_commit_and_reports_false_after_commit() {
    let _serial = FAILPOINTS.lock().await;
    let t = team(354, PrincipalKind::Human).await;
    let ca = TestCa::new();
    let fake = ExternalFake::start(
        &ca,
        ExternalMode::Conforming {
            retention: Duration::from_secs(30 * 24 * 3600),
        },
    )
    .await;
    let system = HttpSystem::new(
        loopback_network(&ca, t.pki.clock.clone(), &[port_of(&fake.effect_url())]),
        Limits::default(),
        e2_target(&fake),
    );

    let request = effect_request(&t.alice, &[&t.bob, &t.carol], &t.a, t.space, DEPLOY_E2, 4).await;
    let runner = EffectRunner::new(t.bob.endpoint.clone());
    runner
        .claim(&t.b, t.space, request, Generation(1))
        .await
        .unwrap();
    let ask = t
        .carol
        .endpoint
        .approval_request(t.space, request)
        .await
        .unwrap();
    let approval = t
        .carol
        .endpoint
        .approve(
            ask,
            ApprovalDecision::Approve,
            t.pki.now().saturating_add(DurationMs::from_mins(10)),
        )
        .await
        .unwrap();
    let seq = t.c.wait_accepted(approval, WAIT).await.unwrap();
    let approval_message = t.carol.endpoint.sent_ref(approval).await.unwrap();
    eventually(&t.bob.endpoint, || async {
        t.bob.endpoint.space_info(t.space).await.unwrap().cursor >= seq
    })
    .await;
    assert_eq!(
        t.bob
            .endpoint
            .revoke_approval(approval_message, &t.b)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert!(
        t.carol
            .endpoint
            .revoke_approval(approval_message, &t.c)
            .await
            .unwrap()
    );
    let revoked_through = t.carol.endpoint.space_info(t.space).await.unwrap().cursor;
    eventually(&t.bob.endpoint, || async {
        t.bob.endpoint.space_info(t.space).await.unwrap().cursor >= revoked_through
    })
    .await;
    assert_eq!(
        runner
            .run(&t.b, t.space, request, &system)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(fake.counts().requests, 0);

    let request = effect_request(&t.alice, &[&t.bob, &t.carol], &t.a, t.space, DEPLOY_E2, 5).await;
    runner
        .claim(&t.b, t.space, request, Generation(1))
        .await
        .unwrap();
    let ask = t
        .carol
        .endpoint
        .approval_request(t.space, request)
        .await
        .unwrap();
    let approval = t
        .carol
        .endpoint
        .approve(
            ask,
            ApprovalDecision::Approve,
            t.pki.now().saturating_add(DurationMs::from_mins(10)),
        )
        .await
        .unwrap();
    let seq = t.c.wait_accepted(approval, WAIT).await.unwrap();
    let approval_message = t.carol.endpoint.sent_ref(approval).await.unwrap();
    eventually(&t.bob.endpoint, || async {
        t.bob.endpoint.space_info(t.space).await.unwrap().cursor >= seq
    })
    .await;
    assert!(matches!(
        runner.run(&t.b, t.space, request, &system).await,
        Ok(EffectOutcome::Done { .. })
    ));
    assert!(
        !t.carol
            .endpoint
            .revoke_approval(approval_message, &t.c)
            .await
            .unwrap()
    );
    assert_eq!(fake.counts().requests, 1);
    t.a.close().await;
    t.b.close().await;
    t.c.close().await;
}

/// Carol approved, and her device was let into the space again. For Bob, who executes and was never away,
/// her approval still counts, so she can still take it back (§6.9).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_returned_can_still_take_an_approval_back() {
    let _serial = FAILPOINTS.lock().await;
    let t = team(364, PrincipalKind::Human).await;
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, KEEPS_KEYS).await;
    let network = loopback_network(&ca, t.pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let system = HttpSystem::new(network, Limits::default(), e2_target(&fake));
    let holders = [&t.bob, &t.carol];
    let other = effect_request(&t.alice, &holders, &t.a, t.space, CHARGE_E2, 5).await;
    let request = effect_request(&t.alice, &holders, &t.a, t.space, DEPLOY_E2, 6).await;
    let runner = EffectRunner::new(t.bob.endpoint.clone());
    let claimed = runner.claim(&t.b, t.space, request, Generation(1)).await;
    claimed.unwrap();
    let carol = &t.carol.endpoint;
    let ask = carol.approval_request(t.space, request).await.unwrap();
    let until = t.pki.now().saturating_add(DurationMs::from_mins(20));
    let approval = carol.approve(ask, ApprovalDecision::Approve, until);
    let approval = approval.await.unwrap();
    t.c.wait_accepted(approval, WAIT).await.unwrap();
    let approval = carol.sent_ref(approval).await.unwrap();

    t.c.close().await;
    let alice = (&t.alice, &t.a);
    miss_a_limit(&t.pki, &t.broker, alice, &t.carol, (t.space, other)).await;
    let c = BrokerClient::start(carol.clone(), t.broker.connector());
    c.connected(WAIT).await.unwrap();
    let_in_again(alice, &t.carol, t.space).await;
    released(&t.carol, t.space).await;

    assert!(carol.revoke_approval(approval, &c).await.unwrap());
    let tip = carol.space_info(t.space).await.unwrap().cursor;
    eventually(&t.bob.endpoint, || async {
        t.bob.endpoint.space_info(t.space).await.unwrap().cursor >= tip
    })
    .await;
    common::confirm_growth(&t.bob, t.space).await;
    let ran = runner.run(&t.b, t.space, request, &system).await;
    assert_eq!(ran.unwrap_err().outcome(), Outcome::PolicyDenied);
    assert_eq!(fake.counts().requests, 0);
    t.a.close().await;
    t.b.close().await;
    c.close().await;
}

/// Whoever gave a grant narrowed it, and the device that is to use it missed that for good (§14.9). It
/// can't say what is left of the grant, so nothing is started with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_grant_that_may_have_been_narrowed_starts_nothing() {
    let _serial = FAILPOINTS.lock().await;
    let t = team(366, PrincipalKind::Human).await;
    let grant = effect_request(&t.alice, &[&t.carol], &t.a, t.space, CHARGE_E2, 5).await;
    let starts = async || {
        let operation = Some((CHARGE_E2.to_owned(), Vec::new()));
        let verified = t.carol.endpoint.verified_grant(t.space, grant, operation);
        verified.await.map(drop).map_err(|error| error.outcome())
    };
    assert_eq!(starts().await, Ok(()));
    t.c.close().await;
    miss_a_limit(
        &t.pki,
        &t.broker,
        (&t.alice, &t.a),
        &t.carol,
        (t.space, grant),
    )
    .await;
    assert_eq!(starts().await, Err(Outcome::PolicyInputStale));
    t.a.close().await;
    t.b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_human_approval_needs_a_ceremony_from_a_verified_client_on_a_separated_channel() {
    let _serial = FAILPOINTS.lock().await;
    let t = team(361, PrincipalKind::Human).await;
    let ca = TestCa::new();
    let fake = ExternalFake::start(
        &ca,
        ExternalMode::Conforming {
            retention: Duration::from_secs(30 * 24 * 3600),
        },
    )
    .await;
    let network = loopback_network(&ca, t.pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let system = HttpSystem::new(network, Limits::default(), e2_target(&fake));
    let request = effect_request(&t.alice, &[&t.bob, &t.carol], &t.a, t.space, PAYOUT_E2, 5).await;
    let runner = EffectRunner::new(t.bob.endpoint.clone());
    runner
        .claim(&t.b, t.space, request, Generation(1))
        .await
        .unwrap();
    let expiry = t
        .carol
        .endpoint
        .now()
        .saturating_add(DurationMs::from_mins(20));
    // The machine path gets `ceremony-required` with a proposal; nothing is sent.
    let ask = t
        .carol
        .endpoint
        .approval_request(t.space, request)
        .await
        .unwrap();
    let SdkError::CeremonyRequired(proposal) = t
        .carol
        .endpoint
        .approve(ask, ApprovalDecision::Approve, expiry)
        .await
        .unwrap_err()
    else {
        panic!("a human decision needs a ceremony");
    };
    let rendered = t.carol.endpoint.proposal(proposal).await.unwrap();
    assert!(
        rendered.text.contains(PAYOUT_E2),
        "rendered from the typed fields"
    );
    // Not a verified ceremony client: it signs nothing.
    let refused = t
        .carol
        .endpoint
        .confirm_proposal(
            rendered.proposal.clone(),
            CeremonyDecision::Confirm,
            CeremonyChannel::SeparateDevice,
        )
        .await
        .unwrap_err();
    assert_eq!(refused.outcome(), Outcome::CeremonyRequired);
    assert!(rendered.text.contains("Unsigned argument: 5"));
    assert!(rendered.text.contains("Resolved immutable scope"));
    // Its release verifies through release transparency (decision B3).
    let now = t.carol.endpoint.now();
    t.carol
        .endpoint
        .verify_client_release(
            common::release::trust(),
            common::release::update(3, now, &[1, 2]),
            0,
        )
        .await
        .unwrap();
    // Transparency alone says nothing about the wording or flows (§20.1).
    let refused = t
        .carol
        .endpoint
        .confirm_proposal(
            rendered.proposal.clone(),
            CeremonyDecision::Confirm,
            CeremonyChannel::SeparateDevice,
        )
        .await
        .unwrap_err();
    assert_eq!(refused.outcome(), Outcome::CeremonyRequired);
    let mut other_config = common::release::reviewed(3);
    other_config.ceremony.as_mut().unwrap().0 = "other".into();
    for trust in [common::release::reviewed(1), other_config] {
        t.carol
            .endpoint
            .verify_client_release(trust, common::release::update(3, now, &[1, 2]), 0)
            .await
            .unwrap();
        let signed = t
            .carol
            .endpoint
            .confirm_proposal(
                rendered.proposal.clone(),
                CeremonyDecision::Confirm,
                CeremonyChannel::SeparateDevice,
            )
            .await;
        assert_eq!(signed.unwrap_err().outcome(), Outcome::CeremonyRequired);
    }
    t.carol
        .endpoint
        .verify_client_release(
            common::release::reviewed(3),
            common::release::update(3, now, &[1, 2]),
            0,
        )
        .await
        .unwrap();
    // A shell on a CC-3 host is not a separated channel for a human approval (F1).
    let shell = t
        .carol
        .endpoint
        .confirm_proposal(
            rendered.proposal.clone(),
            CeremonyDecision::Confirm,
            CeremonyChannel::SharedShell,
        )
        .await
        .unwrap();
    assert_eq!(
        t.carol
            .endpoint
            .approve_with_ceremony(proposal, shell)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::SeparationRequired
    );
    // A confirmation over another rendering is rejected (AT-CER-5).
    let mut forged = t
        .carol
        .endpoint
        .confirm_proposal(
            rendered.proposal.clone(),
            CeremonyDecision::Confirm,
            CeremonyChannel::SeparateDevice,
        )
        .await
        .unwrap();
    forged.statement.rendered = rtk_proto::RenderedDigest([7; 32]);
    assert!(
        t.carol
            .endpoint
            .approve_with_ceremony(proposal, forged)
            .await
            .is_err()
    );
    // Before the ceremony completes the operation does not run.
    assert_eq!(
        runner
            .run(&t.b, t.space, request, &system)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(fake.counts().requests, 0);
    let confirmed = t
        .carol
        .endpoint
        .confirm_proposal(
            rendered.proposal,
            CeremonyDecision::Confirm,
            CeremonyChannel::SeparateDevice,
        )
        .await
        .unwrap();
    let approval = t
        .carol
        .endpoint
        .approve_with_ceremony(proposal, confirmed)
        .await
        .unwrap();
    let seq = t.c.wait_accepted(approval, WAIT).await.unwrap();
    eventually(&t.bob.endpoint, || async {
        t.bob.endpoint.space_info(t.space).await.unwrap().cursor >= seq
    })
    .await;
    let outcome = runner.run(&t.b, t.space, request, &system).await.unwrap();
    assert!(matches!(outcome, EffectOutcome::Done { .. }), "{outcome:?}");
    assert_eq!(fake.counts().performed, 1);
    t.a.close().await;
    t.b.close().await;
    t.c.close().await;
}

async fn uncertain_append<P, J>(p: Pair<P, J>)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let ca = TestCa::new();
    let fake = ExternalFake::start(
        &ca,
        ExternalMode::Conforming {
            retention: Duration::from_secs(30 * 24 * 3600),
        },
    )
    .await;
    let system = HttpSystem::new(
        loopback_network(&ca, p.pki.clock.clone(), &[port_of(&fake.effect_url())]),
        Limits::default(),
        e2_target(&fake),
    );
    let runner = EffectRunner::new(p.bob.endpoint.clone());
    failpoints::set("journal.after_append", Action::Error);
    let result = runner.run(&p.b, p.space, p.request, &system).await;
    failpoints::remove("journal.after_append");
    assert_eq!(
        result.unwrap_err().outcome(),
        Outcome::JournalUnavailable,
        "an uncertain append is no acknowledgment, so its exact event stays retryable"
    );
    assert_eq!(
        fake.counts().requests,
        0,
        "no call before durable acknowledgment"
    );
    let attempts = runner.attempts(p.space, p.request).await.unwrap();
    assert_eq!(attempts.len(), 1);
    let prior = p.broker.evidence_entries(p.space).await;
    assert_eq!(
        prior.len(),
        1,
        "the broker really committed before losing its reply"
    );
    assert!(matches!(
        runner.run(&p.b, p.space, p.request, &system).await.unwrap(),
        EffectOutcome::Done { .. }
    ));
    assert_eq!(runner.attempts(p.space, p.request).await.unwrap(), attempts);
    let after = p.broker.evidence_entries(p.space).await;
    assert_eq!(
        after[0], prior[0],
        "retry preserves the complete event and its deduplication key"
    );
    assert_eq!(after.len(), 2, "one attempt and one outcome");
    assert_eq!(fake.counts().performed, 1);
    p.a.close().await;
    p.b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_uncertain_journal_append_retries_the_same_event_on_sqlite() {
    let _serial = FAILPOINTS.lock().await;
    uncertain_append(pair(CHARGE_E2, 7551).await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_uncertain_journal_append_retries_the_same_event_on_postgresql() {
    let _serial = FAILPOINTS.lock().await;
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    uncertain_append(pair_at(pki, broker, CHARGE_E2, 7553).await).await;
}

async fn restored_broker<P, J>(p: Pair<P, J>)
where
    P: rtk_store::PrimaryStore
        + rtk_store::JournalApplier
        + rtk_store::RestoreStore
        + Send
        + Sync
        + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let ca = TestCa::new();
    let fake = ExternalFake::start(
        &ca,
        ExternalMode::Conforming {
            retention: Duration::from_secs(30 * 24 * 3600),
        },
    )
    .await;
    let system = HttpSystem::new(
        loopback_network(&ca, p.pki.clock.clone(), &[port_of(&fake.effect_url())]),
        Limits::default(),
        e2_target(&fake),
    );
    let runner = EffectRunner::new(p.bob.endpoint.clone());
    p.broker
        .restore_gate(&rtk_store::RestoreDecision::FailClosed {
            failures: vec![(
                rtk_store::JournalKind::Evidence,
                rtk_store::RestoreFailure::LocalOnly,
            )],
            evidence_gaps: Vec::new(),
        })
        .await;
    let thread = p
        .alice
        .endpoint
        .space_info(p.space)
        .await
        .unwrap()
        .main_thread;
    let id = p
        .alice
        .endpoint
        .send_text(
            p.space,
            thread,
            "ordinary messaging after local restore".into(),
        )
        .await
        .unwrap();
    p.a.wait_accepted(id, WAIT).await.unwrap();
    assert_eq!(
        runner
            .run(&p.b, p.space, p.request, &system)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::OutcomeUnknown {
            reason: Some(UnknownReason::EvidenceGap)
        },
        "a restore gap is preserved, never reclassified as an uncertain append retry"
    );
    assert_eq!(fake.counts().requests, 0);
    p.broker
        .restore_gate(&rtk_store::RestoreDecision::FailClosed {
            failures: vec![(
                rtk_store::JournalKind::Authority,
                rtk_store::RestoreFailure::Unavailable,
            )],
            evidence_gaps: Vec::new(),
        })
        .await;
    let id = p
        .alice
        .endpoint
        .send_text(p.space, thread, "cannot send under a full gate".into())
        .await
        .unwrap();
    assert_eq!(
        p.a.wait_accepted(id, WAIT).await.unwrap_err().outcome(),
        Outcome::JournalUnavailable
    );
    assert_eq!(fake.counts().requests, 0);
    p.a.close().await;
    p.b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn broker_restore_levels_keep_messaging_and_effect_refusals_distinct_on_sqlite() {
    let _serial = FAILPOINTS.lock().await;
    restored_broker(pair(CHARGE_E2, 7561).await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn broker_restore_levels_keep_messaging_and_effect_refusals_distinct_on_postgresql() {
    let _serial = FAILPOINTS.lock().await;
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    restored_broker(pair_at(pki, broker, CHARGE_E2, 7563).await).await;
}

/// A protocol-only custodian consumer: the SDK and rtk-proto suffice; no dependency on the
/// custodian service (which integrates on its own branch) is needed to construct its passport.
struct CustodianUseContract {
    broker: common::SqliteBroker,
    executor_key: rtk_crypto::VerifyingKey,
    class: rtk_types::EffectClass,
    retention: DurationMs,
    uses: std::sync::Mutex<Vec<rtk_proto::UseRequest>>,
}
impl rtk_sdk::ExternalSystem for CustodianUseContract {
    fn declaration(&self) -> ExternalDeclaration {
        ExternalDeclaration {
            durable_external_keys: self.class == rtk_types::EffectClass::E2,
            external_lookup: self.class == rtk_types::EffectClass::E2,
            external_retention: self.retention,
            duplicate_tolerant: false,
        }
    }
    fn target(&self) -> &str {
        "custodian:bound:contract"
    }
    async fn call(
        &self,
        permit: &rtk_sdk::EffectPermit,
        _op: &str,
        args: &[u8],
    ) -> rtk_sdk::CallResult {
        let entries = self.broker.evidence_entries(permit.space).await;
        let attempt = entries
            .iter()
            .find_map(
                |entry| match rtk_proto::EvidenceEvent::from_body(entry.body()).unwrap() {
                    rtk_proto::EvidenceEvent::Attempt(a)
                        if a.record().statement.attempt_id == permit.attempt =>
                    {
                        Some(a.record().clone())
                    }
                    _ => None,
                },
            )
            .expect("the use cannot reach the custodian before its attempt is durable");
        let record = attempt.verify(&self.executor_key).unwrap();
        assert_eq!(record.effect_class, self.class);
        assert_eq!(record.request_id, permit.request);
        assert_eq!(record.effect_id, permit.effect);
        assert_eq!(record.claim_generation, permit.claim_generation);
        let cell = rtk_crypto::SigningKey::generate(
            &mut rtk_crypto::SeededRng::from_u64(7590),
            rtk_crypto::KeyClass::Session,
        );
        let request = rtk_proto::UseRequest {
            handle: rtk_types::SecretHandleId::from_bytes([9; 16]),
            use_name: "bound:contract".into(),
            parameters: args.to_vec(),
            space: permit.space,
            request_id: permit.request,
            effect: permit.custodian_effect(),
            clause: "contract".into(),
            nonce: [10; 32],
            cell_key: cell.verifying_key(),
            attestation: b"opaque cell attestation".to_vec(),
            on_behalf_of: None,
        };
        let passport = rtk_proto::Signed::sign(request, &cell).unwrap();
        let decoded: rtk_proto::Signed<rtk_proto::UseRequest> =
            rtk_codec::from_slice(&rtk_codec::to_vec(&passport).unwrap()).unwrap();
        let received = decoded.verify(&cell.verifying_key()).unwrap();
        let rtk_proto::UseEffect::Journaled {
            class,
            attempt_id,
            ext_key,
            claim_generation,
        } = received.effect
        else {
            panic!("an external use needs journal evidence")
        };
        assert_eq!(attempt_id, record.attempt_id);
        assert_eq!(ext_key, permit.ext_key);
        assert_eq!(claim_generation, Some(record.claim_generation));
        assert_eq!(
            class,
            if self.class == rtk_types::EffectClass::E2 {
                rtk_proto::ExternalClass::E2
            } else {
                rtk_proto::ExternalClass::E3
            }
        );
        self.uses.lock().unwrap().push(received.clone());
        rtk_sdk::CallResult::Done(rtk_sdk::ExternalResponse {
            status: Some(200),
            body: b"use complete".to_vec(),
        })
    }
    async fn lookup(&self, _permit: &rtk_sdk::EffectPermit) -> rtk_sdk::LookupAnswer {
        rtk_sdk::LookupAnswer::NotFound
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn custodian_use_requests_carry_the_durable_attempt_and_external_key_for_e2_and_e3() {
    let _serial = FAILPOINTS.lock().await;
    for (op, class) in [
        (CHARGE_E2, rtk_types::EffectClass::E2),
        (NOTIFY_E3, rtk_types::EffectClass::E3),
    ] {
        let p = pair(op, 7591).await;
        let system = CustodianUseContract {
            broker: p.broker.clone(),
            executor_key: p.bob.endpoint.device_key(),
            class,
            retention: DurationMs::from_days(30),
            uses: Default::default(),
        };
        let runner = EffectRunner::new(p.bob.endpoint.clone());
        assert!(matches!(
            runner.run(&p.b, p.space, p.request, &system).await.unwrap(),
            EffectOutcome::Done { .. }
        ));
        assert_eq!(system.uses.lock().unwrap().len(), 1);
        p.a.close().await;
        p.b.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn effect_retention_classification_consumes_the_configured_retry_and_redrive_windows() {
    let _serial = FAILPOINTS.lock().await;
    let p = pair(CHARGE_E2, 7593).await;
    p.bob
        .endpoint
        .configure_operational_defaults(rtk_types::OperationalDefaults {
            retry_horizon: DurationMs::from_secs(1),
            redrive_window: DurationMs::from_secs(1),
            signature_freshness: DurationMs::from_millis(100),
            ..Default::default()
        })
        .await
        .unwrap();
    // Seven days meets §3.9's dedup floor and the configured 2.1-second required window,
    // while falling short of C1's default 24-hour retry plus seven-day redrive window.
    let system = CustodianUseContract {
        broker: p.broker.clone(),
        executor_key: p.bob.endpoint.device_key(),
        class: rtk_types::EffectClass::E2,
        retention: DurationMs::from_days(7),
        uses: Default::default(),
    };
    let runner = EffectRunner::new(p.bob.endpoint.clone());
    assert!(matches!(
        runner.run(&p.b, p.space, p.request, &system).await.unwrap(),
        EffectOutcome::Done { .. }
    ));
    assert_eq!(system.uses.lock().unwrap().len(), 1);
    p.a.close().await;
    p.b.close().await;
}

/// §10.2. Two interrupted calls, then a fresh runner with the second
/// in its local log. Use a signed history with the first attempt dated
/// across the retention boundary so the live request's grant stays valid.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_interrupted_e2_call_cannot_renew_the_providers_window() {
    use rtk_crypto::KeyStore;
    use rtk_proto::{AttemptEvent, EvidenceEvent, JournalEntry, JournalHead, Scope, Signed};
    let _serial = FAILPOINTS.lock().await;
    // Signed age (seconds) and the time spent taking the durable permit.
    let window = 30 * 24 * 3600;
    for (age, wait) in [(window + 1, 0), (window - 5, 4), (window - 5, 6)] {
        let clock = ManualClock::new(SystemClock.now());
        let pki = Pki::new(Arc::new(clock.clone()));
        let broker = pki.sqlite_broker();
        let p = pair_at(pki, broker, CHARGE_E2, 3270 + wait).await;
        let ca = TestCa::new();
        let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
        let network = loopback_network(&ca, p.pki.clock.clone(), &[port_of(&fake.effect_url())]);
        let system = HttpSystem::new(network, Limits::default(), e2_target(&fake));
        let (space, request) = (p.space, p.request);
        let endpoint = &p.bob.endpoint;
        let runner = EffectRunner::new(endpoint.clone());
        p.broker.serve_evidence();
        let mut dated = None;
        for count in 1..=2 {
            failpoints::set("executor.pb3", Action::Error);
            let interrupted = runner.run(&p.b, space, request, &system).await;
            failpoints::remove("executor.pb3");
            assert!(interrupted.is_err());
            assert_eq!(fake.counts().performed, count);
            // The second call reads the journal, so that shows the earlier date from here on.
            let mut entries = p.broker.evidence_entries(space).await;
            assert_eq!(entries.len() as u64, count);
            if count == 1 {
                let EvidenceEvent::Attempt(first) =
                    EvidenceEvent::from_body(entries[0].body()).unwrap()
                else {
                    panic!("missing first attempt")
                };
                let key = p.bob.keystore.signing_key(rtk_sdk::DEVICE_KEY).unwrap();
                let mut first = first.record().statement.clone();
                first.time = p.pki.now().checked_sub(DurationMs::from_secs(age)).unwrap();
                let first = Signed::sign(first, &key.unwrap()).unwrap();
                let earlier = EvidenceEvent::Attempt(Box::new(
                    AttemptEvent::new(first, None, BTreeSet::new()).unwrap(),
                ));
                dated = Some(
                    JournalEntry::after(
                        &JournalHead::genesis(Scope::Space(space)),
                        entries[0].generation(),
                        earlier.dedup_key().unwrap(),
                        earlier.to_body().unwrap(),
                    )
                    .unwrap(),
                );
            }
            entries[0] = dated.clone().unwrap();
            if let [first, second] = entries.as_mut_slice() {
                *second = JournalEntry::after(
                    &first.head(),
                    second.generation(),
                    second.dedup_key(),
                    second.body().to_vec(),
                )
                .unwrap();
            }
            p.broker.show_journal(entries);
        }
        p.b.synchronize_evidence(space).await.unwrap();
        let fresh = EffectRunner::new(endpoint.clone());
        if wait > 0 {
            let elapsed = clock.clone();
            failpoints::pause_once("executor.before_external_call", async move {
                elapsed.advance(DurationMs::from_secs(wait));
            });
        }
        let before = clock.now();
        let outcome = fresh.run(&p.b, space, request, &system).await.unwrap();
        assert_eq!(
            clock.now(),
            before.saturating_add(DurationMs::from_secs(wait))
        );
        if age + wait < window {
            assert!(matches!(outcome, EffectOutcome::Done { .. }));
            assert_eq!(fake.counts().requests, 3);
        } else {
            assert!(matches!(outcome, EffectOutcome::OutcomeUnknown { .. }));
            assert_eq!(fake.counts().requests, 2);
        }
        p.a.close().await;
        p.b.close().await;
    }
}

async fn retire_reconciler(alice: &Member, carol: &Member) {
    use rtk_crypto::KeyStore;
    let key = alice
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let removal = rtk_proto::Signed::sign(
        rtk_identity::DeviceSetRemoval {
            ground: None,
            principal: alice.principal,
            device: alice.device,
            removed_at: alice.endpoint.now(),
        },
        &key,
    )
    .unwrap();
    carol
        .endpoint
        .record_device_removal(removal, key.verifying_key())
        .await
        .unwrap();
}

// A decision can reach the journal without the sealed copy ever being sent.
async fn journal_absence(
    alice: &Member,
    broker: &common::SqliteBroker,
    space: SpaceId,
    attempt: &rtk_proto::AttemptRecord,
    epoch: u64,
    time: rtk_types::Timestamp,
) {
    use rtk_crypto::KeyStore;
    let key = alice
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let decision = rtk_proto::ReconciliationRecord {
        attempt_id: attempt.attempt_id,
        effect_id: attempt.effect_id,
        request_id: attempt.request_id,
        resolution: Resolution::ConfirmedNotDone,
        reconciler: alice.device,
        time,
        next_attempt_epoch: Some(epoch),
        ceremony: None,
    };
    broker
        .journal_evidence(
            space,
            rtk_proto::EvidenceEvent::Reconciliation(
                rtk_proto::Signed::sign(decision, &key).unwrap(),
            ),
        )
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replacement_uses_the_round_of_a_former_reconciler() {
    exercise_extension(End::Resume, false, Some(Retirement::Former)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_rounds_with_reversed_attempt_ids_and_decision_clocks() {
    use rtk_crypto::KeyStore;
    use rtk_proto::{AttemptEvent, EvidenceEvent, Signed};
    let _serial = FAILPOINTS.lock().await;
    let t = team(4119, PrincipalKind::Human).await;
    let space = t.space;
    let request = effect_request(&t.alice, &[&t.bob], &t.a, space, NOTIFY_E3, 7).await;
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
    let network = loopback_network(&ca, t.pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let system = HttpSystem::new(network, Limits::default(), e3_target(&fake));
    let bob = EffectRunner::new(t.bob.endpoint.clone());
    bob.claim(&t.b, space, request, Generation(1))
        .await
        .unwrap();
    stopped_at("executor.pb2", &bob, &t.b, (space, request), &system).await;
    let first = bob
        .journaled_attempt(space, request)
        .await
        .unwrap()
        .unwrap()
        .statement;
    journal_absence(
        &t.alice,
        &t.broker,
        space,
        &first,
        1,
        t.pki.now().saturating_add(DurationMs::from_secs(5)),
    )
    .await;
    // A second signed attempt also stops before calling out. Both ID and clock order
    // put the second decision first.
    let mut second = first.clone();
    second.attempt_id = rtk_types::AttemptId::from_bytes(1u128.to_be_bytes());
    assert!(second.attempt_id < first.attempt_id);
    second.time = t.pki.now();
    let key = t
        .bob
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let record = Signed::sign(second.clone(), &key).unwrap();
    t.broker
        .journal_evidence(
            space,
            EvidenceEvent::Attempt(Box::new(
                AttemptEvent::new(record, None, BTreeSet::new()).unwrap(),
            )),
        )
        .await;
    journal_absence(&t.alice, &t.broker, space, &second, 2, second.time).await;
    t.broker.serve_evidence();
    t.b.synchronize_evidence(space).await.unwrap();
    fake.queue(Disposition::FailAfter(503));
    let third = bob.run(&t.b, space, request, &system).await.unwrap();
    assert!(
        matches!(third, EffectOutcome::OutcomeUnknown { .. }),
        "{third:?}"
    );
    t.a.synchronize_evidence(space).await.unwrap();
    reconcile(&t.alice, &t.a, space, request, Resolution::ConfirmedDone)
        .await
        .unwrap();
    t.b.synchronize_evidence(space).await.unwrap();
    assert_eq!(
        bob.standing(space, request).await.unwrap(),
        rtk_sdk::EffectStanding::Done
    );
    assert_eq!(fake.counts().performed, 1);
    t.a.close().await;
    t.b.close().await;
    t.c.close().await;
}

// A retired reconciler's authentic records must not block replay, but forged ones must.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn evidence_replay_authenticates_reconciliations_after_authority_loss() {
    let _serial = FAILPOINTS.lock().await;
    for removed_device in [false, true] {
        let t = team(4101 + u64::from(removed_device) * 10, PrincipalKind::Human).await;
        let request =
            effect_request(&t.alice, &[&t.bob, &t.carol], &t.a, t.space, NOTIFY_E3, 3).await;
        EffectRunner::new(t.bob.endpoint.clone())
            .claim(&t.b, t.space, request, Generation(1))
            .await
            .unwrap();
        reconcile(
            &t.alice,
            &t.a,
            t.space,
            request,
            Resolution::ConfirmedNotDone,
        )
        .await
        .unwrap();
        t.broker.replay_evidence(&t.carol.endpoint, t.space).await;
        if removed_device {
            retire_reconciler(&t.alice, &t.carol).await;
        } else {
            let id = t
                .alice
                .endpoint
                .publish_authority(
                    t.space,
                    t.alice.principal,
                    rtk_sdk::AuthorityRules {
                        rights: Some([Right::new("send").unwrap()].into_iter().collect()),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            let seq = t.a.wait_accepted(id, WAIT).await.unwrap();
            eventually(&t.carol.endpoint, || async {
                t.carol.endpoint.space_info(t.space).await.unwrap().cursor >= seq
            })
            .await;
            assert_eq!(
                t.carol
                    .endpoint
                    .space_info(t.space)
                    .await
                    .unwrap()
                    .policy_generation,
                Generation(2)
            );
        }
        // Public replay verifies all pages and the authenticated head, rather than leaving
        // the space stuck forever at an otherwise valid historical resolution.
        t.broker.replay_evidence(&t.carol.endpoint, t.space).await;
        // A hostile broker appends an altered resolution under a valid chain and broker
        // signature. Even a removed device's signature must be checked before skipping
        // the record for lack of current authority (§10.3–10.4).
        let mut entries = t.broker.evidence_entries(t.space).await;
        let mut forged = entries
            .iter()
            .find_map(
                |entry| match rtk_proto::EvidenceEvent::from_body(entry.body()).unwrap() {
                    rtk_proto::EvidenceEvent::Reconciliation(record) => Some(record),
                    _ => None,
                },
            )
            .unwrap();
        forged.statement.resolution = Resolution::ConfirmedDone;
        forged.statement.next_attempt_epoch = None;
        let event = rtk_proto::EvidenceEvent::Reconciliation(forged);
        let previous = entries.last().unwrap().head();
        entries.push(
            rtk_proto::JournalEntry::after(
                &previous,
                previous.generation,
                event.dedup_key().unwrap(),
                rtk_codec::to_vec(&event).unwrap(),
            )
            .unwrap(),
        );
        let nonce = t
            .carol
            .endpoint
            .begin_evidence_replay(t.space)
            .await
            .unwrap();
        let head = t
            .carol
            .endpoint
            .replay_evidence(t.space, entries)
            .await
            .unwrap();
        let proof = rtk_proto::Signed::sign(
            rtk_sdk::EvidenceHead {
                gaps: Default::default(),
                space: t.space,
                nonce,
                head,
                at: t.pki.now(),
                claims: [(request, Generation(1))].into(),
            },
            &t.pki.broker,
        )
        .unwrap();
        assert_eq!(
            t.carol
                .endpoint
                .finish_evidence_replay(proof, None)
                .await
                .unwrap_err()
                .outcome(),
            Outcome::SignatureInvalid
        );
        // Refusing the forgery neither marks it complete nor prevents a genuine replay.
        t.broker.replay_evidence(&t.carol.endpoint, t.space).await;
        t.a.close().await;
        t.b.close().await;
        t.c.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invented_attempt_copies_cannot_contradict_the_space_or_block_a_call() {
    use rtk_crypto::KeyStore;
    let _serial = FAILPOINTS.lock().await;
    let t = team(4131, PrincipalKind::Human).await;
    let request = effect_request(&t.alice, &[&t.bob, &t.carol], &t.a, t.space, NOTIFY_E3, 7).await;
    let runner = EffectRunner::new(t.bob.endpoint.clone());
    runner
        .claim(&t.b, t.space, request, Generation(1))
        .await
        .unwrap();
    let thread = t
        .carol
        .endpoint
        .space_info(t.space)
        .await
        .unwrap()
        .main_thread;
    // Carol never held a claim. Also exercise a copy bearing Bob's signature but carried
    // by Carol, and a claimant's own copy with an invented argument commitment.
    for (ordinal, author, sender, client) in [
        (1, &t.carol, &t.carol, &t.c),
        (2, &t.bob, &t.carol, &t.c),
        (3, &t.bob, &t.bob, &t.b),
    ] {
        let key = author
            .keystore
            .signing_key(rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap();
        let attempt = rtk_proto::Signed::sign(
            rtk_proto::AttemptRecord {
                attempt_id: rtk_types::AttemptId::from_bytes([ordinal; 16]),
                effect_id: rtk_crypto::effect_id(&t.space, &request, b""),
                request_id: request,
                claim_generation: Generation(1),
                effect_class: rtk_types::EffectClass::E3,
                executor: author.device,
                time: t.pki.now(),
                disclosure_ref: None,
                args_commitment: rtk_proto::ArgsCommitment([91; 32]),
            },
            &key,
        )
        .unwrap();
        let id = sender
            .endpoint
            .send(rtk_sdk::Compose::new(
                t.space,
                thread,
                rtk_proto::Payload::Control(rtk_proto::ControlPayload::Attempt(attempt)),
            ))
            .await
            .unwrap();
        let seq = client.wait_accepted(id, WAIT).await.unwrap();
        eventually(&t.bob.endpoint, || async {
            t.bob.endpoint.space_info(t.space).await.unwrap().cursor >= seq
        })
        .await;
    }
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
    let system = HttpSystem::new(
        loopback_network(&ca, t.pki.clock.clone(), &[port_of(&fake.effect_url())]),
        Limits::default(),
        e3_target(&fake),
    );
    assert!(matches!(
        runner.run(&t.b, t.space, request, &system).await.unwrap(),
        EffectOutcome::Done { .. }
    ));
    assert_eq!(
        t.bob.endpoint.space_info(t.space).await.unwrap().state,
        rtk_sdk::SpaceState::Active
    );
    assert_eq!(fake.counts().requests, 1);
    // A complete authenticated replay ignores all the unjournaled copies, even if one
    // arrived from the real claimant. The actual journaled outcome wins.
    t.broker.replay_evidence(&t.bob.endpoint, t.space).await;
    assert!(matches!(
        runner.run(&t.b, t.space, request, &system).await.unwrap(),
        EffectOutcome::Done { .. }
    ));
    assert_eq!(fake.counts().requests, 1);
    t.a.close().await;
    t.b.close().await;
    t.c.close().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approval_expiring_after_the_journal_commit_does_not_cancel_the_call() {
    let _serial = FAILPOINTS.lock().await;
    let t = team(4022, PrincipalKind::Human).await;
    let ca = TestCa::new();
    let fake = ExternalFake::start(
        &ca,
        ExternalMode::Conforming {
            retention: Duration::from_secs(30 * 24 * 3600),
        },
    )
    .await;
    let system = HttpSystem::new(
        loopback_network(&ca, t.pki.clock.clone(), &[port_of(&fake.effect_url())]),
        Limits::default(),
        e2_target(&fake),
    );
    let request = effect_request(&t.alice, &[&t.bob, &t.carol], &t.a, t.space, DEPLOY_E2, 4).await;
    let runner = EffectRunner::new(t.bob.endpoint.clone());
    runner
        .claim(&t.b, t.space, request, Generation(1))
        .await
        .unwrap();
    let ask = t
        .carol
        .endpoint
        .approval_request(t.space, request)
        .await
        .unwrap();
    let approval = t
        .carol
        .endpoint
        .approve(
            ask,
            ApprovalDecision::Approve,
            t.pki.now().saturating_add(DurationMs::from_mins(1)),
        )
        .await
        .unwrap();
    let seq = t.c.wait_accepted(approval, WAIT).await.unwrap();
    eventually(&t.bob.endpoint, || async {
        t.bob.endpoint.space_info(t.space).await.unwrap().cursor >= seq
    })
    .await;
    t.broker
        .advance_after_next_attempt(t.clock.clone(), DurationMs::from_mins(2));
    assert!(matches!(
        runner.run(&t.b, t.space, request, &system).await.unwrap(),
        EffectOutcome::Done { .. }
    ));
    assert_eq!(
        fake.counts().requests,
        1,
        "the journal commit consumed the approval while it was valid"
    );
    t.a.close().await;
    t.b.close().await;
    t.c.close().await;
}

struct OutboundIdentitySystem(HttpSystem, rtk_types::EffectId, [u8; 32]);
impl rtk_sdk::ExternalSystem for OutboundIdentitySystem {
    fn declaration(&self) -> ExternalDeclaration {
        self.0.declaration()
    }
    fn target(&self) -> &str {
        self.0.target()
    }
    async fn uses(&self, _: Option<rtk_proto::LedgerId>, _: &str, _: &[u8]) -> Option<[u8; 32]> {
        Some(self.2)
    }
    async fn call(
        &self,
        permit: &rtk_sdk::EffectPermit,
        op: &str,
        args: &[u8],
    ) -> rtk_sdk::CallResult {
        assert_eq!(
            permit.effect, self.1,
            "journaled identity must bind registration, source and platform generation"
        );
        self.0.call(permit, op, args).await
    }
    async fn lookup(&self, permit: &rtk_sdk::EffectPermit) -> rtk_sdk::LookupAnswer {
        self.0.lookup(permit).await
    }
}
async fn outbound_identity<P, J>(pki: Pki, broker: common::TestBroker<P, J>)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let mut p = pair_at(pki, broker, NOTIFY_E3, 8731).await;
    let info = p.alice.endpoint.space_info(p.space).await.unwrap();
    let source = rtk_types::MessageRef {
        space: p.space,
        seq: rtk_types::Seq(1),
        header_digest: rtk_types::HeaderDigest::from_bytes([13; 32]),
    };
    let event = rtk_sdk::OutboundEvent {
        registration: rtk_types::RegistrationId::from_bytes([73; 16]),
        message: source,
        generation: Generation(7),
    };
    let capability = p
        .alice
        .endpoint
        .grant_capability(
            p.space,
            p.alice.endpoint.device_key(),
            [Right::new(NOTIFY_E3).unwrap()].into(),
            DurationMs::from_mins(30),
        )
        .await
        .unwrap();
    let (id, request) = p
        .alice
        .endpoint
        .request(RequestSpec {
            space: p.space,
            thread: info.main_thread,
            op: NOTIFY_E3.into(),
            args: event.arguments(b"fixed notice").unwrap(),
            capability,
            deadline: p.pki.now().saturating_add(DurationMs::from_hours(1)),
            parent: None,
            audience: Audience::ThreadSubscribers,
            wake: WakeLevel::None,
            wake_targets: BTreeSet::new(),
        })
        .await
        .unwrap();
    let seq = p.a.wait_accepted(id, WAIT).await.unwrap();
    eventually(&p.bob.endpoint, || async {
        p.bob
            .endpoint
            .inbox()
            .await
            .unwrap()
            .iter()
            .any(|m| m.message.seq == seq)
    })
    .await;
    let runner = EffectRunner::new(p.bob.endpoint.clone());
    runner
        .claim(&p.b, p.space, request, Generation(1))
        .await
        .unwrap();
    let step = rtk_codec::to_vec(&(event.registration, source, Generation(7))).unwrap();
    let expected = rtk_crypto::effect_id(&p.space, &request, &step);
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
    let mut system = OutboundIdentitySystem(
        HttpSystem::new(
            loopback_network(&ca, p.pki.clock.clone(), &[port_of(&fake.effect_url())]),
            Limits::default(),
            e3_target(&fake),
        ),
        expected,
        [1; 32],
    );
    // Before append, a retry must prove the same credential use under the same attempt.
    failpoints::set("executor.pb1", Action::Error);
    let prepared = runner.run(&p.b, p.space, request, &system).await;
    failpoints::remove("executor.pb1");
    assert!(matches!(prepared, Err(SdkError::Failpoint(_))));
    system.2 = [2; 32];
    assert_eq!(
        runner
            .run(&p.b, p.space, request, &system)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(fake.counts().requests, 0);
    system.2 = [1; 32];
    assert!(matches!(
        runner.run(&p.b, p.space, request, &system).await.unwrap(),
        EffectOutcome::Done { .. }
    ));
    let attempts = runner.known_attempts(p.space, request).await.unwrap();
    assert_eq!(attempts.len(), 1);
    p.b.close().await;
    p.bob.reopen(&p.pki).await;
    let b = BrokerClient::start(p.bob.endpoint.clone(), p.broker.connector());
    b.connected(WAIT).await.unwrap();
    p.broker.replay_evidence(&p.bob.endpoint, p.space).await;
    let reopened = EffectRunner::new(p.bob.endpoint.clone());
    assert_eq!(
        reopened
            .outbound_arguments(p.space, request)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    p.bob.endpoint.apply_feeds(p.pki.feeds(2)).await.unwrap();
    p.bob.endpoint.complete_resync().await.unwrap();
    let bytes = reopened.outbound_arguments(p.space, request).await.unwrap();
    let message = p.alice.endpoint.sent_ref(id).await.unwrap();
    let damage = damage::DamagedBody::record_missing(&p.bob, message);
    let error = reopened
        .outbound_arguments(p.space, request)
        .await
        .unwrap_err();
    assert!(matches!(error, SdkError::Store(_)), "{error:?}");
    damage.lift();
    assert_eq!(
        reopened.outbound_arguments(p.space, request).await.unwrap(),
        bytes
    );
    let (restored, payload) = rtk_sdk::OutboundEvent::decode_arguments(&bytes).unwrap();
    assert_eq!(restored, event);
    assert_eq!(payload.as_slice(), b"fixed notice");
    assert_eq!(
        reopened.known_attempts(p.space, request).await.unwrap(),
        attempts
    );
    assert!(matches!(
        reopened.run(&b, p.space, request, &system).await.unwrap(),
        EffectOutcome::Done { .. }
    ));
    assert_eq!(fake.counts().requests, 1);
    // A newly admitted device has never received the request or its private arguments.
    let mut phone = p.bob.link_device(&p.pki, 8733).await;
    introduce(&p.alice, &phone).await;
    let phone_client = BrokerClient::start(phone.endpoint.clone(), p.broker.connector());
    phone_client.connected(WAIT).await.unwrap();
    common::join(&p.pki, &p.alice, &p.a, &phone, p.space).await;
    assert_eq!(
        EffectRunner::new(phone.endpoint.clone())
            .outbound_arguments(p.space, request)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotFound
    );
    phone_client.close().await;
    phone.reopen(&p.pki).await;
    let phone_client = BrokerClient::start(phone.endpoint.clone(), p.broker.connector());
    phone_client.connected(WAIT).await.unwrap();
    p.broker.replay_evidence(&phone.endpoint, p.space).await;
    phone.endpoint.apply_feeds(p.pki.feeds(2)).await.unwrap();
    phone.endpoint.complete_resync().await.unwrap();
    assert_eq!(
        EffectRunner::new(phone.endpoint.clone())
            .outbound_arguments(p.space, request)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotFound
    );
    phone_client.close().await;
    p.a.close().await;
    b.close().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn outbound_identity_survives_restart_and_evidence_replay_sqlite() {
    let _serial = FAILPOINTS.lock().await;
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    outbound_identity(pki, broker).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn outbound_identity_survives_restart_and_evidence_replay_postgres() {
    let _serial = FAILPOINTS.lock().await;
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    outbound_identity(pki, broker).await;
}

/// A component that must name the effects a swap leaves behind (§16.5) asks the journal: an
/// effect is unreconciled while its attempt is acknowledged and neither a definite outcome nor
/// a reconciler's resolution exists for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_effect_is_unreconciled_until_its_outcome_is_known_or_a_reconciler_settles_it() {
    let _serial = FAILPOINTS.lock().await;
    let t = team(351, PrincipalKind::Agent).await;
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
    let network = loopback_network(&ca, t.pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let system = HttpSystem::new(network, Limits::default(), e3_target(&fake));
    let runner = EffectRunner::new(t.bob.endpoint.clone());
    let space = t.space;
    let begin = |tag: u32| {
        let (alice, bob, carol, a) = (&t.alice, &t.bob, &t.carol, &t.a);
        async move { effect_request(alice, &[bob, carol], a, space, NOTIFY_E3, tag).await }
    };

    // Before anything was attempted there is nothing to report.
    let untouched = begin(4).await;
    assert!(
        runner
            .unreconciled_attempt(space, untouched)
            .await
            .unwrap()
            .is_none()
    );

    // An effect that finished with a definite outcome is not unreconciled.
    let finished = begin(5).await;
    runner
        .claim(&t.b, space, finished, Generation(1))
        .await
        .unwrap();
    assert!(matches!(
        runner.run(&t.b, space, finished, &system).await.unwrap(),
        EffectOutcome::Done { .. }
    ));
    assert!(
        runner
            .unreconciled_attempt(space, finished)
            .await
            .unwrap()
            .is_none()
    );

    // An attempt the journal never acknowledged was never called: nothing is left running.
    let unacknowledged = begin(7).await;
    runner
        .claim(&t.b, space, unacknowledged, Generation(1))
        .await
        .unwrap();
    failpoints::set("executor.pb1", Action::Error);
    assert!(
        runner
            .run(&t.b, space, unacknowledged, &system)
            .await
            .is_err()
    );
    failpoints::remove("executor.pb1");
    assert!(
        runner
            .unreconciled_attempt(space, unacknowledged)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        fake.counts().requests,
        1,
        "only the finished effect called out"
    );

    // One whose answer cannot be told is, and it names the attempt that was journaled first.
    let unknown = begin(6).await;
    runner
        .claim(&t.b, space, unknown, Generation(1))
        .await
        .unwrap();
    fake.queue(Disposition::FailAfter(503));
    assert_eq!(
        runner.run(&t.b, space, unknown, &system).await.unwrap(),
        EffectOutcome::OutcomeUnknown { reason: None }
    );
    let attempt = runner
        .unreconciled_attempt(space, unknown)
        .await
        .unwrap()
        .expect("an acknowledged attempt without an outcome is unreconciled");
    assert_eq!(attempt.statement.request_id, unknown);
    assert_eq!(
        Some(attempt),
        runner.journaled_attempt(space, unknown).await.unwrap()
    );

    // A reconciler's resolution settles it, wherever the executor learns of it.
    reconcile(&t.alice, &t.a, space, unknown, Resolution::Abandoned)
        .await
        .unwrap();
    eventually(&t.bob.endpoint, || async {
        runner
            .unreconciled_attempt(space, unknown)
            .await
            .unwrap()
            .is_none()
    })
    .await;

    // A resolution settles the attempt it names. `confirmed-not-done` allows one deliberate
    // re-run, and if that attempt is unknown in turn, the earlier resolution does not hide it.
    let rerun = begin(8).await;
    runner
        .claim(&t.b, space, rerun, Generation(1))
        .await
        .unwrap();
    let before = fake.counts().requests;
    fake.queue(Disposition::FailAfter(503));
    assert_eq!(
        runner.run(&t.b, space, rerun, &system).await.unwrap(),
        EffectOutcome::OutcomeUnknown { reason: None }
    );
    let first = runner
        .unreconciled_attempt(space, rerun)
        .await
        .unwrap()
        .expect("the first attempt is unknown")
        .statement
        .attempt_id;
    let alice = EffectRunner::new(t.alice.endpoint.clone());
    reconcile(&t.alice, &t.a, space, rerun, Resolution::ConfirmedNotDone)
        .await
        .unwrap();
    eventually(&t.bob.endpoint, || async {
        runner
            .unreconciled_attempt(space, rerun)
            .await
            .unwrap()
            .is_none()
    })
    .await;
    let report = async || {
        let message = t.bob.endpoint.request_trace_message(rerun).await.unwrap();
        let report = t
            .bob
            .endpoint
            .explain_message(message, false, Some(rerun))
            .await
            .unwrap();
        let Some(rtk_explain::explain::Item::Request(detail)) = report.detail() else {
            panic!("missing resolution")
        };
        detail.clone()
    };
    let settled = report().await;
    assert_eq!(settled.final_outcome, None);
    assert_eq!(settled.reconciliations.len(), 1);
    assert_eq!(settled.reconciliations[0].attempt, Some(first));
    assert_eq!(
        settled.reconciliations[0].resolution,
        Resolution::ConfirmedNotDone
    );
    fake.queue(Disposition::FailAfter(503));
    t.broker.serve_evidence();
    assert_eq!(
        runner.run(&t.b, space, rerun, &system).await.unwrap(),
        EffectOutcome::OutcomeUnknown { reason: None }
    );
    let second = runner
        .unreconciled_attempt(space, rerun)
        .await
        .unwrap()
        .expect("the deliberate second attempt is unknown and unreconciled")
        .statement
        .attempt_id;
    assert_eq!(
        report().await.final_outcome,
        Some(Outcome::OutcomeUnknown { reason: None })
    );
    assert_ne!(first, second);
    assert_eq!(fake.counts().requests - before, 2);
    // Resolving the second attempt settles it, once the reconciler has learned of it.
    eventually(&t.alice.endpoint, || async {
        alice.known_attempts(space, rerun).await.unwrap().len() == 2
    })
    .await;
    reconcile(&t.alice, &t.a, space, rerun, Resolution::Abandoned)
        .await
        .unwrap();
    eventually(&t.bob.endpoint, || async {
        runner
            .unreconciled_attempt(space, rerun)
            .await
            .unwrap()
            .is_none()
    })
    .await;
    t.a.close().await;
    t.b.close().await;
    t.c.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconciliation_repeat_checks_the_stored_signature() {
    let _serial = FAILPOINTS.lock().await;
    let t = team(4161, PrincipalKind::Human).await;
    let request = effect_request(&t.alice, &[&t.bob, &t.carol], &t.a, t.space, NOTIFY_E3, 3).await;
    EffectRunner::new(t.bob.endpoint.clone())
        .claim(&t.b, t.space, request, Generation(1))
        .await
        .unwrap();
    reconcile(
        &t.alice,
        &t.a,
        t.space,
        request,
        Resolution::ConfirmedNotDone,
    )
    .await
    .unwrap();
    let thread = t
        .alice
        .endpoint
        .space_info(t.space)
        .await
        .unwrap()
        .main_thread;
    let marker = t
        .alice
        .endpoint
        .send_text(t.space, thread, "resolution delivered".into())
        .await
        .unwrap();
    t.a.wait_accepted(marker, WAIT).await.unwrap();
    let database = rusqlite::Connection::open(&t.alice.db).unwrap();
    let key = database
        .query_row(
            "SELECT key FROM sdk_records WHERE kind='reconciliation'",
            [],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .unwrap();
    let damaged = damage::DamagedBody::record_changed(
        &t.alice,
        "reconciliation",
        key,
        damage::alter_signature::<rtk_proto::ReconciliationRecord>,
    );
    let error = reconcile(
        &t.alice,
        &t.a,
        t.space,
        request,
        Resolution::ConfirmedNotDone,
    )
    .await
    .unwrap_err();
    assert!(matches!(error, SdkError::Store(_)), "{error:?}");
    damaged.lift();
    reconcile(
        &t.alice,
        &t.a,
        t.space,
        request,
        Resolution::ConfirmedNotDone,
    )
    .await
    .unwrap();
    t.a.close().await;
    t.b.close().await;
    t.c.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconciliation_adoption_and_log_reads_check_the_stored_signatures() {
    let _serial = FAILPOINTS.lock().await;
    let t = team(4162, PrincipalKind::Human).await;
    let request = effect_request(&t.alice, &[&t.bob, &t.carol], &t.a, t.space, NOTIFY_E3, 3).await;
    let runner = EffectRunner::new(t.bob.endpoint.clone());
    runner
        .claim(&t.b, t.space, request, Generation(1))
        .await
        .unwrap();
    reconcile(
        &t.alice,
        &t.a,
        t.space,
        request,
        Resolution::ConfirmedNotDone,
    )
    .await
    .unwrap();
    let thread = t
        .alice
        .endpoint
        .space_info(t.space)
        .await
        .unwrap()
        .main_thread;
    let marker = t
        .alice
        .endpoint
        .send_text(t.space, thread, "resolution delivered".into())
        .await
        .unwrap();
    let seq = t.a.wait_accepted(marker, WAIT).await.unwrap();
    eventually(&t.bob.endpoint, || async {
        t.bob.endpoint.space_info(t.space).await.unwrap().cursor >= seq
    })
    .await;
    let database = rusqlite::Connection::open(&t.bob.db).unwrap();
    let (key, resolution): (Vec<u8>, Vec<u8>) = database
        .query_row(
            "SELECT key,value FROM sdk_records WHERE kind='reconciliation' ORDER BY key LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let damaged = damage::DamagedBody::record_changed(
        &t.bob,
        "reconciliation",
        key,
        damage::alter_signature::<rtk_proto::ReconciliationRecord>,
    );
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
    let system = HttpSystem::new(
        loopback_network(&ca, t.pki.clock.clone(), &[port_of(&fake.effect_url())]),
        Limits::default(),
        e3_target(&fake),
    );
    let error = runner
        .run(&t.b, t.space, request, &system)
        .await
        .unwrap_err();
    assert!(matches!(error, SdkError::Store(_)), "{error:?}");
    damaged.lift();
    assert!(matches!(
        runner.run(&t.b, t.space, request, &system).await.unwrap(),
        EffectOutcome::Done { .. }
    ));
    let key = [t.space.as_bytes().as_slice(), request.as_bytes()].concat();
    let damaged = damage::DamagedBody::record_changed(&t.bob, "attempt", key, |bytes| {
        let at = bytes
            .windows(resolution.len())
            .position(|b| b == resolution)
            .unwrap();
        let mut altered = resolution.clone();
        damage::alter_signature::<rtk_proto::ReconciliationRecord>(&mut altered);
        bytes.splice(at..at + resolution.len(), altered);
    });
    let error = runner.attempts(t.space, request).await.unwrap_err();
    assert!(matches!(error, SdkError::Store(_)), "{error:?}");
    damaged.lift();
    assert_eq!(runner.attempts(t.space, request).await.unwrap().len(), 1);
    t.a.close().await;
    t.b.close().await;
    t.c.close().await;
}

/// §20: "a reconciliation inbox that lists every `outcome-unknown` effect". Bob claimed the
/// request and his attempt never reached the journal; Carol took it over and was lost during her
/// call. Bob's own log of the request says nothing about her attempt, and hides nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_inbox_names_the_unknown_effect_of_whoever_took_a_request_over() {
    let _serial = FAILPOINTS.lock().await;
    let t = team(4171, PrincipalKind::Agent).await;
    t.broker.serve_evidence();
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
    let network = loopback_network(&ca, t.pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let system = HttpSystem::new(network, Limits::default(), e3_target(&fake));
    let request = effect_request(&t.alice, &[&t.bob, &t.carol], &t.a, t.space, NOTIFY_E3, 9).await;
    let inbox = async || t.bob.endpoint.unknown_effects(Some(t.space)).await.unwrap();

    let bob = EffectRunner::new(t.bob.endpoint.clone());
    bob.claim(&t.b, t.space, request, Generation(1))
        .await
        .unwrap();
    failpoints::set("executor.pb1", Action::Error);
    assert!(bob.run(&t.b, t.space, request, &system).await.is_err());
    failpoints::remove("executor.pb1");
    assert_eq!(fake.counts().requests, 0);
    let before = inbox().await;
    assert_eq!((before.effects.len(), before.in_progress), (0, 0));

    t.clock.advance(DurationMs::from_mins(11));
    for member in [&t.alice, &t.bob, &t.carol] {
        member.endpoint.apply_feeds(t.pki.feeds(2)).await.unwrap();
    }
    let carol = EffectRunner::new(t.carol.endpoint.clone());
    carol
        .claim(&t.c, t.space, request, Generation(2))
        .await
        .unwrap();
    t.broker.replay_evidence(&t.carol.endpoint, t.space).await;
    failpoints::set("executor.pb3", Action::Error);
    let interrupted = carol.run(&t.c, t.space, request, &system).await;
    failpoints::remove("executor.pb3");
    assert!(interrupted.is_err(), "{interrupted:?}");
    assert_eq!(fake.counts().performed, 1);
    let attempt = carol
        .journaled_attempt(t.space, request)
        .await
        .unwrap()
        .expect("Carol's attempt was journaled")
        .statement
        .attempt_id;

    t.broker.replay_evidence(&t.bob.endpoint, t.space).await;
    t.clock.advance(DurationMs::from_mins(11));
    let found = inbox().await;
    let [effect] = found.effects.as_slice() else {
        panic!("exactly Carol's effect: {found:?}")
    };
    assert_eq!((effect.request, effect.attempt), (request, Some(attempt)));
    assert_eq!(effect.executor, Some(t.carol.device));
    assert_eq!(effect.call_started, None, "her log is not here");

    // Bob takes the request back. His own record, never acknowledged, is older than her attempt
    // and does not send him to the call again.
    for member in [&t.alice, &t.bob, &t.carol] {
        member.endpoint.apply_feeds(t.pki.feeds(2)).await.unwrap();
    }
    bob.claim(&t.b, t.space, request, Generation(3))
        .await
        .unwrap();
    t.broker.replay_evidence(&t.bob.endpoint, t.space).await;
    assert_eq!(
        bob.run(&t.b, t.space, request, &system).await.unwrap(),
        EffectOutcome::OutcomeUnknown { reason: None }
    );
    assert_eq!(fake.counts().performed, 1);
    t.a.close().await;
    t.b.close().await;
    t.c.close().await;
}

/// Bob declines, by the call for that or by a message he puts together himself.
async fn decline(
    t: &Team,
    request: RequestId,
    generation: Generation,
    by_hand: bool,
) -> rtk_sdk::Result<rtk_sdk::OutboxId> {
    let bob = &t.bob.endpoint;
    let thread = bob.space_info(t.space).await.unwrap().main_thread;
    if !by_hand {
        return bob
            .release_claim(t.space, thread, request, generation)
            .await;
    }
    let note = "no".into();
    let payload = rtk_proto::Payload::Progress(rtk_proto::ProgressPayload { request, note });
    let mut compose = rtk_sdk::Compose::new(t.space, thread, payload);
    compose.state_change = Some((rtk_proto::StateChange::Decline, generation));
    compose.request = Some(rtk_sdk::RequestHeader {
        request_id: request,
        parent: None,
        op_class: rtk_types::OpClass::Inform,
        effect_class: None,
        capability: None,
        effect_key: None,
    });
    bob.send(compose).await
}

/// Bob alone may do it, so his decline would tell Alice that nobody was willing (§12.9), and she would
/// ask for the effect again under another key. After a call that may have acted he keeps the claim, and
/// the ways that exist go on: he delivers the result he has, or a reconciler settles what is unknown.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_may_have_acted_outside_does_not_give_the_request_back() {
    let _serial = FAILPOINTS.lock().await;
    let t = team(4181, PrincipalKind::Agent).await;
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
    let network = loopback_network(&ca, t.pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let system = HttpSystem::new(network, Limits::default(), e3_target(&fake));
    let bob = EffectRunner::new(t.bob.endpoint.clone());
    let unknown = Outcome::OutcomeUnknown { reason: None };
    let asks = async |tag| {
        let only = Audience::Principals([t.bob.principal].into());
        let to = [&t.bob];
        let request = effect_request_to(&t.alice, &to, &t.a, t.space, NOTIFY_E3, tag, only).await;
        let claimed = bob.claim(&t.b, t.space, request, Generation(1)).await;
        claimed.unwrap();
        request
    };
    // What Bob's device answers, and what Alice reads once she has seen a decline it let out.
    let gives_back = async |request, by_hand| {
        let id = decline(&t, request, Generation(1), by_hand).await;
        if let Ok(id) = &id {
            let seq = t.b.wait_accepted(*id, WAIT).await.unwrap();
            eventually(&t.alice.endpoint, || async {
                let info = t.alice.endpoint.space_info(t.space).await.unwrap();
                info.cursor >= seq
            })
            .await;
        }
        let read = outcome_of(&t.alice, t.space, request).await;
        (id.map(drop).map_err(|error| error.outcome()), read)
    };
    let interrupted = async |request, boundary| {
        failpoints::set(boundary, Action::Error);
        assert!(bob.run(&t.b, t.space, request, &system).await.is_err());
        failpoints::remove(boundary);
    };

    // The answer was lost, then written down but not handed over.
    let lost = asks(11).await;
    interrupted(lost, "executor.pb3").await;
    let kept = asks(12).await;
    interrupted(kept, "executor.pb4").await;
    assert_eq!(fake.counts().performed, 2);
    for request in [lost, kept] {
        for by_hand in [true, false] {
            let (given, read) = gives_back(request, by_hand).await;
            assert_ne!(read, Some(Outcome::NoWillingExecutor), "it was done");
            assert_eq!(given, Err(unknown.clone()));
        }
    }

    let done = bob.run(&t.b, t.space, kept, &system).await.unwrap();
    assert!(matches!(done, EffectOutcome::Done { .. }), "{done:?}");
    let after = bob.run(&t.b, t.space, lost, &system).await.unwrap();
    assert_eq!(after, EffectOutcome::OutcomeUnknown { reason: None });
    assert_eq!(gives_back(lost, false).await.0, Err(unknown));
    let alice = EffectRunner::new(t.alice.endpoint.clone());
    eventually(&t.alice.endpoint, || async {
        !alice
            .known_attempts(t.space, lost)
            .await
            .unwrap()
            .is_empty()
    })
    .await;
    // The server shows no evidence here, so a person confirms what the reconciler says.
    let settled = reconcile(&t.alice, &t.a, t.space, lost, Resolution::ConfirmedDone).await;
    settled.unwrap();
    eventually(&t.bob.endpoint, || async {
        let run = bob.run(&t.b, t.space, lost, &system).await;
        matches!(run, Ok(EffectOutcome::DoneWithoutAnswer { .. }))
    })
    .await;
    assert_eq!(fake.counts().performed, 2);

    // What definitely did not happen holds nobody.
    let refused = asks(13).await;
    fake.queue(Disposition::FailBefore(422));
    interrupted(refused, "executor.pb4").await;
    let nobody = (Ok(()), Some(Outcome::NoWillingExecutor));
    assert_eq!(gives_back(refused, true).await, nobody);
    assert_eq!(fake.counts().performed, 2);
    t.a.close().await;
    t.b.close().await;
    t.c.close().await;
}

/// Its calls end as listed, and it never reaches anything.
struct Ends(
    ExternalDeclaration,
    std::sync::Mutex<Vec<rtk_sdk::CallResult>>,
);
impl rtk_sdk::ExternalSystem for Ends {
    fn declaration(&self) -> ExternalDeclaration {
        self.0
    }
    fn target(&self) -> &str {
        "https://nowhere.example"
    }
    async fn call(&self, _: &rtk_sdk::EffectPermit, _: &str, _: &[u8]) -> rtk_sdk::CallResult {
        self.1.lock().unwrap().remove(0)
    }
    async fn lookup(&self, _: &rtk_sdk::EffectPermit) -> rtk_sdk::LookupAnswer {
        rtk_sdk::LookupAnswer::Unknown
    }
}

/// Two calls of Bob's provably never left his device, and the copies of both attempts came back to him.
/// He gives the request back all the same. He does not where the first of two may have acted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_never_left_twice_is_given_back() {
    use rtk_sdk::CallResult::{Ambiguous, NotSent};
    let _serial = FAILPOINTS.lock().await;
    let t = team(4201, PrincipalKind::Agent).await;
    let bob = EffectRunner::new(t.bob.endpoint.clone());
    let tolerant = ExternalDeclaration {
        durable_external_keys: false,
        external_lookup: false,
        external_retention: DurationMs::ZERO,
        duplicate_tolerant: true,
    };
    let lost = ExternalResponse {
        status: None,
        body: Vec::new(),
    };
    for (tag, first, given) in [
        (21, NotSent, Ok(())),
        (
            22,
            Ambiguous(lost),
            Err(Outcome::OutcomeUnknown { reason: None }),
        ),
    ] {
        let request = effect_request(&t.alice, &[&t.bob], &t.a, t.space, PING_E3, tag).await;
        let claimed = bob.claim(&t.b, t.space, request, Generation(1)).await;
        claimed.unwrap();
        let system = Ends(tolerant, std::sync::Mutex::new(vec![first, NotSent]));
        while !system.1.lock().unwrap().is_empty() {
            let ran = bob.run(&t.b, t.space, request, &system).await;
            assert_eq!(ran.unwrap_err().outcome(), Outcome::TargetUnavailable);
        }
        eventually(&t.bob.endpoint, || async {
            let known = bob.known_attempts(t.space, request).await.unwrap();
            known.len() == 2
        })
        .await;
        // The copies come back in the order they were sent, before the next thing Bob says.
        let thread = t
            .bob
            .endpoint
            .space_info(t.space)
            .await
            .unwrap()
            .main_thread;
        let said = t.bob.endpoint.send_text(t.space, thread, "tried".into());
        t.b.wait_accepted(said.await.unwrap(), WAIT).await.unwrap();
        let back = decline(&t, request, Generation(1), false).await;
        assert_eq!(back.map(drop).map_err(|error| error.outcome()), given);
    }
    t.a.close().await;
    t.b.close().await;
    t.c.close().await;
}

/// Whoever executes says `epoch-stale`, by a result or by setting the request aside as undeliverable.
/// Wherever Alice reads that of an effect outside, also in what her agent is handed, it says that nobody
/// knows what became of it: asked again, it could happen twice (§10.3).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_that_is_handed_out_asks_for_an_effect_outside_again() {
    let _serial = FAILPOINTS.lock().await;
    let t = team(4211, PrincipalKind::Agent).await;
    let (alice, bob) = (&t.alice.endpoint, &t.bob.endpoint);
    let once = rtk_delivery::RetryPolicy::webhook(4, 1).unwrap();
    retry::set_retry_policy(&t.bob, once);
    let runner = EffectRunner::new(bob.clone());
    let stale = Outcome::EpochStale;
    for (tag, op, read) in [
        (31, CHARGE_E2, Outcome::OutcomeUnknown { reason: None }),
        (32, "send", stale.clone()),
    ] {
        let failed = ResultStatus::Failed(stale.clone());
        let request = effect_request(&t.alice, &[&t.bob], &t.a, t.space, op, tag).await;
        let claimed = runner.claim(&t.b, t.space, request, Generation(1)).await;
        claimed.unwrap();
        let thread = bob.space_info(t.space).await.unwrap().main_thread;
        let result = bob.send_result(t.space, thread, request, failed, Vec::new());
        let result = result.await.unwrap();
        t.b.wait_accepted(result, WAIT).await.unwrap();
        let result = bob.sent_ref(result).await.unwrap();
        eventually(alice, || async {
            let ended = alice.request_result(t.space, request).await.unwrap();
            ended.is_some()
        })
        .await;
        let handed = alice.dispatch(result).await.unwrap();
        let rtk_proto::DispatchPayload::Content(rtk_proto::Payload::Result(handed)) =
            handed.message_value.payload()
        else {
            panic!("a result")
        };
        assert_eq!(handed.status, ResultStatus::Failed(read.clone()), "{op}");

        let aside = effect_request(&t.alice, &[&t.bob], &t.a, t.space, op, tag + 10).await;
        let claimed = runner.claim(&t.b, t.space, aside, Generation(1)).await;
        claimed.unwrap();
        bob.begin_handling(t.space, aside).await.unwrap();
        let reported = bob.report_handling(t.space, aside, Generation(1), Some(stale.clone()));
        let row = reported.await.unwrap();
        assert_eq!(row.state(), rtk_delivery::DeliveryState::Quarantined);
        eventually(alice, || async {
            let seen = alice.request_snapshot(t.space, aside).await.unwrap();
            seen.unwrap().state == rtk_delivery::RequestState::OperationallyClosed
        })
        .await;
        assert_eq!(
            outcome_of(&t.alice, t.space, aside).await,
            Some(read),
            "{op}"
        );
    }
    t.a.close().await;
    t.b.close().await;
    t.c.close().await;
}

/// The decline is on its way and the server has not taken it. The claim still stands on Bob's device, and
/// nothing begins under it any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_claim_that_is_being_given_back_begins_no_effect() {
    let _serial = FAILPOINTS.lock().await;
    let t = team(4191, PrincipalKind::Agent).await;
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
    let network = loopback_network(&ca, t.pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let system = HttpSystem::new(network, Limits::default(), e3_target(&fake));
    let request = effect_request(&t.alice, &[&t.bob], &t.a, t.space, NOTIFY_E3, 14).await;
    let bob = EffectRunner::new(t.bob.endpoint.clone());
    let claimed = bob.claim(&t.b, t.space, request, Generation(1)).await;
    claimed.unwrap();
    t.b.stop().await.unwrap();
    decline(&t, request, Generation(1), false).await.unwrap();
    // Nor does a decline of a claim that Bob doesn't hold bring this one back.
    for by_hand in [true, false] {
        let other = decline(&t, request, Generation(2), by_hand).await;
        assert_eq!(other.unwrap_err().outcome(), Outcome::Fenced);
    }
    let refused = bob.run(&t.b, t.space, request, &system).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::Fenced);
    assert!(bob.attempts(t.space, request).await.unwrap().is_empty());
    assert_eq!(fake.counts().requests, 0);
    t.a.close().await;
    t.c.close().await;
}

/// Bob's one attempt at an E3 effect whose answer cannot be told, with the journal Alice's device
/// can replay.
async fn unknown_effect(t: &Team, tag: u32) -> (RequestId, rtk_types::AttemptId) {
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
    let network = loopback_network(&ca, t.pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let system = HttpSystem::new(network, Limits::default(), e3_target(&fake));
    let request =
        effect_request(&t.alice, &[&t.bob, &t.carol], &t.a, t.space, NOTIFY_E3, tag).await;
    let bob = EffectRunner::new(t.bob.endpoint.clone());
    bob.claim(&t.b, t.space, request, Generation(1))
        .await
        .unwrap();
    fake.queue(Disposition::FailAfter(503));
    assert_eq!(
        bob.run(&t.b, t.space, request, &system).await.unwrap(),
        EffectOutcome::OutcomeUnknown { reason: None }
    );
    let attempt = bob
        .journaled_attempt(t.space, request)
        .await
        .unwrap()
        .unwrap()
        .statement
        .attempt_id;
    let alice = EffectRunner::new(t.alice.endpoint.clone());
    eventually(&t.alice.endpoint, || async {
        alice.known_attempts(t.space, request).await.unwrap() == [attempt]
    })
    .await;
    (request, attempt)
}

/// §10.2, §20.1. Replaying the same complete journal for a second delivery
/// does not turn the first delivery into an evidence gap.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_reconciliations_in_one_space_see_the_complete_journal() {
    let _serial = FAILPOINTS.lock().await;
    let t = team(4185, PrincipalKind::Agent).await;
    let (first, _) = unknown_effect(&t, 11).await;
    let (second, _) = unknown_effect(&t, 12).await;
    t.broker.serve_evidence();
    let alice = EffectRunner::new(t.alice.endpoint.clone());
    let settle = |request| {
        alice.reconcile(
            &t.a,
            t.space,
            request,
            Resolution::ConfirmedDone,
            String::new(),
        )
    };
    let (one, two) = tokio::join!(settle(first), settle(second));
    one.unwrap();
    two.unwrap();
    t.b.synchronize_evidence(t.space).await.unwrap();
    let bob = EffectRunner::new(t.bob.endpoint.clone());
    for request in [first, second] {
        assert_eq!(
            bob.standing(t.space, request).await.unwrap(),
            rtk_sdk::EffectStanding::Done
        );
    }
    t.a.close().await;
    t.b.close().await;
    t.c.close().await;
}

/// §20.1, §19 step 4. A device that made no attempt itself holds a copy of one and has no log to
/// tell it of a gap; the broker does. With the token alone it gets a proposal and records nothing.
/// An outcome that is unknown without any gap stays the reconciler's to settle (§10.2).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_token_settles_no_gap_from_a_device_that_did_not_attempt() {
    let _serial = FAILPOINTS.lock().await;
    let t = team(4181, PrincipalKind::Agent).await;
    let alice = EffectRunner::new(t.alice.endpoint.clone());
    let by_token = async |request, resolution| {
        alice
            .reconcile(&t.a, t.space, request, resolution, String::new())
            .await
    };
    let recorded = async || t.broker.evidence_entries(t.space).await.len();
    let (request, _) = unknown_effect(&t, 11).await;

    // The journal cannot be read: a gap cannot be excluded.
    let before = recorded().await;
    let unread = by_token(request, Resolution::ConfirmedNotDone).await;
    assert!(matches!(unread, Err(SdkError::CeremonyRequired(_))));
    // It is read, and the broker marked the request when it was restored.
    t.broker.serve_evidence();
    t.broker.mark_evidence_gap(request);
    let marked = by_token(request, Resolution::ConfirmedNotDone).await;
    assert!(matches!(marked, Err(SdkError::CeremonyRequired(_))));
    assert_eq!(recorded().await, before, "nothing was recorded");

    let (whole, _) = unknown_effect(&t, 12).await;
    by_token(whole, Resolution::Abandoned).await.unwrap();
    assert!(recorded().await > before);
    t.a.close().await;
    t.b.close().await;
    t.c.close().await;
}

/// What was decided about an attempt is changed by a person only, whoever asks with a token.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_token_does_not_reverse_what_was_decided_about_an_attempt() {
    let _serial = FAILPOINTS.lock().await;
    let t = team(4191, PrincipalKind::Agent).await;
    let (request, attempt) = unknown_effect(&t, 13).await;
    // The person abandons it while the journal cannot be read.
    reconcile(&t.alice, &t.a, t.space, request, Resolution::Abandoned)
        .await
        .unwrap();
    t.broker.serve_evidence();
    let before = t.broker.evidence_entries(t.space).await.len();
    let alice = EffectRunner::new(t.alice.endpoint.clone());
    for resolution in [Resolution::ConfirmedNotDone, Resolution::ConfirmedDone] {
        let reversed = alice
            .reconcile(&t.a, t.space, request, resolution, String::new())
            .await;
        let Err(SdkError::CeremonyRequired(proposal)) = reversed else {
            panic!("a token reversed a decision: {reversed:?}")
        };
        let text = t.alice.endpoint.proposal(proposal).await.unwrap().text;
        assert!(text.contains(&attempt.to_string()), "{text}");
    }
    assert_eq!(t.broker.evidence_entries(t.space).await.len(), before);
    t.a.close().await;
    t.b.close().await;
    t.c.close().await;
}

/// A resolution counts for nothing once its author may not reconcile any more, but a device that
/// learns of it only then knows that it was decided, and asks a person before it decides otherwise.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_token_does_not_reverse_what_somebody_decided_who_may_not_any_more() {
    use rtk_crypto::KeyStore;
    let _serial = FAILPOINTS.lock().await;
    let t = team(4211, PrincipalKind::Human).await;
    t.broker.serve_evidence();
    let (request, attempt) = unknown_effect(&t, 15).await;
    let effect_id = EffectRunner::new(t.bob.endpoint.clone())
        .journaled_attempt(t.space, request)
        .await
        .unwrap()
        .unwrap()
        .statement
        .effect_id;
    // Carol holds no `reconcile` now. Her device journaled this while she did, and died before it
    // told the space.
    let key = t
        .carol
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let decided = rtk_proto::Signed::sign(
        rtk_proto::ReconciliationRecord {
            attempt_id: attempt,
            effect_id,
            request_id: request,
            resolution: Resolution::Abandoned,
            reconciler: t.carol.device,
            time: t.carol.endpoint.now(),
            ceremony: None,
            next_attempt_epoch: None,
        },
        &key,
    )
    .unwrap();
    t.broker
        .journal_evidence(t.space, rtk_proto::EvidenceEvent::Reconciliation(decided))
        .await;
    let before = t.broker.evidence_entries(t.space).await.len();
    let reversed = EffectRunner::new(t.alice.endpoint.clone())
        .reconcile(
            &t.a,
            t.space,
            request,
            Resolution::ConfirmedNotDone,
            String::new(),
        )
        .await;
    assert!(
        matches!(reversed, Err(SdkError::CeremonyRequired(_))),
        "{reversed:?}"
    );
    assert_eq!(t.broker.evidence_entries(t.space).await.len(), before);
    t.a.close().await;
    t.b.close().await;
    t.c.close().await;
}

/// §20: the inbox lists every effect whose outcome is unknown. Its executor's own result is no
/// outcome: it stays in everybody else's inbox until the journal or a reconciler settles it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_executors_result_does_not_hide_its_unknown_outcome_from_others() {
    let _serial = FAILPOINTS.lock().await;
    let t = team(4201, PrincipalKind::Agent).await;
    t.broker.serve_evidence();
    let (request, attempt) = unknown_effect(&t, 14).await;
    let thread = t
        .bob
        .endpoint
        .space_info(t.space)
        .await
        .unwrap()
        .main_thread;
    let sent = t
        .bob
        .endpoint
        .send_result(
            t.space,
            thread,
            request,
            ResultStatus::Completed,
            Vec::new(),
        )
        .await
        .unwrap();
    t.b.wait_accepted(sent, WAIT).await.unwrap();
    eventually(&t.alice.endpoint, || async {
        t.alice
            .endpoint
            .request_result(t.space, request)
            .await
            .unwrap()
            == Some(ResultStatus::Completed)
    })
    .await;
    t.a.synchronize_evidence(t.space).await.unwrap();
    let named = async || {
        let inbox = t.alice.endpoint.unknown_effects(Some(t.space)).await;
        inbox
            .unwrap()
            .effects
            .iter()
            .any(|effect| effect.request == request && effect.attempt == Some(attempt))
    };
    assert!(named().await, "the claim that it completed settles nothing");
    EffectRunner::new(t.alice.endpoint.clone())
        .reconcile(
            &t.a,
            t.space,
            request,
            Resolution::ConfirmedDone,
            String::new(),
        )
        .await
        .unwrap();
    assert!(!named().await);
    t.a.close().await;
    t.b.close().await;
    t.c.close().await;
}

/// Bob's connection ends and his disk goes back to `snapshot`. He is readmitted and reads the
/// journal again.
async fn restored(p: Pair, snapshot: &[u8]) -> Pair {
    let Pair { b, mut bob, .. } = p;
    b.close().await;
    bob.restore(&p.pki, snapshot).await;
    assert_eq!(
        bob.endpoint.startup_state(),
        rtk_sdk::StartupState::Restored
    );
    let b = BrokerClient::start(bob.endpoint.clone(), p.broker.connector());
    b.connected(WAIT).await.unwrap();
    let request = bob
        .endpoint
        .rejoin_request(p.space, p.alice.principal)
        .await
        .unwrap();
    let pending = p.alice.endpoint.readmit(request).await.unwrap();
    p.a.wait_accepted(pending.commit, WAIT).await.unwrap();
    let welcome = p.alice.endpoint.welcome(pending).await.unwrap();
    bob.endpoint.accept_welcome(welcome).await.unwrap();
    p.broker.read_feeds(&b, &[p.space]).await;
    bob.endpoint.apply_feeds(p.pki.feeds(2)).await.unwrap();
    p.broker.replay_evidence(&bob.endpoint, p.space).await;
    bob.endpoint.complete_resync().await.unwrap();
    Pair { b, bob, ..p }
}

/// §§4.6, 10.6. The disk goes back to where an attempt was logged and its append not acknowledged.
/// The device had journaled it and called since. The journal shows the attempt, so the restored
/// device does not take its old log for one that never got as far as the call. Nor does it miss what
/// the journal shows because the broker's clock is a little ahead of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_log_never_repeats_the_call_the_journal_shows() {
    let _serial = FAILPOINTS.lock().await;
    for (seed, ahead) in [(4221, 0), (4223, 50_000)] {
        let mut pki = common::system_pki();
        let right = std::mem::replace(&mut pki.clock, Arc::new(common::OffClock::new(ahead)));
        let broker = pki.sqlite_broker();
        pki.clock = right;
        restored_log(pair_at(pki, broker, NOTIFY_E3, seed).await).await;
    }
}

async fn restored_log(mut p: Pair) {
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
    let network = loopback_network(&ca, p.pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let system = HttpSystem::new(network, Limits::default(), e3_target(&fake));
    let runner = EffectRunner::new(p.bob.endpoint.clone());
    failpoints::set("executor.pb1", Action::Error);
    let logged = runner.run(&p.b, p.space, p.request, &system).await;
    failpoints::remove("executor.pb1");
    assert!(logged.is_err());
    let snapshot = p.bob.snapshot();

    // The device goes on: its one call has an answer that cannot be told.
    fake.queue(Disposition::FailAfter(503));
    assert_eq!(
        runner.run(&p.b, p.space, p.request, &system).await.unwrap(),
        EffectOutcome::OutcomeUnknown { reason: None }
    );
    assert_eq!(fake.counts().requests, 1);

    p = restored(p, &snapshot).await;

    let runner = EffectRunner::new(p.bob.endpoint.clone());
    for _ in 0..2 {
        assert_eq!(
            runner.run(&p.b, p.space, p.request, &system).await.unwrap(),
            EffectOutcome::OutcomeUnknown { reason: None }
        );
    }
    assert_eq!(fake.counts().requests, 1, "the call is not made again");
    let inbox = p.bob.endpoint.unknown_effects(None).await.unwrap();
    assert!(
        inbox
            .effects
            .iter()
            .any(|effect| effect.request == p.request)
    );
    p.a.close().await;
    p.b.close().await;
}

/// A sink that is booked in the space when something goes there.
struct Sink(HttpSystem);
impl rtk_sdk::ExternalSystem for Sink {
    fn declaration(&self) -> ExternalDeclaration {
        self.0.declaration()
    }
    fn target(&self) -> &str {
        self.0.target()
    }
    fn disclosure(&self) -> Option<rtk_sdk::Disclosure> {
        Some(rtk_sdk::Disclosure {
            object: rtk_proto::DisclosedObject::Space,
            path: rtk_proto::DisclosurePath::Webhook,
            recipient_class: rtk_proto::RecipientClass::NamedSink,
            host_operated: false,
            expiry: None,
        })
    }
    async fn call(
        &self,
        permit: &rtk_sdk::EffectPermit,
        op: &str,
        args: &[u8],
    ) -> rtk_sdk::CallResult {
        self.0.call(permit, op, args).await
    }
    async fn lookup(&self, permit: &rtk_sdk::EffectPermit) -> rtk_sdk::LookupAnswer {
        self.0.lookup(permit).await
    }
}

/// Nobody takes a disclosure dated more than five minutes ahead (§7.10). A device whose clock is that
/// far ahead makes none: it is refused before the effect and before it writes one down for itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_far_ahead_neither_acts_nor_books_a_disclosure_nobody_takes() {
    let _serial = FAILPOINTS.lock().await;
    let mut pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let theirs = common::OffClock::default();
    pki.clock = Arc::new(theirs.clone());
    let p = pair_at(pki, broker, NOTIFY_E3, 4225).await;
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
    let network = loopback_network(&ca, p.pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let system = Sink(HttpSystem::new(
        network,
        Limits::default(),
        e3_target(&fake),
    ));
    let runner = EffectRunner::new(p.bob.endpoint.clone());
    let booked = async || {
        let books = p.bob.endpoint.disclosures(p.space, None, 10).await;
        books.unwrap().len()
    };
    theirs.set(6 * 60_000);
    let refused = runner.run(&p.b, p.space, p.request, &system).await;
    assert_eq!(refused.unwrap_err().outcome(), Outcome::PolicyInputStale);
    assert_eq!((fake.counts().requests, booked().await), (0, 0));

    theirs.set(0);
    let done = runner.run(&p.b, p.space, p.request, &system).await;
    assert!(matches!(done.unwrap(), EffectOutcome::Done { .. }));
    assert_eq!((fake.counts().requests, booked().await), (1, 1));
    p.a.close().await;
    p.b.close().await;
}

/// §§4.6, 10.2. What a restored device knows of an attempt is that the journal has it. Whether its
/// backup lies before the append or behind it, the call may have been made since: it is not
/// reported as not done, and it can be handed to a reconciler.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_attempt_counts_as_possibly_made() {
    let _serial = FAILPOINTS.lock().await;
    for (boundary, seed) in [("executor.pb1", 4261), ("executor.pb2", 4271)] {
        let mut p = pair(NOTIFY_E3, seed).await;
        let ca = TestCa::new();
        let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
        let network = loopback_network(&ca, p.pki.clock.clone(), &[port_of(&fake.effect_url())]);
        let system = HttpSystem::new(network, Limits::default(), e3_target(&fake));
        let runner = EffectRunner::new(p.bob.endpoint.clone());
        failpoints::set(boundary, Action::Error);
        let stopped = runner.run(&p.b, p.space, p.request, &system).await;
        failpoints::remove(boundary);
        assert!(stopped.is_err(), "{boundary}");
        let snapshot = p.bob.snapshot();
        fake.queue(Disposition::FailAfter(503));
        assert_eq!(
            runner.run(&p.b, p.space, p.request, &system).await.unwrap(),
            EffectOutcome::OutcomeUnknown { reason: None },
            "{boundary}"
        );

        p = restored(p, &snapshot).await;
        let runner = EffectRunner::new(p.bob.endpoint.clone());
        assert_eq!(
            runner.standing(p.space, p.request).await.unwrap(),
            rtk_sdk::EffectStanding::Started,
            "{boundary}"
        );
        assert_eq!(
            runner.hand_over(p.space, p.request).await.unwrap(),
            rtk_sdk::EffectStanding::AwaitsReconciler,
            "{boundary}"
        );
        p.a.close().await;
        p.b.close().await;
    }
}

/// A second restore is one of its own, even if the clock says the same as at the first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_restore_at_the_same_time_repeats_no_call_either() {
    let _serial = FAILPOINTS.lock().await;
    let pki = Pki::new(Arc::new(ManualClock::new(SystemClock.now())));
    let broker = pki.sqlite_broker();
    let mut p = pair_at(pki, broker, NOTIFY_E3, 4251).await;
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
    let network = loopback_network(&ca, p.pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let system = HttpSystem::new(network, Limits::default(), e3_target(&fake));
    let snapshot = p.bob.snapshot();
    let thread = p
        .bob
        .endpoint
        .space_info(p.space)
        .await
        .unwrap()
        .main_thread;
    let sent = p
        .bob
        .endpoint
        .send_text(p.space, thread, "after the first backup".into())
        .await
        .unwrap();
    p.b.wait_accepted(sent, WAIT).await.unwrap();

    p = restored(p, &snapshot).await;
    // What was asked before that has to be asked again.
    for member in [&p.alice, &p.bob] {
        common::confirm_growth(member, p.space).await;
    }
    p.request = effect_request(&p.alice, &[&p.bob], &p.a, p.space, NOTIFY_E3, 10).await;

    let runner = EffectRunner::new(p.bob.endpoint.clone());
    let claimed = runner.claim(&p.b, p.space, p.request, Generation(1));
    claimed.await.unwrap();
    failpoints::set("executor.pb1", Action::Error);
    let logged = runner.run(&p.b, p.space, p.request, &system).await;
    failpoints::remove("executor.pb1");
    assert!(logged.is_err());
    let snapshot = p.bob.snapshot();
    fake.queue(Disposition::FailAfter(503));
    let unknown = EffectOutcome::OutcomeUnknown { reason: None };
    assert_eq!(
        runner.run(&p.b, p.space, p.request, &system).await.unwrap(),
        unknown
    );
    assert_eq!(fake.counts().requests, 1);

    p = restored(p, &snapshot).await;
    let runner = EffectRunner::new(p.bob.endpoint.clone());
    assert_eq!(
        runner.run(&p.b, p.space, p.request, &system).await.unwrap(),
        unknown
    );
    assert_eq!(fake.counts().requests, 1, "the call is not made again");
    p.a.close().await;
    p.b.close().await;
}

/// §§4.6, 20.1. A server signs a longer journal that never had an attempt it once showed. What this
/// device remembers of the attempt does not make that journal a complete one: a person decides.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_longer_journal_without_an_attempt_leaves_its_effect_to_a_person() {
    let _serial = FAILPOINTS.lock().await;
    let t = team(4231, PrincipalKind::Agent).await;
    t.broker.serve_evidence();
    let (lost, _) = unknown_effect(&t, 16).await;
    t.a.synchronize_evidence(t.space).await.unwrap();
    let (kept, _) = unknown_effect(&t, 17).await;
    unknown_effect(&t, 18).await;
    t.broker.show_a_journal_without(t.space, lost).await;
    t.a.synchronize_evidence(t.space)
        .await
        .expect("it is longer than the one this device knew");

    let inbox = t.alice.endpoint.unknown_effects(None).await.unwrap();
    let gap = |request| {
        inbox
            .effects
            .iter()
            .find(|effect| effect.request == request)
            .map(|effect| effect.evidence_gap)
    };
    assert_eq!((gap(lost), gap(kept)), (Some(true), Some(false)));
    let alice = EffectRunner::new(t.alice.endpoint.clone());
    let by_token = async |request| {
        alice
            .reconcile(
                &t.a,
                t.space,
                request,
                Resolution::ConfirmedNotDone,
                String::new(),
            )
            .await
    };
    let settled = by_token(lost).await;
    assert!(
        matches!(settled, Err(SdkError::CeremonyRequired(_))),
        "{settled:?}"
    );
    by_token(kept).await.unwrap();
    t.a.close().await;
    t.b.close().await;
    t.c.close().await;
}

/// §§10.2, 20.1. The executor's clock is set back between an attempt that was settled and the
/// re-run it allowed. The journal says which came later, and the inbox names that one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_clock_set_back_hides_no_second_unknown() {
    let _serial = FAILPOINTS.lock().await;
    let t = team(4241, PrincipalKind::Agent).await;
    t.broker.serve_evidence();
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
    let network = loopback_network(&ca, t.pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let system = HttpSystem::new(network, Limits::default(), e3_target(&fake));
    let request = effect_request(&t.alice, &[&t.bob, &t.carol], &t.a, t.space, NOTIFY_E3, 19).await;
    let bob = EffectRunner::new(t.bob.endpoint.clone());
    bob.claim(&t.b, t.space, request, Generation(1))
        .await
        .unwrap();
    let attempt = async || {
        fake.queue(Disposition::FailAfter(503));
        assert_eq!(
            bob.run(&t.b, t.space, request, &system).await.unwrap(),
            EffectOutcome::OutcomeUnknown { reason: None }
        );
        bob.journaled_attempt(t.space, request)
            .await
            .unwrap()
            .unwrap()
            .statement
    };
    t.clock.advance(DurationMs::from_secs(1));
    let first = attempt().await;
    EffectRunner::new(t.alice.endpoint.clone())
        .reconcile(
            &t.a,
            t.space,
            request,
            Resolution::ConfirmedNotDone,
            String::new(),
        )
        .await
        .unwrap();
    eventually(&t.bob.endpoint, || async {
        bob.unreconciled_attempt(t.space, request)
            .await
            .unwrap()
            .is_none()
    })
    .await;
    // A minute behind the first attempt, which is moments ago.
    t.clock.set(-1_860_000);
    let second = attempt().await;
    assert!(second.time < first.time && second.attempt_id != first.attempt_id);
    // Carol has only sealed copies. She must see the second attempt even
    // without the journal positions Alice can read.
    let carol = EffectRunner::new(t.carol.endpoint.clone());
    eventually(&t.carol.endpoint, || async {
        carol.known_attempts(t.space, request).await.unwrap().len() == 2
    })
    .await;
    t.clock.advance(DurationMs::from_mins(11));
    for member in [&t.alice, &t.bob, &t.carol] {
        member.endpoint.apply_feeds(t.pki.feeds(2)).await.unwrap();
    }
    let sealed = t
        .carol
        .endpoint
        .unknown_effects(Some(t.space))
        .await
        .unwrap();
    assert!(
        sealed
            .effects
            .iter()
            .any(|entry| entry.attempt == Some(second.attempt_id)),
        "{sealed:?}"
    );
    t.a.synchronize_evidence(t.space).await.unwrap();
    let inbox = t.alice.endpoint.unknown_effects(None).await.unwrap();
    assert_eq!(
        inbox
            .effects
            .iter()
            .map(|effect| effect.attempt)
            .collect::<Vec<_>>(),
        [Some(second.attempt_id)]
    );
    // The longer replacement retains the latest attempt but drops the
    // earlier one. A token alone cannot settle this history.
    unknown_effect(&t, 31).await;
    unknown_effect(&t, 32).await;
    t.broker
        .omit(t.space, |_, id| id == Some(first.attempt_id))
        .await;
    t.a.synchronize_evidence(t.space).await.unwrap();
    let inbox = t
        .alice
        .endpoint
        .unknown_effects(Some(t.space))
        .await
        .unwrap();
    assert!(
        inbox
            .effects
            .iter()
            .any(|row| row.attempt == Some(second.attempt_id) && row.evidence_gap)
    );
    let by_token = EffectRunner::new(t.alice.endpoint.clone())
        .reconcile(
            &t.a,
            t.space,
            request,
            Resolution::ConfirmedNotDone,
            String::new(),
        )
        .await;
    assert!(
        matches!(by_token, Err(SdkError::CeremonyRequired(_))),
        "{by_token:?}"
    );
    t.a.close().await;
    t.b.close().await;
    t.c.close().await;
}

/// §§10.2, 10.4. A first attempt was confirmed not done, and the re-run that allowed has an unknown
/// outcome. A device that takes the request over has no log of either. The resolution it finds is
/// about the first attempt only: it allows no third call until somebody settles the second.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_takeover_repeats_no_unknown_rerun() {
    let _serial = FAILPOINTS.lock().await;
    let t = team(4281, PrincipalKind::Agent).await;
    t.broker.serve_evidence();
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
    let network = loopback_network(&ca, t.pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let system = HttpSystem::new(network, Limits::default(), e3_target(&fake));
    let request = effect_request(&t.alice, &[&t.bob, &t.carol], &t.a, t.space, NOTIFY_E3, 20).await;
    let unknown = EffectOutcome::OutcomeUnknown { reason: None };
    let alice = EffectRunner::new(t.alice.endpoint.clone());
    let allows_a_rerun = async || {
        alice
            .reconcile(
                &t.a,
                t.space,
                request,
                Resolution::ConfirmedNotDone,
                String::new(),
            )
            .await
            .unwrap();
    };
    let bob = EffectRunner::new(t.bob.endpoint.clone());
    bob.claim(&t.b, t.space, request, Generation(1))
        .await
        .unwrap();
    fake.queue(Disposition::FailAfter(503));
    assert_eq!(
        bob.run(&t.b, t.space, request, &system).await.unwrap(),
        unknown
    );
    allows_a_rerun().await;
    eventually(&t.bob.endpoint, || async {
        bob.unreconciled_attempt(t.space, request)
            .await
            .unwrap()
            .is_none()
    })
    .await;
    fake.queue(Disposition::FailAfter(503));
    assert_eq!(
        bob.run(&t.b, t.space, request, &system).await.unwrap(),
        unknown
    );
    assert_eq!(fake.counts().requests, 2);

    t.clock.advance(DurationMs::from_mins(11));
    for member in [&t.alice, &t.bob, &t.carol] {
        member.endpoint.apply_feeds(t.pki.feeds(2)).await.unwrap();
    }
    let carol = EffectRunner::new(t.carol.endpoint.clone());
    carol
        .claim(&t.c, t.space, request, Generation(2))
        .await
        .unwrap();
    t.broker.replay_evidence(&t.carol.endpoint, t.space).await;
    for _ in 0..2 {
        assert_eq!(
            carol.run(&t.c, t.space, request, &system).await.unwrap(),
            unknown
        );
    }
    assert_eq!(fake.counts().requests, 2, "no third call");

    // Once the second is settled as well, she may.
    allows_a_rerun().await;
    eventually(&t.carol.endpoint, || async {
        carol
            .unreconciled_attempt(t.space, request)
            .await
            .unwrap()
            .is_none()
    })
    .await;
    assert!(matches!(
        carol.run(&t.c, t.space, request, &system).await.unwrap(),
        EffectOutcome::Done { .. }
    ));
    assert_eq!(fake.counts().requests, 3);
    t.a.close().await;
    t.b.close().await;
    t.c.close().await;
}

/// §10.2. A device stops before its attempt is journaled. Another takes the request over, makes the
/// one call and stops as well, and a reconciler confirms that it was done. When the first device
/// takes the request back, that decides, and not its own older record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_taken_back_is_not_called_again_once_it_was_confirmed_done() {
    let _serial = FAILPOINTS.lock().await;
    let t = team(4291, PrincipalKind::Agent).await;
    t.broker.serve_evidence();
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
    let network = loopback_network(&ca, t.pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let system = HttpSystem::new(network, Limits::default(), e3_target(&fake));
    let request = effect_request(&t.alice, &[&t.bob, &t.carol], &t.a, t.space, NOTIFY_E3, 21).await;
    let later = async || {
        t.clock.advance(DurationMs::from_mins(11));
        for member in [&t.alice, &t.bob, &t.carol] {
            member.endpoint.apply_feeds(t.pki.feeds(2)).await.unwrap();
        }
    };
    let bob = EffectRunner::new(t.bob.endpoint.clone());
    bob.claim(&t.b, t.space, request, Generation(1))
        .await
        .unwrap();
    failpoints::set("executor.pb1", Action::Error);
    let stopped = bob.run(&t.b, t.space, request, &system).await;
    failpoints::remove("executor.pb1");
    assert!(stopped.is_err());

    later().await;
    let carol = EffectRunner::new(t.carol.endpoint.clone());
    carol
        .claim(&t.c, t.space, request, Generation(2))
        .await
        .unwrap();
    t.broker.replay_evidence(&t.carol.endpoint, t.space).await;
    failpoints::set("executor.pb3", Action::Error);
    let stopped = carol.run(&t.c, t.space, request, &system).await;
    failpoints::remove("executor.pb3");
    assert!(stopped.is_err());
    assert_eq!(fake.counts().requests, 1);
    let alice = EffectRunner::new(t.alice.endpoint.clone());
    eventually(&t.alice.endpoint, || async {
        alice.known_attempts(t.space, request).await.unwrap().len() == 1
    })
    .await;
    alice
        .reconcile(
            &t.a,
            t.space,
            request,
            Resolution::ConfirmedDone,
            String::new(),
        )
        .await
        .unwrap();

    later().await;
    bob.claim(&t.b, t.space, request, Generation(3))
        .await
        .unwrap();
    t.broker.replay_evidence(&t.bob.endpoint, t.space).await;
    assert!(matches!(
        bob.run(&t.b, t.space, request, &system).await.unwrap(),
        EffectOutcome::DoneWithoutAnswer { .. }
    ));
    assert_eq!(fake.counts().requests, 1, "the call is not made again");
    t.a.close().await;
    t.b.close().await;
    t.c.close().await;
}

/// §10.2, §10.6: an executor that lost the answer asks by the effect's own external key. What it is
/// shown settles the attempt as a reconciler's resolution, for one who holds `reconcile`, and the
/// outside system is not called again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unknown_effect_is_settled_by_its_own_key_and_never_called_again() {
    let _serial = FAILPOINTS.lock().await;
    let t = team(371, PrincipalKind::Agent).await;
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
    let network = loopback_network(&ca, t.pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let system = HttpSystem::new(network, Limits::default(), e3_target(&fake));
    let space = t.space;
    let runner = EffectRunner::new(t.alice.endpoint.clone());
    let shown = |resolution, response| rtk_sdk::Shown {
        resolution,
        response,
        note: "the outside system says so".into(),
    };

    let request = effect_request(&t.alice, &[&t.bob], &t.a, space, NOTIFY_E3, 1).await;
    runner
        .claim(&t.a, space, request, Generation(1))
        .await
        .unwrap();
    assert!(
        runner
            .open_question(&t.a, space, request)
            .await
            .unwrap()
            .is_none(),
        "nothing was attempted"
    );
    failpoints::set("executor.pb3", Action::Error);
    assert!(runner.run(&t.a, space, request, &system).await.is_err());
    failpoints::remove("executor.pb3");
    assert!(
        runner
            .open_question(&t.a, space, request)
            .await
            .unwrap()
            .is_none(),
        "a journal that cannot be read may hold a gap, which a person decides about"
    );
    t.broker.serve_evidence();
    let asked = runner
        .open_question(&t.a, space, request)
        .await
        .unwrap()
        .expect("the call was made and its answer lost");
    let key: String = asked
        .ext_key
        .0
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(
        fake.performed_for(&key),
        1,
        "the key asked by is the one the outside system was called with"
    );
    let kept = ExternalResponse {
        status: Some(200),
        body: b"kept".to_vec(),
    };
    let done = shown(Resolution::ConfirmedDone, Some(kept.clone()));
    assert!(
        runner
            .settle_shown(&t.a, &asked, done.clone())
            .await
            .unwrap()
    );
    assert_eq!(
        runner.standing(space, request).await.unwrap(),
        rtk_sdk::EffectStanding::Done
    );
    assert_eq!(
        runner.done_response(space, request).await.unwrap(),
        Some(kept.clone())
    );
    assert!(
        !runner.settle_shown(&t.a, &asked, done).await.unwrap(),
        "a settled attempt is no question any more"
    );
    let outcome = runner.run(&t.a, space, request, &system).await.unwrap();
    assert!(
        matches!(&outcome, EffectOutcome::Done { response, .. } if *response == kept),
        "{outcome:?}"
    );
    assert_eq!(fake.counts().requests, 1);

    // What somebody else decided meanwhile stands: an older question settles nothing, and only
    // their word allowed the one further call.
    let decided = effect_request(&t.alice, &[&t.bob], &t.a, space, NOTIFY_E3, 2).await;
    runner
        .claim(&t.a, space, decided, Generation(1))
        .await
        .unwrap();
    fake.queue(Disposition::FailAfter(503));
    assert_eq!(
        runner.run(&t.a, space, decided, &system).await.unwrap(),
        EffectOutcome::OutcomeUnknown { reason: None }
    );
    let asked = runner
        .open_question(&t.a, space, decided)
        .await
        .unwrap()
        .expect("an ambiguous answer leaves the question open");
    reconcile(&t.alice, &t.a, space, decided, Resolution::ConfirmedNotDone)
        .await
        .unwrap();
    assert_eq!(
        runner
            .attempt_permit(space, decided)
            .await
            .unwrap()
            .map(|permit| (permit.attempt, permit.ext_key)),
        Some((asked.attempt, asked.ext_key)),
        "whoever made the call is still asked by the key it was made with"
    );
    assert!(
        !runner
            .settle_shown(&t.a, &asked, shown(Resolution::ConfirmedDone, None))
            .await
            .unwrap()
    );
    assert_eq!(fake.counts().requests, 2);

    // Bob does not hold `reconcile`: his unknown effect waits for somebody who does.
    let bobs = effect_request(&t.alice, &[&t.bob], &t.a, space, NOTIFY_E3, 3).await;
    let bob = EffectRunner::new(t.bob.endpoint.clone());
    bob.claim(&t.b, space, bobs, Generation(1)).await.unwrap();
    fake.queue(Disposition::FailAfter(503));
    assert_eq!(
        bob.run(&t.b, space, bobs, &system).await.unwrap(),
        EffectOutcome::OutcomeUnknown { reason: None }
    );
    assert!(
        bob.open_question(&t.b, space, bobs)
            .await
            .unwrap()
            .is_none()
    );
    t.a.close().await;
    t.b.close().await;
    t.c.close().await;
}

/// §10.4, §16.4. The requester's away when the first holder dies and
/// when the replacement answers. Neither a restart nor an extra pass repeats it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replacement_finishes_an_extension_for_an_offline_requester() {
    extension_handover(End::Interrupted).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_marked_extension_confirms_an_attempt_outcome_or_reconciliation_without_a_second_send() {
    for end in [End::Interrupted, End::Completed, End::Settled] {
        extension_case(end, true).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replacement_continues_the_interrupted_extension_with_its_remaining_send() {
    extension_handover(End::Resume).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_different_device_delivers_after_the_settler_is_lost_and_returns() {
    extension_handover(End::Settled).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_settled_result_survives_exhausted_routing_refusals() {
    extension_handover(End::Outage).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replacement_reports_a_422_after_pb4_without_contacting_the_service() {
    extension_handover(End::Refused).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replacement_reads_the_sealed_success_after_pb4() {
    extension_handover(End::Completed).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replacement_reports_confirmed_absence_without_a_new_epoch() {
    extension_handover(End::NotDone).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replacement_reports_abandonment_without_claiming_non_execution() {
    extension_handover(End::Abandoned).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replacement_reports_an_extension_that_could_not_send() {
    extension_handover(End::NotSent).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn original_settler_finishes_after_the_replacement_disappears() {
    extension_handover(End::Returning).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn original_settler_finishes_after_two_replacements_disappear() {
    extension_handover(End::ReturningAfterThird).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn second_holder_with_the_answer_finishes_after_the_third_disappears() {
    extension_handover(End::SecondReturns).await;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    BeforeCopy,
    WrongCopy,
    LocalOnly,
    RetryRefused,
    ReservedLast,
    Resume,
    Interrupted,
    Settled,
    Outage,
    Returning,
    ReturningAfterThird,
    SecondReturns,
    Refused,
    NotSent,
    Completed,
    NotDone,
    Abandoned,
}

async fn extension_handover(end: End) {
    extension_case(end, false).await;
}

async fn extension_case(end: End, marked: bool) {
    exercise_extension(end, marked, None).await;
}

#[derive(Clone, Copy)]
enum Retirement {
    Former,
    Settlement,
    Expiry,
    Erasure,
    Late,
    Exhausted,
    /// Not at the age of an earlier round, closed as not done, which had another key.
    NextRound,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn extension_replay_settlement() {
    exercise_extension(End::Interrupted, false, Some(Retirement::Settlement)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn extension_replay_expiry() {
    exercise_extension(End::Interrupted, false, Some(Retirement::Expiry)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn extension_replay_erasure() {
    exercise_extension(End::Interrupted, false, Some(Retirement::Erasure)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn extension_replay_late_copy() {
    exercise_extension(End::Interrupted, false, Some(Retirement::Late)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn extension_replay_exhausted() {
    exercise_extension(End::Interrupted, false, Some(Retirement::Exhausted)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_age_of_a_closed_round_does_not_end_the_saved_call_of_the_next() {
    exercise_extension(End::Interrupted, false, Some(Retirement::NextRound)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn extension_replay_ends_when_a_replacement_reserves_the_last_send() {
    extension_handover(End::ReservedLast).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn extension_replay_before_copy_allows_third_holder_lookup() {
    extension_handover(End::BeforeCopy).await;
}
/// The device that stopped last had named another destination. The first one's is still the right
/// one, as the attempt's own commitment shows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wrong_destination_does_not_hide_the_right_one_of_another_attempt() {
    extension_handover(End::WrongCopy).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn extension_replay_after_local_reservation_reopens_on_restart() {
    extension_handover(End::LocalOnly).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn extension_replay_fresh_invocation_after_pb1_keeps_prior_send_open() {
    extension_handover(End::RetryRefused).await;
}

fn replay_rows(member: &Member) -> i64 {
    rusqlite::Connection::open(&member.db)
        .unwrap()
        .query_row(
            "SELECT count(*) FROM sdk_records WHERE kind='extension-replay'",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

async fn exercise_extension(end: End, marked: bool, retire: Option<Retirement>) {
    let original_returns = matches!(end, End::Returning | End::ReturningAfterThird);
    let returning = original_returns || end == End::SecondReturns;
    let third_claims = matches!(end, End::ReturningAfterThird | End::SecondReturns);
    let lost_after_settlement = matches!(end, End::Settled | End::Outage) || returning;
    let pb4 = matches!(end, End::Refused | End::NotSent | End::Completed);
    let expected = match end {
        End::Refused | End::NotSent | End::NotDone => ResultStatus::Failed(Outcome::Failed),
        End::Abandoned => ResultStatus::Failed(Outcome::OutcomeUnknown { reason: None }),
        End::ReservedLast
        | End::BeforeCopy
        | End::WrongCopy
        | End::LocalOnly
        | End::RetryRefused
        | End::Resume
        | End::Interrupted
        | End::Settled
        | End::Outage
        | End::Returning
        | End::ReturningAfterThird
        | End::SecondReturns
        | End::Completed => ResultStatus::Completed,
    };
    let performed = u64::from(matches!(
        end,
        End::Interrupted
            | End::Settled
            | End::Outage
            | End::Returning
            | End::ReturningAfterThird
            | End::SecondReturns
            | End::Completed
    ));
    use rtk_sdk::{ExternalSystem, RoleMutation, RoleWrite};
    struct Extension(HttpSystem, String, End, Option<rtk_types::MessageRef>);
    impl ExternalSystem for Extension {
        fn declaration(&self) -> ExternalDeclaration {
            self.0.declaration()
        }
        fn target(&self) -> &str {
            self.0.target()
        }
        fn disclosure(&self) -> Option<rtk_sdk::Disclosure> {
            Some(rtk_sdk::Disclosure {
                object: rtk_proto::DisclosedObject::Message(self.3?),
                path: rtk_proto::DisclosurePath::Projection,
                recipient_class: rtk_proto::RecipientClass::NamedSink,
                host_operated: false,
                expiry: None,
            })
        }
        fn extension_lookup(&self) -> Option<&str> {
            Some(&self.1)
        }
        fn extension_replay(&self) -> Option<(&[u8], RequestId, u32)> {
            Some((
                b"one authorized call",
                RequestId::from_bytes([7; 16]),
                if self.2 == End::Resume { 1 } else { 2 },
            ))
        }
        async fn call(
            &self,
            permit: &rtk_sdk::EffectPermit,
            op: &str,
            args: &[u8],
        ) -> rtk_sdk::CallResult {
            if self.2 == End::NotSent {
                return rtk_sdk::CallResult::NotSent;
            }
            self.0.call(permit, op, args).await
        }
        async fn lookup(&self, permit: &rtk_sdk::EffectPermit) -> rtk_sdk::LookupAnswer {
            self.0.lookup(permit).await
        }
    }

    let _serial = FAILPOINTS.lock().await;
    let mut t = team(6421, PrincipalKind::Human).await;
    let space = t.space;
    let id = t
        .alice
        .endpoint
        .write_role(
            space,
            RoleWrite {
                role: "settler".into(),
                expected: Generation(0),
                rights: [Right::new("reconcile").unwrap()].into(),
                constraints: BTreeSet::new(),
                holders: [t.bob.principal, t.carol.principal].into(),
                parents: Vec::new(),
                expires: None,
                reason: "finish interrupted requests".into(),
                stop: BTreeSet::new(),
            },
            RoleMutation::Create,
        )
        .await
        .unwrap();
    t.a.wait_accepted(id, WAIT).await.unwrap();
    eventually(&t.carol.endpoint, || async {
        t.carol
            .endpoint
            .role_record(space, "settler".into())
            .await
            .is_ok()
    })
    .await;
    let request = effect_request(&t.alice, &[&t.bob, &t.carol], &t.a, space, CHARGE_E2, 7).await;
    t.a.close().await;
    let ca = TestCa::new();
    let fake = ExternalFake::start(
        &ca,
        ExternalMode::Conforming {
            retention: Duration::from_secs(3600),
        },
    )
    .await;
    let network = loopback_network(&ca, t.pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let prefix = fake.outcome_url("");
    let mut system = Extension(
        HttpSystem::new(network, Limits::default(), e2_target(&fake)),
        prefix.clone(),
        if matches!(retire, Some(Retirement::Exhausted)) {
            End::Resume
        } else if matches!(
            end,
            End::Resume
                | End::ReservedLast
                | End::BeforeCopy
                | End::WrongCopy
                | End::LocalOnly
                | End::RetryRefused
        ) {
            End::Interrupted
        } else {
            end
        },
        if marked {
            Some(t.bob.endpoint.request_trace_message(request).await.unwrap())
        } else {
            None
        },
    );
    let bob = EffectRunner::new(t.bob.endpoint.clone());
    bob.claim(&t.b, space, request, Generation(1))
        .await
        .unwrap();
    if end == End::Refused {
        fake.queue(Disposition::FailBefore(422));
    } else if matches!(
        end,
        End::Resume
            | End::ReservedLast
            | End::BeforeCopy
            | End::WrongCopy
            | End::LocalOnly
            | End::RetryRefused
            | End::NotDone
            | End::Abandoned
    ) {
        fake.queue(Disposition::FailBefore(503));
    }
    let boundary = if pb4 { "executor.pb4" } else { "executor.pb3" };
    failpoints::set(boundary, Action::Error);
    let interrupted = bob.run(&t.b, space, request, &system).await;
    failpoints::remove(boundary);
    assert!(interrupted.is_err());
    assert_eq!(fake.counts().performed, performed);
    t.broker.serve_evidence();
    if let Some(reason) = retire {
        let mut saved = None;
        for entry in t.bob.endpoint.history(space).await.unwrap() {
            if let Ok(m) = t.bob.endpoint.visible_message(entry.message).await
                && matches!(&m.payload, rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {name, ..}) if name == "rtk-sdk.extension-target")
            {
                saved = Some(m);
            }
        }
        let copy = saved.unwrap();
        eventually(&t.carol.endpoint, || async {
            t.carol.endpoint.space_info(space).await.unwrap().cursor >= copy.message.seq
        })
        .await;
        if matches!(reason, Retirement::Exhausted) {
            assert_eq!((replay_rows(&t.bob), replay_rows(&t.carol)), (0, 0));
            return;
        }
        assert_eq!((replay_rows(&t.bob), replay_rows(&t.carol)), (1, 1));
        let epoch = t.bob.endpoint.space_info(space).await.unwrap().epoch;
        match reason {
            Retirement::Former => {
                use rtk_testkit::ExternalRequest::{Lookup, Send};
                let first = bob
                    .journaled_attempt(space, request)
                    .await
                    .unwrap()
                    .unwrap();
                journal_absence(&t.alice, &t.broker, space, &first.statement, 1, t.pki.now()).await;
                t.b.synchronize_evidence(space).await.unwrap();
                stopped_at("executor.pb3", &bob, &t.b, (space, request), &system).await;
                assert_eq!(fake.counts().performed, 1);
                retire_reconciler(&t.alice, &t.carol).await;
                t.clock.advance(DurationMs::from_mins(11));
                t.carol.endpoint.apply_feeds(t.pki.feeds(2)).await.unwrap();
                let carol = EffectRunner::new(t.carol.endpoint.clone());
                let permit = carol
                    .open_extension_question(
                        &t.c,
                        space,
                        request,
                        &prefix,
                        DurationMs::from_days(30),
                    )
                    .await
                    .unwrap()
                    .unwrap();
                let answer = system.lookup(&permit).await;
                let calls = fake.requests();
                assert_eq!(fake.counts().performed, 1, "{calls:?}");
                assert!(
                    matches!(calls.as_slice(), [Send(Some(first)), Send(Some(second)), Lookup(asked)]
                    if first != second && second == asked),
                    "{calls:?}"
                );
                assert!(matches!(answer, rtk_sdk::LookupAnswer::Found(_)));
                return;
            }
            Retirement::NextRound => {
                bob.reconcile(
                    &t.b,
                    space,
                    request,
                    Resolution::ConfirmedNotDone,
                    String::new(),
                )
                .await
                .unwrap();
                t.c.synchronize_evidence(space).await.unwrap();
                assert_eq!((replay_rows(&t.bob), replay_rows(&t.carol)), (0, 0));
                t.clock.advance(DurationMs::from_mins(11));
                for member in [&t.bob, &t.carol] {
                    member.endpoint.apply_feeds(t.pki.feeds(2)).await.unwrap();
                }
                bob.claim(&t.b, space, request, Generation(2))
                    .await
                    .unwrap();
                stopped_at("executor.pb3", &bob, &t.b, (space, request), &system).await;
                assert_eq!(fake.counts().performed, 2, "the new round has its own key");
                eventually(&t.carol.endpoint, || async { replay_rows(&t.carol) == 1 }).await;
                let rows = async || {
                    for member in [&t.bob, &t.carol] {
                        member.endpoint.space_info(space).await.unwrap();
                    }
                    (replay_rows(&t.bob), replay_rows(&t.carol))
                };
                // Thirty days and five minutes after the first round began. The second is eleven
                // minutes younger.
                t.clock.advance(DurationMs::from_mins(30 * 24 * 60 - 6));
                assert_eq!(rows().await, (1, 1));
                t.clock.advance(DurationMs::from_mins(11));
                assert_eq!(rows().await, (0, 0));
                return;
            }
            Retirement::Settlement => {
                bob.reconcile(
                    &t.b,
                    space,
                    request,
                    Resolution::ConfirmedDone,
                    String::new(),
                )
                .await
                .unwrap();
                t.c.synchronize_evidence(space).await.unwrap();
            }
            Retirement::Late | Retirement::Erasure | Retirement::Exhausted => {
                let message = t.bob.endpoint.request_trace_message(request).await.unwrap();
                t.carol.endpoint.burn_local(message).await.unwrap();
                if matches!(reason, Retirement::Late) {
                    // Bob still holds the request. Carol has already erased it.
                    let id = t
                        .bob
                        .endpoint
                        .send(rtk_sdk::Compose::new(space, copy.thread, copy.payload))
                        .await
                        .unwrap();
                    let seq = t.b.wait_accepted(id, WAIT).await.unwrap();
                    eventually(&t.carol.endpoint, || async {
                        t.carol.endpoint.space_info(space).await.unwrap().cursor >= seq
                    })
                    .await;
                    let late = t
                        .carol
                        .endpoint
                        .history(space)
                        .await
                        .unwrap()
                        .into_iter()
                        .find(|entry| entry.message.seq == seq)
                        .unwrap();
                    assert!(
                        t.carol
                            .endpoint
                            .visible_message(late.message)
                            .await
                            .is_err()
                    );
                }
                t.bob.endpoint.burn_local(message).await.unwrap();
            }
            Retirement::Expiry => t.clock.advance(DurationMs::from_days(30)),
        }
        for member in [&t.bob, &t.carol] {
            member.endpoint.space_info(space).await.unwrap();
            assert_eq!(replay_rows(member), 0);
            assert!(member.endpoint.visible_message(copy.message).await.is_err());
            if matches!(reason, Retirement::Settlement) {
                let claims = member.endpoint.receipts(copy.message).await.unwrap();
                assert_eq!(
                    claims
                        .iter()
                        .filter(|r| r.kind() == rtk_proto::ReceiptKind::Burned)
                        .count(),
                    0
                );
                assert_eq!(
                    member.endpoint.space_info(space).await.unwrap().epoch,
                    epoch
                );
            }
            assert_eq!(
                EffectRunner::new(member.endpoint.clone())
                    .known_attempts(space, request)
                    .await
                    .unwrap()
                    .len(),
                1
            );
        }
        return;
    }
    if lost_after_settlement {
        let permit = bob
            .open_extension_question(&t.b, space, request, &prefix, DurationMs::from_days(30))
            .await
            .unwrap()
            .unwrap();
        let rtk_sdk::LookupAnswer::Found(response) = system.lookup(&permit).await else {
            panic!("the first holder finds its charge")
        };
        assert!(
            bob.settle_shown(
                &t.b,
                &permit,
                rtk_sdk::Shown {
                    resolution: Resolution::ConfirmedDone,
                    response: Some(response),
                    note: String::new(),
                }
            )
            .await
            .unwrap()
        );
        assert_eq!(
            bob.pending_extension_results().await.unwrap(),
            [(space, request)]
        );
    }
    if matches!(end, End::NotDone | End::Abandoned) {
        let decision = if end == End::NotDone {
            Resolution::ConfirmedNotDone
        } else {
            Resolution::Abandoned
        };
        bob.reconcile(&t.b, space, request, decision, String::new())
            .await
            .unwrap();
    }
    if pb4 {
        let records = bob.outcome_records(space, request).await.unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].statement.status,
            if end != End::Completed {
                rtk_proto::OutcomeStatus::FailedDefinite
            } else {
                rtk_proto::OutcomeStatus::Done
            }
        );
    }
    drop(bob);
    t.b.close().await;
    let replacement = EffectRunner::new(t.carol.endpoint.clone());
    let before_takeover = t
        .broker
        .log(space)
        .await
        .last()
        .unwrap()
        .annotation
        .statement
        .seq;
    eventually(&t.carol.endpoint, || async {
        t.carol.endpoint.space_info(space).await.unwrap().cursor >= before_takeover
    })
    .await;
    assert_eq!(
        replacement
            .known_attempts(space, request)
            .await
            .unwrap()
            .len(),
        1
    );
    let retention = DurationMs::from_days(30);
    assert!(
        replacement
            .open_extension_question(&t.c, space, request, &prefix, retention)
            .await
            .unwrap()
            .is_none()
    );
    t.clock.advance(DurationMs::from_mins(11));
    t.carol.endpoint.apply_feeds(t.pki.feeds(2)).await.unwrap();
    if marked {
        t.broker.mark_evidence_gap(request);
    }
    if !marked
        && !matches!(
            end,
            End::Interrupted
                | End::Resume
                | End::ReservedLast
                | End::BeforeCopy
                | End::WrongCopy
                | End::LocalOnly
                | End::RetryRefused
        )
    {
        t.c.synchronize_evidence(space).await.unwrap();
        assert!(
            t.carol
                .endpoint
                .unknown_effects(None)
                .await
                .unwrap()
                .effects
                .is_empty()
        );
        let candidates = t.carol.endpoint.extension_questions().await.unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].request, request);
        assert!(
            replacement
                .pending_extension_results()
                .await
                .unwrap()
                .is_empty()
        );
    }
    assert_eq!(
        replacement
            .open_extension_question(&t.c, space, request, "https://other.invalid/", retention)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let question = replacement
        .open_extension_question(&t.c, space, request, &prefix, retention)
        .await
        .unwrap();
    if matches!(
        end,
        End::Resume
            | End::ReservedLast
            | End::BeforeCopy
            | End::WrongCopy
            | End::LocalOnly
            | End::RetryRefused
    ) {
        let permit = question.unwrap();
        let saved = replacement
            .extension_replay(&t.c, &permit)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(saved.2, 1);
        system.2 = End::Resume;
        if end != End::Resume {
            assert_eq!(replay_rows(&t.carol), 1);
            let boundary = match end {
                End::LocalOnly | End::RetryRefused => "executor.pb1",
                End::BeforeCopy | End::WrongCopy => "executor.before_attempt_copy",
                _ => "executor.pb2",
            };
            failpoints::set(boundary, Action::Error);
            let stopped = replacement.resume_extension(&t.c, &permit, &system).await;
            failpoints::remove(boundary);
            assert!(stopped.is_err());
            assert_eq!(fake.counts().requests, 1);
            if matches!(end, End::BeforeCopy | End::WrongCopy) {
                let latest = replacement
                    .journaled_attempt(space, request)
                    .await
                    .unwrap()
                    .unwrap()
                    .statement
                    .attempt_id;
                let mut told = rtk_types::Seq(0);
                if end == End::WrongCopy {
                    let thread = t
                        .carol
                        .endpoint
                        .space_info(space)
                        .await
                        .unwrap()
                        .main_thread;
                    let wrong = rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                        name: "rtk-sdk.extension-target".into(),
                        body: rtk_codec::to_vec(&(latest, [9_u8; 32])).unwrap(),
                    });
                    let id = t
                        .carol
                        .endpoint
                        .send(rtk_sdk::Compose::new(space, thread, wrong))
                        .await
                        .unwrap();
                    told = t.c.wait_accepted(id, WAIT).await.unwrap();
                }
                t.c.close().await;
                t.clock.advance(DurationMs::from_mins(11));
                t.alice.endpoint.apply_feeds(t.pki.feeds(2)).await.unwrap();
                let a = BrokerClient::start(t.alice.endpoint.clone(), t.broker.connector());
                a.connected(WAIT).await.unwrap();
                eventually(&t.alice.endpoint, || async {
                    t.alice
                        .endpoint
                        .request_snapshot(space, request)
                        .await
                        .unwrap()
                        .unwrap()
                        .claim
                        .is_some_and(|(d, g, _)| d == t.carol.device && g == Generation(2))
                })
                .await;
                eventually(&t.alice.endpoint, || async {
                    t.alice.endpoint.space_info(space).await.unwrap().cursor >= told
                })
                .await;
                let third = EffectRunner::new(t.alice.endpoint.clone());
                let permit = third
                    .open_extension_question(&a, space, request, &prefix, retention)
                    .await
                    .unwrap()
                    .expect("the first holder's destination serves for the second's attempt");
                assert_eq!((permit.executor, permit.attempt), (t.carol.device, latest));
                // Carol reserved the last send, so this device asks and never sends.
                assert!(third.extension_replay(&a, &permit).await.unwrap().is_none());
                assert_eq!(
                    system.lookup(&permit).await,
                    rtk_sdk::LookupAnswer::NotFound
                );
                use rtk_testkit::ExternalRequest::{Lookup, Send};
                // Carol asked before she reserved it.
                let requests = fake.requests();
                assert!(
                    matches!(requests.as_slice(), [Send(Some(first)), Lookup(a), Lookup(b)] if first == a && a == b),
                    "{requests:?}"
                );
                assert!(
                    third
                        .settle_shown(
                            &a,
                            &permit,
                            rtk_sdk::Shown {
                                resolution: Resolution::ConfirmedNotDone,
                                response: None,
                                note: String::new(),
                            }
                        )
                        .await
                        .unwrap()
                );
                third
                    .finish_extension_result(&a, space, request)
                    .await
                    .unwrap();
                eventually(&t.alice.endpoint, || async {
                    t.alice
                        .endpoint
                        .request_result(space, request)
                        .await
                        .unwrap()
                        == Some(ResultStatus::Failed(Outcome::Failed))
                })
                .await;
                a.close().await;
                return;
            }
            if matches!(end, End::LocalOnly | End::RetryRefused) {
                drop(replacement);
                t.c.close().await;
                t.carol.reopen(&t.pki).await;
                let c = BrokerClient::start(t.carol.endpoint.clone(), t.broker.connector());
                c.connected(WAIT).await.unwrap();
                c.synchronize_evidence(space).await.unwrap();
                t.carol.endpoint.complete_resync().await.unwrap();
                let runner = EffectRunner::new(t.carol.endpoint.clone());
                if end == End::RetryRefused {
                    fake.queue(Disposition::FailBefore(422));
                    fake.set_lookup_outage(true);
                    let result = runner.run(&c, space, request, &system).await.unwrap();
                    assert_eq!(fake.counts().requests, 2);
                    assert!(
                        matches!(result, EffectOutcome::OutcomeUnknown { .. }),
                        "{result:?}"
                    );
                    c.close().await;
                    return;
                }
                let permit = runner
                    .open_extension_question(&c, space, request, &prefix, retention)
                    .await
                    .unwrap()
                    .unwrap();
                assert!(matches!(
                    runner.resume_extension(&c, &permit, &system).await.unwrap(),
                    EffectOutcome::Done { .. }
                ));
                assert_eq!((fake.counts().requests, fake.counts().performed), (2, 1));
                c.close().await;
                return;
            }
            assert_eq!(replay_rows(&t.carol), 0);
            assert_eq!(
                replacement
                    .known_attempts(space, request)
                    .await
                    .unwrap()
                    .len(),
                2
            );
            return;
        }
        let result = replacement
            .resume_extension(&t.c, &permit, &system)
            .await
            .unwrap();
        assert!(matches!(result, EffectOutcome::Done { .. }));
        assert_eq!((fake.counts().requests, fake.counts().performed), (2, 1));
        assert_eq!(replay_rows(&t.carol), 0);
        use rtk_testkit::ExternalRequest::{Lookup, Send};
        assert!(
            matches!(fake.requests().as_slice(), [Send(Some(first)), Lookup(key), Send(Some(next))] if first == key && key == next)
        );
        t.c.close().await;
        return;
    }
    if original_returns {
        // Carol disappears after acquiring generation two, before the GET.
        assert!(question.is_some());
    } else {
        if marked
            || matches!(
                end,
                End::Interrupted | End::Settled | End::Outage | End::SecondReturns
            )
        {
            let permit = question.unwrap();
            if marked {
                assert!(
                    !replacement
                        .settle_shown(
                            &t.c,
                            &permit,
                            rtk_sdk::Shown {
                                resolution: Resolution::ConfirmedNotDone,
                                response: None,
                                note: String::new(),
                            }
                        )
                        .await
                        .unwrap()
                );
                assert!(
                    t.carol
                        .endpoint
                        .unknown_effects(Some(space))
                        .await
                        .unwrap()
                        .effects
                        .iter()
                        .any(|item| item.request == request && item.evidence_gap)
                );
                assert!(
                    replacement
                        .extension_replay(&t.c, &permit)
                        .await
                        .unwrap()
                        .is_none()
                );
            }
            if !marked && end == End::Interrupted {
                let saved = replacement
                    .extension_replay(&t.c, &permit)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(saved.0.as_slice(), b"one authorized call");
                assert_eq!(saved.2, 1);
            }
            assert_eq!(permit.executor, t.bob.device);
            let rtk_sdk::LookupAnswer::Found(response) = system.lookup(&permit).await else {
                panic!("the original key finds the charge")
            };
            assert_eq!(response.body, br#"{"outcome":1}"#);
            if lost_after_settlement && !marked {
                assert!(
                    !replacement
                        .settle_shown(
                            &t.c,
                            &permit,
                            rtk_sdk::Shown {
                                resolution: Resolution::ConfirmedNotDone,
                                response: None,
                                note: String::new(),
                            }
                        )
                        .await
                        .unwrap(),
                    "a contradictory lookup cannot replace the settlement"
                );
                assert!(
                    replacement
                        .pending_extension_results()
                        .await
                        .unwrap()
                        .is_empty()
                );
            }
            assert!(
                replacement
                    .settle_shown(
                        &t.c,
                        &permit,
                        rtk_sdk::Shown {
                            resolution: Resolution::ConfirmedDone,
                            response: Some(response),
                            note: String::new(),
                        }
                    )
                    .await
                    .unwrap()
            );
        } else {
            assert!(
                question.is_none(),
                "the journal suffices without an external lookup"
            );
        }
        if expected == ResultStatus::Completed {
            assert_eq!(
                replacement
                    .done_response(space, request)
                    .await
                    .unwrap()
                    .unwrap()
                    .body,
                br#"{"outcome":1}"#
            );
        }
    }
    drop(replacement);
    t.c.close().await;
    let previous_holder = t.carol.device;
    let (finisher, previous, previous_generation) = if returning {
        if third_claims {
            // The requester is also an eligible owner. It takes over from
            // Carol, then goes offline before it can ask for the response.
            t.clock.advance(DurationMs::from_mins(11));
            t.alice.endpoint.apply_feeds(t.pki.feeds(2)).await.unwrap();
            let a = BrokerClient::start(t.alice.endpoint.clone(), t.broker.connector());
            a.connected(WAIT).await.unwrap();
            eventually(&t.alice.endpoint, || async {
                t.alice
                    .endpoint
                    .request_snapshot(space, request)
                    .await
                    .unwrap()
                    .unwrap()
                    .claim
                    .is_some_and(|(d, g, _)| d == t.carol.device && g == Generation(2))
            })
            .await;
            let third = EffectRunner::new(t.alice.endpoint.clone());
            assert!(
                third
                    .open_extension_question(&a, space, request, &prefix, retention)
                    .await
                    .unwrap()
                    .is_some()
            );
            a.close().await;
        }
        let device = if original_returns {
            t.bob.endpoint.apply_feeds(t.pki.feeds(2)).await.unwrap();
            &mut t.bob
        } else {
            t.carol.endpoint.apply_feeds(t.pki.feeds(3)).await.unwrap();
            &mut t.carol
        };
        if third_claims {
            (device, t.alice.device, Generation(3))
        } else {
            (device, previous_holder, Generation(2))
        }
    } else {
        (&mut t.carol, t.bob.device, Generation(1))
    };
    finisher.reopen(&t.pki).await;
    let c = BrokerClient::start(finisher.endpoint.clone(), t.broker.connector());
    c.connected(WAIT).await.unwrap();
    // Restart invalidates replay completeness. Restore it before the result
    // worker looks for settled attempts, as the daemon does after connecting.
    c.synchronize_evidence(space).await.unwrap();
    finisher.endpoint.complete_resync().await.unwrap();
    let replacement = EffectRunner::new(finisher.endpoint.clone());
    if returning {
        eventually(&finisher.endpoint, || async {
            finisher
                .endpoint
                .request_snapshot(space, request)
                .await
                .unwrap()
                .unwrap()
                .claim
                .is_some_and(|(d, g, _)| (d, g) == (previous, previous_generation))
        })
        .await;
        // The original settler can already see its own decision. A returning
        // replacement must refresh its replay via discovery after expiry.
        if original_returns {
            assert_eq!(
                replacement.pending_extension_results().await.unwrap(),
                [(space, request)]
            );
        }
        assert_eq!(
            replacement
                .finish_extension_result(&c, space, request)
                .await
                .unwrap_err()
                .outcome(),
            Outcome::Fenced
        );
        t.clock.advance(DurationMs::from_mins(11));
        finisher.endpoint.apply_feeds(t.pki.feeds(4)).await.unwrap();
    }
    if end != End::Interrupted {
        // Rediscovery must not ask the external system for the response again.
        if !finisher
            .endpoint
            .extension_questions()
            .await
            .unwrap()
            .is_empty()
        {
            assert!(
                replacement
                    .open_extension_question(&c, space, request, &prefix, retention)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
    }
    assert_eq!(
        replacement.pending_extension_results().await.unwrap(),
        [(space, request)]
    );
    if end == End::Outage {
        retry::set_retry_policy(
            finisher,
            rtk_delivery::RetryPolicy {
                base: DurationMs::from_secs(1),
                cap: DurationMs::from_secs(4),
                horizon: DurationMs::from_mins(5),
                max_attempts: 2,
                poison_after: 2,
            },
        );
        let before = t.broker.send_attempts();
        t.broker.refuse_sends(2, Outcome::TargetUnavailable);
        replacement
            .finish_extension_result(&c, space, request)
            .await
            .unwrap();
        for attempt in 1..=2 {
            eventually(&finisher.endpoint, || async {
                t.broker.send_attempts() >= before + attempt
            })
            .await;
            // The read answers behind the refusal on this connection.
            c.read_through(space, WAIT).await.unwrap();
            t.clock.advance(DurationMs::from_secs(5));
            c.flush();
        }
        // Even with routing restored, polling cannot reset this claim's budget.
        replacement
            .finish_extension_result(&c, space, request)
            .await
            .unwrap();
        c.read_through(space, WAIT).await.unwrap();
        assert!(
            replacement
                .pending_extension_results()
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(t.broker.send_attempts(), before + 2);
        assert_eq!(
            finisher
                .endpoint
                .request_result(space, request)
                .await
                .unwrap(),
            None
        );
        t.clock.advance(DurationMs::from_mins(11));
        finisher.endpoint.apply_feeds(t.pki.feeds(3)).await.unwrap();
        assert_eq!(
            replacement.pending_extension_results().await.unwrap(),
            [(space, request)]
        );
    }
    for _ in 0..2 {
        replacement
            .finish_extension_result(&c, space, request)
            .await
            .unwrap();
    }
    eventually(&finisher.endpoint, || async {
        finisher
            .endpoint
            .request_result(space, request)
            .await
            .unwrap()
            == Some(expected.clone())
    })
    .await;
    assert!(
        replacement
            .pending_extension_results()
            .await
            .unwrap()
            .is_empty()
    );
    t.alice
        .endpoint
        .apply_feeds(t.pki.feeds(if third_claims { 3 } else { 2 }))
        .await
        .unwrap();
    let a = BrokerClient::start(t.alice.endpoint.clone(), t.broker.connector());
    a.connected(WAIT).await.unwrap();
    eventually(&t.alice.endpoint, || async {
        t.alice
            .endpoint
            .request_result(space, request)
            .await
            .unwrap()
            == Some(expected.clone())
    })
    .await;
    let result = t
        .alice
        .endpoint
        .request_snapshot(space, request)
        .await
        .unwrap()
        .unwrap()
        .result;
    assert_eq!(
        result,
        finisher
            .endpoint
            .request_snapshot(space, request)
            .await
            .unwrap()
            .unwrap()
            .result
    );
    if marked {
        for (reader, client) in [(&finisher.endpoint, &c), (&t.alice.endpoint, &a)] {
            client.synchronize_evidence(space).await.unwrap();
            assert!(
                reader
                    .unknown_effects(Some(space))
                    .await
                    .unwrap()
                    .effects
                    .is_empty()
            );
            let ledger = reader.disclosures(space, None, 10).await.unwrap();
            assert_eq!(ledger.len(), 1);
            let done = ledger[0].outcome.as_ref().unwrap();
            assert_eq!(done.statement.executor, finisher.device);
            assert_eq!(done.statement.status, rtk_proto::OutcomeStatus::Done);
        }
    }
    let winner = finisher.device;
    if end == End::Settled {
        t.bob.endpoint.apply_feeds(t.pki.feeds(2)).await.unwrap();
        t.bob.reopen(&t.pki).await;
        let b = BrokerClient::start(t.bob.endpoint.clone(), t.broker.connector());
        b.connected(WAIT).await.unwrap();
        eventually(&t.bob.endpoint, || async {
            t.bob
                .endpoint
                .request_snapshot(space, request)
                .await
                .unwrap()
                .unwrap()
                .result
                == result
        })
        .await;
        let returned = EffectRunner::new(t.bob.endpoint.clone());
        returned
            .finish_extension_result(&b, space, request)
            .await
            .unwrap();
        assert!(
            returned
                .pending_extension_results()
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            t.bob
                .endpoint
                .extension_questions()
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            returned
                .open_extension_question(&b, space, request, &prefix, retention)
                .await
                .unwrap()
                .is_none()
        );
        b.close().await;
    }
    let entries = t.broker.evidence_entries(space).await;
    assert_eq!(
        entries
            .iter()
            .filter(|entry| matches!(
                rtk_broker::endpoint_evidence::evidence_event(entry).unwrap(),
                Some(rtk_proto::EvidenceEvent::Reconciliation(_))
            ))
            .count(),
        usize::from(!pb4 && (!marked || lost_after_settlement)),
        "the replacement must not settle the same attempt again"
    );
    let lookups = match end {
        End::Completed if marked => 1,
        End::Interrupted | End::Returning | End::ReturningAfterThird => 1,
        End::Settled | End::Outage | End::SecondReturns => 2,
        _ => 0,
    };
    assert_eq!(
        (
            fake.counts().requests,
            fake.counts().performed,
            fake.counts().lookups
        ),
        (u64::from(end != End::NotSent), performed, lookups)
    );
    let messages = t.broker.log(space).await;
    let results: Vec<_> = messages
        .iter()
        .map(|item| &item.header.statement)
        .filter(|h| h.kind == rtk_types::Kind::Result && h.parent_request == Some(request))
        .collect();
    assert_eq!(
        results.len(),
        1,
        "one sequenced result, including across retries"
    );
    assert_eq!(results[0].sender_device, winner);
    assert_eq!(
        results[0].claim_generation,
        if end == End::Outage {
            Generation(3)
        } else {
            previous_generation.next().unwrap()
        }
    );
    a.close().await;
    c.close().await;
}

/// A valid outer signature cannot repurpose the confirmation for another request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replayed_ceremony_decides_only_the_attempt_the_person_saw() {
    use rtk_crypto::KeyStore;
    use rtk_proto::{EvidenceEvent, Signed};
    let _serial = FAILPOINTS.lock().await;
    let t = team(4811, PrincipalKind::Human).await;
    let (first, attempt) = unknown_effect(&t, 51).await;
    let (second, other) = unknown_effect(&t, 52).await;
    reconcile(&t.alice, &t.a, t.space, first, Resolution::Abandoned)
        .await
        .unwrap();
    let mut decision = t
        .broker
        .evidence_entries(t.space)
        .await
        .into_iter()
        .find_map(|entry| match EvidenceEvent::from_body(entry.body()).ok()? {
            EvidenceEvent::Reconciliation(record) => Some(record.statement),
            _ => None,
        })
        .unwrap();
    assert_eq!(decision.attempt_id, attempt);
    let key = t
        .alice
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    decision
        .verify_ceremony(t.space, &key.verifying_key())
        .unwrap();
    let bob = EffectRunner::new(t.bob.endpoint.clone());
    decision.attempt_id = other;
    decision.request_id = second;
    decision.effect_id = bob
        .journaled_attempt(t.space, second)
        .await
        .unwrap()
        .unwrap()
        .statement
        .effect_id;
    assert!(
        decision
            .verify_ceremony(t.space, &key.verifying_key())
            .is_err()
    );
    t.broker
        .journal_evidence(
            t.space,
            EvidenceEvent::Reconciliation(Signed::sign(decision, &key).unwrap()),
        )
        .await;
    t.broker.replay_evidence(&t.bob.endpoint, t.space).await;
    assert!(
        bob.unreconciled_attempt(t.space, first)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        bob.unreconciled_attempt(t.space, second)
            .await
            .unwrap()
            .unwrap()
            .statement
            .attempt_id,
        other
    );
    t.a.close().await;
    t.b.close().await;
    t.c.close().await;
}

/// §19. A broker reports no gap, yet the authenticated history contains only
/// the role's resolution. The executor's own copy cannot turn that into a complete journal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_token_alone_cannot_settle_an_attempt_absent_from_replay() {
    use rtk_crypto::KeyStore;
    use rtk_proto::{EvidenceEvent, ReconciliationRecord, Signed};
    let _serial = FAILPOINTS.lock().await;
    let t = team(4821, PrincipalKind::Human).await;
    let (request, attempt_id) = unknown_effect(&t, 53).await;
    let bob = EffectRunner::new(t.bob.endpoint.clone());
    let attempt = bob
        .journaled_attempt(t.space, request)
        .await
        .unwrap()
        .unwrap();
    let key = t
        .alice
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let record = Signed::sign(
        ReconciliationRecord {
            attempt_id,
            effect_id: attempt.statement.effect_id,
            request_id: request,
            resolution: Resolution::ConfirmedDone,
            reconciler: t.alice.device,
            time: t.clock.now(),
            ceremony: None,
            next_attempt_epoch: None,
        },
        &key,
    )
    .unwrap();
    t.broker
        .journal_evidence(t.space, EvidenceEvent::Reconciliation(record))
        .await;
    let count = t.broker.evidence_entries(t.space).await.len();
    assert!(count > 1);
    let index = std::sync::atomic::AtomicUsize::new(0);
    t.broker
        .omit(t.space, |_, _| {
            index.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1 < count
        })
        .await;
    t.broker.serve_evidence();
    t.b.synchronize_evidence(t.space).await.unwrap();
    assert_eq!(
        bob.unreconciled_attempt(t.space, request).await.unwrap(),
        Some(attempt)
    );
    t.a.close().await;
    t.b.close().await;
    t.c.close().await;
}

/// §20.1. A later declaration on the replaying member cannot undo a human
/// confirmation. Disconnect before settlement so only journal replay can settle it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replay_uses_the_confirming_devices_posture_at_decision_time() {
    use rtk_proto::Signed;
    use rtk_types::ControllerSeparation::Cc3;
    let _serial = FAILPOINTS.lock().await;
    let t = team(4841, PrincipalKind::Human).await;
    let (request, _) = unknown_effect(&t, 54).await;
    t.b.close().await;
    let bob = EffectRunner::new(t.bob.endpoint.clone());
    let mut later = t
        .bob
        .endpoint
        .posture(t.alice.device)
        .await
        .unwrap()
        .unwrap()
        .statement;
    reconcile(&t.alice, &t.a, t.space, request, Resolution::Abandoned)
        .await
        .unwrap();
    t.clock.advance(DurationMs::from_secs(1));
    later.at = t.clock.now();
    later.generation = Generation(later.generation.0 + 1);
    later.declaration.controller_separation = Cc3;
    for controller in &mut later.controllers {
        controller.separation = Cc3;
        controller.on_agent_host = true;
    }
    let later = Signed::sign(later, &t.pki.root).unwrap();
    t.bob.endpoint.record_posture(later.clone()).await.unwrap();
    assert!(
        bob.unreconciled_attempt(t.space, request)
            .await
            .unwrap()
            .is_some()
    );
    t.broker.replay_evidence(&t.bob.endpoint, t.space).await;
    assert!(
        bob.unreconciled_attempt(t.space, request)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        t.bob.endpoint.posture(t.alice.device).await.unwrap(),
        Some(later)
    );
    t.a.close().await;
    t.c.close().await;
}

/// A valid declaration about another device proves nothing about the confirmer,
/// even with a fresh outer signature and a locally stored valid posture.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replay_refuses_a_reconciliation_with_another_devices_posture() {
    use rtk_crypto::KeyStore;
    use rtk_proto::{EvidenceEvent, JournalEntry, Signed};
    let _serial = FAILPOINTS.lock().await;
    let t = team(4851, PrincipalKind::Human).await;
    let (request, _) = unknown_effect(&t, 55).await;
    t.b.close().await;
    reconcile(&t.alice, &t.a, t.space, request, Resolution::Abandoned)
        .await
        .unwrap();

    let mut entries = t.broker.evidence_entries(t.space).await;
    let last = entries.pop().unwrap();
    let EvidenceEvent::Reconciliation(record) = EvidenceEvent::from_body(last.body()).unwrap()
    else {
        panic!("the final entry settles the attempt");
    };
    let mut decision = record.statement;
    let other = t
        .carol
        .endpoint
        .posture(t.carol.device)
        .await
        .unwrap()
        .unwrap();
    decision.ceremony.as_mut().unwrap().posture = Some(rtk_codec::to_vec(&other).unwrap().into());
    let key = t
        .alice
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let event = EvidenceEvent::Reconciliation(Signed::sign(decision, &key).unwrap());
    let previous = entries.last().unwrap().head();
    entries.push(
        JournalEntry::after(
            &previous,
            last.generation(),
            event.dedup_key().unwrap(),
            event.to_body().unwrap(),
        )
        .unwrap(),
    );
    let endpoint = &t.bob.endpoint;
    let nonce = endpoint.begin_evidence_replay(t.space).await.unwrap();
    let head = endpoint.replay_evidence(t.space, entries).await.unwrap();
    let proof = t.broker.signs(rtk_sdk::EvidenceHead {
        gaps: Default::default(),
        space: t.space,
        nonce,
        head,
        at: t.pki.now(),
        claims: [(request, Generation(1))].into(),
    });
    endpoint.finish_evidence_replay(proof, None).await.unwrap();
    assert!(
        EffectRunner::new(endpoint.clone())
            .unreconciled_attempt(t.space, request)
            .await
            .unwrap()
            .is_some()
    );
    t.a.close().await;
    t.c.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closed_round_does_not_charge_duplicates_to_the_next() {
    let _serial = FAILPOINTS.lock().await;
    let t = team(3181, PrincipalKind::Agent).await;
    t.broker.serve_evidence();
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
    let network = loopback_network(&ca, t.pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let system = HttpSystem::new(network, Limits::default(), e2_target(&fake));
    let space = t.space;
    let request = effect_request(&t.alice, &[&t.bob, &t.carol], &t.a, space, CHARGE_E2, 7).await;

    let runner = EffectRunner::new(t.bob.endpoint.clone());
    runner
        .claim(&t.b, space, request, Generation(1))
        .await
        .unwrap();
    for _ in 0..2 {
        fake.queue(Disposition::FailBefore(503));
        failpoints::set("executor.pb3", Action::Error);
        let stop = runner.run(&t.b, space, request, &system).await;
        failpoints::remove("executor.pb3");
        assert!(stop.is_err());
    }
    assert_eq!(runner.duplicates(space, request).await.unwrap(), 1);
    t.a.synchronize_evidence(space).await.unwrap();
    reconcile(&t.alice, &t.a, space, request, Resolution::ConfirmedNotDone)
        .await
        .unwrap();
    t.b.synchronize_evidence(space).await.unwrap();
    assert!(matches!(
        runner.run(&t.b, space, request, &system).await.unwrap(),
        EffectOutcome::Done { .. }
    ));
    assert_eq!(runner.duplicates(space, request).await.unwrap(), 0);
    t.a.close().await;
    t.b.close().await;
    t.c.close().await;
}

/// What the requester was given as the result of `request`, once it has it.
async fn delivered(
    requester: &Member,
    space: SpaceId,
    request: RequestId,
    result: rtk_types::MessageRef,
) -> rtk_proto::ResultPayload {
    let endpoint = &requester.endpoint;
    eventually(endpoint, || async {
        endpoint
            .request_result(space, request)
            .await
            .unwrap()
            .is_some()
    })
    .await;
    let rtk_proto::Payload::Result(payload) =
        endpoint.visible_message(result).await.unwrap().payload
    else {
        panic!("result missing")
    };
    payload
}

/// Eleven minutes: every claim runs out.
async fn claims_expire(t: &Team, sequence: u64) {
    t.clock.advance(DurationMs::from_mins(11));
    for member in [&t.alice, &t.bob, &t.carol] {
        member
            .endpoint
            .apply_feeds(t.pki.feeds(sequence))
            .await
            .unwrap();
    }
}

/// Run `runner` against `system` and stop it at `boundary`.
async fn stopped_at<S: rtk_sdk::ExternalSystem>(
    boundary: &str,
    runner: &EffectRunner,
    client: &BrokerClient,
    effect: (SpaceId, RequestId),
    system: &S,
) {
    failpoints::set(boundary, Action::Error);
    let stopped = runner.run(client, effect.0, effect.1, system).await;
    failpoints::remove(boundary);
    assert!(stopped.is_err(), "{stopped:?}");
}

/// §10.2, §10.4. Bob only reserved. Carol then sent twice, and Bob sends the third time: two of
/// the three may be duplicates. Where the third is refused, the first two may still have acted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_returning_holder_counts_what_others_sent_after_its_reservation() {
    let _serial = FAILPOINTS.lock().await;
    for refused in [false, true] {
        let t = team(3301, PrincipalKind::Agent).await;
        t.broker.serve_evidence();
        let ca = TestCa::new();
        let fake = ExternalFake::start(
            &ca,
            ExternalMode::Conforming {
                retention: Duration::from_secs(30 * 24 * 3600),
            },
        )
        .await;
        let network = loopback_network(&ca, t.pki.clock.clone(), &[port_of(&fake.effect_url())]);
        let system = HttpSystem::new(network, Limits::default(), e2_target(&fake));
        let space = t.space;
        let request =
            effect_request(&t.alice, &[&t.bob, &t.carol], &t.a, space, CHARGE_E2, 7).await;
        let bob = EffectRunner::new(t.bob.endpoint.clone());
        bob.claim(&t.b, space, request, Generation(1))
            .await
            .unwrap();
        stopped_at("executor.pb1", &bob, &t.b, (space, request), &system).await;
        assert_eq!(fake.counts().requests, 0);

        claims_expire(&t, 2).await;
        let carol = EffectRunner::new(t.carol.endpoint.clone());
        carol
            .claim(&t.c, space, request, Generation(2))
            .await
            .unwrap();
        for _ in 0..2 {
            fake.queue(Disposition::FailBefore(503));
            stopped_at("executor.pb3", &carol, &t.c, (space, request), &system).await;
        }
        assert_eq!(fake.counts().requests, 2);
        assert_eq!(carol.duplicates(space, request).await.unwrap(), 1);

        claims_expire(&t, 3).await;
        eventually(&t.bob.endpoint, || async {
            t.bob
                .endpoint
                .request_snapshot(space, request)
                .await
                .unwrap()
                .unwrap()
                .claim
                .is_some_and(|(d, g, _)| d == t.carol.device && g == Generation(2))
        })
        .await;
        bob.claim(&t.b, space, request, Generation(3))
            .await
            .unwrap();
        if refused {
            fake.queue(Disposition::FailBefore(422));
        }
        let outcome = bob.run(&t.b, space, request, &system).await.unwrap();
        assert_eq!(fake.counts().requests, 3);
        assert_eq!(
            bob.duplicates(space, request).await.unwrap(),
            2,
            "three sends under one key"
        );
        let (result, status) = match outcome {
            EffectOutcome::Done { result, .. } if !refused => (result, ResultStatus::Completed),
            EffectOutcome::FailedDefinite {
                result: Some(result),
                earlier_open: true,
                ..
            } if refused => (
                result,
                ResultStatus::Failed(Outcome::OutcomeUnknown { reason: None }),
            ),
            other => panic!("{other:?}"),
        };
        let told = delivered(&t.alice, space, request, result).await;
        assert_eq!((told.status, told.possible_duplicates), (status, 2));
        t.a.close().await;
        t.b.close().await;
        t.c.close().await;
    }
}

/// What it returns stays on the device that called it.
struct PrivateAnswer(HttpSystem);
impl rtk_sdk::ExternalSystem for PrivateAnswer {
    fn declaration(&self) -> ExternalDeclaration {
        self.0.declaration()
    }
    fn target(&self) -> &str {
        self.0.target()
    }
    fn private(&self) -> bool {
        true
    }
    async fn call(
        &self,
        permit: &rtk_sdk::EffectPermit,
        op: &str,
        args: &[u8],
    ) -> rtk_sdk::CallResult {
        self.0.call(permit, op, args).await
    }
    async fn lookup(&self, permit: &rtk_sdk::EffectPermit) -> rtk_sdk::LookupAnswer {
        self.0.lookup(permit).await
    }
}

/// §10.2. The journal says that it was done, and the replacement cannot know what it returned. The
/// requester is told both, and neither an empty answer nor a failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_requester_learns_of_a_done_effect_whose_answer_is_not_available() {
    let _serial = FAILPOINTS.lock().await;
    let t = team(3311, PrincipalKind::Agent).await;
    t.broker.serve_evidence();
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
    let network = loopback_network(&ca, t.pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let system = PrivateAnswer(HttpSystem::new(
        network,
        Limits::default(),
        e3_target(&fake),
    ));
    let space = t.space;
    let request = effect_request(&t.alice, &[&t.bob, &t.carol], &t.a, space, NOTIFY_E3, 7).await;
    let bob = EffectRunner::new(t.bob.endpoint.clone());
    bob.claim(&t.b, space, request, Generation(1))
        .await
        .unwrap();
    stopped_at("executor.pb4", &bob, &t.b, (space, request), &system).await;
    claims_expire(&t, 2).await;
    let carol = EffectRunner::new(t.carol.endpoint.clone());
    carol
        .claim(&t.c, space, request, Generation(2))
        .await
        .unwrap();
    let outcome = carol.run(&t.c, space, request, &system).await.unwrap();
    let EffectOutcome::DoneWithoutAnswer { result } = outcome else {
        panic!("{outcome:?}")
    };
    let told = delivered(&t.alice, space, request, result).await;
    assert_eq!(told.status, ResultStatus::Completed);
    assert!(told.output_unavailable && told.output.is_empty());
    assert_eq!(fake.counts().requests, 1);
    t.a.close().await;
    t.b.close().await;
    t.c.close().await;
}

/// The call returns, and the journal cannot take the outcome.
struct LosesTheJournal(HttpSystem);
impl rtk_sdk::ExternalSystem for LosesTheJournal {
    fn declaration(&self) -> ExternalDeclaration {
        self.0.declaration()
    }
    fn target(&self) -> &str {
        self.0.target()
    }
    async fn call(
        &self,
        permit: &rtk_sdk::EffectPermit,
        op: &str,
        args: &[u8],
    ) -> rtk_sdk::CallResult {
        let result = self.0.call(permit, op, args).await;
        failpoints::set("journal.before_append", Action::Error);
        result
    }
    async fn lookup(&self, permit: &rtk_sdk::EffectPermit) -> rtk_sdk::LookupAnswer {
        self.0.lookup(permit).await
    }
}

/// §10.2, §20.1. Bob's device was answered, Carol holds the claim, and Alice decides. Bob's
/// device shows what it knows, and Alice's names Bob's device, so that it is asked first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_shows_the_answer_the_journal_did_not_take() {
    use rtk_labels::ux::HeldAnswer;
    let _serial = FAILPOINTS.lock().await;
    for (seed, answer, marked) in [
        (3321, HeldAnswer::Done, false),
        (3331, HeldAnswer::Refused, false),
        (3391, HeldAnswer::Done, true),
    ] {
        let t = team(seed, PrincipalKind::Agent).await;
        t.broker.serve_evidence();
        let ca = TestCa::new();
        let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
        let network = loopback_network(&ca, t.pki.clock.clone(), &[port_of(&fake.effect_url())]);
        let http = || HttpSystem::new(network.clone(), Limits::default(), e3_target(&fake));
        let space = t.space;
        let request =
            effect_request(&t.alice, &[&t.bob, &t.carol], &t.a, space, NOTIFY_E3, 7).await;
        let bob = EffectRunner::new(t.bob.endpoint.clone());
        bob.claim(&t.b, space, request, Generation(1))
            .await
            .unwrap();
        if answer == HeldAnswer::Refused {
            fake.queue(Disposition::FailBefore(422));
        }
        let stopped = bob
            .run(&t.b, space, request, &LosesTheJournal(http()))
            .await;
        failpoints::remove("journal.before_append");
        assert!(stopped.is_err(), "{stopped:?}");
        assert_eq!(fake.counts().requests, 1);
        claims_expire(&t, 2).await;
        let carol = EffectRunner::new(t.carol.endpoint.clone());
        carol
            .claim(&t.c, space, request, Generation(2))
            .await
            .unwrap();
        assert!(matches!(
            carol.run(&t.c, space, request, &http()).await.unwrap(),
            EffectOutcome::OutcomeUnknown { .. }
        ));
        if marked {
            t.broker.mark_evidence_gap(request);
        }
        t.a.synchronize_evidence(space).await.unwrap();
        t.b.synchronize_evidence(space).await.unwrap();
        let held = async |member: &Member| {
            let inbox = member.endpoint.unknown_effects(None).await.unwrap();
            let shown: Vec<_> = inbox
                .effects
                .iter()
                .map(|e| (e.request, e.executor, e.held_answer, e.evidence_gap))
                .collect();
            shown
        };
        let device = Some(t.bob.device);
        assert_eq!(
            held(&t.bob).await,
            [(request, device, Some(answer), marked)]
        );
        assert_eq!(held(&t.alice).await, [(request, device, None, marked)]);
        // Bob's device also told the space, too late for the journal. Alice reads by whom.
        eventually(&t.alice.endpoint, || async {
            let inbox = t.alice.endpoint.unknown_effects(None).await.unwrap();
            inbox.effects[0].late_answer.is_some()
        })
        .await;
        let inbox = t.alice.endpoint.unknown_effects(None).await.unwrap();
        let late = inbox.effects[0].late_answer.clone().unwrap();
        assert_eq!(late.device, t.bob.device);
        assert_eq!(late.status == Some(422), answer == HeldAnswer::Refused);
        let own = t.bob.endpoint.unknown_effects(None).await.unwrap();
        assert_eq!(own.effects[0].late_answer, None);
        if answer == HeldAnswer::Done && !marked {
            reconcile(&t.alice, &t.a, space, request, Resolution::ConfirmedDone)
                .await
                .unwrap();
            t.b.synchronize_evidence(space).await.unwrap();
            t.c.synchronize_evidence(space).await.unwrap();
            assert_eq!(held(&t.bob).await, []);
            // Carol has only the decision, and says so.
            let outcome = carol.run(&t.c, space, request, &http()).await.unwrap();
            let EffectOutcome::DoneWithoutAnswer { result } = outcome else {
                panic!("{outcome:?}")
            };
            let told = delivered(&t.alice, space, request, result).await;
            assert!(told.output_unavailable);
        }
        assert_eq!(fake.counts().requests, 1);
        t.a.close().await;
        t.b.close().await;
        t.c.close().await;
    }
}

/// While it is asked, Alice decides that the attempt it is asked about was not done.
struct DecidedMeanwhile<'a> {
    system: &'a HttpSystem,
    team: &'a Team,
    request: RequestId,
}
impl rtk_sdk::ExternalSystem for DecidedMeanwhile<'_> {
    fn declaration(&self) -> ExternalDeclaration {
        self.system.declaration()
    }
    fn target(&self) -> &str {
        self.system.target()
    }
    async fn call(
        &self,
        permit: &rtk_sdk::EffectPermit,
        op: &str,
        args: &[u8],
    ) -> rtk_sdk::CallResult {
        self.system.call(permit, op, args).await
    }
    async fn lookup(&self, permit: &rtk_sdk::EffectPermit) -> rtk_sdk::LookupAnswer {
        let answer = self.system.lookup(permit).await;
        let t = self.team;
        t.a.synchronize_evidence(t.space).await.unwrap();
        reconcile(
            &t.alice,
            &t.a,
            t.space,
            self.request,
            Resolution::ConfirmedNotDone,
        )
        .await
        .unwrap();
        answer
    }
}

/// §10.2. The decision changes the outside key. A second attempt that was being prepared under the
/// old one is not sent: whoever came next would look under the new key, find nothing and send again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_decision_about_the_first_attempt_stops_a_second_under_the_old_key() {
    let _serial = FAILPOINTS.lock().await;
    let t = team(3341, PrincipalKind::Agent).await;
    t.broker.serve_evidence();
    let ca = TestCa::new();
    let fake = ExternalFake::start(
        &ca,
        ExternalMode::Conforming {
            retention: Duration::from_secs(30 * 24 * 3600),
        },
    )
    .await;
    let network = loopback_network(&ca, t.pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let system = HttpSystem::new(network, Limits::default(), e2_target(&fake));
    let space = t.space;
    let request = effect_request(&t.alice, &[&t.bob, &t.carol], &t.a, space, CHARGE_E2, 7).await;
    let bob = EffectRunner::new(t.bob.endpoint.clone());
    bob.claim(&t.b, space, request, Generation(1))
        .await
        .unwrap();
    fake.queue(Disposition::FailBefore(503));
    stopped_at("executor.pb3", &bob, &t.b, (space, request), &system).await;
    claims_expire(&t, 2).await;
    let carol = EffectRunner::new(t.carol.endpoint.clone());
    carol
        .claim(&t.c, space, request, Generation(2))
        .await
        .unwrap();
    let crossed = carol
        .run(
            &t.c,
            space,
            request,
            &DecidedMeanwhile {
                system: &system,
                team: &t,
                request,
            },
        )
        .await;
    assert_eq!(
        fake.counts().requests,
        1,
        "nothing leaves under the old key: {crossed:?}"
    );
    assert_eq!(crossed.unwrap_err().outcome(), Outcome::PolicyInputStale);
    let outcome = carol.run(&t.c, space, request, &system).await.unwrap();
    assert!(matches!(outcome, EffectOutcome::Done { .. }), "{outcome:?}");
    let sent: Vec<_> = fake
        .requests()
        .into_iter()
        .filter_map(|r| match r {
            rtk_testkit::ExternalRequest::Send(key) => key,
            rtk_testkit::ExternalRequest::Lookup(_) => None,
        })
        .collect();
    assert_eq!(sent.len(), 2);
    assert_ne!(sent[0], sent[1], "the decision opened a new round");
    assert_eq!(fake.counts().performed, 1);
    t.a.close().await;
    t.b.close().await;
    t.c.close().await;
}

/// It answers every call with a status its operation does not declare as completion, and later
/// cannot say what became of it.
struct Undeclared {
    status: u16,
    lookup: Option<String>,
}
impl rtk_sdk::ExternalSystem for Undeclared {
    fn declaration(&self) -> ExternalDeclaration {
        let keyed = self.lookup.is_some();
        ExternalDeclaration {
            durable_external_keys: keyed,
            external_lookup: keyed,
            external_retention: if keyed {
                DurationMs::from_days(30)
            } else {
                DurationMs::ZERO
            },
            duplicate_tolerant: false,
        }
    }
    fn target(&self) -> &str {
        "https://sink.invalid/"
    }
    fn extension_lookup(&self) -> Option<&str> {
        self.lookup.as_deref()
    }
    async fn call(&self, _: &rtk_sdk::EffectPermit, _: &str, _: &[u8]) -> rtk_sdk::CallResult {
        rtk_sdk::CallResult::Ambiguous(rtk_sdk::ExternalResponse {
            status: Some(self.status),
            body: b"come back later".to_vec(),
        })
    }
    async fn lookup(&self, _: &rtk_sdk::EffectPermit) -> rtk_sdk::LookupAnswer {
        rtk_sdk::LookupAnswer::Unknown
    }
}

/// §10.2, §17.3. A person confirms that it was done. What the uncertain call was answered is still
/// not what the effect returned, whether the runner closes the request or the pass that closes the
/// open calls of extensions.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_uncertain_answer_does_not_become_the_result() {
    let _serial = FAILPOINTS.lock().await;
    let t = team(3401, PrincipalKind::Agent).await;
    t.broker.serve_evidence();
    let space = t.space;
    let prefix = "https://outcomes.invalid/";
    let alice = EffectRunner::new(t.alice.endpoint.clone());
    for (tag, status, op) in [
        (1, 503, NOTIFY_E3),
        (2, 202, NOTIFY_E3),
        (3, 503, CHARGE_E2),
        (4, 202, CHARGE_E2),
    ] {
        let extension = op == CHARGE_E2;
        let system = Undeclared {
            status,
            lookup: extension.then(|| prefix.to_owned()),
        };
        let request = effect_request(&t.alice, &[&t.bob], &t.a, space, op, tag).await;
        alice
            .claim(&t.a, space, request, Generation(1))
            .await
            .unwrap();
        let uncertain = alice.run(&t.a, space, request, &system).await.unwrap();
        assert!(
            matches!(uncertain, EffectOutcome::OutcomeUnknown { .. }),
            "{uncertain:?}"
        );
        reconcile(&t.alice, &t.a, space, request, Resolution::ConfirmedDone)
            .await
            .unwrap();
        assert_eq!(alice.done_response(space, request).await.unwrap(), None);
        t.a.synchronize_evidence(space).await.unwrap();
        if extension {
            let permit = alice
                .open_question(&t.a, space, request)
                .await
                .unwrap()
                .expect("what it returned is still open");
            assert!(alice.close_without_answer(&t.a, &permit).await.unwrap());
            alice
                .finish_extension_result(&t.a, space, request)
                .await
                .unwrap();
        } else {
            let outcome = alice.run(&t.a, space, request, &system).await.unwrap();
            assert!(
                matches!(outcome, EffectOutcome::DoneWithoutAnswer { .. }),
                "{status}: {outcome:?}"
            );
        }
        eventually(&t.alice.endpoint, || async {
            t.alice
                .endpoint
                .request_result(space, request)
                .await
                .unwrap()
                == Some(ResultStatus::Completed)
        })
        .await;
        assert!(
            t.alice
                .endpoint
                .result_without_answer(space, request)
                .await
                .unwrap()
                .is_some(),
            "{status} {op}: the uncertain answer was given out as the result"
        );
    }
    t.a.close().await;
    t.b.close().await;
    t.c.close().await;
}

/// §10.2. A person closed the first attempt as not done, and its executor's success came into the
/// journal later. The refusal of the second is no failure of the effect.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_success_of_an_earlier_attempt_is_not_reported_as_a_failure() {
    use rtk_crypto::KeyStore;
    let _serial = FAILPOINTS.lock().await;
    let t = team(3411, PrincipalKind::Agent).await;
    t.broker.serve_evidence();
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
    let network = loopback_network(&ca, t.pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let system = HttpSystem::new(network, Limits::default(), e3_target(&fake));
    let space = t.space;
    let request = effect_request(&t.alice, &[&t.bob, &t.carol], &t.a, space, NOTIFY_E3, 7).await;
    let bob = EffectRunner::new(t.bob.endpoint.clone());
    bob.claim(&t.b, space, request, Generation(1))
        .await
        .unwrap();
    stopped_at("executor.pb3", &bob, &t.b, (space, request), &system).await;
    let first = bob
        .journaled_attempt(space, request)
        .await
        .unwrap()
        .unwrap()
        .statement;
    t.a.synchronize_evidence(space).await.unwrap();
    reconcile(&t.alice, &t.a, space, request, Resolution::ConfirmedNotDone)
        .await
        .unwrap();
    t.b.synchronize_evidence(space).await.unwrap();
    fake.queue(Disposition::FailBefore(422));
    stopped_at("executor.pb4", &bob, &t.b, (space, request), &system).await;
    assert_eq!((fake.counts().requests, fake.counts().performed), (2, 1));
    let key = t
        .bob
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let outcome = rtk_proto::OutcomeRecord {
        attempt_id: first.attempt_id,
        effect_id: first.effect_id,
        request_id: request,
        claim_generation: first.claim_generation,
        executor: first.executor,
        time: t.clock.now(),
        status: rtk_proto::OutcomeStatus::Done,
        // Its sealed details have not come here.
        details_seq: Some(rtk_types::Seq(999)),
        disclosure_state: None,
    };
    let outcome = rtk_proto::Signed::sign(outcome, &key).unwrap();
    t.broker
        .journal_evidence(space, rtk_proto::EvidenceEvent::Outcome(outcome))
        .await;
    claims_expire(&t, 2).await;
    let carol = EffectRunner::new(t.carol.endpoint.clone());
    carol
        .claim(&t.c, space, request, Generation(2))
        .await
        .unwrap();
    let outcome = carol.run(&t.c, space, request, &system).await.unwrap();
    let EffectOutcome::FailedDefinite {
        result: Some(result),
        earlier_open: true,
        ..
    } = outcome
    else {
        panic!("{outcome:?}")
    };
    #[cfg(feature = "secret-driver")]
    assert_eq!(
        rtk_sdk::secret_driver::bound::recorded(&carol, space, request)
            .await
            .0,
        Outcome::OutcomeUnknown { reason: None }
    );
    let told = delivered(&t.alice, space, request, result).await;
    assert_eq!(
        told.status,
        ResultStatus::Failed(Outcome::OutcomeUnknown { reason: None })
    );
    assert_eq!(fake.counts().requests, 2);
    t.a.close().await;
    t.b.close().await;
    t.c.close().await;
}

// §7.11 and §10.2. An external secret use is addressed only to its executor.
// An approver learns the operation being authorized from the approval question.
#[cfg(feature = "secret-driver")]
async fn secret_effect<P, J>(pki: Pki, broker: common::TestBroker<P, J>)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    use rtk_sdk::secret_driver::bound;
    let owner = Member::enroll(&pki, 934, PrincipalKind::Human).await;
    let approver = Member::enroll(&pki, 935, PrincipalKind::Human).await;
    introduce(&owner, &approver).await;
    let endpoint = &owner.endpoint;
    let a = BrokerClient::start(endpoint.clone(), broker.connector());
    let b = BrokerClient::start(approver.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let mut template = pki.template(SpaceTemplate::Team);
    template.policy.approvals_on_e3 = true;
    let space = endpoint
        .create_space(template.sign(&pki.release).unwrap(), SpaceKind::Group)
        .await
        .unwrap();
    common::join(&pki, &owner, &a, &approver, space).await;
    let view = endpoint
        .authority_view(space, owner.principal)
        .await
        .unwrap();
    let mut rights = view.rights;
    rights.insert(Right::new("secret:use").unwrap());
    let id = endpoint
        .publish_authority(
            space,
            owner.principal,
            rtk_sdk::AuthorityRules {
                rights: Some(rights),
                ..view.rules
            },
        )
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let request = RequestId::from_bytes([91; 16]);
    let args = rtk_codec::to_vec(&(
        rtk_types::SecretHandleId::from_bytes([90; 16]),
        "bound:github-actions:cancel_run",
        BTreeSet::<String>::new(),
    ))
    .unwrap();
    let deadline = endpoint.now().saturating_add(DurationMs::from_mins(15));
    let original = bound::submit(
        endpoint,
        owner.principal,
        None,
        space,
        endpoint.space_info(space).await.unwrap().main_thread,
        request,
        deadline,
        args.clone(),
        rtk_crypto::sha256(&args),
    )
    .await
    .unwrap();
    a.wait_accepted(original, WAIT).await.unwrap();
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
    let network = loopback_network(&ca, pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let system = HttpSystem::new(network, Limits::default(), e3_target(&fake));
    let runner = EffectRunner::new(endpoint.clone());
    assert!(!bound::approved(endpoint, &a, space, request).await.unwrap());
    assert!(!bound::approved(endpoint, &a, space, request).await.unwrap());
    runner
        .claim(&a, space, request, Generation(1))
        .await
        .unwrap();
    let refused = runner.run(&a, space, request, &system).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyDenied);
    assert_eq!(fake.counts().requests, 0);
    assert!(runner.attempts(space, request).await.unwrap().is_empty());
    // This policy requires a named signature. Only human ceremonies are
    // listed by approval_asks, so read the actual private question.
    let status = endpoint
        .approval_status(rtk_api::dto::RequestRef { space, request })
        .await
        .unwrap();
    assert!(!status.ceremony_required);
    assert_eq!(status.questions.len(), 1);
    assert_eq!(status.approvers, [approver.principal]);
    let message = status.questions[0];
    let signer = &approver.endpoint;
    eventually(signer, || async {
        signer.space_info(space).await.unwrap().cursor >= message.seq
    })
    .await;
    let rtk_proto::Payload::ApprovalRequest(question) = signer.body(message).await.unwrap().payload
    else {
        panic!("expected the private approval question");
    };
    assert_eq!(question.request_id, request);
    assert_eq!(question.args, args);
    let signed = signer
        .decide_approval(rtk_api::dto::ApprovalDecisionRequest {
            message,
            decision: rtk_api::dto::ApprovalDecisionView::Approve,
        })
        .await
        .unwrap();
    b.wait_accepted(signed, WAIT).await.unwrap();
    eventually(endpoint, || async {
        bound::approved(endpoint, &a, space, request).await.unwrap()
    })
    .await;
    fake.queue(Disposition::FailAfter(503));
    for _ in 0..2 {
        assert!(matches!(
            runner.run(&a, space, request, &system).await.unwrap(),
            EffectOutcome::OutcomeUnknown { .. }
        ));
        assert_eq!(fake.counts().requests, 1);
    }
    let attempt = runner
        .unreconciled_attempt(space, request)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(attempt.statement.effect_class, rtk_types::EffectClass::E3);
    reconcile(&owner, &a, space, request, Resolution::ConfirmedDone)
        .await
        .unwrap();
    assert_eq!(
        runner.standing(space, request).await.unwrap(),
        rtk_sdk::EffectStanding::Done
    );
    assert!(
        runner
            .unreconciled_attempt(space, request)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(fake.counts().requests, 1);
    assert_eq!(
        bound::recorded(&runner, space, request).await.1,
        "the use was performed, and its output can no longer be released"
    );
    let recovered = runner.run(&a, space, request, &system).await.unwrap();
    assert!(matches!(
        bound::projection(recovered),
        Err(Outcome::OutcomeUnknown { .. })
    ));
    assert_eq!(fake.counts().requests, 1);
    a.close().await;
    b.close().await;
}

/// §10.3: a run's uses are steps of its one request. After a crash each is known, unknown or
/// decided by itself, and none is made again.
#[cfg(feature = "secret-driver")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_step_of_a_request_is_settled_by_itself_after_a_crash() {
    use rtk_sdk::{CallResult, secret_driver::bound};
    let _serial = FAILPOINTS.lock().await;
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let mut owner = Member::enroll(&pki, 936, PrincipalKind::Human).await;
    let a = BrokerClient::start(owner.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    let space = owner
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let request = RequestId::from_bytes([92; 16]);
    let args = rtk_codec::to_vec(&"a run").unwrap();
    let asked = bound::submit(
        &owner.endpoint,
        owner.principal,
        None,
        space,
        owner.endpoint.space_info(space).await.unwrap().main_thread,
        request,
        owner
            .endpoint
            .now()
            .saturating_add(DurationMs::from_mins(15)),
        args.clone(),
        rtk_crypto::sha256(&args),
    )
    .await
    .unwrap();
    a.wait_accepted(asked, WAIT).await.unwrap();
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
    let network = loopback_network(&ca, pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let system = HttpSystem::new(network, Limits::default(), e3_target(&fake));
    let runner = EffectRunner::new(owner.endpoint.clone());
    runner
        .claim(&a, space, request, Generation(1))
        .await
        .unwrap();
    let steps = runner.steps(space, request).await.unwrap();

    let first = steps.step(&a, b"first", &system).await;
    assert!(matches!(first.result, Ok(CallResult::Done(_))));
    steps.settle(&a, first.unsettled.unwrap()).await.unwrap();
    fake.queue(Disposition::FailAfter(503));
    let second = steps.step(&a, b"second", &system).await;
    assert!(matches!(second.result, Ok(CallResult::Ambiguous(_))));
    steps.settle(&a, second.unsettled.unwrap()).await.unwrap();
    // The third is in the journal, and the process ends before its call.
    failpoints::set("executor.pb2", Action::Error);
    let third = steps.step(&a, b"third", &system).await;
    failpoints::remove("executor.pb2");
    assert!(third.result.is_err());
    drop(third);
    assert_eq!(fake.counts().requests, 2);
    a.close().await;
    owner.reopen(&pki).await;
    broker.replay_evidence(&owner.endpoint, space).await;
    owner.endpoint.complete_resync().await.unwrap();
    let a = BrokerClient::start(owner.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();

    let runner = EffectRunner::new(owner.endpoint.clone());
    let effects: BTreeSet<_> = runner
        .attempt_records(space, request)
        .await
        .unwrap()
        .iter()
        .map(|record| record.statement.effect_id)
        .collect();
    assert_eq!(effects.len(), 3, "each step is an effect of its own");
    let open = async || {
        let inbox = owner.endpoint.unknown_effects(Some(space)).await.unwrap();
        assert!(inbox.effects.iter().all(|effect| effect.request == request));
        inbox
            .effects
            .iter()
            .map(|effect| effect.attempt.unwrap())
            .collect::<Vec<_>>()
    };
    let unknown = open().await;
    assert_eq!(unknown.len(), 2, "the first one is known");
    let permit = runner
        .open_step(space, request, unknown[1])
        .await
        .unwrap()
        .expect("nobody knows how it ended");
    let shown = || rtk_sdk::Shown {
        resolution: Resolution::ConfirmedNotDone,
        response: None,
        note: String::new(),
    };
    assert!(runner.settle_step(&a, &permit, shown()).await.unwrap());
    assert!(!runner.settle_step(&a, &permit, shown()).await.unwrap());
    assert_eq!(open().await, unknown[..1], "the other stays open");
    reconcile(&owner, &a, space, request, Resolution::ConfirmedDone)
        .await
        .unwrap();
    assert!(open().await.is_empty());
    assert_eq!(fake.counts().requests, 2);
    a.close().await;
}

#[cfg(feature = "secret-driver")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secret_effect_approval_and_settlement_sqlite() {
    let _serial = FAILPOINTS.lock().await;
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    Box::pin(secret_effect(pki, broker)).await;
}

#[cfg(feature = "secret-driver")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secret_effect_approval_and_settlement_postgres() {
    let _serial = FAILPOINTS.lock().await;
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    Box::pin(secret_effect(pki, broker)).await;
}

#[derive(Clone, Copy)]
enum OriginalCharge {
    Found,
    Missing,
    Unknown,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_former_decision_about_the_open_attempt_cannot_duplicate_a_charge() {
    recover_charge(OriginalCharge::Found).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_former_decision_about_the_open_attempt_changes_only_the_next_send() {
    recover_charge(OriginalCharge::Missing).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_former_decision_about_the_open_attempt_leaves_an_unanswered_lookup_open() {
    recover_charge(OriginalCharge::Unknown).await;
}

/// §10.2. The executor stopped before recording the outcome. The signer of a journaled
/// "not done" has no authority now, so the service must be asked about the original key.
async fn recover_charge(original: OriginalCharge) {
    use rtk_testkit::ExternalRequest::{Lookup, Send};
    let _serial = FAILPOINTS.lock().await;
    let t = team(3191, PrincipalKind::Agent).await;
    t.broker.serve_evidence();
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, KEEPS_KEYS).await;
    let network = loopback_network(&ca, t.pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let system = HttpSystem::new(network, Limits::default(), e2_target(&fake));
    let space = t.space;
    let request = effect_request(&t.alice, &[&t.bob], &t.a, space, CHARGE_E2, 7).await;
    let bob = EffectRunner::new(t.bob.endpoint.clone());
    bob.claim(&t.b, space, request, Generation(1))
        .await
        .unwrap();
    if matches!(original, OriginalCharge::Missing) {
        fake.queue(Disposition::FailBefore(503));
    }
    stopped_at("executor.pb3", &bob, &t.b, (space, request), &system).await;
    fake.set_lookup_outage(matches!(original, OriginalCharge::Unknown));
    let first = bob
        .journaled_attempt(space, request)
        .await
        .unwrap()
        .unwrap()
        .statement;
    journal_absence(&t.carol, &t.broker, space, &first, 1, t.pki.now()).await;
    t.b.synchronize_evidence(space).await.unwrap();
    let outcome = bob.run(&t.b, space, request, &system).await;
    let calls = fake.requests();
    assert_eq!(fake.counts().performed, 1, "{outcome:?} {calls:?}");
    let [Send(Some(sent)), Lookup(asked), rest @ ..] = calls.as_slice() else {
        panic!("{outcome:?} {calls:?}");
    };
    assert_eq!(sent, asked, "{calls:?}");
    match original {
        OriginalCharge::Found => assert!(rest.is_empty()),
        OriginalCharge::Missing => {
            assert!(
                matches!(rest, [Send(Some(next))] if next != sent),
                "{calls:?}"
            );
        }
        OriginalCharge::Unknown => {
            assert!(rest.is_empty());
            assert!(
                matches!(outcome, Ok(EffectOutcome::OutcomeUnknown { .. })),
                "{outcome:?}"
            );
            let inbox = t.bob.endpoint.unknown_effects(Some(space)).await.unwrap();
            assert!(
                inbox.effects.iter().any(|e| e.request == request),
                "{inbox:?}"
            );
        }
    }
    if !matches!(original, OriginalCharge::Unknown) {
        assert!(
            matches!(outcome, Ok(EffectOutcome::Done { .. })),
            "{outcome:?}"
        );
    }
    t.a.close().await;
    t.b.close().await;
    t.c.close().await;
}

/// §10.4. Neither first holder attempted its request. Replaying the space for another
/// takeover must not turn that complete evidence into a gap.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_takeovers_in_one_space_see_the_complete_journal() {
    let _serial = FAILPOINTS.lock().await;
    let t = team(4186, PrincipalKind::Agent).await;
    t.broker.serve_evidence();
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
    let network = loopback_network(&ca, t.pki.clock.clone(), &[port_of(&fake.effect_url())]);
    let system = HttpSystem::new(network, Limits::default(), e3_target(&fake));
    let bob = EffectRunner::new(t.bob.endpoint.clone());
    let carol = EffectRunner::new(t.carol.endpoint.clone());
    let space = t.space;
    let holders = [&t.bob, &t.carol];
    let first = effect_request(&t.alice, &holders, &t.a, space, NOTIFY_E3, 11).await;
    let second = effect_request(&t.alice, &holders, &t.a, space, NOTIFY_E3, 12).await;
    for request in [first, second] {
        bob.claim(&t.b, space, request, Generation(1))
            .await
            .unwrap();
    }
    claims_expire(&t, 2).await;
    for request in [first, second] {
        carol
            .claim(&t.c, space, request, Generation(2))
            .await
            .unwrap();
    }
    let (one, two) = tokio::join!(
        carol.run(&t.c, space, first, &system),
        carol.run(&t.c, space, second, &system)
    );
    for outcome in [one, two] {
        assert!(
            matches!(outcome, Ok(EffectOutcome::Done { .. })),
            "{outcome:?}"
        );
    }
    assert_eq!(fake.counts().performed, 2);
    t.a.close().await;
    t.b.close().await;
    t.c.close().await;
}
