//! The broker client (§4.9, §5, §19): proof-of-possession sessions over WSS with real TLS 1.3 on
//! loopback (the session proof binds the TLS exporter), a woken message dispatched to an
//! SDK-embedded agent, cursor resume with scoped send idempotency after a cut, and
//! `broker-record-regressed` against a broker whose record is behind the endpoint's own.

mod common;

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{Member, WAIT, direct_space, eventually, introduce, loopback_network};
use rtk_broker::wire::Notice;
use rtk_net::{Destination, Limits};
use rtk_policy::SpaceTemplate;
use rtk_proto::{DispatchPayload, Payload, PrincipalKind, TextPayload};
use rtk_sdk::{
    BrokerClient, ClientStatus, Compose, Connector, EffectRunner, OutboxStatus, SdkError,
    SpaceKind, SpaceState, WssConnector,
};
use rtk_testkit::TestCa;
use rtk_types::{DurationMs, HasOutcome, Outcome, RequestId, Seq, SpaceId, WakeLevel};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_different_broker_is_identified_at_the_challenge() {
    let pki = common::system_pki();
    let other = pki.separate_org(72);
    let broker = other.sqlite_broker();
    let alice = Member::enroll(&pki, 101, PrincipalKind::Human).await;
    let _ = rtk_testkit::logged();
    let client = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let mut status = client.status();
    tokio::time::timeout(WAIT, async {
        loop {
            match &*status.borrow_and_update() {
                ClientStatus::Disconnected(Some(Outcome::SignatureInvalid)) => break,
                ClientStatus::Connected { .. } => panic!("connected to a different broker"),
                _ => {}
            }
            status.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    client.close().await;
    assert!(rtk_testkit::logged().iter().any(|row| {
        row["step"] == "challenge"
            && row["event"] == "refused"
            && row["outcome"] == "signature-invalid"
            && row["fields"]["same_broker"] == false
    }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sessions_over_wss_on_loopback_carry_a_woken_message_to_an_embedded_agent() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let ca = TestCa::new();
    let port = broker.listen_wss(&ca).await;
    let network = loopback_network(&ca, pki.clock.clone(), &[port]);
    let destination = Destination::parse(&format!("wss://127.0.0.1:{port}/")).unwrap();
    let connector = || WssConnector::new(network.clone(), destination.clone(), Limits::default());

    let alice = Member::enroll(&pki, 101, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 102, PrincipalKind::Agent).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), connector());
    let b = BrokerClient::start(bob.endpoint.clone(), connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    // An agent is admitted into its human's team space (F3: admission from an own-org invite
    // holder into a sealed space).
    let space = alice
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            rtk_sdk::SpaceKind::Group,
        )
        .await
        .unwrap();
    common::join(&pki, &alice, &a, &bob, space).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;

    let receipts = broker.receipts();
    let mut compose = Compose::new(
        space,
        thread,
        Payload::Text(TextPayload {
            text: "wake up".into(),
            supersedes: None,
        }),
    );
    compose.wake = WakeLevel::Normal;
    compose.wake_targets = BTreeSet::from([bob.principal]);
    let id = alice.endpoint.send(compose).await.unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();

    // The embedded agent's loop: wait for a change, take the next woken message.
    let mut changes = bob.endpoint.changes();
    let dispatched = tokio::time::timeout(WAIT, async {
        loop {
            if let Some(dispatched) = bob.endpoint.next_dispatch().await.unwrap() {
                return dispatched;
            }
            let _ = tokio::time::timeout(Duration::from_millis(50), changes.changed()).await;
        }
    })
    .await
    .unwrap();
    // This two-endpoint test proves the Tier-A wake and receipt protocol. PRD §15.3 W1
    // is p99 across 300 active / 5,000 dormant agents and 200 spaces on named reference
    // hardware, with the build/configuration published. It is not a per-message debug
    // deadline. OS scheduling and native crypto are outside the deterministic domain
    // (§15.4); a busy test host cannot certify W1. WAIT is only this test's hang watchdog.
    assert_eq!(dispatched.level, WakeLevel::Normal);
    assert_eq!(dispatched.sender, alice.principal);
    match dispatched.message_value.payload() {
        DispatchPayload::Content(Payload::Text(text)) => assert_eq!(text.text, "wake up"),
        other => panic!("unexpected payload {other:?}"),
    }
    bob.endpoint.injected(dispatched.message).await.unwrap();
    // delivered-to-endpoint and validated, then the injected-into-context claim reach the
    // broker.
    let deadline = Instant::now() + WAIT;
    while broker.receipts() < receipts + 3 {
        assert!(Instant::now() < deadline, "receipts reach the broker");
        b.flush();
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_send_cut_after_sequencing_is_retried_with_its_key_and_sequenced_once() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 103, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 104, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = direct_space(&pki, &alice, &a, &bob).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let before = broker.log(space).await.len();

    // The broker sequences the send, and its answer is lost with the connection (T-RESUME-1).
    broker.drop_next_acceptance();
    let id = alice
        .endpoint
        .send_text(space, thread, "exactly once".into())
        .await
        .unwrap();
    a.flush();
    let deadline = Instant::now() + WAIT;
    while broker.log(space).await.len() == before {
        assert!(Instant::now() < deadline, "the send is sequenced");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        alice.endpoint.outbox_status(id).await.unwrap(),
        OutboxStatus::Queued,
        "the client never saw the acceptance"
    );
    broker.cut();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    let log = broker.log(space).await;
    assert_eq!(log.len(), before + 1, "one copy, however often it was sent");
    assert_eq!(log.last().unwrap().annotation.statement.seq, seq);
    // Bob resumes from his cursor and receives it once.
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.inbox_entry(message).await.unwrap().is_some()
    })
    .await;
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_endpoint_ahead_of_a_restored_broker_reports_broker_record_regressed() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 105, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 106, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = direct_space(&pki, &alice, &a, &bob).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send_text(space, thread, "seen before the restore".into())
        .await
        .unwrap();
    let held = a.wait_accepted(id, WAIT).await.unwrap();
    a.close().await;
    b.close().await;

    // The broker comes back from a backup taken before any of it (same identity, older state).
    let restored = pki.sqlite_broker();
    let a = BrokerClient::start(alice.endpoint.clone(), restored.connector());
    let mut status = a.status();
    tokio::time::timeout(WAIT, async {
        loop {
            if let ClientStatus::BrokerRegressed {
                space: regressed,
                held: at,
                broker,
            } = status.borrow_and_update().clone()
            {
                assert_eq!(regressed, space);
                assert_eq!(at, held);
                assert!(broker < held);
                return;
            }
            status.changed().await.unwrap();
        }
    })
    .await
    .expect("broker-record-regressed");
    assert!(alice.endpoint.broker_regressed());
    // It shows nothing of the space, as if she had never been in it. No member signed that.
    let info = alice.endpoint.space_info(space).await.unwrap();
    assert_eq!(info.state, SpaceState::Active);
    assert_eq!(info.removal, Some(rtk_sdk::Removal::BrokerSays));

    // No authority action is resent blindly: nothing goes out in that space, and no E2/E3 work
    // starts.
    let queued = alice
        .endpoint
        .send_text(space, thread, "held".into())
        .await
        .unwrap();
    let _ = rtk_testkit::logged();
    assert_eq!(
        a.wait_accepted(queued, Duration::from_millis(300))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::DurablyQueued
    );
    assert!(rtk_testkit::logged().iter().any(|row| {
        row["step"] == "outbox"
            && row["fields"]["space"] == serde_json::to_value(space).unwrap()
            && row["fields"]["regressed"] == true
    }));
    assert_eq!(
        alice.endpoint.outbox_status(queued).await.unwrap(),
        OutboxStatus::Queued
    );
    assert!(restored.log(space).await.is_empty());
    let ca = TestCa::new();
    let runner = EffectRunner::new(alice.endpoint.clone());
    let system = rtk_sdk::HttpSystem::new(
        loopback_network(&ca, pki.clock.clone(), &[443]),
        Limits::default(),
        rtk_sdk::EffectTarget {
            effect_url: "https://127.0.0.1:443/effect".into(),
            lookup_url: None,
            declaration: rtk_sdk::ExternalDeclaration {
                durable_external_keys: true,
                external_lookup: true,
                external_retention: DurationMs::from_days(30),
                duplicate_tolerant: false,
            },
        },
    );
    let refused = runner
        .run(&a, space, RequestId::from_bytes([1; 16]), &system)
        .await
        .unwrap_err();
    assert!(matches!(
        refused,
        SdkError::Outcome(Outcome::BrokerRecordRegressed)
    ));
    a.close().await;

    // The hold survives a new session. It ends by itself once the broker has its record again.
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.wait_accepted(queued, WAIT).await.unwrap();
    assert!(!alice.endpoint.broker_regressed());
    let info = alice.endpoint.space_info(space).await.unwrap();
    assert_eq!(info.removal, None);
    let held = info.cursor;
    a.close().await;

    // It ends as well when Alice's human takes the loss as it is, and only for that loss.
    let a = BrokerClient::start(alice.endpoint.clone(), restored.connector());
    eventually(&alice.endpoint, || async {
        alice.endpoint.broker_regressed()
    })
    .await;
    let of = rtk_sdk::Acknowledge::Regression(Some(space));
    let queued = alice
        .endpoint
        .send_text(space, thread, "held again".into())
        .await
        .unwrap();
    // The loss is this space's. Another one sends while nobody has acknowledged it.
    let other = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    a.connected(WAIT).await.unwrap();
    alice.endpoint.publish_space(&a, other).await.unwrap();
    let elsewhere = alice.endpoint.space_info(other).await.unwrap().main_thread;
    let note = alice
        .endpoint
        .send_text(other, elsewhere, "meanwhile".into())
        .await
        .unwrap();
    a.wait_accepted(note, WAIT).await.unwrap();
    assert!(alice.endpoint.broker_regressed());
    let proposal = alice.endpoint.propose_acknowledgment(of).await.unwrap();
    let shown = alice.endpoint.proposal(proposal).await.unwrap().text;
    assert!(
        shown.contains(&format!("up to sequence {}", held.0)),
        "{shown}"
    );
    let confirmation = common::confirmed(&alice, proposal).await;
    let mut shell = confirmation.statement.clone();
    shell.channel = rtk_proto::CeremonyChannel::SharedShell;
    let key = rtk_crypto::KeyStore::signing_key(&*alice.keystore, rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    assert_eq!(
        alice
            .endpoint
            .confirm_recovery(proposal, rtk_proto::Signed::sign(shell, &key).unwrap())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::SeparationRequired
    );
    assert!(alice.endpoint.broker_regressed());
    alice
        .endpoint
        .confirm_recovery(proposal, confirmation)
        .await
        .unwrap();
    assert!(!alice.endpoint.broker_regressed());
    // This space does not go on even so: a message sent into it would get a position Alice holds
    // another message at, which would contradict the space for good.
    a.reconnect();
    let note = alice
        .endpoint
        .send_text(other, elsewhere, "goes on".into())
        .await
        .unwrap();
    a.wait_accepted(note, WAIT).await.unwrap();
    assert!(!alice.endpoint.broker_regressed(), "the same loss is known");
    assert_eq!(
        alice.endpoint.outbox_status(queued).await.unwrap(),
        OutboxStatus::Queued
    );
    assert!(restored.log(space).await.is_empty());
    assert_eq!(
        alice.endpoint.space_info(space).await.unwrap().state,
        rtk_sdk::SpaceState::Active
    );
    let trouble = alice.endpoint.trouble(space).await.unwrap();
    assert!(trouble.regressions[0].1.is_some());
    a.close().await;

    // The broker gets its record back, and what waited goes out. That settles the loss: the next
    // one is a new one, and has to be acknowledged again.
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.wait_accepted(queued, WAIT).await.unwrap();
    assert!(
        alice
            .endpoint
            .trouble(space)
            .await
            .unwrap()
            .regressions
            .is_empty()
    );
    a.close().await;
    let a = BrokerClient::start(alice.endpoint.clone(), restored.connector());
    // What the other space lost holds work as well, so this one is asked for by itself.
    eventually(&alice.endpoint, || async {
        let trouble = alice.endpoint.trouble(space).await.unwrap();
        trouble.regressions.iter().any(|(_, known)| known.is_none())
    })
    .await;
    assert!(alice.endpoint.broker_regressed());
    a.close().await;

    // Somebody whose only device is the one its agents run on can go on too: in its own shell, and it
    // says so.
    let held = alice.endpoint.posture(alice.device).await.unwrap().unwrap();
    let mut posture = held.statement;
    posture.generation = rtk_types::Generation(posture.generation.0 + 1);
    posture.declaration.controller_separation = rtk_types::ControllerSeparation::Cc3;
    for controller in &mut posture.controllers {
        controller.separation = rtk_types::ControllerSeparation::Cc3;
        controller.on_agent_host = true;
    }
    let posture = rtk_proto::Signed::sign(posture, &pki.root).unwrap();
    alice.endpoint.record_posture(posture).await.unwrap();
    let proposal = alice.endpoint.propose_acknowledgment(of).await.unwrap();
    let mut shell = common::confirmed(&alice, proposal).await.statement;
    shell.channel = rtk_proto::CeremonyChannel::SharedShell;
    let shell = rtk_proto::Signed::sign(shell, &key).unwrap();
    let label = alice.endpoint.confirm_recovery(proposal, shell).await;
    assert_eq!(
        label.unwrap(),
        rtk_sdk::CeremonyLabel::WithoutSeparatedConfirmation
    );
    let trouble = alice.endpoint.trouble(space).await.unwrap();
    assert!(trouble.regressions.iter().all(|(_, known)| known.is_some()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_brokers_uncertain_send_reply_retries_without_resealing_or_duplicating() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 7571, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 7572, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = direct_space(&pki, &alice, &a, &bob).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let before = broker.log(space).await.len();
    broker.unknown_next_acceptance();
    let id = alice
        .endpoint
        .send_text(space, thread, "uncertain commit reply".into())
        .await
        .unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    let log = broker.log(space).await;
    assert_eq!(log.len(), before + 1);
    assert_eq!(log.last().unwrap().annotation.statement.seq, seq);
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.inbox_entry(message).await.unwrap().is_some()
    })
    .await;
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_can_cancel_an_unfinished_dial() {
    struct Dial(Arc<tokio::sync::Notify>);
    impl Connector for Dial {
        type Transport = rtk_proto::MemoryTransport;
        async fn connect(&mut self) -> rtk_sdk::Result<(Self::Transport, Option<[u8; 32]>)> {
            self.0.notify_one();
            std::future::pending().await
        }
    }
    let pki = common::system_pki();
    let member = Member::enroll(&pki, 9184, PrincipalKind::Human).await;
    let started = Arc::new(tokio::sync::Notify::new());
    for consume in [false, true] {
        let client = BrokerClient::start(member.endpoint.clone(), Dial(started.clone()));
        tokio::time::timeout(WAIT, started.notified())
            .await
            .unwrap();
        let status = client.status();
        if consume {
            // Fill the bounded command queue before closing the owned handle.
            for _ in 0..1024 {
                client.reconnect();
            }
            tokio::time::timeout(WAIT, client.close()).await.unwrap();
        } else {
            tokio::time::timeout(WAIT, client.stop())
                .await
                .expect("there is no live session to drain")
                .unwrap();
        }
        assert_eq!(*status.borrow(), ClientStatus::Closed);
    }
}

#[tokio::test]
async fn a_second_stop_waits_for_the_driver_to_finish_closing() {
    use rtk_proto::{Frame, FrameTransport, SessionClose, TransportError};
    use tokio::sync::Notify;

    #[derive(Default)]
    struct Closing {
        entered: Notify,
        release: Notify,
    }
    struct Gated<T>(T, Arc<Closing>);
    impl<C: Connector> Connector for Gated<C> {
        type Transport = Gated<C::Transport>;
        async fn connect(&mut self) -> rtk_sdk::Result<(Self::Transport, Option<[u8; 32]>)> {
            let (transport, exporter) = self.0.connect().await?;
            Ok((Gated(transport, self.1.clone()), exporter))
        }
    }
    impl<T: FrameTransport> FrameTransport for Gated<T> {
        fn max_frame_len(&self) -> usize {
            self.0.max_frame_len()
        }
        async fn recv(&mut self) -> Result<Frame, TransportError> {
            self.0.recv().await
        }
        async fn send(&mut self, frame: Frame) -> Result<(), TransportError> {
            if rtk_sdk::SessionBatch::open(&frame)
                .is_ok_and(|batch| batch.statement.frames.iter().any(Frame::is::<SessionClose>))
            {
                self.1.entered.notify_one();
                self.1.release.notified().await;
            }
            self.0.send(frame).await
        }
    }

    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 9186, PrincipalKind::Human).await;
    let gate = Arc::new(Closing::default());
    let client = BrokerClient::start(
        member.endpoint.clone(),
        Gated(broker.connector(), gate.clone()),
    );
    client.connected(WAIT).await.unwrap();
    // Cancel the first waiter after the driver has closed command admission.
    tokio::select! {
        _ = gate.entered.notified() => {}
        _ = client.stop() => panic!("close is still on hold"),
        _ = tokio::time::sleep(WAIT) => panic!("no session close"),
    }
    let second = client.stop();
    tokio::pin!(second);
    assert!(
        futures::poll!(&mut second).is_pending(),
        "stop left the driver running"
    );
    gate.release.notify_one();
    let result = tokio::time::timeout(WAIT, second).await.unwrap();
    assert_eq!(result.unwrap_err().outcome(), Outcome::TargetUnavailable);
    assert!(client.status().has_changed().is_err());
}

/// A reconnect queued before the first dial completes must survive that dial.
/// Hold the second dial to prove shutdown observes it, too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_queued_reconnect_survives_the_dial_and_stop_cancels_the_next_one() {
    struct Gated<C> {
        inner: C,
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }
    impl<C: Connector> Connector for Gated<C> {
        type Transport = C::Transport;
        async fn connect(&mut self) -> rtk_sdk::Result<(Self::Transport, Option<[u8; 32]>)> {
            self.entered.notify_one();
            self.release.notified().await;
            self.inner.connect().await
        }
    }

    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 9185, PrincipalKind::Human).await;
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let client = BrokerClient::start(
        member.endpoint.clone(),
        Gated {
            inner: broker.connector(),
            entered: entered.clone(),
            release: release.clone(),
        },
    );
    tokio::time::timeout(WAIT, entered.notified())
        .await
        .unwrap();
    client.reconnect();
    release.notify_one();
    tokio::time::timeout(WAIT, entered.notified())
        .await
        .expect("queued reconnect");
    tokio::time::timeout(WAIT, client.stop())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(*client.status().borrow(), ClientStatus::Closed);
}

/// A connector that never reaches a broker, and notes when each attempt is made.
struct Unreachable(Arc<Mutex<Vec<Instant>>>);

impl Connector for Unreachable {
    type Transport = rtk_proto::MemoryTransport;

    async fn connect(&mut self) -> rtk_sdk::Result<(rtk_proto::MemoryTransport, Option<[u8; 32]>)> {
        self.0.lock().unwrap().push(Instant::now());
        Err(SdkError::Outcome(Outcome::TargetUnavailable))
    }
}

/// Clients that lose their broker together do not come back together (§10.1: retries are bounded
/// and use exponential backoff with jitter). Each client waits between half of its exponential
/// delay (25 ms, doubling) and all of it before its next attempt; a fixed schedule would have
/// every client reconnect at the same moment, and these seventh attempts, a second and more into
/// the schedule, land over several hundred milliseconds instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clients_that_lose_their_broker_together_do_not_reconnect_in_step() {
    const CLIENTS: usize = 20;
    const ATTEMPTS: usize = 7;
    let pki = common::system_pki();
    let member = Member::enroll(&pki, 7581, PrincipalKind::Human).await;
    let logs: Vec<Arc<Mutex<Vec<Instant>>>> = (0..CLIENTS).map(|_| Arc::default()).collect();
    let clients: Vec<BrokerClient> = logs
        .iter()
        .map(|log| BrokerClient::start(member.endpoint.clone(), Unreachable(log.clone())))
        .collect();
    tokio::time::timeout(Duration::from_secs(60), async {
        while logs.iter().any(|log| log.lock().unwrap().len() < ATTEMPTS) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("every client keeps trying");
    let attempts: Vec<Vec<Instant>> = logs
        .iter()
        .map(|log| log.lock().unwrap()[..ATTEMPTS].to_vec())
        .collect();

    // Never earlier than half the exponential delay, which a client waits at least.
    for client in &attempts {
        for (step, pair) in client.windows(2).enumerate() {
            let delay = Duration::from_millis(25 << step);
            assert!(pair[1] - pair[0] >= delay / 2, "attempt {step} came early");
        }
    }
    let last: Vec<Instant> = attempts.iter().map(|client| client[ATTEMPTS - 1]).collect();
    let spread = *last.iter().max().unwrap() - *last.iter().min().unwrap();
    assert!(
        spread >= Duration::from_millis(100),
        "{CLIENTS} clients made their seventh attempt within {spread:?} of each other"
    );
    for client in clients {
        client.close().await;
    }
}

/// A subscription retry queues another read. It must honor the outstanding
/// cursor delay even when the subscription's own pause is shorter (§15.2).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_faster_resume_does_not_shorten_an_overloaded_cursor_read() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 7611, PrincipalKind::Human).await;
    let space = member
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let mut resumes = broker.overload_resume(DurationMs::from_millis(100));
    let mut reads = broker.overload_read(space, DurationMs::from_millis(3_123));
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    tokio::time::timeout(WAIT, async {
        let (first, read) = reads.recv().await.unwrap();
        let (_, group) = resumes.recv().await.unwrap();
        assert!(group.cursors.iter().any(|cursor| cursor.space == space));
        let (resumed, retry) = resumes.recv().await.unwrap();
        assert_eq!(retry.cursors[0].space, space);
        let (at, again) = reads.recv().await.unwrap();
        assert_eq!(again, read);
        assert!(resumed < at);
        let elapsed = at.duration_since(first);
        assert!(
            elapsed >= Duration::from_millis(3_123),
            "read again after {elapsed:?}"
        );
    })
    .await
    .expect("both requests are retried");
    client.close().await;
}

/// Count requests at the broker before a refusal can trigger individual retries.
/// Reconnecting with one more space must leave the first full group intact in size.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn initial_resume_splits_only_beyond_1024_spaces() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 7613, PrincipalKind::Human).await;
    let mut spaces = BTreeSet::new();
    for sizes in [&[1024][..], &[1024, 1][..]] {
        while spaces.len() < sizes.iter().sum::<usize>() {
            let space = member
                .endpoint
                .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
                .await
                .unwrap();
            assert!(spaces.insert(space));
        }
        let mut attempts = broker.overload_resume(DurationMs::from_millis(60_000));
        let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
        client.connected(WAIT).await.unwrap();
        let mut remaining = spaces.clone();
        for &size in sizes {
            let (_, group) = tokio::time::timeout(WAIT, attempts.recv())
                .await
                .expect("initial resume")
                .unwrap();
            assert_eq!(group.cursors.len(), size);
            for cursor in group.cursors {
                assert!(remaining.remove(&cursor.space));
            }
        }
        assert!(remaining.is_empty());
        client.close().await;
    }
}

/// A refused read can be retried independently, but it cannot carry an
/// early subscription past the delay on the original group (§15.2).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn overloaded_resume_waits_for_the_broker_before_each_individual_retry() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 7611, PrincipalKind::Human).await;
    let mut spaces = BTreeSet::new();
    for _ in 0..2 {
        let space = member
            .endpoint
            .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
            .await
            .unwrap();
        spaces.insert(space);
    }
    broker.refuse_reads(*spaces.first().unwrap(), 1);
    let mut attempts = broker.overload_resume(DurationMs::from_millis(3_123));
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    tokio::time::timeout(WAIT, async {
        let (first, group) = attempts.recv().await.unwrap();
        let named: BTreeSet<_> = group.cursors.iter().map(|cursor| cursor.space).collect();
        assert_eq!(named, spaces);
        for _ in 0..2 {
            let (at, retry) = attempts.recv().await.unwrap();
            let elapsed = at.duration_since(first);
            assert!(
                elapsed >= Duration::from_millis(3_123),
                "retried after {elapsed:?}"
            );
            assert_eq!(retry.cursors.len(), 1);
            assert!(spaces.remove(&retry.cursors[0].space));
        }
    })
    .await
    .expect("each space resumes separately");
    client.close().await;
}

/// A busy space refuses to be streamed and answers the read all the same. The device looks caught up
/// then, so it has to ask for the stream again by itself: what is said later reaches it in the
/// same session, in that space and in the one it named beside it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_space_that_refused_to_be_streamed_is_heard_live_later() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 7611, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 7612, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let mut spaces = Vec::new();
    for _ in 0..2 {
        let template = pki.template(SpaceTemplate::Team);
        let created = alice.endpoint.create_space(template, SpaceKind::Group);
        let space = created.await.unwrap();
        common::join(&pki, &alice, &a, &bob, space).await;
        spaces.push(space);
    }
    b.close().await;
    let say = async |space, text: &str| {
        let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
        let id = alice.endpoint.send_text(space, thread, text.into()).await;
        let id = id.unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        alice.endpoint.sent_ref(id).await.unwrap()
    };
    let hears = async |message| {
        eventually(&bob.endpoint, || async {
            bob.endpoint.body(message).await.is_ok()
        })
        .await;
    };
    let mut missed = Vec::new();
    for space in &spaces {
        missed.push(say(*space, "while Bob was away").await);
    }

    broker.refuse_resumes(spaces[0], 3);
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    let ClientStatus::Connected { session } = b.status().borrow().clone() else {
        panic!("connected");
    };
    // The reads bring what was missed, although nothing is streamed yet.
    for message in missed {
        hears(message).await;
    }
    for space in &spaces {
        hears(say(*space, "live again").await).await;
    }
    assert!(
        matches!(b.status().borrow().clone(), ClientStatus::Connected { session: now } if now == session),
        "one session for all of it"
    );
    a.close().await;
    b.close().await;
}

/// A device keeps a receipt until the broker has taken it. While one space can't be reached, those for the
/// others go out, and a final refusal is the end of a receipt.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_receipt_that_is_refused_for_now_is_sent_again() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    receipt_retries(&pki, &broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn receipt_retries_on_postgres() {
    let pki = common::system_pki();
    if let Some((broker, _cluster)) = common::pg::broker(&pki).await {
        receipt_retries(&pki, &broker).await;
    }
}

async fn receipt_retries<P, J>(pki: &common::Pki, broker: &common::TestBroker<P, J>)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let alice = Member::enroll(pki, 7613, PrincipalKind::Human).await;
    let bob = Member::enroll(pki, 7614, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let mut spaces = Vec::new();
    for _ in 0..5 {
        let template = pki.template(SpaceTemplate::Team);
        let created = alice.endpoint.create_space(template, SpaceKind::Group);
        let space = created.await.unwrap();
        common::join(pki, &alice, &a, &bob, space).await;
        spaces.push(space);
    }
    b.close().await;
    let mut said = Vec::new();
    for space in &spaces {
        let thread = alice.endpoint.space_info(*space).await.unwrap().main_thread;
        let id = alice.endpoint.send_text(*space, thread, "read this".into());
        let id = id.await.unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        said.push(alice.endpoint.sent_ref(id).await.unwrap());
    }
    a.close().await;
    let taken = |at: usize| broker.reported(said[at].space, said[at].seq);

    let mut attempts = broker.overload_report(
        bob.endpoint.device(),
        said[4],
        DurationMs::from_millis(3_123),
    );
    let mut kept = broker.overload_kept(spaces[3], DurationMs::from_millis(6_123));
    broker.refuse_reports(spaces[0], 2, Outcome::Overloaded);
    broker.refuse_reports(spaces[1], u64::MAX, Outcome::TargetUnavailable);
    broker.refuse_reports(spaces[2], 1, Outcome::NotFound);
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    tokio::time::timeout(WAIT, async {
        let (first, ()) = attempts.recv().await.unwrap();
        let (read, taken) = kept.recv().await.unwrap();
        // A subsequent answer on this ordered transport proves the client
        // processed both overloads before we end this session.
        let _: rtk_broker::wire::KeptReports = b
            .request(
                &rtk_broker::wire::ReportsRead {
                    space: spaces[0],
                    taken: 0,
                },
                WAIT,
            )
            .await
            .unwrap();
        let mut status = b.status();
        let previous = status.borrow().clone();
        b.reconnect();
        status
            .wait_for(|current| current.in_session() && *current != previous)
            .await
            .unwrap();
        assert!(
            first.elapsed() < Duration::from_millis(3_123),
            "reconnect inside the receipt pause"
        );
        let (retry, ()) = attempts.recv().await.unwrap();
        assert!(retry.duration_since(first) >= Duration::from_millis(3_123));
        let (reread, again) = kept.recv().await.unwrap();
        assert_eq!(again, taken);
        assert!(reread.duration_since(read) >= Duration::from_millis(6_123));
    })
    .await
    .expect("the overloaded report is retried");
    eventually(&bob.endpoint, || async { taken(0) && taken(3) && taken(4) }).await;
    assert!(!taken(1), "it could not be reached");
    // The next session has what the last one could not report.
    b.close().await;
    broker.refuse_reports(spaces[1], 0, Outcome::TargetUnavailable);
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    eventually(&bob.endpoint, || async { taken(1) }).await;
    assert_eq!(broker.reports_to_refuse(spaces[2]), 0);
    assert!(!taken(2), "a final refusal ends it");
    b.close().await;
}

/// While one space can't be read, as when its sequencer is another broker that is away, the session
/// goes on for the others. Only that read is tried again, until it is answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_space_that_cannot_be_read_keeps_nobody_from_the_others() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 7581, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 7582, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let mut spaces = Vec::new();
    for _ in 0..2 {
        let space = alice
            .endpoint
            .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
            .await
            .unwrap();
        common::join(&pki, &alice, &a, &bob, space).await;
        spaces.push(space);
    }
    b.close().await;
    let mut missed = Vec::new();
    for space in &spaces {
        let thread = alice.endpoint.space_info(*space).await.unwrap().main_thread;
        let id = alice
            .endpoint
            .send_text(*space, thread, "while Bob was away".into())
            .await
            .unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        missed.push(alice.endpoint.sent_ref(id).await.unwrap());
    }

    broker.refuse_reads(spaces[0], 5);
    let b = BrokerClient::start_bootstrap(bob.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    let ClientStatus::Connected { session } = b.status().borrow().clone() else {
        panic!("connected");
    };
    b.flush();
    for message in [missed[1], missed[0]] {
        eventually(&bob.endpoint, || async {
            bob.endpoint.body(message).await.is_ok()
        })
        .await;
    }
    assert!(
        matches!(b.status().borrow().clone(), ClientStatus::Connected { session: now } if now == session),
        "one session for all of it"
    );
    // Read again, it is heard live as well, in that same session.
    for space in &spaces {
        let thread = alice.endpoint.space_info(*space).await.unwrap().main_thread;
        let id = alice
            .endpoint
            .send_text(*space, thread, "now that Bob is back".into())
            .await
            .unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        let live = alice.endpoint.sent_ref(id).await.unwrap();
        eventually(&bob.endpoint, || async {
            bob.endpoint.body(live).await.is_ok()
        })
        .await;
    }
    a.close().await;
    b.close().await;
}

/// A space that can't be read holds back only its own messages. They go out once it was read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_space_that_cannot_be_read_holds_only_its_own_messages() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 7583, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 7584, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let mut spaces = Vec::new();
    for _ in 0..2 {
        let space = alice
            .endpoint
            .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
            .await
            .unwrap();
        common::join(&pki, &alice, &a, &bob, space).await;
        spaces.push(space);
    }
    b.close().await;

    broker.refuse_reads(spaces[0], u64::MAX);
    let b = BrokerClient::start_bootstrap(bob.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    let mut sent = Vec::new();
    for space in &spaces {
        let thread = bob.endpoint.space_info(*space).await.unwrap().main_thread;
        let id = bob
            .endpoint
            .send_text(*space, thread, "from Bob".into())
            .await
            .unwrap();
        sent.push(id);
    }
    b.wait_accepted(sent[1], WAIT).await.unwrap();
    assert_eq!(
        bob.endpoint.outbox_status(sent[0]).await.unwrap(),
        OutboxStatus::Queued
    );

    broker.refuse_reads(spaces[0], 0);
    b.wait_accepted(sent[0], WAIT).await.unwrap();
    a.close().await;
    b.close().await;
}

/// A copy waits until the space it comes from was read: its author may have withdrawn the consent
/// to copies there (§8.8). Spaces that have nothing to do with it go on meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_copy_waits_until_its_source_space_was_read() {
    copy_waits(
        SpaceTemplate::Team,
        rtk_types::Confidentiality::Sealed,
        false,
        true,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_transparent_copy_waits_for_its_private_source() {
    copy_waits(
        SpaceTemplate::Forum,
        rtk_types::Confidentiality::Transparent,
        false,
        true,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_copy_waits_for_consent_on_a_separate_live_route() {
    for withdraw in [false, true] {
        copy_waits(
            SpaceTemplate::Team,
            rtk_types::Confidentiality::Sealed,
            true,
            withdraw,
        )
        .await;
    }
}

async fn copy_waits(
    template: SpaceTemplate,
    confidentiality: rtk_types::Confidentiality,
    split: bool,
    withdraw: bool,
) {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 7585, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 7586, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    // Alice may copy out of the space, and Bob allows copies of messages from Bob.
    let source = alice
        .endpoint
        .create_space(pki.template(template), SpaceKind::Group)
        .await
        .unwrap();
    common::join(&pki, &alice, &a, &bob, source).await;
    let mut rights = alice
        .endpoint
        .authority_view(source, alice.principal)
        .await
        .unwrap()
        .rights;
    rights.extend(["project", "declassify"].map(|right| rtk_policy::Right::new(right).unwrap()));
    let rules = rtk_sdk::AuthorityRules {
        rights: Some(rights),
        host_exports: confidentiality == rtk_types::Confidentiality::Transparent,
        ..Default::default()
    };
    let granted = alice
        .endpoint
        .publish_authority(source, alice.principal, rules)
        .await
        .unwrap();
    a.wait_accepted(granted, WAIT).await.unwrap();
    let allowed = bob
        .endpoint
        .publish_derivative_consent(source, rtk_proto::DerivativeValue::Allow)
        .await
        .unwrap();
    b.wait_accepted(allowed, WAIT).await.unwrap();
    let solo = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let thread = bob.endpoint.space_info(source).await.unwrap().main_thread;
    let mut compose = Compose::new(
        source,
        thread,
        Payload::Text(TextPayload {
            text: "copy me if you may".into(),
            supersedes: None,
        }),
    );
    compose.derivative_policy.project = rtk_proto::DerivativeValue::Allow;
    compose.derivative_policy.cross_post = rtk_proto::DerivativeValue::Allow;
    let id = bob.endpoint.send(compose).await.unwrap();
    b.wait_accepted(id, WAIT).await.unwrap();
    let message = bob.endpoint.sent_ref(id).await.unwrap();
    eventually(&alice.endpoint, || async {
        alice.endpoint.body(message).await.is_ok()
    })
    .await;
    a.close().await;
    if withdraw {
        let withdrawn = bob
            .endpoint
            .publish_derivative_consent(source, rtk_proto::DerivativeValue::Deny)
            .await
            .unwrap();
        b.wait_accepted(withdrawn, WAIT).await.unwrap();
    }

    // Alice copies the message while away, and can't read its space when back.
    let destination = alice
        .endpoint
        .fork_space(
            vec![message],
            pki.template(template),
            rtk_sdk::space_management::CreationOptions {
                name: "copy".into(),
                policy: None,
                confidentiality,
                discoverability: rtk_types::Discoverability::Private,
                default_burn: None,
                retention: None,
                group: rtk_mls::GroupPolicy::default(),
                witness_k: None,
                kt_max_staleness: None,
                verified_within: None,
            },
            false,
        )
        .await
        .unwrap();
    broker.refuse_reads(source, u64::MAX);
    let destination_route = if split {
        broker.connector().except(source)
    } else {
        broker.connector()
    };
    let a = BrokerClient::start_bootstrap(alice.endpoint.clone(), destination_route);
    a.connected(WAIT).await.unwrap();
    let mut sent = Vec::new();
    for space in [destination, solo] {
        let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
        let id = alice
            .endpoint
            .send_text(space, thread, "after the copy".into())
            .await
            .unwrap();
        sent.push(id);
    }
    a.wait_accepted(sent[1], WAIT).await.unwrap();
    let copied = async || {
        broker
            .log(destination)
            .await
            .iter()
            .any(|deliver| deliver.header.statement.kind == rtk_types::Kind::External)
    };
    // Several passes over the outbox later, the copy and what follows it still wait.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        alice.endpoint.outbox_status(sent[0]).await.unwrap(),
        OutboxStatus::Queued
    );
    assert!(!copied().await);

    broker.refuse_reads(source, 0);
    let source_route = split.then(|| {
        BrokerClient::start(
            alice.endpoint.clone(),
            broker.connector().except(destination),
        )
    });
    a.wait_accepted(sent[0], WAIT).await.unwrap();
    assert_eq!(
        copied().await,
        !withdraw,
        "the source route supplied the current consent"
    );
    if let Some(route) = source_route {
        route.close().await;
    }
    a.close().await;
    b.close().await;
}

/// Alice alone in two spaces of one broker: what happens to the record of the first must not
/// touch the second.
struct TwoSpaces {
    broker: common::SqliteBroker,
    alice: Member,
    client: Option<BrokerClient>,
    /// The space whose record the broker loses or changes, and the other one.
    spaces: [SpaceId; 2],
}

impl TwoSpaces {
    async fn new(seed: u64) -> Self {
        let pki = common::system_pki();
        let broker = pki.sqlite_broker();
        let alice = Member::enroll(&pki, seed, PrincipalKind::Human).await;
        let client = BrokerClient::start(alice.endpoint.clone(), broker.connector());
        client.connected(WAIT).await.unwrap();
        let mut spaces = Vec::new();
        for _ in 0..2 {
            let space = alice
                .endpoint
                .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
                .await
                .unwrap();
            spaces.push(space);
        }
        let spaces = [spaces[0], spaces[1]];
        let w = Self {
            broker,
            alice,
            client: Some(client),
            spaces,
        };
        for space in spaces {
            w.says(space, "the first message").await;
        }
        w
    }
    async fn queues(&self, space: SpaceId, text: &str) -> rtk_sdk::OutboxId {
        let thread = self.info(space).await.main_thread;
        let sent = self.alice.endpoint.send_text(space, thread, text.into());
        sent.await.unwrap()
    }
    async fn says(&self, space: SpaceId, text: &str) -> rtk_types::MessageRef {
        let id = self.queues(space, text).await;
        self.client().wait_accepted(id, WAIT).await.unwrap();
        self.alice.endpoint.sent_ref(id).await.unwrap()
    }
    async fn info(&self, space: SpaceId) -> rtk_sdk::SpaceInfo {
        self.alice.endpoint.space_info(space).await.unwrap()
    }
    /// The broker decides something in the first space, and Alice's device has read it.
    async fn notices(&self, notice: Notice) -> Seq {
        let at = self
            .broker
            .sequence_notice(self.spaces[0], notice, None)
            .await;
        eventually(&self.alice.endpoint, || async {
            self.info(self.spaces[0]).await.cursor >= at
        })
        .await;
        assert_eq!(self.info(self.spaces[0]).await.cursor, at);
        at
    }
    fn client(&self) -> &BrokerClient {
        self.client.as_ref().expect("connected")
    }
    async fn stop(&mut self) {
        self.client.take().expect("connected").close().await;
    }
    fn start(&mut self) {
        let endpoint = self.alice.endpoint.clone();
        self.client = Some(BrokerClient::start(endpoint, self.broker.connector()));
    }
    /// The broker's record of the first space ends before `first`, and Alice's device finds that
    /// out. A message that waits for it, and how long the broker's log is.
    async fn loses_from(&mut self, first: Seq) -> (rtk_sdk::OutboxId, usize) {
        self.stop().await;
        let space = self.spaces[0];
        self.broker.end_record(space, Some(Seq(first.0 - 1)));
        self.start();
        eventually(&self.alice.endpoint, || async {
            self.alice.endpoint.broker_regressed()
        })
        .await;
        let waiting = self.queues(space, "waits for the record").await;
        self.stop().await;
        self.broker.end_record(space, None);
        (waiting, self.broker.log(space).await.len())
    }
    /// The first space stops for what the broker signed twice, and the second goes on in the same
    /// session.
    async fn only_the_first_stops(&self) {
        let space = self.spaces[0];
        eventually(&self.alice.endpoint, || async {
            self.info(space).await.state == SpaceState::Contradicted
        })
        .await;
        assert!(
            matches!(
                self.alice.endpoint.fork_response(space).await,
                Ok(rtk_sdk::ForkResponse::BrokerSuccession { .. })
            ),
            "the broker's own signatures name it"
        );
        self.client().connected(WAIT).await.unwrap();
        self.says(self.spaces[1], "goes on").await;
        assert_eq!(self.info(self.spaces[1]).await.state, SpaceState::Active);
    }
}

fn settled(request: u8) -> Notice {
    Notice::BudgetSettled {
        request: RequestId::from_bytes([request; 16]),
        ledger: "tokens".into(),
        settlement: rtk_broker::budget::Settlement::Usage { actual: 0 },
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_end_cannot_release_an_unanswered_read() {
    let mut w = TwoSpaces::new(7611).await;
    let [space, other] = w.spaces;
    w.stop().await;
    let log = w.broker.log(space).await.len();
    let later = w.broker.sequence_notice(space, settled(16), None).await;
    let waiting = w.queues(space, "only after the last page").await;
    w.broker.refuse_reads(space, u64::MAX);
    // The first page repeats the last held item. A different read
    // ends there while the real second page (the notice) is unavailable.
    w.broker.unrelated_end(space);
    w.start();
    w.says(other, "an independent round trip").await;
    assert_eq!(
        w.alice.endpoint.outbox_status(waiting).await.unwrap(),
        OutboxStatus::Queued
    );
    assert!(!w.alice.endpoint.broker_regressed());
    assert_eq!(w.broker.log(space).await.len(), log);
    w.broker.refuse_reads(space, 0);
    assert!(w.client().wait_accepted(waiting, WAIT).await.unwrap() > later);
    w.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_last_look_applies_the_first_item_of_its_own_page() {
    let mut w = TwoSpaces::new(7612).await;
    let space = w.spaces[0];
    w.stop().await;
    let first = w.broker.sequence_notice(space, settled(17), None).await;
    w.broker.append_after_page(space, settled(18));
    // No live subscription or automatic resume to mask a discarded first response.
    let client = BrokerClient::start_bootstrap(w.alice.endpoint.clone(), w.broker.connector());
    client.connected(WAIT).await.unwrap();
    client.read_through(space, WAIT).await.unwrap();
    assert_eq!(w.info(space).await.cursor, Seq(first.0 + 1));
    client.close().await;
}

/// PRD §4.6, §18.5, §19: the last item a device read was a notice. The broker comes back with
/// another one there, so its record is as long as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_notice_in_the_place_of_the_last_one_stops_only_that_space() {
    let mut w = TwoSpaces::new(7591).await;
    let last = w.notices(settled(1)).await;
    w.stop().await;
    let other = w.broker.notice_at(w.spaces[0], last, settled(2), None);
    w.broker.tell_instead(w.spaces[0], last, Some(other));
    w.start();
    w.only_the_first_stops().await;
    w.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unchanged_tail_does_not_hide_an_earlier_replacement() {
    let mut w = TwoSpaces::new(7595).await;
    let space = w.spaces[0];
    let earlier = w.notices(settled(1)).await;
    w.notices(settled(2)).await;
    w.stop().await;
    let replacement = w.broker.notice_at(space, earlier, settled(3), None);
    w.broker.tell_instead(space, earlier, Some(replacement));
    w.start();
    w.only_the_first_stops().await;
    w.stop().await;
}

/// PRD §7.7, §18.5: the broker comes back with the same item at the same position and another time
/// for it. Members judge by that time, so it is another history, whether or not a loss was found.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_same_item_with_another_time_stops_only_that_space() {
    for (seed, lost) in [(7601, false), (7603, true)] {
        let mut w = TwoSpaces::new(seed).await;
        let space = w.spaces[0];
        let last = w.notices(settled(1)).await;
        if lost {
            w.loses_from(last).await;
        } else {
            w.stop().await;
        }
        let log = w.broker.log(space).await.len();
        let redated = w.broker.notice_at(space, last, settled(1), None);
        w.broker.tell_instead(space, last, Some(redated));
        w.start();
        w.only_the_first_stops().await;
        assert_eq!(w.broker.log(space).await.len(), log, "nothing went out");
        w.stop().await;
    }
}

/// PRD §4.6, §19: all that a broker lost were notices, and others stand in their place now. The
/// record is as long as before and another one, so nothing goes out on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_loss_of_notices_is_not_settled_by_other_notices() {
    let mut w = TwoSpaces::new(7593).await;
    let space = w.spaces[0];
    let lost = [w.notices(settled(1)).await, w.notices(settled(2)).await];
    let (_, log) = w.loses_from(lost[0]).await;
    for (at, seq) in lost.into_iter().enumerate() {
        let other = w.broker.notice_at(space, seq, settled(3 + at as u8), None);
        w.broker.tell_instead(space, seq, Some(other));
    }
    w.start();
    w.only_the_first_stops().await;
    assert_eq!(w.broker.log(space).await.len(), log, "nothing went out");
    w.stop().await;
}

/// What the broker sends, after a loss, for a message that was lost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LostMessage {
    /// Nothing: it burned meanwhile, and the notice of that comes last.
    Burned,
    /// Nothing, and no word about it.
    LeftOut,
    /// Nothing, and the notice that another message burned at its position.
    AnotherBurned,
    /// Nothing, and the notice that it burned, with another time for it than before.
    BurnedRedated,
}

/// PRD §4.6, §8.6, §19: a loss is over when every position is what it was, and not before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_loss_ends_only_when_every_position_is_accounted_for() {
    for (seed, case) in [
        (7595, LostMessage::Burned),
        (7597, LostMessage::LeftOut),
        (7599, LostMessage::AnotherBurned),
        (7605, LostMessage::BurnedRedated),
    ] {
        let mut w = TwoSpaces::new(seed).await;
        let space = w.spaces[0];
        let target = w.says(space, "lost, and gone when it comes back").await;
        let later = w.says(space, "lost, and still there").await;
        // Whoever burns it does so before Alice's device knows of the loss: from then on it burns
        // nothing here itself.
        let request = w.alice.endpoint.request_burn(target).await.unwrap();
        let (waiting, log) = w.loses_from(target.seq).await;
        w.broker.tell_instead(space, target.seq, None);
        let sequenced = w.broker.log(space).await;
        let find = |message| {
            let mut items = sequenced.iter();
            let found = items.find(|item| item.annotation.statement.message_ref() == message);
            found.unwrap().clone()
        };
        let burned = match case {
            LostMessage::Burned => Some((find(target).header, find(target).annotation)),
            LostMessage::LeftOut => None,
            LostMessage::AnotherBurned => Some((
                find(later).header,
                w.broker.annotated(space, target.seq, later.header_digest),
            )),
            LostMessage::BurnedRedated => {
                let mut annotation = find(target).annotation.statement;
                annotation.delivered_at = annotation
                    .delivered_at
                    .saturating_add(DurationMs::from_mins(1));
                Some((find(target).header, w.broker.signs(annotation)))
            }
        };
        if let Some((header, annotation)) = burned {
            let tombstone = w.broker.signs(rtk_proto::Tombstone {
                seq: target.seq,
                signed_header: header,
                burn_authorization: rtk_proto::BurnAuthorization::Explicit(request.clone()),
                time: w.alice.endpoint.now(),
            });
            let notice = Notice::Burn(tombstone.statement.notice().unwrap());
            let proof = Some((tombstone, annotation));
            w.broker.sequence_notice(space, notice, proof).await;
        }
        w.start();
        match case {
            LostMessage::Burned => {
                w.client().wait_accepted(waiting, WAIT).await.unwrap();
                assert!(!w.alice.endpoint.broker_regressed());
                let trouble = w.alice.endpoint.trouble(space).await.unwrap();
                assert!(trouble.regressions.is_empty());
                // The forced update that erases it may be through by now.
                assert_ne!(
                    w.alice.endpoint.erasure(target).await.unwrap(),
                    rtk_sdk::Erasure::Held
                );
            }
            LostMessage::LeftOut => {
                tokio::time::sleep(Duration::from_millis(500)).await;
                assert!(w.alice.endpoint.broker_regressed());
                let trouble = w.alice.endpoint.trouble(space).await.unwrap();
                assert_eq!(trouble.regressions.len(), 1);
                // Nor does what the outbox never sees: its notice would take a position, too.
                let burn = w.client().burn(request.clone()).await;
                assert_eq!(burn.unwrap_err().outcome(), Outcome::BrokerRecordRegressed);
                assert_eq!(w.info(space).await.state, SpaceState::Active);
                assert_eq!(w.broker.log(space).await.len(), log, "nothing went out");
            }
            LostMessage::AnotherBurned | LostMessage::BurnedRedated => {
                w.only_the_first_stops().await;
                assert_eq!(w.broker.log(space).await.len(), log, "nothing went out");
            }
        }
        w.stop().await;
    }
}

/// Thirty-two unanswered lookups must not keep the next space from
/// receiving a stored denial. Only acknowledge the page after applying it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn silent_report_reads_release_the_window_for_another_space() {
    let clock = rtk_env::ManualClock::new(rtk_types::Timestamp::from_millis(1_800_000_000_000));
    let pki = common::Pki::new(Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 9761, PrincipalKind::Human).await;
    let ep = &alice.endpoint;
    let mut silent = Vec::new();
    for _ in 0..32 {
        let space = ep
            .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
            .await
            .unwrap();
        broker.silence_kept(space);
        silent.push(space);
    }
    let a = BrokerClient::start(ep.clone(), broker.connector());
    eventually(ep, || async {
        silent.iter().all(|space| broker.kept_reads(*space) == [0])
    })
    .await;
    let space = ep
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let thread = ep.space_position(space).await.unwrap().main_thread;
    let id = ep
        .send_text(space, thread, "reported".into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = ep.sent_ref(id).await.unwrap();
    assert!(broker.kept_reads(space).is_empty());
    broker.lose_reports(space, 7);
    broker.keep_denial(rtk_proto::Denial {
        sealed_rule: None,
        message,
        outcome: Outcome::PolicyDenied,
    });
    clock.advance(DurationMs::from_secs(31));
    eventually(ep, || async {
        ep.denial(message).await.unwrap() == Some(Outcome::PolicyDenied)
    })
    .await;
    eventually(ep, || async { broker.kept_reads(space) == [0, 8] }).await;
    assert_eq!(broker.readers(space), 1);
    assert_eq!(
        ep.message_trace(message)
            .await
            .unwrap()
            .reports_missing_through,
        Some(7)
    );
    a.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_silent_subscription_and_receipt_recover_on_the_same_session() {
    let now = rtk_env::Clock::now(&rtk_env::SystemClock);
    let clock = rtk_env::ManualClock::new(now.checked_sub(DurationMs::from_secs(90)).unwrap());
    let pki = common::Pki::new(Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 9762, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 9763, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    // Admission needs a live reader for the locator key. Only the next
    // connection should encounter the unanswered subscription.
    let joining = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    joining.connected(WAIT).await.unwrap();
    let space = direct_space(&pki, &alice, &a, &bob).await;
    joining.close().await;
    let thread = alice
        .endpoint
        .space_position(space)
        .await
        .unwrap()
        .main_thread;
    a.read_through(space, WAIT).await.unwrap();
    let resumes = broker.resumes(space);
    broker.omit_resume(space);
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    eventually(&bob.endpoint, || async { broker.resumes(space) > resumes }).await;
    let session = b.status().borrow().clone();
    clock.advance(DurationMs::from_secs(31));
    eventually(&bob.endpoint, || async {
        broker.resumes(space) >= resumes + 2
    })
    .await;
    b.read_through(space, WAIT).await.unwrap();
    let expected = Seq(alice.endpoint.space_position(space).await.unwrap().cursor.0 + 1);
    broker.omit_report(space, expected);
    let id = alice
        .endpoint
        .send_text(space, thread, "acknowledge".into())
        .await
        .unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    assert_eq!(seq, expected);
    eventually(&bob.endpoint, || async { broker.report_omitted(space) }).await;
    assert!(!broker.reported(space, seq));
    clock.advance(DurationMs::from_secs(31));
    eventually(&bob.endpoint, || async { broker.reported(space, seq) }).await;
    assert_eq!(*b.status().borrow(), session);
    a.close().await;
    b.close().await;
}

/// §15.1. Fill only the endpoint's pool after a real broker has answered hello.
/// No proof may escape on the I/O task while the compute queue is full.
#[tokio::test]
async fn a_challenge_cannot_bypass_compute_backpressure() {
    use rtk_proto::{Frame, FrameTransport, MemoryTransport, TransportError};
    use std::num::NonZeroUsize;
    use tokio::sync::oneshot;

    struct Dial<C>(
        C,
        Arc<rtk_crypto::ComputePool>,
        Option<oneshot::Sender<bool>>,
    );
    struct Probe {
        wire: MemoryTransport,
        pool: Arc<rtk_crypto::ComputePool>,
        report: Option<oneshot::Sender<bool>>,
        hold: Option<std::sync::mpsc::SyncSender<()>>,
    }
    impl<C: Connector<Transport = MemoryTransport>> Connector for Dial<C> {
        type Transport = Probe;
        async fn connect(&mut self) -> rtk_sdk::Result<(Probe, Option<[u8; 32]>)> {
            let (wire, exporter) = self.0.connect().await?;
            Ok((
                Probe {
                    wire,
                    pool: self.1.clone(),
                    report: self.2.take(),
                    hold: None,
                },
                exporter,
            ))
        }
    }
    impl Drop for Probe {
        fn drop(&mut self) {
            if let Some(report) = self.report.take() {
                let _ = report.send(self.hold.is_some());
            }
        }
    }
    impl FrameTransport for Probe {
        fn max_frame_len(&self) -> usize {
            self.wire.max_frame_len()
        }
        async fn send(&mut self, frame: Frame) -> Result<(), TransportError> {
            if self.hold.is_some() {
                let _ = self.report.take().unwrap().send(false);
                return Err(TransportError::Closed);
            }
            self.wire.send(frame).await
        }
        async fn recv(&mut self) -> Result<Frame, TransportError> {
            let frame = self.wire.recv().await?;
            if self.report.is_some() {
                let (hold, release) = std::sync::mpsc::sync_channel(1);
                let (started, ready) = oneshot::channel();
                self.hold = Some(hold);
                let _worker = self
                    .pool
                    .submit(move || {
                        let _ = started.send(());
                        let _ = release.recv_timeout(WAIT);
                    })
                    .unwrap();
                ready.await.unwrap();
                while self.pool.submit(|| ()).is_ok() {}
            }
            Ok(frame)
        }
    }
    let mut pki = common::system_pki();
    let broker = pki.sqlite_broker();
    pki.pool = Arc::new(
        rtk_crypto::ComputePool::new(NonZeroUsize::MIN, NonZeroUsize::new(32).unwrap()).unwrap(),
    );
    let member = Member::enroll(&pki, 9185, PrincipalKind::Human).await;
    let (report, observed) = oneshot::channel();
    let dial = Dial(broker.connector(), pki.pool.clone(), Some(report));
    let client = BrokerClient::start(member.endpoint.clone(), dial);
    let withheld = tokio::time::timeout(WAIT, observed).await.unwrap().unwrap();
    client.connected(WAIT).await.unwrap();
    client.close().await;
    assert!(withheld);
}
