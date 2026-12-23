//! The broker client (§4.9, §5, §19): proof-of-possession sessions over WSS with real TLS 1.3 on
//! loopback (the session proof binds the TLS exporter), a woken message dispatched to an
//! SDK-embedded agent, cursor resume with scoped send idempotency after a cut, and
//! `broker-record-regressed` against a broker whose record is behind the endpoint's own.

mod common;

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{Member, WAIT, direct_space, eventually, introduce, loopback_network};
use rtk_net::{Destination, Limits};
use rtk_policy::SpaceTemplate;
use rtk_proto::{DispatchPayload, Payload, PrincipalKind, TextPayload};
use rtk_sdk::{
    BrokerClient, ClientStatus, Compose, Connector, EffectRunner, OutboxStatus, SdkError,
    SpaceKind, WssConnector,
};
use rtk_testkit::TestCa;
use rtk_types::{DurationMs, HasOutcome, Outcome, RequestId, WakeLevel};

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

    // No authority action is resent blindly: nothing goes out in that space, and no E2/E3 work
    // starts.
    let queued = alice
        .endpoint
        .send_text(space, thread, "held".into())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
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
    let held = alice.endpoint.space_info(space).await.unwrap().cursor;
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
    eventually(&alice.endpoint, || async {
        alice.endpoint.broker_regressed()
    })
    .await;
    a.close().await;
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
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 7585, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 7586, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let source = direct_space(&pki, &alice, &a, &bob).await;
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
    let withdrawn = bob
        .endpoint
        .publish_derivative_consent(source, rtk_proto::DerivativeValue::Deny)
        .await
        .unwrap();
    b.wait_accepted(withdrawn, WAIT).await.unwrap();

    // Alice copies the message while away, and can't read its space when back.
    let destination = alice
        .endpoint
        .fork_space(
            vec![message],
            pki.template(SpaceTemplate::Team),
            rtk_sdk::space_management::CreationOptions {
                name: "copy".into(),
                policy: None,
                confidentiality: rtk_types::Confidentiality::Sealed,
                discoverability: rtk_types::Discoverability::Private,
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
    let a = BrokerClient::start_bootstrap(alice.endpoint.clone(), broker.connector());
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
    a.wait_accepted(sent[0], WAIT).await.unwrap();
    assert!(!copied().await, "Bob no longer allows the copy");
    a.close().await;
    b.close().await;
}
