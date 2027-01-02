//! PRD §10.1: the real client retains bounded send attempts across reconnects and restart.
mod common;
#[path = "common/retry.rs"]
mod retry;
use common::{Member, Pki, WAIT, eventually};
use rtk_env::ManualClock;
use rtk_proto::{Payload, PrincipalKind, SendAccepted};
use rtk_sdk::{BrokerClient, OutboxStatus, SpaceKind};
use rtk_types::{DurationMs, HasOutcome, Outcome, Timestamp};
use std::sync::Arc;

fn policy(max_attempts: u32, horizon: DurationMs) -> rtk_delivery::RetryPolicy {
    rtk_delivery::RetryPolicy {
        base: DurationMs::from_secs(1),
        cap: DurationMs::from_secs(4),
        horizon,
        max_attempts,
        poison_after: 2,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn overloaded_waits_for_the_server_and_ends_at_the_original_horizon() {
    let clock = ManualClock::new(Timestamp::from_millis(1_800_000_000_000));
    let pki = Pki::new(Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 8968, PrincipalKind::Human).await;
    retry::set_retry_policy(&member, policy(2, DurationMs::from_secs(15)));
    let ep = &member.endpoint;
    let space = ep
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
        )
        .await
        .unwrap();
    let thread = ep.space_info(space).await.unwrap().main_thread;
    let id = ep.send_text(space, thread, "busy".into()).await.unwrap();
    let later = ep.send_text(space, thread, "next".into()).await.unwrap();
    broker.overload_for(2, DurationMs::from_secs(10));
    let client = BrokerClient::start(ep.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    eventually(ep, || async { broker.send_attempts() == 1 }).await;
    // A control request answers behind the refusal, at the same clock time.
    client.read_through(space, WAIT).await.unwrap();
    clock.advance(DurationMs::from_secs(9));
    assert!(ep.outbox_batch(1).await.unwrap().is_empty());
    clock.advance(DurationMs::from_secs(1));
    client.flush();
    eventually(ep, || async { broker.send_attempts() == 2 }).await;
    client.read_through(space, WAIT).await.unwrap();
    clock.advance(DurationMs::from_secs(5));
    client.wait_accepted(later, WAIT).await.unwrap();
    assert_eq!(
        ep.outbox_status(id).await.unwrap(),
        OutboxStatus::Failed(Outcome::Overloaded)
    );
    assert_eq!(broker.send_attempts(), 3);
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_leave_cannot_replace_an_exported_message() {
    let pki = common::system_pki();
    let member = Member::enroll(&pki, 8967, PrincipalKind::Human).await;
    let ep = &member.endpoint;
    let space = ep
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    let thread = ep.space_info(space).await.unwrap().main_thread;
    let id = ep
        .send_text(space, thread, "in transit".into())
        .await
        .unwrap();
    let before = ep.outbox_batch(1).await.unwrap().remove(0);
    assert_eq!(before.0, id);
    ep.request_space_leave(space).await.unwrap();
    let after = ep.outbox_batch(1).await.unwrap().remove(0);
    assert_eq!(after.0, id);
    assert_eq!(after.1.header, before.1.header);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeated_non_delivery_releases_the_next_message_without_a_chain_gap() {
    let clock = ManualClock::new(Timestamp::from_millis(1_800_000_000_000));
    let pki = Pki::new(Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 8970, PrincipalKind::Human).await;
    retry::set_retry_policy(&member, policy(2, DurationMs::from_mins(10)));
    let ep = &member.endpoint;
    let space = ep
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
        )
        .await
        .unwrap();
    let thread = ep.space_info(space).await.unwrap().main_thread;
    let first = ep
        .send_text(space, thread, "unreachable".into())
        .await
        .unwrap();
    let withdrawn = ep
        .send_text(space, thread, "take this back".into())
        .await
        .unwrap();
    assert!(ep.withdraw_text(withdrawn).await.unwrap());
    let second = ep
        .send_text(space, thread, "deliver this".into())
        .await
        .unwrap();
    broker.refuse_sends(2, Outcome::TargetUnavailable);
    let client = BrokerClient::start(ep.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    eventually(ep, || async {
        clock.advance(DurationMs::from_secs(4));
        client.flush();
        ep.sent_ref(second).await.is_ok()
    })
    .await;
    assert_eq!(
        ep.outbox_status(first).await.unwrap(),
        OutboxStatus::Failed(Outcome::TargetUnavailable)
    );
    assert_eq!(broker.send_attempts(), 3);
    let log = broker.log(space).await;
    assert_eq!(log.len(), 1);
    assert_eq!(
        log[0].annotation.statement.message_ref(),
        ep.sent_ref(second).await.unwrap()
    );
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeated_unknown_answers_do_not_renew_the_budget_on_an_old_read() {
    let clock = ManualClock::new(Timestamp::from_millis(1_800_000_000_000));
    let pki = Pki::new(Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 8969, PrincipalKind::Human).await;
    retry::set_retry_policy(&member, policy(2, DurationMs::from_mins(10)));
    let ep = &member.endpoint;
    let space = ep
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
        )
        .await
        .unwrap();
    let thread = ep.space_info(space).await.unwrap().main_thread;
    let id = ep
        .send_text(space, thread, "may be stored".into())
        .await
        .unwrap();
    let behind = ep.send_text(space, thread, "behind".into()).await.unwrap();
    let unknown = Outcome::OutcomeUnknown { reason: None };
    assert_eq!(ep.outbox_batch(1).await.unwrap()[0].0, id);
    assert!(!ep.withdraw_text(id).await.unwrap());
    broker.refuse_sends(2, unknown.clone());
    let client = BrokerClient::start(ep.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    eventually(ep, || async {
        clock.advance(DurationMs::from_secs(4));
        client.flush();
        ep.outbox_status(id).await.unwrap() == OutboxStatus::Failed(unknown.clone())
    })
    .await;
    assert!(!ep.withdraw_text(id).await.unwrap());
    // A new space forces another complete outbox pass on the same connection.
    let other = ep
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
        )
        .await
        .unwrap();
    let other_thread = ep.space_info(other).await.unwrap().main_thread;
    let independent = ep
        .send_text(other, other_thread, "independent".into())
        .await
        .unwrap();
    client.wait_accepted(independent, WAIT).await.unwrap();
    assert_eq!(broker.send_attempts(), 3);
    assert_eq!(
        ep.outbox_status(behind).await.unwrap(),
        OutboxStatus::Queued
    );
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attempt_cap_survives_restart_keeps_unknown_evidence_and_allows_other_spaces() {
    let clock = ManualClock::new(Timestamp::from_millis(1_800_000_000_000));
    let pki = Pki::new(Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    let mut member = Member::enroll(&pki, 8901, PrincipalKind::Human).await;
    retry::set_retry_policy(&member, policy(4, DurationMs::from_mins(1)));
    let source = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
        )
        .await
        .unwrap();
    let other = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
        )
        .await
        .unwrap();
    let thread = member
        .endpoint
        .space_info(source)
        .await
        .unwrap()
        .main_thread;
    let submission = rtk_types::RequestId::from_bytes([89; 16]);
    let id = member
        .endpoint
        .send_idempotent(
            rtk_sdk::Compose::new(
                source,
                thread,
                Payload::Text(rtk_proto::TextPayload {
                    text: "unaccepted message".into(),
                    supersedes: None,
                }),
            ),
            submission,
            [89; 32],
        )
        .await
        .unwrap();
    let original = member
        .endpoint
        .outbox_batch(1)
        .await
        .unwrap()
        .pop()
        .unwrap()
        .1;
    broker.overload_sends(100, true);
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    eventually(&member.endpoint, || async { broker.send_attempts() == 1 }).await;
    client.close().await;
    // The process ended after writing the durable send-admission row and before any reply.
    member.reopen(&pki).await;
    broker.overload_sends(100, true);
    let mut client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    for expected in 2..=4 {
        clock.advance(DurationMs::from_secs(4));
        client.flush();
        eventually(&member.endpoint, || async {
            broker.send_attempts() >= expected
        })
        .await;
        if expected == 4 {
            break;
        }
        client.close().await;
        client = BrokerClient::start(member.endpoint.clone(), broker.connector());
        client.connected(WAIT).await.unwrap();
    }
    clock.advance(DurationMs::from_secs(4));
    client.flush();
    eventually(&member.endpoint, || async {
        matches!(
            member.endpoint.outbox_status(id).await.unwrap(),
            OutboxStatus::Failed(Outcome::OutcomeUnknown { .. })
        )
    })
    .await;
    assert_eq!(
        broker.send_attempts(),
        4,
        "restarting must not reset the four-attempt budget; handling poison is not network poison"
    );
    assert_eq!(broker.accepted(), 0);
    assert_eq!(
        client.wait_accepted(id, WAIT).await.unwrap_err().outcome(),
        Outcome::OutcomeUnknown { reason: None }
    );
    assert_eq!(
        member.endpoint.sent_ref(id).await.unwrap_err().outcome(),
        Outcome::OutcomeUnknown { reason: None }
    );
    broker.overload_sends(0, false);
    let other_thread = member.endpoint.space_info(other).await.unwrap().main_thread;
    let independent = member
        .endpoint
        .send_text(other, other_thread, "independent space".into())
        .await
        .unwrap();
    client.wait_accepted(independent, WAIT).await.unwrap();
    assert_eq!(
        broker.send_attempts(),
        5,
        "the exhausted send is not retried while another space progresses"
    );
    let later = member
        .endpoint
        .send_text(source, thread, "queued behind exhaustion".into())
        .await
        .unwrap();
    member
        .endpoint
        .redrive_submission(source, submission)
        .await
        .unwrap();
    client.flush();
    client.wait_accepted(id, WAIT).await.unwrap();
    client.wait_accepted(later, WAIT).await.unwrap();
    assert_eq!(
        broker.send_attempts(),
        7,
        "redrive releases the original and the later send"
    );
    // A late, authenticated acceptance resolves uncertainty without a new header or send key.
    let frame = broker.sequence_raw(member.device, original.clone()).await;
    let accepted: SendAccepted = frame.open().unwrap();
    member
        .endpoint
        .process_delivery(rtk_proto::Deliver {
            annotation: accepted.annotation,
            header: original.header,
            mls: original.mls,
        })
        .await
        .unwrap();
    assert!(matches!(
        member.endpoint.outbox_status(id).await.unwrap(),
        OutboxStatus::Accepted { .. }
    ));
    let reference = member.endpoint.sent_ref(id).await.unwrap();
    assert!(
        matches!(member.endpoint.body(reference).await.unwrap().payload, Payload::Text(text) if text.text == "unaccepted message")
    );
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn elapsed_retry_horizon_ends_the_tries_until_the_broker_is_known_not_to_have_it() {
    let clock = ManualClock::new(Timestamp::from_millis(1_800_000_000_000));
    let pki = Pki::new(Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    let mut member = Member::enroll(&pki, 8902, PrincipalKind::Human).await;
    retry::set_retry_policy(&member, policy(100, DurationMs::from_secs(1)));
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
        )
        .await
        .unwrap();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    broker.overload_sends(100, true);
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let id = member
        .endpoint
        .send_text(space, thread, "bounded horizon".into())
        .await
        .unwrap();
    eventually(&member.endpoint, || async { broker.send_attempts() == 1 }).await;
    clock.advance(DurationMs::from_secs(2));
    client.flush();
    let unknown = OutboxStatus::Failed(Outcome::OutcomeUnknown { reason: None });
    eventually(&member.endpoint, || async {
        member.endpoint.outbox_status(id).await.unwrap() == unknown
    })
    .await;
    assert_eq!(
        broker.send_attempts(),
        1,
        "the broker may still answer, so nothing is sent beside it"
    );
    client.close().await;
    member.reopen(&pki).await;
    assert_eq!(member.endpoint.outbox_status(id).await.unwrap(), unknown);
    // The next session reads the space and does not find it.
    broker.overload_sends(0, false);
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    eventually(&member.endpoint, || async {
        member.endpoint.sent_ref(id).await.is_ok()
    })
    .await;
    assert_eq!(broker.send_attempts(), 2);
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_overload_refusals_do_not_consume_the_ambiguous_attempt_cap() {
    let clock = ManualClock::new(Timestamp::from_millis(1_800_000_000_000));
    let pki = Pki::new(Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 8903, PrincipalKind::Human).await;
    retry::set_retry_policy(&member, policy(2, DurationMs::from_hours(1)));
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
        )
        .await
        .unwrap();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    broker.overload_sends(4, false);
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let id = member
        .endpoint
        .send_text(space, thread, "definitely refused, then recovered".into())
        .await
        .unwrap();
    tokio::time::timeout(WAIT, async {
        loop {
            if matches!(
                member.endpoint.outbox_status(id).await.unwrap(),
                OutboxStatus::Accepted { .. }
            ) {
                break;
            }
            clock.advance(DurationMs::from_secs(4));
            client.flush();
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(broker.send_attempts(), 5);
    client.close().await;
}

// Stop one authenticated session immediately after transmitting its first
// message. The other session can finish a complete pass before it resumes.
struct Pause<T>(T, Option<Arc<tokio::sync::Notify>>);

impl<C: rtk_sdk::Connector> rtk_sdk::Connector for Pause<C> {
    type Transport = Pause<C::Transport>;
    async fn connect(&mut self) -> rtk_sdk::Result<(Self::Transport, Option<[u8; 32]>)> {
        let (wire, exporter) = self.0.connect().await?;
        Ok((Pause(wire, self.1.take()), exporter))
    }
}
impl<T: rtk_proto::FrameTransport> rtk_proto::FrameTransport for Pause<T> {
    fn max_frame_len(&self) -> usize {
        self.0.max_frame_len()
    }
    async fn recv(&mut self) -> Result<rtk_proto::Frame, rtk_proto::TransportError> {
        self.0.recv().await
    }
    async fn send(&mut self, frame: rtk_proto::Frame) -> Result<(), rtk_proto::TransportError> {
        let message = rtk_sdk::SessionBatch::open(&frame).is_ok_and(|batch| {
            batch
                .statement
                .frames
                .iter()
                .any(|f| f.is::<rtk_proto::SendMessage>())
        });
        self.0.send(frame).await?;
        if message && let Some(gate) = self.1.take() {
            gate.notified().await;
        }
        Ok(())
    }
}

// A pre-existing pin isolates the send-window test from voting. The end-to-end
// succession test obtains this state through both principals' actual approvals.
fn pin_route(member: &Member, space: rtk_types::SpaceId, old: &Pki, new: &Pki) {
    #[derive(serde::Serialize)]
    struct Move {
        eligible: std::collections::BTreeSet<rtk_proto::BrokerId>,
        previous: rtk_crypto::VerifyingKey,
        successor: rtk_crypto::VerifyingKey,
        installed: rtk_proto::Signed<rtk_broker::succession::Installed>,
    }
    let successor = new.broker.verifying_key();
    let statement = rtk_delivery::SuccessionStatement {
        selection: None,
        space,
        new_broker: rtk_proto::BrokerId::from_key(&successor),
        generation: rtk_types::Generation(1),
        anchor: rtk_delivery::Anchor {
            seq: rtk_types::Seq(0),
            hash: [0; 32],
        },
    };
    let installed = rtk_proto::Signed::sign(
        rtk_broker::succession::Installed(
            statement,
            member.endpoint.now(),
            successor,
            Default::default(),
            rtk_broker::BrokerKeys::from_seed(&[9; 32], rtk_broker::KT_KEY_NAME)
                .unwrap()
                .log(),
        ),
        &new.broker,
    )
    .unwrap();
    let db = rusqlite::Connection::open(&member.db).unwrap();
    db.execute(
        "INSERT INTO sdk_records(kind,key,value) VALUES('succession-moves',?1,?2)",
        rusqlite::params![
            space.as_bytes(),
            rtk_codec::to_vec(&vec![Move {
                eligible: [rtk_proto::BrokerId::from_key(&successor)].into(),
                previous: old.broker.verifying_key(),
                successor,
                installed
            }])
            .unwrap()
        ],
    )
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn after_restart_a_push_reads_only_the_pinging_servers_spaces() {
    let clock = ManualClock::new(Timestamp::from_millis(1_800_000_000_000));
    let pki = Pki::new(Arc::new(clock.clone()));
    let mut next = Pki::new(Arc::new(clock));
    next.broker = rtk_crypto::SigningKey::generate(
        &mut rtk_crypto::SeededRng::from_seed([72; 32]),
        rtk_crypto::KeyClass::Broker,
    );
    let home = pki.sqlite_broker();
    let other = next.sqlite_broker();
    let mut member = Member::enroll(&pki, 8914, PrincipalKind::Human).await;
    let make = async || {
        member
            .endpoint
            .create_space(
                pki.template(rtk_policy::SpaceTemplate::Solo),
                SpaceKind::Solo,
            )
            .await
            .unwrap()
    };
    let (stayed, moved) = (make().await, make().await);
    pin_route(&member, moved, &pki, &next);
    member
        .reopen_with_wake(
            &pki,
            rtk_sdk::WakeLimits {
                per_sender: 8,
                per_recipient: 8,
                window: DurationMs::from_secs(60),
            },
        )
        .await;
    let local = BrokerClient::start(member.endpoint.clone(), home.connector());
    let successor =
        BrokerClient::start_successor(member.endpoint.clone(), other.connector(), moved);
    local.connected(WAIT).await.unwrap();
    successor.connected(WAIT).await.unwrap();
    // Automatic resume can consume a one-shot refusal. Observe the actual
    // cursor requests on each connection, after outstanding reads finish.
    local.read_through(stayed, WAIT).await.unwrap();
    successor.read_through(moved, WAIT).await.unwrap();
    for (client, broker, expected) in [(&local, &home, stayed), (&successor, &other, moved)] {
        let _ = broker.take_cursor_reads(member.device).await;
        assert_eq!(
            client.receive_push_ping(WAIT).await.unwrap(),
            rtk_sdk::PingDecision::Fetch
        );
        assert_eq!(
            broker.take_cursor_reads(member.device).await,
            [expected].into()
        );
    }
    local.close().await;
    successor.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unanswered_live_send_can_be_redriven_after_its_horizon() {
    let clock = ManualClock::new(Timestamp::from_millis(1_800_000_000_000));
    let pki = Pki::new(Arc::new(clock.clone()));
    let home = pki.sqlite_broker();
    let mut next = Pki::new(Arc::new(clock.clone()));
    next.broker = rtk_crypto::SigningKey::generate(
        &mut rtk_crypto::SeededRng::from_seed([76; 32]),
        rtk_crypto::KeyClass::Broker,
    );
    let broker = next.sqlite_broker();
    let member = Member::enroll(&pki, 8904, PrincipalKind::Human).await;
    retry::set_retry_policy(&member, policy(100, DurationMs::from_secs(1)));
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
        )
        .await
        .unwrap();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    broker.overload_sends(100, true);
    let other = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
        )
        .await
        .unwrap();
    assert_ne!(space, other);
    pin_route(&member, space, &pki, &next);
    let gate = Arc::new(tokio::sync::Notify::new());
    let client = BrokerClient::start_successor(
        member.endpoint.clone(),
        Pause(broker.connector(), Some(gate.clone())),
        space,
    );
    client.connected(WAIT).await.unwrap();
    let submission = rtk_types::RequestId::from_bytes([94; 16]);
    let id = member
        .endpoint
        .send_idempotent(
            rtk_sdk::Compose::new(
                space,
                thread,
                Payload::Text(rtk_proto::TextPayload {
                    text: "unanswered send".into(),
                    supersedes: None,
                }),
            ),
            submission,
            [94; 32],
        )
        .await
        .unwrap();
    eventually(&member.endpoint, || async { broker.send_attempts() == 1 }).await;
    clock.advance(DurationMs::from_secs(2));
    assert_eq!(
        member.endpoint.outbox_status(id).await.unwrap(),
        OutboxStatus::Failed(Outcome::OutcomeUnknown { reason: None })
    );
    let later = member
        .endpoint
        .send_text(space, thread, "after unanswered send".into())
        .await
        .unwrap();
    broker.overload_sends(0, false);
    member
        .endpoint
        .redrive_submission(space, submission)
        .await
        .unwrap();
    let beside = BrokerClient::start(member.endpoint.clone(), home.connector());
    beside.connected(WAIT).await.unwrap();
    let elsewhere = member.endpoint.space_info(other).await.unwrap().main_thread;
    let independent = member
        .endpoint
        .send_text(other, elsewhere, "home".into())
        .await
        .unwrap();
    beside.wait_accepted(independent, WAIT).await.unwrap();
    assert_eq!(home.send_attempts(), 1);
    assert_eq!(broker.send_attempts(), 1);
    gate.notify_one();
    client.flush();
    client.wait_accepted(id, WAIT).await.unwrap();
    client.wait_accepted(later, WAIT).await.unwrap();
    assert_eq!(broker.send_attempts(), 3);
    beside.close().await;
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redrive_window_starts_at_exhaustion_and_cannot_be_renewed() {
    let start = Timestamp::from_millis(1_800_000_000_000);
    let clock = ManualClock::new(start);
    let pki = Pki::new(Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 8905, PrincipalKind::Human).await;
    retry::set_retry_policy(&member, policy(100, DurationMs::from_days(1)));
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
        )
        .await
        .unwrap();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let submission = rtk_types::RequestId::from_bytes([95; 16]);
    let id = member
        .endpoint
        .send_idempotent(
            rtk_sdk::Compose::new(
                space,
                thread,
                Payload::Text(rtk_proto::TextPayload {
                    text: "redrive holding window".into(),
                    supersedes: None,
                }),
            ),
            submission,
            [95; 32],
        )
        .await
        .unwrap();
    broker.overload_sends(100, true);
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    eventually(&member.endpoint, || async { broker.send_attempts() == 1 }).await;
    client.close().await;
    // The 24-hour retry horizon expires on day 1. Observing it late must still leave the
    // message redrivable until day 8, seven days after exhaustion (PRD §25 C1).
    clock.advance(DurationMs::from_days(7).saturating_add(DurationMs::from_hours(12)));
    member.endpoint.apply_feeds(pki.feeds(2)).await.unwrap();
    assert_eq!(
        member.endpoint.outbox_status(id).await.unwrap(),
        OutboxStatus::Failed(Outcome::OutcomeUnknown { reason: None })
    );
    member
        .endpoint
        .redrive_submission(space, submission)
        .await
        .unwrap();
    assert_eq!(
        member.endpoint.outbox_status(id).await.unwrap(),
        OutboxStatus::Queued
    );
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    eventually(&member.endpoint, || async { broker.send_attempts() == 2 }).await;
    client.close().await;
    clock.set(start.saturating_add(DurationMs::from_days(8)));
    member.endpoint.apply_feeds(pki.feeds(3)).await.unwrap();
    // A new attempt cannot restart the holding window or retry past its original end.
    assert_eq!(
        member.endpoint.outbox_status(id).await.unwrap(),
        OutboxStatus::Failed(Outcome::OutcomeUnknown { reason: None })
    );
    assert_eq!(
        member
            .endpoint
            .redrive_submission(space, submission)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::TimedOut
    );
}

/// PRD §§5, 10.1 and 15.3 W3. The next retry must include a membership
/// commit that arrived after an epoch refusal but before its jitter expired.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn stale_send_follows_a_second_rotation_during_backoff_across_restart() {
    stale_during_backoff(Backoff::Rotate).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn export_cannot_resurrect_a_quote_redacted_during_epoch_backoff() {
    stale_during_backoff(Backoff::Redact).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn only_an_export_of_the_last_epoch_keeps_a_burned_retry_uncertain() {
    for exported in [false, true] {
        stale_during_backoff(Backoff::Miss { exported }).await;
    }
}

enum Backoff {
    Rotate,
    Redact,
    Miss { exported: bool },
}

async fn stale_during_backoff(case: Backoff) {
    let clock = ManualClock::new(rtk_env::Clock::now(&rtk_env::SystemClock));
    let pki = Pki::new(Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    let owner = Member::enroll(&pki, 8961, PrincipalKind::Agent).await;
    let mut sender = Member::enroll(&pki, 8962, PrincipalKind::Agent).await;
    let first = Member::enroll(&pki, 8963, PrincipalKind::Agent).await;
    let second = Member::enroll(&pki, 8964, PrincipalKind::Agent).await;
    let mut clients = Vec::new();
    let members = [&owner, &sender, &first, &second];
    for (index, member) in members.iter().enumerate() {
        for peer in &members[..index] {
            common::introduce(member, peer).await;
        }
        let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
        client.connected(WAIT).await.unwrap();
        clients.push(client);
    }
    let space = owner
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Swarm),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    for next in &members[1..] {
        common::join(&pki, &owner, &clients[0], next, space).await;
    }
    let initial = owner.endpoint.space_info(space).await.unwrap();
    eventually(&sender.endpoint, || async {
        sender.endpoint.space_info(space).await.unwrap().epoch == initial.epoch
    })
    .await;
    let source = owner
        .endpoint
        .send_text(space, initial.main_thread, "quoted source".into())
        .await
        .unwrap();
    clients[0].wait_accepted(source, WAIT).await.unwrap();
    let source = owner.endpoint.sent_ref(source).await.unwrap();
    eventually(&sender.endpoint, || async {
        sender.endpoint.space_info(space).await.unwrap().cursor >= source.seq
    })
    .await;
    clients.remove(1).close().await;
    sender
        .endpoint
        .acknowledge_membership(space, None)
        .await
        .unwrap();
    let id = if matches!(case, Backoff::Miss { .. }) {
        sender
            .endpoint
            .send_derived(
                space,
                initial.main_thread,
                "across rotations".into(),
                vec![source],
            )
            .await
            .unwrap()
    } else {
        sender
            .endpoint
            .reply(
                source,
                initial.main_thread,
                "across rotations".into(),
                Some("quoted source".into()),
            )
            .await
            .unwrap()
    };
    let original = sender
        .endpoint
        .outbox_batch(1)
        .await
        .unwrap()
        .pop()
        .unwrap()
        .1;
    let removed = owner
        .endpoint
        .remove_device(space, first.device)
        .await
        .unwrap();
    clients[0].wait_accepted(removed, WAIT).await.unwrap();
    let before = broker.send_attempts();
    let b = BrokerClient::start(sender.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    eventually(&sender.endpoint, || async {
        broker.send_attempts() > before
            && sender.endpoint.space_info(space).await.unwrap().epoch == initial.epoch + 1
    })
    .await;
    // The broker counts an attempt when it receives it, before the sender has handled the
    // refusal. Only the recorded refusal lets an export seal again, so wait for that effect.
    eventually(&sender.endpoint, || async {
        let exported = common::exported_messages(&sender, space).await;
        exported.len() == 1
            && rtk_mls::Envelope::decode(&exported[0].mls).unwrap().epoch == initial.epoch + 1
    })
    .await;
    let exported = common::exported_messages(&sender, space).await;
    assert_eq!(exported.len(), 1);
    assert_eq!(exported[0].header, original.header);
    assert!(exported[0].device_generation > original.device_generation);
    if matches!(case, Backoff::Redact) {
        b.close().await;
        sender.endpoint.burn_local(source).await.unwrap();
        sender.reopen(&pki).await;
        let messages = common::exported_messages(&sender, space).await;
        assert!(messages.iter().all(|m| m.header != original.header));
        // The copy exported last was sealed for the epoch that still runs, and can arrive.
        assert_eq!(
            sender.endpoint.outbox_status(id).await.unwrap(),
            OutboxStatus::Failed(Outcome::OutcomeUnknown { reason: None })
        );
        for client in clients {
            client.close().await;
        }
        return;
    }
    let removed = owner
        .endpoint
        .remove_device(space, second.device)
        .await
        .unwrap();
    clients[0].wait_accepted(removed, WAIT).await.unwrap();
    eventually(&sender.endpoint, || async {
        sender.endpoint.space_info(space).await.unwrap().epoch == initial.epoch + 2
    })
    .await;
    b.close().await;
    assert!(sender.endpoint.outbox_batch(1).await.unwrap().is_empty());
    sender.reopen(&pki).await;
    clock.advance(DurationMs::from_secs(6));
    if let Backoff::Miss { exported } = case {
        let ep = &sender.endpoint;
        if exported {
            let given = common::exported_messages(&sender, space).await;
            assert_eq!(
                rtk_mls::Envelope::decode(&given[0].mls).unwrap().epoch,
                initial.epoch + 2
            );
        }
        let before = broker.send_attempts();
        broker.overload_sends(100, true);
        let b = BrokerClient::start(ep.clone(), broker.connector());
        eventually(ep, || async { broker.send_attempts() > before }).await;
        b.close().await;
        ep.apply_feeds(pki.global_burn(&broker, &owner, source, 2).await)
            .await
            .unwrap();
        assert!(ep.outbox_batch(16).await.unwrap().is_empty());
        let unknown = OutboxStatus::Failed(Outcome::OutcomeUnknown { reason: None });
        assert_eq!(ep.outbox_status(id).await.unwrap(), unknown);
        broker.overload_sends(0, false);
        let b = BrokerClient::start(ep.clone(), broker.connector());
        b.connected(WAIT).await.unwrap();
        b.read_through(space, WAIT).await.unwrap();
        if exported {
            assert_eq!(ep.outbox_status(id).await.unwrap(), unknown);
        } else {
            assert_eq!(
                b.wait_accepted(id, WAIT).await.unwrap_err().outcome(),
                Outcome::TargetBurned
            );
        }
        assert_eq!(ep.space_info(space).await.unwrap().epoch, initial.epoch + 2);
        b.close().await;
        for client in clients {
            client.close().await;
        }
        return;
    }
    let (retry_id, retry) = sender
        .endpoint
        .outbox_batch(1)
        .await
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(retry_id, id);
    assert!(retry.device_generation > exported[0].device_generation);
    assert_eq!(
        rtk_mls::Envelope::decode(&retry.mls).unwrap().epoch,
        initial.epoch + 2
    );
    assert_eq!(retry.header, original.header);
    assert_ne!(retry.mls, original.mls);
    // A second peek before transmission must not seal another version.
    assert_eq!(
        sender.endpoint.outbox_batch(1).await.unwrap(),
        vec![(id, retry)]
    );
    let client = BrokerClient::start(sender.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    let reference = sender.endpoint.sent_ref(id).await.unwrap();
    eventually(&owner.endpoint, || async {
        owner.endpoint.space_info(space).await.unwrap().cursor >= reference.seq
    })
    .await;
    let received = owner.endpoint.visible_message(reference).await.unwrap();
    assert!(matches!(received.payload,Payload::Text(body) if body.text=="across rotations"));
    client.close().await;
    for client in clients {
        client.close().await;
    }
}

/// A broker cluster electing a leader refuses with `fenced`. A space being published and a
/// message being sent wait for the election instead of failing (§18.3).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publishing_and_sending_wait_for_a_sequencer() {
    let clock = ManualClock::new(Timestamp::from_millis(1_800_000_000_000));
    let pki = Pki::new(Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 8904, PrincipalKind::Human).await;
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
        )
        .await
        .unwrap();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();

    broker.fence_next(2);
    member.endpoint.publish_space(&client, space).await.unwrap();

    broker.fence_next(2);
    let id = member
        .endpoint
        .send_text(space, thread, "sent during an election".into())
        .await
        .unwrap();
    tokio::time::timeout(WAIT, async {
        loop {
            match member.endpoint.outbox_status(id).await.unwrap() {
                OutboxStatus::Accepted { .. } => break,
                OutboxStatus::Failed(outcome) => panic!("the message failed: {outcome}"),
                _ => {}
            }
            clock.advance(DurationMs::from_secs(4));
            client.flush();
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(broker.send_attempts(), 1);
    client.close().await;
}

/// A connected client looks for something to send after every change and once a second, over all
/// its spaces. Where there is nothing, that must not cost a durable commit (§15.1).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pass_over_spaces_with_nothing_to_send_writes_nothing() {
    let pki = Pki::new(Arc::new(ManualClock::new(Timestamp::from_millis(
        1_800_000_000_000,
    ))));
    let member = Member::enroll(&pki, 8907, PrincipalKind::Human).await;
    for _ in 0..3 {
        let space = pki.template(rtk_policy::SpaceTemplate::Solo);
        let created = member.endpoint.create_space(space, SpaceKind::Solo).await;
        created.unwrap();
    }
    // Whatever creating the spaces left to do is done by the first pass.
    assert!(member.endpoint.outbox_batch(16).await.unwrap().is_empty());
    let watch = rusqlite::Connection::open(&member.db).unwrap();
    watch
        .execute_batch(
            "CREATE TABLE written(kind TEXT);
             CREATE TRIGGER watch_insert AFTER INSERT ON sdk_records
                 BEGIN INSERT INTO written VALUES (NEW.kind); END;
             CREATE TRIGGER watch_update AFTER UPDATE ON sdk_records
                 BEGIN INSERT INTO written VALUES (NEW.kind); END;
             CREATE TRIGGER watch_delete AFTER DELETE ON sdk_records
                 BEGIN INSERT INTO written VALUES (OLD.kind); END;",
        )
        .unwrap();
    assert!(member.endpoint.outbox_batch(16).await.unwrap().is_empty());
    let mut written = watch.prepare("SELECT kind FROM written").unwrap();
    let written: Vec<String> = written
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(written, Vec::<String>::new());
}

/// A sender whose message was on its way when its machine stopped, for longer than the retry horizon,
/// and a member who reads along.
struct Stopped {
    pki: Pki,
    clock: ManualClock,
    broker: common::SqliteBroker,
    alice: Member,
    bob: Member,
    space: rtk_types::SpaceId,
    thread: rtk_types::ThreadId,
    unanswered: rtk_sdk::OutboxId,
    /// What the broker was sent, and did not answer.
    sent: rtk_proto::SendMessage,
}

impl Stopped {
    async fn new(seed: u64) -> Self {
        // OpenMLS judges a KeyPackage by the machine's own clock, so this one does not go ahead of
        // it when the time away has passed.
        let away = DurationMs::from_secs(61);
        let now = rtk_env::Clock::now(&rtk_env::SystemClock);
        let clock = ManualClock::new(now.checked_sub(away).unwrap());
        let pki = Pki::new(Arc::new(clock.clone()));
        let broker = pki.sqlite_broker();
        let alice = Member::enroll(&pki, seed, PrincipalKind::Agent).await;
        let bob = Member::enroll(&pki, seed + 1, PrincipalKind::Agent).await;
        retry::set_retry_policy(&alice, policy(100, DurationMs::from_mins(1)));
        common::introduce(&alice, &bob).await;
        let space = bob
            .endpoint
            .create_space(
                pki.template(rtk_policy::SpaceTemplate::Swarm),
                SpaceKind::Group,
            )
            .await
            .unwrap();
        let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
        let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
        a.connected(WAIT).await.unwrap();
        b.connected(WAIT).await.unwrap();
        common::join(&pki, &bob, &b, &alice, space).await;
        let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
        let before = alice
            .endpoint
            .send_text(space, thread, "before".into())
            .await
            .unwrap();
        a.wait_accepted(before, WAIT).await.unwrap();
        a.close().await;
        b.close().await;

        let unanswered = alice
            .endpoint
            .send_text(space, thread, "unanswered".into())
            .await
            .unwrap();
        let (id, sent) = alice.endpoint.outbox_batch(1).await.unwrap().remove(0);
        assert_eq!(id, unanswered);
        let stopped = Self {
            pki,
            clock,
            broker,
            alice,
            bob,
            space,
            thread,
            unanswered,
            sent,
        };
        let a = stopped.sending_into_silence().await;
        a.close().await;
        stopped.clock.advance(away);
        stopped
    }

    fn connect(&self, member: &Member) -> BrokerClient {
        BrokerClient::start(member.endpoint.clone(), self.broker.connector())
    }

    /// Alice connects, and the broker takes her next message without a word.
    async fn sending_into_silence(&self) -> BrokerClient {
        let attempts = self.broker.send_attempts();
        self.broker.overload_sends(100, true);
        let a = self.connect(&self.alice);
        a.connected(WAIT).await.unwrap();
        eventually(&self.alice.endpoint, || async {
            self.broker.send_attempts() > attempts
        })
        .await;
        a
    }

    async fn say(&self, text: &str) -> rtk_sdk::OutboxId {
        self.alice
            .endpoint
            .send_text(self.space, self.thread, text.into())
            .await
            .unwrap()
    }

    /// What the broker holds of Alice's texts in the space, in its order.
    async fn sequenced(&self) -> Vec<rtk_types::HeaderDigest> {
        let log = self.broker.log(self.space).await;
        let texts = log.iter().filter(|item| {
            let header = &item.header.statement;
            header.kind == rtk_types::Kind::Text && header.sender_device == self.alice.device
        });
        texts.map(|item| item.header.digest().unwrap()).collect()
    }

    /// Where the unanswered message is once a session has found out that it has to go again.
    async fn arrives(&self) -> rtk_types::Seq {
        let endpoint = &self.alice.endpoint;
        eventually(endpoint, || async {
            endpoint.sent_ref(self.unanswered).await.is_ok()
        })
        .await;
        endpoint.sent_ref(self.unanswered).await.unwrap().seq
    }

    /// Every member goes on in the space, blames nobody, and says the same of its chains.
    async fn all_go_on(&self, a: &BrokerClient, members: &[&Member]) {
        let last = self.say("and on").await;
        let seq = a.wait_accepted(last, WAIT).await.unwrap();
        for member in members {
            eventually(&member.endpoint, || async {
                member.endpoint.space_info(self.space).await.unwrap().cursor >= seq
            })
            .await;
            let info = member.endpoint.space_info(self.space).await.unwrap();
            assert_eq!(info.state, rtk_sdk::SpaceState::Active);
            let trouble = member.endpoint.trouble(self.space).await.unwrap();
            assert!(trouble.contradiction.is_none());
        }
        // What one of them has read already, the others read in a moment.
        eventually(&self.alice.endpoint, || async {
            let mut heads = Vec::new();
            for member in members {
                let checkpoint = member.endpoint.chain_checkpoint(self.space).await.unwrap();
                let mut all = checkpoint.statement.chain_heads.into_iter();
                heads.push(all.find(|head| head.sender == self.alice.device));
            }
            heads.windows(2).all(|pair| pair[0] == pair[1])
        })
        .await;
    }
}

/// The broker never got it. The very message that was signed goes again, in its place, and what was
/// written behind it follows: for the members nothing happened.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn an_unanswered_message_goes_again_in_its_place_however_long_the_machine_was_off() {
    let stopped = Stopped::new(8_971).await;
    let behind = stopped.say("behind it").await;
    stopped.broker.overload_sends(0, false);
    let a = stopped.connect(&stopped.alice);
    let b = stopped.connect(&stopped.bob);
    let first = stopped.arrives().await;
    assert!(first < a.wait_accepted(behind, WAIT).await.unwrap());
    let sequenced = stopped.sequenced().await;
    assert_eq!(sequenced.len(), 3);
    assert_eq!(sequenced[1], stopped.sent.header.digest().unwrap());
    stopped.all_go_on(&a, &[&stopped.alice, &stopped.bob]).await;
    a.close().await;
    b.close().await;
}

/// The broker had it, and only its answer was lost. It is there once. A refusal that comes after what
/// it is about was delivered changes nothing either.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn an_unanswered_message_the_broker_had_is_there_once() {
    let stopped = Stopped::new(8_981).await;
    let frame = stopped
        .broker
        .sequence_raw(stopped.alice.device, stopped.sent.clone())
        .await;
    let had: SendAccepted = frame.open().unwrap();
    let behind = stopped.say("behind it").await;
    stopped.broker.overload_sends(0, false);
    stopped.broker.refuse_after_next_acceptance();
    let a = stopped.connect(&stopped.alice);
    let b = stopped.connect(&stopped.bob);
    let first = stopped.arrives().await;
    assert_eq!(first, had.annotation.statement.seq);
    assert!(first < a.wait_accepted(behind, WAIT).await.unwrap());
    assert_eq!(stopped.sequenced().await.len(), 3);
    stopped.all_go_on(&a, &[&stopped.alice, &stopped.bob]).await;
    // It was delivered before the broker refused it, and stays that.
    assert!(matches!(
        stopped.alice.endpoint.outbox_status(behind).await.unwrap(),
        OutboxStatus::Accepted { .. }
    ));
    a.close().await;
    b.close().await;
}

/// After a try that went without an answer, the broker speaks only of its own trouble. It may have the
/// message all the same, so the message waits, and goes again when the trouble is over.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn an_unanswered_message_outlasts_the_brokers_own_trouble() {
    let troubles = [
        Outcome::Failed,
        Outcome::TimedOut,
        Outcome::JournalUnavailable,
        Outcome::TargetUnavailable,
        Outcome::OutcomeUnknown {
            reason: Some(rtk_types::UnknownReason::EvidenceGap),
        },
    ];
    for (seed, trouble) in (9_100..).step_by(10).zip(troubles) {
        let stopped = Stopped::new(seed).await;
        let tries = stopped.broker.send_attempts();
        stopped.broker.refuse_sends(1, trouble);
        let a = stopped.connect(&stopped.alice);
        let b = stopped.connect(&stopped.bob);
        a.connected(WAIT).await.unwrap();
        let endpoint = &stopped.alice.endpoint;
        eventually(endpoint, || async {
            stopped.clock.advance(DurationMs::from_secs(4));
            a.flush();
            endpoint.sent_ref(stopped.unanswered).await.is_ok()
        })
        .await;
        assert!(stopped.broker.send_attempts() >= tries + 2);
        let sequenced = stopped.sequenced().await;
        assert_eq!(sequenced.len(), 2);
        assert_eq!(sequenced[1], stopped.sent.header.digest().unwrap());
        stopped.all_go_on(&a, &[&stopped.alice, &stopped.bob]).await;
        a.close().await;
        b.close().await;
    }
}

/// What the broker says of the message itself settles it after an unanswered try too. Its own trouble
/// settles one that it answered at the first try.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_word_about_the_message_settles_it_after_an_unanswered_try() {
    let stopped = Stopped::new(9_150).await;
    stopped.broker.refuse_sends(1, Outcome::PolicyDenied);
    let a = stopped.connect(&stopped.alice);
    let endpoint = &stopped.alice.endpoint;
    eventually(endpoint, || async {
        let status = endpoint.outbox_status(stopped.unanswered).await.unwrap();
        status == OutboxStatus::Failed(Outcome::PolicyDenied)
    })
    .await;
    stopped.broker.refuse_sends(1, Outcome::Failed);
    let fresh = stopped.say("answered at once").await;
    let refused = a.wait_accepted(fresh, WAIT).await;
    assert_eq!(refused.unwrap_err().outcome(), Outcome::Failed);
    a.close().await;
}

/// Somebody joined meanwhile, so the members are in another epoch. The message is sealed for that
/// one, under the header Alice had signed, and the newcomer follows her chain like everybody else.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn an_unanswered_message_goes_again_into_a_later_epoch() {
    let stopped = Stopped::new(8_991).await;
    let carol = Member::enroll(&stopped.pki, 8_995, PrincipalKind::Agent).await;
    for member in [&stopped.alice, &stopped.bob] {
        common::introduce(member, &carol).await;
    }
    // The broker answers again, Bob's commit included. Alice is still away.
    stopped.broker.overload_sends(0, false);
    let b = stopped.connect(&stopped.bob);
    let c = stopped.connect(&carol);
    b.connected(WAIT).await.unwrap();
    c.connected(WAIT).await.unwrap();
    common::join(&stopped.pki, &stopped.bob, &b, &carol, stopped.space).await;

    let a = stopped.connect(&stopped.alice);
    // The broker refuses the old epoch, and the next try waits for its time, which passes here only
    // by hand: far less than the minute after which a try is given up.
    let endpoint = &stopped.alice.endpoint;
    tokio::time::timeout(WAIT, async {
        while endpoint.sent_ref(stopped.unanswered).await.is_err() {
            stopped.clock.advance(DurationMs::from_millis(250));
            a.flush();
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the message goes again into the new epoch");
    let sequenced = stopped.sequenced().await;
    assert_eq!(sequenced[1], stopped.sent.header.digest().unwrap());
    stopped
        .all_go_on(&a, &[&stopped.alice, &stopped.bob, &carol])
        .await;
    for client in [a, b, c] {
        client.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review_another_old_connection_cannot_renew_an_unanswered_send() {
    let clock = ManualClock::new(Timestamp::from_millis(1_800_000_000_000));
    let pki = Pki::new(Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 9875, PrincipalKind::Human).await;
    retry::set_retry_policy(&member, policy(1, DurationMs::from_secs(1)));
    let ep = &member.endpoint;
    let space = ep
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
        )
        .await
        .unwrap();
    let thread = ep.space_position(space).await.unwrap().main_thread;
    let a = BrokerClient::start(ep.clone(), broker.connector());
    let b = BrokerClient::start(ep.clone(), broker.connector());
    for client in [&a, &b] {
        client.connected(WAIT).await.unwrap();
        client.read_through(space, WAIT).await.unwrap();
    }
    broker.overload_sends(100, true);
    let id = ep.send_text(space, thread, "one try".into()).await.unwrap();
    eventually(ep, || async { broker.send_attempts() >= 1 }).await;
    clock.advance(DurationMs::from_secs(2));
    // A new space makes both drivers run a pass. Its initial automatic cursor
    // request follows that driver's flush on the same transport.
    let other = ep
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
        )
        .await
        .unwrap();
    eventually(ep, || async { broker.readers(other) == 2 }).await;
    assert_eq!(broker.send_attempts(), 1);
    assert_eq!(
        ep.outbox_status(id).await.unwrap(),
        OutboxStatus::Failed(Outcome::OutcomeUnknown { reason: None })
    );
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review_unanswered_sends_do_not_reserve_the_entire_window_forever() {
    let clock = ManualClock::new(Timestamp::from_millis(1_800_000_000_000));
    let pki = Pki::new(Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 9872, PrincipalKind::Human).await;
    retry::set_retry_policy(&member, policy(1, DurationMs::from_secs(1)));
    let ep = &member.endpoint;
    let mut ids = Vec::new();
    for _ in 0..33 {
        let space = ep
            .create_space(
                pki.template(rtk_policy::SpaceTemplate::Solo),
                SpaceKind::Solo,
            )
            .await
            .unwrap();
        let thread = ep.space_position(space).await.unwrap().main_thread;
        ids.push(
            ep.send_text(space, thread, "independent".into())
                .await
                .unwrap(),
        );
    }
    broker.overload_sends(32, true);
    let client = BrokerClient::start(ep.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    eventually(ep, || async { broker.send_attempts() >= 32 }).await;
    clock.advance(DurationMs::from_secs(2));
    client.flush();
    eventually(ep, || async { broker.accepted() > 0 }).await;
    let mut accepted = 0;
    for id in ids {
        match client.wait_accepted(id, WAIT).await {
            Ok(_) => accepted += 1,
            Err(error) => assert_eq!(error.outcome(), Outcome::OutcomeUnknown { reason: None }),
        }
    }
    assert_eq!(accepted, 1);
    assert_eq!(broker.send_attempts(), 33);
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_cursor_is_retried_on_the_live_connection() {
    let clock = ManualClock::new(Timestamp::from_millis(1_800_000_000_000));
    let pki = Pki::new(Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 9874, PrincipalKind::Human).await;
    let ep = &member.endpoint;
    let space = ep
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
        )
        .await
        .unwrap();
    let thread = ep.space_position(space).await.unwrap().main_thread;
    let id = ep
        .send_text(space, thread, "after the read".into())
        .await
        .unwrap();
    broker.omit_next_read(space);
    let client = BrokerClient::start(ep.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    eventually(ep, || async { broker.readers(space) == 1 }).await;
    client.read_through(space, WAIT).await.unwrap();
    assert_eq!(broker.send_attempts(), 0);
    clock.advance(DurationMs::from_secs(31));
    client.wait_accepted(id, WAIT).await.unwrap();
    assert_eq!(broker.readers(space), 1);
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn automatic_recovery_cannot_extend_manual_redrive() {
    let start = Timestamp::from_millis(1_800_000_000_000);
    let clock = ManualClock::new(start);
    let pki = Pki::new(Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 9878, PrincipalKind::Human).await;
    retry::set_retry_policy(&member, policy(1, DurationMs::from_days(1)));
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
        )
        .await
        .unwrap();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let submission = rtk_types::RequestId::from_bytes([95; 16]);
    let id = member
        .endpoint
        .send_idempotent(
            rtk_sdk::Compose::new(
                space,
                thread,
                Payload::Text(rtk_proto::TextPayload {
                    text: "redrive holding window".into(),
                    supersedes: None,
                }),
            ),
            submission,
            [95; 32],
        )
        .await
        .unwrap();
    broker.overload_sends(2, true);
    for attempt in 1..=2 {
        let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
        eventually(&member.endpoint, || async {
            broker.send_attempts() == attempt
        })
        .await;
        client.close().await;
        clock.advance(DurationMs::from_secs(2));
        assert_eq!(
            member.endpoint.outbox_status(id).await.unwrap(),
            OutboxStatus::Failed(Outcome::OutcomeUnknown { reason: None })
        );
        if attempt == 1 {
            clock.advance(DurationMs::from_days(2));
            member.endpoint.apply_feeds(pki.feeds(2)).await.unwrap();
        }
    }
    // Day eight is after the first seven-day window but still inside a
    // window measured from the second exhaustion on day two.
    clock.set(start.saturating_add(DurationMs::from_days(8)));
    member.endpoint.apply_feeds(pki.feeds(3)).await.unwrap();
    assert_eq!(
        member
            .endpoint
            .redrive_submission(space, submission)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::TimedOut
    );
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    eventually(&member.endpoint, || async {
        member.endpoint.sent_ref(id).await.is_ok()
    })
    .await;
    assert_eq!(broker.send_attempts(), 3);
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_acceptance_is_recovered_without_a_reconnect_or_second_send() {
    recover_acceptance(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unknown_answer_recovers_the_acceptance_without_another_attempt() {
    recover_acceptance(true).await;
}

async fn recover_acceptance(explicit: bool) {
    let clock = ManualClock::new(Timestamp::from_millis(1_800_000_000_000));
    let pki = Pki::new(Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 9879, PrincipalKind::Human).await;
    retry::set_retry_policy(&member, policy(1, DurationMs::from_secs(1)));
    let ep = &member.endpoint;
    let space = ep
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
        )
        .await
        .unwrap();
    let thread = ep.space_position(space).await.unwrap().main_thread;
    if explicit {
        broker.unknown_next_acceptance();
    } else {
        broker.drop_next_acceptance();
    }
    let id = ep
        .send_text(space, thread, "lost reply".into())
        .await
        .unwrap();
    let client = BrokerClient::start(ep.clone(), broker.connector());
    eventually(ep, || async { broker.accepted() == 1 }).await;
    clock.advance(DurationMs::from_secs(2));
    client.flush();
    eventually(ep, || async { ep.sent_ref(id).await.is_ok() }).await;
    assert_eq!(broker.send_attempts(), 1);
    let next = ep
        .send_text(space, thread, "behind it".into())
        .await
        .unwrap();
    assert!(client.wait_accepted(next, WAIT).await.unwrap() > ep.sent_ref(id).await.unwrap().seq);
    assert_eq!(broker.readers(space), 1);
    assert_eq!(broker.send_attempts(), 2);
    client.close().await;
}
