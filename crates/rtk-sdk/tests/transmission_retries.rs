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
        client.close().await;
        client = BrokerClient::start(member.endpoint.clone(), broker.connector());
        client.connected(WAIT).await.unwrap();
    }
    clock.advance(DurationMs::from_secs(4));
    client.flush();
    // The session that started after the last attempt read the space without finding it.
    eventually(&member.endpoint, || async {
        member.endpoint.outbox_status(id).await.unwrap() == OutboxStatus::Failed(Outcome::TimedOut)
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
        Outcome::TimedOut
    );
    assert_eq!(
        member.endpoint.sent_ref(id).await.unwrap_err().outcome(),
        Outcome::TimedOut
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
    client.wait_accepted(later, WAIT).await.unwrap();
    member
        .endpoint
        .redrive_submission(source, submission)
        .await
        .unwrap();
    client.flush();
    client.wait_accepted(id, WAIT).await.unwrap();
    assert_eq!(
        broker.send_attempts(),
        7,
        "the later send does not wait for the decision, and a redrive sends the original"
    );
    // It kept its send key, so a late copy of the first attempt is not sequenced beside it.
    let frame = broker.sequence_raw(member.device, original.clone()).await;
    let accepted: SendAccepted = frame.open().unwrap();
    assert!(accepted.deduplicated);
    let reference = member.endpoint.sent_ref(id).await.unwrap();
    assert!(
        matches!(member.endpoint.body(reference).await.unwrap().payload, Payload::Text(text) if text.text == "unaccepted message")
    );
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn elapsed_retry_horizon_does_not_admit_another_transmission() {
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
    client.close().await;
    clock.advance(DurationMs::from_secs(2));
    broker.overload_sends(100, false);
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    eventually(&member.endpoint, || async {
        matches!(
            member.endpoint.outbox_status(id).await.unwrap(),
            OutboxStatus::Failed(Outcome::OutcomeUnknown { .. } | Outcome::TimedOut)
        )
    })
    .await;
    assert_eq!(
        broker.send_attempts(),
        1,
        "a transport reconnect cannot extend the horizon"
    );
    client.close().await;
    member.reopen(&pki).await;
    assert!(matches!(
        member.endpoint.outbox_status(id).await.unwrap(),
        OutboxStatus::Failed(Outcome::OutcomeUnknown { .. } | Outcome::TimedOut)
    ));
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unanswered_live_send_can_be_redriven_after_its_horizon() {
    let clock = ManualClock::new(Timestamp::from_millis(1_800_000_000_000));
    let pki = Pki::new(Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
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
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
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
    client.flush();
    client.wait_accepted(id, WAIT).await.unwrap();
    client.wait_accepted(later, WAIT).await.unwrap();
    assert_eq!(broker.send_attempts(), 3);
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
    stale_during_backoff(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn export_cannot_resurrect_a_quote_redacted_during_epoch_backoff() {
    stale_during_backoff(true).await;
}

async fn stale_during_backoff(burn: bool) {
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
    let id = sender
        .endpoint
        .reply(
            source,
            initial.main_thread,
            "across rotations".into(),
            Some("quoted source".into()),
        )
        .await
        .unwrap();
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
    if burn {
        b.close().await;
        sender.endpoint.burn_local(source).await.unwrap();
        sender.reopen(&pki).await;
        let messages = common::exported_messages(&sender, space).await;
        assert!(messages.iter().all(|m| m.header != original.header));
        assert_eq!(
            sender.endpoint.outbox_status(id).await.unwrap(),
            OutboxStatus::Failed(Outcome::BurnedBeforeDelivery)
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

/// A sender whose first message was on its way when its machine stopped, for longer than the retry
/// horizon, and a member who reads along.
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
    written_at: Timestamp,
}

impl Stopped {
    async fn new(seed: u64) -> Self {
        let clock = ManualClock::new(rtk_env::Clock::now(&rtk_env::SystemClock));
        let pki = Pki::new(Arc::new(clock.clone()));
        let broker = pki.sqlite_broker();
        let alice = Member::enroll(&pki, seed, PrincipalKind::Agent).await;
        let bob = Member::enroll(&pki, seed + 1, PrincipalKind::Agent).await;
        retry::set_retry_policy(&alice, policy(100, DurationMs::from_mins(1)));
        common::introduce(&alice, &bob).await;
        let space = alice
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
        common::join(&pki, &alice, &a, &bob, space).await;
        let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
        let before = alice
            .endpoint
            .send_text(space, thread, "before".into())
            .await
            .unwrap();
        a.wait_accepted(before, WAIT).await.unwrap();
        a.close().await;
        b.close().await;

        let written_at = rtk_env::Clock::now(&clock);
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
            written_at,
        };
        let a = stopped.sending_into_silence().await;
        a.close().await;
        stopped.clock.advance(DurationMs::from_secs(61));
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

    async fn unsent(&self) -> Vec<rtk_sdk::Unsent> {
        let space = Some(self.space);
        self.alice.endpoint.unsent(space).await.unwrap()
    }

    /// The broker puts the unanswered message in order after all.
    async fn sequenced_after_all(&self) {
        let frame = self
            .broker
            .sequence_raw(self.alice.device, self.sent.clone())
            .await;
        let accepted: SendAccepted = frame.open().unwrap();
        assert!(!accepted.deduplicated);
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

/// What was written behind an unanswered message goes out once the broker is known not to have it.
/// The message itself waits for its author, who sends it as one written now, or drops it.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn an_unanswered_message_gives_way_and_waits_for_its_author() {
    let stopped = Stopped::new(8_971).await;
    let behind = stopped.say("behind it").await;
    stopped.broker.overload_sends(0, false);
    let a = stopped.connect(&stopped.alice);
    let behind = a.wait_accepted(behind, WAIT).await.unwrap();
    let id = stopped.unanswered;
    let waiting = stopped.unsent().await;
    assert_eq!(waiting.len(), 1);
    assert_eq!(
        (waiting[0].id, waiting[0].written_at),
        (id, stopped.written_at)
    );
    assert_eq!(
        stopped.alice.endpoint.outbox_status(id).await.unwrap(),
        OutboxStatus::Failed(Outcome::TimedOut)
    );

    let key = rtk_types::RequestId::from_bytes(id.0);
    let endpoint = &stopped.alice.endpoint;
    endpoint
        .redrive_submission(stopped.space, key)
        .await
        .unwrap();
    assert!(a.wait_accepted(id, WAIT).await.unwrap() > behind);
    assert!(stopped.unsent().await.is_empty());
    let b = stopped.connect(&stopped.bob);
    stopped.all_go_on(&a, &[&stopped.alice, &stopped.bob]).await;
    a.close().await;
    b.close().await;

    let dropped = Stopped::new(8_981).await;
    dropped.broker.overload_sends(0, false);
    let a = dropped.connect(&dropped.alice);
    let endpoint = &dropped.alice.endpoint;
    eventually(endpoint, || async { dropped.unsent().await.len() == 1 }).await;
    let key = rtk_types::RequestId::from_bytes(dropped.unanswered.0);
    endpoint.drop_unsent(dropped.space, key).await.unwrap();
    assert!(dropped.unsent().await.is_empty());
    let again = endpoint.redrive_submission(dropped.space, key).await;
    assert_eq!(again.unwrap_err().outcome(), Outcome::PolicyDenied);
    let texts = dropped.broker.log(dropped.space).await;
    let texts = texts
        .iter()
        .filter(|item| item.header.statement.kind == rtk_types::Kind::Text);
    assert_eq!(texts.count(), 1, "only the one from before");
    a.close().await;
}

/// The broker had the unanswered message all along, and puts it in order after what was written
/// behind it. Alice signed two messages for one place then, and nobody holds that against her: not
/// a member who read along, and not one who joined later.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_left_out_message_sequenced_after_the_ones_behind_it_stops_nobody() {
    let stopped = Stopped::new(8_991).await;
    let behind = stopped.say("behind it").await;
    stopped.broker.overload_sends(0, false);
    let a = stopped.connect(&stopped.alice);
    let b = stopped.connect(&stopped.bob);
    a.wait_accepted(behind, WAIT).await.unwrap();
    assert_eq!(stopped.unsent().await.len(), 1);

    stopped.sequenced_after_all().await;
    eventually(&stopped.alice.endpoint, || async {
        stopped.unsent().await.is_empty()
    })
    .await;
    assert!(matches!(
        stopped
            .alice
            .endpoint
            .outbox_status(stopped.unanswered)
            .await
            .unwrap(),
        OutboxStatus::Accepted { .. }
    ));
    later_member_goes_on(&stopped, &a).await;
    a.close().await;
    b.close().await;
}

/// The same with the unanswered message in front: Alice had signed what follows it already.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_left_out_message_sequenced_before_the_ones_behind_it_stops_nobody() {
    let stopped = Stopped::new(9_001).await;
    let behind = stopped.say("behind it").await;
    let a = stopped.sending_into_silence().await;
    assert_eq!(stopped.unsent().await.len(), 1);
    a.close().await;
    stopped.sequenced_after_all().await;

    stopped.broker.overload_sends(0, false);
    stopped.clock.advance(DurationMs::from_secs(5));
    let a = stopped.connect(&stopped.alice);
    let b = stopped.connect(&stopped.bob);
    let behind = a.wait_accepted(behind, WAIT).await.unwrap();
    assert!(stopped.unsent().await.is_empty());
    let first = stopped
        .alice
        .endpoint
        .sent_ref(stopped.unanswered)
        .await
        .unwrap();
    assert!(first.seq < behind);
    later_member_goes_on(&stopped, &a).await;
    a.close().await;
    b.close().await;
}

async fn later_member_goes_on(stopped: &Stopped, a: &BrokerClient) {
    let carol = Member::enroll(&stopped.pki, 9_011, PrincipalKind::Agent).await;
    for member in [&stopped.alice, &stopped.bob] {
        common::introduce(member, &carol).await;
    }
    let c = stopped.connect(&carol);
    c.connected(WAIT).await.unwrap();
    common::join(&stopped.pki, &stopped.alice, a, &carol, stopped.space).await;
    stopped
        .all_go_on(a, &[&stopped.alice, &stopped.bob, &carol])
        .await;
    c.close().await;
}

/// The broker puts it in order only once the members are in another epoch, which it has to refuse.
/// Nobody can read it then. A member who joined meanwhile never saw where it joins on, and the space
/// goes on for that one too.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_left_out_message_of_an_epoch_that_is_over_stops_nobody() {
    let stopped = Stopped::new(9_021).await;
    let behind = stopped.say("behind it").await;
    stopped.broker.overload_sends(0, false);
    let a = stopped.connect(&stopped.alice);
    let b = stopped.connect(&stopped.bob);
    a.wait_accepted(behind, WAIT).await.unwrap();
    let carol = Member::enroll(&stopped.pki, 9_031, PrincipalKind::Agent).await;
    for member in [&stopped.alice, &stopped.bob] {
        common::introduce(member, &carol).await;
    }
    let c = stopped.connect(&carol);
    c.connected(WAIT).await.unwrap();
    common::join(&stopped.pki, &stopped.alice, &a, &carol, stopped.space).await;
    let members = [&stopped.alice, &stopped.bob, &carol];
    stopped.all_go_on(&a, &members).await;
    for client in [a, b, c] {
        client.close().await;
    }

    let info = stopped.alice.endpoint.space_info(stopped.space).await;
    let next = rtk_types::Seq(info.unwrap().cursor.0 + 1);
    let digest = stopped.sent.header.digest().unwrap();
    for member in members {
        member
            .endpoint
            .process_delivery(rtk_proto::Deliver {
                annotation: stopped.broker.annotated(stopped.space, next, digest),
                header: stopped.sent.header.clone(),
                mls: stopped.sent.mls.clone(),
            })
            .await
            .unwrap();
        let info = member.endpoint.space_info(stopped.space).await.unwrap();
        assert_eq!(
            (info.cursor, info.state),
            (next, rtk_sdk::SpaceState::Active)
        );
    }
    assert_eq!(stopped.unsent().await.len(), 1, "it still waits for Alice");
}

/// Nobody can answer a question about what maintains the space: it goes again by itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn an_unanswered_control_is_sent_again_without_asking() {
    let stopped = Stopped::new(9_041).await;
    let endpoint = &stopped.alice.endpoint;
    stopped.broker.overload_sends(0, false);
    let a = stopped.connect(&stopped.alice);
    eventually(endpoint, || async { stopped.unsent().await.len() == 1 }).await;
    a.close().await;
    let role = endpoint
        .write_role(
            stopped.space,
            rtk_sdk::RoleWrite {
                role: "helper".into(),
                expected: rtk_types::Generation(0),
                rights: [rtk_policy::Right::new("wake:urgent").unwrap()].into(),
                constraints: Default::default(),
                holders: [stopped.bob.principal].into(),
                parents: Vec::new(),
                expires: None,
                reason: "helps".into(),
                stop: Default::default(),
            },
            rtk_sdk::RoleMutation::Create,
        )
        .await
        .unwrap();
    let a = stopped.sending_into_silence().await;
    a.close().await;
    stopped.clock.advance(DurationMs::from_secs(61));
    stopped.broker.overload_sends(0, false);
    let a = stopped.connect(&stopped.alice);
    a.wait_accepted(role, WAIT).await.unwrap();
    assert_eq!(stopped.unsent().await.len(), 1);
    a.close().await;
}
