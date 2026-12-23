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
            OutboxStatus::Failed(Outcome::OutcomeUnknown { .. })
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
        OutboxStatus::Failed(Outcome::OutcomeUnknown { .. })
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
