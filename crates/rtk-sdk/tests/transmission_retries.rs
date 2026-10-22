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
