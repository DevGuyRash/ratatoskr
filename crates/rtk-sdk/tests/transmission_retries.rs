//! PRD §10.1: the real client retains bounded send attempts across reconnects and restart.
mod common;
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
    member
        .endpoint
        .handling_policy(policy(4, DurationMs::from_mins(1)))
        .await
        .unwrap();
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
    let id = member
        .endpoint
        .send_text(source, thread, "unaccepted message".into())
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
    broker.overload_sends(100, false);
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    for expected in 2..=4 {
        clock.advance(DurationMs::from_secs(4));
        client.flush();
        eventually(&member.endpoint, || async {
            broker.send_attempts() >= expected
        })
        .await;
    }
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
    member
        .endpoint
        .handling_policy(policy(100, DurationMs::from_secs(1)))
        .await
        .unwrap();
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
