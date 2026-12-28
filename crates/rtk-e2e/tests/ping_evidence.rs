//! PRD §§10.3, 10.6 and 19. One test process owns the journal failpoint.
#![cfg(target_os = "linux")]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "../../rtk-webhooks/tests/common/mod.rs"]
mod hooks;

use common::*;
use rtk_broker::wire::{
    AuthorityAck, BurnSubmit, PingHook, PingHookAction, PingHookStatus, SpaceCreate, SpaceCreated,
};
use rtk_env::failpoints::{self, Action};
use rtk_types::{DurationMs, RegistrationId, SpaceId};
use std::{sync::Arc, time::Duration};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ping_waits_for_evidence_and_journals_each_retry() {
    for backend in [Backend::Sqlite, Backend::Postgres] {
        let Some(env) = Env::new(backend).await else {
            continue;
        };
        let clock = Arc::new(rtk_env::ManualClock::new(now()));
        let origin = hooks::network::Origin::start(&env.ca, clock.clone()).await;
        let options = Start {
            member_network: Some(hooks::network::network(&env.ca, &[&origin.url], clock)),
            ..Default::default()
        };
        let broker = env.start(options.clone()).await;
        let owner = env.org.identity();
        let mut client = Client::connect(broker.addr, &env.ca, &owner).await;
        let space = SpaceId::from_bytes(random16());
        let mut policy = rtk_broker::SpacePolicy::new_private(owner.principal);
        policy
            .roles
            .get_mut("owner")
            .unwrap()
            .insert(rtk_policy::Right::new("webhook:register:ping").unwrap());
        open_or_refusal::<SpaceCreated>(
            &client
                .call(&SpaceCreate {
                    space,
                    epoch: 0,
                    policy,
                    retention: None,
                })
                .await,
        )
        .unwrap();
        let registration = RegistrationId::from_bytes(random16());
        let declare = PingHook {
            space,
            action: PingHookAction::Declare {
                registration,
                sink_url: origin.url.clone(),
                expires: now().saturating_add(DurationMs::from_hours(1)),
                signing: Default::default(),
                kind: false,
                wake_granted: false,
            },
        };
        let status: PingHookStatus = open_or_refusal(&client.call(&declare).await).unwrap();
        let challenge = status.challenge.unwrap();
        let uri: http::Uri = challenge.url.parse().unwrap();
        origin
            .tokens
            .lock()
            .unwrap()
            .insert(uri.path().to_owned(), challenge.token);
        let verify = PingHook {
            space,
            action: PingHookAction::Verify(registration),
        };
        let verified: PingHookStatus = open_or_refusal(&client.call(&verify).await).unwrap();
        assert_eq!(verified.state, rtk_webhooks::registration::State::Verified);
        let position = async || {
            env.journal_head(Db::Evidence, rtk_proto::Scope::Space(space))
                .await
                .position
        };
        let before = position().await;
        origin
            .sink
            .queue_reply(rtk_testkit::Reply::DelayedFailure(Duration::from_secs(3)));
        failpoints::set("journal.before_append", Action::Error);
        send_text(&mut client, space, 0, b"activity").await;
        tokio::time::sleep(Duration::from_secs(7)).await;
        failpoints::remove("journal.before_append");
        assert!(origin.sink.deliveries().is_empty());
        assert_eq!(position().await, before);
        origin.sink.wait_for(1, WAIT).await;
        assert_eq!(
            position().await,
            before + 1,
            "started, sink has not answered"
        );
        let posts = origin.sink.wait_for(2, Duration::from_secs(60)).await;
        assert_eq!(posts[0].body, posts[1].body);
        tokio::time::timeout(WAIT, async {
            while position().await < before + 4 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            position().await,
            before + 4,
            "two attempts and two outcomes"
        );
        let inspect = PingHook {
            space,
            action: PingHookAction::Inspect(registration),
        };
        let first = rtk_proto::ReceiptSubject::Ping {
            possible_duplicates: Some(1),
            registration,
            event: posts[1].headers["webhook-id"].to_str().unwrap().into(),
        };
        wait_for_receipt(&mut client, &broker, &inspect, &first).await;

        // Stop after the successful outcome, before advancing the registration.
        failpoints::set("broker.after_ping_evidence", Action::Error);
        send_text(&mut client, space, 0, b"one new delivery").await;
        let all = origin.sink.wait_for(3, WAIT).await;
        let expected = rtk_proto::ReceiptSubject::Ping {
            possible_duplicates: Some(0),
            registration,
            event: all[2].headers["webhook-id"].to_str().unwrap().into(),
        };
        assert_ne!(&first, &expected);
        tokio::time::timeout(WAIT, async {
            while position().await < before + 6 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        let interrupted: PingHookStatus = open_or_refusal(&client.call(&inspect).await).unwrap();
        assert_eq!(
            interrupted.last_delivery.unwrap().statement.subject(),
            &first
        );
        client.close().await;
        broker.stop().await;
        failpoints::remove("broker.after_ping_evidence");
        let broker = env.start(options.clone()).await;
        assert_eq!(broker.mode, rtk_broker::ServingMode::Serving);
        let mut client = Client::connect(broker.addr, &env.ca, &owner).await;
        wait_for_receipt(&mut client, &broker, &inspect, &expected).await;
        assert_eq!(origin.sink.deliveries().len(), 3);
        assert_eq!(position().await, before + 6);

        // The first POST reached the sink but the worker stopped before recording
        // its outcome or incrementing the registration's failure count.
        failpoints::set("broker.after_ping_send", Action::Error);
        origin.sink.queue_reply(rtk_testkit::Reply::Fail(503));
        let sent = send_text(&mut client, space, 0, b"temporary activity").await;
        let interrupted = origin.sink.wait_for(4, WAIT).await;
        let burned_id = &interrupted[3].headers["webhook-id"];
        let request = rtk_proto::Signed::sign(
            rtk_proto::BurnRequest {
                target: sent.annotation.statement.message_ref(),
                requester: owner.device,
                requested_at: now(),
            },
            &owner.key,
        )
        .unwrap();
        open_or_refusal::<AuthorityAck>(&client.call(&BurnSubmit { request }).await).unwrap();
        client.close().await;
        broker.stop().await;
        failpoints::remove("broker.after_ping_send");
        assert_eq!(position().await, before + 7, "only Started survived");

        // A new delivery proves the worker resumed. It cannot justify sending
        // the old event, even when it is visible on the same log page.
        let broker = env.start(options).await;
        let mut client = Client::connect(broker.addr, &env.ca, &owner).await;
        send_text(&mut client, space, 0, b"later activity").await;
        let resumed = origin.sink.wait_for(5, WAIT).await;
        let next_id = &resumed[4].headers["webhook-id"];
        assert_ne!(next_id, burned_id);
        let next = rtk_proto::ReceiptSubject::Ping {
            possible_duplicates: Some(0),
            registration,
            event: next_id.to_str().unwrap().into(),
        };
        wait_for_receipt(&mut client, &broker, &inspect, &next).await;
        assert_eq!(position().await, before + 9, "no retry of the burned ping");
        assert_eq!(origin.sink.deliveries().len(), 5);
        client.close().await;
        broker.stop().await;
    }
}

async fn wait_for_receipt(
    client: &mut Client,
    broker: &TestBroker,
    inspect: &PingHook,
    expected: &rtk_proto::ReceiptSubject,
) {
    tokio::time::timeout(WAIT, async {
        loop {
            let status: PingHookStatus = open_or_refusal(&client.call(inspect).await).unwrap();
            if let Some(signed) = status.last_delivery {
                let receipt = signed.verify(&broker.key).unwrap();
                assert_eq!(receipt.kind(), rtk_proto::ReceiptKind::WebhookDelivered);
                assert_eq!(receipt.issuer(), rtk_proto::Issuer::Broker(broker.id));
                if receipt.subject() == expected {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("signed receipt for the delivered event");
}
