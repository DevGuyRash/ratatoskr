//! Checkpoint-authorized endpoint compaction through public SDK operations (PRD §8.6).
mod common;
use common::{Member, WAIT};
use rtk_policy::SpaceTemplate;
use rtk_proto::{Payload, PrincipalKind, TextPayload};
use rtk_sdk::{BrokerClient, Compose, SpaceKind};
use rtk_types::{Generation, HasOutcome, Outcome};

#[tokio::test]
async fn compaction_requires_all_member_signatures_and_preserves_later_chain_verification() {
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(rtk_env::Clock::now(
        &rtk_env::SystemClock,
    )));
    let pki = common::Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 19101, PrincipalKind::Human).await;
    let client = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let (change, _) = alice
        .endpoint
        .change_space_policy(
            space,
            Generation(1),
            rtk_sdk::space_management::PolicyChange {
                retention_options: Some(rtk_sdk::space_management::RetentionOptions {
                    allowed_triggers: Default::default(),
                    compact_tombstones: true,
                    force_mls_update: false,
                    reporting: true,
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    client.wait_accepted(change, WAIT).await.unwrap();
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    for (position, text) in [(2, "first compacted range"), (3, "second compacted range")] {
        let outbox = alice
            .endpoint
            .send(Compose::new(
                space,
                thread,
                Payload::Text(TextPayload {
                    text: text.into(),
                    supersedes: None,
                }),
            ))
            .await
            .unwrap();
        client.wait_accepted(outbox, WAIT).await.unwrap();
        let target = alice.endpoint.sent_ref(outbox).await.unwrap();
        if position == 3 {
            clock.advance(rtk_types::DurationMs::from_secs(10));
        }
        let feed = pki.global_burn(&broker, &alice, target, position).await;
        alice.endpoint.apply_feeds(feed).await.unwrap();
        if position == 2 {
            let (hold, _) = alice
                .endpoint
                .change_space_policy(
                    space,
                    Generation(2),
                    rtk_sdk::space_management::PolicyChange {
                        retention: rtk_types::RetentionClass::new(
                            rtk_types::DurationMs::from_secs(10),
                            None,
                        ),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            client.wait_accepted(hold, WAIT).await.unwrap();
            clock.advance(rtk_types::DurationMs::from_secs(10));
        }
        let checkpoint = alice.endpoint.chain_checkpoint(space).await.unwrap();
        assert_eq!(
            alice
                .endpoint
                .compact_tombstones(space, vec![])
                .await
                .unwrap_err()
                .outcome(),
            Outcome::PolicyInputStale
        );
        assert!(
            alice
                .endpoint
                .history_entry(target)
                .await
                .unwrap()
                .is_some(),
            "an incomplete checkpoint cannot remove the signed header"
        );
        assert_eq!(
            alice
                .endpoint
                .compact_tombstones(space, vec![checkpoint])
                .await
                .unwrap(),
            1
        );
        assert!(
            alice
                .endpoint
                .history_entry(target)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            alice.endpoint.body(target).await.unwrap_err().outcome(),
            Outcome::TargetBurned
        );
    }
    client.close().await;
}

#[tokio::test]
async fn a_message_override_expires_while_the_endpoint_is_disconnected() {
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(rtk_env::Clock::now(
        &rtk_env::SystemClock,
    )));
    let pki = common::Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 19102, PrincipalKind::Human).await;
    let client = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let mut compose = Compose::new(
        space,
        thread,
        Payload::Text(TextPayload {
            text: "one second lifetime".into(),
            supersedes: None,
        }),
    );
    compose.retention = rtk_types::RetentionClass::new(
        rtk_types::DurationMs::ZERO,
        Some(rtk_types::DurationMs::from_secs(1)),
    );
    let outbox = alice.endpoint.send(compose).await.unwrap();
    client.wait_accepted(outbox, WAIT).await.unwrap();
    let target = alice.endpoint.sent_ref(outbox).await.unwrap();
    assert!(alice.endpoint.body(target).await.is_ok());
    client.close().await;
    clock.advance(rtk_types::DurationMs::from_secs(1));
    assert_eq!(
        alice.endpoint.body(target).await.unwrap_err().outcome(),
        Outcome::TargetBurned
    );
}
