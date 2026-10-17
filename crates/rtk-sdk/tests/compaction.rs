//! Checkpoint-authorized endpoint compaction through public SDK operations (PRD §8.6).
mod common;
use common::{Member, WAIT};
use rtk_policy::SpaceTemplate;
use rtk_proto::{Payload, PrincipalKind, TextPayload};
use rtk_sdk::{BrokerClient, Compose, SpaceKind};
use rtk_types::{Generation, HasOutcome, Outcome};

#[tokio::test]
async fn ceiling_proofs_wait_for_missing_policy_but_impossible_generations_contradict() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 19103, PrincipalKind::Human).await;
    let client = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let outbox = alice
        .endpoint
        .send_text(space, thread, "policy context must be authenticated".into())
        .await
        .unwrap();
    client.wait_accepted(outbox, WAIT).await.unwrap();
    let target = alice.endpoint.sent_ref(outbox).await.unwrap();
    let delivered = broker
        .log(space)
        .await
        .into_iter()
        .find(|item| item.annotation.statement.seq == target.seq)
        .unwrap();
    assert_eq!(delivered.header.statement.policy_generation, Generation(1));
    for (generation, outcome, state) in [
        (
            Generation(2),
            Outcome::PolicyInputStale,
            rtk_sdk::SpaceState::Active,
        ),
        (
            Generation(0),
            Outcome::PolicyDenied,
            rtk_sdk::SpaceState::Contradicted,
        ),
    ] {
        let tombstone = rtk_proto::Signed::sign(
            rtk_proto::Tombstone {
                seq: target.seq,
                signed_header: delivered.header.clone(),
                burn_authorization: rtk_proto::BurnAuthorization::Ceiling {
                    policy_generation: generation,
                },
                time: pki.now(),
            },
            &pki.broker,
        )
        .unwrap();
        let event = rtk_proto::AuthorityEvent::Burn(tombstone.statement.notice().unwrap());
        let entry = rtk_proto::JournalEntry::after(
            &rtk_proto::JournalHead::genesis(rtk_proto::Scope::Space(space)),
            Generation(1),
            event.dedup_key().unwrap(),
            rtk_codec::to_vec(&event).unwrap(),
        )
        .unwrap();
        let head = rtk_proto::Signed::sign(
            rtk_retention::feed::BurnFeedHead {
                space,
                journal: rtk_proto::FeedHead {
                    position: entry.position(),
                    hash: entry.hash().0,
                },
                through: target.seq,
                at: pki.now(),
            },
            &pki.broker,
        )
        .unwrap();
        assert_eq!(
            alice
                .endpoint
                .apply_burn_feed(
                    space,
                    vec![rtk_sdk::BurnFeedEntry {
                        entry,
                        tombstone: Some(tombstone),
                        annotation: Some(delivered.annotation.clone()),
                    }],
                    head,
                )
                .await
                .unwrap_err()
                .outcome(),
            outcome,
        );
        assert_eq!(alice.endpoint.space_info(space).await.unwrap().state, state);
    }
    client.close().await;
}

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

#[tokio::test]
async fn offline_ceiling_burn_uses_its_authenticated_policy_generation_after_a_later_hold_and_restart()
 {
    use rtk_types::{DurationMs, RetentionClass};
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(rtk_env::Clock::now(
        &rtk_env::SystemClock,
    )));
    let pki = common::Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    let mut alice = Member::enroll(&pki, 19104, PrincipalKind::Human).await;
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
                retention: RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_secs(60))),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    client.wait_accepted(change, WAIT).await.unwrap();
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send_text(space, thread, "offline at the ceiling".into())
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    let target = alice.endpoint.sent_ref(id).await.unwrap();
    let delivered = broker
        .log(space)
        .await
        .into_iter()
        .find(|item| item.annotation.statement.seq == target.seq)
        .unwrap();
    assert_eq!(delivered.header.statement.policy_generation, Generation(2));
    clock.advance(DurationMs::from_secs(60));
    let burned_at = pki.now();
    let (hold, _) = alice
        .endpoint
        .change_space_policy(
            space,
            Generation(2),
            rtk_sdk::space_management::PolicyChange {
                retention: RetentionClass::new(
                    DurationMs::from_secs(120),
                    Some(DurationMs::from_secs(120)),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    client.wait_accepted(hold, WAIT).await.unwrap();
    client.close().await;
    alice.reopen(&pki).await;
    assert_eq!(
        alice
            .endpoint
            .managed_policy(space)
            .await
            .unwrap()
            .generation,
        Generation(3)
    );
    let tombstone = rtk_proto::Signed::sign(
        rtk_proto::Tombstone {
            seq: target.seq,
            signed_header: delivered.header,
            burn_authorization: rtk_proto::BurnAuthorization::Ceiling {
                policy_generation: Generation(2),
            },
            time: burned_at,
        },
        &pki.broker,
    )
    .unwrap();
    let event = rtk_proto::AuthorityEvent::Burn(tombstone.statement.notice().unwrap());
    let entry = rtk_proto::JournalEntry::after(
        &rtk_proto::JournalHead::genesis(rtk_proto::Scope::Space(space)),
        Generation(1),
        event.dedup_key().unwrap(),
        rtk_codec::to_vec(&event).unwrap(),
    )
    .unwrap();
    let head = rtk_proto::Signed::sign(
        rtk_retention::feed::BurnFeedHead {
            space,
            journal: rtk_proto::FeedHead {
                position: entry.position(),
                hash: entry.hash().0,
            },
            through: target.seq,
            at: pki.now(),
        },
        &pki.broker,
    )
    .unwrap();
    alice
        .endpoint
        .apply_burn_feed(
            space,
            vec![rtk_sdk::BurnFeedEntry {
                entry,
                tombstone: Some(tombstone),
                annotation: Some(delivered.annotation),
            }],
            head,
        )
        .await
        .unwrap();
    assert_eq!(
        alice.endpoint.space_info(space).await.unwrap().state,
        rtk_sdk::SpaceState::Active
    );
    assert!(matches!(
        alice.endpoint.body(target).await.unwrap_err().outcome(),
        Outcome::TargetBurned
    ));
}
