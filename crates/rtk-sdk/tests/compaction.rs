//! Checkpoint-authorized endpoint compaction through public SDK operations (PRD §8.6).
mod common;
#[path = "common/world.rs"]
mod world;
use common::{Member, WAIT};
use rtk_policy::SpaceTemplate;
use rtk_proto::{Payload, PrincipalKind, TextPayload};
use rtk_sdk::{BrokerClient, Compose, SpaceKind};
use rtk_types::{Generation, HasOutcome, Outcome};

/// Policy history changes with the policy generation, never ordinary send/receive state (§8.3).
#[tokio::test]
async fn envelope_history_is_written_only_when_the_policy_generation_changes() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 19112, PrincipalKind::Human).await;
    let client = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send_text(space, thread, "initial generation".into())
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    let store = rtk_store::EndpointStore::open(&alice.db).unwrap();
    store.with_txn(|tx| {
        tx.execute_batch("CREATE TABLE envelope_writes(value INTEGER); CREATE TRIGGER envelope_insert AFTER INSERT ON sdk_records WHEN NEW.kind='retention-envelope-history' BEGIN INSERT INTO envelope_writes VALUES(1); END; CREATE TRIGGER envelope_update AFTER UPDATE ON sdk_records WHEN NEW.kind='retention-envelope-history' BEGIN INSERT INTO envelope_writes VALUES(1); END;").unwrap();
        Ok(())
    }).unwrap();
    let writes = || {
        store
            .with_txn(|tx| {
                Ok(tx
                    .query_row("SELECT count(*) FROM envelope_writes", [], |row| {
                        row.get::<_, i64>(0)
                    })
                    .unwrap())
            })
            .unwrap()
    };
    for _ in 0..2 {
        let id = alice
            .endpoint
            .send_text(space, thread, "unchanged policy".into())
            .await
            .unwrap();
        client.wait_accepted(id, WAIT).await.unwrap();
        alice
            .endpoint
            .body(alice.endpoint.sent_ref(id).await.unwrap())
            .await
            .unwrap();
    }
    assert_eq!(
        writes(),
        0,
        "ordinary space state writes must not rewrite envelope history"
    );
    let (id, generation) = alice
        .endpoint
        .change_space_policy(
            space,
            Generation(1),
            rtk_sdk::space_management::PolicyChange {
                retention: Some(
                    rtk_types::RetentionClass::new(
                        rtk_types::DurationMs::ZERO,
                        Some(rtk_types::DurationMs::from_days(7)),
                    )
                    .unwrap(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    common::eventually(&alice.endpoint, || async {
        alice
            .endpoint
            .space_info(space)
            .await
            .unwrap()
            .policy_generation
            == generation
    })
    .await;
    assert_eq!(
        writes(),
        2,
        "a generation change preserves the old and new authenticated envelopes"
    );
    let id = alice
        .endpoint
        .send_text(space, thread, "new generation".into())
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    assert_eq!(writes(), 2);
    let generations = store.with_txn(|tx| {
        let mut query = tx.prepare("SELECT value FROM sdk_records WHERE kind='retention-envelope-history' ORDER BY key").unwrap();
        Ok(query.query_map([], |row| row.get::<_, Vec<u8>>(0)).unwrap().map(|bytes| rtk_codec::from_slice::<rtk_retention::policy::Envelope>(&bytes.unwrap()).unwrap().generation).collect::<Vec<_>>())
    }).unwrap();
    assert_eq!(generations, vec![Generation(1), generation]);
    client.close().await;
}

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
async fn the_only_member_compacts_what_burned_and_goes_on() {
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
        assert_eq!(alice.endpoint.compact_tombstones().await.unwrap(), 1);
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

/// Public client synchronization isolates a failed space and advances a legacy feed cursor
/// without treating a broker notice as permission to erase a held copy (PRD §8.5–§8.6).
#[tokio::test]
async fn native_burn_sync_continues_after_a_space_error_and_advances_past_proofless_legacy_burns() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let mut alice = Member::enroll(&pki, 19105, PrincipalKind::Human).await;
    let client = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let one = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let two = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let (bad, good) = if one < two { (one, two) } else { (two, one) };
    assert_ne!(bad, good);
    assert_eq!(
        alice.endpoint.space_info(bad).await.unwrap().state,
        rtk_sdk::SpaceState::Active
    );
    let thread = alice.endpoint.space_info(good).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send_text(good, thread, "proofless notice is metadata".into())
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    let target = alice.endpoint.sent_ref(id).await.unwrap();
    let notice = rtk_proto::BurnNotice {
        space: good,
        seq: target.seq,
        header_digest: target.header_digest,
        trigger_class: rtk_proto::BurnTriggerClass::Explicit,
        authorization_ref: [93; 32],
    };
    let event = rtk_proto::AuthorityEvent::Burn(notice.clone());
    let entry = rtk_proto::JournalEntry::after(
        &rtk_proto::JournalHead::genesis(rtk_proto::Scope::Space(good)),
        Generation(1),
        event.dedup_key().unwrap(),
        rtk_codec::to_vec(&event).unwrap(),
    )
    .unwrap();
    let head = rtk_proto::Signed::sign(
        rtk_retention::feed::BurnFeedHead {
            space: good,
            journal: rtk_proto::FeedHead {
                position: 1,
                hash: entry.hash().0,
            },
            through: target.seq,
            at: pki.now(),
        },
        &pki.broker,
    )
    .unwrap();
    // Model the old persisted raw-journal cursor through the public adapter. A private
    // projection must replay once, preserve the old rollback floor and survive restart.
    alice
        .endpoint
        .apply_burn_feed(
            good,
            vec![rtk_sdk::BurnFeedEntry {
                entry: entry.clone(),
                tombstone: None,
                annotation: None,
            }],
            head.clone(),
        )
        .await
        .unwrap();
    broker.burn_sync_page(bad, Err(Outcome::PolicyInputStale));
    broker.burn_sync_page(
        good,
        Ok(rtk_broker::burn_feed::Page {
            query: rtk_broker::burn_feed::Query {
                witnessed: None,
                space: good,
                after: 0,
                nonce: [0; 32],
            },
            entries: Vec::new(),
            head: rtk_proto::Signed::sign(
                rtk_retention::feed::BurnFeedHead {
                    journal: rtk_proto::FeedHead {
                        position: 0,
                        hash: [0; 32],
                    },
                    through: rtk_types::Seq(target.seq.0 + 1),
                    ..head.statement.clone()
                },
                &pki.broker,
            )
            .unwrap(),
        }),
    );
    client.synchronize_burns().await.unwrap();
    client.close().await;
    alice.reopen(&pki).await;
    let client = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    client.synchronize_burns().await.unwrap();
    let mut private_head = head.statement.clone();
    private_head.journal.hash = [96; 32];
    broker.burn_sync_page(
        good,
        Ok(rtk_broker::burn_feed::Page {
            query: rtk_broker::burn_feed::Query {
                witnessed: None,
                space: good,
                after: 0,
                nonce: [0; 32],
            },
            entries: vec![
                rtk_proto::Signed::sign(
                    rtk_retention::feed::BurnFeedRecord {
                        head: rtk_proto::JournalHead {
                            hash: rtk_proto::EntryHash([96; 32]),
                            ..entry.head()
                        },
                        prev_hash: entry.prev_hash(),
                        notice: Some(notice),
                        proof: None,
                        compacted: None,
                    },
                    &pki.broker,
                )
                .unwrap(),
            ],
            head: rtk_proto::Signed::sign(private_head, &pki.broker).unwrap(),
        }),
    );
    client.synchronize_burns().await.unwrap();
    client.synchronize_burns().await.unwrap();
    assert_eq!(
        broker.burn_sync_query(good).unwrap().after,
        1,
        "the next request resumes after the legacy entry despite the other space's failure"
    );
    assert!(
        alice.endpoint.body(target).await.is_ok(),
        "a proofless notice cannot authorize deleting held content"
    );
    assert_eq!(
        alice.endpoint.space_info(bad).await.unwrap().state,
        rtk_sdk::SpaceState::Active
    );
    client.close().await;
}

#[tokio::test]
async fn direct_burn_replay_advances_proofless_legacy_notices_without_deleting_held_content() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 19108, PrincipalKind::Human).await;
    let client = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send_text(space, thread, "legacy proof is unavailable".into())
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    let target = alice.endpoint.sent_ref(id).await.unwrap();
    client.close().await;
    let event = rtk_proto::AuthorityEvent::Burn(rtk_proto::BurnNotice {
        space,
        seq: target.seq,
        header_digest: target.header_digest,
        trigger_class: rtk_proto::BurnTriggerClass::Explicit,
        authorization_ref: [94; 32],
    });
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
                tombstone: None,
                annotation: None,
            }],
            head.clone(),
        )
        .await
        .unwrap();
    // An empty follow-up pass at the same signed head proves that the cursor advanced.
    alice
        .endpoint
        .apply_burn_feed(space, Vec::new(), head)
        .await
        .unwrap();
    assert!(alice.endpoint.body(target).await.is_ok());
    assert_eq!(
        alice.endpoint.space_info(space).await.unwrap().state,
        rtk_sdk::SpaceState::Active
    );
}

/// A broker-signed final head cannot disagree with its signed record at the same position.
/// Native replay must apply the same sticky fork response as the direct adapter (§7.7, §8.5).
#[tokio::test]
async fn native_burn_head_forks_stop_only_the_affected_space_and_survive_restart() {
    use rtk_proto::{EntryHash, FeedHead, JournalHead, Scope, Signed};
    use rtk_retention::feed::{BurnFeedHead, BurnFeedRecord};
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let mut alice = Member::enroll(&pki, 19111, PrincipalKind::Human).await;
    let client = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let one = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let two = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let (bad, good) = if one < two { (one, two) } else { (two, one) };
    for (space, record_hash, final_hash) in
        [(bad, [111; 32], [112; 32]), (good, [113; 32], [113; 32])]
    {
        broker.burn_sync_page(
            space,
            Ok(rtk_broker::burn_feed::Page {
                query: rtk_broker::burn_feed::Query {
                    witnessed: None,
                    space,
                    after: 0,
                    nonce: [0; 32],
                },
                entries: vec![
                    Signed::sign(
                        BurnFeedRecord {
                            head: JournalHead {
                                scope: Scope::Space(space),
                                position: 1,
                                generation: Generation(1),
                                hash: EntryHash(record_hash),
                            },
                            prev_hash: EntryHash::GENESIS,
                            notice: None,
                            proof: None,
                            compacted: None,
                        },
                        &pki.broker,
                    )
                    .unwrap(),
                ],
                head: Signed::sign(
                    BurnFeedHead {
                        space,
                        journal: FeedHead {
                            position: 1,
                            hash: final_hash,
                        },
                        through: rtk_types::Seq(1),
                        at: pki.now(),
                    },
                    &pki.broker,
                )
                .unwrap(),
            }),
        );
    }
    client.synchronize_burns().await.unwrap();
    client.synchronize_burns().await.unwrap();
    assert_eq!(broker.burn_sync_query(good).unwrap().after, 1);
    assert_eq!(
        alice.endpoint.space_info(bad).await.unwrap().state,
        rtk_sdk::SpaceState::Contradicted
    );
    assert_eq!(
        alice.endpoint.space_info(good).await.unwrap().state,
        rtk_sdk::SpaceState::Active
    );
    for space in [bad, good] {
        broker.replay_evidence(&alice.endpoint, space).await;
    }
    alice.endpoint.apply_feeds(pki.feeds(2)).await.unwrap();
    alice.endpoint.complete_resync().await.unwrap();
    assert!(!alice.endpoint.resync_pending().await.unwrap());
    let bad_thread = alice.endpoint.space_info(bad).await.unwrap().main_thread;
    assert!(
        alice
            .endpoint
            .send_text(bad, bad_thread, "must remain stopped".into())
            .await
            .is_err()
    );
    let good_thread = alice.endpoint.space_info(good).await.unwrap().main_thread;
    let sent = alice
        .endpoint
        .send_text(good, good_thread, "other spaces keep working".into())
        .await
        .unwrap();
    client.wait_accepted(sent, WAIT).await.unwrap();
    client.close().await;
    alice.reopen(&pki).await;
    assert_eq!(
        alice.endpoint.space_info(bad).await.unwrap().state,
        rtk_sdk::SpaceState::Contradicted
    );
    assert!(
        alice
            .endpoint
            .send_text(bad, bad_thread, "still stopped after restart".into())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn a_verified_burn_survives_later_withdrawal_of_the_requesters_burn_right() {
    verified_burn_after_authority_change(false, false).await;
}

/// Offline automatic burns use the authenticated sender history; an explicit request still
/// needs active authority. Targets from before the receiver joined are notice-only (§8.5–§8.6).
#[tokio::test]
async fn first_seen_automatic_burns_survive_sender_retirement_and_prejoin_targets_do_not_block() {
    use rtk_crypto::KeyStore;
    use rtk_proto::{AuthorityEvent, BurnAuthorization, JournalEntry, JournalHead, Scope, Signed};
    use rtk_retention::feed::BurnFeedHead;
    use rtk_types::{BurnClass, BurnTrigger, DurationMs, RetentionClass};
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(rtk_env::Clock::now(
        &rtk_env::SystemClock,
    )));
    let pki = common::Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 19109, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 19110, PrincipalKind::Human).await;
    common::introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = bob
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let (change, generation) = bob
        .endpoint
        .change_space_policy(
            space,
            Generation(1),
            rtk_sdk::space_management::PolicyChange {
                retention: RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_hours(1))),
                retention_options: Some(rtk_sdk::space_management::RetentionOptions {
                    allowed_triggers: [rtk_sdk::space_management::TriggerKind::AfterDuration]
                        .into(),
                    compact_tombstones: false,
                    force_mls_update: false,
                    reporting: true,
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    b.wait_accepted(change, WAIT).await.unwrap();
    assert_eq!(generation, Generation(2));
    let thread = bob.endpoint.space_info(space).await.unwrap().main_thread;
    let mut targets = Vec::new();
    for (index, text) in ["before join", "ceiling", "time trigger", "still live"]
        .into_iter()
        .enumerate()
    {
        if index == 1 {
            common::join(&pki, &bob, &b, &alice, space).await;
        }
        let mut compose = Compose::new(
            space,
            thread,
            Payload::Text(TextPayload {
                text: text.into(),
                supersedes: None,
            }),
        );
        if index < 2 {
            compose.retention =
                RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_secs(60)));
        } else if index == 2 {
            compose.burn = Some(rtk_proto::HeaderBurnClass {
                triggers: BurnClass::new([BurnTrigger::AfterDuration {
                    after: DurationMs::from_secs(60),
                }]),
                hide_until_floor: false,
            });
        }
        let id = bob.endpoint.send(compose).await.unwrap();
        b.wait_accepted(id, WAIT).await.unwrap();
        let target = bob.endpoint.sent_ref(id).await.unwrap();
        if index != 0 {
            common::eventually(&alice.endpoint, || async {
                alice
                    .endpoint
                    .history_entry(target)
                    .await
                    .unwrap()
                    .is_some()
            })
            .await;
        }
        targets.push(target);
    }
    assert!(
        alice
            .endpoint
            .history_entry(targets[0])
            .await
            .unwrap()
            .is_none()
    );
    let log = broker.log(space).await;
    a.close().await;
    b.close().await;
    clock.advance(DurationMs::from_secs(60));
    let sender_key = bob
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    alice
        .endpoint
        .record_device_removal(
            Signed::sign(
                rtk_identity::DeviceSetRemoval {
                    ground: None,
                    principal: bob.principal,
                    device: bob.device,
                    removed_at: pki.now(),
                },
                &sender_key,
            )
            .unwrap(),
            sender_key.verifying_key(),
        )
        .await
        .unwrap();
    let mut journal = JournalHead::genesis(Scope::Space(space));
    let mut entries = Vec::new();
    for (index, target) in targets.iter().take(3).enumerate() {
        let delivered = log
            .iter()
            .find(|item| item.annotation.statement.message_ref() == *target)
            .unwrap();
        let authorization = if index == 2 {
            BurnAuthorization::TimeBased {
                sequenced_at: delivered.annotation.statement.delivered_at,
                fired_at: pki.now(),
            }
        } else {
            BurnAuthorization::Ceiling {
                policy_generation: generation,
            }
        };
        let tombstone = Signed::sign(
            rtk_proto::Tombstone {
                seq: target.seq,
                signed_header: delivered.header.clone(),
                burn_authorization: authorization,
                time: pki.now(),
            },
            &pki.broker,
        )
        .unwrap();
        let event = AuthorityEvent::Burn(tombstone.statement.notice().unwrap());
        let entry = JournalEntry::after(
            &journal,
            Generation(1),
            event.dedup_key().unwrap(),
            rtk_codec::to_vec(&event).unwrap(),
        )
        .unwrap();
        journal = entry.head();
        entries.push(rtk_sdk::BurnFeedEntry {
            entry,
            tombstone: Some(tombstone),
            annotation: Some(delivered.annotation.clone()),
        });
    }
    let head = Signed::sign(
        BurnFeedHead {
            space,
            journal: rtk_proto::FeedHead {
                position: journal.position,
                hash: journal.hash.0,
            },
            through: targets[3].seq,
            at: pki.now(),
        },
        &pki.broker,
    )
    .unwrap();
    alice
        .endpoint
        .apply_burn_feed(space, entries, head.clone())
        .await
        .unwrap();
    for target in targets.iter().skip(1).take(2) {
        assert_eq!(
            alice.endpoint.body(*target).await.unwrap_err().outcome(),
            Outcome::TargetBurned
        );
    }
    let delivered = log
        .iter()
        .find(|item| item.annotation.statement.message_ref() == targets[3])
        .unwrap();
    let request = Signed::sign(
        rtk_proto::BurnRequest {
            target: targets[3],
            requester: bob.device,
            requested_at: pki.now(),
        },
        &sender_key,
    )
    .unwrap();
    let tombstone = Signed::sign(
        rtk_proto::Tombstone {
            seq: targets[3].seq,
            signed_header: delivered.header.clone(),
            burn_authorization: BurnAuthorization::Explicit(request),
            time: pki.now(),
        },
        &pki.broker,
    )
    .unwrap();
    let event = AuthorityEvent::Burn(tombstone.statement.notice().unwrap());
    let entry = JournalEntry::after(
        &journal,
        Generation(1),
        event.dedup_key().unwrap(),
        rtk_codec::to_vec(&event).unwrap(),
    )
    .unwrap();
    let rejected_head = Signed::sign(
        BurnFeedHead {
            journal: rtk_proto::FeedHead {
                position: entry.position(),
                hash: entry.hash().0,
            },
            ..head.statement.clone()
        },
        &pki.broker,
    )
    .unwrap();
    assert!(
        alice
            .endpoint
            .apply_burn_feed(
                space,
                vec![rtk_sdk::BurnFeedEntry {
                    entry,
                    tombstone: Some(tombstone),
                    annotation: Some(delivered.annotation.clone()),
                }],
                rejected_head
            )
            .await
            .is_err()
    );
    assert!(alice.endpoint.body(targets[3]).await.is_ok());
    alice
        .endpoint
        .apply_burn_feed(space, Vec::new(), head)
        .await
        .unwrap();
    assert_eq!(
        alice.endpoint.space_info(space).await.unwrap().state,
        rtk_sdk::SpaceState::Active
    );
}

#[tokio::test]
async fn a_verified_burn_survives_retirement_of_its_original_signing_device() {
    verified_burn_after_authority_change(true, false).await;
}

#[tokio::test]
async fn pre_upgrade_burns_replay_after_rights_withdrawal() {
    verified_burn_after_authority_change(false, true).await;
}

#[tokio::test]
async fn pre_upgrade_burns_replay_after_sender_retirement() {
    verified_burn_after_authority_change(true, true).await;
}

/// Reconnect must preserve an already verified authorization, while a new proof is checked
/// against active authority (PRD §8.3, §8.6). The verifier reads existing identity history.
async fn verified_burn_after_authority_change(retire_sender: bool, pre_upgrade: bool) {
    use rtk_crypto::KeyStore;
    use rtk_proto::{
        AuthorityEvent, BurnAuthorization, BurnRequest, JournalEntry, JournalHead, Scope, Signed,
        Tombstone,
    };
    use rtk_retention::feed::{BurnFeedHead, BurnFeedRecord};
    use rtk_sdk::Erasure;
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let mut alice = Member::enroll(&pki, 19106, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 19107, PrincipalKind::Human).await;
    common::introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    common::join(&pki, &alice, &a, &bob, space).await;
    let (change, generation) = alice
        .endpoint
        .change_space_policy(
            space,
            Generation(1),
            rtk_sdk::space_management::PolicyChange {
                retention_options: Some(rtk_sdk::space_management::RetentionOptions {
                    allowed_triggers: Default::default(),
                    compact_tombstones: false,
                    force_mls_update: false,
                    reporting: true,
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    a.wait_accepted(change, WAIT).await.unwrap();
    common::eventually(&bob.endpoint, || async {
        bob.endpoint.managed_policy(space).await.unwrap().generation == generation
    })
    .await;
    // Moderation is explicitly granted; creating the space does not imply a burn right.
    let mut rights = alice
        .endpoint
        .authority_view(space, alice.principal)
        .await
        .unwrap()
        .rights;
    rights.insert(rtk_policy::Right::new("burn").unwrap());
    let grant = alice
        .endpoint
        .publish_authority(
            space,
            alice.principal,
            rtk_sdk::AuthorityRules {
                rights: Some(rights),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    a.wait_accepted(grant, WAIT).await.unwrap();
    common::eventually(&alice.endpoint, || async {
        alice
            .endpoint
            .authority_view(space, alice.principal)
            .await
            .unwrap()
            .rights
            .contains(&rtk_policy::Right::new("burn").unwrap())
    })
    .await;
    let thread = bob.endpoint.space_info(space).await.unwrap().main_thread;
    let mut targets = Vec::new();
    for text in [
        "already authorized burn",
        "new burn still needs current authority",
    ] {
        let id = bob
            .endpoint
            .send_text(space, thread, text.into())
            .await
            .unwrap();
        b.wait_accepted(id, WAIT).await.unwrap();
        let target = bob.endpoint.sent_ref(id).await.unwrap();
        common::eventually(&alice.endpoint, || async {
            alice
                .endpoint
                .history_entry(target)
                .await
                .unwrap()
                .is_some()
        })
        .await;
        targets.push(target);
    }
    let feeds = pki.global_burn(&broker, &alice, targets[0], 2).await;
    let tombstone = feeds.statement.tombstones[0].clone();
    alice.endpoint.apply_feeds(feeds).await.unwrap();
    let log = broker.log(space).await;
    let delivered = log
        .iter()
        .find(|item| item.annotation.statement.message_ref() == targets[0])
        .unwrap();
    if retire_sender {
        let key = bob
            .keystore
            .signing_key(rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap();
        let removal = Signed::sign(
            rtk_identity::DeviceSetRemoval {
                ground: None,
                principal: bob.principal,
                device: bob.device,
                removed_at: pki.now(),
            },
            &key,
        )
        .unwrap();
        alice
            .endpoint
            .record_device_removal(removal, key.verifying_key())
            .await
            .unwrap();
    } else {
        let mut rights = alice
            .endpoint
            .authority_view(space, alice.principal)
            .await
            .unwrap()
            .rights;
        assert!(rights.remove(&rtk_policy::Right::new("burn").unwrap()));
        let change = alice
            .endpoint
            .publish_authority(
                space,
                alice.principal,
                rtk_sdk::AuthorityRules {
                    rights: Some(rights),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        a.wait_accepted(change, WAIT).await.unwrap();
        assert!(
            !alice
                .endpoint
                .authority_view(space, alice.principal)
                .await
                .unwrap()
                .rights
                .contains(&rtk_policy::Right::new("burn").unwrap())
        );
    }
    let a = if pre_upgrade {
        a.close().await;
        // The previous implementation persisted the verified tombstone and erasure, but
        // did not retain this policy-generation reference. Reopen that exact store (§8.6).
        rtk_store::EndpointStore::open(&alice.db)
            .unwrap()
            .with_txn(|tx| {
                assert_eq!(
                    tx.execute(
                        "DELETE FROM sdk_records WHERE kind='burn-policy-generation'",
                        []
                    )
                    .unwrap(),
                    1
                );
                Ok(())
            })
            .unwrap();
        alice.reopen(&pki).await;
        let client = BrokerClient::start(alice.endpoint.clone(), broker.connector());
        client.connected(WAIT).await.unwrap();
        client
    } else {
        a
    };
    if pre_upgrade {
        // The native session can replay the same proof before the ordered feed refresh.
        let info = alice.endpoint.space_info(space).await.unwrap();
        let burn = rtk_broker::wire::Notice::Burn(tombstone.statement.notice().unwrap());
        let annotation = Signed::sign(
            rtk_proto::DeliveryAnnotation {
                wake_window: None,
                readmitted: None,
                proven_parent: None,
                request_hop_limit: None,
                claim_exhausted: false,
                space,
                seq: rtk_types::Seq(info.cursor.0 + 1),
                generation: delivered.annotation.statement.generation,
                delivered_at: pki.now(),
                wake_granted: rtk_types::WakeLevel::None,
                header_digest: burn.digest().unwrap(),
                epoch: info.epoch,
                franking_tag: rtk_crypto::FrankingTag([0; 32]),
            },
            &pki.broker,
        )
        .unwrap();
        let mut notice = rtk_broker::wire::NoticeDeliver::new(annotation, burn, None);
        notice.burn_proof = Some(Box::new((tombstone.clone(), delivered.annotation.clone())));
        alice
            .endpoint
            .apply_initial_broker_notice(notice)
            .await
            .unwrap();
        assert_eq!(
            alice.endpoint.space_info(space).await.unwrap().state,
            rtk_sdk::SpaceState::Active,
            "a live replay cannot revoke an already committed burn"
        );
    }
    let event = AuthorityEvent::Burn(tombstone.statement.notice().unwrap());
    let entry = JournalEntry::after(
        &JournalHead::genesis(Scope::Space(space)),
        Generation(1),
        event.dedup_key().unwrap(),
        rtk_codec::to_vec(&event).unwrap(),
    )
    .unwrap();
    let mut page = rtk_broker::burn_feed::Page {
        query: rtk_broker::burn_feed::Query {
            witnessed: None,
            space,
            after: 0,
            nonce: [0; 32],
        },
        entries: vec![
            Signed::sign(
                BurnFeedRecord {
                    head: entry.head(),
                    prev_hash: entry.prev_hash(),
                    notice: Some(tombstone.statement.notice().unwrap()),
                    proof: Some((tombstone, delivered.annotation.clone())),
                    compacted: None,
                },
                &pki.broker,
            )
            .unwrap(),
        ],
        head: Signed::sign(
            BurnFeedHead {
                space,
                journal: rtk_proto::FeedHead {
                    position: 1,
                    hash: entry.hash().0,
                },
                through: targets[1].seq,
                at: pki.now(),
            },
            &pki.broker,
        )
        .unwrap(),
    };
    if pre_upgrade {
        let (proof, annotation) = page.entries[0].statement.proof.clone().unwrap();
        alice
            .endpoint
            .apply_burn_feed(
                space,
                vec![rtk_sdk::BurnFeedEntry {
                    entry: entry.clone(),
                    tombstone: Some(proof),
                    annotation: Some(annotation),
                }],
                page.head.clone(),
            )
            .await
            .unwrap();
    }
    broker.burn_sync_page(space, Ok(page.clone()));
    a.synchronize_burns().await.unwrap();
    a.synchronize_burns().await.unwrap();
    assert_eq!(
        broker.burn_sync_query(space).unwrap().after,
        1,
        "a previously verified burn must remain verifiable after later authority changes"
    );
    assert_eq!(
        alice.endpoint.space_info(space).await.unwrap().state,
        rtk_sdk::SpaceState::Active
    );
    assert!(
        alice.endpoint.body(targets[0]).await.is_err(),
        "replay preserves the committed erasure"
    );

    if !retire_sender {
        // A different proof must not inherit that prior authorization.
        let key = alice
            .keystore
            .signing_key(rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap();
        let request = Signed::sign(
            BurnRequest {
                target: targets[1],
                requester: alice.device,
                requested_at: pki.now(),
            },
            &key,
        )
        .unwrap();
        let delivered = log
            .iter()
            .find(|item| item.annotation.statement.message_ref() == targets[1])
            .unwrap();
        let tombstone = Signed::sign(
            Tombstone {
                seq: targets[1].seq,
                signed_header: delivered.header.clone(),
                burn_authorization: BurnAuthorization::Explicit(request),
                time: pki.now(),
            },
            &pki.broker,
        )
        .unwrap();
        let event = AuthorityEvent::Burn(tombstone.statement.notice().unwrap());
        let next = JournalEntry::after(
            &entry.head(),
            Generation(1),
            event.dedup_key().unwrap(),
            rtk_codec::to_vec(&event).unwrap(),
        )
        .unwrap();
        page.entries.push(
            Signed::sign(
                BurnFeedRecord {
                    head: next.head(),
                    prev_hash: next.prev_hash(),
                    notice: Some(tombstone.statement.notice().unwrap()),
                    proof: Some((tombstone, delivered.annotation.clone())),
                    compacted: None,
                },
                &pki.broker,
            )
            .unwrap(),
        );
        page.head = Signed::sign(
            BurnFeedHead {
                space,
                journal: rtk_proto::FeedHead {
                    position: 2,
                    hash: next.hash().0,
                },
                through: targets[1].seq,
                at: pki.now(),
            },
            &pki.broker,
        )
        .unwrap();
        broker.burn_sync_page(space, Ok(page));
        a.synchronize_burns().await.unwrap();
        // The log may still bring what gave her the right, so the message is hidden for now.
        assert!(alice.endpoint.body(targets[1]).await.is_err());
        // An outbound worker needs to distinguish this pause from a permanent refusal.
        assert_eq!(
            alice
                .endpoint
                .message_facts(targets[1])
                .await
                .unwrap_err()
                .outcome(),
            Outcome::PolicyInputStale
        );
        assert_eq!(
            alice
                .endpoint
                .bridge_message(targets[1])
                .await
                .unwrap_err()
                .outcome(),
            Outcome::PolicyInputStale
        );
        let info = alice.endpoint.space_info(space).await.unwrap();
        assert_eq!(info.state, rtk_sdk::SpaceState::Active);
        // Once the log is past the burn, nothing authorized it. (The other case has put a notice at
        // a position of its own into the log, so the broker's next item cannot apply.)
        if !pre_upgrade {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            alice
                .endpoint
                .send_text(space, info.main_thread, "after the burn".into())
                .await
                .unwrap();
            common::eventually(&alice.endpoint, || async {
                alice.endpoint.space_info(space).await.unwrap().state
                    == rtk_sdk::SpaceState::Contradicted
            })
            .await;
            assert_eq!(
                alice
                    .endpoint
                    .bridge_message(targets[1])
                    .await
                    .unwrap_err()
                    .outcome(),
                Outcome::PolicyInputStale
            );
        }
        assert_eq!(
            alice.endpoint.erasure(targets[1]).await.unwrap(),
            Erasure::Held
        );
    } else if pre_upgrade {
        // Reusing the already verified proof cannot authorize a journal notice about a
        // different held target, even when no reauthorization is needed (PRD §8.6).
        let (proof, annotation) = page.entries[0].statement.proof.clone().unwrap();
        let mut notice = proof.statement.notice().unwrap();
        notice.seq = targets[1].seq;
        notice.header_digest = targets[1].header_digest;
        let event = AuthorityEvent::Burn(notice);
        let wrong = JournalEntry::after(
            &entry.head(),
            Generation(1),
            event.dedup_key().unwrap(),
            rtk_codec::to_vec(&event).unwrap(),
        )
        .unwrap();
        let head = Signed::sign(
            BurnFeedHead {
                space,
                journal: rtk_proto::FeedHead {
                    position: wrong.position(),
                    hash: wrong.hash().0,
                },
                through: targets[1].seq,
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
                        entry: wrong,
                        tombstone: Some(proof),
                        annotation: Some(annotation),
                    }],
                    head
                )
                .await
                .unwrap_err()
                .outcome(),
            Outcome::PolicyDenied
        );
        assert_eq!(
            alice.endpoint.space_info(space).await.unwrap().state,
            rtk_sdk::SpaceState::Contradicted
        );
        assert_eq!(
            alice.endpoint.erasure(targets[1]).await.unwrap(),
            Erasure::Held
        );
    } else {
        // A new explicit burn still needs an active authorized requester.
        // Its target's authenticated header survives the sending device.
        let feeds = pki.global_burn(&broker, &alice, targets[1], 3).await;
        alice.endpoint.apply_feeds(feeds).await.unwrap();
        assert_ne!(
            alice.endpoint.erasure(targets[1]).await.unwrap(),
            Erasure::Held
        );
        assert!(alice.endpoint.body(targets[1]).await.is_err());
    }
    a.close().await;
    b.close().await;
}

#[tokio::test]
async fn a_lower_ceiling_caps_a_threads_old_floor_offline() {
    use rtk_types::{DurationMs, RetentionClass};
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(rtk_env::Clock::now(
        &rtk_env::SystemClock,
    )));
    let pki = common::Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 19140, PrincipalKind::Human).await;
    let endpoint = &alice.endpoint;
    let client = BrokerClient::start(endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let space = endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let seconds = DurationMs::from_secs;
    let thread = endpoint
        .create_retained_thread(
            space,
            "brief".into(),
            RetentionClass::new(seconds(80), Some(seconds(120))),
        )
        .await
        .unwrap();
    common::eventually(endpoint, || async {
        endpoint.thread_announcement(space, thread).await.is_ok()
    })
    .await;
    let id = endpoint
        .send_text(space, thread, "old floor".into())
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    let target = endpoint.sent_ref(id).await.unwrap();
    let (change, _) = endpoint
        .change_space_policy(
            space,
            Generation(1),
            rtk_sdk::space_management::PolicyChange {
                retention: RetentionClass::new(DurationMs::ZERO, Some(seconds(60))),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    client.wait_accepted(change, WAIT).await.unwrap();
    common::eventually(endpoint, || async {
        endpoint.managed_policy(space).await.unwrap().generation == Generation(2)
    })
    .await;
    client.close().await;
    clock.advance(seconds(59));
    assert!(endpoint.body(target).await.is_ok());
    assert_eq!(
        endpoint.request_burn(target).await.unwrap_err().outcome(),
        Outcome::BurnConflictsRetentionFloor,
        "the floor lasts as long as the ceiling lets it"
    );
    clock.advance(seconds(1));
    endpoint.request_burn(target).await.unwrap();
    assert_eq!(
        endpoint.body(target).await.unwrap_err().outcome(),
        Outcome::TargetBurned
    );
}

/// Bob came in later, and gets a new device key between two messages that both burn. Nothing is reduced
/// until the other member has signed for it. Then each of them does, under the key of that time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_compact_under_each_others_checkpoints_across_a_new_key() {
    let world = world::world().await;
    let space = world::bare_space(&world).await;
    let alice = &world.alice.endpoint;
    let base = alice.space_info(space).await.unwrap().policy_generation;
    let options = rtk_sdk::space_management::RetentionOptions {
        allowed_triggers: Default::default(),
        compact_tombstones: true,
        force_mls_update: false,
        reporting: true,
    };
    let change = rtk_sdk::space_management::PolicyChange {
        retention_options: Some(options),
        ..Default::default()
    };
    let (change, _) = alice
        .change_space_policy(space, base, change)
        .await
        .unwrap();
    world.client.wait_accepted(change, WAIT).await.unwrap();
    let (member, b) = world::second_member(&world, space, 15_431).await;
    let bob = &member.endpoint;
    let thread = alice.space_info(space).await.unwrap().main_thread;
    let says = async |text: &str| {
        let sent = bob.send_text(space, thread, text.into()).await.unwrap();
        b.wait_accepted(sent, WAIT).await.unwrap();
        bob.sent_ref(sent).await.unwrap()
    };
    let first = says("under the first key").await;
    let rotate = rtk_sdk::identity_ops::IdentityDecision::RotateDevice {
        device: member.device,
    };
    let proposal = bob.prepare_identity_decision(rotate).await.unwrap();
    let confirmation = common::confirmed(&member, proposal).await;
    let rotated = bob.confirm_identity(&b, proposal, confirmation).await;
    rotated.unwrap();
    let second = says("under the second key").await;
    for message in [first, second] {
        let burned = b.burn(bob.request_burn(message).await.unwrap()).await;
        burned.unwrap();
    }
    let last = says("this one stays").await;
    for (endpoint, client) in [(alice, &world.client), (bob, &b)] {
        client.synchronize_burns().await.unwrap();
        common::eventually(endpoint, || async {
            endpoint.space_info(space).await.unwrap().cursor >= last.seq
                && endpoint.body(first).await.is_err()
                && endpoint.body(second).await.is_err()
        })
        .await;
        assert_eq!(endpoint.compact_tombstones().await.unwrap(), 0);
        assert!(endpoint.history_entry(first).await.unwrap().is_some());
    }

    let certificate = member.facts.chain[0].certificate.statement.clone();
    let log = world.pki.kt(certificate).checkpoint;
    for endpoint in [alice, bob] {
        let known = endpoint.monitoring_inputs().await.unwrap().2;
        let proof = known.map_or_else(Vec::new, |known| world.pki.kt_consistency(known.head()));
        let read = endpoint.apply_kt_checkpoint(log.clone(), proof).await;
        read.unwrap();
    }
    for (endpoint, other) in [(alice, bob), (bob, alice)] {
        common::eventually(endpoint, || async {
            let (mine, theirs) = (
                endpoint.space_info(space).await.unwrap().cursor,
                other.space_info(space).await.unwrap().cursor,
            );
            mine >= theirs
        })
        .await;
        let view = other.comparison(space).await.unwrap();
        endpoint.compare_peer(view).await.unwrap();
        assert_eq!(endpoint.compact_tombstones().await.unwrap(), 2);
        for message in [first, second] {
            assert!(endpoint.history_entry(message).await.unwrap().is_none());
            let gone = endpoint.body(message).await.unwrap_err();
            assert_eq!(gone.outcome(), Outcome::TargetBurned);
        }
        assert!(endpoint.body(last).await.is_ok());
    }
    // The chains go on from where they were.
    let after = says("and more").await;
    common::eventually(alice, || async { alice.body(after).await.is_ok() }).await;
    b.close().await;
    world::shutdown(world).await;
}

/// What the server still holds of the proof of one deletion: in the log, and beside its journal.
async fn proofs_held(world: &world::World, space: rtk_types::SpaceId) -> (usize, i64) {
    use rtk_store::PrimaryStore;
    let log = world
        .primary
        .read_space_from(space, rtk_types::Seq(1), 256)
        .await
        .unwrap();
    let told = log
        .iter()
        .filter(|item| {
            matches!(
                rtk_broker::wire::LogRecord::decode(&item.ciphertext).unwrap(),
                rtk_broker::wire::LogRecord::Notice(notice) if notice.burn_proof.is_some()
            )
        })
        .count();
    let journal = rusqlite::Connection::open(world._dir.path().join("authority.db")).unwrap();
    let beside = journal
        .query_row("SELECT count(*) FROM journal_beside", [], |row| row.get(0))
        .unwrap();
    (told, beside)
}

/// Alice's space chooses to reduce what a deletion leaves.
async fn choose_compaction(world: &world::World, base: &rtk_sdk::SpaceInfo) {
    let space = base.space;
    let change = rtk_sdk::space_management::PolicyChange {
        retention_options: Some(rtk_sdk::space_management::RetentionOptions {
            allowed_triggers: Default::default(),
            compact_tombstones: true,
            force_mls_update: false,
            reporting: true,
        }),
        ..Default::default()
    };
    let (change, _) = world
        .alice
        .endpoint
        .change_space_policy(space, base.policy_generation, change)
        .await
        .unwrap();
    world.client.wait_accepted(change, WAIT).await.unwrap();
}

/// Ask the server what it proposes, with `signed` as the answer.
async fn asks(
    client: &BrokerClient,
    space: rtk_types::SpaceId,
    signed: Option<rtk_proto::CompactSigner>,
) -> Result<rtk_broker::compact::Open, Outcome> {
    let cap = rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap();
    let submit = rtk_broker::compact::Submit { space, signed };
    let answer = client
        .domain_request(cap, rtk_broker::compact::COMPACT.into(), submit)
        .await
        .map_err(|error| error.outcome())?;
    answer
        .open::<rtk_broker::compact::Open>()
        .map_err(|error| error.outcome())
}

/// §8.6, §18.1. A deletion on the second chain needs the consent of both devices.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_principals_with_one_device_number_agree_to_reduce_the_second_chain() {
    let mut world = world::world().await;
    let space = world::bare_space(&world).await;
    let base = world.alice.endpoint.space_info(space).await.unwrap();
    choose_compaction(&world, &base).await;
    world.pki.same_number = Some(*world.alice.device.as_bytes());
    let (bob, client) = world::second_member(&world, space, 15_470).await;
    assert_eq!(world.alice.device, bob.device);
    assert_ne!(world.alice.principal, bob.principal);
    let sent = bob
        .endpoint
        .send_text(space, base.main_thread, "second chain".into())
        .await
        .unwrap();
    client.wait_accepted(sent, WAIT).await.unwrap();
    let gone = bob.endpoint.sent_ref(sent).await.unwrap();
    let alice = &world.alice.endpoint;
    common::eventually(alice, || async { alice.body(gone).await.is_ok() }).await;
    client
        .burn(bob.endpoint.request_burn(gone).await.unwrap())
        .await
        .unwrap();
    for reader in [&world.client, &client] {
        reader.synchronize_burns().await.unwrap();
    }
    common::eventually(alice, || async {
        world.client.agree_to_compact().await.unwrap();
        asks(&client, space, None)
            .await
            .is_ok_and(|open| !open.answered && open.missing == 1)
    })
    .await;
    assert_eq!(proofs_held(&world, space).await, (1, 1));
    common::eventually(&bob.endpoint, || async {
        client.agree_to_compact().await.unwrap();
        proofs_held(&world, space).await == (0, 0)
    })
    .await;
    client.stop().await.unwrap();
    world::shutdown(world).await;
}

/// §4.1, §9.1. Whoever joins after the first holder of a number left never sees that there was one.
/// The checkpoint says whose chain is kept apart, or the newcomer would take the next message of the
/// second holder for a break in the log.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_follows_the_chain_of_a_numbers_second_holder() {
    let mut world = world::world().await;
    let space = world::bare_space(&world).await;
    let base = world.alice.endpoint.space_info(space).await.unwrap();
    world.pki.same_number = Some([61; 16]);
    let (first, first_client) = world::second_member(&world, space, 15_480).await;
    let (second, second_client) = world::second_member(&world, space, 15_481).await;
    assert_eq!(first.device, second.device);
    let says = async |text: &str| {
        let endpoint = &second.endpoint;
        let sent = endpoint.send_text(space, base.main_thread, text.into());
        let sent = sent.await.unwrap();
        second_client.wait_accepted(sent, WAIT).await.unwrap();
        endpoint.sent_ref(sent).await.unwrap()
    };
    says("before the newcomer").await;
    let alice = &world.alice.endpoint;
    let removal = alice.remove_member_device(space, first.principal, first.device);
    let removal = removal.await.unwrap();
    world.client.wait_accepted(removal, WAIT).await.unwrap();

    world.pki.same_number = None;
    let (newcomer, client) = world::second_member(&world, space, 15_482).await;
    let message = says("after the newcomer").await;
    common::eventually(&newcomer.endpoint, || async {
        newcomer.endpoint.body(message).await.is_ok()
    })
    .await;
    for client in [client, second_client, first_client] {
        client.stop().await.unwrap();
    }
    world::shutdown(world).await;
}

/// §4.1, §7.7. Whoever shares a device number with a member is a newcomer like any other: the earlier
/// holder isn't taken for it, so it confirms the state that the newcomer was handed. When the earlier
/// holder leaves, the newcomer stays what it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_holder_of_a_number_confirms_the_second_ones_state() {
    let mut world = world::world().await;
    let space = world::bare_space(&world).await;
    world.pki.same_number = Some([62; 16]);
    let (first, first_client) = world::second_member(&world, space, 15_490).await;
    let (second, second_client) = world::second_member(&world, space, 15_491).await;
    assert_eq!(first.device, second.device);
    let confirmed = async || {
        let info = second.endpoint.space_info(space).await.unwrap();
        info.confirmation == rtk_sdk::StateConfirmation::Confirmed
    };
    common::eventually(&second.endpoint, confirmed).await;

    let alice = &world.alice.endpoint;
    let removal = alice.remove_member_device(space, first.principal, first.device);
    let removal = removal.await.unwrap();
    let removed = world.client.wait_accepted(removal, WAIT).await.unwrap();
    common::eventually(&second.endpoint, || async {
        second.endpoint.space_info(space).await.unwrap().cursor >= removed
    })
    .await;
    assert!(confirmed().await);
    let stayed = second.endpoint.secret_maker_stayed(space, removed);
    assert!(stayed.await.unwrap(), "its own stay did not end");
    for client in [second_client, first_client] {
        client.stop().await.unwrap();
    }
    world::shutdown(world).await;
}

/// §8.6, §19. The server keeps the proof of a deletion until the last device of the space signed that
/// it needs it no more. Then its log, its journal and what lies beside that hold only the number and
/// the link. A newcomer, a person's further device with an old backup, and a server restored from
/// before all this go on from there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_server_reduces_a_deletion_once_every_device_agreed() {
    let mut world = world::world().await;
    let space = world::bare_space(&world).await;
    let base = world.alice.endpoint.space_info(space).await.unwrap();
    choose_compaction(&world, &base).await;
    let (mut bob, b) = world::second_member(&world, space, 15_461).await;
    let says = async |world: &world::World, text: &str| {
        let alice = &world.alice.endpoint;
        let sent = alice.send_text(space, base.main_thread, text.into()).await;
        let sent = sent.unwrap();
        world.client.wait_accepted(sent, WAIT).await.unwrap();
        alice.sent_ref(sent).await.unwrap()
    };
    let kept = says(&world, "this one stays").await;
    let older = tempfile::tempdir().unwrap();
    let older = older.path().join("primary.db");
    rusqlite::Connection::open(world._dir.path().join("primary.db"))
        .unwrap()
        .execute("VACUUM INTO ?1", [older.to_str().unwrap()])
        .unwrap();
    let gone = says(&world, "said in haste").await;
    let recovery =
        || rtk_crypto::X25519Secret::generate(&mut rtk_crypto::SeededRng::from_u64(15_462));
    let plan = rtk_sdk::BackupPlan {
        space,
        history: vec![gone],
        recovery: Some(recovery().public_key()),
        expires: world
            .pki
            .now()
            .saturating_add(rtk_types::DurationMs::from_days(2)),
    };
    let backup = world.alice.endpoint.create_backup(plan, None).await;
    let backup = backup.unwrap().envelope;
    let request = world.alice.endpoint.request_burn(gone).await.unwrap();
    world.client.burn(request).await.unwrap();
    let last = says(&world, "and this one").await;
    for (member, client) in [(&world.alice, &world.client), (&bob, &b)] {
        client.synchronize_burns().await.unwrap();
        common::eventually(&member.endpoint, || async {
            member.endpoint.space_info(space).await.unwrap().cursor >= last.seq
                && member.endpoint.body(gone).await.is_err()
        })
        .await;
    }
    assert_eq!(proofs_held(&world, space).await, (1, 1));

    // One of two agreed.
    world.client.agree_to_compact().await.unwrap();
    assert_eq!(proofs_held(&world, space).await, (1, 1));
    let open = asks(&b, space, None).await.unwrap();
    assert!(!open.answered && open.missing == 1, "Bob is still asked");
    let proposed = open.proposal.unwrap();
    assert_eq!(
        proposed.records.iter().map(|r| r.seq).collect::<Vec<_>>(),
        [gone.seq]
    );
    // An answer for another list counts as none.
    let mut other = proposed.clone();
    other.records[0].link.0[0] ^= 1;
    let key = rtk_crypto::KeyStore::signing_key(&*bob.keystore, rtk_sdk::DEVICE_KEY);
    let statement = other.statement(rtk_types::Seq(1), bob.device).unwrap();
    let signed = rtk_proto::CompactSigner {
        certificate: bob.endpoint.identity().await.unwrap().certificate,
        statement: rtk_proto::Signed::sign(statement, &key.unwrap().unwrap()).unwrap(),
    };
    assert_eq!(
        asks(&b, space, Some(signed)).await.err(),
        Some(Outcome::PolicyDenied)
    );
    assert_eq!(proofs_held(&world, space).await, (1, 1));

    b.agree_to_compact().await.unwrap();
    assert_eq!(proofs_held(&world, space).await, (0, 0));
    for (member, client) in [(&world.alice, &world.client), (&bob, &b)] {
        client.synchronize_burns().await.unwrap();
        let endpoint = &member.endpoint;
        assert!(endpoint.history_entry(gone).await.unwrap().is_none());
        assert_eq!(
            endpoint.body(gone).await.unwrap_err().outcome(),
            Outcome::TargetBurned
        );
        assert!(endpoint.body(kept).await.is_ok());
    }

    // Alice's next device holds the message from the backup. Her first one checked its deletion.
    let phone = world.alice.link_device(&world.pki, 15_463).await;
    common::introduce(&world.alice, &phone).await;
    let p = world::second_session(&world, &world.alice, &phone).await;
    let opened = phone.endpoint.open_backup(backup, recovery()).await;
    let restored = phone.endpoint.restore_backup(opened.unwrap()).await;
    assert_eq!(restored.unwrap().messages, 1);
    common::join(&world.pki, &world.alice, &world.client, &phone, space).await;
    p.synchronize_burns().await.unwrap();
    let copies = phone.endpoint.restored_messages(None, 16).await.unwrap();
    assert!(copies.is_empty(), "the copy went with its original");
    let (carol, c) = world::second_member(&world, space, 15_464).await;
    c.synchronize_burns().await.unwrap();
    let after = says(&world, "to everybody").await;
    for member in [&bob, &phone, &carol] {
        common::eventually(&member.endpoint, || async {
            member.endpoint.body(after).await.is_ok()
        })
        .await;
    }

    // The server lost its database and starts from the one it had before the deletion.
    for client in [&world.client, &b, &p, &c] {
        client.stop().await.unwrap();
    }
    world.broker.shutdown().await;
    world.primary = rtk_store::SqlitePrimaryStore::open(older).unwrap();
    let clock = world.pki.clock.clone();
    let primary = world.primary.clone();
    world.broker = world::start(&world.pki, &world._dir, primary, &world.ca, clock).await;
    world.port = world.broker.local_addr().port();
    world.alice.reopen(&world.pki).await;
    bob.reopen(&world.pki).await;
    world.client = world::connect(&world, &world.alice);
    let b = world::connect(&world, &bob);
    for client in [&world.client, &b] {
        client.connected(WAIT).await.unwrap();
        client.synchronize_burns().await.unwrap();
    }
    let info = world.alice.endpoint.space_info(space).await.unwrap();
    assert!(info.cursor >= gone.seq);
    let open = asks(&world.client, space, None).await.unwrap();
    assert!(open.proposal.is_none(), "it is done with that deletion");
    b.close().await;
    world::shutdown(world).await;
}

/// The member feed of a server that says `gone` was deleted, without a proof, and that the devices in
/// each list of `lists` agreed to reduce that.
fn reduced_feed(
    pki: &common::Pki,
    gone: rtk_types::MessageRef,
    through: rtk_types::Seq,
    lists: Vec<(rtk_proto::Compaction, Vec<rtk_proto::CompactSigner>)>,
) -> rtk_broker::burn_feed::Page {
    let space = gone.space;
    let notice = rtk_proto::BurnNotice {
        space,
        seq: gone.seq,
        header_digest: gone.header_digest,
        trigger_class: rtk_proto::BurnTriggerClass::Explicit,
        authorization_ref: [93; 32],
    };
    let told = std::iter::once((Some(notice), None));
    let agreed = lists.into_iter().map(|list| (None, Some(Box::new(list))));
    let mut head = rtk_proto::JournalHead::genesis(rtk_proto::Scope::Space(space));
    let mut entries = Vec::new();
    for (notice, compacted) in told.chain(agreed) {
        let prev_hash = head.hash;
        head.position += 1;
        head.generation = Generation(1);
        head.hash = rtk_proto::EntryHash([u8::try_from(head.position).unwrap(); 32]);
        let record = rtk_retention::feed::BurnFeedRecord {
            head,
            prev_hash,
            notice,
            proof: None,
            compacted,
        };
        entries.push(rtk_proto::Signed::sign(record, &pki.broker).unwrap());
    }
    let signed_head = rtk_retention::feed::BurnFeedHead {
        space,
        journal: rtk_proto::FeedHead {
            position: head.position,
            hash: head.hash.0,
        },
        through,
        at: pki.now(),
    };
    rtk_broker::burn_feed::Page {
        query: rtk_broker::burn_feed::Query {
            witnessed: None,
            space,
            after: 0,
            nonce: [0; 32],
        },
        entries,
        head: rtk_proto::Signed::sign(signed_head, &pki.broker).unwrap(),
    }
}

/// What reduces only `gone`.
fn reduction(gone: rtk_types::MessageRef, through: rtk_types::Seq) -> rtk_proto::Compaction {
    rtk_proto::Compaction {
        space: gone.space,
        through,
        chain_heads: Vec::new(),
        records: vec![rtk_proto::CompactTombstone {
            seq: gone.seq,
            link: rtk_proto::ChainLink([7; 32]),
        }],
    }
}

/// `named` as one that agreed to `list`, under the key of `signs`.
async fn agreed(
    list: &rtk_proto::Compaction,
    named: &Member,
    signs: &Member,
) -> rtk_proto::CompactSigner {
    let key = rtk_crypto::KeyStore::signing_key(&*signs.keystore, rtk_sdk::DEVICE_KEY);
    let statement = list.statement(rtk_types::Seq(0), named.device).unwrap();
    rtk_proto::CompactSigner {
        certificate: named.endpoint.identity().await.unwrap().certificate,
        statement: rtk_proto::Signed::sign(statement, &key.unwrap().unwrap()).unwrap(),
    }
}

/// §8.6. A server that reduces a deletion past a device that was in the space, and never showed it the
/// proof, contradicts the space there, also when it claims that this device agreed. The message stays.
#[tokio::test]
async fn a_server_that_passes_over_a_device_contradicts_the_space() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 19_111, PrincipalKind::Human).await;
    let mallory = Member::enroll(&pki, 19_112, PrincipalKind::Human).await;
    let client = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    for claimed in [false, true] {
        let template = pki.template(SpaceTemplate::Solo);
        let space = alice.endpoint.create_space(template, SpaceKind::Solo).await;
        let space = space.unwrap();
        let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
        let sent = alice.endpoint.send_text(space, thread, "still here".into());
        let sent = sent.await.unwrap();
        client.wait_accepted(sent, WAIT).await.unwrap();
        let target = alice.endpoint.sent_ref(sent).await.unwrap();
        let through = alice.endpoint.space_info(space).await.unwrap().cursor;
        let list = reduction(target, through);
        let signers = if claimed {
            vec![agreed(&list, &alice, &mallory).await]
        } else {
            Vec::new()
        };
        broker.burn_sync_page(
            space,
            Ok(reduced_feed(&pki, target, through, vec![(list, signers)])),
        );
        client.synchronize_burns().await.unwrap();
        assert_eq!(
            alice.endpoint.space_info(space).await.unwrap().state,
            rtk_sdk::SpaceState::Contradicted,
            "claimed: {claimed}"
        );
        let held = alice.endpoint.history_entry(target).await.unwrap();
        assert!(held.is_some(), "claimed: {claimed}");
    }
    client.close().await;
}

/// §8.6. A copy from a backup is not given up on the word of the server, of a stranger, or of a
/// known device whose signature is wrong. The person's own other device can say it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_copy_stays_until_somebody_known_vouches_for_the_deletion() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let mut alice = Member::enroll(&pki, 19_121, PrincipalKind::Human).await;
    let mallory = Member::enroll(&pki, 19_122, PrincipalKind::Human).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    let template = pki.template(SpaceTemplate::Team);
    let space = alice
        .endpoint
        .create_space(template, SpaceKind::Group)
        .await;
    let space = space.unwrap();
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let sent = alice
        .endpoint
        .send_text(space, thread, "worth a backup".into());
    let sent = sent.await.unwrap();
    a.wait_accepted(sent, WAIT).await.unwrap();
    let target = alice.endpoint.sent_ref(sent).await.unwrap();
    let recovery =
        || rtk_crypto::X25519Secret::generate(&mut rtk_crypto::SeededRng::from_u64(19_123));
    let plan = rtk_sdk::BackupPlan {
        space,
        history: vec![target],
        recovery: Some(recovery().public_key()),
        expires: pki
            .now()
            .saturating_add(rtk_types::DurationMs::from_days(2)),
    };
    let backup = alice.endpoint.create_backup(plan, None).await.unwrap();

    let phone = alice.link_device(&pki, 19_124).await;
    common::introduce(&alice, &phone).await;
    common::introduce(&mallory, &phone).await;
    let opened = phone
        .endpoint
        .open_backup(backup.envelope, recovery())
        .await;
    let restored = phone.endpoint.restore_backup(opened.unwrap()).await;
    assert_eq!(restored.unwrap().messages, 1);
    let p = BrokerClient::start(phone.endpoint.clone(), broker.connector());
    p.connected(WAIT).await.unwrap();
    common::join(&pki, &alice, &a, &phone, space).await;
    let copies = async || {
        let held = phone.endpoint.restored_messages(None, 16).await.unwrap();
        held.len()
    };
    let through = phone.endpoint.space_info(space).await.unwrap().cursor;
    let list = reduction(target, through);
    let doubtful = vec![
        agreed(&list, &mallory, &mallory).await,
        agreed(&list, &alice, &mallory).await,
    ];
    let mut lists = vec![(list.clone(), doubtful)];
    let page = reduced_feed(&pki, target, through, lists.clone());
    broker.burn_sync_page(space, Ok(page));
    p.synchronize_burns().await.unwrap();
    p.synchronize_burns().await.unwrap();
    assert_eq!(
        broker.burn_sync_query(space).unwrap().after,
        2,
        "the phone has read both entries"
    );
    assert_eq!(copies().await, 1, "nobody it knows said so");

    lists.push((list.clone(), vec![agreed(&list, &alice, &alice).await]));
    let page = reduced_feed(&pki, target, through, lists);
    broker.burn_sync_page(space, Ok(page));
    p.synchronize_burns().await.unwrap();
    assert_eq!(copies().await, 0, "its first device checked the deletion");
    p.close().await;
    a.close().await;
}

/// §8.6. A server that stops after it journaled the decision, and before it removed the proofs beside
/// the journal, removes them when it is asked next after its start.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_that_stopped_before_it_removed_the_proofs_removes_them_later() {
    let mut world = world::world().await;
    let space = world::bare_space(&world).await;
    let base = world.alice.endpoint.space_info(space).await.unwrap();
    choose_compaction(&world, &base).await;
    let alice = &world.alice.endpoint;
    let sent = alice.send_text(space, base.main_thread, "said in haste".into());
    let sent = sent.await.unwrap();
    world.client.wait_accepted(sent, WAIT).await.unwrap();
    let gone = alice.sent_ref(sent).await.unwrap();
    let request = alice.request_burn(gone).await.unwrap();
    world.client.burn(request).await.unwrap();
    world.client.synchronize_burns().await.unwrap();
    assert_eq!(proofs_held(&world, space).await, (1, 1));

    // Nothing can be removed beside the journal until the server has stopped.
    let journal = || rusqlite::Connection::open(world._dir.path().join("authority.db")).unwrap();
    let stop = "CREATE TRIGGER stopped BEFORE DELETE ON journal_beside
         BEGIN SELECT RAISE(ABORT, 'the server stopped'); END";
    journal().execute_batch(stop).unwrap();
    common::eventually(alice, || async {
        world.client.agree_to_compact().await.unwrap();
        proofs_held(&world, space).await == (0, 1)
    })
    .await;
    world.client.stop().await.unwrap();
    world.broker.shutdown().await;
    journal().execute_batch("DROP TRIGGER stopped").unwrap();
    let clock = world.pki.clock.clone();
    let primary = world.primary.clone();
    world.broker = world::start(&world.pki, &world._dir, primary, &world.ca, clock).await;
    world.port = world.broker.local_addr().port();
    world.alice.reopen(&world.pki).await;
    world.client = world::connect(&world, &world.alice);
    world.client.connected(WAIT).await.unwrap();
    assert_eq!(proofs_held(&world, space).await, (0, 1));

    world.client.agree_to_compact().await.unwrap();
    assert_eq!(proofs_held(&world, space).await, (0, 0));
    world.client.synchronize_burns().await.unwrap();
    let endpoint = &world.alice.endpoint;
    let gone = endpoint.body(gone).await.unwrap_err();
    assert_eq!(gone.outcome(), Outcome::TargetBurned);
    assert_eq!(
        endpoint.space_info(space).await.unwrap().state,
        rtk_sdk::SpaceState::Active
    );
    world::shutdown(world).await;
}
