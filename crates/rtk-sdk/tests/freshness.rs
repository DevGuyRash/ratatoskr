//! Authority attestations retain their actual observation time (§5.1, §7.6, §12.1).
mod common;

use common::{Member, Pki};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_policy::SpaceTemplate;
use rtk_proto::PrincipalKind;
use rtk_sdk::SpaceKind;
use rtk_types::DurationMs;
use rtk_types::{HasOutcome, Outcome};

/// Aggregate snapshots cannot clear a per-space burn synchronization failure (§4.6, §8.5).
#[tokio::test]
async fn complete_resync_waits_for_every_failed_burn_feed_to_synchronize() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 3511, PrincipalKind::Human).await;
    let client = rtk_sdk::BrokerClient::start(alice.endpoint.clone(), broker.connector());
    client.connected(common::WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let sent = alice
        .endpoint
        .send_text(space, thread, "resync barrier".into())
        .await
        .unwrap();
    client.wait_accepted(sent, common::WAIT).await.unwrap();
    let target = alice.endpoint.sent_ref(sent).await.unwrap();
    broker.replay_evidence(&alice.endpoint, space).await;
    alice.endpoint.complete_resync().await.unwrap();
    broker.burn_sync_page(space, Err(Outcome::PolicyInputStale));
    client.synchronize_burns().await.unwrap();
    // A fresh aggregate head cannot certify that this space's ordered feed was replayed.
    alice.endpoint.apply_feeds(pki.feeds(2)).await.unwrap();
    assert_eq!(
        alice
            .endpoint
            .complete_resync()
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    broker.burn_sync_page(
        space,
        Ok(rtk_broker::burn_feed::Page {
            query: rtk_broker::burn_feed::Query {
                witnessed: None,
                space,
                after: 0,
                nonce: [0; 32],
            },
            entries: vec![],
            head: rtk_proto::Signed::sign(
                rtk_retention::feed::BurnFeedHead {
                    space,
                    journal: rtk_proto::FeedHead {
                        position: 0,
                        hash: [0; 32],
                    },
                    through: target.seq,
                    at: pki.now(),
                },
                &pki.broker,
            )
            .unwrap(),
        }),
    );
    client.synchronize_burns().await.unwrap();
    alice.endpoint.complete_resync().await.unwrap();
    broker.burn_sync_page(space, Err(Outcome::PolicyInputStale));
    client.synchronize_burns().await.unwrap();
    alice.endpoint.request_space_leave(space).await.unwrap();
    assert_eq!(
        alice.endpoint.space_info(space).await.unwrap().state,
        rtk_sdk::SpaceState::Leaving
    );
    alice.endpoint.apply_feeds(pki.feeds(3)).await.unwrap();
    alice.endpoint.complete_resync().await.unwrap();
    assert!(!alice.endpoint.resync_pending().await.unwrap());
    client.close().await;
}

/// Pre-v2 stores have authority marks but no private-hash namespace record. Rebinding a
/// hash once must not erase the old position/time floors or permit later forks (§8.5, §19).
#[tokio::test]
async fn private_authority_hash_upgrade_keeps_floors_and_rebinds_each_head_only_once() {
    use rtk_proto::{FeedHead, Signed};
    use rtk_sdk::AuthorityFeeds;
    let pki = common::system_pki();
    let alice = Member::enroll(&pki, 3510, PrincipalKind::Human).await;
    let document = |revocation, burn| AuthorityFeeds {
        revocation_head: revocation,
        revoked_tokens: Vec::new(),
        burn_head: burn,
        tombstones: Vec::new(),
        kt_head: None,
        kt_at: None,
    };
    let head = |position, byte, at| {
        (
            FeedHead {
                position,
                hash: [byte; 32],
            },
            at,
        )
    };
    let at = pki.now();
    alice
        .endpoint
        .apply_feeds(
            Signed::sign(
                document(Some(head(17, 41, at)), Some(head(19, 42, at))),
                &pki.broker,
            )
            .unwrap(),
        )
        .await
        .unwrap();
    // This is an old-format store fixture, not an alternate way to update live authority.
    rtk_store::EndpointStore::open(&alice.db)
        .unwrap()
        .with_txn(|tx| {
            assert_eq!(
                tx.execute(
                    "DELETE FROM sdk_records WHERE kind=?1 AND key=?2",
                    rusqlite::params!["singleton", b"private-authority-heads-v2".as_slice()]
                )
                .unwrap(),
                1
            );
            Ok(())
        })
        .unwrap();
    for regressed in [
        head(16, 43, at),
        head(
            17,
            43,
            rtk_types::Timestamp::from_millis(at.as_millis() - 1),
        ),
    ] {
        assert_eq!(
            alice
                .endpoint
                .apply_feeds(Signed::sign(document(Some(regressed), None), &pki.broker).unwrap())
                .await
                .unwrap_err()
                .outcome(),
            Outcome::PolicyInputStale
        );
    }
    alice
        .endpoint
        .apply_feeds(Signed::sign(document(Some(head(17, 44, at)), None), &pki.broker).unwrap())
        .await
        .unwrap();
    alice
        .endpoint
        .apply_feeds(Signed::sign(document(None, Some(head(19, 45, at))), &pki.broker).unwrap())
        .await
        .unwrap();
    for changed in [
        document(Some(head(17, 46, at)), None),
        document(None, Some(head(19, 47, at))),
    ] {
        assert_eq!(
            alice
                .endpoint
                .apply_feeds(Signed::sign(changed, &pki.broker).unwrap())
                .await
                .unwrap_err()
                .outcome(),
            Outcome::PolicyDenied
        );
    }
}

#[tokio::test]
async fn recovery_authority_needs_an_active_devices_signed_binding() {
    use rtk_crypto::KeyStore;
    let clock = Arc::new(ManualClock::new(SystemClock.now()));
    let pki = Pki::new(clock.clone());
    let alice = Member::enroll(&pki, 3504, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 3505, PrincipalKind::Human).await;
    let recovery = rtk_crypto::SigningKey::generate(
        &mut rtk_crypto::SeededRng::from_u64(3506),
        rtk_crypto::KeyClass::RecoverySigner,
    );
    let mut forged = alice.facts.clone();
    forged.recovery_key = Some(recovery.verifying_key());
    assert!(
        bob.endpoint.record_principal(forged).await.is_err(),
        "a supplied recovery public key is not authority"
    );
    let signer = alice
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let binding_at = alice.facts.chain[0].certificate.statement.issued_at;
    let mut enrolled = alice.facts.clone();
    enrolled.recovery_key = Some(recovery.verifying_key());
    enrolled.recovery_binding = Some(
        rtk_proto::Signed::sign(
            rtk_sdk::RecoveryBinding {
                principal: alice.principal,
                key: recovery.verifying_key(),
                bound_at: binding_at,
            },
            &signer,
        )
        .unwrap(),
    );
    bob.endpoint.record_principal(enrolled).await.unwrap();
    clock.advance(DurationMs::from_millis(1));
    let replacement = rtk_crypto::SigningKey::generate(
        &mut rtk_crypto::SeededRng::from_u64(3507),
        rtk_crypto::KeyClass::RecoverySigner,
    );
    let rotation = rtk_proto::Signed::sign(
        rtk_identity::RecoveryKeyRotation {
            role: None,
            controllers: None,
            backup_key: None,
            principal: alice.principal,
            new_key: replacement.verifying_key(),
            rotated_at: pki.now(),
            old_key: None,
        },
        &recovery,
    )
    .unwrap();
    let device_signature = signer
        .sign(
            rtk_identity::DEVICE_SET_RECOVERY_KEY_ROTATION,
            &rotation.statement,
        )
        .unwrap();
    let forged_rotation =
        rtk_proto::Signed::sign(rotation.statement.clone(), &replacement).unwrap();
    assert_eq!(
        bob.endpoint
            .record_recovery_change(forged_rotation, device_signature, signer.verifying_key())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::SignatureInvalid,
        "an active device cannot rotate without the previous recovery key"
    );
    let foreign_device = bob
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let foreign_signature = foreign_device
        .sign(
            rtk_identity::DEVICE_SET_RECOVERY_KEY_ROTATION,
            &rotation.statement,
        )
        .unwrap();
    assert_eq!(
        bob.endpoint
            .record_recovery_change(rotation.clone(), foreign_signature, signer.verifying_key())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::SignatureInvalid,
        "the old recovery key cannot rotate without the active device"
    );
    bob.endpoint
        .record_recovery_change(rotation, device_signature, signer.verifying_key())
        .await
        .unwrap();
    assert_eq!(
        bob.endpoint
            .record_principal(alice.facts)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale,
        "a later snapshot cannot erase the authenticated recovery change"
    );
}

/// While the broker's and this machine's clocks were ahead, the feeds were dated in the future.
/// Those dates hold nothing up once the clocks are right. The position still never goes back.
#[tokio::test]
async fn feeds_go_on_after_a_clock_that_ran_ahead_is_set_right() {
    let start = SystemClock.now();
    let clock = Arc::new(ManualClock::new(start));
    let pki = Pki::new(clock.clone());
    let alice = Member::enroll(&pki, 3508, PrincipalKind::Human).await;
    clock.advance(DurationMs::from_days(40));
    alice.endpoint.apply_feeds(pki.feeds(5)).await.unwrap();
    clock.set(start.saturating_add(DurationMs::from_mins(1)));
    alice.endpoint.apply_feeds(pki.feeds(6)).await.unwrap();
    assert_eq!(
        alice
            .endpoint
            .apply_feeds(pki.feeds(5))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    // From here on the times are right, and count again.
    let old = pki.feeds(6);
    clock.advance(DurationMs::from_mins(1));
    alice.endpoint.apply_feeds(pki.feeds(6)).await.unwrap();
    assert_eq!(
        alice.endpoint.apply_feeds(old).await.unwrap_err().outcome(),
        Outcome::PolicyInputStale
    );
}

/// The clocks of two machines never agree exactly. What the server dates up to a minute ahead of this
/// device counts everywhere at once, and for five minutes from its date (§3.9). The date decides no
/// order: nothing older comes back with it, and a revocation journaled later is not held off by it.
#[tokio::test]
async fn feeds_a_server_dates_a_minute_ahead_count_and_order_nothing() {
    let start = SystemClock.now();
    let clock = Arc::new(ManualClock::new(start));
    let pki = Pki::new(clock.clone());
    let alice = Member::enroll(&pki, 3512, PrincipalKind::Human).await;
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    // The marks of the enrollment have run out.
    let now = start.saturating_add(DurationMs::from_hours(2));
    let minute = DurationMs::from_mins(1);
    let dated = |ahead: DurationMs, position| {
        clock.set(now.saturating_add(ahead));
        let feeds = pki.feeds(position);
        clock.set(now);
        feeds
    };
    let millisecond = DurationMs::from_millis(1);
    let too_far = alice
        .endpoint
        .apply_feeds(dated(minute.saturating_add(millisecond), 6))
        .await
        .unwrap_err();
    assert_eq!(too_far.outcome(), Outcome::PolicyInputStale);
    let said = too_far.explanation().unwrap();
    assert!(said.contains("clocks"), "{said}");
    assert!(alice.endpoint.require_fresh_authority().await.is_err());

    alice.endpoint.apply_feeds(dated(minute, 6)).await.unwrap();
    alice.endpoint.require_fresh_authority().await.unwrap();
    assert!(!alice.endpoint.authority_due().await.unwrap());
    assert!(!alice.endpoint.automation_paused(space).await.unwrap());
    let checked = alice.endpoint.checked_conditions(space).await.unwrap();
    assert!(checked.conditions["fresh KT head"]);

    // Older news stays out, whatever its date.
    let older = alice.endpoint.apply_feeds(dated(minute, 5)).await;
    assert_eq!(older.unwrap_err().outcome(), Outcome::PolicyInputStale);
    // Newer news is taken although its date is the earlier one.
    alice
        .endpoint
        .apply_feeds(dated(DurationMs::ZERO, 7))
        .await
        .unwrap();
    alice.endpoint.apply_feeds(dated(minute, 8)).await.unwrap();

    clock.set(now.saturating_add(DurationMs::from_mins(6)));
    alice.endpoint.require_fresh_authority().await.unwrap();
    clock.advance(millisecond);
    assert!(alice.endpoint.require_fresh_authority().await.is_err());
}

#[tokio::test]
async fn forged_feeds_and_kt_lookups_are_refused() {
    let pki = common::system_pki();
    let alice = Member::enroll(&pki, 3502, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 3503, PrincipalKind::Human).await;
    let mut feeds = pki.feeds(2);
    feeds.statement.revoked_tokens.push(vec![1, 2, 3]);
    assert_eq!(
        alice
            .endpoint
            .apply_feeds(feeds)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::SignatureInvalid
    );
    let mut facts = bob.facts.clone();
    facts.kt[0].lookup.entry.devices.clear();
    assert!(alice.endpoint.record_principal(facts).await.is_err());
    alice
        .endpoint
        .record_principal(bob.facts.clone())
        .await
        .unwrap();
    alice
        .endpoint
        .apply_kt_checkpoint(bob.facts.kt[0].checkpoint.clone(), Vec::new())
        .await
        .unwrap();
}
use std::sync::Arc;

#[tokio::test]
async fn a_replayed_feed_cannot_refresh_kt_age() {
    let clock = Arc::new(ManualClock::new(SystemClock.now()));
    let pki = Pki::new(clock.clone());
    let member = Member::enroll(&pki, 3501, PrincipalKind::Human).await;
    let space = member
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let old = pki.feeds(1);
    clock.advance(rtk_types::defaults::KT_MAX_STALENESS.saturating_add(DurationMs::from_millis(1)));
    assert!(member.endpoint.automation_paused(space).await.unwrap());
    member.endpoint.apply_feeds(old).await.unwrap();
    assert!(
        member.endpoint.automation_paused(space).await.unwrap(),
        "replaying a head must not attest that it is current now"
    );
}

/// §3.9 and §20. Exercise the catalog through a real space, signed posture and
/// time passing without a feed update. No observation is supplied by the test.
#[tokio::test]
async fn guarantee_failures_follow_posture_and_each_feed_deadline() {
    use rtk_types::{ControllerSeparation, EnforcementClass, Param};

    let clock = Arc::new(ManualClock::new(SystemClock.now()));
    let pki = Pki::new(clock.clone());
    let member = Member::enroll(&pki, 3521, PrincipalKind::Human).await;
    let endpoint = &member.endpoint;
    let space = endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();

    let initial = endpoint.checked_conditions(space).await.unwrap();
    let host = initial.view("host-confidentiality", None).unwrap();
    assert_ne!(host.states()["host-independent admission"], Some(true));
    let report = endpoint
        .explain_metadata(rtk_explain::explain::Target::Bound(Some(
            Param::KtMaxStaleness,
        )))
        .await
        .unwrap();
    let Some(rtk_explain::explain::Item::Bound(bound)) = report.detail() else {
        panic!("bound report")
    };
    assert_eq!(bound.observations[&space], Some(true));
    assert!(bound.guarantees.is_empty());
    for (id, condition) in [
        ("direct-space-lock", "the space remains a direct space"),
        (
            "authority",
            "the endpoint enforcement class supports the operation",
        ),
    ] {
        let view = initial.view(id, None).unwrap();
        assert_eq!(view.states()[condition], Some(false));
        assert!(view.is_unavailable());
    }

    let separation = "controller separation exists for loosening";
    assert_eq!(
        initial.view("consent", None).unwrap().states()[separation],
        Some(true)
    );
    let mut posture = pki
        .posture(endpoint, 2, EnforcementClass::X0)
        .await
        .statement;
    posture.declaration.controller_separation = ControllerSeparation::Cc3;
    for location in &mut posture.controllers {
        location.separation = ControllerSeparation::Cc3;
        location.on_agent_host = true;
    }
    endpoint
        .record_posture(rtk_proto::Signed::sign(posture, &pki.root).unwrap())
        .await
        .unwrap();
    let changed = endpoint.checked_conditions(space).await.unwrap();
    let consent = changed.view("consent", None).unwrap();
    assert_eq!(consent.states()[separation], Some(false));
    assert!(consent.is_unavailable());

    let enrolled = clock.now();
    for (minutes, parameter, ids) in [
        (
            5,
            Param::RevocationFeedFreshness,
            &[
                "secrets-opacity-mediated-key-bound",
                "secrets-use-policy-and-destination-pinning",
            ][..],
        ),
        (15, Param::BurnSyncMaxStaleness, &["burn-and-expiry"][..]),
        (
            60,
            Param::KtMaxStaleness,
            &["host-confidentiality", "admission"][..],
        ),
    ] {
        clock.set(enrolled.saturating_add(DurationMs::from_mins(minutes)));
        let current = endpoint.checked_conditions(space).await.unwrap();
        assert!(current.parameters[&parameter], "{parameter}");
        clock.advance(DurationMs::from_millis(1));
        let stale = endpoint.checked_conditions(space).await.unwrap();
        let basis = &stale.bases[&format!("bound:{parameter}")];
        assert_eq!(basis.at, Some(enrolled), "{parameter}: {basis}");
        assert_eq!(
            basis.age,
            Some(DurationMs::from_mins(minutes).saturating_add(DurationMs::from_millis(1))),
            "{parameter}"
        );
        assert!(basis.bound.is_some(), "{parameter}");
        for &id in ids {
            let view = stale.view(id, None).unwrap();
            assert_eq!(
                view.states()[&format!("bound:{parameter}")],
                Some(false),
                "{id}"
            );
            assert_eq!(
                view.unavailable.unwrap().outcome,
                Some(Outcome::BoundViolated { parameter }),
                "{id}"
            );
        }
    }
}

#[derive(Clone, Copy)]
enum Journal {
    Intact,
    Fork,
    Gap,
}

fn offer_head(
    broker: &common::SqliteBroker,
    space: rtk_types::SpaceId,
    through: rtk_types::Seq,
    at: rtk_types::Timestamp,
    journal: Journal,
) {
    use rtk_proto::{EntryHash, FeedHead, JournalHead, Scope};
    use rtk_retention::feed::{BurnFeedHead, BurnFeedRecord};

    let mut entries = Vec::new();
    let position = match journal {
        Journal::Intact | Journal::Fork => 0,
        Journal::Gap => {
            // The signed range skips position one.
            entries.push(broker.signs(BurnFeedRecord {
                head: JournalHead {
                    scope: Scope::Space(space),
                    position: 2,
                    generation: rtk_types::Generation(1),
                    hash: EntryHash([1; 32]),
                },
                prev_hash: EntryHash::GENESIS,
                notice: None,
                proof: None,
                compacted: None,
            }));
            2
        }
    };
    let hash = if matches!(journal, Journal::Intact) {
        [0; 32]
    } else {
        [1; 32]
    };
    broker.burn_sync_page(
        space,
        Ok(rtk_broker::burn_feed::Page {
            query: rtk_broker::burn_feed::Query {
                witnessed: None,
                space,
                after: 0,
                nonce: [0; 32],
            },
            entries,
            head: broker.signs(BurnFeedHead {
                space,
                journal: FeedHead { position, hash },
                through,
                at,
            }),
        }),
    );
}

/// §19: the backup contains the first message. The device read both messages and synchronized
/// burns before the loss. At startup it reads burns again before resuming the message stream.
async fn return_with_shorter_log(journal: Journal) {
    use rtk_sdk::{BrokerClient, SpaceState};

    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 3512, PrincipalKind::Human).await;
    let endpoint = &member.endpoint;
    let client = BrokerClient::start(endpoint.clone(), broker.connector());
    client.connected(common::WAIT).await.unwrap();
    let space = endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let thread = endpoint.space_info(space).await.unwrap().main_thread;
    let send = async |text: &str| {
        let id = endpoint
            .send_text(space, thread, text.into())
            .await
            .unwrap();
        client.wait_accepted(id, common::WAIT).await.unwrap()
    };
    let backup = send("before backup").await;
    let held = send("after backup").await;
    assert!(backup < held);
    offer_head(&broker, space, held, pki.now(), Journal::Intact);
    client.synchronize_burns().await.unwrap();
    client.close().await;

    broker.end_record(space, Some(backup));
    offer_head(&broker, space, backup, pki.now(), journal);
    let startup = BrokerClient::start_bootstrap(endpoint.clone(), broker.connector());
    startup.connected(common::WAIT).await.unwrap();
    startup.synchronize_burns().await.unwrap();
    startup.close().await;
    let trouble = endpoint.trouble(space).await.unwrap();
    let conflict = match journal {
        Journal::Intact => None,
        Journal::Fork => Some("burn head fork"),
        Journal::Gap => Some("authority-feed-gap-or-fork"),
    };
    if let Some(reason) = conflict {
        assert_eq!(trouble.contradiction.unwrap().0.kind, reason);
        assert!(trouble.regressions.is_empty());
        assert_eq!(
            endpoint.space_info(space).await.unwrap().state,
            SpaceState::Contradicted
        );
        return;
    }
    assert!(trouble.contradiction.is_none(), "{trouble:?}");
    assert!(endpoint.broker_regressed());
    let client = BrokerClient::start(endpoint.clone(), broker.connector());
    common::eventually(endpoint, || async { client.regressed() }).await;
    let trouble = endpoint.trouble(space).await.unwrap();
    assert_eq!(
        trouble.regressions,
        [(
            rtk_sdk::Regression {
                space: Some(space),
                held: held.0,
                broker: backup.0,
            },
            None
        )]
    );
    assert_eq!(
        endpoint.space_info(space).await.unwrap().state,
        SpaceState::Active
    );
    client.close().await;
}

#[tokio::test]
async fn burn_sync_after_restore_reports_the_shorter_log() {
    return_with_shorter_log(Journal::Intact).await;
}

#[tokio::test]
async fn burn_sync_after_restore_still_detects_a_changed_journal() {
    return_with_shorter_log(Journal::Fork).await;
}

#[tokio::test]
async fn burn_sync_after_restore_still_detects_a_gap_in_the_journal() {
    return_with_shorter_log(Journal::Gap).await;
}

/// §19: no item at the lost position ever reached this device. It knows only
/// the length the sequencer signed. A different suffix cannot prove recovery.
#[tokio::test]
async fn signed_coverage_survives_restart_replay_and_replacement_messages() {
    use rtk_sdk::{BrokerClient, ClientStatus, OutboxStatus};
    use rtk_types::{RequestId, Seq};

    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let mut member = Member::enroll(&pki, 3513, PrincipalKind::Human).await;
    let endpoint = &member.endpoint;
    let client = BrokerClient::start(endpoint.clone(), broker.connector());
    client.connected(common::WAIT).await.unwrap();
    let space = endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let thread = endpoint.space_info(space).await.unwrap().main_thread;
    let first = endpoint
        .send_text(space, thread, "kept".into())
        .await
        .unwrap();
    let backup = client.wait_accepted(first, common::WAIT).await.unwrap();
    let held = Seq(backup.0 + 1);
    let offer = |through| offer_head(&broker, space, through, pki.now(), Journal::Intact);
    offer(held);
    client.synchronize_burns().await.unwrap();
    client.close().await;
    member.reopen(&pki).await;
    let endpoint = &member.endpoint;
    assert_eq!(endpoint.space_info(space).await.unwrap().cursor, backup);
    let startup = BrokerClient::start_bootstrap(endpoint.clone(), broker.connector());
    startup.connected(common::WAIT).await.unwrap();
    offer(backup);
    startup.synchronize_burns().await.unwrap();
    assert!(startup.regressed());
    assert!(endpoint.broker_regressed());
    startup.close().await;
    let waiting = endpoint
        .send_text(space, thread, "keep here".into())
        .await
        .unwrap();
    member.reopen(&pki).await;
    let endpoint = &member.endpoint;
    assert!(endpoint.broker_regressed());
    let loss = rtk_sdk::Regression {
        space: Some(space),
        held: held.0,
        broker: backup.0,
    };
    for end in [backup, Seq(held.0 + 1)] {
        if end > backup {
            for id in [1, 2] {
                broker
                    .sequence_notice(
                        space,
                        rtk_broker::wire::Notice::BudgetSettled {
                            request: RequestId::from_bytes([id; 16]),
                            ledger: "tokens".into(),
                            settlement: rtk_broker::budget::Settlement::Usage { actual: 0 },
                        },
                        None,
                    )
                    .await;
            }
            offer(end);
        }
        let client = BrokerClient::start(endpoint.clone(), broker.connector());
        common::eventually(endpoint, || async { client.regressed() }).await;
        assert_eq!(
            *client.status().borrow(),
            ClientStatus::BrokerRegressed {
                space,
                held,
                broker: backup
            }
        );
        client.synchronize_burns().await.unwrap();
        client.close().await;
        let trouble = endpoint.trouble(space).await.unwrap();
        assert!(trouble.contradiction.is_none());
        assert_eq!(trouble.regressions, [(loss, None)]);
        assert_eq!(endpoint.space_info(space).await.unwrap().cursor, backup);
        assert_eq!(
            endpoint.outbox_status(waiting).await.unwrap(),
            OutboxStatus::Queued
        );
    }
    let proposal = endpoint
        .propose_acknowledgment(rtk_sdk::Acknowledge::Regression(Some(space)))
        .await
        .unwrap();
    let shown = endpoint.proposal(proposal).await.unwrap().text;
    assert!(
        shown.contains(&format!("ended at sequence {}", backup.0)),
        "{shown}"
    );
    assert!(
        shown.contains(&format!("up to sequence {}", held.0)),
        "{shown}"
    );
    endpoint
        .confirm_recovery(proposal, common::confirmed(&member, proposal).await)
        .await
        .unwrap();
    assert!(!endpoint.broker_regressed());
    assert_eq!(endpoint.loss_holding(waiting).await.unwrap(), Some(loss));
}

#[tokio::test]
async fn a_shorter_feed_applied_directly_reports_the_loss_before_native_replay() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 3514, PrincipalKind::Human).await;
    let endpoint = &member.endpoint;
    let space = endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let head = |n| pki.burn_head(space, rtk_types::Seq(n));
    endpoint
        .apply_burn_feed(space, vec![], head(5))
        .await
        .unwrap();
    assert_eq!(
        endpoint
            .apply_burn_feed(space, vec![], head(4))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::BrokerRecordRegressed
    );
    assert!(endpoint.broker_regressed());
    offer_head(
        &broker,
        space,
        rtk_types::Seq(3),
        pki.now(),
        Journal::Intact,
    );
    let client = rtk_sdk::BrokerClient::start_bootstrap(endpoint.clone(), broker.connector());
    client.connected(common::WAIT).await.unwrap();
    client.synchronize_burns().await.unwrap();
    let trouble = endpoint.trouble(space).await.unwrap();
    assert!(trouble.contradiction.is_none());
    assert_eq!(
        trouble.regressions,
        [(
            rtk_sdk::Regression {
                space: Some(space),
                held: 5,
                broker: 3
            },
            None
        )]
    );
    client.close().await;
}

/// A person's own space on `broker`, with the messages in it accepted.
async fn written(
    pki: &common::Pki,
    broker: &common::SqliteBroker,
    member: &Member,
    texts: &[&str],
) -> (
    rtk_sdk::BrokerClient,
    rtk_types::SpaceId,
    rtk_types::ThreadId,
    Vec<rtk_types::Seq>,
) {
    let endpoint = &member.endpoint;
    let client = rtk_sdk::BrokerClient::start(endpoint.clone(), broker.connector());
    client.connected(common::WAIT).await.unwrap();
    let space = endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let thread = endpoint.space_info(space).await.unwrap().main_thread;
    let mut seqs = Vec::new();
    for text in texts {
        let id = endpoint
            .send_text(space, thread, (*text).into())
            .await
            .unwrap();
        seqs.push(client.wait_accepted(id, common::WAIT).await.unwrap());
    }
    (client, space, thread, seqs)
}

/// The person takes the loss of `space`; the text shown.
async fn takes_loss(member: &Member, space: rtk_types::SpaceId) -> String {
    let endpoint = &member.endpoint;
    let proposal = endpoint
        .propose_acknowledgment(rtk_sdk::Acknowledge::Regression(Some(space)))
        .await
        .unwrap();
    let shown = endpoint.proposal(proposal).await.unwrap().text;
    endpoint
        .confirm_recovery(proposal, common::confirmed(member, proposal).await)
        .await
        .unwrap();
    shown
}

/// §19: a device that knows only the signed length compares it before it sends anything, also when
/// it has not read the burns again yet.
#[tokio::test]
async fn the_signed_length_holds_a_send_before_the_next_burn_sync() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 3522, PrincipalKind::Human).await;
    let endpoint = &member.endpoint;
    let (client, space, thread, seqs) = written(&pki, &broker, &member, &["kept"]).await;
    let held = rtk_types::Seq(seqs[0].0 + 1);
    offer_head(&broker, space, held, pki.now(), Journal::Intact);
    client.synchronize_burns().await.unwrap();
    client.close().await;
    let id = endpoint
        .send_text(space, thread, "waits".into())
        .await
        .unwrap();
    let client = rtk_sdk::BrokerClient::start(endpoint.clone(), broker.connector());
    common::eventually(endpoint, || async { client.regressed() }).await;
    assert_eq!(
        endpoint.outbox_status(id).await.unwrap(),
        rtk_sdk::OutboxStatus::Queued
    );
    assert_eq!(
        endpoint.trouble(space).await.unwrap().regressions,
        [(
            rtk_sdk::Regression {
                space: Some(space),
                held: held.0,
                broker: seqs[0].0,
            },
            None
        )]
    );
    client.close().await;
}

/// §19: the first report names everything the device knows of, so the shorter signed list that
/// comes later says nothing new, and a loss the person took is not asked about again.
#[tokio::test]
async fn a_loss_the_person_took_is_not_asked_about_again() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 3523, PrincipalKind::Human).await;
    let endpoint = &member.endpoint;
    let (client, space, _, seqs) = written(&pki, &broker, &member, &["one", "two"]).await;
    let signed = rtk_types::Seq(seqs[1].0 + 1);
    offer_head(&broker, space, signed, pki.now(), Journal::Intact);
    client.synchronize_burns().await.unwrap();
    client.close().await;
    broker.end_record(space, Some(seqs[0]));
    let client = rtk_sdk::BrokerClient::start(endpoint.clone(), broker.connector());
    common::eventually(endpoint, || async { client.regressed() }).await;
    let shown = takes_loss(&member, space).await;
    assert!(
        shown.contains(&format!("up to sequence {}", signed.0)),
        "{shown}"
    );
    // §19: what the acknowledgment means for reading, too.
    assert!(
        shown.contains("new messages of others are not shown there"),
        "{shown}"
    );
    assert!(!endpoint.broker_regressed());
    offer_head(&broker, space, seqs[0], pki.now(), Journal::Intact);
    client.synchronize_burns().await.unwrap();
    client.close().await;
    let trouble = endpoint.trouble(space).await.unwrap();
    assert!(!endpoint.broker_regressed(), "{trouble:?}");
    assert!(trouble.regressions[0].1.is_some());
}

/// §19: a broker that says itself that it lost messages of a space contradicts nobody. A device
/// that has nothing more shows it as the server's loss, and sends nothing there until the broker
/// signs a length again. The rest goes on.
#[tokio::test]
async fn a_space_the_server_closed_is_its_loss_and_opens_with_its_record() {
    use rtk_sdk::OutboxStatus;
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 3525, PrincipalKind::Human).await;
    let endpoint = &member.endpoint;
    let (client, space, thread, seqs) = written(&pki, &broker, &member, &["kept"]).await;
    let other = endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    offer_head(
        &broker,
        other,
        rtk_types::Seq(0),
        pki.now(),
        Journal::Intact,
    );
    broker.burn_sync_page(space, Err(Outcome::BrokerRecordRegressed));
    client.synchronize_burns().await.unwrap();
    assert!(client.regressed() && endpoint.broker_regressed());
    let loss = rtk_sdk::Regression {
        space: Some(space),
        held: seqs[0].0,
        broker: seqs[0].0,
    };
    let trouble = endpoint.trouble(space).await.unwrap();
    assert!(trouble.contradiction.is_none(), "{trouble:?}");
    assert_eq!(trouble.regressions, [(loss, None)]);
    let waiting = endpoint
        .send_text(space, thread, "waits".into())
        .await
        .unwrap();
    let elsewhere = endpoint.space_info(other).await.unwrap().main_thread;
    let sent = endpoint
        .send_text(other, elsewhere, "goes on".into())
        .await
        .unwrap();
    client.wait_accepted(sent, common::WAIT).await.unwrap();
    let shown = takes_loss(&member, space).await;
    assert!(shown.contains("The broker says"), "{shown}");
    assert!(!endpoint.broker_regressed());
    client.synchronize_burns().await.unwrap();
    assert!(!endpoint.broker_regressed(), "taken, and not asked again");
    assert_eq!(
        endpoint.outbox_status(waiting).await.unwrap(),
        OutboxStatus::Queued
    );

    offer_head(&broker, space, seqs[0], pki.now(), Journal::Intact);
    client.synchronize_burns().await.unwrap();
    assert!(
        endpoint
            .trouble(space)
            .await
            .unwrap()
            .regressions
            .is_empty()
    );
    client.wait_accepted(waiting, common::WAIT).await.unwrap();
    client.close().await;
}

/// §3.9, §19. What a server signs of its journals is what the answer rests on: only from the
/// pinned server, never an older report over a newer one, and only while it is fresh.
#[tokio::test]
async fn an_answer_about_journals_rests_on_the_servers_newest_signed_report() {
    use rtk_broker::{JournalReport, JournalSeen, ServingMode};
    use rtk_labels::basis::JOURNAL_DURABLE;
    use rtk_store::{IndependentKind, Qualification};

    let clock = Arc::new(ManualClock::new(SystemClock.now()));
    let pki = Pki::new(clock.clone());
    let member = Member::enroll(&pki, 3522, PrincipalKind::Human).await;
    let endpoint = &member.endpoint;
    let space = endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let report = |store, at| {
        let seen = JournalSeen {
            store,
            reachable: true,
        };
        JournalReport {
            authority: seen,
            evidence: seen,
            mode: ServingMode::Serving,
            dedup_retention: None,
            at,
        }
    };
    let independent = Qualification::Independent {
        kind: IndependentKind::ObjectStore,
    };
    let start = clock.now();

    let before = endpoint.checked_conditions(space).await.unwrap();
    assert_eq!(before.conditions.get(JOURNAL_DURABLE), None);

    let forged = rtk_proto::Signed::sign(report(independent, start), &pki.root).unwrap();
    endpoint.record_journal_report(forged).await.unwrap_err();
    let forged = endpoint.checked_conditions(space).await.unwrap();
    assert_eq!(forged.conditions.get(JOURNAL_DURABLE), None);

    clock.advance(DurationMs::from_mins(1));
    let newest = report(Qualification::LocalOnly, clock.now());
    for signed in [newest, report(independent, start)] {
        endpoint
            .record_journal_report(rtk_proto::Signed::sign(signed, &pki.broker).unwrap())
            .await
            .unwrap();
        let held = endpoint.checked_conditions(space).await.unwrap();
        assert_eq!(held.conditions.get(JOURNAL_DURABLE), Some(&false));
        assert_eq!(held.bases[JOURNAL_DURABLE].at, Some(clock.now()));
    }

    // §19, §20. A server that takes nothing since a restore says so by itself: a member's
    // message only waits, and no refusal ever tells why.
    assert_eq!(endpoint.server_restriction().await.unwrap(), None);
    for (mode, stopped) in [
        (ServingMode::FailClosed, "takes no message"),
        (ServingMode::EvidenceGap, "Messages still pass"),
    ] {
        clock.advance(DurationMs::from_mins(1));
        let restricted = JournalReport {
            mode,
            ..report(independent, clock.now())
        };
        endpoint
            .record_journal_report(rtk_proto::Signed::sign(restricted, &pki.broker).unwrap())
            .await
            .unwrap();
        let told = endpoint.server_restriction().await.unwrap().unwrap();
        assert!(told.contains(stopped), "{told}");
        assert!(told.contains("whoever runs the server"), "{told}");
    }

    clock.advance(DurationMs::from_mins(1));
    let parameter = rtk_types::Param::DedupRetention;
    assert_eq!(
        endpoint
            .checked_conditions(space)
            .await
            .unwrap()
            .parameters
            .get(&parameter),
        None
    );
    let mut moved = report(independent, clock.now());
    moved.dedup_retention = Some(DurationMs::from_days(60));
    endpoint
        .record_journal_report(rtk_proto::Signed::sign(moved, &pki.broker).unwrap())
        .await
        .unwrap();
    assert_eq!(endpoint.server_restriction().await.unwrap(), None);
    let held = endpoint.checked_conditions(space).await.unwrap();
    assert_eq!(held.conditions.get(JOURNAL_DURABLE), Some(&true));
    assert_eq!(held.parameters.get(&parameter), Some(&true));
    assert!(
        held.bases["bound:dedup-retention"]
            .seen
            .contains("5184000000ms")
    );
    clock.advance(DurationMs::from_mins(1));
    let mut short = report(independent, clock.now());
    short.dedup_retention = Some(DurationMs::from_days(1));
    endpoint
        .record_journal_report(rtk_proto::Signed::sign(short, &pki.broker).unwrap())
        .await
        .unwrap();
    assert_eq!(
        endpoint
            .checked_conditions(space)
            .await
            .unwrap()
            .parameters
            .get(&parameter),
        Some(&false)
    );

    clock.advance(DurationMs::from_hours(25));
    let old = endpoint.checked_conditions(space).await.unwrap();
    assert_eq!(old.conditions.get(JOURNAL_DURABLE), None);
    assert_eq!(old.parameters.get(&parameter), None);
    assert!(old.bases[JOURNAL_DURABLE].age.is_some());
}
