//! Bundles (§5.1): signed frames as files, validated exactly as network delivery, with the
//! six-field freshness stamp. A current bundle round-trips; one older than the importer's marks
//! is `bundle-stale` and its content history only; an importer missing a mark holds content
//! `offline-stale` until the feed syncs; a crash mid-import resumes without re-applying; a large
//! export splits into numbered bundles within its limits.
//!
//! Failpoints are process-wide, so the tests in this binary take one lock.

mod common;

use std::collections::BTreeSet;

use common::{CHARGE_E2, Member, Pki, WAIT, direct_space, eventually, introduce};
use rtk_crypto::KeyStore;
use rtk_env::failpoints::{self, Action};
use rtk_policy::Right;
use rtk_proto::{Audience, BundleItem, DispatchPayload, Payload, PrincipalKind, UnverifiedBundle};
use rtk_sdk::{
    BrokerClient, DEVICE_KEY, EffectRunner, HistoryStatus, InboxState, RequestSpec, SdkError,
};
use rtk_types::{DurationMs, Generation, HasOutcome, MessageRef, Outcome, Seq, SpaceId, WakeLevel};

static FAILPOINTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Alice and Bob share a direct space; Bob saw one message online, then went offline while
/// Alice sent `count` more. Returns the space and the references Bob has not received.
async fn offline_history(
    pki: &Pki,
    alice: &Member,
    bob: &Member,
    count: usize,
) -> (SpaceId, Vec<MessageRef>) {
    offline_history_at(pki, &pki.sqlite_broker(), alice, bob, count).await
}

/// As [`offline_history`], through `broker`.
async fn offline_history_at(
    pki: &Pki,
    broker: &common::SqliteBroker,
    alice: &Member,
    bob: &Member,
    count: usize,
) -> (SpaceId, Vec<MessageRef>) {
    introduce(alice, bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = direct_space(pki, alice, &a, bob).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let online = alice
        .endpoint
        .send_text(space, thread, "while you are here".into())
        .await
        .unwrap();
    let seq = a.wait_accepted(online, WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    b.close().await;
    let mut sent = Vec::new();
    for n in 0..count {
        let id = alice
            .endpoint
            .send_text(space, thread, format!("offline {n}"))
            .await
            .unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        sent.push(alice.endpoint.sent_ref(id).await.unwrap());
    }
    a.close().await;
    (space, sent)
}

async fn text_of(member: &Member, message: MessageRef) -> String {
    let dispatched = member.endpoint.dispatch(message).await.unwrap();
    match dispatched.message_value.payload() {
        DispatchPayload::Content(Payload::Text(text)) => text.text.clone(),
        other => panic!("unexpected payload {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bundle_round_trip_applies_every_item_once_through_the_pipeline() {
    let _serial = FAILPOINTS.lock().await;
    let pki = common::system_pki();
    let alice = Member::enroll(&pki, 61, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 62, PrincipalKind::Human).await;
    let (space, sent) = offline_history(&pki, &alice, &bob, 3).await;

    let bundles = alice
        .endpoint
        .export_bundle(space, Seq(0), rtk_proto::MAX_BUNDLE_LEN, 100_000)
        .await
        .unwrap();
    assert_eq!(bundles.len(), 1);
    let stamp = UnverifiedBundle::decode(&bundles[0]).unwrap();
    assert_eq!(stamp.space(), space);

    // Appendix I: a non-default byte limit changes the driver's actual export split.
    let limit = bundles[0].len() as u64 - 1;
    alice
        .endpoint
        .configure_operational_defaults(rtk_types::OperationalDefaults {
            bundle_max_size: limit,
            ..Default::default()
        })
        .await
        .unwrap();
    let bounded = alice
        .endpoint
        .export_bundle(space, Seq(0), rtk_proto::MAX_BUNDLE_LEN, 100_000)
        .await
        .unwrap();
    assert!(bounded.len() > 1);
    assert!(bounded.iter().all(|bytes| bytes.len() as u64 <= limit));
    let first = bob
        .endpoint
        .import_bundle(bundles[0].clone())
        .await
        .unwrap();
    assert_eq!(first.freshness, None, "a current bundle is accepted as is");
    for message in &sent {
        let entry = bob.endpoint.inbox_entry(*message).await.unwrap().unwrap();
        assert_eq!(entry.state, InboxState::InboxOnly);
    }
    assert_eq!(text_of(&bob, sent[2]).await, "offline 2");

    // A repeated import is idempotent: every item reports what it did the first time.
    let second = bob
        .endpoint
        .import_bundle(bundles[0].clone())
        .await
        .unwrap();
    assert_eq!(second.bundle, first.bundle);
    assert_eq!(second.items, first.items);
    let history = bob.endpoint.history(space).await.unwrap();
    for message in &sent {
        assert_eq!(history.iter().filter(|e| e.message == *message).count(), 1);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forged_item_in_a_signed_bundle_is_refused_exactly_as_on_the_network() {
    let _serial = FAILPOINTS.lock().await;
    let pki = common::system_pki();
    let alice = Member::enroll(&pki, 63, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 64, PrincipalKind::Human).await;
    let (space, sent) = offline_history(&pki, &alice, &bob, 2).await;
    let bundle = alice
        .endpoint
        .export_bundle(space, Seq(0), rtk_proto::MAX_BUNDLE_LEN, 100_000)
        .await
        .unwrap()
        .remove(0);
    // The exporter signs whatever it carries: re-seal the bundle with the last item's
    // ciphertext corrupted. The manifest verifies; the item does not.
    let verified = UnverifiedBundle::decode(&bundle)
        .unwrap()
        .verify(&alice.endpoint.device_key())
        .unwrap();
    let mut items = verified.items().to_vec();
    let last = items.len() - 1;
    let BundleItem::Sequenced(deliver) = &mut items[last] else {
        panic!("a sequenced item");
    };
    let middle = deliver.mls.len() / 2;
    deliver.mls[middle] ^= 0x55;
    let key = alice.keystore.signing_key(DEVICE_KEY).unwrap().unwrap();
    let manifest = verified.manifest().clone();
    let forged = rtk_proto::Bundle::seal(
        &key,
        manifest.exporter,
        manifest.space,
        manifest.stamp,
        1,
        1,
        items,
    )
    .unwrap()
    .encode()
    .unwrap();

    let imported = bob.endpoint.import_bundle(forged).await.unwrap();
    assert!(
        imported.items[last].outcome.is_some(),
        "the forged item is refused"
    );
    let history = bob.endpoint.history(space).await.unwrap();
    let refused = history
        .iter()
        .find(|e| e.message.seq == sent[1].seq)
        .unwrap();
    assert!(matches!(refused.status, HistoryStatus::Denied(_)));
    assert!(bob.endpoint.inbox_entry(sent[1]).await.unwrap().is_none());
    // The genuine item before it was applied.
    assert_eq!(text_of(&bob, sent[0]).await, "offline 0");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bundle_older_than_the_importers_marks_is_stale_and_its_content_history_only() {
    let _serial = FAILPOINTS.lock().await;
    let pki = common::system_pki();
    let alice = Member::enroll(&pki, 65, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 66, PrincipalKind::Human).await;
    let (space, sent) = offline_history(&pki, &alice, &bob, 2).await;
    let bundle = alice
        .endpoint
        .export_bundle(space, Seq(0), rtk_proto::MAX_BUNDLE_LEN, 100_000)
        .await
        .unwrap()
        .remove(0);
    // Bob synchronized newer revocation and burn feeds than the exporter had (T-BUN-2).
    bob.endpoint.apply_feeds(pki.feeds(5)).await.unwrap();

    let imported = bob.endpoint.import_bundle(bundle).await.unwrap();
    assert_eq!(imported.freshness, Some(Outcome::BundleStale));
    for message in &sent {
        let entry = bob.endpoint.inbox_entry(*message).await.unwrap().unwrap();
        assert_eq!(entry.state, InboxState::HistoryOnly);
        let refused = bob.endpoint.dispatch(*message).await.unwrap_err();
        assert!(matches!(refused, SdkError::Outcome(Outcome::BundleStale)));
    }
    assert!(bob.endpoint.next_dispatch().await.unwrap().is_none());
}

async fn charge(
    alice: &Member,
    bob: &Member,
    space: SpaceId,
    duration: DurationMs,
) -> (rtk_sdk::OutboxId, rtk_types::RequestId) {
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let capability = alice
        .endpoint
        .grant_capability(
            space,
            alice.endpoint.device_key(),
            BTreeSet::from([Right::new(CHARGE_E2).unwrap()]),
            DurationMs::from_mins(30),
        )
        .await
        .unwrap();
    alice
        .endpoint
        .request(RequestSpec {
            space,
            thread,
            op: CHARGE_E2.into(),
            args: rtk_codec::to_vec(&3u32).unwrap(),
            capability,
            deadline: alice.endpoint.now().saturating_add(duration),
            parent: None,
            audience: Audience::ThreadSubscribers,
            wake: WakeLevel::Normal,
            wake_targets: BTreeSet::from([bob.principal]),
        })
        .await
        .unwrap()
}

/// §5.1 T-BUN-13. Carry a queued request to the broker at its deadline,
/// then carry the sequenced copy to the disconnected recipient.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_requester_sees_timeout_even_at_the_instant_an_overdue_file_is_sequenced() {
    use rtk_env::{Clock, ManualClock, SystemClock};
    let _serial = FAILPOINTS.lock().await;
    let clock = ManualClock::new(SystemClock.now());
    let pki = Pki::new(std::sync::Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 81, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 82, PrincipalKind::Human).await;
    let (space, _) = offline_history_at(&pki, &broker, &alice, &bob, 0).await;
    let before = alice.endpoint.space_info(space).await.unwrap().cursor;
    let duration = DurationMs::from_mins(1);
    let (id, request) = charge(&alice, &bob, space, duration).await;
    let file = alice
        .endpoint
        .export_bundle(space, before, rtk_proto::MAX_BUNDLE_LEN, 100)
        .await
        .unwrap()
        .remove(0);
    let bundle = UnverifiedBundle::decode(&file)
        .unwrap()
        .verify(&alice.endpoint.device_key())
        .unwrap();
    let send = bundle
        .items()
        .iter()
        .find_map(|item| match item {
            BundleItem::SignedOutbound(send) => Some(send.statement.clone()),
            _ => None,
        })
        .unwrap();
    clock.advance(duration);
    let accepted: rtk_proto::SendAccepted = broker
        .sequence_raw(alice.device, send)
        .await
        .open()
        .unwrap();
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    assert_eq!(
        a.wait_accepted(id, WAIT).await.unwrap(),
        accepted.annotation.statement.seq
    );
    let snapshot = alice
        .endpoint
        .request_snapshot(space, request)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(snapshot.outcome, Some(Outcome::TimedOut));
    assert!(!snapshot.accepted);
    let message = accepted.annotation.statement.message_ref();
    assert_eq!(snapshot.message, Some(message));
    let file = alice
        .endpoint
        .export_bundle(space, before, rtk_proto::MAX_BUNDLE_LEN, 100)
        .await
        .unwrap()
        .remove(0);
    let report = bob.endpoint.import_bundle(file).await.unwrap();
    assert!(
        report
            .items
            .iter()
            .any(|item| item.outcome == Some(Outcome::TimedOut)),
        "{report:?}"
    );
    assert!(bob.endpoint.inbox_entry(message).await.unwrap().is_none());
    a.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_imported_from_a_stale_bundle_is_history_and_never_executable() {
    let _serial = FAILPOINTS.lock().await;
    let pki = common::system_pki();
    let alice = Member::enroll(&pki, 75, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 76, PrincipalKind::Human).await;
    let broker = pki.sqlite_broker();
    let (space, _) = offline_history_at(&pki, &broker, &alice, &bob, 0).await;
    // While Bob is offline Alice sends a typed E2 request; it reaches him only in a bundle.
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    let (sent, request) = charge(&alice, &bob, space, DurationMs::from_hours(1)).await;
    a.wait_accepted(sent, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(sent).await.unwrap();
    a.close().await;
    let bundle = alice
        .endpoint
        .export_bundle(
            space,
            Seq(message.seq.0 - 1),
            rtk_proto::MAX_BUNDLE_LEN,
            100_000,
        )
        .await
        .unwrap()
        .remove(0);
    // Bob already holds newer authority than the exporter stamped.
    bob.endpoint.apply_feeds(pki.feeds(5)).await.unwrap();
    let imported = bob.endpoint.import_bundle(bundle).await.unwrap();
    assert_eq!(imported.freshness, Some(Outcome::BundleStale));
    let history = bob.endpoint.history(space).await.unwrap();
    assert_eq!(
        history
            .iter()
            .find(|entry| entry.message == message)
            .map(|entry| entry.status.clone()),
        Some(HistoryStatus::HistoryOnly)
    );
    // Not dispatched, not authorizing a tool, not claimable, not runnable (§5.1).
    assert_eq!(
        bob.endpoint.dispatch(message).await.unwrap_err().outcome(),
        Outcome::BundleStale
    );
    assert_eq!(
        bob.endpoint
            .authorize_tool(message, CHARGE_E2.into(), rtk_codec::to_vec(&3u32).unwrap())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::BundleStale
    );
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    let runner = EffectRunner::new(bob.endpoint.clone());
    assert_eq!(
        runner
            .claim(&b, space, request, Generation(1))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::BundleStale
    );
    b.close().await;
}

async fn without_kt(pki: &Pki, seed: u64) -> Member {
    let mut partial = pki.feeds(1);
    partial.statement.kt_head = None;
    partial.statement.kt_at = None;
    partial = rtk_proto::Signed::sign(partial.statement, &pki.broker).unwrap();
    Member::enroll_with_feeds(pki, seed, PrincipalKind::Human, partial).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_offline_item_buffered_across_feed_sync_needs_no_second_sync() {
    let _serial = FAILPOINTS.lock().await;
    let pki = common::system_pki();
    let alice = Member::enroll(&pki, 83, PrincipalKind::Human).await;
    let bob = without_kt(&pki, 84).await;
    let (space, sent) = offline_history(&pki, &alice, &bob, 2).await;
    let files = alice
        .endpoint
        .export_bundle_with_options(
            space,
            Seq(sent[0].seq.0 - 1),
            rtk_proto::MAX_BUNDLE_LEN,
            1,
            false,
        )
        .await
        .unwrap();
    let tail = bob.endpoint.import_bundle(files[1].clone()).await.unwrap();
    assert_eq!(tail.freshness, Some(Outcome::OfflineStale));
    assert_eq!(tail.items[0].waiting_for, Some((space, sent[0].seq)));
    bob.endpoint.apply_feeds(pki.feeds(1)).await.unwrap();
    bob.endpoint.import_bundle(files[0].clone()).await.unwrap();
    assert_eq!(
        bob.endpoint
            .inbox_entry(sent[1])
            .await
            .unwrap()
            .unwrap()
            .state,
        InboxState::InboxOnly
    );
    assert_eq!(text_of(&bob, sent[1]).await, "offline 1");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_importer_missing_a_mark_holds_content_offline_stale_until_it_syncs() {
    let _serial = FAILPOINTS.lock().await;
    let pki = common::system_pki();
    let alice = Member::enroll(&pki, 67, PrincipalKind::Human).await;
    // Bob never obtained a KT head (T-BUN-3: an endpoint without marks).
    let bob = without_kt(&pki, 68).await;
    let broker = pki.sqlite_broker();
    let (space, mut sent) = offline_history_at(&pki, &broker, &alice, &bob, 1).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let mut once = rtk_sdk::Compose::new(
        space,
        thread,
        Payload::Text(rtk_proto::TextPayload {
            text: "read once".into(),
            supersedes: None,
        }),
    );
    once.burn = Some(rtk_proto::HeaderBurnClass {
        triggers: rtk_types::BurnClass::new([rtk_types::BurnTrigger::ViewOnce]),
        hide_until_floor: false,
    });
    let id = alice.endpoint.send(once).await.unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    sent.push(alice.endpoint.sent_ref(id).await.unwrap());
    let mut compose = rtk_sdk::Compose::new(
        space,
        thread,
        Payload::Text(rtk_proto::TextPayload {
            text: "with a file".into(),
            supersedes: None,
        }),
    );
    compose.attachments.push(
        alice
            .endpoint
            .prepare_attachment(
                space,
                std::io::Cursor::new(b"brief".to_vec()),
                "brief.txt".into(),
                "text/plain".into(),
                5,
                &a,
            )
            .await
            .unwrap(),
    );
    let id = alice.endpoint.send(compose).await.unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let file = alice.endpoint.sent_ref(id).await.unwrap();
    sent.push(file);
    a.close().await;
    let bundle = alice
        .endpoint
        .export_bundle(space, Seq(0), rtk_proto::MAX_BUNDLE_LEN, 100_000)
        .await
        .unwrap()
        .remove(0);

    let imported = bob.endpoint.import_bundle(bundle).await.unwrap();
    assert_eq!(imported.freshness, Some(Outcome::OfflineStale));
    assert_eq!(
        imported.items.iter().filter(|item| item.history).count(),
        sent.len()
    );
    for message in &sent {
        let entry = bob.endpoint.inbox_entry(*message).await.unwrap().unwrap();
        assert_eq!(entry.state, InboxState::Held(Outcome::OfflineStale));
        #[cfg(feature = "surface")]
        {
            let view = bob.endpoint.message_view(*message).await.unwrap();
            assert_eq!(serde_json::to_value(view.state).unwrap(), "offline-stale");
            assert_eq!(view.text.is_some(), *message != sent[1]);
        }
    }
    assert!(matches!(
        bob.endpoint.release_offline_stale().await,
        Err(SdkError::Outcome(Outcome::OfflineStale))
    ));
    // Its burns are unknown too, so the file stays closed (§5.1).
    let nowhere = common::blobs::Blobs::start(&pki).await;
    assert_eq!(
        bob.endpoint
            .read_attachment(file, 0, 5, &nowhere)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::OfflineStale
    );
    // Synchronized from an authoritative source: the marking clears.
    bob.endpoint.apply_feeds(pki.feeds(2)).await.unwrap();
    for message in &sent {
        let entry = bob.endpoint.inbox_entry(*message).await.unwrap().unwrap();
        assert_eq!(entry.state, InboxState::InboxOnly);
    }
    #[cfg(feature = "surface")]
    {
        assert_eq!(
            bob.endpoint.message_view(sent[0]).await.unwrap().state,
            rtk_api::dto::MessageStateView::Validated
        );
        assert_eq!(
            bob.endpoint
                .take_view(sent[1])
                .await
                .unwrap()
                .text
                .as_deref(),
            Some("read once")
        );
    }
    assert_eq!(text_of(&bob, sent[0]).await, "offline 0");
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    let read = bob.endpoint.read_attachment(file, 0, 5, &b).await;
    assert_eq!(read.unwrap().as_slice(), b"brief");
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_crash_mid_import_resumes_without_re_applying_any_item() {
    let _serial = FAILPOINTS.lock().await;
    let pki = common::system_pki();
    let alice = Member::enroll(&pki, 69, PrincipalKind::Human).await;
    let mut bob = Member::enroll(&pki, 70, PrincipalKind::Human).await;
    let (space, sent) = offline_history(&pki, &alice, &bob, 3).await;
    let bundle = alice
        .endpoint
        .export_bundle(
            space,
            Seq(sent[0].seq.0 - 1),
            rtk_proto::MAX_BUNDLE_LEN,
            100_000,
        )
        .await
        .unwrap()
        .remove(0);

    // The import dies right after its first item committed (T-BUN-8).
    failpoints::set("import.after_item", Action::Error);
    let crashed = bob.endpoint.import_bundle(bundle.clone()).await;
    failpoints::remove("import.after_item");
    assert!(crashed.is_err());
    bob.reopen(&pki).await;
    let resumed = bob.endpoint.import_bundle(bundle.clone()).await.unwrap();
    let again = bob.endpoint.import_bundle(bundle).await.unwrap();
    assert_eq!(resumed.items, again.items);
    let history = bob.endpoint.history(space).await.unwrap();
    for message in &sent {
        assert_eq!(
            history.iter().filter(|e| e.message == *message).count(),
            1,
            "each item is applied exactly once"
        );
        let entry = bob.endpoint.inbox_entry(*message).await.unwrap().unwrap();
        assert_eq!(entry.state, InboxState::InboxOnly);
    }
    assert_eq!(text_of(&bob, sent[1]).await, "offline 1");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_large_export_splits_into_numbered_bundles_within_the_limits() {
    let _serial = FAILPOINTS.lock().await;
    let pki = common::system_pki();
    let alice = Member::enroll(&pki, 71, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 72, PrincipalKind::Human).await;
    let (space, sent) = offline_history(&pki, &alice, &bob, 5).await;
    let bundles = alice
        .endpoint
        .export_bundle(space, Seq(sent[0].seq.0 - 1), rtk_proto::MAX_BUNDLE_LEN, 2)
        .await
        .unwrap();
    assert_eq!(bundles.len(), 3, "five items at two per bundle");
    for (index, bytes) in bundles.iter().enumerate() {
        let bundle = UnverifiedBundle::decode(bytes)
            .unwrap()
            .verify(&alice.endpoint.device_key())
            .unwrap();
        assert_eq!(bundle.manifest().number as usize, index + 1);
        assert_eq!(bundle.manifest().count, 3);
        assert!(bundle.items().len() <= 2);
    }
    for bytes in bundles {
        bob.endpoint.import_bundle(bytes).await.unwrap();
    }
    for message in &sent {
        assert!(bob.endpoint.inbox_entry(*message).await.unwrap().is_some());
    }
}

async fn offline_with_ceiling(
    pki: &Pki,
    broker: &common::SqliteBroker,
    ceiling: DurationMs,
) -> (Member, Member, BrokerClient, SpaceId) {
    use rtk_policy::SpaceTemplate;
    let alice = Member::enroll(pki, 6801, PrincipalKind::Human).await;
    let bob = Member::enroll(pki, 6802, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_named_space(
            pki.template(SpaceTemplate::Team),
            rtk_sdk::SpaceKind::Group,
            rtk_sdk::space_management::CreationOptions {
                name: "Short retention".into(),
                policy: None,
                confidentiality: rtk_types::Confidentiality::Sealed,
                discoverability: rtk_types::Discoverability::Private,
                default_burn: None,
                retention: rtk_types::RetentionClass::new(DurationMs::ZERO, Some(ceiling)),
                group: Default::default(),
                witness_k: None,
                kt_max_staleness: None,
                verified_within: None,
            },
        )
        .await
        .unwrap();
    common::join(pki, &alice, &a, &bob, space).await;
    common::confirm_growth(&alice, space).await;
    assert_eq!(
        bob.endpoint
            .managed_policy(space)
            .await
            .unwrap()
            .retention_ceiling,
        Some(ceiling)
    );
    b.close().await;
    (alice, bob, a, space)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_early_message_waits_for_the_policy_that_raised_its_floor_and_ceiling() {
    let _serial = FAILPOINTS.lock().await;
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let (alice, bob, a, space) =
        offline_with_ceiling(&pki, &broker, DurationMs::from_days(1)).await;
    let info = bob.endpoint.space_info(space).await.unwrap();
    let floor = DurationMs::from_days(2);
    let change = rtk_sdk::space_management::PolicyChange {
        retention: rtk_types::RetentionClass::new(floor, Some(DurationMs::from_days(3))),
        ..Default::default()
    };
    let (id, generation) = alice
        .endpoint
        .change_space_policy(space, info.policy_generation, change)
        .await
        .unwrap();
    let policy_seq = a.wait_accepted(id, WAIT).await.unwrap();
    eventually(&alice.endpoint, || async {
        alice
            .endpoint
            .space_info(space)
            .await
            .unwrap()
            .policy_generation
            == generation
    })
    .await;
    let prefix = alice
        .endpoint
        .export_bundle_with_options(space, info.cursor, rtk_proto::MAX_BUNDLE_LEN, 100, false)
        .await
        .unwrap();
    let id = alice
        .endpoint
        .send_text(space, info.main_thread, "under the new hold".into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    let tail = alice
        .endpoint
        .export_bundle_with_options(space, policy_seq, rtk_proto::MAX_BUNDLE_LEN, 100, false)
        .await
        .unwrap()
        .remove(0);
    a.close().await;
    let bundle = UnverifiedBundle::decode(&tail)
        .unwrap()
        .verify(&alice.endpoint.device_key())
        .unwrap();
    assert!(bundle.items().iter().any(|item| matches!(item, BundleItem::Sequenced(d)
        if d.annotation.statement.message_ref() == message && d.header.statement.retention_class.floor() == floor)));
    let early = bob.endpoint.import_bundle(tail.clone()).await.unwrap();
    assert_eq!(early.items[0].outcome, Some(Outcome::DependencyMissing));
    assert_eq!(early.items[0].waiting_for, Some((space, policy_seq)));
    assert!(bob.endpoint.body(message).await.is_err());
    for file in prefix {
        bob.endpoint.import_bundle(file).await.unwrap();
    }
    assert_eq!(
        bob.endpoint.space_info(space).await.unwrap().cursor,
        message.seq
    );
    bob.endpoint.import_bundle(tail).await.unwrap();
    assert_eq!(text_of(&bob, message).await, "under the new hold");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expired_content_leaves_no_gap_before_the_next_live_message() {
    use rtk_env::{Clock, ManualClock, SystemClock};
    let _serial = FAILPOINTS.lock().await;
    let clock = ManualClock::new(SystemClock.now());
    let pki = Pki::new(std::sync::Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    let (alice, bob, a, space) =
        offline_with_ceiling(&pki, &broker, DurationMs::from_secs(30)).await;
    let info = bob.endpoint.space_info(space).await.unwrap();
    let send = async |text: &str| {
        let id = alice
            .endpoint
            .send_text(space, info.main_thread, text.into())
            .await
            .unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        alice.endpoint.sent_ref(id).await.unwrap()
    };
    let space_limited = send("expires at the space ceiling").await;
    clock.advance(DurationMs::from_secs(15));
    let short = async |text: &str| {
        let mut compose = rtk_sdk::Compose::new(
            space,
            info.main_thread,
            Payload::Text(rtk_proto::TextPayload {
                text: text.into(),
                supersedes: None,
            }),
        );
        compose.retention =
            rtk_types::RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_secs(10)));
        let id = alice.endpoint.send(compose).await.unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        alice.endpoint.sent_ref(id).await.unwrap()
    };
    let old = short("expires before the space").await;
    // A second short-lived message reaches the receiver while still live,
    // but the missing prefix is not supplied until both have expired.
    let delayed = short("waiting behind the gap").await;
    let tail = alice
        .endpoint
        .export_bundle_with_options(space, old.seq, rtk_proto::MAX_BUNDLE_LEN, 1, false)
        .await
        .unwrap()
        .remove(0);
    let waiting = bob.endpoint.import_bundle(tail).await.unwrap();
    assert_eq!(
        waiting.items[0].waiting_for,
        Some((space, space_limited.seq))
    );
    let live = send("current").await;
    a.close().await;
    let file = alice
        .endpoint
        .export_bundle(space, info.cursor, rtk_proto::MAX_BUNDLE_LEN, 100)
        .await
        .unwrap()
        .remove(0);
    let verified = UnverifiedBundle::decode(&file)
        .unwrap()
        .verify(&alice.endpoint.device_key())
        .unwrap();
    let space_index = verified
        .items()
        .iter()
        .position(|item| {
            matches!(item, BundleItem::Sequenced(d)
            if d.annotation.statement.message_ref() == space_limited && !d.mls.is_empty())
        })
        .unwrap();
    let index = verified
        .items()
        .iter()
        .position(|item| {
            matches!(item, BundleItem::Sequenced(d)
            if d.annotation.statement.message_ref() == old && !d.mls.is_empty()
            && d.header.statement.retention_class.ceiling() == Some(DurationMs::from_secs(10)))
        })
        .unwrap();
    clock.advance(DurationMs::from_secs(15));
    let report = bob.endpoint.import_bundle(file.clone()).await.unwrap();
    assert_eq!(
        report.items[space_index].outcome,
        Some(Outcome::ExpiredUndelivered)
    );
    assert_eq!(
        report.items[index].outcome,
        Some(Outcome::ExpiredUndelivered)
    );
    assert!(bob.endpoint.inbox_entry(delayed).await.unwrap().is_none());
    assert_eq!(
        bob.endpoint
            .history_entry(delayed)
            .await
            .unwrap()
            .unwrap()
            .status,
        HistoryStatus::Withheld
    );
    assert!(bob.endpoint.body(old).await.is_err());
    assert!(bob.endpoint.inbox_entry(old).await.unwrap().is_none());
    assert_eq!(text_of(&bob, live).await, "current");
    assert_eq!(
        bob.endpoint.import_bundle(file).await.unwrap().items,
        report.items
    );
}

/// The first pass has no room for the last file. No session can supply a
/// missing message here: only replay of the same file can finish the history.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_beyond_the_receive_window_can_be_retried_after_its_prefix() {
    let _serial = FAILPOINTS.lock().await;
    let pki = common::system_pki();
    let alice = Member::enroll(&pki, 6811, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 6812, PrincipalKind::Human).await;
    let (space, sent) = offline_history(&pki, &alice, &bob, 1025).await;
    let files = alice
        .endpoint
        .export_bundle_with_options(
            space,
            Seq(sent[0].seq.0 - 1),
            rtk_proto::MAX_BUNDLE_LEN,
            1024,
            false,
        )
        .await
        .unwrap();
    let [prefix, tail] = files.as_slice() else {
        panic!("one full file and one final message")
    };
    let last = sent[1024];
    let first = bob.endpoint.import_bundle(tail.clone()).await.unwrap();
    assert_eq!(first.items[0].waiting_for, None);
    assert_eq!(first.items[0].outcome, Some(Outcome::DependencyMissing));
    // What was dropped was seen: until Bob has come to it, he may lack a stop.
    let held = async || bob.endpoint.space_info(space).await.unwrap().agents_held;
    assert!(held().await);
    bob.endpoint.import_bundle(prefix.clone()).await.unwrap();
    assert!(held().await);
    assert_eq!(
        bob.endpoint.space_info(space).await.unwrap().cursor,
        sent[1023].seq
    );
    assert!(bob.endpoint.inbox_entry(last).await.unwrap().is_none());
    let retried = bob.endpoint.import_bundle(tail.clone()).await.unwrap();
    assert_eq!(retried.items[0].outcome, None);
    assert_eq!(
        bob.endpoint
            .import_bundle(tail.clone())
            .await
            .unwrap()
            .items,
        retried.items
    );
    assert_eq!(text_of(&bob, last).await, "offline 1024");
    assert!(!held().await);
    assert_eq!(
        bob.endpoint
            .history(space)
            .await
            .unwrap()
            .iter()
            .filter(|entry| entry.message == last)
            .count(),
        1
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_transport_still_delivers_a_newer_contact_refusal() {
    let _serial = FAILPOINTS.lock().await;
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 657, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 658, PrincipalKind::Human).await;
    let (space, _) = offline_history_at(&pki, &broker, &alice, &bob, 0).await;
    let a = common::consent::online(&broker, &alice).await;
    let mut rules = common::consent::manifest(&alice).await;
    rules.base_version = Some(rules.version);
    rules.version += 1;
    rules.rules.push(common::consent::rule(
        rtk_proto::ConsentSubject::Anyone,
        rtk_proto::ConsentAction::Contact,
        rtk_proto::ConsentDecision::Deny,
    ));
    alice.endpoint.narrow_consent(rules).await.unwrap();
    let id = alice.endpoint.publish_contact_consent(space).await.unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let bundle = alice
        .endpoint
        .export_bundle(space, Seq(0), rtk_proto::MAX_BUNDLE_LEN, 100_000)
        .await
        .unwrap()
        .remove(0);
    bob.endpoint.apply_feeds(pki.feeds(5)).await.unwrap();
    let imported = bob.endpoint.import_bundle(bundle).await.unwrap();
    assert_eq!(imported.freshness, Some(Outcome::BundleStale));
    let intro = bob
        .endpoint
        .send_introduction(space, alice.principal, bob.principal, "hello".into())
        .await;
    assert_eq!(
        intro.unwrap_err().outcome(),
        Outcome::DeclinedByRecipientPolicy
    );
    a.close().await;
}
