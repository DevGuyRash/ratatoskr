//! Bundles (§5.1): signed frames as files, validated exactly as network delivery, with the
//! six-field freshness stamp. A current bundle round-trips; one older than the importer's marks
//! is `bundle-stale` and its content history only; an importer missing a mark holds content
//! `offline-stale` until the feed syncs; a crash mid-import resumes without re-applying; a large
//! export splits into numbered bundles within its limits.
//!
//! Failpoints are process-wide, so the tests in this binary take one lock.

mod common;

use common::{Member, Pki, WAIT, direct_space, eventually, introduce};
use rtk_crypto::KeyStore;
use rtk_env::failpoints::{self, Action};
use rtk_proto::{BundleItem, DispatchPayload, Payload, PrincipalKind, UnverifiedBundle};
use rtk_sdk::{BrokerClient, DEVICE_KEY, HistoryStatus, InboxState, SdkError};
use rtk_types::{MessageRef, Outcome, Seq, SpaceId};

static FAILPOINTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Alice and Bob share a direct space; Bob saw one message online, then went offline while
/// Alice sent `count` more. Returns the space and the references Bob has not received.
async fn offline_history(
    pki: &Pki,
    alice: &Member,
    bob: &Member,
    count: usize,
) -> (SpaceId, Vec<MessageRef>) {
    introduce(alice, bob).await;
    let broker = pki.sqlite_broker();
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

    let first = bob
        .endpoint
        .import_bundle(bundles[0].clone())
        .await
        .unwrap();
    assert_eq!(first.freshness, None, "a current bundle is accepted as is");
    for message in &sent {
        let entry = bob.endpoint.inbox_entry(*message).await.unwrap().unwrap();
        assert_eq!(entry.state, InboxState::Pending);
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_importer_missing_a_mark_holds_content_offline_stale_until_it_syncs() {
    let _serial = FAILPOINTS.lock().await;
    let pki = common::system_pki();
    let alice = Member::enroll(&pki, 67, PrincipalKind::Human).await;
    // Bob never obtained a KT head (T-BUN-3: an endpoint without marks).
    let mut partial = pki.feeds(1);
    partial.kt_head = None;
    let bob = Member::enroll_with_feeds(&pki, 68, PrincipalKind::Human, partial).await;
    let (space, sent) = offline_history(&pki, &alice, &bob, 2).await;
    let bundle = alice
        .endpoint
        .export_bundle(space, Seq(0), rtk_proto::MAX_BUNDLE_LEN, 100_000)
        .await
        .unwrap()
        .remove(0);

    let imported = bob.endpoint.import_bundle(bundle).await.unwrap();
    assert_eq!(imported.freshness, Some(Outcome::OfflineStale));
    for message in &sent {
        let entry = bob.endpoint.inbox_entry(*message).await.unwrap().unwrap();
        assert_eq!(entry.state, InboxState::Held(Outcome::OfflineStale));
    }
    assert!(matches!(
        bob.endpoint.release_offline_stale().await,
        Err(SdkError::Outcome(Outcome::OfflineStale))
    ));
    // Synchronized from an authoritative source: the marking clears.
    bob.endpoint.apply_feeds(pki.feeds(2)).await.unwrap();
    assert_eq!(bob.endpoint.release_offline_stale().await.unwrap(), 2);
    assert_eq!(text_of(&bob, sent[0]).await, "offline 0");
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
        assert_eq!(entry.state, InboxState::Pending);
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
