//! The fake external system honors (or ignores) idempotency keys as its mode says.

mod common;

use std::time::Duration;

use rtk_testkit::{ExternalCounts, ExternalFake, ExternalMode, IDEMPOTENCY_KEY, TestCa};

const LONG: ExternalMode = ExternalMode::Conforming {
    retention: Duration::from_secs(3600),
};

async fn effect(ca: &TestCa, fake: &ExternalFake, key: Option<&str>) -> common::Response {
    let headers: Vec<(&str, &str)> = key.map(|k| (IDEMPOTENCY_KEY, k)).into_iter().collect();
    common::post(ca, &fake.effect_url(), &headers, b"{\"op\":\"charge\"}").await
}

#[tokio::test]
async fn conforming_system_acts_once_per_key_and_replays_the_outcome() {
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, LONG).await;

    let first = effect(&ca, &fake, Some("k1")).await;
    let retry = effect(&ca, &fake, Some("k1")).await;
    let other = effect(&ca, &fake, Some("k2")).await;

    assert_eq!((first.status, first.text()), (200, "{\"outcome\":1}"));
    assert!(first.headers.get("idempotent-replayed").is_none());
    assert_eq!((retry.status, retry.text()), (200, "{\"outcome\":1}"));
    assert_eq!(retry.headers["idempotent-replayed"], "true");
    assert_eq!(other.text(), "{\"outcome\":2}");
    assert_eq!(fake.performed_for("k1"), 1);
    assert_eq!(
        fake.counts(),
        ExternalCounts {
            requests: 3,
            performed: 2,
            replayed: 1,
            duplicates: 0,
            lookups: 0,
        }
    );
}

#[tokio::test]
async fn conforming_system_answers_outcome_lookups_by_key() {
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, LONG).await;
    effect(&ca, &fake, Some("done-key")).await;

    let found = common::get(&ca, &fake.outcome_url("done-key")).await;
    let unknown = common::get(&ca, &fake.outcome_url("never-sent")).await;

    assert_eq!((found.status, found.text()), (200, "{\"outcome\":1}"));
    assert_eq!(unknown.status, 404);
    assert_eq!(fake.counts().lookups, 2);
    assert_eq!(fake.counts().performed, 1, "lookups never act");
}

#[tokio::test]
async fn conforming_system_refuses_a_request_without_a_key() {
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, LONG).await;

    let response = effect(&ca, &fake, None).await;

    assert_eq!(response.status, 400);
    assert_eq!(fake.counts().performed, 0);
}

#[tokio::test]
async fn conforming_system_forgets_keys_after_its_retention_window() {
    let ca = TestCa::new();
    let retention = Duration::from_secs(1);
    let fake = ExternalFake::start(&ca, ExternalMode::Conforming { retention }).await;
    effect(&ca, &fake, Some("k")).await;
    assert_eq!(
        effect(&ca, &fake, Some("k")).await.text(),
        "{\"outcome\":1}"
    );

    tokio::time::sleep(retention + Duration::from_millis(200)).await;

    assert_eq!(
        common::get(&ca, &fake.outcome_url("k")).await.status,
        404,
        "lookup after the window finds nothing"
    );
    assert_eq!(
        effect(&ca, &fake, Some("k")).await.text(),
        "{\"outcome\":2}",
        "a retry after the window acts again"
    );
    assert_eq!(fake.counts().duplicates, 1);
    assert_eq!(fake.performed_for("k"), 2);
}

#[tokio::test]
async fn non_conforming_system_acts_on_every_request_and_counts_duplicates() {
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;

    let first = effect(&ca, &fake, Some("k")).await;
    let retry = effect(&ca, &fake, Some("k")).await;
    let unkeyed = effect(&ca, &fake, None).await;
    let lookup = common::get(&ca, &fake.outcome_url("k")).await;

    assert_eq!(first.text(), "{\"outcome\":1}");
    assert_eq!(retry.text(), "{\"outcome\":2}");
    assert!(retry.headers.get("idempotent-replayed").is_none());
    assert_eq!(unkeyed.status, 200, "a plain E3 call needs no key");
    assert_eq!(lookup.status, 404, "no outcome lookup");
    assert_eq!(fake.performed_for("k"), 2);
    assert_eq!(
        fake.counts(),
        ExternalCounts {
            requests: 3,
            performed: 3,
            replayed: 0,
            duplicates: 1,
            lookups: 1,
        }
    );
}

#[tokio::test]
async fn outcome_lookups_find_keys_with_url_significant_characters() {
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, LONG).await;
    let keys = ["a/b+c==", "50%off", "q?x#y&z", "two words", "%2F"];
    for key in keys {
        effect(&ca, &fake, Some(key)).await;
    }

    for (i, key) in keys.into_iter().enumerate() {
        let found = common::get(&ca, &fake.outcome_url(key)).await;
        assert_eq!(
            (found.status, found.text()),
            (200, format!("{{\"outcome\":{}}}", i + 1).as_str()),
            "{key:?}"
        );
    }
}
