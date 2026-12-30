//! The fake external system honors (or ignores) idempotency keys as its mode says.

mod common;

use std::time::Duration;

use rtk_testkit::{
    Disposition, ExternalCounts, ExternalFake, ExternalMode, IDEMPOTENCY_KEY, TestCa,
    assert_pending, with_paused_time,
};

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
async fn a_lookup_outage_exposes_neither_success_nor_absence_and_preserves_keys() {
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, LONG).await;
    fake.set_lookup_outage(true);
    assert_eq!(effect(&ca, &fake, Some("done")).await.status, 200);
    for key in ["done", "missing"] {
        assert_eq!(common::get(&ca, &fake.outcome_url(key)).await.status, 503);
    }
    assert_eq!(fake.set_lookup_outage(false), 3);
    assert_eq!(
        common::get(&ca, &fake.outcome_url("done")).await.status,
        200
    );
    assert_eq!(
        common::get(&ca, &fake.outcome_url("missing")).await.status,
        404
    );
    assert_eq!(fake.counts().performed, 1);
    assert_eq!(fake.counts().lookups, 4);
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
    with_paused_time(async {
        let ca = TestCa::new();
        let retention = Duration::from_secs(1);
        let fake = ExternalFake::start(&ca, ExternalMode::Conforming { retention }).await;
        effect(&ca, &fake, Some("k")).await;
        assert_eq!(
            effect(&ca, &fake, Some("k")).await.text(),
            "{\"outcome\":1}"
        );

        tokio::time::advance(retention - Duration::from_millis(1)).await;
        assert_eq!(common::get(&ca, &fake.outcome_url("k")).await.status, 200);
        tokio::time::advance(Duration::from_millis(2)).await;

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
    })
    .await;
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

#[tokio::test]
async fn a_failure_before_the_effect_leaves_nothing_to_look_up() {
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, LONG).await;
    fake.queue(Disposition::FailBefore(503));

    let failed = effect(&ca, &fake, Some("k")).await;
    let lookup = common::get(&ca, &fake.outcome_url("k")).await;
    let retry = effect(&ca, &fake, Some("k")).await;

    assert_eq!(failed.status, 503);
    assert_eq!(lookup.status, 404, "the effect did not happen");
    assert_eq!(
        (retry.status, retry.text()),
        (200, "{\"outcome\":1}"),
        "the queued failure is used once; the retry acts"
    );
    assert!(retry.headers.get("idempotent-replayed").is_none());
    assert_eq!(fake.performed_for("k"), 1);
    assert_eq!(fake.counts().requests, 2);
}

#[tokio::test]
async fn a_failure_after_the_effect_hides_an_outcome_that_lookup_finds() {
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, LONG).await;
    fake.queue(Disposition::FailAfter(500));

    let failed = effect(&ca, &fake, Some("k")).await;
    let lookup = common::get(&ca, &fake.outcome_url("k")).await;
    let retry = effect(&ca, &fake, Some("k")).await;

    assert_eq!(failed.status, 500);
    assert_eq!((lookup.status, lookup.text()), (200, "{\"outcome\":1}"));
    assert_eq!(retry.headers["idempotent-replayed"], "true");
    assert_eq!(
        fake.performed_for("k"),
        1,
        "the retry with the same key replays"
    );
}

#[tokio::test]
async fn a_dropped_connection_loses_the_answer_to_an_effect_that_happened() {
    let ca = TestCa::new();
    let fake = ExternalFake::start(&ca, ExternalMode::NonConforming).await;
    fake.queue(Disposition::DropAfter);

    let dropped = common::try_request(&ca, "POST", &fake.effect_url(), &[], b"x").await;
    let next = effect(&ca, &fake, None).await;

    assert!(
        dropped.is_err(),
        "no response: {:?}",
        dropped.map(|r| r.status)
    );
    assert_eq!(
        next.text(),
        "{\"outcome\":2}",
        "the effect behind the drop happened"
    );
    assert_eq!(fake.counts().performed, 2);
}

#[tokio::test]
async fn a_late_answer_outlasts_a_caller_that_gives_up_after_the_effect() {
    with_paused_time(async {
        let ca = TestCa::new();
        let fake = ExternalFake::start(&ca, LONG).await;
        fake.queue(Disposition::DelayAfter(Duration::from_secs(5)));
        let gave_up =
            tokio::time::timeout(Duration::from_millis(300), effect(&ca, &fake, Some("k")));
        tokio::pin!(gave_up);
        tokio::select! {
            _ = &mut gave_up => panic!("caller completed before the effect was observed"),
            _ = fake.wait_for_performed(1) => {}
        }
        tokio::time::advance(Duration::from_millis(299)).await;
        assert_pending(&mut gave_up).await;
        tokio::time::advance(Duration::from_millis(2)).await;
        assert!(gave_up.await.is_err(), "the answer is held back");
        let lookup = common::get(&ca, &fake.outcome_url("k")).await;
        assert_eq!((lookup.status, lookup.text()), (200, "{\"outcome\":1}"));
        assert_eq!(fake.performed_for("k"), 1);
    })
    .await;
}
