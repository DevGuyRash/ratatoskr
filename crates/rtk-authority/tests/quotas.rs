mod support;
use rtk_env::Clock;
use rtk_proto::*;
use rtk_store::{SqliteJournalStore, SqlitePrimaryStore};
use rtk_types::*;
use std::sync::Arc;
use support::Fixture;

#[tokio::test]
async fn unauthenticated_begins_cannot_exhaust_registered_callers() {
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let (human, _) = f.enroll(&a, 2, PrincipalKind::Human).await;
    let principal = human.credential.statement.principal_id;
    let before = a.journal_head().await.unwrap();
    for n in 0..4096u16 {
        let mut id = [0xEE; 16];
        id[..2].copy_from_slice(&n.to_be_bytes());
        let result = a
            .begin_device_code(
                PrincipalId::from_bytes(id),
                PrincipalId::from_bytes(id),
                &mut f.rng,
            )
            .await;
        assert_eq!(result.err().unwrap().outcome(), Outcome::NotAdmitted);
    }
    a.resolve_handle(principal, "someone@example.org")
        .await
        .unwrap();
    let target = PrincipalId::from_bytes([42; 16]);
    a.begin_device_code(principal, target, &mut f.rng)
        .await
        .unwrap();
    f.clock.advance(DurationMs::from_millis(540_000));
    a.begin_device_code(principal, target, &mut f.rng)
        .await
        .unwrap();
    assert_eq!(a.journal_head().await.unwrap(), before);
}

#[tokio::test]
async fn a_forward_clock_excursion_does_not_poison_a_rate_bucket() {
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let (human, _) = f.enroll(&a, 2, PrincipalKind::Human).await;
    let principal = human.credential.statement.principal_id;
    let start = f.clock.now();
    f.clock.advance(DurationMs::from_days(1));
    for _ in 0..60 {
        a.resolve_handle(principal, "x@example.org").await.unwrap();
    }
    for hour in [1, 23] {
        f.clock
            .set(start.saturating_add(DurationMs::from_hours(hour)));
        for _ in 0..60 {
            a.resolve_handle(principal, "x@example.org").await.unwrap();
        }
        let error = a
            .resolve_handle(principal, "x@example.org")
            .await
            .unwrap_err();
        assert_eq!(error.outcome(), Outcome::Overloaded);
        assert!(error.retry_after().is_some());
    }
}
