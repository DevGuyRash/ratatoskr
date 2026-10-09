mod support;
use rtk_env::Clock;
use rtk_proto::*;
use rtk_store::{SqliteJournalStore, SqlitePrimaryStore};
use rtk_types::*;
use std::sync::Arc;
use support::Fixture;

#[tokio::test]
async fn one_headless_requester_cannot_exhaust_another_requester() {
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
                rtk_authority::RequesterKey::from_bytes([99; 32]),
                PrincipalId::from_bytes(id),
                &mut f.rng,
            )
            .await;
        if n < 5 {
            assert!(result.is_ok());
        } else {
            assert_eq!(result.err().unwrap().outcome(), Outcome::Overloaded);
        }
    }
    a.resolve_handle(principal, "someone@example.org")
        .await
        .unwrap();
    let target = PrincipalId::from_bytes([42; 16]);
    a.begin_device_code(crate::support::requester(principal), target, &mut f.rng)
        .await
        .unwrap();
    f.clock.advance(DurationMs::from_millis(540_000));
    a.begin_device_code(crate::support::requester(principal), target, &mut f.rng)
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

#[tokio::test]
async fn pending_limit_reports_the_earliest_owned_expiry() {
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let requester = rtk_authority::RequesterKey::from_bytes([55; 32]);
    for n in 0..5 {
        a.begin_device_code(requester, PrincipalId::from_bytes([n; 16]), &mut f.rng)
            .await
            .unwrap();
        f.clock.advance(DurationMs::from_millis(1000));
    }
    f.clock.advance(DurationMs::from_millis(60_000));
    let error = a
        .begin_device_code(requester, PrincipalId::from_bytes([77; 16]), &mut f.rng)
        .await
        .err()
        .unwrap();
    assert_eq!(error.outcome(), Outcome::Overloaded);
    assert_eq!(error.retry_after(), Some(DurationMs::from_millis(535_000)));
    f.clock.advance(error.retry_after().unwrap());
    a.begin_device_code(requester, PrincipalId::from_bytes([77; 16]), &mut f.rng)
        .await
        .unwrap();
}

#[tokio::test]
async fn full_tables_report_the_first_expiry_and_recover_at_that_time() {
    use rtk_authority::{MAX_PENDING_DEVICE_CODES, RequesterKey};
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    for n in 0..MAX_PENDING_DEVICE_CODES {
        let mut requester = [0; 32];
        requester[..8].copy_from_slice(&(n as u64).to_be_bytes());
        a.begin_device_code(
            RequesterKey::from_bytes(requester),
            PrincipalId::from_bytes([55; 16]),
            &mut f.rng,
        )
        .await
        .unwrap();
    }
    f.clock.advance(DurationMs::from_millis(12_345));
    let requester = RequesterKey::from_bytes([66; 32]);
    let target = PrincipalId::from_bytes([66; 16]);
    let rate_full = a
        .begin_device_code(requester, target, &mut f.rng)
        .await
        .err()
        .unwrap();
    assert_eq!(rate_full.outcome(), Outcome::Overloaded);
    assert_eq!(
        rate_full.retry_after(),
        Some(DurationMs::from_millis(47_655))
    );
    f.clock.advance(rate_full.retry_after().unwrap());
    let pending_full = a
        .begin_device_code(requester, target, &mut f.rng)
        .await
        .err()
        .unwrap();
    assert_eq!(pending_full.outcome(), Outcome::Overloaded);
    assert_eq!(
        pending_full.retry_after(),
        Some(DurationMs::from_millis(540_000))
    );
    f.clock.advance(pending_full.retry_after().unwrap());
    a.begin_device_code(requester, target, &mut f.rng)
        .await
        .unwrap();
}
