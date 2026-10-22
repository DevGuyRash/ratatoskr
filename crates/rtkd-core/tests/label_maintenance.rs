//! PRD §7.10 / §25 C1: operator observation cannot postpone detail-key retirement or shutdown.
#![cfg(unix)]

use rtkd_core::wait_for_label_maintenance_tick;
use std::{future::pending, time::Duration};
use tokio::{sync::oneshot, time::Instant};

#[tokio::test(start_paused = true)]
async fn a_stalled_observation_is_dropped_at_the_retirement_deadline() {
    let start = Instant::now();
    let (sender, receiver) = oneshot::channel::<()>();
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        wait_for_label_maintenance_tick(
            async {
                let _ = receiver.await;
            },
            start + Duration::from_secs(1),
            pending::<()>(),
        ),
    )
    .await
    .expect("the next retirement pass must become due despite a stalled read");
    assert_eq!(result, None);
    assert_eq!(start.elapsed(), Duration::from_secs(1));
    assert!(
        sender.is_closed(),
        "the observation has no detached receiver after the tick"
    );
}

#[tokio::test(start_paused = true)]
async fn an_early_observation_does_not_restart_or_shorten_the_retirement_timer() {
    let start = Instant::now();
    let mut observed = false;
    let result = wait_for_label_maintenance_tick(
        async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            observed = true;
        },
        start + Duration::from_secs(1),
        pending::<()>(),
    )
    .await;
    assert_eq!(result, None);
    assert!(observed);
    assert_eq!(start.elapsed(), Duration::from_secs(1));
}

#[tokio::test(start_paused = true)]
async fn shutdown_cancels_an_inflight_observation_without_waiting_for_the_tick() {
    let start = Instant::now();
    let (sender, receiver) = oneshot::channel::<()>();
    let result = wait_for_label_maintenance_tick(
        async {
            let _ = receiver.await;
        },
        start + Duration::from_secs(1),
        async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            "stopped"
        },
    )
    .await;
    assert_eq!(result, Some("stopped"));
    assert_eq!(start.elapsed(), Duration::from_millis(100));
    assert!(sender.is_closed());
}

#[tokio::test(start_paused = true)]
async fn an_already_requested_shutdown_admits_no_observation() {
    let mut observed = false;
    let result = wait_for_label_maintenance_tick(
        async {
            observed = true;
        },
        Instant::now() + Duration::from_secs(1),
        std::future::ready("already stopped"),
    )
    .await;
    assert_eq!(result, Some("already stopped"));
    assert!(!observed);
}
