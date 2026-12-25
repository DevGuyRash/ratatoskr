//! Endpoint-local reminders through the real daemon (PRD §6.10): the daemon fires a reminder on
//! the device that set it, and one that came due while the daemon was down fires at its restart
//! marked `late`.
#![cfg(unix)]
#[path = "support/ops_daemon.rs"]
mod support;

use rtk_api::{dto::*, ops};
use rtk_env::Clock;
use rtk_types::DurationMs;
use std::time::Duration;
use support::{Daemon, completed};

async fn fired(daemon: &Daemon, reminder: ReminderId) -> ReminderView {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let listed = completed(
                daemon
                    .call::<ops::ReminderList>(&PageRequest::default())
                    .await,
            );
            if let Some(view) = listed
                .items
                .into_iter()
                .find(|view| view.reminder == reminder && view.fired_at.is_some())
            {
                return view;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the daemon fires the reminder")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_daemon_fires_reminders_and_marks_one_missed_while_down_late() {
    let mut daemon = Daemon::start().await;
    let now = rtk_env::SystemClock.now();
    let on_time = completed(
        daemon
            .call::<ops::ReminderSet>(&ReminderSetRequest {
                at: now.saturating_add(DurationMs::from_millis(1500)),
                note: "stand-up".into(),
            })
            .await,
    );
    assert_eq!(on_time.fired_at, None);
    let view = fired(&daemon, on_time.reminder).await;
    assert_eq!(view.note, "stand-up");
    assert!(view.fired_at.unwrap() >= view.at);
    assert!(
        !view.late,
        "a reminder fired while the daemon runs is on time"
    );

    let missed = completed(
        daemon
            .call::<ops::ReminderSet>(&ReminderSetRequest {
                at: rtk_env::SystemClock
                    .now()
                    .saturating_add(DurationMs::from_secs(3)),
                note: "missed while down".into(),
            })
            .await,
    );
    daemon.stop();
    // A damaged timer must not keep the scheduler from firing a healthy one on restart.
    let state = rtk_store::EndpointStore::open(daemon.state.path().join("endpoint.db")).unwrap();
    let result = state.with_txn(|tx| {
        tx.execute_batch(
            "INSERT INTO sdk_records(kind, key, value)
            VALUES ('reminder', zeroblob(16), x'ffff'), ('reminder', x'00', x'ffff')",
        )
        .map_err(|error| rtk_store::StoreError::Backend(error.to_string()))
    });
    assert!(
        matches!(
            result,
            Ok(()) | Err(rtk_store::StoreError::CommittedCheckpointPending)
        ),
        "{result:?}"
    );
    drop(state);
    while rtk_env::SystemClock.now() <= missed.at.saturating_add(DurationMs::from_secs(1)) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    daemon.restart().await;
    let view = fired(&daemon, missed.reminder).await;
    assert!(
        view.late,
        "a reminder that came due while the daemon was down is late"
    );
    daemon.restart().await;
    assert_eq!(
        fired(&daemon, missed.reminder).await,
        view,
        "restart preserves the first firing time and late flag"
    );
    let listed = completed(
        daemon
            .call::<ops::ReminderList>(&PageRequest::default())
            .await,
    );
    assert_eq!(listed.items.len(), 2, "each reminder fires once");
    daemon.stop();
}
