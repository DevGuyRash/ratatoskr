//! Controlled Tokio time for tests that also exercise real sockets and worker threads.

use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::mpsc;
use std::task::Poll;
use std::time::Duration;

/// Runs a test with time paused and automatic clock advancement inhibited, including while
/// waiting for real I/O. Advance time explicitly only after observing the event under test.
/// A blocking watchdog keeps Tokio's clock stationary without spinning an executor thread.
/// It is released on completion, cancellation or panic; an uncompleted test fails after five
/// minutes of wall time. That is a deadlock guard, not a bound on the behavior being tested.
///
/// # Panics
///
/// Requires a current-thread Tokio runtime whose clock is not already paused. Panics if the
/// test does not complete within the watchdog or the blocking worker fails.
pub async fn with_paused_time<T>(test: impl Future<Output = T>) -> T {
    tokio::time::pause();
    let (finished, wait) = mpsc::channel::<()>();
    let (expired, deadline) = tokio::sync::oneshot::channel();
    // Tokio documents that an outstanding spawn_blocking task inhibits auto-advance.
    let watchdog = tokio::task::spawn_blocking(move || {
        if wait.recv_timeout(Duration::from_secs(300)) == Err(mpsc::RecvTimeoutError::Timeout) {
            let _ = expired.send(());
            // Keep time frozen until the test observes the watchdog. Otherwise a broken
            // timer could auto-advance and satisfy a should_panic assertion at the wrong time.
            let _ = wait.recv();
        }
    });
    let result = tokio::select! {
        result = test => result,
        result = deadline => {
            result.expect("paused-time watchdog channel");
            panic!("paused-time test did not complete within 300s of wall time");
        }
    };
    drop(finished);
    watchdog.await.expect("paused-time watchdog worker");
    tokio::time::resume();
    result
}

/// Polls a pinned operation once to establish that it is still pending at a controlled
/// boundary. This does not promise that other tasks have run; first observe their readiness.
///
/// # Panics
///
/// Panics if the operation has already completed.
pub async fn assert_pending(future: impl Future) {
    tokio::pin!(future);
    poll_fn(|cx| {
        assert!(
            future.as_mut().poll(cx).is_pending(),
            "operation completed before its boundary"
        );
        Poll::Ready(())
    })
    .await;
}

/// Builds a large scenario in a frame of its own and hands it back behind a pointer. A test that
/// awaits several of them in a row otherwise keeps room for each on its thread's stack, all at once.
#[inline(never)]
pub fn boxed<F: Future>(scenario: impl FnOnce() -> F) -> Pin<Box<F>> {
    Box::pin(scenario())
}
