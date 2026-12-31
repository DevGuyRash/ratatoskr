//! A dropped local API request cannot leave a start with no owner (§6.14, §17.5).
//! A separate binary isolates the process-wide deadline and worker pauses.
#![cfg(feature = "calls")]
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod common;
#[path = "../../rtk-sdk/tests/common/calls.rs"]
mod fixture;
#[path = "support/call_socket.rs"]
mod socket;

use rtk_api::ops;
use rtk_env::failpoints;
use rtk_types::Outcome;
use socket::{Socket, call_of, completed, reported, start_request};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_worker_does_not_start_a_call_after_the_request_expires() {
    let t = fixture::Team::new().await;
    let a = Socket::start(&t.a, t.ac.clone(), &t.pki).await;
    let before = t.sequenced_by(t.a.device).await;
    let (entered, seen) = tokio::sync::oneshot::channel();
    let (release, wait) = tokio::sync::oneshot::channel();
    failpoints::pause_once("calls.before_start_queue", async move {
        entered.send(()).unwrap();
        wait.await.unwrap();
    });
    failpoints::set("calls.short_request", failpoints::Action::Error);
    let input = start_request(&t, true);
    let (answer, reached) = tokio::join!(
        a.call::<ops::CallStart>(&input),
        tokio::time::timeout(common::WAIT, seen)
    );
    reached.unwrap().unwrap();
    assert!(reported(&answer, Outcome::OutcomeUnknown { reason: None }));
    failpoints::remove("calls.short_request");
    release.send(()).unwrap();
    // A second request passes through the same worker and reaches the other
    // endpoint. Only this new start may have entered the sequenced log.
    let request = call_of(&a, &t, true).await;
    let after = t.sequenced_by(t.a.device).await;
    assert_eq!(after.len(), before.len() + 1);
    assert_eq!(after.last(), Some(&request.announcement.seq));
    completed(a.call::<ops::CallEnd>(&request).await);

    t.settled().await;
    let ended = t.tip().await;
    // This time the start really crossed the wire, but the API gives up
    // while dispatch is still waiting to post Act::Settled.
    t.gate.hold();
    failpoints::set("calls.short_request", failpoints::Action::Error);
    let answer = a.call::<ops::CallStart>(&input).await;
    assert!(reported(&answer, Outcome::OutcomeUnknown { reason: None }));
    failpoints::remove("calls.short_request");
    let last = t.tip().await;
    assert!(last > ended, "the broker sequenced a new start");
    t.gate.release();
    common::eventually(&t.b.endpoint, || async {
        t.b.endpoint
            .call_sessions()
            .await
            .unwrap()
            .into_iter()
            .any(|(_, state)| {
                state.is_ok_and(|s| s.announcement.seq == last && !s.call.is_active())
            })
    })
    .await;
    let again = call_of(&a, &t, true).await;
    completed(a.call::<ops::CallEnd>(&again).await);
    a.close().await;
    t.close().await;
}
