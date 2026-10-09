//! The webhook sink records every delivery and answers as it is told.

mod common;

use std::time::Duration;

use rtk_testkit::{Reply, TestCa, WebhookSink, assert_pending, with_paused_time};

const WAIT: Duration = Duration::from_secs(300);

#[tokio::test]
async fn records_deliveries_and_accepts_them_by_default() {
    let ca = TestCa::new();
    let sink = WebhookSink::start(&ca).await;
    let url = format!("{}?attempt=1", sink.url());

    let response = common::post(&ca, &url, &[("webhook-id", "msg_1")], b"payload").await;

    assert_eq!(response.status, 200);
    let deliveries = sink.wait_for(1, WAIT).await;
    assert_eq!(deliveries.len(), 1);
    let delivery = &deliveries[0];
    assert_eq!(delivery.method, "POST");
    assert_eq!(delivery.path, "/hook?attempt=1");
    assert_eq!(delivery.headers["webhook-id"], "msg_1");
    assert_eq!(&delivery.body[..], b"payload");
}

#[tokio::test]
async fn queued_replies_are_used_once_each_before_the_standing_reply() {
    let ca = TestCa::new();
    let sink = WebhookSink::start(&ca).await;
    sink.set_reply(Reply::Fail(410));
    sink.queue_reply(Reply::Fail(503));
    sink.queue_reply(Reply::Ok);

    let mut statuses = Vec::new();
    for _ in 0..4 {
        statuses.push(common::post(&ca, &sink.url(), &[], b"x").await.status);
    }

    assert_eq!(statuses, [503, 200, 410, 410]);
    assert_eq!(
        sink.deliveries().len(),
        4,
        "failed deliveries are recorded too"
    );
}

#[tokio::test]
async fn delay_holds_the_response_after_recording_the_delivery() {
    with_paused_time(async {
        let ca = TestCa::new();
        let sink = WebhookSink::start(&ca).await;
        let delay = Duration::from_millis(800);
        sink.set_reply(Reply::Delay(delay));
        let url = sink.url();
        let sending = common::post(&ca, &url, &[], b"x");
        tokio::pin!(sending);
        tokio::select! {
            _ = &mut sending => panic!("response before the delay"),
            _ = sink.wait_for(1, WAIT) => {}
        }
        tokio::time::advance(delay - Duration::from_millis(1)).await;
        // Let an early reply cross the real TLS socket while Tokio time stays frozen.
        for _ in 0..50 {
            tokio::task::yield_now().await;
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_pending(&mut sending).await;
        // Tokio rounds timer deadlines up to a millisecond: cross the budget strictly.
        tokio::time::advance(Duration::from_millis(2)).await;
        let response = sending.await;
        assert_eq!(response.status, 200);
    })
    .await;
}

#[tokio::test]
async fn slow_reply_sends_headers_at_once_and_trickles_the_body() {
    use hyper::body::Body as _;
    with_paused_time(async {
        let ca = TestCa::new();
        let sink = WebhookSink::start(&ca).await;
        let every = Duration::from_millis(250);
        sink.set_reply(Reply::Slow { chunks: 4, every });
        let started = tokio::time::Instant::now();
        let mut response = common::response_head(&ca, "POST", &sink.url(), &[], b"x")
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(
            started.elapsed(),
            Duration::ZERO,
            "headers precede every body chunk"
        );
        for _ in 0..4 {
            let next =
                std::future::poll_fn(|cx| std::pin::Pin::new(response.body_mut()).poll_frame(cx));
            tokio::pin!(next);
            assert_pending(&mut next).await;
            tokio::time::advance(every - Duration::from_millis(1)).await;
            // Give any prematurely released chunk time to reach the real client.
            for _ in 0..50 {
                tokio::task::yield_now().await;
                std::thread::sleep(Duration::from_millis(2));
            }
            assert_pending(&mut next).await;
            tokio::time::advance(Duration::from_millis(2)).await;
            let frame = next.await.unwrap().unwrap();
            assert_eq!(frame.into_data().unwrap().as_ref(), b".");
        }
        assert!(
            std::future::poll_fn(|cx| std::pin::Pin::new(response.body_mut()).poll_frame(cx))
                .await
                .is_none()
        );
    })
    .await;
}

#[tokio::test]
#[should_panic(expected = "expected 1 deliveries")]
async fn waiting_for_deliveries_that_never_come_fails_the_test() {
    with_paused_time(async {
        let ca = TestCa::new();
        let sink = WebhookSink::start(&ca).await;
        let waiting = sink.wait_for(1, Duration::from_millis(200));
        tokio::pin!(waiting);
        assert_pending(&mut waiting).await;
        tokio::time::advance(Duration::from_millis(201)).await;
        waiting.await;
    })
    .await;
}
