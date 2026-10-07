//! The webhook sink records every delivery and answers as it is told.

mod common;

use std::sync::Arc;
use std::time::Duration;

use rtk_testkit::{Reply, TestCa, WebhookSink};

const WAIT: Duration = Duration::from_secs(10);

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
    let ca = Arc::new(TestCa::new());
    let sink = WebhookSink::start(&ca).await;
    let delay = Duration::from_millis(800);
    sink.set_reply(Reply::Delay(delay));

    let sending = tokio::spawn({
        let (ca, url) = (Arc::clone(&ca), sink.url());
        async move { common::post(&ca, &url, &[], b"x").await }
    });
    sink.wait_for(1, WAIT).await;
    assert!(
        !sending.is_finished(),
        "recorded while the response is held"
    );

    let response = sending.await.expect("request task");
    assert_eq!(response.status, 200);
    assert!(response.head_after >= delay);
}

#[tokio::test]
async fn slow_reply_sends_headers_at_once_and_trickles_the_body() {
    let ca = TestCa::new();
    let sink = WebhookSink::start(&ca).await;
    let every = Duration::from_millis(250);
    sink.set_reply(Reply::Slow { chunks: 4, every });

    let response = common::post(&ca, &sink.url(), &[], b"x").await;

    assert_eq!(response.status, 200);
    assert_eq!(&response.body[..], b"....");
    assert!(
        response.head_after < every,
        "head after {:?}",
        response.head_after
    );
    assert!(
        response.body_after >= every * 4,
        "body after {:?}",
        response.body_after
    );
}

#[tokio::test]
#[should_panic(expected = "expected 1 deliveries")]
async fn waiting_for_deliveries_that_never_come_fails_the_test() {
    let ca = TestCa::new();
    let sink = WebhookSink::start(&ca).await;
    sink.wait_for(1, Duration::from_millis(200)).await;
}
