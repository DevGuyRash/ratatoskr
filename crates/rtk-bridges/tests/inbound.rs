#![cfg(all(feature = "email", feature = "slack", feature = "github"))]
//! The inbound side of a mirror bridge (PRD §17.6 I1–I3): authenticated platform events are
//! placed in the attachment's space as data, deduplicated, and never loop back.
#[path = "support/deployment.rs"]
mod deployment;
#[path = "support/enrollment.rs"]
mod enrollment;
#[path = "support/platform.rs"]
mod platform;
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod sdk;
#[path = "support/world.rs"]
mod world;
use rtk_bridges::{
    Platform,
    inbound::{Inbound, InboundReport, InboundSource},
    ingest::VerifiedEvent,
    outbound::operation_descriptors,
    registration::Registration,
};
use rtk_types::Outcome;
use std::sync::Mutex;
use world::{NoFiles, SERIAL, Scenario};

/// A source that hands over a fixed script once and records what was committed.
struct Script {
    items: Mutex<Vec<(rtk_bridges::Result<Inbound>, usize)>>,
    committed: Mutex<Vec<usize>>,
}
impl Script {
    fn new(items: Vec<rtk_bridges::Result<Inbound>>) -> Self {
        Self {
            items: Mutex::new(items.into_iter().enumerate().map(|(i, e)| (e, i)).collect()),
            committed: Mutex::default(),
        }
    }
}
impl InboundSource for Script {
    type Ack = usize;
    async fn next(
        &self,
        _: &Registration,
    ) -> rtk_bridges::Result<Vec<(rtk_bridges::Result<Inbound>, usize)>> {
        Ok(std::mem::take(&mut *self.items.lock().unwrap()))
    }
    async fn commit(&self, _: &Registration, acks: Vec<usize>) -> rtk_bridges::Result<()> {
        self.committed.lock().unwrap().extend(acks);
        Ok(())
    }
}
fn event(event: VerifiedEvent) -> rtk_bridges::Result<Inbound> {
    Ok(Inbound::Event(event))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_platform_message_is_sealed_into_the_space_as_bridge_asserted_data_once() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let registration = s.adopted().await;
    let first = s
        .slack_event(
            "ev-1",
            "human",
            "channel",
            "human-post",
            "hello from the platform",
        )
        .await;
    assert!(
        s.bridge
            .ingest_event(&registration, Inbound::Event(first), &NoFiles, &*s.m)
            .await
            .unwrap()
    );
    let messages = s.bridged_messages_count(1).await;
    assert_eq!(messages.len(), 1, "{messages:?}");
    assert_eq!(messages[0]["text"], "hello from the platform");
    assert_eq!(messages[0]["trust"], "BridgeAsserted");
    assert_eq!(messages[0]["account"]["user"], "human");
    // The same event delivered again finds the SDK's receipt: no second message.
    let again = s
        .slack_event(
            "ev-1",
            "human",
            "channel",
            "human-post",
            "hello from the platform",
        )
        .await;
    assert!(
        !s.bridge
            .ingest_event(&registration, Inbound::Event(again), &NoFiles, &*s.m)
            .await
            .unwrap()
    );
    assert_eq!(s.bridged_messages().await.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_bridges_own_posts_never_come_back_as_inbound_messages() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let registration = s.adopted().await;
    s.bob_opts_in().await;
    s.says(&s.bob, &s.b, "mirrored out").await;
    assert_eq!(s.bridge.mirror_pass(&registration).await.unwrap().posted, 1);
    // The platform echoes the bridge's own post (the fake's id is `post-1`) as an event.
    let echo = s
        .slack_event(
            "ev-echo",
            "bridge-bot-user",
            "channel",
            "post-1",
            "mirrored out",
        )
        .await;
    let refused = s
        .bridge
        .ingest_event(&registration, Inbound::Event(echo), &NoFiles, &*s.m)
        .await;
    assert_eq!(refused.unwrap_err().0, Outcome::PolicyDenied);
    assert!(s.bridged_messages().await.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approval_button_on_the_platform_answers_nothing() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let registration = s.adopted().await;
    world::link_bob(&s).await;
    // The attachment itself was approved by the space, so approvals already stand in its history.
    let approvals = |history: &[rtk_sdk::HistoryEntry]| {
        history
            .iter()
            .filter(|row| row.kind == rtk_types::Kind::Approval)
            .count()
    };
    let before = approvals(&s.alice.endpoint.history(s.space).await.unwrap());
    let button = s.slack_button("U-bob", "approve", "request-17").await;
    s.bridge
        .ingest_event(&registration, Inbound::Event(button), &NoFiles, &*s.m)
        .await
        .unwrap();
    // The press is data in the space, from a linked account: it proposes an operation that
    // Bob must confirm on an enrolled device, and nothing records an approval.
    let messages = s.bridged_messages_count(1).await;
    assert_eq!(messages[0]["operation"]["name"], "slack.action");
    assert_eq!(messages[0]["operation"]["args"]["action_id"], "approve");
    let history = s.alice.endpoint.history(s.space).await.unwrap();
    assert_eq!(
        approvals(&history),
        before,
        "a platform account cannot answer a decision"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_drops_each_bad_event_and_commits_past_it() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let registration = s.adopted().await;
    let good = s
        .slack_event("ev-a", "human", "channel", "ts-a", "first")
        .await;
    let elsewhere = s
        .slack_event("ev-b", "human", "other-channel", "ts-b", "not this channel")
        .await;
    let last = s
        .slack_event("ev-c", "human", "channel", "ts-c", "second")
        .await;
    let source = Script::new(vec![
        event(good),
        Err(Outcome::SignatureInvalid.into()),
        event(elsewhere),
        event(last),
    ]);
    let report = s
        .bridge
        .inbound_pass(&registration, &source, &NoFiles, &*s.m)
        .await
        .unwrap();
    assert_eq!(
        report,
        InboundReport {
            accepted: 2,
            dropped: vec![Outcome::SignatureInvalid, Outcome::TargetMismatch],
            deferred: None,
        }
    );
    assert_eq!(*source.committed.lock().unwrap(), [0, 1, 2, 3]);
    let texts: Vec<_> = s
        .bridged_messages_count(2)
        .await
        .into_iter()
        .map(|m| m["text"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(texts, ["first", "second"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_detached_bridge_takes_nothing_from_the_platform() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let registration = s.adopted().await;
    rtk_bridges::attach::detach(&s.alice.endpoint, &s.a, &s.attacher)
        .await
        .unwrap();
    let late = s
        .slack_event("ev-late", "human", "channel", "ts-late", "too late")
        .await;
    assert!(
        s.bridge
            .ingest_event(&registration, Inbound::Event(late), &NoFiles, &*s.m)
            .await
            .is_err()
    );
    assert!(s.bridged_messages().await.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stalled_download_preserves_order_then_delivers_the_text() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Unavailable(AtomicUsize);
    impl rtk_bridges::ingest::AttachmentSource for Unavailable {
        async fn fetch(
            &self,
            _: &rtk_bridges::ingest::IncomingFile,
        ) -> rtk_bridges::Result<zeroize::Zeroizing<Vec<u8>>> {
            if self.0.fetch_add(1, Ordering::SeqCst) > 0 {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            }
            Err(Outcome::TargetUnavailable.into())
        }
    }
    let files = Unavailable(AtomicUsize::new(0));
    let _serial = SERIAL.lock().await;
    let clock = world::OffsetClock::default();
    let mut s = Scenario::with_clock(std::sync::Arc::new(clock.clone())).await;
    let registration = s.adopted().await;
    let slow = |ts: &str, text: &str| {
        serde_json::json!({
            "user":"human","channel":"channel","ts":ts,"text":text,
            "files":[{"name":"slow","mimetype":"text/plain","url":"https://files.example.test/slow"}]
        })
    };
    let first = s.slack_delivery("file", slow("first", "keep this")).await;
    let also_slow = s
        .slack_delivery("file-two", slow("also", "also keep"))
        .await;
    let second = s
        .slack_event("after", "human", "channel", "second", "after")
        .await;
    let elsewhere = s
        .slack_event("elsewhere", "human", "another", "third", "other")
        .await;
    let source = Script::new(vec![
        event(first),
        event(also_slow),
        event(second),
        event(elsewhere),
    ]);
    let report = s
        .bridge
        .inbound_pass(&registration, &source, &files, &*s.m)
        .await
        .unwrap();
    assert_eq!(report.deferred, Some(Outcome::TargetUnavailable));
    assert_eq!(report.accepted, 0);
    assert_eq!(report.dropped, [Outcome::TargetMismatch]);
    assert_eq!(*source.committed.lock().unwrap(), [0, 1, 2, 3]);
    s.base.restart_bridge();
    s.pass_time(&clock, rtk_types::DurationMs::from_mins(6))
        .await;
    let report = s
        .bridge
        .inbound_pass(&registration, &source, &files, &*s.m)
        .await
        .unwrap();
    assert_eq!(report.accepted, 3);
    assert_eq!(
        files.0.load(Ordering::SeqCst),
        2,
        "one stalled retry consumes the shared allowance"
    );
    let messages = s.bridged_messages_count(3).await;
    assert!(
        messages[0]["text"]
            .as_str()
            .unwrap()
            .starts_with("keep this\n[File missing")
    );
    assert!(
        messages[1]["text"]
            .as_str()
            .unwrap()
            .starts_with("also keep\n[File missing")
    );
    assert_eq!(messages[2]["text"], "after");
}
