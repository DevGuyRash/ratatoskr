//! What the daemon does when one of its media or forwarder processes cannot do its part during
//! a membership change (PRD §6.14, T40). The tests find the processes they started among this
//! test process's children and act on them, so they run one at a time.
#![cfg(all(unix, feature = "calls"))]
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod common;
#[path = "../../rtk-sdk/tests/common/calls.rs"]
mod fixture;
#[path = "support/call_socket.rs"]
mod socket;
use fixture::Team;
use rtk_api::{dto::*, ops as api_ops};
use socket::{Socket, completed};
use std::time::Duration;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// What the daemon's call actor logs, in order: this test process is the daemon's host.
static LOG: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
struct Recorder;
struct Message(String);
impl tracing::field::Visit for Message {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        }
    }
}
impl tracing::Subscriber for Recorder {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        metadata.target() == "rtkd_core::calls"
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut message = Message(String::new());
        event.record(&mut message);
        LOG.lock().unwrap().push(message.0);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}
fn record_the_daemon() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        tracing::subscriber::set_global_default(Recorder).unwrap();
    });
}

/// The processes running `executable` that this test process started.
fn children(executable: &str) -> Vec<u32> {
    let me = std::process::id();
    let mut found = Vec::new();
    for entry in std::fs::read_dir("/proc").unwrap().flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        // `pid (comm) state ppid ...`: the command name may hold spaces and parentheses.
        let parent = stat
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().nth(1))
            .and_then(|n| n.parse::<u32>().ok());
        let named = std::fs::read_link(entry.path().join("exe"))
            .ok()
            .is_some_and(|exe| exe.file_name().is_some_and(|n| n == executable));
        if parent == Some(me) && named {
            found.push(pid);
        }
    }
    found
}
fn signal(signal: &str, pid: u32) {
    assert!(
        std::process::Command::new("kill")
            .args([signal, &pid.to_string()])
            .status()
            .unwrap()
            .success()
    );
}
async fn start(a: &Socket, t: &Team) -> CallRequest {
    let call = completed(
        a.call::<api_ops::CallStart>(&CallStartRequest {
            space: t.space,
            thread: t.thread,
            hidden_speaking: true,
        })
        .await,
    );
    CallRequest {
        announcement: call.announcement,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn media_that_cannot_take_the_new_epoch_is_stopped_and_leaves_the_call() {
    let _serial = SERIAL.lock().await;
    let t = Team::new().await;
    let a = Socket::start(&t.a, t.ac.clone(), &t.pki).await;
    let request = start(&a, &t).await;
    completed(a.call::<api_ops::CallJoin>(&request).await);
    let [media] = children("rtk-calls-media")[..] else {
        panic!("one media process serves the call");
    };
    // The process stops answering the daemon, so it can never take the next epoch's keys.
    signal("-STOP", media);
    // A real MLS epoch change. The daemon must not leave that process running on the old keys.
    let guest = t.admit(15003, &[]).await;
    tokio::time::timeout(Duration::from_secs(30), async {
        while !children("rtk-calls-media").is_empty() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the media process that held the old epoch is stopped");
    common::eventually(&t.a.endpoint, || async {
        !t.a.endpoint
            .call_session(request.announcement)
            .await
            .unwrap()
            .call
            .participants()
            .contains_key(&t.a.device)
    })
    .await;
    guest.close().await;
    a.close().await;
    t.close().await;
}

/// Poll the daemon's own report of a call until it names `outcome` as held.
async fn held_as(socket: &Socket, request: &CallRequest, outcome: rtk_types::Outcome) {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let status = completed(socket.call::<api_ops::CallMediaStatus>(request).await);
            if status.held == Some(outcome.clone()) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the daemon reports what refused it");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withdrawal_refused_while_a_synchronization_is_open_is_sent_again() {
    let _serial = SERIAL.lock().await;
    let t = Team::new().await;
    t.rights(t.b.principal, false, true).await;
    let a = Socket::start(&t.a, t.ac.clone(), &t.pki).await;
    let b = Socket::start(&t.b, t.bc.clone(), &t.pki).await;
    let request = start(&a, &t).await;
    completed(a.call::<api_ops::CallJoin>(&request).await);
    let before = children("rtk-calls-media");
    completed(b.call::<api_ops::CallJoin>(&request).await);
    let [theirs] = children("rtk-calls-media")
        .into_iter()
        .filter(|pid| !before.contains(pid))
        .collect::<Vec<_>>()[..]
    else {
        panic!("B's join started one media process");
    };
    // A device is admitted and asks for the call state; A has vouched, B's human has not yet
    // confirmed the larger audience, so the synchronization stays open at both. B's media
    // process dies in that time; B's daemon asks to withdraw and is refused.
    let c = t.admit_unconfirmed(15003, &[]).await;
    t.settled().await;
    signal("-KILL", theirs);
    held_as(&b, &request, rtk_types::Outcome::PolicyInputStale).await;
    assert!(
        t.a.endpoint
            .call_session(request.announcement)
            .await
            .unwrap()
            .call
            .participants()
            .contains_key(&t.b.device)
    );
    // B's human confirms, the newcomer holds the call, and the withdrawal goes through.
    t.catch_up_and_confirm().await;
    common::eventually(&t.a.endpoint, || async {
        !t.a.endpoint
            .call_session(request.announcement)
            .await
            .unwrap()
            .call
            .participants()
            .contains_key(&t.b.device)
    })
    .await;
    completed(a.call::<api_ops::CallEnd>(&request).await);
    c.close().await;
    a.close().await;
    b.close().await;
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_end_refused_while_a_synchronization_is_open_is_sent_again() {
    let _serial = SERIAL.lock().await;
    let t = Team::new().await;
    let a = Socket::start(&t.a, t.ac.clone(), &t.pki).await;
    let request = start(&a, &t).await;
    completed(a.call::<api_ops::CallJoin>(&request).await);
    let [forwarder] = children("rtk-forwarder")[..] else {
        panic!("one forwarder serves the call");
    };
    // The synchronization of a new device is open at the owner. Its forwarder dies in that
    // time; its daemon asks to end the call it can no longer serve and is refused.
    let c = t.admit_unconfirmed(15003, &[]).await;
    t.settled().await;
    signal("-KILL", forwarder);
    held_as(&a, &request, rtk_types::Outcome::PolicyInputStale).await;
    assert!(
        t.b.endpoint
            .call_session(request.announcement)
            .await
            .unwrap()
            .call
            .is_active()
    );
    t.catch_up_and_confirm().await;
    common::eventually(&t.b.endpoint, || async {
        !t.b.endpoint
            .call_session(request.announcement)
            .await
            .unwrap()
            .call
            .is_active()
    })
    .await;
    c.close().await;
    a.close().await;
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_takes_the_new_epoch_keys_before_it_negotiates_with_the_forwarder() {
    let _serial = SERIAL.lock().await;
    record_the_daemon();
    let t = Team::new().await;
    let a = Socket::start(&t.a, t.ac.clone(), &t.pki).await;
    let request = start(&a, &t).await;
    completed(a.call::<api_ops::CallJoin>(&request).await);
    LOG.lock().unwrap().clear();
    // A real epoch change: another member is admitted.
    let guest = t.admit(15003, &[]).await;
    tokio::time::timeout(Duration::from_secs(20), async {
        while !LOG
            .lock()
            .unwrap()
            .iter()
            .any(|e| e == "call epoch keys installed")
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the daemon takes the new epoch's keys");
    // In the pass that took them, nothing was negotiated before.
    let log = LOG.lock().unwrap().clone();
    let mut negotiated = false;
    for event in &log {
        match event.as_str() {
            "call pass" => negotiated = false,
            "call negotiation" => negotiated = true,
            "call epoch keys installed" => {
                assert!(!negotiated, "keys came after negotiation: {log:?}")
            }
            _ => {}
        }
    }
    guest.close().await;
    a.close().await;
    t.close().await;
}
