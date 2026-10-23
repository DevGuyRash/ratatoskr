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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withdrawal_refused_inside_an_admissions_window_is_sent_again() {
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
    // B has applied an admission and awaits its handoff, so its controls are refused. B's
    // media process dies in that time; B's daemon asks to withdraw and is refused, more than once.
    let (c, _, pending) = t.admission_in_flight().await;
    signal("-KILL", theirs);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(
        t.a.endpoint
            .call_session(request.announcement)
            .await
            .unwrap()
            .call
            .participants()
            .contains_key(&t.b.device)
    );
    // The handoff comes and the window closes: the withdrawal goes through on its own.
    let cc = std::sync::Arc::new(rtk_sdk::BrokerClient::start(
        c.endpoint.clone(),
        t._broker.connector(),
    ));
    t.finish_admission(&c, &cc, pending).await;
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
    cc.stop().await.unwrap();
    a.close().await;
    b.close().await;
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_end_refused_while_a_commit_is_pending_is_sent_again() {
    let _serial = SERIAL.lock().await;
    let t = Team::new().await;
    let a = Socket::start(&t.a, t.ac.clone(), &t.pki).await;
    let request = start(&a, &t).await;
    completed(a.call::<api_ops::CallJoin>(&request).await);
    let [forwarder] = children("rtk-forwarder")[..] else {
        panic!("one forwarder serves the call");
    };
    // The owner has a commit pending, so its controls are refused. Its forwarder dies in that
    // time; its daemon asks to end the call it can no longer serve and is refused, more than once.
    let (c, _, pending) = t.admission_in_flight().await;
    signal("-KILL", forwarder);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(
        t.b.endpoint
            .call_session(request.announcement)
            .await
            .unwrap()
            .call
            .is_active()
    );
    let cc = std::sync::Arc::new(rtk_sdk::BrokerClient::start(
        c.endpoint.clone(),
        t._broker.connector(),
    ));
    t.finish_admission(&c, &cc, pending).await;
    common::eventually(&t.b.endpoint, || async {
        !t.b.endpoint
            .call_session(request.announcement)
            .await
            .unwrap()
            .call
            .is_active()
    })
    .await;
    cc.stop().await.unwrap();
    a.close().await;
    t.close().await;
}
