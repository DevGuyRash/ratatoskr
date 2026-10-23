//! A media process that cannot take the call's new epoch keys is stopped, never left sending
//! under an epoch the group has left (PRD §6.14, T40). This file holds one test so that the
//! media processes of this test process are exactly those of the call it runs.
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

/// The media processes this test process started, found by their parent and executable.
fn media_processes() -> Vec<u32> {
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
        let media = std::fs::read_link(entry.path().join("exe"))
            .ok()
            .is_some_and(|exe| exe.file_name().is_some_and(|n| n == "rtk-calls-media"));
        if parent == Some(me) && media {
            found.push(pid);
        }
    }
    found
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn media_that_cannot_take_the_new_epoch_is_stopped_and_leaves_the_call() {
    let t = Team::new().await;
    let a = Socket::start(&t.a, t.ac.clone(), &t.pki).await;
    let call = completed(
        a.call::<api_ops::CallStart>(&CallStartRequest {
            space: t.space,
            thread: t.thread,
            hidden_speaking: true,
        })
        .await,
    );
    let request = CallRequest {
        announcement: call.announcement,
    };
    completed(a.call::<api_ops::CallJoin>(&request).await);
    let [media] = media_processes()[..] else {
        panic!("one media process serves the call: {:?}", media_processes());
    };
    // The process stops answering the daemon, so it can never take the next epoch's keys.
    assert!(
        std::process::Command::new("kill")
            .args(["-STOP", &media.to_string()])
            .status()
            .unwrap()
            .success()
    );
    // A real MLS epoch change. The daemon must not leave that process running on the old keys.
    let guest = t.admit(15003, &[]).await;
    tokio::time::timeout(Duration::from_secs(30), async {
        while !media_processes().is_empty() {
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
