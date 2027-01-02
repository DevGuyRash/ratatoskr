//! Daemon attachment recovery (PRD §4.2, §4.6) and durable join progress (§13.9, §17.5).
#![cfg(unix)]
#[path = "support/ops_l_api.rs"]
mod api;
#[path = "support/ops_daemon.rs"]
mod daemon;
#[path = "support/governance.rs"]
mod governance;

use rtk_api::{dto::*, ops};
use rtk_types::Outcome;
use std::sync::Arc;

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn first_attach_recovers_after_a_real_daemon_crashes_between_publication_and_registration() {
    nix::sys::resource::setrlimit(nix::sys::resource::Resource::RLIMIT_CORE, 0, 0).unwrap();
    let boundary = "daemon.after_space_publication";
    let mut daemon = daemon::Daemon::start_with_failpoints(&format!("{boundary}=crash")).await;
    assert!(
        daemon
            .client
            .call::<ops::Up>(
                &UpRequest {
                    broker: None,
                    display_name: None
                },
                std::time::Duration::from_secs(30)
            )
            .await
            .is_err()
    );
    daemon.expect_crash(boundary).await;
    daemon.restart().await;
    let spaces = daemon::completed(daemon.call::<ops::SpaceList>(&daemon::page(None, 10)).await);
    assert_eq!(
        spaces.items.len(),
        1,
        "publication persisted before the crash"
    );
    let first = spaces.items[0].space;
    let up = daemon.up().await;
    assert_eq!(up.solo.space, first, "retry preserves the original space");
    let text = "a recovered first attachment can advance its ratchet";
    assert!(matches!(
        daemon
            .call::<ops::MessageSend>(&MessageSendRequest {
                space: first,
                thread: None,
                text: text.into(),
                idempotency_key: rtk_types::RequestId::from_bytes([17; 16]),
                reply_to: None,
                automatic: None,
                quote: None,
                mentions: vec![],
                role_mentions: Vec::new(),
                audience: Vec::new(),
                refs: vec![],
                attachments: vec![],
                wake: rtk_types::WakeLevel::None,
                wake_targets: vec![],
                retention: None,
                burn: None,
                derivative_policy: None,
            })
            .await
            .reply,
        Reply::Completed { .. }
            | Reply::Reported {
                outcome: rtk_types::Outcome::DurablyQueued,
                ..
            }
    ));
    governance::until(async || {
        let page = daemon::completed(
            daemon
                .call::<ops::MessageSearch>(&SearchRequest {
                    space: Some(first),
                    query: text.into(),
                    page: daemon::page(Some(first), 10),
                })
                .await,
        );
        page.items.len() == 1
    })
    .await;
    daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pending_join_reacquires_a_replaced_broker_without_another_requester_api_call() {
    let fixture = governance::Fixture::community().await;
    fixture.publish_card().await;
    let governance::Fixture {
        dirs,
        members,
        space,
        broker,
        ..
    } = fixture;
    let approver = api::Api::start(dirs[0].path(), members[0].clone()).await;
    let requester = api::Api::start(dirs[2].path(), members[2].clone()).await;
    let pending = api::completed(
        requester
            .call::<ops::Join>(&JoinRequest {
                space: Some(space),
                note: "restart while awaiting admission".into(),
                accept_disclosure: false,
                introduction: None,
                link: None,
            })
            .await,
    );
    governance::until(async || {
        members[0]
            .endpoint()
            .join_requests(space)
            .await
            .unwrap()
            .iter()
            .any(|request| request.request == pending.request)
    })
    .await;
    let original = members[2].sequencer().await.unwrap();
    let previous_address = broker.local_addr();
    broker.shutdown().await;
    let old_listener = std::net::TcpListener::bind(previous_address).unwrap();
    let directory = dirs[0].path().join("broker");
    let tls = rtk_net::tls::TlsIdentity::from_pkcs8(
        vec![std::fs::read(directory.join("tls.der")).unwrap().into()],
        zeroize::Zeroizing::new(std::fs::read(directory.join("tls-key.der")).unwrap()),
    )
    .unwrap();
    let broker = rtk_sdk::local_broker::listen(
        &directory,
        &tls,
        None,
        Arc::new(rtk_env::SystemClock),
        ([127, 0, 0, 1], 0).into(),
    )
    .await
    .unwrap();
    let address = format!("wss://{}/v1/ws", broker.local_addr());
    for (directory, member) in dirs.iter().zip(&members) {
        let path = directory.path().join("remote-broker.rce");
        let mut provision: rtkd_core::endpoint::RemoteBrokerProvision =
            rtk_codec::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        provision.endpoint = address.clone();
        std::fs::write(path, rtk_codec::to_vec(&provision).unwrap()).unwrap();
        member.start_remote_broker(&address).await.unwrap();
    }
    assert!(!Arc::ptr_eq(
        &original,
        &members[2].sequencer().await.unwrap()
    ));
    assert!(matches!(
        approver
            .call::<ops::JoinApprove>(&JoinDecisionRequest {
                space: None,
                request: pending.request,
                approve: false,
                proposal: None,
            })
            .await
            .reply,
        Reply::Reported {
            outcome: Outcome::DurablyQueued,
            ..
        }
    ));
    // Read the durable SDK projection directly: a local API read would conceal the bug by
    // explicitly rebinding the old driver's client in the dispatch path.
    governance::until(async || {
        members[2]
            .endpoint()
            .join_progress(pending.request)
            .await
            .unwrap()
            .is_some_and(|progress| progress.status == rtk_sdk::JoinStatus::NotAdmitted)
    })
    .await;
    requester.close().await;
    approver.close().await;
    drop(original);
    drop(old_listener);
    drop(members);
    broker.shutdown().await;
}
