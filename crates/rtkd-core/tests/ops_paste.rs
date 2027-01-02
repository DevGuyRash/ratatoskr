#![cfg(unix)]
//! PRD §13.10. Resume a one-off share after each missing acknowledgment.
//! The broker failpoint is process-wide, so this scenario runs alone.
#[path = "support/governance.rs"]
mod governance;
#[path = "support/ops_l_api.rs"]
mod support;

use rtk_api::{dto::*, ops};
use rtk_env::failpoints::{self, Action};
use rtk_types::{Kind, Outcome};
use std::{sync::Arc, time::Duration};
use support::{Api, completed};

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_paste_survives_late_note_and_link_request_acknowledgments() {
    let (state, mut runtime, server, solo, _) = support::broker_runtime().await;
    let route = format!("wss://127.0.0.1:{}/v1/ws", server.local_addr().port());
    let request = PasteRequest {
        passphrase_transfer: None,
        passphrase_proposal: None,
        content: AttachmentInput {
            expires_after: None,
            expires_at: None,
            name: "note.txt".into(),
            media_type: "text/plain".into(),
            source: AttachmentSource::Inline {
                data: b"one note".to_vec(),
            },
        },
        once: false,
        expiry: runtime
            .endpoint()
            .now()
            .saturating_add(rtk_types::DurationMs::from_hours(2)),
    };
    let paste_space = async |runtime: &rtkd_core::endpoint::EndpointRuntime| {
        let mut spaces = runtime.endpoint().spaces().await.unwrap();
        spaces.retain(|space| *space != solo);
        assert_eq!(spaces.len(), 1);
        spaces[0]
    };
    for kind in [Kind::Text, Kind::Request] {
        let api = Api::start(state.path(), runtime.clone()).await;
        // The send is durable at the broker. Its sender has no acknowledgment yet.
        const HOLD: &str = "broker.after_send_commit";
        failpoints::set(HOLD, Action::Sleep(50_000));
        let response = api
            .client
            .call::<ops::Paste>(&request, Duration::from_secs(45))
            .await;
        failpoints::remove(HOLD);
        let Reply::Reported {
            outcome: Outcome::TimedOut,
            reason: Some(reason),
            ..
        } = response.unwrap().reply
        else {
            panic!("expected a typed timeout waiting for {kind:?}");
        };
        assert!(
            reason.contains("note") && reason.contains("queued"),
            "{reason}"
        );
        api.close().await;
        runtime.shutdown().await;
        drop(runtime);
        runtime = Arc::new(governance::open_runtime(state.path()).await);
        runtime.start_remote_broker(&route).await.unwrap();
        // The delayed send must be in history before retrying the very same paste.
        let space = paste_space(&runtime).await;
        governance::until(async || {
            runtime
                .endpoint()
                .history(space)
                .await
                .unwrap()
                .iter()
                .any(|entry| entry.kind == kind)
        })
        .await;
    }
    let api = Api::start(state.path(), runtime.clone()).await;
    let created = completed(api.call::<ops::Paste>(&request).await);
    let again = completed(api.call::<ops::Paste>(&request).await);
    assert_eq!(created.link, again.link);
    let space = paste_space(&runtime).await;
    let history = runtime.endpoint().history(space).await.unwrap();
    for kind in [Kind::Text, Kind::Request] {
        assert_eq!(
            history.iter().filter(|entry| entry.kind == kind).count(),
            1,
            "{kind:?}"
        );
    }
    let page = completed(
        api.call::<ops::LinkList>(&PageRequest {
            space: Some(space),
            cursor: None,
            limit: 10,
        })
        .await,
    );
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].link, created.link);
    api.close().await;
    runtime.shutdown().await;
    server.shutdown().await;
}
