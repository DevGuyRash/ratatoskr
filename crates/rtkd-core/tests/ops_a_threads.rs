#![cfg(unix)]
#[path = "support/ops_daemon.rs"]
mod support;
use rtk_api::{dto::*, ops::*};
use rtk_types::Outcome;
use support::{Daemon, completed, outcome, page};

#[tokio::test]
async fn local_threads_page_follow_unfollow_and_persist() {
    let mut daemon = Daemon::start().await;
    let up = daemon.up().await;
    let space = up.solo.space;
    let first = completed(
        daemon
            .call::<ThreadCreate>(&ThreadCreateRequest {
                default_burn: None,
                space,
                title: "plan".into(),
                retention: None,
            })
            .await,
    );
    let second = completed(
        daemon
            .call::<ThreadCreate>(&ThreadCreateRequest {
                default_burn: None,
                space,
                title: "evidence".into(),
                retention: None,
            })
            .await,
    );
    assert_ne!(first.thread, second.thread);
    let mut request = page(Some(space), 1);
    let mut titles = Vec::new();
    loop {
        let result = completed(daemon.call::<ThreadList>(&request).await);
        assert_eq!(result.items.len(), 1);
        titles.push(result.items[0].title.clone());
        request.cursor = result.next_cursor;
        if request.cursor.is_none() {
            break;
        }
    }
    titles.sort();
    assert_eq!(titles, ["evidence", "main", "plan"]);
    let thread = ThreadRequest {
        space,
        thread: first.thread,
    };
    completed(daemon.call::<ThreadUnfollow>(&thread).await);
    daemon.stop();
    let sdk = rtkd_core::endpoint::EndpointRuntime::open(daemon.state.path())
        .await
        .unwrap();
    let (_, results) = sdk
        .endpoint()
        .send_mentions(space, first.thread, "me".into(), vec![(up.principal, 0, 2)])
        .await
        .unwrap();
    assert_eq!(results, vec![rtk_sdk::MentionResult::ValidNotDelivered]);
    drop(sdk);
    daemon.restart().await;
    completed(daemon.call::<ThreadFollow>(&thread).await);
    daemon.stop();
    let sdk = rtkd_core::endpoint::EndpointRuntime::open(daemon.state.path())
        .await
        .unwrap();
    let (_, results) = sdk
        .endpoint()
        .send_mentions(space, first.thread, "me".into(), vec![(up.principal, 0, 2)])
        .await
        .unwrap();
    assert_eq!(results, vec![rtk_sdk::MentionResult::Valid]);
    drop(sdk);
    daemon.restart().await;
    let titles = completed(daemon.call::<ThreadList>(&page(Some(space), 10)).await);
    assert_eq!(titles.items.len(), 3);
    let unknown = ThreadRequest {
        space,
        thread: rtk_types::ThreadId::from_bytes([99; 16]),
    };
    outcome(
        daemon.call::<ThreadFollow>(&unknown).await,
        Outcome::NotFound,
    );
    outcome(
        daemon.call::<ThreadUnfollow>(&unknown).await,
        Outcome::NotFound,
    );
    outcome(
        daemon.call::<ThreadList>(&page(None, 10)).await,
        Outcome::Malformed,
    );
    let mut malformed = page(Some(space), 1);
    malformed.cursor = Some("-1".into());
    outcome(
        daemon.call::<ThreadList>(&malformed).await,
        Outcome::Malformed,
    );
    let retained = completed(
        daemon
            .call::<ThreadCreate>(&ThreadCreateRequest {
                default_burn: None,
                space,
                title: "override".into(),
                retention: Some(Default::default()),
            })
            .await,
    );
    assert_eq!(retained.title, "override");
    assert_eq!(
        completed(daemon.call::<ThreadList>(&page(Some(space), 10)).await)
            .items
            .len(),
        4
    );
}
