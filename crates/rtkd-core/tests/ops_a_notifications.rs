#![cfg(unix)]
#[path = "support/ops_daemon.rs"]
mod support;
use rtk_api::{dto::*, ops::*};
use rtk_types::Outcome;
use support::{Daemon, completed, outcome, page};

#[tokio::test]
async fn notices_and_subscription_offers_queue_and_unknown_principals_are_refused() {
    let first = Daemon::start().await;
    let second = Daemon::start().await;
    let owner = first.up().await;
    let peer = second.up().await;
    assert_ne!(owner.principal, peer.principal);
    let thread = completed(
        first
            .call::<ThreadList>(&page(Some(owner.solo.space), 10))
            .await,
    )
    .items[0]
        .thread;
    outcome(
        first
            .call::<rtk_api::ops::SubscriptionRequest>(&rtk_api::dto::SubscriptionRequest {
                space: owner.solo.space,
                thread,
                principal: peer.principal,
            })
            .await,
        Outcome::MentionUnresolved,
    );
    outcome(
        first
            .call::<rtk_api::ops::SubscriptionRequest>(&rtk_api::dto::SubscriptionRequest {
                space: owner.solo.space,
                thread,
                principal: owner.principal,
            })
            .await,
        Outcome::DurablyQueued,
    );
    let notice = NoticeRequest {
        space: owner.solo.space,
        notice: rtk_proto::NoticePayload {
            safety: false,
            text: "maintenance".into(),
            scope: "space".into(),
            expiry: rtk_env::Clock::now(&rtk_env::SystemClock)
                .saturating_add(rtk_types::DurationMs::from_hours(1)),
            supersedes: None,
        },
    };
    outcome(
        first.call::<NoticePost>(&notice).await,
        Outcome::DurablyQueued,
    );
    let mut superseding = notice.clone();
    superseding.notice.supersedes = Some(rtk_types::MessageRef {
        space: owner.solo.space,
        seq: rtk_types::Seq(99),
        header_digest: rtk_types::HeaderDigest::from_bytes([99; 32]),
    });
    outcome(
        first.call::<NoticePost>(&superseding).await,
        Outcome::NotFound,
    );
    // A queued notice may already have sequenced by the time the read runs; any visible item is
    // the original scoped notice, never the rejected supersession.
    let all_notices = completed(first.call::<NoticeList>(&page(None, 10)).await);
    assert!(
        all_notices
            .items
            .iter()
            .all(|item| item.text.as_deref() == Some("maintenance"))
    );
    let space_notices = completed(
        first
            .call::<NoticeList>(&page(Some(owner.solo.space), 10))
            .await,
    );
    assert!(
        space_notices
            .items
            .iter()
            .all(|item| item.text.as_deref() == Some("maintenance"))
    );
    assert!(
        completed(first.call::<ReputationInspect>(&page(None, 10)).await)
            .items
            .is_empty()
    );
    let mut invalid = page(None, 1);
    invalid.cursor = Some("bad".into());
    outcome(first.call::<NoticeList>(&invalid).await, Outcome::Malformed);
    outcome(
        first.call::<ReputationInspect>(&invalid).await,
        Outcome::Malformed,
    );
}
