//! A forum with three daemons and a real broker (PRD §6.2, §6.9, §6.10, §13.1, §13.9): a stranger
//! finds the space, is told before joining that its host can read it, takes part, searches at the
//! broker, and a member who only holds `burn` moderates.
#![cfg(unix)]

#[path = "support/ops_l_api.rs"]
mod api;
#[path = "support/governance.rs"]
mod support;

use api::completed;
use rtk_api::{dto::*, ops};
use rtk_proto::Signed;
use rtk_types::{
    Confidentiality, ConfidentialityLabel, Discoverability, MessageRef, Outcome, RequestId, SpaceId,
};
use support::Fixture;

/// Ask again at a pace the broker's search rate allows.
async fn until(mut check: impl AsyncFnMut() -> bool) {
    tokio::time::timeout(support::WAIT, async {
        while !check().await {
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        }
    })
    .await
    .unwrap();
}

fn text(space: SpaceId, text: &str, n: u8) -> MessageSendRequest {
    serde_json::from_value(serde_json::json!({
        "space": space, "thread": null, "text": text,
        "idempotency_key": RequestId::from_bytes([n; 16]),
        "reply_to": null, "quote": null, "retention": null, "burn": null,
        "derivative_policy": null,
    }))
    .unwrap()
}

async fn search(
    member: &api::Api,
    space: SpaceId,
    query: &str,
    order: PostOrderView,
) -> Vec<PostView> {
    let request = SpaceSearchRequest {
        space,
        query: query.into(),
        order,
        limit: 50,
        cursor: None,
    };
    let reply = member.call::<ops::SpaceSearch>(&request).await.reply;
    match reply {
        Reply::Completed { result } => result.items,
        reply => panic!("{reply:?}"),
    }
}

/// The member's human accepts what its airlock holds for `space`, on a separate device, after
/// reading it; what they read.
async fn accept(f: &Fixture, member: usize, space: SpaceId) -> String {
    let endpoint = f.members[member].endpoint();
    until(async || {
        let held = endpoint.airlock().await.unwrap();
        held.iter().any(|item| item.space == space)
    })
    .await;
    let held = endpoint.airlock().await.unwrap();
    let item = held.into_iter().find(|item| item.space == space).unwrap();
    assert_eq!(item.confidentiality, Confidentiality::Transparent);
    let rendered = endpoint.proposal(item.proposal).await.unwrap();
    let confirmation = Signed::sign(
        rtk_proto::CeremonyConfirmation {
            proposal: rendered.proposal.id,
            class: rendered.proposal.class,
            decision: rtk_proto::CeremonyDecision::Confirm,
            rendered: rendered.digest,
            channel: rtk_proto::CeremonyChannel::SeparateDevice,
            device: endpoint.device(),
            confirmed_at: endpoint.now(),
        },
        &f.devices[member],
    )
    .unwrap();
    endpoint
        .accept_from_airlock(space, confirmation)
        .await
        .unwrap();
    format!("{rendered:?}")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stranger_joins_a_forum_knowing_who_reads_it_and_a_moderator_moderates() {
    // No agent's standing allowance covers a transparent space (Appendix F3): people join.
    let f = Fixture::with_humans(3, &[1, 2]).await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let b = api::Api::start(f.dirs[1].path(), f.members[1].clone()).await;
    let c = api::Api::start(f.dirs[2].path(), f.members[2].clone()).await;
    // Publishes the forum's card once its admission key is out.
    let upkeep = tokio::spawn(a.context().run_admission());
    let forum = completed(
        a.call::<ops::SpaceCreate>(&SpaceCreateRequest {
            external_rejoin: false,
            name: "Open Forum".into(),
            template: "template.forum".parse().unwrap(),
            confidentiality: Confidentiality::Transparent,
            discoverability: Discoverability::Listed,
            required_capabilities: vec![],
            required_proven: Vec::new(),
            keep_little: false,
            default_burn: None,
            retention: None,
            policy: None,
            profile: CryptoProfile::Standard,
            history_policy: HistoryPolicy::None,
            archive_custodians: vec![],
            witnesses: None,
            kt_max_staleness: None,
            verified_within: None,
        })
        .await,
    )
    .space;
    // A stranger can read a Listed forum before joining it. The author is the broker's word until
    // the stranger holds an authenticated key for the device; here every principal is known.
    a.call::<ops::MessageSend>(&text(forum, "Welcome, strangers", 1))
        .await;
    let welcome = tokio::time::timeout(support::WAIT, async {
        loop {
            let request = SpaceSearchRequest {
                space: forum,
                query: "strangers".into(),
                order: PostOrderView::Newest,
                limit: 10,
                cursor: None,
            };
            // Until the space is listed it does not exist for a stranger.
            if let Reply::Completed { result } = c.call::<ops::SpaceSearch>(&request).await.reply
                && let Some(post) = result.items.into_iter().next()
            {
                break post;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(welcome.author, Some(f.members[0].principal()));

    for member in [1, 2] {
        let api = if member == 1 { &b } else { &c };
        let request = completed(
            api.call::<ops::Join>(&JoinRequest {
                space: Some(forum),
                link: None,
                note: "let me in".into(),
                accept_disclosure: false,
                introduction: None,
            })
            .await,
        )
        .request;
        until(async || {
            let waiting = f.members[0].endpoint().join_requests(forum).await.unwrap();
            waiting.iter().any(|r| r.request == request)
        })
        .await;
        a.call::<ops::JoinApprove>(&JoinDecisionRequest {
            space: None,
            request,
            approve: true,
            proposal: None,
        })
        .await;
        // The manifest of every member here allows any invitation; this one is asked about.
        let read = accept(&f, member, forum).await;
        assert!(
            read.contains("The host and its moderators can read this space."),
            "{read}"
        );
        until(async || {
            let join = RequestRef {
                space: forum,
                request,
            };
            let seen = api.call::<ops::RequestGet>(&join).await;
            matches!(seen.reply, Reply::Completed { result } if result.status.accepted)
        })
        .await;
        let view = completed(
            api.call::<ops::SpaceGet>(&SpaceRequest { space: forum })
                .await,
        );
        assert_eq!(view.label, ConfidentialityLabel::Transparent);
        f.members[0]
            .endpoint()
            .acknowledge_membership(forum, None)
            .await
            .ok();
    }

    c.call::<ops::MessageSend>(&text(forum, "Buy my squirrels", 2))
        .await;
    until(async || {
        search(&b, forum, "squirrels", PostOrderView::Newest)
            .await
            .len()
            == 1
    })
    .await;
    let spam = search(&b, forum, "squirrels", PostOrderView::Newest).await;
    assert_eq!(spam[0].author, Some(f.members[2].principal()));
    let spam: MessageRef = spam[0].message;
    b.call::<ops::ReactionSend>(&ReactionRequest {
        space: forum,
        reaction: rtk_proto::Reaction {
            target: spam,
            token: rtk_proto::ReactionToken::Disagree,
        },
    })
    .await;
    until(async || {
        search(&a, forum, "squirrels", PostOrderView::Newest)
            .await
            .first()
            .is_some_and(|post| post.reactions.get("disagree") == Some(&1))
    })
    .await;
    assert!(
        search(&a, forum, "", PostOrderView::Reactions)
            .await
            .is_empty(),
        "what is rejected is not lifted by it"
    );

    // Bob moderates once he holds `burn`, and nothing more.
    let burn = BurnRequest {
        message: spam,
        preserve_for_report: Some(false),
    };
    assert!(matches!(
        b.call::<ops::Burn>(&burn).await.reply,
        Reply::Reported {
            outcome: Outcome::PolicyDenied,
            ..
        }
    ));
    a.call::<ops::RoleCreate>(&RoleWriteRequest {
        space: forum,
        role: "moderator".into(),
        if_generation: rtk_types::Generation(0),
        rights: vec![rtk_policy::Right::new("burn").unwrap()],
        constraints: vec![],
        holders: vec![f.members[1].principal()],
        parents: vec![],
        expires: None,
        reason: "keeps the forum readable".into(),
        stop: vec![],
    })
    .await;
    until(async || {
        matches!(
            b.call::<ops::Burn>(&burn).await.reply,
            Reply::Completed { .. }
        )
    })
    .await;
    assert!(
        search(&c, forum, "squirrels", PostOrderView::Newest)
            .await
            .is_empty()
    );
    until(async || {
        matches!(
            c.call::<ops::MessageRead>(&MessageRequest { message: spam })
                .await
                .reply,
            Reply::Reported { .. }
        )
    })
    .await;
    // An author takes its own post back without holding any such right.
    c.call::<ops::MessageSend>(&text(forum, "Sorry about that", 3))
        .await;
    until(async || {
        search(&c, forum, "sorry", PostOrderView::Newest)
            .await
            .len()
            == 1
    })
    .await;
    let own = search(&c, forum, "sorry", PostOrderView::Newest).await[0].message;
    completed(
        c.call::<ops::Burn>(&BurnRequest {
            message: own,
            preserve_for_report: None,
        })
        .await,
    );
    assert!(
        search(&a, forum, "sorry", PostOrderView::Newest)
            .await
            .is_empty()
    );
    upkeep.abort();
    upkeep.await.unwrap_err();
    a.close().await;
    b.close().await;
    c.close().await;
    f.close().await;
}
