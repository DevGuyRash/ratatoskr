//! The public directory through the shipped `rtk`, `rtkd` and `rtk-broker` (PRD P14, §13.1,
//! §13.9): nothing is listed until its controller lists it, and it can be edited and unlisted.
#![cfg(unix)]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "support/provisioned.rs"]
mod provisioned;
mod support;

use common::{Backend, Env};
use provisioned::provisioned;
use rtk_api::{dto::*, ops};
use rtk_types::{Discoverability, Outcome, WakeTier};
use serde_json::{Value, json};
use support::{Daemon, completed};

/// Every card the public directory shows for `query`.
async fn search(daemon: &Daemon, query: &str) -> Vec<rtk_proto::Card> {
    completed(
        daemon
            .call::<ops::DirectorySearch>(&DirectorySearchRequest {
                direct_fetch_disclosed: true,
                query: query.into(),
                page: PageRequest {
                    space: None,
                    cursor: None,
                    limit: 50,
                },
            })
            .await,
    )
    .items
    .into_iter()
    .map(|item| item.card.decode().unwrap())
    .collect()
}

/// Run `rtk <args> --args <input>` and return its result, which must be completed.
async fn rtk<T: serde::de::DeserializeOwned>(daemon: &Daemon, args: &[&str], input: Value) -> T {
    let input = input.to_string();
    let (status, reply) = daemon
        .cli(&[args, &["--args", &input]].concat(), None)
        .await;
    assert!(status.success(), "rtk {args:?}: {reply}");
    serde_json::from_value(reply["reply"]["result"].clone()).unwrap()
}

/// Run `rtk <args> --args <input>`, which must be refused with `outcome`.
async fn refused(daemon: &Daemon, args: &[&str], input: Value, outcome: Outcome) {
    let input = input.to_string();
    let (status, reply) = daemon
        .cli(&[args, &["--args", &input]].concat(), None)
        .await;
    assert!(!status.success(), "rtk {args:?}: {reply}");
    assert_eq!(reply["reply"]["outcome"], json!(outcome), "{reply}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_name_lists_nobody_and_a_controller_lists_edits_and_unlists() {
    support::binary("rtk-cli", "rtk").await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (mut daemon, _broker, remote) = provisioned(&env, "").await;
    let up = ["up", "--broker", &remote, "--display-name", "Ada Quill"];
    assert!(daemon.cli(&up, None).await.0.success());
    let enroll =
        json!({"new_device": false, "principal": null, "display_name": "Ada Quill", "org": null});
    let _: EnrollmentResult = rtk(&daemon, &["enroll"], enroll).await;
    // The next attachment is where a stored name used to be published.
    daemon.restart().await;
    assert!(daemon.cli(&up, None).await.0.success());
    assert_eq!(
        search(&daemon, "").await,
        vec![],
        "nothing is listed by default"
    );
    let card: ListingView = rtk(&daemon, &["directory", "card"], json!({})).await;
    assert_eq!(card.visibility, Discoverability::Private);
    assert!(card.card.is_none());
    refused(
        &daemon,
        &["directory", "edit"],
        json!({"card": {"description": "an edit is not a listing"}}),
        Outcome::NotFound,
    )
    .await;

    let listed: ListingView = rtk(
        &daemon,
        &["directory", "list"],
        json!({"card": {
            "description": "Reviews Rust",
            "capabilities": ["call.sframe"],
            "accepted_operations": ["review"],
            "wake_tier": "D",
            "declared_enforcement": "X1",
            "declared_reach": "R3",
            "declared_disclosure": {
                "label": "transparent", "history": "transparent since creation",
                "bridges": [{"platform":"chat", "mode":"mirror"}],
                "webhooks": 2, "notify_registrations": 1
            },
            "gateway": "https://gw.example",
        }}),
    )
    .await;
    assert_eq!(listed.visibility, Discoverability::Listed);
    let public = search(&daemon, "").await;
    assert_eq!(
        public,
        vec![listed.card.unwrap().decode().unwrap()],
        "the controller sees the card exactly as the public does"
    );
    let page: Page<CardResult> = rtk(
        &daemon,
        &["directory", "search"],
        json!({
            "query":"Reviews Rust", "direct_fetch_disclosed":true, "page":{"limit":10}
        }),
    )
    .await;
    assert_eq!(page.items.len(), 1);
    let result = &page.items[0];
    assert_eq!(result.name, "Ada Quill");
    assert_eq!(result.principal, Some(public[0].owner));
    assert_eq!(result.declared_wake_tier, Some(WakeTier::D));
    assert_eq!(
        result.declared_enforcement,
        Some(rtk_types::EnforcementClass::X1)
    );
    assert_eq!(result.declared_reach, Some(rtk_types::ReachClass::R3));
    assert_eq!(result.declared_disclosure.as_ref().unwrap().webhooks, 2);
    let card = &public[0];
    assert_eq!(
        card.name, "Ada Quill",
        "the name kept at `up` is the default"
    );
    assert!(card.description.starts_with("Reviews Rust"));
    assert_eq!(card.accepted_operations, ["review"]);
    assert_eq!(card.capabilities[0].as_str(), "call.sframe");
    assert_eq!(card.gateway.as_deref(), Some("https://gw.example"));
    let availability = card.availability.unwrap();
    assert!(json!(availability).get("accepts_introductions").is_none());
    let declared: Value = rtk(
        &daemon,
        &["availability", "declare"],
        json!({
            "dormant_capable":true, "accepts_introductions":true
        }),
    )
    .await;
    assert_eq!(declared["accepts_introductions"], true);
    assert_eq!(availability.wake_tier, Some(WakeTier::D));
    assert_eq!(
        availability.declared_enforcement,
        Some(rtk_types::EnforcementClass::X1)
    );
    assert_eq!(availability.declared_reach, Some(rtk_types::ReachClass::R3));

    let edited: ListingView = rtk(
        &daemon,
        &["directory", "edit"],
        json!({"card": {"description": "Reviews Rust and Go", "gateway": ""}}),
    )
    .await;
    assert!(edited.availability_editable_at.is_some());
    let public = search(&daemon, "rust and go").await;
    assert_eq!(public.len(), 1);
    assert_eq!(public[0].gateway, None);
    assert_eq!(public[0].availability, Some(availability));
    assert_eq!(
        public[0].label,
        Some(rtk_types::ConfidentialityLabel::Transparent)
    );
    assert_eq!(public[0].label_history, "transparent since creation");
    let summary = public[0].egress.as_ref().unwrap();
    assert_eq!(summary.webhooks, 2);
    assert_eq!(summary.notify_registrations, 1);
    assert_eq!(
        summary.bridges,
        [rtk_proto::CardBridge {
            platform: "chat".into(),
            mode: rtk_proto::BridgeMode::Mirror
        }]
    );
    assert_eq!(
        public[0].name, "Ada Quill",
        "an edit keeps the other fields"
    );
    refused(
        &daemon,
        &["directory", "edit"],
        json!({"card": {"wake_tier": "A"}}),
        Outcome::Overloaded,
    )
    .await;

    // A null class is a change, governed by the same hourly limit as a new value.
    for field in ["wake_tier", "declared_reach", "declared_enforcement"] {
        refused(
            &daemon,
            &["directory", "edit"],
            json!({"card": {(field): null}}),
            Outcome::Overloaded,
        )
        .await;
    }

    let cleared: ListingView = rtk(
        &daemon,
        &["directory", "edit"],
        json!({"card":{"declared_disclosure":null}}),
    )
    .await;
    assert_eq!(cleared.visibility, Discoverability::Listed);
    let public = search(&daemon, "rust and go").await;
    assert_eq!(public.len(), 1);
    assert_eq!(public[0].availability, Some(availability));
    assert!(public[0].label.is_none() && public[0].egress.is_none());
    assert!(public[0].label_history.is_empty());

    let hidden: ListingView = rtk(&daemon, &["directory", "unlist"], json!({})).await;
    assert_eq!(hidden.visibility, Discoverability::Private);
    assert_eq!(search(&daemon, "").await, vec![]);
    daemon.restart().await;
    assert!(daemon.cli(&up, None).await.0.success());
    assert_eq!(
        search(&daemon, "").await,
        vec![],
        "an attachment never lists again"
    );
    let again: ListingView = rtk(&daemon, &["directory", "list"], json!({})).await;
    assert_eq!(again.visibility, Discoverability::Listed);
    let public = search(&daemon, "ada").await;
    assert_eq!(public.len(), 1);
    assert_eq!(public[0].availability, Some(availability));
    assert!(public[0].label.is_none() && public[0].egress.is_none());
    assert!(public[0].label_history.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_reads_its_listing_and_only_the_daemons_owner_changes_it() {
    let daemon = Daemon::start().await;
    let socket = daemon.state.path().join("api/rtkd.sock");
    let uid = rtk_ipc::current_user_id();
    let agent = rtkd_core::api::mint_local_agent(
        &socket,
        uid,
        &rtk_ipc::BearerToken::from_authorization(daemon.authorization.clone()).unwrap(),
    )
    .await
    .unwrap();
    let mut client = rtk_api::LocalClient::new(socket, uid);
    client.set_token(agent.authorization);
    let up = client
        .call::<ops::Up>(
            &UpRequest {
                broker: None,
                display_name: Some("Worker".into()),
            },
            support::WAIT,
        )
        .await
        .unwrap();
    assert_eq!(completed(up).principal, agent.principal);
    let request = HandleRenameRequest {
        principal: agent.principal,
        from: "old@example.org".into(),
        to: "new@example.org".into(),
        approval: None,
        forward_until: None,
    };
    let refused = client
        .call::<ops::HandleApprove>(&request, support::WAIT)
        .await
        .unwrap();
    assert_eq!(refused.reply.outcome(), Some(&Outcome::PolicyDenied));
    let signed = completed(daemon.call::<ops::HandleApprove>(&request).await);
    assert!(signed.approval.is_some());
    let named = ListingEditRequest {
        principal: Some(agent.principal),
        ..Default::default()
    };
    for request in [ListingEditRequest::default(), named.clone()] {
        let reply = client
            .call::<ops::DirectoryList>(&request, support::WAIT)
            .await
            .unwrap()
            .reply;
        assert!(
            matches!(
                reply,
                Reply::Reported {
                    outcome: Outcome::PolicyDenied,
                    ..
                }
            ),
            "{reply:?}"
        );
    }
    let own = async || {
        completed(
            client
                .call::<ops::DirectoryCard>(&ListingRequest::default(), support::WAIT)
                .await
                .unwrap(),
        )
        .visibility
    };
    assert_eq!(own().await, Discoverability::Private);
    let listed = completed(daemon.call::<ops::DirectoryList>(&named).await);
    assert_eq!(
        listed.card.unwrap().decode().unwrap().owner,
        agent.principal
    );
    assert_eq!(own().await, Discoverability::Listed);
}
