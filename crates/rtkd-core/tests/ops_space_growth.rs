#![cfg(unix)]
//! The pre-send rule through the daemon's local API (PRD §4.3 rules 49 and 50, §20.1): when
//! somebody else adds a member to a `team` space, a human's sends wait for their confirmation
//! of exactly what changed, and that confirmation releases them.
#[path = "support/ops_l_api.rs"]
mod api;
#[path = "support/identity.rs"]
mod identity;
#[path = "support/governance.rs"]
mod support;

use identity::{confirmation, proposed, reported};
use rtk_api::{dto::*, ops};
use rtk_types::{Outcome, SpaceId};
use rtkd_core::endpoint::EndpointRuntime;
use support::{Fixture, WAIT, until};

fn text(space: SpaceId, text: &str, key: u8) -> MessageSendRequest {
    serde_json::from_value(serde_json::json!({
        "space": space,
        "text": text,
        "idempotency_key": rtk_types::RequestId::from_bytes([key; 16]),
    }))
    .unwrap()
}

/// `owner` admits `joiner` to `space`, and `watching` has applied the change.
async fn admit(
    owner: &EndpointRuntime,
    joiner: &EndpointRuntime,
    watching: &EndpointRuntime,
    space: SpaceId,
) {
    let invitation = owner
        .endpoint()
        .invite(space, joiner.principal())
        .await
        .unwrap();
    let rtk_sdk::JoinDecision::Offer(offer) = joiner
        .endpoint()
        .consider_invitation(invitation)
        .await
        .unwrap()
    else {
        panic!("the invitee's manifest allows the join")
    };
    let pending = owner.endpoint().admit(*offer).await.unwrap();
    owner
        .sequencer()
        .await
        .unwrap()
        .wait_accepted(pending.commit, WAIT)
        .await
        .unwrap();
    joiner
        .endpoint()
        .accept_welcome(owner.endpoint().welcome(pending).await.unwrap())
        .await
        .unwrap();
    until(async || joiner.endpoint().create_space_locator(space).await.is_ok()).await;
    until(async || {
        watching
            .endpoint()
            .space_info(space)
            .await
            .unwrap()
            .members
            .contains(&joiner.principal())
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_human_confirms_a_growth_somebody_else_made_and_sends_again() {
    let f = Fixture::with_humans(4, &[1]).await;
    let (alice, bob) = (&f.members[0], &f.members[1]);
    let b = api::Api::start(f.dirs[1].path(), bob.clone()).await;
    let confirm = async |proposal, confirmation| {
        b.call::<ops::Confirm>(&ConfirmRequest {
            secret_grants: vec![],
            confirmation: Some(confirmation),
            proposal,
        })
        .await
    };
    reported(
        b.call::<ops::MessageSend>(&text(f.space, "before anybody joined", 1))
            .await,
        Outcome::DurablyQueued,
    );

    admit(alice, &f.members[2], bob, f.space).await;
    let hello = text(f.space, "hello to everybody", 2);
    let first = proposed(
        b.call::<ops::MessageSend>(&hello).await,
        Outcome::CeremonyRequired,
    );
    // An operation with no words of its own for it names what waits for the human, too.
    assert_eq!(
        proposed(
            b.call::<ops::Interrupt>(&InterruptRequest {
                space: f.space,
                interrupt: rtk_proto::InterruptPayload {
                    request: None,
                    reason: "stop".into(),
                    deadline: bob.endpoint().now(),
                },
            })
            .await,
            Outcome::CeremonyRequired,
        ),
        first
    );
    let shown = bob.endpoint().proposal(first).await.unwrap().text;
    assert!(
        shown.contains(&f.members[2].device().to_string())
            && shown.contains(&f.members[2].principal().to_string()),
        "the human sees who was added: {shown}"
    );
    // A terminal on this host proves nothing about who answered.
    let accepted = confirmation(&b, bob.endpoint(), &f.devices[1], first).await;
    let mut shell = accepted.decode().unwrap().statement;
    shell.channel = rtk_proto::CeremonyChannel::SharedShell;
    let shell = Rce::new(&rtk_proto::Signed::sign(shell, &f.devices[1]).unwrap()).unwrap();
    reported(confirm(first, shell).await, Outcome::SeparationRequired);

    // The space grew again before the human decided: what they saw covers only the first growth.
    admit(alice, &f.members[3], bob, f.space).await;
    let second = proposed(confirm(first, accepted).await, Outcome::CeremonyRequired);
    assert_ne!(second, first);
    assert_eq!(
        proposed(
            b.call::<ops::MessageSend>(&hello).await,
            Outcome::CeremonyRequired,
        ),
        second
    );
    let accepted = confirmation(&b, bob.endpoint(), &f.devices[1], second).await;
    api::completed(confirm(second, accepted).await);

    reported(
        b.call::<ops::MessageSend>(&hello).await,
        Outcome::DurablyQueued,
    );
    for newcomer in [2, 3] {
        until(async || {
            !f.members[newcomer]
                .endpoint()
                .search(f.space, "hello to everybody".into(), 1)
                .await
                .unwrap()
                .is_empty()
        })
        .await;
    }
    b.close().await;
    f.close().await;
}
