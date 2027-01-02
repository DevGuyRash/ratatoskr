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
use support::{Fixture, admit, until};

fn text(space: SpaceId, text: &str, key: u8) -> MessageSendRequest {
    serde_json::from_value(serde_json::json!({
        "space": space,
        "text": text,
        "idempotency_key": rtk_types::RequestId::from_bytes([key; 16]),
    }))
    .unwrap()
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
    assert!(matches!(
        b.call::<ops::MessageSend>(&text(f.space, "before anybody joined", 1))
            .await
            .reply,
        Reply::Completed { .. }
            | Reply::Reported {
                outcome: rtk_types::Outcome::DurablyQueued,
                ..
            }
    ));

    admit(alice, &f.members[2], bob, f.space).await;
    let hello = text(f.space, "hello to everybody", 2);
    let first = proposed(
        b.call::<ops::MessageSend>(&hello).await,
        Outcome::CeremonyRequired,
    );
    let refresh = EgressRefreshRequest {
        space: f.space,
        models: Some(vec!["local".into()]),
        org_attestations: Vec::new(),
        secret_destination: None,
    };
    let response = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        b.call::<ops::EgressRefresh>(&refresh),
    )
    .await
    .expect("the user needs the decision before the sequencing timeout");
    let Reply::Reported {
        outcome: Outcome::CeremonyRequired,
        proposal_id: Some(id),
        reason: Some(reason),
        ..
    } = response.reply
    else {
        panic!("expected the pending growth confirmation");
    };
    assert_eq!(id, first);
    assert!(
        reason.contains(&format!("rtk confirm {first}"))
            && reason.contains("rtkd device confirm")
            && reason.contains("rtk confirm --args @FILE"),
        "{reason}"
    );
    // An operation with no words of its own for it names what waits for the human, too.
    assert_eq!(
        proposed(
            b.call::<ops::Interrupt>(&InterruptRequest {
                target: alice.principal(),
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

    assert!(matches!(
        b.call::<ops::MessageSend>(&hello).await.reply,
        Reply::Completed { .. }
            | Reply::Reported {
                outcome: rtk_types::Outcome::DurablyQueued,
                ..
            }
    ));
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn notify_reports_the_new_reader_and_backup_before_accepting_a_retry() {
    let f = Fixture::with_humans(3, &[1]).await;
    let (owner, writer, reader) = (&f.members[0], &f.members[1], &f.members[2]);
    let api = api::Api::start(f.dirs[1].path(), writer.clone()).await;
    let mut policy = owner.endpoint().managed_policy(f.space).await.unwrap();
    policy.policy.expansion_hold = false;
    policy.labels.egress_expansion = rtk_labels::inventory::ExpansionPolicy::Notify;
    let (_, generation) = owner
        .endpoint()
        .change_space_policy(
            f.space,
            policy.generation,
            rtk_sdk::space_management::PolicyChange {
                labels: Some(policy.labels),
                policy: Some(policy.policy),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    until(async || {
        writer
            .endpoint()
            .managed_policy(f.space)
            .await
            .unwrap()
            .generation
            == generation
    })
    .await;
    admit(owner, reader, writer, f.space).await;
    owner
        .endpoint()
        .declare_backup(f.space, false)
        .await
        .unwrap();
    until(async || {
        !writer
            .endpoint()
            .egress_growth(f.space)
            .await
            .unwrap()
            .is_empty()
    })
    .await;
    let input = text(f.space, "after reading the warning", 45);
    let reply = api.call::<ops::MessageSend>(&input).await.reply;
    let Reply::Reported {
        outcome: Outcome::PolicyDenied,
        reason: Some(reason),
        ..
    } = reply
    else {
        panic!("expected an audience notification before delivery: {reply:?}")
    };
    assert!(reason.contains(&reader.device().to_string()), "{reason}");
    assert!(
        reason.contains(&owner.device().to_string()) && reason.contains("backup"),
        "{reason}"
    );
    assert!(
        reader
            .endpoint()
            .search(f.space, "after reading the warning".into(), 1)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        api.call::<ops::MessageSend>(&input).await.reply,
        Reply::Completed { .. }
            | Reply::Reported {
                outcome: Outcome::DurablyQueued,
                ..
            }
    ));
    until(async || {
        !reader
            .endpoint()
            .search(f.space, "after reading the warning".into(), 1)
            .await
            .unwrap()
            .is_empty()
    })
    .await;
    api.close().await;
    f.close().await;
}
