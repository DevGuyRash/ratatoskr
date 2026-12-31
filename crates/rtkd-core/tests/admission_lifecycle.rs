//! The daemon's admission-key upkeep (PRD §13.9): the key a Listed or Unlisted space publishes is
//! shared with exactly the current `admit`/`invite` holders, rotated whenever that set changes,
//! and published only once every current holder has it.
#![cfg(unix)]
#[path = "support/ops_l_api.rs"]
mod api;
#[path = "support/governance.rs"]
mod governance;

use rtk_api::{dto::*, ops};
use rtk_policy::Right;
use rtk_sdk::AuthorityRules;
use rtk_types::{Discoverability, HasOutcome, Outcome};
use std::time::Duration;

/// The value `probe` yields once it yields one, within the fixture's wait.
async fn eventually<T>(mut probe: impl AsyncFnMut() -> Option<T>) -> T {
    tokio::time::timeout(governance::WAIT, async {
        loop {
            if let Some(value) = probe().await {
                return value;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("condition reached")
}

fn rights(invite: bool) -> std::collections::BTreeSet<Right> {
    let mut names = vec!["read", "send", "claim", "request:root"];
    if invite {
        names.push("invite");
    }
    names.into_iter().map(|r| Right::new(r).unwrap()).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn listed_admission() {
    lifecycle(Discoverability::Listed).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unlisted_admission_by_space_id() {
    lifecycle(Discoverability::Unlisted).await;
}

async fn lifecycle(visibility: Discoverability) {
    let fixture = governance::Fixture::new().await;
    let space = fixture.space;
    let (alice, bob, carol) = (
        fixture.members[0].clone(),
        fixture.members[1].clone(),
        fixture.members[2].clone(),
    );
    let owner = api::Api::start(fixture.dirs[0].path(), alice.clone()).await;
    let member = api::Api::start(fixture.dirs[1].path(), bob.clone()).await;
    let requester = api::Api::start(fixture.dirs[2].path(), carol.clone()).await;
    let alice_upkeep = tokio::spawn(owner.context().run_admission());
    let a = alice.sequencer().await.unwrap();
    let c = carol.sequencer().await.unwrap();
    let card = async || c.space_join_key(carol.endpoint(), space, None).await;

    // A sequenced policy change lists the space for requests to join.
    let info = alice.endpoint().space_info(space).await.unwrap();
    let mut policy = alice.endpoint().managed_policy(space).await.unwrap().policy;
    policy.discoverability = visibility;
    policy.join_mode = rtk_proto::JoinMode::RequestToJoin;
    api::completed(
        owner
            .call::<ops::SpaceUpdate>(&SpaceUpdateRequest {
                space,
                if_generation: info.policy_generation,
                confidentiality: None,
                discoverability: None,
                retention: None,
                required_capabilities: None,
                required_proven: Vec::new(),
                policy: Some(policy),
                profile: None,
                history_policy: None,
                archive_custodians: None,
                witnesses: None,
                kt_max_staleness: None,
                verified_within: None,
                goes_public: false,
                register_writers: None,
                linked_ceiling: None,
            })
            .await,
    );

    // The owner's upkeep publishes its receiving key, shares the first key and lists its card.
    let first = eventually(async || card().await.ok()).await;
    assert_eq!(
        alice
            .endpoint()
            .admission_public_key(space)
            .await
            .unwrap()
            .public,
        first.public
    );
    let pending = api::completed(
        requester
            .call::<ops::Join>(&JoinRequest {
                space: Some(space),
                note: "sealed to the advertised key".into(),
                accept_disclosure: false,
                introduction: None,
                link: None,
            })
            .await,
    );
    eventually(async || {
        alice
            .endpoint()
            .join_requests(space)
            .await
            .unwrap()
            .iter()
            .any(|request| request.request == pending.request)
            .then_some(())
    })
    .await;

    // Bob becomes a holder. His endpoint has published no receiving key, so no key can be
    // shared with every holder: the card is withdrawn and stays withdrawn.
    let id = alice
        .endpoint()
        .publish_authority(
            space,
            bob.principal(),
            AuthorityRules {
                rights: Some(rights(true)),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    a.wait_accepted(id, governance::WAIT).await.unwrap();
    eventually(async || (card().await.err()?.outcome() == Outcome::NotFound).then_some(())).await;
    let stale = carol
        .endpoint()
        .seal_join_request(
            first.clone(),
            rtk_proto::KeyPackageRef([1; 32]),
            "sealed to a key one holder lacks".into(),
        )
        .await
        .unwrap();
    assert_eq!(
        alice
            .endpoint()
            .open_join_request(stale.clone())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotAdmitted
    );
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(card().await.unwrap_err().outcome(), Outcome::NotFound);

    // Once Bob's daemon publishes its receiving key, a new key reaches both holders and the
    // card lists it.
    let bob_upkeep = tokio::spawn(member.context().run_admission());
    let second = eventually(async || {
        card()
            .await
            .ok()
            .filter(|key| key.generation > first.generation)
    })
    .await;
    assert_ne!(second.public, first.public);
    eventually(async || {
        (bob.endpoint()
            .admission_public_key(space)
            .await
            .ok()?
            .public
            == second.public)
            .then_some(())
    })
    .await;
    let request = carol
        .endpoint()
        .seal_join_request(
            second.clone(),
            rtk_proto::KeyPackageRef([2; 32]),
            "both holders open this".into(),
        )
        .await
        .unwrap();
    assert_eq!(
        bob.endpoint()
            .open_join_request(request)
            .await
            .unwrap()
            .note,
        "both holders open this"
    );
    assert_eq!(
        alice
            .endpoint()
            .open_join_request(stale)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotAdmitted
    );

    // Bob stops being a holder: the next key is shared without him.
    let id = alice
        .endpoint()
        .publish_authority(
            space,
            bob.principal(),
            AuthorityRules {
                rights: Some(rights(false)),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    a.wait_accepted(id, governance::WAIT).await.unwrap();
    let third = eventually(async || {
        card()
            .await
            .ok()
            .filter(|key| key.generation > second.generation)
    })
    .await;
    let request = carol
        .endpoint()
        .seal_join_request(
            third,
            rtk_proto::KeyPackageRef([3; 32]),
            "a former holder cannot open this".into(),
        )
        .await
        .unwrap();
    eventually(async || {
        (bob.endpoint().space_info(space).await.unwrap().cursor
            >= alice.endpoint().space_info(space).await.unwrap().cursor)
            .then_some(())
    })
    .await;
    assert_eq!(
        bob.endpoint()
            .open_join_request(request.clone())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotAdmitted
    );
    assert_eq!(
        alice
            .endpoint()
            .open_join_request(request)
            .await
            .unwrap()
            .note,
        "a former holder cannot open this"
    );
    let mut publisher = rights(false);
    publisher.extend(["list", "space:admin"].map(|name| Right::new(name).unwrap()));
    let id = alice
        .endpoint()
        .publish_authority(
            space,
            alice.principal(),
            AuthorityRules {
                rights: Some(publisher),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    a.wait_accepted(id, governance::WAIT).await.unwrap();
    eventually(async || (card().await.err()?.outcome() == Outcome::NotFound).then_some(())).await;
    assert!(alice.endpoint().admission_public_key(space).await.is_err());
    owner.context().lifecycle.shutdown.cancel();
    member.context().lifecycle.shutdown.cancel();
    alice_upkeep.await.unwrap();
    bob_upkeep.await.unwrap();
    owner.close().await;
    member.close().await;
    requester.close().await;
    drop((a, c, alice, bob, carol));
    fixture.close().await;
}
