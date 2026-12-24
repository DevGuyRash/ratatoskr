//! A secret's standing while the space's log is behind its authority feed (PRD §3.9, §4.7). Alone in
//! its file: the failpoint that holds the log back holds for the whole process.
#[path = "../../rtk-bridges/tests/support/deployment.rs"]
mod deployment;
mod enrollment {
    //! What the deployment enrolls its members with.
    use super::sdk::{Member, Pki};
    pub async fn enroll_custody(
        pki: &Pki,
        seed: u64,
        kind: rtk_proto::PrincipalKind,
        custody: rtk_types::KeyCustody,
    ) -> Member {
        Member::enroll_with_custody(pki, seed, kind, pki.feeds(1), custody).await
    }
}
#[path = "common/gifts.rs"]
mod gifts;
#[path = "common/mod.rs"]
mod sdk;
use deployment::Deployment;
use gifts::{give, read, space_with, standing};
use rtk_env::failpoints::{self, Action};
use rtk_proto::PrincipalKind;
use rtk_sdk::{BrokerClient, SecretEnd, SecretStanding};
use rtk_types::{DurationMs, defaults};
use sdk::{Member, WAIT, close_broker_client, confirm_growth, eventually, introduce};

async fn member(world: &Deployment, seed: u64, kind: PrincipalKind) -> Member {
    let custody = rtk_types::KeyCustody::PrincipalHeld;
    world.member(seed, kind, custody).await
}

/// A holder is on again after a while: its feed is fresh, but a removal still waits in the log. The
/// feed alone does not say that the secret stands, so uses wait; then the removal ends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fresh_feed_does_not_vouch_for_a_log_that_is_behind_it() {
    const APPLY: &str = "endpoint.apply_delivery";
    let clock = rtk_env::ManualClock::new(rtk_env::Clock::now(&rtk_env::SystemClock));
    let world = Deployment::start_on(std::sync::Arc::new(clock.clone())).await;
    let owner = member(&world, 7331, PrincipalKind::Human).await;
    let creator = member(&world, 7332, PrincipalKind::Human).await;
    let agent = member(&world, 7333, PrincipalKind::Agent).await;
    for (a, b) in [(&owner, &creator), (&owner, &agent), (&creator, &agent)] {
        introduce(a, b).await;
    }
    let (owners, creators, agents) = (
        world.client(&owner).await,
        world.client(&creator).await,
        world.client(&agent).await,
    );
    let space = space_with(
        &world,
        (&owner, &owners),
        &[(&creator, &creators), (&agent, &agents)],
    )
    .await;
    let (_, gift) = give((&creator, &creators), space, 1, 1, &[&agent]).await;
    read((&owner, &owners), &creator, space).await;
    read((&agent, &agents), &creator, space).await;
    let stands = async || matches!(standing(&agent, gift).await, SecretStanding::Stands { .. });
    assert!(stands().await);

    // ---- Nothing read for longer than the revocation bound ----
    let long = defaults::REVOCATION_FEED_FRESHNESS.saturating_add(DurationMs::from_mins(1));
    clock.advance(long);
    assert_eq!(standing(&agent, gift).await, SecretStanding::Unknown);
    let refreshed = async || {
        eventually(&agent.endpoint, || async {
            agents.refresh_authority().await.is_ok()
        })
        .await;
    };
    refreshed().await;
    assert!(stands().await, "its feed and its log are both read");

    // ---- The same, with a removal that the log has not brought yet ----
    clock.advance(long);
    failpoints::set(APPLY, Action::Error);
    let removal = owner
        .endpoint
        .remove_device(space, creator.device)
        .await
        .unwrap();
    owners.wait_accepted(removal, WAIT).await.unwrap();
    refreshed().await;
    assert_eq!(
        standing(&agent, gift).await,
        SecretStanding::Unknown,
        "the feed is fresh, and the log is behind it"
    );
    failpoints::remove(APPLY);
    close_broker_client(agents).await;
    let agents = world.client(&agent).await;
    eventually(&agent.endpoint, || async {
        standing(&agent, gift).await == SecretStanding::Ended(SecretEnd::CreatorAway)
    })
    .await;
    for client in [owners, creators, agents] {
        close_broker_client(client).await;
    }
}
