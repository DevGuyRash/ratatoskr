//! A secret's standing while the space's log is behind its authority feed (PRD §3.9, §4.7). Alone in
//! its file: the failpoint that holds the log back holds for the whole process.
mod common;
#[path = "common/gifts.rs"]
mod gifts;
use common::{Member, Pki, WAIT, confirm_growth, eventually, introduce};
use gifts::{give, read, space_with, standing};
use rtk_env::failpoints::{self, Action};
use rtk_proto::PrincipalKind;
use rtk_sdk::{BrokerClient, SecretEnd, SecretStanding};
use rtk_types::{DurationMs, defaults};

/// A holder is on again after a while: its feed is fresh, but a removal still waits in the log. The
/// feed alone does not say that the secret stands, so uses wait; then the removal ends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fresh_feed_does_not_vouch_for_a_log_that_is_behind_it() {
    const APPLY: &str = "endpoint.apply_delivery";
    let clock = rtk_env::ManualClock::new(rtk_env::Clock::now(&rtk_env::SystemClock));
    let pki = Pki::new(std::sync::Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    let owner = Member::enroll(&pki, 7331, PrincipalKind::Human).await;
    let creator = Member::enroll(&pki, 7332, PrincipalKind::Human).await;
    let agent = Member::enroll(&pki, 7333, PrincipalKind::Agent).await;
    for (a, b) in [(&owner, &creator), (&owner, &agent), (&creator, &agent)] {
        introduce(a, b).await;
    }
    let start = |member: &Member| BrokerClient::start(member.endpoint.clone(), broker.connector());
    let (owners, creators, agents) = (start(&owner), start(&creator), start(&agent));
    for client in [&owners, &creators, &agents] {
        client.connected(WAIT).await.unwrap();
    }
    let space = space_with(&pki, (&owner, &owners), &[&creator, &agent]).await;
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
    agents.close().await;
    let agents = start(&agent);
    agents.connected(WAIT).await.unwrap();
    read((&agent, &agents), &owner, space).await;
    assert_eq!(
        standing(&agent, gift).await,
        SecretStanding::Ended(SecretEnd::CreatorAway)
    );
    for client in [owners, creators, agents] {
        client.close().await;
    }
}
