//! What every member records of a secret and how it ends (PRD §7.11 "Revoke and burn", "rotate",
//! §3.9, §4.7): each end reaches a holder that was away while it happened, and nobody but the
//! creator brings one about.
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
use gifts::{burn, give, post, read, sealed, standing};
use rtk_proto::PrincipalKind;
use rtk_sdk::{BrokerClient, SecretEnd, SecretRevocationAck, SecretStanding};
use rtk_types::{HasOutcome, Outcome};
use sdk::{Member, Pki, WAIT, close_broker_client, confirm_growth, eventually, introduce};

async fn member(world: &Deployment, seed: u64, kind: PrincipalKind) -> Member {
    let custody = rtk_types::KeyCustody::PrincipalHeld;
    world.member(seed, kind, custody).await
}

fn ended(end: SecretEnd) -> SecretStanding {
    SecretStanding::Ended(end)
}

/// §3.9: a secret stands for its holder though the server dated what it read last a little ahead of
/// the holder's clock, and not when that is more than a minute.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_secret_stands_though_its_holders_clock_is_a_little_behind() {
    let clock = sdk::OffClock::default();
    let world = Deployment::start_on(std::sync::Arc::new(clock.clone())).await;
    let creator = member(&world, 7311, PrincipalKind::Human).await;
    let agent = member(&world, 7312, PrincipalKind::Agent).await;
    introduce(&creator, &agent).await;
    let (creators, agents) = (world.client(&creator).await, world.client(&agent).await);
    let from: (&Member, &BrokerClient) = (&creator, &creators);
    let space = world.team(from, &[(&agent, &agents)]).await;
    // A policy deadline must fit the space's retention floor before activation.
    assert_eq!(
        creator
            .endpoint
            .secret_burn(space, rtk_types::Timestamp::from_millis(1))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::BurnConflictsRetentionFloor
    );
    let (_, gift) = give(from, space, 1, 1, &[&agent]).await;
    let burn = creator
        .endpoint
        .secret_burn(space, gift.expires)
        .await
        .unwrap();
    assert_eq!(
        burn.triggers.triggers(),
        &[rtk_types::BurnTrigger::AtTime { at: gift.expires }]
    );
    read((&agent, &agents), &creator, space).await;
    for client in [creators, agents] {
        close_broker_client(client).await;
    }
    clock.set(-40_000);
    let stands = standing(&agent, gift).await;
    assert!(
        matches!(stands, SecretStanding::Stands { .. }),
        "{stands:?}"
    );
    clock.set(-300_000);
    assert_eq!(standing(&agent, gift).await, SecretStanding::Unknown);
}

/// §3.9, §7.11 "Offline": without the server a secret stands as long as what was read of its end is
/// recent. Whoever sets the clock back gains nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_clock_set_back_gives_a_secret_no_more_time_without_the_server() {
    let clock = sdk::OffClock::default();
    let world = Deployment::start_on(std::sync::Arc::new(clock.clone())).await;
    let creator = member(&world, 7313, PrincipalKind::Human).await;
    let agent = member(&world, 7314, PrincipalKind::Agent).await;
    introduce(&creator, &agent).await;
    let (creators, agents) = (world.client(&creator).await, world.client(&agent).await);
    let from: (&Member, &BrokerClient) = (&creator, &creators);
    let space = world.team(from, &[(&agent, &agents)]).await;
    let (_, gift) = give(from, space, 1, 1, &[&agent]).await;
    read((&agent, &agents), &creator, space).await;
    for client in [creators, agents] {
        close_broker_client(client).await;
    }
    let used = async || {
        let state = agent.endpoint.secret_use_state(gift).await;
        state.map(drop).map_err(|error| error.outcome())
    };
    assert_eq!(used().await, Ok(()));
    clock.advance(rtk_types::defaults::REVOCATION_FEED_FRESHNESS);
    clock.advance(rtk_types::DurationMs::from_secs(1));
    assert_eq!(used().await, Err(Outcome::PolicyInputStale));
    clock.set(0);
    assert_eq!(used().await, Err(Outcome::PolicyInputStale));
    assert_eq!(standing(&agent, gift).await, SecretStanding::Unknown);
}

/// SEC-7.11-REVOKE-BURN: a holder was off while its creator burned an unrelated secret, rotated one
/// without it and burned that message too, and rotated another with it and had the old message
/// burned. The unrelated burn leaves its gift alone; it learns of the value it was left out of
/// though nobody can read that message any more; and it takes in the newer value.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_holder_that_was_away_learns_every_end_and_only_those() {
    let world = Deployment::start().await;
    let creator = member(&world, 7301, PrincipalKind::Human).await;
    let agent = member(&world, 7302, PrincipalKind::Agent).await;
    let other = member(&world, 7303, PrincipalKind::Agent).await;
    for (a, b) in [(&creator, &agent), (&creator, &other), (&agent, &other)] {
        introduce(a, b).await;
    }
    let (creators, agents, others) = (
        world.client(&creator).await,
        world.client(&agent).await,
        world.client(&other).await,
    );
    let from: (&Member, &BrokerClient) = (&creator, &creators);
    let space = world
        .team(from, &[(&agent, &agents), (&other, &others)])
        .await;

    let (_, kept) = give(from, space, 1, 1, &[&agent]).await;
    let (_, left_out) = give(from, space, 2, 1, &[&agent]).await;
    let (old, renewed) = give(from, space, 3, 1, &[&agent]).await;
    read((&agent, &agents), &creator, space).await;
    for gift in [kept, left_out, renewed] {
        assert!(matches!(
            standing(&agent, gift).await,
            SecretStanding::Stands { .. }
        ));
    }

    close_broker_client(agents).await;
    let (unrelated, _) = give(from, space, 4, 1, &[&other]).await;
    burn(from, unrelated).await;
    let (without, _) = give(from, space, 2, 2, &[&other]).await;
    burn(from, without).await;
    let (_, newer) = give(from, space, 3, 2, &[&agent]).await;
    burn(from, old).await;
    let agents = world.client(&agent).await;
    read((&agent, &agents), &creator, space).await;

    assert!(
        matches!(standing(&agent, kept).await, SecretStanding::Stands { .. }),
        "an unrelated secret's burn holds up nothing"
    );
    assert_eq!(standing(&agent, left_out).await, ended(SecretEnd::Replaced));
    assert_eq!(standing(&agent, renewed).await, ended(SecretEnd::Replaced));
    assert!(matches!(
        standing(&agent, newer).await,
        SecretStanding::Stands { .. }
    ));
    let waiting = agent.endpoint.received_secrets().await.unwrap();
    assert!(waiting.iter().any(|given| given.gift == newer));

    // ---- Nobody else ends, replaces or claims one (§7.11, §8.5) ----
    let rival: (&Member, &BrokerClient) = (&other, &others);
    let copied = {
        let (payload, _) = sealed(&creator, space, 1, 1, &[&agent]).await;
        post(rival, space, payload).await
    };
    let (mut forged, _) = sealed(&other, space, 1, 9, &[&agent]).await;
    let (creators_own, _) = sealed(&creator, space, 1, 1, &[&agent]).await;
    forged.handle = creators_own.handle;
    post(rival, space, forged).await;
    others
        .revoke_secret(space, kept.handle, None)
        .await
        .unwrap();
    burn(rival, copied).await;
    read((&agent, &agents), &other, space).await;
    assert!(
        matches!(standing(&agent, kept).await, SecretStanding::Stands { .. }),
        "a copy, its burn, a forged generation and somebody else's revocation"
    );
    assert!(
        agent
            .endpoint
            .received_secrets()
            .await
            .unwrap()
            .iter()
            .all(|given| given.gift.creator == creator.principal)
    );

    // ---- The creator's next generation ends it, though the holder's own rules refuse that one ----
    sdk::refuse_secrets(&world.pki, &agent).await;
    give(from, space, 1, 2, &[&agent, &other]).await;
    read((&agent, &agents), &creator, space).await;
    assert_eq!(standing(&agent, kept).await, ended(SecretEnd::Replaced));

    // ---- A revocation ends every generation, for good ----
    creators
        .revoke_secret(space, kept.handle, None)
        .await
        .unwrap();
    read((&agent, &agents), &other, space).await;
    assert_eq!(
        standing(&agent, kept).await,
        ended(SecretEnd::Revoked { burned: false })
    );
    // No generation comes after it: the creator's own device sends none, and one from elsewhere
    // would be over for its holders.
    let (payload, again) = sealed(&creator, space, 1, 3, &[&agent]).await;
    let thread = creator
        .endpoint
        .space_info(space)
        .await
        .unwrap()
        .main_thread;
    let compose = rtk_sdk::Compose::new(space, thread, rtk_proto::Payload::Secret(payload));
    let refused = async {
        let sent = creator.endpoint.send(compose).await?;
        creators.wait_accepted(sent, WAIT).await
    };
    assert_eq!(
        refused.await.map_err(|error| error.outcome()),
        Err(Outcome::SecretUseDenied { reason: None })
    );
    assert!(matches!(
        standing(&agent, again).await,
        SecretStanding::Ended(SecretEnd::Revoked { .. })
    ));
    for client in [creators, agents, others] {
        close_broker_client(client).await;
    }
}

/// §4.7: the removal of the device that made a secret ends it, though its owner's other device
/// stays; for somebody who is not in the space it never stood.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_secret_ends_with_the_stay_of_the_device_that_made_it() {
    let world = Deployment::start().await;
    let owner = member(&world, 7311, PrincipalKind::Human).await;
    let mut creator = member(&world, 7312, PrincipalKind::Human).await;
    let second = creator.link_device(&world.pki, 7313).await;
    world.register(&creator).await;
    let agent = member(&world, 7314, PrincipalKind::Agent).await;
    let outsider = member(&world, 7315, PrincipalKind::Agent).await;
    for (a, b) in [
        (&owner, &creator),
        (&owner, &second),
        (&owner, &agent),
        (&creator, &agent),
        (&second, &agent),
    ] {
        introduce(a, b).await;
    }
    let (owners, creators) = (world.client(&owner).await, world.client(&creator).await);
    let (seconds, agents) = (world.client(&second).await, world.client(&agent).await);
    let space = world
        .team(
            (&owner, &owners),
            &[
                (&creator, &creators),
                (&second, &seconds),
                (&agent, &agents),
            ],
        )
        .await;
    let (_, gift) = give((&creator, &creators), space, 1, 1, &[&agent]).await;
    read((&owner, &owners), &creator, space).await;
    read((&agent, &agents), &creator, space).await;
    assert!(matches!(
        standing(&agent, gift).await,
        SecretStanding::Stands { .. }
    ));
    assert_eq!(standing(&outsider, gift).await, ended(SecretEnd::Outside));
    let shared = async || {
        owner
            .endpoint
            .shared_secrets(space, creator.principal, None, Default::default())
            .await
            .unwrap()
    };
    assert_eq!(shared().await, 1);

    world.remove((&owner, &owners), space, creator.device).await;
    read((&agent, &agents), &owner, space).await;
    assert_eq!(standing(&agent, gift).await, ended(SecretEnd::CreatorAway));
    assert_eq!(shared().await, 0, "nothing is left to end");
    for client in [owners, creators, seconds, agents] {
        close_broker_client(client).await;
    }
}

/// A holder is on again after a while: its feed is fresh, but a removal still waits in the log. The
/// feed alone does not say that the secret stands, so uses wait; then the removal ends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fresh_feed_does_not_vouch_for_a_log_that_is_behind_it() {
    let clock = rtk_env::ManualClock::new(rtk_env::Clock::now(&rtk_env::SystemClock));
    let world = Deployment::start_on(std::sync::Arc::new(clock.clone())).await;
    let owner = member(&world, 7331, PrincipalKind::Human).await;
    let creator = member(&world, 7332, PrincipalKind::Human).await;
    let agent = member(&world, 7333, PrincipalKind::Agent).await;
    for (a, b) in [(&owner, &creator), (&owner, &agent), (&creator, &agent)] {
        introduce(a, b).await;
    }
    let (owners, creators) = (world.client(&owner).await, world.client(&creator).await);
    let agents = world.client(&agent).await;
    let space = world
        .team(
            (&owner, &owners),
            &[(&creator, &creators), (&agent, &agents)],
        )
        .await;
    let (_, gift) = give((&creator, &creators), space, 1, 1, &[&agent]).await;
    read((&agent, &agents), &creator, space).await;
    let stands = async || matches!(standing(&agent, gift).await, SecretStanding::Stands { .. });
    assert!(stands().await);

    // ---- Nothing read for longer than the revocation bound ----
    let long = rtk_types::defaults::REVOCATION_FEED_FRESHNESS
        .saturating_add(rtk_types::DurationMs::from_mins(1));
    clock.advance(long);
    assert_eq!(standing(&agent, gift).await, SecretStanding::Unknown);
    read((&agent, &agents), &creator, space).await;
    assert!(stands().await, "its feed and its log are both read");

    // ---- The same, with a removal that the log has not brought yet ----
    close_broker_client(agents).await;
    world.remove((&owner, &owners), space, creator.device).await;
    clock.advance(long);
    // It asks for its feeds at once, and for its spaces only when it is flushed.
    let agents = world.client(&agent).await;
    agents.refresh_authority().await.unwrap();
    assert_eq!(
        standing(&agent, gift).await,
        SecretStanding::Unknown,
        "the feed is fresh, and the log is behind it"
    );
    read((&agent, &agents), &owner, space).await;
    assert_eq!(standing(&agent, gift).await, ended(SecretEnd::CreatorAway));
    for client in [owners, creators, agents] {
        close_broker_client(client).await;
    }
}

/// Whoever has no device in the space any more is told so, by an answer and not by a refusal:
/// everything it gave there ended for each holder with its removal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_creator_is_told_so_in_an_answer_of_its_own() {
    let world = Deployment::start().await;
    let owner = member(&world, 7321, PrincipalKind::Human).await;
    let creator = member(&world, 7322, PrincipalKind::Human).await;
    introduce(&owner, &creator).await;
    let (owners, creators) = (world.client(&owner).await, world.client(&creator).await);
    let space = world
        .team((&owner, &owners), &[(&creator, &creators)])
        .await;
    let (_, gift) = give((&creator, &creators), space, 1, 1, &[&owner]).await;
    world.remove((&owner, &owners), space, creator.device).await;
    assert_eq!(
        creators
            .revoke_secret(space, gift.handle, None)
            .await
            .unwrap(),
        SecretRevocationAck::NoneOfYours
    );
    for client in [owners, creators] {
        close_broker_client(client).await;
    }
}

/// A `secret` message that waits to be sent while its creator ends the secret is not sent, and
/// says why. What waits behind it goes out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_that_waits_is_not_sent_once_its_secret_ended() {
    let world = Deployment::start().await;
    let creator = member(&world, 7341, PrincipalKind::Human).await;
    let agent = member(&world, 7342, PrincipalKind::Agent).await;
    introduce(&creator, &agent).await;
    let (creators, agents) = (world.client(&creator).await, world.client(&agent).await);
    let space = world
        .team((&creator, &creators), &[(&agent, &agents)])
        .await;
    close_broker_client(creators).await;
    let queued = async |nonce| {
        let (payload, gift) = sealed(&creator, space, nonce, 1, &[&agent]).await;
        let thread = creator
            .endpoint
            .space_info(space)
            .await
            .unwrap()
            .main_thread;
        let compose = rtk_sdk::Compose::new(space, thread, rtk_proto::Payload::Secret(payload));
        (creator.endpoint.send(compose).await.unwrap(), gift)
    };
    let (ended_early, over) = queued(1).await;
    let (sent, stands) = queued(2).await;
    creator
        .endpoint
        .withdraw_secret(space, over.handle, None)
        .await
        .unwrap();
    let creators = world.client(&creator).await;
    assert_eq!(
        creators
            .wait_accepted(ended_early, WAIT)
            .await
            .map_err(|error| error.outcome()),
        Err(Outcome::SecretUseDenied { reason: None })
    );
    creators.wait_accepted(sent, WAIT).await.unwrap();
    read((&agent, &agents), &creator, space).await;
    let given =
        async |gift: rtk_sdk::SecretGift| agent.endpoint.secret_given(gift.handle).await.unwrap();
    assert_eq!(given(over).await, None);
    assert_eq!(given(stands).await.unwrap().gift, stands);
    for client in [creators, agents] {
        close_broker_client(client).await;
    }
}

/// §7.11 "Revoke and burn": what a device wrote while it had no server waits in order. The end of a
/// secret goes before all of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_end_goes_before_what_was_written_without_the_server() {
    let world = Deployment::start().await;
    let creator = member(&world, 7371, PrincipalKind::Human).await;
    let agent = member(&world, 7372, PrincipalKind::Agent).await;
    introduce(&creator, &agent).await;
    let (creators, agents) = (world.client(&creator).await, world.client(&agent).await);
    let space = world
        .team((&creator, &creators), &[(&agent, &agents)])
        .await;
    let (_, gift) = give((&creator, &creators), space, 1, 1, &[&agent]).await;
    close_broker_client(creators).await;
    let thread = creator
        .endpoint
        .space_info(space)
        .await
        .unwrap()
        .main_thread;
    let mut texts = Vec::new();
    for text in ["one", "two"] {
        let sent = creator.endpoint.send_text(space, thread, text.into()).await;
        texts.push(sent.unwrap());
    }
    creator
        .endpoint
        .withdraw_secret(space, gift.handle, None)
        .await
        .unwrap();
    let words = creator.endpoint.vouch_for_secrets().await.unwrap();
    let creators = world.client(&creator).await;
    let mut places = Vec::new();
    for sent in words.into_iter().chain(texts) {
        places.push(creators.wait_accepted(sent, WAIT).await.unwrap());
    }
    assert_eq!(places.len(), 3);
    assert!(places.is_sorted(), "{places:?}");
    for client in [creators, agents] {
        close_broker_client(client).await;
    }
}

/// §12.9: a recipient's yes counts for the configured lifetime. A `secret` message that waited longer for the server
/// is withheld, and goes out under the same key once the recipient said yes again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_that_outwaited_its_recipients_yes_asks_again() {
    let clock = rtk_env::ManualClock::new(rtk_env::Clock::now(&rtk_env::SystemClock));
    let pki = Pki::new(std::sync::Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    let creator = Member::enroll(&pki, 7361, PrincipalKind::Human).await;
    let agent = Member::enroll(&pki, 7362, PrincipalKind::Agent).await;
    introduce(&creator, &agent).await;
    let start = |member: &Member| BrokerClient::start(member.endpoint.clone(), broker.connector());
    let (creators, agents) = (start(&creator), start(&agent));
    for client in [&creators, &agents] {
        client.connected(WAIT).await.unwrap();
    }
    let space = creator
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            rtk_sdk::SpaceKind::Group,
        )
        .await
        .unwrap();
    sdk::join(&pki, &creator, &creators, &agent, space).await;
    confirm_growth(&creator, space).await;
    let thread = creator
        .endpoint
        .space_info(space)
        .await
        .unwrap()
        .main_thread;
    let (payload, gift) = sealed(&creator, space, 1, 1, &[&agent]).await;
    let nonce = payload.authority.as_ref().unwrap().statement.nonce;
    let ask = async |client: &BrokerClient| {
        let offered = rtk_sdk::OfferedSecret {
            carried_from: None,
            transfer: None,
            authority: None,
            custodians: Default::default(),
            creator: creator.principal,
            nonce,
            handle: gift.handle,
            generation: gift.generation,
            uses: vec![(
                "deploy".into(),
                rtk_types::UseClass::Mediated(rtk_types::MraClass::Mra1),
            )],
        };
        let to = vec![(agent.principal, agent.device)];
        let said = client
            .secret_consents(space, to, offered, WAIT)
            .await
            .unwrap();
        assert!(said[0].acceptance.is_some());
    };
    ask(&creators).await;
    close_broker_client(creators.into()).await;
    let message =
        || rtk_sdk::Compose::new(space, thread, rtk_proto::Payload::Secret(payload.clone()));
    let key = rtk_types::RequestId::from_bytes([61; 16]);
    let waited = creator
        .endpoint
        .send_idempotent(message(), key, [61; 32])
        .await
        .unwrap();
    // The deployment tightened its bound after the message was queued (§3.9).
    let mut bounds = creator.endpoint.security_bounds().await.unwrap();
    bounds
        .set(
            rtk_types::Param::ConsentFreshness,
            rtk_types::defaults::Value::Duration(rtk_types::DurationMs::from_mins(10)),
        )
        .unwrap();
    creator
        .endpoint
        .configure_security_bounds(bounds)
        .await
        .unwrap();
    clock.advance(rtk_types::DurationMs::from_mins(11));
    let creators = start(&creator);
    assert_eq!(
        creators
            .wait_accepted(waited, WAIT)
            .await
            .map_err(|error| error.outcome()),
        Err(Outcome::PolicyInputStale)
    );
    ask(&creators).await;
    let again = creator
        .endpoint
        .requeue_idempotent(message(), key, [61; 32])
        .await
        .unwrap();
    assert_ne!(again, waited);
    creators.wait_accepted(again, WAIT).await.unwrap();
    for client in [creators, agents] {
        close_broker_client(client.into()).await;
    }
}

/// A `secret` message that may be sequenced already, because only the broker's answer was lost,
/// stays in its sender's chain when the secret ends: taking it out would make the next message a
/// contradiction for every other member (§8.6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ending_a_secret_whose_message_may_be_out_does_not_break_the_space() {
    let clock = rtk_env::ManualClock::new(rtk_env::Clock::now(&rtk_env::SystemClock));
    let pki = Pki::new(std::sync::Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    let creator = Member::enroll(&pki, 7351, PrincipalKind::Human).await;
    let agent = Member::enroll(&pki, 7352, PrincipalKind::Agent).await;
    introduce(&creator, &agent).await;
    let start = |member: &Member| BrokerClient::start(member.endpoint.clone(), broker.connector());
    let (creators, agents) = (start(&creator), start(&agent));
    for client in [&creators, &agents] {
        client.connected(WAIT).await.unwrap();
    }
    let space = creator
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            rtk_sdk::SpaceKind::Group,
        )
        .await
        .unwrap();
    sdk::join(&pki, &creator, &creators, &agent, space).await;
    confirm_growth(&creator, space).await;
    let thread = creator
        .endpoint
        .space_info(space)
        .await
        .unwrap()
        .main_thread;
    let (payload, gift) = sealed(&creator, space, 1, 1, &[&agent]).await;
    let compose = rtk_sdk::Compose::new(space, thread, rtk_proto::Payload::Secret(payload));

    broker.drop_next_acceptance();
    let secret = creator.endpoint.send(compose).await.unwrap();
    eventually(&agent.endpoint, || async {
        agent
            .endpoint
            .secret_given(gift.handle)
            .await
            .unwrap()
            .is_some()
    })
    .await;
    creator
        .endpoint
        .withdraw_secret(space, gift.handle, None)
        .await
        .unwrap();
    // The answer went with the session, and the next one sends again what it did not answer.
    broker.cut();
    clock.advance(rtk_types::DurationMs::from_mins(2));
    creators.wait_accepted(secret, WAIT).await.unwrap();
    let text = creator
        .endpoint
        .send_text(space, thread, "after the end".into())
        .await
        .unwrap();
    creators.wait_accepted(text, WAIT).await.unwrap();
    let text = creator.endpoint.sent_ref(text).await.unwrap();
    eventually(&agent.endpoint, || async {
        agent.endpoint.visible_message(text).await.is_ok()
    })
    .await;
    assert_eq!(
        agent.endpoint.space_info(space).await.unwrap().state,
        rtk_sdk::SpaceState::Active
    );
    for client in [creators, agents] {
        client.close().await;
    }
}

/// A bridge records its platform credential in a team space of its own (§17.5).
/// Once another principal joined, that one gives the bridge no secret there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bridges_local_credential_is_not_a_shared_gift() {
    use rtk_policy::SpaceTemplate;
    use rtk_sdk::SpaceKind;
    let world = Deployment::start().await;
    let bridge = world
        .member(
            8021,
            PrincipalKind::Service,
            rtk_types::KeyCustody::OperatedBy("Partner Bridges".parse().unwrap()),
        )
        .await;
    let client = world.client(&bridge).await;
    let endpoint = &bridge.endpoint;
    let team = endpoint
        .create_space(world.pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    world.publish(&bridge, &client, team).await;
    let mut rights = endpoint
        .authority_view(team, bridge.principal)
        .await
        .unwrap()
        .rights;
    for right in ["secret:create", "secret:use"] {
        rights.insert(rtk_policy::Right::new(right).unwrap());
    }
    let change = endpoint
        .publish_authority(
            team,
            bridge.principal,
            rtk_sdk::AuthorityRules {
                rights: Some(rights),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    client.wait_accepted(change, WAIT).await.unwrap();
    endpoint
        .publish_managed_policy(&client, team)
        .await
        .unwrap();
    let (payload, _) = sealed(&bridge, team, 71, 1, &[&bridge]).await;
    post((&bridge, &client), team, payload).await;

    let other = member(&world, 8022, PrincipalKind::Human).await;
    introduce(&bridge, &other).await;
    let other_client = world.client(&other).await;
    world.admit_member(&bridge, &client, &other, team).await;
    assert!(
        endpoint
            .space_info(team)
            .await
            .unwrap()
            .members
            .contains(&other.principal)
    );
    assert!(
        other
            .endpoint
            .space_info(team)
            .await
            .unwrap()
            .members
            .contains(&bridge.principal)
    );
    let (payload, _) = sealed(&other, team, 72, 1, &[&bridge]).await;
    let thread = endpoint.space_info(team).await.unwrap().main_thread;
    let compose = rtk_sdk::Compose::new(team, thread, rtk_proto::Payload::Secret(payload));
    assert_eq!(
        other.endpoint.send(compose).await.unwrap_err().outcome(),
        Outcome::UnsupportedForRecipient
    );
    close_broker_client(other_client).await;
    close_broker_client(client).await;
}

/// A repair is an answer about one envelope, never a second secret message.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_envelope_changes_only_its_seal_and_missing_custody_is_final() {
    let world = Deployment::start().await;
    let maker = member(&world, 7361, PrincipalKind::Human).await;
    let user = member(&world, 7362, PrincipalKind::Human).await;
    introduce(&maker, &user).await;
    let (makers, users) = (world.client(&maker).await, world.client(&user).await);
    let from: (&Member, &BrokerClient) = (&maker, &makers);
    let space = world.team(from, &[(&user, &users)]).await;
    for n in [1, 2] {
        let (mut payload, gift) = sealed(&maker, space, n, 1, &[&user]).await;
        let message = post(from, space, payload.clone()).await;
        read((&user, &users), &maker, space).await;
        let next = rtk_crypto::X25519Secret::generate(&mut rtk_crypto::SeededRng::from_u64(999))
            .public_key();
        for _ in 0..2 {
            user.endpoint
                .request_secret_delivery(message, next)
                .await
                .unwrap();
        }
        eventually(&maker.endpoint, || async {
            !maker
                .endpoint
                .secret_delivery_requests()
                .await
                .unwrap()
                .is_empty()
        })
        .await;
        let requests = maker.endpoint.secret_delivery_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].recipient, user.principal);
        let mut replacement = payload.envelopes[0].clone();
        replacement.custodian_key = next;
        replacement.envelope = rtk_crypto::hpke_seal(&next, b"custody", b"", b"sealed").unwrap();
        let sent = maker
            .endpoint
            .answer_secret_delivery(requests[0].clone(), (n == 1).then_some(replacement.clone()))
            .await
            .unwrap();
        makers.wait_accepted(sent, WAIT).await.unwrap();
        read((&user, &users), &maker, space).await;
        assert_eq!(
            user.endpoint
                .secret_given(gift.handle)
                .await
                .unwrap()
                .unwrap()
                .message,
            message
        );
        if n == 1 {
            payload.envelopes[0] = replacement;
            assert_eq!(
                user.endpoint
                    .secret_for_custodian(message, next)
                    .await
                    .unwrap()
                    .payload(),
                &payload
            );
            #[cfg(feature = "test-support")]
            {
                let given = user
                    .endpoint
                    .secret_given(gift.handle)
                    .await
                    .unwrap()
                    .unwrap();
                let fault = "secret.receipt.before_queue";
                rtk_env::failpoints::set(fault, rtk_env::failpoints::Action::Error);
                let result = user.endpoint.secret_accepted(given).await;
                rtk_env::failpoints::remove(fault);
                assert_eq!(result.unwrap_err().outcome(), Outcome::Failed);
                assert!(user.endpoint.received_secrets().await.unwrap().is_empty());
                eventually(&maker.endpoint, || async {
                    maker
                        .endpoint
                        .secret_delivery_requests()
                        .await
                        .unwrap()
                        .iter()
                        .any(|r| r.gift == gift && r.receipt.is_some())
                })
                .await;
                maker
                    .endpoint
                    .forget_secret_delivery(requests[0].id)
                    .await
                    .unwrap();
            }
        } else {
            assert_eq!(
                user.endpoint
                    .secret_delivery_notice(gift.handle)
                    .await
                    .unwrap(),
                Some(Outcome::NotFound)
            );
        }
    }
}

#[path = "../../rtk-secrets/tests/common/mod.rs"]
mod policies;

/// What the second record of a place in a budget is.
#[derive(Clone, Copy, PartialEq)]
enum Again {
    /// Another custodian, shown another history, won the same slot of the register.
    OtherWinner,
    /// The same custodian, put back unnoticed, used its one reservation again.
    OneWinnerTwice,
    /// The same custodian used an ordinal of its slice again.
    Ordinal,
    /// The same in a slice that a relay moved to it and that the creator's policy does not name.
    RelayedOrdinal,
}

/// §7.7, §7.11. Two independent register views or a rolled-back custodian. Both
/// statements travel as ordinary sealed controls, with distinct journaled signers
/// for the competing winners. No duplicate broker position or checkpoint.
async fn conflicting_uses(again: Again) {
    use rtk_crypto::{KeyClass, SeededRng, SigningKey, X25519Secret};
    use rtk_custodian::{LedgerEvent, LedgerScope, PolicyBundle, UseLedgerEntry};
    use rtk_proto::{Audience, ControlPayload, Payload, Signed};
    use rtk_secrets::budget::{BudgetMode, CountBudget, SpendRegister};
    use rtk_secrets::{CustodianId, policy::Recipient};
    use rtk_types::{CustodianClass, Seq};

    let partitioned = matches!(again, Again::Ordinal | Again::RelayedOrdinal);
    let world = Deployment::start().await;
    let creator = member(&world, 7471, PrincipalKind::Human).await;
    let first = member(&world, 7472, PrincipalKind::Human).await;
    let other = member(&world, 7473, PrincipalKind::Human).await;
    introduce(&creator, &first).await;
    introduce(&creator, &other).await;
    introduce(&first, &other).await;
    let creators = world.client(&creator).await;
    let a = world.client(&first).await;
    let b = world.client(&other).await;
    let from = (&creator, &*creators);
    let space = world.team(from, &[(&first, &a), (&other, &b)]).await;
    let mut rng = SeededRng::from_u64(7474);
    let mut signers = Vec::new();
    let holders = if partitioned {
        vec![&first]
    } else {
        vec![&first, &other]
    };
    let (mut payload, gift) = sealed(&creator, space, 5, 1, &holders).await;
    let mut policy = policies::policy();
    policy.handle = gift.handle;
    policy.creator = creator.principal;
    policy.expires = gift.expires;
    policy.recipients.clear();
    for ((holder, client), envelope) in [(&first, &a), (&other, &b)]
        .into_iter()
        .zip(&mut payload.envelopes)
    {
        let signer = SigningKey::generate(&mut rng, KeyClass::Device);
        let key = X25519Secret::generate(&mut rng).public_key();
        envelope.custodian_key = key;
        holder
            .endpoint
            .certify_custodian(
                key,
                signer.verifying_key(),
                vec![],
                CustodianClass::Sc2,
                [5; 32],
            )
            .await
            .unwrap();
        holder.endpoint.state_custodian(client).await.unwrap();
        policy.recipients.push(Recipient {
            device: Some(holder.device),
            principal: holder.principal,
            agent: false,
            custodian: CustodianId(key.to_bytes()),
        });
        signers.push(signer);
    }
    creator
        .endpoint
        .sync_member_identities(&creators)
        .await
        .unwrap();
    let one = policy.recipients[0].custodian;
    policy.budget.count = Some(1);
    if partitioned {
        policy.budget.slices[0].custodian = one;
        policy.budget.slices[0].size = 1;
    } else {
        policy.budget.mode = BudgetMode::Sequenced;
        policy.budget.slices.clear();
    }
    payload.policy = PolicyBundle {
        policy: policy.clone(),
        root: None,
        relays: vec![],
        token: vec![],
        grant: None,
        activation: None,
        grants: vec![],
        pair: None,
    }
    .encode()
    .unwrap();
    let given = post(from, space, payload.clone()).await;
    read((&first, &a), &creator, space).await;
    read((&other, &b), &creator, space).await;
    let readers = std::iter::once(creator.principal)
        .chain(holders.iter().map(|h| h.principal))
        .collect::<std::collections::BTreeSet<_>>();
    let claim = |index: usize, seq: u64| {
        let recipient = &policy.recipients[index];
        let stamp = if again == Again::RelayedOrdinal {
            rtk_secrets::budget::SpendStamp::Partitioned {
                slice: rtk_secrets::SliceId([0; 16]),
                ordinal: 1,
            }
        } else if partitioned {
            CountBudget::new(&policy.budget, [one].into())
                .unwrap()
                .spend_partitioned(one, policy.budget.slices[0].id)
                .unwrap()
        } else {
            SpendRegister::new(&policy)
                .unwrap()
                .reserve(
                    recipient.custodian,
                    [u8::try_from(seq).unwrap(); 32],
                    None,
                    Seq(given.seq.0 + 1),
                    1,
                    true,
                )
                .unwrap()
                .stamp()
        };
        let at = world
            .pki
            .now()
            .saturating_add(rtk_types::DurationMs::from_millis(seq));
        let signer = &signers[index];
        let digest = rtk_crypto::sha256(&signer.verifying_key().to_bytes());
        let device = rtk_types::DeviceId::from_bytes(digest[..16].try_into().unwrap());
        let receipt = rtk_proto::Receipt::new(
            rtk_proto::ReceiptKind::SecretUsed,
            rtk_proto::ReceiptSubject::SecretUse {
                handle: gift.handle,
                use_name: policy.uses[0].name.clone(),
                destination: "bound".into(),
            },
            rtk_proto::Issuer::Device(device),
            at,
        )
        .unwrap();
        let signed = Signed::sign(
            UseLedgerEntry {
                receipt: Some(Box::new(Signed::sign(receipt, signer).unwrap())),
                readers: readers.clone(),
                scope: Some(LedgerScope {
                    space,
                    principal: recipient.principal,
                    generation: gift.generation,
                    grantee: None,
                    grant_digest: None,
                }),
                seq,
                handle: gift.handle,
                use_class: Some(policy.uses[0].class),
                event: LedgerEvent::Use,
                use_name: policy.uses[0].name.clone(),
                destination: "bound".into(),
                stamp: Some(stamp),
                at,
                outcome: None,
                reveal_equivalent: false,
                echo_detected: false,
                attempt: None,
                on_behalf_of: None,
            },
            signer,
        )
        .unwrap();
        assert!(
            UseLedgerEntry::verify_receipt(&signed, &signer.verifying_key())
                .unwrap()
                .is_some()
        );
        signed
    };
    let thread = creator
        .endpoint
        .space_info(space)
        .await
        .unwrap()
        .main_thread;
    let publish = async |who: &Member, client: &BrokerClient, entry: &Signed<UseLedgerEntry>| {
        let mut compose = rtk_sdk::Compose::new(
            space,
            thread,
            Payload::Control(ControlPayload::Domain {
                name: "rtk.secret.use-ledger/1".into(),
                body: rtk_codec::to_vec(entry).unwrap(),
            }),
        );
        compose.audience = Audience::Principals(readers.clone());
        let out = who.endpoint.send(compose).await.unwrap();
        client.wait_accepted(out, WAIT).await.unwrap();
        read(from, who, space).await;
    };
    let left = claim(0, 1);
    publish(&first, &a, &left).await;
    publish(&first, &a, &left).await;
    // A retry that made no new debit, and an unused reservation that was
    // refused. Neither has a winning stamp in the custodian's ledger.
    for (seq, outcome) in [(4, None), (3, Some(Outcome::CasConflict))] {
        let mut retry = left.statement.clone();
        retry.seq = seq;
        retry.stamp = None;
        if outcome.is_some() {
            retry.receipt = None;
        }
        retry.outcome = outcome;
        publish(&first, &a, &Signed::sign(retry, &signers[0]).unwrap()).await;
    }
    // A custodian put back from a copy reports once more how a use ended that was open in it.
    let mut settled = left.statement.clone();
    settled.seq = 9;
    settled.receipt = None;
    settled.outcome = Some(Outcome::OutcomeUnknown { reason: None });
    publish(&first, &a, &Signed::sign(settled, &signers[0]).unwrap()).await;
    if !partitioned {
        // The creator raises the count on rotation. The second use arrives first,
        // and the original generation's last record arrives after both.
        let (mut next, new_gift) = sealed(&creator, space, 5, 2, &holders).await;
        next.envelopes = payload.envelopes;
        let mut bundle = PolicyBundle::decode(&payload.policy).unwrap();
        bundle.policy.generation = new_gift.generation;
        bundle.policy.expires = new_gift.expires;
        bundle.policy.budget.count = Some(2);
        next.policy = bundle.encode().unwrap();
        creators
            .revoke_secret(space, gift.handle, Some(gift.generation))
            .await
            .unwrap();
        let raised = post(from, space, next).await;
        read((&first, &a), &creator, space).await;
        let mut register = SpendRegister::new(&bundle.policy).unwrap();
        let mut uses = Vec::new();
        for n in [1u8, 2] {
            let mut entry = left.statement.clone();
            entry.scope.as_mut().unwrap().generation = new_gift.generation;
            entry.seq = 4 + u64::from(n);
            entry.stamp = Some(
                register
                    .reserve(
                        one,
                        [n; 32],
                        register.sequence(),
                        Seq(raised.seq.0 + u64::from(n)),
                        1,
                        true,
                    )
                    .unwrap()
                    .stamp(),
            );
            uses.push(Signed::sign(entry, &signers[0]).unwrap());
        }
        for entry in uses.iter().rev() {
            publish(&first, &a, entry).await;
        }
        publish(&first, &a, &left).await;
    }
    let mut forged = left.clone();
    forged.statement.seq += 1;
    publish(&first, &a, &forged).await;
    assert_eq!(
        creator.endpoint.space_info(space).await.unwrap().state,
        rtk_sdk::SpaceState::Active
    );
    if again == Again::OtherWinner {
        publish(&other, &b, &claim(1, 2)).await;
    } else {
        publish(&first, &a, &claim(0, 2)).await;
    }
    let (fork, seen) = creator
        .endpoint
        .trouble(space)
        .await
        .unwrap()
        .contradiction
        .expect("two signed spends must stop the space");
    assert!(seen.is_none());
    assert_eq!(
        fork.kind,
        if again == Again::OtherWinner {
            "overlapping-winning-reservations"
        } else {
            "duplicate-use-ordinal"
        }
    );
    assert_eq!(
        creator
            .endpoint
            .send_text(space, thread, "after".into())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );

    // The recipient found it too. It tells the owner and the operator, each once.
    eventually(&first.endpoint, || async {
        first.endpoint.space_info(space).await.unwrap().state == rtk_sdk::SpaceState::Contradicted
    })
    .await;
    for _ in 0..2 {
        let direct = world.pki.template(rtk_policy::SpaceTemplate::Direct);
        first
            .endpoint
            .tell_owners_of_contradictions(direct)
            .await
            .unwrap();
        let told = first.endpoint.sent_introductions().await.unwrap();
        assert_eq!(told.len(), 1);
        assert_eq!(told[0].recipient, creator.principal);
    }
    let owed = first.endpoint.owed_contradiction_notices().await.unwrap();
    let [notice] = owed.as_slice() else {
        panic!("one finding: {owed:?}");
    };
    let mut forged = notice.clone();
    forged.statement.principal = other.principal;
    let refused = creator.endpoint.take_contradiction_notice(forged).await;
    assert_eq!(refused.unwrap_err().outcome(), Outcome::NotAdmitted);
    for _ in 0..2 {
        creator
            .endpoint
            .take_contradiction_notice(notice.clone())
            .await
            .unwrap();
    }
    assert_eq!(
        creator.endpoint.contradiction_notices().await.unwrap(),
        std::slice::from_ref(&notice.statement)
    );
    first
        .endpoint
        .contradiction_notice_taken(&notice.statement)
        .await
        .unwrap();
    assert!(
        first
            .endpoint
            .owed_contradiction_notices()
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(first.endpoint.stopped_spaces().await.unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn conflicting_last_use_winners_stop_the_space() {
    conflicting_uses(Again::OtherWinner).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn conflicting_uses_of_one_reservation_stop_the_space() {
    conflicting_uses(Again::OneWinnerTwice).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn conflicting_uses_of_a_relayed_slice_stop_the_space() {
    conflicting_uses(Again::RelayedOrdinal).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn conflicting_slice_uses_stop_the_space() {
    conflicting_uses(Again::Ordinal).await;
}

/// §7.11 R-IND′: the creator's custodian signs that the issuer revoked a replaced value. A holder
/// keeps that word for the generations it had, and only from the principal that made the secret.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_issuers_confirmation_counts_only_from_whoever_made_the_secret() {
    use rtk_crypto::{KeyClass, SeededRng, SigningKey, X25519Secret};
    use rtk_custodian::{LedgerEvent, LedgerScope, UseLedgerEntry};
    use rtk_proto::{Audience, ControlPayload, Payload, Signed};

    let world = Deployment::start().await;
    let creator = member(&world, 7481, PrincipalKind::Human).await;
    let holder = member(&world, 7482, PrincipalKind::Human).await;
    introduce(&creator, &holder).await;
    let creators = world.client(&creator).await;
    let holders = world.client(&holder).await;
    let from = (&creator, &*creators);
    let space = world.team(from, &[(&holder, &holders)]).await;
    let (_, gift) = sealed(&creator, space, 6, 2, &[&holder]).await;
    let mut rng = SeededRng::from_u64(7483);
    let mut certify = async |who: &Member, client: &BrokerClient| {
        let signer = SigningKey::generate(&mut rng, KeyClass::Device);
        who.endpoint
            .certify_custodian(
                X25519Secret::generate(&mut rng).public_key(),
                signer.verifying_key(),
                vec![],
                rtk_types::CustodianClass::Sc2,
                [5; 32],
            )
            .await
            .unwrap();
        who.endpoint.state_custodian(client).await.unwrap();
        signer
    };
    let creators_custodian = certify(&creator, &creators).await;
    let holders_custodian = certify(&holder, &holders).await;
    for (who, client) in [(&creator, &creators), (&holder, &holders)] {
        who.endpoint.sync_member_identities(client).await.unwrap();
    }
    let thread = creator
        .endpoint
        .space_info(space)
        .await
        .unwrap()
        .main_thread;
    let readers: std::collections::BTreeSet<_> = [creator.principal, holder.principal].into();
    let publish = async |who: &Member, client: &BrokerClient, generation, signer: &SigningKey| {
        let entry = UseLedgerEntry {
            receipt: None,
            readers: readers.clone(),
            scope: Some(LedgerScope {
                space,
                principal: who.principal,
                generation: rtk_types::Generation(generation),
                grantee: None,
                grant_digest: None,
            }),
            seq: generation,
            handle: gift.handle,
            use_class: None,
            event: LedgerEvent::IssuerConfirmed,
            use_name: String::new(),
            destination: String::new(),
            stamp: None,
            at: world.pki.now(),
            outcome: None,
            reveal_equivalent: false,
            echo_detected: false,
            attempt: None,
            on_behalf_of: None,
        };
        let signed = Signed::sign(entry, signer).unwrap();
        let mut compose = rtk_sdk::Compose::new(
            space,
            thread,
            Payload::Control(ControlPayload::Domain {
                name: "rtk.secret.use-ledger/1".into(),
                body: rtk_codec::to_vec(&signed).unwrap(),
            }),
        );
        compose.audience = Audience::Principals(readers.clone());
        let out = who.endpoint.send(compose).await.unwrap();
        client.wait_accepted(out, WAIT).await.unwrap();
        for (reader, client) in [(&creator, &creators), (&holder, &holders)] {
            read((reader, &**client), who, space).await;
        }
    };
    let confirmed = async || {
        let said = holder.endpoint.issuer_confirmed(gift).await.unwrap();
        for (entry, key) in &said {
            assert_eq!(*key, creators_custodian.verifying_key());
            entry.verify(key).unwrap();
        }
        let of = |(entry, _): &(Signed<UseLedgerEntry>, _)| entry.statement.scope.unwrap();
        said.iter()
            .map(|entry| of(entry).generation.0)
            .collect::<Vec<_>>()
    };
    // The holder's own word about somebody else's secret, and a key that KT lists for nobody.
    publish(&holder, &holders, 1, &holders_custodian).await;
    let unlisted = SigningKey::generate(&mut SeededRng::from_u64(7484), KeyClass::Device);
    publish(&creator, &creators, 1, &unlisted).await;
    assert!(confirmed().await.is_empty());
    publish(&creator, &creators, 1, &creators_custodian).await;
    // One of a generation that this holder does not have yet waits for it.
    publish(&creator, &creators, 3, &creators_custodian).await;
    assert_eq!(confirmed().await, [1]);
}
