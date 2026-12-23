//! What every member records of a secret and how it ends (PRD §7.11 "Revoke and burn", "rotate",
//! §3.9, §4.7): each end reaches a holder that was away while it happened, and nobody but the
//! creator brings one about.
mod common;
#[path = "common/gifts.rs"]
mod gifts;
use common::{Member, Pki, WAIT, confirm_growth, eventually, introduce, system_pki};
use gifts::{burn, give, post, read, sealed, space_with, standing};
use rtk_proto::PrincipalKind;
use rtk_sdk::{BrokerClient, SecretEnd, SecretRevocationAck, SecretStanding};
use rtk_types::{HasOutcome, Outcome};

fn ended(end: SecretEnd) -> SecretStanding {
    SecretStanding::Ended(end)
}

/// SEC-7.11-REVOKE-BURN: a holder was off while its creator burned an unrelated secret, rotated one
/// without it and burned that message too, and rotated another with it and had the old message
/// burned. The unrelated burn leaves its gift alone; it learns of the value it was left out of
/// though nobody can read that message any more; and it takes in the newer value.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_holder_that_was_away_learns_every_end_and_only_those() {
    let pki: Pki = system_pki();
    let broker = pki.sqlite_broker();
    let creator = Member::enroll(&pki, 7301, PrincipalKind::Human).await;
    let agent = Member::enroll(&pki, 7302, PrincipalKind::Agent).await;
    let other = Member::enroll(&pki, 7303, PrincipalKind::Agent).await;
    for (a, b) in [(&creator, &agent), (&creator, &other), (&agent, &other)] {
        introduce(a, b).await;
    }
    let start = |member: &Member| BrokerClient::start(member.endpoint.clone(), broker.connector());
    let (creators, agents, others) = (start(&creator), start(&agent), start(&other));
    for client in [&creators, &agents, &others] {
        client.connected(WAIT).await.unwrap();
    }
    let from = (&creator, &creators);
    let space = space_with(&pki, from, &[&agent, &other]).await;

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

    agents.close().await;
    let (unrelated, _) = give(from, space, 4, 1, &[&other]).await;
    burn(from, unrelated).await;
    let (without, _) = give(from, space, 2, 2, &[&other]).await;
    burn(from, without).await;
    let (_, newer) = give(from, space, 3, 2, &[&agent]).await;
    burn(from, old).await;
    let agents = start(&agent);
    agents.connected(WAIT).await.unwrap();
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
    let rival = (&other, &others);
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
    common::refuse_secrets(&pki, &agent).await;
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
    let (_, again) = give(from, space, 1, 3, &[&agent]).await;
    read((&agent, &agents), &creator, space).await;
    assert!(
        matches!(
            standing(&agent, again).await,
            SecretStanding::Ended(SecretEnd::Revoked { .. })
        ),
        "no generation comes after a revocation"
    );
    for client in [creators, agents, others] {
        client.close().await;
    }
}

/// §4.7: the removal of the device that made a secret ends it, though its owner's other device
/// stays; for somebody who is not in the space it never stood.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_secret_ends_with_the_stay_of_the_device_that_made_it() {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let owner = Member::enroll(&pki, 7311, PrincipalKind::Human).await;
    let mut creator = Member::enroll(&pki, 7312, PrincipalKind::Human).await;
    let second = creator.link_device(&pki, 7313).await;
    let agent = Member::enroll(&pki, 7314, PrincipalKind::Agent).await;
    let outsider = Member::enroll(&pki, 7315, PrincipalKind::Agent).await;
    for (a, b) in [
        (&owner, &creator),
        (&owner, &second),
        (&owner, &agent),
        (&creator, &agent),
        (&second, &agent),
    ] {
        introduce(a, b).await;
    }
    let start = |member: &Member| BrokerClient::start(member.endpoint.clone(), broker.connector());
    let (owners, creators, agents) = (start(&owner), start(&creator), start(&agent));
    for client in [&owners, &creators, &agents] {
        client.connected(WAIT).await.unwrap();
    }
    let space = space_with(&pki, (&owner, &owners), &[&creator, &second, &agent]).await;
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
            .shared_secrets(space, creator.principal, Default::default())
            .await
            .unwrap()
    };
    assert_eq!(shared().await, 1);

    let removal = owner
        .endpoint
        .remove_device(space, creator.device)
        .await
        .unwrap();
    owners.wait_accepted(removal, WAIT).await.unwrap();
    read((&agent, &agents), &owner, space).await;
    assert_eq!(standing(&agent, gift).await, ended(SecretEnd::CreatorAway));
    assert_eq!(shared().await, 0, "nothing is left to end");
    for client in [owners, creators, agents] {
        client.close().await;
    }
}

/// Whoever has no device in the space any more is told so, by an answer and not by a refusal:
/// everything it gave there ended for each holder with its removal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_creator_is_told_so_in_an_answer_of_its_own() {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let owner = Member::enroll(&pki, 7321, PrincipalKind::Human).await;
    let creator = Member::enroll(&pki, 7322, PrincipalKind::Human).await;
    introduce(&owner, &creator).await;
    let start = |member: &Member| BrokerClient::start(member.endpoint.clone(), broker.connector());
    let (owners, creators) = (start(&owner), start(&creator));
    for client in [&owners, &creators] {
        client.connected(WAIT).await.unwrap();
    }
    let space = space_with(&pki, (&owner, &owners), &[&creator]).await;
    let (_, gift) = give((&creator, &creators), space, 1, 1, &[&owner]).await;
    let removal = owner
        .endpoint
        .remove_device(space, creator.device)
        .await
        .unwrap();
    owners.wait_accepted(removal, WAIT).await.unwrap();
    assert_eq!(
        creators
            .revoke_secret(space, gift.handle, None)
            .await
            .unwrap(),
        SecretRevocationAck::NoneOfYours
    );
    for client in [owners, creators] {
        client.close().await;
    }
}

/// A `secret` message that waits to be sent while its creator ends the secret is not sent, and
/// says why. What waits behind it goes out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_that_waits_is_not_sent_once_its_secret_ended() {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let creator = Member::enroll(&pki, 7341, PrincipalKind::Human).await;
    let agent = Member::enroll(&pki, 7342, PrincipalKind::Agent).await;
    introduce(&creator, &agent).await;
    let start = |member: &Member| BrokerClient::start(member.endpoint.clone(), broker.connector());
    let (creators, agents) = (start(&creator), start(&agent));
    for client in [&creators, &agents] {
        client.connected(WAIT).await.unwrap();
    }
    let space = space_with(&pki, (&creator, &creators), &[&agent]).await;
    creators.close().await;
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
        .withdraw_secret(space, over.handle)
        .await
        .unwrap();
    let creators = start(&creator);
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
        client.close().await;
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
    let space = space_with(&pki, (&creator, &creators), &[&agent]).await;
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
        .withdraw_secret(space, gift.handle)
        .await
        .unwrap();
    // Longer than any delay before a send is tried again.
    clock.advance(rtk_types::DurationMs::from_mins(2));
    creators.flush();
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
