//! An author's consent projections keep their generations in order when a second is published
//! before the first is sequenced, and neither leaves the author's later sends waiting (PRD §12.9,
//! §8.8): a repeated generation is refused by every member as a regression, so the endpoint's own
//! entry for it would otherwise never settle and would hold up every send behind it.
mod common;

use common::{Member, WAIT, eventually, join};
use rtk_proto::{DerivativeValue, PrincipalKind};
use rtk_sdk::{BrokerClient, SpaceKind, SpaceState};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_projections_published_before_either_is_sequenced_both_land_and_later_sends_go_out() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 41, PrincipalKind::Human).await;
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
        )
        .await
        .unwrap();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    // Both are queued while the endpoint is offline, so neither is sequenced before the other is
    // published. Narrowing needs no ceremony.
    let first = member
        .endpoint
        .publish_derivative_consent(space, DerivativeValue::WithinSpace)
        .await
        .unwrap();
    let second = member
        .endpoint
        .publish_derivative_consent(space, DerivativeValue::Deny)
        .await
        .unwrap();
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    client.wait_accepted(first, WAIT).await.unwrap();
    client.wait_accepted(second, WAIT).await.unwrap();
    let later = member
        .endpoint
        .send_text(space, thread, "after the projections".into())
        .await
        .unwrap();
    client.wait_accepted(later, WAIT).await.unwrap();
    client.close().await;
}

/// Two devices of one principal publish the same next generation before either is sequenced, in
/// a space with another member; the handset's is sequenced first. The laptop's is refused at every
/// member alike, the author's own devices included, and nobody's view of the author's sender
/// chain diverges: the author's next message is accepted everywhere and no member finds the
/// space contradicted (§8.6, §9.1). A tightening that lost is published again at the next
/// generation and ends in force (§12.9: a tightening reaches the export boundary within
/// `consent-freshness` plus synchronization time).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tightening_that_loses_its_generation_to_another_device_still_ends_in_force() {
    let (laptop, in_force) = race(DerivativeValue::Deny, DerivativeValue::WithinSpace).await;
    assert_eq!(laptop, Ok(()), "the tightening's decision stands");
    assert_eq!(in_force, DerivativeValue::Deny);
}

/// As above, with the laptop loosening: what lost is not carried forward, and the laptop learns,
/// typed, that it lost (`cas-conflict`, as a lost conditional register write does).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_loosening_that_loses_its_generation_is_reported_as_a_conflict() {
    let (laptop, in_force) = race(DerivativeValue::WithinSpace, DerivativeValue::Deny).await;
    assert_eq!(laptop, Err(rtk_types::Outcome::CasConflict));
    assert_eq!(in_force, DerivativeValue::Deny);
}

/// The race: what the laptop's own entry came to, and Bob's projection in force at Alice after.
async fn race(
    laptop_value: DerivativeValue,
    phone_value: DerivativeValue,
) -> (Result<(), rtk_types::Outcome>, DerivativeValue) {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 431, PrincipalKind::Human).await;
    let mut bob = Member::enroll(&pki, 432, PrincipalKind::Human).await;
    let phone = bob.link_device(&pki, 433).await;
    common::introduce(&alice, &bob).await;
    common::introduce(&alice, &phone).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    let p = BrokerClient::start(phone.endpoint.clone(), broker.connector());
    for client in [&a, &b, &p] {
        client.connected(WAIT).await.unwrap();
    }
    let space = alice
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    join(&pki, &alice, &a, &bob, space).await;
    join(&pki, &alice, &a, &phone, space).await;
    let epoch = alice.endpoint.space_info(space).await.unwrap().epoch;
    for member in [&bob, &phone] {
        eventually(&member.endpoint, || async {
            member.endpoint.space_info(space).await.unwrap().epoch == epoch
        })
        .await;
        member
            .endpoint
            .acknowledge_membership(space, None)
            .await
            .ok();
    }
    // Both devices publish before either projection is sequenced.
    b.close().await;
    p.close().await;
    let laptop = bob
        .endpoint
        .publish_derivative_consent(space, laptop_value)
        .await
        .unwrap();
    let handset = phone
        .endpoint
        .publish_derivative_consent(space, phone_value)
        .await
        .unwrap();
    let p = BrokerClient::start(phone.endpoint.clone(), broker.connector());
    p.connected(WAIT).await.unwrap();
    p.wait_accepted(handset, WAIT).await.unwrap();
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    let thread = bob.endpoint.space_info(space).await.unwrap().main_thread;
    // Whatever the endpoint asks Bob to confirm before he sends, he confirms.
    let next = loop {
        match bob
            .endpoint
            .send_text(space, thread, "after the race".into())
            .await
        {
            Ok(id) => break id,
            Err(rtk_sdk::SdkError::CeremonyRequired(proposal)) => {
                confirm(&bob, space, proposal).await
            }
            Err(error) => panic!("{error}"),
        }
    };
    b.wait_accepted(next, WAIT).await.unwrap();
    // Sequenced after the handset's, the laptop's projection repeats the generation: it is
    // refused at every member.
    let laptop = b
        .wait_accepted(laptop, WAIT)
        .await
        .map(drop)
        .map_err(|error| rtk_types::HasOutcome::outcome(&error));
    let message = bob.endpoint.sent_ref(next).await.unwrap();
    for member in [&alice, &phone] {
        eventually(&member.endpoint, || async {
            member
                .endpoint
                .history_entry(message)
                .await
                .unwrap()
                .is_some()
        })
        .await;
    }
    for member in [&alice, &bob, &phone] {
        assert_eq!(
            member.endpoint.space_info(space).await.unwrap().state,
            SpaceState::Active,
            "no member finds the space contradicted"
        );
    }
    // Everything Bob's devices have to send has gone out; Alice then holds his decision.
    let expected = if laptop.is_ok() {
        laptop_value
    } else {
        phone_value
    };
    let in_force = || async {
        alice
            .endpoint
            .consent_projections(space, [bob.principal].into())
            .await
            .unwrap()
            .fresh(
                bob.principal,
                space,
                alice.endpoint.now(),
                rtk_types::DurationMs::from_days(1),
            )
            .map(|projection| projection.value)
    };
    tokio::time::timeout(WAIT, async {
        while in_force().await != Some(expected) {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .ok();
    let value = in_force().await.expect("Bob's projection is held at Alice");
    for client in [a, b, p] {
        client.close().await;
    }
    (laptop, value)
}

/// Bob opens his messages from his phone, which then is away for more than an hour. From his laptop
/// he takes that back. The phone renews nothing while it has not read the space to its end, and
/// what it still holds from its absence, the generations after the withdrawal included, opens
/// nothing again (§12.9).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withdrawn_consent_stays_withdrawn_when_a_device_that_was_away_comes_back() {
    let past = rtk_env::Clock::now(&rtk_env::SystemClock).as_millis() - 3 * 60 * 60 * 1000;
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(
        rtk_types::Timestamp::from_millis(past),
    ));
    let pki = common::Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 441, PrincipalKind::Human).await;
    let mut bob = Member::enroll(&pki, 442, PrincipalKind::Human).await;
    let phone = bob.link_device(&pki, 443).await;
    common::introduce(&alice, &bob).await;
    common::introduce(&alice, &phone).await;
    let connect =
        |member: &Member| BrokerClient::start(member.endpoint.clone(), broker.connector());
    let (a, b, p) = (connect(&alice), connect(&bob), connect(&phone));
    for client in [&a, &b, &p] {
        client.connected(WAIT).await.unwrap();
    }
    let template = pki.template(rtk_policy::SpaceTemplate::Team);
    let created = alice.endpoint.create_space(template, SpaceKind::Group);
    let space = created.await.unwrap();
    join(&pki, &alice, &a, &bob, space).await;
    join(&pki, &alice, &a, &phone, space).await;
    let epoch = alice.endpoint.space_info(space).await.unwrap().epoch;
    for member in [&bob, &phone] {
        eventually(&member.endpoint, || async {
            member.endpoint.space_info(space).await.unwrap().epoch == epoch
        })
        .await;
        let known = member.endpoint.acknowledge_membership(space, None).await;
        known.ok();
    }
    let author = bob.principal;
    let held = async |member: &Member| {
        let endpoint = &member.endpoint;
        let decided = endpoint.consent_projections(space, [author].into()).await;
        let day = rtk_types::DurationMs::from_days(1);
        let decided = decided.unwrap();
        let decided = decided.fresh(author, space, endpoint.now(), day);
        decided.map(|decided| (decided.cg, decided.value))
    };
    let publish = async |member: &Member, value| {
        let endpoint = &member.endpoint;
        endpoint.publish_derivative_consent(space, value).await
    };

    let opened = publish(&phone, DerivativeValue::Allow).await.unwrap();
    p.wait_accepted(opened, WAIT).await.unwrap();
    for member in [&alice, &bob] {
        eventually(&member.endpoint, || async {
            held(member).await == Some((1, DerivativeValue::Allow))
        })
        .await;
    }
    p.close().await;
    let taken_back = publish(&bob, DerivativeValue::WithinSpace).await.unwrap();
    b.wait_accepted(taken_back, WAIT).await.unwrap();
    let withdrawn = Some((2, DerivativeValue::WithinSpace));

    // The phone knows only its own old decision, and that is due twice over. A session alone does
    // not say what it missed: this one has read no space yet.
    clock.advance(rtk_types::DurationMs::from_mins(65));
    assert_eq!(held(&phone).await, Some((1, DerivativeValue::Allow)));
    let unread = BrokerClient::start_bootstrap(phone.endpoint.clone(), broker.connector());
    unread.connected(WAIT).await.unwrap();
    let renewed = phone.endpoint.renew_derivative_consent(&unread).await;
    assert!(!renewed.unwrap());
    unread.close().await;
    // What a phone that is away can still write: twice the same, so that the second one passes the
    // withdrawal's generation.
    let second = publish(&phone, DerivativeValue::Allow).await.unwrap();
    let third = publish(&phone, DerivativeValue::Allow).await.unwrap();

    let p = connect(&phone);
    p.connected(WAIT).await.unwrap();
    for late in [second, third] {
        let refused = p.wait_accepted(late, WAIT).await.map_err(|error| {
            let outcome = rtk_types::HasOutcome::outcome(&error);
            assert_ne!(outcome, rtk_types::Outcome::DurablyQueued, "it has ended");
        });
        assert!(refused.is_err(), "it opens nothing");
    }
    assert_eq!(held(&phone).await, withdrawn);
    clock.advance(rtk_types::DurationMs::from_mins(31));
    let renewed = phone.endpoint.renew_derivative_consent(&p).await;
    assert!(!renewed.unwrap());
    // What it writes from now on is not open either.
    let policy = phone.endpoint.default_derivative_policy(space).await;
    assert_eq!(policy.unwrap(), rtk_proto::DerivativePolicy::default());
    for member in [&alice, &bob, &phone] {
        assert_eq!(held(member).await, withdrawn);
        let info = member.endpoint.space_info(space).await.unwrap();
        assert_eq!(info.state, SpaceState::Active);
    }
    for client in [a, b, p] {
        client.close().await;
    }
}

/// The member confirms `proposal` in a ceremony on a separated device.
async fn confirm(member: &Member, space: rtk_types::SpaceId, proposal: rtk_types::ProposalId) {
    let rendered = member.endpoint.proposal(proposal).await.unwrap();
    let key = rtk_crypto::KeyStore::signing_key(&*member.keystore, rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let confirmation = rtk_proto::Signed::sign(
        rtk_proto::CeremonyConfirmation {
            proposal,
            class: rendered.proposal.class,
            decision: rtk_proto::CeremonyDecision::Confirm,
            rendered: rendered.digest,
            channel: rtk_proto::CeremonyChannel::SeparateDevice,
            device: member.device,
            confirmed_at: member.endpoint.now(),
        },
        &key,
    )
    .unwrap();
    if rendered.proposal.class == rtk_proto::CeremonyClass::DestinationGrowth {
        member
            .endpoint
            .acknowledge_membership(space, Some(confirmation))
            .await
            .unwrap();
    } else {
        member
            .endpoint
            .approve_with_ceremony(proposal, confirmation)
            .await
            .unwrap();
    }
}
