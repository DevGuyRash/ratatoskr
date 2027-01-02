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

/// Bob opened his messages from his laptop and links a phone after that, which has read none of it. What
/// he takes back there gets the first number, which the others refuse. His laptop publishes it again,
/// and it ends in force for everybody, however often the laptop renewed its decision before (§12.9).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withdrawal_from_a_newly_linked_device_ends_in_force() {
    for (seed, published) in [(461, 1), (471, 3)] {
        let new = NewPhone::after(seed, published).await;
        let endpoint = &new.phone.endpoint;
        let closed = endpoint
            .publish_derivative_consent(new.space, DerivativeValue::Deny)
            .await
            .unwrap();
        new.p.wait_accepted(closed, WAIT).await.unwrap();
        new.all_hold(published + 1, DerivativeValue::Deny).await;
        new.close().await;
    }
}

/// What a new device publishes for a bridge its author opted in to is no decision about the rest. It
/// takes back nothing, and the device then takes on what its author did decide.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bridge_opt_in_from_a_newly_linked_device_withdraws_nothing() {
    let new = NewPhone::after(481, 3).await;
    let first = rtk_policy::ConsentProjection {
        principal: new.bob.principal,
        space: new.space,
        cg: 1,
        value: DerivativeValue::Deny,
        bridge_attachments: [rtk_types::RegistrationId::from_bytes([7; 16])].into(),
        published_at: new.phone.endpoint.now(),
        bridge_threads: Default::default(),
    };
    let control = rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
        name: "rtk-sdk.derivative-consent".into(),
        body: rtk_codec::to_vec(&first).unwrap(),
    });
    let endpoint = &new.phone.endpoint;
    let thread = endpoint.space_info(new.space).await.unwrap().main_thread;
    let sent = loop {
        let compose = rtk_sdk::Compose::new(new.space, thread, control.clone());
        match endpoint.send(compose).await {
            Ok(id) => break id,
            Err(rtk_sdk::SdkError::CeremonyRequired(proposal)) => {
                confirm(&new.phone, new.space, proposal).await
            }
            Err(error) => panic!("{error}"),
        }
    };
    use rtk_types::HasOutcome;
    let refused = new.p.wait_accepted(sent, WAIT).await.unwrap_err();
    assert_eq!(refused.outcome(), rtk_types::Outcome::CasConflict);
    let seq = new
        .phone
        .endpoint
        .space_info(new.space)
        .await
        .unwrap()
        .cursor;
    for member in [&new.alice, &new.bob] {
        eventually(&member.endpoint, || async {
            let info = member.endpoint.space_info(new.space).await.unwrap();
            info.cursor >= seq
        })
        .await;
        assert_eq!(new.held(member).await, Some((3, DerivativeValue::Allow)));
    }
    let laptop = &new.bob.endpoint;
    let again = laptop
        .publish_derivative_consent(new.space, DerivativeValue::Allow)
        .await
        .unwrap();
    new.b.wait_accepted(again, WAIT).await.unwrap();
    new.all_hold(4, DerivativeValue::Allow).await;
    new.close().await;
}

/// Bob opted in to a bridge on his laptop. While that is away, his phone, whose own manifest does not
/// opt in, withdraws it from what he published. What the laptop had written meanwhile, copied from its
/// old decision, does not bring the bridge back, and what it takes back besides is not lost. Opting in
/// from the manifest stays as easy as the first time (§12.9).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withdrawn_bridge_opt_in_does_not_return_with_what_an_absent_device_wrote() {
    use rtk_types::HasOutcome;
    let mut new = NewPhone::after(501, 1).await;
    let space = new.space;
    let candidates = || {
        vec![rtk_sdk::BridgeCandidate::new(
            BRIDGE,
            "slack".into(),
            "acme",
        )]
    };
    let holds = async |member: &Member, value: DerivativeValue, bridged: bool| {
        eventually(&member.endpoint, || async {
            let endpoint = &member.endpoint;
            let decided = endpoint.consent_projections(space, [new.bob.principal].into());
            let decided = decided.await.unwrap();
            let day = rtk_types::DurationMs::from_days(1);
            decided
                .fresh(new.bob.principal, space, endpoint.now(), day)
                .is_some_and(|held| {
                    held.value == value && held.bridge_attachments.contains(&BRIDGE) == bridged
                })
        })
        .await;
    };
    let allow = DerivativeValue::Allow;
    let opted = new.bob.endpoint.sync_bridge_consent(space, candidates());
    let opted = opted.await.unwrap().expect("the first opt-in");
    new.b.wait_accepted(opted, WAIT).await.unwrap();
    for member in [&new.alice, &new.phone] {
        holds(member, allow, true).await;
    }

    // Twice the same, so that the second one passes the number of the withdrawal.
    for values in [
        [DerivativeValue::Allow, DerivativeValue::Allow],
        [DerivativeValue::WithinSpace, DerivativeValue::Deny],
    ] {
        new.b.close().await;
        let mut written = Vec::new();
        for value in values {
            let id = new.bob.endpoint.publish_derivative_consent(space, value);
            written.push(id.await.unwrap());
        }
        // The first signature has left. The second must settle even
        // though its number is higher than the phone's withdrawal.
        let unanswered = new.bob.endpoint.outbox_batch(1).await.unwrap();
        assert_eq!(unanswered[0].0, written[0]);
        let withdrawn = new.phone.endpoint.sync_bridge_consent(space, candidates());
        let withdrawn = withdrawn.await.unwrap().expect("the withdrawal");
        new.p.wait_accepted(withdrawn, WAIT).await.unwrap();
        holds(&new.alice, allow, false).await;
        new.b = BrokerClient::start(new.bob.endpoint.clone(), new.broker.connector());
        new.b.connected(WAIT).await.unwrap();
        let second = new.b.wait_accepted(written[1], WAIT).await.unwrap_err();
        // Refused before it goes out, or, where the phone took its number first, by everybody.
        assert!(
            [
                rtk_types::Outcome::PolicyDenied,
                rtk_types::Outcome::CasConflict
            ]
            .contains(&second.outcome())
        );
        for member in [&new.alice, &new.bob, &new.phone] {
            holds(member, values[1], false).await;
        }
        // Whatever the phone published again for the laptop has its place by now.
        let last = new
            .phone
            .endpoint
            .publish_derivative_consent(space, values[1]);
        let last = new
            .p
            .wait_accepted(last.await.unwrap(), WAIT)
            .await
            .unwrap();
        eventually(&new.bob.endpoint, || async {
            let info = new.bob.endpoint.space_info(space).await.unwrap();
            info.cursor >= last
        })
        .await;
        // The laptop's own manifest still opts in: that is a decision, and a copy is none.
        let again = new.bob.endpoint.sync_bridge_consent(space, candidates());
        let again = again.await.unwrap().expect("the next opt-in");
        new.b.wait_accepted(again, WAIT).await.unwrap();
        for member in [&new.alice, &new.phone] {
            holds(member, values[1], true).await;
        }
    }
    new.close().await;
}

/// A bridge that Bob opted in to everywhere, and then not in one thread, may still carry what he says
/// in the others, for everybody who reads his decision. Lifting nothing brings it back there, and a
/// general decision of his leaves it as it is (§12.9).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bridge_opt_in_is_withdrawn_from_one_thread() {
    let new = NewPhone::after(503, 1).await;
    let space = new.space;
    let bob = &new.bob.endpoint;
    let named = || {
        vec![rtk_sdk::BridgeCandidate::new(
            BRIDGE,
            "slack".into(),
            "acme",
        )]
    };
    let aside = bob.create_thread(space, "aside".into()).await.unwrap();
    let main = bob.space_info(space).await.unwrap().main_thread;
    let crosses = async |thread| {
        let endpoint = &new.alice.endpoint;
        let author = new.bob.principal;
        let held = endpoint.consent_projections(space, [author].into());
        rtk_policy::evaluate_derivative_export_kind(
            endpoint.now(),
            author,
            space,
            &rtk_proto::DerivativePolicy {
                bridge_platforms: ["slack".to_owned()].into(),
                ..Default::default()
            },
            &held.await.unwrap(),
            rtk_policy::DerivativeKind::Bridge {
                platform: "slack".into(),
                thread: Some(thread),
            },
            Some(BRIDGE),
            rtk_types::defaults::CONSENT_FRESHNESS,
        )
        .is_ok_and(|may| may == rtk_policy::DerivativeExportDecision::Allowed)
    };
    let published = async |id: rtk_sdk::OutboxId, expected: (bool, bool)| {
        new.b.wait_accepted(id, WAIT).await.unwrap();
        eventually(&new.alice.endpoint, || async {
            (crosses(main).await, crosses(aside).await) == expected
        })
        .await;
    };
    let opted = bob.sync_bridge_consent(space, named()).await.unwrap();
    published(opted.expect("the opt-in"), (true, true)).await;

    let mut narrowed = bob.consent_for_narrowing().await.unwrap();
    let denied = rtk_proto::ConsentRule::new(
        rtk_proto::ConsentSubject::ViaBridge,
        rtk_proto::ConsentAction::Derivatives,
        rtk_proto::ConsentDecision::Deny,
        None,
        rtk_proto::ConsentScope::Thread(space, aside),
        None,
        false,
        Some(rtk_proto::BridgeTarget::Attachment(BRIDGE)),
        None,
    );
    narrowed.rules.push(denied.unwrap());
    narrowed.base_version = Some(narrowed.version);
    narrowed.version += 1;
    narrowed.issued_at = bob.now();
    bob.narrow_consent(narrowed).await.unwrap();
    let withdrawn = bob.sync_bridge_consent(space, named()).await.unwrap();
    published(withdrawn.expect("the withdrawal"), (true, false)).await;
    // The same again is nothing to publish, and another decision carries it along.
    assert!(
        bob.sync_bridge_consent(space, named())
            .await
            .unwrap()
            .is_none()
    );
    let general = bob.publish_derivative_consent(space, DerivativeValue::WithinSpace);
    published(general.await.unwrap(), (true, false)).await;
    new.close().await;
}

/// What an operator allows at most for copies of its agent's messages narrows what the agent published
/// and what its next messages say, and withholds its bridges. No controller opens it meanwhile. Without
/// the ceiling the narrower decision stays until a controller signs a wider one (§12.9).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_operators_ceiling_on_copies_closes_what_was_open() {
    use rtk_types::HasOutcome;
    let new = NewPhone::after(541, 1).await;
    let space = new.space;
    let bob = &new.bob.endpoint;
    let named = || {
        vec![rtk_sdk::BridgeCandidate::new(
            BRIDGE,
            "slack".into(),
            "acme",
        )]
    };
    let seen = async |reader: &Member, author| {
        let held = reader.endpoint.consent_projections(space, [author].into());
        let held = held.await.unwrap();
        held.fresh(
            author,
            space,
            reader.endpoint.now(),
            rtk_types::defaults::CONSENT_FRESHNESS,
        )
        .map(|held| (held.value, held.names_a_bridge()))
    };
    let opted = bob.sync_bridge_consent(space, named()).await.unwrap();
    let opted = opted.expect("the opt-in");
    new.b.wait_accepted(opted, WAIT).await.unwrap();
    eventually(&new.alice.endpoint, || async {
        seen(&new.alice, new.bob.principal).await == Some((DerivativeValue::Allow, true))
    })
    .await;

    let before = bob.agent_policy().await.unwrap().unwrap_or_default();
    let ceiling = rtk_policy::AgentConsentPolicy {
        derivatives: Some(DerivativeValue::WithinSpace),
        bridge_platforms: Some(["matrix".to_owned()].into()),
        ..before.clone()
    };
    bob.set_agent_policy(ceiling).await.unwrap();
    let says = bob.default_derivative_policy(space, None).await.unwrap();
    assert_eq!(says, rtk_proto::DerivativePolicy::default());
    let renews = async || bob.renew_derivative_consent(&new.b).await.unwrap();
    eventually(bob, || async { renews().await }).await;
    let withheld = bob.sync_bridge_consent(space, named()).await.unwrap();
    let withheld = withheld.expect("the bridge is withheld");
    new.b.wait_accepted(withheld, WAIT).await.unwrap();
    let narrow = Some((DerivativeValue::WithinSpace, false));
    for reader in [&new.alice, &new.bob] {
        eventually(&reader.endpoint, || async {
            seen(reader, new.bob.principal).await == narrow
        })
        .await;
    }
    assert!(!renews().await, "it was said once");
    let widening = bob.derivative_widening(space, DerivativeValue::Allow);
    assert_eq!(
        widening.await.unwrap_err().outcome(),
        rtk_types::Outcome::DeclinedByRecipientPolicy
    );

    bob.set_agent_policy(before).await.unwrap();
    assert!(!renews().await);
    assert_eq!(seen(&new.alice, new.bob.principal).await, narrow);
    bob.derivative_widening(space, DerivativeValue::Allow)
        .await
        .expect("a controller can sign it now");

    // Of somebody who published nothing the default holds, until the operator allows less.
    let alice = &new.alice.endpoint;
    let mut nothing = alice.agent_policy().await.unwrap().unwrap_or_default();
    nothing.refused = [rtk_proto::ConsentAction::Derivatives].into();
    alice.set_agent_policy(nothing).await.unwrap();
    eventually(alice, || async {
        alice.renew_derivative_consent(&new.a).await.unwrap()
    })
    .await;
    eventually(bob, || async {
        seen(&new.bob, new.alice.principal).await == Some((DerivativeValue::Deny, false))
    })
    .await;
    new.close().await;
}

const BRIDGE: rtk_types::RegistrationId = rtk_types::RegistrationId::from_bytes([9; 16]);

/// Alice and Bob in a space where Bob published `allow`, and a phone he linked and brought in after.
struct NewPhone {
    alice: Member,
    bob: Member,
    phone: Member,
    a: BrokerClient,
    b: BrokerClient,
    p: BrokerClient,
    space: rtk_types::SpaceId,
    broker: common::SqliteBroker,
}

impl NewPhone {
    async fn after(seed: u64, published: u64) -> Self {
        let pki = common::system_pki();
        let broker = pki.sqlite_broker();
        let alice = Member::enroll(&pki, seed, PrincipalKind::Human).await;
        // On his laptop he opted in to one bridge, wherever it is attached.
        let opts_in = rtk_proto::ConsentRule::new(
            rtk_proto::ConsentSubject::ViaBridge,
            rtk_proto::ConsentAction::Derivatives,
            rtk_proto::ConsentDecision::Allow,
            None,
            rtk_proto::ConsentScope::Global,
            Some(
                pki.now()
                    .saturating_add(rtk_types::DurationMs::from_days(7)),
            ),
            false,
            Some(rtk_proto::BridgeTarget::Attachment(BRIDGE)),
            None,
        );
        let human = PrincipalKind::Human;
        let mut bob = Member::enroll_with_rule(&pki, seed + 1, human, opts_in.unwrap()).await;
        common::introduce(&alice, &bob).await;
        let connect =
            |member: &Member| BrokerClient::start(member.endpoint.clone(), broker.connector());
        let (a, b) = (connect(&alice), connect(&bob));
        for client in [&a, &b] {
            client.connected(WAIT).await.unwrap();
        }
        let template = pki.template(rtk_policy::SpaceTemplate::Team);
        let created = alice.endpoint.create_space(template, SpaceKind::Group);
        let space = created.await.unwrap();
        join(&pki, &alice, &a, &bob, space).await;
        for _ in 0..published {
            let endpoint = &bob.endpoint;
            let opened = endpoint
                .publish_derivative_consent(space, DerivativeValue::Allow)
                .await
                .unwrap();
            b.wait_accepted(opened, WAIT).await.unwrap();
        }
        let phone = bob.link_device(&pki, seed + 2).await;
        common::introduce(&alice, &phone).await;
        let p = connect(&phone);
        p.connected(WAIT).await.unwrap();
        join(&pki, &alice, &a, &phone, space).await;
        let epoch = alice.endpoint.space_info(space).await.unwrap().epoch;
        for member in [&bob, &phone] {
            eventually(&member.endpoint, || async {
                member.endpoint.space_info(space).await.unwrap().epoch == epoch
            })
            .await;
            accepts_everybody(member, space).await;
        }
        let new = NewPhone {
            alice,
            bob,
            phone,
            a,
            b,
            p,
            space,
            broker,
        };
        for member in [&new.alice, &new.bob] {
            eventually(&member.endpoint, || async {
                new.held(member).await == Some((published, DerivativeValue::Allow))
            })
            .await;
        }
        assert_eq!(
            new.held(&new.phone).await,
            Some((published, DerivativeValue::Allow))
        );
        new
    }

    async fn held(&self, member: &Member) -> Option<(u64, DerivativeValue)> {
        let author = self.bob.principal;
        let decided = member
            .endpoint
            .consent_projections(self.space, [author].into())
            .await
            .unwrap();
        let day = rtk_types::DurationMs::from_days(1);
        let decided = decided.fresh(author, self.space, member.endpoint.now(), day);
        decided.map(|decided| (decided.cg, decided.value))
    }

    async fn all_hold(&self, cg: u64, value: DerivativeValue) {
        for member in [&self.alice, &self.bob, &self.phone] {
            eventually(&member.endpoint, || async {
                self.held(member).await == Some((cg, value))
            })
            .await;
            let info = member.endpoint.space_info(self.space).await.unwrap();
            assert_eq!(info.state, SpaceState::Active);
        }
    }

    async fn close(self) {
        for client in [self.a, self.b, self.p] {
            client.close().await;
        }
    }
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
    let policy = phone.endpoint.default_derivative_policy(space, None).await;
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

/// What travels when an author widens their decision, written down here on its own.
#[derive(serde::Serialize)]
struct Widening {
    projection: rtk_policy::ConsentProjection,
    decision: rtk_proto::SignedControllerStatement,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    takes_back: bool,
}

/// Bob kept his messages in the space and opens them again: with two of his controller keys, and for
/// everybody. From his phone he takes that back. The decision that opened them then opens nothing any
/// more, repeated by the same device, under a later generation, or written while a device was away,
/// neither for those who were there nor for who joined since. Only another decision of his does (§12.9
/// `consent:loosen`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_narrowed_consent_is_widened_by_a_new_decision_and_by_nothing_else() {
    use rtk_types::{HasOutcome, Outcome};
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 451, PrincipalKind::Human).await;
    let mut bob = Member::enroll(&pki, 452, PrincipalKind::Human).await;
    let phone = bob.link_device(&pki, 453).await;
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
        accepts_everybody(member, space).await;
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
    let all_hold = async |cg: u64, value: DerivativeValue| {
        for member in [&alice, &bob, &phone] {
            eventually(&member.endpoint, || async {
                held(member).await == Some((cg, value))
            })
            .await;
            let info = member.endpoint.space_info(space).await.unwrap();
            assert_eq!(info.state, SpaceState::Active);
        }
    };
    let publish = async |member: &Member, value| {
        let endpoint = &member.endpoint;
        endpoint.publish_derivative_consent(space, value).await
    };
    let to_sign = async |value| {
        let body = bob.endpoint.derivative_widening(space, value).await;
        body.unwrap()
    };
    let sign = |body: &rtk_proto::ControllerStatementBody, keys: &[rtk_crypto::SigningKey]| {
        rtk_proto::SignedControllerStatement::sign_ed25519(
            rtk_proto::ControllerStatement {
                principal: author,
                body: body.clone(),
                signed_at: bob.endpoint.now(),
            },
            &keys.iter().collect::<Vec<_>>(),
        )
        .unwrap()
    };
    let his = common::controller_keys(author);

    let kept = publish(&bob, DerivativeValue::Deny).await.unwrap();
    b.wait_accepted(kept, WAIT).await.unwrap();
    all_hold(1, DerivativeValue::Deny).await;
    // No device opens them by itself, and neither does one key, or anybody else's.
    let alone = publish(&bob, DerivativeValue::Allow).await.unwrap_err();
    assert_eq!(alone.outcome(), Outcome::CeremonyRequired);
    let body = to_sign(DerivativeValue::Allow).await;
    for keys in [&his[..1], &common::controller_keys(alice.principal)[..]] {
        let decision = sign(&body, keys);
        let refused = bob.endpoint.widen_derivative_consent(decision).await;
        assert_eq!(refused.unwrap_err().outcome(), Outcome::PolicyDenied);
    }
    // Nor do they count for the others when a device sends them all the same.
    let raw = async |cg, decision: &rtk_proto::SignedControllerStatement| {
        let widening = Widening {
            projection: rtk_policy::ConsentProjection {
                principal: author,
                space,
                cg,
                value: DerivativeValue::Allow,
                bridge_attachments: Default::default(),
                published_at: phone.endpoint.now(),
                bridge_threads: Default::default(),
            },
            decision: decision.clone(),
            takes_back: false,
        };
        let thread = phone.endpoint.space_info(space).await.unwrap().main_thread;
        let control = rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
            name: "rtk-sdk.derivative-widening".into(),
            body: rtk_codec::to_vec(&widening).unwrap(),
        });
        let sent = loop {
            let compose = rtk_sdk::Compose::new(space, thread, control.clone());
            match phone.endpoint.send(compose).await {
                Ok(id) => break id,
                Err(rtk_sdk::SdkError::CeremonyRequired(proposal)) => {
                    confirm(&phone, space, proposal).await
                }
                Err(error) => panic!("{error}"),
            }
        };
        p.wait_accepted(sent, WAIT)
            .await
            .map(drop)
            .map_err(|error| error.outcome())
    };
    let one_key = sign(&body, &his[..1]);
    assert_eq!(raw(2, &one_key).await, Err(Outcome::CasConflict));
    // What was refused took its generation, for everybody alike.
    all_hold(2, DerivativeValue::Deny).await;

    let decision = sign(&to_sign(DerivativeValue::Allow).await, &his);
    let opened = bob.endpoint.widen_derivative_consent(decision.clone());
    let opened = opened.await.unwrap();
    b.wait_accepted(opened, WAIT).await.unwrap();
    all_hold(3, DerivativeValue::Allow).await;
    let policy = bob.endpoint.default_derivative_policy(space, None).await;
    assert_eq!(policy.unwrap().project, DerivativeValue::Allow);

    // The phone takes it back, and the same decision comes again: from the laptop, word for word from
    // the phone, and under the number that comes next. No device lets it out.
    let taken_back = publish(&phone, DerivativeValue::WithinSpace).await.unwrap();
    p.wait_accepted(taken_back, WAIT).await.unwrap();
    all_hold(4, DerivativeValue::WithinSpace).await;
    let again = bob.endpoint.widen_derivative_consent(decision.clone());
    assert_eq!(again.await.unwrap_err().outcome(), Outcome::CasConflict);
    assert_eq!(raw(3, &decision).await, Err(Outcome::PolicyDenied));
    assert_eq!(raw(5, &decision).await, Err(Outcome::PolicyDenied));
    all_hold(4, DerivativeValue::WithinSpace).await;
    // Nor can a decision about this one be kept for a later number: every member refuses it.
    let decision = sign(&to_sign(DerivativeValue::Allow).await, &his);
    assert_eq!(raw(6, &decision).await, Err(Outcome::CasConflict));
    all_hold(6, DerivativeValue::WithinSpace).await;

    // A new decision opens them again.
    let decision = sign(&to_sign(DerivativeValue::Allow).await, &his);
    let opened = bob.endpoint.widen_derivative_consent(decision);
    b.wait_accepted(opened.await.unwrap(), WAIT).await.unwrap();
    all_hold(7, DerivativeValue::Allow).await;
    let closed = publish(&phone, DerivativeValue::Deny).await.unwrap();
    p.wait_accepted(closed, WAIT).await.unwrap();
    all_hold(8, DerivativeValue::Deny).await;

    // Decided while the laptop is away, and overtaken by what the phone says meanwhile. Carol joins
    // after that. She cannot know that anything was withdrawn, so the laptop does not send it.
    b.close().await;
    let late = sign(&to_sign(DerivativeValue::Allow).await, &his);
    let late = bob.endpoint.widen_derivative_consent(late).await.unwrap();
    let closed = publish(&phone, DerivativeValue::Deny).await.unwrap();
    p.wait_accepted(closed, WAIT).await.unwrap();
    let carol = Member::enroll(&pki, 454, PrincipalKind::Human).await;
    for member in [&alice, &bob, &phone] {
        common::introduce(member, &carol).await;
    }
    let c = connect(&carol);
    c.connected(WAIT).await.unwrap();
    join(&pki, &alice, &a, &carol, space).await;
    let b = connect(&bob);
    b.connected(WAIT).await.unwrap();
    let lost = b.wait_accepted(late, WAIT).await.unwrap_err();
    assert_eq!(lost.outcome(), Outcome::PolicyDenied);
    all_hold(9, DerivativeValue::Deny).await;
    let epoch = alice.endpoint.space_info(space).await.unwrap().epoch;
    for member in [&bob, &phone] {
        eventually(&member.endpoint, || async {
            member.endpoint.space_info(space).await.unwrap().epoch == epoch
        })
        .await;
        accepts_everybody(member, space).await;
    }
    // The withdrawal reached her in the Welcome. The rejected widening takes
    // its generation without changing the decision.
    assert_eq!(held(&carol).await, Some((9, DerivativeValue::Deny)));
    let one_key = sign(&to_sign(DerivativeValue::Allow).await, &his[..1]);
    assert_eq!(raw(10, &one_key).await, Err(Outcome::CasConflict));
    all_hold(10, DerivativeValue::Deny).await;
    let read = alice.endpoint.space_info(space).await.unwrap().cursor;
    eventually(&carol.endpoint, || async {
        carol.endpoint.space_info(space).await.unwrap().cursor >= read
    })
    .await;
    assert_eq!(held(&carol).await, Some((10, DerivativeValue::Deny)));
    let decision = sign(&to_sign(DerivativeValue::Allow).await, &his);
    let opened = bob.endpoint.widen_derivative_consent(decision);
    b.wait_accepted(opened.await.unwrap(), WAIT).await.unwrap();
    all_hold(11, DerivativeValue::Allow).await;
    eventually(&carol.endpoint, || async {
        held(&carol).await == Some((11, DerivativeValue::Allow))
    })
    .await;

    // On the laptop, away again, he takes it back himself. That only waits: its number can still
    // become the phone's withdrawal, so nothing is widened from there, whatever is signed for it.
    b.close().await;
    let waits = publish(&bob, DerivativeValue::Deny).await.unwrap();
    let allow = DerivativeValue::Allow;
    let refused = bob.endpoint.derivative_widening(space, allow).await;
    assert_eq!(refused.unwrap_err().outcome(), Outcome::CasConflict);
    let body = rtk_proto::ControllerStatementBody::DerivativeLoosen {
        space,
        base: 12,
        value: allow,
    };
    let early = bob.endpoint.widen_derivative_consent(sign(&body, &his));
    assert_eq!(early.await.unwrap_err().outcome(), Outcome::CasConflict);
    let closed = publish(&phone, DerivativeValue::Deny).await.unwrap();
    p.wait_accepted(closed, WAIT).await.unwrap();
    let b = connect(&bob);
    b.connected(WAIT).await.unwrap();
    let second = b.wait_accepted(waits, WAIT).await.unwrap_err();
    assert_eq!(second.outcome(), Outcome::CasConflict);
    all_hold(12, DerivativeValue::Deny).await;
    for client in [a, b, p, c] {
        client.close().await;
    }
}

/// What Bob wrote while he let nobody quote him stays unquotable after he widened his decision: a
/// loosening is about what comes after it, and a message keeps what its author sealed in it (§8.8,
/// §12.9).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn words_sent_under_a_refusal_stay_closed_after_a_widening() {
    use rtk_types::HasOutcome;
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    broker.serve_journal_pages(common::broker::JournalPage::Kept);
    let alice = Member::enroll(&pki, 491, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 492, PrincipalKind::Human).await;
    common::introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = common::direct_space(&pki, &alice, &a, &bob).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let words = |said: &str| {
        let text = rtk_proto::TextPayload {
            text: said.into(),
            supersedes: None,
        };
        rtk_sdk::Compose::new(space, thread, rtk_proto::Payload::Text(text))
    };
    let sent = async |id: rtk_sdk::OutboxId| {
        b.wait_accepted(id, WAIT).await.unwrap();
        let message = bob.endpoint.sent_ref(id).await.unwrap();
        eventually(&alice.endpoint, || async {
            let read = alice.endpoint.history_entry(message).await;
            read.unwrap().is_some()
        })
        .await;
        message
    };
    // As the daemon sends what somebody writes without a word about derivatives.
    let says = async |said: &str| {
        let mut compose = words(said);
        let policy = bob.endpoint.default_derivative_policy(space, None).await;
        compose.derivative_policy = policy.unwrap();
        sent(bob.endpoint.send(compose).await.unwrap()).await
    };
    let quotes = async |message, excerpt: &str| {
        let excerpt = rtk_proto::Excerpt::Text(excerpt.into());
        let mut compose = words("as you said");
        compose.reply_to = Some(message);
        compose.quote = Some(rtk_proto::Quote {
            excerpt_digest: rtk_sdk::excerpt_digest(&excerpt).unwrap(),
            excerpt,
        });
        let sent = alice.endpoint.send(compose).await;
        sent.map(drop).map_err(|error| error.outcome())
    };
    // Under `allow`, to be edited later.
    let publish = async |value| {
        let published = bob.endpoint.publish_derivative_consent(space, value).await;
        b.wait_accepted(published.unwrap(), WAIT).await.unwrap();
    };
    publish(DerivativeValue::Allow).await;
    let open = says("said to all").await;
    publish(DerivativeValue::Deny).await;
    // The refusal is sealed in what the daemon sends, in plain text and replies, whose way a delegate's
    // words take too, and in new words for a message that was open.
    let endpoint = &bob.endpoint;
    let excerpt = "in confidence";
    let plain = endpoint.send_text(space, thread, "plainly in confidence".into());
    let reply = endpoint.reply(open, thread, "a reply in confidence".into(), None);
    let edit = endpoint.edit(open, thread, "edited in confidence".into());
    let closed = [
        says("said in confidence").await,
        sent(plain.await.unwrap()).await,
        sent(reply.await.unwrap()).await,
        sent(edit.await.unwrap()).await,
    ];

    for value in [DerivativeValue::WithinSpace, DerivativeValue::Allow] {
        let body = bob.endpoint.derivative_widening(space, value).await;
        let statement = rtk_proto::ControllerStatement {
            principal: bob.principal,
            body: body.unwrap(),
            signed_at: bob.endpoint.now(),
        };
        let keys = common::controller_keys(bob.principal);
        let keys: Vec<_> = keys.iter().collect();
        let decision = rtk_proto::SignedControllerStatement::sign_ed25519(statement, &keys);
        let widened = bob
            .endpoint
            .widen_derivative_consent(decision.unwrap())
            .await;
        b.wait_accepted(widened.unwrap(), WAIT).await.unwrap();
        // Alice reads this after the widening, so she holds that too.
        let after = says("said to everybody").await;
        assert_eq!(quotes(after, "to everybody").await, Ok(()));
        for message in closed {
            assert_eq!(
                quotes(message, excerpt).await,
                Err(rtk_types::Outcome::QuoteDeniedByAuthor)
            );
        }
    }
    // Only the named message acquires an exception. It still needs
    // current space consent, and its original commitment stays intact.
    let exception = common::consent::decided(
        &bob,
        rtk_proto::ControllerStatementBody::DerivativeRelax {
            target: closed[0],
            policy: rtk_proto::DerivativePolicy {
                webhook: DerivativeValue::Allow,
                ..Default::default()
            },
        },
    );
    let delivers = async |message| {
        let consent = alice.endpoint.webhook_consent(message).await;
        consent.map_err(|error| error.outcome())
    };
    let denied = Err(rtk_types::Outcome::PolicyDenied);
    assert_eq!(delivers(closed[0]).await, denied);
    common::consent::submits(&bob, &b, exception).await;
    // An unreadable decision sorts before the valid exception. Keep it for repair.
    let db = rusqlite::Connection::open(&bob.db).unwrap();
    db.execute(
        "INSERT INTO sdk_records(kind,key,value) VALUES ('derivative-decisions',zeroblob(32),x'ff')",
        [],
    )
    .unwrap();
    assert!(bob.endpoint.publish_derivative_decisions().await.unwrap());
    let kept: bool = db
        .query_row(
            "SELECT value=x'ff' FROM sdk_records WHERE kind='derivative-decisions' AND key=zeroblob(32)",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(kept);
    says("after the exception").await;
    assert_eq!(quotes(closed[0], excerpt).await, Ok(()));
    // Each delivery to a webhook asks the same decision (§8.8).
    assert_eq!(delivers(closed[0]).await, Ok(()));
    assert_eq!(delivers(closed[1]).await, denied);
    assert_eq!(
        quotes(closed[1], excerpt).await,
        Err(rtk_types::Outcome::QuoteDeniedByAuthor)
    );
    publish(DerivativeValue::Deny).await;
    says("after withdrawal").await;
    assert_eq!(
        quotes(closed[0], excerpt).await,
        Err(rtk_types::Outcome::QuoteDeniedByAuthor)
    );
    a.close().await;
    b.close().await;
}

/// The member accepts who joined since it last did. Until then what it says waits, unless it only takes
/// something back.
async fn accepts_everybody(member: &Member, space: rtk_types::SpaceId) {
    match member.endpoint.acknowledge_membership(space, None).await {
        Ok(_) => {}
        Err(rtk_sdk::SdkError::CeremonyRequired(proposal)) => {
            confirm(member, space, proposal).await
        }
        Err(error) => panic!("{error}"),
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_cannot_opt_in_with_two_keys_on_its_host() {
    use rtk_types::{ControllerSeparation, HasOutcome, Outcome};
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    broker.serve_journal_pages(common::broker::JournalPage::Kept);
    let agent = Member::enroll(&pki, 5021, PrincipalKind::Agent).await;
    let endpoint = &agent.endpoint;
    let client = BrokerClient::start(endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let mut posture = pki
        .posture(endpoint, 2, rtk_types::EnforcementClass::X0)
        .await
        .statement;
    posture.declaration.controller_separation = ControllerSeparation::Cc3;
    for location in &mut posture.controllers {
        location.separation = ControllerSeparation::Cc3;
        location.on_agent_host = true;
    }
    endpoint
        .record_posture(rtk_proto::Signed::sign(posture, &pki.root).unwrap())
        .await
        .unwrap();
    let keys = common::controller_keys(agent.principal);
    let opt = rtk_proto::SignedControllerStatement::sign_ed25519(
        rtk_proto::ControllerStatement {
            principal: agent.principal,
            signed_at: endpoint.now(),
            body: rtk_proto::ControllerStatementBody::BridgeOptIn {
                target: rtk_proto::BridgeTarget::Attachment(BRIDGE),
                space: None,
                expiry: endpoint
                    .now()
                    .saturating_add(rtk_types::DurationMs::from_days(1)),
            }
            .sealed(&mut rtk_crypto::OsRng)
            .unwrap(),
        },
        &keys.iter().collect::<Vec<_>>(),
    )
    .unwrap();
    let refused = endpoint
        .submit_controller_statement(&client, opt.clone())
        .await
        .unwrap_err();
    assert_eq!(refused.outcome(), Outcome::SeparationRequired);
    let separated = pki
        .posture(endpoint, 3, rtk_types::EnforcementClass::X0)
        .await;
    endpoint.record_posture(separated).await.unwrap();
    common::consent::submits(&agent, &client, opt).await;
    let manifest = common::consent::manifest(&agent).await;
    assert!(manifest.rules.iter().any(|rule| rule.bridge()
        == Some(&rtk_proto::BridgeTarget::Attachment(BRIDGE))
        && rule.decision() == rtk_proto::ConsentDecision::Allow));
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_single_key_waits_for_a_complete_unopposed_window() {
    use rtk_env::{Clock, ManualClock, SystemClock};
    use rtk_types::DurationMs;
    for veto in [true, false] {
        let clock = ManualClock::new(SystemClock.now());
        let pki = common::Pki::new(std::sync::Arc::new(clock.clone()));
        let broker = pki.sqlite_broker();
        broker.serve_journal_pages(common::broker::JournalPage::Kept);
        let author = Member::enroll(&pki, 5081, PrincipalKind::Human).await;
        let reader = Member::enroll(&pki, 5082, PrincipalKind::Human).await;
        common::introduce(&author, &reader).await;
        let a = common::consent::online(&broker, &author).await;
        let b = common::consent::online(&broker, &reader).await;
        let space = common::direct_space(&pki, &author, &a, &reader).await;
        let endpoint = &author.endpoint;
        let id = endpoint
            .publish_derivative_consent(space, DerivativeValue::Deny)
            .await
            .unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        let body = endpoint
            .derivative_widening(space, DerivativeValue::Allow)
            .await
            .unwrap();
        let signed = rtk_proto::SignedControllerStatement::sign_ed25519(
            rtk_proto::ControllerStatement {
                principal: author.principal,
                signed_at: pki.now(),
                body: body.sealed(&mut rtk_crypto::OsRng).unwrap(),
            },
            &[&common::controller_key(author.principal)],
        )
        .unwrap();
        let digest = signed.digest().unwrap();
        assert!(matches!(
            endpoint
                .submit_controller_statement(&a, signed)
                .await
                .unwrap(),
            rtk_sdk::ControllerWrite::Pending(_)
        ));
        assert!(!endpoint.publish_derivative_decisions().await.unwrap());
        if veto {
            endpoint
                .veto_as_device(&a, rtk_sdk::proposal_id(&digest))
                .await
                .unwrap();
        }
        clock.advance(DurationMs::from_hours(73));
        for device in [&author, &reader] {
            device.endpoint.apply_feeds(pki.feeds(2)).await.unwrap();
        }
        endpoint.sync_identity(&a).await.unwrap();
        assert_eq!(
            endpoint.publish_derivative_decisions().await.unwrap(),
            !veto
        );
        let thread = endpoint.space_info(space).await.unwrap().main_thread;
        let id = endpoint
            .send_text(space, thread, "after the window".into())
            .await
            .unwrap();
        let seq = a.wait_accepted(id, WAIT).await.unwrap();
        eventually(&reader.endpoint, || async {
            reader.endpoint.space_info(space).await.unwrap().cursor >= seq
        })
        .await;
        reader.endpoint.sync_member_identities(&b).await.unwrap();
        let seen = reader
            .endpoint
            .consent_projections(space, [author.principal].into())
            .await
            .unwrap();
        let projection = seen
            .fresh(author.principal, space, pki.now(), DurationMs::from_days(4))
            .unwrap();
        assert_eq!(
            (projection.cg, projection.value),
            if veto {
                (1, DerivativeValue::Deny)
            } else {
                (2, DerivativeValue::Allow)
            }
        );
        a.close().await;
        b.close().await;
    }
}

/// An author, a reader and their space, where the author said `deny`, and an external controller
/// of theirs, whom only the author's journal names, signed that they allow copies.
async fn widened_by_an_external_controller(
    pki: &common::Pki,
    broker: &common::SqliteBroker,
    seed: u64,
    direct: bool,
) -> (
    [(Member, rtk_sdk::BrokerClient); 2],
    rtk_types::SpaceId,
    rtk_proto::SignedControllerStatement,
) {
    broker.serve_journal_pages(common::broker::JournalPage::Kept);
    let author = Member::enroll(pki, seed, PrincipalKind::Human).await;
    let reader = Member::enroll(pki, seed + 1, PrincipalKind::Human).await;
    common::introduce(&author, &reader).await;
    let a = common::consent::online(broker, &author).await;
    let b = common::consent::online(broker, &reader).await;
    let endpoint = &author.endpoint;
    let denies = async |space| {
        let denied = endpoint.publish_derivative_consent(space, DerivativeValue::Deny);
        a.wait_accepted(denied.await.unwrap(), WAIT).await.unwrap();
        space
    };
    let space = if direct {
        denies(common::direct_space(pki, &author, &a, &reader).await).await
    } else {
        let template = pki.template(rtk_policy::SpaceTemplate::Team);
        let mut policy = template.policy.clone();
        policy.floor.max_separation = rtk_types::ControllerSeparation::Cc3;
        let options = rtk_sdk::space_management::CreationOptions {
            default_burn: None,
            name: "widened".into(),
            policy: Some(policy),
            confidentiality: rtk_types::Confidentiality::Sealed,
            discoverability: rtk_types::Discoverability::Private,
            retention: None,
            group: Default::default(),
            witness_k: None,
            kt_max_staleness: None,
            verified_within: None,
        };
        let created = endpoint.create_named_space(template, SpaceKind::Group, options);
        created.await.unwrap()
    };

    let external = external_controller(pki, &author, &a).await;
    assert!(
        endpoint
            .space_inventories(space)
            .await
            .unwrap()
            .combinations
            .reductions
            .iter()
            .any(|r| r.id.to_string() == "LR-21")
    );
    if !direct {
        // The author tells the members of a group of such a change, but not who comes later.
        join(pki, &author, &a, &reader, space).await;
        denies(space).await;
    }
    let body = endpoint.derivative_widening(space, DerivativeValue::Allow);
    let signed = with_external(&author, &external, body.await.unwrap());
    ([(author, a), (reader, b)], space, signed)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_verifies_a_widening_by_an_external_controller_from_the_authors_journal() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let ([(author, a), (reader, b)], space, signed) =
        widened_by_an_external_controller(&pki, &broker, 5091, true).await;
    let endpoint = &author.endpoint;
    let id = endpoint.widen_derivative_consent(signed).await.unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    eventually(&reader.endpoint, || async {
        reader.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    reader.endpoint.sync_member_identities(&b).await.unwrap();
    let seen = reader
        .endpoint
        .consent_projections(space, [author.principal].into())
        .await
        .unwrap();
    let held = seen
        .fresh(
            author.principal,
            space,
            pki.now(),
            rtk_types::DurationMs::from_hours(1),
        )
        .unwrap();
    assert_eq!((held.cg, held.value), (2, DerivativeValue::Allow));
    a.close().await;
    b.close().await;
}

/// After such a widening the author stopped the agents and let them go on, which the host kept from the
/// reader. They then read the author's journal, and after that what was missing. The state goes back to
/// where that belongs, and the decision that was checked meanwhile still counts (PRD §12.9, §3.6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_checked_widening_outlasts_the_repair_of_a_later_gap() {
    use rtk_proto::AndonControl;
    use rtk_sdk::AndonScope;
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let ([(author, a), (reader, b)], space, signed) =
        widened_by_an_external_controller(&pki, &broker, 5095, false).await;
    b.close().await;
    let endpoint = &author.endpoint;
    let id = endpoint.widen_derivative_consent(signed).await.unwrap();
    let widened = a.wait_accepted(id, WAIT).await.unwrap();
    for set in [true, false] {
        let (scope, stop) = (AndonScope::Space, AndonControl::StopExecution);
        let id = endpoint.andon(space, scope, stop, set).await.unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
    }
    a.read_through(space, WAIT).await.unwrap();
    let from = reader.endpoint.space_info(space).await.unwrap().cursor;
    for mut item in broker.log(space).await {
        let seq = item.annotation.statement.seq;
        if seq > widened {
            item.mls.clear();
        }
        if seq > from {
            reader.endpoint.process_delivery(item).await.unwrap();
        }
    }
    let decision = async || {
        let held = reader
            .endpoint
            .consent_projections(space, [author.principal].into())
            .await
            .unwrap();
        let hour = rtk_types::DurationMs::from_hours(1);
        let held = held.fresh(author.principal, space, pki.now(), hour);
        held.map(|held| (held.cg, held.value))
    };
    assert_eq!(decision().await, Some((2, DerivativeValue::Deny)));
    let b = common::consent::online(&broker, &reader).await;
    reader.endpoint.sync_member_identities(&b).await.unwrap();
    // It is no refusal any more. What is missing may have taken it back, so nobody uses it yet.
    assert_eq!(decision().await, None);
    // The key that signed it is no controller any more when the gap is repaired.
    let journal = broker.journal();
    let added = journal.iter().rev().find_map(|entry| match &entry.event {
        rtk_proto::AuthorityEvent::ControllerSetChange(signed) => {
            match signed.statement.body.opened() {
                rtk_proto::ControllerStatementBody::ControllerChange {
                    change: rtk_proto::ControllerSetChange::AddKey(key),
                    ..
                } => Some(key.id().unwrap()),
                _ => None,
            }
        }
        _ => None,
    });
    let change = rtk_proto::ControllerStatementBody::ControllerChange {
        base_version: 2,
        change: rtk_proto::ControllerSetChange::RemoveKey(added.unwrap()),
        proposed_at: pki.now(),
    };
    let change = common::consent::as_it_reads(&author, change);
    common::consent::submits(&author, &a, change).await;
    reader.endpoint.sync_member_identities(&b).await.unwrap();

    let held = async || {
        let info = reader.endpoint.space_info(space).await;
        info.unwrap().agents_held
    };
    assert!(held().await, "the reader knows that something is missing");
    let asked = reader.endpoint.request_state_confirmations().await.unwrap();
    assert!(!asked.is_empty());
    eventually(&reader.endpoint, || async { !held().await }).await;
    assert_eq!(decision().await, Some((2, DerivativeValue::Allow)));
    a.close().await;
    b.close().await;
}

/// A later relaxation cannot authorize an earlier reply, or hide one
/// already permitted by its predecessor (§6.7, §12.9).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quote_authority_is_the_decision_before_the_reply_even_after_restart() {
    use rtk_env::{Clock, ManualClock, SystemClock};
    use rtk_proto::{
        ControllerStatementBody, DerivativePolicy, Excerpt, Payload, Quote, SealedBody, TextPayload,
    };
    use rtk_sdk::{Compose, Quoted, ReplyState};
    use rtk_types::{Outcome, RequestId};

    // Equal timestamps make sequence the only way to distinguish the decisions.
    let pki = common::Pki::new(std::sync::Arc::new(ManualClock::new(SystemClock.now())));
    let broker = pki.sqlite_broker();
    broker.serve_journal_pages(common::broker::JournalPage::Kept);
    let mut author = Member::enroll(&pki, 5111, PrincipalKind::Human).await;
    let mut peer = common::raw::RawDevice::new(&pki, 5112);
    author
        .endpoint
        .record_principal(peer.facts.clone())
        .await
        .unwrap();
    peer.know(&author.facts);
    broker.register_device(peer.device, peer.signer.verifying_key().unwrap());
    let client = common::consent::online(&broker, &author).await;
    let space = common::shared_space(&pki, &author).await;
    let invitation = author.endpoint.invite(space, peer.principal).await.unwrap();
    let pending = author
        .endpoint
        .admit(peer.offer(&pki, invitation))
        .await
        .unwrap();
    client.wait_accepted(pending.commit, WAIT).await.unwrap();
    peer.join(&pki, &author.endpoint.welcome(pending).await.unwrap());
    accepts_everybody(&author, space).await;

    let thread = author.endpoint.space_info(space).await.unwrap().main_thread;
    let text = |words: &str| {
        Payload::Text(TextPayload {
            text: words.into(),
            supersedes: None,
        })
    };
    let mut source = Compose::new(space, thread, text("original"));
    source.derivative_policy.quote = DerivativeValue::Deny;
    let id = author.endpoint.send(source).await.unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    let target = author.endpoint.sent_ref(id).await.unwrap();
    let template = broker
        .log(space)
        .await
        .into_iter()
        .find(|item| item.annotation.statement.seq == target.seq)
        .unwrap()
        .header
        .statement;

    let device = peer.device;
    let header_for = |n: u8| {
        let mut header = template.clone();
        header.sender_device = device;
        header.request_id = RequestId::from_bytes([n; 16]);
        header.ancestry_digest = rtk_proto::AncestryDigest::root(&space, &header.request_id);
        header.idempotency_key = rtk_proto::IdempotencyKey([n; 16]);
        header
    };

    // The peer writes the same words under the same restriction. The local
    // member can share them but cannot then authorize quoting the peer (§8.8).
    let mut original = SealedBody::new(text("original"), peer.franking());
    original.derivative_policy.quote = DerivativeValue::Deny;
    let sent = peer.seal(&pki, space, header_for(9), &original);
    let accepted: rtk_proto::SendAccepted = broker.sequence_raw(device, sent).await.open().unwrap();
    let other = accepted.annotation.statement.message_ref();
    eventually(&author.endpoint, || async {
        author.endpoint.body(other).await.is_ok()
    })
    .await;
    let shared = author
        .endpoint
        .reshare(
            vec![other],
            [peer.principal].into(),
            RequestId::from_bytes([10; 16]),
            [10; 32],
        )
        .await
        .unwrap()[0];
    client.wait_accepted(shared, WAIT).await.unwrap();
    let copy = author.endpoint.sent_ref(shared).await.unwrap();

    // The ordinary SDK would stop the first quote at send time. Exercise
    // the recipient independently with real MLS messages from the peer.
    let mut quote = async |target, n: u8| {
        let mut body = SealedBody::new(text("reply"), peer.franking());
        body.reply_to = Some(target);
        body.reply_depth = 1;
        let excerpt = Excerpt::Text("original".into());
        body.quote = Some(Quote {
            excerpt_digest: rtk_sdk::excerpt_digest(&excerpt).unwrap(),
            excerpt,
        });
        let send = peer.seal(&pki, space, header_for(n), &body);
        let accepted: rtk_proto::SendAccepted =
            broker.sequence_raw(peer.device, send).await.open().unwrap();
        let reply = accepted.annotation.statement.message_ref();
        eventually(&author.endpoint, || async {
            author
                .endpoint
                .history_entry(reply)
                .await
                .unwrap()
                .is_some()
        })
        .await;
        author
            .endpoint
            .apply_burn_feed(space, vec![], pki.burn_head(space, reply.seq))
            .await
            .unwrap();
        reply
    };
    let relax = async |target, value| {
        let policy = DerivativePolicy {
            quote: value,
            ..Default::default()
        };
        let decision = common::consent::decided(
            &author,
            ControllerStatementBody::DerivativeRelax { target, policy },
        );
        common::consent::submits(&author, &client, decision).await;
        assert!(
            author
                .endpoint
                .publish_derivative_decisions()
                .await
                .unwrap()
        );
        let barrier = author
            .endpoint
            .send_text(space, thread, "after decision".into())
            .await
            .unwrap();
        client.wait_accepted(barrier, WAIT).await.unwrap();
    };
    let hidden = ReplyState::Resolved(Some(Quoted::Hidden(Outcome::QuoteDeniedByAuthor)));
    let visible = ReplyState::Resolved(Some(Quoted::Verified("original".into())));
    let early = quote(target, 11).await;
    assert_eq!(author.endpoint.reply_state(early).await.unwrap(), hidden);
    relax(target, DerivativeValue::WithinSpace).await;
    let allowed = quote(target, 12).await;
    assert_eq!(author.endpoint.reply_state(allowed).await.unwrap(), visible);
    relax(target, DerivativeValue::Allow).await;
    assert_eq!(author.endpoint.reply_state(allowed).await.unwrap(), visible);
    assert_eq!(author.endpoint.reply_state(early).await.unwrap(), hidden);

    relax(copy, DerivativeValue::Allow).await;
    let quoted_copy = quote(copy, 15).await;
    assert_eq!(
        author.endpoint.reply_state(quoted_copy).await.unwrap(),
        hidden
    );

    // A valid withdrawal applies to later quotes only.
    relax(target, DerivativeValue::Deny).await;
    let after_withdrawal = quote(target, 13).await;
    assert_eq!(
        author.endpoint.reply_state(after_withdrawal).await.unwrap(),
        hidden
    );
    // Reopen before the veto. The veto suspends its signing key
    // for the rest of the window, so no later signing is possible.
    relax(target, DerivativeValue::Allow).await;
    // A device can relay a proposal even after its controller window
    // was vetoed. It must not displace the preceding valid decision.
    let body = ControllerStatementBody::DerivativeRelax {
        target,
        policy: DerivativePolicy {
            quote: DerivativeValue::Deny,
            ..Default::default()
        },
    };
    let opposed = rtk_proto::SignedControllerStatement::sign_ed25519(
        rtk_proto::ControllerStatement {
            principal: author.principal,
            signed_at: pki.now(),
            body: body.sealed(&mut rtk_crypto::OsRng).unwrap(),
        },
        &[&common::controller_key(author.principal)],
    )
    .unwrap();
    let proposal = rtk_sdk::proposal_id(&opposed.digest().unwrap());
    let write = author
        .endpoint
        .submit_controller_statement(&client, opposed.clone())
        .await
        .unwrap();
    assert!(matches!(write, rtk_sdk::ControllerWrite::Pending(_)));
    author
        .endpoint
        .veto_as_device(&client, proposal)
        .await
        .unwrap();
    let control = Payload::Control(rtk_proto::ControlPayload::Domain {
        name: "rtk-sdk.derivative-relax".into(),
        body: rtk_codec::to_vec(&opposed).unwrap(),
    });
    let id = author
        .endpoint
        .send(Compose::new(space, thread, control))
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    let after_veto = quote(target, 14).await;
    assert_eq!(
        author.endpoint.reply_state(after_veto).await.unwrap(),
        visible
    );

    client.close().await;
    author.reopen(&pki).await;
    // A restart needs fresh burn evidence before it can show any quote.
    // Refresh only that head, leaving every consent decision on disk.
    author
        .endpoint
        .apply_burn_feed(space, vec![], pki.burn_head(space, after_veto.seq))
        .await
        .unwrap();
    assert_eq!(
        author.endpoint.reply_state(after_veto).await.unwrap(),
        visible
    );
    assert_eq!(
        author.endpoint.reply_state(after_withdrawal).await.unwrap(),
        hidden
    );
    assert_eq!(author.endpoint.reply_state(allowed).await.unwrap(), visible);
    assert_eq!(author.endpoint.reply_state(early).await.unwrap(), hidden);
    assert_eq!(
        author.endpoint.reply_state(quoted_copy).await.unwrap(),
        hidden
    );
}

/// A key outside the software that the author binds and adds to their controllers. What it signs counts
/// only for who read the author's journal.
async fn external_controller(
    pki: &common::Pki,
    author: &Member,
    client: &BrokerClient,
) -> rtk_crypto::SigningKey {
    use rtk_proto::{
        BindingRole, ControllerSetChange, ControllerStatementBody as Body, KeyMaterial, RoleBinding,
    };
    let [working, _] = common::controller_keys(author.principal);
    let external =
        rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Controller);
    let key = KeyMaterial::ExternalEd25519(external.verifying_key());
    let start = pki.now();
    let expiry = start.saturating_add(rtk_types::DurationMs::from_days(1));
    let evidence = rtk_identity::IdentityAttestation::sign_ed25519(
        author.principal,
        key.clone(),
        start,
        expiry,
        &working,
        &external,
        None,
    )
    .unwrap()
    .evidence(None, None);
    let grant = common::consent::as_it_reads(
        author,
        Body::RoleBinding(RoleBinding {
            role: BindingRole::Controller,
            key: key.clone(),
            validity_start: start,
            expiry,
            status_sources: vec![],
        }),
    );
    // PRD §3.9: a deployment that allows such a binding half a day refuses one for a day.
    let parameter = rtk_types::Param::ExternalKeyRoleBindingLifetime;
    let mut strict = rtk_types::SecurityBounds::default();
    strict
        .set(
            parameter,
            rtk_types::defaults::Value::Duration(rtk_types::DurationMs::from_hours(12)),
        )
        .unwrap();
    let hold_to = async |bounds| {
        author
            .endpoint
            .configure_security_bounds(bounds)
            .await
            .unwrap();
    };
    hold_to(strict).await;
    let refused = author
        .endpoint
        .bind_external_key(client, grant.clone(), evidence.clone())
        .await;
    assert_eq!(
        rtk_types::HasOutcome::outcome(&refused.unwrap_err()),
        rtk_types::Outcome::BoundViolated { parameter }
    );
    hold_to(rtk_types::SecurityBounds::default()).await;
    let bound = author.endpoint.bind_external_key(client, grant, evidence);
    assert_eq!(bound.await.unwrap(), rtk_sdk::ControllerWrite::Applied);
    let change = Body::ControllerChange {
        base_version: 1,
        change: ControllerSetChange::AddKey(key),
        proposed_at: pki.now(),
    };
    common::consent::submits(author, client, common::consent::as_it_reads(author, change)).await;
    external
}

/// `body` as the author's working key and that external one sign it.
fn with_external(
    author: &Member,
    external: &rtk_crypto::SigningKey,
    body: rtk_proto::ControllerStatementBody,
) -> rtk_proto::SignedControllerStatement {
    use rtk_proto::Statement;
    let [working, _] = common::controller_keys(author.principal);
    let statement = rtk_proto::ControllerStatement {
        principal: author.principal,
        body,
        signed_at: author.endpoint.now(),
    };
    let signature = external
        .sign(statement.statement_class(), &statement)
        .unwrap();
    let mut signed =
        rtk_proto::SignedControllerStatement::sign_ed25519(statement, &[&working]).unwrap();
    signed.signatures.push((
        rtk_proto::KeyMaterial::ExternalEd25519(external.verifying_key())
            .id()
            .unwrap(),
        rtk_proto::ControllerSignature::Ed25519(signature),
    ));
    signed
}

/// Where the controllers of `member`'s device are, the `external` one among them.
async fn posture_with(
    pki: &common::Pki,
    member: &Member,
    external: &rtk_crypto::SigningKey,
) -> rtk_proto::Signed<rtk_sdk::MemberPosture> {
    let class = rtk_types::EnforcementClass::X0;
    let mut posture = pki.posture(&member.endpoint, 2, class).await.statement;
    posture.controllers.push(rtk_sdk::ControllerLocation {
        key: rtk_proto::KeyMaterial::ExternalEd25519(external.verifying_key()),
        separation: rtk_types::ControllerSeparation::Cc1,
        on_agent_host: false,
    });
    rtk_proto::Signed::sign(posture, &pki.root).unwrap()
}

/// Bob refuses derivatives of what he writes and lets one bridge carry it. Alice read the journal of
/// his controllers, so she can check what they sign as it arrives. The reader, where the bridge runs,
/// has not.
struct Unconfirmed {
    pki: common::Pki,
    broker: common::SqliteBroker,
    bob: Member,
    alice: Member,
    reader: Member,
    b: BrokerClient,
    a: BrokerClient,
    r: BrokerClient,
    external: rtk_crypto::SigningKey,
    /// Where Bob's controllers were before that key: all that who has not read his journal can judge.
    posture: rtk_proto::Signed<rtk_sdk::MemberPosture>,
    space: rtk_types::SpaceId,
}

impl Unconfirmed {
    async fn new(seed: u64) -> Self {
        let new = Self::undecided(seed).await;
        new.publishes(DerivativeValue::Deny).await;
        new.opts_in(true).await;
        for member in [&new.alice, &new.reader] {
            assert_eq!(
                new.holds(member).await,
                (2, DerivativeValue::Deny, true),
                "before anything is widened"
            );
        }
        new
    }

    /// The same before Bob published anything about derivatives.
    async fn undecided(seed: u64) -> Self {
        Self::undecided_by(common::system_pki(), seed).await
    }

    async fn undecided_by(pki: common::Pki, seed: u64) -> Self {
        Self::with_bridge_rule(pki, seed, rtk_types::DurationMs::from_days(7)).await
    }

    async fn with_bridge_rule(
        pki: common::Pki,
        seed: u64,
        lifetime: rtk_types::DurationMs,
    ) -> Self {
        let broker = pki.sqlite_broker();
        broker.serve_journal_pages(common::broker::JournalPage::Kept);
        let opts_in = rtk_proto::ConsentRule::new(
            rtk_proto::ConsentSubject::ViaBridge,
            rtk_proto::ConsentAction::Derivatives,
            rtk_proto::ConsentDecision::Allow,
            None,
            rtk_proto::ConsentScope::Global,
            Some(pki.now().saturating_add(lifetime)),
            false,
            Some(rtk_proto::BridgeTarget::Attachment(BRIDGE)),
            None,
        );
        let human = PrincipalKind::Human;
        let bob = Member::enroll_with_rule(&pki, seed, human, opts_in.unwrap()).await;
        let alice = Member::enroll(&pki, seed + 1, human).await;
        let reader = Member::enroll(&pki, seed + 2, human).await;
        common::introduce(&bob, &alice).await;
        common::introduce(&bob, &reader).await;
        common::introduce(&alice, &reader).await;
        let b = common::consent::online(&broker, &bob).await;
        let a = common::consent::online(&broker, &alice).await;
        let r = common::consent::online(&broker, &reader).await;
        // He shares no space yet, so his device tells nobody of it.
        let external = external_controller(&pki, &bob, &b).await;
        let before = bob.endpoint.posture(bob.device).await.unwrap().unwrap();
        let posture = posture_with(&pki, &bob, &external).await;
        bob.endpoint.record_posture(posture).await.unwrap();
        let template = pki.template(rtk_policy::SpaceTemplate::Team);
        let created = bob.endpoint.create_space(template, SpaceKind::Group);
        let space = created.await.unwrap();
        join(&pki, &bob, &b, &alice, space).await;
        join(&pki, &bob, &b, &reader, space).await;
        accepts_everybody(&bob, space).await;
        alice.endpoint.sync_member_identities(&a).await.unwrap();
        Unconfirmed {
            pki,
            broker,
            bob,
            alice,
            reader,
            b,
            a,
            r,
            external,
            posture: before,
            space,
        }
    }

    /// Everybody has read what Bob sent as `id`.
    async fn arrives(&self, id: rtk_sdk::OutboxId) {
        let seq = self.b.wait_accepted(id, WAIT).await.unwrap();
        self.read_through(seq).await;
    }

    async fn read_through(&self, seq: rtk_types::Seq) {
        for member in [&self.bob, &self.alice, &self.reader] {
            eventually(&member.endpoint, || async {
                let info = member.endpoint.space_info(self.space).await.unwrap();
                info.cursor >= seq
            })
            .await;
        }
    }

    async fn publishes(&self, value: DerivativeValue) {
        let endpoint = &self.bob.endpoint;
        let sent = endpoint.publish_derivative_consent(self.space, value).await;
        self.arrives(sent.unwrap()).await;
    }

    /// Bob lets the bridge carry what he writes, or takes that back.
    async fn opts_in(&self, opted: bool) {
        let bridge = rtk_sdk::BridgeCandidate::new(BRIDGE, "slack".into(), "acme");
        let named = Vec::from_iter(opted.then_some(bridge));
        let sent = self.bob.endpoint.sync_bridge_consent(self.space, named);
        self.arrives(sent.await.unwrap().expect("a change")).await;
    }

    /// What Bob's controllers sign to widen the decision in force to `value`.
    async fn signs(&self, value: DerivativeValue) -> rtk_proto::SignedControllerStatement {
        let body = self.bob.endpoint.derivative_widening(self.space, value);
        with_external(&self.bob, &self.external, body.await.unwrap())
    }

    async fn widens(&self, value: DerivativeValue) {
        let signed = self.signs(value).await;
        let sent = self.bob.endpoint.widen_derivative_consent(signed).await;
        self.arrives(sent.unwrap()).await;
    }

    /// A device of Bob's publishes what an honest one would not, with `decision` as a widening, and
    /// everybody refuses it. Everything such a publication says is written here.
    async fn is_refused(
        &self,
        cg: u64,
        value: DerivativeValue,
        bridged: bool,
        decision: impl Into<Option<rtk_proto::SignedControllerStatement>>,
    ) -> rtk_types::Outcome {
        self.is_refused_where(true, cg, value, bridged, decision)
            .await
    }

    /// The same, where the header `says` or not that it takes something away.
    async fn is_refused_where(
        &self,
        says: bool,
        cg: u64,
        value: DerivativeValue,
        bridged: bool,
        decision: impl Into<Option<rtk_proto::SignedControllerStatement>>,
    ) -> rtk_types::Outcome {
        let projection = rtk_policy::ConsentProjection {
            principal: self.bob.principal,
            space: self.space,
            cg,
            value,
            bridge_attachments: bridged.then_some(BRIDGE).into_iter().collect(),
            published_at: self.bob.endpoint.now(),
            bridge_threads: Default::default(),
        };
        self.is_refused_as(says, projection, decision).await
    }

    async fn is_refused_as(
        &self,
        says: bool,
        projection: rtk_policy::ConsentProjection,
        decision: impl Into<Option<rtk_proto::SignedControllerStatement>>,
    ) -> rtk_types::Outcome {
        let endpoint = &self.bob.endpoint;
        let (name, body) = match decision.into() {
            Some(decision) => (
                "rtk-sdk.derivative-widening",
                rtk_codec::to_vec(&Widening {
                    projection,
                    decision,
                    takes_back: says,
                }),
            ),
            None => ("rtk-sdk.derivative-consent", rtk_codec::to_vec(&projection)),
        };
        let thread = endpoint.space_info(self.space).await.unwrap().main_thread;
        let control = rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
            name: name.into(),
            body: body.unwrap(),
        });
        let compose = rtk_sdk::Compose::new(self.space, thread, control);
        let sent = endpoint.send(compose).await.unwrap();
        let refused = self.b.wait_accepted(sent, WAIT).await.unwrap_err();
        let text = endpoint.send_text(self.space, thread, "after it".into());
        self.arrives(text.await.unwrap()).await;
        rtk_types::HasOutcome::outcome(&refused)
    }

    async fn decision(&self, member: &Member) -> rtk_policy::ConsentProjection {
        let author = self.bob.principal;
        let endpoint = &member.endpoint;
        let held = endpoint.consent_projections(self.space, [author].into());
        let day = rtk_types::DurationMs::from_days(1);
        let held = held.await.unwrap();
        held.fresh(author, self.space, endpoint.now(), day)
            .expect("a decision")
            .clone()
    }

    /// The generation, the general decision, and whether a bridge may carry on what Bob writes: that
    /// answer is the one a bridge asks for before it posts anything.
    async fn holds(&self, member: &Member) -> (u64, DerivativeValue, bool) {
        let held = self.decision(member).await;
        let endpoint = &member.endpoint;
        let policy = rtk_proto::DerivativePolicy {
            bridge_platforms: ["slack".to_owned()].into(),
            ..Default::default()
        };
        let author = self.bob.principal;
        let projections = endpoint.consent_projections(self.space, [author].into());
        let crosses = rtk_policy::evaluate_derivative_export_kind(
            endpoint.now(),
            author,
            self.space,
            &policy,
            &projections.await.unwrap(),
            rtk_policy::DerivativeKind::Bridge {
                platform: "slack".into(),
                thread: None,
            },
            Some(BRIDGE),
            rtk_types::defaults::CONSENT_FRESHNESS,
        );
        // One that ran out is an error, and lets nothing across either.
        let crosses = crosses.is_ok_and(|may| may == rtk_policy::DerivativeExportDecision::Allowed);
        (held.cg, held.value, crosses)
    }

    /// The reader reads the journal, and now holds what Alice does, who could check everything in order.
    async fn agrees_once_read(&self, expected: (u64, DerivativeValue, bool)) {
        let synced = self.reader.endpoint.sync_member_identities(&self.r).await;
        synced.unwrap();
        assert_eq!(self.holds(&self.alice).await, expected);
        self.same_everywhere(&self.reader).await;
    }

    async fn same_everywhere(&self, other: &Member) {
        let expected = self.decision(&self.alice).await;
        assert_eq!(self.decision(&self.bob).await, expected);
        assert_eq!(self.decision(other).await, expected);
    }

    /// Bob admits somebody. Everybody states what it holds at the new epoch, and nobody contradicts.
    async fn admits(&self, seed: u64) -> (Member, BrokerClient) {
        let newcomer = Member::enroll(&self.pki, seed, PrincipalKind::Human).await;
        for member in [&self.alice, &self.reader] {
            common::introduce(member, &newcomer).await;
        }
        let (bob, new) = (&self.bob.endpoint, &newcomer.endpoint);
        new.record_principal(self.bob.facts.clone()).await.unwrap();
        new.record_posture(self.posture.clone()).await.unwrap();
        bob.record_principal(newcomer.facts.clone()).await.unwrap();
        let posture = new.posture(newcomer.device).await.unwrap().unwrap();
        bob.record_posture(posture).await.unwrap();
        let n = common::consent::online(&self.broker, &newcomer).await;
        join(&self.pki, &self.bob, &self.b, &newcomer, self.space).await;
        accepts_everybody(&self.bob, self.space).await;
        let thread = self.bob.endpoint.space_info(self.space).await.unwrap();
        let text = self
            .bob
            .endpoint
            .send_text(self.space, thread.main_thread, "welcome".into())
            .await;
        self.arrives(text.unwrap()).await;
        for member in [&self.bob, &self.alice, &self.reader, &newcomer] {
            eventually(&member.endpoint, || async {
                let stands = member.endpoint.state_confirmation(self.space).await;
                stands.unwrap() == rtk_sdk::StateConfirmation::Confirmed
            })
            .await;
            let info = member.endpoint.space_info(self.space).await.unwrap();
            assert_eq!(info.state, SpaceState::Active);
        }
        (newcomer, n)
    }

    /// Bob links a phone and lets it into the space. It cannot check what that key signs, and its own
    /// manifest opts in to no bridge.
    async fn links(&mut self, seed: u64) -> (Member, BrokerClient) {
        let phone = self.bob.link_device(&self.pki, seed).await;
        common::introduce(&self.reader, &phone).await;
        // Alice and the laptop know of that key, the phone does not.
        let posture = posture_with(&self.pki, &phone, &self.external).await;
        let (alice, new) = (&self.alice.endpoint, &phone.endpoint);
        alice.record_principal(phone.facts.clone()).await.unwrap();
        new.record_principal(self.alice.facts.clone())
            .await
            .unwrap();
        for endpoint in [alice, &self.bob.endpoint] {
            endpoint.record_posture(posture.clone()).await.unwrap();
        }
        let theirs = alice.posture(self.alice.device).await.unwrap().unwrap();
        for posture in [theirs, self.posture.clone()] {
            new.record_posture(posture).await.unwrap();
        }
        let p = common::consent::online(&self.broker, &phone).await;
        join(&self.pki, &self.bob, &self.b, &phone, self.space).await;
        accepts_everybody(&self.bob, self.space).await;
        accepts_everybody(&phone, self.space).await;
        (phone, p)
    }

    /// Bob's phone has read what he sent, and what it sent as `id` has arrived everywhere.
    async fn phone_sent(&self, phone: &Member, p: &BrokerClient, id: rtk_sdk::OutboxId) {
        let seq = p.wait_accepted(id, WAIT).await.unwrap();
        self.read_through(seq).await;
        self.phone_read(phone).await;
    }

    async fn phone_read(&self, phone: &Member) {
        let seq = self.bob.endpoint.space_info(self.space).await.unwrap();
        eventually(&phone.endpoint, || async {
            let info = phone.endpoint.space_info(self.space).await.unwrap();
            info.cursor >= seq.cursor
        })
        .await;
    }

    async fn close(self) {
        for client in [self.a, self.b, self.r] {
            client.close().await;
        }
    }
}

/// Bob's controllers widen his decision, and he takes the bridge's permission back. Whoever cannot
/// check the widening yet takes that back all the same, at once and for good (§4.5, §12.9).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bridge_is_withdrawn_where_the_widening_before_it_cannot_be_checked_yet() {
    let mut t = Unconfirmed::new(5101).await;
    t.widens(DerivativeValue::WithinSpace).await;
    assert_eq!(t.holds(&t.reader).await, (3, DerivativeValue::Deny, true));
    t.opts_in(false).await;
    assert_eq!(t.holds(&t.reader).await, (4, DerivativeValue::Deny, false));
    t.r.close().await;
    t.reader.reopen(&t.pki).await;
    t.r = common::consent::online(&t.broker, &t.reader).await;
    assert_eq!(t.holds(&t.reader).await, (4, DerivativeValue::Deny, false));
    let (early, e) = t.admits(5104).await;
    assert_eq!(t.holds(&t.reader).await, (4, DerivativeValue::Deny, false));
    let expected = (4, DerivativeValue::WithinSpace, false);
    t.agrees_once_read(expected).await;
    let (late, l) = t.admits(5105).await;
    assert_eq!(t.holds(&t.reader).await, expected);
    for (newcomer, client) in [(early, e), (late, l)] {
        assert!(!t.holds(&newcomer).await.2, "nor for who came later");
        let synced = newcomer.endpoint.sync_member_identities(&client).await;
        synced.unwrap();
        t.same_everywhere(&newcomer).await;
        client.close().await;
    }
    t.close().await;
}

/// He opts in again before the reader can check the widening: that belongs to the wider decision, so
/// nothing crosses there until it is checked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bridge_returns_only_with_the_decision_it_was_added_to() {
    let t = Unconfirmed::new(5111).await;
    t.widens(DerivativeValue::WithinSpace).await;
    t.opts_in(false).await;
    t.opts_in(true).await;
    assert_eq!(t.holds(&t.reader).await, (5, DerivativeValue::Deny, false));
    t.agrees_once_read((5, DerivativeValue::WithinSpace, true))
        .await;
    t.close().await;
}

/// The same decision published again has no signature of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_renewal_waits_for_the_widening_it_renews() {
    let t = Unconfirmed::new(5121).await;
    t.widens(DerivativeValue::Allow).await;
    t.publishes(DerivativeValue::Allow).await;
    assert_eq!(t.holds(&t.reader).await, (4, DerivativeValue::Deny, true));
    let (_, n) = t.admits(5124).await;
    t.agrees_once_read((4, DerivativeValue::Allow, true)).await;
    // Whoever checked it keeps it through every further renewal.
    t.publishes(DerivativeValue::Allow).await;
    assert_eq!(t.holds(&t.reader).await, (5, DerivativeValue::Allow, true));
    t.same_everywhere(&t.reader).await;
    n.close().await;
    t.close().await;
}

/// The key that signed a widening leaves Bob's controllers. Whoever confirmed the widening before keeps it
/// through what he publishes later.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_confirmed_widening_stands_after_its_controller_left() {
    let t = Unconfirmed::new(5171).await;
    t.widens(DerivativeValue::Allow).await;
    let key = rtk_proto::KeyMaterial::ExternalEd25519(t.external.verifying_key());
    let change = rtk_proto::ControllerStatementBody::ControllerChange {
        base_version: 2,
        change: rtk_proto::ControllerSetChange::RemoveKey(key.id().unwrap()),
        proposed_at: t.pki.now(),
    };
    let change = common::consent::as_it_reads(&t.bob, change);
    common::consent::submits(&t.bob, &t.b, change).await;
    t.alice.endpoint.sync_member_identities(&t.a).await.unwrap();
    t.publishes(DerivativeValue::Allow).await;
    for member in [&t.bob, &t.alice] {
        assert_eq!(t.holds(member).await, (4, DerivativeValue::Allow, true));
    }

    let class = rtk_types::EnforcementClass::X0;
    let posture = t.pki.posture(&t.bob.endpoint, 3, class).await;
    t.bob.endpoint.record_posture(posture).await.unwrap();
    // Somebody new cannot confirm it any more, and holds less than the others until Bob decides anew.
    let (newcomer, n) = t.admits(5174).await;
    newcomer.endpoint.sync_member_identities(&n).await.unwrap();
    assert_eq!(t.holds(&newcomer).await, (4, DerivativeValue::Deny, true));
    n.close().await;

    // Alice leaves the space, Bob publishes it again, and she is handed the state when she returns.
    let removal = t.bob.endpoint.remove_device(t.space, t.alice.device);
    let removal = removal.await.unwrap();
    t.b.wait_accepted(removal, WAIT).await.unwrap();
    eventually(&t.alice.endpoint, || async {
        let info = t.alice.endpoint.space_info(t.space).await.unwrap();
        info.state == SpaceState::Removed
    })
    .await;
    t.a.close().await;
    let again = t
        .bob
        .endpoint
        .publish_derivative_consent(t.space, DerivativeValue::Allow);
    t.b.wait_accepted(again.await.unwrap(), WAIT).await.unwrap();
    join(&t.pki, &t.bob, &t.b, &t.alice, t.space).await;
    let a = common::consent::online(&t.broker, &t.alice).await;
    let t = Unconfirmed { a, ..t };
    for member in [&t.bob, &t.alice] {
        assert_eq!(t.holds(member).await, (5, DerivativeValue::Allow, true));
    }
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_widenings_and_a_withdrawn_bridge_end_alike_for_a_member_that_checks_them_later() {
    let t = Unconfirmed::new(5131).await;
    t.widens(DerivativeValue::WithinSpace).await;
    t.widens(DerivativeValue::Allow).await;
    assert_eq!(t.holds(&t.reader).await, (4, DerivativeValue::Deny, true));
    t.opts_in(false).await;
    assert_eq!(t.holds(&t.reader).await, (5, DerivativeValue::Deny, false));
    let (_, n) = t.admits(5134).await;
    t.agrees_once_read((5, DerivativeValue::Allow, false)).await;
    n.close().await;
    t.close().await;
}

/// Bob takes back part of what his controllers opened, then all of it. The reader never holds more than
/// what is left, before it can check the widening and after.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unchecked_widening_never_outlives_a_withdrawal_of_the_general_decision() {
    let t = Unconfirmed::new(5141).await;
    t.widens(DerivativeValue::Allow).await;
    t.publishes(DerivativeValue::WithinSpace).await;
    assert_eq!(t.holds(&t.reader).await, (4, DerivativeValue::Deny, true));
    t.agrees_once_read((4, DerivativeValue::WithinSpace, true))
        .await;
    t.close().await;

    let t = Unconfirmed::new(5151).await;
    t.widens(DerivativeValue::Allow).await;
    t.publishes(DerivativeValue::Deny).await;
    assert_eq!(t.holds(&t.reader).await, (4, DerivativeValue::Deny, true));
    t.agrees_once_read((4, DerivativeValue::Deny, true)).await;
    t.close().await;
}

/// A device of Bob's publishes a wider decision under a generation his controllers did not sign it for, and
/// it names no bridge. The wider part counts nowhere, and the bridge is taken back everywhere if its header
/// says that it takes something away. If not, it stays everywhere: who has only the header cannot know.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_publication_still_takes_a_bridge_away() {
    for (seed, says) in [(5161, true), (5166, false)] {
        let t = Unconfirmed::new(seed).await;
        let allow = t.signs(DerivativeValue::Allow).await;
        // It was signed for the third.
        let outcome = t.is_refused_where(says, 4, DerivativeValue::Allow, false, allow);
        assert_eq!(outcome.await, rtk_types::Outcome::CasConflict);
        for member in [&t.bob, &t.alice, &t.reader] {
            assert_eq!(t.holds(member).await, (4, DerivativeValue::Deny, !says));
        }
        t.close().await;
    }
}

/// What is refused can take something away, and adds nothing: not the bridge it names beside a decision
/// that is no wider, and nothing at all of an author who published nothing before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_publication_adds_nothing() {
    let t = Unconfirmed::new(5201).await;
    t.opts_in(false).await;
    let decision = t.signs(DerivativeValue::Allow).await;
    let outcome = t.is_refused(4, DerivativeValue::Deny, true, decision).await;
    assert_eq!(outcome, rtk_types::Outcome::CasConflict);
    for member in [&t.bob, &t.alice, &t.reader] {
        assert_eq!(t.holds(member).await, (4, DerivativeValue::Deny, false));
    }
    t.close().await;

    let t = Unconfirmed::undecided(5211).await;
    let outcome = t.is_refused(0, DerivativeValue::Allow, true, None).await;
    assert_eq!(outcome, rtk_types::Outcome::PolicyDenied);
    let (newcomer, n) = t.admits(5214).await;
    for member in [&t.bob, &t.alice, &t.reader, &newcomer] {
        let author = t.bob.principal;
        let held = member
            .endpoint
            .consent_projections(t.space, [author].into());
        assert_eq!(held.await.unwrap().highest_cg(author, t.space), None);
    }
    n.close().await;
    t.close().await;
}

/// The same for the general decision: what is refused for its form takes back what it no longer allows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_publication_still_narrows_the_general_decision() {
    let t = Unconfirmed::undecided(5221).await;
    t.publishes(DerivativeValue::Allow).await;
    let body = rtk_proto::ControllerStatementBody::DerivativeLoosen {
        space: t.space,
        base: 1,
        value: DerivativeValue::Deny,
    };
    let decision = with_external(&t.bob, &t.external, body);
    // It was signed for the second.
    let outcome = t
        .is_refused(3, DerivativeValue::Deny, false, decision)
        .await;
    assert_eq!(outcome, rtk_types::Outcome::CasConflict);
    for member in [&t.bob, &t.alice, &t.reader] {
        assert_eq!(t.holds(member).await, (3, DerivativeValue::Deny, false));
    }
    t.close().await;
}

/// A phone can still take back the widening it cannot confirm.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_phone_can_take_back_an_unconfirmed_widening() {
    let mut t = Unconfirmed::new(5181).await;
    let (phone, p) = t.links(5184).await;
    t.widens(DerivativeValue::WithinSpace).await;
    t.opts_in(false).await;
    t.phone_read(&phone).await;
    assert_eq!(t.holds(&phone).await, (4, DerivativeValue::Deny, false));
    let endpoint = &phone.endpoint;
    let closed = endpoint.publish_derivative_consent(t.space, DerivativeValue::Deny);
    t.phone_sent(&phone, &p, closed.await.unwrap()).await;
    for member in [&t.alice, &t.bob, &phone] {
        assert_eq!(t.holds(member).await, (5, DerivativeValue::Deny, false));
    }
    p.close().await;
    t.close().await;
}

/// The phone's manifest opts in to no bridge, so it takes the permission back by itself: that, and not the
/// widening it cannot check. It does so too where it holds no such permission and others do.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_phone_that_cannot_check_a_widening_takes_back_the_bridge_and_nothing_else() {
    for (seed, returned) in [(5191, false), (5201, true)] {
        let mut t = Unconfirmed::new(seed).await;
        let (phone, p) = t.links(seed + 3).await;
        t.widens(DerivativeValue::WithinSpace).await;
        if returned {
            t.opts_in(false).await;
            t.opts_in(true).await;
        }
        t.phone_read(&phone).await;
        let cg = if returned { 5 } else { 3 };
        assert_eq!(
            t.holds(&phone).await,
            (cg, DerivativeValue::Deny, !returned)
        );
        let sent = phone.endpoint.sync_bridge_consent(t.space, vec![]);
        let sent = sent.await.unwrap().expect("a withdrawal");
        t.phone_sent(&phone, &p, sent).await;
        for member in [&t.alice, &t.bob] {
            let expected = (cg + 1, DerivativeValue::WithinSpace, false);
            assert_eq!(t.holds(member).await, expected);
        }
        let sent = phone.endpoint.sync_bridge_consent(t.space, vec![]).await;
        assert_eq!(sent.unwrap(), None, "said once");
        p.close().await;
        t.close().await;
    }
}

/// The phone runs its renewal round before bridge sync. Neither the expired opt-in on the
/// laptop nor the phone's general consent can reopen the bridge.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_phone_without_an_opt_in_cannot_renew_an_expired_bridge() {
    let clock = common::OffClock::default();
    let pki = common::Pki::new(std::sync::Arc::new(clock.clone()));
    let mut t =
        Unconfirmed::with_bridge_rule(pki, 5301, rtk_types::DurationMs::from_mins(20)).await;
    t.publishes(DerivativeValue::Deny).await;
    t.opts_in(true).await;
    let (phone, p) = t.links(5304).await;
    t.widens(DerivativeValue::Allow).await;
    t.phone_read(&phone).await;
    assert_eq!(t.holds(&phone).await, (3, DerivativeValue::Deny, true));
    assert_eq!(t.holds(&t.alice).await, (3, DerivativeValue::Allow, true));
    t.b.close().await;
    clock.advance(rtk_types::DurationMs::from_mins(65));
    let renewed = phone.endpoint.renew_derivative_consent(&p).await.unwrap();
    // Wait for a later message from the same device before checking what the bridge can send.
    let thread = phone
        .endpoint
        .space_info(t.space)
        .await
        .unwrap()
        .main_thread;
    let after = phone
        .endpoint
        .send_text(t.space, thread, "after renewal".into())
        .await
        .unwrap();
    let seq = p.wait_accepted(after, WAIT).await.unwrap();
    t.b = common::consent::online(&t.broker, &t.bob).await;
    t.read_through(seq).await;
    assert_eq!(t.holds(&t.alice).await, (3, DerivativeValue::Allow, false));
    assert!(!renewed);
    assert!(!t.bob.endpoint.renew_derivative_consent(&t.b).await.unwrap());
    p.close().await;
    t.close().await;
}

/// While the phone is away, the laptop renews with its live opt-in. The phone carries its
/// lost withdrawal without taking back the widening it cannot check.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_phone_that_cannot_check_a_widening_carries_only_the_lost_withdrawal() {
    let clock = common::OffClock::default();
    let pki = common::Pki::new(std::sync::Arc::new(clock.clone()));
    let mut t = Unconfirmed::undecided_by(pki, 5211).await;
    t.publishes(DerivativeValue::Deny).await;
    t.opts_in(true).await;
    let (phone, p) = t.links(5214).await;
    t.widens(DerivativeValue::Allow).await;
    t.phone_read(&phone).await;
    p.close().await;
    let lost = phone.endpoint.sync_bridge_consent(t.space, vec![]);
    lost.await.unwrap().expect("a withdrawal");
    clock.advance(rtk_types::DurationMs::from_mins(31));
    eventually(&t.bob.endpoint, || async {
        t.bob.endpoint.renew_derivative_consent(&t.b).await.unwrap()
    })
    .await;
    eventually(&t.alice.endpoint, || async {
        t.holds(&t.alice).await == (4, DerivativeValue::Allow, true)
    })
    .await;
    let p = common::consent::online(&t.broker, &phone).await;
    eventually(&t.alice.endpoint, || async { !t.holds(&t.alice).await.2 }).await;
    // Whatever the two publish again has its place once each of them has said something after it.
    for (member, client) in [(&t.bob, &t.b), (&phone, &p)] {
        for text in ["one", "two"] {
            let thread = member.endpoint.space_info(t.space).await.unwrap();
            let sent = member
                .endpoint
                .send_text(t.space, thread.main_thread, text.into());
            let seq = client.wait_accepted(sent.await.unwrap(), WAIT).await;
            t.read_through(seq.unwrap()).await;
            t.phone_read(&phone).await;
        }
    }
    for member in [&t.alice, &t.bob] {
        let (_, value, bridged) = t.holds(member).await;
        assert_eq!((value, bridged), (DerivativeValue::Allow, false));
    }
    p.close().await;
    t.close().await;
}

/// All that Bob ever published is that a bridge may carry what he writes, which leaves the rest at the
/// default. Then his controllers allow everything, and that counts only for whoever can check it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_first_general_decision_that_is_signed_waits_for_its_confirmation() {
    let t = Unconfirmed::undecided(5231).await;
    t.opts_in(true).await;
    t.widens(DerivativeValue::Allow).await;
    let expected = (2, DerivativeValue::WithinSpace, true);
    assert_eq!(t.holds(&t.reader).await, expected);
    let (_, n) = t.admits(5234).await;
    assert_eq!(t.holds(&t.reader).await, expected);
    t.agrees_once_read((2, DerivativeValue::Allow, true)).await;
    n.close().await;
    t.close().await;
}

/// The bridge's permission ran out. A decision that widens nothing for anybody, whether its controllers
/// signed something else or just that, does not renew it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_signed_publication_that_widens_nothing_renews_nothing() {
    for (seed, signed) in [
        (5241, DerivativeValue::WithinSpace),
        (5251, DerivativeValue::Deny),
    ] {
        let clock = common::OffClock::default();
        let pki = common::Pki::new(std::sync::Arc::new(clock.clone()));
        let t = Unconfirmed::undecided_by(pki, seed).await;
        t.publishes(DerivativeValue::Deny).await;
        t.opts_in(true).await;
        let body = rtk_proto::ControllerStatementBody::DerivativeLoosen {
            space: t.space,
            base: 2,
            value: signed,
        };
        let decision = with_external(&t.bob, &t.external, body);
        let said = t.decision(&t.reader).await.published_at;
        clock.advance(rtk_types::DurationMs::from_hours(2));
        let outcome = t.is_refused(3, DerivativeValue::Deny, true, decision).await;
        assert_eq!(outcome, rtk_types::Outcome::CasConflict);
        for member in [&t.bob, &t.alice, &t.reader] {
            let held = t.decision(member).await;
            assert_eq!((held.cg, held.value), (3, DerivativeValue::Deny));
            assert_eq!(held.published_at, said, "no younger than Bob said it");
            assert!(!t.holds(member).await.2);
        }
        t.close().await;
    }
}

/// A single signature cannot authorize Allow or prevent a later, properly signed WithinSpace.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_smaller_widening_counts_on_its_own_signatures() {
    let t = Unconfirmed::new(5261).await;
    let mut signed = t.signs(DerivativeValue::Allow).await;
    signed.signatures.truncate(1);
    let refused = t.is_refused(3, DerivativeValue::Allow, true, signed).await;
    assert_eq!(refused, rtk_types::Outcome::CasConflict);
    assert_eq!(t.holds(&t.bob).await, (3, DerivativeValue::Deny, true));
    t.widens(DerivativeValue::WithinSpace).await;
    assert_eq!(t.holds(&t.reader).await, (4, DerivativeValue::Deny, true));
    t.agrees_once_read((4, DerivativeValue::WithinSpace, true))
        .await;
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unsigned_allow_cannot_renew_an_unconfirmed_decision() {
    use rtk_types::{HasOutcome, Outcome};
    let mut t = Unconfirmed::new(5271).await;
    let (phone, p) = t.links(5274).await;
    t.widens(DerivativeValue::Allow).await;
    t.phone_read(&phone).await;
    let asked = phone
        .endpoint
        .publish_derivative_consent(t.space, DerivativeValue::Allow)
        .await;
    let policy = phone
        .endpoint
        .default_derivative_policy(t.space, None)
        .await
        .unwrap();
    assert_eq!(policy.project, DerivativeValue::Deny);
    assert_eq!(asked.unwrap_err().outcome(), Outcome::CeremonyRequired);
    p.close().await;
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_signed_widening_keeps_the_bridge_that_returned_on_another_device() {
    let mut t = Unconfirmed::new(5281).await;
    let (phone, p) = t.links(5284).await;
    t.widens(DerivativeValue::WithinSpace).await;
    t.opts_in(false).await;
    t.opts_in(true).await;
    t.phone_read(&phone).await;
    assert_eq!(t.holds(&phone).await, (5, DerivativeValue::Deny, false));
    assert_eq!(
        t.holds(&t.bob).await,
        (5, DerivativeValue::WithinSpace, true)
    );
    let body = phone
        .endpoint
        .derivative_widening(t.space, DerivativeValue::Allow)
        .await
        .unwrap();
    let signed = common::consent::as_it_reads(&phone, body);
    let sent = phone
        .endpoint
        .widen_derivative_consent(signed)
        .await
        .unwrap();
    t.phone_sent(&phone, &p, sent).await;
    for member in [&phone, &t.bob, &t.alice] {
        assert_eq!(t.holds(member).await, (6, DerivativeValue::Allow, true));
    }
    p.close().await;
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_offline_bridge_withdrawal_survives_a_general_refusal() {
    let mut t = Unconfirmed::undecided(5291).await;
    t.publishes(DerivativeValue::Allow).await;
    t.opts_in(true).await;
    let (phone, p) = t.links(5294).await;
    assert_eq!(t.holds(&phone).await, (2, DerivativeValue::Allow, true));
    t.b.close().await;
    let laptop = &t.bob.endpoint;
    let renewal = laptop
        .publish_derivative_consent(t.space, DerivativeValue::Allow)
        .await
        .unwrap();
    let withdrawal = laptop
        .sync_bridge_consent(t.space, vec![])
        .await
        .unwrap()
        .unwrap();
    let deny = phone
        .endpoint
        .publish_derivative_consent(t.space, DerivativeValue::Deny)
        .await
        .unwrap();
    p.wait_accepted(deny, WAIT).await.unwrap();
    t.b = common::consent::online(&t.broker, &t.bob).await;
    for id in [renewal, withdrawal] {
        t.b.wait_accepted(id, WAIT).await.unwrap_err();
    }
    for member in [&t.alice, &t.bob, &phone, &t.reader] {
        eventually(&member.endpoint, || async {
            t.holds(member).await == (5, DerivativeValue::Deny, false)
        })
        .await;
    }
    p.close().await;
    t.close().await;
}

/// Bob allowed everything, which his phone cannot check: there it is still refused. While the phone is
/// away, Bob's controllers sign there that his messages may stay in the space, which takes back a part of
/// what he allowed. The laptop renews the same decision meanwhile and gets the generation. What the phone's
/// signed decision takes back ends in force all the same, and what it grants does not, whether the phone
/// reads of the renewal before it sends or the decision has left it by then. What the phone writes after
/// that goes out.
async fn a_signed_decision_loses_its_generation(seed: u64, left: Left) {
    let clock = common::OffClock::default();
    let pki = common::Pki::new(std::sync::Arc::new(clock.clone()));
    let mut t = Unconfirmed::undecided_by(pki, seed).await;
    t.publishes(DerivativeValue::Deny).await;
    let (phone, p) = t.links(seed + 3).await;
    t.widens(DerivativeValue::Allow).await;
    t.phone_read(&phone).await;
    p.close().await;
    let narrower = DerivativeValue::WithinSpace;
    let body = phone.endpoint.derivative_widening(t.space, narrower).await;
    let signed = common::consent::as_it_reads(&phone, body.unwrap());
    let lost = phone.endpoint.widen_derivative_consent(signed).await;
    let lost = lost.unwrap();
    let sealed = match left {
        Left::No => Vec::new(),
        Left::Arrives | Left::Unanswered => phone.endpoint.outbox_batch(1).await.unwrap(),
    };
    clock.advance(rtk_types::DurationMs::from_mins(31));
    eventually(&t.bob.endpoint, || async {
        t.bob.endpoint.renew_derivative_consent(&t.b).await.unwrap()
    })
    .await;
    eventually(&t.alice.endpoint, || async {
        t.holds(&t.alice).await == (3, DerivativeValue::Allow, false)
    })
    .await;
    let arrives = matches!(left, Left::Arrives);
    for (_, message) in sealed.into_iter().filter(|_| arrives) {
        let taken = t.broker.sequence_raw(phone.device, message).await;
        assert!(taken.is::<rtk_proto::SendAccepted>());
    }
    let p = common::consent::online(&t.broker, &phone).await;
    let refused = p.wait_accepted(lost, WAIT).await.unwrap_err();
    let expected = match left {
        Left::No => rtk_types::Outcome::PolicyDenied,
        Left::Arrives | Left::Unanswered => rtk_types::Outcome::CasConflict,
    };
    assert_eq!(rtk_types::HasOutcome::outcome(&refused), expected);
    for member in [&t.alice, &t.bob] {
        eventually(&member.endpoint, || async {
            t.holds(member).await.1 == DerivativeValue::WithinSpace
        })
        .await;
    }
    assert_eq!(t.holds(&phone).await.1, DerivativeValue::Deny);
    let thread = phone
        .endpoint
        .space_info(t.space)
        .await
        .unwrap()
        .main_thread;
    let later = phone.endpoint.send_text(t.space, thread, "later".into());
    p.wait_accepted(later.await.unwrap(), WAIT).await.unwrap();
    p.close().await;
    t.close().await;
}
/// Whether the phone's decision left it before it read of the other, and what the broker did with it.
enum Left {
    No,
    Arrives,
    Unanswered,
}

/// The broker never got the decision, or never said so. The phone cannot know which.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_signed_decision_without_an_answer_holds_nothing_up() {
    a_signed_decision_loses_its_generation(5331, Left::Unanswered).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_signed_decision_that_read_of_another_takes_back_what_it_would_have() {
    a_signed_decision_loses_its_generation(5311, Left::No).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_signed_decision_sequenced_after_another_takes_back_what_it_would_have() {
    a_signed_decision_loses_its_generation(5321, Left::Arrives).await;
}

/// Bob's controllers sign on two devices at once that his decision is widened, on the laptop to
/// everything and on the phone to the space. The phone's comes later. It took nothing back from what Bob
/// had published then, so it takes nothing from what he opened since.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_widening_that_took_nothing_back_narrows_nothing() {
    use rtk_types::{HasOutcome, Outcome};
    let mut t = Unconfirmed::undecided(5331).await;
    t.publishes(DerivativeValue::Deny).await;
    let (phone, p) = t.links(5334).await;
    p.close().await;
    let narrower = DerivativeValue::WithinSpace;
    let body = phone.endpoint.derivative_widening(t.space, narrower).await;
    let signed = common::consent::as_it_reads(&phone, body.unwrap());
    let lost = phone.endpoint.widen_derivative_consent(signed).await;
    let lost = lost.unwrap();
    t.widens(DerivativeValue::Allow).await;
    let p = common::consent::online(&t.broker, &phone).await;
    let refused = p.wait_accepted(lost, WAIT).await.unwrap_err().outcome();
    assert!(matches!(
        refused,
        Outcome::PolicyDenied | Outcome::CasConflict
    ));
    let thread = phone.endpoint.space_info(t.space).await.unwrap();
    let after = (phone.endpoint).send_text(t.space, thread.main_thread, "after it".into());
    t.phone_sent(&phone, &p, after.await.unwrap()).await;
    for member in [&t.alice, &t.bob] {
        assert_eq!(t.holds(member).await, (2, DerivativeValue::Allow, false));
    }
    p.close().await;
    t.close().await;
}

/// The first that Bob says about derivatives carries a time that has not come, so it is refused, and it
/// still takes its generation. What he had said before that and arrives later opens nothing, for whoever
/// joined in between as for the others. What he says next has a generation above both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_first_publication_leaves_its_generation_behind() {
    use rtk_types::Outcome;
    let t = Unconfirmed::undecided(5341).await;
    let later = t.bob.endpoint.now();
    let early = rtk_policy::ConsentProjection {
        principal: t.bob.principal,
        space: t.space,
        cg: 4,
        value: DerivativeValue::Allow,
        bridge_attachments: [BRIDGE].into(),
        published_at: later.saturating_add(rtk_types::DurationMs::from_days(1)),
        bridge_threads: Default::default(),
    };
    let refused = t.is_refused_as(true, early, None).await;
    assert_eq!(refused, Outcome::PolicyDenied);
    let (newcomer, n) = t.admits(5344).await;
    let all = [&t.bob, &t.alice, &t.reader, &newcomer];
    let decided = async |member: &Member| {
        let held = (member.endpoint).consent_projections(t.space, [t.bob.principal].into());
        let day = rtk_types::DurationMs::from_days(1);
        let held = held.await.unwrap();
        held.fresh(t.bob.principal, t.space, member.endpoint.now(), day)
            .map(|held| (held.cg, held.value))
    };

    let delayed = t.is_refused(3, DerivativeValue::Allow, true, None).await;
    assert_eq!(delayed, Outcome::CasConflict);
    let seq = t.bob.endpoint.space_info(t.space).await.unwrap().cursor;
    t.read_through(seq).await;
    t.phone_read(&newcomer).await;
    for member in all {
        assert_eq!(decided(member).await, None);
    }

    let opens = t.bob.endpoint.sync_bridge_consent(t.space, vec![]).await;
    assert_eq!(opens.unwrap(), None);
    t.publishes(DerivativeValue::Deny).await;
    t.phone_read(&newcomer).await;
    for member in all {
        assert_eq!(decided(member).await, Some((5, DerivativeValue::Deny)));
    }
    n.close().await;
    t.close().await;
}

/// A refusal is not lost because a generation that counts for nothing was above it: Bob's device publishes
/// it again above that one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_first_refusal_below_a_refused_publication_ends_in_force() {
    let t = Unconfirmed::undecided(5351).await;
    let time = t.bob.endpoint.now();
    let mut said = rtk_policy::ConsentProjection {
        principal: t.bob.principal,
        space: t.space,
        cg: 4,
        value: DerivativeValue::Allow,
        bridge_attachments: Default::default(),
        published_at: time.saturating_add(rtk_types::DurationMs::from_days(1)),
        bridge_threads: Default::default(),
    };
    let refused = t.is_refused_as(true, said.clone(), None).await;
    assert_eq!(refused, rtk_types::Outcome::PolicyDenied);
    said.cg = 2;
    said.value = DerivativeValue::Deny;
    said.published_at = time;
    let endpoint = &t.bob.endpoint;
    let thread = endpoint.space_info(t.space).await.unwrap().main_thread;
    let control = rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
        name: "rtk-sdk.derivative-consent".into(),
        body: rtk_codec::to_vec(&said).unwrap(),
    });
    let sent = endpoint.send(rtk_sdk::Compose::new(t.space, thread, control));
    t.arrives(sent.await.unwrap()).await;
    for member in [&t.bob, &t.alice, &t.reader] {
        eventually(&member.endpoint, || async {
            let held = member
                .endpoint
                .consent_projections(t.space, [t.bob.principal].into());
            let day = rtk_types::DurationMs::from_days(1);
            let now = member.endpoint.now();
            let held = held.await.unwrap();
            held.fresh(t.bob.principal, t.space, now, day)
                .is_some_and(|held| (held.cg, held.value) == (5, DerivativeValue::Deny))
        })
        .await;
    }
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_retry_of_an_old_refusal_cannot_close_the_intervening_opening() {
    #[derive(serde::Serialize)]
    struct Update {
        projection: rtk_policy::ConsentProjection,
        intent: Intent,
    }
    #[derive(serde::Serialize)]
    enum Intent {
        Repeat { after: u64 },
    }

    let t = Unconfirmed::new(5461).await;
    let denial = t.decision(&t.bob).await;
    t.widens(DerivativeValue::Allow).await;
    let endpoint = &t.bob.endpoint;
    let thread = endpoint.space_info(t.space).await.unwrap().main_thread;
    let update = Update {
        intent: Intent::Repeat { after: denial.cg },
        projection: rtk_policy::ConsentProjection { cg: 4, ..denial },
    };
    let control = rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
        name: "rtk-sdk.derivative-consent".into(),
        body: rtk_codec::to_vec(&update).unwrap(),
    });
    let sent = endpoint
        .send(rtk_sdk::Compose::new(t.space, thread, control))
        .await
        .unwrap();
    let error = t.b.wait_accepted(sent, WAIT).await.unwrap_err();
    assert_eq!(
        rtk_types::HasOutcome::outcome(&error),
        rtk_types::Outcome::PolicyDenied
    );
    t.arrives(
        endpoint
            .send_text(t.space, thread, "after retry".into())
            .await
            .unwrap(),
    )
    .await;
    for member in [&t.bob, &t.alice] {
        assert_eq!(t.holds(member).await, (4, DerivativeValue::Allow, true));
    }
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_later_unconfirmed_signature_cannot_erase_an_equal_opening() {
    let t = Unconfirmed::new(5421).await;
    t.widens(DerivativeValue::Allow).await;
    let body = rtk_proto::ControllerStatementBody::DerivativeLoosen {
        space: t.space,
        base: 3,
        value: DerivativeValue::Allow,
    };
    let mut second = with_external(&t.bob, &t.external, body);
    second.signatures.truncate(1);
    let held = t.decision(&t.bob).await;
    let sent = t
        .bob
        .endpoint
        .send(rtk_sdk::Compose::new(
            t.space,
            t.bob
                .endpoint
                .space_info(t.space)
                .await
                .unwrap()
                .main_thread,
            rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                name: "rtk-sdk.derivative-widening".into(),
                body: rtk_codec::to_vec(&Widening {
                    projection: rtk_policy::ConsentProjection { cg: 4, ..held },
                    decision: second,
                    takes_back: false,
                })
                .unwrap(),
            }),
        ))
        .await
        .unwrap();
    let _ = t.b.wait_accepted(sent, WAIT).await;
    t.arrives(
        t.bob
            .endpoint
            .send_text(
                t.space,
                t.bob
                    .endpoint
                    .space_info(t.space)
                    .await
                    .unwrap()
                    .main_thread,
                "after".into(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(t.holds(&t.alice).await, (4, DerivativeValue::Allow, true));
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_first_bridge_after_a_refusal_leaves_the_general_choice_open() {
    let t = Unconfirmed::undecided(5441).await;
    let future = rtk_policy::ConsentProjection {
        principal: t.bob.principal,
        space: t.space,
        cg: 4,
        value: DerivativeValue::Allow,
        bridge_attachments: Default::default(),
        bridge_threads: Default::default(),
        published_at: t
            .bob
            .endpoint
            .now()
            .saturating_add(rtk_types::DurationMs::from_days(1)),
    };
    assert_eq!(
        t.is_refused_as(true, future, None).await,
        rtk_types::Outcome::PolicyDenied
    );
    t.opts_in(true).await;
    t.publishes(DerivativeValue::Allow).await;
    assert_eq!(t.holds(&t.alice).await, (6, DerivativeValue::Allow, true));
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withdrawn_mechanism_retires_an_unanswered_publication() {
    let mut t = Unconfirmed::new(5451).await;
    t.b.close().await;
    t.bob
        .endpoint
        .publish_derivative_consent(t.space, DerivativeValue::Deny)
        .await
        .unwrap();
    assert!(!t.bob.endpoint.outbox_batch(64).await.unwrap().is_empty());
    t.bob.withdraw_manifest(&t.pki).await;
    t.b = common::consent::online(&t.broker, &t.bob).await;
    t.publishes(DerivativeValue::Deny).await;
    let projection = t.decision(&t.alice).await;
    assert!(projection.bridge_attachments.is_empty());
    t.close().await;
}
