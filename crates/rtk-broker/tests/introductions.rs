//! The introduction mailbox (PRD §12.9, §13.3): who may leave an introduction for whom, what each
//! party reads of it, that it ends once, and that a restart keeps it. Every scenario runs on
//! SQLite and on PostgreSQL.

mod common;

use common::*;
use rtk_broker::config::{Rate, RateLimits};
use rtk_broker::wire::{
    Accepted, AuthorityAck, ConsentFilterSubmit, IntroductionCardPublish, IntroductionCardRead,
    IntroductionCards, IntroductionContent, IntroductionList, IntroductionRead, IntroductionStep,
    IntroductionSubmit, Introductions,
};
use rtk_proto::{
    ConsentAction, ConsentDecision, ConsentManifest, ConsentRule, ConsentScope, ConsentSubject,
};
use rtk_types::{IntroductionId, Outcome, PrincipalId};

on_both! {
    individual_contact_filters_count_only_new_introductions_and_expire => individual;
    an_introduction_is_carried_between_its_two_parties_alone => carried;
    no_sender_and_no_org_closes_a_principal_to_the_others => shares;
    introductions_are_refused_to_the_closed_the_unknown_and_from_the_probationary => refusals;
}

fn step(recipient: PrincipalId, id: IntroductionId, step: IntroductionStep) -> IntroductionSubmit {
    IntroductionSubmit {
        recipient,
        id,
        step,
    }
}
fn introduce(bytes: &[u8]) -> IntroductionStep {
    IntroductionStep::Introduce(bytes.to_vec().into())
}
async fn publish(client: &mut Client) {
    let card = IntroductionCardPublish {
        card: b"an opaque card".to_vec(),
    };
    open_or_refusal::<Accepted>(&client.call(&card).await).unwrap();
}
async fn read(
    client: &mut Client,
    recipient: PrincipalId,
    id: IntroductionId,
) -> IntroductionContent {
    let read = IntroductionRead { recipient, id };
    open_or_refusal(&client.call(&read).await).unwrap()
}

async fn carried(env: Env) {
    let broker = env.start(Start::default()).await;
    let ids = [(); 3].map(|()| env.org.identity());
    let [alice_id, bob_id, eve_id] = &ids;
    let mut alice = Client::connect(broker.addr, &env.ca, alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, bob_id).await;
    let mut eve = Client::connect(broker.addr, &env.ca, eve_id).await;
    let to = bob_id.principal;
    let id = IntroductionId::from_bytes(random16());
    publish(&mut bob).await;
    let cards: IntroductionCards =
        open_or_refusal(&alice.call(&IntroductionCardRead { principal: to }).await).unwrap();
    assert_eq!(cards.cards[0].0, bob_id.device);

    let sealed = step(to, id, introduce(b"sealed invitation"));
    // The same step again is the same introduction.
    for _ in 0..2 {
        open_or_refusal::<Accepted>(&alice.call(&sealed).await).unwrap();
    }
    let listed: Introductions = open_or_refusal(&bob.call(&IntroductionList {}).await).unwrap();
    assert_eq!(listed.introductions.len(), 1);
    assert_eq!(listed.introductions[0].sender, alice_id.principal);
    let held = read(&mut bob, to, id).await;
    assert_eq!(held.introduction.unwrap().as_ref(), b"sealed invitation");
    // Its sender may not answer for the recipient, nor welcome before an answer, and learns
    // only that it stands.
    for early in [
        IntroductionStep::Answer(b"yes".to_vec().into()),
        IntroductionStep::Welcome(b"welcome".to_vec().into()),
    ] {
        let reply = alice.call(&step(to, id, early)).await;
        assert_eq!(refused(&reply), Outcome::PolicyDenied);
    }
    let sent = read(&mut alice, to, id).await;
    assert!(sent.introduction.is_none() && sent.answer.is_none() && !sent.ended);
    // Nobody else can tell it exists, whichever way it asks.
    let read_it = IntroductionRead { recipient: to, id };
    assert_eq!(refused(&eve.call(&read_it).await), Outcome::NotFound);
    for step_of_eve in [introduce(b"mine"), IntroductionStep::End] {
        let reply = eve.call(&step(to, id, step_of_eve)).await;
        assert_eq!(refused(&reply), Outcome::NotFound);
    }

    let answer = IntroductionStep::Answer(b"sealed offer".to_vec().into());
    open_or_refusal::<Accepted>(&bob.call(&step(to, id, answer)).await).unwrap();
    for client in [alice, bob, eve] {
        client.close().await;
    }
    broker.stop().await;
    let broker = env.start(Start::default()).await;
    let mut alice = Client::connect(broker.addr, &env.ca, alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, bob_id).await;
    let sent = read(&mut alice, to, id).await;
    assert_eq!(sent.answer.unwrap().as_ref(), b"sealed offer");
    let welcome = IntroductionStep::Welcome(b"sealed welcome".to_vec().into());
    open_or_refusal::<Accepted>(&alice.call(&step(to, id, welcome)).await).unwrap();
    let held = read(&mut bob, to, id).await;
    assert_eq!(held.welcome.unwrap().as_ref(), b"sealed welcome");
    assert!(held.answer.is_none());

    // Bob was added before he could say no: he says that he is in, or refuses the Welcome.
    let no = bob.call(&step(to, id, IntroductionStep::End)).await;
    assert_eq!(refused(&no), Outcome::CasConflict);
    let claimed = alice.call(&step(to, id, IntroductionStep::Joined)).await;
    assert_eq!(refused(&claimed), Outcome::PolicyDenied);
    // It ends once: the content is gone, and it cannot be sent again.
    for _ in 0..2 {
        let joined = bob.call(&step(to, id, IntroductionStep::Joined)).await;
        open_or_refusal::<Accepted>(&joined).unwrap();
    }
    let ended = read(&mut bob, to, id).await;
    assert!(ended.ended && ended.introduction.is_none() && ended.welcome.is_none());
    assert!(read(&mut alice, to, id).await.joined);
    assert_eq!(refused(&alice.call(&sealed).await), Outcome::CasConflict);
    // The Welcome it did take stays accepted, for a sender that lost the reply; another is not.
    for (bytes, taken) in [(&b"sealed welcome"[..], true), (b"another", false)] {
        let late = step(to, id, IntroductionStep::Welcome(bytes.to_vec().into()));
        let reply = open_or_refusal::<Accepted>(&alice.call(&late).await);
        assert_eq!(
            reply.map(|_| ()),
            if taken {
                Ok(())
            } else {
                Err(Outcome::PolicyDenied)
            }
        );
    }
    alice.close().await;
    bob.close().await;
    broker.stop().await;
}

async fn shares(env: Env) {
    let other = Org::new(false);
    let broker = env
        .start(Start {
            trust: Some(vec![env.org.anchor.clone(), other.anchor.clone()]),
            rates: RateLimits {
                introductions_in_org: Rate {
                    count: 1_000,
                    per_ms: 3_600_000,
                },
                ..RateLimits::default()
            },
            ..Start::default()
        })
        .await;
    let bob_id = env.org.identity();
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    publish(&mut bob).await;
    let to = bob_id.principal;
    let fresh = || {
        step(
            to,
            IntroductionId::from_bytes(random16()),
            introduce(b"hello"),
        )
    };
    // One sender takes its places, and one that ends what it sent leaves no more marks behind.
    for (ends, share) in [(false, 8), (true, 32)] {
        let id = env.org.identity();
        let mut sender = Client::connect(broker.addr, &env.ca, &id).await;
        for _ in 0..share {
            let one = fresh();
            open_or_refusal::<Accepted>(&sender.call(&one).await).unwrap();
            if ends {
                let end = step(to, one.id, IntroductionStep::End);
                open_or_refusal::<Accepted>(&sender.call(&end).await).unwrap();
            }
        }
        assert_eq!(refused(&sender.call(&fresh()).await), Outcome::Overloaded);
        sender.close().await;
    }
    // Its org takes no more than its share either, and everybody else still gets through.
    let mut full = false;
    for _ in 0..5 {
        let id = env.org.identity();
        let mut client = Client::connect(broker.addr, &env.ca, &id).await;
        for _ in 0..8 {
            full |= open_or_refusal::<Accepted>(&client.call(&fresh()).await).is_err();
        }
        client.close().await;
    }
    assert!(full);
    let id = other.identity();
    let mut client = Client::connect(broker.addr, &env.ca, &id).await;
    open_or_refusal::<Accepted>(&client.call(&fresh()).await).unwrap();
    client.close().await;
    bob.close().await;
    broker.stop().await;
}

async fn refusals(env: Env) {
    let probation = Org::new(true);
    let broker = env
        .start(Start {
            trust: Some(vec![env.org.anchor.clone(), probation.anchor.clone()]),
            rates: RateLimits {
                introductions_in_org: Rate {
                    count: 2,
                    per_ms: 3_600_000,
                },
                ..RateLimits::default()
            },
            ..Start::default()
        })
        .await;
    let (alice_id, bob_id, newcomer_id) =
        (env.org.identity(), env.org.identity(), probation.identity());
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let mut newcomer = Client::connect(broker.addr, &env.ca, &newcomer_id).await;
    let to = bob_id.principal;
    let fresh = || {
        step(
            to,
            IntroductionId::from_bytes(random16()),
            introduce(b"hello"),
        )
    };

    // One who published nothing and one who does not exist answer alike.
    let nobody = PrincipalId::from_bytes(random16());
    for principal in [to, nobody] {
        let reply = alice.call(&IntroductionCardRead { principal }).await;
        assert_eq!(refused(&reply), Outcome::NotFound);
        let mut unreachable = fresh();
        unreachable.recipient = principal;
        assert_eq!(refused(&alice.call(&unreachable).await), Outcome::NotFound);
    }
    publish(&mut bob).await;
    assert_eq!(
        refused(&newcomer.call(&fresh()).await),
        Outcome::PolicyDenied,
        "a probationary identity introduces itself to no stranger"
    );
    // One of Bob's own organization is on probation too. Bob is no stranger to it, and the
    // newcomer of the other organization is.
    let linked_id = env.org.identity();
    let status = env.org.principal_status(linked_id.principal, 1, true);
    open_or_refusal::<AuthorityAck>(&alice.call(&status).await).unwrap();
    let mut linked = Client::connect(broker.addr, &env.ca, &linked_id).await;
    publish(&mut newcomer).await;
    for (recipient, outcome) in [
        (to, None),
        (newcomer_id.principal, Some(Outcome::PolicyDenied)),
        // Whether there is such a principal at all it doesn't learn.
        (nobody, Some(Outcome::PolicyDenied)),
    ] {
        let mut asked = fresh();
        asked.recipient = recipient;
        let reply = open_or_refusal::<Accepted>(&linked.call(&asked).await);
        assert_eq!(reply.err(), outcome);
    }
    linked.close().await;
    for _ in 0..2 {
        open_or_refusal::<Accepted>(&alice.call(&fresh()).await).unwrap();
    }
    assert_eq!(refused(&alice.call(&fresh()).await), Outcome::Overloaded);

    // Bob closes himself to strangers: the broker already refuses for him.
    let manifest = ConsentManifest {
        principal: to,
        version: 1,
        base_version: None,
        issued_at: now(),
        rules: vec![
            ConsentRule::new(
                ConsentSubject::Anyone,
                ConsentAction::Contact,
                ConsentDecision::Deny,
                None,
                ConsentScope::Global,
                None,
                false,
                None,
                None,
            )
            .unwrap(),
        ],
    };
    open_or_refusal::<AuthorityAck>(
        &bob.call(&ConsentFilterSubmit {
            version: 1,
            projection: consent_filter(&bob_id, broker.id, manifest),
        })
        .await,
    )
    .unwrap();
    assert_eq!(
        refused(&alice.call(&fresh()).await),
        Outcome::DeclinedByRecipientPolicy
    );
    let mut forged = fresh();
    forged.step = IntroductionStep::FromMember {
        shared_space: rtk_types::SpaceId::from_bytes(random16()),
        sealed: b"hello".to_vec().into(),
    };
    assert_eq!(
        refused(&alice.call(&forged).await),
        Outcome::DeclinedByRecipientPolicy
    );
    for client in [alice, bob, newcomer] {
        client.close().await;
    }
    broker.stop().await;
}

async fn individual(env: Env) {
    use rtk_types::DurationMs;
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let broker = env
        .start(Start {
            clock: Some(clock.clone()),
            ..Start::default()
        })
        .await;
    let [owner, refused_id, other] = [(); 3].map(|()| env.org.identity());
    let mut recipient = Client::connect(broker.addr, &env.ca, &owner).await;
    let mut denied = Client::connect(broker.addr, &env.ca, &refused_id).await;
    let mut allowed = Client::connect(broker.addr, &env.ca, &other).await;
    publish(&mut recipient).await;
    let fresh = || {
        step(
            owner.principal,
            IntroductionId::from_bytes(random16()),
            introduce(b"sealed"),
        )
    };
    let manifest = ConsentManifest {
        principal: owner.principal,
        version: 1,
        base_version: None,
        issued_at: now(),
        rules: vec![
            ConsentRule::new(
                ConsentSubject::Principal(refused_id.principal),
                ConsentAction::Contact,
                ConsentDecision::Deny,
                None,
                ConsentScope::Global,
                None,
                false,
                None,
                None,
            )
            .unwrap(),
        ],
    };
    let projection = rtk_policy::BrokerConsentFilter::issue(
        &manifest,
        &manifest
            .rules
            .iter()
            .map(rtk_policy::RuleRef::from_rule)
            .collect(),
        &rtk_policy::CapabilityIssuer::from_bytes(&rtk_crypto::sha256(&random16())),
        now(),
        data_encoding::HEXLOWER.encode(broker.id.as_bytes()),
        owner.key.verifying_key().to_bytes(),
        Some((2, DurationMs::from_mins(10))),
        &mut rtk_crypto::OsRng,
    )
    .unwrap()
    .to_wire();
    open_or_refusal::<AuthorityAck>(
        &recipient
            .call(&ConsentFilterSubmit {
                version: 1,
                projection,
            })
            .await,
    )
    .unwrap();
    clock.advance(DurationMs::from_secs(2));
    let first = fresh();
    for _ in 0..2 {
        open_or_refusal::<Accepted>(&allowed.call(&first).await).unwrap();
    }
    assert_eq!(
        refused(&denied.call(&fresh()).await),
        Outcome::DeclinedByRecipientPolicy
    );
    assert_eq!(
        refused(&allowed.call(&fresh()).await),
        Outcome::DeclinedByRecipientPolicy
    );
    let listed: Introductions =
        open_or_refusal(&recipient.call(&IntroductionList {}).await).unwrap();
    assert_eq!(listed.introductions.len(), 1);
    clock.advance(DurationMs::from_hours(1));
    open_or_refusal::<Accepted>(&denied.call(&fresh()).await).unwrap();
    for client in [recipient, denied, allowed] {
        client.close().await;
    }
    broker.stop().await;
}
