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
use rtk_types::{Outcome, PrincipalId, SpaceId};

on_both! {
    an_introduction_is_carried_between_its_two_parties_alone => carried;
    introductions_are_refused_to_the_closed_the_unknown_and_from_the_probationary => refusals;
}

fn step(recipient: PrincipalId, space: SpaceId, step: IntroductionStep) -> IntroductionSubmit {
    IntroductionSubmit {
        recipient,
        space,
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
async fn read(client: &mut Client, recipient: PrincipalId, space: SpaceId) -> IntroductionContent {
    let read = IntroductionRead { recipient, space };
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
    let space = SpaceId::from_bytes(random16());
    publish(&mut bob).await;
    let cards: IntroductionCards =
        open_or_refusal(&alice.call(&IntroductionCardRead { principal: to }).await).unwrap();
    assert_eq!(cards.cards[0].0, bob_id.device);

    let sealed = step(to, space, introduce(b"sealed invitation"));
    // The same step again is the same introduction.
    for _ in 0..2 {
        open_or_refusal::<Accepted>(&alice.call(&sealed).await).unwrap();
    }
    let listed: Introductions = open_or_refusal(&bob.call(&IntroductionList {}).await).unwrap();
    assert_eq!(listed.introductions.len(), 1);
    assert_eq!(listed.introductions[0].sender, alice_id.principal);
    let held = read(&mut bob, to, space).await;
    assert_eq!(held.introduction.unwrap().as_ref(), b"sealed invitation");
    // Its sender may not answer for the recipient, nor welcome before an answer, and learns
    // only that it stands.
    for early in [
        IntroductionStep::Answer(b"yes".to_vec().into()),
        IntroductionStep::Welcome(b"welcome".to_vec().into()),
    ] {
        let reply = alice.call(&step(to, space, early)).await;
        assert_eq!(refused(&reply), Outcome::PolicyDenied);
    }
    let sent = read(&mut alice, to, space).await;
    assert!(sent.introduction.is_none() && sent.answer.is_none() && !sent.ended);
    // Nobody else can tell it exists, whichever way it asks.
    let read_it = IntroductionRead {
        recipient: to,
        space,
    };
    assert_eq!(refused(&eve.call(&read_it).await), Outcome::NotFound);
    for step_of_eve in [introduce(b"mine"), IntroductionStep::End] {
        let reply = eve.call(&step(to, space, step_of_eve)).await;
        assert_eq!(refused(&reply), Outcome::NotFound);
    }

    let answer = IntroductionStep::Answer(b"sealed offer".to_vec().into());
    open_or_refusal::<Accepted>(&bob.call(&step(to, space, answer)).await).unwrap();
    for client in [alice, bob, eve] {
        client.close().await;
    }
    broker.stop().await;
    let broker = env.start(Start::default()).await;
    let mut alice = Client::connect(broker.addr, &env.ca, alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, bob_id).await;
    let sent = read(&mut alice, to, space).await;
    assert_eq!(sent.answer.unwrap().as_ref(), b"sealed offer");
    let welcome = IntroductionStep::Welcome(b"sealed welcome".to_vec().into());
    open_or_refusal::<Accepted>(&alice.call(&step(to, space, welcome)).await).unwrap();
    let held = read(&mut bob, to, space).await;
    assert_eq!(held.welcome.unwrap().as_ref(), b"sealed welcome");
    assert!(held.answer.is_none());

    // It ends once: the content is gone, and it cannot be sent again.
    open_or_refusal::<Accepted>(&bob.call(&step(to, space, IntroductionStep::End)).await).unwrap();
    let ended = read(&mut bob, to, space).await;
    assert!(ended.ended && ended.introduction.is_none() && ended.welcome.is_none());
    assert_eq!(refused(&alice.call(&sealed).await), Outcome::CasConflict);
    alice.close().await;
    bob.close().await;
    broker.stop().await;
}

async fn refusals(env: Env) {
    let probation = Org::new(true);
    let broker = env
        .start(Start {
            trust: Some(vec![env.org.anchor.clone(), probation.anchor.clone()]),
            rates: RateLimits {
                introductions: Rate {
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
    let fresh = || step(to, SpaceId::from_bytes(random16()), introduce(b"hello"));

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
        "a probationary identity introduces itself to nobody"
    );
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
    for client in [alice, bob, newcomer] {
        client.close().await;
    }
    broker.stop().await;
}
