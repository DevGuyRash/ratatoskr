//! Introductions between principals that never met (PRD §12.9, §6.11), through two daemons: one
//! asks for a direct space by the other's ID alone, the invitation reaches the other's airlock
//! through the broker, its controller decides it in a ceremony, and nothing else opens the space.
#![cfg(unix)]
#[path = "support/ops_l_api.rs"]
mod api;
#[path = "support/governance.rs"]
mod governance;
#[path = "support/restore.rs"]
mod restore;

use rtk_api::{dto::*, ops};
use rtk_proto::{
    CeremonyChannel, CeremonyConfirmation, CeremonyDecision, ConsentAction, ConsentDecision,
    ConsentRule, ConsentScope, ConsentSubject, Signed,
};
use rtk_types::{DurationMs, HasOutcome, MessageRef, Outcome, SpaceId};
use rtkd_core::endpoint::EndpointRuntime;
use std::sync::Arc;

use restore::eventually;

fn dm(runtime: &EndpointRuntime, new: bool, note: &str) -> DmRequest {
    DmRequest::Direct {
        target: PrincipalTarget::Id {
            principal: runtime.principal(),
        },
        new,
        note: Some(note.into()),
    }
}
/// What `rtk dm` says of an introduction: it waits a few seconds for what the peer's consent decides.
async fn introduce(api: &api::Api, request: &DmRequest) -> Outcome {
    let Reply::Reported { outcome, .. } = api.call::<ops::Dm>(request).await.reply else {
        panic!("the space is not live before the peer accepts");
    };
    outcome
}
/// Have `runtime`'s manifest hold contact for its controller. Every principal of these daemons is
/// an agent, and an agent declines a stranger unless its manifest or its operator says otherwise.
async fn ask_on_contact(runtime: &EndpointRuntime) {
    let held = runtime
        .endpoint()
        .consent_manifest(runtime.principal())
        .await
        .unwrap()
        .unwrap()
        .statement;
    let mut next = held.clone();
    next.base_version = Some(held.version);
    next.version += 1;
    next.issued_at = runtime.endpoint().now();
    let expires = runtime
        .endpoint()
        .now()
        .saturating_add(DurationMs::from_days(1));
    next.rules
        .retain(|rule| rule.action() != ConsentAction::Contact);
    next.rules.push(
        ConsentRule::new(
            ConsentSubject::Anyone,
            ConsentAction::Contact,
            ConsentDecision::Ask,
            None,
            ConsentScope::Global,
            Some(expires),
            false,
            None,
            None,
        )
        .unwrap(),
    );
    runtime.endpoint().narrow_consent(next).await.unwrap();
}
/// Wait until `peer`'s daemon has published how a stranger encrypts to it.
async fn reachable(from: &EndpointRuntime, peer: &EndpointRuntime) {
    let client = from.sequencer().await.unwrap();
    let read = rtk_broker::wire::IntroductionCardRead {
        principal: peer.principal(),
    };
    eventually(async || {
        client
            .request::<_, rtk_broker::wire::IntroductionCards>(&read, governance::WAIT)
            .await
            .ok()
    })
    .await;
}
/// The introduction to `space` once it ended without one.
async fn ended(api: &api::Api, space: SpaceId) -> SentIntroductionView {
    eventually(async || {
        airlock(api)
            .await
            .sent
            .into_iter()
            .find(|sent| sent.space == space && sent.outcome.is_some())
    })
    .await
}
async fn airlock(api: &api::Api) -> AirlockView {
    api::completed(api.call::<ops::AirlockList>(&Empty {}).await)
}
async fn held(api: &api::Api) -> AirlockItemView {
    eventually(async || airlock(api).await.held.into_iter().next()).await
}
/// The ceremony of the airlock item's proposal, confirmed on a separate device of `runtime`'s
/// principal.
async fn confirm(
    api: &api::Api,
    runtime: &EndpointRuntime,
    device: &rtk_crypto::SigningKey,
    item: &AirlockItemView,
    decision: CeremonyDecision,
) -> Outcome {
    let rendered = runtime.endpoint().proposal(item.proposal).await.unwrap();
    assert!(
        !rendered.text.contains(item.note.as_deref().unwrap()),
        "the sender's note is never rendered as if the daemon said it"
    );
    let confirmation = Signed::sign(
        CeremonyConfirmation {
            proposal: rendered.proposal.id,
            class: rendered.proposal.class,
            decision,
            rendered: rendered.digest,
            channel: CeremonyChannel::SeparateDevice,
            device: runtime.device(),
            confirmed_at: runtime.endpoint().now(),
        },
        device,
    )
    .unwrap();
    let reply = api
        .call::<ops::Confirm>(&ConfirmRequest {
            proposal: item.proposal,
            confirmation: Some(Rce::new(&confirmation).unwrap()),
            secret_grants: vec![],
        })
        .await
        .reply;
    match reply {
        Reply::Reported { outcome, .. } => outcome,
        reply => panic!("the join is asynchronous: {reply:?}"),
    }
}

async fn say(from: &Arc<EndpointRuntime>, to: &Arc<EndpointRuntime>, space: SpaceId) -> MessageRef {
    let thread = from.endpoint().space_info(space).await.unwrap().main_thread;
    let id = from
        .endpoint()
        .send_text(space, thread, "hello at last".into())
        .await
        .unwrap();
    let client = from.sequencer().await.unwrap();
    client.wait_accepted(id, governance::WAIT).await.unwrap();
    let message = from.endpoint().sent_ref(id).await.unwrap();
    eventually(async || to.endpoint().body(message).await.ok()).await;
    message
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stranger_is_reached_through_the_airlock_and_only_a_ceremony_opens_the_space() {
    let fixture = governance::Fixture::with_stranger(3).await;
    let (alice, carol) = (fixture.members[0].clone(), fixture.members[2].clone());
    let a = api::Api::start(fixture.dirs[0].path(), alice.clone()).await;
    let c = api::Api::start(fixture.dirs[2].path(), carol.clone()).await;
    let upkeep = [
        tokio::spawn(a.context().run_introductions()),
        tokio::spawn(c.context().run_introductions()),
    ];

    ask_on_contact(&carol).await;
    // Nobody told either daemon who the other is.
    let introduction = dm(&carol, false, "we met at the conference");
    reachable(&alice, &carol).await;
    assert_eq!(
        introduce(&a, &introduction).await,
        Outcome::CeremonyRequired
    );
    let item = held(&c).await;
    assert_eq!(item.sender, alice.principal());
    assert!(item.introduction && item.direct);
    assert_eq!(item.note.as_deref(), Some("we met at the conference"));
    assert!(item.org.is_some(), "the sender's org is authenticated");
    // It is in no space, no inbox and no model's input, and Alice learns nothing of its arrival.
    assert!(carol.endpoint().space_info(item.space).await.is_err());
    assert!(carol.endpoint().next_dispatch().await.unwrap().is_none());
    let sent = airlock(&a).await.sent;
    assert_eq!(sent.len(), 1);
    assert!(!sent[0].accepted && sent[0].outcome.is_none());

    let device = &fixture.devices[2];
    // A confirmation by a key that is not Carol's accepts nothing.
    let forged = &fixture.devices[0];
    let refused = c
        .call::<ops::Confirm>(&ConfirmRequest {
            proposal: item.proposal,
            secret_grants: vec![],
            confirmation: Some({
                let rendered = carol.endpoint().proposal(item.proposal).await.unwrap();
                let statement = CeremonyConfirmation {
                    proposal: rendered.proposal.id,
                    class: rendered.proposal.class,
                    decision: CeremonyDecision::Confirm,
                    rendered: rendered.digest,
                    channel: CeremonyChannel::SeparateDevice,
                    device: carol.device(),
                    confirmed_at: carol.endpoint().now(),
                };
                Rce::new(&Signed::sign(statement, forged).unwrap()).unwrap()
            }),
        })
        .await;
    assert!(
        matches!(&refused.reply, Reply::Reported { outcome, .. } if *outcome != Outcome::DurablyQueued),
        "{refused:?}"
    );
    assert_eq!(airlock(&c).await.held.len(), 1);

    assert_eq!(
        confirm(&c, &carol, device, &item, CeremonyDecision::Confirm).await,
        Outcome::DurablyQueued
    );
    eventually(async || {
        let live = async |runtime: &EndpointRuntime| {
            runtime.endpoint().space_info(item.space).await.is_ok()
        };
        (live(&alice).await && live(&carol).await).then_some(())
    })
    .await;
    say(&alice, &carol, item.space).await;
    say(&carol, &alice, item.space).await;
    eventually(async || airlock(&a).await.sent[0].accepted.then_some(())).await;
    // The pair's space is found again, whoever asks.
    let again = c.call::<ops::Dm>(&dm(&alice, false, "again")).await;
    assert_eq!(api::completed(again).space, item.space);

    // Another topic is another space, and Carol's controller declines it. It is no introduction
    // any more: they share a space.
    assert_eq!(
        introduce(&a, &dm(&carol, true, "one more topic")).await,
        Outcome::CeremonyRequired
    );
    let second = held(&c).await;
    assert!(!second.introduction && second.space != item.space);
    assert_eq!(
        confirm(&c, &carol, device, &second, CeremonyDecision::Decline).await,
        Outcome::NotAdmitted
    );
    let ended = ended(&a, second.space).await;
    assert_eq!(ended.outcome, Some(Outcome::DeclinedByRecipientPolicy));
    assert!(alice.endpoint().space_info(second.space).await.is_err());

    for api in [&a, &c] {
        api.context().lifecycle.shutdown.cancel();
    }
    for task in upkeep {
        task.await.unwrap();
    }
    a.close().await;
    c.close().await;
    drop((alice, carol));
    fixture.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_declined_introduction_burns_and_cannot_be_repeated() {
    let fixture = governance::Fixture::with_stranger(3).await;
    let (alice, carol) = (fixture.members[0].clone(), fixture.members[2].clone());
    let a = api::Api::start(fixture.dirs[0].path(), alice.clone()).await;
    let c = api::Api::start(fixture.dirs[2].path(), carol.clone()).await;
    let upkeep = [
        tokio::spawn(a.context().run_introductions()),
        tokio::spawn(c.context().run_introductions()),
    ];
    reachable(&alice, &carol).await;
    // An agent's default declines a stranger outright: its controller is not even asked, and the
    // command itself says so (§12.9). A daemon where nothing moves asks its broker only every twenty
    // seconds, longer than the command waits; reading the airlock keeps Carol's asking.
    let nobody_is_asked = async {
        loop {
            assert!(airlock(&c).await.held.is_empty());
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    };
    let hello = dm(&carol, false, "hello?");
    let answer = tokio::select! {
        outcome = introduce(&a, &hello) => outcome,
        () = nobody_is_asked => unreachable!("it looks until the command answers"),
    };
    assert_eq!(answer, Outcome::DeclinedByRecipientPolicy);
    let sent = eventually(async || airlock(&a).await.sent.into_iter().next()).await;
    let refused = ended(&a, sent.space).await;
    assert_eq!(refused.outcome, Some(Outcome::DeclinedByRecipientPolicy));
    assert!(airlock(&c).await.held.is_empty());

    ask_on_contact(&carol).await;
    assert_eq!(
        introduce(&a, &dm(&carol, false, "hello")).await,
        Outcome::CeremonyRequired
    );
    let item = held(&c).await;
    api::completed(
        c.call::<ops::AirlockDecline>(&SpaceRequest { space: item.space })
            .await,
    );
    assert!(
        airlock(&c)
            .await
            .held
            .iter()
            .all(|held| held.space != item.space)
    );
    let ended = ended(&a, item.space).await;
    assert_eq!(ended.outcome, Some(Outcome::DeclinedByRecipientPolicy));
    assert!(!ended.accepted);
    assert!(alice.endpoint().space_info(item.space).await.is_err());
    // The broker keeps the tombstone: the same introduction is not delivered again.
    let id = {
        let client = carol.sequencer().await.unwrap();
        let listed: rtk_broker::wire::Introductions = client
            .request(&rtk_broker::wire::IntroductionList {}, governance::WAIT)
            .await
            .unwrap();
        assert_eq!(listed.introductions.len(), 2);
        listed.introductions[0].id
    };
    let client = alice.sequencer().await.unwrap();
    let repeated = client
        .request::<_, rtk_broker::wire::Accepted>(
            &rtk_broker::wire::IntroductionSubmit {
                recipient: carol.principal(),
                id,
                step: rtk_broker::wire::IntroductionStep::Introduce(b"again".to_vec().into()),
            },
            governance::WAIT,
        )
        .await
        .unwrap_err();
    assert_eq!(repeated.outcome(), Outcome::CasConflict);
    // A third principal learns nothing of it.
    let bob = fixture.members[1].sequencer().await.unwrap();
    let peek = bob
        .request::<_, rtk_broker::wire::IntroductionContent>(
            &rtk_broker::wire::IntroductionRead {
                recipient: carol.principal(),
                id,
            },
            governance::WAIT,
        )
        .await
        .unwrap_err();
    assert_eq!(peek.outcome(), Outcome::NotFound);

    for api in [&a, &c] {
        api.context().lifecycle.shutdown.cancel();
    }
    for task in upkeep {
        task.await.unwrap();
    }
    a.close().await;
    c.close().await;
    drop((alice, carol, client, bob));
    fixture.close().await;
}

/// Carol's device agrees to join a space, is added to it, and is off before it hears so. The one who
/// invited her reads that it is not known whether the device joined, and the command that takes it
/// out, which does that and nothing else.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_is_not_known_to_have_joined_is_shown_with_the_command_that_removes_it() {
    let fixture = governance::Fixture::new().await;
    let (alice, bob, carol) = (
        fixture.members[0].clone(),
        fixture.members[1].clone(),
        fixture.members[2].clone(),
    );
    let a = api::Api::start(fixture.dirs[0].path(), alice.clone()).await;
    let upkeep = tokio::spawn(a.context().run_introductions());
    let client = carol.sequencer().await.unwrap();
    let look = async || carol.endpoint().drive_introductions(&client, None).await;
    // The first look leaves her card at the broker.
    look().await.unwrap();
    reachable(&alice, &carol).await;
    let invite = InviteRequest {
        space: fixture.space,
        target: PrincipalTarget::Id {
            principal: carol.principal(),
        },
        note: None,
    };
    let invited = api::completed(a.call::<ops::SpaceInvite>(&invite).await);
    assert!(!invited.accepted && invited.notice.is_none(), "{invited:?}");
    let sent = async || airlock(&a).await.sent.into_iter().next();
    eventually(async || {
        let list = rtk_broker::wire::IntroductionList {};
        let listed: rtk_broker::wire::Introductions =
            client.request(&list, governance::WAIT).await.ok()?;
        listed.introductions.into_iter().next()
    })
    .await;
    // The second one agrees, and she never looks for the Welcome.
    look().await.unwrap();
    let accepted = eventually(async || sent().await.filter(|sent| sent.accepted)).await;
    let notice = accepted.notice.unwrap();
    let (space, person, device) = (fixture.space, carol.principal(), carol.device());
    assert!(
        notice.contains(&format!("not known whether device {device}")),
        "{notice}"
    );
    let since = alice
        .endpoint()
        .admitted_at(space, device)
        .await
        .unwrap()
        .unwrap()
        .0;
    let command = format!("rtk space remove {space} {person} --device {device} --since {since}");
    assert!(notice.contains(&command), "{notice}");

    let remove = |principal, device| RemoveRequest {
        space,
        principal,
        device: Some(device),
        since: Some(since),
    };
    let members = async || {
        let info = alice.endpoint().space_info(space).await.unwrap();
        info.members.len()
    };
    let before = members().await;
    for (request, outcome) in [
        // Her device is none of Bob's, and Alice's own is the one she uses.
        (remove(bob.principal(), device), Outcome::NotFound),
        (
            remove(alice.principal(), alice.device()),
            Outcome::PolicyDenied,
        ),
    ] {
        let reply = a.call::<ops::SpaceRemove>(&request).await.reply;
        assert_eq!(reply.outcome(), Some(&outcome));
    }
    assert_eq!(members().await, before);
    api::completed(a.call::<ops::SpaceRemove>(&remove(person, device)).await);
    eventually(async || (members().await == before - 1).then_some(())).await;
    assert!(sent().await.is_none_or(|sent| sent.notice.is_none()));

    a.context().lifecycle.shutdown.cancel();
    upkeep.await.unwrap();
    a.close().await;
    drop((alice, bob, carol, client));
    fixture.close().await;
}

#[path = "../../rtk-sdk/tests/common/introduction_wire.rs"]
mod wire;

/// A sender running a future build. Sign its own proposal and put it through the
/// normal broker mailbox without relying on this build to offer the future controls.
async fn future_invitation(
    alice: &EndpointRuntime,
    carol: &EndpointRuntime,
    signer: &rtk_crypto::SigningKey,
) -> rtk_broker::wire::IntroductionRead {
    use rtk_broker::wire::{
        Accepted, IntroductionCardRead, IntroductionCards, IntroductionRead, IntroductionStep,
        IntroductionSubmit,
    };
    let client = alice.sequencer().await.unwrap();
    let card = async |principal| {
        let cards: IntroductionCards = client
            .request(&IntroductionCardRead { principal }, governance::WAIT)
            .await
            .unwrap();
        rtk_codec::from_slice::<wire::Card>(&cards.cards[0].1).unwrap()
    };
    let recipient = carol.principal();
    let template = rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Direct);
    let rtk_sdk::DirectSpace::Proposed { invitation, .. } = alice
        .endpoint()
        .open_direct(template, recipient, true, None)
        .await
        .unwrap()
    else {
        panic!("new direct space")
    };
    let mut statement = invitation.statement;
    assert!(
        statement.group.required.remove(
            &rtk_types::capabilities::SPACE_CONTROLS
                .parse::<rtk_types::CapabilityId>()
                .unwrap()
        )
    );
    statement
        .group
        .required
        .insert("space.controls/999".parse().unwrap());
    let step = wire::Step {
        card: card(alice.principal()).await,
        handoff: rtk_sdk::JoinHandoff::Invitation(Signed::sign(statement, signer).unwrap(), vec![]),
    };
    let id = rtk_types::IntroductionId::from_bytes([42; 16]);
    let aad = rtk_codec::to_vec(&(id, alice.principal(), recipient)).unwrap();
    let to = card(recipient).await.key.statement;
    let key = rtk_crypto::AeadKey::from_bytes(zeroize::Zeroizing::new([7; 32]));
    let nonce = rtk_crypto::AeadNonce([7; 12]);
    let share = rtk_crypto::hpke_seal(
        &to.key,
        b"ratatoskr.introduction",
        &aad,
        key.expose_secret(),
    )
    .unwrap();
    let sealed = wire::Sealed {
        shares: [(to.device, share)].into(),
        nonce: nonce.0,
        body: key
            .seal(&nonce, &aad, &rtk_codec::to_vec(&step).unwrap())
            .unwrap(),
    };
    let request = IntroductionSubmit {
        recipient,
        id,
        step: IntroductionStep::Introduce(rtk_codec::to_vec(&sealed).unwrap().into()),
    };
    let _: Accepted = client.request(&request, governance::WAIT).await.unwrap();
    IntroductionRead { recipient, id }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_recipient_keeps_the_missing_requirement_after_restart() {
    let mut fixture = governance::Fixture::with_stranger(3).await;
    let carol = fixture.members.pop().unwrap();
    let alice = &fixture.members[0];
    let dir = fixture.dirs[2].path();
    let a = api::Api::start(fixture.dirs[0].path(), alice.clone()).await;
    let c = api::Api::start(dir, carol.clone()).await;
    let sending = tokio::spawn(a.context().run_introductions());
    let receiving = tokio::spawn(c.context().run_introductions());
    reachable(alice, &carol).await;
    reachable(&carol, alice).await;
    let read = future_invitation(alice, &carol, &fixture.devices[0]).await;
    let expected = Outcome::UnsupportedRequirement {
        id: "space.controls/999".parse().unwrap(),
    };
    let view = eventually(async || {
        let view = airlock(&c).await;
        (!view.unsupported.is_empty()).then_some(view)
    })
    .await;
    assert_eq!(view.unsupported.as_slice(), std::slice::from_ref(&expected));
    assert!(view.held.is_empty());
    let client = alice.sequencer().await.unwrap();
    let ended = eventually(async || {
        let content: rtk_broker::wire::IntroductionContent =
            client.request(&read, governance::WAIT).await.ok()?;
        content.ended.then_some(content)
    })
    .await;
    assert!(!ended.joined && ended.answer.is_none());
    assert!(airlock(&a).await.unsupported.is_empty());
    c.context().lifecycle.shutdown.cancel();
    receiving.await.unwrap();
    c.close().await;
    carol
        .endpoint()
        .drive_introductions(&carol.sequencer().await.unwrap(), None)
        .await
        .unwrap();
    restore::release(carol, dir).await;
    let reopened = Arc::new(governance::open_runtime(dir).await);
    governance::connect(&reopened, &fixture.address).await;
    let c = api::Api::start(dir, reopened).await;
    assert_eq!(airlock(&c).await.unsupported, [expected]);
    c.close().await;
    a.context().lifecycle.shutdown.cancel();
    sending.await.unwrap();
    a.close().await;
    drop(client);
    fixture.close().await;
}

/// Hold delivery until both daemons have recorded an ordinary open. After
/// the one decision both reuse the pair. Closing introductions still allows
/// an invitation from the member of that pair (§6.11, §12.9).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn conversations_cross_in_the_daemon_and_a_member_can_still_invite() {
    let fixture = governance::Fixture::new().await;
    let (alice, carol) = (&fixture.members[0], &fixture.members[2]);
    let a = api::Api::start(fixture.dirs[0].path(), alice.clone()).await;
    let c = api::Api::start(fixture.dirs[2].path(), carol.clone()).await;
    for runtime in [alice, carol] {
        ask_on_contact(runtime).await;
        let client = runtime.sequencer().await.unwrap();
        runtime
            .endpoint()
            .drive_introductions(&client, None)
            .await
            .unwrap();
    }
    let (to_c, to_a) = (dm(carol, false, "first"), dm(alice, false, "second"));
    let (one, two) = tokio::join!(introduce(&a, &to_c), introduce(&c, &to_a));
    assert_eq!(
        (one, two),
        (Outcome::CeremonyRequired, Outcome::CeremonyRequired)
    );
    for runtime in [alice, carol, alice, carol] {
        let client = runtime.sequencer().await.unwrap();
        runtime
            .endpoint()
            .drive_introductions(&client, None)
            .await
            .unwrap();
    }
    let mut questions = airlock(&a).await.held;
    questions.extend(airlock(&c).await.held);
    assert_eq!(questions.len(), 1, "{questions:?}");
    let item = &questions[0];
    let (receiver, runtime, key) = if item.sender == alice.principal() {
        (&c, carol, &fixture.devices[2])
    } else {
        (&a, alice, &fixture.devices[0])
    };
    assert_eq!(
        confirm(receiver, runtime, key, item, CeremonyDecision::Confirm).await,
        Outcome::DurablyQueued
    );
    let upkeep = [
        tokio::spawn(a.context().run_introductions()),
        tokio::spawn(c.context().run_introductions()),
    ];
    eventually(async || {
        alice.endpoint().space_info(item.space).await.ok()?;
        carol.endpoint().space_info(item.space).await.ok()
    })
    .await;
    for (api, request) in [(&a, &to_c), (&c, &to_a)] {
        assert_eq!(
            api::completed(api.call::<ops::Dm>(request).await).space,
            item.space
        );
    }

    let held = carol
        .endpoint()
        .consent_manifest(carol.principal())
        .await
        .unwrap()
        .unwrap()
        .statement;
    let rule = held
        .rules
        .iter()
        .position(|r| r.action() == ConsentAction::Contact)
        .unwrap() as u32;
    let added = c
        .call::<ops::ConsentNarrow>(&ConsentNarrowRequest {
            base_version: held.version,
            changes: vec![ConsentNarrowChange::ChangeDecision {
                rule,
                decision: NarrowDecision::Deny,
            }],
        })
        .await;
    assert!(matches!(
        added.reply,
        Reply::Reported {
            outcome: Outcome::DurablyQueued,
            ..
        }
    ));
    let selected = BrokerConsentRequest {
        rules: vec![rule],
        rate_limit: None,
    };
    api::completed(c.call::<ops::ConsentBrokerFilter>(&selected).await);
    let invite = InviteRequest {
        space: fixture.space,
        target: PrincipalTarget::Id {
            principal: carol.principal(),
        },
        note: None,
    };
    api::completed(a.call::<ops::SpaceInvite>(&invite).await);
    eventually(async || carol.endpoint().space_info(fixture.space).await.ok()).await;
    say(carol, alice, fixture.space).await;
    for api in [&a, &c] {
        api.context().lifecycle.shutdown.cancel();
    }
    for task in upkeep {
        task.await.unwrap();
    }
    a.close().await;
    c.close().await;
    fixture.close().await;
}

/// §7.6. A member-operated log permits a native Team to work locally, but a
/// signed group requirement for independent witnesses must never be dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_team_admission_stops_when_independent_witnesses_are_required() {
    let fixture = governance::Fixture::with_stranger(3).await;
    let creator = &fixture.members[0];
    let peer = &fixture.members[1];
    let endpoint = creator.endpoint();
    let local = endpoint.space_info(fixture.space).await.unwrap();
    assert_eq!(local.label, rtk_types::ConfidentialityLabel::Sealed);
    assert!(local.members.contains(&peer.principal()));

    let template = rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Team);
    let options = rtk_sdk::space_management::CreationOptions {
        name: "witnessed team".into(),
        policy: None,
        confidentiality: template.policy.confidentiality,
        discoverability: template.policy.discoverability,
        group: rtk_mls::GroupPolicy {
            witness_keys: (0..2)
                .map(|_| {
                    rtk_crypto::SigningKey::generate(
                        &mut rand_core::OsRng,
                        rtk_crypto::KeyClass::Device,
                    )
                    .verifying_key()
                })
                .collect(),
            ..Default::default()
        },
        retention: None,
        default_burn: None,
        witness_k: Some(2),
        kt_max_staleness: None,
        verified_within: None,
    };
    let space = endpoint
        .create_named_space(template, rtk_sdk::SpaceKind::Group, options)
        .await
        .unwrap();
    let invitation = endpoint.invite(space, peer.principal()).await.unwrap();
    let rtk_sdk::JoinDecision::Offer(offer) = peer
        .endpoint()
        .consider_invitation(invitation)
        .await
        .unwrap()
    else {
        panic!("peer consents to the same Team template");
    };
    let error = endpoint.admit(*offer).await.unwrap_err();
    assert_eq!(error.outcome(), Outcome::PolicyInputStale);
    assert!(error.explanation().unwrap().contains("refresh the key log"));
    let after = endpoint.space_info(space).await.unwrap();
    assert_eq!(after.epoch, 0);
    assert!(!after.members.contains(&peer.principal()));
    fixture.close().await;
}
