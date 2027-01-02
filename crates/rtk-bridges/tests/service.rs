#![cfg(all(feature = "email", feature = "slack", feature = "github"))]
//! A bridge process's rounds (PRD §17.5, §17.6): they take an attachment from invitation to
//! mirroring, and a fault in one step never stops another.
#[path = "support/deployment.rs"]
mod deployment;
#[path = "support/enrollment.rs"]
mod enrollment;
#[path = "support/platform.rs"]
mod platform;
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod sdk;
#[path = "support/shown.rs"]
mod shown;
#[path = "support/world.rs"]
mod world;
use rtk_bridges::{
    Platform, attach,
    bridge::Adoption,
    inbound::{Inbound, InboundSource},
    outbound::operation_descriptors,
    registration::Registration,
    service::{Served, Service},
};
use rtk_types::Outcome;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use world::{NoFiles, SERIAL, Scenario, until};

/// Hands over the events it is given, or fails as a platform connection does.
#[derive(Default)]
struct Platform_ {
    down: AtomicBool,
    events: Mutex<Vec<rtk_bridges::ingest::VerifiedEvent>>,
}
struct Connection(Arc<Platform_>);
impl InboundSource for Connection {
    type Ack = ();
    async fn next(
        &self,
        _: &Registration,
    ) -> rtk_bridges::Result<Vec<(rtk_bridges::Result<Inbound>, ())>> {
        if self.0.down.load(Ordering::SeqCst) {
            return Err(Outcome::TargetUnavailable.into());
        }
        Ok(std::mem::take(&mut *self.0.events.lock().unwrap())
            .into_iter()
            .map(|event| (Ok(Inbound::Event(event)), ()))
            .collect())
    }
    async fn commit(&self, _: &Registration, _: Vec<()>) -> rtk_bridges::Result<()> {
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rounds_take_an_attachment_from_invitation_to_mirroring_and_isolate_faults() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::invited(Arc::new(rtk_env::SystemClock)).await;
    let trace = Arc::new(rtk_env::MemorySink::new());
    assert!(s.member.endpoint.trace_decisions(trace.clone()));
    let platform = Arc::new(Platform_::default());
    let service = Service {
        bridge: s.bridge.clone(),
        source: Connection(platform.clone()),
        files: NoFiles,
        spaces: vec![s.served()],
        pair_template: s.world.pki.template(rtk_policy::SpaceTemplate::Team),
    };
    // The bridge answers the invitation it finds at the broker.
    let first = service.round().await;
    assert_eq!(first.handoffs[0].1.as_ref().unwrap().answered, [s.id]);
    assert!(first.attachments.is_empty(), "nothing is adopted yet");
    // The attacher admits it; the next round joins the space.
    let attacher = Arc::new(rtk_env::MemorySink::new());
    assert!(s.alice.endpoint.trace_decisions(attacher.clone()));
    attach::admit_offers(&s.alice.endpoint, &s.a, None, &s.attacher_store, s.space)
        .await
        .unwrap();
    assert!(
        attacher
            .take()
            .iter()
            .any(|row| row.machine == "runtime.bridge.live"
                && row.decision == rtk_codec::to_vec(&true).unwrap())
    );
    assert!(service.round().await.handoffs[0].1.as_ref().unwrap().joined);
    for human in [&s.bob, &s.carol] {
        world::acknowledge_growth(human, s.space, s.member.principal).await;
    }
    world::review_destinations(&s.alice, s.space).await;
    attach::publish(&s.alice.endpoint, &s.a, &s.attacher)
        .await
        .unwrap();
    // Delay the first registration lookup after membership is established.
    // A definite refusal here would permanently skip this attachment.
    let outsider = s
        .world
        .member(
            9220,
            rtk_proto::PrincipalKind::Human,
            rtk_types::KeyCustody::PrincipalHeld,
        )
        .await;
    let client = s.world.client(&outsider).await;
    let (entered, mut waiting) = tokio::sync::watch::channel(false);
    let started = waiting.clone();
    rtk_env::failpoints::pause_once("broker.bridge_get", async move {
        entered.send(true).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    });
    let hidden = async {
        use rtk_types::HasOutcome;
        tokio::time::timeout(sdk::WAIT, waiting.changed())
            .await
            .unwrap()
            .unwrap();
        for space in [s.space, rtk_types::SpaceId::from_bytes([94; 16])] {
            let query = rtk_broker::wire::BridgeGet {
                space,
                registration: s.id,
                device: s.alice.device,
            };
            let start = tokio::time::Instant::now();
            let answer = client
                .request::<_, rtk_broker::wire::BridgeStatus>(&query, sdk::WAIT)
                .await;
            assert!(start.elapsed() >= std::time::Duration::from_millis(250));
            assert_eq!(answer.unwrap_err().outcome(), Outcome::NotFound);
        }
    };
    let adoption = until(&s.member.endpoint, || async {
        let round = service.round().await;
        let adopted = round.adopted.unwrap();
        // Wait for delivery only. The first lookup must settle adoption.
        (*started.borrow()).then_some(adopted)
    });
    let (adopted, ()) = tokio::join!(adoption, hidden);
    assert_eq!(adopted, [Adoption::Adopted(s.id)]);
    world::catch_up(&s.bob, s.space, &s.member).await;
    world::review_destinations(&s.bob, s.space).await;
    // Bob opts in and speaks; a platform user speaks; the platform connection then fails.
    s.opts_in(&s.bob, &s.b).await;
    s.says(&s.bob, &s.b, "out to the platform").await;
    let event = s
        .slack_event("ev-1", "U-human", "channel", "ts-1", "in from the platform")
        .await;
    platform.events.lock().unwrap().push(event);
    let round = service.round().await;
    let attachment = &round.attachments[0];
    assert_eq!(attachment.mirror.as_ref().unwrap().posted, 1);
    assert_eq!(attachment.inbound.as_ref().unwrap().accepted, 1);
    assert_eq!(s.texts(), ["out to the platform"]);
    assert!(
        trace
            .take()
            .iter()
            .any(|row| row.machine == "runtime.bridge.live"
                && row.decision == rtk_codec::to_vec(&true).unwrap())
    );
    // With the platform connection down, mirroring still runs.
    platform.down.store(true, Ordering::SeqCst);
    s.says(&s.bob, &s.b, "still going out").await;
    let round = service.round().await;
    let attachment = &round.attachments[0];
    assert_eq!(attachment.mirror.as_ref().unwrap().posted, 1);
    assert_eq!(
        attachment.inbound.as_ref().unwrap().deferred,
        Some(Outcome::TargetUnavailable),
        "the fault is reported where it happened"
    );
    assert_eq!(s.texts(), ["out to the platform", "still going out"]);
    // A removed attachment is not served again.
    attach::detach(&s.alice.endpoint, &s.a, &s.attacher)
        .await
        .unwrap();
    let round = service.round().await;
    assert!(round.attachments.is_empty() || round.attachments[0].mirror.is_err());
    assert_eq!(s.fake.count(), 2);
}

/// Whoever attached the bridge was told that it is attached. Why it does not join is in its log:
/// once, however many rounds find the same invitation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bridge_says_once_why_it_does_not_answer_an_invitation() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::invited(Arc::new(rtk_env::SystemClock)).await;
    let count = || shown::refusals(s.id, "this bridge was attached to a space and");
    let previous = count();
    let lines = || count() - previous;
    assert_eq!(lines(), 0);
    for (invitation, said) in [(vec![1], 1), (vec![2], 2)] {
        let _: rtk_broker::wire::Accepted =
            s.a.request(
                &rtk_broker::wire::BridgeHandoffSubmit {
                    space: s.space,
                    registration: s.id,
                    invitation: Some(invitation),
                    offer: None,
                    welcome: None,
                    recipient: Some(s.member.principal),
                },
                sdk::WAIT,
            )
            .await
            .unwrap();
        for _ in 0..3 {
            let served = s.bridge.serve_handoffs(&s.served()).await.unwrap();
            assert!(served.answered.is_empty());
            assert_eq!(lines(), said);
        }
    }
    // One it can read is answered all the same.
    attach::invite(&s.alice.endpoint, &s.a, None, &s.attacher)
        .await
        .unwrap();
    let served = s.bridge.serve_handoffs(&s.served()).await.unwrap();
    assert_eq!(served.answered, [s.id]);
    assert_eq!(lines(), 2);
}

/// The bridge runs a version that answers in another shape. The log of whoever attached it says once
/// what to do.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_that_cannot_be_read_is_told_once() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::invited(Arc::new(rtk_env::SystemClock)).await;
    let submit = rtk_broker::wire::BridgeHandoffSubmit {
        space: s.space,
        registration: s.id,
        invitation: None,
        offer: Some(vec![1]),
        welcome: None,
        recipient: None,
    };
    let _: rtk_broker::wire::Accepted = s.m.request(&submit, sdk::WAIT).await.unwrap();
    let lines = || shown::refusals(s.id, "the answer of the bridge cannot be read here");
    assert_eq!(lines(), 0);
    for _ in 0..3 {
        assert!(!drive(&s, &s.attacher).await.unwrap());
        assert_eq!(lines(), 1);
    }
}

/// What a bridge sends back in place of its own answer, or that answer.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Sent {
    CardOfSomebodyElse,
    /// A card without what the log shows proves none of its devices.
    CardWithoutProof,
    AnswerToAnotherAttachment,
    Genuine,
}

/// The attacher learns who the bridge is from the bridge's own answer. An answer with another card,
/// or to the invitation of another attachment, admits nobody and introduces nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_attacher_takes_only_the_answer_and_card_of_the_bridge_it_attached() {
    let _serial = SERIAL.lock().await;
    for sent in [
        Sent::CardOfSomebodyElse,
        Sent::CardWithoutProof,
        Sent::AnswerToAnotherAttachment,
        Sent::Genuine,
    ] {
        Box::pin(answered_with(sent)).await;
    }
}
/// What the bridge says of its operator before it consents to join `space`.
async fn declares_operator(s: &Scenario, space: rtk_types::SpaceId) {
    use rtk_labels::inventory::{
        Destination, DestinationId, DestinationKind, EgressDeclaration, Placement,
    };
    let mut destination = Destination {
        id: DestinationId([0; 16]),
        name: Platform::Slack.display_name().into(),
        kind: DestinationKind::Bridge {
            platform: Platform::Slack.name().into(),
            mode: rtk_proto::BridgeMode::Mirror,
        },
        placement: Placement::Service {
            operator: Some(world::OPERATOR.parse().unwrap()),
            infrastructure: None,
        },
    };
    destination.id = destination.expected_id().unwrap();
    let bridge = &s.member.endpoint;
    let declaration = EgressDeclaration {
        space,
        member: s.member.principal,
        device: s.member.device,
        policy_generation: rtk_types::Generation(0),
        issued_at: bridge.now(),
        refresh_interval: rtk_types::DurationMs::from_days(1),
        destinations: vec![destination],
        persists_plaintext_to_disk: true,
        user_backup: false,
        backup_includes_custodian_keys: false,
        unmediated_paths: Vec::new(),
        unknown_paths: Vec::new(),
    };
    bridge.prepare_join_egress(declaration).await.unwrap();
}
async fn answered_with(sent: Sent) {
    let s = Scenario::invited(Arc::new(rtk_env::SystemClock)).await;
    let (alice, bridge) = (&s.alice.endpoint, &s.member.endpoint);
    let team = s.world.pki.template(rtk_policy::SpaceTemplate::Team);
    let elsewhere = alice.create_space(team, rtk_sdk::SpaceKind::Group).await;
    let elsewhere = elsewhere.unwrap();

    // The broker keeps the first answer to an invitation, so this one is made beside it.
    let read = rtk_broker::wire::BridgeHandoffRead { space: s.space };
    let left: rtk_broker::wire::BridgeHandoffs = s.m.request(&read, sdk::WAIT).await.unwrap();
    let mut handoff = rtk_codec::from_slice(&left.invitations[0].1).unwrap();
    let mut space = s.space;
    if sent == Sent::AnswerToAnotherAttachment {
        let invited = alice.invite_handoff(None, elsewhere, s.member.principal);
        (handoff, space) = (invited.await.unwrap(), elsewhere);
    }
    declares_operator(&s, space).await;
    let offer = match bridge.consider_handoff(None, space, handoff).await.unwrap() {
        rtk_sdk::JoinDecision::Offer(offer) => *offer,
        _ => panic!("the operator named the space"),
    };
    let whose = match sent {
        Sent::CardOfSomebodyElse => &s.bob.endpoint,
        _ => bridge,
    };
    let card = whose.own_card(None).await.unwrap();
    let mut answer = serde_json::to_value(attach::Answer { offer, card }).unwrap();
    if sent == Sent::CardWithoutProof {
        answer["card"]["facts"]["kt"] = serde_json::json!([]);
    }
    let answer: attach::Answer = serde_json::from_value(answer).unwrap();
    let submit = rtk_broker::wire::BridgeHandoffSubmit {
        space: s.space,
        registration: s.id,
        invitation: None,
        offer: Some(rtk_codec::to_vec(&answer).unwrap()),
        welcome: None,
        recipient: None,
    };
    let _: rtk_broker::wire::Accepted = s.m.request(&submit, sdk::WAIT).await.unwrap();

    let admitted = attach::admit_offers(alice, &s.a, None, &s.attacher_store, s.space).await;
    if sent == Sent::Genuine {
        assert_eq!(admitted.unwrap(), [s.id]);
        return;
    }
    assert!(admitted.map_or(true, |admitted| admitted.is_empty()));
    let met = alice.identity_facts(s.member.principal).await;
    assert!(met.is_err(), "{sent:?} introduced the bridge");
    for space in [s.space, elsewhere] {
        let info = alice.space_info(space).await.unwrap();
        assert!(!info.members.contains(&s.member.principal), "{sent:?}");
    }
}

/// A bridge has no manifest of its own. It joins the spaces its operator named and no others, also
/// when the operator takes one back between the bridge's answer and its Welcome.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bridge_joins_the_spaces_its_operator_named_and_no_others() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::invited(Arc::new(rtk_env::SystemClock)).await;
    let bridge = &s.member.endpoint;
    assert!(
        bridge
            .consent_manifest(s.member.principal)
            .await
            .unwrap()
            .is_none()
    );
    let platform = Arc::new(Platform_::default());
    let named = |spaces| Service {
        bridge: s.bridge.clone(),
        source: Connection(platform.clone()),
        files: NoFiles,
        spaces,
        pair_template: s.world.pki.template(rtk_policy::SpaceTemplate::Team),
    };
    let admitted = async || {
        let (endpoint, store) = (&s.alice.endpoint, &s.attacher_store);
        attach::admit_offers(endpoint, &s.a, None, store, s.space)
            .await
            .unwrap()
    };
    assert!(named(Vec::new()).round().await.handoffs.is_empty());
    assert!(admitted().await.is_empty(), "nothing was answered");
    let answered = named(vec![s.served()]).round().await;
    assert_eq!(answered.handoffs[0].1.as_ref().unwrap().answered, [s.id]);
    assert_eq!(admitted().await, [s.id]);
    // The operator takes the space out and starts the bridge again: the Welcome is left unread.
    assert!(named(Vec::new()).round().await.handoffs.is_empty());
    assert!(bridge.space_info(s.space).await.is_err());
    // A Welcome that comes any other way is no word of the operator's.
    let read = rtk_broker::wire::BridgeHandoffRead { space: s.space };
    let left: rtk_broker::wire::BridgeHandoffs = s.m.request(&read, sdk::WAIT).await.unwrap();
    let welcome: rtk_sdk::Welcome = rtk_codec::from_slice(&left.welcomes[0].1).unwrap();
    assert!(bridge.accept_welcome(welcome).await.is_err());
    let joined = named(vec![s.served()]).round().await;
    assert!(joined.handoffs[0].1.as_ref().unwrap().joined);
}

/// The operator names who made each space. Under the same ID a space that somebody else made is
/// refused before anything of its invitation is answered, and a Welcome to it is left unread.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bridge_joins_only_the_space_of_the_creator_its_operator_named() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::invited(Arc::new(rtk_env::SystemClock)).await;
    let bridge = &s.member.endpoint;
    let another = Served {
        creator: s.bob.principal,
        ..s.served()
    };
    let none = rtk_bridges::bridge::Handoffs::default();
    assert_eq!(s.bridge.serve_handoffs(&another).await.unwrap(), none);
    let (endpoint, store) = (&s.alice.endpoint, &s.attacher_store);
    let admitted = async || {
        let offers = attach::admit_offers(endpoint, &s.a, None, store, s.space);
        offers.await.unwrap()
    };
    assert!(admitted().await.is_empty(), "nothing was answered");
    let served = s.bridge.serve_handoffs(&s.served()).await.unwrap();
    assert_eq!(served.answered, [s.id]);
    assert_eq!(admitted().await, [s.id]);
    // The operator corrects the name between the answer and the Welcome.
    assert!(!s.bridge.serve_handoffs(&another).await.unwrap().joined);
    assert!(bridge.space_info(s.space).await.is_err());
    assert!(s.bridge.serve_handoffs(&s.served()).await.unwrap().joined);
}

/// Whoever wrote a rule for the bridge stands above the list of spaces: a `deny` refuses, and an
/// `ask` puts one question that goes on waiting, whose answer reaches the attacher.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rule_for_the_bridge_stands_above_the_spaces_its_operator_named() {
    use rtk_proto::ConsentDecision;
    let _serial = SERIAL.lock().await;
    for decision in [ConsentDecision::Deny, ConsentDecision::Ask] {
        let s = Scenario::invited(Arc::new(rtk_env::SystemClock)).await;
        let bridge = &s.member.endpoint;
        rules(&s, decision).await;
        let mut asked = std::collections::BTreeSet::new();
        for _ in 0..3 {
            let served = s.bridge.serve_handoffs(&s.served()).await.unwrap();
            assert!(served.answered.is_empty(), "{decision:?}");
            let waiting = bridge.airlock().await.unwrap();
            asked.extend(waiting.into_iter().map(|held| held.proposal));
        }
        if decision == ConsentDecision::Deny {
            assert!(asked.is_empty());
            continue;
        }
        assert_eq!(asked.len(), 1, "one question, not one for each round");
        sdk::accept_from_airlock(&s.member, s.space).await;
        let served = s.bridge.serve_handoffs(&s.served()).await.unwrap();
        assert_eq!(served.answered, [s.id]);
        let (endpoint, store) = (&s.alice.endpoint, &s.attacher_store);
        let admitted = attach::admit_offers(endpoint, &s.a, None, store, s.space).await;
        assert_eq!(admitted.unwrap(), [s.id]);
        assert!(s.bridge.serve_handoffs(&s.served()).await.unwrap().joined);
    }
}

/// Nobody invited the bridge to a space its operator named, or nobody does any more. The server does not
/// say whether there is such a space. For the round that means that nothing waits, and a question that is
/// left from an earlier invitation is withdrawn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_space_without_an_invitation_is_no_fault_of_the_round() {
    let _serial = SERIAL.lock().await;
    let clock = world::OffsetClock::default();
    let s = Scenario::invited(Arc::new(clock.clone())).await;
    let (alice, bridge) = (&s.alice.endpoint, &s.member.endpoint);
    let team = s.world.pki.template(rtk_policy::SpaceTemplate::Team);
    let elsewhere = alice.create_space(team, rtk_sdk::SpaceKind::Group).await;
    let elsewhere = elsewhere.unwrap();
    rules(&s, rtk_proto::ConsentDecision::Ask).await;
    // Alice's endpoint made an invitation, and none was left at the server.
    let invited = alice.invite_handoff(None, elsewhere, s.member.principal);
    let decided = bridge.consider_handoff(None, elsewhere, invited.await.unwrap());
    decided.await.unwrap();
    assert_eq!(bridge.airlock().await.unwrap().len(), 1, "the question");
    let service = Service {
        bridge: s.bridge.clone(),
        source: Connection(Arc::new(Platform_::default())),
        files: NoFiles,
        spaces: vec![
            Served {
                id: elsewhere,
                ..s.served()
            },
            s.served(),
        ],
        pair_template: s.world.pki.template(rtk_policy::SpaceTemplate::Team),
    };
    let round = service.round().await;
    assert_eq!(
        round.handoffs[0].1.as_ref().unwrap(),
        &rtk_bridges::bridge::Handoffs::default()
    );
    assert!(round.handoffs[1].1.is_ok());
    assert!(round.adopted.is_ok() && round.media.is_ok());
    let live = bridge.airlock().await.unwrap();
    assert_eq!(live.len(), 2);
    assert!(live.iter().any(|item| item.space == elsewhere));
    assert!(live.iter().any(|item| item.space == s.space));
    // It goes on listing nothing for longer than any search takes: that invitation is no more.
    clock.advance(rtk_types::DurationMs::from_mins(2));
    let _ = service.round().await;
    let live = bridge.airlock().await.unwrap();
    assert!(live.iter().all(|item| item.space == s.space), "{live:?}");
    let last = live.iter().map(|item| item.until).max().unwrap();
    clock.advance(last.saturating_since(bridge.now()));
    assert!(bridge.airlock().await.unwrap().is_empty());
}

/// A slow handoff lookup must leave a controller's live question alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_invitation_is_still_waiting() {
    use rtk_broker::wire::{BridgeHandoffRead, BridgeHandoffs};
    use rtk_types::HasOutcome;
    let _serial = SERIAL.lock().await;
    let s = Scenario::invited(Arc::new(rtk_env::SystemClock)).await;
    rules(&s, rtk_proto::ConsentDecision::Ask).await;
    let endpoint = &s.member.endpoint;
    s.bridge.serve_handoffs(&s.served()).await.unwrap();
    let before = endpoint.airlock().await.unwrap();
    assert_eq!(before.len(), 1);

    let missing = BridgeHandoffRead {
        space: rtk_types::SpaceId::from_bytes([91; 16]),
    };
    let absent = s.m.request::<_, BridgeHandoffs>(&missing, sdk::WAIT).await;
    let absent = absent.err().unwrap().outcome();
    assert_eq!(absent, Outcome::NotFound);

    // Alice's lookup occupies the actor while the bridge asks again on its own session.
    let (entered, seen) = tokio::sync::oneshot::channel();
    let (release, hold) = tokio::sync::oneshot::channel::<()>();
    rtk_env::failpoints::pause_once("broker.handoff_scan", async move {
        let _ = entered.send(());
        let _ = hold.await;
    });
    let read = BridgeHandoffRead { space: s.space };
    let (owner, during) = tokio::join!(s.a.request::<_, BridgeHandoffs>(&read, sdk::WAIT), async {
        tokio::time::timeout(sdk::WAIT, seen)
            .await
            .unwrap()
            .unwrap();
        let observed = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let late = s.m.request::<_, BridgeHandoffs>(&read, sdk::WAIT).await;
            assert_eq!(late.err().unwrap().outcome(), absent);
            assert_eq!(
                s.bridge.serve_handoffs(&s.served()).await.unwrap(),
                rtk_bridges::bridge::Handoffs::default()
            );
            endpoint.airlock().await.unwrap()
        })
        .await;
        let _ = release.send(());
        observed
    });
    owner.unwrap();
    let still_there: BridgeHandoffs = s.m.request(&read, sdk::WAIT).await.unwrap();
    assert_eq!(still_there.invitations.len(), 1);
    let during = during.expect("the undecided lookup must be bounded");
    assert_eq!(during.len(), 1, "a delay withdrew an outstanding question");
    assert_eq!(during[0].proposal, before[0].proposal);
}

/// The invited bridge is no member. It gets what was left for it also when the server takes longer than a
/// look-up may, once it found the invitation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invited_bridge_gets_a_slow_answer() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::invited(Arc::new(rtk_env::SystemClock)).await;
    let read = rtk_broker::wire::BridgeHandoffRead { space: s.space };
    let slow = std::time::Duration::from_millis(600);
    let until = tokio::time::Instant::now() + sdk::WAIT;
    loop {
        rtk_env::failpoints::pause_once("broker.visible", tokio::time::sleep(slow));
        let start = tokio::time::Instant::now();
        let left: Result<rtk_broker::wire::BridgeHandoffs, _> = s.m.request(&read, sdk::WAIT).await;
        // Another request may have met the pause instead, or the decision came too late.
        if start.elapsed() >= slow
            && let Ok(left) = &left
        {
            assert_eq!(left.invitations.len(), 1);
            break;
        }
        let answered = left.map(|left| left.invitations.len());
        assert!(tokio::time::Instant::now() < until, "{answered:?}");
    }
}

/// An attachment that was detached before the bridge answered it, and one that was detached between
/// its answer and its Welcome, hold up nothing for the attachment that stands beside them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_detached_attachment_holds_up_no_other() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::invited(Arc::new(rtk_env::SystemClock)).await;
    let alice = &s.alice.endpoint;
    // IDs before and after the one that stands: the broker lists them in that order.
    let others = [another(&s, 1).await, another(&s, 200).await];
    let invited = async |attachment| {
        let invited = attach::invite(alice, &s.a, None, attachment).await;
        invited.unwrap();
    };
    let detached = async |attachment| {
        attach::detach(alice, &s.a, attachment).await.unwrap();
    };
    invited(&others[0]).await;
    let listed = async || left_at_broker(&s).await.invitations.len();
    assert_eq!(listed().await, 2);
    detached(&others[0]).await;
    assert_eq!(listed().await, 1, "nobody is asked for what has ended");
    let served = s.bridge.serve_handoffs(&s.served()).await.unwrap();
    assert_eq!(served.answered, [s.id]);
    let admitted = attach::admit_offers(alice, &s.a, None, &s.attacher_store, s.space).await;
    assert_eq!(admitted.unwrap(), [s.id]);
    invited(&others[1]).await;
    detached(&others[1]).await;
    let served = s.bridge.serve_handoffs(&s.served()).await.unwrap();
    assert!(served.joined && served.answered.is_empty(), "{served:?}");
}

/// Another attachment of this world's bridge, approved and not yet invited to.
async fn another(s: &Scenario, id: u8) -> Registration {
    another_approved_by(s, id, &s.bob).await
}
async fn another_approved_by(s: &Scenario, id: u8, approver: &sdk::Member) -> Registration {
    let plan = s.plan(rtk_types::RegistrationId::from_bytes([id; 16]), 1);
    s.approve_attachment(&plan, &[approver]).await;
    let (store, now) = (s.attacher_store.clone(), s.world.pki.now());
    let milestones = world::milestones();
    let begun = attach::begin(
        &s.alice.endpoint,
        &s.a,
        store,
        &milestones,
        &plan,
        None,
        now,
    );
    begun.await.unwrap()
}
/// What the broker holds for the bridge.
async fn left_at_broker(s: &Scenario) -> rtk_broker::wire::BridgeHandoffs {
    let read = rtk_broker::wire::BridgeHandoffRead { space: s.space };
    s.m.request(&read, sdk::WAIT).await.unwrap()
}
/// Alice's daemon looks after the attachment once.
async fn drive(s: &Scenario, attachment: &Registration) -> rtk_bridges::Result<bool> {
    attach::drive(&s.alice.endpoint, &s.a, None, &s.attacher_store, attachment).await
}
async fn has_bridge(s: &Scenario, member: &sdk::Member) -> bool {
    let info = member.endpoint.space_info(s.space).await.unwrap();
    info.members.contains(&s.member.principal)
}

/// Whoever attached the bridge stops while they let it in: before its Welcome was left, or right after.
/// They go on where they stopped, and the bridge joins.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn letting_a_bridge_in_is_finished_after_a_stop() {
    let _serial = SERIAL.lock().await;
    for stop in ["bridge.attach.added", "bridge.attach.welcomed"] {
        let s = Scenario::invited(Arc::new(rtk_env::SystemClock)).await;
        s.bridge.serve_handoffs(&s.served()).await.unwrap();
        rtk_env::failpoints::set(stop, rtk_env::failpoints::Action::Error);
        let stopped = drive(&s, &s.attacher).await;
        rtk_env::failpoints::remove(stop);
        assert!(stopped.is_err() && !s.attacher.admitted().await.unwrap());
        assert!(has_bridge(&s, &s.alice).await, "it was added");
        let epoch = async || s.alice.endpoint.space_info(s.space).await.unwrap().epoch;
        let before = epoch().await;
        assert!(drive(&s, &s.attacher).await.unwrap(), "{stop}");
        assert_eq!(epoch().await, before, "nobody is added twice");
        assert!(!attach::found_inside(&s.attacher).await.unwrap());
        assert!(s.bridge.serve_handoffs(&s.served()).await.unwrap().joined);
    }
}

/// The answer to an invitation can be lost on its way back. The same one is left again, also when the
/// bridge has answered by then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bridge_can_be_invited_again_after_it_answered() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::invited(Arc::new(rtk_env::SystemClock)).await;
    let invite = async || attach::invite(&s.alice.endpoint, &s.a, None, &s.attacher).await;
    let first = left_at_broker(&s).await.invitations;
    invite().await.unwrap();
    assert!(left_at_broker(&s).await.invitations == first);
    let served = s.bridge.serve_handoffs(&s.served()).await.unwrap();
    assert_eq!(served.answered, [s.id]);
    invite().await.unwrap();
    assert!(drive(&s, &s.attacher).await.unwrap());
    assert!(s.bridge.serve_handoffs(&s.served()).await.unwrap().joined);
}

/// A bridge that was just detached is attached again before it is out. It leaves first, and is let in
/// anew for the new attachment.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bridge_attached_again_while_it_leaves_comes_back() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    s.adopted().await;
    let alice = &s.alice.endpoint;
    attach::detach(alice, &s.a, &s.attacher).await.unwrap();
    let ended = alice.announce_detached(s.space, s.id).await.unwrap();
    s.a.wait_accepted(ended, sdk::WAIT).await.unwrap();
    let again = another(&s, 40).await;
    assert!(!drive(&s, &again).await.unwrap(), "it has to leave");
    assert!(has_bridge(&s, &s.alice).await);
    // It answers nothing while it is still inside.
    let served = s.bridge.serve_handoffs(&s.served()).await.unwrap();
    assert!(served.answered.is_empty(), "{served:?}");
    assert!(s.bridge.leave_where_ended(s.space).await.unwrap());
    until(&s.member.endpoint, || async {
        let _ = s.bridge.serve_handoffs(&s.served()).await;
        drive(&s, &again).await.unwrap().then_some(())
    })
    .await;
    assert!(!attach::found_inside(&again).await.unwrap());
    until(&s.member.endpoint, || async {
        let served = s.bridge.serve_handoffs(&s.served()).await.unwrap();
        served.joined.then_some(())
    })
    .await;
    assert!(has_bridge(&s, &s.member).await);
}

/// The bridge was let in and taken out while its service was off, and then let in for another
/// attachment. Both Welcomes wait for it, and it joins by the last one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bridge_that_was_off_joins_by_the_last_welcome() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::invited(Arc::new(rtk_env::SystemClock)).await;
    let alice = &s.alice.endpoint;
    let again = another(&s, 40).await;
    assert!(!drive(&s, &again).await.unwrap(), "it has to answer first");
    let served = s.bridge.serve_handoffs(&s.served()).await.unwrap();
    assert_eq!(served.answered.len(), 2, "{served:?}");
    assert!(drive(&s, &s.attacher).await.unwrap());
    attach::detach(alice, &s.a, &s.attacher).await.unwrap();
    let removal = alice.remove_device(s.space, s.member.device).await.unwrap();
    s.a.wait_accepted(removal, sdk::WAIT).await.unwrap();
    assert!(drive(&s, &again).await.unwrap());
    assert_eq!(left_at_broker(&s).await.welcomes.len(), 2);
    let served = s.bridge.serve_handoffs(&s.served()).await.unwrap();
    assert!(served.joined, "{served:?}");
    let epoch = alice.space_info(s.space).await.unwrap().epoch;
    until(&s.member.endpoint, || async {
        let info = s.member.endpoint.space_info(s.space).await.unwrap();
        (info.state == rtk_sdk::SpaceState::Active && info.epoch >= epoch).then_some(())
    })
    .await;
}

/// A bridge that is in the space already for another attachment is not let in a second time. It goes when
/// the last attachment that stood for it has ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bridge_that_is_in_already_is_attached_as_it_is() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let original = s.adopted().await;
    let pair = s
        .bridge
        .start_talking(
            &original,
            world::account_of("U-dan"),
            s.bob.principal,
            s.world.pki.template(rtk_policy::SpaceTemplate::Team),
            false,
        )
        .await
        .unwrap()
        .registration
        .unwrap();
    s.bob_opts_in().await;
    s.says(&s.bob, &s.b, "before renewal").await;
    assert_eq!(s.bridge.mirror_pass(&original).await.unwrap().posted, 1);
    let alice = &s.alice.endpoint;
    let second = another(&s, 40).await;
    // The pre-renewal format stored the adoption time but no mirror ranges.
    let db = rtk_store::EndpointStore::open(s._dir.path().join("bridge-role/bridge.db")).unwrap();
    let adopted = |id: rtk_types::RegistrationId| {
        db.with_txn(|tx| {
            let key = rtk_codec::to_vec(&("rtk-bridges", "adopted-at", id)).unwrap();
            Ok(tx
                .query_row("SELECT value FROM endpoint_kv WHERE key=?1", [key], |row| {
                    row.get::<_, Vec<u8>>(0)
                })
                .unwrap())
        })
        .unwrap()
    };
    let since = adopted(s.id);
    db.with_txn(|tx| {
        for key in [
            rtk_codec::to_vec(&("rtk-bridges", "mirror-begun", s.id)).unwrap(),
            rtk_codec::to_vec(&("rtk-bridges", "mirror-current", s.space)).unwrap(),
        ] {
            assert_eq!(
                tx.execute("DELETE FROM endpoint_kv WHERE key=?1", [key])
                    .unwrap(),
                1
            );
        }
        Ok(())
    })
    .unwrap();
    let epoch = async || alice.space_info(s.space).await.unwrap().epoch;
    let before = epoch().await;
    assert!(drive(&s, &second).await.unwrap());
    assert!(attach::found_inside(&second).await.unwrap());
    assert_eq!(epoch().await, before);
    attach::publish(alice, &s.a, &second).await.unwrap();
    let next = second.config().id;
    until(&s.member.endpoint, || async {
        s.bridge
            .adopt()
            .await
            .unwrap()
            .contains(&Adoption::Adopted(next))
            .then_some(())
    })
    .await;
    let replacement = s.bridge.registration(next).await.unwrap();
    assert!(s.bridge.serving(&replacement).await);
    assert_eq!(
        adopted(next),
        since,
        "a renewal inherits the unread interval"
    );
    assert!(
        s.bridge
            .registration(pair)
            .await
            .unwrap()
            .is_live(s.world.pki.now())
            .await
    );
    let event = s
        .slack_event("renewed", "U-human", "channel", "ts-2", "new attachment")
        .await;
    assert!(
        s.bridge
            .ingest_event(&replacement, Inbound::Event(event), &NoFiles, &*s.m)
            .await
            .unwrap()
    );
    assert!(
        s.member
            .endpoint
            .ingest_receipt(next, "renewed".into())
            .await
            .unwrap()
            .is_some()
    );
    s.bridge.mirror_pass(&replacement).await.unwrap();
    assert_eq!(s.texts(), ["before renewal"]);
    world::catch_up(&s.carol, s.space, &s.member).await;
    world::review_destinations(&s.carol, s.space).await;
    s.says(&s.carol, &s.c, "new message without opt-in").await;
    s.bridge.mirror_pass(&original).await.unwrap();
    assert_eq!(
        s.bridge.mirror_pass(&replacement).await.unwrap().withheld,
        1
    );
    assert_eq!(s.texts().len(), 2);
    for (attachment, leaves) in [(&s.attacher, false), (&second, true)] {
        let id = attachment.config().id;
        attach::detach(alice, &s.a, attachment).await.unwrap();
        let ended = alice.announce_detached(s.space, id).await.unwrap();
        s.a.wait_accepted(ended, sdk::WAIT).await.unwrap();
        sdk::eventually(&s.member.endpoint, || async {
            let held = s.member.endpoint.bridge_attachments(s.space).await.unwrap();
            held.iter().all(|row| row.attachment.registration != id)
        })
        .await;
        let left = s.bridge.leave_where_ended(s.space).await.unwrap();
        assert_eq!(left, leaves);
        assert_eq!(!alice.departures(s.space).await.unwrap().is_empty(), leaves);
    }
}

/// Taking back a renewal leaves the attachment it was to replace at work.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attachment_goes_on_when_its_replacement_ends_first() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let original = s.adopted().await;
    s.bob_opts_in().await;
    s.says(&s.bob, &s.b, "before").await;
    assert_eq!(s.bridge.mirror_pass(&original).await.unwrap().posted, 1);
    s.says(&s.bob, &s.b, "backlog").await;
    let alice = &s.alice.endpoint;
    let second = another(&s, 40).await;
    assert!(drive(&s, &second).await.unwrap());
    attach::publish(alice, &s.a, &second).await.unwrap();
    let next = second.config().id;
    until(&s.member.endpoint, || async {
        s.bridge
            .adopt()
            .await
            .unwrap()
            .contains(&Adoption::Adopted(next))
            .then_some(())
    })
    .await;
    let replacement = s.bridge.registration(next).await.unwrap();
    for member in [&s.carol, &s.bob] {
        world::catch_up(member, s.space, &s.member).await;
        world::review_destinations(member, s.space).await;
    }
    s.says(&s.carol, &s.c, "covered").await;
    assert_eq!(
        s.bridge.mirror_pass(&replacement).await.unwrap().withheld,
        1
    );
    attach::detach(alice, &s.a, &second).await.unwrap();
    let ended = alice.announce_detached(s.space, next).await.unwrap();
    s.a.wait_accepted(ended, sdk::WAIT).await.unwrap();
    until(&s.member.endpoint, || async {
        let held = s.member.endpoint.bridge_attachments(s.space).await.unwrap();
        held.iter()
            .all(|row| row.attachment.registration != next)
            .then_some(())
    })
    .await;
    s.bridge.adopt().await.unwrap();
    assert!(s.bridge.serving(&original).await);
    let event = s
        .slack_event("restored", "human", "channel", "restored-ts", "back")
        .await;
    assert!(
        s.bridge
            .ingest_event(&original, Inbound::Event(event), &NoFiles, &*s.m)
            .await
            .unwrap()
    );
    s.says(&s.bob, &s.b, "after").await;
    let report = s.bridge.mirror_pass(&original).await.unwrap();
    assert_eq!(report.posted, 2);
    assert_eq!(report.withheld, 0);
    assert_eq!(s.texts().len(), 4);
}

/// What a bridge proposed for an attachment that ended is asked no more, though another attachment
/// of the same bridge stands.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proposal_ends_with_the_attachment_it_was_made_for() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let registration = s.adopted().await;
    let (alice, bob) = (&s.alice.endpoint, &s.bob.endpoint);
    let dir = tempfile::tempdir().unwrap();
    let store = rtk_bridges::store::BridgeStore::new(
        rtk_store::EndpointStore::open(dir.path().join("principal.db")).unwrap(),
        s.world.pki.pool.clone(),
    );
    let waiting = async || {
        let bridge = s.member.principal;
        rtk_bridges::principal::operation_proposals(bob, &store, s.space, bridge)
            .await
            .unwrap()
            .len()
    };
    let command = s.slack_command("U-1", "/deploy", "1.0").await;
    s.bridge
        .ingest_event(&registration, Inbound::Event(command), &NoFiles, &*s.m)
        .await
        .unwrap();
    until(bob, || async { (waiting().await == 1).then_some(()) }).await;
    let second = another(&s, 40).await;
    assert!(drive(&s, &second).await.unwrap());
    attach::publish(alice, &s.a, &second).await.unwrap();
    let stand = async || bob.bridge_attachments(s.space).await.unwrap();
    until(bob, || async { (stand().await.len() == 2).then_some(()) }).await;
    assert_eq!(waiting().await, 1, "the first attachment still stands");
    attach::detach(alice, &s.a, &s.attacher).await.unwrap();
    let ended = alice.announce_detached(s.space, s.id).await.unwrap();
    s.a.wait_accepted(ended, sdk::WAIT).await.unwrap();
    until(bob, || async {
        let left = stand().await;
        left.iter()
            .all(|row| row.attachment.registration != s.id)
            .then_some(())
    })
    .await;
    assert_eq!(stand().await.len(), 1);
    assert_eq!(waiting().await, 0);
    attach::detach(alice, &s.a, &second).await.unwrap();
    let ended = alice
        .announce_detached(s.space, second.config().id)
        .await
        .unwrap();
    s.a.wait_accepted(ended, sdk::WAIT).await.unwrap();
    until(bob, || async { stand().await.is_empty().then_some(()) }).await;
    assert_eq!(
        waiting().await,
        0,
        "the last removal cannot revive a proposal"
    );
}

/// A bridge whose service stays away for a day finds no Welcome any more. Whoever attached it is told,
/// and nobody is told so of a bridge that came.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bridge_that_was_let_in_and_never_came_is_known() {
    let _serial = SERIAL.lock().await;
    for comes in [false, true] {
        let clock = world::OffsetClock::default();
        let s = Scenario::invited(Arc::new(clock.clone())).await;
        s.bridge.serve_handoffs(&s.served()).await.unwrap();
        assert!(drive(&s, &s.attacher).await.unwrap());
        if comes {
            assert!(s.bridge.serve_handoffs(&s.served()).await.unwrap().joined);
        }
        s.settled().await;
        if comes {
            s.adopted().await;
        }
        let never = async || {
            attach::never_came(&s.alice.endpoint, &s.attacher)
                .await
                .unwrap()
        };
        assert!(!never().await);
        clock.advance(rtk_types::DurationMs::from_hours(23));
        assert!(!never().await, "its Welcome still waits");
        clock.advance(rtk_types::DurationMs::from_hours(2));
        if comes {
            sdk::eventually(&s.alice.endpoint, || async { !never().await }).await;
        } else {
            assert!(never().await);
        }
    }
}

/// An invitation the bridge cannot read, and an answer the attacher cannot take now, hold up nobody
/// whose turn comes after them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_cannot_be_served_now_holds_up_no_other_attachment() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::invited(Arc::new(rtk_env::SystemClock)).await;
    let first = another(&s, 1).await;
    let id = first.config().id;
    let submit = async |client: &rtk_sdk::BrokerClient, invitation, offer| {
        let recipient = Option::is_some(&invitation).then_some(s.member.principal);
        let submit = rtk_broker::wire::BridgeHandoffSubmit {
            space: s.space,
            registration: id,
            invitation,
            offer,
            welcome: None,
            recipient,
        };
        let sent: rtk_broker::wire::Accepted = client.request(&submit, sdk::WAIT).await.unwrap();
        drop(sent);
    };
    submit(&s.a, Some(vec![1]), None).await;
    let served = s.bridge.serve_handoffs(&s.served()).await.unwrap();
    assert_eq!(served.answered, [s.id]);
    submit(&s.m, None, Some(vec![1])).await;
    assert!(drive(&s, &s.attacher).await.unwrap());
    assert!(!first.admitted().await.unwrap());
}

/// The bridge answered two attachments, and the approver of one of them has left since. Only the other
/// one lets it in, although one pass looks at both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_is_let_in_for_an_attachment_whose_approver_left() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::invited(Arc::new(rtk_env::SystemClock)).await;
    // It comes before the other one in every list.
    let void = another_approved_by(&s, 0, &s.carol).await;
    let (alice, a) = (&s.alice.endpoint, &s.a);
    attach::invite(alice, a, None, &void).await.unwrap();
    assert!(void.config().id < s.id);
    let served = s.bridge.serve_handoffs(&s.served()).await.unwrap();
    assert_eq!(served.answered.len(), 2);
    let removal = alice.remove_device(s.space, s.carol.device).await;
    a.wait_accepted(removal.unwrap(), sdk::WAIT).await.unwrap();
    let admitted = attach::admit_offers(alice, a, None, &s.attacher_store, s.space).await;
    assert_eq!(admitted.unwrap(), [s.id]);
    assert!(!void.admitted().await.unwrap());
}

/// An operator whose rules make the bridge ask gets one question for each attachment. It stays as it
/// was shown until it is answered, a no is final, and it goes when nobody waits for the answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bridges_operator_is_asked_once_for_each_attachment() {
    let _serial = SERIAL.lock().await;
    let clock = world::OffsetClock::default();
    let s = Scenario::invited(Arc::new(clock.clone())).await;
    let (alice, bridge) = (&s.alice.endpoint, &s.member.endpoint);
    rules(&s, rtk_proto::ConsentDecision::Ask).await;
    let mut others = Vec::new();
    for id in [1, 2, 3] {
        let other = another(&s, id).await;
        attach::invite(alice, &s.a, None, &other).await.unwrap();
        others.push(other);
    }
    let round = async || {
        s.bridge.serve_handoffs(&s.served()).await.unwrap();
        let asked = bridge.airlock().await.unwrap().into_iter();
        asked
            .map(|item| (item.proposal, item.until))
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    let asked = round().await;
    assert_eq!(asked.len(), 4);
    clock.advance(rtk_types::DurationMs::from_secs(20));
    assert_eq!(round().await, asked, "each stays as it was shown");
    // A no.
    let declined = *asked.keys().next().unwrap();
    let no = bridge.decline_invitation(s.space, declined);
    no.await.unwrap();
    let left = round().await;
    assert_eq!(left.len(), 3);
    assert!(!left.contains_key(&declined) && round().await == left);
    // An attachment that is over.
    let mut waiting = 3;
    for other in others.iter().chain([&s.attacher]) {
        attach::detach(alice, &s.a, other).await.unwrap();
        let now = round().await.len();
        assert!(now == waiting || now + 1 == waiting);
        waiting = now;
        if waiting == 2 {
            break;
        }
    }
    assert_eq!(waiting, 2);
    // A yes that was signed a while ago, with a round in between. The group library reads the real clock
    // and takes a KeyPackage from at most a minute ahead of it.
    let yes = sdk::confirm_airlock(&s.member, s.space).await;
    clock.advance(rtk_types::DurationMs::from_secs(20));
    round().await;
    let offered = bridge.accept_from_airlock(s.space, yes).await.unwrap();
    assert!(matches!(offered, rtk_sdk::JoinDecision::Offer(_)));
    let served = s.bridge.serve_handoffs(&s.served()).await.unwrap();
    assert_eq!(served.answered.len(), 1);
    let admitted = attach::admit_offers(alice, &s.a, None, &s.attacher_store, s.space).await;
    assert_eq!(admitted.unwrap(), served.answered);
    assert!(s.bridge.serve_handoffs(&s.served()).await.unwrap().joined);
    // It is in, so the last question is about nothing.
    assert!(round().await.is_empty());
}

/// That an operator named a space speaks for a service that is asked into a group. A person is asked
/// all the same, and a service takes no conversation between two.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_named_space_speaks_for_a_service_in_a_group_only() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let (alice, pki) = (&s.alice.endpoint, &s.world.pki);
    let service = s.member.principal;
    // Neither has a consent rule of their own.
    let person = sdk::Member::enroll_undecided(
        pki,
        9207,
        rtk_proto::PrincipalKind::Human,
        pki.feeds(1),
        rtk_types::KeyCustody::PrincipalHeld,
        false,
    )
    .await;
    s.world.register(&person).await;
    sdk::introduce(&s.alice, &person).await;
    let direct = rtk_sdk::SpaceKind::Direct { peer: service };
    let direct = alice.create_space(pki.template(rtk_policy::SpaceTemplate::Direct), direct);
    let direct = direct.await.unwrap();
    let considers = async |invitee: &sdk::Member, space| {
        let handoff = alice.invite_handoff(None, space, invitee.principal).await;
        let endpoint = &invitee.endpoint;
        endpoint
            .consider_handoff(None, space, handoff.unwrap())
            .await
            .unwrap()
    };
    let person = considers(&person, s.space).await;
    assert!(matches!(person, rtk_sdk::JoinDecision::Held { .. }));
    let service = considers(&s.member, direct).await;
    assert_eq!(service, rtk_sdk::JoinDecision::Declined);
}

/// The bridge's own manifest says `decision` to whoever asks it to join anything.
async fn rules(s: &Scenario, decision: rtk_proto::ConsentDecision) {
    let rule = rtk_proto::ConsentRule::new(
        rtk_proto::ConsentSubject::Anyone,
        rtk_proto::ConsentAction::Admission,
        decision,
        None,
        rtk_proto::ConsentScope::Global,
        None,
        false,
        None,
        None,
    );
    let manifest = rtk_proto::ConsentManifest {
        principal: s.member.principal,
        version: 1,
        base_version: None,
        rules: vec![rule.unwrap()],
        issued_at: s.member.endpoint.now(),
    };
    let bridge = &s.member.endpoint;
    bridge
        .configure_consent(Some(manifest), None)
        .await
        .unwrap();
}

/// A bridge that came in for an attachment leaves once that has ended, also where the space was never
/// told of the attachment, and not before. The members' devices take it out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bridge_leaves_the_space_when_its_attachment_ended() {
    let _serial = SERIAL.lock().await;
    let bridge_in = async |s: &Scenario| {
        let info = s.bob.endpoint.space_info(s.space).await.unwrap();
        info.members.contains(&s.member.principal)
    };
    for announced in [false, true] {
        let s = Scenario::invited(Arc::new(rtk_env::SystemClock)).await;
        let service = Service {
            bridge: s.bridge.clone(),
            source: Connection(Default::default()),
            files: NoFiles,
            spaces: vec![s.served()],
            pair_template: s.world.pki.template(rtk_policy::SpaceTemplate::Team),
        };
        service.round().await;
        let (alice, store) = (&s.alice.endpoint, &s.attacher_store);
        attach::admit_offers(alice, &s.a, None, store, s.space)
            .await
            .unwrap();
        assert!(service.round().await.handoffs[0].1.as_ref().unwrap().joined);
        if announced {
            s.settled().await;
            s.adopted().await;
        }
        let stays = service.round().await.left;
        assert!(
            matches!(stays[..], [(space, Ok(false))] if space == s.space),
            "{stays:?}"
        );
        attach::detach(alice, &s.a, &s.attacher).await.unwrap();
        if announced {
            let ended = alice.announce_detached(s.space, s.id).await.unwrap();
            s.a.wait_accepted(ended, sdk::WAIT).await.unwrap();
        }
        until(&s.member.endpoint, || async {
            let left = service.round().await.left;
            matches!(left[..], [(_, Ok(true))]).then_some(())
        })
        .await;
        sdk::eventually(&s.bob.endpoint, || async { !bridge_in(&s).await }).await;
    }
}

/// An answer that did not reach the broker is given again: the same consent over the same
/// KeyPackage, however many rounds it takes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invitation_found_again_gets_the_same_consent() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::invited(Arc::new(rtk_env::SystemClock)).await;
    let read = rtk_broker::wire::BridgeHandoffRead { space: s.space };
    let left: rtk_broker::wire::BridgeHandoffs = s.m.request(&read, sdk::WAIT).await.unwrap();
    declares_operator(&s, s.space).await;
    let mut offers = Vec::new();
    for _ in 0..2 {
        let handoff = rtk_codec::from_slice(&left.invitations[0].1).unwrap();
        let considered = s.member.endpoint.consider_handoff(None, s.space, handoff);
        match considered.await.unwrap() {
            rtk_sdk::JoinDecision::Offer(offer) => offers.push((offer.consent, offer.key_package)),
            _ => panic!("the operator named the space"),
        }
    }
    assert!(offers[0] == offers[1]);
}

/// Time passes for members that read the broker's own feeds meanwhile, as every running member does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn time_passes_beside_the_brokers_own_feeds() {
    let _serial = SERIAL.lock().await;
    let clock = world::OffsetClock::default();
    let base = world::Base::build(Arc::new(clock.clone())).await;
    for _ in 0..3 {
        for client in [&base.a, &base.b, &base.c, &base.m] {
            client.refresh_authority().await.unwrap();
        }
        base.pass_time(&clock, rtk_types::DurationMs::from_mins(35))
            .await;
        for member in [&base.alice, &base.bob, &base.carol, &base.member] {
            member.endpoint.require_fresh_authority().await.unwrap();
        }
    }
}

/// The service can collect its Welcome and speak while the attacher is stopped.
/// Retrying the handoff must not mistake that speech for a previous stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn activity_before_the_attacher_resumes_counts_as_joining() {
    let _serial = SERIAL.lock().await;
    let clock = world::OffsetClock::default();
    let s = Scenario::invited(Arc::new(clock.clone())).await;
    s.bridge.serve_handoffs(&s.served()).await.unwrap();
    let stop = "bridge.attach.welcomed";
    rtk_env::failpoints::set(stop, rtk_env::failpoints::Action::Error);
    let stopped = drive(&s, &s.attacher).await;
    rtk_env::failpoints::remove(stop);
    assert!(stopped.is_err() && !s.attacher.admitted().await.unwrap());

    assert!(s.bridge.serve_handoffs(&s.served()).await.unwrap().joined);
    s.says(&s.member, &s.m, "here").await;
    s.a.read_through(s.space, sdk::WAIT).await.unwrap();
    let alice = &s.alice.endpoint;
    assert!(
        alice
            .heard_bridge_this_stay(s.space, s.member.principal)
            .await
            .unwrap()
    );
    assert!(drive(&s, &s.attacher).await.unwrap());
    s.settled().await;
    assert!(attach::has_come(alice, &s.attacher).await.unwrap());
    assert!(!attach::never_came(alice, &s.attacher).await.unwrap());
    clock.advance(rtk_types::DurationMs::from_hours(25));
    assert!(!attach::never_came(alice, &s.attacher).await.unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burn_after_the_bridge_left_only_withdraws_the_matching_post() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    s.adopted().await;
    let service = Service {
        bridge: s.bridge.clone(),
        source: Connection(Default::default()),
        files: NoFiles,
        spaces: vec![s.served()],
        pair_template: s.world.pki.template(rtk_policy::SpaceTemplate::Team),
    };
    s.opts_in(&s.alice, &s.a).await;
    let target = s.says(&s.alice, &s.a, "to be withdrawn").await;
    s.says(&s.alice, &s.a, "leave in place").await;
    service.round().await;
    assert_eq!(s.texts(), ["to be withdrawn", "leave in place"]);
    s.says(&s.alice, &s.a, "queued but never posted").await;
    attach::detach(&s.alice.endpoint, &s.a, &s.attacher)
        .await
        .unwrap();
    let ended = s
        .alice
        .endpoint
        .announce_detached(s.space, s.id)
        .await
        .unwrap();
    s.a.wait_accepted(ended, sdk::WAIT).await.unwrap();
    sdk::eventually(&s.alice.endpoint, || async {
        service.round().await;
        let info = s.alice.endpoint.space_info(s.space).await.unwrap();
        !info.members.contains(&s.member.principal)
    })
    .await;
    assert_eq!(s.fake.count(), 2);
    s.a.burn(s.alice.endpoint.request_burn(target).await.unwrap())
        .await
        .unwrap();
    let round = service.round().await;
    service.round().await;
    let seen = s.fake.seen.lock().unwrap();
    assert_eq!(seen.len(), 3, "{round:?}");
    assert_eq!(seen[2].path, "/api/chat.delete");
    let body: serde_json::Value = serde_json::from_slice(&seen[2].body).unwrap();
    assert_eq!(body["ts"], "post-1");
}

async fn end_original(s: &Scenario, original: &Registration) {
    attach::detach(&s.alice.endpoint, &s.a, &s.attacher)
        .await
        .unwrap();
    let ended = s
        .alice
        .endpoint
        .announce_detached(s.space, s.id)
        .await
        .unwrap();
    s.a.wait_accepted(ended, sdk::WAIT).await.unwrap();
    sdk::eventually(&s.member.endpoint, || async {
        s.member
            .endpoint
            .bridge_attachments(s.space)
            .await
            .unwrap()
            .iter()
            .all(|row| row.attachment.registration != s.id)
    })
    .await;
    s.bridge.sync(original).await.unwrap();
    assert!(!original.is_live(s.world.pki.now()).await);
}

#[test]
fn a_link_survives_a_gap_between_attachments() {
    world::on_large_stack(|| async {
        let _serial = SERIAL.lock().await;
        let s = Scenario::new().await;
        let original = s.adopted().await;
        world::link_bob(&s).await;
        end_original(&s, &original).await;
        let link = s
            .bridge
            .identities()
            .linked(&world::account())
            .await
            .unwrap();
        assert_eq!(link.map(|link| link.principal), Some(s.bob.principal));
    });
}

#[test]
fn parked_events_follow_the_successor_when_the_original_ends_first() {
    world::on_large_stack(|| async {
        struct Down;
        impl rtk_bridges::ingest::AttachmentSource for Down {
            async fn fetch(
                &self,
                _: &rtk_bridges::ingest::IncomingFile,
            ) -> rtk_bridges::Result<zeroize::Zeroizing<Vec<u8>>> {
                Err(Outcome::TargetUnavailable.into())
            }
        }
        let _serial = SERIAL.lock().await;
        let s = Scenario::new().await;
        let original = s.adopted().await;
        let delivery = serde_json::json!({
            "user":"human","channel":"channel","ts":"first","text":"before",
            "files":[{"name":"slow","mimetype":"text/plain","url":"https://files.example.test/slow"}]
        });
        let file = s.slack_delivery("file", delivery).await;
        let text = s
            .slack_event("after", "human", "channel", "second", "after")
            .await;
        let source = Connection(Arc::default());
        source.0.events.lock().unwrap().extend([file, text]);
        let report = s
            .bridge
            .inbound_pass(&original, &source, &Down, &*s.m)
            .await
            .unwrap();
        assert_eq!(report.deferred, Some(Outcome::TargetUnavailable));
        let second = another(&s, 40).await;
        assert!(drive(&s, &second).await.unwrap());
        attach::publish(&s.alice.endpoint, &s.a, &second)
            .await
            .unwrap();
        let next = second.config().id;
        until(&s.member.endpoint, || async {
            s.bridge
                .adopt()
                .await
                .unwrap()
                .contains(&Adoption::Adopted(next))
                .then_some(())
        })
        .await;
        end_original(&s, &original).await;
        let replacement = s.bridge.registration(next).await.unwrap();
        let report = s
            .bridge
            .inbound_pass(&replacement, &source, &NoFiles, &*s.m)
            .await
            .unwrap();
        assert_eq!(report.accepted, 2, "{report:?}");
        assert_eq!(s.bridged_messages_count(2).await[1]["text"], "after");
        let replay = s
            .bridge
            .inbound_pass(&replacement, &source, &NoFiles, &*s.m)
            .await
            .unwrap();
        assert_eq!(replay.accepted, 0);
    });
}
