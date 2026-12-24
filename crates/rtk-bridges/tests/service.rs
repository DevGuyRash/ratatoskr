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
#[path = "support/world.rs"]
mod world;
use rtk_bridges::{
    Platform,
    bridge::Adoption,
    inbound::{Inbound, InboundSource},
    outbound::operation_descriptors,
    registration::Registration,
    service::Service,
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
    let platform = Arc::new(Platform_::default());
    let service = Service {
        bridge: s.bridge.clone(),
        source: Connection(platform.clone()),
        files: NoFiles,
        spaces: vec![s.space],
        pair_template: s.world.pki.template(rtk_policy::SpaceTemplate::Team),
    };
    // The bridge answers the invitation it finds at the broker.
    let first = service.round().await;
    assert_eq!(first.handoffs[0].1.as_ref().unwrap().answered, [s.id]);
    assert!(first.attachments.is_empty(), "nothing is adopted yet");
    // The attacher admits it; the next round joins the space.
    rtk_bridges::attach::admit_offers(&s.alice.endpoint, &s.a, None, &s.attacher_store, s.space)
        .await
        .unwrap();
    assert!(service.round().await.handoffs[0].1.as_ref().unwrap().joined);
    for human in [&s.bob, &s.carol] {
        world::acknowledge_growth(human, s.space, s.member.principal).await;
    }
    rtk_bridges::attach::publish(&s.alice.endpoint, &s.a, &s.attacher)
        .await
        .unwrap();
    // Once the announcement is sequenced the round adopts it.
    let adopted = until(&s.member.endpoint, || async {
        let round = service.round().await;
        let adopted = round.adopted.unwrap();
        (!adopted.is_empty()).then_some(adopted)
    })
    .await;
    assert_eq!(adopted, [Adoption::Adopted(s.id)]);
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
    rtk_bridges::attach::detach(&s.alice.endpoint, &s.a, &s.attacher)
        .await
        .unwrap();
    let round = service.round().await;
    assert!(round.attachments.is_empty() || round.attachments[0].mirror.is_err());
    assert_eq!(s.fake.count(), 2);
}

/// Counts what an installed service shows its operator.
#[derive(Clone, Default)]
struct Shown(Arc<std::sync::atomic::AtomicUsize>);
impl tracing::Subscriber for Shown {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        metadata.target() == "rtk_service" && *metadata.level() <= tracing::Level::WARN
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, _: &tracing::Event<'_>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// Whoever attached the bridge was told that it is attached. Why it does not join is in its log:
/// once, however many rounds find the same invitation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bridge_says_once_why_it_does_not_answer_an_invitation() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::invited(Arc::new(rtk_env::SystemClock)).await;
    let shown = Shown::default();
    let _guard = tracing::subscriber::set_default(shown.clone());
    let lines = || shown.0.load(Ordering::SeqCst);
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
            let served = s.bridge.serve_handoffs(s.space).await.unwrap();
            assert!(served.answered.is_empty());
            assert_eq!(lines(), said);
        }
    }
    // One it can read is answered all the same.
    rtk_bridges::attach::invite(&s.alice.endpoint, &s.a, None, &s.attacher)
        .await
        .unwrap();
    let served = s.bridge.serve_handoffs(s.space).await.unwrap();
    assert_eq!(served.answered, [s.id]);
    assert_eq!(lines(), 2);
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
    let mut answer = serde_json::to_value(rtk_bridges::attach::Answer { offer, card }).unwrap();
    if sent == Sent::CardWithoutProof {
        answer["card"]["facts"]["kt"] = serde_json::json!([]);
    }
    let answer: rtk_bridges::attach::Answer = serde_json::from_value(answer).unwrap();
    let submit = rtk_broker::wire::BridgeHandoffSubmit {
        space: s.space,
        registration: s.id,
        invitation: None,
        offer: Some(rtk_codec::to_vec(&answer).unwrap()),
        welcome: None,
        recipient: None,
    };
    let _: rtk_broker::wire::Accepted = s.m.request(&submit, sdk::WAIT).await.unwrap();

    let admitted =
        rtk_bridges::attach::admit_offers(alice, &s.a, None, &s.attacher_store, s.space).await;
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
        rtk_bridges::attach::admit_offers(endpoint, &s.a, None, store, s.space)
            .await
            .unwrap()
    };
    assert!(named(Vec::new()).round().await.handoffs.is_empty());
    assert!(admitted().await.is_empty(), "nothing was answered");
    let answered = named(vec![s.space]).round().await;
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
    let joined = named(vec![s.space]).round().await;
    assert!(joined.handoffs[0].1.as_ref().unwrap().joined);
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
            issued_at: bridge.now(),
        };
        bridge
            .configure_consent(Some(manifest), None)
            .await
            .unwrap();
        let mut asked = std::collections::BTreeSet::new();
        for _ in 0..3 {
            let served = s.bridge.serve_handoffs(s.space).await.unwrap();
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
        let served = s.bridge.serve_handoffs(s.space).await.unwrap();
        assert_eq!(served.answered, [s.id]);
        let (endpoint, store) = (&s.alice.endpoint, &s.attacher_store);
        let admitted =
            rtk_bridges::attach::admit_offers(endpoint, &s.a, None, store, s.space).await;
        assert_eq!(admitted.unwrap(), [s.id]);
        assert!(s.bridge.serve_handoffs(s.space).await.unwrap().joined);
    }
}

/// An attachment that was detached before the bridge answered it, and one that was detached between
/// its answer and its Welcome, hold up nothing for the attachment that stands beside them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_detached_attachment_holds_up_no_other() {
    use rtk_bridges::attach;
    let _serial = SERIAL.lock().await;
    let s = Scenario::invited(Arc::new(rtk_env::SystemClock)).await;
    let alice = &s.alice.endpoint;
    // IDs before and after the one that stands: the broker lists them in that order.
    let mut others = Vec::new();
    let milestones = world::milestones();
    for id in [1, 200] {
        let plan = s.plan(rtk_types::RegistrationId::from_bytes([id; 16]), 1);
        s.approve_attachment(&plan, &[&s.bob]).await;
        let (store, now) = (s.attacher_store.clone(), s.world.pki.now());
        let begun = attach::begin(alice, &s.a, store, &milestones, &plan, None, now);
        others.push(begun.await.unwrap());
    }
    let invited = async |attachment| {
        let invited = attach::invite(alice, &s.a, None, attachment).await;
        invited.unwrap();
    };
    let detached = async |attachment| {
        attach::detach(alice, &s.a, attachment).await.unwrap();
    };
    invited(&others[0]).await;
    detached(&others[0]).await;
    // Detaching ended every invitation of the bridge, so the one that stands is made anew.
    invited(&s.attacher).await;
    let served = s.bridge.serve_handoffs(s.space).await.unwrap();
    assert_eq!(served.answered, [s.id]);
    let admitted = attach::admit_offers(alice, &s.a, None, &s.attacher_store, s.space).await;
    assert_eq!(admitted.unwrap(), [s.id]);
    invited(&others[1]).await;
    detached(&others[1]).await;
    let served = s.bridge.serve_handoffs(s.space).await.unwrap();
    assert!(served.joined && served.answered.is_empty(), "{served:?}");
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
            spaces: vec![s.space],
            pair_template: s.world.pki.template(rtk_policy::SpaceTemplate::Team),
        };
        service.round().await;
        let (alice, store) = (&s.alice.endpoint, &s.attacher_store);
        rtk_bridges::attach::admit_offers(alice, &s.a, None, store, s.space)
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
        rtk_bridges::attach::detach(alice, &s.a, &s.attacher)
            .await
            .unwrap();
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
