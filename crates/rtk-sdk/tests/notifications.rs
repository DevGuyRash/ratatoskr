//! Notification state at the recipient (§6.7, §6.8, §8.4, §11.5): wake budgets and wake-cycle
//! quarantine that last across dispatches, mentions decided by their target's consent and
//! subscription with one uniform result for the mentioner, the author's `replied-to` flag, and
//! per-principal messages held by more than one device of a principal.

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;

use common::{Member, Pki, WAIT, direct_space, eventually, introduce, join};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_policy::SpaceTemplate;
use rtk_proto::{
    ConsentAction, ConsentDecision, ConsentRule, ConsentScope, ConsentSubject, HeaderBurnClass,
    Payload, PrincipalKind, TextPayload,
};
use rtk_sdk::{BrokerClient, Compose, InboxState, MentionResult, OutboxId, SpaceKind};
use rtk_types::{
    BurnClass, BurnTrigger, DurationMs, HasOutcome, MessageRef, Outcome, PrincipalId, SpaceId,
    ThreadId, WakeLevel,
};

struct Team {
    pki: Pki,
    _broker: common::SqliteBroker,
    alice: Member,
    bob: Member,
    a: BrokerClient,
    b: BrokerClient,
    space: SpaceId,
    thread: ThreadId,
}

impl Team {
    async fn new(clock: Arc<dyn Clock>, seed: u64) -> Team {
        let pki = Pki::new(clock);
        let broker = pki.sqlite_broker();
        let alice = Member::enroll(&pki, seed, PrincipalKind::Human).await;
        let bob = Member::enroll(&pki, seed + 1, PrincipalKind::Human).await;
        introduce(&alice, &bob).await;
        let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
        let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
        a.connected(WAIT).await.unwrap();
        b.connected(WAIT).await.unwrap();
        let space = team_space(&pki, &alice, &a, &bob).await;
        let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
        Team {
            pki,
            _broker: broker,
            alice,
            bob,
            a,
            b,
            space,
            thread,
        }
    }

    /// Wait until `id`, sent by `from` through `client`, is sequenced and held by `to`.
    async fn delivered(
        &self,
        from: &Member,
        client: &BrokerClient,
        id: OutboxId,
        to: &Member,
    ) -> MessageRef {
        client.wait_accepted(id, WAIT).await.unwrap();
        let message = from.endpoint.sent_ref(id).await.unwrap();
        held(to, message).await;
        message
    }

    async fn alice_sends(&self, compose: Compose) -> MessageRef {
        let id = self.alice.endpoint.send(compose).await.unwrap();
        self.delivered(&self.alice, &self.a, id, &self.bob).await
    }

    async fn bob_sends(&self, compose: Compose) -> MessageRef {
        let id = self.bob.endpoint.send(compose).await.unwrap();
        self.delivered(&self.bob, &self.b, id, &self.alice).await
    }

    async fn close(self) {
        self.a.close().await;
        self.b.close().await;
    }
}

async fn team_space(pki: &Pki, alice: &Member, a: &BrokerClient, bob: &Member) -> SpaceId {
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(pki, alice, a, bob, space).await;
    space
}

async fn held(member: &Member, message: MessageRef) {
    eventually(&member.endpoint, || async {
        member
            .endpoint
            .history(message.space)
            .await
            .unwrap()
            .iter()
            .any(|entry| entry.message == message)
    })
    .await;
}

fn text(space: SpaceId, thread: ThreadId, text: &str) -> Compose {
    Compose::new(
        space,
        thread,
        Payload::Text(TextPayload {
            text: text.into(),
            supersedes: None,
        }),
    )
}

/// A text that asks to wake `target` at `normal`.
fn wake(space: SpaceId, thread: ThreadId, target: PrincipalId) -> Compose {
    let mut compose = text(space, thread, "your turn");
    compose.wake = WakeLevel::Normal;
    compose.wake_targets = BTreeSet::from([target]);
    compose
}

fn deny(subject: PrincipalId, action: ConsentAction) -> ConsentRule {
    ConsentRule::new(
        ConsentSubject::Principal(subject),
        action,
        ConsentDecision::Deny,
        None,
        ConsentScope::Global,
        None,
        false,
        None,
        None,
    )
    .unwrap()
}

const KEEP: [ConsentAction; 4] = [
    ConsentAction::Contact,
    ConsentAction::Admission,
    ConsentAction::Dispatch,
    ConsentAction::Wake,
];

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_missing_broker_reason_is_visible_on_the_sender_receipt() {
    let t = Team::new(Arc::new(SystemClock), 417).await;
    t._broker.grant_no_wake(1);
    let sender = &t.alice.endpoint;
    let id = sender
        .send(wake(t.space, t.thread, t.bob.principal))
        .await
        .unwrap();
    let message = t.delivered(&t.alice, &t.a, id, &t.bob).await;
    assert_eq!(sender.wake_granted(id).await.unwrap(), WakeLevel::None);
    let outcome = sender.wake_outcome(id).await.unwrap().unwrap();
    assert_eq!(outcome.to_string(), "wake-denied: unreported");
    assert_eq!(
        sender.message_trace(message).await.unwrap().wake_outcome,
        Some(outcome)
    );
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wake_budgets_hold_across_dispatches_and_refill_with_their_window() {
    let clock = ManualClock::new(SystemClock.now());
    let t = Team::new(Arc::new(clock.clone()), 401).await;
    // Twenty wakes from one sender at one instant.
    let mut sent = Vec::new();
    for _ in 0..20 {
        sent.push(
            t.alice_sends(wake(t.space, t.thread, t.bob.principal))
                .await,
        );
    }
    let mut woken = Vec::new();
    while let Some(dispatched) = t.bob.endpoint.next_dispatch().await.unwrap() {
        assert_eq!(dispatched.level, WakeLevel::Normal);
        woken.push(dispatched.message);
    }
    assert_eq!(
        woken,
        sent[..16],
        "the sender's budget is 16 wakes a minute"
    );
    for message in &sent[16..] {
        let entry = t.bob.endpoint.inbox_entry(*message).await.unwrap().unwrap();
        assert_eq!(
            entry.state,
            InboxState::InboxOnly,
            "delivered without a wake"
        );
    }
    // Reading one of them is still possible, at no wake.
    let read = t.bob.endpoint.dispatch(sent[19]).await.unwrap();
    assert_eq!(read.level, WakeLevel::None);

    // The budget refills with its window.
    clock.advance(DurationMs::from_secs(61));
    let later = t
        .alice_sends(wake(t.space, t.thread, t.bob.principal))
        .await;
    let dispatched = t.bob.endpoint.next_dispatch().await.unwrap().unwrap();
    assert_eq!(dispatched.message, later);
    assert_eq!(dispatched.level, WakeLevel::Normal);
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wake_cycle_quarantines_its_participants_in_that_space_only() {
    let t = Team::new(Arc::new(SystemClock), 411).await;
    // Alice and Bob wake each other back and forth, eight times each way.
    for _ in 0..8 {
        let message = t
            .alice_sends(wake(t.space, t.thread, t.alice.principal_of_peer(&t.bob)))
            .await;
        let dispatched = t.bob.endpoint.next_dispatch().await.unwrap().unwrap();
        assert_eq!(dispatched.message, message);
        assert_eq!(dispatched.level, WakeLevel::Normal);
        t.bob_sends(wake(t.space, t.thread, t.alice.principal))
            .await;
    }
    // Bob's eighth answer closed the loop at his endpoint: its participants are quarantined
    // there, so the next wake stays in the inbox without one and remains readable.
    let quarantined = t
        .alice_sends(wake(t.space, t.thread, t.bob.principal))
        .await;
    assert!(t.bob.endpoint.next_dispatch().await.unwrap().is_none());
    let entry = t
        .bob
        .endpoint
        .inbox_entry(quarantined)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(entry.state, InboxState::InboxOnly);
    let read = t.bob.endpoint.dispatch(quarantined).await.unwrap();
    assert_eq!(read.level, WakeLevel::None);

    // The quarantine is the loop's, in its space: the same two principals elsewhere still wake.
    let other = team_space(&t.pki, &t.alice, &t.a, &t.bob).await;
    let thread = t
        .alice
        .endpoint
        .space_info(other)
        .await
        .unwrap()
        .main_thread;
    let message = t.alice_sends(wake(other, thread, t.bob.principal)).await;
    let dispatched = t.bob.endpoint.next_dispatch().await.unwrap().unwrap();
    assert_eq!(dispatched.message, message);
    assert_eq!(dispatched.level, WakeLevel::Normal);
    t.close().await;
}

trait PeerOf {
    fn principal_of_peer(&self, peer: &Member) -> PrincipalId;
}

impl PeerOf for Member {
    fn principal_of_peer(&self, peer: &Member) -> PrincipalId {
        peer.principal
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mention_its_target_refuses_is_reported_with_the_uniform_result() {
    let t = Team::new(Arc::new(SystemClock), 421).await;
    t.bob
        .narrow_consent(
            &t.pki,
            vec![deny(t.alice.principal, ConsentAction::Mention)],
            &KEEP,
        )
        .await;
    let (id, results) = t
        .alice
        .endpoint
        .send_mentions(
            t.space,
            t.thread,
            "hey bob".into(),
            vec![(t.bob.principal, 4, 7)],
        )
        .await
        .unwrap();
    // At the send, Bob is in the roster and follows the thread.
    assert_eq!(results, vec![MentionResult::Valid]);
    let mention = t.delivered(&t.alice, &t.a, id, &t.bob).await;
    // Bob's consent blocks it: plain text at Bob, no flag.
    let entry = t.bob.endpoint.inbox_entry(mention).await.unwrap().unwrap();
    assert!(!entry.mentioned);
    // Alice is told, with the result a mention of a non-member gets.
    eventually(&t.alice.endpoint, || async {
        t.alice.endpoint.mention_results(mention).await.unwrap()
            == vec![(t.bob.principal, MentionResult::Unresolved)]
    })
    .await;
    let mut attempt = wake(t.space, t.thread, t.bob.principal);
    attempt.mentions.push(rtk_proto::Mention {
        target: rtk_proto::MentionTarget::Principal(t.bob.principal),
        start: 0,
        end: 4,
    });
    let blocked = t.alice_sends(attempt).await;
    assert_eq!(
        t.bob.endpoint.dispatch(blocked).await.unwrap().level,
        WakeLevel::None,
        "ordinary wake consent cannot override a refused mention"
    );
    let stranger = PrincipalId::from_bytes([0x42; 16]);
    for principal in [stranger, t.bob.principal] {
        for (start, end) in [(0, 1), (2, 2)] {
            let error = t
                .alice
                .endpoint
                .send_mentions(t.space, t.thread, "é".into(), vec![(principal, start, end)])
                .await
                .unwrap_err();
            assert_eq!(error.outcome(), Outcome::Malformed);
        }
    }
    let (_, results) = t
        .alice
        .endpoint
        .send_mentions(
            t.space,
            t.thread,
            "hey stranger".into(),
            vec![(stranger, 4, 12)],
        )
        .await
        .unwrap();
    assert_eq!(results, vec![MentionResult::Unresolved]);
    assert_eq!(
        MentionResult::Unresolved.outcome(),
        Some(Outcome::MentionUnresolved)
    );
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mention_into_an_unfollowed_thread_is_valid_but_not_delivered_until_subscribed() {
    let t = Team::new(Arc::new(SystemClock), 431).await;
    let thread = t
        .alice
        .endpoint
        .create_thread(t.space, "deploys".into())
        .await
        .unwrap();
    // Bob stops following the thread; every member learns it.
    let id = t
        .bob
        .endpoint
        .set_subscription(t.space, thread, false)
        .await
        .unwrap();
    t.delivered(&t.bob, &t.b, id, &t.alice).await;

    let (id, results) = t
        .alice
        .endpoint
        .send_mentions(
            t.space,
            thread,
            "hey bob".into(),
            vec![(t.bob.principal, 4, 7)],
        )
        .await
        .unwrap();
    assert_eq!(results, vec![MentionResult::ValidNotDelivered]);
    assert_eq!(results[0].outcome(), Some(Outcome::ValidNotDelivered));
    let mention = t.delivered(&t.alice, &t.a, id, &t.bob).await;
    assert_eq!(
        t.alice.endpoint.mention_results(mention).await.unwrap(),
        vec![(t.bob.principal, MentionResult::ValidNotDelivered)]
    );
    let entry = t.bob.endpoint.inbox_entry(mention).await.unwrap().unwrap();
    assert!(!entry.mentioned, "no flag in a thread Bob does not follow");

    // The mentioner offers a subscription: a separate act, addressed to Bob alone.
    let id = t
        .alice
        .endpoint
        .offer_subscription(t.space, thread, t.bob.principal)
        .await
        .unwrap();
    t.a.wait_accepted(id, WAIT).await.unwrap();
    eventually(&t.bob.endpoint, || async {
        t.bob.endpoint.subscription_offers(t.space).await.unwrap()
            == vec![(thread, t.alice.principal)]
    })
    .await;
    // Subscribing settles the offer, and the next mention there is delivered as a flag.
    let id = t
        .bob
        .endpoint
        .set_subscription(t.space, thread, true)
        .await
        .unwrap();
    assert!(
        t.bob
            .endpoint
            .subscription_offers(t.space)
            .await
            .unwrap()
            .is_empty()
    );
    t.delivered(&t.bob, &t.b, id, &t.alice).await;
    let (id, results) = t
        .alice
        .endpoint
        .send_mentions(
            t.space,
            thread,
            "hey bob".into(),
            vec![(t.bob.principal, 4, 7)],
        )
        .await
        .unwrap();
    assert_eq!(results, vec![MentionResult::Valid]);
    let mention = t.delivered(&t.alice, &t.a, id, &t.bob).await;
    let entry = t.bob.endpoint.inbox_entry(mention).await.unwrap().unwrap();
    assert!(entry.mentioned);
    assert_eq!(
        t.alice.endpoint.mention_results(mention).await.unwrap(),
        vec![(t.bob.principal, MentionResult::Valid)]
    );
    t.bob.endpoint.burn_local(mention).await.unwrap();
    assert!(
        !t.bob
            .endpoint
            .inbox_entry(mention)
            .await
            .unwrap()
            .unwrap()
            .mentioned
    );
    assert_eq!(
        t.alice.endpoint.mention_results(mention).await.unwrap(),
        vec![(t.bob.principal, MentionResult::Valid)],
        "burning one copy does not change the sender's copy"
    );
    t.alice.endpoint.burn_local(mention).await.unwrap();
    assert_eq!(
        t.alice
            .endpoint
            .mention_results(mention)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::TargetBurned
    );
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_author_holds_the_replied_to_flag_until_its_message_burns() {
    let clock = ManualClock::new(SystemClock.now());
    let t = Team::new(Arc::new(clock.clone()), 441).await;
    let original = t.alice_sends(text(t.space, t.thread, "ship it?")).await;
    let id = t
        .bob
        .endpoint
        .reply(original, t.thread, "shipped".into(), None)
        .await
        .unwrap();
    let reply = t.delivered(&t.bob, &t.b, id, &t.alice).await;
    assert!(t.alice.endpoint.replied_to(original).await.unwrap());
    clock.advance(DurationMs::from_secs(61));
    let id = t
        .bob
        .endpoint
        .reply(original, t.thread, "delivered".into(), None)
        .await
        .unwrap();
    let later = t.delivered(&t.bob, &t.b, id, &t.alice).await;
    for item in [reply, later] {
        assert!(
            t.alice
                .endpoint
                .inbox_entry(item)
                .await
                .unwrap()
                .unwrap()
                .replied_to
        );
    }
    t.alice.endpoint.burn_local(original).await.unwrap();
    assert!(!t.alice.endpoint.replied_to(original).await.unwrap());
    for (item, expected) in [(reply, "shipped"), (later, "delivered")] {
        let after = t.alice.endpoint.inbox_entry(item).await.unwrap().unwrap();
        assert!(
            !after.replied_to,
            "the inbox must not advertise a deleted target"
        );
        assert!(
            matches!(t.alice.endpoint.body(item).await.unwrap().payload,Payload::Text(text) if text.text == expected)
        );
    }

    // Under consent that refuses Bob's reply notifications, a reply sets nothing.
    t.alice
        .narrow_consent(
            &t.pki,
            vec![deny(t.bob.principal, ConsentAction::ReplyNotification)],
            &KEEP,
        )
        .await;
    let second = t.alice_sends(text(t.space, t.thread, "and now?")).await;
    let id = t
        .bob
        .endpoint
        .reply(second, t.thread, "now too".into(), None)
        .await
        .unwrap();
    let reply = t.delivered(&t.bob, &t.b, id, &t.alice).await;
    assert!(!t.alice.endpoint.replied_to(second).await.unwrap());
    let entry = t.alice.endpoint.inbox_entry(reply).await.unwrap().unwrap();
    assert!(!entry.replied_to);
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bare_reply_announces_itself_without_marking_a_burned_original() {
    let t = Team::new(Arc::new(SystemClock), 445).await;
    let original = t.alice_sends(text(t.space, t.thread, "ship it?")).await;
    let alice = &t.alice.endpoint;
    alice.burn_local(original).await.unwrap();

    let id = t
        .bob
        .endpoint
        .reply(original, t.thread, "shipped".into(), None)
        .await
        .unwrap();
    let reply = t.delivered(&t.bob, &t.b, id, &t.alice).await;
    assert!(alice.inbox_entry(reply).await.unwrap().unwrap().replied_to);
    assert_eq!(
        alice.dispatch(reply).await.unwrap().reply,
        Some(rtk_sdk::ReplyState::TargetBurned)
    );
    assert!(!alice.replied_to(original).await.unwrap());
    // Erasure also accounts for the separate answered marker.
    eventually(alice, || async {
        alice.erasure(original).await.unwrap() == rtk_sdk::Erasure::Erased
    })
    .await;
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_view_once_message_held_by_two_devices_of_a_principal_fails_closed() {
    let pki = Pki::new(Arc::new(SystemClock));
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 451, PrincipalKind::Human).await;
    let mut bob = Member::enroll(&pki, 452, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = direct_space(&pki, &alice, &a, &bob).await;

    // Bob links a second device, which Alice admits into the space.
    let phone = bob.link_device(&pki, 453).await;
    alice
        .endpoint
        .record_principal(bob.facts.clone())
        .await
        .unwrap();
    phone
        .endpoint
        .record_principal(alice.facts.clone())
        .await
        .unwrap();
    let p = BrokerClient::start(phone.endpoint.clone(), broker.connector());
    p.connected(WAIT).await.unwrap();
    join(&pki, &alice, &a, &phone, space).await;

    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let mut compose = text(space, thread, "for your eyes once");
    compose.burn = Some(HeaderBurnClass {
        triggers: BurnClass::new([BurnTrigger::ViewOnce]),
        hide_until_floor: false,
    });
    let id = alice.endpoint.send(compose).await.unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let once = alice.endpoint.sent_ref(id).await.unwrap();
    let plain = {
        let id = alice
            .endpoint
            .send(text(space, thread, "any time"))
            .await
            .unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        alice.endpoint.sent_ref(id).await.unwrap()
    };
    // Only a principal-wide claim may dispatch it, and none is available in this build: each
    // device refuses rather than letting both view it once.
    for device in [&bob, &phone] {
        held(device, plain).await;
        let refused = device.endpoint.dispatch(once).await.unwrap_err();
        assert_eq!(refused.outcome(), Outcome::CapabilityAbsent);
        let entry = device.endpoint.inbox_entry(once).await.unwrap().unwrap();
        assert_eq!(entry.state, InboxState::Held(Outcome::CapabilityAbsent));
        // Messages without a per-principal claim read as usual on both.
        device.endpoint.dispatch(plain).await.unwrap();
    }
    a.close().await;
    b.close().await;
    p.close().await;
}

#[tokio::test]
async fn humans_can_choose_their_own_notice_destination_without_an_operator_list() {
    let pki = common::system_pki();
    let member = Member::enroll_undecided(
        &pki,
        8752,
        PrincipalKind::Human,
        pki.feeds(1),
        rtk_types::KeyCustody::PrincipalHeld,
        false,
    )
    .await;
    let space = member
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    for platform in ["email", "slack"] {
        if platform == "slack" {
            member.withdraw_manifest(&pki).await;
        }
        member
            .endpoint
            .check_notify_registration(space, platform.into())
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn a_space_can_forbid_notify_even_when_the_recipient_allows_its_posture() {
    use rtk_types::HasOutcome;
    let pki = common::system_pki();
    let member = common::Member::enroll(&pki, 8751, rtk_proto::PrincipalKind::Human).await;
    let mut document = rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Solo);
    document.policy.notify_allowed = false;
    let space = member
        .endpoint
        .create_space(
            document.sign(&pki.release).unwrap(),
            rtk_sdk::SpaceKind::Solo,
        )
        .await
        .unwrap();
    let refused = member
        .endpoint
        .check_notify_registration(space, "email".into())
        .await
        .unwrap_err();
    assert_eq!(refused.outcome(), rtk_types::Outcome::PolicyDenied);
    assert!(matches!(
        refused,
        rtk_sdk::SdkError::NotifyRefused(rtk_sdk::NotifyRefused::Space)
    ));
}

/// §6.6: a sequencer that cannot say for now how a quorum stands is asked again soon. Nothing else
/// may happen in the space before the deadline, an hour away here.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_quorum_wake_outlasts_a_busy_sequencer() {
    poll_quorum(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_quorum_poll_honors_the_sequencers_fired_decision() {
    poll_quorum(true).await;
}

async fn poll_quorum(late: bool) {
    use rtk_wake::QuorumDecision::{Fired, Pending};
    let clock = ManualClock::new(SystemClock.now());
    let time: Arc<dyn Clock> = if late {
        Arc::new(clock.clone())
    } else {
        Arc::new(SystemClock)
    };
    let t = Team::new(time, 471).await;
    let message = t.alice_sends(text(t.space, t.thread, "please read")).await;
    if late {
        t._broker.answer_quorums([Ok(Pending), Ok(Fired)]);
    } else {
        t._broker
            .answer_quorums([Ok(Pending), Err(Outcome::Overloaded), Ok(Fired)]);
    }
    let spec = |targets: BTreeSet<PrincipalId>| rtk_sdk::QuorumWakeSpec {
        space: t.space,
        id: rtk_types::RequestId::from_bytes([1; 16]),
        target: rtk_broker::quorum::QuorumTarget::Message(message),
        required: 1,
        participants: [t.bob.principal].into(),
        deadline: SystemClock.now().saturating_add(DurationMs::from_hours(1)),
        wake_targets: targets,
        wake: WakeLevel::Normal,
        text: "read by one".into(),
    };
    let outsider = PrincipalId::from_bytes([9; 16]);
    let refused = t
        .alice
        .endpoint
        .arrange_quorum(&t.a, spec([outsider].into()))
        .await;
    assert_eq!(refused.unwrap_err().outcome(), Outcome::NotAdmitted);
    let arranged = t
        .alice
        .endpoint
        .arrange_quorum(&t.a, spec([t.bob.principal].into()))
        .await
        .unwrap();
    assert_eq!(arranged.progress, rtk_sdk::QuorumProgress::Pending);
    if late {
        clock.advance(DurationMs::from_days(2));
    }
    eventually(&t.alice.endpoint, || async {
        let quorums = t.alice.endpoint.quorums(Some(t.space)).await.unwrap();
        matches!(quorums[0].progress, rtk_sdk::QuorumProgress::Fired(_))
    })
    .await;
}

/// §11.2: only members are woken, so a message that names anybody else is not queued.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wake_for_somebody_outside_the_space_is_refused() {
    let t = Team::new(Arc::new(SystemClock), 473).await;
    let outsider = PrincipalId::from_bytes([9; 16]);
    let send = |targets: &[PrincipalId]| {
        let mut compose = wake(t.space, t.thread, outsider);
        compose.wake_targets = targets.iter().copied().collect();
        t.alice.endpoint.send(compose)
    };
    for targets in [&[outsider][..], &[outsider, t.bob.principal]] {
        assert_eq!(
            send(targets).await.unwrap_err().outcome(),
            Outcome::NotAdmitted
        );
    }
    let id = send(&[t.bob.principal]).await.unwrap();
    t.a.wait_accepted(id, WAIT).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repeated_and_over_budget_replies_stay_visible_without_another_badge() {
    let clock = ManualClock::new(SystemClock.now());
    let t = Team::new(Arc::new(clock.clone()), 447).await;
    for n in 0..9 {
        let original = t.alice_sends(text(t.space, t.thread, "status?")).await;
        for repeat in 0..=usize::from(n == 0) {
            let mut answer = text(t.space, t.thread, "ready");
            answer.reply_to = Some(original);
            let reply = t.bob_sends(answer).await;
            let entry = t.alice.endpoint.inbox_entry(reply).await.unwrap().unwrap();
            assert_eq!(entry.replied_to, n < 8 && repeat == 0);
        }
        assert_eq!(t.alice.endpoint.replied_to(original).await.unwrap(), n < 8);
    }
    clock.advance(DurationMs::from_secs(61));
    let original = t.alice_sends(text(t.space, t.thread, "again?")).await;
    let mut answer = text(t.space, t.thread, "yes");
    answer.reply_to = Some(original);
    t.bob_sends(answer).await;
    assert!(t.alice.endpoint.replied_to(original).await.unwrap());
    t.close().await;
}

/// PRD §23.4: withdrawing the consent mechanism takes away what consent permits. It must not
/// refuse the message itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reply_still_arrives_after_consent_manifests_are_withdrawn() {
    let t = Team::new(Arc::new(SystemClock), 491).await;
    let original = t.bob_sends(text(t.space, t.thread, "question")).await;
    let id = t
        .bob
        .endpoint
        .publish_contact_consent(t.space)
        .await
        .unwrap();
    t.delivered(&t.bob, &t.b, id, &t.alice).await;
    let prediction = async || {
        let (_, preview) = t
            .alice
            .endpoint
            .preview_message(
                rtk_sdk::SendPreviewInput {
                    attachment_deadlines: Vec::new(),
                    space: t.space,
                    thread: Some(t.thread),
                    wake: WakeLevel::None,
                    wake_targets: Default::default(),
                    burn: None,
                    reply_to: Some(original),
                    quote: None,
                },
                "answer".into(),
                Vec::new(),
                Some(false),
                None,
            )
            .await
            .unwrap();
        preview
            .report
            .recipients
            .into_iter()
            .find(|row| row.principal == t.bob.principal)
            .unwrap()
            .notification
    };
    assert_eq!(prediction().await, Some(rtk_wake::NotificationLevel::Flag));
    t.bob.withdraw_manifest(&t.pki).await;
    t.alice.withdraw_manifest(&t.pki).await;
    assert_eq!(prediction().await, None);
    let id = t
        .alice
        .endpoint
        .reply(original, t.thread, "answer".into(), None)
        .await
        .unwrap();
    t.a.wait_accepted(id, WAIT).await.unwrap();
    let reply = t.alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&t.bob.endpoint, || async {
        t.bob.endpoint.inbox_entry(reply).await.unwrap().is_some()
    })
    .await;
    assert!(
        !t.bob
            .endpoint
            .inbox_entry(reply)
            .await
            .unwrap()
            .unwrap()
            .replied_to
    );
    assert!(!t.bob.endpoint.replied_to(original).await.unwrap());
    let (id, _) = t
        .alice
        .endpoint
        .send_mentions(
            t.space,
            t.thread,
            "hey bob".into(),
            vec![(t.bob.principal, 4, 7)],
        )
        .await
        .unwrap();
    let mention = t.delivered(&t.alice, &t.a, id, &t.bob).await;
    assert!(
        !t.bob
            .endpoint
            .inbox_entry(mention)
            .await
            .unwrap()
            .unwrap()
            .mentioned
    );
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn private_quorum_keeps_verified_arrivals_and_expires_across_restart() {
    let clock = ManualClock::new(SystemClock.now());
    let mut t = Team::new(Arc::new(clock.clone()), 487).await;
    t._broker.forward_receipts();
    let message = t.alice_sends(text(t.space, t.thread, "confirm")).await;
    t._broker
        .answer_quorums([Ok(rtk_wake::QuorumDecision::Fired)]);
    let spec = rtk_sdk::QuorumWakeSpec {
        space: t.space,
        id: rtk_types::RequestId::from_bytes([3; 16]),
        target: rtk_sdk::QuorumTarget::Message(message),
        required: 2,
        participants: [t.alice.principal, t.bob.principal].into(),
        deadline: clock.now().saturating_add(DurationMs::from_hours(1)),
        wake_targets: [t.bob.principal].into(),
        wake: WakeLevel::Normal,
        text: "both read".into(),
    };
    t.alice
        .endpoint
        .arrange_private_quorum(spec.clone())
        .await
        .unwrap();
    t.bob.endpoint.acknowledge(message).await.unwrap();
    eventually(&t.alice.endpoint, || async {
        t.alice.endpoint.quorums(None).await.unwrap()[0].arrived == [t.bob.principal].into()
    })
    .await;
    t.a.close().await;
    assert_eq!(t._broker.remaining_quorum_answers(), 1);
    t.alice.reopen(&t.pki).await;
    let mut one = spec.clone();
    one.id = rtk_types::RequestId::from_bytes([4; 16]);
    one.required = 1;
    let fired = t
        .alice
        .endpoint
        .arrange_private_quorum(one.clone())
        .await
        .unwrap();
    assert!(matches!(fired.progress, rtk_sdk::QuorumProgress::Fired(_)));
    clock.advance(DurationMs::from_days(2));
    t.alice.reopen(&t.pki).await;
    assert_eq!(
        t.alice.endpoint.arrange_private_quorum(one).await.unwrap(),
        fired
    );
    let mut changes = t.alice.endpoint.changes();
    let listed = t.alice.endpoint.quorums(None).await.unwrap();
    assert!(
        changes.has_changed().unwrap(),
        "a local decision must notify observers"
    );
    changes.mark_unchanged();
    assert_eq!(t.alice.endpoint.quorums(None).await.unwrap(), listed);
    assert!(
        !changes.has_changed().unwrap(),
        "unchanged reads must stay quiet"
    );
    let ended = t.alice.endpoint.arrange_private_quorum(spec).await.unwrap();
    assert_eq!(ended.arrived, [t.bob.principal].into());
    assert_eq!(ended.progress, rtk_sdk::QuorumProgress::ExpiredUnmet);
    t.b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn space_classes_use_the_members_signed_posture_without_a_directory_card() {
    let t = Team::new(Arc::new(SystemClock), 489).await;
    let posture = t
        .pki
        .posture(&t.bob.endpoint, 2, rtk_types::EnforcementClass::X1)
        .await;
    t.alice.endpoint.record_posture(posture).await.unwrap();
    let info = t.alice.endpoint.space_info(t.space).await.unwrap();
    assert_eq!(info.member_classes.len(), 2);
    let remote = info
        .member_classes
        .iter()
        .find(|row| row.device == t.bob.device)
        .unwrap();
    assert_eq!(remote.principal, t.bob.principal);
    assert_eq!(
        remote.declared_enforcement,
        Some(rtk_types::EnforcementClass::X1)
    );
    assert_eq!(remote.declared_wake_tier, Some(rtk_types::WakeTier::E));
    assert_eq!(remote.endpoint_reach, rtk_types::ReachClass::R3);
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn withdrawn_manifest_cannot_admit_a_member() {
    let t = Team::new(Arc::new(SystemClock), 493).await;
    let space = t
        .alice
        .endpoint
        .create_space(t.pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let invite = t
        .alice
        .endpoint
        .invite(space, t.bob.principal)
        .await
        .unwrap();
    t.bob.withdraw_manifest(&t.pki).await;
    let decision = t.bob.endpoint.consider_invitation(invite).await.unwrap();
    assert!(!matches!(decision, rtk_sdk::JoinDecision::Offer(_)));
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn withdrawn_manifest_cannot_publish_availability() {
    let t = Team::new(Arc::new(SystemClock), 495).await;
    t.bob.withdraw_manifest(&t.pki).await;
    t.bob
        .endpoint
        .declare_availability(true, false, Some(true))
        .await
        .unwrap();
    t.bob_sends(text(t.space, t.thread, "after declaration"))
        .await;
    assert!(
        t.alice
            .endpoint
            .member_availability(t.space)
            .await
            .unwrap()
            .iter()
            .all(|row| row.principal != t.bob.principal)
    );
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queued_availability_is_rechecked_after_reconnect() {
    for withdraw in [false, true] {
        let mut t = Team::new(Arc::new(SystemClock), 497).await;
        t.b.close().await;
        t.bob
            .endpoint
            .declare_availability(true, false, Some(true))
            .await
            .unwrap();
        if withdraw {
            t.bob.withdraw_manifest(&t.pki).await;
        }
        t.b = BrokerClient::start(t.bob.endpoint.clone(), t._broker.connector());
        t.b.connected(WAIT).await.unwrap();
        t.bob_sends(text(t.space, t.thread, "after reconnect"))
            .await;
        let seen = t.alice.endpoint.member_availability(t.space).await.unwrap();
        assert_eq!(
            seen.iter()
                .find(|row| row.principal == t.bob.principal)
                .map(|row| row.declared.accepts_introductions),
            (!withdraw).then_some(Some(true))
        );
        t.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cached_availability_is_not_forwarded_to_a_new_member_after_withdrawal() {
    let t = Team::new(Arc::new(SystemClock), 499).await;
    t.alice
        .endpoint
        .declare_availability(true, false, Some(true))
        .await
        .unwrap();
    for member in [&t.alice, &t.bob] {
        eventually(&member.endpoint, || async {
            member
                .endpoint
                .member_availability(t.space)
                .await
                .unwrap()
                .iter()
                .any(|row| row.principal == t.alice.principal)
        })
        .await;
    }
    t.alice.withdraw_manifest(&t.pki).await;
    eventually(&t.bob.endpoint, || async {
        !t.bob.endpoint.withdrawals().await.unwrap().is_empty()
    })
    .await;
    let carol = Member::enroll(&t.pki, 501, PrincipalKind::Human).await;
    introduce(&t.alice, &carol).await;
    introduce(&t.bob, &carol).await;
    let c = BrokerClient::start(carol.endpoint.clone(), t._broker.connector());
    c.connected(WAIT).await.unwrap();
    join(&t.pki, &t.alice, &t.a, &carol, t.space).await;
    eventually(&carol.endpoint, || async {
        !carol.endpoint.withdrawals().await.unwrap().is_empty()
    })
    .await;
    let id = t
        .alice
        .endpoint
        .send_text(t.space, t.thread, "after admission".into())
        .await
        .unwrap();
    t.delivered(&t.alice, &t.a, id, &carol).await;
    assert!(
        carol
            .endpoint
            .member_availability(t.space)
            .await
            .unwrap()
            .is_empty()
    );
    c.close().await;
    t.close().await;
}
