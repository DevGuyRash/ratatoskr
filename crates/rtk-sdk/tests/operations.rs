//! Typed operations on a space (§6.7–§6.13, §8.1–§8.2): replies and quotes resolved at the
//! recipient, edits as supersede, locators, mentions, reactions, approvals, notices, reminders,
//! burn requests, recipient-copy burns with erasure tracking, and the automatic-reply depth cap.

mod common;

/// A reply its sender says is automatic (§6.7 rule 6).
async fn auto_reply(
    endpoint: &rtk_sdk::Endpoint,
    target: MessageRef,
    thread: ThreadId,
    text: &str,
) -> rtk_sdk::Result<rtk_sdk::OutboxId> {
    let mut compose = Compose::new(
        target.space,
        thread,
        Payload::Text(TextPayload {
            text: text.into(),
            supersedes: None,
        }),
    );
    compose.reply_to = Some(target);
    compose.automatic = Some(true);
    endpoint.send(compose).await
}

async fn long_reply_depth_case<P, J>(pki: &Pki, broker: &common::TestBroker<P, J>)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let ca = rtk_testkit::TestCa::new();
    let port = broker.listen_wss(&ca).await;
    let network = common::loopback_network(&ca, pki.clock.clone(), &[port]);
    let destination = rtk_net::Destination::parse(&format!("wss://127.0.0.1:{port}/")).unwrap();
    let connector = || {
        rtk_sdk::WssConnector::new(
            network.clone(),
            destination.clone(),
            rtk_net::Limits::default(),
        )
    };
    let alice = Member::enroll(pki, 8301, PrincipalKind::Human).await;
    let bob = Member::enroll(pki, 8302, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), connector());
    let b = BrokerClient::start(bob.endpoint.clone(), connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = direct_space(pki, &alice, &a, &bob).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let mut target = None;
    for depth in 0..=67 {
        let mut compose = rtk_sdk::Compose::new(
            space,
            thread,
            rtk_proto::Payload::Text(rtk_proto::TextPayload {
                text: format!("link {depth}"),
                supersedes: None,
            }),
        );
        compose.reply_to = target;
        let id = alice.endpoint.send(compose).await.unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        let message = alice.endpoint.sent_ref(id).await.unwrap();
        eventually(&bob.endpoint, || async {
            bob.endpoint.space_info(space).await.unwrap().cursor >= message.seq
        })
        .await;
        let meta = bob.endpoint.body(message).await.unwrap().reply_meta;
        if depth == 0 {
            assert_eq!(meta, None);
        } else {
            let meta = meta.unwrap();
            assert_eq!(meta.depth, depth);
            assert!(meta.depth_verified, "held ancestors at depth {depth}");
        }
        target = Some(message);
    }
    assert!(
        auto_reply(&bob.endpoint, target.unwrap(), thread, "do not loop")
            .await
            .is_err(),
        "a verified long chain must still stop automatic replies"
    );
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_complete_long_reply_depth_is_verified_on_sqlite() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    long_reply_depth_case(&pki, &broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_complete_long_reply_depth_is_verified_on_postgresql() {
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    long_reply_depth_case(&pki, &broker).await;
}

async fn metadata_only_locators_case<P, J>(pki: &Pki, broker: &common::TestBroker<P, J>)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let ca = rtk_testkit::TestCa::new();
    let port = broker.listen_wss(&ca).await;
    let network = common::loopback_network(&ca, pki.clock.clone(), &[port]);
    let destination = rtk_net::Destination::parse(&format!("wss://127.0.0.1:{port}/")).unwrap();
    let connector = || {
        rtk_sdk::WssConnector::new(
            network.clone(),
            destination.clone(),
            rtk_net::Limits::default(),
        )
    };
    let alice = Member::enroll(pki, 8001, PrincipalKind::Human).await;
    let bob = Member::enroll(pki, 8002, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), connector());
    let b = BrokerClient::start(bob.endpoint.clone(), connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = direct_space(pki, &alice, &a, &bob).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let shown = alice
        .endpoint
        .send_text(space, thread, "visible content".into())
        .await
        .unwrap();
    a.wait_accepted(shown, WAIT).await.unwrap();
    let shown = alice.endpoint.sent_ref(shown).await.unwrap();
    let visible_locator = alice.endpoint.create_locator(shown).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint
            .resolve_locator(visible_locator.clone())
            .await
            .is_ok()
    })
    .await;
    b.close().await;
    for (index, audience) in [
        Audience::Principals(BTreeSet::from([alice.principal])),
        Audience::ThreadSubscribers,
    ]
    .into_iter()
    .enumerate()
    {
        let mut compose = rtk_sdk::Compose::new(
            space,
            thread,
            rtk_proto::Payload::Text(rtk_proto::TextPayload {
                text: "metadata possession grants no access".into(),
                supersedes: None,
            }),
        );
        compose.audience = audience;
        let id = alice.endpoint.send(compose).await.unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        let target = alice.endpoint.sent_ref(id).await.unwrap();
        let locator = alice.endpoint.create_locator(target).await.unwrap();
        let mut delivery = broker
            .log(space)
            .await
            .into_iter()
            .find(|d| d.annotation.statement.message_ref() == target)
            .unwrap();
        delivery.mls.clear();
        bob.endpoint.process_delivery(delivery).await.unwrap();
        let status = bob
            .endpoint
            .history(space)
            .await
            .unwrap()
            .into_iter()
            .find(|entry| entry.message == target)
            .unwrap()
            .status;
        assert_eq!(
            status,
            if index == 0 {
                rtk_sdk::HistoryStatus::NotAddressed
            } else {
                rtk_sdk::HistoryStatus::Withheld
            }
        );
        assert_eq!(
            bob.endpoint
                .reply(target, thread, "answer".into(), None)
                .await
                .unwrap_err()
                .outcome(),
            Outcome::NotVisible
        );
        assert_eq!(
            auto_reply(&bob.endpoint, target, thread, "automatic")
                .await
                .unwrap_err()
                .outcome(),
            Outcome::NotVisible
        );
        for locator in [
            locator.clone(),
            rtk_sdk::web_locator(&locator, "https://broker.example").unwrap(),
        ] {
            assert_eq!(
                bob.endpoint
                    .resolve_locator(locator)
                    .await
                    .unwrap_err()
                    .outcome(),
                Outcome::NotVisible
            );
        }
        // A later burn notice must not turn an unseen target into a visible burned target.
        let feeds = pki
            .global_burn(broker, &alice, target, index as u64 + 2)
            .await;
        bob.endpoint.apply_feeds(feeds).await.unwrap();
        assert_eq!(
            bob.endpoint
                .resolve_locator(locator)
                .await
                .unwrap_err()
                .outcome(),
            Outcome::NotVisible
        );
    }
    // Someone who actually received the target still gets its precise burned outcome.
    bob.endpoint.burn_local(shown).await.unwrap();
    assert_eq!(
        bob.endpoint
            .resolve_locator(visible_locator)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::TargetBurned
    );
    a.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metadata_only_locators_are_not_visible_on_sqlite() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    metadata_only_locators_case(&pki, &broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metadata_only_locators_are_not_visible_on_postgresql() {
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    metadata_only_locators_case(&pki, &broker).await;
}

use std::collections::BTreeSet;
use std::sync::Arc;

use common::{Member, Pki, WAIT, direct_space, eventually, introduce, join};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_policy::{Right, SpaceTemplate};
use rtk_proto::{
    ApprovalDecision, Audience, DefectReport, Payload, PrincipalKind, ReactionToken, Severity,
    TextPayload,
};
use rtk_sdk::{
    BrokerClient, Compose, Erasure, LocatorResolution, MentionResult, OutboxId, Quoted, ReplyMeta,
    ReplyState, RequestSpec, SpaceKind,
};
use rtk_types::{
    DurationMs, Generation, HasOutcome, Kind, MessageRef, Outcome, PrincipalId, SpaceId, ThreadId,
    Timestamp, WakeLevel,
};

struct Pair {
    pki: Pki,
    broker: common::SqliteBroker,
    alice: Member,
    bob: Member,
    a: BrokerClient,
    b: BrokerClient,
    space: SpaceId,
    thread: ThreadId,
}

impl Pair {
    async fn direct(seed: u64) -> Pair {
        Self::with_clock(Arc::new(SystemClock), seed, None).await
    }

    /// Two agents in a team space: a direct one between agents takes their operator's word (F3).
    async fn agents(seed: u64) -> Pair {
        Self::of(PrincipalKind::Agent, Arc::new(SystemClock), seed, Some(())).await
    }

    async fn with_clock(clock: Arc<dyn Clock>, seed: u64, team: Option<()>) -> Pair {
        Self::of(PrincipalKind::Human, clock, seed, team).await
    }

    async fn of(kind: PrincipalKind, clock: Arc<dyn Clock>, seed: u64, team: Option<()>) -> Pair {
        let pki = Pki::new(clock);
        let broker = pki.sqlite_broker();
        let alice = Member::enroll(&pki, seed, kind).await;
        let bob = Member::enroll(&pki, seed + 1, kind).await;
        introduce(&alice, &bob).await;
        let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
        let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
        a.connected(WAIT).await.unwrap();
        b.connected(WAIT).await.unwrap();
        let space = match team {
            None => direct_space(&pki, &alice, &a, &bob).await,
            Some(()) => {
                let space = alice
                    .endpoint
                    .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
                    .await
                    .unwrap();
                join(&pki, &alice, &a, &bob, space).await;
                space
            }
        };
        let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
        Pair {
            pki,
            broker,
            alice,
            bob,
            a,
            b,
            space,
            thread,
        }
    }

    /// Wait until `id` (sent by `from`) is sequenced and held by `to`; return its reference.
    async fn delivered(&self, from: &Member, id: OutboxId, to: &Member) -> MessageRef {
        let client = if from.principal == self.alice.principal {
            &self.a
        } else {
            &self.b
        };
        client.wait_accepted(id, WAIT).await.unwrap();
        let message = from.endpoint.sent_ref(id).await.unwrap();
        eventually(&to.endpoint, || async {
            to.endpoint
                .history(self.space)
                .await
                .unwrap()
                .iter()
                .any(|entry| entry.message == message)
        })
        .await;
        message
    }

    async fn text(&self, from: &Member, to: &Member, text: &str) -> MessageRef {
        let id = from
            .endpoint
            .send_text(self.space, self.thread, text.into())
            .await
            .unwrap();
        self.delivered(from, id, to).await
    }

    async fn close(self) {
        self.a.close().await;
        self.b.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn introductions_obey_contact_consent_and_remain_in_the_airlock_until_burned() {
    use rtk_proto::{ConsentAction, ConsentDecision, ConsentRule, ConsentScope, ConsentSubject};
    for (index, decision) in [
        ConsentDecision::Allow,
        ConsentDecision::Ask,
        ConsentDecision::Deny,
    ]
    .into_iter()
    .enumerate()
    {
        let clock = ManualClock::new(SystemClock.now());
        let mut p = Pair::with_clock(Arc::new(clock.clone()), 8500 + index as u64 * 2, None).await;
        if decision != ConsentDecision::Allow {
            p.bob
                .narrow_consent(
                    &p.pki,
                    vec![
                        ConsentRule::new(
                            ConsentSubject::Anyone,
                            ConsentAction::Contact,
                            decision,
                            None,
                            ConsentScope::Global,
                            Some(clock.now().saturating_add(DurationMs::from_days(1))),
                            false,
                            None,
                            None,
                        )
                        .unwrap(),
                    ],
                    &[
                        ConsentAction::Admission,
                        ConsentAction::Dispatch,
                        ConsentAction::Wake,
                    ],
                )
                .await;
        }
        let published = p
            .bob
            .endpoint
            .publish_contact_consent(p.space)
            .await
            .unwrap();
        p.delivered(&p.bob, published, &p.alice).await;
        let sent = p
            .alice
            .endpoint
            .send_introduction(
                p.space,
                p.bob.principal,
                p.alice.principal,
                "Please meet this known principal".into(),
            )
            .await;
        if decision == ConsentDecision::Deny {
            assert_eq!(
                sent.unwrap_err().outcome(),
                Outcome::DeclinedByRecipientPolicy
            );
            assert!(p.bob.endpoint.introductions().await.unwrap().is_empty());
            p.close().await;
            continue;
        }
        let reference = p.delivered(&p.alice, sent.unwrap(), &p.bob).await;
        let held = p.bob.endpoint.introductions().await.unwrap();
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].message, reference);
        assert_eq!(held[0].subject, p.alice.principal);
        assert_eq!(held[0].note, "Please meet this known principal");
        assert!(
            p.bob
                .endpoint
                .inbox_entry(reference)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            p.bob.endpoint.dispatch(reference).await.is_err(),
            "introductions never enter model dispatch"
        );
        p.a.close().await;
        p.b.close().await;
        p.bob.reopen(&p.pki).await;
        assert_eq!(
            p.bob.endpoint.introductions().await.unwrap(),
            held,
            "airlock survives restart"
        );
        clock.advance(DurationMs::from_days(14).saturating_add(DurationMs::from_millis(1)));
        assert!(p.bob.endpoint.introductions().await.unwrap().is_empty());
        assert_eq!(
            p.bob
                .endpoint
                .visible_message(reference)
                .await
                .unwrap_err()
                .outcome(),
            Outcome::TargetBurned
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn notice_cancellation_is_independent_of_the_receivers_clock() {
    let p = Pair::direct(8510).await;
    let expiry = p.pki.now().saturating_add(DurationMs::from_hours(1));
    let id = p
        .alice
        .endpoint
        .post_notice(
            p.space,
            p.thread,
            "maintenance".into(),
            "space".into(),
            expiry,
        )
        .await
        .unwrap();
    let pinned = p.delivered(&p.alice, id, &p.bob).await;
    // This is the cancellation payload observed by an endpoint whose clock lags the sender.
    let id = p
        .alice
        .endpoint
        .post_notice_superseding(
            p.space,
            p.thread,
            String::new(),
            "space".into(),
            expiry,
            pinned,
        )
        .await
        .unwrap();
    p.delivered(&p.alice, id, &p.bob).await;
    assert!(p.bob.endpoint.notices(p.space).await.unwrap().is_empty());
    p.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fabricated_quote_is_refused_before_queueing() {
    let p = Pair::direct(3401).await;
    let target = p.text(&p.alice, &p.bob, "actual words").await;
    let excerpt = rtk_proto::Excerpt::Text("fabricated words".into());
    let mut compose = rtk_sdk::Compose::new(
        p.space,
        p.thread,
        rtk_proto::Payload::Text(rtk_proto::TextPayload {
            text: "reply".into(),
            supersedes: None,
        }),
    );
    compose.reply_to = Some(target);
    compose.quote = Some(rtk_proto::Quote {
        excerpt_digest: rtk_retention::derivatives::excerpt_digest(&excerpt).unwrap(),
        excerpt,
    });
    assert_eq!(
        p.bob.endpoint.send(compose).await.unwrap_err().outcome(),
        Outcome::QuoteNotInTarget
    );
    p.close().await;
}

#[tokio::test]
async fn bare_reply_outlives_its_target() {
    let clock = Arc::new(ManualClock::new(SystemClock.now()));
    let pki = Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 19042, PrincipalKind::Human).await;
    let client = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let mut original = Compose::new(
        space,
        thread,
        Payload::Text(TextPayload {
            text: "source words".into(),
            supersedes: None,
        }),
    );
    original.burn = Some(rtk_proto::HeaderBurnClass {
        triggers: rtk_types::BurnClass::new([rtk_types::BurnTrigger::AfterDuration {
            after: DurationMs::from_secs(20),
        }]),
        hide_until_floor: false,
    });
    let source = alice.endpoint.send(original).await.unwrap();
    client.wait_accepted(source, WAIT).await.unwrap();
    let source = alice.endpoint.sent_ref(source).await.unwrap();
    let bare = alice
        .endpoint
        .reply(source, thread, "independent".into(), None)
        .await
        .unwrap();
    client.wait_accepted(bare, WAIT).await.unwrap();
    let bare = alice.endpoint.sent_ref(bare).await.unwrap();
    clock.advance(DurationMs::from_secs(20));
    assert_eq!(
        alice.endpoint.body(source).await.unwrap_err().outcome(),
        Outcome::TargetBurned
    );
    assert_eq!(
        alice.endpoint.reply_state(bare).await.unwrap(),
        ReplyState::TargetBurned
    );
    assert!(
        matches!(alice.endpoint.body(bare).await.unwrap().payload, Payload::Text(text) if text.text == "independent")
    );
    client.close().await;
}

/// PRD §8.8: a stricter current parent ceiling applies to an older source, and an
/// offline outbox cannot renew it at the reply's later sequencing time.
#[tokio::test]
async fn quotes_keep_the_current_source_deadline_across_an_offline_outbox_wait() {
    let clock = Arc::new(ManualClock::new(SystemClock.now()));
    let pki = Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 19041, PrincipalKind::Human).await;
    let client = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let source = alice
        .endpoint
        .send_text(space, thread, "source words".into())
        .await
        .unwrap();
    client.wait_accepted(source, WAIT).await.unwrap();
    let source = alice.endpoint.sent_ref(source).await.unwrap();
    let source_at = broker
        .log(space)
        .await
        .into_iter()
        .find(|item| item.annotation.statement.seq == source.seq)
        .unwrap()
        .annotation
        .statement
        .delivered_at;
    let (change, _) = alice
        .endpoint
        .change_space_policy(
            space,
            Generation(1),
            rtk_sdk::space_management::PolicyChange {
                retention: rtk_types::RetentionClass::new(
                    DurationMs::ZERO,
                    Some(DurationMs::from_secs(20)),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    client.wait_accepted(change, WAIT).await.unwrap();
    client.close().await;
    // With no receiver running, the source copy must stay byte-for-byte unchanged.
    // Time spent before composing the reply also counts against the source ceiling.
    clock.advance(DurationMs::from_secs(2));
    let excerpt = rtk_proto::Excerpt::Text("source words".into());
    let digest = rtk_sdk::excerpt_digest(&excerpt).unwrap();
    let preview = |excerpt_digest| rtk_sdk::SendPreviewInput {
        attachment_deadlines: vec![],
        space,
        thread: Some(thread),
        wake: rtk_types::WakeLevel::None,
        wake_targets: Default::default(),
        burn: None,
        reply_to: Some(source),
        quote: Some(rtk_proto::Quote {
            excerpt: excerpt.clone(),
            excerpt_digest,
        }),
    };
    let before = alice.snapshot();
    let mut altered = digest;
    altered[0] ^= 1;
    let refused = alice
        .endpoint
        .preflight_send(preview(altered))
        .await
        .err()
        .unwrap();
    assert_eq!(refused.outcome(), Outcome::QuoteNotInTarget);
    let predicted = alice
        .endpoint
        .preflight_send(preview(digest))
        .await
        .unwrap();
    assert!(predicted.burn_conflicts.is_empty());
    assert!(alice.snapshot() == before);
    let reply = alice
        .endpoint
        .reply(
            source,
            thread,
            "delayed reply".into(),
            Some("source words".into()),
        )
        .await
        .unwrap();
    clock.advance(DurationMs::from_secs(3));
    let client = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    client.wait_accepted(reply, WAIT).await.unwrap();
    let reply = alice.endpoint.sent_ref(reply).await.unwrap();
    let record = broker
        .log(space)
        .await
        .into_iter()
        .find(|item| item.annotation.statement.seq == reply.seq)
        .unwrap();
    let expires = source_at.checked_add(DurationMs::from_secs(20)).unwrap();
    assert!(
        record
            .header
            .statement
            .burn_class
            .triggers
            .triggers()
            .contains(&rtk_types::BurnTrigger::AtTime { at: expires })
    );
    alice
        .endpoint
        .apply_burn_feed(space, vec![], pki.burn_head(space, reply.seq))
        .await
        .unwrap();
    assert_eq!(
        alice.endpoint.reply_state(reply).await.unwrap(),
        ReplyState::Resolved(Some(Quoted::Verified("source words".into())))
    );
    clock.advance(DurationMs::from_secs(15));
    assert_eq!(
        alice.endpoint.body(reply).await.unwrap_err().outcome(),
        Outcome::TargetBurned
    );
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replies_resolve_at_the_recipient_with_checked_quotes_and_the_replied_to_flag() {
    let p = Pair::direct(181).await;
    let original = p.text(&p.alice, &p.bob, "the quick brown fox").await;

    // A quote that is not in the target is refused at the sender.
    let refused = p
        .bob
        .endpoint
        .reply(original, p.thread, "no".into(), Some("slow fox".into()))
        .await
        .unwrap_err();
    assert_eq!(refused.outcome(), Outcome::QuoteNotInTarget);

    // A quoting reply: verified at the author, who sees the replied-to flag.
    let id = p
        .bob
        .endpoint
        .reply(
            original,
            p.thread,
            "indeed".into(),
            Some("quick brown".into()),
        )
        .await
        .unwrap();
    let quoting = p.delivered(&p.bob, id, &p.alice).await;
    p.broker.burn_sync_page(
        p.space,
        Ok(rtk_broker::burn_feed::Page {
            query: rtk_broker::burn_feed::Query {
                witnessed: None,
                space: p.space,
                after: 0,
                nonce: [0; 32],
            },
            entries: vec![],
            head: p.pki.burn_head(p.space, quoting.seq),
        }),
    );
    // Reading the hidden excerpt schedules the replay without a manual refresh.
    assert_eq!(
        p.alice.endpoint.reply_state(quoting).await.unwrap(),
        ReplyState::Resolved(Some(Quoted::Hidden(Outcome::QuoteHiddenSyncRequired)))
    );
    eventually(&p.alice.endpoint, || async {
        p.alice.endpoint.reply_state(quoting).await.unwrap()
            == ReplyState::Resolved(Some(Quoted::Verified("quick brown".into())))
    })
    .await;
    assert!(
        p.alice
            .endpoint
            .inbox_entry(quoting)
            .await
            .unwrap()
            .unwrap()
            .replied_to
    );

    // A bare reply from another thread resolves; it changes neither thread.
    let other = p
        .bob
        .endpoint
        .create_thread(p.space, "elsewhere".into())
        .await
        .unwrap();
    let id = p
        .bob
        .endpoint
        .reply(original, other, "from elsewhere".into(), None)
        .await
        .unwrap();
    let bare = p.delivered(&p.bob, id, &p.alice).await;
    assert_eq!(
        p.alice.endpoint.reply_state(bare).await.unwrap(),
        ReplyState::Resolved(None)
    );
    // It renders with the cross-thread marker; every ancestor is held, so its depth is verified.
    assert_eq!(
        p.alice.endpoint.body(bare).await.unwrap().reply_meta,
        Some(ReplyMeta {
            cross_thread: true,
            depth: 1,
            depth_verified: true,
        })
    );
    assert!(
        !p.alice
            .endpoint
            .body(quoting)
            .await
            .unwrap()
            .reply_meta
            .unwrap()
            .cross_thread
    );
    assert_eq!(
        p.alice
            .endpoint
            .inbox_entry(bare)
            .await
            .unwrap()
            .unwrap()
            .thread,
        other
    );

    // The target burned at the author: the reply renders against the tombstone, no excerpt.
    p.alice.endpoint.burn_local(original).await.unwrap();
    assert_eq!(
        p.alice.endpoint.reply_state(quoting).await.unwrap(),
        ReplyState::TargetBurned
    );
    // The reply itself burned: its flags go with it.
    p.alice.endpoint.burn_local(quoting).await.unwrap();
    let entry = p
        .alice
        .endpoint
        .inbox_entry(quoting)
        .await
        .unwrap()
        .unwrap();
    assert!(!entry.replied_to);
    p.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reply_to_a_message_the_recipient_never_saw_renders_target_unavailable() {
    let clock = Arc::new(rtk_env::ManualClock::new(SystemClock.now()));
    let p = Pair::with_clock(clock.clone(), 183, Some(())).await;
    let original = p.text(&p.alice, &p.bob, "before carol").await;
    // Carol joins under history `none`: she never holds the original.
    let carol = Member::enroll(&p.pki, 185, PrincipalKind::Human).await;
    introduce(&p.alice, &carol).await;
    introduce(&p.bob, &carol).await;
    let c = BrokerClient::start(carol.endpoint.clone(), p.broker.connector());
    join(&p.pki, &p.alice, &p.a, &carol, p.space).await;
    let id = p
        .alice
        .endpoint
        .reply(
            original,
            p.thread,
            "as I said".into(),
            Some("before".into()),
        )
        .await
        .unwrap();
    p.a.wait_accepted(id, WAIT).await.unwrap();
    let reply = p.alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&carol.endpoint, || async {
        carol.endpoint.inbox_entry(reply).await.unwrap().is_some()
    })
    .await;
    carol
        .endpoint
        .apply_burn_feed(p.space, Vec::new(), p.pki.burn_head(p.space, reply.seq))
        .await
        .unwrap();
    // The sender's claim, never the original author's words.
    assert_eq!(
        carol.endpoint.reply_state(reply).await.unwrap(),
        ReplyState::TargetUnavailable(Some(Quoted::Unverified("before".into())))
    );
    // An ancestor is missing here: the claimed depth stands, flagged `depth-unverified`.
    assert_eq!(
        carol.endpoint.body(reply).await.unwrap().reply_meta,
        Some(ReplyMeta {
            cross_thread: false,
            depth: 1,
            depth_verified: false,
        })
    );
    carol
        .endpoint
        .configure_operational_defaults(rtk_types::OperationalDefaults {
            unverified_depth_auto_replies: rtk_types::operational::RateLimit {
                count: 1,
                per: DurationMs::from_secs(10),
            },
            ..Default::default()
        })
        .await
        .unwrap();
    auto_reply(&carol.endpoint, reply, p.thread, "first automatic reply")
        .await
        .unwrap();
    assert_eq!(
        auto_reply(&carol.endpoint, reply, p.thread, "over budget")
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    clock.advance(DurationMs::from_secs(10));
    auto_reply(&carol.endpoint, reply, p.thread, "new window")
        .await
        .unwrap();
    c.close().await;
    p.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn edits_of_stale_versions_share_one_sequence_order() {
    let p = Pair::direct(189).await;
    let root = p.text(&p.alice, &p.bob, "original").await;
    let mut versions = vec![root];
    for (parent, text) in [(0, "first"), (0, "second"), (1, "last")] {
        let id = p
            .alice
            .endpoint
            .edit(versions[parent], p.thread, text.into())
            .await
            .unwrap();
        let current = p.delivered(&p.alice, id, &p.bob).await;
        for prior in &versions {
            let link = p.alice.endpoint.create_locator(*prior).await.unwrap();
            assert_eq!(
                p.bob.endpoint.resolve_locator(link).await.unwrap(),
                LocatorResolution::Superseded {
                    original: *prior,
                    latest: current
                }
            );
            assert!(
                p.bob
                    .endpoint
                    .superseded_by(*prior)
                    .await
                    .unwrap()
                    .is_some()
            );
        }
        versions.push(current);
    }
    p.bob.endpoint.burn_local(versions[3]).await.unwrap();
    let link = p.alice.endpoint.create_locator(versions[1]).await.unwrap();
    assert_eq!(
        p.bob.endpoint.resolve_locator(link).await.unwrap(),
        LocatorResolution::Superseded {
            original: versions[1],
            latest: versions[2]
        }
    );
    p.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn edits_supersede_only_their_authors_text_and_locators_follow_them() {
    let p = Pair::direct(187).await;
    let first = p.text(&p.alice, &p.bob, "draft one").await;
    let id = p
        .alice
        .endpoint
        .edit(first, p.thread, "draft two".into())
        .await
        .unwrap();
    let edit = p.delivered(&p.alice, id, &p.bob).await;
    assert_eq!(
        p.bob.endpoint.superseded_by(first).await.unwrap(),
        Some(edit.seq)
    );
    // A reply can be corrected after the message it answers has burned.
    let asked = p.text(&p.alice, &p.bob, "do you agree?").await;
    let id = p
        .bob
        .endpoint
        .reply(asked, p.thread, "I agre".into(), None)
        .await
        .unwrap();
    let reply = p.delivered(&p.bob, id, &p.alice).await;
    p.alice.endpoint.burn_local(asked).await.unwrap();
    p.bob.endpoint.burn_local(asked).await.unwrap();
    let id = p
        .bob
        .endpoint
        .edit(reply, p.thread, "I agree".into())
        .await
        .unwrap();
    let corrected = p.delivered(&p.bob, id, &p.alice).await;
    let body = p.alice.endpoint.body(corrected).await.unwrap();
    assert_eq!(body.reply_to, Some(asked));
    // It burns when the message it replaces would have.
    let mut compose = rtk_sdk::Compose::new(
        p.space,
        p.thread,
        rtk_proto::Payload::Text(rtk_proto::TextPayload {
            text: "gone in an houre".into(),
            supersedes: None,
        }),
    );
    compose.burn = Some(rtk_proto::HeaderBurnClass {
        triggers: rtk_types::BurnClass::new([
            rtk_types::BurnTrigger::AfterNReads { n: 3 },
            rtk_types::BurnTrigger::AfterDuration {
                after: DurationMs::from_hours(1),
            },
        ]),
        hide_until_floor: false,
    });
    let id = p.alice.endpoint.send(compose).await.unwrap();
    let timed = p.delivered(&p.alice, id, &p.bob).await;
    let sent = p.bob.endpoint.history_entry(timed).await.unwrap().unwrap();
    let id = p
        .alice
        .endpoint
        .edit(timed, p.thread, "gone in an hour".into())
        .await
        .unwrap();
    let edited = p.delivered(&p.alice, id, &p.bob).await;
    let trace = p.bob.endpoint.message_trace(edited).await.unwrap();
    let reads = rtk_types::BurnTrigger::AfterNReads { n: 3 };
    assert!(trace.burn.triggers.triggers().contains(&reads));
    let ends = sent.at.saturating_add(DurationMs::from_hours(1));
    assert!(
        trace
            .burn
            .triggers
            .triggers()
            .iter()
            .any(|trigger| matches!(trigger, rtk_types::BurnTrigger::AtTime { at } if *at <= ends)),
        "{:?}",
        trace.burn
    );
    // Only the author edits, and only text.
    assert_eq!(
        p.bob
            .endpoint
            .edit(first, p.thread, "mine now".into())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let capability = p
        .alice
        .endpoint
        .grant_capability(
            p.space,
            p.alice.endpoint.device_key(),
            BTreeSet::from([Right::new(common::NOTIFY_E3).unwrap()]),
            DurationMs::from_mins(30),
        )
        .await
        .unwrap();
    let (id, _) = p
        .alice
        .endpoint
        .request(RequestSpec {
            space: p.space,
            thread: p.thread,
            op: common::NOTIFY_E3.into(),
            args: vec![1],
            capability,
            deadline: p
                .alice
                .endpoint
                .now()
                .saturating_add(DurationMs::from_hours(1)),
            parent: None,
            audience: Audience::ThreadSubscribers,
            wake: WakeLevel::None,
            wake_targets: BTreeSet::new(),
        })
        .await
        .unwrap();
    let typed = p.delivered(&p.alice, id, &p.bob).await;
    assert_eq!(
        p.alice
            .endpoint
            .edit(typed, p.thread, "changed".into())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied,
        "a changed request is a new request"
    );
    // A locator to the edited message opens its latest version, marked edited.
    let locator = p.alice.endpoint.create_locator(first).await.unwrap();
    eventually(&p.bob.endpoint, || async {
        p.bob
            .endpoint
            .resolve_locator(locator.clone())
            .await
            .is_ok()
    })
    .await;
    assert_eq!(
        p.bob
            .endpoint
            .resolve_locator(locator.clone())
            .await
            .unwrap(),
        LocatorResolution::Superseded {
            original: first,
            latest: edit
        }
    );
    // An edit of the edit: the locator follows the chain to its end.
    let id = p
        .alice
        .endpoint
        .edit(edit, p.thread, "draft three".into())
        .await
        .unwrap();
    let third = p.delivered(&p.alice, id, &p.bob).await;
    assert_eq!(
        p.bob
            .endpoint
            .resolve_locator(locator.clone())
            .await
            .unwrap(),
        LocatorResolution::Superseded {
            original: first,
            latest: third
        }
    );
    // A version burned here is passed over: the latest valid one opens.
    p.bob.endpoint.burn_local(third).await.unwrap();
    assert_eq!(
        p.bob.endpoint.resolve_locator(locator).await.unwrap(),
        LocatorResolution::Superseded {
            original: first,
            latest: edit
        }
    );
    p.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn locators_carry_no_content_resolve_only_for_members_and_survive_rotation() {
    let p = Pair::with_clock(Arc::new(SystemClock), 189, Some(())).await;
    let words = "the meeting moved to thursday";
    let target = p.text(&p.alice, &p.bob, words).await;
    let locator = p.alice.endpoint.create_locator(target).await.unwrap();
    // The native form `ratatoskr:loc/<key-id>.<sealed>`: no content.
    let (key_id, sealed) = locator
        .strip_prefix("ratatoskr:loc/")
        .unwrap()
        .split_once('.')
        .unwrap();
    assert!(!key_id.is_empty() && !sealed.is_empty());
    assert!(!locator.contains("thursday"));
    // The space's key exists from its creation and reached Bob with his admission: both
    // members' first locators use it, and each resolves the other's.
    let bobs = p.bob.endpoint.create_locator(target).await.unwrap();
    assert!(bobs.starts_with(&format!("ratatoskr:loc/{key_id}.")));
    assert_eq!(
        p.alice.endpoint.resolve_locator(bobs).await.unwrap(),
        LocatorResolution::Resolved(target)
    );
    assert_eq!(
        p.bob
            .endpoint
            .resolve_locator(locator.clone())
            .await
            .unwrap(),
        LocatorResolution::Resolved(target)
    );
    // The web form carries the whole locator in the fragment, and resolves the same.
    let artifact = rtk_links::locator::parse(&locator).unwrap();
    assert_eq!(key_id.len(), 22);
    assert_eq!(rtk_links::locator::native(&artifact), locator);
    let old = format!(
        "ratatoskr:loc/{}.{sealed}",
        data_encoding::BASE32_NOPAD.encode(&artifact.key_id.0)
    );
    assert_eq!(
        p.bob.endpoint.resolve_locator(old).await.unwrap(),
        LocatorResolution::Resolved(target)
    );
    for origin in [
        "wss://broker.example",
        "https://member@broker.example",
        "https://broker.example?query",
    ] {
        assert_eq!(
            rtk_sdk::web_locator(&locator, origin)
                .unwrap_err()
                .outcome(),
            Outcome::Malformed
        );
    }
    let web = rtk_sdk::web_locator(&locator, "https://broker.example:8443").unwrap();
    assert_eq!(rtk_links::locator::parse(&web).unwrap(), artifact);
    assert_eq!(
        web,
        format!("https://broker.example:8443/r#{key_id}.{sealed}")
    );
    assert_eq!(
        p.bob.endpoint.resolve_locator(web).await.unwrap(),
        LocatorResolution::Resolved(target)
    );
    assert!(rtk_sdk::web_locator(&locator, "https://broker.example/path").is_err());
    // A thread, the main thread and the space have locators too.
    let other = p
        .alice
        .endpoint
        .create_thread(p.space, "planning".into())
        .await
        .unwrap();
    eventually(&p.alice.endpoint, || async {
        p.alice
            .endpoint
            .create_thread_locator(p.space, other)
            .await
            .is_ok()
    })
    .await;
    let thread = p
        .alice
        .endpoint
        .create_thread_locator(p.space, other)
        .await
        .unwrap();
    eventually(&p.bob.endpoint, || async {
        p.bob.endpoint.resolve_locator(thread.clone()).await.is_ok()
    })
    .await;
    assert_eq!(
        p.bob.endpoint.resolve_locator(thread).await.unwrap(),
        LocatorResolution::Thread {
            space: p.space,
            thread: other
        }
    );
    let main = p
        .bob
        .endpoint
        .create_thread_locator(p.space, p.thread)
        .await
        .unwrap();
    assert_eq!(
        p.alice.endpoint.resolve_locator(main).await.unwrap(),
        LocatorResolution::Thread {
            space: p.space,
            thread: p.thread
        }
    );
    let whole = p
        .alice
        .endpoint
        .create_space_locator(p.space)
        .await
        .unwrap();
    assert_eq!(
        p.bob.endpoint.resolve_locator(whole.clone()).await.unwrap(),
        LocatorResolution::Space(p.space)
    );
    // Not a member: the uniform `not-visible`, whatever the cause.
    let stranger = Member::enroll(&p.pki, 191, PrincipalKind::Human).await;
    for garbage in [
        locator.clone(),
        whole,
        "ratatoskr:loc/00".to_string(),
        "x".into(),
    ] {
        assert_eq!(
            stranger
                .endpoint
                .resolve_locator(garbage)
                .await
                .unwrap_err()
                .outcome(),
            Outcome::NotVisible
        );
    }
    // Rotation needs `space:admin`; old locators keep resolving, new ones use the new key.
    assert_eq!(
        p.bob
            .endpoint
            .rotate_locator_key(p.space)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    p.alice.endpoint.rotate_locator_key(p.space).await.unwrap();
    let rotated = p.alice.endpoint.create_locator(target).await.unwrap();
    assert_ne!(rotated, locator);
    eventually(&p.bob.endpoint, || async {
        p.bob
            .endpoint
            .resolve_locator(rotated.clone())
            .await
            .is_ok()
    })
    .await;
    assert!(
        p.bob
            .endpoint
            .resolve_locator(locator.clone())
            .await
            .is_ok()
    );
    // A burned target: `target-burned`, tombstone only.
    p.bob.endpoint.burn_local(target).await.unwrap();
    assert_eq!(
        p.bob
            .endpoint
            .resolve_locator(locator)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::TargetBurned
    );
    p.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reactions_inherit_deadlines_and_burning_the_latest_clears_the_count() {
    use rtk_types::BurnTrigger;
    let p = Pair::direct(193).await;
    let mut compose = Compose::new(
        p.space,
        p.thread,
        Payload::Text(TextPayload {
            text: "temporary".into(),
            supersedes: None,
        }),
    );
    let reads = BurnTrigger::AfterNReads { n: 3 };
    let after = DurationMs::from_hours(1);
    compose.burn = Some(rtk_proto::HeaderBurnClass {
        triggers: rtk_types::BurnClass::new([reads, BurnTrigger::AfterDuration { after }]),
        hide_until_floor: false,
    });
    let id = p.alice.endpoint.send(compose).await.unwrap();
    let target = p.delivered(&p.alice, id, &p.bob).await;
    let at = p
        .alice
        .endpoint
        .history_entry(target)
        .await
        .unwrap()
        .unwrap()
        .at
        .saturating_add(after);
    let mut copies = Vec::new();
    for _ in 0..2 {
        let id = p
            .bob
            .endpoint
            .react(target, p.thread, ReactionToken::Seen)
            .await
            .unwrap();
        let sent = p.delivered(&p.bob, id, &p.alice).await;
        let trace = p.alice.endpoint.message_trace(sent).await.unwrap();
        assert!(trace.burn.triggers.triggers().contains(&reads));
        assert!(
            trace
                .burn
                .triggers
                .triggers()
                .contains(&BurnTrigger::AtTime { at })
        );
        copies.push(sent);
    }
    for (copy, count) in copies.into_iter().zip([1, 0]) {
        p.alice.endpoint.burn_local(copy).await.unwrap();
        assert_eq!(
            p.alice
                .endpoint
                .reactions(target, ReactionToken::Seen)
                .await
                .unwrap(),
            count
        );
    }
    p.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mentions_reactions_and_approvals_carry_no_authority() {
    let p = Pair::direct(193).await;
    let stranger = PrincipalId::from_bytes([0x42; 16]);
    let text = "hey bob and stranger".to_string();
    let (id, results) = p
        .alice
        .endpoint
        .send_mentions(
            p.space,
            p.thread,
            text,
            vec![(p.bob.principal, 4, 7), (stranger, 12, 20)],
        )
        .await
        .unwrap();
    assert_eq!(
        results,
        vec![MentionResult::Valid, MentionResult::Unresolved]
    );
    let mention = p.delivered(&p.alice, id, &p.bob).await;
    let entry = p.bob.endpoint.inbox_entry(mention).await.unwrap().unwrap();
    assert!(entry.mentioned);
    assert_eq!(
        p.bob
            .endpoint
            .resolve_mention(p.space, stranger)
            .await
            .unwrap(),
        MentionResult::Unresolved
    );

    // Reactions coalesce per principal and never wake.
    let mut noisy = Compose::new(
        p.space,
        p.thread,
        Payload::Reaction(rtk_proto::Reaction {
            target: mention,
            token: ReactionToken::Seen,
        }),
    );
    noisy.wake = WakeLevel::Normal;
    noisy.wake_targets.insert(p.alice.principal);
    assert_eq!(
        p.bob.endpoint.send(noisy).await.unwrap_err().outcome(),
        Outcome::HeaderMismatch
    );
    for token in [ReactionToken::Seen, ReactionToken::Agree] {
        let id = p
            .bob
            .endpoint
            .react(mention, p.thread, token)
            .await
            .unwrap();
        p.delivered(&p.bob, id, &p.alice).await;
    }
    assert_eq!(
        p.alice
            .endpoint
            .reactions(mention, ReactionToken::Agree)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        p.alice
            .endpoint
            .reactions(mention, ReactionToken::Seen)
            .await
            .unwrap(),
        0
    );

    let other = MessageRef {
        header_digest: rtk_types::HeaderDigest::from_bytes([42; 32]),
        ..mention
    };
    assert_eq!(
        p.alice
            .endpoint
            .reactions(other, ReactionToken::Agree)
            .await
            .unwrap(),
        0
    );

    // An approval of an operation whose registry entry needs a human decision is a ceremony.
    // The human is shown what the arguments say, so they have to be those of the operation.
    let archive = rtk_codec::to_vec(&rtk_sdk::ArchivePlan {
        archive: rtk_sdk::ArchiveId([31; 16]),
        space: p.space,
        sources: vec![mention],
        retention: DurationMs::from_days(1),
        custodians: Vec::new(),
    })
    .unwrap();
    let (alice, bob) = (&p.alice.endpoint, &p.bob.endpoint);
    let hour = DurationMs::from_hours(1);
    let until = bob.now().saturating_add(hour);
    // Alice asks for `op`, and Bob holds what she asked for.
    let asked = async |op: &str, args: Vec<u8>| {
        let right = [Right::new(op).unwrap()].into();
        let capability = alice.grant_capability(p.space, alice.device_key(), right, hour);
        let spec = RequestSpec {
            space: p.space,
            thread: p.thread,
            op: op.into(),
            args,
            capability: capability.await.unwrap(),
            deadline: alice.now().saturating_add(hour),
            parent: None,
            audience: Audience::ThreadSubscribers,
            wake: WakeLevel::None,
            wake_targets: BTreeSet::new(),
        };
        let (id, request) = alice.request(spec).await.unwrap();
        p.delivered(&p.alice, id, &p.bob).await;
        bob.approval_request(p.space, request).await.unwrap()
    };
    let declassify = asked("declassify", archive).await;
    bob.request_approval(declassify.clone()).await.unwrap();
    let refused = bob.approve(declassify, ApprovalDecision::Approve, until);
    assert_eq!(
        refused.await.unwrap_err().outcome(),
        Outcome::CeremonyRequired
    );
    let charge = asked(common::CHARGE_E2, vec![3]).await;
    let id = bob
        .approve(charge, ApprovalDecision::Approve, until)
        .await
        .unwrap();
    let approval = p.delivered(&p.bob, id, &p.alice).await;
    assert_eq!(
        p.alice
            .endpoint
            .inbox_entry(approval)
            .await
            .unwrap()
            .unwrap()
            .kind,
        Kind::Approval
    );
    p.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn notices_reminders_burn_requests_and_defect_reports() {
    let start = SystemClock.now().as_millis() - DurationMs::from_hours(2).as_millis();
    let clock = ManualClock::new(Timestamp::from_millis(start));
    let p = Pair::with_clock(Arc::new(clock.clone()), 195, None).await;

    // A pin is a notice with scope and expiry; its author cancels it.
    let id = p
        .alice
        .endpoint
        .post_notice(
            p.space,
            p.thread,
            "deploys frozen".into(),
            "space".into(),
            clock.now().saturating_add(DurationMs::from_hours(1)),
        )
        .await
        .unwrap();
    let notice = p.delivered(&p.alice, id, &p.bob).await;
    let pinned = p.bob.endpoint.notices(p.space).await.unwrap();
    assert_eq!(pinned.len(), 1);
    assert_eq!(
        p.bob
            .endpoint
            .search(p.space, "frozen".into(), 10)
            .await
            .unwrap(),
        vec![notice]
    );
    assert_eq!(pinned[0].text, "deploys frozen");
    assert_eq!(
        p.bob
            .endpoint
            .cancel_notice(notice, p.thread)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied,
        "neither its author nor space:admin"
    );
    let id = p
        .alice
        .endpoint
        .cancel_notice(notice, p.thread)
        .await
        .unwrap();
    p.delivered(&p.alice, id, &p.bob).await;
    assert!(p.bob.endpoint.notices(p.space).await.unwrap().is_empty());

    p.bob.endpoint.burn_local(notice).await.unwrap();
    assert!(
        p.bob
            .endpoint
            .search(p.space, "frozen".into(), 10)
            .await
            .unwrap()
            .is_empty()
    );

    // Reminders are local; one that came due while the endpoint was away fires late.
    let soon = p
        .alice
        .endpoint
        .set_reminder(
            clock.now().saturating_add(DurationMs::from_mins(5)),
            "stand-up".into(),
        )
        .await
        .unwrap();
    assert!(p.alice.endpoint.due_reminders().await.unwrap().is_empty());
    clock.advance(DurationMs::from_mins(5));
    let fired = p.alice.endpoint.due_reminders().await.unwrap();
    assert_eq!(fired.len(), 1);
    assert_eq!(fired[0].id, soon);
    assert!(!fired[0].late);
    p.alice
        .endpoint
        .set_reminder(
            clock.now().saturating_add(DurationMs::from_mins(1)),
            "missed".into(),
        )
        .await
        .unwrap();
    clock.advance(DurationMs::from_mins(30));
    let fired = p.alice.endpoint.due_reminders().await.unwrap();
    assert_eq!(fired.len(), 1);
    assert!(fired[0].late);
    assert!(p.bob.endpoint.due_reminders().await.unwrap().is_empty());

    // Delete is an author burn: the author can ask for it; the other party cannot.
    let message = p.text(&p.alice, &p.bob, "regret this").await;
    let burn = p.alice.endpoint.request_burn(message).await.unwrap();
    assert_eq!(burn.statement.target, message);
    burn.verify(&p.alice.endpoint.device_key()).unwrap();
    assert_eq!(
        p.bob
            .endpoint
            .request_burn(message)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );

    // A defect report reaches its owner.
    let id = p
        .bob
        .endpoint
        .report_defect(
            p.space,
            Some(p.thread),
            DefectReport {
                target: "build".into(),
                steps: vec!["run it".into()],
                observed: "fails".into(),
                expected: "passes".into(),
                severity: Severity::High,
                fingerprint: "E0001".into(),
            },
            false,
            rtk_types::RequestId::from_bytes([77; 16]),
            [77; 32],
        )
        .await
        .unwrap();
    let report = p.delivered(&p.bob, id, &p.alice).await;
    assert_eq!(
        p.alice
            .endpoint
            .inbox_entry(report)
            .await
            .unwrap()
            .unwrap()
            .kind,
        Kind::DefectReport
    );
    p.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recipient_burn_is_local_and_erasure_is_reported_once_the_epoch_advances() {
    let p = Pair::direct(197).await;
    let message = p.text(&p.alice, &p.bob, "for your eyes").await;
    let before = p.bob.endpoint.space_info(p.space).await.unwrap().epoch;
    assert_eq!(
        p.bob.endpoint.erasure(message).await.unwrap(),
        Erasure::Held
    );
    p.bob.endpoint.burn_local(message).await.unwrap();
    // Plaintext and flags are gone here, and only here.
    assert!(p.bob.endpoint.body(message).await.is_err());
    assert!(p.alice.endpoint.body(message).await.is_ok());
    // Its epoch keys go when the forced update lands.
    eventually(&p.bob.endpoint, || async {
        p.bob.endpoint.erasure(message).await.unwrap() == Erasure::Erased
    })
    .await;
    let after = p.bob.endpoint.space_info(p.space).await.unwrap().epoch;
    assert!(after > before);
    eventually(&p.alice.endpoint, || async {
        p.alice.endpoint.space_info(p.space).await.unwrap().epoch == after
    })
    .await;
    // Messages keep flowing in the new epoch.
    let later = p.text(&p.alice, &p.bob, "still here").await;
    assert!(p.bob.endpoint.body(later).await.is_ok());
    p.close().await;
}

/// PRD §7.4: without any burn or change, each device gives its place in the group new keys once a
/// week, so that a copy of its old keys stops opening the space.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_device_renews_its_group_keys_once_a_week() {
    let clock = Arc::new(ManualClock::new(SystemClock.now()));
    let p = Pair::with_clock(clock.clone(), 198, None).await;
    p.text(&p.alice, &p.bob, "hello").await;
    let start = p.bob.endpoint.space_info(p.space).await.unwrap().epoch;
    clock.advance(DurationMs::from_days(6));
    p.text(&p.alice, &p.bob, "nothing is due yet").await;
    assert_eq!(
        p.bob.endpoint.space_info(p.space).await.unwrap().epoch,
        start
    );
    clock.advance(DurationMs::from_days(2));
    // One update of each of the two devices, and then none until the next week.
    for member in [&p.alice, &p.bob] {
        eventually(&member.endpoint, || async {
            member.endpoint.space_info(p.space).await.unwrap().epoch == start + 2
        })
        .await;
    }
    p.text(&p.bob, &p.alice, "still here").await;
    assert_eq!(
        p.alice.endpoint.space_info(p.space).await.unwrap().epoch,
        start + 2
    );
    p.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn automatic_replies_stop_at_the_depth_cap() {
    let p = Pair::direct(199).await;
    for member in [&p.alice, &p.bob] {
        member
            .endpoint
            .configure_operational_defaults(rtk_types::OperationalDefaults {
                max_auto_reply_depth: 2,
                ..Default::default()
            })
            .await
            .unwrap();
    }
    let mut target = p.text(&p.alice, &p.bob, "ping").await;
    // Chain depths 1..=2 are allowed; the endpoints alternate automatic replies.
    for depth in 1..=2u32 {
        let (from, to) = if depth % 2 == 1 {
            (&p.bob, &p.alice)
        } else {
            (&p.alice, &p.bob)
        };
        let id = auto_reply(&from.endpoint, target, p.thread, &format!("pong {depth}"))
            .await
            .unwrap();
        target = p.delivered(from, id, to).await;
    }
    // At chain depth 2 the next automatic reply waits for the controller.
    let refused = auto_reply(&p.alice.endpoint, target, p.thread, "pong 3")
        .await
        .unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyDenied);
    assert_eq!(p.alice.endpoint.reply_review().await.unwrap(), Some(target));
    p.alice
        .endpoint
        .preview_message(
            rtk_sdk::SendPreviewInput {
                attachment_deadlines: Vec::new(),
                space: p.space,
                thread: Some(p.thread),
                wake: rtk_types::WakeLevel::None,
                wake_targets: Default::default(),
                burn: None,
                reply_to: Some(target),
                quote: None,
            },
            "enough".into(),
            Vec::new(),
            Some(false),
            None,
        )
        .await
        .unwrap();
    assert_eq!(p.alice.endpoint.reply_review().await.unwrap(), Some(target));
    let root = p.text(&p.alice, &p.bob, "another").await;
    let id = auto_reply(&p.bob.endpoint, root, p.thread, "second")
        .await
        .unwrap();
    let mid = p.delivered(&p.bob, id, &p.alice).await;
    let id = auto_reply(&p.alice.endpoint, mid, p.thread, "third")
        .await
        .unwrap();
    let other = p.delivered(&p.alice, id, &p.bob).await;
    for _ in 0..2 {
        auto_reply(&p.alice.endpoint, other, p.thread, "stop")
            .await
            .unwrap_err();
    }
    assert_eq!(
        p.alice.endpoint.reply_reviews().await.unwrap(),
        [target, other]
    );
    // A human reply is still possible.
    p.alice
        .endpoint
        .reply(target, p.thread, "enough".into(), None)
        .await
        .unwrap();
    assert_eq!(p.alice.endpoint.reply_reviews().await.unwrap(), [other]);
    p.alice.endpoint.burn_local(other).await.unwrap();
    assert_eq!(p.alice.endpoint.reply_review().await.unwrap(), None);
    p.close().await;
}

/// Two agents that answer each other by editing what they said stop as well (§6.7 rule 6), at the
/// cap and before it. Correcting a message nobody answered is no turn, however often.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agents_that_answer_by_editing_stop_too() {
    let p = Pair::agents(219).await;
    for member in [&p.alice, &p.bob] {
        let limits = rtk_types::OperationalDefaults {
            max_auto_reply_depth: 4,
            ..Default::default()
        };
        let configured = member.endpoint.configure_operational_defaults(limits);
        configured.await.unwrap();
    }
    let first = p.text(&p.alice, &p.bob, "ping").await;
    for draft in 0..6 {
        let id = p
            .alice
            .endpoint
            .edit(first, p.thread, format!("ping, draft {draft}"))
            .await
            .unwrap();
        p.delivered(&p.alice, id, &p.bob).await;
    }
    let id = p.bob.endpoint.reply(first, p.thread, "pong".into(), None);
    let answer = p.delivered(&p.bob, id.await.unwrap(), &p.alice).await;
    // Alice edits what Bob answered, Bob edits his answer, and so on.
    let mut turns = 1;
    let refused = loop {
        let (from, to, own) = if turns % 2 == 1 {
            (&p.alice, &p.bob, first)
        } else {
            (&p.bob, &p.alice, answer)
        };
        let text = format!("turn {turns}");
        match from.endpoint.edit(own, p.thread, text).await {
            Ok(id) => p.delivered(from, id, to).await,
            Err(error) => break error,
        };
        turns += 1;
        assert!(turns <= 4, "the agents never stop");
    };
    assert_eq!(turns, 4);
    assert_eq!(refused.outcome(), Outcome::PolicyDenied);
    // The agent whose turn it is may still correct what a person asks it to.
    let key = rtk_types::RequestId::from_bytes([4; 16]);
    let edit = |automatic| {
        let text = "as my controller put it".into();
        p.bob
            .endpoint
            .edit_idempotent(answer, p.thread, text, automatic, key, [4; 32])
    };
    assert_eq!(
        edit(None).await.unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    let id = edit(Some(false)).await.unwrap();
    p.delivered(&p.bob, id, &p.alice).await;
    p.close().await;
}

/// Two agents that answer each other stop without either saying that its replies are automatic
/// (§6.7 rule 6): the chain's depth decides. An edit keeps its place in the chain, so editing a
/// reply before it is answered buys no further turns.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agents_that_answer_each_other_stop_and_people_do_not() {
    let p = Pair::agents(217).await;
    let mut target = p.text(&p.alice, &p.bob, "ping").await;
    let mut sent = 0;
    let refused = loop {
        let (from, to) = if sent % 2 == 0 {
            (&p.bob, &p.alice)
        } else {
            (&p.alice, &p.bob)
        };
        match from
            .endpoint
            .reply(target, p.thread, format!("pong {sent}"), None)
            .await
        {
            Ok(id) => target = p.delivered(from, id, to).await,
            Err(error) => break error,
        }
        if sent % 3 == 2 {
            let id = from
                .endpoint
                .edit(target, p.thread, format!("pong {sent}, corrected"))
                .await
                .unwrap();
            target = p.delivered(from, id, to).await;
        }
        sent += 1;
        assert!(sent <= 8, "the agents never stop");
    };
    assert_eq!(sent, 8);
    assert_eq!(refused.outcome(), Outcome::PolicyDenied);
    // The agent whose turn it is may still send what a person asked for.
    let mut compose = Compose::new(
        p.space,
        p.thread,
        Payload::Text(TextPayload {
            text: "my controller says stop".into(),
            supersedes: None,
        }),
    );
    compose.reply_to = Some(target);
    compose.automatic = Some(false);
    let id = p.bob.endpoint.send(compose).await.unwrap();
    let last = p.delivered(&p.bob, id, &p.alice).await;
    assert_eq!(
        p.alice
            .endpoint
            .body(last)
            .await
            .unwrap()
            .reply_meta
            .unwrap()
            .depth,
        9
    );
    p.close().await;
}

/// §6.12: anybody who sees a locator reads its key's ID, and any member can send another key under it.
/// Whoever gets that one first still opens the space's locators once the right one comes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wrong_locator_key_that_comes_first_hides_no_later_one() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 9741, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 9742, PrincipalKind::Human).await;
    let carol = Member::enroll(&pki, 9743, PrincipalKind::Human).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    let c = BrokerClient::start(carol.endpoint.clone(), broker.connector());
    for client in [&a, &b, &c] {
        client.connected(WAIT).await.unwrap();
    }
    for (one, other) in [(&alice, &bob), (&alice, &carol), (&bob, &carol)] {
        common::introduce(one, other).await;
    }
    let space = alice
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            rtk_sdk::SpaceKind::Group,
        )
        .await
        .unwrap();
    common::join(&pki, &alice, &a, &bob, space).await;
    common::join(&pki, &alice, &a, &carol, space).await;

    // Alice changes the key while she is away, and shows a locator under it elsewhere.
    a.close().await;
    let rotated = alice.endpoint.rotate_locator_key(space).await.unwrap();
    let locator = alice.endpoint.create_space_locator(space).await.unwrap();
    let id = rtk_sdk::parse_locator(&locator).unwrap().key_id;
    let thread = bob.endpoint.space_info(space).await.unwrap().main_thread;
    let wrong = rtk_sdk::Compose::new(
        space,
        thread,
        rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
            name: "rtk-sdk.locator-key".into(),
            body: rtk_codec::to_vec(&(id, [7_u8; 32])).unwrap(),
        }),
    );
    let sent = bob.endpoint.send(wrong).await.unwrap();
    let seq = b.wait_accepted(sent, WAIT).await.unwrap();
    eventually(&carol.endpoint, || async {
        carol.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    assert!(
        carol
            .endpoint
            .resolve_locator(locator.clone())
            .await
            .is_err()
    );

    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.wait_accepted(rotated, WAIT).await.unwrap();
    for member in [&alice, &bob, &carol] {
        eventually(&member.endpoint, || async {
            let opened = member.endpoint.resolve_locator(locator.clone()).await;
            opened.is_ok_and(|found| found == LocatorResolution::Space(space))
        })
        .await;
    }
    // What they make from now on is sealed under the right one.
    let own = carol.endpoint.create_space_locator(space).await.unwrap();
    assert_eq!(
        alice.endpoint.resolve_locator(own).await.unwrap(),
        LocatorResolution::Space(space)
    );
    for client in [a, b, c] {
        client.close().await;
    }
}
