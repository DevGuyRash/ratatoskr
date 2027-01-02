#![cfg(all(feature = "email", feature = "slack", feature = "github"))]
//! A mirror bridge as a member endpoint, against a real in-process broker (PRD §17.6 mirror,
//! §12.9 per-author opt-in, §8 burn, §19 authority events, §25 E3).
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
    attach::{self, AttachPlan},
    mirror::MirrorReport,
    outbound::operation_descriptors,
    registration::Registration,
    store::BridgeStore,
};
use rtk_proto::{BridgeMode, DerivativePolicy, DerivativeValue};
use rtk_types::HasOutcome as _;
use rtk_types::{DurationMs, RegistrationId, SecretHandleId};
use std::collections::BTreeSet;
use std::sync::Arc;
use world::{OPERATOR, OffsetClock, SERIAL, Scenario, milestones};

fn operation_registry_covers_every_platform() {
    for platform in Platform::ORDER {
        // A notice, a post and a deletion; a telephone call can also be ended.
        let operations = if platform == Platform::Voice { 4 } else { 3 };
        assert_eq!(operation_descriptors(platform).unwrap().len(), operations);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_opted_in_authors_message_is_posted_once_with_its_disclosure_journaled() {
    operation_registry_covers_every_platform();
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let registration = s.adopted().await;
    s.bob_opts_in().await;
    s.says(&s.bob, &s.b, "release notes are ready").await;
    rtk_env::failpoints::set("locator.create", rtk_env::failpoints::Action::Error);
    let stalled = s.bridge.mirror_pass(&registration).await;
    rtk_env::failpoints::remove("locator.create");
    assert!(stalled.unwrap().deferred.is_some());
    assert!(s.texts().is_empty());
    let report = s.bridge.mirror_pass(&registration).await.unwrap();
    assert_eq!(
        report,
        MirrorReport {
            posted: 1,
            ..Default::default()
        }
    );
    assert_eq!(s.texts(), ["release notes are ready"]);
    let disclosures = s
        .member
        .endpoint
        .disclosures(s.carrier, None, 128)
        .await
        .unwrap();
    let post = disclosures
        .iter()
        .find(|entry| {
            matches!(
                entry.intent.statement.path,
                rtk_proto::DisclosurePath::Bridge(_)
            )
        })
        .unwrap();
    let claims = s
        .member
        .endpoint
        .effect_receipts(s.carrier, post.intent.statement.attempt_id)
        .await
        .unwrap();
    assert_eq!(claims.len(), 1);
    assert_eq!(
        claims[0].statement.kind(),
        rtk_proto::ReceiptKind::BridgePosted
    );
    // The pass is resumable and exactly-once: nothing is posted twice.
    let again = s.bridge.mirror_pass(&registration).await.unwrap();
    assert_eq!(again, MirrorReport::default());
    assert_eq!(s.fake.count(), 1);
    // The bridge's own posts never re-enter the space (loop guard): the platform's id for
    // the post is remembered as ours.
    assert!(
        s.store
            .is_own_post(Platform::Slack, "team", "post-1")
            .await
            .unwrap()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_size_fallback_is_reported_as_a_placeholder() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let registration = s.adopted().await;
    s.bob_opts_in().await;
    let message = s.says(&s.bob, &s.b, &"a".repeat(32_769)).await;
    // Recover the actual rendered decision from the persisted carrier request.
    rtk_env::failpoints::set("executor.pb2", rtk_env::failpoints::Action::Error);
    let interrupted = s.bridge.mirror_pass(&registration).await;
    rtk_env::failpoints::remove("executor.pb2");
    assert!(interrupted.unwrap().deferred.is_some());
    assert!(s.texts().is_empty());
    let report = s.bridge.mirror_pass(&registration).await.unwrap();
    let posts = s.texts();
    assert_eq!(posts.len(), 1);
    assert!(posts[0].starts_with(rtk_bridges::outbound::WITHHELD_PLACEHOLDER));
    assert_eq!((report.posted, report.withheld), (0, 1));
    sdk::eventually(&s.bob.endpoint, || async {
        rtk_bridges::dialogue::read_all(&s.bob.endpoint, message.space, rtk_types::Seq(0))
            .await.unwrap().iter().any(|(_, d)| matches!(d,
                Some(rtk_bridges::dialogue::Dialogue::Mirrored { message: m, placeholder: true, .. })
                if *m == message))
    }).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_author_who_has_not_opted_in_crosses_only_as_a_placeholder_with_a_locator() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let registration = s.adopted().await;
    s.bob_opts_in().await;
    s.says(&s.carol, &s.c, "carol never agreed to this").await;
    let report = s.bridge.mirror_pass(&registration).await.unwrap();
    assert_eq!((report.posted, report.withheld), (0, 1), "{report:?}");
    let texts = s.texts();
    assert_eq!(texts.len(), 1);
    assert!(
        texts[0].starts_with(rtk_bridges::outbound::WITHHELD_PLACEHOLDER),
        "{texts:?}"
    );
    assert!(texts[0].contains("ratatoskr:loc/"));
    assert!(
        !String::from_utf8_lossy(&s.fake.bodies()[0]).contains("never agreed"),
        "no content reaches the platform"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_view_once_message_never_crosses_even_from_an_opted_in_author() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let registration = s.adopted().await;
    s.bob_opts_in().await;
    let thread = s
        .bob
        .endpoint
        .space_info(s.space)
        .await
        .unwrap()
        .main_thread;
    let mut compose = rtk_sdk::Compose::new(
        s.space,
        thread,
        rtk_proto::Payload::Text(rtk_proto::TextPayload {
            text: "read this once".into(),
            supersedes: None,
        }),
    );
    compose.burn = Some(rtk_proto::HeaderBurnClass {
        triggers: rtk_types::BurnClass::new([rtk_types::BurnTrigger::ViewOnce]),
        hide_until_floor: false,
    });
    compose.derivative_policy = DerivativePolicy {
        cross_post: DerivativeValue::Allow,
        bridge_platforms: BTreeSet::from(["slack".to_owned()]),
        ..Default::default()
    };
    let id = s.bob.endpoint.send(compose).await.unwrap();
    let seq = s.b.wait_accepted(id, sdk::WAIT).await.unwrap();
    sdk::eventually(&s.member.endpoint, || async {
        s.member
            .endpoint
            .history(s.space)
            .await
            .unwrap()
            .iter()
            .any(|row| row.message.seq == seq)
    })
    .await;
    let report = s.bridge.mirror_pass(&registration).await.unwrap();
    assert_eq!((report.posted, report.withheld), (0, 1), "{report:?}");
    let texts = s.texts();
    assert_eq!(texts.len(), 1);
    assert!(
        texts[0].starts_with(rtk_bridges::outbound::WITHHELD_PLACEHOLDER),
        "{texts:?}"
    );
    assert!(!texts[0].contains("read this once"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_secret_crosses_only_as_the_fixed_placeholder_and_a_locator() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let registration = s.adopted().await;
    s.bob_opts_in().await;
    let thread = s
        .bob
        .endpoint
        .space_info(s.space)
        .await
        .unwrap()
        .main_thread;
    let handle = rtk_types::SecretHandle::new(
        SecretHandleId::from_bytes([19; 16]),
        "production deploy token".into(),
        rtk_types::SecretKind::Token,
        Vec::new(),
        None,
        s.world.pki.now().saturating_add(DurationMs::from_days(1)),
        Vec::new(),
    );
    let mut compose = rtk_sdk::Compose::new(
        s.space,
        thread,
        rtk_proto::Payload::Secret(rtk_proto::SecretPayload {
            handle,
            envelopes: vec![rtk_proto::SecretEnvelope {
                device: s.carol.endpoint.device(),
                custodian_key: rtk_crypto::X25519Secret::generate(
                    &mut rtk_crypto::SeededRng::from_u64(9),
                )
                .public_key(),
                envelope: rtk_crypto::HpkeEnvelope {
                    enc: [5; 32],
                    ciphertext: vec![6; 48],
                },
            }],
            policy: vec![1, 2, 3],
            authority: None,
        }),
    );
    compose.derivative_policy = DerivativePolicy {
        cross_post: DerivativeValue::Allow,
        bridge_platforms: BTreeSet::from(["slack".to_owned()]),
        ..Default::default()
    };
    let id = s.bob.endpoint.send(compose).await.unwrap();
    let seq = s.b.wait_accepted(id, sdk::WAIT).await.unwrap();
    sdk::eventually(&s.member.endpoint, || async {
        s.member
            .endpoint
            .history(s.space)
            .await
            .unwrap()
            .iter()
            .any(|row| row.message.seq == seq)
    })
    .await;
    let endpoint = &s.member.endpoint;
    let message = endpoint
        .history(s.space)
        .await
        .unwrap()
        .into_iter()
        .find(|row| row.message.seq == seq)
        .unwrap()
        .message;
    assert_eq!(
        endpoint.message_facts(message).await.unwrap().kind,
        rtk_types::Kind::Secret
    );
    let exported = endpoint
        .bridge_message(message)
        .await
        .err()
        .map(|e| e.outcome());
    let visible = endpoint
        .visible_message(message)
        .await
        .err()
        .map(|e| e.outcome());
    assert_eq!(
        (exported, visible),
        (
            Some(rtk_types::Outcome::NotVisible),
            Some(rtk_types::Outcome::NotVisible)
        )
    );
    // A native member still gets the handle.
    assert!(
        matches!(s.bob.endpoint.visible_message(message).await.unwrap().payload,
        rtk_proto::Payload::Secret(secret) if secret.handle.id() == SecretHandleId::from_bytes([19; 16]))
    );
    let report = s.bridge.mirror_pass(&registration).await.unwrap();
    assert_eq!((report.posted, report.withheld), (0, 1), "{report:?}");
    // The fixed words and where the message is, and nothing else of the secret: not its envelope,
    // name, kind or policy.
    let [body] = &s.fake.bodies()[..] else {
        panic!("one post");
    };
    let notice: serde_json::Map<String, serde_json::Value> = serde_json::from_slice(body).unwrap();
    assert!(notice.keys().eq(["channel", "text"]), "{notice:?}");
    let text = notice["text"].as_str().unwrap();
    let locator = text
        .strip_prefix(rtk_bridges::outbound::SECRET_PLACEHOLDER)
        .unwrap();
    assert!(locator.starts_with(" ratatoskr:loc/"), "{text}");
    assert_eq!(locator.split_whitespace().count(), 1, "{text}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn burning_a_mirrored_message_requests_deletion_with_the_platforms_own_post_id() {
    let _serial = SERIAL.lock().await;
    let clock = OffsetClock::default();
    let s = Scenario::with_clock(Arc::new(clock.clone())).await;
    let registration = s.adopted().await;
    s.opts_in(&s.alice, &s.a).await;
    let message = s.says(&s.alice, &s.a, "short-lived thought").await;
    assert_eq!(s.bridge.mirror_pass(&registration).await.unwrap().posted, 1);
    // §10.6: the copy, its deletion and the bridge's own words about the message are three effects.
    // Under one identity a decision about the first is refused once the next was attempted.
    {
        use rtk_bridges::outbound::Delivery;
        let request = rtk_types::RequestId::from_bytes([9; 16]);
        let now = rtk_env::Clock::now(&clock);
        let config = registration.config();
        let copy = rtk_delivery::outbound_event_id(config.id, message, request, config.generation)
            .unwrap();
        let deletion = Delivery::burn_delete(&registration, message, now)
            .await
            .unwrap()
            .event_id(request)
            .unwrap();
        let words = Delivery::direct(&registration, message, "U1", "about it", now)
            .unwrap()
            .event_id(request)
            .unwrap();
        assert_eq!(BTreeSet::from([copy, deletion, words]).len(), 3);
        let again = Delivery::burn_delete(&registration, message, now)
            .await
            .unwrap();
        assert_eq!(
            again.event_id(rtk_types::RequestId::from_bytes([10; 16])),
            Ok(deletion),
            "a repeated deletion is the same effect"
        );
    }
    let request = s.alice.endpoint.request_burn(message).await.unwrap();
    s.a.burn(request).await.unwrap();
    sdk::eventually(&s.member.endpoint, || async {
        s.member.endpoint.message_facts(message).await.is_err()
    })
    .await;
    // First stop before the deletion call, then stop after its outcome.
    rtk_env::failpoints::set(
        "bridge.outbound.submitted",
        rtk_env::failpoints::Action::Error,
    );
    let planned = s.bridge.mirror_pass(&registration).await;
    rtk_env::failpoints::remove("bridge.outbound.submitted");
    assert!(planned.unwrap().deferred.is_some());
    assert_eq!(s.fake.count(), 1);
    s.pass_time(&clock, DurationMs::from_mins(61)).await;
    rtk_env::failpoints::set("executor.pb4", rtk_env::failpoints::Action::Error);
    let interrupted = s.bridge.mirror_pass(&registration).await;
    rtk_env::failpoints::remove("executor.pb4");
    assert!(interrupted.unwrap().deferred.is_some());
    s.pass_time(&clock, DurationMs::from_mins(61)).await;
    let cut = "bridge.copy.announced";
    rtk_env::failpoints::set(cut, rtk_env::failpoints::Action::Error);
    let announced = s.bridge.mirror_pass(&registration).await;
    rtk_env::failpoints::remove(cut);
    assert!(announced.is_err());
    let report = s.bridge.mirror_pass(&registration).await.unwrap();
    assert_eq!(report.deletions.len(), 1, "{report:?}");
    assert_eq!(report.deletions[0].0, message);
    assert!(
        report.deletions[0]
            .1
            .contains("deletion requested, not guaranteed"),
        "{:?}",
        report.deletions
    );
    let seen = s.fake.seen.lock().unwrap().clone();
    let delete = seen
        .iter()
        .find(|seen| seen.path == "/api/chat.delete")
        .expect("the platform is asked to delete");
    let body: serde_json::Value = serde_json::from_slice(&delete.body).unwrap();
    assert_eq!(body["ts"], "post-1", "the platform's own post id");
    drop(seen);
    // The one who burned it reads the same from the space.
    use rtk_bridges::outbound::{CopyFiles, CopyState};
    let told = world::until(&s.alice.endpoint, || async {
        rtk_bridges::principal::burned_copy(&s.alice.endpoint, s.member.principal, s.id, message)
            .await
            .unwrap()
            .filter(|(_, state, _)| *state == CopyState::Requested)
    })
    .await;
    assert_eq!((told.1, told.2), (CopyState::Requested, CopyFiles::None));
    let replies = world::bridge_replies(&s, &s.alice.endpoint, message).await;
    let notices = replies.iter().filter(|reply| {
        matches!(
            reply,
            rtk_bridges::dialogue::Dialogue::CopyBurned {
                message: about,
                state: CopyState::Requested,
                ..
            } if *about == message
        )
    });
    assert_eq!(notices.count(), 1);
    // The deletion is requested once.
    s.bridge.mirror_pass(&registration).await.unwrap();
    assert_eq!(
        s.fake
            .seen
            .lock()
            .unwrap()
            .iter()
            .filter(|seen| seen.path == "/api/chat.delete")
            .count(),
        1
    );
}

/// PRD §8 with §17.6: the platform took a post and its answer was lost, so nothing names the copy.
/// Whoever burns the message is told that one may stay, before and after somebody gives up on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burn_says_that_a_post_without_an_answer_may_stay() {
    use rtk_bridges::outbound::{CopyFiles, CopyState};
    let _serial = SERIAL.lock().await;
    for given_up in [false, true] {
        // Email is at-most-once. A chat post is duplicate-tolerant and
        // automatically retries the lost response.
        let s = Scenario::on(Arc::new(rtk_env::SystemClock), Platform::Email).await;
        let registration = s.adopted().await;
        s.bob_opts_in().await;
        let message = s.says(&s.bob, &s.b, "sent once").await;
        s.fake.lose_next_reply();
        let sent = s.bridge.mirror_pass(&registration).await.unwrap();
        assert!(
            matches!(
                sent.deferred,
                Some(rtk_types::Outcome::OutcomeUnknown { .. })
            ),
            "{sent:?}"
        );
        assert_eq!(s.fake.count(), 1);
        if given_up {
            let unknown = s.member.endpoint.unknown_effects(Some(s.carrier)).await;
            rtk_sdk::EffectRunner::new(s.member.endpoint.clone())
                .reconcile(
                    &s.m,
                    s.carrier,
                    unknown.unwrap().effects[0].request,
                    rtk_proto::Resolution::Abandoned,
                    "nobody can tell".into(),
                )
                .await
                .unwrap();
            s.bridge.mirror_pass(&registration).await.unwrap();
        }
        let request = s.bob.endpoint.request_burn(message).await.unwrap();
        s.b.burn(request).await.unwrap();
        let bridge = s.member.principal;
        let told = world::until(&s.alice.endpoint, || async {
            s.bridge.mirror_pass(&registration).await.unwrap();
            rtk_bridges::principal::burned_copy(&s.alice.endpoint, bridge, s.id, message)
                .await
                .unwrap()
        })
        .await;
        assert_eq!((told.1, told.2), (CopyState::Unconfirmed, CopyFiles::None));
        assert_eq!(s.fake.count(), 1, "and it is not sent again");
    }
}

/// PRD §8 with §17.6: the bridge's own copy of a mirrored message, the request in its carrier
/// that took the words to the platform, burns when the message burns.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_bridges_carried_copy_of_a_mirrored_message_burns_with_it() {
    let _serial = SERIAL.lock().await;
    let clock = OffsetClock::default();
    let s = Scenario::with_clock(Arc::new(clock.clone())).await;
    let registration = s.adopted().await;
    s.opts_in(&s.alice, &s.a).await;
    let words = "a thought that must not outlive its burn";
    let message = s.says(&s.alice, &s.a, words).await;
    // Let the broker take the request but withhold its acceptance from the
    // bridge, including during a second pass over the same flight.
    s.world.held.send_replace(deployment::Held {
        spaces: vec![s.carrier],
        ..Default::default()
    });
    let cut = "outbound.queued";
    rtk_env::failpoints::set(cut, rtk_env::failpoints::Action::Error);
    let queued = s.bridge.mirror_pass(&registration).await;
    rtk_env::failpoints::remove(cut);
    assert_eq!(queued.unwrap().deferred, Some(rtk_types::Outcome::Failed));
    let waiting = s.bridge.mirror_pass(&registration).await;
    s.world.held.send_replace(Default::default());
    assert_eq!(
        waiting.unwrap().deferred,
        Some(rtk_types::Outcome::DurablyQueued)
    );
    assert_eq!(s.fake.count(), 0);
    sdk::eventually(&s.member.endpoint, || async {
        carried(&s, words).await == 1
    })
    .await;
    // Now expire the accepted request so its replacement must erase it.
    s.pass_time(&clock, DurationMs::from_mins(61)).await;
    s.opts_in(&s.alice, &s.a).await;
    assert_eq!(s.bridge.mirror_pass(&registration).await.unwrap().posted, 1);
    assert_eq!(
        carried(&s, words).await,
        1,
        "the carrier holds the posted copy"
    );
    assert_eq!(s.texts(), [words]);
    let request = s.alice.endpoint.request_burn(message).await.unwrap();
    s.a.burn(request).await.unwrap();
    sdk::eventually(&s.member.endpoint, || async {
        s.member.endpoint.message_facts(message).await.is_err()
    })
    .await;
    let report = s.bridge.mirror_pass(&registration).await.unwrap();
    assert_eq!(report.deletions.len(), 1, "{report:?}");
    sdk::eventually(&s.member.endpoint, || async {
        carried(&s, words).await == 0
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_retryable_refusal_erases_the_unsent_carrier_copy() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let registration = s.adopted().await;
    s.bob_opts_in().await;
    let words = "waiting for verification";
    s.says(&s.bob, &s.b, words).await;
    let cut = "bridge.test.hold";
    rtk_env::failpoints::set(cut, rtk_env::failpoints::Action::Error);
    let report = s.bridge.mirror_pass(&registration).await;
    rtk_env::failpoints::remove(cut);
    assert_eq!(
        report.unwrap().deferred,
        Some(rtk_types::Outcome::VerificationStale)
    );
    assert_eq!(carried(&s, words).await, 0);
    assert_eq!(s.bridge.mirror_pass(&registration).await.unwrap().posted, 1);
    assert_eq!(carried(&s, words).await, 1);
}

/// How many messages the bridge holds in its carrier whose request carries `words`.
async fn carried(s: &Scenario, words: &str) -> usize {
    let rows = s
        .member
        .endpoint
        .deliverable_after(s.carrier, rtk_types::Seq(0), 1024)
        .await
        .unwrap();
    let mut count = 0;
    for row in rows {
        if let Ok(view) = s.member.endpoint.bridge_message(row.message).await
            && let rtk_proto::Payload::Request(request) = view.payload
            && request
                .args
                .windows(words.len())
                .any(|window| window == words.as_bytes())
        {
            count += 1;
        }
    }
    count
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burn_is_still_watched_after_more_posts_than_a_pass_looks_at() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let registration = s.adopted().await;
    s.opts_in(&s.alice, &s.a).await;
    let first = s.says(&s.alice, &s.a, "the oldest post").await;
    for n in 0..128 {
        s.says(&s.alice, &s.a, &format!("later post {n}")).await;
    }
    let mut posted = 0;
    // So many posts can take a slow machine longer than the bridge may go without the authority's
    // word, which a running bridge asks for again and this one is given.
    let mut position = 1;
    while posted < 129 {
        position += 1;
        s.member
            .endpoint
            .apply_feeds(s.world.pki.feeds(position))
            .await
            .unwrap();
        let report = s.bridge.mirror_pass(&registration).await.unwrap();
        assert_eq!(report.deferred, None);
        posted += report.posted;
    }
    // The oldest message burns long after the watch has grown past what one pass reads.
    let request = s.alice.endpoint.request_burn(first).await.unwrap();
    s.a.burn(request).await.unwrap();
    sdk::eventually(&s.member.endpoint, || async {
        s.member.endpoint.message_facts(first).await.is_err()
    })
    .await;
    let mut deleted = Vec::new();
    for _ in 0..4 {
        deleted.extend(s.bridge.mirror_pass(&registration).await.unwrap().deletions);
        if !deleted.is_empty() {
            break;
        }
    }
    assert_eq!(
        deleted
            .iter()
            .map(|(message, _)| *message)
            .collect::<Vec<_>>(),
        [first],
        "the oldest still-live post is asked to be deleted"
    );
    let seen = s.fake.seen.lock().unwrap();
    let delete = seen
        .iter()
        .find(|seen| seen.path == "/api/chat.delete")
        .expect("the platform is asked to delete");
    let body: serde_json::Value = serde_json::from_slice(&delete.body).unwrap();
    assert_eq!(body["ts"], "post-1");
}

/// The bridge answered its invitation, and the attachment ended before anybody took the answer up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bridge_detached_before_it_was_admitted_stays_out() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::invited(Arc::new(rtk_env::SystemClock)).await;
    let answered = s.bridge.serve_handoffs(&s.served()).await.unwrap().answered;
    assert_eq!(answered, [s.id]);
    let read = rtk_broker::wire::BridgeHandoffRead { space: s.space };
    let held: rtk_broker::wire::BridgeHandoffs = s.a.request(&read, sdk::WAIT).await.unwrap();
    let (_, offer) = held.offers.into_iter().next().unwrap();
    let attach::Answer { offer, card } = rtk_codec::from_slice(&offer).unwrap();
    s.alice
        .endpoint
        .meet_invitee(s.member.principal, card)
        .await
        .unwrap();
    attach::detach(&s.alice.endpoint, &s.a, &s.attacher)
        .await
        .unwrap();
    let refused = attach::admit(&s.alice.endpoint, &s.a, None, offer).await;
    assert_eq!(refused.err().unwrap().0, rtk_types::Outcome::NotAdmitted);
    let info = s.alice.endpoint.space_info(s.space).await.unwrap();
    assert!(!info.members.contains(&s.member.principal));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn detaching_is_an_authority_event_that_stops_queued_posts() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let registration = s.adopted().await;
    s.bob_opts_in().await;
    s.says(&s.bob, &s.b, "before detach").await;
    assert_eq!(s.bridge.mirror_pass(&registration).await.unwrap().posted, 1);
    s.says(&s.bob, &s.b, "queued while attached").await;
    attach::detach(&s.alice.endpoint, &s.a, &s.attacher)
        .await
        .unwrap();
    assert!(s.bridge.mirror_pass(&registration).await.is_err());
    assert_eq!(
        s.fake.count(),
        1,
        "nothing reaches the platform after detach"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attachment_by_a_member_without_the_attach_right_is_refused() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    s.adopted().await;
    let plan = AttachPlan {
        registration: RegistrationId::from_bytes([32; 16]),
        space: s.space,
        bridge: s.member.principal,
        platform: Platform::Slack,
        mode: BridgeMode::Mirror,
        operator: OPERATOR.into(),
        infrastructure: "Acme Cloud".into(),
        stance: Platform::Slack.outbound_kind().default_stance(),
        reach_bound: attach::DEFAULT_REACH,
        expires: s.world.pki.now().saturating_add(DurationMs::from_hours(4)),
        relay_certificate: None,
    };
    let dir = tempfile::tempdir().unwrap();
    let store = BridgeStore::new(
        rtk_store::EndpointStore::open(dir.path().join("carol.db")).unwrap(),
        s.world.pki.pool.clone(),
    );
    let refused = attach::begin(
        &s.carol.endpoint,
        &s.c,
        store,
        &milestones(),
        &plan,
        None,
        s.world.pki.now(),
    )
    .await;
    assert!(
        matches!(
            refused,
            Err(rtk_bridges::Error(rtk_types::Outcome::PolicyDenied))
        ),
        "a plain member cannot attach a bridge"
    );
    assert_eq!(s.fake.count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approval_request_crosses_only_as_a_locator() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let registration = s.adopted().await;
    s.bob_opts_in().await;
    // Bob asks the space to approve a typed operation; what it says is for a device to render.
    let thread = s
        .bob
        .endpoint
        .space_info(s.space)
        .await
        .unwrap()
        .main_thread;
    let mut compose = rtk_sdk::Compose::new(
        s.space,
        thread,
        rtk_proto::Payload::ApprovalRequest(rtk_proto::ApprovalRequestPayload {
            op: "deploy-the-secret-thing".into(),
            args: b"confidential-argument".to_vec(),
            scope: rtk_proto::ApprovalScope::Standing {
                selector: "confidential-selector".into(),
                reach_bound: 1,
                expiry: s.world.pki.now().saturating_add(DurationMs::from_hours(1)),
            },
            request_id: rtk_types::RequestId::from_bytes([77; 16]),
            request_generation: rtk_types::Generation(1),
        }),
    );
    // Bob's own policy lets this message cross to Slack, so only the kind decides what does.
    compose.derivative_policy = DerivativePolicy {
        cross_post: DerivativeValue::Allow,
        bridge_platforms: BTreeSet::from(["slack".to_owned()]),
        ..Default::default()
    };
    let outbox = s.bob.endpoint.send(compose).await.unwrap();
    let seq = s.b.wait_accepted(outbox, sdk::WAIT).await.unwrap();
    sdk::eventually(&s.member.endpoint, || async {
        s.member
            .endpoint
            .history(s.space)
            .await
            .unwrap()
            .iter()
            .any(|row| row.message.seq == seq)
    })
    .await;
    let report = s.bridge.mirror_pass(&registration).await.unwrap();
    assert_eq!(
        (report.posted, report.withheld),
        (0, 1),
        "an approval request is a locator, never its content: {report:?}"
    );
    let posted = String::from_utf8_lossy(&s.fake.bodies()[0]).into_owned();
    assert!(
        posted.contains("ratatoskr:loc/"),
        "the locator crosses: {posted}"
    );
    for secret in [
        "deploy-the-secret-thing",
        "confidential-argument",
        "confidential-selector",
    ] {
        assert!(
            !posted.contains(secret),
            "{secret} must not reach the platform"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_administrator_without_the_attach_right_is_refused() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    // Alice administers a second space, where nobody granted her `bridge:attach`.
    let other = s
        .alice
        .endpoint
        .create_space(
            s.world.pki.template(rtk_policy::SpaceTemplate::Team),
            rtk_sdk::SpaceKind::Group,
        )
        .await
        .unwrap();
    s.world.publish(&s.alice, &s.a, other).await;
    let plan = AttachPlan {
        registration: RegistrationId::from_bytes([34; 16]),
        space: other,
        bridge: s.member.principal,
        platform: Platform::Slack,
        mode: BridgeMode::Mirror,
        operator: OPERATOR.into(),
        infrastructure: "Acme Cloud".into(),
        stance: Platform::Slack.outbound_kind().default_stance(),
        reach_bound: attach::DEFAULT_REACH,
        expires: s.world.pki.now().saturating_add(DurationMs::from_hours(4)),
        relay_certificate: None,
    };
    let refused = attach::check(&s.alice.endpoint, &plan, None).await;
    assert!(
        matches!(
            refused,
            Err(rtk_bridges::Error(rtk_types::Outcome::PolicyDenied))
        ),
        "{refused:?}"
    );
    // The broker's authority journal enforces the same right: an administrator without it is
    // refused there too, whatever her endpoint believes.
    let declare = |space| rtk_broker::wire::BridgeDeclare {
        space,
        registration: RegistrationId::from_bytes([35; 16]),
    };
    let refused =
        s.a.request::<_, rtk_broker::wire::AuthorityAck>(&declare(other), sdk::WAIT)
            .await;
    assert_eq!(
        refused.unwrap_err().outcome(),
        rtk_types::Outcome::PolicyDenied
    );
    // Where she holds it, the same plan is attachable.
    attach::check(
        &s.alice.endpoint,
        &AttachPlan {
            space: s.space,
            ..plan
        },
        None,
    )
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delegate_holding_only_the_attach_right_declares_without_administering() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    s.adopted().await;
    // Carol is an ordinary member. Alice delegates the one right, and nothing more.
    let mut rights = s
        .alice
        .endpoint
        .authority_view(s.space, s.carol.principal)
        .await
        .unwrap()
        .rights;
    assert!(
        !rights.iter().any(|right| right.as_str() == "space:admin"),
        "the delegate does not administer the space"
    );
    rights.insert(rtk_policy::Right::new("bridge:attach").unwrap());
    let granted = s
        .alice
        .endpoint
        .publish_authority(
            s.space,
            s.carol.principal,
            rtk_sdk::AuthorityRules {
                rights: Some(rights),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    s.a.wait_accepted(granted, sdk::WAIT).await.unwrap();
    s.alice
        .endpoint
        .publish_managed_policy(&s.a, s.space)
        .await
        .unwrap();
    let declare = rtk_broker::wire::BridgeDeclare {
        space: s.space,
        registration: RegistrationId::from_bytes([36; 16]),
    };
    // Before the grant took effect at the broker Carol was refused; now she is not.
    sdk::eventually(&s.carol.endpoint, || async {
        s.c.request::<_, rtk_broker::wire::AuthorityAck>(&declare, sdk::WAIT)
            .await
            .is_ok()
    })
    .await;
    // Her endpoint's own guard agrees: a plan of hers passes without any administration.
    let plan = AttachPlan {
        registration: RegistrationId::from_bytes([37; 16]),
        space: s.space,
        bridge: s.member.principal,
        platform: Platform::Slack,
        mode: BridgeMode::Mirror,
        operator: OPERATOR.into(),
        infrastructure: "Acme Cloud".into(),
        stance: Platform::Slack.outbound_kind().default_stance(),
        reach_bound: attach::DEFAULT_REACH,
        expires: s.world.pki.now().saturating_add(DurationMs::from_hours(4)),
        relay_certificate: None,
    };
    sdk::eventually(&s.carol.endpoint, || async {
        attach::check(&s.carol.endpoint, &plan, None).await.is_ok()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_sealed_mode_needs_the_attachers_certificate_and_is_absent_without_encryption() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    // Without a build that can encrypt it, relay-sealed mail does not exist; with it, a plan that names no
    // certificate for the attacher's bound key is malformed.
    let expected = if cfg!(any(feature = "openpgp", feature = "smime")) {
        rtk_types::Outcome::Malformed
    } else {
        rtk_types::Outcome::CapabilityAbsent
    };
    // Alice holds `bridge:attach`; the mode is the only thing wrong with this plan.
    let plan = |mode| AttachPlan {
        registration: RegistrationId::from_bytes([33; 16]),
        space: s.space,
        bridge: s.member.principal,
        platform: Platform::Email,
        mode,
        operator: OPERATOR.into(),
        infrastructure: "Acme Cloud".into(),
        stance: Platform::Email.outbound_kind().default_stance(),
        reach_bound: attach::DEFAULT_REACH,
        expires: s.world.pki.now().saturating_add(DurationMs::from_hours(4)),
        relay_certificate: None,
    };
    assert!(
        attach::check(&s.alice.endpoint, &plan(BridgeMode::Mirror), None)
            .await
            .is_ok()
    );
    let refused = attach::check(&s.alice.endpoint, &plan(BridgeMode::RelaySealed), None).await;
    assert!(
        matches!(&refused, Err(rtk_bridges::Error(outcome)) if *outcome == expected),
        "relay-sealed mail needs a verified bound key: {refused:?}"
    );
    let dir = tempfile::tempdir().unwrap();
    let store = BridgeStore::new(
        rtk_store::EndpointStore::open(dir.path().join("relay.db")).unwrap(),
        s.world.pki.pool.clone(),
    );
    let refused = attach::begin(
        &s.alice.endpoint,
        &s.a,
        store,
        &milestones(),
        &plan(BridgeMode::RelaySealed),
        None,
        s.world.pki.now(),
    )
    .await;
    assert!(matches!(&refused, Err(rtk_bridges::Error(outcome)) if *outcome == expected));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_admission_handoff_belongs_to_the_registrant_and_the_named_bridge_alone() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let registration = s.adopted().await;
    // Admitted once: a repeated pass finds nothing left to admit.
    assert!(
        attach::admit_offers(&s.alice.endpoint, &s.a, None, &s.attacher_store, s.space)
            .await
            .unwrap()
            .is_empty()
    );
    // A member who is not the registrant cannot leave an invitation for the bridge.
    let refused =
        s.c.request::<_, rtk_broker::wire::Accepted>(
            &rtk_broker::wire::BridgeHandoffSubmit {
                space: s.space,
                registration: s.id,
                invitation: Some(vec![1]),
                offer: None,
                welcome: None,
                recipient: Some(s.member.principal),
            },
            sdk::WAIT,
        )
        .await;
    assert_eq!(
        refused.unwrap_err().outcome(),
        rtk_types::Outcome::PolicyDenied
    );
    // Nor can anyone but the named bridge answer it.
    let refused =
        s.c.request::<_, rtk_broker::wire::Accepted>(
            &rtk_broker::wire::BridgeHandoffSubmit {
                space: s.space,
                registration: s.id,
                invitation: None,
                offer: Some(vec![1]),
                welcome: None,
                recipient: None,
            },
            sdk::WAIT,
        )
        .await;
    assert_eq!(
        refused.unwrap_err().outcome(),
        rtk_types::Outcome::PolicyDenied
    );
    // And once the attachment is removed no handoff is taken for it.
    attach::detach(&s.alice.endpoint, &s.a, &registration_of(&s).await)
        .await
        .unwrap();
    let refused =
        s.a.request::<_, rtk_broker::wire::Accepted>(
            &rtk_broker::wire::BridgeHandoffSubmit {
                space: s.space,
                registration: s.id,
                invitation: Some(vec![2]),
                offer: None,
                welcome: None,
                recipient: Some(s.member.principal),
            },
            sdk::WAIT,
        )
        .await;
    assert_eq!(
        refused.unwrap_err().outcome(),
        rtk_types::Outcome::PolicyDenied
    );
    drop(registration);
}
async fn registration_of(s: &Scenario) -> Registration {
    Registration::open(s.attacher_store.clone(), s.id)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_crash_after_the_ledger_entry_resumes_the_same_post_without_a_duplicate() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let registration = s.adopted().await;
    s.bob_opts_in().await;
    s.says(&s.bob, &s.b, "survive a crash").await;
    rtk_env::failpoints::set("executor.pb2", rtk_env::failpoints::Action::Error);
    let interrupted = s.bridge.mirror_pass(&registration).await.unwrap();
    rtk_env::failpoints::remove("executor.pb2");
    assert_eq!(interrupted.posted, 0, "{interrupted:?}");
    assert!(interrupted.deferred.is_some());
    let waits = s.store.mirror_waits().await.unwrap();
    assert_eq!(waits.len(), 1);
    assert_eq!(waits[0].0, registration.config().id);
    assert_eq!(Some(&waits[0].2), interrupted.deferred.as_ref());
    assert_eq!(
        s.fake.count(),
        0,
        "the ledger entry and attempt record exist, but nothing was sent"
    );
    let ledger = s
        .member
        .endpoint
        .disclosures(s.bridge_carrier(), None, 16)
        .await
        .unwrap();
    assert_eq!(ledger.len(), 1, "the disclosure intent is already durable");
    // The next pass resumes that very request from its attempt log.
    let resumed = s.bridge.mirror_pass(&registration).await.unwrap();
    assert_eq!(resumed.posted, 1, "{resumed:?}");
    assert!(s.store.mirror_waits().await.unwrap().is_empty());
    assert_eq!(s.texts(), ["survive a crash"]);
    let requests = s
        .member
        .endpoint
        .history(s.bridge_carrier())
        .await
        .unwrap()
        .into_iter()
        .filter(|row| row.kind == rtk_types::Kind::Request)
        .count();
    assert_eq!(requests, 1, "the interrupted request itself was resumed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_opt_in_withdrawn_after_the_ledger_entry_stops_the_resumed_post() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let registration = s.adopted().await;
    s.bob_opts_in().await;
    s.says(&s.bob, &s.b, "changed my mind").await;
    rtk_env::failpoints::set("executor.pb2", rtk_env::failpoints::Action::Error);
    let interrupted = s.bridge.mirror_pass(&registration).await.unwrap();
    rtk_env::failpoints::remove("executor.pb2");
    assert!(interrupted.deferred.is_some(), "{interrupted:?}");
    assert_eq!(s.fake.count(), 0);
    // Bob withdraws the opt-in from his manifest; his endpoint publishes the narrower
    // projection, and the bridge holds it.
    s.withdraw_opt_ins(&s.bob).await;
    assert!(s.sync(&s.bob, &s.b).await);
    let (who, id) = (s.bob.principal, s.id);
    sdk::eventually(&s.member.endpoint, || async {
        s.member
            .endpoint
            .consent_projections(s.space, [who].into())
            .await
            .is_ok_and(|projections| {
                projections
                    .fresh(
                        who,
                        s.space,
                        s.world.pki.now(),
                        rtk_types::defaults::CONSENT_FRESHNESS,
                    )
                    .is_some_and(|p| !p.bridge_attachments.contains(&id))
            })
    })
    .await;
    // Consent is decided again at every attempt, so the resumed post does not leave.
    let sink = Arc::new(rtk_env::MemorySink::new());
    let registration = registration.with_trace(sink.clone());
    let resumed = s.bridge.mirror_pass(&registration).await.unwrap();
    let gates: Vec<_> = sink
        .take()
        .into_iter()
        .filter(|row| row.machine == rtk_bridges::trace::GATE)
        .map(|row| {
            let decision = rtk_bridges::trace::replay(&row, Default::default()).unwrap();
            assert_eq!(row.decision, decision);
            rtk_codec::from_slice::<Result<(), rtk_types::Outcome>>(&decision).unwrap()
        })
        .collect();
    // Kind and standing still hold, but the author no longer opts in.
    assert!(
        matches!(gates.as_slice(), [Ok(()), Ok(()), Err(_)]),
        "{gates:?}"
    );
    assert_eq!(resumed.posted, 0, "{resumed:?}");
    assert_eq!(
        s.fake.count(),
        0,
        "a withdrawn opt-in is honored at the send"
    );
}

/// §12.9, §3.9: what a member writes right after an opt-in that their computer dated four minutes
/// ahead reaches the platform. Taking it back counts at once, though its date is the earlier one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_right_after_an_opt_in_dated_ahead_reaches_the_platform() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let registration = s.adopted().await;
    let opt_in = rtk_policy::ConsentProjection {
        principal: s.bob.principal,
        space: s.space,
        cg: 1,
        value: DerivativeValue::WithinSpace,
        bridge_attachments: [s.id].into(),
        published_at: s.world.pki.now().saturating_add(DurationMs::from_mins(4)),
        bridge_threads: Default::default(),
    };
    let info = s.bob.endpoint.space_info(s.space).await.unwrap();
    let control = rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
        name: "rtk-sdk.derivative-consent".into(),
        body: rtk_codec::to_vec(&opt_in).unwrap(),
    });
    let control = rtk_sdk::Compose::new(s.space, info.main_thread, control);
    let sent = s.bob.endpoint.send(control).await.unwrap();
    s.b.wait_accepted(sent, sdk::WAIT).await.unwrap();
    s.says(&s.bob, &s.b, "written right after it").await;
    let report = s.bridge.mirror_pass(&registration).await.unwrap();
    assert_eq!((report.posted, report.withheld), (1, 0), "{report:?}");
    assert_eq!(s.texts(), ["written right after it"]);

    s.withdraw_opt_ins(&s.bob).await;
    assert!(s.sync(&s.bob, &s.b).await);
    s.says(&s.bob, &s.b, "not for the platform").await;
    let report = s.bridge.mirror_pass(&registration).await.unwrap();
    assert_eq!((report.posted, report.withheld), (0, 1), "{report:?}");
    assert!(!s.texts().concat().contains("not for the platform"));
}

/// What the bridge's endpoint would decide for each kind of export of one of `author`'s messages
/// that its own policy allows everywhere.
async fn exports(
    s: &Scenario,
    author: &sdk::Member,
) -> std::collections::BTreeMap<&'static str, rtk_policy::DerivativeExportDecision> {
    use rtk_policy::{DerivativeKind, evaluate_derivative_export_kind};
    let store = s
        .member
        .endpoint
        .consent_projections(s.space, [author.principal].into())
        .await
        .unwrap();
    let policy = DerivativePolicy {
        quote: DerivativeValue::Allow,
        cross_post: DerivativeValue::Allow,
        snapshot: DerivativeValue::Allow,
        webhook: DerivativeValue::Allow,
        project: DerivativeValue::Allow,
        bridge_platforms: BTreeSet::from(["slack".to_owned()]),
    };
    let decide = |kind, attachment| {
        evaluate_derivative_export_kind(
            s.world.pki.now(),
            author.principal,
            s.space,
            &policy,
            &store,
            kind,
            attachment,
            rtk_types::defaults::CONSENT_FRESHNESS,
        )
        .unwrap()
    };
    [
        ("quote", decide(DerivativeKind::Quote, None)),
        ("cross-post", decide(DerivativeKind::CrossPost, None)),
        ("snapshot", decide(DerivativeKind::Snapshot, None)),
        ("webhook", decide(DerivativeKind::Webhook, None)),
        ("project", decide(DerivativeKind::Project, None)),
        (
            "bridge",
            decide(
                DerivativeKind::Bridge {
                    platform: "slack".into(),
                    thread: None,
                },
                Some(s.id),
            ),
        ),
    ]
    .into()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bridge_opt_in_never_widens_the_general_derivative_decision_and_withdrawal_restores_it() {
    use rtk_policy::DerivativeExportDecision::{Allowed, Denied, Withheld};
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let registration = s.adopted().await;
    // Bob narrows his general decision to within-space: others may not export his messages.
    let outbox = s
        .bob
        .endpoint
        .publish_derivative_consent(s.space, DerivativeValue::WithinSpace)
        .await
        .unwrap();
    s.b.wait_accepted(outbox, sdk::WAIT).await.unwrap();
    let (who, id) = (s.bob.principal, s.id);
    // The projection the bridge holds carries Bob's general decision and, apart from it, the
    // bridge grants his manifest names.
    let holds = |value, granted: bool| {
        let s = &s;
        async move {
            sdk::eventually(&s.member.endpoint, || async move {
                s.member
                    .endpoint
                    .consent_projections(s.space, [who].into())
                    .await
                    .unwrap()
                    .fresh(
                        who,
                        s.space,
                        s.world.pki.now(),
                        rtk_types::defaults::CONSENT_FRESHNESS,
                    )
                    .is_some_and(|p| {
                        p.value == value && p.bridge_attachments.contains(&id) == granted
                    })
            })
            .await
        }
    };
    holds(DerivativeValue::WithinSpace, false).await;
    for (kind, decision) in exports(&s, &s.bob).await {
        assert_ne!(decision, Allowed, "{kind} before any bridge opt-in");
    }
    // Opting in to this one bridge changes the bridge's answer and nothing else's.
    s.bob_opts_in().await;
    holds(DerivativeValue::WithinSpace, true).await;
    let during = exports(&s, &s.bob).await;
    assert_eq!(during["bridge"], Allowed, "the named bridge");
    for kind in ["quote", "cross-post", "snapshot", "webhook", "project"] {
        assert_eq!(
            during[kind], Denied,
            "{kind} stays as narrow as Bob made it"
        );
    }
    let said = s
        .says(&s.bob, &s.b, "only the named bridge sees this")
        .await;
    assert_eq!(s.bridge.mirror_pass(&registration).await.unwrap().posted, 1);
    // Narrowing the general decision further does not drop the scoped grant.
    let outbox = s
        .bob
        .endpoint
        .publish_derivative_consent(s.space, DerivativeValue::Deny)
        .await
        .unwrap();
    s.b.wait_accepted(outbox, sdk::WAIT).await.unwrap();
    holds(DerivativeValue::Deny, true).await;
    assert_eq!(exports(&s, &s.bob).await["bridge"], Allowed);
    // What he makes from somebody's words says only the refusal: the bridge asks nobody but him, and
    // his opt-in is about his own.
    let thread = s.bob.endpoint.space_info(s.space).await.unwrap();
    let derived = s
        .bob
        .endpoint
        .send_derived(s.space, thread.main_thread, "a summary".into(), vec![said])
        .await
        .unwrap();
    s.b.wait_accepted(derived, sdk::WAIT).await.unwrap();
    let derived = s.bob.endpoint.sent_ref(derived).await.unwrap();
    let derived = s.bob.endpoint.bridge_message(derived).await.unwrap();
    assert!(derived.derivative_policy.bridge_platforms.is_empty());
    assert_eq!(derived.derivative_policy.cross_post, DerivativeValue::Deny);
    // What he writes himself says both: closed to everything else, and open to that bridge.
    let policy = s
        .bob
        .endpoint
        .default_derivative_policy(s.space, None)
        .await;
    let policy = policy.unwrap();
    assert!(policy.bridge_platforms.contains(s.platform.name()));
    assert_eq!(policy.cross_post, DerivativeValue::WithinSpace);
    for closed in [
        policy.quote,
        policy.snapshot,
        policy.webhook,
        policy.project,
    ] {
        assert_eq!(closed, DerivativeValue::Deny);
    }
    // Withdrawing the opt-in leaves exactly the narrower decision Bob had.
    s.withdraw_opt_ins(&s.bob).await;
    assert!(s.sync(&s.bob, &s.b).await);
    holds(DerivativeValue::Deny, false).await;
    let after = exports(&s, &s.bob).await;
    assert_eq!(after["bridge"], Withheld, "the bridge is withheld again");
    for kind in ["quote", "cross-post", "snapshot", "webhook", "project"] {
        assert_eq!(after[kind], Denied, "{kind} after the withdrawal");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stable_opt_in_is_published_again_before_its_projection_goes_stale() {
    let _serial = SERIAL.lock().await;
    let clock = OffsetClock::default();
    let s = Scenario::with_clock(Arc::new(clock.clone())).await;
    let registration = s.adopted().await;
    s.bob_opts_in().await;
    s.says(&s.bob, &s.b, "inside the first hour").await;
    assert_eq!(s.bridge.mirror_pass(&registration).await.unwrap().posted, 1);
    // Nothing to do while the projection is young.
    assert!(
        !s.sync(&s.bob, &s.b).await,
        "a fresh projection is left alone"
    );
    // Forty minutes on, the same opt-in is published again with the next generation.
    s.pass_time(&clock, DurationMs::from_mins(40)).await;
    assert!(
        s.sync(&s.bob, &s.b).await,
        "an opt-in still live is refreshed before the hour is out"
    );
    assert!(!s.sync(&s.bob, &s.b).await, "and once, not on every pass");
    let (who, id) = (s.bob.principal, s.id);
    let first = s.member.endpoint.now();
    sdk::eventually(&s.member.endpoint, || async {
        s.member
            .endpoint
            .consent_projections(s.space, [who].into())
            .await
            .unwrap()
            .fresh(who, s.space, first, rtk_types::defaults::CONSENT_FRESHNESS)
            .is_some_and(|p| p.cg == 2 && p.bridge_attachments.contains(&id))
    })
    .await;
    // Forty more minutes: the first projection is now more than an hour old, the second is not.
    s.pass_time(&clock, DurationMs::from_mins(40)).await;
    s.says(&s.bob, &s.b, "past the first hour").await;
    let report = s.bridge.mirror_pass(&registration).await.unwrap();
    assert_eq!(report.posted, 1, "{report:?}");
    assert_eq!(s.texts().len(), 2);
}

tokio::task_local! {
    /// What the first reading of [`PassClock`] in a pass says.
    static BEGAN: std::cell::Cell<Option<rtk_types::Timestamp>>;
}
/// The system clock, except that the first reading in a pass under [`BEGAN`] is that pass's start.
struct PassClock;
impl rtk_env::Clock for PassClock {
    fn now(&self) -> rtk_types::Timestamp {
        BEGAN
            .try_with(std::cell::Cell::take)
            .ok()
            .flatten()
            .unwrap_or_else(|| rtk_env::SystemClock.now())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_opt_in_that_arrives_during_a_pass_counts_for_the_message_after_it() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::with_clock(Arc::new(PassClock)).await;
    let registration = s.adopted().await;
    // Longer ago than the date of an opt-in may lie ahead, so only a later reading finds it.
    let before = rtk_env::Clock::now(&PassClock)
        .checked_sub(DurationMs::from_mins(10))
        .unwrap();
    s.bob_opts_in().await;
    s.says(&s.bob, &s.b, "opted in and wrote at once").await;
    let report = BEGAN
        .scope(
            std::cell::Cell::new(Some(before)),
            s.bridge.mirror_pass(&registration),
        )
        .await
        .unwrap();
    assert_eq!((report.posted, report.withheld), (1, 0), "{report:?}");
    assert_eq!(s.texts(), ["opted in and wrote at once"]);
}

/// One adoption that stops at `boundary`, as a crash or a failed publication would stop it,
/// then runs on.
async fn interrupted_adoption(boundary: &'static str) {
    use rtk_bridges::bridge::Adoption;
    let s = Scenario::new().await;
    // The announcement is sealed; wait until this bridge's endpoint holds it.
    sdk::eventually(&s.member.endpoint, || async {
        s.member
            .endpoint
            .control_records(
                s.space,
                rtk_bridges::registration::ATTACHMENT.into(),
                rtk_types::Seq(0),
                8,
            )
            .await
            .is_ok_and(|records| !records.is_empty())
    })
    .await;
    rtk_env::failpoints::set(boundary, rtk_env::failpoints::Action::Error);
    let first = s.bridge.adopt().await;
    rtk_env::failpoints::remove(boundary);
    assert!(
        !first.unwrap().contains(&Adoption::Adopted(s.id)),
        "{boundary}: not ready yet"
    );
    if boundary == "bridge.ready.accepted" {
        // A pre-upgrade adoption persisted the registration without a start.
        let db =
            rtk_store::EndpointStore::open(s._dir.path().join("bridge-role/bridge.db")).unwrap();
        db.with_txn(|tx| {
            let key = rtk_codec::to_vec(&("rtk-bridges", "mirror-begun", s.id)).unwrap();
            assert_eq!(
                tx.execute("DELETE FROM endpoint_kv WHERE key=?1", [key])
                    .unwrap(),
                1
            );
            Ok(())
        })
        .unwrap();
    }
    // Later passes finish it, once, wherever it stopped.
    let finished = std::sync::Mutex::new(Vec::new());
    sdk::eventually(&s.member.endpoint, || async {
        let found = s.bridge.adopt().await.unwrap();
        finished.lock().unwrap().extend(found);
        !finished.lock().unwrap().is_empty()
    })
    .await;
    assert_eq!(finished.into_inner().unwrap(), [Adoption::Adopted(s.id)]);
    assert_eq!(s.bridge.attachments().await.unwrap(), [s.id]);
    // It is operational: an opted-in author's message crosses, and the plaintext inventory
    // names the bridge as a declared recipient.
    let registration = s.bridge.registration(s.id).await.unwrap();
    world::catch_up(&s.bob, s.space, &s.member).await;
    world::review_destinations(&s.bob, s.space).await;
    s.bob_opts_in().await;
    s.says(&s.bob, &s.b, "after the interrupted adoption").await;
    assert_eq!(
        s.bridge.mirror_pass(&registration).await.unwrap().posted,
        1,
        "{boundary}"
    );
    sdk::eventually(&s.alice.endpoint, || async {
        s.alice
            .endpoint
            .space_inventories(s.space)
            .await
            .is_ok_and(|inventory| inventory.plaintext.render().contains("via mirror bridge"))
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_adoption_interrupted_at_any_boundary_is_finished_and_never_stranded() {
    let _serial = SERIAL.lock().await;
    for boundary in [
        "bridge.adopt.registered",
        "bridge.adopt.remembered",
        "bridge.ready.routed",
        "bridge.ready.queued",
        "bridge.ready.accepted",
    ] {
        Box::pin(interrupted_adoption(boundary)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attachments_are_listed_and_adopted_past_a_page_of_older_announcements() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::invited(Arc::new(rtk_env::SystemClock)).await;
    // Seventy announcements that name nothing real come before the attachment's own.
    for _ in 0..70 {
        let outbox = s
            .alice
            .endpoint
            .send(rtk_sdk::Compose::new(
                s.space,
                s.alice
                    .endpoint
                    .space_info(s.space)
                    .await
                    .unwrap()
                    .main_thread,
                rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                    name: rtk_bridges::registration::ATTACHMENT.into(),
                    body: vec![0],
                }),
            ))
            .await
            .unwrap();
        s.a.wait_accepted(outbox, sdk::WAIT).await.unwrap_err();
    }
    Box::pin(s.admitted()).await;
    let listed = rtk_bridges::principal::attachments(&s.alice.endpoint, &s.a, s.space)
        .await
        .unwrap();
    assert_eq!(
        listed
            .iter()
            .map(|attachment| attachment.registration)
            .collect::<Vec<_>>(),
        [s.id]
    );
    // And the bridge adopts it from behind the same crowd.
    s.adopted().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_interrupted_post_never_carries_a_timed_file() {
    let _serial = SERIAL.lock().await;
    let clock = OffsetClock::default();
    let s = Scenario::with_clock(Arc::new(clock.clone())).await;
    let registration = s.adopted().await;
    s.bob_opts_in().await;
    let bob = &s.bob.endpoint;
    let text = "the caption stays";
    let bytes = "the file must disappear";
    let mut compose = rtk_sdk::Compose::new(
        s.space,
        bob.space_info(s.space).await.unwrap().main_thread,
        rtk_proto::Payload::Text(rtk_proto::TextPayload {
            text: text.into(),
            supersedes: None,
        }),
    );
    compose.derivative_policy = DerivativePolicy {
        cross_post: DerivativeValue::Allow,
        bridge_platforms: [s.platform.name().to_owned()].into(),
        ..Default::default()
    };
    let file = bob
        .prepare_attachment(
            s.space,
            std::io::Cursor::new(bytes.as_bytes().to_vec()),
            "timed.txt".into(),
            "text/plain".into(),
            1024,
            s.b.as_ref(),
        )
        .await
        .unwrap();
    let until = bob.now().saturating_add(DurationMs::from_mins(2));
    compose.attachments.push(file.expire_at(until).unwrap());
    let permanent = bob
        .prepare_attachment(
            s.space,
            std::io::Cursor::new(b"keep".to_vec()),
            "keep.txt".into(),
            "text/plain".into(),
            1024,
            s.b.as_ref(),
        )
        .await
        .unwrap();
    compose.attachments.push(permanent);
    let sent = bob.send(compose).await.unwrap();
    s.b.wait_accepted(sent, sdk::WAIT).await.unwrap();
    let message = bob.sent_ref(sent).await.unwrap();
    let endpoint = &s.member.endpoint;
    sdk::eventually(endpoint, || async {
        endpoint.message_facts(message).await.is_ok()
    })
    .await;
    assert_eq!(
        endpoint
            .read_attachment(message, 0, 1024, s.m.as_ref())
            .await
            .unwrap()
            .as_slice(),
        bytes.as_bytes()
    );
    rtk_env::failpoints::set("bridge.mirror.file", rtk_env::failpoints::Action::Error);
    let stalled = s.bridge.mirror_pass(&registration).await;
    rtk_env::failpoints::remove("bridge.mirror.file");
    assert!(stalled.unwrap().deferred.is_some());
    assert!(s.texts().is_empty());
    rtk_env::failpoints::set("executor.pb2", rtk_env::failpoints::Action::Error);
    let first = s.bridge.mirror_pass(&registration).await;
    rtk_env::failpoints::remove("executor.pb2");
    assert!(first.unwrap().deferred.is_some());
    assert_eq!(carried(&s, text).await, 1);
    assert_eq!(carried(&s, bytes).await, 0);
    assert_eq!(carried(&s, "timed.txt").await, 0);
    s.pass_time(&clock, DurationMs::from_mins(3)).await;
    assert_eq!(
        endpoint
            .read_attachment(message, 0, 1024, s.m.as_ref())
            .await
            .unwrap_err()
            .outcome(),
        rtk_types::Outcome::TargetBurned
    );
    assert!(endpoint.bridge_message(message).await.is_ok());
    assert_eq!(s.bridge.mirror_pass(&registration).await.unwrap().posted, 1);
    let posts = s.texts();
    assert_eq!(posts.len(), 1);
    assert!(posts[0].starts_with(text));
    assert!(posts[0].contains(rtk_bridges::outbound::WITHHELD_PLACEHOLDER));
    let sent: serde_json::Value = serde_json::from_slice(&s.fake.bodies()[0]).unwrap();
    let files = sent["files"].as_array().unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0]["name"], "keep.txt");
    assert_eq!(files[0]["bytes"], serde_json::json!(b"keep"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_interrupted_mirror_notice_retries_only_the_notice() {
    use rtk_bridges::dialogue::{Dialogue, read_all};
    let _serial = SERIAL.lock().await;
    let clock = OffsetClock::default();
    let s = Scenario::with_clock(Arc::new(clock.clone())).await;
    let registration = s.adopted().await;
    s.bob_opts_in().await;
    let first = s.says(&s.bob, &s.b, "accepted once").await;
    // Roll back retirement after the platform accepted the post. Then interrupt
    // recovery on both sides of the endpoint's independent outbox commit.
    for boundary in [
        "bridge.mirror.retiring_flight",
        "bridge.mirror.before_notice",
        "bridge.mirror.after_notice",
    ] {
        rtk_env::failpoints::set(boundary, rtk_env::failpoints::Action::Error);
        let pass = s.bridge.mirror_pass(&registration).await;
        rtk_env::failpoints::remove(boundary);
        assert_eq!(pass.unwrap().deferred, Some(rtk_types::Outcome::Failed));
        assert_eq!(s.texts(), ["accepted once"]);
        assert_eq!(carried(&s, "accepted once").await, 1);
        assert_eq!(s.store.mirror_waits().await.unwrap().len(), 1);
        if boundary == "bridge.mirror.retiring_flight" {
            // The platform already took it. Let the grant, carrier request and
            // author projection expire before the worker starts again.
            s.pass_time(&clock, DurationMs::from_mins(61)).await;
        }
    }
    let reopened = Registration::open(s.store.clone(), s.id).await.unwrap();
    let recovered = s.bridge.mirror_pass(&reopened).await.unwrap();
    assert_eq!(
        (recovered.posted, recovered.withheld, recovered.deferred),
        (0, 0, None)
    );
    assert!(s.store.mirror_waits().await.unwrap().is_empty());
    // Wait for a later notice from the same sender before counting the earlier one.
    s.bob_opts_in().await;
    let next = s.says(&s.bob, &s.b, "next post").await;
    assert_eq!(s.bridge.mirror_pass(&reopened).await.unwrap().posted, 1);
    let notices = async || {
        read_all(&s.bob.endpoint, s.space, first.seq)
            .await
            .unwrap()
            .into_iter()
            .filter_map(|(record, dialogue)| match dialogue {
                Some(Dialogue::Mirrored {
                    registration,
                    message,
                    placeholder: false,
                }) if record.sender == s.member.principal && registration == s.id => Some(message),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    sdk::eventually(&s.bob.endpoint, || async {
        notices().await.contains(&next)
    })
    .await;
    assert_eq!(notices().await, [first, next]);
    assert_eq!(s.texts(), ["accepted once", "next post"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_an_unsent_expired_mirror_is_planned_again() {
    let _serial = SERIAL.lock().await;
    for boundary in [
        "bridge.outbound.planned",
        "outbound.accepted",
        "bridge.outbound.submitted",
        "executor.pb1",
        "executor.pb2",
        "executor.pb3",
        "executor.pb5",
    ] {
        let clock = OffsetClock::default();
        let s = Scenario::with_clock(Arc::new(clock.clone())).await;
        let registration = s.adopted().await;
        s.bob_opts_in().await;
        let words = "interrupted before retirement";
        s.says(&s.bob, &s.b, words).await;
        rtk_env::failpoints::set(boundary, rtk_env::failpoints::Action::Error);
        let stopped = s.bridge.mirror_pass(&registration).await;
        rtk_env::failpoints::remove(boundary);
        assert!(stopped.unwrap().deferred.is_some(), "{boundary}");
        let called = matches!(boundary, "executor.pb3" | "executor.pb5");
        assert_eq!(s.fake.count(), usize::from(called), "{boundary}");
        s.pass_time(&clock, DurationMs::from_mins(61)).await;
        s.bob_opts_in().await;
        s.says(&s.bob, &s.b, "following post").await;
        let reopened = Registration::open(s.store.clone(), s.id).await.unwrap();
        if boundary == "executor.pb2" {
            let cut = "bridge.mirror.erased_unsent";
            rtk_env::failpoints::set(cut, rtk_env::failpoints::Action::Error);
            let erased = s.bridge.mirror_pass(&reopened).await;
            rtk_env::failpoints::remove(cut);
            assert!(erased.is_err());
            assert_eq!(carried(&s, words).await, 0);
            assert_eq!(s.fake.count(), 0);
        }
        let resumed = s.bridge.mirror_pass(&reopened).await.unwrap();
        if boundary == "executor.pb3" {
            // The call left but the runner never recorded its outcome.
            assert!(resumed.deferred.is_some());
            assert_eq!(s.texts(), [words]);
            assert!(!s.store.mirror_waits().await.unwrap().is_empty());
        } else {
            assert_eq!(resumed.deferred, None, "{boundary}");
            assert_eq!(s.texts(), [words, "following post"], "{boundary}");
        }
        assert_eq!(carried(&s, words).await, 1, "{boundary}");
    }
}
