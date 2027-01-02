#![cfg(all(feature = "email", feature = "slack", feature = "github"))]
//! A conversation started from a platform (PRD §6.11 bridged pair spaces, §17.6 start talking):
//! a bridged pair space, never a direct one, with the bridge and the platform named as plaintext
//! recipients, locked to its parties.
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
    dialogue::{self, Dialogue, NATIVE_OFFER},
    identity::{Account, StartOffer},
    inbound::Inbound,
    outbound::operation_descriptors,
    principal::{self, PairAnswer},
    start::UNREACHABLE,
};
use rtk_policy::SpaceTemplate;
use rtk_types::{ConfidentialityLabel, HasOutcome as _, Outcome};
use world::{NoFiles, OffsetClock, SERIAL, Scenario, account_of, until};

fn dan() -> Account {
    Account {
        platform: Platform::Slack,
        workspace: "team".into(),
        user: "U-dan".into(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_platform_user_who_starts_talking_gets_a_locked_bridged_pair_never_called_direct() {
    let _serial = SERIAL.lock().await;
    let mut s = Scenario::new().await;
    let registration = s.adopted().await;
    let bridge = s.member.principal;
    let started = s
        .bridge
        .start_talking(
            &registration,
            dan(),
            s.bob.principal,
            s.world.pki.template(SpaceTemplate::Team),
            false,
        )
        .await
        .unwrap();
    assert_eq!(started.offer, StartOffer::BridgedOnly);
    let pair = started.space.unwrap();
    let pair_registration = started.registration.unwrap();
    assert_eq!(
        started.statement,
        format!(
            "Bridged conversation with U-dan through {bridge} on Slack. The bridge operator and Slack read everything here."
        )
    );
    assert!(!started.statement.to_lowercase().contains("direct"));
    // The counterpart's own consent decides; the bridge admits only what it signed.
    let invitations = until(&s.bob.endpoint, || async {
        let held = principal::pair_invitations(&s.bob.endpoint, s.space, bridge)
            .await
            .unwrap();
        (!held.is_empty()).then_some(held)
    })
    .await;
    let (id, invited, invitation) = invitations.into_iter().next().unwrap();
    assert_eq!((id, invited), (pair_registration, pair));
    let answer = principal::answer_pair(&s.bob.endpoint, &s.b, s.space, id, invitation)
        .await
        .unwrap();
    assert!(matches!(answer, PairAnswer::Offered(_)));
    let registration_for_dialogue = s.bridge.registration(s.id).await.unwrap();
    until(&s.member.endpoint, || async {
        let report = s
            .bridge
            .serve_dialogue(&registration_for_dialogue)
            .await
            .unwrap();
        (report.handled > 0).then_some(())
    })
    .await;
    let joined = until(&s.bob.endpoint, || async {
        let joined = principal::accept_pair_welcomes(&s.bob.endpoint, s.space, bridge)
            .await
            .unwrap();
        (!joined.is_empty()).then_some(joined)
    })
    .await;
    assert_eq!(joined, [pair]);
    confirm_join(&s, &s.bob, pair).await;
    assert_eq!(
        reopened(&s)
            .pair_voters(&s.member.endpoint, pair)
            .await
            .unwrap(),
        [s.bob.principal].into()
    );
    // What the pair is, as its parties see it.
    let info = s.bob.endpoint.space_info(pair).await.unwrap();
    assert!(matches!(
        info.kind,
        rtk_sdk::SpaceKind::BridgedPair { bridge: b, linked_principal: None, counterpart, .. }
            if b == bridge && counterpart == s.bob.principal
    ));
    assert_eq!(info.label, ConfidentialityLabel::Sealed);
    assert!(
        info.label_text
            .contains("The bridge operator and Slack read everything here."),
        "{}",
        info.label_text
    );
    assert!(!info.label_text.to_lowercase().contains("direct"));
    // The special words come beside what every sealed label says (PRD §3.5), not in its place.
    for line in [
        "Members declare that content in this space reaches:",
        "Objects shared outside this space:",
    ] {
        assert!(info.label_text.contains(line), "{}", info.label_text);
    }
    // Locked: no one else is admitted, and an unlinked user has no direct space to move to.
    assert_eq!(
        s.member
            .endpoint
            .invite(pair, s.carol.principal)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(
        s.bob
            .endpoint
            .open_direct_from_bridged(pair, s.world.pki.template(SpaceTemplate::Direct))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotAdmitted
    );
    // The pair's terms change, and nothing of that concerns the broker, which says nothing to
    // anybody: what the counterpart sends below still goes under the number the broker gives its own.
    let changed = s
        .member
        .endpoint
        .publish_authority(pair, bridge, Default::default())
        .await
        .unwrap();
    s.m.wait_accepted(changed, sdk::WAIT).await.unwrap();
    let terms = s.member.endpoint.space_info(pair).await.unwrap();
    until(&s.bob.endpoint, || async {
        let held = s.bob.endpoint.space_info(pair).await.unwrap();
        (held.policy_generation == terms.policy_generation).then_some(())
    })
    .await;
    // The platform user's reply enters the pair as bridge-asserted data, and the counterpart's
    // opted-in message reaches the platform user: the conversation runs both ways.
    let pair_registration = s.bridge.registration(pair_registration).await.unwrap();
    let reply = s
        .slack_event("ev-dan", "U-dan", "U-dan", "ts-dan", "hello Bob")
        .await;
    s.bridge
        .ingest_event(&pair_registration, Inbound::Event(reply), &NoFiles, &*s.m)
        .await
        .unwrap();
    until(&s.bob.endpoint, || async {
        let seen = s
            .bob
            .endpoint
            .history(pair)
            .await
            .unwrap()
            .into_iter()
            .any(|row| row.kind == rtk_types::Kind::External);
        seen.then_some(())
    })
    .await;
    let fault = format!("endpoint.describe.{pair}");
    rtk_env::failpoints::set(&fault, rtk_env::failpoints::Action::Error);
    let failed = s.bridge.sync(&pair_registration).await;
    let restarted = s
        .bridge
        .start_talking(
            &registration,
            dan(),
            s.bob.principal,
            s.world.pki.template(SpaceTemplate::Team),
            false,
        )
        .await;
    rtk_env::failpoints::remove(&fault);
    assert!(failed.is_err());
    assert!(restarted.is_err());
    assert!(pair_registration.is_live(s.world.pki.now()).await);
    writes_to_dan(&s, &pair_registration, "hello Dan").await;
    // Everything said there names both readers, the counterpart's own words too, and nothing said
    // in the mirrored space does.
    // Only user-visible messages have views. History also lists controls.
    for (space, private) in [(pair, true), (s.space, false)] {
        let mut seen = 0;
        for row in s.bob.endpoint.history(space).await.unwrap() {
            let view = match s.bob.endpoint.message_view(row.message).await {
                Ok(view) => view,
                Err(error) if error.outcome() == Outcome::NotVisible => continue,
                Err(error) => panic!("{error:?}"),
            };
            seen += 1;
            if private {
                let told = view.conversation.expect("the pair's readers");
                assert!(told.contains("bridge operator and Slack read"), "{told}");
            } else {
                assert_eq!(view.conversation, None);
            }
        }
        if private {
            assert!(seen > 0);
        }
    }
    let report = until(&s.member.endpoint, || async {
        let report = s.bridge.mirror_pass(&pair_registration).await.unwrap();
        (report.posted > 0).then_some(report)
    })
    .await;
    assert_eq!(report.posted, 1);
    let to_dan = s
        .fake
        .seen
        .lock()
        .unwrap()
        .iter()
        .filter_map(|seen| serde_json::from_slice::<serde_json::Value>(&seen.body).ok())
        .find(|body| body["text"] == "hello Dan")
        .expect("the opted-in counterpart's message reaches the platform user");
    assert_eq!(to_dan["channel"], "U-dan");
    let root = format!("post-{}", s.fake.count());
    let second = s
        .bridge
        .start_talking(
            &registration,
            dan(),
            s.carol.principal,
            s.world.pki.template(SpaceTemplate::Team),
            false,
        )
        .await
        .unwrap()
        .registration
        .unwrap();
    s.base.restart_bridge();
    let reader = s.bridge.registration(second).await.unwrap();
    let reply = s
        .slack_delivery(
            "after-restart",
            serde_json::json!({
                "user":"U-dan", "channel_type":"im", "channel":"D-42", "ts":"reply-ts",
                "thread_ts":root, "text":"answer to Bob"
            }),
        )
        .await;
    assert!(
        s.bridge
            .ingest_event(&reader, Inbound::Event(reply), &NoFiles, &*s.m)
            .await
            .unwrap()
    );
    // An unknown root never defaults to the reader.
    let unknown = s
        .slack_delivery(
            "lost-root",
            serde_json::json!({
                "user":"U-dan", "channel_type":"im", "channel":"D-42", "ts":"new-ts",
                "thread_ts":"not-seen", "text":"unplaced"
            }),
        )
        .await;
    assert!(matches!(
        s.bridge
            .ingest_event(&reader, Inbound::Event(unknown), &NoFiles, &*s.m)
            .await,
        Err(rtk_bridges::Error(Outcome::TargetMismatch))
    ));
    for (id, expected) in [(pair_registration.config().id, true), (second, false)] {
        assert_eq!(
            s.member
                .endpoint
                .ingest_receipt(id, "after-restart".into())
                .await
                .unwrap()
                .is_some(),
            expected
        );
    }
}

/// Neither the registration reading the connection nor the first pair gets priority.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_pairs_for_one_platform_account_refuse_an_unqualified_reply() {
    let _serial = SERIAL.lock().await;
    let mut s = Scenario::new().await;
    let decisions = std::sync::Arc::new(rtk_env::MemorySink::new());
    assert!(s.member.endpoint.trace_decisions(decisions.clone()));
    s.base.restart_bridge();
    let mirror = s.adopted().await;
    let mut readers = vec![mirror];
    for counterpart in [s.bob.principal, s.carol.principal] {
        let pair = s
            .bridge
            .start_talking(
                &readers[0],
                dan(),
                counterpart,
                s.world.pki.template(SpaceTemplate::Team),
                false,
            )
            .await
            .unwrap();
        readers.push(
            s.bridge
                .registration(pair.registration.unwrap())
                .await
                .unwrap(),
        );
    }
    assert_ne!(readers[1].config().space, readers[2].config().space);
    // Choosing a registration at the SDK handoff cannot bypass the refusal.
    let event = s
        .slack_event("unrouted", "U-dan", "U-dan", "ts-unrouted", "private reply")
        .await;
    let taken = s
        .bridge
        .ingest(readers[1].config().id)
        .accept(&s.member.endpoint, event, "team", s.world.pki.now())
        .await;
    assert!(matches!(
        taken,
        Err(rtk_bridges::Error(Outcome::TargetMismatch))
    ));
    for (index, reader) in readers.iter().enumerate() {
        let id = format!("ambiguous-{index}");
        let event = s
            .slack_event(&id, "U-dan", "U-dan", &id, "private reply")
            .await;
        let outcome = s
            .bridge
            .ingest_event(reader, Inbound::Event(event), &NoFiles, &*s.m)
            .await;
        assert_eq!(outcome.unwrap_err().outcome(), Outcome::TargetMismatch);
        for pair in &readers[1..] {
            assert!(
                s.member
                    .endpoint
                    .ingest_receipt(pair.config().id, id.clone())
                    .await
                    .unwrap()
                    .is_none()
            );
        }
    }
    let mut choices = 0;
    for record in decisions.take() {
        use rtk_bridges::trace::{CHOICE, GATE, replay};
        if matches!(record.machine.as_str(), CHOICE | GATE) {
            assert!(record.digest_matches());
            assert_eq!(
                record.decision,
                replay(&record, Default::default()).unwrap()
            );
            choices += usize::from(record.machine == CHOICE);
        }
    }
    assert_eq!(choices, readers.len());
}

/// Bob, who lets the bridge of `pair` carry what he says, writes `text` there.
async fn writes_to_dan(s: &Scenario, pair: &rtk_bridges::registration::Registration, text: &str) {
    let candidate = rtk_sdk::BridgeCandidate {
        registration: pair.config().id,
        platform: "slack".into(),
        operator: world::OPERATOR.into(),
    };
    let pair = pair.config().space;
    let opted = s.bob.endpoint.sync_bridge_consent(pair, vec![candidate]);
    let opted = opted.await.unwrap().expect("the opt-in is published");
    s.b.wait_accepted(opted, sdk::WAIT).await.unwrap();
    let thread = s.bob.endpoint.space_info(pair).await.unwrap().main_thread;
    let words = rtk_proto::Payload::Text(rtk_proto::TextPayload {
        text: text.into(),
        supersedes: None,
    });
    let mut compose = rtk_sdk::Compose::new(pair, thread, words);
    compose.derivative_policy = rtk_proto::DerivativePolicy {
        cross_post: rtk_proto::DerivativeValue::Allow,
        bridge_platforms: ["slack".to_owned()].into(),
        ..Default::default()
    };
    let sent = s.bob.endpoint.send(compose).await.unwrap();
    s.b.wait_accepted(sent, sdk::WAIT).await.unwrap();
}

/// A pair with Bob that `user` started or asked for again, by the invitation to it that counts now.
async fn started(
    s: &Scenario,
    user: Account,
) -> (
    rtk_types::RegistrationId,
    rtk_types::SpaceId,
    rtk_proto::Signed<rtk_sdk::Invitation>,
) {
    let registration = s.adopted().await;
    let bridge = s.member.principal;
    let template = s.world.pki.template(SpaceTemplate::Team);
    let started = s
        .bridge
        .start_talking(&registration, user, s.bob.principal, template, false)
        .await
        .unwrap();
    until(&s.bob.endpoint, || async {
        principal::pair_invitations(&s.bob.endpoint, s.space, bridge)
            .await
            .unwrap()
            .into_iter()
            .find(|(id, ..)| Some(*id) == started.registration)
    })
    .await
}
/// The members hear nothing more of what the broker sequences in `spaces`, or only from their own
/// next commit there on.
fn hold(s: &Scenario, spaces: &[rtk_types::SpaceId], from_commit: bool) {
    s.world.held.send_replace(deployment::Held {
        spaces: spaces.to_vec(),
        from_commit,
        ..Default::default()
    });
}
fn let_go(s: &Scenario) {
    s.world.held.send_replace(Default::default());
}
/// What a device of Bob's says to `invitation`.
async fn consent(
    device: &sdk::Member,
    invitation: rtk_proto::Signed<rtk_sdk::Invitation>,
) -> rtk_sdk::JoinOffer {
    let decided = device.endpoint.consider_invitation(invitation).await;
    let rtk_sdk::JoinDecision::Offer(offer) = decided.unwrap() else {
        panic!("Bob's consent allows a bridged pair");
    };
    *offer
}
/// A second device of Bob's that consents to a pair before the bridge can have found it in the log.
async fn unlisted(s: &mut Scenario) -> sdk::Member {
    let base = &mut s.base;
    let second = base.bob.link_device(&base.world.pki, 9402).await;
    let bridge = s.member.facts.clone();
    second.endpoint.record_principal(bridge).await.unwrap();
    second
}
/// The log shows `device` of Bob's from now on, and the bridge has read it.
async fn lists(s: &Scenario, device: &sdk::Member) {
    s.world.register(&s.bob).await;
    let facts = device.facts.clone();
    s.member.endpoint.record_principal(facts).await.unwrap();
}
/// Carol asks the bridge for a link.
async fn carol_asks(s: &Scenario) -> rtk_types::MessageRef {
    principal::request_link(
        &s.carol.endpoint,
        &s.c,
        s.space,
        s.id,
        account_of("U-carol"),
    )
    .await
    .unwrap()
}
/// Serve the bridge's dialogue until it has challenged Carol for `request`. Returns what it refused
/// on the way, and why a consent waited in the last pass. No pass stops before its end.
async fn serves_carol(
    s: &Scenario,
    request: rtk_types::MessageRef,
) -> (Vec<Outcome>, Vec<Outcome>) {
    let registration = s.bridge.registration(s.id).await.unwrap();
    let mut refused = Vec::new();
    // A pass that finishes an admission waits for the broker as long as `until` allows in all.
    let served = tokio::time::timeout(6 * sdk::WAIT, async {
        loop {
            let report = s.bridge.serve_dialogue(&registration).await.unwrap();
            assert_eq!(report.deferred, None);
            refused.extend(report.refused);
            let challenged =
                principal::challenge(&s.carol.endpoint, s.space, s.member.principal, request);
            if challenged.await.unwrap().is_some() {
                return report.waiting;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    });
    let waiting = served.await.expect("Carol is served");
    (refused, waiting)
}
/// Serve the bridge's dialogue until no consent waits any more, and return what it refused.
async fn settles(s: &Scenario) -> Vec<Outcome> {
    let registration = s.bridge.registration(s.id).await.unwrap();
    let refused = std::sync::Mutex::new(Vec::new());
    until(&s.member.endpoint, || async {
        // After a leap of the clock the bridge connects anew first.
        let report = match s.bridge.serve_dialogue(&registration).await {
            Err(error) if rtk_bridges::bridge::transient(&error.0) => return None,
            report => report.unwrap(),
        };
        refused.lock().unwrap().extend(report.refused);
        report.waiting.is_empty().then_some(())
    })
    .await;
    refused.into_inner().unwrap()
}
/// `device` finds its Welcome and is in the pair with the bridge, and nobody else is.
async fn is_in(s: &Scenario, device: &sdk::Member, pair: rtk_types::SpaceId) {
    let bridge = s.member.principal;
    let joined = until(&s.bob.endpoint, || async {
        let joined = principal::accept_pair_welcomes(&s.bob.endpoint, s.space, bridge)
            .await
            .unwrap();
        (!joined.is_empty()).then_some(joined)
    });
    assert_eq!(joined.await, [pair]);
    let members = device.endpoint.space_info(pair).await.unwrap().members;
    assert_eq!(members, [bridge, s.bob.principal].into());
}
/// Bob says that he does not want the pair.
async fn declines(s: &Scenario, registration: rtk_types::RegistrationId, pair: rtk_types::SpaceId) {
    let declined = Dialogue::PairDeclined {
        registration,
        space: pair,
    };
    let said = dialogue::send(&s.bob.endpoint, &s.b, s.space, &declined);
    said.await.unwrap();
}
/// How often a platform user was told that Bob cannot be reached.
fn told_unreachable(s: &Scenario) -> usize {
    let seen = s.fake.seen.lock().unwrap();
    seen.iter()
        .filter_map(|seen| serde_json::from_slice::<serde_json::Value>(&seen.body).ok())
        .filter(|body| body["text"] == UNREACHABLE)
        .count()
}

/// A bridge whose own news of revocations and burns is too old posts nothing about a message, not even a
/// placeholder (PRD §8.5 synchronization rule, §17.6). The message crosses once the bridge is up to
/// date.
#[test]
fn a_bridge_that_is_not_up_to_date_waits_and_loses_no_message() {
    world::on_large_stack(a_bridge_that_is_not_up_to_date_waits_and_loses_no_message_world);
}
async fn a_bridge_that_is_not_up_to_date_waits_and_loses_no_message_world() {
    let _serial = SERIAL.lock().await;
    let clock = OffsetClock::default();
    let s = Scenario::with_clock(std::sync::Arc::new(clock.clone())).await;
    let (id, pair, invitation) = started(&s, dan()).await;
    let offer = consent(&s.bob, invitation).await;
    principal::send_pair_offer(&s.bob.endpoint, &s.b, s.space, id, pair, offer)
        .await
        .unwrap();
    assert_eq!(settles(&s).await, []);
    is_in(&s, &s.bob, pair).await;
    let registration = s.bridge.registration(id).await.unwrap();
    writes_to_dan(&s, &registration, "hello Dan").await;
    let wrote = s.bob.endpoint.space_info(pair).await.unwrap().cursor;
    until(&s.member.endpoint, || async {
        let read = s.member.endpoint.space_info(pair).await.unwrap().cursor;
        (read >= wrote).then_some(())
    })
    .await;
    let before = s.texts().len();

    clock.advance(rtk_types::DurationMs::from_mins(6));
    let stale = s.member.endpoint.require_fresh_authority().await;
    assert_eq!(stale.unwrap_err().outcome(), Outcome::PolicyInputStale);
    let report = s.bridge.mirror_pass(&registration).await.unwrap();
    assert_eq!(report.deferred, Some(Outcome::PolicyInputStale));
    assert_eq!(s.texts().len(), before);
    let up_to_date = rtk_types::DurationMs::from_millis(0);
    s.pass_time(&clock, up_to_date).await;
    let report = s.bridge.mirror_pass(&registration).await.unwrap();
    assert_eq!(s.texts()[before..], ["hello Dan"], "{report:?}");
    assert_eq!((report.posted, report.withheld), (1, 0));
}

/// An author's opt-in counts for an hour. A bridge that was away for longer reads the space's log to
/// its end before it says that none counts (PRD §8.5, §12.9): the renewal may be in there. Where there
/// is none, the platform learns that a message waits.
#[test]
fn a_bridge_that_was_away_for_over_an_hour_looks_for_the_renewed_opt_in() {
    world::on_large_stack(|| async {
        for renewed in [true, false] {
            away_for_over_an_hour(renewed).await;
        }
    });
}
async fn away_for_over_an_hour(renewed: bool) {
    let _serial = SERIAL.lock().await;
    let clock = OffsetClock::default();
    let s = Scenario::with_clock(std::sync::Arc::new(clock.clone())).await;
    let (id, pair, invitation) = started(&s, dan()).await;
    let offer = consent(&s.bob, invitation).await;
    principal::send_pair_offer(&s.bob.endpoint, &s.b, s.space, id, pair, offer)
        .await
        .unwrap();
    assert_eq!(settles(&s).await, []);
    is_in(&s, &s.bob, pair).await;
    let registration = s.bridge.registration(id).await.unwrap();
    writes_to_dan(&s, &registration, "hello Dan").await;
    let read_up = || async {
        let wrote = s.bob.endpoint.space_info(pair).await.unwrap().cursor;
        until(&s.member.endpoint, || async {
            let read = s.member.endpoint.space_info(pair).await.unwrap().cursor;
            (read >= wrote).then_some(())
        })
        .await;
    };
    read_up().await;
    let before = s.texts().len();

    clock.advance(rtk_types::DurationMs::from_mins(61));
    s.pass_time(&clock, rtk_types::DurationMs::from_millis(0))
        .await;
    if renewed {
        hold(&s, &[pair], false);
        let candidate = rtk_sdk::BridgeCandidate {
            registration: registration.config().id,
            platform: "slack".into(),
            operator: world::OPERATOR.into(),
        };
        let opted = s.bob.endpoint.sync_bridge_consent(pair, vec![candidate]);
        let opted = opted.await.unwrap().expect("a renewal is due");
        // Some minutes later, the bridge knows from the server only that there is more to read.
        clock.advance(rtk_types::DurationMs::from_mins(6));
        let deadline = tokio::time::Instant::now() + sdk::WAIT;
        while {
            s.pass_time(&clock, rtk_types::DurationMs::from_millis(0))
                .await;
            s.member.endpoint.has_read_lately(pair).await.unwrap()
        } {
            assert!(tokio::time::Instant::now() < deadline, "the renewal");
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let report = s.bridge.mirror_pass(&registration).await.unwrap();
        assert_eq!(report.deferred, Some(Outcome::PolicyInputStale));
        assert_eq!(s.texts().len(), before, "not even a placeholder");
        let_go(&s);
        s.b.wait_accepted(opted, sdk::WAIT).await.unwrap();
        read_up().await;
    }
    let report = s.bridge.mirror_pass(&registration).await.unwrap();
    let posted = &s.texts()[before..];
    assert_eq!(posted.len(), 1, "{report:?}");
    assert_eq!(posted[0] == "hello Dan", renewed, "{posted:?}");
    let counted = (usize::from(renewed), usize::from(!renewed));
    assert_eq!((report.posted, report.withheld), counted);
}

/// The bridge judges nobody by terms of the pair it is itself about to replace. The counterpart's
/// consent waits until that change is through and then brings them in, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_counterparts_consent_waits_for_the_bridges_own_change_of_the_pair() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let (id, pair, invitation) = started(&s, dan()).await;
    let used = invitation.clone();
    // The bridge changes the pair's terms, and the change is on its way when the consent comes.
    hold(&s, &[pair], false);
    let changed = s
        .member
        .endpoint
        .publish_authority(pair, s.member.principal, Default::default())
        .await
        .unwrap();
    principal::answer_pair(&s.bob.endpoint, &s.b, s.space, id, invitation)
        .await
        .unwrap();
    let request = carol_asks(&s).await;
    assert_eq!(
        serves_carol(&s, request).await,
        (vec![], vec![Outcome::CasConflict])
    );
    let_go(&s);
    s.m.wait_accepted(changed, sdk::WAIT).await.unwrap();
    assert_eq!(settles(&s).await, []);
    is_in(&s, &s.bob, pair).await;
    // It was used once, and nothing of it is left to serve.
    let registration = s.bridge.registration(s.id).await.unwrap();
    let after = s.bridge.serve_dialogue(&registration).await.unwrap();
    assert_eq!((after.refused, after.waiting), (vec![], vec![]));
    assert_eq!(told_unreachable(&s), 0);
    let kept = s.member.endpoint.native_admission(&used).await.unwrap();
    assert!(kept.is_none(), "the record of a finished admission");
}

/// The broker does not answer while the invitation goes out. Dan's request is tried again, as often
/// as it takes, and he asks once more: Bob holds one invitation.
#[test]
fn a_slow_broker_does_not_make_two_invitations_of_one() {
    world::on_large_stack(slow_broker_world);
}
async fn slow_broker_world() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let registration = s.adopted().await;
    let start = async || {
        let template = s.world.pki.template(SpaceTemplate::Team);
        s.bridge
            .start_talking(&registration, dan(), s.bob.principal, template, false)
            .await
    };
    hold(&s, &[s.space], false);
    assert_eq!(start().await.unwrap_err().0, Outcome::DurablyQueued);
    let_go(&s);
    let (id, _, invitation) = started(&s, dan()).await;
    assert_eq!(start().await.unwrap().registration, Some(id));
    s.says(&s.alice, &s.a, "later than any invitation").await;
    sdk::eventually(&s.bob.endpoint, || async {
        s.bob.endpoint.space_info(s.space).await.unwrap().cursor
            >= s.alice.endpoint.space_info(s.space).await.unwrap().cursor
    })
    .await;
    let read = dialogue::read_all(&s.bob.endpoint, s.space, rtk_types::Seq(0));
    let sent: Vec<_> = read
        .await
        .unwrap()
        .into_iter()
        .filter_map(|(_, said)| match said? {
            Dialogue::PairInvitation { invitation, .. } => Some(invitation),
            _ => None,
        })
        .collect();
    assert!(!sent.is_empty() && sent.iter().all(|sent| *sent == invitation));
}

/// Bob is taken out of the space he shares with the bridge while it brings him into the pair. Dan is
/// told once that Bob cannot be reached. Once Bob is back he finds his Welcome.
#[test]
fn whoever_is_away_while_being_let_in_gets_the_welcome_once_back() {
    world::on_large_stack(away_world);
}
async fn away_world() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let (id, pair, invitation) = started(&s, dan()).await;
    let offer = consent(&s.bob, invitation).await;
    hold(&s, &[pair], true);
    principal::send_pair_offer(&s.bob.endpoint, &s.b, s.space, id, pair, offer)
        .await
        .unwrap();
    let request = carol_asks(&s).await;
    let (_, waiting) = serves_carol(&s, request).await;
    assert_eq!(waiting, [Outcome::DurablyQueued]);
    let bob = s.bob.endpoint.device();
    s.world.remove((&s.alice, &s.a), s.space, bob).await;
    until(&s.member.endpoint, || async {
        let here = s.member.endpoint.space_info(s.space).await.unwrap();
        (!here.members.contains(&s.bob.principal)).then_some(())
    })
    .await;
    let_go(&s);
    let registration = s.bridge.registration(s.id).await.unwrap();
    until(&s.member.endpoint, || async {
        let report = s.bridge.serve_dialogue(&registration).await.unwrap();
        (report.waiting == [Outcome::TargetUnavailable]).then_some(())
    })
    .await;
    s.bridge.serve_dialogue(&registration).await.unwrap();
    assert_eq!(told_unreachable(&s), 1);
    s.world.join(&s.alice, &s.a, &s.bob, s.space).await;
    assert_eq!(settles(&s).await, []);
    is_in(&s, &s.bob, pair).await;
    assert_eq!(told_unreachable(&s), 1);
}

/// An admission the broker does not answer in time holds up nobody else, and nobody can end it with
/// an invitation of their own making. Once the answer is there the counterpart is in all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_counterpart_is_in_after_a_late_answer_and_holds_up_nobody_until_then() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let (id, pair, invitation) = started(&s, dan()).await;
    let offer = consent(&s.bob, invitation).await;
    // The broker takes the admission, and the bridge does not hear of it in time.
    let again = consent(&s.bob, offer.invitation.clone()).await;
    hold(&s, &[pair], true);
    principal::send_pair_offer(&s.bob.endpoint, &s.b, s.space, id, pair, offer.clone())
        .await
        .unwrap();
    let mut forged = offer;
    let claimed = &mut forged.invitation.statement;
    claimed.invitee = s.carol.principal;
    claimed.expires = claimed
        .expires
        .saturating_add(rtk_types::DurationMs::from_days(36_500));
    principal::send_pair_offer(&s.carol.endpoint, &s.c, s.space, id, pair, forged)
        .await
        .unwrap();
    let request = carol_asks(&s).await;
    let (refused, waiting) = serves_carol(&s, request).await;
    assert_eq!(refused, [Outcome::NotAdmitted], "the forged one");
    assert_eq!(waiting, [Outcome::DurablyQueued]);
    // What Bob says meanwhile changes nothing: neither another consent nor a decline.
    principal::send_pair_offer(&s.bob.endpoint, &s.b, s.space, id, pair, again)
        .await
        .unwrap();
    declines(&s, id, pair).await;
    let request = carol_asks(&s).await;
    let (refused, waiting) = serves_carol(&s, request).await;
    assert_eq!(refused, [Outcome::CasConflict], "the other consent");
    assert_eq!(waiting, [Outcome::DurablyQueued]);
    assert_eq!(told_unreachable(&s), 0);
    let_go(&s);
    assert_eq!(settles(&s).await, []);
    is_in(&s, &s.bob, pair).await;
    assert_eq!(told_unreachable(&s), 0);
}

/// The log does not show the device yet that consents. It gets in once the log does, and until then
/// everybody else is served.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_consent_of_a_device_the_log_does_not_list_waits_and_holds_up_nobody() {
    let _serial = SERIAL.lock().await;
    let mut s = Scenario::new().await;
    let second = unlisted(&mut s).await;
    let (id, pair, invitation) = started(&s, dan()).await;
    let offer = consent(&second, invitation).await;
    principal::send_pair_offer(&s.bob.endpoint, &s.b, s.space, id, pair, offer)
        .await
        .unwrap();
    let request = carol_asks(&s).await;
    assert_eq!(
        serves_carol(&s, request).await,
        (vec![], vec![Outcome::PolicyInputStale])
    );
    lists(&s, &second).await;
    assert_eq!(settles(&s).await, []);
    let bridge = s.member.principal;
    let welcome = until(&s.bob.endpoint, || async {
        let start = rtk_types::Seq(0);
        dialogue::find(&s.bob.endpoint, s.space, start, |_, said| match said {
            Dialogue::PairWelcome { welcome, .. } => Some(welcome.clone()),
            _ => None,
        })
        .await
        .unwrap()
    })
    .await;
    second.endpoint.accept_welcome(welcome).await.unwrap();
    let members = second.endpoint.space_info(pair).await.unwrap().members;
    assert_eq!(members, [bridge, s.bob.principal].into());
}

/// What ends a consent that is kept.
#[derive(Clone, Copy, Debug, PartialEq)]
enum End {
    /// Its invitation does not stand any more.
    Invitation,
    /// The hour it is good for is over.
    Hour,
    /// Bob is out of the space where he would find his Welcome.
    Removal,
    Decline,
}

/// A kept consent that cannot bring Bob in any more ends. Dan is told once that Bob cannot be
/// reached, and gets another invitation out if he asks again.
#[test]
fn a_kept_consent_ends_with_what_it_rests_on() {
    world::on_large_stack(a_kept_consent_ends_with_what_it_rests_on_world);
}
async fn a_kept_consent_ends_with_what_it_rests_on_world() {
    let _serial = SERIAL.lock().await;
    for end in [End::Invitation, End::Hour, End::Removal, End::Decline] {
        let clock = OffsetClock::default();
        let mut s = Scenario::with_clock(std::sync::Arc::new(clock.clone())).await;
        let second = unlisted(&mut s).await;
        let (id, pair, invitation) = started(&s, dan()).await;
        let offer = consent(&second, invitation.clone()).await;
        principal::send_pair_offer(&s.bob.endpoint, &s.b, s.space, id, pair, offer)
            .await
            .unwrap();
        let request = carol_asks(&s).await;
        let (_, waiting) = serves_carol(&s, request).await;
        assert_eq!(waiting, [Outcome::PolicyInputStale]);
        assert_eq!(told_unreachable(&s), 0);
        match end {
            End::Invitation => {
                let ended = s.member.endpoint.end_invitations(pair, s.bob.principal);
                ended.await.unwrap();
            }
            End::Hour => {
                s.pass_time(&clock, rtk_types::DurationMs::from_hours(2))
                    .await
            }
            End::Removal => {
                let bob = s.bob.endpoint.device();
                s.world.remove((&s.alice, &s.a), s.space, bob).await;
                until(&s.member.endpoint, || async {
                    let here = s.member.endpoint.space_info(s.space).await.unwrap();
                    (!here.members.contains(&s.bob.principal)).then_some(())
                })
                .await;
            }
            End::Decline => declines(&s, id, pair).await,
        }
        // The device is listed now, and that changes nothing any more.
        lists(&s, &second).await;
        let ended = match end {
            End::Decline => vec![],
            _ => vec![Outcome::NotAdmitted],
        };
        assert_eq!(settles(&s).await, ended, "{end:?}");
        assert_eq!(settles(&s).await, [], "{end:?}");
        let members = s.member.endpoint.space_info(pair).await.unwrap().members;
        assert_eq!(members, [s.member.principal].into(), "{end:?}");
        assert_eq!(told_unreachable(&s), 1, "{end:?}");
        if matches!(end, End::Invitation | End::Hour) {
            let again = until(&s.bob.endpoint, || async {
                let (same, _, again) = started(&s, dan()).await;
                assert_eq!(same, id);
                (again != invitation).then_some(again)
            })
            .await;
            // MLS reads the machine's own clock and takes no key made after the leap.
            if end == End::Hour {
                continue;
            }
            let offer = consent(&s.bob, again).await;
            principal::send_pair_offer(&s.bob.endpoint, &s.b, s.space, id, pair, offer)
                .await
                .unwrap();
            assert_eq!(settles(&s).await, [], "{end:?}");
            is_in(&s, &s.bob, pair).await;
        }
    }
}

/// The bridge stops right after it sealed the commit that brings Bob in. Whether or not that commit
/// was sent since, the next pass goes on with it, and Bob gets his Welcome.
#[test]
fn an_admission_that_a_stop_cut_off_is_gone_on_with() {
    world::on_large_stack(an_admission_that_a_stop_cut_off_is_gone_on_with_world);
}
async fn an_admission_that_a_stop_cut_off_is_gone_on_with_world() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let eve = account_of("U-eve");
    let mut pairs = std::collections::BTreeSet::new();
    for (user, sent) in [(dan(), false), (eve, true)] {
        let (id, pair, invitation) = started(&s, user).await;
        let offer = consent(&s.bob, invitation).await;
        principal::send_pair_offer(&s.bob.endpoint, &s.b, s.space, id, pair, offer.clone())
            .await
            .unwrap();
        let bridge = &s.member.endpoint;
        let introduced = bridge.prepare_introductions(&s.m, None, pair, s.bob.principal);
        introduced.await.unwrap();
        let begun = bridge.admit_native(offer).await.unwrap();
        if sent {
            let through = bridge.commit_native_change(&s.m, begun.commit);
            through.await.unwrap();
        }
        pairs.insert(pair);
    }
    let request = carol_asks(&s).await;
    assert_eq!(serves_carol(&s, request).await, (vec![], vec![]));
    let bridge = s.member.principal;
    let joined = std::sync::Mutex::new(std::collections::BTreeSet::new());
    until(&s.bob.endpoint, || async {
        let found = principal::accept_pair_welcomes(&s.bob.endpoint, s.space, bridge);
        let found = found.await.unwrap();
        let mut joined = joined.lock().unwrap();
        joined.extend(found);
        (*joined == pairs).then_some(())
    })
    .await;
    assert_eq!(told_unreachable(&s), 0);
}

/// Admissions that the broker does not answer are waited for side by side, not one after another.
#[test]
fn unanswered_admissions_hold_up_a_pass_once() {
    world::on_large_stack(unanswered_admissions_hold_up_a_pass_once_world);
}
async fn unanswered_admissions_hold_up_a_pass_once_world() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let mut pairs = Vec::new();
    for user in [dan(), account_of("U-eve"), account_of("U-fay")] {
        let (id, pair, invitation) = started(&s, user).await;
        let offer = consent(&s.bob, invitation).await;
        principal::send_pair_offer(&s.bob.endpoint, &s.b, s.space, id, pair, offer)
            .await
            .unwrap();
        pairs.push(pair);
    }
    hold(&s, &pairs, true);
    let request = carol_asks(&s).await;
    let registration = s.bridge.registration(s.id).await.unwrap();
    // The first passes may come before all three consents.
    let mut waiting = Vec::new();
    for _ in 0..6 {
        let began = std::time::Instant::now();
        waiting = s
            .bridge
            .serve_dialogue(&registration)
            .await
            .unwrap()
            .waiting;
        // One after another, three take a minute.
        let took = began.elapsed();
        assert!(took < std::time::Duration::from_secs(40), "{took:?}");
        if waiting.len() == pairs.len() {
            break;
        }
    }
    assert_eq!(waiting, vec![Outcome::DurablyQueued; 3]);
    let_go(&s);
    assert_eq!(settles(&s).await, []);
    serves_carol(&s, request).await;
    assert_eq!(told_unreachable(&s), 0);
}

/// The consent runs out while the bridge does not know yet what became of the admission it began, and
/// the broker refuses that for good. Dan is told once, and Bob, who said no meanwhile, is not brought
/// in after all.
#[test]
fn an_admission_that_the_broker_refuses_ends() {
    world::on_large_stack(an_admission_that_the_broker_refuses_ends_world);
}
async fn an_admission_that_the_broker_refuses_ends_world() {
    let _serial = SERIAL.lock().await;
    let clock = OffsetClock::default();
    let s = Scenario::with_clock(std::sync::Arc::new(clock.clone())).await;
    let (id, pair, invitation) = started(&s, dan()).await;
    let offer = consent(&s.bob, invitation).await;
    // What goes ahead of the commit is not answered, so the commit is not sent.
    hold(&s, &[pair], false);
    principal::send_pair_offer(&s.bob.endpoint, &s.b, s.space, id, pair, offer)
        .await
        .unwrap();
    let request = carol_asks(&s).await;
    let served = serves_carol(&s, request).await;
    assert_eq!(served, (vec![], vec![Outcome::DurablyQueued]));
    declines(&s, id, pair).await;
    let request = carol_asks(&s).await;
    let served = serves_carol(&s, request).await;
    assert_eq!(served, (vec![], vec![Outcome::DurablyQueued]));
    assert_eq!(told_unreachable(&s), 0);
    s.pass_time(&clock, rtk_types::DurationMs::from_hours(2))
        .await;
    let_go(&s);
    assert_eq!(settles(&s).await, [Outcome::EpochStale]);
    assert_eq!(settles(&s).await, []);
    assert_eq!(told_unreachable(&s), 1);
    let members = s.member.endpoint.space_info(pair).await.unwrap().members;
    assert_eq!(members, [s.member.principal].into());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_linked_user_with_an_enrolled_device_is_offered_a_direct_space_first() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let registration = s.adopted().await;
    // Bob links his platform account from his enrolled device.
    world::link_bob(&s).await;
    let account = Account {
        platform: Platform::Slack,
        workspace: "team".into(),
        user: "U-bob".into(),
    };
    let template = || s.world.pki.template(SpaceTemplate::Team);
    let offered = s
        .bridge
        .start_talking(
            &registration,
            account.clone(),
            s.alice.principal,
            template(),
            false,
        )
        .await
        .unwrap();
    assert_eq!(
        offered.offer,
        StartOffer::NativeOrBridged {
            principal: s.bob.principal
        }
    );
    assert!(
        offered.space.is_none(),
        "nothing is created before they choose"
    );
    assert!(offered.statement.starts_with(NATIVE_OFFER));
    // Keeping to the platform makes a bridged pair that names the linked principal.
    let kept = s
        .bridge
        .start_talking(&registration, account, s.alice.principal, template(), true)
        .await
        .unwrap();
    let info = s
        .member
        .endpoint
        .space_info(kept.space.unwrap())
        .await
        .unwrap();
    assert!(matches!(
        info.kind,
        rtk_sdk::SpaceKind::BridgedPair { linked_principal: Some(p), .. } if p == s.bob.principal
    ));
}

fn reopened(s: &Scenario) -> rtk_bridges::store::BridgeStore {
    rtk_bridges::store::BridgeStore::new(
        rtk_store::EndpointStore::open(s._dir.path().join("bridge-role/bridge.db")).unwrap(),
        s.world.pki.pool.clone(),
    )
}

#[test]
fn a_linked_person_votes_even_outside_the_group_and_a_new_link_stops_the_decision() {
    world::on_large_stack(linked_electorate);
}

async fn linked_electorate() {
    let _serial = SERIAL.lock().await;
    let clock = world::OffsetClock::default();
    let s = Scenario::with_clock(std::sync::Arc::new(clock.clone())).await;
    let (pair, id) = linked_pair(&s).await;
    let ended = principal::unlink(
        &s.bob.endpoint,
        &s.b,
        s.space,
        s.id,
        account_of("U-bob"),
        s.bob.principal,
    )
    .await
    .unwrap();
    assert_eq!(world::verdict(&s, ended).await, None);
    let held = s.bridge.registration(id).await.unwrap();
    s.bridge.serve_dialogue(&held).await.unwrap();
    assert_eq!(
        reopened(&s)
            .pair_voters(&s.member.endpoint, pair)
            .await
            .unwrap(),
        [s.alice.principal].into()
    );
    sdk::eventually(&s.alice.endpoint, || async {
        s.alice
            .endpoint
            .control_records(
                pair,
                "rtk-sdk.bridged-pair-link".into(),
                rtk_types::Seq(0),
                32,
            )
            .await
            .unwrap()
            .iter()
            .any(|record| record.body.is_empty())
    })
    .await;
    assert_eq!(
        s.alice
            .endpoint
            .open_direct_from_bridged(pair, s.world.pki.template(SpaceTemplate::Direct))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotAdmitted
    );
    s.pass_time(&clock, rtk_types::DurationMs::from_mins(6))
        .await;
    // Discard the first code at the platform so the second ceremony uses its own.
    s.fake.seen.lock().unwrap().clear();
    world::link_bob(&s).await;
    assert_eq!(
        reopened(&s)
            .pair_voters(&s.member.endpoint, pair)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
}

#[test]
fn a_dedicated_pair_uses_the_attachment_only_to_exchange_the_invitation_and_welcome() {
    world::on_large_stack(dedicated);
}

async fn dedicated() {
    use rtk_sdk::{BrokerClient, pair_service::PairService};
    let _serial = SERIAL.lock().await;
    let mut s = Scenario::new().await;
    s.adopted().await;
    for home in [&s.m, &s.b, &s.c] {
        home.register_endpoint_state().await.unwrap();
    }
    let service = deployment::Deployment::with_key(s.world.pki.clock.clone(), [62; 32]).await;
    service.register(&s.member).await;
    service.register(&s.bob).await;
    let home = s
        .world
        .pki
        .connection(s.world.broker.local_addr(), s.world.ca.cert_der().to_vec())
        .broker;
    let mut destination = s
        .world
        .pki
        .connection(service.broker.local_addr(), service.ca.cert_der().to_vec())
        .broker;
    destination.broker = service.pki.broker.verifying_key();
    let certificate = s
        .member
        .endpoint
        .identity()
        .await
        .unwrap()
        .certificate
        .statement;
    let pin = PairService {
        enrollment: None,
        successors: [rtk_proto::BrokerId::from_bytes([68; 32])].into(),
        home: home.broker,
        service: destination,
        pair: dan()
            .pair_kind(&certificate, None, s.bob.principal)
            .unwrap(),
    };
    let mut confused = pin.clone();
    confused.service = home.clone();
    assert_eq!(
        s.member
            .endpoint
            .provision_pair(home.clone(), confused)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    s.member
        .endpoint
        .provision_pair(home.clone(), pin.clone())
        .await
        .unwrap();
    let mut reserved = None;
    for boundary in [
        "bridge.pair.before_creation",
        "bridge.pair.before_registration",
        "bridge.pair.after_registration",
    ] {
        let attachment = s.adopted().await;
        rtk_env::failpoints::set(boundary, rtk_env::failpoints::Action::Error);
        let interrupted = s
            .bridge
            .start_talking(
                &attachment,
                dan(),
                s.bob.principal,
                s.world.pki.template(SpaceTemplate::Team),
                false,
            )
            .await;
        rtk_env::failpoints::remove(boundary);
        assert_eq!(interrupted.unwrap_err().outcome(), Outcome::Failed);
        s.base.reopen_parties().await;
        let routes = s.member.endpoint.succession_routes().await.unwrap();
        if boundary == "bridge.pair.before_creation" {
            assert!(routes.is_empty());
        } else {
            assert_eq!(routes.len(), 1);
            assert_eq!(*reserved.get_or_insert(routes[0]), routes[0]);
        }
    }
    let connect = async {
        let pair = until(&s.member.endpoint, || async {
            s.member
                .endpoint
                .succession_routes()
                .await
                .unwrap()
                .first()
                .copied()
        })
        .await;
        let client = std::sync::Arc::new(BrokerClient::start_successor(
            s.member.endpoint.clone(),
            service.connector(),
            pair,
        ));
        s.pair_sessions.lock().await.insert(pair, client.clone());
        client
    };
    let ((id, pair, invitation), server) = tokio::join!(started(&s, dan()), connect);
    assert_eq!(Some(pair), reserved);
    assert_eq!(
        invitation.statement.sequencer,
        Some(rtk_proto::BrokerId::from_key(&pin.service.broker))
    );
    assert!(
        s.bob
            .endpoint
            .consider_invitation(invitation.clone())
            .await
            .is_err()
    );
    s.bob
        .endpoint
        .provision_pair(home.clone(), pin.clone())
        .await
        .unwrap();
    let offer = consent(&s.bob, invitation).await;
    principal::send_pair_offer(&s.bob.endpoint, &s.b, s.space, id, pair, offer)
        .await
        .unwrap();
    assert_eq!(settles(&s).await, []);
    is_in(&s, &s.bob, pair).await;
    let counterpart =
        BrokerClient::start_successor(s.bob.endpoint.clone(), service.connector(), pair);
    counterpart.connected(sdk::WAIT).await.unwrap();
    counterpart.refresh_authority().await.unwrap();
    for endpoint in [&s.member.endpoint, &s.bob.endpoint] {
        assert_eq!(
            endpoint.sequencer_key(pair).await.unwrap(),
            pin.service.broker
        );
        assert_eq!(endpoint.sequencer_key(s.space).await.unwrap(), home.broker);
        assert!(
            !endpoint
                .device_state()
                .await
                .unwrap()
                .statement
                .epochs
                .iter()
                .any(|(id, _)| *id == pair)
        );
    }
    assert_eq!(
        s.member.endpoint.sequencer_key(s.carrier).await.unwrap(),
        home.broker
    );
    let registration = s.bridge.registration(id).await.unwrap();
    writes_to_dan(&s, &registration, "only the pair").await;
    until(&s.member.endpoint, || async {
        (s.bridge.mirror_pass(&registration).await.unwrap().posted == 1).then_some(())
    })
    .await;
    let reply = s
        .slack_event("ev-reply", "U-dan", "U-dan", "ts-reply", "back to Bob")
        .await;
    s.bridge
        .ingest_event(&registration, Inbound::Event(reply), &NoFiles, &*s.m)
        .await
        .unwrap();
    until(&s.bob.endpoint, || async {
        s.bob
            .endpoint
            .history(pair)
            .await
            .unwrap()
            .iter()
            .any(|row| row.kind == rtk_types::Kind::External)
            .then_some(())
    })
    .await;
    assert!(s.fake.seen.lock().unwrap().iter().any(|seen| {
        serde_json::from_slice::<serde_json::Value>(&seen.body)
            .is_ok_and(|post| post["text"] == "only the pair" && post["channel"] == "U-dan")
    }));
    counterpart.close().await;
    s.pair_sessions.lock().await.remove(&pair);
    let _ = server.stop().await;
}

async fn confirm_join(s: &Scenario, member: &sdk::Member, pair: rtk_types::SpaceId) {
    // A sequenced Welcome alone gives the bridge no evidence of its consumption.
    assert_eq!(
        reopened(s)
            .pair_voters(&s.member.endpoint, pair)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotAdmitted
    );
    principal::serve_pairs(
        &member.endpoint,
        s.client_of(member),
        &s.attacher_store,
        s.space,
        s.member.principal,
    )
    .await
    .unwrap();
    let registration = s.bridge.registration(s.id).await.unwrap();
    until(&s.member.endpoint, || async {
        s.bridge.serve_dialogue(&registration).await.unwrap();
        s.store.pair_voters(&s.member.endpoint, pair).await.ok()
    })
    .await;
}

async fn linked_pair(s: &Scenario) -> (rtk_types::SpaceId, rtk_types::RegistrationId) {
    let registration = s.adopted().await;
    world::link_bob(s).await;
    let started = s
        .bridge
        .start_talking(
            &registration,
            account_of("U-bob"),
            s.alice.principal,
            s.world.pki.template(SpaceTemplate::Team),
            true,
        )
        .await
        .unwrap();
    let pair = started.space.unwrap();
    let bridge = s.member.principal;
    assert_eq!(
        reopened(s)
            .pair_voters(&s.member.endpoint, pair)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotAdmitted
    );
    let (id, _, invitation) = until(&s.alice.endpoint, || async {
        principal::pair_invitations(&s.alice.endpoint, s.space, bridge)
            .await
            .unwrap()
            .into_iter()
            .find(|(_, space, _)| *space == pair)
    })
    .await;
    let answer = principal::answer_pair(&s.alice.endpoint, &s.a, s.space, id, invitation)
        .await
        .unwrap();
    assert!(matches!(answer, PairAnswer::Offered(_)));
    until(&s.member.endpoint, || async {
        let report = s.bridge.serve_dialogue(&registration).await.unwrap();
        (report.handled > 0 && report.waiting.is_empty()).then_some(())
    })
    .await;
    until(&s.alice.endpoint, || async {
        let joined = principal::accept_pair_welcomes(&s.alice.endpoint, s.space, bridge)
            .await
            .unwrap();
        joined.contains(&pair).then_some(())
    })
    .await;
    confirm_join(s, &s.alice, pair).await;
    let members = s.member.endpoint.space_info(pair).await.unwrap().members;
    assert_eq!(members, [bridge, s.alice.principal].into());
    assert_eq!(
        reopened(s)
            .pair_voters(&s.member.endpoint, pair)
            .await
            .unwrap(),
        [s.alice.principal, s.bob.principal].into()
    );
    assert!(!s.bob.endpoint.spaces().await.unwrap().contains(&pair));
    (pair, id)
}

#[test]
fn linked_pair_attributes_messages_and_proposes_to_the_linked_person() {
    world::on_large_stack(|| async {
        let _serial = SERIAL.lock().await;
        let s = Scenario::new().await;
        let (pair, id) = linked_pair(&s).await;
        let held = s.bridge.registration(id).await.unwrap();
        let text = s
            .slack_event("pair-text", "U-bob", "U-bob", "ts-pair", "hello")
            .await;
        s.bridge
            .ingest_event(&held, Inbound::Event(text), &NoFiles, &*s.m)
            .await
            .unwrap();
        let content: serde_json::Value = until(&s.alice.endpoint, || async {
            for row in s.alice.endpoint.history(pair).await.unwrap() {
                if row.kind == rtk_types::Kind::External
                    && let Ok(view) = s.alice.endpoint.bridge_message(row.message).await
                    && let rtk_proto::Payload::External(external) = view.payload
                {
                    return Some(serde_json::from_slice(&external.content).unwrap());
                }
            }
            None
        })
        .await;
        assert_eq!(
            content["trust"]["Linked"]["principal"],
            s.bob.principal.to_string()
        );
        let command = s
            .slack_command_in("U-bob", "/deploy", "prod", "U-bob")
            .await;
        s.bridge
            .ingest_event(&held, Inbound::Event(command), &NoFiles, &*s.m)
            .await
            .unwrap();
        until(&s.member.endpoint, || async {
            dialogue::read_all(&s.member.endpoint, pair, rtk_types::Seq(0))
                .await
                .unwrap()
                .into_iter()
                .find_map(|(_, item)| match item {
                    Some(Dialogue::OperationProposal {
                        proposal,
                        approvers,
                        ..
                    }) => {
                        assert_eq!(proposal.principal, s.bob.principal);
                        assert!(approvers.is_empty());
                        Some(())
                    }
                    _ => None,
                })
        })
        .await;
    });
}

#[test]
fn dialogue_serves_a_pair_from_before_pair_origin() {
    world::on_large_stack(|| async {
        let _serial = SERIAL.lock().await;
        let s = Scenario::new().await;
        let (pair, id) = linked_pair(&s).await;
        let db =
            rtk_store::EndpointStore::open(s._dir.path().join("bridge-role/bridge.db")).unwrap();
        let key = rtk_codec::to_vec(&("rtk-bridges", "pair-origin", pair)).unwrap();
        let held = s.bridge.registration(id).await.unwrap();
        // A broken notice lookup and an older store with no lookup record
        // must both allow the next member request to reach its answer.
        for broken in [false, true] {
            db.with_txn(|tx| {
                let sql = if broken {
                    "INSERT INTO endpoint_kv(key,value) VALUES(?1,X'00')"
                } else {
                    "DELETE FROM endpoint_kv WHERE key=?1"
                };
                assert_eq!(tx.execute(sql, [&key]).unwrap(), 1);
                Ok(())
            })
            .unwrap();
            let request = principal::unlink(
                &s.alice.endpoint,
                &s.a,
                pair,
                id,
                account_of("U-alice"),
                s.alice.principal,
            )
            .await
            .unwrap();
            until(&s.member.endpoint, || async {
                s.bridge.serve_dialogue(&held).await.unwrap();
                dialogue::read_all(&s.member.endpoint, pair, rtk_types::Seq(0))
                    .await
                    .unwrap()
                    .into_iter()
                    .find_map(|(_, item)| match item {
                        Some(Dialogue::LinkResult {
                            confirmation,
                            outcome: None,
                            ..
                        }) if confirmation == request => Some(()),
                        _ => None,
                    })
            })
            .await;
        }
    });
}
