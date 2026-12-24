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
use world::{NoFiles, SERIAL, Scenario, account_of, until};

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
    let s = Scenario::new().await;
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
            .contains("The bridge operator and slack read everything here."),
        "{}",
        info.label_text
    );
    assert!(!info.label_text.to_lowercase().contains("direct"));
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
    let outbox = s
        .bob
        .endpoint
        .sync_bridge_consent(
            pair,
            vec![rtk_sdk::BridgeCandidate {
                registration: pair_registration.config().id,
                platform: "slack".into(),
                operator: world::OPERATOR.into(),
            }],
        )
        .await
        .unwrap()
        .expect("the opt-in is published");
    s.b.wait_accepted(outbox, sdk::WAIT).await.unwrap();
    let thread = s.bob.endpoint.space_info(pair).await.unwrap().main_thread;
    let mut compose = rtk_sdk::Compose::new(
        pair,
        thread,
        rtk_proto::Payload::Text(rtk_proto::TextPayload {
            text: "hello Dan".into(),
            supersedes: None,
        }),
    );
    compose.derivative_policy = rtk_proto::DerivativePolicy {
        cross_post: rtk_proto::DerivativeValue::Allow,
        bridge_platforms: ["slack".to_owned()].into(),
        ..Default::default()
    };
    let sent = s.bob.endpoint.send(compose).await.unwrap();
    s.b.wait_accepted(sent, sdk::WAIT).await.unwrap();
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
}

/// A pair with Bob that Dan started.
async fn started(
    s: &Scenario,
) -> (
    rtk_types::RegistrationId,
    rtk_types::SpaceId,
    rtk_proto::Signed<rtk_sdk::Invitation>,
) {
    let registration = s.adopted().await;
    let bridge = s.member.principal;
    let template = s.world.pki.template(SpaceTemplate::Team);
    s.bridge
        .start_talking(&registration, dan(), s.bob.principal, template, false)
        .await
        .unwrap();
    until(&s.bob.endpoint, || async {
        principal::pair_invitations(&s.bob.endpoint, s.space, bridge)
            .await
            .unwrap()
            .into_iter()
            .next()
    })
    .await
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
        let report = s.bridge.serve_dialogue(&registration).await.unwrap();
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
/// How often Dan was told that Bob cannot be reached.
fn told_unreachable(s: &Scenario) -> usize {
    let seen = s.fake.seen.lock().unwrap();
    seen.iter()
        .filter_map(|seen| serde_json::from_slice::<serde_json::Value>(&seen.body).ok())
        .filter(|body| body["text"] == UNREACHABLE)
        .count()
}

/// The bridge judges nobody by terms of the pair it is itself about to replace. The counterpart's
/// consent waits until that change is through and then brings them in, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_counterparts_consent_waits_for_the_bridges_own_change_of_the_pair() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let (id, pair, invitation) = started(&s).await;
    // The bridge changes the pair's terms, and the change is on its way when the consent comes.
    s.world.held.send_replace(Some(pair));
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
    s.world.held.send_replace(None);
    s.m.wait_accepted(changed, sdk::WAIT).await.unwrap();
    assert_eq!(settles(&s).await, []);
    is_in(&s, &s.bob, pair).await;
    // It was used once, and nothing of it is left to serve.
    let registration = s.bridge.registration(s.id).await.unwrap();
    let after = s.bridge.serve_dialogue(&registration).await.unwrap();
    assert_eq!((after.refused, after.waiting), (vec![], vec![]));
    assert_eq!(told_unreachable(&s), 0);
}

/// An admission the broker does not answer in time holds up nobody else, and nobody can end it with
/// an invitation of their own making. Once the answer is there the counterpart is in all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_counterpart_is_in_after_a_late_answer_and_holds_up_nobody_until_then() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let (id, pair, invitation) = started(&s).await;
    let offer = consent(&s.bob, invitation).await;
    // The broker takes the admission, and the bridge does not hear of it in time.
    s.world.held.send_replace(Some(pair));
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
    s.world.held.send_replace(None);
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
    let (id, pair, invitation) = started(&s).await;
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

/// A kept consent ends with its invitation, and with a decline that follows it. Dan is told that Bob
/// cannot be reached, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kept_consent_ends_with_its_invitation_or_a_decline() {
    let _serial = SERIAL.lock().await;
    for declines in [false, true] {
        let mut s = Scenario::new().await;
        let second = unlisted(&mut s).await;
        let (id, pair, invitation) = started(&s).await;
        let offer = consent(&second, invitation).await;
        principal::send_pair_offer(&s.bob.endpoint, &s.b, s.space, id, pair, offer)
            .await
            .unwrap();
        let request = carol_asks(&s).await;
        let (_, waiting) = serves_carol(&s, request).await;
        assert_eq!(waiting, [Outcome::PolicyInputStale]);
        assert_eq!(told_unreachable(&s), 0);
        let ended = if declines {
            let declined = Dialogue::PairDeclined {
                registration: id,
                space: pair,
            };
            let said = dialogue::send(&s.bob.endpoint, &s.b, s.space, &declined);
            said.await.unwrap();
            vec![]
        } else {
            let ended = s.member.endpoint.end_invitations(pair, s.bob.principal);
            ended.await.unwrap();
            vec![Outcome::NotAdmitted]
        };
        assert_eq!(settles(&s).await, ended);
        assert_eq!(told_unreachable(&s), 1);
        // The device is listed now, and that changes nothing any more.
        lists(&s, &second).await;
        assert_eq!(settles(&s).await, []);
        let members = s.member.endpoint.space_info(pair).await.unwrap().members;
        assert_eq!(members, [s.member.principal].into());
        assert_eq!(told_unreachable(&s), 1);
    }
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
