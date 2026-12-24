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
    dialogue::NATIVE_OFFER,
    identity::{Account, StartOffer},
    inbound::Inbound,
    outbound::operation_descriptors,
    principal::{self, PairAnswer},
};
use rtk_policy::SpaceTemplate;
use rtk_types::{ConfidentialityLabel, HasOutcome as _, Outcome};
use world::{NoFiles, SERIAL, Scenario, until};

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
