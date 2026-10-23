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
        assert_eq!(operation_descriptors(platform).unwrap().len(), 3);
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
    let report = s.bridge.mirror_pass(&registration).await.unwrap();
    assert_eq!(
        report,
        MirrorReport {
            posted: 1,
            ..Default::default()
        }
    );
    assert_eq!(s.texts(), ["release notes are ready"]);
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
            envelopes: Vec::new(),
            policy: vec![1, 2, 3],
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
    let report = s.bridge.mirror_pass(&registration).await.unwrap();
    assert_eq!((report.posted, report.withheld), (0, 1), "{report:?}");
    let texts = s.texts();
    assert_eq!(texts.len(), 1);
    assert!(
        texts[0].starts_with(rtk_bridges::outbound::SECRET_PLACEHOLDER),
        "{texts:?}"
    );
    assert!(texts[0].contains("ratatoskr:loc/"));
    let wire = String::from_utf8_lossy(&s.fake.bodies()[0]).into_owned();
    assert!(!wire.contains("production deploy token"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn burning_a_mirrored_message_requests_deletion_with_the_platforms_own_post_id() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let registration = s.adopted().await;
    s.opts_in(&s.alice, &s.a).await;
    let message = s.says(&s.alice, &s.a, "short-lived thought").await;
    assert_eq!(s.bridge.mirror_pass(&registration).await.unwrap().posted, 1);
    let request = s.alice.endpoint.request_burn(message).await.unwrap();
    s.a.burn(request).await.unwrap();
    sdk::eventually(&s.member.endpoint, || async {
        s.member.endpoint.message_facts(message).await.is_err()
    })
    .await;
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
    while posted < 129 {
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
        expires: s.world.pki.now().saturating_add(DurationMs::from_hours(4)),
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
        expires: s.world.pki.now().saturating_add(DurationMs::from_hours(4)),
    };
    let refused = attach::check(&s.alice.endpoint, &plan).await;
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
    )
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delegate_holding_only_the_attach_right_declares_without_administering() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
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
        expires: s.world.pki.now().saturating_add(DurationMs::from_hours(4)),
    };
    sdk::eventually(&s.carol.endpoint, || async {
        attach::check(&s.carol.endpoint, &plan).await.is_ok()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_sealed_mode_is_refused_as_absent_where_no_bound_key_can_be_verified() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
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
        expires: s.world.pki.now().saturating_add(DurationMs::from_hours(4)),
    };
    assert!(
        attach::check(&s.alice.endpoint, &plan(BridgeMode::Mirror))
            .await
            .is_ok()
    );
    let refused = attach::check(&s.alice.endpoint, &plan(BridgeMode::RelaySealed)).await;
    assert!(
        matches!(
            refused,
            Err(rtk_bridges::Error(rtk_types::Outcome::CapabilityAbsent))
        ),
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
        s.world.pki.now(),
    )
    .await;
    assert!(matches!(
        refused,
        Err(rtk_bridges::Error(rtk_types::Outcome::CapabilityAbsent))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_admission_handoff_belongs_to_the_registrant_and_the_named_bridge_alone() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let registration = s.adopted().await;
    // Admitted once: a repeated pass finds nothing left to admit.
    assert!(
        attach::admit_offers(&s.alice.endpoint, &s.a, &s.attacher_store, s.space)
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
    let resumed = s.bridge.mirror_pass(&registration).await.unwrap();
    assert_eq!(resumed.posted, 0, "{resumed:?}");
    assert_eq!(
        s.fake.count(),
        0,
        "a withdrawn opt-in is honored at the send"
    );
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
    s.says(&s.bob, &s.b, "only the named bridge sees this")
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
        s.a.wait_accepted(outbox, sdk::WAIT).await.unwrap();
    }
    Box::pin(s.admitted()).await;
    let listed = rtk_bridges::principal::attachments(&s.alice.endpoint, &s.a, s.space)
        .await
        .unwrap();
    assert_eq!(
        listed
            .iter()
            .map(|(attachment, live)| (attachment.declaration.registration, *live))
            .collect::<Vec<_>>(),
        [(s.id, true)]
    );
    // And the bridge adopts it from behind the same crowd.
    s.adopted().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attachment_approval_is_a_single_use_ceremony_that_a_shell_cannot_confirm() {
    use rtk_proto::{CeremonyConfirmation, CeremonyDecision, Signed};
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let approvals = rtk_bridges::attach::Approvals::new(s.attacher_store.clone());
    let plan = AttachPlan {
        registration: RegistrationId::from_bytes([77; 16]),
        space: s.space,
        bridge: s.member.principal,
        platform: Platform::Slack,
        mode: BridgeMode::Mirror,
        operator: OPERATOR.into(),
        infrastructure: "Acme Cloud".into(),
        stance: Platform::Slack.outbound_kind().default_stance(),
        expires: s.world.pki.now().saturating_add(DurationMs::from_hours(4)),
    };
    let proposal = approvals
        .propose(
            plan.clone(),
            s.alice.principal,
            s.world.pki.now(),
            &mut rtk_crypto::OsRng,
        )
        .await
        .unwrap();
    // The ceremony text names the platform, the operator, and what the platform keeps.
    let rendered = rtk_bridges::identity::render(&proposal).unwrap();
    assert!(rendered.contains("Slack: this platform keeps what it receives."));
    assert!(rendered.contains(OPERATOR));
    let confirmation = |channel| {
        let key = rtk_crypto::KeyStore::signing_key(&*s.alice.keystore, rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap();
        Signed::sign(
            CeremonyConfirmation {
                proposal: proposal.id,
                class: proposal.class,
                decision: CeremonyDecision::Confirm,
                rendered: rtk_proto::rendered_digest(&proposal, &rendered).unwrap(),
                channel,
                device: s.alice.device,
                confirmed_at: s.alice.endpoint.now(),
            },
            &key,
        )
        .unwrap()
    };
    let (key, valid_until) = s
        .alice
        .endpoint
        .principal_device(s.alice.principal, s.alice.device)
        .await
        .unwrap();
    let device = rtk_bridges::identity::EnrolledDevice {
        principal: s.alice.principal,
        device: s.alice.device,
        key,
        valid_until,
    };
    // Nothing is attached until a device confirms.
    assert_eq!(
        approvals
            .consume(proposal.id, s.alice.principal, s.world.pki.now())
            .await
            .unwrap_err()
            .0,
        rtk_types::Outcome::CeremonyRequired
    );
    assert_eq!(
        approvals
            .confirm(
                proposal.id,
                Some(&confirmation(rtk_proto::CeremonyChannel::SharedShell)),
                &device,
                s.alice.endpoint.now(),
            )
            .await
            .unwrap_err()
            .0,
        rtk_types::Outcome::SeparationRequired
    );
    approvals
        .confirm(
            proposal.id,
            Some(&confirmation(rtk_proto::CeremonyChannel::SeparateDevice)),
            &device,
            s.alice.endpoint.now(),
        )
        .await
        .unwrap();
    // Only the approving principal consumes it, and only once.
    assert_eq!(
        approvals
            .consume(proposal.id, s.bob.principal, s.world.pki.now())
            .await
            .unwrap_err()
            .0,
        rtk_types::Outcome::PolicyDenied
    );
    assert_eq!(
        approvals
            .consume(proposal.id, s.alice.principal, s.world.pki.now())
            .await
            .unwrap(),
        plan
    );
    assert_eq!(
        approvals
            .consume(proposal.id, s.alice.principal, s.world.pki.now())
            .await
            .unwrap_err()
            .0,
        rtk_types::Outcome::PolicyDenied
    );
}
