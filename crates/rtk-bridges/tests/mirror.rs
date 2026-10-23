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
use platform::{FakeTransport, HttpsFake};
use rtk_bridges::{
    Platform,
    attach::{self, AttachPlan},
    bridge::{Adoption, Bridge, Provision},
    mirror::MirrorReport,
    outbound::operation_descriptors,
    platform::{Milestone, Milestones, Stage},
    registration::{Local, Registration},
    store::BridgeStore,
};
use rtk_proto::{
    BridgeMode, BridgeTarget, ConsentAction, ConsentDecision, ConsentRule, ConsentScope,
    ConsentSubject, DerivativePolicy, DerivativeValue, PrincipalKind,
};
use rtk_sdk::{BridgeCandidate, BrokerClient};
use rtk_types::HasOutcome as _;
use rtk_types::{
    DurationMs, KeyCustody, MessageRef, RegistrationId, SecretHandleId, SpaceId, Timestamp,
};
use rtk_webhooks::workers::{WorkerLimits, Workers};
use std::{collections::BTreeSet, sync::Arc};

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const OPERATOR: &str = "Acme Bridges";

fn milestones() -> Milestones {
    let mut milestones = Milestones::default();
    for stage in [Stage::NotifyEgress, Stage::IngestMirror] {
        for platform in Platform::ORDER {
            milestones
                .record(Milestone {
                    platform,
                    stage,
                    test_record: "test fixture: public-interface conformance".into(),
                    at: Timestamp::from_millis(0),
                })
                .unwrap();
        }
    }
    milestones
}
fn workers() -> Workers {
    Workers::new(WorkerLimits {
        total: 8,
        per_sink: 1,
        per_registrant: 2,
        max_sinks: 8,
        requests_per_minute: 100,
        breaker_failures: 2,
        breaker_cooldown: DurationMs::from_secs(10),
    })
    .unwrap()
}
fn opt_in() -> ConsentRule {
    ConsentRule::new(
        ConsentSubject::ViaBridge,
        ConsentAction::Derivatives,
        ConsentDecision::Allow,
        None,
        ConsentScope::Global,
        Some(Timestamp::from_millis(
            rtk_env::SystemClock.now().as_millis() + DurationMs::from_days(20).as_millis(),
        )),
        false,
        Some(BridgeTarget::Platform {
            platform: "slack".into(),
            operator: OPERATOR.into(),
        }),
        None,
    )
    .unwrap()
}
use rtk_env::Clock as _;

/// The member's confirmation that the space now includes `added`, as the human sees it.
async fn acknowledge_growth(member: &sdk::Member, space: SpaceId, added: rtk_types::PrincipalId) {
    sdk::eventually(&member.endpoint, || async {
        member
            .endpoint
            .membership_changes(space)
            .await
            .is_ok_and(|changes| {
                changes
                    .added
                    .iter()
                    .any(|certificate| certificate.principal == added)
            })
    })
    .await;
    let changes = member.endpoint.membership_changes(space).await.unwrap();
    let Some(proposal) = changes.proposal else {
        return;
    };
    let key = rtk_crypto::KeyStore::signing_key(&*member.keystore, rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let confirmation = rtk_proto::Signed::sign(
        rtk_proto::CeremonyConfirmation {
            proposal: proposal.id,
            class: rtk_proto::CeremonyClass::DestinationGrowth,
            decision: rtk_proto::CeremonyDecision::Confirm,
            rendered: rtk_proto::rendered_digest(&proposal, &changes.rendered).unwrap(),
            channel: rtk_proto::CeremonyChannel::SeparateDevice,
            device: member.device,
            confirmed_at: member.endpoint.now(),
        },
        &key,
    )
    .unwrap();
    member
        .endpoint
        .acknowledge_membership(space, Some(confirmation))
        .await
        .unwrap();
}

struct Scenario {
    world: deployment::Deployment,
    alice: sdk::Member,
    bob: sdk::Member,
    carol: sdk::Member,
    member: sdk::Member,
    a: Arc<BrokerClient>,
    b: Arc<BrokerClient>,
    c: Arc<BrokerClient>,
    space: SpaceId,
    id: RegistrationId,
    fake: HttpsFake,
    bridge: Bridge<FakeTransport>,
    store: BridgeStore,
    attacher: Registration,
    attacher_store: BridgeStore,
    _dirs: Vec<tempfile::TempDir>,
}
impl Scenario {
    /// Alice (owner) attaches the bridge; Bob has opted in; Carol has not.
    async fn new() -> Self {
        let world = deployment::Deployment::start().await;
        let pki = &world.pki;
        let alice = {
            let member = enrollment::enroll_with(
                pki,
                9201,
                PrincipalKind::Human,
                KeyCustody::PrincipalHeld,
                vec![opt_in()],
            )
            .await;
            world.register(&member).await;
            member
        };
        let bob = {
            let member = enrollment::enroll_with(
                pki,
                9202,
                PrincipalKind::Human,
                KeyCustody::PrincipalHeld,
                vec![opt_in()],
            )
            .await;
            world.register(&member).await;
            member
        };
        let carol = world
            .member(9203, PrincipalKind::Human, KeyCustody::PrincipalHeld)
            .await;
        let member = world
            .member(
                9204,
                PrincipalKind::Service,
                KeyCustody::OperatedBy(OPERATOR.parse().unwrap()),
            )
            .await;
        for (x, y) in [
            (&alice, &bob),
            (&alice, &carol),
            (&alice, &member),
            (&bob, &carol),
            (&bob, &member),
            (&carol, &member),
        ] {
            sdk::introduce(x, y).await;
        }
        let a = world.client(&alice).await;
        let b = world.client(&bob).await;
        let c = world.client(&carol).await;
        let m = world.client(&member).await;
        let space = alice
            .endpoint
            .create_space(
                pki.template(rtk_policy::SpaceTemplate::Team),
                rtk_sdk::SpaceKind::Group,
            )
            .await
            .unwrap();
        world.publish(&alice, &a, space).await;
        for (client, joiner) in [(&b, &bob), (&c, &carol)] {
            client.flush();
            world.join(&alice, &a, joiner, space).await;
        }
        // The bridge's own ledger space carries its post requests and attempts.
        let carrier = member
            .endpoint
            .create_space(
                pki.template(rtk_policy::SpaceTemplate::Team),
                rtk_sdk::SpaceKind::Group,
            )
            .await
            .unwrap();
        world.publish(&member, &m, carrier).await;
        let transport_ca = rtk_testkit::TestCa::new();
        let fake = HttpsFake::start(&transport_ca).await;
        let bridge_dir = tempfile::tempdir().unwrap();
        let store = BridgeStore::new(
            rtk_store::EndpointStore::open(bridge_dir.path().join("bridge.db")).unwrap(),
            pki.pool.clone(),
        );
        let bridge = Bridge::new(
            member.endpoint.clone(),
            m.clone(),
            store.clone(),
            carrier,
            Provision {
                platform: Platform::Slack,
                local: Local {
                    credential: SecretHandleId::from_bytes([8; 16]),
                    namespace: "team".into(),
                    target: "channel".into(),
                },
                private_repository: false,
            },
            FakeTransport::new(&transport_ca, &fake, pki, member.endpoint.clone()),
            workers(),
            Arc::new(rtk_env::SystemClock),
            Arc::new(rtk_crypto::SigningKey::generate(
                &mut rtk_crypto::SeededRng::from_u64(77),
                rtk_crypto::KeyClass::Device,
            )),
            milestones(),
        );
        let attacher_dir = tempfile::tempdir().unwrap();
        let attacher_store = BridgeStore::new(
            rtk_store::EndpointStore::open(attacher_dir.path().join("attacher.db")).unwrap(),
            pki.pool.clone(),
        );
        let id = RegistrationId::from_bytes([31; 16]);
        let plan = AttachPlan {
            registration: id,
            space,
            bridge: member.principal,
            platform: Platform::Slack,
            mode: BridgeMode::Mirror,
            operator: OPERATOR.into(),
            infrastructure: "Acme Cloud".into(),
            stance: Platform::Slack.outbound_kind().default_stance(),
            expires: pki.now().saturating_add(DurationMs::from_hours(4)),
        };
        // Attaching is a floor right the template does not hand out; the policy issuer grants it.
        let mut rights = alice
            .endpoint
            .authority_view(space, alice.principal)
            .await
            .unwrap()
            .rights;
        rights.insert(rtk_policy::Right::new("bridge:attach").unwrap());
        let granted = alice
            .endpoint
            .publish_authority(
                space,
                alice.principal,
                rtk_sdk::AuthorityRules {
                    rights: Some(rights),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        a.wait_accepted(granted, sdk::WAIT).await.unwrap();
        alice
            .endpoint
            .publish_managed_policy(&a, space)
            .await
            .unwrap();
        let generation = alice
            .endpoint
            .space_info(space)
            .await
            .unwrap()
            .policy_generation;
        for peer in [&bob, &carol] {
            sdk::eventually(&peer.endpoint, || async {
                peer.endpoint
                    .space_info(space)
                    .await
                    .is_ok_and(|info| info.policy_generation == generation)
            })
            .await;
        }
        let attacher = attach::begin(
            &alice.endpoint,
            &a,
            attacher_store.clone(),
            &milestones(),
            &plan,
            pki.now(),
        )
        .await
        .unwrap();
        // The invitation and the bridge's consent cross the broker; the bridge is not yet a
        // member and the operator names the space it serves.
        attach::invite(&alice.endpoint, &a, &attacher)
            .await
            .unwrap();
        assert_eq!(bridge.serve_handoffs(space).await.unwrap().answered, [id]);
        assert_eq!(
            attach::admit_offers(&alice.endpoint, &a, &attacher_store, space)
                .await
                .unwrap(),
            [id]
        );
        assert!(bridge.serve_handoffs(space).await.unwrap().joined);
        // The pre-send rule: each human confirms, on a separate device, that what they send
        // now also reaches a bridge operated by a third party (PRD §4.3, §20.1).
        for human in [&bob, &carol] {
            acknowledge_growth(human, space, member.principal).await;
        }
        attach::publish(&alice.endpoint, &a, &attacher)
            .await
            .unwrap();
        Self {
            world,
            alice,
            bob,
            carol,
            member,
            a,
            b,
            c,
            space,
            id,
            fake,
            bridge,
            store,
            attacher,
            attacher_store,
            _dirs: vec![bridge_dir, attacher_dir],
        }
    }
    /// The bridge reads the declaration from the space and takes the attachment.
    async fn adopted(&self) -> Registration {
        let verdicts = std::sync::Mutex::new(Vec::new());
        let member = &self.member;
        sdk::eventually(&member.endpoint, || async {
            let found = self.bridge.adopt().await.unwrap();
            let mut all = verdicts.lock().unwrap();
            all.extend(found);
            !all.is_empty()
        })
        .await;
        let verdicts = verdicts.into_inner().unwrap();
        assert_eq!(verdicts, [Adoption::Adopted(self.id)]);
        self.bridge.registration(self.id).await.unwrap()
    }
    fn candidate(&self) -> BridgeCandidate {
        BridgeCandidate {
            registration: self.id,
            platform: "slack".into(),
            operator: OPERATOR.into(),
        }
    }
    /// The author publishes the projection that carries their bridge opt-in, and the bridge
    /// holds it.
    async fn opts_in(&self, author: &sdk::Member, client: &BrokerClient) {
        let outbox = author
            .endpoint
            .publish_derivative_consent_for_bridges(
                self.space,
                DerivativeValue::Allow,
                vec![self.candidate()],
            )
            .await
            .unwrap();
        client.wait_accepted(outbox, sdk::WAIT).await.unwrap();
        let (who, id) = (author.principal, self.id);
        sdk::eventually(&self.member.endpoint, || async {
            self.member
                .endpoint
                .consent_projections(self.space, [who].into())
                .await
                .is_ok_and(|projections| {
                    projections
                        .fresh(
                            who,
                            self.space,
                            self.world.pki.now(),
                            rtk_types::defaults::CONSENT_FRESHNESS,
                        )
                        .is_some_and(|p| p.bridge_attachments.contains(&id))
                })
        })
        .await;
    }
    async fn bob_opts_in(&self) {
        self.opts_in(&self.bob, &self.b).await;
    }
    async fn says(&self, who: &sdk::Member, client: &BrokerClient, text: &str) -> MessageRef {
        let thread = who
            .endpoint
            .space_info(self.space)
            .await
            .unwrap()
            .main_thread;
        let mut compose = rtk_sdk::Compose::new(
            self.space,
            thread,
            rtk_proto::Payload::Text(rtk_proto::TextPayload {
                text: text.into(),
                supersedes: None,
            }),
        );
        compose.derivative_policy = DerivativePolicy {
            cross_post: DerivativeValue::Allow,
            bridge_platforms: BTreeSet::from(["slack".to_owned()]),
            ..Default::default()
        };
        let id = who.endpoint.send(compose).await.unwrap();
        let seq = client.wait_accepted(id, sdk::WAIT).await.unwrap();
        let reference = who
            .endpoint
            .history(self.space)
            .await
            .unwrap()
            .iter()
            .find(|row| row.message.seq == seq)
            .map(|row| row.message)
            .unwrap();
        sdk::eventually(&self.member.endpoint, || async {
            self.member.endpoint.message_facts(reference).await.is_ok()
        })
        .await;
        reference
    }
    fn texts(&self) -> Vec<String> {
        self.fake
            .seen
            .lock()
            .unwrap()
            .iter()
            .filter(|seen| seen.path == "/api/chat.postMessage")
            .map(|seen| {
                let json: serde_json::Value = serde_json::from_slice(&seen.body).unwrap();
                json["text"].as_str().unwrap().to_owned()
            })
            .collect()
    }
}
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
