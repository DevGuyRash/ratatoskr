#![cfg(all(feature = "email", feature = "slack", feature = "github"))]
//! The space's approval of a bridge attachment (PRD §17.6, §6.9): a standing-scope approval
//! decided in a ceremony by as many distinct named approvers as the policy requires, bound to the
//! policy generation and the exact words approved, revocable until the attachment is declared, and
//! judged again by the bridge before it carries anything.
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
    bridge::Adoption,
    registration::Registration,
    store::BridgeStore,
};
use rtk_proto::CeremonyChannel;
use rtk_types::{DurationMs, HasOutcome as _, MessageRef, Outcome, RegistrationId};
use std::sync::Arc;
// The support modules reach the descriptors of every platform through this crate's root.
#[allow(unused_imports)]
use rtk_bridges::outbound::operation_descriptors;
use world::{Base, OffsetClock, SERIAL, Scenario, Terms, milestones};

/// Alice tries to attach `plan` now, on a store of her own.
async fn begin(
    base: &Base,
    plan: &AttachPlan,
) -> Result<(Registration, tempfile::TempDir), rtk_bridges::Error> {
    begin_as(base, &base.alice, &base.a, plan).await
}
async fn begin_as(
    base: &Base,
    who: &sdk::Member,
    client: &rtk_sdk::BrokerClient,
    plan: &AttachPlan,
) -> Result<(Registration, tempfile::TempDir), rtk_bridges::Error> {
    let dir = tempfile::tempdir().unwrap();
    let store = BridgeStore::new(
        rtk_store::EndpointStore::open(dir.path().join("attacher.db")).unwrap(),
        base.world.pki.pool.clone(),
    );
    attach::begin(
        &who.endpoint,
        client,
        store,
        &milestones(),
        plan,
        None,
        base.world.pki.now(),
    )
    .await
    .map(|registration| (registration, dir))
}
async fn refused(base: &Base, plan: &AttachPlan) -> Outcome {
    match begin(base, plan).await {
        Ok(_) => panic!("the attachment should have been refused"),
        Err(error) => error.0,
    }
}
fn id(byte: u8) -> RegistrationId {
    RegistrationId::from_bytes([byte; 16])
}
/// Wait until `plan` is refused for `outcome`, as policy, rights and revocations reach Alice.
async fn refused_for(base: &Base, plan: &AttachPlan, outcome: Outcome) {
    sdk::eventually(&base.alice.endpoint, || async {
        matches!(
            attach::approval(&base.alice.endpoint, plan).await,
            Err(rtk_bridges::Error(found)) if found == outcome
        )
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_ceremony_names_the_standing_scope_and_a_shell_cannot_confirm_it() {
    let _serial = SERIAL.lock().await;
    let b = Base::build(Arc::new(rtk_env::SystemClock)).await;
    let plan = b.plan(id(61), 4);
    // Nobody has decided, so nothing is attached.
    assert_eq!(refused(&b, &plan).await, Outcome::CeremonyRequired);
    let attachment = b.ask(&plan).await;
    let (proposal, rendered) = b.propose(&b.bob, &attachment).await;
    // The approver sees the platform, who operates it, what it keeps, and the standing scope:
    // the selector, the bound on its reach and when it ends (PRD §6.9, §17.6).
    let text = &rendered.text;
    for expected in [
        "Platform: Slack",
        world::OPERATOR,
        "Acme Cloud",
        "Slack: this platform keeps what it receives.",
        "Approves future deliveries matching",
        "carried by bridge",
        &plan.expires.as_millis().to_string(),
        "at most 100000 messages",
        "it does not opt any author in",
    ] {
        assert!(text.contains(expected), "{expected:?} missing from {text}");
    }
    // A shell is not a separated channel, so it decides nothing.
    let shell = b
        .confirm(&b.bob, proposal, &rendered, CeremonyChannel::SharedShell)
        .await
        .unwrap_err();
    assert_eq!(shell.outcome(), Outcome::SeparationRequired);
    assert_eq!(refused(&b, &plan).await, Outcome::CeremonyRequired);
    b.confirm(&b.bob, proposal, &rendered, CeremonyChannel::SeparateDevice)
        .await
        .unwrap();
    b.approved(&plan).await;
    // The approval is for exactly the words it showed.
    let other = AttachPlan {
        operator: "Another Operator".into(),
        ..plan.clone()
    };
    assert_eq!(refused(&b, &other).await, Outcome::PolicyDenied);
    let wider = AttachPlan {
        reach_bound: plan.reach_bound * 2,
        ..plan.clone()
    };
    assert_eq!(
        refused(&b, &wider).await,
        Outcome::PolicyDenied,
        "a wider reach than the approvers saw is not approved"
    );
    begin(&b, &plan).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attachment_waits_for_as_many_distinct_approvers_as_the_policy_names() {
    let _serial = SERIAL.lock().await;
    let b = Base::build(Arc::new(rtk_env::SystemClock)).await;
    b.set_threshold(2).await;
    let plan = b.plan(id(62), 4);
    let attachment = b.ask(&plan).await;
    // The attacher's own approval never counts: approval is required on top of the right to
    // attach (PRD §17.6, §6.9).
    b.decide(&b.alice, &attachment).await;
    b.decide(&b.bob, &attachment).await;
    refused_for(&b, &plan, Outcome::PolicyDenied).await;
    assert_eq!(
        refused(&b, &plan).await,
        Outcome::PolicyDenied,
        "Alice, who attaches, and Bob are one approver of the two the policy names"
    );
    // The same person deciding again is one principal, not two.
    b.decide(&b.bob, &attachment).await;
    assert_eq!(refused(&b, &plan).await, Outcome::PolicyDenied);
    b.decide(&b.carol, &attachment).await;
    b.approved(&plan).await;
    begin(&b, &plan).await.unwrap();
}

/// A service is held to a bridge's limit before it is attached anywhere, and an agent once it is attached.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_service_or_an_attached_agent_does_not_fill_a_persons_airlock_with_groups() {
    let _serial = SERIAL.lock().await;
    let b = Base::build(Arc::new(rtk_env::SystemClock)).await;
    let (agent, _client) = b.admits_agent(9401).await;
    let pki = &b.world.pki;
    world::is_asked(&b.carol, pki).await;
    sdk::introduce(&b.member, &b.carol).await;
    let held = async |host, count| world::group_invitations_held(host, &b.carol, pki, count).await;
    assert_eq!(held(&b.member, 17).await, 16);
    assert_eq!(held(&agent, 17).await, 17, "it is no bridge yet");
    let plan = AttachPlan {
        bridge: agent.principal,
        ..b.plan(id(63), 4)
    };
    let attachment = b.ask(&plan).await;
    b.decide(&b.bob, &attachment).await;
    b.approved(&plan).await;
    let (registration, _dir) = begin(&b, &plan).await.unwrap();
    let said = attach::announce(&b.alice.endpoint, &registration).await;
    b.a.wait_accepted(said.unwrap(), sdk::WAIT).await.unwrap();
    sdk::eventually(&b.carol.endpoint, || async {
        let held = b.carol.endpoint.bridge_attachments(b.space).await;
        held.unwrap().len() == 1
    })
    .await;
    assert_eq!(held(&agent, 1).await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_bridge_judges_every_approval_the_policy_requires_before_it_carries_anything() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::with_terms(
        Arc::new(rtk_env::SystemClock),
        Platform::Slack,
        Terms {
            threshold: 2,
            ..Terms::default()
        },
    )
    .await;
    let registration = s.adopted().await;
    s.bob_opts_in().await;
    s.says(&s.bob, &s.b, "approved by two").await;
    assert_eq!(s.bridge.mirror_pass(&registration).await.unwrap().posted, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_initiator_who_may_not_approve_attaches_on_the_approval_of_those_who_may() {
    let _serial = SERIAL.lock().await;
    let b = Base::build(Arc::new(rtk_env::SystemClock)).await;
    // Carol may attach bridges and may not approve anything.
    b.grant(&b.carol, |rights| {
        rights.retain(|right| right.as_str() != "approval:sign");
        rights.insert(rtk_policy::Right::new("bridge:attach").unwrap());
    })
    .await;
    let plan = b.plan(id(63), 4);
    let attachment = plan.attachment(b.carol.principal, b.carol.device).unwrap();
    let request = b
        .carol
        .endpoint
        .bridge_attach_request(plan.space, &attachment)
        .await
        .unwrap();
    let ask = b
        .carol
        .endpoint
        .request_approval(request.clone())
        .await
        .unwrap();
    b.c.wait_accepted(ask, sdk::WAIT).await.unwrap();
    // Her own endpoint will not sign an approval for her.
    let own = b
        .carol
        .endpoint
        .approve(
            request,
            rtk_proto::ApprovalDecision::Approve,
            b.carol
                .endpoint
                .now()
                .saturating_add(DurationMs::from_mins(10)),
        )
        .await
        .unwrap_err();
    assert_eq!(own.outcome(), Outcome::PolicyDenied);
    // Bob is asked. She, who asks and may not approve, is not.
    let asked = world::until(&b.bob.endpoint, || async {
        let asks = b.bob.endpoint.approval_asks(b.space).await.ok()?;
        (!asks.is_empty()).then_some(asks)
    })
    .await;
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].requester, b.carol.principal);
    assert!(
        b.carol
            .endpoint
            .approval_asks(b.space)
            .await
            .unwrap()
            .is_empty()
    );
    let carol_holds = |plan: &AttachPlan| {
        let plan = plan.clone();
        let b = &b;
        async move { attach::approval(&b.carol.endpoint, &plan).await }
    };
    assert_eq!(
        carol_holds(&plan).await.unwrap_err().0,
        Outcome::CeremonyRequired
    );
    // Alice may, and her approval is what attaches it, from Carol's endpoint.
    b.decide(&b.bob, &attachment).await;
    sdk::eventually(&b.carol.endpoint, || async {
        carol_holds(&plan).await.is_ok()
    })
    .await;
    begin_as(&b, &b.carol, &b.c, &plan).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approver_whose_right_was_withdrawn_before_the_commit_point_no_longer_counts() {
    let _serial = SERIAL.lock().await;
    let b = Base::build(Arc::new(rtk_env::SystemClock)).await;
    let plan = b.plan(id(64), 4);
    let attachment = b.ask(&plan).await;
    b.decide(&b.bob, &attachment).await;
    b.approved(&plan).await;
    b.grant(&b.bob, |rights| {
        rights.retain(|right| right.as_str() != "approval:sign");
    })
    .await;
    refused_for(&b, &plan, Outcome::PolicyDenied).await;
    assert_eq!(refused(&b, &plan).await, Outcome::PolicyDenied);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approval_withdrawn_before_the_commit_point_attaches_nothing_and_one_after_it_cannot_stop_it()
 {
    let _serial = SERIAL.lock().await;
    let b = Base::build(Arc::new(rtk_env::SystemClock)).await;
    // Bob decides, then changes his mind while nothing has been declared: it is withdrawn.
    let plan = b.plan(id(65), 4);
    let attachment = b.ask(&plan).await;
    let (_, given) = b.decide(&b.bob, &attachment).await;
    b.approved(&plan).await;
    assert!(revoke(&b.bob, &b.b, given).await, "withdrawn in time");
    refused_for(&b, &plan, Outcome::CeremonyRequired).await;
    assert_eq!(refused(&b, &plan).await, Outcome::CeremonyRequired);
    // And one declared on Bob's: his late revocation reaches Alice's endpoint and stops nothing.
    let plan = b.plan(id(67), 4);
    let attachment = b.ask(&plan).await;
    let (_, given) = b.decide(&b.bob, &attachment).await;
    b.approved(&plan).await;
    begin(&b, &plan).await.unwrap();
    revoke(&b.bob, &b.b, given).await;
    sdk::eventually(&b.alice.endpoint, || async {
        b.alice.endpoint.space_info(b.space).await.unwrap().cursor
            >= b.bob.endpoint.space_info(b.space).await.unwrap().cursor
    })
    .await;
    assert!(
        attach::approval(&b.alice.endpoint, &plan).await.is_ok(),
        "after the commit point a revocation cannot stop the operation"
    );
}

/// `approver` withdraws the approval `given`; whether it was in time.
async fn revoke(approver: &sdk::Member, client: &rtk_sdk::BrokerClient, given: MessageRef) -> bool {
    let withdrawn = std::sync::Mutex::new(None);
    sdk::eventually(&approver.endpoint, || async {
        match approver.endpoint.revoke_approval(given, client).await {
            Ok(in_time) => {
                *withdrawn.lock().unwrap() = Some(in_time);
                true
            }
            Err(_) => false,
        }
    })
    .await;
    withdrawn.lock().unwrap().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approval_given_under_an_earlier_policy_generation_attaches_nothing() {
    let _serial = SERIAL.lock().await;
    let b = Base::build(Arc::new(rtk_env::SystemClock)).await;
    let plan = b.plan(id(67), 4);
    let attachment = b.ask(&plan).await;
    b.decide(&b.bob, &attachment).await;
    b.approved(&plan).await;
    // The policy moves on before the commit point: what was approved was approved under another.
    b.set_threshold(1).await;
    refused_for(&b, &plan, Outcome::PolicyDenied).await;
    assert_eq!(refused(&b, &plan).await, Outcome::PolicyDenied);
    // Decided again under the generation in force, it attaches.
    b.decide(&b.bob, &attachment).await;
    b.approved(&plan).await;
    begin(&b, &plan).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approval_that_lapsed_or_cannot_be_checked_against_the_revocation_feed_attaches_nothing()
{
    let _serial = SERIAL.lock().await;
    let clock = OffsetClock::default();
    let b = Base::build(Arc::new(clock.clone())).await;
    let plan = b.plan(id(68), 4);
    let attachment = b.ask(&plan).await;
    b.decide(&b.bob, &attachment).await;
    b.approved(&plan).await;
    // Six minutes on, with no word from the revocation feed: an approver's standing cannot be
    // checked within its freshness bound, so the check fails closed (PRD §6.9).
    clock.advance(DurationMs::from_mins(6));
    assert_eq!(
        attach::approval(&b.alice.endpoint, &plan)
            .await
            .unwrap_err()
            .0,
        Outcome::PolicyDenied
    );
    // The feed speaks again and the approval, ten minutes long, is still in force.
    b.pass_time(&clock, DurationMs::from_secs(1)).await;
    b.approved(&plan).await;
    // Past its ten minutes it has lapsed, however fresh the feed.
    b.pass_time(&clock, DurationMs::from_mins(5)).await;
    assert_eq!(refused(&b, &plan).await, Outcome::PolicyDenied);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bridge_carries_nothing_the_space_did_not_approve() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::invited(Arc::new(rtk_env::SystemClock)).await;
    let (space, bridge) = (s.space, s.member.principal);
    // Everything but the announcement: the bridge answers, is admitted, joins, and is
    // acknowledged by the humans.
    assert_eq!(
        s.bridge.serve_handoffs(&s.served()).await.unwrap().answered,
        [s.id]
    );
    attach::admit_offers(&s.alice.endpoint, &s.a, None, &s.attacher_store, space)
        .await
        .unwrap();
    assert!(s.bridge.serve_handoffs(&s.served()).await.unwrap().joined);
    for human in [&s.bob, &s.carol] {
        world::acknowledge_growth(human, space, bridge).await;
    }
    world::review_destinations(&s.alice, space).await;
    let announce = |payload| async {
        let thread = s
            .alice
            .endpoint
            .space_info(space)
            .await
            .unwrap()
            .main_thread;
        let sent = s
            .alice
            .endpoint
            .send(rtk_sdk::Compose::new(
                space,
                thread,
                rtk_proto::Payload::Control(payload),
            ))
            .await
            .unwrap();
        // Every member judges it where it is sequenced, its sender among them.
        let refused = s.a.wait_accepted(sent, sdk::WAIT).await.unwrap_err();
        let position = s.alice.endpoint.space_position(space).await.unwrap().cursor;
        for member in [&s.bob, &s.member] {
            sdk::eventually(&member.endpoint, || async {
                member.endpoint.space_position(space).await.unwrap().cursor >= position
            })
            .await;
            assert!(
                member
                    .endpoint
                    .bridge_attachments(space)
                    .await
                    .unwrap()
                    .is_empty()
            );
        }
        assert!(s.bridge.adopt().await.unwrap().is_empty());
        refused.outcome()
    };
    let verdict = || async {
        world::until(&s.member.endpoint, || async {
            s.bridge.adopt().await.unwrap().pop()
        })
        .await
    };
    // A registrant who announces without the approval is not believed.
    assert_eq!(
        announce(s.attacher.attachment(bridge, None).unwrap()).await,
        Outcome::CeremonyRequired
    );
    // Nor one who announces more than was approved.
    let mut wider = s.attacher.approved().await.unwrap().unwrap();
    wider.reach_bound *= 2;
    assert_eq!(
        announce(s.attacher.attachment(bridge, Some(wider)).unwrap()).await,
        Outcome::PolicyDenied
    );
    // Nor one that outlives what was approved.
    let mut longer = s.attacher.declaration().unwrap();
    longer.expires = longer.expires.saturating_add(DurationMs::from_hours(1));
    let longer = announce(rtk_proto::ControlPayload::Domain {
        name: rtk_bridges::registration::ATTACHMENT.into(),
        body: rtk_codec::to_vec(&rtk_bridges::registration::Attachment {
            declaration: longer,
            bridge,
            approved: s.attacher.approved().await.unwrap(),
        })
        .unwrap(),
    })
    .await;
    assert_eq!(longer, Outcome::PolicyDenied);
    // Authors are shown neither as an attachment they could opt in to.
    assert!(
        rtk_bridges::principal::attachments(&s.bob.endpoint, &s.b, space)
            .await
            .unwrap()
            .is_empty()
    );
    // The announcement that carries what the approvers decided is adopted.
    attach::publish(&s.alice.endpoint, &s.a, &s.attacher)
        .await
        .unwrap();
    assert_eq!(verdict().await, Adoption::Adopted(s.id));
    assert_eq!(
        rtk_bridges::principal::attachments(&s.bob.endpoint, &s.b, space)
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_approval_bounds_how_many_messages_the_attachment_carries() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::with_terms(
        Arc::new(rtk_env::SystemClock),
        Platform::Slack,
        Terms {
            reach_bound: 2,
            ..Terms::default()
        },
    )
    .await;
    let registration = s.adopted().await;
    s.bob_opts_in().await;
    let first = s.says(&s.bob, &s.b, "one").await;
    let second = s.says(&s.bob, &s.b, "two").await;
    let third = s.says(&s.bob, &s.b, "three").await;
    let report = s.bridge.mirror_pass(&registration).await.unwrap();
    assert_eq!(report.posted, 2, "{report:?}");
    assert_eq!(
        s.texts(),
        ["one", "two"],
        "the third is beyond the approval"
    );
    // Each message is counted once, however often it is looked at again.
    assert_eq!(registration.standing(first).await, Ok(()));
    assert_eq!(registration.standing(second).await, Ok(()));
    registration.spend(first).await.unwrap();
    assert_eq!(
        registration.standing(third).await,
        Err(Outcome::PolicyDenied)
    );
    s.says(&s.bob, &s.b, "four").await;
    s.bridge.mirror_pass(&registration).await.unwrap();
    assert_eq!(s.texts().len(), 2, "and nothing more crosses");
    // An attachment that never held the approval carries nothing.
    let attacher = Registration::open(s.attacher_store.clone(), s.id)
        .await
        .unwrap();
    assert_eq!(
        attacher.standing(first).await,
        Err(Outcome::CeremonyRequired)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approval_signed_without_a_ceremony_attaches_nothing() {
    let _serial = SERIAL.lock().await;
    let b = Base::build(Arc::new(rtk_env::SystemClock)).await;
    let plan = b.plan(id(69), 4);
    let attachment = b.ask(&plan).await;
    let request = b
        .bob
        .endpoint
        .bridge_attach_request(plan.space, &attachment)
        .await
        .unwrap();
    // The right signature over the right words, by a member who may approve: but no human decided
    // it on a separated device, so it is a machine's word and counts for nothing.
    let now = b.bob.endpoint.now();
    let statement = rtk_proto::Approval {
        space_id: plan.space,
        policy_generation: b
            .bob
            .endpoint
            .space_info(plan.space)
            .await
            .unwrap()
            .policy_generation,
        op_id: request.op.clone(),
        op_digest: rtk_proto::operation_digest(&request.op, &request.args).unwrap(),
        args_digest: rtk_proto::args_digest(&request.args).unwrap(),
        scope_digest: request.scope.digest().unwrap(),
        request_id: request.request,
        request_generation: request.request_generation,
        approver_principal: b.bob.principal,
        decision: rtk_proto::ApprovalDecision::Approve,
        not_before: now,
        expiry: now.saturating_add(DurationMs::from_mins(10)),
    };
    let key = rtk_crypto::KeyStore::signing_key(&*b.bob.keystore, rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let signed = rtk_proto::Signed::sign(statement, &key).unwrap();
    let thread = b
        .bob
        .endpoint
        .space_info(plan.space)
        .await
        .unwrap()
        .main_thread;
    // Bob confirms the space as it is, as his endpoint asks before he sends.
    world::acknowledge_pending(&b.bob, b.space).await;
    let sent = b
        .bob
        .endpoint
        .send(rtk_sdk::Compose::new(
            plan.space,
            thread,
            rtk_proto::Payload::Approval(signed),
        ))
        .await
        .unwrap();
    b.b.wait_accepted(sent, sdk::WAIT).await.unwrap();
    refused_for(&b, &plan, Outcome::SeparationRequired).await;
    assert_eq!(refused(&b, &plan).await, Outcome::SeparationRequired);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_retried_attachment_finishes_and_an_approval_is_spent_only_by_its_own() {
    let _serial = SERIAL.lock().await;
    let b = Base::build(Arc::new(rtk_env::SystemClock)).await;
    let plan = b.plan(id(70), 4);
    let attachment = b.ask(&plan).await;
    b.decide(&b.bob, &attachment).await;
    b.approved(&plan).await;
    let dir = tempfile::tempdir().unwrap();
    let store = BridgeStore::new(
        rtk_store::EndpointStore::open(dir.path().join("attacher.db")).unwrap(),
        b.world.pki.pool.clone(),
    );
    let milestones = milestones();
    let attach_once = || {
        attach::begin(
            &b.alice.endpoint,
            &b.a,
            store.clone(),
            &milestones,
            &plan,
            None,
            b.world.pki.now(),
        )
    };
    let first = attach_once().await.unwrap();
    // The same attachment asked for again (a retry after a fault) is the one already made.
    let again = attach_once().await.unwrap();
    assert_eq!(first.config(), again.config());
    // What was approved for one attachment is not spent by another.
    let (_, standing) = attach::approval(&b.alice.endpoint, &plan).await.unwrap();
    let other = AttachPlan {
        registration: id(71),
        ..plan.clone()
    };
    let other = other.attachment(b.alice.principal, b.alice.device).unwrap();
    assert_eq!(
        b.alice
            .endpoint
            .consume_bridge_approval(plan.space, &other, &standing)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
}

/// A GitHub mirror goes only into a private repository (PRD §25 E3). The attacher cannot see the
/// repository, so its approved attachment is made and invited; the bridge, whose operator says
/// whether it is private, adopts nothing for a public one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_github_attachment_is_adopted_only_for_a_private_repository() {
    let _serial = SERIAL.lock().await;
    // The world's bridge is provisioned for a repository its operator has not said is private.
    let s = Scenario::on(Arc::new(rtk_env::SystemClock), Platform::Github).await;
    let verdict = world::until(&s.member.endpoint, || async {
        s.bridge.adopt().await.unwrap().into_iter().next()
    })
    .await;
    assert_eq!(verdict, Adoption::Rejected(s.id, Outcome::PolicyDenied));
}

/// The bridge is a member before its attachment is announced. What it seals in its own format until
/// then is that member's claim, and stays that once it is attached.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_came_before_stays_the_members() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::invited(Arc::new(rtk_env::SystemClock)).await;
    let (space, bridges) = (s.space, world::bridges_word(s.platform));
    s.bridge.serve_handoffs(&s.served()).await.unwrap();
    attach::admit_offers(&s.alice.endpoint, &s.a, None, &s.attacher_store, space)
        .await
        .unwrap();
    assert!(s.bridge.serve_handoffs(&s.served()).await.unwrap().joined);
    let says = async |text| {
        world::seals_as_bridge(&s.member, &s.m, space, s.platform, text).await;
    };
    says("too early").await;
    world::vouched_as(&s.bob, space, "too early", world::MEMBERS_WORD).await;
    s.settled().await;
    says("in time").await;
    for reader in [&s.bob, &s.carol] {
        world::vouched_as(reader, space, "in time", world::MEMBERS_WORD).await;
        s.client_of(reader)
            .confirm_bridge_messages(space)
            .await
            .unwrap();
        world::vouched_as(reader, space, "in time", &bridges).await;
        world::vouched_as(reader, space, "too early", world::MEMBERS_WORD).await;
    }
}

/// A revocation is in the journal before any commit has taken Alice out of the space (PRD §4.7). From
/// there on the bridge she attached speaks for nobody on the platform, and what it brought before
/// stays theirs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_attachers_bridge_vouches_for_nothing_new() {
    let _serial = SERIAL.lock().await;
    for of_device in [true, false] {
        let s = Scenario::new().await;
        s.adopted().await;
        let (space, bridges) = (s.space, world::bridges_word(s.platform));
        let says = async |text| {
            world::seals_as_bridge(&s.member, &s.m, space, s.platform, text).await;
        };
        says("in time").await;
        for reader in [&s.bob, &s.carol] {
            world::vouched_as(reader, space, "in time", world::MEMBERS_WORD).await;
            s.client_of(reader)
                .confirm_bridge_messages(space)
                .await
                .unwrap();
            world::vouched_as(reader, space, "in time", &bridges).await;
        }
        let records = if of_device {
            device_removal(&s).await
        } else {
            vec![expulsion(&s)]
        };
        for record in records {
            let submit = rtk_broker::wire::IdentitySubmit {
                event: rtk_identity::IdentityEvent::Record(record)
                    .to_authority()
                    .unwrap(),
                authority: None,
            };
            let _: rtk_broker::wire::IdentityReceipt =
                s.a.request(&submit, sdk::WAIT).await.unwrap();
        }
        says("too late").await;
        for (reader, client) in [(&s.bob, &s.b), (&s.carol, &s.c)] {
            // Even before the periodic journal replay, the new claim gets no credit.
            world::vouched_as(reader, space, "too late", world::MEMBERS_WORD).await;
            client.confirm_bridge_messages(space).await.unwrap();
            world::vouched_as(reader, space, "too late", world::MEMBERS_WORD).await;
            reader
                .endpoint
                .sync_member_identities(client)
                .await
                .unwrap();
            let info = reader.endpoint.space_info(space).await.unwrap();
            assert!(info.members.contains(&s.alice.principal));
            world::vouched_as(reader, space, "too late", world::MEMBERS_WORD).await;
            world::vouched_as(reader, space, "in time", &bridges).await;
            let standing = reader.endpoint.bridge_attachments(space).await.unwrap();
            assert!(standing.is_empty());
            // It was let in for that alone, so it has to leave as Alice has.
            let leaving = reader.endpoint.departures(space).await.unwrap();
            assert!(leaving.iter().any(|departure| {
                departure.device == s.member.device
                    && departure.reason == rtk_sdk::DepartureReason::AttachmentEnded
            }));
        }
    }
}
/// Only the authority journal knows of this end. A status read cannot supply an MLS
/// removal proof or a trustworthy time to change an earlier attribution.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn journal_only_detachment_withholds_new_claims_without_rewriting_history() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    s.adopted().await;
    let reader = &s.bob;
    let space = s.space;
    let bridges = world::bridges_word(s.platform);
    world::seals_as_bridge(&s.member, &s.m, space, s.platform, "earlier").await;
    world::vouched_as(reader, space, "earlier", world::MEMBERS_WORD).await;
    s.b.confirm_bridge_messages(space).await.unwrap();
    world::vouched_as(reader, space, "earlier", &bridges).await;
    attach::detach(&s.alice.endpoint, &s.a, &s.attacher)
        .await
        .unwrap();
    world::seals_as_bridge(&s.member, &s.m, space, s.platform, "later").await;
    world::vouched_as(reader, space, "later", world::MEMBERS_WORD).await;
    s.b.confirm_bridge_messages(space).await.unwrap();
    world::vouched_as(reader, space, "later", world::MEMBERS_WORD).await;
    world::vouched_as(reader, space, "earlier", &bridges).await;
    assert!(
        !reader
            .endpoint
            .is_departing(space, s.member.principal)
            .await
            .unwrap()
    );
}

/// Bob's endpoint has lost what it knew of Alice, so it cannot tell whether she is revoked. What he
/// writes then opts in to no platform, and the bridge she attached opens no conversation with him.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn who_cannot_judge_the_attacher_opts_in_to_nothing() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    s.adopted().await;
    let (bob, space) = (&s.bob.endpoint, s.space);
    let platforms = || async {
        let policy = bob.default_derivative_policy(space, None).await.unwrap();
        policy.bridge_platforms
    };
    let pair = |id| {
        let pair = rtk_types::SpaceId::from_bytes([id; 16]);
        bob.keep_bridged_pair(pair, s.id, space, s.member.principal)
    };
    assert_eq!(
        platforms().await,
        std::collections::BTreeSet::from([s.platform.name().to_owned()])
    );
    pair(1).await.unwrap();
    // Stop the driver before a second SQLite handle edits the fixture and checkpoints it.
    s.b.stop().await.unwrap();

    rtk_store::EndpointStore::open(&s.bob.db)
        .unwrap()
        .with_txn(|tx| {
            let alice = s.alice.principal;
            let forgotten = tx
                .execute(
                    "DELETE FROM sdk_records WHERE kind = 'peer' AND key = ?1",
                    [alice.as_bytes().as_slice()],
                )
                .map_err(|error| rtk_store::StoreError::Backend(error.to_string()))?;
            assert_eq!(forgotten, 1);
            Ok(())
        })
        .unwrap();
    assert!(platforms().await.is_empty());
    assert_eq!(pair(2).await.unwrap_err().outcome(), Outcome::NotFound);
    assert!(bob.bridge_attachments(space).await.unwrap().is_empty());
}
/// Alice links a second device, and removes with it the one she attached the bridge on.
async fn device_removal(s: &Scenario) -> Vec<rtk_identity::IdentityRecord> {
    use rtk_identity::{DeviceSetChange, IdentityRecord};
    let now = s.world.pki.now();
    let mut rng = rtk_crypto::SeededRng::from_u64(9311);
    let key = rtk_crypto::SigningKey::generate(&mut rng, rtk_crypto::KeyClass::Device);
    let second = rtk_proto::DeviceCertificate {
        device: rtk_types::DeviceId::from_bytes([93; 16]),
        device_key: key.verifying_key(),
        admitted_by: rtk_proto::Admitter::Device(s.alice.device),
        issued_at: now,
        ..s.alice.facts.chain[0].certificate.statement.clone()
    };
    let removal = rtk_identity::DeviceSetRemoval {
        ground: None,
        principal: s.alice.principal,
        device: s.alice.device,
        removed_at: now,
    };
    let certificate = rtk_proto::Signed::sign(
        second,
        &rtk_crypto::KeyStore::signing_key(&*s.alice.keystore, rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    vec![
        IdentityRecord::DeviceSet(DeviceSetChange::Admitted {
            proof: rtk_identity::DeviceProof::direct(&certificate, &key).unwrap(),
            certificate,
            signer: s.alice.endpoint.device_key(),
        }),
        IdentityRecord::DeviceSet(DeviceSetChange::Removed {
            removal: rtk_proto::Signed::sign(removal, &key).unwrap(),
            signer: key.verifying_key(),
        }),
    ]
}
/// Alice's org expels her.
fn expulsion(s: &Scenario) -> rtk_identity::IdentityRecord {
    let pki = &s.world.pki;
    let expulsion = rtk_identity::Expulsion {
        device: None,
        principal: s.alice.principal,
        org: pki.org,
        at: pki.now(),
    };
    rtk_identity::IdentityRecord::Expulsion {
        expulsion: rtk_proto::Signed::sign(expulsion, &pki.authority).unwrap(),
        authority: pki.authority_cert.clone(),
    }
}

/// Bob takes his opt-in back while somebody who joined waits to be confirmed, with other words of his
/// already waiting for that. The withdrawal goes out at once, ahead of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withdrawn_opt_in_does_not_wait_for_a_growth() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let registration = s.adopted().await;
    s.bob_opts_in().await;
    let (late, _client) = s.joins_late(s.space, 9205, &[]).await;
    sdk::eventually(&s.bob.endpoint, || async {
        let changes = s.bob.endpoint.membership_changes(s.space).await.unwrap();
        let joined = |added: &rtk_proto::DeviceCertificate| added.principal == late.principal;
        changes.proposal.is_some() && changes.added.iter().any(joined)
    })
    .await;
    let waiting = s.bob.endpoint.create_thread(s.space, "aside".into()).await;
    waiting.unwrap();
    s.withdraw_opt_ins(&s.bob).await;
    assert!(s.sync(&s.bob, &s.b).await, "the withdrawal is sequenced");
    sdk::eventually(&s.member.endpoint, || async {
        let held = s
            .member
            .endpoint
            .consent_projections(s.space, [s.bob.principal].into())
            .await
            .unwrap();
        held.fresh(
            s.bob.principal,
            s.space,
            s.world.pki.now(),
            rtk_types::defaults::CONSENT_FRESHNESS,
        )
        .is_some_and(|projection| {
            !projection
                .bridge_attachments
                .contains(&registration.config().id)
        })
    })
    .await;
    let changes = s.bob.endpoint.membership_changes(s.space).await.unwrap();
    assert!(
        changes.proposal.is_some(),
        "Bob still has the growth to confirm"
    );
}

/// The bridge joins after the approval. It must learn where the approving device holds
/// its controller before judging separation, even before periodic maintenance (§17.6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adoption_reads_the_approvers_standing_before_the_first_maintenance_round() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let who = s.bob.principal;
    // Fill more than one authority page with events filtered out of identity reads.
    let start = s.world.pki.now();
    for i in 0..300 {
        let submit = rtk_broker::wire::QuietHoursSubmit {
            at: start.saturating_add(DurationMs::from_millis(i)),
            hours: None,
            tighten: false,
        };
        let _: rtk_broker::wire::AuthorityAck = s.b.request(&submit, sdk::WAIT).await.unwrap();
    }
    let standing = s
        .bob
        .endpoint
        .standing_for(
            who,
            rtk_identity::HostMark::new(who, Some(b"phone"), None),
            vec![sdk::controller_key(who)],
        )
        .await
        .unwrap();
    // Only the sequencer knows. Do not deliver it through another member.
    let submit = rtk_broker::wire::IdentitySubmit {
        event: rtk_identity::IdentityEvent::Record(rtk_identity::IdentityRecord::DeviceStanding(
            standing,
        ))
        .to_authority()
        .unwrap(),
        authority: None,
    };
    let _: rtk_broker::wire::IdentityReceipt = s.b.request(&submit, sdk::WAIT).await.unwrap();
    let knows = async || {
        s.member
            .endpoint
            .controller_custody(who, s.bob.device)
            .await
            .unwrap()
            .iter()
            .any(|key| key.basis == rtk_identity::CustodyBasis::OwnDevice)
    };
    assert!(!knows().await);
    let registration = s.adopted().await;
    assert!(knows().await, "adoption skipped the approver's journal");

    s.says(&s.carol, &s.c, "no consent").await;
    let report = s.bridge.mirror_pass(&registration).await.unwrap();
    assert_eq!((report.posted, report.withheld), (0, 1), "{report:?}");
    s.bob_opts_in().await;
    s.says(&s.bob, &s.b, "agreed").await;
    s.bridge.mirror_pass(&registration).await.unwrap();
    assert!(!s.texts().concat().contains("no consent"));
    assert!(s.texts().iter().any(|text| text == "agreed"));
}

/// Approval is committed at announcement (§6.9). After the approver leaves, the
/// broker no longer lets the bridge refresh their journal through this space.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adoption_after_the_approver_left_uses_the_evidence_already_held() {
    let _serial = SERIAL.lock().await;
    let s = Scenario::new().await;
    let bridge = &s.member.endpoint;
    sdk::eventually(bridge, || async {
        !bridge.bridge_attachments(s.space).await.unwrap().is_empty()
    })
    .await;
    bridge.sync_member_identities(&s.m).await.unwrap();
    let removal = s
        .alice
        .endpoint
        .remove_device(s.space, s.bob.device)
        .await
        .unwrap();
    s.a.wait_accepted(removal, sdk::WAIT).await.unwrap();
    sdk::eventually(bridge, || async {
        !bridge
            .space_info(s.space)
            .await
            .unwrap()
            .members
            .contains(&s.bob.principal)
    })
    .await;
    assert_eq!(bridge.bridge_attachments(s.space).await.unwrap().len(), 1);
    assert_eq!(s.bridge.adopt().await.unwrap(), [Adoption::Adopted(s.id)]);
}
