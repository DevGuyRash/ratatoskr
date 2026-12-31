//! Human approval shows immutable typed inputs and burning a request erases pending copies.
mod common;
#[path = "common/damage.rs"]
mod damage;
use common::{Member, Pki, WAIT, eventually, introduce, join};
use rtk_policy::{Right, SpaceTemplate};
use rtk_proto::{ApprovalDecision, Audience, PrincipalKind};
use rtk_sdk::{BrokerClient, ExportSelection, RequestSpec, SdkError, SpaceKind, TypedDecision};
use rtk_types::{DurationMs, HasOutcome, Outcome, WakeLevel};

async fn ceremonies<P, J>(pki: &Pki, broker: &common::TestBroker<P, J>)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let alice = Member::enroll(pki, 6901, PrincipalKind::Human).await;
    let bob = Member::enroll(pki, 6902, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    // The creator accepts administrators without controller separation. The product floor below
    // holds all the same: an approval that needs a human needs a separated one (§25 F1).
    let team = pki.template(SpaceTemplate::Team);
    let mut policy = team.policy.clone();
    policy.floor.max_separation = rtk_types::ControllerSeparation::Cc3;
    let source = alice
        .endpoint
        .create_named_space(
            team,
            SpaceKind::Group,
            rtk_sdk::space_management::CreationOptions {
                name: "without separation".into(),
                policy: Some(policy),
                confidentiality: rtk_types::Confidentiality::Sealed,
                discoverability: rtk_types::Discoverability::Private,
                default_burn: None,
                retention: None,
                group: Default::default(),
                witness_k: None,
                kt_max_staleness: None,
                verified_within: None,
            },
        )
        .await
        .unwrap();
    let label = alice.endpoint.space_info(source).await.unwrap().label_text;
    assert!(label.contains("without controller separation"), "{label}");
    join(pki, &alice, &a, &bob, source).await;
    let thread = alice.endpoint.space_info(source).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send_text(source, thread, "selected source".into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let original = alice.endpoint.sent_ref(id).await.unwrap();
    let dest = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let plan = ExportSelection {
        separate_export: false,
        sources: vec![original],
        destination: dest,
        thread: alice.endpoint.space_info(dest).await.unwrap().main_thread,
        selection_rule: "pending-approval-content-canary".into(),
        audience: [alice.principal].into_iter().collect(),
        projection: true,
    };
    let capability = alice
        .endpoint
        .grant_capability(
            source,
            alice.endpoint.device_key(),
            [Right::new("declassify").unwrap()].into_iter().collect(),
            DurationMs::from_mins(10),
        )
        .await
        .unwrap();
    let (id, request) = alice
        .endpoint
        .request(RequestSpec {
            space: source,
            thread,
            op: "fork".into(),
            args: rtk_codec::to_vec(&plan).unwrap(),
            capability,
            deadline: pki.now().saturating_add(DurationMs::from_mins(10)),
            parent: None,
            audience: Audience::ThreadSubscribers,
            wake: WakeLevel::None,
            wake_targets: Default::default(),
        })
        .await
        .unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    let reference = alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(source).await.unwrap().cursor >= seq
    })
    .await;
    let ask = bob
        .endpoint
        .approval_request(source, request)
        .await
        .unwrap();
    assert_eq!(
        ask.scope,
        rtk_proto::ApprovalScope::Resolved(vec![(original.seq, original.header_digest)])
    );
    let SdkError::CeremonyRequired(proposal) = bob
        .endpoint
        .approve(
            ask,
            ApprovalDecision::Approve,
            pki.now().saturating_add(DurationMs::from_mins(10)),
        )
        .await
        .unwrap_err()
    else {
        panic!("a human must decide")
    };
    let rendered = bob.endpoint.proposal(proposal).await.unwrap();
    // PRD P8: the same parser's malformed-input verdict is a storage fault when reading the
    // proposal this endpoint encoded and kept, without changing the verdict for caller input.
    for missing in [false, true] {
        let damage =
            damage::DamagedBody::of(&bob, "proposal", proposal.as_bytes().to_vec(), |_| {
                if missing { None } else { Some(vec![0xff]) }
            });
        let error = bob.endpoint.proposal(proposal).await.unwrap_err();
        assert!(matches!(error, SdkError::Store(_)), "{error:?}");
        damage.lift();
    }
    assert_eq!(bob.endpoint.proposal(proposal).await.unwrap(), rendered);
    assert!(
        !rendered.text.contains("pending-approval-content-canary"),
        "requester prose is not ceremony wording"
    );
    assert!(!rendered.text.contains("MessageRef {"));
    assert!(rendered.text.contains("sequence "));
    assert!(rendered.text.contains(&dest.to_string()));
    assert!(rendered.text.contains("Resolved immutable scope"));
    bob.endpoint
        .verify_client_release(
            common::release::reviewed(3),
            common::release::update(3, pki.now(), &[1, 2]),
            0,
        )
        .await
        .unwrap();
    let mut posture = bob
        .endpoint
        .posture(bob.device)
        .await
        .unwrap()
        .unwrap()
        .statement;
    posture.generation = rtk_types::Generation(2);
    posture.declaration.controller_separation = rtk_types::ControllerSeparation::Cc3;
    for controller in &mut posture.controllers {
        controller.separation = rtk_types::ControllerSeparation::Cc3;
        controller.on_agent_host = true;
    }
    bob.endpoint
        .record_posture(rtk_proto::Signed::sign(posture, &pki.root).unwrap())
        .await
        .unwrap();
    assert_eq!(
        bob.endpoint
            .confirm_proposal(
                rendered.proposal.clone(),
                rtk_proto::CeremonyDecision::Confirm,
                rtk_proto::CeremonyChannel::SeparateDevice
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::SeparationRequired
    );
    let mut changed = rendered.proposal;
    let TypedDecision::HumanApproval(mut value) = rtk_codec::from_slice(&changed.decision).unwrap()
    else {
        panic!("approval data")
    };
    value.args = rtk_codec::to_vec(&17_u64).unwrap();
    changed.decision = rtk_codec::to_vec(&TypedDecision::HumanApproval(value)).unwrap();
    assert_eq!(
        bob.endpoint
            .render_proposal(&changed)
            .unwrap_err()
            .outcome(),
        Outcome::Malformed
    );
    bob.endpoint.burn_local(reference).await.unwrap();
    assert_eq!(
        bob.endpoint.proposal(proposal).await.unwrap_err().outcome(),
        Outcome::NotFound
    );
    let bytes = std::fs::read(&bob.db).unwrap();
    assert!(
        !bytes
            .windows(b"pending-approval-content-canary".len())
            .any(|b| b == b"pending-approval-content-canary")
    );
    let carol = Member::enroll(pki, 6903, PrincipalKind::Human).await;
    introduce(&alice, &carol).await;
    let ask = rtk_proto::ConsentRule::new(
        rtk_proto::ConsentSubject::Principal(alice.principal),
        rtk_proto::ConsentAction::Admission,
        rtk_proto::ConsentDecision::Ask,
        None,
        rtk_proto::ConsentScope::Global,
        Some(pki.now().saturating_add(DurationMs::from_days(29))),
        false,
        None,
        None,
    )
    .unwrap();
    carol
        .narrow_consent(
            pki,
            vec![ask],
            &[
                rtk_proto::ConsentAction::Contact,
                rtk_proto::ConsentAction::Dispatch,
                rtk_proto::ConsentAction::Wake,
            ],
        )
        .await;
    let first = alice
        .endpoint
        .invite(source, carol.principal)
        .await
        .unwrap();
    let rtk_sdk::JoinDecision::Held { .. } =
        carol.endpoint.consider_invitation(first).await.unwrap()
    else {
        panic!("held invitation")
    };
    let first_proposal = carol
        .endpoint
        .airlock()
        .await
        .unwrap()
        .into_iter()
        .find(|i| i.space == source)
        .unwrap()
        .proposal;
    let confirmation = common::confirm_airlock(&carol, source).await;
    let second = alice
        .endpoint
        .invite(source, carol.principal)
        .await
        .unwrap();
    let rtk_sdk::JoinDecision::Held { .. } =
        carol.endpoint.consider_invitation(second).await.unwrap()
    else {
        panic!("held replacement")
    };
    let second_proposal = carol
        .endpoint
        .airlock()
        .await
        .unwrap()
        .into_iter()
        .find(|i| i.space == source)
        .unwrap()
        .proposal;
    assert_ne!(first_proposal, second_proposal);
    assert_eq!(
        carol
            .endpoint
            .proposal(first_proposal)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotFound
    );
    assert_eq!(
        carol
            .endpoint
            .accept_from_airlock(source, confirmation)
            .await
            .unwrap_err()
            .outcome(),
        // The invitation this decision was about is gone.
        Outcome::NotFound
    );
    a.close().await;
    b.close().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ceremonies_on_sqlite() {
    let pki = common::system_pki();
    ceremonies(&pki, &pki.sqlite_broker()).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ceremonies_on_postgresql() {
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    ceremonies(&pki, &broker).await;
}
