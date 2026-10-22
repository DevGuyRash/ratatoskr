mod common;
#[path = "common/damage.rs"]
mod damage;
use common::{Member, Pki, WAIT, eventually, introduce, join};
use damage::{DamagedBody, DamagedCall};
use rtk_policy::{Right, SpaceTemplate};
use rtk_proto::{Audience, Payload, PrincipalKind};
use rtk_sdk::{
    AuthorityRules, BrokerClient, EffectOutcome, EffectRunner, EncryptedReport, REPORT_OPERATION,
    ReportPlan, ReportingPolicy, RequestSpec, SpaceKind,
};
use rtk_types::{DurationMs, Generation, HasOutcome, Outcome, WakeLevel};
use std::collections::BTreeSet;

async fn reporting<P, J>(
    pki: &Pki,
    broker: &common::TestBroker<P, J>,
    audit: &common::TestBroker<P, J>,
) where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let alice = Member::enroll(pki, 6401, PrincipalKind::Human).await;
    let bob = Member::enroll(pki, 6402, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Announce), SpaceKind::Group)
        .await
        .unwrap();
    join(pki, &alice, &a, &bob, space).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let host_recipient = bob
        .endpoint
        .accept_reports(
            true,
            DurationMs::from_days(1),
            pki.now().saturating_add(DurationMs::from_days(2)),
        )
        .await
        .unwrap();
    assert_eq!(
        alice
            .endpoint
            .declare_reporting(ReportingPolicy {
                space,
                recipient: host_recipient,
                enabled: true
            })
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );

    let id = alice
        .endpoint
        .publish_authority(
            space,
            alice.principal,
            AuthorityRules {
                host_exports: true,
                rights: Some(
                    [
                        "read",
                        "send",
                        "claim",
                        "report",
                        "space:admin",
                        "grant:issue",
                        "request:root",
                        "declassify",
                    ]
                    .into_iter()
                    .map(|r| Right::new(r).unwrap())
                    .collect(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let recipient = bob
        .endpoint
        .accept_reports(
            true,
            DurationMs::from_days(1),
            pki.now().saturating_add(DurationMs::from_days(2)),
        )
        .await
        .unwrap();
    let id = alice
        .endpoint
        .declare_reporting(ReportingPolicy {
            space,
            recipient,
            enabled: true,
        })
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let grant = alice
        .endpoint
        .publish_authority(
            space,
            bob.principal,
            AuthorityRules {
                rights: Some(
                    ["read", "send"]
                        .into_iter()
                        .map(|r| Right::new(r).unwrap())
                        .collect(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let grant_seq = a.wait_accepted(grant, WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= grant_seq
    })
    .await;
    let id = bob
        .endpoint
        .send_text(space, thread, "verifiable reported content".into())
        .await
        .unwrap();
    let seq = b.wait_accepted(id, WAIT).await.unwrap();
    let source = bob.endpoint.sent_ref(id).await.unwrap();
    eventually(&alice.endpoint, || async {
        alice.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    let audit = audit
        .audit_record(
            space,
            rtk_retention::audit::AuditEvent {
                kind: rtk_retention::audit::AuditKind::Declassified,
                subject: rtk_retention::audit::AuditSubject::Message(source),
                actor: Some(alice.device),
                at: pki.now(),
            },
        )
        .await;
    let plan = ReportPlan {
        source,
        preserve: true,
        audit: Some(audit),
    };
    alice
        .endpoint
        .verify_client_release(
            common::release::trust(),
            common::release::update(3, pki.now(), &[1, 2]),
            0,
        )
        .await
        .unwrap();
    assert_eq!(
        alice.endpoint.space_info(space).await.unwrap().label,
        rtk_types::ConfidentialityLabel::Sealed
    );
    let system = alice.endpoint.report_system(plan.clone()).await.unwrap();
    let capability = alice
        .endpoint
        .grant_capability(
            space,
            alice.endpoint.device_key(),
            [Right::new("report").unwrap()].into_iter().collect(),
            DurationMs::from_mins(10),
        )
        .await
        .unwrap();
    let (id, request) = alice
        .endpoint
        .request(RequestSpec {
            space,
            thread,
            op: REPORT_OPERATION.into(),
            args: rtk_codec::to_vec(&plan).unwrap(),
            capability,
            deadline: pki.now().saturating_add(DurationMs::from_mins(10)),
            parent: None,
            audience: Audience::ThreadSubscribers,
            wake: WakeLevel::None,
            wake_targets: BTreeSet::new(),
        })
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let runner = EffectRunner::new(alice.endpoint.clone());
    runner
        .claim(&a, space, request, Generation(1))
        .await
        .unwrap();
    // A source whose stored copy does not decode is a fault of Alice's own storage, not a refusal
    // of the report: the request is not failed for good, and the report is made once the copy
    // reads.
    let during = DamagedCall {
        inner: &system,
        damage: Box::new(|| DamagedBody::undecodable(&alice, source)),
    };
    let error = runner.run(&a, space, request, &during).await.unwrap_err();
    assert_eq!(error.outcome(), Outcome::TargetUnavailable, "{error:?}");
    let EffectOutcome::Done { response, .. } =
        runner.run(&a, space, request, &system).await.unwrap()
    else {
        panic!("preservation should complete")
    };
    let packet: EncryptedReport = rtk_codec::from_slice(&response.body).unwrap();
    assert!(
        !response
            .body
            .windows(b"verifiable reported content".len())
            .any(|b| b == b"verifiable reported content")
    );
    alice.endpoint.burn_local(source).await.unwrap();
    assert_eq!(
        alice.endpoint.body(source).await.unwrap_err().outcome(),
        Outcome::TargetBurned
    );
    assert_eq!(
        alice.endpoint.preserved_report(source).await.unwrap(),
        packet
    );
    // The attempt that was not sent left its intent on the ledger with no outcome; the attempt
    // that was made left its outcome.
    let evidence = alice.endpoint.disclosures(space, None, 10).await.unwrap();
    assert_eq!(evidence.len(), 2);
    let made: Vec<_> = evidence.iter().filter(|e| e.outcome.is_some()).collect();
    assert_eq!(made.len(), 1);
    assert!(made[0].intent.statement.host_operated);
    assert_eq!(
        made[0].outcome.as_ref().unwrap().statement.status,
        rtk_proto::OutcomeStatus::Done
    );
    eventually(&bob.endpoint, || async {
        !bob.endpoint
            .disclosures(space, None, 10)
            .await
            .unwrap()
            .is_empty()
    })
    .await;
    let report = bob.endpoint.open_report(packet).await.unwrap();
    let roster = [(
        bob.device,
        rtk_retention::integrity::DeviceAuthority {
            principal: bob.principal,
            key: bob.endpoint.device_key(),
        },
    )]
    .into_iter()
    .collect();
    let verified = rtk_retention::report::verify_report(
        &report,
        &roster,
        &pki.broker.verifying_key(),
        &rtk_crypto::BrokerFrankingKey::generate(&mut rtk_crypto::SeededRng::from_u64(77)),
    )
    .unwrap();
    assert_eq!(verified.message, source);
    assert_eq!(verified.evidence, rtk_types::EvidenceStatus::Unreviewed);
    assert!(
        report
            .plaintext()
            .windows(b"verifiable reported content".len())
            .any(|b| b == b"verifiable reported content")
    );
    assert!(matches!(
        bob.endpoint.body(source).await.unwrap().payload,
        Payload::Text(_)
    ));
    a.close().await;
    b.close().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reporting_on_sqlite() {
    let pki = common::system_pki();
    reporting(&pki, &pki.sqlite_broker(), &pki.sqlite_broker()).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reporting_on_postgresql() {
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    let Some((audit, _audit_cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    reporting(&pki, &broker, &audit).await;
}
