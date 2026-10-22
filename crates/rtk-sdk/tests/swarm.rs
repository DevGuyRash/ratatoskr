mod common;
#[path = "common/damage.rs"]
mod damage;
use common::{Member, Pki, WAIT, eventually, introduce, join};
use rtk_policy::{Right, SpaceTemplate};
use rtk_proto::{
    Audience, BundleItem, Payload, PrincipalKind, Signed, TextPayload, UnverifiedBundle,
};
use rtk_sdk::{AuthorityRules, BrokerClient, BudgetReservation, Compose, RequestSpec, SpaceKind};
use rtk_types::{DurationMs, Generation, Outcome, WakeLevel};

async fn swarm<P, J>(pki: &Pki, broker: &common::TestBroker<P, J>)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let alice = Member::enroll(pki, 6701, PrincipalKind::Agent).await;
    let bob = Member::enroll(pki, 6702, PrincipalKind::Agent).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Swarm), SpaceKind::Group)
        .await
        .unwrap();
    join(pki, &alice, &a, &bob, space).await;
    alice
        .endpoint
        .acknowledge_membership(space, None)
        .await
        .unwrap();
    bob.endpoint
        .acknowledge_membership(space, None)
        .await
        .unwrap();
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let mut unaddressed = Compose::new(
        space,
        thread,
        Payload::Text(TextPayload {
            text: "context, not an instruction".into(),
            supersedes: None,
        }),
    );
    unaddressed.wake = WakeLevel::Normal;
    let id = alice.endpoint.send(unaddressed).await.unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    let reference = alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    assert!(bob.endpoint.dispatch(reference).await.is_err());
    assert!(bob.endpoint.body(reference).await.is_ok());
    let mut addressed = Compose::new(
        space,
        thread,
        Payload::Text(TextPayload {
            text: "addressed work".into(),
            supersedes: None,
        }),
    );
    addressed.wake = WakeLevel::Normal;
    addressed.wake_targets.insert(bob.principal);
    let id = alice.endpoint.send(addressed).await.unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    let reference = alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    bob.endpoint.dispatch(reference).await.unwrap();
    let secret = || {
        Payload::Secret(rtk_proto::SecretPayload {
            handle: rtk_types::SecretHandle::new(
                rtk_types::SecretHandleId::from_bytes([49; 16]),
                "contained operation".into(),
                rtk_types::SecretKind::Token,
                vec![rtk_types::HandleUse {
                    name: "sandbox-op".into(),
                    class: rtk_types::UseClass::Mediated(rtk_types::MraClass::Mra4),
                    enforcement: rtk_types::EnforcementClass::X2,
                }],
                None,
                pki.now().saturating_add(DurationMs::from_days(1)),
                Vec::new(),
            ),
            envelopes: Vec::new(),
            policy: Vec::new(),
        })
    };
    let id = alice
        .endpoint
        .send(Compose::new(space, thread, secret()))
        .await
        .unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    let reference = alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    assert_eq!(
        bob.endpoint
            .refusal(reference)
            .await
            .unwrap()
            .unwrap()
            .outcome,
        Outcome::UnsupportedForRecipient
    );
    let mut posture = bob
        .endpoint
        .posture(bob.device)
        .await
        .unwrap()
        .unwrap()
        .statement;
    posture.generation = Generation(2);
    posture.declaration.enforcement = rtk_types::EnforcementClass::X2;
    posture.declaration.custodian = rtk_types::CustodianClass::Sc1;
    let posture = Signed::sign(posture, &pki.root).unwrap();
    alice
        .endpoint
        .record_posture(posture.clone())
        .await
        .unwrap();
    bob.endpoint.record_posture(posture).await.unwrap();
    let id = alice
        .endpoint
        .send(Compose::new(space, thread, secret()))
        .await
        .unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    let reference = alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    assert_eq!(
        bob.endpoint
            .refusal(reference)
            .await
            .unwrap()
            .unwrap()
            .outcome,
        Outcome::PolicyDenied
    );
    let id = alice
        .endpoint
        .publish_authority(
            space,
            bob.principal,
            AuthorityRules {
                contained_secret_uses: ["sandbox-op".into()].into_iter().collect(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    let id = alice
        .endpoint
        .send(Compose::new(space, thread, secret()))
        .await
        .unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    let reference = alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    assert!(bob.endpoint.refusal(reference).await.unwrap().is_none());
    assert!(
        bob.endpoint
            .secret_delivery_constraints(space)
            .await
            .unwrap()
            .contained_uses
            .unwrap()
            .contains("sandbox-op")
    );
    a.close().await;
    let capability = alice
        .endpoint
        .grant_capability(
            space,
            alice.endpoint.device_key(),
            [Right::new("send").unwrap()].into_iter().collect(),
            DurationMs::from_mins(10),
        )
        .await
        .unwrap();
    let args = rtk_codec::to_vec(&"bounded work").unwrap();
    let (id, request) = alice
        .endpoint
        .request_with_budget(
            RequestSpec {
                space,
                thread,
                op: "summary".into(),
                args: args.clone(),
                capability,
                deadline: pki.now().saturating_add(DurationMs::from_mins(10)),
                parent: None,
                audience: Audience::Principals([bob.principal].into_iter().collect()),
                wake: WakeLevel::Normal,
                wake_targets: [bob.principal].into_iter().collect(),
            },
            Some(rtk_proto::BudgetClaim {
                ledger: "tokens".into(),
                amount: 1,
            }),
        )
        .await
        .unwrap();
    let files = alice
        .endpoint
        .export_bundle(space, rtk_types::Seq(u64::MAX), 4 * 1024 * 1024, 128)
        .await
        .unwrap();
    let mut commitment = None;
    for file in files {
        let bundle = UnverifiedBundle::decode(&file)
            .unwrap()
            .verify(&alice.endpoint.device_key())
            .unwrap();
        for item in bundle.items() {
            if let BundleItem::Outbound(send) = item
                && send.header.statement.request_id == request
            {
                commitment = Some(send.header.statement.content_commitment);
            }
        }
    }
    let reservation = BudgetReservation {
        space,
        request,
        ledger: "tokens".into(),
        maximum: 1,
        commitment: commitment.unwrap(),
        policy_generation: alice
            .endpoint
            .space_info(space)
            .await
            .unwrap()
            .policy_generation,
        reserved_at: pki.now(),
        expires: pki.now().saturating_add(DurationMs::from_mins(10)),
    };
    let impostor = rtk_crypto::SigningKey::generate(
        &mut rtk_crypto::SeededRng::from_u64(6703),
        rtk_crypto::KeyClass::Broker,
    );
    let forged = Signed::sign(reservation.clone(), &impostor).unwrap();
    assert!(
        bob.endpoint
            .record_budget_reservation(forged)
            .await
            .is_err()
    );
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    let reference = alice.endpoint.sent_ref(id).await.unwrap();
    // The signed ledger reservation is the missing authority input; its arrival retries the
    // held item without skipping its cursor or consuming the ratchet twice.
    bob.endpoint
        .record_budget_reservation(Signed::sign(reservation, &pki.broker).unwrap())
        .await
        .unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    assert!(bob.endpoint.refusal(reference).await.unwrap().is_none());
    let key = [space.as_bytes().as_slice(), request.as_bytes()].concat();
    let damaged = damage::DamagedBody::record_changed(
        &bob,
        "budget-reservation",
        key.clone(),
        damage::alter_signature::<BudgetReservation>,
    );
    let error = bob
        .endpoint
        .request_diagnostic_policy(space, request)
        .await
        .unwrap_err();
    assert!(matches!(error, rtk_sdk::SdkError::Store(_)), "{error:?}");
    damaged.lift();
    bob.endpoint
        .request_diagnostic_policy(space, request)
        .await
        .unwrap();
    let damaged = damage::DamagedBody::record_changed(
        &bob,
        "budget-reservation",
        key,
        damage::alter_signature::<BudgetReservation>,
    );
    let error = bob
        .endpoint
        .authorize_tool(reference, "summary".into(), args.clone())
        .await
        .unwrap_err();
    assert!(matches!(error, rtk_sdk::SdkError::Store(_)), "{error:?}");
    damaged.lift();
    bob.endpoint
        .authorize_tool(reference, "summary".into(), args)
        .await
        .unwrap();
    a.close().await;
    b.close().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn swarm_on_sqlite() {
    let pki = common::system_pki();
    swarm(&pki, &pki.sqlite_broker()).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn swarm_on_postgresql() {
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    swarm(&pki, &broker).await;
}
