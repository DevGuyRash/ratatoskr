mod common;
#[path = "common/damage.rs"]
mod damage;
use common::{Member, Pki, WAIT, eventually, introduce, join};
use rtk_policy::{Right, SpaceTemplate};
use rtk_proto::{
    Audience, BundleItem, Payload, PrincipalKind, Signed, TextPayload, UnverifiedBundle,
};
use rtk_sdk::{AuthorityRules, BrokerClient, BudgetReservation, Compose, RequestSpec, SpaceKind};
use rtk_types::{DurationMs, Generation, HasOutcome, Outcome, WakeLevel};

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
            authority: None,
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
    let report = bob
        .endpoint
        .space_inventories(space)
        .await
        .unwrap()
        .combinations;
    assert!(
        report
            .reductions
            .iter()
            .any(|r| r.id.to_string() == "LR-13")
    );
    assert!(
        !report
            .prohibited
            .iter()
            .any(|r| r.id.to_string() == "PC-45")
    );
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
    common::permit_spend(&alice, &a, space).await;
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
            if let BundleItem::SignedOutbound(send) = item
                && send.statement.header.statement.request_id == request
            {
                commitment = Some(send.statement.header.statement.content_commitment);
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

/// §4.6: spending is a high-risk right. A member refuses a request that spends for a principal
/// whose recovery or re-issuance window it has seen open, even one its sender queued before it
/// learned of the window and that the ledger reserved.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_refuses_a_spend_inside_the_senders_recovery_window() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 6711, PrincipalKind::Agent).await;
    let bob = Member::enroll(&pki, 6712, PrincipalKind::Agent).await;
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
    join(&pki, &alice, &a, &bob, space).await;
    for member in [&alice, &bob] {
        member
            .endpoint
            .acknowledge_membership(space, None)
            .await
            .unwrap();
    }
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    common::permit_spend(&alice, &a, space).await;
    a.close().await;

    // The org's identity authority re-issued Alice's identity; her device broadcasts the
    // journaled event and, right after it, a request that spends.
    let now = pki.now();
    let event = rtk_identity::IdentityEvent::Record(rtk_identity::IdentityRecord::Recovery {
        announcement: Signed::sign(
            rtk_identity::RecoveryAnnouncement {
                principal: alice.principal,
                kind: rtk_identity::RecoveryEventKind::IdentityReissued,
                signer: rtk_identity::AnnouncementSigner::Authority,
                device: Some(alice.device),
                approving_device: None,
                removed_device: None,
                replacement: None,
                org: Some(pki.org),
                controller_set: None,
                proposed_at: now,
            },
            &pki.authority,
        )
        .unwrap(),
        authority: Some(pki.authority_cert.clone()),
        certificate: None,
        controllers: None,
        code: None,
    })
    .to_authority()
    .unwrap();
    let notice = rtk_sdk::IdentityNotice {
        receipt: Signed::sign(
            rtk_broker::wire::IdentitySequenced {
                principal: alice.principal,
                position: 1,
                event: event.dedup_key().unwrap().0,
                sequenced_at: now,
            },
            &pki.broker,
        )
        .unwrap(),
        event,
    };
    alice
        .endpoint
        .send(Compose::new(
            space,
            thread,
            Payload::Control(rtk_proto::ControlPayload::Domain {
                name: "rtk-sdk.identity".into(),
                body: rtk_codec::to_vec(&notice).unwrap(),
            }),
        ))
        .await
        .unwrap();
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
    let (id, request) = alice
        .endpoint
        .request_with_budget(
            RequestSpec {
                space,
                thread,
                op: "summary".into(),
                args: rtk_codec::to_vec(&"bounded work").unwrap(),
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
    let mut commitment = None;
    for file in alice
        .endpoint
        .export_bundle(space, rtk_types::Seq(u64::MAX), 4 * 1024 * 1024, 128)
        .await
        .unwrap()
    {
        let bundle = UnverifiedBundle::decode(&file)
            .unwrap()
            .verify(&alice.endpoint.device_key())
            .unwrap();
        for item in bundle.items() {
            if let BundleItem::SignedOutbound(send) = item
                && send.statement.header.statement.request_id == request
            {
                commitment = Some(send.statement.header.statement.content_commitment);
            }
        }
    }
    let reservation = BudgetReservation {
        space,
        request,
        ledger: "tokens".into(),
        maximum: 1,
        commitment: commitment.unwrap(),
        policy_generation: bob
            .endpoint
            .space_info(space)
            .await
            .unwrap()
            .policy_generation,
        reserved_at: pki.now(),
        expires: pki.now().saturating_add(DurationMs::from_mins(10)),
    };
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    let reference = alice.endpoint.sent_ref(id).await.unwrap();
    bob.endpoint
        .record_budget_reservation(Signed::sign(reservation, &pki.broker).unwrap())
        .await
        .unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    assert!(
        bob.endpoint
            .high_risk_withheld(alice.principal, alice.device)
            .await
            .unwrap()
    );
    assert_eq!(
        bob.endpoint
            .refusal(reference)
            .await
            .unwrap()
            .unwrap()
            .outcome,
        Outcome::PolicyDenied
    );
    a.close().await;
    b.close().await;
}

/// §6.15, §12.6, §7.11: a `swarm` takes S2 secrets for X2 members only, which is the class the
/// member's device declares, and lets each use happen on an X2 path only. What journals a use is a
/// request its sender alone reads, which needs no budget of the swarm; one that asks somebody else
/// does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_swarm_takes_secrets_by_the_class_a_member_declares_and_the_path_of_each_use() {
    use rtk_types::EnforcementClass::{X1, X2};
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 6721, PrincipalKind::Agent).await;
    let bob = Member::enroll(&pki, 6722, PrincipalKind::Agent).await;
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
    join(&pki, &alice, &a, &bob, space).await;
    for member in [&alice, &bob] {
        member
            .endpoint
            .acknowledge_membership(space, None)
            .await
            .unwrap();
    }
    let refused = bob.endpoint.require_secret_enforcement(space).await;
    assert_eq!(
        refused.unwrap_err().outcome(),
        Outcome::UnsupportedForRecipient
    );
    let posture = bob.endpoint.posture(bob.device).await.unwrap().unwrap();
    let mut posture = posture.statement;
    posture.generation = Generation(2);
    posture.declaration.enforcement = X2;
    posture.declaration.custodian = rtk_types::CustodianClass::Sc1;
    let posture = Signed::sign(posture, &pki.root).unwrap();
    bob.endpoint.record_posture(posture).await.unwrap();
    bob.endpoint
        .require_secret_enforcement(space)
        .await
        .unwrap();
    // What the device says of itself counts before its organization's next posture says it too: an
    // agent out of its confinement ends S2 secrets here, and one confined again brings them back.
    for (enforcement, expected) in [
        (X2, Ok(())),
        (X1, Err(Outcome::UnsupportedForRecipient)),
        (X2, Ok(())),
    ] {
        bob.endpoint
            .state_standing(
                &b,
                rtk_identity::HostMark::new(bob.principal, Some(b"machine"), None),
                Some(rtk_identity::DeviceClasses {
                    device: bob.device,
                    enforcement,
                    unmediated_paths: Default::default(),
                    wake_tier: rtk_types::WakeTier::E,
                }),
                Vec::new(),
            )
            .await
            .unwrap();
        common::eventually(&bob.endpoint, || async {
            let held = bob.endpoint.require_secret_enforcement(space).await;
            held.map_err(|error| error.outcome()) == expected
        })
        .await;
    }
    // Each use is held to the class its path really has, and to the uses its authority names.
    let limits = bob.endpoint.secret_delivery_constraints(space).await;
    let limits = limits.unwrap();
    let contained = rtk_types::UseClass::Mediated(rtk_types::MraClass::Mra4);
    for (path, class, expected) in [
        (
            X1,
            rtk_types::UseClass::Veiled,
            Err(Outcome::UnsupportedForRecipient),
        ),
        (X2, contained, Err(Outcome::PolicyDenied)),
        (X2, rtk_types::UseClass::Veiled, Ok(())),
    ] {
        assert_eq!(limits.admits(path, "a-use", class), expected);
    }

    // A request to itself, and the same to Bob.
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    for (audience, expected) in [
        (alice.principal, Ok(())),
        (bob.principal, Err(Outcome::BudgetDenied)),
    ] {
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
        let args = rtk_codec::to_vec(&"journaled").unwrap();
        let (id, _) = alice
            .endpoint
            .request(RequestSpec {
                space,
                thread,
                op: "summary".into(),
                args: args.clone(),
                capability,
                deadline: pki.now().saturating_add(DurationMs::from_mins(10)),
                parent: None,
                audience: Audience::Principals([audience].into_iter().collect()),
                wake: WakeLevel::None,
                wake_targets: Default::default(),
            })
            .await
            .unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        let reference = alice.endpoint.sent_ref(id).await.unwrap();
        let judged = alice
            .endpoint
            .authorize_tool(reference, "summary".into(), args)
            .await
            .map_err(|error| error.outcome());
        assert_eq!(judged, expected);
    }
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stopped_member_cannot_queue_a_shared_reservation() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 6781, PrincipalKind::Agent).await;
    let endpoint = &member.endpoint;
    let client = BrokerClient::start(endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let space = endpoint
        .create_space(pki.template(SpaceTemplate::Swarm), SpaceKind::Group)
        .await
        .unwrap();
    common::permit_spend(&member, &client, space).await;
    let thread = endpoint.space_info(space).await.unwrap().main_thread;
    let capability = endpoint
        .request_capability(space, "send".into(), DurationMs::from_mins(10))
        .await
        .unwrap();
    let work = RequestSpec {
        space,
        thread,
        op: "send".into(),
        args: Vec::new(),
        capability,
        deadline: pki.now().saturating_add(DurationMs::from_mins(10)),
        parent: None,
        audience: Audience::ThreadSubscribers,
        wake: WakeLevel::None,
        wake_targets: Default::default(),
    };
    assert_eq!(
        endpoint.request(work.clone()).await.unwrap_err().outcome(),
        Outcome::BudgetDenied
    );
    let stop = endpoint
        .andon(
            space,
            rtk_sdk::AndonScope::Principal(member.principal),
            rtk_proto::AndonControl::StopExecution,
            true,
        )
        .await
        .unwrap();
    let seq = client.wait_accepted(stop, WAIT).await.unwrap();
    eventually(endpoint, || async {
        endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    let result = endpoint
        .request_with_budget(
            work,
            Some(rtk_proto::BudgetClaim {
                ledger: "compute".into(),
                amount: 1,
            }),
        )
        .await;
    assert_eq!(result.unwrap_err().outcome(), Outcome::PolicyDenied);
    client.close().await;
}
