//! Admission-key distribution (PRD §13.9, P8 and §10.1): peer refusals stay distinct from
//! damage to a receiver key this endpoint recorded publishing.
mod common;
use common::{Member, Pki, WAIT, eventually, introduce, join};
use rtk_policy::{Right, SpaceTemplate};
use rtk_proto::PrincipalKind;
use rtk_sdk::{AuthorityRules, BrokerClient, SpaceKind};
use rtk_types::{HasOutcome, Outcome};

async fn admission_keys<P, J>(pki: &Pki, broker: &common::TestBroker<P, J>)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let alice = Member::enroll(pki, 6501, PrincipalKind::Human).await;
    let bob = Member::enroll(pki, 6502, PrincipalKind::Human).await;
    let carol = Member::enroll(pki, 6503, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    introduce(&alice, &carol).await;
    introduce(&bob, &carol).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(pki, &alice, &a, &bob, space).await;
    let id = alice
        .endpoint
        .publish_admission_receiver(space)
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let id = alice.endpoint.rotate_admission_key(space).await.unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    let first = alice.endpoint.admission_public_key(space).await.unwrap();
    let prepared = carol
        .endpoint
        .prepare_join_request_with_key(
            space,
            rtk_types::RequestId::from_bytes([9; 16]),
            first.clone(),
            "sealed note that must not reach the broker".into(),
        )
        .await
        .unwrap();
    assert!(
        !prepared
            .windows(b"sealed note that must not reach the broker".len())
            .any(|window| window == b"sealed note that must not reach the broker"),
        "join notes are sealed to the admission key"
    );
    let window = rtk_types::DurationMs::from_days(21);
    for member in [&alice, &bob, &carol] {
        member
            .endpoint
            .configure_operational_defaults(rtk_types::OperationalDefaults {
                airlock_window: window,
                ..Default::default()
            })
            .await
            .unwrap();
    }
    let earliest = pki.now().saturating_add(window);
    let request = carol
        .endpoint
        .seal_join_request(
            first.clone(),
            rtk_proto::KeyPackageRef([1; 32]),
            "untrusted join request data".into(),
        )
        .await
        .unwrap();
    assert!(
        alice
            .endpoint
            .open_join_request(request.clone())
            .await
            .unwrap()
            .expires
            >= earliest
    );
    assert_eq!(
        alice
            .endpoint
            .open_join_request(request.clone())
            .await
            .unwrap()
            .requester,
        carol.principal
    );
    assert_eq!(
        bob.endpoint
            .open_join_request(request)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotAdmitted
    );
    let rights = |invite: bool| {
        let mut names = vec!["read", "send", "claim", "request:root"];
        if invite {
            names.push("invite");
        }
        names.into_iter().map(|r| Right::new(r).unwrap()).collect()
    };
    let id = alice
        .endpoint
        .publish_authority(
            space,
            bob.principal,
            AuthorityRules {
                rights: Some(rights(true)),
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
    assert_eq!(
        alice
            .endpoint
            .admission_public_key(space)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    assert_eq!(
        alice
            .endpoint
            .rotate_admission_key(space)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    let id = bob
        .endpoint
        .publish_admission_receiver(space)
        .await
        .unwrap();
    let seq = b.wait_accepted(id, WAIT).await.unwrap();
    eventually(&alice.endpoint, || async {
        alice.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    let id = alice.endpoint.rotate_admission_key(space).await.unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    let second = alice.endpoint.admission_public_key(space).await.unwrap();
    assert_ne!(second.public, first.public);
    let request = carol
        .endpoint
        .seal_join_request(
            second.clone(),
            rtk_proto::KeyPackageRef([2; 32]),
            "second request".into(),
        )
        .await
        .unwrap();
    assert_eq!(
        bob.endpoint.open_join_request(request).await.unwrap().note,
        "second request"
    );
    let id = alice
        .endpoint
        .publish_authority(
            space,
            bob.principal,
            AuthorityRules {
                rights: Some(rights(false)),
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
    let id = alice.endpoint.rotate_admission_key(space).await.unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    let third = alice.endpoint.admission_public_key(space).await.unwrap();
    assert_ne!(third.public, second.public);
    let request = carol
        .endpoint
        .seal_join_request(
            third,
            rtk_proto::KeyPackageRef([3; 32]),
            "current holders only".into(),
        )
        .await
        .unwrap();
    assert_eq!(
        alice
            .endpoint
            .open_join_request(request.clone())
            .await
            .unwrap()
            .note,
        "current holders only"
    );
    assert_eq!(
        bob.endpoint
            .open_join_request(request)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotAdmitted
    );
    let old = carol
        .endpoint
        .seal_join_request(
            first,
            rtk_proto::KeyPackageRef([4; 32]),
            "obsolete key".into(),
        )
        .await
        .unwrap();
    assert_eq!(
        alice
            .endpoint
            .open_join_request(old)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotAdmitted
    );
    a.close().await;
    b.close().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admission_keys_on_sqlite() {
    let pki = common::system_pki();
    admission_keys(&pki, &pki.sqlite_broker()).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admission_keys_on_postgresql() {
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    admission_keys(&pki, &broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unsolicited_share_is_a_peer_verdict_but_a_lost_published_receiver_is_a_local_fault() {
    use rtk_crypto::{KeyClass, KeyStore, SeededRng, StatementClass, X25519Secret};
    use rtk_proto::{ControlPayload, Payload, Statement};
    use rtk_types::Generation;
    use std::collections::BTreeMap;

    // The wire shape is independently assembled by a member outside the SDK's send checks.
    #[derive(serde::Serialize, serde::Deserialize)]
    struct Distribution {
        public: rtk_sdk::AdmissionPublicKey,
        holders: [u8; 32],
        issuer: rtk_types::DeviceId,
        shares: BTreeMap<rtk_types::DeviceId, rtk_crypto::HpkeEnvelope>,
    }
    impl Statement for Distribution {
        fn statement_class(&self) -> StatementClass {
            StatementClass::new("ratatoskr.sdk.admission-key", KeyClass::Device)
        }
    }
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 6511, PrincipalKind::Human).await;
    let mut raw = common::raw::RawDevice::new(&pki, 6512);
    let controllers = common::controllers(raw.principal);
    let mut credential = raw.facts.credential.statement.clone();
    credential.controller_set = Some(controllers.clone());
    raw.facts.credential = rtk_proto::Signed::sign(credential, &pki.authority).unwrap();
    alice
        .endpoint
        .record_principal(raw.facts.clone())
        .await
        .unwrap();
    alice
        .endpoint
        .record_posture(
            rtk_proto::Signed::sign(
                rtk_sdk::MemberPosture {
                    principal: raw.principal,
                    device: raw.device,
                    generation: Generation(1),
                    at: pki.now(),
                    expires: raw.facts.credential.statement.expiry,
                    declaration: rtk_policy::MemberDeclaration {
                        controller_separation: rtk_types::ControllerSeparation::Cc1,
                        ..Default::default()
                    },
                    controllers: controllers
                        .keys()
                        .iter()
                        .map(|key| rtk_sdk::ControllerLocation {
                            key: key.clone(),
                            separation: rtk_types::ControllerSeparation::Cc1,
                            on_agent_host: false,
                        })
                        .collect(),
                    issued: None,
                },
                &pki.root,
            )
            .unwrap(),
        )
        .await
        .unwrap();
    raw.know(&alice.facts);
    broker.register_device(raw.device, raw.signer.verifying_key().unwrap());
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let invitation = alice.endpoint.invite(space, raw.principal).await.unwrap();
    let pending = alice
        .endpoint
        .admit(raw.offer(&pki, invitation))
        .await
        .unwrap();
    a.wait_accepted(pending.commit, WAIT).await.unwrap();
    raw.join(&pki, &alice.endpoint.welcome(pending).await.unwrap());
    let id = alice
        .endpoint
        .publish_authority(
            space,
            raw.principal,
            AuthorityRules {
                rights: Some(
                    ["read", "send", "invite"]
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
    a.close().await;

    let holders: BTreeMap<_, _> = [(alice.device, alice.principal), (raw.device, raw.principal)]
        .into_iter()
        .collect();
    let digest = rtk_proto::tagged_digest("ratatoskr.sdk.admission-holders", &holders).unwrap();
    let seed = [42; 32];
    let public = X25519Secret::generate(&mut SeededRng::from_u64(6513));
    // The generated key below is only the seal target, never a published receiver.
    let unsolicited = X25519Secret::generate(&mut SeededRng::from_u64(6514));
    let make = |raw: &mut common::raw::RawDevice, info: &rtk_sdk::SpaceInfo, generation: u64| {
        let key = rtk_sdk::AdmissionPublicKey {
            space,
            generation: Generation(generation),
            public: public.public_key(),
        };
        let aad = rtk_codec::to_vec(&key).unwrap();
        let shares = holders
            .keys()
            .map(|device| {
                (
                    *device,
                    rtk_crypto::hpke_seal(
                        &unsolicited.public_key(),
                        b"ratatoskr.admission-key",
                        &aad,
                        &seed,
                    )
                    .unwrap(),
                )
            })
            .collect();
        let signed = raw
            .signer
            .sign_statement(Distribution {
                public: key,
                holders: digest,
                issuer: raw.device,
                shares,
            })
            .unwrap();
        let body = rtk_proto::SealedBody::new(
            Payload::Control(ControlPayload::Domain {
                name: "rtk-sdk.admission-key".into(),
                body: rtk_codec::to_vec(&signed).unwrap(),
            }),
            raw.franking(),
        );
        let request = rtk_types::RequestId::from_bytes([generation as u8; 16]);
        let header = rtk_proto::PublicHeader {
            space,
            thread: info.main_thread,
            sender_device: raw.device,
            kind: rtk_types::Kind::Control,
            op_class: rtk_types::OpClass::Inform,
            request_id: request,
            parent_request: None,
            ancestry_digest: rtk_proto::AncestryDigest::root(&space, &request),
            hop_count: 0,
            claimed_state_change: None,
            claim_generation: Generation(0),
            size_bucket: rtk_proto::SizeBucket(0),
            audience: rtk_proto::Audience::ThreadSubscribers,
            wake_requested: rtk_types::WakeLevel::None,
            wake_targets: Default::default(),
            budget_claim: None,
            burn_class: Default::default(),
            retention_class: Default::default(),
            effect_class: None,
            idempotency_key: rtk_proto::IdempotencyKey([generation as u8; 16]),
            file_commitment: None,
            content_commitment: rtk_crypto::ContentCommitment([0; 32]),
            policy_generation: info.policy_generation,
            capability_ref: None,
            prev_link: rtk_proto::ChainLink::GENESIS,
        };
        raw.seal(&pki, space, header, &body)
    };
    let info = alice.endpoint.space_info(space).await.unwrap();
    let answer = broker
        .sequence_raw(raw.device, make(&mut raw, &info, 1))
        .await;
    let accepted: rtk_proto::SendAccepted = answer.open().unwrap();
    let message = accepted.annotation.statement.message_ref();
    let delivery = broker
        .log(space)
        .await
        .into_iter()
        .find(|d| d.annotation.statement.seq == message.seq)
        .unwrap();
    let report = alice
        .endpoint
        .process_delivery(delivery)
        .await
        .unwrap()
        .into_iter()
        .find(|report| report.message == message)
        .unwrap();
    assert_eq!(
        report.denial,
        Some(rtk_proto::Denial {
            sealed_rule: None,
            message,
            outcome: Outcome::PolicyInputStale,
        }),
        "an unsolicited share is refused with its peer verdict"
    );
    assert_eq!(
        alice
            .endpoint
            .admission_public_key(space)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    assert_eq!(
        alice.endpoint.space_info(space).await.unwrap().cursor,
        message.seq
    );

    // Publishing is local evidence; from then on a lost key must hold the delivery for retry.
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    let id = alice
        .endpoint
        .publish_admission_receiver(space)
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    a.close().await;
    let name = format!("rtk-sdk.admission-receiver.{space}");
    let receiver = alice.keystore.agreement_key(&name).unwrap().unwrap();
    assert!(alice.keystore.remove(&name).unwrap());
    let info = alice.endpoint.space_info(space).await.unwrap();
    let answer = broker
        .sequence_raw(raw.device, make(&mut raw, &info, 2))
        .await;
    let accepted: rtk_proto::SendAccepted = answer.open().unwrap();
    let delivery = broker
        .log(space)
        .await
        .into_iter()
        .find(|d| d.annotation.statement.seq == accepted.annotation.statement.seq)
        .unwrap();
    let error = alice.endpoint.process_delivery(delivery).await.unwrap_err();
    assert!(matches!(error, rtk_sdk::SdkError::Store(_)), "{error:?}");
    assert_eq!(
        alice.endpoint.space_info(space).await.unwrap().cursor,
        info.cursor
    );
    alice.keystore.put_agreement_key(&name, &receiver).unwrap();
    // A live client advances again once the key is back; this hostile envelope is then a
    // definite decryption refusal, rather than a local storage fault.
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    let id = alice
        .endpoint
        .send_text(space, info.main_thread, "client continues".into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    a.close().await;
}
