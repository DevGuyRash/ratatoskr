//! Admission carriers must preserve space progress and allow current-policy retries (§4.3).
mod common;

use common::{Member, WAIT, introduce, join};
use rtk_crypto::KeyStore;
use rtk_identity::{AdmissionRight, CommitterAdmission};
use rtk_policy::{Right, SpaceTemplate};
use rtk_proto::{KeyPackageRef, PrincipalKind, Signed};
use rtk_sdk::{AuthorityRules, BrokerClient, SpaceKind};
use rtk_types::Outcome;

// An ordinary member cannot hold up the log, even if the candidate facts are missing.
async fn unauthorized_carrier(erin_known: bool) {
    #[derive(serde::Serialize)]
    struct Carrier {
        egress: Option<Signed<rtk_labels::inventory::EgressDeclaration>>,
        consent: Signed<rtk_proto::JoinConsent>,
        certificate: Signed<rtk_proto::DeviceCertificate>,
        committer: Signed<CommitterAdmission>,
        join_intent: Option<Signed<rtk_sdk::JoinIntent>>,
        /// The committer's posture, for the space's floor.
        admitter: Option<Signed<rtk_sdk::MemberPosture>>,
    }
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 9501, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 9502, PrincipalKind::Human).await;
    let dave = Member::enroll(&pki, 9503, PrincipalKind::Human).await;
    let erin = Member::enroll(&pki, 9504, PrincipalKind::Human).await;
    for (a, b) in [
        (&alice, &bob),
        (&alice, &dave),
        (&bob, &dave),
        (&dave, &erin),
    ] {
        introduce(a, b).await;
    }
    if erin_known {
        introduce(&alice, &erin).await;
        introduce(&bob, &erin).await;
    }
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    let d = BrokerClient::start(dave.endpoint.clone(), broker.connector());
    for client in [&a, &b, &d] {
        client.connected(WAIT).await.unwrap();
    }
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&pki, &alice, &a, &bob, space).await;
    join(&pki, &alice, &a, &dave, space).await;
    b.close().await;
    let before = bob.endpoint.space_info(space).await.unwrap().cursor;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let dkey = dave
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let ekey = erin
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let package = KeyPackageRef([77; 32]);
    let forged = Carrier {
        admitter: dave.endpoint.posture(dave.device).await.unwrap(),
        egress: None,
        join_intent: None,
        consent: Signed::sign(
            rtk_proto::JoinConsent {
                space,
                key_package_ref: package,
                inviter_principal: dave.principal,
                expiry: pki
                    .now()
                    .saturating_add(rtk_types::DurationMs::from_hours(1)),
                redemption: None,
            },
            &ekey,
        )
        .unwrap(),
        certificate: erin.facts.chain[0].certificate.clone(),
        committer: Signed::sign(
            CommitterAdmission {
                space,
                candidate_principal: erin.principal,
                committer_principal: dave.principal,
                committer: dave.device,
                right: AdmissionRight::Invite,
                key_package_ref: package,
                policy_generation: 1,
            },
            &dkey,
        )
        .unwrap(),
    };
    let _attack = dave
        .endpoint
        .send(rtk_sdk::Compose::new(
            space,
            thread,
            rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                name: "rtk-sdk.admission".into(),
                body: rtk_codec::to_vec(&(rtk_codec::RECORD_VERSION, &forged)).unwrap(),
            }),
        ))
        .await
        .unwrap();
    // A hostile sender may refuse its own carrier; use the broker's sequence as evidence.
    common::eventually(&dave.endpoint, || async {
        broker.log(space).await.last().is_some_and(|delivery| {
            delivery.header.statement.sender_device == dave.device
                && delivery.annotation.statement.seq > before
        })
    })
    .await;
    let carrier_seq = broker
        .log(space)
        .await
        .last()
        .unwrap()
        .annotation
        .statement
        .seq;
    // The creator now speaks into her own space.
    let text = alice
        .endpoint
        .send(rtk_sdk::Compose::new(
            space,
            thread,
            rtk_proto::Payload::Text(rtk_proto::TextPayload {
                text: "creator speaks".into(),
                supersedes: None,
            }),
        ))
        .await
        .unwrap();
    let text_seq = a.wait_accepted(text, WAIT).await.unwrap();
    let text_ref = alice.endpoint.sent_ref(text).await.unwrap();
    let log = broker.log(space).await;
    assert!(text_seq > carrier_seq);
    for delivery in log
        .into_iter()
        .filter(|d| d.annotation.statement.seq > before && d.annotation.statement.seq <= text_seq)
    {
        let seq = delivery.annotation.statement.seq;
        let reports = bob.endpoint.process_delivery(delivery).await.unwrap();
        assert!(reports.iter().any(|report| report.message.seq == seq));
        for report in reports {
            assert_eq!(
                report.denial.map(|denial| denial.outcome),
                (report.message.seq == carrier_seq).then_some(Outcome::PolicyDenied),
                "the admission carrier is denied before candidate facts can block progress"
            );
        }
    }
    for member in [&alice, &bob] {
        let info = member.endpoint.space_info(space).await.unwrap();
        assert_eq!(info.cursor, text_seq);
        assert_eq!(info.state, rtk_sdk::SpaceState::Active);
        let body = member.endpoint.body(text_ref).await.unwrap();
        assert!(
            matches!(body.payload, rtk_proto::Payload::Text(text) if text.text == "creator speaks")
        );
    }
    a.close().await;
    d.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ordinary_member_carrier_with_known_candidate_cannot_block_progress() {
    unauthorized_carrier(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ordinary_member_carrier_with_unknown_candidate_cannot_block_progress() {
    unauthorized_carrier(false).await;
}

// Retry an Add with the same offer after a carrier was sequenced but no commit was accepted.
// With `change_policy` the retried carrier differs only in `policy_generation`.
async fn admission_retry(send_earlier: bool, change_policy: bool) {
    #[derive(serde::Serialize)]
    struct Carrier {
        egress: Option<Signed<rtk_labels::inventory::EgressDeclaration>>,
        consent: Signed<rtk_proto::JoinConsent>,
        certificate: Signed<rtk_proto::DeviceCertificate>,
        committer: Signed<CommitterAdmission>,
        join_intent: Option<Signed<rtk_sdk::JoinIntent>>,
        /// The committer's posture, for the space's floor.
        admitter: Option<Signed<rtk_sdk::MemberPosture>>,
    }
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 9521, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 9522, PrincipalKind::Human).await;
    let carol = Member::enroll(&pki, 9523, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    introduce(&alice, &carol).await;
    introduce(&bob, &carol).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    for client in [&a, &b] {
        client.connected(WAIT).await.unwrap();
    }
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&pki, &alice, &a, &bob, space).await;
    b.close().await;
    let before = bob.endpoint.space_info(space).await.unwrap();
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let invitation = alice.endpoint.invite(space, carol.principal).await.unwrap();
    let rtk_sdk::JoinDecision::Offer(offer) = carol
        .endpoint
        .consider_invitation(invitation)
        .await
        .unwrap()
    else {
        panic!("offer")
    };
    let package = offer.consent.statement.key_package_ref;
    let akey = alice
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let generation_now = alice
        .endpoint
        .space_info(space)
        .await
        .unwrap()
        .policy_generation;
    // The earlier attempt's carrier, byte-for-byte what `admit` produces.
    let earlier = Carrier {
        admitter: alice.endpoint.posture(alice.device).await.unwrap(),
        egress: offer.egress.clone(),
        join_intent: None,
        consent: offer.consent.clone(),
        certificate: offer.certificate.clone(),
        committer: Signed::sign(
            CommitterAdmission {
                space,
                candidate_principal: carol.principal,
                committer_principal: alice.principal,
                committer: alice.device,
                right: AdmissionRight::Invite,
                key_package_ref: package,
                policy_generation: generation_now.0,
            },
            &akey,
        )
        .unwrap(),
    };
    if send_earlier {
        let first = alice
            .endpoint
            .send(rtk_sdk::Compose::new(
                space,
                thread,
                rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                    name: "rtk-sdk.admission".into(),
                    body: rtk_codec::to_vec(&(rtk_codec::RECORD_VERSION, &earlier)).unwrap(),
                }),
            ))
            .await
            .unwrap();
        a.wait_accepted(first, WAIT).await.unwrap();
    }
    if change_policy {
        let id = alice
            .endpoint
            .publish_authority(
                space,
                bob.principal,
                AuthorityRules {
                    rights: Some([Right::new("send").unwrap()].into_iter().collect()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        common::eventually(&alice.endpoint, || async {
            alice
                .endpoint
                .space_info(space)
                .await
                .unwrap()
                .policy_generation
                > generation_now
        })
        .await;
    }
    let pending = alice.endpoint.admit(*offer).await.unwrap();
    let commit_seq = a.wait_accepted(pending.commit, WAIT).await.unwrap();
    for delivery in broker.log(space).await.into_iter().filter(|d| {
        d.annotation.statement.seq > before.cursor && d.annotation.statement.seq <= commit_seq
    }) {
        let reports = bob.endpoint.process_delivery(delivery).await.unwrap();
        assert!(reports.iter().all(|report| report.denial.is_none()));
    }
    let after = bob.endpoint.space_info(space).await.unwrap();
    assert_eq!(after.state, rtk_sdk::SpaceState::Active);
    assert_eq!(after.cursor, commit_seq);
    assert_eq!(after.epoch, before.epoch + 1);
    assert!(after.members.contains(&carol.principal));
    carol
        .endpoint
        .accept_welcome(alice.endpoint.welcome(pending).await.unwrap())
        .await
        .unwrap();
    assert_eq!(
        carol.endpoint.space_info(space).await.unwrap().epoch,
        after.epoch
    );
    a.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admission_retry_in_the_same_generation_succeeds() {
    admission_retry(true, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admission_retry_after_policy_generation_changes_succeeds() {
    admission_retry(true, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn first_admission_after_policy_generation_changes_succeeds() {
    admission_retry(false, true).await;
}
