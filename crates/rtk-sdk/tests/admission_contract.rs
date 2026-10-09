//! Device claims are authenticated context, never grants of admission authority (§4.3).
mod common;

use common::{Member, WAIT, introduce, join};
use rtk_crypto::{KeyClass, KeyStore, StatementClass};
use rtk_identity::{AdmissionRight, CommitterAdmission};
use rtk_policy::SpaceTemplate;
use rtk_proto::{KeyPackageRef, PrincipalKind, Signed};
use rtk_sdk::{BrokerClient, JoinDecision, SpaceKind, SpaceState};
use rtk_types::{HasOutcome, OpClass, Outcome};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_current_committing_device_can_authenticate_a_claim() {
    let pki = common::system_pki();
    let alice = Member::enroll(&pki, 7501, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 7502, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let claim = CommitterAdmission {
        space,
        candidate_principal: bob.principal,
        committer_principal: alice.principal,
        committer: alice.device,
        right: AdmissionRight::Invite,
        key_package_ref: KeyPackageRef([23; 32]),
        policy_generation: 1,
    };
    // A hostile broker can still produce its former statement class, but it grants no right.
    let broker_claim = Signed {
        signature: pki
            .broker
            .sign(
                StatementClass::new(
                    "ratatoskr.identity.admission-authorization",
                    KeyClass::Broker,
                ),
                &claim,
            )
            .unwrap(),
        statement: claim.clone(),
    };
    assert_eq!(
        bob.endpoint
            .record_committer_admission(broker_claim)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::SignatureInvalid
    );
    let other_key = bob
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let forged = Signed::sign(claim.clone(), &other_key).unwrap();
    assert_eq!(
        bob.endpoint
            .record_committer_admission(forged)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::SignatureInvalid
    );
    let key = alice
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let signed = Signed::sign(claim, &key).unwrap();
    bob.endpoint
        .record_committer_admission(signed.clone())
        .await
        .unwrap();
    let removal = Signed::sign(
        rtk_identity::DeviceSetRemoval {
            principal: alice.principal,
            device: alice.device,
            removed_at: pki.now(),
        },
        &key,
    )
    .unwrap();
    bob.endpoint
        .record_device_removal(removal, key.verifying_key())
        .await
        .unwrap();
    assert_eq!(
        bob.endpoint
            .record_committer_admission(signed)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotAdmitted,
        "a previously valid claim cannot resurrect a revoked committer"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admission_claims_for_other_packages_and_generations_cannot_replace_the_pending_add() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 7511, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 7512, PrincipalKind::Human).await;
    let carol = Member::enroll(&pki, 7513, PrincipalKind::Human).await;
    for (a, b) in [(&alice, &bob), (&alice, &carol), (&bob, &carol)] {
        introduce(a, b).await;
    }
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&pki, &alice, &a, &bob, space).await;
    b.close().await;
    let before = bob.endpoint.space_info(space).await.unwrap();
    let invitation = alice.endpoint.invite(space, carol.principal).await.unwrap();
    let JoinDecision::Offer(offer) = carol
        .endpoint
        .consider_invitation(invitation)
        .await
        .unwrap()
    else {
        panic!("Carol consents")
    };
    let package = offer.consent.statement.key_package_ref;
    let pending = alice.endpoint.admit(*offer).await.unwrap();
    let commit_seq = a.wait_accepted(pending.commit, WAIT).await.unwrap();
    let deliveries: Vec<_> = broker
        .log(space)
        .await
        .into_iter()
        .filter(|d| d.annotation.statement.seq > before.cursor)
        .collect();
    let commit = deliveries
        .iter()
        .find(|d| d.annotation.statement.seq == commit_seq)
        .unwrap()
        .clone();
    assert_eq!(commit.header.statement.op_class, OpClass::Membership);
    for delivery in deliveries
        .into_iter()
        .filter(|d| d.annotation.statement.seq < commit_seq)
    {
        let reports = bob.endpoint.process_delivery(delivery).await.unwrap();
        assert!(reports.iter().all(|r| r.denial.is_none()));
    }
    let key = alice
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let generation = commit.header.statement.policy_generation.0;
    for (key_package_ref, policy_generation) in [
        (KeyPackageRef([24; 32]), generation),
        (package, generation + 1),
    ] {
        let unrelated = Signed::sign(
            CommitterAdmission {
                space,
                candidate_principal: carol.principal,
                committer_principal: alice.principal,
                committer: alice.device,
                right: AdmissionRight::Invite,
                key_package_ref,
                policy_generation,
            },
            &key,
        )
        .unwrap();
        bob.endpoint
            .record_committer_admission(unrelated)
            .await
            .unwrap();
    }
    let reports = bob.endpoint.process_delivery(commit).await.unwrap();
    assert!(reports.iter().all(|r| r.denial.is_none()));
    let after = bob.endpoint.space_info(space).await.unwrap();
    assert_eq!(after.state, SpaceState::Active);
    assert_eq!(after.epoch, before.epoch + 1);
    assert!(after.members.contains(&carol.principal));
    assert_eq!(
        bob.endpoint
            .invite(space, alice.principal)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied,
        "receiving valid claims does not give Bob the invite right"
    );
    a.close().await;
}
