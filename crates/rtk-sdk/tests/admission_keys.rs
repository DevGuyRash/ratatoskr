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
    let request = carol
        .endpoint
        .seal_join_request(
            first.clone(),
            rtk_proto::KeyPackageRef([1; 32]),
            "untrusted join request data".into(),
        )
        .await
        .unwrap();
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
