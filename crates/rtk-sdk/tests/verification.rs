//! §7.7/§18.5: compare authenticated views, attribute actual contradictions, never clear them
//! with later matching input. Exercise the network receive path on both primary backends.
mod common;
use common::{Member, Pki, WAIT, direct_space, eventually, introduce};
use rtk_crypto::KeyStore;
use rtk_proto::{Payload, PrincipalKind, Signed};
use rtk_sdk::{BrokerClient, Compose, SpaceState};
use rtk_types::{HasOutcome, Outcome, Seq};

async fn comparison<P, J>(pki: &Pki, broker: &common::TestBroker<P, J>)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let alice = Member::enroll(pki, 4301, PrincipalKind::Human).await;
    let bob = Member::enroll(pki, 4302, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = direct_space(pki, &alice, &a, &bob).await;
    eventually(&alice.endpoint, || async {
        alice.endpoint.space_info(space).await.unwrap().cursor
            == bob.endpoint.space_info(space).await.unwrap().cursor
    })
    .await;
    let view = bob.endpoint.comparison(space).await.unwrap();
    assert!(matches!(
        alice.endpoint.compare_peer(view.clone()).await.unwrap(),
        rtk_kt::VerificationState::Verified { .. }
    ));
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let signer = bob
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let mut first = view.checkpoint.statement.clone();
    first.position = Seq(first.position.0 + 2);
    let id = bob
        .endpoint
        .send(Compose::new(
            space,
            thread,
            Payload::Checkpoint(Signed::sign(first.clone(), &signer).unwrap()),
        ))
        .await
        .unwrap();
    let seq = b.wait_accepted(id, WAIT).await.unwrap();
    eventually(&alice.endpoint, || async {
        alice.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    let mut second = first;
    second.epoch_authenticator[0] ^= 1;
    let id = bob
        .endpoint
        .send(Compose::new(
            space,
            thread,
            Payload::Checkpoint(Signed::sign(second, &signer).unwrap()),
        ))
        .await
        .unwrap();
    b.wait_accepted(id, WAIT).await.unwrap();
    eventually(&alice.endpoint, || async {
        alice.endpoint.space_info(space).await.unwrap().state == SpaceState::Contradicted
    })
    .await;
    let rtk_kt::VerificationState::Contradicted { evidence } =
        alice.endpoint.peer_verification(space).await.unwrap()
    else {
        panic!("preserved contradiction");
    };
    assert_eq!(
        evidence.attributed_party(),
        Some(rtk_kt::Attribution::Device {
            principal: bob.principal,
            device: bob.device
        })
    );
    assert!(matches!(
        alice.endpoint.compare_peer(view).await.unwrap(),
        rtk_kt::VerificationState::Contradicted { .. }
    ));
    assert_eq!(
        alice
            .endpoint
            .send_text(space, thread, "blocked".into())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    a.close().await;
    b.close().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn member_checkpoint_equivocation_on_sqlite() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    comparison(&pki, &broker).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn member_checkpoint_equivocation_on_postgresql() {
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    comparison(&pki, &broker).await;
}
