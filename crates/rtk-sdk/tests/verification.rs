//! §7.7/§18.5: compare authenticated views, attribute actual contradictions, never clear them
//! with later matching input. Exercise the network receive path on both primary backends.
mod common;
#[path = "common/damage.rs"]
mod damage;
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
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send_text(space, thread, "agreed pre-fork state".into())
        .await
        .unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    let carried = alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    let agreed = alice.endpoint.checkpoint(space).await.unwrap();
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
    let post = alice
        .endpoint
        .send_text(space, thread, "post-checkpoint state excluded".into())
        .await
        .unwrap();
    a.wait_accepted(post, WAIT).await.unwrap();
    let post = alice.endpoint.sent_ref(post).await.unwrap();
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
    let plan = rtk_sdk::ReinitializationPlan {
        source: space,
        checkpoint: agreed,
        survivors: [alice.principal].into_iter().collect(),
        carry: vec![carried],
        template: pki.template(rtk_policy::SpaceTemplate::Solo),
    };
    // P8: verify the signed local checkpoint before comparing it to the peer's plan.
    let key = [
        space.as_bytes().as_slice(),
        &plan.checkpoint.statement.position.0.to_be_bytes(),
    ]
    .concat();
    let damage = damage::DamagedBody::record_changed(&alice, "own-checkpoint", key, |bytes| {
        let mut checkpoint: Signed<rtk_proto::Checkpoint> = rtk_codec::from_slice(bytes).unwrap();
        checkpoint.statement.epoch_authenticator[0] ^= 1;
        *bytes = rtk_codec::to_vec(&checkpoint).unwrap();
    });
    let error = alice
        .endpoint
        .agree_reinitialization(plan.clone(), None)
        .await
        .unwrap_err();
    assert!(matches!(error, rtk_sdk::SdkError::Store(_)), "{error:?}");
    damage.lift();
    let mut bad = plan.clone();
    bad.carry.push(post);
    assert_eq!(
        alice
            .endpoint
            .agree_reinitialization(bad, None)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let rtk_sdk::SdkError::CeremonyRequired(proposal) = alice
        .endpoint
        .agree_reinitialization(plan.clone(), None)
        .await
        .unwrap_err()
    else {
        panic!("reinitialization needs confirmation")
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
    let rendered = alice.endpoint.proposal(proposal).await.unwrap();
    assert!(rendered.text.contains(&bob.principal.to_string()));
    let confirmation = alice
        .endpoint
        .confirm_proposal(
            rendered.proposal,
            rtk_proto::CeremonyDecision::Confirm,
            rtk_proto::CeremonyChannel::SeparateDevice,
        )
        .await
        .unwrap();
    let agreement = alice
        .endpoint
        .agree_reinitialization(plan.clone(), Some(confirmation))
        .await
        .unwrap();
    let fresh = alice
        .endpoint
        .reinitialize(plan, vec![agreement])
        .await
        .unwrap();
    assert_ne!(fresh, space);
    let history = alice.endpoint.recovered_history(fresh).await.unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].0, carried);
    assert!(matches!(&history[0].1, Payload::Text(t) if t.text == "agreed pre-fork state"));
    assert_eq!(
        alice
            .endpoint
            .invite(fresh, bob.principal)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let fresh_thread = alice.endpoint.space_info(fresh).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send_text(fresh, fresh_thread, "new independent group".into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    assert_eq!(
        alice.endpoint.space_info(space).await.unwrap().state,
        SpaceState::Contradicted
    );
    alice.endpoint.burn_local(carried).await.unwrap();
    assert!(
        alice
            .endpoint
            .recovered_history(fresh)
            .await
            .unwrap()
            .is_empty()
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
