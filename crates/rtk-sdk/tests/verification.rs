//! §7.7/§18.5: compare authenticated views, attribute actual contradictions, never clear them
//! with later matching input. Exercise the network receive path on both primary backends.
mod common;
use common::{Member, Pki, WAIT, direct_space, eventually, introduce};
use rtk_crypto::KeyStore;
use rtk_proto::{Payload, PrincipalKind, Signed};
use rtk_sdk::{BrokerClient, Compose, SpaceState};
use rtk_types::{HasOutcome, Outcome, Seq};

async fn comparison<P, J>(pki: &Pki, broker: &common::TestBroker<P, J>, names: Option<Seq>)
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
        .send_text(space, thread, "still before the fork".into())
        .await
        .unwrap();
    a.wait_accepted(post, WAIT).await.unwrap();
    let mut first = view.checkpoint.statement.clone();
    // Whatever position the lie is about, it is found out where it is sequenced.
    first.position = names.unwrap_or(Seq(first.position.0 + 2));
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
    let mut second = first.clone();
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
    let lie = b.wait_accepted(id, WAIT).await.unwrap();
    eventually(&alice.endpoint, || async {
        alice.endpoint.fork_response(space).await.ok()
            == Some(rtk_sdk::ForkResponse::MemberReinitialize {
                member: bob.principal,
                checkpoint: Seq(lie.0 - 1),
            })
    })
    .await;
    assert_eq!(
        alice.endpoint.space_info(space).await.unwrap().state,
        SpaceState::Contradicted
    );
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
    // Only what came before the fork carries over, not the statement that completed the lie.
    let solo = || pki.template(rtk_policy::SpaceTemplate::Solo);
    let conflicting = bob.endpoint.sent_ref(id).await.unwrap();
    for (survivors, carry) in [
        (None, vec![carried, conflicting]),
        (Some([alice.principal, bob.principal].into()), vec![carried]),
    ] {
        assert_eq!(
            alice
                .endpoint
                .propose_reinitialization(space, survivors, carry, solo())
                .await
                .unwrap_err()
                .outcome(),
            Outcome::PolicyDenied
        );
    }
    let proposed = alice
        .endpoint
        .propose_reinitialization(space, None, vec![carried], solo())
        .await
        .unwrap();
    assert!(proposed.invitations.is_empty(), "nobody else is left");
    let agreed = &proposed.plan.checkpoint.statement;
    assert_eq!(agreed.position, Seq(lie.0 - 1));
    // Nothing exists before Alice's human confirmed exactly this.
    let refused = alice
        .endpoint
        .reinitialize(proposed.plan.destination, vec![])
        .await
        .unwrap_err();
    assert_eq!(refused.outcome(), Outcome::CeremonyRequired);
    let rendered = alice.endpoint.proposal(proposed.proposal).await.unwrap();
    assert!(rendered.text.contains(&bob.principal.to_string()));
    assert!(rendered.text.contains(&format!(
        "Principal {} creates the new space",
        alice.principal
    )));
    let confirmation = common::confirmed(&alice, proposed.proposal).await;
    alice
        .endpoint
        .confirm_recovery(proposed.proposal, confirmation)
        .await
        .unwrap();
    let fresh = alice
        .endpoint
        .reinitialize(proposed.plan.destination, vec![])
        .await
        .unwrap();
    alice.endpoint.publish_space(&a, fresh).await.unwrap();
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
    comparison(&pki, &broker, Some(Seq(0))).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn member_checkpoint_equivocation_on_postgresql() {
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    comparison(&pki, &broker, None).await;
}
