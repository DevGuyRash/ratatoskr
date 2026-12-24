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
    // A claim about something else in between hides nothing.
    let mut between = first.clone();
    between.position = Seq(first.position.0 + 1_000);
    between.epoch += 1_000;
    let id = bob
        .endpoint
        .send(Compose::new(
            space,
            thread,
            Payload::Checkpoint(Signed::sign(between, &signer).unwrap()),
        ))
        .await
        .unwrap();
    b.wait_accepted(id, WAIT).await.unwrap();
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
    assert_eq!(
        alice
            .endpoint
            .propose_reinitialization(space, None, vec![carried, conflicting], solo())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    // Whoever takes the named member along decides that by name, and is told what it means.
    let along = alice
        .endpoint
        .propose_reinitialization(
            space,
            Some([alice.principal, bob.principal].into()),
            vec![],
            pki.template(rtk_policy::SpaceTemplate::Direct),
        )
        .await
        .unwrap();
    assert_eq!(along.plan.excluded, None);
    let shown = alice.endpoint.proposal(along.proposal).await.unwrap().text;
    assert!(
        shown.contains(&format!("Principal {} goes on all the same", bob.principal)),
        "{shown}"
    );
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

/// PRD §7.7: a member that the broker kept one of the two conflicting statements from can still go
/// on with the others. The proposer hands it both, and its own device checks them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_missed_a_statement_checks_the_ones_it_is_handed() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 4311, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 4312, PrincipalKind::Human).await;
    let carol = Member::enroll(&pki, 4313, PrincipalKind::Human).await;
    for (one, other) in [(&alice, &bob), (&alice, &carol), (&bob, &carol)] {
        introduce(one, other).await;
    }
    let clients = [&alice, &bob, &carol]
        .map(|member| BrokerClient::start(member.endpoint.clone(), broker.connector()));
    for client in &clients {
        client.connected(WAIT).await.unwrap();
    }
    let [a, b, c] = clients;
    let team = || pki.template(rtk_policy::SpaceTemplate::Team);
    let space = alice
        .endpoint
        .create_space(team(), rtk_sdk::SpaceKind::Group)
        .await
        .unwrap();
    common::join(&pki, &alice, &a, &bob, space).await;
    common::join(&pki, &alice, &a, &carol, space).await;
    let head = alice.endpoint.space_info(space).await.unwrap().cursor;
    for member in [&bob, &carol] {
        eventually(&member.endpoint, || async {
            member.endpoint.space_info(space).await.unwrap().cursor >= head
        })
        .await;
    }
    c.close().await;
    let read = carol.endpoint.space_info(space).await.unwrap().cursor;
    let signer = bob
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let thread = bob.endpoint.space_info(space).await.unwrap().main_thread;
    let first = bob
        .endpoint
        .chain_checkpoint(space)
        .await
        .unwrap()
        .statement;
    let mut second = first.clone();
    second.epoch_authenticator[0] ^= 1;
    let mut withheld = Seq(0);
    for claim in [first, second] {
        let id = bob
            .endpoint
            .send(Compose::new(
                space,
                thread,
                Payload::Checkpoint(Signed::sign(claim, &signer).unwrap()),
            ))
            .await
            .unwrap();
        withheld = b.wait_accepted(id, WAIT).await.unwrap();
    }
    eventually(&alice.endpoint, || async {
        alice.endpoint.fork_response(space).await.is_ok()
    })
    .await;
    for mut delivery in broker.log(space).await {
        let seq = delivery.annotation.statement.seq;
        if seq > read && seq <= withheld {
            if seq == withheld {
                delivery.mls.clear();
            }
            carol.endpoint.process_delivery(delivery).await.unwrap();
        }
    }
    assert_eq!(
        carol.endpoint.space_info(space).await.unwrap().state,
        SpaceState::Active
    );
    let proposed = alice
        .endpoint
        .propose_reinitialization(space, None, vec![], team())
        .await
        .unwrap();
    let [(to, invited)] = proposed.invitations.as_slice() else {
        panic!("one invitation");
    };
    assert_eq!(*to, carol.principal);
    // Somebody else's name on the same statements is no proof.
    let mut framed = invited.clone();
    framed.plan.excluded = Some(alice.principal);
    assert_eq!(
        carol
            .endpoint
            .answer_reinitialization(framed)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let rtk_sdk::SdkError::CeremonyRequired(proposal) = carol
        .endpoint
        .answer_reinitialization(invited.clone())
        .await
        .unwrap_err()
    else {
        panic!("Carol's human decides");
    };
    let shown = carol.endpoint.proposal(proposal).await.unwrap().text;
    assert!(shown.contains("This device checked that"), "{shown}");
    let confirmation = common::confirmed(&carol, proposal).await;
    carol
        .endpoint
        .confirm_recovery(proposal, confirmation)
        .await
        .unwrap();
    carol
        .endpoint
        .answer_reinitialization(invited.clone())
        .await
        .unwrap();
    for client in [a, b] {
        client.close().await;
    }
}

/// PRD §4.5, §7.7: a statement counts with the key it was signed with. A member that rotates its
/// key still agrees with what it said before, and cannot take a lie back by rotating.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_rotation_neither_spoils_an_honest_view_nor_hides_a_lie() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 4321, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 4322, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = direct_space(&pki, &alice, &a, &bob).await;
    let level = || async {
        let info = alice.endpoint.space_info(space).await.unwrap();
        info.cursor == bob.endpoint.space_info(space).await.unwrap().cursor
    };
    eventually(&alice.endpoint, level).await;
    let first = bob.endpoint.comparison(space).await.unwrap();
    assert!(matches!(
        alice.endpoint.compare_peer(first.clone()).await.unwrap(),
        rtk_kt::VerificationState::Verified { .. }
    ));

    let epoch = alice.endpoint.space_info(space).await.unwrap().epoch;
    let rotate = rtk_sdk::identity_ops::IdentityDecision::RotateDevice { device: bob.device };
    let proposal = bob
        .endpoint
        .prepare_identity_decision(rotate)
        .await
        .unwrap();
    let confirmation = common::confirmed(&bob, proposal).await;
    let rotated = || async { alice.endpoint.space_info(space).await.unwrap().epoch > epoch };
    // This broker keeps no identity journal, so the rotation gets as far as the space.
    tokio::select! {
        _ = bob.endpoint.confirm_identity(&b, proposal, confirmation) => {}
        () = eventually(&alice.endpoint, rotated) => {}
    }
    eventually(&alice.endpoint, rotated).await;
    eventually(&alice.endpoint, level).await;
    let next = bob
        .keystore
        .signing_key("rtk-sdk.device.next")
        .unwrap()
        .expect("the new key");

    let later = bob.endpoint.comparison(space).await.unwrap();
    let signed = |statement| rtk_kt::ComparisonArtifacts {
        checkpoint: Signed::sign(statement, &next).unwrap(),
        kt_checkpoint: later.kt_checkpoint.clone(),
    };
    for view in [later.clone(), signed(later.checkpoint.statement.clone())] {
        assert!(matches!(
            alice.endpoint.compare_peer(view).await.unwrap(),
            rtk_kt::VerificationState::Verified { .. }
        ));
    }
    let mut lie = first.checkpoint.statement;
    lie.epoch_authenticator[0] ^= 1;
    alice.endpoint.compare_peer(signed(lie)).await.unwrap();
    assert!(matches!(
        alice.endpoint.fork_response(space).await.unwrap(),
        rtk_sdk::ForkResponse::MemberReinitialize { member, .. } if member == bob.principal
    ));
    a.close().await;
    b.close().await;
}
