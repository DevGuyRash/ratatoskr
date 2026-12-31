//! §7.7/§18.5: compare authenticated views, attribute actual contradictions, never clear them
//! with later matching input. Exercise the network receive path on both primary backends.
mod common;
use common::{Member, Pki, WAIT, direct_space, eventually, introduce};
use rtk_crypto::KeyStore;
use rtk_proto::{Payload, PrincipalKind, Signed};
use rtk_sdk::{BrokerClient, Compose, SpaceState};
use rtk_types::{HasOutcome, Outcome, Seq};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn members_disagree_on_burns_at_one_authority_position() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 4361, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 4362, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = direct_space(&pki, &alice, &a, &bob).await;
    let cursor = alice.endpoint.space_info(space).await.unwrap().cursor;
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= cursor
    })
    .await;
    for member in [&alice, &bob] {
        member
            .endpoint
            .apply_burn_feed(space, vec![], pki.burn_head(space, cursor))
            .await
            .unwrap();
    }
    let mut view = bob.endpoint.comparison(space).await.unwrap();
    let key = bob
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let mut statement = view.checkpoint.statement;
    statement.burns.as_mut().unwrap().hash[0] ^= 1;
    view.checkpoint = Signed::sign(statement, &key).unwrap();
    assert!(matches!(
        alice.endpoint.compare_peer(view).await.unwrap(),
        rtk_kt::VerificationState::Contradicted { .. }
    ));
    assert_eq!(
        alice.endpoint.space_info(space).await.unwrap().state,
        SpaceState::Contradicted
    );
    a.close().await;
    b.close().await;
}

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
    let mine = alice
        .endpoint
        .chain_checkpoint(space)
        .await
        .unwrap()
        .statement;
    let number = mine.safety_number().unwrap();
    assert_eq!(number, view.checkpoint.statement.safety_number().unwrap());
    let mut different = mine;
    different.epoch_authenticator[0] ^= 1;
    assert_ne!(number, different.safety_number().unwrap());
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
    // Whatever position the lie is about, it is found out where it is sequenced. Alice can't judge
    // the first claim alone, as it is about a position she has not read: one she can disprove by
    // herself stops the space at once and names nobody.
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
    // Nor does the named member go on because somebody lists it.
    let along = alice
        .endpoint
        .propose_reinitialization(
            space,
            Some([alice.principal, bob.principal].into()),
            vec![],
            pki.template(rtk_policy::SpaceTemplate::Direct),
        )
        .await;
    assert_eq!(along.unwrap_err().outcome(), Outcome::PolicyDenied);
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
    comparison(&pki, &broker, Some(Seq(1_000_000))).await;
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
    second_conflict(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_broker_conflict_stops_a_recovery_already_agreed() {
    second_conflict(true).await;
}

async fn second_conflict(broker_conflict: bool) {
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
    // Carol came after Bob, whose human is shown that before he sends again.
    common::confirm_growth(&bob, space).await;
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
    framed.plan.excluded = [alice.principal].into();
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
    let answer = carol
        .endpoint
        .answer_reinitialization(invited.clone())
        .await
        .unwrap();
    if broker_conflict {
        let confirmation = common::confirmed(&alice, proposed.proposal).await;
        alice
            .endpoint
            .confirm_recovery(proposed.proposal, confirmation)
            .await
            .unwrap();
        let destination = proposed.plan.destination;
        let mut welcomes = alice
            .endpoint
            .complete_reinitialization(&a, destination, vec![answer.clone()])
            .await
            .unwrap();
        let (_, welcome) = welcomes.pop().unwrap();

        // Both people agreed before they could prove the server had also lied.
        // Alice has already issued a Welcome, but Carol has not used it yet.
        let mut changed = broker
            .log(space)
            .await
            .into_iter()
            .find(|d| d.annotation.statement.seq == withheld)
            .unwrap();
        let mut statement = changed.annotation.statement.clone();
        statement.delivered_at = statement
            .delivered_at
            .saturating_add(rtk_types::DurationMs::from_mins(1));
        changed.annotation = Signed::sign(statement, &pki.broker).unwrap();
        for member in [&alice, &carol] {
            member
                .endpoint
                .process_delivery(changed.clone())
                .await
                .unwrap();
            assert!(matches!(
                member.endpoint.fork_response(space).await.unwrap(),
                rtk_sdk::ForkResponse::BrokerSuccession { .. }
            ));
        }
        let refused = |error: rtk_sdk::SdkError| {
            assert_eq!(error.outcome(), Outcome::Fenced);
            let reason = error.explanation().unwrap();
            assert!(reason.contains("fresh encrypted group"), "{reason}");
        };
        refused(
            alice
                .endpoint
                .complete_reinitialization(&a, destination, vec![answer])
                .await
                .unwrap_err(),
        );
        refused(
            carol
                .endpoint
                .answer_reinitialization(invited.clone())
                .await
                .unwrap_err(),
        );
        refused(
            carol
                .endpoint
                .join_reinitialized(welcome.clone())
                .await
                .unwrap_err(),
        );
        refused(carol.endpoint.accept_welcome(welcome).await.unwrap_err());
        assert_eq!(
            carol
                .endpoint
                .space_info(destination)
                .await
                .unwrap_err()
                .outcome(),
            Outcome::NotFound
        );
        for member in [&alice, &carol] {
            assert_eq!(
                member.endpoint.space_info(space).await.unwrap().state,
                SpaceState::Contradicted
            );
        }
    } else {
        // A second signer conflicts after the first report. Neither can be invited back.
        let mut view = carol.endpoint.comparison(space).await.unwrap();
        alice.endpoint.compare_peer(view.clone()).await.unwrap();
        let key = carol
            .keystore
            .signing_key(rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap();
        let mut changed = view.checkpoint.statement.clone();
        changed.epoch_authenticator[0] ^= 1;
        view.checkpoint = Signed::sign(changed, &key).unwrap();
        alice.endpoint.compare_peer(view).await.unwrap();
        let next = alice
            .endpoint
            .propose_reinitialization(
                space,
                None,
                vec![],
                pki.template(rtk_policy::SpaceTemplate::Solo),
            )
            .await
            .unwrap();
        assert_eq!(next.plan.excluded, [bob.principal, carol.principal].into());
        assert_eq!(next.plan.proofs.len(), 2);
        let decision = alice.endpoint.proposal(next.proposal).await.unwrap();
        for member in [bob.principal, carol.principal] {
            assert!(
                decision
                    .text
                    .contains(&format!("Principal {member} stays out"))
            );
        }
        // The first plan allowed Carol. New evidence invalidates even that already issued plan.
        assert_eq!(
            alice
                .endpoint
                .reinitialize(proposed.plan.destination, vec![])
                .await
                .unwrap_err()
                .outcome(),
            Outcome::PolicyDenied
        );
        let confirmation = common::confirmed(&alice, next.proposal).await;
        alice
            .endpoint
            .confirm_recovery(next.proposal, confirmation)
            .await
            .unwrap();
        let fresh = alice
            .endpoint
            .reinitialize(next.plan.destination, vec![])
            .await
            .unwrap();
        alice.endpoint.publish_space(&a, fresh).await.unwrap();
        let policy = alice.endpoint.managed_policy(fresh).await.unwrap();
        assert_eq!(
            policy.recovery.unwrap().excluded,
            [bob.principal, carol.principal].into()
        );
    }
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

/// PRD §7.7: the broker lost its record. Alice helps it: she goes on from an older copy of her state
/// and invites Bob into an epoch he was in before. What he signed of it then and what he would sign now would name him,
/// so his device does not go in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_is_not_readmitted_into_an_epoch_it_was_in() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let mut alice = Member::enroll(&pki, 4341, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 4342, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let space = alice
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            rtk_sdk::SpaceKind::Group,
        )
        .await
        .unwrap();
    let (snapshot, keystore) = alice.snapshot_with_keystore();
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    common::join(&pki, &alice, &a, &bob, space).await;
    let removal = alice.endpoint.remove_device(space, bob.device).await;
    a.wait_accepted(removal.unwrap(), WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().state == SpaceState::Removed
    })
    .await;
    let left = bob.endpoint.space_info(space).await.unwrap().cursor;
    a.close().await;
    b.close().await;

    alice.db = alice.dir.path().join("older.db");
    std::fs::write(&alice.db, snapshot).unwrap();
    alice.keystore = keystore;
    let store = rtk_store::EndpointStore::open(&alice.db).unwrap();
    let config = pki.config(alice.keystore.clone(), 4343);
    alice.endpoint = rtk_sdk::Endpoint::open(store, config).await.unwrap();
    // Nothing tells the older copy that it is one.
    alice.reopen(&pki).await;
    assert_eq!(
        alice.endpoint.startup_state(),
        rtk_sdk::StartupState::Normal
    );
    let broker = pki.sqlite_broker();
    // Every start reads the evidence again before anybody is admitted. This broker has none.
    broker.replay_evidence(&alice.endpoint, space).await;
    alice.endpoint.complete_resync().await.unwrap();
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    // The Add comes after everything Bob applied, so its position alone does not tell.
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    loop {
        let id = alice
            .endpoint
            .send_text(space, thread, "again".into())
            .await;
        if a.wait_accepted(id.unwrap(), WAIT).await.unwrap() >= left {
            break;
        }
    }
    let invitation = alice.endpoint.invite(space, bob.principal).await.unwrap();
    let offer = match bob.endpoint.consider_invitation(invitation).await.unwrap() {
        rtk_sdk::JoinDecision::Offer(offer) => *offer,
        rtk_sdk::JoinDecision::Held { .. } => common::accept_from_airlock(&bob, space).await,
        rtk_sdk::JoinDecision::Declined => panic!("Bob's manifest allows the join"),
    };
    alice
        .endpoint
        .prepare_introductions(&a, None, space, bob.principal)
        .await
        .unwrap();
    let pending = alice.endpoint.admit(offer).await.unwrap();
    a.wait_accepted(pending.commit, WAIT).await.unwrap();
    let welcome = alice.endpoint.welcome(pending).await.unwrap();
    // A signed Add at the removal position itself cannot reopen the space. That
    // refusal leaves the original consent available for the independent epoch check.
    assert!(welcome.commit.statement.seq > left);
    let mut earlier = welcome.clone();
    earlier.commit.statement.seq = left;
    earlier.commit = Signed::sign(earlier.commit.statement, &pki.broker).unwrap();
    earlier.checkpoint.statement.position = left;
    let key = alice
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    earlier.checkpoint = Signed::sign(earlier.checkpoint.statement, &key).unwrap();
    let refused = bob.endpoint.accept_welcome(earlier).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::CasConflict);
    assert_eq!(bob.endpoint.space_info(space).await.unwrap().cursor, left);

    let refused = bob.endpoint.accept_welcome(welcome).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::EpochStale);
    assert_eq!(
        bob.endpoint.space_info(space).await.unwrap().state,
        SpaceState::Removed
    );
    a.close().await;
}

/// PRD §7.7: Carol's device stopped without knowing who conflicted, and she plans to go on with
/// everybody. Alice's device learns that Bob conflicted while her decision about that plan waits:
/// it agrees to no plan with him in it, whatever its human confirms.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_agrees_to_go_on_with_a_member_its_own_evidence_names() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 4351, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 4352, PrincipalKind::Human).await;
    let carol = Member::enroll(&pki, 4353, PrincipalKind::Human).await;
    for (one, other) in [(&alice, &bob), (&alice, &carol), (&bob, &carol)] {
        introduce(one, other).await;
    }
    let clients = [&alice, &bob, &carol]
        .map(|member| BrokerClient::start(member.endpoint.clone(), broker.connector()));
    for client in &clients {
        client.connected(WAIT).await.unwrap();
    }
    let team = || pki.template(rtk_policy::SpaceTemplate::Team);
    let space = alice
        .endpoint
        .create_space(team(), rtk_sdk::SpaceKind::Group)
        .await
        .unwrap();
    common::join(&pki, &alice, &clients[0], &bob, space).await;
    common::join(&pki, &alice, &clients[0], &carol, space).await;
    let cursor = async |member: &Member| {
        let info = member.endpoint.space_info(space).await.unwrap();
        info.cursor
    };
    eventually(&alice.endpoint, || async {
        let at = cursor(&alice).await;
        at == cursor(&bob).await && at == cursor(&carol).await
    })
    .await;
    for client in clients {
        client.close().await;
    }
    // A view of `member`'s that is not what it holds, in its own name.
    let lie = async |member: &Member| {
        let mut view = member.endpoint.comparison(space).await.unwrap();
        let mut statement = view.checkpoint.statement;
        statement.epoch_authenticator[0] ^= 1;
        let key = member.keystore.signing_key(rtk_sdk::DEVICE_KEY);
        view.checkpoint = Signed::sign(statement, &key.unwrap().unwrap()).unwrap();
        view
    };
    let told = lie(&alice).await;
    carol.endpoint.compare_peer(told).await.unwrap();
    assert!(carol.endpoint.fork_response(space).await.is_err());

    let everybody = [alice.principal, bob.principal, carol.principal];
    let proposed = carol
        .endpoint
        .propose_reinitialization(space, Some(everybody.into()), vec![], team())
        .await
        .unwrap();
    let (_, invited) = proposed
        .invitations
        .iter()
        .find(|(to, _)| *to == alice.principal)
        .unwrap();
    let asked = alice
        .endpoint
        .answer_reinitialization(invited.clone())
        .await;
    let Err(rtk_sdk::SdkError::CeremonyRequired(proposal)) = asked else {
        panic!("Alice's human decides");
    };
    let true_view = bob.endpoint.comparison(space).await.unwrap();
    alice.endpoint.compare_peer(true_view).await.unwrap();
    alice.endpoint.compare_peer(lie(&bob).await).await.unwrap();
    assert!(matches!(
        alice.endpoint.fork_response(space).await.unwrap(),
        rtk_sdk::ForkResponse::MemberReinitialize { member, .. } if member == bob.principal
    ));
    let confirmation = common::confirmed(&alice, proposal).await;
    let agreed = alice
        .endpoint
        .confirm_recovery(proposal, confirmation)
        .await;
    assert_eq!(agreed.unwrap_err().outcome(), Outcome::PolicyDenied);
    let answered = alice
        .endpoint
        .answer_reinitialization(invited.clone())
        .await;
    assert_eq!(
        answered.map(|_| ()).unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
}
