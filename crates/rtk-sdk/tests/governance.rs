mod common;

use common::{Member, WAIT, eventually, introduce, join};
use rtk_policy::{Right, SpaceTemplate};
use rtk_proto::{AndonControl, ControlPayload, Payload, PrincipalKind};
use rtk_sdk::{Andon, AndonScope, BrokerClient, Compose, RoleMutation, RoleWrite, SpaceKind};
use rtk_types::{DurationMs, Generation, HasOutcome};
use std::collections::BTreeSet;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_can_be_approved_with_admit_without_invite() {
    exercise_request(SpaceTemplate::Announce).await;
}

/// The approver first compares a short code with the requester, in a ceremony (§13.9 step 4). The
/// Add carries its confirmation, and Bob, who approved nothing, admits Carol by it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_into_a_host_confidential_space_is_approved_by_comparing_codes() {
    exercise_request(SpaceTemplate::Team).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn community_requires_admit_even_when_the_approver_can_invite() {
    exercise_request(SpaceTemplate::Community).await;
}

async fn exercise_request(template: SpaceTemplate) {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 9151, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 9152, PrincipalKind::Human).await;
    let carol = Member::enroll(&pki, 9153, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    introduce(&alice, &carol).await;
    introduce(&bob, &carol).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    let c = BrokerClient::start(carol.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    c.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(template), SpaceKind::Group)
        .await
        .unwrap();
    join(&pki, &alice, &a, &bob, space).await;
    // These templates take invitations only; this space takes requests as well.
    let mut policy = alice.endpoint.managed_policy(space).await.unwrap().policy;
    policy.join_mode = rtk_proto::JoinMode::RequestToJoin;
    let base = alice.endpoint.space_info(space).await.unwrap();
    let change = rtk_sdk::space_management::PolicyChange {
        policy: Some(policy),
        ..Default::default()
    };
    let (id, _) = alice
        .endpoint
        .change_space_policy(space, base.policy_generation, change)
        .await
        .unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    eventually(&alice.endpoint, || async {
        alice.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    let mut rights = alice
        .endpoint
        .authority_view(space, alice.principal)
        .await
        .unwrap()
        .rights;
    let owner_rights = rights.clone();
    let publish = |rights| async {
        let id = alice
            .endpoint
            .publish_authority(
                space,
                alice.principal,
                rtk_sdk::AuthorityRules {
                    rights: Some(rights),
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
    };
    if template == SpaceTemplate::Community {
        assert!(
            bob.endpoint
                .authority_view(space, bob.principal)
                .await
                .unwrap()
                .rights
                .contains(&Right::new("report").unwrap())
        );
        assert!(rights.remove(&Right::new("admit").unwrap()));
        assert!(rights.contains(&Right::new("invite").unwrap()));
        publish(rights).await;
    } else {
        assert!(rights.remove(&Right::new("invite").unwrap()));
        assert!(rights.contains(&Right::new("admit").unwrap()));
        publish(rights).await;
        assert_eq!(
            alice
                .endpoint
                .invite(space, carol.principal)
                .await
                .unwrap_err()
                .outcome(),
            rtk_types::Outcome::PolicyDenied
        );
    }
    let id = alice
        .endpoint
        .publish_admission_receiver(space)
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let id = alice.endpoint.rotate_admission_key(space).await.unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let request = rtk_types::RequestId::from_bytes([15; 16]);
    let bytes = carol
        .endpoint
        .prepare_join_request_with_key(
            space,
            request,
            alice.endpoint.admission_public_key(space).await.unwrap(),
            "request admission".into(),
        )
        .await
        .unwrap();
    alice.endpoint.receive_join_request(bytes).await.unwrap();
    if template == SpaceTemplate::Team {
        let refused = alice.endpoint.approve_join_request(request).await;
        assert_eq!(
            refused.unwrap_err().outcome(),
            rtk_types::Outcome::CeremonyRequired
        );
        let mut proposals = Vec::new();
        for _ in 0..2 {
            match alice.endpoint.queue_join_decision(request, true).await {
                Err(rtk_sdk::SdkError::CeremonyRequired(proposal)) => proposals.push(proposal),
                other => panic!("codes have to be compared: {other:?}"),
            }
        }
        assert_eq!(proposals[0], proposals[1]);
        let asked = alice.endpoint.join_request(request).await.unwrap();
        let own = carol.endpoint.join_request(request).await.unwrap();
        assert_eq!(asked.code, own.code, "both sides see one code");
        assert_eq!(
            (asked.proposal, asked.approved),
            (Some(proposals[0]), false)
        );
        let shown = alice.endpoint.proposal(proposals[0]).await.unwrap();
        let code = own.code.expect("a code to compare");
        assert!(shown.text.contains(&code), "{}", shown.text);
        let confirmation = common::confirmed(&alice, proposals[0]).await;
        alice
            .endpoint
            .confirm_redemption(proposals[0], confirmation)
            .await
            .unwrap();
        let asked = alice.endpoint.join_request(request).await.unwrap();
        assert_eq!((asked.proposal, asked.approved), (None, true));
    }
    if template == SpaceTemplate::Community {
        assert_eq!(
            alice
                .endpoint
                .queue_join_decision(request, true)
                .await
                .unwrap_err()
                .outcome(),
            rtk_types::Outcome::PolicyDenied
        );
        assert_eq!(
            alice
                .endpoint
                .approve_join_request(request)
                .await
                .err()
                .unwrap()
                .outcome(),
            rtk_types::Outcome::PolicyDenied
        );
        publish(owner_rights).await;
    }
    let rtk_sdk::JoinHandoff::Invitation(invitation, _) =
        alice.endpoint.approve_join_request(request).await.unwrap()
    else {
        panic!("approved invitation")
    };
    let rtk_sdk::JoinHandoff::Offer(offer) = carol
        .endpoint
        .answer_join_invitation(invitation)
        .await
        .unwrap()
    else {
        panic!("accepted invitation")
    };
    let pending = alice.endpoint.admit_join_offer(offer).await.unwrap();
    a.wait_accepted(pending.commit, WAIT).await.unwrap();
    carol
        .endpoint
        .accept_join_welcome(alice.endpoint.welcome(pending).await.unwrap())
        .await
        .unwrap();
    assert!(
        carol
            .endpoint
            .space_info(space)
            .await
            .unwrap()
            .members
            .contains(&carol.principal)
    );
    eventually(&bob.endpoint, || async {
        bob.endpoint
            .space_info(space)
            .await
            .unwrap()
            .members
            .contains(&carol.principal)
    })
    .await;
    a.close().await;
    b.close().await;
    c.close().await;
}

/// §12.9: a consent rule may name a role in a space. Whoever holds it there is refused by it, and
/// whoever does not hold it is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_denial_for_a_role_refuses_whoever_holds_it() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 9111, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 9112, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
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
    let held = bob.endpoint.consent_manifest(bob.principal).await;
    let mut narrowed = held.unwrap().unwrap().statement;
    narrowed.base_version = Some(narrowed.version);
    narrowed.version += 1;
    for action in [
        rtk_proto::ConsentAction::Admission,
        rtk_proto::ConsentAction::Wake,
    ] {
        narrowed.rules.push(
            rtk_proto::ConsentRule::new(
                rtk_proto::ConsentSubject::Role {
                    space,
                    role: "worker".into(),
                },
                action,
                rtk_proto::ConsentDecision::Deny,
                None,
                rtk_proto::ConsentScope::Global,
                None,
                false,
                None,
                None,
            )
            .unwrap(),
        );
    }
    bob.endpoint.narrow_consent(narrowed).await.unwrap();

    // Alice invites bob into another space, before and after she holds the role.
    let invite = async || {
        let other = alice
            .endpoint
            .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
            .await
            .unwrap();
        let invitation = alice.endpoint.invite(other, bob.principal).await.unwrap();
        bob.endpoint.consider_invitation(invitation).await.unwrap()
    };
    // And she wakes him in the space they share.
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let wake = async || {
        let text = rtk_proto::TextPayload {
            text: "are you there?".into(),
            supersedes: None,
        };
        let mut compose = Compose::new(space, thread, Payload::Text(text));
        compose.wake = rtk_types::WakeLevel::Normal;
        compose.wake_targets.insert(bob.principal);
        let id = alice.endpoint.send(compose).await.unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        let message = alice.endpoint.sent_ref(id).await.unwrap();
        eventually(&bob.endpoint, || async {
            bob.endpoint.inbox_entry(message).await.unwrap().is_some()
        })
        .await;
        bob.endpoint.dispatch(message).await.unwrap().level
    };
    assert_eq!(wake().await, rtk_types::WakeLevel::Normal);
    let before = invite().await;
    assert!(
        matches!(before, rtk_sdk::JoinDecision::Offer(_)),
        "{before:?}"
    );
    let queued = alice
        .endpoint
        .write_role(
            space,
            RoleWrite {
                role: "worker".into(),
                expected: Generation(0),
                rights: BTreeSet::from([Right::new("send").unwrap()]),
                constraints: BTreeSet::new(),
                holders: BTreeSet::from([alice.principal]),
                parents: Vec::new(),
                expires: None,
                reason: "alice works here".into(),
                stop: BTreeSet::new(),
            },
            RoleMutation::Create,
        )
        .await
        .unwrap();
    a.wait_accepted(queued, WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint
            .role_record(space, "worker".into())
            .await
            .is_ok_and(|role| role.holders.contains(&alice.principal))
    })
    .await;
    assert_eq!(invite().await, rtk_sdk::JoinDecision::Declined);
    assert_eq!(wake().await, rtk_types::WakeLevel::None);
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn named_roles_are_durable_and_do_not_replace_the_editor_authority() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 9101, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 9102, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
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

    let before = alice
        .endpoint
        .authority_view(space, alice.principal)
        .await
        .unwrap();
    let rights = BTreeSet::from([Right::new("send").unwrap(), Right::new("claim").unwrap()]);
    let queued = alice
        .endpoint
        .write_role(
            space,
            RoleWrite {
                role: "worker".into(),
                expected: Generation(0),
                rights: rights.clone(),
                constraints: BTreeSet::new(),
                holders: BTreeSet::new(),
                parents: Vec::new(),
                expires: Some(
                    alice
                        .endpoint
                        .now()
                        .saturating_add(DurationMs::from_hours(1)),
                ),
                reason: "named role".into(),
                stop: BTreeSet::new(),
            },
            RoleMutation::Create,
        )
        .await
        .unwrap();
    a.wait_accepted(queued, WAIT).await.unwrap();
    let pending = alice
        .endpoint
        .role_record(space, "worker".into())
        .await
        .unwrap();
    assert_eq!(pending.rights, rights);
    assert!(pending.expires.is_some());
    assert_eq!(
        alice
            .endpoint
            .authority_view(space, alice.principal)
            .await
            .unwrap()
            .rights,
        before.rights,
        "creating a named role must not rewrite the editor's rights"
    );

    eventually(&bob.endpoint, || async {
        bob.endpoint
            .role_record(space, "worker".into())
            .await
            .is_ok()
    })
    .await;
    assert_eq!(
        bob.endpoint
            .role_record(space, "worker".into())
            .await
            .unwrap()
            .rights,
        rights
    );

    let queued = alice
        .endpoint
        .write_role(
            space,
            RoleWrite {
                role: "auditor".into(),
                expected: Generation(0),
                rights: BTreeSet::from([Right::new("inspect").unwrap()]),
                constraints: BTreeSet::new(),
                holders: BTreeSet::new(),
                parents: vec!["worker".into()],
                expires: None,
                reason: "named role".into(),
                stop: BTreeSet::new(),
            },
            RoleMutation::Create,
        )
        .await
        .unwrap();
    a.wait_accepted(queued, WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint
            .role_record(space, "auditor".into())
            .await
            .is_ok()
    })
    .await;
    assert_eq!(
        bob.endpoint
            .role_record(space, "auditor".into())
            .await
            .unwrap()
            .parents,
        vec!["worker".to_owned()]
    );

    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_role_write_does_not_block_a_later_member_join() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 9111, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 9112, PrincipalKind::Human).await;
    let carol = Member::enroll(&pki, 9113, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    introduce(&alice, &carol).await;
    introduce(&bob, &carol).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    let c = BrokerClient::start(carol.endpoint.clone(), broker.connector());
    c.connected(WAIT).await.unwrap();
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&pki, &alice, &a, &bob, space).await;

    let queued = alice
        .endpoint
        .write_role(
            space,
            RoleWrite {
                role: "worker".into(),
                expected: Generation(0),
                rights: BTreeSet::from([Right::new("send").unwrap()]),
                constraints: BTreeSet::new(),
                holders: BTreeSet::new(),
                parents: Vec::new(),
                expires: None,
                reason: "named role".into(),
                stop: BTreeSet::new(),
            },
            RoleMutation::Create,
        )
        .await
        .unwrap();
    a.wait_accepted(queued, WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint
            .role_record(space, "worker".into())
            .await
            .is_ok()
    })
    .await;

    let invitation = alice.endpoint.invite(space, carol.principal).await.unwrap();
    let rtk_sdk::JoinDecision::Offer(offer) = carol
        .endpoint
        .consider_invitation(invitation)
        .await
        .unwrap()
    else {
        panic!("carol's manifest allows this invitation")
    };
    let pending = alice.endpoint.admit(*offer).await.unwrap();
    a.wait_accepted(pending.commit, WAIT).await.unwrap();
    carol
        .endpoint
        .accept_welcome(alice.endpoint.welcome(pending).await.unwrap())
        .await
        .unwrap();
    assert!(
        carol
            .endpoint
            .space_info(space)
            .await
            .unwrap()
            .members
            .contains(&carol.principal)
    );
    a.close().await;
    b.close().await;
    c.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_member_applies_the_same_role_after_its_expiry() {
    use rtk_env::{Clock, ManualClock};
    use std::sync::Arc;
    let clock = Arc::new(ManualClock::new(rtk_env::SystemClock.now()));
    let pki = common::Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 9121, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 9122, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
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
    let before = bob.endpoint.space_info(space).await.unwrap().cursor;
    b.close().await;
    let id = alice
        .endpoint
        .write_role(
            space,
            RoleWrite {
                role: "short-lived".into(),
                expected: Generation(0),
                rights: [Right::new("send").unwrap()].into(),
                constraints: BTreeSet::new(),
                holders: BTreeSet::new(),
                parents: vec![],
                expires: Some(clock.now().saturating_add(DurationMs::from_secs(1))),
                reason: "named role".into(),
                stop: BTreeSet::new(),
            },
            RoleMutation::Create,
        )
        .await
        .unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    clock.advance(DurationMs::from_secs(2));
    for delivery in broker
        .log(space)
        .await
        .into_iter()
        .filter(|d| d.annotation.statement.seq > before && d.annotation.statement.seq <= seq)
    {
        bob.endpoint.process_delivery(delivery).await.unwrap();
    }
    assert_eq!(
        bob.endpoint
            .role_record(space, "short-lived".into())
            .await
            .unwrap(),
        alice
            .endpoint
            .role_record(space, "short-lived".into())
            .await
            .unwrap()
    );
    a.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rejected_queued_role_never_becomes_a_phantom_document() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 9131, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 9132, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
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
    a.close().await;
    let rights = [Right::new("send").unwrap()].into();
    let one = alice
        .endpoint
        .write_role(
            space,
            RoleWrite {
                role: "racer".into(),
                expected: Generation(0),
                rights,
                constraints: BTreeSet::new(),
                holders: BTreeSet::new(),
                parents: vec![],
                expires: None,
                reason: "named role".into(),
                stop: BTreeSet::new(),
            },
            RoleMutation::Create,
        )
        .await
        .unwrap();
    let two = alice
        .endpoint
        .write_role(
            space,
            RoleWrite {
                role: "racer".into(),
                expected: Generation(0),
                rights: [Right::new("claim").unwrap()].into(),
                constraints: BTreeSet::new(),
                holders: BTreeSet::new(),
                parents: vec![],
                expires: None,
                reason: "named role".into(),
                stop: BTreeSet::new(),
            },
            RoleMutation::Create,
        )
        .await
        .unwrap();
    assert!(
        alice.endpoint.role_records(space).await.unwrap().is_empty(),
        "unsequenced writes are not committed roles"
    );
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    a.wait_accepted(one, WAIT).await.unwrap();
    assert_eq!(
        a.wait_accepted(two, WAIT).await.unwrap_err().outcome(),
        rtk_types::Outcome::CasConflict
    );
    eventually(&bob.endpoint, || async {
        bob.endpoint
            .role_record(space, "racer".into())
            .await
            .is_ok()
    })
    .await;
    assert_eq!(
        alice
            .endpoint
            .role_record(space, "racer".into())
            .await
            .unwrap(),
        bob.endpoint
            .role_record(space, "racer".into())
            .await
            .unwrap()
    );
    assert_eq!(
        alice
            .endpoint
            .role_record(space, "racer".into())
            .await
            .unwrap()
            .rights,
        [Right::new("send").unwrap()].into()
    );
    let edit = alice
        .endpoint
        .write_role(
            space,
            RoleWrite {
                role: "racer".into(),
                expected: Generation(1),
                rights: [Right::new("claim").unwrap()].into(),
                constraints: BTreeSet::new(),
                holders: BTreeSet::new(),
                parents: vec![],
                expires: None,
                reason: "named role".into(),
                stop: BTreeSet::new(),
            },
            RoleMutation::Edit,
        )
        .await
        .unwrap();
    a.wait_accepted(edit, WAIT).await.unwrap();
    assert_eq!(
        alice
            .endpoint
            .role_record(space, "racer".into())
            .await
            .unwrap()
            .version,
        Generation(2)
    );
    a.close().await;
    b.close().await;
}

/// Two holders raise different controls without either having applied the other's: the
/// controls merge in sequence order at every member, whichever was composed first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn andon_controls_from_two_holders_merge_in_sequence_order() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 9161, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 9162, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    // `incident` pre-wires `andon` for every member.
    let space = alice
        .endpoint
        .create_audited_space(pki.template(SpaceTemplate::Incident), bob.principal)
        .await
        .unwrap();
    join(&pki, &alice, &a, &bob, space).await;

    // Bob composes his stop while offline, so it cannot see Alice's pause.
    b.close().await;
    let stop = bob
        .endpoint
        .andon(space, AndonScope::Space, AndonControl::StopExecution, true)
        .await
        .unwrap();
    let pause = alice
        .endpoint
        .andon(space, AndonScope::Space, AndonControl::PauseDispatch, true)
        .await
        .unwrap();
    a.wait_accepted(pause, WAIT).await.unwrap();
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    b.wait_accepted(stop, WAIT).await.unwrap();

    let both = [(
        AndonScope::Space,
        Andon {
            pause_dispatch: true,
            stop_execution: true,
        },
    )];
    for member in [&alice, &bob] {
        eventually(&member.endpoint, || async {
            member.endpoint.andons(space).await.unwrap() == both
        })
        .await;
    }
    // Clearing one control leaves the other in force at both.
    let cleared = alice
        .endpoint
        .andon(space, AndonScope::Space, AndonControl::PauseDispatch, false)
        .await
        .unwrap();
    a.wait_accepted(cleared, WAIT).await.unwrap();
    for member in [&alice, &bob] {
        eventually(&member.endpoint, || async {
            member.endpoint.andons(space).await.unwrap()
                == [(
                    AndonScope::Space,
                    Andon {
                        pause_dispatch: false,
                        stop_execution: true,
                    },
                )]
        })
        .await;
    }
    a.close().await;
    b.close().await;
}

/// §14.5: a stop of execution ends what runs, also where the device reads of the stop and of its end
/// at once, as after a while without its server.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_run_ends_by_a_stop_that_was_lifted_before_its_device_read_of_it() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 9163, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 9164, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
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
    for (scope, control, ends) in [
        // Whatever holds somebody else, or only new work, leaves the run alone.
        (
            AndonScope::Principal(alice.principal),
            AndonControl::StopExecution,
            false,
        ),
        (AndonScope::Space, AndonControl::PauseDispatch, false),
        (AndonScope::Space, AndonControl::StopExecution, true),
        (
            AndonScope::Principal(bob.principal),
            AndonControl::StopExecution,
            true,
        ),
    ] {
        let before = bob.endpoint.space_info(space).await.unwrap().cursor;
        let run = bob.endpoint.execution_stopped([space].into());
        tokio::pin!(run);
        let short = std::time::Duration::from_secs(1);
        assert!(tokio::time::timeout(short, &mut run).await.is_err());
        for raised in [true, false] {
            let id = alice.endpoint.andon(space, scope, control, raised).await;
            a.wait_accepted(id.unwrap(), WAIT).await.unwrap();
        }
        for delivery in broker.log(space).await {
            if delivery.annotation.statement.seq > before {
                bob.endpoint.process_delivery(delivery).await.unwrap();
            }
        }
        assert!(bob.endpoint.andons(space).await.unwrap().is_empty());
        let ended = tokio::time::timeout(short, &mut run).await.is_ok();
        assert_eq!(ended, ends, "{scope:?} {control:?}");
    }
    a.close().await;
}

/// An andon control as the first release encoded it: `(scope, andon)`, the sender's whole record
/// for the scope, under the name `rtk-sdk.andon`. The bytes are fixed so that no change to the
/// types can make signed messages of that release undecodable.
fn whole_record(space: rtk_types::SpaceId, thread: rtk_types::ThreadId, record: &str) -> Compose {
    let body = (0..record.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&record[at..at + 2], 16).unwrap())
        .collect();
    Compose::new(
        space,
        thread,
        Payload::Control(ControlPayload::Domain {
            name: "rtk-sdk.andon".into(),
            body,
        }),
    )
}

const PAUSE_ONLY: &str =
    "055370616365020e70617573655f6469737061746368010e73746f705f657865637574696f6e00";
const STOP_ONLY: &str =
    "055370616365020e70617573655f6469737061746368000e73746f705f657865637574696f6e01";
const BOTH: &str = "055370616365020e70617573655f6469737061746368010e73746f705f657865637574696f6e01";
const NEITHER: &str =
    "055370616365020e70617573655f6469737061746368000e73746f705f657865637574696f6e00";

/// Messages signed in the first release's body are still queued, sequenced and bundled when a
/// member upgrades. They keep the meaning they were signed with (§14.5): the whole record
/// replaces the held one at its place in sequence order, whether it was queued before the
/// upgrade, arrives live, or is retained in the log for a member that was away. A replay changes
/// nothing, and later controls of the current version merge into what the legacy ones left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn andon_controls_in_the_first_body_still_apply_in_sequence_order() {
    let in_force = |pause_dispatch, stop_execution| {
        [(
            AndonScope::Space,
            Andon {
                pause_dispatch,
                stop_execution,
            },
        )]
    };
    // The vectors are what the first release's encoder produced for these records.
    for (hex, record) in [
        (PAUSE_ONLY, (true, false)),
        (STOP_ONLY, (false, true)),
        (BOTH, (true, true)),
        (NEITHER, (false, false)),
    ] {
        let bytes = rtk_codec::to_vec(&(
            AndonScope::Space,
            Andon {
                pause_dispatch: record.0,
                stop_execution: record.1,
            },
        ))
        .unwrap();
        assert_eq!(
            bytes.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            hex
        );
    }

    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 9171, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 9172, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let mut b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&pki, &alice, &a, &bob, space).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let both_members = [&alice, &bob];

    // Queued by the earlier release while the client was away; sent and accepted by this one.
    a.close().await;
    let queued = alice
        .endpoint
        .send(whole_record(space, thread, PAUSE_ONLY))
        .await
        .unwrap();
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.wait_accepted(queued, WAIT).await.unwrap();
    for member in both_members {
        eventually(&member.endpoint, || async {
            member.endpoint.andons(space).await.unwrap() == in_force(true, false)
        })
        .await;
    }

    // A current control merges into what the legacy record left.
    let stop = alice
        .endpoint
        .andon(space, AndonScope::Space, AndonControl::StopExecution, true)
        .await
        .unwrap();
    a.wait_accepted(stop, WAIT).await.unwrap();
    for member in both_members {
        eventually(&member.endpoint, || async {
            member.endpoint.andons(space).await.unwrap() == in_force(true, true)
        })
        .await;
    }

    // A legacy record replaces it: a record that lifts the pause also lifts nothing else.
    let replace = alice
        .endpoint
        .send(whole_record(space, thread, STOP_ONLY))
        .await
        .unwrap();
    a.wait_accepted(replace, WAIT).await.unwrap();
    let replaced = alice.endpoint.sent_ref(replace).await.unwrap();
    for member in both_members {
        eventually(&member.endpoint, || async {
            member.endpoint.andons(space).await.unwrap() == in_force(false, true)
        })
        .await;
    }

    // Retained in the log for a member that was away, and applied when it resumes.
    b.close().await;
    let away = alice
        .endpoint
        .send(whole_record(space, thread, BOTH))
        .await
        .unwrap();
    a.wait_accepted(away, WAIT).await.unwrap();
    assert_eq!(
        bob.endpoint.andons(space).await.unwrap(),
        in_force(false, true)
    );
    b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    for member in both_members {
        eventually(&member.endpoint, || async {
            member.endpoint.andons(space).await.unwrap() == in_force(true, true)
        })
        .await;
    }

    // Replaying an earlier legacy delivery, already behind the cursor, does not apply it again.
    let earlier = broker
        .log(space)
        .await
        .into_iter()
        .find(|item| item.annotation.statement.seq == replaced.seq)
        .unwrap();
    assert!(
        bob.endpoint
            .process_delivery(earlier)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        bob.endpoint.andons(space).await.unwrap(),
        in_force(true, true)
    );

    // A legacy record that lifts both controls releases the andon.
    let release = alice
        .endpoint
        .send(whole_record(space, thread, NEITHER))
        .await
        .unwrap();
    a.wait_accepted(release, WAIT).await.unwrap();
    for member in both_members {
        eventually(&member.endpoint, || async {
            member.endpoint.andons(space).await.unwrap().is_empty()
        })
        .await;
    }
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn controller_copy_restrictions_reach_current_and_future_spaces() {
    use common::consent::{as_it_reads, manifest, online, rule};
    use rtk_proto::{ConsentAction, ConsentDecision, ConsentSubject, ControllerStatementBody};
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let owner = Member::enroll(&pki, 9181, PrincipalKind::Human).await;
    let author = Member::enroll(&pki, 9182, PrincipalKind::Human).await;
    introduce(&owner, &author).await;
    let a = online(&broker, &owner).await;
    let b = online(&broker, &author).await;
    let create = async || {
        let space = owner
            .endpoint
            .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
            .await
            .unwrap();
        join(&pki, &owner, &a, &author, space).await;
        common::confirm_growth(&owner, space).await;
        space
    };
    let first = create().await;
    // A replacement, too, may add a private restriction. A peer must see it
    // before the next narrowing and without seeing any contact rule.
    broker.serve_journal_pages(common::broker::JournalPage::Kept);
    let mut replacement = manifest(&author).await;
    replacement.base_version = Some(replacement.version);
    replacement.version += 1;
    let first_thread = author.endpoint.space_info(first).await.unwrap().main_thread;
    let private = rtk_proto::ConsentRule::new(
        ConsentSubject::Anyone,
        ConsentAction::Derivatives,
        ConsentDecision::Deny,
        None,
        rtk_proto::ConsentScope::Thread(first, first_thread),
        None,
        false,
        None,
        None,
    )
    .unwrap();
    replacement.rules.push(private.clone());
    let replace = ControllerStatementBody::ConsentReplace(replacement);
    common::consent::submits(&author, &b, common::consent::decided(&author, replace)).await;
    eventually(&owner.endpoint, || async {
        owner
            .endpoint
            .derivative_narrowing(first, author.principal)
            .await
            .unwrap()
            .is_some_and(|p| p.statement.rules == [private.clone()])
    })
    .await;
    let mut next = manifest(&author).await;
    next.base_version = Some(next.version);
    next.version += 1;
    let deny = rule(
        ConsentSubject::Anyone,
        ConsentAction::Derivatives,
        ConsentDecision::Deny,
    );
    next.rules.push(deny.clone());
    let statement = as_it_reads(&author, ControllerStatementBody::ConsentNarrow(next));
    author
        .endpoint
        .apply_controller_statement(statement)
        .await
        .unwrap();

    for space in [first, create().await] {
        let thread = author.endpoint.space_info(space).await.unwrap().main_thread;
        let id = author
            .endpoint
            .send_text(space, thread, "private".into())
            .await
            .unwrap();
        let seq = b.wait_accepted(id, WAIT).await.unwrap();
        let source = author.endpoint.sent_ref(id).await.unwrap();
        eventually(&owner.endpoint, || async {
            owner.endpoint.space_info(space).await.unwrap().cursor >= seq
        })
        .await;
        let projection = owner
            .endpoint
            .derivative_narrowing(space, author.principal)
            .await
            .unwrap()
            .expect("copy ban before content");
        assert!(projection.statement.rules.contains(&deny));
        assert!(
            projection
                .statement
                .rules
                .iter()
                .all(|r| r.action() == ConsentAction::Derivatives)
        );
        let excerpt = rtk_proto::Excerpt::Text("private".into());
        let mut reply = Compose::new(
            space,
            thread,
            Payload::Text(rtk_proto::TextPayload {
                text: "quoting".into(),
                supersedes: None,
            }),
        );
        reply.reply_to = Some(source);
        reply.quote = Some(rtk_proto::Quote {
            excerpt_digest: rtk_sdk::excerpt_digest(&excerpt).unwrap(),
            excerpt,
        });
        assert_eq!(
            owner.endpoint.send(reply).await.unwrap_err().outcome(),
            rtk_types::Outcome::DeclinedByRecipientPolicy
        );
    }
    a.close().await;
    b.close().await;
}
