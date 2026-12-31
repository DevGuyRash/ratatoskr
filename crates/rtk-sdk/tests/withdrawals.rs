//! Signed withdrawal at the endpoint (PRD §23.4; T-CN-7): a withdrawal a release signer signed
//! is applied once and kept, reaches every member of the spaces its endpoint belongs to, and
//! from then on each of them refuses the mechanism: no space that requires it is created or
//! joined, and no use of it is admitted, locally or through the broker.
mod common;

use std::collections::BTreeSet;

use common::recovery::{signed, with_code};
use common::{Member, NewDevice, WAIT, eventually, introduce, join};
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_identity::{RecoveryCode, RecoveryKeyRotation};
use rtk_policy::{CapabilityWithdrawal, SpaceTemplate, adapter_capability};
use rtk_proto::{Admitter, DeviceCertificate, PrincipalKind, Signed};
use rtk_sdk::{BrokerClient, SpaceKind};
use rtk_types::capabilities::CapabilityId;
use rtk_types::{ClientClass, HasOutcome, KeyCustody, Outcome};

fn options(required: &[&CapabilityId]) -> rtk_sdk::space_management::CreationOptions {
    rtk_sdk::space_management::CreationOptions {
        name: "requires".into(),
        policy: None,
        confidentiality: rtk_types::Confidentiality::Sealed,
        discoverability: rtk_types::Discoverability::Private,
        default_burn: None,
        retention: None,
        group: rtk_mls::GroupPolicy {
            required: required.iter().map(|id| (*id).clone()).collect(),
            ..Default::default()
        },
        witness_k: None,
        kt_max_staleness: None,
        verified_within: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withdrawn_mechanism_is_refused_by_every_member_it_reaches() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 9801, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 9802, PrincipalKind::Human).await;
    let carol = Member::enroll(&pki, 9803, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    introduce(&alice, &carol).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    let c = BrokerClient::start(carol.endpoint.clone(), broker.connector());
    for client in [&a, &b, &c] {
        client.connected(WAIT).await.unwrap();
    }
    let locator: CapabilityId = "locator".parse().unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&pki, &alice, &a, &bob, space).await;
    // A space that requires the mechanism, created before it is withdrawn.
    let requiring = alice
        .endpoint
        .create_named_space(
            pki.template(SpaceTemplate::Team),
            SpaceKind::Group,
            options(&[&locator]),
        )
        .await
        .unwrap();

    let statement = |capability: &CapabilityId| CapabilityWithdrawal {
        capability: capability.clone(),
        withdrawn_at: pki.now(),
        reason: "found broken".into(),
    };
    // Only the deployment's release signers withdraw.
    let stranger = SigningKey::generate(&mut SeededRng::from_u64(9804), KeyClass::ReleaseSigner);
    assert_eq!(
        alice
            .endpoint
            .withdraw_capability(Signed::sign(statement(&locator), &stranger).unwrap())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    alice
        .endpoint
        .create_named_space(
            pki.template(SpaceTemplate::Team),
            SpaceKind::Group,
            options(&[&locator]),
        )
        .await
        .expect("nothing is withdrawn by an untrusted statement");

    let old_locator = alice.endpoint.create_space_locator(space).await.unwrap();
    let signed = Signed::sign(statement(&locator), &pki.release).unwrap();
    assert!(
        alice
            .endpoint
            .withdraw_capability(signed.clone())
            .await
            .unwrap()
    );
    assert!(
        !alice
            .endpoint
            .withdraw_capability(signed.clone())
            .await
            .unwrap()
    );
    // A withdrawn requirement must not prevent an edit for the other space.
    let mut policy = alice.endpoint.agent_policy().await.unwrap().unwrap();
    policy.operation_allow_list.insert("send".into());
    alice
        .endpoint
        .set_agent_policy(policy.clone())
        .await
        .unwrap();
    policy.operation_allow_list.clear();
    alice
        .endpoint
        .set_agent_policy(policy.clone())
        .await
        .unwrap();
    assert_eq!(alice.endpoint.agent_policy().await.unwrap(), Some(policy));
    let withdrawn = Outcome::CapabilityWithdrawn {
        id: locator.clone(),
    };
    assert_eq!(
        alice
            .endpoint
            .create_named_space(
                pki.template(SpaceTemplate::Team),
                SpaceKind::Group,
                options(&[&locator]),
            )
            .await
            .unwrap_err()
            .outcome(),
        withdrawn
    );
    let mut strict = options(&[]);
    strict.group.required_proven.insert(locator.clone());
    assert_eq!(
        alice
            .endpoint
            .create_named_space(pki.template(SpaceTemplate::Team), SpaceKind::Group, strict)
            .await
            .unwrap_err()
            .outcome(),
        withdrawn
    );
    assert_eq!(
        alice
            .endpoint
            .require_mechanisms(vec![locator.clone()])
            .await
            .unwrap_err()
            .outcome(),
        withdrawn
    );
    assert_eq!(
        alice
            .endpoint
            .create_space_locator(space)
            .await
            .unwrap_err()
            .outcome(),
        withdrawn
    );
    assert!(
        matches!(alice.endpoint.resolve_locator(old_locator).await, Err(error) if error.outcome() == withdrawn)
    );
    assert_eq!(
        alice
            .endpoint
            .rotate_locator_key(space)
            .await
            .unwrap_err()
            .outcome(),
        withdrawn
    );
    // A broker-routed use of it is refused before anything is sent.
    assert_eq!(
        a.domain_request(
            locator.clone(),
            "locator.resolve".into(),
            statement(&locator)
        )
        .await
        .unwrap_err()
        .outcome(),
        withdrawn
    );

    // It reaches Bob through the space they share, and he refuses it too.
    eventually(&bob.endpoint, || async {
        bob.endpoint.withdrawals().await.unwrap() == vec![signed.clone()]
    })
    .await;
    assert_eq!(
        bob.endpoint
            .create_named_space(
                pki.template(SpaceTemplate::Team),
                SpaceKind::Group,
                options(&[&locator]),
            )
            .await
            .unwrap_err()
            .outcome(),
        withdrawn
    );

    // Carol, told directly, does not join a space that requires it.
    carol
        .endpoint
        .withdraw_capability(signed.clone())
        .await
        .unwrap();
    let invitation = alice
        .endpoint
        .invite(requiring, carol.principal)
        .await
        .unwrap();
    assert_eq!(
        carol
            .endpoint
            .consider_invitation(invitation)
            .await
            .unwrap_err()
            .outcome(),
        withdrawn
    );

    // A bound-use adapter is withdrawn by its identifier; others stay usable.
    let jwt = adapter_capability("jwt").unwrap();
    let sshsig = adapter_capability("sshsig").unwrap();
    alice
        .endpoint
        .withdraw_capability(Signed::sign(statement(&jwt), &pki.release).unwrap())
        .await
        .unwrap();
    assert_eq!(
        alice
            .endpoint
            .require_mechanisms(vec![jwt.clone()])
            .await
            .unwrap_err()
            .outcome(),
        Outcome::CapabilityWithdrawn { id: jwt }
    );
    alice
        .endpoint
        .require_mechanisms(vec![sshsig])
        .await
        .unwrap();
    assert_eq!(
        alice
            .endpoint
            .withdrawals()
            .await
            .unwrap()
            .into_iter()
            .map(|signed| signed.statement.capability)
            .collect::<BTreeSet<_>>()
            .len(),
        2
    );
    a.close().await;
    b.close().await;
    c.close().await;
}

/// A withdrawal refuses a mechanism a space requires implicitly (a direct space requires
/// `space.direct`), and one learned between an invitation and its Welcome stops the join at
/// the Welcome, before anything of the group is merged (§23.4).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withdrawal_refuses_implicit_requirements_and_a_welcome_that_follows_it() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 9811, PrincipalKind::Human).await;
    let carol = Member::enroll(&pki, 9813, PrincipalKind::Human).await;
    introduce(&alice, &carol).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let c = BrokerClient::start(carol.endpoint.clone(), broker.connector());
    for client in [&a, &c] {
        client.connected(WAIT).await.unwrap();
    }
    let locator: CapabilityId = "locator".parse().unwrap();
    let direct: CapabilityId = "space.direct".parse().unwrap();
    let statement = |capability: &CapabilityId| {
        Signed::sign(
            CapabilityWithdrawal {
                capability: capability.clone(),
                withdrawn_at: pki.now(),
                reason: "found broken".into(),
            },
            &pki.release,
        )
        .unwrap()
    };
    let requiring = alice
        .endpoint
        .create_named_space(
            pki.template(SpaceTemplate::Team),
            SpaceKind::Group,
            options(&[&locator]),
        )
        .await
        .unwrap();
    let invitation = alice
        .endpoint
        .invite(requiring, carol.principal)
        .await
        .unwrap();
    let offer = match carol
        .endpoint
        .consider_invitation(invitation)
        .await
        .unwrap()
    {
        rtk_sdk::JoinDecision::Offer(offer) => *offer,
        rtk_sdk::JoinDecision::Held { .. } => common::accept_from_airlock(&carol, requiring).await,
        other => panic!("{other:?}"),
    };
    // Carol learns of the withdrawal after she accepted the invitation.
    assert!(
        carol
            .endpoint
            .withdraw_capability(statement(&locator))
            .await
            .unwrap()
    );
    let pending = alice.endpoint.admit(offer).await.unwrap();
    a.wait_accepted(pending.commit, WAIT).await.unwrap();
    let welcome = alice.endpoint.welcome(pending).await.unwrap();
    assert_eq!(
        carol
            .endpoint
            .accept_welcome(welcome)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::CapabilityWithdrawn { id: locator }
    );
    assert!(carol.endpoint.space_info(requiring).await.is_err());

    // A direct space requires `space.direct` without the caller naming it.
    assert!(
        alice
            .endpoint
            .withdraw_capability(statement(&direct))
            .await
            .unwrap()
    );
    assert_eq!(
        alice
            .endpoint
            .create_space(
                pki.template(SpaceTemplate::Direct),
                SpaceKind::Direct {
                    peer: carol.principal
                },
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::CapabilityWithdrawn { id: direct }
    );
    a.close().await;
    c.close().await;
}

/// A withdrawal reaches members admitted after it, in spaces made after it: the member that
/// admits a newcomer passes on every withdrawal it holds, and the newcomer refuses the
/// mechanism as everyone else does (§23.4).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withdrawal_reaches_a_member_admitted_after_it() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 9821, PrincipalKind::Human).await;
    let carol = Member::enroll(&pki, 9823, PrincipalKind::Human).await;
    introduce(&alice, &carol).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let c = BrokerClient::start(carol.endpoint.clone(), broker.connector());
    for client in [&a, &c] {
        client.connected(WAIT).await.unwrap();
    }
    let jwt = adapter_capability("jwt").unwrap();
    assert!(
        alice
            .endpoint
            .withdraw_capability(
                Signed::sign(
                    CapabilityWithdrawal {
                        capability: jwt.clone(),
                        withdrawn_at: pki.now(),
                        reason: "found broken".into(),
                    },
                    &pki.release,
                )
                .unwrap()
            )
            .await
            .unwrap()
    );
    // Carol holds one Alice has not seen.
    let sshsig = adapter_capability("sshsig").unwrap();
    assert!(
        carol
            .endpoint
            .withdraw_capability(
                Signed::sign(
                    CapabilityWithdrawal {
                        capability: sshsig.clone(),
                        withdrawn_at: pki.now(),
                        reason: "found broken".into(),
                    },
                    &pki.release,
                )
                .unwrap()
            )
            .await
            .unwrap()
    );
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&pki, &alice, &a, &carol, space).await;
    for member in [&alice, &carol] {
        eventually(&member.endpoint, || async {
            member.endpoint.withdrawals().await.unwrap().len() == 2
        })
        .await;
    }
    assert_eq!(
        carol
            .endpoint
            .require_mechanisms(vec![jwt.clone()])
            .await
            .unwrap_err()
            .outcome(),
        Outcome::CapabilityWithdrawn { id: jwt }
    );
    a.close().await;
    c.close().await;
}

/// A mandatory-security mechanism found broken is withdrawn like any other (§23.4). Everything
/// rests on it, so its endpoint then creates and joins no space, starts no session and clears no
/// work, and names the mechanism; nothing is negotiated in its place.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn withdrawing_a_mandatory_mechanism_stops_what_rests_on_it() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 9841, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 9842, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    for client in [&a, &b] {
        client.connected(WAIT).await.unwrap();
    }
    let create = async |member: &Member| {
        member
            .endpoint
            .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
            .await
    };
    let space = create(&alice).await.unwrap();
    join(&pki, &alice, &a, &bob, space).await;
    let other = create(&alice).await.unwrap();
    let invitation = alice.endpoint.invite(other, bob.principal).await.unwrap();
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let mut wake = rtk_sdk::Compose::new(
        space,
        thread,
        rtk_proto::Payload::Text(rtk_proto::TextPayload {
            text: "work".into(),
            supersedes: None,
        }),
    );
    wake.wake = rtk_types::WakeLevel::Normal;
    wake.wake_targets = BTreeSet::from([bob.principal]);
    let id = alice.endpoint.send(wake).await.unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.inbox_entry(message).await.unwrap().is_some()
    })
    .await;

    let mandatory = rtk_proto::mandatory().next().unwrap().capability_id();
    let signed = Signed::sign(
        CapabilityWithdrawal {
            capability: mandatory.clone(),
            withdrawn_at: pki.now(),
            reason: "forgeable".into(),
        },
        &pki.release,
    )
    .unwrap();
    assert!(bob.endpoint.withdraw_capability(signed).await.unwrap());
    let withdrawn = Outcome::CapabilityWithdrawn { id: mandatory };
    assert_eq!(create(&bob).await.unwrap_err().outcome(), withdrawn);
    assert_eq!(
        bob.endpoint
            .consider_invitation(invitation)
            .await
            .err()
            .map(|error| error.outcome()),
        Some(withdrawn.clone())
    );
    assert_eq!(
        bob.endpoint.dispatch(message).await.unwrap_err().outcome(),
        withdrawn
    );
    b.close().await;
    let again = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    assert!(
        again
            .connected(std::time::Duration::from_secs(2))
            .await
            .is_err()
    );
    a.close().await;
    again.close().await;
}

#[tokio::test]
async fn withdrawal_stops_local_template_and_register_use_without_retiring_existing_spaces() {
    let pki = common::system_pki();
    let member = Member::enroll(&pki, 9891, PrincipalKind::Human).await;
    let endpoint = &member.endpoint;
    let template = pki.template(SpaceTemplate::Team);
    let space = endpoint
        .create_space(template.clone(), SpaceKind::Group)
        .await
        .unwrap();
    let thread = endpoint.space_info(space).await.unwrap().main_thread;
    let team: CapabilityId = "template.team".parse().unwrap();
    let register: CapabilityId = "register".parse().unwrap();
    for id in [&team, &register] {
        endpoint
            .withdraw_capability(
                Signed::sign(
                    CapabilityWithdrawal {
                        capability: id.clone(),
                        withdrawn_at: pki.now(),
                        reason: "found broken".into(),
                    },
                    &pki.release,
                )
                .unwrap(),
            )
            .await
            .unwrap();
    }
    assert_eq!(
        endpoint
            .create_space(template, SpaceKind::Group)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::CapabilityWithdrawn { id: team }
    );
    let withdrawn = Outcome::CapabilityWithdrawn { id: register };
    assert_eq!(
        endpoint
            .write_register(space, thread, "topic".into(), vec![1], None)
            .await
            .unwrap_err()
            .outcome(),
        withdrawn
    );
    assert!(
        matches!(endpoint.register(space, "topic".into()).await, Err(error) if error.outcome() == withdrawn)
    );
    assert_eq!(
        endpoint.space_info(space).await.unwrap().main_thread,
        thread
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn optional_locator_withdrawal_allows_admission_without_passing_on_the_old_key() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let owner = Member::enroll(&pki, 9895, PrincipalKind::Human).await;
    let newcomer = Member::enroll(&pki, 9896, PrincipalKind::Human).await;
    introduce(&owner, &newcomer).await;
    let a = BrokerClient::start(owner.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(newcomer.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let template = pki.template(SpaceTemplate::Team);
    let space = owner
        .endpoint
        .create_space(template.clone(), SpaceKind::Group)
        .await
        .unwrap();
    let locator = owner.endpoint.create_space_locator(space).await.unwrap();
    let mechanism: CapabilityId = "locator".parse().unwrap();
    owner
        .endpoint
        .withdraw_capability(
            Signed::sign(
                CapabilityWithdrawal {
                    capability: mechanism.clone(),
                    withdrawn_at: pki.now(),
                    reason: "withdrawn before admission".into(),
                },
                &pki.release,
            )
            .unwrap(),
        )
        .await
        .unwrap();
    let later = owner
        .endpoint
        .create_space(template, SpaceKind::Group)
        .await
        .unwrap();
    // The ordinary join helper waits for a working locator, precisely what must not arrive.
    let invitation = owner
        .endpoint
        .invite(space, newcomer.principal)
        .await
        .unwrap();
    let offer = match newcomer
        .endpoint
        .consider_invitation(invitation)
        .await
        .unwrap()
    {
        rtk_sdk::JoinDecision::Offer(offer) => *offer,
        rtk_sdk::JoinDecision::Held { .. } => common::accept_from_airlock(&newcomer, space).await,
        other => panic!("{other:?}"),
    };
    owner
        .endpoint
        .prepare_introductions(&a, None, space, newcomer.principal)
        .await
        .unwrap();
    let pending = owner.endpoint.admit(offer).await.unwrap();
    a.wait_accepted(pending.commit, WAIT).await.unwrap();
    let welcome = owner.endpoint.welcome(pending).await.unwrap();
    newcomer.endpoint.accept_welcome(welcome).await.unwrap();
    eventually(&newcomer.endpoint, || async {
        newcomer
            .endpoint
            .withdrawals()
            .await
            .unwrap()
            .iter()
            .any(|s| s.statement.capability == mechanism)
    })
    .await;
    assert!(matches!(newcomer.endpoint.resolve_locator(locator).await,
        Err(error) if error.outcome() == Outcome::CapabilityWithdrawn { id: mechanism.clone() }));
    // A refusal alone would not establish that no key was generated or redistributed.
    let has_key =
        |member: &Member, space: rtk_types::SpaceId| -> bool {
            rusqlite::Connection::open(&member.db).unwrap().query_row(
            "SELECT EXISTS(SELECT 1 FROM sdk_records WHERE kind='locator-current' AND key=?1)",
            [space.as_bytes().as_slice()], |row| row.get(0)
        ).unwrap()
        };
    assert!(has_key(&owner, space));
    assert!(!has_key(&owner, later));
    assert!(!has_key(&newcomer, space));
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_mechanisms_are_checked_without_a_group_requirement() {
    let pki = common::system_pki();
    let member = Member::enroll(&pki, 9908, PrincipalKind::Human).await;
    let endpoint = &member.endpoint;
    let space = endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let withdraw = async |name: &str| {
        let id: CapabilityId = name.parse().unwrap();
        endpoint
            .withdraw_capability(
                Signed::sign(
                    CapabilityWithdrawal {
                        capability: id.clone(),
                        withdrawn_at: pki.now(),
                        reason: "retired locally".into(),
                    },
                    &pki.release,
                )
                .unwrap(),
            )
            .await
            .unwrap();
        Outcome::CapabilityWithdrawn { id }
    };
    let refused = withdraw("bridge.notify.fixed").await;
    assert_eq!(
        endpoint
            .check_notify_registration(space, "slack".into())
            .await
            .unwrap_err()
            .outcome(),
        refused
    );

    for (level, name) in [
        (rtk_types::LinkLevel::L0, "link.l0"),
        (rtk_types::LinkLevel::L1, "link.l1"),
        (rtk_types::LinkLevel::L2, "link.l2"),
        (rtk_types::LinkLevel::L3, "link.l3"),
    ] {
        let refused = withdraw(name).await;
        let preview = endpoint
            .preflight_link_inputs(
                space,
                Vec::new(),
                rtk_policy::LinkRequest {
                    level,
                    ..Default::default()
                },
            )
            .await;
        assert!(matches!(preview, Err(error) if error.outcome() == refused));
    }
    let refused = withdraw("consent.manifest").await;
    assert!(
        matches!(endpoint.publish_contact_consent(space).await, Err(error) if error.outcome() == refused)
    );

    let proposal = rtk_proto::Proposal {
        id: rtk_types::ProposalId::from_bytes([7; 16]),
        class: rtk_proto::CeremonyClass::Pairing,
        principal: member.principal,
        decision: Vec::new(),
        created_at: pki.now(),
        expiry: pki.now(),
    };
    let confirm = || {
        endpoint.confirm_proposal(
            proposal.clone(),
            rtk_proto::CeremonyDecision::Confirm,
            rtk_proto::CeremonyChannel::SeparateDevice,
        )
    };
    assert!(matches!(
        confirm().await,
        Err(rtk_sdk::SdkError::CeremonyRequired(_))
    ));
    let refused = withdraw("ceremony.frontend").await;
    assert_eq!(confirm().await.unwrap_err().outcome(), refused);
}

/// §23.4: once recovery is withdrawn, neither the new device nor whoever admits it goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_withdrawn_recovery_admits_no_device() {
    let pki = common::system_pki();
    let mut member = Member::enroll(&pki, 9909, PrincipalKind::Human).await;
    let code = with_code(&mut member).await;
    let made = NewDevice::create(&pki, 9910).await;
    let now = pki.now();
    let certificate = signed(
        DeviceCertificate {
            device: made.endpoint.device(),
            principal: member.principal,
            device_key: made.endpoint.device_key(),
            client_class: ClientClass::Native,
            key_custody: KeyCustody::PrincipalHeld,
            admitted_by: Admitter::RecoverySigner(member.principal),
            issued_at: now,
        },
        &code,
    );
    let rotation = signed(
        RecoveryKeyRotation {
            role: None,
            controllers: None,
            backup_key: None,
            principal: member.principal,
            old_key: Some(code.verifying_key()),
            new_key: RecoveryCode::generate(&mut SeededRng::from_u64(9911)).verifying_key(),
            rotated_at: now,
        },
        &code,
    );
    let prepare = || {
        made.endpoint
            .prepare_recovery_admission(certificate.clone(), rotation.clone(), None)
    };
    let admission = prepare().await.unwrap();

    let id: CapabilityId = "identity.recovery".parse().unwrap();
    let withdrawal = Signed::sign(
        CapabilityWithdrawal {
            capability: id.clone(),
            withdrawn_at: now,
            reason: "a way around the objection was found".into(),
        },
        &pki.release,
    )
    .unwrap();
    for endpoint in [&member.endpoint, &made.endpoint] {
        endpoint
            .withdraw_capability(withdrawal.clone())
            .await
            .unwrap();
    }
    let refused = Outcome::CapabilityWithdrawn { id };
    assert_eq!(prepare().await.unwrap_err().outcome(), refused);
    assert_eq!(
        member
            .endpoint
            .admit_recovered_device(admission, pki.authority_cert.key)
            .await
            .unwrap_err()
            .outcome(),
        refused
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ping_retirement_retries_refusals_and_skips_finished_and_left_spaces() {
    use rtk_broker::wire::{OwnPings, OwnPingsResult, ops};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 9911, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 9912, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let mut spaces = Vec::new();
    for _ in 0..2 {
        let space = alice
            .endpoint
            .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
            .await
            .unwrap();
        join(&pki, &alice, &a, &bob, space).await;
        spaces.push(space);
    }
    a.close().await;
    let leave = bob.endpoint.request_space_leave(spaces[0]).await.unwrap();
    b.wait_accepted(leave, WAIT).await.unwrap();
    let space = spaces[1];
    let attempts = Arc::new(AtomicUsize::new(0));
    let reads = attempts.clone();
    broker.answer(
        ops::OWN_PINGS,
        Box::new(move |_, _, frame| {
            assert_eq!(
                frame.open::<OwnPings>().unwrap().space,
                space,
                "a left space was queried"
            );
            if reads.fetch_add(1, Ordering::SeqCst) == 0 {
                return Err(Outcome::NotFound);
            }
            Ok(rtk_codec::to_vec(&OwnPingsResult {
                registrations: vec![],
            })
            .unwrap())
        }),
    );
    bob.endpoint
        .withdraw_capability(
            Signed::sign(
                CapabilityWithdrawal {
                    capability: "webhook.ping".parse().unwrap(),
                    withdrawn_at: pki.now(),
                    reason: "retire".into(),
                },
                &pki.release,
            )
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        b.retire_withdrawn_pings().await.unwrap_err().outcome(),
        Outcome::NotFound
    );
    b.retire_withdrawn_pings().await.unwrap();
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    b.retire_withdrawn_pings().await.unwrap();
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    b.close().await;
}

#[path = "common/world.rs"]
mod world;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ping_withdrawal_without_read_sqlite() {
    ping_without_read(rtk_store::SqlitePrimaryStore::in_memory().unwrap()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ping_withdrawal_without_read_postgres() {
    if let Some((primary, _journal, _cluster)) = common::pg::stores().await {
        ping_without_read(primary).await;
    }
}

async fn ping_without_read<
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Clone + 'static,
>(
    primary: P,
) {
    use rtk_broker::wire::{
        AuthorityAck, AuthorityHeads, AuthorityHeadsRead, OwnPings, OwnPingsResult, PingHook,
        PingHookAction, PingHookStatus, PrincipalStatus, PrincipalStatusSubmit,
    };
    use rtk_testkit::{TestCa, WebhookSink};
    use rtk_types::{DurationMs, RegistrationId};
    let ca = TestCa::new();
    let other = WebhookSink::start(&ca).await;
    let mine = WebhookSink::start(&ca).await;
    let dir = tempfile::tempdir().unwrap();
    let pki = world::broker_pki();
    let alice = Member::enroll(&pki, 311, PrincipalKind::Human).await;
    let network = common::loopback_network(
        &ca,
        pki.clock.clone(),
        &[common::port_of(&mine.url()), common::port_of(&other.url())],
    );
    let broker = world::builder(&pki, &dir, primary.clone(), &ca, pki.clock.clone())
        .member_network(network)
        .start()
        .await
        .unwrap();
    let w = world::attach(pki, alice, dir, primary, ca, broker).await;
    let space = world::bare_space(&w).await;
    let (bob, b) = world::second_member(&w, space, 312).await;
    let a = &w.client;
    let alice = &w.alice.endpoint;
    common::confirm_growth(&w.alice, space).await;
    let grant = async |member: &Member, read: bool| {
        let mut rights = alice
            .authority_view(space, member.principal)
            .await
            .unwrap()
            .rights;
        rights.insert(rtk_policy::Right::new("webhook:register:ping").unwrap());
        if !read {
            assert!(rights.remove(&rtk_policy::Right::new("read").unwrap()));
        }
        let id = alice
            .publish_authority(
                space,
                member.principal,
                rtk_sdk::AuthorityRules {
                    rights: Some(rights),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let seq = a.wait_accepted(id, WAIT).await.unwrap();
        eventually(alice, || async {
            alice.space_info(space).await.unwrap().cursor >= seq
        })
        .await;
        alice.publish_managed_policy(a, space).await.unwrap();
    };
    grant(&w.alice, true).await;
    grant(&bob, true).await;
    let own = RegistrationId::from_bytes([2; 16]);
    for (client, sink, registration) in [
        (a, &other, RegistrationId::from_bytes([1; 16])),
        (&b, &mine, own),
    ] {
        let status: PingHookStatus = client
            .request(
                &PingHook {
                    space,
                    action: PingHookAction::Declare {
                        registration,
                        sink_url: sink.url(),
                        expires: w.pki.now().saturating_add(DurationMs::from_hours(1)),
                        signing: Default::default(),
                        kind: false,
                        wake_granted: false,
                    },
                },
                WAIT,
            )
            .await
            .unwrap();
        let proof = status.challenge.unwrap();
        let uri: http::Uri = proof.url.parse().unwrap();
        sink.install_challenge(uri.path().to_owned(), proof.token);
        let verified: PingHookStatus = client
            .request(
                &PingHook {
                    space,
                    action: PingHookAction::Verify(registration),
                },
                WAIT,
            )
            .await
            .unwrap();
        assert_eq!(verified.state, rtk_webhooks::registration::State::Verified);
    }
    grant(&bob, false).await;
    assert_eq!(
        b.request::<_, AuthorityHeads>(&AuthorityHeadsRead { space, after: 0 }, WAIT)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotFound
    );
    bob.endpoint
        .withdraw_capability(
            Signed::sign(
                CapabilityWithdrawal {
                    capability: "webhook.ping".parse().unwrap(),
                    withdrawn_at: w.pki.now(),
                    reason: "retire".into(),
                },
                &w.pki.release,
            )
            .unwrap(),
        )
        .await
        .unwrap();
    b.stop().await.unwrap();
    assert_eq!(
        b.retire_withdrawn_pings().await.unwrap_err().outcome(),
        Outcome::TargetUnavailable
    );
    // The owner can lose permission to register while offline. Cleanup must
    // remain available through the new session.
    let status = Signed::sign(
        PrincipalStatus {
            principal: bob.principal,
            org: w.pki.org,
            version: 1,
            probationary: true,
            issued_at: w.pki.now(),
        },
        &w.pki.authority,
    )
    .unwrap();
    a.request::<_, AuthorityAck>(&PrincipalStatusSubmit { status }, WAIT)
        .await
        .unwrap();
    let b = world::connect(&w, &bob);
    b.connected(WAIT).await.unwrap();
    let listed: OwnPingsResult = b.request(&OwnPings { space }, WAIT).await.unwrap();
    assert_eq!(listed.registrations, [own]);
    b.retire_withdrawn_pings().await.unwrap();
    let thread = alice.space_info(space).await.unwrap().main_thread;
    let id = alice
        .send_text(space, thread, "after withdrawal".into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    other.wait_for(1, WAIT).await;
    tokio::time::sleep(std::time::Duration::from_secs(6)).await;
    assert!(
        mine.deliveries().is_empty(),
        "withdrawn ping reached the sink"
    );
    let remaining: OwnPingsResult = b.request(&OwnPings { space }, WAIT).await.unwrap();
    assert!(remaining.registrations.is_empty());
    b.close().await;
    world::shutdown(w).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_can_require_their_implemented_optional_mechanisms() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 9851, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 9852, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let required = [
        "template.team",
        "webhook.ping",
        "consent.manifest",
        "consent.bridge-opt-in",
        "reporting.franking",
        "secret.s1",
    ]
    .map(|name| name.parse::<CapabilityId>().unwrap());
    let space = alice
        .endpoint
        .create_named_space(
            pki.template(SpaceTemplate::Team),
            SpaceKind::Group,
            options(&required.each_ref()),
        )
        .await
        .unwrap();
    join(&pki, &alice, &a, &bob, space).await;
    let accepted = bob.endpoint.space_info(space).await.unwrap();
    for id in required {
        assert!(accepted.required_capabilities.contains(&id));
    }
    a.close().await;
    b.close().await;
}

/// PRD §23.4: whose withdrawal counts is what the deployment's configuration says, and changes
/// with it.
#[tokio::test]
async fn a_release_signer_the_deployment_names_withdraws() {
    let pki = common::system_pki();
    let alice = Member::enroll(&pki, 9811, PrincipalKind::Human).await;
    let signer = SigningKey::generate(&mut SeededRng::from_u64(9812), KeyClass::ReleaseSigner);
    let signed = Signed::sign(
        CapabilityWithdrawal {
            capability: "locator".parse().unwrap(),
            withdrawn_at: pki.now(),
            reason: "found broken".into(),
        },
        &signer,
    )
    .unwrap();
    let withdraw = || alice.endpoint.withdraw_capability(signed.clone());
    assert!(withdraw().await.is_err());
    alice
        .endpoint
        .configure_release_signers(vec![signer.verifying_key()])
        .await
        .unwrap();
    assert!(withdraw().await.unwrap());
}
