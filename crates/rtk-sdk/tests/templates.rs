//! Specialized template behavior and authenticated invitations (§6.15).
mod common;

use common::{Member, Pki, WAIT, introduce, join};
use rtk_crypto::KeyStore;
use rtk_policy::SpaceTemplate;
use rtk_proto::{AndonControl, Payload, PrincipalKind, Signed, TextPayload};
use rtk_sdk::{Andon, AndonScope, BrokerClient, Compose, Connector, SpaceKind};
use rtk_types::{HasOutcome, Outcome};

async fn specialized_templates<C: Connector>(pki: &Pki, connect: impl Fn() -> C) {
    let alice = Member::enroll(pki, 3001, PrincipalKind::Human).await;
    let mut external = pki.template(SpaceTemplate::Team);
    external.publisher = rtk_policy::TemplatePublisher::Org(pki.org);
    external.custom_id = Some("template.org.team".into());
    // Changing the publisher on a release document conveys no authority.
    assert_eq!(
        alice
            .endpoint
            .create_space(external.clone(), SpaceKind::Group)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::SignatureInvalid
    );
    assert!(external.clone().sign(&pki.authority).is_err());
    assert!(
        external
            .clone()
            .sign(&common::controller_keys(alice.principal)[0])
            .is_err()
    );
    let mut shadow = external.clone();
    shadow.custom_id = Some("template.solo".into());
    let signed = shadow.sign(&pki.root).unwrap();
    assert_eq!(
        alice
            .endpoint
            .create_space(signed, SpaceKind::Group)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    external.policy.webhooks_allowed = false;
    let signed = external.sign(&pki.root).unwrap();
    let own = alice
        .endpoint
        .create_space(signed.clone(), SpaceKind::Group)
        .await
        .unwrap();
    let applied = alice.endpoint.managed_policy(own).await.unwrap();
    assert_eq!(applied.name, "template.org.team");
    assert!(!applied.policy.webhooks_allowed);
    let mut edited = signed;
    edited.policy.webhooks_allowed = true;
    assert_eq!(
        alice
            .endpoint
            .create_space(edited, SpaceKind::Group)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::SignatureInvalid
    );
    let bob = Member::enroll(pki, 3002, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), connect());
    let b = BrokerClient::start(bob.endpoint.clone(), connect());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    join(pki, &alice, &a, &bob, own).await;
    assert!(
        !bob.endpoint
            .managed_policy(own)
            .await
            .unwrap()
            .policy
            .webhooks_allowed
    );
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Announce), SpaceKind::Group)
        .await
        .unwrap();
    join(pki, &alice, &a, &bob, space).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let pins = bob.endpoint.managed_group_policy(space).await.unwrap();
    assert_eq!(
        pins.witness_keys.len(),
        pki.kt_trust.witnesses.witnesses.len()
    );
    let content = || {
        Compose::new(
            space,
            thread,
            Payload::Text(TextPayload {
                text: "publisher announcement".into(),
                supersedes: None,
            }),
        )
    };
    assert_eq!(
        bob.endpoint.send(content()).await.unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    let id = alice.endpoint.send(content()).await.unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let rules = rtk_sdk::AuthorityRules {
        rights: Some(
            [rtk_policy::Right::new("send").unwrap()]
                .into_iter()
                .collect(),
        ),
        ..Default::default()
    };
    let id = alice
        .endpoint
        .publish_authority(space, bob.principal, rules)
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    common::eventually(&bob.endpoint, || async {
        bob.endpoint
            .space_info(space)
            .await
            .unwrap()
            .policy_generation
            == rtk_types::Generation(2)
    })
    .await;
    let id = bob.endpoint.send(content()).await.unwrap();
    b.wait_accepted(id, WAIT).await.unwrap();
    let rules = rtk_sdk::AuthorityRules {
        revoked: true,
        ..Default::default()
    };
    let id = alice
        .endpoint
        .publish_authority(space, bob.principal, rules)
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    common::eventually(&bob.endpoint, || async {
        bob.endpoint
            .space_info(space)
            .await
            .unwrap()
            .policy_generation
            == rtk_types::Generation(3)
    })
    .await;
    assert_eq!(
        bob.endpoint.send(content()).await.unwrap_err().outcome(),
        Outcome::PolicyDenied
    );

    // An inviter cannot rewrite the creator's common policy while keeping its statement.
    let mut invitation = alice
        .endpoint
        .invite(space, bob.principal)
        .await
        .unwrap()
        .statement;
    invitation.policy.policy.publishers_only = false;
    let signer = alice
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let forged = Signed::sign(invitation, &signer).unwrap();
    assert_eq!(
        bob.endpoint
            .consider_invitation(forged)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::HeaderMismatch
    );

    assert_eq!(
        alice
            .endpoint
            .create_space(pki.template(SpaceTemplate::Incident), SpaceKind::Group)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let restricted = Member::enroll(pki, 3099, PrincipalKind::Human).await;
    let mut posture = restricted
        .endpoint
        .posture(restricted.device)
        .await
        .unwrap()
        .unwrap()
        .statement;
    posture.generation = rtk_types::Generation(2);
    posture.declaration.controller_separation = rtk_types::ControllerSeparation::Cc3;
    for key in &mut posture.controllers {
        key.separation = rtk_types::ControllerSeparation::Cc3;
        key.on_agent_host = true;
    }
    restricted
        .endpoint
        .record_posture(Signed::sign(posture, &pki.root).unwrap())
        .await
        .unwrap();
    for template in [SpaceTemplate::Team, SpaceTemplate::Community] {
        assert_eq!(
            restricted
                .endpoint
                .create_space(pki.template(template), SpaceKind::Group)
                .await
                .unwrap_err()
                .outcome(),
            Outcome::SeparationRequired
        );
    }
    assert_eq!(
        alice
            .endpoint
            .create_audited_space(pki.template(SpaceTemplate::Team), bob.principal)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::Malformed
    );
    let incident = alice
        .endpoint
        .create_audited_space(pki.template(SpaceTemplate::Incident), bob.principal)
        .await
        .unwrap();
    join(pki, &alice, &a, &bob, incident).await;
    let info = bob.endpoint.space_info(incident).await.unwrap();
    assert_eq!(info.auditor, Some(bob.principal));
    let mut short = Compose::new(
        incident,
        info.main_thread,
        Payload::Text(TextPayload {
            text: "evidence".into(),
            supersedes: None,
        }),
    );
    short.burn = Some(rtk_proto::HeaderBurnClass {
        triggers: rtk_types::BurnClass::new([rtk_types::BurnTrigger::AfterDuration {
            after: rtk_types::DurationMs::from_mins(1),
        }]),
        hide_until_floor: false,
    });
    assert!(
        bob.endpoint.send(short).await.is_err(),
        "incident evidence must respect its retention floor"
    );
    // Each control is its own message; the second is issued before the first is applied, and
    // both are in force at the other member once they are.
    for control in [AndonControl::PauseDispatch, AndonControl::StopExecution] {
        let sent = bob
            .endpoint
            .andon(incident, AndonScope::Space, control, true)
            .await
            .unwrap();
        if control == AndonControl::StopExecution {
            b.wait_accepted(sent, WAIT).await.unwrap();
        }
    }
    common::eventually(&alice.endpoint, || async {
        alice.endpoint.andons(incident).await.unwrap()
            == [(
                AndonScope::Space,
                Andon {
                    pause_dispatch: true,
                    stop_execution: true,
                },
            )]
    })
    .await;

    // The creator is a member too: agents-only cannot be bypassed by creating the group.
    assert_eq!(
        alice
            .endpoint
            .create_space(pki.template(SpaceTemplate::Swarm), SpaceKind::Group)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    // Even the policy issuer cannot bypass the template floor with a correctly signed raw
    // control message instead of the publishing convenience API (PRD F1).
    let mut posture = bob
        .endpoint
        .posture(bob.device)
        .await
        .unwrap()
        .unwrap()
        .statement;
    posture.generation = rtk_types::Generation(2);
    posture.declaration.controller_separation = rtk_types::ControllerSeparation::Cc3;
    for key in &mut posture.controllers {
        key.separation = rtk_types::ControllerSeparation::Cc3;
        key.on_agent_host = true;
    }
    let posture = Signed::sign(posture, &pki.root).unwrap();
    alice
        .endpoint
        .record_posture(posture.clone())
        .await
        .unwrap();
    bob.endpoint.record_posture(posture.clone()).await.unwrap();
    #[derive(serde::Serialize)]
    struct Conferral {
        statement: Signed<rtk_sdk::AuthoritySnapshot>,
        postures: Vec<Signed<rtk_sdk::MemberPosture>>,
    }
    let snapshot = Signed::sign(
        rtk_sdk::AuthoritySnapshot {
            space,
            principal: bob.principal,
            issuer: alice.device,
            generation: rtk_types::Generation(4),
            at: pki.now(),
            rules: rtk_sdk::AuthorityRules {
                rights: Some(
                    [rtk_policy::Right::new("invite").unwrap()]
                        .into_iter()
                        .collect(),
                ),
                ..Default::default()
            },
        },
        &signer,
    )
    .unwrap();
    let id = alice
        .endpoint
        .send(Compose::new(
            space,
            thread,
            Payload::Control(rtk_proto::ControlPayload::Domain {
                name: "rtk-sdk.authority/2".into(),
                body: rtk_codec::to_vec(&Conferral {
                    statement: snapshot,
                    postures: vec![posture],
                })
                .unwrap(),
            }),
        ))
        .await
        .unwrap();
    assert_eq!(
        a.wait_accepted(id, WAIT).await.unwrap_err().outcome(),
        Outcome::SeparationRequired
    );
    let seq = alice.endpoint.space_info(space).await.unwrap().cursor;
    common::eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    assert_eq!(
        bob.endpoint
            .space_info(space)
            .await
            .unwrap()
            .policy_generation,
        rtk_types::Generation(3)
    );
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn specialized_templates_on_sqlite() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    specialized_templates(&pki, || broker.connector()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn specialized_templates_on_postgresql() {
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    specialized_templates(&pki, || broker.connector()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_community_newcomer_slot_opens_on_sequenced_role_assignment() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 3011, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 3012, PrincipalKind::Human).await;
    let carol = Member::enroll(&pki, 3013, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    introduce(&alice, &carol).await;
    introduce(&bob, &carol).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    let c = BrokerClient::start(carol.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    c.connected(WAIT).await.unwrap();
    let template = pki.template(SpaceTemplate::Community);
    let mut policy = template.policy.clone();
    assert_eq!(policy.probationary_member_limit, Some(100));
    policy.probationary_member_limit = Some(1);
    let space = alice
        .endpoint
        .create_named_space(
            template,
            SpaceKind::Group,
            rtk_sdk::space_management::CreationOptions {
                name: "Evening book club".into(),
                policy: Some(policy),
                discoverability: rtk_types::Discoverability::Listed,
                confidentiality: rtk_types::Confidentiality::Sealed,
                default_burn: None,
                retention: None,
                group: Default::default(),
                witness_k: None,
                kt_max_staleness: None,
                verified_within: None,
            },
        )
        .await
        .unwrap();
    join(&pki, &alice, &a, &bob, space).await;
    let group = bob.endpoint.managed_group_policy(space).await.unwrap();
    assert_eq!(
        group
            .witness_keys
            .iter()
            .map(|key| key.to_bytes())
            .collect::<Vec<_>>(),
        pki.kt_trust
            .witnesses
            .witnesses
            .iter()
            .map(|record| record.public_key.to_bytes())
            .collect::<Vec<_>>()
    );
    let invitation = alice.endpoint.invite(space, carol.principal).await.unwrap();
    let rtk_sdk::JoinDecision::Offer(offer) = carol
        .endpoint
        .consider_invitation(invitation)
        .await
        .unwrap()
    else {
        panic!("the invitee allows admission");
    };
    let before = alice.endpoint.space_info(space).await.unwrap();
    assert_eq!(
        alice.endpoint.admit(*offer).await.unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    let after = alice.endpoint.space_info(space).await.unwrap();
    assert_eq!(after.epoch, before.epoch);
    assert_eq!(after.members, before.members);
    let id = alice
        .endpoint
        .publish_authority(
            space,
            bob.principal,
            rtk_sdk::AuthorityRules {
                rights: Some([rtk_policy::Right::new("read").unwrap()].into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    join(&pki, &alice, &a, &carol, space).await;
    common::eventually(&bob.endpoint, || async {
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

/// PRD §6.15, §7.8: a built-in template is part of the program its release signers signed. It needs
/// no key made on this machine, and nothing else may go under the release's name.
#[tokio::test]
async fn a_built_in_template_stands_for_itself_and_an_edited_one_does_not() {
    let pki = common::system_pki();
    let alice = Member::enroll(&pki, 735, PrincipalKind::Human).await;
    let built_in = rtk_policy::TemplateDocument::builtin(SpaceTemplate::Team);
    alice
        .endpoint
        .create_space(built_in.clone(), SpaceKind::Group)
        .await
        .unwrap();
    let mut edited = built_in;
    edited.policy.webhooks_allowed = !edited.policy.webhooks_allowed;
    let refused = alice
        .endpoint
        .create_space(edited, SpaceKind::Group)
        .await
        .unwrap_err();
    assert_eq!(refused.outcome(), Outcome::SignatureInvalid);
}

/// PRD §6.15, §13.10: a paste is a note to oneself. Its template makes no group others could join.
#[tokio::test]
async fn the_paste_template_makes_a_space_for_its_creator_alone() {
    let pki = common::system_pki();
    let alice = Member::enroll(&pki, 736, PrincipalKind::Human).await;
    let paste = pki.template(SpaceTemplate::Paste);
    let refused = alice
        .endpoint
        .create_space(paste.clone(), SpaceKind::Group)
        .await
        .unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyDenied);
    let space = alice
        .endpoint
        .create_space(paste, SpaceKind::Solo)
        .await
        .unwrap();
    let info = alice.endpoint.space_info(space).await.unwrap();
    assert_eq!(info.kind, SpaceKind::Solo);
    assert_eq!(info.discoverability, rtk_types::Discoverability::Private);
}

#[tokio::test]
async fn a_partner_template_requires_the_home_orgs_grant_for_this_person_and_publisher() {
    use rtk_policy::{GrantTarget, Right, ScopedGrant, TemplateDocument, TemplatePublisher};
    use rtk_types::{DurationMs, Generation};
    let clock = rtk_env::ManualClock::new(rtk_env::Clock::now(&rtk_env::SystemClock));
    let mut pki = Pki::new(std::sync::Arc::new(clock.clone()));
    let peer = pki.peer_org(91);
    let partner = peer.org;
    let key = peer.root;
    let alice = Member::enroll(&pki, 733, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 734, PrincipalKind::Human).await;
    let mut document = TemplateDocument::builtin(SpaceTemplate::Team);
    document.publisher = TemplatePublisher::Org(partner);
    document.custom_id = Some("template.partner".into());
    let mut document = document.sign(&key).unwrap();
    alice
        .endpoint
        .check_template_publisher(document.clone())
        .await
        .unwrap();
    let endpoint = &alice.endpoint;
    // A valid publisher signature is not enough to offer a prohibited
    // combination in the catalog, even before any grant is required.
    let mut sealed_feed = document.clone();
    sealed_feed.policy.forum_feeds = true;
    let sealed_feed = sealed_feed.sign(&key).unwrap();
    assert_eq!(
        endpoint
            .check_template_publisher(sealed_feed)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::ProhibitedCombination {
            rule: "PC-81".parse().unwrap()
        }
    );
    let denied = |document: TemplateDocument| async move {
        endpoint
            .create_space(document, SpaceKind::Group)
            .await
            .unwrap_err()
            .outcome()
    };
    assert_eq!(denied(document.clone()).await, Outcome::PolicyDenied);
    let grant = ScopedGrant::new(
        &common::operations(),
        alice.principal,
        Right::new("template:apply").unwrap(),
        GrantTarget::TemplatePublisher {
            issuer: pki.org,
            publisher: partner,
        },
        pki.now(),
        pki.now().saturating_add(DurationMs::from_mins(5)),
        Generation(0),
    )
    .unwrap();
    document.apply_grant = Some(Signed::sign(grant.clone(), &key).unwrap());
    assert_eq!(denied(document.clone()).await, Outcome::PolicyDenied);
    for case in 0..4 {
        let mut wrong = grant.clone();
        match case {
            0 => wrong.grantee = bob.principal,
            1 => {
                wrong.target = GrantTarget::TemplatePublisher {
                    issuer: pki.org,
                    publisher: pki.org,
                }
            }
            2 => wrong.right = Right::new("template:*").unwrap(),
            _ => wrong.authority_generation = Generation(1),
        }
        document.apply_grant = Some(Signed::sign(wrong, &pki.root).unwrap());
        assert_eq!(denied(document.clone()).await, Outcome::PolicyDenied);
    }
    document.apply_grant = Some(Signed::sign(grant, &pki.root).unwrap());
    let space = alice
        .endpoint
        .create_space(document.clone(), SpaceKind::Group)
        .await
        .unwrap();
    assert_eq!(
        alice.endpoint.space_info(space).await.unwrap().name,
        "template.partner"
    );
    clock.advance(DurationMs::from_mins(6));
    assert_eq!(denied(document.clone()).await, Outcome::PolicyDenied);
    let compromised = Signed::sign(
        rtk_identity::RootCompromiseStatement {
            org: partner,
            root: key.verifying_key(),
            compromised_since: pki.now(),
        },
        &key,
    )
    .unwrap();
    alice
        .endpoint
        .relay_org_root(rtk_identity::OrgRootStatement::Compromise(compromised))
        .await
        .unwrap();
    assert_eq!(
        alice
            .endpoint
            .check_template_publisher(document)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
}
