mod common;

use common::{Member, WAIT, eventually, introduce, join};
use rtk_policy::{Right, SpaceTemplate};
use rtk_proto::PrincipalKind;
use rtk_sdk::{BrokerClient, RoleMutation, SpaceKind};
use rtk_types::{DurationMs, Generation};
use std::collections::BTreeSet;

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
    alice
        .endpoint
        .write_role(
            space,
            "worker".into(),
            Generation(1),
            rights.clone(),
            Vec::new(),
            Some(
                alice
                    .endpoint
                    .now()
                    .saturating_add(DurationMs::from_hours(1)),
            ),
            RoleMutation::Create,
        )
        .await
        .unwrap();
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

    alice
        .endpoint
        .write_role(
            space,
            "auditor".into(),
            Generation(1),
            BTreeSet::from([Right::new("inspect").unwrap()]),
            vec!["worker".into()],
            None,
            RoleMutation::Create,
        )
        .await
        .unwrap();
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
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&pki, &alice, &a, &bob, space).await;

    alice
        .endpoint
        .write_role(
            space,
            "worker".into(),
            Generation(1),
            BTreeSet::from([Right::new("send").unwrap()]),
            Vec::new(),
            None,
            RoleMutation::Create,
        )
        .await
        .unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint
            .role_record(space, "worker".into())
            .await
            .is_ok()
    })
    .await;

    let invitation = alice.endpoint.invite(space, carol.principal).await.unwrap();
    assert!(matches!(
        carol.endpoint.consider_invitation(invitation).await,
        Ok(rtk_sdk::JoinDecision::Offer(_))
    ));

    a.close().await;
    b.close().await;
}
