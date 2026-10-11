mod common;

use common::{Member, WAIT, eventually, introduce, join};
use rtk_policy::{Right, SpaceTemplate};
use rtk_proto::PrincipalKind;
use rtk_sdk::{BrokerClient, RoleMutation, SpaceKind};
use rtk_types::{DurationMs, Generation, HasOutcome};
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
    let queued = alice
        .endpoint
        .write_role(
            space,
            "worker".into(),
            Generation(0),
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
            "auditor".into(),
            Generation(0),
            BTreeSet::from([Right::new("inspect").unwrap()]),
            vec!["worker".into()],
            None,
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
            "worker".into(),
            Generation(0),
            BTreeSet::from([Right::new("send").unwrap()]),
            Vec::new(),
            None,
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
    let rtk_sdk::JoinDecision::Offer(offer) = carol.endpoint.consider_invitation(invitation).await.unwrap() else { panic!("carol's manifest allows this invitation") };
    let pending = alice.endpoint.admit(*offer).await.unwrap();
    a.wait_accepted(pending.commit, WAIT).await.unwrap();
    carol.endpoint.accept_welcome(alice.endpoint.welcome(pending).await.unwrap()).await.unwrap();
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
            "short-lived".into(),
            Generation(0),
            [Right::new("send").unwrap()].into(),
            vec![],
            Some(clock.now().saturating_add(DurationMs::from_secs(1))),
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
            "racer".into(),
            Generation(0),
            rights,
            vec![],
            None,
            RoleMutation::Create,
        )
        .await
        .unwrap();
    let two = alice
        .endpoint
        .write_role(
            space,
            "racer".into(),
            Generation(0),
            [Right::new("claim").unwrap()].into(),
            vec![],
            None,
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
            "racer".into(),
            Generation(1),
            [Right::new("claim").unwrap()].into(),
            vec![],
            None,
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
