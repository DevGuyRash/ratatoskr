//! PRD §5.1 and §8: unknown authority admits protective holds and refuses loosening.
mod common;
use common::{Member, system_pki};
use rtk_proto::PrincipalKind;
use rtk_sdk::{
    SpaceKind,
    space_management::{CreationOptions, PolicyChange},
};
use rtk_types::{
    Confidentiality, Discoverability, DurationMs, Generation, HasOutcome, Outcome, RetentionClass,
};

#[tokio::test]
async fn stale_authority_admits_a_protective_hold_but_not_a_retention_relaxation() {
    let pki = system_pki();
    let member = Member::enroll_with_feeds(
        &pki,
        8910,
        PrincipalKind::Human,
        rtk_proto::Signed::sign(rtk_sdk::AuthorityFeeds::default(), &pki.broker).unwrap(),
    )
    .await;
    let options = || CreationOptions {
        name: "retained notes".into(),
        policy: None,
        confidentiality: Confidentiality::Sealed,
        discoverability: Discoverability::Private,
        default_burn: None,
        retention: RetentionClass::new(DurationMs::from_hours(1), None),
        group: Default::default(),
        witness_k: None,
        kt_max_staleness: None,
        verified_within: None,
    };
    let hold = member
        .endpoint
        .create_named_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
            options(),
        )
        .await
        .unwrap();
    let loosen = member
        .endpoint
        .create_named_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
            options(),
        )
        .await
        .unwrap();
    assert_eq!(
        member
            .endpoint
            .require_fresh_authority()
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    assert_eq!(
        member
            .endpoint
            .change_space_policy(
                loosen,
                Generation(1),
                PolicyChange {
                    retention: RetentionClass::new(DurationMs::ZERO, None),
                    ..Default::default()
                }
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    // An admitted hold is durably queued; only its broker commit can apply generation 2.
    let (queued, next) = member
        .endpoint
        .change_space_policy(
            hold,
            Generation(1),
            PolicyChange {
                retention: RetentionClass::new(DurationMs::from_hours(2), None),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(next, Generation(2));
    assert_eq!(
        member.endpoint.outbox_status(queued).await.unwrap(),
        rtk_sdk::OutboxStatus::Queued
    );
}

#[path = "common/world.rs"]
mod world;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_policy_publishes_the_floor_and_the_end_of_a_burn_role() {
    use common::WAIT;
    use rtk_broker::wire::{LogRecord, Notice};
    use rtk_store::PrimaryStore;
    let world = world::world().await;
    let space = world::bare_space(&world).await;
    let (bob, client) = world::second_member(&world, space, 317).await;
    let alice = &world.alice.endpoint;
    let until = alice.now().saturating_add(DurationMs::from_mins(10));
    let burn = rtk_policy::Right::new("burn").unwrap();
    let role = rtk_sdk::RoleWrite {
        role: "temporary".into(),
        expected: Generation(0),
        rights: [burn.clone()].into(),
        constraints: Default::default(),
        holders: [bob.principal].into(),
        parents: Vec::new(),
        expires: Some(until),
        reason: "temporary moderation".into(),
        stop: Default::default(),
    };
    let id = alice
        .write_role(space, role, rtk_sdk::RoleMutation::Create)
        .await
        .unwrap();
    let seq = world.client.wait_accepted(id, WAIT).await.unwrap();
    common::eventually(alice, || async {
        alice.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    let base = alice.space_info(space).await.unwrap().policy_generation;
    let floor = DurationMs::from_hours(1);
    let change = PolicyChange {
        retention: RetentionClass::new(floor, None),
        ..Default::default()
    };
    let (id, _) = alice
        .change_space_policy(space, base, change)
        .await
        .unwrap();
    let seq = world.client.wait_accepted(id, WAIT).await.unwrap();
    common::eventually(alice, || async {
        alice.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    alice
        .publish_managed_policy(&world.client, space)
        .await
        .unwrap();
    let log = world
        .primary
        .read_space_from(space, rtk_types::Seq(1), 100)
        .await
        .unwrap();
    let records: Vec<_> = log
        .iter()
        .map(|item| LogRecord::decode(&item.ciphertext).unwrap())
        .collect();
    assert!(records.iter().any(|record| matches!(record, LogRecord::Message(m)
        if m.header.statement.claimed_state_change == Some(rtk_proto::StateChange::RaiseRetentionFloor(floor)))));
    let policy = records
        .iter()
        .rev()
        .find_map(|record| match record {
            LogRecord::Notice(n) => match &n.notice {
                Notice::Policy(p) => Some(p),
                _ => None,
            },
            _ => None,
        })
        .unwrap();
    assert_eq!(policy.expires[&bob.principal][&burn], until);
    assert!(policy.rights_at(bob.principal, alice.now()).contains(&burn));
    assert!(!policy.rights_at(bob.principal, until).contains(&burn));
    client.close().await;
    world::shutdown(world).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_administrator_finishes_an_abandoned_raise() {
    use common::WAIT;
    use rtk_broker::retention_policy::{Current, Read};
    let world = world::world().await;
    let space = world::bare_space(&world).await;
    let (bob, client) = world::second_member(&world, space, 318).await;
    let alice = &world.alice.endpoint;
    world::give_role(&world, space, &bob, &["space:admin"]).await;
    common::eventually(alice, || async {
        alice.role_record(space, "helpers".into()).await.is_ok()
    })
    .await;
    alice
        .publish_managed_policy(&world.client, space)
        .await
        .unwrap();
    let base = alice.space_info(space).await.unwrap().policy_generation;
    let retention = RetentionClass::new(DurationMs::from_hours(1), Some(DurationMs::from_days(30)));
    let (id, _) = alice
        .change_space_policy(
            space,
            base,
            PolicyChange {
                retention,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let seq = world.client.wait_accepted(id, WAIT).await.unwrap();
    world.client.stop().await.unwrap();

    common::eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    let pending: Current = client.request(&Read { space }, WAIT).await.unwrap();
    assert_eq!(pending.retention, None);
    common::eventually(&bob.endpoint, || async {
        bob.endpoint
            .publish_finished_changes(&client)
            .await
            .unwrap()
            == 0
    })
    .await;
    let published: Current = client.request(&Read { space }, WAIT).await.unwrap();
    assert_eq!(published.retention, retention);
    assert!(published.policy.generation > pending.policy.generation);
    client.close().await;
    world::shutdown(world).await;
}

/// PRD §8.2–§8.4: read the broker's policy before any message can supply a header.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn creation_publishes_the_default_and_ceiling_in_generation_one() {
    use common::WAIT;
    use rtk_broker::retention_policy::{Current, Read};
    use rtk_types::BurnTrigger;
    let world = world::world().await;
    let endpoint = &world.alice.endpoint;
    let retention = RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_secs(60)));
    let create = |retention| {
        endpoint.create_named_space(
            world.pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
            CreationOptions {
                name: "brief".into(),
                policy: None,
                confidentiality: Confidentiality::Sealed,
                discoverability: Discoverability::Private,
                retention,
                default_burn: Some(BurnTrigger::AfterAck),
                group: Default::default(),
                witness_k: None,
                kt_max_staleness: None,
                verified_within: None,
            },
        )
    };
    let rejected = create(None).await.unwrap_err();
    assert!(
        matches!(rejected.outcome(), Outcome::ProhibitedCombination { rule } if rule.as_str()=="PC-11")
    );
    let space = create(retention).await.unwrap();
    endpoint.publish_space(&world.client, space).await.unwrap();
    let current: Current = world.client.request(&Read { space }, WAIT).await.unwrap();
    assert_eq!(current.policy.generation, Generation(1));
    assert_eq!(current.retention, retention);
    assert_eq!(
        current.policy.default_burn.unwrap().triggers.triggers(),
        &[BurnTrigger::AfterAck]
    );
    world.client.register_endpoint_state().await.unwrap();
    world.client.flush();
    let (_reader, client) = world::second_member(&world, space, 319).await;
    let thread = endpoint.space_info(space).await.unwrap().main_thread;
    let send = endpoint
        .send_text(space, thread, "brief note".into())
        .await
        .unwrap();
    let seq = world.client.wait_accepted(send, WAIT).await.unwrap();
    common::eventually(endpoint, || async {
        endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    assert!(
        !endpoint
            .backup_history(Some(space))
            .await
            .unwrap()
            .iter()
            .any(|m| m.seq == seq)
    );
    client.close().await;
    world::shutdown(world).await;
}
