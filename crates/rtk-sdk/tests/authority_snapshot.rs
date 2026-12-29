//! PRD §22.8, T-SNAPSHOT-1. Pause one decision after collecting its inputs.
//! Another role edit and check must complete before that decision resumes.
mod common;
#[path = "common/world.rs"]
mod world;

use rtk_sdk::AuthorityAction;
use rtk_types::{Generation, Outcome};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_paused_check_keeps_its_old_snapshot_without_blocking_a_new_one() {
    let world = world::world().await;
    let space = world::bare_space(&world).await;
    let (bob, client) = world::second_member(&world, space, 381).await;
    let alice = &world.alice.endpoint;
    let check = || {
        alice.authority(
            space,
            bob.principal,
            Some(AuthorityAction {
                operation: "call:start".into(),
                thread: None,
            }),
        )
    };
    let pause = rtk_env::failpoints::pause("endpoint.authority_snapshot");
    let change = async {
        while !pause.entered() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        world::give_role(&world, space, &bob, &["call:start"]).await;
        common::eventually(alice, || async {
            alice.role_record(space, "helpers".into()).await.is_ok()
        })
        .await;
        let new = check().await.unwrap();
        drop(pause);
        new
    };
    let (old, new) = tokio::time::timeout(common::WAIT, async { tokio::join!(check(), change) })
        .await
        .expect("an authority decision cannot hold up a role change");
    let old = old.unwrap();
    let right = rtk_policy::Right::new("call:start").unwrap();
    assert!(old.roles.is_empty());
    assert!(!old.rights.contains(&right));
    assert_eq!(old.decision.unwrap().1, Some(Outcome::PolicyDenied));
    assert_eq!(new.roles, vec![("helpers".to_owned(), Generation(1))]);
    assert!(new.rights.contains(&right));
    assert_eq!(new.decision.unwrap().1, None);
    client.close().await;
    world::shutdown(world).await;
}
