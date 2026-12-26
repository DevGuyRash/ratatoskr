//! Safe rejoin through the daemon (PRD §4.6): a member endpoint whose database came back from a
//! snapshot discards its group state, asks an `invite` holder for readmission with a fresh leaf
//! through the broker, joins through the Welcome it is handed, and reads the space again — all
//! driven by the daemons' upkeep tasks, with no caller stepping the protocol. E2/E3 work and
//! secret use stay held until the rejoined space's feeds are replayed.
#![cfg(unix)]
#[path = "support/ops_l_api.rs"]
mod api;
#[path = "support/governance.rs"]
mod governance;
#[path = "support/restore.rs"]
mod restore;

use restore::eventually;
use rtk_sdk::SpaceState;
use rtk_types::{HasOutcome, Outcome};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_member_is_readmitted_with_a_fresh_leaf_by_the_upkeep_tasks() {
    // Every readmission step is interrupted right after its commit and its step are recorded:
    // the readmitter resumes each from what it recorded, never with a second commit.
    rtk_env::failpoints::set("readmission.after_step", rtk_env::failpoints::Action::Error);
    let fixture = governance::Fixture::with_members(2).await;
    let governance::Fixture {
        dirs,
        mut members,
        space,
        broker,
        address,
        ..
    } = fixture;
    let alice = members[0].clone();
    let a = alice.sequencer().await.unwrap();
    let thread = alice
        .endpoint()
        .space_info(space)
        .await
        .unwrap()
        .main_thread;

    // Bob holds a message when his database is snapshotted.
    let id = alice
        .endpoint()
        .send_text(space, thread, "burned after the snapshot".into())
        .await
        .unwrap();
    a.wait_accepted(id, governance::WAIT).await.unwrap();
    let burned = alice.endpoint().sent_ref(id).await.unwrap();
    let bob = members.pop().unwrap();
    eventually(async || bob.endpoint().body(burned).await.ok()).await;

    // After the snapshot Bob keeps working and Alice burns that message; then the disk comes
    // back from the snapshot, which still holds the message and knows of no burn.
    let bob_dir = dirs[1].path().to_owned();
    let bob = restore::restore(bob, &bob_dir, &address, async |bob| {
        let id = bob
            .endpoint()
            .send_text(space, thread, "sent after the snapshot".into())
            .await
            .unwrap();
        bob.sequencer()
            .await
            .unwrap()
            .wait_accepted(id, governance::WAIT)
            .await
            .unwrap();
        a.burn(alice.endpoint().request_burn(burned).await.unwrap())
            .await
            .unwrap();
    })
    .await;
    assert_eq!(
        bob.endpoint().space_info(space).await.unwrap().state,
        SpaceState::Rejoining
    );
    members.push(bob.clone());

    // Attached and with its startup feeds read, the restored endpoint still starts no E2/E3
    // work and uses no secret: the space's feeds wait for its readmission.
    assert!(bob.endpoint().resync_pending().await.unwrap());
    assert_eq!(
        bob.endpoint()
            .require_fresh_authority()
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    assert_eq!(
        bob.endpoint()
            .complete_resync()
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale,
        "no caller ends the hold while a space is rejoining"
    );

    let owner = api::Api::start(dirs[0].path(), members[0].clone()).await;
    let restored = api::Api::start(&bob_dir, bob.clone()).await;
    let owner_upkeep = tokio::spawn(owner.context().run_readmission());
    let restored_upkeep = tokio::spawn(restored.context().run_readmission());

    // Bob's daemon asks, Alice's daemon readmits, and Bob joins with a fresh leaf.
    eventually(async || {
        (bob.endpoint().space_info(space).await.ok()?.state == SpaceState::Active).then_some(())
    })
    .await;
    let id = alice
        .endpoint()
        .send_text(space, thread, "after the readmission".into())
        .await
        .unwrap();
    let seq = a.wait_accepted(id, governance::WAIT).await.unwrap();
    let message = alice.endpoint().sent_ref(id).await.unwrap();
    eventually(async || (bob.endpoint().space_info(space).await.ok()?.cursor >= seq).then_some(()))
        .await;
    assert!(
        bob.endpoint().body(message).await.is_ok(),
        "the readmitted device reads what is sent after its readmission"
    );
    // With every space rejoined, its feeds and the execution evidence resynchronize and the
    // hold on E2/E3 work ends (§4.6 step 5): by then the burn made after the snapshot has
    // reached the restored copy.
    eventually(async || (!bob.endpoint().resync_pending().await.ok()?).then_some(())).await;
    assert_eq!(
        bob.endpoint().body(burned).await.unwrap_err().outcome(),
        Outcome::TargetBurned,
        "the burn feed was replayed before the hold ended"
    );
    bob.endpoint().require_fresh_authority().await.unwrap();
    // Bob's note-to-self space had no other device: nobody is left to readmit him there, and it
    // held up neither the hold's end nor his other spaces. He can leave it.
    let mut stranded = Vec::new();
    for space in bob.endpoint().spaces().await.unwrap() {
        let info = bob.endpoint().space_info(space).await.unwrap();
        if info.state == SpaceState::Rejoining {
            assert_eq!(info.kind, rtk_sdk::SpaceKind::Solo);
            stranded.push(space);
        }
    }
    assert!(!stranded.is_empty());
    for space in stranded {
        let left = restored
            .call::<rtk_api::ops::SpaceLeave>(&rtk_api::dto::SpaceLeaveRequest {
                space,
                leave_unadministered: true,
            })
            .await;
        api::completed(left);
        assert_eq!(
            bob.endpoint().space_info(space).await.unwrap().state,
            SpaceState::Removed
        );
    }
    // Its new leaf replaced the old one: Alice's roster holds Bob's device once.
    let info = alice.endpoint().space_info(space).await.unwrap();
    assert_eq!(
        info.devices
            .iter()
            .filter(|device| **device == bob.device())
            .count(),
        1
    );
    owner.context().lifecycle.shutdown.cancel();
    restored.context().lifecycle.shutdown.cancel();
    owner_upkeep.await.unwrap();
    restored_upkeep.await.unwrap();
    rtk_env::failpoints::remove("readmission.after_step");
    owner.close().await;
    restored.close().await;
    drop((a, alice, bob, members));
    broker.shutdown().await;
}

/// Bob's device is removed from a space while his daemon is off. The daemon attaches all the same
/// when it is back, reads the removal, and works on in what is left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_removed_while_its_daemon_was_off_attaches_and_learns_of_it() {
    let governance::Fixture {
        dirs,
        mut members,
        space,
        broker,
        address,
        ..
    } = governance::Fixture::with_members(2).await;
    let alice = members[0].clone();
    let a = alice.sequencer().await.unwrap();
    let bob = members.pop().unwrap();
    let device = bob.device();
    let bob_dir = dirs[1].path().to_owned();
    restore::release(bob, &bob_dir).await;
    let removed = alice.endpoint().remove_device(space, device).await;
    a.wait_accepted(removed.unwrap(), governance::WAIT)
        .await
        .unwrap();

    let bob = std::sync::Arc::new(governance::open_runtime(&bob_dir).await);
    bob.start_remote_broker(&address).await.unwrap();
    let state = async || bob.endpoint().space_info(space).await.unwrap().state;
    eventually(async || (state().await == SpaceState::Removed).then_some(())).await;
    let client = bob.sequencer().await.unwrap();
    eventually(async || client.refresh_authority().await.ok()).await;
    bob.endpoint().require_fresh_authority().await.unwrap();
    // The daemon says so by itself, and who signed it.
    let daemon = api::Api::start(&bob_dir, bob.clone()).await;
    let status = daemon.call::<rtk_api::ops::DaemonStatus>(&rtk_api::dto::Empty {});
    let removals = api::completed(status.await).removals;
    let [removed] = &removals[..] else {
        panic!("{removals:?}");
    };
    assert_eq!(removed.space, space);
    assert!(removed.removal.signed);
    assert_eq!(removed.removal.by, Some(alice.principal()));
    daemon.close().await;
    drop((a, client, alice, bob, members));
    broker.shutdown().await;
}

/// Bob's device was removed from the space after the snapshot, so nobody readmits it there and its
/// work stays held. Its daemon says which space that is, and leaving that one ends the hold.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_device_that_was_removed_learns_which_space_holds_its_work() {
    let governance::Fixture {
        dirs,
        mut members,
        space,
        broker,
        address,
        ..
    } = governance::Fixture::with_members(2).await;
    let alice = members[0].clone();
    let a = alice.sequencer().await.unwrap();
    let thread = alice.endpoint().space_info(space).await.unwrap();
    let thread = thread.main_thread;
    let bob = members.pop().unwrap();
    let bob_dir = dirs[1].path().to_owned();
    let bob = restore::restore(bob, &bob_dir, &address, async |bob| {
        let sent = bob.endpoint().send_text(space, thread, "later".into());
        let client = bob.sequencer().await.unwrap();
        let id = sent.await.unwrap();
        client.wait_accepted(id, governance::WAIT).await.unwrap();
        let removed = alice.endpoint().remove_device(space, bob.device()).await;
        a.wait_accepted(removed.unwrap(), governance::WAIT)
            .await
            .unwrap();
    })
    .await;
    let restored = api::Api::start(&bob_dir, bob.clone()).await;
    let upkeep = tokio::spawn(restored.context().run_readmission());
    let rejoining = async || {
        let status = restored.call::<rtk_api::ops::DaemonStatus>(&rtk_api::dto::Empty {});
        api::completed(status.await).rejoining
    };
    eventually(async || (rejoining().await == [space]).then_some(())).await;
    assert!(bob.endpoint().resync_pending().await.unwrap());

    let left = restored
        .call::<rtk_api::ops::SpaceLeave>(&rtk_api::dto::SpaceLeaveRequest {
            space,
            leave_unadministered: true,
        })
        .await;
    // It cannot tell that its old place is gone already, so it does not call the leave complete.
    assert!(
        matches!(
            &left.reply,
            rtk_api::dto::Reply::Reported {
                outcome: rtk_types::Outcome::LeavePending,
                ..
            }
        ),
        "{:?}",
        left.reply
    );
    eventually(async || (!bob.endpoint().resync_pending().await.ok()?).then_some(())).await;
    assert!(rejoining().await.is_empty());
    restored.context().lifecycle.shutdown.cancel();
    upkeep.await.unwrap();
    restored.close().await;

    // Nor does a space it is no member of any more keep its daemon from its broker later.
    restore::release(bob, &bob_dir).await;
    let bob = std::sync::Arc::new(governance::open_runtime(&bob_dir).await);
    bob.start_remote_broker(&address).await.unwrap();
    drop((a, alice, bob, members));
    broker.shutdown().await;
}

/// Whoever starts a daemon in a directory that something else holds reads what is in its way.
#[tokio::test]
async fn an_installation_that_does_not_open_says_what_is_in_the_way() {
    let dir = tempfile::tempdir().unwrap();
    let held = governance::keys(dir.path()).await;
    let Err(error) = rtkd_core::endpoint::EndpointRuntime::open(dir.path()).await else {
        panic!("opened with a key store that somebody else holds");
    };
    assert_eq!(
        error.to_string(),
        "failed: this installation's key store: key file is in use by another key store"
    );
    drop(held);
    rtkd_core::endpoint::EndpointRuntime::open(dir.path())
        .await
        .unwrap();
}

/// A snapshot has neither the writer's outbox nor the revision made after it.
/// The readmitted administrator can finish publication from the handed state.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_administrator_publishes_another_devices_decision() {
    use rtk_types::Discoverability::Unlisted;
    let mut f = governance::Fixture::with_members(2).await;
    let space = f.space;
    let alice = f.members[0].clone();
    let a = alice.sequencer().await.unwrap();
    let bob = f.members.last().unwrap();
    let grant = alice
        .endpoint()
        .extend_authority(
            &a,
            space,
            bob.principal(),
            [rtk_policy::Right::new("space:admin").unwrap()].into(),
        )
        .await
        .unwrap();
    let granted = a.wait_accepted(grant, governance::WAIT).await.unwrap();
    eventually(async || {
        (bob.endpoint().space_info(space).await.ok()?.cursor >= granted).then_some(())
    })
    .await;
    let bob = f.members.pop().unwrap();
    let dir = f.dirs[1].path();
    let bob = restore::restore(bob, dir, &f.address, async |bob| {
        let thread = bob.endpoint().space_info(space).await.unwrap().main_thread;
        let sent = bob
            .endpoint()
            .send_text(space, thread, "after snapshot".into())
            .await
            .unwrap();
        bob.sequencer()
            .await
            .unwrap()
            .wait_accepted(sent, governance::WAIT)
            .await
            .unwrap();
        let sdk = alice.endpoint();
        let before = sdk.managed_policy(space).await.unwrap();
        let (id, _) = sdk
            .change_space_policy(
                space,
                before.generation,
                rtk_sdk::space_management::PolicyChange {
                    discoverability: Some(Unlisted),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let seq = a.wait_accepted(id, governance::WAIT).await.unwrap();
        eventually(async || {
            (bob.endpoint().space_info(space).await.ok()?.cursor >= seq).then_some(())
        })
        .await;
        eventually(async || {
            sdk.published_visibility_differs(space)
                .await
                .ok()?
                .then_some(())
        })
        .await;
    })
    .await;
    let owner = api::Api::start(f.dirs[0].path(), alice.clone()).await;
    let restored = api::Api::start(dir, bob.clone()).await;
    let owner_upkeep = tokio::spawn(owner.context().run_readmission());
    let restored_upkeep = tokio::spawn(restored.context().run_readmission());
    let b = bob.sequencer().await.unwrap();
    eventually(async || {
        let sdk = bob.endpoint();
        if sdk.space_info(space).await.ok()?.state != SpaceState::Active
            || sdk.managed_policy(space).await.ok()?.policy.discoverability != Unlisted
        {
            return None;
        }
        sdk.publish_finished_changes(&b).await.ok()?;
        (!alice
            .endpoint()
            .published_visibility_differs(space)
            .await
            .ok()?)
        .then_some(())
    })
    .await;
    // Alice's own maintenance finds the same settings, and does not publish twice.
    let read = rtk_broker::retention_policy::Read { space };
    let published: rtk_broker::retention_policy::Current =
        a.request(&read, governance::WAIT).await.unwrap();
    assert_eq!(published.policy.visibility, Unlisted);
    assert_eq!(
        alice.endpoint().publish_finished_changes(&a).await.unwrap(),
        0
    );
    let again: rtk_broker::retention_policy::Current =
        a.request(&read, governance::WAIT).await.unwrap();
    assert_eq!(again.policy.generation, published.policy.generation);
    owner.context().lifecycle.shutdown.cancel();
    restored.context().lifecycle.shutdown.cancel();
    owner_upkeep.await.unwrap();
    restored_upkeep.await.unwrap();
    owner.close().await;
    restored.close().await;
    drop((a, b, bob, alice));
    f.close().await;
}
