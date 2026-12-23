//! A person's secret on their own devices (PRD §7.11 "Import from another device", "Revoke and
//! burn", "rotate", §4.7), through the devices' daemons, each with the custodian process it
//! supervises, and a broker. A third device confirms what leaves. Nothing is opened for the test:
//! this is what the version does.
#![cfg(target_os = "linux")]
#[path = "../../rtk-bridges/tests/support/deployment.rs"]
mod deployment;
#[path = "../../rtk-bridges/tests/support/enrollment.rs"]
mod enrollment;
#[path = "../../rtkd-core/tests/support/member_daemon.rs"]
mod member_daemon;
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod sdk;
mod support;
/// The member daemon names the shared world of the bridge suites; this suite has its own.
mod world {
    pub struct Base {
        pub world: super::deployment::Deployment,
        pub alice: super::sdk::Member,
        pub a: std::sync::Arc<rtk_sdk::BrokerClient>,
    }
}

#[path = "support/secret_parties.rs"]
mod parties;

use parties::*;
use rtk_api::{dto::*, ops};
// The enrollment fixture installs the bridges' operations with these.
use rtk_bridges::{Platform, outbound::operation_descriptors};
use rtk_proto::{Payload, PrincipalKind};
use rtk_sdk::Compose;
use rtk_testkit::canary::{Canary, CanaryScanner};
use rtk_types::{KeyCustody, Outcome, SecretHandleId};
use rtkd_core::{
    custody::CustodianPeer,
    process::ProcessRole,
    supervisor::{RestartPolicy, RoleHandle, Supervisor, SupervisorPlan},
};
use std::{sync::Arc, time::Duration};

/// `rtkd custodian` as a user install supervises it, with its state in `home`.
async fn custodian(rtkd: &std::path::Path, home: &std::path::Path) -> (Supervisor, RoleHandle) {
    let supervisor = Supervisor::start_in(
        SupervisorPlan::user(rtkd),
        RestartPolicy {
            max_restarts: 0,
            start_timeout: Duration::from_secs(180),
            ..Default::default()
        },
        Arc::new(rtk_env::SystemClock),
        home.to_owned(),
    )
    .unwrap();
    let mut role = supervisor.role(ProcessRole::Custodian).unwrap();
    role.wait_running().await.unwrap();
    (supervisor, role)
}

/// Whether the device shows the secret as one it can use.
async fn has(device: &Party, handle: SecretHandleId) -> bool {
    matches!(
        device
            .daemon
            .call::<ops::SecretGet>(&SecretRequest { handle })
            .await
            .reply,
        Reply::Completed { .. }
    )
}

/// SEC-7.11-IMPORT-FROM-DEVICE, SEC-7.11-REVOKE-BURN: what a person puts on their other device
/// arrives there, and a revocation, a burn and a rotation that leaves the device out end it there,
/// also when it was off all the while and had not taken it in yet. A message nobody can read
/// holds up none of it. Nothing goes to, or comes from, anybody else.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_persons_secret_reaches_their_other_device_and_ends_there() {
    let rtkd = support::binary("rtkd", "rtkd").await;
    let world = deployment::Deployment::start().await;
    let mut human = world
        .member(9201, PrincipalKind::Human, KeyCustody::PrincipalHeld)
        .await;
    let phone = human.link_device(&world.pki, 9202).await;
    let mut second = human.link_device(&world.pki, 9203).await;
    second.facts = human.facts.clone();
    let agent = world
        .member(9204, PrincipalKind::Agent, KeyCustody::PrincipalHeld)
        .await;
    let homes = [(); 2].map(|()| rtk_testkit::private_tempdir().unwrap());
    let (first_supervisor, first_role) = custodian(&rtkd, homes[0].path()).await;
    let (second_supervisor, second_role) = custodian(&rtkd, homes[1].path()).await;
    let mut desk = Party::start(&world, human, Some(CustodianPeer::Local(first_role))).await;
    let peer = CustodianPeer::Local(second_role);
    let mut laptop = Party::start(&world, second, Some(peer.clone())).await;
    let agent = Party::start(&world, agent, None).await;
    let me = desk.member.principal;
    for (left, right) in [(&desk, &agent), (&laptop, &agent)] {
        sdk::introduce(&left.member, &right.member).await;
    }
    // Each device knows how its principal's others stand.
    for (reader, other) in [
        (&desk.member, &laptop.member),
        (&desk.member, &phone),
        (&laptop.member, &desk.member),
        (&laptop.member, &phone),
    ] {
        let declared = other.endpoint.posture(other.device).await.unwrap().unwrap();
        reader.endpoint.record_posture(declared).await.unwrap();
    }
    for device in [&desk, &laptop] {
        eventually("the device's custodian to be certified", || async {
            device
                .endpoint()
                .kt_entry(None, 1)
                .await
                .unwrap()
                .is_some_and(|entry| !entry.custodian_keys.is_empty())
        })
        .await;
    }
    let space = team(&world, &desk, &[&laptop, &agent]).await;
    // One entry for the principal, with both devices' custodians.
    let entry = desk.endpoint().kt_entry(None, 1).await.unwrap().unwrap();
    let entry = laptop
        .endpoint()
        .kt_entry(Some(entry), 1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(entry.custodian_keys.len(), 2);
    desk.member.facts.kt.push(world.pki.kt_entry(entry));
    laptop.member.facts = desk.member.facts.clone();
    for device in [&desk, &laptop, &agent] {
        device
            .endpoint()
            .record_principal(desk.member.facts.clone())
            .await
            .unwrap();
    }
    confer(&desk, &desk, space, &["secret:create", "secret:use"]).await;

    let canary = Canary::generate(&mut rtk_crypto::OsRng);
    let value = canary.value().to_vec();
    let to_laptop = || {
        let mut metadata = credential(space, value.len(), &[(me, 5)], &[]);
        metadata["origin"] = "import-from-device".into();
        metadata
    };
    let given = async |desk: &Party| {
        let plan = put(desk, to_laptop()).await.unwrap();
        give(desk, &phone, plan, &value).await
    };

    // ---- Nobody else gets one (§7.11: closed in this version) ----
    assert_eq!(
        put(
            &desk,
            credential(space, value.len(), &[(agent.member.principal, 1)], &[])
        )
        .await
        .err(),
        Some(Outcome::CapabilityAbsent)
    );

    // ---- It arrives, whatever else was posted ----
    let kept = given(&desk).await;
    eventually("the first secret on the laptop", || has(&laptop, kept)).await;
    let mut garbled = agent
        .endpoint()
        .sealed_secret(sent_secret(&agent, space).await)
        .await
        .unwrap();
    garbled.policy = vec![0xff; 16];
    let thread = agent
        .endpoint()
        .space_info(space)
        .await
        .unwrap()
        .main_thread;
    let garbled = agent
        .endpoint()
        .send(Compose::new(space, thread, Payload::Secret(garbled)))
        .await
        .unwrap();
    agent
        .client
        .wait_accepted(garbled, sdk::WAIT)
        .await
        .unwrap();
    let revoked = given(&desk).await;
    let burned = given(&desk).await;
    let rotated = given(&desk).await;
    eventually("the others after the garbled one", || async {
        has(&laptop, revoked).await && has(&laptop, burned).await && has(&laptop, rotated).await
    })
    .await;

    // ---- What is taken back while the laptop is off is over once it is on ----
    let (member, state) = laptop.stop().await;
    let late = given(&desk).await;
    let reply = revoke(&desk, revoked).await;
    assert!(matches!(reply, Reply::Completed { .. }), "{reply:?}");
    burn(&desk, message_of(&desk, space, burned).await).await;
    // The next generation stays on the desk alone: once of a secret the laptop holds, once of one
    // it has not even seen.
    for handle in [rotated, late] {
        let next = credential(space, value.len(), &[(me, 5)], &[]);
        let plan = replace(&desk, next, Some(handle)).await.unwrap();
        assert_eq!(give(&desk, &phone, plan, &value).await, handle);
    }
    let laptop = Party::resume(&world, member, state, Some(peer)).await;
    for (what, handle) in [
        ("revoked", revoked),
        ("burned", burned),
        ("rotated without it", rotated),
    ] {
        eventually(what, || async { !has(&laptop, handle).await }).await;
    }
    eventually("everything that waited to be read", || async {
        laptop
            .endpoint()
            .received_secrets()
            .await
            .unwrap()
            .is_empty()
    })
    .await;
    assert!(!has(&laptop, late).await, "replaced before it was taken in");
    assert!(has(&laptop, kept).await, "the one nobody took back stands");

    // ---- Any device of the person's takes back what another one made ----
    let elsewhere = given(&desk).await;
    eventually("one more on the laptop", || has(&laptop, elsewhere)).await;
    let reply = revoke(&laptop, elsewhere).await;
    assert!(matches!(reply, Reply::Completed { .. }), "{reply:?}");
    assert!(!has(&laptop, elsewhere).await);
    eventually("its end on the desk, which made it", || async {
        let next = credential(space, value.len(), &[(me, 5)], &[]);
        replace(&desk, next, Some(elsewhere)).await.is_err()
    })
    .await;

    // ---- A device that is removed keeps nothing ----
    let removal = desk
        .endpoint()
        .remove_device(space, laptop.member.device)
        .await
        .unwrap();
    desk.client.wait_accepted(removal, sdk::WAIT).await.unwrap();
    eventually("the end of what the removed device held", || async {
        !has(&laptop, kept).await
    })
    .await;

    let scanner = CanaryScanner::new([canary]).unwrap();
    for root in [
        world.dir.path(),
        homes[0].path(),
        homes[1].path(),
        desk.state.path(),
        laptop.state.path(),
        desk.member.dir.path(),
        laptop.member.dir.path(),
        agent.member.dir.path(),
    ] {
        let leaks = scanner.scan_dir(root).unwrap();
        assert!(leaks.is_empty(), "the value is in {root:?}: {leaks:?}");
    }
    for party in [desk, laptop, agent] {
        party.stop().await;
    }
    first_supervisor.shutdown().await.unwrap();
    second_supervisor.shutdown().await.unwrap();
}
