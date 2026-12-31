//! A person's secret on their own devices (PRD §7.11 "Import from another device", "Revoke and
//! burn", "rotate", §4.7), through the devices' daemons, each with the custodian process it
//! supervises, and a broker. A third device confirms what leaves.
#[cfg(not(target_os = "linux"))]
fn main() {}

#[cfg(target_os = "linux")]
#[path = "../../rtk-bridges/tests/support/deployment.rs"]
mod deployment;
#[cfg(target_os = "linux")]
#[path = "../../rtk-bridges/tests/support/enrollment.rs"]
mod enrollment;
#[cfg(target_os = "linux")]
#[path = "../../rtkd-core/tests/support/member_daemon.rs"]
mod member_daemon;
#[cfg(target_os = "linux")]
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod sdk;
#[cfg(target_os = "linux")]
mod support;
#[cfg(target_os = "linux")]
/// The member daemon names the shared world of the bridge suites; this suite has its own.
mod world {
    pub struct Base {
        pub world: super::deployment::Deployment,
        pub alice: super::sdk::Member,
        pub a: std::sync::Arc<rtk_sdk::BrokerClient>,
    }
}

#[cfg(target_os = "linux")]
#[path = "support/secret_parties.rs"]
mod parties;

#[cfg(target_os = "linux")]
use parties::*;
#[cfg(target_os = "linux")]
use rtk_api::{dto::*, ops};
// The enrollment fixture installs the bridges' operations with these.
#[cfg(target_os = "linux")]
use rtk_bridges::{Platform, outbound::operation_descriptors};
#[cfg(target_os = "linux")]
use rtk_env::failpoints;
#[cfg(target_os = "linux")]
use rtk_proto::{Payload, PrincipalKind};
#[cfg(target_os = "linux")]
use rtk_sdk::Compose;
#[cfg(target_os = "linux")]
use rtk_testkit::canary::{Canary, CanaryScanner};
#[cfg(target_os = "linux")]
use rtk_types::{EnforcementClass, KeyCustody, Outcome, SecretHandleId};
#[cfg(target_os = "linux")]
use rtkd_core::{
    custody::CustodianPeer,
    process::ProcessRole,
    supervisor::{RestartPolicy, RoleHandle, Supervisor, SupervisorPlan},
};
#[cfg(target_os = "linux")]
use std::{sync::Arc, time::Duration};

#[cfg(target_os = "linux")]
/// The daemons here run in this process, so a tool they confine is started by this binary, as by
/// `rtkd`. That needs an entry of its own.
fn main() {
    const NAME: &str = "a_persons_secret_reaches_their_other_device_and_ends_there";
    if let Some(code) = rtkd_core::sandbox::reexec_entry().unwrap() {
        std::process::exit(code);
    }
    if std::env::args().any(|arg| arg == "--list") {
        println!("{NAME}: test");
        return;
    }
    std::thread::Builder::new()
        .stack_size(rtk_env::STACK)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .thread_stack_size(rtk_env::STACK)
                .enable_all()
                .build()
                .unwrap()
                .block_on(a_persons_secret_reaches_their_other_device_and_ends_there())
        })
        .unwrap()
        .join()
        .unwrap();
    println!("test {NAME} ... ok");
    println!("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out");
}

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
/// A failed read is no evidence of an end. Wait for a denial explaining it.
async fn end_reason(device: &Party, handle: SecretHandleId) -> Option<String> {
    match device
        .daemon
        .call::<ops::SecretGet>(&SecretRequest { handle })
        .await
        .reply
    {
        Reply::Reported {
            outcome: Outcome::SecretUseDenied { .. },
            reason,
            ..
        } => reason,
        _ => None,
    }
}

#[cfg(target_os = "linux")]
/// SEC-7.11-IMPORT-FROM-DEVICE, SEC-7.11-REVOKE-BURN: what a person puts on their other device
/// arrives there, and a revocation, a burn and a rotation that leaves the device out end it there,
/// also when it was off all the while and had not taken it in yet. A message nobody can read
/// holds up none of it. Nothing goes to, or comes from, anybody else.
async fn a_persons_secret_reaches_their_other_device_and_ends_there() {
    let rtkd = support::binary("rtkd", "rtkd").await;
    let world = deployment::Deployment::start().await;
    let mut human = world
        .member(9201, PrincipalKind::Human, KeyCustody::PrincipalHeld)
        .await;
    let phone = human.link_device(&world.pki, 9202).await;
    let mut second = human.link_device(&world.pki, 9203).await;
    second.facts = human.facts.clone();
    world.register(&human).await;
    let agent = world
        .member(9204, PrincipalKind::Agent, KeyCustody::PrincipalHeld)
        .await;
    let homes = [(); 2].map(|()| rtk_testkit::private_tempdir().unwrap());
    for home in &homes {
        follow_broker(&world, home.path());
    }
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
    stated(&[&desk, &laptop]).await;
    confer(&desk, &desk, space, &["secret:create", "secret:use"]).await;

    // Each secret has a value of its own: a custodian takes one it knows for the secret it has.
    let planted = std::sync::Mutex::new(Vec::new());
    let fresh = || {
        let canary = Canary::generate(&mut rtk_crypto::OsRng);
        let value = canary.value().to_vec();
        planted.lock().unwrap().push(canary);
        value
    };
    let laptop_id = laptop.member.device;
    let to_laptop = || {
        let mut metadata = credential(space, VALUE_LEN, &[(me, 5)], &[]);
        metadata["origin"] = "import-from-device".into();
        metadata["recipient_devices"] = serde_json::json!({(me.to_string()):laptop_id});
        metadata
    };
    let given = async |desk: &Party| {
        let plan = put(desk, to_laptop()).await.unwrap();
        give(desk, &phone, plan, &fresh()).await
    };

    // ---- An agent without a custodian of its own gets none (§7.11) ----
    assert_eq!(
        put(
            &desk,
            credential(space, VALUE_LEN, &[(agent.member.principal, 1)], &[])
        )
        .await
        .err(),
        Some(Outcome::UnsupportedForRecipient)
    );

    // An explicit choice must not fall back to the laptop when the chosen
    // device has no custodian in this space.
    let mut wrong = to_laptop();
    wrong["recipient_devices"] = serde_json::json!({(me.to_string()):phone.device});
    assert_eq!(
        put(&desk, wrong).await.err(),
        Some(Outcome::UnsupportedForRecipient)
    );
    let wakes = async || {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let changes = laptop.endpoint().changes();
        let before = *changes.borrow();
        tokio::time::sleep(Duration::from_secs(10)).await;
        *changes.borrow() - before
    };
    let idle = wakes().await;
    // ---- It arrives, whatever else was posted ----
    let kept = given(&desk).await;
    eventually("the first secret on the laptop", || has(&laptop, kept)).await;
    let unused = wakes().await;
    assert!(
        unused <= idle * 3 + 60,
        "in 10 s: {idle} wakes without a gift, {unused} with one unused gift"
    );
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
        let next = credential(space, VALUE_LEN, &[(me, 5)], &[]);
        let plan = replace(&desk, next, Some(handle)).await.unwrap();
        assert_eq!(give(&desk, &phone, plan, &fresh()).await, handle);
    }
    let laptop = Party::resume(&world, member, state, Some(peer)).await;
    for (what, handle) in [
        ("revoked", revoked),
        ("burned", burned),
        ("rotated without it", rotated),
    ] {
        eventually(what, || async { !has(&laptop, handle).await }).await;
    }
    // Only the one that stands still waits, for the first use to be receipted.
    eventually("everything that waited to be read", || async {
        let waiting = laptop.endpoint().received_secrets().await.unwrap();
        matches!(&waiting[..], [given] if given.gift.handle == kept)
    })
    .await;
    assert!(!has(&laptop, late).await, "replaced before it was taken in");
    assert!(has(&laptop, kept).await, "the one nobody took back stands");
    // A run that mounts it takes it into custody, and then nothing waits any more.
    let run = RunRequest {
        command: vec!["/usr/bin/true".into()],
        secrets: vec![SecretMount {
            environment_name: "CREDENTIAL".into(),
            placement: Default::default(),
            handle: kept,
            destination: "https://example.org".into(),
        }],
        enforcement: EnforcementClass::X2,
        budget: None,
    };
    let ran = laptop.daemon.call::<ops::Run>(&run).await.reply;
    let Reply::Completed { result } = ran else {
        panic!("{ran:?}")
    };
    assert_eq!(result.exit, Some(0), "{result:?}");
    eventually("the receipt of the first use", || async {
        let waiting = laptop.endpoint().received_secrets().await.unwrap();
        waiting.is_empty()
    })
    .await;

    let reply = laptop
        .daemon
        .call::<ops::SecretGet>(&SecretRequest { handle: revoked })
        .await
        .reply;
    assert!(
        matches!(
            &reply,
            Reply::Reported { outcome: Outcome::SecretUseDenied { .. }, reason: Some(reason), .. }
                if reason.contains("its creator revoked it") && reason.contains("72 hours") && reason.contains("until expiry")
        ),
        "{reply:?}"
    );

    // ---- Any device of the person's takes back what another one made ----
    let elsewhere = given(&desk).await;
    eventually("one more on the laptop", || has(&laptop, elsewhere)).await;
    let reply = revoke(&laptop, elsewhere).await;
    assert!(matches!(reply, Reply::Completed { .. }), "{reply:?}");
    assert!(!has(&laptop, elsewhere).await);
    eventually("its end on the desk, which made it", || async {
        let next = credential(space, VALUE_LEN, &[(me, 5)], &[]);
        replace(&desk, next, Some(elsewhere)).await.is_err()
    })
    .await;

    // While the desk is not heard, the laptop is told that its end is not certain yet.
    let unheard = given(&desk).await;
    eventually("another one on the laptop", || has(&laptop, unheard)).await;
    desk.reception.abort();
    let reply = revoke(&laptop, unheard).await;
    assert!(
        matches!(
            &reply,
            Reply::Reported { outcome: Outcome::DurablyQueued, reason: Some(reason), .. }
                if reason.contains("has not confirmed its end")
        ),
        "{reply:?}"
    );
    desk.reception = tokio::spawn(desk.daemon.context.clone().run_secret_reception());
    eventually("the desk's own word on it", || async {
        matches!(revoke(&laptop, unheard).await, Reply::Completed { .. })
    })
    .await;

    // ---- Every step can be cut off, and the next round goes on from there ----
    // A rotation that cannot be sent: its end of the old value is published once, not at every
    // try, or it would use up what a real revocation needs.
    // A second revocation of the same target returns its original position.
    let position = async |probe| {
        let other = SecretHandleId::from_bytes([probe; 16]);
        match agent
            .client
            .revoke_secret(space, other, None)
            .await
            .unwrap()
        {
            rtk_sdk::SecretRevocationAck::Committed { position } => position,
            answer => panic!("{answer:?}"),
        }
    };
    let stuck = given(&desk).await;
    eventually("one to rotate", || has(&laptop, stuck)).await;
    let before = position(97).await;
    let next = credential(space, VALUE_LEN, &[(me, 5)], &[]);
    let plan = replace(&desk, next, Some(stuck)).await.unwrap();
    staged(&plan, &fresh()).await;
    let cut = |step| failpoints::set(step, failpoints::Action::Error);
    // First the journal never hears of it: the desk says in the space that the old value is over.
    cut("secret.replaced.before_publication");
    let (_, reply) = confirm(&desk, &phone, plan.proposal.unwrap()).await;
    assert!(matches!(reply, Reply::Reported { .. }), "{reply:?}");
    eventually("the end of the old value", || async {
        end_reason(&laptop, stuck)
            .await
            .is_some_and(|why| why.contains("its creator replaced this value"))
    })
    .await;
    assert_eq!(position(98).await, before + 1, "only this question's own");
    cut("secret.sent.before");
    failpoints::remove("secret.replaced.before_publication");
    // The desk tries again once a round of 30 s is over. A wake just before that puts it off by
    // another 30 s.
    tokio::time::sleep(Duration::from_secs(65)).await;
    assert_eq!(
        position(99).await,
        before + 3,
        "one entry for the rotation, and one for each of these questions"
    );
    failpoints::remove("secret.sent.before");
    let generation = async |handle| {
        let given = agent.endpoint().secret_given(handle).await.unwrap();
        given.map(|given| given.gift.generation.0)
    };
    eventually("the message once it can go out", || async {
        generation(stuck).await == Some(2)
    })
    .await;

    // Sent, and stopped before that was noted: it goes out once, and its burn counts.
    let plan = put(&desk, to_laptop()).await.unwrap();
    staged(&plan, &fresh()).await;
    cut("secret.sent.after");
    let (late, reply) = confirm(&desk, &phone, plan.proposal.unwrap()).await;
    assert!(matches!(reply, Reply::Reported { .. }), "{reply:?}");
    failpoints::remove("secret.sent.after");
    eventually("the message nobody noted as sent", || has(&laptop, late)).await;
    tokio::time::sleep(Duration::from_secs(35)).await;
    let message = message_of(&desk, space, late).await;
    let mut sent = 0;
    for entry in agent.endpoint().history(space).await.unwrap() {
        if let Ok(payload) = agent.endpoint().sealed_secret(entry.message).await {
            sent += u32::from(payload.handle.id() == late);
        }
    }
    assert_eq!(sent, 1);

    // The broker has committed the burn before the daemon publishes the revocation.
    assert!(desk.endpoint().visible_message(message).await.is_ok());
    cut("secret.end.before_publication");
    let pending = desk
        .daemon
        .call::<ops::Burn>(&BurnRequest {
            message,
            preserve_for_report: Some(false),
        })
        .await
        .reply;
    assert!(matches!(
        pending,
        Reply::Reported {
            outcome: Outcome::DurablyQueued,
            reason: Some(reason),
            ..
        } if reason.contains("The message is burned")
    ));
    assert!(matches!(
        desk.endpoint().visible_message(message).await,
        Err(rtk_sdk::SdkError::Outcome(Outcome::TargetBurned))
    ));
    eventually("the burn on the laptop", || async {
        end_reason(&laptop, late).await.is_some_and(|why| {
            why.contains("its message was burned") || why.contains("its creator revoked it")
        })
    })
    .await;
    failpoints::remove("secret.end.before_publication");
    // The next round must publish the end without a second burn request.
    eventually("the server's confirmation of the end", || async {
        end_reason(&desk, late)
            .await
            .is_some_and(|why| why.contains("published by the server"))
    })
    .await;

    // A revocation that was published, and stopped before that was noted.
    let last = given(&desk).await;
    eventually("one more to revoke", || has(&laptop, last)).await;
    cut("secret.end.after_publication");
    let reply = revoke(&desk, last).await;
    assert!(matches!(reply, Reply::Reported { .. }), "{reply:?}");
    failpoints::remove("secret.end.after_publication");
    eventually("the revocation on the laptop", || async {
        end_reason(&laptop, last)
            .await
            .is_some_and(|why| why.contains("its creator revoked it"))
    })
    .await;
    eventually("the answer noted", || async {
        matches!(revoke(&desk, last).await, Reply::Completed { .. })
    })
    .await;

    // Stopped right after the end was written, and the journal never answers: the next round has
    // the endpoint say it, which would otherwise go on vouching for the secret.
    let written = given(&desk).await;
    eventually("one more to stop at", || has(&laptop, written)).await;
    cut("secret.end.written");
    cut("secret.end.before_publication");
    let reply = revoke(&desk, written).await;
    assert!(matches!(reply, Reply::Reported { .. }), "{reply:?}");
    eventually("the end said in the space", || async {
        end_reason(&laptop, written)
            .await
            .is_some_and(|why| why.contains("its creator revoked it"))
    })
    .await;
    failpoints::remove("secret.end.written");
    failpoints::remove("secret.end.before_publication");

    // ---- A device that is removed keeps nothing ----
    // One it never used is gone. Of the one its custodian took in, the view says that it is over.
    let resting = given(&desk).await;
    eventually("one more to leave unused", || has(&laptop, resting)).await;
    world
        .remove((&desk.member, &desk.client), space, laptop.member.device)
        .await;
    eventually("the end of what the removed device held", || async {
        let kept = laptop
            .daemon
            .call::<ops::SecretGet>(&SecretRequest { handle: kept })
            .await
            .reply;
        let Reply::Completed { result } = kept else {
            return false;
        };
        let handle = result.handle.decode().unwrap();
        !has(&laptop, resting).await
            && handle.labels()[0] == "ended: this device is not in its space"
    })
    .await;

    // What a running device holds open, its socket among it, is no stored file to read.
    let mut stored = Vec::new();
    for party in [desk, laptop, agent] {
        stored.push(party.stop().await);
    }
    first_supervisor.shutdown().await.unwrap();
    second_supervisor.shutdown().await.unwrap();
    let scanner = CanaryScanner::new(planted.into_inner().unwrap()).unwrap();
    for root in [world.dir.path(), homes[0].path(), homes[1].path()]
        .into_iter()
        .chain(
            stored
                .iter()
                .flat_map(|(member, state)| [member.dir.path(), state.path()]),
        )
    {
        let leaks = scanner.scan_dir(root).unwrap();
        assert!(leaks.is_empty(), "the value is in {root:?}: {leaks:?}");
    }
}
