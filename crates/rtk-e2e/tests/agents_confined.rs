//! When an ordinary install keeps every agent of its account from the custodian (PRD §17.5 "Linux,
//! user install", §25 F2): a daemon with the custodian process it supervises, started again with one
//! configuration after another.
#![cfg_attr(not(target_os = "linux"), allow(unused))]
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
// The enrollment fixture installs the bridges' operations with these.
#[cfg(target_os = "linux")]
use rtk_bridges::{Platform, outbound::operation_descriptors};
#[cfg(target_os = "linux")]
use rtk_proto::PrincipalKind;
#[cfg(target_os = "linux")]
use rtk_types::{CustodianClass, KeyCustody};
#[cfg(target_os = "linux")]
use rtkd_core::{
    custody::{ConfinedPeer, CustodianPeer, Separated},
    process::ProcessRole,
    supervisor::{RestartPolicy, RoleHandle, Supervisor, SupervisorPlan},
};
#[cfg(target_os = "linux")]
use std::{path::Path, sync::Arc, time::Duration};

#[cfg(target_os = "linux")]
/// The daemon runs in this process, so the launcher's construction is tried with this binary, as with
/// `rtkd`. That needs an entry of its own.
fn main() {
    const NAME: &str = "only_agents_that_the_launcher_starts_count_as_confined";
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
                .block_on(only_agents_that_the_launcher_starts_count_as_confined())
        })
        .unwrap()
        .join()
        .unwrap();
    println!("test {NAME} ... ok");
    println!("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out");
}

#[cfg(target_os = "linux")]
/// The daemon of `member` with `agent` as the configuration of its agent, and the word it goes by of
/// what acts for its account, kept in `home`.
async fn started(
    world: &deployment::Deployment,
    (member, state): (sdk::Member, tempfile::TempDir),
    role: &RoleHandle,
    home: &Path,
    agent: &str,
) -> Party {
    std::fs::write(state.path().join("daemon.toml"), agent).unwrap();
    let peer = CustodianPeer::Local(role.clone());
    let party = Party::resume(world, member, state, Some(peer)).await;
    let context = &party.daemon.context;
    let runtime = context.endpoint.clone().unwrap();
    let confined = ConfinedPeer::open(role.clone(), home.to_owned(), false).unwrap();
    let confined = Arc::new(confined);
    drop(
        (*runtime)
            .clone()
            .with_custodian(Separated::Confined(confined.clone())),
    );
    confined
        .watch(runtime, context.agents.clone(), context.config.clone())
        .await;
    assert!(context.lifecycle.confinement.set(confined).is_ok());
    party
}

#[cfg(target_os = "linux")]
/// Why the daemon refuses itself the use of secrets.
async fn reason(party: &Party) -> String {
    let classes = party.daemon.context.current_classes().await;
    assert_eq!(classes.custodian, CustodianClass::Sc3);
    classes.s2_guidance.unwrap()
}

#[cfg(target_os = "linux")]
async fn only_agents_that_the_launcher_starts_count_as_confined() {
    let rtkd = support::binary("rtkd", "rtkd").await;
    let world = deployment::Deployment::start().await;
    let home = rtk_testkit::private_tempdir().unwrap();
    let supervisor = Supervisor::start_in(
        SupervisorPlan::user(&rtkd),
        RestartPolicy {
            max_restarts: 0,
            start_timeout: Duration::from_secs(180),
            ..Default::default()
        },
        Arc::new(rtk_env::SystemClock),
        home.path().to_owned(),
    )
    .unwrap();
    let mut role = supervisor.role(ProcessRole::Custodian).unwrap();
    role.wait_running().await.unwrap();

    let work = rtk_testkit::private_tempdir().unwrap();
    let agent = |tier: &str, more: &str| {
        let work = work.path();
        format!(
            "[agent]\nwake_tier = \"{tier}\"\nwake = \"normal\"\ncommand = [\"/bin/true\"]\nworkspace = {work:?}\n{more}"
        )
    };
    let file = |name: &str| work.path().join(name);
    let confined = agent("D", "");
    let terminal = agent(
        "C",
        &format!(
            "[agent.terminal]\nharness = {:?}\nlisting = {:?}\nchannel = {:?}\n",
            file("harness"),
            file("listing.json"),
            file("channel.json")
        ),
    );
    let drop_box = agent("D", &format!("file_drop = {:?}\n", file("drop")));

    // A person without an agent has no missing command. A primary
    // adapter configured on that same installation still counts.
    let person = world
        .member(9402, PrincipalKind::Human, KeyCustody::PrincipalHeld)
        .await;
    let own = rtk_testkit::private_tempdir().unwrap();
    let fresh = (person, rtk_testkit::private_tempdir().unwrap());
    let party = started(&world, fresh, &role, own.path(), "").await;
    let said = reason(&party).await;
    assert!(!said.contains("the agent of this installation"), "{said}");
    let party = started(&world, party.stop().await, &role, own.path(), &terminal).await;
    let said = reason(&party).await;
    assert!(said.contains("`terminal`"), "{said}");
    party.stop().await;

    let member = world
        .member(9401, PrincipalKind::Agent, KeyCustody::PrincipalHeld)
        .await;
    let fresh = (member, rtk_testkit::private_tempdir().unwrap());
    let party = started(&world, fresh, &role, home.path(), &confined).await;
    let runtime = party.daemon.context.endpoint.clone().unwrap();
    rtkd_core::identity::maintain(&runtime).await.unwrap();
    let said = reason(&party).await;
    assert!(
        !said.contains("the agent of this installation"),
        "nothing is wrong with the agent: {said}"
    );

    // What was seen of an agent reaches the disk as soon as it can be written.
    let word = home.path().join("agents-confined.rce");
    let blocked = home.path().join("agents-confined.next");
    let stopped = party.stop().await;
    std::fs::create_dir(&blocked).unwrap();
    let party = started(&world, stopped, &role, home.path(), &terminal).await;
    for _ in 0..2 {
        let said = reason(&party).await;
        assert!(said.contains("`terminal`"), "{said}");
        let _ = std::fs::remove_dir(&blocked);
    }
    let party = started(&world, party.stop().await, &role, home.path(), &confined).await;
    let said = reason(&party).await;
    assert!(
        said.contains("rtk custodian rotate"),
        "the harness could have read the key: {said}"
    );

    let party = started(&world, party.stop().await, &role, home.path(), &drop_box).await;
    let said = reason(&party).await;
    assert!(said.contains("`file_drop`"), "{said}");

    // A host that confines nobody notes it all the same: it may confine them one day.
    let stopped = party.stop().await;
    std::fs::remove_file(&word).unwrap();
    rtkd_core::process::embed();
    let party = started(&world, stopped, &role, home.path(), &terminal).await;
    let said = reason(&party).await;
    assert!(said.contains("cannot confine agents"), "{said}");
    let kept = String::from_utf8_lossy(&std::fs::read(&word).unwrap()).into_owned();
    assert!(kept.contains("the agent of this installation"), "{kept}");

    party.stop().await;
    supervisor.shutdown().await.unwrap();
}
