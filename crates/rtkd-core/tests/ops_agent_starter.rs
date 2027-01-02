//! Waking the agents of a system install (PRD §11.7, §17.5): the service's end and the starter's
//! end over their real socket, with real messages through a broker and the shipped keeper. Both
//! ends run under this account; `rtk-e2e`'s `system_install` proves them under two.
//!
//! The agent is a shell script of the test. No model runs.
#![cfg(target_os = "linux")]
#[path = "support/governance.rs"]
mod governance;

use rtk_api::{OperationId, Request, dto::Empty};
use rtk_proto::{Payload, TextPayload};
use rtk_sdk::Compose;
use rtk_types::{HasOutcome, Outcome, WakeLevel};
use rtkd_core::agent::{
    AgentWorker, Host,
    starter::{Place, Starter, serve},
};
use rtkd_core::endpoint::EndpointRuntime;
use rtkd_core::ops::DispatchContext;
use serde_json::Value;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

async fn until(what: &str, mut check: impl AsyncFnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(120), async {
        while !check().await {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}"));
}

const TIER_D: &str = "[agent]\nwake_tier = \"D\"\nwake = \"urgent\"\nwake_window = \"300ms\"\n";

/// A sender, and an agent whose service cannot start it.
struct World {
    sender: Arc<EndpointRuntime>,
    fixture: governance::Fixture,
    context: Arc<DispatchContext>,
    worker: AgentWorker,
    socket: PathBuf,
    /// The operator's own credential.
    credential: String,
    home: tempfile::TempDir,
    _state: tempfile::TempDir,
}

impl World {
    async fn new(config: &str) -> Self {
        let fixture = governance::Fixture::with_members(2).await;
        let state = rtk_testkit::private_tempdir().unwrap();
        let file = state.path().join("daemon.toml");
        std::fs::write(&file, config).unwrap();
        let tokens = rtk_ipc::TokenRegistry::new();
        let owner = tokens.mint(&mut rand_core::OsRng).unwrap();
        let pool = rtk_crypto::ComputePool::new(1.try_into().unwrap(), 16.try_into().unwrap());
        let context = Arc::new(DispatchContext {
            endpoint: Some(fixture.members[1].clone()),
            config: rtkd_core::config::ConfigStore::open(
                file.clone(),
                rtkd_core::config::DaemonConfig::load(&file).unwrap(),
                Arc::new(pool.unwrap()),
            )
            .unwrap(),
            classes: rtk_api::dto::ClassReport {
                construction_id: None,
                enforcement: rtk_types::EnforcementClass::X1,
                custodian: rtk_types::CustodianClass::Sc2,
                controller: rtk_types::ControllerSeparation::Cc3,
                delegate: rtk_types::DelegateClass::D2,
                basis: rtk_api::dto::ClassBasis::Declared,
                s2_guidance: None,
                x2_unavailable: None,
                unavailable: vec![],
            },
            running: vec![],
            peers: vec![],
            custodian: None,
            state_dir: state.path().to_owned(),
            embedded_broker: false,
            gateway: Default::default(),
            delegates: Default::default(),
            join_driver: Default::default(),
            changes: watch::channel(0).0,
            tokens: tokens.clone(),
            agents: rtkd_core::api::AgentDirectory::new(owner.id()),
            caller: None,
            lifecycle: Default::default(),
        });
        let socket = state.path().join("run/starter.sock");
        let starter = Starter::bind(&socket, rtk_ipc::current_user_id())
            .await
            .unwrap();
        let worker = AgentWorker::start(context.clone(), Host::session(starter))
            .await
            .unwrap();
        Self {
            sender: fixture.members[0].clone(),
            fixture,
            context,
            worker,
            socket,
            credential: owner.authorization_header().as_str().to_owned(),
            home: rtk_testkit::private_tempdir().unwrap(),
            _state: state,
        }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.home.path().join("work").join(name)
    }
    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.file(name)).unwrap_or_default()
    }

    /// The operator writes down that `body` is run for the agent.
    fn operator_starts(&self, body: &str, more: &str) {
        std::fs::create_dir_all(self.file("")).unwrap();
        std::fs::create_dir_all(self.home.path().join("config")).unwrap();
        let script = self.file("agent.sh");
        std::fs::write(&script, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(
            self.home.path().join("config/agents.toml"),
            format!("[agent]\ncommand = [{script:?}]\n{more}\n"),
        )
        .unwrap();
    }

    /// The operator's session, as `rtkd agent-starter` serves it with `credential`.
    async fn session(&self, credential: &str) -> tokio::task::JoinHandle<rtkd_core::Result<()>> {
        let executable = tokio::task::spawn_blocking(|| rtk_testkit::bin_path("rtkd", "rtkd"))
            .await
            .unwrap();
        let place = Place {
            programs: self.home.path().join("config/agents.toml"),
            state: self.home.path().join("state"),
            executable,
            api: self.context.state_dir.join("api.sock"),
            service: 4242,
            container: false,
        };
        let stream = rtk_ipc::connect_stream(&self.socket).await.unwrap();
        let credential = credential.to_owned();
        tokio::spawn(async move { serve(stream, &credential, &place).await })
    }

    async fn wake(&self, text: &str) {
        let endpoint = self.sender.endpoint();
        let space = self.fixture.space;
        let thread = endpoint.space_info(space).await.unwrap().main_thread;
        let mut compose = Compose::new(
            space,
            thread,
            Payload::Text(TextPayload {
                text: text.into(),
                supersedes: None,
            }),
        );
        compose.wake = WakeLevel::Normal;
        compose.wake_targets = [self.fixture.members[1].principal()].into();
        let id = endpoint.send(compose).await.unwrap();
        let sequencer = self.sender.sequencer().await.unwrap();
        sequencer.wait_accepted(id, governance::WAIT).await.unwrap();
    }

    /// What `rtk adapter status` shows of the agent.
    async fn status(&self) -> Value {
        let status = rtkd_core::ops::dispatch(
            OperationId::AdapterStatus,
            Request::AdapterStatus(Empty {}),
            self.context.clone(),
        )
        .await
        .unwrap();
        status["reply"]["result"]["agents"][0].clone()
    }
    async fn last_run(&self) -> Value {
        self.status().await["activation"]["last"].clone()
    }

    async fn close(self) {
        self.worker.shutdown().await;
    }
}

fn runs(pid: &str) -> bool {
    std::fs::read_to_string(format!("/proc/{}/stat", pid.trim())).is_ok_and(|stat| {
        stat.rsplit_once(')')
            .is_some_and(|(_, rest)| !rest.trim_start().starts_with('Z'))
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wake_waits_for_the_operators_session_and_starts_what_the_operator_wrote_there() {
    let w = World::new(TIER_D).await;
    w.wake("please deploy").await;
    // Nothing runs under the service's account, and the operator is told what to do.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let view = w.status().await;
    assert_eq!(view["wake_tier"], "E");
    assert!(
        view["unavailable"]["reason"]
            .as_str()
            .unwrap()
            .contains("rtkd-starter"),
        "{view}"
    );
    assert_eq!(view["activation"]["last"], Value::Null);

    // The service knows no program, so a session that names none starts none.
    let session = w.session(&w.credential).await;
    until("the operator learns that nothing is named", async || {
        w.last_run().await["detail"]
            .as_str()
            .is_some_and(|detail| detail.contains("agents.toml"))
    })
    .await;
    let workspace = format!("workspace = {:?}\nconfined = false", w.file(""));
    w.operator_starts(
        "echo run >> log\ncat > briefing\nenv > environment",
        &workspace,
    );
    until("the wake that waited is taken", async || {
        let last = w.last_run().await;
        last["detail"] == "completed" && last["outcome"].is_null()
    })
    .await;
    assert_eq!(w.read("log"), "run\n");
    assert!(w.read("briefing").contains("  | please deploy\n"));

    // The agent has a credential for this run, which is not the operator's and ends with it.
    let environment = w.read("environment");
    let value = |name: &str| {
        environment
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
            .unwrap_or_else(|| panic!("{name} is missing"))
    };
    assert_ne!(value("RTK_API_TOKEN"), w.credential);
    assert!(!environment.contains(&w.credential));
    assert!(
        w.context
            .tokens
            .verify_authorization(value("RTK_API_TOKEN"))
            .is_err()
    );
    assert_eq!(value("RTK_SERVER_UID"), "4242");
    // What the operator's account says of a run earns it no class.
    let view = w.status().await;
    assert_eq!(view["wake_tier"], "D");
    assert_eq!(view["unavailable"], Value::Null);
    assert_eq!(view["enforcement"], "X0");
    // A settled run leaves no record.
    until("the record is gone", async || {
        std::fs::read_dir(w.home.path().join("state/runs"))
            .unwrap()
            .next()
            .is_none()
    })
    .await;
    w.close().await;
    session.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_that_ends_takes_its_agent_along_and_the_wake_is_tried_again() {
    let w = World::new(TIER_D).await;
    w.operator_starts(
        "echo $$ >> agents\n[ -e finish ] && exec cat > briefing\nexec sleep 600",
        &format!("workspace = {:?}\nconfined = false", w.file("")),
    );
    let session = w.session(&w.credential).await;
    w.wake("work").await;
    until("the agent runs", async || {
        w.read("agents").lines().count() == 1
    })
    .await;
    let first = w.read("agents");
    assert!(runs(&first));
    session.abort();
    until("the agent ended with its session", async || !runs(&first)).await;
    until("the operator is told", async || {
        w.status().await["wake_tier"] == "E"
    })
    .await;

    std::fs::write(w.file("finish"), "").unwrap();
    let session = w.session(&w.credential).await;
    until("the wake is taken after all", async || {
        w.last_run().await["detail"] == "completed"
    })
    .await;
    assert_eq!(w.read("agents").lines().count(), 2);
    assert!(w.read("briefing").contains("  | work\n"));

    // The service that stops ends its agent too.
    std::fs::remove_file(w.file("finish")).unwrap();
    tokio::time::sleep(Duration::from_millis(2_200)).await;
    w.wake("more work").await;
    until("the agent runs again", async || {
        w.read("agents").lines().count() == 3
    })
    .await;
    let third = w.read("agents").lines().nth(2).unwrap().to_owned();
    w.close().await;
    assert!(!runs(&third));
    session.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agents_credential_opens_nothing_and_a_confined_agent_cannot_rewrite_what_is_started() {
    let w = World::new(TIER_D).await;
    // Another credential of the same account, as every agent has one.
    let agent = w.context.tokens.mint(&mut rand_core::OsRng).unwrap();
    let refused = w
        .session(agent.authorization_header().as_str())
        .await
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyDenied);
    assert_eq!(w.status().await["wake_tier"], "E");

    let session = w.session(&w.credential).await;
    until("the session is there", async || {
        w.status().await["wake_tier"] == "D"
    })
    .await;
    // The second one is refused and the first keeps its runs.
    let second = w.session(&w.credential).await.await.unwrap().unwrap_err();
    assert_eq!(second.outcome(), Outcome::PolicyDenied);

    // Confined is what an agent is unless the operator says otherwise. This one's workspace holds
    // the file that says what the next wake starts.
    w.operator_starts(
        "echo run >> log",
        &format!("workspace = {:?}", w.home.path()),
    );
    w.wake("work").await;
    until("the operator is told why nothing runs", async || {
        w.last_run().await["detail"]
            .as_str()
            .is_some_and(|detail| detail.contains("the starter's own files"))
    })
    .await;
    // Nor may it reach that file where a link leads to it.
    let file = w.home.path().join("config/agents.toml");
    std::fs::rename(&file, w.file("agents.toml")).unwrap();
    std::fs::write(
        w.file("agents.toml"),
        format!(
            "[agent]\ncommand = [{:?}]\nworkspace = {:?}\n",
            w.file("agent.sh"),
            w.file("")
        ),
    )
    .unwrap();
    std::os::unix::fs::symlink(w.file("agents.toml"), &file).unwrap();
    let before = w.last_run().await["ended_at"].clone();
    until("the link is seen through", async || {
        let last = w.last_run().await;
        last["ended_at"] != before
            && last["detail"]
                .as_str()
                .is_some_and(|detail| detail.contains("the starter's own files"))
    })
    .await;
    assert_eq!(w.read("log"), "");
    w.close().await;
    session.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_program_in_the_services_own_configuration_is_never_started() {
    let config =
        format!("{TIER_D}command = [\"/usr/bin/touch\", \"started\"]\nworkspace = \"/\"\n");
    let w = World::new(&config).await;
    let session = w.session(&w.credential).await;
    w.wake("work").await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let view = w.status().await;
    assert_eq!(view["wake_tier"], "E");
    assert!(
        view["unavailable"]["reason"]
            .as_str()
            .unwrap()
            .contains("agents.toml"),
        "{view}"
    );
    assert_eq!(view["activation"], Value::Null);
    w.close().await;
    session.await.unwrap().unwrap();
}
