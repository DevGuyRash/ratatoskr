//! PRD §11.2, §11.5, §15.4. Separate binary for the process-wide broker failpoint.
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod common;
#[path = "../../rtk-sdk/tests/common/world.rs"]
mod world;

use common::{Member, WAIT, eventually};
use rtk_adapters::{
    activation::{Activation, Environment, Recovered, RunEnd, RunSettings, keep},
    briefing::Rendered,
};
use rtk_env::{Clock, ManualClock, MemorySink, SystemClock, failpoints};
use rtk_harness::trace::check_runtime_trace;
use rtk_proto::{Payload, PrincipalKind, TextPayload};
use rtk_sdk::{ActivationEnd, Compose};
use rtk_types::{HasOutcome, Outcome, WakeLevel};
use std::sync::Arc;

// As in rtk-adapters/tests/activation.rs, re-execute this binary for the
// keeper. The agent writes what it actually read to its disposable workspace.
#[test]
fn activation_child() {
    match std::env::var("RTK_WAKE_TEST_ROLE").as_deref() {
        Ok("keeper") => keep(
            std::io::stdin(),
            |_, _| Err("unexpected confinement".into()),
        )
        .unwrap(),
        Ok("agent") => {
            let briefing = std::io::read_to_string(std::io::stdin()).unwrap();
            std::fs::write("received", briefing).unwrap();
        }
        _ => {}
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_send_cannot_cover_the_next_wake() {
    // Both sends land at the same broker time even on a busy machine.
    let pki = world::broker_pki_at(Arc::new(ManualClock::new(SystemClock.now())));
    let owner = Member::enroll(&pki, 311, PrincipalKind::Human).await;
    let w = world::connect_world(pki, owner).await;
    let trace = Arc::new(MemorySink::new());
    assert!(w.broker.trace_decisions(trace.clone()));
    let space = world::bare_space(&w).await;
    let (agent, client) = world::second_member(&w, space, 752).await;
    let sender = &w.alice.endpoint;
    let thread = sender.space_info(space).await.unwrap().main_thread;
    let wake = |text: &str| {
        let mut message = Compose::new(
            space,
            thread,
            Payload::Text(TextPayload {
                text: text.into(),
                supersedes: None,
            }),
        );
        message.wake = WakeLevel::Normal;
        message.wake_targets = [agent.principal].into();
        message
    };

    const BEFORE: &str = "broker.before_send_commit";
    failpoints::set(BEFORE, failpoints::Action::Error);
    let first = sender.send(wake("refused")).await.unwrap();
    let refused = w.client.wait_accepted(first, WAIT).await;
    failpoints::remove(BEFORE);
    assert_eq!(refused.unwrap_err().outcome(), Outcome::Failed);
    // The two attempts can have identical wake inputs (even the same sequence).
    // Check the boundary now, before a second record could hide a misplaced one.
    assert!(!trace.records().iter().any(|r| r.machine == "runtime.wake"));
    let second = sender.send(wake("accepted")).await.unwrap();
    let seq = w.client.wait_accepted(second, WAIT).await.unwrap();
    let accepted = sender.sent_ref(second).await.unwrap();

    let endpoint = &agent.endpoint;
    eventually(endpoint, || async {
        endpoint.inbox_entry(accepted).await.unwrap().is_some()
    })
    .await;
    let (run, wakes) = endpoint
        .prepare_activation(16)
        .await
        .unwrap()
        .expect("the committed wake starts a run");
    assert_eq!(wakes.len(), 1);
    assert_eq!(wakes[0].message, accepted);
    assert_eq!(wakes[0].evidence.level(), WakeLevel::Normal);
    let workspace = tempfile::tempdir().unwrap();
    let binary = std::env::current_exe().unwrap();
    let role = "RTK_WAKE_TEST_ROLE";
    let briefing = Rendered {
        text: format!("Wake at sequence {}", seq.0),
        shown: vec![accepted],
        named: Vec::new(),
    };
    let activation = Activation::authorize(
        agent.principal,
        [&wakes[0].evidence],
        RunSettings {
            command: vec![
                binary.display().to_string(),
                "--exact".into(),
                "activation_child".into(),
            ]
            .try_into()
            .unwrap(),
            workspace: workspace.path().to_owned(),
            confined: false,
            limit_ms: 10_000,
            environment: Environment(vec![(role.into(), "agent".into())]),
            excluded_cores: Vec::new(),
        },
        &briefing,
        workspace.path().join("run"),
    )
    .unwrap();
    endpoint
        .start_activation(run, briefing.shown)
        .await
        .unwrap();
    assert!(endpoint.open_activation().await.unwrap().unwrap().started);
    let mut keeper = std::process::Command::new(binary);
    keeper
        .args(["--exact", "activation_child"])
        .env(role, "keeper");
    let mut process = activation.launch(keeper).unwrap();
    let end = tokio::time::timeout(WAIT, async {
        loop {
            match process.poll().unwrap() {
                Recovered::Ending => tokio::time::sleep(std::time::Duration::from_millis(20)).await,
                settled => break settled,
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(end, Recovered::Ended(RunEnd::Completed));
    assert_eq!(
        std::fs::read_to_string(workspace.path().join("received")).unwrap(),
        briefing.text
    );
    endpoint
        .finish_activation(run, ActivationEnd::Completed)
        .await
        .unwrap();
    client.stop().await.unwrap();
    world::shutdown(w).await;

    let records: Vec<_> = trace
        .take()
        .into_iter()
        .filter(|r| r.machine.starts_with("runtime.wake"))
        .collect();
    check_runtime_trace(&records, &["runtime.wake.start", "runtime.wake"]).unwrap();
    let input: rtk_broker::wake_trace::Grant = rtk_codec::from_slice(&records[1].input).unwrap();
    assert_eq!(
        (input.space, input.seq, input.recipient),
        (space, seq, agent.principal)
    );
    let grant: rtk_wake::WakeGrant = rtk_codec::from_slice(&records[1].decision).unwrap();
    assert_eq!(grant.granted, WakeLevel::Normal);
    assert!(!grant.coalesced);
}
