//! PRD §11.2, §11.5, §15.4. Separate binary for the process-wide broker failpoint.
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod common;
#[path = "../../rtk-sdk/tests/common/world.rs"]
mod world;

use common::{Member, WAIT, eventually};
use rtk_adapters::{
    activation::{Authorized, Environment, Recovered, RunEnd, RunSettings, WakeBatch, keep},
    briefing::Rendered,
};
use rtk_env::{Clock, ManualClock, MemorySink, SystemClock, failpoints};
use rtk_harness::trace::check_runtime_trace;
use rtk_proto::{Payload, PrincipalKind, TextPayload};
use rtk_sdk::{ActivationEnd, Compose};
use rtk_types::{HasOutcome, Outcome, WakeLevel};
use std::sync::Arc;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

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
    let _guard = SERIAL.lock().await;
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
    activate(&agent, accepted, vec![accepted]).await;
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

async fn activate(
    agent: &Member,
    accepted: rtk_types::MessageRef,
    shown: Vec<rtk_types::MessageRef>,
) {
    let endpoint = &agent.endpoint;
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
        text: format!("Wake at sequence {}", accepted.seq.0),
        shown,
        named: Vec::new(),
    };
    let decisions = MemorySink::new();
    let authorize = |agent| {
        Authorized::by_traced(
            agent,
            [&wakes[0].evidence],
            &briefing,
            Some((&decisions, endpoint.now())),
        )
    };
    assert!(authorize(rtk_types::PrincipalId::from_bytes([0; 16])).is_err());
    let activation = authorize(agent.principal).unwrap().with(
        RunSettings {
            command: vec![
                binary.display().to_string(),
                "--exact".into(),
                "activation_child".into(),
            ]
            .try_into()
            .unwrap(),
            workspace: Some(workspace.path().to_owned()),
            confined: false,
            limit_ms: 10_000,
            environment: Environment(vec![(role.into(), "agent".into())]),
            excluded_cores: Vec::new(),
        },
        workspace.path().join("run"),
    );
    let records = decisions.take();
    check_runtime_trace(&records, &[WakeBatch::MACHINE; 2]).unwrap();
    for (record, expected) in records.iter().zip([false, true]) {
        assert_eq!(
            rtk_codec::from_slice::<bool>(&record.decision).unwrap(),
            expected
        );
        assert!(
            !record
                .input
                .windows(briefing.text.len())
                .any(|w| w == briefing.text.as_bytes())
        );
    }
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
    assert!(endpoint.prepare_activation(16).await.unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn committed_wake_survives_a_lost_reply_and_activates_once() {
    let _guard = SERIAL.lock().await;
    for restart in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let primary = rtk_store::SqlitePrimaryStore::open(dir.path().join("primary.db")).unwrap();
        lost_reply(primary, dir, restart).await;
        if let Some((primary, _journal, _cluster)) = common::pg::stores().await {
            lost_reply(primary, tempfile::tempdir().unwrap(), restart).await;
        }
    }
}

async fn lost_reply<P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Clone + 'static>(
    primary: P,
    dir: tempfile::TempDir,
    restart: bool,
) {
    // Only the endpoint clock advances for the SDK's transmission retry.
    let clock = Arc::new(ManualClock::new(SystemClock.now()));
    let broker_clock = Arc::new(ManualClock::new(clock.now()));
    let pki = world::broker_pki_at(clock.clone());
    let owner = Member::enroll(&pki, 311, PrincipalKind::Human).await;
    let mut w = world::with_primary(pki, owner, dir, primary, broker_clock.clone()).await;
    let trace = Arc::new(MemorySink::new());
    assert!(w.broker.trace_decisions(trace.clone()));
    let space = world::bare_space(&w).await;
    let (agent, mut client) = world::second_member(&w, space, 753).await;
    let sender = &w.alice.endpoint;
    let thread = sender.space_info(space).await.unwrap().main_thread;
    let wake = |text: &str| {
        let mut compose = Compose::new(
            space,
            thread,
            Payload::Text(TextPayload {
                text: text.into(),
                supersedes: None,
            }),
        );
        compose.wake = WakeLevel::Normal;
        compose.wake_targets = [agent.principal].into();
        compose
    };
    const AFTER: &str = "sequenced.after_commit";
    failpoints::set(AFTER, failpoints::Action::Error);
    let first = sender.send(wake("first")).await.unwrap();
    w.client.flush();
    let committed = tokio::time::timeout(WAIT, async {
        while !trace.records().iter().any(|r| r.machine == "runtime.wake") {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await;
    failpoints::remove(AFTER);
    committed.unwrap();
    if restart {
        w.client.stop().await.unwrap();
        client.stop().await.unwrap();
        w.broker.shutdown().await;
        drop(w.broker);
        w.broker = world::start(&w.pki, &w._dir, w.primary.clone(), &w.ca, broker_clock).await;
        assert!(w.broker.trace_decisions(trace.clone()));
        w.port = w.broker.local_addr().port();
        client = world::connect(&w, &agent);
        client.connected(WAIT).await.unwrap();
        w.client = world::connect(&w, &w.alice);
        w.client.connected(WAIT).await.unwrap();
    }
    clock.advance(rtk_types::DurationMs::from_secs(6));
    w.client.wait_accepted(first, WAIT).await.unwrap();
    let original = sender.sent_ref(first).await.unwrap();
    eventually(&agent.endpoint, || async {
        agent
            .endpoint
            .inbox_entry(original)
            .await
            .unwrap()
            .is_some()
    })
    .await;
    let second = sender.send(wake("second")).await.unwrap();
    w.client.wait_accepted(second, WAIT).await.unwrap();
    let along = sender.sent_ref(second).await.unwrap();
    eventually(&agent.endpoint, || async {
        agent.endpoint.inbox_entry(along).await.unwrap().is_some()
    })
    .await;
    activate(&agent, original, vec![original, along]).await;
    client.stop().await.unwrap();
    world::shutdown(w).await;
    let records: Vec<_> = trace
        .take()
        .into_iter()
        .filter(|r| r.machine.starts_with("runtime.wake"))
        .collect();
    let mut expected = vec!["runtime.wake.start", "runtime.wake"];
    if restart {
        expected.push("runtime.wake.start");
    }
    expected.push("runtime.wake");
    check_runtime_trace(&records, &expected).unwrap();
    let last: rtk_wake::WakeGrant =
        rtk_codec::from_slice(&records.last().unwrap().decision).unwrap();
    assert!(last.coalesced);
}
