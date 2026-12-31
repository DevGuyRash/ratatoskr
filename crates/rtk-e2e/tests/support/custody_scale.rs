//! PRD §15.3 W8. Launch actual X2 agent processes against the shipped daemon,
//! sidecar, custodian and broker. Only the public HTTPS destination is a fake.
use super::{
    TYPED_FEATURES,
    common::Backend,
    secret::Fixture,
    support::{WAIT, completed, measure},
};
use futures::future::join_all;
use rtk_api::{
    dto::{Reply, RunRequest, SecretMount},
    ops,
};
use rtk_testkit::{canary::Canary, credential_api::PublicReference};
use rtk_types::{EnforcementClass, HasOutcome, SecretHandleId, Timestamp};
use serde_json::json;
use std::{
    collections::BTreeMap,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const SIZES: [usize; 3] = [256, 4096, 16_384];

const PERIOD_US: u64 = 200_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Budget {
    None,
    Partitioned,
    Sequenced,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Form {
    Bound,
    Contained,
}

#[derive(Clone, Copy)]
struct Agent {
    endpoint: usize,
    handle: SecretHandleId,
    expires: Timestamp,
    form: Form,
    budget: Budget,
}

async fn authorize(
    fixture: &Fixture,
    canary: &Canary,
    form: Form,
    budget: Budget,
    count: usize,
) -> (SecretHandleId, Timestamp) {
    let (handle, proposal) = fixture.import_with(canary, |metadata| {
        let policy = &mut metadata["policy"];
        policy["budget"] = match budget {
            Budget::None => json!({"mode":"none"}),
            Budget::Partitioned => json!({"mode":"partitioned","uses":count,"slices":[{"recipient":fixture.up.principal,"size":count}]}),
            Budget::Sequenced => json!({"mode":"sequenced","uses":count}),
        };
        let rate = json!({"uses":count,"per":60_000});
        if form == Form::Bound {
            policy["contained_uses"] = json!([]);
            policy["bound_uses"] = json!([{
                "adapter":"acme-http","operation":"get_order",
                "parameters":{"order":{"kind":"text","max_bytes":32}},
                "charged":false,"twin":null,
                "destination":{"kind":"origin","origin":fixture.api.origin(),"method":null,"path_prefix":null},
                "rate":rate
            }]);
        } else {
            policy["contained_uses"][0]["rate"] = rate;
        }
    }).await;
    completed(
        fixture
            .daemon
            .call::<ops::Confirm>(&fixture.confirm(&proposal).await)
            .await,
    );
    let policy: rtk_secrets::policy::UsePolicy = rtk_codec::from_slice(&proposal.decision).unwrap();
    (handle, policy.expires)
}

struct Sample {
    total: Duration,
    lag: Duration,
}

fn now_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_micros()
        .try_into()
        .unwrap()
}

fn first_due(start: u64, index: usize, agents: usize) -> u64 {
    start + PERIOD_US * index as u64 / agents as u64
}

// Build only this binary. Cargo's test graph enables Tokio signal handling,
// which initializes a socket pair forbidden inside a real X2 cell.
async fn driver_path() -> String {
    super::support::binary("rtk-e2e", "credential-load")
        .await
        .into_os_string()
        .into_string()
        .unwrap()
}

fn command(program: &str, form: Form, start: u64, uses: usize, origin: String) -> Vec<String> {
    let name = if form == Form::Bound {
        "bound"
    } else {
        "contained"
    };
    vec![
        program.into(),
        start.to_string(),
        uses.to_string(),
        PERIOD_US.to_string(),
        name.into(),
        origin,
    ]
}

async fn run_agent(
    program: &str,
    fixture: &Fixture,
    agent: Agent,
    start: u64,
    uses: usize,
    reference: Option<&PublicReference>,
) -> Vec<Sample> {
    let context = || {
        format!(
            "endpoint={} form={:?} budget={:?} authorized={} elapsed_from_first_due_us={}",
            agent.endpoint,
            agent.form,
            agent.budget,
            fixture.api.authorized(),
            i128::from(now_us()) - i128::from(start),
        )
    };
    let out = if let Some(api) = reference {
        let args = command(program, agent.form, start, uses, api.origin());
        let output = tokio::process::Command::new(&args[0])
            .args(&args[1..])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("SSL_CERT_FILE", fixture.env.path("reference.pem"))
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        assert!(
            output.status.success(),
            "W8 reference failed {} {}",
            context(),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout)
            .unwrap_or_else(|_| panic!("W8 invalid reference output {}", context()))
    } else {
        let origin = fixture.api.origin();
        let destination = if agent.form == Form::Bound {
            "acme-http".to_owned()
        } else {
            origin.clone()
        };
        let mount = SecretMount {
            environment_name: "SERVICE".to_owned(),
            placement: Default::default(),
            handle: agent.handle,
            destination,
        };
        let request = RunRequest {
            command: command(program, agent.form, start, uses, origin),
            secrets: vec![mount],
            enforcement: EnforcementClass::X2,
            budget: None,
        };
        let response = fixture
            .daemon
            .client
            .call::<ops::Run>(&request, WAIT)
            .await
            .unwrap_or_else(|error| {
                panic!("W8 Run client {} outcome={}", context(), error.outcome())
            });
        let result = match response.reply {
            Reply::Completed { result } => result,
            Reply::Reported {
                outcome,
                retry_after,
                ..
            } => panic!(
                "W8 Run reported {} outcome={outcome} retry_after={retry_after:?}",
                context()
            ),
        };
        assert_eq!(result.enforcement, EnforcementClass::X2);
        assert!(result.exit == Some(0), "W8 Run tool failed {}", context());
        result.output
    };
    let samples: Vec<_> = out
        .lines()
        .enumerate()
        .map(|(i, line)| {
            let fields: Vec<_> = line.split_whitespace().collect();
            assert_eq!(fields.len(), 5);
            assert!(fields[0] == "200", "unexpected W8 response status");
            let received: usize = fields[1].parse().unwrap();
            let bytes = SIZES[i % SIZES.len()];
            if reference.is_none() && agent.form == Form::Bound {
                assert!(
                    received > 0 && received < bytes,
                    "bound reply should be projected"
                );
            } else {
                assert_eq!(received, bytes);
            }
            let time = Duration::from_nanos(fields[2].parse().unwrap());
            let begin: u64 = fields[3].parse().unwrap();
            let end: u64 = fields[4].parse().unwrap();
            let due = start + i as u64 * PERIOD_US;
            assert!(begin >= due && end >= begin);
            Sample {
                total: time,
                lag: Duration::from_micros(end - due),
            }
        })
        .collect();
    assert_eq!(samples.len(), uses);
    samples
}

type Results = BTreeMap<(Form, Budget, usize), Vec<Duration>>;

async fn phase(
    program: &str,
    fixtures: &[Fixture],
    agents: &[Agent],
    uses: usize,
    controls: Option<&[PublicReference]>,
    start: u64,
) -> (Results, Duration) {
    let all = join_all(agents.iter().enumerate().map(|(i, &agent)| {
        let due = first_due(start, i, agents.len());
        run_agent(
            program,
            &fixtures[agent.endpoint],
            agent,
            due,
            uses,
            controls.map(|refs| &refs[agent.endpoint]),
        )
    }))
    .await;
    let mut results = Results::new();
    let mut lag = Vec::new();
    for (agent, samples) in agents.iter().zip(all) {
        for (i, sample) in samples.into_iter().enumerate() {
            lag.push(sample.lag);
            results
                .entry((agent.form, agent.budget, SIZES[i % SIZES.len()]))
                .or_default()
                .push(sample.total);
        }
    }
    assert_eq!(lag.len(), agents.len() * uses);
    let label = if controls.is_some() {
        "reference"
    } else {
        "confined"
    };
    measure(&format!("W8 {label} scheduled to response"), &mut lag);
    (results, *lag.last().unwrap())
}

// The vectors have identical agent and request order before measure sorts them.
fn paired_overhead(direct: &[Duration], secret: &[Duration]) -> Vec<Duration> {
    assert_eq!(direct.len(), secret.len());
    direct
        .iter()
        .zip(secret)
        .map(|(a, b)| b.saturating_sub(*a))
        .collect()
}

#[test]
fn unrelated_slow_requests_do_not_cancel_the_overhead_tail() {
    let mut direct = vec![Duration::from_millis(1); 450];
    let mut secret = direct.clone();
    direct[..5].fill(Duration::from_millis(12));
    secret[5..10].fill(Duration::from_millis(12));
    let mut overhead = paired_overhead(&direct, &secret);
    assert_eq!(
        measure("matched overhead", &mut overhead),
        Duration::from_millis(11)
    );
}

async fn workload(full: bool) {
    let program = driver_path().await;
    // `W8_AGENTS` and `W8_USES` scale the workload down for diagnosis. Its target is stated for
    // the defaults, which the printed configuration records.
    let scaled = |name: &str, default: usize| {
        std::env::var(name).map_or(default, |value| value.parse().unwrap())
    };
    let endpoints = if full { scaled("W8_AGENTS", 200) } else { 1 };
    assert!(
        !full || endpoints.is_multiple_of(20),
        "W8_AGENTS keeps the budget mix"
    );
    let uses = if full { scaled("W8_USES", 30) } else { 3 };
    let policies = if full { 1 } else { 6 };
    let canaries: Vec<_> = (0..endpoints)
        .map(|_| {
            (0..policies)
                .map(|_| Canary::generate(&mut rand_core::OsRng))
                .collect::<Vec<_>>()
        })
        .collect();
    let mut fixtures = Fixture::fleet(
        Backend::Sqlite,
        &canaries.iter().map(Vec::as_slice).collect::<Vec<_>>(),
        None,
        TYPED_FEATURES,
    )
    .await;
    let principals: std::collections::BTreeSet<_> =
        fixtures.iter().map(|f| f.up.principal).collect();
    assert_eq!(principals.len(), endpoints);
    let mut controls = Vec::new();
    for fixture in &fixtures {
        std::fs::write(fixture.env.path("reference.pem"), fixture.env.ca.cert_pem()).unwrap();
        controls.push(PublicReference::start(&fixture.env.ca).await);
    }
    let mut agents = Vec::new();
    // Limit simultaneous key-store unlocks during provisioning. The timed
    // phase starts after every endpoint has its own authorized handle.
    for first in (0..endpoints).step_by(4) {
        let group = join_all((first..(first + 4).min(endpoints)).map(|endpoint| {
            let fixture = &fixtures[endpoint];
            let keys = &canaries[endpoint];
            async move {
                let mut group = Vec::new();
                for (i, canary) in keys.iter().enumerate() {
                    let index = endpoint * policies + i;
                    let form = if index % 2 == 0 {
                        Form::Bound
                    } else {
                        Form::Contained
                    };
                    let budget = match (index / 2) % 10 {
                        0 => Budget::Sequenced,
                        1..=4 => Budget::None,
                        5 if index / 20 % 2 == 0 => Budget::None,
                        _ => Budget::Partitioned,
                    };
                    let budget = if full {
                        budget
                    } else {
                        [Budget::Sequenced, Budget::None, Budget::Partitioned][i / 2]
                    };
                    let (handle, expires) = authorize(fixture, canary, form, budget, uses).await;
                    group.push(Agent {
                        endpoint,
                        form,
                        budget,
                        handle,
                        expires,
                    });
                }
                group
            }
        }))
        .await;
        agents.extend(group.into_iter().flatten());
    }
    let sequenced = agents
        .iter()
        .filter(|a| a.budget == Budget::Sequenced)
        .count();
    assert_eq!(sequenced, if full { endpoints / 10 } else { 2 });
    if !full {
        fixtures[0].restart(None).await;
    }
    let digest = rtk_crypto::sha256(&std::fs::read(&fixtures[0].binary).unwrap());
    let driver = rtk_crypto::sha256(&std::fs::read(&program).unwrap());
    let config = json!({
        "driver_sha256": driver.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        "rtkd_sha256": digest.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        "debug":cfg!(debug_assertions),"features":[TYPED_FEATURES, &["postgres"][..]],
        "cpus":std::thread::available_parallelism().unwrap().get(), "backend":"sqlite",
        "agents":agents.len(),"principals":endpoints,"sequenced":sequenced,"uses":uses,
        "period_us":PERIOD_US,"enforcement":"X2"
    });
    eprintln!("W8 config {config}");
    let earliest = agents.iter().map(|agent| agent.expires).min().unwrap();
    let now = now_us();
    let start = now + if full { 14_000_000 } else { 5_000_000 };
    let last_due = first_due(start, agents.len() - 1, agents.len()) + (uses - 1) as u64 * PERIOD_US;
    let remaining = i128::from(earliest.as_millis()) * 1_000 - i128::from(now);
    let required = last_due + PERIOD_US - now;
    eprintln!("W8 min_policy_remaining_us={remaining} required_us={required}");
    assert!(
        remaining > i128::from(required),
        "W8 policy must remain valid through the final response window ({remaining} us left, must exceed {required} us)"
    );
    let ((mut baseline, baseline_lag), (measured, lag)) = tokio::join!(
        phase(&program, &fixtures, &agents, uses, Some(&controls), start),
        phase(&program, &fixtures, &agents, uses, None, start),
    );
    for fixture in fixtures.iter_mut().rev() {
        assert_eq!(fixture.api.additional_counts(), vec![uses; policies - 1]);
        assert_eq!(fixture.api.authorized(), policies * uses);
        assert_eq!(fixture.api.refused(), 0);
        fixture.stop().await;
    }
    let mut report = Vec::new();
    assert_eq!(measured.len(), 2 * 3 * SIZES.len());
    let mut ok = true;
    for (key, mut samples) in measured {
        let matched = baseline.get_mut(&key).unwrap();
        let mut deltas = paired_overhead(matched, &samples);
        measure(&format!("W8 {key:?} direct"), matched);
        measure(&format!("W8 {key:?} secret"), &mut samples);
        let overhead = measure(&format!("W8 {key:?} paired overhead"), &mut deltas);
        let rank = (samples.len() * 99).div_ceil(100);
        let stats = |values: &[Duration]| json!({"p50_ns": values[values.len().div_ceil(2)-1].as_nanos(),"p99_ns":values[rank-1].as_nanos()});
        report.push(json!({"form":format!("{:?}",key.0),"budget":format!("{:?}",key.1),"bytes":key.2,"n":samples.len(),"rank":rank,"reference":stats(matched),"secret":stats(&samples),"overhead":stats(&deltas)}));
        if key.1 != Budget::Sequenced && overhead >= Duration::from_millis(5) {
            ok = false;
        }
    }
    eprintln!(
        "{}",
        json!({"workload":"W8","config":config,"samples":report,"max_lag_us":lag.as_micros(),"reference_max_lag_us":baseline_lag.as_micros()})
    );
    if full {
        assert!(
            baseline_lag <= Duration::from_micros(PERIOD_US)
                && lag <= Duration::from_micros(PERIOD_US),
            "could not sustain five uses per agent per second"
        );
        assert!(ok, "non-sequenced use overhead reached 5 ms");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bound_tool_disconnected_before_the_permit_is_unavailable() {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let program = driver_path().await;
    // The W8 tool gives up after ten seconds. Hold the local reservation
    // beyond that deadline, while the daemon is still waiting for its result.
    let mut fixture = Fixture::fleet(
        Backend::Sqlite,
        &[std::slice::from_ref(&canary)],
        Some("secret.reserve.publish=sleep(12000)"),
        TYPED_FEATURES,
    )
    .await
    .pop()
    .unwrap();
    let (handle, _) = authorize(&fixture, &canary, Form::Bound, Budget::Sequenced, 1).await;
    let request = RunRequest {
        command: command(&program, Form::Bound, now_us(), 1, fixture.api.origin()),
        secrets: vec![SecretMount {
            environment_name: "SERVICE".into(),
            placement: Default::default(),
            handle,
            destination: "acme-http".into(),
        }],
        enforcement: EnforcementClass::X2,
        budget: None,
    };
    let result = fixture.daemon.call::<ops::Run>(&request).await;
    let calls = (fixture.api.authorized(), fixture.api.refused());
    fixture.stop().await;
    let Reply::Reported { outcome, .. } = result.reply else {
        panic!("expected a reported outcome for the disconnected tool");
    };
    assert_eq!(outcome, rtk_types::Outcome::TargetUnavailable);
    assert_eq!(calls, (0, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_mounts_reach_the_pinned_api_through_all_three_budget_modes() {
    workload(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "PRD §15.3 W8 requires a dedicated Linux host and X2 confinement"]
async fn w8_secret_uses() {
    if cfg!(debug_assertions) {
        panic!("W8 requires --release");
    }
    workload(true).await;
}
