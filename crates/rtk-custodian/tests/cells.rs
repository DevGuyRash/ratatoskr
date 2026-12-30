//! Veiled local execution through the in-process cell stand-in (feature `cell-test-backend`;
//! not T-CELL): the value goes into a fresh L cell that has one channel to the custodian, and
//! the only thing out is one charged symbol of the declared alphabet, emitted at its slot.
mod common;

use common::*;
use rtk_custodian::cells::{VEILED_RUN_BUDGET_MS, VeiledProgram};
use rtk_custodian::{CellBackend, Custodian, TCellStatus};
use rtk_proto::UseEffect;
use rtk_secrets::ledger::Charge;
use rtk_secrets::policy::{ContainedForm, Destination, UseForm, UsePolicy};
use rtk_types::{EffectClass, MraClass, Outcome, SecretKind, UseClass};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const PROGRAM: [u8; 32] = [5; 32];

type Seen = Arc<Mutex<Vec<(Vec<u8>, Vec<String>)>>>;

async fn custodian_with_cells(env: &Env, seen: Seen, symbol: u64) -> Custodian {
    let program: VeiledProgram = Arc::new(move |value: &[u8], args: &[String]| {
        // Even a nested operation with a fresh story must stay silent during delivery.
        assert!(rtk_env::log::Context::incoming(None).story().is_none());
        seen.lock().unwrap().push((value.to_vec(), args.to_vec()));
        symbol
    });
    let mut config = env.config();
    config.cells = CellBackend::Test(Arc::new(BTreeMap::from([(PROGRAM, program)])));
    Custodian::open(config).await.unwrap()
}

fn veiled_policy(creator: &Creator, custodian: &Custodian, env: &Env) -> UsePolicy {
    let mut clause = bound(
        "veiled",
        "run",
        "veiled",
        Destination::Executable {
            digest: PROGRAM,
            arguments: vec!["--check".into()],
        },
        MraClass::Mra1,
        EffectClass::E1,
    );
    clause.name = "veiled:check".into();
    clause.form = UseForm::Veiled {
        form: ContainedForm::Stdin,
    };
    clause.class = UseClass::Veiled;
    // Four symbols: `sealed`, the error symbol and two answers; two bits per run.
    clause.response_alphabet = Charge::bits(2).unwrap();
    policy(
        creator,
        custodian.identity().custodian_key,
        SecretKind::Token,
        vec![clause],
        Some(2),
        env.now(),
    )
}

// A raw random byte string may contain a newline and be ineligible for veiled token use.
fn token_value() -> Vec<u8> {
    format!("acme_{}", data_encoding::HEXLOWER.encode(&random32())).into_bytes()
}

fn symbol(output: &[u8]) -> u64 {
    u64::from_be_bytes(output[..8].try_into().unwrap())
}

/// SEC-7.11-CELL: the cell receives only the value and its declared arguments; the agent
/// receives one fixed-length symbol at the run budget's slot, charged in full against the
/// lineage; a symbol outside the alphabet becomes the error symbol.
#[tokio::test]
async fn a_veiled_run_releases_one_charged_symbol_and_nothing_else() {
    let env = Env::new();
    let seen: Seen = Arc::default();
    let custodian = custodian_with_cells(&env, seen.clone(), 2).await;
    let creator = Creator::new(1);
    let policy = veiled_policy(&creator, &custodian, &env);
    let value = token_value();
    import(&custodian, &creator, &policy, &value, env.now()).await;
    let cell = Cell::register(&custodian, env.now()).await;
    let run = || {
        cell.call(
            &creator,
            &policy,
            "veiled:check",
            &params(&[]),
            UseEffect::Internal,
            None,
            env.now(),
        )
    };
    let started = Instant::now();
    assert!(rtk_env::log::Context::incoming(None).story().is_some());
    let answer = custodian.use_secret(run()).await;
    let output = done(&answer);
    assert!(started.elapsed() >= Duration::from_millis(VEILED_RUN_BUDGET_MS));
    assert_eq!(output.len(), 16, "a fixed-length observable");
    assert_eq!(symbol(&output), 2);
    assert_eq!(
        seen.lock().unwrap().as_slice(),
        &[(value.clone(), vec!["--check".to_owned()])]
    );
    let explanation = custodian.explain(policy.handle).await.unwrap();
    assert_eq!(
        explanation.spent_bits, 2.0,
        "the symbol is charged bit for bit"
    );
    assert_eq!(explanation.t_cell, TCellStatus::TestBackend);
    let encoded = rtk_codec::to_vec(&answer).unwrap();
    assert!(!encoded.windows(value.len()).any(|w| w == value.as_slice()));
}

/// SEC-7.11-CELL: an answer outside the declared alphabet is the one error symbol, and a
/// lineage that cannot bear another run's full charge refuses it before the cell is created.
#[tokio::test]
async fn veiled_runs_stay_inside_the_alphabet_and_the_lineage_budget() {
    let env = Env::new();
    let seen: Seen = Arc::default();
    let custodian = custodian_with_cells(&env, seen.clone(), 9).await;
    let creator = Creator::new(1);
    let policy = veiled_policy(&creator, &custodian, &env);
    // H = 84 bits: Q_L = 4 bits, two runs of two bits.
    let mut value = b"0a".to_vec();
    value.extend(data_encoding::HEXLOWER.encode(&random16()).bytes().take(19));
    import(&custodian, &creator, &policy, &value, env.now()).await;
    let cell = Cell::register(&custodian, env.now()).await;
    let run = || {
        cell.call(
            &creator,
            &policy,
            "veiled:check",
            &params(&[]),
            UseEffect::Internal,
            None,
            env.now(),
        )
    };
    for _ in 0..2 {
        assert_eq!(symbol(&done(&custodian.use_secret(run()).await)), 1);
    }
    assert_eq!(seen.lock().unwrap().len(), 2);
    assert_eq!(
        refusal(&custodian.use_secret(run()).await),
        Outcome::SecretBudgetExhausted
    );
    assert_eq!(seen.lock().unwrap().len(), 2, "no third cell ran");
}

#[tokio::test]
async fn unavailable_program_refuses_before_any_observation() {
    let env = Env::new();
    let mut config = env.config();
    config.cells = CellBackend::Test(Arc::default());
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let policy = veiled_policy(&creator, &custodian, &env);
    import(&custodian, &creator, &policy, &token_value(), env.now()).await;
    let cell = Cell::register(&custodian, env.now()).await;
    let call = cell.call(
        &creator,
        &policy,
        "veiled:check",
        &params(&[]),
        UseEffect::Internal,
        None,
        env.now(),
    );
    let answer = custodian.use_secret(call).await;
    assert_eq!(refusal(&answer), Outcome::CapabilityAbsent);
    assert!(answer.before_call);
    assert_eq!(
        custodian.explain(policy.handle).await.unwrap().spent_bits,
        0.0
    );
}

/// Drive the same deadlines as KVM, with virtual time and the normal durable ledger.
async fn timed_use(start: u64, run: u64, result: u64, expected: Option<u64>) -> Duration {
    let env = Env::new();
    let mut config = env.config();
    config.cells = CellBackend::TimedTest {
        start: Duration::from_millis(start),
        run: Duration::from_millis(run),
        symbol: result,
    };
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let policy = veiled_policy(&creator, &custodian, &env);
    import(&custodian, &creator, &policy, &token_value(), env.now()).await;
    let cell = Cell::register(&custodian, env.now()).await;
    let call = cell.call(
        &creator,
        &policy,
        "veiled:check",
        &params(&[]),
        UseEffect::Internal,
        None,
        env.now(),
    );
    let began = tokio::time::Instant::now();
    let answer = custodian.use_secret(call).await;
    let elapsed = began.elapsed();
    let spent = custodian.explain(policy.handle).await.unwrap().spent_bits;
    if let Some(expected) = expected {
        let output = done(&answer);
        assert_eq!(output.len(), 16);
        assert_eq!(symbol(&output), expected);
        assert_eq!(spent, 2.0);
    } else {
        assert_eq!(refusal(&answer), Outcome::CapabilityAbsent);
        assert!(answer.before_call);
        assert_eq!(spent, 0.0);
    }
    elapsed
}

#[tokio::test(start_paused = true)]
async fn startup_timeout_refuses_without_an_observation() {
    let elapsed = timed_use(90_000, 0, 2, None).await;
    assert!(
        (40_000..40_010).contains(&elapsed.as_millis()),
        "{elapsed:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn slow_boot_leaves_a_full_run_and_one_slot_for_every_end() {
    let quick = timed_use(30_000, 1, 2, Some(2)).await;
    assert!((45_000..45_010).contains(&quick.as_millis()), "{quick:?}");
    // A late valid answer, invalid output, guest error and timeout all use that slot.
    for (run, result, expected) in [
        (14_990, 3, 3),
        (500, 9, 1),
        (10, 1, 1),
        (15_000, 2, 1),
        (60_000, 3, 1),
    ] {
        assert_eq!(timed_use(30_000, run, result, Some(expected)).await, quick);
    }
}

async fn timed_custodian(env: &Env, start: u64, run: u64) -> Custodian {
    let mut config = env.config();
    config.cells = CellBackend::TimedTest {
        start: Duration::from_secs(start),
        run: Duration::from_secs(run),
        symbol: 2,
    };
    Custodian::open(config).await.unwrap()
}

async fn timed_call(
    custodian: &Custodian,
    creator: &Creator,
    env: &Env,
) -> (UsePolicy, Cell, rtk_custodian::protocol::UseCall) {
    let mut policy = veiled_policy(creator, custodian, env);
    policy.uses[0].rate = Some(rtk_secrets::budget::Rate {
        count: 1,
        per: rtk_types::DurationMs::from_mins(1),
    });
    import(custodian, creator, &policy, &token_value(), env.now()).await;
    let cell = Cell::register(custodian, env.now()).await;
    let call = cell.call(
        creator,
        &policy,
        "veiled:check",
        &params(&[]),
        UseEffect::Internal,
        None,
        env.now(),
    );
    (policy, cell, call)
}

#[tokio::test]
async fn another_cell_cannot_start_until_the_fixed_slot() {
    for run in [0, 90] {
        let env = Env::new();
        let custodian = timed_custodian(&env, 2, run).await;
        let creator = Creator::new(1);
        let (_, _, first) = timed_call(&custodian, &creator, &env).await;
        let (_, _, second) = timed_call(&custodian, &creator, &env).await;
        let began = tokio::time::Instant::now();
        let use_at = |call| async {
            let answer = custodian.use_secret(call).await;
            let expected = if run == 0 { 2 } else { 1 };
            assert_eq!(symbol(&done(&answer)), expected);
            began.elapsed().as_millis()
        };
        let (first, second) = tokio::join!(use_at(first), use_at(second));
        assert!(
            (17_000..21_000).contains(&first.min(second)),
            "{first}, {second}"
        );
        assert!(
            (34_000..38_000).contains(&first.max(second)),
            "{first}, {second}"
        );
    }
}

#[tokio::test]
async fn only_two_wait_for_the_core_and_the_wait_counts_as_startup() {
    let env = Env::new();
    let custodian = timed_custodian(&env, 30, 0).await;
    let creator = Creator::new(1);
    let (_, cell, first) = timed_call(&custodian, &creator, &env).await;
    let (p, _, second) = timed_call(&custodian, &creator, &env).await;
    let (q, _, third) = timed_call(&custodian, &creator, &env).await;
    let (r, _, fourth) = timed_call(&custodian, &creator, &env).await;
    let (s, _, _) = timed_call(&custodian, &creator, &env).await;
    let same_cell = cell.call(
        &creator,
        &s,
        "veiled:check",
        &params(&[]),
        UseEffect::Internal,
        None,
        env.now(),
    );
    let custodian = &custodian;
    let ask = |call, delay| async move {
        tokio::time::sleep(Duration::from_secs(delay)).await;
        let began = tokio::time::Instant::now();
        let answer = custodian.use_secret(call).await;
        (answer, began.elapsed().as_millis())
    };
    let (owner, a, b, c, d) = tokio::join!(
        ask(first, 0),
        ask(second, 1),
        ask(third, 2),
        ask(fourth, 3),
        ask(same_cell, 4)
    );
    assert_eq!(symbol(&done(&owner.0)), 2);
    for (answer, elapsed) in [c, d] {
        assert!(elapsed < 1000, "overload waited {elapsed} ms");
        assert_eq!(refusal(&answer), Outcome::Overloaded);
        assert!(answer.before_call);
    }
    for (answer, elapsed) in [a, b] {
        assert!((40_000..41_000).contains(&elapsed), "{elapsed}");
        assert_eq!(refusal(&answer), Outcome::CapabilityAbsent);
        assert!(answer.before_call);
    }
    tokio::time::pause();
    for policy in [p, q, r, s] {
        let panel = custodian.explain(policy.handle).await.unwrap();
        assert_eq!(
            (panel.performed, panel.spent, panel.spent_bits),
            (0, 0, 0.0)
        );
        // The one-use rate window is still open at the same policy clock time.
        let cell = Cell::register(custodian, env.now()).await;
        let retry = cell.call(
            &creator,
            &policy,
            "veiled:check",
            &params(&[]),
            UseEffect::Internal,
            None,
            env.now(),
        );
        assert_eq!(symbol(&done(&custodian.use_secret(retry).await)), 2);
    }
}

#[tokio::test]
async fn a_revocation_rotation_or_cell_end_during_start_prevents_delivery() {
    for change in ["revoke", "rotate", "end"] {
        let env = Env::new();
        let custodian = timed_custodian(&env, 3, 0).await;
        let creator = Creator::new(1);
        let (mut policy, cell, call) = timed_call(&custodian, &creator, &env).await;
        let began = tokio::time::Instant::now();
        let update = async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            match change {
                "revoke" => custodian.revoke(policy.handle).await.unwrap(),
                "rotate" => {
                    policy.generation = rtk_types::Generation(2);
                    import(&custodian, &creator, &policy, &token_value(), env.now()).await;
                }
                _ => custodian.destroy_cell(cell.id).await.unwrap(),
            }
        };
        let (answer, ()) = tokio::join!(custodian.use_secret(call), update);
        assert!(
            (3_000..5_000).contains(&began.elapsed().as_millis()),
            "{change}"
        );
        assert!(
            matches!(answer.result, rtk_proto::UseResult::Refused(_)),
            "{change}"
        );
        let panel = custodian.explain(policy.handle).await.unwrap();
        assert_eq!(
            (panel.performed, panel.spent, panel.spent_bits),
            (0, 0, 0.0),
            "{change}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_ready_guest_needs_current_permission_before_any_spend() {
    let env = Env::new();
    let custodian = timed_custodian(&env, 10, 0).await;
    let creator = Creator::new(1);
    let (policy, cell, first) = timed_call(&custodian, &creator, &env).await;
    let mut denied = first.clone();
    denied.facts.andon_clear = false;
    let (ready, waiting) = tokio::sync::oneshot::channel();
    let answer = custodian.use_with_gate(denied, ready).await;
    assert_eq!(refusal(&answer), Outcome::PolicyDenied);
    assert!(waiting.await.is_err(), "initial denial cannot boot a guest");

    for (case, outcome) in [
        ("stop", Outcome::PolicyDenied),
        ("refuse", Outcome::PolicyInputStale),
        ("disconnect", Outcome::TargetUnavailable),
        ("silent", Outcome::TimedOut),
    ] {
        let call = cell.call(
            &creator,
            &policy,
            "veiled:check",
            &params(&[]),
            UseEffect::Internal,
            None,
            env.now(),
        );
        let mut facts = call.facts.clone();
        let (ready, waiting) = tokio::sync::oneshot::channel::<rtk_custodian::cells::GateReply>();
        let began = tokio::time::Instant::now();
        let gate = async {
            let reply = waiting.await.unwrap();
            assert!((10_000..10_050).contains(&began.elapsed().as_millis()));
            match case {
                "stop" => {
                    facts.andon_clear = false;
                    reply.send(Ok(facts)).unwrap();
                }
                "refuse" => reply.send(Err(Outcome::PolicyInputStale)).unwrap(),
                "disconnect" => drop(reply),
                _ => {
                    tokio::time::sleep(Duration::from_secs(16)).await;
                    assert!(reply.send(Ok(facts)).is_err());
                }
            }
        };
        let use_it = async {
            let answer = custodian.use_with_gate(call, ready).await;
            let expected = if case == "silent" { 25_000 } else { 10_000 };
            assert!(
                (expected..expected + 50).contains(&began.elapsed().as_millis()),
                "{case}"
            );
            assert_eq!(refusal(&answer), outcome);
            assert!(answer.ledger.is_some());
        };
        tokio::join!(gate, use_it);
        let panel = custodian.explain(policy.handle).await.unwrap();
        assert_eq!(
            (panel.performed, panel.spent, panel.spent_bits),
            (0, 0, 0.0)
        );
    }
    // None of those attempts occupied the single rate slot.
    let call = cell.call(
        &creator,
        &policy,
        "veiled:check",
        &params(&[]),
        UseEffect::Internal,
        None,
        env.now(),
    );
    let (ready, waiting) = tokio::sync::oneshot::channel::<rtk_custodian::cells::GateReply>();
    let began = tokio::time::Instant::now();
    let facts = call.facts.clone();
    let (answer, ()) = tokio::join!(custodian.use_with_gate(call, ready), async {
        let reply = waiting.await.unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
        reply.send(Ok(facts)).unwrap();
    });
    assert_eq!(symbol(&done(&answer)), 2);
    assert!((25_000..25_050).contains(&began.elapsed().as_millis()));
}
