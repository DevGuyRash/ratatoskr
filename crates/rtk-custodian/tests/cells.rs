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
        None,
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
