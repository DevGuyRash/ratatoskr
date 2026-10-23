//! SEC-7.11-CELL (T-CELL, CI-2, CI-5): veiled uses run in a real hardware-virtualized cell, a
//! fresh KVM virtual machine per run, with the value delivered once on its one channel and one
//! charged symbol out. Needs a KVM host with QEMU; set `RTK_ALLOW_SKIP_KVM=1` to skip where
//! the construction does not exist.
#![cfg(target_os = "linux")]
mod common;

use common::*;
use rtk_custodian::{CellBackend, Custodian, TCellStatus};
use rtk_proto::UseEffect;
use rtk_secrets::ledger::Charge;
use rtk_secrets::policy::{ContainedForm, Destination, UseClause, UseForm, UsePolicy};
use rtk_types::{EffectClass, MraClass, SecretKind, UseClass};
use std::path::Path;
use std::time::Instant;

/// The veiled program: `bash`, packed with its libraries, at the digest the policy names.
fn provision(programs: &Path) -> [u8; 32] {
    let bash = std::fs::read("/usr/bin/bash").unwrap();
    let digest = rtk_crypto::sha256(&bash);
    let directory = programs.join(data_encoding::HEXLOWER.encode(&digest));
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join("program"), &bash).unwrap();
    let listing = std::process::Command::new("/usr/bin/ldd")
        .arg("/usr/bin/bash")
        .output()
        .unwrap();
    for library in String::from_utf8(listing.stdout)
        .unwrap()
        .split_whitespace()
        .filter(|word| word.starts_with('/'))
    {
        let target = directory.join(library.trim_start_matches('/'));
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::copy(library, target).unwrap();
    }
    digest
}

fn clause(digest: [u8; 32], form: ContainedForm, position: &str, script: &str) -> UseClause {
    let mut clause = bound(
        "veiled",
        "run",
        "veiled",
        Destination::Executable {
            digest,
            arguments: vec!["-c".into(), script.into()],
        },
        MraClass::Mra1,
        EffectClass::E1,
    );
    clause.name = format!("veiled:{}", position.replace('/', "-"));
    clause.form = UseForm::VeiledAt {
        form,
        position: position.into(),
    };
    clause.class = UseClass::Veiled;
    // Four symbols: `sealed`, the error symbol and two answers; two bits per run.
    clause.response_alphabet = Charge::bits(2).unwrap();
    clause
}

fn symbol(output: &[u8]) -> u64 {
    u64::from_be_bytes(output[..8].try_into().unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn veiled_uses_run_in_a_fresh_kvm_cell_and_release_one_symbol() {
    let env = Env::new();
    let programs = env.dir.path().join("veiled");
    let digest = provision(&programs);
    let impostor = [9; 32];
    std::fs::rename(
        programs.join(data_encoding::HEXLOWER.encode(&digest)),
        programs.join(data_encoding::HEXLOWER.encode(&impostor)),
    )
    .unwrap();
    assert_eq!(provision(&programs), digest);
    let backend =
        CellBackend::hypervisor(Path::new(env!("CARGO_BIN_EXE_rtk-cell-init")), &programs);
    match backend.status() {
        TCellStatus::Hypervisor { .. } => {}
        status if std::env::var_os("RTK_ALLOW_SKIP_KVM").is_some() => {
            eprintln!("T-CELL unavailable on this host ({status:?}); skipped");
            return;
        }
        status => panic!("this host cannot construct T-CELL: {status:?}"),
    }
    let mut config = env.config();
    config.cells = backend;
    let custodian = Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    // The program reads the value where the policy puts it and answers 2 or 3.
    let uses = vec![
        clause(
            digest,
            ContainedForm::Env,
            "API_TOKEN",
            r#"case "$API_TOKEN" in acme_*) echo 2;; *) echo 3;; esac"#,
        ),
        clause(
            digest,
            ContainedForm::File,
            "/run/secret/token",
            r#"case "$(< /run/secret/token)" in acme_*) echo 2;; *) echo 3;; esac"#,
        ),
        clause(
            digest,
            ContainedForm::Stdin,
            "",
            r#"read -r v; case "$v" in *_*) echo 3;; *) echo 2;; esac"#,
        ),
        // Outside the alphabet: the error symbol.
        clause(digest, ContainedForm::Env, "OUT_OF_ALPHABET", "echo 9"),
        // Runs past the run budget: destroyed, the error symbol at its slot.
        clause(digest, ContainedForm::Env, "FOREVER", "while :; do :; done"),
        // A program provisioned under a digest that is not its own never runs.
        clause(impostor, ContainedForm::Env, "IMPOSTOR", "echo 2"),
    ];
    let mut policy: UsePolicy = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::Token,
        uses,
        None,
        env.now(),
    );
    policy.q_l = Some(16);
    let value = format!("acme_{}", data_encoding::HEXLOWER.encode(&random32())).into_bytes();
    import(&custodian, &creator, &policy, &value, env.now()).await;
    let cell = Cell::register(&custodian, env.now()).await;
    let run = |name: &str| {
        cell.call(
            &creator,
            &policy,
            name,
            &params(&[]),
            UseEffect::Internal,
            None,
            env.now(),
        )
    };
    for (name, expected) in [
        ("veiled:API_TOKEN", 2),
        ("veiled:-run-secret-token", 2),
        ("veiled:", 3),
        ("veiled:OUT_OF_ALPHABET", 1),
        ("veiled:IMPOSTOR", 1),
    ] {
        let answer = custodian.use_secret(run(name)).await;
        let output = done(&answer);
        assert_eq!(output.len(), 16, "a fixed-length observable");
        assert_eq!(symbol(&output), expected, "{name}");
        let encoded = rtk_codec::to_vec(&answer).unwrap();
        assert!(!encoded.windows(value.len()).any(|w| w == value.as_slice()));
    }
    // The run ends at its budget although the program never does; the symbol then waits for
    // its slot (on this test's manual clock, a second budget).
    let started = Instant::now();
    let answer = custodian.use_secret(run("veiled:FOREVER")).await;
    assert_eq!(symbol(&done(&answer)), 1, "destroyed at its run budget");
    assert!(
        started.elapsed().as_secs() < 60,
        "the run did not outlive its budget"
    );
    let explanation = custodian.explain(policy.handle).await.unwrap();
    assert_eq!(
        explanation.spent_bits, 12.0,
        "two bits for each of six runs"
    );
    assert!(matches!(explanation.t_cell, TCellStatus::Hypervisor { .. }));
    // No cell outlives its run.
    let alive = std::process::Command::new("/usr/bin/pgrep")
        .args(["-f", &format!("initrd {}", std::env::temp_dir().display())])
        .output()
        .unwrap();
    assert!(alive.stdout.is_empty(), "a cell is still running");
}
