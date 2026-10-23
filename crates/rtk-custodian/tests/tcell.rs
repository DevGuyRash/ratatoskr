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
use std::time::{Duration, Instant};

/// The CPUs a `Cpus_allowed_list` names, such as `0-3,6`.
fn cpu_list(text: &str) -> Vec<usize> {
    let mut cpus = Vec::new();
    for range in text.trim().split(',').filter(|range| !range.is_empty()) {
        let (first, last) = range.split_once('-').unwrap_or((range, range));
        cpus.extend(first.parse::<usize>().unwrap()..=last.parse::<usize>().unwrap());
    }
    cpus
}

/// The CPUs a task may run on, from its `status`.
fn allowed(task: &Path) -> Vec<usize> {
    let status = std::fs::read_to_string(task.join("status")).unwrap_or_default();
    status
        .lines()
        .find_map(|line| line.strip_prefix("Cpus_allowed_list:"))
        .map(cpu_list)
        .unwrap_or_default()
}

/// The CPU sets of every thread of every QEMU machine this process started.
fn cell_threads() -> Vec<Vec<usize>> {
    let mut sets = Vec::new();
    for task in std::fs::read_dir("/proc/self/task").unwrap().flatten() {
        let children = std::fs::read_to_string(task.path().join("children")).unwrap_or_default();
        for child in children.split_whitespace() {
            let comm = std::fs::read_to_string(format!("/proc/{child}/comm")).unwrap_or_default();
            if !comm.starts_with("qemu") {
                continue;
            }
            if let Ok(threads) = std::fs::read_dir(format!("/proc/{child}/task")) {
                sets.extend(threads.flatten().map(|thread| allowed(&thread.path())));
            }
        }
    }
    sets
}

/// Confine the calling thread to `cpus`.
fn pin(cpus: &[usize]) {
    let mut set = nix::sched::CpuSet::new();
    for cpu in cpus {
        set.set(*cpu).unwrap();
    }
    nix::sched::sched_setaffinity(nix::unistd::Pid::from_raw(0), &set).unwrap();
}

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
    // §7.11 T-CELL: "L cells run on cores not shared with E cells." The custodian keeps one
    // core this process may run on for its cells; every thread of a running cell's machine may
    // run there and nowhere else.
    let cores = custodian.cell_cores();
    assert_eq!(cores.len(), 1, "one core kept for L cells");
    assert!(allowed(Path::new("/proc/self")).contains(&cores[0]));
    let watch = async {
        loop {
            let threads = cell_threads();
            if !threads.is_empty() {
                return threads;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    // The run ends at its budget although the program never does; the symbol then waits for
    // its slot (on this test's manual clock, a second budget).
    let started = Instant::now();
    let (answer, threads) = tokio::join!(
        custodian.use_secret(run("veiled:FOREVER")),
        tokio::time::timeout(Duration::from_secs(10), watch)
    );
    let threads = threads.expect("the cell's machine ran");
    assert!(
        threads.iter().all(|cpus| *cpus == cores),
        "every thread of the cell runs on its core only: {threads:?}"
    );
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

/// §7.11 T-CELL: "L cells run on cores not shared with E cells." The custodian keeps for its
/// cells the last core it may run on, and reports it so the launcher keeps E cells off it. A
/// custodian allowed a single core has nowhere else to put E cells: it constructs no T-CELL, and
/// veiled uses stay unavailable.
#[test]
fn t_cell_keeps_a_core_of_its_own_and_is_unavailable_on_a_single_core() {
    let programs = tempfile::tempdir().unwrap();
    let host = allowed(Path::new("/proc/self"));
    let detect = |cpus: Vec<usize>| {
        let programs = programs.path().to_owned();
        std::thread::spawn(move || {
            pin(&cpus);
            let backend =
                CellBackend::hypervisor(Path::new(env!("CARGO_BIN_EXE_rtk-cell-init")), &programs);
            (backend.status(), backend.cores())
        })
        .join()
        .unwrap()
    };
    match detect(host.clone()) {
        (TCellStatus::Hypervisor { .. }, cores) => {
            assert_eq!(cores, vec![*host.last().unwrap()]);
        }
        (status, _) if std::env::var_os("RTK_ALLOW_SKIP_KVM").is_some() => {
            eprintln!("T-CELL unavailable on this host ({status:?}); skipped");
            return;
        }
        (status, _) => panic!("this host cannot construct T-CELL: {status:?}"),
    }
    // A constrained custodian: of the two cores it may use, the later one is the cells'.
    let pair = vec![host[0], *host.last().unwrap()];
    let (status, cores) = detect(pair.clone());
    assert!(matches!(status, TCellStatus::Hypervisor { .. }));
    assert_eq!(cores, vec![pair[1]]);
    // A single core: unavailable.
    let (status, cores) = detect(vec![host[0]]);
    assert!(
        matches!(status, TCellStatus::Unavailable { .. }),
        "{status:?}"
    );
    assert!(cores.is_empty());
}
