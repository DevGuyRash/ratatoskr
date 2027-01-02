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

/// The hardware threads of the physical core `cpu` belongs to, as the kernel lists them.
fn physical_core(cpu: usize) -> Vec<usize> {
    cpu_list(
        &std::fs::read_to_string(format!(
            "/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list"
        ))
        .unwrap(),
    )
}

/// Whether `cpus` holds every hardware thread of each physical core it touches: no CPU outside
/// it shares a core with one inside.
fn whole_cores(cpus: &[usize]) -> bool {
    cpus.iter().all(|cpu| {
        physical_core(*cpu)
            .iter()
            .all(|thread| cpus.contains(thread))
    })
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
    let libraries = listing_paths("/usr/bin/bash");
    for library in &libraries {
        let target = directory.join(library.trim_start_matches('/'));
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::copy(library, target).unwrap();
    }
    // Files at the paths of the cell's own init and of a library only that init loads. They
    // belong to the program's root, and never replace the cell's (§7.11 T-CELL).
    std::fs::write(directory.join("init"), b"not the cell's init").unwrap();
    let library = cell_init_library(&libraries);
    let target = directory.join(library.trim_start_matches('/'));
    std::fs::create_dir_all(target.parent().unwrap()).unwrap();
    std::fs::write(target, b"not the cell's library").unwrap();
    digest
}

/// The absolute paths `ldd` lists for a binary.
fn listing_paths(binary: &str) -> Vec<String> {
    let listing = std::process::Command::new("/usr/bin/ldd")
        .arg(binary)
        .output()
        .unwrap();
    String::from_utf8(listing.stdout)
        .unwrap()
        .split_whitespace()
        .filter(|word| word.starts_with('/'))
        .map(|word| word.trim_end_matches(':').to_owned())
        .collect()
}

/// A library the cell init loads and the program does not.
fn cell_init_library(program: &[String]) -> String {
    listing_paths(env!("CARGO_BIN_EXE_rtk-cell-init"))
        .into_iter()
        .find(|path| !program.contains(path))
        .expect("the cell init loads a library of its own")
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
        // How a program ends is no symbol of its own: one that fails after its request keeps
        // it, and a crash or an exhausted memory is the same error as a wrong symbol.
        clause(digest, ContainedForm::Env, "FAILS", "echo 2; exit 7"),
        clause(digest, ContainedForm::Env, "CRASHES", "kill -SEGV $$"),
        clause(
            digest,
            ContainedForm::Env,
            "EATS_MEMORY",
            r#"v=0123456789abcdef; while :; do v="$v$v"; done"#,
        ),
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
    // A live guest cannot be used on a connection without a second decision.
    assert_eq!(
        refusal(&custodian.use_secret(run("veiled:API_TOKEN")).await),
        rtk_types::Outcome::CapabilityAbsent
    );
    let authorize = async |name: &str| {
        let call = run(name);
        let facts = call.facts.clone();
        let (gate, ready) = tokio::sync::oneshot::channel::<rtk_custodian::cells::GateReply>();
        let (answer, ()) = tokio::join!(custodian.use_with_gate(call, gate), async {
            if let Ok(reply) = ready.await {
                reply.send(Ok(facts)).unwrap();
            }
        });
        answer
    };
    assert_eq!(
        refusal(&authorize("veiled:IMPOSTOR").await),
        rtk_types::Outcome::CapabilityAbsent
    );
    assert_eq!(
        custodian.explain(policy.handle).await.unwrap().spent_bits,
        0.0
    );
    let mut released = std::collections::BTreeMap::new();
    for (name, expected) in [
        ("veiled:API_TOKEN", 2),
        ("veiled:-run-secret-token", 2),
        ("veiled:", 3),
        ("veiled:FAILS", 2),
        ("veiled:OUT_OF_ALPHABET", 1),
        ("veiled:CRASHES", 1),
        ("veiled:EATS_MEMORY", 1),
    ] {
        let answer = authorize(name).await;
        let output = done(&answer);
        assert_eq!(output.len(), 16, "a fixed-length observable");
        assert_eq!(symbol(&output), expected, "{name}");
        // Two runs with one symbol are the same event, its scheduled time included (CI-5).
        assert_eq!(*released.entry(expected).or_insert(output.clone()), output);
        let encoded = rtk_codec::to_vec(&answer).unwrap();
        assert!(!encoded.windows(value.len()).any(|w| w == value.as_slice()));
    }
    // §7.11 T-CELL: "L cells run on cores not shared with E cells." The custodian keeps for its
    // cells a physical core this process may run on, every hardware thread of it; every thread
    // of a running cell's machine may run there and nowhere else.
    let cores = custodian.cell_cores();
    let host = allowed(Path::new("/proc/self"));
    assert_eq!(cores, physical_core(*host.last().unwrap()));
    assert!(
        whole_cores(&cores),
        "the cells' core is kept whole: {cores:?}"
    );
    let watch = async {
        loop {
            let threads = cell_threads();
            if !threads.is_empty() {
                return threads;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    // The program never ends. Its one slot includes the run timeout.
    let started = Instant::now();
    let (answer, threads) = tokio::join!(
        authorize("veiled:FOREVER"),
        tokio::time::timeout(Duration::from_secs(10), watch)
    );
    let threads = threads.expect("the cell's machine ran");
    assert!(
        threads
            .iter()
            .all(|cpus| !cpus.is_empty() && cpus.iter().all(|cpu| cores.contains(cpu))),
        "every thread of the cell runs on its core only: {threads:?}"
    );
    assert_eq!(symbol(&done(&answer)), 1, "destroyed at its run budget");
    assert!(
        started.elapsed().as_secs() < 60,
        "the run did not outlive its budget"
    );
    let explanation = custodian.explain(policy.handle).await.unwrap();
    assert_eq!(
        explanation.spent_bits, 16.0,
        "two bits for each of eight runs, however each ended"
    );
    assert!(matches!(explanation.t_cell, TCellStatus::Hypervisor { .. }));
    // No cell outlives its run.
    let alive = std::process::Command::new("/usr/bin/pgrep")
        .args(["-f", &format!("initrd {}", std::env::temp_dir().display())])
        .output()
        .unwrap();
    assert!(alive.stdout.is_empty(), "a cell is still running");
}

/// §7.11 T-CELL: "L cells run on cores not shared with E cells." A core is a physical core,
/// whose hardware threads (SMT siblings) share its execution units. The custodian keeps for its
/// cells the physical core of the last CPU it may run on, and reports every hardware thread of
/// it, so the launcher keeps E cells off all of them. A custodian allowed a single physical core,
/// even as two of its hardware threads, has nowhere else to put E cells: it constructs no
/// T-CELL, and veiled uses stay unavailable.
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
            assert_eq!(cores, physical_core(*host.last().unwrap()));
            assert!(whole_cores(&cores), "{cores:?}");
            assert!(
                host.iter().any(|cpu| !cores.contains(cpu)),
                "E cells keep a core"
            );
        }
        (status, _) if std::env::var_os("RTK_ALLOW_SKIP_KVM").is_some() => {
            eprintln!("T-CELL unavailable on this host ({status:?}); skipped");
            return;
        }
        (status, _) => panic!("this host cannot construct T-CELL: {status:?}"),
    }
    // A constrained custodian: of the two physical cores it may use, the later one is the
    // cells', with its hardware threads the custodian may not use as well.
    let pair = vec![host[0], *host.last().unwrap()];
    assert!(
        !physical_core(pair[0]).contains(&pair[1]),
        "two physical cores"
    );
    let (status, cores) = detect(pair.clone());
    assert!(matches!(status, TCellStatus::Hypervisor { .. }));
    assert_eq!(cores, physical_core(pair[1]));
    // Two hardware threads of one physical core: a single core, unavailable.
    match host
        .iter()
        .map(|cpu| physical_core(*cpu))
        .find(|core| core.len() > 1 && core.iter().all(|thread| host.contains(thread)))
    {
        Some(siblings) => {
            let (status, cores) = detect(siblings.clone());
            assert!(
                matches!(status, TCellStatus::Unavailable { .. }),
                "{siblings:?} are one physical core: {status:?}"
            );
            assert!(cores.is_empty());
        }
        None => {
            eprintln!("no hardware-thread siblings on this host; the SMT case is not applicable")
        }
    }
    // A single core: unavailable.
    let (status, cores) = detect(vec![host[0]]);
    assert!(
        matches!(status, TCellStatus::Unavailable { .. }),
        "{status:?}"
    );
    assert!(cores.is_empty());
}
