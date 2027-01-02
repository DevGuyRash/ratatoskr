//! Every shipped program starts on the smallest main-thread stack it can meet. Windows gives 1 MiB,
//! where Linux gives 8, so on Linux the programs run here under `ulimit -s 1024`.

use std::path::Path;
use std::process::{Command, Output, Stdio};

/// The program's package and name, whether it answers `--help`, and one command
/// that gets past its argument parser. `DIR` stands for an empty directory. `rtk-cell-init` is not
/// here: it is the first process of a virtual machine and parses no arguments.
const PROGRAMS: &[(&str, &str, bool, &[&str])] = &[
    ("rtk-cli", "rtk", true, &["--json", "inbox"]),
    (
        "rtkd",
        "rtkd",
        true,
        &["verifier-key", "--state-dir", "DIR"],
    ),
    ("rtk-mcp", "rtk-mcp", true, &[]),
    (
        "rtk-gateway",
        "rtk-gateway",
        true,
        &["status", "DIR/none.json"],
    ),
    ("rtk-broker", "rtk-broker", false, &["DIR/none.toml"]),
    (
        "rtk-calls",
        "rtk-calls-media",
        false,
        &["--control", "DIR/none.sock", "0"],
    ),
    (
        "rtk-calls",
        "rtk-forwarder",
        false,
        &["--control", "DIR/none.sock", "0"],
    ),
];

fn run(program: &Path, args: &[&str], dir: &Path) -> Output {
    #[cfg(unix)]
    let mut command = {
        let mut command = Command::new("sh");
        command
            .args(["-c", "ulimit -s 1024 && exec \"$@\"", "sh"])
            .arg(program);
        command
    };
    #[cfg(windows)]
    let mut command = Command::new(program);
    command
        .args(
            args.iter()
                .map(|arg| arg.replace("DIR", dir.to_str().unwrap())),
        )
        .env("RTK_STATE_DIR", dir)
        .env_remove("RTK_API_TOKEN")
        .env_remove("RTK_API_SOCKET")
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[test]
fn every_program_starts_on_a_small_main_stack() {
    for (package, name, answers, real) in PROGRAMS {
        let program = rtk_testkit::bin_path(package, name);
        let dir = tempfile::tempdir().unwrap();
        for args in [&["--version"][..], &["--help"], real] {
            let output = run(&program, args, dir.path());
            let said = String::from_utf8_lossy(&output.stderr);
            // An overflow ends in a signal on Unix and in a status like 0xC00000FD on Windows.
            assert!(
                output
                    .status
                    .code()
                    .is_some_and(|code| (0..100).contains(&code)),
                "{name} {args:?} ended with {}: {said}",
                output.status
            );
            if *answers && args != *real {
                assert!(output.status.success(), "{name} {args:?}: {said}");
                assert!(!output.stdout.is_empty(), "{name} {args:?} says nothing");
            }
        }
    }
}

/// PRD §23.2: a build always describes itself together with its evidence manifest.
#[test]
fn every_program_gives_its_version_with_the_evidence_of_its_own_build() {
    for (package, name, ..) in PROGRAMS {
        let program = rtk_testkit::bin_path(package, name);
        let dir = tempfile::tempdir().unwrap();
        let output = run(&program, &["--version"], dir.path());
        let said = String::from_utf8(output.stdout).unwrap();
        assert!(output.status.success(), "{name}: {said}");
        let build: String = rtk_crypto::sha256(&std::fs::read(&program).unwrap())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert!(said.contains(&format!("{name} ")), "{said}");
        assert!(said.contains(&build), "{said}");
        assert!(said.contains("unproven in this build"), "{said}");
    }
}
