//! `cargo xtask <command>` exit codes and output, through the real binary.

use std::process::{Command, Output};

fn xtask(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(args)
        .output()
        .expect("run xtask")
}

#[test]
fn passing_checks_exit_zero() {
    for check in ["tiers", "unsafe", "deps", "license", "sans-io", "src"] {
        let output = xtask(&[check]);
        assert!(output.status.success(), "{check}: {output:?}");
        assert!(String::from_utf8_lossy(&output.stdout).ends_with(&format!("xtask {check}: ok\n")));
    }
}

#[test]
fn unknown_or_missing_commands_print_usage_and_fail() {
    for args in [&[][..], &["nonsense"], &["tiers", "extra"]] {
        let output = xtask(args);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert!(String::from_utf8_lossy(&output.stderr).starts_with("usage: cargo xtask"));
    }
}

#[test]
fn dco_requires_an_explicit_baseline_and_checks_it() {
    let missing = xtask(&["dco"]);
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("dco <baseline>"));
    let empty_range = xtask(&["dco", "HEAD"]);
    assert!(empty_range.status.success(), "{empty_range:?}");
    assert_eq!(empty_range.stdout, b"xtask dco: ok\n");
    let unknown = xtask(&["dco", "refs/heads/does-not-exist"]);
    assert!(!unknown.status.success());
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("not an ancestor"));
}

#[cfg(unix)]
#[test]
fn supply_commands_are_wired_and_ci_reaches_all_gates_in_order() {
    use std::os::unix::fs::PermissionsExt;
    let target = xtask::workspace::target_dir(&xtask::workspace::root());
    std::fs::create_dir_all(&target).unwrap();
    let dir = tempfile::tempdir_in(target).unwrap();
    let cargo = dir.path().join("cargo");
    let log = dir.path().join("cargo.log");
    std::fs::write(
        &cargo,
        r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$FAKE_CARGO_LOG"
if [ "$1" = "${FAIL_GATE:-none}" ] && [ "$2" != bin ]; then echo "blocked $1" >&2; exit 23; fi
case "$*" in
  'fmt --all -- --check'|'auditable --version'|'audit bin --help') exit 0 ;;
  'test --locked -p rtk-identity --no-default-features --test minimal') echo 'minimal identity test reached' >&2; exit 0 ;;
  'clippy --locked -p rtk-identity --no-default-features --test minimal -- -D warnings') echo 'minimal identity clippy reached' >&2; exit 0 ;;
  metadata*) exec "$REAL_CARGO" "$@" ;;
  vet*)
    echo 'vet command reached' >&2
    [ "${FAKE_CI_MODE:-0}" = 1 ] || exit 23
    exit 0
    ;;
  vendor*)
    echo 'vendor command reached' >&2
    [ "${FAKE_CI_MODE:-0}" = 1 ] || exit 23
    exec "$REAL_CARGO" "$@"
    ;;
  'tree --offline --locked --package '*) exit 0 ;;
  'tree --locked --workspace '*) exec "$REAL_CARGO" "$@" ;;
  'auditable build'*)
    echo 'auditable command reached' >&2
    [ "${FAKE_CI_MODE:-0}" = 1 ] || exit 23
    previous=''
    target=''
    for argument in "$@"; do
      [ "$previous" = '--target-dir' ] && target="$argument"
      previous="$argument"
    done
    binary="$target/release/rtk-fake"
    mkdir -p "$(dirname "$binary")"
    : > "$binary"
    printf '{"reason":"compiler-artifact","profile":{"test":false},"executable":"%s"}\n' "$binary"
    ;;
  'audit --no-fetch'*)
    [ "${FAKE_CI_MODE:-0}" = 1 ] || exit 23
    binary=''
    for argument in "$@"; do binary="$argument"; done
    printf "Found 'cargo auditable' data in %s (fake)\n" "$binary" >&2
    ;;
  'deny '*|'clippy '*|'build --locked --package rtkd --no-default-features'|'tree '*|'test --locked --no-fail-fast '* )
    [ "${FAKE_CI_MODE:-0}" = 1 ] || { echo 'unexpected invocation' >&2; exit 99; }
    ;;
  *) echo 'unexpected invocation' >&2; exit 99 ;;
esac
"#,
    )
    .unwrap();
    std::fs::set_permissions(&cargo, std::fs::Permissions::from_mode(0o700)).unwrap();
    for (command, expected, failure) in [
        ("vet", "vet", ""),
        ("vendor", "vendor", ""),
        ("auditable", "auditable", ""),
        ("ci", "vet", "deny"),
        ("ci", "vet", "audit"),
        ("ci", "vet", ""),
    ] {
        if command == "ci" {
            std::fs::write(&log, "").unwrap();
        }
        let output = Command::new(env!("CARGO_BIN_EXE_xtask"))
            .arg(command)
            .env("CARGO", &cargo)
            .env("CARGO_TARGET_DIR", dir.path().join("outputs"))
            .env("FAKE_CARGO_LOG", &log)
            .env("FAIL_GATE", failure)
            .env("FAKE_CI_MODE", if command == "ci" { "1" } else { "0" })
            .env("RTK_ALLOW_SKIP_PG", "1")
            .env("RTK_PG_BIN", dir.path().join("missing-pg"))
            .env(
                "REAL_CARGO",
                std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()),
            )
            .output()
            .unwrap();
        // This Cargo runs no test program, and the verdict notices.
        assert!(!output.status.success(), "{command}: {output:?}");
        if matches!(command, "vendor" | "auditable") {
            assert!(
                String::from_utf8_lossy(&output.stderr)
                    .contains(&dir.path().join("outputs").display().to_string())
            );
        }
        if command == "vendor" {
            assert_eq!(
                std::fs::read_dir(dir.path().join("outputs"))
                    .unwrap()
                    .count(),
                0,
                "temporary vendor tree must be cleaned on failure"
            );
        }
        if command != "ci" {
            assert!(
                String::from_utf8_lossy(&output.stderr)
                    .contains(&format!("{expected} command reached")),
                "{command}: {output:?}"
            );
        }
        if command == "ci" {
            assert!(
                String::from_utf8_lossy(&output.stdout).contains("xtask dco: ok"),
                "CI must enforce the recorded DCO baseline: {output:?}"
            );
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                stderr.contains("rtk-sdk.test.archives: did not run")
                    && stderr.contains("rtkd-core.lib.rtkd_core.all-features: did not run"),
                "{output:?}"
            );
            if !failure.is_empty() {
                assert!(stderr.contains("release blocked"), "{output:?}");
                let calls = std::fs::read_to_string(&log).unwrap();
                assert!(calls.contains("test --locked --no-fail-fast --workspace "));
                assert_eq!(calls.contains("auditable build"), failure == "audit");
                assert!(
                    !dir.path()
                        .join("outputs/xtask-results/backend-gaps.json")
                        .exists()
                );
            }
            assert!(
                stderr.contains("minimal identity test reached"),
                "{output:?}"
            );
            assert!(
                stderr.contains("minimal identity clippy reached"),
                "{output:?}"
            );
        }
    }
    let invocations = std::fs::read_to_string(&log).unwrap();
    let lines = invocations.lines().collect::<Vec<_>>();
    let position_start = |needle: &str| {
        lines
            .iter()
            .position(|line| line.starts_with(needle))
            .unwrap_or_else(|| {
                panic!("missing cargo invocation starting {needle:?}: {invocations}")
            })
    };
    let vendor = position_start("vendor --offline --locked --versioned-dirs");
    let deny = lines
        .iter()
        .position(|line| line.starts_with("deny --locked check licenses bans advisories sources"))
        .expect("CI must reach cargo deny");
    let auditable = position_start(
        "auditable build --offline --locked --package rtk-cli --bin rtk --features  --release --message-format=json --config ",
    );
    let workspace_tests = position_start("test --locked --no-fail-fast --workspace ");
    assert!(vendor < deny, "vendor must precede deny: {invocations}");
    assert!(
        deny < auditable,
        "deny must precede auditable: {invocations}"
    );
    assert!(
        auditable < workspace_tests,
        "auditable must precede tests: {invocations}"
    );
    assert!(lines.iter().any(|line| line.starts_with(
        "clippy --locked --workspace --all-targets --keep-going --config build.warnings=\"deny\""
    )));
    assert!(
        lines
            .iter()
            .any(|line| line
                .starts_with("clippy --locked -p rtkd-core --all-features --all-targets"))
    );
}

#[test]
fn inventory_honors_configured_pg_tools_skip_policy_and_target_directory() {
    let target = tempfile::tempdir().unwrap();
    let run = |skip| {
        Command::new(env!("CARGO_BIN_EXE_xtask"))
            .arg("inventory")
            .env("RTK_PG_BIN", target.path().join("missing-pg"))
            .env("RTK_ALLOW_SKIP_PG", skip)
            .env("CARGO_TARGET_DIR", target.path())
            .output()
            .unwrap()
    };
    let required = run("0");
    assert!(!required.status.success());
    assert!(
        String::from_utf8_lossy(&required.stderr).contains("INV-8 missing required tool initdb")
    );
    let skipped = run("1");
    assert!(skipped.status.success(), "{skipped:?}");
    assert!(String::from_utf8_lossy(&skipped.stdout).contains("unproven in this build"));
    let inventory: serde_json::Value = serde_json::from_slice(
        &std::fs::read(target.path().join("xtask-supply/inventory.json")).unwrap(),
    )
    .unwrap();
    assert!(inventory["postgres"].is_null());
    assert!(
        inventory["absent"]["INV-8"]
            .as_str()
            .unwrap()
            .contains("unproven in this build")
    );
}

#[test]
fn inventory_uses_the_private_socket_despite_inherited_client_settings() {
    let target = tempfile::tempdir().unwrap();
    let socket = target
        .path()
        .join(if cfg!(windows) { "a'b c" } else { "a'b\" c" });
    std::fs::create_dir(&socket).unwrap();
    let run = |dir: &std::path::Path| {
        Command::new(env!("CARGO_BIN_EXE_xtask"))
            .arg("inventory")
            .env("CARGO_TARGET_DIR", target.path())
            .env("TMPDIR", dir)
            .env("TEMP", dir)
            .env("TMP", dir)
            .env("PGSERVICE", "missing-inventory-service")
            .env("PGSERVICEFILE", target.path().join("no-services"))
            .env("PGHOSTADDR", "invalid-host-address")
            .env("PGOPTIONS", "--invalid-inventory-option")
            .output()
            .unwrap()
    };
    let ok = run(&socket);
    assert!(ok.status.success(), "{ok:?}");
    let report: serde_json::Value = serde_json::from_slice(
        &std::fs::read(target.path().join("xtask-supply/inventory.json")).unwrap(),
    )
    .unwrap();
    if report["postgres"].is_null() {
        assert_eq!(std::env::var("RTK_ALLOW_SKIP_PG").as_deref(), Ok("1"));
        return;
    }
    let bad = target.path().join("a,b");
    std::fs::create_dir(&bad).unwrap();
    let rejected = run(&bad);
    assert!(!rejected.status.success());
    assert!(
        String::from_utf8_lossy(&rejected.stderr).contains("cannot contain commas"),
        "{rejected:?}"
    );
}
