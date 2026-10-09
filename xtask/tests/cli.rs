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
    for check in ["tiers", "unsafe", "deps"] {
        let output = xtask(&[check]);
        assert!(output.status.success(), "{check}: {output:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            format!("xtask {check}: ok\n")
        );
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
