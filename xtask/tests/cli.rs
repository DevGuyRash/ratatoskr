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
