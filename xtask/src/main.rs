//! `cargo xtask <ci|tiers|unsafe|deps|minimal>`: workspace checks (see the library docs).
#![forbid(unsafe_code)]

use std::process::ExitCode;

use xtask::{deps, forbid_unsafe, minimal, tiers, workspace};

const USAGE: &str = "usage: cargo xtask <command>

commands:
  ci       every check below, plus fmt --check, clippy -D warnings, tests, and
           cargo deny check licenses bans sources
  tiers    crate tier order (docs/ARCHITECTURE.md §2)
  unsafe   #![forbid(unsafe_code)] in every crate except rtk-ffi
  deps     every [workspace.dependencies] entry has a docs/DEPENDENCIES.md section
  minimal  rtkd --no-default-features builds and carries no optional surface";

type Step = Result<(), String>;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let result = match (args.next().as_deref(), args.next()) {
        (Some("ci"), None) => ci(),
        (Some("tiers"), None) => check_tiers(),
        (Some("unsafe"), None) => check_unsafe(),
        (Some("deps"), None) => check_deps(),
        (Some("minimal"), None) => check_minimal(),
        _ => Err(USAGE.to_owned()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

fn ci() -> Step {
    cargo(&["fmt", "--all", "--", "--check"])?;
    check_tiers()?;
    check_unsafe()?;
    check_deps()?;
    cargo(&["deny", "check", "licenses", "bans", "sources"])?;
    cargo(&[
        "clippy",
        "--workspace",
        "--all-targets",
        "--",
        "-D",
        "warnings",
    ])?;
    check_minimal()?;
    cargo(&["test", "--workspace"])?;
    println!("xtask ci: every check passed");
    Ok(())
}

fn check_tiers() -> Step {
    report("tiers", tiers::check(&workspace::packages()?))
}

fn check_unsafe() -> Step {
    report("unsafe", forbid_unsafe::check(&workspace::packages()?))
}

fn check_deps() -> Step {
    report("deps", deps::check_workspace(&workspace::root())?)
}

fn check_minimal() -> Step {
    cargo(&["build", "--package", "rtkd", "--no-default-features"])?;
    let output = workspace::cargo()
        .args(minimal::TREE_ARGS)
        .output()
        .map_err(|e| format!("cannot run cargo tree: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo tree failed:\n{}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    report(
        "minimal",
        minimal::check_tree(&String::from_utf8_lossy(&output.stdout)),
    )
}

fn cargo(args: &[&str]) -> Step {
    println!("xtask: cargo {}", args.join(" "));
    let status = workspace::cargo()
        .args(args)
        .status()
        .map_err(|e| format!("cannot run cargo {}: {e}", args.join(" ")))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("cargo {} failed ({status})", args.join(" ")))
    }
}

fn report(name: &str, violations: Vec<String>) -> Step {
    if violations.is_empty() {
        println!("xtask {name}: ok");
        Ok(())
    } else {
        Err(format!(
            "xtask {name}: {} problem(s)\n  {}",
            violations.len(),
            violations.join("\n  ")
        ))
    }
}
