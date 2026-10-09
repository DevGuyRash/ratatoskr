//! `cargo xtask <ci|tiers|unsafe|deps|secrets|minimal>`: workspace checks (see the library docs).
#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::process::ExitCode;

use xtask::{
    deps, evidence, forbid_unsafe, inventory, license, minimal, provenance, results, sans_io,
    secrets, supply, tiers, workspace,
};

const USAGE: &str = "usage: cargo xtask <command>

commands:
  vet        frozen cargo-vet using only the committed xtask/supply-chain store
  release-archive <staging-dir> <output.tar>
           package prepared artifacts with both verified first-party license texts
  evidence <binary> <configuration> <results-dir> <output.json>
           derive and sign the complete capability manifest from actual .rce results
  src        all 31 security component decisions and adopted provider boundaries
  inventory  generate INV-1..INV-8 with a PostgreSQL 18 configuration probe
  auditable  offline cargo-auditable release builds and cargo audit bin (tools required)
  vendor     offline cargo vendor and complete file/package checksum verification
  sans-io  tier-1 source contains no ambient clock, entropy, or I/O access
  license  exact Apache-2.0 OR MIT license and both release license files
  dco      author Signed-off-by trailers after the documented main baseline
  ci       every check below, plus fmt --check, clippy -D warnings, tests, and
           cargo deny check (licenses, bans incl. duplicate versions, advisories
           incl. yanked crates, sources); reports what the tests left unproven
           in this build (PostgreSQL skipped under RTK_ALLOW_SKIP_PG=1)
  tiers    crate tier order (docs/ARCHITECTURE.md §2)
  unsafe   #![forbid(unsafe_code)] in every crate except rtk-ffi
  deps     every [workspace.dependencies] entry has a complete docs/DEPENDENCIES.md
           section; members take external crates only from the root, whose entries
           they use set default-features = false
  secrets  no tracked file holds a secret-shaped literal (token formats hosted
           scanners flag, PEM private keys)
  minimal  rtkd --no-default-features builds and carries no optional surface";

type Step = Result<(), String>;

/// Packages whose optional features carry their own tests (adapters, engines, protocol
/// surfaces), which the default workspace run never compiles; ci also lints and tests them with
/// every feature on.
const ALL_FEATURES_PACKAGES: &[&str] = &[
    "rtk-adapters",
    "rtk-calls",
    "rtk-crypto",
    "rtk-custodian",
    "rtk-net",
    "rtk-store",
    "rtk-wasm",
    "rtkd-core",
];

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let result = match (args.next().as_deref(), args.next()) {
        (Some("ci"), None) => ci(),
        (Some("tiers"), None) => check_tiers(),
        (Some("unsafe"), None) => check_unsafe(),
        (Some("deps"), None) => check_deps(),
        (Some("secrets"), None) => check_secrets(),
        (Some("minimal"), None) => check_minimal(),
        (Some("license"), None) => check_license(),
        (Some("dco"), None) => check_dco(),
        (Some("sans-io"), None) => check_sans_io(),
        (Some("auditable"), None) => check_auditable().map(|_| ()),
        (Some("vendor"), None) => supply::vendor(&workspace::root()),
        (Some("vet"), None) => supply::vet(&supply::cargo_path(), &workspace::root()),
        (Some("inventory"), None) => check_inventory(),
        (Some("src"), None) => check_src(),
        (Some("release-archive"), Some(staging)) => match (args.next(), args.next()) {
            (Some(output), None) => release_archive(&staging, &output),
            _ => Err(USAGE.to_owned()),
        },
        (Some("evidence"), Some(binary)) => {
            match (args.next(), args.next(), args.next(), args.next()) {
                (Some(configuration), Some(results), Some(output), None) => evidence::publish(
                    std::path::Path::new(&binary),
                    &configuration,
                    std::path::Path::new(&results),
                    std::path::Path::new(&output),
                ),
                _ => Err(USAGE.to_owned()),
            }
        }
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
    check_secrets()?;
    check_license()?;
    check_dco()?;
    check_sans_io()?;
    check_src()?;
    supply::tools(&supply::cargo_path(), &workspace::root())?;
    supply::vet(&supply::cargo_path(), &workspace::root())?;
    supply::vendor(&workspace::root())?;
    check_inventory()?;
    cargo(&[
        "deny",
        "--locked",
        "check",
        "licenses",
        "bans",
        "advisories",
        "sources",
    ])?;
    cargo(&[
        "clippy",
        "--locked",
        "--workspace",
        "--all-targets",
        "--",
        "-D",
        "warnings",
    ])?;
    for package in ALL_FEATURES_PACKAGES {
        cargo(&[
            "clippy",
            "--locked",
            "-p",
            package,
            "--all-targets",
            "--all-features",
            "--",
            "-D",
            "warnings",
        ])?;
    }
    check_minimal()?;
    let binaries = check_auditable()?;
    let results = fresh_results_dir()?;
    let configuration = format!(
        "release;all-features;{}-{}",
        std::env::consts::ARCH,
        std::env::consts::OS
    );
    let builds = results.join("builds.json");
    let mut contexts = std::collections::BTreeMap::new();
    for binary in &binaries {
        let name = binary
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("non UTF-8 binary name")?;
        let result_dir = results.join(name);
        std::fs::create_dir(&result_dir).map_err(|e| e.to_string())?;
        contexts.insert(name, serde_json::json!({
            "build_hash": rtk_crypto::sha256(&std::fs::read(binary).map_err(|e| e.to_string())?),
            "configuration": configuration,
            "results_dir": result_dir,
        }));
    }
    std::fs::write(
        &builds,
        serde_json::to_vec_pretty(&contexts).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let env = [
        (results::RESULTS_ENV, results.as_os_str()),
        ("RTK_EVIDENCE_BUILDS", builds.as_os_str()),
    ];
    let mut test_result = cargo_with(&["test", "--locked", "--workspace"], &env);
    for package in ALL_FEATURES_PACKAGES {
        if test_result.is_err() {
            break;
        }
        test_result = cargo_with(&["test", "--locked", "-p", package, "--all-features"], &env);
    }
    // Publish failed/skipped results too. A cargo-test summary is never promoted to
    // per-capability coverage: collectors emit explicit, build-bound EvidenceRun artifacts.
    for binary in &binaries {
        let name = binary
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("non UTF-8 binary name")?;
        let dir = results.join(name);
        if results.join(results::POSTGRES_SKIPPED).is_file() {
            std::fs::copy(
                results.join(results::POSTGRES_SKIPPED),
                dir.join(results::POSTGRES_SKIPPED),
            )
            .map_err(|e| e.to_string())?;
        }
        evidence::publish(
            binary,
            &configuration,
            &dir,
            &results.join(format!("{name}-evidence.json")),
        )?;
    }
    test_result?;
    let unproven = results::unproven(&results)?;
    if unproven.is_empty() {
        println!("xtask ci: every check passed");
    } else {
        for line in &unproven {
            println!("xtask ci: {line}");
        }
        println!("xtask ci: every check passed, with the build unproven where listed above");
    }
    Ok(())
}

/// An empty `xtask-results` directory in the Cargo target directory, for this run's tests.
fn fresh_results_dir() -> Result<PathBuf, String> {
    let target = match std::env::var_os("CARGO_TARGET_DIR") {
        Some(dir) => workspace::root().join(dir),
        None => workspace::root().join("target"),
    };
    let dir = target.join("xtask-results");
    match std::fs::remove_dir_all(&dir) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(format!("cannot clear {}: {e}", dir.display())),
    }
    std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    Ok(dir)
}

fn check_tiers() -> Step {
    report("tiers", tiers::check(&workspace::packages()?))
}

fn check_license() -> Step {
    report(
        "license",
        license::check(&workspace::root(), &workspace::packages()?)?,
    )
}

fn release_archive(staging: &str, output: &str) -> Step {
    supply::vendor_into(
        &workspace::root(),
        &std::path::Path::new(staging).join("vendor"),
    )?;
    license::archive(
        &workspace::root(),
        &workspace::packages()?,
        std::path::Path::new(staging),
        std::path::Path::new(output),
    )
}

fn check_dco() -> Step {
    report("dco", license::dco(&workspace::root(), license::DCO_START)?)
}

fn check_sans_io() -> Step {
    report("sans-io", sans_io::check(&workspace::packages()?)?)
}

fn check_auditable() -> Result<Vec<PathBuf>, String> {
    let binaries = supply::auditable(
        &supply::cargo_path(),
        &workspace::root(),
        &workspace::root().join("target/xtask-auditable"),
    )?;
    println!("xtask auditable: audited {} binaries", binaries.len());
    Ok(binaries)
}

fn check_inventory() -> Step {
    let inventory = inventory::collect(&workspace::root())?;
    let dir = workspace::root().join("target/xtask-supply");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    std::fs::write(
        dir.join("inventory.json"),
        serde_json::to_vec_pretty(&inventory).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    println!("xtask inventory: {}", dir.join("inventory.json").display());
    Ok(())
}

fn check_src() -> Step {
    let root = workspace::root();
    report(
        "src",
        provenance::workspace(&root, &inventory::metadata(&root)?)?,
    )
}

fn check_unsafe() -> Step {
    report("unsafe", forbid_unsafe::check(&workspace::packages()?))
}

fn check_deps() -> Step {
    report(
        "deps",
        deps::check_workspace(&workspace::root(), &workspace::packages()?)?,
    )
}

fn check_secrets() -> Step {
    report("secrets", secrets::check(&workspace::root())?)
}

fn check_minimal() -> Step {
    cargo(&[
        "build",
        "--locked",
        "--package",
        "rtkd",
        "--no-default-features",
    ])?;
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
    cargo_with(args, &[])
}

fn cargo_with(args: &[&str], env: &[(&str, &OsStr)]) -> Step {
    println!("xtask: cargo {}", args.join(" "));
    let status = workspace::cargo()
        .args(args)
        .envs(env.iter().copied())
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
