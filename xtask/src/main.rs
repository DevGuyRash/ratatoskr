//! `cargo xtask <command>`: workspace, supply-chain and evidence gates (see the library docs).
#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::process::ExitCode;

use xtask::{
    claims, deps, evidence, forbid_unsafe, inventory, license, minimal, notices, package,
    provenance, reproduce, results, sans_io, secrets, supply, tiers, workspace,
};

const USAGE: &str = "usage: cargo xtask <command>

commands:
  vet        frozen cargo-vet using only the committed xtask/supply-chain store
  package <programs-dir> <output-dir> [<channels-dir>]
           the platform packages of every component, with the complete notice set
  reproduce <programs-dir>
           rebuild HEAD elsewhere and compare every shipped program with <programs-dir>
  notices <output-dir>
           the license and notice set of the locked dependency tree
  release-archive <staging-dir> <output.tar>
           the source archive: vendored dependency sources and the complete notice set
  evidence <binary> <configuration> <results-dir> <output.json>
           derive and sign the complete capability manifest from actual .rce results
  src        all 31 security component decisions and adopted provider boundaries
  inventory  generate INV-1..INV-8 with a PostgreSQL 17+ configuration probe
  auditable  build and audit every shipped program, offline (tools required)
  vendor     offline cargo vendor and complete file/package checksum verification
  sans-io  tier-1 dependencies/source and service machines have no ambient effects
  license  exact Apache-2.0 OR MIT license, both license files, and a license text for
           every locked dependency
  dco <baseline>  check author Signed-off-by trailers after an explicit baseline
  ci       workspace gates, DCO, fmt --check, clippy -D warnings, tests, and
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
    "rtk-bridges",
    "rtk-broker",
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
        (Some("dco"), Some(baseline)) if args.next().is_none() => check_dco(&baseline),
        (Some("sans-io"), None) => check_sans_io(),
        (Some("auditable"), None) => check_auditable().map(|_| ()),
        (Some("vendor"), None) => supply::vendor(&workspace::root()),
        (Some("vet"), None) => supply::vet(&supply::cargo_path(), &workspace::root()),
        (Some("inventory"), None) => check_inventory(),
        (Some("src"), None) => check_src(),
        (Some("notices"), Some(output)) if args.next().is_none() => {
            let root = workspace::root();
            inventory::metadata(&root)
                .and_then(|metadata| notices::write(&root, &metadata, output.as_ref()))
        }
        (Some("reproduce"), Some(programs)) if args.next().is_none() => {
            reproduce::check(&workspace::root(), programs.as_ref())
                .and_then(|differences| report("reproduce", differences))
        }
        (Some("package"), Some(programs)) => match (args.next(), args.next(), args.next()) {
            (Some(output), channels, None) => release_packages(&programs, &output, channels),
            _ => Err(USAGE.to_owned()),
        },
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
    check_dco_ci()?;
    check_sans_io()?;
    check_src()?;
    // Select the no-OpenPGP behavioral target explicitly; the other identity integration
    // targets require the optional parser and are outside this minimal-build check.
    cargo(&[
        "test",
        "--locked",
        "-p",
        "rtk-identity",
        "--no-default-features",
        "--test",
        "minimal",
    ])?;
    cargo(&[
        "clippy",
        "--locked",
        "-p",
        "rtk-identity",
        "--no-default-features",
        "--test",
        "minimal",
        "--",
        "-D",
        "warnings",
    ])?;
    supply::tools(&supply::cargo_path(), &workspace::root())?;
    supply::vet(&supply::cargo_path(), &workspace::root())?;
    supply::vendor(&workspace::root())?;
    check_inventory()?;
    let deny = cargo(&[
        "deny",
        "--locked",
        "check",
        "licenses",
        "bans",
        "advisories",
        "sources",
    ]);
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
    // Tests still diagnose regressions on a blocked dependency graph. Never build
    // release artifacts after a deny failure or sign evidence for an unaudited build.
    let binaries = deny.and_then(|()| check_auditable());
    if let Err(reason) = &binaries {
        eprintln!("xtask ci: release blocked ({reason}), continuing with tests");
    }
    let results = fresh_results_dir()?;
    let configuration = format!(
        "release;{}-{}",
        std::env::consts::ARCH,
        std::env::consts::OS
    );
    let mut test_result = evidence::run_tests(
        &["test", "--locked", "--workspace"],
        &results,
        "default-features",
    );
    for package in ALL_FEATURES_PACKAGES {
        if test_result.is_err() {
            break;
        }
        test_result = evidence::run_tests(
            &["test", "--locked", "-p", package, "--all-features"],
            &results,
            "all-features",
        );
    }
    // Only the capability-bound cases actually run can contribute implementation evidence.
    // Publish backend gaps even after failed tests, preserving the primary test error.
    let binaries = binaries.map_err(|reason| match &test_result {
        Ok(()) => reason,
        Err(tests) => format!("{reason}\n{tests}"),
    })?;
    evidence::publish_builds(&binaries, &configuration, &results, test_result)?;
    report(
        "claims",
        claims::check_published(&workspace::root(), &results, &binaries)?,
    )?;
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
    let target = workspace::target_dir(&workspace::root());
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
    )?;
    notices::render(
        &inventory::metadata(&workspace::root())?,
        &workspace::root().join("xtask/notices"),
    )
    .map(|_| ())
}

fn release_packages(programs: &str, output: &str, channels: Option<String>) -> Step {
    let root = workspace::root();
    if channels.is_none() {
        println!("xtask package: no channels given, so these packages pin no release channel");
    }
    let made = package::all(
        &root,
        &inventory::metadata(&root)?,
        package::COMPONENTS,
        programs.as_ref(),
        channels.as_deref().map(std::path::Path::new),
        output.as_ref(),
    )?;
    println!("commit {}", made.provenance.commit);
    for package in made.packages {
        println!("{}  {}  {}", package.sha256, package.version, package.file);
    }
    Ok(())
}

fn release_archive(staging: &str, output: &str) -> Step {
    let root = workspace::root();
    let staging = std::path::Path::new(staging);
    supply::vendor_into(&root, &staging.join("vendor"))?;
    notices::write(&root, &inventory::metadata(&root)?, staging)?;
    license::archive(
        &root,
        &workspace::packages()?,
        staging,
        std::path::Path::new(output),
    )
}

fn check_dco(baseline: &str) -> Step {
    report("dco", license::dco(&workspace::root(), baseline)?)
}

fn check_dco_ci() -> Step {
    let path = workspace::root().join("xtask/dco-baseline");
    let baseline = std::fs::read_to_string(&path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let baseline = baseline.trim();
    if baseline.is_empty() || baseline.chars().any(char::is_whitespace) {
        return Err(format!(
            "{} must contain one nonempty Git baseline revision",
            path.display()
        ));
    }
    check_dco(baseline)
}

fn check_sans_io() -> Step {
    report("sans-io", sans_io::check(&workspace::packages()?)?)
}

fn check_auditable() -> Result<Vec<PathBuf>, String> {
    let binaries = supply::auditable(
        &supply::cargo_path(),
        &workspace::root(),
        &workspace::target_dir(&workspace::root()).join("xtask-auditable"),
        &package::programs(),
    )?;
    println!("xtask auditable: audited {} binaries", binaries.len());
    Ok(binaries)
}

fn check_inventory() -> Step {
    let inventory = inventory::collect(&workspace::root())?;
    if let Some(reason) = inventory.absent.get("INV-8") {
        println!("xtask inventory: {reason}");
    }
    let dir = workspace::target_dir(&workspace::root()).join("xtask-supply");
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
