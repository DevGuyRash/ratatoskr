//! `cargo xtask <command>`: workspace, supply-chain and evidence gates (see the library docs).
#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::process::ExitCode;

use xtask::ci::{ALL_FEATURES_PACKAGES, Part, Share};
use xtask::{
    ci, claims, contracts, deps, evidence, forbid_unsafe, fuzz, installer, inventory, layouts,
    license, minimal, notices, package, provenance, reproduce, results, sans_io, secrets, supply,
    tiers, workspace,
};

const USAGE: &str = "usage: cargo xtask <command>

commands:
  vet        frozen cargo-vet using only the committed xtask/supply-chain store
  package <programs-dir> <output-dir> [<channels-dir>]
           the platform packages of every component, with the complete notice set
  installer <package.tar.gz> <output-dir>
           the installer that macOS or Windows opens, from a package made there
  reproduce <programs-dir>
           rebuild HEAD elsewhere and compare every shipped program with <programs-dir>
  notices <output-dir>
           the license and notice set of the locked dependency tree
  release-archive <staging-dir> <output.tar>
           the source archive: vendored dependency sources and the complete notice set
  evidence <binary> <configuration> <results-dir> <output.json>
           derive and sign the complete capability manifest from actual .rce results
  vetting <cargo-metadata.json> <record.json>
           check a component record against the resolved release features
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
  ci parts        the parts of ci for machines that run side by side, as JSON
  ci release      run the whole check and require the provider and capability evidence runs
  ci <part>       run one of them; its results go to xtask-results in the target directory
  ci verdict <results-dir>
           judge the results of all of them, one directory for each
  logging  refuse subscribers and events of other libraries, inventory development details
  tiers    crate tier order (docs/ARCHITECTURE.md §2)
  unsafe   #![forbid(unsafe_code)] in every crate except rtk-ffi
  deps     every [workspace.dependencies] entry has a complete docs/DEPENDENCIES.md
           section; members take external crates only from the root, whose entries
           they use set default-features = false
  secrets  no tracked file holds a secret-shaped literal (token formats hosted
           scanners flag, PEM private keys)
  contracts [commit]  check operation revisions against main or a specified commit
  layouts  what the last release stored or signed is still read: no type changed its encoding
  minimal  rtkd --no-default-features builds and carries no optional surface
  fuzz [<target> [<minutes>]]
           list the parser targets, or run a campaign with coverage feedback against one
           (cargo-afl required; docs/FUZZING.md)";

type Step = Result<(), String>;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let result = match (args.next().as_deref(), args.next()) {
        (Some("ci"), None) => run_ci(),
        (Some("ci"), Some(what)) => match (what.as_str(), args.next(), args.next()) {
            ("release", None, None) => run_ci().and_then(|()| {
                evidence::require_release_runs(
                    &workspace::target_dir(&workspace::root()).join("xtask-results"),
                    std::env::consts::OS,
                )
            }),
            ("parts", None, None) => list_parts(),
            ("verdict", Some(from), None) => verdict(from.as_ref()),
            (name, None, None) => run_part(name),
            _ => Err(USAGE.to_owned()),
        },
        (Some("logging"), None) => check_logging(),
        (Some("tiers"), None) => check_tiers(),
        (Some("unsafe"), None) => check_unsafe(),
        (Some("deps"), None) => check_deps(),
        (Some("secrets"), None) => check_secrets(),
        (Some("minimal"), None) => check_minimal(),
        (Some("fuzz"), target) => match (args.next(), args.next()) {
            (minutes, None) => fuzz::run(target.as_deref(), minutes.as_deref()),
            _ => Err(USAGE.to_owned()),
        },
        (Some("license"), None) => check_license(),
        (Some("dco"), Some(baseline)) if args.next().is_none() => check_dco(&baseline),
        (Some("sans-io"), None) => check_sans_io(),
        (Some("contracts"), base) if args.next().is_none() => check_contracts(base.as_deref()),
        (Some("layouts"), None) => check_layouts(),
        (Some("auditable"), None) => auditable(&package::programs()).map(|_| ()),
        (Some("run-program"), Some(names)) => run_program(names.as_ref(), args),
        (Some("vendor"), None) => supply::vendor(&workspace::root()),
        (Some("vet"), None) => supply::vet(&supply::cargo_path(), &workspace::root()),
        (Some("inventory"), None) => check_inventory(),
        (Some("vetting"), Some(graph)) => match (args.next(), args.next()) {
            (Some(record), None) => {
                provenance::vetting(std::path::Path::new(&graph), std::path::Path::new(&record))
            }
            _ => Err(USAGE.to_owned()),
        },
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
        (Some("installer"), Some(package)) => match (args.next(), args.next()) {
            (Some(output), None) => inventory::metadata(&workspace::root())
                .and_then(|graph| installer::make(&graph, package.as_ref(), output.as_ref()))
                .map(|made| println!("{}", made.display())),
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

fn run_ci() -> Step {
    let results = fresh_results_dir()?;
    let parts = ci::whole();
    let mut failures = Vec::new();
    for part in &parts {
        if let Err(failure) = ci::record(*part, &results, || run(*part, &results)) {
            // Builds and tests take hours; what is wrong with the sources comes first. After a
            // blocked release the tests still run: they diagnose regressions all the same.
            match part {
                Part::Gates | Part::Lint(_) => return Err(failure),
                Part::Programs(_) => {
                    eprintln!("xtask ci: release blocked ({failure}), continuing with tests");
                }
                Part::Tests(_) | Part::Installed | Part::AllFeatures(_) => {}
            }
            failures.push(failure);
        }
    }
    conclude(&parts, &results, failures)
}

fn list_parts() -> Step {
    let names: Vec<String> = ci::shared().iter().map(Part::to_string).collect();
    println!(
        "{}",
        serde_json::to_string(&names).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn run_part(name: &str) -> Step {
    let part = ci::shared()
        .into_iter()
        .find(|part| part.to_string() == name)
        .ok_or_else(|| format!("ci has no part {name}; `cargo xtask ci parts` lists them"))?;
    let results = fresh_results_dir()?;
    ci::record(part, &results, || run(part, &results))
}

fn verdict(from: &std::path::Path) -> Step {
    let results = fresh_results_dir()?;
    ci::collect(from, &results)?;
    conclude(&ci::shared(), &results, Vec::new())
}

fn run(part: Part, results: &std::path::Path) -> Step {
    match part {
        Part::Gates => {
            let outcome = gates();
            // The inventory travels with the results, whatever became of the gates.
            let inventory = "inventory.json";
            let written = supply_dir().join(inventory);
            if written.is_file() {
                std::fs::copy(&written, results.join(inventory))
                    .map_err(|e| format!("cannot keep {}: {e}", written.display()))?;
            }
            outcome
        }
        Part::Lint(share) => lint(share),
        Part::Programs(share) => build_programs(share, results),
        Part::Tests(_) | Part::Installed | Part::AllFeatures(_) => run_tests(part, results),
    }
}

/// Every gate runs, so that one report has all that is wrong.
fn gates() -> Step {
    let gates: [fn() -> Step; 18] = [
        || cargo(&["fmt", "--all", "--", "--check"]),
        check_tiers,
        check_logging,
        check_unsafe,
        check_deps,
        check_secrets,
        check_license,
        check_dco_ci,
        check_sans_io,
        check_layouts,
        || check_contracts(None),
        check_src,
        check_minimal_identity,
        || supply::tools(&supply::cargo_path(), &workspace::root()),
        || supply::vet(&supply::cargo_path(), &workspace::root()),
        || supply::vendor(&workspace::root()),
        check_inventory,
        check_minimal,
    ];
    all(gates.iter().map(|gate| gate()))
}

fn all(steps: impl Iterator<Item = Step>) -> Step {
    let failures: Vec<String> = steps
        .filter_map(Result::err)
        .inspect(|failure| eprintln!("{failure}"))
        .collect();
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("\n"))
    }
}

fn check_minimal_identity() -> Step {
    // Select the no-OpenPGP behavioral target explicitly; the other identity integration
    // targets require the optional parser and are outside this minimal-build check.
    let selection = [
        "--locked",
        "-p",
        "rtk-identity",
        "--no-default-features",
        "--test",
        "minimal",
    ];
    cargo(&[&["test"], &selection[..]].concat())?;
    cargo(&[&["clippy"], &selection[..], &["--", "-D", "warnings"]].concat())
}

/// Goes on after the first finding, so that one run lists every warning; any of them fails it.
fn lint(share: Share) -> Step {
    let mut selections = vec![vec!["--workspace"]];
    selections.extend(
        ALL_FEATURES_PACKAGES
            .iter()
            .map(|package| vec!["-p", package, "--all-features"]),
    );
    all(share.of(selections).into_iter().map(|selection| {
        let warnings = ["--config", "build.warnings=\"deny\""];
        let all_targets = ["--all-targets", "--keep-going"];
        cargo(
            &[
                &["clippy", "--locked"],
                &selection[..],
                &all_targets,
                &warnings,
            ]
            .concat(),
        )
    }))
}

/// Never builds release artifacts after a deny failure. The audited programs go into the results,
/// because the verdict binds the evidence to them.
fn build_programs(share: Share, results: &std::path::Path) -> Step {
    cargo(&[
        "deny",
        "--locked",
        "check",
        "licenses",
        "bans",
        "advisories",
        "sources",
    ])?;
    let kept = results.join("binaries");
    std::fs::create_dir_all(&kept).map_err(|e| e.to_string())?;
    for binary in auditable(&share.of(package::programs()))? {
        let name = binary.file_name().ok_or("an audited program has no name")?;
        std::fs::copy(&binary, kept.join(name))
            .map_err(|e| format!("cannot keep {}: {e}", binary.display()))?;
    }
    Ok(())
}

fn run_tests(part: Part, results: &std::path::Path) -> Step {
    // A copy, because the tests build this program again and replace it.
    let runner = workspace::target_dir(&workspace::root())
        .join(format!("xtask-runner{}", std::env::consts::EXE_SUFFIX));
    let own = std::env::current_exe().map_err(|e| e.to_string())?;
    std::fs::copy(own, &runner).map_err(|e| format!("cannot copy the test runner: {e}"))?;
    ci::run_tests(part, results, &runner)
}

/// Judge what every part left, and publish the evidence of the audited programs.
fn conclude(parts: &[Part], results: &std::path::Path, failures: Vec<String>) -> Step {
    let judged = ci::judge(parts, &ci::programs()?, &ci::commit()?, results).map_err(|problems| {
        failures
            .into_iter()
            .chain([problems])
            .collect::<Vec<_>>()
            .join("\n")
    });
    let agents = format!(
        "workspace-tests;{}-{}",
        std::env::consts::ARCH,
        std::env::consts::OS
    );
    let judged = evidence::reach::publish_after(results, &agents, judged);
    let mut binaries = Vec::new();
    for program in package::programs() {
        let binary = results.join("binaries").join(program.file_name());
        if !binary.is_file() {
            let missing = format!("{} was not built and audited", program.name);
            return Err(judged.err().unwrap_or(missing));
        }
        binaries.push(binary);
    }
    let configuration = evidence::release_envelope();
    // Only the capability-bound cases actually run can contribute implementation evidence.
    // Publish backend gaps even after failed tests, preserving the primary test error.
    evidence::publish_builds(&binaries, &configuration, results, judged)?;
    let metadata = inventory::metadata(&workspace::root())?;
    evidence::components::publish(&metadata, &binaries, results)?;
    report(
        "claims",
        claims::check_published(&workspace::root(), results, &binaries)?,
    )?;
    let unproven = results::unproven(results)?;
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

fn check_logging() -> Step {
    report("logging", xtask::logging::check(&workspace::root())?)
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
    // The bindings are generated from the registry and kept nowhere (§17.5, "Library").
    let bindings = tempfile::tempdir().map_err(|e| e.to_string())?;
    let directory = bindings
        .path()
        .to_str()
        .ok_or("a temporary path is no UTF-8")?;
    cargo(&[
        "run",
        "--locked",
        "--package",
        "rtk-ffi",
        "--example",
        "bindings",
        "--",
        directory,
    ])?;
    let made = package::all(
        &root,
        &inventory::metadata(&root)?,
        package::COMPONENTS,
        programs.as_ref(),
        bindings.path(),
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

fn check_contracts(base: Option<&str>) -> Step {
    let default = if std::env::var_os("GITHUB_ACTIONS").is_some() {
        "refs/remotes/origin/main"
    } else {
        "refs/heads/main"
    };
    report(
        "contracts",
        contracts::check(&workspace::root(), base.unwrap_or(default))?,
    )
}

fn check_layouts() -> Step {
    report("layouts", layouts::check(&workspace::root())?)
}

fn auditable(programs: &[&package::Program]) -> Result<Vec<PathBuf>, String> {
    let binaries = supply::auditable(
        &supply::cargo_path(),
        &workspace::root(),
        &workspace::target_dir(&workspace::root()).join("xtask-auditable"),
        programs,
    )?;
    println!("xtask auditable: audited {} binaries", binaries.len());
    Ok(binaries)
}

fn supply_dir() -> PathBuf {
    workspace::target_dir(&workspace::root()).join("xtask-supply")
}

fn check_inventory() -> Step {
    let inventory = inventory::collect(&workspace::root())?;
    if let Some(reason) = inventory.absent.get("INV-8") {
        println!("xtask inventory: {reason}");
    }
    let dir = supply_dir();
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

/// Cargo's runner for the test programs of [`run_tests`].
fn run_program(names: &std::path::Path, mut arguments: impl Iterator<Item = String>) -> Step {
    let directory = arguments.next().ok_or(USAGE)?;
    let program = arguments.next().ok_or(USAGE)?;
    let arguments: Vec<String> = arguments.collect();
    std::process::exit(ci::run_program(
        names,
        directory.as_ref(),
        &program,
        &arguments,
    )?)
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
