//! The parts of `cargo xtask ci`, which machines can run side by side, and the verdict over them.
//!
//! There is one definition of the check. `cargo xtask ci` runs every part of [`whole`] here and
//! then judges what they left; `.github/workflows/ci.yml` asks for [`shared`], runs each part on a
//! machine of its own and judges the collected results with the same [`judge`]. A part writes what
//! it did into the results directory: `parts/<part>.json`, and for each test program
//! `programs/<program>.json` with its output beside it in `programs/<program>.log`.
//!
//! [`programs`] lists what must run from the manifests, not from what ran, so a test program that
//! no part runs, or that never finished, fails the verdict.

use crate::workspace;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::time::{Duration, Instant};

/// Packages whose optional features carry their own tests (adapters, engines, protocol
/// surfaces), which the default workspace run never compiles; ci also lints and tests them with
/// every feature on.
pub const ALL_FEATURES_PACKAGES: &[&str] = &[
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

/// The test program that installs the services in virtual machines, by its id. It is a part of its
/// own, so that it can run where virtual machines start fast enough inside others.
const INSTALLED: &str = "rtk-e2e.test.system_install";

/// One of `of` equal shares, counted from 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Share {
    pub number: usize,
    pub of: usize,
}
impl Share {
    pub const ALL: Self = Self { number: 1, of: 1 };

    /// This share of a list whose neighbors cost about the same.
    pub fn of<T>(self, items: impl IntoIterator<Item = T>) -> Vec<T> {
        items
            .into_iter()
            .enumerate()
            .filter(|(index, _)| index % self.of == self.number - 1)
            .map(|(_, item)| item)
            .collect()
    }
}

/// Something `cargo xtask ci` checks that needs nothing from another part.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    /// Formatting, the workspace and supply gates, and the minimal builds.
    Gates,
    /// Clippy over the workspace, and over each of [`ALL_FEATURES_PACKAGES`] with every feature.
    Lint(Share),
    /// `cargo deny`, then the auditable build of the shipped programs.
    Programs(Share),
    /// Test programs with the features of the whole workspace, without [`Part::Installed`].
    Tests(Share),
    /// The services installed in a virtual machine.
    Installed,
    /// Test programs of [`ALL_FEATURES_PACKAGES`], each package with every feature.
    AllFeatures(Share),
}

/// Every part, for one machine.
pub fn whole() -> Vec<Part> {
    vec![
        Part::Gates,
        Part::Lint(Share::ALL),
        Part::Programs(Share::ALL),
        Part::Tests(Share::ALL),
        Part::Installed,
        Part::AllFeatures(Share::ALL),
    ]
}

/// Every part, for machines that run side by side. GitHub runs twenty jobs at once.
pub fn shared() -> Vec<Part> {
    let mut parts = vec![Part::Gates, Part::Installed];
    for (kind, of) in [
        (Part::Lint as fn(Share) -> Part, 2),
        (Part::Programs, 3),
        (Part::Tests, 15),
        (Part::AllFeatures, 5),
    ] {
        parts.extend((1..=of).map(|number| kind(Share { number, of })));
    }
    parts
}

impl std::fmt::Display for Part {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (name, share) = match self {
            Self::Gates => return f.write_str("gates"),
            Self::Installed => return f.write_str("installed"),
            Self::Lint(share) => ("lint", share),
            Self::Programs(share) => ("programs", share),
            Self::Tests(share) => ("tests", share),
            Self::AllFeatures(share) => ("all-features", share),
        };
        write!(f, "{name}-{}-of-{}", share.number, share.of)
    }
}

/// The features a test program is built with, as `cargo xtask ci` selects them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Features {
    /// The whole workspace is selected, which unifies its members' features.
    Workspace,
    /// The package alone is selected, with every feature on.
    All,
}

/// A test program: one executable that `cargo test` runs, or the examples in a library's
/// documentation.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Program {
    pub package: String,
    /// `lib`, `bin`, `example`, `test` or `doc`, as in Cargo's selection flags.
    pub kind: String,
    pub name: String,
    pub features: Features,
}
impl Program {
    /// Its file name in the results directory.
    pub fn id(&self) -> String {
        let suffix = match self.features {
            Features::Workspace => "",
            Features::All => ".all-features",
        };
        format!("{}.{}.{}{suffix}", self.package, self.kind, self.name)
    }

    /// The flags that select it. Libraries have none by name, and documentation runs alone.
    fn selection(&self) -> Vec<String> {
        match self.kind.as_str() {
            "lib" | "doc" => vec![format!("--{}", self.kind)],
            kind => vec![format!("--{kind}"), self.name.clone()],
        }
    }
}

/// What became of a test program.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Outcome {
    Passed,
    Skipped,
    Failed,
    /// It started, and the machine stopped before it ended.
    Unfinished,
    /// It ran longer than `RTK_CI_PROGRAM_MINUTES`.
    TimedOut,
    DidNotCompile,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Record {
    pub program: Program,
    pub outcome: Outcome,
    pub seconds: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PartRecord {
    pub part: String,
    pub commit: String,
    pub seconds: u64,
    /// Why it failed.
    pub failure: Option<String>,
}

fn json(command: &mut Command) -> Result<Vec<u8>, String> {
    crate::supply::run(command).map(|output| output.stdout)
}

/// Every test program that must run, from the manifests. A target that neither feature selection
/// can build is an error: nothing would ever run it.
pub fn programs() -> Result<Vec<Program>, String> {
    let metadata: Value = serde_json::from_slice(&json(workspace::cargo().args([
        "metadata",
        "--locked",
        "--no-deps",
        "--format-version",
        "1",
    ]))?)
    .map_err(|e| format!("cargo metadata: {e}"))?;
    let tree = json(workspace::cargo().args([
        "tree",
        "--locked",
        "--workspace",
        "--edges",
        "normal,build,dev",
        "--depth",
        "0",
        "--prefix",
        "none",
        "--format",
        "{p}|{f}",
    ]))?;
    select(&metadata, &String::from_utf8_lossy(&tree))
}

/// [`programs`] from `cargo metadata --no-deps` and the features that `cargo tree --workspace`
/// resolved for each member (lines `name vX (…)|features`).
pub fn select(metadata: &Value, tree: &str) -> Result<Vec<Program>, String> {
    let resolved: BTreeMap<&str, BTreeSet<&str>> = tree
        .lines()
        .filter_map(|line| {
            let (package, features) = line.split_once('|')?;
            let features = features.trim_end_matches("(*)").trim();
            Some((package.split(' ').next()?, features.split(',').collect()))
        })
        .collect();
    let list = |value: &Value| value.as_array().cloned().unwrap_or_default();
    let mut programs = Vec::new();
    let mut problems = Vec::new();
    let mut gated = BTreeSet::new();
    for package in list(&metadata["packages"]) {
        let package_name = package["name"].as_str().ok_or("a package has no name")?;
        for target in list(&package["targets"]) {
            let name = target["name"].as_str().ok_or("a target has no name")?;
            let kinds = list(&target["kind"]);
            let kind = match kinds.first().and_then(Value::as_str) {
                Some(kind @ ("bin" | "example" | "test")) => kind,
                Some("custom-build" | "bench") => continue,
                _ => "lib",
            };
            let required = list(&target["required-features"]);
            let in_workspace = resolved.get(package_name).is_some_and(|features| {
                required
                    .iter()
                    .all(|f| f.as_str().is_some_and(|f| features.contains(f)))
            });
            let mut chosen = Vec::new();
            if in_workspace {
                chosen.push(Features::Workspace);
            }
            if ALL_FEATURES_PACKAGES.contains(&package_name) {
                chosen.push(Features::All);
            }
            if !in_workspace && target["test"] == true {
                gated.insert((kind.to_owned(), name.to_owned()));
            }
            for (enabled, kind) in [("test", kind), ("doctest", "doc")] {
                if target[enabled] != true {
                    continue;
                }
                if chosen.is_empty() {
                    problems.push(format!(
                        "{package_name} {kind} {name}: no part of ci builds it with {required:?}; \
                         add the package to ALL_FEATURES_PACKAGES"
                    ));
                }
                programs.extend(chosen.iter().map(|features| Program {
                    package: package_name.to_owned(),
                    kind: kind.to_owned(),
                    name: name.to_owned(),
                    features: *features,
                }));
            }
        }
    }
    // Cargo selects by name in every package, and stops when one of them lacks the features.
    for program in programs
        .iter()
        .filter(|p| p.features == Features::Workspace)
    {
        if gated.contains(&(program.kind.clone(), program.name.clone())) {
            problems.push(format!(
                "{}: another package has a {} of this name that needs features the workspace \
                 build does not turn on; rename one of them",
                program.id(),
                program.kind
            ));
        }
    }
    if problems.is_empty() {
        programs.sort();
        Ok(programs)
    } else {
        Err(problems.join("\n"))
    }
}

/// One `cargo test` invocation: the selection of packages and features, and the programs in it.
#[derive(Clone, Debug)]
pub struct Batch {
    pub arguments: Vec<String>,
    pub programs: Vec<Program>,
}
impl Batch {
    pub fn is_documentation(&self) -> bool {
        self.programs.first().is_some_and(|p| p.kind == "doc")
    }

    /// The whole command line after `cargo`.
    pub fn command(&self) -> Vec<String> {
        let mut command = self.arguments.clone();
        let selections: BTreeSet<_> = self.programs.iter().map(Program::selection).collect();
        command.extend(selections.into_iter().flatten());
        command
    }
}

/// How much work a program is beside the others: `xtask/ci-seconds.toml` has what each took on a
/// GitHub machine, by its id, and an unknown one counts as the median.
fn weights(root: &Path) -> Result<BTreeMap<String, u64>, String> {
    let path = root.join("xtask/ci-seconds.toml");
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
}

/// The invocations of one part over `all` test programs.
pub fn part_batches(part: Part, all: &[Program], weights: &BTreeMap<String, u64>) -> Vec<Batch> {
    let (installed, others): (Vec<Program>, Vec<Program>) =
        all.iter().cloned().partition(|p| p.id() == INSTALLED);
    match part {
        Part::Gates | Part::Lint(_) | Part::Programs(_) => Vec::new(),
        Part::Tests(share) => batches(&others, Features::Workspace, share, weights),
        Part::Installed => batches(&installed, Features::Workspace, Share::ALL, weights),
        Part::AllFeatures(share) => batches(&others, Features::All, share, weights),
    }
}

/// The invocations of `share` over the programs with `features`. Cargo selects a test by its name
/// in every selected package, so programs of one name stay together. Neighbors stay together too:
/// they need the same libraries, and each machine builds what it needs itself.
pub fn batches(
    all: &[Program],
    features: Features,
    share: Share,
    weights: &BTreeMap<String, u64>,
) -> Vec<Batch> {
    let mut selections = Vec::<(Vec<String>, Vec<&Program>)>::new();
    let mut places = BTreeMap::new();
    for program in all.iter().filter(|program| program.features == features) {
        let mut key = vec![program.kind.clone()];
        if features == Features::All {
            key.push(program.package.clone());
        }
        key.extend(program.selection());
        let place = *places.entry(key.clone()).or_insert_with(|| {
            selections.push((key, Vec::new()));
            selections.len() - 1
        });
        selections[place].1.push(program);
    }
    let mut known: Vec<u64> = weights.values().copied().collect();
    known.sort_unstable();
    let median = known.get(known.len() / 2).copied().unwrap_or(1).max(1);
    let weight = |programs: &[&Program]| -> u64 {
        programs
            .iter()
            .map(|p| weights.get(&p.id()).copied().unwrap_or(median).max(1))
            .sum()
    };
    let total: u64 = selections
        .iter()
        .map(|(_, programs)| weight(programs))
        .sum();
    let mut before = 0;
    let mut chosen = BTreeMap::<(bool, Option<String>), Vec<Program>>::new();
    for (_, programs) in &selections {
        let own = weight(programs);
        // The share that holds the middle of this selection's stretch of the total.
        let place = (2 * before + own) * share.of as u64 / (2 * total.max(1));
        before += own;
        if place as usize != share.number - 1 {
            continue;
        }
        let first = programs[0];
        let package = (features == Features::All).then(|| first.package.clone());
        chosen
            .entry((first.kind == "doc", package))
            .or_default()
            .extend(programs.iter().map(|program| (*program).clone()));
    }
    chosen
        .into_iter()
        .map(|((_, package), programs)| {
            let mut arguments: Vec<String> = ["test", "--locked", "--no-fail-fast"]
                .map(str::to_owned)
                .to_vec();
            match package {
                Some(package) => {
                    arguments.extend(["-p".to_owned(), package, "--all-features".to_owned()]);
                }
                None => arguments.push("--workspace".to_owned()),
            }
            Batch {
                arguments,
                programs,
            }
        })
        .collect()
}

/// Run `batch`, leaving a record and the output of each of its programs in `results`. Fails when
/// one of them did not pass.
pub fn run_batch(mut batch: Batch, results: &Path, runner: &Path) -> Result<(), String> {
    let directory = results.join("programs");
    std::fs::create_dir_all(&directory).map_err(|e| e.to_string())?;
    if batch.is_documentation() {
        return run_documentation(&batch, &directory);
    }
    let label = match batch.programs.first().map(|p| p.features) {
        Some(Features::Workspace) => "default-features",
        _ => "all-features",
    };
    let staged = tempfile::tempdir_in(results).map_err(|e| e.to_string())?;
    let configuration = format!(
        "target.'cfg(all())'.runner={}",
        serde_json::to_string(&[
            runner.display().to_string(),
            "run-program".to_owned(),
            staged.path().display().to_string(),
            directory.display().to_string(),
        ])
        .map_err(|e| e.to_string())?
    );
    loop {
        let mut unnamed = Ok(());
        let mut broken = BTreeMap::<Program, String>::new();
        let mut arguments = batch.command();
        arguments.extend(["--config".to_owned(), configuration.clone()]);
        let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
        let result =
            crate::evidence::run_tests_observed(&arguments, results, label, &mut |message| {
                let Some(program) = batch.programs.iter().find(|p| describes(message, p)) else {
                    return;
                };
                if message["reason"] == "compiler-artifact" && message["profile"]["test"] == true {
                    // Cargo says this before it runs anything.
                    if let Some(file) = message["executable"].as_str().and_then(file_name) {
                        let known = write_json(&staged.path().join(file), program);
                        unnamed = std::mem::replace(&mut unnamed, Ok(())).and(known);
                    }
                } else if message["message"]["level"] == "error" {
                    broken
                        .entry(program.clone())
                        .or_default()
                        .push_str(message["message"]["rendered"].as_str().unwrap_or_default());
                }
            });
        unnamed?;
        for (program, errors) in &broken {
            save(&directory, program, Outcome::DidNotCompile, 0)?;
            std::fs::write(directory.join(format!("{}.log", program.id())), errors)
                .map_err(|e| e.to_string())?;
        }
        // Cargo runs nothing while one program does not compile. The rest run without it.
        let before = batch.programs.len();
        batch.programs.retain(|p| {
            !broken
                .keys()
                .any(|b| b.kind != "lib" && b.selection() == p.selection())
        });
        if batch.programs.len() == before || batch.programs.is_empty() {
            return result.map_err(|failure| {
                eprintln!("{failure}");
                format!("cargo test over {before} programs ({label}) failed")
            });
        }
        eprintln!("xtask ci: running the rest without what did not compile");
    }
}

fn file_name(path: &str) -> Option<String> {
    Some(Path::new(path).file_name()?.to_str()?.to_owned())
}

/// Whether a Cargo message is about this program. Package ids end in `name@version`, or in
/// `/name#version` when the directory has the package's name.
fn describes(message: &Value, program: &Program) -> bool {
    let target = &message["target"];
    let kind = match target["kind"][0].as_str() {
        Some(kind @ ("bin" | "example" | "test")) => kind,
        Some("custom-build") => return false,
        _ => "lib",
    };
    let package = message["package_id"].as_str().is_some_and(|id| {
        let (path, version) = id.rsplit_once('#').unwrap_or((id, ""));
        match version.split_once('@') {
            Some((name, _)) => name == program.package,
            None => path.rsplit('/').next() == Some(program.package.as_str()),
        }
    });
    package && kind == program.kind && target["name"] == program.name.as_str()
}

/// Cargo runs the documentation of all selected libraries and gives one exit status, so each
/// library's result comes from its own stretch of the output.
fn run_documentation(batch: &Batch, directory: &Path) -> Result<(), String> {
    let log = tempfile::NamedTempFile::new_in(directory).map_err(|e| e.to_string())?;
    let file = log.reopen().map_err(|e| e.to_string())?;
    let command = batch.command();
    println!("xtask: cargo {}", command.join(" "));
    let started = Instant::now();
    let status = workspace::cargo()
        .args(&command)
        .stdout(file.try_clone().map_err(|e| e.to_string())?)
        .stderr(file)
        .status()
        .map_err(|e| format!("cannot run cargo test --doc: {e}"))?;
    let output = std::fs::read(log.path()).map_err(|e| e.to_string())?;
    let output = String::from_utf8_lossy(&output);
    println!("{output}");
    let seconds = started.elapsed().as_secs() / batch.programs.len() as u64;
    for program in &batch.programs {
        if let Some((outcome, section)) = documentation_of(&output, &program.name) {
            save(directory, program, outcome, seconds)?;
            std::fs::write(directory.join(format!("{}.log", program.id())), section)
                .map_err(|e| e.to_string())?;
        }
    }
    if status.success() {
        Ok(())
    } else {
        Err(format!("cargo {} failed ({status})", command.join(" ")))
    }
}

/// What Cargo said about the documentation of `library`, if it got that far.
fn documentation_of(output: &str, library: &str) -> Option<(Outcome, String)> {
    const HEADING: &str = "   Doc-tests ";
    let section: Vec<&str> = output
        .lines()
        .skip_while(|line| line.strip_prefix(HEADING) != Some(library))
        .enumerate()
        .take_while(|(index, line)| *index == 0 || !line.starts_with(HEADING))
        .map(|(_, line)| line)
        .collect();
    section.first()?;
    let section = section.join("\n");
    Some((test_outcome(&section).unwrap_or(Outcome::Failed), section))
}

/// Rustdoc may run several suites. Custom harnesses need not print libtest summaries.
fn test_outcome(output: &str) -> Option<Outcome> {
    let mut outcome = None;
    for result in output
        .lines()
        .filter_map(|line| line.strip_prefix("test result: "))
    {
        let Some(count) = result
            .strip_prefix("ok. ")
            .and_then(|s| s.split_once(" passed;"))
            .and_then(|(n, _)| n.parse::<usize>().ok())
        else {
            return Some(Outcome::Failed);
        };
        if count > 0 {
            outcome = Some(Outcome::Passed);
        } else {
            outcome.get_or_insert(Outcome::Skipped);
        }
    }
    outcome
}

fn save(directory: &Path, program: &Program, outcome: Outcome, seconds: u64) -> Result<(), String> {
    write_json(
        &directory.join(format!("{}.json", program.id())),
        &Record {
            program: program.clone(),
            outcome,
            seconds,
        },
    )
}
fn write_json(path: &Path, value: &impl Serialize) -> Result<(), String> {
    let text = serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?;
    std::fs::write(path, text).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// Cargo's runner for a test program: run it, keep its output and result in `directory`, and end as
/// it ended. A file named like the executable in `names` says which [`Program`] it is. The output
/// goes to a file first and is repeated at the end, so that a process the program leaves behind
/// cannot hold the run open; and when the machine stops, what was written stays.
pub fn run_program(
    names: &Path,
    directory: &Path,
    executable: &str,
    arguments: &[String],
) -> Result<i32, String> {
    let name = file_name(executable).ok_or("the test program has no name")?;
    let program = std::fs::read(names.join(&name))
        .map_err(|e| format!("Cargo did not announce {name}: {e}"))?;
    let program: Program = serde_json::from_slice(&program).map_err(|e| e.to_string())?;
    let log = directory.join(format!("{}.log", program.id()));
    let write =
        |outcome, started: Instant| save(directory, &program, outcome, started.elapsed().as_secs());
    let started = Instant::now();
    write(Outcome::Unfinished, started)?;
    let id = program.id();
    if crate::evidence::reach::tracked(&id) {
        let hash = crate::supply::digest(&std::fs::read(executable).map_err(|e| e.to_string())?);
        std::fs::write(directory.join(format!("{id}.sha256")), hash).map_err(|e| e.to_string())?;
    }
    let file = std::fs::File::create(&log).map_err(|e| e.to_string())?;
    let limit = match std::env::var("RTK_CI_PROGRAM_MINUTES") {
        Ok(minutes) => Some(Duration::from_secs(
            60 * minutes
                .parse::<u64>()
                .map_err(|e| format!("RTK_CI_PROGRAM_MINUTES: {e}"))?,
        )),
        Err(_) => None,
    };
    let mut child = Command::new(executable)
        .args(arguments)
        .stdout(file.try_clone().map_err(|e| e.to_string())?)
        .stderr(file.try_clone().map_err(|e| e.to_string())?)
        .spawn()
        .map_err(|e| format!("cannot run {executable}: {e}"))?;
    let mut timed_out = false;
    let status = match limit {
        None => child.wait().map_err(|e| e.to_string())?,
        Some(limit) => loop {
            if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
                break status;
            }
            if started.elapsed() > limit {
                timed_out = true;
                child.kill().map_err(|e| e.to_string())?;
                break child.wait().map_err(|e| e.to_string())?;
            }
            std::thread::sleep(Duration::from_millis(100));
        },
    };
    let ending = if timed_out {
        format!(
            "\nxtask ci: stopped after {}s, still running\n",
            started.elapsed().as_secs()
        )
    } else if status.success() {
        String::new()
    } else {
        format!("\nxtask ci: {name} ended with {status}\n")
    };
    (&file)
        .write_all(ending.as_bytes())
        .map_err(|e| e.to_string())?;
    let output = std::fs::read(&log).map_err(|e| e.to_string())?;
    write(
        match (timed_out, status.success()) {
            (true, _) => Outcome::TimedOut,
            (false, true)
                if program.id() == INSTALLED
                    && String::from_utf8_lossy(&output)
                        .lines()
                        .any(|line| line.starts_with("test system_install ... skipped,")) =>
            {
                Outcome::Skipped
            }
            (false, true) => {
                test_outcome(&String::from_utf8_lossy(&output)).unwrap_or(Outcome::Passed)
            }
            (false, false) => Outcome::Failed,
        },
        started,
    )?;
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(&output)
        .and_then(|()| stdout.flush())
        .map_err(|e| e.to_string())?;
    Ok(code(status))
}

fn code(status: ExitStatus) -> i32 {
    status.code().unwrap_or(101)
}

/// Run one part's work and record how it went.
pub fn record(
    part: Part,
    results: &Path,
    work: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let directory = results.join("parts");
    std::fs::create_dir_all(&directory).map_err(|e| e.to_string())?;
    let started = Instant::now();
    let result = work();
    write_json(
        &directory.join(format!("{part}.json")),
        &PartRecord {
            part: part.to_string(),
            commit: commit()?,
            seconds: started.elapsed().as_secs(),
            failure: result.as_ref().err().cloned(),
        },
    )?;
    result
}

/// The commit that is checked out.
pub fn commit() -> Result<String, String> {
    let output = json(
        Command::new("git")
            .current_dir(workspace::root())
            .args(["rev-parse", "HEAD"]),
    )?;
    Ok(String::from_utf8_lossy(&output).trim().to_owned())
}

/// Bring the results of parts that ran on other machines, one directory each, into `results`.
pub fn collect(from: &Path, results: &Path) -> Result<(), String> {
    fn copy(from: &Path, to: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(to)?;
        for entry in std::fs::read_dir(from)? {
            let entry = entry?;
            let target = to.join(entry.file_name());
            if entry.file_type()?.is_dir() {
                copy(&entry.path(), &target)?;
            } else if entry.file_name() == crate::results::POSTGRES_SKIPPED {
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(target)?
                    .write_all(&std::fs::read(entry.path())?)?;
            } else {
                std::fs::copy(entry.path(), target)?;
            }
        }
        Ok(())
    }
    let mut collected = false;
    for entry in std::fs::read_dir(from).map_err(|e| format!("{}: {e}", from.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        // A part that was cut short has results of its programs and none of its own.
        if ["parts", "programs"]
            .iter()
            .any(|kind| entry.path().join(kind).is_dir())
        {
            collected = true;
            copy(&entry.path(), results).map_err(|e| format!("{}: {e}", entry.path().display()))?;
        }
    }
    if collected {
        Ok(())
    } else {
        Err(format!("{} has no results of any part", from.display()))
    }
}

fn read_all<T: for<'a> Deserialize<'a>>(directory: &Path) -> Result<Vec<T>, String> {
    let mut paths: Vec<PathBuf> = match std::fs::read_dir(directory) {
        Ok(entries) => entries
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<Result<_, _>>()
            .map_err(|e| e.to_string())?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(format!("{}: {e}", directory.display())),
    };
    paths.retain(|path| path.extension().is_some_and(|e| e == "json"));
    paths.sort();
    paths
        .iter()
        .map(|path| {
            let text = std::fs::read(path).map_err(|e| e.to_string())?;
            serde_json::from_slice(&text).map_err(|e| format!("{}: {e}", path.display()))
        })
        .collect()
}

/// Whether every part and every program in `expected` ran here and passed. Writes the table of
/// all of them to `results/results.md`, and the time each took to `results/ci-seconds.toml`.
pub fn judge(
    parts: &[Part],
    expected: &[Program],
    commit: &str,
    results: &Path,
) -> Result<(), String> {
    let ran: BTreeMap<String, PartRecord> = read_all::<PartRecord>(&results.join("parts"))?
        .into_iter()
        .map(|record| (record.part.clone(), record))
        .collect();
    let records: BTreeMap<Program, Record> = read_all::<Record>(&results.join("programs"))?
        .into_iter()
        .map(|record| (record.program.clone(), record))
        .collect();
    let mut problems = Vec::new();
    let mut part_rows = String::new();
    for part in parts {
        let name = part.to_string();
        let (state, minutes) = match ran.get(&name) {
            None => ("did not finish".to_owned(), String::new()),
            Some(record) => {
                let minutes = format!("{:.0}", record.seconds as f64 / 60.0);
                let state = if record.commit != commit {
                    format!("ran at {}, not at this commit", record.commit)
                } else if let Some(failure) = &record.failure {
                    let line = failure.lines().next().unwrap_or("failed");
                    format!("**failed**: {}", line.replace('|', "\\|"))
                } else {
                    "passed".to_owned()
                };
                (state, minutes)
            }
        };
        if state != "passed" {
            problems.push(format!("{name}: {state}"));
        }
        let _ = writeln!(part_rows, "| {name} | {state} | {minutes} |");
    }

    let mut groups: [(&str, usize, String); 4] = [
        ("Failed", 0, String::new()),
        ("Did not run", 0, String::new()),
        ("Passed", 0, String::new()),
        ("Skipped", 0, String::new()),
    ];
    for program in expected {
        let id = program.id();
        let (group, state, seconds) = match records.get(program) {
            None => (1, "did not run", String::new()),
            Some(record) => {
                let (group, state) = match record.outcome {
                    Outcome::Passed => (2, "passed"),
                    Outcome::Skipped => (3, "skipped, no tests ran"),
                    Outcome::Failed => (0, "failed"),
                    Outcome::TimedOut => (0, "stopped at the time limit"),
                    Outcome::DidNotCompile => (0, "did not compile"),
                    Outcome::Unfinished => (1, "started, did not finish"),
                };
                (group, state, record.seconds.to_string())
            }
        };
        let log = format!("programs/{id}.log");
        let tests = if group == 0 {
            failed_tests(&std::fs::read_to_string(results.join(&log)).unwrap_or_default())
        } else {
            String::new()
        };
        let output = if results.join(&log).exists() {
            format!("[output]({log})")
        } else {
            String::new()
        };
        groups[group].1 += 1;
        let _ = writeln!(
            groups[group].2,
            "| {id} | {state} | {tests} | {seconds} | {output} |"
        );
        if group < 2 {
            problems.push(format!("{id}: {state}"));
        }
    }

    let verdict = if problems.is_empty() {
        "passed"
    } else {
        "FAILED"
    };
    let [
        (_, failed, _),
        (_, missing, _),
        (_, passed, _),
        (_, skipped, _),
    ] = &groups;
    let mut table = format!(
        "# `cargo xtask ci` {verdict} at {commit}\n\n\
         Of {} test programs {passed} passed, {failed} failed and {missing} did not run. Skipped {skipped}. \
         A program counts once for each set of features it is built with; `all-features` marks \
         the second.\n\n\
         | Part | Result | Minutes |\n|---|---|---|\n{part_rows}",
        expected.len()
    );
    for (name, count, rows) in &groups {
        if *count > 0 {
            let _ = write!(
                table,
                "\n## {name}: {count}\n\n| Program | Result | Failed tests | Seconds | Output |\n\
                 |---|---|---|---|---|\n{rows}"
            );
        }
    }
    std::fs::write(results.join("results.md"), &table).map_err(|e| e.to_string())?;
    let seconds: String = records
        .values()
        .map(|record| format!("\"{}\" = {}\n", record.program.id(), record.seconds.max(1)))
        .collect();
    std::fs::write(results.join("ci-seconds.toml"), seconds).map_err(|e| e.to_string())?;
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "xtask ci: {} problem(s); see {}\n  {}",
            problems.len(),
            results.join("results.md").display(),
            problems.join("\n  ")
        ))
    }
}

/// The names libtest lists as failed.
fn failed_tests(output: &str) -> String {
    let names: BTreeSet<&str> = output
        .lines()
        .filter_map(|line| line.strip_prefix("test ")?.strip_suffix(" ... FAILED"))
        .collect();
    names
        .into_iter()
        .map(|name| format!("`{name}`"))
        .collect::<Vec<_>>()
        .join("<br>")
}

/// Run the test programs of `part`.
pub fn run_tests(part: Part, results: &Path, runner: &Path) -> Result<(), String> {
    // The harness-free system_install binary has an empty main on other hosts.
    if part == Part::Installed && !cfg!(target_os = "linux") {
        return Err("the installed part requires Linux to prove the system install".into());
    }
    let weights = weights(&workspace::root())?;
    let failures: Vec<String> = part_batches(part, &programs()?, &weights)
        .into_iter()
        .filter_map(|batch| run_batch(batch, results, runner).err())
        .collect();
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("\n"))
    }
}
