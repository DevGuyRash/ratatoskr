//! `cargo xtask fuzz <target> [minutes]`: a campaign with coverage feedback against one parser
//! target of `crates/rtk-e2e/tests/parsers` (PRD §22.2, §22.8; `docs/FUZZING.md`).
//!
//! AFL++ instruments the test program through compiler flags of the stable toolchain and drives
//! it from outside, so the project itself depends on nothing for this. What it finds becomes a
//! file the ordinary test reads from then on.

use crate::workspace::{cargo, root, target_dir};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const MINUTES: u64 = 60;

/// Run a campaign, or list the targets when none is named. A finding is an error.
pub fn run(target: Option<&str>, minutes: Option<&str>) -> Result<(), String> {
    let root = root();
    let Some(target) = target else {
        for name in targets(&root)? {
            println!("{name}");
        }
        return Ok(());
    };
    if !targets(&root)?.iter().any(|name| name == target) {
        return Err(format!(
            "no parser target {target}; `cargo xtask fuzz` lists them"
        ));
    }
    let minutes: u64 = match minutes {
        None => MINUTES,
        Some(text) => text
            .parse()
            .ok()
            .filter(|minutes| (1..=60 * 24 * 30).contains(minutes))
            .ok_or("minutes must be a whole number from 1 to 43200")?,
    };
    if !cfg!(unix) {
        return Err("AFL++ runs on Linux and macOS only".into());
    }
    succeed(cargo().args(["afl", "--version"]).stdout(Stdio::null())).map_err(|error| {
        format!(
            "missing tool: cargo-afl; install it with cargo install --locked cargo-afl: {error}"
        )
    })?;
    let directory = target_dir(&root).join("fuzz");
    let program = build(&root, &directory)?;
    let corpus = directory.join("corpus").join(target);
    let seeds = directory.join("seeds").join(target);
    for made in [&corpus, &seeds] {
        std::fs::create_dir_all(made).map_err(|error| error.to_string())?;
    }
    succeed(Command::new(&program).args(["seeds", target]).arg(&seeds))?;
    // A campaign that has run before goes on from what it kept.
    let input = if corpus.join("default/queue").is_dir() {
        "-".as_ref()
    } else {
        seeds.as_path()
    };
    succeed(
        cargo()
            .args(["afl", "fuzz", "-i"])
            .arg(input)
            .arg("-o")
            .arg(&corpus)
            .args(["-V", &(minutes * 60).to_string(), "--"])
            .arg(&program)
            .args(["run", target])
            // Neither asks for a change to the machine's own settings.
            .env("AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES", "1")
            .env("AFL_SKIP_CPUFREQ", "1"),
    )?;
    let kept = keep(&corpus, &found(&root, target))?;
    if kept.is_empty() {
        println!("fuzz: {target} ran for {minutes} minutes without a finding");
        return Ok(());
    }
    Err(format!(
        "{target} crashed or hung; the ordinary `parsers` test now fails on:\n  {}",
        kept.iter()
            .map(|file| file.display().to_string())
            .collect::<Vec<_>>()
            .join("\n  ")
    ))
}

fn found(root: &Path, target: &str) -> PathBuf {
    root.join("crates/rtk-e2e/tests/parsers/found").join(target)
}

/// The names in the table of `docs/FUZZING.md`, which the test holds equal to its targets.
pub fn targets(root: &Path) -> Result<Vec<String>, String> {
    let path = root.join("docs/FUZZING.md");
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(text
        .lines()
        .filter_map(|line| line.strip_prefix("| `")?.split_once('`'))
        .map(|(name, _)| name.to_owned())
        .collect())
}

/// Build the test program with instrumentation and return its path.
fn build(root: &Path, directory: &Path) -> Result<PathBuf, String> {
    let output = cargo()
        .current_dir(root)
        .args(["afl", "test", "--locked", "--no-run", "--release"])
        .args(["-p", "rtk-e2e", "--test", "parsers"])
        .args(["--message-format", "json-render-diagnostics"])
        .env("CARGO_TARGET_DIR", directory)
        // The parsers run as they ship: `cfg(fuzzing)` would switch off checks in dependencies.
        .env("AFL_NO_CFG_FUZZING", "1")
        .stderr(Stdio::inherit())
        .output()
        .map_err(|error| format!("cargo afl: {error}"))?;
    if !output.status.success() {
        return Err(format!("cargo afl test: {}", output.status));
    }
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|message| message["target"]["name"] == "parsers")
        .find_map(|message| message["executable"].as_str().map(PathBuf::from))
        .ok_or_else(|| "cargo built no parsers test program".to_owned())
}

/// Copy the inputs of every crash and hang under `corpus` to `found`, named by their SHA-256.
pub fn keep(corpus: &Path, found: &Path) -> Result<Vec<PathBuf>, String> {
    let entries = |directory: &Path| -> Result<Vec<PathBuf>, String> {
        std::fs::read_dir(directory)
            .map_err(|error| format!("{}: {error}", directory.display()))?
            .map(|entry| {
                entry
                    .map(|entry| entry.path())
                    .map_err(|error| error.to_string())
            })
            .collect()
    };
    let mut kept = Vec::new();
    for fuzzer in entries(corpus)? {
        for kind in ["crashes", "hangs"] {
            let findings = fuzzer.join(kind);
            if !findings.is_dir() {
                continue;
            }
            for file in entries(&findings)? {
                // AFL++ writes a README beside the inputs, whose names begin with their number.
                if !file
                    .file_name()
                    .is_some_and(|name| name.to_string_lossy().starts_with("id"))
                {
                    continue;
                }
                let bytes = std::fs::read(&file).map_err(|error| error.to_string())?;
                let name: String = rtk_crypto::sha256(&bytes)
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect();
                std::fs::create_dir_all(found).map_err(|error| error.to_string())?;
                let to = found.join(name);
                std::fs::write(&to, bytes).map_err(|error| error.to_string())?;
                kept.push(to);
            }
        }
    }
    kept.sort();
    kept.dedup();
    Ok(kept)
}

fn succeed(command: &mut Command) -> Result<(), String> {
    let status = command
        .status()
        .map_err(|error| format!("{}: {error}", command.get_program().display()))?;
    status
        .success()
        .then_some(())
        .ok_or_else(|| format!("{}: {status}", command.get_program().display()))
}
