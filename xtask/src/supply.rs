//! Offline supply-chain execution. Missing tools, stale/missing advisory data, and failed
//! subprocesses are errors, including on developer machines; nothing installs tools.

use crate::package::{Program, fixtures};
use crate::workspace;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// SHA-256 of artifact bytes, encoded as lowercase hex.
pub fn digest(bytes: &[u8]) -> String {
    hex(&rtk_crypto::sha256(bytes))
}

pub(crate) fn hex(hash: &[u8; 32]) -> String {
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

/// Execute a specific subprocess and preserve its failure diagnostic. Failed Cargo JSON
/// builds report rendered compiler messages instead of the artifact stream.
pub fn run(command: &mut Command) -> Result<Output, String> {
    let description = format!("{command:?}");
    let output = command
        .output()
        .map_err(|e| format!("cannot run {description}: {e}"))?;
    if !output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let diagnostic = if command.get_args().any(|arg| arg == "--message-format=json") {
            let mut diagnostic = String::new();
            for line in stdout.lines() {
                match serde_json::from_str::<serde_json::Value>(line) {
                    Ok(message) if message["reason"] == "compiler-message" => {
                        if let Some(rendered) = message["message"]["rendered"].as_str() {
                            diagnostic.push_str(rendered);
                        }
                    }
                    Ok(_) => {}
                    Err(_) => {
                        diagnostic.push_str(line);
                        diagnostic.push('\n');
                    }
                }
            }
            diagnostic
        } else {
            stdout.into_owned()
        };
        return Err(format!(
            "{description} failed ({}):\n{}{}",
            output.status,
            diagnostic,
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(output)
}

/// Preflight every external release tool before doing an expensive build.
pub fn tools(cargo: &Path, root: &Path) -> Result<(), String> {
    let mut failures = Vec::new();
    for (name, args) in [
        ("cargo-auditable", vec!["auditable", "--version"]),
        (
            "cargo-audit (with binary-scanning)",
            vec!["audit", "bin", "--help"],
        ),
    ] {
        let result = Command::new(cargo).current_dir(root).args(args).output();
        match result {
            Ok(output) if output.status.success() => {}
            _ => failures.push(format!(
                "missing required tool: {name}; see xtask/README.md for cargo install commands"
            )),
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("\n"))
    }
}

/// Build every shipped program of the checkout at `source` with an embedded dependency list, each
/// by itself: Cargo unifies the features of packages it builds together, which would put the
/// harness's fixtures into the daemon. The
/// result depends on the sources, the lockfile and the pinned toolchain, not on where the checkout,
/// the target directory or Cargo's home are (§22.8), so that separate release signers can each
/// rebuild what they sign.
///
/// The dependencies come from a vendor tree made from the lockfile and checked against it, never
/// from what Cargo's cache holds (§22.2). It stays in the target directory. `notices` goes into
/// every program, for those that are released alone (§25 B1).
pub fn release_build(
    cargo: &Path,
    source: &Path,
    target: &Path,
    programs: &[&Program],
    notices: Option<&Path>,
) -> Result<Vec<PathBuf>, String> {
    let source = source.canonicalize().map_err(|e| e.to_string())?;
    let home = match std::env::var_os("CARGO_HOME") {
        Some(home) => PathBuf::from(home),
        None => std::env::home_dir()
            .ok_or("neither CARGO_HOME nor a home directory is set")?
            .join(".cargo"),
    };
    std::fs::create_dir_all(target).map_err(|e| e.to_string())?;
    let target = target.canonicalize().map_err(|e| e.to_string())?;
    let mut maps = vec![(source.clone(), "/ratatoskr"), (home.clone(), "/cargo")];
    if let Ok(resolved) = home.canonicalize()
        && resolved != home
    {
        maps.push((resolved, "/cargo"));
    }
    // The last map that fits wins, and the target directory may be inside the checkout.
    maps.push((target.clone(), "/target"));
    let vendor = target.join("vendor");
    match std::fs::remove_dir_all(&vendor) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(format!("cannot clear {}: {e}", vendor.display()));
        }
        _ => vendor_into(&source, &vendor)?,
    }
    maps.push((vendor.clone(), "/vendor"));
    let quoted = serde_json::to_string(&vendor).map_err(|e| e.to_string())?;
    let sources = [
        "--config".to_owned(),
        "source.crates-io.replace-with=\"checked\"".to_owned(),
        "--config".to_owned(),
        format!("source.checked.directory={quoted}"),
    ];
    let map = |flag: &str| {
        maps.iter()
            .map(|(from, to)| format!("{flag}={}={to}", from.display()))
            .collect::<Vec<_>>()
    };
    // Joined with the repository's own flags; RUSTFLAGS would replace them.
    let flags = format!(
        "target.'cfg(all())'.rustflags={}",
        serde_json::to_string(&map("--remap-path-prefix")).map_err(|e| e.to_string())?
    );
    let mut paths = Vec::new();
    for program in programs {
        let features = program.features.join(",");
        let tree = run(Command::new(cargo)
            .current_dir(&source)
            .args([
                "tree",
                "--offline",
                "--locked",
                "--package",
                program.package,
                "--features",
                &features,
                "--edges",
                "normal",
                "--prefix",
                "none",
                "--format",
                "{p}|{f}",
            ])
            .args(&sources))?;
        let found = fixtures(program, &String::from_utf8_lossy(&tree.stdout));
        if !found.is_empty() {
            return Err(format!(
                "a release program contains test fixtures:\n  {}",
                found.join("\n  ")
            ));
        }
        let mut command = Command::new(cargo);
        // Leave room for thin LTO on hosted runners. The daemon links all
        // shipped adapters and both stores, so give it the runner to itself.
        if std::env::var_os("GITHUB_ACTIONS").is_some() {
            let limit = if program.name == "rtkd" { 1 } else { 2 };
            if std::env::var("CARGO_BUILD_JOBS")
                .ok()
                .and_then(|jobs| jobs.parse::<usize>().ok())
                .is_none_or(|jobs| jobs > limit)
            {
                command.env("CARGO_BUILD_JOBS", limit.to_string());
            }
        }
        command
            .current_dir(&source)
            .env("CARGO_INCREMENTAL", "0")
            .env("SOURCE_DATE_EPOCH", "0")
            .env_remove("RUSTFLAGS")
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .args([
                "auditable",
                "build",
                "--offline",
                "--locked",
                "--package",
                program.package,
            ])
            .args(if program.library {
                vec!["--lib"]
            } else {
                vec!["--bin", program.name]
            })
            .args([
                "--features",
                &features,
                "--release",
                "--message-format=json",
                "--config",
                &flags,
                "--target-dir",
            ])
            .arg(&target)
            .args(&sources);
        match notices {
            Some(notices) => command.env("RTK_NOTICES", notices),
            None => command.env_remove("RTK_NOTICES"),
        };
        // The C and C++ of aws-lc, ring and SQLite name their files too. MSVC has no such flag.
        #[cfg(not(windows))]
        for variable in ["CFLAGS", "CXXFLAGS"] {
            let flags = map("-ffile-prefix-map").join(" ");
            command.env(
                variable,
                match std::env::var(variable) {
                    Ok(own) => format!("{own} {flags}"),
                    Err(_) => flags,
                },
            );
        }
        eprintln!("xtask: building {} for release", program.name);
        let output = run(&mut command)?.stdout;
        paths.extend(if program.library {
            vec![library(&output, program)?]
        } else {
            executables(&output)?
        });
    }
    Ok(paths)
}

/// Build every shipped program, then audit *each executable*
/// reported by Cargo, offline. The separate target directory prevents reusing unauditable
/// binaries. Returns the exact audited paths for release packaging and evidence binding.
pub fn auditable(
    cargo: &Path,
    root: &Path,
    target: &Path,
    programs: &[&Program],
) -> Result<Vec<PathBuf>, String> {
    tools(cargo, root)?;
    let advisory_ignores = advisory_ignores(root)?;
    let notices = crate::notices::alone(root, target)?;
    let executables = release_build(cargo, root, target, programs, Some(&notices))?;
    for binary in &executables {
        let binary_size = std::fs::metadata(binary)
            .map_err(|e| format!("cannot measure {} for audit: {e}", binary.display()))?
            .len()
            .max(1);
        let mut command = Command::new(cargo);
        command
            .current_dir(root)
            .env("CARGO_TERM_COLOR", "never")
            .args(["audit", "--no-fetch", "--no-yanked"]);
        for advisory in &advisory_ignores {
            command.args(["--ignore", advisory]);
        }
        let audit = run(command
            .args(["bin", "--max-binary-size"])
            .arg(binary_size.to_string())
            .arg(binary))?;
        let embedded = format!("Found 'cargo auditable' data in {} (", binary.display());
        if !String::from_utf8_lossy(&audit.stderr)
            .lines()
            .any(|line| line.trim_start().starts_with(&embedded))
        {
            return Err(format!(
                "{}: cargo audit did not confirm an embedded dependency list:\n{}{}",
                binary.display(),
                String::from_utf8_lossy(&audit.stdout),
                String::from_utf8_lossy(&audit.stderr),
            ));
        }
    }
    Ok(executables)
}

fn advisory_ignores(root: &Path) -> Result<Vec<String>, String> {
    let path = root.join("deny.toml");
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let config: toml::Value =
        toml::from_str(&text).map_err(|e| format!("invalid {}: {e}", path.display()))?;
    let Some(entries) = config
        .get("advisories")
        .and_then(|value| value.get("ignore"))
        .and_then(toml::Value::as_array)
    else {
        return Ok(Vec::new());
    };
    entries
        .iter()
        .enumerate()
        .map(|(index, entry)| {
            let id = entry
                .get("id")
                .and_then(toml::Value::as_str)
                .filter(|id| !id.is_empty())
                .ok_or_else(|| {
                    format!(
                        "{} [advisories].ignore entry {index} has no nonempty id",
                        path.display()
                    )
                })?;
            Ok(id.to_owned())
        })
        .collect()
}

/// The dynamic library Cargo reports for `program`, which it lists as no executable.
fn library(stdout: &[u8], program: &Program) -> Result<PathBuf, String> {
    let name = program.file_name();
    String::from_utf8_lossy(stdout)
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter_map(|message| message["filenames"].as_array().cloned())
        .flatten()
        .filter_map(|file| file.as_str().map(PathBuf::from))
        .find(|file| file.file_name().is_some_and(|file| *file == *name))
        .ok_or_else(|| format!("Cargo built no {name}"))
}

/// Extract Cargo's actual executable artifacts, rejecting successful-but-empty build output.
pub fn executables(stdout: &[u8]) -> Result<Vec<PathBuf>, String> {
    let mut paths = BTreeSet::new();
    for line in stdout
        .split(|b| *b == b'\n')
        .filter(|line| !line.is_empty())
    {
        let message: serde_json::Value = serde_json::from_slice(line)
            .map_err(|e| format!("malformed Cargo artifact output: {e}"))?;
        if message["reason"] == "compiler-artifact"
            && message["profile"]["test"] != true
            && let Some(path) = message["executable"].as_str()
        {
            paths.insert(PathBuf::from(path));
        }
    }
    if paths.is_empty() {
        return Err("cargo auditable produced no executable artifacts".into());
    }
    Ok(paths.into_iter().collect())
}

/// The Cargo executable used by the invoking environment.
pub fn cargo_path() -> PathBuf {
    PathBuf::from(workspace::cargo().get_program())
}

/// Generate a complete offline vendor tree, verify it, and remove the temporary sources on
/// success or failure. Release jobs may call `vendor::verify` on a retained staging tree.
pub fn vendor(root: &Path) -> Result<(), String> {
    let target = workspace::target_dir(root);
    std::fs::create_dir_all(&target).map_err(|e| e.to_string())?;
    let dir = tempfile::tempdir_in(&target).map_err(|e| e.to_string())?;
    let destination = dir.path().join("vendor");
    vendor_into(root, &destination)
}

/// Stage checked dependency sources, including original licenses/notices and MPL sources.
pub fn vendor_into(root: &Path, destination: &Path) -> Result<(), String> {
    run(workspace::cargo()
        .current_dir(root)
        .args(["vendor", "--offline", "--locked", "--versioned-dirs"])
        .arg(destination))?;
    crate::vendor::verify(&root.join("Cargo.lock"), destination)?;
    Ok(())
}

/// Cargo-vet's audits and frozen imports live in the repository, never in a hidden global
/// trust store. Initial exemptions record existing audit debt; new dependencies require review.
pub fn vet(cargo: &Path, root: &Path) -> Result<(), String> {
    run(Command::new(cargo)
        .current_dir(root)
        .args(["vet", "--version"]))
    .map_err(|e| format!("missing required tool: cargo-vet; install with cargo install --locked cargo-vet --version 0.10.2: {e}"))?;
    let store = root.join("xtask/supply-chain");
    let canonical_root = root.canonicalize().map_err(|e| e.to_string())?;
    for name in ["config.toml", "audits.toml", "imports.lock"] {
        let file = store.join(name);
        let metadata = std::fs::symlink_metadata(&file)
            .map_err(|e| format!("missing in-repo vet record {name}: {e}"))?;
        if !metadata.is_file()
            || !file
                .canonicalize()
                .map_err(|e| e.to_string())?
                .starts_with(&canonical_root)
        {
            return Err(format!("vet record {name} must be a regular in-repo file"));
        }
    }
    run(Command::new(cargo)
        .current_dir(root)
        .args(["vet", "--locked", "--frozen", "--store-path"])
        .arg(store))?;
    Ok(())
}
