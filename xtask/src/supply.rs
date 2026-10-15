//! Offline supply-chain execution. Missing tools, stale/missing advisory data, and failed
//! subprocesses are errors, including on developer machines; nothing installs tools.

use crate::workspace;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// SHA-256 of artifact bytes, encoded as lowercase hex.
pub fn digest(bytes: &[u8]) -> String {
    rtk_crypto::sha256(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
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

/// Build all workspace binaries with embedded dependency lists, then audit *each executable*
/// reported by Cargo, offline. The separate target directory prevents reusing unauditable
/// binaries. Returns the exact audited paths for release packaging and evidence binding.
pub fn auditable(cargo: &Path, root: &Path, target: &Path) -> Result<Vec<PathBuf>, String> {
    tools(cargo, root)?;
    let advisory_ignores = advisory_ignores(root)?;
    let output = run(Command::new(cargo)
        .current_dir(root)
        .args([
            "auditable",
            "build",
            "--offline",
            "--locked",
            "--workspace",
            "--bins",
            "--all-features",
            "--release",
            "--message-format=json",
            "--target-dir",
        ])
        .arg(target))?;
    let executables = executables(&output.stdout)?;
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
