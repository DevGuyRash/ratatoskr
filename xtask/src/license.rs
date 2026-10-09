//! DEC-B1/APX-I: exact first-party licensing and DCO intake, without rewriting history.

use std::path::Path;
use std::process::Command;

use crate::workspace::Package;

/// Main HEAD when the gate was introduced. Contributions *after* this commit require DCO.
pub const DCO_START: &str = "bb8e9f93c55eaa5d288592f92b27cd5459c61444";
/// The license chosen in PRD §25 B1, superseding the open choice in §22.7.
pub const OWN_LICENSE: &str = "Apache-2.0 OR MIT";

/// Check the root and each member's effective license, and the two distributable texts.
pub fn check(root: &Path, packages: &[Package]) -> Result<Vec<String>, String> {
    let mut problems = Vec::new();
    let manifest = read_manifest(&root.join("Cargo.toml"))?;
    if manifest
        .get("workspace")
        .and_then(|w| w.get("package"))
        .and_then(|p| p.get("license"))
        .and_then(toml::Value::as_str)
        != Some(OWN_LICENSE)
    {
        problems.push(format!(
            "workspace.package.license must be exactly {OWN_LICENSE}"
        ));
    }
    for package in packages {
        let manifest = read_manifest(&package.manifest_path)?;
        let license = manifest.get("package").and_then(|p| p.get("license"));
        let inherited = license
            .and_then(|l| l.get("workspace"))
            .and_then(toml::Value::as_bool)
            == Some(true);
        if !inherited && license.and_then(toml::Value::as_str) != Some(OWN_LICENSE) {
            problems.push(format!(
                "{}: license must be {OWN_LICENSE} or inherit the workspace license",
                package.name
            ));
        }
    }
    for name in ["LICENSE-APACHE", "LICENSE-MIT"] {
        match std::fs::read_to_string(root.join(name)) {
            Ok(text) if !text.trim().is_empty() => {}
            _ => problems.push(format!("missing or empty {name}")),
        }
    }
    Ok(problems)
}

fn read_manifest(path: &Path) -> Result<toml::Value, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
}

/// Check all commits reachable from HEAD but not the explicitly grandfathered baseline.
/// An author must sign off in the trailer block; a quoted line in the body is insufficient.
pub fn dco(root: &Path, baseline: &str) -> Result<Vec<String>, String> {
    let status = Command::new("git")
        .current_dir(root)
        .args(["merge-base", "--is-ancestor", baseline, "HEAD"])
        .output()
        .map_err(|e| format!("cannot run git merge-base: {e}"))?;
    if !status.status.success() {
        return Err(format!(
            "DCO baseline {baseline} is not an ancestor of HEAD; fetch complete history"
        ));
    }
    let commits = git(root, &["rev-list", &format!("{baseline}..HEAD")])?;
    let mut problems = Vec::new();
    for commit in commits.lines() {
        let author = git(root, &["show", "-s", "--format=%an <%ae>", commit])?;
        let trailers = git(
            root,
            &[
                "show",
                "-s",
                "--format=%(trailers:key=Signed-off-by,valueonly,unfold)",
                commit,
            ],
        )?;
        if !trailers.lines().any(|line| line.trim() == author.trim()) {
            problems.push(format!(
                "{commit}: missing DCO trailer Signed-off-by: {}",
                author.trim()
            ));
        }
    }
    Ok(problems)
}

fn git(root: &Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new("git")
        .current_dir(root)
        .args(args)
        .output()
        .map_err(|e| format!("cannot run git: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "git {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    String::from_utf8(output.stdout).map_err(|e| format!("git output is not UTF-8: {e}"))
}

/// Stage both first-party licenses for a release; never emit an incomplete license set.
pub fn stage(root: &Path, packages: &[Package], destination: &Path) -> Result<(), String> {
    let problems = check(root, packages)?;
    if !problems.is_empty() {
        return Err(problems.join("\n"));
    }
    std::fs::create_dir_all(destination).map_err(|e| e.to_string())?;
    for name in ["LICENSE-APACHE", "LICENSE-MIT"] {
        std::fs::copy(root.join(name), destination.join(name))
            .map_err(|e| format!("cannot stage {name}: {e}"))?;
    }
    Ok(())
}

/// Package a prepared artifact directory with both own-license texts. Temporary archive
/// creation followed by rename avoids publishing a partial tar after a tool failure.
pub fn archive(
    root: &Path,
    packages: &[Package],
    staging: &Path,
    output: &Path,
) -> Result<(), String> {
    stage(root, packages, staging)?;
    let staging = staging.canonicalize().map_err(|e| e.to_string())?;
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()
        .map_err(|e| e.to_string())?;
    if parent.starts_with(&staging) {
        return Err("release archive must be outside its staging directory".into());
    }
    let archive = tempfile::NamedTempFile::new_in(parent).map_err(|e| e.to_string())?;
    crate::supply::run(
        Command::new("tar")
            .arg("--create")
            .arg("--file")
            .arg(archive.path())
            .arg("--directory")
            .arg(&staging)
            .arg("."),
    )?;
    let entries = crate::supply::run(
        Command::new("tar")
            .arg("--list")
            .arg("--file")
            .arg(archive.path()),
    )?;
    let entries = String::from_utf8_lossy(&entries.stdout);
    for license in ["./LICENSE-APACHE", "./LICENSE-MIT"] {
        if !entries.lines().any(|entry| entry == license) {
            return Err(format!("release archive lacks {license}"));
        }
    }
    archive
        .persist(output)
        .map_err(|e| format!("cannot publish release archive: {e}"))?;
    Ok(())
}
