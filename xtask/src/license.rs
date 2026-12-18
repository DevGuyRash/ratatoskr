//! DEC-B1/APX-I: exact first-party licensing and DCO intake, without rewriting history.

use std::path::Path;
use std::process::Command;

use crate::workspace::Package;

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
        let path = root.join(name);
        if !std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
            problems.push(format!("{name} must be a regular file, not a symlink"));
            continue;
        }
        match std::fs::read_to_string(&path) {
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
                "{commit}: missing DCO trailer Signed-off-by: {}. If the author agrees to the DCO, amend with --signoff or rebase the affected commits with --signoff",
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
        let target = destination.join(name);
        match std::fs::symlink_metadata(&target) {
            Ok(metadata) if !metadata.is_file() => {
                return Err(format!(
                    "{} must be a regular file, not a symlink",
                    target.display()
                ));
            }
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.to_string()),
            _ => {}
        }
        std::fs::copy(root.join(name), target).map_err(|e| format!("cannot stage {name}: {e}"))?;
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
    let vendor = staging.join("vendor");
    if !std::fs::symlink_metadata(&vendor).is_ok_and(|m| m.is_dir()) {
        return Err("release requires a regular vendor directory, not a symlink".into());
    }
    let mut missing = Vec::new();
    for entry in std::fs::read_dir(&vendor)
        .map_err(|e| format!("release requires a complete vendor notice set: {e}"))?
    {
        let entry = entry.map_err(|e| e.to_string())?;
        if !entry.file_type().map_err(|e| e.to_string())?.is_dir() {
            return Err(format!(
                "vendor package must be a directory: {}",
                entry.path().display()
            ));
        }
        if !has_license_text(&entry.path())? {
            missing.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    if !missing.is_empty() {
        missing.sort();
        return Err(format!(
            "incomplete dependency license/notice set; missing license text: {}",
            missing.join(", ")
        ));
    }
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
    // Windows also ships BSD tar, which lacks GNU tar's reproducibility flags.
    let tar = std::env::var_os("TAR").unwrap_or_else(|| "tar".into());
    crate::supply::run(
        Command::new(&tar)
            .env_remove("TAR_OPTIONS")
            .current_dir(&staging)
            .stdout(archive.reopen().map_err(|e| e.to_string())?)
            .args([
                "--create",
                "--format=gnu",
                "--mode=u+rwX,go=rX",
                "--sort=name",
                "--mtime=@0",
                "--owner=0",
                "--group=0",
                "--numeric-owner",
            ])
            .arg("--file=-")
            .arg("."),
    )?;
    let entries = crate::supply::run(
        Command::new(&tar)
            .env_remove("TAR_OPTIONS")
            .stdin(archive.reopen().map_err(|e| e.to_string())?)
            .arg("--list")
            .arg("--file=-"),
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

// A vendor tree preserves upstream files but cannot supply texts omitted from published crates.
// Refuse incomplete packages until the release pipeline supplies a complete notice generator.
fn has_license_text(dir: &Path) -> Result<bool, String> {
    let mut found = false;
    for entry in std::fs::read_dir(dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let kind = entry.file_type().map_err(|e| e.to_string())?;
        if kind.is_symlink() {
            return Err(format!(
                "license scan refuses symlink {}",
                entry.path().display()
            ));
        }
        if kind.is_dir() {
            found |= has_license_text(&entry.path())?;
        } else if kind.is_file() {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if ["license", "licence", "copying", "notice"]
                .iter()
                .any(|prefix| name.starts_with(prefix))
            {
                found |= !std::fs::read_to_string(entry.path())
                    .map_err(|e| e.to_string())?
                    .trim()
                    .is_empty();
            }
        }
    }
    Ok(found)
}
