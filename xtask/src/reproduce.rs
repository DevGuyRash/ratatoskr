//! PRD §22.8 and §7.8: rebuild the committed sources in another place and compare every shipped
//! program with the one already built. A release signer runs this on their own machine before
//! signing; the release workflow runs it before anyone is asked to.

use crate::{notices, package, supply};
use std::path::Path;
use std::process::{Command, Stdio};

/// Rebuild `HEAD` from a fresh copy of its files and compare with the programs in `published`.
/// The copy has another path, target directory and file times, so agreement shows that none of
/// them reaches a program. `TMPDIR` needs several gigabytes for it. It does not vary the machine, the C compiler or the linker: that is
/// what a signer's own rebuild adds.
pub fn check(root: &Path, published: &Path) -> Result<Vec<String>, String> {
    let changes = supply::run(Command::new("git").current_dir(root).args([
        "status",
        "--porcelain",
        "--untracked-files=no",
    ]))?;
    if !changes.stdout.is_empty() {
        return Err("reproduce compares the committed sources; commit or stash first".into());
    }
    // Outside the checkout, whose Cargo configuration would otherwise apply a second time.
    let copy = tempfile::Builder::new()
        .prefix("rtk-reproduce-")
        .tempdir()
        .map_err(|e| e.to_string())?;
    let source = copy.path().join("source");
    std::fs::create_dir(&source).map_err(|e| e.to_string())?;
    export(root, "HEAD", &source)?;
    let target = copy.path().join("rebuilt-target");
    let notices = notices::alone(&source, &target)?;
    let rebuilt = supply::release_build(
        &supply::cargo_path(),
        &source,
        &target,
        &package::programs(),
        Some(&notices),
    )?;
    compare(&rebuilt, published)
}

/// One line per shipped program that is missing from `published` or has other bytes there.
fn compare(rebuilt: &[std::path::PathBuf], published: &Path) -> Result<Vec<String>, String> {
    let mut differences = Vec::new();
    for program in package::programs() {
        let name = program.file_name();
        let path = rebuilt
            .iter()
            .find(|path| path.file_name().is_some_and(|file| *file == *name))
            .ok_or_else(|| format!("the rebuild produced no {name}"))?;
        let digest = |path: &Path| std::fs::read(path).map(|bytes| supply::digest(&bytes));
        let ours = digest(path).map_err(|e| format!("{}: {e}", path.display()))?;
        match digest(&published.join(&name)) {
            Ok(theirs) if theirs == ours => println!("{ours}  {name}"),
            Ok(theirs) => differences.push(format!("{name}: rebuilt {ours}, published {theirs}")),
            Err(error) => differences.push(format!("{name}: {error}")),
        }
    }
    Ok(differences)
}

/// The files of `revision`, without the repository or anything untracked.
pub(crate) fn export(root: &Path, revision: &str, destination: &Path) -> Result<(), String> {
    let mut archive = Command::new("git")
        .current_dir(root)
        .args(["archive", "--format=tar", revision])
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run git archive: {e}"))?;
    let stream = archive.stdout.take().ok_or("git archive has no output")?;
    let unpacked = supply::run(
        Command::new(std::env::var_os("TAR").unwrap_or_else(|| "tar".into()))
            .env_remove("TAR_OPTIONS")
            .current_dir(destination)
            .stdin(stream)
            .args(["--extract", "--file=-"]),
    );
    let status = archive.wait().map_err(|e| e.to_string())?;
    unpacked?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("git archive failed ({status})"))
    }
}
