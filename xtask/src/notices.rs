//! PRD §25 B1: the complete license and notice set of the locked dependency tree, which every
//! artifact carries. Texts come from the packages themselves; `xtask/notices/sources.toml` lists
//! the committed copies for packages that publish none. A package with neither fails, so a set
//! that is written is complete, and nothing is ever filled in for one that states nothing.

use crate::inventory::{Metadata, Package};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::path::{Path, PathBuf};

/// The generated file's name in every artifact.
pub const FILE: &str = "THIRD-PARTY-NOTICES.txt";
/// The pinned toolchain's own notices: every binary links the standard library.
pub const STANDARD_LIBRARY_FILE: &str = "RUST-STANDARD-LIBRARY-NOTICES.html";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Supplement {
    text: Vec<SuppliedText>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SuppliedText {
    file: String,
    source: String,
    /// `name@version`, exactly as locked.
    packages: Vec<String>,
}

/// Render the notices of every external package in `metadata`, or name each package without a
/// license text and each supplement entry that no longer matches a locked package.
pub fn render(metadata: &Metadata, supplement: &Path) -> Result<String, String> {
    let path = supplement.join("sources.toml");
    let listed: Supplement = toml::from_str(
        &std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?,
    )
    .map_err(|e| format!("{}: {e}", path.display()))?;
    let mut supplied = BTreeMap::<&str, Vec<(String, String)>>::new();
    for text in &listed.text {
        let path = supplement.join(&text.file);
        let content =
            std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        for package in &text.packages {
            supplied
                .entry(package)
                .or_default()
                .push((format!("from {}", text.source), content.clone()));
        }
    }

    let mut problems = Vec::new();
    let mut numbers = BTreeMap::<String, usize>::new();
    let mut bodies = String::new();
    let mut index = String::new();
    let mut packages: Vec<&Package> = metadata
        .packages
        .iter()
        .filter(|package| package.source.is_some())
        .collect();
    packages.sort_by(|a, b| (&a.name, &a.version).cmp(&(&b.name, &b.version)));
    for package in packages {
        let id = format!("{}@{}", package.name, package.version);
        let directory = package
            .manifest_path
            .parent()
            .ok_or_else(|| format!("{id}: manifest without a directory"))?;
        let mut texts = Vec::new();
        let licensed = published(directory, directory, &mut texts)?;
        // r-efi now ships the attribution list itself. Include it with the
        // permissive license text, without copying personal data into Git.
        if package.name == "r-efi" && directory.join("AUTHORS").is_file() {
            let authors = std::fs::read_to_string(directory.join("AUTHORS"))
                .map_err(|error| error.to_string())?;
            texts.push(("its file AUTHORS".into(), authors));
        }
        let extra = supplied.remove(id.as_str());
        if !licensed && extra.is_none() {
            problems.push(format!(
                "{id} ({}) publishes no license text: add the one at {} to {}",
                package.license.as_deref().unwrap_or("no declared license"),
                package.repository.as_deref().unwrap_or("its source"),
                path.display()
            ));
            continue;
        }
        texts.extend(extra.into_iter().flatten());

        let _ = write!(
            index,
            "{} {}\n  License: {}\n",
            package.name,
            package.version,
            package.license.as_deref().unwrap_or("see the texts")
        );
        if !package.authors.is_empty() {
            let _ = writeln!(index, "  Authors: {}", package.authors.join(", "));
        }
        let _ = writeln!(
            index,
            "  Source: https://static.crates.io/crates/{0}/{0}-{1}.crate",
            package.name, package.version
        );
        for (origin, text) in texts {
            let next = numbers.len() + 1;
            let number = *numbers.entry(text).or_insert_with_key(|text| {
                let _ = write!(
                    bodies,
                    "\n======== Text {next} ========\n\n{}\n",
                    text.trim_end()
                );
                next
            });
            let _ = writeln!(index, "  Text {number}: {origin}");
        }
        index.push('\n');
    }
    problems.extend(
        supplied
            .keys()
            .map(|id| format!("{}: {id} is not a locked package", path.display())),
    );
    if !problems.is_empty() {
        return Err(format!(
            "incomplete dependency license/notice set:\n  {}",
            problems.join("\n  ")
        ));
    }
    Ok(format!(
        "{TITLE}\n\n\
         This lists every external package that Ratatoskr's lockfile pins, for all supported\n\
         platforms and features; one program contains some of them. Each keeps its own license.\n\
         The unmodified source of each, including those under the MPL-2.0, is at the address\n\
         given and in the source archive published with this release. The notices of the Rust\n\
         standard library are in {STANDARD_LIBRARY_FILE}.\n\n{index}{bodies}"
    ))
}

/// Write the whole set for an artifact into `destination`.
pub fn write(root: &Path, metadata: &Metadata, destination: &Path) -> Result<(), String> {
    let text = render(metadata, &root.join("xtask/notices"))?;
    let sysroot = crate::supply::run(
        std::process::Command::new("rustc")
            .current_dir(root)
            .args(["--print", "sysroot"]),
    )?;
    let standard = Path::new(String::from_utf8_lossy(&sysroot.stdout).trim())
        .join("share/doc/rust/COPYRIGHT-library.html");
    std::fs::create_dir_all(destination).map_err(|e| e.to_string())?;
    std::fs::write(destination.join(FILE), text).map_err(|e| e.to_string())?;
    let standard_text =
        std::fs::read(&standard).map_err(|e| format!("{}: {e}", standard.display()))?;
    std::fs::write(destination.join(STANDARD_LIBRARY_FILE), standard_text)
        .map_err(|e| e.to_string())
}

/// The first line of the notice set.
pub const TITLE: &str = "Third-party software in Ratatoskr";

/// Both licenses and the whole notice set as one text in `target`, for the programs that a release
/// ships alone (§25 B1): `rtk-env` builds it in, and they print it with `notices`.
pub fn alone(root: &Path, target: &Path) -> Result<PathBuf, String> {
    let directory = target.join("notices");
    write(root, &crate::inventory::metadata(root)?, &directory)?;
    let mut text = Vec::new();
    for from in [
        root.join("LICENSE-APACHE"),
        root.join("LICENSE-MIT"),
        directory.join(FILE),
        directory.join(STANDARD_LIBRARY_FILE),
    ] {
        text.extend(std::fs::read(&from).map_err(|e| format!("{}: {e}", from.display()))?);
        text.extend_from_slice(b"\n\n");
    }
    let file = directory.join("ALL.txt");
    std::fs::write(&file, text).map_err(|e| format!("{}: {e}", file.display()))?;
    // Cargo runs build scripts elsewhere.
    file.canonicalize().map_err(|e| e.to_string())
}

/// Collect every license and notice file below `directory`, in a stable order; the result is
/// whether a license itself was among them.
fn published(
    base: &Path,
    directory: &Path,
    texts: &mut Vec<(String, String)>,
) -> Result<bool, String> {
    let mut licensed = false;
    let entries = std::fs::read_dir(directory)
        .and_then(|entries| {
            entries
                .map(|entry| entry.map(|entry| entry.path()))
                .collect::<Result<BTreeSet<_>, _>>()
        })
        .map_err(|e| format!("{}: {e}", directory.display()))?;
    for path in entries {
        let kind = std::fs::symlink_metadata(&path)
            .map_err(|e| format!("{}: {e}", path.display()))?
            .file_type();
        if kind.is_symlink() {
            return Err(format!("license scan refuses symlink {}", path.display()));
        }
        if kind.is_dir() {
            licensed |= published(base, &path, texts)?;
            continue;
        }
        let name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_ascii_lowercase();
        let Some(is_license) = classify(&name) else {
            continue;
        };
        let bytes = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let text = String::from_utf8_lossy(&bytes);
        if text.trim().is_empty() {
            continue;
        }
        licensed |= is_license;
        let relative = path.strip_prefix(base).unwrap_or(&path);
        texts.push((
            format!("its file {}", relative.display()).replace('\\', "/"),
            text.into_owned(),
        ));
    }
    Ok(licensed)
}

/// `Some(true)` for a license file, `Some(false)` for a notice beside one. Source files named
/// after licensing, such as `copying.rs`, are neither.
fn classify(name: &str) -> Option<bool> {
    const CODE: &[&str] = &[
        "rs", "c", "h", "cc", "cpp", "s", "go", "js", "json", "pl", "py", "sh", "toml", "ts",
        "yaml", "yml",
    ];
    let extension = name.rsplit_once('.').map_or("", |(_, extension)| extension);
    if CODE.contains(&extension) {
        return None;
    }
    let starts = |prefixes: &[&str]| prefixes.iter().any(|prefix| name.starts_with(prefix));
    if extension == "license" || starts(&["license", "licence", "unlicense", "copying"]) {
        Some(true)
    } else if starts(&["notice", "copyright"]) {
        Some(false)
    } else {
        None
    }
}
