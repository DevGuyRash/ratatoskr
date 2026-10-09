//! §22.2: verify Cargo's vendored sources against the lock and every recorded file checksum.
use crate::supply::digest;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path};

#[derive(Deserialize)]
struct Lock {
    package: Vec<Locked>,
}
#[derive(Deserialize)]
struct Locked {
    name: String,
    version: String,
    source: Option<String>,
    checksum: Option<String>,
}
#[derive(Deserialize)]
struct Checksums {
    files: BTreeMap<String, String>,
    package: Option<String>,
}
#[derive(Deserialize)]
struct Manifest {
    package: Package,
}
#[derive(Deserialize)]
struct Package {
    name: String,
    version: String,
}

/// Every locked external package must occur exactly once; every vendored file must be listed
/// and hash correctly. Extra files and symlinks are rejected, not silently excluded.
pub fn verify(lock: &Path, vendor: &Path) -> Result<(), String> {
    let lock: Lock = toml::from_str(&std::fs::read_to_string(lock).map_err(|e| e.to_string())?)
        .map_err(|e| format!("Cargo.lock: {e}"))?;
    let expected: BTreeMap<_, _> = lock
        .package
        .iter()
        .filter(|p| p.source.is_some())
        .map(|p| ((p.name.clone(), p.version.clone()), p))
        .collect();
    let mut found = BTreeSet::new();
    for entry in std::fs::read_dir(vendor).map_err(|e| format!("vendor: {e}"))? {
        let path = entry.map_err(|e| e.to_string())?.path();
        if !std::fs::symlink_metadata(&path)
            .map_err(|e| e.to_string())?
            .is_dir()
        {
            return Err(format!("unexpected vendor entry {}", path.display()));
        }
        let manifest: Manifest = toml::from_str(
            &std::fs::read_to_string(path.join("Cargo.toml")).map_err(|e| e.to_string())?,
        )
        .map_err(|e| format!("vendored Cargo.toml: {e}"))?;
        let name = manifest.package.name.as_str();
        let version = manifest.package.version.as_str();
        let key = (name.to_string(), version.to_string());
        let pinned = expected
            .get(&key)
            .ok_or_else(|| format!("unlocked vendor package {name}@{version}"))?;
        if !found.insert(key) {
            return Err(format!("duplicate vendor package {name}@{version}"));
        }
        let sums: Checksums = serde_json::from_slice(
            &std::fs::read(path.join(".cargo-checksum.json")).map_err(|e| e.to_string())?,
        )
        .map_err(|e| format!("{name}: invalid checksums: {e}"))?;
        if pinned.checksum != sums.package
            || (pinned
                .source
                .as_deref()
                .is_some_and(|s| s.starts_with("registry+"))
                && pinned.checksum.is_none())
        {
            return Err(format!("{name}: package checksum differs from Cargo.lock"));
        }
        if let Some(source) = pinned.source.as_deref().filter(|s| s.starts_with("git+")) {
            let revision = source.rsplit('#').next().unwrap_or("");
            if revision.len() != 40 || !revision.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("{name}: git source is not pinned to a commit"));
            }
        }
        let mut actual = BTreeSet::new();
        files(&path, &path, &mut actual)?;
        actual.remove(".cargo-checksum.json");
        if actual != sums.files.keys().cloned().collect() {
            return Err(format!(
                "{name}: vendor file inventory differs from checksums"
            ));
        }
        for (relative, checksum) in sums.files {
            let relative_path = Path::new(&relative);
            if !relative_path
                .components()
                .all(|c| matches!(c, Component::Normal(_)))
            {
                return Err(format!("{name}: unsafe checksum path {relative}"));
            }
            let bytes = std::fs::read(path.join(&relative)).map_err(|e| e.to_string())?;
            if digest(&bytes) != checksum {
                return Err(format!("{name}/{relative}: vendor checksum mismatch"));
            }
        }
    }
    if found != expected.keys().cloned().collect() {
        return Err("vendor tree is missing locked packages".into());
    }
    Ok(())
}

fn files(root: &Path, dir: &Path, found: &mut BTreeSet<String>) -> Result<(), String> {
    for entry in std::fs::read_dir(dir).map_err(|e| e.to_string())? {
        let path = entry.map_err(|e| e.to_string())?.path();
        let kind = std::fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
        if kind.is_dir() {
            files(root, &path, found)?;
        } else if kind.is_file() {
            found.insert(
                path.strip_prefix(root)
                    .map_err(|e| e.to_string())?
                    .to_str()
                    .ok_or("non UTF-8 vendor path")?
                    .replace('\\', "/"),
            );
        } else {
            return Err(format!(
                "unsupported vendor file {} (including symlinks)",
                path.display()
            ));
        }
    }
    Ok(())
}
