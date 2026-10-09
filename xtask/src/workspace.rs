//! The workspace as `cargo metadata` describes it.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Deserialize;

/// A workspace package and its dependencies on other workspace packages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Package {
    /// Package name.
    pub name: String,
    /// Path of its `Cargo.toml`.
    pub manifest_path: PathBuf,
    /// Dependencies on other workspace packages.
    pub deps: Vec<Dependency>,
    /// Library and binary crate roots.
    pub roots: Vec<PathBuf>,
}

/// One dependency edge to another workspace package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dependency {
    /// The depended-on package.
    pub name: String,
    /// `[dependencies]`, `[build-dependencies]` or `[dev-dependencies]`.
    pub kind: DepKind,
    /// Declared `optional = true` (enabled through a feature).
    pub optional: bool,
}

/// Dependency section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DepKind {
    /// `[dependencies]`.
    Normal,
    /// `[build-dependencies]`.
    Build,
    /// `[dev-dependencies]`.
    Dev,
}

/// The workspace root (the directory holding the root `Cargo.toml`).
pub fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask lives one level below the workspace root")
        .to_path_buf()
}

/// The cargo binary to run: the one that launched us, else `cargo` from `PATH`.
pub fn cargo() -> Command {
    let mut cmd = Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()));
    cmd.current_dir(root());
    cmd
}

/// Loads every workspace package from `cargo metadata --no-deps`.
pub fn packages() -> Result<Vec<Package>, String> {
    let output = cargo()
        .args(["metadata", "--format-version", "1", "--no-deps"])
        .output()
        .map_err(|e| format!("cannot run cargo metadata: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo metadata failed:\n{}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    parse_metadata(&output.stdout)
}

/// Parses `cargo metadata --format-version 1 --no-deps` output.
pub fn parse_metadata(json: &[u8]) -> Result<Vec<Package>, String> {
    let metadata: Metadata =
        serde_json::from_slice(json).map_err(|e| format!("unreadable cargo metadata: {e}"))?;
    let members: BTreeSet<&str> = metadata.packages.iter().map(|p| p.name.as_str()).collect();
    Ok(metadata
        .packages
        .iter()
        .map(|p| Package {
            name: p.name.clone(),
            manifest_path: p.manifest_path.clone(),
            deps: p
                .dependencies
                .iter()
                .filter(|d| members.contains(d.name.as_str()))
                .map(|d| Dependency {
                    name: d.name.clone(),
                    kind: match d.kind.as_deref() {
                        Some("dev") => DepKind::Dev,
                        Some("build") => DepKind::Build,
                        _ => DepKind::Normal,
                    },
                    optional: d.optional,
                })
                .collect(),
            roots: p
                .targets
                .iter()
                .filter(|t| {
                    t.kind.iter().any(|k| {
                        matches!(
                            k.as_str(),
                            "lib"
                                | "rlib"
                                | "staticlib"
                                | "cdylib"
                                | "dylib"
                                | "proc-macro"
                                | "bin"
                        )
                    })
                })
                .map(|t| t.src_path.clone())
                .collect(),
        })
        .collect())
}

#[derive(Deserialize)]
struct Metadata {
    packages: Vec<MetaPackage>,
}

#[derive(Deserialize)]
struct MetaPackage {
    name: String,
    manifest_path: PathBuf,
    dependencies: Vec<MetaDependency>,
    targets: Vec<MetaTarget>,
}

#[derive(Deserialize)]
struct MetaDependency {
    name: String,
    kind: Option<String>,
    #[serde(default)]
    optional: bool,
}

#[derive(Deserialize)]
struct MetaTarget {
    kind: Vec<String>,
    src_path: PathBuf,
}

/// Resolve disposable gate outputs alongside Cargo's configured build artifacts.
pub fn target_dir(root: &Path) -> PathBuf {
    root.join(std::env::var_os("CARGO_TARGET_DIR").unwrap_or_else(|| "target".into()))
}
