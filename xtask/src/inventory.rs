//! §22.2 INV-1..INV-8. Inventory describes observed inputs, including an actual PostgreSQL
//! configuration probe, without treating inventory as reproducibility or security evidence.
use crate::{supply, workspace};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Deserialize)]
pub struct Metadata {
    pub packages: Vec<Package>,
}
#[derive(Deserialize)]
pub struct Package {
    pub name: String,
    pub version: String,
    pub manifest_path: PathBuf,
    pub links: Option<String>,
    pub targets: Vec<Target>,
    #[serde(default)]
    pub dependencies: Vec<Dependency>,
}
#[derive(Deserialize)]
pub struct Dependency {
    pub name: String,
}
#[derive(Deserialize)]
pub struct Target {
    pub kind: Vec<String>,
    pub src_path: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub component: String,
    pub source: String,
    pub sha256: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostgresEvidence {
    pub version: String,
    pub settings: BTreeMap<String, String>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inventory {
    pub lock_sha256: String,
    pub categories: BTreeMap<String, Vec<Entry>>,
    pub absent: BTreeMap<String, String>,
    pub rustc: String,
    pub reproducibility: String,
    pub postgres_scope: String,
    pub postgres: PostgresEvidence,
}

pub fn metadata(root: &Path) -> Result<Metadata, String> {
    let output = supply::run(workspace::cargo().current_dir(root).args([
        "metadata",
        "--offline",
        "--locked",
        "--all-features",
        "--format-version",
        "1",
    ]))?;
    serde_json::from_slice(&output.stdout).map_err(|e| format!("cargo metadata: {e}"))
}

/// Generate from a resolved locked graph, tracked files, compiler identity, and actual PG
/// `pg_settings`. These inputs are explicit so tests can introduce violating fixtures.
pub fn generate(
    root: &Path,
    metadata: &Metadata,
    tracked: &[PathBuf],
    rustc: &str,
    postgres: PostgresEvidence,
) -> Result<Inventory, String> {
    let toolchain_path = root.join("rust-toolchain.toml");
    let toolchain: toml::Value =
        toml::from_str(&std::fs::read_to_string(&toolchain_path).map_err(|e| e.to_string())?)
            .map_err(|e| format!("toolchain: {e}"))?;
    let pinned = toolchain
        .get("toolchain")
        .and_then(|t| t.get("channel"))
        .and_then(toml::Value::as_str)
        .ok_or("missing pinned rustc")?;
    if pinned.split('.').count() != 3
        || !pinned
            .split('.')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        || !rustc.starts_with(&format!("rustc {pinned} "))
    {
        return Err(format!(
            "INV-4: rustc must match pinned stable toolchain {pinned}"
        ));
    }
    if !postgres.version.starts_with("18.")
        || !postgres.settings.contains_key("server_version")
        || postgres.settings.get("server_version") != Some(&postgres.version)
        || ![
            "fsync",
            "synchronous_commit",
            "full_page_writes",
            "data_checksums",
        ]
        .iter()
        .all(|s| postgres.settings.contains_key(*s))
    {
        return Err(
            "INV-8: PostgreSQL 18 and its actual durability configuration evidence are required"
                .into(),
        );
    }
    let mut categories: BTreeMap<String, Vec<Entry>> =
        (1..=8).map(|n| (format!("INV-{n}"), vec![])).collect();
    let mut add = |category: &str, component: String, path: &Path| -> Result<(), String> {
        let source = path
            .strip_prefix(root)
            .unwrap_or(path)
            .to_string_lossy()
            .into_owned();
        let sha256 =
            supply::digest(&std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?);
        categories
            .get_mut(category)
            .ok_or("unknown inventory category")?
            .push(Entry {
                component,
                source,
                sha256,
            });
        Ok(())
    };
    for package in &metadata.packages {
        let component = format!("{}@{}", package.name, package.version);
        if package.links.is_some()
            || package
                .dependencies
                .iter()
                .any(|d| matches!(d.name.as_str(), "cc" | "cmake" | "pkg-config"))
        {
            add(
                "INV-1",
                format!(
                    "{component}: native build/link namespace {:?}",
                    package.links
                ),
                &package.manifest_path,
            )?;
        }
        for target in &package.targets {
            if target
                .kind
                .iter()
                .any(|k| matches!(k.as_str(), "custom-build" | "proc-macro"))
            {
                add(
                    "INV-2",
                    format!("{component}: {}", target.kind.join(",")),
                    &target.src_path,
                )?;
            }
            if target
                .kind
                .iter()
                .any(|k| matches!(k.as_str(), "cdylib" | "staticlib"))
                || package.name == "rtk-ffi"
            {
                add(
                    "INV-3",
                    format!("{component}: ABI source"),
                    &target.src_path,
                )?;
            }
        }
        if package
            .dependencies
            .iter()
            .any(|d| matches!(d.name.as_str(), "bindgen" | "cbindgen"))
        {
            add(
                "INV-3",
                format!("{component}: binding generator"),
                &package.manifest_path,
            )?;
        }
    }
    add(
        "INV-4",
        format!("pinned compiler {pinned}"),
        &toolchain_path,
    )?;
    for relative in tracked {
        let path = root.join(relative);
        let ext = path.extension().and_then(|p| p.to_str()).unwrap_or("");
        let filename = path.file_name().and_then(|p| p.to_str()).unwrap_or("");
        let category = match ext {
            "h" | "hpp" | "wit" | "udl" => Some("INV-3"),
            "html" | "css" | "js" | "mjs" | "map" => Some("INV-5"),
            "wasm" => Some("INV-6"),
            "qcow2" | "img" | "vhd" | "vhdx" | "vmdk" => Some("INV-7"),
            _ if filename.starts_with("Dockerfile") || filename.starts_with("Containerfile") => {
                Some("INV-7")
            }
            _ => None,
        };
        if let Some(category) = category {
            add(category, relative.display().to_string(), &path)?;
        }
        // Rust-rendered browser pages and generated Rust bindings remain inventoried by
        // generator source even when the build has no standalone HTML/header file.
        if ext == "rs" && relative.starts_with("crates") {
            let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
            if text.contains("<html") || text.contains("<!DOCTYPE html") {
                add("INV-5", "browser page generator".into(), &path)?;
            }
            if text.contains("OUT_DIR") && (text.contains("include!") || filename == "build.rs") {
                add("INV-3", "generated source producer/consumer".into(), &path)?;
            }
        }
    }
    categories
        .get_mut("INV-8")
        .ok_or("missing INV-8")?
        .push(Entry {
            component: format!("PostgreSQL {}", postgres.version),
            source: "actual pg_settings from isolated CI inventory probe".into(),
            sha256: supply::digest(&serde_json::to_vec(&postgres).map_err(|e| e.to_string())?),
        });
    let mut absent = BTreeMap::new();
    for (id, entries) in &mut categories {
        entries.sort_by(|a, b| (&a.component, &a.source).cmp(&(&b.component, &b.source)));
        entries.dedup();
        if entries.is_empty() {
            absent.insert(id.clone(), "No matching artifact in the locked graph or tracked source. Runtime-loaded assets and deployments require their own inventory.".into());
        }
    }
    Ok(Inventory {
        lock_sha256: supply::digest(&std::fs::read(root.join("Cargo.lock")).map_err(|e| e.to_string())?),
        categories, absent, rustc: rustc.into(),
        reproducibility: "unproven in this build: inventory is not a double clean-build comparison".into(),
        postgres_scope: "Isolated CI baseline server, not a production deployment or rtk-testkit's deliberately non-durable process-crash profiles".into(),
        postgres,
    })
}

/// Fail if a stored inventory omits or alters anything in a freshly observed inventory.
pub fn check(actual: &Inventory, expected: &Inventory) -> Result<(), String> {
    if actual == expected {
        Ok(())
    } else {
        Err("INV-1..INV-8: stale, incomplete, or altered supply inventory".into())
    }
}

/// Query PostgreSQL rather than guessing configuration from defaults. A private Unix socket
/// and RAII guard contain the probe; no TCP listener or persistent cluster is created.
pub fn postgres() -> Result<PostgresEvidence, String> {
    for tool in ["initdb", "pg_ctl", "psql"] {
        supply::run(Command::new(tool).arg("--version"))
            .map_err(|e| format!("INV-8 missing required tool {tool}: {e}"))?;
    }
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let data = dir.path().join("data");
    supply::run(Command::new("initdb").arg("-D").arg(&data).args([
        "--username=postgres",
        "--auth=trust",
        "--no-locale",
        "--no-sync",
        "--no-instructions",
    ]))?;
    let config = format!(
        "\nlisten_addresses = ''\nunix_socket_directories = '{}'\n",
        dir.path().display().to_string().replace('\'', "''")
    );
    use std::io::Write;
    std::fs::OpenOptions::new()
        .append(true)
        .open(data.join("postgresql.conf"))
        .and_then(|mut f| f.write_all(config.as_bytes()))
        .map_err(|e| e.to_string())?;
    let mut guard = PostgresGuard(Some(data.clone()));
    supply::run(
        Command::new("pg_ctl")
            .arg("-D")
            .arg(&data)
            .arg("-l")
            .arg(dir.path().join("server.log"))
            .args(["-w", "-t", "30", "start"]),
    )?;
    let output = supply::run(Command::new("psql").arg("--host").arg(dir.path()).args([
        "--username=postgres", "--dbname=postgres", "--no-psqlrc", "--tuples-only", "--no-align", "--command",
        "SELECT json_build_object('version', current_setting('server_version'), 'settings', (SELECT json_object_agg(name, setting) FROM pg_settings));",
    ]));
    let stopped = supply::run(Command::new("pg_ctl").arg("-D").arg(&data).args([
        "-w",
        "-t",
        "30",
        "-m",
        "immediate",
        "stop",
    ]));
    // Drop still retries shutdown if the explicit stop failed.
    if stopped.is_ok() {
        guard.0 = None;
    }
    stopped?;
    serde_json::from_slice(&output?.stdout).map_err(|e| format!("PostgreSQL evidence: {e}"))
}

struct PostgresGuard(Option<PathBuf>);
impl Drop for PostgresGuard {
    fn drop(&mut self) {
        if let Some(data) = &self.0 {
            let _ = Command::new("pg_ctl")
                .arg("-D")
                .arg(data)
                .args(["-w", "-t", "30", "-m", "immediate", "stop"])
                .output();
        }
    }
}

pub fn collect(root: &Path) -> Result<Inventory, String> {
    let metadata = metadata(root)?;
    let files = supply::run(
        Command::new("git")
            .current_dir(root)
            .args(["ls-files", "-z"]),
    )?;
    let tracked = files
        .stdout
        .split(|b| *b == 0)
        .filter(|b| !b.is_empty())
        .map(|b| {
            String::from_utf8(b.to_vec())
                .map(PathBuf::from)
                .map_err(|e| e.to_string())
        })
        .collect::<Result<Vec<_>, _>>()?;
    let rustc = supply::run(Command::new("rustc").current_dir(root).arg("-vV"))?;
    generate(
        root,
        &metadata,
        &tracked,
        &String::from_utf8_lossy(&rustc.stdout),
        postgres()?,
    )
}
