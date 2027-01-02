//! §22.2 INV-1..INV-8. Inventory describes observed inputs, including an actual PostgreSQL
//! configuration probe, without treating inventory as reproducibility or security evidence.
use crate::{supply, workspace};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Deserialize)]
pub struct Metadata {
    pub packages: Vec<Package>,
    pub resolve: Option<Resolution>,
}

#[derive(Deserialize)]
pub struct Resolution {
    nodes: Vec<Node>,
}

#[derive(Deserialize)]
struct Node {
    id: String,
    features: BTreeSet<String>,
    deps: Vec<Edge>,
}

#[derive(Deserialize)]
struct Edge {
    pkg: String,
    dep_kinds: Vec<Kind>,
}

#[derive(Deserialize)]
struct Kind {
    kind: Option<String>,
}
#[derive(Deserialize)]
pub struct Package {
    #[serde(default)]
    pub id: String,
    pub name: String,
    pub version: String,
    pub manifest_path: PathBuf,
    /// Absent for workspace members.
    pub source: Option<String>,
    pub license: Option<String>,
    pub repository: Option<String>,
    #[serde(default)]
    pub authors: Vec<String>,
    pub links: Option<String>,
    pub targets: Vec<Target>,
    #[serde(default)]
    pub dependencies: Vec<Dependency>,
}
#[derive(Deserialize)]
pub struct Dependency {
    pub name: String,
    /// `dev`, `build`, or absent for a normal dependency.
    #[serde(default)]
    pub kind: Option<String>,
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
/// What can be measured about one external package, direct or not (§22.2). `docs/DEPENDENCIES.md`
/// judges the ones this project chose. These facts say what each of the others adds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assessment {
    pub component: String,
    pub license: Option<String>,
    /// Who answers for it: its repository and the authors its manifest names.
    pub repository: Option<String>,
    pub authors: Vec<String>,
    /// `unsafe` blocks, functions, impls, traits and extern blocks in its source. An indicator for
    /// a review, not an audit.
    pub unsafe_sites: usize,
    /// Total Rust source under src/, including code gated out of a particular target.
    pub rust_lines: usize,
    /// Unified features in the all-features graph, not the features of a single binary.
    pub features: BTreeSet<String>,
    /// It compiles or links C, assembly or a system library.
    pub native: bool,
    pub build_script: bool,
    pub proc_macro: bool,
    /// The packages of this build that use it, other than in their tests.
    pub needed_by: Vec<String>,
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
    /// Every external package of the locked graph.
    pub dependencies: Vec<Assessment>,
    pub absent: BTreeMap<String, String>,
    pub rustc: String,
    pub reproducibility: String,
    pub postgres_scope: String,
    pub postgres: Option<PostgresEvidence>,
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

fn native(package: &Package) -> bool {
    package.links.is_some()
        || package
            .dependencies
            .iter()
            .any(|d| matches!(d.name.as_str(), "cc" | "cmake" | "pkg-config"))
}

fn has_target(package: &Package, kind: &str) -> bool {
    package
        .targets
        .iter()
        .any(|target| target.kind.iter().any(|k| k == kind))
}

fn assess(metadata: &Metadata) -> Result<Vec<Assessment>, String> {
    let packages = &metadata.packages;
    if packages.iter().all(|p| p.source.is_none()) {
        return Ok(Vec::new());
    }
    let nodes = &metadata
        .resolve
        .as_ref()
        .ok_or("missing resolved dependency graph")?
        .nodes;
    let resolved: BTreeMap<_, _> = nodes.iter().map(|node| (&node.id, node)).collect();
    let mut needed_by = BTreeMap::<_, BTreeSet<String>>::new();
    for package in packages {
        let caller = resolved
            .get(&package.id)
            .ok_or_else(|| format!("no resolved node for {}", package.name))?;
        for edge in &caller.deps {
            if edge
                .dep_kinds
                .iter()
                .any(|d| d.kind.as_deref() != Some("dev"))
            {
                needed_by
                    .entry(&edge.pkg)
                    .or_default()
                    .insert(format!("{}@{}", package.name, package.version));
            }
        }
    }
    let mut assessments = packages
        .iter()
        .filter(|package| package.source.is_some())
        .map(|package| {
            let source = package
                .manifest_path
                .parent()
                .ok_or("a package without a folder")?
                .join("src");
            let (unsafe_sites, rust_lines) = source_counts(&source)?;
            Ok(Assessment {
                component: format!("{}@{}", package.name, package.version),
                license: package.license.clone(),
                repository: package.repository.clone(),
                authors: package.authors.clone(),
                unsafe_sites,
                rust_lines,
                features: resolved[&package.id].features.clone(),
                native: native(package),
                build_script: has_target(package, "custom-build"),
                proc_macro: has_target(package, "proc-macro"),
                needed_by: needed_by
                    .get(&package.id)
                    .into_iter()
                    .flatten()
                    .cloned()
                    .collect(),
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    assessments.sort_by(|a, b| a.component.cmp(&b.component));
    Ok(assessments)
}

/// Counted as in `docs/DEPENDENCIES.md`. A package without `src` has its code elsewhere and counts
/// nothing here.
fn source_counts(directory: &Path) -> Result<(usize, usize), String> {
    const SITES: [&str; 5] = [
        "unsafe {",
        "unsafe fn",
        "unsafe impl",
        "unsafe trait",
        "unsafe extern",
    ];
    if !directory.is_dir() {
        return Ok((0, 0));
    }
    let read = |e: std::io::Error| format!("{}: {e}", directory.display());
    let mut sites = 0;
    let mut lines = 0;
    for entry in std::fs::read_dir(directory).map_err(read)? {
        let entry = entry.map_err(read)?;
        let path = entry.path();
        let kind = entry.file_type().map_err(read)?;
        if kind.is_symlink() {
            return Err(format!("symlink in dependency source: {}", path.display()));
        }
        if kind.is_dir() {
            let (nested_sites, nested_lines) = source_counts(&path)?;
            sites += nested_sites;
            lines += nested_lines;
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            let bytes = std::fs::read(&path).map_err(read)?;
            let text = String::from_utf8_lossy(&bytes);
            lines += text.lines().count();
            sites += SITES
                .iter()
                .map(|site| text.matches(site).count())
                .sum::<usize>();
        }
    }
    Ok((sites, lines))
}

/// Generate from a resolved locked graph, tracked files, compiler identity, and actual PG
/// `pg_settings`. These inputs are explicit so tests can introduce violating fixtures.
pub fn generate(
    root: &Path,
    metadata: &Metadata,
    tracked: &[PathBuf],
    rustc: &str,
    postgres: Option<PostgresEvidence>,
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
    if let Some(postgres) = &postgres
        && (postgres
            .version
            .split('.')
            .next()
            .and_then(|v| v.parse::<u32>().ok())
            .is_none_or(|v| v < 17)
            || !postgres.settings.contains_key("server_version")
            || postgres.settings.get("server_version") != Some(&postgres.version)
            || ![
                "fsync",
                "synchronous_commit",
                "full_page_writes",
                "data_checksums",
            ]
            .iter()
            .all(|s| postgres.settings.contains_key(*s)))
    {
        return Err(
            "INV-8: PostgreSQL 17 or later and its actual durability configuration evidence are required"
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
        if native(package) {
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
    if let Some(postgres) = &postgres {
        categories
            .get_mut("INV-8")
            .ok_or("missing INV-8")?
            .push(Entry {
                component: format!("PostgreSQL {}", postgres.version),
                source: "actual pg_settings from isolated CI inventory probe".into(),
                sha256: supply::digest(&serde_json::to_vec(&postgres).map_err(|e| e.to_string())?),
            });
    }
    let mut absent = BTreeMap::new();
    for (id, entries) in &mut categories {
        entries.sort_by(|a, b| (&a.component, &a.source).cmp(&(&b.component, &b.source)));
        entries.dedup();
        if entries.is_empty() {
            absent.insert(id.clone(), "No matching artifact in the locked graph or tracked source. Runtime-loaded assets and deployments require their own inventory.".into());
        }
    }
    if postgres.is_none() {
        absent.insert(
            "INV-8".into(),
            "PostgreSQL unavailable under RTK_ALLOW_SKIP_PG=1; unproven in this build".into(),
        );
    }
    let reproducibility =
        "unproven in this build: `cargo xtask reproduce` is the comparison that shows it";
    let postgres_scope = "Isolated CI baseline server, not a production deployment or rtk-testkit's deliberately non-durable process-crash profiles";
    Ok(Inventory {
        lock_sha256: supply::digest(
            &std::fs::read(root.join("Cargo.lock")).map_err(|e| e.to_string())?,
        ),
        categories,
        dependencies: assess(metadata)?,
        absent,
        rustc: rustc.into(),
        reproducibility: reproducibility.into(),
        postgres_scope: postgres_scope.into(),
        postgres,
    })
}

/// Query PostgreSQL rather than guessing configuration from defaults. A private Unix socket
/// and RAII guard contain the probe; no TCP listener or persistent cluster is created.
pub fn postgres() -> Result<Option<PostgresEvidence>, String> {
    let bin = std::env::var_os("RTK_PG_BIN")
        .map(std::path::absolute)
        .transpose()
        .map_err(|e| e.to_string())?;
    let tool = |name: &str| {
        bin.as_ref()
            .map_or_else(|| PathBuf::from(name), |dir| dir.join(name))
    };
    for name in ["initdb", "pg_ctl", "psql"] {
        if let Err(error) = supply::run(Command::new(tool(name)).arg("--version")) {
            if std::env::var("RTK_ALLOW_SKIP_PG").as_deref() == Ok("1") {
                return Ok(None);
            }
            return Err(format!(
                "INV-8 missing required tool {name}: {error}; set RTK_PG_BIN to its directory or RTK_ALLOW_SKIP_PG=1 to record unproven evidence"
            ));
        }
    }
    let mut builder = tempfile::Builder::new();
    builder.prefix("pg-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let dir = builder.tempdir().map_err(|e| e.to_string())?;
    #[cfg(windows)]
    rtk_crypto::private_fs::restrict_empty_directory(dir.path()).map_err(|e| e.to_string())?;
    let data = dir.path().join("data");
    supply::run(Command::new(tool("initdb")).arg("-D").arg(&data).args([
        "--username=postgres",
        "--auth=trust",
        "--no-locale",
        "--no-sync",
        "--no-instructions",
    ]))?;
    // This setting is a comma-separated list inside a PostgreSQL string.
    let socket = dir
        .path()
        .to_str()
        .ok_or("PostgreSQL socket path must be UTF-8")?;
    if socket.contains(',') {
        return Err("PostgreSQL socket path must name one host and cannot contain commas".into());
    }
    #[cfg(windows)]
    let socket = socket.replace('\\', "/");
    let quoted = socket
        .replace('\\', "\\\\")
        .replace('\'', "''")
        .replace('"', "\"\"");
    let config = format!("\nlisten_addresses = ''\nunix_socket_directories = '\"{quoted}\"'\n");
    use std::io::Write;
    std::fs::OpenOptions::new()
        .append(true)
        .open(data.join("postgresql.conf"))
        .and_then(|mut f| f.write_all(config.as_bytes()))
        .map_err(|e| e.to_string())?;
    let mut guard = PostgresGuard {
        data: Some(data.clone()),
        pg_ctl: tool("pg_ctl"),
    };
    // A Windows postmaster can inherit output pipes. Wait for pg_ctl itself.
    let log = dir.path().join("server.log");
    let diagnostics = dir.path().join("pg_ctl.log");
    let output = std::fs::File::create(&diagnostics).map_err(|e| e.to_string())?;
    let status = Command::new(&guard.pg_ctl)
        .current_dir(dir.path())
        .args(["-D", "data", "-l", "server.log"])
        .args(["-s", "-w", "-t", "30", "start"])
        .stdin(std::process::Stdio::null())
        .stderr(output.try_clone().map_err(|e| e.to_string())?)
        .stdout(output)
        .status()
        .map_err(|e| e.to_string())?;
    if !status.success() {
        return Err(format!(
            "pg_ctl start failed ({status}): {}\n{}",
            std::fs::read_to_string(diagnostics).unwrap_or_default(),
            std::fs::read_to_string(log).unwrap_or_default()
        ));
    }
    let output = supply::run(Command::new(tool("psql"))
        .env_remove("PGHOSTADDR")
        .env_remove("PGSERVICE")
        .env_remove("PGOPTIONS")
        .arg("--host").arg(socket).args([
        "--username=postgres", "--dbname=postgres", "--no-psqlrc", "--tuples-only", "--no-align", "--command",
        "SELECT json_build_object('version', current_setting('server_version'), 'settings', (SELECT json_object_agg(name, setting) FROM pg_settings));",
    ]));
    let stopped = supply::run(Command::new(&guard.pg_ctl).arg("-D").arg(&data).args([
        "-w",
        "-t",
        "30",
        "-m",
        "immediate",
        "stop",
    ]));
    // Drop still retries shutdown if the explicit stop failed.
    if stopped.is_ok() {
        guard.data = None;
    }
    stopped?;
    let observed: PostgresEvidence =
        serde_json::from_slice(&output?.stdout).map_err(|e| format!("PostgreSQL evidence: {e}"))?;
    if let Ok(expected) = std::env::var("RTK_EVIDENCE_PG_MAJOR")
        && observed.version.split('.').next() != Some(expected.as_str())
    {
        return Err(format!(
            "expected PostgreSQL {expected}, observed {}",
            observed.version
        ));
    }
    Ok(Some(observed))
}

struct PostgresGuard {
    data: Option<PathBuf>,
    pg_ctl: PathBuf,
}
impl Drop for PostgresGuard {
    fn drop(&mut self) {
        if let Some(data) = &self.data {
            let _ = Command::new(&self.pg_ctl)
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
