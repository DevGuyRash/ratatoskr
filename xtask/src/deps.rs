//! Dependency-manifest coverage (PRD §22.2, §22.8 ED-20; docs/ARCHITECTURE.md §3.1 rule 9):
//!
//! - every external entry of the root `[workspace.dependencies]` has exactly one section in
//!   `docs/DEPENDENCIES.md`, every section names a current entry, and every section fills in
//!   the ED-20 [`FIELDS`];
//! - workspace members take external dependencies only from the root
//!   (`name = { workspace = true }`), so none escapes the manifest;
//! - every root entry a member uses sets `default-features = false`. An entry no member uses
//!   yet is narrowed by its first user.
//!
//! A section is a Markdown heading whose whole text is the crate name in backticks, for
//! example ``### `serde` ``, followed by `- **<field>:** <text>` lines.

use std::collections::BTreeSet;
use std::path::Path;

use crate::workspace::Package;

/// The ED-20 fields every section fills in.
pub const FIELDS: [&str; 4] = [
    "Why",
    "Alternatives considered",
    "Attack surface",
    "Features",
];

/// Dependency tables of a manifest (also under `[target.<cfg>]`).
const DEP_TABLES: [&str; 3] = ["dependencies", "dev-dependencies", "build-dependencies"];

/// Names of the external (non-`path`) entries of `[workspace.dependencies]` in a root
/// `Cargo.toml`.
pub fn external_workspace_deps(root_manifest: &str) -> Result<Vec<String>, String> {
    Ok(workspace_deps(root_manifest)?
        .iter()
        .filter(|(_, spec)| spec.get("path").is_none())
        .map(|(name, _)| name.clone())
        .collect())
}

/// Crate names that have a section in the dependency manifest `markdown`.
pub fn documented(markdown: &str) -> Vec<String> {
    markdown.lines().filter_map(section_heading).collect()
}

/// Missing, stale, and duplicate sections, as human-readable lines.
pub fn check(deps: &[String], sections: &[String]) -> Vec<String> {
    let mut violations = Vec::new();
    for dep in deps {
        match sections.iter().filter(|s| *s == dep).count() {
            0 => violations.push(format!(
                "{dep} is in [workspace.dependencies] but has no section in docs/DEPENDENCIES.md"
            )),
            1 => {}
            n => violations.push(format!("{dep} has {n} sections in docs/DEPENDENCIES.md")),
        }
    }
    for section in sections {
        if !deps.contains(section) {
            violations.push(format!(
                "docs/DEPENDENCIES.md has a section for {section}, which is not in [workspace.dependencies]"
            ));
        }
    }
    violations.dedup();
    violations
}

/// Sections of the dependency manifest `markdown` that leave one of the [`FIELDS`] out or
/// empty, as human-readable lines.
pub fn incomplete(markdown: &str) -> Vec<String> {
    let mut violations = Vec::new();
    let mut section: Option<(String, Vec<&str>)> = None;
    // A final heading closes the last section.
    for line in markdown.lines().chain(["#"]) {
        if !line.starts_with('#') {
            if let Some((_, body)) = &mut section {
                body.push(line);
            }
            continue;
        }
        if let Some((name, body)) = section.take() {
            for field in FIELDS {
                let label = format!("- **{field}:**");
                let filled = body.iter().any(|line| {
                    line.strip_prefix(&label)
                        .is_some_and(|text| !text.trim().is_empty())
                });
                if !filled {
                    violations.push(format!(
                        "docs/DEPENDENCIES.md section for {name} has no \"{field}\" entry"
                    ));
                }
            }
        }
        section = section_heading(line).map(|name| (name, Vec::new()));
    }
    violations
}

/// What a member manifest declares, by dependency name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MemberDeps {
    /// Taken from the root `[workspace.dependencies]` (`workspace = true`).
    pub inherited: BTreeSet<String>,
    /// Declared in the member itself without a `path` (a registry or git dependency).
    pub own: BTreeSet<String>,
}

/// The dependencies a member `Cargo.toml` declares, across `[dependencies]`,
/// `[dev-dependencies]`, `[build-dependencies]` and their `[target.<cfg>]` forms.
pub fn member_deps(manifest: &str) -> Result<MemberDeps, String> {
    let table: toml::Table = manifest
        .parse()
        .map_err(|e| format!("invalid Cargo.toml: {e}"))?;
    let targets = table
        .get("target")
        .and_then(toml::Value::as_table)
        .into_iter()
        .flat_map(|targets| targets.values().filter_map(toml::Value::as_table));
    let mut deps = MemberDeps::default();
    for scope in std::iter::once(&table).chain(targets) {
        let tables = DEP_TABLES
            .iter()
            .filter_map(|name| scope.get(*name).and_then(toml::Value::as_table));
        for (name, spec) in tables.flat_map(|t| t.iter()) {
            if spec.get("workspace").and_then(toml::Value::as_bool) == Some(true) {
                deps.inherited.insert(name.clone());
            } else if spec.get("path").is_none() {
                deps.own.insert(name.clone());
            }
        }
    }
    Ok(deps)
}

/// The external entries among `used` that the root `Cargo.toml` declares without
/// `default-features = false`.
pub fn default_features_on(
    root_manifest: &str,
    used: &BTreeSet<String>,
) -> Result<Vec<String>, String> {
    let deps = workspace_deps(root_manifest)?;
    Ok(used
        .iter()
        .filter(|name| {
            deps.get(name.as_str()).is_some_and(|spec| {
                spec.get("path").is_none()
                    && spec.get("default-features").and_then(toml::Value::as_bool) != Some(false)
            })
        })
        .cloned()
        .collect())
}

/// Runs every check on the workspace at `root` with member `packages`.
pub fn check_workspace(root: &Path, packages: &[Package]) -> Result<Vec<String>, String> {
    let manifest = std::fs::read_to_string(root.join("Cargo.toml"))
        .map_err(|e| format!("cannot read Cargo.toml: {e}"))?;
    let doc = std::fs::read_to_string(root.join("docs/DEPENDENCIES.md"))
        .map_err(|e| format!("cannot read docs/DEPENDENCIES.md: {e}"))?;
    let mut violations = check(&external_workspace_deps(&manifest)?, &documented(&doc));
    violations.extend(incomplete(&doc));
    let assessments = std::fs::read_to_string(root.join("docs/COMPONENTS.md"))
        .map_err(|e| format!("cannot read docs/COMPONENTS.md: {e}"))?;
    let mut used = BTreeSet::new();
    for package in packages {
        // §22.2 assesses every first-party component as well.
        if !assessments
            .lines()
            .any(|line| line.starts_with('|') && line.contains(&format!("`{}`", package.name)))
        {
            violations.push(format!("{} has no row in docs/COMPONENTS.md", package.name));
        }
        let path = &package.manifest_path;
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let deps = member_deps(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        for name in &deps.own {
            violations.push(format!(
                "{} declares {name} itself; declare it in the root [workspace.dependencies] and use `{name} = {{ workspace = true }}`",
                package.name
            ));
        }
        used.extend(deps.inherited);
    }
    for name in default_features_on(&manifest, &used)? {
        violations.push(format!(
            "{name} is used by a workspace member, but its [workspace.dependencies] entry does not set default-features = false"
        ));
    }
    Ok(violations)
}

/// The `[workspace.dependencies]` table of a root `Cargo.toml`.
fn workspace_deps(root_manifest: &str) -> Result<toml::Table, String> {
    let mut table: toml::Table = root_manifest
        .parse()
        .map_err(|e| format!("invalid root Cargo.toml: {e}"))?;
    match table
        .remove("workspace")
        .and_then(|mut w| w.as_table_mut()?.remove("dependencies"))
    {
        Some(toml::Value::Table(deps)) => Ok(deps),
        _ => Err("root Cargo.toml has no [workspace.dependencies]".to_owned()),
    }
}

/// The crate name of a section heading (``### `name` ``), if `line` is one.
fn section_heading(line: &str) -> Option<String> {
    let text = line.strip_prefix('#')?.trim_start_matches('#');
    let name = text
        .strip_prefix(' ')?
        .trim()
        .strip_prefix('`')?
        .strip_suffix('`')?;
    let is_crate_name = !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    is_crate_name.then(|| name.to_owned())
}
