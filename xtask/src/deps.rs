//! Dependency-manifest coverage (PRD §22.2, §22.8): every external entry of the root
//! `[workspace.dependencies]` has a section in `docs/DEPENDENCIES.md`, and every section names
//! a current entry.
//!
//! A section is a Markdown heading whose whole text is the crate name in backticks, for
//! example ``### `serde` ``.

use std::path::Path;

/// Names of the external (non-`path`) entries of `[workspace.dependencies]` in a root
/// `Cargo.toml`.
pub fn external_workspace_deps(root_manifest: &str) -> Result<Vec<String>, String> {
    let table: toml::Table = root_manifest
        .parse()
        .map_err(|e| format!("invalid root Cargo.toml: {e}"))?;
    let deps = table
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
        .and_then(toml::Value::as_table)
        .ok_or("root Cargo.toml has no [workspace.dependencies]")?;
    Ok(deps
        .iter()
        .filter(|(_, spec)| spec.get("path").is_none())
        .map(|(name, _)| name.clone())
        .collect())
}

/// Crate names that have a section in the dependency manifest `markdown`.
pub fn documented(markdown: &str) -> Vec<String> {
    markdown
        .lines()
        .filter_map(|line| {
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
        })
        .collect()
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

/// Runs the check on the workspace at `root`.
pub fn check_workspace(root: &Path) -> Result<Vec<String>, String> {
    let manifest = std::fs::read_to_string(root.join("Cargo.toml"))
        .map_err(|e| format!("cannot read Cargo.toml: {e}"))?;
    let doc = std::fs::read_to_string(root.join("docs/DEPENDENCIES.md"))
        .map_err(|e| format!("cannot read docs/DEPENDENCIES.md: {e}"))?;
    Ok(check(
        &external_workspace_deps(&manifest)?,
        &documented(&doc),
    ))
}
