//! The minimal daemon build (PRD §22.8, T-MINIMAL-1; docs/ARCHITECTURE.md §3.1 rule 9):
//! `rtkd --no-default-features` builds, and its normal dependency tree carries none of the
//! optional surfaces — bridges, calls, the gateway, PostgreSQL, OpenPGP, OPAQUE, bound-use
//! adapters, ACME, OHTTP, wasmtime.

/// Crates that must not be in the minimal `rtkd` tree.
pub const FORBIDDEN_CRATES: &[&str] = &[
    "rtk-bridges",
    "rtk-calls",
    "rtk-gateway",
    "rtk-store-pg",
    "tokio-postgres",
    "deadpool-postgres",
    "pgp",
    "lettre",
    "str0m",
    "ohttp",
    "opaque-ke",
    "wasmtime",
];

/// (crate, feature prefix) pairs that must not be enabled in the minimal `rtkd` tree.
pub const FORBIDDEN_FEATURES: &[(&str, &str)] = &[
    ("rtk-custodian", "adapter-"),
    ("rtk-crypto", "opaque"),
    ("rtk-crypto", "openpgp"),
    ("rtk-net", "acme"),
    ("rtk-net", "ohttp"),
    ("rtk-wasm", "wasmtime"),
];

/// The `cargo tree` arguments whose output [`check_tree`] reads.
pub const TREE_ARGS: &[&str] = &[
    "tree",
    "--locked",
    "--package",
    "rtkd",
    "--no-default-features",
    "--edges",
    "normal",
    "--prefix",
    "none",
    "--format",
    "{p}|{f}",
];

/// Violations in `cargo tree` output produced with [`TREE_ARGS`] (lines `name vX (…)|features`).
pub fn check_tree(tree: &str) -> Vec<String> {
    let mut violations = Vec::new();
    for line in tree.lines() {
        let Some((package, features)) = line.split_once('|') else {
            continue;
        };
        let Some(name) = package.split_whitespace().next() else {
            continue;
        };
        if FORBIDDEN_CRATES.contains(&name) {
            violations.push(format!(
                "minimal rtkd build contains optional-surface crate {name}"
            ));
        }
        let features = features.trim().trim_end_matches("(*)").trim();
        for feature in features.split(',').filter(|f| !f.is_empty()) {
            if FORBIDDEN_FEATURES
                .iter()
                .any(|(krate, prefix)| *krate == name && feature.starts_with(prefix))
            {
                violations.push(format!(
                    "minimal rtkd build enables optional-surface feature {name}/{feature}"
                ));
            }
        }
    }
    violations.sort();
    violations.dedup();
    violations
}
