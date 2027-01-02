//! Crate tier order (docs/ARCHITECTURE.md §2).
//!
//! A crate may depend only on crates in lower tiers, or on crates earlier in its own tier's
//! list. In tiers 1 and 2 only the named neighbours may. The dev tier adds three rules: `rtk-harness` may depend on tiers 0–3 only; any crate
//! may dev-depend on `rtk-testkit`; and the only shipped crate that may depend on a dev crate is
//! `rtk-cli`, on `rtk-harness`, optionally (its `rehearse` feature).

use crate::workspace::{DepKind, Package};

/// The tier table, lowest tier first, each tier's crates in order.
pub const TIERS: [(&str, &[&str]); 6] = [
    (
        "0 Contracts",
        &[
            "rtk-types",
            "rtk-codec",
            "rtk-env",
            "rtk-crypto",
            "rtk-proto",
        ],
    ),
    (
        "1 Decisions",
        &[
            "rtk-identity",
            "rtk-policy",
            "rtk-secrets",
            "rtk-retention",
            "rtk-wake",
            "rtk-delivery",
            "rtk-labels",
            "rtk-explain",
        ],
    ),
    (
        "2 Infrastructure",
        &[
            "rtk-net",
            "rtk-ipc",
            "rtk-api",
            "rtk-mls",
            "rtk-store",
            "rtk-store-pg",
            "rtk-kt",
        ],
    ),
    (
        "3 Services",
        &[
            "rtk-webhooks",
            "rtk-links",
            "rtk-broker",
            "rtk-authority",
            "rtk-custodian",
            "rtk-calls",
            "rtk-sdk",
            "rtk-wasm",
            "rtk-bridges",
            "rtk-adapters",
        ],
    ),
    (
        "4 Surfaces",
        &[
            "rtkd-core",
            "rtkd",
            "rtk-cli",
            "rtk-mcp",
            "rtk-gateway",
            "rtk-ffi",
        ],
    ),
    ("Dev", &["rtk-harness", "rtk-testkit", "xtask", "rtk-e2e"]),
];

const SURFACES: usize = 4;

/// The tiers whose crates take what a neighbour would answer as an input or a trait.
const NARROW: [usize; 2] = [1, 2];
/// What may depend on a neighbour there all the same, besides `rtk-explain`, which composes them.
const NEIGHBOURS: [(&str, &str); 3] = [
    ("rtk-secrets", "rtk-policy"),
    ("rtk-api", "rtk-ipc"),
    ("rtk-store-pg", "rtk-store"),
];

/// (tier index, position in tier) of a crate in [`TIERS`].
fn position(name: &str) -> Option<(usize, usize)> {
    TIERS
        .iter()
        .enumerate()
        .find_map(|(tier, (_, crates))| crates.iter().position(|c| *c == name).map(|i| (tier, i)))
}

/// Every tier-order violation among workspace `packages`, as human-readable lines.
pub fn check(packages: &[Package]) -> Vec<String> {
    let mut violations = Vec::new();
    for package in packages {
        let Some(from) = position(&package.name) else {
            violations.push(format!(
                "{} is not in the tier table (xtask/src/tiers.rs, docs/ARCHITECTURE.md §2)",
                package.name
            ));
            continue;
        };
        for dep in &package.deps {
            let Some(to) = position(&dep.name) else {
                continue; // reported as its own package
            };
            let allowed = if dep.kind == DepKind::Dev && dep.name == "rtk-testkit" {
                true
            } else if package.name == "rtk-cli" && dep.name == "rtk-harness" {
                dep.kind == DepKind::Normal && dep.optional
            } else if package.name == "rtk-harness" && to.0 == SURFACES {
                false
            } else {
                to < from
                    && (to.0 != from.0
                        || !NARROW.contains(&from.0)
                        || dep.kind == DepKind::Dev
                        || package.name == "rtk-explain"
                        || NEIGHBOURS.contains(&(package.name.as_str(), dep.name.as_str())))
            };
            if !allowed {
                violations.push(format!(
                    "{} (tier {}) may not depend on {} (tier {}){}",
                    package.name,
                    TIERS[from.0].0,
                    dep.name,
                    TIERS[to.0].0,
                    match dep.kind {
                        DepKind::Normal => "",
                        DepKind::Build => " as a build-dependency",
                        DepKind::Dev => " as a dev-dependency",
                    }
                ));
            }
        }
    }
    for (_, crates) in TIERS {
        for name in crates {
            if !packages.iter().any(|p| p.name == *name) {
                violations.push(format!(
                    "the tier table lists {name}, which is not a workspace package"
                ));
            }
        }
    }
    violations
}
