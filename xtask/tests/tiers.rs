//! The tier-order check accepts exactly the dependency directions of ARCHITECTURE.md §2.

use std::path::PathBuf;

use xtask::tiers::{TIERS, check};
use xtask::workspace::{DepKind, Dependency, Package, packages};

fn package(name: &str, deps: Vec<Dependency>) -> Package {
    Package {
        name: name.to_owned(),
        manifest_path: PathBuf::from(format!("crates/{name}/Cargo.toml")),
        deps,
        roots: Vec::new(),
    }
}

/// Every crate in the table, with `from → to` edges of the given kind added.
fn workspace(edges: &[(&str, &str, DepKind, bool)]) -> Vec<Package> {
    TIERS
        .iter()
        .flat_map(|(_, crates)| crates.iter())
        .map(|name| {
            let deps = edges
                .iter()
                .filter(|(from, ..)| from == name)
                .map(|(_, to, kind, optional)| Dependency {
                    name: (*to).to_owned(),
                    kind: *kind,
                    optional: *optional,
                })
                .collect();
            package(name, deps)
        })
        .collect()
}

fn violations(edges: &[(&str, &str, DepKind, bool)]) -> Vec<String> {
    check(&workspace(edges))
}

use DepKind::{Build, Dev, Normal};

#[test]
fn lower_tiers_and_earlier_crates_of_the_same_tier_are_allowed() {
    assert_eq!(
        violations(&[
            ("rtk-codec", "rtk-types", Normal, false),
            ("rtk-secrets", "rtk-policy", Normal, false),
            ("rtk-explain", "rtk-delivery", Normal, false),
            ("rtk-api", "rtk-ipc", Normal, false),
            ("rtk-policy", "rtk-types", Normal, false),
            ("rtk-broker", "rtk-store-pg", Normal, true),
            ("rtkd", "rtkd-core", Normal, false),
            ("rtk-e2e", "rtk-testkit", Normal, false),
            ("rtk-testkit", "rtkd-core", Normal, false),
        ]),
        Vec::<String>::new()
    );
}

/// docs/ARCHITECTURE.md §2: a decision machine takes another's decision as an input, and an
/// adapter defines the trait it needs, so the order of the list alone permits nothing there.
#[test]
fn a_decision_machine_or_an_adapter_does_not_call_its_neighbour() {
    for (from, to) in [("rtk-policy", "rtk-identity"), ("rtk-mls", "rtk-net")] {
        assert_eq!(violations(&[(from, to, Normal, false)]).len(), 1, "{from}");
    }
}

#[test]
fn later_crates_of_the_same_tier_and_higher_tiers_are_refused() {
    let found = violations(&[
        ("rtk-types", "rtk-crypto", Normal, false),
        ("rtk-identity", "rtk-policy", Build, false),
        ("rtk-store", "rtk-broker", Normal, false),
        ("rtk-types", "rtk-proto", Dev, false),
    ]);
    assert_eq!(
        found,
        [
            "rtk-types (tier 0 Contracts) may not depend on rtk-crypto (tier 0 Contracts)",
            "rtk-types (tier 0 Contracts) may not depend on rtk-proto (tier 0 Contracts) as a dev-dependency",
            "rtk-identity (tier 1 Decisions) may not depend on rtk-policy (tier 1 Decisions) as a build-dependency",
            "rtk-store (tier 2 Infrastructure) may not depend on rtk-broker (tier 3 Services)",
        ]
    );
}

#[test]
fn dev_tier_rules() {
    // Any crate may dev-depend on the testkit, but not depend on it.
    assert!(violations(&[("rtk-store-pg", "rtk-testkit", Dev, false)]).is_empty());
    assert_eq!(
        violations(&[("rtk-store-pg", "rtk-testkit", Normal, false)]).len(),
        1
    );
    // The harness drives tiers 0–3, never the surfaces.
    assert!(violations(&[("rtk-harness", "rtk-broker", Normal, false)]).is_empty());
    assert_eq!(
        violations(&[("rtk-harness", "rtkd-core", Normal, false)]).len(),
        1
    );
    // rtk-cli reaches the harness only through an optional dependency (feature `rehearse`).
    assert!(violations(&[("rtk-cli", "rtk-harness", Normal, true)]).is_empty());
    assert_eq!(
        violations(&[("rtk-cli", "rtk-harness", Normal, false)]).len(),
        1
    );
    // No other shipped crate may depend on a dev crate.
    assert_eq!(
        violations(&[("rtkd", "rtk-harness", Normal, true)]).len(),
        1
    );
}

#[test]
fn packages_missing_from_the_table_and_stale_entries_are_reported() {
    let mut packages = workspace(&[]);
    packages.retain(|p| p.name != "rtk-kt");
    packages.push(package("rtk-newcomer", Vec::new()));

    assert_eq!(
        check(&packages),
        [
            "rtk-newcomer is not in the tier table (xtask/src/tiers.rs, docs/ARCHITECTURE.md §2)",
            "the tier table lists rtk-kt, which is not a workspace package",
        ]
    );
}

#[test]
fn the_workspace_follows_the_tier_order() {
    let packages = packages().expect("cargo metadata");
    assert_eq!(check(&packages), Vec::<String>::new());
}
