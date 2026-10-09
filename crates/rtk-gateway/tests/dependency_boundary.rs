//! B2: the gateway's shipped dependency graph uses the SDK and excludes daemon crates.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::process::Command;

#[test]
fn shipped_dependency_graph_uses_sdk_without_daemon() {
    let output = Command::new(env!("CARGO"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args([
            "tree",
            "--locked",
            "--package",
            "rtk-gateway",
            "--all-features",
            "--target",
            "all",
            "--edges",
            "normal,build",
            "--prefix",
            "none",
            "--format",
            "{p}",
        ])
        .output()
        .expect("inspect the gateway's shipped dependency graph");
    assert!(
        output.status.success(),
        "cargo tree failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let graph = String::from_utf8(output.stdout).expect("Cargo emits UTF-8 package names");
    let packages: BTreeSet<_> = graph
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    assert!(packages.contains("rtk-sdk"), "B2 requires the public SDK");
    for forbidden in ["rtkd-core", "rtkd"] {
        assert!(
            !packages.contains(forbidden),
            "B2 forbids the gateway's dependency on {forbidden}"
        );
    }
}
