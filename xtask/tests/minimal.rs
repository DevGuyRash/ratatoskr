//! The minimal rtkd tree carries no optional-surface crate or feature.

use xtask::minimal::{TREE_ARGS, check_tree};
use xtask::workspace::cargo;

#[test]
fn optional_surface_crates_and_features_are_reported() {
    let tree = "\
rtkd v0.1.0 (/w/crates/rtkd)|
rtk-custodian v0.1.0 (/w/crates/rtk-custodian)|adapter-http,default
rtk-store-pg v0.1.0 (/w/crates/rtk-store-pg)|
tokio-postgres v0.7.18|default,runtime
rtk-net v0.1.0 (/w/crates/rtk-net)|acme (*)
rtk-crypto v0.1.0 (/w/crates/rtk-crypto)|default,opaque
opaque-ke v3.0.0|
";
    assert_eq!(
        check_tree(tree),
        [
            "minimal rtkd build contains optional-surface crate opaque-ke",
            "minimal rtkd build contains optional-surface crate rtk-store-pg",
            "minimal rtkd build contains optional-surface crate tokio-postgres",
            "minimal rtkd build enables optional-surface feature rtk-crypto/opaque",
            "minimal rtkd build enables optional-surface feature rtk-custodian/adapter-http",
            "minimal rtkd build enables optional-surface feature rtk-net/acme",
        ]
    );
}

#[test]
fn a_tree_of_core_crates_passes() {
    let tree = "\
rtkd v0.1.0 (/w/crates/rtkd)|
rtk-custodian v0.1.0 (/w/crates/rtk-custodian)|default
rtk-net v0.1.0 (/w/crates/rtk-net)|
tokio v1.53.2|default,net (*)
";
    assert_eq!(check_tree(tree), Vec::<String>::new());
}

#[test]
fn the_minimal_rtkd_tree_carries_no_optional_surface() {
    let output = cargo().args(TREE_ARGS).output().expect("cargo tree");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let tree = String::from_utf8(output.stdout).expect("UTF-8");
    assert!(tree.starts_with("rtkd v"), "{tree}");
    assert_eq!(check_tree(&tree), Vec::<String>::new());
}
