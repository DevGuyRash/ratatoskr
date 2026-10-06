//! Every external workspace dependency has exactly one docs/DEPENDENCIES.md section.

use xtask::deps::{check, check_workspace, documented, external_workspace_deps};
use xtask::workspace::root;

#[test]
fn only_external_workspace_dependencies_need_a_section() {
    let manifest = r#"
        [workspace]
        members = ["crates/*"]
        [workspace.dependencies]
        rtk-types = { path = "crates/rtk-types" }
        serde = { version = "1", features = ["derive"] }
        thiserror = "2"
        [dependencies]
        not-workspace = "1"
    "#;

    let mut deps = external_workspace_deps(manifest).expect("manifest");
    deps.sort();

    assert_eq!(deps, ["serde", "thiserror"]);
}

#[test]
fn a_section_is_a_heading_naming_one_crate_in_backticks() {
    let markdown = "\
# Dependencies
## Policy
### `serde`
#### `tokio-util`
### `a` and `b`
`thiserror`
##`nospace`
### ` `
";
    assert_eq!(documented(markdown), ["serde", "tokio-util"]);
}

#[test]
fn missing_stale_and_duplicate_sections_are_reported() {
    let deps = ["serde", "tokio", "axum"].map(String::from);
    let sections = ["serde", "tokio", "tokio", "openssl"].map(String::from);

    assert_eq!(
        check(&deps, &sections),
        [
            "tokio has 2 sections in docs/DEPENDENCIES.md",
            "axum is in [workspace.dependencies] but has no section in docs/DEPENDENCIES.md",
            "docs/DEPENDENCIES.md has a section for openssl, which is not in [workspace.dependencies]",
        ]
    );
}

#[test]
fn the_dependency_manifest_covers_the_workspace() {
    assert_eq!(check_workspace(&root()), Ok(Vec::new()));
}
