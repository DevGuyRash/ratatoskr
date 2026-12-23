//! Every external workspace dependency has exactly one complete docs/DEPENDENCIES.md section,
//! members take external crates only from the root, and the entries they use have their
//! default features off.

use std::collections::BTreeSet;

use xtask::deps::{
    MemberDeps, check, check_workspace, default_features_on, documented, external_workspace_deps,
    incomplete, member_deps,
};
use xtask::workspace::{packages, root};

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
fn a_section_must_fill_in_every_ed20_field() {
    let markdown = "\
## Policy notes
- **Why:** not a section.
### `complete`
- **Version · license:** 1.0.0 · `MIT`
- **Why:** needed.
- **Alternatives considered:** none better.
- **Attack surface:** small.
- **Features:** `std`.
### `empty`
### `partial`
- **Why:** needed.
- **Alternatives considered:**
- **Features:** `std`.
## Next group
- **Attack surface:** outside any section.
";

    assert_eq!(
        incomplete(markdown),
        [
            "docs/DEPENDENCIES.md section for empty has no \"Why\" entry",
            "docs/DEPENDENCIES.md section for empty has no \"Alternatives considered\" entry",
            "docs/DEPENDENCIES.md section for empty has no \"Attack surface\" entry",
            "docs/DEPENDENCIES.md section for empty has no \"Features\" entry",
            "docs/DEPENDENCIES.md section for partial has no \"Alternatives considered\" entry",
            "docs/DEPENDENCIES.md section for partial has no \"Attack surface\" entry",
        ]
    );
}

#[test]
fn members_inherit_external_crates_or_declare_their_own() {
    let manifest = r#"
        [package]
        name = "member"
        [dependencies]
        serde = { workspace = true, features = ["derive"] }
        rtk-types = { workspace = true }
        local = { path = "../local" }
        direct = "1"
        [dev-dependencies]
        from-git = { git = "https://example.invalid/x" }
        [build-dependencies]
        cc = { version = "1" }
        [target.'cfg(unix)'.dependencies]
        nix = { workspace = true }
        libc = "0.2"
    "#;

    let set = |names: &[&str]| {
        names
            .iter()
            .map(|n| (*n).to_owned())
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(
        member_deps(manifest),
        Ok(MemberDeps {
            inherited: set(&["nix", "rtk-types", "serde"]),
            own: set(&["cc", "direct", "from-git", "libc"]),
        })
    );
}

#[test]
fn used_entries_must_turn_default_features_off() {
    let manifest = r#"
        [workspace.dependencies]
        rtk-types = { path = "crates/rtk-types" }
        narrowed = { version = "1", default-features = false, features = ["std"] }
        defaults = { version = "1", features = ["derive"] }
        bare = "1"
        unused = "1"
    "#;
    let used = ["rtk-types", "narrowed", "defaults", "bare"]
        .map(String::from)
        .into();

    assert_eq!(
        default_features_on(manifest, &used),
        Ok(vec!["bare".to_owned(), "defaults".to_owned()])
    );
}

#[test]
fn the_dependency_manifest_covers_the_workspace() {
    let packages = packages().expect("cargo metadata");
    assert_eq!(check_workspace(&root(), &packages), Ok(Vec::new()));
    let mut unassessed = packages[0].clone();
    unassessed.name = "rtk-new".into();
    assert_eq!(
        check_workspace(&root(), &[unassessed]),
        Ok(vec!["rtk-new has no row in docs/COMPONENTS.md".to_owned()])
    );
}
