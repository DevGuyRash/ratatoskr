//! The forbid-unsafe check finds the attribute only where it really applies to the crate.

use std::path::Path;

use proptest::prelude::*;
use xtask::forbid_unsafe::{check, root_forbids_unsafe};
use xtask::workspace::{Package, packages};

#[test]
fn accepts_the_attribute_among_the_leading_inner_attributes() {
    for source in [
        "#![forbid(unsafe_code)]\nfn main() {}",
        "//! Docs.\n//!\n//! PRD: §21.\n#![forbid(unsafe_code)]\n",
        "/* licence */\n#![doc = \"a ] [ b\"]\n#![forbid( unsafe_code )]\nmod a;",
        "#![forbid(\n    missing_docs,\n    unsafe_code,\n)]\n",
        "\u{feff}#![allow(dead_code)]\n#![forbid(unsafe_code)]",
    ] {
        assert!(root_forbids_unsafe(source), "{source:?}");
    }
}

#[test]
fn rejects_anything_weaker_conditional_late_or_commented_out() {
    for source in [
        "",
        "fn main() {}",
        "#![deny(unsafe_code)]",
        "#![cfg_attr(not(test), forbid(unsafe_code))]",
        "// #![forbid(unsafe_code)]\nfn main() {}",
        "use std::fs;\n#![forbid(unsafe_code)]",
        "#[forbid(unsafe_code)]\nfn f() {}",
        "#![forbid(unsafe_op_in_unsafe_fn)]",
        "#![forbid(unsafe_code",
    ] {
        assert!(!root_forbids_unsafe(source), "{source:?}");
    }
}

proptest! {
    #[test]
    fn never_panics(source in "\\PC*") {
        let _ = root_forbids_unsafe(&source);
    }

    #[test]
    fn never_panics_on_attribute_like_input(source in "(#!\\[|\\]|\"|\\\\|forbid\\(|unsafe_code|\\)|/\\*|\\*/|//|\n| )*") {
        let _ = root_forbids_unsafe(&source);
    }
}

fn package(dir: &Path, name: &str, root: &str, lints: bool) -> Package {
    let crate_dir = dir.join(name);
    std::fs::create_dir_all(crate_dir.join("src")).expect("crate dir");
    let lints = if lints {
        "[lints]\nworkspace = true\n"
    } else {
        ""
    };
    let manifest = crate_dir.join("Cargo.toml");
    std::fs::write(&manifest, format!("[package]\nname = \"{name}\"\n{lints}")).expect("manifest");
    let lib = crate_dir.join("src/lib.rs");
    std::fs::write(&lib, root).expect("lib.rs");
    Package {
        name: name.to_owned(),
        manifest_path: manifest,
        deps: Vec::new(),
        roots: vec![lib],
    }
}

#[test]
fn every_crate_but_the_ffi_crate_must_forbid_unsafe_and_inherit_the_lints() {
    let dir = tempfile::tempdir().expect("temp dir");
    let packages = [
        package(dir.path(), "good", "#![forbid(unsafe_code)]\n", true),
        package(dir.path(), "no-attr", "pub fn f() {}\n", true),
        package(dir.path(), "no-lints", "#![forbid(unsafe_code)]\n", false),
        package(dir.path(), "rtk-ffi", "#![deny(unsafe_code)]\n", false),
    ];

    let found = check(&packages);

    assert_eq!(found.len(), 2, "{found:#?}");
    assert!(found[0].contains("no-attr") && found[0].contains("does not open with"));
    assert!(found[1].contains("no-lints") && found[1].contains("[lints] workspace = true"));
}

#[test]
fn named_binary_roots_are_crate_roots_too() {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut tool = package(dir.path(), "tool", "#![forbid(unsafe_code)]\n", true);
    let bin = dir.path().join("tool/src/bin/tool-cli.rs");
    std::fs::create_dir_all(bin.parent().expect("bin dir")).expect("bin dir");
    std::fs::write(&bin, "//! `tool-cli` binary.\n\nfn main() {}\n").expect("bin root");
    tool.roots.push(bin);

    let found = check(&[tool]);

    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(found[0].contains("tool-cli.rs") && found[0].contains("does not open with"));
}

#[test]
fn the_workspace_forbids_unsafe_code() {
    let packages = packages().expect("cargo metadata");
    assert_eq!(check(&packages), Vec::<String>::new());
}
