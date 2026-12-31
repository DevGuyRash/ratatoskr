use proptest::prelude::*;
use xtask::{inventory, provenance, workspace};

#[test]
fn all_src_obligations_are_checked_and_missing_adoption_fails() {
    let root = workspace::root();
    let metadata = inventory::metadata(&root).unwrap();
    let original = provenance::parse(
        &std::fs::read_to_string(root.join("xtask/security-components.toml")).unwrap(),
    )
    .unwrap();
    assert!(
        provenance::check(&root, &original, &metadata)
            .unwrap()
            .is_empty()
    );
    let mut missing = original.clone();
    missing.component.retain(|c| c.id != "SRC-01");
    assert!(
        provenance::check(&root, &missing, &metadata)
            .unwrap()
            .iter()
            .any(|p| p.contains("missing SRC-01"))
    );
    let mut custom = original.clone();
    custom.component[0].decision = "build".into();
    assert!(
        provenance::check(&root, &custom, &metadata)
            .unwrap()
            .iter()
            .any(|p| p.contains("must adopt"))
    );
    let mut provider = original.clone();
    provider.component[0].providers = vec!["rtk-mls:homebrew-mls".into()];
    assert!(
        provenance::check(&root, &provider, &metadata)
            .unwrap()
            .iter()
            .any(|p| p.contains("no longer adopts"))
    );
    let mut reviewed = original;
    reviewed.component[9].review = "reviewed".into();
    assert!(
        provenance::check(&root, &reviewed, &metadata)
            .unwrap()
            .iter()
            .any(|p| p.contains("cannot grant reviewed"))
    );
}

#[test]
fn first_party_primitive_implementations_are_refused() {
    assert!(!provenance::primitives("#[cfg(test)] use safe::Something as Digest; struct Homebrew; impl sha2::Digest for Homebrew {}").unwrap().is_empty());
    assert!(
        !provenance::primitives(
            "use sha2::Digest as Local; struct Homebrew; impl Local for Homebrew {}"
        )
        .unwrap()
        .is_empty()
    );
    assert!(
        !provenance::primitives("struct Homebrew; impl sha2::Digest for Homebrew {}")
            .unwrap()
            .is_empty()
    );
    assert!(
        provenance::primitives("fn hash(bytes: &[u8]) { let _ = sha2::Sha256::digest(bytes); }")
            .unwrap()
            .is_empty()
    );
}

#[cfg(unix)]
#[test]
fn source_scans_refuse_symlink_escape() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("xtask")).unwrap();
    std::fs::create_dir(root.path().join("crates")).unwrap();
    std::fs::write(
        root.path().join("xtask/security-components.toml"),
        "component = []",
    )
    .unwrap();
    std::os::unix::fs::symlink(outside.path(), root.path().join("crates/escape")).unwrap();
    let metadata = inventory::Metadata {
        packages: vec![],
        resolve: None,
    };
    assert!(
        provenance::workspace(root.path(), &metadata)
            .unwrap_err()
            .contains("symlink")
    );
    std::fs::create_dir(root.path().join("src")).unwrap();
    std::os::unix::fs::symlink(outside.path(), root.path().join("src/escape")).unwrap();
    std::fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname = 'fixture'\n",
    )
    .unwrap();
    let package = workspace::Package {
        name: "rtk-policy".into(),
        manifest_path: root.path().join("Cargo.toml"),
        deps: vec![],
        roots: vec![],
    };
    assert!(
        xtask::sans_io::check(&[package])
            .unwrap_err()
            .contains("symlink")
    );
}

proptest! {
    #[test]
    fn malformed_register_and_source_never_panic(text in ".{0,4096}") {
        let _ = provenance::parse(&text);
        let _ = provenance::primitives(&text);
    }
}
