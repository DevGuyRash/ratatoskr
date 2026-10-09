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

proptest! {
    #[test]
    fn malformed_register_and_source_never_panic(text in ".{0,4096}") {
        let _ = provenance::parse(&text);
        let _ = provenance::primitives(&text);
    }
}
