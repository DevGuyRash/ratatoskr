//! PRD §19. The operator must name the encryption and bound retention independently.
use rtk_kt::{EncryptionLayer, StorageDeclaration};

#[test]
fn storage_claim_needs_independent_answers() {
    for layer in [EncryptionLayer::Volume, EncryptionLayer::StorageLayer] {
        let claim = |method, days| StorageDeclaration::new(Some(layer), method, days);
        let actual = claim("  specific method  ", Some(0));
        assert!(actual.qualified());
        assert!(actual.to_string().contains("  specific method  "));
        assert!(!claim("LUKS2", None).qualified());
        assert!(!claim("LUKS2", Some(u64::MAX)).qualified());
        for method in [
            "",
            " ",
            "METHOD",
            "volume: METHOD",
            "storage-layer: METHOD",
            "a\nb",
        ] {
            assert!(!claim(method, Some(42)).qualified());
        }
    }
    for layer in [None, Some(EncryptionLayer::None)] {
        for method in [
            "volume: LUKS2",
            "volume: not encrypted",
            "volume: plaintext",
            "volume: none yet",
        ] {
            let storage = StorageDeclaration::new(layer, method, Some(42));
            assert!(!storage.qualified());
            assert!(storage.to_string().contains(method));
        }
    }
}

/// What `server init` of `main` wrote for an operator who answered nothing, and the help's
/// own placeholder, after the operator adds a layer and a number of days.
#[test]
fn the_programs_own_non_answers_are_unqualified() {
    let qualified: Vec<_> = [
        "not declared by the operator",
        "operating system storage",
        "<METHOD>",
    ]
    .into_iter()
    .filter(|method| {
        StorageDeclaration::new(Some(EncryptionLayer::Volume), method, Some(42)).qualified()
    })
    .collect();
    assert!(qualified.is_empty(), "{qualified:?}");
}
