//! PRD §19. The operator must name the encryption and bound retention independently.
use rtk_kt::StorageDeclaration;

#[test]
fn storage_claim_needs_both_answers() {
    for method in ["volume: LUKS2", "storage-layer: encrypted block service"] {
        assert!(StorageDeclaration::new(method, Some(0)).qualified());
        assert!(!StorageDeclaration::new(method, None).qualified());
    }
    for method in [
        "",
        "not declared by the operator",
        "operating system storage",
        "none",
        "unspecified",
        "volume: ",
        "volume: NONE",
        "volume: unknown",
        "storage-layer: not declared by the operator",
        "volume: LUKS2\n",
    ] {
        assert!(
            !StorageDeclaration::new(method, Some(42)).qualified(),
            "{method:?}"
        );
    }
}
