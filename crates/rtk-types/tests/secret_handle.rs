//! A secret handle shows what §7.11 says it shows, and can never omit the pass-through label.

use rtk_types::{
    EnforcementClass, HandleUse, MraClass, REVEAL_EQUIVALENT_LABEL, SecretHandle, SecretHandleId,
    SecretKind, Timestamp, UseClass,
};

fn use_of(name: &str, class: UseClass) -> HandleUse {
    HandleUse {
        name: name.to_owned(),
        class,
        enforcement: EnforcementClass::X1,
    }
}

fn handle(uses: Vec<HandleUse>, labels: Vec<String>) -> SecretHandle {
    SecretHandle::new(
        SecretHandleId::from_bytes([4; 16]),
        "GitHub token".to_owned(),
        SecretKind::Token,
        uses,
        Some(10),
        Timestamp::from_millis(1_800_000_000_000),
        labels,
    )
}

#[test]
fn the_handle_id_reads_secret_colon_id() {
    let h = handle(vec![], vec![]);
    assert!(h.id().to_string().starts_with("secret:"));
    assert_eq!(h.display_name(), "GitHub token");
    assert_eq!(h.kind(), SecretKind::Token);
    assert_eq!(h.budget_remaining(), Some(10));
}

#[test]
fn a_pass_through_use_always_carries_the_reveal_equivalent_label() {
    let bound = use_of("bound:github:get_repo", UseClass::Mediated(MraClass::Mra2));
    let pass_through = use_of("http-header", UseClass::Mediated(MraClass::Mra4));

    assert!(handle(vec![bound.clone()], vec![]).labels().is_empty());

    let h = handle(vec![bound.clone(), pass_through.clone()], vec![]);
    assert_eq!(h.labels(), [REVEAL_EQUIVALENT_LABEL]);
    assert_eq!(
        REVEAL_EQUIVALENT_LABEL,
        "reveal-equivalent if your agent tries."
    );

    let already = handle(vec![pass_through], vec![REVEAL_EQUIVALENT_LABEL.to_owned()]);
    assert_eq!(already.labels().len(), 1, "the label is not duplicated");
}

#[test]
fn handles_serialize_and_deserialization_restores_the_label() {
    let h = handle(
        vec![use_of("veiled:env", UseClass::Veiled)],
        vec!["reviewed, not tested.".to_owned()],
    );
    let json = serde_json::to_string(&h).unwrap();
    assert_eq!(serde_json::from_str::<SecretHandle>(&json).unwrap(), h);

    let stripped = serde_json::json!({
        "id": SecretHandleId::from_bytes([4; 16]).to_string(),
        "display_name": "x",
        "kind": "password",
        "uses": [{ "name": "http-basic", "class": "MRA-4", "enforcement": "X2" }],
        "budget_remaining": null,
        "expiry": 0,
        "labels": [],
    });
    let restored: SecretHandle = serde_json::from_value(stripped).unwrap();
    assert_eq!(restored.labels(), [REVEAL_EQUIVALENT_LABEL]);
}
