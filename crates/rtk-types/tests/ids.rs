//! Identifiers: canonical prefixed base32 text, typed so one kind of ID is never accepted
//! as another.

use proptest::prelude::*;
use rtk_types::{
    EffectId, HeaderDigest, LinkId, MessageRef, PrincipalId, SecretHandleId, Seq, SpaceId,
};

#[test]
fn text_form_is_prefix_colon_lowercase_base32() {
    assert_eq!(
        SpaceId::from_bytes([0; 16]).to_string(),
        format!("space:{}", "a".repeat(26))
    );
    let handle = SecretHandleId::from_bytes([0xff; 16]).to_string();
    assert!(handle.starts_with("secret:"), "{handle}");
    assert_eq!(handle.len(), "secret:".len() + 26);
    assert_eq!(
        EffectId::from_bytes([7; 32]).to_string().len(),
        "effect:".len() + 52
    );
}

#[test]
fn an_id_of_one_kind_does_not_parse_as_another() {
    let principal = PrincipalId::from_bytes([3; 16]).to_string();
    assert!(principal.parse::<SpaceId>().is_err());
    assert_eq!(
        principal.parse::<PrincipalId>().unwrap(),
        PrincipalId::from_bytes([3; 16])
    );
}

#[test]
fn non_canonical_text_is_rejected() {
    let canonical = SpaceId::from_bytes([0x5a; 16]).to_string();
    let bare = canonical.strip_prefix("space:").unwrap();
    for bad in [
        canonical.to_uppercase(),
        format!("Space:{bare}"),
        format!("space:{}", bare.to_uppercase()),
        format!("space:{bare}======"),
        format!("space:{}", &bare[..25]),
        format!("space:{bare}a"),
        format!("space: {bare}"),
        bare.to_owned(),
        // 128 bits leave two unused bits in the last character; they must be zero.
        format!("space:{}b", "a".repeat(25)),
        "space:".to_owned(),
        String::new(),
    ] {
        assert!(bad.parse::<SpaceId>().is_err(), "{bad:?} parsed");
    }
}

#[test]
fn bare_form_omits_the_prefix_for_url_paths() {
    let link = LinkId::from_bytes([9; 16]);
    let bare = link.to_bare_string();
    assert!(!bare.contains(':'));
    assert_eq!(LinkId::from_bare_str(&bare).unwrap(), link);
    assert!(LinkId::from_bare_str(&link.to_string()).is_err());
}

#[test]
fn json_uses_the_text_form() {
    let space = SpaceId::from_bytes([1; 16]);
    let json = serde_json::to_string(&space).unwrap();
    assert_eq!(json, format!("\"{space}\""));
    assert_eq!(serde_json::from_str::<SpaceId>(&json).unwrap(), space);
    assert!(serde_json::from_str::<SpaceId>("\"principal:aaaaaaaaaaaaaaaaaaaaaaaaaa\"").is_err());

    let reference = MessageRef {
        space,
        seq: Seq(42),
        header_digest: HeaderDigest::from_bytes([2; 32]),
    };
    let json = serde_json::to_string(&reference).unwrap();
    assert_eq!(
        serde_json::from_str::<MessageRef>(&json).unwrap(),
        reference
    );
}

proptest! {
    #[test]
    fn every_128_bit_value_round_trips(bytes in any::<[u8; 16]>()) {
        let id = SecretHandleId::from_bytes(bytes);
        prop_assert_eq!(id.to_string().parse::<SecretHandleId>().unwrap(), id);
        prop_assert_eq!(id.as_bytes(), &bytes);
    }

    #[test]
    fn every_256_bit_value_round_trips(bytes in any::<[u8; 32]>()) {
        let id = EffectId::from_bytes(bytes);
        prop_assert_eq!(id.to_string().parse::<EffectId>().unwrap(), id);
    }

    #[test]
    fn parsing_arbitrary_text_never_panics_and_accepts_only_canonical_forms(text in "space:[a-z2-7A-Z=]{0,30}|.{0,60}") {
        if let Ok(id) = text.parse::<SpaceId>() {
            prop_assert_eq!(id.to_string(), text);
        }
    }
}

#[test]
fn rejected_strings_are_never_echoed_in_serde_errors() {
    // A credential pasted where a handle belongs must not reach an error message or a log.
    // Assembled at run time so the source holds no token-shaped literal for secret scanners to flag.
    let canary = ["gh", "p_", "CANARYcanary0123456789abcdefCANARY"].concat();
    let err = serde_json::from_str::<SecretHandleId>(&format!("\"{canary}\""))
        .unwrap_err()
        .to_string();
    assert!(!err.contains("CANARY"), "{err}");
    assert!(err.contains("SecretHandleId"), "{err}");

    let custody = format!("\"operated-by {canary}\\n\"");
    let err = serde_json::from_str::<rtk_types::KeyCustody>(&custody)
        .unwrap_err()
        .to_string();
    assert!(!err.contains("CANARY"), "{err}");

    // An oversized rejected string is not copied into the error either.
    let oversized = format!("\"secret:{}\"", "x".repeat(1 << 20));
    let err = serde_json::from_str::<SecretHandleId>(&oversized)
        .unwrap_err()
        .to_string();
    assert!(err.len() < 200, "error of {} bytes", err.len());
    let err = serde_json::from_str::<rtk_types::Outcome>(&oversized)
        .unwrap_err()
        .to_string();
    assert!(err.len() < 200, "error of {} bytes", err.len());
}
