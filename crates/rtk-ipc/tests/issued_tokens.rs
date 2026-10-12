use proptest::prelude::*;
use rtk_ipc::{BearerToken, TokenRegistry};
use zeroize::Zeroizing;

#[test]
fn issued_credentials_import_without_changing_registry_identity() {
    let registry = TokenRegistry::new();
    let token = registry.mint(&mut rand_core::OsRng).unwrap();
    let original = token.authorization_header();
    for scheme in ["Bearer", "bearer", "BEARER"] {
        let imported = BearerToken::from_authorization(Zeroizing::new(format!(
            "{scheme} {}",
            &original.as_str()[7..]
        )))
        .unwrap();
        assert_eq!(
            registry.verify_authorization(imported.as_str()).unwrap(),
            token.id()
        );
    }
    registry.revoke(token.id());
    assert!(registry.verify_authorization(original.as_str()).is_err());
}
proptest! {
    #[test]
    fn arbitrary_authorization_input_is_bounded_and_never_panics(value in ".{0,1024}") {
        let accepted = BearerToken::from_authorization(Zeroizing::new(value.clone()));
        if let Ok(token) = accepted {
            let bytes = token.as_str().as_bytes();
            prop_assert!(bytes[..7].eq_ignore_ascii_case(b"Bearer "));
            let (id, secret) = token.as_str()[7..].split_once('.').unwrap();
            prop_assert!(!id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit()));
            prop_assert!(id.parse::<u64>().is_ok());
            prop_assert_eq!(secret.len(), 64);
            prop_assert!(secret.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
        }
    }
}
