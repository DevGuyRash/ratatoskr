use biscuit_auth::{KeyPair, PrivateKey, builder::Algorithm};
use rtk_crypto::SeededRng;
use rtk_policy::*;
use rtk_types::{
    DurationMs, E3Stance, EffectClass, Generation, HasOutcome, OpClass, PrincipalId, SpaceId,
    Timestamp,
};

fn right(name: &str) -> Right {
    Right::new(name).unwrap()
}
fn holder() -> [u8; 32] {
    KeyPair::from(&PrivateKey::from_bytes(&[2; 32], Algorithm::Ed25519).unwrap())
        .public()
        .to_bytes()
        .try_into()
        .unwrap()
}
fn claims(name: &str, hours: u64) -> CapabilityClaims {
    CapabilityClaims::new(
        "issuer",
        "endpoint",
        holder(),
        [right(name)],
        Timestamp::UNIX_EPOCH,
        Timestamp::UNIX_EPOCH.saturating_add(DurationMs::from_hours(hours)),
    )
}
fn registry() -> OperationRegistry {
    let mut registry = OperationRegistry::core();
    registry
        .register(
            OperationDescriptor::new(
                "vendor.deploy",
                "vendor.args",
                [right("pay")],
                OpClass::Act,
                EffectClass::E3,
                E3Stance::AtMostOnce,
                false,
                false,
            )
            .unwrap(),
            ArgsSchema::any("vendor.args"),
        )
        .unwrap();
    registry
}
#[test]
fn sensitive_lifetimes_include_membership_and_registered_extension_rights() {
    let registry = registry();
    let issuer = CapabilityIssuer::from_bytes(&[1; 32]);
    for name in ["invite", "admit", "pay"] {
        let result = issuer.mint(
            &registry,
            Timestamp::UNIX_EPOCH,
            &claims(name, 2),
            &mut SeededRng::from_u64(1),
        );
        assert!(
            matches!(
                result,
                Err(PolicyError::BoundViolated(
                    rtk_types::Param::CapabilityTokenLifetimeSensitive
                ))
            ),
            "{name}"
        );
        let error = ScopedGrant::new(
            &registry,
            PrincipalId::from_bytes([1; 16]),
            right(name),
            GrantTarget::Space(SpaceId::from_bytes([1; 16])),
            Timestamp::UNIX_EPOCH,
            Timestamp::UNIX_EPOCH.saturating_add(DurationMs::from_hours(2)),
            Generation(1),
        )
        .unwrap_err();
        assert_eq!(
            error.outcome().to_string(),
            "bound-violated:capability-token-lifetime-sensitive"
        );
    }
}
#[test]
fn registered_extension_tokens_use_the_descriptor_right() {
    let registry = registry();
    let issuer = CapabilityIssuer::from_bytes(&[1; 32]);
    let token = issuer
        .mint(
            &registry,
            Timestamp::UNIX_EPOCH,
            &claims("pay", 1),
            &mut SeededRng::from_u64(1),
        )
        .unwrap();
    assert!(
        verify_capability(
            &registry,
            &token,
            issuer.root().unwrap(),
            Timestamp::UNIX_EPOCH,
            &OperationRequest::new("vendor.deploy", vec![]),
            "endpoint",
            holder(),
            &[],
            Timestamp::UNIX_EPOCH
        )
        .is_ok()
    );
}
