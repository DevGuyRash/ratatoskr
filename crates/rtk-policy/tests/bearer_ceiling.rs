use biscuit_auth::{Biscuit, PrivateKey, builder::Algorithm};
use rtk_crypto::SeededRng;
use rtk_policy::*;
use rtk_types::{DurationMs, E3Stance, EffectClass, OpClass, Timestamp};

#[test]
fn bearer_ceiling_covers_registry_classes_at_mint_and_verification() {
    let mut registry = OperationRegistry::core();
    registry
        .register(
            OperationDescriptor::new(
                "vendor.deploy",
                "vendor.args",
                [Right::new("pay").unwrap()],
                OpClass::Act,
                EffectClass::E3,
                E3Stance::AtMostOnce,
                false,
                false,
            )
            .unwrap(),
        )
        .unwrap();
    let issuer = CapabilityIssuer::from_bytes(&[1; 32]);
    let key = PrivateKey::from_bytes(&[1; 32], Algorithm::Ed25519).unwrap();
    let holder: [u8; 32] = PrivateKey::from_bytes(&[2; 32], Algorithm::Ed25519)
        .unwrap()
        .public()
        .to_bytes()
        .try_into()
        .unwrap();
    let holder_hex: String = holder.iter().map(|b| format!("{b:02x}")).collect();
    for class in [BearerClass::Link, BearerClass::Gateway] {
        for (right, op) in [
            ("webhook:register", "webhook:register"),
            ("webhook:any", "webhook:any"),
            ("grant:issue", "grant:issue"),
            ("consent:narrow", "consent:narrow"),
            ("delegate:spawn", "delegate:spawn"),
            ("controller:change", "controller:change"),
            ("approval:sign", "approval.sign"),
            ("secret:use", "secret.use"),
            ("claim", "claim"),
            ("pay", "vendor.deploy"),
        ] {
            // §17.4 gives a gateway delegate claims by name; a link never grants one.
            if (class, right) == (BearerClass::Gateway, "claim") {
                continue;
            }
            let claims = CapabilityClaims::new(
                "issuer",
                "endpoint",
                holder,
                [Right::new(right).unwrap()],
                Timestamp::UNIX_EPOCH,
                Timestamp::UNIX_EPOCH.saturating_add(DurationMs::from_mins(5)),
            )
            .with_bearer_class(class);
            assert!(
                issuer
                    .mint(
                        &registry,
                        Timestamp::UNIX_EPOCH,
                        &claims,
                        &mut SeededRng::from_u64(1)
                    )
                    .is_err(),
                "mint {right}"
            );
            // A remote issuer can skip our mint helper. Verification must apply the same ceiling.
            let source = format!(
                "issuer(\"issuer\"); audience(\"endpoint\"); holder(hex:{}); right(\"{}\"); issued_at(1970-01-01T00:00:00Z); expires(1970-01-01T00:05:00Z); bearer(\"{}\");",
                holder_hex,
                right,
                if class == BearerClass::Link {
                    "link"
                } else {
                    "gateway"
                }
            );
            let raw = Biscuit::builder()
                .code(source)
                .unwrap()
                .build_with_key_pair(
                    &key,
                    Default::default(),
                    &PrivateKey::from_bytes(&[3; 32], Algorithm::Ed25519).unwrap(),
                )
                .unwrap();
            let token = CapabilityToken::from_bytes(raw.to_vec().unwrap()).unwrap();
            assert!(
                matches!(
                    verify_capability(
                        &registry,
                        &token,
                        issuer.root().unwrap(),
                        Timestamp::UNIX_EPOCH,
                        &OperationRequest::new(op, vec![]),
                        "endpoint",
                        holder,
                        &[],
                        Timestamp::UNIX_EPOCH
                    ),
                    Err(PolicyError::PolicyDenied)
                ),
                "verify {right}"
            );
        }
        let allowed: &[&str] = match class {
            BearerClass::Link => &["send"],
            BearerClass::Gateway => &["send", "claim"],
        };
        for right in allowed {
            let claims = CapabilityClaims::new(
                "issuer",
                "endpoint",
                holder,
                [Right::new(*right).unwrap()],
                Timestamp::UNIX_EPOCH,
                Timestamp::UNIX_EPOCH.saturating_add(DurationMs::from_mins(5)),
            )
            .with_bearer_class(class);
            let token = issuer
                .mint(
                    &registry,
                    Timestamp::UNIX_EPOCH,
                    &claims,
                    &mut SeededRng::from_u64(1),
                )
                .unwrap();
            verify_capability(
                &registry,
                &token,
                issuer.root().unwrap(),
                Timestamp::UNIX_EPOCH,
                &OperationRequest::new(*right, vec![]),
                "endpoint",
                holder,
                &[],
                Timestamp::UNIX_EPOCH,
            )
            .unwrap_or_else(|error| panic!("{class:?} {right}: {error}"));
        }
    }
}
