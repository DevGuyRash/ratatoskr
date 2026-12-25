use biscuit_auth::{PrivateKey, builder::Algorithm};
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
    PrivateKey::from_bytes(&[2; 32], Algorithm::Ed25519)
        .unwrap()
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

#[test]
fn wildcard_attenuation_is_usable_and_never_widens() {
    let registry = OperationRegistry::core();
    let issuer = CapabilityIssuer::from_bytes(&[1; 32]);
    let root = issuer.root().unwrap();
    let delegator = PrivateKey::from_bytes(&[2; 32], Algorithm::Ed25519).unwrap();
    let child_holder = PrivateKey::from_bytes(&[3; 32], Algorithm::Ed25519)
        .unwrap()
        .public()
        .to_bytes()
        .try_into()
        .unwrap();
    for (parent, child, permitted) in [
        ("wake:*", "wake:normal", true),
        ("wake:normal", "wake:*", false),
        ("spend:ci", "spend", false),
    ] {
        let token = issuer
            .mint(
                &registry,
                Timestamp::UNIX_EPOCH,
                &claims(parent, 1),
                &mut SeededRng::from_u64(1),
            )
            .unwrap();
        let result = token.attenuate_to(
            root,
            &delegator,
            child_holder,
            &Attenuation {
                rights: Some([right(child)].into_iter().collect()),
                ..Default::default()
            },
            &mut SeededRng::from_u64(2),
        );
        assert_eq!(result.is_ok(), permitted, "{parent} -> {child}");
        if let Ok(child) = result {
            let operation = OperationRequest::new("wake", vec![]);
            assert!(
                verify_capability(
                    &registry,
                    &child,
                    root,
                    Timestamp::UNIX_EPOCH,
                    &operation,
                    "endpoint",
                    child_holder,
                    &[],
                    Timestamp::UNIX_EPOCH
                )
                .is_ok()
            );
            // Delegation attenuates authority; it does not revoke the ancestor's possession.
            assert!(
                verify_capability(
                    &registry,
                    &child,
                    root,
                    Timestamp::UNIX_EPOCH,
                    &operation,
                    "endpoint",
                    holder(),
                    &[],
                    Timestamp::UNIX_EPOCH
                )
                .is_ok()
            );
        }
    }
    assert!(!right("spend:ci").covers(&right("spend:*")));
}

#[test]
fn delegation_fact_fanout_is_bounded_by_signed_blocks() {
    use biscuit_auth::{Biscuit, BlockBuilder};
    let registry = OperationRegistry::core();
    let issuer = CapabilityIssuer::from_bytes(&[1; 32]);
    let root_key = PrivateKey::from_bytes(&[1; 32], Algorithm::Ed25519).unwrap();
    let token = issuer
        .mint(
            &registry,
            Timestamp::UNIX_EPOCH,
            &claims("send", 1),
            &mut SeededRng::from_u64(1),
        )
        .unwrap();
    let biscuit = Biscuit::from(token.to_bytes(), root_key.public()).unwrap();
    let delegator = PrivateKey::from_bytes(&[2; 32], Algorithm::Ed25519).unwrap();
    let mut source = String::new();
    for seed in 10..50 {
        let public = PrivateKey::from_bytes(&[seed; 32], Algorithm::Ed25519)
            .unwrap()
            .public()
            .to_bytes();
        let hex: String = public.iter().map(|b| format!("{b:02x}")).collect();
        source.push_str(&format!("delegate_to(hex:{hex});\n"));
    }
    let block = biscuit
        .third_party_request()
        .unwrap()
        .create_block(&delegator, BlockBuilder::new().code(source).unwrap())
        .unwrap();
    let child = biscuit
        .append_third_party_with_key(
            delegator.public(),
            block,
            PrivateKey::from_bytes(&[42; 32], Algorithm::Ed25519).unwrap(),
        )
        .unwrap();
    let child = CapabilityToken::from_bytes(child.to_vec().unwrap()).unwrap();
    assert!(matches!(
        verify_capability(
            &registry,
            &child,
            issuer.root().unwrap(),
            Timestamp::UNIX_EPOCH,
            &OperationRequest::new("send", vec![]),
            "endpoint",
            holder(),
            &[],
            Timestamp::UNIX_EPOCH
        ),
        Err(PolicyError::InvalidToken)
    ));
}

use proptest::prelude::*;
proptest! {
    #[test]
    fn mutations_of_signed_tokens_never_gain_authority(index in any::<usize>(), bit in 0u8..8) {
        let registry = OperationRegistry::core();
        let issuer = CapabilityIssuer::from_bytes(&[1;32]);
        let root = issuer.root().unwrap();
        let space = SpaceId::from_bytes([1;16]);
        let mut original = claims("send",1);
        original.scopes.insert(format!("space:{space}"));
        original.constraints.insert(Constraint::WakeCeiling(rtk_types::WakeLevel::Normal));
        let token = issuer.mint(&registry,Timestamp::UNIX_EPOCH,&original,&mut SeededRng::from_u64(1)).unwrap();
        let mut request = OperationRequest::new("send",vec![]);
        request.space = Some(space);
        // Start on a valid, signed parsing path, then mutate every region of its wire encoding.
        prop_assert!(verify_capability(&registry,&token,root,Timestamp::UNIX_EPOCH,&request,"endpoint",holder(),&[],Timestamp::UNIX_EPOCH).is_ok());
        let mut bytes = token.to_bytes();
        let index = index % bytes.len();
        bytes[index] ^= 1 << bit;
        let mutated = CapabilityToken::from_bytes(bytes).unwrap();
        if let Ok(verified) = verify_capability(&registry,&mutated,root,Timestamp::UNIX_EPOCH,&request,"endpoint",holder(),&[],Timestamp::UNIX_EPOCH) {
            prop_assert_eq!(&verified.rights,&original.rights);
            prop_assert!(verified.expires <= original.expires);
            prop_assert!(verified.constraints.contains(&Constraint::WakeCeiling(rtk_types::WakeLevel::Normal)));
            request.space = Some(SpaceId::from_bytes([2;16]));
            prop_assert!(verify_capability(&registry,&mutated,root,Timestamp::UNIX_EPOCH,&request,"endpoint",holder(),&[],Timestamp::UNIX_EPOCH).is_err());
        }
    }
}

#[test]
fn parameterized_spend_tokens_cannot_cross_ledgers() {
    let registry = OperationRegistry::core();
    let issuer = CapabilityIssuer::from_bytes(&[1; 32]);
    let token = issuer
        .mint(
            &registry,
            Timestamp::UNIX_EPOCH,
            &claims("spend:ci", 1),
            &mut SeededRng::from_u64(1),
        )
        .unwrap();
    let mut request = OperationRequest::new("spend", vec![]);
    request.budget = Some("production".into());
    assert!(
        verify_capability(
            &registry,
            &token,
            issuer.root().unwrap(),
            Timestamp::UNIX_EPOCH,
            &request,
            "endpoint",
            holder(),
            &[],
            Timestamp::UNIX_EPOCH
        )
        .is_err()
    );
    request.budget = Some("ci".into());
    assert!(
        verify_capability(
            &registry,
            &token,
            issuer.root().unwrap(),
            Timestamp::UNIX_EPOCH,
            &request,
            "endpoint",
            holder(),
            &[],
            Timestamp::UNIX_EPOCH
        )
        .is_ok()
    );
}

#[test]
fn no_external_effects_uses_the_registry_class() {
    let registry = registry();
    let issuer = CapabilityIssuer::from_bytes(&[1; 32]);
    let mut claims = claims("pay", 1);
    claims.constraints.insert(Constraint::NoExternalEffects);
    let token = issuer
        .mint(
            &registry,
            Timestamp::UNIX_EPOCH,
            &claims,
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
        .is_err()
    );
}

#[test]
fn public_transport_removes_the_bearer_proof_and_keeps_revocation_ids() {
    let issuer = CapabilityIssuer::from_bytes(&[1; 32]);
    let root = issuer.root().unwrap();
    let mint = |seed| {
        issuer
            .mint(
                &registry(),
                Timestamp::UNIX_EPOCH,
                &claims("send", 1).with_bearer_class(BearerClass::Gateway),
                &mut SeededRng::from_u64(seed),
            )
            .unwrap()
    };
    let token = mint(17);
    assert_eq!(token.to_bytes(), mint(17).to_bytes());
    assert_ne!(token.to_bytes(), mint(18).to_bytes());
    assert!(
        token
            .sealed_bytes(CapabilityIssuer::from_bytes(&[9; 32]).root().unwrap())
            .is_err()
    );
    let sealed = CapabilityToken::from_bytes(token.sealed_bytes(root).unwrap()).unwrap();
    assert_ne!(token.to_bytes(), sealed.to_bytes());
    assert_eq!(
        sealed.revocation_ids(root).unwrap(),
        token.revocation_ids(root).unwrap()
    );
    assert!(sealed.sealed_bytes(root).is_err());
    let key = PrivateKey::from_bytes(&[1; 32], Algorithm::Ed25519).unwrap();
    let parsed = biscuit_auth::Biscuit::from(sealed.to_bytes(), key.public()).unwrap();
    assert!(
        parsed
            .append_with_key(&key, biscuit_auth::BlockBuilder::new())
            .is_err()
    );
}

#[test]
fn long_holder_discovery_does_not_exhaust_the_final_authorization_budget() {
    let registry = registry();
    let issuer = CapabilityIssuer::from_bytes(&[1; 32]);
    let root = issuer.root().unwrap();
    let now = Timestamp::UNIX_EPOCH;
    let mut rng = SeededRng::from_u64(27);
    let mut token = issuer
        .mint(&registry, now, &claims("pay", 1), &mut rng)
        .unwrap();
    let mut previous = PrivateKey::from_bytes(&[2; 32], Algorithm::Ed25519).unwrap();
    // Holder discovery visits at least 1 + ... + 45 facts across separate queries.
    for index in 3..=47 {
        let next = PrivateKey::from_bytes(&[index; 32], Algorithm::Ed25519).unwrap();
        token = token
            .attenuate_to(
                root,
                &previous,
                next.public().to_bytes().try_into().unwrap(),
                &Attenuation::default(),
                &mut rng,
            )
            .unwrap();
        previous = next;
    }
    let presented = previous.public().to_bytes().try_into().unwrap();
    let request = OperationRequest::new("vendor.deploy", vec![]);
    verify_capability(
        &registry,
        &token,
        root,
        now,
        &request,
        "endpoint",
        presented,
        &[],
        now,
    )
    .unwrap();
    assert!(
        verify_capability(
            &registry,
            &token,
            root,
            now,
            &request,
            "endpoint",
            [0; 32],
            &[],
            now
        )
        .is_err()
    );
}

#[test]
fn signed_token_at_byte_ceiling_authorizes_but_one_more_byte_is_rejected() {
    let key = PrivateKey::from_bytes(&[1; 32], Algorithm::Ed25519).unwrap();
    let next = PrivateKey::from_bytes(&[3; 32], Algorithm::Ed25519).unwrap();
    let hex: String = holder().iter().map(|b| format!("{b:02x}")).collect();
    let signed = |padding| {
        let source = format!(
            r#"issuer("issuer"); audience("endpoint"); holder(hex:{hex});
            right("pay"); issued_at(1970-01-01T00:00:00Z); expires(1970-01-01T00:05:00Z);
            check if time($now), expires($e), $now <= $e; padding("{}");"#,
            "p".repeat(padding)
        );
        biscuit_auth::Biscuit::builder()
            .code(source)
            .unwrap()
            .build_with_key_pair(&key, Default::default(), &next)
            .unwrap()
            .to_vec()
            .unwrap()
    };
    // Both lengths stay in the same protobuf length-prefix range.
    let overhead = signed(MAX_TOKEN_BYTES).len() - MAX_TOKEN_BYTES;
    let at_limit = signed(MAX_TOKEN_BYTES - overhead);
    assert_eq!(at_limit.len(), MAX_TOKEN_BYTES);
    let token = CapabilityToken::from_bytes(at_limit).unwrap();
    let now = Timestamp::UNIX_EPOCH;
    let root = CapabilityIssuer::from_bytes(&[1; 32]).root().unwrap();
    verify_capability(
        &registry(),
        &token,
        root,
        now,
        &OperationRequest::new("vendor.deploy", vec![]),
        "endpoint",
        holder(),
        &[],
        now,
    )
    .unwrap();
    let over = signed(MAX_TOKEN_BYTES - overhead + 1);
    assert_eq!(over.len(), MAX_TOKEN_BYTES + 1);
    assert!(matches!(
        CapabilityToken::from_bytes(over),
        Err(PolicyError::TokenTooLarge)
    ));
}
