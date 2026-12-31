use biscuit_auth::builder::Algorithm;
use biscuit_auth::{Biscuit, BlockBuilder, PrivateKey};
use proptest::{prop_assert, prop_assert_eq};
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_policy::*;
use rtk_proto::{
    ConsentAction, ConsentDecision, ConsentManifest, ConsentRule, ConsentScope, ConsentSubject,
    PrincipalKind,
};
use rtk_types::{
    ControllerSeparation, EffectClass, EnforcementClass, Generation, HasOutcome, LinkLevel,
    OpClass, ReachClass, SpaceId, Timestamp, WakeLevel,
};
use std::collections::{BTreeMap, BTreeSet};

proptest::proptest! {
    #[test]
    fn narrowing_property_rejects_every_expiry_extension(old_ms in 1u64..10_000, extension in 1u64..10_000) {
        let principal = rtk_types::PrincipalId::from_bytes([49; 16]);
        let old = ConsentManifest {
            principal,
            version: 1,
            base_version: None,
            rules: vec![ConsentRule::new(
                ConsentSubject::Anyone,
                ConsentAction::Wake,
                ConsentDecision::Allow,
                Some(WakeLevel::Normal),
                ConsentScope::Global,
                Some(Timestamp::from_millis(old_ms)),
                false,
                None,
                None,
            ).unwrap()],
            issued_at: Timestamp::UNIX_EPOCH,
        };
        let extended = ConsentManifest {
            principal,
            version: 2,
            base_version: Some(1),
            rules: vec![ConsentRule::new(
                ConsentSubject::Anyone,
                ConsentAction::Wake,
                ConsentDecision::Allow,
                Some(WakeLevel::Normal),
                ConsentScope::Global,
                Some(Timestamp::from_millis(old_ms.saturating_add(extension))),
                false,
                None,
                None,
            ).unwrap()],
            issued_at: Timestamp::UNIX_EPOCH,
        };
        prop_assert!(validate_narrowing(&old, &extended).is_err());
    }

    #[test]
    fn token_parser_never_accepts_oversized_or_empty_bytes(size in 0usize..(MAX_TOKEN_BYTES + 2)) {
        let bytes = vec![0u8; size];
        let result = CapabilityToken::from_bytes(bytes);
        prop_assert_eq!(result.is_ok(), size > 0 && size <= MAX_TOKEN_BYTES);
    }


}

fn right(value: &str) -> Right {
    Right::new(value).unwrap()
}

fn public(seed: [u8; 32]) -> [u8; 32] {
    let private = PrivateKey::from_bytes(&seed, Algorithm::Ed25519).unwrap();
    private.public().to_bytes().try_into().unwrap()
}

#[test]
fn capability_mint_verify_and_bounds() {
    let now = Timestamp::from_millis(10_000_000);
    let issuer = CapabilityIssuer::from_bytes(&[7; 32]);
    let holder = [9; 32];
    let claims = CapabilityClaims::new(
        "authority",
        "endpoint",
        holder,
        [right("send")],
        now,
        now.saturating_add(rtk_types::DurationMs::from_hours(2)),
    );
    let mut rng = SeededRng::from_u64(7);
    let token = issuer
        .mint(&OperationRegistry::core(), now, &claims, &mut rng)
        .unwrap();
    let root = issuer.root().unwrap();
    let request = OperationRequest::new("send", vec![]);
    let verified = verify_capability(
        &OperationRegistry::core(),
        &token,
        root,
        now,
        &request,
        "endpoint",
        holder,
        &[],
        now,
    )
    .unwrap();
    assert!(verified.rights.contains(&right("send")));
    assert_eq!(
        verify_capability(
            &OperationRegistry::core(),
            &token,
            root,
            now,
            &request,
            "endpoint",
            [8; 32],
            &[],
            now
        )
        .unwrap_err()
        .outcome(),
        rtk_types::Outcome::PolicyDenied
    );

    let sensitive = CapabilityClaims::new(
        "authority",
        "endpoint",
        holder,
        [right("spend")],
        now,
        now.saturating_add(rtk_types::DurationMs::from_hours(2)),
    );
    assert!(matches!(
        issuer.mint(&OperationRegistry::core(), now, &sensitive, &mut rng),
        Err(PolicyError::BoundViolated(
            rtk_types::Param::CapabilityTokenLifetimeSensitive
        ))
    ));
}

#[test]
fn registry_rights_and_sensitive_lifetimes_follow_descriptors() {
    let now = Timestamp::from_millis(10_000_000);
    let issuer = CapabilityIssuer::from_bytes(&[61; 32]);
    let holder = public([62; 32]);
    let mut rng = SeededRng::from_u64(63);
    let secret = CapabilityClaims::new(
        "authority",
        "endpoint",
        holder,
        [right("secret:use")],
        now,
        now.saturating_add(rtk_types::DurationMs::from_mins(30)),
    );
    let token = issuer
        .mint(&OperationRegistry::core(), now, &secret, &mut rng)
        .unwrap();
    assert!(
        verify_capability(
            &OperationRegistry::core(),
            &token,
            issuer.root().unwrap(),
            now,
            &OperationRequest::new("secret.use", vec![]),
            "endpoint",
            holder,
            &[],
            now,
        )
        .is_ok()
    );

    let send = CapabilityClaims::new(
        "authority",
        "endpoint",
        holder,
        [right("send")],
        now,
        now.saturating_add(rtk_types::DurationMs::from_hours(2)),
    );
    let token = issuer
        .mint(&OperationRegistry::core(), now, &send, &mut rng)
        .unwrap();
    assert!(
        verify_capability(
            &OperationRegistry::core(),
            &token,
            issuer.root().unwrap(),
            now,
            &OperationRequest::new("join.request", vec![]),
            "endpoint",
            holder,
            &[],
            now,
        )
        .is_ok()
    );

    for operation in ["webhook:register", "vendor.external.call"] {
        let claims = CapabilityClaims::new(
            "authority",
            "endpoint",
            holder,
            [right(operation)],
            now,
            now.saturating_add(rtk_types::DurationMs::from_hours(2)),
        );
        assert!(matches!(
            issuer.mint(&OperationRegistry::core(), now, &claims, &mut rng),
            Err(PolicyError::BoundViolated(
                rtk_types::Param::CapabilityTokenLifetimeSensitive
            ))
        ));
    }
}

#[test]
fn delegate_scope_facts_cannot_widen_an_existing_scope() {
    let now = Timestamp::from_millis(20_000);
    let issuer = CapabilityIssuer::from_bytes(&[64; 32]);
    let delegator = PrivateKey::from_bytes(&[65; 32], Algorithm::Ed25519).unwrap();
    let delegator_holder: [u8; 32] = delegator.public().to_bytes().try_into().unwrap();
    let first = SpaceId::from_bytes([66; 16]);
    let second = SpaceId::from_bytes([67; 16]);
    let mut claims = CapabilityClaims::new(
        "authority",
        "endpoint",
        delegator_holder,
        [right("send")],
        now,
        now.saturating_add(rtk_types::DurationMs::from_mins(30)),
    );
    claims.scopes.insert(format!("space:{first}"));
    let token = issuer
        .mint(
            &OperationRegistry::core(),
            now,
            &claims,
            &mut SeededRng::from_u64(68),
        )
        .unwrap();
    let delegate_holder = public([69; 32]);
    let child = token
        .attenuate_to(
            issuer.root().unwrap(),
            &delegator,
            delegate_holder,
            &Attenuation::default(),
            &mut SeededRng::from_u64(70),
        )
        .unwrap();
    let root_key =
        biscuit_auth::PublicKey::from_bytes(issuer.root().unwrap().as_bytes(), Algorithm::Ed25519)
            .unwrap();
    let biscuit = Biscuit::from(child.to_bytes(), root_key).unwrap();
    let delegate = PrivateKey::from_bytes(&[69; 32], Algorithm::Ed25519).unwrap();
    let third_party = biscuit
        .third_party_request()
        .unwrap()
        .create_block(
            &delegate,
            BlockBuilder::new()
                .code(format!("scope(\"space:{second}\");"))
                .unwrap(),
        )
        .unwrap();
    let forged = biscuit
        .append_third_party_with_key(
            delegate.public(),
            third_party,
            PrivateKey::from_bytes(&[71; 32], Algorithm::Ed25519).unwrap(),
        )
        .unwrap();
    let forged = CapabilityToken::from_bytes(forged.to_vec().unwrap()).unwrap();
    let mut request = OperationRequest::new("send", vec![]);
    request.space = Some(second);
    assert_eq!(
        verify_capability(
            &OperationRegistry::core(),
            &forged,
            issuer.root().unwrap(),
            now,
            &request,
            "endpoint",
            delegate_holder,
            &[],
            now,
        )
        .unwrap_err()
        .outcome(),
        rtk_types::Outcome::PolicyDenied
    );
}

#[test]
fn unknown_constraints_fail_closed_and_member_constraints_wait_for_authority() {
    let now = Timestamp::from_millis(30_000);
    let issuer = CapabilityIssuer::from_bytes(&[72; 32]);
    let holder = public([73; 32]);
    let mut claims = CapabilityClaims::new(
        "authority",
        "endpoint",
        holder,
        [right("send")],
        now,
        now.saturating_add(rtk_types::DurationMs::from_mins(30)),
    );
    claims
        .constraints
        .insert(Constraint::Named("future".to_owned()));
    let token = issuer
        .mint(
            &OperationRegistry::core(),
            now,
            &claims,
            &mut SeededRng::from_u64(74),
        )
        .unwrap();
    assert!(matches!(
        verify_capability(
            &OperationRegistry::core(),
            &token,
            issuer.root().unwrap(),
            now,
            &OperationRequest::new("send", vec![]),
            "endpoint",
            holder,
            &[],
            now,
        ),
        Err(PolicyError::PolicyDenied)
    ));

    claims.constraints = [Constraint::MinimumEnforcement(EnforcementClass::X2)]
        .into_iter()
        .collect();
    let token = issuer
        .mint(
            &OperationRegistry::core(),
            now,
            &claims,
            &mut SeededRng::from_u64(75),
        )
        .unwrap();
    assert!(
        verify_capability(
            &OperationRegistry::core(),
            &token,
            issuer.root().unwrap(),
            now,
            &OperationRequest::new("send", vec![]),
            "endpoint",
            holder,
            &[],
            now,
        )
        .is_ok()
    );
}

#[test]
fn bearer_class_cannot_carry_ceiling_rights() {
    let now = Timestamp::from_millis(10_000);
    let issuer = CapabilityIssuer::from_bytes(&[50; 32]);
    let holder = public([51; 32]);
    let claims = CapabilityClaims::new(
        "authority",
        "endpoint",
        holder,
        [right("send"), right("spend:ledger")],
        now,
        now.saturating_add(rtk_types::DurationMs::from_mins(5)),
    )
    .with_bearer_class(BearerClass::Link);
    assert!(matches!(
        issuer.mint(
            &OperationRegistry::core(),
            now,
            &claims,
            &mut SeededRng::from_u64(52)
        ),
        Err(PolicyError::PolicyDenied)
    ));
}

#[test]
fn attenuation_can_only_narrow() {
    let now = Timestamp::from_millis(10_000_000);
    let issuer = CapabilityIssuer::from_bytes(&[11; 32]);
    let holder = public([12; 32]);
    let claims = CapabilityClaims::new(
        "authority",
        "endpoint",
        holder,
        [right("send"), right("claim")],
        now,
        now.saturating_add(rtk_types::DurationMs::from_hours(1)),
    );
    let mut rng = SeededRng::from_u64(8);
    let token = issuer
        .mint(&OperationRegistry::core(), now, &claims, &mut rng)
        .unwrap();
    let delegator = PrivateKey::from_bytes(&[12; 32], Algorithm::Ed25519).unwrap();
    let child_holder = public([13; 32]);
    let child = token
        .attenuate_to(
            issuer.root().unwrap(),
            &delegator,
            child_holder,
            &Attenuation {
                rights: Some([right("send")].into_iter().collect()),
                ..Default::default()
            },
            &mut rng,
        )
        .unwrap();
    let send = OperationRequest::new("send", vec![]);
    let child_send = verify_capability(
        &OperationRegistry::core(),
        &child,
        issuer.root().unwrap(),
        now,
        &send,
        "endpoint",
        child_holder,
        &[],
        now,
    );
    assert!(child_send.is_ok());
    let claim = OperationRequest::new("claim", vec![]);
    assert_eq!(
        verify_capability(
            &OperationRegistry::core(),
            &child,
            issuer.root().unwrap(),
            now,
            &claim,
            "endpoint",
            child_holder,
            &[],
            now,
        )
        .unwrap_err()
        .outcome(),
        rtk_types::Outcome::PolicyDenied
    );
}

#[test]
fn twice_attenuated_tokens_keep_holder_scope_and_lifetime_narrowing() {
    let now = Timestamp::from_millis(100_000);
    let issuer = CapabilityIssuer::from_bytes(&[97; 32]);
    let root_private = PrivateKey::from_bytes(&[98; 32], Algorithm::Ed25519).unwrap();
    let child_private = PrivateKey::from_bytes(&[99; 32], Algorithm::Ed25519).unwrap();
    let grandchild_private = PrivateKey::from_bytes(&[100; 32], Algorithm::Ed25519).unwrap();
    let root_holder: [u8; 32] = root_private.public().to_bytes().try_into().unwrap();
    let child_holder: [u8; 32] = child_private.public().to_bytes().try_into().unwrap();
    let grandchild_holder: [u8; 32] = grandchild_private.public().to_bytes().try_into().unwrap();
    let first_expiry = now.saturating_add(rtk_types::DurationMs::from_mins(20));
    let second_expiry = first_expiry;
    let claims = CapabilityClaims::new(
        "authority",
        "endpoint",
        root_holder,
        [right("send"), right("claim")],
        now,
        now.saturating_add(rtk_types::DurationMs::from_mins(30)),
    );
    let mut rng = SeededRng::from_u64(101);
    let root = issuer
        .mint(&OperationRegistry::core(), now, &claims, &mut rng)
        .unwrap();
    let first = root
        .attenuate_to(
            issuer.root().unwrap(),
            &root_private,
            child_holder,
            &Attenuation {
                rights: Some([right("send")].into_iter().collect()),
                expires: Some(first_expiry),
                ..Default::default()
            },
            &mut rng,
        )
        .unwrap();
    let second = first
        .attenuate_to(
            issuer.root().unwrap(),
            &child_private,
            grandchild_holder,
            &Attenuation::default(),
            &mut rng,
        )
        .unwrap();
    let twice_result = verify_capability(
        &OperationRegistry::core(),
        &second,
        issuer.root().unwrap(),
        now,
        &OperationRequest::new("send", vec![]),
        "endpoint",
        grandchild_holder,
        &[],
        now,
    );
    assert!(
        twice_result.is_ok(),
        "twice attenuation failed: {twice_result:?}"
    );
    assert!(matches!(
        second.attenuate_to(
            issuer.root().unwrap(),
            &grandchild_private,
            public([102; 32]),
            &Attenuation {
                expires: Some(first_expiry.saturating_add(rtk_types::DurationMs::from_mins(1))),
                ..Default::default()
            },
            &mut rng,
        ),
        Err(PolicyError::PolicyDenied)
    ));
    assert_eq!(
        verify_capability(
            &OperationRegistry::core(),
            &second,
            issuer.root().unwrap(),
            second_expiry.saturating_add(rtk_types::DurationMs::from_mins(1)),
            &OperationRequest::new("send", vec![]),
            "endpoint",
            grandchild_holder,
            &[],
            second_expiry.saturating_add(rtk_types::DurationMs::from_mins(1)),
        )
        .unwrap_err()
        .outcome(),
        rtk_types::Outcome::PolicyDenied
    );
}

#[test]
fn revocation_ancestor_expiry_and_audience_are_checked_at_use() {
    let now = Timestamp::from_millis(10_000_000);
    let issuer = CapabilityIssuer::from_bytes(&[103; 32]);
    let holder = public([104; 32]);
    let token = issuer
        .mint(
            &OperationRegistry::core(),
            now,
            &CapabilityClaims::new(
                "authority",
                "endpoint",
                holder,
                [right("send")],
                now,
                now.saturating_add(rtk_types::DurationMs::from_mins(5)),
            ),
            &mut SeededRng::from_u64(105),
        )
        .unwrap();
    let ids = token.revocation_ids(issuer.root().unwrap()).unwrap();
    assert!(matches!(
        verify_capability(
            &OperationRegistry::core(),
            &token,
            issuer.root().unwrap(),
            now,
            &OperationRequest::new("send", vec![]),
            "endpoint",
            holder,
            &ids,
            now
        ),
        Err(PolicyError::TokenRevoked)
    ));
    assert!(matches!(
        verify_capability(
            &OperationRegistry::core(),
            &token,
            issuer.root().unwrap(),
            now,
            &OperationRequest::new("send", vec![]),
            "other",
            holder,
            &[],
            now
        ),
        Err(PolicyError::PolicyDenied)
    ));
    assert!(matches!(
        verify_capability(
            &OperationRegistry::core(),
            &token,
            issuer.root().unwrap(),
            now.saturating_add(rtk_types::DurationMs::from_mins(6)),
            &OperationRequest::new("send", vec![]),
            "endpoint",
            holder,
            &[],
            now.saturating_add(rtk_types::DurationMs::from_mins(6))
        ),
        Err(PolicyError::PolicyDenied)
    ));
    assert!(matches!(
        verify_capability(
            &OperationRegistry::core(),
            &token,
            issuer.root().unwrap(),
            now,
            &OperationRequest::new("send", vec![]),
            "endpoint",
            holder,
            &[],
            now.saturating_add(rtk_types::DurationMs::from_mins(2))
        ),
        Err(PolicyError::PolicyInputStale)
    ));
    // A deployment, or the policy of a secret, chooses within the bound how old they may be.
    for (minutes, age, stands) in [(15, 10, true), (15, 16, false), (1, 2, false)] {
        let checked = rtk_policy::verify_capability_within(
            &OperationRegistry::core(),
            &token,
            issuer.root().unwrap(),
            now,
            &OperationRequest::new("send", vec![]),
            "endpoint",
            holder,
            &[],
            now.checked_sub(rtk_types::DurationMs::from_mins(age))
                .unwrap(),
            rtk_types::DurationMs::from_mins(minutes),
        );
        assert_eq!(checked.is_ok(), stands, "{minutes} {age}");
        if !stands {
            assert!(matches!(checked, Err(PolicyError::PolicyInputStale)));
        }
    }
    // News of revocations may be dated a minute ahead, and no more (§3.9).
    verify_capability(
        &OperationRegistry::core(),
        &token,
        issuer.root().unwrap(),
        now,
        &OperationRequest::new("send", vec![]),
        "endpoint",
        holder,
        &[],
        now.saturating_add(rtk_types::defaults::CLOCK_LEAD),
    )
    .unwrap();
}

#[test]
fn consent_lattice_lapses_to_ask_and_never_weakens_non_allow_rules() {
    let principal = rtk_types::PrincipalId::from_bytes([41; 16]);
    let deny = ConsentRule::new(
        ConsentSubject::Anyone,
        ConsentAction::Wake,
        ConsentDecision::Deny,
        None,
        ConsentScope::Global,
        Some(Timestamp::from_millis(2_000)),
        true,
        None,
        None,
    )
    .unwrap();
    let base = ConsentManifest {
        principal,
        version: 1,
        base_version: None,
        rules: vec![deny.clone()],
        issued_at: Timestamp::UNIX_EPOCH,
    };
    let shortened = ConsentManifest {
        principal,
        version: 2,
        base_version: Some(1),
        rules: vec![
            ConsentRule::new(
                ConsentSubject::Anyone,
                ConsentAction::Wake,
                ConsentDecision::Deny,
                None,
                ConsentScope::Global,
                Some(Timestamp::from_millis(1_000)),
                true,
                None,
                None,
            )
            .unwrap(),
        ],
        issued_at: Timestamp::UNIX_EPOCH,
    };
    assert!(matches!(
        validate_narrowing(&base, &shortened),
        Err(PolicyError::NonMonotoneConsent)
    ));
    let expired = evaluate_consent(
        Timestamp::from_millis(3_000),
        Some(PublishedConsent::new(Some(&base))),
        ConsentAction::Wake,
        &ConsentWorld::default(),
        PrincipalKind::Agent,
        None,
    );
    assert!(matches!(expired, ConsentResult::Ask));
    let ref_rule = ConsentRule::new(
        ConsentSubject::Anyone,
        ConsentAction::Wake,
        ConsentDecision::Deny,
        None,
        ConsentScope::Global,
        None,
        true,
        None,
        None,
    )
    .unwrap();
    let revealed = evaluate_consent(
        Timestamp::UNIX_EPOCH,
        Some(PublishedConsent::new(Some(&ConsentManifest {
            principal,
            version: 1,
            base_version: None,
            rules: vec![ref_rule],
            issued_at: Timestamp::UNIX_EPOCH,
        }))),
        ConsentAction::Wake,
        &ConsentWorld::default(),
        PrincipalKind::Agent,
        None,
    );
    assert!(matches!(
        revealed,
        ConsentResult::Deny {
            revealed_rule: Some(_)
        }
    ));
}

/// F3 lists org roles. Whoever administers a space names its roles, so one they call `human` does
/// not make its holder a person the org certified.
#[test]
fn a_space_role_named_like_a_kind_of_principal_is_not_that_kind() {
    let partner = rtk_types::OrgId::from_bytes([42; 16]);
    let policy = AgentConsentPolicy {
        own_org: Some(rtk_types::OrgId::from_bytes([41; 16])),
        allowed_org_roles: [(partner, "human".to_owned())].into_iter().collect(),
        ..Default::default()
    };
    let admission = |kind| {
        let world = ConsentWorld {
            sender: Some(rtk_types::PrincipalId::from_bytes([43; 16])),
            sender_org: Some(partner),
            sender_kind: Some(kind),
            sender_rights: [Right::new("invite").unwrap()].into_iter().collect(),
            space_confidentiality: Some(rtk_types::Confidentiality::Sealed),
            sender_roles: [(SpaceId::from_bytes([44; 16]), "human".to_owned())]
                .into_iter()
                .collect(),
            ..Default::default()
        };
        default_consent(
            ConsentAction::Admission,
            PrincipalKind::Agent,
            &world,
            Some(&policy),
        )
    };
    assert!(matches!(
        admission(PrincipalKind::Agent),
        ConsentResult::Deny { .. }
    ));
    assert!(matches!(
        admission(PrincipalKind::Human),
        ConsentResult::Ask
    ));
}

/// An operator can take back every action a manifest knows, whatever a controller allowed, and says
/// nothing about the others (§12.9: an org sets consent ceilings and can force nothing).
#[test]
fn an_operator_can_cap_every_action_of_a_manifest() {
    let me = rtk_types::PrincipalId::from_bytes([45; 16]);
    let now = Timestamp::UNIX_EPOCH;
    let world = ConsentWorld {
        sender: Some(rtk_types::PrincipalId::from_bytes([43; 16])),
        shared_space: true,
        ..Default::default()
    };
    let mut manifest = reference_agent_manifest(now, me, &AgentConsentPolicy::default()).unwrap();
    let actions = [
        ConsentAction::ReplyNotification,
        ConsentAction::Mention,
        ConsentAction::Wake,
        ConsentAction::Derivatives,
        ConsentAction::Observation,
    ];
    manifest.rules = actions
        .map(|action| {
            ConsentRule::new(
                ConsentSubject::Anyone,
                action,
                rtk_proto::ConsentDecision::Allow,
                None,
                rtk_proto::ConsentScope::Global,
                Some(now.saturating_add(rtk_types::DurationMs::from_days(1))),
                false,
                None,
                None,
            )
            .unwrap()
        })
        .into();
    let ask = |action, policy: &AgentConsentPolicy, manifest: Option<&ConsentManifest>| {
        evaluate_private_consent(
            now,
            manifest,
            action,
            &world,
            PrincipalKind::Agent,
            Some(policy),
        )
        .is_allow()
    };
    for action in actions {
        let policy = AgentConsentPolicy {
            refused: [action].into(),
            ..Default::default()
        };
        for other in actions {
            assert_eq!(ask(other, &policy, Some(&manifest)), other != action);
        }
        assert!(!ask(action, &policy, None), "without a manifest either");
    }

    use rtk_proto::DerivativeValue as Copies;
    let open = AgentConsentPolicy::default();
    assert_eq!(open.derivative_ceiling(), Copies::Allow);
    assert!(open.allows_bridge(Some("slack")) && open.allows_bridge(None));
    let capped = AgentConsentPolicy {
        derivatives: Some(Copies::WithinSpace),
        bridge_platforms: Some(["matrix".to_owned()].into()),
        ..Default::default()
    };
    assert_eq!(capped.derivative_ceiling(), Copies::WithinSpace);
    assert!(capped.allows_bridge(Some("matrix")));
    assert!(!capped.allows_bridge(Some("slack")) && !capped.allows_bridge(None));
}

#[test]
fn consent_defaults_are_action_specific_and_missing_manifest_is_not_allow() {
    let sender_org = rtk_types::OrgId::from_bytes([42; 16]);
    let sender = rtk_types::PrincipalId::from_bytes([43; 16]);
    let world = ConsentWorld {
        sender: Some(sender),
        sender_org: Some(sender_org),
        sender_roles: [(SpaceId::from_bytes([44; 16]), "ops".to_owned())]
            .into_iter()
            .collect(),
        operation: Some("message.send".to_owned()),
        secret_class: Some("S2".to_owned()),
        shared_space: true,
        ..Default::default()
    };
    let policy = AgentConsentPolicy {
        own_org: Some(sender_org),
        allowed_org_roles: [(sender_org, "ops".to_owned())].into_iter().collect(),
        operation_allow_list: ["message.send".to_owned()].into_iter().collect(),
        ..Default::default()
    };
    assert!(matches!(
        evaluate_private_consent(
            Timestamp::UNIX_EPOCH,
            None,
            ConsentAction::Contact,
            &world,
            PrincipalKind::Agent,
            Some(&policy),
        ),
        ConsentResult::Deny { .. }
    ));
    assert!(matches!(
        evaluate_private_consent(
            Timestamp::UNIX_EPOCH,
            None,
            ConsentAction::Dispatch,
            &world,
            PrincipalKind::Agent,
            Some(&policy),
        ),
        ConsentResult::Allow { .. }
    ));
    assert!(matches!(
        default_consent(
            ConsentAction::Secrets,
            PrincipalKind::Agent,
            &world,
            Some(&policy)
        ),
        ConsentResult::Allow { .. }
    ));
}

#[test]
fn f3_defaults_enforce_admission_secret_dispatch_and_posture_inputs() {
    let own_org = rtk_types::OrgId::from_bytes([76; 16]);
    let partner_org = rtk_types::OrgId::from_bytes([77; 16]);
    let sender = rtk_types::PrincipalId::from_bytes([78; 16]);
    let space = SpaceId::from_bytes([79; 16]);
    let policy = AgentConsentPolicy {
        initial_direct_introductions: false,
        own_org: Some(own_org),
        allowed_org_roles: [(partner_org, "partner".to_owned())].into_iter().collect(),
        contained_secret_principals: BTreeSet::new(),
        operation_allow_list: ["send".to_owned()].into_iter().collect(),
        approved_destinations: ["approved.example".to_owned()].into_iter().collect(),
        ..Default::default()
    };
    let mut world = ConsentWorld {
        sender: Some(sender),
        sender_org: Some(own_org),
        space: Some(space),
        space_confidentiality: Some(rtk_types::Confidentiality::Sealed),
        sender_rights: [right("invite")].into_iter().collect(),
        ..Default::default()
    };
    let manifest = reference_agent_manifest(Timestamp::UNIX_EPOCH, sender, &policy).unwrap();
    assert!(
        evaluate_private_consent(
            Timestamp::UNIX_EPOCH,
            Some(&manifest),
            ConsentAction::Admission,
            &world,
            PrincipalKind::Agent,
            Some(&policy)
        )
        .is_allow()
    );
    world.space_confidentiality = Some(rtk_types::Confidentiality::Transparent);
    assert!(matches!(
        default_consent(
            ConsentAction::Admission,
            PrincipalKind::Agent,
            &world,
            Some(&policy)
        ),
        ConsentResult::Deny { .. }
    ));
    world.sender_org = Some(partner_org);
    world.sender_roles.insert((space, "partner".to_owned()));
    world.space_confidentiality = Some(rtk_types::Confidentiality::Sealed);
    assert!(matches!(
        default_consent(
            ConsentAction::Admission,
            PrincipalKind::Agent,
            &world,
            Some(&policy)
        ),
        ConsentResult::Ask
    ));
    world.operation = Some("vendor.external.call".to_owned());
    world.operation_effect_class = Some(EffectClass::E3);
    assert!(matches!(
        default_consent(
            ConsentAction::Dispatch,
            PrincipalKind::Agent,
            &world,
            Some(&policy)
        ),
        ConsentResult::Ask
    ));
    world.shared_space = false;
    world.secret_class = Some("S1".to_owned());
    assert!(matches!(
        default_consent(
            ConsentAction::Secrets,
            PrincipalKind::Agent,
            &world,
            Some(&policy)
        ),
        ConsentResult::Deny { .. }
    ));
    world.secret_class = Some("S2".to_owned());
    world.secret_contained = true;
    assert!(matches!(
        default_consent(
            ConsentAction::Secrets,
            PrincipalKind::Agent,
            &world,
            Some(&policy)
        ),
        ConsentResult::Deny { .. }
    ));
    world.destination = Some("outside.example".to_owned());
    assert!(matches!(
        default_consent(
            ConsentAction::SpacePosture,
            PrincipalKind::Agent,
            &world,
            Some(&policy)
        ),
        ConsentResult::Deny { .. }
    ));
}

/// A service carries what is sealed to somebody else in a space it shares, and nothing more.
#[test]
fn a_service_carries_a_secret_it_cannot_open_and_takes_none() {
    let decided = |kind, class: &str, shared_space| {
        let world = ConsentWorld {
            shared_space,
            secret_class: Some(class.to_owned()),
            ..Default::default()
        };
        default_consent(ConsentAction::Secrets, kind, &world, None).is_allow()
    };
    assert!(decided(PrincipalKind::Service, "S1", true));
    assert!(!decided(PrincipalKind::Service, "S1", false));
    for class in ["S2", "S3"] {
        assert!(!decided(PrincipalKind::Service, class, true), "{class}");
    }
    assert!(!decided(PrincipalKind::Human, "S1", true));
}

#[test]
fn broker_filter_is_opt_in_biscuit_and_rechecked_by_endpoint_engine() {
    let principal = rtk_types::PrincipalId::from_bytes([80; 16]);
    let deny = ConsentRule::new(
        ConsentSubject::Anyone,
        ConsentAction::Contact,
        ConsentDecision::Deny,
        None,
        ConsentScope::Global,
        None,
        true,
        None,
        None,
    )
    .unwrap();
    let wake = ConsentRule::new(
        ConsentSubject::Anyone,
        ConsentAction::Wake,
        ConsentDecision::Allow,
        Some(WakeLevel::Normal),
        ConsentScope::Global,
        Some(Timestamp::from_millis(90_000)),
        false,
        None,
        None,
    )
    .unwrap();
    let manifest = ConsentManifest {
        principal,
        version: 1,
        base_version: None,
        rules: vec![deny, wake],
        issued_at: Timestamp::UNIX_EPOCH,
    };
    let opt_in = [
        RuleRef {
            action: ConsentAction::Contact,
            subject: "anyone".to_owned(),
            scope: "global".to_owned(),
            bridge: None,
        },
        RuleRef {
            action: ConsentAction::Wake,
            subject: "anyone".to_owned(),
            scope: "global".to_owned(),
            bridge: None,
        },
    ]
    .into_iter()
    .collect();
    let issuer = CapabilityIssuer::from_bytes(&[81; 32]);
    let holder = public([82; 32]);
    let filter = BrokerConsentFilter::issue(
        &manifest,
        &opt_in,
        &issuer,
        Timestamp::from_millis(1_000),
        "broker",
        holder,
        None,
        &mut SeededRng::from_u64(83),
    )
    .unwrap();
    assert!(filter.disclosed_to_host);
    assert!(filter.closed_to_introductions);
    assert!(
        !filter
            .permits(
                Timestamp::from_millis(1_000),
                ConsentAction::Contact,
                WakeLevel::None,
                &ConsentWorld::default(),
                &[],
                Timestamp::from_millis(1_000)
            )
            .unwrap()
    );
    assert!(
        filter
            .permits(
                Timestamp::from_millis(1_000),
                ConsentAction::Wake,
                WakeLevel::Normal,
                &ConsentWorld::default(),
                &[],
                Timestamp::from_millis(1_000)
            )
            .unwrap()
    );
    assert!(
        !filter
            .permits(
                Timestamp::from_millis(1_000),
                ConsentAction::Wake,
                WakeLevel::Urgent,
                &ConsentWorld::default(),
                &[],
                Timestamp::from_millis(1_000)
            )
            .unwrap()
    );
    assert!(
        filter
            .permits(
                Timestamp::from_millis(1_000),
                ConsentAction::Dispatch,
                WakeLevel::None,
                &ConsentWorld::default(),
                &[],
                Timestamp::from_millis(1_000)
            )
            .unwrap()
    );
    let deny_only = BrokerConsentFilter::issue(
        &manifest,
        &[RuleRef {
            action: ConsentAction::Contact,
            subject: "anyone".to_owned(),
            scope: "global".to_owned(),
            bridge: None,
        }]
        .into_iter()
        .collect(),
        &issuer,
        Timestamp::from_millis(1_000),
        "broker",
        holder,
        None,
        &mut SeededRng::from_u64(84),
    )
    .unwrap();
    assert!(
        !deny_only
            .permits(
                Timestamp::from_millis(1_000),
                ConsentAction::Contact,
                WakeLevel::None,
                &ConsentWorld::default(),
                &[],
                Timestamp::from_millis(1_000),
            )
            .unwrap()
    );
}

#[test]
fn concurrent_narrowing_replaces_a_broader_subject_rule() {
    let principal = rtk_types::PrincipalId::from_bytes([84; 16]);
    let sender = rtk_types::PrincipalId::from_bytes([85; 16]);
    let base_rule = ConsentRule::new(
        ConsentSubject::Anyone,
        ConsentAction::Contact,
        ConsentDecision::Allow,
        None,
        ConsentScope::Global,
        Some(Timestamp::from_millis(10_000)),
        false,
        None,
        None,
    )
    .unwrap();
    let base = ConsentManifest {
        principal,
        version: 1,
        base_version: None,
        rules: vec![base_rule.clone()],
        issued_at: Timestamp::UNIX_EPOCH,
    };
    let narrowed = ConsentManifest {
        principal,
        version: 2,
        base_version: Some(1),
        rules: vec![
            ConsentRule::new(
                ConsentSubject::Principal(sender),
                ConsentAction::Contact,
                ConsentDecision::Allow,
                None,
                ConsentScope::Global,
                Some(Timestamp::from_millis(10_000)),
                false,
                None,
                None,
            )
            .unwrap(),
        ],
        issued_at: Timestamp::UNIX_EPOCH,
    };
    let unchanged = ConsentManifest {
        principal,
        version: 2,
        base_version: Some(1),
        rules: vec![base_rule],
        issued_at: Timestamp::UNIX_EPOCH,
    };
    let merged = merge_narrowings(&base, &narrowed, &unchanged).unwrap();
    assert!(
        merged
            .rules
            .iter()
            .all(|rule| rule.subject() != &ConsentSubject::Anyone)
    );
}

#[test]
fn concurrent_consent_narrowings_take_the_strictest_ceiling_and_expiry() {
    let principal = rtk_types::PrincipalId::from_bytes([45; 16]);
    let subject = ConsentSubject::Principal(principal);
    let base_rule = |ceiling, expiry| {
        ConsentRule::new(
            subject.clone(),
            ConsentAction::Wake,
            ConsentDecision::Allow,
            Some(ceiling),
            ConsentScope::Global,
            Some(expiry),
            false,
            None,
            None,
        )
        .unwrap()
    };
    let base = ConsentManifest {
        principal,
        version: 1,
        base_version: None,
        rules: vec![base_rule(WakeLevel::Urgent, Timestamp::from_millis(9_000))],
        issued_at: Timestamp::UNIX_EPOCH,
    };
    let left = ConsentManifest {
        principal,
        version: 2,
        base_version: Some(1),
        rules: vec![base_rule(WakeLevel::Normal, Timestamp::from_millis(8_000))],
        issued_at: Timestamp::UNIX_EPOCH,
    };
    let right = ConsentManifest {
        principal,
        version: 3,
        base_version: Some(1),
        rules: vec![base_rule(WakeLevel::None, Timestamp::from_millis(7_000))],
        issued_at: Timestamp::UNIX_EPOCH,
    };
    let merged = merge_narrowings(&base, &left, &right).unwrap();
    assert_eq!(merged.rules[0].ceiling(), Some(WakeLevel::None));
    assert_eq!(
        merged.rules[0].expiry(),
        Some(Timestamp::from_millis(7_000))
    );
}

#[test]
fn registry_defaults_external_to_e3_at_most_once() {
    let registry = OperationRegistry::core();
    let descriptor = registry.resolve("vendor.external.call");
    assert_eq!(descriptor.effect_class, EffectClass::E3);
    assert_eq!(descriptor.e3_stance, rtk_types::E3Stance::AtMostOnce);
    assert_eq!(descriptor.op_class, OpClass::Act);
}

#[test]
fn registry_refuses_core_overwrite() {
    let mut registry = OperationRegistry::core();
    let descriptor = OperationDescriptor::new(
        "secret.use",
        "ext.any",
        [],
        OpClass::Act,
        EffectClass::E1,
        rtk_types::E3Stance::AtMostOnce,
        false,
        false,
    )
    .unwrap();
    assert!(registry.register(descriptor).is_err());
}

#[test]
fn link_verdicts_and_template_floor() {
    let request = LinkRequest {
        level: LinkLevel::L1,
        reader: ReachClass::R2,
        expiry: Some(Timestamp::from_millis(86_400_000)),
        now: Timestamp::UNIX_EPOCH,
        author_allows: true,
        ..Default::default()
    };
    assert!(matches!(
        evaluate_link(&OperationRegistry::core(), &request)
            .unwrap()
            .verdict,
        LinkVerdict::SafeOnOpeningPath
    ));
    let forbidden = LinkRequest {
        contains_secret: true,
        ..request
    };
    assert_eq!(
        evaluate_link(&OperationRegistry::core(), &forbidden)
            .unwrap_err()
            .outcome(),
        rtk_types::Outcome::PolicyDenied
    );
    let rights = [right("declassify")].into_iter().collect();
    assert_eq!(
        validate_template_floor(
            SpaceTemplate::Team,
            &rights,
            ControllerProfile {
                key_count: 1,
                separation: ControllerSeparation::Cc3
            }
        )
        .unwrap_err()
        .outcome(),
        rtk_types::Outcome::SeparationRequired
    );
    let webhook = [right("webhook:register")].into_iter().collect();
    assert_eq!(
        validate_template_floor(
            SpaceTemplate::Team,
            &webhook,
            ControllerProfile {
                key_count: 1,
                separation: ControllerSeparation::Cc3,
            },
        )
        .unwrap_err()
        .outcome(),
        rtk_types::Outcome::SeparationRequired
    );
}

#[test]
fn a_bare_url_reader_cannot_redeem_once_even_without_a_tool_restriction() {
    let registry = OperationRegistry::core();
    for level in [LinkLevel::L1, LinkLevel::L2, LinkLevel::L3] {
        let request = LinkRequest {
            level,
            reader: ReachClass::R0,
            retrieval: RetrievalMode::Once,
            get_only_reader: false,
            author_allows: true,
            expiry: Some(Timestamp::from_millis(60_000)),
            ..Default::default()
        };
        assert_eq!(
            evaluate_link(&registry, &request).unwrap().verdict,
            LinkVerdict::NotAvailable
        );
    }
}

#[test]
fn membership_links_require_r3_while_r2_can_open_and_post_boxes() {
    let registry = OperationRegistry::core();
    for level in [LinkLevel::L1, LinkLevel::L2] {
        let request = LinkRequest {
            level,
            reader: ReachClass::R2,
            expiry: Some(Timestamp::from_millis(86_400_000)),
            now: Timestamp::UNIX_EPOCH,
            author_allows: true,
            approve_on_redeem: true,
            ..Default::default()
        };
        for verb in [LinkVerb::JoinGuest, LinkVerb::Enroll] {
            for passphrase_checked_by_server in [false, true] {
                for reader in [ReachClass::R0, ReachClass::R1, ReachClass::R2] {
                    let membership = LinkRequest {
                        verb,
                        reader,
                        passphrase_checked_by_server,
                        ..request.clone()
                    };
                    let error = evaluate_link(&registry, &membership).unwrap_err();
                    assert_eq!(error, PolicyError::UnsupportedForReachClass);
                    assert_eq!(error.outcome().to_string(), "unsupported-for-reach-class");
                }
                let native = LinkRequest {
                    verb,
                    reader: ReachClass::R3,
                    passphrase_checked_by_server,
                    ..request.clone()
                };
                let verdict = evaluate_link(&registry, &native).unwrap().verdict;
                let expected = if level == LinkLevel::L2 && passphrase_checked_by_server {
                    LinkVerdict::LabeledDowngrade("access control only".to_owned())
                } else {
                    LinkVerdict::SafeOnOpeningPath
                };
                assert_eq!(verdict, expected);
            }
        }
        for verb in [LinkVerb::View, LinkVerb::Post] {
            let object = LinkRequest {
                verb,
                ..request.clone()
            };
            assert_eq!(
                evaluate_link(&registry, &object).unwrap().verdict,
                LinkVerdict::SafeOnOpeningPath
            );
        }
    }
}

#[test]
fn link_lifetimes_use_registry_maxima_and_distinguish_host_confidentiality() {
    let l3 = LinkRequest {
        level: LinkLevel::L3,
        reader: ReachClass::R1,
        expiry: Some(Timestamp::from_millis(12 * 3_600_000)),
        now: Timestamp::UNIX_EPOCH,
        author_allows: true,
        gateway: Some(GatewayDeclaration {
            operator: Some("operator".to_owned()),
            infrastructure: Some("infra".to_owned()),
            host_independent: true,
        }),
        ..Default::default()
    };
    assert!(evaluate_link(&OperationRegistry::core(), &l3).is_ok());
    let join = LinkRequest {
        level: LinkLevel::L1,
        verb: LinkVerb::JoinGuest,
        reader: ReachClass::R3,
        expiry: Some(Timestamp::from_millis(86_400_000)),
        now: Timestamp::UNIX_EPOCH,
        author_allows: true,
        ..Default::default()
    };
    assert!(evaluate_link(&OperationRegistry::core(), &join).is_ok());
    let host_confidential = LinkRequest {
        target_host_confidential: true,
        ..join.clone()
    };
    assert!(matches!(
        evaluate_link(&OperationRegistry::core(), &host_confidential),
        Err(PolicyError::LinkForbidden(
            LinkForbiddenReason::JoinHostConfidentialWithoutApproval
        ))
    ));
    let server_passphrase = LinkRequest {
        level: LinkLevel::L2,
        passphrase_checked_by_server: true,
        reader: ReachClass::R2,
        expiry: Some(Timestamp::from_millis(86_400_000)),
        now: Timestamp::UNIX_EPOCH,
        author_allows: true,
        ..Default::default()
    };
    assert_eq!(
        evaluate_link(&OperationRegistry::core(), &server_passphrase)
            .unwrap()
            .verdict,
        LinkVerdict::LabeledDowngrade("access control only".to_owned())
    );
    assert_eq!(
        evaluate_link(&OperationRegistry::core(), &join)
            .unwrap()
            .verdict,
        LinkVerdict::LabeledDowngrade("open-sealed while live".to_owned())
    );
    let l0_join = LinkRequest {
        level: LinkLevel::L0,
        verb: LinkVerb::JoinGuest,
        expiry: Some(Timestamp::from_millis(1_000)),
        now: Timestamp::UNIX_EPOCH,
        author_allows: true,
        ..Default::default()
    };
    assert!(matches!(
        evaluate_link(&OperationRegistry::core(), &l0_join)
            .unwrap()
            .verdict,
        LinkVerdict::NotAvailable
    ));
}

#[test]
fn link_verdict_table_covers_all_normative_cells() {
    #[derive(Debug)]
    enum Expected {
        Verdict(LinkVerdict),
        Denied,
    }
    let now = Timestamp::UNIX_EPOCH;
    let day = Timestamp::from_millis(86_400_000);
    let gateway = GatewayDeclaration {
        operator: Some("operator".to_owned()),
        infrastructure: Some("infra".to_owned()),
        host_independent: true,
    };
    let mut base = LinkRequest {
        level: LinkLevel::L1,
        reader: ReachClass::R2,
        expiry: Some(day),
        now,
        author_allows: true,
        ..Default::default()
    };
    let mut rows = Vec::new();
    rows.push((
        1,
        base.clone(),
        Expected::Verdict(LinkVerdict::SafeOnOpeningPath),
    ));
    base.reader = ReachClass::R1;
    rows.push((
        2,
        base.clone(),
        Expected::Verdict(LinkVerdict::NotHostProof),
    ));
    base.level = LinkLevel::L2;
    base.reader = ReachClass::R2;
    rows.push((
        3,
        base.clone(),
        Expected::Verdict(LinkVerdict::SafeOnOpeningPath),
    ));
    base.passphrase_only = true;
    rows.push((4, base.clone(), Expected::Denied));
    base.passphrase_only = false;
    base.passphrase_outside_identity = true;
    rows.push((5, base.clone(), Expected::Denied));
    base.passphrase_outside_identity = false;
    base.passphrase_checked_by_server = true;
    rows.push((
        6,
        base.clone(),
        Expected::Verdict(LinkVerdict::LabeledDowngrade(
            "access control only".to_owned(),
        )),
    ));
    base.passphrase_checked_by_server = false;
    base.secret_in_query = true;
    rows.push((7, base.clone(), Expected::Denied));
    base.secret_in_query = false;
    base.credential_in_path = true;
    rows.push((8, base.clone(), Expected::Denied));
    base.credential_in_path = false;
    base.through_shortener = true;
    rows.push((9, base.clone(), Expected::Denied));
    base = LinkRequest {
        level: LinkLevel::L3,
        reader: ReachClass::R1,
        expiry: Some(Timestamp::from_millis(12 * 3_600_000)),
        now,
        author_allows: true,
        gateway: Some(gateway.clone()),
        ..Default::default()
    };
    rows.push((
        10,
        base.clone(),
        Expected::Verdict(LinkVerdict::LabeledDowngrade(
            "gateway operator and reader services read plaintext".to_owned(),
        )),
    ));
    base.plaintext_by_broker = true;
    rows.push((
        11,
        base.clone(),
        Expected::Verdict(LinkVerdict::NotProvided),
    ));
    base.plaintext_by_broker = false;
    base.holder_bound = true;
    rows.push((
        12,
        base.clone(),
        Expected::Verdict(LinkVerdict::PreferredHolderBound),
    ));
    base.holder_bound = false;
    base.consuming_get = true;
    rows.push((13, base.clone(), Expected::Denied));
    base.consuming_get = false;
    base.retrieval = RetrievalMode::Once;
    base.get_only_reader = true;
    rows.push((
        14,
        base.clone(),
        Expected::Verdict(LinkVerdict::NotAvailable),
    ));
    base.get_only_reader = false;
    base.contains_view_once = true;
    rows.push((15, base.clone(), Expected::Denied));
    base.contains_view_once = false;
    base.contains_secret = true;
    rows.push((16, base.clone(), Expected::Denied));
    base.contains_secret = false;
    base.earliest_trigger = Some(Timestamp::from_millis(3_600_000));
    base.expiry = base.earliest_trigger;
    rows.push((
        17,
        base.clone(),
        Expected::Verdict(LinkVerdict::LabeledDowngrade(
            "serving expiry only; acquired copies are not recalled".to_owned(),
        )),
    ));
    base = LinkRequest {
        level: LinkLevel::L1,
        verb: LinkVerb::JoinGuest,
        reader: ReachClass::R3,
        expiry: Some(day),
        now,
        author_allows: true,
        target_confidentiality: rtk_types::Confidentiality::Sealed,
        ..Default::default()
    };
    rows.push((
        18,
        base.clone(),
        Expected::Verdict(LinkVerdict::LabeledDowngrade(
            "open-sealed while live".to_owned(),
        )),
    ));
    base.target_host_confidential = true;
    rows.push((19, base.clone(), Expected::Denied));
    base.target_host_confidential = false;
    base.target_locked = true;
    rows.push((20, base.clone(), Expected::Denied));
    base = LinkRequest {
        level: LinkLevel::L3,
        reader: ReachClass::R1,
        expiry: Some(Timestamp::from_millis(12 * 3_600_000)),
        now,
        author_allows: true,
        gateway: Some(GatewayDeclaration {
            operator: None,
            infrastructure: None,
            host_independent: false,
        }),
        ..Default::default()
    };
    rows.push((
        21,
        base.clone(),
        Expected::Verdict(LinkVerdict::LabeledDowngrade(
            "gateway operator and services read plaintext".to_owned(),
        )),
    ));
    base = LinkRequest {
        level: LinkLevel::L1,
        reader: ReachClass::R2,
        expiry: Some(day),
        now,
        author_allows: true,
        ceiling_rights: [right("declassify")].into_iter().collect(),
        ..Default::default()
    };
    rows.push((22, base.clone(), Expected::Denied));
    base.action_link = true;
    rows.push((23, base.clone(), Expected::Denied));
    base.action_link = false;
    base.expiry = None;
    rows.push((24, base.clone(), Expected::Denied));
    base.expiry = Some(day);
    base.creator_capability_expires = Some(Timestamp::from_millis(3_600_000));
    rows.push((25, base.clone(), Expected::Verdict(LinkVerdict::Impossible)));
    base.creator_present = false;
    rows.push((26, base, Expected::Verdict(LinkVerdict::NotProvided)));

    assert_eq!(rows.len(), 26);
    for (number, request, expected) in rows {
        match (
            evaluate_link(&OperationRegistry::core(), &request),
            expected,
        ) {
            (Ok(actual), Expected::Verdict(expected)) => {
                assert_eq!(actual.verdict, expected, "cell {number}")
            }
            (Err(_), Expected::Denied) => {}
            (actual, expected) => panic!("cell {number}: got {actual:?}, expected {expected:?}"),
        }
    }
}

#[test]
fn auxiliary_public_policy_decisions_are_bound_and_typed() {
    let now = Timestamp::from_millis(rtk_types::DurationMs::from_days(100).as_millis());
    let rule = ConsentRule::new(
        ConsentSubject::Anyone,
        ConsentAction::Wake,
        ConsentDecision::Allow,
        Some(WakeLevel::Normal),
        ConsentScope::Global,
        Some(now.saturating_add(rtk_types::DurationMs::from_days(1))),
        false,
        None,
        None,
    )
    .unwrap();
    assert!(
        renew_allow_rule(
            &rule,
            now,
            Timestamp::from_millis(
                now.as_millis()
                    .saturating_sub(rtk_types::DurationMs::from_days(80).as_millis()),
            )
        )
        .is_ok()
    );
    assert!(
        renew_allow_rule(
            &rule,
            now,
            Timestamp::from_millis(
                now.as_millis()
                    .saturating_sub(rtk_types::DurationMs::from_days(95).as_millis()),
            )
        )
        .is_err()
    );
    assert!(
        renew_allow_rule(
            &rule,
            now,
            now.saturating_add(rtk_types::DurationMs::from_mins(1))
        )
        .is_err()
    );
    assert!(
        validate_agent_bridge_opt_in(
            &rtk_proto::BridgeTarget::Attachment(rtk_types::RegistrationId::from_bytes([106; 16])),
            now.saturating_add(rtk_types::DurationMs::from_days(30)),
            now,
            ControllerSeparation::Cc2,
            true,
        )
        .is_ok()
    );
    assert!(matches!(
        validate_agent_bridge_opt_in(
            &rtk_proto::BridgeTarget::Attachment(rtk_types::RegistrationId::from_bytes([106; 16])),
            now.saturating_add(rtk_types::DurationMs::from_days(31)),
            now,
            ControllerSeparation::Cc2,
            true,
        ),
        Err(PolicyError::PolicyDenied)
    ));
    let join_policy = JoinPolicy {
        mode: rtk_proto::JoinMode::RequestToJoin,
        confidentiality: rtk_types::Confidentiality::Sealed,
        host_independent_admission: true,
    };
    assert_eq!(
        evaluate_join_policy(&join_policy, true),
        (JoinDecision::RequestAccepted, JoinLabel::HostConfidential)
    );
    let manifest = ConsentManifest {
        principal: rtk_types::PrincipalId::from_bytes([107; 16]),
        version: 1,
        base_version: None,
        rules: vec![rule],
        issued_at: now,
    };
    assert!(matches!(
        evaluate_published_consent(
            now,
            Some(PublishedConsent::new(Some(&manifest))),
            ConsentAction::Wake,
            &ConsentWorld::default(),
            PrincipalKind::Human,
            None,
        ),
        ConsentResult::Allow { .. }
    ));
    assert!(combine_executor_results(&[ConsentResult::Allow { ceiling: None }]).is_ok());
    assert_eq!(
        combine_executor_results(&[ConsentResult::Deny {
            revealed_rule: None
        }])
        .unwrap_err()
        .outcome(),
        rtk_types::Outcome::NoWillingExecutor
    );
    assert_eq!(
        replace_authority(Generation(1), Generation(2), InFlightAuthority::default())
            .unwrap()
            .in_flight,
        InFlightAuthority::ContinueUnderOriginalLimits
    );
    let replacement =
        replace_authority(Generation(1), Generation(2), InFlightAuthority::default()).unwrap();
    let request_id = rtk_types::RequestId::from_bytes([112; 16]);
    assert_eq!(
        replacement.in_flight_for(request_id, &BTreeMap::new()),
        InFlightAuthority::ContinueUnderOriginalLimits
    );
    assert_eq!(
        replacement.in_flight_for(
            request_id,
            &[(
                request_id,
                InFlightAuthority::StopAtSafePointAndResumeUnderNewGeneration
            )]
            .into_iter()
            .collect(),
        ),
        InFlightAuthority::StopAtSafePointAndResumeUnderNewGeneration
    );
    let mut role = RoleDocument::unsigned(
        "foreign",
        1,
        [right("send")].into_iter().collect(),
        BTreeSet::new(),
        None,
        Generation(1),
        None,
        "foreign role",
    )
    .unwrap();
    role.issuer_org = Some(rtk_types::OrgId::from_bytes([108; 16]));
    let local = rtk_types::OrgId::from_bytes([109; 16]);
    assert!(!role.permits_foreign_delegation(local, &BTreeSet::new()));
    assert!(
        role.permits_foreign_delegation(
            local,
            &[Constraint::Space(SpaceId::from_bytes([110; 16]))]
                .into_iter()
                .collect()
        )
    );
    assert_eq!(
        TemplateDocument::builtin(SpaceTemplate::Team)
            .preview()
            .earned_label,
        rtk_types::ConfidentialityLabel::HostConfidential
    );
}

#[test]
fn effective_authority_requires_all_six_terms() {
    let rights = [right("send")].into_iter().collect();
    let operation = OperationRequest::new("send", vec![]);
    let inherited = InheritedConstraints::default();
    let restrictions = MandatoryRestrictions::default();
    let member = MemberDeclaration {
        enforcement: EnforcementClass::X1,
        custodian: rtk_types::CustodianClass::Sc2,
        controller_separation: ControllerSeparation::Cc2,
        wake_tier: rtk_types::WakeTier::A,
        unmediated_paths: BTreeSet::new(),
    };
    let input = AuthorityInput {
        registry: &OperationRegistry::core(),
        principal: rtk_types::PrincipalId::from_bytes([3; 16]),
        operation: &operation,
        role_rights: &rights,
        grants: &[],
        token: None,
        inherited: &inherited,
        restrictions: &restrictions,
        member: Some(&member),
        space_minimums: None,
        consent: Some(&ConsentResult::Allow {
            ceiling: Some(WakeLevel::Normal),
        }),
        revoked: false,

        boundary: Boundary::Dispatch,
        now: Timestamp::UNIX_EPOCH,
    };
    assert!(effective_authority(&input).allowed);

    let denied = AuthorityInput {
        revoked: true,
        ..input
    };
    assert_eq!(
        effective_authority(&denied).outcome,
        Some(rtk_types::Outcome::PolicyDenied)
    );
    let empty_rights = BTreeSet::new();
    assert!(
        !effective_authority(&AuthorityInput {
            role_rights: &empty_rights,
            ..input.clone()
        })
        .allowed
    );
    let mut constrained = InheritedConstraints::default();
    constrained = constrained.attenuate([Constraint::Space(SpaceId::from_bytes([111; 16]))]);
    assert!(
        !effective_authority(&AuthorityInput {
            inherited: &constrained,
            ..input.clone()
        })
        .allowed
    );
    let restricted = MandatoryRestrictions {
        denied_operations: ["send".to_owned()].into_iter().collect(),
        ..Default::default()
    };
    assert!(
        !effective_authority(&AuthorityInput {
            restrictions: &restricted,
            ..input
        })
        .allowed
    );
}

#[test]
fn stricter_authorization_decision_denial_wins() {
    let allowed = AuthorizationDecision {
        allowed: true,
        denied_by: None,
        outcome: None,
        boundary: Boundary::Dispatch,
    };
    let denied = AuthorizationDecision {
        allowed: false,
        denied_by: Some(AuthorityConjunct::RecipientConsent),
        outcome: Some(rtk_types::Outcome::DeclinedByRecipientPolicy),
        boundary: Boundary::Dispatch,
    };
    assert!(!AuthorizationDecision::stricter(allowed, denied).allowed);
}

#[test]
fn approval_defaults_fail_closed_and_high_risk_one_key_waits() {
    let descriptor = OperationRegistry::core().resolve("spend");
    let requirement = ApprovalRequirement::for_operation(&descriptor);
    assert!(matches!(
        evaluate_approval(
            requirement,
            ApprovalProfile {
                controller_keys: 2,
                separation: ControllerSeparation::Cc1,
                ceremony_completed: true,
                service_key: false,
            },
            ApprovalContext::default(),
            b"spend",
        ),
        ApprovalDecision::Denied(PolicyError::InvalidApproval)
    ));
    let context = ApprovalContext {
        distinct_approvers: 1,
        approval_policy_generation: 1,
        current_policy_generation: 1,
    };
    assert!(matches!(
        evaluate_approval(
            requirement,
            ApprovalProfile {
                controller_keys: 1,
                separation: ControllerSeparation::Cc2,
                ceremony_completed: true,
                service_key: false,
            },
            context,
            b"spend",
        ),
        ApprovalDecision::ObjectionWindow { .. }
    ));
    let admit = OperationRegistry::core().resolve("admit");
    let admit_context = ApprovalContext {
        distinct_approvers: 1,
        approval_policy_generation: 1,
        current_policy_generation: 1,
    };
    assert!(matches!(
        evaluate_approval(
            ApprovalRequirement::for_operation(&admit),
            ApprovalProfile {
                controller_keys: 1,
                separation: ControllerSeparation::Cc2,
                ceremony_completed: true,
                service_key: false,
            },
            admit_context,
            b"admit",
        ),
        ApprovalDecision::ObjectionWindow { .. }
    ));
}

#[test]
fn unpublished_consent_is_unknown_and_projection_rollbacks_fail() {
    let principal = rtk_types::PrincipalId::from_bytes([4; 16]);
    let world = ConsentWorld::default();
    assert!(matches!(
        evaluate_consent(
            Timestamp::UNIX_EPOCH,
            None,
            ConsentAction::Contact,
            &world,
            PrincipalKind::Agent,
            None,
        ),
        ConsentResult::Unknown
    ));
    let mut projections = ProjectionStore::default();
    projections
        .accept(ConsentProjection {
            principal,
            space: SpaceId::from_bytes([5; 16]),
            cg: 4,
            value: rtk_proto::DerivativeValue::Allow,
            bridge_attachments: BTreeSet::new(),
            published_at: Timestamp::UNIX_EPOCH,
            bridge_threads: Default::default(),
        })
        .unwrap();
    assert!(matches!(
        projections.accept(ConsentProjection {
            principal,
            space: SpaceId::from_bytes([5; 16]),
            cg: 3,
            value: rtk_proto::DerivativeValue::Allow,
            bridge_attachments: BTreeSet::new(),
            published_at: Timestamp::UNIX_EPOCH,
            bridge_threads: Default::default(),
        }),
        Err(PolicyError::ProjectionRegressed)
    ));
    assert!(matches!(
        projections.accept(ConsentProjection {
            principal,
            space: SpaceId::from_bytes([5; 16]),
            cg: 4,
            value: rtk_proto::DerivativeValue::Deny,
            bridge_attachments: BTreeSet::new(),
            published_at: Timestamp::UNIX_EPOCH,
            bridge_threads: Default::default(),
        }),
        Err(PolicyError::ProjectionRegressed)
    ));
}

#[test]
fn enforcement_map_and_class_floors_are_normative() {
    assert_eq!(enforcement_map().len(), 35);
    assert_eq!(enforcement_map()[21].label, "advisory, no bound");
    let x0 = MemberDeclaration::default();
    assert_eq!(
        permits_s2(&x0).unwrap_err().outcome(),
        rtk_types::Outcome::UnsupportedForRecipient
    );
    assert_eq!(
        permits_contained_secret(&x0).unwrap_err().outcome(),
        rtk_types::Outcome::UnsupportedForRecipient
    );
    let x2 = MemberDeclaration {
        enforcement: EnforcementClass::X2,
        custodian: rtk_types::CustodianClass::Sc2,
        ..x0
    };
    assert!(permits_s2(&x2).is_ok());
    assert!(permits_contained_secret(&x2).is_ok());
}

#[test]
fn delegate_teardown_returns_revocation_ids_and_scoped_grants_bound_lifetime() {
    let mut delegate = Delegate {
        principal: rtk_types::PrincipalId::from_bytes([46; 16]),
        parent: rtk_types::PrincipalId::from_bytes([47; 16]),
        class: rtk_types::DelegateClass::D1,
        token_ids: vec![vec![1, 2, 3]],
        active: true,
    };
    assert_eq!(delegate.teardown(), vec![vec![1, 2, 3]]);
    assert!(!delegate.active);
    let grant = ScopedGrant::new(
        &OperationRegistry::core(),
        delegate.principal,
        right("send"),
        GrantTarget::Space(SpaceId::from_bytes([48; 16])),
        Timestamp::UNIX_EPOCH,
        Timestamp::from_millis(25 * 3_600_000),
        Generation(1),
    );
    assert!(matches!(
        grant,
        Err(PolicyError::BoundViolated(
            rtk_types::Param::CapabilityTokenLifetime
        ))
    ));
    let read = ReadGrant::FullMembership {
        space: SpaceId::from_bytes([48; 16]),
    };
    let mut operation = OperationRequest::new("read", vec![]);
    operation.space = Some(SpaceId::from_bytes([48; 16]));
    assert!(read.permits(&operation));
}

#[test]
fn f3_reference_manifest_has_expiring_allows_and_no_bridge_optins() {
    let policy = AgentConsentPolicy {
        own_org: Some(rtk_types::OrgId::from_bytes([6; 16])),
        operation_allow_list: ["message.send".to_owned()].into_iter().collect(),
        ..Default::default()
    };
    let now = Timestamp::from_millis(1_000_000);
    let manifest =
        reference_agent_manifest(now, rtk_types::PrincipalId::from_bytes([7; 16]), &policy)
            .unwrap();
    assert!(
        manifest
            .rules
            .iter()
            .all(|rule| rule.decision() != ConsentDecision::Allow
                || rule.expiry().unwrap().saturating_since(now)
                    <= rtk_types::DurationMs::from_days(30))
    );
    assert!(manifest.rules.iter().all(|rule| rule.bridge().is_none()));
}

#[test]
fn regression_unsigned_template_tampering_must_not_load() {
    let mut rng = SeededRng::from_u64(31);
    let key = SigningKey::generate(&mut rng, KeyClass::ReleaseSigner);
    let mut template = TemplateDocument::builtin(SpaceTemplate::Team)
        .sign(&key)
        .unwrap();
    assert!(template.verify(&key.verifying_key()).is_ok());
    template.policy.confidentiality = rtk_types::Confidentiality::Transparent;
    assert!(
        template.verify(&key.verifying_key()).is_err(),
        "tampered policy must fail signature verification"
    );
}

#[test]
fn a_signed_template_must_load_before_its_defaults_can_be_edited() {
    let mut rng = SeededRng::from_u64(312);
    let key = SigningKey::generate(&mut rng, KeyClass::ReleaseSigner);
    let load = |document: TemplateDocument| {
        document
            .sign(&key)
            .unwrap()
            .load(&key.verifying_key(), Timestamp::UNIX_EPOCH)
    };
    for template in SpaceTemplate::ALL {
        load(TemplateDocument::builtin(template)).unwrap();
    }
    let mut direct = TemplateDocument::builtin(SpaceTemplate::Direct);
    direct.policy.discoverability = rtk_types::Discoverability::Listed;
    let mut forum = TemplateDocument::builtin(SpaceTemplate::Forum);
    forum.policy.min_label = rtk_types::ConfidentialityLabel::HostConfidential;
    for document in [direct, forum] {
        assert!(matches!(
            load(document),
            Err(PolicyError::ProhibitedCombination(_))
        ));
    }
    let mut team = TemplateDocument::builtin(SpaceTemplate::Team);
    team.policy.checkpoint_before.insert("a".repeat(257));
    assert!(matches!(load(team), Err(PolicyError::InvalidTemplate)));
}

#[test]
fn template_load_verifies_signature_and_preserves_f1_floor() {
    let mut rng = SeededRng::from_u64(311);
    let key = SigningKey::generate(&mut rng, KeyClass::ReleaseSigner);
    let template = TemplateDocument::builtin(SpaceTemplate::Team)
        .sign(&key)
        .unwrap();
    assert!(
        template
            .load(&key.verifying_key(), Timestamp::UNIX_EPOCH)
            .is_ok()
    );
    let mut tampered = template.clone();
    tampered.policy.floor.rights.clear();
    assert!(matches!(
        tampered.load(&key.verifying_key(), Timestamp::UNIX_EPOCH),
        Err(PolicyError::SignatureInvalid)
    ));
}

#[test]
fn role_documents_are_domain_separated_and_tamper_evident() {
    let mut rng = SeededRng::from_u64(32);
    let key = SigningKey::generate(&mut rng, KeyClass::Controller);
    let role = RoleDocument::unsigned(
        "reviewer",
        1,
        [right("send")].into_iter().collect(),
        BTreeSet::new(),
        None,
        Generation(1),
        Some(rtk_types::PrincipalId::from_bytes([25; 16])),
        "initial role",
    )
    .unwrap()
    .sign(&key)
    .unwrap();
    assert!(role.verify(&key.verifying_key()).is_ok());
    let mut tampered = role.clone();
    tampered.reason = "changed".to_owned();
    assert!(tampered.verify(&key.verifying_key()).is_err());
}

#[test]
fn role_edit_requires_signed_editor_authority_and_preserves_split() {
    let mut rng = SeededRng::from_u64(321);
    let key = SigningKey::generate(&mut rng, KeyClass::Controller);
    let editor = rtk_types::PrincipalId::from_bytes([53; 16]);
    let old = RoleDocument::unsigned(
        "operator",
        1,
        [right("send")].into_iter().collect(),
        BTreeSet::new(),
        None,
        Generation(1),
        Some(editor),
        "initial",
    )
    .unwrap()
    .sign(&key)
    .unwrap();
    let unsigned = RoleDocument::unsigned(
        "operator",
        2,
        [right("send"), right("read")].into_iter().collect(),
        BTreeSet::new(),
        None,
        Generation(1),
        Some(editor),
        "grant read",
    )
    .unwrap();
    let signed = unsigned.sign(&key).unwrap();
    let effect = apply_role_edit_verified(
        &old,
        signed,
        editor,
        &[right("role:edit")].into_iter().collect(),
        &key.verifying_key(),
        "grant read",
        Timestamp::UNIX_EPOCH,
    )
    .unwrap();
    assert!(effect.loosening_added_rights.contains(&right("read")));
    assert!(!effect.tightens_existing);
}

#[test]
fn regression_public_holder_is_not_a_delegation_signature() {
    let now = Timestamp::from_millis(10_000);
    let issuer = CapabilityIssuer::from_bytes(&[22; 32]);
    let root = issuer.root().unwrap();
    let holder = public([23; 32]);
    let claims = CapabilityClaims::new(
        "authority",
        "endpoint",
        holder,
        [right("send")],
        now,
        now.saturating_add(rtk_types::DurationMs::from_mins(5)),
    );
    let token = issuer
        .mint(
            &OperationRegistry::core(),
            now,
            &claims,
            &mut SeededRng::from_u64(10),
        )
        .unwrap();
    let attacker = PrivateKey::from_bytes(&[24; 32], Algorithm::Ed25519).unwrap();
    assert!(matches!(
        token.attenuate_to(
            root,
            &attacker,
            public([24; 32]),
            &Attenuation::default(),
            &mut SeededRng::from_u64(11),
        ),
        Err(PolicyError::HolderMismatch)
    ));
    assert!(
        verify_capability(
            &OperationRegistry::core(),
            &token,
            root,
            now,
            &OperationRequest::new("send", vec![]),
            "endpoint",
            [99; 32],
            &[],
            now,
        )
        .is_err(),
        "a wrong holder key must not rebind the token"
    );
}

#[test]
fn attacker_appended_third_party_block_does_not_bind_holder() {
    let now = Timestamp::from_millis(10_000);
    let issuer = CapabilityIssuer::from_bytes(&[30; 32]);
    let victim = public([31; 32]);
    let token = issuer
        .mint(
            &OperationRegistry::core(),
            now,
            &CapabilityClaims::new(
                "authority",
                "endpoint",
                victim,
                [right("send")],
                now,
                now.saturating_add(rtk_types::DurationMs::from_mins(5)),
            ),
            &mut SeededRng::from_u64(33),
        )
        .unwrap();
    let root = issuer.root().unwrap();
    let root_key =
        biscuit_auth::PublicKey::from_bytes(root.as_bytes(), Algorithm::Ed25519).unwrap();
    let biscuit = Biscuit::from(token.to_bytes(), root_key).unwrap();
    let attacker = PrivateKey::from_bytes(&[32; 32], Algorithm::Ed25519).unwrap();
    let next = PrivateKey::from_bytes(&[33; 32], Algorithm::Ed25519).unwrap();
    let third_party = biscuit
        .third_party_request()
        .unwrap()
        .create_block(&attacker, BlockBuilder::new().code("").unwrap())
        .unwrap();
    let forged = biscuit
        .append_third_party_with_key(attacker.public(), third_party, next)
        .unwrap();
    let forged = CapabilityToken::from_bytes(forged.to_vec().unwrap()).unwrap();
    assert!(matches!(
        verify_capability(
            &OperationRegistry::core(),
            &forged,
            root,
            now,
            &OperationRequest::new("send", vec![]),
            "endpoint",
            attacker.public().to_bytes().try_into().unwrap(),
            &[],
            now,
        ),
        Err(PolicyError::HolderMismatch)
    ));
}

#[test]
fn attenuation_scope_and_constraint_are_checked_at_the_boundary() {
    let now = Timestamp::from_millis(10_000);
    let issuer = CapabilityIssuer::from_bytes(&[34; 32]);
    let delegator = PrivateKey::from_bytes(&[35; 32], Algorithm::Ed25519).unwrap();
    let holder = delegator.public().to_bytes().try_into().unwrap();
    let token = issuer
        .mint(
            &OperationRegistry::core(),
            now,
            &CapabilityClaims::new(
                "authority",
                "endpoint",
                holder,
                [right("send")],
                now,
                now.saturating_add(rtk_types::DurationMs::from_mins(5)),
            ),
            &mut SeededRng::from_u64(36),
        )
        .unwrap();
    let space = SpaceId::from_bytes([37; 16]);
    let child_holder = public([38; 32]);
    let child = token
        .attenuate_to(
            issuer.root().unwrap(),
            &delegator,
            child_holder,
            &Attenuation {
                scopes: [format!("space:{space}")].into_iter().collect(),
                constraints: [
                    Constraint::Space(space),
                    Constraint::WakeCeiling(WakeLevel::Normal),
                ]
                .into_iter()
                .collect(),
                ..Default::default()
            },
            &mut SeededRng::from_u64(39),
        )
        .unwrap();
    let mut allowed = OperationRequest::new("send", vec![]);
    allowed.space = Some(space);
    allowed.wake_requested = WakeLevel::Normal;
    assert!(
        verify_capability(
            &OperationRegistry::core(),
            &child,
            issuer.root().unwrap(),
            now,
            &allowed,
            "endpoint",
            child_holder,
            &[],
            now,
        )
        .is_ok()
    );
    allowed.wake_requested = WakeLevel::Interrupt;
    assert!(
        verify_capability(
            &OperationRegistry::core(),
            &child,
            issuer.root().unwrap(),
            now,
            &allowed,
            "endpoint",
            child_holder,
            &[],
            now,
        )
        .is_err()
    );
}

#[test]
fn passive_request_constraints_remain_signature_verified_without_granting_fresh_authority() {
    let now = Timestamp::from_millis(1_000_000);
    let registry = OperationRegistry::core();
    let issuer = CapabilityIssuer::from_bytes(&[71; 32]);
    let mut claims = CapabilityClaims::new(
        "authority",
        "endpoint",
        public([72; 32]),
        [right("send")],
        now,
        now.saturating_add(rtk_types::DurationMs::from_mins(30)),
    );
    claims.constraints.insert(Constraint::NoExternalEffects);
    let token = issuer
        .mint(&registry, now, &claims, &mut SeededRng::from_u64(73))
        .unwrap();
    assert_eq!(
        capability_constraints(&token, issuer.root().unwrap()).unwrap(),
        [Constraint::NoExternalEffects].into()
    );
    let other = CapabilityIssuer::from_bytes(&[74; 32]);
    assert!(capability_constraints(&token, other.root().unwrap()).is_err());
    assert_eq!(
        verify_capability(
            &registry,
            &token,
            issuer.root().unwrap(),
            now.saturating_add(rtk_types::DurationMs::from_mins(6)),
            &OperationRequest::new("send", vec![]),
            "endpoint",
            public([72; 32]),
            &[],
            now
        )
        .unwrap_err()
        .outcome(),
        rtk_types::Outcome::PolicyInputStale
    );
}

#[test]
fn within_space_derivatives_accept_the_default_and_preserve_author_denial() {
    use rtk_proto::DerivativeValue::{Allow, Deny, WithinSpace};
    assert_eq!(
        evaluate_within_space_derivative(WithinSpace, WithinSpace),
        DerivativeExportDecision::Allowed
    );
    assert_eq!(
        evaluate_within_space_derivative(Allow, WithinSpace),
        DerivativeExportDecision::Allowed
    );
    assert_eq!(
        evaluate_within_space_derivative(Deny, Allow),
        DerivativeExportDecision::Denied
    );
    assert_eq!(
        evaluate_within_space_derivative(Allow, Deny),
        DerivativeExportDecision::Denied
    );
}

#[test]
fn each_extension_capability_has_its_own_grant_operation_under_its_own_right() {
    // PRD §16.4: every capability is a separate grant, made under the matching grant right.
    let registry = OperationRegistry::core();
    let operations = [
        "metadata",
        "plaintext",
        "output",
        "log",
        "state",
        "resources",
        "timer",
        "network",
    ]
    .map(|capability| format!("ext:grant:{capability}"));
    let mut rights = BTreeSet::new();
    for operation in &operations {
        let descriptor = registry.resolve(operation);
        assert_eq!(descriptor.effect_class, EffectClass::E1, "{operation}");
        assert!(!descriptor.approval_required, "{operation}");
        assert_eq!(
            descriptor
                .required_rights
                .iter()
                .map(Right::as_str)
                .collect::<Vec<_>>(),
            [operation.as_str()],
            "{operation} must require exactly its own right"
        );
        rights.extend(descriptor.required_rights);
    }
    assert_eq!(
        rights.len(),
        operations.len(),
        "no two operations share a right"
    );
}

#[test]
fn an_unbound_mirror_is_withheld_even_if_an_attachment_has_the_zero_id() {
    let author = rtk_types::PrincipalId::from_bytes([1; 16]);
    let space = SpaceId::from_bytes([4; 16]);
    let zero = rtk_types::RegistrationId::from_bytes([0; 16]);
    let mut store = ProjectionStore::default();
    store
        .accept(ConsentProjection {
            principal: author,
            space,
            cg: 1,
            published_at: Timestamp::UNIX_EPOCH,
            value: rtk_proto::DerivativeValue::Allow,
            bridge_attachments: [zero].into(),
            bridge_threads: Default::default(),
        })
        .unwrap();
    let policy = rtk_proto::DerivativePolicy {
        cross_post: rtk_proto::DerivativeValue::Allow,
        bridge_platforms: ["chat".to_owned()].into(),
        ..Default::default()
    };
    let decide = |id| {
        evaluate_derivative_export_kind(
            Timestamp::UNIX_EPOCH,
            author,
            space,
            &policy,
            &store,
            DerivativeKind::Bridge {
                platform: "chat".into(),
                thread: None,
            },
            id,
            rtk_types::DurationMs::from_hours(1),
        )
        .unwrap()
    };
    assert_eq!(decide(None), DerivativeExportDecision::Withheld);
    assert_eq!(decide(Some(zero)), DerivativeExportDecision::Allowed);
    assert_eq!(
        decide(Some(rtk_types::RegistrationId::from_bytes([1; 16]))),
        DerivativeExportDecision::Withheld
    );
}

/// PRD §19: a policy stored before webhooks could be refused allowed them, and stays as it was.
#[test]
fn a_policy_names_webhooks_only_where_it_refuses_them() {
    let mut policy = rtk_policy::TemplatePolicy::default();
    let named = |bytes: &[u8]| bytes.windows(16).any(|part| part == b"webhooks_allowed");
    for allowed in [true, false] {
        policy.webhooks_allowed = allowed;
        let bytes = rtk_codec::to_vec(&policy).unwrap();
        assert_eq!(named(&bytes), !allowed);
        assert_eq!(
            rtk_codec::from_slice::<rtk_policy::TemplatePolicy>(&bytes).unwrap(),
            policy
        );
    }
}

/// A decision that the members took counts from then on, though its author's clock was ahead, and for
/// an hour after its date (PRD §3.9, §12.9). A date that nobody would have taken does not count.
#[test]
fn a_decision_dated_ahead_counts_at_once_and_a_later_one_takes_its_place() {
    let author = rtk_types::PrincipalId::from_bytes([1; 16]);
    let space = SpaceId::from_bytes([4; 16]);
    let at = |ms: u64| Timestamp::from_millis(10_000_000 + ms);
    let hour = rtk_types::DurationMs::from_hours(1);
    let decision = |cg, value, published_at| ConsentProjection {
        principal: author,
        space,
        cg,
        published_at,
        value,
        bridge_attachments: BTreeSet::new(),
        bridge_threads: Default::default(),
    };
    use rtk_proto::DerivativeValue::{Allow, Deny};
    let mut store = ProjectionStore::default();
    store.accept(decision(1, Allow, at(240_000))).unwrap();
    let says = |store: &ProjectionStore, now| {
        let held = store.fresh(author, space, now, hour);
        held.map(|decision| decision.value)
    };
    // Taken five minutes ahead, and read by a clock a minute behind the one it was taken by.
    let earliest = Timestamp::from_millis(at(240_000).as_millis() - 360_000);
    let earlier = Timestamp::from_millis(earliest.as_millis() - 1);
    assert_eq!(says(&store, earlier), None);
    assert_eq!(says(&store, earliest), Some(Allow));
    assert_eq!(says(&store, at(0)), Some(Allow));
    assert_eq!(says(&store, at(3_840_000)), Some(Allow));
    assert_eq!(says(&store, at(3_840_001)), None);
    // A "no" of an earlier date counts at once, and the other does not come back by its date.
    store.accept(decision(2, Deny, at(0))).unwrap();
    assert!(store.accept(decision(1, Allow, at(240_000))).is_err());
    assert_eq!(says(&store, at(0)), Some(Deny));
    assert_eq!(says(&store, at(240_000)), Some(Deny));
}

/// Which bridge platforms may have a message is decided apart from who may quote or cross-post it
/// (PRD §12.9): naming a platform opens the bridge and nothing else.
#[test]
fn a_platform_a_message_names_opens_that_bridge_and_no_other_way_out() {
    use rtk_proto::DerivativeValue::{Allow, Deny, WithinSpace};
    let author = rtk_types::PrincipalId::from_bytes([1; 16]);
    let space = SpaceId::from_bytes([4; 16]);
    let attachment = rtk_types::RegistrationId::from_bytes([7; 16]);
    let mut store = ProjectionStore::default();
    store
        .accept(ConsentProjection {
            principal: author,
            space,
            cg: 1,
            published_at: Timestamp::UNIX_EPOCH,
            value: Allow,
            bridge_attachments: [attachment].into(),
            bridge_threads: Default::default(),
        })
        .unwrap();
    let decide = |cross_post, named: &[&str], kind| {
        evaluate_derivative_export_kind(
            Timestamp::UNIX_EPOCH,
            author,
            space,
            &rtk_proto::DerivativePolicy {
                cross_post,
                bridge_platforms: named.iter().map(|name| (*name).to_owned()).collect(),
                ..Default::default()
            },
            &store,
            kind,
            Some(attachment),
            rtk_types::DurationMs::from_hours(1),
        )
        .unwrap()
    };
    let bridge = || DerivativeKind::Bridge {
        platform: "chat".into(),
        thread: None,
    };
    use DerivativeExportDecision::{Allowed, Denied, Withheld};
    assert_eq!(decide(WithinSpace, &["chat"], bridge()), Allowed);
    assert_eq!(decide(WithinSpace, &[], bridge()), Withheld);
    assert_eq!(decide(WithinSpace, &["other"], bridge()), Withheld);
    assert_eq!(decide(Allow, &[], bridge()), Withheld);
    assert_eq!(decide(Deny, &["chat"], bridge()), Denied);
    for kind in [
        DerivativeKind::Quote,
        DerivativeKind::CrossPost,
        DerivativeKind::Snapshot,
        DerivativeKind::Webhook,
        DerivativeKind::Project,
    ] {
        assert_eq!(
            decide(WithinSpace, &["chat"], kind.clone()),
            Denied,
            "{kind:?}"
        );
    }
}

/// PRD §12.9: a person is asked about somebody who writes through a bridge, and an agent refuses them.
#[test]
fn contact_through_a_bridge_asks_a_person_and_is_denied_for_an_agent() {
    let world = ConsentWorld {
        sender: Some(rtk_types::PrincipalId::from_bytes([7; 16])),
        sender_kind: Some(PrincipalKind::Service),
        via_bridge: true,
        ..Default::default()
    };
    let by_default = |kind| default_consent(ConsentAction::Contact, kind, &world, None);
    assert_eq!(by_default(PrincipalKind::Human), ConsentResult::Ask);
    assert!(matches!(
        by_default(PrincipalKind::Agent),
        ConsentResult::Deny { .. }
    ));
}

#[test]
fn an_external_secret_use_requires_the_e3_policy_even_for_a_replay_safe_method() {
    let descriptor = OperationRegistry::core().resolve("secret.use");
    assert_eq!(descriptor.effect_class, EffectClass::E3);
    assert_eq!(descriptor.e3_stance, rtk_types::E3Stance::AtMostOnce);
    assert_eq!(
        descriptor.required_rights,
        BTreeSet::from([right("secret:use")])
    );
}
