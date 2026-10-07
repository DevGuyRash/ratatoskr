use biscuit_auth::builder::Algorithm;
use biscuit_auth::{Biscuit, BlockBuilder, KeyPair, PrivateKey};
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
use std::collections::BTreeSet;

fn right(value: &str) -> Right {
    Right::new(value).unwrap()
}

fn public(seed: [u8; 32]) -> [u8; 32] {
    let private = PrivateKey::from_bytes(&seed, Algorithm::Ed25519).unwrap();
    KeyPair::from(&private)
        .public()
        .to_bytes()
        .try_into()
        .unwrap()
}

#[test]
fn capability_mint_verify_and_bounds() {
    let now = Timestamp::from_millis(10_000_000);
    let issuer = CapabilityIssuer::from_bytes([7; 32]);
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
    let token = issuer.mint(now, &claims, &mut rng).unwrap();
    let root = issuer.root().unwrap();
    let request = OperationRequest::new("send", vec![]);
    let verified =
        verify_capability(&token, root, now, &request, "endpoint", holder, &[], now).unwrap();
    assert!(verified.rights.contains(&right("send")));
    assert_eq!(
        verify_capability(&token, root, now, &request, "endpoint", [8; 32], &[], now)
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
        issuer.mint(now, &sensitive, &mut rng),
        Err(PolicyError::BoundViolated(
            rtk_types::Param::CapabilityTokenLifetimeSensitive
        ))
    ));
}

#[test]
fn attenuation_can_only_narrow() {
    let now = Timestamp::from_millis(10_000_000);
    let issuer = CapabilityIssuer::from_bytes([11; 32]);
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
    let token = issuer.mint(now, &claims, &mut rng).unwrap();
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
fn consent_is_order_independent_and_narrowing_is_monotone() {
    let principal = rtk_types::PrincipalId::from_bytes([1; 16]);
    let sender = rtk_types::PrincipalId::from_bytes([2; 16]);
    let allow = ConsentRule::new(
        ConsentSubject::Principal(sender),
        ConsentAction::Contact,
        ConsentDecision::Allow,
        None,
        ConsentScope::Global,
        Some(Timestamp::from_millis(100_000)),
        false,
        None,
        None,
    )
    .unwrap();
    let deny = ConsentRule::new(
        ConsentSubject::Anyone,
        ConsentAction::Contact,
        ConsentDecision::Deny,
        None,
        ConsentScope::Global,
        None,
        false,
        None,
        None,
    )
    .unwrap();
    let manifest = ConsentManifest {
        principal,
        version: 1,
        base_version: None,
        rules: vec![allow.clone(), deny.clone()],
        issued_at: Timestamp::UNIX_EPOCH,
    };
    let world = ConsentWorld {
        sender: Some(sender),
        ..Default::default()
    };
    assert!(matches!(
        evaluate_consent(
            Timestamp::from_millis(1),
            Some(&manifest),
            true,
            ConsentAction::Contact,
            &world,
            PrincipalKind::Human,
            None
        ),
        ConsentResult::Deny { .. }
    ));
    let narrowed = ConsentManifest {
        principal,
        version: 2,
        base_version: Some(1),
        rules: vec![allow, deny],
        issued_at: Timestamp::UNIX_EPOCH,
    };
    assert!(validate_narrowing(&manifest, &narrowed).is_ok());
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
fn link_verdicts_and_template_floor() {
    let request = LinkRequest {
        level: LinkLevel::L1,
        reader: ReachClass::R2,
        expiry: Some(Timestamp::from_millis(86_400_000)),
        now: Timestamp::UNIX_EPOCH,
        ..Default::default()
    };
    assert!(matches!(
        evaluate_link(&request).unwrap().verdict,
        LinkVerdict::SafeOnOpeningPath
    ));
    let forbidden = LinkRequest {
        contains_secret: true,
        ..request
    };
    assert_eq!(
        evaluate_link(&forbidden).unwrap_err().outcome(),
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
}

#[test]
fn effective_authority_requires_all_six_terms() {
    let descriptor = OperationRegistry::core().resolve("send");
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
        principal: rtk_types::PrincipalId::from_bytes([3; 16]),
        operation: &operation,
        descriptor: &descriptor,
        role_rights: &rights,
        grants: &[],
        token: None,
        inherited: &inherited,
        restrictions: &restrictions,
        member: Some(&member),
        space_minimums: None,
        consent: Some(&ConsentResult::Allow {
            ceiling: Some(WakeLevel::Normal),
            reveal: false,
        }),
        revoked: false,
        policy_generation: Generation(1),
        current_policy_generation: Generation(1),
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
}

#[test]
fn unpublished_consent_is_unknown_and_projection_rollbacks_fail() {
    let principal = rtk_types::PrincipalId::from_bytes([4; 16]);
    let world = ConsentWorld::default();
    assert!(matches!(
        evaluate_consent(
            Timestamp::UNIX_EPOCH,
            None,
            false,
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
        }),
        Err(PolicyError::ProjectionRegressed)
    ));
}

#[test]
fn enforcement_map_and_class_floors_are_normative() {
    assert_eq!(enforcement_map().len(), 35);
    assert_eq!(enforcement_map_row(22).unwrap().label, "advisory, no bound");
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
fn regression_public_holder_is_not_a_delegation_signature() {
    let now = Timestamp::from_millis(10_000);
    let issuer = CapabilityIssuer::from_bytes([22; 32]);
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
        .mint(now, &claims, &mut SeededRng::from_u64(10))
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
    let issuer = CapabilityIssuer::from_bytes([30; 32]);
    let victim = public([31; 32]);
    let token = issuer
        .mint(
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
    let attacker = KeyPair::from(&PrivateKey::from_bytes(&[32; 32], Algorithm::Ed25519).unwrap());
    let next = KeyPair::from(&PrivateKey::from_bytes(&[33; 32], Algorithm::Ed25519).unwrap());
    let third_party = biscuit
        .third_party_request()
        .unwrap()
        .create_block(&attacker.private(), BlockBuilder::new().code("").unwrap())
        .unwrap();
    let forged = biscuit
        .append_third_party_with_keypair(attacker.public(), third_party, next)
        .unwrap();
    let forged = CapabilityToken::from_bytes(forged.to_vec().unwrap()).unwrap();
    assert!(matches!(
        verify_capability(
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
    let issuer = CapabilityIssuer::from_bytes([34; 32]);
    let delegator = PrivateKey::from_bytes(&[35; 32], Algorithm::Ed25519).unwrap();
    let holder = KeyPair::from(&delegator)
        .public()
        .to_bytes()
        .try_into()
        .unwrap();
    let token = issuer
        .mint(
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
