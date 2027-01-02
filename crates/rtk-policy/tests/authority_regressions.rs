use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_policy::*;
use rtk_types::{
    ControllerSeparation, DurationMs, EnforcementClass, Generation, Outcome, PrincipalId, SpaceId,
    Timestamp,
};
use std::collections::BTreeSet;
fn right(name: &str) -> Right {
    Right::new(name).unwrap()
}
fn verified(
    now: Timestamp,
    registry: &OperationRegistry,
    operation: &OperationRequest,
    right_name: &str,
    constraints: BTreeSet<Constraint>,
) -> TokenVerification {
    let holder =
        biscuit_auth::PrivateKey::from_bytes(&[2; 32], biscuit_auth::builder::Algorithm::Ed25519)
            .unwrap()
            .public()
            .to_bytes()
            .try_into()
            .unwrap();
    let issuer = CapabilityIssuer::from_bytes(&[1; 32]);
    let mut claims = CapabilityClaims::new(
        "issuer",
        "endpoint",
        holder,
        [right(right_name)],
        now,
        now.saturating_add(DurationMs::from_mins(5)),
    );
    claims.constraints = constraints;
    let token = issuer
        .mint(registry, now, &claims, &mut SeededRng::from_u64(1))
        .unwrap();
    verify_capability(
        registry,
        &token,
        issuer.root().unwrap(),
        now,
        operation,
        "endpoint",
        holder,
        &[],
        now,
    )
    .unwrap()
}
#[test]
fn authority_enforces_token_member_constraints_and_missing_directed_consent() {
    let registry = OperationRegistry::core();

    let mut operation = OperationRequest::new("send", vec![]);
    operation.target = Some(PrincipalId::from_bytes([3; 16]));
    let member = MemberDeclaration::default();
    let token = verified(
        Timestamp::UNIX_EPOCH,
        &registry,
        &operation,
        "send",
        [
            Constraint::MinimumEnforcement(EnforcementClass::X2),
            Constraint::MinimumControllerSeparation(ControllerSeparation::Cc2),
        ]
        .into_iter()
        .collect(),
    );
    let mut input = AuthorityInput {
        registry: &registry,
        principal: PrincipalId::from_bytes([1; 16]),
        operation: &operation,
        role_rights: &BTreeSet::new(),
        grants: &[],
        token: Some(&token),
        inherited: &InheritedConstraints::default(),
        restrictions: &MandatoryRestrictions::default(),
        member: Some(&member),
        space_minimums: None,
        consent: Some(&ConsentResult::Allow { ceiling: None }),
        revoked: false,

        boundary: Boundary::ExternalCall,
        now: Timestamp::UNIX_EPOCH,
    };
    assert_eq!(
        effective_authority(&input).denied_by,
        Some(AuthorityConjunct::DelegationConstraints)
    );
    assert_eq!(check_request_sender(&input), Err(Outcome::PolicyDenied));
    let enforcement_only = MemberDeclaration {
        enforcement: EnforcementClass::X2,
        ..Default::default()
    };
    input.member = Some(&enforcement_only);
    assert_eq!(
        effective_authority(&input).denied_by,
        Some(AuthorityConjunct::DelegationConstraints)
    );
    let member = MemberDeclaration {
        enforcement: EnforcementClass::X2,
        controller_separation: ControllerSeparation::Cc2,
        ..Default::default()
    };
    input.member = Some(&member);
    assert!(effective_authority(&input).allowed);
    input.consent = None;
    assert_eq!(check_request_sender(&input), Ok(()));
    assert_eq!(effective_authority(&input).outcome, Some(Outcome::Unknown));
}

#[test]
fn effective_authority_rechecks_cached_token_freshness() {
    let registry = OperationRegistry::core();
    let operation = OperationRequest::new("send", vec![]);
    let issued = Timestamp::from_millis(10_000);
    let token = verified(issued, &registry, &operation, "send", BTreeSet::new());
    let rights = BTreeSet::new();
    let input = AuthorityInput {
        registry: &registry,
        principal: PrincipalId::from_bytes([1; 16]),
        operation: &operation,
        role_rights: &rights,
        grants: &[],
        token: Some(&token),
        inherited: &InheritedConstraints::default(),
        restrictions: &MandatoryRestrictions::default(),
        member: Some(&MemberDeclaration::default()),
        space_minimums: None,
        consent: None,
        revoked: false,
        boundary: Boundary::Dispatch,
        now: Timestamp::UNIX_EPOCH,
    };
    for boundary in [
        Boundary::Dispatch,
        Boundary::Injection,
        Boundary::ToolCall,
        Boundary::SecretUse,
        Boundary::AttemptJournal,
        Boundary::BudgetReservation,
        Boundary::ExternalCall,
        Boundary::EgressDelivery,
    ] {
        for (millis, allowed) in [
            (9_999, false),
            (10_000, true),
            (310_000, true),
            (310_001, false),
        ] {
            let decision = effective_authority(&AuthorityInput {
                boundary,
                now: Timestamp::from_millis(millis),
                ..input
            });
            assert_eq!(decision.allowed, allowed, "{boundary:?} at {millis}");
            if !allowed {
                assert_eq!(
                    decision.denied_by,
                    Some(AuthorityConjunct::TokenOrGrantScope)
                );
                assert_eq!(decision.outcome, Some(Outcome::PolicyDenied));
            }
        }
    }
}

#[test]
fn restrictions_and_minimums_follow_the_exercised_part_of_wildcard_rights() {
    let registry = OperationRegistry::core();
    let principal = PrincipalId::from_bytes([1; 16]);
    let space = SpaceId::from_bytes([1; 16]);
    let absent = BTreeSet::new();
    for (op, held, exercised, unrelated) in [
        ("wake", "wake:*", "wake:normal", "wake:interrupt"),
        (
            "webhook:register",
            "webhook:register:ingest:*",
            "webhook:register:ingest",
            "webhook:register:egress",
        ),
    ] {
        let mut operation = OperationRequest::new(op, vec![]);
        operation.space = Some(space);
        operation.wake_requested = rtk_types::WakeLevel::Normal;
        let token = verified(
            Timestamp::UNIX_EPOCH,
            &registry,
            &operation,
            held,
            BTreeSet::new(),
        );
        let rights = [right(held)].into_iter().collect();
        let grants = [ScopedGrant::new(
            &registry,
            principal,
            right(held),
            GrantTarget::Space(space),
            Timestamp::UNIX_EPOCH,
            Timestamp::UNIX_EPOCH.saturating_add(DurationMs::from_mins(5)),
            Generation(1),
        )
        .unwrap()];
        for source in 0..3 {
            let input = AuthorityInput {
                registry: &registry,
                principal,
                operation: &operation,
                role_rights: if source == 1 { &rights } else { &absent },
                grants: if source == 2 { &grants } else { &[] },
                token: (source == 0).then_some(&token),
                inherited: &InheritedConstraints::default(),
                restrictions: &MandatoryRestrictions::default(),
                member: Some(&MemberDeclaration::default()),
                space_minimums: None,
                consent: None,
                revoked: false,
                boundary: Boundary::Dispatch,
                now: Timestamp::UNIX_EPOCH,
            };
            for (restricted, should_allow) in [(unrelated, true), (exercised, false)] {
                let restrictions = MandatoryRestrictions {
                    denied_rights: [right(restricted)].into_iter().collect(),
                    ..Default::default()
                };
                let decision = effective_authority(&AuthorityInput {
                    restrictions: &restrictions,
                    ..input
                });
                assert_eq!(
                    decision.allowed, should_allow,
                    "{held} / {restricted} / source {source}"
                );
                if !should_allow {
                    assert_eq!(
                        decision.denied_by,
                        Some(AuthorityConjunct::MandatoryRestrictions)
                    );
                    assert_eq!(decision.outcome, Some(Outcome::PolicyDenied));
                }
                let mut minimums = SpaceMinimums::default();
                minimums.require(right(restricted), EnforcementClass::X2);
                let decision = effective_authority(&AuthorityInput {
                    space_minimums: Some(&minimums),
                    ..input
                });
                assert_eq!(
                    decision.allowed, should_allow,
                    "{held} / {restricted} / source {source}"
                );
                if !should_allow {
                    assert_eq!(decision.denied_by, Some(AuthorityConjunct::OperationScope));
                }
            }
        }
    }
}

#[test]
fn signed_role_tightening_and_space_minimums_apply_to_parameterized_authority() {
    let registry = OperationRegistry::core();

    let principal = PrincipalId::from_bytes([1; 16]);
    let mut operation = OperationRequest::new("spend", vec![]);
    operation.budget = Some("ci".into());
    operation.space = Some(SpaceId::from_bytes([1; 16]));
    let token = verified(
        Timestamp::UNIX_EPOCH,
        &registry,
        &operation,
        "spend:ci",
        BTreeSet::new(),
    );
    let rights = [right("spend:ci")].into_iter().collect();
    let input = AuthorityInput {
        registry: &registry,
        principal,
        operation: &operation,
        role_rights: &rights,
        grants: &[],
        token: Some(&token),
        inherited: &InheritedConstraints::default(),
        restrictions: &MandatoryRestrictions::default(),
        member: Some(&MemberDeclaration::default()),
        space_minimums: None,
        consent: None,
        revoked: false,

        boundary: Boundary::BudgetReservation,
        now: Timestamp::UNIX_EPOCH,
    };
    assert!(effective_authority(&input).allowed);
    let key = SigningKey::generate(&mut SeededRng::from_u64(4), KeyClass::Controller);
    let old = RoleDocument::unsigned(
        "spender",
        1,
        rights.clone(),
        BTreeSet::new(),
        operation.space,
        Generation(1),
        Some(principal),
        "initial",
    )
    .unwrap()
    .sign(&key)
    .unwrap();
    let new = RoleDocument::unsigned(
        "spender",
        2,
        BTreeSet::new(),
        BTreeSet::new(),
        operation.space,
        Generation(1),
        Some(principal),
        "remove spend",
    )
    .unwrap()
    .sign(&key)
    .unwrap();
    let edit = apply_role_edit_verified(
        &old,
        new,
        principal,
        &[right("role:edit")].into_iter().collect(),
        &key.verifying_key(),
        "remove spend",
        Timestamp::UNIX_EPOCH,
    )
    .unwrap();
    let grants = [ScopedGrant::new(
        &registry,
        principal,
        right("spend:ci"),
        GrantTarget::Space(operation.space.unwrap()),
        Timestamp::UNIX_EPOCH,
        Timestamp::UNIX_EPOCH.saturating_add(DurationMs::from_mins(5)),
        Generation(1),
    )
    .unwrap()];
    let no_rights = BTreeSet::new();
    for denied in [
        edit.tightening_denied_rights,
        [right("spend:*")].into_iter().collect(),
    ] {
        let restrictions = MandatoryRestrictions {
            denied_rights: denied,
            ..Default::default()
        };
        for source in 0..3 {
            assert_eq!(
                effective_authority(&AuthorityInput {
                    token: (source == 0).then_some(&token),
                    role_rights: if source == 1 { &rights } else { &no_rights },
                    grants: if source == 2 { &grants } else { &[] },
                    restrictions: &restrictions,
                    ..input
                })
                .denied_by,
                Some(AuthorityConjunct::MandatoryRestrictions)
            );
        }
    }
    let unrelated = MandatoryRestrictions {
        denied_rights: [right("spend:production")].into_iter().collect(),
        ..Default::default()
    };
    for held in [
        [right("spend:ci"), right("spend:production")]
            .into_iter()
            .collect(),
        [right("spend:*")].into_iter().collect(),
        [right("spend")].into_iter().collect(),
    ] {
        assert!(
            effective_authority(&AuthorityInput {
                token: None,
                role_rights: &held,
                restrictions: &unrelated,
                ..input
            })
            .allowed
        );
    }
    let mut other_ledger = operation.clone();
    other_ledger.budget = Some("production".into());
    assert_eq!(
        effective_authority(&AuthorityInput {
            operation: &other_ledger,
            ..input
        })
        .denied_by,
        Some(AuthorityConjunct::TokenOrGrantScope)
    );
    for required in ["spend:ci", "spend:*"] {
        let mut minimums = SpaceMinimums::default();
        minimums.require(right(required), EnforcementClass::X2);
        assert_eq!(
            effective_authority(&AuthorityInput {
                space_minimums: Some(&minimums),
                ..input
            })
            .denied_by,
            Some(AuthorityConjunct::OperationScope)
        );
    }
}

use proptest::prelude::*;
proptest! {
    #[test]
    fn authority_is_the_conjunction_of_all_six_terms(mask in 0u8..64, boundary in 0usize..8, args_len in 0usize..128) {
        let registry = OperationRegistry::core();

        let mut operation = OperationRequest::new("send", vec![0; if mask & 16 != 0 { args_len } else { 65537 }]);
        operation.target = Some(PrincipalId::from_bytes([3;16]));
        let rights = if mask & 1 != 0 { [right("send")].into_iter().collect() } else { BTreeSet::new() };
        let inherited = InheritedConstraints::new([Constraint::Operation(if mask & 2 != 0 { "send" } else { "other" }.into())].into_iter().collect());
        let restrictions = MandatoryRestrictions { pause_dispatch: mask & 4 == 0, ..Default::default() };
        let input = AuthorityInput { registry: &registry, principal: PrincipalId::from_bytes([1;16]), operation: &operation, role_rights: &rights, grants: &[], token: None, inherited: &inherited, restrictions: &restrictions, member: None, space_minimums: None, consent: if mask & 32 != 0 { Some(&ConsentResult::Allow { ceiling: None }) } else { None }, revoked: mask & 8 == 0, boundary: [Boundary::Dispatch, Boundary::Injection, Boundary::ToolCall, Boundary::SecretUse, Boundary::AttemptJournal, Boundary::BudgetReservation, Boundary::ExternalCall, Boundary::EgressDelivery][boundary], now: Timestamp::UNIX_EPOCH };
        prop_assert_eq!(effective_authority(&input).allowed, mask == 63);
        let consent = [ConsentResult::Allow { ceiling: None }, ConsentResult::Ask, ConsentResult::Deny { revealed_rule: None }, ConsentResult::Unknown][boundary % 4].clone();
        let absent = BTreeSet::new();
        prop_assert_eq!(effective_authority(&AuthorityInput { role_rights: &absent, consent: Some(&consent), ..input }).denied_by, Some(AuthorityConjunct::TokenOrGrantScope));
    }
}
