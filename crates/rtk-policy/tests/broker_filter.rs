use rtk_crypto::SeededRng;
use rtk_policy::*;
use rtk_proto::{
    ConsentAction, ConsentDecision, ConsentManifest, ConsentRule, ConsentScope, ConsentSubject,
};
use rtk_types::{PrincipalId, Timestamp, WakeLevel};
use std::collections::BTreeSet;

fn rule(
    subject: ConsentSubject,
    decision: ConsentDecision,
    action: ConsentAction,
    ceiling: Option<WakeLevel>,
) -> ConsentRule {
    ConsentRule::new(
        subject,
        action,
        decision,
        ceiling,
        ConsentScope::Global,
        Some(Timestamp::from_millis(10_000)),
        false,
        None,
        None,
    )
    .unwrap()
}
fn issue(
    rules: Vec<ConsentRule>,
    opt_in: BTreeSet<RuleRef>,
    rate_limit: Option<(u64, rtk_types::DurationMs)>,
) -> Result<BrokerConsentFilter, PolicyError> {
    let manifest = ConsentManifest {
        principal: PrincipalId::from_bytes([1; 16]),
        version: 1,
        base_version: None,
        rules,
        issued_at: Timestamp::UNIX_EPOCH,
    };
    let holder = biscuit_auth::KeyPair::from(
        &biscuit_auth::PrivateKey::from_bytes(&[2; 32], biscuit_auth::builder::Algorithm::Ed25519)
            .unwrap(),
    )
    .public()
    .to_bytes()
    .try_into()
    .unwrap();
    BrokerConsentFilter::issue(
        &manifest,
        &opt_in,
        &CapabilityIssuer::from_bytes(&[1; 32]),
        Timestamp::UNIX_EPOCH,
        "broker",
        holder,
        rate_limit,
        &mut SeededRng::from_u64(1),
    )
}
fn reference(subject: &str, action: ConsentAction) -> RuleRef {
    RuleRef {
        action,
        subject: subject.into(),
        scope: "global".into(),
        bridge: None,
    }
}
#[test]
fn a_class_deny_does_not_close_all_introductions() {
    let filter = issue(
        vec![
            rule(
                ConsentSubject::ViaBridge,
                ConsentDecision::Deny,
                ConsentAction::Contact,
                None,
            ),
            rule(
                ConsentSubject::Anyone,
                ConsentDecision::Allow,
                ConsentAction::Contact,
                None,
            ),
        ],
        [
            reference("via-bridge", ConsentAction::Contact),
            reference("anyone", ConsentAction::Contact),
        ]
        .into_iter()
        .collect(),
        None,
    )
    .unwrap();
    assert!(!filter.closed_to_introductions);
    assert!(
        filter
            .permits(
                Timestamp::UNIX_EPOCH,
                ConsentAction::Contact,
                WakeLevel::None,
                &ConsentWorld::default(),
                &[],
                Timestamp::UNIX_EPOCH
            )
            .unwrap()
    );
}

#[test]
fn opted_in_ask_contact_passes_through_to_the_airlock() {
    let named = PrincipalId::from_bytes([3; 16]);
    for named_allow in [false, true] {
        let mut rules = vec![rule(
            ConsentSubject::Anyone,
            ConsentDecision::Ask,
            ConsentAction::Contact,
            None,
        )];
        let mut opt_in: BTreeSet<_> = [reference("anyone", ConsentAction::Contact)]
            .into_iter()
            .collect();
        if named_allow {
            rules.push(rule(
                ConsentSubject::Principal(named),
                ConsentDecision::Allow,
                ConsentAction::Contact,
                None,
            ));
            opt_in.insert(reference(&named.to_string(), ConsentAction::Contact));
        }
        let filter = issue(rules, opt_in, None).unwrap();
        assert!(!filter.closed_to_introductions);
        for sender in [Some(named), Some(PrincipalId::from_bytes([4; 16])), None] {
            for now in [Timestamp::UNIX_EPOCH, Timestamp::from_millis(11_000)] {
                assert!(
                    filter
                        .permits(
                            now,
                            ConsentAction::Contact,
                            WakeLevel::None,
                            &ConsentWorld {
                                sender,
                                ..Default::default()
                            },
                            &[],
                            now,
                        )
                        .unwrap(),
                    "named_allow={named_allow} sender={sender:?} now={now:?}"
                );
            }
        }
    }
}

#[test]
fn named_filters_lapse_to_endpoint_evaluation_and_do_not_affect_other_senders() {
    let named = PrincipalId::from_bytes([3; 16]);
    let action = ConsentAction::Contact;
    let world = ConsentWorld {
        sender: Some(named),
        ..Default::default()
    };
    let other = ConsentWorld {
        sender: Some(PrincipalId::from_bytes([4; 16])),
        ..Default::default()
    };
    for decision in [ConsentDecision::Allow, ConsentDecision::Deny] {
        let filter = issue(
            vec![rule(
                ConsentSubject::Principal(named),
                decision,
                action,
                None,
            )],
            [reference(&named.to_string(), action)]
                .into_iter()
                .collect(),
            None,
        )
        .unwrap();
        assert_eq!(
            filter
                .permits(
                    Timestamp::UNIX_EPOCH,
                    action,
                    WakeLevel::None,
                    &world,
                    &[],
                    Timestamp::UNIX_EPOCH
                )
                .unwrap(),
            decision == ConsentDecision::Allow
        );
        assert_eq!(
            filter
                .permits(
                    Timestamp::UNIX_EPOCH,
                    action,
                    WakeLevel::None,
                    &other,
                    &[],
                    Timestamp::UNIX_EPOCH
                )
                .unwrap(),
            decision == ConsentDecision::Deny
        );
        assert_eq!(
            filter
                .permits(
                    Timestamp::from_millis(11_000),
                    action,
                    WakeLevel::None,
                    &world,
                    &[],
                    Timestamp::from_millis(11_000)
                )
                .unwrap(),
            decision == ConsentDecision::Deny
        );
    }
    assert!(matches!(
        issue(
            vec![rule(
                ConsentSubject::Anyone,
                ConsentDecision::Allow,
                action,
                None
            )],
            [reference("unknown", action)].into_iter().collect(),
            None
        ),
        Err(PolicyError::PolicyDenied)
    ));
}

#[test]
fn sender_class_ceilings_and_signed_rate_constraints_are_enforced() {
    let action = ConsentAction::Wake;
    let filter = issue(
        vec![
            rule(
                ConsentSubject::Anyone,
                ConsentDecision::Allow,
                action,
                Some(WakeLevel::Interrupt),
            ),
            rule(
                ConsentSubject::ViaBridge,
                ConsentDecision::Allow,
                action,
                Some(WakeLevel::Normal),
            ),
        ],
        [reference("anyone", action), reference("via-bridge", action)]
            .into_iter()
            .collect(),
        None,
    )
    .unwrap();
    assert!(
        filter
            .permits(
                Timestamp::UNIX_EPOCH,
                action,
                WakeLevel::Urgent,
                &ConsentWorld::default(),
                &[],
                Timestamp::UNIX_EPOCH
            )
            .unwrap()
    );
    let bridged = ConsentWorld {
        via_bridge: true,
        ..Default::default()
    };
    assert!(
        !filter
            .permits(
                Timestamp::UNIX_EPOCH,
                action,
                WakeLevel::Urgent,
                &bridged,
                &[],
                Timestamp::UNIX_EPOCH
            )
            .unwrap()
    );
    let window = rtk_types::DurationMs::from_mins(1);
    let limited = issue(
        vec![rule(
            ConsentSubject::Anyone,
            ConsentDecision::Allow,
            action,
            None,
        )],
        [reference("anyone", action)].into_iter().collect(),
        Some((2, window)),
    )
    .unwrap();
    for (usage, allowed) in [
        (None, false),
        (Some((window, 0)), true),
        (Some((window, 1)), true),
        (Some((window, 2)), false),
        (Some((rtk_types::DurationMs::from_mins(2), 0)), false),
    ] {
        let world = ConsentWorld {
            rate_usage: usage,
            ..Default::default()
        };
        assert_eq!(
            limited
                .permits(
                    Timestamp::UNIX_EPOCH,
                    action,
                    WakeLevel::Normal,
                    &world,
                    &[],
                    Timestamp::UNIX_EPOCH
                )
                .unwrap(),
            allowed
        );
    }
}

#[test]
fn transported_filter_binds_projection_and_authenticated_context() {
    let filter = issue(
        vec![rule(
            ConsentSubject::Anyone,
            ConsentDecision::Deny,
            ConsentAction::Dispatch,
            None,
        )],
        [reference("anyone", ConsentAction::Dispatch)].into(),
        None,
    )
    .unwrap();
    let wire = filter.to_wire();
    let decoded: rtk_proto::BrokerConsentFilter =
        rtk_codec::from_slice(&rtk_codec::to_vec(&wire).unwrap()).unwrap();
    let import = |wire: &rtk_proto::BrokerConsentFilter| {
        BrokerConsentFilter::from_wire(wire, decoded.manifest.principal, "broker", decoded.holder)
    };
    assert!(
        !import(&decoded)
            .unwrap()
            .permits(
                Timestamp::UNIX_EPOCH,
                ConsentAction::Dispatch,
                WakeLevel::None,
                &ConsentWorld::default(),
                &[],
                Timestamp::UNIX_EPOCH
            )
            .unwrap()
    );
    let mut changed = decoded.clone();
    changed.manifest.rules.clear();
    assert!(
        import(&changed).is_err(),
        "a valid token cannot authenticate an unbound manifest"
    );
    let mut changed = decoded.clone();
    changed.manifest.version += 1;
    assert!(import(&changed).is_err());
    let mut changed = decoded.clone();
    changed.root[0] ^= 1;
    assert!(import(&changed).is_err());
    let mut changed = decoded.clone();
    changed.audience.push('x');
    assert!(import(&changed).is_err());
    let mut changed = decoded.clone();
    changed.holder[0] ^= 1;
    assert!(import(&changed).is_err());
    assert!(
        BrokerConsentFilter::from_wire(
            &decoded,
            PrincipalId::from_bytes([9; 16]),
            "broker",
            decoded.holder
        )
        .is_err()
    );
    assert!(
        import(&decoded)
            .unwrap()
            .permits(
                Timestamp::from_millis(3_600_001),
                ConsentAction::Dispatch,
                WakeLevel::None,
                &ConsentWorld::default(),
                &[],
                Timestamp::from_millis(3_600_001)
            )
            .is_ok_and(|allowed| allowed)
    );
}

proptest::proptest! {
    #[test]
    fn malformed_filter_token_never_panics(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..2048)) {
        let mut wire = issue(Vec::new(), BTreeSet::new(), None).unwrap().to_wire();
        wire.token = bytes;
        let _ = BrokerConsentFilter::from_wire(&wire, wire.manifest.principal, "broker", wire.holder);
    }
}

#[test]
fn expired_filters_leave_dispatch_to_the_endpoint() {
    let allow = ConsentRule::new(
        ConsentSubject::Anyone,
        ConsentAction::Dispatch,
        ConsentDecision::Allow,
        None,
        ConsentScope::Global,
        Some(Timestamp::from_millis(10_000_000_000)),
        false,
        None,
        None,
    )
    .unwrap();
    let issued = issue(
        vec![allow.clone()],
        [RuleRef::from_rule(&allow)].into(),
        None,
    )
    .unwrap();
    let wire = issued.to_wire();
    let filter =
        BrokerConsentFilter::from_wire(&wire, wire.manifest.principal, "broker", wire.holder)
            .unwrap();
    for minutes in [1, 61] {
        let now = Timestamp::from_millis(minutes * 60_000);
        assert_eq!(
            filter.applies_at(now, ConsentAction::Dispatch),
            minutes == 1
        );
        assert!(
            filter
                .permits(
                    now,
                    ConsentAction::Dispatch,
                    WakeLevel::None,
                    &ConsentWorld::default(),
                    &[],
                    now
                )
                .unwrap()
        );
    }
}

/// Forge no authority: the authenticated publisher signs this intentionally unsupported projection.
fn signed_projection(manifest: ConsentManifest) -> rtk_proto::BrokerConsentFilter {
    use biscuit_auth::builder::{Algorithm, Term};
    use std::collections::HashMap;
    let private = biscuit_auth::PrivateKey::from_bytes(&[1; 32], Algorithm::Ed25519).unwrap();
    let pair = biscuit_auth::KeyPair::from(&private);
    let holder: [u8; 32] = biscuit_auth::KeyPair::from(
        &biscuit_auth::PrivateKey::from_bytes(&[2; 32], Algorithm::Ed25519).unwrap(),
    )
    .public()
    .to_bytes()
    .try_into()
    .unwrap();
    let params = HashMap::from([
        ("issuer".into(), Term::Str(manifest.principal.to_string())),
        ("holder".into(), Term::Bytes(holder.to_vec())),
        (
            "binding".into(),
            Term::Bytes(
                rtk_proto::tagged_digest("ratatoskr.broker-consent", &manifest)
                    .unwrap()
                    .to_vec(),
            ),
        ),
    ]);
    let token = biscuit_auth::Biscuit::builder()
        .code_with_params(
            r#"issuer({issuer}); audience("broker"); holder({holder});
        issued_at(1970-01-01T00:00:00Z); expires(1970-01-01T01:00:00Z);
        right("consent:dispatch"); right("consent:derivatives"); broker_consent({binding});"#,
            params,
            HashMap::new(),
        )
        .unwrap()
        .build_with_rng(
            &pair,
            biscuit_auth::datalog::SymbolTable::default(),
            &mut SeededRng::from_u64(11),
        )
        .unwrap()
        .to_vec()
        .unwrap();
    rtk_proto::BrokerConsentFilter {
        manifest,
        token,
        root: pair.public().to_bytes().try_into().unwrap(),
        holder,
        audience: "broker".into(),
    }
}

#[test]
fn imported_bridge_and_derivative_rules_are_refused_like_issuance() {
    let base = issue(Vec::new(), BTreeSet::new(), None)
        .unwrap()
        .to_wire()
        .manifest;
    let supported = signed_projection(ConsentManifest {
        rules: vec![rule(
            ConsentSubject::Anyone,
            ConsentDecision::Deny,
            ConsentAction::Dispatch,
            None,
        )],
        ..base.clone()
    });
    BrokerConsentFilter::from_wire(
        &supported,
        supported.manifest.principal,
        "broker",
        supported.holder,
    )
    .expect("the signed fixture is otherwise valid");
    let bridge = ConsentRule::new(
        ConsentSubject::Anyone,
        ConsentAction::Dispatch,
        ConsentDecision::Deny,
        None,
        ConsentScope::Global,
        None,
        false,
        Some(rtk_proto::BridgeTarget::Attachment(
            rtk_types::RegistrationId::from_bytes([3; 16]),
        )),
        None,
    )
    .unwrap();
    let derivative = ConsentRule::new(
        ConsentSubject::Anyone,
        ConsentAction::Derivatives,
        ConsentDecision::Deny,
        None,
        ConsentScope::Global,
        None,
        false,
        None,
        Some(rtk_proto::DerivativePolicy::default()),
    )
    .unwrap();
    for rule in [bridge, derivative] {
        assert!(issue(vec![rule.clone()], [RuleRef::from_rule(&rule)].into(), None).is_err());
        let wire = signed_projection(ConsentManifest {
            rules: vec![rule],
            ..base.clone()
        });
        assert!(
            BrokerConsentFilter::from_wire(&wire, wire.manifest.principal, "broker", wire.holder)
                .is_err()
        );
    }
}

#[test]
fn imports_validate_attenuated_windows_rights_and_lapsed_lifetimes() {
    let rules = vec![
        rule(
            ConsentSubject::Anyone,
            ConsentDecision::Deny,
            ConsentAction::Dispatch,
            None,
        ),
        rule(
            ConsentSubject::Anyone,
            ConsentDecision::Deny,
            ConsentAction::Wake,
            None,
        ),
    ];
    let opt = rules.iter().map(RuleRef::from_rule).collect();
    let wire = issue(rules, opt, Some((10, rtk_types::DurationMs::from_secs(60))))
        .unwrap()
        .to_wire();
    let attenuate = |attenuation: Attenuation| {
        let mut child = wire.clone();
        child.token = CapabilityToken::from_bytes(wire.token.clone())
            .unwrap()
            .attenuate_to(
                CapabilityRoot::from_bytes(wire.root),
                &biscuit_auth::PrivateKey::from_bytes(
                    &[2; 32],
                    biscuit_auth::builder::Algorithm::Ed25519,
                )
                .unwrap(),
                wire.holder,
                &attenuation,
                &mut SeededRng::from_u64(9),
            )
            .unwrap()
            .to_bytes();
        child
    };
    let second_window = attenuate(Attenuation {
        constraints: [Constraint::RateLimit {
            maximum: 20,
            window: rtk_types::DurationMs::from_secs(120),
        }]
        .into(),
        ..Attenuation::default()
    });
    assert!(
        BrokerConsentFilter::from_wire(
            &second_window,
            wire.manifest.principal,
            "broker",
            wire.holder
        )
        .is_err()
    );
    let missing_right = attenuate(Attenuation {
        rights: Some([Right::new("consent:wake").unwrap()].into()),
        ..Attenuation::default()
    });
    assert!(
        BrokerConsentFilter::from_wire(
            &missing_right,
            wire.manifest.principal,
            "broker",
            wire.holder
        )
        .is_err()
    );
    let now = Timestamp::from_millis(61 * 60_000);
    let lapsed =
        BrokerConsentFilter::from_wire(&wire, wire.manifest.principal, "broker", wire.holder)
            .unwrap();
    assert!(!lapsed.applies_at(now, ConsentAction::Dispatch));
    assert!(
        lapsed
            .permits(
                now,
                ConsentAction::Dispatch,
                WakeLevel::None,
                &ConsentWorld::default(),
                &[],
                now
            )
            .unwrap()
    );
}
