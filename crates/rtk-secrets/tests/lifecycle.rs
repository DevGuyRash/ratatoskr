mod common;
use common::*;
use rtk_secrets::{epoch::*, labels::*, ledger::*, registry::*, *};
use rtk_types::*;
use std::collections::BTreeSet;
fn registration(n: u8) -> Registration {
    Registration {
        version: VersionId([n; 16]),
        slot: SecretHandleId::from_bytes([1; 16]),
        principal: principal(1),
        proposed_lineage: LineageId::from_bytes([n; 16]),
        origin: rtk_proto::IngestOrigin::Exchange,
        declared_entropy: Some(128),
        estimated_entropy: Some(128),
        independent: true,
        replaces: None,
        issuer_expires: Some(Timestamp::from_millis(1_000_000)),
        creator_authenticated: true,
        accept_unevidenced_recovery: false,
    }
}
fn register(
    r: &mut LineageRegistry,
    v: &mut VerifierState,
    entry: Registration,
    n: u8,
) -> rtk_secrets::Result<RegistrationResult> {
    let fp = Fingerprint::from_hmac([n; 32]);
    let command = r.registration_command(&entry, &fp, v.epoch()).unwrap();
    let proof = QuorumEvidence {
        epoch: v.epoch(),
        command,
        signers: BTreeSet::from([principal(1)]),
    };
    let a = v
        .authorize(AuthorizationId([n; 16]), command, None, Some(&proof))
        .unwrap();
    r.register(entry, &fp, v, &a, Some(&proof), now())
}
#[test]
fn non_independent_rotation_cannot_join_another_registered_lineage() {
    for origin in [
        rtk_proto::IngestOrigin::Exchange,
        rtk_proto::IngestOrigin::Import,
    ] {
        for replaces in [None, Some(VersionId([1; 16]))] {
            let mut r = LineageRegistry::default();
            let mut v = VerifierState::new(set()).unwrap();
            register(&mut r, &mut v, registration(1), 1).unwrap();
            let first = LineageId::from_bytes([1; 16]);
            *r.ledgers_mut().get_mut(&first).unwrap() = ledger();
            let l = r.ledgers_mut().get_mut(&first).unwrap();
            l.reserve(
                ReleaseId([1; 16]),
                SliceId([1; 16]),
                CustodianId([1; 32]),
                Charge::bits(3).unwrap(),
            )
            .unwrap();
            l.consume(ReleaseId([1; 16])).unwrap();
            let mut other = registration(2);
            other.slot = SecretHandleId::from_bytes([2; 16]);
            register(&mut r, &mut v, other, 2).unwrap();
            let before = r.ledgers().clone();
            let recovery = r.recovery(SecretHandleId::from_bytes([1; 16]), now());
            let mut next = registration(3);
            next.independent = false;
            next.origin = origin;
            next.replaces = replaces;
            next.accept_unevidenced_recovery = true;
            let fp = Fingerprint::from_hmac([2; 32]);
            let command = r.registration_command(&next, &fp, v.epoch()).unwrap();
            let proof = QuorumEvidence {
                epoch: v.epoch(),
                command,
                signers: BTreeSet::from([principal(1)]),
            };
            let auth = v
                .authorize(AuthorizationId([3; 16]), command, None, Some(&proof))
                .unwrap();
            let result = r.register(next, &fp, &mut v, &auth, Some(&proof), now());
            if origin == rtk_proto::IngestOrigin::Import {
                // Collision-dependent refusals retain the uniform import acknowledgment.
                assert_eq!(
                    result.unwrap(),
                    RegistrationResult::ImportedPendingActivation
                );
                let command = r
                    .activation_command(VersionId([3; 16]), principal(1))
                    .unwrap();
                let proof = QuorumEvidence {
                    epoch: v.epoch(),
                    command,
                    signers: BTreeSet::from([principal(1)]),
                };
                let auth = v
                    .authorize(AuthorizationId([4; 16]), command, None, Some(&proof))
                    .unwrap();
                assert_eq!(
                    r.activate(
                        VersionId([3; 16]),
                        principal(1),
                        true,
                        &mut v,
                        &auth,
                        Some(&proof)
                    )
                    .unwrap_err()
                    .outcome(),
                    Outcome::SecretUseDenied { reason: None }
                );
            } else {
                assert_eq!(
                    result.unwrap_err().outcome(),
                    Outcome::SecretUseDenied { reason: None }
                );
            }
            assert_eq!(r.ledgers(), &before);
            assert_eq!(
                r.recovery(SecretHandleId::from_bytes([1; 16]), now()),
                recovery
            );
            assert_eq!(r.usable(VersionId([1; 16]), now()).unwrap().lineage, first);
            assert!(r.usable(VersionId([3; 16]), now()).is_err());

            // r2 n5 probe: the slot's own fingerprint must still be accepted.
            let mut same = registration(5);
            same.independent = false;
            same.replaces = replaces;
            let fp = Fingerprint::from_hmac([1; 32]);
            let command = r.registration_command(&same, &fp, v.epoch()).unwrap();
            let proof = QuorumEvidence {
                epoch: v.epoch(),
                command,
                signers: BTreeSet::from([principal(1)]),
            };
            let auth = v
                .authorize(AuthorizationId([5; 16]), command, None, Some(&proof))
                .unwrap();
            assert_eq!(
                r.register(same, &fp, &mut v, &auth, Some(&proof), now())
                    .unwrap(),
                RegistrationResult::Registered(first)
            );
            assert_eq!(r.usable(VersionId([5; 16]), now()).unwrap().lineage, first);
            assert_eq!(r.ledgers(), &before);
            assert_eq!(
                r.recovery(SecretHandleId::from_bytes([1; 16]), now())
                    .unevidenced_live_values,
                recovery.unevidenced_live_values
            );
        }
    }
}

#[test]
fn independent_replacement_acknowledgment_cannot_select_a_stale_predecessor() {
    let mut r = LineageRegistry::default();
    let mut v = VerifierState::new(set()).unwrap();
    register(&mut r, &mut v, registration(1), 1).unwrap();
    register(&mut r, &mut v, registration(2), 2).unwrap();
    let before = rtk_codec::to_vec(&r).unwrap();
    let mut third = registration(3);
    third.replaces = Some(VersionId([1; 16]));
    third.accept_unevidenced_recovery = true;
    assert_eq!(
        register(&mut r, &mut v, third.clone(), 3)
            .unwrap_err()
            .outcome(),
        Outcome::SecretUseDenied { reason: None }
    );
    assert_eq!(rtk_codec::to_vec(&r).unwrap(), before);
    assert_eq!(
        r.ledgers()[&LineageId::from_bytes([2; 16])].status(),
        LedgerStatus::Active
    );
    r.usable(VersionId([2; 16]), now()).unwrap();
    third.replaces = Some(VersionId([2; 16]));
    register(&mut r, &mut v, third, 4).unwrap();
    assert_eq!(
        r.ledgers()[&LineageId::from_bytes([2; 16])].status(),
        LedgerStatus::Frozen
    );
    r.usable(VersionId([3; 16]), now()).unwrap();
}

#[test]
fn anchored_registration_independent_replacement_and_death_evidence() {
    let mut r = LineageRegistry::default();
    let mut v = VerifierState::new(set()).unwrap();
    register(&mut r, &mut v, registration(1), 1).unwrap();
    let first = LineageId::from_bytes([1; 16]);
    let l = r.ledgers_mut().get_mut(&first).unwrap();
    l.allocate(SliceId([1; 16]), CustodianId([1; 32]), 48)
        .unwrap();
    l.reserve(
        ReleaseId([1; 16]),
        SliceId([1; 16]),
        CustodianId([1; 32]),
        Charge::bits(48).unwrap(),
    )
    .unwrap();
    l.consume(ReleaseId([1; 16])).unwrap();
    let mut next = registration(2);
    next.replaces = Some(VersionId([1; 16]));
    register(&mut r, &mut v, next, 2).unwrap();
    assert!(r.usable(VersionId([1; 16]), now()).is_err());
    assert_eq!(r.ledgers()[&first].status(), LedgerStatus::Frozen);
    let recovery = r.recovery(SecretHandleId::from_bytes([1; 16]), now());
    assert_eq!(recovery.unevidenced_live_values, 2);
    assert_eq!(recovery.probability, 2f64.powi(-80) + 2f64.powi(-128));
    assert_eq!(
        independent_replacement("ak1", 3, &recovery),
        "ak1 (v3), independent; previous key unevidenced: recovery bound 2^−80 + 2^−128."
    );
    let mut third = registration(3);
    third.replaces = Some(VersionId([2; 16]));
    assert_eq!(
        register(&mut r, &mut v, third.clone(), 3)
            .unwrap_err()
            .outcome(),
        Outcome::BoundViolated {
            parameter: Param::UnevidencedLiveValuesPerSlot
        }
    );
    r.usable(VersionId([2; 16]), now()).unwrap();
    r.record_death(
        VersionId([1; 16]),
        DeathEvidence::Probes {
            authenticated: true,
            all_pins: true,
            propagation_elapsed: true,
        },
        now(),
    )
    .unwrap();
    assert_eq!(
        r.recovery(SecretHandleId::from_bytes([1; 16]), now()).terms[0].2,
        Death::ProbeEvidenced
    );
    r.record_death(VersionId([1; 16]), DeathEvidence::ClaimedRevoked, now())
        .unwrap();
    assert_eq!(
        r.recovery(SecretHandleId::from_bytes([1; 16]), now())
            .unevidenced_live_values,
        2
    );
    r.record_death(
        VersionId([1; 16]),
        DeathEvidence::IssuerConfirmed {
            authenticated: true,
        },
        now(),
    )
    .unwrap();
    third.version = VersionId([4; 16]);
    third.proposed_lineage = LineageId::from_bytes([4; 16]);
    register(&mut r, &mut v, third, 4).unwrap();
    let bytes = rtk_codec::to_vec(&r).unwrap();
    let restored: LineageRegistry = rtk_codec::from_slice(&bytes).unwrap();
    assert_eq!(restored.ledgers()[&first].spent_bits(), 48.0);
}
/// PRD §3.9: a deployment may be stricter with the imports of an epoch, the candidate comparisons and
/// the margin, and never looser than the bounds. The margin stands once a value was compared by it.
#[test]
fn a_register_follows_the_deployments_own_bounds() {
    use rtk_types::defaults::Value;
    let chosen = |values: &[(Param, Value)]| {
        let mut bounds = rtk_types::SecurityBounds::default();
        for (parameter, value) in values {
            bounds.set(*parameter, *value).unwrap();
        }
        bounds
    };
    for (parameter, value) in [
        (Param::NImport, Value::Count(101)),
        (Param::NTry, Value::Count(11)),
        (Param::ResidualSecurityMargin, Value::Bits(63)),
    ] {
        assert_eq!(
            rtk_types::SecurityBounds::default().set(parameter, value),
            Err(Outcome::BoundViolated { parameter })
        );
    }
    let mut r = LineageRegistry::default();
    let mut v = VerifierState::new(set()).unwrap();
    let strict = [
        (Param::NImport, Value::Count(2)),
        (Param::NTry, Value::Count(3)),
        (Param::ResidualSecurityMargin, Value::Bits(96)),
    ];
    r.hold_to(&chosen(&strict)).unwrap();
    let mut import = |r: &mut LineageRegistry, n| {
        let mut entry = registration(n);
        entry.origin = rtk_proto::IngestOrigin::Import;
        entry.independent = false;
        register(r, &mut v, entry, n)
    };
    import(&mut r, 1).unwrap();
    import(&mut r, 2).unwrap();
    assert_eq!(
        import(&mut r, 3).unwrap_err().outcome(),
        Outcome::BoundViolated {
            parameter: Param::NImport
        }
    );
    let ledger = r.ledger(LineageId::from_bytes([9; 16]), 128, None).unwrap();
    assert_eq!((ledger.margin(), ledger.candidate_limit()), (96, 3));
    // More imports are allowed at once; another margin would compare what is held by another rule.
    r.hold_to(&chosen(&[
        (Param::NImport, Value::Count(3)),
        (Param::ResidualSecurityMargin, Value::Bits(96)),
    ]))
    .unwrap();
    import(&mut r, 3).unwrap();
    assert_eq!(
        r.hold_to(&chosen(&[])).unwrap_err().outcome(),
        Outcome::BoundViolated {
            parameter: Param::ResidualSecurityMargin
        }
    );
}

#[test]
fn imports_are_uniform_bounded_isolated_and_need_second_ceremony() {
    let mut r = LineageRegistry::default();
    let mut v = VerifierState::new(set()).unwrap();
    for n in 1..=20 {
        let mut entry = registration(n);
        entry.origin = rtk_proto::IngestOrigin::Import;
        entry.independent = false;
        assert_eq!(
            register(&mut r, &mut v, entry, n).unwrap(),
            RegistrationResult::ImportedPendingActivation
        );
        assert!(r.usable(VersionId([n; 16]), now()).is_err());
    }
    let mut entry = registration(21);
    entry.origin = rtk_proto::IngestOrigin::Import;
    entry.independent = false;
    assert_eq!(
        register(&mut r, &mut v, entry, 21).unwrap_err().outcome(),
        Outcome::BoundViolated {
            parameter: Param::NImport
        }
    );
    let command = r
        .activation_command(VersionId([1; 16]), principal(1))
        .unwrap();
    let proof = QuorumEvidence {
        epoch: v.epoch(),
        command,
        signers: BTreeSet::from([principal(1)]),
    };
    let a = v
        .authorize(AuthorizationId([22; 16]), command, None, Some(&proof))
        .unwrap();
    assert!(
        r.activate(
            VersionId([1; 16]),
            principal(1),
            false,
            &mut v,
            &a,
            Some(&proof)
        )
        .is_err()
    );
    r.activate(
        VersionId([1; 16]),
        principal(1),
        true,
        &mut v,
        &a,
        Some(&proof),
    )
    .unwrap();
    r.usable(VersionId([1; 16]), now()).unwrap();
    let mut low = LineageRegistry::default();
    let mut verifier = VerifierState::new(set()).unwrap();
    for n in 1..=2 {
        let mut entry = registration(n);
        entry.origin = rtk_proto::IngestOrigin::Import;
        entry.estimated_entropy = Some(12);
        entry.principal = principal(n);
        entry.slot = SecretHandleId::from_bytes([n; 16]);
        let fp = Fingerprint::from_hmac([9; 32]);
        let command = low
            .registration_command(&entry, &fp, verifier.epoch())
            .unwrap();
        let proof = QuorumEvidence {
            epoch: verifier.epoch(),
            command,
            signers: BTreeSet::from([principal(1)]),
        };
        let a = verifier
            .authorize(AuthorizationId([n; 16]), command, None, Some(&proof))
            .unwrap();
        assert_eq!(
            low.register(entry, &fp, &mut verifier, &a, Some(&proof), now())
                .unwrap(),
            RegistrationResult::ImportedPendingActivation
        );
    }
    assert_eq!(low.ledgers().len(), 2);
    assert!(low.ledgers().values().all(|l| l.cap() == 0));
}
#[test]
fn non_independent_rotation_and_appendix_g_exact_strings() {
    let mut l = ledger();
    l.reserve(
        ReleaseId([1; 16]),
        SliceId([1; 16]),
        CustodianId([1; 32]),
        Charge::bits(48).unwrap(),
    )
    .unwrap();
    l.consume(ReleaseId([1; 16])).unwrap();
    l.register_non_independent(128).unwrap();
    assert_eq!(
        non_independent_rotation("ak1", 2, "ℓ1", &l),
        "ak1 (v2), lineage ℓ1: 48/48 spent, non-independent rotation."
    );
    assert_eq!(
        l.register_non_independent(127)
            .unwrap_err()
            .outcome()
            .to_string(),
        "bound-violated:Q_L"
    );
    let p = policy();
    let state = machine::UseState::new(&p, now()).unwrap();
    let path = recipient_path();
    let adapters = std::collections::BTreeMap::from([(p.uses[0].name.clone(), adapter())]);
    let panel = handle_panel(
        "ak1".into(),
        &p,
        &state,
        &l,
        custody::CarryMode::S2Bound,
        path.custody,
        path.enforcement,
        &operator_guarantee(&VerifierState::new(set()).unwrap(), None, None),
        false,
        &HandleEvidence {
            adapters: Some(&adapters),
            ..Default::default()
        },
    );
    assert_eq!(panel.evidence, EvidenceStatus::Unreviewed);
    assert!(panel.handle.labels().iter().any(|s| s == MRA3_CONDITION));
    assert_eq!(
        opacity(UseClass::Mediated(MraClass::Mra1), 48, true),
        KEY_BOUND
    );
    assert_eq!(
        opacity(UseClass::Mediated(MraClass::Mra4), 48, false),
        "never given to your agent, but not secret from it if it tries"
    );
    assert_eq!(
        carry_assurance(custody::CarryMode::S3, false),
        "Advisory, no bound. \"Directed not to read it\" is an instruction, not a control."
    );
}

#[test]
fn handle_panel_shows_issuance_and_death_residuals_and_mra4_words() {
    let mut p = policy();
    p.uses[0].name = "http-header".into();
    p.uses[0].form = rtk_secrets::policy::UseForm::Contained {
        form: rtk_secrets::policy::ContainedForm::HttpHeader,
        position: "Authorization".into(),
        method: None,
        path_prefix: None,
    };
    p.uses[0].class = UseClass::Mediated(MraClass::Mra4);
    p.acknowledgments.reveal_equivalent = true;
    let state = machine::UseState::new(&p, now()).unwrap();
    let l = ledger();
    let path = recipient_path();
    let recovery = Recovery {
        terms: vec![
            (VersionId([1; 16]), 0.1, Death::ProbeEvidenced),
            (VersionId([2; 16]), 0.1, Death::ClaimedRevoked),
        ],
        unevidenced_live_values: 2,
        probability: 0.2,
        guarantee_available: true,
    };
    let evidence = HandleEvidence {
        recovery: Some(&recovery),
        authority_possibly_live: true,
        ..Default::default()
    };
    let panel = handle_panel(
        "ak1".into(),
        &p,
        &state,
        &l,
        custody::CarryMode::S2Contained,
        path.custody,
        path.enforcement,
        &operator_guarantee(&VerifierState::new(set()).unwrap(), None, None),
        false,
        &evidence,
    );
    for text in [
        AUTHORITY_POSSIBLY_LIVE,
        PROBE_EVIDENCED,
        CLAIMED_REVOKED,
        rtk_types::REVEAL_EQUIVALENT_LABEL,
        PASS_THROUGH,
    ] {
        assert!(panel.handle.labels().iter().any(|l| l == text), "{text}");
    }
}

#[test]
fn handle_budget_is_for_selected_custodian_and_rates_count_unique_custodians() {
    let mut p = policy();
    p.recipients.push(rtk_secrets::policy::Recipient {
        device: None,
        principal: principal(3),
        agent: true,
        custodian: CustodianId([2; 32]),
    });
    p.budget.count = Some(30);
    p.budget.slices[0].size = 10;
    p.budget.slices.push(rtk_secrets::budget::SliceGrant {
        id: SliceId([2; 16]),
        custodian: CustodianId([2; 32]),
        size: 20,
    });
    let state = machine::UseState::new(&p, now()).unwrap();
    let l = ledger();
    let path = recipient_path();
    let evidence = HandleEvidence {
        custodian: Some(CustodianId([2; 32])),
        ..Default::default()
    };
    let panel = handle_panel(
        "ak1".into(),
        &p,
        &state,
        &l,
        custody::CarryMode::S2Bound,
        path.custody,
        path.enforcement,
        &operator_guarantee(&VerifierState::new(set()).unwrap(), None, None),
        false,
        &evidence,
    );
    assert_eq!(panel.handle.budget_remaining(), Some(20));
    assert!(
        panel
            .handle
            .labels()
            .iter()
            .any(|l| l.contains("aggregate 20/60000 ms"))
    );
}

#[test]
fn normative_opacity_panel_strings_are_exact_for_every_class() {
    assert_eq!(
        opacity(UseClass::Veiled, 48, false),
        "never given to your agent; it can learn at most 48 bits about the live value through charged channels"
    );
    assert_eq!(
        opacity(UseClass::Mediated(MraClass::Mra1), 48, false),
        "never given to your agent; the destination never holds the key"
    );
    assert_eq!(
        opacity(UseClass::Mediated(MraClass::Mra2), 48, false),
        "never given to your agent; if the destination reflects it per request without singling out one of the two keys, your agent's chance of learning m bits before detection is at most 2^−m for a near-uniform projected field, and in general at most p_f = Pr[f(primary)=f(twin)] for that field, shown on the handle. A destination holds the bearer value and can return a function of it, or disclose it, undetected."
    );
    assert_eq!(
        opacity(UseClass::Mediated(MraClass::Mra3), 48, false),
        "never given to your agent; secret from it only if the destination does not reflect it (reviewed, not tested)"
    );
    assert_eq!(
        opacity(UseClass::Mediated(MraClass::Mra4), 48, false),
        "never given to your agent, but not secret from it if it tries"
    );
    assert_eq!(
        opacity(UseClass::Mediated(MraClass::Mra5), 48, true),
        "the destination holds the value."
    );
}

#[test]
fn withdrawn_lineage_never_displays_the_old_charged_channel_guarantee() {
    let mut p = policy();
    p.uses[0].class = UseClass::Veiled;
    p.uses[0].form = policy::UseForm::Veiled {
        form: policy::ContainedForm::Env,
    };
    p.uses[0].destination = policy::Destination::Executable {
        digest: [3; 32],
        arguments: vec![],
    };
    let state = machine::UseState::new(&p, now()).unwrap();
    let mut l = ledger();
    l.reserve(
        ReleaseId([1; 16]),
        SliceId([1; 16]),
        CustodianId([1; 32]),
        Charge::bits(10).unwrap(),
    )
    .unwrap();
    l.consume(ReleaseId([1; 16])).unwrap();
    l.revise_entropy_down(85).unwrap();
    let path = recipient_path();
    let panel = handle_panel(
        "ak1".into(),
        &p,
        &state,
        &l,
        custody::CarryMode::S2Bound,
        path.custody,
        path.enforcement,
        &operator_guarantee(&VerifierState::new(set()).unwrap(), None, None),
        false,
        &HandleEvidence::default(),
    );
    assert!(
        panel
            .handle
            .labels()
            .iter()
            .any(|s| s == "Unavailable: actual recovery bound 2^(10 − 85)")
    );
    assert!(
        !panel
            .handle
            .labels()
            .iter()
            .any(|s| s.contains("it can learn at most")),
        "a withdrawn bound must not coexist with a positive quantitative claim"
    );
}

#[test]
fn handle_panel_uses_current_twin_and_adapter_quarantine_evidence() {
    let mut p = policy();
    p.uses[0].class = UseClass::Mediated(MraClass::Mra2);
    p.uses[0].twin = Some(VersionId([2; 16]));
    let state = machine::UseState::new(&p, now()).unwrap();
    let l = ledger();
    let path = recipient_path();
    let mut a = adapter();
    let paired = twin_gate(false);
    let reflected = twin_gate(true);
    let quarantine = reflection_quarantine();
    let clean = twin::ReflectionBook::default();
    a.twin = Some(&paired);
    for status in 0..4 {
        a.twin = Some(if status >= 1 { &reflected } else { &paired });
        a.reflection = if status == 2 { &quarantine } else { &clean };
        let adapters = std::collections::BTreeMap::from([(p.uses[0].name.clone(), a.clone())]);
        let evidence = HandleEvidence {
            adapters: (status != 3).then_some(&adapters),
            ..Default::default()
        };
        let panel = handle_panel(
            "ak1".into(),
            &p,
            &state,
            &l,
            custody::CarryMode::S2Bound,
            path.custody,
            path.enforcement,
            &operator_guarantee(&VerifierState::new(set()).unwrap(), None, None),
            false,
            &evidence,
        );
        let labels = panel.handle.labels();
        assert_eq!(labels.iter().any(|s| s == TWIN_GATED), status == 0);
        assert_eq!(
            labels
                .iter()
                .any(|s| s.starts_with("worst admissible compared field p_f")),
            status == 0
        );
        assert_eq!(labels.iter().any(|s| s == MRA3_CONDITION), status == 1);
        if status == 1 || status == 2 {
            assert_eq!(
                panel.handle.uses()[0].class,
                UseClass::Mediated(MraClass::Mra3)
            );
        }
        if status == 2 {
            assert!(
                labels
                    .iter()
                    .any(|s| s.contains("adapter quarantined (orp-reflection-detected)"))
            );
        }
    }
}

#[test]
fn occupied_slot_cannot_mint_budget_by_omitting_replaces() {
    let mut r = LineageRegistry::default();
    let mut v = VerifierState::new(set()).unwrap();
    register(&mut r, &mut v, registration(1), 1).unwrap();
    let first = LineageId::from_bytes([1; 16]);
    let l = r.ledgers_mut().get_mut(&first).unwrap();
    l.allocate(SliceId([1; 16]), CustodianId([1; 32]), 48)
        .unwrap();
    l.reserve(
        ReleaseId([1; 16]),
        SliceId([1; 16]),
        CustodianId([1; 32]),
        Charge::bits(48).unwrap(),
    )
    .unwrap();
    l.consume(ReleaseId([1; 16])).unwrap();
    for n in 2..=5 {
        let mut next = registration(n);
        next.independent = false;
        assert_eq!(
            register(&mut r, &mut v, next, n).unwrap(),
            RegistrationResult::Registered(first)
        );
        assert_eq!(r.ledgers()[&first].spent_bits(), 48.0);
    }
    register(&mut r, &mut v, registration(6), 6).unwrap();
    assert_eq!(r.ledgers()[&first].status(), LedgerStatus::Frozen);
    assert!(r.usable(VersionId([5; 16]), now()).is_err());
    assert_eq!(
        register(&mut r, &mut v, registration(7), 7)
            .unwrap_err()
            .outcome(),
        Outcome::BoundViolated {
            parameter: Param::UnevidencedLiveValuesPerSlot
        }
    );
}

#[test]
fn appendix_g_rotation_and_replacement_count_one_term_per_lineage() {
    let mut r = LineageRegistry::default();
    let mut v = VerifierState::new(set()).unwrap();
    register(&mut r, &mut v, registration(1), 1).unwrap();
    let first = LineageId::from_bytes([1; 16]);
    let l = r.ledgers_mut().get_mut(&first).unwrap();
    l.allocate(SliceId([1; 16]), CustodianId([1; 32]), 48)
        .unwrap();
    l.reserve(
        ReleaseId([1; 16]),
        SliceId([1; 16]),
        CustodianId([1; 32]),
        Charge::bits(48).unwrap(),
    )
    .unwrap();
    l.consume(ReleaseId([1; 16])).unwrap();
    let mut next = registration(2);
    next.independent = false;
    next.replaces = Some(VersionId([1; 16]));
    assert_eq!(
        register(&mut r, &mut v, next, 2).unwrap(),
        RegistrationResult::Registered(first)
    );
    let mut replacement = registration(3);
    replacement.version = VersionId([0; 16]);
    replacement.replaces = Some(VersionId([2; 16]));
    register(&mut r, &mut v, replacement, 3).unwrap();
    let recovery = r.recovery(registration(1).slot, now());
    assert_eq!(recovery.terms.last().unwrap().0, VersionId([0; 16]));
    assert_eq!(recovery.unevidenced_live_values, 2);
    assert_eq!(recovery.probability, 2f64.powi(-80) + 2f64.powi(-128));
    assert_eq!(
        independent_replacement("ak1", 3, &recovery),
        "ak1 (v3), independent; previous key unevidenced: recovery bound 2^−80 + 2^−128."
    );
    for version in [VersionId([1; 16]), VersionId([2; 16])] {
        assert!(r.usable(version, now()).is_err());
        r.record_death(
            version,
            DeathEvidence::IssuerConfirmed {
                authenticated: true,
            },
            now(),
        )
        .unwrap();
    }
    assert_eq!(
        r.recovery(registration(1).slot, now()).probability,
        2f64.powi(-128)
    );
}

#[test]
fn issuer_expiry_frees_the_same_term_in_cap_and_display() {
    let mut r = LineageRegistry::default();
    let mut v = VerifierState::new(set()).unwrap();
    let mut first = registration(1);
    first.issuer_expires = Some(now());
    register(&mut r, &mut v, first, 1).unwrap();
    let mut second = registration(2);
    second.replaces = Some(VersionId([1; 16]));
    register(&mut r, &mut v, second, 2).unwrap();
    assert_eq!(
        r.recovery(registration(1).slot, now())
            .unevidenced_live_values,
        1
    );
    let mut third = registration(3);
    third.replaces = Some(VersionId([2; 16]));
    register(&mut r, &mut v, third, 3).unwrap();
    assert_eq!(
        r.recovery(registration(1).slot, now())
            .unevidenced_live_values,
        2
    );
}

#[test]
fn colliding_imports_with_lower_entropy_keep_uniform_ack_and_import_debit() {
    let mut r = LineageRegistry::default();
    let mut v = VerifierState::new(set()).unwrap();
    register(&mut r, &mut v, registration(1), 1).unwrap();
    let first = LineageId::from_bytes([1; 16]);
    let l = r.ledgers_mut().get_mut(&first).unwrap();
    l.allocate(SliceId([1; 16]), CustodianId([1; 32]), 48)
        .unwrap();
    l.reserve(
        ReleaseId([1; 16]),
        SliceId([1; 16]),
        CustodianId([1; 32]),
        Charge::bits(10).unwrap(),
    )
    .unwrap();
    l.consume(ReleaseId([1; 16])).unwrap();
    for n in 2..=22 {
        let mut entry = registration(n);
        entry.slot = SecretHandleId::from_bytes([n; 16]);
        entry.origin = rtk_proto::IngestOrigin::Import;
        entry.independent = false;
        entry.declared_entropy = Some(80);
        let fp = Fingerprint::from_hmac([1; 32]);
        let command = r.registration_command(&entry, &fp, v.epoch()).unwrap();
        let proof = QuorumEvidence {
            epoch: v.epoch(),
            command,
            signers: BTreeSet::from([principal(1)]),
        };
        let auth = v
            .authorize(AuthorizationId([n; 16]), command, None, Some(&proof))
            .unwrap();
        let result = r.register(entry, &fp, &mut v, &auth, Some(&proof), now());
        if n <= 21 {
            assert_eq!(
                result.unwrap(),
                RegistrationResult::ImportedPendingActivation
            );
            assert!(r.usable(VersionId([n; 16]), now()).is_err());
        } else {
            assert_eq!(
                result.unwrap_err().outcome(),
                Outcome::BoundViolated {
                    parameter: Param::NImport
                }
            );
        }
    }
    assert_eq!(r.ledgers()[&first].entropy(), 80);
    assert!(!r.ledgers()[&first].guarantee_available());
}

#[test]
fn frozen_lineage_stays_frozen_after_entropy_revision_and_reimport() {
    let mut r = LineageRegistry::default();
    let mut v = VerifierState::new(set()).unwrap();
    register(&mut r, &mut v, registration(1), 1).unwrap();
    register(&mut r, &mut v, registration(2), 2).unwrap();
    let first = LineageId::from_bytes([1; 16]);
    r.ledgers_mut()
        .get_mut(&first)
        .unwrap()
        .revise_entropy_down(79)
        .unwrap();
    assert_eq!(r.ledgers()[&first].status(), LedgerStatus::Frozen);
    assert!(!r.ledgers()[&first].guarantee_available());
    let mut again = registration(9);
    again.slot = SecretHandleId::from_bytes([9; 16]);
    again.independent = false;
    let fp = Fingerprint::from_hmac([1; 32]);
    let command = r.registration_command(&again, &fp, v.epoch()).unwrap();
    let proof = QuorumEvidence {
        epoch: v.epoch(),
        command,
        signers: BTreeSet::from([principal(1)]),
    };
    let auth = v
        .authorize(AuthorizationId([9; 16]), command, None, Some(&proof))
        .unwrap();
    assert!(
        r.register(again, &fp, &mut v, &auth, Some(&proof), now())
            .is_err()
    );
    assert!(r.usable(VersionId([9; 16]), now()).is_err());
}

#[test]
fn probe_death_requires_authentication_all_pins_and_propagation() {
    let mut r = LineageRegistry::default();
    let mut v = VerifierState::new(set()).unwrap();
    register(&mut r, &mut v, registration(1), 1).unwrap();
    for (authenticated, all_pins, propagation_elapsed) in [
        (false, true, true),
        (true, false, true),
        (true, true, false),
    ] {
        assert!(
            r.record_death(
                VersionId([1; 16]),
                DeathEvidence::Probes {
                    authenticated,
                    all_pins,
                    propagation_elapsed
                },
                now()
            )
            .is_err()
        );
        assert_eq!(r.version(VersionId([1; 16])).unwrap().death, Death::Live);
    }
    r.record_death(
        VersionId([1; 16]),
        DeathEvidence::Probes {
            authenticated: true,
            all_pins: true,
            propagation_elapsed: true,
        },
        now(),
    )
    .unwrap();
    let recovery = r.recovery(registration(1).slot, now());
    assert_eq!(recovery.unevidenced_live_values, 1);
    assert_eq!(recovery.terms[0].2, Death::ProbeEvidenced);
}

#[test]
fn withdrawn_slot_panel_displays_actual_estimate_without_guarantee_label() {
    let mut r = LineageRegistry::default();
    let mut v = VerifierState::new(set()).unwrap();
    register(&mut r, &mut v, registration(1), 1).unwrap();
    let id = LineageId::from_bytes([1; 16]);
    r.ledgers_mut()
        .get_mut(&id)
        .unwrap()
        .revise_entropy_down(79)
        .unwrap();
    let recovery = r.recovery(registration(1).slot, now());
    assert!(!recovery.guarantee_available);
    let p = policy();
    let state = machine::UseState::new(&p, now()).unwrap();
    let path = recipient_path();
    let panel = handle_panel(
        "ak1".into(),
        &p,
        &state,
        &r.ledgers()[&id],
        custody::CarryMode::S2Bound,
        path.custody,
        path.enforcement,
        &operator_guarantee(&VerifierState::new(set()).unwrap(), None, None),
        false,
        &HandleEvidence {
            recovery: Some(&recovery),
            ..Default::default()
        },
    );
    assert!(
        panel
            .handle
            .labels()
            .iter()
            .any(|s| s.starts_with("Unavailable: slot recovery bound withdrawn"))
    );
    assert!(
        !panel
            .handle
            .labels()
            .iter()
            .any(|s| s.starts_with("slot recovery bound "))
    );
}

#[test]
fn key_authority_read_right_and_low_entropy_verifier_labels_follow_adapter() {
    let mut p = policy();
    p.uses[0].class = UseClass::Mediated(MraClass::Mra1);
    let state = machine::UseState::new(&p, now()).unwrap();
    let path = recipient_path();
    let mut a = adapter();
    a.key_bound = true;
    a.crypto_output = Some(custody::CryptoOutput::PublicDecryption);
    a.reads_own_verifier = true;
    let adapters = std::collections::BTreeMap::from([(p.uses[0].name.clone(), a)]);
    for h in [128, 20] {
        let l = LeakageLedger::new(p.lineage, h, 80, None).unwrap();
        let panel = handle_panel(
            "key".into(),
            &p,
            &state,
            &l,
            custody::CarryMode::S2Bound,
            path.custody,
            path.enforcement,
            &operator_guarantee(&VerifierState::new(set()).unwrap(), None, None),
            false,
            &HandleEvidence {
                adapters: Some(&adapters),
                ..Default::default()
            },
        );
        let labels = panel.handle.labels();
        assert!(labels.iter().any(|s| s
            == "your agent can cause the gate to sign git commits as build account within budget"));
        assert_eq!(
            labels
                .iter()
                .any(|s| s == "read right over everything encrypted to that key"),
            h == 128
        );
        assert_eq!(
            labels
                .iter()
                .any(|s| s == rtk_types::REVEAL_EQUIVALENT_LABEL),
            h == 20
        );
    }
}

#[test]
fn authenticated_leakage_statements_detect_spend_entropy_and_cap_rollback() {
    use rtk_crypto::{KeyClass, SeededRng, SigningKey};
    let mut rng = SeededRng::from_u64(41);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let mut l = ledger();
    let previous = LedgerStatement::capture(&l, Seq(1), now());
    l.reserve(
        ReleaseId([1; 16]),
        SliceId([1; 16]),
        CustodianId([1; 32]),
        Charge::bits(1).unwrap(),
    )
    .unwrap();
    l.consume(ReleaseId([1; 16])).unwrap();
    let current = LedgerStatement::capture(&l, Seq(2), now());
    let signed = rtk_proto::Signed::sign(current, &key).unwrap();
    signed.verify(&key.verifying_key()).unwrap();
    signed.statement.verify_successor(&previous).unwrap();
    for case in 0..4 {
        let mut next = signed.statement.clone();
        next.sequence = Seq(3);
        match case {
            0 => next.spent_factor = 1,
            1 => next.cap += 1,
            2 => next.entropy += 1,
            _ => next.sequence = Seq(2),
        }
        assert!(next.verify_successor(&signed.statement).is_err());
    }
}

#[test]
fn occupied_slot_cannot_change_creator_to_escape_rotation_rules() {
    let mut r = LineageRegistry::default();
    let mut v = VerifierState::new(set()).unwrap();
    register(&mut r, &mut v, registration(1), 1).unwrap();
    let mut other = registration(2);
    other.principal = principal(2);
    assert!(register(&mut r, &mut v, other, 2).is_err());
    assert_eq!(r.ledgers().len(), 1);
}

#[test]
fn grouped_recovery_term_keeps_the_weakest_live_death_evidence() {
    let mut r = LineageRegistry::default();
    let mut v = VerifierState::new(set()).unwrap();
    register(&mut r, &mut v, registration(1), 1).unwrap();
    let mut next = registration(2);
    next.independent = false;
    register(&mut r, &mut v, next, 2).unwrap();
    let evidence = DeathEvidence::Probes {
        authenticated: true,
        all_pins: true,
        propagation_elapsed: true,
    };
    r.record_death(VersionId([1; 16]), evidence, now()).unwrap();
    assert_eq!(
        r.recovery(registration(1).slot, now()).terms[0].2,
        Death::Live
    );
    r.record_death(VersionId([2; 16]), evidence, now()).unwrap();
    assert_eq!(
        r.recovery(registration(1).slot, now()).terms[0].2,
        Death::ProbeEvidenced
    );
}

#[test]
fn handle_twin_probability_is_derived_from_the_bound_gates_schema() {
    use rtk_secrets::twin::*;
    let mut p = policy();
    p.uses[0].class = UseClass::Mediated(MraClass::Mra2);
    p.uses[0].twin = Some(VersionId([2; 16]));
    let gate = TwinGate::arm(
        TwinMetadata {
            primary: p.lineage,
            twin: LineageId::from_bytes([2; 16]),
            twin_version: VersionId([2; 16]),
            same_principal: true,
            same_issuer_scope: true,
            distinct_fingerprints: true,
            independent_minting: true,
        },
        "acme".into(),
        "get".into(),
        p.creator,
        ProjectionSchema {
            max_field_bytes: 16,
            fields: std::collections::BTreeMap::from([(
                "status".into(),
                FieldRule::Compared {
                    bound: CollisionBound::histogram(&[4, 12]).unwrap(),
                },
            )]),
        },
    )
    .unwrap();
    let mut a = adapter();
    a.twin = Some(&gate);
    let adapters = std::collections::BTreeMap::from([(p.uses[0].name.clone(), a)]);
    let state = machine::UseState::new(&p, now()).unwrap();
    let path = recipient_path();
    let panel = handle_panel(
        "key".into(),
        &p,
        &state,
        &ledger(),
        custody::CarryMode::S2Bound,
        path.custody,
        path.enforcement,
        &operator_guarantee(&VerifierState::new(set()).unwrap(), None, None),
        false,
        &HandleEvidence {
            adapters: Some(&adapters),
            ..Default::default()
        },
    );
    assert!(
        panel
            .handle
            .labels()
            .iter()
            .any(|s| s == "worst admissible compared field p_f = 0.625")
    );
}

#[test]
fn colliding_and_noncolliding_import_failures_share_ack_and_global_allowance() {
    let mut r = LineageRegistry::default();
    let mut v = VerifierState::new(set()).unwrap();
    register(&mut r, &mut v, registration(1), 1).unwrap();
    let first = LineageId::from_bytes([1; 16]);
    let l = r.ledgers_mut().get_mut(&first).unwrap();
    l.allocate(SliceId([1; 16]), CustodianId([1; 32]), 48)
        .unwrap();
    l.reserve(
        ReleaseId([1; 16]),
        SliceId([1; 16]),
        CustodianId([1; 32]),
        Charge::bits(10).unwrap(),
    )
    .unwrap();
    l.consume(ReleaseId([1; 16])).unwrap();
    for n in 2..=22 {
        let mut entry = registration(n);
        entry.origin = rtk_proto::IngestOrigin::Import;
        entry.independent = false;
        entry.declared_entropy = Some(80);
        let fp = Fingerprint::from_hmac([if n % 2 == 0 { n } else { 1 }; 32]);
        let command = r.registration_command(&entry, &fp, v.epoch()).unwrap();
        let proof = QuorumEvidence {
            epoch: v.epoch(),
            command,
            signers: BTreeSet::from([principal(1)]),
        };
        let auth = v
            .authorize(AuthorizationId([n; 16]), command, None, Some(&proof))
            .unwrap();
        let result = r.register(entry, &fp, &mut v, &auth, Some(&proof), now());
        if n <= 21 {
            assert_eq!(
                result.unwrap(),
                RegistrationResult::ImportedPendingActivation
            );
        } else {
            assert_eq!(
                result.unwrap_err().outcome(),
                Outcome::BoundViolated {
                    parameter: Param::NImport
                }
            );
        }
    }
    assert_eq!(r.ledgers().len(), 1);
    r = rtk_codec::from_slice(&rtk_codec::to_vec(&r).unwrap()).unwrap();
    let version = VersionId([2; 16]);
    let command = r.activation_command(version, principal(1)).unwrap();
    let proof = QuorumEvidence {
        epoch: v.epoch(),
        command,
        signers: BTreeSet::from([principal(1)]),
    };
    let auth = v
        .authorize(AuthorizationId([23; 16]), command, None, Some(&proof))
        .unwrap();
    assert_eq!(
        r.activate(version, principal(1), true, &mut v, &auth, Some(&proof))
            .unwrap_err()
            .outcome(),
        Outcome::BoundViolated {
            parameter: Param::QL
        }
    );
    assert!(r.usable(version, now()).is_err());
}
