mod common;
use common::*;
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_policy::CapabilityIssuer;
use rtk_proto::{ExtKey, ExternalClass, Signed, UseEffect};
use rtk_secrets::{budget::*, ledger::*, machine::*, passport::*, policy::*, *};
use rtk_types::*;
use std::collections::BTreeMap;

/// Review A4 / R-CONT: restoration removes allowance, never recorded spending.
#[test]
fn discarded_slice_spending_still_requires_a_signed_carry_basis() {
    let mut p = policy();
    p.budget.count = Some(5);
    p.budget.slices[0].size = 5;
    p.recipients.push(Recipient {
        device: None,
        principal: principal(3),
        agent: true,
        custodian: CustodianId([2; 32]),
    });
    p.budget.slices.push(SliceGrant {
        id: SliceId([2; 16]),
        custodian: CustodianId([2; 32]),
        size: 0,
    });
    let d = destination();
    let a = adapter();
    let mut c = context(&d, &a);
    let mut state = UseState::new(&p, now()).unwrap();
    for n in 1..=5 {
        c.release = ReleaseId([n; 16]);
        run(&p, &mut state, &mut ledger(), &c, n, now()).unwrap();
    }
    state.discard_restored_slices(c.custodian);
    let mut next = p.clone();
    next.generation = Generation(2);
    next.budget.slices[0].size = 0;
    next.budget.slices[1].size = 5;
    next.budget.carry = Some(BTreeMap::from([
        (SliceId([1; 16]), 0),
        (SliceId([2; 16]), 0),
    ]));
    // A cannot agree to B's five new uses on top of its five recorded uses.
    assert_eq!(
        state
            .clone()
            .rotate_policy(&next, now())
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    // Omitting the discarded slice cannot erase its spending either.
    next.budget.slices.remove(0);
    next.budget
        .carry
        .as_mut()
        .unwrap()
        .remove(&SliceId([1; 16]));
    assert_eq!(
        state.rotate_policy(&next, now()).unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
}
fn run(
    p: &UsePolicy,
    s: &mut UseState,
    l: &mut LeakageLedger,
    c: &UseContext<'_>,
    n: u8,
    at: Timestamp,
) -> rtk_secrets::Result<AdmittedUse> {
    let mut rng = SeededRng::from_seed([2; 32]);
    let key = SigningKey::generate(&mut rng, KeyClass::Session);
    let issuer = CapabilityIssuer::from_bytes(&[5; 32]);
    let cred = PolicyCredential::mint(
        p.clone(),
        &issuer,
        key.verifying_key().to_bytes(),
        at,
        p.expires,
        &mut rng,
    )?;
    let mut verification = verification(&key);
    let caller = p
        .recipients
        .iter()
        .find(|r| r.custodian == c.custodian)
        .unwrap()
        .principal;
    verification.caller = caller;
    verification.now = at;
    verification.revocation_as_of = at;
    let verified = cred.verify(issuer.root().unwrap(), &verification)?;
    let mut req = request(p, &key, n).statement;
    if p.uses[0].effect != EffectClass::E1 {
        req.effect = UseEffect::Journaled {
            class: if p.uses[0].effect == EffectClass::E2 {
                ExternalClass::E2
            } else {
                ExternalClass::E3
            },
            attempt_id: AttemptId::from_bytes([n; 16]),
            ext_key: ExtKey([n; 32]),
            claim_generation: None,
        };
    }
    let req = Signed::sign(req, &key).unwrap();
    let mut att = attestation(&key);
    att.valid_until = p.expires;
    att.caller = caller;
    let mut book = PassportBook::default();
    let passport = book.redeem(&req, &att, caller, req.statement.request_id, at)?;
    s.admit(&verified, &passport, c, l, at)
}

#[test]
fn an_interrupted_internal_admission_claims_the_same_count_once() {
    let p = policy();
    let d = destination();
    let a = adapter();
    let c = context(&d, &a);
    let mut s = UseState::new(&p, now()).unwrap();
    let mut l = ledger();
    let mut rng = SeededRng::from_seed([2; 32]);
    let key = SigningKey::generate(&mut rng, KeyClass::Session);
    let issuer = CapabilityIssuer::from_bytes(&[5; 32]);
    let cred = PolicyCredential::mint(
        p.clone(),
        &issuer,
        key.verifying_key().to_bytes(),
        now(),
        p.expires,
        &mut rng,
    )
    .unwrap();
    let verified = cred
        .verify(issuer.root().unwrap(), &verification(&key))
        .unwrap();
    let req = request(&p, &key, 1);
    let att = attestation(&key);
    let passport = PassportBook::default()
        .redeem(&req, &att, att.caller, req.statement.request_id, now())
        .unwrap();
    let debit = s
        .reserve_internal(&verified, &passport, &c, &mut l, now())
        .unwrap();
    let mut restored: UseState = rtk_codec::from_slice(&rtk_codec::to_vec(&s).unwrap()).unwrap();
    let claimed = restored
        .admit(&verified, &passport, &c, &mut l, now())
        .unwrap();
    assert_eq!(claimed.count(), debit.count());
    assert!(
        restored
            .admit(&verified, &passport, &c, &mut l, now())
            .is_err()
    );
}
fn grant(p: &UsePolicy, kind: ControllerGrantKind) -> VerifiedControllerGrant {
    let mut rng = SeededRng::from_u64(300);
    let key = SigningKey::generate(&mut rng, KeyClass::Controller);
    let g = ControllerGrant {
        acknowledgment: match kind {
            ControllerGrantKind::PassThrough => "acknowledged: reveal-equivalent",
            ControllerGrantKind::HighValueWrite => {
                "write side effects: reviewed, not tested (T-ORP-CHANNEL)"
            }
            ControllerGrantKind::Issue => ISSUE_ACKNOWLEDGMENT,
            ControllerGrantKind::TopUp => TOP_UP_ACKNOWLEDGMENT,
            ControllerGrantKind::Reveal => "reveal",
        }
        .into(),
        kind,
        creator: p.creator,
        handle: p.handle,
        generation: p.generation,
        recipient: principal(2),
        destination: destination(),
        use_name: p.uses[0].name.clone(),
        expires: p.expires,
    };
    VerifiedControllerGrant::verify(
        &rtk_secrets::policy::SignedGrant::sign(g, &key).unwrap(),
        &ControllerEvidence {
            creator: p.creator,
            key: rtk_proto::KeyMaterial::Ed25519(key.verifying_key()),
            human: true,
            separation: ControllerSeparation::Cc2,
            user_verified: true,
            ceremony_completed: true,
        },
        now(),
    )
    .unwrap()
}
#[test]
fn high_value_twin_charged_fallback_and_expiring_write_decisions() {
    let mut p = policy();
    p.high_value = true;
    let d = destination();
    let mut a = adapter();
    a.safe_idempotent_read = false;
    let mut c = context(&d, &a);
    let mut state = UseState::new(&p, now()).unwrap();
    let mut l = ledger();
    assert_eq!(
        run(&p, &mut state, &mut l, &c, 1, now())
            .unwrap_err()
            .outcome(),
        Outcome::CeremonyRequired
    );
    assert_eq!(state.counts().remaining(CustodianId([1; 32])), Some(100));
    let g = grant(&p, ControllerGrantKind::HighValueWrite);
    c.grant = Some(&g);
    let result = run(&p, &mut state, &mut l, &c, 2, now()).unwrap();
    assert!(result.charged() && result.write_residual());
    assert_eq!(l.reserved_factor(), 2);
    a.issuer_expiring_credentials = true;
    let c = context(&d, &a);
    let mut state = UseState::new(&p, now()).unwrap();
    let result = run(&p, &mut state, &mut ledger(), &c, 1, now()).unwrap();
    assert!(
        matches!(result.credential(),CredentialAction::MintExpiring{high_value:true,lifetime} if *lifetime<=p.expires.saturating_since(now()))
    );
    a.safe_idempotent_read = true;
    a.issuer_can_mint_twin = true;
    let c = context(&d, &a);
    assert!(
        run(
            &p,
            &mut UseState::new(&p, now()).unwrap(),
            &mut ledger(),
            &c,
            1,
            now()
        )
        .is_err()
    );
    p.uses[0].class = UseClass::Mediated(MraClass::Mra2);
    p.uses[0].twin = Some(VersionId([2; 16]));
    let paired = twin_gate(false);
    a.twin = Some(&paired);
    let c = context(&d, &a);
    assert!(
        !run(
            &p,
            &mut UseState::new(&p, now()).unwrap(),
            &mut ledger(),
            &c,
            1,
            now()
        )
        .unwrap()
        .charged()
    );
    let reflected = twin_gate(true);
    a.twin = Some(&reflected);
    let c = context(&d, &a);
    let result = run(
        &p,
        &mut UseState::new(&p, now()).unwrap(),
        &mut ledger(),
        &c,
        1,
        now(),
    )
    .unwrap();
    assert!(result.charged());
    assert_eq!(result.class(), UseClass::Mediated(MraClass::Mra3));
}
#[test]
fn pass_through_requires_exact_controller_grant_and_records_reveal() {
    let mut p = policy();
    p.uses[0].name = "http-header".into();
    p.uses[0].class = UseClass::Mediated(MraClass::Mra4);
    p.uses[0].form = UseForm::Contained {
        form: ContainedForm::HttpHeader,
        position: "Authorization".into(),
        method: None,
        path_prefix: None,
    };
    p.acknowledgments.reveal_equivalent = true;
    let d = destination();
    let a = adapter();
    let mut c = context(&d, &a);
    let mut state = UseState::new(&p, now()).unwrap();
    c.contained = Some(ContainedRequest {
        form: ContainedForm::HttpHeader,
        position: "Authorization",
        method: Some("GET"),
        path: Some("/orders/1"),
    });
    assert_eq!(
        run(&p, &mut state, &mut ledger(), &c, 1, now())
            .unwrap_err()
            .outcome(),
        Outcome::CeremonyRequired
    );
    let g = grant(&p, ControllerGrantKind::PassThrough);
    c.grant = Some(&g);
    assert!(
        run(&p, &mut state, &mut ledger(), &c, 2, now())
            .unwrap()
            .reveal_equivalent()
    );
    assert!(state.revealed_agents().contains(&principal(2)));
    assert!(state.rotate_at_source());
    let mut rotated = p.clone();
    rotated.generation = Generation(2);
    state.rotate_policy(&rotated, now()).unwrap();
    assert!(state.revealed_agents().is_empty());
    c.release = ReleaseId([3; 16]);
    assert_eq!(
        run(&rotated, &mut state, &mut ledger(), &c, 3, now())
            .unwrap_err()
            .outcome(),
        Outcome::CeremonyRequired
    );
    p.high_value = true;
    assert!(p.validate(now()).is_err());
    let mut rng = SeededRng::from_u64(400);
    let key = SigningKey::generate(&mut rng, KeyClass::Controller);
    let signed = rtk_secrets::policy::SignedGrant::sign(g.grant().clone(), &key).unwrap();
    let mut evidence = ControllerEvidence {
        creator: p.creator,
        key: rtk_proto::KeyMaterial::Ed25519(key.verifying_key()),
        human: false,
        separation: ControllerSeparation::Cc2,
        user_verified: true,
        ceremony_completed: true,
    };
    assert!(VerifiedControllerGrant::verify(&signed, &evidence, now()).is_err());
    evidence.human = true;
    evidence.separation = ControllerSeparation::Cc3;
    assert!(VerifiedControllerGrant::verify(&signed, &evidence, now()).is_err());
}

/// §25 D4: a grant is recorded as a reveal for an agent; a person keeps pass-through without one.
/// Whoever the policy does not name gets neither.
#[test]
fn a_pass_through_grant_to_a_person_is_taken_and_reveals_to_no_agent() {
    for (agent, named) in [(true, true), (false, true), (false, false)] {
        let mut p = policy();
        p.uses[0].class = UseClass::Mediated(MraClass::Mra4);
        p.uses[0].form = UseForm::Contained {
            form: ContainedForm::HttpHeader,
            position: "Authorization".into(),
            method: None,
            path_prefix: None,
        };
        p.acknowledgments.reveal_equivalent = true;
        p.recipients[0].agent = agent;
        // The grant is to principal 2.
        if !named {
            p.recipients[0].principal = principal(9);
        }
        let mut rng = SeededRng::from_seed([2; 32]);
        let key = SigningKey::generate(&mut rng, KeyClass::Session);
        let issuer = CapabilityIssuer::from_bytes(&[5; 32]);
        let holder = key.verifying_key().to_bytes();
        let credential =
            PolicyCredential::mint(p.clone(), &issuer, holder, now(), p.expires, &mut rng).unwrap();
        let mut verification = verification(&key);
        verification.caller_is_agent = agent;
        verification.caller = p.recipients[0].principal;
        let verified = credential
            .verify(issuer.root().unwrap(), &verification)
            .unwrap();
        let granted = grant(&p, ControllerGrantKind::PassThrough);
        let mut state = UseState::new(&p, now()).unwrap();
        let recorded = state.record_pass_through_grant(&verified, &granted, now());
        assert_eq!(recorded.is_ok(), named, "agent {agent}, named {named}");
        assert_eq!(state.revealed_agents().contains(&principal(2)), agent);
        assert_eq!(state.rotate_at_source(), agent);
    }
}

#[test]
fn only_fixed_contained_inputs_need_no_position_name() {
    let mut p = policy();
    p.acknowledgments.reveal_equivalent = true;
    p.uses[0].class = UseClass::Mediated(MraClass::Mra4);
    p.uses[0].name = "contained".into();
    for (form, fixed) in [
        (ContainedForm::HttpBasic, true),
        (ContainedForm::Stdin, true),
        (ContainedForm::Env, false),
        (ContainedForm::File, false),
        (ContainedForm::FormFill, false),
        (ContainedForm::HttpHeader, false),
    ] {
        p.uses[0].form = UseForm::Contained {
            form,
            position: String::new(),
            method: None,
            path_prefix: None,
        };
        assert_eq!(p.validate(now()).is_ok(), fixed, "{form:?}");
    }
}

#[test]
fn contained_constraints_require_the_actual_request_before_spend() {
    let mut p = policy();
    p.uses[0].name = "http-header".into();
    p.uses[0].class = UseClass::Mediated(MraClass::Mra4);
    p.uses[0].form = UseForm::Contained {
        form: ContainedForm::HttpHeader,
        position: "Authorization".into(),
        method: Some("GET".into()),
        path_prefix: Some("/orders/".into()),
    };
    p.acknowledgments.reveal_equivalent = true;
    let g = grant(&p, ControllerGrantKind::PassThrough);
    let d = destination();
    let a = adapter();
    let mut c = context(&d, &a);
    c.grant = Some(&g);
    let mut state = UseState::new(&p, now()).unwrap();
    let mut l = ledger();
    assert_eq!(
        run(&p, &mut state, &mut l, &c, 1, now())
            .unwrap_err()
            .outcome(),
        Outcome::SecretUseDenied { reason: None }
    );
    assert_eq!(state.counts().remaining(c.custodian), Some(100));
    assert_eq!(l.reserved_factor(), 1);
    let allowed = ContainedRequest {
        form: ContainedForm::HttpHeader,
        position: "Authorization",
        method: Some("GET"),
        path: Some("/orders/1"),
    };
    for actual in [
        ContainedRequest {
            form: ContainedForm::HttpBasic,
            ..allowed
        },
        ContainedRequest {
            position: "X-Other",
            ..allowed
        },
        ContainedRequest {
            method: Some("POST"),
            ..allowed
        },
        ContainedRequest {
            method: None,
            ..allowed
        },
        ContainedRequest {
            path: Some("/account/keys"),
            ..allowed
        },
        ContainedRequest {
            path: Some("/orders/..%2Faccount/keys"),
            ..allowed
        },
        ContainedRequest {
            path: None,
            ..allowed
        },
    ] {
        c.contained = Some(actual);
        assert_eq!(
            run(&p, &mut state, &mut l, &c, 1, now())
                .unwrap_err()
                .outcome(),
            Outcome::SecretUseDenied { reason: None }
        );
        assert_eq!(state.counts().remaining(c.custodian), Some(100));
    }
    c.contained = Some(allowed);
    run(&p, &mut state, &mut l, &c, 1, now()).unwrap();
    assert_eq!(state.counts().remaining(c.custodian), Some(99));
}
#[test]
fn every_use_gate_refuses_before_count_and_ledger_spend() {
    let mut p = policy();
    p.uses[0].effect = EffectClass::E3;
    let d = destination();
    let a = adapter();
    let mut allowed = context(&d, &a);
    allowed.operation_effect = EffectClass::E3;
    run(
        &p,
        &mut UseState::new(&p, now()).unwrap(),
        &mut ledger(),
        &allowed,
        1,
        now(),
    )
    .unwrap();
    for gate in 0..9 {
        let mut c = context(&d, &a);
        c.operation_effect = EffectClass::E3;
        let mut state = UseState::new(&p, now()).unwrap();
        match gate {
            0 => c.authority_allowed = false,
            1 => c.approvals_satisfied = false,
            2 => c.andon_clear = false,
            3 => c.journal_acknowledged = false,
            4 => c.network_policy_allowed = false,
            5 => c.enforcement = EnforcementClass::X0,
            6 => c.custody.class = CustodianClass::Sc3,
            7 => state.revoke(),
            _ => state.burn(),
        };
        let mut l = ledger();
        let refusal = run(&p, &mut state, &mut l, &c, 1, now()).unwrap_err();
        if gate == 3 {
            assert_eq!(refusal.outcome(), Outcome::JournalUnavailable);
        }
        assert_eq!(state.counts().remaining(CustodianId([1; 32])), Some(100));
        assert_eq!(l.spent_factor(), 1);
        assert_eq!(l.reserved_factor(), 1);
    }
    let c = context(&d, &a);
    let at = now().saturating_add(DurationMs::from_mins(6));
    assert_eq!(
        run(
            &p,
            &mut UseState::new(&p, now()).unwrap(),
            &mut ledger(),
            &c,
            1,
            at
        )
        .unwrap_err()
        .outcome(),
        Outcome::PolicyInputStale
    );
    let mut p = policy();
    p.uses[0].class = UseClass::Veiled;
    p.uses[0].form = UseForm::Veiled {
        form: ContainedForm::Env,
    };
    p.uses[0].destination = Destination::Executable {
        digest: [4; 32],
        arguments: vec![],
    };
    let mut c = context(&p.uses[0].destination, &a);
    c.veiled_cell_available = false;
    assert_eq!(
        run(
            &p,
            &mut UseState::new(&p, now()).unwrap(),
            &mut ledger(),
            &c,
            1,
            now()
        )
        .unwrap_err()
        .outcome(),
        Outcome::CapabilityAbsent
    );
    c.veiled_cell_available = true;
    let mut low = LeakageLedger::new(p.lineage, 20, 80, None).unwrap();
    assert_eq!(
        run(
            &p,
            &mut UseState::new(&p, now()).unwrap(),
            &mut low,
            &c,
            1,
            now()
        )
        .unwrap_err()
        .outcome(),
        Outcome::SecretBudgetZeroVeiledRefused
    );
}
#[test]
fn appendix_g_predicates_reserve_commit_bytes_with_v_and_exhaust_exactly() {
    use rtk_secrets::{epoch::*, release::*};
    use std::collections::BTreeSet;
    let mut p = policy();
    p.uses[0].charged = true;
    p.uses[0].rate = None;
    let d = destination();
    let a = adapter();
    let mut c = context(&d, &a);
    let mut state = UseState::new(&p, now()).unwrap();
    let mut ledgers = BTreeMap::from([(p.lineage, ledger())]);
    let sources = BTreeMap::from([(
        p.lineage,
        ChargeSource {
            slice: c.leak_slice,
            custodian: c.custodian,
        },
    )]);
    let cell = CellId([1; 16]);
    let mut book = ReleaseBook::default();
    book.create_cell(cell, Charge::bits(1).unwrap(), 1).unwrap();
    let mut v = VerifierState::new(set()).unwrap();
    let mut anchor = AnchorGuard::new(AnchoredHead {
        epoch: v.epoch(),
        sequence: Seq(0),
        digest: [0; 32],
        fencing: 1,
    });
    let mut requests = 0;
    for n in 1..=48 {
        c.release = ReleaseId([n; 16]);
        let admitted = run(
            &p,
            &mut state,
            ledgers.get_mut(&p.lineage).unwrap(),
            &c,
            n,
            now(),
        )
        .unwrap();
        let channel = Channel {
            class: ObservationClass::C2Predicate,
            symbols: 2,
            buckets: 1,
            first_at: now(),
            bucket_width: DurationMs::from_millis(1),
        };
        if n == 1 {
            let mut wider = channel.clone();
            wider.symbols = 4;
            assert!(
                book.reserve_use(cell, 1, &admitted, wider, &sources, &mut ledgers)
                    .is_err()
            );
            let mut wrong_source = sources.clone();
            wrong_source.get_mut(&p.lineage).unwrap().custodian = CustodianId([9; 32]);
            assert!(
                book.reserve_use(
                    cell,
                    1,
                    &admitted,
                    channel.clone(),
                    &wrong_source,
                    &mut ledgers
                )
                .is_err()
            );
            // Adversarial staging through the low-level API must not let a new S_C
            // record adopt a debit consumed outside its authorized byte commit.
            let mut consumed = ledgers.clone();
            consumed
                .get_mut(&p.lineage)
                .unwrap()
                .consume(c.release)
                .unwrap();
            assert!(
                book.reserve_use(cell, 1, &admitted, channel.clone(), &sources, &mut consumed)
                    .is_err()
            );
        }
        assert_eq!(
            book.reserve_use(cell, 1, &admitted, channel.clone(), &sources, &mut ledgers)
                .unwrap(),
            Admission::Compute
        );
        let reservation = rtk_codec::to_vec(&(&state, &ledgers, &book)).unwrap();
        anchor_snapshot(&mut anchor, &mut v, &reservation, n + 64);
        requests += 1;
        let command = book.commit_command(c.release, 1, 0).unwrap();
        let proof = QuorumEvidence {
            epoch: v.epoch(),
            command,
            signers: BTreeSet::from([principal(1)]),
        };
        let auth = v
            .authorize(
                AuthorizationId([n; 16]),
                command,
                Some(c.release),
                Some(&proof),
            )
            .unwrap();
        assert_eq!(
            book.commit(c.release, 1, 1, 0, &mut ledgers, &mut v, &auth, None)
                .unwrap_err()
                .outcome(),
            Outcome::SecretBudgetUnreachable
        );
        assert_eq!(ledgers[&p.lineage].spent_bits(), f64::from(n - 1));
        assert!(book.emit(c.release, 1, now()).is_err());
        book.commit(
            c.release,
            1,
            1,
            0,
            &mut ledgers,
            &mut v,
            &auth,
            Some(&proof),
        )
        .unwrap();
        let committed = rtk_codec::to_vec(&(&state, &ledgers, &book)).unwrap();
        anchor_snapshot(&mut anchor, &mut v, &committed, n + 128);
        // The emitter reads the anchored durable record after a simulated process restart.
        (state, ledgers, book) = rtk_codec::from_slice(&committed).unwrap();
        let bytes = book.emit(c.release, 1, now()).unwrap();
        assert_eq!(channel.decode(&bytes).unwrap(), (1, 0));
        assert_eq!(book.emit(c.release, 1, now()).unwrap(), bytes);
        assert_eq!(ledgers[&p.lineage].spent_bits(), f64::from(n));
    }
    c.release = ReleaseId([49; 16]);
    assert_eq!(
        run(
            &p,
            &mut state,
            ledgers.get_mut(&p.lineage).unwrap(),
            &c,
            49,
            now()
        )
        .unwrap_err()
        .outcome(),
        Outcome::SecretBudgetExhausted
    );
    assert_eq!(requests, 48);
    assert_eq!(ledgers[&p.lineage].recovery_probability(), 2f64.powi(-80));
    assert_eq!(anchor.head().sequence, Seq(96));
}

#[test]
fn relay_transfers_count_and_leakage_and_enforces_child_floors() {
    let mut rng = SeededRng::from_u64(80);
    let key = SigningKey::generate(&mut rng, KeyClass::Session);
    let issuer = CapabilityIssuer::from_bytes(&[5; 32]);
    let mut p = policy();
    p.revocation_freshness = DurationMs::from_millis(1);
    let c = PolicyCredential::mint(
        p.clone(),
        &issuer,
        key.verifying_key().to_bytes(),
        now(),
        p.expires,
        &mut rng,
    )
    .unwrap();
    let mut check = verification(&key);
    check.relay = true;
    let v = c.verify(issuer.root().unwrap(), &check).unwrap();
    let mut child = p.clone();
    child.depth = 1;
    child.recipients = vec![Recipient {
        device: None,
        principal: principal(3),
        agent: true,
        custodian: CustodianId([2; 32]),
    }];
    let grant = SliceGrant {
        id: SliceId([2; 16]),
        custodian: CustodianId([2; 32]),
        size: 2,
    };
    child.budget = BudgetPolicy {
        carry: None,
        grown: None,
        mode: BudgetMode::Partitioned,
        count: Some(2),
        slices: vec![grant.clone()],
    };
    let mut input = RelayContext {
        observed_capabilities: &OBSERVED,
        leakage: LeakTransfer {
            lineage: ledger().id(),
            source: SliceId([1; 16]),
            owner: CustodianId([1; 32]),
            child: SliceId([2; 16]),
            bits: 12,
        },
        role_membership_verified: false,
        target: &rtk_proto::RelayTarget::Principal(principal(3)),
        share_authorized: true,
        consent: true,
        source_custodian: CustodianId([1; 32]),
        source_slice: SliceId([1; 16]),
        grant,
        register: None,
        revocation_as_of: now(),
        path: recipient_path(),
    };
    let mut s = UseState::new(&p, now()).unwrap();
    let mut l = ledger();
    s.relay(&v, &child, &input, &mut l, now()).unwrap();
    assert_eq!(s.counts().remaining(CustodianId([1; 32])), Some(98));
    assert_eq!(l.slice_cap(SliceId([1; 16])), Some(36));
    assert_eq!(l.slice_cap(SliceId([2; 16])), Some(12));
    // Carrying into a smaller signed count must not give the parent back the
    // two uses already assigned to the child, or resurrect its exported slice.
    let mut next = p.clone();
    next.generation = Generation(2);
    next.budget.count = Some(3);
    next.budget.slices[0].size = 3;
    // The creator's basis counts the two relayed uses as the parent slice's spend.
    next.budget.carry = Some(BTreeMap::from([(SliceId([1; 16]), 2)]));
    s.rotate_policy(&next, now()).unwrap();
    assert_eq!(s.remaining_count(None), Some(1));
    assert_eq!(s.counts().remaining(CustodianId([2; 32])), Some(0));
    s = rtk_codec::from_slice(&rtk_codec::to_vec(&s).unwrap()).unwrap();
    let d = destination();
    let a = adapter();
    let mut use_context = context(&d, &a);
    run(&next, &mut s, &mut l, &use_context, 1, now()).unwrap();
    use_context.release = ReleaseId([2; 16]);
    assert_eq!(
        run(&next, &mut s, &mut l, &use_context, 2, now())
            .unwrap_err()
            .outcome(),
        Outcome::SecretBudgetExhausted
    );
    next.generation = Generation(3);
    next.budget.count = Some(6);
    next.budget.slices[0].size = 3;
    next.recipients.push(child.recipients[0].clone());
    next.budget.slices.push(SliceGrant {
        size: 3,
        ..input.grant.clone()
    });
    next.budget.carry = Some(BTreeMap::from([(SliceId([1; 16]), 3), (input.grant.id, 0)]));
    s.rotate_policy(&next, now()).unwrap();
    let mut child_context = context(&d, &a);
    child_context.custodian = input.grant.custodian;
    child_context.count_slice = input.grant.id;
    child_context.leak_slice = input.leakage.child;
    child_context.release = ReleaseId([3; 16]);
    assert_eq!(
        run(&next, &mut s, &mut l, &child_context, 3, now())
            .unwrap_err()
            .outcome(),
        Outcome::SecretBudgetExhausted
    );
    // A later carry that raises the count keeps the relayed allowance debited from the
    // parent and the exported slice at zero: 50 minus one use and two relayed uses.
    next.generation = Generation(4);
    next.budget.count = Some(100);
    next.budget.slices[0].size = 50;
    next.budget.slices[1].size = 50;
    next.budget.carry = Some(BTreeMap::from([(SliceId([1; 16]), 3), (input.grant.id, 0)]));
    s.rotate_policy(&next, now()).unwrap();
    assert_eq!(s.counts().remaining(CustodianId([1; 32])), Some(47));
    assert_eq!(s.counts().remaining(input.grant.custodian), Some(0));
    s = rtk_codec::from_slice(&rtk_codec::to_vec(&s).unwrap()).unwrap();
    next.generation = Generation(5);
    next.budget.count = Some(200);
    next.budget.slices[0].size = 100;
    next.budget.slices[1].size = 100;
    s.rotate_policy(&next, now()).unwrap();
    assert_eq!(s.counts().remaining(CustodianId([1; 32])), Some(97));
    assert_eq!(s.counts().remaining(input.grant.custodian), Some(0));
    use_context.release = ReleaseId([4; 16]);
    assert_eq!(
        run(&next, &mut s, &mut l, &use_context, 4, now())
            .unwrap()
            .count(),
        SpendStamp::Partitioned {
            slice: SliceId([1; 16]),
            ordinal: 2,
        }
    );
    for failure in 0..6 {
        let mut s = UseState::new(&p, now()).unwrap();
        let mut l = ledger();
        let mut wider = child.clone();
        match failure {
            0 => wider.expires = Timestamp::from_millis(p.expires.as_millis() + 1),
            1 => wider.depth = 0,
            2 => input.consent = false,
            3 => {
                input.consent = true;
                input.share_authorized = false;
            }
            4 => {
                input.share_authorized = true;
                input.path.enforcement = EnforcementClass::X0;
            }
            _ => {
                input.path.enforcement = EnforcementClass::X1;
                input.revocation_as_of = Timestamp::from_millis(998);
            }
        }
        assert!(s.relay(&v, &wider, &input, &mut l, now()).is_err());
        assert_eq!(s.counts().remaining(CustodianId([1; 32])), Some(100));
        assert_eq!(l.slice_cap(SliceId([1; 16])), Some(48));
    }
    let signer = SigningKey::generate(&mut rng, KeyClass::Device);
    let cert = Signed::sign(
        RelayCertificate {
            after: rtk_types::Seq(1),
            source: CustodianId([1; 32]),
            parent_digest: p.digest().unwrap(),
            child: child.clone(),
            target: rtk_proto::RelayTarget::Principal(principal(3)),
            at: now(),
        },
        &signer,
    )
    .unwrap();
    let token = rtk_policy::CapabilityToken::from_bytes(c.token().to_bytes()).unwrap();
    let delegated = PolicyCredential::from_relay(p.clone(), vec![cert], token).unwrap();
    let signers = BTreeMap::from([(CustodianId([1; 32]), signer.verifying_key())]);
    let mut verification = verification(&key);
    verification.caller = principal(3);
    verification.relay_signers = &signers;
    delegated
        .verify(issuer.root().unwrap(), &verification)
        .unwrap();
}

#[test]
fn unreviewed_adapter_requires_explicit_mra4_and_floor_evidence_cannot_be_suppressed() {
    let mut p = policy();
    let d = destination();
    let mut a = adapter();
    a.reviewed = false;
    let c = context(&d, &a);
    assert!(
        run(
            &p,
            &mut UseState::new(&p, now()).unwrap(),
            &mut ledger(),
            &c,
            1,
            now()
        )
        .is_err()
    );
    a.reviewed = true;
    let quarantined = reflection_quarantine();
    a.reflection = &quarantined;
    let c = context(&d, &a);
    let mut state = UseState::new(&p, now()).unwrap();
    let denied = run(&p, &mut state, &mut ledger(), &c, 1, now()).unwrap_err();
    assert_eq!(denied.outcome(), Outcome::SecretUseDenied { reason: None });
    assert_eq!(denied.reason, "orp-reflection-detected");
    assert_eq!(state.counts().remaining(c.custodian), Some(100));
    let clean = twin::ReflectionBook::default();
    a.reflection = &clean;
    a.reviewed = false;
    p.uses[0].class = UseClass::Mediated(MraClass::Mra4);
    p.acknowledgments.reveal_equivalent = true;
    let g = grant(&p, ControllerGrantKind::PassThrough);
    let mut c = context(&d, &a);
    c.grant = Some(&g);
    assert!(
        run(
            &p,
            &mut UseState::new(&p, now()).unwrap(),
            &mut ledger(),
            &c,
            1,
            now()
        )
        .unwrap()
        .reveal_equivalent()
    );
    let mut observed = p.evidence.clone();
    observed.destination_mints = true;
    c.observed_capabilities = &observed;
    c.custody.class = CustodianClass::Sc1;
    assert!(
        run(
            &p,
            &mut UseState::new(&p, now()).unwrap(),
            &mut ledger(),
            &c,
            2,
            now()
        )
        .is_err()
    );
}

fn reserve_use(
    register: &mut SpendRegister,
    p: &UsePolicy,
    n: u8,
    owner: CustodianId,
) -> rtk_secrets::Result<WonReservation> {
    let mut rng = SeededRng::from_seed([2; 32]);
    let key = SigningKey::generate(&mut rng, KeyClass::Session);
    let command = use_count_command(&request(p, &key, n).statement).unwrap();
    register.reserve(
        owner,
        command,
        register.sequence(),
        Seq(u64::from(n)),
        1,
        true,
    )
}

#[test]
fn restored_use_machine_discards_local_slices_and_uses_live_register() {
    for mode in [BudgetMode::Partitioned, BudgetMode::Sequenced] {
        let mut p = policy();
        p.budget.mode = mode;
        if mode == BudgetMode::Sequenced {
            p.budget.slices.clear();
        }
        let mut register = (mode == BudgetMode::Sequenced).then(|| SpendRegister::new(&p).unwrap());
        let d = destination();
        let a = adapter();
        let mut c = context(&d, &a);
        let mut state = UseState::new(&p, now()).unwrap();
        let snapshot = rtk_codec::to_vec(&state).unwrap();
        let first = register
            .as_mut()
            .map(|r| reserve_use(r, &p, 1, c.custodian).unwrap());
        c.register = first.as_ref();
        let mut l = ledger();
        run(&p, &mut state, &mut l, &c, 1, now()).unwrap();
        let mut restored: UseState = rtk_codec::from_slice(&snapshot).unwrap();
        restored.discard_restored_slices(c.custodian);
        c.release = ReleaseId([2; 16]);
        let second = register
            .as_mut()
            .map(|r| reserve_use(r, &p, 2, c.custodian).unwrap());
        c.register = second.as_ref();
        if mode == BudgetMode::Partitioned {
            assert_eq!(
                run(&p, &mut restored, &mut l, &c, 2, now())
                    .unwrap_err()
                    .outcome(),
                Outcome::SecretBudgetExhausted
            );
            let mut next = p.clone();
            next.generation = Generation(2);
            next.budget.count = Some(200);
            next.budget.slices[0].size = 200;
            next.budget.carry = Some(BTreeMap::from([(SliceId([1; 16]), 1)]));
            restored.rotate_policy(&next, now()).unwrap();
            assert_eq!(restored.remaining_count(None), Some(0));
            assert_eq!(
                run(&next, &mut restored, &mut l, &c, 2, now())
                    .unwrap_err()
                    .outcome(),
                Outcome::SecretBudgetExhausted
            );
            // A second carry that raises the count again, across a snapshot round trip,
            // still cannot resurrect the discarded slice (AT-42).
            restored = rtk_codec::from_slice(&rtk_codec::to_vec(&restored).unwrap()).unwrap();
            next.generation = Generation(3);
            next.budget.count = Some(300);
            next.budget.slices[0].size = 300;
            restored.rotate_policy(&next, now()).unwrap();
            assert_eq!(restored.remaining_count(None), Some(0));
            assert_eq!(
                run(&next, &mut restored, &mut l, &c, 2, now())
                    .unwrap_err()
                    .outcome(),
                Outcome::SecretBudgetExhausted
            );
        } else {
            assert_eq!(
                run(&p, &mut restored, &mut l, &c, 2, now())
                    .unwrap()
                    .count(),
                SpendStamp::Sequenced {
                    slot: 1,
                    seq: Seq(2),
                    uses: 1
                }
            );
            assert_eq!(register.as_ref().unwrap().remaining(), 98);
            assert_eq!(restored.counts().remaining(c.custodian), None);
        }
    }
}

#[test]
fn entropy_pause_only_blocks_uses_that_depend_on_charged_channels() {
    let mut p = policy();
    p.uses[0].class = UseClass::Mediated(MraClass::Mra1);
    let d = destination();
    let mut a = adapter();
    a.key_bound = true;
    let c = context(&d, &a);
    let mut l = ledger();
    // An open release keeps the lineage paused after its entropy was lowered.
    l.reserve(
        ReleaseId([9; 16]),
        SliceId([1; 16]),
        CustodianId([1; 32]),
        Charge::bits(30).unwrap(),
    )
    .unwrap();
    l.register_non_independent(100).unwrap();
    let mut state = UseState::new(&p, now()).unwrap();
    let admitted = run(&p, &mut state, &mut l, &c, 1, now()).unwrap();
    assert!(!admitted.charged());
    assert_eq!(l.status(), LedgerStatus::Paused);
    p.require_charged = true;
    assert_eq!(
        run(
            &p,
            &mut UseState::new(&p, now()).unwrap(),
            &mut l,
            &c,
            2,
            now()
        )
        .unwrap_err()
        .outcome(),
        Outcome::BoundViolated {
            parameter: Param::QL
        }
    );
    p.require_charged = false;
    l.freeze().unwrap();
    assert_eq!(
        run(
            &p,
            &mut UseState::new(&p, now()).unwrap(),
            &mut l,
            &c,
            3,
            now()
        )
        .unwrap_err()
        .outcome(),
        Outcome::SecretUseDenied { reason: None }
    );
}

#[test]
fn a_charged_use_cannot_adopt_another_uses_consumed_release() {
    let mut p = policy();
    p.require_charged = true;
    let d = destination();
    let a = adapter();
    let c = context(&d, &a);
    let mut l = ledger();
    l.reserve(
        c.release,
        c.leak_slice,
        c.custodian,
        p.uses[0].response_alphabet,
    )
    .unwrap();
    l.consume(c.release).unwrap();
    let mut state = UseState::new(&p, now()).unwrap();
    assert_eq!(
        run(&p, &mut state, &mut l, &c, 1, now())
            .unwrap_err()
            .outcome(),
        Outcome::SecretUseDenied { reason: None }
    );
    assert_eq!(state.counts().remaining(c.custodian), Some(100));
    assert_eq!(l.spent_bits(), 1.0);
}

#[test]
fn sequenced_last_slot_is_shared_across_independent_custodian_states() {
    let mut p = policy();
    p.budget = BudgetPolicy {
        carry: None,
        grown: None,
        mode: BudgetMode::Sequenced,
        count: Some(5),
        slices: vec![],
    };
    p.recipients.push(Recipient {
        device: None,
        principal: principal(3),
        agent: true,
        custodian: CustodianId([2; 32]),
    });
    let d = destination();
    let a = adapter();
    let mut register = SpendRegister::new(&p).unwrap();
    for n in 1..=5 {
        let mut c = context(&d, &a);
        c.custodian = CustodianId([if n % 2 == 0 { 2 } else { 1 }; 32]);
        c.release = ReleaseId([n; 16]);
        let won = reserve_use(&mut register, &p, n, c.custodian).unwrap();
        c.register = Some(&won);
        let mut state = UseState::new(&p, now()).unwrap();
        let admitted = run(&p, &mut state, &mut ledger(), &c, n, now()).unwrap();
        assert_eq!(
            admitted.count(),
            SpendStamp::Sequenced {
                slot: u64::from(n - 1),
                seq: Seq(u64::from(n)),
                uses: 1
            }
        );
        // A winner cannot be borrowed for a different request, policy or recipient.
        assert!(
            run(
                &p,
                &mut UseState::new(&p, now()).unwrap(),
                &mut ledger(),
                &c,
                n + 10,
                now()
            )
            .is_err()
        );
        c.custodian = CustodianId([if n % 2 == 0 { 1 } else { 2 }; 32]);
        assert!(
            run(
                &p,
                &mut UseState::new(&p, now()).unwrap(),
                &mut ledger(),
                &c,
                n,
                now()
            )
            .is_err()
        );
    }
    assert_eq!(register.remaining(), 0);
    assert_eq!(
        register
            .reserve(CustodianId([2; 32]), [9; 32], Some(Seq(4)), Seq(6), 1, true)
            .unwrap_err()
            .outcome(),
        Outcome::CasConflict
    );
    assert_eq!(
        reserve_use(&mut register, &p, 6, CustodianId([2; 32]))
            .unwrap_err()
            .outcome(),
        Outcome::SecretBudgetExhausted
    );
    let c = context(&d, &a);
    assert_eq!(
        run(
            &p,
            &mut UseState::new(&p, now()).unwrap(),
            &mut ledger(),
            &c,
            6,
            now()
        )
        .unwrap_err()
        .outcome(),
        Outcome::SecretBudgetUnreachable
    );
}

#[test]
fn sequenced_use_rejects_a_winner_from_another_policy() {
    let mut p = policy();
    p.budget = BudgetPolicy {
        carry: None,
        grown: None,
        mode: BudgetMode::Sequenced,
        count: Some(5),
        slices: vec![],
    };
    let mut other = p.clone();
    other.generation = Generation(7);
    let mut foreign_register = SpendRegister::new(&other).unwrap();
    let d = destination();
    let a = adapter();
    let mut c = context(&d, &a);
    let foreign = reserve_use(&mut foreign_register, &p, 1, c.custodian).unwrap();
    c.register = Some(&foreign);
    let mut state = UseState::new(&p, now()).unwrap();
    let before = rtk_codec::to_vec(&state).unwrap();
    let mut l = ledger();
    assert_eq!(
        run(&p, &mut state, &mut l, &c, 1, now())
            .unwrap_err()
            .outcome(),
        Outcome::SecretUseDenied { reason: None }
    );
    assert_eq!(rtk_codec::to_vec(&state).unwrap(), before);
    assert_eq!(l, ledger());
    let mut register = SpendRegister::new(&p).unwrap();
    let won = reserve_use(&mut register, &p, 1, c.custodian).unwrap();
    c.register = Some(&won);
    run(&p, &mut state, &mut l, &c, 1, now()).unwrap();
}

#[test]
fn sequenced_relay_requires_a_winner_for_the_exact_transferred_count() {
    let mut p = policy();
    p.budget = BudgetPolicy {
        carry: None,
        grown: None,
        mode: BudgetMode::Sequenced,
        count: Some(5),
        slices: vec![],
    };
    let mut rng = SeededRng::from_u64(82);
    let key = SigningKey::generate(&mut rng, KeyClass::Session);
    let issuer = CapabilityIssuer::from_bytes(&[5; 32]);
    let credential = PolicyCredential::mint(
        p.clone(),
        &issuer,
        key.verifying_key().to_bytes(),
        now(),
        p.expires,
        &mut rng,
    )
    .unwrap();
    let mut check = verification(&key);
    check.relay = true;
    let verified = credential.verify(issuer.root().unwrap(), &check).unwrap();
    let grant = SliceGrant {
        id: SliceId([2; 16]),
        custodian: CustodianId([2; 32]),
        size: 4,
    };
    let mut child = p.clone();
    child.depth = 1;
    child.recipients = vec![Recipient {
        device: None,
        principal: principal(3),
        agent: true,
        custodian: grant.custodian,
    }];
    child.budget = BudgetPolicy {
        carry: None,
        grown: None,
        mode: BudgetMode::Partitioned,
        count: Some(4),
        slices: vec![grant.clone()],
    };
    for uses in [1, 2, 4] {
        let mut register = SpendRegister::new(&p).unwrap();
        let won = register
            .reserve(
                CustodianId([1; 32]),
                child.digest().unwrap(),
                None,
                Seq(1),
                uses,
                true,
            )
            .unwrap();
        let input = RelayContext {
            observed_capabilities: &OBSERVED,
            leakage: LeakTransfer {
                lineage: ledger().id(),
                source: SliceId([1; 16]),
                owner: CustodianId([1; 32]),
                child: SliceId([2; 16]),
                bits: 12,
            },
            role_membership_verified: false,
            target: &rtk_proto::RelayTarget::Principal(principal(3)),
            share_authorized: true,
            consent: true,
            source_custodian: CustodianId([1; 32]),
            source_slice: SliceId([1; 16]),
            grant: grant.clone(),
            register: Some(&won),
            revocation_as_of: now(),
            path: recipient_path(),
        };
        let mut state = UseState::new(&p, now()).unwrap();
        let before = rtk_codec::to_vec(&state).unwrap();
        let mut l = ledger();
        let result = state.relay(&verified, &child, &input, &mut l, now());
        if uses < 4 {
            assert_eq!(
                result.err().unwrap().outcome(),
                Outcome::SecretUseDenied { reason: None }
            );
            assert_eq!(rtk_codec::to_vec(&state).unwrap(), before);
            assert_eq!(l, ledger());
        } else {
            let decision = result.unwrap();
            assert_eq!(decision.transferred, 4);
            assert_eq!(decision.policy.budget.count, Some(4));
            assert_eq!(l.slice_cap(SliceId([1; 16])), Some(36));
            assert_eq!(l.slice_cap(SliceId([2; 16])), Some(12));
        }
        assert_eq!(register.remaining(), 5 - uses);
    }
}

#[test]
fn signing_key_cannot_use_a_non_key_bound_mra3_adapter() {
    let mut p = policy();
    p.evidence.kind = SecretKind::SigningKey;
    let observed = p.evidence.clone();
    let d = destination();
    let mut a = adapter();
    a.crypto_output = None;
    let mut c = context(&d, &a);
    c.observed_capabilities = &observed;
    c.custody.class = CustodianClass::Sc1;
    let mut state = UseState::new(&p, now()).unwrap();
    let mut l = ledger();
    assert_eq!(
        run(&p, &mut state, &mut l, &c, 1, now())
            .unwrap_err()
            .outcome(),
        Outcome::SecretUseDenied { reason: None }
    );
    assert_eq!(state.counts().total_remaining(), Some(100));
    assert_eq!(l, ledger());
    a.key_bound = true;
    a.crypto_output = Some(custody::CryptoOutput::PublicSignature);
    let mut c = context(&d, &a);
    c.observed_capabilities = &observed;
    c.custody.class = CustodianClass::Sc1;
    run(&p, &mut state, &mut l, &c, 1, now()).unwrap();
}

#[test]
fn tier_l_verifier_read_is_reveal_equivalent_at_admission() {
    let p = policy();
    let d = destination();
    for (entropy, reads_own_verifier) in [(20, true), (20, false), (128, true)] {
        let mut a = adapter();
        a.crypto_output = None;
        a.reads_own_verifier = reads_own_verifier;
        let c = context(&d, &a);
        let mut state = UseState::new(&p, now()).unwrap();
        let mut l = LeakageLedger::new(p.lineage, entropy, 80, None).unwrap();
        let admitted = run(&p, &mut state, &mut l, &c, 1, now()).unwrap();
        let reveal_equivalent = entropy < 80 && reads_own_verifier;
        assert_eq!(admitted.reveal_equivalent(), reveal_equivalent);
        assert_eq!(
            state.revealed_agents().contains(&principal(2)),
            reveal_equivalent
        );
        assert_eq!(state.rotate_at_source(), reveal_equivalent);
        assert_eq!(state.counts().total_remaining(), Some(99));
    }
}

#[test]
fn sequenced_handles_show_last_known_count_across_out_of_order_winners() {
    let mut p = policy();
    p.budget = BudgetPolicy {
        carry: None,
        grown: None,
        mode: BudgetMode::Sequenced,
        count: Some(5),
        slices: vec![],
    };
    let d = destination();
    let a = adapter();
    let mut state = UseState::new(&p, now()).unwrap();
    let mut l = ledger();
    let mut register = SpendRegister::new(&p).unwrap();
    let first = reserve_use(&mut register, &p, 1, CustodianId([1; 32])).unwrap();
    let second = reserve_use(&mut register, &p, 2, CustodianId([1; 32])).unwrap();
    let verifier = epoch::VerifierState::new(set()).unwrap();
    let operator = epoch::operator_guarantee(&verifier, None, None);
    for (nonce, won, expected) in [(0, None, 5), (2, Some(&second), 3), (1, Some(&first), 3)] {
        let mut c = context(&d, &a);
        if let Some(won) = won {
            c.register = Some(won);
            c.release = ReleaseId([nonce; 16]);
            run(&p, &mut state, &mut l, &c, nonce, now()).unwrap();
        }
        let snapshot = rtk_codec::to_vec(&state).unwrap();
        let restored: UseState = rtk_codec::from_slice(&snapshot).unwrap();
        for view in [&state, &restored] {
            for custodian in [None, Some(c.custodian)] {
                let panel = labels::handle_panel(
                    "ak1".into(),
                    &p,
                    view,
                    &l,
                    custody::CarryMode::S2Bound,
                    c.custody,
                    c.enforcement,
                    &operator,
                    false,
                    &labels::HandleEvidence {
                        custodian,
                        ..Default::default()
                    },
                );
                assert_eq!(panel.handle.budget_remaining(), Some(expected));
            }
        }
    }
    // Last-known display state never authorizes a use without a new register winner.
    let mut c = context(&d, &a);
    c.release = ReleaseId([3; 16]);
    assert_eq!(
        run(&p, &mut state, &mut l, &c, 3, now())
            .unwrap_err()
            .outcome(),
        Outcome::SecretBudgetUnreachable
    );
    assert_eq!(register.remaining(), 3);
    p.generation = Generation(2);
    p.budget.count = Some(7);
    state.rotate_policy(&p, now()).unwrap();
    let panel = labels::handle_panel(
        "ak1".into(),
        &p,
        &state,
        &l,
        custody::CarryMode::S2Bound,
        c.custody,
        c.enforcement,
        &operator,
        false,
        &labels::HandleEvidence::default(),
    );
    assert_eq!(panel.handle.budget_remaining(), Some(7));
}

#[test]
fn sequenced_admission_preflights_before_writing_the_register() {
    let mut p = policy();
    p.budget = BudgetPolicy {
        carry: None,
        grown: None,
        mode: BudgetMode::Sequenced,
        count: Some(2),
        slices: vec![],
    };
    p.uses[0].effect = EffectClass::E2;
    p.uses[0].charged = true;
    p.uses[0].rate.as_mut().unwrap().count = 1;
    let mut rng = SeededRng::from_u64(81);
    let key = SigningKey::generate(&mut rng, KeyClass::Session);
    let issuer = CapabilityIssuer::from_bytes(&[5; 32]);
    let credential = PolicyCredential::mint(
        p.clone(),
        &issuer,
        key.verifying_key().to_bytes(),
        now(),
        p.expires,
        &mut rng,
    )
    .unwrap();
    let verified = credential
        .verify(issuer.root().unwrap(), &verification(&key))
        .unwrap();
    let mut req = request(&p, &key, 1).statement;
    req.effect = UseEffect::Journaled {
        class: ExternalClass::E2,
        attempt_id: AttemptId::from_bytes([1; 16]),
        ext_key: ExtKey([1; 32]),
        claim_generation: None,
    };
    let req = Signed::sign(req, &key).unwrap();
    let mut book = PassportBook::default();
    let passport = book
        .redeem(
            &req,
            &attestation(&key),
            principal(2),
            req.statement.request_id,
            now(),
        )
        .unwrap();
    let d = destination();
    let wrong = Destination::Origin {
        origin: "https://other.example.test".into(),
        identity_pin: [9; 32],
    };
    let a = adapter();
    let mut state = UseState::new(&p, now()).unwrap();
    let mut l = ledger();
    let mut register = SpendRegister::new(&p).unwrap();
    let before = rtk_codec::to_vec(&state).unwrap();
    let before_ledger = l.clone();
    for gate in 0..3 {
        let mut c = context(&d, &a);
        c.operation_effect = EffectClass::E2;
        let expected = match gate {
            0 => {
                c.destination = &wrong;
                Outcome::SecretUseDenied { reason: None }
            }
            1 => {
                c.authority_allowed = false;
                Outcome::PolicyDenied
            }
            _ => {
                c.journal_acknowledged = false;
                Outcome::JournalUnavailable
            }
        };
        assert_eq!(
            state
                .admit(&verified, &passport, &c, &mut l, now())
                .unwrap_err()
                .outcome(),
            expected
        );
        assert_eq!(rtk_codec::to_vec(&state).unwrap(), before);
        assert_eq!(l, before_ledger);
        assert_eq!(register.remaining(), 2);
    }
    let mut c = context(&d, &a);
    c.operation_effect = EffectClass::E2;
    assert_eq!(
        state
            .admit(&verified, &passport, &c, &mut l, now())
            .unwrap_err()
            .outcome(),
        Outcome::SecretBudgetUnreachable
    );
    assert_eq!(rtk_codec::to_vec(&state).unwrap(), before);
    assert_eq!(l, before_ledger);
    // Keep the same verified passport across the preflight and winning write.
    let won = register
        .reserve(
            c.custodian,
            use_count_command(&req.statement).unwrap(),
            None,
            Seq(1),
            1,
            true,
        )
        .unwrap();
    c.register = Some(&won);
    state
        .admit(&verified, &passport, &c, &mut l, now())
        .unwrap();
    assert_eq!(register.remaining(), 1);
    assert_eq!(l.reserved_factor(), 2);
    c.register = None;
    c.release = ReleaseId([2; 16]);
    assert_eq!(
        run(&p, &mut state, &mut l, &c, 2, now())
            .unwrap_err()
            .outcome(),
        Outcome::SecretUseDenied {
            reason: Some(rtk_types::SecretUseDeniedReason::RateLimit)
        }
    );
    assert_eq!(register.remaining(), 1);
    assert_eq!(l.reserved_factor(), 2);
}

#[test]
fn sequenced_relay_consumes_shared_register_allowance_before_partitioned_child() {
    let mut p = policy();
    p.budget = BudgetPolicy {
        carry: None,
        grown: None,
        mode: BudgetMode::Sequenced,
        count: Some(3),
        slices: vec![],
    };
    let mut rng = SeededRng::from_u64(80);
    let key = SigningKey::generate(&mut rng, KeyClass::Session);
    let issuer = CapabilityIssuer::from_bytes(&[5; 32]);
    let cred = PolicyCredential::mint(
        p.clone(),
        &issuer,
        key.verifying_key().to_bytes(),
        now(),
        p.expires,
        &mut rng,
    )
    .unwrap();
    let mut check = verification(&key);
    check.relay = true;
    let verified = cred.verify(issuer.root().unwrap(), &check).unwrap();
    let grant = SliceGrant {
        id: SliceId([2; 16]),
        custodian: CustodianId([2; 32]),
        size: 2,
    };
    let mut child = p.clone();
    child.depth = 1;
    child.recipients = vec![Recipient {
        device: None,
        principal: principal(3),
        agent: true,
        custodian: grant.custodian,
    }];
    child.budget = BudgetPolicy {
        carry: None,
        grown: None,
        mode: BudgetMode::Partitioned,
        count: Some(2),
        slices: vec![grant.clone()],
    };
    let mut input = RelayContext {
        observed_capabilities: &OBSERVED,
        leakage: LeakTransfer {
            lineage: ledger().id(),
            source: SliceId([1; 16]),
            owner: CustodianId([1; 32]),
            child: SliceId([2; 16]),
            bits: 12,
        },
        role_membership_verified: false,
        target: &rtk_proto::RelayTarget::Principal(principal(3)),
        share_authorized: true,
        consent: true,
        source_custodian: CustodianId([1; 32]),
        source_slice: SliceId([1; 16]),
        grant,
        register: None,
        revocation_as_of: now(),
        path: recipient_path(),
    };
    let mut state = UseState::new(&p, now()).unwrap();
    let mut l = ledger();
    let mut register = SpendRegister::new(&p).unwrap();
    let before = rtk_codec::to_vec(&state).unwrap();
    input.consent = false;
    assert_eq!(
        state
            .relay(&verified, &child, &input, &mut l, now())
            .err()
            .unwrap()
            .outcome(),
        Outcome::DeclinedByRecipientPolicy
    );
    assert_eq!(rtk_codec::to_vec(&state).unwrap(), before);
    assert_eq!(l, ledger());
    assert_eq!(register.remaining(), 3);
    input.consent = true;
    assert_eq!(
        state
            .relay(&verified, &child, &input, &mut l, now())
            .err()
            .unwrap()
            .outcome(),
        Outcome::SecretBudgetUnreachable
    );
    assert_eq!(rtk_codec::to_vec(&state).unwrap(), before);
    assert_eq!(l.slice_cap(SliceId([1; 16])), Some(48));
    let won = register
        .reserve(
            input.source_custodian,
            child.digest().unwrap(),
            None,
            Seq(1),
            2,
            true,
        )
        .unwrap();
    input.register = Some(&won);
    let decision = state
        .relay(&verified, &child, &input, &mut l, now())
        .unwrap();
    assert_eq!(decision.policy.budget.mode, BudgetMode::Partitioned);
    assert_eq!(decision.transferred, 2);
    assert_eq!(register.remaining(), 1);
    let path = recipient_path();
    for custodian in [None, Some(input.source_custodian)] {
        let panel = labels::handle_panel(
            "ak1".into(),
            &p,
            &state,
            &l,
            path.mode,
            path.custody,
            path.enforcement,
            &epoch::operator_guarantee(&epoch::VerifierState::new(set()).unwrap(), None, None),
            false,
            &labels::HandleEvidence {
                custodian,
                ..Default::default()
            },
        );
        assert_eq!(panel.handle.budget_remaining(), Some(1));
    }
    let snapshot = rtk_codec::to_vec(&state).unwrap();
    let mut restored: UseState = rtk_codec::from_slice(&snapshot).unwrap();
    // Changing the leakage slice must not let the same count winner emit another child.
    input.leakage.child = SliceId([3; 16]);
    let before = l.clone();
    for replay in [&mut state, &mut restored] {
        assert!(matches!(
            replay
                .relay(&verified, &child, &input, &mut l, now())
                .err()
                .unwrap()
                .outcome(),
            Outcome::SecretUseDenied { .. }
        ));
        assert_eq!(l, before);
    }
    let mut child_state = UseState::new(&decision.policy, now()).unwrap();
    let d = destination();
    let a = adapter();
    let mut c = context(&d, &a);
    c.custodian = input.grant.custodian;
    c.count_slice = input.grant.id;
    run(&decision.policy, &mut child_state, &mut l, &c, 1, now()).unwrap();
    c.release = ReleaseId([2; 16]);
    run(&decision.policy, &mut child_state, &mut l, &c, 2, now()).unwrap();
    c.release = ReleaseId([3; 16]);
    assert_eq!(
        run(&decision.policy, &mut child_state, &mut l, &c, 3, now())
            .unwrap_err()
            .outcome(),
        Outcome::SecretBudgetExhausted
    );
    assert_eq!(
        register
            .reserve(
                input.source_custodian,
                child.digest().unwrap(),
                Some(Seq(1)),
                Seq(2),
                2,
                true
            )
            .unwrap_err()
            .outcome(),
        Outcome::SecretBudgetExhausted
    );
}

fn panel_labels(p: &UsePolicy, s: &UseState) -> Vec<String> {
    let path = recipient_path();
    labels::handle_panel(
        "ak1".into(),
        p,
        s,
        &ledger(),
        custody::CarryMode::S2Bound,
        path.custody,
        path.enforcement,
        &epoch::operator_guarantee(&epoch::VerifierState::new(set()).unwrap(), None, None),
        false,
        &labels::HandleEvidence::default(),
    )
    .handle
    .labels()
    .to_vec()
}

/// Spend through `c` until the first refusal; returns the uses admitted and that refusal.
fn drain(p: &UsePolicy, s: &mut UseState, c: &mut UseContext<'_>, n: &mut u8) -> (u64, Outcome) {
    let mut l = ledger();
    let mut admitted = 0;
    loop {
        *n += 1;
        c.release = ReleaseId([*n; 16]);
        match run(p, s, &mut l, c, *n, now()) {
            Ok(_) => admitted += 1,
            Err(e) => return (admitted, e.outcome()),
        }
    }
}

#[test]
fn carried_rotation_cannot_change_budget_mode() {
    // r2 carry_counts_keeps_the_old_budget_instead_of_the_new_signed_one probe, and N5: a
    // refused rotation leaves the counts alone but the handle unusable until the creator
    // signs a newer generation, because custodians use the newest generation they hold.
    let mut uncounted = policy();
    uncounted.budget = BudgetPolicy {
        carry: None,
        grown: None,
        mode: BudgetMode::None,
        count: None,
        slices: vec![],
    };
    let mut counted = policy();
    counted.budget.count = Some(2);
    counted.budget.slices[0].size = 2;
    for (old, mut next) in [
        (uncounted.clone(), counted.clone()),
        (counted.clone(), uncounted),
    ] {
        next.generation = Generation(2);
        next.budget.carry = Some(if next.budget.mode == BudgetMode::None {
            BTreeMap::new()
        } else {
            BTreeMap::from([(SliceId([1; 16]), 0)])
        });
        let mut state = UseState::new(&old, now()).unwrap();
        let counts = rtk_codec::to_vec(state.counts()).unwrap();
        assert_eq!(
            state.rotate_policy(&next, now()).unwrap_err().outcome(),
            Outcome::PolicyDenied
        );
        assert_eq!(rtk_codec::to_vec(state.counts()).unwrap(), counts);
        assert_eq!(state.held_generation(), Generation(2));
        assert_eq!(state.generation(), Generation(1));
        let d = destination();
        let a = adapter();
        let mut c = context(&d, &a);
        let mut l = ledger();
        for (n, policy) in [(8, &old), (9, &next)] {
            c.release = ReleaseId([n; 16]);
            assert_eq!(
                run(policy, &mut state, &mut l, &c, n, now())
                    .unwrap_err()
                    .outcome(),
                Outcome::EpochStale
            );
        }
        let labels = panel_labels(&next, &state);
        assert!(
            labels
                .iter()
                .any(|l| l == labels::count_claim(old.budget.mode, false))
        );
        assert!(
            !labels
                .iter()
                .any(|l| l == labels::count_claim(next.budget.mode, false))
        );
        assert!(
            labels
                .iter()
                .any(|l| l.starts_with("Unavailable: generation 2 could not be applied"))
        );
        // The held generation cannot be re-signed under the same number; a newer reset applies.
        next.budget.carry = None;
        assert_eq!(
            state.rotate_policy(&next, now()).unwrap_err().outcome(),
            Outcome::EpochStale
        );
        next.generation = Generation(3);
        state.rotate_policy(&next, now()).unwrap();
        assert!(
            !panel_labels(&next, &state)
                .iter()
                .any(|l| l.starts_with("Unavailable: generation"))
        );
        for n in 1..=5 {
            c.release = ReleaseId([n; 16]);
            let result = run(&next, &mut state, &mut l, &c, n, now());
            if next.budget.mode == BudgetMode::None {
                assert_eq!(result.unwrap().count(), SpendStamp::Uncounted);
            } else if n <= 2 {
                assert_eq!(
                    result.unwrap().count(),
                    SpendStamp::Partitioned {
                        slice: c.count_slice,
                        ordinal: u64::from(n),
                    }
                );
            } else {
                assert_eq!(
                    result.unwrap_err().outcome(),
                    Outcome::SecretBudgetExhausted
                );
            }
        }
    }
}

#[test]
fn carried_rotation_applies_new_signed_budget_and_preserves_spending() {
    // Extend the r2 count-100 -> count-2 probe to carry actual prior spending, including
    // spending above the new size and a later budget increase.
    for spent in [0u8, 1, 5] {
        let p = policy();
        let mut state = UseState::new(&p, now()).unwrap();
        let d = destination();
        let a = adapter();
        let mut c = context(&d, &a);
        let mut l = ledger();
        for n in 1..=spent {
            c.release = ReleaseId([n; 16]);
            run(&p, &mut state, &mut l, &c, n, now()).unwrap();
        }
        let mut next = p.clone();
        next.generation = Generation(2);
        next.budget.count = Some(2);
        next.budget.slices[0].size = 2;
        next.budget.carry = Some(BTreeMap::from([(SliceId([1; 16]), u64::from(spent))]));
        if spent > 2 {
            // A count below the recorded spend cannot be signed as a carry: the slice's
            // lifetime is its spend, so the count must cover it.
            assert_eq!(
                next.validate(now()).unwrap_err().outcome(),
                Outcome::PolicyDenied
            );
            next.budget.count = Some(u64::from(spent));
        }
        state.rotate_policy(&next, now()).unwrap();
        let remaining = 2u64.saturating_sub(u64::from(spent));
        assert_eq!(state.remaining_count(None), Some(remaining));
        let path = recipient_path();
        let panel = rtk_secrets::labels::handle_panel(
            "ak1".into(),
            &next,
            &state,
            &l,
            rtk_secrets::custody::CarryMode::S2Bound,
            path.custody,
            path.enforcement,
            &rtk_secrets::epoch::operator_guarantee(
                &rtk_secrets::epoch::VerifierState::new(set()).unwrap(),
                None,
                None,
            ),
            false,
            &rtk_secrets::labels::HandleEvidence::default(),
        );
        assert_eq!(panel.handle.budget_remaining(), Some(remaining));
        state = rtk_codec::from_slice(&rtk_codec::to_vec(&state).unwrap()).unwrap();
        for n in 1..=5 {
            c.release = ReleaseId([spent + n; 16]);
            let before = rtk_codec::to_vec(&state).unwrap();
            let ledger_before = l.clone();
            let result = run(&next, &mut state, &mut l, &c, spent + n, now());
            if u64::from(n) <= remaining {
                assert_eq!(
                    result.unwrap().count(),
                    SpendStamp::Partitioned {
                        slice: c.count_slice,
                        ordinal: u64::from(spent + n),
                    }
                );
            } else {
                assert_eq!(
                    result.unwrap_err().outcome(),
                    Outcome::SecretBudgetExhausted
                );
                assert_eq!(rtk_codec::to_vec(&state).unwrap(), before);
                assert_eq!(l, ledger_before);
            }
        }
        let total_spent = u64::from(spent) + remaining;
        next.generation = Generation(3);
        next.budget.count = Some(6);
        next.budget.slices[0].size = 6;
        next.budget.carry = Some(BTreeMap::from([(SliceId([1; 16]), total_spent)]));
        state.rotate_policy(&next, now()).unwrap();
        assert_eq!(state.remaining_count(None), Some(6 - total_spent));
        c.release = ReleaseId([20; 16]);
        assert_eq!(
            run(&next, &mut state, &mut l, &c, 20, now())
                .unwrap()
                .count(),
            SpendStamp::Partitioned {
                slice: c.count_slice,
                ordinal: total_spent + 1,
            }
        );
    }
}

/// N3: partitioned state belongs to the named custodian, so each custodian records only its
/// own slice's spending. The signed basis, not a custodian-local sum, keeps lifetime uses
/// across every custodian within the signed count; one state holding every slice agrees.
#[test]
fn carried_rotation_keeps_lifetime_uses_within_the_signed_count_across_custodian_states() {
    let mut p = policy();
    p.recipients.push(Recipient {
        device: None,
        principal: principal(3),
        agent: true,
        custodian: CustodianId([2; 32]),
    });
    p.budget.slices[0].size = 50;
    p.budget.slices.push(SliceGrant {
        id: SliceId([2; 16]),
        custodian: CustodianId([2; 32]),
        size: 50,
    });
    let d = destination();
    let a = adapter();
    let slices = [
        (CustodianId([1; 32]), SliceId([1; 16])),
        (CustodianId([2; 32]), SliceId([2; 16])),
    ];
    let context_for = |i: usize| {
        let mut c = context(&d, &a);
        (c.custodian, c.count_slice) = slices[i];
        c.leak_slice = slices[i].1;
        c
    };
    // Custodian A spends 3 and custodian B spends 1 under generation 1, once with each
    // custodian holding its own state and once with one state holding both slices.
    let mut n = 0u8;
    let mut independent = [
        UseState::new(&p, now()).unwrap(),
        UseState::new(&p, now()).unwrap(),
    ];
    let mut shared = UseState::new(&p, now()).unwrap();
    for (i, uses) in [(0usize, 3), (1, 1)] {
        for state in [&mut independent[i], &mut shared] {
            for _ in 0..uses {
                n += 1;
                let mut c = context_for(i);
                c.release = ReleaseId([n; 16]);
                run(&p, state, &mut ledger(), &c, n, now()).unwrap();
            }
        }
    }
    let carried = |count: u64, sizes: [u64; 2], basis: [u64; 2]| {
        let mut next = p.clone();
        next.generation = Generation(2);
        next.budget.count = Some(count);
        next.budget.slices[0].size = sizes[0];
        next.budget.slices[1].size = sizes[1];
        next.budget.carry = Some(BTreeMap::from([
            (slices[0].1, basis[0]),
            (slices[1].1, basis[1]),
        ]));
        next
    };
    // The verifier's probes: a count below Σ max(size, basis) cannot be signed at all.
    for (count, sizes, basis) in [(5, [2, 3], [3, 1]), (5, [0, 5], [5, 0])] {
        let next = carried(count, sizes, basis);
        assert_eq!(
            next.validate(now()).unwrap_err().outcome(),
            Outcome::PolicyDenied
        );
        assert_eq!(
            independent[1]
                .clone()
                .rotate_policy(&next, now())
                .unwrap_err()
                .outcome(),
            Outcome::PolicyDenied
        );
    }
    // A basis matching the use ledger: every custodian accepts, and lifetime uses reach
    // exactly the signed count, whether the states are independent or shared.
    let next = carried(6, [2, 3], [3, 1]);
    let mut lifetime = 4;
    for (i, state) in independent.clone().iter_mut().enumerate() {
        state.rotate_policy(&next, now()).unwrap();
        let (admitted, refusal) = drain(&next, state, &mut context_for(i), &mut n);
        assert_eq!(refusal, Outcome::SecretBudgetExhausted);
        lifetime += admitted;
    }
    assert_eq!(lifetime, 6);
    let mut state = shared.clone();
    state.rotate_policy(&next, now()).unwrap();
    let a_uses = drain(&next, &mut state, &mut context_for(0), &mut n);
    let b_uses = drain(&next, &mut state, &mut context_for(1), &mut n);
    assert_eq!((a_uses.0, b_uses.0), (0, 2));
    // A stale basis (the creator saw two of A's three uses): A refuses the carry and admits
    // nothing under either generation, while B, which cannot see A's spending, keeps its new
    // slice. The one use beyond the basis happened under generation 1, before the rotation.
    let next = carried(5, [2, 3], [2, 0]);
    next.validate(now()).unwrap();
    let mut a = independent[0].clone();
    assert_eq!(
        a.rotate_policy(&next, now()).unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    for policy in [&p, &next] {
        let mut c = context_for(0);
        assert_eq!(
            drain(policy, &mut a, &mut c, &mut n),
            (0, Outcome::EpochStale)
        );
    }
    let mut b = independent[1].clone();
    b.rotate_policy(&next, now()).unwrap();
    assert_eq!(
        drain(&next, &mut b, &mut context_for(1), &mut n),
        (2, Outcome::SecretBudgetExhausted)
    );
    let mut state = shared;
    assert_eq!(
        state.rotate_policy(&next, now()).unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(
        drain(&next, &mut state, &mut context_for(1), &mut n),
        (0, Outcome::EpochStale)
    );
}

#[test]
fn carried_rotation_cannot_reassign_slice_ids_or_owners() {
    let p = policy();
    for changed_owner in [false, true] {
        let mut next = p.clone();
        next.generation = Generation(2);
        if changed_owner {
            next.recipients[0].custodian = CustodianId([2; 32]);
            next.budget.slices[0].custodian = CustodianId([2; 32]);
        } else {
            next.budget.slices[0].id = SliceId([2; 16]);
        }
        next.budget.carry = Some(BTreeMap::from([(next.budget.slices[0].id, 0)]));
        let mut state = UseState::new(&p, now()).unwrap();
        let before = rtk_codec::to_vec(state.counts()).unwrap();
        assert_eq!(
            state.rotate_policy(&next, now()).unwrap_err().outcome(),
            Outcome::PolicyDenied
        );
        assert_eq!(rtk_codec::to_vec(state.counts()).unwrap(), before);
        // Only a newer generation that resets the count may reassign slices.
        next.generation = Generation(3);
        next.budget.carry = None;
        state.rotate_policy(&next, now()).unwrap();
        assert_eq!(state.remaining_count(None), Some(100));
    }
}

#[test]
fn sequenced_count_carry_cannot_reset_spent_allowance_on_rotation() {
    let mut p = policy();
    p.budget = BudgetPolicy {
        carry: None,
        grown: None,
        mode: BudgetMode::Sequenced,
        count: Some(2),
        slices: vec![],
    };
    let d = destination();
    let a = adapter();
    let mut state = UseState::new(&p, now()).unwrap();
    let mut register = SpendRegister::new(&p).unwrap();
    let mut l = ledger();
    for n in 1..=2 {
        let mut c = context(&d, &a);
        c.release = ReleaseId([n; 16]);
        assert_eq!(
            run(&p, &mut state, &mut l, &c, n, now())
                .unwrap_err()
                .outcome(),
            Outcome::SecretBudgetUnreachable
        );
        let won = reserve_use(&mut register, &p, n, c.custodian).unwrap();
        c.register = Some(&won);
        run(&p, &mut state, &mut l, &c, n, now()).unwrap();
    }
    let mut c = context(&d, &a);
    assert_eq!(register.remaining(), 0);
    let mut next = p.clone();
    next.generation = Generation(2);
    // A sequenced count can never be signed as carried.
    next.budget.carry = Some(BTreeMap::new());
    assert_eq!(
        next.validate(now()).unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    let counts = rtk_codec::to_vec(state.counts()).unwrap();
    assert_eq!(
        state.rotate_policy(&next, now()).unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(rtk_codec::to_vec(state.counts()).unwrap(), counts);
    assert_eq!(
        reserve_use(&mut register, &p, 3, c.custodian)
            .unwrap_err()
            .outcome(),
        Outcome::SecretBudgetExhausted
    );
    // A creator-signed count reset rotates to a newer generation.
    next.generation = Generation(3);
    next.budget.carry = None;
    state.rotate_policy(&next, now()).unwrap();
    let mut fresh = SpendRegister::new(&next).unwrap();
    c.release = ReleaseId([3; 16]);
    let won = reserve_use(&mut fresh, &next, 3, c.custodian).unwrap();
    c.register = Some(&won);
    run(&next, &mut state, &mut l, &c, 3, now()).unwrap();
    assert_eq!(fresh.remaining(), 1);

    // Switching modes must not masquerade as carrying the shared allowance.
    let mut partitioned_next = policy();
    partitioned_next.generation = Generation(2);
    partitioned_next.budget.carry = Some(BTreeMap::from([(SliceId([1; 16]), 0)]));
    assert_eq!(
        UseState::new(&p, now())
            .unwrap()
            .rotate_policy(&partitioned_next, now())
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let mut sequenced_next = p.clone();
    sequenced_next.generation = Generation(2);
    sequenced_next.budget.carry = Some(BTreeMap::new());
    assert_eq!(
        UseState::new(&policy(), now())
            .unwrap()
            .rotate_policy(&sequenced_next, now())
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
}

#[test]
fn rotations_preserve_terminal_revocation_and_disclosure_history() {
    let p = policy();
    let mut next = p.clone();
    next.generation = Generation(2);
    for burned in [false, true] {
        let mut s = UseState::new(&p, now()).unwrap();
        if burned {
            s.burn();
        } else {
            s.revoke();
        }
        assert!(s.rotate_policy(&next, now()).is_err());
    }
    let mut s = UseState::new(&p, now()).unwrap();
    s.record_echo();
    s.rotate_policy(&next, now()).unwrap();
    assert!(s.rotate_at_source());
}

#[test]
fn recipient_class_refusal_precedes_handle_liveness() {
    let p = policy();
    let d = destination();
    let a = adapter();
    let mut c = context(&d, &a);
    c.enforcement = EnforcementClass::X0;
    let mut s = UseState::new(&p, now()).unwrap();
    s.revoke();
    assert_eq!(
        run(&p, &mut s, &mut ledger(), &c, 1, now())
            .unwrap_err()
            .outcome(),
        Outcome::UnsupportedForRecipient
    );
    assert_eq!(s.counts().remaining(c.custodian), Some(100));
}

#[test]
fn admit_rechecks_feed_freshness_and_effect_class_without_spending() {
    let p = policy();
    let d = destination();
    let a = adapter();
    let at = Timestamp::from_millis(302_000);
    let mut c = context(&d, &a);
    let mut state = UseState::new(&p, now()).unwrap();
    assert_eq!(
        run(&p, &mut state, &mut ledger(), &c, 1, at)
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    c.revocation_as_of = at;
    c.operation_effect = EffectClass::E2;
    assert_eq!(
        run(&p, &mut state, &mut ledger(), &c, 2, at)
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(state.counts().remaining(c.custodian), Some(100));
    c.operation_effect = EffectClass::E1;
    run(&p, &mut state, &mut ledger(), &c, 3, at).unwrap();
}

#[test]
fn high_value_minted_lifetime_and_gate_built_object_are_admission_constraints() {
    let mut p = policy();
    p.high_value = true;
    let d = destination();
    let mut a = adapter();
    a.safe_idempotent_read = false;
    a.issuer_expiring_credentials = true;
    let mut c = context(&d, &a);
    c.gate_minted_lifetime = DurationMs::from_days(8);
    assert!(
        run(
            &p,
            &mut UseState::new(&p, now()).unwrap(),
            &mut ledger(),
            &c,
            1,
            now()
        )
        .is_err()
    );
    p.high_value = false;
    p.uses[0].class = UseClass::Mediated(MraClass::Mra1);
    a.key_bound = true;
    a.entire_object_gate_built = false;
    let c = context(&d, &a);
    assert!(
        run(
            &p,
            &mut UseState::new(&p, now()).unwrap(),
            &mut ledger(),
            &c,
            2,
            now()
        )
        .is_err()
    );
    p.uses[0].class = UseClass::Mediated(MraClass::Mra3);
    assert!(
        run(
            &p,
            &mut UseState::new(&p, now()).unwrap(),
            &mut ledger(),
            &c,
            3,
            now()
        )
        .is_err(),
        "a class downgrade cannot enable a raw key oracle"
    );
}

#[test]
fn sampled_twin_comparison_downgrades_every_uncovered_use() {
    let mut p = policy();
    p.uses[0].class = UseClass::Mediated(MraClass::Mra2);
    p.uses[0].twin = Some(VersionId([2; 16]));
    let d = destination();
    let mut a = adapter();
    let paired = twin_gate(false);
    a.twin = Some(&paired);
    a.compares_every_call = false;
    let c = context(&d, &a);
    assert_eq!(
        run(
            &p,
            &mut UseState::new(&p, now()).unwrap(),
            &mut ledger(),
            &c,
            1,
            now()
        )
        .unwrap()
        .class(),
        UseClass::Mediated(MraClass::Mra3)
    );
}

#[test]
fn charged_projection_uses_the_signed_full_alphabet() {
    let mut p = policy();
    p.require_charged = true;
    p.uses[0].response_alphabet = Charge::alphabet(3, 2).unwrap();
    let d = destination();
    let a = adapter();
    let c = context(&d, &a);
    let mut l = ledger();
    run(
        &p,
        &mut UseState::new(&p, now()).unwrap(),
        &mut l,
        &c,
        1,
        now(),
    )
    .unwrap();
    assert_eq!(l.reserved_factor(), 6);
    let mut narrowed = p.clone();
    narrowed.uses[0].response_alphabet = Charge::bits(1).unwrap();
    assert!(p.intersect(&narrowed, now()).is_err());
    p.uses[0].response_alphabet = Charge::bits(0).unwrap();
    assert_eq!(
        p.validate(now()).unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
}

#[test]
fn crypto_disposition_and_decrypt_error_collapse_are_part_of_admission() {
    use rtk_secrets::custody::{CryptoOutput, DecryptionFormat, OutputDisposition};
    let mut p = policy();
    p.uses[0].class = UseClass::Mediated(MraClass::Mra1);
    let d = destination();
    for output in [
        CryptoOutput::PublicSignature,
        CryptoOutput::Mac,
        CryptoOutput::Otp,
        CryptoOutput::PublicDecryption,
        CryptoOutput::LocalDevicePin,
        CryptoOutput::UnwrapPassphrase,
    ] {
        let mut a = adapter();
        a.key_bound = true;
        a.crypto_output = Some(output);
        let mut c = context(&d, &a);
        c.custody.class = CustodianClass::Sc1;
        c.decryption = Some((DecryptionFormat::Age, true, true));
        let mut low = LeakageLedger::new(p.lineage, 20, 80, None).unwrap();
        let admitted = run(
            &p,
            &mut UseState::new(&p, now()).unwrap(),
            &mut low,
            &c,
            1,
            now(),
        )
        .unwrap();
        assert_eq!(
            admitted.output(),
            Some(
                if matches!(
                    output,
                    CryptoOutput::LocalDevicePin | CryptoOutput::UnwrapPassphrase
                ) {
                    OutputDisposition::CustodianOnly
                } else {
                    OutputDisposition::AttachAtGate
                }
            )
        );
    }
    let mut a = adapter();
    a.key_bound = true;
    a.crypto_output = Some(CryptoOutput::PublicDecryption);
    let mut c = context(&d, &a);
    c.custody.class = CustodianClass::Sc1;
    for failed in [
        None,
        Some((DecryptionFormat::Age, false, true)),
        Some((DecryptionFormat::Hpke, true, false)),
        Some((
            DecryptionFormat::OpenPgp {
                integrity_protected: false,
            },
            true,
            true,
        )),
    ] {
        c.decryption = failed;
        let mut state = UseState::new(&p, now()).unwrap();
        assert_eq!(
            run(&p, &mut state, &mut ledger(), &c, 1, now())
                .unwrap_err()
                .outcome(),
            Outcome::DecryptFailed
        );
        assert_eq!(state.counts().remaining(c.custodian), Some(100));
    }
    c.decryption = Some((DecryptionFormat::Hpke, true, true));
    assert_eq!(
        run(
            &p,
            &mut UseState::new(&p, now()).unwrap(),
            &mut ledger(),
            &c,
            1,
            now()
        )
        .unwrap()
        .output(),
        Some(OutputDisposition::ReturnPublic)
    );
}

#[test]
fn high_value_write_residual_is_shown_at_grant_before_any_use() {
    let mut p = policy();
    p.high_value = true;
    let g = grant(&p, ControllerGrantKind::HighValueWrite);
    let mut rng = SeededRng::from_u64(500);
    let key = SigningKey::generate(&mut rng, KeyClass::Session);
    let issuer = CapabilityIssuer::from_bytes(&[5; 32]);
    let cred = PolicyCredential::mint(
        p.clone(),
        &issuer,
        key.verifying_key().to_bytes(),
        now(),
        p.expires,
        &mut rng,
    )
    .unwrap();
    let v = cred
        .verify(issuer.root().unwrap(), &verification(&key))
        .unwrap();
    let mut state = UseState::new(&p, now()).unwrap();
    let other = grant(&p, ControllerGrantKind::PassThrough);
    assert_eq!(
        state
            .record_high_value_write_grant(&v, &other, now())
            .unwrap_err()
            .outcome(),
        Outcome::CeremonyRequired
    );
    assert!(!state.write_residual());
    assert_eq!(state.counts().total_remaining(), Some(100));
    state.record_high_value_write_grant(&v, &g, now()).unwrap();
    assert!(state.write_residual());
    assert_eq!(state.counts().total_remaining(), Some(100));
    let path = recipient_path();
    let panel = labels::handle_panel(
        "key".into(),
        &p,
        &state,
        &ledger(),
        custody::CarryMode::S2Bound,
        path.custody,
        path.enforcement,
        &epoch::operator_guarantee(&epoch::VerifierState::new(set()).unwrap(), None, None),
        false,
        &labels::HandleEvidence::default(),
    );
    assert!(
        panel
            .handle
            .labels()
            .iter()
            .any(|s| s == labels::WRITE_RESIDUAL)
    );
}

#[test]
fn twin_gate_must_match_the_signed_version_lineage_operation_and_owner() {
    let mut p = policy();
    p.uses[0].class = UseClass::Mediated(MraClass::Mra2);
    p.uses[0].twin = Some(VersionId([2; 16]));
    let paired = twin_gate(false);
    let mut a = adapter();
    a.twin = Some(&paired);
    assert_eq!(
        a.effective_class(&p.uses[0], p.lineage, p.creator),
        UseClass::Mediated(MraClass::Mra2)
    );
    let mut wrong = p.uses[0].clone();
    wrong.twin = Some(VersionId([3; 16]));
    assert_eq!(
        a.effective_class(&wrong, p.lineage, p.creator),
        UseClass::Mediated(MraClass::Mra3)
    );
    assert_eq!(
        a.effective_class(&p.uses[0], LineageId::from_bytes([9; 16]), p.creator),
        UseClass::Mediated(MraClass::Mra3)
    );
    assert_eq!(
        a.effective_class(&p.uses[0], p.lineage, principal(9)),
        UseClass::Mediated(MraClass::Mra3)
    );
    if let UseForm::Bound { operation, .. } = &mut wrong.form {
        *operation = "other".into();
    }
    wrong.twin = p.uses[0].twin;
    assert_eq!(
        a.effective_class(&wrong, p.lineage, p.creator),
        UseClass::Mediated(MraClass::Mra3)
    );
}

#[test]
fn maximum_relay_depth_applies_even_when_child_disables_further_relay() {
    let mut p = policy();
    p.depth = 3;
    let mut rng = SeededRng::from_u64(82);
    let key = SigningKey::generate(&mut rng, KeyClass::Session);
    let issuer = CapabilityIssuer::from_bytes(&[5; 32]);
    let cred = PolicyCredential::mint(
        p.clone(),
        &issuer,
        key.verifying_key().to_bytes(),
        now(),
        p.expires,
        &mut rng,
    )
    .unwrap();
    let mut check = verification(&key);
    check.relay = true;
    let verified = cred.verify(issuer.root().unwrap(), &check).unwrap();
    let grant = SliceGrant {
        id: SliceId([2; 16]),
        custodian: CustodianId([2; 32]),
        size: 1,
    };
    let mut child = p.clone();
    child.relay = None;
    child.depth = 4;
    child.recipients = vec![Recipient {
        device: None,
        principal: principal(3),
        agent: true,
        custodian: grant.custodian,
    }];
    child.budget = BudgetPolicy {
        carry: None,
        grown: None,
        mode: BudgetMode::Partitioned,
        count: Some(1),
        slices: vec![grant.clone()],
    };
    child.validate(now()).unwrap();
    let input = RelayContext {
        observed_capabilities: &OBSERVED,
        leakage: LeakTransfer {
            lineage: ledger().id(),
            source: SliceId([1; 16]),
            owner: CustodianId([1; 32]),
            child: SliceId([2; 16]),
            bits: 1,
        },
        role_membership_verified: false,
        target: &rtk_proto::RelayTarget::Principal(principal(3)),
        share_authorized: true,
        consent: true,
        source_custodian: CustodianId([1; 32]),
        source_slice: SliceId([1; 16]),
        grant,
        register: None,
        revocation_as_of: now(),
        path: recipient_path(),
    };
    let mut state = UseState::new(&p, now()).unwrap();
    assert!(
        state
            .relay(&verified, &child, &input, &mut ledger(), now())
            .is_err()
    );
    assert_eq!(state.counts().total_remaining(), Some(100));
}

#[test]
fn decryption_adapter_itself_establishes_the_sc1_capability_floor() {
    let p = policy();
    let d = destination();
    let mut a = adapter();
    a.crypto_output = Some(custody::CryptoOutput::PublicDecryption);
    let mut c = context(&d, &a);
    c.decryption = Some((custody::DecryptionFormat::Hpke, true, true));
    assert_eq!(
        run(
            &p,
            &mut UseState::new(&p, now()).unwrap(),
            &mut ledger(),
            &c,
            1,
            now()
        )
        .unwrap_err()
        .outcome(),
        Outcome::UnsupportedForRecipient
    );
}

#[test]
fn crypto_authority_statement_is_required_before_key_use() {
    let mut p = policy();
    p.uses[0].class = UseClass::Mediated(MraClass::Mra1);
    let d = destination();
    let mut a = adapter();
    a.key_bound = true;
    for authority in [
        None,
        Some((String::new(), "account".into())),
        Some(("commits".into(), String::new())),
    ] {
        a.signing_authority = authority;
        let c = context(&d, &a);
        assert!(
            run(
                &p,
                &mut UseState::new(&p, now()).unwrap(),
                &mut ledger(),
                &c,
                1,
                now()
            )
            .is_err()
        );
        let adapters = BTreeMap::from([(p.uses[0].name.clone(), a.clone())]);
        let path = recipient_path();
        let panel = labels::handle_panel(
            "key".into(),
            &p,
            &UseState::new(&p, now()).unwrap(),
            &ledger(),
            custody::CarryMode::S2Bound,
            path.custody,
            path.enforcement,
            &epoch::operator_guarantee(&epoch::VerifierState::new(set()).unwrap(), None, None),
            false,
            &labels::HandleEvidence {
                adapters: Some(&adapters),
                ..Default::default()
            },
        );
        assert!(!panel.handle.labels().iter().any(|s| s == labels::KEY_BOUND));
    }
}

#[test]
fn high_value_symmetric_crypto_keeps_the_bearer_response_charge() {
    // D3 exempts MRA-1, not every operation implemented with cryptographic primitives.
    // A twinless symmetric read remains MRA-3 and must be charged.
    let mut p = policy();
    p.high_value = true;
    let d = destination();
    let mut a = adapter();
    a.key_bound = true;
    a.crypto_output = Some(rtk_secrets::custody::CryptoOutput::Mac);
    let c = context(&d, &a);
    let mut l = ledger();
    let mut state = UseState::new(&p, now()).unwrap();
    let admitted = run(&p, &mut state, &mut l, &c, 1, now()).unwrap();
    assert!(admitted.charged());
    assert_eq!(admitted.class(), UseClass::Mediated(MraClass::Mra3));
}
