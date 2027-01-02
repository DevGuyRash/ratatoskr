//! Signed-use admission, revocation races and relay attenuation (PRD §7.11, §21.2, §23.3).
use super::*;
use rtk_crypto::{X25519Secret, hpke_open, hpke_seal};
use rtk_policy::CapabilityIssuer;
use rtk_proto::{RelayTarget, UseEffect, UseRequest};
use rtk_secrets::{
    CustodianId, ReleaseId, SliceId,
    budget::{BudgetMode, BudgetPolicy, SliceGrant, SpendRegister},
    custody::RecipientPath,
    ledger::LeakageLedger,
    machine::{AdapterAdmission, LeakTransfer, RelayContext, UseContext, UseState},
    passport::{CellAttestation, PassportBook},
    policy::{
        Parameter, PolicyCredential, PolicyVerification, Recipient, RelayPolicy, UseForm, UsePolicy,
    },
};
use rtk_types::{MraClass, UseClass};

pub(super) fn run(
    results: &mut Results,
    rng: &mut SeededRng,
    now: Timestamp,
    mut policy: UsePolicy,
    path: RecipientPath,
) -> Result<(), Error> {
    super::secrecy::pass_through(results, rng, now, &policy, path)?;
    let target = RelayTarget::Principal(p(3));
    let contained = policy.uses[0].clone();
    let clause = &mut policy.uses[0];
    clause.name = "bound:catalog:read".into();
    clause.form = UseForm::Bound {
        adapter: "catalog".into(),
        operation: "read".into(),
        domain: "catalog".into(),
    };
    clause.class = UseClass::Mediated(MraClass::Mra3);
    clause.rate = Some(rtk_secrets::budget::Rate {
        count: 10,
        per: DurationMs::from_mins(1),
    });
    policy.acknowledgments.reviewed_not_tested = true;
    policy.relay = Some(RelayPolicy {
        targets: vec![target.clone()],
        maximum_depth: 1,
        approvers: Default::default(),
    });
    let source = &policy.budget.slices[0];
    let cell = SigningKey::generate(rng, KeyClass::Session);
    let mut seed = zeroize::Zeroizing::new([0; 32]);
    (rng as &mut dyn rtk_crypto::Rng).fill_bytes(seed.as_mut());
    let issuer = CapabilityIssuer::from_bytes(&seed);
    let holder = cell.verifying_key().to_bytes();
    let credential =
        PolicyCredential::mint(policy.clone(), &issuer, holder, now, policy.expires, rng)?;
    let verification = PolicyVerification {
        caller_is_agent: true,
        relay_signers: &BTreeMap::new(),
        now,
        caller: p(2),
        holder,
        space: space(),
        relay: false,
        revoked: &[],
        revocation_as_of: now,
    };
    let valid = credential.verify(issuer.root()?, &verification)?;
    let attestation = CellAttestation {
        caller: p(2),
        key: cell.verifying_key(),
        attestation_digest: rtk_crypto::sha256(b"cell"),
        valid_until: policy.expires,
        verified: true,
    };
    let signed = Signed::sign(
        UseRequest {
            handle: policy.handle,
            use_name: policy.uses[0].name.clone(),
            clause: policy.uses[0].name.clone(),
            parameters: rtk_codec::to_vec(&BTreeMap::<String, Parameter>::new())?,
            space: space(),
            request_id: request(),
            effect: UseEffect::Internal,
            nonce: [1; 32],
            cell_key: cell.verifying_key(),
            attestation: b"cell".to_vec(),
            on_behalf_of: None,
        },
        &cell,
    )?;
    let mut book = PassportBook::default();
    let passport = book.redeem(&signed, &attestation, p(2), request(), now)?;
    let adapter = AdapterAdmission {
        reviewed: true,
        reflection: &Default::default(),
        grammar_valid: true,
        parameters_safe: true,
        safe_idempotent_read: true,
        key_bound: false,
        crypto_output: None,
        signing_authority: None,
        reads_own_verifier: false,
        entire_object_gate_built: true,
        twin: None,
        issuer_can_mint_twin: false,
        compares_every_call: true,
        issuer_expiring_credentials: false,
        whole_value_candidate: false,
        closed_release: true,
    };
    let mut context = UseContext {
        observed_capabilities: &policy.evidence,
        operation_effect: EffectClass::E1,
        custody: path.custody,
        enforcement: path.enforcement,
        custodian: source.custodian,
        ledger_owner: source.custodian,
        destination: &policy.uses[0].destination,
        network_policy_allowed: true,
        adapter: Some(&adapter),
        contained: None,
        decryption: None,
        authority_allowed: true,
        approvals_satisfied: true,
        andon_clear: true,
        journal_acknowledged: true,
        revocation_as_of: now,
        grant: None,
        veiled_cell_available: true,
        surface_reviewed: false,
        count_slice: source.id,
        register: None,
        count_epoch: 0,
        leak_slice: source.id,
        release: ReleaseId([1; 16]),
        gate_minted_lifetime: rtk_types::defaults::GATE_MINTED_AUTHORITY_LIFETIME,
    };
    let mut ledger = LeakageLedger::new(policy.lineage, 128, 80, None)?;
    ledger.allocate(source.id, source.custodian, 48)?;
    let initial = UseState::new(&policy, now)?;
    for _ in 0..100 {
        initial.check_retry(&valid, &passport, &context, &ledger, now)?;
        if initial.remaining_count(Some(source.custodian)) != Some(1)
            || !initial
                .rate_refusals(&policy, source.custodian, now)
                .is_empty()
        {
            return Err(Error::Refused(Outcome::SecretBudgetExhausted));
        }
    }
    super::spending::run(
        results.entry("H-SEC-5").or_default(),
        rng,
        now,
        &policy,
        &passport,
        &context,
        &ledger,
    )?;
    super::secrecy::adapters(results, now, &policy.uses[0])?;
    let denied = Outcome::SecretUseDenied { reason: None };
    let network = rtk_net::NetworkPolicy::default();
    let allowed = |url: &str, ip: [u8; 4]| {
        rtk_net::Destination::parse(url)
            .and_then(|d| network.validate(d, &[ip.into()]))
            .is_ok()
    };
    let host = "https://example.test/api";
    let public = [93, 184, 216, 34];
    let other = rtk_secrets::policy::Destination::Origin {
        origin: "https://other.test".into(),
        identity_pin: [5; 32],
    };
    for (name, destination, ok) in [
        ("outside origin", &other, true),
        (
            "redirect",
            &policy.uses[0].destination,
            rtk_net::Network::check_response_status(http::StatusCode::TEMPORARY_REDIRECT).is_ok(),
        ),
        (
            "decimal address",
            &policy.uses[0].destination,
            allowed("https://2130706433/api", public),
        ),
        (
            "changed DNS answer",
            &policy.uses[0].destination,
            allowed(host, [10, 0, 0, 1]),
        ),
    ] {
        let mut blocked = initial.clone();
        context.destination = destination;
        context.network_policy_allowed = ok;
        let mut balance = ledger.clone();
        let admission = blocked.admit(&valid, &passport, &context, &mut balance, now);
        results.entry("H-SEC-6").or_default().push(check(
            &format!("{name} denied before release or debit"),
            allowed(host, public)
                && refused(admission, denied.clone())
                && blocked.counts().remaining(source.custodian) == Some(1)
                && ledger.spent_factor() == balance.spent_factor()
                && ledger.slice_cap(source.id) == balance.slice_cap(source.id),
        ));
    }
    context.destination = &policy.uses[0].destination;
    context.network_policy_allowed = true;
    let mut wrong = signed.statement.clone();
    wrong.nonce = [3; 32];
    wrong.clause = "bound:other:read".into();
    wrong.use_name.clone_from(&wrong.clause);
    let wrong = Signed::sign(wrong, &cell)?;
    let wrong_pass = book.redeem(&wrong, &attestation, p(2), request(), now)?;
    results.entry("H-SEC-5").or_default().push(check(
        "a signed request naming another adapter is outside the grant",
        refused(
            initial
                .clone()
                .admit(&valid, &wrong_pass, &context, &mut ledger.clone(), now),
            Outcome::SecretUseDenied {
                reason: Some(rtk_types::SecretUseDeniedReason::OutsideAdapter),
            },
        ),
    ));
    for response in rtk_custodian::adapter::harness::echo_observations() {
        let mut echo_state = initial.clone();
        if response.detected {
            echo_state.record_echo();
        }
        let expected = matches!(response.channel, "plain" | "base64" | "hex");
        results.entry("H-SEC-7").or_default().push(check(
            &format!(
                "{} response matches expected secret-echo-detected and rotation behavior",
                response.channel
            ),
            response.detected == expected
                && response.replaced == expected
                && echo_state.rotate_at_source() == expected,
        ));
    }
    let mut spent = initial.clone();
    let executed = spent.admit(&valid, &passport, &context, &mut ledger.clone(), now)?;
    results.entry("H-RCH-1").or_default().push(check(
        "R1 uses the granted operation by handle and receives no raw key",
        executed.handle() == signed.statement.handle && !executed.reveal_equivalent(),
    ));
    results.entry("H-APR-4").or_default().push(check(
        "read-only secret admission preserves the last slice until execution",
        executed.handle() == policy.handle
            && spent
                .check_retry(&valid, &passport, &context, &ledger, now)
                .is_err()
            && initial.counts().remaining(source.custodian) == Some(1)
            && spent.counts().remaining(source.custodian) == Some(0),
    ));
    let mut offline = policy.clone();
    offline.uses[0].effect = EffectClass::E3;
    let offline_credential =
        PolicyCredential::mint(offline.clone(), &issuer, holder, now, policy.expires, rng)?;
    let checked = offline_credential.verify(issuer.root()?, &verification)?;
    let mut disconnected = UseState::new(&offline, now)?;
    context.operation_effect = EffectClass::E3;
    context.journal_acknowledged = false;
    results.entry("H-OFF-2").or_default().push(check(
        "signed secret use lacks an authoritative journal acknowledgment and preserves the slice",
        refused(
            disconnected.admit(&checked, &passport, &context, &mut ledger.clone(), now),
            Outcome::JournalUnavailable,
        ) && disconnected.counts().remaining(source.custodian) == Some(1),
    ));
    context.operation_effect = EffectClass::E1;
    context.journal_acknowledged = true;
    let mut revoked = initial.clone();
    revoked.revoke();
    let denied = Outcome::SecretUseDenied { reason: None };
    results.entry("H-RACE-7").or_default().push(check(
        "revocation before signed admission denies the use and preserves its count",
        refused(
            revoked.admit(&valid, &passport, &context, &mut ledger.clone(), now),
            denied.clone(),
        ) && revoked.counts().remaining(source.custodian) == Some(1)
            && spent.counts().remaining(source.custodian) == Some(0),
    ));

    let relay_check = PolicyVerification {
        relay: true,
        ..verification
    };
    let relay = credential.verify(issuer.root()?, &relay_check)?;
    let recipient = CustodianId([8; 32]);
    let grant = SliceGrant {
        id: SliceId([2; 16]),
        custodian: recipient,
        size: 1,
    };
    let mut child = policy.clone();
    child.depth = 1;
    child.relay = None;
    child.recipients = vec![Recipient {
        device: None,
        principal: p(3),
        agent: true,
        custodian: recipient,
    }];
    child.budget = BudgetPolicy {
        mode: BudgetMode::Partitioned,
        count: Some(1),
        carry: None,
        grown: None,
        slices: vec![grant.clone()],
    };
    let input = RelayContext {
        observed_capabilities: &policy.evidence,
        leakage: LeakTransfer {
            lineage: child.lineage,
            source: source.id,
            owner: source.custodian,
            child: grant.id,
            bits: 12,
        },
        role_membership_verified: false,
        target: &target,
        share_authorized: true,
        consent: true,
        source_custodian: source.custodian,
        source_slice: source.id,
        grant,
        register: None,
        revocation_as_of: now,
        path,
    };
    let transfer = |mut state: UseState, child: &UsePolicy| {
        state.relay(&relay, child, &input, &mut ledger.clone(), now)
    };
    let checks = results.entry("H-SEC-8").or_default();
    checks.push(check(
        "valid child receives exactly one use",
        transfer(initial.clone(), &child)?.transferred == 1,
    ));
    checks.push(check(
        "a spent slice cannot be relayed",
        refused(transfer(spent, &child), Outcome::SecretBudgetExhausted),
    ));
    // §23.3 NG-13. Two competing reservations name different children of
    // one sequenced use. Only the first branch reaches this custodian.
    let mut parent = policy.clone();
    parent.budget.mode = BudgetMode::Sequenced;
    parent.budget.slices.clear();
    let other = CustodianId([9; 32]);
    parent.recipients.push(Recipient {
        device: None,
        principal: p(4),
        agent: true,
        custodian: other,
    });
    let sequenced =
        PolicyCredential::mint(parent.clone(), &issuer, holder, now, parent.expires, rng)?;
    let verified = sequenced.verify(issuer.root()?, &relay_check)?;
    let mut state = UseState::new(&parent, now)?;
    // The 128-bit lineage reserves an 80-bit margin. Split the remaining
    // 48 bits once, before the sequencer views diverge.
    let other_slice = SliceId([4; 16]);
    let mut shared = LeakageLedger::new(parent.lineage, 128, 80, None)?;
    shared.allocate(source.id, source.custodian, 24)?;
    shared.allocate(other_slice, other, 24)?;
    let mut balance = shared.clone();
    let preflight = refused(
        state.relay(&verified, &child, &input, &mut balance, now),
        Outcome::SecretBudgetUnreachable,
    );
    checks.push(check(
        "relay waits for a sequenced reservation without charging leakage",
        preflight && balance == shared,
    ));
    let prior = rtk_codec::to_vec(&state)?;
    let mut register = SpendRegister::new(&parent)?;
    let mut fork = register.clone();
    let winner = register.reserve(source.custodian, child.digest()?, None, Seq(1), 1, true)?;
    let mut alternate = child.clone();
    alternate.budget.slices[0].id = SliceId([3; 16]);
    let conflict = fork.reserve(other, alternate.digest()?, None, Seq(1), 1, true)?;
    let authorized = RelayContext {
        register: Some(&winner),
        grant: input.grant.clone(),
        ..input
    };
    let decision = state.relay(&verified, &child, &authorized, &mut balance, now)?;
    // A custodian rollback cannot roll back the authoritative register (§7.11).
    let mut recovered: UseState = rtk_codec::from_slice(&prior)?;
    recovered.discard_restored_slices(source.custodian);
    let mut old_balance = shared.clone();
    checks.push(check(
        "the rolled-back custodian must reserve again and the live register is exhausted",
        decision.transferred == 1
            && register.remaining() == 0
            && refused(
                recovered.relay(&verified, &child, &input, &mut old_balance, now),
                Outcome::SecretBudgetUnreachable,
            )
            && refused(
                register.reserve(source.custodian, child.digest()?, None, Seq(2), 1, true),
                Outcome::CasConflict,
            )
            && refused(
                register.reserve(
                    source.custodian,
                    child.digest()?,
                    Some(Seq(1)),
                    Seq(2),
                    1,
                    true,
                ),
                Outcome::SecretBudgetExhausted,
            )
            && old_balance == shared,
    ));
    let mut restarted: UseState = rtk_codec::from_slice(&rtk_codec::to_vec(&state)?)?;
    let before = balance.clone();
    let alternate_input = RelayContext {
        register: Some(&conflict),
        grant: alternate.budget.slices[0].clone(),
        leakage: LeakTransfer {
            lineage: child.lineage,
            child: alternate.budget.slices[0].id,
            ..input.leakage
        },
        ..input
    };
    checks.push(check(
        "restart refuses both the committed child and another custodian's winning reservation",
        restarted.remaining_count(None) == Some(0)
            && refused(
                restarted.relay(&verified, &child, &authorized, &mut balance, now),
                denied.clone(),
            )
            && refused(
                restarted.relay(&verified, &alternate, &alternate_input, &mut balance, now),
                denied.clone(),
            )
            && balance == before,
    ));
    let received = UseState::new(&decision.policy, now)?;
    let mut restored: UseState = rtk_codec::from_slice(&rtk_codec::to_vec(&received)?)?;
    restored.discard_restored_slices(recipient);
    checks.push(check(
        "a restored recipient discards its unspent child slice",
        received.remaining_count(Some(recipient)) == Some(1)
            && restored.remaining_count(Some(recipient)) == Some(0),
    ));
    // Each independent branch can spend until the members compare checkpoints.
    let other_policy = sequenced.verify(
        issuer.root()?,
        &PolicyVerification {
            caller: p(4),
            ..relay_check
        },
    )?;
    let mut other_balance = shared;
    let other_input = RelayContext {
        source_custodian: other,
        source_slice: other_slice,
        leakage: LeakTransfer {
            lineage: child.lineage,
            source: other_slice,
            owner: other,
            ..alternate_input.leakage
        },
        ..alternate_input
    };
    let other_decision = UseState::new(&parent, now)?.relay(
        &other_policy,
        &alternate,
        &other_input,
        &mut other_balance,
        now,
    )?;
    let (consistent, contradicted) = super::retention::compare_winners(rng, now, winner, conflict)?;
    checks.push(check(
        crate::coverage::RELAY_FORK,
        other_decision.transferred == 1 && fork.remaining() == 0 && consistent && contradicted,
    ));
    let mut longer = child.clone();
    longer.expires = policy.expires.saturating_add(DurationMs::from_secs(1));
    let mut added = child.clone();
    added.uses.push(contained);
    let mut deeper = child;
    deeper.depth = 2;
    for (name, invalid) in [
        ("wider expiry", longer),
        ("extra contained use", added),
        ("excess depth", deeper),
    ] {
        checks.push(check(
            name,
            refused(transfer(initial.clone(), &invalid), denied.clone()),
        ));
    }
    let custodian = X25519Secret::generate(rng);
    let carrier = X25519Secret::generate(rng);
    let info = b"ratatoskr.secret-envelope";
    let aad = policy.handle.as_bytes();
    let sentinel = zeroize::Zeroizing::new([9; 32]);
    let envelope = hpke_seal(&custodian.public_key(), info, aad, sentinel.as_slice())?;
    checks.push(check(
        crate::coverage::S1_CARRY,
        hpke_open(&custodian, info, aad, &envelope)?.as_slice() == sentinel.as_slice()
            && refused(
                hpke_open(&carrier, info, aad, &envelope),
                Outcome::DecryptFailed,
            ),
    ));
    let checks = results.entry("H-SEC-5").or_default();
    checks.push(check(
        "operation registry has no raw signature, MAC or decryption action",
        rtk_api::operation("secret.use").is_ok()
            && rtk_api::operations().iter().all(|op| {
                !matches!(
                    op.id.as_str().rsplit('.').next(),
                    Some("sign" | "mac" | "decrypt" | "raw-sign" | "raw-mac" | "raw-decrypt")
                )
            }),
    ));
    let mut invalid = envelope.clone();
    invalid.ciphertext.clear();
    let mut damaged = envelope.clone();
    damaged.ciphertext[0] ^= 1;
    use rtk_secrets::custody::{DecryptionFormat as Format, check_decryption};
    checks.push(check(
        "truncation, integrity, malformed and provenance failures all return decrypt-failed",
        [invalid, damaged].iter().all(|item| {
            refused(
                hpke_open(&custodian, info, aad, item),
                Outcome::DecryptFailed,
            )
        }) && [
            Format::Age,
            Format::Hpke,
            Format::OpenPgp {
                integrity_protected: true,
            },
        ]
        .into_iter()
        .all(|format| {
            refused(
                check_decryption(format, false, true),
                Outcome::DecryptFailed,
            ) && refused(
                check_decryption(format, true, false),
                Outcome::DecryptFailed,
            )
        }) && refused(
            check_decryption(
                Format::OpenPgp {
                    integrity_protected: false,
                },
                true,
                true,
            ),
            Outcome::DecryptFailed,
        ),
    ));
    let payload = rtk_proto::SecretPayload {
        handle: super::secrecy::panel(&policy, &initial, &ledger, path),
        envelopes: vec![rtk_proto::SecretEnvelope {
            device: d(2),
            custodian_key: custodian.public_key(),
            envelope: envelope.clone(),
        }],
        policy: credential.token().to_bytes(),
        authority: None,
    };
    super::secrecy::projections(
        results,
        rng,
        now,
        payload,
        crate::secrets::Canary::from_bytes(sentinel.to_vec())?,
    )?;
    Ok(())
}
