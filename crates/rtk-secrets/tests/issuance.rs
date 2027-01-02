mod common;
use common::*;
use rtk_secrets::{issuance::*, machine::*, *};
use rtk_types::*;
use std::collections::{BTreeMap, BTreeSet};
fn protocol() -> IssuanceProtocol {
    IssuanceProtocol {
        issuer: "issuer".into(),
        initial: "start".into(),
        states: BTreeSet::from(["start".into(), "ready".into()]),
        terminal: BTreeSet::from(["ready".into()]),
        transitions: BTreeMap::from([(("start".into(), "mint".into()), "ready".into())]),
        emitted_types: BTreeSet::from(["token".into()]),
        retrieval_operations: BTreeSet::from(["mint".into()]),
        enumerable: true,
        idempotency: true,
        issuer_supports_expiry: true,
        revocable_with_evidence: true,
        scope_confined: true,
        authority_lifetime: Some(defaults::GATE_MINTED_AUTHORITY_LIFETIME),
        longest_lifetime: None,
    }
}
fn confinement() -> AuthorityConfinement {
    AuthorityConfinement {
        classified: true,
        sidecar_generated_authenticators: true,
        authority_parameters_sidecar_bound: true,
        external_principal_in_named_set: true,
        human_ceremony: None,
        issuer_scope_within_operation_set: true,
    }
}
fn admitted(n: u8) -> AdmittedUse {
    use rtk_crypto::{KeyClass, SeededRng, SigningKey};
    use rtk_policy::CapabilityIssuer;
    use rtk_secrets::{passport::PassportBook, policy::PolicyCredential};
    let p = policy();
    let mut rng = SeededRng::from_u64(12);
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
    let req = request(&p, &key, n);
    let att = attestation(&key);
    let mut book = PassportBook::default();
    let passport = book
        .redeem(&req, &att, principal(2), req.statement.request_id, now())
        .unwrap();
    let d = destination();
    let a = adapter();
    let mut c = context(&d, &a);
    c.release = ReleaseId([n; 16]);
    UseState::new(&p, now())
        .unwrap()
        .admit(&verified, &passport, &c, &mut ledger(), now())
        .unwrap()
}
fn start(book: &mut IssuanceBook, n: u8) {
    start_with(book, n, |_| ());
}
fn start_with(
    book: &mut IssuanceBook,
    n: u8,
    change: impl FnOnce(&mut IssuanceProtocol),
) -> IssuanceId {
    let instance = IssuanceId([n; 16]);
    let mut protocol = protocol();
    change(&mut protocol);
    let mut confinement = confinement();
    confinement.human_ceremony = protocol.orphan_possible().then_some([n; 32]);
    book.start(
        Intent {
            instance,
            issuer: "issuer".into(),
            idempotency_key: Some(format!("instance-{n}")),
            lineage: LineageId::from_bytes([1; 16]),
        },
        protocol,
        &admitted(n),
        &confinement,
        policy().digest().unwrap(),
        now(),
    )
    .unwrap();
    instance
}
fn handle(n: u8) -> EmittedHandle {
    EmittedHandle {
        id: AuthorityHandleId([n; 32]),
        declared_type: None,
        authority: true,
        issuer_expires: Some(now().saturating_add(DurationMs::from_hours(1))),
        confirmed_revoked: false,
    }
}
#[test]
fn issuance_intent_unknown_outcome_and_quarantine_merge() {
    let mut b = IssuanceBook::default();
    start(&mut b, 1);
    let id = IssuanceId([1; 16]);
    assert_eq!(
        b.step(
            id,
            "mint",
            PolicyStep::CacheExpired,
            policy().digest().unwrap()
        )
        .unwrap(),
        IssuanceAction::RevalidatePolicy
    );
    assert_eq!(
        b.step(id, "mint", PolicyStep::Fresh, policy().digest().unwrap())
            .unwrap(),
        IssuanceAction::Execute("mint".into())
    );
    b.unknown_outcome(id).unwrap();
    assert_eq!(
        b.step(id, "mint", PolicyStep::Fresh, policy().digest().unwrap())
            .unwrap(),
        IssuanceAction::Reconcile
    );
    b.reconcile(id, Reconciled::Found).unwrap();
    assert_eq!(
        b.complete(id, vec![handle(1)], &[], now()).unwrap(),
        Phase::Ready
    );
    assert!(b.closure_open(id, now()).unwrap());
    start(&mut b, 2);
    let second = IssuanceId([2; 16]);
    b.step(
        second,
        "mint",
        PolicyStep::Fresh,
        policy().digest().unwrap(),
    )
    .unwrap();
    b.complete(
        second,
        vec![handle(2)],
        &[AuthorityHandleId([1; 32])],
        now(),
    )
    .unwrap();
    b.confirm_revoked(AuthorityHandleId([1; 32]), true).unwrap();
    assert!(b.closure_open(id, now()).unwrap());
    b.confirm_revoked(AuthorityHandleId([2; 32]), true).unwrap();
    assert!(!b.closure_open(id, now()).unwrap());
    assert!(!b.closure_open(second, now()).unwrap());
    assert!(b.targets_closure(AuthorityHandleId([2; 32])));
}
/// Closure semantics 2: an exchange whose answer was lost, or that a crash interrupted, keeps its
/// lineage "authority possibly live" until the issuer's own bound has passed, and an issuer that
/// said no leaves nothing behind.
#[test]
fn an_orphan_ends_at_the_issuers_bound_and_a_rejection_leaves_none() {
    let digest = policy().digest().unwrap();
    let day = DurationMs::from_mins(24 * 60);
    // The issuer may have been asked up to a minute after the start.
    let until = |bound| {
        now()
            .saturating_add(bound)
            .saturating_add(DurationMs::from_mins(1))
    };
    let later = until(day);
    for lost in [false, true] {
        for bound in [None, Some(day)] {
            let mut b = IssuanceBook::default();
            let id = start_with(&mut b, 1, |protocol| {
                protocol.enumerable = false;
                protocol.idempotency = false;
                protocol.longest_lifetime = bound;
            });
            let lineage = b.intent(id).unwrap().lineage;
            assert_eq!(b.orphan(lineage, now()), None);
            b.step(id, "mint", PolicyStep::Fresh, digest).unwrap();
            if lost {
                b.unknown_outcome(id).unwrap();
            }
            assert_eq!(b.orphan(lineage, now()), Some(bound.map(until)));
            assert!(b.authority_possibly_live(lineage, now()));
            assert_eq!(b.authority_possibly_live(lineage, later), bound.is_none());
            assert_eq!(b.orphan(lineage, later).is_some(), bound.is_none());
        }
    }
    let mut b = IssuanceBook::default();
    start(&mut b, 1);
    let id = IssuanceId([1; 16]);
    let lineage = b.intent(id).unwrap().lineage;
    assert!(b.rejected(id).is_err(), "nothing was asked yet");
    b.step(id, "mint", PolicyStep::Fresh, digest).unwrap();
    assert_eq!(b.rejected(id).unwrap(), Phase::Rejected);
    assert!(!b.authority_possibly_live(lineage, now()));
}
#[test]
fn authority_confinement_lifetime_abort_and_monitor_refusals() {
    for i in 0..4 {
        let mut c = confinement();
        match i {
            0 => c.classified = false,
            1 => c.sidecar_generated_authenticators = false,
            2 => c.authority_parameters_sidecar_bound = false,
            _ => c.issuer_scope_within_operation_set = false,
        };
        assert!(c.validate().is_err());
    }
    let mut c = confinement();
    c.external_principal_in_named_set = false;
    assert_eq!(
        c.validate().unwrap_err().outcome(),
        Outcome::CeremonyRequired
    );
    let mut p = protocol();
    p.scope_confined = false;
    assert!(p.validate(true).is_err());
    p = protocol();
    p.authority_lifetime = Some(DurationMs::from_days(8));
    assert!(p.validate(true).is_err());
    p = protocol();
    p.enumerable = false;
    p.revocable_with_evidence = false;
    assert!(p.validate(false).is_err());
    p.validate(true).unwrap();
    p.idempotency = false;
    p.authority_lifetime = None;
    p.issuer_supports_expiry = false;
    assert!(p.validate(true).is_err());
    let mut b = IssuanceBook::default();
    start(&mut b, 1);
    let id = IssuanceId([1; 16]);
    assert!(
        b.step(
            id,
            "unclassified",
            PolicyStep::Fresh,
            policy().digest().unwrap()
        )
        .is_err()
    );
    assert_eq!(
        b.step(
            id,
            "mint",
            PolicyStep::RevokedOrNarrowed,
            policy().digest().unwrap()
        )
        .unwrap(),
        IssuanceAction::SealAndRevoke
    );
    assert!(b.abort_completed(id, false).is_err());
    assert_eq!(b.abort_completed(id, true).unwrap(), Phase::IssuanceAborted);
    let mut monitor = AuthorityMonitor::new(defaults::ORP_MONITOR_CADENCE, now()).unwrap();
    assert!(!monitor.due(now()));
    assert!(monitor.due(now().saturating_add(DurationMs::from_mins(5))));
    monitor.gate_created(AuthorityHandleId([1; 32]));
    assert_eq!(
        monitor
            .diff(
                &BTreeSet::from([AuthorityHandleId([1; 32]), AuthorityHandleId([2; 32])]),
                true,
                now()
            )
            .unwrap(),
        BTreeSet::from([AuthorityHandleId([2; 32])])
    );
    assert!(AuthorityMonitor::new(DurationMs::from_mins(16), now()).is_err());
}

#[test]
fn aborted_inflight_authority_stays_quarantined_and_passport_admission_is_single_instance() {
    let mut b = IssuanceBook::default();
    start(&mut b, 1);
    let id = IssuanceId([1; 16]);
    assert!(
        b.start(
            Intent {
                instance: IssuanceId([9; 16]),
                issuer: "issuer".into(),
                idempotency_key: Some("duplicate".into()),
                lineage: policy().lineage
            },
            protocol(),
            &admitted(1),
            &confinement(),
            policy().digest().unwrap(),
            now()
        )
        .is_err()
    );
    b.step(id, "mint", PolicyStep::Fresh, policy().digest().unwrap())
        .unwrap();
    assert_eq!(
        b.step(
            id,
            "mint",
            PolicyStep::RevokedOrNarrowed,
            policy().digest().unwrap()
        )
        .unwrap(),
        IssuanceAction::SealAndRevoke
    );
    b.seal_during_abort(id, vec![handle(1)], &[], now())
        .unwrap();
    assert_eq!(b.abort_completed(id, true).unwrap(), Phase::IssuanceAborted);
    assert!(b.closure_open(id, now()).unwrap());
    assert!(b.authority_possibly_live(policy().lineage, now()));
    b.confirm_revoked(AuthorityHandleId([1; 32]), true).unwrap();
    assert!(!b.closure_open(id, now()).unwrap());
}

#[test]
fn changed_policy_aborts_even_when_the_freshness_flag_is_fresh() {
    let mut book = IssuanceBook::default();
    start(&mut book, 1);
    assert_eq!(
        book.step(IssuanceId([1; 16]), "mint", PolicyStep::Fresh, [2; 32])
            .unwrap(),
        IssuanceAction::SealAndRevoke
    );
    assert!(
        book.complete(IssuanceId([1; 16]), vec![handle(1)], &[], now())
            .is_err()
    );
}

#[test]
fn af5_monitor_is_stale_after_its_bound_until_an_authenticated_diff() {
    let mut monitor = AuthorityMonitor::new(DurationMs::from_mins(5), now()).unwrap();
    let edge = now().saturating_add(DurationMs::from_mins(5));
    monitor.ensure_current(edge).unwrap();
    let late = edge.saturating_add(DurationMs::from_millis(1));
    assert_eq!(
        monitor.ensure_current(late).unwrap_err().outcome(),
        Outcome::PolicyInputStale
    );
    assert!(monitor.diff(&BTreeSet::new(), false, late).is_err());
    assert!(monitor.ensure_current(late).is_err());
    monitor.diff(&BTreeSet::new(), true, late).unwrap();
    monitor.ensure_current(late).unwrap();
}

/// An issuer takes time to answer, so a token that lives as long as it may ends later than that
/// after the start.
#[test]
fn completion_checks_actual_minted_expiry_against_the_answer() {
    let answered = now().saturating_add(DurationMs::from_secs(20));
    let bound = defaults::GATE_MINTED_AUTHORITY_LIFETIME;
    for expires in [
        None,
        Some(answered),
        Some(
            answered
                .saturating_add(bound)
                .saturating_add(DurationMs::from_millis(1)),
        ),
    ] {
        let mut book = IssuanceBook::default();
        start(&mut book, 1);
        let id = IssuanceId([1; 16]);
        book.step(id, "mint", PolicyStep::Fresh, policy().digest().unwrap())
            .unwrap();
        let mut emitted = handle(1);
        emitted.issuer_expires = expires;
        assert!(book.complete(id, vec![emitted], &[], answered).is_err());
        assert!(!book.targets_closure(AuthorityHandleId([1; 32])));
        let mut whole = handle(1);
        whole.issuer_expires = Some(answered.saturating_add(bound));
        book.complete(id, vec![whole], &[], answered).unwrap();
    }
}

/// AF5 detections join the permanent quarantine book (§7.11 closure semantics 4): the lineage
/// shows authority possibly live until every detected item is confirmed revoked; an item the
/// book already holds, from a detection or an issuance closure, is not quarantined again.
#[test]
fn af5_detections_stay_quarantined_until_each_item_is_confirmed_revoked() {
    let mut book = IssuanceBook::default();
    start(&mut book, 1);
    let lineage = LineageId::from_bytes([77; 16]);
    let detection = |n: u8| Intent {
        instance: IssuanceId([100 + n; 16]),
        issuer: "https://issuer.test".into(),
        idempotency_key: None,
        lineage,
    };
    let items = BTreeSet::from([AuthorityHandleId([1; 32]), AuthorityHandleId([2; 32])]);
    assert!(!book.authority_possibly_live(lineage, now()));
    let quarantined = book
        .quarantine_detected(
            detection(1),
            BTreeSet::from(["api-key".to_owned()]),
            &items,
            [7; 32],
            now(),
        )
        .unwrap();
    assert_eq!(quarantined, items);
    assert!(book.authority_possibly_live(lineage, now()));
    assert!(book.targets_closure(AuthorityHandleId([1; 32])));
    // The same items listed again, with one new one: only the new one is quarantined.
    let again = BTreeSet::from([AuthorityHandleId([2; 32]), AuthorityHandleId([3; 32])]);
    assert_eq!(
        book.quarantine_detected(detection(2), BTreeSet::new(), &again, [7; 32], now())
            .unwrap(),
        BTreeSet::from([AuthorityHandleId([3; 32])])
    );
    // Nothing new: no record, and no clash with a record's identifier.
    assert!(
        book.quarantine_detected(detection(2), BTreeSet::new(), &items, [7; 32], now())
            .unwrap()
            .is_empty()
    );
    for (index, item) in [1u8, 2, 3].into_iter().enumerate() {
        assert!(book.authority_possibly_live(lineage, now()), "item {index}");
        book.confirm_revoked(AuthorityHandleId([item; 32]), true)
            .unwrap();
    }
    assert!(!book.authority_possibly_live(lineage, now()));
    // A detection record's identifier is never reused.
    assert!(
        book.quarantine_detected(
            detection(1),
            BTreeSet::new(),
            &BTreeSet::from([AuthorityHandleId([4; 32])]),
            [7; 32],
            now()
        )
        .is_err()
    );
}
