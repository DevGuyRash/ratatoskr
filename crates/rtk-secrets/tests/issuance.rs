mod common;
use common::*;
use rtk_secrets::{budget::*, issuance::*, machine::*, *};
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
    }
}
fn confinement() -> AuthorityConfinement {
    AuthorityConfinement {
        classified: true,
        sidecar_generated_authenticators: true,
        authority_parameters_sidecar_bound: true,
        external_principal_in_named_set: true,
        human_ceremony: false,
        issuer_scope_within_operation_set: true,
    }
}
fn admitted(n: u8) -> AdmittedUse {
    AdmittedUse {
        handle: policy().handle,
        lineage: policy().lineage,
        policy_digest: [1; 32],
        class: UseClass::Mediated(MraClass::Mra3),
        charged: true,
        count: SpendStamp::Uncounted,
        credential: CredentialAction::UseAtGate,
        reveal_equivalent: false,
        write_residual: false,
        release: ReleaseId([n; 16]),
    }
}
fn start(book: &mut IssuanceBook, n: u8) {
    book.start(
        Intent {
            instance: IssuanceId([n; 16]),
            issuer: "issuer".into(),
            idempotency_key: Some(format!("instance-{n}")),
            lineage: LineageId::from_bytes([1; 16]),
        },
        protocol(),
        &admitted(n),
        &confinement(),
        [1; 32],
        now(),
    )
    .unwrap();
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
        b.step(id, "mint", PolicyStep::CacheExpired, [1; 32])
            .unwrap(),
        IssuanceAction::RevalidatePolicy
    );
    assert_eq!(
        b.step(id, "mint", PolicyStep::Fresh, [1; 32]).unwrap(),
        IssuanceAction::Execute("mint".into())
    );
    b.unknown_outcome(id).unwrap();
    assert_eq!(
        b.step(id, "mint", PolicyStep::Fresh, [1; 32]).unwrap(),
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
    b.step(second, "mint", PolicyStep::Fresh, [1; 32]).unwrap();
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
        b.step(id, "unclassified", PolicyStep::Fresh, [1; 32])
            .is_err()
    );
    assert_eq!(
        b.step(id, "mint", PolicyStep::RevokedOrNarrowed, [1; 32])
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
            [1; 32],
            now()
        )
        .is_err()
    );
    b.step(id, "mint", PolicyStep::Fresh, [1; 32]).unwrap();
    assert_eq!(
        b.step(id, "mint", PolicyStep::RevokedOrNarrowed, [1; 32])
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
