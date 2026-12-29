mod common;
use common::*;
use rtk_secrets::{epoch::*, *};
use rtk_types::*;
use std::collections::BTreeSet;
fn proof(v: &VerifierState, command: [u8; 32]) -> QuorumEvidence {
    QuorumEvidence {
        epoch: v.epoch(),
        command,
        signers: BTreeSet::from([principal(1)]),
    }
}
#[test]
fn one_shot_v_authorizations_and_transition_barrier() {
    let mut v = VerifierState::new(set()).unwrap();
    let q = proof(&v, [8; 32]);
    let a = v
        .authorize(
            AuthorizationId([1; 16]),
            [8; 32],
            Some(ReleaseId([1; 16])),
            Some(&q),
        )
        .unwrap();
    v.redeem(&a, [8; 32], Some(&q)).unwrap();
    assert!(v.redeem(&a, [8; 32], Some(&q)).is_err());
    let pending = v
        .authorize(
            AuthorizationId([2; 16]),
            [9; 32],
            None,
            Some(&proof(&v, [9; 32])),
        )
        .unwrap();
    let mut next = set();
    next.id = ConfigId([2; 32]);
    let heads = StateHeads {
        leakage: [1; 32],
        revocation: [2; 32],
        policy: [3; 32],
        releases: [4; 32],
        fingerprints: [5; 32],
        quarantine: [6; 32],
    };
    let q = proof(&v, v.transition_command(&next, &heads).unwrap());
    let preview = v.preview_transition(next.clone(), heads.clone()).unwrap();
    assert_eq!(preview.committed_releases[&ReleaseId([1; 16])], [8; 32]);
    let digest = v.begin_transition(next, heads, Some(&q), true).unwrap();
    assert_eq!(digest, preview);
    assert_eq!(digest.redemptions[&a.id], Redemption::Redeemed);
    assert_eq!(digest.redemptions[&pending.id], Redemption::Expired);
    assert!(
        v.redeem(&pending, [9; 32], Some(&proof(&v, [9; 32])))
            .is_err()
    );
    v.adopt(&digest, &BTreeSet::from([principal(1)]), true)
        .unwrap();
    assert_eq!(
        v.epoch(),
        Epoch {
            config: ConfigId([2; 32]),
            counter: 0
        }
    );
    assert!(
        v.redeem(&pending, [9; 32], Some(&proof(&v, [9; 32])))
            .is_err()
    );
    assert_eq!(
        v.authorize(AuthorizationId([4; 16]), [7; 32], None, None)
            .unwrap_err()
            .outcome(),
        Outcome::SecretBudgetUnreachable
    );
    assert!(
        v.authorize(
            AuthorizationId([5; 16]),
            [8; 32],
            Some(ReleaseId([1; 16])),
            Some(&proof(&v, [8; 32]))
        )
        .is_err(),
        "the successor cannot issue a fresh authorization for a consumed release"
    );
    v.observe_conflicting_anchor();
    assert!(
        v.authorize(
            AuthorizationId([4; 16]),
            [7; 32],
            None,
            Some(&proof(&v, [7; 32]))
        )
        .is_err()
    );
}
#[test]
fn leases_fencing_rollback_and_counter_rebinding() {
    let epoch = Epoch {
        config: ConfigId([1; 32]),
        counter: 1,
    };
    let lease = EpochLease {
        start: epoch,
        ttl_epochs: 2,
        wall_expires: Some(Timestamp::from_millis(10)),
    };
    lease.validate(epoch, None).unwrap();
    assert!(
        lease
            .validate(
                Epoch {
                    counter: 3,
                    ..epoch
                },
                None
            )
            .is_err()
    );
    assert!(
        lease
            .validate(epoch, Some(Timestamp::from_millis(10)))
            .is_err()
    );
    let head = AnchoredHead {
        epoch,
        sequence: Seq(1),
        digest: [2; 32],
        fencing: 1,
    };
    let mut guard = AnchorGuard::new(head.clone());
    assert!(guard.takeover(1, 2, false).is_err());
    guard.takeover(1, 2, true).unwrap();
    assert_eq!(
        guard.require_fence(1).unwrap_err().outcome(),
        Outcome::Fenced
    );
    let mut old = head;
    old.sequence = Seq(0);
    assert!(guard.verify_restore(&old).is_err());
    assert!(guard.require_fence(2).is_err());
    let e = HardwareCounterEvidence {
        identity: CounterId([1; 32]),
        value: 4,
        pinned_vendor_attestation: true,
        identity_witnessed: true,
        operator_cannot_reset_or_reissue: true,
    };
    let mut binding = CounterBinding::bind(e.clone()).unwrap();
    let next = HardwareCounterEvidence {
        identity: CounterId([2; 32]),
        value: 0,
        ..e.clone()
    };
    assert!(binding.observe(next.clone()).is_err());
    assert!(binding.rebind(next.clone(), false, None).is_err());
    binding.rebind(next, true, None).unwrap();
    assert!(!binding.history_verified());
    assert!(matches!(
        operator_guarantee(&VerifierState::new(set()).unwrap(), None, None),
        OperatorGuarantee::Unavailable(_)
    ));

    assert_eq!(
        operator_guarantee(&VerifierState::new(set()).unwrap(), None, Some(&e)),
        OperatorGuarantee::Available
    );
}

#[test]
fn release_less_authorizations_are_one_shot() {
    let mut v = VerifierState::new(set()).unwrap();
    let q = proof(&v, [3; 32]);
    let a = v
        .authorize(AuthorizationId([1; 16]), q.command, None, Some(&q))
        .unwrap();
    v.redeem(&a, q.command, Some(&q)).unwrap();
    let mut restored: VerifierState =
        rtk_codec::from_slice(&rtk_codec::to_vec(&v).unwrap()).unwrap();
    assert!(restored.redeem(&a, q.command, Some(&q)).is_err());
}

#[test]
fn verifier_membership_majority_counter_and_fence_checks_are_not_optional() {
    let independent = BTreeSet::from([principal(1), principal(2), principal(3)]);
    let mut config = VerifierSet {
        id: ConfigId([1; 32]),
        members: independent.clone(),
        independent,
        threshold: 1,
        bootstrap: false,
    };
    assert!(VerifierState::new(config.clone()).is_err());
    config.threshold = 2;
    let mut v = VerifierState::new(config).unwrap();
    let mut q = QuorumEvidence {
        epoch: v.epoch(),
        command: [1; 32],
        signers: BTreeSet::from([principal(1), principal(4)]),
    };
    assert!(
        v.authorize(AuthorizationId([1; 16]), q.command, None, Some(&q))
            .is_err()
    );
    q.signers = BTreeSet::from([principal(1), principal(2)]);
    v.authorize(AuthorizationId([1; 16]), q.command, None, Some(&q))
        .unwrap();
    let counter = HardwareCounterEvidence {
        identity: CounterId([1; 32]),
        value: 4,
        pinned_vendor_attestation: true,
        identity_witnessed: true,
        operator_cannot_reset_or_reissue: true,
    };
    let mut binding = CounterBinding::bind(counter.clone()).unwrap();
    assert!(
        binding
            .observe(HardwareCounterEvidence {
                value: 3,
                ..counter.clone()
            })
            .is_err()
    );
    binding.observe(counter).unwrap();
    let mut guard = AnchorGuard::new(AnchoredHead {
        epoch: v.epoch(),
        sequence: Seq(1),
        digest: [1; 32],
        fencing: 5,
    });
    for token in [4, 5] {
        assert_eq!(
            guard.takeover(5, token, true).unwrap_err().outcome(),
            Outcome::Fenced
        );
    }
    guard.require_fence(5).unwrap();
    guard.takeover(5, 6, true).unwrap();
    guard.require_fence(6).unwrap();
}

#[test]
fn operator_label_counts_only_actual_current_independent_cosigners() {
    let members = BTreeSet::from([principal(1), principal(2), principal(3)]);
    let mut v = VerifierState::new(VerifierSet {
        id: ConfigId([1; 32]),
        members: members.clone(),
        independent: members,
        threshold: 2,
        bootstrap: false,
    })
    .unwrap();
    assert!(
        matches!(operator_guarantee(&v,None,None),OperatorGuarantee::Unavailable(reason) if !reason.contains("bootstrap"))
    );
    let mut q = QuorumEvidence {
        epoch: v.epoch(),
        command: [1; 32],
        signers: BTreeSet::from([principal(1), principal(2)]),
    };
    assert_eq!(
        operator_guarantee(&v, Some(&q), None),
        OperatorGuarantee::Available
    );
    q.signers = BTreeSet::from([principal(1), principal(9)]);
    assert!(matches!(
        operator_guarantee(&v, Some(&q), None),
        OperatorGuarantee::Unavailable(_)
    ));
    q.signers = BTreeSet::from([principal(1)]);
    assert!(matches!(
        operator_guarantee(&v, Some(&q), None),
        OperatorGuarantee::Unavailable(_)
    ));
    q.signers = BTreeSet::from([principal(1), principal(2)]);
    q.epoch.counter += 1;
    assert!(matches!(
        operator_guarantee(&v, Some(&q), None),
        OperatorGuarantee::Unavailable(_)
    ));
    q.epoch = v.epoch();
    v.observe_conflicting_anchor();
    assert!(matches!(
        operator_guarantee(&v, Some(&q), None),
        OperatorGuarantee::Unavailable(_)
    ));
}

#[test]
fn anchored_commit_rejects_a_fenced_out_custodian_without_redeeming_authorization() {
    let mut v = VerifierState::new(set()).unwrap();
    let mut anchor = AnchorGuard::new(AnchoredHead {
        epoch: v.epoch(),
        sequence: Seq(0),
        digest: [0; 32],
        fencing: 1,
    });
    anchor.takeover(1, 2, true).unwrap();
    let before = anchor.head().clone();
    let digest = [3; 32];
    let command = anchor.commit_command(digest, v.epoch()).unwrap();
    let proof = QuorumEvidence {
        epoch: v.epoch(),
        command,
        signers: BTreeSet::from([principal(1)]),
    };
    let release = v
        .authorize(
            AuthorizationId([2; 16]),
            command,
            Some(ReleaseId([3; 16])),
            Some(&proof),
        )
        .unwrap();
    assert_eq!(
        anchor
            .commit(2, digest, &mut v, &release, Some(&proof))
            .unwrap_err()
            .outcome(),
        Outcome::EpochStale
    );
    assert_eq!(anchor.head(), &before);
    v.redeem(&release, command, Some(&proof)).unwrap();
    let auth = v
        .authorize(AuthorizationId([1; 16]), command, None, Some(&proof))
        .unwrap();
    assert_eq!(
        anchor
            .commit(1, digest, &mut v, &auth, Some(&proof))
            .unwrap_err()
            .outcome(),
        Outcome::Fenced
    );
    assert_eq!(anchor.head(), &before);
    anchor
        .commit(2, digest, &mut v, &auth, Some(&proof))
        .unwrap();
    assert_eq!(anchor.head().digest, digest);
    assert_eq!(anchor.head().sequence, Seq(1));
    assert_eq!(anchor.head().fencing, 2);
}

#[test]
fn every_staged_ledger_transition_is_bound_to_online_v_and_the_current_head() {
    use rtk_secrets::ledger::*;
    use std::collections::BTreeMap;
    let mut v = VerifierState::new(set()).unwrap();
    let mut anchor = AnchorGuard::new(AnchoredHead {
        epoch: v.epoch(),
        sequence: Seq(0),
        digest: [0; 32],
        fencing: 1,
    });
    let mut committed = ledger();
    for n in 1..=5 {
        let mut staged = committed.clone();
        match n {
            1 => {
                staged
                    .reserve(
                        ReleaseId([1; 16]),
                        SliceId([1; 16]),
                        CustodianId([1; 32]),
                        Charge::bits(1).unwrap(),
                    )
                    .unwrap();
            }
            2 => staged.consume(ReleaseId([1; 16])).unwrap(),
            3 => staged
                .transfer(
                    SliceId([1; 16]),
                    CustodianId([1; 32]),
                    SliceId([2; 16]),
                    CustodianId([2; 32]),
                    12,
                )
                .unwrap(),
            4 => staged.revise_entropy_down(110).unwrap(),
            _ => staged
                .reconcile_slices(&BTreeMap::from([
                    (SliceId([1; 16]), 18),
                    (SliceId([2; 16]), 12),
                ]))
                .unwrap(),
        }
        let bytes = rtk_codec::to_vec(&staged).unwrap();
        anchor_snapshot(&mut anchor, &mut v, &bytes, n);
        committed = rtk_codec::from_slice(&bytes).unwrap();
        assert_eq!(
            anchor.head().digest,
            rtk_crypto::sha256(&rtk_codec::to_vec(&committed).unwrap())
        );
    }
    assert_eq!(committed.spent_bits(), 1.0);
    assert_eq!(committed.cap(), 30);
    assert_eq!(committed.status(), LedgerStatus::Active);
}

#[test]
fn a_partial_online_quorum_is_unreachable_and_does_not_consume_the_authorization() {
    let members = BTreeSet::from([principal(1), principal(2), principal(3)]);
    let mut v = VerifierState::new(VerifierSet {
        id: ConfigId([7; 32]),
        members: members.clone(),
        independent: members,
        threshold: 2,
        bootstrap: false,
    })
    .unwrap();
    let command = [8; 32];
    let id = AuthorizationId([7; 16]);
    let mut proof = QuorumEvidence {
        epoch: v.epoch(),
        command,
        signers: BTreeSet::from([principal(1)]),
    };
    assert_eq!(
        v.authorize(id, command, None, Some(&proof))
            .unwrap_err()
            .outcome(),
        Outcome::SecretBudgetUnreachable
    );
    proof.signers.insert(principal(2));
    let authorization = v.authorize(id, command, None, Some(&proof)).unwrap();
    v.redeem(&authorization, command, Some(&proof)).unwrap();
}
