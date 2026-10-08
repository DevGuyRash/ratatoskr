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
    let digest = v.begin_transition(next, heads, Some(&q), true).unwrap();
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
        operator_guarantee(0, 0, None),
        OperatorGuarantee::Unavailable(_)
    ));
    assert_eq!(operator_guarantee(2, 3, None), OperatorGuarantee::Available);
    assert_eq!(
        operator_guarantee(0, 0, Some(&e)),
        OperatorGuarantee::Available
    );
}
