mod common;
use common::*;
use rtk_delivery::*;
use rtk_proto::BrokerId;
use rtk_types::*;
use std::collections::{BTreeMap, BTreeSet};
fn setup() -> (SuccessionStatement, Vec<SuccessionVote>, SuccessionPolicy) {
    let statement = SuccessionStatement {
        selection: None,
        space: s(1),
        new_broker: BrokerId([2; 32]),
        generation: Generation(2),
        anchor: Anchor {
            seq: Seq(7),
            hash: [7; 32],
        },
    };
    let mut devices = BTreeMap::new();
    let mut votes = Vec::new();
    for i in 1..=3 {
        let key = signer(i as u64);
        devices.insert(
            d(i),
            SuccessionSigner {
                principal: p(i),
                key: key.verifying_key(),
                verified_anchor: statement.anchor,
            },
        );
        votes.push(
            rtk_proto::Signed::sign(
                rtk_delivery::BindingVote {
                    retirement: None,
                    device: d(i),
                    decision: statement.clone(),
                },
                &key,
            )
            .unwrap(),
        );
    }
    let policy = SuccessionPolicy {
        space: s(1),
        generation: Generation(1),
        eligible_brokers: BTreeSet::from([BrokerId([2; 32])]),
        quorum: SuccessionQuorum::Admins {
            principals: BTreeSet::from([p(1), p(2), p(3)]),
            k: 2,
        },
        devices,
        released_by: BTreeSet::new(),
    };
    (statement, votes, policy)
}
#[test]
fn succession_verifies_signatures_quorum_broker_generation_and_common_anchor() {
    let (statement, votes, policy) = setup();
    verify_succession(&statement, &votes, &policy).unwrap();
    let mut noisy = votes.clone();
    let mut unknown = votes[0].clone();
    unknown.statement.device = d(99);
    noisy.push(unknown);
    verify_succession(&statement, &noisy, &policy).unwrap();
    assert!(verify_succession(&statement, &votes[..1], &policy).is_err());
    let mut view = SequencerView::new(s(1), Generation(1), BrokerId([1; 32]));
    view.succeed(&statement, &votes, &policy).unwrap();
    assert!(!view.accepts(BrokerId([1; 32]), Generation(2)));
    assert!(!view.accepts(BrokerId([2; 32]), Generation(1)));
    for i in 0..5 {
        let mut policy = policy.clone();
        match i {
            0 => policy.eligible_brokers.clear(),
            1 => {
                policy.quorum = SuccessionQuorum::Admins {
                    principals: BTreeSet::from([p(1), p(2), p(3)]),
                    k: 1,
                }
            }
            2 => policy.generation = Generation(0),
            3 => policy.devices.get_mut(&d(1)).unwrap().verified_anchor.hash = [0; 32],
            _ => policy.devices.get_mut(&d(1)).unwrap().key = signer(99).verifying_key(),
        };
        if i >= 3 {
            verify_succession(&statement, &votes, &policy).unwrap();
        } else {
            assert!(verify_succession(&statement, &votes, &policy).is_err());
        }
    }
}
#[test]
fn direct_and_bridged_pair_quorums_exclude_bridge_alone() {
    let (statement, votes, mut policy) = setup();
    policy.quorum = SuccessionQuorum::Direct {
        first: p(1),
        second: p(2),
    };
    assert!(verify_succession(&statement, &votes[..1], &policy).is_err());
    verify_succession(&statement, &votes[..2], &policy).unwrap();
    policy.quorum = SuccessionQuorum::Bridged {
        counterpart: p(1),
        represented: Some(p(2)),
        bridge: p(3),
    };
    assert!(verify_succession(&statement, &votes[2..], &policy).is_err());
    verify_succession(&statement, &votes[..2], &policy).unwrap();
    assert!(verify_succession(&statement, &votes[..1], &policy).is_err());
    assert!(verify_succession(&statement, &votes[1..], &policy).is_err());

    policy.quorum = SuccessionQuorum::Bridged {
        counterpart: p(1),
        represented: None,
        bridge: p(3),
    };
    verify_succession(&statement, &votes[..1], &policy).unwrap();
    assert!(verify_succession(&statement, &votes[2..], &policy).is_err());

    // No two of the three roles may collapse to the same voter, even
    // when every available device signed the same checkpoint.
    for (counterpart, represented) in [(1, 1), (1, 3), (3, 2)] {
        policy.quorum = SuccessionQuorum::Bridged {
            counterpart: p(counterpart),
            represented: Some(p(represented)),
            bridge: p(3),
        };
        assert_eq!(
            verify_succession(&statement, &votes, &policy)
                .unwrap_err()
                .outcome(),
            Outcome::PolicyDenied
        );
    }
}
#[test]
fn post_anchor_and_equivocation_decisions_preserve_evidence_and_stop_minority() {
    let anchor = Anchor {
        seq: Seq(5),
        hash: [5; 32],
    };
    assert_eq!(
        reconcile_after_anchor(Seq(4), anchor, Some(EffectClass::E3), false, false),
        AnchorReconciliation::Retain
    );
    assert_eq!(
        reconcile_after_anchor(Seq(6), anchor, None, true, false),
        AnchorReconciliation::RecomputeRegister
    );
    assert_eq!(
        reconcile_after_anchor(Seq(6), anchor, Some(EffectClass::E1), false, false),
        AnchorReconciliation::RevalidateE1
    );
    assert_eq!(
        reconcile_after_anchor(Seq(6), anchor, Some(EffectClass::E2), false, false),
        AnchorReconciliation::ReconcileE2
    );
    assert_eq!(
        reconcile_after_anchor(Seq(6), anchor, None, true, true),
        AnchorReconciliation::OutcomeUnknownE3
    );
    let mut e = EquivocationDetector::default();
    assert_eq!(
        e.observe(Generation(1), Seq(6), [1; 32]),
        EquivocationResult::Consistent
    );
    assert_eq!(
        e.observe(Generation(1), Seq(6), [2; 32]),
        EquivocationResult::Contradicted
    );
    assert!(e.evidence().is_some());
    assert_eq!(
        e.observe(Generation(1), Seq(7), [3; 32]),
        EquivocationResult::Contradicted
    );
}
#[test]
fn succession_wire_roundtrip_and_bound() {
    let (_, votes, _) = setup();
    let bytes = rtk_codec::to_vec(&votes).unwrap();
    assert_eq!(
        rtk_codec::to_vec(&decode_succession(&bytes).unwrap()).unwrap(),
        bytes
    );
    assert!(decode_succession(&vec![0; 65537]).is_err());
}

#[test]
fn endpoints_reject_lower_generation_stamps_after_verified_succession() {
    let (statement, votes, policy) = setup();
    let mut view = SequencerView::new(s(1), Generation(1), BrokerId([1; 32]));
    view.succeed(&statement, &votes, &policy).unwrap();
    let accepted = SequenceStamp {
        generation: view.generation(),
        seq: Seq(8),
    };
    assert!(valid_stamp(
        Some(SequenceStamp {
            generation: Generation(1),
            seq: Seq(10)
        }),
        accepted,
        view.anchor()
    ));
    // A high sequence number cannot revive the deposed sequencer after an anchor rewind.
    for seq in [Seq(1), Seq(9), Seq(u64::MAX)] {
        let stale = SequenceStamp {
            generation: Generation(1),
            seq,
        };
        assert_eq!(
            accept_generation(view.generation(), stale.generation)
                .unwrap_err()
                .outcome()
                .to_string(),
            "fenced"
        );
        assert!(!valid_stamp(Some(accepted), stale, view.anchor()));
        assert!(!view.accepts(BrokerId([1; 32]), stale.generation));
    }
    accept_generation(view.generation(), Generation(2)).unwrap();
    assert!(valid_stamp(
        Some(accepted),
        SequenceStamp {
            generation: Generation(2),
            seq: Seq(9)
        },
        view.anchor()
    ));
}
proptest::proptest! {
 #[test]
 fn succession_decoder_is_bounded_and_canonical(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(),0..4096)) {
  if let Ok(v)=decode_succession(&bytes){proptest::prop_assert_eq!(rtk_codec::to_vec(&v).unwrap(),bytes);}
 }
}

#[test]
fn sequencer_rewinds_dedup_and_schedule_to_the_verified_anchor() {
    let (statement, votes, policy) = setup();
    let mut seq = Sequencer::new(s(1), Generation(1), d(1), SequencerConfig::default());
    seq.set_quorum(QuorumStatus::Established);
    for n in 1..=10 {
        let request = SendRequest {
            sender_device: d(1),
            space: s(1),
            request: r(n as u8),
            idempotency_key: rtk_proto::IdempotencyKey([n as u8; 16]),
            generation: Generation(1),
            holder: d(1),
            header_digest: m(n).header_digest,
        };
        let proposal = seq.accept(t(n), request.clone()).unwrap();
        seq.commit(request, &proposal).unwrap();
    }
    let mut view = SequencerView::new(s(1), Generation(1), BrokerId([1; 32]));
    view.succeed(&statement, &votes, &policy).unwrap();
    seq.reconcile_succession(&view, d(2)).unwrap();
    assert_eq!(seq.next_seq(), Seq(8));
    assert_eq!(seq.scheduled().count(), 7);
    assert!(valid_stamp(
        Some(SequenceStamp {
            generation: Generation(1),
            seq: Seq(10)
        }),
        SequenceStamp {
            generation: Generation(2),
            seq: Seq(8)
        },
        Some(statement.anchor)
    ));
    seq.set_quorum(QuorumStatus::Lost);
    assert_eq!(
        seq.accept(
            t(11),
            SendRequest {
                sender_device: d(1),
                space: s(1),
                request: r(11),
                idempotency_key: rtk_proto::IdempotencyKey([11; 16]),
                generation: Generation(2),
                holder: d(2),
                header_digest: m(11).header_digest
            }
        )
        .unwrap_err()
        .outcome(),
        Outcome::Fenced
    );
}
