//! PRD §3.5/§7.10: imported history cannot impersonate a reconciler or remove a known mark.
use rtk_labels::{
    LabelHistory,
    labels::{ExposureMark, ExposureRecord, HistoryRecord, Position},
};
use rtk_types::{Generation, Timestamp};
use serde::Serialize;
// Construct the public RCE input at this trust boundary, including a forged peer retraction.
#[derive(Serialize)]
struct Snapshot {
    ranges: Vec<HistoryRecord>,
    exposures: Vec<ExposureRecord>,
    last_advance: Option<(Position, Generation, Timestamp)>,
    regain_after_epoch: Option<rtk_labels::Epoch>,
}
fn history(exposures: Vec<ExposureRecord>) -> LabelHistory {
    rtk_codec::from_slice(
        &rtk_codec::to_vec(&Snapshot {
            ranges: vec![],
            exposures,
            last_advance: None,
            regain_after_epoch: None,
        })
        .unwrap(),
    )
    .unwrap()
}
proptest::proptest! {
    #[test]
    fn a_peers_snapshot_cannot_retract_a_known_exposure(id in proptest::array::uniform16(proptest::num::u8::ANY), at in 0u64..100_000) {
        let ledger=rtk_proto::LedgerId(id);
        let mark=ExposureRecord::Mark(ExposureMark{ledger,path:rtk_proto::DisclosurePath::Webhook,object:rtk_proto::DisclosedObject::Space,time:Timestamp::from_millis(at),possible:true});
        let local=history(vec![mark.clone()]);
        let claim=ExposureRecord::ConfirmedNotOccurred{ledger,at:Timestamp::from_millis(at.saturating_add(1))};
        let peer=history(vec![mark.clone(),claim.clone()]);
        let merged=local.merge_declared_snapshot(&peer).unwrap();
        proptest::prop_assert_eq!(merged.exposures(),std::slice::from_ref(&mark));
        let verified=history(vec![mark,claim]);
        let retained=verified.merge_declared_snapshot(&LabelHistory::new()).unwrap();
        proptest::prop_assert_eq!(retained.exposures(),verified.exposures());
    }
}

#[test]
fn a_peer_cannot_regress_observed_positions_or_discharge_an_epoch_barrier() {
    use rtk_labels::inventory::{Destination, DestinationId, DestinationKind, Placement};
    use rtk_labels::labels::{AdmissionPolicy, KtStatus, LabelInputs};
    use rtk_types::{DurationMs, HasOutcome, Outcome, Seq};
    let mut input = LabelInputs {
        broker_readable: false,
        admission: AdmissionPolicy::HostIndependent,
        join_links: vec![],
        roster: vec![],
        plaintext_services: vec![],
        host_parties: Default::default(),
        standing_host_readable_paths: vec![],
        host_readable_exports_enabled: false,
        kt: KtStatus {
            head_at: Some(Timestamp::UNIX_EPOCH),
            max_staleness: DurationMs::from_hours(1),
            required_witnesses: 2,
            independent_witnesses: 2,
        },
        release_trust_independent: true,
        member_embedded_sequencer: false,
        operator: Default::default(),
        violated_bounds: Default::default(),
        profile: Default::default(),
    };
    let epoch = rtk_labels::Epoch(0);
    let mut local = LabelHistory::new();
    for sequence in 1..=3 {
        input.plaintext_services = if sequence == 2 {
            vec![Destination {
                id: DestinationId([1; 16]),
                name: "undeclared gateway".into(),
                kind: DestinationKind::Gateway,
                placement: Placement::Service {
                    operator: None,
                    infrastructure: None,
                },
            }]
        } else {
            vec![]
        };
        local
            .advance(
                Position {
                    epoch,
                    seq: Seq(sequence),
                },
                Generation(1),
                &input,
                Timestamp::from_millis(sequence),
            )
            .unwrap();
    }
    assert!(local.awaiting_epoch(epoch));
    let snapshot = |position, generation, at| {
        rtk_codec::from_slice::<LabelHistory>(
            &rtk_codec::to_vec(&Snapshot {
                ranges: local.ranges().to_vec(),
                exposures: local.exposures().to_vec(),
                last_advance: Some((position, generation, at)),
                regain_after_epoch: None,
            })
            .unwrap(),
        )
        .unwrap()
    };
    let position = local.current_position().unwrap();
    let peer = snapshot(position, Generation(1), Timestamp::from_millis(3));
    assert!(
        local
            .merge_declared_snapshot(&peer)
            .unwrap()
            .awaiting_epoch(epoch),
        "only an observed MLS epoch discharges the barrier"
    );
    for (position, generation, at) in [
        (
            Position { epoch, seq: Seq(2) },
            Generation(1),
            Timestamp::from_millis(3),
        ),
        (position, Generation(0), Timestamp::from_millis(3)),
    ] {
        assert_eq!(
            local
                .merge_declared_snapshot(&snapshot(position, generation, at))
                .unwrap_err()
                .outcome(),
            Outcome::Fenced
        );
    }
}

fn sealed_input() -> rtk_labels::LabelInputs {
    use rtk_labels::labels::{AdmissionPolicy, KtStatus, LabelInputs};
    use rtk_types::DurationMs;
    LabelInputs {
        broker_readable: false,
        admission: AdmissionPolicy::HostIndependent,
        join_links: vec![],
        roster: vec![],
        plaintext_services: vec![],
        host_parties: Default::default(),
        standing_host_readable_paths: vec![],
        host_readable_exports_enabled: false,
        kt: KtStatus {
            head_at: Some(Timestamp::UNIX_EPOCH),
            max_staleness: DurationMs::from_hours(1),
            required_witnesses: 2,
            independent_witnesses: 2,
        },
        release_trust_independent: true,
        member_embedded_sequencer: false,
        operator: Default::default(),
        violated_bounds: Default::default(),
        profile: Default::default(),
    }
}

/// PRD §3.5: imported, coalesced ranges must still cover content beyond the local cursor.
#[test]
fn a_peers_coalesced_range_continues_after_the_known_local_prefix() {
    use rtk_types::{ConfidentialityLabel, Seq};
    let input = sealed_input();
    let mut local = LabelHistory::new();
    for (epoch, seq, generation) in [(0, 1, 1), (1, 3, 2)] {
        local
            .advance(
                Position {
                    epoch: rtk_labels::Epoch(epoch),
                    seq: Seq(seq),
                },
                Generation(generation),
                &input,
                Timestamp::from_millis(seq),
            )
            .unwrap();
    }
    let known = local.ranges().to_vec();
    let mut peer = LabelHistory::new();
    let mut weaker = input.clone();
    weaker.release_trust_independent = false;
    for (epoch, seq, generation) in [(0, 1, 1), (2, 5, 3)] {
        peer.advance(
            Position {
                epoch: rtk_labels::Epoch(epoch),
                seq: Seq(seq),
            },
            Generation(generation),
            &weaker,
            Timestamp::from_millis(seq),
        )
        .unwrap();
    }
    peer.advance(
        Position {
            epoch: rtk_labels::Epoch(2),
            seq: Seq(6),
        },
        Generation(3),
        &input,
        Timestamp::from_millis(6),
    )
    .unwrap();
    let merged = local.merge_declared_snapshot(&peer).unwrap();
    assert!(merged.ranges().starts_with(&known));
    let continuation = &merged.ranges()[known.len()];
    assert_eq!(continuation.from.seq, Seq(4));
    assert_eq!(continuation.decision.label, ConfidentialityLabel::Sealed);
    assert_eq!(continuation.at, Timestamp::from_millis(3));
    assert_eq!(merged.ranges().last().unwrap().from.seq, Seq(6));
    assert_eq!(merged.current_position().unwrap().seq, Seq(6));
    // A later sequence cannot carry an epoch or generation below our observed checkpoint.
    for (epoch, generation) in [(0, 3), (2, 1)] {
        let mut ranges = peer.ranges().to_vec();
        let future = ranges.last_mut().unwrap();
        future.from.epoch = rtk_labels::Epoch(epoch);
        future.generation = Generation(generation);
        let invalid: LabelHistory = rtk_codec::from_slice(
            &rtk_codec::to_vec(&Snapshot {
                ranges,
                exposures: vec![],
                last_advance: Some((
                    peer.current_position().unwrap(),
                    Generation(3),
                    Timestamp::from_millis(6),
                )),
                regain_after_epoch: None,
            })
            .unwrap(),
        )
        .unwrap();
        use rtk_types::HasOutcome;
        assert_eq!(
            local
                .merge_declared_snapshot(&invalid)
                .unwrap_err()
                .outcome(),
            rtk_types::Outcome::Fenced
        );
    }
}

/// PRD §7.2: the history shows which profile each range used, and a later one improves nothing
/// that was encrypted before.
#[test]
fn a_change_of_the_profile_starts_a_range_that_names_it() {
    use rtk_types::CryptoProfile;
    let position = |epoch, seq| Position {
        epoch: rtk_labels::Epoch(epoch),
        seq: rtk_types::Seq(seq),
    };
    let mut input = sealed_input();
    let mut history = LabelHistory::new();
    let advance = |history: &mut LabelHistory, input: &_, epoch, seq| {
        history
            .advance(
                position(epoch, seq),
                Generation(seq),
                input,
                Timestamp::from_millis(seq),
            )
            .unwrap();
    };
    advance(&mut history, &input, 1, 1);
    assert!(history.render_profiles().starts_with(
        "Encryption profile: `standard`. It protects against the computers of today."
    ));
    input.profile = CryptoProfile::LongTermConfidential;
    advance(&mut history, &input, 5, 2);
    let profiles: Vec<_> = history.ranges().iter().map(|range| range.profile).collect();
    assert_eq!(
        profiles,
        [CryptoProfile::Standard, CryptoProfile::LongTermConfidential]
    );
    assert!(history.render_profiles().starts_with(
        "Encryption profile in epochs 1 to 4: `standard`. Encryption profile since epoch 5: `long-term-confidential`."
    ));
}
