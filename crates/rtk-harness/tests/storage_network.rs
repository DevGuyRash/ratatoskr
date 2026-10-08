use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_env::ManualClock;
use rtk_harness::{network::*, store::*};
use rtk_proto::*;
use rtk_store::{JournalKind, RestoreDecision, SequencerLease};
use rtk_types::*;
fn lease() -> SequencerLease {
    SequencerLease::new(Generation(1), BrokerId([7; 32]))
}
fn d(n: u8) -> DeviceId {
    DeviceId::from_bytes([n; 16])
}
fn scopes() -> (Scope, Scope) {
    (
        Scope::Principal(PrincipalId::from_bytes([1; 16])),
        Scope::Space(SpaceId::from_bytes([1; 16])),
    )
}
fn revocation() -> AuthorityEvent {
    AuthorityEvent::Revocation {
        id: RevocationId([2; 16]),
        target: RevocationTarget::Principal(PrincipalId::from_bytes([1; 16])),
        compromised_since: None,
        at: Timestamp::from_millis(1),
    }
}
#[test]
fn every_journal_crash_replays_only_committed_revocations() {
    for model in StoreModel::ALL {
        for fault in [
            CommitFault::BeforeAppend,
            CommitFault::AfterAppend,
            CommitFault::DuringApply,
            CommitFault::AfterApply,
        ] {
            let (authority, evidence) = scopes();
            let mut store = MemoryStore::new(model, authority, evidence, lease(), d(1));
            assert!(
                store
                    .commit_authority(lease(), &revocation(), fault)
                    .is_err()
            );
            assert!(!store.serving());
            let committed = fault != CommitFault::BeforeAppend;
            assert_eq!(
                store.journal(JournalKind::Authority).entries.len(),
                usize::from(committed)
            );
            let input = store.restore_input(vec![], None, None, Timestamp::UNIX_EPOCH);
            assert_eq!(store.restart(&input).unwrap(), RestoreDecision::Serve);
            assert_eq!(store.revocations().unwrap().len(), usize::from(committed));
            store
                .commit_authority(lease(), &revocation(), CommitFault::None)
                .unwrap();
            store
                .commit_authority(lease(), &revocation(), CommitFault::None)
                .unwrap();
            assert_eq!(store.revocations().unwrap(), vec![RevocationId([2; 16])]);
        }
    }
}
#[test]
fn restore_refuses_unavailable_truncated_gapped_and_local_journals() {
    for model in StoreModel::ALL {
        let (authority, evidence) = scopes();
        let mut store = MemoryStore::new(model, authority, evidence, lease(), d(1));
        let backup = store.backup();
        let head = store
            .commit_authority(lease(), &revocation(), CommitFault::None)
            .unwrap();
        let full = store.journal(JournalKind::Authority).clone();
        for problem in 0..4 {
            store.load_backup(&backup);
            let mut image = full.clone();
            match problem {
                0 => image.available = false,
                1 => {
                    image.entries.clear();
                    image.head = JournalHead::genesis(authority);
                }
                2 => image.entries.clear(),
                _ => image.qualification = rtk_store::Qualification::LocalOnly,
            }
            store.set_journal(JournalKind::Authority, image).unwrap();
            let input = store.restore_input(vec![], Some(head), None, Timestamp::UNIX_EPOCH);
            assert!(matches!(
                store.restart(&input).unwrap(),
                RestoreDecision::FailClosed { .. }
            ));
            assert!(!store.serving());
            assert!(
                store
                    .commit_authority(lease(), &revocation(), CommitFault::None)
                    .is_err()
            );
        }
    }
}
#[test]
fn evidence_gap_includes_open_claim_before_witness_and_no_e1() {
    let (a, e) = scopes();
    let key = SigningKey::generate(&mut SeededRng::from_u64(1), KeyClass::Device);
    let mut input = RestoreInput {
        authority: JournalImage::empty(a, lease()),
        evidence: JournalImage::empty(e, lease()),
        authority_applied: 0,
        evidence_applied: 0,
        authority_witness: None,
        evidence_witness: None,
        claims: vec![],
        witnessed_at: Timestamp::from_millis(100),
    };
    input.evidence.available = false;
    for (n, class, closed) in [
        (1, EffectClass::E1, None),
        (2, EffectClass::E2, None),
        (3, EffectClass::E3, Some(Timestamp::from_millis(99))),
        (4, EffectClass::E3, Some(Timestamp::from_millis(101))),
    ] {
        input.claims.push(rtk_store::SeqClaim {
            request: RequestId::from_bytes([n; 16]),
            generation: Generation(1),
            executor: d(1),
            executor_key: key.verifying_key(),
            effect_class: class,
            claimable_at: Timestamp::UNIX_EPOCH,
            closed_at: closed,
        });
    }
    let RestoreDecision::FailClosed { evidence_gaps, .. } = restore_decision(&input).unwrap()
    else {
        panic!("must fail closed")
    };
    assert_eq!(
        evidence_gaps
            .iter()
            .map(|g| g.request_id)
            .collect::<Vec<_>>(),
        vec![
            RequestId::from_bytes([2; 16]),
            RequestId::from_bytes([4; 16])
        ]
    );
    assert!(
        evidence_gaps
            .iter()
            .all(|g| g.outcome.to_string() == "outcome-unknown: evidence-gap")
    );
}
#[test]
fn writer_scopes_and_succession_are_fenced() {
    for model in StoreModel::ALL {
        let (a, e) = scopes();
        let mut store = MemoryStore::new(model, a, e, lease(), d(1));
        assert!(store.lock(a));
        assert!(!store.lock(a));
        assert_eq!(store.lock(e), model == StoreModel::PostgreSql);
        let next = SequencerLease::new(Generation(2), BrokerId([8; 32]));
        assert_eq!(
            store.advance_fence(next, d(2)).unwrap_err().outcome(),
            Outcome::Overloaded
        );
        store.unlock(a);
        store.unlock(e);
        store.advance_fence(next, d(2)).unwrap();
        assert_eq!(
            store
                .commit_authority(lease(), &revocation(), CommitFault::None)
                .unwrap_err()
                .outcome(),
            Outcome::Fenced
        );
        store
            .commit_authority(next, &revocation(), CommitFault::None)
            .unwrap();
    }
}

#[test]
fn all_primary_writes_wait_for_the_model_writer_and_recheck_claims() {
    for model in StoreModel::ALL {
        let (authority, evidence) = scopes();
        let mut store = MemoryStore::new(model, authority, evidence, lease(), d(1));
        let now = Timestamp::UNIX_EPOCH;
        let request = RequestId::from_bytes([4; 16]);
        let claim = store
            .acquire_claim(request, d(1), now, DurationMs::from_secs(1))
            .unwrap();
        let key = DedupKey([5; 32]);
        let send = rtk_delivery::SendRequest {
            sender_device: d(1),
            space: SpaceId::from_bytes([1; 16]),
            request,
            idempotency_key: IdempotencyKey([5; 16]),
            generation: lease().generation,
            holder: d(1),
            header_digest: HeaderDigest::from_bytes([6; 32]),
        };
        assert!(store.lock(evidence));
        assert_eq!(
            store.e1(key, claim, now).unwrap_err().outcome(),
            Outcome::Overloaded
        );
        assert_eq!(
            store.send(send.clone(), now).unwrap_err().outcome(),
            Outcome::Overloaded
        );
        assert_eq!(store.e1_count(), 0);
        assert_eq!(store.accepted().count(), 0);
        store.unlock(evidence);
        assert!(store.e1(key, claim, now).unwrap());
        store.send(send.clone(), now).unwrap();
        let later = now.saturating_add(DurationMs::from_secs(1));
        let next = store
            .acquire_claim(request, d(2), later, DurationMs::from_secs(1))
            .unwrap();
        assert_eq!(
            store.e1(key, claim, later).unwrap_err().outcome(),
            Outcome::Fenced
        );
        assert!(!store.e1(key, next, later).unwrap());
        let mut wrong_space = send;
        wrong_space.space = SpaceId::from_bytes([2; 16]);
        assert_eq!(
            store.send(wrong_space, later).unwrap_err().outcome(),
            Outcome::Fenced
        );
    }
}

#[test]
fn a_drop_is_only_observed_loss_until_the_request_deadline() {
    use rtk_env::Clock;
    let clock = ManualClock::default();
    let mut rng = SeededRng::from_u64(8);
    let mut network = Network::new();
    let request = RequestId::from_bytes([9; 16]);
    let packet = Packet {
        request,
        from: d(1),
        to: d(2),
        bytes: vec![],
        deadline: Timestamp::from_millis(100),
    };
    network
        .send(
            packet.clone(),
            &clock,
            &mut rng,
            NetworkFaults {
                drop: true,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        Network::outcome(&[NetworkEvent::Dropped(request)], request),
        None
    );
    assert!(
        network
            .send(packet.clone(), &clock, &mut rng, NetworkFaults::default())
            .is_err()
    );
    let events = network.finish(&clock);
    assert_eq!(clock.now(), packet.deadline);
    assert_eq!(
        Network::outcome(&events, request),
        Some(Err(Outcome::TimedOut))
    );
    assert!(
        network
            .send(
                Packet {
                    deadline: Timestamp::from_millis(200),
                    ..packet
                },
                &clock,
                &mut rng,
                NetworkFaults::default()
            )
            .is_err()
    );
}
#[test]
fn network_faults_are_finite_reproducible_and_never_silent() {
    let run = || {
        let clock = ManualClock::default();
        let mut rng = SeededRng::from_u64(9);
        let mut net = Network::new();
        for (n, faults) in [
            NetworkFaults {
                delay: true,
                ..Default::default()
            },
            NetworkFaults {
                drop: true,
                ..Default::default()
            },
            NetworkFaults {
                reorder: true,
                duplicate: true,
                ..Default::default()
            },
            NetworkFaults {
                partition: true,
                ..Default::default()
            },
            NetworkFaults::ALL,
        ]
        .into_iter()
        .enumerate()
        {
            net.send(
                Packet {
                    request: RequestId::from_bytes([n as u8; 16]),
                    from: d(1),
                    to: d(2),
                    bytes: vec![n as u8],
                    deadline: Timestamp::from_millis(100),
                },
                &clock,
                &mut rng,
                faults,
            )
            .unwrap();
        }
        net.finish(&clock)
    };
    let events = run();
    assert_eq!(events, run());
    for n in 0..5 {
        assert!(Network::outcome(&events, RequestId::from_bytes([n; 16])).is_some());
    }
    assert_eq!(
        Network::outcome(&events, RequestId::from_bytes([1; 16])),
        Some(Err(Outcome::TimedOut))
    );
    assert_eq!(events.iter().filter(|e|matches!(e,NetworkEvent::Delivered(p) if p.request==RequestId::from_bytes([2;16]))).count(),2);
}
