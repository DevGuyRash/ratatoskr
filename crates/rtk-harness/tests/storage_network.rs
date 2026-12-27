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
    for fault in [
        CommitFault::BeforeAppend,
        CommitFault::AfterAppend,
        CommitFault::DuringApply,
        CommitFault::AfterApply,
    ] {
        let (authority, evidence) = scopes();
        let mut store = new_store(authority, evidence);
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
        let input = store
            .restore_input(None, None, Timestamp::UNIX_EPOCH)
            .unwrap();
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
#[test]
fn restore_refuses_unavailable_truncated_gapped_and_local_journals() {
    let (authority, evidence) = scopes();
    let mut store = new_store(authority, evidence);
    let backup = store.backup().unwrap();
    let head = store
        .commit_authority(lease(), &revocation(), CommitFault::None)
        .unwrap();
    let full = store.journal(JournalKind::Authority).clone();
    for problem in 0..4 {
        store.load_backup(&backup).unwrap();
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
        let input = store
            .restore_input(Some(head), None, Timestamp::UNIX_EPOCH)
            .unwrap();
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

#[test]
fn evidence_commit_rejects_an_unadmitted_signature_before_append() {
    let (authority, evidence) = scopes();
    let mut store = new_store(authority, evidence);
    let now = Timestamp::from_millis(1);
    let request = RequestId::from_bytes([31; 16]);
    let claim = store
        .acquire_claim(
            request,
            d(1),
            EffectClass::E3,
            now,
            DurationMs::from_secs(60),
        )
        .unwrap();
    let attacker = SigningKey::generate(&mut SeededRng::from_u64(91), KeyClass::Device);
    let record = AttemptRecord {
        attempt_id: AttemptId::from_bytes([32; 16]),
        effect_id: EffectId::from_bytes([33; 32]),
        request_id: request,
        claim_generation: claim.claim_generation,
        effect_class: EffectClass::E3,
        executor: d(1),
        time: now,
        disclosure_ref: None,
        args_commitment: ArgsCommitment([34; 32]),
    };
    let event = EvidenceEvent::Attempt(Box::new(
        AttemptEvent::new(
            Signed::sign(record, &attacker).unwrap(),
            None,
            Default::default(),
        )
        .unwrap(),
    ));
    assert!(
        store
            .commit_evidence(lease(), &event, claim, now, CommitFault::None)
            .is_err()
    );
    assert!(store.journal(JournalKind::Evidence).entries.is_empty());
}

fn new_store(authority: Scope, evidence: Scope) -> SqliteHarnessStore {
    let store = SqliteHarnessStore::new(authority, evidence, lease(), d(1)).unwrap();
    let signer = SigningKey::generate(&mut SeededRng::from_u64(11), KeyClass::Device);
    store.admit(d(1), signer.verifying_key()).unwrap();
    store
}

fn signed_attempt(claim: rtk_delivery::Claim, class: EffectClass) -> EvidenceEvent {
    let signer = SigningKey::generate(&mut SeededRng::from_u64(11), KeyClass::Device);
    EvidenceEvent::Attempt(Box::new(
        AttemptEvent::new(
            Signed::sign(
                AttemptRecord {
                    attempt_id: AttemptId::from_bytes([82; 16]),
                    effect_id: EffectId::from_bytes([83; 32]),
                    request_id: claim.request_id,
                    claim_generation: claim.claim_generation,
                    effect_class: class,
                    executor: claim.holder,
                    time: Timestamp::from_millis(1),
                    disclosure_ref: None,
                    args_commitment: ArgsCommitment([84; 32]),
                },
                &signer,
            )
            .unwrap(),
            None,
            Default::default(),
        )
        .unwrap(),
    ))
}

#[test]
fn gap_marked_request_cannot_append_after_service_resumes() {
    for class in [EffectClass::E2, EffectClass::E3] {
        let (a, e) = scopes();
        let mut store = new_store(a, e);
        let now = Timestamp::from_millis(1);
        let request = RequestId::from_bytes([81; 16]);
        let claim = store
            .acquire_claim(request, d(1), class, now, DurationMs::from_secs(60))
            .unwrap();
        let intact = store.journal(JournalKind::Evidence).clone();
        let input = store.restore_input(None, Some(intact.head), now).unwrap();
        let mut lost = intact.clone();
        lost.available = false;
        store.set_journal(JournalKind::Evidence, lost).unwrap();
        assert!(matches!(
            store.restart(&input).unwrap(),
            RestoreDecision::FailClosed { .. }
        ));
        assert!(store.evidence_gap(request).unwrap());
        store.set_journal(JournalKind::Evidence, intact).unwrap();
        assert_eq!(store.restart(&input).unwrap(), RestoreDecision::Serve);
        assert!(store.serving());
        let result = store.commit_evidence(
            lease(),
            &signed_attempt(claim, class),
            claim,
            now,
            CommitFault::None,
        );
        assert!(
            matches!(result, Err(ref e) if e.outcome() == Outcome::OutcomeUnknown { reason: Some(UnknownReason::EvidenceGap) }),
            "gap-marked attempt refused after service resumes: {result:?}"
        );
        assert!(store.journal(JournalKind::Evidence).entries.is_empty());
    }
}

#[test]
fn closed_claim_cannot_append_a_new_attempt() {
    for class in [EffectClass::E2, EffectClass::E3] {
        let (a, e) = scopes();
        let mut store = new_store(a, e);
        let now = Timestamp::from_millis(1);
        let request = RequestId::from_bytes([81; 16]);
        let claim = store
            .acquire_claim(request, d(1), class, now, DurationMs::from_secs(60))
            .unwrap();
        store.close_claim(request, now).unwrap();
        assert!(store.serving());
        assert!(
            store
                .claims(now)
                .unwrap()
                .iter()
                .any(|c| c.request == request && c.closed_at == Some(now))
        );
        let result = store.commit_evidence(
            lease(),
            &signed_attempt(claim, class),
            claim,
            now,
            CommitFault::None,
        );
        assert!(
            matches!(result, Err(ref e) if e.outcome() == Outcome::Fenced),
            "closed claim attempt fenced: {result:?}"
        );
        assert!(store.journal(JournalKind::Evidence).entries.is_empty());
    }
}

#[tokio::test]
async fn replay_refuses_a_journal_suffix_from_a_different_primary_history() {
    use rtk_store::{ApplyTxn, JournalApplier, SqlitePrimaryStore};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let (a, _) = scopes();
    let directory = tempfile::tempdir().unwrap();
    let primary = SqlitePrimaryStore::open(directory.path().join("primary.db")).unwrap();
    rtk_store::commit_authority_event(
        &primary,
        &MemoryJournal::new(JournalImage::empty(a, lease())),
        lease(),
        &revocation(),
        |_| Box::pin(async { Ok(()) }),
        &|tx, entry| {
            Box::pin(async move { tx.put(entry.dedup_key(), entry.body().to_vec()).await })
        },
    )
    .await
    .unwrap();
    // A restored primary at position one carries the original branch's predecessor hash.
    let original = primary
        .applied_head(JournalKind::Authority, a)
        .await
        .unwrap();
    let mut fork = JournalImage::empty(a, lease());
    for n in [3, 4] {
        let event = AuthorityEvent::Revocation {
            id: RevocationId([n; 16]),
            target: RevocationTarget::Principal(PrincipalId::from_bytes([1; 16])),
            compromised_since: None,
            at: Timestamp::from_millis(1),
        };
        let entry = JournalEntry::new(
            a,
            fork.head.position + 1,
            lease().generation,
            fork.head.hash,
            event.dedup_key().unwrap(),
            event.to_body().unwrap(),
        )
        .unwrap();
        fork.head = entry.head();
        fork.entries.push(entry);
    }
    assert!(
        inspect(fork.clone(), original.position, Some(fork.head))
            .unwrap()
            .complete()
    );
    assert_ne!(fork.entries[0].head().hash, original.hash);
    let applied = AtomicUsize::new(0);
    let result = rtk_store::replay_journal(
        &primary,
        &MemoryJournal::new(fork),
        JournalKind::Authority,
        a,
        &|tx, entry| {
            applied.fetch_add(1, Ordering::Relaxed);
            Box::pin(async move { tx.put(entry.dedup_key(), entry.body().to_vec()).await })
        },
    )
    .await;
    // SQLite also verifies in record_applied, after the domain handler. A final error alone
    // would therefore hide a missing verification in the shared replay protocol.
    assert_eq!(
        applied.load(Ordering::Relaxed),
        0,
        "replay refuses diverged primary history before domain apply"
    );
    assert!(
        result.is_err(),
        "replay refuses diverged primary history: {result:?}"
    );
    assert_eq!(
        primary
            .applied_head(JournalKind::Authority, a)
            .await
            .unwrap(),
        original
    );
}

#[test]
fn every_evidence_crash_replays_the_signed_attempt_atomically() {
    for fault in [
        CommitFault::BeforeAppend,
        CommitFault::AfterAppend,
        CommitFault::DuringApply,
        CommitFault::AfterApply,
    ] {
        let (a, e) = scopes();
        let mut store = new_store(a, e);
        let signer = SigningKey::generate(&mut SeededRng::from_u64(11), KeyClass::Device);
        let now = Timestamp::from_millis(1);
        let request = RequestId::from_bytes([41; 16]);
        let claim = store
            .acquire_claim(
                request,
                d(1),
                EffectClass::E3,
                now,
                DurationMs::from_secs(60),
            )
            .unwrap();
        let record = AttemptRecord {
            attempt_id: AttemptId::from_bytes([42; 16]),
            effect_id: EffectId::from_bytes([43; 32]),
            request_id: request,
            claim_generation: claim.claim_generation,
            effect_class: EffectClass::E3,
            executor: d(1),
            time: now,
            disclosure_ref: None,
            args_commitment: ArgsCommitment([44; 32]),
        };
        let event = EvidenceEvent::Attempt(Box::new(
            AttemptEvent::new(
                Signed::sign(record, &signer).unwrap(),
                None,
                Default::default(),
            )
            .unwrap(),
        ));
        let before = store.backup().unwrap();
        assert!(
            store
                .commit_evidence(lease(), &event, claim, now, fault)
                .is_err()
        );
        let committed = fault != CommitFault::BeforeAppend;
        assert_eq!(
            store.journal(JournalKind::Evidence).entries.len(),
            usize::from(committed)
        );
        assert_eq!(
            store.applied(JournalKind::Evidence).unwrap().len(),
            usize::from(fault == CommitFault::AfterApply)
        );
        let input = store
            .restore_input(None, Some(store.journal(JournalKind::Evidence).head), now)
            .unwrap();
        store.load_backup(&before).unwrap();
        assert_eq!(store.restart(&input).unwrap(), RestoreDecision::Serve);
        assert_eq!(
            store.applied(JournalKind::Evidence).unwrap().len(),
            usize::from(committed)
        );
        assert_eq!(
            store.applied_head(JournalKind::Evidence).unwrap().position,
            u64::from(committed)
        );
        store
            .commit_evidence(lease(), &event, claim, now, CommitFault::None)
            .unwrap();
        assert_eq!(store.applied(JournalKind::Evidence).unwrap().len(), 1);
        let mut image = store.journal(JournalKind::Evidence).clone();
        image.available = false;
        store.set_journal(JournalKind::Evidence, image).unwrap();
        assert!(matches!(
            store.restart(&input).unwrap(),
            RestoreDecision::FailClosed { .. }
        ));
        assert!(store.evidence_gap(request).unwrap());
    }
}

#[test]
fn ciphertext_and_authority_share_space_without_confusing_journal_domains() {
    let space = SpaceId::from_bytes([1; 16]);
    let scope = Scope::Space(space);
    let mut store = new_store(scope, scope);
    let event = AuthorityEvent::PolicyGeneration {
        space,
        generation: Generation(2),
        policy: vec![1],
    };
    let backup = store.backup().unwrap();
    assert!(
        store
            .commit_authority(lease(), &event, CommitFault::AfterAppend)
            .is_err()
    );
    let input = store
        .restore_input(None, None, Timestamp::UNIX_EPOCH)
        .unwrap();
    store.load_backup(&backup).unwrap();
    assert_eq!(store.restart(&input).unwrap(), RestoreDecision::Serve);
    assert_eq!(store.applied(JournalKind::Authority).unwrap().len(), 1);
    assert!(store.applied(JournalKind::Evidence).unwrap().is_empty());
    let body = vec![1, 2, 3, 4];
    let request = rtk_delivery::SendRequest {
        sender_device: d(1),
        space,
        request: RequestId::from_bytes([53; 16]),
        idempotency_key: IdempotencyKey([54; 16]),
        generation: lease().generation,
        holder: d(1),
        header_digest: HeaderDigest::from_bytes(rtk_crypto::sha256(&body)),
    };
    store
        .send(request.clone(), body.clone(), Timestamp::UNIX_EPOCH)
        .unwrap();
    store
        .send(request, body.clone(), Timestamp::UNIX_EPOCH)
        .unwrap();
    let messages = store.messages().unwrap();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].ciphertext, body);
    assert_eq!(messages[0].seq, Seq(1));
}

#[test]
fn admitted_reconciler_uses_the_real_store_verification_key_format() {
    let (a, e) = scopes();
    let mut store = new_store(a, e);
    let signer = SigningKey::generate(&mut SeededRng::from_u64(11), KeyClass::Device);
    let now = Timestamp::from_millis(1);
    let request = RequestId::from_bytes([61; 16]);
    let claim = store
        .acquire_claim(
            request,
            d(1),
            EffectClass::E3,
            now,
            DurationMs::from_secs(60),
        )
        .unwrap();
    let resolution = EvidenceEvent::Reconciliation(
        Signed::sign(
            ReconciliationRecord {
                attempt_id: AttemptId::from_bytes([62; 16]),
                effect_id: EffectId::from_bytes([63; 32]),
                request_id: request,
                resolution: Resolution::ConfirmedDone,
                ceremony: None,
                next_attempt_epoch: None,
                reconciler: d(1),
                time: now,
            },
            &signer,
        )
        .unwrap(),
    );
    store
        .commit_evidence(lease(), &resolution, claim, now, CommitFault::None)
        .unwrap();
    assert_eq!(store.applied(JournalKind::Evidence).unwrap().len(), 1);
}

#[test]
fn journal_replay_prevents_reusing_a_post_backup_claim_generation() {
    let (a, e) = scopes();
    let mut store = new_store(a, e);
    let replacement = SigningKey::generate(&mut SeededRng::from_u64(12), KeyClass::Device);
    store.admit(d(2), replacement.verifying_key()).unwrap();
    let request = RequestId::from_bytes([71; 16]);
    let first = store
        .acquire_claim(
            request,
            d(1),
            EffectClass::E3,
            Timestamp::UNIX_EPOCH,
            DurationMs::from_secs(1),
        )
        .unwrap();
    let backup = store.backup().unwrap();
    let now = Timestamp::from_millis(1001);
    let second = store
        .acquire_claim(
            request,
            d(2),
            EffectClass::E3,
            now,
            DurationMs::from_secs(1),
        )
        .unwrap();
    assert!(second.claim_generation > first.claim_generation);
    let record = AttemptRecord {
        attempt_id: AttemptId::from_bytes([72; 16]),
        effect_id: EffectId::from_bytes([73; 32]),
        request_id: request,
        claim_generation: second.claim_generation,
        effect_class: EffectClass::E3,
        executor: d(2),
        time: now,
        disclosure_ref: None,
        args_commitment: ArgsCommitment([74; 32]),
    };
    let event = EvidenceEvent::Attempt(Box::new(
        AttemptEvent::new(
            Signed::sign(record, &replacement).unwrap(),
            None,
            Default::default(),
        )
        .unwrap(),
    ));
    assert!(
        store
            .commit_evidence(lease(), &event, second, now, CommitFault::AfterAppend)
            .is_err()
    );
    let input = store
        .restore_input(None, Some(store.journal(JournalKind::Evidence).head), now)
        .unwrap();
    store.load_backup(&backup).unwrap();
    assert_eq!(store.restart(&input).unwrap(), RestoreDecision::Serve);
    let third = store
        .acquire_claim(
            request,
            d(2),
            EffectClass::E3,
            Timestamp::from_millis(2002),
            DurationMs::from_secs(1),
        )
        .unwrap();
    assert_eq!(third.claim_generation.0, second.claim_generation.0 + 1);
}
