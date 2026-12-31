#[path = "../../../rtk-proto/tests/common/mod.rs"]
mod fixtures;
use rtk_proto::*;
use rtk_store::*;
use rtk_types::{EffectClass, Generation, HasOutcome, Outcome, Timestamp};
use std::sync::Arc;

fn apply<'a, T: ApplyTxn>(tx: &'a mut T, entry: &'a JournalEntry) -> ApplyFuture<'a> {
    Box::pin(async move { tx.put(entry.dedup_key(), entry.body().to_vec()).await })
}
fn validate<T: ApplyTxn>(tx: &mut T) -> ApplyFuture<'_> {
    Box::pin(async move {
        let _ = tx.get(DedupKey([255; 32])).await?;
        Ok(())
    })
}

/// §10.2 permits a deficient external E2 contract to run as E3; no executor can upgrade E3.
#[allow(dead_code)]
pub async fn effect_class_floor<P: JournalApplier, J: JournalStore>(primary: &P, journal: &J) {
    let keys = fixtures::keys();
    let space = fixtures::space();
    let scope = Scope::Space(space);
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([97; 32]));
    primary
        .advance_generation(space, lease.generation, lease.holder)
        .await
        .unwrap();
    journal
        .advance_generation(scope, lease.generation, lease.holder)
        .await
        .unwrap();
    let compute = Arc::new(
        rtk_crypto::ComputePool::new(1.try_into().unwrap(), 16.try_into().unwrap()).unwrap(),
    );
    for (index, declared, actual, allowed) in [
        (31, EffectClass::E2, EffectClass::E3, true),
        (32, EffectClass::E3, EffectClass::E2, false),
    ] {
        let mut record = fixtures::attempt_record();
        record.request_id = rtk_types::RequestId::from_bytes([index; 16]);
        record.attempt_id = rtk_types::AttemptId::from_bytes([index; 16]);
        record.effect_class = actual;
        let claim = SeqClaim {
            request: record.request_id,
            generation: record.claim_generation,
            executor: record.executor,
            executor_key: keys.device.verifying_key(),
            effect_class: declared,
            claimable_at: fixtures::T0,
            closed_at: None,
        };
        let mut tx = primary.sequenced(space, lease).await.unwrap();
        tx.put_claim(claim).await.unwrap();
        tx.commit().await.unwrap();
        let event = EvidenceEvent::Attempt(Box::new(
            AttemptEvent::new(
                Signed::sign(record, &keys.device).unwrap(),
                None,
                Default::default(),
            )
            .unwrap(),
        ));
        let answer = commit_evidence_event(
            primary,
            journal,
            space,
            lease,
            &event,
            compute.clone(),
            validate,
            &apply,
        )
        .await;
        if allowed {
            answer.unwrap();
        } else {
            assert!(matches!(answer, Err(StoreError::Invalid(_))));
        }
    }
    assert_eq!(
        journal.head(scope).await.unwrap().position,
        1,
        "an upgrade never reaches the journal"
    );
}

async fn recovery(journal: &impl JournalStore) {
    let original = journal.scopes().await.unwrap();
    let mut record = Recovery {
        id: RecoveryId([1; 16]),
        target: RecoveryTarget {
            log: [2; 32],
            authority: vec![JournalHead::genesis(Scope::Deployment)],
            evidence: Vec::new(),
        },
        whole: false,
    };
    let mut other = record.clone();
    other.id = RecoveryId([3; 16]);
    assert_eq!(journal.recovery().await.unwrap(), None);
    let (first, second) = tokio::join!(
        journal.save_recovery(&record),
        journal.save_recovery(&other)
    );
    if first.is_err() {
        std::mem::swap(&mut record, &mut other);
        second.unwrap();
        assert!(matches!(first, Err(StoreError::Fenced)));
    } else {
        assert!(matches!(second, Err(StoreError::Fenced)));
    }
    assert_eq!(journal.recovery().await.unwrap().as_ref(), Some(&record));
    other.whole = true;
    assert!(matches!(
        journal.save_recovery(&other).await,
        Err(StoreError::Fenced)
    ));
    other.id = record.id;
    other.target.authority.clear();
    assert!(matches!(
        journal.save_recovery(&other).await,
        Err(StoreError::Fenced)
    ));
    let copying = record.clone();
    record.whole = true;
    journal.save_recovery(&record).await.unwrap();
    assert!(matches!(
        journal.save_recovery(&copying).await,
        Err(StoreError::Fenced)
    ));
    assert_eq!(journal.recovery().await.unwrap(), Some(record));
    assert_eq!(journal.scopes().await.unwrap(), original);
}

/// What lies beside an entry can go while the journal stays as it is (§8.6).
async fn beside(journal: &impl JournalStore) {
    let scope = Scope::Space(rtk_types::SpaceId::from_bytes([87; 16]));
    let other = Scope::Space(rtk_types::SpaceId::from_bytes([88; 16]));
    let before = journal.head(scope).await.unwrap();
    let name = |n: u8| Beside {
        entry: DedupKey([n; 32]),
        digest: [n; 32],
    };
    let names = vec![name(1), name(2), name(3)];
    for n in [1, 2] {
        journal
            .put_beside(scope, name(n), vec![n; 40])
            .await
            .unwrap();
    }
    // A retry after a lost answer.
    journal
        .put_beside(scope, name(1), vec![1; 40])
        .await
        .unwrap();
    assert_eq!(
        journal.beside(scope, names.clone()).await.unwrap(),
        [Some(vec![1; 40]), Some(vec![2; 40]), None]
    );
    assert_eq!(
        journal.beside(other, names.clone()).await.unwrap(),
        [None, None, None]
    );
    for _ in 0..2 {
        journal
            .forget_beside(scope, vec![name(1), name(3)])
            .await
            .unwrap();
    }
    assert_eq!(
        journal.beside(scope, names).await.unwrap(),
        [None, Some(vec![2; 40]), None]
    );
    assert_eq!(journal.head(scope).await.unwrap(), before);
}

pub async fn protocol<P: JournalApplier, J: JournalStore>(
    primary: &P,
    restored: &P,
    authority: &J,
    evidence: &J,
) {
    let keys = fixtures::keys();
    recovery(evidence).await;
    beside(evidence).await;
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([77; 32]));
    let events = fixtures::authority_events(&keys);
    assert_eq!(
        events
            .iter()
            .map(|(_, e)| format!("{:?}", e.category()))
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        12
    );
    for (_, event) in &events {
        if let Scope::Space(space) = event.scope() {
            primary
                .advance_generation(space, lease.generation, lease.holder)
                .await
                .unwrap();
        }
        authority
            .advance_generation(event.scope(), lease.generation, lease.holder)
            .await
            .unwrap();
        commit_authority_event(primary, authority, lease, event, validate, &apply)
            .await
            .unwrap();
        assert_eq!(
            primary
                .state(
                    JournalKind::Authority,
                    event.scope(),
                    event.dedup_key().unwrap()
                )
                .await
                .unwrap(),
            Some(event.to_body().unwrap())
        );
    }
    // The restored primary is an older, empty backup. Enumerating scopes discovers principal,
    // org and space scopes created after it, not just those present in the backup.
    for scope in authority.scopes().await.unwrap() {
        replay_journal(restored, authority, JournalKind::Authority, scope, &apply)
            .await
            .unwrap();
    }
    for (_, event) in &events {
        assert_eq!(
            restored
                .state(
                    JournalKind::Authority,
                    event.scope(),
                    event.dedup_key().unwrap()
                )
                .await
                .unwrap(),
            Some(event.to_body().unwrap())
        );
    }

    let scope = Scope::Deployment;
    authority
        .advance_generation(scope, lease.generation, lease.holder)
        .await
        .unwrap();
    for (n, point) in [
        (101, "journal.before_append"),
        (102, "journal.after_append"),
        (103, "journal.after_domain_write"),
        (104, "journal.after_apply"),
    ] {
        let before = primary
            .applied_head(JournalKind::Authority, scope)
            .await
            .unwrap();
        rtk_env::failpoints::set(point, rtk_env::failpoints::Action::Error);
        let result = commit_journal_first(
            primary,
            authority,
            JournalKind::Authority,
            lease,
            (scope, DedupKey([n; 32]), vec![n]),
            validate,
            &apply,
        )
        .await;
        rtk_env::failpoints::remove(point);
        assert_eq!(
            result.unwrap_err().outcome().to_string(),
            if point == "journal.before_append" {
                "journal-unavailable"
            } else {
                "outcome-unknown"
            }
        );
        let committed = authority.head(scope).await.unwrap();
        assert_eq!(
            committed.position,
            before.position + u64::from(point != "journal.before_append")
        );
        let state = primary
            .state(JournalKind::Authority, scope, DedupKey([n; 32]))
            .await
            .unwrap();
        assert_eq!(state.is_some(), point == "journal.after_apply");
        let absent = DedupKey([253; 32]);
        let marker = DedupKey([n; 32]);
        let other = Scope::Principal(rtk_types::PrincipalId::from_bytes([217; 16]));
        assert!(
            !primary
                .contains_either(JournalKind::Authority, other, [marker, absent])
                .await
                .unwrap()
        );
        for keys in [[absent, marker], [marker, absent], [marker, marker]] {
            assert_eq!(
                primary
                    .contains_either(JournalKind::Authority, scope, keys)
                    .await
                    .unwrap(),
                point == "journal.after_apply"
            );
        }
        assert!(
            !primary
                .contains_either(JournalKind::Evidence, scope, [marker, absent])
                .await
                .unwrap()
        );
        replay_journal(primary, authority, JournalKind::Authority, scope, &apply)
            .await
            .unwrap();
        let result = commit_journal_first(
            primary,
            authority,
            JournalKind::Authority,
            lease,
            (scope, DedupKey([n; 32]), vec![n]),
            validate,
            &apply,
        )
        .await
        .unwrap();
        assert_eq!(
            matches!(result, AppendOutcome::Deduplicated(_)),
            point != "journal.before_append"
        );
        assert_eq!(
            primary
                .state(JournalKind::Authority, scope, DedupKey([n; 32]))
                .await
                .unwrap(),
            Some(vec![n])
        );
    }

    let space = fixtures::space();
    let scope = Scope::Space(space);
    primary
        .advance_generation(space, lease.generation, lease.holder)
        .await
        .unwrap();
    evidence
        .advance_generation(scope, lease.generation, lease.holder)
        .await
        .unwrap();
    let record = fixtures::attempt_record();
    let claim = SeqClaim {
        request: record.request_id,
        generation: record.claim_generation,
        executor: record.executor,
        executor_key: keys.device.verifying_key(),
        effect_class: record.effect_class,
        claimable_at: fixtures::T0,
        closed_at: None,
    };
    let mut tx = primary.sequenced(space, lease).await.unwrap();
    tx.put_claim(claim.clone()).await.unwrap();
    tx.commit().await.unwrap();
    let compute = Arc::new(
        rtk_crypto::ComputePool::new(1.try_into().unwrap(), 16.try_into().unwrap()).unwrap(),
    );
    let events = fixtures::evidence_events(&keys);
    let mut tx = primary
        .begin_apply(JournalKind::Evidence, scope, None)
        .await
        .unwrap();
    tx.put(
        device_key_id(fixtures::other_device()),
        keys.other_device.verifying_key().to_bytes().to_vec(),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    for (_, event) in &events {
        commit_evidence_event(
            primary,
            evidence,
            space,
            lease,
            event,
            compute.clone(),
            validate,
            &apply,
        )
        .await
        .unwrap();
    }
    assert_eq!(
        evidence.head(scope).await.unwrap().position,
        events.len() as u64,
        "a disclosure is one append"
    );
    replay_journal(restored, evidence, JournalKind::Evidence, scope, &apply)
        .await
        .unwrap();
    for (_, event) in &events {
        assert_eq!(
            restored
                .state(JournalKind::Evidence, scope, event.dedup_key().unwrap())
                .await
                .unwrap(),
            Some(event.to_body().unwrap())
        );
    }
    // A signature by an unrecorded key and a stale claim generation are both refused.
    let forged = EvidenceEvent::Attempt(Box::new(
        AttemptEvent::new(
            Signed::sign(record.clone(), &keys.other_device).unwrap(),
            None,
            Default::default(),
        )
        .unwrap(),
    ));
    assert!(matches!(
        commit_evidence_event(
            primary,
            evidence,
            space,
            lease,
            &forged,
            compute.clone(),
            validate,
            &apply
        )
        .await,
        Err(StoreError::Invalid(_))
    ));
    let mut stale = record;
    stale.claim_generation = Generation(0);
    let stale = EvidenceEvent::Attempt(Box::new(
        AttemptEvent::new(
            Signed::sign(stale, &keys.device).unwrap(),
            None,
            Default::default(),
        )
        .unwrap(),
    ));
    assert!(matches!(
        commit_evidence_event(
            primary,
            evidence,
            space,
            lease,
            &stale,
            compute.clone(),
            validate,
            &apply
        )
        .await,
        Err(StoreError::Fenced)
    ));
    // A reconciler decides about a request nobody claimed as well, and only with its own key.
    let mut unclaimed = fixtures::reconciliation_record();
    unclaimed.request_id = rtk_types::RequestId::from_bytes([98; 16]);
    for (key, accepted) in [(&keys.device, false), (&keys.other_device, true)] {
        let decision = EvidenceEvent::Reconciliation(Signed::sign(unclaimed.clone(), key).unwrap());
        let answer = commit_evidence_event(
            primary,
            evidence,
            space,
            lease,
            &decision,
            compute.clone(),
            validate,
            &apply,
        )
        .await;
        if accepted {
            assert!(
                matches!(answer, Ok(AppendOutcome::Committed(_))),
                "{answer:?}"
            );
        } else {
            assert!(matches!(answer, Err(StoreError::Invalid(_))), "{answer:?}");
        }
    }
    let mut closed = claim.clone();
    closed.closed_at = Some(fixtures::at(99));
    let mut transaction = primary.sequenced(space, lease).await.unwrap();
    transaction.put_claim(closed).await.unwrap();
    transaction.commit().await.unwrap();
    assert!(matches!(
        commit_evidence_event(
            primary,
            evidence,
            space,
            lease,
            &events[0].1,
            compute.clone(),
            validate,
            &apply
        )
        .await,
        Ok(AppendOutcome::Deduplicated(_))
    ));
    let completion = DedupKey([187; 32]);
    let (marking, observed) = primary.begin_gap_mark(space, completion).await.unwrap();
    assert_eq!(observed, None);
    let complete = async {
        let mut tx = primary
            .begin_apply(JournalKind::Evidence, Scope::Deployment, None)
            .await
            .unwrap();
        tx.put(completion, vec![9]).await.unwrap();
        tx.commit().await.unwrap();
    };
    tokio::pin!(complete);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(100), &mut complete)
            .await
            .is_err()
    );
    marking.commit().await.unwrap();
    complete.await;
    let (marking, observed) = primary.begin_gap_mark(space, completion).await.unwrap();
    assert_eq!(observed, Some(vec![9]));
    marking.commit().await.unwrap();

    // AT-RST-2/6: losing the entire journal marks a real primary claim and blocks another E3 call.
    let gaps = mark_evidence_gaps(primary, space, Timestamp::from_millis(0))
        .await
        .unwrap();
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].request_id, claim.request);
    let error = commit_evidence_event(
        primary,
        evidence,
        space,
        lease,
        &events[0].1,
        compute,
        validate,
        &apply,
    )
    .await
    .unwrap_err();
    assert_eq!(
        error.outcome(),
        Outcome::OutcomeUnknown {
            reason: Some(rtk_types::UnknownReason::EvidenceGap)
        }
    );
    assert_ne!(claim.effect_class, EffectClass::E1);
    assert!(matches!(
        evidence_marks(primary, space)
            .await
            .unwrap()
            .get(&claim.request),
        Some(GapSource::Primary)
    ));
    let mut tx = primary
        .begin_apply(JournalKind::Evidence, scope, None)
        .await
        .unwrap();
    apply_evidence_gaps(&mut tx, &[claim.request])
        .await
        .unwrap();
    tx.commit().await.unwrap();
    // Neither a second inspection nor an interrupted settlement forgets
    // that this request is already recorded in the journal.
    mark_evidence_gaps(primary, space, Timestamp::UNIX_EPOCH)
        .await
        .unwrap();
    let mut tx = primary
        .begin_apply(JournalKind::Evidence, scope, None)
        .await
        .unwrap();
    clear_evidence_gap(&mut tx, claim.request).await.unwrap();
    drop(tx);
    assert!(matches!(
        evidence_marks(primary, space)
            .await
            .unwrap()
            .get(&claim.request),
        Some(GapSource::Journal)
    ));
    let mut tx = primary
        .begin_apply(JournalKind::Evidence, scope, None)
        .await
        .unwrap();
    clear_evidence_gap(&mut tx, claim.request).await.unwrap();
    tx.commit().await.unwrap();
    assert!(evidence_marks(primary, space).await.unwrap().is_empty());
    assert!(
        primary
            .state(JournalKind::Evidence, scope, evidence_gap_id(claim.request))
            .await
            .unwrap()
            .is_none()
    );
}
