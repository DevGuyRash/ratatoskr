#[path = "../../../rtk-proto/tests/common/mod.rs"]
mod fixtures;
use rtk_proto::{AttemptEvent, BrokerId, EvidenceEvent, Signed};
use rtk_store::*;
use rtk_types::{EffectClass, Generation, HasOutcome, Outcome, Seq, Timestamp};
use std::sync::Arc;

fn apply<'a, T: ApplyTxn>(tx: &'a mut T, entry: &'a JournalEntry) -> ApplyFuture<'a> {
    Box::pin(async move { tx.put(entry.dedup_key(), entry.body().to_vec()).await })
}

pub async fn gate<P: RestoreStore + JournalApplier, J: JournalStore>(primary: &P, journal: &J) {
    let keys = fixtures::keys();
    let space = fixtures::space();
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([77; 32]));
    primary
        .advance_generation(space, lease.generation, lease.holder)
        .await
        .unwrap();
    let mut tx = primary.sequenced(space, lease).await.unwrap();
    tx.append_ciphertext(DedupKey([6; 32]), vec![6])
        .await
        .unwrap();
    tx.commit().await.unwrap();
    for (_, event) in fixtures::authority_events(&keys) {
        if let Scope::Space(space) = event.scope() {
            primary
                .advance_generation(space, lease.generation, lease.holder)
                .await
                .unwrap();
        }
        journal
            .advance_generation(event.scope(), lease.generation, lease.holder)
            .await
            .unwrap();
    }
    let health = inspect_journal(journal, Scope::Space(space), 0, None).await;
    let closed = decide_restore(
        &health,
        &health,
        Qualification::Independent {
            kind: rtk_store::IndependentKind::PostgresSynchronous,
        },
        Qualification::LocalOnly,
        vec![],
    );
    let compute = Arc::new(
        rtk_crypto::ComputePool::new(1.try_into().unwrap(), 16.try_into().unwrap()).unwrap(),
    );
    let mut row_count = 1;
    for (decision, expected) in [
        (closed.clone(), "outcome-unknown: evidence-gap"),
        (
            RestoreDecision::FailClosed {
                failures: vec![(JournalKind::Evidence, RestoreFailure::HashChainGap)],
                evidence_gaps: vec![],
            },
            "outcome-unknown: evidence-gap",
        ),
        (
            RestoreDecision::FailClosed {
                failures: vec![
                    (JournalKind::Authority, RestoreFailure::LocalOnly),
                    (JournalKind::Evidence, RestoreFailure::HashChainGap),
                ],
                evidence_gaps: vec![],
            },
            "outcome-unknown: evidence-gap",
        ),
        (
            decide_restore(
                &JournalHealth::unavailable(),
                &health,
                Qualification::LocalOnly,
                Qualification::LocalOnly,
                vec![],
            ),
            "journal-unavailable",
        ),
    ] {
        primary.set_restore_decision(&decision).await.unwrap();
        assert_eq!(
            primary
                .restore_refusal()
                .await
                .unwrap()
                .unwrap()
                .to_string(),
            expected
        );
        assert_eq!(
            primary
                .read_space_from(space, Seq(0), 10)
                .await
                .unwrap()
                .len(),
            row_count
        );
        if decision == closed {
            let mut tx = primary.sequenced(space, lease).await.unwrap();
            let item = tx
                .append_ciphertext(DedupKey([8; 32]), vec![8])
                .await
                .unwrap();
            tx.queue_recipients(item.seq, vec![fixtures::attempt_record().executor], 128)
                .await
                .unwrap();
            tx.set_cursor(fixtures::attempt_record().executor, item.seq)
                .await
                .unwrap();
            tx.put_claim(SeqClaim {
                request: fixtures::attempt_record().request_id,
                generation: Generation(1),
                executor: fixtures::attempt_record().executor,
                executor_key: keys.device.verifying_key(),
                effect_class: EffectClass::E1,
                claimable_at: Timestamp::from_millis(0),
                closed_at: None,
            })
            .await
            .unwrap();
            tx.commit().await.unwrap();
            row_count += 1;
            for effect_class in [EffectClass::E2, EffectClass::E3] {
                let mut tx = primary.sequenced(space, lease).await.unwrap();
                let mut claim = tx
                    .get_claim(fixtures::attempt_record().request_id)
                    .await
                    .unwrap()
                    .unwrap();
                claim.effect_class = effect_class;
                assert_eq!(
                    tx.put_claim(claim).await.unwrap_err().outcome().to_string(),
                    expected
                );
            }
        } else {
            let error = primary
                .sequenced(space, lease)
                .await
                .err()
                .expect("new claims refused at transaction admission");
            assert_eq!(error.outcome().to_string(), "journal-unavailable");
        }
        for (_, event) in fixtures::authority_events(&keys) {
            let head = journal.head(event.scope()).await.unwrap();
            let error = commit_authority_event(
                primary,
                journal,
                lease,
                &event,
                |_| Box::pin(async { panic!("no validation after fail-closed") }),
                &apply,
            )
            .await
            .unwrap_err();
            assert_eq!(error.outcome().to_string(), expected);
            assert_eq!(journal.head(event.scope()).await.unwrap(), head);
        }
        for effect_class in [EffectClass::E2, EffectClass::E3] {
            let mut record = fixtures::attempt_record();
            record.effect_class = effect_class;
            record.disclosure_ref = None;
            let event = EvidenceEvent::Attempt(Box::new(
                AttemptEvent::new(
                    Signed::sign(record, &keys.device).unwrap(),
                    None,
                    Default::default(),
                )
                .unwrap(),
            ));
            let error = commit_evidence_event(
                primary,
                journal,
                space,
                lease,
                &event,
                compute.clone(),
                |_| Box::pin(async { panic!("no external attempt") }),
                &apply,
            )
            .await
            .unwrap_err();
            assert_eq!(error.outcome().to_string(), expected);
        }
        // Recovery transactions and journal replay must remain possible under the gate.
        replay_journal(
            primary,
            journal,
            JournalKind::Evidence,
            Scope::Space(space),
            &apply,
        )
        .await
        .unwrap();
    }
    primary.set_restore_decision(&closed).await.unwrap();
    let mut marked = primary
        .begin_apply(JournalKind::Evidence, Scope::Space(space), None)
        .await
        .unwrap();
    marked
        .put(
            evidence_gap_id(fixtures::attempt_record().request_id),
            b"outcome-unknown: evidence-gap".to_vec(),
        )
        .await
        .unwrap();
    marked.commit().await.unwrap();
    let record = fixtures::attempt_record();
    let event = EvidenceEvent::Attempt(Box::new(
        AttemptEvent::new(
            Signed::sign(record, &keys.device).unwrap(),
            None,
            Default::default(),
        )
        .unwrap(),
    ));
    let error = commit_evidence_event(
        primary,
        journal,
        space,
        lease,
        &event,
        compute,
        |_| Box::pin(async { panic!("marked evidence gap must not validate") }),
        &apply,
    )
    .await
    .unwrap_err();
    assert_eq!(error.outcome().to_string(), "outcome-unknown: evidence-gap");
    primary
        .set_restore_decision(&RestoreDecision::Serve)
        .await
        .unwrap();
    let mut tx = primary.sequenced(space, lease).await.unwrap();
    tx.append_ciphertext(DedupKey([7; 32]), vec![7])
        .await
        .unwrap();
    tx.commit().await.unwrap();
    primary.set_restore_decision(&closed).await.unwrap();
}

pub async fn verify_restart<P: RestoreStore + JournalApplier>(primary: &P) {
    assert_eq!(
        primary.restore_refusal().await.unwrap(),
        Some(Outcome::OutcomeUnknown {
            reason: Some(rtk_types::UnknownReason::EvidenceGap)
        })
    );
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([77; 32]));
    primary
        .sequenced(fixtures::space(), lease)
        .await
        .unwrap()
        .commit()
        .await
        .unwrap();
    assert_eq!(
        primary
            .begin_apply(JournalKind::Authority, Scope::Deployment, Some(lease))
            .await
            .err()
            .unwrap()
            .outcome()
            .to_string(),
        "outcome-unknown: evidence-gap"
    );
    assert_eq!(
        primary
            .read_space_from(fixtures::space(), Seq(0), 10)
            .await
            .unwrap()
            .len(),
        3
    );
}
