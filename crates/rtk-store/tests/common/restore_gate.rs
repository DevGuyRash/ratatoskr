#[path = "../../../rtk-proto/tests/common/mod.rs"]
mod fixtures;
use rtk_proto::{AttemptEvent, BrokerId, EvidenceEvent, Signed};
use rtk_store::*;
use rtk_types::{EffectClass, Generation, HasOutcome, Outcome, Seq};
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
        Qualification::LocalOnly,
        Qualification::LocalOnly,
        vec![],
    );
    let compute = Arc::new(
        rtk_crypto::ComputePool::new(1.try_into().unwrap(), 16.try_into().unwrap()).unwrap(),
    );
    for (decision, expected) in [
        (closed.clone(), "outcome-unknown: evidence-gap"),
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
            1
        );
        let error = primary
            .sequenced(space, lease)
            .await
            .err()
            .expect("new claims refused at transaction admission");
        assert_eq!(error.outcome().to_string(), expected);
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
    assert!(primary.sequenced(fixtures::space(), lease).await.is_err());
    assert!(
        primary
            .begin_apply(JournalKind::Authority, Scope::Deployment, Some(lease))
            .await
            .is_err()
    );
    assert_eq!(
        primary
            .read_space_from(fixtures::space(), Seq(0), 10)
            .await
            .unwrap()
            .len(),
        2
    );
}
