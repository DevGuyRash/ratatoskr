use rtk_proto::BrokerId;
use rtk_store::*;
use rtk_types::Generation;
fn apply<'a, T: ApplyTxn>(tx: &'a mut T, e: &'a JournalEntry) -> ApplyFuture<'a> {
    Box::pin(async move { tx.put(e.dedup_key(), e.body().to_vec()).await })
}
pub async fn restore<P: JournalApplier, J: JournalStore>(primary: &P, restored: &P, journal: &J) {
    let lease = SequencerLease::new(Generation(500), BrokerId::from_bytes([5; 32]));
    journal
        .advance_generation(Scope::Deployment, lease.generation, lease.holder)
        .await
        .unwrap();
    commit_journal_first(
        primary,
        journal,
        JournalKind::Authority,
        lease,
        (Scope::Deployment, DedupKey([82; 32]), vec![82]),
        |_| Box::pin(async { Ok(()) }),
        &apply,
    )
    .await
    .unwrap();
    let witness = journal.head(Scope::Deployment).await.unwrap();
    replay_journal(
        restored,
        journal,
        JournalKind::Authority,
        Scope::Deployment,
        &apply,
    )
    .await
    .unwrap();
    assert_eq!(
        restored
            .state(
                JournalKind::Authority,
                Scope::Deployment,
                DedupKey([82; 32])
            )
            .await
            .unwrap(),
        Some(vec![82])
    );
    let health = inspect_journal(journal, Scope::Deployment, witness.position, Some(witness)).await;
    assert_eq!(
        decide_restore(
            &health,
            &health,
            journal.qualification(),
            journal.qualification(),
            vec![]
        ),
        RestoreDecision::Serve
    );
}
