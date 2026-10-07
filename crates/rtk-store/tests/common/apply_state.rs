use rtk_proto::{AuthorityEvent, BrokerId, BurnNotice, BurnTriggerClass};
use rtk_store::*;
use rtk_types::{DeviceId, Generation, HasOutcome, HeaderDigest, Outcome, Seq, SpaceId, Timestamp};

fn apply<'a, T: ApplyTxn>(tx: &'a mut T, entry: &'a JournalEntry) -> ApplyFuture<'a> {
    Box::pin(async move {
        let event = AuthorityEvent::from_body(entry.body())
            .map_err(|e| StoreError::Invalid(e.to_string()))?;
        if let AuthorityEvent::Burn(notice) = event {
            tx.burn_ciphertext(notice.seq).await?;
            let old = tx
                .get_sequenced(StateTable::LedgerSlices, DedupKey([124; 32]))
                .await?
                .ok_or_else(|| StoreError::Invalid("missing ledger".into()))?;
            tx.put_sequenced(
                StateTable::LedgerSlices,
                DedupKey([124; 32]),
                vec![old[0] - 1],
            )
            .await?;
            let mut claim = tx
                .claim(rtk_types::RequestId::from_bytes([124; 16]))
                .await?
                .ok_or(StoreError::Fenced)?;
            claim.closed_at = Some(Timestamp::from_millis(200));
            tx.put_claim(claim).await?;
        }
        Ok(())
    })
}
pub async fn conformance<P: JournalApplier, J: JournalStore>(
    primary: &P,
    journal: &J,
    claim: SeqClaim,
) {
    let space = SpaceId::from_bytes([124; 16]);
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([124; 32]));
    let recipient = DeviceId::from_bytes([124; 16]);
    primary
        .advance_generation(space, lease.generation, lease.holder)
        .await
        .unwrap();
    journal
        .advance_generation(Scope::Space(space), lease.generation, lease.holder)
        .await
        .unwrap();
    let mut tx = primary.sequenced(space, lease).await.unwrap();
    let item = tx
        .append_ciphertext(DedupKey([124; 32]), b"ciphertext".to_vec())
        .await
        .unwrap();
    tx.queue_pointer(QueuePointer {
        recipient,
        seq: item.seq,
    })
    .await
    .unwrap();
    tx.put_claim(claim).await.unwrap();
    tx.put(StateTable::LedgerSlices, DedupKey([124; 32]), vec![2])
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let event = AuthorityEvent::Burn(BurnNotice {
        space,
        seq: item.seq,
        header_digest: HeaderDigest::from_bytes([124; 32]),
        trigger_class: BurnTriggerClass::Explicit,
        authorization_ref: [124; 32],
    });
    rtk_env::failpoints::set(
        "journal.after_domain_write",
        rtk_env::failpoints::Action::Error,
    );
    let failed = commit_authority_event(
        primary,
        journal,
        lease,
        &event,
        |_| Box::pin(async { Ok(()) }),
        &apply,
    )
    .await;
    rtk_env::failpoints::remove("journal.after_domain_write");
    assert!(failed.is_err());
    assert_eq!(
        primary
            .read_space_from(space, Seq(0), 10)
            .await
            .unwrap()
            .len(),
        1
    );
    let mut tx = primary.sequenced(space, lease).await.unwrap();
    assert_eq!(
        tx.get(StateTable::LedgerSlices, DedupKey([124; 32]))
            .await
            .unwrap(),
        Some(vec![2])
    );
    assert_eq!(tx.queue(recipient).await.unwrap(), vec![item.seq]);
    assert!(
        tx.get_claim(rtk_types::RequestId::from_bytes([124; 16]))
            .await
            .unwrap()
            .unwrap()
            .closed_at
            .is_none()
    );
    tx.commit().await.unwrap();
    replay_journal(
        primary,
        journal,
        JournalKind::Authority,
        Scope::Space(space),
        &apply,
    )
    .await
    .unwrap();
    replay_journal(
        primary,
        journal,
        JournalKind::Authority,
        Scope::Space(space),
        &apply,
    )
    .await
    .unwrap();
    assert!(
        primary
            .read_space_from(space, Seq(0), 10)
            .await
            .unwrap()
            .is_empty()
    );
    let mut tx = primary.sequenced(space, lease).await.unwrap();
    assert_eq!(
        tx.get(StateTable::LedgerSlices, DedupKey([124; 32]))
            .await
            .unwrap(),
        Some(vec![1])
    );
    assert!(tx.queue(recipient).await.unwrap().is_empty());
    assert_eq!(
        tx.get_claim(rtk_types::RequestId::from_bytes([124; 16]))
            .await
            .unwrap()
            .unwrap()
            .closed_at,
        Some(Timestamp::from_millis(200))
    );
    assert_eq!(
        tx.append_ciphertext(DedupKey([124; 32]), b"revival".to_vec())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::BurnedBeforeDelivery
    );
    drop(tx);
    let mut tx = primary.sequenced(space, lease).await.unwrap();
    assert_eq!(
        tx.append_ciphertext(DedupKey([125; 32]), vec![125])
            .await
            .unwrap()
            .seq,
        Seq(2)
    );
    tx.commit().await.unwrap();
    let head = journal.head(Scope::Space(space)).await.unwrap();
    let denied = commit_journal_first(
        primary,
        journal,
        JournalKind::Authority,
        lease,
        (Scope::Space(space), DedupKey([126; 32]), vec![126]),
        |_| Box::pin(async { Err(StoreError::Refused(Outcome::PolicyDenied)) }),
        &apply,
    )
    .await
    .unwrap_err();
    assert_eq!(denied.outcome(), Outcome::PolicyDenied);
    assert_eq!(journal.head(Scope::Space(space)).await.unwrap(), head);
}
