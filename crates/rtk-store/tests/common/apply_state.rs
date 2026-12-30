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
async fn batched_journal_state<P: JournalApplier>(primary: &P) {
    let scope = Scope::Deployment;
    let kind = JournalKind::Authority;
    let a = DedupKey([7; 32]);
    let b = DedupKey([3; 32]);
    let missing = DedupKey([2; 32]);
    let keys = [a, missing, b, a];
    let read = || primary.states(kind, scope, &keys);
    assert_eq!(read().await.unwrap(), vec![None; 4]);
    let mut tx = primary.begin_apply(kind, scope, None).await.unwrap();
    tx.put_many([(a, vec![1]), (b, vec![2])].into())
        .await
        .unwrap();
    let expected = vec![Some(vec![1]), None, Some(vec![2]), Some(vec![1])];
    assert_eq!(tx.get_many(&keys).await.unwrap(), expected);
    tx.commit().await.unwrap();
    assert_eq!(read().await.unwrap(), expected);
    assert_eq!(
        primary
            .states(JournalKind::Evidence, scope, &keys)
            .await
            .unwrap(),
        vec![None; 4]
    );
    let mut tx = primary.begin_apply(kind, scope, None).await.unwrap();
    tx.put_many([(a, vec![4]), (missing, vec![5])].into())
        .await
        .unwrap();
    assert_eq!(tx.get(a).await.unwrap(), Some(vec![4]));
    drop(tx);
    assert_eq!(read().await.unwrap(), expected);
    assert!(primary.states(kind, scope, &[]).await.unwrap().is_empty());
}

pub async fn conformance<P: JournalApplier, J: JournalStore>(
    primary: &P,
    journal: &J,
    claim: SeqClaim,
) {
    transfer_at_tip(primary).await;
    batched_journal_state(primary).await;
    messages(primary, journal).await;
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
    tx.queue_recipients(item.seq, vec![recipient], 128)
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
    // The index follows the independent append, including the rolled-back burn.
    // It also holds the earlier evidence scope. A stale acknowledgment cannot
    // erase a later position, and retiring a page cannot shift the next one.
    let scope = Scope::Space(space);
    let first = journal.pending_applications(None, 1).await.unwrap();
    assert_eq!(first, [(scope, Some(1))]);
    journal
        .acknowledge_applications(&[(scope, 0)])
        .await
        .unwrap();
    assert_eq!(journal.pending_applications(None, 1).await.unwrap(), first);
    let evidence = Scope::Space(message_item().space);
    let next = journal.pending_applications(Some(scope), 1).await.unwrap();
    assert_eq!(next, [(evidence, Some(1))]);
    journal
        .acknowledge_applications(&[(evidence, 1)])
        .await
        .unwrap();
    assert_eq!(journal.pending_applications(None, 2).await.unwrap(), first);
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
    journal
        .acknowledge_applications(&[(scope, head.position)])
        .await
        .unwrap();
    assert!(
        journal
            .pending_applications(None, 1)
            .await
            .unwrap()
            .is_empty()
    );
}

fn message_item() -> SequencedItem {
    SequencedItem {
        space: SpaceId::from_bytes([125; 16]),
        seq: Seq(1),
        generation: Generation(1),
        dedup_key: DedupKey([125; 32]),
        ciphertext: b"E1 completion notice".to_vec(),
    }
}
fn apply_sequenced<'a, T: ApplyTxn>(tx: &'a mut T, _entry: &'a JournalEntry) -> ApplyFuture<'a> {
    Box::pin(async move {
        tx.apply_sequenced(
            message_item(),
            vec![DeviceId::from_bytes([125; 16])],
            b"accepted".to_vec(),
        )
        .await?;
        tx.put(DedupKey([126; 32]), b"consumed".to_vec()).await
    })
}
async fn messages<P: JournalApplier, J: JournalStore>(primary: &P, journal: &J) {
    let item = message_item();
    let scope = Scope::Space(item.space);
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([125; 32]));
    primary
        .advance_generation(item.space, lease.generation, lease.holder)
        .await
        .unwrap();
    journal
        .advance_generation(scope, lease.generation, lease.holder)
        .await
        .unwrap();
    let mut tx = primary
        .begin_apply(JournalKind::Evidence, scope, Some(lease))
        .await
        .unwrap();
    tx.apply_sequenced(
        item.clone(),
        vec![DeviceId::from_bytes([125; 16])],
        b"accepted".to_vec(),
    )
    .await
    .unwrap();
    drop(tx);
    assert!(
        primary
            .read_space_from(item.space, Seq(0), 8)
            .await
            .unwrap()
            .is_empty(),
        "preparation rolls back"
    );
    commit_journal_first(
        primary,
        journal,
        JournalKind::Evidence,
        lease,
        (
            scope,
            DedupKey([127; 32]),
            b"operation plus consumption".to_vec(),
        ),
        |_| Box::pin(async { Ok(()) }),
        &apply_sequenced,
    )
    .await
    .unwrap();
    replay_journal(
        primary,
        journal,
        JournalKind::Evidence,
        scope,
        &apply_sequenced,
    )
    .await
    .unwrap();
    assert_eq!(
        primary
            .read_space_from(item.space, Seq(0), 8)
            .await
            .unwrap(),
        vec![item.clone()]
    );
    assert_eq!(
        primary
            .state(JournalKind::Evidence, scope, DedupKey([126; 32]))
            .await
            .unwrap(),
        Some(b"consumed".to_vec())
    );
    let mut tx = primary.sequenced(item.space, lease).await.unwrap();
    let recipient = DeviceId::from_bytes([125; 16]);
    assert_eq!(tx.queue(recipient).await.unwrap(), vec![Seq(1)]);
    assert_eq!(
        tx.get_dedup(item.dedup_key).await.unwrap(),
        Some(b"accepted".to_vec())
    );
    tx.set_cursor(recipient, Seq(1)).await.unwrap();
    tx.prune_acknowledged(recipient).await.unwrap();
    tx.commit().await.unwrap();
    let mut tx = primary
        .begin_apply(JournalKind::Evidence, scope, Some(lease))
        .await
        .unwrap();
    tx.apply_sequenced(item.clone(), vec![recipient], b"accepted".to_vec())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut tx = primary.sequenced(item.space, lease).await.unwrap();
    assert!(
        tx.queue(recipient).await.unwrap().is_empty(),
        "replay never resurrects acknowledged pointers"
    );
    drop(tx);
    for wrong in [
        SequencedItem {
            generation: Generation(item.generation.0 + 1),
            ..item.clone()
        },
        SequencedItem {
            dedup_key: DedupKey([122; 32]),
            ..item.clone()
        },
        SequencedItem {
            ciphertext: b"conflict".to_vec(),
            ..item.clone()
        },
        SequencedItem {
            space: SpaceId::from_bytes([126; 16]),
            ..item.clone()
        },
    ] {
        let mut tx = primary
            .begin_apply(JournalKind::Evidence, scope, Some(lease))
            .await
            .unwrap();
        assert!(
            tx.apply_sequenced(wrong, vec![], b"accepted".to_vec())
                .await
                .is_err()
        );
    }
    let mut tx = primary
        .begin_apply(JournalKind::Evidence, scope, Some(lease))
        .await
        .unwrap();
    assert!(
        tx.apply_sequenced(
            item.clone(),
            vec![recipient],
            b"different acknowledgement".to_vec()
        )
        .await
        .is_err()
    );
    drop(tx);
    let mut tx = primary
        .begin_apply(JournalKind::Evidence, scope, Some(lease))
        .await
        .unwrap();
    tx.burn_ciphertext(item.seq).await.unwrap();
    tx.commit().await.unwrap();
    let mut tx = primary
        .begin_apply(JournalKind::Evidence, scope, Some(lease))
        .await
        .unwrap();
    tx.apply_sequenced(item.clone(), vec![recipient], b"accepted".to_vec())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(
        primary
            .read_space_from(item.space, Seq(0), 8)
            .await
            .unwrap()
            .is_empty(),
        "replaying a burned item cannot restore its ciphertext"
    );
    let mut tx = primary.sequenced(item.space, lease).await.unwrap();
    assert!(tx.queue(recipient).await.unwrap().is_empty());
    assert_eq!(
        tx.get_dedup(item.dedup_key).await.unwrap(),
        Some(b"accepted".to_vec())
    );
    drop(tx);
    primary
        .advance_generation(item.space, Generation(2), lease.holder)
        .await
        .unwrap();
    assert!(matches!(
        primary
            .begin_apply(JournalKind::Evidence, scope, Some(lease))
            .await,
        Err(StoreError::Fenced)
    ));
}

/// The same primary transaction reserves the move and cuts off the former writer.
async fn transfer_at_tip<P: JournalApplier>(primary: &P) {
    let space = SpaceId::from_bytes([218; 16]);
    let scope = Scope::Space(space);
    let old = SequencerLease::new(Generation(5), BrokerId([1; 32]));
    let new = SequencerLease::new(Generation(6), BrokerId([2; 32]));
    primary
        .advance_generation(space, old.generation, old.holder)
        .await
        .unwrap();
    let key = DedupKey([81; 32]);
    let begin = || primary.sequenced(space, old);
    let mut writer = begin().await.unwrap();
    writer.append_ciphertext(key, vec![7]).await.unwrap();
    writer.commit().await.unwrap();
    let tx = begin().await.unwrap();
    assert!(matches!(
        tx.transfer_space(new.holder, Seq(1), vec![9]).await,
        Err(StoreError::Fenced)
    ));
    // A transfer uses the normal sequenced commit, including its durability
    // decision. Refusal there rolls back both registers and the fence.
    let tx = begin().await.unwrap();
    rtk_env::failpoints::set(
        "sequenced.before_commit",
        rtk_env::failpoints::Action::Error,
    );
    let refused = tx.transfer_space(new.holder, Seq(2), vec![9]).await;
    rtk_env::failpoints::remove("sequenced.before_commit");
    assert!(matches!(refused, Err(StoreError::Backend(_))));
    assert!(
        primary
            .read_register(space, pending_transfer())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        primary
            .read_register(space, designated_broker())
            .await
            .unwrap()
            .is_none()
    );
    begin()
        .await
        .unwrap()
        .transfer_space(new.holder, Seq(2), vec![9])
        .await
        .unwrap();
    assert_eq!(
        primary
            .read_register(space, pending_transfer())
            .await
            .unwrap(),
        Some(vec![9])
    );
    assert!(matches!(begin().await, Err(StoreError::Fenced)));
    assert!(matches!(
        primary.sequenced(space, new).await,
        Err(StoreError::Fenced)
    ));
    assert!(matches!(
        primary
            .advance_generation(space, Generation(7), new.holder)
            .await,
        Err(StoreError::Fenced)
    ));
    // Authority replay is the only path allowed to release the pending fence.
    let mut tx = primary
        .begin_apply(JournalKind::Authority, scope, Some(new))
        .await
        .unwrap();
    tx.delete_sequenced(StateTable::Registers, pending_transfer())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(matches!(
        primary
            .advance_generation(space, Generation(7), old.holder)
            .await,
        Err(StoreError::Fenced)
    ));
    let mut tx = primary.sequenced(space, new).await.unwrap();
    assert_eq!(
        tx.append_ciphertext(DedupKey([82; 32]), vec![8])
            .await
            .unwrap()
            .seq,
        Seq(2)
    );
    tx.commit().await.unwrap();
}
