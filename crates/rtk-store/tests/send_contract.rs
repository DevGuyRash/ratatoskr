use rtk_proto::BrokerId;
use rtk_store::{JournalApplier, JournalStore, PrimaryStore, Scope, SequencedTxn, SequencerLease};
use rtk_types::{Generation, Seq, SpaceId};

async fn generic_actor<P: JournalApplier + 'static, J: JournalStore + 'static>(
    primary: P,
    journal: J,
) {
    tokio::spawn(async move {
        let space = SpaceId::from_bytes([7; 16]);
        let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([7; 32]));
        PrimaryStore::ensure_space(&primary, space).await.unwrap();
        PrimaryStore::advance_generation(&primary, space, lease.generation, lease.holder)
            .await
            .unwrap();
        let txn = primary.sequenced(space, lease).await.unwrap();
        txn.commit().await.unwrap();
        assert!(
            PrimaryStore::read_space_from(&primary, space, Seq(0), 10)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            primary
                .applied_head(rtk_store::JournalKind::Authority, Scope::Space(space))
                .await
                .unwrap()
                .position,
            0
        );
        assert_eq!(journal.head(Scope::Space(space)).await.unwrap().position, 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn generic_storage_actor_is_send_and_can_fence_and_read() {
    generic_actor(
        rtk_store::SqlitePrimaryStore::in_memory().unwrap(),
        rtk_store::SqliteJournalStore::in_memory().unwrap(),
    )
    .await;
}
