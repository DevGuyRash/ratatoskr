use rtk_proto::BrokerId;
use rtk_store::*;
use rtk_types::{Generation, HasOutcome, Seq, SpaceId};
pub async fn committed_ack_loss<P: PrimaryStore>(primary: &P) {
    let space = SpaceId::from_bytes([91; 16]);
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([92; 32]));
    primary
        .advance_generation(space, lease.generation, lease.holder)
        .await
        .unwrap();
    let mut tx = primary.sequenced(space, lease).await.unwrap();
    tx.append_ciphertext(DedupKey([93; 32]), vec![93])
        .await
        .unwrap();
    rtk_env::failpoints::set("sequenced.after_commit", rtk_env::failpoints::Action::Error);
    let error = tx.commit().await.unwrap_err();
    rtk_env::failpoints::remove("sequenced.after_commit");
    assert_eq!(error.outcome().to_string(), "outcome-unknown");
    assert_eq!(
        primary
            .read_space_from(space, Seq(0), 10)
            .await
            .unwrap()
            .len(),
        1
    );
    let mut retry = primary.sequenced(space, lease).await.unwrap();
    assert_eq!(
        retry
            .append_ciphertext(DedupKey([93; 32]), vec![93])
            .await
            .unwrap()
            .seq,
        Seq(1)
    );
    retry.commit().await.unwrap();
    assert_eq!(
        primary
            .read_space_from(space, Seq(0), 10)
            .await
            .unwrap()
            .len(),
        1
    );
}
