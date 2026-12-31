//! PRD §§7.11, 15.2. A slow shared register must release the custodian's decision lock.
#![cfg(all(feature = "test-support", feature = "adapter-reference"))]
mod common;

#[tokio::test]
async fn a_stalled_head_read_releases_the_lock_and_the_next_call_refreshes() {
    let env = common::Env::new();
    let mut config = env.config();
    config.deployment_keys = Some(std::sync::Arc::new(rtk_crypto::MemoryKeyStore::new()));
    let custodian = rtk_custodian::Custodian::open(config).await.unwrap();
    let pause = rtk_env::failpoints::pause("custodian.store.before_head");
    let answer = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        custodian.discard_closed_issuance(),
    )
    .await
    .expect("the installed caller must see the refusal");
    assert!(pause.entered());
    assert_eq!(answer.unwrap_err().outcome, rtk_types::Outcome::Overloaded);
    assert_eq!(custodian.halted().await, None);
    drop(pause);
    assert_eq!(custodian.discard_closed_issuance().await.unwrap(), 0);
}
