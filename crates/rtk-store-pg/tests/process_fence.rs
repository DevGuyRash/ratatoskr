#[path = "../../rtk-store/tests/common/process_fence.rs"]
mod fencing;
mod support;
use rtk_store::{JournalStore, Scope};
use rtk_store_pg::{PostgresJournalStore, PostgresPrimaryStore};
#[tokio::test]
async fn fence_child() {
    let Ok(mode) = std::env::var("RTK_STORE_TEST_ROLE") else {
        return;
    };
    let root = std::fs::read(std::env::var("RTK_STORE_TEST_ROOT").unwrap()).unwrap();
    let primary = PostgresPrimaryStore::from_pool(support::pool_from_root(
        std::env::var("RTK_STORE_TEST_PRIMARY")
            .unwrap()
            .parse()
            .unwrap(),
        root.clone(),
    ))
    .await
    .unwrap();
    let journal = PostgresJournalStore::from_pool(
        support::pool_from_root(
            std::env::var("RTK_STORE_TEST_JOURNAL")
                .unwrap()
                .parse()
                .unwrap(),
            root,
        ),
        &primary,
    )
    .await
    .unwrap();
    fencing::child(primary, journal, &mode).await;
}
#[tokio::test]
async fn postgres_two_processes_pause_commit_then_fence_old_holder() {
    let mut cluster = match rtk_testkit::PgCluster::start().await {
        Ok(c) => c,
        Err(skip) => return skip.report(),
    };
    let tls = support::TlsPools::configure(&mut cluster).await;
    let primary_db = cluster.create_database().await;
    let journal_db = cluster.create_database().await;
    let primary = PostgresPrimaryStore::from_pool(tls.pool(cluster.config(&primary_db), 4))
        .await
        .unwrap();
    let journal =
        PostgresJournalStore::from_pool(tls.pool(cluster.config(&journal_db), 4), &primary)
            .await
            .unwrap();
    let lease = fencing::lease(1);
    primary
        .advance_generation(fencing::space(), lease.generation, lease.holder)
        .await
        .unwrap();
    journal
        .advance_generation(
            Scope::Space(fencing::space()),
            lease.generation,
            lease.holder,
        )
        .await
        .unwrap();
    let root = cluster.primary().data_dir().join("test-root.der");
    std::fs::write(&root, tls.root()).unwrap();
    let config = |db: &str| {
        format!(
            "host=127.0.0.1 port={} user=postgres dbname={db}",
            cluster.primary().port()
        )
    };
    fencing::processes(&[
        ("RTK_STORE_TEST_PRIMARY", config(&primary_db)),
        ("RTK_STORE_TEST_JOURNAL", config(&journal_db)),
        ("RTK_STORE_TEST_ROOT", root.to_string_lossy().into_owned()),
    ])
    .await;
    let rows = primary
        .read_space_from(fencing::space(), rtk_types::Seq(0), 10)
        .await
        .unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].generation, lease.generation);
    assert_eq!(rows[1].generation, fencing::lease(2).generation);
}
