#[path = "../../rtk-store/tests/common/dedup_lookup.rs"]
mod lookup;
mod support;

#[tokio::test]
async fn fresh_append_cost_is_independent_of_journal_length() {
    let mut cluster = match rtk_testkit::PgCluster::start().await {
        Ok(cluster) => cluster,
        Err(skip) => return skip.report(),
    };
    let tls = support::TlsPools::configure(&mut cluster).await;
    for entries in lookup::LENGTHS {
        let db = cluster.create_database().await;
        let jd = cluster.create_database().await;
        let primary =
            rtk_store_pg::PostgresPrimaryStore::from_pool(tls.pool(cluster.config(&db), 4))
                .await
                .unwrap();
        let pool = tls.pool(cluster.config(&jd), 4);
        let journal = rtk_store_pg::PostgresJournalStore::from_pool(pool.clone(), &primary)
            .await
            .unwrap();
        lookup::seed(&primary, &journal, entries).await;
        // A historical page scan would decode this unrelated, already-applied body and fail.
        pool.get()
            .await
            .unwrap()
            .execute(
                "UPDATE journal_entries SET body=$1 WHERE position=1",
                &[&[0_u8].as_slice()],
            )
            .await
            .unwrap();
        lookup::fresh_append(&primary, &journal, entries).await;
    }
}
