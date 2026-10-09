mod support;

#[tokio::test]
async fn label_history_and_exposure_tables_exist() {
    let mut cluster = match rtk_testkit::PgCluster::start().await {
        Ok(c) => c,
        Err(skip) => return skip.report(),
    };
    let tls = support::TlsPools::configure(&mut cluster).await;
    let database = cluster.create_database().await;
    let pool = tls.pool(cluster.config(&database), 4);
    let _primary = rtk_store_pg::PostgresPrimaryStore::from_pool(pool.clone())
        .await
        .unwrap();
    let client = pool.get().await.unwrap();
    let count: i64 = client.query_one("SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_name IN ('label_history','exposure_marks')", &[]).await.unwrap().get(0);
    assert_eq!(
        count, 2,
        "both permanent histories must have dedicated tables"
    );
}

#[path = "../../rtk-store/tests/common/label_records.rs"]
mod records;
#[tokio::test]
async fn immutable_records_survive_restart_and_sql_mutations() {
    let mut cluster = match rtk_testkit::PgCluster::start().await {
        Ok(c) => c,
        Err(skip) => return skip.report(),
    };
    let tls = support::TlsPools::configure(&mut cluster).await;
    let database = cluster.create_database().await;
    let pool = tls.pool(cluster.config(&database), 4);
    let primary = rtk_store_pg::PostgresPrimaryStore::from_pool(pool.clone())
        .await
        .unwrap();
    records::persist(&primary).await;
    let client = pool.get().await.unwrap();
    for table in ["label_history", "exposure_marks"] {
        for sql in [
            format!("UPDATE {table} SET value=decode('00','hex')"),
            format!("DELETE FROM {table}"),
            format!("TRUNCATE {table}"),
        ] {
            assert!(client.execute(&sql, &[]).await.is_err(), "{sql}");
        }
    }
    drop(client);
    drop(primary);
    pool.close();
    cluster.stop("primary").await;
    cluster.restart("primary").await;
    let primary =
        rtk_store_pg::PostgresPrimaryStore::from_pool(tls.pool(cluster.config(&database), 4))
            .await
            .unwrap();
    records::verify(&primary).await;
}
