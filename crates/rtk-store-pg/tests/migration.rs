mod support;
#[tokio::test]
async fn unmarked_primary_is_refused_without_modifying_the_database() {
    use rtk_types::{HasOutcome, Outcome};
    let mut cluster = match rtk_testkit::PgCluster::start().await {
        Ok(c) => c,
        Err(skip) => return skip.report(),
    };
    let tls = support::TlsPools::configure(&mut cluster).await;
    let db = cluster.create_database().await;
    let connection = cluster.connect(&db).await;
    connection.batch_execute("CREATE TABLE sequenced_dedup(space_id BYTEA NOT NULL,dedup_key BYTEA NOT NULL,value BYTEA NOT NULL,PRIMARY KEY(space_id,dedup_key))").await.unwrap();
    connection
        .execute(
            "INSERT INTO sequenced_dedup VALUES ($1,$2,$3)",
            &[
                &[1u8; 16].as_slice(),
                &[1u8; 32].as_slice(),
                &b"prior-result".as_slice(),
            ],
        )
        .await
        .unwrap();
    connection.batch_execute("CREATE TABLE space_log(space_id BYTEA NOT NULL,seq BIGINT NOT NULL,generation BIGINT NOT NULL,dedup_key BYTEA NOT NULL,ciphertext BYTEA NOT NULL,PRIMARY KEY(space_id,seq),UNIQUE(space_id,dedup_key))").await.unwrap();
    connection
        .execute(
            "INSERT INTO space_log VALUES ($1,1,1,$2,$3)",
            &[
                &[1u8; 16].as_slice(),
                &[1u8; 32].as_slice(),
                &b"old-cipher".as_slice(),
            ],
        )
        .await
        .unwrap();
    let pool = tls.pool(cluster.config(&db), 2);
    let error = rtk_store_pg::PostgresPrimaryStore::check_layout(&pool)
        .await
        .unwrap_err();
    assert_eq!(error.outcome(), Outcome::CapabilityAbsent);
    let error = rtk_store_pg::PostgresPrimaryStore::from_pool(pool)
        .await
        .err()
        .unwrap();
    assert_eq!(error.outcome(), Outcome::CapabilityAbsent);
    assert!(error.to_string().contains("development build"));
    assert!(error.to_string().contains("Set it up anew"));
    let unchanged: bool = connection.query_one(
        "SELECT to_regclass('rtk_primary_layout') IS NULL AND to_regclass('restore_gate') IS NULL
         AND NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='space_log' AND column_name='burned')
         AND (SELECT ciphertext FROM space_log WHERE seq=1)=$1",
        &[&b"old-cipher".as_slice()],
    ).await.unwrap().get(0);
    assert!(unchanged);
    let prior: Vec<u8> = connection
        .query_one(
            "SELECT value FROM sequenced_dedup WHERE space_id=$1",
            &[&[1u8; 16].as_slice()],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(prior, b"prior-result");
}
