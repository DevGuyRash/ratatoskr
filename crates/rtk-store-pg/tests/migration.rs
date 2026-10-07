#[path = "../../rtk-store/tests/common/retention.rs"]
mod retention;
mod support;
#[tokio::test]
async fn pre_retention_database_reopens_with_its_prior_results_preserved() {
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
    let primary = rtk_store_pg::PostgresPrimaryStore::from_pool(tls.pool(cluster.config(&db), 2))
        .await
        .unwrap();
    assert_eq!(
        primary
            .read_space_from(
                rtk_types::SpaceId::from_bytes([1; 16]),
                rtk_types::Seq(0),
                10
            )
            .await
            .unwrap()[0]
            .ciphertext,
        b"old-cipher"
    );
    retention::conformance(&primary).await;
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
