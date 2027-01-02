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

#[tokio::test]
async fn released_layouts_roll_back_every_interrupted_step_and_refuse_newer_stores() {
    use rtk_store_pg::{PostgresJournalStore, PostgresPrimaryStore};
    use rtk_types::{Seq, SpaceId};
    let mut cluster = match rtk_testkit::PgCluster::start().await {
        Ok(c) => c,
        Err(skip) => return skip.report(),
    };
    let tls = support::TlsPools::configure(&mut cluster).await;
    let db = cluster.create_database().await;
    let connection = cluster.connect(&db).await;
    let pool = tls.pool(cluster.config(&db), 3);
    connection.batch_execute("CREATE TABLE rtk_primary_layout(version INTEGER NOT NULL);
        INSERT INTO rtk_primary_layout VALUES(1);
        CREATE TABLE space_log(space_id BYTEA,seq BIGINT,generation BIGINT,dedup_key BYTEA,ciphertext BYTEA,burned BOOLEAN DEFAULT false,PRIMARY KEY(space_id,seq),UNIQUE(space_id,dedup_key));
        INSERT INTO space_log VALUES(decode(repeat('00',16),'hex'),1,1,decode(repeat('00',32),'hex'),decode('010203','hex'),false);").await.unwrap();
    for target in [2, 3] {
        connection
            .batch_execute(&format!(
                "ALTER TABLE rtk_primary_layout ADD CONSTRAINT interrupt CHECK(version<>{target})"
            ))
            .await
            .unwrap();
        assert!(PostgresPrimaryStore::from_pool(pool.clone()).await.is_err());
        let unchanged:bool = connection.query_one("SELECT version=1 AND to_regclass('dedup_expiry') IS NULL AND to_regclass('queue_by_message') IS NULL FROM rtk_primary_layout",&[]).await.unwrap().get(0);
        assert!(unchanged);
        connection
            .batch_execute("ALTER TABLE rtk_primary_layout DROP CONSTRAINT interrupt")
            .await
            .unwrap();
    }
    let store = PostgresPrimaryStore::from_pool(pool.clone()).await.unwrap();
    let items = store
        .read_space_from(SpaceId::from_bytes([0; 16]), Seq(1), 1)
        .await
        .unwrap();
    assert_eq!(items[0].ciphertext, [1, 2, 3]);
    let complete: bool = connection.query_one("SELECT version=3 AND to_regclass('dedup_expiry') IS NOT NULL AND to_regclass('queue_by_message') IS NOT NULL FROM rtk_primary_layout",&[]).await.unwrap().get(0);
    assert!(complete);
    connection.batch_execute("CREATE TABLE rtk_journal_layout(version INTEGER NOT NULL CONSTRAINT interrupt CHECK(version<>2));
        INSERT INTO rtk_journal_layout VALUES(1);
        CREATE TABLE journal_entries(scope BYTEA,position BIGINT,generation BIGINT,prev_hash BYTEA,dedup_key BYTEA,body BYTEA,hash BYTEA,PRIMARY KEY(scope,position),UNIQUE(scope,dedup_key));
        INSERT INTO journal_entries VALUES('a',1,1,'b','c','unchanged','d');").await.unwrap();
    assert!(matches!(
        PostgresJournalStore::from_pool(pool.clone(), &store).await,
        Err(rtk_store::StoreError::Unavailable)
    ));
    let unchanged: bool = connection
        .query_one(
            "SELECT version=1 AND to_regclass('journal_beside') IS NULL FROM rtk_journal_layout",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(unchanged);
    connection
        .batch_execute("ALTER TABLE rtk_journal_layout DROP CONSTRAINT interrupt")
        .await
        .unwrap();
    drop(
        PostgresJournalStore::from_pool(pool.clone(), &store)
            .await
            .unwrap(),
    );
    let complete: bool = connection.query_one("SELECT version=2 AND to_regclass('journal_beside') IS NOT NULL AND (SELECT body FROM journal_entries)='unchanged' FROM rtk_journal_layout",&[]).await.unwrap().get(0);
    assert!(complete);
    connection
        .batch_execute(
            "UPDATE rtk_journal_layout SET version=3; UPDATE rtk_primary_layout SET version=4",
        )
        .await
        .unwrap();
    assert!(
        PostgresJournalStore::from_pool(pool.clone(), &store)
            .await
            .unwrap_err()
            .to_string()
            .contains("newer version")
    );
    assert!(
        PostgresPrimaryStore::from_pool(pool)
            .await
            .unwrap_err()
            .to_string()
            .contains("newer version")
    );
    let unchanged:bool = connection.query_one("SELECT version=4 AND (SELECT version FROM rtk_journal_layout)=3 AND (SELECT ciphertext FROM space_log)=decode('010203','hex') FROM rtk_primary_layout",&[]).await.unwrap().get(0);
    assert!(unchanged);
}

#[tokio::test]
async fn index_builds_keep_the_database_timeout_even_after_preflight() {
    use rtk_store_pg::PostgresPrimaryStore;
    let mut cluster = match rtk_testkit::PgCluster::start().await {
        Ok(c) => c,
        Err(skip) => return skip.report(),
    };
    let tls = support::TlsPools::configure(&mut cluster).await;
    for limit in ["0", "45min"] {
        let db = cluster.create_database().await;
        let connection = cluster.connect(&db).await;
        // Check inside the transaction that builds and marks both indexes.
        connection
            .batch_execute(&format!(
                "ALTER DATABASE \"{db}\" SET transaction_timeout = '{limit}';
             CREATE TABLE rtk_primary_layout(version INTEGER NOT NULL CHECK (
                 version=1 OR current_setting('transaction_timeout')='{limit}'));
             INSERT INTO rtk_primary_layout VALUES(1);"
            ))
            .await
            .unwrap();
        let pool = tls.pool(cluster.config(&db), 1);
        PostgresPrimaryStore::check_layout(&pool).await.unwrap();
        PostgresPrimaryStore::from_pool(pool).await.unwrap();
        let complete: bool = connection.query_one(
            "SELECT version=3 AND to_regclass('queue_by_message') IS NOT NULL FROM rtk_primary_layout",
            &[],
        ).await.unwrap().get(0);
        assert!(complete);
    }
}
