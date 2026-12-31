//! PRD §§15.3 W7 and 19. Force two processes into the same fenced transaction
//! on the promoted store, then try the old lease again after deposition.
use super::common::{PgEnv, WAIT};
use rtk_proto::{BrokerId, DedupKey};
use rtk_store::{PrimaryStore, SequencedTxn, SequencerLease, StoreError};
use rtk_store_pg::PostgresPrimaryStore;
use rtk_types::{Generation, Seq, SpaceId};
use std::{io::Read as _, path::PathBuf, process::Stdio, time::Duration};
use tokio::io::AsyncWriteExt as _;

const ROLE: &str = "RTK_W7_DUPLICATE_CONNINFO";
const KEY: DedupKey = DedupKey([87; 32]);

fn space() -> SpaceId {
    SpaceId::from_bytes([87; 16])
}

fn lease() -> SequencerLease {
    SequencerLease::new(Generation(1), BrokerId::from_bytes([87; 32]))
}

pub async fn child() -> bool {
    let Ok(conninfo) = std::env::var(ROLE) else {
        return false;
    };
    let path = PathBuf::from(std::env::var_os("RTK_W7_ROOT").unwrap());
    let root = std::fs::read(&path).unwrap();
    let pool = rtk_broker::pg::pool_with_roots(&conninfo, vec![root.into()], None, 1).unwrap();
    let primary = PostgresPrimaryStore::from_pool(pool).await.unwrap();
    // Store construction takes schema locks. Finish it before the parent
    // opens its transaction, then wait for its writes to hold the row.
    std::fs::write(path.with_extension("ready"), []).unwrap();
    let mut go = [0];
    std::io::stdin().read_exact(&mut go).unwrap();
    assert_eq!(go, [1]);
    let mut tx = primary.sequenced(space(), lease()).await.unwrap();
    // The first writer's dedup result and log entry must both be visible.
    assert_eq!(tx.get_dedup(KEY).await.unwrap(), Some(vec![1]));
    assert_eq!(tx.put_dedup(KEY, vec![2]).await.unwrap(), vec![1]);
    assert_eq!(tx.ciphertext(Seq(1)).await.unwrap(), Some(vec![1]));
    let second = tx
        .append_ciphertext(DedupKey([88; 32]), vec![2])
        .await
        .unwrap();
    assert_eq!(second.seq, Seq(2));
    tx.commit().await.unwrap();
    true
}

pub async fn race(pg: &PgEnv) {
    let primary = PostgresPrimaryStore::from_pool(pg.pool(&pg.primary, 1))
        .await
        .unwrap();
    let lease = lease();
    primary.ensure_space(space()).await.unwrap();
    primary
        .advance_generation(space(), lease.generation, lease.holder)
        .await
        .unwrap();
    let dir = rtk_testkit::private_tempdir().unwrap();
    let root = dir.path().join("ca.der");
    std::fs::write(&root, &pg.root).unwrap();
    let mut other = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "w7_postgres_cluster", "--nocapture"])
        .env(
            ROLE,
            format!(
                "{} application_name=rtk_w7_duplicate",
                pg.conninfo(&pg.primary)
            ),
        )
        .env("RTK_W7_ROOT", &root)
        .stdin(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    tokio::time::timeout(WAIT, async {
        while !root.with_extension("ready").exists() {
            assert!(
                other.try_wait().unwrap().is_none(),
                "duplicate exited before setup"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("duplicate process initialized");
    let mut tx = primary.sequenced(space(), lease).await.unwrap();
    let first = tx.append_ciphertext(KEY, vec![1]).await.unwrap();
    assert_eq!(first.seq, Seq(1));
    tx.put_dedup(KEY, vec![1]).await.unwrap();

    other.stdin.take().unwrap().write_all(&[1]).await.unwrap();
    let db = pg.cluster.connect(&pg.primary).await;
    tokio::time::timeout(WAIT, async {
        loop {
            assert!(
                other.try_wait().unwrap().is_none(),
                "duplicate exited before waiting for the fence"
            );
            let blocking = db
                .query_one(
                    "SELECT EXISTS(SELECT 1 FROM pg_stat_activity
              WHERE application_name='rtk_w7_duplicate' AND wait_event_type='Lock'
              AND query ILIKE '%FOR UPDATE%' AND cardinality(pg_blocking_pids(pid)) > 0)",
                    &[],
                )
                .await
                .unwrap();
            if blocking.get::<_, bool>(0) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the second process must wait for the first holder");
    tx.commit().await.unwrap();
    assert!(
        tokio::time::timeout(WAIT, other.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    primary
        .advance_generation(space(), Generation(2), BrokerId::from_bytes([88; 32]))
        .await
        .unwrap();
    assert!(matches!(
        primary.sequenced(space(), lease).await,
        Err(StoreError::Fenced)
    ));
    let rows = primary.read_space_from(space(), Seq(1), 3).await.unwrap();
    assert_eq!(rows.len(), 2);
    for (item, expected) in rows.iter().zip([1, 2]) {
        assert_eq!(item.generation, Generation(1));
        assert_eq!(item.seq, Seq(expected.into()));
        assert_eq!(item.ciphertext, [expected]);
    }
    eprintln!(
        "W7 two processes sharing one lease serialized; stale holder fenced after succession"
    );
}
