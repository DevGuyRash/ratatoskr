//! §15.4 and §21.4. A guest-only volume accepts syncs into volatile memory.
//! A stopped image is the last durable point. Discarding the newer generation
//! simulates power loss without changing the host filesystem or durability flags.
#[path = "../../../rtk-store-pg/tests/support/mod.rs"]
mod pg;
use super::{OPERATOR, as_user, must, program};
use rtk_proto::BrokerId;
use rtk_store::{
    DedupKey, PrimaryStore, SequencedTxn, SequencerLease, SqlitePrimaryStore, StoreResult,
};
use rtk_store_pg::PostgresPrimaryStore;
use rtk_types::{Generation, Seq, SpaceId};
use std::{fs, path::Path, process::Command};

pub(super) fn launch() {
    must(Command::new("useradd").args([
        "--user-group",
        "--uid",
        &OPERATOR.to_string(),
        "operator",
    ]));
    let volume = tempfile::tempdir().unwrap();
    must(
        Command::new("mount")
            .args([
                "-t",
                "tmpfs",
                "-o",
                &format!("size=256M,uid={OPERATOR},mode=0700"),
                "volatile",
            ])
            .arg(volume.path()),
    );
    let postgres = fs::read_to_string("/proof/postgres-bin").unwrap();
    must(
        as_user(OPERATOR, program("program"))
            .arg("storage-child")
            .env("TMPDIR", volume.path())
            .env("RTK_PG_BIN", postgres),
    );
    must(Command::new("umount").arg(volume.path()));
}

fn space() -> SpaceId {
    SpaceId::from_bytes([4; 16])
}
fn lease() -> SequencerLease {
    SequencerLease::new(Generation(1), BrokerId::from_bytes([3; 32]))
}
async fn write(store: &impl PrimaryStore, n: u8) -> StoreResult<Seq> {
    let mut tx = store.sequenced(space(), lease()).await?;
    let mut ciphertext = vec![n; 64 * 1024];
    if n == 3 {
        // Even a nearly empty existing PostgreSQL page must grow its TOAST relation.
        ciphertext.resize(512 * 1024, 0);
        rand_core::RngCore::fill_bytes(&mut rtk_crypto::SeededRng::from_u64(3), &mut ciphertext);
    }
    let item = tx.append_ciphertext(DedupKey([n; 32]), ciphertext).await?;
    tx.commit().await?;
    Ok(item.seq)
}
async fn baseline(store: &impl PrimaryStore) {
    store
        .advance_generation(space(), lease().generation, lease().holder)
        .await
        .unwrap();
    assert_eq!(write(store, 1).await.unwrap(), Seq(1));
}

async fn recovered(store: &impl PrimaryStore) {
    let rows = store.read_space_from(space(), Seq(0), 10).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].ciphertext, vec![1; 64 * 1024]);
    // Replaying both requests restores the lost one exactly once.
    for n in [1, 2, 2] {
        assert_eq!(write(store, n).await.unwrap(), Seq(u64::from(n)));
    }
    assert_eq!(
        store
            .read_space_from(space(), Seq(0), 10)
            .await
            .unwrap()
            .len(),
        2
    );
    let mut filler = tempfile::tempfile().unwrap();
    let err = std::io::copy(
        &mut std::io::Read::take(std::io::repeat(0), 257 * 1024 * 1024),
        &mut filler,
    )
    .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::StorageFull);
    assert!(write(store, 3).await.is_err());
    drop(filler);
    assert_eq!(
        store
            .read_space_from(space(), Seq(0), 10)
            .await
            .unwrap()
            .len(),
        2
    );
    assert_eq!(write(store, 3).await.unwrap(), Seq(3));
}

pub(super) async fn exercise() {
    assert_eq!(nix::unistd::geteuid().as_raw(), OPERATOR);
    let room = tempfile::tempdir().unwrap();
    let db = room.path().join("primary");
    fs::create_dir(&db).unwrap();
    let sqlite = || SqlitePrimaryStore::open(db.join("db")).unwrap();
    baseline(&sqlite()).await;
    let saved = snapshot(&db);
    assert_eq!(write(&sqlite(), 2).await.unwrap(), Seq(2));
    discard(&db, saved);
    recovered(&sqlite()).await;
    drop(room);

    let mut cluster = rtk_testkit::PgCluster::start().await.unwrap();
    let tls = pg::TlsPools::configure(&mut cluster).await;
    cluster.stop("primary").await;
    crate::support::start_durable_node(&mut cluster, "primary").await;
    let database = cluster.create_database().await;
    let data = cluster.primary().data_dir().to_owned();
    let open = |cluster: &rtk_testkit::PgCluster| {
        PostgresPrimaryStore::from_pool(tls.pool(cluster.config(&database), 2))
    };
    baseline(&open(&cluster).await.unwrap()).await;
    cluster.stop("primary").await;
    let saved = snapshot(&data);
    cluster.restart("primary").await;
    assert_eq!(
        write(&open(&cluster).await.unwrap(), 2).await.unwrap(),
        Seq(2)
    );
    cluster.stop("primary").await;
    discard(&data, saved);
    cluster.restart("primary").await;
    recovered(&open(&cluster).await.unwrap()).await;
}

fn snapshot(data: &Path) -> tempfile::TempDir {
    let saved = tempfile::tempdir().unwrap();
    must(
        Command::new("cp")
            .arg("-a")
            .arg(data)
            .arg(saved.path().join("saved")),
    );
    saved
}
fn discard(data: &Path, saved: tempfile::TempDir) {
    fs::rename(data, saved.path().join("lost")).unwrap();
    fs::rename(saved.path().join("saved"), data).unwrap();
}
