use rtk_proto::BrokerId;
use rtk_store::*;
use rtk_types::Generation;
use tokio::io::{AsyncBufReadExt, BufReader};
fn apply<'a, T: ApplyTxn>(tx: &'a mut T, entry: &'a JournalEntry) -> ApplyFuture<'a> {
    Box::pin(async move { tx.put(entry.dedup_key(), entry.body().to_vec()).await })
}
fn crash<'a, T: ApplyTxn>(tx: &'a mut T, entry: &'a JournalEntry) -> ApplyFuture<'a> {
    Box::pin(async move {
        tx.put(entry.dedup_key(), entry.body().to_vec()).await?;
        // Serial libtest leaves the test name on the current line.
        println!("\nRTK-DOMAIN-WRITTEN");
        use std::io::Write;
        std::io::stdout().flush().unwrap();
        std::future::pending().await
    })
}
#[tokio::test]
async fn crash_child() {
    let Ok(path) = std::env::var("RTK_CRASH_PRIMARY") else {
        return;
    };
    let primary = SqlitePrimaryStore::open(path).unwrap();
    let journal = SqliteJournalStore::open(std::env::var("RTK_CRASH_JOURNAL").unwrap()).unwrap();
    commit_journal_first(
        &primary,
        &journal,
        JournalKind::Authority,
        SequencerLease::new(Generation(1), BrokerId::from_bytes([1; 32])),
        (Scope::Deployment, DedupKey([1; 32]), vec![7]),
        |_| Box::pin(async { Ok(()) }),
        &crash,
    )
    .await
    .unwrap();
}
#[tokio::test]
async fn killing_after_domain_write_rolls_back_state_and_counter_then_replays_once() {
    let dir = tempfile::tempdir().unwrap();
    let pp = dir.path().join("primary");
    let jp = dir.path().join("journal");
    let primary = SqlitePrimaryStore::open(&pp).unwrap();
    let journal = SqliteJournalStore::open(&jp).unwrap();
    journal
        .advance_generation(
            Scope::Deployment,
            Generation(1),
            BrokerId::from_bytes([1; 32]),
        )
        .await
        .unwrap();
    let mut child = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "crash_child", "--nocapture", "--test-threads=1"])
        .env("RTK_CRASH_PRIMARY", &pp)
        .env("RTK_CRASH_JOURNAL", &jp)
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let mut line = String::new();
        loop {
            line.clear();
            assert_ne!(output.read_line(&mut line).await.unwrap(), 0);
            if line.trim() == "RTK-DOMAIN-WRITTEN" {
                break;
            }
        }
    })
    .await
    .unwrap();
    child.kill().await.unwrap();
    assert!(!child.wait().await.unwrap().success());
    assert_eq!(journal.head(Scope::Deployment).await.unwrap().position, 1);
    assert_eq!(
        primary
            .applied_head(JournalKind::Authority, Scope::Deployment)
            .await
            .unwrap()
            .position,
        0
    );
    assert!(
        primary
            .state(JournalKind::Authority, Scope::Deployment, DedupKey([1; 32]))
            .await
            .unwrap()
            .is_none()
    );
    replay_journal(
        &primary,
        &journal,
        JournalKind::Authority,
        Scope::Deployment,
        &apply,
    )
    .await
    .unwrap();
    replay_journal(
        &primary,
        &journal,
        JournalKind::Authority,
        Scope::Deployment,
        &apply,
    )
    .await
    .unwrap();
    assert_eq!(
        primary
            .applied_head(JournalKind::Authority, Scope::Deployment)
            .await
            .unwrap()
            .position,
        1
    );
    assert_eq!(
        primary
            .state(JournalKind::Authority, Scope::Deployment, DedupKey([1; 32]))
            .await
            .unwrap(),
        Some(vec![7])
    );
}
