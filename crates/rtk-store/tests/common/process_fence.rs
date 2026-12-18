use rtk_proto::BrokerId;
use rtk_store::*;
use rtk_types::{Generation, SpaceId};
use std::io::{Read, Write};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

pub fn space() -> SpaceId {
    SpaceId::from_bytes([81; 16])
}
pub fn lease(n: u8) -> SequencerLease {
    SequencerLease::new(Generation(n.into()), BrokerId::from_bytes([n; 32]))
}
async fn release() {
    tokio::task::spawn_blocking(|| {
        let mut byte = [0];
        std::io::stdin().read_exact(&mut byte).unwrap();
    })
    .await
    .unwrap();
}
fn signal(value: &str) {
    // Serial libtest leaves the test name on the current line.
    println!("\nRTK-{value}");
    std::io::stdout().flush().unwrap();
}

pub async fn child<P: PrimaryStore, J: JournalStore>(primary: P, journal: J, mode: &str) {
    let s = space();
    let old = lease(1);
    let new = lease(2);
    if mode == "old" {
        let mut txn = primary.sequenced(s, old).await.unwrap();
        txn.append_ciphertext(DedupKey([81; 32]), vec![1])
            .await
            .unwrap();
        signal("LOCKED");
        release().await;
        txn.commit().await.unwrap();
        signal("COMMITTED");
        release().await;
        assert!(matches!(
            primary.sequenced(s, old).await,
            Err(StoreError::Fenced)
        ));
        let head = journal.head(Scope::Space(s)).await.unwrap();
        assert!(matches!(
            journal
                .append_cas(
                    Scope::Space(s),
                    head.position + 1,
                    old,
                    head.hash,
                    DedupKey([81; 32]),
                    vec![]
                )
                .await,
            Err(StoreError::Fenced)
        ));
        signal("FENCED");
    } else {
        signal("READY");
        release().await;
        // A lock timeout proves succession cannot pass the paused committing holder.
        assert!(
            primary
                .advance_generation(s, new.generation, new.holder)
                .await
                .is_err()
        );
        signal("BLOCKED");
        release().await;
        primary
            .advance_generation(s, new.generation, new.holder)
            .await
            .unwrap();
        journal
            .advance_generation(Scope::Space(s), new.generation, new.holder)
            .await
            .unwrap();
        let mut txn = primary.sequenced(s, new).await.unwrap();
        txn.append_ciphertext(DedupKey([82; 32]), vec![2])
            .await
            .unwrap();
        txn.commit().await.unwrap();
        signal("SUCCESSOR");
    }
}
async fn expect(output: &mut BufReader<tokio::process::ChildStdout>, expected: &str) {
    tokio::time::timeout(Duration::from_secs(20), async {
        let mut line = String::new();
        loop {
            line.clear();
            assert_ne!(
                output.read_line(&mut line).await.unwrap(),
                0,
                "child ended before {expected}"
            );
            if line.starts_with("RTK-") {
                assert_eq!(line.trim(), format!("RTK-{expected}"));
                break;
            }
        }
    })
    .await
    .expect("bounded child handshake");
}
pub async fn processes(env: &[(&str, String)]) {
    let spawn = |mode: &str| {
        let mut command = tokio::process::Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", "fence_child", "--nocapture", "--test-threads=1"])
            .env("RTK_STORE_TEST_ROLE", mode)
            .envs(env.iter().map(|(k, v)| (*k, v)))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        let mut child = command.spawn().unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        (child, output)
    };
    let (mut new, mut new_output) = spawn("new");
    expect(&mut new_output, "READY").await;
    let (mut old, mut old_output) = spawn("old");
    expect(&mut old_output, "LOCKED").await;
    new.stdin.as_mut().unwrap().write_all(b"s").await.unwrap();
    expect(&mut new_output, "BLOCKED").await;
    old.stdin.as_mut().unwrap().write_all(b"a").await.unwrap();
    expect(&mut old_output, "COMMITTED").await;
    new.stdin.as_mut().unwrap().write_all(b"a").await.unwrap();
    expect(&mut new_output, "SUCCESSOR").await;
    old.stdin.as_mut().unwrap().write_all(b"b").await.unwrap();
    expect(&mut old_output, "FENCED").await;
    assert!(old.wait().await.unwrap().success());
    assert!(new.wait().await.unwrap().success());
}
