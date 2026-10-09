//! PRD W2 targets 50 messages/s × 300 members = 15,000 deliveries/s into one space.
//! This is a durable-write amplification regression, not a claim to meet W2 on this host.
#![cfg(feature = "postgres")]
mod common;
#[path = "common/wal.rs"]
mod wal;
use common::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn twenty_messages_to_six_recipients_use_bounded_primary_commit_batches() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let broker = env.start(Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut recipients = Vec::new();
    for _ in 0..5 {
        recipients.push(Client::connect(broker.addr, &env.ca, &env.org.identity()).await);
    }
    let mut refs: Vec<_> = recipients.iter_mut().collect();
    let (space, added) = space_with(&mut owner, &mut refs).await;
    let commits = wal::Commits::new(&env);
    let before = commits.count();
    for index in 0..20 {
        send_text(&mut owner, space, 1, &[index]).await;
    }
    for client in recipients.iter_mut().chain(std::iter::once(&mut owner)) {
        let got = items_through(client, added + 20, WAIT).await;
        assert_eq!(
            got.iter().filter_map(Item::body).collect::<Vec<_>>(),
            (0..20).map(|n| vec![n]).collect::<Vec<_>>()
        );
    }
    let batches = commits.count() - before;
    eprintln!(
        "120 deliveries / {batches} primary commit batches ({:.2} batches/message)",
        batches as f64 / 20.0
    );
    assert!(
        batches <= 20 * 3,
        "send plus grouped delivery decisions: {batches} batches"
    );
    drop(commits);
    for client in recipients {
        client.close().await;
    }
    owner.close().await;
    broker.stop().await;
}
