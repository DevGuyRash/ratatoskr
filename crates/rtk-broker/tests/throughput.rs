//! PRD W2 targets 50 messages/s × 300 members = 15,000 deliveries/s into one space.
//! This is a durable-write amplification regression, not a claim to meet W2 on this host.
#![cfg(feature = "postgres")]
mod common;
#[path = "common/wal.rs"]
mod wal;
use common::*;
use rtk_proto::{Cursor, CursorEnd, CursorRead, Frame, SessionResume};
use rtk_types::Seq;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn twenty_messages_to_six_recipients_use_bounded_primary_commit_batches() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let broker = env
        .start(Start {
            clock: Some(std::sync::Arc::new(rtk_env::ManualClock::new(now()))),
            ..Start::default()
        })
        .await;
    let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut recipients = Vec::new();
    for _ in 0..5 {
        recipients.push(Client::connect(broker.addr, &env.ca, &env.org.identity()).await);
    }
    let mut refs: Vec<_> = recipients.iter_mut().collect();
    let (space, added) = space_with(&mut owner, &mut refs).await;
    // The fixture's membership commit uses generation 0; application messages use 1.
    // Settle that one-time rollback-protection write (§4.6) before measuring steady sends.
    let warmup = b"generation warmup";
    send_text(&mut owner, space, 1, warmup).await;
    for client in recipients.iter_mut().chain(std::iter::once(&mut owner)) {
        let got = items_through(client, added + 1, WAIT).await;
        assert_eq!(
            got.iter().filter_map(Item::body).collect::<Vec<_>>(),
            vec![warmup.to_vec()]
        );
    }
    // Release the other five recipients as explicit pages after the burst. Websocket task
    // arrival times do not promise a particular number of actor batches (§15.2). Keeping
    // those handoffs queued gives this write-amplification check a deterministic worst case:
    // 20 sends + at most 20 live sender decisions + five recipient pages = 45 commits.
    // It still checks all 120 deliveries against the original 60-commit budget, and fails
    // if a page regresses to committing each message separately.
    let mut readers = Vec::new();
    for client in recipients {
        let identity = client.id.clone();
        client.close().await;
        let mut reader = Https::new(broker.addr, &env.ca);
        reader.establish(&identity).await.unwrap();
        readers.push(reader);
    }
    let commits = wal::Commits::new(&env);
    let before = commits.count();
    for index in 0..20 {
        send_text(&mut owner, space, 1, &[index]).await;
    }
    let got = items_through(&mut owner, added + 21, WAIT).await;
    assert_eq!(
        got.iter().filter_map(Item::body).collect::<Vec<_>>(),
        (0..20).map(|n| vec![n]).collect::<Vec<_>>()
    );
    for reader in readers {
        let got = reader
            .frames(vec![
                Frame::wrap(
                    1,
                    &CursorRead {
                        space,
                        after: Seq(added + 1),
                        max: 20,
                    },
                )
                .unwrap(),
            ])
            .await;
        assert_eq!(
            got.iter()
                .filter_map(Item::from_frame)
                .filter_map(|item| item.body())
                .collect::<Vec<_>>(),
            (0..20).map(|n| vec![n]).collect::<Vec<_>>()
        );
        assert!(got.iter().any(|frame| frame.open::<CursorEnd>().is_ok()));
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
    owner.close().await;
    broker.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cursor_or_subscription_page_commits_its_decisions_once() {
    for cursor in [true, false] {
        let env = Env::new(Backend::Sqlite).await.unwrap();
        let broker = env
            .start(Start {
                clock: Some(std::sync::Arc::new(rtk_env::ManualClock::new(now()))),
                ..Start::default()
            })
            .await;
        let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
        let reader_id = env.org.identity();
        let space = create_space(&mut owner).await;
        let added = add_members(&mut owner, space, 0, &[&reader_id]).await;
        for index in 0..40u8 {
            send_text(&mut owner, space, 1, &[index]).await;
        }
        items_through(&mut owner, added + 40, WAIT).await;
        let mut reader = Https::new(broker.addr, &env.ca);
        reader.establish(&reader_id).await.unwrap();
        let commits = wal::Commits::new(&env);
        let before = commits.count();
        let started = tokio::time::Instant::now();
        let frames = if cursor {
            let frames = reader
                .frames(vec![
                    Frame::wrap(
                        1,
                        &CursorRead {
                            space,
                            after: Seq(added),
                            max: 40,
                        },
                    )
                    .unwrap(),
                ])
                .await;
            assert!(frames.iter().any(|frame| frame.open::<CursorEnd>().is_ok()));
            frames
        } else {
            reader
                .frames(vec![
                    Frame::wrap(
                        1,
                        &SessionResume {
                            cursors: vec![Cursor {
                                space,
                                after: Seq(added),
                            }],
                        },
                    )
                    .unwrap(),
                ])
                .await;
            let mut frames = Vec::new();
            while frames
                .iter()
                .filter_map(Item::from_frame)
                .filter_map(|i| i.body())
                .count()
                < 40
            {
                assert!(started.elapsed() < WAIT);
                frames.extend(reader.poll(100).await);
            }
            frames
        };
        let bodies: Vec<_> = frames
            .iter()
            .filter_map(Item::from_frame)
            .filter_map(|i| i.body())
            .collect();
        assert_eq!(bodies, (0..40u8).map(|n| vec![n]).collect::<Vec<_>>());
        let batches = commits.count() - before;
        eprintln!(
            "cursor={cursor}: 40 deliveries / {batches} commits in {:?}",
            started.elapsed()
        );
        assert_eq!(batches, 1, "one durable decision commit per released page");
        drop(commits);
        owner.close().await;
        broker.stop().await;
    }
}
