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
    let identities: Vec<_> = (0..5).map(|_| env.org.identity()).collect();
    let space = create_space(&mut owner).await;
    add_members(&mut owner, space, 0, &identities.iter().collect::<Vec<_>>()).await;
    // The first application message also persists the sender's new epoch observation.
    // Initialize it before measuring steady-state acceptance and delivery commits.
    let added = send_text(&mut owner, space, 1, b"setup")
        .await
        .annotation
        .statement
        .seq
        .0;
    let mut recipients = Vec::new();
    for identity in &identities {
        let mut reader = Https::new(broker.addr, &env.ca);
        reader.establish(identity).await.unwrap();
        let reply = reader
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
        open_or_refusal::<rtk_broker::wire::Accepted>(&reply[0]).unwrap();
        recipients.push(reader);
    }
    // Queue the complete workload before pumping any recipient. Each receives one bounded
    // page, independent of whether six live WSS pumps happen to run within a batching timer.
    let commits = wal::Commits::new(&env);
    let before = commits.count();
    for index in 0..20 {
        send_text(&mut owner, space, 1, &[index]).await;
    }
    resume(&mut owner, space, added).await;
    let got = items_through(&mut owner, added + 20, WAIT).await;
    assert_eq!(
        got.iter().filter_map(Item::body).collect::<Vec<_>>(),
        (0..20).map(|n| vec![n]).collect::<Vec<_>>()
    );
    let last = got.last().unwrap().annotation().statement.message_ref();
    let registers = || env.query_count(Db::Primary, "SELECT count(*) FROM registers", &[]);
    let after_owner = registers().await;
    for reader in &recipients {
        let got = tokio::time::timeout(WAIT, async {
            let mut bodies = Vec::new();
            while bodies.len() < 20 {
                bodies.extend(
                    reader
                        .poll(100)
                        .await
                        .iter()
                        .filter_map(Item::from_frame)
                        .filter_map(|item| item.body()),
                );
            }
            bodies
        })
        .await
        .unwrap();
        assert_eq!(got, (0..20).map(|n| vec![n]).collect::<Vec<_>>());
    }
    let batches = commits.count() - before;
    // The owner delivered the entire page first. Five further readers must
    // be recorded individually without allocating another 100 registers.
    assert_eq!(registers().await, after_owner);
    for device in std::iter::once(owner.id.device).chain(identities.iter().map(|id| id.device)) {
        assert_eq!(
            broker.running.delivery_outcome(last, device).await,
            Some(rtk_retention::copy::CopyState::Delivered)
        );
    }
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
