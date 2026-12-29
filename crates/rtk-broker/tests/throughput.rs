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
        let (broker, primary, _) = counting::start(
            &env,
            Start {
                clock: Some(std::sync::Arc::new(rtk_env::ManualClock::new(now()))),
                ..Start::default()
            },
        )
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
        primary.take_reads();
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
        let reads: Vec<_> = primary
            .take_reads()
            .into_iter()
            .filter(|(scope, _)| *scope == rtk_proto::Scope::Space(space))
            .collect();
        // One cursor read or the notice/items/tail passes, plus one
        // retention page. There must be no per-message primary reads.
        assert!(
            !reads.is_empty() && reads.len() <= 6,
            "space reads: {reads:?}"
        );
        drop(commits);
        owner.close().await;
        broker.stop().await;
    }
}

async fn live_space(sender: &mut Client, reader: &mut Client) -> (rtk_types::SpaceId, u64) {
    let (space, added) = space_with(sender, &mut [&mut *reader]).await;
    // After the commit and Welcome, catch-up can still need an empty items page
    // and a tail check. Three separate replies guarantee two delivery passes
    // between them without changing either subscription.
    for client in [&mut *sender, &mut *reader] {
        for _ in 0..3 {
            let reply = client.call(&SessionResume { cursors: vec![] }).await;
            open_or_refusal::<rtk_broker::wire::Accepted>(&reply).unwrap();
        }
    }
    // Consume the delivery after the last request-driven standing check.
    let warm = send_text(sender, space, 1, b"warm").await;
    let first = warm.annotation.statement.seq.0;
    assert_eq!(first, added + 1);
    for client in [sender, reader] {
        let got = items_through(client, first, WAIT).await;
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].seq(), first);
        assert_eq!(got[0].body().unwrap(), b"warm");
    }
    (space, first)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_live_delivery_checks_standing_without_a_second_idle_read() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (broker, primary, _) = counting::start(&env, Start::default()).await;
    let mut sender = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut reader = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let (space, first) = live_space(&mut sender, &mut reader).await;
    let scope = rtk_proto::Scope::Principal(reader.id.principal);
    // No two messages can share a page when each waits for the last delivery.
    for i in 1u8..=12 {
        let (read, release) = primary.hold_standing(scope);
        let sent = send_text(&mut sender, space, 1, &[i]).await;
        tokio::time::timeout(WAIT, read).await.unwrap().unwrap();
        // A slow decision may retry within this page. The next page runs in a
        // fresh task and must not check standing until another item arrives.
        let delivery = primary.standing(scope).task.expect("delivery task");
        release.send(()).unwrap();
        let seq = first + u64::from(i);
        assert_eq!(sent.annotation.statement.seq.0, seq);
        let got = items_through(&mut reader, seq, WAIT).await;
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].seq(), seq);
        assert_eq!(got[0].body().unwrap(), &[i]);
        let after = primary.standing_reads(scope);
        assert!(
            reader
                .next(std::time::Duration::from_millis(20))
                .await
                .is_none()
        );
        assert_eq!(primary.standing(scope).task, Some(delivery));
        assert_eq!(primary.standing_reads(scope), after);
    }
    broker.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wss_drains_buffered_pages_and_idle_timeout_survives_unavailable_standing() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let mut start = Start::default();
    start.limits.max_body_bytes = 256 * 1024;
    let idle = std::time::Duration::from_secs(5);
    start.limits.idle_timeout_ms = idle.as_millis() as u64;
    let (broker, primary, _) = counting::start(&env, start).await;
    let mut sender = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut reader = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let subscribed = tokio::time::Instant::now();
    let (space, first) = live_space(&mut sender, &mut reader).await;
    let scope = rtk_proto::Scope::Principal(reader.id.principal);
    let (read, release) = primary.hold_standing(scope);
    send_text(&mut sender, space, 1, &vec![0; 60 * 1024]).await;
    tokio::time::timeout(WAIT, read).await.unwrap().unwrap();
    for i in 1u8..10 {
        send_text(&mut sender, space, 1, &vec![i; 60 * 1024]).await;
    }
    // The sender's tenth delivery proves fan-out offered at least nine to
    // the stalled reader. Only four fit per page. Send nothing to wake it.
    let sent = items_through(&mut sender, first + 10, WAIT).await;
    assert_eq!(sent.last().map(Item::seq), Some(first + 10));
    release.send(()).unwrap();
    let got = items_through(&mut reader, first + 10, WAIT).await;
    assert_eq!(got.len(), 10);
    for (i, item) in got.iter().enumerate() {
        assert_eq!(item.seq(), first + 1 + i as u64);
        assert_eq!(item.body().unwrap(), vec![i as u8; 60 * 1024]);
    }

    let before = primary.standing_reads(scope);
    primary.refuse_standing(scope);
    send_text(&mut sender, space, 1, b"no standing").await;
    // Watch for unsolicited frames until the connection closes, including
    // during retries. The idle deadline must still end the connection.
    tokio::time::timeout(std::time::Duration::from_secs(8), async {
        assert!(reader.next(WAIT).await.is_none());
        assert_eq!(reader.ended(WAIT).await, Some(None));
    })
    .await
    .expect("idle timeout while standing remains unavailable");
    assert!(subscribed.elapsed() >= idle);
    assert!(primary.standing_reads(scope) > before + 1);
    broker.stop().await;
}
