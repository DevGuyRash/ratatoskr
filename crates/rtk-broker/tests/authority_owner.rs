//! PRD §19. Dispatch can end while a submitted authority append is still running.
#![cfg(feature = "postgres")]
mod common;
use common::*;
use rtk_broker::wire::{QuietHoursChoice, QuietHoursCurrent, QuietHoursRead, QuietHoursSubmit};
use rtk_proto::Frame;
use rtk_types::DurationMs;
use std::sync::Arc;

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn an_expired_submitter_cannot_leave_a_late_append_invisible() {
    for backend in [Backend::Sqlite, Backend::Postgres] {
        let Some(env) = Env::new(backend).await else {
            continue;
        };
        let clock = Arc::new(rtk_env::ManualClock::new(now()));
        let mut options = Start {
            clock: Some(clock.clone()),
            ..Start::default()
        };
        options.limits.session_ttl_ms = 60_000;
        let broker = env.start(options).await;
        let first = env.org.identity();
        let second = env.org.device_of(first.principal);
        let mut writer = Https::new(broker.addr, &env.ca);
        writer.establish(&first).await.unwrap();
        // Only the submitting session has three seconds left on its dispatch timer.
        let at = clock.advance(DurationMs::from_secs(57));
        let mut reader = Https::new(broker.addr, &env.ca);
        reader.establish(&second).await.unwrap();
        let request = QuietHoursSubmit {
            at,
            hours: None,
            tighten: false,
        };
        let pause = rtk_env::failpoints::pause("journal.append");
        let pending =
            tokio::spawn(
                async move { writer.frames(vec![Frame::wrap(1, &request).unwrap()]).await },
            );
        tokio::time::timeout(WAIT, async {
            while !pause.entered() {
                assert!(
                    !pending.is_finished(),
                    "request ended before journal.append"
                );
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let answers = tokio::time::timeout(WAIT, pending)
            .await
            .expect("session expires inside append")
            .unwrap();
        assert!(
            answers
                .iter()
                .all(|frame| frame.open::<rtk_broker::wire::AuthorityAck>().is_err())
        );
        let read = |corr| reader.frames(vec![Frame::wrap(corr, &QuietHoursRead {}).unwrap()]);
        let waiting = read(2);
        tokio::pin!(waiting);
        let early = tokio::time::timeout(QUIET, &mut waiting).await;
        drop(pause);
        let first = match early {
            Ok(_) => panic!("a read overtook the submitted journal write"),
            Err(_) => tokio::time::timeout(WAIT, waiting).await.unwrap(),
        };
        for result in [first, read(3).await] {
            let choice: QuietHoursCurrent = open_or_refusal(&result[0]).unwrap();
            assert_eq!(choice.choice, Some(QuietHoursChoice { at, hours: None }));
        }
        broker.stop().await;
    }
}
