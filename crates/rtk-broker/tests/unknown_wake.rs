//! §§10.1, 11.2, 11.5, 19. One binary owns the process-wide post-commit fault.
#![cfg(feature = "postgres")]
mod common;
use common::*;
use rtk_broker::config::Limits;
use rtk_proto::SendAccepted;
use rtk_types::{DurationMs, Outcome, WakeLevel};
use std::sync::Arc;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lost_commit_reply_charges_and_delivers_one_wake() {
    for backend in [Backend::Sqlite, Backend::Postgres] {
        let Some(env) = Env::new(backend).await else {
            continue;
        };
        for restart in [false, true] {
            exercise(&env, restart).await;
        }
    }
}

async fn exercise(env: &Env, restart: bool) {
    let clock = Arc::new(rtk_env::ManualClock::new(now()));
    let options = || Start {
        clock: Some(clock.clone()),
        limits: Limits {
            wake_sender_budget: 2,
            wake_recipient_budget: 2,
            wake_window_ms: 1000,
            wake_budget_window_ms: 60_000,
            ..Default::default()
        },
        ..Start::default()
    };
    let mut broker = env.start(options()).await;
    let owner = env.org.identity();
    let agent = env.org.identity();
    let mut sender = Client::connect(broker.addr, &env.ca, &owner).await;
    let mut recipient = Client::connect(broker.addr, &env.ca, &agent).await;
    let (space, before) = space_with(&mut sender, &mut [&mut recipient]).await;
    let wake = || {
        message(
            &owner,
            space,
            1,
            &Spec::text().wake(WakeLevel::Normal, [agent.principal]),
            b"wake",
        )
    };
    let first = wake();
    const FAULT: &str = "sequenced.after_commit";
    rtk_env::failpoints::set(FAULT, rtk_env::failpoints::Action::Error);
    let lost = sender.call(&first).await;
    rtk_env::failpoints::remove(FAULT);
    assert_eq!(refused(&lost), Outcome::OutcomeUnknown { reason: None });
    if restart {
        sender.close().await;
        recipient.close().await;
        broker.stop().await;
        broker = env.start(options()).await;
        sender = Client::connect(broker.addr, &env.ca, &owner).await;
        recipient = Client::connect(broker.addr, &env.ca, &agent).await;
        resume(&mut recipient, space, before).await;
    }
    let repeated: SendAccepted = open_or_refusal(&sender.call(&first).await).unwrap();
    assert!(repeated.deduplicated);
    let seq = repeated.annotation.statement.seq.0;
    // No subsequent send may be needed to make the original arrive.
    let got = items_through(&mut recipient, seq, WAIT).await;
    assert_seqs(&got, &broker.key, &[seq]);
    assert_eq!(
        got[0].annotation().statement.wake_granted,
        WakeLevel::Normal
    );
    // The immediate send joins the first. After the window exactly one
    // token remains. A lost debit or a double debit changes this sequence.
    for (advance, expected) in [
        (0, WakeLevel::None),
        (1001, WakeLevel::Normal),
        (1001, WakeLevel::None),
    ] {
        clock.advance(DurationMs::from_millis(advance));
        let ack: SendAccepted = open_or_refusal(&sender.call(&wake()).await).unwrap();
        assert!(!ack.deduplicated);
        let seq = ack.annotation.statement.seq.0;
        let got = items_through(&mut recipient, seq, WAIT).await;
        assert_seqs(&got, &broker.key, &[seq]);
        assert_eq!(got[0].annotation().statement.wake_granted, expected);
    }
    sender.close().await;
    recipient.close().await;
    broker.stop().await;
}
