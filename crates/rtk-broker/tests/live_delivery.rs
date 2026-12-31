//! Live subscription lifetime and bounded cursor recovery (PRD §§8.5, 15.1–2).
#![cfg(feature = "postgres")]
mod common;

use common::*;
use rtk_env::failpoints::{self, Action};
use tokio::sync::oneshot;

// Faults are process-wide. Only this test binary uses these rendezvous.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

on_both! {
    a_delivery_behind_an_append_does_not_hold_other_spaces => pending_decision;
    a_grouped_resume_releases_each_subscribed_space => grouped_resume;
    resume_admits_the_next_space_before_the_oldest_answers => resume_window;
    unanswered_resume_releases_its_registration_and_lane => stalled_resume;
    unanswered_receipts_release_their_lane => stalled_receipts;
    a_stuck_cursor_does_not_own_its_lane_forever => stalled_cursor;
    a_timed_out_write_can_still_commit => stalled_write;
    slow_pages_finish_beside_two_hung_reads => slow_pages;
    slow_delivery_decisions_also_get_longer_attempts => slow_decisions;
    two_stalled_pages_yield_to_a_third_backlog => stalled_pages;
    two_silent_checks_leave_room_for_live_and_poll => silent_checks;
    two_retrying_checks_leave_room_for_live_and_poll => retrying_checks;
    notice_sweep_finishes_while_the_head_keeps_moving => moving_head;
    unavailable_standing_forces_cursor_recovery_on_poll => unavailable_standing;
    disconnect_before_subscription_reply_releases_the_actor => cancel_subscribe;
    removal_and_rejoin_do_not_double_count_a_session => rejoin;
    a_notice_does_not_release_an_accepted_messages_slot => notice_backlog;
    a_signing_failure_wakes_an_idle_subscriber => signing_failure;
}

fn hold(name: &'static str) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
    let (entered, seen) = oneshot::channel();
    let (release, wait) = oneshot::channel();
    failpoints::pause_once(name, async move {
        let _ = entered.send(());
        let _ = wait.await;
    });
    (seen, release)
}

async fn entered(seen: oneshot::Receiver<()>) {
    tokio::time::timeout(WAIT, seen).await.unwrap().unwrap();
}

// Pump waits race a coalesced wake. Observe entry without blocking the
// wait itself, which the pump is always allowed to cancel.
fn idle_subscriber() -> oneshot::Receiver<()> {
    let (tx, rx) = oneshot::channel();
    failpoints::pause_once("broker.subscriber_idle", async move {
        let _ = tx.send(());
    });
    rx
}

// Finish each poll before starting another so a cancelled HTTP request
// cannot take the next test assertion's reply.
async fn pump_until(reader: &Https, mut seen: oneshot::Receiver<()>) {
    tokio::time::timeout(WAIT, async {
        while seen.try_recv().is_err() {
            assert!(reader.poll(200).await.is_empty());
        }
    })
    .await
    .unwrap();
}

async fn signing_failure(env: Env) {
    let _guard = SERIAL.lock().await;
    let broker = env.start(Start::default()).await;
    let mut sender = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut reader = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let space = create_space(&mut sender).await;
    let added = add_members(&mut sender, space, 0, &[&reader.id]).await;
    let idle = idle_subscriber();
    resume(&mut reader, space, added).await;
    entered(idle).await;
    let (failed, recover) = hold("broker.sign_failed");
    failpoints::set("broker.sign_item", Action::Error);
    send_text(&mut sender, space, 1, b"unsigned").await;
    entered(failed).await;
    failpoints::remove("broker.sign_item");
    recover.send(()).unwrap();
    send_text(&mut sender, space, 1, b"signed").await;
    let got = items(&mut reader, 2, WAIT).await;
    assert_seqs(&got, &broker.key, &[added + 1, added + 2]);
    sender.close().await;
    reader.close().await;
    broker.stop().await;
}

fn burn(id: &Identity, sent: &rtk_proto::SendAccepted) -> rtk_broker::wire::BurnSubmit {
    let request = rtk_proto::BurnRequest {
        target: sent.annotation.statement.message_ref(),
        requester: id.device,
        requested_at: now(),
    };
    rtk_broker::wire::BurnSubmit {
        request: rtk_proto::Signed::sign(request, &id.key).unwrap(),
    }
}

async fn notice_backlog(env: Env) {
    let _guard = SERIAL.lock().await;
    let mut start = Start::default();
    start.limits.space_queue_limit = 1;
    let broker = env.start(start).await;
    let id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut owner).await;
    let (first, release) = hold("broker.before_fanout");
    let target = send_text(&mut owner, space, 0, b"burn").await;
    entered(first).await;
    let (notice, publish) = hold("broker.before_fanout");
    release.send(()).unwrap();
    open_or_refusal::<rtk_broker::wire::AuthorityAck>(&owner.call(&burn(&id, &target)).await)
        .unwrap();
    entered(notice).await;
    let pending = send_text(&mut owner, space, 0, b"pending").await;
    let (message_waiting, drain) = hold("broker.before_fanout");
    publish.send(()).unwrap();
    entered(message_waiting).await;
    let later = message(&id, space, 0, &Spec::text(), b"next");
    assert!(retry_after(&owner.call(&later).await).is_some());
    drain.send(()).unwrap();
    let next = tokio::time::timeout(WAIT, async {
        loop {
            let answer = owner.call(&later).await;
            if retry_after(&answer).is_none() {
                break open_or_refusal::<rtk_proto::SendAccepted>(&answer).unwrap();
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(
        next.annotation.statement.seq.0,
        pending.annotation.statement.seq.0 + 1
    );
    owner.close().await;
    broker.stop().await;
}

async fn retires(broker: TestBroker) {
    let (retiring, finish) = hold("broker.actor_retiring");
    failpoints::set("broker.short_idle", Action::Error);
    entered(retiring).await;
    failpoints::remove("broker.short_idle");
    finish.send(()).unwrap();
    broker.stop().await;
}

async fn cancel_subscribe(env: Env) {
    let _guard = SERIAL.lock().await;
    let broker = env.start(Start::default()).await;
    let mut client = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let space = create_space(&mut client).await;
    let (installed, reply) = hold("broker.before_subscribe_reply");
    let frame = client.frame(&rtk_proto::SessionResume {
        cursors: vec![rtk_proto::Cursor {
            space,
            after: rtk_types::Seq(0),
        }],
    });
    client.send_frames(vec![frame]).await;
    entered(installed).await;
    client.close().await;
    reply.send(()).unwrap();
    retires(broker).await;
}

async fn rejoin(env: Env) {
    let _guard = SERIAL.lock().await;
    let broker = env.start(Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut reader = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let space = create_space(&mut owner).await;
    let added = add_members(&mut owner, space, 0, &[&reader.id]).await;
    resume(&mut reader, space, added).await;
    let remove = commit(
        &owner.id,
        space,
        1,
        rtk_types::Generation(1),
        &[],
        &[reader.id.device],
    );
    let removed: rtk_proto::SendAccepted = open_or_refusal(&owner.call(&remove).await).unwrap();
    let last = removed.annotation.statement.seq.0;
    assert_seqs(&items(&mut reader, 1, WAIT).await, &broker.key, &[last]);
    let again = add_members(&mut owner, space, 2, &[&reader.id]).await;
    resume(&mut reader, space, last).await;
    assert_seqs(&items(&mut reader, 1, WAIT).await, &broker.key, &[again]);
    reader.close().await;
    owner.close().await;
    retires(broker).await;
}

async fn unavailable_standing(env: Env) {
    let _guard = SERIAL.lock().await;
    let mut options = Start::default();
    options.limits.subscription_buffer = 1;
    let broker = env.start(options).await;
    let mut sender = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let id = env.org.identity();
    let mut reader = Https::new(broker.addr, &env.ca);
    reader.establish(&id).await.unwrap();
    let space = create_space(&mut sender).await;
    let added = add_members(&mut sender, space, 0, &[&id]).await;
    let request = rtk_proto::SessionResume {
        cursors: vec![rtk_proto::Cursor {
            space,
            after: rtk_types::Seq(added),
        }],
    };
    let replies = reader
        .frames(vec![rtk_proto::Frame::wrap(1, &request).unwrap()])
        .await;
    open_or_refusal::<rtk_broker::wire::Accepted>(&replies[0]).unwrap();
    let mut idle = idle_subscriber();
    tokio::time::timeout(WAIT, async {
        while idle.try_recv().is_err() {
            assert!(reader.poll(250).await.is_empty());
        }
    })
    .await
    .expect("subscription reached the live channel");
    failpoints::set("broker.delivery_standing", Action::Error);
    for i in 1..=10 {
        send_text(&mut sender, space, 1, &[i]).await;
        assert!(reader.poll(40).await.is_empty());
    }
    // Recovery must read the log. A growing ready queue would deliver all
    // ten frames without ever needing this page.
    let (page, release) = hold("broker.before_catch_up_page");
    failpoints::remove("broker.delivery_standing");
    let collect = async {
        let mut got = Vec::new();
        while got.len() < 10 {
            let frames = reader.poll(500).await;
            got.extend(frames.iter().filter_map(Item::from_frame));
        }
        got
    };
    let (got, ()) = tokio::time::timeout(WAIT, async {
        tokio::join!(collect, async {
            entered(page).await;
            release.send(()).unwrap();
        })
    })
    .await
    .unwrap();
    let expected: Vec<_> = (added + 1..=added + 10).collect();
    assert_seqs(&got, &broker.key, &expected);
    sender.close().await;
    broker.stop().await;
}

async fn moving_head(env: Env) {
    let _guard = SERIAL.lock().await;
    let mut options = Start::default();
    options.limits.catch_up_page = 1;
    let broker = env.start(options).await;
    let mut sender = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut reader = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let space = create_space(&mut sender).await;
    let added = add_members(&mut sender, space, 0, &[&reader.id]).await;
    send_text(&mut sender, space, 1, b"first").await;
    let page = "broker.before_catch_up_page";
    let (start, scan) = hold(page);
    resume(&mut reader, space, added).await;
    entered(start).await;
    // A new row exists before each read, including the first notice page.
    send_text(&mut sender, space, 1, b"second").await;
    let (next, contents) = hold(page);
    scan.send(()).unwrap();
    entered(next).await;
    send_text(&mut sender, space, 1, b"third").await;
    let (tail, finish) = hold(page);
    contents.send(()).unwrap();
    entered(tail).await;
    send_text(&mut sender, space, 1, b"fourth").await;
    assert_seqs(
        &items(&mut reader, 1, WAIT).await,
        &broker.key,
        &[added + 1],
    );
    finish.send(()).unwrap();
    assert_seqs(
        &items(&mut reader, 3, WAIT).await,
        &broker.key,
        &[added + 2, added + 3, added + 4],
    );
    reader.close().await;
    sender.close().await;
    broker.stop().await;
}

async fn with_journal_probe(env: &Env) -> TestBroker {
    let mut options = Start::default();
    options.limits.catch_up_page = 1;
    if env.pg.is_some() {
        counting::start_pg(env, options, 4).await.0
    } else {
        counting::start(env, options).await.0
    }
}

async fn grouped_resume(env: Env) {
    let _guard = SERIAL.lock().await;
    if env.pg.is_some() {
        let (broker, primary, _) = counting::start_pg(&env, Start::default(), 4).await;
        grouped_lanes(&env, broker, primary).await;
    } else {
        let (broker, primary, _) = counting::start(&env, Start::default()).await;
        grouped_lanes(&env, broker, primary).await;
    }
}

async fn grouped_lanes<S>(env: &Env, broker: TestBroker, primary: counting::Counting<S>) {
    use rtk_proto::{Cursor, CursorEnd, CursorRead, SessionResume};
    use rtk_types::{Outcome, Seq};

    let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let slow = create_space(&mut owner).await;
    let fast = create_space(&mut owner).await;
    let (installed, release) = hold("test.fence_unavailable");
    primary.refuse_fences(&[slow]);
    let group = owner.frame(&SessionResume {
        cursors: [slow, fast]
            .map(|space| Cursor {
                space,
                after: Seq(0),
            })
            .to_vec(),
    });
    let group = owner.send_frames(vec![group]).await[0];
    entered(installed).await;
    let preview = |space| CursorRead {
        space,
        after: Seq(0),
        max: 0,
    };
    let slow_read = owner.frame(&preview(slow));
    let fast_read = owner.frame(&preview(fast));
    let send = message(&owner.id, fast, 0, &Spec::text(), b"after preview");
    let send = owner.frame(&send);
    let queued = owner.send_frames(vec![slow_read, fast_read, send]).await;
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let end: CursorEnd = owner.response(queued[1]).await.unwrap().open().unwrap();
        assert_eq!((end.space, end.through), (fast, Seq(0)));
        let sent: rtk_proto::SendAccepted =
            owner.response(queued[2]).await.unwrap().open().unwrap();
        assert_eq!(sent.annotation.statement.seq, Seq(1));
        assert_seqs(&items(&mut owner, 1, WAIT).await, &broker.key, &[1]);
    })
    .await
    .expect("the other cursor must not hold the healthy lane");
    rtk_testkit::assert_pending(owner.response(queued[0])).await;
    primary.refuse_fences(&[]);
    release.send(()).unwrap();
    assert_eq!(
        refused(&owner.response(group).await.unwrap()),
        Outcome::JournalUnavailable
    );
    let end: CursorEnd = owner.response(queued[0]).await.unwrap().open().unwrap();
    assert_eq!(end.space, slow);
    owner.close().await;
    broker.stop().await;
}

async fn resume_window(env: Env) {
    let _guard = SERIAL.lock().await;
    if env.pg.is_some() {
        let (broker, primary, _) = counting::start_pg(&env, Start::default(), 4).await;
        resume_past_first(&env, broker, primary).await;
    } else {
        let (broker, primary, _) = counting::start(&env, Start::default()).await;
        resume_past_first(&env, broker, primary).await;
    }
}

async fn resume_past_first<S>(env: &Env, broker: TestBroker, primary: counting::Counting<S>) {
    use rtk_proto::{Cursor, SessionResume};
    use rtk_types::{Outcome, Seq, SpaceId};

    let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let slow = create_space(&mut owner).await;
    let fast = create_space(&mut owner).await;
    send_text(&mut owner, fast, 0, b"beyond the window").await;
    let (blocked, release) = hold("test.fence_unavailable");
    primary.refuse_fences(&[slow]);
    let mut cursors = vec![Cursor {
        space: slow,
        after: Seq(0),
    }];
    // These 31 individually malformed cursors finish immediately. Their
    // slots should be reusable even while the first subscription waits.
    cursors.extend((0..31).map(|_| Cursor {
        space: SpaceId::from_bytes(random16()),
        after: Seq(u64::MAX),
    }));
    cursors.push(Cursor {
        space: fast,
        after: Seq(0),
    });
    let frame = owner.frame(&SessionResume { cursors });
    let corr = owner.send_frames(vec![frame]).await[0];
    entered(blocked).await;
    let got = items(&mut owner, 1, WAIT).await;
    assert_eq!(got[0].space(), fast);
    assert_eq!(got[0].body().unwrap(), b"beyond the window");
    primary.refuse_fences(&[]);
    release.send(()).unwrap();
    assert_eq!(
        refused(&owner.response(corr).await.unwrap()),
        Outcome::JournalUnavailable
    );
    owner.close().await;
    broker.stop().await;
}

async fn stalled_resume(env: Env) {
    use rtk_proto::{Cursor, SessionResume};
    use rtk_types::{Outcome, Seq};

    let _guard = SERIAL.lock().await;
    let broker = env.start(Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let space = create_space(&mut owner).await;
    let fast = create_space(&mut owner).await;
    send_text(&mut owner, fast, 0, b"catch up").await;
    let (installed, reply) = hold("broker.before_subscribe_reply");
    // A late reply must not leave a phantom subscription on retry.
    failpoints::set("broker.short_answer_wait", Action::Error);
    let subscription = SessionResume {
        cursors: vec![Cursor {
            space,
            after: Seq(0),
        }],
    };
    let frame = owner.frame(&subscription);
    let corr = owner.send_frames(vec![frame]).await[0];
    entered(installed).await;
    resume(&mut owner, fast, 0).await;
    assert_seqs(&items(&mut owner, 1, WAIT).await, &broker.key, &[1]);
    assert_eq!(
        refused(&owner.response(corr).await.unwrap()),
        Outcome::TargetUnavailable
    );
    failpoints::remove("broker.short_answer_wait");
    reply.send(()).unwrap();
    resume(&mut owner, space, 0).await;
    send_text(&mut owner, space, 0, b"once").await;
    assert_seqs(&items(&mut owner, 1, WAIT).await, &broker.key, &[1]);
    assert!(items(&mut owner, 1, QUIET).await.is_empty());
    owner.close().await;
    broker.stop().await;
}

async fn stalled_receipts(env: Env) {
    use rtk_proto::{Issuer, Receipt, ReceiptKind, ReceiptSubject, Receipts, Signed};
    use rtk_types::Outcome;

    let _guard = SERIAL.lock().await;
    let mut options = Start::default();
    options.limits.max_connections = 2;
    let broker = env.start(options).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let id = env.org.identity();
    let mut reader = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut owner).await;
    add_members(&mut owner, space, 0, &[&id]).await;
    let sent = send_text(&mut owner, space, 1, b"read").await;
    let receipt = Receipt::new(
        ReceiptKind::DeliveredToEndpoint,
        ReceiptSubject::Message(sent.annotation.statement.message_ref()),
        Issuer::Device(id.device),
        now(),
    )
    .unwrap();
    let receipts = Receipts {
        receipts: vec![Signed::sign(receipt, &id.key).unwrap()],
    };
    let (committed, reply) = hold("broker.before_receipt_reply");
    failpoints::set("broker.short_answer_wait", Action::Error);
    let frame = reader.frame(&receipts);
    let corr = reader.send_frames(vec![frame]).await[0];
    entered(committed).await;
    let forwarded = owner.next(WAIT).await.unwrap().open::<Receipts>().unwrap();
    assert_eq!(forwarded.receipts, receipts.receipts);
    assert_eq!(
        refused(&reader.response(corr).await.unwrap()),
        Outcome::OutcomeUnknown { reason: None }
    );
    failpoints::remove("broker.short_answer_wait");
    // The actor still owns the committed operation. It must not own the
    // disconnected reader's admission permit along with it.
    reader.close().await;
    let mut reader = Client::connect(broker.addr, &env.ca, &id).await;
    reply.send(()).unwrap();
    open_or_refusal::<rtk_broker::wire::Accepted>(&reader.call(&receipts).await).unwrap();
    owner.close().await;
    reader.close().await;
    broker.stop().await;
}

async fn stalled_cursor(env: Env) {
    let _guard = SERIAL.lock().await;
    if env.pg.is_some() {
        let (broker, primary, _) = counting::start_pg(&env, Start::default(), 4).await;
        cursor_lane(&env, broker, primary).await;
    } else {
        let (broker, primary, _) = counting::start(&env, Start::default()).await;
        cursor_lane(&env, broker, primary).await;
    }
}

async fn cursor_lane<S>(env: &Env, broker: TestBroker, primary: counting::Counting<S>) {
    use rtk_types::{Outcome, Seq};

    let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let space = create_space(&mut owner).await;
    send_text(&mut owner, space, 0, b"stored").await;
    failpoints::set("broker.short_answer_wait", Action::Error);
    // A wait before dispatch must also return the lane without running
    // the unverified request.
    let (checking, standing) =
        primary.hold_standing(rtk_proto::Scope::Principal(owner.id.principal));
    let pending = message(&owner.id, space, 0, &Spec::text(), b"must not run");
    let request = owner.frame(&pending);
    let corr = owner.send_frames(vec![request]).await[0];
    entered(checking).await;
    assert_eq!(
        refused(&owner.response(corr).await.unwrap()),
        Outcome::JournalUnavailable
    );
    assert!(standing.is_closed());
    let (blocked, release) = primary.hold_before_page(space, Seq(1));
    let read = owner.frame(&rtk_proto::CursorRead {
        space,
        after: Seq(0),
        max: 1,
    });
    let corr = owner.send_frames(vec![read]).await[0];
    entered(blocked).await;
    let next = send_text(&mut owner, space, 0, b"next").await;
    assert_eq!(next.annotation.statement.seq, Seq(2));
    assert_eq!(
        refused(&owner.response(corr).await.unwrap()),
        Outcome::TargetUnavailable
    );
    assert!(release.is_closed());
    failpoints::remove("broker.short_answer_wait");
    owner.close().await;
    broker.stop().await;
}

async fn stalled_write(env: Env) {
    use rtk_types::Outcome;

    let _guard = SERIAL.lock().await;
    let broker = with_journal_probe(&env).await;
    let id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut owner).await;
    let sent = send_text(&mut owner, space, 0, b"burn").await;
    let (appending, release) = hold("broker.space_journal_append");
    failpoints::set("broker.short_answer_wait", Action::Error);
    let frame = owner.frame(&burn(&id, &sent));
    let corr = owner.send_frames(vec![frame]).await[0];
    entered(appending).await;
    assert_eq!(
        refused(&owner.response(corr).await.unwrap()),
        Outcome::OutcomeUnknown { reason: None }
    );
    failpoints::remove("broker.short_answer_wait");
    release.send(()).unwrap();
    send_text(&mut owner, space, 0, b"after").await;
    resume(&mut owner, space, 0).await;
    let got = items(&mut owner, 2, WAIT).await;
    assert!(matches!(
        got.as_slice(),
        [Item::Notice(_), Item::Message(_)]
    ));
    assert_eq!(got[1].body().unwrap(), b"after");
    assert!(items(&mut owner, 1, QUIET).await.is_empty());
    owner.close().await;
    broker.stop().await;
}

async fn slow_pages(env: Env) {
    slow_attempts(env, false).await;
}

async fn slow_decisions(env: Env) {
    slow_attempts(env, true).await;
}

async fn slow_attempts(env: Env, decisions: bool) {
    let _guard = SERIAL.lock().await;
    let mut options = Start::default();
    // The actor's retention check reads a single target independently.
    options.limits.catch_up_page = 3;
    options.limits.retry_after_ms = 50;
    if env.pg.is_some() {
        let (broker, primary, _) = counting::start_pg(&env, options, 4).await;
        slow_backlogs(&env, broker, primary, decisions).await;
    } else {
        let (broker, primary, _) = counting::start(&env, options).await;
        slow_backlogs(&env, broker, primary, decisions).await;
    }
}

async fn slow_backlogs<S>(
    env: &Env,
    broker: TestBroker,
    primary: counting::Counting<S>,
    decisions: bool,
) {
    use rtk_proto::{Cursor, Scope, SessionResume};
    use rtk_types::Seq;
    use std::{sync::Arc, time::Duration};

    let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let places = Arc::new(tokio::sync::Semaphore::new(2));
    // Each of the six actors can finish an already admitted decision.
    let actors = Arc::new(tokio::sync::Semaphore::new(6));
    let mut cursors = Vec::new();
    let mut expected = std::collections::BTreeSet::new();
    for i in 0..8 {
        let space = create_space(&mut owner).await;
        send_text(&mut owner, space, 0, b"previous").await;
        let sent = send_text(&mut owner, space, 0, &[i]).await;
        if i < 2 {
            primary.delay_pages(space, Seq(2), 3, WAIT * 2, places.clone());
        } else {
            expected.insert((space, sent.annotation.statement.seq));
            // A healthy read takes longer than the first two allowances.
            let (max, permits) = if decisions {
                (1, &actors)
            } else {
                (3, &places)
            };
            primary.delay_pages(
                space,
                Seq(2),
                max,
                Duration::from_millis(150),
                permits.clone(),
            );
        }
        cursors.push(Cursor {
            space,
            after: Seq(1),
        });
    }
    let _ = primary.take_reads();
    let request = SessionResume { cursors };
    open_or_refusal::<rtk_broker::wire::Accepted>(&owner.call(&request).await).unwrap();
    for item in items(&mut owner, 6, WAIT).await {
        assert!(expected.remove(&(item.space(), item.annotation().statement.seq)));
    }
    assert!(
        expected.is_empty(),
        "slow spaces never caught up: {expected:?}"
    );
    let reads = primary.take_reads();
    for cursor in &request.cursors[..2] {
        assert!(reads.contains(&(Scope::Space(cursor.space), 2)));
    }
    owner.close().await;
    broker.stop().await;
    assert_eq!(places.available_permits(), 2);
    assert_eq!(actors.available_permits(), 6);
}

async fn stalled_pages(env: Env) {
    let _guard = SERIAL.lock().await;
    let mut options = Start::default();
    options.limits.catch_up_page = 1;
    let broker = env.start(options).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut spaces = Vec::new();
    for _ in 0..3 {
        let space = create_space(&mut owner).await;
        send_text(&mut owner, space, 0, b"already received").await;
        for body in [b"one", b"two"] {
            send_text(&mut owner, space, 0, body).await;
        }
        spaces.push(space);
    }

    // Both slots contain reads of committed backlog. A third subscription
    // must make progress even though neither gate has been released.
    let page = "broker.before_catch_up_page";
    let (first, release_first) = hold(page);
    resume(&mut owner, spaces[0], 1).await;
    entered(first).await;
    let (second, release_second) = hold(page);
    resume(&mut owner, spaces[1], 1).await;
    entered(second).await;
    assert!(!release_first.is_closed());
    resume(&mut owner, spaces[2], 1).await;
    let fast = items(&mut owner, 2, WAIT).await;
    assert_seqs(&fast, &broker.key, &[2, 3]);
    assert!(fast.iter().all(|item| item.space() == spaces[2]));
    // The yielded future really went away. Merely forgetting its handle
    // and starting a third read would leave both receivers open.
    assert!(release_first.is_closed());
    release_second.send(()).unwrap();

    let backlog = items(&mut owner, 4, WAIT).await;
    for space in &spaces[..2] {
        let got: Vec<_> = backlog
            .iter()
            .filter(|item| item.space() == *space)
            .cloned()
            .collect();
        assert_seqs(&got, &broker.key, &[2, 3]);
        assert_eq!(got[0].body().unwrap(), b"one");
        assert_eq!(got[1].body().unwrap(), b"two");
    }
    assert!(items(&mut owner, 1, QUIET).await.is_empty());
    owner.close().await;
    broker.stop().await;
}

async fn silent_checks(env: Env) {
    stalled_checks(env, true).await;
}

async fn retrying_checks(env: Env) {
    stalled_checks(env, false).await;
}

async fn stalled_checks(env: Env, silent: bool) {
    let _guard = SERIAL.lock().await;
    let mut options = Start::default();
    options.limits.catch_up_page = 1;
    if env.pg.is_some() {
        let (broker, primary, _) = counting::start_pg(&env, options, 4).await;
        check_progress(&env, broker, primary, silent).await;
    } else {
        let (broker, primary, _) = counting::start(&env, options).await;
        check_progress(&env, broker, primary, silent).await;
    }
}

async fn check_progress<S>(
    env: &Env,
    broker: TestBroker,
    primary: counting::Counting<S>,
    silent: bool,
) {
    use rtk_proto::{Cursor, CursorEnd, CursorRead, Frame, SessionResume};
    use rtk_types::Seq;

    let mut sender = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let id = env.org.identity();
    let mut reader = Https::new(broker.addr, &env.ca);
    reader.establish(&id).await.unwrap();
    let mut cursors = Vec::new();
    for _ in 0..3 {
        let space = create_space(&mut sender).await;
        let after = Seq(add_members(&mut sender, space, 0, &[&id]).await);
        cursors.push(Cursor { space, after });
    }
    let slow = [cursors[0].space, cursors[1].space];
    let fast = cursors[2].space;
    let after = cursors[2].after;
    let resume = Frame::wrap(1, &SessionResume { cursors }).unwrap();
    let answers = reader.frames(vec![resume]).await;
    open_or_refusal::<rtk_broker::wire::Accepted>(&answers[0]).unwrap();
    pump_until(&reader, idle_subscriber()).await;

    let mut held = Vec::new();
    let mut expected = Vec::new();
    for (index, space) in slow.into_iter().enumerate() {
        let first = send_text(&mut sender, space, 1, b"first").await;
        let second = send_text(&mut sender, space, 1, b"second").await;
        expected.push([
            first.annotation.statement.seq.0,
            second.annotation.statement.seq.0,
        ]);
        // Both sends have committed. Stop the actor acquiring the fence
        // for its delivery decision, before it can answer the outbox.
        let (blocked, release) = hold("test.fence_unavailable");
        let (queued, check) = hold("broker.delivery_queued");
        primary.refuse_fences(&slow[..=index]);
        pump_until(&reader, queued).await;
        check.send(()).unwrap();
        entered(blocked).await;
        held.push(release);
    }

    if !silent {
        for release in held.drain(..) {
            release.send(()).unwrap();
        }
        // Both actors keep returning journal-unavailable. A retry must
        // reload a page instead of sleeping with the frame in its slot.
        let (page, resume) = hold("broker.before_catch_up_page");
        pump_until(&reader, page).await;
        resume.send(()).unwrap();
    }

    // A zero-item cursor reply uses the live channel but needs no check.
    let preview = Frame::wrap(
        2,
        &CursorRead {
            space: fast,
            after,
            max: 0,
        },
    )
    .unwrap();
    let reply = reader
        .authed(
            "POST",
            "/v1/frames?live=1",
            rtk_codec::to_vec(&vec![preview]).unwrap(),
        )
        .await;
    assert_eq!(reply.status, 200);
    assert!(
        rtk_codec::from_slice::<Vec<Frame>>(&reply.body)
            .unwrap()
            .is_empty()
    );
    let replies = reader.poll(5000).await;
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].corr, 2);
    let end: CursorEnd = replies[0].open().unwrap();
    assert_eq!((end.space, end.through), (fast, after));

    let sent = send_text(&mut sender, fast, 1, b"independent").await;
    let frames = reader.poll(5000).await;
    assert_eq!(frames.len(), 1);
    let item = Item::from_frame(&frames[0]).unwrap();
    assert_eq!(
        item.annotation().statement.message_ref(),
        sent.annotation.statement.message_ref()
    );

    primary.refuse_fences(&[]);
    for release in held {
        release.send(()).unwrap();
    }
    let mut got = Vec::new();
    tokio::time::timeout(WAIT, async {
        while got.len() < 4 {
            got.extend(
                reader
                    .poll(500)
                    .await
                    .iter()
                    .map(|f| Item::from_frame(f).unwrap()),
            );
        }
    })
    .await
    .unwrap();
    for (space, seqs) in slow.into_iter().zip(expected) {
        let items: Vec<_> = got.iter().filter(|i| i.space() == space).cloned().collect();
        assert_seqs(&items, &broker.key, &seqs);
    }
    assert!(reader.poll(250).await.is_empty());
    sender.close().await;
    broker.stop().await;
}

async fn pending_decision(env: Env) {
    let _guard = SERIAL.lock().await;
    let broker = with_journal_probe(&env).await;
    let id = env.org.identity();
    let mut sender = Client::connect(broker.addr, &env.ca, &id).await;
    let mut reader = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let slow = create_space(&mut sender).await;
    let from = add_members(&mut sender, slow, 0, &[&reader.id]).await;
    let fast = create_space(&mut sender).await;
    let current = add_members(&mut sender, fast, 0, &[&reader.id]).await;
    let other = create_space(&mut reader).await;
    let archived = send_text(&mut reader, other, 0, b"stored").await;
    let target = send_text(&mut sender, slow, 1, b"must not escape").await;
    let idle = idle_subscriber();
    resume(&mut reader, fast, current).await;
    entered(idle).await;

    // The page already contains the target. Put its burn in the journal
    // append before allowing the final delivery check into the mailbox.
    let (built, check) = hold("broker.content_snapshot");
    resume(&mut reader, slow, from).await;
    entered(built).await;
    let (appending, commit) = hold("broker.space_journal_append");
    let request = sender.frame(&burn(&id, &target));
    let burning = sender.send_frames(vec![request]).await[0];
    entered(appending).await;
    let (queued, wait) = hold("broker.delivery_queued");
    check.send(()).unwrap();
    entered(queued).await;
    wait.send(()).unwrap();

    // Also pause C at subscription acknowledgement. Neither actor owns
    // the delivery locks while B's new message crosses the socket.
    let (accepted, ack) = hold("broker.before_subscribe_reply");
    let subscribe = reader.frame(&rtk_proto::SessionResume {
        cursors: vec![rtk_proto::Cursor {
            space: other,
            after: rtk_types::Seq(archived.annotation.statement.seq.0 - 1),
        }],
    });
    let following = reader.send_frames(vec![subscribe]).await[0];
    entered(accepted).await;
    let live = send_text(&mut sender, fast, 1, b"live").await;
    let got = items(&mut reader, 1, WAIT).await;
    assert_eq!(
        got[0].annotation().statement.message_ref(),
        live.annotation.statement.message_ref()
    );
    ack.send(()).unwrap();
    open_or_refusal::<rtk_broker::wire::Accepted>(&reader.response(following).await.unwrap())
        .unwrap();
    let got = items(&mut reader, 1, WAIT).await;
    assert_eq!(
        got[0].annotation().statement.message_ref(),
        archived.annotation.statement.message_ref()
    );
    commit.send(()).unwrap();
    open_or_refusal::<rtk_broker::wire::AuthorityAck>(&sender.response(burning).await.unwrap())
        .unwrap();
    let next = send_text(&mut sender, slow, 1, b"after burn").await;
    let got = items_through(&mut reader, next.annotation.statement.seq.0, WAIT).await;
    assert!(matches!(
        got.as_slice(),
        [Item::Notice(_), Item::Message(_)]
    ));
    assert_eq!(
        got[1].annotation().statement.message_ref(),
        next.annotation.statement.message_ref()
    );
    assert!(items(&mut reader, 1, QUIET).await.is_empty());
    reader.close().await;
    sender.close().await;
    broker.stop().await;
}
