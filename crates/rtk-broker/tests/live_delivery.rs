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
