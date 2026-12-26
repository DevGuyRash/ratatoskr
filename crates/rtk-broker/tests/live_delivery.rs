//! Live subscription lifetime and bounded cursor recovery (PRD §§8.5, 15.1–2).
mod common;

use common::*;
use rtk_env::failpoints::{self, Action};
use tokio::sync::oneshot;

// Faults are process-wide. Only this test binary uses these rendezvous.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

on_both! {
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

async fn signing_failure(env: Env) {
    let _guard = SERIAL.lock().await;
    let broker = env.start(Start::default()).await;
    let mut sender = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut reader = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let space = create_space(&mut sender).await;
    let added = add_members(&mut sender, space, 0, &[&reader.id]).await;
    let (idle, wake) = hold("broker.subscriber_idle");
    resume(&mut reader, space, added).await;
    entered(idle).await;
    wake.send(()).unwrap();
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
