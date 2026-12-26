//! Live subscription lifetime and bounded cursor recovery (PRD §§8.5, 15.1–2).
mod common;

use common::*;
use rtk_env::failpoints::{self, Action};
use tokio::sync::oneshot;

// Faults are process-wide. Only this test binary uses these rendezvous.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

on_both! {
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
