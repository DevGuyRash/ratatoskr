//! A custodian whose keys must not go on makes room for another one: the shipped `rtkd` and `rtk`
//! on a user installation (PRD §7.7). The command names every secret that ends, changes nothing
//! until it is told to, and afterwards the installation keeps secrets under new keys. The guest
//! check `system_install` does the same with an installed custodian.
#![cfg(target_os = "linux")]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[allow(dead_code)]
#[path = "support/secret.rs"]
mod secret;
mod support;
use rtk_testkit::canary::Canary;
use rtk_types::SecretHandleId;
use serde_json::{Value, json};

/// `rtkd recovery new-custodian` on the stopped installation.
fn new_custodian(desk: &secret::Fixture, more: &[&str]) -> Value {
    let done = std::process::Command::new(&desk.binary)
        .args(["recovery", "new-custodian", "--state-dir"])
        .arg(desk.daemon.state.path())
        .args(more)
        .output()
        .unwrap();
    assert!(
        done.status.success(),
        "{}",
        String::from_utf8_lossy(&done.stderr)
    );
    serde_json::from_slice(&done.stdout).unwrap()
}

/// What the running custodian says of its keys.
async fn keys(desk: &secret::Fixture) -> rtk_api::dto::CustodianKeyView {
    let mut answer = desk.daemon.cli(&["custodian", "get"], None).await.1;
    serde_json::from_value(answer["reply"]["result"].take()).unwrap()
}

/// A tool's one request with the credential.
async fn uses(desk: &secret::Fixture, handle: SecretHandleId) -> Value {
    let origin = desk.api.origin();
    let mount = format!("CREDENTIAL={handle}@{origin}");
    let script = "curl --fail --silent --show-error -H \"Authorization: Bearer $CREDENTIAL\" \"$1/resource\"";
    let line = [
        "run",
        "--secret",
        &mount,
        "--",
        "/usr/bin/sh",
        "-c",
        script,
        "tool",
        &origin,
    ];
    desk.daemon.cli(&line, None).await.1["reply"].take()
}

/// The credential stored and activated by the person's other device.
async fn stored(desk: &secret::Fixture, canary: &Canary) -> SecretHandleId {
    let (handle, proposal) = desk.import(canary).await;
    let confirmed = serde_json::to_string(&desk.confirm(&proposal).await).unwrap();
    let mut answer = desk
        .daemon
        .cli(&["confirm", "--args", &confirmed], None)
        .await
        .1;
    assert_eq!(
        answer["reply"]["status"],
        "completed",
        "{}",
        answer["reply"].take()
    );
    handle
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_custodian_takes_the_place_of_one_that_must_not_go_on() {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut desk = secret::Fixture::new(common::Backend::Sqlite, &canary).await;
    let old = stored(&desk, &canary).await;
    let ran = uses(&desk, old).await;
    assert_eq!(ran["result"]["exit"], 0, "{ran}");
    let before = keys(&desk).await;

    // ---- Asked without the word that ends it, the command only shows what would end ----
    drop(desk.daemon.process.take());
    let shown = new_custodian(&desk, &[]);
    assert_eq!(shown["new_custodian"], false);
    let ends = json!([{
        "handle": old,
        "creator": desk.up.principal,
        "name": shown["secrets"][0]["name"],
        "space": desk.up.solo.space,
    }]);
    assert_eq!(shown["secrets"], ends);
    assert!(shown["secrets"][0]["name"].is_string(), "{shown}");
    desk.restart(None).await;
    assert_eq!(keys(&desk).await.statement_key, before.statement_key);
    let ran = uses(&desk, old).await;
    assert_eq!(ran["result"]["exit"], 0, "{ran}");

    // ---- With it, the next start has both keys new and nothing of the old one ----
    drop(desk.daemon.process.take());
    let ended = new_custodian(&desk, &["--discard-secrets"]);
    assert_eq!(ended["new_custodian"], true);
    assert_eq!(ended["secrets"], ends);
    desk.restart(None).await;
    let after = keys(&desk).await;
    assert_ne!(after.key, before.key);
    assert_ne!(after.statement_key, before.statement_key);
    assert!(after.earlier.is_empty(), "{:?}", after.earlier);
    let refused = uses(&desk, old).await;
    assert_eq!(refused["status"], "reported", "{refused}");
    assert_eq!(desk.api.authorized(), 2);

    // ---- It keeps secrets, and the next start does not end it again ----
    let new = stored(&desk, &canary).await;
    let ran = uses(&desk, new).await;
    assert_eq!(ran["result"]["exit"], 0, "{ran}");
    desk.restart(None).await;
    assert_eq!(keys(&desk).await.statement_key, after.statement_key);
    let ran = uses(&desk, new).await;
    assert_eq!(ran["result"]["exit"], 0, "{ran}");
    assert_eq!(desk.api.authorized(), 4);
    desk.stop().await;
}
