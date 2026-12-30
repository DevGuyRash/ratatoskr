//! PRD §12.5, §7.11 through the shipped `rtkd`, `rtkd custodian` and `rtk`: an agent hands a secret
//! to a delegate, which has it used without ever holding it. The journal and the use ledger say
//! which of the two asked, and the delegate reaches no secret that it was not handed.
#![cfg(target_os = "linux")]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
// This test uses only part of the shared secret fixture.
#[allow(dead_code)]
#[path = "support/secret.rs"]
mod secret;
mod support;
use rtk_api::{dto::*, ops};
use rtk_proto::{ControlPayload, Payload, Signed};
use rtk_testkit::canary::Canary;
use rtk_types::{Kind, PrincipalId, SecretHandleId};
use serde_json::Value;
use support::completed;

/// `rtk` as the delegate that was handed `credential`.
async fn delegate(credential: &str, args: &[&str]) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(support::binary("rtk-cli", "rtk").await);
    command
        .env_clear()
        .env("RTK_CREDENTIAL_FILE", credential)
        .arg("--json")
        .args(args)
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true);
    command
}
async fn as_delegate(credential: &str, args: &[&str]) -> Value {
    let output = delegate(credential, args).await.output().await.unwrap();
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&output.stderr)))
}

/// Import and activate the fixture's secret.
async fn activated(fixture: &secret::Fixture, canary: &Canary) -> SecretHandleId {
    let (handle, proposal) = fixture.import(canary).await;
    let confirmation = fixture.confirm(&proposal).await;
    completed(fixture.daemon.call::<ops::Confirm>(&confirmation).await);
    handle
}

/// `rtk delegate create` for a side thread of the agent's own space, where its uses are journaled.
async fn create(fixture: &secret::Fixture, secrets: &[SecretHandleId]) -> DelegateView {
    let space = fixture.up.solo.space;
    let thread = completed(
        fixture
            .daemon
            .call::<ops::ThreadCreate>(&ThreadCreateRequest {
                default_burn: None,
                space,
                title: "handed out".into(),
                retention: None,
            })
            .await,
    )
    .thread;
    let (space, thread) = (space.to_string(), thread.to_string());
    let secrets: Vec<_> = secrets.iter().map(|secret| secret.to_string()).collect();
    let mut args = vec!["delegate", "create", "--space", &space];
    args.extend(["--thread", &thread, "--allow", "read"]);
    for secret in &secrets {
        args.extend(["--secret", secret]);
    }
    let (_, created) = fixture.daemon.cli(&args, None).await;
    serde_json::from_value(created["reply"]["result"].clone())
        .unwrap_or_else(|_| panic!("{created}"))
}

/// `rtk run` of one authorized request to the fixture's service from `shell`.
fn run<'a>(mount: &'a str, origin: &'a str, shell: &'a str) -> [&'a str; 9] {
    let fetch = "curl --fail --silent --show-error -H \"Authorization: Bearer $CREDENTIAL\" \"$1/resource\"";
    [
        "run", "--secret", mount, "--", shell, "-c", fetch, "tool", origin,
    ]
}

/// Who asked for each use, as every member of the space reads it: by the requests that journal the
/// uses, and by the custodian's ledger.
async fn asked_and_recorded(
    fixture: &mut secret::Fixture,
) -> (Vec<Option<PrincipalId>>, Vec<Option<PrincipalId>>) {
    let (runtime, client) = fixture.offline().await;
    let endpoint = runtime.endpoint();
    let (mut asked, mut recorded) = (Vec::<Option<PrincipalId>>::new(), Vec::new());
    for entry in endpoint.history(fixture.up.solo.space).await.unwrap() {
        match entry.kind {
            Kind::Request => {
                let Payload::Request(request) = endpoint.body(entry.message).await.unwrap().payload
                else {
                    panic!("a request's payload")
                };
                if request.op == "secret.use" {
                    let writer = endpoint.delegate_attribution(entry.message).await.unwrap();
                    asked.push(writer.map(|writer| writer.principal));
                }
            }
            Kind::Control => {
                if let Ok(body) = endpoint.body(entry.message).await
                    && let Payload::Control(ControlPayload::Domain { name, body }) = body.payload
                    && name == "rtk.secret.use-ledger/1"
                {
                    let entry: Signed<rtk_custodian::UseLedgerEntry> =
                        rtk_codec::from_slice(&body).unwrap();
                    if entry.statement.event == rtk_custodian::LedgerEvent::Use {
                        recorded.push(entry.statement.on_behalf_of);
                    }
                }
            }
            _ => {}
        }
    }
    client.stop().await.unwrap();
    drop(client);
    drop(runtime);
    (asked, recorded)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delegate_has_the_secret_it_was_handed_used_and_the_record_names_it() {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::new(common::Backend::Sqlite, &canary).await;
    let handle = activated(&fixture, &canary).await;
    let helper = create(&fixture, &[handle]).await;
    let other = create(&fixture, &[]).await;
    assert_eq!(helper.secrets, [handle]);
    let [helper_file, other_file] =
        [&helper, &other].map(|view| view.credential_file.clone().unwrap());
    let origin = fixture.api.origin();
    let mount = format!("CREDENTIAL={handle}@{origin}");

    // One that was not handed the secret learns no more than that there is none for it, and a
    // delegate cannot have the daemon open a program of its choice.
    let refused = as_delegate(&other_file, &run(&mount, &origin, "sh")).await;
    assert_eq!(refused["reply"]["outcome"], "not-found", "{refused}");
    let refused = as_delegate(&helper_file, &run(&mount, &origin, "/usr/bin/sh")).await;
    assert_eq!(refused["reply"]["outcome"], "policy-denied", "{refused}");
    assert_eq!(fixture.api.authorized(), 0);

    let used = as_delegate(&helper_file, &run(&mount, &origin, "sh")).await;
    assert_eq!(used["reply"]["result"]["exit"], 0, "{used}");
    assert_eq!(fixture.api.authorized(), 1);
    let shown = used.to_string();
    assert!(!shown.contains(std::str::from_utf8(canary.value()).unwrap()));
    // The agent's own use of the same secret stays its own.
    let own = run(&mount, &origin, "/usr/bin/sh");
    let (_, own) = fixture.daemon.cli(&own, None).await;
    assert_eq!(own["reply"]["result"]["exit"], 0, "{own}");
    assert_eq!(fixture.api.authorized(), 2);

    // Its token ends with it, and so do its uses.
    let kept = tempfile::tempdir().unwrap();
    let kept = kept.path().join("credential.json");
    std::fs::copy(&helper_file, &kept).unwrap();
    let principal = helper.principal.to_string();
    let revoke = ["delegate", "revoke", &principal];
    let (status, revoked) = fixture.daemon.cli(&revoke, None).await;
    assert!(status.success(), "{revoked}");
    let mut late = delegate(kept.to_str().unwrap(), &run(&mount, &origin, "sh")).await;
    assert!(!late.output().await.unwrap().status.success());
    assert_eq!(fixture.api.authorized(), 2);

    let (asked, recorded) = asked_and_recorded(&mut fixture).await;
    assert_eq!(asked, [Some(helper.principal), None]);
    assert_eq!(recorded, [Some(helper.principal), None]);
    fixture.stop().await;
}

/// §7.11 step 8: a delegate that hangs up and is revoked while the custodian works for it leaves
/// the same record as one that waited for its answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_use_its_delegate_did_not_wait_for_is_still_on_the_record() {
    let canary = Canary::generate(&mut rand_core::OsRng);
    // The custodian has called the service and takes its time to say so.
    let slow = Some("custodian.use.after_call=sleep(3000)");
    let mut fixture =
        secret::Fixture::with_failpoints(common::Backend::Sqlite, &canary, slow).await;
    let handle = activated(&fixture, &canary).await;
    let helper = create(&fixture, &[handle]).await;
    let origin = fixture.api.origin();
    let mount = format!("CREDENTIAL={handle}@{origin}");
    let credential = helper.credential_file.clone().unwrap();
    let mut using = delegate(&credential, &run(&mount, &origin, "sh"))
        .await
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    tokio::time::timeout(support::WAIT, async {
        while fixture.api.authorized() == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the service is called for the delegate");
    using.kill().await.unwrap();
    let principal = helper.principal.to_string();
    let revoke = ["delegate", "revoke", &principal];
    let (status, revoked) = fixture.daemon.cli(&revoke, None).await;
    assert!(status.success(), "{revoked}");
    // A later use as slow as the first one: when it is on the record, the first one had its time.
    let own = run(&mount, &origin, "/usr/bin/sh");
    let (_, own) = fixture.daemon.cli(&own, None).await;
    assert_eq!(own["reply"]["result"]["exit"], 0, "{own}");

    let (asked, recorded) = asked_and_recorded(&mut fixture).await;
    assert_eq!(asked, [Some(helper.principal), None]);
    assert_eq!(recorded, [Some(helper.principal), None]);
    fixture.stop().await;
}

/// A request outside the mounted path stops in custody before the gate can journal a use.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn custody_refusal_names_the_delegate_before_the_gate() {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::new(common::Backend::Sqlite, &canary).await;
    let handle = activated(&fixture, &canary).await;
    let helper = create(&fixture, &[handle]).await;
    let origin = fixture.api.origin();
    let mount = format!("CREDENTIAL={handle}@{origin}");
    let reply = as_delegate(
        helper.credential_file.as_deref().unwrap(),
        &run(&mount, &format!("{origin}/outside"), "sh"),
    )
    .await;
    assert_eq!(fixture.api.authorized(), 0, "{reply}");
    let entry = tokio::time::timeout(support::WAIT, async {
        loop {
            if let Some(entry) = fixture
                .ledger(handle)
                .await
                .into_iter()
                .find(|entry| entry.event == rtk_custodian::LedgerEvent::Use)
            {
                break entry;
            }
            fixture.restart(None).await;
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    })
    .await
    .expect("the signed refusal reached the space");
    assert_eq!(entry.on_behalf_of, Some(helper.principal));
    assert!(entry.outcome.is_some() && entry.attempt.is_none() && entry.stamp.is_none());
    assert_eq!(
        reply["reply"]["outcome"],
        entry.outcome.unwrap().to_string()
    );
    fixture.stop().await;
}
