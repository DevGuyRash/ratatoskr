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
use rtk_types::{Kind, PrincipalId};
use serde_json::Value;
use support::completed;

/// `rtk` as the delegate that was handed `credential`.
async fn as_delegate(credential: &str, args: &[&str]) -> Value {
    let output = tokio::process::Command::new(support::binary("rtk-cli", "rtk").await)
        .env_clear()
        .env("RTK_CREDENTIAL_FILE", credential)
        .arg("--json")
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .await
        .unwrap();
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&output.stderr)))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delegate_has_the_secret_it_was_handed_used_and_the_record_names_it() {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut fixture = secret::Fixture::new(common::Backend::Sqlite, &canary).await;
    let (handle, proposal) = fixture.import(&canary).await;
    let confirmation = fixture.confirm(&proposal).await;
    completed(fixture.daemon.call::<ops::Confirm>(&confirmation).await);
    let space = fixture.up.solo.space;
    // Handed one side thread, it has its uses journaled there.
    let thread = completed(
        fixture
            .daemon
            .call::<ops::ThreadCreate>(&ThreadCreateRequest {
                space,
                title: "handed out".into(),
                retention: None,
            })
            .await,
    )
    .thread;
    let (space_id, thread) = (space.to_string(), thread.to_string());
    let secret_id = handle.to_string();
    let create = async |secrets: &[&str]| -> DelegateView {
        let mut args = vec!["delegate", "create", "--space", &space_id];
        args.extend(["--thread", &thread, "--allow", "read"]);
        for secret in secrets {
            args.extend(["--secret", *secret]);
        }
        let (_, created) = fixture.daemon.cli(&args, None).await;
        serde_json::from_value(created["reply"]["result"].clone())
            .unwrap_or_else(|_| panic!("{created}"))
    };
    let [helper, other] = [create(&[&secret_id]).await, create(&[]).await];
    assert_eq!(helper.secrets, [handle]);
    let [helper_file, other_file] =
        [&helper, &other].map(|view| view.credential_file.clone().unwrap());

    let origin = fixture.api.origin();
    let mount = format!("CREDENTIAL={handle}@{origin}");
    let fetch = "curl --fail --silent --show-error \
                 -H \"Authorization: Bearer $CREDENTIAL\" \"$1/resource\"";
    let run = |shell| {
        [
            "run", "--secret", &mount, "--", shell, "-c", fetch, "tool", &origin,
        ]
    };
    // One that was not handed the secret learns no more than that there is none for it, and a
    // delegate cannot have the daemon open a program of its choice.
    let refused = as_delegate(&other_file, &run("sh")).await;
    assert_eq!(refused["reply"]["outcome"], "not-found", "{refused}");
    let refused = as_delegate(&helper_file, &run("/usr/bin/sh")).await;
    assert_eq!(refused["reply"]["outcome"], "policy-denied", "{refused}");
    assert_eq!(fixture.api.authorized(), 0);

    let used = as_delegate(&helper_file, &run("sh")).await;
    assert_eq!(used["reply"]["result"]["exit"], 0, "{used}");
    assert_eq!(fixture.api.authorized(), 1);
    let shown = used.to_string();
    assert!(!shown.contains(std::str::from_utf8(canary.value()).unwrap()));
    // The agent's own use of the same secret stays its own.
    let (_, own) = fixture.daemon.cli(&run("/usr/bin/sh"), None).await;
    assert_eq!(own["reply"]["result"]["exit"], 0, "{own}");
    assert_eq!(fixture.api.authorized(), 2);

    // Its token ends with it, and so do its uses.
    let principal = helper.principal.to_string();
    let kept = tempfile::tempdir().unwrap();
    let kept = kept.path().join("credential.json");
    std::fs::copy(&helper_file, &kept).unwrap();
    let revoke = ["delegate", "revoke", &principal];
    let (status, revoked) = fixture.daemon.cli(&revoke, None).await;
    assert!(status.success(), "{revoked}");
    let output = tokio::process::Command::new(support::binary("rtk-cli", "rtk").await)
        .env_clear()
        .env("RTK_CREDENTIAL_FILE", &kept)
        .args(run("sh"))
        .output()
        .await
        .unwrap();
    assert!(!output.status.success());
    assert_eq!(fixture.api.authorized(), 2);

    // Every member of the space reads who asked for each use.
    let (runtime, client) = fixture.offline().await;
    let endpoint = runtime.endpoint();
    let (mut asked, mut recorded) = (Vec::<Option<PrincipalId>>::new(), Vec::new());
    for entry in endpoint.history(space).await.unwrap() {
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
    assert_eq!(asked, [Some(helper.principal), None]);
    assert_eq!(recorded, [Some(helper.principal), None]);
    client.stop().await.unwrap();
    drop(client);
    drop(runtime);
    fixture.stop().await;
}
