//! One person, two devices, the shipped `rtkd` and `rtk` (PRD §7.11 "Import from another device",
//! "Revoke and burn", §4.3): a person links their laptop to the principal of their desk, puts a
//! credential there from the desk, and a tool on the laptop uses it. The person revokes it at the
//! desk while the laptop is off. Once the laptop is on, nothing on it uses the credential again.
#![cfg(target_os = "linux")]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "support/moved_clock.rs"]
#[allow(dead_code)]
mod moved_clock;
#[path = "support/own_devices.rs"]
mod own_devices;
#[allow(dead_code)]
#[path = "support/secret.rs"]
mod secret;
mod support;
use own_devices::{eventually, joins, provision, puts_on_the_laptop, restarted, rtk};
use rtk_testkit::canary::Canary;
use rtk_types::SecretHandleId;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use support::{Daemon, WAIT};

/// The tool's one request with the credential.
const USE: &str =
    "curl --fail --silent --show-error -H \"Authorization: Bearer $CREDENTIAL\" \"$1/resource\"";

async fn uses(device: &Daemon, handle: SecretHandleId, origin: &str) -> Value {
    runs(device, handle, origin, USE).await
}

/// A tool that is `script`, with the credential, on `device`.
async fn runs(device: &Daemon, handle: SecretHandleId, origin: &str, script: &str) -> Value {
    let mount = format!("CREDENTIAL={handle}@{origin}");
    rtk(
        device,
        &[
            "run",
            "--secret",
            &mount,
            "--",
            "/usr/bin/sh",
            "-c",
            script,
            "tool",
            origin,
        ],
    )
    .await
}

/// The state directory of a laptop that will reach the desk's broker and custodian network.
fn laptop_state(desk: &secret::Fixture) -> tempfile::TempDir {
    let state = tempfile::tempdir().unwrap();
    provision(desk, state.path());
    std::fs::copy(
        desk.daemon.state.path().join("custodian-network.rce"),
        state.path().join("custodian-network.rce"),
    )
    .unwrap();
    state
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_credential_put_on_a_second_device_is_used_there_and_ends_there_when_revoked() {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut desk = secret::Fixture::of_person(common::Backend::Sqlite, &canary).await;
    let origin = desk.api.origin();

    // ---- The laptop joins the principal ----
    let state = laptop_state(&desk);
    let mut laptop = Daemon::resume_binary_with_failpoints(state, desk.binary.clone(), None).await;
    joins(&desk, &mut laptop).await;

    // ---- The credential goes to the laptop, and a tool there uses it ----
    let (handle, _) = puts_on_the_laptop(&desk, &laptop, canary.value(), |_| {}).await;
    let get = json!({ "handle": handle }).to_string();
    let ran = uses(&laptop, handle, &origin).await;
    assert_eq!(ran["result"]["exit"], 0, "{ran}");
    assert_eq!(desk.api.authorized(), 1);
    let answer = "{\"authorized\":true}";
    let output = ran["result"]["output"].as_str().unwrap();
    assert!(output.contains(answer), "the tool has its answer: {ran}");

    // ---- Which nobody else in the space reads ----
    // The desk is another member device: what the laptop posts reaches it as it reaches everybody.
    let (runtime, client) = desk.offline().await;
    let space = desk.up.solo.space;
    let posted = async || {
        let endpoint = runtime.endpoint();
        let mut posted = Vec::new();
        for row in endpoint.history(space).await.unwrap() {
            match endpoint.body(row.message).await.map(|body| body.payload) {
                Ok(rtk_proto::Payload::Result(result)) => posted.push(result.output),
                Ok(rtk_proto::Payload::Control(rtk_proto::ControlPayload::OutcomeDetails {
                    details,
                    ..
                })) => posted.push(
                    rtk_codec::from_slice::<rtk_sdk::ExternalResponse>(&details)
                        .unwrap()
                        .body,
                ),
                _ => {}
            }
        }
        posted
    };
    let deadline = Instant::now() + WAIT;
    while posted().await.len() < 2 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let posted = posted().await;
    assert!(
        posted.len() >= 2,
        "the outcome's details and the result: {}",
        posted.len()
    );
    for posted in posted {
        let told: rtk_custodian::protocol::UseAnswer = rtk_codec::from_slice(&posted).unwrap();
        let rtk_proto::UseResult::Done { output, .. } = told.result else {
            panic!("how the call ended: {:?}", told.result);
        };
        assert!(output.is_empty(), "another member reads of the answer");
    }
    desk.online(runtime, client).await;

    // ---- Revoked at the desk while the laptop is off ----
    drop(laptop.process.take());
    let revoked = rtk(&desk.daemon, &["secret", "revoke", "--args", &get]).await;
    assert_eq!(revoked["status"], "completed", "published: {revoked}");
    restarted(&desk, &mut laptop).await;
    eventually("the end of the credential on the laptop", async || {
        let reply = uses(&laptop, handle, &origin).await;
        if reply["outcome"] == "secret-use-denied" {
            Ok(())
        } else {
            Err(reply)
        }
    })
    .await;
    assert_eq!(desk.api.authorized(), 1, "not one use after the revocation");
    drop(laptop);
    desk.stop().await;
}

/// Whether `device` refuses to hear from `stranger`, as its person reads it there.
async fn refuses(device: &Daemon, stranger: rtk_types::PrincipalId) -> Result<(), Value> {
    let whole = json!({"principal": null, "space": null}).to_string();
    let shown = rtk(device, &["consent", "ls", "--args", &whole]).await;
    let Ok(view) = serde_json::from_value::<rtk_api::dto::ConsentView>(shown["result"].clone())
    else {
        return Err(shown);
    };
    let manifest = view.manifest.decode().unwrap().statement;
    let denied = manifest.rules.iter().any(|rule| {
        *rule.subject() == rtk_proto::ConsentSubject::Principal(stranger)
            && rule.action() == rtk_proto::ConsentAction::Contact
            && rule.decision() == rtk_proto::ConsentDecision::Deny
    });
    if denied { Ok(()) } else { Err(shown) }
}

/// PRD §12.9: whom the person blocks at the desk is blocked on their laptop too, also when it was off
/// at the time. It takes nothing but the note-to-self that both are in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_block_at_the_desk_holds_on_the_laptop() {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut desk = secret::Fixture::of_person(common::Backend::Sqlite, &canary).await;
    let state = tempfile::tempdir().unwrap();
    provision(&desk, state.path());
    let mut laptop = Daemon::resume_binary_with_failpoints(state, desk.binary.clone(), None).await;
    joins(&desk, &mut laptop).await;
    let block = async |stranger: rtk_types::PrincipalId| {
        let who = stranger.to_string();
        let reply = rtk(&desk.daemon, &["consent", "block", &who]).await;
        assert_eq!(reply["outcome"], "durably-queued", "{reply}");
        let said = reply["reason"].as_str().unwrap();
        assert!(
            said.contains("on those that are in the same note-to-self"),
            "{said}"
        );
    };
    let [first, second] = [31, 32].map(|id| rtk_types::PrincipalId::from_bytes([id; 16]));
    block(first).await;
    eventually("the block on the laptop", async || {
        refuses(&laptop, first).await
    })
    .await;

    drop(laptop.process.take());
    block(second).await;
    restarted(&desk, &mut laptop).await;
    eventually("the block made meanwhile", async || {
        refuses(&laptop, second).await
    })
    .await;
    drop(laptop);
    desk.stop().await;
}

/// A program in `place` that runs `daemon` under `clock`, and ends it when it is ended itself.
fn under(clock: &moved_clock::MovedClock, place: &Path, daemon: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let mut words = clock.starter();
    words.insert(1, "--die-with-parent".into());
    words.push(daemon.into());
    let quoted: Vec<_> = words
        .iter()
        .map(|word| format!("'{}'", word.to_str().unwrap().replace('\'', "'\\''")))
        .collect();
    let program = place.join("rtkd-under-its-clock");
    let script = format!("#!/bin/sh\nexec {} \"$@\"\n", quoted.join(" "));
    std::fs::write(&program, script).unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    program
}

/// The clocks of two computers never agree exactly (§3.9). A person links a laptop whose clock is
/// 400 ms behind the desk's, or ahead of it, and a tool there uses their credential. Two minutes
/// behind, the use is refused and the person learns that it is the clocks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_credential_is_used_on_a_laptop_whose_clock_is_a_little_off() {
    let canary = Canary::generate(&mut rand_core::OsRng);
    for off in [-400, 400] {
        let mut desk = secret::Fixture::of_person(common::Backend::Sqlite, &canary).await;
        let origin = desk.api.origin();
        let state = laptop_state(&desk);
        let clock = moved_clock::MovedClock::new();
        clock.set_off(off);
        let binary = under(&clock, state.path(), &desk.binary);
        let mut laptop = Daemon::resume_binary_with_failpoints(state, binary, None).await;
        joins(&desk, &mut laptop).await;
        let (handle, _) = puts_on_the_laptop(&desk, &laptop, canary.value(), |_| {}).await;
        let ran = uses(&laptop, handle, &origin).await;
        assert_eq!(ran["result"]["exit"], 0, "{off} ms: {ran}");

        clock.set_off(-120_000);
        let refused = uses(&laptop, handle, &origin).await;
        assert_eq!(refused["outcome"], "policy-input-stale", "{refused}");
        let why = refused["reason"].as_str().unwrap();
        assert!(why.contains("clocks"), "{why}");
        assert_eq!(desk.api.authorized(), 1);

        // So does whoever runs a tool that is at work when the clock goes wrong, between two uses.
        clock.set_off(off);
        let again = format!("{USE}; sleep 12; {USE}");
        let goes_wrong = async {
            while desk.api.authorized() < 2 {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            // The use that is under way is recorded first.
            tokio::time::sleep(std::time::Duration::from_secs(6)).await;
            clock.set_off(-120_000);
        };
        let (refused, ()) = tokio::join!(runs(&laptop, handle, &origin, &again), goes_wrong);
        assert_eq!(refused["outcome"], "policy-input-stale", "{refused}");
        let why = refused["reason"].as_str().unwrap();
        assert!(why.contains("clocks"), "{why}");
        assert_eq!(desk.api.authorized(), 2);
        drop(laptop);
        desk.stop().await;
    }
}

/// The message with `text` in `space`, once `device` holds it.
async fn received(device: &Daemon, space: rtk_types::SpaceId, text: &str) -> String {
    let search = rtk_api::dto::SearchRequest {
        space: Some(space),
        query: text.into(),
        page: rtk_api::dto::PageRequest {
            space: Some(space),
            cursor: None,
            limit: 64,
        },
    };
    eventually("the message on the other device", async || {
        let response = device.call::<rtk_api::ops::MessageSearch>(&search).await;
        let mut found = support::completed(response).items.into_iter();
        found
            .find(|item| item.text.as_deref() == Some(text))
            .map(|item| serde_json::to_string(&item.message).unwrap())
            .ok_or(Value::Null)
    })
    .await
}

/// A clock may be up to a minute behind the server's (§3.9). Whoever reads a message there answers
/// it at once, and a tool uses a credential as often as it is run. When what follows such a use goes
/// wrong, nobody reads that it was refused: a second run would be a second use (§10.2). Where a later
/// use of the same run is refused, the person learns that as well.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_laptop_whose_clock_is_behind_answers_and_uses_a_credential() {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut desk = secret::Fixture::of_person(common::Backend::Sqlite, &canary).await;
    let origin = desk.api.origin();
    let state = laptop_state(&desk);
    let clock = moved_clock::MovedClock::new();
    let binary = under(&clock, state.path(), &desk.binary);
    let mut laptop = Daemon::resume_binary_with_failpoints(state, binary, None).await;
    joins(&desk, &mut laptop).await;
    let slices = json!([{ "recipient": desk.up.principal, "size": 20 }]);
    let budget = json!({ "mode": "partitioned", "uses": 20, "slices": slices });
    let (handle, _) = puts_on_the_laptop(&desk, &laptop, canary.value(), |metadata| {
        metadata["policy"]["budget"] = budget.clone();
    })
    .await;

    let space = desk.up.solo.space;
    let at = space.to_string();
    for (used, off) in [-5_000, -50_000].into_iter().enumerate() {
        clock.set_off(off);
        let question = format!("asked at {off}");
        let send = ["send", "--space", &at, "--text", &question];
        rtk(&desk.daemon, &send).await;
        let to = received(&laptop, space, &question).await;
        let send = ["send", "--space", &at, "--text", "yes", "--reply-to", &to];
        let answered = rtk(&laptop, &send).await;
        let taken = answered["status"] == "completed" || answered["outcome"] == "durably-queued";
        assert!(taken, "{off} ms: {answered}");

        let ran = uses(&laptop, handle, &origin).await;
        assert_eq!(ran["result"]["exit"], 0, "{off} ms: {ran}");
        assert_eq!(desk.api.authorized(), used + 1, "{off} ms");
    }

    // The tool uses it twice, and between the two the clock goes wrong.
    clock.set_off(0);
    let twice = format!("{USE}; sleep 12; {USE}");
    let goes_wrong = async {
        while desk.api.authorized() < 3 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        tokio::time::sleep(Duration::from_secs(6)).await;
        clock.set_off(-120_000);
    };
    let ran = tokio::time::timeout(WAIT, async {
        tokio::join!(runs(&laptop, handle, &origin, &twice), goes_wrong).0
    });
    let ran = ran.await.expect("the first of the two uses");
    assert_eq!(desk.api.authorized(), 3, "only the first use: {ran}");
    assert_eq!(ran["outcome"], "policy-input-stale", "{ran}");
    let why = ran["reason"].as_str().unwrap();
    assert!(
        why.contains("earlier use") && why.contains("again"),
        "{why}"
    );

    clock.set_off(0);
    laptop.restart_with_failpoints("executor.pb3=error").await;
    let up = json!({ "broker": desk.remote, "display_name": null }).to_string();
    own_devices::completes("the laptop again", &laptop, &["up", "--args", &up]).await;
    let ran = uses(&laptop, handle, &origin).await;
    assert_eq!(desk.api.authorized(), 4, "the credential was used: {ran}");
    assert_eq!(ran["outcome"], "outcome-unknown", "{ran}");
    drop(laptop);
    desk.stop().await;
}

/// The two guided commands, including the new computer's daemon restart. Only the person
/// carries the lines, compares the code on the separate device and answers its two questions.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn guided_computer_link_reaches_the_same_notes_after_restart() {
    use std::process::Stdio;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut desk = secret::Fixture::of_person(common::Backend::Sqlite, &canary).await;
    let clock = moved_clock::MovedClock::new();
    desk.phone = desk.phone.under(clock.starter());
    let state = laptop_state(&desk);
    let config = rtkd_core::config::DaemonConfig::default()
        .with_broker_endpoint(&desk.remote)
        .unwrap();
    std::fs::write(state.path().join("daemon.toml"), config.to_toml().unwrap()).unwrap();
    let rtk = support::binary("rtk-cli", "rtk").await;
    let start = |place: &Path, side: &str| {
        let mut command = tokio::process::Command::new(&rtk);
        command
            .env_clear()
            .env("RTKD_BIN", &desk.binary)
            .current_dir(place);
        if side == "add" {
            command
                .env("RTK_API_SOCKET", place.join("api/rtkd.sock"))
                .env("RTK_API_TOKEN", desk.daemon.authorization.as_str());
        } else {
            command.arg("--state-dir").arg(place);
        }
        let mut child = command
            .args(["computer", side])
            .kill_on_drop(true)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let input = child.stdin.take().unwrap();
        let lines = BufReader::new(child.stdout.take().unwrap()).lines();
        (child, input, lines)
    };
    let (mut first, mut here, mut from_first) = start(desk.daemon.state.path(), "add");
    let (mut new, mut there, mut from_new) = start(state.path(), "join");
    tokio::time::timeout(Duration::from_secs(180), async {
        let invitation = from_first.next_line().await.unwrap().expect("invitation");
        there
            .write_all(format!("{invitation}\n").as_bytes())
            .await
            .unwrap();
        let code = from_new.next_line().await.unwrap().expect("comparison");
        let offer = from_new.next_line().await.unwrap().expect("offer");
        here.write_all(format!("{offer}\n").as_bytes())
            .await
            .unwrap();
        let proposal = from_first
            .next_line()
            .await
            .unwrap()
            .expect("link proposal");
        for off in [-120_000, 960_000] {
            use std::io::Write;
            clock.set_off(off);
            let mut phone = desk
                .phone
                .command(
                    &desk.binary,
                    &[
                        "device",
                        "confirm",
                        "--state-dir",
                        desk.phone.state.to_str().unwrap(),
                    ],
                )
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            writeln!(phone.stdin.take().unwrap(), "{proposal}").unwrap();
            let refused = phone.wait_with_output().unwrap();
            assert!(
                !refused.status.success() && refused.stdout.is_empty(),
                "{refused:?}"
            );
            let why = String::from_utf8_lossy(&refused.stderr);
            assert!(why.contains("clock"), "{why}");
        }
        clock.set_off(0);
        let (shown, answer) = desk.phone.confirm(&desk.binary, "confirm", &proposal);
        assert!(!code.is_empty() && shown["rendered"].as_str().unwrap().contains(&code));
        here.write_all(format!("{answer}\n").as_bytes())
            .await
            .unwrap();
        loop {
            let line = from_first.next_line().await.unwrap().expect("approval");
            assert!(line.len() < 256, "terminal line length {}", line.len());
            there
                .write_all(format!("{line}\n").as_bytes())
                .await
                .unwrap();
            if !line.ends_with('\\') {
                break;
            }
        }
        assert!(first.wait().await.unwrap().success());
        let proposal = from_new.next_line().await.unwrap().expect("space proposal");
        let (_, answer) = desk.phone.confirm(&desk.binary, "confirm", &proposal);
        there
            .write_all(format!("{answer}\n").as_bytes())
            .await
            .unwrap();
        assert!(new.wait().await.unwrap().success());
    })
    .await
    .expect("guided commands");
    let (mut again, _input, mut output) = start(state.path(), "join");
    let reason = tokio::time::timeout(Duration::from_secs(10), output.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(reason.contains("rtk up"), "{reason}");
    assert!(!again.wait().await.unwrap().success());
    let laptop = Daemon::resume_binary_with_failpoints(state, desk.binary.clone(), None).await;
    let up = own_devices::done(&laptop, &["up"]).await;
    assert_eq!(up["principal"], json!(desk.up.principal));
    assert_eq!(up["solo"]["space"], json!(desk.up.solo.space));
    let spaces = own_devices::done(&laptop, &["space", "list"]).await;
    assert_eq!(spaces["items"].as_array().unwrap().len(), 1, "{spaces}");
    drop(laptop);
    desk.stop().await;
}

/// A removal from the desk's solo while the laptop was off does not revoke
/// the laptop. It still needs cursor replay to learn which solo it can use.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_laptop_removed_from_a_shared_solo_attaches_and_uses_its_own() {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut desk = secret::Fixture::of_person(common::Backend::Sqlite, &canary).await;
    let mut laptop =
        Daemon::resume_binary_with_failpoints(laptop_state(&desk), desk.binary.clone(), None).await;
    joins(&desk, &mut laptop).await;
    let up = ["up", "--broker", &desk.remote];
    let before = own_devices::done(&laptop, &up).await;
    let shared = desk.up.solo.space;
    assert_eq!(before["solo"]["space"], json!(shared));
    let device = serde_json::from_value(before["device"].clone()).unwrap();
    drop(laptop.process.take());
    let (runtime, client) = desk.offline().await;
    let remove = runtime
        .endpoint()
        .remove_device(shared, device)
        .await
        .unwrap();
    client.wait_accepted(remove, WAIT).await.unwrap();
    desk.online(runtime, client).await;

    let after = restarted(&desk, &mut laptop).await;
    let ask = json!({"space":shared}).to_string();
    eventually("the shared solo removal", async || {
        let view = rtk(&laptop, &["space", "get", "--args", &ask]).await;
        if view["result"]["removed"] == true {
            Ok(())
        } else {
            Err(view)
        }
    })
    .await;
    let solo = after["solo"]["space"].as_str().unwrap();
    assert_ne!(json!(solo), json!(shared));
    let note = "a note after removal";
    let sent = rtk(&laptop, &["send", "--space", solo, "--text", note]).await;
    assert!(
        sent["status"] == "completed" || sent["outcome"] == "durably-queued",
        "{sent}"
    );
    received(&laptop, solo.parse().unwrap(), note).await;
    drop(laptop);
    desk.stop().await;
}

/// A tool is at work when the laptop's clock goes wrong (§3.9), after it used the credential. If it
/// asks for another use, the person learns that this one was refused, also when the tool prints
/// nothing. If it only prints, its output is withheld, and nobody reads that the use was refused: a
/// second run would be a second use (§10.2).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tool_whose_clock_goes_wrong_after_a_use_ends_as_what_it_did_last() {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut desk = secret::Fixture::of_person(common::Backend::Sqlite, &canary).await;
    let origin = desk.api.origin();
    let state = laptop_state(&desk);
    let clock = moved_clock::MovedClock::new();
    let binary = under(&clock, state.path(), &desk.binary);
    let mut laptop = Daemon::resume_binary_with_failpoints(state, binary, None).await;
    joins(&desk, &mut laptop).await;
    let slices = json!([{ "recipient": desk.up.principal, "size": 3 }]);
    let budget = json!({ "mode": "partitioned", "uses": 3, "slices": slices });
    let (handle, _) = puts_on_the_laptop(&desk, &laptop, canary.value(), |metadata| {
        metadata["policy"]["budget"] = budget.clone();
    })
    .await;

    let silent = format!("exec >/dev/null 2>&1; {USE}; sleep 12; {USE}");
    let prints = format!("{USE}; sleep 12; echo printed");
    // The last jump passes the end of the run's session, whose own timer goes on.
    let ends = [
        (
            silent.clone(),
            -120_000,
            "policy-input-stale",
            "earlier use",
        ),
        (prints, -120_000, "outcome-unknown", "was used"),
        (silent, 1_200_000, "policy-input-stale", "earlier use"),
    ];
    for (used, (script, off, outcome, said)) in ends.into_iter().enumerate() {
        clock.set_off(0);
        let goes_wrong = async {
            while desk.api.authorized() <= used {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            // The use that is under way is recorded first.
            tokio::time::sleep(Duration::from_secs(6)).await;
            clock.set_off(off);
        };
        let ran = tokio::time::timeout(WAIT, async {
            tokio::join!(runs(&laptop, handle, &origin, &script), goes_wrong).0
        });
        let ran = ran
            .await
            .unwrap_or_else(|_| panic!("run {used}: {} uses", desk.api.authorized()));
        assert_eq!(desk.api.authorized(), used + 1, "{ran}");
        assert_eq!(ran["outcome"], outcome, "{ran}");
        let why = ran["reason"].as_str().unwrap();
        for part in [said, "again", "clocks"] {
            assert!(why.contains(part), "{part}: {why}");
        }
        assert!(!ran.to_string().contains("printed"), "{ran}");
    }
    drop(laptop);
    desk.stop().await;
}

/// §4.7. The owner revokes only the laptop. A credential sealed to it earlier and successfully
/// used there must stop working even though the owner never revokes the credential itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoking_a_device_stops_use_of_its_existing_envelope() {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut desk = secret::Fixture::of_person(common::Backend::Sqlite, &canary).await;
    let mut laptop =
        Daemon::resume_binary_with_failpoints(laptop_state(&desk), desk.binary.clone(), None).await;
    joins(&desk, &mut laptop).await;
    let up = ["up", "--broker", &desk.remote];
    let device = own_devices::done(&laptop, &up).await["device"].clone();
    let origin = desk.api.origin();
    let (handle, _) = puts_on_the_laptop(&desk, &laptop, canary.value(), |_| {}).await;
    let used = uses(&laptop, handle, &origin).await;
    assert_eq!(used["result"]["exit"], 0, "{used}");
    assert_eq!(desk.api.authorized(), 1);
    let args = json!({"device":device}).to_string();
    let revoke = ["device", "revoke", "--args", &args];
    let decision = rtk(&desk.daemon, &revoke).await;
    if decision["outcome"] == "ceremony-required" {
        own_devices::confirmed(&desk, &desk.daemon, &decision["proposal_id"]).await;
        own_devices::completes("the device revocation", &desk.daemon, &revoke).await;
    } else {
        assert_eq!(decision["status"], "completed", "{decision}");
    }
    for restart in [false, true] {
        if restart {
            laptop.restart().await;
            let refused = rtk(&laptop, &up).await;
            assert_ne!(refused["status"], "completed", "{refused}");
        }
        let denied = uses(&laptop, handle, &origin).await;
        assert!(denied["outcome"].is_string(), "{denied}");
        assert_ne!(denied["result"]["exit"], 0, "{denied}");
        assert_eq!(
            desk.api.authorized(),
            1,
            "no authorized call after device removal"
        );
    }
    drop(laptop);
    desk.stop().await;
}
