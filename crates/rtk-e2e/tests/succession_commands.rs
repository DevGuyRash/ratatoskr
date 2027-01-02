//! People move a direct conversation or a group after losing their broker (PRD §18.4, §19, C3).
#![cfg(target_os = "linux")]
#[path = "support/agreed_opening.rs"]
mod agreed_opening;
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "support/deployments.rs"]
mod deployments;
#[path = "support/dropbox.rs"]
mod dropbox;
#[allow(dead_code)] // The fixture of the journal suite; the replacements here need part of it.
#[path = "support/object_journals.rs"]
mod journals;
#[path = "../../rtk-broker/tests/support/live_links.rs"]
mod live_links;
#[path = "support/lost_stores.rs"]
mod lost_stores;
#[path = "support/provisioned.rs"]
mod provisioned;
#[path = "support/replacement.rs"]
mod replacement;
#[path = "support/secret_box.rs"]
mod secret_box;
#[path = "support/succession_signer.rs"]
mod succession_signer;
mod support;

use common::{Backend, Env};
#[path = "support/succession.rs"]
mod succession;
use rtk_api::ops;
use serde_json::{Value, json};
use std::{fs, time::Duration};
use succession::{
    approve, done, group, join_group, recovery_step, replacement_config, separated, until, up,
};
use support::{Daemon, Process, completed};

use succession::receives;

const SIX_MINUTES: u64 = 6 * 60 * 1000;

async fn expired_before_retirement(
    organizer: &Daemon,
    next: &Value,
    config: &str,
    file: &std::path::Path,
) {
    let binary = tokio::task::spawn_blocking(|| {
        rtk_testkit::bin_path_with_features("rtk-cli", "rtk", &["test-clock"])
    })
    .await
    .unwrap();
    let signed = recovery_step(organizer, json!({"step":"opening","space":next})).await;
    assert_eq!(signed["result"]["space"], *next, "{signed}");
    fs::write(file, json!({"reply":signed}).to_string()).unwrap();
    let output = tokio::process::Command::new(binary)
        .env_clear()
        .env("RTK_TEST_ELAPSED_MS", SIX_MINUTES.to_string())
        .args([
            "--json",
            "operator",
            "succession",
            "--config",
            config,
            "--open",
        ])
        .arg(file)
        .output()
        .await
        .unwrap();
    let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(reply["reply"]["outcome"], "policy-input-stale", "{reply}");
    assert!(
        reply["reply"]["reason"]
            .as_str()
            .unwrap()
            .contains("before retirement")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_people_replace_a_dead_server_and_a_closed_daemon_catches_up() {
    journey(Env::new(Backend::Sqlite).await.unwrap(), false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retiring_and_installing_the_same_appointment_are_exclusive() {
    journey(Env::new(Backend::Sqlite).await.unwrap(), true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_closed_daemon_catches_up_after_server_loss() {
    if let Some(env) = Env::new(Backend::Postgres).await {
        journey(env, false).await;
    }
}

async fn notify_preview(
    person: &Daemon,
    home: rtk_types::SpaceId,
    moved: rtk_types::SpaceId,
    cached: bool,
) {
    use rtk_api::dto::{
        DigestCadence, DigestChoice, NotifyAddRequest, NotifySpace, Platform, PreflightAction,
        PreflightRequest,
    };
    for pair in [[home, moved], [moved, home]] {
        let notify = NotifyAddRequest {
            platform: Platform::Email,
            destinations: pair
                .into_iter()
                .map(|space| NotifySpace {
                    space,
                    space_alias: if space == home {
                        "notebook"
                    } else {
                        "conversation"
                    }
                    .into(),
                })
                .collect(),
            mentions: true,
            replies: false,
            sender_alias: false,
            choice: DigestChoice::EveryMessage,
            cadence: DigestCadence::Immediate,
            credential: Some(rtk_types::SecretHandleId::from_bytes([93; 16])),
            target: "owner@example.test".into(),
        };
        let preview = completed(
            person
                .call::<ops::Preflight>(&PreflightRequest {
                    action: PreflightAction::Notify(notify),
                    cached_only: false,
                })
                .await,
        );
        assert_eq!(preview.cached_only, cached);
        for space in pair {
            assert_eq!(
                preview
                    .unknown
                    .contains(&format!("notify policy refresh for {space:?}")),
                cached
            );
        }
    }
}

// Let the recipient publish its introduction card, then answer in its
// own airlock. An invitation still waiting is never sent a second time.
async fn direct(
    a: &Daemon,
    b: &Daemon,
    owner: &rtk_api::dto::UpResult,
    other: &rtk_api::dto::UpResult,
    key: &rtk_crypto::SigningKey,
) -> Value {
    let peer = other.principal.to_string();
    let mut retry = false;
    let mut accepted = false;
    tokio::time::timeout(Duration::from_secs(220), async {
        loop {
            let mut args = vec!["dm", peer.as_str()];
            if retry {
                args.push("--new");
            }
            let (_, asked) = a.cli(&args, None).await;
            if asked["reply"]["status"] == "completed" {
                return asked["reply"]["result"].clone();
            }
            retry = asked["reply"]["outcome"] == "not-found";
            if !retry {
                assert_eq!(asked["reply"]["outcome"], "ceremony-required", "{asked}");
                let airlock = done(b, &["airlock", "list"]).await;
                let held = &airlock["held"][0];
                if !held.is_null() && !accepted {
                    assert_eq!(held["sender"], json!(owner.principal));
                    assert_eq!(held["direct"], true);
                    let proposal = serde_json::from_value(held["proposal"].clone()).unwrap();
                    let (_, _, yes) = provisioned::confirmed(b, key, other.device, proposal).await;
                    let confirm = rtk_api::dto::ConfirmRequest {
                        proposal,
                        confirmation: Some(yes),
                        secret_grants: vec![],
                    };
                    let (_, answer) = b
                        .cli(
                            &[
                                "confirm",
                                "--args",
                                &serde_json::to_string(&confirm).unwrap(),
                            ],
                            None,
                        )
                        .await;
                    assert!(
                        answer["reply"]["status"] == "completed"
                            || answer["reply"]["outcome"] == "durably-queued",
                        "{answer}"
                    );
                    accepted = true;
                }
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    })
    .await
    .expect("direct introduction after publication and acceptance")
}

// Give the test replacement its own fixture identity, so we can present
// a second statement signed by that same server after a simulated restore.
fn test_replacement(state: &std::path::Path) -> rtk_crypto::SigningKey {
    use std::io::Write;
    let dir = state.join("sequencer-2");
    fs::create_dir_all(&dir).unwrap();
    let seed = zeroize::Zeroizing::new([81u8; 32]);
    rtk_crypto::private_fs::create(dir.join("broker.seed"))
        .unwrap()
        .write_all(&seed[..])
        .unwrap();
    succession_signer::signer(&seed)
}

async fn check_installation_conflict(
    person: &mut Daemon,
    space: &str,
    proof: rtk_broker::succession::Installed,
    key: &rtk_crypto::SigningKey,
) {
    let source = proof.0.space;
    let signed = rtk_proto::Signed::sign(proof, key).unwrap();
    let proof = data_encoding::BASE64.encode(&rtk_codec::to_vec(&signed).unwrap());
    let rejected = recovery_step(
        person,
        json!({"step":"decision","space":source,"proof":proof}),
    )
    .await;
    assert_eq!(rejected["outcome"], "fenced", "{rejected}");
    person.restart().await;
    let status = done(person, &["space", "recovery", space]).await;
    assert_eq!(
        status["contradiction"]["fault"]["party"], "broker",
        "{status}"
    );
    assert_eq!(
        status["contradiction"]["fault"]["broker"],
        data_encoding::HEXLOWER
            .encode(rtk_proto::BrokerId::from_key(&key.verifying_key()).as_bytes()),
        "{status}"
    );
    let stopped = recovery_step(person, json!({"step":"propose","space":space,"members":[]})).await;
    assert_eq!(stopped["outcome"], "fenced", "{stopped}");
}

async fn journey(env: Env, race: bool) {
    let (mut people, mut old, remote) = provisioned::direct_pair(&env).await;
    let mut b = people.pop().unwrap();
    let mut a = people.pop().unwrap();
    let ka = provisioned::device_key(&mut a).await;
    let kb = provisioned::device_key(&mut b).await;
    let outsider = provisioned::outside_service(&mut b).await;
    let (owner, other) = (up(&a, &remote).await, up(&b, &remote).await);
    let (_, unsupported) = a
        .cli(
            &["space", "successors", &owner.solo.space.to_string()],
            None,
        )
        .await;
    assert_eq!(unsupported["reply"]["outcome"], "capability-absent");
    assert!(
        unsupported["reply"]["reason"]
            .as_str()
            .unwrap()
            .contains("private notebook")
    );
    let chat = direct(&a, &b, &owner, &other, &kb).await;
    let space = chat["space"].as_str().unwrap();
    let list = ["space", "successors", space];
    until("the peer joined the direct conversation", async || {
        b.cli(&list, None).await.1["reply"]["result"]["space"] == space
    })
    .await;
    let (state, replacement, address) = replacement_config(&env, &remote);
    let writer = test_replacement(&state);
    let peer = replacement::member(&b, kb.clone());
    let other_key = replacement::new_key(&peer, peer.device);
    let addr = address.parse().unwrap();
    common::Client::connect(addr, &env.ca, &outsider)
        .await
        .close()
        .await;
    replacement::not_admitted(&env, addr, &other_key).await;
    let config = replacement.to_str().unwrap();
    let operator = ["operator", "succession", "--config", config];
    let (_, key) = a.cli(&operator, None).await;
    let id = key["broker"].as_str().unwrap();
    let name = ["space", "successors", space, "--name", id];
    assert_eq!(
        b.cli(&name, None).await.1["reply"]["outcome"],
        "policy-denied"
    );
    let named = done(&a, &name).await;
    assert_eq!(named["successors"][0]["broker"], id);
    assert_eq!(named["successors"][0]["can_take_over"], false);
    until("the peer holds the sealed plan", async || {
        b.cli(&list, None).await.1["reply"]["result"]["successors"][0]["broker"] == id
    })
    .await;
    let data = data_encoding::BASE64.encode(b"survives the loss");
    let send = serde_json::json!({
        "space":space,"text":"before","idempotency_key":rtk_types::RequestId::from_bytes([54;16]),
        "attachments":[{"name":"before.txt","media_type":"text/plain","source":{"kind":"inline","data":data}}]
    });
    let sent = done(&a, &["send", "--args", &send.to_string()]).await;
    receives(&b, "before").await;
    done(&b, &["send", "--space", space, "--text", "agreed"]).await;
    receives(&a, "agreed").await;
    notify_preview(&a, owner.solo.space, space.parse().unwrap(), false).await;
    // Wait for the signed collector, then lose the process and its signing key.
    support::wait_for_audit(&state, space.parse().unwrap()).await;
    old.signal(nix::sys::signal::Signal::SIGKILL);
    assert!(!old.wait().await.success());
    drop(old);
    fs::remove_file(state.join("broker.seed")).unwrap();
    // No home server can answer this device's startup query. It may give a
    // separated ballot, but may not resume ordinary work on that basis.
    b.restart().await;
    let inspect = [
        "operator",
        "succession",
        "--config",
        config,
        "--space",
        space,
    ];
    let feed = state.join("member-feed.key");
    let saved = state.join("member-feed.missing");
    fs::rename(&feed, &saved).unwrap();
    let (_, missing) = a.cli(&inspect, None).await;
    assert!(missing.to_string().contains("member-feed.key"), "{missing}");
    fs::rename(&saved, &feed).unwrap();
    let audit = state.join("audit.db");
    let away = state.join("audit.missing");
    fs::rename(&audit, &away).unwrap();
    let (_, refusal) = a.cli(&inspect, None).await;
    assert!(
        refusal["reply"]["reason"]
            .as_str()
            .unwrap()
            .contains("audit.db"),
        "{refusal}"
    );
    fs::rename(&away, &audit).unwrap();
    let (_, offer) = a.cli(&inspect, None).await;
    assert_eq!(offer["broker"], id, "{offer}");
    // The old key is gone, so the one file here will not open. The voters hear it first.
    assert_eq!(offer["files"], json!({"withheld":1,"missing":0}), "{offer}");
    let file = env.path("offer.json");
    fs::write(&file, serde_json::to_vec(&offer).unwrap()).unwrap();
    let file = file.to_str().unwrap();
    let left = approve(&a, &ka, owner.device, space, file, &offer).await;
    let right = approve(&b, &kb, other.device, space, file, &offer).await;
    drop(b.process.take());
    let (first, second) = (env.path("first.json"), env.path("second.json"));
    fs::write(&first, serde_json::to_vec(&left).unwrap()).unwrap();
    fs::write(&second, serde_json::to_vec(&right).unwrap()).unwrap();
    let (first, second) = (first.to_str().unwrap(), second.to_str().unwrap());
    let ready = done(
        &a,
        &[
            "space",
            "successors",
            space,
            "--offer",
            file,
            "--vote",
            second,
        ],
    )
    .await;
    assert_eq!(ready["successors"][0]["can_take_over"], true, "{ready}");
    let install = |other| {
        [
            "operator",
            "succession",
            "--config",
            config,
            "--vote",
            first,
            "--vote",
            other,
        ]
    };
    assert_eq!(
        a.cli(&install(first), None).await.1["reply"]["outcome"],
        "policy-denied"
    );
    if race {
        let request = recovery_step(&a, json!({"step":"retire-vote","space":space})).await;
        assert_eq!(request["status"], "completed", "{request}");
        let path = env.path("retirement.json");
        fs::write(&path, json!({"reply":request}).to_string()).unwrap();
        let retire = [
            "operator",
            "succession",
            "--config",
            config,
            "--retire",
            path.to_str().unwrap(),
        ];
        let apply = install(second);
        let ((_, retired), (_, installed)) =
            tokio::join!(a.cli(&retire, None), a.cli(&apply, None));
        let began = installed["installed"] == true;
        assert_ne!(
            began,
            retired["retirement"].is_string(),
            "{retired} {installed}"
        );
        // Each command reopens the original stores in a separate process.
        let (_, again) = a.cli(&retire, None).await;
        let (_, retried) = a.cli(&apply, None).await;
        assert_eq!(retried["installed"] == true, began, "{retried}");
        if began {
            assert_eq!(again["reply"]["outcome"], "fenced", "{again}");
        } else {
            assert_eq!(retired["retirement"], again["retirement"], "{again}");
            assert_eq!(retried["reply"]["outcome"], "fenced", "{retried}");
        }
        return;
    }
    let (_, installed) = a.cli(&install(second), None).await;
    assert_eq!(installed["installed"], true, "{installed}");
    let (new, addr, mode) = Process::broker(&replacement, &env.path("captures"), None, false).await;
    assert_eq!(mode, "Serving");
    assert_eq!(addr.to_string(), address);
    until("creator follows the installed server", async || {
        a.cli(&list, None).await.1["reply"]["result"]["current"] == id
    })
    .await;
    succession::send_once(&a, space, "while closed").await;
    b.restart().await;
    receives(&b, "while closed").await;
    assert_eq!(done(&b, &list).await["current"], id);
    let read = serde_json::json!({"message":sent["message"],"index":0,"offset":0,"length":17});
    // The old server's key is gone, and with it the record of which message opens this file.
    let (_, fetched) = b
        .cli(&["attachment", "read", "--args", &read.to_string()], None)
        .await;
    assert_eq!(fetched["reply"]["outcome"], "not-found", "{fetched}");
    assert!(
        fetched["reply"]["reason"]
            .as_str()
            .unwrap()
            .contains("share it again"),
        "{fetched}"
    );
    for person in [&a, &b] {
        let lost = &done(person, &["space", "recovery", space]).await["lost_files"];
        assert_eq!(lost["withheld"], 1, "{lost}");
        assert_eq!(lost["missing"], 0, "{lost}");
    }
    succession::send_once(&b, space, "back").await;
    receives(&a, "back").await;
    // Stop cleanly with a live replacement session, then use it again
    // before the server itself restarts.
    let process = b.process.as_mut().unwrap();
    process.signal(nix::sys::signal::Signal::SIGTERM);
    assert!(process.wait().await.success());
    b.restart().await;
    succession::send_once(&a, space, "after daemon restart").await;
    receives(&b, "after daemon restart").await;
    drop(new);
    let (new, _, mode) = Process::broker(&replacement, &env.path("captures"), None, false).await;
    assert_eq!(mode, "Serving");
    succession::send_once(&a, space, "after restart").await;
    receives(&b, "after restart").await;
    // Even the daemon that restarted without a home session can fetch
    // the successor's own statement, verified against its installed key.
    let args = json!({"space":space}).to_string();
    let inventory = done(&b, &["space", "inventory", "--args", &args]).await;
    let statements = inventory["operator_statements"].as_array().unwrap();
    let shown = statements
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        shown.contains("Replacement Operator operator statement"),
        "{shown}"
    );
    assert!(shown.contains("Appointed sequencer"), "{shown}");
    assert!(shown.contains("is retired from this space"), "{shown}");
    assert!(
        !shown
            .lines()
            .any(|line| line.starts_with("Your home broker")
                && line.contains("/v1/operator-statement")),
        "{shown}"
    );
    assert!(
        shown.contains(&format!("https://{address}/v1/operator-statement")),
        "{shown}"
    );
    assert!(!shown.contains("Another organization's broker"), "{shown}");
    let action = json!({"operation":"message.send","arguments":{
        "space":space,"text":"preview","idempotency_key":rtk_types::RequestId::from_bytes([55;16])
    }});
    let preflight = json!({"action":action,"cached_only":false}).to_string();
    let preview = done(&a, &["preflight", "--args", &preflight]).await;
    assert_eq!(preview["cached_only"], false, "{preview}");
    // Neither ordering may send the other destination to the first
    // broker. Home is gone, so only a cached combined preview is possible.
    notify_preview(&a, owner.solo.space, space.parse().unwrap(), true).await;
    let trace =
        json!({"target":{"kind":"message","id":sent["message"]},"diagram":false}).to_string();
    let explained = done(&b, &["explain", "--args", &trace]).await;
    assert!(
        !explained["authority"].as_array().unwrap().is_empty(),
        "{explained}"
    );
    assert!(
        !explained["unknown"]
            .to_string()
            .contains("evidence journal"),
        "{explained}"
    );

    let inbox = done(&a, &["inbox"]).await;
    let reply = inbox["messages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["text"] == "back")
        .unwrap();
    let submit = json!({
        "space":space,"thread":reply["thread"],"request":rtk_types::RequestId::from_bytes([57;16]),
        "operation":"send","args":{"text":"please check the log"},
        "deadline":rtk_env::Clock::now(&rtk_env::SystemClock).as_millis()+3_600_000,
        "wake":"none","targets":[],"idempotency_key":rtk_types::RequestId::from_bytes([58;16])
    })
    .to_string();
    let request = done(&a, &["request", "submit", "--args", &submit]).await;
    let trace =
        json!({"target":{"kind":"request","id":request["request"]},"diagram":false}).to_string();
    // The local request can be visible while the authenticated session
    // is reconnecting. Wait for both independent journal reads to finish.
    until("the explanation includes both journals", async || {
        let explained = done(&a, &["explain", "--args", &trace]).await;
        let missing = explained["unknown"].to_string();
        !missing.contains("current attempt and outcome journal")
            && !missing.contains("authority journal positions")
            && explained["authority"].is_array()
    })
    .await;
    // Force-close reads the journal before it checks the invoking member's
    // authority. Neither voter gains administrative rights from succession.
    let close = json!({"space":space,"request":request["request"]}).to_string();
    let (_, refused) = a
        .cli(&["request", "force-close", "--args", &close], None)
        .await;
    assert_eq!(refused["reply"]["outcome"], "policy-denied", "{refused}");
    // Starting the requester's own step refreshes authority before the
    // sequenced transition. Observe the applied workflow, not just the reply.
    use rtk_api::dto::{ClaimRequest, CoordinationGetRequest, CoordinationRequest, Rce};
    use rtk_delivery::{CoordinationCommand, CoordinationView, WorkflowStep, WorkflowStepState};
    let id = rtk_types::RequestId::from_bytes([57; 16]);
    let workflow = rtk_types::RequestId::from_bytes([59; 16]);
    let space_id: rtk_types::SpaceId = space.parse().unwrap();
    let command = |value: CoordinationCommand| CoordinationRequest {
        space: space_id,
        command: Rce::new(&value).unwrap(),
    };
    completed(
        a.call::<ops::CoordinationApply>(&command(CoordinationCommand::CreateWorkflow {
            workflow,
            steps: vec![WorkflowStep {
                request: id,
                effect_class: rtk_types::EffectClass::E1,
                compensation: None,
                dependencies: Default::default(),
            }],
        }))
        .await,
    );
    completed(
        a.call::<ops::Claim>(&ClaimRequest {
            space: space_id,
            request: id,
            generation: Some(rtk_types::Generation(1)),
            lease: rtk_sdk::CLAIM_LEASE,
        })
        .await,
    );
    completed(
        a.call::<ops::CoordinationApply>(&command(CoordinationCommand::BeginStep {
            workflow,
            request: id,
            generation: rtk_types::Generation(1),
            resume: false,
        }))
        .await,
    );
    let view: CoordinationView = completed(
        a.call::<ops::CoordinationGet>(&CoordinationGetRequest {
            space: space_id,
            id: workflow,
        })
        .await,
    )
    .decode()
    .unwrap();
    let CoordinationView::Workflow(state_after) = view else {
        panic!("expected a workflow")
    };
    assert_eq!(state_after.state(id), Some(WorkflowStepState::Executing));
    let burn = json!({"message":sent["message"]}).to_string();
    done(&a, &["burn", "--args", &burn]).await;
    assert!(!state.join("broker.seed").exists());
    let saved = recovery_step(&b, json!({"step":"decision","space":space})).await;
    let bytes = data_encoding::BASE64
        .decode(
            saved["result"]["handovers"][0]["text"]
                .as_str()
                .unwrap()
                .as_bytes(),
        )
        .unwrap();
    let signed: rtk_proto::Signed<rtk_broker::succession::Installed> =
        rtk_codec::from_slice(&bytes).unwrap();
    let mut proof = signed.verify(&writer.verifying_key()).unwrap().clone();
    proof.0.anchor.hash[0] ^= 1;
    check_installation_conflict(&mut b, space, proof, &writer).await;
    drop(a.process.take());
    drop(b.process.take());
    let creator = replacement::member(&a, ka);
    replacement::restart_checks(
        &env,
        new,
        &replacement,
        addr,
        space_id,
        [&creator, &peer],
        &outsider,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_of_three_administrators_appoint_and_an_ordinary_member_follows() {
    group_journey(Env::new(Backend::Sqlite).await.unwrap()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_group_member_follows_and_writes() {
    if let Some(env) = Env::new(Backend::Postgres).await {
        group_journey(env).await;
    }
}

async fn group_journey(env: Env) {
    use rtk_api::dto::AuthorityRequest;
    let (people, mut old, remote) =
        provisioned::moderated_team(&env, &["", "", "", "", ""], 0).await;
    let [mut a, mut b, mut c, mut d, former]: [Daemon; 5] =
        people.try_into().unwrap_or_else(|_| panic!("five people"));
    let ka = provisioned::device_key(&mut a).await;
    let kb = provisioned::device_key(&mut b).await;
    let kc = provisioned::device_key(&mut c).await;
    let kd = provisioned::device_key(&mut d).await;
    let owner = up(&a, &remote).await;
    let deputy = up(&b, &remote).await;
    let absent = up(&c, &remote).await;
    let ordinary = up(&d, &remote).await;
    let departed = up(&former, &remote).await;
    let group = group(&a).await;
    let name = group.to_string();
    let space = name.as_str();
    for member in [&b, &c, &d, &former] {
        join_group(&a, member, group).await;
    }
    let role = json!({
        "space": group, "role":"deputies", "if_generation":0, "rights":["space:admin"],
        "constraints":[], "holders":[deputy.principal,absent.principal], "parents":[],
        "expires":null, "reason":"administer the team",
    })
    .to_string();
    let (_, reply) = a.cli(&["role", "create", "--args", &role], None).await;
    assert_eq!(reply["reply"]["outcome"], "durably-queued", "{reply}");
    for principal in [deputy.principal, absent.principal] {
        let query = AuthorityRequest {
            space: group,
            principal,
            operation: None,
            thread: None,
        };
        until("the administrator is known", async || {
            completed(a.call::<ops::AuthorityGet>(&query).await)
                .rights
                .iter()
                .any(|r| r.as_str() == "space:admin")
        })
        .await;
    }
    let (state, replacement, _) = replacement_config(&env, &remote);
    let config = replacement.to_str().unwrap();
    let (_, key) = a
        .cli(&["operator", "succession", "--config", config], None)
        .await;
    let id = key["broker"].as_str().unwrap();
    let third = env.path("alternate.toml");
    fs::write(
        &third,
        fs::read_to_string(config)
            .unwrap()
            .replace("successor = 2", "successor = 3"),
    )
    .unwrap();
    let alternate = third.to_str().unwrap();
    let (_, candidate) = a
        .cli(&["operator", "succession", "--config", alternate], None)
        .await;
    let other = candidate["broker"].as_str().unwrap();
    assert_ne!(id, other);
    for invalid in ["1", "4"] {
        let (_, denied) = a
            .cli(
                &[
                    "space",
                    "successors",
                    space,
                    "--name",
                    id,
                    "--quorum",
                    invalid,
                ],
                None,
            )
            .await;
        assert_ne!(denied["reply"]["status"], "completed", "{denied}");
    }
    let plan = done(
        &a,
        &[
            "space",
            "successors",
            space,
            "--name",
            id,
            "--name",
            other,
            "--quorum",
            "2",
        ],
    )
    .await;
    assert!(
        plan["guidance"].as_str().unwrap().contains("2 of the 3"),
        "{plan}"
    );
    assert!(plan["guidance"].as_str().unwrap().contains("pages"));
    // A departure after publication changes the MLS epoch, not the electorate.
    // Both voters must know the removal before they lose the old server.
    let still_inside = async |member: &Daemon| {
        let question = rtk_api::dto::SecurityQuestion::Readers { space: group };
        let answer = completed(member.call::<ops::SecurityAnswer>(&question).await);
        let rtk_labels::TypedAnswer::Confidentiality(read) = answer.answer() else {
            panic!("readers of the group");
        };
        read.roster.iter().any(|m| m.device == departed.device)
    };
    until("both voters see the fifth member", async || {
        still_inside(&a).await && still_inside(&b).await
    })
    .await;
    let (_, left) = former.cli(&["space", "leave", space], None).await;
    assert_eq!(left["reply"]["outcome"], "leave-pending", "{left}");
    until("both voters see the departure", async || {
        !still_inside(&a).await && !still_inside(&b).await
    })
    .await;
    // Give an outside poster just the original box and its creator's
    // certificate. Neither the poster nor the URL changes during succession.
    let certificate = dropbox::creator(&a, &owner).await;
    let args = serde_json::to_string(&dropbox::plain_box(group)).unwrap();
    let mut created = Value::Null;
    until("the creator has caught up with the departure", async || {
        let (_, reply) = a.cli(&["link", "create", "--args", &args], None).await;
        if reply["reply"]["outcome"] == "policy-input-stale" {
            return false;
        }
        assert_eq!(reply["reply"]["status"], "completed", "{reply}");
        created = reply["reply"]["result"].clone();
        true
    })
    .await;
    let secret_url = secret_box::create(group, &a, owner.principal, 1).await;
    let url = created["share_url"].as_str().unwrap();
    let link = serde_json::from_value(created["link"].clone()).unwrap();
    let opened = rtk_links::urls::OpenUrl::parse(url).unwrap();
    let poster = support::local_https(
        env.ca.cert_der().to_vec(),
        opened.fragment.origin().as_str(),
    );
    // The deputy receives reports. One is sent before the loss and read only after it.
    let expires = rtk_env::Clock::now(&rtk_env::SystemClock)
        .saturating_add(rtk_types::DurationMs::from_days(30));
    let offer = json!({
        "space":group, "retention":rtk_types::DurationMs::from_days(7), "expires":expires,
        "onward_policy":"nobody else"
    })
    .to_string();
    let (_, offered) = b.cli(&["report", "offer", "--args", &offer], None).await;
    assert_eq!(offered["reply"]["outcome"], "durably-queued", "{offered}");
    let declare = json!({"space":group,"moderator":deputy.principal}).to_string();
    until("the deputy's offer arrives", async || {
        let (_, reply) = a
            .cli(&["report", "declare", "--args", &declare], None)
            .await;
        reply["reply"]["outcome"] == "durably-queued"
    })
    .await;
    let asked = json!({"space":group}).to_string();
    until("the member knows who receives reports", async || {
        done(&d, &["report", "recipients", "--args", &asked]).await["moderator"]["principal"]
            == json!(deputy.principal)
    })
    .await;
    succession::send_once(&a, space, "a remark to report").await;
    receives(&d, "a remark to report").await;
    let remark = dropbox::search(&d, group, "a remark to report").await[0].message;
    let report = json!({
        "messages":[remark], "context":[], "moderator":deputy.principal, "reason":"see for yourself"
    })
    .to_string();
    let reported = done(&d, &["report", "--args", &report]).await["message"].clone();
    let listed = json!({"space":group,"limit":8}).to_string();
    until("the deputy has the report", async || {
        done(&b, &["report", "list", "--args", &listed]).await["items"][0]["report"] == reported
    })
    .await;
    succession::send_once(&a, space, "before loss").await;
    for member in [&b, &c, &d] {
        receives(member, "before loss").await;
    }
    let after = dropbox::search(&d, group, "before loss").await[0]
        .message
        .seq
        .0
        .to_string();
    drop(c.process.take());
    drop(d.process.take());
    // The returning member must hold both the encrypted tail and the
    // original notices. Import cannot resume its ratchet on its own.
    succession::send_once(&a, space, "while offline").await;
    receives(&b, "while offline").await;
    // Repeating Disable waits for B to apply that generation.
    use rtk_delivery::FloorAction::{Disable, Enable};
    for (member, action) in [(&a, Enable), (&a, Disable), (&b, Disable)] {
        completed(
            member
                .call::<ops::Floor>(&rtk_api::dto::FloorRequest {
                    space: group,
                    action: rtk_api::dto::Rce::new(&action).unwrap(),
                })
                .await,
        );
    }
    // Read the authority feeds through both floor changes before
    // exporting a bundle. A stale bundle can carry no policy notices.
    a.restart().await;
    assert_eq!(up(&a, &remote).await.device, owner.device);
    support::wait_for_audit(&state, group).await;
    old.signal(nix::sys::signal::Signal::SIGKILL);
    assert!(!old.wait().await.success());
    drop(old);
    fs::remove_file(state.join("broker.seed")).unwrap();
    let (_, offer) = a
        .cli(
            &[
                "operator",
                "succession",
                "--config",
                config,
                "--space",
                space,
                "--voter",
                &owner.principal.to_string(),
                "--voter",
                &deputy.principal.to_string(),
            ],
            None,
        )
        .await;
    assert_eq!(offer["broker"], id, "{offer}");
    let path = env.path("group-offer.json");
    fs::write(&path, serde_json::to_vec(&offer).unwrap()).unwrap();
    let file = path.to_str().unwrap();
    c.restart().await;
    d.restart().await;
    // Even a published administrator cannot vote on an incomplete history.
    let (_, stale) = c
        .cli(
            &["space", "approve-successor", space, "--offer", file],
            None,
        )
        .await;
    assert_eq!(stale["reply"]["outcome"], "fenced", "{stale}");
    assert!(stale["reply"]["proposal_id"].is_null());
    assert!(done(&c, &["space", "successors", space]).await["vote"].is_null());
    let (_, denied) = d
        .cli(
            &["space", "approve-successor", space, "--offer", file],
            None,
        )
        .await;
    assert_eq!(denied["reply"]["outcome"], "policy-denied", "{denied}");
    let first = env.path("one.json");
    let second = env.path("two.json");
    fs::write(
        &first,
        serde_json::to_vec(&approve(&a, &ka, owner.device, space, file, &offer).await).unwrap(),
    )
    .unwrap();
    let one = first.to_str().unwrap();
    let two = second.to_str().unwrap();
    let (_, short) = a
        .cli(
            &["operator", "succession", "--config", config, "--vote", one],
            None,
        )
        .await;
    assert_eq!(short["reply"]["outcome"], "policy-denied", "{short}");
    fs::write(
        &second,
        serde_json::to_vec(&approve(&b, &kb, deputy.device, space, file, &offer).await).unwrap(),
    )
    .unwrap();

    // The intersection of two possible majorities cannot sign for the
    // other server without a receipt for the earlier decision.
    let (_, rival) = a
        .cli(
            &[
                "operator",
                "succession",
                "--config",
                alternate,
                "--space",
                space,
                "--voter",
                &owner.principal.to_string(),
                "--voter",
                &absent.principal.to_string(),
            ],
            None,
        )
        .await;
    assert_eq!(rival["broker"], other, "{rival}");
    let other_file = env.path("rival.json");
    fs::write(&other_file, rival.to_string()).unwrap();
    let (_, busy) = a
        .cli(
            &[
                "space",
                "approve-successor",
                space,
                "--offer",
                other_file.to_str().unwrap(),
            ],
            None,
        )
        .await;
    assert_eq!(busy["reply"]["outcome"], "cas-conflict", "{busy}");
    // A third administrator's genuine signature cannot stand for
    // either of the two intended voters.
    let mut outsider: Value = serde_json::from_slice(&fs::read(one).unwrap()).unwrap();
    let original = data_encoding::BASE64
        .decode(outsider["vote"].as_str().unwrap().as_bytes())
        .unwrap();
    let mut ballot: rtk_delivery::SuccessionVote = rtk_codec::from_slice(&original).unwrap();
    ballot.statement.device = absent.device;
    ballot = rtk_proto::Signed::sign(ballot.statement, &kc).unwrap();
    outsider["vote"] = json!(data_encoding::BASE64.encode(&rtk_codec::to_vec(&ballot).unwrap()));
    let unauthorized = env.path("unauthorized.json");
    let request = rtk_proto::Signed::sign(rtk_broker::succession::RetireVote(ballot), &kc).unwrap();
    let text = data_encoding::BASE64.encode(&rtk_codec::to_vec(&request).unwrap());
    fs::write(
        &unauthorized,
        json!({"handovers":[{"text":text}]}).to_string(),
    )
    .unwrap();
    let (_, refused) = a
        .cli(
            &[
                "operator",
                "succession",
                "--config",
                config,
                "--retire",
                unauthorized.to_str().unwrap(),
            ],
            None,
        )
        .await;
    assert_eq!(refused["reply"]["outcome"], "policy-denied", "{refused}");
    fs::write(&unauthorized, outsider.to_string()).unwrap();
    let (_, denied) = a
        .cli(
            &[
                "operator",
                "succession",
                "--config",
                config,
                "--vote",
                one,
                "--vote",
                unauthorized.to_str().unwrap(),
            ],
            None,
        )
        .await;
    assert_eq!(denied["reply"]["outcome"], "policy-denied", "{denied}");
    // The original server and its key are gone. Only a member with the
    // complete signed record can supply this missing stretch now.
    let dir = env.path("last-stretch");
    done(
        &a,
        &[
            "bundle",
            "export",
            "--space",
            space,
            "--after",
            &after,
            "--output-dir",
            dir.to_str().unwrap(),
        ],
    )
    .await;
    let mut paths: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "rtk"))
        .collect();
    paths.sort();
    assert!(!paths.is_empty());
    let mut import = vec!["bundle", "import", "--file"];
    import.extend(paths.iter().map(|p| p.to_str().unwrap()));
    let (_, installed) = a
        .cli(
            &[
                "operator",
                "succession",
                "--config",
                config,
                "--vote",
                one,
                "--vote",
                two,
            ],
            None,
        )
        .await;
    assert_eq!(installed["installed"], true, "{installed}");
    let (_new, _, _) = Process::broker(&replacement, &env.path("captures"), None, false).await;
    let follow = [
        "space",
        "successors",
        space,
        "--follow",
        "--offer",
        file,
        "--vote",
        one,
        "--vote",
        two,
    ];
    let (_, outside) = former.cli(&follow, None).await;
    assert_eq!(outside["reply"]["status"], "reported", "{outside}");
    assert_ne!(outside["reply"]["result"]["current"], id);
    let (_, behind) = d.cli(&follow, None).await;
    assert_eq!(behind["reply"]["outcome"], "fenced", "{behind}");
    let reason = behind["reply"]["reason"].as_str().unwrap();
    for part in ["bundle export", "--after", "bundle import"] {
        assert!(reason.contains(part), "{reason}");
    }
    assert_ne!(
        done(&d, &["space", "successors", space]).await["current"],
        id
    );
    // Acknowledgments may follow the message too. The broker's signed
    // tip and the last message this member read bound the missing range.
    let missing = offer["through"].as_u64().unwrap() - after.parse::<u64>().unwrap();
    assert!(missing >= 3);
    for _ in 0..2 {
        let imported = done(&d, &import).await;
        assert_eq!(imported["rejected"], 0, "{imported}");
        let waiting: u64 = imported["waiting"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w["count"].as_u64().unwrap())
            .sum();
        assert!(waiting > 0, "{imported}");
        assert_eq!(
            imported["accepted"].as_u64().unwrap() + waiting,
            missing,
            "{imported}"
        );
    }
    d.restart().await;
    let (_, short) = d.cli(&follow[..follow.len() - 2], None).await;
    assert_eq!(short["reply"]["outcome"], "policy-denied", "{short}");
    let checked = done(&d, &["space", "successors", space]).await;
    assert!(
        checked["guidance"].as_str().unwrap().contains("2 of the 3"),
        "{checked}"
    );
    assert_ne!(checked["current"], id);
    let held = done(&d, &follow).await;
    assert!(held["vote"].is_null());
    until("the ordinary member follows the quorum", async || {
        d.cli(&["space", "successors", space], None).await.1["reply"]["result"]["current"] == id
    })
    .await;
    receives(&d, "while offline").await;
    succession::send_after_growth(&d, &kd, ordinary.device, space, "moved together").await;
    receives(&a, "moved together").await;
    receives(&b, "moved together").await;
    assert!(!still_inside(&a).await && !still_inside(&b).await);
    // The key behind the lost server's stamp is gone with it. Its signature still proves the
    // report, and the deputy can read it.
    let read = json!({"message":reported}).to_string();
    let (status, text) = b.cli_human(&["report", "read", "--args", &read]).await;
    assert!(
        status.success() && text.contains("former-server-signed-delivery-tag-not-rechecked"),
        "{text}"
    );
    let read = done(&b, &["report", "read", "--args", &read]).await;
    assert_eq!(read["reason"], "see for yourself");
    assert_eq!(
        read["messages"][0]["evidence"], "former-server-signed-delivery-tag-not-rechecked",
        "{read}"
    );
    assert_eq!(read["messages"][0]["message"], json!(remark), "{read}");
    assert_eq!(read["messages"][0]["verified"], true, "{read}");
    assert_eq!(
        read["messages"][0]["content"]["text"], "a remark to report",
        "{read}"
    );
    // Only the replacement can check the tag on a message it accepted.
    let moved = dropbox::search(&a, group, "moved together").await[0].message;
    let report = json!({
        "messages":[moved], "context":[], "moderator":deputy.principal, "reason":"after the move"
    })
    .to_string();
    let reported = done(&a, &["report", "--args", &report]).await["message"].clone();
    until("the deputy has the new report", async || {
        done(&b, &["report", "list", "--args", &listed]).await["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["report"] == reported)
    })
    .await;
    let read = json!({"message":reported}).to_string();
    let read = done(&b, &["report", "read", "--args", &read]).await;
    assert_eq!(read["messages"][0]["message"], json!(moved), "{read}");
    assert_eq!(read["messages"][0]["evidence"], "tag-checked", "{read}");
    assert_eq!(read["messages"][0]["verified"], true, "{read}");
    assert_eq!(
        read["messages"][0]["content"]["text"], "moved together",
        "{read}"
    );
    let (_, denied) = former
        .cli(&["send", "--space", space, "--text", "after leaving"], None)
        .await;
    assert_ne!(denied["reply"]["status"], "completed", "{denied}");
    assert_ne!(denied["reply"]["outcome"], "durably-queued", "{denied}");
    assert_eq!(
        dropbox::deposit(
            &poster,
            &certificate,
            url,
            link,
            b"delivered after takeover"
        )
        .await,
        Ok(200)
    );
    let received = dropbox::search(&b, group, "takeover").await;
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].kind, rtk_types::Kind::External);
    assert_eq!(
        received[0].text.as_deref(),
        Some("delivered after takeover")
    );
    // The depositor and the creator both followed the vote. Only the
    // replacement can redeem this box and sequence the custodian's notice.
    let value = data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(b"held after the vote"));
    let state_dir = b.state.path().to_str().unwrap();
    let post = ["--state-dir", state_dir, "link", "post", &secret_url];
    let (status, answer) = b.cli(&post, Some(value.as_bytes())).await;
    assert!(status.success(), "{answer}");
    let notices = dropbox::search(&b, group, "custodian").await;
    assert_eq!(notices.len(), 1);
    let text = notices[0].text.as_deref().unwrap();
    assert!(!text.contains(&value));
    let other = data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(b"past the limit"));
    let (status, answer) = b.cli(&post, Some(other.as_bytes())).await;
    assert!(!status.success());
    assert!(answer.to_string().contains("not-found"), "{answer}");
    c.restart().await;
    replacement::receipt(&poster, &certificate, url, link, &c, &d, group).await;
    // The administrator's daemon dies after queuing the first Remove.
    // No home server remains. No second request should be necessary.
    let readers = async || {
        let question = rtk_api::dto::SecurityQuestion::Readers { space: group };
        let answer = completed(b.call::<ops::SecurityAnswer>(&question).await);
        let rtk_labels::TypedAnswer::Confidentiality(read) = answer.answer() else {
            panic!("readers of the moved space");
        };
        (
            read.epoch,
            read.roster
                .iter()
                .any(|member| member.device == ordinary.device),
        )
    };
    let (epoch, inside) = readers().await;
    assert!(inside);
    a.restart_with_failpoints("space.removal.ordered=crash")
        .await;
    let target = ordinary.principal.to_string();
    let crash = async {
        loop {
            let _ = a.cli_human(&["space", "remove", space, &target]).await;
            let process = a.process.as_mut().unwrap();
            if process.child.try_wait().unwrap().is_some() {
                let log = String::from_utf8_lossy(&process.stderr()).into_owned();
                assert!(
                    log.contains("rtk failpoint space.removal.ordered: crash"),
                    "{log}"
                );
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(90), crash)
        .await
        .unwrap();
    a.restart().await;
    until(
        "the replacement finishes the interrupted removal",
        async || readers().await == (epoch + 1, false),
    )
    .await;
    succession::send_after_growth(&a, &ka, owner.device, space, "after removal").await;
    receives(&b, "after removal").await;
    assert_eq!(readers().await, (epoch + 1, false));
}

/// PRD §§4.9, 18.4. The installation supplies the network route. It
/// never joins, signs or takes the agent's place on that connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_named_agent_follows_after_its_installation_loses_home() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (mut people, mut old, remote) = provisioned::named_team(&env).await;
    let mut host = people.pop().unwrap();
    let mut a = people.pop().unwrap();
    let key = provisioned::device_key(&mut a).await;
    let owner = up(&a, &remote).await;
    let installation = up(&host, &remote).await;
    let agent = done(&host, &["--agent", "courier", "up"]).await;
    assert_ne!(agent["principal"], json!(installation.principal));
    let space = group(&a).await;
    let name = space.to_string();
    let ask = json!({"space": space,"note":"joining as courier","introduction":null}).to_string();
    let mut asked = Value::Null;
    until("the group is published for the agent", async || {
        asked = host
            .cli(&["--agent", "courier", "join", "--args", &ask], None)
            .await
            .1;
        asked["reply"]["result"]["request"].is_string()
    })
    .await;
    let approval =
        json!({"request":asked["reply"]["result"]["request"],"approve":true,"proposal":null})
            .to_string();
    until("the owner admits the named agent", async || {
        a.cli(&["join", "approve", "--args", &approval], None)
            .await
            .1["reply"]["outcome"]
            == "durably-queued"
    })
    .await;
    let list = ["--agent", "courier", "space", "successors", &name];
    until("the agent receives its Welcome", async || {
        host.cli(&list, None).await.1["reply"]["result"]["space"] == name
    })
    .await;
    let (state, replacement, _) = replacement_config(&env, &remote);
    let config = replacement.to_str().unwrap();
    let (_, candidate) = a
        .cli(&["operator", "succession", "--config", config], None)
        .await;
    let id = candidate["broker"].as_str().unwrap();
    done(&a, &["space", "successors", &name, "--name", id]).await;
    let hears = async |host: &Daemon, text: &str| {
        until(text, async || {
            host.cli(&["--agent", "courier", "inbox"], None).await.1["reply"]["result"]["messages"]
                .as_array()
                .is_some_and(|messages| messages.iter().any(|msg| msg["text"] == text))
        })
        .await;
    };
    succession::send_after_growth(&a, &key, owner.device, &name, "before the move").await;
    hears(&host, "before the move").await;
    support::wait_for_audit(&state, space).await;
    old.signal(nix::sys::signal::Signal::SIGKILL);
    assert!(!old.wait().await.success());
    drop(old);
    fs::remove_file(state.join("broker.seed")).unwrap();
    let (_, offer) = a
        .cli(
            &[
                "operator",
                "succession",
                "--config",
                config,
                "--space",
                &name,
            ],
            None,
        )
        .await;
    assert_eq!(offer["broker"], id, "{offer}");
    let file = env.path("offer.json");
    fs::write(&file, serde_json::to_vec(&offer).unwrap()).unwrap();
    let file = file.to_str().unwrap();
    let vote = approve(&a, &key, owner.device, &name, file, &offer).await;
    let ballot = env.path("ballot.json");
    fs::write(&ballot, serde_json::to_vec(&vote).unwrap()).unwrap();
    let ballot = ballot.to_str().unwrap();
    let host_view = host.cli(&["space", "successors", &name], None).await.1;
    assert_ne!(host_view["reply"]["status"], "completed", "{host_view}");
    let held = done(
        &host,
        &[
            "--agent",
            "courier",
            "space",
            "successors",
            &name,
            "--follow",
            "--offer",
            file,
            "--vote",
            ballot,
        ],
    )
    .await;
    assert!(held["vote"].is_null());
    drop(host.process.take());
    let (_, installed) = a
        .cli(
            &[
                "operator",
                "succession",
                "--config",
                config,
                "--vote",
                ballot,
            ],
            None,
        )
        .await;
    assert_eq!(installed["installed"], true, "{installed}");
    let (_new, _, _) = Process::broker(&replacement, &env.path("captures"), None, false).await;
    until("the creator adopted the new server", async || {
        a.cli(&["space", "successors", &name], None).await.1["reply"]["result"]["current"] == id
    })
    .await;
    succession::send_once(&a, &name, "saved for courier").await;
    let message = dropbox::search(&a, space, "saved for courier").await[0].message;
    let explain = rtk_api::dto::ExplainRequest {
        target: rtk_api::dto::ExplainTarget::Message(message),
        diagram: false,
    };
    // Even a status or inbox request can start the agent's workers.
    // The sender must see a receipt from that very device first.
    host.restart_without_requests();
    until("the named agent receives while unattended", async || {
        completed(a.call::<ops::Explain>(&explain).await)
            .receipts
            .iter()
            .any(|receipt| {
                receipt.kind == "delivered-to-endpoint" && json!(receipt.device) == agent["device"]
            })
    })
    .await;
    hears(&host, "saved for courier").await;
    assert_eq!(done(&host, &list).await["current"], id);
    let sent = host
        .cli(
            &[
                "--agent",
                "courier",
                "send",
                "--space",
                &name,
                "--text",
                "from courier",
            ],
            None,
        )
        .await
        .1;
    succession::accepted_send(&sent["reply"]);
    receives(&a, "from courier").await;
    let outside = host
        .cli(&["send", "--space", &name, "--text", "outside"], None)
        .await
        .1;
    assert_ne!(outside["reply"]["status"], "completed", "{outside}");
    assert_ne!(outside["reply"]["outcome"], "durably-queued", "{outside}");
}

/// A real administrator approved an intact tip. Before the operator installs
/// it the previous writer returns, orders more and then dies for good (§18.4).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_saved_quorum_cannot_cut_off_later_work() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (people, mut old, remote) = provisioned::moderated_team(&env, &["", ""], 0).await;
    let [mut a, other]: [Daemon; 2] = people.try_into().unwrap_or_else(|_| panic!("two members"));
    let key = provisioned::device_key(&mut a).await;
    let owner = up(&a, &remote).await;
    up(&other, &remote).await;
    let team = group(&a).await;
    join_group(&a, &other, team).await;
    let name = team.to_string();
    let space = name.as_str();
    let (state, replacement, address) = replacement_config(&env, &remote);
    let writer = test_replacement(&state);
    let config = replacement.to_str().unwrap();
    let (_, candidate) = a
        .cli(&["operator", "succession", "--config", config], None)
        .await;
    let id = candidate["broker"].as_str().unwrap();
    let original = done(&a, &["space", "successors", space, "--name", id]).await;
    done(
        &other,
        &["send", "--space", space, "--text", "first stretch"],
    )
    .await;
    receives(&a, "first stretch").await;
    support::wait_for_audit(&state, team).await;
    let inspect = [
        "operator",
        "succession",
        "--config",
        config,
        "--space",
        space,
    ];
    old.signal(nix::sys::signal::Signal::SIGKILL);
    assert!(!old.wait().await.success());
    drop(old);
    let (_, offer) = a.cli(&inspect, None).await;
    assert_eq!(offer["broker"], id, "{offer}");
    let file = env.path("early.json");
    fs::write(&file, serde_json::to_vec(&offer).unwrap()).unwrap();
    let file = file.to_str().unwrap();
    let ballot = approve(&a, &key, owner.device, space, file, &offer).await;
    let vote = env.path("earlier-vote.json");
    fs::write(&vote, serde_json::to_vec(&ballot).unwrap()).unwrap();

    // Even a complete quorum and up-to-date journals do not retire the
    // operator's local note of an unfinished return.
    let pending = state.join("partner-recovery.rce");
    fs::write(&pending, []).unwrap();
    for args in [
        inspect.as_slice(),
        &[
            "operator",
            "succession",
            "--config",
            config,
            "--vote",
            vote.to_str().unwrap(),
        ],
    ] {
        let (_, response) = a.cli(args, None).await;
        assert_eq!(
            response["reply"]["outcome"], "journal-unavailable",
            "{response}"
        );
        assert!(
            response["reply"]["reason"]
                .as_str()
                .unwrap()
                .contains("finish the partner return")
        );
    }
    fs::remove_file(pending).unwrap();

    let returning = state.join("returning.toml");
    fs::write(&returning, succession::returning_config(&state, address)).unwrap();
    let (mut old, _, _) = Process::broker(&returning, &env.path("captures"), None, false).await;
    succession::send_once(&other, space, "after the vote").await;
    receives(&a, "after the vote").await;
    old.signal(nix::sys::signal::Signal::SIGKILL);
    assert!(!old.wait().await.success());
    drop(old);
    fs::remove_file(state.join("broker.seed")).unwrap();
    let (_, complete) = a.cli(&inspect, None).await;
    let first = offer["through"].as_u64().unwrap() + 1;
    let last = complete["through"].as_u64().unwrap();
    assert!(first <= last);
    let range = format!("positions {first} through {last}");
    let check = done(&a, &["space", "successors", space, "--offer", file]).await;
    assert_eq!(check["current"], original["current"]);
    assert_eq!(check["successors"][0]["can_take_over"], false);
    assert!(
        check["successors"][0]["reason"]
            .as_str()
            .unwrap()
            .contains(&range),
        "{check}"
    );
    assert!(check["vote"].is_null(), "{check}");
    for args in [
        vec!["space", "approve-successor", space, "--offer", file],
        vec![
            "operator",
            "succession",
            "--config",
            config,
            "--vote",
            vote.to_str().unwrap(),
        ],
    ] {
        let (_, reply) = a.cli(&args, None).await;
        assert_eq!(reply["reply"]["outcome"], "fenced", "{reply}");
        let reason = reply["reply"]["reason"].as_str().unwrap();
        assert!(
            reason.contains(&range) && reason.contains("cannot discard"),
            "{reason}"
        );
    }
    let (_, again) = a.cli(&inspect, None).await;
    assert_eq!(again["through"], complete["through"]);
    receives(&a, "after the vote").await;
    let request = recovery_step(&a, json!({"step":"retire-vote","space":space})).await;
    assert_eq!(request["status"], "completed", "{request}");
    let path = env.path("retire.json");
    fs::write(&path, json!({"reply":request}).to_string()).unwrap();
    let (_, receipt) = a
        .cli(
            &[
                "operator",
                "succession",
                "--config",
                config,
                "--retire",
                path.to_str().unwrap(),
            ],
            None,
        )
        .await;
    assert!(receipt["retirement"].is_string(), "{receipt}");
    let recorded = recovery_step(
        &a,
        json!({"step":"record-retirement","receipt":receipt["retirement"]}),
    )
    .await;
    assert_eq!(recorded["status"], "completed", "{recorded}");
    let bytes = data_encoding::BASE64
        .decode(receipt["retirement"].as_str().unwrap().as_bytes())
        .unwrap();
    let receipt: rtk_proto::Signed<rtk_delivery::Retirement> =
        rtk_codec::from_slice(&bytes).unwrap();
    let proof = rtk_broker::succession::Installed(
        receipt.statement.decision,
        rtk_env::Clock::now(&rtk_env::SystemClock),
        writer.verifying_key(),
        Default::default(),
        rtk_broker::BrokerKeys::from_seed(&[9; 32], rtk_broker::KT_KEY_NAME)
            .unwrap()
            .log(),
    );
    check_installation_conflict(&mut a, space, proof, &writer).await;
}

/// §18.4. One person checked the final message. Neither the operator nor
/// the first person may select an earlier point, appoint alone or enrol the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_last_common_stretch_and_destination_survive_a_cut_after_each_vote() {
    fresh_journey(Env::new(Backend::Sqlite).await.unwrap(), Loss::Pair).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_restores_a_direct_conversation_after_a_missing_end() {
    if let Some(env) = Env::new(Backend::Postgres).await {
        fresh_journey(env, Loss::Pair).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_later_administrators_can_appoint_while_the_founder_is_offline() {
    fresh_journey(Env::new(Backend::Sqlite).await.unwrap(), Loss::Team).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_two_people_and_their_agent_resume_three_days_later() {
    if let Some(env) = Env::new(Backend::Postgres).await {
        fresh_journey(env, Loss::Team).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_compare_the_two_saved_endings_and_keep_only_the_common_history() {
    fresh_journey(Env::new(Backend::Sqlite).await.unwrap(), Loss::Fork).await;
}

/// The extra member wrote the first ending. One voter read it on the
/// first copy. Only the other voter connects to the restored instance.
/// All files are in the disposable SQLite fixture.
async fn earlier_ending(
    env: &Env,
    remote: &str,
    member: &mut Daemon,
    voter: &mut Daemon,
    space: rtk_types::SpaceId,
    last: rtk_types::Seq,
) -> Process {
    let (state, _, address) = replacement_config(env, remote);
    let original = succession::returning_config(&state, address);
    let restored = state.join("restored.toml");
    fs::write(&restored, &original).unwrap();
    let mut continued = original;
    for store in ["primary.db", "authority.db", "evidence.db"] {
        let copy = format!("earlier-{store}");
        rusqlite::Connection::open(env.path(store))
            .unwrap()
            .execute("VACUUM INTO ?1", [env.path(&copy).to_str().unwrap()])
            .unwrap();
        continued = continued.replace(&format!("/{store}\""), &format!("/{copy}\""));
    }
    let prior = state.join("earlier.toml");
    fs::write(&prior, continued).unwrap();
    let (broker, _, mode) = Process::broker(&prior, &env.path("captures"), None, false).await;
    assert_eq!(mode, "Serving");
    member.restart().await;
    voter.restart().await;
    succession::send_once(member, &space.to_string(), "other ending").await;
    receives(voter, "other ending").await;
    let end = dropbox::search(voter, space, "other ending").await[0]
        .message
        .seq;
    assert_eq!(end.0, last.0 + 1);
    drop(voter.process.take());
    drop(member.process.take());
    drop(broker);
    let (broker, _, mode) = Process::broker(&restored, &env.path("captures"), None, false).await;
    assert_eq!(mode, "Serving");
    broker
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_unavailable_directory_entry_only_holds_its_own_add() {
    fresh_journey(Env::new(Backend::Sqlite).await.unwrap(), Loss::TwoPending).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_fresh_groups_keep_the_original_deletion_route() {
    fresh_journey(Env::new(Backend::Sqlite).await.unwrap(), Loss::Again).await;
}

/// §§7.6, 18.4. The server replaced its key after both people had come in. The second one never
/// held the record of the first one's admission, and the old key that signed it is retired. So that
/// person can compare the two histories only by what the server's list vouches for in the offer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fresh_start_counts_admissions_from_before_a_key_change() {
    fresh_journey(Env::new(Backend::Sqlite).await.unwrap(), Loss::Rekeyed).await;
}

/// The server of `state` stops, replaces its keys and starts again at its address.
async fn replace_keys(
    env: &Env,
    state: &std::path::Path,
    remote: &str,
    mut old: Process,
) -> Process {
    let (_, _, address) = replacement_config(env, remote);
    let config = state.join("rekeyed.toml");
    fs::write(&config, succession::returning_config(state, address)).unwrap();
    old.signal(nix::sys::signal::Signal::SIGTERM);
    assert!(old.wait().await.success());
    let key = || {
        rtk_broker::BrokerKeys::load(state, rtk_broker::KT_KEY_NAME)
            .unwrap()
            .verifying_key()
    };
    let before = key();
    let output = tokio::process::Command::new(support::binary("rtkd", "rtkd").await)
        .args(["server", "rotate-node-keys", "--config"])
        .arg(&config)
        .output()
        .await
        .unwrap();
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{said}");
    assert_ne!(key(), before);
    let (broker, _, mode) = Process::broker(&config, &env.path("captures"), None, false).await;
    assert_eq!(mode, "Serving");
    broker
}

enum Loss {
    Again,
    Pair,
    Rekeyed,
    Team,
    Fork,
    TwoPending,
}

async fn renew_answer(
    person: &mut Daemon,
    key: &rtk_crypto::SigningKey,
    id: &rtk_api::dto::UpResult,
    organizer: &Daemon,
    next: &Value,
    receipt: &Value,
    prior: Value,
) -> Value {
    let expired = recovery_step(organizer, json!({"step":"admit","offer":prior})).await;
    assert_eq!(expired["outcome"], "not-admitted", "{expired}");
    assert!(
        expired["reason"]
            .as_str()
            .unwrap()
            .contains("repeat consent")
    );
    let renew = json!({"step":"agree","certificate":receipt});
    let asked = recovery_step(person, renew.clone()).await;
    assert_eq!(asked["result"]["space"], *next, "{asked}");
    assert!(asked["result"]["proposal"].is_string(), "{asked}");
    assert_eq!(asked["result"]["handovers"], json!([]));
    person.restart().await;
    separated(person, key, id.device, &asked["result"]["proposal"]).await;
    let renewed = recovery_step(person, renew.clone()).await;
    assert!(
        renewed["result"]["handovers"][0]["text"].is_string(),
        "{renewed}"
    );
    person.restart().await;
    assert_eq!(renewed, recovery_step(person, renew).await);
    let list = recovery_step(organizer, json!({"step":"invitations","space":next})).await;
    let remaining = list["result"]["handovers"].as_array().unwrap();
    let text = &remaining
        .iter()
        .find(|h| h["to"] == json!(id.principal))
        .unwrap()["text"];
    let answer = recovery_step(person, json!({"step":"consent","invitation":text})).await;
    assert_eq!(answer["result"]["space"], *next, "{answer}");
    let answer = answer["result"]["handovers"][0]["text"].clone();
    assert_ne!(answer, prior);
    answer
}

async fn fresh_journey(env: Env, loss: Loss) {
    let rekeyed = matches!(loss, Loss::Rekeyed);
    let team = !matches!(loss, Loss::Pair | Loss::Rekeyed);
    let different = matches!(loss, Loss::Fork | Loss::Again);
    let two_pending = matches!(loss, Loss::TwoPending);
    let delayed = team && !different;
    let (mut people, mut old, remote) = if delayed {
        provisioned::recovery_team(&env).await
    } else if team {
        provisioned::moderated_team(&env, &[""; 4], 0).await
    } else {
        provisioned::direct_pair(&env).await
    };
    let mut founder = team.then(|| people.remove(0));
    let mut absent = team.then(|| people.remove(0));
    let mut omitted_person = None;
    let mut survivors = Value::Null;
    let [mut a, mut b]: [Daemon; 2] = people.try_into().unwrap_or_else(|_| panic!("two voters"));
    let mut ka = provisioned::device_key(&mut a).await;
    let mut kb = provisioned::device_key(&mut b).await;
    let (mut alice, mut bob) = (up(&a, &remote).await, up(&b, &remote).await);
    if different && alice.principal > bob.principal {
        std::mem::swap(&mut alice, &mut bob);
        std::mem::swap(&mut a, &mut b);
        std::mem::swap(&mut ka, &mut kb);
    }
    let mut logical_creator = json!(alice.principal);
    let mut later = None;
    let space: rtk_types::SpaceId = if let Some(owner) = &mut founder {
        let key = provisioned::device_key(owner).await;
        let identity = up(owner, &remote).await;
        logical_creator = json!(identity.principal);
        survivors = if different {
            json!([alice.principal, bob.principal])
        } else {
            json!([alice.principal, bob.principal, identity.principal])
        };
        later = Some((key, identity.device));
        let space = succession::group_with_retention(owner, different).await;
        done(
            owner,
            &[
                "send",
                "--space",
                &space.to_string(),
                "--text",
                "before either admission",
            ],
        )
        .await;
        join_group(owner, &a, space).await;
        join_group(owner, &b, space).await;
        let fourth = absent.as_ref().unwrap();
        omitted_person = Some(up(fourth, &remote).await.principal);
        join_group(owner, fourth, space).await;
        let expiry = delayed.then(|| {
            rtk_env::Clock::now(&rtk_env::SystemClock)
                .saturating_add(rtk_types::DurationMs::from_days(1))
        });
        let role = json!({"space":space,"role":"deputies","if_generation":0,"rights":["space:admin"],
            "constraints":[],"holders":[alice.principal,bob.principal],"parents":[],"expires":expiry,"reason":"backup administrators"});
        let (_, result) = owner
            .cli(&["role", "create", "--args", &role.to_string()], None)
            .await;
        assert_eq!(result["reply"]["outcome"], "durably-queued", "{result}");
        for principal in [alice.principal, bob.principal] {
            let query = rtk_api::dto::AuthorityRequest {
                space,
                principal,
                operation: None,
                thread: None,
            };
            until("the deputies have authority", async || {
                completed(owner.call::<ops::AuthorityGet>(&query).await)
                    .rights
                    .iter()
                    .any(|r| r.as_str() == "space:admin")
            })
            .await;
        }
        space
    } else {
        let chat = direct(&a, &b, &alice, &bob, &kb).await;
        chat["space"].as_str().unwrap().parse().unwrap()
    };
    let space_name = space.to_string();
    let name = space_name.as_str();
    let (state, config, _) = replacement_config(&env, &remote);
    let writer = (!team).then(|| test_replacement(&state));
    let config = config.to_str().unwrap();
    let (_, candidate) = a
        .cli(&["operator", "succession", "--config", config], None)
        .await;
    let id = candidate["broker"].as_str().unwrap();
    until("both people have joined", async || {
        b.cli(&["space", "successors", name], None).await.1["reply"]["result"]["space"] == name
    })
    .await;
    let alternate = env.path("other-writer.toml");
    let other = if two_pending {
        fs::write(
            &alternate,
            fs::read_to_string(config)
                .unwrap()
                .replace("successor = 2", "successor = 3"),
        )
        .unwrap();
        let (_, reply) = a
            .cli(
                &[
                    "operator",
                    "succession",
                    "--config",
                    alternate.to_str().unwrap(),
                ],
                None,
            )
            .await;
        Some(reply["broker"].as_str().unwrap().to_owned())
    } else {
        None
    };
    let mut names = vec!["space", "successors", name, "--name", id];
    if let Some(other) = &other {
        names.extend(["--name", other.as_str()]);
    }
    let original = done(founder.as_ref().unwrap_or(&a), &names).await;
    let knows = |reply: Value| {
        reply["reply"]["result"]["successors"]
            .as_array()
            .is_some_and(|list| list.iter().any(|s| s["broker"] == id))
    };
    until("the first voter knows the plan", async || {
        knows(a.cli(&["space", "successors", name], None).await.1)
    })
    .await;
    until("the other person knows the plan", async || {
        knows(b.cli(&["space", "successors", name], None).await.1)
    })
    .await;
    let read = |space: &str| json!({"space":space,"register":"place","limit":8}).to_string();
    let write = |value: &str, previous: Value| {
        json!({"space":space,"write":{"register":"place","value":value,"if_seq":previous}})
            .to_string()
    };
    let mut prior = Value::Null;
    if !team {
        let (_, reply) = a
            .cli(
                &["state", "write", "--args", &write("market", Value::Null)],
                None,
            )
            .await;
        assert_eq!(reply["reply"]["outcome"], "durably-queued", "{reply}");
        until("the first value arrived", async || {
            b.cli(&["state", "read", "--args", &read(name)], None)
                .await
                .1["reply"]["result"]["value"]["value"]
                == "market"
        })
        .await;
        prior = done(&b, &["state", "read", "--args", &read(name)]).await["seq"].clone();
    }
    let data = data_encoding::BASE64.encode(b"survives the loss");
    let archive = if !team || two_pending {
        let mut file = json!({"name":"before.txt","media_type":"text/plain","source":{"kind":"inline","data":data}});
        if two_pending {
            file["expires_at"] = json!(
                rtk_env::Clock::now(&rtk_env::SystemClock)
                    .saturating_add(rtk_types::DurationMs::from_days(1))
            );
        }
        let author = founder.as_ref().unwrap_or(&a);
        let send = json!({"space":space,"text":"archive document","idempotency_key":rtk_types::RequestId::from_bytes([54;16]),"attachments":[file]});
        let sent = done(author, &["send", "--args", &send.to_string()]).await;
        receives(&b, "archive document").await;
        if two_pending {
            let timed = json!({"space":space,"text":"temporary document","idempotency_key":rtk_types::RequestId::from_bytes([55;16]),
                "burn":{"triggers":[{"after-duration":{"after":86400000}}],"hide_until_floor":true},
                "attachments":[{"name":"temporary.txt","media_type":"text/plain","source":{"kind":"inline","data":data}}]});
            done(author, &["send", "--args", &timed.to_string()]).await;
            receives(&b, "temporary document").await;
        }
        sent["message"].clone()
    } else {
        Value::Null
    };
    let chunks = || {
        fs::read_dir(
            state
                .join("blobs")
                .join(data_encoding::HEXLOWER.encode(space.as_bytes())),
        )
        .unwrap()
        .filter(|e| e.as_ref().unwrap().path().join("0").is_file())
        .count()
    };
    if !archive.is_null() {
        assert_eq!(chunks(), if two_pending { 2 } else { 1 });
    }
    if rekeyed {
        old = replace_keys(&env, &state, &remote, old).await;
    }
    succession::send_after_growth(&a, &ka, alice.device, name, "agreed stretch").await;
    receives(&b, "agreed stretch").await;
    let agreed = dropbox::search(&b, space, "agreed stretch").await[0].message;
    let marker = agreed.seq;
    if let Some(member) = &mut absent {
        receives(member, "agreed stretch").await;
        drop(member.process.take());
    }
    if let Some(owner) = &mut founder {
        receives(owner, "agreed stretch").await;
        if !two_pending {
            drop(owner.process.take());
        }
    }
    if different {
        // Both continuing administrators lack invite. The founder stays out.
        drop(founder.take());
    }
    drop(b.process.take());
    if different {
        drop(a.process.take());
        drop(old);
        old = earlier_ending(
            &env,
            &remote,
            absent.as_mut().unwrap(),
            &mut b,
            space,
            marker,
        )
        .await;
        a.restart().await;
    }
    if !team {
        let (_, reply) = a
            .cli(
                &["state", "write", "--args", &write("bridge", prior.clone())],
                None,
            )
            .await;
        assert_eq!(reply["reply"]["outcome"], "durably-queued", "{reply}");
        until("the second value replaced the first", async || {
            a.cli(&["state", "read", "--args", &read(name)], None)
                .await
                .1["reply"]["result"]["value"]["value"]
                == "bridge"
        })
        .await;
    }
    succession::send_once(&a, name, "missing end").await;
    let omitted = dropbox::search(&a, space, "missing end").await[0]
        .message
        .seq;
    assert!(omitted > marker);
    if two_pending {
        receives(founder.as_ref().unwrap(), "missing end").await;
    }
    support::wait_for_audit(&state, space).await;
    old.signal(nix::sys::signal::Signal::SIGKILL);
    assert!(!old.wait().await.success());
    drop(old);
    succession::separate_home(&env, &state).await;
    let unsent = json!({"space":space,"text":"held offline","idempotency_key":rtk_types::RequestId::from_bytes([57;16])}).to_string();
    let offline = !team && env.backend == Backend::Postgres;
    if offline {
        let (_, reply) = a.cli(&["send", "--args", &unsent], None).await;
        assert_eq!(reply["reply"]["outcome"], "durably-queued", "{reply}");
    }
    b.restart().await;
    if different {
        assert_eq!(
            dropbox::search(&b, space, "other ending").await[0]
                .message
                .seq,
            omitted
        );
    }
    let (_, offer) = a
        .cli(
            &[
                "operator",
                "succession",
                "--config",
                config,
                "--space",
                name,
            ],
            None,
        )
        .await;
    let end = offer["through"].as_u64().unwrap();
    assert!(end >= omitted.0);
    if rekeyed {
        let bytes = data_encoding::BASE64
            .decode(offer["offer"].as_str().unwrap().as_bytes())
            .unwrap();
        let signed: rtk_broker::succession::Offer = rtk_codec::from_slice(&bytes).unwrap();
        assert!(
            !signed.vouched.is_empty(),
            "the offer proves what the retired key signed"
        );
    }
    if two_pending {
        // The founder voted alone for a different server. The other
        // two administrators can form a quorum without that vote.
        let owner = founder.as_mut().unwrap();
        let (key, device) = later.as_ref().unwrap();
        let (_, alternative) = owner
            .cli(
                &[
                    "operator",
                    "succession",
                    "--config",
                    alternate.to_str().unwrap(),
                    "--space",
                    name,
                    "--voter",
                    logical_creator.as_str().unwrap(),
                    "--voter",
                    &alice.principal.to_string(),
                ],
                None,
            )
            .await;
        assert_eq!(alternative["broker"], json!(other));
        let file = env.path("partial.json");
        fs::write(&file, alternative.to_string()).unwrap();
        approve(
            owner,
            key,
            *device,
            name,
            file.to_str().unwrap(),
            &alternative,
        )
        .await;
        drop(owner.process.take());
    }
    let observe = json!({"step":"history","offer":offer["offer"]});
    if !team && !offline {
        // The member holding the longer history votes before learning that
        // the peer needs a fresh start. That vote has no second signature.
        let path = env.path("intact.json");
        fs::write(&path, serde_json::to_vec(&offer).unwrap()).unwrap();
        approve(&a, &ka, alice.device, name, path.to_str().unwrap(), &offer).await;
        let comparison = recovery_step(&a, observe.clone()).await;
        assert_eq!(comparison["status"], "completed", "{comparison}");
        let ask = json!({"step":"retire-vote","space":space});
        let refusal = recovery_step(&b, ask.clone()).await;
        assert_ne!(refusal["status"], "completed", "{refusal}");
        let request = recovery_step(&a, ask).await;
        assert_eq!(request["status"], "completed", "{request}");
        let file = env.path("retire.json");
        fs::write(&file, json!({"reply":request}).to_string()).unwrap();
        let retire = [
            "operator",
            "succession",
            "--config",
            config,
            "--retire",
            file.to_str().unwrap(),
        ];
        let (_, receipt) = a.cli(&retire, None).await;
        assert!(receipt["retirement"].is_string(), "{receipt}");
        assert_eq!(a.cli(&retire, None).await.1, receipt);
        let record = json!({"step":"record-retirement","receipt":receipt["retirement"]});
        let applied = recovery_step(&a, record.clone()).await;
        assert_eq!(applied["status"], "completed", "{applied}");
        a.restart().await;
        assert_eq!(recovery_step(&a, record).await, applied);
    }
    let left = recovery_step(&a, observe.clone()).await;
    let right = recovery_step(&b, observe).await;
    for reply in [&left, &right] {
        assert_eq!(reply["status"], "completed", "{reply}");
    }
    let first = &left["result"]["handovers"][0]["text"];
    let second = &right["result"]["handovers"][0]["text"];
    // A control can follow the chat marker before the second voter stops.
    // Check that voter's signed history before anyone proposes an anchor.
    // In the fork fixture the two endings diverge just after the marker.
    let last = if different {
        marker
    } else {
        let bytes = data_encoding::BASE64
            .decode(second.as_str().unwrap().as_bytes())
            .unwrap();
        let signed: rtk_proto::Signed<rtk_broker::succession::fresh::History> =
            rtk_codec::from_slice(&bytes).unwrap();
        let history = signed.verify(&kb.verifying_key()).unwrap();
        assert_eq!(history.device, bob.device);
        let tip = &history.records.last().unwrap().statement;
        assert_eq!(tip.space, space);
        tip.seq
    };
    assert!(
        marker <= last && last < omitted,
        "{marker:?} {last:?} {omitted:?}"
    );
    let ask = |reports: Value| json!({"step":"appoint","offer":offer["offer"],"reports":reports,"members":survivors});
    for insufficient in [json!([first]), json!([first, first])] {
        let no = recovery_step(&a, ask(insufficient)).await;
        assert_eq!(no["outcome"], "policy-denied", "{no}");
        assert!(no["proposal_id"].is_null());
    }
    if !team {
        let mut split = ask(json!([first, second]));
        split["members"] = json!([alice.principal]);
        assert_eq!(recovery_step(&a, split).await["outcome"], "policy-denied");
    }
    if different {
        // The founder does not answer. Even a signed agreement from
        // one participant leaves the voters free to change this list.
        let mut wider = ask(json!([first, second]));
        wider["members"] = json!([alice.principal, bob.principal, logical_creator]);
        let draft = recovery_step(&a, wider.clone()).await;
        assert!(draft["result"]["proposal"].is_null(), "{draft}");
        let agree = json!({"step":"agree","certificate":draft["result"]["handovers"][0]["text"]});
        let review = recovery_step(&a, agree.clone()).await;
        separated(&a, &ka, alice.device, &review["result"]["proposal"]).await;
        let agreed = recovery_step(&a, agree).await;
        wider["agreements"] = json!([agreed["result"]["handovers"][0]["text"]]);
        assert_eq!(recovery_step(&a, wider).await["outcome"], "policy-denied");
    }
    let draft = recovery_step(&a, ask(json!([first, second]))).await;
    assert_eq!(draft["status"], "completed", "{draft}");
    assert!(
        draft["result"]["proposal"].is_null(),
        "binding vote before agreements: {draft}"
    );
    let next = draft["result"]["space"].clone();
    let agree = json!({"step":"agree","certificate":draft["result"]["handovers"][0]["text"]});
    let mut agreements = Vec::new();
    for (person, key, device) in [(&mut a, &ka, alice.device), (&mut b, &kb, bob.device)] {
        let pending = recovery_step(person, agree.clone()).await;
        assert_eq!(pending["result"]["space"], next, "{pending}");
        person.restart().await;
        let words = separated(person, key, device, &pending["result"]["proposal"]).await;
        for member in [alice.principal, bob.principal] {
            assert!(words.contains(&member.to_string()), "{words}");
        }
        assert!(words.contains("Join"), "{words}");
        if offline && device == alice.device {
            assert!(
                words.contains("1 pending send") && words.contains("not sent"),
                "{words}"
            );
        }
        for phrase in [
            "invitation only",
            "role limits",
            "old grants",
            "exactly once",
            "approval threshold",
        ] {
            assert!(words.contains(phrase), "{phrase}: {words}");
        }
        person.restart().await;
        let signed = recovery_step(person, agree.clone()).await;
        assert!(signed["result"]["proposal"].is_null(), "{signed}");
        agreements.push(signed["result"]["handovers"][0]["text"].clone());
    }
    if let Some(owner) = &mut founder {
        // A partial set cannot be used for a binding vote.
        let mut incomplete = ask(json!([first, second]));
        incomplete["agreements"] = json!(agreements);
        let insufficient = recovery_step(&a, incomplete).await;
        assert_eq!(insufficient["outcome"], "policy-denied", "{insufficient}");
        owner.restart().await;
        let (key, device) = later.unwrap();
        let pending = recovery_step(owner, agree.clone()).await;
        assert_eq!(
            pending["result"]["space"], next,
            "returning founder: {pending}"
        );
        let words = separated(owner, &key, device, &pending["result"]["proposal"]).await;
        assert!(
            words.contains("2 votes") && words.contains("eligible"),
            "{words}"
        );
        for principal in [
            json!(alice.principal),
            json!(bob.principal),
            logical_creator.clone(),
        ] {
            assert!(words.contains(principal.as_str().unwrap()), "{words}");
        }
        let signed = recovery_step(owner, agree.clone()).await;
        agreements.push(signed["result"]["handovers"][0]["text"].clone());
    }
    let mut votes = Vec::new();
    for (person, key, device, reports) in [
        (&mut a, &ka, alice.device, json!([first, second])),
        (&mut b, &kb, bob.device, json!([second, first])),
    ] {
        let mut args = ask(reports);
        args["agreements"] = json!(agreements);
        let pending = recovery_step(person, args.clone()).await;
        assert_eq!(pending["status"], "completed", "{pending}");
        let decision = &pending["result"];
        assert_ne!(next, name);
        assert_eq!(decision["space"], next);
        person.restart().await;
        let words = separated(person, key, device, &decision["proposal"]).await;
        for required in [
            id,
            original["current"].as_str().unwrap(),
            next.as_str().unwrap(),
            "cannot add a new device or replace a lost one",
            "start another group on a working home service",
        ] {
            assert!(words.contains(required), "{words}");
        }
        if different {
            assert!(
                words.contains(&format!("conflicting records at position {}", omitted.0)),
                "{words}"
            );
        } else {
            assert!(!words.contains("conflicting records"), "{words}");
        }
        if let Some(principal) = omitted_person {
            assert!(
                words.contains(&principal.to_string())
                    && words.contains("cannot join the recovered group later"),
                "{words}"
            );
        }
        assert!(
            words.contains("can take over every file it found"),
            "{words}"
        );
        assert!(
            words.contains(&format!("common history through {}", last.0)),
            "{words}"
        );
        assert!(
            words.contains(&format!(
                "Leave out positions {} through {end}.",
                last.0 + 1
            )),
            "{words}"
        );
        person.restart().await;
        let voted = recovery_step(person, args.clone()).await;
        assert!(voted["result"]["proposal"].is_null(), "{voted}");
        assert_eq!(voted, recovery_step(person, args).await);
        votes.push(voted["result"]["handovers"][0]["text"].clone());
    }
    // Even with the right destination and participants a courier cannot
    // substitute different starting rules for the ones the people checked.
    let mut changed = votes.clone();
    let encoded = data_encoding::BASE64
        .decode(changed[0].as_str().unwrap().as_bytes())
        .unwrap();
    let mut altered: rtk_broker::succession::fresh::Ballot =
        rtk_codec::from_slice(&encoded).unwrap();
    if !team && !offline {
        let mut stripped = altered.clone();
        assert!(stripped.vote.statement.retirement.take().is_some());
        let first = data_encoding::BASE64.encode(&rtk_codec::to_vec(&stripped).unwrap());
        let rejected = recovery_step(
            &a,
            json!({"step":"certify","offer":offer["offer"],"ballots":[first, votes[1]]}),
        )
        .await;
        assert_eq!(rejected["outcome"], "policy-denied", "{rejected}");
    }
    altered.rules[0] ^= 1;
    changed[0] = json!(data_encoding::BASE64.encode(&rtk_codec::to_vec(&altered).unwrap()));
    let rejected = recovery_step(
        &a,
        json!({"step":"certify","offer":offer["offer"],"ballots":changed}),
    )
    .await;
    assert_eq!(rejected["outcome"], "policy-denied", "{rejected}");
    let certify =
        |ballots: Value| json!({"step":"certify","offer":offer["offer"],"ballots":ballots});
    let no = recovery_step(&a, certify(json!([votes[0], votes[0]]))).await;
    assert_eq!(no["outcome"], "policy-denied", "{no}");
    let complete = certify(json!(votes));
    let saved = recovery_step(&a, complete.clone()).await;
    assert_eq!(saved["result"]["space"], next, "{saved}");
    assert!(saved["result"]["handovers"][0]["text"].is_string());
    a.restart().await;
    assert_eq!(
        saved,
        recovery_step(&a, json!({"step":"appointed","space":space})).await
    );
    let file = env.path("appointed.json");
    fs::write(&file, json!({"reply":saved}).to_string()).unwrap();
    for _ in 0..2 {
        let (_, verified) = a
            .cli(
                &[
                    "operator",
                    "succession",
                    "--config",
                    config,
                    "--appointment",
                    file.to_str().unwrap(),
                ],
                None,
            )
            .await;
        assert_eq!(verified["destination"], next, "{verified}");
        assert_eq!(verified["through"], last.0);
        assert_eq!(verified["work_pages"][0], verified["work"]);
        for action in verified["actions"].as_array().unwrap() {
            let index = action["work_page"].as_u64().unwrap() as usize;
            assert!(verified["work_pages"][index - 1].is_string());
        }
        assert_eq!(verified["end"], end);
        assert_eq!(verified["installed"], false);
        assert_eq!(
            verified["fork"],
            if different {
                json!(omitted)
            } else {
                Value::Null
            }
        );
    }
    let (_, again) = a
        .cli(
            &[
                "operator",
                "succession",
                "--config",
                config,
                "--space",
                name,
            ],
            None,
        )
        .await;
    let renewed = recovery_step(
        &a,
        json!({"step":"certify","offer":again["offer"],"ballots":votes}),
    )
    .await;
    assert_eq!(renewed["result"]["space"], next);
    assert_ne!(renewed["result"]["handovers"], saved["result"]["handovers"]);
    a.restart().await;
    assert_eq!(renewed, recovery_step(&a, complete.clone()).await);
    // Even a complete quorum is not a member roster accepted by the operator.
    let submit = [
        "operator",
        "succession",
        "--config",
        config,
        "--agreements",
        file.to_str().unwrap(),
    ];
    let (_, premature) = a.cli(&submit, None).await;
    assert_eq!(premature["reply"]["status"], "reported", "{premature}");
    assert!(again["agreed_destination"].is_null());
    let certificate = &renewed["result"]["handovers"][0]["text"];
    let agree = json!({"step":"agree","certificate":certificate});
    let assemble = |agreements: Value| json!({"step":"assemble","certificate":certificate,"agreements":agreements});
    // Even all the appointment signatures cannot admit a single principal.
    let missing = recovery_step(&a, assemble(json!([]))).await;
    assert_eq!(missing["outcome"], "policy-denied", "{missing}");
    let repeated = recovery_step(&a, assemble(json!([agreements[0], agreements[0]]))).await;
    assert_eq!(repeated["outcome"], "policy-denied", "{repeated}");
    for person in [&mut a, &mut b].into_iter().chain(founder.iter_mut()) {
        let request = assemble(json!(agreements));
        let full = recovery_step(person, request.clone()).await;
        assert_eq!(full["result"]["space"], next, "{full}");
        person.restart().await;
        assert_eq!(full, recovery_step(person, request).await);
        fs::write(&file, json!({"reply":full}).to_string()).unwrap();
        let (_, accepted) = person.cli(&submit, None).await;
        assert_eq!(accepted["agreed_destination"], next, "{accepted}");
        assert_eq!(accepted["installed"], false);
        // Reopen the operator without the handover file after a lost reply.
        fs::remove_file(&file).unwrap();
        let (_, restored) = person
            .cli(
                &[
                    "operator",
                    "succession",
                    "--config",
                    config,
                    "--space",
                    name,
                ],
                None,
            )
            .await;
        assert_eq!(restored["agreed_destination"], next, "{restored}");
        let view = done(person, &["space", "recovery", next.as_str().unwrap()]).await;
        let destination = next.as_str().unwrap();
        let starting = &view["prepared"];
        assert_eq!(starting["invitation_only"], true);
        assert_eq!(starting["approval_threshold"], 1);
        assert_eq!(starting["creator"], logical_creator);
        if team {
            let holders = starting["role_holders"]["deputies"].as_array().unwrap();
            assert_eq!(holders.len(), 2);
            assert!(
                holders.contains(&json!(alice.principal))
                    && holders.contains(&json!(bob.principal))
            );
            assert_ne!(starting["creator"], json!(alice.principal));
        }
        let settings = done(person, &["space", "get", destination]).await;
        assert_eq!(settings["space"], name);
        assert!(
            settings["agents_held"]
                .as_str()
                .unwrap()
                .contains("read-only")
        );
        let mut edit: Value = serde_json::from_str(&write("new", Value::Null)).unwrap();
        edit["space"] = next.clone();
        let (_, denied) = person
            .cli(&["state", "write", "--args", &edit.to_string()], None)
            .await;
        assert_eq!(denied["reply"]["outcome"], "capability-absent", "{denied}");
        assert!(
            denied["reply"]["reason"]
                .as_str()
                .unwrap()
                .contains("read-only")
        );
        let search =
            |q: &str| json!({"space":destination,"query":q,"page":{"limit":8}}).to_string();
        let common = done(
            person,
            &["message", "search", "--args", &search("agreed stretch")],
        )
        .await;
        assert_eq!(common["items"][0]["message"]["space"], name, "{common}");
        assert_eq!(common["items"][0]["message"]["seq"], marker.0);
        for omitted in ["missing end", "other ending"] {
            let found = done(person, &["message", "search", "--args", &search(omitted)]).await;
            assert_eq!(found["items"], json!([]), "{found}");
        }
        if !team {
            let recovered = done(person, &["state", "read", "--args", &read(destination)]).await;
            assert_eq!(recovered["space"], name);
            assert_eq!(recovered["seq"], prior);
            assert_eq!(recovered["value"]["value"], "market");
            let history = done(person, &["state", "history", "--args", &read(destination)]).await;
            assert_eq!(history["items"], json!([recovered]));
        } else {
            assert_eq!(view["prepared"]["name"], "team");
            let query = json!({"space":destination,"role":"deputies"});
            let deputies = done(person, &["role", "get", "--args", &query.to_string()]).await;
            assert_eq!(deputies["space"], name);
            for deputy in [alice.principal, bob.principal] {
                assert!(
                    deputies["holders"]
                        .as_array()
                        .unwrap()
                        .contains(&json!(deputy))
                );
            }
            assert!(
                view["prepared"]["roles"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("deputies"))
            );
        }
        let history = &view["recovered_from"];
        assert_eq!(history["source"], name);
        assert_eq!(history["agreed"], last.0);
        let refs = history["carried"].as_array().unwrap();
        assert!(refs.iter().any(|r| r["seq"] == marker.0));
        assert!(
            refs.iter()
                .all(|r| r["space"] == name && r["seq"].as_u64().unwrap() <= last.0)
        );
    }
    // All of the members now hold the same archive. Its organizer
    // cannot issue the original creator's rights or answer for a peer.
    let invitations = json!({"step":"invitations","space":next});
    let no = recovery_step(&b, invitations.clone()).await;
    assert_eq!(no["outcome"], "policy-denied", "{no}");
    let (issued, creator) = if let Some(owner) = &mut founder {
        let no = recovery_step(&a, invitations.clone()).await;
        assert_eq!(no["outcome"], "policy-denied", "{no}");
        (
            recovery_step(owner, invitations.clone()).await,
            survivors[2].clone(),
        )
    } else {
        (
            recovery_step(&a, invitations.clone()).await,
            json!(alice.principal),
        )
    };
    assert_eq!(issued["result"]["space"], next, "{issued}");
    let issuer = founder.as_mut().unwrap_or(&mut a);
    issuer.restart().await;
    assert_eq!(issued, recovery_step(issuer, invitations.clone()).await);
    let letters = issued["result"]["handovers"].as_array().unwrap();
    assert_eq!(letters.len(), if founder.is_some() { 2 } else { 1 });
    let mut answers = Vec::new();
    for (member, principal) in [(&mut a, alice.principal), (&mut b, bob.principal)] {
        if creator == json!(principal) {
            continue;
        }
        let letter = letters
            .iter()
            .find(|h| h["to"] == json!(principal))
            .unwrap();
        let args = json!({"step":"consent","invitation":letter["text"]});
        if let Some(other) = letters.iter().find(|h| h["to"] != json!(principal)) {
            let wrong =
                recovery_step(member, json!({"step":"consent","invitation":other["text"]})).await;
            assert_eq!(wrong["outcome"], "not-admitted", "{wrong}");
        }
        let reply = recovery_step(member, args.clone()).await;
        let returned = &reply["result"]["handovers"][0];
        assert_eq!(returned["to"], creator, "{reply}");
        member.restart().await;
        assert_eq!(reply, recovery_step(member, args).await);
        let bytes = data_encoding::BASE64
            .decode(returned["text"].as_str().unwrap().as_bytes())
            .unwrap();
        let offer: rtk_sdk::JoinOffer = rtk_codec::from_slice(&bytes).unwrap();
        assert_eq!(offer.certificate.statement.principal, principal);
        assert_eq!(json!(offer.consent.statement.space), next);
        assert_eq!(
            json!(offer.invitation.statement.policy.creator),
            logical_creator
        );
        assert_eq!(
            offer.invitation.statement.policy.policy.join_mode,
            rtk_proto::JoinMode::InviteOnly
        );
        assert!(offer.invitation.statement.policy.grants.is_empty());
        assert!(offer.invitation.statement.policy.succession.is_none());
        assert_eq!(
            offer
                .invitation
                .statement
                .policy
                .roles
                .contains_key("deputies"),
            team
        );
        assert!(offer.permission.is_some());
        answers.push((principal, returned["text"].clone()));
    }
    assert_eq!(answers.len(), letters.len());
    let excluded = if let Some(former) = &mut absent {
        let key = provisioned::device_key(former).await;
        let left = recovery_step(former, agree).await;
        assert_eq!(left["outcome"], "not-admitted", "{left}");
        let reason = left["reason"].as_str().unwrap();
        assert!(reason.contains("cannot join the recovered group later"));
        assert!(reason.contains("start another group on a working home service"));
        Some(replacement::member(former, key))
    } else {
        None
    };
    assert_eq!(renewed, recovery_step(&a, complete).await);
    let opening = json!({"step":"opening","space":next});
    let no = recovery_step(&b, opening.clone()).await;
    assert_eq!(no["outcome"], "policy-denied", "{no}");
    if delayed {
        drop(b.process.take());
    }
    let organizer = founder.as_mut().unwrap_or(&mut a);
    // A new agreement cannot by itself authorize retiring the old log.
    let unavailable = recovery_step(organizer, opening).await;
    assert_eq!(
        unavailable["outcome"], "policy-input-stale",
        "{unavailable}"
    );
    assert!(unavailable["reason"].as_str().unwrap().contains("home"));
    let check_old = [
        "operator",
        "succession",
        "--config",
        config,
        "--space",
        name,
    ];
    let (_, still) = organizer.cli(&check_old, None).await;
    assert_eq!(still["through"], offer["through"]);
    assert_eq!(still["agreed_destination"], next, "{still}");
    let home = succession::home_service(&env, organizer, 0).await;
    if delayed {
        expired_before_retirement(organizer, &next, config, &file).await;
        let (_, intact) = organizer.cli(&check_old, None).await;
        assert_eq!(intact["through"], offer["through"]);
        assert_eq!(intact["agreed_destination"], next, "{intact}");
    }
    let ready = succession::open_after_stops(organizer, name, &next, &file, config).await;
    if !team {
        let kept = done(organizer, &["state", "read", "--args", &read(name)]).await;
        assert_eq!(kept["space"], name);
        assert_eq!(kept["seq"], prior);
        assert_eq!(kept["value"]["value"], "market");
    }
    let (_, blocked) = organizer
        .cli(&["send", "--space", name, "--text", "retired"], None)
        .await;
    assert_eq!(blocked["reply"]["status"], "reported", "{blocked}");
    drop(home);
    let elapsed = if delayed { SIX_MINUTES } else { 0 };
    let (_new, addr, mode) = Process::broker_at(
        std::path::Path::new(config),
        &env.path("captures"),
        None,
        false,
        elapsed,
    )
    .await;
    assert_eq!(mode, "Serving");
    let _returned = if delayed {
        organizer.restart_at(elapsed).await;
        let args = json!({"step":"admit","offer":answers[0].1});
        until("expired home check stops admission", async || {
            let blocked = recovery_step(organizer, args.clone()).await;
            assert_ne!(blocked["status"], "completed", "{blocked}");
            blocked["outcome"] == "policy-input-stale"
                && blocked["reason"]
                    .as_str()
                    .is_some_and(|r| r.contains("home"))
        })
        .await;
        Some(succession::home_service(&env, organizer, elapsed).await)
    } else {
        None
    };
    // Hold the agent's consent until well after its one-hour approval.
    let late = delayed.then(|| answers.pop().unwrap());
    let other = two_pending.then(|| answers.pop().unwrap());
    let mut welcomes = Vec::new();
    for (principal, answer) in answers {
        let point = delayed.then_some("succession.admission_saved");
        let welcome = succession::admit_after_stop(organizer, principal, answer, point).await;
        welcomes.push((principal, welcome));
    }
    let dest = next.as_str().unwrap();
    // The replacement and all three participants advance together.
    // A subsequent daemon restart must not renew an expired deputy role.
    let mut _serving = if let Some((agent, prior)) = late {
        assert_eq!(agent, bob.principal);
        drop(_new);
        drop(_returned);
        if two_pending {
            // The archive's expired file is still on disk after the inventory
            // commit. The next startup must finish removing it.
            let mut command = rtk_testkit::crash_command(support::timed_binary("rtk-broker").await);
            command
                .arg(config)
                .env_clear()
                .env("RTK_TEST_ELAPSED_MS", succession::THREE_DAYS.to_string())
                .env("RTK_FAILPOINTS", "blob.after_inventory_delete=crash");
            let mut interrupted = Process::spawn(command, &env.path("captures"), "archive");
            assert!(!interrupted.wait().await.success());
            let stderr = interrupted.stderr();
            assert!(
                String::from_utf8_lossy(&stderr)
                    .contains("rtk failpoint blob.after_inventory_delete: crash")
            );
            assert_eq!(chunks(), 2);
        }
        let (next_server, bound, _) = Process::broker_at(
            std::path::Path::new(config),
            &env.path("captures"),
            None,
            false,
            succession::THREE_DAYS,
        )
        .await;
        assert_eq!(bound, addr);
        let organizer = founder.as_mut().unwrap();
        organizer.restart_at(succession::THREE_DAYS).await;
        a.restart_at(succession::THREE_DAYS).await;
        b.restart_at(succession::THREE_DAYS).await;
        let mut home = succession::home_with_lookup(
            &env,
            organizer,
            succession::THREE_DAYS,
            two_pending.then_some(agent),
        )
        .await;
        if let Some((peer, answer)) = other {
            assert_eq!(peer, alice.principal);
            let answer = renew_answer(
                &mut a,
                &ka,
                &alice,
                organizer,
                &next,
                &ready["receipt"],
                answer,
            )
            .await;
            let welcome = succession::admit_after_stop(
                organizer,
                peer,
                answer,
                Some("succession.admission_saved"),
            )
            .await;
            welcomes.push((peer, welcome));
        }
        let list = recovery_step(organizer, invitations).await;
        let remaining = list["result"]["handovers"].as_array().unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0]["to"], json!(agent));
        let answer = renew_answer(
            &mut b,
            &kb,
            &bob,
            organizer,
            &next,
            &ready["receipt"],
            prior,
        )
        .await;
        if two_pending {
            let blocked = recovery_step(organizer, json!({"step":"admit","offer":answer})).await;
            assert_eq!(blocked["outcome"], "policy-input-stale", "{blocked}");
            assert!(
                blocked["reason"].as_str().unwrap().contains("lookup"),
                "{blocked}"
            );
            drop(home);
            home = succession::home_service(&env, organizer, succession::THREE_DAYS).await;
        }
        let welcome = succession::admit_after_stop(
            organizer,
            agent,
            answer,
            Some("succession.admission_applied"),
        )
        .await;
        welcomes.push((agent, welcome));
        drop(home);
        next_server
    } else {
        _new
    };
    for (principal, welcome) in welcomes {
        let who = if principal == alice.principal {
            &mut a
        } else {
            &mut b
        };
        let enter = json!({"step":"enter","welcome":welcome,"receipt":ready["receipt"]});
        let joined = recovery_step(who, enter.clone()).await;
        assert_eq!(joined["result"]["space"], next, "{joined}");
        let mut voters = [alice.principal, bob.principal];
        voters.sort();
        assert_eq!(joined["result"]["voters"], json!(voters));
        let inspected = done(who, &["space", "recovery", dest]).await;
        assert_eq!(inspected["recovered_from"]["voters"], json!(voters));
        if delayed {
            succession::no_admin(who, dest, principal).await;
        }
        who.restart().await;
        assert_eq!(joined, recovery_step(who, enter).await);
        if delayed {
            succession::no_admin(who, dest, principal).await;
        }
    }
    succession::send_after_growth(&a, &ka, alice.device, dest, "on the new writer").await;
    receives(&b, "on the new writer").await;
    if different {
        let view = done(&b, &["space", "get", dest]).await;
        let label = view["label_text"].as_str().unwrap();
        assert!(
            label.contains("after one day") && label.contains("7 days"),
            "{label}"
        );
    }
    succession::send_after_growth(&b, &kb, bob.device, dest, "answer in the new group").await;
    receives(&a, "answer in the new group").await;
    if !team {
        // §18.4. The new group's own files are checked at every start, like those of its past.
        let own = json!({"space":dest,"text":"a file of the new group","idempotency_key":rtk_types::RequestId::from_bytes([55;16]),
            "attachments":[{"name":"new.txt","media_type":"text/plain","source":{"kind":"inline","data":data}}]});
        let own = done(&a, &["send", "--args", &own.to_string()]).await["message"].clone();
        receives(&b, "a file of the new group").await;
        let read = json!({"message":own,"index":0,"offset":0,"length":17}).to_string();
        let read = ["attachment", "read", "--args", &read];
        drop(_serving);
        let group: rtk_types::SpaceId = dest.parse().unwrap();
        let folder = data_encoding::HEXLOWER.encode(group.as_bytes());
        fs::remove_dir_all(state.join("blobs").join(folder)).unwrap();
        (_serving, _, _) = Process::broker(
            std::path::Path::new(config),
            &env.path("captures"),
            None,
            false,
        )
        .await;
        b.restart().await;
        until("both members' lost file is counted", async || {
            let (_, seen) = b.cli(&["space", "recovery", dest], None).await;
            seen["reply"]["result"]["lost_files"]["withheld"] == 1
        })
        .await;
        let (_, gone) = b.cli(&read, None).await;
        assert_eq!(gone["reply"]["outcome"], "not-found", "{gone}");
        let reason = gone["reply"]["reason"].as_str().unwrap();
        assert!(reason.contains("share it again"), "{gone}");
        a.restart().await;
        succession::send_once(&a, dest, "after the loss").await;
        receives(&b, "after the loss").await;
    }
    if offline {
        let (_, reply) = a.cli(&["send", "--args", &unsent], None).await;
        assert_eq!(reply["reply"]["outcome"], "policy-denied", "{reply}");
        let query = json!({"space":dest,"query":"held offline","page":{"limit":8}}).to_string();
        assert_eq!(
            done(&b, &["message", "search", "--args", &query]).await["items"],
            json!([])
        );
    }
    if two_pending {
        let query =
            json!({"space":space,"query":"temporary document","page":{"limit":8}}).to_string();
        until(
            "timed file and timed message removed from source storage",
            async || {
                chunks() == 0
                    && done(&b, &["message", "search", "--args", &query]).await["items"]
                        == json!([])
            },
        )
        .await;
    }
    if !team {
        let read = json!({"message":archive,"index":0,"offset":0,"length":17}).to_string();
        let (_, fetched) = b.cli(&["attachment", "read", "--args", &read], None).await;
        let burn = json!({"message":archive}).to_string();
        let (_, burned) = a.cli(&["burn", "--args", &burn], None).await;
        assert_eq!(
            fetched["reply"]["result"]["data"], data,
            "{fetched} {burned}"
        );
        assert_eq!(burned["reply"]["status"], "completed", "{burned}");
        let query =
            json!({"space":space,"query":"archive document","page":{"limit":8}}).to_string();
        until(
            "the peer lost the old message and the server erased the file",
            async || {
                chunks() == 0
                    && done(&b, &["message", "search", "--args", &query]).await["items"]
                        == json!([])
            },
        )
        .await;
        b.restart().await;
        assert_eq!(
            done(&b, &["message", "search", "--args", &query]).await["items"],
            json!([])
        );
        assert_ne!(
            b.cli(&["attachment", "read", "--args", &read], None)
                .await
                .1["reply"]["status"],
            "completed"
        );
    }
    // Replay an archive burn into a primary from before it. Take this
    // snapshot after the first burn retired the file inventory entry.
    let replay = if !team && env.backend == Backend::Sqlite {
        let backup = common::snapshot_primary(&env, "before_archive_burn").await;
        let burn = json!({"message":agreed}).to_string();
        done(&a, &["burn", "--args", &burn]).await;
        Some(backup)
    } else {
        None
    };
    if let Some(writer) = writer {
        let saved = recovery_step(&b, json!({"step":"decision","space":name})).await;
        let text = saved["result"]["handovers"][0]["text"].as_str().unwrap();
        let bytes = data_encoding::BASE64.decode(text.as_bytes()).unwrap();
        let signed: rtk_proto::Signed<rtk_broker::succession::Installed> =
            rtk_codec::from_slice(&bytes).unwrap();
        let mut proof = signed.verify(&writer.verifying_key()).unwrap().clone();
        proof.0.anchor.hash[0] ^= 1;
        check_installation_conflict(&mut b, dest, proof, &writer).await;
    }
    let mut serving_id = id.to_owned();
    if different {
        let query = rtk_api::dto::AuthorityRequest {
            space: dest.parse().unwrap(),
            principal: alice.principal,
            operation: None,
            thread: None,
        };
        let rights = completed(a.call::<ops::AuthorityGet>(&query).await).rights;
        assert!(!rights.iter().any(|r| r.as_str() == "invite"));
        assert!(rights.iter().any(|r| r.as_str() == "space:admin"));
        // Appoint a third server for the fresh group. It must also
        // carry the first archive, including the obligation to erase.
        fs::write(
            &alternate,
            fs::read_to_string(config)
                .unwrap()
                .replace("successor = 2", "successor = 3"),
        )
        .unwrap();
        let third = alternate.to_str().unwrap();
        let (_, candidate) = a
            .cli(&["operator", "succession", "--config", third], None)
            .await;
        serving_id = candidate["broker"].as_str().unwrap().to_owned();
        done(&a, &["space", "successors", dest, "--name", &serving_id]).await;
        until("the second voter sees the next server", async || {
            let (_, answer) = b.cli(&["space", "successors", dest], None).await;
            answer["reply"]["result"]["successors"][0]["broker"] == serving_id.as_str()
        })
        .await;
        if matches!(loss, Loss::Again) {
            drop(b.process.take());
            succession::send_once(&a, dest, "another unshared end").await;
        }
        support::wait_for_audit(&state, dest.parse().unwrap()).await;
        drop(_serving);
        let (_, offer) = a
            .cli(
                &["operator", "succession", "--config", third, "--space", dest],
                None,
            )
            .await;
        assert_eq!(offer["broker"], serving_id, "{offer}");
        if matches!(loss, Loss::Again) {
            b.restart().await;
            let history = json!({"step":"history","offer":offer["offer"]});
            let handover = |reply: Value| {
                let text = &reply["result"]["handovers"][0]["text"];
                assert!(text.is_string(), "{reply}");
                text.clone()
            };
            let left = handover(recovery_step(&a, history.clone()).await);
            let right = handover(recovery_step(&b, history).await);
            let appoint = json!({"step":"appoint","offer":offer["offer"],"reports":[left,right],"members":[alice.principal,bob.principal]});
            let draft = recovery_step(&a, appoint.clone()).await;
            let final_space = draft["result"]["space"].clone();
            let approve = json!({"step":"agree","certificate":handover(draft)});
            let mut votes = Vec::new();
            let mut agreements = Vec::new();
            for request in [approve, appoint.clone()] {
                let mut request = request;
                if !votes.is_empty() {
                    request["agreements"] = json!(votes);
                    agreements = std::mem::take(&mut votes);
                }
                for (person, key, device) in [(&a, &ka, alice.device), (&b, &kb, bob.device)] {
                    let pending = recovery_step(person, request.clone()).await;
                    separated(person, key, device, &pending["result"]["proposal"]).await;
                    votes.push(handover(recovery_step(person, request.clone()).await));
                }
            }
            let certificate = handover(
                recovery_step(
                    &a,
                    json!({"step":"certify","offer":offer["offer"],"ballots":votes}),
                )
                .await,
            );
            let assembly =
                json!({"step":"assemble","certificate":certificate,"agreements":agreements});
            for person in [&a, &b] {
                let result = recovery_step(person, assembly.clone()).await;
                assert_eq!(result["result"]["space"], final_space, "{result}");
                fs::write(&file, json!({"reply":result}).to_string()).unwrap();
            }
            let accepted = a
                .cli(
                    &[
                        "operator",
                        "succession",
                        "--config",
                        third,
                        "--agreements",
                        file.to_str().unwrap(),
                    ],
                    None,
                )
                .await
                .1;
            assert_eq!(accepted["agreed_destination"], final_space, "{accepted}");
            let invitation = handover(
                recovery_step(&a, json!({"step":"invitations","space":final_space})).await,
            );
            let consent = handover(
                recovery_step(&b, json!({"step":"consent","invitation":invitation})).await,
            );
            let _home = succession::home_service(&env, &a, 0).await;
            let ready =
                succession::open_after_stops(&mut a, dest, &final_space, &file, third).await;
            let (_last, _, _) =
                Process::broker(&alternate, &env.path("captures"), None, false).await;
            let welcome = succession::admit_after_stop(&mut a, bob.principal, consent, None).await;
            let entered = recovery_step(
                &b,
                json!({"step":"enter","welcome":welcome,"receipt":ready["receipt"]}),
            )
            .await;
            assert_eq!(entered["result"]["space"], final_space, "{entered}");
            b.restart().await;
            succession::send_after_growth(
                &a,
                &ka,
                alice.device,
                final_space.as_str().unwrap(),
                "after two fresh groups",
            )
            .await;
            receives(&b, "after two fresh groups").await;
            done(
                &a,
                &["burn", "--args", &json!({"message":agreed}).to_string()],
            )
            .await;
            until("the oldest archive follows both retirements", async || {
                let search =
                    json!({"space":space,"query":"agreed stretch","page":{"limit":8}}).to_string();
                done(&b, &["message", "search", "--args", &search]).await["items"] == json!([])
            })
            .await;
            return;
        }
        let path = env.path("next-offer.json");
        fs::write(&path, serde_json::to_vec(&offer).unwrap()).unwrap();
        let file = path.to_str().unwrap();
        let left = approve(&a, &ka, alice.device, dest, file, &offer).await;
        let right = approve(&b, &kb, bob.device, dest, file, &offer).await;
        let first = env.path("next-left.json");
        let second = env.path("next-right.json");
        fs::write(&first, serde_json::to_vec(&left).unwrap()).unwrap();
        fs::write(&second, serde_json::to_vec(&right).unwrap()).unwrap();
        let (_, result) = a
            .cli(
                &[
                    "operator",
                    "succession",
                    "--config",
                    third,
                    "--vote",
                    first.to_str().unwrap(),
                    "--vote",
                    second.to_str().unwrap(),
                ],
                None,
            )
            .await;
        assert_eq!(result["installed"], true, "{result}");
        (_serving, _, _) = Process::broker(&alternate, &env.path("captures"), None, false).await;
        until("both members accept the second appointment", async || {
            for person in [&a, &b] {
                let (_, view) = person.cli(&["space", "successors", dest], None).await;
                if view["reply"]["result"]["current"] != serving_id.as_str() {
                    return false;
                }
            }
            true
        })
        .await;
        succession::send_once(&a, dest, "after two appointments").await;
        receives(&b, "after two appointments").await;
        done(
            &a,
            &["burn", "--args", &json!({"message":agreed}).to_string()],
        )
        .await;
        let search = json!({"space":space,"query":"agreed stretch","page":{"limit":8}}).to_string();
        until("an archive deletion follows the new holder", async || {
            done(&b, &["message", "search", "--args", &search]).await["items"] == json!([])
        })
        .await;
    }
    // The protocol client continues the daemon's sender chain in this group.
    let checkpoint = if different {
        let request = rtk_api::dto::CheckpointRequest {
            space: dest.parse().unwrap(),
        };
        Some(
            completed(a.call::<ops::Checkpoint>(&request).await)
                .checkpoint
                .decode()
                .unwrap(),
        )
    } else {
        None
    };
    // Once every agreed Add is complete, check the serving broker itself.
    // Stop the original device so a duplicate session cannot explain a refusal.
    drop(a.process.take());
    let member = replacement::member(&a, ka);
    if let Some(former) = excluded {
        assert_eq!(Some(former.principal), omitted_person);
        replacement::not_admitted(&env, addr, &former).await;
    }
    for device in [
        member.device,
        rtk_types::DeviceId::from_bytes(common::random16()),
    ] {
        let other = replacement::new_key(&member, device);
        replacement::not_admitted(&env, addr, &other).await;
    }
    common::Client::connect(addr, &env.ca, &member)
        .await
        .close()
        .await;
    if let Some(checkpoint) = checkpoint {
        drop(b.process.take());
        let broker = rtk_proto::BrokerId::from_bytes(
            data_encoding::HEXLOWER
                .decode(serving_id.as_bytes())
                .unwrap()
                .try_into()
                .unwrap(),
        );
        fresh_landing(&env, addr, broker, &member, checkpoint, last).await;
    }
    if let Some(backup) = replay {
        use rtk_store::{PrimaryStore, SqlitePrimaryStore};
        drop(b.process.take());
        drop(_serving);
        let mut restored = rtk_broker::BrokerConfig::load(std::path::Path::new(config)).unwrap();
        let path = env.path(&backup.primary);
        let rtk_broker::config::StoreConfig::Sqlite { path: primary, .. } = &mut restored.store
        else {
            unreachable!()
        };
        *primary = path.clone();
        let restarted = rtk_broker::launch(&restored, false).await.unwrap();
        restarted.shutdown().await;
        let primary = SqlitePrimaryStore::open(path).unwrap();
        let rows = primary.read_space_from(space, marker, 4096).await.unwrap();
        assert!(
            !rows.is_empty(),
            "the excluded end remains in the original store"
        );
        assert!(
            rows.iter().all(|row| row.seq > marker && row.seq.0 <= end),
            "replay must erase the message without appending an archive notice"
        );
    }
}

/// §13.5, §18.4. The original server's position limits have no meaning
/// in the new group. Check the receiver’s landing acknowledgment directly
/// against the broker after both daemons stop.
async fn fresh_landing(
    env: &Env,
    addr: std::net::SocketAddr,
    broker: rtk_proto::BrokerId,
    member: &common::Identity,
    checkpoint: rtk_proto::Signed<rtk_proto::Checkpoint>,
    old_end: rtk_types::Seq,
) {
    use rtk_links::{LinkLevel, deposits::*, dropbox, endpoint};
    use rtk_proto::Signed;
    let checked = checkpoint.verify(&member.key.verifying_key()).unwrap();
    let space = checked.space;
    let sender = checked
        .chain_heads
        .iter()
        .find(|head| head.sender == member.device)
        .unwrap();
    let mut client =
        common::Client::connect_offering(addr, &env.ca, member, &["link.l1".parse().unwrap()])
            .await;
    let journal =
        rtk_store::SqliteJournalStore::open(env.path(&common::Stores::main(env).evidence)).unwrap();
    let (creation, declaration, fragment) =
        live_links::make_box(&journal, space, member, broker, false).await;
    let link: rtk_types::LinkId = live_links::call(
        &mut client,
        LinkLevel::L1,
        endpoint::CREATE,
        rtk_codec::to_vec(&creation).unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(link, declaration.link);
    let https = common::Https::new(addr, &env.ca);
    let url = live_links::url(link);
    let served = https.request("GET", &url, Vec::new(), &[]).await;
    let cert = &member.certificate.statement;
    let opened = dropbox::open_box(&served.body, &fragment, None, cert, link).unwrap();
    let post = opened.seal_external(b"first deposit").unwrap().ciphertext;
    let bearer = opened.credential.expose_for_redemption();
    let authorization = ("authorization", format!("Bearer {}", bearer.as_str()));
    let poster =
        tokio::spawn(async move { https.request("POST", &url, post, &[authorization]).await });
    async fn signed<
        T: rtk_proto::Statement + serde::Serialize,
        R: serde::de::DeserializeOwned + serde::Serialize,
    >(
        client: &mut common::Client,
        member: &common::Identity,
        op: &str,
        request: T,
    ) -> R {
        let body = rtk_codec::to_vec(&Signed::sign(request, &member.key).unwrap()).unwrap();
        live_links::call(client, LinkLevel::L1, op, body)
            .await
            .unwrap()
    }
    let head = tokio::time::timeout(support::WAIT, async {
        loop {
            let mut heads: Vec<DepositHead> =
                signed(&mut client, member, POLL, DepositPoll { space }).await;
            if let Some(head) = heads.pop() {
                break head;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    let task: DepositTask = signed(
        &mut client,
        member,
        FETCH,
        DepositFetch {
            space,
            link,
            task: head.id,
        },
    )
    .await;
    let acceptance = Signed::sign(
        dropbox::DepositAcceptance::of(&task.deposit, cert).unwrap(),
        &member.key,
    )
    .unwrap();
    let result: DepositResult = signed(
        &mut client,
        member,
        ACCEPT,
        DepositAccept {
            space,
            link,
            task: head.id,
            acceptance,
        },
    )
    .await;
    assert!(matches!(result, DepositResult::Redeemed { .. }));
    let spec = common::Spec {
        kind: rtk_types::Kind::External,
        request: task.request(),
        ..common::Spec::text()
    };
    let body = b"first deposit";
    let header = common::altered_header(member, space, &spec, body, |h| h.prev_link = sender.link);
    let message = common::message_with(header, space, checked.epoch, body);
    let accepted: rtk_proto::SendAccepted =
        common::open_or_refusal(&client.call(&message).await).unwrap();
    assert!(accepted.annotation.statement.seq < old_end);
    let (): () = signed(
        &mut client,
        member,
        LANDED,
        DepositLanded {
            space,
            link,
            task: head.id,
            header: message.header,
            annotation: accepted.annotation,
        },
    )
    .await;
    assert_eq!(poster.await.unwrap().status, 200);
    client.close().await;
}
