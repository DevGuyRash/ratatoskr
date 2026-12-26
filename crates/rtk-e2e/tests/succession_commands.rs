//! People move a direct conversation or a group after losing their broker (PRD §18.4, §19, C3).
#![cfg(target_os = "linux")]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "support/provisioned.rs"]
mod provisioned;
mod support;
#[path = "support/dropbox.rs"]
mod dropbox;

use common::{Backend, Env};
use rtk_api::{
    dto::{ConfirmRequest, UpRequest, UpResult},
    ops,
};
use serde_json::{Value, json};
use std::{fs, time::Duration};
use support::{Daemon, Process, completed};

async fn until(what: &str, mut check: impl AsyncFnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(120), async {
        while !check().await {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}"));
}

async fn up(person: &Daemon, remote: &str) -> UpResult {
    completed(
        person
            .call::<ops::Up>(&UpRequest {
                broker: Some(remote.into()),
                display_name: None,
            })
            .await,
    )
}

async fn done(person: &Daemon, args: &[&str]) -> Value {
    let (_, response) = person.cli(args, None).await;
    assert_eq!(response["reply"]["status"], "completed", "{response}");
    response["reply"]["result"].clone()
}

async fn receives(person: &Daemon, text: &str) {
    until(text, async || {
        let (_, reply) = person.cli(&["inbox"], None).await;
        reply["reply"]["result"]["messages"]
            .as_array()
            .is_some_and(|items| items.iter().any(|item| item["text"] == text))
    })
    .await;
}

async fn approve(
    person: &Daemon,
    key: &rtk_crypto::SigningKey,
    device: rtk_types::DeviceId,
    space: &str,
    file: &str,
    offer: &Value,
) -> Value {
    let checked = done(person, &["space", "successors", space, "--offer", file]).await;
    let candidate = &checked["successors"][0];
    assert_eq!(candidate["ready_for_approval"], true, "{checked}");
    assert_eq!(candidate["can_take_over"], false);
    let (_, asked) = person
        .cli(
            &["space", "approve-successor", space, "--offer", file],
            None,
        )
        .await;
    assert_eq!(asked["reply"]["outcome"], "ceremony-required", "{asked}");
    let proposal = asked["reply"]["proposal_id"].as_str().unwrap();
    let (_, shown) = person.cli(&["confirm", proposal], None).await;
    let words = shown["reply"]["reason"].as_str().unwrap();
    for id in [&checked["current"], &offer["broker"]] {
        assert!(words.contains(id.as_str().unwrap()), "{words}");
    }
    assert!(words.contains(&format!("through {}", offer["through"])));
    assert!(words.contains("both journals"));
    assert!(words.contains("expires after five minutes"));
    assert!(words.contains("can never take this space back"));
    let (_, code) = words.rsplit_once("Code: ").unwrap();
    let (_, shared) = person
        .cli(&["confirm", proposal, "--code", code], None)
        .await;
    assert_eq!(
        shared["reply"]["outcome"], "separation-required",
        "{shared}"
    );
    assert!(done(person, &["space", "successors", space]).await["vote"].is_null());
    let proposal = proposal.parse().unwrap();
    let (_, rendered, yes) = provisioned::confirmed(person, key, device, proposal).await;
    assert!(words.contains(rendered.trim()));
    let args = serde_json::to_string(&ConfirmRequest {
        proposal,
        confirmation: Some(yes),
        secret_grants: vec![],
    })
    .unwrap();
    done(person, &["confirm", "--args", &args]).await;
    let ballot = done(person, &["space", "successors", space]).await;
    assert!(ballot["vote"].is_string());
    ballot
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_people_replace_a_dead_server_and_a_closed_daemon_catches_up() {
    journey(Env::new(Backend::Sqlite).await.unwrap()).await;
    if let Some(env) = Env::new(Backend::Postgres).await {
        journey(env).await;
    }
}

async fn notify_preview(person: &Daemon, home: rtk_types::SpaceId, moved: rtk_types::SpaceId, cached: bool) {
    use rtk_api::dto::{NotifyAddRequest, NotifySpace, DigestChoice, DigestCadence, Platform, PreflightRequest, PreflightAction};
    for pair in [[home, moved], [moved, home]] {
        let notify = NotifyAddRequest {
            platform: Platform::Email,
            destinations: pair.into_iter().map(|space| NotifySpace {
                space,
                space_alias: if space == home { "notebook" } else { "conversation" }.into(),
            }).collect(),
            mentions: true,
            replies: false,
            sender_alias: false,
            choice: DigestChoice::EveryMessage,
            cadence: DigestCadence::Immediate,
            credential: Some(rtk_types::SecretHandleId::from_bytes([93;16])),
            target: "owner@example.test".into(),
        };
        let preview = completed(person.call::<ops::Preflight>(&PreflightRequest {
            action: PreflightAction::Notify(notify),
            cached_only: false,
        }).await);
        assert_eq!(preview.cached_only, cached);
        for space in pair {
            assert_eq!(preview.unknown.contains(&format!("notify policy refresh for {space:?}")), cached);
        }
    }
}

async fn journey(env: Env) {
    let (mut people, mut old, remote) = provisioned::moderated_team(&env, &["", ""], 0).await;
    let mut b = people.pop().unwrap();
    let mut a = people.pop().unwrap();
    let ka = provisioned::device_key(&mut a).await;
    let kb = provisioned::device_key(&mut b).await;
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
    let chat = done(&a, &["dm", &other.principal.to_string()]).await;
    let space = chat["space"].as_str().unwrap();
    let list = ["space", "successors", space];
    until("the peer joined the direct conversation", async || {
        b.cli(&list, None).await.1["reply"]["result"]["space"] == space
    })
    .await;
    let (state, replacement, address) = replacement_config(&env, &remote);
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
    let scope = rtk_codec::to_vec(&rtk_proto::Scope::Space(space.parse().unwrap())).unwrap();
    until("signed audit prefix", async || {
        let db = rusqlite::Connection::open_with_flags(
            state.join("audit.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        db.query_row(
            "SELECT EXISTS(SELECT 1 FROM audit_records WHERE scope=?1)",
            [&scope],
            |r| r.get::<_, bool>(0),
        )
        .unwrap()
    })
    .await;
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
    let (_, installed) = a.cli(&install(second), None).await;
    assert_eq!(installed["installed"], true, "{installed}");
    let (_new, addr, mode) =
        Process::broker(&replacement, &env.path("captures"), None, false).await;
    assert_eq!(mode, "Serving");
    assert_eq!(addr.to_string(), address);
    until("creator follows the installed server", async || {
        a.cli(&list, None).await.1["reply"]["result"]["current"] == id
    })
    .await;
    done(&a, &["send", "--space", space, "--text", "while closed"]).await;
    b.restart().await;
    receives(&b, "while closed").await;
    assert_eq!(done(&b, &list).await["current"], id);
    let read = serde_json::json!({"message":sent["message"],"index":0,"offset":0,"length":17});
    let fetched = done(&b, &["attachment", "read", "--args", &read.to_string()]).await;
    assert_eq!(fetched["data"], data);
    assert_eq!(fetched["complete"], true);
    done(&b, &["send", "--space", space, "--text", "back"]).await;
    receives(&a, "back").await;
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
    let explained = done(&a, &["explain", "--args", &trace]).await;
    assert!(
        !explained["unknown"]
            .to_string()
            .contains("current attempt and outcome journal"),
        "{explained}"
    );
    assert!(
        !explained["unknown"]
            .to_string()
            .contains("authority journal positions"),
        "{explained}"
    );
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
    // The recipient could have cached the plaintext. Check the actual server
    // chunk, not just the message that disappeared from the recipient's inbox.
    let dir = state
        .join("blobs")
        .join(data_encoding::HEXLOWER.encode(space_id.as_bytes()));
    let mut chunks = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path().join("0"))
        .filter(|chunk| chunk.is_file());
    let chunk = chunks.next().expect("uploaded ciphertext");
    assert!(chunks.next().is_none());
    let burn = json!({"message":sent["message"]}).to_string();
    done(&a, &["burn", "--args", &burn]).await;
    until("the successor deletes the burned attachment", async || {
        !chunk.try_exists().unwrap()
    })
    .await;
    assert!(!state.join("broker.seed").exists());
}

fn replacement_config<'a>(
    env: &Env,
    remote: &'a str,
) -> (std::path::PathBuf, std::path::PathBuf, &'a str) {
    let state = env.path("provisioned-broker");
    let replacement = state.join("replacement.toml");
    let address = remote
        .strip_prefix("wss://")
        .unwrap()
        .strip_suffix("/v1/ws")
        .unwrap();
    let text = fs::read_to_string(state.join("broker.toml"))
        .unwrap()
        .replace("127.0.0.1:0", address)
        .replace("Example Operator", "Replacement Operator")
        .replace("[state]\n", "[state]\nsuccessor = 2\n");
    fs::write(
        &replacement,
        text.lines()
            .filter(|line| !line.starts_with("bootstrap_kt"))
            .collect::<Vec<_>>()
            .join("\n"),
    )
    .unwrap();
    (state, replacement, address)
}

async fn join_group(owner: &Daemon, who: &Daemon, space: rtk_types::SpaceId) {
    use rtk_api::dto::{JoinDecisionRequest, JoinRequest, Reply, RequestRef};
    let ask = JoinRequest {
        space: Some(space),
        link: None,
        note: "joining the team".into(),
        introduction: None,
    };
    let requested = std::cell::Cell::new(None);
    until("the group accepts requests", async || {
        if let Reply::Completed { result } = who.call::<ops::Join>(&ask).await.reply {
            requested.set(Some(result.request));
            return true;
        }
        false
    })
    .await;
    let request = requested.get().unwrap();
    let approval = JoinDecisionRequest {
        space: None,
        request,
        approve: true,
        proposal: None,
    };
    until("the owner receives the request", async || {
        matches!(
            owner.call::<ops::JoinApprove>(&approval).await.reply,
            Reply::Reported {
                outcome: rtk_types::Outcome::DurablyQueued,
                ..
            }
        )
    })
    .await;
    until("the new member holds the group", async || {
        completed(
            who.call::<ops::RequestGet>(&RequestRef { space, request })
                .await,
        )
        .status
        .accepted
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_of_three_administrators_appoint_and_an_ordinary_member_follows() {
    use rtk_api::dto::{AuthorityRequest, CryptoProfile, HistoryPolicy, SpaceCreateRequest};
    use rtk_types::{Confidentiality, Discoverability};
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (people, mut old, remote) = provisioned::moderated_team(&env, &["", "", "", ""], 0).await;
    let [mut a, mut b, mut c, d]: [Daemon; 4] =
        people.try_into().unwrap_or_else(|_| panic!("four people"));
    let ka = provisioned::device_key(&mut a).await;
    let kb = provisioned::device_key(&mut b).await;
    let owner = up(&a, &remote).await;
    let deputy = up(&b, &remote).await;
    let absent = up(&c, &remote).await;
    up(&d, &remote).await;
    let mut policy = rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Team).policy;
    policy.discoverability = Discoverability::Unlisted;
    policy.join_mode = rtk_proto::JoinMode::RequestToJoin;
    policy.min_label = rtk_types::ConfidentialityLabel::Sealed;
    let group = completed(
        a.call::<ops::SpaceCreate>(&SpaceCreateRequest {
            name: "team".into(),
            template: "template.community".parse().unwrap(),
            confidentiality: Confidentiality::Sealed,
            discoverability: Discoverability::Unlisted,
            required_capabilities: vec![],
            required_proven: vec![],
            retention: None,
            policy: Some(policy),
            profile: CryptoProfile::Standard,
            history_policy: HistoryPolicy::None,
            archive_custodians: vec![],
            witnesses: None,
            kt_max_staleness: None,
            verified_within: None,
        })
        .await,
    )
    .space;
    let name = group.to_string();
    let space = name.as_str();
    for member in [&b, &c, &d] {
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
        &["space", "successors", space, "--name", id, "--quorum", "2"],
    )
    .await;
    assert!(
        plan["guidance"].as_str().unwrap().contains("2 of the 3"),
        "{plan}"
    );
    // Give an outside poster just the original box and its creator's
    // certificate. Neither the poster nor the URL changes during succession.
    let certificate = dropbox::creator(&a, &owner).await;
    let args = serde_json::to_string(&dropbox::plain_box(group)).unwrap();
    let created = done(&a, &["link", "create", "--args", &args]).await;
    let url = created["share_url"].as_str().unwrap();
    let link = serde_json::from_value(created["link"].clone()).unwrap();
    let opened = rtk_links::urls::OpenUrl::parse(url).unwrap();
    let poster = dropbox::holder_trusting(env.ca.cert_der().to_vec(), opened.fragment.origin().as_str());
    done(&a, &["send", "--space", space, "--text", "before loss"]).await;
    for member in [&b, &c, &d] {
        receives(member, "before loss").await;
    }
    drop(c.process.take());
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
            ],
            None,
        )
        .await;
    let path = env.path("group-offer.json");
    fs::write(&path, serde_json::to_vec(&offer).unwrap()).unwrap();
    let file = path.to_str().unwrap();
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
    let held = done(&d, &follow).await;
    assert!(held["vote"].is_null());
    until("the ordinary member follows the quorum", async || {
        d.cli(&["space", "successors", space], None).await.1["reply"]["result"]["current"] == id
    })
    .await;
    done(&d, &["send", "--space", space, "--text", "moved together"]).await;
    receives(&a, "moved together").await;
    receives(&b, "moved together").await;
    assert_eq!(dropbox::deposit(&poster, &certificate, url, link, b"delivered after takeover").await, Ok(200));
    let received = dropbox::search(&b, group, "takeover").await;
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].kind, rtk_types::Kind::External);
    assert_eq!(received[0].text.as_deref(), Some("delivered after takeover"));
}
