//! A person with two daemons (PRD §4.3) has one view of a view-once message between them (§8.4),
//! with the shipped programs alone: they link the second daemon, confirm it on a device no agent
//! reaches, ask to join a space with it, and read there. After a key rotation (§4.5)
//! existing, new and returning members enforce both copy restrictions (§12.9).
#![cfg(target_os = "linux")]
#[path = "support/org_daemons.rs"]
mod org_daemons;
#[path = "support/second_device.rs"]
mod second_device;
mod support;

use org_daemons::{another_daemon, completes, done, enrolled, eventually, joins, phone_of, reply};
use rtk_api::dto::{CryptoProfile, HistoryPolicy, SpaceCreateRequest};
use rtk_types::{Confidentiality, Discoverability};
use serde_json::json;
use support::Daemon;

/// §12.9, §13.9. The local authority was already serving handle requests when the
/// controllers moved. Adding the former public key cannot give it a private key again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_running_daemon_cannot_sign_with_a_controller_it_handed_over() {
    use rtk_api::{dto::ControllerView, ops};
    use rtk_proto::{ControllerSetChange, ControllerStatementBody};
    use support::completed;

    let daemon = Daemon::start().await;
    done(&daemon, &["up"]).await;
    let credential = daemon.public_bootstrap().identity.credential.statement;
    let principal = credential.principal_id;
    let working = credential.controller_set.unwrap().keys()[0].clone();
    let original = "original@local.invalid";
    let issue = json!({"principal": principal, "handle": original}).to_string();
    let issued = done(&daemon, &["handle", "issue", "--args", &issue]).await;
    assert_eq!(issued["canonical_handle"], original);

    let place = tempfile::tempdir().unwrap();
    let phone = phone_of(&daemon, &place.path().join("phone")).await;
    let current = async || {
        let view: ControllerView = completed(
            daemon
                .call::<ops::ControllerGet>(&rtk_api::dto::PrincipalRequest { principal })
                .await,
        );
        view.controller_set.decode().unwrap()
    };
    let moved = current().await;
    assert!(!moved.keys().contains(&working));
    let again = reply(&daemon, &["handle", "issue", "--args", &issue]).await;
    let change = ControllerStatementBody::ControllerChange {
        base_version: moved.version(),
        change: ControllerSetChange::AddKey(working.clone()),
        proposed_at: rtk_env::Clock::now(&rtk_env::SystemClock),
    };
    // A program asks for it, and the person signs what it asked for on their own device (§20.1).
    let asked = json!({"statement": {"principal": principal, "body": change}}).to_string();
    let asked = reply(&daemon, &["controller", "change", "--args", &asked]).await;
    assert_eq!(asked["outcome"], "ceremony-required", "{asked}");
    let proposal = json!({"proposal": asked["proposal_id"]}).to_string();
    let proposal = done(&daemon, &["proposal", "get", "--args", &proposal]).await;
    let (preview, signed) = phone.confirm(
        daemon.executable(),
        "sign",
        &proposal["proposal"].to_string(),
    );
    assert!(
        preview["local_context"]
            .as_str()
            .unwrap()
            .contains("local fingerprint")
    );
    let changed = reply(&daemon, &["controller", "change", "--args", &signed]).await;
    assert_eq!(changed["outcome"], "durably-queued");
    assert!(current().await.keys().contains(&working));

    let rename = json!({"principal": principal, "from": original,
        "to": "renamed@local.invalid", "forward_until": null})
    .to_string();
    let refused = reply(&daemon, &["handle", "rename", "--args", &rename]).await;
    assert_eq!(refused["outcome"], "separation-required");
    assert_eq!(again["outcome"], "separation-required");
    let lookup = json!({"handle": original}).to_string();
    let resolved = done(&daemon, &["handle", "resolve", "--args", &lookup]).await;
    assert_eq!(resolved["principal"], json!(principal));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_with_two_daemons_views_a_view_once_message_once() {
    // Four daemons share one loopback address and poll the same key log. Give
    // this temporary broker a lookup budget for all four during enrollment,
    // rotation and rejoining. Keep the embedded broker's ordinary SQLite journals.
    let alice = Daemon::start().await;
    let broker = alice.state.path().join("broker");
    rtk_ipc::ensure_secure_socket_dir(&broker).unwrap();
    std::fs::write(
        broker.join("journal.toml"),
        r#"[journal.authority]
backend = "sqlite"
path = "authority.db"
[journal.evidence]
backend = "sqlite"
path = "evidence.db"
[rate.lookups]
count = 1200
per_ms = 60000
"#,
    )
    .unwrap();
    done(&alice, &["up"]).await;
    let place = tempfile::tempdir().unwrap();
    let (bob, endpoint, up) = enrolled(&alice).await;
    // Nobody can confirm a change of the device's key before there is a device that decides, and
    // then a proposal is of no use (§20.1).
    let rotate = json!({ "device": up.device }).to_string();
    let rotate = ["device", "rotate", "--args", &rotate];
    let refused = reply(&bob, &rotate).await;
    assert_eq!(refused["outcome"], "separation-required", "{refused}");
    assert!(refused["proposal_id"].is_null(), "{refused}");
    let reason = refused["reason"].as_str().unwrap();
    assert!(reason.contains("rtk enroll --add-device"), "{refused}");
    // A space for several people needs its creator's controllers out of their agents' reach.
    let phone = phone_of(&bob, &place.path().join("bob")).await;
    // The org, which is Alice's, declares where each device is once it has read of it.
    done(&alice, &["up"]).await;
    eventually("the phone decides on the key", async || {
        let proposed = reply(&bob, &rotate).await;
        match proposed["outcome"] == "ceremony-required" && proposed["proposal_id"].is_string() {
            true => Ok(()),
            false => Err(proposed),
        }
    })
    .await;
    let laptop = another_daemon(&alice, &bob, &phone, &endpoint).await;

    let mut policy = rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Team).policy;
    policy.discoverability = Discoverability::Unlisted;
    policy.join_mode = rtk_proto::JoinMode::RequestToJoin;
    // A host-confidential space takes a request only once both sides compared a code.
    policy.min_label = rtk_types::ConfidentialityLabel::Sealed;
    let space = SpaceCreateRequest {
        external_rejoin: false,
        name: "team".into(),
        template: "template.community".parse().unwrap(),
        confidentiality: Confidentiality::Sealed,
        discoverability: Discoverability::Unlisted,
        required_capabilities: vec![],
        required_proven: Vec::new(),
        keep_little: false,
        default_burn: None,
        retention: None,
        policy: Some(policy),
        profile: CryptoProfile::Standard,
        history_policy: HistoryPolicy::None,
        archive_custodians: vec![],
        witnesses: None,
        kt_max_staleness: None,
        verified_within: None,
    };
    let space = serde_json::to_value(&space).unwrap();
    let space = completes(&bob, &["space", "create"], &space).await["space"].take();
    // Bob lets Alice in, and his own second daemon.
    joins(&alice, &bob, &space).await;
    joins(&laptop, &bob, &space).await;

    let message = json!({
        "space": space, "thread": null, "text": "for one pair of eyes",
        "idempotency_key": rtk_types::RequestId::from_bytes([1; 16]),
        "reply_to": null, "quote": null, "retention": null, "derivative_policy": null,
        "burn": {"triggers": ["view-once"]},
    })
    .to_string();
    let sent = reply(&alice, &["send", "--args", &message]).await;
    assert!(
        sent["status"] == "completed" || sent["outcome"] == "durably-queued",
        "{sent}"
    );
    let mut listed = Vec::new();
    for daemon in [&bob, &laptop] {
        let waiting = eventually("the message waits to be viewed", async || {
            let inbox = done(daemon, &["inbox"]).await;
            let messages = inbox["messages"].as_array().unwrap();
            messages
                .iter()
                .find(|message| message["state"] == "awaiting-view")
                .cloned()
                .ok_or(inbox)
        })
        .await;
        assert!(!waiting.to_string().contains("pair of eyes"), "{waiting}");
        listed.push(waiting["message"].clone());
    }
    assert_eq!(listed[0], listed[1]);
    let read = json!({"message": listed[0]}).to_string();
    let read = ["message", "read", "--args", &read];
    let shown = done(&bob, &read).await;
    assert_eq!(shown["text"], "for one pair of eyes");
    let refused = reply(&laptop, &read).await;
    assert_eq!(refused["outcome"], "target-burned", "{refused}");
    let again = reply(&bob, &read).await;
    assert_eq!(again["outcome"], "view-consumed-unconfirmed", "{again}");

    // Opening the file leaves the text for the same attempt. A second
    // device can replace that attempt only when another read is allowed.
    for (key, trigger) in [
        (2, json!("view-once")),
        (3, json!({"after-n-reads":{"n":2}})),
        (4, json!({"after-n-reads":{"n":3}})),
    ] {
        let data = data_encoding::BASE64.encode(b"one file");
        let sent = completes(
            &alice,
            &["send"],
            &json!({
                "space": space, "text": "file first",
                "idempotency_key": rtk_types::RequestId::from_bytes([key; 16]),
                "burn": {"triggers": [trigger]},
                "attachments": [{"name":"one.txt","media_type":"text/plain",
                    "source":{"kind":"inline","data":data}}]
            }),
        )
        .await;
        let target = &sent["message"];
        for daemon in [&bob, &laptop] {
            eventually("both devices see a waiting message", async || {
                let inbox = done(daemon, &["inbox"]).await;
                if inbox["messages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|item| item["state"] == "awaiting-view" && item["message"] == *target)
                {
                    Ok(())
                } else {
                    Err(inbox)
                }
            })
            .await;
        }
        let file = json!({"message":target, "index":0, "offset":0, "length":8}).to_string();
        let file = ["attachment", "read", "--args", &file];
        assert_eq!(done(&bob, &file).await["data"], data);
        let text = json!({"message":target}).to_string();
        let text = ["message", "read", "--args", &text];
        let (winner, loser) = if key == 2 {
            (&bob, &laptop)
        } else {
            (&laptop, &bob)
        };
        assert_eq!(done(winner, &text).await["text"], "file first");
        let refused = reply(loser, &text).await;
        if key == 4 {
            // The second view overtook Bob's first. Confirming his old
            // receipt must not spend the third view or keep its file offset.
            assert_eq!(refused["outcome"], "view-consumed-unconfirmed", "{refused}");
            assert_eq!(done(&bob, &file).await["data"], data);
            assert_eq!(done(&bob, &text).await["text"], "file first");
            assert_eq!(reply(&laptop, &file).await["outcome"], "target-burned");
            continue;
        }
        assert_eq!(refused["outcome"], "target-burned", "{refused}");
        assert_eq!(
            reply(winner, &text).await["outcome"],
            "view-consumed-unconfirmed"
        );
        assert_ne!(reply(&bob, &file).await["status"], "completed");
    }

    // They take one of their daemons out of the space, and the other one goes on there.
    let up = done(&laptop, &["up", "--broker", &endpoint]).await;
    let (group, person) = (space.as_str().unwrap(), up["principal"].as_str().unwrap());
    let device = up["device"].as_str().unwrap();
    let space_args = json!({"space":space}).to_string();
    let roster = done(&bob, &["space", "get", "--args", &space_args]).await;
    let since = roster["member_classes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["device"] == device)
        .unwrap()["since"]
        .as_u64()
        .unwrap()
        .to_string();
    let remove = [
        "space", "remove", group, person, "--device", device, "--since", &since,
    ];
    let refused = reply(&laptop, &remove).await;
    assert_eq!(refused["outcome"], "policy-denied", "{refused}");
    done(&bob, &remove).await;
    let ask = json!({ "space": space }).to_string();
    eventually("the laptop is out", async || {
        let seen = done(&laptop, &["space", "get", "--args", &ask]).await;
        match seen["removed"] == true {
            true => Ok(()),
            false => Err(seen),
        }
    })
    .await;
    let seen = done(&bob, &["space", "get", "--args", &ask]).await;
    assert_ne!(seen["removed"], true, "{seen}");

    // With the laptop out, rotate the key through the person's other device. Alice
    // sees both restrictions live. A stranger and the laptop get them on joining.
    let (guest, _, _) = enrolled(&alice).await;
    let _guest_phone = phone_of(&guest, &place.path().join("guest")).await;
    done(&alice, &["up"]).await;
    let certificate = done(&bob, &["device", "get", "--args", rotate[3]]).await;
    let certificate: rtk_api::dto::DeviceView = serde_json::from_value(certificate).unwrap();
    let before = certificate
        .certificate
        .decode()
        .unwrap()
        .statement
        .device_key;
    org_daemons::decided(&bob, &phone, &endpoint, &rotate).await;
    let threads = completes(
        &bob,
        &["thread", "list"],
        &json!({"space":space,"limit":10}),
    )
    .await;
    let thread = &threads["items"][0]["thread"];
    assert!(thread.is_string(), "{threads}");
    let current = reply(&bob, &["consent", "list", "--args", "{}"]).await;
    let mut version = match current["outcome"].as_str() {
        Some("not-found") => 0,
        _ => current["result"]["version"].as_u64().unwrap(),
    };
    let published = json!({"space":space,"principal":person});
    for closed in [
        json!(rtk_types::ThreadId::from_bytes([8; 16])),
        thread.clone(),
    ] {
        let args = json!({"base_version":version, "changes":[{
            "kind":"add-deny","subject":"anyone","action":"derivatives",
            "scope":{"thread":[space, closed]},"bridge":null
        }]})
        .to_string();
        let narrowed = reply(&bob, &["consent", "narrow", "--args", &args]).await;
        assert_eq!(narrowed["outcome"], "durably-queued", "{narrowed}");
        version += 1;
        eventually("the existing member reads the restriction", async || {
            let view = reply(
                &alice,
                &["consent", "list", "--args", &published.to_string()],
            )
            .await;
            if view["result"]["version"] == version {
                Ok(())
            } else {
                Err(view)
            }
        })
        .await;
    }
    joins(&guest, &bob, &space).await;
    joins(&laptop, &bob, &space).await;
    let original = json!({
        "space":space, "thread":thread, "text":"read these words",
        "idempotency_key":rtk_types::RequestId::from_bytes([2;16])
    });
    let sent = completes(&bob, &["send"], &original).await;
    assert!(!sent["message"].is_null(), "{sent}");
    for reader in [&alice, &guest, &laptop] {
        let rules = completes(reader, &["consent", "list"], &published).await;
        assert_eq!(rules["version"], version, "{rules}");
        let rules: rtk_api::dto::ConsentView = serde_json::from_value(rules).unwrap();
        assert!(rules.manifest.decode().unwrap().verify(&before).is_err());
        let target = json!({"message":sent["message"]});
        let read = completes(reader, &["message", "read"], &target).await;
        assert_eq!(read["text"], "read these words", "{read}");
        let quote = json!({
            "space":space, "thread":thread, "text":"reply",
            "idempotency_key":rtk_types::RequestId::from_bytes([3;16]),
            "reply_to":sent["message"], "quote":{"excerpt":{"text":"these words"}}
        })
        .to_string();
        let refused = reply(reader, &["send", "--args", &quote]).await;
        assert_eq!(
            refused["outcome"], "declined-by-recipient-policy",
            "{refused}"
        );
    }
}

/// §4.3, §6.11. An existing direct space reaches a linked daemon by the ordinary
/// admission path, without either participant manually inviting the new device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn conversations_linking_a_daemon_brings_the_existing_pair() {
    let founder = Daemon::start().await;
    let peer = done(&founder, &["up"]).await["principal"].take();
    let peer = org_daemons::text(&peer);
    let (first, endpoint, _) = enrolled(&founder).await;
    let direct = eventually("the founder accepts the conversation", async || {
        let result = reply(&first, &["dm", peer]).await;
        result["result"]["space"]
            .as_str()
            .map(str::to_owned)
            .ok_or(result)
    })
    .await;
    let place = tempfile::tempdir().unwrap();
    let phone = phone_of(&first, &place.path().join("controller")).await;
    done(&founder, &["up"]).await;
    let second = another_daemon(&founder, &first, &phone, &endpoint).await;

    let ask = json!({"space": direct}).to_string();
    let get = ["space", "get", "--args", &ask];
    let proposal = eventually("a join or a question on the new machine", async || {
        if reply(&second, &get).await["status"] == "completed" {
            return Ok(None);
        }
        let list = done(&second, &["airlock", "list"]).await;
        let item = list["held"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["space"] == direct);
        item.map(|item| Some(item["proposal"].clone())).ok_or(list)
    })
    .await;
    if let Some(proposal) = proposal {
        let request = json!({"proposal": proposal}).to_string();
        let shown = done(&second, &["proposal", "get", "--args", &request]).await;
        let (_, answer) = phone.confirm(second.executable(), "confirm", &shown.to_string());
        let accepted = reply(&second, &["confirm", "--args", &answer]).await;
        assert_eq!(accepted["outcome"], "durably-queued", "{accepted}");
    }
    eventually(
        "the original space is live on the linked machine",
        async || {
            let result = reply(&second, &get).await;
            (result["result"]["space"] == direct)
                .then_some(())
                .ok_or(result)
        },
    )
    .await;
    assert_eq!(done(&second, &["dm", peer]).await["space"], direct);
    let words = "from the linked machine";
    let sent = reply(&second, &["send", "--space", &direct, "--text", words]).await;
    assert!(
        sent["status"] == "completed" || sent["outcome"] == "durably-queued",
        "{sent}"
    );
    eventually("the peer reads what the second daemon sent", async || {
        let inbox = done(&founder, &["inbox"]).await;
        inbox["messages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["text"] == words)
            .then_some(())
            .ok_or(inbox)
    })
    .await;
}

/// §4.6. A local report suffices even while the authority still admits the device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn suspected_device_cannot_resume_with_its_certificate() {
    use rtk_types::{HasOutcome, Outcome};
    use rtkd_core::endpoint::EndpointRuntime;

    let mut daemon = Daemon::start().await;
    done(&daemon, &["up"]).await;
    drop(daemon.process.take());
    let state = daemon.state.path();
    for _ in 0..2 {
        let report = std::process::Command::new(daemon.executable())
            .args(["device", "suspect", "--state-dir"])
            .arg(state)
            .output()
            .unwrap();
        assert!(report.status.success(), "{report:?}");
        let error = EndpointRuntime::open(state)
            .await
            .err()
            .expect("must readmit");
        assert_eq!(error.outcome(), Outcome::NotAdmitted);
    }
}
