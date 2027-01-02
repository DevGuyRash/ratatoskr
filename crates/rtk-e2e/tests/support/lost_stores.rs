//! A server is gone with its disk. The two members of a direct conversation go on at the server that
//! they had named, which never gets anything of the old one (PRD §§7.7, 18.4).
use super::succession::{done, receives, recovery_step, send_after_growth, separated, until, up};
use super::{
    common::{self, Backend, Env, Stores},
    direct, dropbox, provisioned,
    support::{Daemon, Process, binary},
};
use serde_json::{Value, json};
use std::{fs, path::Path};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_conversation_goes_on_without_the_stores_and_without_any_home() {
    goes_on(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_lost_servers_authority_journal_still_counts() {
    goes_on(true).await;
}

/// A replacement on a machine of its own, with empty stores.
async fn elsewhere(env: &Env, old: &Path, remote: &str) -> std::path::PathBuf {
    let dir = env.path("elsewhere");
    let anchor = rtk_codec::from_slice(&fs::read(old.join("org.rce")).unwrap()).unwrap();
    let stores = Stores::named(env, "elsewhere").await;
    let config = common::write_config_for(env, &dir, &stores, &[&anchor], "");
    let address = remote
        .strip_prefix("wss://")
        .unwrap()
        .strip_suffix("/v1/ws")
        .unwrap();
    let members = fs::read_to_string(old.join("broker.toml"))
        .unwrap()
        .contains("member_operated_log = true");
    let state = if members {
        "[state]\nmember_operated_log = true\nsuccessor = 2\n"
    } else {
        "[state]\nsuccessor = 2\n"
    };
    let text = fs::read_to_string(&config)
        .unwrap()
        .replace("127.0.0.1:0", address)
        .replacen("[state]\n", state, 1);
    fs::write(&config, text).unwrap();
    config
}

async fn operator(person: &Daemon, args: &[&str]) -> Value {
    let (status, reply) = person.cli(&[&["operator"], args].concat(), None).await;
    assert!(status.success(), "{args:?}: {reply}");
    reply
}

/// The text that a completed step gives to one person.
fn handed(reply: &Value) -> Value {
    let text = &reply["result"]["handovers"][0]["text"];
    assert!(text.is_string(), "{reply}");
    text.clone()
}

async fn goes_on(journal: bool) {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (people, mut old, remote) = provisioned::direct_pair(&env).await;
    let [mut a, mut b]: [Daemon; 2] = people.try_into().unwrap_or_else(|_| panic!("two people"));
    let ka = provisioned::device_key(&mut a).await;
    let kb = provisioned::device_key(&mut b).await;
    let (alice, bob) = (up(&a, &remote).await, up(&b, &remote).await);
    let chat = direct(&a, &b, &alice, &bob, &kb).await;
    let name = chat["space"].as_str().unwrap();
    let space: rtk_types::SpaceId = name.parse().unwrap();

    let former = env.path("provisioned-broker");
    let config = elsewhere(&env, &former, &remote).await;
    let config = config.to_str().unwrap();
    let candidate = operator(&a, &["succession", "--config", config]).await;
    let id = candidate["broker"].as_str().unwrap();
    until("both people have joined", async || {
        b.cli(&["space", "successors", name], None).await.1["reply"]["result"]["space"] == name
    })
    .await;
    done(&a, &["space", "successors", name, "--name", id]).await;
    for person in [&a, &b] {
        until("everybody knows the plan", async || {
            person.cli(&["space", "successors", name], None).await.1["reply"]["result"]["successors"]
                .as_array()
                .is_some_and(|list| list.iter().any(|s| s["broker"] == id))
        })
        .await;
    }

    send_after_growth(&a, &ka, alice.device, name, "soon deleted").await;
    receives(&b, "soon deleted").await;
    send_after_growth(&a, &ka, alice.device, name, "agreed stretch").await;
    receives(&b, "agreed stretch").await;
    let agreed = dropbox::search(&b, space, "agreed stretch").await[0].message;
    drop(b.process.take());
    // The other person learns neither of the deletion nor of the last message before the loss.
    let deleted = dropbox::search(&a, space, "soon deleted").await[0].message;
    done(
        &a,
        &["burn", "--args", &json!({"message": deleted}).to_string()],
    )
    .await;
    until("the deletion is confirmed", async || {
        dropbox::search(&a, space, "soon deleted").await.is_empty()
    })
    .await;
    super::succession::send_once(&a, name, "missing end").await;
    until("the last message is accepted", async || {
        !dropbox::search(&a, space, "missing end").await.is_empty()
    })
    .await;
    super::succession::wait_for_audit(&former, space).await;
    old.signal(nix::sys::signal::Signal::SIGKILL);
    assert!(!old.wait().await.success());
    drop(old);
    let stores = Stores::main(&env);
    fs::remove_file(env.path(&stores.primary)).unwrap();
    fs::remove_file(env.path(&stores.evidence)).unwrap();
    fs::remove_file(former.join("broker.seed")).unwrap();
    if !journal {
        fs::remove_file(env.path(&stores.authority)).unwrap();
    }
    b.restart().await;

    // The operator sees what will be missing, and signs only with a second, explicit command.
    let report = recovery_step(
        &a,
        json!({"step": "rebuild", "space": space, "server": candidate["key"]}),
    )
    .await;
    handed(&report);
    let file = env.path("report.json");
    fs::write(&file, json!({"reply": report}).to_string()).unwrap();
    let old_config = former.join("broker.toml");
    let mut take = vec![
        "rebuild",
        "--config",
        config,
        "--report",
        file.to_str().unwrap(),
    ];
    if journal {
        take.extend(["--former", old_config.to_str().unwrap()]);
    }
    let shown = operator(&a, &take).await;
    assert_eq!(shown["accepted"], false, "{shown}");
    assert!(shown["offer"].is_null(), "{shown}");
    assert_eq!(shown["space"], name);
    assert!(
        shown["missing"].as_str().unwrap().contains("no file"),
        "{shown}"
    );
    take.push("--accept");
    let offer = operator(&a, &take).await;
    assert!(offer["offer"].is_string(), "{offer}");
    if journal {
        assert_eq!(offer["found"]["deleted"], 1, "{offer}");
        assert_eq!(offer["found"]["revoked"], json!([]), "{offer}");
    } else {
        assert!(offer["found"].is_null(), "{offer}");
    }

    // Each compares the operator's offer with the own copy, and both agree to what is lost.
    let history = json!({"step": "history", "offer": offer["offer"]});
    let reports = [
        handed(&recovery_step(&a, history.clone()).await),
        handed(&recovery_step(&b, history).await),
    ];
    let appoint = json!({"step": "appoint", "offer": offer["offer"], "reports": reports});
    let draft = recovery_step(&a, appoint.clone()).await;
    let agree = json!({"step": "agree", "certificate": handed(&draft)});
    let next = draft["result"]["space"].clone();
    assert_ne!(next, name);
    let mut agreements = Vec::new();
    for (person, key, device) in [(&a, &ka, alice.device), (&b, &kb, bob.device)] {
        let asked = recovery_step(person, agree.clone()).await;
        let words = separated(person, key, device, &asked["result"]["proposal"]).await;
        for loss in [
            "gone with everything it stored",
            "Files:",
            "Messages:",
            "Deletions:",
            "Spending limits start at zero",
            "Outside actions that were still running count as unknown",
            if journal {
                "own record was still readable"
            } else {
                "own record could not be read"
            },
        ] {
            assert!(words.contains(loss), "{loss}: {words}");
        }
        assert!(
            !words.contains("Existing budget balances remain"),
            "{words}"
        );
        agreements.push(handed(&recovery_step(person, agree.clone()).await));
    }
    let mut votes = Vec::new();
    for (person, key, device) in [(&a, &ka, alice.device), (&b, &kb, bob.device)] {
        let mut ask = appoint.clone();
        ask["agreements"] = json!(agreements);
        let asked = recovery_step(person, ask.clone()).await;
        let words = separated(person, key, device, &asked["result"]["proposal"]).await;
        assert!(
            words.contains(&format!("common history through {}", agreed.seq.0)),
            "{words}"
        );
        votes.push(handed(&recovery_step(person, ask).await));
    }
    let certify = json!({"step": "certify", "offer": offer["offer"], "ballots": votes});
    let certificate = handed(&recovery_step(&a, certify).await);
    let assemble =
        json!({"step": "assemble", "certificate": certificate, "agreements": agreements});
    let full = recovery_step(&a, assemble.clone()).await;
    handed(&full);
    handed(&recovery_step(&b, assemble).await);
    fs::write(&file, json!({"reply": full}).to_string()).unwrap();
    let agreements = [
        "succession",
        "--config",
        config,
        "--agreements",
        file.to_str().unwrap(),
    ];
    let accepted = operator(&a, &agreements).await;
    assert_eq!(accepted["agreed_destination"], next, "{accepted}");

    let letters = recovery_step(&a, json!({"step": "invitations", "space": next})).await;
    let consent = json!({"step": "consent", "invitation": handed(&letters)});
    let answer = handed(&recovery_step(&b, consent).await);
    // The organizer's own home was the lost server, so without the operator's check nothing opens.
    let bare = recovery_step(&a, json!({"step": "opening", "space": next})).await;
    assert_ne!(bare["status"], "completed", "{bare}");
    let opening = json!({"step": "opening", "space": next, "work": accepted["work"]});
    let opening = recovery_step(&a, opening).await;
    handed(&opening);
    let opened = env.path("opening.json");
    fs::write(&opened, json!({"reply": opening}).to_string()).unwrap();
    let open = [
        "succession",
        "--config",
        config,
        "--open",
        opened.to_str().unwrap(),
    ];
    // Every stop leaves something that the same command finishes.
    let program = binary("rtk-cli", "rtk").await;
    for point in [
        "succession.lost_sealed",
        "succession.lost_policy",
        "succession.fresh_fence",
        "succession.fresh_policy",
        "succession.fresh_roster",
    ] {
        let cut = tokio::process::Command::from(rtk_testkit::crash_command(&program))
            .args(["--json", "operator"])
            .args(open)
            .env("RTK_FAILPOINTS", format!("{point}=crash"))
            .output()
            .await
            .unwrap();
        let said = String::from_utf8_lossy(&cut.stderr);
        assert!(!cut.status.success(), "{point} unexpectedly completed");
        assert!(
            said.contains(&format!("rtk failpoint {point}: crash")),
            "{point}: {said}"
        );
    }
    let ready = operator(&a, &open).await;
    assert_eq!(ready["source"], name, "{ready}");
    assert_eq!(ready["space"], next);

    let activate = json!({"step": "activate", "receipt": ready["receipt"]});
    let started = recovery_step(&a, activate).await;
    assert_eq!(started["result"]["space"], next, "{started}");
    let (_new, _, mode) =
        Process::broker(Path::new(config), &env.path("captures"), None, false).await;
    assert_eq!(mode, "Serving");
    let admit = json!({"step": "admit", "offer": answer, "work": accepted["work"]});
    let mut welcome = Value::Null;
    until("the other member is added", async || {
        welcome = recovery_step(&a, admit.clone()).await;
        welcome["status"] == "completed"
    })
    .await;
    let enter = json!({"step": "enter", "receipt": ready["receipt"], "welcome": handed(&welcome)});
    let joined = recovery_step(&b, enter).await;
    assert_eq!(joined["result"]["space"], next, "{joined}");

    // The deletion reaches the member whom the lost server never told.
    assert!(
        dropbox::search(&b, space, "soon deleted").await.is_empty(),
        "a deleted message survived the loss of its server"
    );
    let next = next.as_str().unwrap();
    send_after_growth(&a, &ka, alice.device, next, "on the new server").await;
    receives(&b, "on the new server").await;
    send_after_growth(&b, &kb, bob.device, next, "and back").await;
    receives(&a, "and back").await;
    for person in [&a, &b] {
        let (_, blocked) = person
            .cli(&["send", "--space", name, "--text", "to the old one"], None)
            .await;
        assert_eq!(blocked["reply"]["status"], "reported", "{blocked}");
        let view = done(person, &["space", "recovery", next]).await;
        let lost = view["recovered_from"]["lost"].as_str().unwrap();
        assert!(lost.contains("gone with everything it stored"), "{view}");
    }
}
