//! The steps in which people and an operator go on without anything of a lost server (§18.4).
use super::{
    common::{self, Env, Stores},
    succession::{recovery_step, separated, until},
    support::{Daemon, Process, binary},
};
use serde_json::{Value, json};
use std::{fs, path::Path};

/// A replacement on a machine of its own, with empty stores.
pub async fn elsewhere(env: &Env, old: &Path, remote: &str) -> std::path::PathBuf {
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

pub async fn operator(person: &Daemon, args: &[&str]) -> Value {
    let (status, reply) = person.cli(&[&["operator"], args].concat(), None).await;
    assert!(status.success(), "{args:?}: {reply}");
    reply
}

/// The text that a completed step gives to one person.
pub fn handed(reply: &Value) -> Value {
    let text = &reply["result"]["handovers"][0]["text"];
    assert!(text.is_string(), "{reply}");
    text.clone()
}

/// One person who takes part, with the key that answers for them on another device.
pub type Voter<'a> = (&'a Daemon, &'a rtk_crypto::SigningKey, rtk_types::DeviceId);

/// Both people compare `offer` with their own copies, agree to what is lost and go on in a new
/// conversation at the server of `config`, which runs afterwards.
pub async fn agree_and_open(
    env: &Env,
    config: &str,
    pair: &[Voter<'_>; 2],
    name: &str,
    offer: &Value,
    agreed: rtk_types::Seq,
    journal: bool,
) -> (String, Process) {
    let [(a, ..), (b, ..)] = *pair;
    let agreed = agreed.0;
    let file = env.path("agreements.json");
    // Each compares the operator's offer with the own copy, and both agree to what is lost.
    let history = json!({"step": "history", "offer": offer["offer"]});
    let reports = [
        handed(&recovery_step(a, history.clone()).await),
        handed(&recovery_step(b, history).await),
    ];
    let appoint = json!({"step": "appoint", "offer": offer["offer"], "reports": reports});
    let draft = recovery_step(a, appoint.clone()).await;
    let agree = json!({"step": "agree", "certificate": handed(&draft)});
    let next = draft["result"]["space"].clone();
    assert_ne!(next, name);
    let mut agreements = Vec::new();
    for (person, key, device) in *pair {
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
    for (person, key, device) in *pair {
        let mut ask = appoint.clone();
        ask["agreements"] = json!(agreements);
        let asked = recovery_step(person, ask.clone()).await;
        let words = separated(person, key, device, &asked["result"]["proposal"]).await;
        assert!(
            words.contains(&format!("common history through {agreed}")),
            "{words}"
        );
        votes.push(handed(&recovery_step(person, ask).await));
    }
    let certify = json!({"step": "certify", "offer": offer["offer"], "ballots": votes});
    let certificate = handed(&recovery_step(a, certify).await);
    let assemble =
        json!({"step": "assemble", "certificate": certificate, "agreements": agreements});
    let full = recovery_step(a, assemble.clone()).await;
    handed(&full);
    handed(&recovery_step(b, assemble).await);
    fs::write(&file, json!({"reply": full}).to_string()).unwrap();
    let agreements = [
        "succession",
        "--config",
        config,
        "--agreements",
        file.to_str().unwrap(),
    ];
    let accepted = operator(a, &agreements).await;
    assert_eq!(accepted["agreed_destination"], next, "{accepted}");

    let letters = recovery_step(a, json!({"step": "invitations", "space": next})).await;
    let consent = json!({"step": "consent", "invitation": handed(&letters)});
    let answer = handed(&recovery_step(b, consent).await);
    // The organizer's own home was the lost server, so without the operator's check nothing opens.
    let bare = recovery_step(a, json!({"step": "opening", "space": next})).await;
    assert_ne!(bare["status"], "completed", "{bare}");
    let opening = json!({"step": "opening", "space": next, "work": accepted["work"]});
    let opening = recovery_step(a, opening).await;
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
    let ready = operator(a, &open).await;
    assert_eq!(ready["source"], name, "{ready}");
    assert_eq!(ready["space"], next);

    let activate = json!({"step": "activate", "receipt": ready["receipt"]});
    let started = recovery_step(a, activate).await;
    assert_eq!(started["result"]["space"], next, "{started}");
    let (new, _, mode) =
        Process::broker(Path::new(config), &env.path("captures"), None, false).await;
    assert_eq!(mode, "Serving");
    let admit = json!({"step": "admit", "offer": answer, "work": accepted["work"]});
    let mut welcome = Value::Null;
    until("the other member is added", async || {
        welcome = recovery_step(a, admit.clone()).await;
        welcome["status"] == "completed"
    })
    .await;
    let enter = json!({"step": "enter", "receipt": ready["receipt"], "welcome": handed(&welcome)});
    let joined = recovery_step(b, enter).await;
    assert_eq!(joined["result"]["space"], next, "{joined}");
    (next.as_str().unwrap().to_owned(), new)
}

/// The operator of `config` takes what the first person's device knows of the lost space.
pub async fn take_report(
    env: &Env,
    config: &str,
    a: &Daemon,
    space: rtk_types::SpaceId,
    key: &Value,
) -> Value {
    let report = recovery_step(a, json!({"step": "rebuild", "space": space, "server": key})).await;
    handed(&report);
    let file = env.path("report.json");
    fs::write(&file, json!({"reply": report}).to_string()).unwrap();
    let file = file.to_str().unwrap();
    operator(
        a,
        &["rebuild", "--config", config, "--report", file, "--accept"],
    )
    .await
}
