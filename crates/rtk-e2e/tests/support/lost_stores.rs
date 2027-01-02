//! A server is gone with its disk. The two members of a direct conversation go on at the server that
//! they had named, which never gets anything of the old one (PRD §§7.7, 18.4).
use super::agreed_opening::{agree_and_open, elsewhere, handed, operator, take_report};
use super::succession::{done, receives, recovery_step, send_after_growth, until, up};
use super::{
    common::{Backend, Env, Stores},
    deployments, direct, dropbox, provisioned,
    support::Daemon,
};
use serde_json::json;
use std::fs;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_conversation_goes_on_without_the_stores_and_without_any_home() {
    goes_on(Backend::Sqlite, false, Kind::Plain).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_lost_servers_authority_journal_still_counts() {
    goes_on(Backend::Sqlite, true, Kind::Plain).await;
}

// §18.4 and §19 leave out no kind of server, so a replacement without the old stores can be any.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replacement_with_object_store_journals_rebuilds_a_conversation() {
    goes_on(Backend::Sqlite, false, Kind::Objects).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_personal_replacement_rebuilds_a_conversation() {
    goes_on(Backend::Sqlite, false, Kind::Personal).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_witnessed_replacement_rebuilds_a_conversation() {
    goes_on(Backend::Sqlite, false, Kind::Witnessed).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_of_a_cluster_rebuilds_a_conversation() {
    goes_on(Backend::Postgres, false, Kind::Cluster).await;
}

/// What the replacement is, besides a server with journals of its own.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Plain,
    Objects,
    Personal,
    Witnessed,
    Cluster,
}

/// Two of three administrators don't wait for the third, who is away and alone knows of a stop.
/// The stop proves itself and counts in the new conversation at once. A removal proves nothing to
/// somebody outside its epoch: it waits where an administrator sees it (PRD §18.4).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_that_only_an_absent_member_knew_still_counts_afterwards() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (people, mut old, remote) = provisioned::moderated_team(&env, &[""; 3], 0).await;
    let [mut c, mut a, mut b]: [Daemon; 3] = people.try_into().unwrap_or_else(|_| panic!("three"));
    let ka = provisioned::device_key(&mut a).await;
    let kb = provisioned::device_key(&mut b).await;
    let (alice, bob) = (up(&a, &remote).await, up(&b, &remote).await);
    let absent = up(&c, &remote).await.principal;
    let space = super::succession::group(&c).await;
    super::succession::join_group(&c, &a, space).await;
    super::succession::join_group(&c, &b, space).await;
    let name = &space.to_string();
    let role = json!({"space": space, "role": "deputies", "if_generation": 0, "rights": ["space:admin"],
        "constraints": [], "holders": [alice.principal, bob.principal], "parents": [], "expires": null,
        "reason": "backup administrators"});
    let (_, result) = c
        .cli(&["role", "create", "--args", &role.to_string()], None)
        .await;
    assert_eq!(result["reply"]["outcome"], "durably-queued", "{result}");
    for principal in [alice.principal, bob.principal] {
        let query = json!({"space": space, "principal": principal}).to_string();
        until("the deputies have authority", async || {
            c.cli(&["authority", "get", "--args", &query], None).await.1["reply"]["result"]["rights"]
                .as_array()
                .is_some_and(|rights| rights.contains(&json!("space:admin")))
        })
        .await;
    }
    let former = env.path("provisioned-broker");
    let config = elsewhere(&env, &former, &remote).await;
    let config = config.to_str().unwrap();
    let candidate = operator(&a, &["succession", "--config", config]).await;
    let id = candidate["broker"].as_str().unwrap();
    done(&c, &["space", "successors", name, "--name", id]).await;
    for person in [&a, &b] {
        until("everybody knows the plan", async || {
            person.cli(&["space", "successors", name], None).await.1["reply"]["result"]["successors"]
                .as_array()
                .is_some_and(|list| list.iter().any(|s| s["broker"] == id))
        })
        .await;
    }
    send_after_growth(&a, &ka, alice.device, name, "agreed stretch").await;
    receives(&b, "agreed stretch").await;
    receives(&c, "agreed stretch").await;
    let agreed = dropbox::search(&b, space, "agreed stretch").await[0].message;
    drop(a.process.take());
    drop(b.process.take());

    // Nobody else is there when the third person stops somebody's work, and then goes away too.
    let stop = json!({"space": space, "control": "pause-dispatch",
        "scope": {"principal": bob.principal}, "raised": true});
    let listed = json!({"space": space}).to_string();
    let stopped = async |person: &Daemon, listed: &str| {
        person
            .cli(&["andon", "list", "--args", listed], None)
            .await
            .1["reply"]["result"]["andons"]
            .as_array()
            .is_some_and(|list| {
                list.iter().any(|stop| {
                    stop["scope"] == json!({"principal": bob.principal})
                        && stop["pause_dispatch"] == true
                })
            })
    };
    done(&c, &["andon", "--args", &stop.to_string()]).await;
    until("the stop is in force", async || stopped(&c, &listed).await).await;
    let removed = bob.principal.to_string();
    done(&c, &["space", "remove", name, &removed]).await;
    let belongs = async |person: &Daemon, space: &str| {
        let query = json!({"space": space, "principal": bob.principal}).to_string();
        person
            .cli(&["authority", "get", "--args", &query], None)
            .await
            .1["reply"]["result"]["rights"]
            .as_array()
            .is_some_and(|rights| !rights.is_empty())
    };
    until("the removal is in force", async || !belongs(&c, name).await).await;
    drop(c.process.take());
    old.signal(nix::sys::signal::Signal::SIGKILL);
    assert!(!old.wait().await.success());
    drop(old);
    let stores = Stores::main(&env);
    for file in [&stores.primary, &stores.evidence, &stores.authority] {
        fs::remove_file(env.path(file)).unwrap();
    }
    fs::remove_file(former.join("broker.seed")).unwrap();
    a.restart().await;
    b.restart().await;

    let offer = take_report(&env, config, &a, space, &candidate["key"]).await;
    let pair = [(&a, &ka, alice.device), (&b, &kb, bob.device)];
    let (next, _new) = agree_and_open(&env, config, &pair, name, &offer, agreed.seq, false).await;
    let there = json!({"space": next}).to_string();
    assert!(
        !stopped(&a, &there).await,
        "nobody has told of the stop yet"
    );
    let view = done(&a, &["space", "recovery", &next]).await;
    let lost = view["recovered_from"]["lost"].as_str().unwrap();
    assert!(lost.contains(&format!("Not heard: {absent}")), "{view}");

    c.restart().await;
    let missed = recovery_step(&c, json!({"step": "missed", "offer": offer["offer"]})).await;
    let take = json!({"step": "take-missed", "space": next, "changes": handed(&missed)});
    let claim = format!("a stop of {}'s work", bob.principal);
    // The stop's own signed message is enough, without anybody's decision.
    let shown = recovery_step(&a, take.clone()).await;
    let text = shown["result"]["changes"].to_string();
    assert!(
        text.contains("Its own signed message proves it") && text.contains(&absent.to_string()),
        "{shown}"
    );
    assert!(text.contains(&format!("Made here: {claim}")), "{shown}");
    for person in [&a, &b] {
        until("the stop counts for everybody", async || {
            stopped(person, &there).await
        })
        .await;
    }
    // The removal is only the absent person's word. Everybody sees that it waits, and nothing
    // happens until somebody decides.
    for person in [&a, &b] {
        until("the removal waits for a decision", async || {
            let view = done(person, &["space", "recovery", &next]).await;
            let waits = view["later_changes"].to_string();
            let listed = person.cli(&["approval", "list"], None).await.1;
            let listed = listed["reply"]["result"]["items"]
                .as_array()
                .is_some_and(|items| items.iter().any(|item| item["later_changes"] == true));
            waits.contains(&removed) && waits.contains(&absent.to_string()) && listed
        })
        .await;
    }
    assert!(belongs(&a, &next).await, "{shown}");
    // Somebody who takes the stop back is not overruled by the same list.
    let mut lift = stop.clone();
    lift["space"] = json!(next);
    lift["raised"] = json!(false);
    done(&a, &["andon", "--args", &lift.to_string()]).await;
    until("the stop has ended", async || !stopped(&a, &there).await).await;
    let again = recovery_step(&a, take).await;
    assert!(
        !again["result"]["changes"].to_string().contains("Made here"),
        "{again}"
    );
    assert!(!stopped(&a, &there).await, "{again}");

    let list = done(&a, &["approval", "list"]).await;
    let position = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["later_changes"] == true)
        .unwrap()["message"]["seq"]
        .clone();
    let decide =
        json!({"step": "take-missed", "space": next, "position": position, "accept": true});
    let made = recovery_step(&a, decide.clone()).await;
    let text = made["result"]["changes"].to_string();
    assert!(
        text.contains("Accepted") && text.contains("Made here"),
        "{made}"
    );
    until("the removal counts", async || !belongs(&a, &next).await).await;
    let view = done(&a, &["space", "recovery", &next]).await;
    assert!(view["later_changes"].is_null(), "{view}");
    let (_, twice) = a
        .cli(&["space", "recover", "--args", &decide.to_string()], None)
        .await;
    assert_ne!(twice["reply"]["status"], "completed", "{twice}");
}

async fn goes_on(backend: Backend, journal: bool, kind: Kind) {
    let env = Env::new(backend).await.unwrap();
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
    let dir = env.path("elsewhere");
    let objects = if kind == Kind::Objects {
        Some(deployments::objects(&env, &dir, &config, "").await)
    } else {
        None
    };
    match kind {
        Kind::Personal => deployments::state(&config, "embedded = true\n"),
        Kind::Cluster => {
            fs::create_dir_all(dir.join("blobs")).unwrap();
            deployments::append(&config, &deployments::postgres_lease(&env));
        }
        Kind::Plain | Kind::Objects | Kind::Witnessed => {}
    }
    let file = config.clone();
    let config = config.to_str().unwrap();
    let candidate = operator(&a, &["succession", "--config", config]).await;
    let witnesses = if kind == Kind::Witnessed {
        Some(deployments::witness(&env, &dir.join("sequencer-2"), &file, "replacement").await)
    } else {
        None
    };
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
    crate::support::wait_for_audit(&former, space).await;
    old.signal(nix::sys::signal::Signal::SIGKILL);
    assert!(!old.wait().await.success());
    drop(old);
    fs::remove_file(former.join("broker.seed")).unwrap();
    // On PostgreSQL nothing names the old databases any more.
    if backend == Backend::Sqlite {
        let stores = Stores::main(&env);
        fs::remove_file(env.path(&stores.primary)).unwrap();
        fs::remove_file(env.path(&stores.evidence)).unwrap();
        if !journal {
            fs::remove_file(env.path(&stores.authority)).unwrap();
        }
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

    let pair = [(&a, &ka, alice.device), (&b, &kb, bob.device)];
    let (next, _new) = agree_and_open(&env, config, &pair, name, &offer, agreed.seq, journal).await;

    // The deletion reaches the member whom the lost server never told.
    assert!(
        dropbox::search(&b, space, "soon deleted").await.is_empty(),
        "a deleted message survived the loss of its server"
    );
    let next = next.as_str();
    send_after_growth(&a, &ka, alice.device, next, "on the new server").await;
    receives(&b, "on the new server").await;
    send_after_growth(&b, &kb, bob.device, next, "and back").await;
    receives(&a, "and back").await;
    if let Some((heads, _running)) = &witnesses {
        until("the witnesses sign the new journals", async || {
            heads.exists()
        })
        .await;
    }
    if let Some(objects) = &objects {
        assert!(!objects.store.objects.lock().unwrap().is_empty());
    }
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
