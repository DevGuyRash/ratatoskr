//! A partner's server that lies (PRD §7.7, §18.5). Alice's server runs the space and has two
//! copies of itself: one tells Alice what happened, the other tells Bob's server something else.
//! Both are the shipped broker with the operator's own key. No program is changed to lie.
use super::*;
use rtk_proto::SignedAnnotation;

const GROUP_WORD: &str = "we agreed on ten";

/// Copy the stopped server of `org` with its three stores, and return the copy's configuration.
async fn copied(org: &Org) -> PathBuf {
    let copy = org.env.path("second-history");
    let status = Command::new("cp")
        .arg("-a")
        .args([&org.site.state, &copy])
        .status()
        .unwrap();
    assert!(status.success());
    let mut config = std::fs::read_to_string(&org.site.config).unwrap();
    let stores = common::Stores::main(&org.env);
    for store in [stores.primary, stores.authority, stores.evidence] {
        let second = format!("second_{store}");
        let (from, to) = match &org.env.pg {
            Some(pg) => {
                pg.execute(
                    "postgres",
                    &format!("CREATE DATABASE {second} TEMPLATE {store}"),
                )
                .await;
                (pg.conninfo(&store), pg.conninfo(&second))
            }
            None => {
                let (from, to) = (org.env.path(&store), org.env.path(&second));
                rusqlite::Connection::open(&from)
                    .unwrap()
                    .execute("VACUUM INTO ?1", [to.to_str().unwrap()])
                    .unwrap();
                (from.display().to_string(), to.display().to_string())
            }
        };
        config = replaced(&config, &from, &to);
    }
    let state = |path: &Path| path.to_str().unwrap().to_owned();
    config = replaced(&config, &state(&org.site.state), &state(&copy));
    let file = copy.join("broker.toml");
    std::fs::write(&file, config).unwrap();
    file
}

fn replaced(text: &str, from: &str, to: &str) -> String {
    assert!(text.contains(from), "{from} in {text}");
    text.replace(from, to)
}

fn at(port: u16) -> String {
    format!("\"127.0.0.1:{port}\"")
}

async fn serves(org: &Org, config: &Path) -> Process {
    let (broker, _, mode) =
        Process::broker(config, &org.env.path("two-histories"), None, false).await;
    assert_eq!(
        mode,
        "Serving",
        "journal checks on the {} server: {:?}",
        if config == org.site.config {
            "original"
        } else {
            "copied"
        },
        broker
            .logged()
            .into_iter()
            .filter(|row| row["step"] == "journal")
            .collect::<Vec<_>>()
    );
    broker
}

async fn recovery(org: &Org, space: &str) -> Value {
    let ask = json!({ "space": space }).to_string();
    org.done(&["space", "recovery", "--args", &ask]).await
}

async fn partner_lies(backend: Backend) {
    let (mut alice, bob) = partners_on(backend).await;
    let asked = alice.reply(&["dm", &bob.principal]).await;
    assert_eq!(asked["outcome"], "ceremony-required", "{asked}");
    let direct = bob.accepts(&alice, None).await;
    bob.is_in(&direct, &alice).await;
    let group = open_space(&alice).await.to_string();
    alice.done(&["invite", &group, &bob.principal]).await;
    bob.accepts(&alice, Some(&group)).await;
    bob.is_in(&group, &alice).await;
    alice.says(&group, GROUP_WORD).await;
    bob.hears(GROUP_WORD).await;
    bob.says(&group, "ten it is").await;
    alice.hears("ten it is").await;

    // ---- Alice's server goes on twice ----
    drop(alice.broker.take());
    let second = copied(&alice).await;
    // The copy has the place that Bob's server knows. Alice's own reaches no partner.
    let ordinary = std::fs::read_to_string(&alice.site.config).unwrap();
    let apart = replaced(
        &ordinary,
        &format!("listen = {}", at(alice.site.peer_port)),
        &format!("listen = {}", at(rtk_testkit::free_port())),
    );
    let apart = replaced(
        &apart,
        &format!("address = {}", at(bob.site.peer_port)),
        &format!("address = {}", at(rtk_testkit::free_port())),
    );
    std::fs::write(&alice.site.config, apart).unwrap();
    let member_port = at(alice.site.address.port());
    let text = std::fs::read_to_string(&second).unwrap();
    let text = replaced(&text, &member_port, &at(rtk_testkit::free_port()));
    std::fs::write(&second, text).unwrap();
    // §19 step 3. Local journals travelled with the copy. The dishonest
    // operator accepts the warning about running both copies and then
    // does just that. Neither server's startup checks are disabled.
    let config = rtk_broker::BrokerConfig::load(&second).unwrap();
    let shown = rtk_broker::accept_loss(&config, false, None).await.unwrap();
    assert_eq!(shown.mode, rtk_broker::ServingMode::FailClosed);
    assert!(shown.loss().contains("two histories"));
    let code = shown
        .acceptance
        .expect("only local journal completeness is unknown");
    let accepted = rtk_broker::accept_loss(&config, false, Some(&code))
        .await
        .unwrap();
    assert_eq!(accepted.mode, rtk_broker::ServingMode::Serving);
    let copy = serves(&alice, &second).await;
    let own = serves(&alice, &alice.site.config).await;

    // Each of them is told a history that holds together, and none sees the other's word.
    alice.says(&group, "the price is now twenty").await;
    alice.hears("the price is now twenty").await;
    bob.says(&group, "I pay the ten").await;
    bob.hears("I pay the ten").await;
    for n in 0..20 {
        alice.says(&group, &format!("{n}: do you hear me")).await;
    }
    alice.hears("19: do you hear me").await;
    assert!(!alice.has("I pay the ten").await);
    assert!(!bob.has("the price is now twenty").await);
    for org in [&alice, &bob] {
        let known = recovery(org, &group).await;
        assert_eq!(known["contradiction"], Value::Null, "{known}");
    }

    // ---- Bob's server is shown the history that Alice was ----
    drop(copy);
    drop(own);
    std::fs::write(&alice.site.config, ordinary).unwrap();
    alice.broker = Some(serves(&alice, &alice.site.config).await);
    let found = eventually("Bob's device finds both histories", || async {
        let mut known = recovery(&bob, &group).await;
        let found = known["contradiction"].take();
        (!found.is_null()).then_some(found)
    })
    .await;
    // Bob knows which server it was: the partner's, and not the one Bob is connected to.
    let id = |site: &Site| {
        let id = rtk_proto::BrokerId::from_key(&site.key);
        data_encoding::HEXLOWER.encode(id.as_bytes())
    };
    assert_eq!(found["fault"]["party"], "broker", "{found}");
    assert_eq!(found["fault"]["broker"], id(&alice.site), "{found}");
    assert_ne!(found["fault"]["broker"], id(&bob.site));
    // Anybody with that server's key can check it, Alice's organization too.
    let records: [Rce<SignedAnnotation>; 2] =
        serde_json::from_value(found["server_records"].clone()).unwrap();
    let [one, other] = records.map(|record| record.decode().unwrap());
    let proof =
        rtk_kt::ContradictionEvidence::broker_sequences(&one, &other, &alice.site.key).unwrap();
    assert_eq!(one.statement.space.to_string(), group);
    assert_eq!(
        found["evidence_digest"],
        data_encoding::HEXLOWER.encode(&proof.digest().unwrap())
    );
    assert!(
        rtk_kt::ContradictionEvidence::broker_sequences(&one, &other, &bob.site.key).is_err(),
        "it says nothing against Bob's own server"
    );

    // Bob's device sends nothing more there. It keeps what it was told and takes nothing of the
    // other history, and the spaces that did not split go on.
    let said = bob
        .reply(&["send", "--space", &group, "--text", "then I withdraw"])
        .await;
    assert_eq!(said["outcome"], "policy-denied", "{said}");
    assert!(bob.has("I pay the ten").await);
    assert!(!bob.has("the price is now twenty").await);
    bob.says(&bob.solo.to_string(), "my own server is fine")
        .await;
    bob.hears("my own server is fine").await;
    let status = bob.done(&["daemon", "status"]).await;
    let stopped = status["stopped"].as_array().unwrap();
    assert!(
        stopped.iter().any(|of| of["space"] == group.as_str()),
        "{status}"
    );
    // What Alice was shown does not conflict, so her device goes on until she has Bob's records.
    let known = recovery(&alice, &group).await;
    assert_eq!(known["contradiction"], Value::Null, "{known}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partners_server_tells_two_histories_sqlite() {
    partner_lies(Backend::Sqlite).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partners_server_tells_two_histories_postgres() {
    partner_lies(Backend::Postgres).await;
}
