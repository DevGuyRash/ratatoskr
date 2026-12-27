//! LAN direct (PRD §5.1): a daemon whose provision names a sequencer at an address it no longer
//! has finds it over real mDNS, and uses it only over mutually authenticated TLS.
#![cfg(unix)]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
mod support;

use common::{Backend, Env, Stores, private_file, write_config_for};
use rtk_api::{dto::*, ops};
use std::time::Duration;
use support::{Daemon, completed};

const NAME: &str = "sequencer.lan";

/// Write the operator's LAN settings, with or without this device's client certificate.
fn settings(daemon: &Daemon, networks: &[&str], certificate: bool) {
    let mut settings = serde_json::json!({ "networks": networks });
    if certificate {
        settings["client_certificate"] = "lan-client.pem".into();
        settings["client_key"] = "lan-client-key.pem".into();
    }
    support::write_json(&daemon.state.path().join("lan.json"), &settings);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_daemon_finds_its_sequencer_on_the_lan_and_both_sides_authenticate() {
    exercise(Scenario::Discover).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queued_send_survives_a_move_from_configured_ipv6_to_discovered_ipv4() {
    exercise(Scenario::RouteChange).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queued_send_survives_a_restart_at_a_discovered_ipv4_address() {
    exercise(Scenario::Restart).await;
}

#[derive(PartialEq)]
enum Scenario {
    Discover,
    RouteChange,
    Restart,
}

async fn exercise(scenario: Scenario) {
    let moving = scenario != Scenario::Discover;
    let restart = scenario == Scenario::Restart;
    let mut env = Env::new(Backend::Sqlite).await.unwrap();
    env.cert = env.ca.issue_server(&[NAME]);
    let mut daemon = Daemon::start().await;
    let bootstrap = daemon.public_bootstrap();
    let state = env.path("broker");
    common::broker_directory(&state);
    let identity = &bootstrap.identity;
    std::fs::write(
        state.join("kt-bootstrap-0.rce"),
        rtk_codec::to_vec(&rtk_kt::KtEntry {
            principal: identity.credential.statement.principal_id,
            devices: vec![identity.certificate.statement.clone()],
            custodian_keys: Vec::new(),
            credentials: vec![identity.credential.statement.clone()],
            controller_set: identity.credential.statement.controller_set.clone(),
            attributes: Vec::new(),
        })
        .unwrap(),
    )
    .unwrap();
    let broker_key = rtk_broker::BrokerKeys::load_or_create(&state, "rtk.broker.kt")
        .unwrap()
        .verifying_key();
    let port = rtk_testkit::free_port();
    let config = write_config_for(&env, &state, &Stores::main(&env), &[&bootstrap.anchor], "");
    // Without client certificates it would announce a sequencer that anybody may talk to (§5.1).
    let open = tokio::process::Command::new(daemon.executable())
        .args(["broker", "--announce-lan", "--config"])
        .arg(&config)
        .kill_on_drop(true)
        .output();
    let open = tokio::time::timeout(Duration::from_secs(60), open)
        .await
        .expect("it does not start")
        .unwrap();
    assert!(!open.status.success());
    assert!(String::from_utf8_lossy(&open.stderr).contains("server.client_ca"));
    let text = std::fs::read_to_string(&config).unwrap().replace(
        "listen = \"127.0.0.1:0\"\n",
        &format!("listen = \"0.0.0.0:{port}\"\nclient_ca = \"ca.pem\"\n"),
    );
    let first = if restart { "[::1]" } else { "0.0.0.0" };
    std::fs::write(&config, text.replace("0.0.0.0", first)).unwrap();
    let mut command = std::process::Command::new(daemon.executable());
    command.arg("broker");
    if !moving {
        command.arg("--announce-lan");
    }
    command.arg("--config").arg(&config).env("RUST_LOG", "warn");
    let broker = support::Process::spawn(command, &env.path("captures"), "lan-broker");
    tokio::time::timeout(Duration::from_secs(60), async {
        while tokio::net::TcpStream::connect((if restart { "::1" } else { "127.0.0.1" }, port))
            .await
            .is_err()
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the sequencer listens");

    // Cut only the laptop's original route. The same sequencer stays
    // running, so neither recovery nor a new tenure can affect the send.
    let mut routes = tokio::task::JoinSet::<()>::new();
    if scenario == Scenario::RouteChange {
        let listener = tokio::net::TcpListener::bind(("::1", port)).await.unwrap();
        routes.spawn(async move {
            let mut streams = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    result = listener.accept() => {
                        let (mut client, _) = result.unwrap();
                        streams.spawn(async move {
                            let mut peer = tokio::net::TcpStream::connect(("127.0.0.1",port)).await.unwrap();
                            let _ = tokio::io::copy_bidirectional(&mut client, &mut peer).await;
                        });
                    }
                    Some(_) = streams.join_next(), if !streams.is_empty() => {}
                }
            }
        });
    }

    let endpoint = format!("wss://{NAME}:{port}/v1/ws");
    daemon.provision_remote(&rtkd_core::endpoint::RemoteBrokerProvision {
        endpoint: endpoint.clone(),
        ca: env.ca.cert_der().to_vec(),
        broker: broker_key,
        anchor: bootstrap.anchor.clone(),
        addresses: vec![(if moving { "::1" } else { "192.0.2.1" }).parse().unwrap()],
    });
    let client = env.ca.issue_client("laptop");
    std::fs::write(
        daemon.state.path().join("lan-client.pem"),
        client.cert_pem(),
    )
    .unwrap();
    private_file(
        &daemon.state.path().join("lan-client-key.pem"),
        client.key_pem().as_bytes(),
    );
    let private = [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "fc00::/7",
    ];
    let up = UpRequest {
        broker: Some(endpoint),
        display_name: None,
    };
    if !moving {
        settings(&daemon, &["198.51.100.0/24"], true);
        daemon.restart().await;
        assert!(
            !matches!(
                daemon.call::<ops::Up>(&up).await.reply,
                Reply::Completed { .. }
            ),
            "an announcement outside the approved networks is not followed"
        );
        settings(&daemon, &private, false);
        assert!(
            !matches!(
                daemon.call::<ops::Up>(&up).await.reply,
                Reply::Completed { .. }
            ),
            "the sequencer admits no client without a certificate"
        );
    }
    settings(&daemon, &private, true);
    if moving {
        daemon.restart().await;
    }
    let result = completed(daemon.call::<ops::Up>(&up).await);
    assert!(!result.embedded_broker);
    // The broker's HTTPS surface is reached over the same route, with the same certificate.
    completed(
        daemon
            .call::<ops::DirectorySearch>(&DirectorySearchRequest {
                query: String::new(),
                direct_fetch_disclosed: true,
                page: PageRequest {
                    space: None,
                    cursor: None,
                    limit: 16,
                },
            })
            .await,
    );
    if !moving {
        return;
    }
    let (_, created) = daemon
        .cli(
            &[
                "space",
                "create",
                "--name",
                "moving",
                "--without-separation",
            ],
            None,
        )
        .await;
    let id = created["reply"]["result"]["space"].as_str().unwrap();
    let space = id.parse().unwrap();
    let mut live = Some(broker);
    if restart {
        drop(live.take());
    } else {
        routes.shutdown().await;
    }
    let (_, queued) = daemon
        .cli(&["send", "--space", id, "--text", "roaming"], None)
        .await;
    assert_eq!(queued["reply"]["outcome"], "durably-queued", "{queued}");
    let key = queued["reply"]["result"]["idempotency_key"]
        .as_str()
        .unwrap();
    let retry = [
        "send",
        "--space",
        id,
        "--text",
        "roaming",
        "--idempotency-key",
        key,
    ];
    let (_, repeated) = daemon.cli(&retry, None).await;
    assert_eq!(repeated["reply"]["result"]["idempotency_key"], key);
    let announcement = if restart {
        // First-use assertions can conflict with the principal's newer
        // publications. Reopen the hosted log without seeding it again.
        let resumed: String = text
            .split_inclusive('\n')
            .filter(|line| !line.starts_with("bootstrap_kt = "))
            .collect();
        std::fs::write(&config, resumed).unwrap();
        let mut command = std::process::Command::new(daemon.executable());
        command
            .args(["broker", "--announce-lan", "--config"])
            .arg(&config)
            .env("RUST_LOG", "info,rtk_broker=debug,rtkd=info");
        live = Some(support::Process::spawn(
            command,
            &env.path("captures"),
            "moved",
        ));
        None
    } else {
        Some(rtkd_core::lan::Announced::start(port).unwrap())
    };
    let mut broker = live.unwrap();
    let delivery = tokio::time::timeout(Duration::from_secs(120), async {
        loop {
            let page = completed(
                daemon
                    .call::<ops::MessageSearch>(&SearchRequest {
                        space: Some(space),
                        query: "roaming".into(),
                        page: PageRequest {
                            space: Some(space),
                            cursor: None,
                            limit: 32,
                        },
                    })
                    .await,
            );
            if !page.items.is_empty() {
                assert_eq!(page.items.len(), 1);
                assert_eq!(page.items[0].text.as_deref(), Some("roaming"));
                let (_, accepted) = daemon.cli(&retry, None).await;
                assert_eq!(
                    accepted["reply"]["result"]["idempotency_key"], key,
                    "{accepted}"
                );
                assert_eq!(
                    accepted["reply"]["result"]["message"],
                    serde_json::to_value(page.items[0].message).unwrap()
                );
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await;
    if let Some(announcement) = announcement {
        announcement.withdraw().await.unwrap();
    }
    for (role, process) in [
        ("daemon", daemon.process.as_ref().unwrap()),
        ("broker", &broker),
    ] {
        let log = process.stderr();
        if restart {
            for line in String::from_utf8_lossy(&log).lines() {
                if !line.contains("outbox pass") || line.contains("ready=1 ") {
                    eprintln!("{role}: {line}");
                }
            }
        }
    }
    if delivery.is_err() {
        let (_, status) = daemon.cli(&["daemon", "status"], None).await;
        panic!(
            "delivery without another up timed out, held={:?}, broker exited={:?}",
            status["reply"]["result"]["held"],
            broker.child.try_wait().unwrap()
        );
    }
}
