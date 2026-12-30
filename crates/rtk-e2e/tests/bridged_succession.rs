//! Dedicated pair service loss with the shipped broker and operator, real MLS
//! endpoints and the local Slack stand-in (PRD §§6.11, 17.6, 18.4, 19).
#![cfg(target_os = "linux")]
#[path = "../../rtkd-core/tests/support/ops_l_api.rs"]
mod api;
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "../../rtk-bridges/tests/support/deployment.rs"]
mod deployment;
#[path = "../../rtk-bridges/tests/support/enrollment.rs"]
mod enrollment;
#[path = "../../rtk-bridges/tests/support/platform.rs"]
mod platform;
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod sdk;
mod support;
#[path = "../../rtk-bridges/tests/support/world.rs"]
mod world;

use common::{Backend, Env, Stores};
use data_encoding::{BASE64, HEXLOWER};
use rtk_bridges::{Platform, inbound::Inbound, outbound::operation_descriptors, principal};
use rtk_broker::succession::Offer;
use rtk_proto::{BrokerId, CeremonyChannel, CeremonyDecision, Signed};
use rtk_sdk::{BrokerClient, Endpoint, pair_service::PairService};
use rtk_types::{HasOutcome, MessageRef, Outcome, SpaceId};
use serde_json::{Value, json};
use std::{fs, net::SocketAddr, path::Path, sync::Arc};
use support::Process;
use world::{NoFiles, Scenario, until};

#[test]
fn sqlite_linked_and_unlinked_pairs() {
    world::on_large_stack(|| async { journeys(Backend::Sqlite).await });
}
#[test]
fn postgres_linked_and_unlinked_pairs() {
    world::on_large_stack(|| async { journeys(Backend::Postgres).await });
}

async fn journeys(backend: Backend) {
    let _serial = world::SERIAL.lock().await;
    // Build the child programs before the freshness window of the fixture starts.
    support::binary("rtk-broker", "rtk-broker").await;
    support::binary("rtk-cli", "rtk").await;
    for linked in [false, true] {
        let Some(env) = Env::new(backend).await else {
            assert!(matches!(backend, Backend::Postgres));
            return;
        };
        Box::pin(journey(env, linked)).await;
    }
}

async fn operator(config: &Path, extra: &[&str]) -> Value {
    let output = std::process::Command::new(support::binary("rtk-cli", "rtk").await)
        .env_clear()
        .arg("--json")
        .arg("--state-dir")
        .arg(config.parent().unwrap())
        .args(["operator", "succession", "--config"])
        .arg(config)
        .args(extra)
        .output()
        .unwrap();
    if !output.status.success() {
        let reply = serde_json::from_slice::<Value>(&output.stdout).unwrap_or_default();
        panic!(
            "operator succession {} failed ({}): {:.512} {:.512}",
            extra.first().copied().unwrap_or("key"),
            output.status,
            reply["reply"]["reason"].as_str().unwrap_or("no reason"),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    serde_json::from_slice(&output.stdout).unwrap()
}

async fn link(s: &Scenario) {
    let registration = s.adopted().await;
    let person = &s.carol.endpoint;
    let bridge = s.member.principal;
    let request = principal::request_link(person, &s.c, s.space, s.id, world::account_of("U-dan"))
        .await
        .unwrap();
    let proposal = until(person, || async {
        s.bridge.serve_dialogue(&registration).await.unwrap();
        principal::challenge(person, s.space, bridge, request)
            .await
            .unwrap()
    })
    .await;
    let signature = world::confirmation_of(&s.carol, &proposal, CeremonyChannel::SeparateDevice);
    let reference = principal::confirm_link(
        person,
        &s.c,
        s.space,
        s.id,
        proposal.id,
        s.code_sent_to("U-dan"),
        signature,
    )
    .await
    .unwrap();
    let denied = until(person, || async {
        s.bridge.serve_dialogue(&registration).await.unwrap();
        principal::link_result(person, s.space, bridge, reference)
            .await
            .unwrap()
    })
    .await;
    assert_eq!(denied, None);
}

// Use the production dispatcher with the same open endpoint as the Slack
// fixture. Close the API between commands. No test handler casts a ballot.
async fn command(s: &Scenario, member: &sdk::Member, args: &[&str]) -> Value {
    let (path, home) = if member.principal == s.member.principal {
        (s._dir.path(), s.m.clone())
    } else {
        (member.dir.path(), s.client_of(member).clone())
    };
    let pki = &s.world.pki;
    let runtime = rtkd_core::endpoint::EndpointRuntime::from_endpoint(
        member.endpoint.clone(),
        pki.release.clone(),
        pki.root.verifying_key(),
        path.to_path_buf(),
        Some(home),
    )
    .await
    .unwrap();
    let api = api::Api::start(path, Arc::new(runtime)).await;
    let token = api.context().tokens.mint(&mut rand_core::OsRng).unwrap();
    let output = std::process::Command::new(support::binary("rtk-cli", "rtk").await)
        .current_dir(path)
        .env_clear()
        .env("RTK_API_SOCKET", path.join("api.sock"))
        .env("RTK_API_TOKEN", token.authorization_header().as_str())
        .arg("--json")
        .args(args)
        .output()
        .unwrap();
    api.close().await;
    let response: Value = serde_json::from_slice(&output.stdout).unwrap();
    response["reply"].clone()
}

async fn ballot(s: &Scenario, person: &sdk::Member, space: SpaceId, report: &str) -> Value {
    let space = space.to_string();
    let review = command(
        s,
        person,
        &["space", "successors", &space, "--offer", report],
    )
    .await;
    assert_eq!(
        review["result"]["successors"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|view| view["ready_for_approval"] == true)
            .count(),
        1,
        "{review}"
    );
    let asked = command(
        s,
        person,
        &["space", "approve-successor", &space, "--offer", report],
    )
    .await;
    assert_eq!(asked["outcome"], "ceremony-required", "{asked}");
    let id = asked["proposal_id"].as_str().unwrap().parse().unwrap();
    let rendered = person.endpoint.proposal(id).await.unwrap();
    let yes = person
        .endpoint
        .confirm_proposal(
            rendered.proposal,
            CeremonyDecision::Confirm,
            CeremonyChannel::SeparateDevice,
        )
        .await
        .unwrap();
    let confirmation = serde_json::to_string(&rtk_api::dto::ConfirmRequest {
        proposal: id,
        confirmation: Some(rtk_api::dto::Rce::new(&yes).unwrap()),
        secret_grants: vec![],
    })
    .unwrap();
    let result = command(s, person, &["confirm", "--args", &confirmation]).await;
    assert_eq!(result["status"], "completed", "{result}");
    let answer = command(s, person, &["space", "successors", &space]).await;
    assert!(answer["result"]["vote"].is_string(), "{answer}");
    answer["result"].clone()
}

async fn provision(
    path: &Path,
    pin: &PairService,
    home: &rtk_sdk::provision::RemoteBrokerProvision,
) {
    fs::write(
        path.join("remote-broker.rce"),
        rtk_codec::to_vec(home).unwrap(),
    )
    .unwrap();
    let from = path.join("pin.json");
    fs::write(&from, json!({"digest":null,"value":pin}).to_string()).unwrap();
    let output = std::process::Command::new(support::binary("rtk-cli", "rtk").await)
        .env_clear()
        .arg("--json")
        .arg("--state-dir")
        .arg(path)
        .args(["operator", "write", "pair-service", "--from"])
        .arg(from)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let value: PairService =
        rtk_codec::from_slice(&fs::read(path.join("pair-service.rce")).unwrap()).unwrap();
    assert_eq!(value, *pin);
}

async fn refuse_reassignment(path: &Path, pin: &PairService) {
    let installed = path.join("pair-service.rce");
    let before = fs::read(&installed).unwrap();
    let binary = support::binary("rtk-cli", "rtk").await;
    let mut command = std::process::Command::new(binary);
    command
        .env_clear()
        .arg("--json")
        .arg("--state-dir")
        .arg(path)
        .arg("operator");
    let shown = command.args(["show", "pair-service"]).output().unwrap();
    assert!(shown.status.success());
    let current: Value = serde_json::from_slice(&shown.stdout).unwrap();
    let mut changed = pin.clone();
    assert!(changed.successors.pop_first().is_some());
    changed.plan().unwrap();
    let from = path.join("changed.json");
    fs::write(
        &from,
        json!({"digest":current["digest"], "value":changed}).to_string(),
    )
    .unwrap();
    let output = std::process::Command::new(command.get_program())
        .env_clear()
        .arg("--json")
        .arg("--state-dir")
        .arg(path)
        .args(["operator", "write", "pair-service", "--from"])
        .arg(from)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let refusal: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(refusal["reply"]["outcome"], "fenced", "{refusal}");
    assert_eq!(fs::read(installed).unwrap(), before);
}

async fn say(s: &Scenario, space: SpaceId, client: &BrokerClient, text: &str) -> MessageRef {
    let q = &s.bob.endpoint;
    let info = q.space_info(space).await.unwrap();
    let mut compose = rtk_sdk::Compose::new(
        space,
        info.main_thread,
        rtk_proto::Payload::Text(rtk_proto::TextPayload {
            text: text.into(),
            supersedes: None,
        }),
    );
    compose.derivative_policy = rtk_proto::DerivativePolicy {
        cross_post: rtk_proto::DerivativeValue::Allow,
        bridge_platforms: ["slack".to_owned()].into(),
        ..Default::default()
    };
    let id = q.send(compose).await.unwrap();
    client.wait_accepted(id, sdk::WAIT).await.unwrap();
    let message = q.sent_ref(id).await.unwrap();
    sdk::eventually(&s.member.endpoint, || async {
        s.member.endpoint.message_facts(message).await.is_ok()
    })
    .await;
    message
}

fn connect(env: &Env, endpoint: &Endpoint, addr: SocketAddr, space: SpaceId) -> Arc<BrokerClient> {
    let remote = rtk_sdk::WssConnector::new(
        sdk::loopback_network(&env.ca, endpoint.clock(), &[addr.port()]),
        rtk_net::Destination::parse(&format!("wss://{addr}/v1/ws")).unwrap(),
        rtk_net::Limits {
            request_bytes: rtk_proto::MAX_FRAME_LEN,
            response_bytes: rtk_proto::MAX_FRAME_LEN,
            ..Default::default()
        },
    );
    Arc::new(BrokerClient::start_successor(
        endpoint.clone(),
        remote,
        space,
    ))
}

async fn journey(env: Env, linked: bool) {
    let mut s = Scenario::new().await;
    let (b, q, p) = (&s.member.endpoint, &s.bob.endpoint, &s.carol.endpoint);
    for home in [&s.m, &s.b, &s.c] {
        home.register_endpoint_state().await.unwrap();
    }
    let via = s.adopted().await;
    if linked {
        link(&s).await;
    }
    let home = s
        .world
        .pki
        .connection(s.world.broker.local_addr(), s.world.ca.cert_der().to_vec())
        .broker;
    let dir = env.path("pair");
    common::broker_directory(&dir);
    for endpoint in [b, q].into_iter().chain(linked.then_some(p)) {
        let identity = endpoint.identity().await.unwrap();
        let entry = rtk_sdk::local_broker::endpoint_entry(endpoint)
            .await
            .unwrap();
        fs::write(
            dir.join(format!(
                "kt-bootstrap-{}.rce",
                identity.certificate.statement.device
            )),
            rtk_codec::to_vec(&entry).unwrap(),
        )
        .unwrap();
    }
    let original = rtk_broker::BrokerKeys::load_or_create(&dir, "rtk.broker.kt")
        .unwrap()
        .verifying_key();
    let config = common::write_config_for(&env, &dir, &Stores::main(&env), &[&home.anchor], "");
    let captures = env.path("captures");
    let (old, addr, _) = Process::broker(&config, &captures, None, false).await;
    let replacement = dir.join("replacement.toml");
    let settings = fs::read_to_string(config)
        .unwrap()
        .replace("127.0.0.1:0", &addr.to_string())
        .replace("[state]\n", "[state]\nsuccessor = 2\n");
    fs::write(
        &replacement,
        settings
            .lines()
            .filter(|line| !line.starts_with("bootstrap_kt"))
            .collect::<Vec<_>>()
            .join("\n"),
    )
    .unwrap();
    let third = dir.join("third.toml");
    fs::write(
        &third,
        fs::read_to_string(&replacement)
            .unwrap()
            .replace("successor = 2", "successor = 3"),
    )
    .unwrap();
    let candidate = async |file: &Path| {
        let key = operator(file, &[]).await;
        BrokerId::from_bytes(
            HEXLOWER
                .decode(key["broker"].as_str().unwrap().as_bytes())
                .unwrap()
                .try_into()
                .unwrap(),
        )
    };
    let first = candidate(&replacement).await;
    let second = candidate(&third).await;
    assert_ne!(first, second);
    let account = world::account_of("U-dan");
    let mut service = s
        .world
        .pki
        .connection(addr, env.ca.cert_der().to_vec())
        .broker;
    service.broker = original;
    let pin = PairService {
        home: home.broker,
        service,
        pair: account
            .pair_kind(
                &b.identity().await.unwrap().certificate.statement,
                linked.then_some(s.carol.principal),
                s.bob.principal,
            )
            .unwrap(),
        successors: [first, second].into(),
        enrollment: linked.then(|| (p.device(), p.device_key())),
    };
    fs::write(
        s._dir.path().join("bridge-role/carrier"),
        s.carrier.to_string(),
    )
    .unwrap();
    for member in [&s.member, &s.bob]
        .into_iter()
        .chain(linked.then_some(&s.carol))
    {
        let path = if member.principal == s.member.principal {
            s._dir.path()
        } else {
            member.dir.path()
        };
        provision(path, &pin, &home).await;
        let start = || {
            rtkd_core::endpoint::EndpointRuntime::from_endpoint(
                member.endpoint.clone(),
                s.world.pki.release.clone(),
                s.world.pki.root.verifying_key(),
                path.to_owned(),
                None,
            )
        };
        drop(start().await.unwrap());
        refuse_reassignment(path, &pin).await;
        drop(start().await.unwrap());
    }
    let open = s.bridge.start_talking(
        &via,
        account,
        s.bob.principal,
        s.world.pki.template(rtk_policy::SpaceTemplate::Team),
        true,
    );
    let driver = async {
        let space = until(b, || async {
            b.succession_routes().await.unwrap().first().copied()
        })
        .await;
        let client = connect(&env, b, addr, space);
        s.pair_sessions.lock().await.insert(space, client.clone());
        client
    };
    let (started, bc) = tokio::join!(open, driver);
    let started = started.unwrap();
    let space = started.space.unwrap();
    let id = started.registration.unwrap();
    let registration = s.bridge.registration(id).await.unwrap();
    let invitation = until(q, || async {
        principal::pair_invitations(q, s.space, s.member.principal)
            .await
            .unwrap()
            .into_iter()
            .find(|(_, pair, _)| *pair == space)
    })
    .await
    .2;
    assert!(matches!(
        principal::answer_pair(q, &s.b, s.space, id, invitation)
            .await
            .unwrap(),
        principal::PairAnswer::Offered(_)
    ));
    until(b, || async {
        let pass = s.bridge.serve_dialogue(&via).await.unwrap();
        (pass.handled > 0 && pass.waiting.is_empty()).then_some(())
    })
    .await;
    assert_eq!(
        s.store.pair_voters(b, space).await.unwrap_err().outcome(),
        Outcome::NotAdmitted
    );
    until(q, || async {
        principal::accept_pair_welcomes(q, s.space, s.member.principal)
            .await
            .unwrap()
            .contains(&space)
            .then_some(())
    })
    .await;
    let qc = connect(&env, q, addr, space);
    qc.connected(sdk::WAIT).await.unwrap();
    qc.refresh_authority().await.unwrap();
    let candidate = rtk_sdk::BridgeCandidate {
        registration: id,
        platform: "slack".into(),
        operator: world::OPERATOR.into(),
    };
    let consent = q
        .sync_bridge_consent(space, vec![candidate])
        .await
        .unwrap()
        .unwrap();
    qc.wait_accepted(consent, sdk::WAIT).await.unwrap();
    let original_message = say(&s, space, &qc, "finish once").await;
    rtk_env::failpoints::set("executor.pb2", rtk_env::failpoints::Action::Error);
    let interrupted = s.bridge.mirror_pass(&registration).await;
    rtk_env::failpoints::remove("executor.pb2");
    assert!(interrupted.unwrap().deferred.is_some());
    assert!(!s.texts().iter().any(|t| t == "finish once"));
    support::wait_for_audit(&dir, space).await;
    drop(old);
    bc.stop().await.unwrap();
    qc.stop().await.unwrap();
    s.base.reopen_parties().await;
    let (b, q) = (&s.member.endpoint, &s.bob.endpoint);
    let via = s.adopted().await;
    // The join confirmation was still due. It travels through the surviving
    // attachment even with the dedicated pair service completely stopped.
    assert!(
        s.store
            .continuing_pair(b, &s.m, space, s.carrier)
            .await
            .is_err()
    );
    principal::serve_pairs(q, &s.b, &s.attacher_store, s.space, s.member.principal)
        .await
        .unwrap();
    until(b, || async {
        s.bridge.serve_dialogue(&via).await.unwrap();
        s.store.pair_voters(b, space).await.ok()
    })
    .await;
    assert!(
        s.store
            .continuing_pair(b, &s.m, space, s.space)
            .await
            .is_err()
    );
    s.store
        .continuing_pair(b, &s.m, space, s.carrier)
        .await
        .unwrap();
    for pass in 0..3 {
        let (config, successor) = if pass == 0 {
            (&replacement, first)
        } else {
            (&third, second)
        };
        if pass < 2 {
            let previous = if pass == 0 {
                BrokerId::from_key(&original)
            } else {
                first
            };
            Box::pin(elect(
                &env, &mut s, space, linked, config, previous, successor,
            ))
            .await;
        }
        s.base.reopen_parties().await;
        let (b, q) = (&s.member.endpoint, &s.bob.endpoint);
        let registration = s.bridge.registration(id).await.unwrap();
        let (new, address, _) = Process::broker(config, &captures, None, false).await;
        assert_eq!(address, addr);
        let bc = connect(&env, b, addr, space);
        let qc = connect(&env, q, addr, space);
        s.pair_sessions.lock().await.insert(space, bc.clone());
        for client in [&bc, &qc] {
            client.connected(sdk::WAIT).await.unwrap();
            client.refresh_authority().await.unwrap();
        }
        assert_eq!(
            BrokerId::from_key(&b.sequencer_key(space).await.unwrap()),
            successor
        );
        assert_eq!(q.sequencer_key(s.space).await.unwrap(), home.broker);
        assert_eq!(b.sequencer_key(s.carrier).await.unwrap(), home.broker);
        assert_eq!(q.space_info(space).await.unwrap().kind, pin.pair);
        if pass == 0 {
            until(b, || async {
                (s.bridge.mirror_pass(&registration).await.unwrap().posted > 0).then_some(())
            })
            .await;
        } else if pass == 1 {
            let burn = q.request_burn(original_message).await.unwrap();
            qc.burn(burn).await.unwrap();
            until(b, || async {
                let report = s.bridge.mirror_pass(&registration).await.unwrap();
                report
                    .deletions
                    .iter()
                    .any(|(m, _)| *m == original_message)
                    .then_some(())
            })
            .await;
        }
        let words = format!("after move {pass}");
        say(&s, space, &qc, &words).await;
        until(b, || async {
            s.bridge.mirror_pass(&registration).await.unwrap();
            s.texts().contains(&words).then_some(())
        })
        .await;
        let event = s
            .slack_event(
                &format!("ev-{pass}"),
                "U-dan",
                "U-dan",
                &format!("ts-{pass}"),
                "reply",
            )
            .await;
        let before = q.space_info(space).await.unwrap().cursor;
        s.bridge
            .ingest_event(&registration, Inbound::Event(event), &NoFiles, &*s.m)
            .await
            .unwrap();
        until(q, || async {
            q.history(space)
                .await
                .unwrap()
                .iter()
                .any(|row| row.message.seq > before && row.kind == rtk_types::Kind::External)
                .then_some(())
        })
        .await;
        if pass == 0 {
            // This time the platform and the home journal already have the
            // outcome. Loss interrupts the bridge's own retirement transaction.
            say(&s, space, &qc, "already accepted").await;
            let point = "bridge.mirror.retiring_flight";
            rtk_env::failpoints::set(point, rtk_env::failpoints::Action::Error);
            let interrupted = s.bridge.mirror_pass(&registration).await;
            rtk_env::failpoints::remove(point);
            assert!(interrupted.is_err() || interrupted.unwrap().deferred.is_some());
            assert!(s.texts().iter().any(|text| text == "already accepted"));
        }
        bc.read_through(space, sdk::WAIT).await.unwrap();
        qc.read_through(space, sdk::WAIT).await.unwrap();
        bc.stop().await.unwrap();
        qc.stop().await.unwrap();
        drop(new);
    }
    assert_eq!(
        s.texts()
            .iter()
            .filter(|t| t.as_str() == "finish once")
            .count(),
        1
    );
    assert_eq!(
        s.texts()
            .iter()
            .filter(|t| t.as_str() == "already accepted")
            .count(),
        1
    );
    let seen = s.fake.seen.lock().unwrap();
    let index = seen
        .iter()
        .position(|r| {
            serde_json::from_slice::<Value>(&r.body).is_ok_and(|v| v["text"] == "finish once")
        })
        .unwrap();
    assert!(seen.iter().any(|r| {
        r.path == "/api/chat.delete"
            && serde_json::from_slice::<Value>(&r.body)
                .is_ok_and(|v| v["ts"] == format!("post-{}", index + 1))
    }));
}

async fn elect(
    env: &Env,
    s: &mut Scenario,
    space: SpaceId,
    linked: bool,
    replacement: &Path,
    previous: BrokerId,
    expected: BrokerId,
) {
    s.base.reopen_parties().await;
    let q = &s.bob.endpoint;
    let result = operator(replacement, &["--space", &space.to_string()]).await;
    let offer: Signed<Offer> = rtk_codec::from_slice(
        &BASE64
            .decode(result["offer"].as_str().unwrap().as_bytes())
            .unwrap(),
    )
    .unwrap();
    let operator_path = env.path("inspection.json");
    fs::write(&operator_path, result.to_string()).unwrap();
    let inspection = operator_path.to_str().unwrap();
    let id_text = space.to_string();
    let check = ["space", "successors", &id_text, "--offer", inspection];
    let inspected = command(s, &s.bob, &check).await;
    assert_eq!(inspected["status"], "completed", "{inspected}");
    assert_eq!(
        q.approve_succession(offer.statement.proposal.clone(), None)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::DependencyMissing
    );
    s.base.reopen_parties().await;
    let checked = command(s, &s.member, &check).await;
    assert!(checked["result"]["vote"].is_null(), "{checked}");
    assert!(checked["result"]["offer"].is_string(), "{checked}");
    let report = env.path("continuity.json");
    fs::write(&report, checked["result"].to_string()).unwrap();
    let file = report.to_str().unwrap();
    let refused = command(
        s,
        &s.member,
        &["space", "approve-successor", &id_text, "--offer", file],
    )
    .await;
    assert_eq!(refused["outcome"], "policy-denied", "{refused}");
    s.base.reopen_parties().await;
    let mut ballots = vec![ballot(s, &s.bob, space, file).await];
    if linked {
        let q = &s.bob.endpoint;
        let held = q.succession_vote(space).await.unwrap().unwrap();
        assert!(
            s.member
                .endpoint
                .check_succession_votes(offer.statement.proposal.clone(), vec![held])
                .await
                .is_err()
        );
        s.base.reopen_parties().await;
        let insufficient = command(
            s,
            &s.carol,
            &["space", "approve-successor", &id_text, "--offer", file],
        )
        .await;
        assert_ne!(insufficient["outcome"], "ceremony-required");
        let witnessed = env.path("counterpart.json");
        fs::write(&witnessed, ballots[0].to_string()).unwrap();
        ballots.push(ballot(s, &s.carol, space, witnessed.to_str().unwrap()).await);
        let p = &s.carol.endpoint;
        assert!(!p.spaces().await.unwrap().contains(&space));
        assert!(!p.succession_routes().await.unwrap().contains(&space));
    }
    s.base.reopen_parties().await;
    assert!(s.bob.endpoint.pair_ballot(space).await.unwrap().is_some());
    assert_eq!(
        s.carol.endpoint.pair_ballot(space).await.unwrap().is_some(),
        linked
    );
    for endpoint in [&s.bob.endpoint]
        .into_iter()
        .chain(linked.then_some(&s.carol.endpoint))
    {
        let vote = endpoint.pair_ballot(space).await.unwrap().unwrap();
        assert_eq!(vote.vote.statement.decision.new_broker, expected);
        assert_eq!(
            BrokerId::from_key(&vote.continuity.statement.previous),
            previous
        );
    }
    let mut args = Vec::new();
    for (index, vote) in ballots.iter().enumerate() {
        let file = env.path(&format!("vote-{index}.json"));
        fs::write(&file, vote.to_string()).unwrap();
        args.extend(["--vote".to_string(), file.to_str().unwrap().to_owned()]);
    }
    let mut follow = check.to_vec();
    follow.push("--follow");
    follow.extend(args.iter().map(String::as_str));
    let followed = command(s, &s.member, &follow).await;
    assert_eq!(
        followed["result"]["successors"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|view| view["can_take_over"] == true)
            .count(),
        1,
        "{followed}"
    );
    let installed = operator(
        replacement,
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
    )
    .await;
    assert_eq!(installed["installed"], true);
}
