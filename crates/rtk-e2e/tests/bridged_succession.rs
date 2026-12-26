//! Dedicated pair service loss with the shipped broker and operator, real MLS
//! endpoints and the local Slack stand-in (PRD §§6.11, 17.6, 18.4, 19).
#![cfg(target_os = "linux")]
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
use rtk_broker::succession::{Offer, PairBallot};
use rtk_proto::{BrokerId, CeremonyChannel, CeremonyDecision, Signed};
use rtk_sdk::{BrokerClient, Endpoint, SdkError, pair_service::PairService};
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
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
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

async fn ballot(person: &Endpoint, space: SpaceId, error: SdkError) -> PairBallot {
    let SdkError::CeremonyRequired(id) = error else {
        panic!("expected a separated decision: {error}")
    };
    let rendered = person.proposal(id).await.unwrap();
    let confirmation = person
        .confirm_proposal(
            rendered.proposal,
            CeremonyDecision::Confirm,
            CeremonyChannel::SeparateDevice,
        )
        .await
        .unwrap();
    person.confirm_succession(id, confirmation).await.unwrap();
    person.pair_ballot(space).await.unwrap().unwrap()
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
    let key = operator(&replacement, &[]).await;
    let successor = BrokerId::from_bytes(
        HEXLOWER
            .decode(key["broker"].as_str().unwrap().as_bytes())
            .unwrap()
            .try_into()
            .unwrap(),
    );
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
        successors: [successor].into(),
        enrollment: linked.then(|| (p.device(), p.device_key())),
    };
    for endpoint in [b, q].into_iter().chain(linked.then_some(p)) {
        endpoint
            .provision_pair(home.clone(), pin.clone())
            .await
            .unwrap();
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
    s.base.reopen_parties().await;
    let q = &s.bob.endpoint;
    let result = operator(&replacement, &["--space", &space.to_string()]).await;
    let offer: Signed<Offer> = rtk_codec::from_slice(
        &BASE64
            .decode(result["offer"].as_str().unwrap().as_bytes())
            .unwrap(),
    )
    .unwrap();
    let decision = q.inspect_succession(offer.clone()).await.unwrap();
    assert_eq!(
        q.approve_succession(offer.statement.proposal.clone(), None)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::DependencyMissing
    );
    s.base.reopen_parties().await;
    let (b, q, p) = (&s.member.endpoint, &s.bob.endpoint, &s.carol.endpoint);
    s.store
        .continuing_pair(b, &s.m, space, s.carrier)
        .await
        .unwrap();
    let proof = b.attest_pair(offer.clone()).await.unwrap();
    assert_eq!(proof.statement.statement, decision);
    assert!(
        b.approve_succession(offer.statement.proposal.clone(), None)
            .await
            .is_err()
    );
    assert!(b.succession_vote(space).await.unwrap().is_none());
    assert_eq!(
        q.review_pair(proof.clone()).await.unwrap(),
        Some(offer.clone())
    );
    let mut ballots = vec![
        ballot(
            q,
            space,
            q.approve_succession(offer.statement.proposal.clone(), None)
                .await
                .unwrap_err(),
        )
        .await,
    ];
    if linked {
        assert!(
            b.check_succession_votes(
                offer.statement.proposal.clone(),
                vec![ballots[0].vote.clone()]
            )
            .await
            .is_err()
        );
        assert!(p.review_pair(proof.clone()).await.unwrap().is_none());
        ballots.push(
            ballot(
                p,
                space,
                p.approve_represented(proof, None).await.unwrap_err(),
            )
            .await,
        );
        assert!(!p.spaces().await.unwrap().contains(&space));
        assert!(!p.succession_routes().await.unwrap().contains(&space));
    }
    s.base.reopen_parties().await;
    let (b, q, p) = (&s.member.endpoint, &s.bob.endpoint, &s.carol.endpoint);
    assert!(q.pair_ballot(space).await.unwrap().is_some());
    assert_eq!(p.pair_ballot(space).await.unwrap().is_some(), linked);
    let votes = ballots.iter().map(|v| v.vote.clone()).collect::<Vec<_>>();
    b.follow_succession(offer, votes).await.unwrap();
    let mut args = Vec::new();
    for (index, vote) in ballots.iter().enumerate() {
        let file = env.path(&format!("vote-{index}.json"));
        fs::write(
            &file,
            json!({"vote":BASE64.encode(&rtk_codec::to_vec(vote).unwrap())}).to_string(),
        )
        .unwrap();
        args.extend(["--vote".to_string(), file.to_str().unwrap().to_owned()]);
    }
    let installed = operator(
        &replacement,
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
    )
    .await;
    assert_eq!(installed["installed"], true);
    for pass in 0..2 {
        s.base.reopen_parties().await;
        let (b, q) = (&s.member.endpoint, &s.bob.endpoint);
        let registration = s.bridge.registration(id).await.unwrap();
        let (new, address, _) = Process::broker(&replacement, &captures, None, false).await;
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
        } else {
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
