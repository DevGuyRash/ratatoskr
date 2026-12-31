//! PRD §§4.2, 4.7, 7.6, 18.3. The same journeys with Raft over shared SQLite
//! and PostgreSQL lease rows over shared PostgreSQL, without any peer links.
#![cfg(unix)]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
mod support;

use common::{peers::PeerCa, *};
use rtk_broker::wire::{
    AuthorityAck, KtCurrent, KtPublication, KtPublish, KtPublished, KtRead, MemberRevoke,
};
use rtk_kt::{CheckpointNote, KtEntry};
use rtk_types::Outcome;
use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};
use support::Daemon;

on_both! {
    ticket_through_b_then_send => enroll;
    operator_continues_at_b_when_a_stops => takeover;
    removal_at_a_closes_b => remove;
    replaced_key_at_a_stops_working_at_b => rotate;
    expulsion_at_a_reaches_live_and_returning_nodes => expel;
    an_unverifiable_journal_is_not_an_empty_log => wrong_key;
}

struct Node {
    dir: PathBuf,
    process: Process,
}

impl Node {
    fn provision(&self, env: &Env, state: &Path, founder: &Daemon) -> String {
        let endpoint = format!("wss://{}/v1/ws", self.process.addr);
        let provision = rtkd_core::endpoint::RemoteBrokerProvision {
            server_rotations: Vec::new(),
            endpoint: endpoint.clone(),
            broker: rtk_sdk::local_broker::key(&self.dir).unwrap(),
            anchor: founder.public_bootstrap().anchor,
            ca: env.ca.cert_der().to_vec(),
            addresses: vec![std::net::Ipv4Addr::LOCALHOST.into()],
            behind_proxy: false,
        };
        let config = rtkd_core::config::DaemonConfig::default()
            .with_broker_endpoint(&endpoint)
            .unwrap();
        fs::write(state.join("daemon.toml"), config.to_toml().unwrap()).unwrap();
        fs::write(
            state.join("remote-broker.rce"),
            rtk_codec::to_vec(&provision).unwrap(),
        )
        .unwrap();
        // A client moving between nodes retains its original log pins.
        let trust = state.join("kt-trust.rce");
        if !trust.exists() {
            let pins = rtk_sdk::local_broker::kt_trust(&self.dir).unwrap();
            fs::write(trust, rtk_codec::to_vec(&pins).unwrap()).unwrap();
        }
        endpoint
    }

    async fn checkpoint(&self, env: &Env) -> CheckpointNote {
        let reply = Https::new(self.process.addr, &env.ca)
            .request("GET", "/v1/kt/checkpoint", vec![], &[])
            .await;
        assert_eq!(reply.status, 200);
        CheckpointNote::from_note(reply.body).unwrap()
    }
}

async fn cluster(env: &Env, founder: Option<&Daemon>) -> [Node; 3] {
    let ca = PeerCa::new();
    let mut sites = Vec::new();
    for i in 0..3 {
        let dir = env.path(&format!("node-{i}"));
        broker_directory(&dir);
        private_file(&dir.join("cluster.seed"), &env.seed);
        let key = rtk_sdk::local_broker::key(&dir).unwrap();
        let name = format!("node-{i}.peers.test");
        let cert = ca.issue(&name);
        fs::write(dir.join("peer-cert.pem"), &cert.cert_pem).unwrap();
        private_file(&dir.join("peer-key.pem"), cert.key_pem().as_bytes());
        fs::write(dir.join("peer-ca.pem"), ca.root_pem()).unwrap();
        sites.push((dir, name, key, rtk_testkit::free_port()));
    }
    let mut anchors = vec![&env.org.anchor];
    let bootstrap = founder.map(Daemon::public_bootstrap);
    if let Some(public) = &bootstrap {
        anchors.push(&public.anchor);
        // Provision the first node before starting consensus. No operator entry on B or C.
        let dir = &sites[0].0;
        let identity = &public.identity;
        let mut entry = kt_entry_of(
            identity.credential.statement.principal_id,
            &identity.credential,
            &[&identity.certificate],
        );
        entry.controller_set = identity.credential.statement.controller_set.clone();
        let file = dir.join("kt-bootstrap-founder.rce");
        fs::write(&file, rtk_codec::to_vec(&entry).unwrap()).unwrap();
        let first = write_config_for(env, dir, &Stores::main(env), &anchors, "");
        Process::spawn(&first, None, false).await.stop().await;
        fs::remove_file(file).unwrap();
    }
    let hex = data_encoding::HEXLOWER;
    let members = sites
        .iter()
        .map(|(_, _, key, _)| hex.encode(rtk_proto::BrokerId::from_key(key).as_bytes()))
        .collect::<Vec<_>>();
    let mut nodes = Vec::new();
    for (dir, _, key, port) in &sites {
        let lease = match &env.pg {
            Some(pg) => format!(
                "[lease]\ncoordinator = \"postgres\"\nconninfo = \"{}\"\nca = \"ca.pem\"\nttl_ms = 6000\n",
                pg.conninfo(&pg.leases)
            ),
            None => {
                let mut config = format!(
                    "[lease]\ncoordinator = \"raft\"\npath = \"raft.db\"\nmembers = {members:?}\nttl_ms = 6000\n\
                    [federation]\nlisten = \"127.0.0.1:{port}\"\ntls_cert = \"peer-cert.pem\"\ntls_key = \"peer-key.pem\"\n"
                );
                for (_, name, peer, port) in &sites {
                    if peer != key {
                        config.push_str(&format!("[[federation.peers]]\nkey = \"{}\"\nname = {name:?}\naddress = \"127.0.0.1:{port}\"\nca = \"peer-ca.pem\"\norgs = []\n", hex.encode(&peer.to_bytes())));
                    }
                }
                config
            }
        };
        let path = write_config_for(env, dir, &Stores::main(env), &anchors, &lease);
        let config = fs::read_to_string(&path)
            .unwrap()
            .replace("[state]", "[state]\nmember_operated_log = true");
        fs::write(&path, config).unwrap();
        let process = Process::spawn(&path, None, false).await;
        nodes.push(Node {
            dir: dir.clone(),
            process,
        });
    }
    let nodes: [Node; 3] = nodes.try_into().ok().unwrap();
    // Observe a successful fenced write before testing a journey.
    let mut client = Client::connect(nodes[0].process.addr, &env.ca, &env.org.identity()).await;
    let ready = env.org.identity();
    publish(
        env,
        &mut client,
        kt_entry_of(ready.principal, &ready.credential, &[&ready.certificate]),
        None,
    )
    .await;
    client.close().await;
    nodes
}

async fn publish(
    env: &Env,
    client: &mut Client,
    entry: KtEntry,
    previous: Option<[u8; 32]>,
) -> KtPublished {
    let update = KtPublish {
        publication: env.org.sign_kt(KtPublication {
            org: env.org.id,
            entry,
            previous,
            journal: 0,
            issued_at: now(),
        }),
    };
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        match open_or_refusal(&client.call(&update).await) {
            Ok(done) => return done,
            Err(error) => assert_eq!(error, Outcome::Fenced),
        }
        assert!(tokio::time::Instant::now() < deadline, "leader election");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

async fn reply(daemon: &Daemon, args: &[&str]) -> Value {
    daemon.cli(args, None).await.1["reply"].take()
}

async fn done(daemon: &Daemon, args: &[&str]) -> Value {
    let reply = reply(daemon, args).await;
    assert_eq!(reply["status"], "completed", "{} failed: {reply}", args[0]);
    reply["result"].clone()
}

async fn attach(env: &Env, operator: &mut Daemon, node: &Node) -> String {
    drop(operator.process.take());
    let endpoint = node.provision(env, operator.state.path(), operator);
    operator.restart().await;
    let up = done(operator, &["up", "--broker", &endpoint]).await;
    up["principal"].as_str().unwrap().to_owned()
}

async fn member(env: &Env, operator: &Daemon, node: &Node) -> (Daemon, String) {
    let state = tempfile::tempdir().unwrap();
    let endpoint = node.provision(env, state.path(), operator);
    let mut daemon = Daemon::resume(state).await;
    let ticket = done(operator, &["enroll", "--issue-ticket"]).await;
    let installed = done(
        &daemon,
        &["enroll", "--ticket", ticket["handoff"].as_str().unwrap()],
    )
    .await;
    assert!(
        installed["credential"].is_string(),
        "the authority did not return a credential"
    );
    daemon.restart().await;
    let up = done(&daemon, &["up", "--broker", &endpoint]).await;
    let shown = reply(&daemon, &["consent", "review"]).await;
    let (_, code) = shown["reason"]
        .as_str()
        .unwrap()
        .rsplit_once("Code: ")
        .unwrap();
    let approved = reply(&daemon, &["consent", "review", "--code", code]).await;
    assert_eq!(approved["outcome"], "durably-queued", "{approved}");
    (daemon, up["principal"].as_str().unwrap().to_owned())
}

async fn enroll(env: Env) {
    let mut operator = Daemon::start_person().await;
    let [a, b, c] = cluster(&env, Some(&operator)).await;
    attach(&env, &mut operator, &a).await;
    let (sender, _) = member(&env, &operator, &b).await;
    let (reader, principal) = member(&env, &operator, &b).await;
    let until = tokio::time::Instant::now() + support::WAIT;
    let space = loop {
        let dm = reply(&sender, &["dm", &principal]).await;
        if let Some(space) = dm["result"]["space"].as_str() {
            break space.to_owned();
        }
        assert!(tokio::time::Instant::now() < until, "{dm}");
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    let words = "through the second node";
    done(&sender, &["send", "--space", &space, "--text", words]).await;
    let until = tokio::time::Instant::now() + support::WAIT;
    while !done(&reader, &["inbox"]).await.to_string().contains(words) {
        assert!(tokio::time::Instant::now() < until, "message never arrived");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    drop((operator, sender, reader));
    for node in [a, b, c] {
        node.process.stop().await;
    }
}

async fn takeover(env: Env) {
    let mut operator = Daemon::start_person().await;
    let [a, b, c] = cluster(&env, Some(&operator)).await;
    let principal = attach(&env, &mut operator, &a).await;
    a.process.stop().await;
    drop(operator.process.take());
    tokio::time::sleep(Duration::from_secs(8)).await;
    assert_eq!(attach(&env, &mut operator, &b).await, principal);
    let _new_member = member(&env, &operator, &b).await;
    drop(operator);
    for node in [b, c] {
        node.process.stop().await;
    }
}

async fn remove(env: Env) {
    change(env, false).await
}
async fn rotate(env: Env) {
    change(env, true).await
}

async fn change(env: Env, rotate: bool) {
    let [a, b, c] = cluster(&env, None).await;
    let mut operator = Client::connect(a.process.addr, &env.ca, &env.org.identity()).await;
    // An organization-certified device would get in on its certificate alone if B missed the update.
    let device = env.org.identity();
    let mut entry = kt_entry_of(device.principal, &device.credential, &[&device.certificate]);
    let first = publish(&env, &mut operator, entry.clone(), None).await;
    let old = a.checkpoint(&env).await;
    let mut active = Client::connect(b.process.addr, &env.ca, &device).await;
    let read = KtRead {
        principal: device.principal,
    };
    assert_eq!(
        active.call(&read).await.open::<KtCurrent>().unwrap().entry,
        Some(entry.clone())
    );
    let mut replacement = device.clone();
    entry.devices.clear();
    if rotate {
        replacement.key = env.org.identity().key;
        replacement.certificate = env.org.enrolled(
            device.principal,
            device.device,
            &replacement.key,
            rtk_types::ClientClass::Native,
        );
        entry
            .devices
            .push(replacement.certificate.statement.clone());
    }
    publish(&env, &mut operator, entry, Some(first.entry)).await;
    if let Some(reply) = active.try_call(&read).await {
        assert_eq!(refused(&reply), Outcome::NotAdmitted);
    }
    active.close().await;
    assert_eq!(
        Client::establish(b.process.addr, &env.ca, &device, Binding::Exporter)
            .await
            .err(),
        Some(Outcome::NotAdmitted)
    );
    if rotate {
        Client::connect(b.process.addr, &env.ca, &replacement)
            .await
            .close()
            .await;
    }
    let current = b.checkpoint(&env).await;
    let pins = rtk_sdk::local_broker::kt_trust(&a.dir).unwrap();
    for note in [&old, &current] {
        note.verify_log_signature(&pins.log_key).unwrap();
    }
    assert!(current.head().size > old.head().size);
    let path = format!(
        "/v1/kt/consistency?size={}&root={}",
        old.head().size,
        data_encoding::HEXLOWER.encode(&old.head().root)
    );
    let proof = Https::new(b.process.addr, &env.ca)
        .request("GET", &path, vec![], &[])
        .await;
    assert_eq!(proof.status, 200);
    rtk_kt::verify_consistency(old.head(), current.head(), &proof.body).unwrap();
    operator.close().await;
    for node in [a, b, c] {
        node.process.stop().await;
    }
}

async fn expel(env: Env) {
    let [a, b, c] = cluster(&env, None).await;
    let mut operator = Client::connect(a.process.addr, &env.ca, &env.org.identity()).await;
    let member = env.org.identity();
    let principal = member.principal;
    publish(
        &env,
        &mut operator,
        kt_entry_of(principal, &member.credential, &[&member.certificate]),
        None,
    )
    .await;
    let mut live = Client::connect(b.process.addr, &env.ca, &member).await;
    // A journal write on B gives it the principal lease, renewed every two
    // seconds even if the member makes no further request. A must still expel.
    let veto = rtk_proto::Signed::sign(
        rtk_identity::DeviceControllerVeto {
            signer: member.key.verifying_key(),
            principal,
            change: [7; 32],
        },
        &member.key,
    )
    .unwrap();
    let event = rtk_identity::IdentityEvent::Record(rtk_identity::IdentityRecord::DeviceVeto(veto))
        .to_authority()
        .unwrap();
    let reply = live
        .call(&rtk_broker::wire::IdentitySubmit {
            event,
            authority: None,
        })
        .await;
    open_or_refusal::<rtk_broker::wire::IdentityReceipt>(&reply).unwrap();
    let before = c.checkpoint(&env).await;
    c.process.stop().await;
    let expulsion = MemberRevoke {
        access: env.org.authority_access(principal, now()),
        credential: member.credential.clone(),
        expulsion: env.org.sign_as_authority(rtk_identity::Expulsion {
            principal,
            org: env.org.id,
            at: now(),
            device: None,
        }),
    };
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        match open_or_refusal::<AuthorityAck>(&operator.call(&expulsion).await) {
            Ok(_) => break,
            Err(error) => assert_eq!(error, Outcome::Fenced),
        }
        assert!(tokio::time::Instant::now() < deadline, "new leader");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(
        live.ended(WAIT).await.is_some(),
        "idle session was not closed"
    );
    let c = Node {
        process: Process::spawn(&c.dir.join("broker.toml"), None, false).await,
        dir: c.dir,
    };
    let after = c.checkpoint(&env).await;
    assert!(after.head().size > before.head().size);
    assert_eq!(b.checkpoint(&env).await.head(), after.head());
    for node in [&b, &c] {
        assert_eq!(
            Client::establish(node.process.addr, &env.ca, &member, Binding::Exporter)
                .await
                .err(),
            Some(Outcome::NotAdmitted)
        );
    }
    operator.close().await;
    for node in [a, b, c] {
        node.process.stop().await;
    }
}

async fn wrong_key(env: Env) {
    let [a, b, c] = cluster(&env, None).await;
    // C has not served a client or a checkpoint. It must discover A's
    // publication even if it returns with a different log key.
    c.process.stop().await;
    private_file(
        &c.dir.join("cluster.seed"),
        &[random16(), random16()].concat(),
    );
    let cold = Process::spawn(&c.dir.join("broker.toml"), None, false).await;
    let reply = Https::new(cold.addr, &env.ca)
        .request("GET", "/v1/kt/checkpoint", vec![], &[])
        .await;
    assert_eq!(reply.status, 503);
    let id = env.org.identity();
    assert_eq!(
        Client::establish(cold.addr, &env.ca, &id, Binding::Exporter)
            .await
            .err(),
        Some(Outcome::JournalUnavailable)
    );
    Client::connect(b.process.addr, &env.ca, &id)
        .await
        .close()
        .await;
    for process in [a.process, b.process, cold] {
        process.stop().await;
    }
}
