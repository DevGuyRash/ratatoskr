//! §18.3: three real broker processes, real mutual TLS, an isolated lease holder that can still
//! reach the primary, majority takeover, healing and process restart on both primary backends.

mod common;

use common::peers::{FakePeer, PeerCa, Site};
use common::*;
use rtk_broker::federation::{MAX_HOPS, Origin, Peer, PeerMessage, Route};
use rtk_broker::wire::{SpaceCreate, SpaceCreated};
use rtk_crypto::SigningKey;
use rtk_proto::{BrokerId, CursorRead, Frame, Scope, SendAccepted, SessionId};
use rtk_types::{DurationMs, Generation, Outcome, SpaceId, Timestamp};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};

const TTL: u64 = 9_000;

on_both! {
    enrollment_crosses_cluster_nodes => enrollment;
    a_minority_holder_stops_and_a_majority_takes_over => cluster;
    a_member_that_lost_its_raft_state_comes_back_as_another => replaced;
    a_cluster_member_is_answered_beside_all_its_other_requests => room_for_the_cluster;
}

/// A byte-transparent TCP gate. It changes connectivity, never the Raft or broker code.
struct Gate {
    address: std::net::SocketAddr,
    open: Arc<AtomicBool>,
    cut: tokio::sync::watch::Sender<u64>,
    stop: tokio_util::sync::CancellationToken,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl Gate {
    async fn start(target: std::net::SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let open = Arc::new(AtomicBool::new(true));
        let active = open.clone();
        let (cut, cut_rx) = tokio::sync::watch::channel(0);
        let stop = tokio_util::sync::CancellationToken::new();
        let cancelled = stop.clone();
        let task = tokio::spawn(async move {
            let mut pipes = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let Ok((mut incoming, _)) = accepted else { break; };
                        let mut cut_rx = cut_rx.clone();
                        cut_rx.borrow_and_update();
                        if !active.load(Ordering::Acquire) || pipes.len() >= 16 { continue; }
                        pipes.spawn(async move {
                            tokio::select! {
                                _ = async {
                                    let mut outgoing = TcpStream::connect(target).await?;
                                    tokio::io::copy_bidirectional(&mut incoming, &mut outgoing).await
                                } => {}
                                _ = cut_rx.changed() => {}
                            }
                        });
                    }
                    _ = pipes.join_next(), if !pipes.is_empty() => {}
                    () = cancelled.cancelled() => break,
                }
            }
            pipes.abort_all();
            while pipes.join_next().await.is_some() {}
        });
        Self {
            address,
            open,
            cut,
            stop,
            task: Some(task),
        }
    }
    fn partition(&self) {
        self.open.store(false, Ordering::Release);
        self.cut.send_modify(|version| *version += 1);
    }
    fn heal(&self) {
        self.open.store(true, Ordering::Release);
    }
    async fn stop(mut self) {
        self.stop.cancel();
        self.task.take().unwrap().await.unwrap();
    }
}
impl Drop for Gate {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

#[cfg(unix)]
fn signal(signal: &str, broker: &Process) {
    let sent = std::process::Command::new("kill")
        .args([signal, &broker.child.id().unwrap().to_string()])
        .status()
        .unwrap();
    assert!(sent.success());
}

fn private_space(creator: &Identity) -> SpaceCreate {
    SpaceCreate {
        space: SpaceId::from_bytes(random16()),
        epoch: 0,
        policy: rtk_broker::SpacePolicy::new_private(creator.principal),
        retention: None,
    }
}

/// Create a space as the SDK's `publish_space` does: a cluster that is electing a leader refuses
/// with `fenced` before it writes anything, and the same request is sent again until it leads.
async fn create_when_led(client: &mut Client, create: &SpaceCreate, expect: &str) {
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let reply = client.call(create).await;
        if reply.open::<SpaceCreated>().is_ok() {
            return;
        }
        assert_eq!(refused(&reply), Outcome::Fenced);
        assert!(tokio::time::Instant::now() < deadline, "{expect}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// A device has only HTTPS to one broker. Only another broker has the
/// operator's authenticated session. Both nodes serve the same log.
async fn enrollment(env: Env) {
    use rtk_broker::wire::{EnrollmentAnswer, EnrollmentExchange, EnrollmentPage, EnrollmentPost};

    let owner = env.org.identity();
    let (brokers, _, first_gate, second_gate) = start_cluster(&env).await;
    let mut client = Client::connect(brokers[0].addr, &env.ca, &owner).await;
    // Bootstrap files are applied before the broker reports ready, when Raft
    // can still fence writes. Publish through the live authority session instead.
    use rtk_broker::wire::{KtPublication, KtPublish, KtPublished};
    let publish = KtPublish {
        publication: env.org.sign_kt(KtPublication {
            org: env.org.id,
            entry: kt_entry_of(owner.principal, &owner.credential, &[&owner.certificate]),
            previous: None,
            journal: 0,
            issued_at: now(),
        }),
    };
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        match open_or_refusal::<KtPublished>(&client.call(&publish).await) {
            Ok(_) => break,
            Err(outcome) => assert_eq!(outcome, Outcome::Fenced),
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "Raft establishes a majority"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let device = Https::new(brokers[1].addr, &env.ca);
    let body = rtk_codec::to_vec(&EnrollmentPost {
        org: env.org.id,
        body: b"claim".to_vec(),
    })
    .unwrap();
    let post = device.request("POST", "/v1/enrollment/request", body, &[]);
    let authority = async {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(12);
        let mut handed = None;
        let exchange = |answers| EnrollmentExchange {
            access: env.org.authority_access(owner.principal, now()),
            answers,
        };
        loop {
            let page = client
                .call(&exchange(vec![]))
                .await
                .open::<EnrollmentPage>()
                .unwrap();
            if let Some(request) = page.requests.first() {
                assert_eq!(request.body, b"claim");
                // Lose the first poll response and wait for the same request again.
                if handed.is_none() {
                    handed = Some((request.broker, request.id));
                    continue;
                }
                assert_eq!(handed, Some((request.broker, request.id)));
                let answer = EnrollmentAnswer {
                    broker: request.broker,
                    id: request.id,
                    body: b"decision".to_vec(),
                };
                let next = client
                    .call(&exchange(vec![answer]))
                    .await
                    .open::<EnrollmentPage>()
                    .unwrap();
                assert!(next.requests.is_empty());
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the authority never saw the claim"
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    };
    let (reply, ()) = tokio::join!(post, authority);
    assert_eq!(reply.status, 200);
    assert_eq!(&reply.body[..], b"decision");

    // What one node lists and unlists, every other shows and hides (§13.1, §13.9).
    let card = principal_card(&owner, 1, rtk_types::WakeTier::B, "reviewer");
    client
        .call(&rtk_broker::wire::CardPublish { card })
        .await
        .open::<rtk_broker::wire::CardAck>()
        .unwrap();
    let shown = async |expected: usize| {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        loop {
            let found = device
                .request("GET", "/v1/directory?q=reviewer", Vec::new(), &[])
                .await;
            let found: Vec<rtk_proto::Signed<rtk_proto::Card>> =
                rtk_codec::from_slice(&found.body).unwrap();
            if found.len() == expected {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the other node never showed {expected} cards"
            );
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    };
    shown(1).await;
    client
        .call(&rtk_broker::wire::CardUnlist { version: 1 })
        .await
        .open::<rtk_broker::wire::CardAck>()
        .unwrap();
    shown(0).await;
    client.close().await;
    for broker in brokers {
        broker.stop().await;
    }
    first_gate.stop().await;
    second_gate.stop().await;
}

async fn start_cluster(env: &Env) -> (Vec<Process>, Vec<std::path::PathBuf>, Gate, Gate) {
    let ca = PeerCa::new();
    let mut sites = Vec::new();
    for i in 0..3 {
        let state = env.path(&format!("raft-{i}"));
        broker_directory(&state);
        let name = format!("raft-{i}.peers.test");
        let key = rtk_broker::BrokerKeys::load_or_create(&state, "rtk.broker.kt")
            .unwrap()
            .verifying_key();
        let certificate = ca.issue(&name);
        std::fs::write(state.join("peer-cert.pem"), &certificate.cert_pem).unwrap();
        private_file(
            &state.join("peer-key.pem"),
            certificate.key_pem().as_bytes(),
        );
        std::fs::write(state.join("peer-ca.pem"), ca.root_pem()).unwrap();
        sites.push((
            BrokerId::from_key(&key),
            state,
            name,
            key,
            rtk_testkit::free_port(),
        ));
    }
    sites.sort_by_key(|site| site.0);
    let first_gate = Gate::start(([127, 0, 0, 1], sites[1].4).into()).await;
    let second_gate = Gate::start(([127, 0, 0, 1], sites[2].4).into()).await;
    let members = sites
        .iter()
        .map(|site| format!("\"{}\"", data_encoding::HEXLOWER.encode(site.0.as_bytes())))
        .collect::<Vec<_>>()
        .join(",");
    let mut configs = Vec::new();
    for own in 0..3 {
        let port = sites[own].4;
        let mut extra = format!(
            "[rate.space_creation]\ncount = 1000\nper_ms = 60000\n\
             [lease]\ncoordinator = \"raft\"\npath = \"raft.db\"\nmembers = [{members}]\nttl_ms = {TTL}\n\
             [federation]\nlisten = \"127.0.0.1:{port}\"\ntls_cert = \"peer-cert.pem\"\ntls_key = \"peer-key.pem\"\n"
        );
        for (peer, site) in sites.iter().enumerate() {
            if peer == own {
                continue;
            }
            let address = match (own, peer) {
                (0, 1) => first_gate.address,
                (0, 2) => second_gate.address,
                _ => ([127, 0, 0, 1], site.4).into(),
            };
            extra.push_str(&format!(
                "[[federation.peers]]\nkey = \"{}\"\nname = \"{}\"\naddress = \"{address}\"\nca = \"peer-ca.pem\"\norgs = []\n",
                data_encoding::HEXLOWER.encode(&site.3.to_bytes()), site.2));
        }
        configs.push(write_config(env, &sites[own].1, &extra));
    }
    let brokers = futures::future::join_all(
        configs
            .iter()
            .map(|config| Process::spawn(config, None, false)),
    )
    .await;
    (brokers, configs, first_gate, second_gate)
}

/// A member without its Raft state could vote twice in one term. So it stays out until the others
/// gave its place to another identity, and that one counts for the majority then.
async fn replaced(env: Env) {
    let (mut brokers, configs, first_gate, second_gate) = start_cluster(&env).await;
    let owner = env.org.identity();
    let mut client = Client::connect(brokers[1].addr, &env.ca, &owner).await;
    create_when_led(&mut client, &private_space(&owner), "the first majority").await;
    client.close().await;
    // The first by its ID is the one that would found a cluster.
    let lost = brokers.remove(0);
    lost.stop().await;
    let state = configs[0].parent().unwrap();
    let key = |state: &std::path::Path| {
        rtk_broker::BrokerKeys::load_or_create(state, "rtk.broker.kt")
            .unwrap()
            .verifying_key()
    };
    let old = key(state);
    for file in ["raft.db", "raft.db-wal", "raft.db-shm"] {
        if let Err(error) = std::fs::remove_file(state.join(file)) {
            assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
        }
    }
    let (status, said) = Process::refused(&configs[0]).await;
    assert!(
        !status.success() && said.contains("lost its Raft state"),
        "{said}"
    );
    std::fs::remove_file(state.join("broker.seed")).unwrap();
    let new = key(state);
    let hex = |bytes: &[u8]| data_encoding::HEXLOWER.encode(bytes);
    let id = |key: &rtk_crypto::VerifyingKey| hex(BrokerId::from_key(key).as_bytes());
    // Its new identity is not a member of anything, and it says what the others have to write.
    let (status, said) = Process::refused(&configs[0]).await;
    assert!(
        !status.success() && said.contains(&id(&new)) && said.contains(&hex(&new.to_bytes())),
        "{said}"
    );
    let rewrite = |config: &std::path::Path, former: bool| {
        let text = std::fs::read_to_string(config)
            .unwrap()
            .replace(&hex(&old.to_bytes()), &hex(&new.to_bytes()))
            .replace(&id(&old), &id(&new));
        let named = format!("path = \"raft.db\"\nformer = [\"{}\"]\n", id(&old));
        let text = if former {
            text.replace("path = \"raft.db\"\n", &named)
        } else {
            text
        };
        std::fs::write(config, text).unwrap();
    };
    // Without the name of the one that is gone, the new one would found a cluster of its own.
    rewrite(&configs[0], false);
    let (status, said) = Process::refused(&configs[0]).await;
    assert!(!status.success() && said.contains("`former`"), "{said}");
    for broker in brokers {
        broker.stop().await;
    }
    for config in &configs {
        rewrite(config, true);
    }
    let mut brokers = futures::future::join_all(
        configs
            .iter()
            .map(|config| Process::spawn(config, None, false)),
    )
    .await;
    let mut client = Client::connect(brokers[1].addr, &env.ca, &owner).await;
    // Only with the new member's vote can the second broker still agree to anything once the third
    // is gone. Until the change is through, the old majority was the second and the third.
    let voters = |state: &std::path::Path| -> Vec<String> {
        let database = rusqlite::Connection::open(state.join("raft.db")).unwrap();
        let bytes: Vec<u8> = database
            .query_row(
                "SELECT value FROM endpoint_kv WHERE key=?1",
                [b"broker-raft-state/1".as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        let state: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let configs = state["machine"]["membership"]["membership"]["configs"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        match configs.as_slice() {
            [voters] => serde_json::from_value(voters.clone()).unwrap(),
            _ => Vec::new(),
        }
    };
    let deadline = tokio::time::Instant::now() + WAIT;
    while !voters(configs[1].parent().unwrap()).contains(&id(&new)) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the majority takes the new member in"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    brokers.pop().unwrap().stop().await;
    create_when_led(
        &mut client,
        &private_space(&owner),
        "the new member counts for the majority",
    )
    .await;
    client.close().await;
    for broker in brokers {
        broker.stop().await;
    }
    first_gate.stop().await;
    second_gate.stop().await;
}

async fn cluster(env: Env) {
    let (mut brokers, configs, first_gate, second_gate) = start_cluster(&env).await;
    let owner = env.org.identity();
    let successor = env.org.device_of(owner.principal);
    let mut first = Client::connect(brokers[0].addr, &env.ca, &owner).await;
    let space = SpaceId::from_bytes(random16());
    let create = SpaceCreate {
        space,
        ..private_space(&owner)
    };
    create_when_led(&mut first, &create, "Raft establishes a majority").await;
    add_members(&mut first, space, 0, &[&successor]).await;
    let mut before = send_text(&mut first, space, 1, b"before partition").await;
    // The three share one store, so one that says nothing has no space that the others do not know
    // (§13.9).
    let missing = CursorRead {
        space: SpaceId::from_bytes(random16()),
        after: rtk_types::Seq(0),
        max: 1,
    };
    #[cfg(unix)]
    {
        signal("-STOP", &brokers[2]);
        let answer = first.call(&missing).await;
        signal("-CONT", &brokers[2]);
        assert_eq!(refused(&answer), Outcome::NotFound);
    }
    first_gate.partition();
    second_gate.partition();
    let partitioned = tokio::time::Instant::now();
    // No other node has attempted takeover yet: this refusal must come from losing the
    // majority, not merely from the primary being fenced by the next holder.
    loop {
        let reply = first
            .call(&message(
                &owner,
                space,
                1,
                &Spec::text(),
                b"lease still valid?",
            ))
            .await;
        match open_or_refusal::<SendAccepted>(&reply) {
            Ok(accepted) => before = accepted,
            Err(Outcome::Fenced) => break,
            Err(other) => panic!("unexpected minority outcome: {other}"),
        }
        assert!(
            partitioned.elapsed() < Duration::from_millis(TTL),
            "minority stops within its lease timeout"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let mut next = Client::connect(brokers[1].addr, &env.ca, &successor).await;
    let request = message(&successor, space, 1, &Spec::text(), b"majority");
    let after = loop {
        let reply = next.call(&request).await;
        if let Ok(after) = reply.open::<SendAccepted>() {
            break after;
        }
        assert_eq!(refused(&reply), Outcome::Fenced);
        assert!(
            partitioned.elapsed() < WAIT,
            "the majority obtains the lease"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert!(after.annotation.statement.generation > before.annotation.statement.generation);
    assert_eq!(
        after.annotation.statement.seq.0,
        before.annotation.statement.seq.0 + 1
    );
    assert_eq!(
        refused(
            &first
                .call(&message(&owner, space, 1, &Spec::text(), b"minority"))
                .await
        ),
        Outcome::Fenced
    );
    // Advance beyond the configured Raft snapshot threshold while the first node is absent.
    // Its return must support future quorum commits, including snapshot catch-up.
    for _ in 0..200 {
        let create = private_space(&owner);
        create_when_led(&mut next, &create, "the majority keeps its lease").await;
    }
    first_gate.heal();
    second_gate.heal();
    first.abort();
    brokers[0].kill();
    brokers[0].exit().await;
    // It returns over a slow link. Catching up one log entry per round trip would take longer than
    // WAIT, and the third broker is gone before it has: until then nothing can be committed.
    // A full catch-up batch never gets through. The leader must be able
    // to retry smaller ranges without changing the cluster's lease TTL.
    brokers[0] = Process::spawn(
        &configs[0],
        Some("raft.rpc=sleep(350),raft.large_append=error"),
        false,
    )
    .await;
    let mut restarted = Client::connect(brokers[0].addr, &env.ca, &owner).await;
    // The restarted holder never sequences at the generation it lost. On a loaded machine the
    // majority's lease may have lapsed meanwhile; then it may hold the space again, at a new one.
    let request = message(&owner, space, 1, &Spec::text(), b"old holder restarted");
    let regained = match open_or_refusal::<SendAccepted>(&restarted.call(&request).await) {
        Ok(accepted) => {
            assert!(
                accepted.annotation.statement.generation > after.annotation.statement.generation
            );
            Some(accepted)
        }
        Err(outcome) => {
            assert_eq!(outcome, Outcome::Fenced);
            None
        }
    };
    brokers.pop().unwrap().stop().await;
    let create = private_space(&owner);
    create_when_led(
        &mut next,
        &create,
        "the restarted member rejoins the quorum",
    )
    .await;
    // Nor has one that is stopped.
    assert_eq!(refused(&next.call(&missing).await), Outcome::NotFound);
    let (holder, author, latest) = match regained {
        Some(accepted) => (&mut restarted, &owner, accepted),
        None => (&mut next, &successor, after),
    };
    let request = message(author, space, 1, &Spec::text(), b"majority continues");
    let deadline = tokio::time::Instant::now() + WAIT;
    let last = loop {
        match open_or_refusal::<SendAccepted>(&holder.call(&request).await) {
            Ok(accepted) => break accepted,
            Err(outcome) => assert_eq!(outcome, Outcome::Fenced),
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the space has a holder again"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(
        last.annotation.statement.seq.0,
        latest.annotation.statement.seq.0 + 1
    );
    restarted.close().await;
    next.close().await;
    for broker in brokers {
        broker.stop().await;
    }
    first_gate.stop().await;
    second_gate.stop().await;
}

/// A member of the cluster may have as many other requests open here as a broker ever has at another.
/// What the cluster agrees by is answered all the same, or its members would lose their lease.
async fn room_for_the_cluster(env: Env) {
    let ca = PeerCa::new();
    let site = Site::main(&env, &ca, "r.peers.test", env.org.id, "r.example");
    let (member_org, silent_org) = (Org::new(false), Org::new(false));
    let keys = [(); 2].map(|()| FakePeer::key_below(site.id()));
    let certs = ["m.peers.test", "s.peers.test"].map(|name| ca.issue(name));
    let pin = |key: &SigningKey, name: &str, org: rtk_types::OrgId| Peer {
        key: key.verifying_key(),
        name: name.into(),
        address: ([127, 0, 0, 1], rtk_testkit::free_port()).into(),
        roots: vec![ca.root()],
        orgs: [org].into(),
        kt: peer_kt([org]),
        handle_domains: Default::default(),
    };
    let peers = [
        pin(&keys[0], "m.peers.test", member_org.id),
        pin(&keys[1], "s.peers.test", silent_org.id),
    ];
    let members = [peers[0].id(), peers[1].id(), site.id()].map(|id| {
        let id = data_encoding::HEXLOWER.encode(id.as_bytes());
        format!("\"{id}\"")
    });
    let lease = format!(
        "[lease]\ncoordinator = \"raft\"\npath = \"raft.db\"\nmembers = [{}]\nttl_ms = {TTL}\n",
        members.join(",")
    );
    let anchors = [&env.org.anchor, &member_org.anchor, &silent_org.anchor];
    let config = site.config(&env, &ca, &peers, &anchors, &lease);
    let broker = Process::spawn(&config, None, false).await;
    let [member_key, silent_key] = keys;
    let mut member = FakePeer::connect(&site, &ca, &certs[0], member_key, None).await;
    let mut silent = FakePeer::connect(&site, &ca, &certs[1], silent_key, None).await;

    // Each is about a space that the broker looks for at the other partner, which says nothing.
    const OPEN: u64 = 256;
    let bob = member_org.identity();
    for id in 1..=OPEN {
        let space = SpaceId::from_bytes(random16());
        let read = CursorRead {
            space,
            after: rtk_types::Seq(0),
            max: 1,
        };
        let mut message = [0; 32];
        message[..8].copy_from_slice(&id.to_be_bytes());
        let request = PeerMessage::Request {
            id,
            route: Route {
                message,
                path: vec![member.id],
                hops_left: MAX_HOPS,
            },
            space,
            session: SessionId::from_bytes([7; 16]),
            origin: Box::new(Origin {
                forwarders: Vec::new(),
                certificate: bob.certificate.clone(),
                credential: bob.credential.clone(),
                probationary: false,
                authorities: Vec::new(),
            }),
            frame: Frame::wrap(7, &read).unwrap(),
        };
        member.send(&request).await;
    }
    let mut sought = 0;
    while sought < OPEN {
        let message = silent.recv(WAIT).await.expect("the broker looks for each");
        sought += u64::from(matches!(message, PeerMessage::Locate { .. }));
    }
    // A request for a lease of another length than the cluster's, which is refused at once.
    #[derive(serde::Serialize)]
    struct LeaseRequest {
        scope: Scope,
        holder: BrokerId,
        fenced: Generation,
        renew: Option<Generation>,
        now: Timestamp,
        ttl: DurationMs,
    }
    #[derive(serde::Serialize)]
    enum Rpc {
        Write(Vec<LeaseRequest>),
    }
    let request = LeaseRequest {
        scope: Scope::Space(SpaceId::from_bytes(random16())),
        holder: member.id,
        fenced: Generation(0),
        renew: None,
        now: now(),
        ttl: DurationMs::from_millis(TTL + 1),
    };
    let body = rtk_codec::to_vec(&Rpc::Write(vec![request])).unwrap();
    let id = OPEN + 1;
    member.send(&PeerMessage::RaftRequest { id, body }).await;
    let mut ended = 0;
    loop {
        match member.recv(WAIT).await.expect("the cluster's answer") {
            PeerMessage::RaftAnswer { id: answered, .. } if answered == id => break,
            PeerMessage::Response { .. } => ended += 1,
            _ => {}
        }
    }
    assert_eq!(ended, 0, "it waited for no other request to end");
    drop((member, silent));
    broker.stop().await;
}
