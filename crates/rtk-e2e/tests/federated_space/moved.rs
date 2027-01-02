//! A space that two organizations share goes on at an appointed server after its own one was lost
//! (PRD §18.4). The partner's member stays at the home server, which passes the requests on.
use super::*;
use rtk_broker::succession::{Appointment, Offer, Proposal, propose};
use rtk_broker::witnessing::{JournalWitnessing, WitnessNetwork};
use rtk_broker::{Broker, BrokerBuilder, BrokerKeys, Leases, federation::FederationSettings, wire};
use rtk_proto::{BrokerId, CeremonyChannel, CeremonyDecision, Signed};
use rtk_store::{SqliteJournalStore, SqlitePrimaryStore};
use std::collections::BTreeMap;

const SECOND: [u8; 32] = [0x5c; 32];
const JOURNALS: &str = "sdk.test/second-journals";
/// The name of the replacement's own log, which its installation signs.
const LOG: &str = "sdk.test/kt/second";
type Server = Broker<SqlitePrimaryStore, SqliteJournalStore>;

/// The stores that A's lost server left, and the peer entry of the one that takes over.
struct Move {
    primary: SqlitePrimaryStore,
    authority: SqliteJournalStore,
    evidence: SqliteJournalStore,
    /// Where the replacement keeps its seed.
    signing: std::path::PathBuf,
    site: Site,
}

fn keys() -> BrokerKeys {
    BrokerKeys::from_seed(&SECOND, "rtk.broker.kt").unwrap()
}

impl Move {
    fn of(world: &World) -> Self {
        use std::io::Write;
        let env = &world.env;
        let [(lost, _), _] = world.sites.as_ref().unwrap();
        let state = env.path(&lost.stores.state);
        // Every server leaves its seed with the surviving files, as the launcher does.
        for (dir, seed) in [
            (state.clone(), lost.seed),
            (state.join("sequencer-2"), SECOND),
        ] {
            std::fs::create_dir_all(&dir).unwrap();
            rtk_crypto::private_fs::create(dir.join("broker.seed"))
                .unwrap()
                .write_all(&seed)
                .unwrap();
        }
        Self {
            primary: SqlitePrimaryStore::open(env.path(&lost.stores.primary)).unwrap(),
            authority: SqliteJournalStore::open(env.path(&lost.stores.authority)).unwrap(),
            evidence: SqliteJournalStore::open(env.path(&lost.stores.evidence)).unwrap(),
            signing: state.join("sequencer-2"),
            site: Site {
                name: "c.peers.test".into(),
                // It homes nobody: the lost server's entry stays for that.
                orgs: Default::default(),
                domains: Default::default(),
                seed: SECOND,
                key: keys().verifying_key(),
                port: rtk_testkit::free_port(),
                cert: world.ca.issue("c.peers.test"),
                stores: common::Stores::main(env),
            },
        }
    }

    fn peer(&self, world: &World) -> Peer {
        Peer {
            kt: BTreeMap::new(),
            ..self.site.as_peer(&world.ca)
        }
    }

    async fn propose(&self, world: &World, space: SpaceId) -> Proposal {
        propose(
            &self.primary,
            &self.authority,
            &self.evidence,
            &world.a_pki.pool,
            space,
            self.site.key,
            &world.env.path(&self.site.stores.state),
        )
        .await
        .unwrap()
    }

    async fn start(&self, world: &World, decision: Option<Appointment>) -> Server {
        self.start_watched(world, decision, None).await
    }

    async fn start_watched(
        &self,
        world: &World,
        decision: Option<Appointment>,
        witnessing: Option<JournalWitnessing>,
    ) -> Server {
        let [_, (b, _)] = world.sites.as_ref().unwrap();
        let keys = BrokerKeys::load_or_create(&self.signing, "rtk.broker.kt")
            .unwrap()
            .with_log_origin(LOG);
        let leases = Leases::single(keys.broker_id());
        let mut builder = BrokerBuilder::new(
            self.primary.clone(),
            self.authority.clone(),
            self.evidence.clone(),
            keys,
            leases,
            std::sync::Arc::new(rtk_env::SystemClock),
            world.env.tls(),
            "127.0.0.1:0".parse().unwrap(),
            rtk_broker::operator_statement(&common::operator()),
            std::sync::Arc::new(rtk_broker::RecordingPush::new()),
            world.env.path("second"),
        )
        .trust(trusting(&world.a_pki, &world.b_pki).trust.unwrap())
        .surviving_files(world.env.path(&self.site.stores.state))
        .federation(FederationSettings {
            listen: self.site.address(),
            identity: self.site.cert.identity(),
            peers: vec![b.as_peer(&world.ca)],
        });
        if let Some(decision) = decision {
            builder = builder.succeed(decision);
        }
        if let Some(witnessing) = witnessing {
            builder = builder.journal_witnessing(witnessing);
        }
        builder.start().await.unwrap()
    }

    /// The stopped replacement gets new keys, as its operator does it. Returns the new one's key.
    fn changes_keys(&self, world: &World) -> rtk_crypto::VerifyingKey {
        // The launcher closes the old key's part of the audit log that goes on beside the stores.
        let audit = world.env.path(&self.site.stores.state).join("audit.db");
        std::fs::copy(audit, self.signing.join("audit.db")).unwrap();
        let old = BrokerKeys::load_or_create(&self.signing, "rtk.broker.kt").unwrap();
        let cut = rtk_broker::cut::Cut::new(old.verifying_key(), Vec::new());
        let now = world.a_pki.now();
        let change = old.rotate(&self.signing, None, None, &cut, now).unwrap();
        change.verify().unwrap().broker
    }

    /// B's operator names the replacement beside the lost server and starts again.
    async fn b_adds_the_replacement(&self, world: &mut World) {
        let address = world.bobs().addr;
        world.b.take().unwrap().stop().await;
        let (site, lost) = &world.sites.as_ref().unwrap()[1];
        let options = Start {
            listen: Some(address),
            stand_ins: vec![(self.site.key, lost.key)],
            ..trusting(&world.a_pki, &world.b_pki)
        };
        let peers = vec![lost.clone(), self.peer(world)];
        let again = site.start(&world.env, peers, options).await;
        wait_peered(&again, self.site.id()).await;
        world.b = Some(again);
    }
}

/// The two witnesses that the lost server's people pinned, running. Each of them knows that server's
/// log, keeps one key for each name, and takes on a log with a name that it doesn't know yet.
async fn pinned_witnesses(world: &World) -> JournalWitnessing {
    use rtk_kt::{AddCheckpointRequest, MemoryStore, Witness};
    let pins = &world.a_pki.kt_trust;
    let mut policy = pins.witnesses.clone();
    policy.witnesses.truncate(2);
    let mut internal = Vec::new();
    for (seed, record) in (1..).zip(&mut policy.witnesses) {
        let certificate = world.env.ca.issue_localhost();
        let key = certificate.key_der().secret_der().to_vec();
        let identity = rtk_net::tls::TlsIdentity::from_pkcs8(certificate.chain(), key.into());
        let clock = std::sync::Arc::new(rtk_env::SystemClock);
        let tls = rtk_net::tls::server_config(&identity.unwrap(), None, clock).unwrap();
        let tls = tokio_rustls::TlsAcceptor::from(tls);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        record.cosigning_endpoint = format!("https://{address}/witness");
        *record = record
            .clone()
            .sign_declaration(&sdk::release::signer(seed, rtk_crypto::KeyClass::Witness))
            .unwrap();
        internal.push((format!("https://{address}"), vec![address.ip()]));
        let witness = Witness::new(
            record.clone(),
            sdk::release::witness_key(seed),
            pins.log_key.clone(),
            pins.origin.clone(),
            MemoryStore::new(),
            Default::default(),
        );
        let witness = std::sync::Arc::new(std::sync::Mutex::new(witness.unwrap()));
        let answer = move |path: &str, body: &[u8]| {
            #[derive(serde::Deserialize)]
            struct Registration {
                origin: String,
                key: rtk_kt::TransparencyPublicKey,
            }
            let now = rtk_env::Clock::now(&rtk_env::SystemClock);
            let mut witness = witness.lock().unwrap();
            if path.ends_with("/register") {
                let log: Registration = serde_json::from_slice(body).unwrap();
                let known = witness.register_deployment(&log.origin, log.key, now);
                return (if known.is_ok() { 200 } else { 503 }, Vec::new());
            }
            if path.ends_with("/add-checkpoint") {
                let request = AddCheckpointRequest::parse(body).unwrap();
                let answer = witness.add_checkpoint(&request, now);
                return (answer.status as u16, answer.wire_body().unwrap().1);
            }
            let asked = path.rsplit('/').nth(1).unwrap();
            let origins = [LOG, JOURNALS];
            let origin = origins.into_iter().find(|origin| {
                data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(origin.as_bytes())) == asked
            });
            match origin.and_then(|origin| witness.latest_cosigned(origin).unwrap()) {
                Some(note) => (200, note.as_bytes().to_vec()),
                None => (404, Vec::new()),
            }
        };
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let (tls, answer) = (tls.clone(), answer.clone());
                tokio::spawn(async move {
                    let Ok(stream) = tls.accept(stream).await else {
                        return;
                    };
                    let service = hyper::service::service_fn(
                        move |request: hyper::Request<hyper::body::Incoming>| {
                            let answer = answer.clone();
                            async move {
                                use http_body_util::BodyExt;
                                let path = request.uri().path().to_owned();
                                let body = request.into_body().collect().await?.to_bytes();
                                let (status, body) = answer(&path, &body);
                                let body = http_body_util::Full::new(bytes::Bytes::from(body));
                                let response = hyper::Response::builder().status(status);
                                Ok::<_, hyper::Error>(response.body(body).unwrap())
                            }
                        },
                    );
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                        .await;
                });
            }
        });
    }
    JournalWitnessing {
        policy,
        origin: JOURNALS.into(),
        retained_heads: world.env.path("second-heads.rce"),
        network: WitnessNetwork {
            ca: vec![world.env.ca.cert_der().to_vec()],
            internal_destinations: internal,
        },
    }
}

async fn names_successor(alice: &Seat, space: SpaceId, successor: BrokerId) {
    let owner = &alice.member.endpoint;
    let change = rtk_sdk::space_management::PolicyChange {
        successors: Some([successor].into()),
        ..Default::default()
    };
    let generation = owner.space_info(space).await.unwrap().policy_generation;
    let (id, _) = owner
        .change_space_policy(space, generation, change)
        .await
        .unwrap();
    let seq = alice.client.wait_accepted(id, WAIT).await.unwrap();
    eventually(owner, || async {
        owner.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    owner
        .publish_managed_policy(&alice.client, space)
        .await
        .unwrap();
}

/// Alice confirms the appointment and votes for it.
async fn votes(alice: &Seat, proposal: &Proposal) -> rtk_delivery::SuccessionVote {
    let e = &alice.member.endpoint;
    let asked = e.approve_succession(proposal.clone(), None).await;
    let rtk_sdk::SdkError::CeremonyRequired(id) = asked.unwrap_err() else {
        panic!("the principal must confirm the appointment")
    };
    let rendered = e.proposal(id).await.unwrap();
    let yes = e
        .confirm_proposal(
            rendered.proposal,
            CeremonyDecision::Confirm,
            CeremonyChannel::SeparateDevice,
        )
        .await
        .unwrap();
    e.approve_succession(proposal.clone(), Some(yes))
        .await
        .unwrap()
}

/// Bob's driver asks until the appointed server confirmed the move.
async fn follows(bob: &Seat, space: SpaceId, text: &str) {
    eventually(&bob.member.endpoint, || async {
        bob.client.follow_partners().await.unwrap();
        bob.client.flush();
        texts(&bob.member, space)
            .await
            .iter()
            .any(|said| said == text)
    })
    .await;
}

#[test]
fn a_partners_member_follows_a_lost_servers_space() {
    on_stack(journey);
}

/// Alice's server is lost, and the space of Alice and Bob goes on at another one. Both have written
/// there, each through the own server or its replacement.
async fn goes_on() -> (World, Seat, Seat, SpaceId, Move, Server) {
    let mut world = World::peered().await;
    let alice = seat_in(&world, false, 9411).await;
    let bob = seat_in(&world, true, 9412).await;
    let (mut alice, bob, space) = together_with(&world, true, (alice, bob)).await;
    alice
        .member
        .endpoint
        .verify_client_release(
            sdk::release::reviewed(3),
            sdk::release::update(3, world.a_pki.now(), &[1, 2]),
            0,
        )
        .await
        .unwrap();
    names_successor(&alice, space, keys().broker_id()).await;
    talk(&alice, &bob, space).await;
    let (ours, theirs) = (&alice.member.endpoint, &bob.member.endpoint);
    let settled = ours.space_info(space).await.unwrap();
    eventually(theirs, || async {
        theirs.space_info(space).await.unwrap().cursor >= settled.cursor
    })
    .await;
    for seat in [&alice, &bob] {
        seat.client.register_endpoint_state().await.unwrap();
    }
    alice.client.stop().await.unwrap();
    world.a.take().unwrap().stop().await;

    let moving = Move::of(&world);
    let proposal = moving.propose(&world, space).await;
    let vote = votes(&alice, &proposal).await;
    let decision = Appointment {
        continuity: None,
        statement: vote.statement.decision.clone(),
        votes: vec![vote.clone()],
        changes: Default::default(),
    };
    let second = moving.start(&world, Some(decision.clone())).await;
    let installed = second.installed(space).await.unwrap();
    ours.adopt_succession(proposal.clone(), decision, installed)
        .await
        .unwrap();
    alice.client = BrokerClient::start_successor(
        ours.clone(),
        connector(&world.env, &world.a_pki, second.local_addr()),
        space,
    );
    alice.client.connected(WAIT).await.unwrap();
    say(&alice.member, &alice.client, space, "after the move").await;

    // Bob gets the offer with the vote. Until his own operator named the replacement, his server
    // passes nothing on to it, and what he has stays as it is.
    let offer = Offer {
        files: None,
        vouched: Vec::new(),
        unaudited: 0,
        lost: None,
        checked_at: world.a_pki.now(),
        epoch: settled.epoch,
        generations: Default::default(),
        proposal,
    };
    let offer = Signed::sign(offer, &broker_key(&SECOND)).unwrap();
    theirs.follow_succession(offer, vec![vote]).await.unwrap();
    bob.client.follow_partners().await.unwrap();
    assert_eq!(
        texts(&bob.member, space).await,
        ["from one org", "from the other"]
    );
    moving.b_adds_the_replacement(&mut world).await;
    follows(&bob, space, "after the move").await;
    say(&bob.member, &bob.client, space, "from the other, after").await;
    let said = [
        "from one org",
        "from the other",
        "after the move",
        "from the other, after",
    ];
    for seat in [&alice, &bob] {
        has(seat, space, &said).await;
    }
    (world, alice, bob, space, moving, second)
}

async fn journey() {
    let (mut world, alice, bob, space, moving, second) = goes_on().await;
    let ours = &alice.member.endpoint;
    // Each reads what the operator of the replacement says, signed with its own key (§18.7).
    let theirs = &bob.member.endpoint;
    theirs.refresh_forwarders(&bob.client, space).await.unwrap();
    let label = theirs.space_info(space).await.unwrap().label_text;
    let role = format!(
        "Sequencer that the members appointed {:?}",
        keys().broker_id()
    );
    assert!(label.contains(&role), "{label}");
    let label = ours.space_info(space).await.unwrap().label_text;
    assert!(
        label.contains(rtk_sdk::PARTNER_EXPOSURE),
        "an appointed server hides the partner's from nobody: {label}"
    );

    // Somebody from the partner's organization who was never at the lost server.
    let dora = seat_in(&world, true, 9413).await;
    let [_, list] = lists(&world, &moving);
    dora.member
        .endpoint
        .trust_partners(Some(list))
        .await
        .unwrap();
    sdk::introduce(&alice.member, &dora.member).await;
    sdk::introduce(&bob.member, &dora.member).await;
    joins(&alice, &dora, space).await;
    say(&dora.member, &dora.client, space, "from the newcomer").await;
    for seat in [&alice, &bob] {
        eventually(&seat.member.endpoint, || async {
            texts(&seat.member, space)
                .await
                .last()
                .is_some_and(|text| text == "from the newcomer")
        })
        .await;
    }

    // Whoever is removed at the replacement loses the space there, also through the home server.
    let removal = ours
        .queue_native_removal(space, bob.member.device)
        .await
        .unwrap();
    ours.commit_native_change(&alice.client, removal)
        .await
        .unwrap();
    let search = wire::SpaceSearch {
        space,
        query: String::new(),
        order: wire::PostOrder::Newest,
        before: None,
        limit: 1,
    };
    let refused = bob
        .client
        .request::<_, wire::SpaceSearchResults>(&search, WAIT)
        .await;
    assert_eq!(refused.unwrap_err().outcome(), Outcome::NotAdmitted);
    say(&alice.member, &alice.client, space, "without them").await;
    eventually(&dora.member.endpoint, || async {
        texts(&dora.member, space)
            .await
            .contains(&"without them".to_owned())
    })
    .await;
    assert!(
        !texts(&bob.member, space)
            .await
            .contains(&"without them".to_owned())
    );

    for seat in [alice, bob, dora] {
        seat.client.close().await;
    }
    second.shutdown().await;
    // The lost server comes back with its key and its stores. Nobody takes its word again.
    let (site, peer) = &world.sites.as_ref().unwrap()[0];
    let settings = FederationSettings {
        listen: site.address(),
        identity: site.cert.identity(),
        peers: vec![peer.clone()],
    };
    let back = world
        .env
        .try_start_with(
            &site.stores,
            site.seed,
            trusting(&world.a_pki, &world.b_pki),
            Some(settings),
        )
        .await;
    assert_eq!(back.err().unwrap().outcome(), Outcome::Fenced);
    world.b.take().unwrap().stop().await;
}

/// The replacement changes its key after the move. Its own member, the partner's server and the
/// partner's member follow it without anybody's help. The members pinned independent witnesses for
/// the lost server's log: they follow once these signed the log that the replacement named when it
/// took over, and not before. Afterwards the partner's member adds somebody from the own
/// organization (PRD §7.6, §18.1, §18.4).
#[test]
fn the_partner_follows_a_replacement_to_its_new_key() {
    on_stack(changed_key);
}

async fn changed_key() {
    let (mut world, mut alice, bob, space, moving, second) = goes_on().await;
    let (ours, theirs) = (&alice.member.endpoint, &bob.member.endpoint);
    assert!(!world.a_pki.kt_trust.witnesses.is_member_operated());
    let [_, list] = lists(&world, &moving);
    theirs.trust_partners(Some(list)).await.unwrap();
    alice.client.stop().await.unwrap();
    second.shutdown().await;
    let old = moving.site.key;
    assert_eq!(theirs.sequencer_key(space).await.unwrap(), old);
    let new = moving.changes_keys(&world);
    assert_ne!(new, old);

    // Nobody but the server says so yet.
    let second = moving.start(&world, None).await;
    assert_eq!(second.verifying_key(), new);
    let unseen = BrokerClient::start_successor(
        ours.clone(),
        connector(&world.env, &world.a_pki, second.local_addr()),
        space,
    );
    let mut status = unseen.status();
    let refused = status.wait_for(|status| {
        let unproven = rtk_types::Outcome::SignatureInvalid;
        matches!(status, rtk_sdk::ClientStatus::Disconnected(Some(why)) if *why == unproven)
    });
    tokio::time::timeout(WAIT, refused).await.unwrap().unwrap();
    unseen.stop().await.unwrap();
    assert_eq!(ours.sequencer_key(space).await.unwrap(), old);
    assert_eq!(theirs.sequencer_key(space).await.unwrap(), old);
    second.shutdown().await;

    let witnesses = pinned_witnesses(&world).await;
    let second = moving.start_watched(&world, None, Some(witnesses)).await;
    alice.client = BrokerClient::start_successor(
        ours.clone(),
        connector(&world.env, &world.a_pki, second.local_addr()),
        space,
    );
    alice.client.connected(WAIT).await.unwrap();
    say(&alice.member, &alice.client, space, "under the new key").await;
    follows(&bob, space, "under the new key").await;
    assert_eq!(theirs.sequencer_key(space).await.unwrap(), new);
    say(&bob.member, &bob.client, space, "still here").await;
    eventually(ours, || async {
        texts(&alice.member, space)
            .await
            .contains(&"still here".to_owned())
    })
    .await;

    // Bob becomes an administrator, and adds a colleague through the own server.
    let admin = rtk_policy::Right::new("space:admin").unwrap();
    let mut rights = theirs
        .authority_view(space, bob.member.principal)
        .await
        .unwrap()
        .rights;
    rights.insert(admin.clone());
    let rules = rtk_sdk::AuthorityRules {
        rights: Some(rights),
        ..Default::default()
    };
    let grant = ours
        .publish_authority(space, bob.member.principal, rules)
        .await
        .unwrap();
    alice.client.wait_accepted(grant, WAIT).await.unwrap();
    ours.publish_managed_policy(&alice.client, space)
        .await
        .unwrap();
    eventually(theirs, || async {
        let held = theirs.authority_view(space, bob.member.principal).await;
        held.unwrap().rights.contains(&admin)
    })
    .await;
    let dora = seat_in(&world, true, 9414).await;
    let [_, list] = lists(&world, &moving);
    dora.member
        .endpoint
        .trust_partners(Some(list))
        .await
        .unwrap();
    sdk::introduce(&alice.member, &dora.member).await;
    sdk::introduce(&bob.member, &dora.member).await;
    joins(&bob, &dora, space).await;
    say(&dora.member, &dora.client, space, "added by a colleague").await;
    eventually(ours, || async {
        texts(&alice.member, space)
            .await
            .contains(&"added by a colleague".to_owned())
    })
    .await;
    for seat in [alice, bob, dora] {
        seat.client.close().await;
    }
    second.shutdown().await;
    world.b.take().unwrap().stop().await;
}

/// What the administrators sign does not change with the move: the replacement belongs to the space,
/// not to the organization.
fn lists(world: &World, moving: &Move) -> [Signed<rtk_sdk::PartnerList>; 2] {
    let ca = world.env.ca.cert_der().to_vec();
    let a = world.a_pki.connection(moving.site.address(), ca.clone());
    let b = world.b_pki.connection(world.bobs().addr, ca);
    [world.a_pki.partners(vec![b]), world.b_pki.partners(vec![a])]
}

/// An entry that stands in for a server needs that server's own entry beside it, which says whom it
/// homes, and homes nobody itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replacement_needs_the_lost_servers_entry() {
    let mut world = World::peered().await;
    let moving = Move::of(&world);
    world.b.take().unwrap().stop().await;
    let (site, lost) = &world.sites.as_ref().unwrap()[1];
    let homing = Peer {
        orgs: lost.orgs.clone(),
        kt: lost.kt.clone(),
        ..moving.peer(&world)
    };
    for peers in [
        vec![moving.peer(&world)],
        vec![lost.clone()],
        vec![lost.clone(), homing],
    ] {
        let settings = FederationSettings {
            listen: site.address(),
            identity: site.cert.identity(),
            peers,
        };
        let options = Start {
            stand_ins: vec![(moving.site.key, lost.key)],
            ..trusting(&world.a_pki, &world.b_pki)
        };
        let started = world
            .env
            .try_start_with(&site.stores, site.seed, options, Some(settings))
            .await;
        assert!(matches!(
            started.err().unwrap(),
            rtk_broker::BrokerError::Config(_)
        ));
    }
    world.a.take().unwrap().stop().await;
}
