//! Actual witness roles, periodic publication and retained-head restore (PRD §7.6, §19).
#![cfg(unix)]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
use common::*;
#[path = "support/witness.rs"]
mod support;
use rtk_kt::{IndependenceStatement, WitnessPolicy, WitnessRecord};
use rtkd_core::roles::WitnessLogRegistration;
use std::{sync::Arc, time::Duration};
use support::witness;

// A deliberately nonconforming HTTPS witness exercises isolated parse/key failures.
async fn faulty_witness(
    ca: &rtk_testkit::TestCa,
    origin: &str,
) -> (
    WitnessRecord,
    std::net::SocketAddr,
    Arc<std::sync::atomic::AtomicU8>,
    tokio_util::sync::CancellationToken,
    tokio::task::JoinHandle<()>,
) {
    let certificate = ca.issue_localhost();
    let identity = rtk_net::tls::TlsIdentity::from_pkcs8(
        certificate.chain(),
        zeroize::Zeroizing::new(certificate.key_der().secret_der().to_vec()),
    )
    .unwrap();
    let tls = tokio_rustls::TlsAcceptor::from(
        rtk_net::tls::server_config(&identity, None, Arc::new(rtk_env::SystemClock)).unwrap(),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let mode = Arc::new(std::sync::atomic::AtomicU8::new(0));
    let selected = mode.clone();
    let cancel = tokio_util::sync::CancellationToken::new();
    let stop = cancel.clone();
    let wrong =
        rtk_kt::TransparencySigningKey::from_seed("squatted-log", rtk_kt::NoteRole::Log, &[73; 32])
            .unwrap();
    let wrong = rtk_kt::CheckpointNote::sign(rtk_kt::LogHead::empty(origin).unwrap(), &wrong)
        .unwrap()
        .as_bytes()
        .to_vec();
    let task = tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = stop.cancelled() => break,
                accepted = listener.accept() => {
                    let (stream, _) = accepted.unwrap();
                    let tls = tls.clone(); let mode = selected.clone(); let wrong = wrong.clone();
                    tasks.spawn(async move {
                        let Ok(Ok(stream)) = tokio::time::timeout(Duration::from_secs(5), tls.accept(stream)).await else { return };
                        let service = hyper::service::service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
                            let mode = mode.load(std::sync::atomic::Ordering::SeqCst); let wrong = wrong.clone();
                            async move {
                                use http_body_util::BodyExt;
                                let get = request.method() == http::Method::GET;
                                let _ = request.into_body().collect().await;
                                let (status, body) = match (mode, get) {
                                    (1, true) => (http::StatusCode::OK, wrong),
                                    (2, true) => (http::StatusCode::NOT_FOUND, Vec::new()),
                                    _ => (http::StatusCode::OK, b"not a checkpoint or cosignature".to_vec()),
                                };
                                Ok::<_, std::convert::Infallible>(hyper::Response::builder().status(status).body(http_body_util::Full::new(bytes::Bytes::from(body))).unwrap())
                            }
                        });
                        let _ = hyper::server::conn::http1::Builder::new().serve_connection(hyper_util::rt::TokioIo::new(stream), service).await;
                    });
                }
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }
        tasks.shutdown().await;
    });
    let signer = rtk_crypto::SigningKey::generate(
        &mut rtk_crypto::SeededRng::from_seed([74; 32]),
        rtk_crypto::KeyClass::Witness,
    );
    let record = WitnessRecord {
        name: "faulty-witness".into(),
        public_key: rtk_kt::TransparencySigningKey::from_seed(
            "faulty-witness",
            rtk_kt::NoteRole::Witness,
            &[74; 32],
        )
        .unwrap()
        .public_key(),
        declared_operator: "faulty-operator".into(),
        declared_infrastructure: "faulty-infra".into(),
        cosigning_endpoint: format!("https://{address}/witness"),
        independence: IndependenceStatement {
            controlling_entity: "faulty-operator".into(),
            administrators: vec!["faulty-admin".into()],
            hosting_account: "faulty-account".into(),
            state_backend: "faulty-state".into(),
            infrastructure: vec!["faulty-infra".into()],
        },
        declaration_key: signer.verifying_key(),
        declaration_signature: None,
    }
    .sign_declaration(&signer)
    .unwrap();
    (record, address, mode, cancel, task)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn periodic_publication_uses_independent_tls_witnesses_and_restore_consumes_retained_heads() {
    let binary = tokio::task::spawn_blocking(|| rtk_testkit::bin_path("rtkd", "rtkd"))
        .await
        .unwrap();
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let independent = tempfile::tempdir().unwrap();
    let key = rtk_broker::BrokerKeys::from_seed(&env.seed, "rtk.broker.kt")
        .unwrap()
        .transparency_key();
    let registration = WitnessLogRegistration {
        origin: "independent.example/journals".into(),
        key,
    };
    let (_one, s1, w1, a1) = witness(&binary, 71, registration.clone(), &env.ca).await;
    let (_two, s2, w2, a2) = witness(&binary, 72, registration.clone(), &env.ca).await;
    let (bad, bad_address, bad_mode, bad_stop, bad_task) =
        faulty_witness(&env.ca, &registration.origin).await;
    let excluded = IndependenceStatement {
        controlling_entity: "broker".into(),
        administrators: vec!["broker-admin".into()],
        hosting_account: "broker-account".into(),
        state_backend: "broker-state".into(),
        infrastructure: vec!["broker-infra".into()],
    };
    let configuration = rtk_broker::witnessing::JournalWitnessing {
        policy: WitnessPolicy::new(2, vec![bad, w1, w2], excluded).unwrap(),
        origin: registration.origin.clone(),
        retained_heads: independent.path().join("heads.rce"),
        network: rtk_broker::witnessing::WitnessNetwork {
            ca: vec![env.ca.cert_der().as_ref().to_vec()],
            internal_destinations: vec![
                (format!("https://{bad_address}"), vec![bad_address.ip()]),
                (format!("https://{a1}"), vec![a1.ip()]),
                (format!("https://{a2}"), vec![a2.ip()]),
            ],
        },
    };
    let start = || Start {
        witnessing: Some(configuration.clone()),
        ..Start::default()
    };
    let (broker, primary_reads, authority_reads) = counting::start(&env, start()).await;
    // No explicit checkpoint call: the periodic driver's immediate first tick creates this.
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if configuration.retained_heads.is_file() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    let laptop_id = env.org.identity();
    let phone_id = env.org.device_of(laptop_id.principal);
    let mut laptop = Client::connect(broker.addr, &env.ca, &laptop_id).await;
    let revoke = rtk_broker::wire::RevokeSubmit {
        id: rtk_proto::RevocationId::from_bytes(random16()),
        target: rtk_proto::RevocationTarget::Device {
            principal: laptop_id.principal,
            device: phone_id.device,
        },
        compromised_since: None,
        requested_at: now(),
    };
    open_or_refusal::<rtk_broker::wire::AuthorityAck>(&laptop.call(&revoke).await).unwrap();
    let space = create_space(&mut laptop).await;
    let sent = send_text(&mut laptop, space, 0, b"audited once").await;
    items(&mut laptop, 1, WAIT).await;
    laptop.close().await;
    let heads = broker.running.checkpoint_journals().await.unwrap();
    let scope = rtk_proto::Scope::Principal(laptop_id.principal);
    let head = heads
        .authority
        .iter()
        .find(|h| h.journal_head.scope == scope)
        .unwrap();
    assert_eq!(head.journal_head.position, 1);
    rtk_kt::check_journal_mirror(
        rtk_kt::JournalKind::Authority,
        head,
        &head.journal_head,
        &heads.policy,
        &heads.origin,
        &heads.log_key,
        now(),
    )
    .unwrap();
    let log_path = configuration.retained_heads.with_extension("log.db");
    let leaves = || {
        rusqlite::Connection::open(&log_path)
            .unwrap()
            .query_row("SELECT count(*) FROM kt_leaf", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap()
    };
    // In this deployment the sole org-scoped authority journal is the broker's KT log.
    // A normal start takes the next generation without appending a journal entry.
    let check_restart = |prior: &[u8]| {
        let heads: rtk_broker::WitnessedHeads = rtk_codec::from_slice(prior).unwrap();
        let mut org = heads
            .authority
            .into_iter()
            .map(|h| h.journal_head)
            .filter(|h| matches!(h.scope, rtk_proto::Scope::Org(_)));
        let mut expected = org.next().unwrap();
        assert!(org.next().is_none());
        expected.generation = expected.generation.next().unwrap();
        let leaf: Vec<u8> = rusqlite::Connection::open(&log_path)
            .unwrap()
            .query_row(
                "SELECT leaf FROM kt_leaf WHERE origin=?1 ORDER BY position DESC LIMIT 1",
                [&configuration.origin],
                |row| row.get(0),
            )
            .unwrap();
        let (tag, kind, actual): (String, rtk_kt::JournalKind, rtk_proto::JournalHead) =
            rtk_codec::from_slice(&leaf).unwrap();
        assert_eq!(tag, "ratatoskr.kt.journal-head");
        assert_eq!(kind, rtk_kt::JournalKind::Authority);
        assert_eq!(actual, expected);
    };
    let before = leaves();
    let unchanged = std::fs::read(&configuration.retained_heads).unwrap();
    primary_reads.take_reads();
    authority_reads.take_reads();
    authority_reads.take_heads();
    for mode in 0..=2 {
        bad_mode.store(mode, std::sync::atomic::Ordering::SeqCst);
        broker
            .running
            .checkpoint_journals()
            .await
            .expect("two independent good witnesses suffice despite a faulty third");
        assert_eq!(
            leaves(),
            before,
            "unchanged heads must not append log leaves"
        );
        assert_eq!(
            std::fs::read(&configuration.retained_heads).unwrap(),
            unchanged,
            "unchanged snapshots are not republished"
        );
        assert_eq!(
            authority_reads
                .take_heads()
                .into_iter()
                .filter(|s| *s == scope)
                .count(),
            1,
            "the audit and witness share one fresh authority head"
        );
        assert!(
            !authority_reads
                .take_reads()
                .iter()
                .any(|(s, _)| *s == scope),
            "an unchanged authority head has no suffix to fetch"
        );
        assert_eq!(
            primary_reads.take_reads(),
            vec![(
                rtk_proto::Scope::Space(space),
                sent.annotation.statement.seq.0 + 1
            )],
            "successive audit cycles start after the collected message"
        );
    }
    broker.stop().await;
    let (restarted, primary_reads, authority_reads) = counting::start(&env, start()).await;
    assert_eq!(restarted.mode, rtk_broker::ServingMode::Serving);
    primary_reads.take_reads();
    authority_reads.take_reads();
    authority_reads.take_heads();
    restarted.running.checkpoint_journals().await.unwrap();
    assert_eq!(
        leaves(),
        before + 1,
        "a restart adds one head, with the generation it took, and no unchanged one"
    );
    check_restart(&unchanged);
    restarted.running.checkpoint_journals().await.unwrap();
    assert_eq!(leaves(), before + 1);
    assert!(authority_reads.take_heads().contains(&scope));
    assert!(
        !authority_reads
            .take_reads()
            .iter()
            .any(|(s, _)| *s == scope),
        "the persisted audit cursor already covers the authority head after restart"
    );
    let reads = primary_reads.take_reads();
    assert!(
        reads
            .iter()
            .any(|(s, from)| *s == rtk_proto::Scope::Space(space)
                && *from == sent.annotation.statement.seq.0 + 1)
    );
    assert!(
        reads
            .iter()
            .all(|(s, from)| *s != rtk_proto::Scope::Space(space)
                || *from == sent.annotation.statement.seq.0 + 1),
        "message audit cursors survive restart"
    );
    let retained = std::fs::read(&configuration.retained_heads).unwrap();
    let audit_path = configuration.retained_heads.with_extension("audit.rce");
    let audit_retained = std::fs::read(&audit_path).unwrap();
    let audit_db =
        rusqlite::Connection::open(configuration.retained_heads.with_extension("audit.db"))
            .unwrap();
    let (audit_scope, position, source, record): (Vec<u8>, i64, Vec<u8>, Vec<u8>) = audit_db.query_row(
        "SELECT scope,position,source,record FROM audit_records WHERE scope=?1 ORDER BY position DESC LIMIT 1",
        [rtk_codec::to_vec(&scope).unwrap()],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    ).unwrap();
    assert_eq!(
        audit_db
            .execute(
                "DELETE FROM audit_records WHERE scope=?1 AND position=?2",
                rusqlite::params![&audit_scope, position]
            )
            .unwrap(),
        1
    );
    assert!(
        restarted.running.checkpoint_journals().await.is_err(),
        "publication must recheck retained audit anchors while the broker is running"
    );
    assert_eq!(
        std::fs::read(&configuration.retained_heads).unwrap(),
        retained
    );
    assert_eq!(std::fs::read(&audit_path).unwrap(), audit_retained);
    audit_db
        .execute(
            "INSERT INTO audit_records(scope,position,source,record) VALUES(?1,?2,?3,?4)",
            rusqlite::params![audit_scope, position, source, record],
        )
        .unwrap();
    drop(audit_db);
    restarted.stop().await;
    // A peer that links after publication, and again after reconnect, receives the
    // retained snapshot without waiting for another journal change (PRD §19).
    {
        use common::peers::{FakePeer, PeerCa, Site, wait_peered};
        use rtk_broker::federation::{Peer, PeerMessage};
        let ca = PeerCa::new();
        let other = Org::new(false);
        let site = Site::main(
            &env,
            &ca,
            "publisher.peers.test",
            env.org.id,
            "publisher.example",
        );
        let peer_key = FakePeer::key_below(site.id());
        let certificate = ca.issue("late.peers.test");
        let good = witnessed(
            &[rtk_proto::JournalHead::genesis(
                rtk_proto::Scope::Deployment,
            )],
            &log_key(7),
        );
        let mut kt = peer_kt([other.id]);
        for trust in kt.values_mut() {
            trust.witnesses = good.policy.clone();
        }
        let pin = Peer {
            key: peer_key.verifying_key(),
            name: "late.peers.test".into(),
            address: ([127, 0, 0, 1], rtk_testkit::free_port()).into(),
            roots: vec![ca.root()],
            orgs: [other.id].into(),
            handle_domains: Default::default(),
            kt,
        };
        let publisher = site
            .start(
                &env,
                vec![pin],
                Start {
                    witnessing: Some(configuration.clone()),
                    trust: Some(vec![env.org.anchor.clone(), other.anchor.clone()]),
                    ..Start::default()
                },
            )
            .await;
        publisher.running.checkpoint_journals().await.unwrap();
        // Outgoing authority readiness suffices to mirror: the peer may still be
        // replaying its incoming authority lane (PRD §19).
        let mut peer = FakePeer::connect_unsynced(&site, &ca, &certificate, peer_key.clone()).await;
        peer.finish_sync().await.unwrap();
        let initial = loop {
            if let PeerMessage::JournalHeads(heads) =
                peer.recv(WAIT).await.expect("initial retained heads")
            {
                break *heads;
            }
        };
        peer.send(&PeerMessage::JournalStored(rtk_crypto::sha256(
            &rtk_codec::to_vec(&initial).unwrap(),
        )))
        .await;
        assert!(
            !publisher.running.peered(peer.id),
            "the incoming replay is still pending"
        );
        let spare = env.org.device_of(laptop_id.principal);
        let mut laptop = Client::connect(publisher.addr, &env.ca, &laptop_id).await;
        open_or_refusal::<rtk_broker::wire::AuthorityAck>(
            &laptop
                .call(&rtk_broker::wire::RevokeSubmit {
                    id: rtk_proto::RevocationId::from_bytes(random16()),
                    target: rtk_proto::RevocationTarget::Device {
                        principal: laptop_id.principal,
                        device: spare.device,
                    },
                    compromised_since: None,
                    requested_at: now(),
                })
                .await,
        )
        .unwrap();
        laptop.close().await;
        let expected = publisher.running.checkpoint_journals().await.unwrap();
        let mirrored = loop {
            if let PeerMessage::JournalHeads(heads) = peer
                .recv(WAIT)
                .await
                .expect("new heads during incoming replay")
            {
                break *heads;
            }
        };
        assert_eq!(mirrored, expected);
        assert!(!publisher.running.peered(peer.id));
        peer.send(&PeerMessage::AuthoritySynced).await;
        wait_peered(&publisher, peer.id).await;
        let peer_id = peer.id;
        drop(peer);
        tokio::time::timeout(WAIT, async {
            while publisher.running.peered(peer_id) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let retained = std::fs::read(&configuration.retained_heads).unwrap();
        for _ in 0..2 {
            let mut peer =
                FakePeer::connect(&site, &ca, &certificate, peer_key.clone(), None).await;
            wait_peered(&publisher, peer.id).await;
            let received = loop {
                match peer
                    .recv(WAIT)
                    .await
                    .expect("retained heads on peer link-up")
                {
                    PeerMessage::JournalHeads(heads) => break *heads,
                    _ => continue,
                }
            };
            assert_eq!(
                received,
                rtk_codec::from_slice::<rtk_broker::WitnessedHeads>(&retained).unwrap()
            );
            // Our own checkpoint is not pinned as this peer's. Both forms of
            // refusal leave the same two directions usable.
            for refused in [
                PeerMessage::JournalHeads(Box::new(received.clone())),
                PeerMessage::JournalPart {
                    checkpoint: true,
                    first: true,
                    last: true,
                    bytes: vec![255],
                },
            ] {
                peer.send(&refused).await;
                while !matches!(
                    peer.recv(WAIT).await.unwrap(),
                    PeerMessage::MirrorStatus {
                        problem: Some(rtk_broker::mirror::Problem::Checkpoint),
                        ..
                    }
                ) {}
            }
            let stream = received
                .authority
                .iter()
                .find(|h| h.journal_head.position > 0)
                .unwrap();
            // Hold the consumer until the wire reader has processed the entire burst.
            let held =
                hold_checkpoint(&mut peer, PeerMessage::JournalHeads(Box::new(good.clone()))).await;
            for _ in 0..4 {
                peer.send(&PeerMessage::MirrorStatus {
                    stored: 0,
                    target: 1,
                    problem: None,
                })
                .await;
            }
            peer.send(&PeerMessage::JournalNext {
                request_id: 71,
                evidence: false,
                after: rtk_proto::JournalHead::genesis(stream.journal_head.scope),
            })
            .await;
            wire_barrier(&mut peer).await;
            drop(held);
            while !matches!(
                peer.recv(WAIT).await.unwrap(),
                PeerMessage::JournalStored(_)
            ) {}
            loop {
                if let PeerMessage::JournalPart {
                    checkpoint: false,
                    first: true,
                    bytes,
                    ..
                } = peer.recv(WAIT).await.unwrap()
                {
                    assert!(bytes.starts_with(&71u64.to_be_bytes()) && bytes.len() > 8);
                    break;
                }
            }
            // No entry follows this hash. The publisher must answer the pull
            // without claiming that any journal bytes were available.
            let mut after = rtk_proto::JournalHead::genesis(stream.journal_head.scope);
            after.hash = rtk_proto::EntryHash([37; 32]);
            peer.send(&PeerMessage::JournalNext {
                request_id: 72,
                evidence: false,
                after,
            })
            .await;
            loop {
                if let PeerMessage::JournalPart {
                    checkpoint: false,
                    first: true,
                    last: true,
                    bytes,
                } = peer.recv(WAIT).await.unwrap()
                {
                    assert_eq!(bytes, 72u64.to_be_bytes());
                    break;
                }
            }
            let peer_id = peer.id;
            drop(peer);
            tokio::time::timeout(WAIT, async {
                while publisher.running.peered(peer_id) {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
        }
        assert_eq!(
            std::fs::read(&configuration.retained_heads).unwrap(),
            retained
        );
        // Failure to read an informational retained snapshot must not flap the link.
        let saved = configuration.retained_heads.with_extension("saved");
        std::fs::rename(&configuration.retained_heads, &saved).unwrap();
        std::fs::create_dir(&configuration.retained_heads).unwrap();
        let mut peer = FakePeer::connect(&site, &ca, &certificate, peer_key.clone(), None).await;
        wait_peered(&publisher, peer.id).await;
        peer.send(&PeerMessage::Locate {
            id: 701,
            space: rtk_types::SpaceId::from_bytes(random16()),
            path: vec![peer.id],
        })
        .await;
        loop {
            if let PeerMessage::Located { id: 701, relays } = peer
                .recv(WAIT)
                .await
                .expect("peering survives the retained-file read failure")
            {
                assert_eq!(relays, None);
                break;
            }
        }
        assert!(publisher.running.peered(peer.id));
        std::fs::remove_dir(&configuration.retained_heads).unwrap();
        std::fs::rename(saved, &configuration.retained_heads).unwrap();
        // No reconnect and no new append. The offer that could not be handed over is still owed.
        let retried = tokio::time::timeout(WAIT, async {
            loop {
                if let PeerMessage::JournalHeads(heads) = peer.recv(WAIT).await.expect("same link")
                {
                    break *heads;
                }
            }
        })
        .await
        .expect("retained heads retried");
        assert_eq!(rtk_codec::to_vec(&retried).unwrap(), retained);
        // A receiver with a full mirror queue cannot acknowledge that offer.
        // Nothing changes on disk or on the link before the next attempt.
        let again = tokio::time::timeout(WAIT, async {
            loop {
                if let PeerMessage::JournalHeads(heads) =
                    peer.recv(WAIT).await.expect("unacknowledged offer")
                {
                    break *heads;
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(again, retried);
        drop(peer);
        publisher.stop().await;
    }
    // A record-log rollback fails before serving even when the primary journals are intact.
    let db = rusqlite::Connection::open(&log_path).unwrap();
    let rows = db
        .prepare("SELECT origin,position,leaf FROM kt_leaf ORDER BY origin,position")
        .unwrap()
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    db.execute(
        "DELETE FROM kt_leaf WHERE position=(SELECT max(position) FROM kt_leaf)",
        [],
    )
    .unwrap();
    drop(db);
    assert!(
        env.try_start(start()).await.is_err(),
        "a log behind its retained anchor must refuse startup"
    );
    let db = rusqlite::Connection::open(&log_path).unwrap();
    for (origin, position, leaf) in &rows {
        db.execute(
            "INSERT OR IGNORE INTO kt_leaf(origin,position,leaf) VALUES(?1,?2,?3)",
            rusqlite::params![origin, position, leaf],
        )
        .unwrap();
    }
    drop(db);
    // Exercise the upgrade from the legacy primary-state log using the real restart path.
    let legacy = env.path("state/journal-log.db");
    std::fs::rename(&log_path, &legacy).unwrap();
    let prior = std::fs::read(&configuration.retained_heads).unwrap();
    let migrated = env.start(start()).await;
    migrated.running.checkpoint_journals().await.unwrap();
    migrated.stop().await;
    assert!(log_path.exists());
    assert_eq!(
        leaves(),
        i64::try_from(rows.len()).unwrap() + 1,
        "a restart without a due deadline adds only the generation it took"
    );
    check_restart(&prior);
    let migrated_log = rusqlite::Connection::open(&log_path).unwrap();
    for (origin, position, leaf) in &rows {
        let actual: Vec<u8> = migrated_log
            .query_row(
                "SELECT leaf FROM kt_leaf WHERE origin=?1 AND position=?2",
                rusqlite::params![origin, position],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(&actual, leaf, "migration preserves the prior log prefix");
    }
    drop(migrated_log);
    let retained = std::fs::read(&configuration.retained_heads).unwrap();
    let audit_anchor =
        std::fs::read(configuration.retained_heads.with_extension("audit.rce")).unwrap();
    let audit_path = configuration.retained_heads.with_extension("audit.db");
    let db = rusqlite::Connection::open(&audit_path).unwrap();
    type AuditRow = (Vec<u8>, i64, Vec<u8>, Vec<u8>);
    let audit_records: Vec<AuditRow> = db
        .prepare("SELECT scope,position,source,record FROM audit_records")
        .unwrap()
        .query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(!audit_records.is_empty());
    db.execute("DELETE FROM audit_records", []).unwrap();
    drop(db);
    let refusal = env.try_start(start()).await;
    assert!(
        refusal.is_err(),
        "a restore with a signed head but missing audit records must stop before serving"
    );
    assert_eq!(
        std::fs::read(configuration.retained_heads.with_extension("audit.rce")).unwrap(),
        audit_anchor
    );
    // Restore the original records to isolate the independent journal-rollback drill below.
    let db = rusqlite::Connection::open(&audit_path).unwrap();
    for (scope, position, source, record) in audit_records {
        db.execute(
            "INSERT INTO audit_records(scope,position,source,record) VALUES(?1,?2,?3,?4)",
            rusqlite::params![scope, position, source, record],
        )
        .unwrap();
    }
    drop(db);
    let scope = SqlParam::Bytes(rtk_codec::to_vec(&scope).unwrap());
    for (db, sql) in [
        (Db::Authority, "DELETE FROM journal_entries WHERE scope=$1"),
        (Db::Authority, "DELETE FROM journal_heads WHERE scope=$1"),
        (
            Db::Primary,
            "DELETE FROM journal_progress WHERE kind='authority' AND scope=$1",
        ),
        (
            Db::Primary,
            "DELETE FROM journal_state WHERE kind='authority' AND scope=$1",
        ),
    ] {
        env.execute(db, sql, std::slice::from_ref(&scope)).await;
    }
    let restored = env.start(start()).await;
    assert_eq!(restored.mode, rtk_broker::ServingMode::FailClosed);
    assert!(restored.running.checkpoint_journals().await.is_err());
    restored.stop().await;
    assert_eq!(
        std::fs::read(&configuration.retained_heads).unwrap(),
        retained,
        "a failed restore must never replace the independent rollback anchor"
    );
    bad_stop.cancel();
    bad_task.await.unwrap();
    s1.shutdown().await.unwrap();
    s2.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_mirrors_retain_authenticated_heads_across_restart_and_refuse_regression_or_origin_reset()
 {
    use common::peers::{FakePeer, PeerCa, Site, wait_peered};
    use rtk_broker::federation::{Peer, PeerMessage};
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let ca = PeerCa::new();
    let other = Org::new(false);
    let site = Site::main(&env, &ca, "mirror.peers.test", env.org.id, "mirror.example");
    let key = FakePeer::key_below(site.id());
    let certificate = ca.issue("publisher.peers.test");
    let scope = rtk_proto::Scope::Principal(rtk_types::PrincipalId::from_bytes([193; 16]));
    let entry = rtk_proto::JournalEntry::after(
        &rtk_proto::JournalHead::genesis(scope),
        rtk_types::Generation(1),
        rtk_proto::DedupKey([194; 32]),
        b"retained metadata".to_vec(),
    )
    .unwrap();
    let second = rtk_proto::JournalEntry::after(
        &rtk_proto::JournalHead::genesis(rtk_proto::Scope::Deployment),
        rtk_types::Generation(1),
        rtk_proto::DedupKey([195; 32]),
        vec![2],
    )
    .unwrap();
    let snapshot = witnessed(&[entry.head(), second.head()], &log_key(7));
    let mut kt = peer_kt([other.id]);
    // Fixture calls issue fresh declaration keys. Pin the exact declarations this publisher
    // uses; its checkpoint is signed by the same independently pinned witness note keys.
    for trust in kt.values_mut() {
        trust.witnesses = snapshot.policy.clone();
    }
    let pin = Peer {
        key: key.verifying_key(),
        name: "publisher.peers.test".into(),
        address: ([127, 0, 0, 1], rtk_testkit::free_port()).into(),
        roots: vec![ca.root()],
        orgs: [other.id].into(),
        handle_domains: Default::default(),
        kt,
    };
    let options = || Start {
        trust: Some(vec![env.org.anchor.clone(), other.anchor.clone()]),
        ..Start::default()
    };
    let receiver = site.start(&env, vec![pin.clone()], options()).await;
    let mut peer = FakePeer::connect(&site, &ca, &certificate, key.clone(), None).await;
    wait_peered(&receiver, peer.id).await;
    let path = env.path("state/peer-heads").join(format!(
        "{}.rce",
        data_encoding::HEXLOWER.encode(peer.id.as_bytes())
    ));
    // While verification holds the single bundle permit, a second assembled
    // checkpoint cannot enter the queue. Locate is a barrier on the wire reader.
    let bundle = rtk_codec::to_vec(&(
        &snapshot,
        Vec::<rtk_proto::Signed<rtk_broker::mirror::Succession>>::new(),
    ))
    .unwrap();
    let offer = || PeerMessage::JournalPart {
        checkpoint: true,
        first: true,
        last: true,
        bytes: bundle.clone(),
    };
    let held = hold_checkpoint(&mut peer, offer()).await;
    peer.send(&PeerMessage::JournalPart {
        checkpoint: true,
        first: true,
        last: true,
        bytes: vec![255],
    })
    .await;
    wire_barrier(&mut peer).await;
    drop(held);
    tokio::time::timeout(WAIT, async {
        while !path.is_file() {
            assert!(
                receiver.running.peered(peer.id),
                "the authenticated receiver refused a valid initial mirror"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let first = loop {
        if let PeerMessage::JournalNext {
            request_id, after, ..
        } = peer.recv(WAIT).await.unwrap()
        {
            assert_eq!(after.scope, scope);
            break request_id;
        }
    };
    peer.send(&PeerMessage::JournalPart {
        checkpoint: false,
        first: true,
        last: true,
        bytes: first.to_be_bytes().to_vec(),
    })
    .await;
    let id = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match peer.recv(WAIT).await.unwrap() {
                PeerMessage::JournalNext {
                    request_id, after, ..
                } => {
                    assert_eq!(after.scope, second.head().scope);
                    break request_id;
                }
                PeerMessage::MirrorStatus {
                    problem: Some(problem),
                    ..
                } => {
                    assert_eq!(problem, rtk_broker::mirror::Problem::MissingEntry);
                }
                _ => {}
            }
        }
    })
    .await
    .expect("a missing page must not stall another scope");
    // A stale answer must not consume the current request. Only the damaged
    // response to the current request should be reported.
    for tag in [id.wrapping_sub(1), id] {
        // The requested page must survive even when a repeated checkpoint
        // holds its permit until the wire reader has passed the page.
        let held = if tag == id {
            Some(hold_checkpoint(&mut peer, offer()).await)
        } else {
            None
        };
        peer.send(&PeerMessage::JournalPart {
            checkpoint: false,
            first: true,
            last: true,
            bytes: [&tag.to_be_bytes()[..], &[255]].concat(),
        })
        .await;
        if let Some(held) = held {
            wire_barrier(&mut peer).await;
            drop(held);
        } else {
            peer.send(&PeerMessage::JournalHeads(Box::new(snapshot.clone())))
                .await;
            loop {
                match peer.recv(WAIT).await.unwrap() {
                    PeerMessage::JournalStored(_) => break,
                    PeerMessage::MirrorStatus {
                        problem: Some(problem),
                        ..
                    } => panic!("late answer: {problem:?}"),
                    _ => {}
                }
            }
        }
    }
    loop {
        if let PeerMessage::MirrorStatus {
            problem: Some(problem),
            ..
        } = peer.recv(WAIT).await.unwrap()
        {
            assert_eq!(problem, rtk_broker::mirror::Problem::Entry);
            break;
        }
    }
    let retained = std::fs::read(&path).unwrap();
    assert_eq!(
        rtk_codec::from_slice::<rtk_broker::WitnessedHeads>(&retained).unwrap(),
        snapshot
    );
    receiver.stop().await;
    drop(peer);
    let receiver = site.start(&env, vec![pin], options()).await;
    let mut switched = snapshot.clone();
    switched.origin = "another.example/reset-witness-history".into();
    let alternate = cosigned_log(
        &switched.origin,
        &[
            rtk_kt::encode_journal_head(rtk_kt::JournalKind::Authority, &entry.head()).unwrap(),
            rtk_kt::encode_journal_head(rtk_kt::JournalKind::Authority, &second.head()).unwrap(),
        ],
        &log_key(7),
    );
    for (head, proof) in switched.authority.iter_mut().zip(alternate.proofs) {
        head.checkpoint = alternate.note.clone();
        head.inclusion_proof = proof;
    }
    let mut substituted = snapshot.clone();
    substituted.authority[0].journal_head.hash = rtk_proto::EntryHash([195; 32]);
    let mut regressed = witnessed(&[rtk_proto::JournalHead::genesis(scope)], &log_key(7));
    regressed.policy = snapshot.policy.clone();
    let mut late = FakePeer::connect(&site, &ca, &certificate, key.clone(), None).await;
    wait_peered(&receiver, late.id).await;
    for rejected in [regressed, switched.clone(), substituted] {
        late.send(&PeerMessage::JournalHeads(Box::new(rejected)))
            .await;
        while !matches!(
            late.recv(WAIT).await.unwrap(),
            PeerMessage::MirrorStatus {
                problem: Some(_),
                ..
            }
        ) {}
        late.send(&PeerMessage::Locate {
            id: 770,
            space: rtk_types::SpaceId::from_bytes(random16()),
            path: vec![late.id],
        })
        .await;
        while !matches!(
            late.recv(WAIT).await.unwrap(),
            PeerMessage::Located { id: 770, .. }
        ) {}
        assert_eq!(
            std::fs::read(&path).unwrap(),
            retained,
            "rejection must preserve the independently retained head"
        );
    }
    // A disk job already detached from a dead link can finish after reconnect.
    let boundary = |stage| {
        Box::leak(
            format!(
                "mirror.{stage}.{}",
                path.file_stem().unwrap().to_str().unwrap()
            )
            .into_boxed_str(),
        ) as &'static str
    };
    let pause = rtk_env::failpoints::pause(boundary("verified"));
    let wait_paused = async |p: &rtk_env::failpoints::Pause| {
        tokio::time::timeout(WAIT, async {
            while !p.entered() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    };
    late.send(&PeerMessage::JournalHeads(Box::new(snapshot.clone())))
        .await;
    wait_paused(&pause).await;
    let publisher = late.id;
    drop(late);
    tokio::time::timeout(WAIT, async {
        while receiver.running.peered(publisher) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    // Only a signed log succession authorizes the same change. The previous
    // positions are still required and the ordinary link remains usable.
    let mut peer = FakePeer::connect(&site, &ca, &certificate, key.clone(), None).await;
    wait_peered(&receiver, peer.id).await;
    let step = rtk_proto::Signed::sign(
        rtk_broker::mirror::Succession {
            from: snapshot.origin.clone(),
            to: switched.origin.clone(),
            log_key: switched.log_key.clone(),
        },
        &key,
    )
    .unwrap();
    let bundle = rtk_codec::to_vec(&(&switched, vec![step])).unwrap();
    peer.send(&PeerMessage::JournalPart {
        checkpoint: true,
        first: true,
        last: true,
        bytes: bundle,
    })
    .await;
    tokio::time::timeout(WAIT, async {
        while std::fs::read(&path).unwrap() == retained {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let stale = rtk_env::failpoints::pause(boundary("superseded"));
    drop(pause);
    wait_paused(&stale).await;
    drop(stale);
    assert_eq!(
        rtk_codec::from_slice::<rtk_broker::WitnessedHeads>(&std::fs::read(&path).unwrap())
            .unwrap(),
        switched
    );
    peer.send(&PeerMessage::Locate {
        id: 771,
        space: rtk_types::SpaceId::from_bytes(random16()),
        path: vec![peer.id],
    })
    .await;
    while !matches!(
        peer.recv(WAIT).await.unwrap(),
        PeerMessage::Located { id: 771, .. }
    ) {}
    receiver.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn configured_monitor_reaches_real_witnesses_alerts_and_reports_outage_through_the_binary() {
    use rtkd_core::endpoint::{EndpointRuntime, PublicBootstrap, RemoteBrokerProvision};
    use rtkd_core::monitoring::{MonitoringConfiguration, MonitoringDestination};
    let binary = tokio::task::spawn_blocking(|| rtk_testkit::bin_path("rtkd", "rtkd"))
        .await
        .unwrap();
    let state = tempfile::tempdir().unwrap();
    let initial = EndpointRuntime::open(state.path()).await.unwrap();
    let identity = initial.endpoint().identity().await.unwrap();
    let bootstrap: PublicBootstrap =
        rtk_codec::from_slice(&std::fs::read(state.path().join("endpoint-bootstrap.rce")).unwrap())
            .unwrap();
    drop(initial);
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let retained = tempfile::tempdir().unwrap();
    let broker_keys = rtk_broker::BrokerKeys::from_seed(&env.seed, "rtk.broker.kt").unwrap();
    let registration = WitnessLogRegistration {
        origin: "monitor.example/journals".into(),
        key: broker_keys.transparency_key(),
    };
    let (_one, s1, w1, a1) = witness(&binary, 81, registration.clone(), &env.ca).await;
    let (_two, s2, w2, a2) = witness(&binary, 82, registration.clone(), &env.ca).await;
    let excluded = IndependenceStatement {
        controlling_entity: "monitor-broker".into(),
        administrators: vec!["monitor-admin".into()],
        hosting_account: "monitor-account".into(),
        state_backend: "monitor-state".into(),
        infrastructure: vec!["monitor-infra".into()],
    };
    let policy = WitnessPolicy::new(2, vec![w1, w2], excluded).unwrap();
    let broker = env
        .start(Start {
            witnessing: Some(rtk_broker::witnessing::JournalWitnessing {
                policy: policy.clone(),
                origin: registration.origin,
                retained_heads: retained.path().join("heads.rce"),
                network: rtk_broker::witnessing::WitnessNetwork {
                    ca: vec![env.ca.cert_der().as_ref().to_vec()],
                    internal_destinations: vec![
                        (format!("https://{a1}"), vec![a1.ip()]),
                        (format!("https://{a2}"), vec![a2.ip()]),
                    ],
                },
            }),
            ..Start::default()
        })
        .await;
    let principal = identity.credential.statement.principal_id;
    let mut entry = rtk_kt::KtEntry {
        principal,
        devices: vec![identity.certificate.statement.clone()],
        custodian_keys: Vec::new(),
        credentials: vec![identity.credential.statement.clone()],
        controller_set: identity.credential.statement.controller_set.clone(),
        attributes: Vec::new(),
    };
    broker
        .running
        .kt_append(
            rtk_kt::LookupIdentifier::Principal(principal),
            entry.clone(),
        )
        .await;
    broker.running.checkpoint_journals().await.unwrap();
    let https = Https::new(broker.addr, &env.ca);
    let checkpoint = https
        .request("GET", "/v1/kt/checkpoint", Vec::new(), &[])
        .await;
    let checkpoint = rtk_kt::CheckpointNote::from_note(checkpoint.body).unwrap();
    let endpoint_url = format!("https://{}", broker.addr);
    let release_signers = [83, 84].map(|seed| {
        rtk_crypto::SigningKey::generate(
            &mut rtk_crypto::SeededRng::from_seed([seed; 32]),
            rtk_crypto::KeyClass::ReleaseSigner,
        )
        .verifying_key()
    });
    let release_trust = rtk_kt::ReleaseTrust {
        signers: rtk_kt::ReleaseSignerSet::new(release_signers.into(), 2).unwrap(),
        witnesses: policy.clone(),
        origin: "monitor.example/releases".into(),
        log_key: broker_keys.transparency_key(),
        max_staleness: rtk_types::DurationMs::from_hours(1),
    };
    let configuration = MonitoringConfiguration {
        kt: rtk_sdk::KtTrust {
            origin: checkpoint.head().origin.clone(),
            log_key: broker_keys.transparency_key(),
            vrf: broker.kt_vrf,
            witnesses: policy,
        },
        broker: endpoint_url.clone(),
        // Deliberately pin a different release origin. Its failure must not erase KT.
        release: Some((release_trust, format!("{endpoint_url}/release"))),
        ca: vec![env.ca.cert_der().as_ref().to_vec()],
        internal_destinations: [broker.addr, a1, a2]
            .into_iter()
            .map(|address| MonitoringDestination {
                origin: format!("https://{address}"),
                addresses: vec![address.ip()],
            })
            .collect(),
    };
    std::fs::write(
        state.path().join("remote-broker.rce"),
        rtk_codec::to_vec(&RemoteBrokerProvision {
            server_rotations: Vec::new(),
            endpoint: format!("wss://{}/v1/ws", broker.addr),
            ca: env.ca.cert_der().as_ref().to_vec(),
            broker: broker.key,
            anchor: bootstrap.anchor,
            addresses: vec![broker.addr.ip()],
            behind_proxy: false,
        })
        .unwrap(),
    )
    .unwrap();
    std::fs::write(
        state.path().join("monitoring.rce"),
        rtk_codec::to_vec(&configuration).unwrap(),
    )
    .unwrap();
    let runtime = EndpointRuntime::open(state.path()).await.unwrap();
    async fn wait_state(
        runtime: &EndpointRuntime,
        expected: rtk_sdk::MonitorState,
    ) -> rtk_sdk::TransparencyStatus {
        tokio::time::timeout(Duration::from_secs(95), async {
            loop {
                let status = runtime.endpoint().transparency_status().await.unwrap();
                if status.state == expected {
                    return status;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("scheduled monitoring cycle did not reach the expected state")
    }
    wait_state(&runtime, rtk_sdk::MonitorState::Fresh).await;
    let internal = configuration
        .internal_destinations
        .iter()
        .map(|destination| (destination.origin.clone(), destination.addresses.clone()))
        .collect::<Vec<_>>();
    let mut endpoints = vec![endpoint_url.clone()];
    endpoints.extend(
        configuration
            .kt
            .witnesses
            .witnesses
            .iter()
            .map(|witness| witness.cosigning_endpoint.clone()),
    );
    let network = rtk_net::Network::https(
        &endpoints,
        &configuration.ca,
        &internal,
        Arc::new(rtk_env::SystemClock),
    )
    .unwrap();
    assert!(
        runtime
            .endpoint()
            .refresh_transparency(&network, &endpoint_url, configuration.release.clone())
            .await
            .is_err(),
        "wrong operator log must be reported"
    );
    assert_eq!(
        runtime
            .endpoint()
            .transparency_status()
            .await
            .unwrap()
            .state,
        rtk_sdk::MonitorState::Fresh,
        "an operator cycle failure must preserve the successful KT cycle"
    );
    // With the actual release pin, this cycle must return its own observation.
    let (mut release, _) = configuration.release.clone().unwrap();
    release.origin = format!(
        "rtk.broker/releases/{}",
        data_encoding::HEXLOWER.encode(&broker.key.to_bytes())
    );
    let current = runtime
        .endpoint()
        .refresh_transparency(
            &network,
            &endpoint_url,
            Some((release, format!("{endpoint_url}/v1/operator-statement"))),
        )
        .await
        .unwrap();
    assert_eq!(current.operator_changes.len(), 1);
    // The real broker's transparency API publishes an unexpected device. An observation
    // remains an owner alert until the owner explicitly approves the expected entry.
    let linked_key =
        rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Device);
    let mut certificate = identity.certificate.statement;
    certificate.device = rtk_types::DeviceId::from_bytes(random16());
    certificate.device_key = linked_key.verifying_key();
    certificate.issued_at = now();
    let unexpected = certificate.device;
    entry.devices.push(certificate);
    broker
        .running
        .kt_append(rtk_kt::LookupIdentifier::Principal(principal), entry)
        .await;
    broker.running.checkpoint_journals().await.unwrap();
    let alert = wait_state(&runtime, rtk_sdk::MonitorState::Alert).await;
    assert!(alert.alerts.iter().any(|alert| matches!(alert, rtk_kt::MonitorAlert::UnexpectedDevice(device) if device.device == unexpected)));
    let lookup = https
        .request(
            "POST",
            "/v1/kt/lookup",
            rtk_codec::to_vec(&rtk_kt::LookupIdentifier::Principal(principal)).unwrap(),
            &[],
        )
        .await;
    let lookup: rtk_kt::LookupResponse = rtk_codec::from_slice(&lookup.body).unwrap();
    runtime
        .endpoint()
        .expect_kt_entry(lookup.entry)
        .await
        .unwrap();
    assert_eq!(
        runtime
            .endpoint()
            .transparency_status()
            .await
            .unwrap()
            .state,
        rtk_sdk::MonitorState::Fresh
    );
    s1.shutdown().await.unwrap();
    s2.shutdown().await.unwrap();
    wait_state(&runtime, rtk_sdk::MonitorState::Stale).await;
    tokio::time::timeout(Duration::from_secs(15), runtime.stop_monitoring())
        .await
        .unwrap();
    drop(runtime);
    let output = tokio::time::timeout(
        Duration::from_secs(90),
        tokio::process::Command::new(&binary)
            .args(["transparency-status", "--state-dir"])
            .arg(state.path())
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let reported: rtk_sdk::TransparencyStatus = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(reported.state, rtk_sdk::MonitorState::Stale);
    assert!(reported.alerts.is_empty());
    assert_eq!(reported.operator_changes, current.operator_changes);
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let event = &report["operator_changes"][0];
    assert_eq!(event["log_index"], 0);
    assert!(event["witnessed_by"].is_u64() && event["observed_at"].is_u64());
    assert_eq!(
        event["statement"]["client_ip_retention"],
        operator().client_ip_retention
    );
    broker.stop().await;
}

/// PRD §4.11 and §17.6 with §7.6 (review MAJOR-1): a daemon reads a mail-encryption binding
/// from the broker's real, witnessed key-transparency log through the source its monitoring
/// provisioning gives it. Nothing is injected into its facts. The lookup it holds predates
/// the binding; the read fetches, verifies and records a fresh one, finds the binding, and
/// finds none before the binding is published. This is the read the relay-sealed attach guard
/// (the attacher's own principal) and the bridge's pass (the attacher's principal) make.
/// The head of the key log, once the witnesses signed it as it stands. Long before a minute is over:
/// whoever was just enrolled is admitted nowhere until then.
async fn signed_as_it_stands(
    https: &Https,
    policy: &WitnessPolicy,
    key: &rtk_kt::TransparencyPublicKey,
) -> rtk_kt::CheckpointNote {
    let signed = async {
        loop {
            let answer = https.request("GET", "/v1/kt/checkpoint", Vec::new(), &[]);
            let note = rtk_kt::CheckpointNote::from_note(answer.await.body).unwrap();
            let origin = note.head().origin.clone();
            let hour = rtk_types::DurationMs::from_hours(1);
            let fresh =
                rtk_kt::evaluate_freshness(&note, None, &[], policy, now(), hour, &origin, key);
            if fresh.is_ok_and(|fresh| fresh.require_fresh(now()).is_ok()) {
                return note;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    let waited = tokio::time::timeout(Duration::from_secs(20), signed).await;
    waited.expect("the witnesses did not sign the key log as it stands")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_daemon_reads_a_mail_encryption_binding_fresh_from_witnessed_kt() {
    use rtkd_core::endpoint::{EndpointRuntime, PublicBootstrap, RemoteBrokerProvision};
    use rtkd_core::monitoring::{MonitoringConfiguration, MonitoringDestination};
    let binary = tokio::task::spawn_blocking(|| rtk_testkit::bin_path("rtkd", "rtkd"))
        .await
        .unwrap();
    let state = tempfile::tempdir().unwrap();
    let initial = EndpointRuntime::open(state.path()).await.unwrap();
    let identity = initial.endpoint().identity().await.unwrap();
    let bootstrap: PublicBootstrap =
        rtk_codec::from_slice(&std::fs::read(state.path().join("endpoint-bootstrap.rce")).unwrap())
            .unwrap();
    drop(initial);
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let retained = tempfile::tempdir().unwrap();
    let broker_keys = rtk_broker::BrokerKeys::from_seed(&env.seed, "rtk.broker.kt").unwrap();
    let registration = WitnessLogRegistration {
        origin: "binding.example/journals".into(),
        key: broker_keys.transparency_key(),
    };
    let (_one, s1, w1, a1) = witness(&binary, 91, registration.clone(), &env.ca).await;
    let (_two, s2, w2, a2) = witness(&binary, 92, registration.clone(), &env.ca).await;
    let excluded = IndependenceStatement {
        controlling_entity: "binding-broker".into(),
        administrators: vec!["binding-admin".into()],
        hosting_account: "binding-account".into(),
        state_backend: "binding-state".into(),
        infrastructure: vec!["binding-infra".into()],
    };
    let policy = WitnessPolicy::new(2, vec![w1, w2], excluded).unwrap();
    let broker = env
        .start(Start {
            witnessing: Some(rtk_broker::witnessing::JournalWitnessing {
                policy: policy.clone(),
                origin: registration.origin,
                retained_heads: retained.path().join("heads.rce"),
                network: rtk_broker::witnessing::WitnessNetwork {
                    ca: vec![env.ca.cert_der().as_ref().to_vec()],
                    internal_destinations: vec![
                        (format!("https://{a1}"), vec![a1.ip()]),
                        (format!("https://{a2}"), vec![a2.ip()]),
                    ],
                },
            }),
            ..Start::default()
        })
        .await;
    let https = Https::new(broker.addr, &env.ca);
    let keys = broker_keys.transparency_key();
    // From here on nothing but a change of the log makes the witnesses sign before the next minute.
    signed_as_it_stands(&https, &policy, &keys).await;
    let principal = identity.credential.statement.principal_id;
    let mut entry = rtk_kt::KtEntry {
        principal,
        devices: vec![identity.certificate.statement.clone()],
        custodian_keys: Vec::new(),
        credentials: vec![identity.credential.statement.clone()],
        controller_set: identity.credential.statement.controller_set.clone(),
        attributes: Vec::new(),
    };
    broker
        .running
        .kt_append(
            rtk_kt::LookupIdentifier::Principal(principal),
            entry.clone(),
        )
        .await;
    let checkpoint = signed_as_it_stands(&https, &policy, &keys).await;
    let endpoint_url = format!("https://{}", broker.addr);
    let configuration = MonitoringConfiguration {
        kt: rtk_sdk::KtTrust {
            origin: checkpoint.head().origin.clone(),
            log_key: broker_keys.transparency_key(),
            vrf: broker.kt_vrf,
            witnesses: policy.clone(),
        },
        broker: endpoint_url,
        release: None,
        ca: vec![env.ca.cert_der().as_ref().to_vec()],
        internal_destinations: [broker.addr, a1, a2]
            .into_iter()
            .map(|address| MonitoringDestination {
                origin: format!("https://{address}"),
                addresses: vec![address.ip()],
            })
            .collect(),
    };
    std::fs::write(
        state.path().join("remote-broker.rce"),
        rtk_codec::to_vec(&RemoteBrokerProvision {
            server_rotations: Vec::new(),
            endpoint: format!("wss://{}/v1/ws", broker.addr),
            ca: env.ca.cert_der().as_ref().to_vec(),
            broker: broker.key,
            anchor: bootstrap.anchor,
            addresses: vec![broker.addr.ip()],
            behind_proxy: false,
        })
        .unwrap(),
    )
    .unwrap();
    std::fs::write(
        state.path().join("monitoring.rce"),
        rtk_codec::to_vec(&configuration).unwrap(),
    )
    .unwrap();
    let runtime = EndpointRuntime::open(state.path()).await.unwrap();
    let source = runtime
        .kt_source()
        .await
        .expect("a monitored daemon reads KT through its provisioned source");
    let endpoint = runtime.endpoint();
    // A quiet log gets a new date every minute. The log and each witness
    // sign once, even if the previous checkpoint still counts.
    let signed_at = |note: &rtk_kt::CheckpointNote| {
        let times: Vec<_> = note
            .signatures()
            .iter()
            .filter_map(|signature| rtk_kt::Cosignature::from_note_signature(signature).ok())
            .map(|signature| signature.timestamp)
            .collect();
        assert_eq!(times.len(), 2);
        times
    };
    let mut previous = signed_at(&checkpoint);
    for _ in 0..12 {
        // Witness clocks sign whole seconds. An unchanged cached note can still
        // pass the freshness check even if this round failed to publish.
        let last = previous.into_iter().max().unwrap();
        let wait = ((last + 1) * 1000).saturating_sub(now().as_millis());
        tokio::time::sleep(Duration::from_millis(wait)).await;
        broker.running.checkpoint_journals().await.unwrap();
        let renewed = signed_as_it_stands(&https, &policy, &keys).await;
        assert_eq!(renewed.head(), checkpoint.head());
        assert_eq!(renewed.signatures().len(), 3);
        assert_eq!(renewed.as_bytes().len(), checkpoint.as_bytes().len());
        previous = signed_at(&renewed);
        assert!(
            previous.iter().all(|time| *time > last),
            "cached checkpoint"
        );
    }
    // Older publishers kept appending the same observations until even one
    // more signature no longer fit. Renew that last readable note in place.
    let mut full = checkpoint.clone();
    let signature = checkpoint.signatures()[1].clone();
    for _ in 0..100 {
        let Ok(larger) = full.with_signature(signature.clone()) else {
            break;
        };
        full = larger;
    }
    assert!(full.signatures().len() > 3);
    assert!(full.with_signature(signature).is_err());
    // Asking the same witness twice still gives one observation.
    let mut repeated = policy.clone();
    repeated.witnesses.push(policy.witnesses[0].clone());
    let recovered = rtk_broker::witnessing::cosign(
        &source.network,
        &repeated,
        &keys,
        full,
        now,
        || Ok(()),
        |previous| {
            assert_eq!(&previous, checkpoint.head());
            std::future::ready(Ok(Vec::new()))
        },
    )
    .await;
    let recovered = recovered.unwrap();
    assert_eq!(recovered.head(), checkpoint.head());
    assert_eq!(recovered.signatures().len(), 3);
    assert_eq!(recovered.as_bytes().len(), checkpoint.as_bytes().len());

    // What the daemon holds cannot decide, and KT shows no binding yet.
    assert!(
        endpoint
            .mail_encryption_binding(principal, None)
            .await
            .is_err()
    );
    assert_eq!(
        endpoint
            .mail_encryption_binding(principal, Some(&source))
            .await
            .map_err(|error| rtk_types::HasOutcome::outcome(&error))
            .unwrap_err(),
        rtk_types::Outcome::NotFound
    );
    // Her identity authority publishes the binding.
    let fingerprint = vec![0x5a; 20];
    entry.attributes.push(rtk_kt::KtAttribute::ExternalKeyRole(
        rtk_kt::ExternalKeyRoleBinding {
            key_fingerprint: fingerprint.clone(),
            role: rtk_proto::BindingRole::MailEncryption.kt_name().into(),
            kt_position: checkpoint.head().size + 1,
            valid_from: now(),
            expires_at: Some(now().saturating_add(rtk_types::DurationMs::from_days(1))),
            revoked_at: None,
            compromised_since: None,
        },
    ));
    broker
        .running
        .kt_append(rtk_kt::LookupIdentifier::Principal(principal), entry)
        .await;
    signed_as_it_stands(&https, &policy, &keys).await;
    let binding = endpoint
        .mail_encryption_binding(principal, Some(&source))
        .await
        .unwrap();
    assert_eq!(binding.principal, principal);
    assert_eq!(binding.fingerprint, fingerprint);
    // The verified lookup is now held: the same read decides without fetching.
    assert_eq!(
        endpoint
            .mail_encryption_binding(principal, None)
            .await
            .unwrap(),
        binding
    );
    s1.shutdown().await.unwrap();
    s2.shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(15), runtime.stop_monitoring())
        .await
        .unwrap();
    drop(runtime);
    broker.stop().await;
}

on_both! {
    partner_keeps_both_journals_through_the_witnessed_positions => partner_journals;
}

/// §19, AT-JNL-9. A late partner receives both chains, resumes after losing the link
/// and can verify the sealed entries without the owner's recovery key.
async fn partner_journals(env: Env) {
    Box::pin(journal_return(env, false)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_partner_return_continues_while_another_partner_is_silent() {
    Box::pin(journal_return(
        Env::new(Backend::Sqlite).await.unwrap(),
        true,
    ))
    .await;
}

async fn journal_return(env: Env, large: bool) {
    use common::peers::{PeerCa, Site, wait_peered};
    use rtk_types::{EffectClass, Generation};
    let binary = tokio::task::spawn_blocking(|| rtk_testkit::bin_path("rtkd", "rtkd"))
        .await
        .unwrap();
    let independent = tempfile::tempdir().unwrap();
    let ca = PeerCa::new();
    let other = Org::new(false);
    let mut home = Site::main(&env, &ca, "owner.peers.test", env.org.id, "owner.example");
    let remote = Site::other(&env, &ca, "holder.peers.test", other.id, "holder.example").await;
    let keys = rtk_broker::BrokerKeys::from_seed(&env.seed, "rtk.broker.kt").unwrap();
    let log = WitnessLogRegistration {
        origin: "owner.example/journals".into(),
        key: keys.transparency_key(),
    };
    let (_one, s1, w1, a1) = witness(&binary, 81, log.clone(), &env.ca).await;
    let (_two, s2, w2, a2) = witness(&binary, 82, log.clone(), &env.ca).await;
    let excluded = IndependenceStatement {
        controlling_entity: "owner".into(),
        administrators: vec!["owner-admin".into()],
        hosting_account: "owner-account".into(),
        state_backend: "owner-state".into(),
        infrastructure: vec!["owner-infra".into()],
    };
    let configuration = rtk_broker::witnessing::JournalWitnessing {
        origin: log.origin.clone(),
        policy: WitnessPolicy::new(2, vec![w1, w2], excluded).unwrap(),
        retained_heads: independent.path().join("heads.rce"),
        network: rtk_broker::witnessing::WitnessNetwork {
            ca: vec![env.ca.cert_der().as_ref().to_vec()],
            internal_destinations: vec![
                (format!("https://{a1}"), vec![a1.ip()]),
                (format!("https://{a2}"), vec![a2.ip()]),
            ],
        },
    };
    let options = || Start {
        trust: Some(vec![env.org.anchor.clone(), other.anchor.clone()]),
        ..Start::default()
    };
    let owner = home
        .start(
            &env,
            vec![remote.as_peer(&ca)],
            Start {
                witnessing: Some(configuration.clone()),
                ..options()
            },
        )
        .await;
    let laptop = env.org.identity();
    let bob_id = env.org.identity();
    let mut alice = Client::connect(owner.addr, &env.ca, &laptop).await;
    let mut bob = Client::connect(owner.addr, &env.ca, &bob_id).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;
    if large {
        // Opaque payload in a separate evidence scope, larger than TCP buffers.
        let db = rtk_store::SqliteJournalStore::open(env.path(&home.stores.evidence)).unwrap();
        let scope = rtk_proto::Scope::Space(rtk_types::SpaceId::from_bytes(random16()));
        db.advance_generation(scope, Generation(1), home.id())
            .await
            .unwrap();
        db.append_cas(
            scope,
            1,
            rtk_store::SequencerLease::new(Generation(1), home.id()),
            rtk_proto::EntryHash::GENESIS,
            rtk_proto::DedupKey([31; 32]),
            vec![15; 12 * 1024 * 1024],
        )
        .await
        .unwrap();
    }
    let mut source_pin = home.as_peer(&ca);
    let mut first_complete = None;
    let mut previous = 0;
    for _ in 0..2 {
        for _ in 0..3 {
            let request = request_and_claim(&mut bob, space, EffectClass::E3).await;
            let attempt = attempt(&bob_id, space, request, Generation(1), EffectClass::E3);
            open_or_refusal::<rtk_proto::AttemptAck>(&bob.call(&attempt).await).unwrap();
        }
        let snapshot = owner.running.checkpoint_journals().await.unwrap();
        first_complete.get_or_insert_with(|| rtk_codec::to_vec(&snapshot).unwrap());
        let authority: u64 = snapshot
            .authority
            .iter()
            .map(|h| h.journal_head.position)
            .sum();
        let evidence: u64 = snapshot
            .evidence
            .iter()
            .map(|h| h.journal_head.position)
            .sum();
        assert!(authority > 0 && evidence > previous);
        previous = evidence;
        source_pin.kt.insert(
            env.org.id,
            rtk_broker::PeerKt {
                origin: log.origin.clone(),
                log_key: keys.transparency_key(),
                witnesses: configuration.policy.clone(),
                checkpoint: snapshot.evidence[0].checkpoint.clone(),
                source: None,
            },
        );
        let holder = remote
            .start(&env, vec![source_pin.clone()], options())
            .await;
        wait_peered(&holder, home.id()).await;
        let state = env.path(&remote.stores.state);
        tokio::time::timeout(WAIT, async {
            while rtk_broker::mirror::inspect(&state, &home.key).ok() != Some([authority, evidence])
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("both journals retained");
        holder.stop().await;
        assert_eq!(
            rtk_broker::mirror::inspect(&state, &home.key).unwrap(),
            [authority, evidence]
        );
    }
    alice.close().await;
    bob.close().await;
    owner.stop().await;
    // Recovery is a separate authenticated connection. No running owner, no
    // ordinary federation session, and no source journal is used to populate the copy.
    use rtk_broker::mirror::Source;
    use rtk_store::JournalStore;
    home.stores = Stores::named(&env, "restored").await;
    let mut partners = vec![remote.as_peer(&ca)];
    let comparing = if large {
        let org = Org::new(false);
        let site = Site::other(&env, &ca, "checking.peers.test", org.id, "checking.example").await;
        partners.push(site.as_peer(&ca));
        let folder = env.path(&site.stores.state).join("peer-heads");
        std::fs::create_dir_all(&folder).unwrap();
        let owner = data_encoding::HEXLOWER.encode(home.id().as_bytes());
        std::fs::write(
            folder.join(format!("{owner}.rce")),
            first_complete.as_ref().unwrap(),
        )
        .unwrap();
        Some(site.start(&env, vec![source_pin.clone()], options()).await)
    } else {
        None
    };
    let silent = if large {
        let third = Org::new(false);
        let site = Site::other(&env, &ca, "silent.peers.test", third.id, "silent.example").await;
        partners.push(site.as_peer(&ca));
        Some(tokio::net::TcpListener::bind(site.address()).await.unwrap())
    } else {
        None
    };
    let config_path = home.config(&env, &ca, &partners, &[&env.org.anchor, &other.anchor], "");
    let config_text = std::fs::read_to_string(&config_path).unwrap().replace(
        "[journal.authority]",
        "[journal]\nwitnessing = \"witnessing.rce\"\n[journal.authority]",
    );
    std::fs::write(&config_path, config_text).unwrap();
    let config = rtk_broker::BrokerConfig::load(&config_path).unwrap();
    std::fs::write(
        config.state.dir.join("witnessing.rce"),
        rtk_codec::to_vec(&configuration).unwrap(),
    )
    .unwrap();
    let standalone =
        tokio::task::spawn_blocking(|| rtk_testkit::bin_path("rtk-broker", "rtk-broker"))
            .await
            .unwrap();
    let anchor: rtk_broker::WitnessedHeads =
        rtk_codec::from_slice(&std::fs::read(&configuration.retained_heads).unwrap()).unwrap();
    let holder = remote
        .start(&env, vec![source_pin.clone()], options())
        .await;
    if !large {
        for step in [
            "prepared",
            "fenced",
            "generation",
            "evidence",
            "authority",
            "filled",
        ] {
            let result = tokio::process::Command::new(&standalone)
                .env("RTK_FAILPOINTS", format!("mirror.{step}=error"))
                .arg("--recover-journals")
                .arg(&remote.name)
                .arg(&config_path)
                .output()
                .await
                .unwrap();
            assert!(!result.status.success());
            assert!(
                String::from_utf8_lossy(&result.stderr).contains("interrupted partner restore"),
                "{step}: {result:?}"
            );
            if matches!(step, "prepared" | "filled") {
                continue;
            }
            if step == "generation" {
                // Model the same prefix fenced by another machine. The only
                // head so far is the one just advanced before its first entry.
                let set_holder = async |id: rtk_proto::BrokerId| {
                    let bytes = id.as_bytes().to_vec();
                    if let Some(pg) = &env.pg {
                        let db = pg.cluster.connect(&home.stores.evidence).await;
                        assert_eq!(
                            db.execute("UPDATE journal_heads SET holder_id=$1", &[&bytes])
                                .await
                                .unwrap(),
                            1
                        );
                    } else {
                        let db =
                            rusqlite::Connection::open(env.path(&home.stores.evidence)).unwrap();
                        assert_eq!(
                            db.execute("UPDATE journal_heads SET holder=?1", [bytes])
                                .unwrap(),
                            1
                        );
                    }
                };
                set_holder(remote.id()).await;
                let refused = rtk_broker::mirror::recover(&config, Source::Partner(&remote.name))
                    .await
                    .unwrap_err()
                    .to_string();
                assert!(
                    refused.contains("machine that began") && refused.contains("empty stores"),
                    "{refused}"
                );
                set_holder(home.id()).await;
            }
            // Without the note, as in a fresh directory: the stores themselves say it.
            std::fs::remove_file(config.state.dir.join("partner-recovery.rce")).unwrap();
            let started = tokio::process::Command::new(&standalone)
                .args(["--restore", "--parent-stdin"])
                .arg(&config_path)
                .output()
                .await
                .unwrap();
            assert!(
                !started.status.success()
                    && String::from_utf8_lossy(&started.stderr)
                        .contains("began to fill these journals"),
                "{step}: {started:?}"
            );
        }
    }
    let mut recovery = tokio::process::Command::new(&standalone);
    if large {
        // Stall only verification of the other partner, beyond the write deadline.
        recovery.env("RTK_FAILPOINTS", "mirror.comparing=sleep(13000)");
    }
    let result = recovery
        .arg("--recover-journals")
        .arg(&remote.name)
        .arg(&config_path)
        .output()
        .await
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let counts = [
        anchor
            .authority
            .iter()
            .map(|h| h.journal_head.position)
            .sum::<u64>(),
        previous,
    ];
    assert!(
        String::from_utf8_lossy(&result.stdout)
            .contains(&format!("authority={} evidence={previous}", counts[0]))
    );

    async fn verify(db: impl JournalStore, heads: &[rtk_kt::WitnessedJournalHead]) {
        assert_eq!(
            db.head(rtk_proto::Scope::Deployment).await.unwrap(),
            rtk_proto::JournalHead::genesis(rtk_proto::Scope::Deployment),
            "a return changed journal history"
        );
        for expected in heads {
            let end = expected.journal_head;
            assert_eq!(db.head(end.scope).await.unwrap(), end);
            let entries = db
                .read_from(end.scope, 1, end.position as usize + 1)
                .await
                .unwrap();
            assert_eq!(entries.len() as u64, end.position);
            let start = rtk_proto::JournalHead::genesis(end.scope);
            assert_eq!(
                rtk_proto::verify_chain(&start, &entries).unwrap().hash,
                end.hash
            );
        }
    }
    for (heads, name) in [
        (&anchor.authority, &home.stores.authority),
        (&anchor.evidence, &home.stores.evidence),
    ] {
        if let Some(pg) = &env.pg {
            let primary =
                rtk_store_pg::PostgresPrimaryStore::from_pool(pg.pool(&home.stores.primary, 2))
                    .await
                    .unwrap();
            let db = rtk_store_pg::PostgresJournalStore::from_pool(pg.pool(name, 2), &primary)
                .await
                .unwrap();
            verify(db, heads).await;
        } else {
            verify(
                rtk_store::SqliteJournalStore::open(env.path(name)).unwrap(),
                heads,
            )
            .await;
        }
    }
    holder.stop().await;
    if let Some(listener) = silent {
        assert!(tokio::time::timeout(WAIT, listener.accept()).await.is_ok());
        let summary = String::from_utf8_lossy(&result.stdout);
        assert!(
            summary.contains("silent.peers.test") && !summary.contains("checking.peers.test"),
            "{summary}"
        );
        comparing.unwrap().stop().await;
        s1.shutdown().await.unwrap();
        s2.shutdown().await.unwrap();
        return;
    }
    // If the lost broker has been down long enough for trust to go stale,
    // the partner can return the sealed records without a live connection.
    let package = independent.path().join("copy");
    let partner_config = remote.config(
        &env,
        &ca,
        &[source_pin.clone()],
        &[&env.org.anchor, &other.anchor],
        "",
    );
    let mut holder_config = rtk_broker::BrokerConfig::load(&partner_config).unwrap();
    holder_config.state.dir = env.path(&remote.stores.state);
    assert_eq!(
        rtk_broker::mirror::export(&holder_config, &home.name, &package)
            .unwrap()
            .verified,
        counts
    );
    assert_eq!(
        rtk_broker::mirror::recover(&config, Source::File(&package))
            .await
            .unwrap(),
        counts
    );
    let length = std::fs::metadata(&package).unwrap().len();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&package)
        .unwrap()
        .set_len(length - 1)
        .unwrap();
    assert!(
        rtk_broker::mirror::recover(&config, Source::File(&package))
            .await
            .is_err()
    );
    // The partner now returns less than its retained heads promise.
    let file = env
        .path(&remote.stores.state)
        .join("peer-heads")
        .join(format!(
            "{}.db",
            data_encoding::HEXLOWER.encode(home.id().as_bytes())
        ));
    // Stop between accepting a newer checkpoint and completing its entries.
    let complete = file.with_extension("complete");
    let full = std::fs::read(&complete).unwrap();
    std::fs::remove_file(&complete).unwrap();
    let first = rtk_broker::mirror::status(&holder_config, &home.name).unwrap();
    assert!(
        !first.caught_up
            && first.latest == counts
            && first.to_string().contains("no complete copy")
    );
    std::fs::write(&complete, first_complete.unwrap()).unwrap();
    let holder = remote
        .start(&env, vec![source_pin.clone()], options())
        .await;
    let error = rtk_broker::mirror::recover(&config, Source::Partner(&remote.name))
        .await
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("behind")
            && error.contains(&format!("evidence={previous}"))
            && error.contains(&remote.name),
        "{error}"
    );
    holder.stop().await;
    let partial = independent.path().join("partial");
    let prefix = rtk_broker::mirror::export(&holder_config, &home.name, &partial).unwrap();
    assert!(prefix.verified[1] < counts[1]);
    let status = prefix.to_string();
    assert!(
        status.contains("behind") && status.contains(&format!("evidence={previous}")),
        "{status}"
    );
    let error = rtk_broker::mirror::recover(&config, Source::File(&partial))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("behind"), "{error}");
    // Identical positions across a change of origin are still two snapshots.
    let latest_file = file.with_extension("rce");
    let original = std::fs::read(&latest_file).unwrap();
    let heads: Vec<_> = anchor.authority.iter().map(|h| h.journal_head).collect();
    let old = witnessed(&heads, &log_key(7));
    let mut changed = old.clone();
    changed.origin = "successor.example/journals".into();
    let leaves: Vec<_> = heads
        .iter()
        .map(|h| rtk_kt::encode_journal_head(rtk_kt::JournalKind::Authority, h).unwrap())
        .collect();
    let successor = cosigned_log(&changed.origin, &leaves, &log_key(7));
    for (h, proof) in changed.authority.iter_mut().zip(successor.proofs) {
        h.checkpoint = successor.note.clone();
        h.inclusion_proof = proof;
    }
    std::fs::write(
        file.with_extension("complete"),
        rtk_codec::to_vec(&old).unwrap(),
    )
    .unwrap();
    std::fs::write(&latest_file, rtk_codec::to_vec(&changed).unwrap()).unwrap();
    let switched = independent.path().join("switched");
    let exported = rtk_broker::mirror::export(&holder_config, &home.name, &switched).unwrap();
    assert_eq!(
        exported,
        rtk_broker::mirror::status(&holder_config, &home.name).unwrap()
    );
    assert_eq!(exported.verified, exported.latest);
    assert!(!exported.caught_up);
    let error = rtk_broker::mirror::recover(&config, Source::File(&switched))
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("different journal log"),
        "{error}"
    );
    std::fs::write(&latest_file, original).unwrap();
    std::fs::write(&complete, full).unwrap();
    rusqlite::Connection::open(file)
        .unwrap()
        .execute("DELETE FROM entries WHERE pos=1", [])
        .unwrap();
    let holder = remote.start(&env, vec![source_pin], options()).await;
    let error = rtk_broker::mirror::recover(&config, Source::Partner(&remote.name))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("position 1"), "{error}");
    holder.stop().await;
    s1.shutdown().await.unwrap();
    s2.shutdown().await.unwrap();
}

/// §19. An owner that stops reading occupies only its own recovery slot, and
/// loses that slot after a blocked write even if it keeps its socket open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stalled_fetch_expires_and_does_not_block_a_different_owner() {
    use common::peers::{FakePeer, PeerCa, Site};
    use rtk_broker::federation::{Peer, PeerMessage};
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let ca = PeerCa::new();
    let site = Site::main(&env, &ca, "mirror.peers.test", env.org.id, "mirror.example");
    let first = Org::new(false);
    let second = Org::new(false);
    let mut pins = Vec::new();
    let mut clients = Vec::new();
    let folder = env.path("state/peer-heads");
    std::fs::create_dir_all(&folder).unwrap();
    for (org, name) in [
        (first.id, "first.peers.test"),
        (second.id, "second.peers.test"),
    ] {
        let key = FakePeer::key_below(site.id());
        let scope = rtk_proto::Scope::Deployment;
        let entry = rtk_proto::JournalEntry::after(
            &rtk_proto::JournalHead::genesis(scope),
            rtk_types::Generation(1),
            rtk_proto::DedupKey([194; 32]),
            vec![1],
        )
        .unwrap();
        let snapshot = witnessed(&[entry.head()], &log_key(7));
        let mut kt = peer_kt([org]);
        for trust in kt.values_mut() {
            trust.witnesses = snapshot.policy.clone();
        }
        let id = rtk_proto::BrokerId::from_key(&key.verifying_key());
        pins.push(Peer {
            key: key.verifying_key(),
            name: name.into(),
            address: ([127, 0, 0, 1], rtk_testkit::free_port()).into(),
            roots: vec![ca.root()],
            orgs: [org].into(),
            handle_domains: Default::default(),
            kt,
        });
        let file = folder.join(data_encoding::HEXLOWER.encode(id.as_bytes()));
        for extension in ["rce", "complete"] {
            std::fs::write(
                file.with_extension(extension),
                rtk_codec::to_vec(&snapshot).unwrap(),
            )
            .unwrap();
        }
        // Fetch serves opaque retained bytes. Make the first record larger than the socket buffers.
        let db = rusqlite::Connection::open(file.with_extension("db")).unwrap();
        db.execute_batch("CREATE TABLE entries(stream BLOB, pos INTEGER, sealed BLOB)")
            .unwrap();
        db.execute(
            "INSERT INTO entries VALUES(?,1,zeroblob(16777216))",
            [rtk_codec::to_vec(&(false, scope)).unwrap()],
        )
        .unwrap();
        clients.push((key, ca.issue(name)));
    }
    let holder = site
        .start(
            &env,
            pins,
            Start {
                trust: Some(vec![
                    env.org.anchor.clone(),
                    first.anchor.clone(),
                    second.anchor.clone(),
                ]),
                ..Start::default()
            },
        )
        .await;
    let fetch = |index: usize| {
        FakePeer::greet(
            &site,
            &ca,
            &clients[index].1,
            clients[index].0.clone(),
            Some(4096),
            true,
        )
    };
    let mut stalled = fetch(0).await.unwrap();
    while !matches!(
        stalled.recv(WAIT).await.unwrap(),
        PeerMessage::JournalCoverage(_)
    ) {}
    stalled.send(&PeerMessage::FetchEntries).await;
    let began = tokio::time::Instant::now();
    assert!(matches!(
        stalled.recv(WAIT).await.unwrap(),
        PeerMessage::JournalPart {
            checkpoint: false,
            ..
        }
    ));
    assert!(fetch(0).await.is_none());
    let mut independent = fetch(1).await.unwrap();
    assert!(matches!(
        independent.recv(WAIT).await.unwrap(),
        PeerMessage::JournalPart {
            checkpoint: true,
            ..
        }
    ));
    tokio::time::sleep_until(began + Duration::from_secs(8)).await;
    assert!(fetch(0).await.is_none());
    tokio::time::sleep_until(began + Duration::from_secs(14)).await;
    assert!(fetch(0).await.is_some());
    drop(stalled);
    holder.stop().await;
}

async fn hold_checkpoint(
    peer: &mut common::peers::FakePeer,
    message: rtk_broker::federation::PeerMessage,
) -> rtk_env::failpoints::Pause {
    let id = data_encoding::HEXLOWER.encode(peer.id.as_bytes());
    let held =
        rtk_env::failpoints::pause(Box::leak(format!("mirror.verified.{id}").into_boxed_str()));
    peer.send(&message).await;
    tokio::time::timeout(WAIT, async {
        while !held.entered() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    held
}

async fn wire_barrier(peer: &mut common::peers::FakePeer) {
    use rtk_broker::federation::PeerMessage;
    peer.send(&PeerMessage::Locate {
        id: 769,
        space: rtk_types::SpaceId::from_bytes(random16()),
        path: vec![peer.id],
    })
    .await;
    while !matches!(
        peer.recv(WAIT).await.unwrap(),
        PeerMessage::Located { id: 769, .. }
    ) {}
}
