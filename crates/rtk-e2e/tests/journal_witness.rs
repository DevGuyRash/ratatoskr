//! Actual witness roles, periodic publication and retained-head restore (PRD §7.6, §19).
#![cfg(unix)]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
use common::*;
use rtk_kt::{IndependenceStatement, WitnessPolicy, WitnessRecord};
use rtkd_core::{
    process::ProcessRole,
    roles::{WitnessConfiguration, WitnessLogRegistration},
    supervisor::{ChildSpec, RestartPolicy, Supervisor, SupervisorPlan},
};
use std::{io::Write, sync::Arc, time::Duration};

async fn witness(
    binary: &std::path::Path,
    seed: u8,
    initial: WitnessLogRegistration,
    ca: &rtk_testkit::TestCa,
) -> (
    tempfile::TempDir,
    Supervisor,
    WitnessRecord,
    std::net::SocketAddr,
) {
    let state = tempfile::tempdir().unwrap();
    let name = format!("external-witness-{seed}");
    let public = rtkd_core::roles::witness_public_key(state.path(), &name)
        .await
        .unwrap();
    let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    drop(socket);
    let declaration = rtk_crypto::SigningKey::generate(
        &mut rtk_crypto::SeededRng::from_seed([seed; 32]),
        rtk_crypto::KeyClass::Witness,
    );
    let record = WitnessRecord {
        name,
        public_key: public,
        declared_operator: format!("operator-{seed}"),
        declared_infrastructure: format!("infra-{seed}"),
        cosigning_endpoint: format!("https://{address}/witness"),
        independence: IndependenceStatement {
            controlling_entity: format!("operator-{seed}"),
            administrators: vec![format!("admin-{seed}")],
            hosting_account: format!("account-{seed}"),
            state_backend: format!("state-{seed}"),
            infrastructure: vec![format!("infra-{seed}")],
        },
        declaration_key: declaration.verifying_key(),
        declaration_signature: None,
    }
    .sign_declaration(&declaration)
    .unwrap();
    let certificate = ca.issue_localhost();
    let directory = state.path().join("witness");
    use std::os::unix::fs::OpenOptionsExt;
    let mut key = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(directory.join("tls-key.der"))
        .unwrap();
    key.write_all(certificate.key_der().secret_der()).unwrap();
    key.sync_all().unwrap();
    drop(key);
    std::fs::write(
        directory.join("configuration.rce"),
        rtk_codec::to_vec(&WitnessConfiguration {
            record: record.clone(),
            initial_log: initial,
            listen: address,
            certificates: certificate
                .chain()
                .into_iter()
                .map(|c| c.as_ref().to_vec())
                .collect(),
        })
        .unwrap(),
    )
    .unwrap();
    let supervisor = Supervisor::start_in(
        SupervisorPlan {
            executable: binary.to_owned(),
            children: vec![ChildSpec {
                role: ProcessRole::Witness,
                required: true,
            }],
        },
        RestartPolicy {
            start_timeout: Duration::from_secs(60),
            ..Default::default()
        },
        Arc::new(rtk_env::SystemClock),
        state.path().to_owned(),
    )
    .unwrap();
    supervisor
        .role(ProcessRole::Witness)
        .unwrap()
        .wait_running()
        .await
        .unwrap();
    (state, supervisor, record, address)
}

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
    let broker = env.start(start()).await;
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
    let before = leaves();
    let unchanged = std::fs::read(&configuration.retained_heads).unwrap();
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
    }
    broker.stop().await;
    let restarted = env.start(start()).await;
    assert_eq!(restarted.mode, rtk_broker::ServingMode::Serving);
    restarted.stop().await;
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
    for (origin, position, leaf) in rows {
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
    let migrated = env.start(start()).await;
    migrated.running.checkpoint_journals().await.unwrap();
    migrated.stop().await;
    assert!(log_path.exists());
    assert_eq!(leaves(), before);
    let retained = std::fs::read(&configuration.retained_heads).unwrap();
    let audit_anchor =
        std::fs::read(configuration.retained_heads.with_extension("audit.rce")).unwrap();
    let audit_path = env.path("state/audit.db");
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
    let snapshot = witnessed(&[entry.head()], &log_key(7));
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
    peer.send(&PeerMessage::JournalHeads(Box::new(snapshot.clone())))
        .await;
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
        &[rtk_kt::encode_journal_head(&entry.head()).unwrap()],
        &log_key(7),
    );
    switched.authority[0].checkpoint = alternate.note;
    switched.authority[0].inclusion_proof = alternate.proofs[0].clone();
    let mut substituted = snapshot.clone();
    substituted.authority[0].journal_head.hash = rtk_proto::EntryHash([195; 32]);
    let mut regressed = witnessed(&[rtk_proto::JournalHead::genesis(scope)], &log_key(7));
    regressed.policy = snapshot.policy.clone();
    for rejected in [regressed, switched, substituted] {
        let mut peer = FakePeer::connect(&site, &ca, &certificate, key.clone(), None).await;
        wait_peered(&receiver, peer.id).await;
        peer.send(&PeerMessage::JournalHeads(Box::new(rejected)))
            .await;
        tokio::time::timeout(WAIT, async {
            while receiver.running.peered(peer.id) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("an invalid mirror closes the authenticated peer link");
        assert_eq!(
            std::fs::read(&path).unwrap(),
            retained,
            "rejection must preserve the independently retained head"
        );
    }
    receiver.stop().await;
}

