//! Dedicated TLS witness pins and co-signed heads survive restart (PRD §7.6; spec 05 §7.6).
#![cfg(any(unix, windows))]
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_kt::{
    CheckpointNote, Cosignature, IndependenceStatement, LogHead, NoteRole, TransparencySigningKey,
    WitnessRecord,
};
use rtk_net::{
    Destination, HttpRequest, InternalDestination, Limits, Network, NetworkPolicy, Origin,
    Protocol, SendProgress, SystemDns,
};
use rtkd_core::{
    process::ProcessRole,
    roles::{WitnessConfiguration, WitnessLogRegistration},
    supervisor::{ChildSpec, RestartPolicy, Supervisor, SupervisorPlan},
};
use std::{io::Write, sync::Arc, time::Duration};

async fn call(
    network: &Network,
    url: String,
    method: &str,
    bytes: Vec<u8>,
) -> rtk_net::HttpResponse {
    network
        .send(
            HttpRequest::new(
                method.parse().unwrap(),
                Destination::parse(&url).unwrap(),
                zeroize::Zeroizing::new(bytes),
            ),
            Limits::default(),
            SendProgress::default(),
        )
        .await
        .unwrap()
}

async fn configure(
    state: &tempfile::TempDir,
    ca: &rtk_testkit::TestCa,
) -> (WitnessConfiguration, TransparencySigningKey) {
    let public = rtkd_core::roles::witness_public_key(state.path(), "runtime-witness")
        .await
        .unwrap();
    let directory = state.path().join("witness");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let origin = format!("https://{address}");
    let certificate = ca.issue_localhost();
    let mut key = rtk_crypto::private_fs::create(directory.join("tls-key.der")).unwrap();
    key.write_all(certificate.key_der().secret_der()).unwrap();
    key.sync_all().unwrap();
    drop(key);
    let declaration = SigningKey::generate(&mut SeededRng::from_seed([51; 32]), KeyClass::Witness);
    let record = WitnessRecord {
        name: "runtime-witness".into(),
        public_key: public,
        declared_operator: "Witness test operator".into(),
        declared_infrastructure: "Witness test infrastructure".into(),
        cosigning_endpoint: format!("{origin}/witness"),
        independence: IndependenceStatement {
            controlling_entity: "Witness test operator".into(),
            administrators: vec!["Witness test admin".into()],
            hosting_account: "Witness test account".into(),
            state_backend: "Witness test database".into(),
            infrastructure: vec!["Witness test infrastructure".into()],
        },
        declaration_key: declaration.verifying_key(),
        declaration_signature: None,
    }
    .sign_declaration(&declaration)
    .unwrap();
    let log = TransparencySigningKey::from_seed("runtime-log", NoteRole::Log, &[52; 32]).unwrap();
    let configuration = WitnessConfiguration {
        record,
        initial_log: WitnessLogRegistration {
            origin: "runtime/kt".into(),
            key: log.public_key(),
        },
        listen: address,
        certificates: certificate
            .chain()
            .into_iter()
            .map(|cert| cert.as_ref().to_vec())
            .collect(),
    };
    std::fs::write(
        directory.join("configuration.rce"),
        rtk_codec::to_vec(&configuration).unwrap(),
    )
    .unwrap();
    (configuration, log)
}

fn binary() -> std::path::PathBuf {
    option_env!("CARGO_BIN_EXE_rtkd")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| rtk_testkit::bin_path("rtkd", "rtkd"))
}

#[cfg(unix)]
#[tokio::test]
async fn a_slow_witness_reports_each_half_minute_until_it_is_running() {
    let state = rtk_testkit::private_tempdir().unwrap();
    let logs = rtk_testkit::private_tempdir().unwrap();
    let (configuration, _) = configure(&state, &rtk_testkit::TestCa::new()).await;
    let mut child = tokio::process::Command::new(binary())
        .args(["witness", "--state-dir"])
        .arg(state.path())
        .env("RTK_LOG_DIRECTORY", logs.path())
        .env(
            "RTK_FAILPOINTS",
            "witness.before_configuration=sleep(63000)",
        )
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let reminders = tokio::time::timeout(Duration::from_secs(120), async {
        loop {
            assert!(
                child.try_wait().unwrap().is_none(),
                "witness exited during startup"
            );
            let rows =
                rtk_crypto::log::read(rtk_crypto::log::PRIVATE, logs.path(), Default::default())
                    .unwrap();
            if rows
                .iter()
                .any(|row| row["sentence"] == "the witness is running")
            {
                break rows
                    .iter()
                    .filter(|row| row["sentence"] == "the witness has not started yet")
                    .map(|row| row["fields"]["seconds"].as_u64().unwrap())
                    .collect::<Vec<_>>();
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .unwrap();
    let listening = tokio::net::TcpStream::connect(configuration.listen)
        .await
        .is_ok();
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(child.id().unwrap() as i32),
        nix::sys::signal::Signal::SIGTERM,
    )
    .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(30), child.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    assert!(listening);
    assert!(reminders.starts_with(&[30, 60]), "{reminders:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_witness_persists_log_pins_and_actual_cosigned_checkpoints_after_role_restart() {
    let state = rtk_testkit::private_tempdir().unwrap();
    let ca = rtk_testkit::TestCa::new();
    let (configuration, log) = configure(&state, &ca).await;
    let public = configuration.record.public_key;
    let address = configuration.listen;
    let origin = format!("https://{address}");
    let supervisor = Supervisor::start_in(
        SupervisorPlan {
            executable: binary(),
            children: vec![ChildSpec {
                role: ProcessRole::Witness,
                required: true,
            }],
        },
        RestartPolicy {
            max_restarts: 1,
            start_timeout: Duration::from_secs(30),
            ..Default::default()
        },
        Arc::new(rtk_env::SystemClock),
        state.path().to_path_buf(),
    )
    .unwrap();
    let mut role = supervisor.role(ProcessRole::Witness).unwrap();
    role.wait_running().await.unwrap();
    let mut policy = NetworkPolicy::default();
    policy
        .allowed_ports
        .insert((Protocol::Https, address.port()));
    policy.internal_destinations.push(InternalDestination {
        origin: Origin::parse(&origin).unwrap(),
        addresses: [address.ip()].into(),
    });
    let network = Network::new(
        policy,
        Arc::new(SystemDns::new().unwrap()),
        rtk_net::tls::ClientTls::new(
            rtk_net::tls::TrustRoots::Private(vec![ca.cert_der()]),
            None,
            None,
            Arc::new(rtk_env::SystemClock),
        )
        .unwrap(),
    );
    assert_eq!(
        call(
            &network,
            format!("{origin}/witness/policy"),
            "GET",
            Vec::new()
        )
        .await
        .status
        .as_u16(),
        200
    );
    let second =
        TransparencySigningKey::from_seed("runtime-second-log", NoteRole::Log, &[53; 32]).unwrap();
    let registration = WitnessLogRegistration {
        origin: "registered/kt".into(),
        key: second.public_key(),
    };
    assert_eq!(
        call(
            &network,
            format!("{origin}/witness/register"),
            "POST",
            serde_json::to_vec(&registration).unwrap()
        )
        .await
        .status
        .as_u16(),
        200
    );
    let note = CheckpointNote::sign(
        LogHead {
            origin: "runtime/kt".into(),
            size: 1,
            root: [54; 32],
        },
        &log,
    )
    .unwrap();
    let mut request = b"old 0\n\n".to_vec();
    request.extend_from_slice(note.as_bytes());
    let result = call(
        &network,
        format!("{origin}/witness/add-checkpoint"),
        "POST",
        request.clone(),
    )
    .await;
    assert_eq!(result.status.as_u16(), 200);
    let mut signed = note.as_bytes().to_vec();
    signed.extend_from_slice(&result.body);
    let signed = CheckpointNote::from_note(signed).unwrap();
    assert!(
        signed
            .signatures()
            .iter()
            .filter_map(|sig| Cosignature::from_note_signature(sig).ok())
            .any(|sig| sig.verify(signed.text(), &public))
    );
    let hash = rtk_crypto::sha256(b"runtime/kt")
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let monitoring = format!("{origin}/witness/{hash}/checkpoint");
    let before = call(&network, monitoring.clone(), "GET", Vec::new()).await;
    assert_eq!(before.status.as_u16(), 200);
    role.stop().await.unwrap();
    role.start().await.unwrap();
    let after = call(&network, monitoring, "GET", Vec::new()).await;
    assert_eq!(after.status.as_u16(), 200);
    assert_eq!(after.body.as_slice(), before.body.as_slice());
    let stale = call(
        &network,
        format!("{origin}/witness/add-checkpoint"),
        "POST",
        request,
    )
    .await;
    assert_eq!(stale.status.as_u16(), 409);
    assert_eq!(stale.body.as_slice(), b"1\n");
    // The operator stops one log while the witness runs. It says so, and signs for the others.
    let rtkd = |arguments: &[&str]| {
        std::process::Command::new(rtk_testkit::bin_path("rtkd", "rtkd"))
            .args(["witness-stop", "--state-dir"])
            .arg(state.path())
            .args(["--log-origin", "runtime/kt"])
            .args(arguments)
            .status()
            .unwrap()
            .success()
    };
    assert!(!rtkd(&["--resume"]), "nothing is stopped yet");
    assert!(!rtkd(&["--reason", " "]));
    assert!(rtkd(&["--reason", "the operator lost its key"]));
    let next = |root: u8| {
        let note = CheckpointNote::sign(
            LogHead {
                origin: "runtime/kt".into(),
                size: 1,
                root: [root; 32],
            },
            &log,
        )
        .unwrap();
        let mut request = b"old 1\n\n".to_vec();
        request.extend_from_slice(note.as_bytes());
        request
    };
    let add = format!("{origin}/witness/add-checkpoint");
    let refused = call(&network, add.clone(), "POST", next(54)).await;
    assert_eq!(refused.status.as_u16(), 403);
    assert_eq!(
        refused.body.as_slice(),
        b"witness-refused:stopped-by-operator\n"
    );
    let published = call(
        &network,
        format!("{origin}/witness/policy"),
        "GET",
        Vec::new(),
    )
    .await;
    let published: serde_json::Value = serde_json::from_slice(&published.body).unwrap();
    assert_eq!(published["stopped_logs"][0]["log_sha256"], hash);
    assert_eq!(
        published["stopped_logs"][0]["reason"],
        "the operator lost its key"
    );
    let note = CheckpointNote::sign(
        LogHead {
            origin: registration.origin.clone(),
            size: 1,
            root: [55; 32],
        },
        &second,
    )
    .unwrap();
    let mut request = b"old 0\n\n".to_vec();
    request.extend_from_slice(note.as_bytes());
    assert_eq!(
        call(
            &network,
            format!("{origin}/witness/add-checkpoint"),
            "POST",
            request
        )
        .await
        .status
        .as_u16(),
        200
    );
    let changed = WitnessLogRegistration {
        origin: registration.origin,
        key: log.public_key(),
    };
    assert_eq!(
        call(
            &network,
            format!("{origin}/witness/register"),
            "POST",
            serde_json::to_vec(&changed).unwrap()
        )
        .await
        .status
        .as_u16(),
        503
    );
    // Resuming goes on from the last head.
    assert!(rtkd(&["--resume"]));
    assert_eq!(
        call(&network, add.clone(), "POST", next(56))
            .await
            .status
            .as_u16(),
        409,
        "another head of the same size"
    );
    assert_eq!(
        call(&network, add, "POST", next(54)).await.status.as_u16(),
        200
    );
    supervisor.shutdown().await.unwrap();
}
