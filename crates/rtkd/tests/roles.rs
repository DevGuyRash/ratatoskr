#![cfg(unix)]
use rand_core::RngCore;
use rtk_env::{Clock, SystemClock};
use rtk_types::{HasOutcome, Outcome};
use rtkd_core::{
    custody::CustodianPeer,
    process::ProcessRole,
    supervisor::{RestartPolicy, RoleState, Supervisor, SupervisorPlan},
};
use std::{sync::Arc, time::Duration};

#[tokio::test]
async fn real_custodian_has_private_state_distinct_creator_credentials_and_fails_closed_on_death() {
    let directory = tempfile::tempdir().unwrap();
    let supervisor = Supervisor::start_in(
        SupervisorPlan::user(env!("CARGO_BIN_EXE_rtkd")),
        RestartPolicy {
            max_restarts: 0,
            start_timeout: Duration::from_secs(180),
            ..Default::default()
        },
        Arc::new(SystemClock),
        directory.path().to_path_buf(),
    )
    .unwrap();
    let mut handle = supervisor.role(ProcessRole::Custodian).unwrap();
    let running = handle.wait_running().await.unwrap();
    let RoleState::Running { pid, .. } = running else {
        panic!("custodian did not run")
    };
    assert_ne!(pid, std::process::id());
    let peer = CustodianPeer(handle.clone());
    let info = peer.describe().await.unwrap();
    assert_eq!(
        info.conformance.statement.earned,
        rtk_types::CustodianClass::Sc3
    );
    assert!(!info.conformance.statement.attested);
    info.conformance
        .verify(&info.identity.statement_key)
        .unwrap();
    let principal = rtk_types::PrincipalId::from_bytes([17; 16]);
    let creator = peer.creator(principal).await.unwrap();
    let other = peer.creator(principal).await.unwrap();
    assert_ne!(creator.socket(), other.socket());
    assert_ne!(creator.token().as_bytes(), other.token().as_bytes());
    assert!(
        rtk_ipc::connect_unix(creator.socket(), other.token())
            .await
            .is_err()
    );
    // A creator credential must never authenticate to the adjacent gate socket.
    assert!(
        rtk_ipc::connect_unix(
            creator.socket().with_file_name("gate.sock"),
            creator.token()
        )
        .await
        .is_err()
    );
    let (context, request, canary) = imported(principal, info.identity.custodian_key);
    let answer = rtk_custodian::serve::put_secret(
        creator.socket(),
        creator.token(),
        context,
        request,
        zeroize::Zeroizing::new(canary.clone()),
    )
    .await
    .unwrap();
    assert!(
        matches!(
            answer,
            rtk_custodian::protocol::IngestAnswer::PendingActivation { .. }
        ),
        "first import must await the independent activation ceremony"
    );
    // No canary bytes are persisted unsealed in the custodian's SQLite/WAL or key files.
    for entry in std::fs::read_dir(directory.path().join("custodian")).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            let bytes = std::fs::read(entry.path()).unwrap();
            assert!(!bytes.windows(canary.len()).any(|window| window == canary));
        }
    }
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(pid as i32),
        nix::sys::signal::Signal::SIGKILL,
    )
    .unwrap();
    let lost = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if handle.check().is_err() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(lost.is_ok());
    assert_eq!(
        peer.describe().await.unwrap_err().outcome(),
        Outcome::TargetUnavailable
    );
    supervisor.shutdown().await.unwrap();
    assert!(!creator.socket().exists());
}

fn imported(
    principal: rtk_types::PrincipalId,
    key: rtk_crypto::X25519Public,
) -> (
    rtk_custodian::protocol::CreatorContext,
    rtk_proto::IngestRequest,
    Vec<u8>,
) {
    use rtk_secrets::{
        budget::{BudgetMode, BudgetPolicy, Rate},
        custody::CapabilityEvidence,
        ledger::Charge,
        policy::{
            Acknowledgments, ContainedForm, Destination, PolicyCredential, Recipient, Reveal,
            UseClause, UseForm, UsePolicy,
        },
    };
    use rtk_types::*;
    let now = SystemClock.now();
    let mut entropy = zeroize::Zeroizing::new([0; 32]);
    rand_core::OsRng.fill_bytes(&mut *entropy);
    let issuer = rtk_policy::CapabilityIssuer::from_bytes(&entropy);
    let holder =
        rtk_crypto::SigningKey::generate(&mut rand_core::OsRng, rtk_crypto::KeyClass::Session);
    let mut canary = vec![0; 64];
    rand_core::OsRng.fill_bytes(&mut canary);
    let mut id = [0; 16];
    rand_core::OsRng.fill_bytes(&mut id);
    let policy = UsePolicy {
        handle: SecretHandleId::from_bytes(id),
        lineage: LineageId::from_bytes(id),
        creator: principal,
        generation: Generation(1),
        evidence: CapabilityEvidence {
            kind: SecretKind::Opaque,
            recognized_kind: None,
            policy_decrypts: false,
            policy_mints: false,
            destination_mints: false,
            issuer_scope_mints: false,
            creator_declares_minting: false,
            production: false,
        },
        recipients: vec![Recipient {
            principal,
            agent: false,
            custodian: rtk_secrets::CustodianId::from(key),
        }],
        uses: vec![UseClause {
            name: "http-header".into(),
            form: UseForm::Contained {
                form: ContainedForm::HttpHeader,
                position: "authorization".into(),
                method: Some("GET".into()),
                path_prefix: Some("/resource".into()),
            },
            destination: Destination::Origin {
                origin: "https://example.org".into(),
                identity_pin: [3; 32],
            },
            class: UseClass::Mediated(MraClass::Mra4),
            parameters: Default::default(),
            effect: EffectClass::E1,
            charged: false,
            response_alphabet: Charge::bits(1).unwrap(),
            rate: Some(Rate {
                count: 1,
                per: DurationMs::from_mins(1),
            }),
            twin: None,
        }],
        relay: None,
        depth: 0,
        budget: BudgetPolicy {
            carry: None,
            mode: BudgetMode::None,
            count: None,
            slices: Vec::new(),
        },
        expires: now.saturating_add(DurationMs::from_hours(1)),
        reveal: Reveal::Never,
        acknowledgments: Acknowledgments {
            reviewed_not_tested: true,
            ..Default::default()
        },
        high_value: false,
        require_charged: false,
        require_attested: false,
        revocation_freshness: defaults::REVOCATION_FEED_FRESHNESS,
    };
    let credential = PolicyCredential::mint(
        policy.clone(),
        &issuer,
        holder.verifying_key().to_bytes(),
        now,
        policy.expires,
        &mut rand_core::OsRng,
    )
    .unwrap();
    let policy = rtk_custodian::PolicyBundle {
        policy,
        root: None,
        relays: Vec::new(),
        token: credential.token().to_bytes(),
        grant: None,
    }
    .encode()
    .unwrap();
    let context = rtk_custodian::protocol::CreatorContext {
        principal,
        root: issuer.root().unwrap(),
        source: rtk_custodian::protocol::ValueSource::Stdin,
        unconfined_same_user_agent: true,
    };
    let request = rtk_proto::IngestRequest {
        space: SpaceId::from_bytes([18; 16]),
        display_name: "test import".into(),
        kind: SecretKind::Opaque,
        origin: rtk_proto::IngestOrigin::Import,
        declared_entropy_bits: Some(128),
        policy,
        recipients: vec![rtk_proto::CustodianRecipient {
            principal,
            device: DeviceId::from_bytes([19; 16]),
            custodian_key: key,
        }],
        value_len: canary.len() as u64,
    };
    (context, request, canary)
}

#[tokio::test]
async fn run_serves_typed_http_with_a_real_custodian_and_sigterm_reaps_it() {
    use tokio::io::AsyncWriteExt;
    let directory = tempfile::tempdir().unwrap();
    let mut seed = zeroize::Zeroizing::new([0; 32]);
    rand_core::OsRng.fill_bytes(&mut *seed);
    let (_, token) = rtkd_core::api::bootstrap_token(seed.clone()).unwrap();
    let mut daemon = tokio::process::Command::new(env!("CARGO_BIN_EXE_rtkd"))
        .args(["run", "--state-dir"])
        .arg(directory.path())
        .arg("--token-stdin")
        .env_clear()
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    daemon
        .stdin
        .take()
        .unwrap()
        .write_all(&*seed)
        .await
        .unwrap();
    let pid = daemon.id().unwrap();
    let socket = directory.path().join("api/rtkd.sock");
    let mut client = rtk_api::LocalClient::new(&socket, nix::unistd::geteuid().as_raw());
    client.set_token(token.authorization_header());
    tokio::time::timeout(Duration::from_secs(180), async {
        loop {
            assert!(
                daemon.try_wait().unwrap().is_none(),
                "daemon exited during startup"
            );
            if let Ok(answer) = client
                .call::<rtk_api::ops::DaemonStatus>(&rtk_api::dto::Empty {}, Duration::from_secs(5))
                .await
            {
                let rtk_api::dto::Reply::Completed { result } = answer.reply else {
                    panic!("status refused")
                };
                assert!(
                    result
                        .running
                        .contains(&rtk_api::dto::DaemonRole::Custodian)
                );
                assert_eq!(result.classes.custodian, rtk_types::CustodianClass::Sc3);
                assert_eq!(result.classes.construction_id.as_deref(), Some("none"));
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let initial = client
        .call::<rtk_api::ops::ConfigGet>(&rtk_api::dto::Empty {}, Duration::from_secs(5))
        .await
        .unwrap();
    let rtk_api::dto::Reply::Completed { result: initial } = initial.reply else {
        panic!("configuration read")
    };
    assert!(!initial.restart_required);
    let document = rtk_api::dto::ConfigDocument {
        toml: "[loopback]\nallowed_origins = [\"https://frontend.example\"]\n".into(),
    };
    let changed = client
        .call::<rtk_api::ops::ConfigSet>(&document, Duration::from_secs(5))
        .await
        .unwrap();
    let rtk_api::dto::Reply::Completed { result: changed } = changed.reply else {
        panic!("configuration write")
    };
    assert!(changed.restart_required);
    let read = client
        .call::<rtk_api::ops::ConfigGet>(&rtk_api::dto::Empty {}, Duration::from_secs(5))
        .await
        .unwrap();
    let rtk_api::dto::Reply::Completed { result: read } = read.reply else {
        panic!("configuration read after replace")
    };
    assert_eq!(changed, read);
    let persisted =
        rtkd_core::config::DaemonConfig::load(directory.path().join("daemon.toml")).unwrap();
    assert_eq!(persisted.to_toml().unwrap(), changed.toml);
    for invalid in [
        "credential_value = \"forbidden\"".to_owned(),
        format!(
            "broker_endpoint = \"https://example.org/{}{}\"",
            ["gh", "p_"].concat(),
            "a".repeat(32)
        ),
    ] {
        let refused = client
            .call::<rtk_api::ops::ConfigSet>(
                &rtk_api::dto::ConfigDocument { toml: invalid },
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert!(matches!(
            refused.reply.outcome(),
            Some(Outcome::Malformed | Outcome::PolicyDenied)
        ));
        assert_eq!(
            rtkd_core::config::DaemonConfig::load(directory.path().join("daemon.toml"))
                .unwrap()
                .to_toml()
                .unwrap(),
            changed.toml
        );
    }
    let answer = client
        .call::<rtk_api::ops::Pair>(&Default::default(), Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(answer.reply.outcome(), Some(&Outcome::CapabilityAbsent));
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(pid as i32),
        nix::sys::signal::Signal::SIGTERM,
    )
    .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(30), daemon.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    assert!(
        !socket.exists(),
        "SIGTERM must close and remove the local API socket"
    );
}
