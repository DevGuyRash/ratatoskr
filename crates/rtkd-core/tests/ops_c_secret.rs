#![cfg(unix)]
//! Metadata reads cross the local HTTP API and the real custodian child. The populated-state
//! fixture uses the custodian's public generate/accept API before starting the daemon; it never
//! invents a database row or sends a value to the endpoint (PRD §7.11, §21.1).

#[cfg(target_os = "linux")]
#[path = "support/link_holder.rs"]
#[allow(dead_code)] // Only a drop box is read here.
mod link_holder;

use rand_core::{OsRng, RngCore};
use rtk_api::{LocalClient, dto::*, ops};
use rtk_crypto::{ComputePool, FileKeyStore, KeyClass, MachineId, MachineKey, SigningKey, Unlock};
use rtk_custodian::{
    CellBackend, ConformanceInput, Custodian, CustodianConfig, PolicyBundle, StoreConfig,
    protocol::{AcceptFacts, CreatorContext, GenerateSpec, IngestAnswer, ValueSource},
};
use rtk_env::{Clock, SystemClock};
use rtk_secrets::{
    budget::{BudgetMode, BudgetPolicy, Rate},
    custody::{CapabilityEvidence, Conformance},
    ledger::Charge,
    policy::{
        Acknowledgments, ContainedForm, Destination, PolicyCredential, Recipient, Reveal,
        UseClause, UseForm, UsePolicy,
    },
};
use rtk_types::*;
use std::{
    num::NonZeroUsize,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, OnceLock},
    time::Duration,
};

const DEADLINE: Duration = Duration::from_secs(30);

async fn daemon_binary() -> PathBuf {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    tokio::task::spawn_blocking(|| {
        BINARY
            .get_or_init(|| {
                // rtkd-core is a library package, so Cargo does not provide CARGO_BIN_EXE_rtkd.
                // Build the real binary from this checkout rather than relying on a stale PATH.
                let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
                let output = Command::new(env!("CARGO"))
                    .args([
                        "build",
                        "-p",
                        "rtkd",
                        "--bin",
                        "rtkd",
                        "--message-format=json",
                    ])
                    .current_dir(manifest)
                    .output()
                    .unwrap();
                assert!(
                    output.status.success(),
                    "rtkd build: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                String::from_utf8(output.stdout)
                    .unwrap()
                    .lines()
                    .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
                    .find_map(|artifact| {
                        (artifact["reason"] == "compiler-artifact"
                            && artifact["target"]["name"] == "rtkd")
                            .then(|| artifact["executable"].as_str().map(PathBuf::from))
                            .flatten()
                    })
                    .expect("Cargo reported the rtkd executable")
            })
            .clone()
    })
    .await
    .unwrap()
}

/// `rtkd bridge` for the Slack bridge of `state`, by the configuration beside it.
async fn bridge_command(state: &Path) -> Command {
    let mut command = Command::new(daemon_binary().await);
    command
        .args(["bridge", "slack", "--state-dir"])
        .arg(state)
        .arg("--config")
        .arg(state.join("bridge.toml"));
    command
}
/// What a daemon that must not start says.
async fn refused_start(mut command: Command) -> String {
    command
        .arg("--token-stdin")
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = tokio::process::Command::from(command)
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut seed = zeroize::Zeroizing::new([0; 32]);
    OsRng.fill_bytes(&mut *seed);
    // It may be gone before it reads this.
    let _ = tokio::io::AsyncWriteExt::write_all(&mut child.stdin.take().unwrap(), &*seed).await;
    let output = tokio::time::timeout(Duration::from_secs(180), child.wait_with_output())
        .await
        .expect("the daemon ends")
        .unwrap();
    assert!(!output.status.success());
    String::from_utf8(output.stderr).unwrap()
}

/// Run `named`, a command for the Slack bridge of `state`, in a shell, until that daemon listens.
async fn starts_as_written(state: &Path, named: &str) {
    use nix::sys::signal::{Signal, killpg};
    let program = daemon_binary().await;
    let config = state.join("bridge.toml");
    let line = named
        .replace("rtkd bridge", &format!("{} bridge", program.display()))
        .replace("PLATFORM", "slack")
        .replace("DIRECTORY", state.to_str().unwrap())
        .replace("FILE", config.to_str().unwrap());
    let mut shell = tokio::process::Command::new("sh")
        .args(["-c", &line])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .process_group(0)
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let group = nix::unistd::Pid::from_raw(shell.id().unwrap().cast_signed());
    let socket = state.join("api/rtkd.sock");
    tokio::time::timeout(Duration::from_secs(180), async {
        while tokio::net::UnixStream::connect(&socket).await.is_err() {
            assert_eq!(shell.try_wait().unwrap(), None, "{line}");
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("the bridge listens");
    killpg(group, Signal::SIGTERM).unwrap();
    shell.wait().await.unwrap();
    // The shell may be gone before its bridge is.
    while killpg(group, None).is_ok() {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

struct Daemon {
    child: Child,
    owner: rtk_ipc::BearerToken,
    client: LocalClient,
}

impl Daemon {
    async fn start(state: &Path) -> Self {
        Self::start_binary(state, &daemon_binary().await).await
    }
    async fn start_binary(state: &Path, binary: &Path) -> Self {
        Self::start_expecting(state, binary, true).await
    }
    /// Start the daemon, expecting a custodian of its own to run, or none (a remote one).
    async fn start_expecting(state: &Path, binary: &Path, local_custodian: bool) -> Self {
        let mut command = Command::new(binary);
        command.args(["run", "--state-dir"]).arg(state);
        Self::spawn(state, command, local_custodian).await
    }
    /// The daemon of a person, who founds an installation in `state`.
    #[cfg(target_os = "linux")]
    async fn start_person(state: &Path) -> Self {
        let mut command = Command::new(daemon_binary().await);
        command.args(["run", "--person", "--state-dir"]).arg(state);
        Self::spawn(state, command, true).await
    }
    /// The Slack bridge of `state`, whose operator provisioned it with `credential`.
    async fn start_bridge(
        state: &Path,
        space: SpaceId,
        creator: PrincipalId,
        credential: SecretHandleId,
    ) -> Self {
        std::fs::write(
            state.join("bridge.toml"),
            format!(
                "operator = \"Acme Bridges\"\nspaces = [{{ id = \"{space}\", creator = \"{creator}\" }}]\nworkspace = \"team\"\ntarget = \"channel\"\ncredential = \"{credential}\"\n"
            ),
        )
        .unwrap();
        Self::spawn(state, bridge_command(state).await, true).await
    }
    async fn spawn(state: &Path, mut command: Command, local_custodian: bool) -> Self {
        use std::io::Write;
        let mut seed = zeroize::Zeroizing::new([0; 32]);
        OsRng.fill_bytes(&mut *seed);
        let (_, token) = rtkd_core::api::bootstrap_token(seed.clone()).unwrap();
        let mut child = command
            .arg("--token-stdin")
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&*seed).unwrap();
        let mut client =
            LocalClient::new(state.join("api/rtkd.sock"), nix::unistd::geteuid().as_raw());
        client.set_token(token.authorization_header());
        let mut daemon = Self {
            child,
            client,
            owner: token.authorization_header(),
        };
        tokio::time::timeout(Duration::from_secs(180), async {
            loop {
                if daemon.child.try_wait().unwrap().is_some() {
                    use std::io::Read;
                    let mut diagnostics = String::new();
                    daemon
                        .child
                        .stderr
                        .take()
                        .unwrap()
                        .read_to_string(&mut diagnostics)
                        .unwrap();
                    panic!("rtkd exited before readiness: {diagnostics}");
                }
                if let Ok(response) = daemon
                    .client
                    .call::<ops::DaemonStatus>(&Empty {}, Duration::from_secs(5))
                    .await
                {
                    let Reply::Completed { result } = response.reply else {
                        panic!("daemon status was refused");
                    };
                    assert_eq!(
                        result.running.contains(&DaemonRole::Custodian),
                        local_custodian
                    );
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("bounded daemon readiness");
        daemon
    }

    async fn stop(mut self) {
        nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(self.child.id().try_into().unwrap()),
            nix::sys::signal::Signal::SIGTERM,
        )
        .unwrap();
        let status = tokio::time::timeout(DEADLINE, async {
            loop {
                if let Some(status) = self.child.try_wait().unwrap() {
                    return status;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("daemon reaps its custodian before exiting");
        assert!(status.success());
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        // Panic cleanup also reaps the parent. Its managed children have parent-death handling.
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

/// Seed an existing handle through the custodian, using explicit fixture conformance. The
/// subsequent production child independently renders its public metadata after reopening it.
async fn existing_handle(state: &Path, authorized: bool) -> (SecretHandleId, Timestamp, SpaceId) {
    let endpoint = rtkd_core::endpoint::EndpointRuntime::open(state)
        .await
        .unwrap();
    let principal = if authorized {
        endpoint.principal()
    } else {
        PrincipalId::from_bytes([119; 16])
    };
    let device = endpoint.device();
    drop(endpoint);
    let space = SpaceId::from_bytes([18; 16]);
    let (handle, expires) = seed(state, principal, device, space).await;
    (handle, expires, space)
}

/// A generated handle for `principal`'s custodian in `space`, created while no daemon runs.
async fn seed(
    state: &Path,
    principal: PrincipalId,
    device: DeviceId,
    space: SpaceId,
) -> (SecretHandleId, Timestamp) {
    let directory = state.join("custodian");
    rtk_ipc::ensure_secure_socket_dir(&directory).unwrap();
    let machine = MachineId::detect().unwrap();
    let machine_key = MachineKey::load_or_create(&directory.join("machine.key")).unwrap();
    let file = directory.join("keys.rce");
    let keys = if file.exists() {
        FileKeyStore::open(&file, Unlock::MachineKey(&machine_key), &machine)
    } else {
        FileKeyStore::create(
            &file,
            Unlock::MachineKey(&machine_key),
            Default::default(),
            &machine,
        )
    }
    .unwrap();
    let now = SystemClock.now();
    let custodian = Custodian::open(CustodianConfig {
        deployment_keys: None,
        verifier: None,
        store: StoreConfig::Sqlite(directory.join("custodian.db")),
        key_store: Arc::new(keys),
        clock: Arc::new(SystemClock),
        network: None,
        compute: Arc::new(
            ComputePool::new(NonZeroUsize::MIN, NonZeroUsize::new(16).unwrap()).unwrap(),
        ),
        conformance: ConformanceInput {
            issued_at: now,
            facts: Conformance {
                claimed: CustodianClass::Sc2,
                signed_build_statement: true,
                kt_digest_bound: true,
                every_construction_listed: true,
                reproducible_harness_pass: true,
                pinned_vendor_attestation: false,
                key_build_binding: false,
                attested_until: None,
            },
            build_digest: [7; 32],
            constructions: vec!["test fixture: separate custodian service user".into()],
        },
        cells: CellBackend::Unavailable,
        rng: Box::new(OsRng),
        bounds: Default::default(),
        designations: Default::default(),
        reviewed_adapters: Default::default(),
    })
    .await
    .unwrap();
    let key = custodian.identity().custodian_key;
    let mut entropy = zeroize::Zeroizing::new([0; 32]);
    OsRng.fill_bytes(&mut *entropy);
    let issuer = rtk_policy::CapabilityIssuer::from_bytes(&entropy);
    let holder = SigningKey::generate(&mut OsRng, KeyClass::Session);
    let mut id = [0; 16];
    OsRng.fill_bytes(&mut id);
    let handle = SecretHandleId::from_bytes(id);
    let expires = now.saturating_add(DurationMs::from_hours(1));
    let policy = UsePolicy {
        handle,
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
            device: None,
            principal,
            agent: false,
            custodian: key.into(),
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
            grown: None,
            mode: BudgetMode::None,
            count: None,
            slices: Vec::new(),
        },
        expires,
        reveal: Reveal::Never,
        acknowledgments: Acknowledgments {
            reviewed_not_tested: true,
            ..Default::default()
        },
        high_value: false,
        require_charged: false,
        require_attested: false,
        q_l: None,
        carry_key: None,
        leak_holders: None,
        revocation_freshness: defaults::REVOCATION_FEED_FRESHNESS,
    };
    let credential = PolicyCredential::mint(
        policy.clone(),
        &issuer,
        holder.verifying_key().to_bytes(),
        now,
        expires,
        &mut OsRng,
    )
    .unwrap();
    let policy = PolicyBundle {
        pair: None,
        policy,
        root: None,
        relays: Vec::new(),
        token: credential.token().to_bytes(),
        grant: None,
        activation: None,
        grants: Vec::new(),
    }
    .encode()
    .unwrap();
    let creator = CreatorContext {
        principal,
        root: issuer.root().unwrap(),
        source: ValueSource::Stdin,
        unconfined_same_user_agent: false,
    };
    let answer = custodian
        .generate(
            &creator,
            rtk_proto::IngestRequest {
                space,
                display_name: "metadata-only fixture".into(),
                kind: SecretKind::Opaque,
                origin: rtk_proto::IngestOrigin::Generate,
                declared_entropy_bits: None,
                policy,
                recipients: vec![rtk_proto::CustodianRecipient {
                    principal,
                    device,
                    custodian_key: key,
                }],
                value_len: 0,
            },
            GenerateSpec::Token { bytes: 32 },
        )
        .await;
    let IngestAnswer::Sealed {
        payload, public, ..
    } = answer
    else {
        panic!("custodian generation refused: {answer:?}");
    };
    assert!(public.is_none(), "a generated token has no public value");
    custodian
        .accept(
            payload,
            AcceptFacts {
                repair: None,
                standing: None,
                creator_root: creator.root,
                space,
                sequencer: None,
                origin: rtk_proto::IngestOrigin::Generate,
                relay_signers: Vec::new(),
                activation: None,
                recipient_root: None,
                held_before: false,
            },
        )
        .await
        .unwrap();
    (handle, expires)
}

#[tokio::test]
async fn secret_get_reads_current_custodian_metadata_after_restart() {
    let state = tempfile::tempdir().unwrap();
    let (handle, expiry, _) = existing_handle(state.path(), true).await;
    let daemon = Daemon::start(state.path()).await;
    let response = daemon
        .client
        .call::<ops::SecretGet>(&SecretRequest { handle }, DEADLINE)
        .await
        .unwrap();
    let Reply::Completed { result } = response.reply else {
        panic!("metadata read refused: {:?}", response.reply);
    };
    let serialized = serde_json::to_value(&result).unwrap();
    assert_eq!(serialized.as_object().unwrap().len(), 1);
    let actual = result.handle.decode().unwrap();
    assert_eq!(actual.id(), handle);
    assert_eq!(actual.display_name(), "metadata-only fixture");
    let bound = |label: &str| {
        label.contains("72 hours") && label.contains("until expiry") && label.contains("slow clock")
    };
    assert_eq!(actual.labels().iter().filter(|l| bound(l)).count(), 1);
    assert_eq!(actual.kind(), SecretKind::Opaque);
    assert_eq!(actual.expiry(), expiry);
    assert_eq!(actual.uses().len(), 1);
    assert_eq!(actual.uses()[0].name, "http-header");
    assert_eq!(actual.uses()[0].class, UseClass::Mediated(MraClass::Mra4));
    assert_eq!(actual.budget_remaining(), None);
    assert!(
        actual
            .labels()
            .iter()
            .any(|label| label.starts_with("creation path generate;"))
    );
    let explanation = daemon
        .client
        .call::<ops::Explain>(
            &ExplainRequest {
                target: ExplainTarget::Secret(handle),
                diagram: true,
            },
            DEADLINE,
        )
        .await
        .unwrap();
    let Reply::Completed {
        result: explanation,
    } = explanation.reply
    else {
        panic!("secret explanation must return authorized metadata");
    };
    let trace = explanation.secret.as_ref().unwrap();
    assert_eq!(trace.handle.decode().unwrap().id(), handle);
    assert!(
        trace
            .handle
            .decode()
            .unwrap()
            .labels()
            .iter()
            .any(|l| bound(l))
    );
    assert_eq!(trace.mode, SecretMode::Contained);
    assert_eq!(trace.budget_mode, SecretBudgetMode::None);
    assert_eq!(trace.spending, 0);
    assert_eq!(trace.creation_path, rtk_proto::IngestOrigin::Generate);
    assert!(trace.uses.is_empty());
    assert!(explanation.detail.as_ref().unwrap()["observed"]["policy"].is_object());
    assert!(explanation.mermaid.is_some());
    // PRD §20: the same handle, as the answer to "Can my agent read this secret?".
    let answer = daemon
        .client
        .call::<ops::SecurityAnswer>(&SecurityQuestion::Secret { handle }, DEADLINE)
        .await
        .unwrap();
    let Reply::Completed { result: answer } = answer.reply else {
        panic!("the handle panel: {answer:?}")
    };
    assert!(
        answer
            .text()
            .contains("never given to your agent, but not secret from it if it tries"),
        "{answer:?}"
    );
    assert!(bound(answer.text()));
    let rtk_labels::TypedAnswer::Secret(panel) = answer.answer() else {
        panic!("UX-8")
    };
    assert_eq!(panel.handle, handle);
    assert_eq!(panel.uses.len(), 1);
    assert_eq!(panel.uses[0].class, UseClass::Mediated(MraClass::Mra4));
    assert!(
        answer
            .text()
            .contains(r#"Use "http-header" (MRA-4), enforcement X1"#)
    );
    assert!(panel.use_ledger.is_empty() && !panel.revoked);
    assert!(!panel.echoed);
    assert_eq!(panel.ledger_next, None);
    assert!(answer.text().contains("S2Contained"));
    assert!(answer.text().contains("lifetime cap"));
    let up = daemon
        .client
        .call::<ops::Up>(
            &UpRequest {
                broker: None,
                display_name: None,
            },
            DEADLINE,
        )
        .await
        .unwrap();
    let Reply::Completed { result: up } = up.reply else {
        panic!("{up:?}")
    };
    let preview = daemon
        .client
        .call::<ops::Preflight>(
            &PreflightRequest {
                action: PreflightAction::SecretUse(SecretUseRequest {
                    space: up.solo.space,
                    request: RequestId::from_bytes([97; 16]),
                    handle,
                    use_name: "http-header".into(),
                    args: serde_json::json!({}),
                    deadline: expiry,
                }),
                cached_only: true,
            },
            DEADLINE,
        )
        .await
        .unwrap();
    let Reply::Completed { result: preview } = preview.reply else {
        panic!("secret-use preflight: {:?}", preview.reply)
    };
    assert!(preview.advisory && preview.cached_only);
    assert_eq!(preview.secrets.len(), 1);
    assert_eq!(
        serde_json::to_value(preview.secrets[0].principal).unwrap(),
        explanation.detail.as_ref().unwrap()["observed"]["policy"]["creator"]
    );
    assert_eq!(preview.secrets[0].mode, SecretMode::Contained);
    assert!(preview.secrets[0].reveal_equivalent);
    assert_eq!(
        preview.secrets[0].use_class,
        Some(UseClass::Mediated(MraClass::Mra4))
    );
    assert_eq!(
        preview.secrets[0].outcome,
        Some(Outcome::UnsupportedForRecipient)
    );
    assert!(
        preview
            .unknown
            .iter()
            .any(|item| item.contains("reservation"))
    );
    daemon.stop().await;
    assert!(!state.path().join("api/rtkd.sock").exists());
}

#[tokio::test]
async fn secret_get_preserves_not_found_from_the_real_custodian() {
    let state = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(state.path()).await;
    let response = daemon
        .client
        .call::<ops::SecretGet>(
            &SecretRequest {
                handle: SecretHandleId::from_bytes([42; 16]),
            },
            DEADLINE,
        )
        .await
        .unwrap();
    assert!(matches!(
        response.reply,
        Reply::Reported {
            outcome: Outcome::NotFound,
            result: None,
            proposal_id: None,
            ..
        }
    ));
    daemon.stop().await;
}

#[tokio::test]
async fn secret_list_uses_the_authenticated_principal_inventory() {
    let state = tempfile::tempdir().unwrap();
    let (handle, _, _) = existing_handle(state.path(), true).await;
    let daemon = Daemon::start(state.path()).await;
    let response = daemon
        .client
        .call::<ops::SecretList>(
            &PageRequest {
                space: None,
                cursor: None,
                limit: 10,
            },
            DEADLINE,
        )
        .await
        .unwrap();
    let Reply::Completed { result } = response.reply else {
        panic!("inventory refused: {:?}", response.reply);
    };
    assert_eq!(result.items.len(), 1);
    assert_eq!(result.items[0].handle.decode().unwrap().id(), handle);
    daemon.stop().await;
}

/// `secret.list` returns the authenticated principal's handles only, and only those of the
/// requested space when one is named.
#[tokio::test]
async fn secret_list_filters_by_recipient_principal_and_space() {
    let state = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(state.path()).await;
    let up = up(&daemon).await;
    daemon.stop().await;
    let endpoint = rtkd_core::endpoint::EndpointRuntime::open(state.path())
        .await
        .unwrap();
    let device = endpoint.device();
    drop(endpoint);
    let (own, _) = seed(state.path(), up.principal, device, up.solo.space).await;
    let (elsewhere, _) = seed(
        state.path(),
        up.principal,
        device,
        SpaceId::from_bytes([18; 16]),
    )
    .await;
    let (_, _) = seed(
        state.path(),
        PrincipalId::from_bytes([61; 16]),
        DeviceId::from_bytes([62; 16]),
        up.solo.space,
    )
    .await;
    let daemon = Daemon::start(state.path()).await;
    let list = |space| {
        let client = &daemon.client;
        async move {
            let Reply::Completed { result } = client
                .call::<ops::SecretList>(
                    &PageRequest {
                        space,
                        cursor: None,
                        limit: 10,
                    },
                    DEADLINE,
                )
                .await
                .unwrap()
                .reply
            else {
                panic!("inventory refused");
            };
            let mut handles: Vec<_> = result
                .items
                .iter()
                .map(|item| item.handle.decode().unwrap().id())
                .collect();
            handles.sort();
            handles
        }
    };
    let mut expected = vec![own, elsewhere];
    expected.sort();
    assert_eq!(
        list(None).await,
        expected,
        "another principal's handle is absent"
    );
    assert_eq!(list(Some(up.solo.space)).await, vec![own]);
    daemon.stop().await;
}

/// SEC-7.11-REVOKE-BURN: a creator's revocation is over for its own custodian and committed to
/// the space's authority journal by the broker the daemon itself runs, also for an import that
/// still waits for its activation; asked for again, it is the same one.
#[tokio::test]
async fn secret_revoke_is_committed_by_the_daemons_own_broker() {
    let state = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(state.path()).await;
    let up = up(&daemon).await;
    let handle = upload(&daemon, import_metadata(&up)).await;
    let socket = state.path().join("api/rtkd.sock");
    let uid = rtk_ipc::current_user_id();
    let agent = rtkd_core::api::mint_local_agent(&socket, uid, &daemon.owner)
        .await
        .unwrap();
    let mut client = LocalClient::new(socket, uid);
    client.set_token(agent.authorization);
    assert_eq!(
        reported(
            client
                .call::<ops::DaemonStop>(
                    &DaemonRequest {
                        role: DaemonRole::Custodian
                    },
                    DEADLINE
                )
                .await
        ),
        Outcome::PolicyDenied
    );
    // Even a local record from a different principal (for example after a
    // restore) is not authority to end that principal's handle.
    let agent = std::fs::read_dir(state.path().join("agents"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let records = agent.join("secret-policies");
    rtk_ipc::ensure_secure_socket_dir(&records).unwrap();
    let name = format!("{}.rce", handle.to_bare_string());
    std::fs::copy(
        state.path().join("secret-policies").join(&name),
        records.join(name),
    )
    .unwrap();
    assert_eq!(
        reported(
            client
                .call::<ops::SecretRevoke>(&SecretRequest { handle }, DEADLINE)
                .await
        ),
        Outcome::PolicyDenied
    );
    let revoke = async || {
        completed(
            daemon
                .client
                .call::<ops::SecretRevoke>(&SecretRequest { handle }, DEADLINE)
                .await
                .unwrap(),
        )
        .seq
    };
    let first = revoke().await;
    assert!(first.0 > 0);
    assert_eq!(revoke().await, first);
    let explain = async |target| {
        let response = daemon
            .client
            .call::<ops::Explain>(
                &ExplainRequest {
                    target,
                    diagram: false,
                },
                DEADLINE,
            )
            .await
            .unwrap();
        match response.reply {
            Reply::Reported {
                outcome: Outcome::TargetUnavailable,
                result: Some(result),
                ..
            }
            | Reply::Completed { result } => result,
            other => panic!("missing revocation evidence: {other:?}"),
        }
    };
    let secret = explain(ExplainTarget::Secret(handle)).await;
    let id = serde_json::from_value(secret.detail.unwrap()["revocation"].clone()).unwrap();
    let trace = explain(ExplainTarget::Revocation(id))
        .await
        .revocation
        .unwrap();
    assert!(
        trace
            .advice
            .iter()
            .any(|line| line.contains("Rotate") && line.contains(&handle.to_string()))
    );
    assert_eq!(trace.outstanding_tokens_until, None);
    let space = up.solo.space;
    let text = "checking the journal";
    let send = MessageSendRequest {
        space,
        thread: None,
        text: text.into(),
        idempotency_key: RequestId::from_bytes([71; 16]),
        reply_to: None,
        automatic: None,
        quote: None,
        mentions: Vec::new(),
        role_mentions: Vec::new(),
        audience: Vec::new(),
        refs: Vec::new(),
        attachments: Vec::new(),
        wake: WakeLevel::None,
        wake_targets: Vec::new(),
        retention: None,
        burn: None,
        derivative_policy: None,
    };
    let response = daemon
        .client
        .call::<ops::MessageSend>(&send, DEADLINE)
        .await
        .unwrap();
    assert!(matches!(
        response.reply,
        Reply::Completed { .. }
            | Reply::Reported {
                outcome: Outcome::DurablyQueued,
                ..
            }
    ));
    let message = tokio::time::timeout(DEADLINE, async {
        loop {
            let page = completed(
                daemon
                    .client
                    .call::<ops::MessageSearch>(
                        &SearchRequest {
                            space: Some(space),
                            query: text.into(),
                            page: PageRequest {
                                space: Some(space),
                                cursor: None,
                                limit: 16,
                            },
                        },
                        DEADLINE,
                    )
                    .await
                    .unwrap(),
            );
            if let Some(item) = page.items.first() {
                break item.message;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let explanation = completed(
        daemon
            .client
            .call::<ops::Explain>(
                &ExplainRequest {
                    target: ExplainTarget::Message(message),
                    diagram: true,
                },
                DEADLINE,
            )
            .await
            .unwrap(),
    );
    let index = explanation
        .authority
        .iter()
        .position(|head| head.decode().unwrap().position == first.0)
        .unwrap();
    let detail = explanation.detail.unwrap();
    assert_eq!(detail["authority_events"][index]["category"], "revocation");
    assert_eq!(detail["authority_events"][index]["position"], first.0);
    assert!(!detail.to_string().contains(&handle.to_string()));
    let unknown = daemon
        .client
        .call::<ops::SecretRevoke>(
            &SecretRequest {
                handle: SecretHandleId::from_bytes([42; 16]),
            },
            DEADLINE,
        )
        .await
        .unwrap();
    assert!(matches!(
        unknown.reply,
        Reply::Reported {
            outcome: Outcome::NotFound,
            ..
        }
    ));
    daemon.stop().await;
}

/// A reveal is refused by the creator's signed policy (`reveal: never`, the default) and for a
/// recipient the policy does not name.
#[tokio::test]
async fn secret_reveal_follows_the_signed_reveal_policy() {
    let state = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(state.path()).await;
    let up = up(&daemon).await;
    let reveal = |handle, recipient| SecretRevealRequest {
        handle,
        recipient,
        reveal_key: [68; 32],
    };
    let refusal = |reply: &Reply<SecretRevealView>| match reply {
        Reply::Reported {
            outcome, reason, ..
        } => (outcome.clone(), reason.clone()),
        reply => panic!("reveal must be refused: {reply:?}"),
    };
    // `reveal: never` refuses the secret's own recipient.
    let never = upload(&daemon, import_metadata(&up)).await;
    let response = daemon
        .client
        .call::<ops::SecretReveal>(&reveal(never, up.principal), DEADLINE)
        .await
        .unwrap();
    assert_eq!(
        refusal(&response.reply),
        (Outcome::PolicyDenied, Some("secret reveal policy".into()))
    );
    // A policy that permits a reveal still refuses anyone it does not name a recipient...
    let mut metadata = import_metadata(&up);
    metadata.policy.reveal = rtk_api::dto::SecretRevealPolicy::Controller;
    let controller = upload(&daemon, metadata).await;
    let response = daemon
        .client
        .call::<ops::SecretReveal>(
            &reveal(controller, PrincipalId::from_bytes([0; 16])),
            DEADLINE,
        )
        .await
        .unwrap();
    assert_eq!(
        refusal(&response.reply),
        (
            Outcome::PolicyDenied,
            Some("secret reveal recipient".into())
        )
    );
    // ...and proposes the ceremony to its recipient.
    let response = daemon
        .client
        .call::<ops::SecretReveal>(&reveal(controller, up.principal), DEADLINE)
        .await
        .unwrap();
    let Reply::Completed { result } = response.reply else {
        panic!("reveal proposal: {:?}", response.reply);
    };
    assert!(result.sealed.is_none());
    let proposal = result.proposal.decode().unwrap();
    assert_eq!(proposal.class, rtk_proto::CeremonyClass::SecretReveal);
    // Whoever confirms it reads what S3 promises, in the PRD's words (§7.11).
    let device = DeviceId::from_bytes([68; 16]);
    let (shown, _) = rtkd_core::ops::secret::render_reveal(&proposal, device, &[]).unwrap();
    let words = "Advisory, no bound. \"Directed not to read it\" is an instruction, not a control.";
    assert_eq!(shown.matches(words).count(), 1, "{shown}");
    daemon.stop().await;
}

/// Forms this daemon can never exercise are refused when the secret is created, with the PRD's
/// outcome for an absent optional capability naming it: a bound use of an adapter this build does
/// not include (`secret.adapter.<id>`, §23.4) and a veiled use without the T-CELL hardware cell.
/// So is an in-place policy edit. A spend register is written only by recipient custodians before
/// their own uses (§6.13, §7.11), never by a caller's reservation.
#[tokio::test]
async fn unusable_secret_forms_and_operations_are_absent_capabilities() {
    let state = tempfile::tempdir().unwrap();
    // The daemon alone in its directory, without the `rtk-cell-init` it ships with: its
    // custodian constructs no T-CELL on any host.
    let binary = daemon_binary().await;
    let alone = tempfile::tempdir_in(binary.parent().unwrap()).unwrap();
    let rtkd = alone.path().join("rtkd");
    std::fs::hard_link(&binary, &rtkd).unwrap();
    let daemon = Daemon::start_binary(state.path(), &rtkd).await;
    let up = up(&daemon).await;
    let mut bound = import_metadata(&up);
    bound.policy.bound_uses.push(BoundUseInput {
        adapter: "acme-http".into(),
        operation: "create_order".into(),
        parameters: Default::default(),
        charged: false,
        twin: None,
        destination: None,
        rate: None,
    });
    // A missing adapter cannot be turned into a clause. Keep both predictions.
    let preview = daemon
        .client
        .call::<ops::Preflight>(
            &PreflightRequest {
                action: PreflightAction::Secret(SecretPutRequest {
                    mint: None,
                    source: Default::default(),
                    metadata: bound.clone(),
                    generate: None,
                    exchange: None,
                    rotates: None,
                }),
                cached_only: true,
            },
            DEADLINE,
        )
        .await
        .unwrap();
    let Reply::Completed { result } = preview.reply else {
        panic!("bound preflight: {:?}", preview.reply)
    };
    assert!(result.secrets.iter().any(|s| s.mode == SecretMode::Bound
        && s.outcome
            == Some(Outcome::SecretUseDenied {
                reason: Some(SecretUseDeniedReason::OutsideAdapter),
            })));
    assert!(
        result
            .secrets
            .iter()
            .any(|s| s.mode == SecretMode::Contained && s.reveal_equivalent)
    );
    assert!(
        result
            .unknown
            .iter()
            .any(|item| item.contains("organization custody floor"))
    );
    let mut veiled = import_metadata(&up);
    veiled.policy.veiled_uses.push(VeiledUseInput {
        form: VeiledForm::Stdin {},
        executable_digest: [7; 32],
        arguments: Vec::new(),
        alphabet_bits: 2,
    });
    // Veiled uses exist only where the host constructs T-CELL (§7.11): the preflight predicts
    // the refusal the import then makes.
    let preview = daemon
        .client
        .call::<ops::Preflight>(
            &PreflightRequest {
                action: PreflightAction::Secret(SecretPutRequest {
                    mint: None,
                    source: Default::default(),
                    metadata: veiled.clone(),
                    generate: None,
                    exchange: None,
                    rotates: None,
                }),
                cached_only: true,
            },
            DEADLINE,
        )
        .await
        .unwrap();
    let Reply::Completed { result: preview } = preview.reply else {
        panic!("veiled preflight: {:?}", preview.reply)
    };
    assert_eq!(
        preview
            .secrets
            .iter()
            .find(|secret| secret.use_class == Some(UseClass::Veiled))
            .and_then(|secret| secret.outcome.clone()),
        Some(Outcome::CapabilityAbsent)
    );
    let cases = [
        (bound, "secret.adapter.acme-http is not built"),
        (
            veiled,
            "veiled uses need the T-CELL hardware cell, which this host does not construct",
        ),
    ];
    for (metadata, absent) in cases {
        let response = daemon
            .client
            .call::<ops::SecretPut>(
                &SecretPutRequest {
                    mint: None,
                    source: Default::default(),
                    metadata,
                    generate: None,
                    exchange: None,
                    rotates: None,
                },
                DEADLINE,
            )
            .await
            .unwrap();
        assert!(
            matches!(
                &response.reply,
                Reply::Reported {
                    outcome: Outcome::CapabilityAbsent,
                    reason: Some(reason),
                    ..
                } if reason == absent
            ),
            "secret.put: {:?}",
            response.reply
        );
    }
    let golden: serde_json::Value =
        serde_json::from_slice(include_bytes!("../../rtk-api/tests/golden/requests.json")).unwrap();
    let reserve: SecretReserveRequest =
        serde_json::from_value(golden["secret.reserve"].clone()).unwrap();
    let reserved = daemon
        .client
        .call::<ops::SecretReserve>(&reserve, DEADLINE)
        .await
        .unwrap();
    assert!(matches!(
        reserved.reply,
        Reply::Reported {
            outcome: Outcome::PolicyDenied,
            ..
        }
    ));
    let policy: SecretPolicyRequest =
        serde_json::from_value(golden["secret.policy"].clone()).unwrap();
    let changed = daemon
        .client
        .call::<ops::SecretPolicy>(&policy, DEADLINE)
        .await
        .unwrap();
    assert!(matches!(
        changed.reply,
        Reply::Reported {
            outcome: Outcome::CapabilityAbsent,
            ..
        }
    ));
    daemon.stop().await;
}

/// A bridge uses its credentials through bound adapters alone (§17.5, "Processes on an endpoint
/// host"): a use a tool of its own would make, contained or veiled, is refused in a bridge whatever
/// was confirmed for it, and no secret with such a use is created there. A bound use is the
/// platform credential's own and stays, also through an adapter no one reviewed (MRA-4).
#[tokio::test]
async fn a_bridge_uses_a_secret_through_a_bound_adapter_alone() {
    let state = tempfile::tempdir().unwrap();
    // The space and the secret exist before this rule applies to them.
    let daemon = Daemon::start(state.path()).await;
    let up = up(&daemon).await;
    let contained = import_metadata(&up);
    let mut bound = contained.clone();
    bound.policy.contained_uses.clear();
    bound.policy.bound_uses = vec![platform_use()];
    let mut mixed = contained.clone();
    mixed.policy.bound_uses = vec![platform_use()];
    let mut veiled = bound.clone();
    veiled.policy.bound_uses.clear();
    veiled.policy.veiled_uses.push(VeiledUseInput {
        form: VeiledForm::Stdin {},
        executable_digest: [7; 32],
        arguments: Vec::new(),
        alphabet_bits: 2,
    });
    let held = upload(&daemon, mixed.clone()).await;
    let run = |destination: &str| RunRequest {
        command: vec!["true".into()],
        secrets: vec![SecretMount {
            environment_name: "CREDENTIAL".into(),
            placement: Default::default(),
            handle: held,
            destination: destination.into(),
        }],
        enforcement: EnforcementClass::X0,
        budget: None,
    };
    // An endpoint that is no bridge is asked for the creator's confirmation, and no more.
    if cfg!(target_os = "linux") {
        assert_eq!(
            reported(
                daemon
                    .client
                    .call::<ops::Run>(&run("https://example.org"), DEADLINE)
                    .await
            ),
            Outcome::CeremonyRequired
        );
    }
    daemon.stop().await;

    becomes_a_service(state.path()).await;
    let bridge = Daemon::start_bridge(state.path(), up.solo.space, up.principal, held).await;
    let outside = Outcome::SecretUseDenied {
        reason: Some(SecretUseDeniedReason::OutsideAdapter),
    };
    // A new direct API call on this SC-3 installation refuses before disclosing
    // the policy reason. The tool session below has its own, more specific refusal.
    let call = SecretUseRequest {
        space: up.solo.space,
        request: RequestId::from_bytes([98; 16]),
        handle: held,
        use_name: "contained-0".into(),
        args: serde_json::json!({"request":{"method":"GET","path":"/resource"}}),
        deadline: mixed.policy.expiry,
    };
    let preview = PreflightRequest {
        action: PreflightAction::SecretUse(call.clone()),
        cached_only: true,
    };
    let response = bridge
        .client
        .call::<ops::Preflight>(&preview, DEADLINE)
        .await
        .unwrap();
    let Reply::Completed { result } = response.reply else {
        panic!("bridge secret use preview: {:?}", response.reply);
    };
    assert_eq!(result.secrets.len(), 1);
    assert_eq!(result.secrets[0].mode, SecretMode::Contained);
    assert_eq!(
        result.secrets[0].outcome,
        Some(Outcome::UnsupportedForRecipient)
    );
    let used = bridge.client.call::<ops::SecretUse>(&call, DEADLINE).await;
    assert_eq!(reported(used), Outcome::UnsupportedForRecipient);
    if cfg!(target_os = "linux") {
        for (destination, answer) in [
            ("https://example.org", &outside),
            // Neither its form nor its class stops the same secret's bound use.
            ("bridge-platform", &Outcome::CeremonyRequired),
        ] {
            let used = bridge
                .client
                .call::<ops::Run>(&run(destination), DEADLINE)
                .await;
            assert_eq!(&reported(used), answer, "{destination}");
        }
    }
    // Its delegate gets no further with the secret than the bridge itself (§12.5).
    #[cfg(target_os = "linux")]
    {
        let delegate = delegate_with(&bridge, up.solo.space, held).await;
        let used = as_delegate(&delegate, "run", &run("https://example.org")).await;
        let used: Reply<RunResult> = serde_json::from_value(used["reply"].clone()).unwrap();
        assert!(
            matches!(&used, Reply::Reported { outcome, .. } if *outcome == outside),
            "{used:?}"
        );
    }
    for metadata in [contained, veiled, mixed] {
        let put = SecretPutRequest {
            mint: None,
            source: Default::default(),
            metadata,
            generate: None,
            exchange: None,
            rotates: None,
        };
        // The preflight predicts the refusal the import then makes.
        let preview = PreflightRequest {
            action: PreflightAction::Secret(put.clone()),
            cached_only: true,
        };
        let preview = bridge.client.call::<ops::Preflight>(&preview, DEADLINE);
        let Reply::Completed { result: preview } = preview.await.unwrap().reply else {
            panic!("a bridge's preflight");
        };
        assert!(
            preview
                .secrets
                .iter()
                .filter(|secret| secret.mode == SecretMode::Contained)
                .all(|secret| secret.outcome.as_ref() == Some(&outside)),
            "{:?}",
            preview.secrets
        );
        assert_eq!(
            reported(bridge.client.call::<ops::SecretPut>(&put, DEADLINE).await),
            outside
        );
    }
    // A secret with bound uses alone is created.
    upload(&bridge, bound).await;
    bridge.stop().await;
}

/// A drop box that was made before a bridge's secrets had bound uses alone takes in nothing any
/// more: whoever leaves a secret there is told, nothing of it stays, and the box ends.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bridges_older_drop_box_ends_at_the_first_secret_left_in_it() {
    let state = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(state.path()).await;
    let up = up(&daemon).await;
    // With a contained use, which only an endpoint that is no bridge may give a box.
    let mut intake = import_metadata(&up);
    intake.value_len = 0;
    let request = LinkCreateRequest {
        receive_for: None,
        drop_offer: None,
        passphrase_transfer: None,
        uses: Some(2),
        shortener: None,
        space: up.solo.space,
        level: LinkLevel::L1,
        verb: rtk_policy::LinkVerb::Post,
        mode: Some(rtk_policy::RetrievalMode::Repeatable),
        messages: vec![],
        expiry: Some(SystemClock.now().saturating_add(DurationMs::from_hours(1))),
        rights: vec![],
        gateway: None,
        approval: None,
        gateway_endpoint: None,
        secret_intake: Some(Box::new(intake)),
        join: None,
        enroll: None,
    };
    let created = daemon.client.call::<ops::LinkCreate>(&request, DEADLINE);
    let created = completed(created.await.unwrap());
    let read = BlobReadRequest {
        upload: created.credential_transfer.unwrap(),
        offset: 0,
        length: created.credential_size.unwrap(),
    };
    let credential = daemon.client.call::<ops::BlobRead>(&read, DEADLINE);
    let credential = completed(credential.await.unwrap()).data;
    let url = rtk_sdk::links::LinkCredential::parse(&credential)
        .unwrap()
        .share_url()
        .unwrap();
    daemon.stop().await;

    // Any device the receiver can authenticate may leave a secret: here its own.
    let runtime = rtkd_core::endpoint::EndpointRuntime::open(state.path())
        .await
        .unwrap();
    let identity = runtime.endpoint().identity().await.unwrap();
    let certificate = identity.certificate.statement;
    drop(runtime);
    let device = rtk_crypto::KeyStore::signing_key(&stored_keys(state.path()), "rtk-sdk.device")
        .unwrap()
        .unwrap();
    becomes_a_service(state.path()).await;
    let credential = SecretHandleId::from_bytes([7; 16]);
    let bridge = Daemon::start_bridge(state.path(), up.solo.space, up.principal, credential).await;
    let role = DaemonRequest {
        role: DaemonRole::Broker,
    };
    let served = bridge.client.call::<ops::DaemonStart>(&role, DEADLINE);
    completed(served.await.unwrap());

    let mut open = rtk_links::urls::OpenUrl::parse(&url).unwrap();
    let network = link_holder::holder(state.path(), open.fragment.origin().as_str());
    let boxed = rtk_links::client::fetch_box(&network, &mut open, false)
        .await
        .unwrap();
    let link = created.link;
    let descriptor =
        rtk_links::dropbox::open_box(&boxed, &open.fragment, None, &certificate, link).unwrap();
    let mut value = zeroize::Zeroizing::new([0; 32]);
    OsRng.fill_bytes(&mut *value);
    let deposit = rtk_links::dropbox::Deposit {
        link,
        receiver: descriptor.receiver.principal,
        depositor: Some(certificate.principal),
        secret: true,
        ciphertext: descriptor.seal(&*value).unwrap(),
    };
    let submission = rtk_links::deposits::SecretDepositSubmission {
        home: None,
        authorization: deposit.authorize(&certificate, &device).unwrap(),
        deposit,
        introduction: Default::default(),
    };
    let post = format!(
        "{}/l/{}",
        open.fragment.origin().as_str(),
        data_encoding::BASE32_NOPAD.encode(link.as_bytes())
    );
    let mut post = rtk_net::HttpRequest::new(
        http::Method::POST,
        rtk_net::Destination::parse(&post).unwrap(),
        zeroize::Zeroizing::new(rtk_codec::to_vec(&submission).unwrap()),
    );
    let bearer = descriptor.credential.expose_for_redemption();
    post.headers.insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/age"),
    );
    post.headers.insert(
        http::header::AUTHORIZATION,
        http::HeaderValue::from_str(&format!("Bearer {}", bearer.as_str())).unwrap(),
    );
    let limits = rtk_net::Limits {
        absolute: DurationMs::from_secs(65),
        ..Default::default()
    };
    let answer = network
        .send(post, limits, rtk_net::SendProgress::default())
        .await
        .unwrap();
    assert_eq!(answer.status, 404);
    let records = std::fs::read_dir(state.path().join("secret-policies"));
    assert_eq!(records.map_or(0, |records| records.count()), 0);

    // One of its two uses is left, and still nobody finds the box.
    tokio::time::timeout(DEADLINE, async {
        loop {
            let mut open = rtk_links::urls::OpenUrl::parse(&url).unwrap();
            match rtk_links::client::fetch_box(&network, &mut open, false).await {
                Ok(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                Err(error) => break assert_eq!(error.outcome(), Outcome::NotFound),
            }
        }
    })
    .await
    .expect("the box ends");
    bridge.stop().await;
}

/// What a daemon may do with its secrets follows from whom its state belongs to, not from the
/// command that opens it: `rtk` starts `rtkd run` by itself where no daemon answers.
#[tokio::test]
async fn a_bridges_state_is_opened_by_a_bridge_alone() {
    let [agents, bridges] = [(); 2].map(|()| tempfile::tempdir().unwrap());
    let (space, creator, credential) = (
        SpaceId::from_bytes([5; 16]),
        PrincipalId::from_bytes([6; 16]),
        SecretHandleId::from_bytes([7; 16]),
    );
    Daemon::start(agents.path()).await.stop().await;
    let bridge = Daemon::start_bridge(bridges.path(), space, creator, credential).await;
    bridge.stop().await;

    for person in [false, true] {
        let mut command = Command::new(daemon_binary().await);
        command.arg("run").args(person.then_some("--person"));
        command.arg("--state-dir").arg(bridges.path());
        let said = refused_start(command).await;
        assert!(said.contains("belongs to a bridge"), "{said}");
        // The command it names works as it stands there.
        let named = said.split('`').find(|named| named.contains("rtkd bridge"));
        starts_as_written(bridges.path(), named.unwrap()).await;
    }
    // Its configuration names somebody else than its spaces were told.
    let config = bridges.path().join("bridge.toml");
    let named = std::fs::read_to_string(&config).unwrap();
    std::fs::write(&config, named.replace("Acme Bridges", "Somebody Else")).unwrap();
    let said = refused_start(bridge_command(bridges.path()).await).await;
    assert!(
        said.contains("operated by `Acme Bridges`") && said.contains("`Somebody Else`"),
        "{said}"
    );
    std::fs::write(&config, named).unwrap();
    std::fs::copy(
        bridges.path().join("bridge.toml"),
        agents.path().join("bridge.toml"),
    )
    .unwrap();
    let said = refused_start(bridge_command(agents.path()).await).await;
    assert!(
        said.contains("no bridge") && said.contains("rtk daemon run"),
        "{said}"
    );
    // Neither attempt changed whose it is.
    Daemon::start(agents.path()).await.stop().await;
    let bridge = Daemon::start_bridge(bridges.path(), space, creator, credential).await;
    bridge.stop().await;
}

/// The keys the stopped daemon of `state` holds.
fn stored_keys(state: &Path) -> FileKeyStore {
    let directory = state.join("endpoint");
    let machine_key = MachineKey::load_or_create(&directory.join("machine.key")).unwrap();
    FileKeyStore::open(
        &directory.join("keys.rce"),
        Unlock::MachineKey(&machine_key),
        &MachineId::detect().unwrap(),
    )
    .unwrap()
}

/// Certify the principal of the stopped daemon in `state` as a service, which is what a bridge is.
/// A bridge whose custodian is not separated gets no space of its own (§25 F1), so a test here takes
/// one that has a space and a secret already.
async fn becomes_a_service(state: &Path) {
    let runtime = rtkd_core::endpoint::EndpointRuntime::open(state)
        .await
        .unwrap();
    let mut identity = runtime.endpoint().identity().await.unwrap();
    drop(runtime);
    let keys = stored_keys(state);
    let authority = rtk_crypto::KeyStore::signing_key(&keys, "daemon-identity-authority")
        .unwrap()
        .unwrap();
    drop(keys);
    let mut credential = identity.credential.statement;
    credential.kind = rtk_proto::PrincipalKind::Service;
    credential.issued_at = SystemClock.now();
    credential.expiry = credential.expiry.saturating_add(DurationMs::from_mins(1));
    identity.credential = rtk_proto::Signed::sign(credential, &authority).unwrap();
    let runtime = rtkd_core::endpoint::EndpointRuntime::open(state)
        .await
        .unwrap();
    runtime.endpoint().install_identity(identity).await.unwrap();
}

/// A local delegate of `daemon`'s endpoint that was handed `secret`, by its credential.
#[cfg(target_os = "linux")]
async fn delegate_with(
    daemon: &Daemon,
    space: SpaceId,
    secret: SecretHandleId,
) -> rtkd_core::delegates::DelegateCredential {
    let thread = ThreadCreateRequest {
        default_burn: None,
        space,
        title: "handed out".into(),
        retention: None,
    };
    let thread = daemon.client.call::<ops::ThreadCreate>(&thread, DEADLINE);
    let Reply::Completed { result: thread } = thread.await.unwrap().reply else {
        panic!("a thread for the delegate");
    };
    let create = DelegateCreateRequest {
        principal: None,
        class: Some(DelegateClass::D2),
        space,
        threads: vec![thread.thread],
        rights: vec![rtk_policy::Right::new("read").unwrap()],
        secrets: vec![secret],
        expiry: SystemClock.now().saturating_add(DurationMs::from_mins(10)),
        program: None,
        services: Vec::new(),
        assistant: None,
    };
    let created = daemon.client.call::<ops::DelegateCreate>(&create, DEADLINE);
    let reply = created.await.unwrap().reply;
    let Reply::Completed { result: view } = reply else {
        panic!("a delegate: {reply:?}");
    };
    rtkd_core::delegates::DelegateCredential::read(view.credential_file.unwrap().as_ref()).unwrap()
}

/// The answer to `operation` asked with a delegate's credential.
#[cfg(target_os = "linux")]
async fn as_delegate(
    credential: &rtkd_core::delegates::DelegateCredential,
    operation: &str,
    input: &impl serde::Serialize,
) -> serde_json::Value {
    use http_body_util::{BodyExt, Full};
    let rtkd_core::delegates::DelegateRoute::Socket(socket) = &credential.route else {
        panic!("a delegate without a sandbox");
    };
    let path = format!("/v1/operations/{operation}");
    let body = serde_json::to_vec(input).unwrap();
    let mut request = http::Request::post(&path)
        .header("host", "localhost")
        .header("content-type", "application/json")
        .header("authorization", credential.authorization())
        .body(Full::new(bytes::Bytes::from(body.clone())))
        .unwrap();
    let signer = credential.signer().unwrap();
    signer.sign(&path, request.headers_mut(), &body).unwrap();
    let stream = tokio::net::UnixStream::connect(socket).await.unwrap();
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
            .await
            .unwrap();
    let _driver = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(connection));
    let response = sender.send_request(request).await.unwrap();
    let answer = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&answer)
        .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&answer)))
}

/// Humans keep pass-through (§25 D4), beside the rule for bridges: a person's own daemon creates a
/// secret with a contained use, and a run with it is asked for the confirmation alone. That the
/// confirmed use then works is `secret_second_device` of `rtk-e2e`.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_person_keeps_the_contained_use_of_their_own_secret() {
    let state = tempfile::tempdir().unwrap();
    let daemon = Daemon::start_person(state.path()).await;
    let up = up(&daemon).await;
    let request = RunRequest {
        command: vec!["true".into()],
        secrets: vec![SecretMount {
            environment_name: "CREDENTIAL".into(),
            placement: Default::default(),
            handle: upload(&daemon, import_metadata(&up)).await,
            destination: "https://example.org".into(),
        }],
        enforcement: EnforcementClass::X0,
        budget: None,
    };
    let asked = daemon.client.call::<ops::Run>(&request, DEADLINE).await;
    assert_eq!(reported(asked), Outcome::CeremonyRequired);
    daemon.stop().await;
}

/// What a bridge's own credential allows: one operation of its platform's adapter.
fn platform_use() -> BoundUseInput {
    let pin = |value: &str| serde_json::json!({"kind": "enumeration", "values": [value]});
    serde_json::from_value(serde_json::json!({
        "adapter": "bridge-platform",
        "operation": "send",
        "parameters": {
            "platform": pin("slack"),
            "account": pin("team"),
            "gateway": pin("https://example.org"),
            "gateway_pin": pin(&"0".repeat(64)),
        },
        "charged": false,
        "twin": null,
        "destination": {"kind": "origin", "origin": "https://example.org"},
        "rate": {"uses": 600, "per": 60_000},
    }))
    .unwrap()
}

fn reported<T: std::fmt::Debug>(answer: Result<Response<T>, rtk_api::ApiError>) -> Outcome {
    match answer.unwrap().reply {
        Reply::Reported { outcome, .. } => outcome,
        reply => panic!("expected a refusal, got {reply:?}"),
    }
}

/// `secret.relay` needs `secret:share` (§7.11) under fresh authority before any policy or
/// recipient check, and the note-to-self space never grants it (§6.11): a relayable secret
/// there is refused for that right, and an unknown handle is not found.
#[tokio::test]
async fn a_relay_requires_share_authority_and_an_existing_handle() {
    let state = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(state.path()).await;
    let up = up(&daemon).await;
    let target = rtk_proto::RelayTarget::Principal(PrincipalId::from_bytes([64; 16]));
    let mut metadata = import_metadata(&up);
    metadata.policy.relay_to = vec![target.clone()];
    metadata.policy.max_relay_depth = 1;
    let handle = upload(&daemon, metadata).await;
    for (handle, expected) in [
        (handle, Outcome::PolicyDenied),
        (SecretHandleId::from_bytes([67; 16]), Outcome::NotFound),
    ] {
        let request = SecretRelayRequest {
            relay: RelayInput {
                handle,
                to: target.clone(),
                uses: None,
                narrowing: None,
                request_id: RequestId::from_bytes([65; 16]),
            },
        };
        let refused = daemon
            .client
            .call::<ops::SecretRelay>(&request, DEADLINE)
            .await
            .unwrap();
        assert_eq!(
            refused.reply.outcome(),
            Some(&expected),
            "relay: {:?}",
            refused.reply
        );
    }
    daemon.stop().await;
}

async fn up(daemon: &Daemon) -> UpResult {
    let Reply::Completed { result } = daemon
        .client
        .call::<ops::Up>(
            &UpRequest {
                broker: None,
                display_name: None,
            },
            DEADLINE,
        )
        .await
        .unwrap()
        .reply
    else {
        panic!("up");
    };
    result
}

/// Prepare an import through the daemon and stream its value straight to the custodian's
/// ingest socket; the import is then pending its activation ceremony.
async fn upload(daemon: &Daemon, metadata: SecretMetadataInput) -> SecretHandleId {
    uploaded_policy(daemon, metadata).await.handle
}

#[tokio::test]
async fn shared_shlink_pins_the_exact_server_in_the_activation_policy() {
    let state = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(state.path()).await;
    let mut metadata = import_metadata(&up(&daemon).await);
    metadata.policy.contained_uses.clear();
    metadata.policy.bound_uses = ["health", "create", "lookup", "delete"]
        .into_iter()
        .map(|operation| {
            serde_json::from_value(serde_json::json!({
                "adapter":"shlink","operation":operation,"charged":false,
                "parameters":{
                    "hosting":{"kind":"enumeration","values":["shared-operator"]},
                    "identity_pin":{"kind":"enumeration","values":["ab".repeat(32)]}
                },
                "destination":{"kind":"origin","origin":"https://short.example"},
                "rate":{"uses":10,"per":60000}
            }))
            .unwrap()
        })
        .collect();
    let policy = uploaded_policy(&daemon, metadata.clone()).await;
    for operation in ["health", "create", "lookup", "delete"] {
        let clause = policy.clause(&format!("bound:shlink:{operation}")).unwrap();
        assert_eq!(
            clause.destination,
            Destination::Origin {
                origin: "https://short.example".into(),
                identity_pin: [0xab; 32]
            }
        );
        assert!(!clause.parameters.contains_key("identity_pin"));

        assert!(
            matches!(clause.parameters.get("hosting"), Some(rtk_secrets::policy::ParameterRule::Enumeration(modes)) if modes.len()==1 && modes.contains("shared-operator"))
        );
    }

    // A different operator pin cannot silently replace the creator's.
    let provision = rtkd_core::custody::NetworkProvision {
        ca: rtk_testkit::TestCa::new().cert_der().as_ref().to_vec(),
        destinations: vec![rtkd_core::custody::PinnedDestination {
            origin: "https://short.example".into(),
            addresses: vec![std::net::Ipv4Addr::LOCALHOST.into()],
            spki: [0xcd; 32],
        }],
        postgres: None,
        bounds: Default::default(),
        ports: Vec::new(),
    };
    std::fs::write(
        state.path().join("custodian-network.rce"),
        rtk_codec::to_vec(&provision).unwrap(),
    )
    .unwrap();
    metadata.display_name = "conflicting server".into();
    assert_eq!(
        reported(
            daemon
                .client
                .call::<ops::SecretPut>(
                    &SecretPutRequest {
                        mint: None,
                        source: Default::default(),
                        metadata,
                        generate: None,
                        exchange: None,
                        rotates: None,
                    },
                    DEADLINE
                )
                .await
        ),
        Outcome::PolicyDenied
    );
    daemon.stop().await;
}

/// PRD §23.3: the combinations that a secret's policy itself can ask for (PC-43, 44, 47, 76). Each
/// request is the ordinary import with one change, and none leaves a secret or a proposal.
#[tokio::test]
async fn a_prohibited_secret_policy_is_refused_before_anything_is_stored() {
    use serde_json::json;
    let state = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(state.path()).await;
    let up = up(&daemon).await;
    let ordinary = serde_json::to_value(import_metadata(&up)).unwrap();
    let raw = |adapter: &str, operation: &str| {
        json!([{
            "adapter": adapter, "operation": operation, "charged": false, "parameters": {},
            "destination": {"kind": "origin", "origin": "https://short.example"},
            "rate": {"uses": 10, "per": 60_000}
        }])
    };
    let outside = Outcome::SecretUseDenied {
        reason: Some(SecretUseDeniedReason::OutsideAdapter),
    };
    let internal = Outcome::ProhibitedCombination {
        rule: "PC-76".parse().unwrap(),
    };
    let origin = "/policy/contained_uses/0/destination/origin";
    let mut cases = vec![
        ("PC-43", "/policy/expiry", json!(0), Outcome::PolicyDenied),
        (
            "PC-47",
            "/policy/budget",
            json!({"mode": "partitioned", "uses": 5, "slices": []}),
            Outcome::PolicyDenied,
        ),
        (
            "PC-47",
            "/policy/budget",
            json!({"mode": "partitioned", "uses": 5, "slices": [{"recipient": up.principal, "size": 6}]}),
            Outcome::PolicyDenied,
        ),
    ];
    for operation in ["sign", "mac", "decrypt"] {
        let uses = raw("raw", operation);
        cases.push(("PC-44", "/policy/bound_uses", uses, outside.clone()));
    }
    for address in [
        "127.0.0.1",
        "10.0.0.1",
        "169.254.169.254",
        "[::1]",
        "[fe80::1]",
    ] {
        let address = json!(format!("https://{address}"));
        cases.push(("PC-76", origin, address, internal.clone()));
    }
    for (rule, at, value, expected) in cases {
        let mut metadata = ordinary.clone();
        *metadata.pointer_mut(at).unwrap() = value.clone();
        let request = SecretPutRequest {
            mint: None,
            source: Default::default(),
            metadata: serde_json::from_value(metadata).unwrap(),
            generate: None,
            exchange: None,
            rotates: None,
        };
        let answer = daemon
            .client
            .call::<ops::SecretPut>(&request, DEADLINE)
            .await;
        assert_eq!(reported(answer), expected, "{rule} {value}");
    }
    let page = PageRequest {
        space: Some(up.solo.space),
        cursor: None,
        limit: 32,
    };
    let Reply::Completed { result } = daemon
        .client
        .call::<ops::SecretList>(&page, DEADLINE)
        .await
        .unwrap()
        .reply
    else {
        panic!("the secrets of the space are listed");
    };
    assert!(result.items.is_empty());
    // The same import without a change is taken.
    upload(&daemon, import_metadata(&up)).await;
    daemon.stop().await;
}

/// §7.11 `require_charged`: every mediated answer is declared with its whole alphabet, and an
/// answer too large for the budget is refused before anything is imported.
#[tokio::test]
async fn a_policy_that_charges_every_answer_declares_each_whole_alphabet() {
    let state = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(state.path()).await;
    let mut metadata = import_metadata(&up(&daemon).await);
    metadata.policy.require_charged = true;
    let put = async |metadata: &SecretMetadataInput| {
        let request = SecretPutRequest {
            mint: None,
            source: Default::default(),
            metadata: metadata.clone(),
            generate: None,
            exchange: None,
            rotates: None,
        };
        reported(
            daemon
                .client
                .call::<ops::SecretPut>(&request, DEADLINE)
                .await,
        )
    };
    let bound = |operation: &str| {
        serde_json::from_value::<BoundUseInput>(serde_json::json!({
            "adapter":"shlink","operation":operation,"charged":false,
            "parameters":{"hosting":{"kind":"enumeration","values":["principal-own-instance"]}},
            "destination":{"kind":"origin","origin":"https://short.example"},
            "rate":{"uses":10,"per":60000}
        }))
        .unwrap()
    };
    let too_large = Outcome::BoundViolated {
        parameter: Param::QL,
    };
    assert_eq!(put(&metadata).await, too_large, "a contained use");
    metadata.policy.contained_uses.clear();
    metadata.policy.bound_uses = vec![bound("health")];
    assert_eq!(put(&metadata).await, too_large, "128 bytes of free text");

    metadata.policy.bound_uses = vec![bound("delete")];
    let policy = uploaded_policy(&daemon, metadata).await;
    let clause = policy.clause("bound:shlink:delete").unwrap();
    assert!(clause.charged);
    // Deleted or not, the fixed error and `sealed`.
    assert_eq!(clause.response_alphabet.factor(), 4);
    daemon.stop().await;
}

/// §25 E5: the operator publishes the short-link server they share. A key for it that is put as the
/// person's own would never be asked whether that server keeps people apart, so it is refused. A key
/// for another server is the person's own business.
#[tokio::test]
async fn a_key_for_the_operators_short_link_server_is_not_put_as_a_personal_one() {
    let state = tempfile::tempdir().unwrap();
    rtk_ipc::ensure_secure_socket_dir(state.path()).unwrap();
    std::fs::write(
        state.path().join("daemon.toml"),
        "shared_shortener = \"https://short.example\"\n",
    )
    .unwrap();
    let daemon = Daemon::start(state.path()).await;
    let mut metadata = import_metadata(&up(&daemon).await);
    metadata.policy.contained_uses.clear();
    let bound = |origin: &str, parameters: serde_json::Value| {
        vec![
            serde_json::from_value::<BoundUseInput>(serde_json::json!({
                "adapter":"shlink","operation":"delete","charged":false,
                "parameters":parameters,
                "destination":{"kind":"origin","origin":origin},
                "rate":{"uses":10,"per":60000}
            }))
            .unwrap(),
        ]
    };
    let own = serde_json::json!({
        "hosting":{"kind":"enumeration","values":["principal-own-instance"]}
    });
    metadata.policy.bound_uses = bound("https://short.example", own.clone());
    let refused = reported(
        daemon
            .client
            .call::<ops::SecretPut>(
                &SecretPutRequest {
                    mint: None,
                    source: Default::default(),
                    metadata: metadata.clone(),
                    generate: None,
                    exchange: None,
                    rotates: None,
                },
                DEADLINE,
            )
            .await,
    );
    assert_eq!(refused, Outcome::PolicyDenied);

    metadata.policy.bound_uses = bound(
        "https://short.example",
        serde_json::json!({
            "hosting":{"kind":"enumeration","values":["shared-operator"]},
            "identity_pin":{"kind":"enumeration","values":["ab".repeat(32)]}
        }),
    );
    uploaded_policy(&daemon, metadata.clone()).await;
    metadata.policy.bound_uses = bound("https://mine.example", own);
    uploaded_policy(&daemon, metadata).await;
    daemon.stop().await;
}

/// §25 E5: a key that was put as the person's own before the operator named the server shortens
/// nothing there from then on, and no link is made for it.
#[tokio::test]
async fn an_older_key_for_the_operators_short_link_server_shortens_no_link() {
    let state = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(state.path()).await;
    let up = up(&daemon).await;
    let mut metadata = import_metadata(&up);
    metadata.policy.contained_uses.clear();
    metadata.policy.bound_uses = vec![
        serde_json::from_value(serde_json::json!({
            "adapter":"shlink","operation":"create","charged":false,
            "parameters":{"hosting":{"kind":"enumeration","values":["principal-own-instance"]}},
            "destination":{"kind":"origin","origin":"https://short.example"},
            "rate":{"uses":10,"per":60000}
        }))
        .unwrap(),
    ];
    let credential = upload(&daemon, metadata).await;
    let request: LinkCreateRequest = serde_json::from_value(serde_json::json!({
        "space":up.solo.space,"level":"L1","verb":"view","mode":"repeatable","messages":[],"rights":[],
        "shortener":{
            "origin":"https://short.example","credential":credential,"max_visits":3,"tags":[]
        }
    }))
    .unwrap();
    let create = async |daemon: &Daemon| {
        reported(
            daemon
                .client
                .call::<ops::LinkCreate>(&request, DEADLINE)
                .await,
        )
    };
    // This installation's custody is too weak for any shortener's key: nothing else is wrong yet.
    assert_eq!(create(&daemon).await, Outcome::UnsupportedForRecipient);
    daemon.stop().await;

    std::fs::write(
        state.path().join("daemon.toml"),
        "shared_shortener = \"https://short.example\"\n",
    )
    .unwrap();
    let daemon = Daemon::start(state.path()).await;
    assert_eq!(create(&daemon).await, Outcome::PolicyDenied);
    let listed = completed(
        daemon
            .client
            .call::<ops::LinkList>(
                &PageRequest {
                    space: Some(up.solo.space),
                    cursor: None,
                    limit: 10,
                },
                DEADLINE,
            )
            .await
            .unwrap(),
    );
    assert!(listed.items.is_empty());
    daemon.stop().await;
}

async fn uploaded_policy(daemon: &Daemon, metadata: SecretMetadataInput) -> UsePolicy {
    use http_body_util::{BodyExt, Full};
    use hyper_util::rt::TokioIo;
    let Reply::Completed {
        result: SecretPutResult::Handoff(plan),
    } = daemon
        .client
        .call::<ops::SecretPut>(
            &SecretPutRequest {
                mint: None,
                source: Default::default(),
                metadata,
                generate: None,
                exchange: None,
                rotates: None,
            },
            DEADLINE,
        )
        .await
        .unwrap()
        .reply
    else {
        panic!("import plan");
    };
    let token = zeroize::Zeroizing::new(
        std::fs::read_to_string(Path::new(&plan.custodian_socket).with_extension("token")).unwrap(),
    );
    let stream = tokio::net::UnixStream::connect(&plan.custodian_socket)
        .await
        .unwrap();
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    let driver = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
        connection.await.unwrap();
    }));
    let value = token_value();
    let response = sender
        .send_request(
            http::Request::builder()
                .method("PUT")
                .uri(format!("/v1/imports/{}", plan.request))
                .header("host", "localhost")
                .header("authorization", token.as_str())
                .body(Full::new(bytes::Bytes::copy_from_slice(&*value)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
    let answer = response.into_body().collect().await.unwrap().to_bytes();
    let answer = serde_json::from_slice::<IngestAnswer>(&answer).unwrap();
    assert!(
        matches!(answer, IngestAnswer::PendingActivation { .. }),
        "{answer:?}"
    );
    drop(sender);
    drop(driver);
    let Reply::Completed { result } = daemon
        .client
        .call::<ops::ProposalGet>(
            &ProposalRequest {
                proposal: plan.proposal.unwrap(),
            },
            DEADLINE,
        )
        .await
        .unwrap()
        .reply
    else {
        panic!("activation proposal");
    };
    let proposal = result.proposal.decode().unwrap();
    assert_eq!(
        proposal.class,
        rtk_proto::CeremonyClass::SecretActivation,
        "an import is activated by its own ceremony class (§7.11)"
    );
    rtk_codec::from_slice::<UsePolicy>(&proposal.decision).unwrap()
}

/// The deterministic, single-line 32-byte fixture preserves the declared length and avoids
/// accidental low-entropy patterns under the custodian's estimator (PRD §7.11).
fn token_value() -> zeroize::Zeroizing<[u8; 32]> {
    zeroize::Zeroizing::new(std::array::from_fn(|index| {
        (index as u8).wrapping_mul(7).wrapping_add(128)
    }))
}

fn import_metadata(up: &UpResult) -> SecretMetadataInput {
    let fixture: serde_json::Value =
        serde_json::from_slice(include_bytes!("../../rtk-api/tests/golden/requests.json")).unwrap();
    let mut metadata = fixture["secret.put"]["metadata"].clone();
    metadata["space"] = serde_json::json!(up.solo.space);
    metadata["recipients"] = serde_json::json!([up.principal]);
    metadata["display_name"] = "direct import regression".into();
    metadata["origin"] = "import".into();
    metadata["value_len"] = 32.into();
    metadata["declared_entropy_bits"] = 128.into();
    metadata["policy"]["q_l"] = serde_json::json!(16);
    metadata["policy"]["budget"] = serde_json::json!({"mode":"none"});
    metadata["policy"]["require_charged"] = false.into();
    metadata["policy"]["acknowledgments"] = serde_json::json!(["acknowledged: reveal-equivalent"]);
    metadata["policy"]["contained_uses"] = serde_json::json!([{
        "form":{"kind":"http-header","name":"authorization"},
        "destination":{"kind":"origin","origin":"https://example.org","method":"GET","path_prefix":"/resource"},
        "rate":{"uses":1,"per":60_000}
    }]);
    metadata["policy"]["expiry"] =
        serde_json::json!(SystemClock.now().saturating_add(DurationMs::from_mins(20)));
    serde_json::from_value(metadata).unwrap()
}

#[tokio::test]
async fn import_plan_uploads_directly_and_does_not_skip_activation() {
    use http_body_util::{BodyExt, Full};
    use hyper_util::rt::TokioIo;
    use std::os::unix::fs::PermissionsExt;
    let state = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(state.path()).await;
    let Reply::Completed { result: up } = daemon
        .client
        .call::<ops::Up>(
            &UpRequest {
                broker: None,
                display_name: None,
            },
            DEADLINE,
        )
        .await
        .unwrap()
        .reply
    else {
        panic!("up");
    };
    let metadata = import_metadata(&up);
    let Reply::Completed {
        result: SecretPutResult::Handoff(plan),
    } = daemon
        .client
        .call::<ops::SecretPut>(
            &SecretPutRequest {
                mint: None,
                source: Default::default(),
                metadata,
                generate: None,
                exchange: None,
                rotates: None,
            },
            DEADLINE,
        )
        .await
        .unwrap()
        .reply
    else {
        panic!("import plan");
    };
    let token_path = Path::new(&plan.custodian_socket).with_extension("token");
    assert_eq!(
        std::fs::metadata(&token_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let token = zeroize::Zeroizing::new(std::fs::read_to_string(&token_path).unwrap());
    let stream = tokio::net::UnixStream::connect(&plan.custodian_socket)
        .await
        .unwrap();
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    let driver = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
        connection.await.unwrap();
    }));
    let value = token_value();
    let request = http::Request::builder()
        .method("PUT")
        .uri(format!("/v1/imports/{}", plan.request))
        .header("host", "localhost")
        .header("authorization", token.as_str())
        .body(Full::new(bytes::Bytes::copy_from_slice(&*value)))
        .unwrap();
    let response = sender.send_request(request).await.unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
    let response = response.into_body().collect().await.unwrap().to_bytes();
    let answer = serde_json::from_slice::<IngestAnswer>(&response).unwrap();
    assert!(
        matches!(answer, IngestAnswer::PendingActivation { .. }),
        "{answer:?}"
    );
    drop(sender);
    drop(driver);
    daemon.stop().await;
    for path in ["endpoint.db", "custodian/custodian.db"] {
        let stored = std::fs::read(state.path().join(path)).unwrap();
        assert!(
            !stored
                .windows(value.len())
                .any(|bytes| bytes == value.as_slice())
        );
    }
}

/// The secret proposal lookup reads only `<handle>.rce` policy records: another file in that
/// directory does not make every proposal unreadable.
#[tokio::test]
async fn a_stray_file_beside_the_policy_records_leaves_proposals_readable() {
    let state = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(state.path()).await;
    let up = up(&daemon).await;
    let Reply::Completed {
        result: SecretPutResult::Handoff(plan),
    } = daemon
        .client
        .call::<ops::SecretPut>(
            &SecretPutRequest {
                mint: None,
                source: Default::default(),
                metadata: import_metadata(&up),
                generate: None,
                exchange: None,
                rotates: None,
            },
            DEADLINE,
        )
        .await
        .unwrap()
        .reply
    else {
        panic!("import plan");
    };
    std::fs::write(
        state.path().join("secret-policies").join("notes.rce"),
        b"not a policy record",
    )
    .unwrap();
    let response = daemon
        .client
        .call::<ops::ProposalGet>(
            &ProposalRequest {
                proposal: plan.proposal.unwrap(),
            },
            DEADLINE,
        )
        .await
        .unwrap();
    let Reply::Completed { result } = response.reply else {
        panic!("activation proposal: {:?}", response.reply);
    };
    assert_eq!(
        result.proposal.decode().unwrap().class,
        rtk_proto::CeremonyClass::SecretActivation
    );
    daemon.stop().await;
}

#[tokio::test]
async fn import_preparation_rejects_an_excessive_ceiling_and_no_recipient() {
    let state = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(state.path()).await;
    let Reply::Completed { result: up } = daemon
        .client
        .call::<ops::Up>(
            &UpRequest {
                broker: None,
                display_name: None,
            },
            DEADLINE,
        )
        .await
        .unwrap()
        .reply
    else {
        panic!("up");
    };
    let base = import_metadata(&up);
    let mut input = base.clone();
    input.policy.q_l = Some(defaults::Q_L_CAP_BITS + 1);
    let error = daemon
        .client
        .call::<ops::SecretPut>(
            &SecretPutRequest {
                mint: None,
                source: Default::default(),
                metadata: input,
                generate: None,
                exchange: None,
                rotates: None,
            },
            DEADLINE,
        )
        .await
        .unwrap_err();
    assert_eq!(
        error.outcome(),
        Outcome::BoundViolated {
            parameter: Param::QL
        }
    );
    let mut input = base;
    input.recipients.clear();
    let response = daemon
        .client
        .call::<ops::SecretPut>(
            &SecretPutRequest {
                mint: None,
                source: Default::default(),
                metadata: input,
                generate: None,
                exchange: None,
                rotates: None,
            },
            DEADLINE,
        )
        .await
        .unwrap();
    assert_eq!(response.reply.outcome(), Some(&Outcome::PolicyDenied));
    daemon.stop().await;
}

#[tokio::test]
async fn explain_secret_hides_custodian_metadata_from_a_non_recipient() {
    let state = tempfile::tempdir().unwrap();
    let (handle, _, _) = existing_handle(state.path(), false).await;
    let daemon = Daemon::start(state.path()).await;
    let response = daemon
        .client
        .call::<ops::Explain>(
            &ExplainRequest {
                target: ExplainTarget::Secret(handle),
                diagram: true,
            },
            DEADLINE,
        )
        .await
        .unwrap();
    assert!(
        matches!(
            response.reply,
            Reply::Reported {
                outcome: Outcome::NotFound,
                result: None,
                ..
            }
        ),
        "non-recipient must not see an existing custodian handle: {response:?}"
    );
    daemon.stop().await;
}

/// The completed result of a reply, or a panic naming the reply.
fn completed<T: std::fmt::Debug>(response: Response<T>) -> T {
    match response.reply {
        Reply::Completed { result } => result,
        reply => panic!("required completed operation, got {reply:?}"),
    }
}

/// DMN-17.5-REMOTE-CUSTODIAN (§17.5 "Any platform, remote custodian": SC-1). A daemon configured
/// with a remote custodian starts no custodian of its own: every gate call goes to that
/// custodian's existing use API, over mutually authenticated TLS with pinned SPKIs, after its
/// signed statement verifies against the configured identity. The daemon reports SC-1 once its KT
/// entry carries that statement, and lists, reads and explains the remote custodian's secrets; what only a custodian on this host
/// can do (ingest, cells) is `capability-absent`. Whoever answers in the
/// custodian's place without its keys gets no call, and the daemon runs at SC-3.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_configured_remote_custodian_serves_the_daemon_over_its_use_api() {
    use rtk_custodian::remote::serve_remote;
    use rtk_net::tls::{SpkiPin, TlsIdentity, TrustRoots};
    let remote_state = tempfile::tempdir().unwrap();
    let directory = remote_state.path().join("custodian");
    rtk_ipc::ensure_secure_socket_dir(&directory).unwrap();
    let machine = MachineId::detect().unwrap();
    let machine_key = MachineKey::load_or_create(&directory.join("machine.key")).unwrap();
    let keys = FileKeyStore::create(
        &directory.join("keys.rce"),
        Unlock::MachineKey(&machine_key),
        Default::default(),
        &machine,
    )
    .unwrap();
    let now = SystemClock.now();
    let custodian = Custodian::open(CustodianConfig {
        deployment_keys: None,
        verifier: None,
        store: StoreConfig::Sqlite(directory.join("custodian.db")),
        key_store: Arc::new(keys),
        clock: Arc::new(SystemClock),
        network: None,
        compute: Arc::new(
            ComputePool::new(NonZeroUsize::MIN, NonZeroUsize::new(16).unwrap()).unwrap(),
        ),
        conformance: ConformanceInput {
            issued_at: now,
            facts: Conformance {
                claimed: CustodianClass::Sc1,
                signed_build_statement: true,
                kt_digest_bound: true,
                every_construction_listed: true,
                reproducible_harness_pass: true,
                pinned_vendor_attestation: false,
                key_build_binding: false,
                attested_until: None,
            },
            build_digest: [7; 32],
            constructions: vec![rtkd_core::custody::REMOTE.into()],
        },
        cells: CellBackend::Unavailable,
        rng: Box::new(OsRng),
        bounds: Default::default(),
        designations: Default::default(),
        reviewed_adapters: Default::default(),
    })
    .await
    .unwrap();
    let recovery = rtk_crypto::X25519Secret::generate(&mut OsRng);
    custodian.pin_remote_backup(recovery.public_key()).unwrap();
    let ca = rtk_testkit::TestCa::new();
    let server = ca.issue_localhost();
    let client = ca.issue_client("rtkd.test");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let serving = tokio::spawn(serve_remote(
        custodian.clone(),
        listener,
        TlsIdentity::from_pkcs8(
            server.chain(),
            zeroize::Zeroizing::new(server.key_der().secret_der().to_vec()),
        )
        .unwrap(),
        TrustRoots::Private(vec![ca.cert_der()]),
        vec![SpkiPin::from_certificate(&client.chain()[0]).unwrap()],
        // This process stands in for the other machine.
        |name| rtk_identity::HostMark::new(name, Some(b"another"), Some(b"another")),
        async {
            let _ = stopped.await;
        },
    ));
    let state = tempfile::tempdir().unwrap();
    let files = tempfile::tempdir().unwrap();
    std::fs::write(files.path().join("ca.der"), ca.cert_der().as_ref()).unwrap();
    std::fs::write(files.path().join("client.der"), client.chain()[0].as_ref()).unwrap();
    std::fs::write(
        files.path().join("client.key"),
        client.key_der().secret_der(),
    )
    .unwrap();
    let identity = custodian.identity();
    let ownership = rtk_custodian::Ownership::sign(
        rtk_custodian::Placement::at(
            SpkiPin::from_certificate(&client.chain()[0]).unwrap().0,
            identity.statement_key,
            |id| rtk_identity::HostMark::new(id, Some(b"another"), None),
        )
        .unwrap(),
        ["fixture-a".into(), "fixture-b".into()],
        &rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::OrgRoot),
    )
    .unwrap()
    .encode()
    .unwrap();
    let configure = |port: u16, pin: [u8; 32]| {
        let toml = format!(
            "[custodian]\nownership = \"{ownership}\"\nendpoint = \"https://127.0.0.1:{port}\"\naddresses = [\"127.0.0.1\"]\nca = \"{ca}\"\nspki = [\"{pin}\", \"{backup}\"]\ncustodian_key = \"{key}\"\nstatement_key = \"{statement}\"\nclient_certificate = \"{certificate}\"\nclient_key = \"{client_key}\"\n",
            ca = files.path().join("ca.der").display(),
            pin = data_encoding::HEXLOWER.encode(&pin),
            backup = "17".repeat(32),
            key = data_encoding::HEXLOWER.encode(&identity.custodian_key.to_bytes()),
            statement = data_encoding::HEXLOWER.encode(&identity.statement_key.to_bytes()),
            certificate = files.path().join("client.der").display(),
            client_key = files.path().join("client.key").display(),
        );
        rtk_ipc::ensure_secure_socket_dir(state.path()).unwrap();
        std::fs::write(state.path().join("daemon.toml"), toml).unwrap();
    };
    let pin = SpkiPin::from_certificate(&server.chain()[0]).unwrap().0;
    let classes = async |daemon: &Daemon| {
        completed(
            daemon
                .client
                .call::<ops::DaemonStatus>(&Empty {}, DEADLINE)
                .await
                .unwrap(),
        )
        .classes
    };
    // One that cannot be reached, a forwarder in front of one that is down, and one that has other
    // keys than the pinned ones: the daemon runs all the same, with no S2.
    let nobody = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed = nobody.local_addr().unwrap().port();
    drop(nobody);
    let forwarder = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hangs_up = forwarder.local_addr().unwrap().port();
    let forwarding = tokio::spawn(async move {
        loop {
            drop(forwarder.accept().await);
        }
    });
    for (port, pin) in [(closed, pin), (hangs_up, pin), (port, [24; 32])] {
        configure(port, pin);
        let daemon = Daemon::start_expecting(state.path(), &daemon_binary().await, false).await;
        let classes = classes(&daemon).await;
        assert_eq!(classes.custodian, CustodianClass::Sc3);
        let guidance = classes.s2_guidance.unwrap_or_default();
        assert!(guidance.contains("has not answered"), "{guidance}");
        daemon.stop().await;
    }
    forwarding.abort();
    configure(port, pin);
    // No custodian runs beside this daemon: its custodian is the remote one, at SC-1.
    let daemon = Daemon::start_expecting(state.path(), &daemon_binary().await, false).await;
    let local = std::fs::read_dir(state.path())
        .unwrap()
        .flatten()
        .any(|entry| entry.file_name() == "custodian");
    assert!(!local, "no local custodian state");
    let up = up(&daemon).await;
    // SC-1 is in force once the principal's KT entry carries the custodian's statement.
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    loop {
        let classes = classes(&daemon).await;
        if classes.custodian == CustodianClass::Sc1 {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "{classes:?}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let (handle, _) = remote_secret(&custodian, up.principal, up.solo.space, now).await;
    let listed = completed(
        daemon
            .client
            .call::<ops::SecretList>(
                &PageRequest {
                    space: None,
                    cursor: None,
                    limit: 10,
                },
                DEADLINE,
            )
            .await
            .unwrap(),
    );
    assert_eq!(
        listed
            .items
            .iter()
            .map(|view| view.handle.decode().unwrap().id())
            .collect::<Vec<_>>(),
        vec![handle],
        "the remote custodian's inventory"
    );
    let view = completed(
        daemon
            .client
            .call::<ops::SecretGet>(&SecretRequest { handle }, DEADLINE)
            .await
            .unwrap(),
    );
    assert_eq!(
        view.handle.decode().unwrap().display_name(),
        "remote fixture"
    );
    // SC-1 lets the daemon ask for a use, and what it has no record of is still not one: the policy
    // it would act by is missing.
    let used = daemon
        .client
        .call::<ops::SecretUse>(
            &SecretUseRequest {
                space: up.solo.space,
                request: RequestId::from_bytes([66; 16]),
                handle,
                use_name: "http-header".into(),
                args: serde_json::json!({}),
                deadline: SystemClock.now().saturating_add(DurationMs::from_mins(1)),
            },
            DEADLINE,
        )
        .await
        .unwrap();
    assert!(
        matches!(
            &used.reply,
            Reply::Reported {
                outcome: Outcome::NotFound,
                ..
            }
        ),
        "{:?}",
        used.reply
    );
    // Ingest stays on the custodian's own host.
    let put = daemon
        .client
        .call::<ops::SecretPut>(
            &SecretPutRequest {
                mint: None,
                source: Default::default(),
                metadata: import_metadata(&up),
                generate: None,
                exchange: None,
                rotates: None,
            },
            DEADLINE,
        )
        .await
        .unwrap();
    assert!(
        matches!(
            put.reply,
            Reply::Reported {
                outcome: Outcome::CapabilityAbsent,
                ..
            }
        ),
        "{:?}",
        put.reply
    );
    // Refused before anything is prepared: no activation proposal or policy record waits.
    assert!(
        std::fs::read_dir(state.path().join("secret-policies"))
            .map(|entries| entries.count() == 0)
            .unwrap_or(true),
        "a refused put leaves no secret record"
    );
    // Only a backup for the locally pinned recovery key can leave, even with an opt-in.
    use rtk_custodian::protocol::{GateAnswer, GateCall};
    let cfg = rtkd_core::config::DaemonConfig::from_toml(
        &std::fs::read_to_string(state.path().join("daemon.toml")).unwrap(),
    )
    .unwrap();
    let (gate, _) = cfg.remote_custodian().unwrap().open().unwrap();
    let digest = Some(custodian.statement().unwrap().statement.digest().unwrap());
    let ask = |recovery| GateCall::BackupCustody {
        recovery,
        declaration: rtk_custodian::keys::BACKUP_DECLARATION.into(),
        standing: [(up.principal, handle, Generation(1))]
            .into_iter()
            .collect(),
    };
    let other = rtk_crypto::X25519Secret::generate(&mut OsRng);
    assert_eq!(
        gate.call(ask(other.public_key()), digest).await.unwrap().0,
        GateAnswer::Refused(Outcome::CapabilityAbsent)
    );
    let (GateAnswer::CustodyBackup(snapshot), _) =
        gate.call(ask(recovery.public_key()), digest).await.unwrap()
    else {
        panic!("sealed backup")
    };
    let (backup, coverage) = *snapshot;
    assert_eq!(
        coverage.included,
        vec![(up.principal, handle, up.solo.space)]
    );
    assert!(rtk_custodian::backup::unwrap_key(&backup, &other).is_err());
    let seed = rtk_custodian::backup::unwrap_key(&backup, &recovery).unwrap();
    let package = files.path().join("backup");
    std::fs::write(
        &package,
        data_encoding::BASE64.encode(&rtk_codec::to_vec(&backup).unwrap()),
    )
    .unwrap();
    let key_file = files.path().join("recovery.key");
    std::io::Write::write_all(
        &mut rtk_crypto::private_fs::create(&key_file).unwrap(),
        seed.as_slice(),
    )
    .unwrap();
    let fresh = rtk_testkit::private_tempdir().unwrap();
    let binary = daemon_binary().await;
    let restore = || {
        Command::new(&binary)
            .args(["remote-custodian", "restore", "--state-dir"])
            .arg(fresh.path())
            .arg("--backup")
            .arg(&package)
            .arg("--key-file")
            .arg(&key_file)
            .output()
            .unwrap()
    };
    let restored = restore();
    assert!(
        restored.status.success(),
        "{}",
        String::from_utf8_lossy(&restored.stderr)
    );
    assert!(
        !restore().status.success(),
        "a second restore cannot overwrite custody"
    );
    let initialized = Command::new(&binary)
        .args(["remote-custodian", "init", "--state-dir"])
        .arg(fresh.path())
        .args(["--url", "https://localhost:8443", "--address", "127.0.0.1"])
        .output()
        .unwrap();
    assert!(
        initialized.status.success(),
        "{}",
        String::from_utf8_lossy(&initialized.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&initialized.stdout).unwrap();
    assert_eq!(
        report["custodian_key"],
        data_encoding::HEXLOWER.encode(&identity.custodian_key.to_bytes())
    );
    assert_eq!(report["states"], "SC-3");
    daemon.stop().await;
    let _ = stop.send(());
    serving.await.unwrap().unwrap();
}

/// A generated token held by `custodian` for `principal` in `space`.
async fn remote_secret(
    custodian: &Custodian,
    principal: PrincipalId,
    space: SpaceId,
    now: Timestamp,
) -> (SecretHandleId, Timestamp) {
    let key = custodian.identity().custodian_key;
    let mut entropy = zeroize::Zeroizing::new([0; 32]);
    OsRng.fill_bytes(&mut *entropy);
    let issuer = rtk_policy::CapabilityIssuer::from_bytes(&entropy);
    let holder = SigningKey::generate(&mut OsRng, KeyClass::Session);
    let mut id = [0; 16];
    OsRng.fill_bytes(&mut id);
    let handle = SecretHandleId::from_bytes(id);
    let expires = now.saturating_add(DurationMs::from_hours(1));
    let policy = UsePolicy {
        handle,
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
            device: None,
            principal,
            agent: false,
            custodian: key.into(),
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
            grown: None,
            mode: BudgetMode::None,
            count: None,
            slices: Vec::new(),
        },
        expires,
        reveal: Reveal::Never,
        acknowledgments: Acknowledgments {
            reviewed_not_tested: true,
            ..Default::default()
        },
        high_value: false,
        require_charged: false,
        require_attested: false,
        q_l: None,
        carry_key: None,
        leak_holders: None,
        revocation_freshness: defaults::REVOCATION_FEED_FRESHNESS,
    };
    let credential = PolicyCredential::mint(
        policy.clone(),
        &issuer,
        holder.verifying_key().to_bytes(),
        now,
        expires,
        &mut OsRng,
    )
    .unwrap();
    let bundle = PolicyBundle {
        pair: None,
        policy,
        root: None,
        relays: Vec::new(),
        token: credential.token().to_bytes(),
        grant: None,
        activation: None,
        grants: Vec::new(),
    }
    .encode()
    .unwrap();
    let creator = CreatorContext {
        principal,
        root: issuer.root().unwrap(),
        source: ValueSource::Stdin,
        unconfined_same_user_agent: false,
    };
    let IngestAnswer::Sealed { payload, .. } = custodian
        .generate(
            &creator,
            rtk_proto::IngestRequest {
                space,
                display_name: "remote fixture".into(),
                kind: SecretKind::Opaque,
                origin: rtk_proto::IngestOrigin::Generate,
                declared_entropy_bits: None,
                policy: bundle,
                recipients: vec![rtk_proto::CustodianRecipient {
                    principal,
                    device: DeviceId::from_bytes([9; 16]),
                    custodian_key: key,
                }],
                value_len: 0,
            },
            GenerateSpec::Token { bytes: 32 },
        )
        .await
    else {
        panic!("custodian generation refused");
    };
    custodian
        .accept(
            payload,
            AcceptFacts {
                repair: None,
                standing: None,
                creator_root: creator.root,
                space,
                sequencer: None,
                origin: rtk_proto::IngestOrigin::Generate,
                relay_signers: Vec::new(),
                activation: None,
                recipient_root: None,
                held_before: false,
            },
        )
        .await
        .unwrap();
    (handle, expires)
}

/// §7.11 MRA-2. Naming a twin is never an opt-in to an unreviewed read.
#[tokio::test]
async fn a_twin_without_signed_release_acceptance_is_absent() {
    let state = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(state.path()).await;
    let mut metadata = import_metadata(&up(&daemon).await);
    metadata.policy.contained_uses.clear();
    metadata.policy.bound_uses = vec![
        serde_json::from_value(serde_json::json!({
            "adapter":"shlink","operation":"health","parameters":{},"charged":false,
            "twin":SecretHandleId::from_bytes([9;16]),
            "destination":{"kind":"origin","origin":"https://short.example"},
            "rate":{"uses":10,"per":60000}
        }))
        .unwrap(),
    ];
    assert_eq!(
        reported(
            daemon
                .client
                .call::<ops::SecretPut>(
                    &SecretPutRequest {
                        mint: None,
                        source: Default::default(),
                        metadata,
                        generate: None,
                        exchange: None,
                        rotates: None,
                    },
                    DEADLINE
                )
                .await
        ),
        Outcome::CapabilityAbsent
    );
    daemon.stop().await;
}

/// Mail has no HTTPS form (PRD §17.6 "Email"): its credential names the submission server for what it
/// sends and the mailbox server for what it reads, and nothing else.
#[cfg(feature = "notify")]
#[tokio::test]
async fn a_mail_credential_names_its_smtp_and_imap_servers() {
    let state = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(state.path()).await;
    let Reply::Completed { result: up } = daemon
        .client
        .call::<ops::Up>(
            &UpRequest {
                broker: None,
                display_name: None,
            },
            DEADLINE,
        )
        .await
        .unwrap()
        .reply
    else {
        panic!("up");
    };
    let put = async |send: &str, receive: &str| {
        let using = |operation: &str, origin: &str| {
            let one = |value: &str| serde_json::json!({"kind": "enumeration", "values": [value]});
            serde_json::json!({
                "adapter": "bridge-platform",
                "operation": operation,
                "parameters": {
                    "platform": one("email"),
                    "account": one("bridge@example.org"),
                    "gateway": one("none"),
                    "gateway_pin": one("public"),
                },
                "charged": false,
                "twin": null,
                "destination": {"kind": "origin", "origin": origin, "method": null, "path_prefix": null},
                "rate": {"uses": 60, "per": 60_000},
            })
        };
        let mut metadata = serde_json::to_value(import_metadata(&up)).unwrap();
        metadata["policy"]["contained_uses"] = serde_json::json!([]);
        metadata["policy"]["bound_uses"] =
            serde_json::json!([using("send", send), using("receive", receive)]);
        daemon
            .client
            .call::<ops::SecretPut>(
                &SecretPutRequest {
                    source: Default::default(),
                    metadata: serde_json::from_value(metadata).unwrap(),
                    generate: None,
                    exchange: None,
                    mint: None,
                    rotates: None,
                },
                DEADLINE,
            )
            .await
    };
    // Only the operator opens a port beside 443 (PRD §17.3), and the refusal has the line to add.
    let open = |ports: &[&str]| {
        std::fs::write(
            state.path().join("custodian-network.rce"),
            rtk_codec::to_vec(&rtkd_core::custody::NetworkProvision {
                ports: ports.iter().map(|port| (*port).to_owned()).collect(),
                ..Default::default()
            })
            .unwrap(),
        )
        .unwrap();
    };
    for (opened, line) in [
        (&[][..], r#""ports": ["smtps:465", "imaps:993"]"#),
        (&["smtps:465"], r#""ports": ["smtps:465", "imaps:993"]"#),
        (
            &["imaps:465", "smtps:993"],
            r#""ports": ["imaps:465", "smtps:993", "smtps:465", "imaps:993"]"#,
        ),
    ] {
        if !opened.is_empty() {
            open(opened);
        }
        let Reply::Reported {
            outcome: Outcome::PolicyDenied,
            reason: Some(reason),
            ..
        } = put("smtps://mail.example.org", "imaps://mail.example.org")
            .await
            .unwrap()
            .reply
        else {
            panic!("a closed port");
        };
        assert!(reason.contains(line), "{reason}");
    }
    open(&["smtps:465", "smtp:587", "imaps:993", "imap:143"]);
    for (send, receive) in [
        ("smtps://mail.example.org", "imaps://mail.example.org"),
        ("smtp://mail.example.org:587", "imap://mail.example.org"),
    ] {
        let answer = put(send, receive).await.unwrap().reply;
        assert!(
            matches!(
                answer,
                Reply::Completed {
                    result: SecretPutResult::Handoff(_)
                }
            ),
            "{send} {receive}: {answer:?}"
        );
    }
    for (send, receive) in [
        ("https://mail.example.org", "imaps://mail.example.org"),
        ("smtps://mail.example.org", "smtps://mail.example.org"),
        ("smtps://mail.example.org:465", "imaps://mail.example.org"),
    ] {
        let answer = put(send, receive).await;
        assert!(
            !matches!(
                &answer,
                Ok(response) if matches!(response.reply, Reply::Completed { .. })
            ),
            "{send} {receive}: {answer:?}"
        );
    }
    daemon.stop().await;
}
