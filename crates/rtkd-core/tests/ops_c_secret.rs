#![cfg(unix)]
//! Metadata reads cross the local HTTP API and the real custodian child. The populated-state
//! fixture uses the custodian's public generate/accept API before starting the daemon; it never
//! invents a database row or sends a value to the endpoint (PRD §7.11, §21.1).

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

struct Daemon {
    child: Child,
    client: LocalClient,
}

impl Daemon {
    async fn start(state: &Path) -> Self {
        use std::io::Write;
        let binary = daemon_binary().await;
        let mut seed = zeroize::Zeroizing::new([0; 32]);
        OsRng.fill_bytes(&mut *seed);
        let (_, token) = rtkd_core::api::bootstrap_token(seed.clone()).unwrap();
        let mut child = Command::new(binary)
            .args(["run", "--state-dir"])
            .arg(state)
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
        let mut daemon = Self { child, client };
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
                    assert!(result.running.contains(&DaemonRole::Custodian));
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

    let directory = state.join("custodian");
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
        gate_minted_lifetime: CustodianConfig::DEFAULT_GATE_MINTED_LIFETIME,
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
        policy,
        root: None,
        relays: Vec::new(),
        token: credential.token().to_bytes(),
        grant: None,
    }
    .encode()
    .unwrap();
    let creator = CreatorContext {
        principal,
        root: issuer.root().unwrap(),
        source: ValueSource::Stdin,
        unconfined_same_user_agent: false,
    };
    let space = SpaceId::from_bytes([18; 16]);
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
                creator_root: creator.root,
                space,
                sequencer: None,
                twin_of: None,
                origin: rtk_proto::IngestOrigin::Generate,
                relay_signers: Vec::new(),
                activation: None,
            },
        )
        .await
        .unwrap();
    (handle, expires, space)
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
    assert_eq!(trace.mode, SecretMode::Contained);
    assert_eq!(trace.budget_mode, SecretBudgetMode::None);
    assert_eq!(trace.spending, 0);
    assert_eq!(trace.creation_path, rtk_proto::IngestOrigin::Generate);
    assert!(trace.uses.is_empty());
    assert!(explanation.detail.as_ref().unwrap()["observed"]["policy"].is_object());
    assert!(explanation.mermaid.is_some());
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
    assert!(preview.secrets[0].outcome.is_none());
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

#[tokio::test]
async fn secret_revoke_requires_the_broker_secret_authority_record() {
    let state = tempfile::tempdir().unwrap();
    let (handle, _, _) = existing_handle(state.path(), true).await;
    let daemon = Daemon::start(state.path()).await;
    let response = daemon
        .client
        .call::<ops::SecretRevoke>(&SecretRequest { handle }, DEADLINE)
        .await
        .unwrap();
    assert!(
        matches!(
            &response.reply,
            Reply::Reported {
                outcome: Outcome::NotFound,
                ..
            }
        ),
        "revoke response: {:?}",
        response.reply
    );
    daemon.stop().await;
}

#[tokio::test]
async fn secret_reveal_requires_the_daemon_policy_record() {
    let state = tempfile::tempdir().unwrap();
    let (handle, _, _) = existing_handle(state.path(), true).await;
    let daemon = Daemon::start(state.path()).await;
    let recipient = PrincipalId::from_bytes([0; 16]);
    let response = daemon
        .client
        .call::<ops::SecretReveal>(&SecretRevealRequest { handle, recipient }, DEADLINE)
        .await
        .unwrap();
    assert!(
        matches!(
            &response.reply,
            Reply::Reported {
                outcome: Outcome::NotFound,
                ..
            }
        ),
        "reveal response: {:?}",
        response.reply
    );
    daemon.stop().await;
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
    // Token imports are single-line. Encode the deterministic, quota-supporting fixture
    // in the declared token alphabet rather than allowing a forbidden newline.
    let prefix = b"Aa0_";
    let mut metadata = import_metadata(&up);
    metadata.value_len = (prefix.len() + data_encoding::BASE64URL_NOPAD.encode_len(32)) as u64;
    let Reply::Completed { result: plan } = daemon
        .client
        .call::<ops::SecretPut>(&SecretPutRequest { metadata }, DEADLINE)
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
    // PRD §7.11: accidental patterns in random input must not invalidate this fixture.
    let entropy = zeroize::Zeroizing::new(std::array::from_fn::<_, 32, _>(|index| {
        (index as u8).wrapping_mul(7).wrapping_add(128)
    }));
    let encoded = zeroize::Zeroizing::new(data_encoding::BASE64URL_NOPAD.encode(&*entropy));
    let mut value = zeroize::Zeroizing::new(prefix.to_vec());
    value.extend_from_slice(encoded.as_bytes());
    let request = http::Request::builder()
        .method("PUT")
        .uri(format!("/v1/imports/{}", plan.request))
        .header("host", "localhost")
        .header("authorization", token.as_str())
        .body(Full::new(bytes::Bytes::copy_from_slice(&value)))
        .unwrap();
    let response = sender.send_request(request).await.unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
    let response = response.into_body().collect().await.unwrap().to_bytes();
    let answer = serde_json::from_slice::<IngestAnswer>(&response).unwrap();
    let observation = match &answer {
        IngestAnswer::Refused(outcome) => format!("refused: {outcome}"),
        IngestAnswer::PendingActivation { .. } => "pending activation".into(),
        IngestAnswer::NeedsPolicy { .. } => "needs policy".into(),
        IngestAnswer::Sealed { .. } => "sealed without activation".into(),
    };
    assert!(
        matches!(answer, IngestAnswer::PendingActivation { .. }),
        "{observation}"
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

#[tokio::test]
async fn import_preparation_rejects_excessive_ceiling_and_wrong_recipient() {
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
        .call::<ops::SecretPut>(&SecretPutRequest { metadata: input }, DEADLINE)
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
        .call::<ops::SecretPut>(&SecretPutRequest { metadata: input }, DEADLINE)
        .await
        .unwrap();
    assert!(matches!(
        response.reply,
        Reply::Reported {
            outcome: Outcome::NotAdmitted,
            ..
        }
    ));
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
