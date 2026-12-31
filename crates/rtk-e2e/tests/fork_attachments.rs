//! PRD §6.6 and §7.9: native fork creation, held attachment uploads and restart recovery.
#![cfg(unix)]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
mod support;

use common::{Backend, Env, Stores, write_config_for};
use rtk_api::{dto::*, ops};
use rtk_crypto::KeyStore;
use rtk_proto::{
    ConsentAction, ConsentDecision, ConsentScope, ConsentSubject, Payload, TextPayload,
};
use rtk_types::{Confidentiality, Discoverability, DurationMs, HasOutcome, Outcome};
use rtkd_core::endpoint::{EndpointRuntime, RemoteBrokerProvision};
use support::{Daemon, Process, WAIT, completed};

async fn keys_released(state: &std::path::Path) {
    let directory = state.join("endpoint");
    let machine = rtk_crypto::MachineId::detect().unwrap();
    let key = rtk_crypto::MachineKey::load_or_create(&directory.join("machine.key")).unwrap();
    tokio::time::timeout(WAIT, async {
        loop {
            match rtk_crypto::FileKeyStore::open(
                &directory.join("keys.rce"),
                rtk_crypto::Unlock::MachineKey(&key),
                &machine,
            ) {
                Ok(store) => {
                    drop(store);
                    break;
                }
                Err(rtk_crypto::KeyStoreError::InUse) => tokio::task::yield_now().await,
                Err(error) => panic!("endpoint key store: {error}"),
            }
        }
    })
    .await
    .unwrap();
}

fn creation() -> SpaceCreateRequest {
    SpaceCreateRequest {
        external_rejoin: false,
        name: "attachment fork".into(),
        template: "template.team".parse().unwrap(),
        confidentiality: Confidentiality::Sealed,
        discoverability: Discoverability::Private,
        required_capabilities: vec![],
        required_proven: Vec::new(),
        keep_little: false,
        default_burn: None,
        retention: None,
        policy: None,
        profile: CryptoProfile::Standard,
        history_policy: HistoryPolicy::None,
        archive_custodians: vec![],
        witnesses: None,
        kt_max_staleness: None,
        verified_within: None,
    }
}

async fn refused_configurations(
    daemon: &Daemon,
    space: rtk_types::SpaceId,
    principal: rtk_types::PrincipalId,
    original: rtk_types::MessageRef,
) {
    use rtk_types::{BurnTrigger, Param, RetentionClass};
    fn refused<T: std::fmt::Debug>(reply: Reply<T>, expected: &Outcome) {
        assert!(
            matches!(&reply, Reply::Reported { outcome, .. } if outcome == expected),
            "{reply:?}"
        );
    }
    let policy = async || {
        completed(daemon.call::<ops::SpaceGet>(&SpaceRequest { space }).await).policy_generation
    };
    let if_generation = policy().await;
    // PC-10/11. The second floor is above the default ceiling, so the
    // default cannot supply a finite limit for acknowledgement-based burn.
    for (days, allowed, default_burn, expected) in [
        (
            1,
            BurnTriggerKind::ViewOnce,
            Some(BurnTrigger::ViewOnce),
            Outcome::BurnConflictsRetentionFloor,
        ),
        (
            100,
            BurnTriggerKind::AfterAck,
            None,
            Outcome::ProhibitedCombination {
                rule: "PC-11".parse().unwrap(),
            },
        ),
    ] {
        let reply = daemon
            .call::<ops::SpacePolicySetEnvelope>(&EnvelopeRequest {
                space,
                if_generation,
                retention: RetentionClass::new(DurationMs::from_days(days), None).unwrap(),
                allowed_triggers: vec![allowed],
                default_burn,
                compact_tombstones: false,
                force_mls_update: false,
                reporting: true,
                auditor: None,
                existing_messages: None,
            })
            .await
            .reply;
        refused(reply, &expected);
        assert_eq!(policy().await, if_generation);
    }
    // PC-09. The issuer must name the bound for the requested rights.
    let grants = async || {
        completed(
            daemon
                .call::<ops::GrantList>(&PageRequest {
                    space: Some(space),
                    ..Default::default()
                })
                .await,
        )
        .items
    };
    let prior = grants().await;
    for (name, hours, parameter) in [
        ("spend", 2, Param::CapabilityTokenLifetimeSensitive),
        ("send", 25, Param::CapabilityTokenLifetime),
    ] {
        let reply = daemon
            .call::<ops::GrantIssue>(&GrantRequest {
                space,
                principal,
                rights: vec![rtk_policy::Right::new(name).unwrap()],
                expiry: rtk_env::Clock::now(&rtk_env::SystemClock)
                    .saturating_add(DurationMs::from_hours(hours)),
                delegable: false,
                thread: None,
            })
            .await
            .reply;
        assert!(
            matches!(reply, Reply::Reported { outcome: Outcome::BoundViolated {parameter: p}, .. } if p == parameter),
            "{reply:?}"
        );
        assert_eq!(grants().await, prior);
    }
    // T-PC-04/08/13/81. The same invalid policy must stop before preview,
    // creation, template application or fork can leave a new space behind.
    let spaces = async || {
        completed(daemon.call::<ops::SpaceList>(&PageRequest::default()).await)
            .items
            .into_iter()
            .map(|view| view.space)
            .collect::<std::collections::BTreeSet<_>>()
    };
    let before = spaces().await;
    assert!(before.contains(&space));
    let mut hybrid = creation();
    hybrid.profile = CryptoProfile::LongTermConfidential;
    let mut stale = creation();
    stale.kt_max_staleness = Some(DurationMs::from_hours(48));
    for (create, expected) in [
        (hybrid, Outcome::UnsupportedRequirementUnqualified),
        (
            stale,
            Outcome::BoundViolated {
                parameter: rtk_types::Param::KtMaxStaleness,
            },
        ),
    ] {
        let update = SpaceUpdateRequest {
            space,
            if_generation,
            profile: Some(create.profile),
            kt_max_staleness: create.kt_max_staleness,
            confidentiality: None,
            discoverability: None,
            retention: None,
            required_capabilities: None,
            required_proven: vec![],
            policy: None,
            history_policy: None,
            archive_custodians: None,
            witnesses: None,
            verified_within: None,
            goes_public: false,
            register_writers: None,
            linked_ceiling: None,
        };
        refused(
            daemon.call::<ops::SpaceUpdate>(&update).await.reply,
            &expected,
        );
        assert_eq!(policy().await, if_generation);
        let template = TemplateApplyRequest {
            create: create.clone(),
        };
        for action in [
            PreflightAction::Space(create.clone()),
            PreflightAction::Template(template.clone()),
        ] {
            let reply = daemon
                .call::<ops::Preflight>(&PreflightRequest {
                    action,
                    cached_only: true,
                })
                .await
                .reply;
            refused(reply, &expected);
        }
        let args = serde_json::to_string(&create).unwrap();
        let (status, envelope) = daemon
            .cli(&["space", "create", "--args", &args], None)
            .await;
        assert!(!status.success());
        assert_eq!(envelope["reply"]["outcome"], expected.to_string());
        let reply = daemon.call::<ops::SpaceCreate>(&create).await.reply;
        refused(reply, &expected);
        let reply = daemon.call::<ops::TemplateApply>(&template).await.reply;
        refused(reply, &expected);
        let reply = daemon
            .call::<ops::SpaceFork>(&ForkRequest {
                create,
                sources: vec![original],
            })
            .await
            .reply;
        refused(reply, &expected);
        assert_eq!(spaces().await, before);
    }
}

async fn fork_attachments(backend: Backend) {
    let env = Env::new(backend).await.expect("PostgreSQL is required");
    let state = tempfile::tempdir().unwrap();
    let runtime = EndpointRuntime::open(state.path()).await.unwrap();
    let now = runtime.endpoint().now();
    runtime
        .endpoint()
        .configure_consent(
            Some(rtk_proto::ConsentManifest {
                principal: runtime.principal(),
                version: 1,
                base_version: None,
                rules: vec![
                    rtk_proto::ConsentRule::new(
                        ConsentSubject::Anyone,
                        ConsentAction::Derivatives,
                        ConsentDecision::Allow,
                        None,
                        ConsentScope::Global,
                        Some(now.saturating_add(DurationMs::from_days(1))),
                        false,
                        None,
                        None,
                    )
                    .unwrap(),
                ],
                issued_at: now,
            }),
            None,
        )
        .await
        .unwrap();
    let identity = runtime.endpoint().identity().await.unwrap();
    let anchor = runtime.broker_anchor().await.unwrap();
    drop(runtime);
    keys_released(state.path()).await;
    // Team creation consumes the org's authenticated controller-placement declaration.
    // Supply it through the same public verifier as a provisioned deployment; the daemon's
    // default, unclassified local agent remains unable to create a multi-party space.
    let key_directory = state.path().join("endpoint");
    let machine = rtk_crypto::MachineId::detect().unwrap();
    let unlock =
        rtk_crypto::MachineKey::load_or_create(&key_directory.join("machine.key")).unwrap();
    let store = rtk_crypto::FileKeyStore::open(
        &key_directory.join("keys.rce"),
        rtk_crypto::Unlock::MachineKey(&unlock),
        &machine,
    )
    .unwrap();
    let root = store.signing_key("daemon-org-root").unwrap().unwrap();
    let separation = rtk_types::ControllerSeparation::Cc2;
    let posture = rtk_proto::Signed::sign(
        rtk_sdk::MemberPosture {
            principal: identity.credential.statement.principal_id,
            device: identity.certificate.statement.device,
            generation: rtk_types::Generation(1),
            at: now,
            expires: now.saturating_add(DurationMs::from_days(1)),
            declaration: rtk_policy::MemberDeclaration {
                controller_separation: separation,
                ..Default::default()
            },
            controllers: identity
                .credential
                .statement
                .controller_set
                .as_ref()
                .unwrap()
                .keys()
                .iter()
                .cloned()
                .map(|key| rtk_sdk::ControllerLocation {
                    key,
                    separation,
                    on_agent_host: false,
                })
                .collect(),
            issued: None,
        },
        &root,
    )
    .unwrap();
    drop(root);
    drop(store);
    let broker_state = env.path("fork-broker");
    std::fs::create_dir_all(&broker_state).unwrap();
    std::fs::write(
        broker_state.join("kt-bootstrap-0.rce"),
        rtk_codec::to_vec(&rtk_kt::KtEntry {
            principal: identity.credential.statement.principal_id,
            devices: vec![identity.certificate.statement],
            custodian_keys: vec![],
            credentials: vec![identity.credential.statement.clone()],
            controller_set: identity.credential.statement.controller_set,
            attributes: vec![],
        })
        .unwrap(),
    )
    .unwrap();
    let broker_key = rtk_broker::BrokerKeys::load_or_create(&broker_state, "rtk.broker.kt")
        .unwrap()
        .verifying_key();
    let config = write_config_for(&env, &broker_state, &Stores::main(&env), &[&anchor], "");
    let (_broker, address, mode) =
        Process::broker(&config, &env.path("captures"), None, false).await;
    assert_eq!(mode, "Serving");
    let remote = RemoteBrokerProvision {
        server_rotations: Vec::new(),
        endpoint: format!("wss://{address}/v1/ws"),
        ca: env.ca.cert_der().to_vec(),
        broker: broker_key,
        anchor,
        addresses: vec![address.ip()],
        behind_proxy: false,
    };
    std::fs::write(
        state.path().join("remote-broker.rce"),
        rtk_codec::to_vec(&remote).unwrap(),
    )
    .unwrap();
    let runtime = EndpointRuntime::open(state.path()).await.unwrap();
    runtime.start_remote_broker(&remote.endpoint).await.unwrap();
    runtime.endpoint().record_posture(posture).await.unwrap();
    let source = runtime
        .endpoint()
        .create_space(
            rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Team),
            rtk_sdk::SpaceKind::Group,
        )
        .await
        .unwrap();
    runtime.publish_space(source).await.unwrap();
    let client = runtime.sequencer().await.unwrap();
    client.refresh_authority().await.unwrap();
    let consent = runtime
        .endpoint()
        .publish_derivative_consent(source, rtk_proto::DerivativeValue::Allow)
        .await
        .unwrap();
    client.wait_accepted(consent, WAIT).await.unwrap();
    let info = runtime.endpoint().space_info(source).await.unwrap();
    let expected = [
        b"first independently encrypted attachment".repeat(4000),
        b"second attachment".to_vec(),
    ];
    let mut compose = rtk_sdk::Compose::new(
        source,
        info.main_thread,
        Payload::Text(TextPayload {
            text: "fork source".into(),
            supersedes: None,
        }),
    );
    compose.derivative_policy.project = rtk_proto::DerivativeValue::Allow;
    let mut source_hashes = Vec::new();
    for (index, bytes) in expected.iter().enumerate() {
        let attachment = runtime
            .endpoint()
            .prepare_attachment(
                source,
                std::io::Cursor::new(bytes.clone()),
                format!("part-{index}.txt"),
                "text/plain".into(),
                bytes.len() as u64,
                client.as_ref(),
            )
            .await
            .unwrap();
        source_hashes.push(attachment.info().ciphertext_hash);
        compose.attachments.push(attachment);
    }
    let outbox = runtime.endpoint().send(compose).await.unwrap();
    client.wait_accepted(outbox, WAIT).await.unwrap();
    let original = runtime.endpoint().sent_ref(outbox).await.unwrap();
    // T-DOD-2. Keep both inputs across restart for the local API and CLI.
    let native = runtime.endpoint().create_locator(original).await.unwrap();
    assert_eq!(
        runtime
            .endpoint()
            .resolve_locator(native.clone())
            .await
            .unwrap(),
        rtk_sdk::LocatorResolution::Resolved(original)
    );
    let mut unknown = rtk_sdk::parse_locator(&native).unwrap();
    unknown.key_id.0[0] ^= 1;
    let hidden = rtk_sdk::native_locator(&unknown);
    assert_eq!(
        runtime
            .endpoint()
            .resolve_locator(hidden.clone())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotVisible
    );
    let mut rights = runtime
        .endpoint()
        .authority_view(source, runtime.principal())
        .await
        .unwrap()
        .rights;
    rights.insert(rtk_policy::Right::new("project").unwrap());
    let grant = runtime
        .endpoint()
        .publish_authority(
            source,
            runtime.principal(),
            rtk_sdk::AuthorityRules {
                rights: Some(rights),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    client.wait_accepted(grant, WAIT).await.unwrap();
    client.stop().await.unwrap();
    // Interrupt the fork between its atomic seed transaction and blob transfer. Neither
    // publication nor a later process may send a draft with missing attachments.
    let pending = runtime
        .endpoint()
        .fork_space(
            vec![original],
            rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Team),
            rtk_sdk::space_management::CreationOptions {
                name: "interrupted fork".into(),
                policy: None,
                confidentiality: Confidentiality::Sealed,
                discoverability: Discoverability::Private,
                default_burn: None,
                retention: None,
                group: Default::default(),
                witness_k: None,
                kt_max_staleness: None,
                verified_within: None,
            },
            false,
        )
        .await
        .unwrap();
    assert!(
        runtime
            .endpoint()
            .outbox_batch(32)
            .await
            .unwrap()
            .iter()
            .all(|(_, send)| send.header.statement.space != pending)
    );
    assert!(
        runtime
            .endpoint()
            .history(pending)
            .await
            .unwrap()
            .is_empty()
    );
    drop(client);
    drop(runtime);
    keys_released(state.path()).await;

    let mut daemon = Daemon::resume(state).await;
    let up = completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: Some(remote.endpoint.clone()),
                display_name: None,
            })
            .await,
    );
    let parity = daemon
        .evidence_case("parity/locator.resolve", &["locator"])
        .await;
    for url in [&native, &hidden] {
        let request = LocatorResolveRequest {
            locator: Rce::new(&rtk_sdk::parse_locator(url).unwrap()).unwrap(),
        };
        let api = daemon.call::<ops::LocatorResolve>(&request).await;
        let (status, envelope) = daemon.cli(&["open", url], None).await;
        let cli: Response<LocatorView> = serde_json::from_value(envelope).unwrap();
        if url == &native {
            assert!(status.success());
            for result in [completed(api), completed(cli)] {
                assert!(
                    matches!(result, LocatorView::Message { message, edited: None } if message.message == original)
                );
            }
        } else {
            assert!(!status.success());
            for reply in [api.reply, cli.reply] {
                assert!(matches!(
                    reply,
                    Reply::Reported {
                        outcome: Outcome::NotVisible,
                        ..
                    }
                ));
            }
        }
    }
    parity.passed();
    let explain = daemon.evidence_case("explain/locator", &["locator"]).await;
    let target =
        ExplainTarget::Locator(Rce::new(&rtk_sdk::parse_locator(&native).unwrap()).unwrap());
    let args = serde_json::to_string(&ExplainRequest {
        target: target.clone(),
        diagram: false,
    })
    .unwrap();
    let (status, envelope) = daemon.cli(&["explain", "--args", &args], None).await;
    assert!(status.success(), "{envelope}");
    let explained: ExplainResult = completed(serde_json::from_value(envelope).unwrap());
    assert_eq!(explained.target, target);
    assert!(explained.generation.is_some());
    explain.passed();

    refused_configurations(&daemon, source, up.principal, original).await;
    let fork = completed(
        daemon
            .call::<ops::SpaceFork>(&ForkRequest {
                create: creation(),
                sources: vec![original],
            })
            .await,
    )
    .space;
    let mut listed = creation();
    listed.discoverability = Discoverability::Listed;
    let proposal = daemon
        .call::<ops::SpaceFork>(&ForkRequest {
            create: listed,
            sources: vec![original],
        })
        .await;
    assert!(
        matches!(
            proposal.reply,
            Reply::Reported {
                outcome: Outcome::CeremonyRequired,
                ..
            }
        ),
        "private-to-listed copying needs declassification even when the confidentiality label is unchanged: {proposal:?}"
    );
    for destination in [pending, fork] {
        tokio::time::timeout(WAIT, async {
            loop {
                let found = completed(
                    daemon
                        .call::<ops::MessageSearch>(&SearchRequest {
                            space: Some(destination),
                            query: "fork source".into(),
                            page: PageRequest {
                                space: Some(destination),
                                cursor: None,
                                limit: 10,
                            },
                        })
                        .await,
                );
                if !found.items.is_empty() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap();
    }
    // Inspect the public SDK history only after releasing the daemon's store. Actual
    // content reads below go through the newly restarted daemon's authenticated local API.
    drop(daemon.process.take());
    keys_released(daemon.state.path()).await;
    let runtime = EndpointRuntime::open(daemon.state.path()).await.unwrap();
    runtime.start_remote_broker(&remote.endpoint).await.unwrap();
    let mut copies = Vec::new();
    for destination in [pending, fork] {
        let copy = tokio::time::timeout(WAIT, async {
            loop {
                let history = runtime.endpoint().history(destination).await.unwrap();
                if let Some(entry) = history
                    .into_iter()
                    .find(|entry| entry.kind == rtk_types::Kind::External)
                {
                    break entry.message;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let body = runtime.endpoint().body(copy).await.unwrap();
        assert_eq!(body.attachments.len(), 2);
        for (index, attachment) in body.attachments.iter().enumerate() {
            assert_ne!(attachment.ciphertext_hash, source_hashes[index]);
        }
        let content = runtime.endpoint().derived_content(copy).await.unwrap();
        assert_eq!(content.manifest.statement.selection.sources, vec![original]);
        assert!(matches!(&content.payloads[0], Payload::Text(text) if text.text == "fork source"));
        copies.push(copy);
    }
    // Consent may tighten while a seed is still waiting for attachment transfer. The
    // source refusal must hold this copy without preventing broker attachment on restart.
    let refused_fork = runtime
        .endpoint()
        .fork_space(
            vec![original],
            rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Team),
            rtk_sdk::space_management::CreationOptions {
                name: "consent withdrawn before upload".into(),
                policy: None,
                confidentiality: Confidentiality::Sealed,
                discoverability: Discoverability::Private,
                default_burn: None,
                retention: None,
                group: Default::default(),
                witness_k: None,
                kt_max_staleness: None,
                verified_within: None,
            },
            false,
        )
        .await
        .unwrap();
    let narrowed = runtime
        .endpoint()
        .publish_derivative_consent(source, rtk_proto::DerivativeValue::Deny)
        .await
        .unwrap();
    runtime
        .sequencer()
        .await
        .unwrap()
        .wait_accepted(narrowed, WAIT)
        .await
        .unwrap();
    runtime.sequencer().await.unwrap().stop().await.unwrap();
    drop(runtime);
    keys_released(daemon.state.path()).await;
    daemon.restart().await;
    completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: Some(remote.endpoint),
                display_name: None,
            })
            .await,
    );
    let refused_copy = completed(
        daemon
            .call::<ops::MessageSearch>(&SearchRequest {
                space: Some(refused_fork),
                query: "fork source".into(),
                page: PageRequest {
                    space: Some(refused_fork),
                    cursor: None,
                    limit: 10,
                },
            })
            .await,
    );
    assert!(
        refused_copy.items.is_empty(),
        "withdrawing consent must keep the pending copy unsent"
    );
    let sent = daemon
        .call::<ops::MessageSend>(
            &serde_json::from_value(serde_json::json!({
                "space": source, "text": "ordinary delivery after held fork recovery",
                "idempotency_key": rtk_types::RequestId::from_bytes([241; 16]),
            }))
            .unwrap(),
        )
        .await;
    assert!(
        matches!(
            sent.reply,
            Reply::Completed { .. }
                | Reply::Reported {
                    outcome: Outcome::DurablyQueued,
                    ..
                }
        ),
        "{sent:?}"
    );
    tokio::time::timeout(WAIT, async {
        loop {
            let delivered = completed(
                daemon
                    .call::<ops::MessageSearch>(&SearchRequest {
                        space: Some(source),
                        query: "ordinary delivery after held fork recovery".into(),
                        page: PageRequest {
                            space: Some(source),
                            cursor: None,
                            limit: 10,
                        },
                    })
                    .await,
            );
            if !delivered.items.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    for copy in copies {
        let message = completed(
            daemon
                .call::<ops::MessageRead>(&MessageRequest { message: copy })
                .await,
        );
        assert_eq!(message.attachments.len(), 2);
        assert_eq!(message.text.as_deref(), Some("fork source"));
        let found = completed(
            daemon
                .call::<ops::MessageSearch>(&SearchRequest {
                    space: Some(copy.space),
                    query: "fork source".into(),
                    page: PageRequest {
                        space: Some(copy.space),
                        cursor: None,
                        limit: 10,
                    },
                })
                .await,
        );
        assert_eq!(
            found
                .items
                .iter()
                .map(|item| item.message)
                .collect::<Vec<_>>(),
            vec![copy]
        );
        for (index, bytes) in expected.iter().enumerate() {
            let chunk = completed(
                daemon
                    .call::<ops::AttachmentRead>(&AttachmentReadRequest {
                        message: copy,
                        index: index as u32,
                        offset: 0,
                        length: bytes.len() as u32,
                    })
                    .await,
            );
            assert_eq!(&chunk.data, bytes);
            assert!(chunk.complete);
        }
    }
    // A source burn must also block a later native fork, before any upload or seed send.
    completed(
        daemon
            .call::<ops::Burn>(&BurnRequest {
                message: original,
                preserve_for_report: None,
            })
            .await,
    );
    let refused = daemon
        .call::<ops::SpaceFork>(&ForkRequest {
            create: creation(),
            sources: vec![original],
        })
        .await;
    assert!(
        matches!(
            refused.reply,
            Reply::Reported {
                outcome: Outcome::TargetBurned,
                ..
            }
        ),
        "{refused:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_fork_attachments_on_sqlite() {
    fork_attachments(Backend::Sqlite).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_fork_attachments_on_postgresql() {
    fork_attachments(Backend::Postgres).await;
}
