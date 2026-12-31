#![cfg(unix)]
//! Daemon explain and preflight contracts over a native broker (PRD §21.1, §21.5), and the
//! daemon status that makes an item its broker client could not handle visible: a delivery it
//! could not apply, or a queued message it could not prepare (P8, §21.3).
#[path = "support/governance.rs"]
mod governance;
#[path = "support/ops_l_api.rs"]
mod support;

use rtk_api::{dto::*, ops};
use rtk_types::{ConfidentialityLabel, DurationMs, EffectClass, HasOutcome, Outcome, RequestId};
use support::{Api, completed};

fn fixture<T: serde::de::DeserializeOwned>(operation: &str) -> T {
    let corpus: serde_json::Value =
        serde_json::from_slice(include_bytes!("../../rtk-api/tests/golden/requests.json")).unwrap();
    serde_json::from_value(corpus[operation].clone()).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn preflight_covers_every_action_without_committing_or_consuming_state() {
    use rtk_store::JournalStore;
    let (state, runtime, server, space, info) = support::broker_runtime().await;
    let api = Api::start(state.path(), runtime.clone()).await;
    let now = runtime.endpoint().now();
    let expiry = now.saturating_add(DurationMs::from_mins(20));
    let mut send: MessageSendRequest = fixture("message.send");
    send.space = space;
    send.thread = Some(info.main_thread);
    send.text = "preflight must not send this".into();
    let mut link: LinkCreateRequest = fixture("link.create");
    link.space = space;
    link.expiry = Some(expiry);
    let mut webhook: WebhookRegisterRequest = fixture("webhook.register");
    webhook.space = space;
    webhook.kind = WebhookKind::MemberDelivery;
    webhook.device = Some(runtime.device());
    webhook.sink_url = Some("https://example.org/webhook".into());
    webhook.expiry = Some(expiry);
    let mut bridge: BridgeAttachRequest = fixture("bridge.attach");
    bridge.space = space;
    let mut notify: NotifyAddRequest = fixture("notify.add");
    notify.platform = Platform::Voice;
    notify.destinations = vec![NotifySpace {
        space,
        space_alias: "solo".into(),
    }];
    let mut secret: SecretPutRequest = fixture("secret.put");
    secret.metadata.space = space;
    secret.metadata.recipients = vec![runtime.principal()];
    secret.metadata.policy.expiry = expiry;
    secret.metadata.policy.bound_uses.clear();
    secret.metadata.policy.contained_uses = vec![serde_json::from_value(serde_json::json!({
        "form": {"kind": "http-header", "name": "authorization"},
        "destination": {"kind": "origin", "origin": "https://example.org", "method": "GET", "path_prefix": "/"},
        "rate": {"uses": 1, "per": 60_000}
    })).unwrap()];
    let mut use_secret: SecretUseRequest = fixture("secret.use");
    use_secret.space = space;
    use_secret.use_name = "http-header".into();
    use_secret.deadline = expiry;
    let mut create: SpaceCreateRequest = fixture("space.create");
    create.template = "template.solo".parse().unwrap();
    create.name = "preview only".into();
    create.discoverability = rtk_types::Discoverability::Private;
    let mut request: RequestSubmitRequest = fixture("request.submit");
    request.space = space;
    request.thread = info.main_thread;
    request.operation = "send".into();
    request.args = serde_json::json!("preview");
    request.deadline = expiry;
    request.capability_ref = None;
    let primary =
        rtk_store::SqliteJournalStore::open(state.path().join("broker/authority.db")).unwrap();
    let evidence =
        rtk_store::SqliteJournalStore::open(state.path().join("broker/evidence.db")).unwrap();
    let scope = rtk_proto::Scope::Space(space);
    let before_heads = (
        primary.head(scope).await.unwrap(),
        evidence.head(scope).await.unwrap(),
    );
    let before_history = runtime.endpoint().history(space).await.unwrap();
    let before_outbox = runtime.endpoint().outbox_batch(128).await.unwrap();
    let before_spaces = runtime.endpoint().spaces().await.unwrap();
    let live = completed(
        api.call::<ops::Preflight>(&PreflightRequest {
            action: PreflightAction::Send(send.clone()),
            cached_only: false,
        })
        .await,
    );
    assert!(!live.cached_only);
    assert!(
        !live
            .unknown
            .iter()
            .any(|item| item.contains("published consent refresh"))
    );
    assert!(!live.label_history.is_empty());
    // Isolate cached calls from the session's own writes. Each observer stays open
    // throughout, so data_version detects even a commit subsequently undone.
    runtime.shutdown().await;
    let stores = [
        "endpoint.db",
        "broker/primary.db",
        "broker/authority.db",
        "broker/evidence.db",
    ]
    .map(|name| {
        let path = state.path().join(name);
        let db = rusqlite::Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        (path, db)
    });
    let persisted = || {
        stores.each_ref().map(|(path, db)| {
            let version: i64 = db
                .query_row("PRAGMA data_version", [], |r| r.get(0))
                .unwrap();
            let bytes = std::fs::read(path).unwrap();
            let wal = std::fs::read(path.with_extension("db-wal")).unwrap_or_else(|error| {
                assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
                Vec::new()
            });
            (
                version,
                rtk_crypto::sha256(&bytes),
                rtk_crypto::sha256(&wal),
            )
        })
    };
    let before_cached = persisted();
    let mut bad_reply = send.clone();
    bad_reply.automatic = Some(true);
    bad_reply.reply_to = None;
    let invalid = api
        .call::<ops::Preflight>(&PreflightRequest {
            action: PreflightAction::Send(bad_reply),
            cached_only: true,
        })
        .await;
    assert!(matches!(
        invalid.reply,
        Reply::Reported {
            outcome: Outcome::Malformed,
            ..
        }
    ));
    let mut explicit = request.clone();
    explicit.targets = vec![runtime.principal()];
    let targeted = completed(
        api.call::<ops::Preflight>(&PreflightRequest {
            action: PreflightAction::Request(explicit),
            cached_only: true,
        })
        .await,
    );
    assert_eq!(targeted.recipients.len(), 1);
    assert_eq!(targeted.recipients[0].principal, runtime.principal());
    assert_eq!(targeted.recipients[0].flagged, Prediction::Unknown);
    for action in [
        PreflightAction::Send(send),
        PreflightAction::Link(link),
        PreflightAction::Webhook(webhook.clone()),
        PreflightAction::Bridge(bridge),
        PreflightAction::Notify(notify),
        PreflightAction::Secret(secret),
        PreflightAction::SecretUse(use_secret),
        PreflightAction::Space(create.clone()),
        PreflightAction::Template(TemplateApplyRequest { create }),
        PreflightAction::Request(request),
    ] {
        let response = api
            .call::<ops::Preflight>(&PreflightRequest {
                action: action.clone(),
                cached_only: true,
            })
            .await;
        match action {
            PreflightAction::Bridge(_) if !cfg!(feature = "notify") => assert!(matches!(
                response.reply,
                Reply::Reported {
                    outcome: Outcome::CapabilityAbsent,
                    ..
                }
            )),
            PreflightAction::Bridge(_) => {
                // The fixture asks a solo space to attach a notify-mode bridge, which is not an
                // attachment: the prediction says so, and a ceremony would be required.
                let result = completed(response);
                let registration = result.registration.unwrap();
                assert_eq!(registration.kind, Some(RegistrationKind::Bridge));
                assert!(registration.forbidding_rule.is_some());
                assert!(result.approval_required && result.ceremony_required);
                assert_eq!(result.effect, EffectClass::E3);
                assert!(
                    result
                        .unavailable
                        .iter()
                        .any(|guarantee| guarantee.outcome == Outcome::PolicyDenied)
                );
            }
            PreflightAction::Notify(_) if !cfg!(feature = "voice") => assert!(matches!(
                response.reply,
                Reply::Reported {
                    outcome: Outcome::CapabilityAbsent,
                    ..
                }
            )),
            PreflightAction::SecretUse(_) => assert!(
                matches!(
                    response.reply,
                    Reply::Reported {
                        outcome: Outcome::TargetUnavailable,
                        ..
                    }
                ),
                "{response:?}"
            ),
            other => {
                assert!(
                    matches!(&response.reply, Reply::Completed { .. }),
                    "{other:?}: {response:?}"
                );
                let result = completed(response);
                assert!(result.advisory && result.cached_only, "{other:?}");
                assert_ne!(result.snapshot.0, [0; 32]);
                match other {
                    PreflightAction::Send(_) => {
                        assert_eq!(result.effect, EffectClass::E1);
                        assert_eq!(result.recipients.len(), 1);
                        assert_eq!(result.recipients[0].reached, Prediction::Unknown);
                    }
                    PreflightAction::Link(_) => {
                        let registration = result.registration.unwrap();
                        assert_eq!(registration.level, Some(rtk_types::LinkLevel::L0));
                        assert_eq!(registration.disclosure, "instructions only");
                    }
                    PreflightAction::Webhook(_) => {
                        let registration = result.registration.unwrap();
                        assert_eq!(
                            registration.kind,
                            Some(RegistrationKind::Webhook(WebhookKind::MemberDelivery))
                        );
                        assert_eq!(registration.readers, vec![runtime.principal()]);
                    }
                    PreflightAction::Notify(_) => {
                        assert!(matches!(
                            result.registration.unwrap().kind,
                            Some(RegistrationKind::Notify)
                        ));
                    }
                    PreflightAction::Secret(_) => {
                        assert!(
                            result
                                .unknown
                                .iter()
                                .any(|item| item.contains("organization custody floor"))
                        );
                        assert_eq!(result.secrets.len(), 1);
                        assert_eq!(result.secrets[0].principal, runtime.principal());
                        assert_eq!(result.secrets[0].mode, SecretMode::Contained);
                        assert!(result.secrets[0].reveal_equivalent);
                    }
                    PreflightAction::Space(_) | PreflightAction::Template(_) => {
                        assert_eq!(result.label, ConfidentialityLabel::Sealed);
                        assert_eq!(
                            result.template_policy.unwrap().discoverability,
                            rtk_types::Discoverability::Private
                        );
                    }
                    PreflightAction::Request(_) => {
                        assert_eq!(result.effect, EffectClass::E1);
                        assert_eq!(result.recipients, targeted.recipients);
                    }
                    _ => unreachable!(),
                }
            }
        }
    }
    assert_eq!(before_cached, persisted());
    assert_eq!(
        before_heads,
        (
            primary.head(scope).await.unwrap(),
            evidence.head(scope).await.unwrap()
        )
    );
    assert_eq!(
        before_history,
        runtime.endpoint().history(space).await.unwrap()
    );
    assert_eq!(
        before_outbox,
        runtime.endpoint().outbox_batch(128).await.unwrap()
    );
    assert_eq!(before_spaces, runtime.endpoint().spaces().await.unwrap());
    webhook.device = Some(rtk_types::DeviceId::from_bytes([91; 16]));
    let denied = api
        .call::<ops::Preflight>(&PreflightRequest {
            action: PreflightAction::Webhook(webhook),
            cached_only: true,
        })
        .await;
    assert!(matches!(
        denied.reply,
        Reply::Reported {
            outcome: Outcome::PolicyDenied,
            ..
        }
    ));
    api.close().await;
    drop(runtime);
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn controller_key_bound_and_private_target_explanations_have_authorized_content() {
    let (state, runtime, server, space, _) = support::broker_runtime().await;
    let api = Api::start(state.path(), runtime.clone()).await;
    let set = runtime.endpoint().controller_set().await.unwrap();
    let key = set.keys()[0].id().unwrap();
    for target in [
        ExplainTarget::Controller(runtime.principal()),
        ExplainTarget::Key(key.into()),
        ExplainTarget::Bound(rtk_types::Param::KtMaxStaleness),
        ExplainTarget::Bound(rtk_types::Param::VQuorum),
    ] {
        let result = completed(
            api.call::<ops::Explain>(&ExplainRequest {
                target: target.clone(),
                diagram: true,
            })
            .await,
        );
        assert_eq!(result.target, target);
        assert!(result.mermaid.as_ref().unwrap().starts_with("flowchart"));
        match target {
            ExplainTarget::Controller(_) => {
                assert_eq!(
                    result.controller.unwrap().controller_set.decode().unwrap(),
                    set
                );
                let detail = &result.detail.unwrap()["controller"];
                assert_eq!(detail["use_threshold"], set.use_threshold());
                assert_eq!(detail["change_threshold"], set.change_threshold());
                assert_eq!(detail["keys"].as_array().unwrap().len(), set.keys().len());
            }
            ExplainTarget::Key(_) => {
                assert_eq!(result.key.unwrap().key, key.into());
                assert_eq!(
                    result.detail.unwrap()["key"]["roles"],
                    serde_json::json!(["controller"])
                );
            }
            ExplainTarget::Bound(rtk_types::Param::VQuorum) => {
                // This runtime has no custodian. There is no measurement to report.
                assert!(result.bounds.is_empty());
                let detail = result.detail.unwrap();
                assert_eq!(
                    detail["bound"]["observations"].get(space.to_string()),
                    Some(&serde_json::Value::Null)
                );
            }
            ExplainTarget::Bound(_) => {
                let failed = runtime
                    .endpoint()
                    .checked_conditions(space)
                    .await
                    .unwrap()
                    .bounds()
                    .violated
                    .contains(&rtk_types::Param::KtMaxStaleness);
                assert_eq!(!result.bounds.is_empty(), failed);
                assert!(
                    result
                        .bounds
                        .iter()
                        .all(|b| b.parameter == Some(rtk_types::Param::KtMaxStaleness))
                );
                let detail = result.detail.unwrap();
                assert_eq!(detail["bound"]["parameter"], "kt-max-staleness");
                let local = &detail["bound"]["by_space"][space.to_string()];
                assert_eq!(
                    local["host-confidentiality"]["fresh KT head"],
                    detail["bound"]["observations"][space.to_string()]
                );
                assert_eq!(
                    local["admission"]["the admission credential and join consent are valid"],
                    serde_json::Value::Null
                );
                assert!(
                    local["admission"]
                        .as_object()
                        .unwrap()
                        .contains_key("the admission credential and join consent are valid")
                );
            }
            _ => unreachable!(),
        }
    }
    for target in [
        ExplainTarget::Controller(rtk_types::PrincipalId::from_bytes([92; 16])),
        ExplainTarget::Key(rtk_proto::ControllerKeyId::from_bytes([92; 32]).into()),
        ExplainTarget::Disclosure(rtk_proto::LedgerId::from_bytes([92; 16]).into()),
        ExplainTarget::JoinRequest(RequestId::from_bytes([92; 16])),
    ] {
        let expected = if matches!(target, ExplainTarget::JoinRequest(_)) {
            Outcome::NotAdmitted
        } else {
            Outcome::NotFound
        };
        let result = api
            .call::<ops::Explain>(&ExplainRequest {
                target,
                diagram: false,
            })
            .await;
        assert!(matches!(result.reply, Reply::Reported { outcome, .. } if outcome == expected));
    }
    let bridge = api
        .call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Bridge(rtk_types::RegistrationId::from_bytes([92; 16])),
            diagram: false,
        })
        .await;
    let expected = if cfg!(feature = "notify") {
        Outcome::NotFound
    } else {
        Outcome::CapabilityAbsent
    };
    assert!(
        matches!(&bridge.reply, Reply::Reported { outcome, .. } if *outcome == expected),
        "{bridge:?}"
    );
    assert_eq!(runtime.endpoint().spaces().await.unwrap(), vec![space]);
    api.close().await;
    drop(runtime);
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn preflight_reports_cached_state_when_no_live_broker_can_be_read() {
    let (state, runtime, server, space, info) = support::broker_runtime().await;
    // Freeze the cached input state before comparing the two read modes. The original
    // fixture client can otherwise advance this shared endpoint's cursor between calls.
    let client = runtime.sequencer().await.unwrap();
    let mut client_status = client.status();
    client.stop().await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(15), async {
        loop {
            if matches!(
                *client_status.borrow_and_update(),
                rtk_sdk::ClientStatus::Closed
            ) {
                break;
            }
            client_status.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    let offline_state = tempfile::tempdir().unwrap();
    let offline = std::sync::Arc::new(
        rtkd_core::endpoint::EndpointRuntime::from_endpoint(
            runtime.endpoint().clone(),
            rtk_crypto::SigningKey::generate(
                &mut rand_core::OsRng,
                rtk_crypto::KeyClass::ReleaseSigner,
            ),
            runtime.broker_anchor().await.unwrap().root,
            offline_state.path().to_owned(),
            None,
        )
        .await
        .unwrap(),
    );
    let api = Api::start(offline_state.path(), offline.clone()).await;
    let mut send: MessageSendRequest = fixture("message.send");
    send.space = space;
    send.thread = Some(info.main_thread);
    send.text = "cached policy prediction".into();
    let cached = completed(
        api.call::<ops::Preflight>(&PreflightRequest {
            action: PreflightAction::Send(send.clone()),
            cached_only: true,
        })
        .await,
    );
    let fallback = completed(
        api.call::<ops::Preflight>(&PreflightRequest {
            action: PreflightAction::Send(send),
            cached_only: false,
        })
        .await,
    );
    // The live endpoint shared with this read-only surface can advance its cursor between
    // calls. Each digest still names its own observed snapshot; the predictions must match.
    assert_ne!(cached.snapshot.0, [0; 32]);
    assert_ne!(fallback.snapshot.0, [0; 32]);
    let mut expected = cached;
    expected.snapshot = fallback.snapshot.clone();
    assert_eq!(fallback, expected);
    assert!(fallback.cached_only && fallback.advisory);
    api.close().await;
    #[cfg(target_os = "linux")]
    {
        // Run both halves of the socket API on one isolated runtime. A renderer
        // that tries an Internet socket must fail the test even if it ignores errors.
        let local = offline.clone();
        let path = offline_state.path().to_owned();
        std::thread::spawn(move || {
            use seccompiler::{
                SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
                SeccompRule,
            };
            let rules = [nix::libc::AF_INET, nix::libc::AF_INET6]
                .into_iter()
                .map(|family| {
                    SeccompRule::new(vec![
                        SeccompCondition::new(
                            0,
                            SeccompCmpArgLen::Dword,
                            SeccompCmpOp::Eq,
                            family as u64,
                        )
                        .unwrap(),
                    ])
                    .unwrap()
                })
                .collect();
            let filter = SeccompFilter::new(
                [(nix::libc::SYS_socket, rules)].into_iter().collect(),
                SeccompAction::Allow,
                SeccompAction::Trap,
                std::env::consts::ARCH.try_into().unwrap(),
            )
            .unwrap();
            let program: seccompiler::BpfProgram = filter.try_into().unwrap();
            seccompiler::apply_filter(&program).unwrap();
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let api = Api::start(&path, local.clone()).await;
                    let result = completed(
                        api.call::<ops::Explain>(&ExplainRequest {
                            target: ExplainTarget::Device(local.endpoint().device()),
                            diagram: true,
                        })
                        .await,
                    );
                    let diagram = result.mermaid.unwrap();
                    assert!(diagram.starts_with("flowchart TD"));
                    assert!(diagram.contains("device"));
                    api.close().await;
                });
        })
        .join()
        .unwrap();
    }
    drop(offline);
    drop(runtime);
    drop(state);
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn link_and_revocation_explanations_read_the_brokers_own_lifecycle_records() {
    use rtk_env::Clock;
    use rtk_links::{machine::*, serving::*};
    use rtk_store::JournalStore;
    let fixture = governance::Fixture::new().await;
    let state = &fixture.dirs[0];
    let runtime = fixture.members[0].clone();
    let space = fixture.space;
    let api = Api::start(state.path(), runtime.clone()).await;
    let clock = rtk_env::ManualClock::new(runtime.endpoint().now());
    let spec = CreateSpec {
        id: rtk_types::LinkId::from_bytes([95; 16]),
        creator: runtime.principal(),
        device: runtime.device(),
        space,
        ledger: rtk_proto::LedgerId::from_bytes([95; 16]),
        level: rtk_types::LinkLevel::L0,
        verb: rtk_policy::LinkVerb::View,
        mode: Some(rtk_policy::RetrievalMode::Repeatable),
        expiry: Some(clock.now().saturating_add(DurationMs::from_mins(20))),
        uses: None,
        sources: vec![],
        gateway: None,
        shortener: Some("https://short.example".into()),
        approve_on_redeem: false,
        join_target: None,
        guest_threads: Default::default(),
        enrollment_org: None,
        receiver: None,
        reader: rtk_types::ReachClass::R0,
        admission_key: Some(rtk_crypto::X25519Secret::generate(&mut rand_core::OsRng).public_key()),
    };
    let rights = [rtk_policy::Right::new("link:create:L0").unwrap()].into();
    let authority_inputs = CreationAuthority {
        rights,
        level_enabled: true,
        creator_active: true,
        creator_revocation_ids: vec![vec![95; 64]],
        source_label: ConfidentialityLabel::Sealed,
        ceiling_at: None,
        locked: false,
        gateway_accepted: false,
        approved_scope: None,
        confirmed_scope: None,
    };
    let signer =
        rtk_crypto::SigningKey::generate(&mut rand_core::OsRng, rtk_crypto::KeyClass::Device);
    let effect_key = rtk_crypto::EffectKey::from_bytes([95; 32]);
    let plan = prepare(
        spec,
        &authority_inputs,
        clock.now(),
        &rtk_policy::OperationRegistry::core(),
    )
    .unwrap();
    let attempt = rtk_proto::AttemptRecord {
        attempt_id: rtk_types::AttemptId::from_bytes([95; 16]),
        effect_id: rtk_types::EffectId::from_bytes([95; 32]),
        request_id: RequestId::from_bytes([95; 16]),
        claim_generation: rtk_types::Generation(1),
        effect_class: EffectClass::E1,
        executor: runtime.device(),
        time: clock.now(),
        args_commitment: rtk_proto::ArgsCommitment([0; 32]),
        disclosure_ref: None,
    };
    let event = plan
        .disclosure_event(attempt, &effect_key, &signer)
        .unwrap();
    let mut ledger = rtk_labels::DisclosureLedger::new(space);
    let mut history = rtk_labels::LabelHistory::new();
    history
        .advance(
            rtk_labels::labels::Position {
                epoch: rtk_labels::Epoch(1),
                seq: rtk_types::Seq(1),
            },
            rtk_types::Generation(1),
            &rtk_labels::labels::LabelInputs {
                broker_readable: false,
                admission: rtk_labels::labels::AdmissionPolicy::Open,
                join_links: vec![],
                roster: vec![],
                plaintext_services: vec![],
                host_parties: Default::default(),
                standing_host_readable_paths: vec![],
                host_readable_exports_enabled: false,
                kt: rtk_labels::labels::KtStatus {
                    head_at: Some(clock.now()),
                    max_staleness: DurationMs::from_hours(1),
                    required_witnesses: 2,
                    independent_witnesses: 2,
                },
                release_trust_independent: true,
                member_embedded_sequencer: false,
                operator: Default::default(),
                violated_bounds: Default::default(),
                profile: Default::default(),
            },
            clock.now(),
        )
        .unwrap();
    let authorized = ledger
        .authorize_intent(
            event,
            &signer.verifying_key(),
            &history,
            rtk_types::Generation(1),
            clock.now(),
            None,
        )
        .unwrap()
        .for_exported_object(rtk_labels::ledger::ExportedObjectId::Link(
            plan.declaration().link,
        ))
        .unwrap();
    let id = ledger
        .apply(
            authorized,
            rtk_labels::ledger::JournalAppend::Durable {
                position: rtk_types::Seq(1),
                independent: true,
            },
        )
        .unwrap();
    ledger
        .start(id, &mut history, rtk_types::Generation(1), clock.now())
        .unwrap();
    let link = plan.declaration().link;
    let row = NewLink::new(
        plan.activate(&ledger, &effect_key, clock.now()).unwrap(),
        None,
        None,
    )
    .unwrap();
    let primary =
        rtk_store::SqlitePrimaryStore::open(state.path().join("broker/primary.db")).unwrap();
    let authority =
        rtk_store::SqliteJournalStore::open(state.path().join("broker/authority.db")).unwrap();
    let keys =
        rtk_broker::BrokerKeys::load_or_create(&state.path().join("broker"), "rtk.broker.kt")
            .unwrap();
    let head = authority
        .head(rtk_proto::Scope::Space(space))
        .await
        .unwrap();
    let store = LinkStore {
        primary: &primary,
        authority: &authority,
        space,
        lease: rtk_store::SequencerLease::new(head.generation, keys.broker_id()),
        restore: &rtk_store::RestoreDecision::Serve,
        clock: &clock,
        apply: apply_authority,
    };
    store.create(row, vec![1]).await.unwrap();
    let result = completed(
        api.call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Link(link),
            diagram: true,
        })
        .await,
    );
    let registration = result.registration.unwrap();
    assert_eq!(registration.level, Some(rtk_types::LinkLevel::L0));
    assert_eq!(
        registration.kind,
        Some(RegistrationKind::Link(rtk_policy::LinkVerb::View))
    );
    assert_eq!(registration.fetches, 0);
    assert_eq!(registration.redemptions, 0);
    assert!(!registration.revoked);
    for limit in [
        "redirect a browser",
        "does not prove opening",
        "cannot recall",
        "QR code",
        "mirror bridge",
    ] {
        assert!(registration.declaration.contains(limit), "{limit}");
    }
    // The shortener operator is named in the link's disclosure (§13.7).
    assert!(
        registration
            .declaration
            .contains("shortener https://short.example sees click metadata."),
        "{}",
        registration.declaration
    );
    assert!(result.mermaid.is_some());

    let outsider = Api::start(fixture.dirs[2].path(), fixture.members[2].clone()).await;
    let denied = outsider
        .call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Link(link),
            diagram: true,
        })
        .await;
    assert!(matches!(
        denied.reply,
        Reply::Reported {
            outcome: Outcome::NotFound,
            result: None,
            ..
        }
    ));
    outsider.close().await;
    let revocation = rtk_identity::RevocationRecord {
        id: rtk_proto::RevocationId::from_bytes([96; 16]),
        target: rtk_proto::RevocationTarget::Device {
            principal: runtime.principal(),
            device: rtk_types::DeviceId::from_bytes([96; 16]),
        },
        sequenced_at: runtime.endpoint().now(),
        compromised_since: None,
        journal_position: None,
    };
    runtime
        .endpoint()
        .publish_device_revocation(&runtime.sequencer().await.unwrap(), &revocation)
        .await
        .unwrap();
    let response = api
        .call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Revocation(revocation.id.into()),
            diagram: true,
        })
        .await;
    let Reply::Reported {
        outcome: Outcome::TargetUnavailable,
        result: Some(result),
        reason: Some(reason),
        ..
    } = response.reply
    else {
        panic!("incomplete revocation observations must be typed as partial: {response:?}");
    };
    assert!(
        reason.contains("token expiries")
            && reason.contains("readable epochs")
            && reason.contains("contained uses")
            && reason.contains("disclosures")
    );
    assert_eq!(result.authority.len(), 1);
    let head = result.authority[0].decode().unwrap();
    assert_eq!(result.generation, Some(head.generation));
    assert_eq!(head.scope, rtk_proto::Scope::Principal(runtime.principal()));
    assert!(head.position > 0);
    let trace = result.revocation.unwrap();
    assert!(
        trace
            .stopped_immediately
            .iter()
            .any(|item| item == "sessions")
    );
    assert!(
        trace
            .stopped_immediately
            .iter()
            .any(|item| item == "claims")
    );
    assert_eq!(
        trace.outstanding_tokens_until,
        Some(
            revocation
                .sequenced_at
                .saturating_add(DurationMs::from_hours(24))
        )
    );
    assert!(!trace.stops_at_expiry.is_empty());
    assert!(!trace.advice.is_empty());
    assert!(result.mermaid.is_some());
    // PRD §20: the same revocation, as what stopped, what stops when, and what escaped.
    let answer = completed(
        api.call::<ops::SecurityAnswer>(&SecurityQuestion::Revocation {
            revocation: revocation.id.into(),
        })
        .await,
    );
    let rtk_labels::TypedAnswer::Revocation(revoked) = answer.answer() else {
        panic!("UX-15")
    };
    assert!(
        revoked
            .stopped_now
            .iter()
            .any(|item| item == "its sessions")
    );
    // No capability token outlives a day (§3.9), so nothing it held does.
    assert_eq!(
        revoked.stops_at,
        Some(
            revocation
                .sequenced_at
                .saturating_add(rtk_types::DurationMs::from_hours(24))
        )
    );
    assert!(!answer.not_established().is_empty());
    api.close().await;
    drop(runtime);
    fixture.close().await;
}

async fn held(api: &Api) -> Option<Held> {
    completed(api.call::<ops::DaemonStatus>(&Empty {}).await).held
}

/// Run `statements` against the endpoint database of a daemon, which is running and reading it.
/// A reader of the database keeps the cleanup after the commit from finishing; the write has
/// committed all the same, which is what the error says.
fn write_endpoint_database(state: &std::path::Path, statements: &str) {
    let written = rtk_store::EndpointStore::open(state.join("endpoint.db"))
        .expect("the endpoint database")
        .with_txn(|tx| {
            tx.execute_batch(statements)
                .map_err(|error| rtk_store::StoreError::Backend(error.to_string()))
        });
    match written {
        Ok(()) | Err(rtk_store::StoreError::CommittedCheckpointPending) => {}
        Err(error) => panic!("write the endpoint database: {error}"),
    }
}

/// Corrupt the MLS state stored in the endpoint database of a daemon (a medium that returns the
/// wrong bytes), which no retry mends.
fn corrupt_mls_state(state: &std::path::Path) {
    write_endpoint_database(state, "UPDATE mls_kv SET v = x'7b'");
}

/// The broker client of an endpoint that cannot apply a sequenced item stops after its bounded
/// retries (§10.1); the operator sees which item and why in the daemon status, and only for the
/// member that holds it (P8: failures are typed outcomes visible to the party that needs them;
/// §21.3: no message is lost silently). The item is not applied or denied.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemon_status_reports_the_delivery_its_broker_client_holds() {
    let fixture = governance::Fixture::new().await;
    let space = fixture.space;
    let (alice, bob) = (fixture.members[0].clone(), fixture.members[1].clone());
    let a = Api::start(fixture.dirs[0].path(), alice.clone()).await;
    let b = Api::start(fixture.dirs[1].path(), bob.clone()).await;
    assert_eq!(held(&a).await, None);
    assert_eq!(held(&b).await, None);

    // Bob's stored MLS state stops being readable (a medium that returns the wrong bytes). The
    // next message Alice sends is one his endpoint cannot apply, and retrying cannot mend it.
    corrupt_mls_state(fixture.dirs[1].path());
    let thread = alice
        .endpoint()
        .space_info(space)
        .await
        .unwrap()
        .main_thread;
    let id = alice
        .endpoint()
        .send_text(space, thread, "Bob cannot apply this".into())
        .await
        .unwrap();
    alice
        .sequencer()
        .await
        .unwrap()
        .wait_accepted(id, governance::WAIT)
        .await
        .unwrap();
    let sent = alice.endpoint().sent_ref(id).await.unwrap();

    let reported = tokio::time::timeout(std::time::Duration::from_secs(120), async {
        loop {
            if let Some(reported) = held(&b).await {
                break reported;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the daemon status reports the held delivery");
    assert_eq!(
        reported,
        Held::Delivery {
            space,
            seq: sent.seq,
            outcome: Outcome::Failed,
        }
    );
    // It stays reported, only Bob's status carries it, and metadata-only history contains
    // neither the item nor anything after it. Current labels cannot be earned from corrupt
    // MLS state, so the richer space-info surface reports that fault.
    assert_eq!(held(&b).await, Some(reported));
    assert_eq!(held(&a).await, None);
    assert_eq!(
        bob.endpoint()
            .space_info(space)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::Failed
    );
    assert!(
        bob.endpoint()
            .history(space)
            .await
            .unwrap()
            .iter()
            .all(|entry| entry.message.seq < sent.seq)
    );
    assert!(bob.endpoint().history_entry(sent).await.unwrap().is_none());
    a.close().await;
    b.close().await;
    drop((alice, bob));
    fixture.close().await;
}

/// The same holds on the sending side: the broker client of an endpoint that cannot prepare a
/// queued message stops after its bounded retries (§10.1), and the daemon status says which
/// message and why, only for the member that holds it. The message is neither failed nor lost:
/// it stays queued and durable.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemon_status_reports_the_message_its_broker_client_cannot_prepare() {
    let fixture = governance::Fixture::new().await;
    let space = fixture.space;
    let (alice, bob) = (fixture.members[0].clone(), fixture.members[1].clone());
    let a = Api::start(fixture.dirs[0].path(), alice.clone()).await;
    let b = Api::start(fixture.dirs[1].path(), bob.clone()).await;
    assert_eq!(held(&a).await, None);
    assert_eq!(held(&b).await, None);
    let thread = alice
        .endpoint()
        .space_info(space)
        .await
        .unwrap()
        .main_thread;

    // Alice's stored MLS state stops being readable, so no message of hers can be sealed for the
    // group, and retrying cannot mend it.
    corrupt_mls_state(fixture.dirs[0].path());
    let id = alice
        .endpoint()
        .send_text(space, thread, "Alice cannot prepare this".into())
        .await
        .expect("queueing reads no group state");

    let reported = tokio::time::timeout(std::time::Duration::from_secs(120), async {
        loop {
            if let Some(reported) = held(&a).await {
                break reported;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the daemon status reports the held message");
    assert_eq!(
        reported,
        Held::Send {
            space: Some(space),
            entry: Some(OutboxId(id.0)),
            outcome: Outcome::Failed,
        }
    );
    // It stays reported and only Alice's status carries it; the message is still queued, not
    // failed, and nothing reached the broker.
    assert_eq!(held(&a).await, Some(reported));
    assert_eq!(held(&b).await, None);
    assert_eq!(
        alice.endpoint().outbox_status(id).await.unwrap(),
        rtk_sdk::OutboxStatus::Queued
    );
    a.close().await;
    b.close().await;
    drop((alice, bob));
    fixture.close().await;
}

/// A record queued for the broker that no longer decodes in the endpoint database of a daemon (a
/// medium that returns the wrong bytes), which no retry mends.
fn corrupt_queued_reports(state: &std::path::Path) {
    write_endpoint_database(
        state,
        "INSERT INTO sdk_records(kind, key, value) VALUES ('receipt-out', x'00', x'ffff')",
    );
}

/// The steps of the session itself are bounded too (§10.1): the broker client of an endpoint that
/// cannot take one, here reading the receipts and denials it owes the broker, stops, and the
/// daemon status says which step and why, only for the member that holds it. Nothing is lost: what
/// the endpoint owes the broker stays queued.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemon_status_reports_the_session_step_its_broker_client_cannot_take() {
    let fixture = governance::Fixture::new().await;
    let (alice, bob) = (fixture.members[0].clone(), fixture.members[1].clone());
    let a = Api::start(fixture.dirs[0].path(), alice.clone()).await;
    let b = Api::start(fixture.dirs[1].path(), bob.clone()).await;
    assert_eq!(held(&a).await, None);
    assert_eq!(held(&b).await, None);

    // One of the reports Bob's endpoint owes the broker stops decoding, and the client reads them
    // all together.
    corrupt_queued_reports(fixture.dirs[1].path());

    let reported = tokio::time::timeout(std::time::Duration::from_secs(120), async {
        loop {
            if let Some(reported) = held(&b).await {
                break reported;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the daemon status reports the held step");
    assert_eq!(
        reported,
        Held::Session {
            step: SessionStep::Reports,
            outcome: Outcome::Failed,
        }
    );
    // It stays reported, and only Bob's status carries it.
    assert_eq!(held(&b).await, Some(reported));
    assert_eq!(held(&a).await, None);
    a.close().await;
    b.close().await;
    drop((alice, bob));
    fixture.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revocation_reports_only_uncertainties_relevant_to_the_target() {
    use rtk_broker::wire::{AuthorityAck, RevokeSubmit, SecretRevocationAck};
    use rtk_proto::{RevocationId, RevocationTarget};
    let fixture = governance::Fixture::new().await;
    let runtime = &fixture.members[0];
    let api = Api::start(fixture.dirs[0].path(), runtime.clone()).await;
    let client = runtime.sequencer().await.unwrap();
    let request = |tag, target| RevokeSubmit {
        id: RevocationId::from_bytes([tag; 16]),
        target,
        compromised_since: None,
        requested_at: runtime.endpoint().now(),
    };
    let explain = async |id: RevocationId| {
        api.call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Revocation(id.into()),
            diagram: false,
        })
        .await
    };
    let wait = std::time::Duration::from_secs(20);
    let key = request(
        71,
        RevocationTarget::ExternalBinding {
            principal: runtime.principal(),
            key: rtk_proto::ControllerKeyId::from_bytes([71; 32]),
        },
    );
    let _: AuthorityAck = client.request(&key, wait).await.unwrap();
    let result = completed(explain(key.id).await);
    assert!(result.unknown.is_empty());
    let trace = result.revocation.unwrap();
    assert!(
        trace
            .stopped_immediately
            .iter()
            .any(|s| s.contains("statements"))
    );
    assert_eq!(trace.outstanding_tokens_until, None);
    assert!(trace.stops_at_expiry.is_empty());

    let handle = rtk_types::SecretHandleId::from_bytes([72; 16]);
    let secret = request(
        72,
        RevocationTarget::Secret {
            space: fixture.space,
            handle,
        },
    );
    let _: SecretRevocationAck = client.request(&secret, wait).await.unwrap();
    let response = explain(secret.id).await;
    let Reply::Reported {
        outcome: Outcome::TargetUnavailable,
        result: Some(result),
        ..
    } = response.reply
    else {
        panic!("no custodian answered")
    };
    assert!(!result.unknown.is_empty());
    assert!(result.unknown.iter().all(|s| !s.contains("token")));
    let trace = result.revocation.unwrap();
    assert!(
        trace
            .advice
            .iter()
            .any(|s| s.contains("otate") && s.contains(&handle.to_string()))
    );
    assert!(
        trace
            .stopped_immediately
            .iter()
            .any(|s| s.contains("new uses"))
    );
    api.close().await;
    drop(client);
    fixture.close().await;
}
