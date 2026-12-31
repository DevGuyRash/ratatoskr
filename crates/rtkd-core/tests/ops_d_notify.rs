#![recursion_limit = "256"]
#![cfg(unix)]
//! Recipient-owned notify registrations and optional-build refusals (PRD §17.6, §22.8, §25 E3).
#[path = "support/ops_l_api.rs"]
mod support;
use rtk_api::{dto::*, ops};
#[cfg(feature = "notify")]
use rtk_types::DurationMs;
use rtk_types::Outcome;
#[cfg(feature = "notify")]
use support::{Api, completed};

#[cfg(feature = "notify")]
#[path = "support/governance.rs"]
mod governance;

#[cfg(feature = "notify")]
fn email_notice(space: rtk_types::SpaceId) -> NotifyAddRequest {
    NotifyAddRequest {
        platform: Platform::Email,
        destinations: vec![NotifySpace {
            space,
            space_alias: "my space".into(),
        }],
        mentions: true,
        replies: false,
        sender_alias: false,
        choice: DigestChoice::EveryMessage,
        cadence: DigestCadence::Immediate,
        credential: Some(rtk_types::SecretHandleId::from_bytes([93; 16])),
        target: "owner@example.test".into(),
    }
}

#[cfg(feature = "notify")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_human_registers_email_for_their_own_solo_space_without_an_operator_list() {
    let f = governance::Fixture::with_humans(2, &[0]).await;
    let person = &f.members[0];
    let (space, _) = person.ensure_solo().await.unwrap();
    person.publish_space(space).await.unwrap();
    // The fixture allows all actions globally. Limit its posture allowance
    // to the team so that the solo space exercises the human default.
    let mut manifest = person
        .endpoint()
        .consent_manifest(person.principal())
        .await
        .unwrap()
        .unwrap()
        .statement;
    manifest.base_version = Some(manifest.version);
    manifest.version += 1;
    let rule = manifest
        .rules
        .iter_mut()
        .find(|rule| rule.action() == rtk_proto::ConsentAction::SpacePosture)
        .unwrap();
    *rule = rtk_proto::ConsentRule::new(
        rtk_proto::ConsentSubject::Anyone,
        rule.action(),
        rtk_proto::ConsentDecision::Allow,
        None,
        rtk_proto::ConsentScope::Space(f.space),
        rule.expiry(),
        false,
        None,
        None,
    )
    .unwrap();
    person
        .endpoint()
        .configure_consent(Some(manifest), None)
        .await
        .unwrap();
    let api = Api::start(f.dirs[0].path(), person.clone()).await;
    let added = completed(api.call::<ops::NotifyAdd>(&email_notice(space)).await);
    let page = PageRequest {
        space: Some(space),
        cursor: None,
        limit: 10,
    };
    assert_eq!(
        completed(api.call::<ops::NotifyList>(&page).await).items,
        vec![added]
    );
    #[cfg(feature = "voice")]
    {
        let mut spoken = email_notice(space);
        spoken.platform = Platform::Voice;
        spoken.target = "+15550100039".to_owned();
        let recorded = completed(api.call::<ops::NotifyAdd>(&spoken).await);
        assert!(
            completed(api.call::<ops::NotifyList>(&page).await)
                .items
                .contains(&recorded)
        );
    }
    api.close().await;
    f.close().await;
}

#[cfg(feature = "notify")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn email_notify_is_recipient_owned_policy_checked_declared_and_removed_durably() {
    let (state, runtime, server, space, _) = support::broker_runtime().await;
    let api = Api::start(state.path(), runtime.clone()).await;
    let input = email_notice(space);
    // The operator of the agent has approved no destination yet, and is told where they do.
    let refused = api.call::<ops::NotifyAdd>(&input).await;
    assert!(
        matches!(
            &refused.reply,
            Reply::Reported {
                outcome: Outcome::PolicyDenied,
                reason: Some(reason),
                ..
            } if reason.contains("adds \"email\" to `approved_destinations` under [consent] in the daemon.toml")
        ),
        "{refused:?}"
    );
    let identity = runtime.endpoint().identity().await.unwrap();
    runtime
        .endpoint()
        .configure_consent(
            Some(rtk_proto::ConsentManifest {
                principal: runtime.principal(),
                version: 1,
                base_version: None,
                rules: vec![
                    rtk_proto::ConsentRule::new(
                        rtk_proto::ConsentSubject::Anyone,
                        rtk_proto::ConsentAction::SpacePosture,
                        rtk_proto::ConsentDecision::Allow,
                        None,
                        rtk_proto::ConsentScope::Global,
                        Some(
                            runtime
                                .endpoint()
                                .now()
                                .saturating_add(DurationMs::from_days(1)),
                        ),
                        false,
                        None,
                        None,
                    )
                    .unwrap(),
                ],
                issued_at: runtime.endpoint().now(),
            }),
            Some(rtk_policy::AgentConsentPolicy {
                own_org: Some(identity.credential.statement.org),
                approved_destinations: ["email".to_owned()].into(),
                ..Default::default()
            }),
        )
        .await
        .unwrap();
    let preview = |notify: &NotifyAddRequest| PreflightRequest {
        action: PreflightAction::Notify(notify.clone()),
        cached_only: false,
    };
    let mut multi = input.clone();
    multi.destinations.push(input.destinations[0].clone());
    assert!(matches!(
        api.call::<ops::Preflight>(&preview(&multi)).await.reply,
        Reply::Reported {
            outcome: Outcome::Malformed,
            ..
        }
    ));
    assert!(matches!(
        api.call::<ops::NotifyAdd>(&multi).await.reply,
        Reply::Reported {
            outcome: Outcome::Malformed,
            ..
        }
    ));

    let other = runtime
        .endpoint()
        .create_space(
            rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Solo),
            rtk_sdk::SpaceKind::Solo,
        )
        .await
        .unwrap();
    runtime.publish_space(other).await.unwrap();
    multi.destinations[1] = NotifySpace {
        space: other,
        space_alias: "second".into(),
    };
    let first = completed(api.call::<ops::Preflight>(&preview(&multi)).await);
    assert!(!first.cached_only);
    let id = runtime
        .endpoint()
        .publish_contact_consent(other)
        .await
        .unwrap();
    let accepted = runtime
        .sequencer()
        .await
        .unwrap()
        .wait_accepted(id, std::time::Duration::from_secs(20))
        .await
        .unwrap();
    // Only the second space advanced. A refresh must wait for its new position too.
    let next = completed(api.call::<ops::Preflight>(&preview(&multi)).await);
    assert!(!next.cached_only);
    assert!(
        runtime
            .endpoint()
            .space_position(other)
            .await
            .unwrap()
            .cursor
            >= accepted
    );
    let mut cached = preview(&multi);
    cached.cached_only = true;
    let cached = completed(api.call::<ops::Preflight>(&cached).await);
    assert!(cached.cached_only);
    for destination in [space, other] {
        assert!(
            cached
                .unknown
                .iter()
                .any(|item| item.contains(&format!("{destination:?}")))
        );
    }
    // The second of these spaces is not at the broker, so it can't be told. The first was told by
    // then, and that is undone: nothing is listed, and it names no such destination any more.
    let unpublished = runtime
        .endpoint()
        .create_space(
            runtime
                .release_template(rtk_policy::SpaceTemplate::Solo)
                .unwrap(),
            rtk_sdk::SpaceKind::Solo,
        )
        .await
        .unwrap();
    let mut halfway = input.clone();
    halfway.destinations.push(NotifySpace {
        space: unpublished,
        space_alias: "nowhere".into(),
    });
    let refused = api.call::<ops::NotifyAdd>(&halfway).await;
    assert!(
        !matches!(refused.reply, Reply::Completed { .. }),
        "{refused:?}"
    );
    assert!(
        completed(
            api.call::<ops::NotifyList>(&PageRequest {
                space: None,
                cursor: None,
                limit: 10,
            })
            .await
        )
        .items
        .is_empty()
    );
    assert!(
        runtime
            .endpoint()
            .gateway_inventories(space)
            .await
            .unwrap()
            .iter()
            .flat_map(|entry| &entry.declaration.statement.destinations)
            .all(|destination| !matches!(
                destination.kind,
                rtk_labels::inventory::DestinationKind::Notify { .. }
            ))
    );
    let registration = completed(api.call::<ops::NotifyAdd>(&input).await);
    assert_eq!(registration.destinations, input.destinations);
    let explanation = completed(
        api.call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Notify(registration.registration),
            diagram: true,
        })
        .await,
    );
    assert!(
        explanation
            .unknown
            .iter()
            .any(|item| item == "delivery history")
    );
    assert!(
        explanation
            .unknown
            .iter()
            .any(|item| item == "notice history")
    );
    assert!(!explanation.registration.as_ref().unwrap().revoked);
    assert_eq!(
        explanation.registration.as_ref().unwrap().kind,
        Some(RegistrationKind::Notify)
    );
    assert_eq!(
        explanation.detail.as_ref().unwrap()["notify"]["destinations"],
        serde_json::to_value(&input.destinations).unwrap()
    );
    assert!(explanation.detail.is_some() && explanation.mermaid.is_some());
    let preflight = completed(
        api.call::<ops::Preflight>(&PreflightRequest {
            action: PreflightAction::Notify(input.clone()),
            cached_only: true,
        })
        .await,
    );
    assert_eq!(
        preflight.registration.unwrap().kind,
        Some(RegistrationKind::Notify)
    );

    let page = PageRequest {
        space: Some(space),
        cursor: None,
        limit: 10,
    };
    assert_eq!(
        completed(api.call::<ops::NotifyList>(&page).await).items,
        vec![registration.clone()]
    );
    let inventory = runtime.endpoint().gateway_inventories(space).await.unwrap();
    let destination = inventory
        .iter()
        .flat_map(|entry| &entry.declaration.statement.destinations)
        .find(|destination| {
            matches!(
                destination.kind,
                rtk_labels::inventory::DestinationKind::Notify { .. }
            )
        })
        .expect("notify destination must be declared");
    assert_eq!(destination.name, "Email");
    // A second delivery schedule can share the same published destination.
    let mut other = input.clone();
    other.cadence = DigestCadence::Hourly;
    let hourly = completed(api.call::<ops::NotifyAdd>(&other).await);
    assert_ne!(hourly.registration, registration.registration);
    let schedules = async || {
        let held = runtime
            .endpoint()
            .space_inventories(space)
            .await
            .unwrap()
            .exported;
        let count = |map: &std::collections::BTreeMap<String, usize>| {
            map.get("notify registration").copied().unwrap_or_default()
        };
        (count(&held.live), count(&held.revoked))
    };
    assert_eq!(schedules().await, (2, 0));
    completed(
        api.call::<ops::NotifyRemove>(&RegistrationRequest {
            registration: registration.registration,
        })
        .await,
    );
    assert_eq!(
        completed(api.call::<ops::NotifyList>(&page).await).items,
        vec![hourly.clone()]
    );
    let active = runtime.endpoint().gateway_inventories(space).await.unwrap();
    assert_eq!(schedules().await, (1, 1));
    assert_eq!(
        active
            .iter()
            .flat_map(|entry| &entry.declaration.statement.destinations)
            .filter(|current| current.id == destination.id)
            .count(),
        1,
        "the hourly schedule still publishes this destination"
    );
    let remove = RegistrationRequest {
        registration: hourly.registration,
    };
    let committed = completed(api.call::<ops::NotifyRemove>(&remove).await);
    assert_eq!(schedules().await, (0, 2));
    assert!(committed.seq.0 > 0);
    let after = runtime.endpoint().gateway_inventories(space).await.unwrap();
    assert_eq!(
        completed(api.call::<ops::NotifyRemove>(&remove).await),
        committed
    );
    let retried = runtime.endpoint().gateway_inventories(space).await.unwrap();
    assert_eq!(
        rtk_codec::to_vec(&retried).unwrap(),
        rtk_codec::to_vec(&after).unwrap(),
        "a retry must not republish the inventory"
    );
    assert!(
        completed(api.call::<ops::NotifyList>(&page).await)
            .items
            .is_empty()
    );
    assert!(
        retried
            .iter()
            .flat_map(|entry| &entry.declaration.statement.destinations)
            .all(|destination| !matches!(
                destination.kind,
                rtk_labels::inventory::DestinationKind::Notify { .. }
            ))
    );
    let removed = completed(
        api.call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Notify(registration.registration),
            diagram: false,
        })
        .await,
    );
    assert!(removed.registration.unwrap().revoked);
    api.close().await;
    // Keep the real owner-created index, but serve it to another local principal with no
    // broker session. The local owner guard must refuse before any broker access.
    let outsider_state = tempfile::tempdir().unwrap();
    let outsider_identity = rtkd_core::endpoint::EndpointRuntime::open(outsider_state.path())
        .await
        .unwrap();
    let outsider = std::sync::Arc::new(
        rtkd_core::endpoint::EndpointRuntime::from_endpoint(
            outsider_identity.endpoint().clone(),
            rtk_crypto::SigningKey::generate(
                &mut rand_core::OsRng,
                rtk_crypto::KeyClass::ReleaseSigner,
            ),
            runtime.broker_anchor().await.unwrap().root,
            outsider_state.path().to_owned(),
            None,
        )
        .await
        .unwrap(),
    );
    assert_ne!(outsider.principal(), runtime.principal());
    let outsider_api = Api::start(state.path(), outsider.clone()).await;
    let response = outsider_api
        .call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Notify(registration.registration),
            diagram: true,
        })
        .await;
    assert!(
        matches!(
            response.reply,
            Reply::Reported {
                outcome: Outcome::NotFound,
                result: None,
                ..
            }
        ),
        "notify index must not disclose another owner's registration: {response:?}"
    );
    outsider_api.close().await;
    drop(outsider);
    drop(outsider_identity);
    drop(runtime);
    server.shutdown().await;
}

#[cfg(not(feature = "notify"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn minimal_build_reports_notify_capability_absent_through_the_daemon_api() {
    let (state, runtime, server, space, _) = support::broker_runtime().await;
    let api = support::Api::start(state.path(), runtime.clone()).await;
    let input = NotifyAddRequest {
        platform: Platform::Email,
        destinations: vec![NotifySpace {
            space,
            space_alias: "solo".into(),
        }],
        mentions: false,
        replies: false,
        sender_alias: false,
        choice: DigestChoice::EveryMessage,
        cadence: DigestCadence::Immediate,
        credential: None,
        target: "owner@example.test".into(),
    };
    let add = api.call::<ops::NotifyAdd>(&input).await;
    assert!(matches!(
        add.reply,
        Reply::Reported {
            outcome: Outcome::CapabilityAbsent,
            ..
        }
    ));
    let explain = api
        .call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Notify(rtk_types::RegistrationId::from_bytes([94; 16])),
            diagram: true,
        })
        .await;
    assert!(matches!(
        explain.reply,
        Reply::Reported {
            outcome: Outcome::CapabilityAbsent,
            ..
        }
    ));
    let preflight = api
        .call::<ops::Preflight>(&PreflightRequest {
            action: PreflightAction::Notify(input),
            cached_only: true,
        })
        .await;
    assert!(matches!(
        preflight.reply,
        Reply::Reported {
            outcome: Outcome::CapabilityAbsent,
            ..
        }
    ));
    // Bridges are the same optional capability: every operation refuses the same way.
    let registration = rtk_types::RegistrationId::from_bytes([95; 16]);
    fn refused<T: std::fmt::Debug>(reply: Reply<T>) {
        assert!(
            matches!(
                reply,
                Reply::Reported {
                    outcome: Outcome::CapabilityAbsent,
                    ..
                }
            ),
            "{reply:?}"
        )
    }
    refused(
        api.call::<ops::BridgeAttach>(&BridgeAttachRequest {
            space,
            principal: runtime.principal(),
            platform: Platform::Email,
            mode: Some(rtk_proto::BridgeMode::Mirror),
            operator: "operator".into(),
            infrastructure: "infrastructure".into(),
            stance: rtk_types::E3Stance::AtMostOnce,
            approval: None,
            relay_certificate: None,
        })
        .await
        .reply,
    );
    refused(
        api.call::<ops::BridgeDetach>(&RegistrationRequest { registration })
            .await
            .reply,
    );
    refused(
        api.call::<ops::BridgeList>(&PageRequest {
            space: None,
            cursor: None,
            limit: 10,
        })
        .await
        .reply,
    );
    refused(
        api.call::<ops::Explain>(&ExplainRequest {
            target: ExplainTarget::Bridge(registration),
            diagram: false,
        })
        .await
        .reply,
    );
    api.close().await;
    drop(runtime);
    server.shutdown().await;
}

#[cfg(feature = "notify")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn direct_notify_from_the_cli_is_visible_to_the_other_person() {
    let f = governance::Fixture::with_humans(2, &[0, 1]).await;
    let (owner, peer) = (&f.members[0], &f.members[1]);
    let space = owner
        .endpoint()
        .create_space(
            rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Direct),
            rtk_sdk::SpaceKind::Direct {
                peer: peer.principal(),
            },
        )
        .await
        .unwrap();
    owner.publish_space(space).await.unwrap();
    governance::admit(owner, peer, owner, space).await;
    let api = Api::start(f.dirs[0].path(), owner.clone()).await;
    let other = Api::start(f.dirs[1].path(), peer.clone()).await;
    let credential = email_notice(space).credential.unwrap();
    let token = api.context().tokens.mint(&mut rand_core::OsRng).unwrap();
    let cli = tokio::task::spawn_blocking(|| rtk_testkit::bin_path("rtk-cli", "rtk"))
        .await
        .unwrap();
    let output = tokio::process::Command::new(cli)
        .current_dir(f.dirs[0].path())
        .env("RTK_API_SOCKET", f.dirs[0].path().join("api.sock"))
        .env("RTK_API_TOKEN", token.authorization_header().as_str())
        .args([
            "--json",
            "dm",
            &peer.principal().to_string(),
            "--notify",
            "email",
            "owner@example.test",
            &credential.to_string(),
        ])
        .kill_on_drop(true)
        .output()
        .await
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    governance::until(async || {
        let inventory = completed(
            other
                .call::<ops::SpaceInventory>(&SpaceRequest { space })
                .await,
        );
        inventory.declared_destinations.contains("Email")
            && inventory.declared_destinations.contains("notify")
    })
    .await;
    assert_eq!(
        peer.endpoint()
            .space_info(space)
            .await
            .unwrap()
            .members
            .len(),
        2
    );
    api.close().await;
    other.close().await;
    f.close().await;
}
