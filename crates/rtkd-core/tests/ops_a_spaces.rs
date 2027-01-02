#![cfg(unix)]
#[path = "support/ops_daemon.rs"]
mod support;
use rtk_api::{dto::*, ops::*};
use rtk_types::Outcome;
use support::{Daemon, completed, outcome, page, solo};

#[tokio::test]
async fn templates_spaces_and_supported_creation_round_trip_and_survive_restart() {
    let mut daemon = Daemon::start().await;
    let up = daemon.up().await;
    let mut request = page(None, 4);
    let mut templates = Vec::new();
    loop {
        let result = completed(daemon.call::<TemplateList>(&request).await);
        assert!(result.items.len() <= 4);
        for template in &result.items {
            let single = completed(
                daemon
                    .call::<TemplateGet>(&TemplateRequest {
                        template: template.id.clone(),
                    })
                    .await,
            );
            assert_eq!(&single, template);
            let document = template.document.decode().unwrap();
            document.validate().unwrap();
            assert_eq!(document.template.id(), template.id.as_str());
        }
        templates.extend(result.items);
        request.cursor = result.next_cursor;
        if request.cursor.is_none() {
            break;
        }
    }
    // §6.6: whoever chooses this template reads what many readers cost, and what serves them better.
    let announce = templates
        .iter()
        .find(|template| template.id.as_str() == "template.announce")
        .unwrap();
    for said in [
        "MLS cost grows with the number of readers",
        "listed transparent space with a feed",
    ] {
        assert!(
            announce.description.contains(said),
            "{}",
            announce.description
        );
    }
    let ids = templates
        .iter()
        .map(|template| template.id.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        ids,
        [
            "template.direct",
            "template.solo",
            "template.team",
            "template.swarm",
            "template.incident",
            "template.community",
            "template.forum",
            "template.announce",
            "template.paste"
        ]
        .into_iter()
        .collect()
    );
    let mut edited = solo();
    let mut expected = rtk_policy::SpaceTemplate::Solo.policy();
    expected.notify_allowed = false;
    expected.history_none = true;
    // §6.15: a value that is no choice is shown as it is, and an amount nothing would hold is refused.
    expected.anycast = false;
    edited.policy = Some(expected.clone());
    expected.anycast = true;
    let mut amount = edited.clone();
    amount.policy.as_mut().unwrap().swarm_budget = Some(500);
    let refused = daemon.call::<SpaceCreate>(&amount).await.reply;
    assert!(
        matches!(&refused, Reply::Reported { outcome: Outcome::PolicyDenied, reason: Some(why), .. }
            if why.contains("rtk budget apply")),
        "{refused:?}"
    );
    // The explicit group history wins over the policy field.
    edited.history_policy = HistoryPolicy::ReShare;
    expected.history_none = false;
    let preview = completed(
        daemon
            .call::<Preflight>(&PreflightRequest {
                action: PreflightAction::Space(edited.clone()),
                cached_only: true,
            })
            .await,
    );
    assert_eq!(preview.template_policy.as_ref(), Some(&expected));
    let mut ready = preview.space_creation.unwrap();
    assert_eq!(ready.policy.as_ref(), Some(&expected));
    assert_eq!(
        ready.retention.unwrap().floor(),
        rtk_types::DurationMs::ZERO
    );
    assert_eq!(
        ready.kt_max_staleness,
        Some(rtk_types::defaults::KT_MAX_STALENESS)
    );
    assert_eq!(ready.verified_within, Some(VerifiedWithinPolicy::ByLabel));
    assert_eq!(
        completed(daemon.call::<SpaceList>(&page(None, 10)).await)
            .items
            .len(),
        1
    );
    // Feed the resolved document back through the other preview entry point after editing.
    ready.policy.as_mut().unwrap().webhooks_allowed = false;
    expected.webhooks_allowed = false;
    let revised = completed(
        daemon
            .call::<Preflight>(&PreflightRequest {
                action: PreflightAction::Template(TemplateApplyRequest { create: ready }),
                cached_only: true,
            })
            .await,
    );
    assert_eq!(revised.template_policy.as_ref(), Some(&expected));
    let second = completed(
        daemon
            .call::<SpaceCreate>(&revised.space_creation.unwrap())
            .await,
    );
    assert_eq!(second.template_policy, Some(expected));
    assert_eq!(second.label, revised.label);
    let third = completed(
        daemon
            .call::<TemplateApply>(&TemplateApplyRequest { create: solo() })
            .await,
    );
    assert_eq!(
        third.template_policy,
        Some(rtk_policy::SpaceTemplate::Solo.policy())
    );
    assert_ne!(up.solo.space, second.space);
    assert_ne!(second.space, third.space);
    assert_eq!(second.name, "template.solo");
    assert_eq!(second.confidentiality, rtk_types::Confidentiality::Sealed);
    let mut request = page(None, 1);
    let mut spaces = Vec::new();
    loop {
        let result = completed(daemon.call::<SpaceList>(&request).await);
        assert_eq!(result.items.len(), 1);
        spaces.extend(result.items.into_iter().map(|space| space.space));
        request.cursor = result.next_cursor;
        if request.cursor.is_none() {
            break;
        }
    }
    assert_eq!(spaces.len(), 3);
    spaces.sort();
    spaces.dedup();
    assert_eq!(spaces.len(), 3);
    assert_eq!(
        completed(
            daemon
                .call::<SpaceList>(&page(Some(second.space), 10))
                .await
        )
        .items,
        vec![second.clone()]
    );
    daemon.restart().await;
    assert_eq!(
        completed(
            daemon
                .call::<SpaceGet>(&SpaceRequest {
                    space: second.space
                })
                .await
        ),
        second
    );
}

#[tokio::test]
async fn a_space_created_after_up_is_published_to_the_running_broker() {
    let daemon = Daemon::start().await;
    daemon.up().await;
    let space = completed(daemon.call::<SpaceCreate>(&solo()).await).space;
    let fixture: serde_json::Value =
        serde_json::from_slice(include_bytes!("../../rtk-api/tests/golden/requests.json")).unwrap();
    let mut input = fixture["message.send"].clone();
    input["space"] = serde_json::json!(space);
    input["text"] = "created after broker attachment".into();
    input["idempotency_key"] = serde_json::json!(rtk_types::RequestId::from_bytes([139; 16]));
    let request: MessageSendRequest = serde_json::from_value(input).unwrap();
    assert!(matches!(
        daemon.call::<MessageSend>(&request).await.reply,
        Reply::Completed { .. }
            | Reply::Reported {
                outcome: rtk_types::Outcome::DurablyQueued,
                ..
            }
    ));
    let search = SearchRequest {
        space: Some(space),
        query: request.text.clone(),
        page: page(Some(space), 10),
    };
    let message = tokio::time::timeout(std::time::Duration::from_secs(20), async {
        loop {
            if let Some(message) = completed(daemon.call::<MessageSearch>(&search).await)
                .items
                .into_iter()
                .next()
            {
                break message;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("a newly created space is sequenced without another up or restart");
    assert_eq!(message.text.as_deref(), Some(request.text.as_str()));
    assert_eq!(message.message.space, space);
}

#[tokio::test]
async fn bad_cursors_and_unrepresentable_space_options_are_refused_without_mutation() {
    let daemon = Daemon::start().await;
    daemon.up().await;
    let mut request = page(None, 1);
    request.cursor = Some("not-a-position".into());
    outcome(
        daemon.call::<TemplateList>(&request).await,
        Outcome::Malformed,
    );
    outcome(daemon.call::<SpaceList>(&request).await, Outcome::Malformed);
    request.cursor = Some(usize::MAX.to_string());
    let end = completed(daemon.call::<TemplateList>(&request).await);
    assert!(end.items.is_empty());
    assert!(end.next_cursor.is_none());
    outcome(
        daemon
            .call::<TemplateGet>(&TemplateRequest {
                template: "template.unknown".parse().unwrap(),
            })
            .await,
        Outcome::NotFound,
    );
    let mut create = solo();
    create.name = "requested name must not disappear".into();
    let named = completed(daemon.call::<SpaceCreate>(&create).await);
    assert_eq!(named.name, create.name);
    assert_eq!(
        completed(
            daemon
                .call::<SpaceGet>(&SpaceRequest { space: named.space })
                .await
        )
        .name,
        create.name
    );
    let mut strict = solo();
    let id: rtk_types::CapabilityId = "register".parse().unwrap();
    strict.required_proven.push(id.clone());
    let refusal = Outcome::UnsupportedRequirement { id };
    outcome(daemon.call::<SpaceCreate>(&strict).await, refusal.clone());
    let template = TemplateApplyRequest { create: strict };
    outcome(
        daemon.call::<TemplateApply>(&template).await,
        refusal.clone(),
    );
    outcome(
        daemon
            .call::<Preflight>(&PreflightRequest {
                action: PreflightAction::Template(template),
                cached_only: true,
            })
            .await,
        refusal,
    );
    let mut apply = solo();
    apply.required_capabilities = vec!["rtk.cap.unsupported-space-option/1".parse().unwrap()];
    outcome(
        daemon
            .call::<Preflight>(&PreflightRequest {
                action: PreflightAction::Space(apply.clone()),
                cached_only: true,
            })
            .await,
        Outcome::UnsupportedRequirement {
            id: "rtk.cap.unsupported-space-option/1".parse().unwrap(),
        },
    );
    outcome(
        daemon
            .call::<TemplateApply>(&TemplateApplyRequest { create: apply })
            .await,
        Outcome::UnsupportedRequirement {
            id: "rtk.cap.unsupported-space-option/1".parse().unwrap(),
        },
    );
    assert_eq!(
        completed(daemon.call::<SpaceList>(&page(None, 10)).await)
            .items
            .len(),
        2
    );
}

#[tokio::test]
async fn incident_evidence_cannot_start_with_a_zero_floor() {
    let daemon = Daemon::start().await;
    daemon.up().await;
    let mut incident = SpaceCreateRequest {
        external_rejoin: false,
        template: "template.incident".parse().unwrap(),
        name: "incident evidence".into(),
        retention: rtk_types::RetentionClass::new(rtk_types::DurationMs::ZERO, None),
        ..solo()
    };
    outcome(
        daemon.call::<SpaceCreate>(&incident).await,
        Outcome::Malformed,
    );
    outcome(
        daemon
            .call::<TemplateApply>(&TemplateApplyRequest {
                create: incident.clone(),
            })
            .await,
        Outcome::Malformed,
    );
    assert_eq!(
        completed(daemon.call::<SpaceList>(&page(None, 10)).await)
            .items
            .len(),
        1
    );
    incident.retention = None;
    completed(daemon.call::<SpaceCreate>(&incident).await);
}
