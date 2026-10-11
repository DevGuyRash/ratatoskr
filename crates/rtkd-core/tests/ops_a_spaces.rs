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
    let second = completed(daemon.call::<SpaceCreate>(&solo()).await);
    let third = completed(
        daemon
            .call::<TemplateApply>(&TemplateApplyRequest { create: solo() })
            .await,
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
    let mut apply = solo();
    apply.required_capabilities = vec!["rtk.cap.unsupported-space-option/1".parse().unwrap()];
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
