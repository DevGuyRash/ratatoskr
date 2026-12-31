//! The archive of a space through its daemons (PRD §7.3, §7.9): the declared custodian archives
//! what is eligible when it is sent, a member that joins later reads it from there, and a burn
//! reaches every archived copy.
#![cfg(unix)]
#[path = "support/ops_l_api.rs"]
mod api;
#[path = "support/governance.rs"]
mod governance;
#[path = "support/restore.rs"]
mod restore;

use rtk_api::{dto::*, ops};
use rtk_proto::{HeaderBurnClass, Payload, TextPayload};
use rtk_sdk::Compose;
use rtk_types::{BurnClass, BurnTrigger, DurationMs, MessageRef, RetentionClass, SpaceId};
use rtkd_core::endpoint::EndpointRuntime;
use std::sync::Arc;

use restore::eventually;

async fn say(
    from: &EndpointRuntime,
    space: SpaceId,
    text: &str,
    shape: impl FnOnce(&mut Compose),
) -> MessageRef {
    let thread = from.endpoint().space_info(space).await.unwrap().main_thread;
    let mut compose = Compose::new(
        space,
        thread,
        Payload::Text(TextPayload {
            text: text.into(),
            supersedes: None,
        }),
    );
    shape(&mut compose);
    let id = from.endpoint().send(compose).await.unwrap();
    let client = from.sequencer().await.unwrap();
    client.wait_accepted(id, governance::WAIT).await.unwrap();
    from.endpoint().sent_ref(id).await.unwrap()
}

async fn admit(from: &Arc<EndpointRuntime>, to: &Arc<EndpointRuntime>, space: SpaceId) {
    let invitation = from.endpoint().invite(space, to.principal()).await.unwrap();
    let rtk_sdk::JoinDecision::Offer(offer) =
        to.endpoint().consider_invitation(invitation).await.unwrap()
    else {
        panic!("the member's manifest allows admission")
    };
    let pending = from.endpoint().admit(*offer).await.unwrap();
    let client = from.sequencer().await.unwrap();
    client
        .wait_accepted(pending.commit, governance::WAIT)
        .await
        .unwrap();
    let welcome = from.endpoint().welcome(pending).await.unwrap();
    to.endpoint().accept_welcome(welcome).await.unwrap();
}

async fn read(
    api: &api::Api,
    space: SpaceId,
    after: Option<rtk_types::Seq>,
    limit: u32,
) -> ArchiveView {
    api::completed(
        api.call::<ops::ArchiveRead>(&ArchiveReadRequest {
            space,
            after,
            limit,
        })
        .await,
    )
}
fn texts(view: &ArchiveView) -> Vec<&str> {
    view.messages
        .iter()
        .map(|message| message.text.as_deref().unwrap())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_later_member_reads_what_the_custodian_archived_until_it_burns() {
    let fixture = governance::Fixture::new().await;
    let [alice, bob, carol] = [0, 1, 2].map(|n| fixture.members[n].clone());
    let a = api::Api::start(fixture.dirs[0].path(), alice.clone()).await;
    let b = api::Api::start(fixture.dirs[1].path(), bob.clone()).await;
    let c = api::Api::start(fixture.dirs[2].path(), carol.clone()).await;
    let upkeep: Vec<_> = [&a, &b, &c]
        .into_iter()
        .map(|api| tokio::spawn(api.context().run_archives()))
        .collect();

    // Bob is the declared custodian of what Alice's space keeps for a week.
    let request = SpaceCreateRequest {
        external_rejoin: false,
        name: "archived".into(),
        template: "template.team".parse().unwrap(),
        confidentiality: rtk_types::Confidentiality::Sealed,
        discoverability: rtk_types::Discoverability::Private,
        required_capabilities: vec![],
        required_proven: Vec::new(),
        keep_little: false,
        default_burn: None,
        retention: RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_days(7))),
        policy: None,
        profile: Default::default(),
        history_policy: HistoryPolicy::Archive,
        archive_custodians: vec![bob.principal()],
        witnesses: None,
        kt_max_staleness: None,
        verified_within: None,
    };
    let preview = api::completed(
        a.call::<ops::Preflight>(&PreflightRequest {
            action: PreflightAction::Space(request.clone()),
            cached_only: true,
        })
        .await,
    );
    assert!(
        preview
            .open_paths
            .iter()
            .any(|line| line.contains("forward secrecy"))
    );
    let created = api::completed(a.call::<ops::SpaceCreate>(&request).await);
    assert!(created.label_text.contains("forward secrecy"));
    let space = created.space;
    admit(&alice, &bob, space).await;

    let kept = say(&alice, space, "kept for later members", |_| {}).await;
    let burned = say(&alice, space, "burned after it was archived", |_| {}).await;
    // None of these is ever archived: a burn class, a shorter ceiling, a restricted audience.
    say(&alice, space, "gone tomorrow", |compose| {
        compose.burn = Some(HeaderBurnClass {
            triggers: BurnClass::new([BurnTrigger::AfterDuration {
                after: DurationMs::from_days(1),
            }]),
            hide_until_floor: false,
        });
    })
    .await;
    say(&alice, space, "short-lived", |compose| {
        compose.retention = RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_days(1)));
    })
    .await;
    say(&alice, space, "for Bob alone", |compose| {
        compose.audience = rtk_proto::Audience::Principals([bob.principal()].into());
    })
    .await;
    let last = say(&bob, space, "the custodian's own", |_| {}).await;
    let archive = eventually(async || {
        let view = read(&b, space, None, 16).await;
        (view.messages.last()?.message == last).then_some(view)
    })
    .await;
    let eligible = [
        "kept for later members",
        "burned after it was archived",
        "the custodian's own",
    ];
    assert_eq!(texts(&archive), eligible);
    assert!(archive.custodian && archive.complete);
    assert_eq!(archive.custodians, [bob.principal()]);
    // The space's ledger names the archive.
    eventually(async || {
        let disclosures = alice.endpoint().disclosures(space, None, 16).await.ok()?;
        disclosures
            .iter()
            .any(|d| d.intent.statement.path == rtk_proto::DisclosurePath::Archive)
            .then_some(())
    })
    .await;

    // Carol joins afterwards. She can decrypt none of it herself and asks nobody by hand.
    admit(&alice, &carol, space).await;
    let joined = api::completed(c.call::<ops::SpaceGet>(&SpaceRequest { space }).await);
    assert!(joined.label_text.contains("forward secrecy"));
    assert!(carol.endpoint().body(kept).await.is_err());
    let view = eventually(async || {
        let view = read(&c, space, None, 16).await;
        view.complete.then_some(view)
    })
    .await;
    assert!(
        serde_json::to_string(&view)
            .unwrap()
            .contains("forward secrecy")
    );
    assert_eq!(texts(&view), eligible);
    assert!(!view.custodian);
    assert_eq!(view.messages[0].author, alice.principal());
    assert_eq!(view.messages[0].message, kept);
    assert_eq!(view.messages[0].on_behalf_of, None);
    assert_eq!(
        view.messages[0].copy_attribution,
        Some(CopyAttribution::Unknown)
    );
    let page = read(&c, space, None, 1).await;
    assert_eq!(page.next, Some(kept.seq));
    assert_eq!(texts(&read(&c, space, page.next, 16).await), eligible[1..]);

    // A burn reaches the custodian's copy and Carol's, though she never held the message.
    let client = alice.sequencer().await.unwrap();
    client
        .burn(alice.endpoint().request_burn(burned).await.unwrap())
        .await
        .unwrap();
    let survivors = ["kept for later members", "the custodian's own"];
    for api in [&b, &c] {
        eventually(async || (texts(&read(api, space, None, 16).await) == survivors).then_some(()))
            .await;
    }
    // Until the epoch rotates, the burned key's wrapped copies are not yet erased.
    let before = read(&b, space, None, 1).await.epoch.unwrap();
    let rotated = api::completed(b.call::<ops::ArchiveRotate>(&SpaceRequest { space }).await);
    assert_eq!(rotated.epoch, before + 1);
    assert_eq!(texts(&read(&b, space, None, 16).await), survivors);

    for api in [&a, &b, &c] {
        api.context().lifecycle.shutdown.cancel();
    }
    for task in upkeep {
        task.await.unwrap();
    }
    for api in [a, b, c] {
        api.close().await;
    }
    drop((alice, bob, carol, client));
    fixture.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delayed_archive_upkeep_obeys_send_time_policy_and_preserves_history_on_default_changes() {
    let fixture = governance::Fixture::new().await;
    let owner = &fixture.members[0];
    let space = fixture.space;
    let api = api::Api::start(fixture.dirs[0].path(), owner.clone()).await;
    let sdk = owner.endpoint();
    let before = say(owner, space, "before opt-in", |_| {}).await;
    let retention =
        |days| RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_days(days))).unwrap();
    for days in [7, 2] {
        let update: SpaceUpdateRequest = serde_json::from_value(serde_json::json!({
            "space": space,
            "if_generation": sdk.space_info(space).await.unwrap().policy_generation,
            "history_policy": HistoryPolicy::Archive,
            "archive_custodians": [owner.principal()],
            "retention": retention(days)
        }))
        .unwrap();
        api::completed(api.call::<ops::SpaceUpdate>(&update).await);
        if days == 7 {
            say(owner, space, "too short when sent", |compose| {
                compose.retention = Some(retention(3));
            })
            .await;
        }
    }
    say(owner, space, "eligible now", |_| {}).await;
    assert!(sdk.body(before).await.is_ok());
    sdk.maintain_archives().await.unwrap();
    assert_eq!(texts(&read(&api, space, None, 16).await), ["eligible now"]);

    let mut envelope = EnvelopeRequest {
        space,
        if_generation: sdk.space_info(space).await.unwrap().policy_generation,
        retention: retention(2),
        allowed_triggers: vec![BurnTriggerKind::AfterDuration],
        default_burn: Some(BurnTrigger::AfterDuration {
            after: DurationMs::from_days(1),
        }),
        compact_tombstones: false,
        force_mls_update: false,
        reporting: true,
        auditor: None,
        existing_messages: None,
    };
    let changed = api::completed(api.call::<ops::SpacePolicySetEnvelope>(&envelope).await);
    say(owner, space, "sent with a burn trigger", |_| {}).await;
    sdk.maintain_archives().await.unwrap();
    assert_eq!(texts(&read(&api, space, None, 16).await), ["eligible now"]);
    envelope.if_generation = changed.generation;
    envelope.default_burn = None;
    api::completed(api.call::<ops::SpacePolicySetEnvelope>(&envelope).await);
    say(owner, space, "after removal", |_| {}).await;
    sdk.maintain_archives().await.unwrap();
    assert_eq!(
        texts(&read(&api, space, None, 16).await),
        ["eligible now", "after removal"]
    );
    // The same default reaches back only when it is confirmed, and only to what is there now.
    envelope.if_generation = sdk.space_info(space).await.unwrap().policy_generation;
    envelope.default_burn = Some(BurnTrigger::AfterDuration {
        after: DurationMs::from_days(1),
    });
    envelope.existing_messages = Some(rtk_api::dto::ExistingMessages::ConfirmIrreversible);
    let changed = api::completed(api.call::<ops::SpacePolicySetEnvelope>(&envelope).await);
    assert!(read(&api, space, None, 16).await.messages.is_empty());
    envelope.if_generation = changed.generation;
    envelope.default_burn = None;
    envelope.existing_messages = None;
    api::completed(api.call::<ops::SpacePolicySetEnvelope>(&envelope).await);
    say(owner, space, "after the limit", |_| {}).await;
    sdk.maintain_archives().await.unwrap();
    assert_eq!(
        texts(&read(&api, space, None, 16).await),
        ["after the limit"]
    );
    api.close().await;
    fixture.close().await;
}
