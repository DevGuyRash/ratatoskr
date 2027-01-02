#![cfg(all(any(unix, windows), feature = "notify"))]
//! A member attaches, uses and detaches a mirror bridge through the daemon's local API (PRD
//! §17.6, §6.9, §4.3, §12.9, §19). The member's endpoint sits behind the real operation
//! dispatcher; the bridge is a second member endpoint of the same real broker, as its own
//! process would be, reaching a TLS platform fake.
#[path = "../../rtk-bridges/tests/support/deployment.rs"]
mod deployment;
#[path = "../../rtk-bridges/tests/support/enrollment.rs"]
mod enrollment;
#[path = "support/member_daemon.rs"]
mod member_daemon;
#[path = "../../rtk-bridges/tests/support/platform.rs"]
mod platform;
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod sdk;
#[path = "../../rtk-bridges/tests/support/world.rs"]
mod world;

use member_daemon::Daemon;
use rtk_api::{
    dto::{
        BridgeAttachRequest, BridgeDetached, BridgeLinkRequest, BridgeState, BridgeView, Committed,
        ConfirmRequest, ExplainRequest, ExplainTarget, PageRequest, PreflightAction,
        PreflightRequest, Rce, RegistrationKind, RegistrationMode, RegistrationRequest, Reply,
        Response,
    },
    ops,
};
use rtk_bridges::{
    Platform, bridge::Adoption, inbound::Inbound, outbound::operation_descriptors, principal,
};
use rtk_proto::{BridgeMode, CeremonyChannel, CeremonyConfirmation, CeremonyDecision, Signed};
use rtk_types::{Outcome, ProposalId, RegistrationId};
use std::{sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;
use world::{Base, NoFiles, OPERATOR, SERIAL};

fn completed<T: std::fmt::Debug>(response: Response<T>) -> T {
    match response.reply {
        Reply::Completed { result } => result,
        reply => panic!("expected completed, got {reply:?}"),
    }
}
fn outcome<T: std::fmt::Debug>(response: Response<T>, expected: Outcome) {
    match response.reply {
        reply @ Reply::Reported { .. } => {
            let Reply::Reported { outcome, .. } = &reply else {
                unreachable!()
            };
            assert_eq!(*outcome, expected, "{reply:?}");
        }
        reply => panic!("expected {expected}, got {reply:?}"),
    }
}
fn ceremony_id<T: std::fmt::Debug>(response: Response<T>) -> ProposalId {
    match response.reply {
        Reply::Reported {
            outcome: Outcome::CeremonyRequired,
            proposal_id: Some(id),
            ..
        } => id,
        reply => panic!("expected a ceremony, got {reply:?}"),
    }
}
fn page() -> PageRequest {
    PageRequest {
        space: None,
        cursor: None,
        limit: 10,
    }
}

/// The words a proposal is rendered in: the space's approvals by the SDK, a bridge's own
/// ceremonies by the bridge.
fn render(base: &Base, proposal: &rtk_proto::Proposal) -> String {
    match proposal.class {
        rtk_proto::CeremonyClass::HumanApproval | rtk_proto::CeremonyClass::DestinationGrowth => {
            base.alice.endpoint.render_proposal(proposal).unwrap().text
        }
        _ => rtk_bridges::identity::render(proposal).unwrap(),
    }
}

/// What the member's enrolled device signs after the proposal is rendered to them.
fn signed(
    base: &Base,
    proposal: &rtk_proto::Proposal,
    channel: CeremonyChannel,
) -> Rce<Signed<CeremonyConfirmation>> {
    let key = rtk_crypto::KeyStore::signing_key(&*base.alice.keystore, rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let rendered = render(base, proposal);
    Rce::new(
        &Signed::sign(
            CeremonyConfirmation {
                proposal: proposal.id,
                class: proposal.class,
                decision: CeremonyDecision::Confirm,
                rendered: rtk_proto::rendered_digest(proposal, &rendered).unwrap(),
                channel,
                device: base.alice.device,
                confirmed_at: base.alice.endpoint.now(),
            },
            &key,
        )
        .unwrap(),
    )
    .unwrap()
}
async fn proposal_of(daemon: &Daemon, id: ProposalId) -> rtk_proto::Proposal {
    completed(
        daemon
            .call::<ops::ProposalGet>(&rtk_api::dto::ProposalRequest { proposal: id })
            .await,
    )
    .proposal
    .decode()
    .unwrap()
}
fn confirm(
    proposal: ProposalId,
    confirmation: Option<Rce<Signed<CeremonyConfirmation>>>,
) -> ConfirmRequest {
    ConfirmRequest {
        secret_grants: Vec::new(),
        proposal,
        confirmation,
    }
}

#[test]
fn a_member_attaches_uses_and_detaches_a_bridge_through_the_daemon() {
    world::on_large_stack(scenario);
}

async fn scenario() {
    let _serial = SERIAL.lock().await;
    let base = Base::build(Arc::new(rtk_env::SystemClock)).await;
    let daemon = Daemon::start(&base).await;
    let (space, bridge) = (base.space, base.member.principal);
    let attach = BridgeAttachRequest {
        space,
        principal: bridge,
        platform: rtk_api::dto::Platform::Slack,
        mode: Some(BridgeMode::Mirror),
        operator: OPERATOR.into(),
        infrastructure: "Acme Cloud".into(),
        stance: Platform::Slack.outbound_kind().default_stance(),
        approval: None,
        relay_certificate: None,
    };
    assert!(
        completed(daemon.call::<ops::BridgeList>(&page()).await)
            .items
            .is_empty()
    );

    // A preflight predicts the attachment and attaches nothing: every author is withheld until
    // their own manifest names the bridge.
    let predicted = completed(
        daemon
            .call::<ops::Preflight>(&PreflightRequest {
                action: PreflightAction::Bridge(attach.clone()),
                cached_only: false,
            })
            .await,
    );
    let registration = predicted
        .registration
        .expect("a bridge attachment predicts its registration");
    assert_eq!(registration.kind, Some(RegistrationKind::Bridge));
    assert_eq!(registration.readers, [bridge]);
    assert!(
        registration.disclosure.contains("Slack, which keeps"),
        "{}",
        registration.disclosure
    );
    assert!(
        !registration
            .withheld_authors
            .contains(&base.alice.principal)
    );
    assert!(registration.withheld_authors.contains(&base.bob.principal));
    assert!(
        predicted
            .unknown
            .iter()
            .any(|item| item.contains(&base.bob.principal.to_string()))
    );
    assert!(
        completed(daemon.call::<ops::BridgeList>(&page()).await)
            .items
            .is_empty()
    );
    // Relay-sealed mail goes only to the attacher's bound key, so a request that names no
    // certificate is malformed, before any ceremony (PRD §17.6, §4.11).
    outcome(
        daemon
            .call::<ops::BridgeAttach>(&BridgeAttachRequest {
                platform: rtk_api::dto::Platform::Email,
                mode: Some(BridgeMode::RelaySealed),
                stance: Platform::Email.outbound_kind().default_stance(),
                ..attach.clone()
            })
            .await,
        Outcome::Malformed,
    );
    // A request that names no mode is a mirror, and one for mail that gives a certificate is not.
    for (platform, relay_certificate, mode) in [
        (rtk_api::dto::Platform::Slack, None, BridgeMode::Mirror),
        (
            rtk_api::dto::Platform::Email,
            Some("a certificate".to_owned()),
            BridgeMode::RelaySealed,
        ),
    ] {
        let foretold = completed(
            daemon
                .call::<ops::Preflight>(&PreflightRequest {
                    action: PreflightAction::Bridge(BridgeAttachRequest {
                        platform,
                        mode: None,
                        relay_certificate,
                        ..attach.clone()
                    }),
                    cached_only: false,
                })
                .await,
        );
        let registration = foretold.registration.expect("a registration");
        assert_eq!(registration.mode, Some(RegistrationMode::Bridge(mode)));
    }
    // Attaching is a ceremony on an enrolled device. The approval names the platform and states
    // what it keeps (PRD §17.6).
    let first = ceremony_id(daemon.call::<ops::BridgeAttach>(&attach).await);
    let proposal = proposal_of(&daemon, first).await;
    let text = render(&base, &proposal);
    assert!(text.contains("Slack"), "{text}");
    assert!(
        text.contains("this platform keeps what it receives."),
        "{text}"
    );
    assert!(text.contains(OPERATOR), "{text}");
    assert!(
        text.contains("Approves future deliveries matching"),
        "{text}"
    );
    let with = |approval| BridgeAttachRequest {
        approval: Some(approval),
        relay_certificate: None,
        ..attach.clone()
    };
    outcome(
        daemon.call::<ops::BridgeAttach>(&with(first)).await,
        Outcome::CeremonyRequired,
    );
    outcome(
        daemon.call::<ops::Confirm>(&confirm(first, None)).await,
        Outcome::CeremonyRequired,
    );
    outcome(
        daemon
            .call::<ops::Confirm>(&confirm(
                first,
                Some(signed(&base, &proposal, CeremonyChannel::SharedShell)),
            ))
            .await,
        Outcome::SeparationRequired,
    );
    let _: Committed = completed(
        daemon
            .call::<ops::Confirm>(&confirm(
                first,
                Some(signed(&base, &proposal, CeremonyChannel::SeparateDevice)),
            ))
            .await,
    );
    // The approval is for exactly what it rendered.
    outcome(
        daemon
            .call::<ops::BridgeAttach>(&BridgeAttachRequest {
                operator: "Another Operator".into(),
                ..with(first)
            })
            .await,
        Outcome::PolicyDenied,
    );
    assert!(
        base.bridge
            .serve_handoffs(&base.served())
            .await
            .unwrap()
            .answered
            .is_empty(),
        "nothing was attached, so the bridge was never invited"
    );

    // The approved attachment is declared and the bridge invited.
    let second = ceremony_id(daemon.call::<ops::BridgeAttach>(&attach).await);
    let proposal = proposal_of(&daemon, second).await;
    let _: Committed = completed(
        daemon
            .call::<ops::Confirm>(&confirm(
                second,
                Some(signed(&base, &proposal, CeremonyChannel::SeparateDevice)),
            ))
            .await,
    );
    // Alice's own approval never counts: approval is the space's, on top of her right to attach
    // (PRD §17.6, §6.9). Bob, who may approve, decides on his separated device.
    outcome(
        daemon.call::<ops::BridgeAttach>(&with(second)).await,
        Outcome::PolicyDenied,
    );
    let asks = sdk_until(&base, || async {
        base.bob
            .endpoint
            .approval_asks(space)
            .await
            .ok()
            .filter(|asks| asks.len() >= 2)
    })
    .await;
    for ask in &asks {
        let attachment = rtk_codec::from_slice(&ask.request.args).unwrap();
        base.decide(&base.bob, &attachment).await;
    }
    // The approval is sequenced and returns to this endpoint before it can attach anything.
    let view: BridgeView = sdk_until(&base, || async {
        match daemon.call::<ops::BridgeAttach>(&with(second)).await.reply {
            Reply::Completed { result } => Some(result),
            _ => None,
        }
    })
    .await;
    assert_eq!(view.space, space);
    assert_eq!(view.principal, bridge);
    assert_eq!(view.operator, OPERATOR);
    assert_eq!(view.infrastructure, "Acme Cloud");
    let id: RegistrationId = view.registration;
    assert_eq!(view.state, BridgeState::Waiting);
    let listed = completed(daemon.call::<ops::BridgeList>(&page()).await).items;
    assert_eq!(listed, std::slice::from_ref(&view));

    // The bridge answers, the daemon admits it, the humans acknowledge the growth and the
    // attachment is announced (PRD §4.3).
    assert_eq!(
        base.bridge
            .serve_handoffs(&base.served())
            .await
            .unwrap()
            .answered,
        [id]
    );
    daemon.worker_pass().await;
    assert!(
        base.bridge
            .serve_handoffs(&base.served())
            .await
            .unwrap()
            .joined
    );
    for human in [&base.bob, &base.carol] {
        world::acknowledge_growth(human, space, bridge).await;
    }
    let listed = completed(daemon.call::<ops::BridgeList>(&page()).await).items;
    let held = listed[0]
        .held
        .as_deref()
        .expect("the attacher must review the new destination");
    let id_to_review = base
        .alice
        .endpoint
        .propose_egress_acknowledgment(space)
        .await
        .unwrap();
    assert!(
        held.contains(&format!("rtk confirm {id_to_review}")),
        "{held}"
    );
    let pending = proposal_of(&daemon, id_to_review).await;
    let declaration = render(&base, &pending);
    for detail in [
        "slack",
        OPERATOR,
        "infrastructure not declared",
        "does not opt you in",
    ] {
        assert!(declaration.contains(detail), "{declaration}");
    }
    let decision = signed(&base, &pending, CeremonyChannel::SeparateDevice);
    let next = ceremony_id(
        daemon
            .call::<ops::Confirm>(&confirm(id_to_review, Some(decision)))
            .await,
    );
    assert_ne!(next, id_to_review);
    let attachment = proposal_of(&daemon, next).await;
    assert!(render(&base, &attachment).contains(&id.to_string()));
    daemon.worker_pass().await;
    let listed = completed(daemon.call::<ops::BridgeList>(&page()).await).items;
    assert_ne!(listed[0].state, BridgeState::Waiting);
    let state = listed[0].state;
    assert_eq!(listed, [BridgeView { state, ..view }]);

    // `explain bridge` shows what the member and the platform read.
    let explained = completed(
        daemon
            .call::<ops::Explain>(&ExplainRequest {
                target: ExplainTarget::Bridge(id),
                diagram: true,
            })
            .await,
    );
    assert!(
        explained
            .unknown
            .iter()
            .any(|item| item == "delivery history")
    );
    let trace = explained.registration.expect("a registration trace");
    assert_eq!(trace.kind, Some(RegistrationKind::Bridge));
    assert_eq!(
        trace.mode,
        Some(RegistrationMode::Bridge(BridgeMode::Mirror))
    );
    assert!(!trace.revoked);
    assert!(explained.mermaid.is_some());
    let detail = explained.detail.expect("detail").to_string();
    assert!(detail.contains(OPERATOR), "{detail}");
    for told in [
        "plaintext reaches the bridge operator and Slack",
        "Confidentiality from the bridge operator: none",
        "Deletion on a platform: advisory, no bound",
    ] {
        assert!(detail.contains(told), "{told:?} in {detail}");
    }
    // The bridge adopts what was announced and nothing else.
    let adopted = sdk_until(&base, || async {
        let found = base.bridge.adopt().await.unwrap();
        (!found.is_empty()).then_some(found)
    })
    .await;
    assert_eq!(adopted, [Adoption::Adopted(id)]);
    let registration = base.bridge.registration(id).await.unwrap();

    // The attachment is a declared plaintext recipient of the space (PRD §3.5, §7.5).
    let mut inventory = None;
    for _ in 0..40 {
        let held = completed(
            daemon
                .call::<ops::SpaceInventory>(&rtk_api::dto::SpaceRequest { space })
                .await,
        );
        if held.declared_destinations.contains("via mirror bridge") {
            inventory = Some(held);
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(inventory.is_some(), "the inventory names the bridge");
    for human in [&base.alice, &base.bob, &base.carol] {
        world::catch_up(human, space, &base.member).await;
        let shown = world::review_destinations(human, space).await;
        assert!(
            shown.contains("bridge-opt-in") && shown.contains(&id.to_string()),
            "{shown}"
        );
    }

    // The author's own manifest opts in, and the daemon publishes it; a message is then posted
    // once, and an author who published nothing is only ever a placeholder (PRD §12.9).
    sdk_until(&base, || async {
        base.member
            .endpoint
            .consent_projections(space, [base.alice.principal].into())
            .await
            .ok()
            .and_then(|projections| {
                projections
                    .fresh(
                        base.alice.principal,
                        space,
                        base.world.pki.now(),
                        rtk_types::defaults::CONSENT_FRESHNESS,
                    )
                    .filter(|p| p.bridge_attachments.contains(&id))
                    .map(|_| ())
            })
    })
    .await;
    base.says(&base.alice, &base.a, "hello from alice").await;
    let withheld = base
        .says(&base.bob, &base.b, "bob never published an opt-in")
        .await;
    let report = base.bridge.mirror_pass(&registration).await.unwrap();
    assert_eq!((report.posted, report.withheld), (1, 1), "{report:?}");
    assert!(base.texts().contains(&"hello from alice".to_owned()));
    assert!(
        !base
            .texts()
            .iter()
            .any(|text| text.contains("bob never published")),
        "an author who did not opt in is never mirrored as content"
    );

    let author = Daemon::start_for(&base, &base.bob, base.b.clone()).await;
    let trace = sdk_until(&base, || async {
        let trace = completed(
            author
                .call::<ops::Explain>(&ExplainRequest {
                    target: ExplainTarget::Bridge(id),
                    diagram: false,
                })
                .await,
        );
        (trace.registration.as_ref()?.deliveries.len() == 2).then_some(trace)
    })
    .await;
    assert_eq!(trace.registration.unwrap().notices.len(), 1);
    let detail = trace.detail.unwrap();
    assert_eq!(detail["posts"][0]["placeholder"], false);
    assert_eq!(detail["posts"][1]["placeholder"], true);
    assert_eq!(detail["posts"][1]["message"], serde_json::json!(withheld));
    assert!(!detail.to_string().contains("bob never published"));
    author.close().await;

    // Linking: the bridge posts a one-time code to the platform account, the member confirms it
    // on an enrolled device (PRD §17.6 identity).
    let dialogue = {
        let (bridge, registration) = (base.bridge.clone(), registration.clone());
        let stop = CancellationToken::new();
        let task = tokio::spawn({
            let stop = stop.clone();
            async move {
                while !stop.is_cancelled() {
                    let _ = bridge.serve_dialogue(&registration).await;
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        });
        (stop, task)
    };
    let link = BridgeLinkRequest {
        registration: id,
        principal: base.alice.principal,
        platform_account: "team/U-alice".into(),
        proposal: None,
        code: None,
        confirmation: None,
    };
    outcome(
        daemon
            .call::<ops::BridgeLink>(&BridgeLinkRequest {
                principal: base.bob.principal,
                ..link.clone()
            })
            .await,
        Outcome::PolicyDenied,
    );
    let challenge = completed(daemon.call::<ops::BridgeLink>(&link).await)
        .proposal
        .decode()
        .unwrap();
    let code = base.code_sent_to("U-alice");
    let second_phase = |code: &str, channel| BridgeLinkRequest {
        proposal: Some(challenge.id),
        code: Some(code.to_owned()),
        confirmation: Some(signed(&base, &challenge, channel)),
        ..link.clone()
    };
    outcome(
        daemon
            .call::<ops::BridgeLink>(&second_phase(
                "not-the-code",
                CeremonyChannel::SeparateDevice,
            ))
            .await,
        Outcome::PolicyDenied,
    );
    outcome(
        daemon
            .call::<ops::BridgeLink>(&second_phase(&code, CeremonyChannel::SharedShell))
            .await,
        Outcome::SeparationRequired,
    );
    completed(
        daemon
            .call::<ops::BridgeLink>(&second_phase(&code, CeremonyChannel::SeparateDevice))
            .await,
    );
    assert!(
        base.bridge
            .identities()
            .linked(&world::account_of("U-alice"))
            .await
            .unwrap()
            .is_some_and(|linked| linked.principal == base.alice.principal)
    );

    // A typed operation from the linked account is a proposal; it runs only after its
    // principal confirms it on an enrolled device, once, under that principal's authority.
    base.grant(&base.alice, |rights| {
        rights.insert(rtk_policy::Right::new("deploy").unwrap());
    })
    .await;
    let command = base.slack_command("U-alice", "/deploy", "prod").await;
    base.bridge
        .ingest_event(&registration, Inbound::Event(command), &NoFiles, &*base.m)
        .await
        .unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let reader = rtk_bridges::store::BridgeStore::new(
        rtk_store::EndpointStore::open(scratch.path().join("reader.db")).unwrap(),
        base.world.pki.pool.clone(),
    );
    let (operation, shown) = sdk_until(&base, || async {
        principal::operation_proposals(&base.alice.endpoint, &reader, space, bridge)
            .await
            .unwrap()
            .into_iter()
            .next()
    })
    .await;
    assert_eq!(shown.name, "deploy");
    // Unlinking changes future attribution only. The proposal the bridge
    // already delivered remains the same request for Alice to decide.
    let unlink = rtk_api::dto::BridgeUnlinkRequest {
        registration: id,
        principal: base.alice.principal,
        platform_account: link.platform_account.clone(),
    };
    completed(daemon.call::<ops::BridgeUnlink>(&unlink).await);
    assert!(
        base.bridge
            .identities()
            .linked(&world::account_of("U-alice"))
            .await
            .unwrap()
            .is_none()
    );
    outcome(
        daemon
            .call::<ops::BridgeConfirm>(&confirm(operation.id, None))
            .await,
        Outcome::CeremonyRequired,
    );
    outcome(
        daemon
            .call::<ops::BridgeConfirm>(&confirm(
                operation.id,
                Some(signed(&base, &operation, CeremonyChannel::SharedShell)),
            ))
            .await,
        Outcome::SeparationRequired,
    );
    let _: Committed = completed(
        daemon
            .call::<ops::BridgeConfirm>(&confirm(
                operation.id,
                Some(signed(&base, &operation, CeremonyChannel::SeparateDevice)),
            ))
            .await,
    );
    let mut ran = Vec::new();
    for row in base.alice.endpoint.history(space).await.unwrap() {
        if row.kind == rtk_types::Kind::Request
            && let Ok(body) = base.alice.endpoint.body(row.message).await
            && let rtk_proto::Payload::Request(request) = body.payload
        {
            ran.push((row.sender, request.op));
        }
    }
    assert_eq!(
        ran,
        [(base.alice.principal, "deploy".to_owned())],
        "the operation runs as its principal, never as the bridge"
    );
    outcome(
        daemon
            .call::<ops::BridgeConfirm>(&confirm(
                operation.id,
                Some(signed(&base, &operation, CeremonyChannel::SeparateDevice)),
            ))
            .await,
        Outcome::NotFound,
    );
    dialogue.0.cancel();
    dialogue.1.await.unwrap();

    // Detaching is journal-first: once it returns the bridge posts nothing more. Alice administers
    // the space, so her device has taken the bridge out as well.
    let posts = base.fake.count();
    let detached = completed(
        daemon
            .call::<ops::BridgeDetach>(&RegistrationRequest { registration: id })
            .await,
    );
    assert_eq!(detached.still_member, None);
    assert!(!is_member(&base.alice, space, bridge).await);
    assert!(
        completed(daemon.call::<ops::BridgeList>(&page()).await)
            .items
            .is_empty()
    );
    let explained = completed(
        daemon
            .call::<ops::Explain>(&ExplainRequest {
                target: ExplainTarget::Bridge(id),
                diagram: false,
            })
            .await,
    );
    assert!(
        explained
            .registration
            .expect("a registration trace")
            .revoked
    );
    base.says(&base.alice, &base.a, "after the detach").await;
    let _ = base.bridge.mirror_pass(&registration).await;
    assert_eq!(base.fake.count(), posts, "nothing reaches the platform");
    assert!(
        !names_the_bridge(&daemon, space).await,
        "a bridge that is out is no recipient any more"
    );
    daemon.close().await;
}

/// Whether the plaintext inventory names a mirror bridge as a recipient.
async fn names_the_bridge(daemon: &Daemon, space: rtk_types::SpaceId) -> bool {
    let request = rtk_api::dto::SpaceRequest { space };
    let held = completed(daemon.call::<ops::SpaceInventory>(&request).await);
    held.declared_destinations.contains("via mirror bridge")
}
async fn is_member(
    seen_by: &sdk::Member,
    space: rtk_types::SpaceId,
    principal: rtk_types::PrincipalId,
) -> bool {
    let info = seen_by.endpoint.space_info(space).await.unwrap();
    info.members.contains(&principal)
}

/// Retry `step` as the bridge's endpoint receives, until it yields.
async fn sdk_until<T, F, Fut>(base: &Base, step: F) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    world::until(&base.member.endpoint, step).await
}

/// Hands over the events it is given, once.
#[derive(Default)]
struct Events(std::sync::Mutex<Vec<rtk_bridges::ingest::VerifiedEvent>>);
struct Connection(Arc<Events>);
impl rtk_bridges::inbound::InboundSource for Connection {
    type Ack = ();
    async fn next(
        &self,
        _: &rtk_bridges::registration::Registration,
    ) -> rtk_bridges::Result<Vec<(rtk_bridges::Result<Inbound>, ())>> {
        Ok(std::mem::take(&mut *self.0.0.lock().unwrap())
            .into_iter()
            .map(|event| (Ok(Inbound::Event(event)), ()))
            .collect())
    }
    async fn commit(
        &self,
        _: &rtk_bridges::registration::Registration,
        _: Vec<()>,
    ) -> rtk_bridges::Result<()> {
        Ok(())
    }
}

#[test]
fn a_platform_users_request_reaches_the_counterparts_daemon_and_is_answered_by_its_worker() {
    world::on_large_stack(start_talking);
}

async fn start_talking() {
    let _serial = SERIAL.lock().await;
    let s = world::Scenario::new().await;
    s.adopted().await;
    s.bridge_reads_the_log().await;
    // Bob's daemon runs its worker as `rtkd run` does; the bridge runs its service rounds as
    // `rtkd bridge` does. Neither calls the other's helpers.
    let daemon = Daemon::start_for(&s, &s.bob, s.b.clone()).await;
    let events = Arc::new(Events::default());
    let service = rtk_bridges::service::Service {
        bridge: s.bridge.clone(),
        source: Connection(events.clone()),
        files: NoFiles,
        spaces: vec![s.served()],
        pair_template: s.world.pki.template(rtk_policy::SpaceTemplate::Team),
    };
    let command = s.slack_command("U-dan", "/talk", world::BOB_HANDLE).await;
    events.0.lock().unwrap().push(command);
    service.round().await;
    let bob = s.bob.principal;
    let pair = sdk_until(&s, || async {
        service.round().await;
        daemon.worker_pass().await;
        for space in s.bob.endpoint.spaces().await.unwrap() {
            let info = s.bob.endpoint.space_info(space).await.unwrap();
            if matches!(
                info.kind,
                rtk_sdk::SpaceKind::BridgedPair { counterpart, .. } if counterpart == bob
            ) {
                return Some(info);
            }
        }
        None
    })
    .await;
    assert!(
        pair.label_text
            .contains("The bridge operator and Slack read everything here."),
        "{}",
        pair.label_text
    );
    daemon.close().await;
}

/// Alice asks her daemon to attach this world's bridge, Bob approves, and the bridge is invited.
fn attach_request(base: &Base) -> BridgeAttachRequest {
    BridgeAttachRequest {
        space: base.space,
        principal: base.member.principal,
        platform: rtk_api::dto::Platform::Slack,
        mode: Some(BridgeMode::Mirror),
        operator: OPERATOR.into(),
        infrastructure: "Acme Cloud".into(),
        stance: Platform::Slack.outbound_kind().default_stance(),
        approval: None,
        relay_certificate: None,
    }
}
async fn approved(base: &Base, daemon: &Daemon) -> BridgeView {
    approved_after(base, daemon, attach_request(base)).await.1
}
/// The same, and what Alice was told when she asked for it.
async fn approved_after(
    base: &Base,
    daemon: &Daemon,
    mut request: BridgeAttachRequest,
) -> (String, BridgeView) {
    let space = base.space;
    let asked = daemon.call::<ops::BridgeAttach>(&request).await;
    let Reply::Reported {
        reason: Some(told), ..
    } = &asked.reply
    else {
        panic!("{:?}", asked.reply)
    };
    let told = told.clone();
    request.approval = Some(ceremony_id(asked));
    let ask = sdk_until(base, || async {
        base.bob.endpoint.approval_asks(space).await.unwrap().pop()
    })
    .await;
    let attachment = rtk_codec::from_slice(&ask.request.args).unwrap();
    base.decide(&base.bob, &attachment).await;
    let view = sdk_until(base, || async {
        match daemon.call::<ops::BridgeAttach>(&request).await.reply {
            Reply::Completed { result } => Some(result),
            _ => None,
        }
    });
    (told, view.await)
}
/// The same, up to where the bridge is a member and the attachment stands at everybody.
async fn attached(base: &Base, daemon: &Daemon) -> RegistrationId {
    let (space, bridge) = (base.space, base.member.principal);
    let view = approved(base, daemon).await;
    base.bridge.serve_handoffs(&base.served()).await.unwrap();
    daemon.worker_pass().await;
    assert!(
        base.bridge
            .serve_handoffs(&base.served())
            .await
            .unwrap()
            .joined
    );
    for human in [&base.bob, &base.carol] {
        world::acknowledge_growth(human, space, bridge).await;
    }
    world::review_destinations(&base.alice, space).await;
    daemon.worker_pass().await;
    // The next operation (another approval, grant or admission) sends
    // content. Both the owner and approver review the actual attachment.
    for member in [&base.alice, &base.bob] {
        held_by(member, space, &[view.registration]).await;
        let shown = world::review_destinations(member, space).await;
        assert!(shown.contains(&view.registration.to_string()), "{shown}");
    }
    view.registration
}
/// Wait until `member` holds exactly `expected` as the attachments that stand in `space`.
async fn held_by(member: &sdk::Member, space: rtk_types::SpaceId, expected: &[RegistrationId]) {
    sdk::eventually(&member.endpoint, || async {
        let held = member.endpoint.bridge_attachments(space).await.unwrap();
        let held: Vec<_> = held.iter().map(|row| row.attachment.registration).collect();
        held == expected
    })
    .await;
}

/// Bob let somebody in and Alice has not confirmed that yet, so nothing she says goes out. That she
/// detached the bridge does, and whoever joins next is handed a space without it.
#[test]
fn a_detach_reaches_the_space_while_growth_waits() {
    world::on_large_stack(detach_while_growth_waits);
}
async fn detach_while_growth_waits() {
    let _serial = SERIAL.lock().await;
    let base = Base::build(Arc::new(rtk_env::SystemClock)).await;
    let daemon = Daemon::start(&base).await;
    let id = attached(&base, &daemon).await;
    base.grant(&base.bob, |rights| {
        rights.extend(["invite", "admit"].map(|right| rtk_policy::Right::new(right).unwrap()));
    })
    .await;
    let (dora, _d) = base.admits_late(&base.bob, base.space, 9205, &[]).await;
    held_by(&dora, base.space, &[id]).await;
    let alice_waits = || async {
        let changes = base.alice.endpoint.membership_changes(base.space).await;
        changes.unwrap().proposal.is_some()
    };
    sdk::eventually(&base.alice.endpoint, &alice_waits).await;
    let _: BridgeDetached = completed(
        daemon
            .call::<ops::BridgeDetach>(&RegistrationRequest { registration: id })
            .await,
    );
    for member in [&base.bob, &base.carol, &dora, &base.member] {
        held_by(member, base.space, &[]).await;
    }
    assert!(alice_waits().await, "Alice still has the growth to confirm");
    let (erin, _e) = base
        .admits_late(&base.bob, base.space, 9206, &[&dora])
        .await;
    held_by(&erin, base.space, &[]).await;
    daemon.close().await;
}

/// Alice's daemon stops right after the authority journal took the detach. Started again, it tells
/// the space, once.
#[test]
fn a_detach_the_space_was_not_told_of_is_said_after_a_restart() {
    world::on_large_stack(detach_after_restart);
}
async fn detach_after_restart() {
    let _serial = SERIAL.lock().await;
    let base = Base::build(Arc::new(rtk_env::SystemClock)).await;
    let state = tempfile::tempdir().unwrap();
    let start = || {
        let state = state.path().to_owned();
        Daemon::start_in(&base, &base.alice, base.a.clone(), state, false, None)
    };
    let daemon = start().await;
    let id = attached(&base, &daemon).await;
    daemon.close().await;
    let _: rtk_broker::wire::BridgeRemoved = base
        .a
        .request(
            &rtk_broker::wire::BridgeRemove {
                space: base.space,
                registration: id,
            },
            sdk::WAIT,
        )
        .await
        .unwrap();
    held_by(&base.bob, base.space, &[id]).await;
    let daemon = start().await;
    daemon.worker_pass().await;
    for member in [&base.bob, &base.carol] {
        held_by(member, base.space, &[]).await;
    }
    daemon.worker_pass().await;
    let said = base
        .bob
        .endpoint
        .control_records(
            base.space,
            "rtk-bridges.detached".into(),
            rtk_types::Seq(0),
            8,
        )
        .await
        .unwrap();
    assert_eq!(said.len(), 1);
    daemon.close().await;
}

/// The space would not take the attachment any more, because its only approver left meanwhile. Alice's
/// daemon takes it out of the journal, so nobody is left who believes in it, and lets no bridge in for
/// it. One that it had begun to let in is taken out again.
#[test]
fn an_attachment_the_space_does_not_take_is_withdrawn() {
    world::on_large_stack(void_attachment);
}
async fn void_attachment() {
    let _serial = SERIAL.lock().await;
    for begun in [false, true] {
        let base = Base::build(Arc::new(rtk_env::SystemClock)).await;
        let space = base.space;
        let daemon = Daemon::start(&base).await;
        let view = approved(&base, &daemon).await;
        base.bridge.serve_handoffs(&base.served()).await.unwrap();
        if begun {
            // The daemon stops after it added the bridge and before it left the Welcome.
            let stop = "bridge.attach.added";
            rtk_env::failpoints::set(stop, rtk_env::failpoints::Action::Error);
            daemon.worker_pass().await;
            rtk_env::failpoints::remove(stop);
        }
        let inside = is_member(&base.alice, space, base.member.principal).await;
        assert_eq!(inside, begun);
        let removal = base.alice.endpoint.remove_device(space, base.bob.device);
        base.a
            .wait_accepted(removal.await.unwrap(), sdk::WAIT)
            .await
            .unwrap();
        let epoch = async |member: &sdk::Member| {
            let info = member.endpoint.space_info(space).await.unwrap();
            (info.epoch, info.members.contains(&base.member.principal))
        };
        let (before, _) = epoch(&base.alice).await;
        daemon.worker_pass().await;
        withdrawn(&base, &daemon, &view, "did not take this attachment").await;
        // Alice administers the space, so her daemon takes out again whom it let in for this.
        sdk::eventually(&base.carol.endpoint, || async {
            epoch(&base.carol).await == (before + u64::from(begun), false)
        })
        .await;
        if begun {
            // The failed attachment stays in her list. It says nothing of the same agent, invited by hand.
            base.world
                .join(&base.alice, &base.a, &base.member, space)
                .await;
            daemon.worker_pass().await;
            base.alice.endpoint.remove_departed(&base.a).await.unwrap();
            assert!(!base.bridge.leave_where_ended(space).await.unwrap());
            sdk::eventually(&base.carol.endpoint, || async {
                epoch(&base.carol).await.0 >= before + 2
            })
            .await;
            assert_eq!(epoch(&base.carol).await, (before + 2, true));
        }
        let _: BridgeDetached = completed(
            daemon
                .call::<ops::BridgeDetach>(&RegistrationRequest {
                    registration: view.registration,
                })
                .await,
        );
        let listed = completed(daemon.call::<ops::BridgeList>(&page()).await);
        assert!(listed.items.is_empty());
        daemon.close().await;
    }
}
/// Alice reads `why` the attachment of `view` is over in her list. Nobody else is shown it, and the
/// journal names it no more.
async fn withdrawn(base: &Base, daemon: &Daemon, view: &BridgeView, why: &str) {
    let listed = completed(daemon.call::<ops::BridgeList>(&page()).await).items;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].state, BridgeState::NotJoined);
    let said = listed[0].withdrawn.as_deref().expect("it is over");
    assert!(said.contains(why), "{said}");
    held_by(&base.carol, base.space, &[]).await;
    assert!(journal_ended(base, view.registration).await);
}
/// Whether the authority journal says that `registration` is over: its bridge posts nothing from then on.
async fn journal_ended(base: &Base, registration: RegistrationId) -> bool {
    let read = rtk_broker::wire::BridgeGet {
        space: base.space,
        registration,
        device: base.alice.device,
    };
    let status: rtk_broker::wire::BridgeStatus = base.a.request(&read, sdk::WAIT).await.unwrap();
    status.removed
}

/// Alice names somebody else as the operator than the bridge's certificate does, so Bob approved
/// something that is not true. The bridge is not let in, and she reads who operates it.
#[test]
fn a_bridge_whose_operator_the_approvers_did_not_see_is_not_let_in() {
    world::on_large_stack(other_operator);
}
async fn other_operator() {
    let _serial = SERIAL.lock().await;
    let base = Base::build(Arc::new(rtk_env::SystemClock)).await;
    let daemon = Daemon::start(&base).await;
    let request = BridgeAttachRequest {
        operator: "Somebody Else".into(),
        ..attach_request(&base)
    };
    let (_, view) = approved_after(&base, &daemon, request).await;
    base.bridge.serve_handoffs(&base.served()).await.unwrap();
    daemon.worker_pass().await;
    withdrawn(&base, &daemon, &view, OPERATOR).await;
    assert!(!is_member(&base.alice, base.space, base.member.principal).await);
    daemon.close().await;
}

/// Alice names an operator, and no certificate the bridge has now says that anybody operates it. So
/// what Bob approved is not true either, also where a device it lost had that operator.
#[test]
fn a_bridge_that_names_no_operator_is_not_let_in_as_somebodys() {
    world::on_large_stack(no_operator);
}
async fn no_operator() {
    let _serial = SERIAL.lock().await;
    for lost_device in [false, true] {
        let base = Base::build(Arc::new(rtk_env::SystemClock)).await;
        let (agent, _client) = base.admits_agent(9401).await;
        if lost_device {
            let facts = with_a_lost_device(&base, &agent, OPERATOR).await;
            base.alice.endpoint.record_principal(facts).await.unwrap();
        }
        let daemon = Daemon::start(&base).await;
        let request = BridgeAttachRequest {
            principal: agent.principal,
            ..attach_request(&base)
        };
        let (_, view) = approved_after(&base, &daemon, request).await;
        daemon.worker_pass().await;
        withdrawn(&base, &daemon, &view, "does not say who operates it").await;
        daemon.close().await;
    }
}
/// A bridge whose certificate names nobody is attached without an operator and counts as the host's. It
/// carries what somebody says who opted in to such a bridge.
#[test]
fn a_bridge_without_an_operator_is_attached_as_the_hosts() {
    world::on_large_stack(unnamed_operator);
}
async fn unnamed_operator() {
    let _serial = SERIAL.lock().await;
    let base = Base::build(Arc::new(rtk_env::SystemClock)).await;
    let (space, bridge) = (base.space, base.member.principal);
    let dora = enrollment::enroll_with(
        &base.world.pki,
        9206,
        rtk_proto::PrincipalKind::Human,
        rtk_types::KeyCustody::PrincipalHeld,
        vec![world::opt_in_by(Platform::Slack, "host-operated")],
    )
    .await;
    base.world.register(&dora).await;
    let client = base.admits(&base.alice, space, &dora, &[]).await;
    world::acknowledge_pending(&base.alice, space).await;
    let daemon = Daemon::start(&base).await;
    let doras = Daemon::start_for(&base, &dora, client.clone()).await;

    let mut request = BridgeAttachRequest {
        operator: String::new(),
        ..attach_request(&base)
    };
    let asked = daemon.call::<ops::BridgeAttach>(&request).await;
    request.approval = Some(ceremony_id(asked));
    let ask = sdk_until(&base, || async {
        base.bob.endpoint.approval_asks(space).await.unwrap().pop()
    })
    .await;
    let attachment = rtk_codec::from_slice(&ask.request.args).unwrap();
    let (shown, _) = base.decide(&base.bob, &attachment).await;
    assert!(shown.contains("host"), "{shown}");
    // The attachment needs a decision even when no operator is named.
    let foretold = PreflightRequest {
        action: PreflightAction::Bridge(request.clone()),
        cached_only: false,
    };
    let foretold = completed(daemon.call::<ops::Preflight>(&foretold).await);
    // Three host-confidentiality capabilities and the admission capability
    // depend on the unavailable witness bound, independently of the ceremony.
    let mut witnesses = Vec::new();
    let mut decisions = Vec::new();
    for item in &foretold.unavailable {
        match &item.outcome {
            Outcome::BoundViolated {
                parameter: rtk_types::Param::KtWitnessK,
            } => {
                witnesses.push(item.capability.as_str());
            }
            other => decisions.push(other.clone()),
        }
    }
    witnesses.sort_unstable();
    assert_eq!(
        witnesses,
        [
            "core.admission-validation",
            "core.admission-validation",
            "core.security-bounds",
            "core.signature-binding",
        ]
    );
    assert_eq!(decisions, [Outcome::CeremonyRequired]);
    let view = sdk_until(&base, || async {
        match daemon.call::<ops::BridgeAttach>(&request).await.reply {
            Reply::Completed { result } => Some(result),
            _ => None,
        }
    })
    .await;
    assert_eq!(view.operator, "");

    base.bridge.serve_handoffs(&base.served()).await.unwrap();
    daemon.worker_pass().await;
    assert!(
        base.bridge
            .serve_handoffs(&base.served())
            .await
            .unwrap()
            .joined
    );
    for human in [&base.bob, &base.carol, &dora] {
        world::acknowledge_growth(human, space, bridge).await;
    }
    world::review_destinations(&base.alice, space).await;
    daemon.worker_pass().await;
    held_by(&dora, space, &[view.registration]).await;
    let adopted = sdk_until(&base, || async {
        let found = base.bridge.adopt().await.unwrap();
        (!found.is_empty()).then_some(found)
    })
    .await;
    assert_eq!(adopted, [Adoption::Adopted(view.registration)]);
    world::catch_up(&dora, space, &base.member).await;
    world::review_destinations(&dora, space).await;
    doras.worker_pass().await;
    sdk_until(&base, || async {
        let read = base
            .member
            .endpoint
            .consent_projections(space, [dora.principal].into());
        let fresh = rtk_types::defaults::CONSENT_FRESHNESS;
        read.await
            .ok()?
            .fresh(dora.principal, space, base.member.endpoint.now(), fresh)
            .filter(|said| said.bridge_attachments.contains(&view.registration))
            .map(|_| ())
    })
    .await;
    base.says(&dora, &client, "hello from Dora").await;
    let registration = base.bridge.registration(view.registration).await.unwrap();
    let report = base.bridge.mirror_pass(&registration).await.unwrap();
    assert_eq!((report.posted, report.withheld), (1, 0), "{report:?}");
    assert!(base.texts().contains(&"hello from Dora".to_owned()));
    for daemon in [daemon, doras] {
        daemon.close().await;
    }
}
/// What is known of `member` once a second device of theirs, which `operator` operated, came and went.
async fn with_a_lost_device(
    base: &Base,
    member: &sdk::Member,
    operator: &str,
) -> rtk_sdk::PrincipalFacts {
    let (now, signer) = (base.world.pki.now(), member.endpoint.device_key());
    let mut rng = rtk_crypto::SeededRng::from_u64(9402);
    let key = rtk_crypto::SigningKey::generate(&mut rng, rtk_crypto::KeyClass::Device);
    let second = rtk_proto::DeviceCertificate {
        device: rtk_types::DeviceId::from_bytes([94; 16]),
        device_key: key.verifying_key(),
        admitted_by: rtk_proto::Admitter::Device(member.device),
        key_custody: rtk_types::KeyCustody::OperatedBy(operator.parse().unwrap()),
        issued_at: now,
        ..member.facts.chain[0].certificate.statement.clone()
    };
    let removal = rtk_identity::DeviceSetRemoval {
        ground: None,
        principal: member.principal,
        device: second.device,
        removed_at: now,
    };
    let first = rtk_crypto::KeyStore::signing_key(&*member.keystore, rtk_sdk::DEVICE_KEY);
    let mut facts = member.facts.clone();
    facts.kt.push(base.world.pki.kt(second.clone()));
    let certificate = Signed::sign(second, first.as_ref().unwrap().as_ref().unwrap()).unwrap();
    facts.chain.push(rtk_sdk::ChainEntry {
        proof: rtk_identity::DeviceProof::direct(&certificate, &key).unwrap(),
        certificate,
        signer,
    });
    facts.removals.push(rtk_sdk::DeviceRemoval {
        after_certificates: 2,
        removal: Signed::sign(removal, &first.unwrap().unwrap()).unwrap(),
        signer,
        signed_after: None,
    });
    facts
}

/// Alice reads in her list how far the attachment is, and nothing claims more than that. The others
/// see it from when it stands in the space.
#[test]
fn the_list_says_how_far_an_attachment_is() {
    world::on_large_stack(how_far);
}
async fn how_far() {
    let _serial = SERIAL.lock().await;
    let base = Base::build(Arc::new(rtk_env::SystemClock)).await;
    let state = tempfile::tempdir().unwrap();
    let (client, at) = (base.b.clone(), state.path().to_owned());
    let bobs = Daemon::start_in(&base, &base.bob, client, at, false, None).await;
    let daemon = Daemon::start(&base).await;
    let state = async |daemon: &Daemon| {
        let listed = completed(daemon.call::<ops::BridgeList>(&page()).await).items;
        assert!(listed.len() < 2);
        listed.first().map(|view| view.state)
    };
    let (space, bridge) = (base.space, base.member.principal);
    let view = approved(&base, &daemon).await;
    assert_eq!(view.state, BridgeState::Waiting);
    base.bridge.serve_handoffs(&base.served()).await.unwrap();
    assert_eq!(state(&daemon).await, Some(BridgeState::Waiting));
    assert_eq!(state(&bobs).await, None);
    // The daemon stops while it lets the bridge in.
    let stop = "bridge.attach.added";
    rtk_env::failpoints::set(stop, rtk_env::failpoints::Action::Error);
    daemon.worker_pass().await;
    rtk_env::failpoints::remove(stop);
    assert_eq!(state(&daemon).await, Some(BridgeState::Admitting));
    daemon.worker_pass().await;
    for human in [&base.bob, &base.carol] {
        world::acknowledge_growth(human, space, bridge).await;
    }
    world::review_destinations(&base.alice, space).await;
    daemon.worker_pass().await;
    held_by(&base.bob, space, &[view.registration]).await;
    held_by(&base.alice, space, &[view.registration]).await;
    // It stands, and the service has not fetched its Welcome yet.
    for daemon in [&daemon, &bobs] {
        assert_eq!(state(daemon).await, Some(BridgeState::Admitting));
    }
    assert!(
        base.bridge
            .serve_handoffs(&base.served())
            .await
            .unwrap()
            .joined
    );
    base.m.flush();
    for (member, daemon) in [(&base.alice, &daemon), (&base.bob, &bobs)] {
        sdk::eventually(&member.endpoint, || async {
            base.bridge.adopt().await.ok();
            state(daemon).await == Some(BridgeState::Joined)
        })
        .await;
    }
    // Somebody takes the bridge out by hand.
    let removal = base.alice.endpoint.remove_device(space, base.member.device);
    base.a
        .wait_accepted(removal.await.unwrap(), sdk::WAIT)
        .await
        .unwrap();
    held_by(&base.bob, space, &[]).await;
    daemon.worker_pass().await;
    assert_eq!(state(&daemon).await, Some(BridgeState::Ended));
    assert_eq!(state(&bobs).await, None);
    detach(&daemon, view.registration).await;
    assert_eq!(state(&daemon).await, None);
    bobs.close().await;
    daemon.close().await;
}

/// Alice detaches two attachments at once. The first detach waits for the bridge to leave, which it
/// does only when the second has ended too, and so the second does not wait for the first.
#[test]
fn two_detaches_at_once_do_not_wait_for_each_other() {
    world::on_large_stack(two_detaches);
}
async fn two_detaches() {
    let _serial = SERIAL.lock().await;
    let base = Base::build(Arc::new(rtk_env::SystemClock)).await;
    let daemon = Daemon::start(&base).await;
    let first = attached(&base, &daemon).await;
    let second = approved(&base, &daemon).await.registration;
    daemon.worker_pass().await;
    sdk::eventually(&base.bob.endpoint, || async {
        let held = base.bob.endpoint.bridge_attachments(base.space).await;
        held.unwrap().len() == 2
    })
    .await;
    let next = async {
        while !journal_ended(&base, first).await {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        detach(&daemon, second).await
    };
    let (first, second) = tokio::join!(detach(&daemon, first), next);
    assert_eq!(first.still_member, None);
    assert_eq!(second.still_member, None);
    daemon.close().await;
}

/// The bridge cannot be invited while Alice attaches it. Her daemon goes on, and the attachment comes
/// about.
#[test]
fn a_bridge_that_could_not_be_invited_at_once_is_invited_later() {
    world::on_large_stack(invited_later);
}
async fn invited_later() {
    let _serial = SERIAL.lock().await;
    let base = Base::build(Arc::new(rtk_env::SystemClock)).await;
    let daemon = Daemon::start(&base).await;
    let fault = "bridge.attach.inviting";
    rtk_env::failpoints::set(fault, rtk_env::failpoints::Action::Error);
    approved(&base, &daemon).await;
    daemon.worker_pass().await;
    let served = base.bridge.serve_handoffs(&base.served()).await.unwrap();
    rtk_env::failpoints::remove(fault);
    assert!(served.answered.is_empty(), "nothing had reached it");
    daemon.worker_pass().await;
    base.bridge.serve_handoffs(&base.served()).await.unwrap();
    daemon.worker_pass().await;
    assert!(
        base.bridge
            .serve_handoffs(&base.served())
            .await
            .unwrap()
            .joined
    );
    daemon.close().await;
}

/// The bridge's service does not run. Alice's daemon goes on waiting for it while the approval counts,
/// and then says why nothing came of the attachment.
#[test]
fn an_attachment_whose_bridge_does_not_answer_ends_with_its_approval() {
    world::on_large_stack(unanswered);
}
async fn unanswered() {
    let _serial = SERIAL.lock().await;
    let clock = world::OffsetClock::default();
    let base = Base::build(Arc::new(clock.clone())).await;
    let daemon = Daemon::start(&base).await;
    let view = approved(&base, &daemon).await;
    base.pass_time(&clock, rtk_types::DurationMs::from_mins(5))
        .await;
    daemon.worker_pass().await;
    let listed = completed(daemon.call::<ops::BridgeList>(&page()).await).items;
    assert!(listed.iter().all(|view| view.withdrawn.is_none()));
    base.pass_time(&clock, rtk_types::DurationMs::from_mins(6))
        .await;
    daemon.worker_pass().await;
    withdrawn(&base, &daemon, &view, "counts for ten minutes").await;
    // Its service starts too late, and finds nothing to answer.
    let served = base.bridge.serve_handoffs(&base.served()).await.unwrap();
    assert!(served.answered.is_empty());
    daemon.close().await;
}

/// A stop between sequencing and observing the announcement leaves the
/// service a chance to adopt it, even when the Welcome has since expired.
#[test]
fn a_long_stop_before_observing_the_announcement_does_not_withdraw_a_quiet_bridge() {
    world::on_large_stack(|| async {
        let _serial = SERIAL.lock().await;
        let clock = world::OffsetClock::default();
        let base = Base::build(Arc::new(clock.clone())).await;
        let daemon = Daemon::start(&base).await;
        let stop = "bridge.worker.standing";
        rtk_env::failpoints::set(stop, rtk_env::failpoints::Action::Error);
        let id = attached(&base, &daemon).await;
        rtk_env::failpoints::remove(stop);
        base.pass_time(&clock, rtk_types::DurationMs::from_hours(25))
            .await;
        daemon.worker_pass().await;
        assert!(!journal_ended(&base, id).await);
        let listed = completed(daemon.call::<ops::BridgeList>(&page()).await).items;
        assert_eq!(listed[0].state, BridgeState::Admitting);
        sdk_until(&base, || async {
            base.bridge.adopt().await.unwrap();
            let listed = completed(daemon.call::<ops::BridgeList>(&page()).await).items;
            (listed[0].state == BridgeState::Joined).then_some(())
        })
        .await;
        daemon.close().await;
    });
}

#[test]
fn a_second_attachment_is_no_evidence_of_arrival() {
    world::on_large_stack(|| async {
        let _serial = SERIAL.lock().await;
        let clock = world::OffsetClock::default();
        let base = Base::build(Arc::new(clock.clone())).await;
        let daemon = Daemon::start(&base).await;
        let first = approved(&base, &daemon).await.registration;
        base.bridge.serve_handoffs(&base.served()).await.unwrap();
        daemon.worker_pass().await;
        for human in [&base.bob, &base.carol] {
            world::acknowledge_growth(human, base.space, base.member.principal).await;
        }
        world::review_destinations(&base.alice, base.space).await;
        daemon.worker_pass().await;
        held_by(&base.bob, base.space, &[first]).await;
        for member in [&base.alice, &base.bob] {
            world::review_destinations(member, base.space).await;
        }
        let second = approved(&base, &daemon).await.registration;
        daemon.worker_pass().await;
        let listed = completed(daemon.call::<ops::BridgeList>(&page()).await).items;
        assert_eq!(listed.len(), 2);
        assert!(
            listed
                .iter()
                .all(|item| item.state == BridgeState::Admitting)
        );
        base.pass_time(&clock, rtk_types::DurationMs::from_hours(25))
            .await;
        for _ in 0..2 {
            daemon.worker_pass().await;
        }
        for id in [first, second] {
            assert!(journal_ended(&base, id).await);
        }
        held_by(&base.bob, base.space, &[]).await;
        daemon.close().await;
    });
}

/// The bridge was let in and its service stayed away until the broker dropped the Welcome. It can
/// never join, so it is taken out, and Alice reads why.
#[test]
fn a_bridge_that_never_came_is_taken_out() {
    world::on_large_stack(never_came);
}
async fn never_came() {
    let _serial = SERIAL.lock().await;
    let clock = world::OffsetClock::default();
    let base = Base::build(Arc::new(clock.clone())).await;
    let daemon = Daemon::start(&base).await;
    let (space, bridge) = (base.space, base.member.principal);
    let view = approved(&base, &daemon).await;
    base.bridge.serve_handoffs(&base.served()).await.unwrap();
    daemon.worker_pass().await;
    for human in [&base.bob, &base.carol] {
        world::acknowledge_growth(human, space, bridge).await;
    }
    world::review_destinations(&base.alice, space).await;
    daemon.worker_pass().await;
    held_by(&base.bob, space, &[view.registration]).await;
    base.pass_time(&clock, rtk_types::DurationMs::from_hours(25))
        .await;
    // It ends the attachment, and tells the space with the next pass.
    for _ in 0..2 {
        daemon.worker_pass().await;
    }
    withdrawn(&base, &daemon, &view, "has said nothing there for a day").await;
    sdk_until(&base, || async {
        daemon.worker_pass().await;
        base.alice.endpoint.remove_departed(&base.a).await.unwrap();
        (!is_member(&base.bob, space, bridge).await).then_some(())
    })
    .await;
    daemon.close().await;
}

/// An agent that is a member already is attached as it is. Alice reads before anybody approves that it
/// stays one, and that is what happens when the attachment ends.
#[test]
fn a_member_that_becomes_a_bridge_stays_a_member() {
    world::on_large_stack(member_before);
}
async fn member_before() {
    let _serial = SERIAL.lock().await;
    let base = Base::build(Arc::new(rtk_env::SystemClock)).await;
    let daemon = Daemon::start(&base).await;
    let (space, bridge) = (base.space, base.member.principal);
    // Attached once, it says who operates it. Then it comes in by hand.
    let first = attached(&base, &daemon).await;
    assert_eq!(detach(&daemon, first).await.still_member, None);
    held_by(&base.member, space, &[]).await;
    base.world
        .join(&base.alice, &base.a, &base.member, space)
        .await;
    for human in [&base.bob, &base.carol] {
        world::acknowledge_pending(human, space).await;
    }
    let epoch = async || base.alice.endpoint.space_info(space).await.unwrap().epoch;
    let before = epoch().await;
    let (told, view) = approved_after(&base, &daemon, attach_request(&base)).await;
    assert!(
        told.contains("stays one when this attachment ends"),
        "{told}"
    );
    daemon.worker_pass().await;
    held_by(&base.bob, space, &[view.registration]).await;
    let detached = detach(&daemon, view.registration).await;
    let said = detached.still_member.expect("it stays");
    assert!(said.contains("stays a member"), "{said}");
    for _ in 0..2 {
        daemon.worker_pass().await;
        base.alice.endpoint.remove_departed(&base.a).await.unwrap();
    }
    assert!(!base.bridge.leave_where_ended(space).await.unwrap());
    assert!(is_member(&base.alice, space, bridge).await);
    assert_eq!(epoch().await, before, "nobody came or went");
    // It carries nothing for approvers who were shown another operator than its own certificate names.
    let request = BridgeAttachRequest {
        operator: "Somebody Else".into(),
        ..attach_request(&base)
    };
    let (_, view) = approved_after(&base, &daemon, request).await;
    daemon.worker_pass().await;
    withdrawn(&base, &daemon, &view, OPERATOR).await;
    assert!(is_member(&base.alice, space, bridge).await);
    daemon.close().await;
}

/// A bridge that was detached is let in again by a new attachment. The old one says nothing of it.
#[test]
fn a_detached_bridge_can_be_attached_again() {
    world::on_large_stack(|| attached_again(false));
}

#[test]
fn a_newcomer_does_not_count_the_bridges_previous_stay() {
    world::on_large_stack(|| attached_again(true));
}

async fn attached_again(join_during_return: bool) {
    let _serial = SERIAL.lock().await;
    let base = Base::build(Arc::new(rtk_env::SystemClock)).await;
    let daemon = Daemon::start(&base).await;
    let (space, bridge) = (base.space, base.member.principal);
    let first = attached(&base, &daemon).await;
    base.bridge.adopt().await.unwrap();
    base.m.flush();
    sdk::eventually(&base.bob.endpoint, || async {
        let _ = base.bridge.adopt().await;
        base.bob
            .endpoint
            .heard_bridge_this_stay(space, bridge)
            .await
            .unwrap()
    })
    .await;
    let detached = detach(&daemon, first).await;
    assert_eq!(detached.still_member, None);
    held_by(&base.member, space, &[]).await;

    // The service observes the end of the first registration before
    // considering a second one for the same platform conversation.
    let old = base.bridge.registration(first).await.unwrap();
    base.bridge.sync(&old).await.unwrap();

    let view = approved(&base, &daemon).await;
    sdk_until(&base, || async {
        base.bridge.serve_handoffs(&base.served()).await.unwrap();
        daemon.worker_pass().await;
        is_member(&base.alice, space, bridge).await.then_some(())
    })
    .await;
    // Not announced yet at the others, and nobody takes it for the one that ended.
    base.alice.endpoint.remove_departed(&base.a).await.unwrap();
    assert!(is_member(&base.alice, space, bridge).await);
    for human in [&base.bob, &base.carol] {
        world::acknowledge_pending(human, space).await;
    }
    daemon.worker_pass().await;
    held_by(&base.bob, space, &[view.registration]).await;
    let state = tempfile::tempdir().unwrap();
    let (client, at) = (base.b.clone(), state.path().to_owned());
    let bobs = Daemon::start_in(&base, &base.bob, client, at, false, None).await;
    if join_during_return {
        // The bridge has not taken the second Welcome. A newcomer sees the
        // old chain head but must not count it as activity in this stay.
        let (late, client) = base.late_member(space).await;
        held_by(&late, space, &[view.registration]).await;
        assert!(
            late.endpoint
                .chain_checkpoint(space)
                .await
                .unwrap()
                .statement
                .chain_heads
                .iter()
                .any(|head| head.sender == base.member.device && head.position > 0)
        );
        let reader = Daemon::start_for(&base, &late, client).await;
        let list = completed(reader.call::<ops::BridgeList>(&page()).await);
        let item = list
            .items
            .iter()
            .find(|item| item.registration == view.registration)
            .unwrap();
        assert_eq!(item.state, BridgeState::Admitting);
        reader.close().await;
        bobs.close().await;
        daemon.close().await;
        return;
    }
    for reader in [&daemon, &bobs] {
        let list = completed(reader.call::<ops::BridgeList>(&page()).await);
        let item = list
            .items
            .iter()
            .find(|item| item.registration == view.registration)
            .unwrap();
        assert_eq!(item.state, BridgeState::Admitting);
    }
    assert!(
        base.bridge
            .serve_handoffs(&base.served())
            .await
            .unwrap()
            .joined
    );
    assert!(!base.bridge.leave_where_ended(space).await.unwrap());
    for human in [&base.bob, &base.carol] {
        world::acknowledge_pending(human, space).await;
    }
    daemon.worker_pass().await;
    held_by(&base.bob, space, &[view.registration]).await;
    held_by(&base.member, space, &[view.registration]).await;
    assert!(!base.bridge.leave_where_ended(space).await.unwrap());
    sdk_until(&base, || async {
        base.bridge.adopt().await.unwrap();
        let list = completed(bobs.call::<ops::BridgeList>(&page()).await);
        list.items
            .iter()
            .any(|item| item.registration == view.registration && item.state == BridgeState::Joined)
            .then_some(())
    })
    .await;
    bobs.close().await;
    daemon.close().await;
}
async fn detach(daemon: &Daemon, registration: RegistrationId) -> BridgeDetached {
    let request = RegistrationRequest { registration };
    completed(daemon.call::<ops::BridgeDetach>(&request).await)
}

/// Alice's daemon stops after it let the bridge in and before the space is told of the attachment.
/// Nobody takes the bridge out meanwhile. The next start announces it, once, and its end takes the
/// bridge out.
#[test]
fn a_bridge_let_in_before_a_stop_is_announced_after_it() {
    world::on_large_stack(stopped_before_the_announcement);
}
async fn stopped_before_the_announcement() {
    let _serial = SERIAL.lock().await;
    let base = Base::build(Arc::new(rtk_env::SystemClock)).await;
    let (space, bridge) = (base.space, base.member.principal);
    let state = tempfile::tempdir().unwrap();
    let start = || {
        let state = state.path().to_owned();
        Daemon::start_in(&base, &base.alice, base.a.clone(), state, false, None)
    };
    let daemon = start().await;
    let view = approved(&base, &daemon).await;
    base.bridge.serve_handoffs(&base.served()).await.unwrap();
    rtk_env::failpoints::set("bridge.worker.admitted", rtk_env::failpoints::Action::Error);
    daemon.worker_pass().await;
    rtk_env::failpoints::remove("bridge.worker.admitted");
    daemon.close().await;
    assert!(
        base.bridge
            .serve_handoffs(&base.served())
            .await
            .unwrap()
            .joined
    );
    for human in [&base.bob, &base.carol] {
        world::acknowledge_growth(human, space, bridge).await;
    }
    world::review_destinations(&base.alice, space).await;
    held_by(&base.bob, space, &[]).await;
    for (human, client) in [
        (&base.alice, &base.a),
        (&base.bob, &base.b),
        (&base.carol, &base.c),
    ] {
        assert!(human.endpoint.departures(space).await.unwrap().is_empty());
        human.endpoint.remove_departed(client).await.unwrap();
        assert!(is_member(human, space, bridge).await);
    }
    assert!(!base.bridge.leave_where_ended(space).await.unwrap());

    let daemon = start().await;
    for _ in 0..2 {
        daemon.worker_pass().await;
    }
    held_by(&base.bob, space, &[view.registration]).await;
    let name = rtk_sdk::BRIDGE_ATTACHMENT_CONTROL.into();
    let bob = &base.bob.endpoint;
    let said = bob.control_records(space, name, rtk_types::Seq(0), 8).await;
    assert_eq!(said.unwrap().len(), 1);
    assert_eq!(detach(&daemon, view.registration).await.still_member, None);
    assert!(!is_member(&base.alice, space, bridge).await);
    daemon.close().await;
}

/// A bridge may be quiet after declaring its destination. A new member
/// sees its earlier publication through the checkpoint in the Welcome.
#[test]
fn a_late_member_sees_a_quiet_bridge_as_joined() {
    world::on_large_stack(|| async {
        let _serial = SERIAL.lock().await;
        let base = Base::build(Arc::new(rtk_env::SystemClock)).await;
        let (space, bridge) = (base.space, base.member.principal);
        let alice = Daemon::start(&base).await;
        let id = attached(&base, &alice).await;
        sdk_until(&base, || async {
            base.bridge.adopt().await.unwrap();
            base.alice
                .endpoint
                .heard_bridge_this_stay(space, bridge)
                .await
                .unwrap()
                .then_some(())
        })
        .await;
        base.m.stop().await.unwrap();
        base.a.read_through(space, sdk::WAIT).await.unwrap();
        world::review_destinations(&base.alice, space).await;
        let position = async |member: &sdk::Member| {
            member
                .endpoint
                .chain_checkpoint(space)
                .await
                .unwrap()
                .statement
                .chain_heads
                .into_iter()
                .find(|head| head.sender == base.member.device)
                .unwrap()
                .position
        };
        let before = position(&base.alice).await;
        alice.close().await;

        let (late, client) = base.late_member(space).await;
        held_by(&late, space, &[id]).await;
        assert_eq!(position(&late).await, before);
        let daemon = Daemon::start_for(&base, &late, client).await;
        let list = completed(daemon.call::<ops::BridgeList>(&page()).await);
        let item = list
            .items
            .iter()
            .find(|item| item.registration == id)
            .unwrap();
        assert_eq!(item.state, BridgeState::Joined);
        daemon.close().await;
    });
}

/// Dora joined after the bridge. With Alice's daemon and the bridge service stopped,
/// she can still finish the detach as the current administrator.
#[test]
fn an_administrator_who_joined_later_removes_the_bridge() {
    world::on_large_stack(joined_later);
}
async fn joined_later() {
    let _serial = SERIAL.lock().await;
    let base = Base::build(Arc::new(rtk_env::SystemClock)).await;
    let (space, bridge) = (base.space, base.member.principal);
    let alice = Daemon::start(&base).await;
    let id = attached(&base, &alice).await;
    alice.close().await;
    let (dora, d) = base.late_member(space).await;
    base.grant(&dora, |rights| {
        rights.insert(rtk_policy::Right::new("space:admin").unwrap());
    })
    .await;
    let daemon = Daemon::start_for(&base, &dora, d.clone()).await;
    held_by(&dora, space, &[id]).await;
    assert_eq!(detach(&daemon, id).await.still_member, None);
    let request = rtk_api::dto::SpaceRequest { space };
    let shown = completed(daemon.call::<ops::SpaceGet>(&request).await).leaving;
    assert!(shown.is_empty(), "{shown:?}");
    assert!(!is_member(&dora, space, bridge).await);
    sdk::eventually(&base.bob.endpoint, || async {
        !is_member(&base.bob, space, bridge).await
    })
    .await;
    daemon.close().await;
}

/// The service can race the administrator's Remove. Either may finish first.
#[test]
fn an_administrator_who_joined_later_detaches_while_the_service_runs() {
    world::on_large_stack(leaves_by_itself);
}
async fn leaves_by_itself() {
    let _serial = SERIAL.lock().await;
    let base = Base::build(Arc::new(rtk_env::SystemClock)).await;
    let space = base.space;
    let alice = Daemon::start(&base).await;
    let id = attached(&base, &alice).await;
    alice.close().await;
    let (dora, d) = base.late_member(space).await;
    base.grant(&dora, |rights| {
        rights.insert(rtk_policy::Right::new("space:admin").unwrap());
    })
    .await;
    let daemon = Daemon::start_for(&base, &dora, d.clone()).await;
    held_by(&dora, space, &[id]).await;
    let service = async {
        loop {
            let leave = base.bridge.leave_where_ended(space).await;
            if base.member.endpoint.space_info(space).await.unwrap().state
                == rtk_sdk::SpaceState::Removed
                || leave.unwrap()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    };
    let (detached, finished) = tokio::join!(
        detach(&daemon, id),
        tokio::time::timeout(sdk::WAIT, service)
    );
    finished.unwrap();
    assert_eq!(detached.still_member, None);
    assert!(!is_member(&dora, space, base.member.principal).await);
    daemon.close().await;
}

/// Alice's daemon stops after the space took the bridge in and before it noted that. The next pass
/// finishes the admission it had begun, and the end of the attachment takes the bridge out.
#[test]
fn a_bridge_let_in_just_before_a_stop_still_comes_and_goes() {
    world::on_large_stack(stopped_after_the_admission);
}
async fn stopped_after_the_admission() {
    let _serial = SERIAL.lock().await;
    let base = Base::build(Arc::new(rtk_env::SystemClock)).await;
    let (space, bridge) = (base.space, base.member.principal);
    let daemon = Daemon::start(&base).await;
    let view = approved(&base, &daemon).await;
    base.bridge.serve_handoffs(&base.served()).await.unwrap();
    let stop = "bridge.attach.added";
    rtk_env::failpoints::set(stop, rtk_env::failpoints::Action::Error);
    daemon.worker_pass().await;
    rtk_env::failpoints::remove(stop);
    assert!(is_member(&base.alice, space, bridge).await);
    let epoch = async || base.alice.endpoint.space_info(space).await.unwrap().epoch;
    let before = epoch().await;
    assert!(
        !base
            .bridge
            .serve_handoffs(&base.served())
            .await
            .unwrap()
            .joined
    );
    daemon.worker_pass().await;
    assert!(
        base.bridge
            .serve_handoffs(&base.served())
            .await
            .unwrap()
            .joined
    );
    for human in [&base.bob, &base.carol] {
        world::acknowledge_growth(human, space, bridge).await;
    }
    world::review_destinations(&base.alice, space).await;
    daemon.worker_pass().await;
    held_by(&base.bob, space, &[view.registration]).await;
    assert_eq!(epoch().await, before, "it was let in once");
    assert_eq!(detach(&daemon, view.registration).await.still_member, None);
    assert!(!is_member(&base.alice, space, bridge).await);
    daemon.close().await;
}

/// Alice's daemon let the bridge in and stopped before it said so. Meanwhile the bridge is taken out by
/// hand, and Bob invites the same agent. The attachment then stands, and its end does not undo what Bob
/// did.
#[test]
fn an_agent_that_somebody_else_invited_meanwhile_stays() {
    world::on_large_stack(|| async {
        for forgets in [false, true] {
            invited_by_another(forgets).await;
        }
    });
}
/// With `forgets`, her device has also lost how the agent came in, as after a return from a backup.
async fn invited_by_another(forgets: bool) {
    let _serial = SERIAL.lock().await;
    let base = Base::build(Arc::new(rtk_env::SystemClock)).await;
    let daemon = Daemon::start(&base).await;
    let (space, bridge) = (base.space, base.member.principal);
    base.grant(&base.bob, |rights| {
        rights.extend(["invite", "admit"].map(|right| rtk_policy::Right::new(right).unwrap()));
    })
    .await;
    let view = approved(&base, &daemon).await;
    base.bridge.serve_handoffs(&base.served()).await.unwrap();
    rtk_env::failpoints::set("bridge.worker.admitted", rtk_env::failpoints::Action::Error);
    daemon.worker_pass().await;
    rtk_env::failpoints::remove("bridge.worker.admitted");
    assert!(
        base.bridge
            .serve_handoffs(&base.served())
            .await
            .unwrap()
            .joined
    );
    let removal = base
        .alice
        .endpoint
        .remove_device(space, base.member.device)
        .await;
    base.a
        .wait_accepted(removal.unwrap(), sdk::WAIT)
        .await
        .unwrap();
    sdk::eventually(&base.bob.endpoint, || async {
        !is_member(&base.bob, space, bridge).await
    })
    .await;
    sdk::eventually(&base.member.endpoint, || async {
        let info = base.member.endpoint.space_info(space).await.unwrap();
        info.state == rtk_sdk::SpaceState::Removed
    })
    .await;
    world::acknowledge_pending(&base.bob, space).await;
    base.world
        .join(&base.bob, &base.b, &base.member, space)
        .await;
    sdk::eventually(&base.alice.endpoint, || {
        is_member(&base.alice, space, bridge)
    })
    .await;
    for human in [&base.alice, &base.carol] {
        world::acknowledge_pending(human, space).await;
    }
    if forgets {
        forgets_who_let_in(&base.alice);
    }
    daemon.worker_pass().await;
    for human in [&base.alice, &base.bob] {
        held_by(human, space, &[view.registration]).await;
    }
    // Every pass over an attachment that stands looks at it again.
    daemon.worker_pass().await;
    assert!(
        detach(&daemon, view.registration)
            .await
            .still_member
            .is_some()
    );
    for _ in 0..2 {
        daemon.worker_pass().await;
        base.alice.endpoint.remove_departed(&base.a).await.unwrap();
    }
    assert!(is_member(&base.alice, space, bridge).await);
    daemon.close().await;
}

/// `member`'s device does not know any more how anybody came into its spaces.
fn forgets_who_let_in(member: &sdk::Member) {
    let held = "DELETE FROM sdk_records WHERE kind IN ('member-device-let-in', 'bridge-admission')";
    forgets(&member.db, held);
}
fn forgets(database: &std::path::Path, what: &str) {
    let store = rtk_store::EndpointStore::open(database).unwrap();
    let forgotten = store.with_txn(|tx| {
        let rows = tx
            .execute(what, [])
            .map_err(|error| rtk_store::StoreError::Backend(error.to_string()))?;
        assert!(rows > 0);
        Ok(())
    });
    // The running device may be reading, which puts off only the cleanup after the commit.
    assert!(matches!(
        forgotten,
        Ok(()) | Err(rtk_store::StoreError::CommittedCheckpointPending)
    ));
}

/// A person has to approve a bridge. An agent that may approve other things is not told that its answer
/// counts, and whoever attaches hears at once when no person could approve.
#[test]
fn an_agent_does_not_approve_a_bridge() {
    world::on_large_stack(agent_approver);
}
async fn agent_approver() {
    let _serial = SERIAL.lock().await;
    let base = Base::build(Arc::new(rtk_env::SystemClock)).await;
    let daemon = Daemon::start(&base).await;
    let (agent, client) = base.admits_agent(9401).await;
    let agents = Daemon::start_for(&base, &agent, client).await;
    let bobs = Daemon::start_for(&base, &base.bob, base.b.clone()).await;
    let carols = Daemon::start_for(&base, &base.carol, base.c.clone()).await;
    let attach = async |approval| {
        let request = BridgeAttachRequest {
            approval,
            ..attach_request(&base)
        };
        daemon.call::<ops::BridgeAttach>(&request).await
    };
    let asked = async || {
        let rows = agent.endpoint.history(base.space).await.unwrap();
        rows.into_iter()
            .find(|row| row.kind == rtk_types::Kind::ApprovalRequest)
            .map(|row| row.message)
    };

    // Beside Alice only the agent may approve.
    base.may_approve(&base.bob, false).await;
    base.may_approve(&base.carol, false).await;
    told(
        attach(None).await,
        Outcome::PolicyDenied,
        "a person other than you",
    );
    assert_eq!(
        asked().await,
        None,
        "nobody is asked what they cannot decide"
    );

    // Bob is a person who may.
    base.may_approve(&base.bob, true).await;
    // Where two have to approve, he alone is not enough.
    let threshold = async |count| {
        let input = rtk_api::dto::ApprovalThresholdRequest {
            space: base.space,
            if_generation: base
                .alice
                .endpoint
                .space_info(base.space)
                .await
                .unwrap()
                .policy_generation,
            threshold: count,
        };
        let committed = completed(daemon.call::<ops::SpacePolicySetThreshold>(&input).await);
        for peer in [&base.bob, &base.carol] {
            sdk_until(&base, || async {
                (peer
                    .endpoint
                    .space_info(base.space)
                    .await
                    .unwrap()
                    .policy_generation
                    == committed.generation)
                    .then_some(())
            })
            .await;
        }
    };
    threshold(2).await;
    told(
        attach(None).await,
        Outcome::PolicyDenied,
        "too few people here",
    );
    threshold(1).await;
    let proposal = ceremony_id(attach(None).await);
    told(
        attach(Some(proposal)).await,
        Outcome::CeremonyRequired,
        "Repeat this then",
    );
    let message = sdk_until(&base, asked).await;
    let ask = rtk_api::dto::MessageRequest { message };
    let listed = async |daemon: &Daemon| {
        let listed = daemon.call::<ops::ApprovalList>(&page()).await;
        completed(listed).items.len()
    };
    sdk_until(&base, || async { (listed(&bobs).await == 1).then_some(()) }).await;
    for (other, refusal) in [
        (&agents, Outcome::SeparationRequired),
        (&carols, Outcome::PolicyDenied),
        // Alice asked for it herself.
        (&daemon, Outcome::PolicyDenied),
    ] {
        assert_eq!(listed(other).await, 0);
        told(
            other.call::<ops::ApprovalPropose>(&ask).await,
            refusal,
            "the original requester cannot approve",
        );
    }
    // A stopped chain must not displace a pending human decision on a one-item page.
    let bob = &base.bob.endpoint;
    bob.configure_operational_defaults(rtk_types::OperationalDefaults {
        max_auto_reply_depth: 1,
        ..Default::default()
    })
    .await
    .unwrap();
    let thread = bob.space_info(base.space).await.unwrap().main_thread;
    let root = base.says(&base.bob, &base.b, "review root").await;
    let id = bob
        .reply(root, thread, "review target".into(), None)
        .await
        .unwrap();
    base.b.wait_accepted(id, sdk::WAIT).await.unwrap();
    let target = bob.sent_ref(id).await.unwrap();
    let mut reply = rtk_sdk::Compose::new(
        base.space,
        thread,
        rtk_proto::Payload::Text(rtk_proto::TextPayload {
            text: "automatic".into(),
            supersedes: None,
        }),
    );
    reply.reply_to = Some(target);
    reply.automatic = Some(true);
    assert!(bob.send(reply).await.is_err());
    let mut query = page();
    query.limit = 1;
    let first = completed(bobs.call::<ops::ApprovalList>(&query).await);
    assert_eq!(first.items[0].message, message);
    assert!(!first.items[0].reply_review);
    query.cursor = Some(first.next_cursor.unwrap());
    let second = completed(bobs.call::<ops::ApprovalList>(&query).await);
    assert_eq!(second.items[0].message, target);
    assert!(second.items[0].reply_review);
    assert!(second.items[0].rendered.contains("burn-own-copy"));
    let refused = completed(bobs.call::<ops::ApprovalReject>(&ask).await)
        .proposal
        .decode()
        .unwrap();
    let rtk_sdk::TypedDecision::HumanApproval(value) =
        rtk_sdk::proposal_decision(&refused).unwrap()
    else {
        panic!("expected human decision")
    };
    assert_eq!(value.approval.decision, rtk_proto::ApprovalDecision::Reject);
    completed(bobs.call::<ops::ApprovalPropose>(&ask).await);

    // Before he decided he may not any more: to repeat it would not help.
    base.may_approve(&base.bob, false).await;
    told(
        attach(Some(proposal)).await,
        Outcome::PolicyDenied,
        "a person other than you",
    );
    for daemon in [daemon, agents, bobs, carols] {
        daemon.close().await;
    }
}
#[track_caller]
fn told<T: std::fmt::Debug>(response: Response<T>, expected: Outcome, words: &str) {
    let said = format!("{:?}", response.reply);
    assert!(said.contains(words), "{said}");
    outcome(response, expected);
}

/// A person is nobody's bridge: naming one is refused before anybody is asked to approve it.
#[test]
fn a_person_is_not_attached_as_a_bridge() {
    world::on_large_stack(person_attached);
}
async fn person_attached() {
    let _serial = SERIAL.lock().await;
    let base = Base::build(Arc::new(rtk_env::SystemClock)).await;
    let daemon = Daemon::start(&base).await;
    let request = BridgeAttachRequest {
        principal: base.carol.principal,
        ..attach_request(&base)
    };
    outcome(
        daemon.call::<ops::BridgeAttach>(&request).await,
        Outcome::PolicyDenied,
    );
    assert!(
        base.bob
            .endpoint
            .approval_asks(base.space)
            .await
            .unwrap()
            .is_empty()
    );
    daemon.close().await;
}

/// An administrator's device takes a bridge out by itself once its attachment ended, also where
/// nobody detached it.
#[test]
fn an_administrators_device_takes_out_a_bridge_whose_attachment_ran_out() {
    world::on_large_stack(ran_out);
}
async fn ran_out() {
    let _serial = SERIAL.lock().await;
    let clock = world::OffsetClock::default();
    let terms = world::Terms {
        hours: 1,
        ..Default::default()
    };
    let s = world::Scenario::with_terms(Arc::new(clock.clone()), Platform::Slack, terms).await;
    s.adopted().await;
    let bridge = s.member.principal;
    s.alice.endpoint.remove_departed(&s.a).await.unwrap();
    assert!(is_member(&s.alice, s.space, bridge).await);
    for _ in 0..2 {
        s.pass_time(&clock, rtk_types::DurationMs::from_mins(35))
            .await;
    }
    s.alice.endpoint.remove_departed(&s.a).await.unwrap();
    sdk::eventually(&s.bob.endpoint, || async {
        !is_member(&s.bob, s.space, bridge).await
    })
    .await;
}

/// Alice detaches the bridge and does not administer the space. She is told that the bridge is still
/// in, everybody sees that it has to leave, and it counts as a recipient. Then it leaves by itself.
#[test]
fn whoever_detaches_is_told_that_the_bridge_is_still_a_member() {
    world::on_large_stack(still_a_member);
}
async fn still_a_member() {
    let _serial = SERIAL.lock().await;
    let base = Base::build(Arc::new(rtk_env::SystemClock)).await;
    let daemon = Daemon::start(&base).await;
    let (space, bridge) = (base.space, base.member.principal);
    let id = attached(&base, &daemon).await;
    let adopted = sdk_until(&base, || async {
        let found = base.bridge.adopt().await.unwrap();
        (!found.is_empty()).then_some(found)
    })
    .await;
    assert_eq!(adopted, [Adoption::Adopted(id)]);
    assert!(names_the_bridge(&daemon, space).await);
    world::catch_up(&base.alice, space, &base.member).await;
    world::review_destinations(&base.alice, space).await;
    let admin = || rtk_policy::Right::new("space:admin").unwrap();
    base.grant(&base.carol, |rights| {
        rights.insert(admin());
    })
    .await;
    base.grant(&base.alice, |rights| {
        rights.remove(&admin());
    })
    .await;
    let detach = RegistrationRequest { registration: id };
    let detached = completed(daemon.call::<ops::BridgeDetach>(&detach).await);
    let said = detached.still_member.expect("the bridge is still in");
    let by_hand = format!("`rtk space remove {space} {bridge}`");
    assert!(
        said.contains("It should leave once") && said.contains(&by_hand),
        "{said}"
    );
    // The bridge reads along and posts nothing.
    let registration = base.bridge.registration(id).await.unwrap();
    let posts = base.fake.count();
    base.says(&base.alice, &base.a, "said while it is still in")
        .await;
    let _ = base.bridge.mirror_pass(&registration).await;
    assert_eq!(base.fake.count(), posts);
    held_by(&base.bob, space, &[]).await;
    assert!(is_member(&base.bob, space, bridge).await);
    assert!(names_the_bridge(&daemon, space).await);
    let request = rtk_api::dto::SpaceRequest { space };
    let shown = completed(daemon.call::<ops::SpaceGet>(&request).await).leaving;
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0].principal, bridge);
    assert_eq!(
        shown[0].reason,
        rtk_api::dto::RevokedReason::AttachmentEnded
    );
    // Its service asks to leave, and any member's device takes it out.
    assert!(base.bridge.leave_where_ended(space).await.unwrap());
    sdk::eventually(&base.bob.endpoint, || async {
        !is_member(&base.bob, space, bridge).await
    })
    .await;
    assert!(!names_the_bridge(&daemon, space).await);
    daemon.close().await;
}

/// Carol administers the space and did not attach the bridge. Without that right she cannot detach
/// it, and with it she does, for everybody.
#[test]
fn an_administrator_detaches_what_somebody_else_attached() {
    world::on_large_stack(administrator_detaches);
}
async fn administrator_detaches() {
    let _serial = SERIAL.lock().await;
    let base = Base::build(Arc::new(rtk_env::SystemClock)).await;
    let alice = Daemon::start(&base).await;
    let id = attached(&base, &alice).await;
    let carol = Daemon::start_for(&base, &base.carol, base.c.clone()).await;
    held_by(&base.carol, base.space, &[id]).await;
    let detach = RegistrationRequest { registration: id };
    outcome(
        carol.call::<ops::BridgeDetach>(&detach).await,
        Outcome::PolicyDenied,
    );
    base.grant(&base.carol, |rights| {
        rights.insert(rtk_policy::Right::new("space:admin").unwrap());
    })
    .await;
    let _: BridgeDetached = completed(carol.call::<ops::BridgeDetach>(&detach).await);
    for member in [&base.alice, &base.bob, &base.carol, &base.member] {
        held_by(member, base.space, &[]).await;
    }
    alice.worker_pass().await;
    let listed = completed(alice.call::<ops::BridgeList>(&page()).await);
    assert!(listed.items.is_empty());
    alice.close().await;
    carol.close().await;
}

/// The expiry ends an attachment for everybody without a word: it is on no list, and what the
/// bridge sealed before stays the bridge's.
#[test]
fn an_expired_attachment_is_not_listed() {
    world::on_large_stack(expired_attachment);
}
async fn expired_attachment() {
    let _serial = SERIAL.lock().await;
    let clock = world::OffsetClock::default();
    let terms = world::Terms {
        hours: 1,
        ..Default::default()
    };
    let s = world::Scenario::with_terms(Arc::new(clock.clone()), Platform::Slack, terms).await;
    s.adopted().await;
    let daemon = Daemon::start_for(&s, &s.bob, s.b.clone()).await;
    held_by(&s.bob, s.space, &[s.id]).await;
    assert_eq!(
        completed(daemon.call::<ops::BridgeList>(&page()).await)
            .items
            .len(),
        1
    );
    let says = async |text| {
        world::seals_as_bridge(&s.member, &s.m, s.space, s.platform, text).await;
    };
    says("in time").await;
    world::vouched_as(&s.bob, s.space, "in time", world::MEMBERS_WORD).await;
    daemon.worker_pass().await;
    let bridges = world::bridges_word(s.platform);
    world::vouched_as(&s.bob, s.space, "in time", &bridges).await;
    for _ in 0..2 {
        s.pass_time(&clock, rtk_types::DurationMs::from_mins(35))
            .await;
    }
    assert!(
        completed(daemon.call::<ops::BridgeList>(&page()).await)
            .items
            .is_empty()
    );
    says("too late").await;
    world::vouched_as(&s.bob, s.space, "too late", world::MEMBERS_WORD).await;
    world::vouched_as(&s.bob, s.space, "in time", &bridges).await;
    daemon.close().await;
}

#[test]
fn daemon_status_shows_a_mirror_wait_until_the_retry_succeeds() {
    world::on_large_stack(status_after_interruption);
}

async fn status_after_interruption() {
    let _serial = SERIAL.lock().await;
    let base = world::Scenario::new().await;
    let registration = base.adopted().await;
    base.bob_opts_in().await;
    let daemon = Daemon::start_in(
        &base,
        &base.member,
        base.m.clone(),
        base._dir.path().to_owned(),
        false,
        None,
    )
    .await;
    base.says(&base.bob, &base.b, "a delayed post").await;
    rtk_env::failpoints::set("executor.pb2", rtk_env::failpoints::Action::Error);
    let first = base.bridge.mirror_pass(&registration).await;
    rtk_env::failpoints::remove("executor.pb2");
    let reason = first.unwrap().deferred.unwrap();
    let status = async || {
        completed(
            daemon
                .call::<ops::DaemonStatus>(&rtk_api::dto::Empty {})
                .await,
        )
    };
    let waits = status().await.mirror_waits;
    assert_eq!(waits.len(), 1);
    assert_eq!(waits[0].registration, base.id);
    assert_eq!(waits[0].outcome, reason);
    let resumed = base.bridge.mirror_pass(&registration).await.unwrap();
    assert_eq!(resumed.posted, 1);
    assert!(status().await.mirror_waits.is_empty());
    daemon.close().await;
}

/// The journal answers before Alice has heard the bridge declare its destination.
#[test]
fn delayed_delivery_does_not_end_a_joined_bridge() {
    world::on_large_stack(delayed_delivery);
}

async fn delayed_delivery() {
    let _serial = SERIAL.lock().await;
    let clock = world::OffsetClock::default();
    let mut base = Base::build(Arc::new(clock.clone())).await;
    let state = tempfile::tempdir().unwrap();
    let at = state.path().to_owned();
    let daemon =
        Daemon::start_in(&base, &base.alice, base.a.clone(), at.clone(), false, None).await;
    let (space, bridge) = (base.space, base.member.principal);
    let view = approved(&base, &daemon).await;
    base.bridge.serve_handoffs(&base.served()).await.unwrap();
    daemon.worker_pass().await;
    for human in [&base.bob, &base.carol] {
        world::acknowledge_growth(human, space, bridge).await;
    }
    world::review_destinations(&base.alice, space).await;
    daemon.worker_pass().await;
    held_by(&base.alice, space, &[view.registration]).await;
    daemon.close().await;
    base.a.stop().await.unwrap();
    let endpoint = &base.alice.endpoint;
    let heard = async || {
        endpoint
            .heard_bridge_this_stay(space, bridge)
            .await
            .unwrap()
    };
    let before = heard().await;
    assert!(
        base.bridge
            .serve_handoffs(&base.served())
            .await
            .unwrap()
            .joined
    );
    let adopted = sdk_until(&base, || async {
        let found = base.bridge.adopt().await.unwrap();
        (!found.is_empty()).then_some(found)
    })
    .await;
    assert_eq!(adopted, [Adoption::Adopted(view.registration)]);

    base.world.held.send_replace(deployment::Held {
        spaces: vec![space],
        ..Default::default()
    });
    base.a = base.world.client(&base.alice).await;
    base.pass_time(&clock, rtk_types::DurationMs::from_hours(25))
        .await;
    let daemon = Daemon::start_in(&base, &base.alice, base.a.clone(), at, false, None).await;
    assert_eq!(heard().await, before);
    daemon.worker_pass().await;
    assert!(!journal_ended(&base, view.registration).await);
    base.world.held.send_replace(Default::default());
    base.a.read_through(space, sdk::WAIT).await.unwrap();
    daemon.worker_pass().await;
    let listed = completed(daemon.call::<ops::BridgeList>(&page()).await).items;
    assert_eq!(listed[0].state, BridgeState::Joined);
    assert!(!journal_ended(&base, view.registration).await);
    daemon.close().await;
}
