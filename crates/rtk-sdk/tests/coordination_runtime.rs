//! Persistent request coordination and budgets through SDK public interfaces (PRD §6.6, §10.1 and §14.3–14.9).
mod common;
#[path = "common/retry.rs"]
mod retry;
use common::{Member, WAIT, system_pki};
use rtk_delivery::{
    BudgetCommand as C, BudgetId, BudgetMode, CostInput, CredentialControl, PriceTable,
};
use rtk_proto::{Audience, Payload, PrincipalKind, TextPayload};
use rtk_sdk::{BrokerClient, Compose, RequestSpec, SpaceKind};
use rtk_types::{DurationMs, Generation, HasOutcome, Outcome, WakeLevel};

async fn submit(
    member: &Member,
    client: &BrokerClient,
    space: rtk_types::SpaceId,
    parent: Option<rtk_types::RequestId>,
) -> rtk_types::RequestId {
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let capability = member
        .endpoint
        .request_capability(space, "send".into(), DurationMs::from_mins(30))
        .await
        .unwrap();
    let (id, request) = member
        .endpoint
        .request(RequestSpec {
            space,
            thread,
            op: "send".into(),
            args: Vec::new(),
            capability,
            deadline: member
                .endpoint
                .now()
                .saturating_add(DurationMs::from_hours(1)),
            parent,
            audience: Audience::ThreadSubscribers,
            wake: WakeLevel::None,
            wake_targets: Default::default(),
        })
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    request
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn monetary_reservations_recover_at_maximum_and_keep_the_original_price_version() {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let mut member = Member::enroll(&pki, 881, PrincipalKind::Human).await;
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
        )
        .await
        .unwrap();
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let request = submit(&member, &client, space, None).await;
    let ledger = BudgetId([81; 16]);
    for command in [
        C::Create {
            ledger,
            mode: BudgetMode::Strict,
            control: CredentialControl::Controlled,
            ceiling: 1000,
            concurrency: 1,
        },
        C::Prices {
            ledger,
            prices: PriceTable {
                version: Generation(1),
                input_price: 2,
                output_price: 5,
            },
        },
        C::Reserve {
            ledger,
            space,
            request,
            input: CostInput {
                max_input: Some(100),
                max_output: Some(10),
                provider_output_cap: true,
                tool_cost: Some(3),
            },
        },
    ] {
        member.endpoint.monetary_budget(command).await.unwrap();
    }
    let binding = member
        .endpoint
        .model_cost_binding(ledger, request)
        .await
        .unwrap();
    assert_eq!(binding.reservation.unwrap().maximum.amount(), 253);
    assert_eq!(
        member
            .endpoint
            .monetary_budget_view(ledger)
            .await
            .unwrap()
            .reserved,
        253
    );
    member
        .endpoint
        .begin_provider_usage(ledger, request)
        .await
        .unwrap();
    client.close().await;
    member.reopen(&pki).await;
    let recovered = member.endpoint.monetary_budget_view(ledger).await.unwrap();
    assert_eq!(
        (
            recovered.reserved,
            recovered.settled,
            recovered.disputed,
            recovered.headroom
        ),
        (0, 253, 253, 747)
    );
    member
        .endpoint
        .monetary_budget(C::Prices {
            ledger,
            prices: PriceTable {
                version: Generation(2),
                input_price: 99,
                output_price: 99,
            },
        })
        .await
        .unwrap();
    let settled = member
        .endpoint
        .settle_provider_usage(ledger, request, 30, 4)
        .await
        .unwrap();
    assert_eq!(
        (settled.settled, settled.disputed, settled.headroom),
        (83, 0, 917)
    );
    assert_eq!(
        member
            .endpoint
            .settle_provider_usage(ledger, request, 30, 4)
            .await
            .unwrap()
            .settled,
        83
    );
    assert_eq!(
        member
            .endpoint
            .settle_provider_usage(ledger, request, 101, 4)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::BudgetDenied
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inherited_restrictions_cannot_be_dropped_by_existing_or_new_children() {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 882, PrincipalKind::Human).await;
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
        )
        .await
        .unwrap();
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let parent = submit(&member, &client, space, None).await;
    let child = submit(&member, &client, space, Some(parent)).await;
    let constraint = rtk_policy::Constraint::NoExternalEffects;
    let id = member
        .endpoint
        .add_request_constraints(space, parent, [constraint.clone()].into())
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    assert!(
        member
            .endpoint
            .inherited_constraints(space, child)
            .await
            .unwrap()
            .as_set()
            .contains(&constraint)
    );
    let id = member
        .endpoint
        .add_request_constraints(space, child, Default::default())
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    assert!(
        member
            .endpoint
            .inherited_constraints(space, child)
            .await
            .unwrap()
            .as_set()
            .contains(&constraint)
    );
    let other = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    let across = submit(&member, &client, other, Some(child)).await;
    assert!(
        member
            .endpoint
            .inherited_constraints(other, across)
            .await
            .unwrap()
            .as_set()
            .contains(&constraint)
    );
    let later = rtk_policy::Constraint::Named("no further changes".into());
    let edit = member
        .endpoint
        .add_request_constraints(space, parent, [later.clone()].into())
        .await
        .unwrap();
    client.wait_accepted(edit, WAIT).await.unwrap();
    common::eventually(&member.endpoint, || async {
        member
            .endpoint
            .inherited_constraints(other, across)
            .await
            .unwrap()
            .as_set()
            .contains(&later)
    })
    .await;
    let second = submit(&member, &client, space, Some(child)).await;
    assert!(
        member
            .endpoint
            .inherited_constraints(space, second)
            .await
            .unwrap()
            .as_set()
            .contains(&constraint)
    );
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ordinary_derived_messages_carry_the_lowest_input_trust_floor() {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 883, PrincipalKind::Agent).await;
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    common::declare_summarizer(&member, &client, space, &member).await;
    let id = member
        .endpoint
        .send(Compose::new(
            space,
            thread,
            Payload::External(rtk_proto::ExternalPayload {
                source: "external:test".into(),
                event_id: "event-1".into(),
                content: vec![1],
                received_at: member.endpoint.now(),
            }),
        ))
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    let source = member.endpoint.sent_ref(id).await.unwrap();
    let mut compose = Compose::new(
        space,
        thread,
        Payload::Text(TextPayload {
            text: "derived analysis".into(),
            supersedes: None,
        }),
    );
    compose.derived_from.insert(source);
    let id = member.endpoint.send(compose).await.unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    let message = member.endpoint.sent_ref(id).await.unwrap();
    let body = member.endpoint.body(message).await.unwrap();
    assert!(body.lineage.derived_from.contains(&source));
    assert_eq!(body.lineage.trust_floor, rtk_proto::TrustFloor::External);
    let id = member
        .endpoint
        .publish_derivative_consent(space, rtk_proto::DerivativeValue::WithinSpace)
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    let id = member
        .endpoint
        .summarize(
            space,
            thread,
            vec![message],
            "summary of derived input".into(),
        )
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    let summary = member
        .endpoint
        .body(member.endpoint.sent_ref(id).await.unwrap())
        .await
        .unwrap();
    let Payload::Control(rtk_proto::ControlPayload::Domain { body, .. }) = summary.payload else {
        panic!("summary control")
    };
    let summary: rtk_sdk::SummaryContent = rtk_codec::from_slice(&body).unwrap();
    assert_eq!(summary.lineage.trust_floor, rtk_proto::TrustFloor::External);
    assert!(summary.lineage.derived_from.contains(&source));
    assert!(summary.lineage.derived_from.contains(&message));
    let id = member
        .endpoint
        .publish_derivative_consent(space, rtk_proto::DerivativeValue::Deny)
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    assert_eq!(
        member
            .endpoint
            .summarize(space, thread, vec![message], "denied summary".into())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::DeclinedByRecipientPolicy
    );
    client.close().await;
}

#[tokio::test]
async fn own_request_acceptance_updates_the_projection_in_the_acceptance_transaction() {
    let pki = system_pki();
    let mut feeds = pki.feeds(1).statement;
    feeds.revocation_head = None;
    let member = Member::enroll_with_feeds(
        &pki,
        884,
        PrincipalKind::Human,
        rtk_proto::Signed::sign(feeds, &pki.broker).unwrap(),
    )
    .await;
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
        )
        .await
        .unwrap();
    let info = member.endpoint.space_info(space).await.unwrap();
    let mut policy = rtk_broker::SpacePolicy::new_private(member.principal);
    policy.lock = rtk_identity::MembershipLock::Solo(member.principal);
    policy.roles.get_mut("owner").unwrap().extend([
        rtk_policy::Right::new("secret:create").unwrap(),
        rtk_policy::Right::new("secret:use").unwrap(),
        rtk_policy::Right::new("declassify").unwrap(),
        rtk_policy::Right::new("link:create:L0").unwrap(),
        rtk_policy::Right::new("link:create:L1").unwrap(),
        rtk_policy::Right::new("link:create:L2").unwrap(),
    ]);
    let policy = common::as_published(&policy, member.principal);
    let notice = rtk_broker::wire::Notice::Policy(Box::new(policy));
    let annotation = rtk_proto::Signed::sign(
        rtk_proto::DeliveryAnnotation {
            wake_window: None,
            readmitted: None,
            proven_parent: None,
            request_hop_limit: None,
            claim_exhausted: false,
            space,
            seq: rtk_types::Seq(1),
            generation: Generation(1),
            delivered_at: pki.now(),
            wake_granted: WakeLevel::None,
            header_digest: notice.digest().unwrap(),
            epoch: info.epoch,
            franking_tag: rtk_crypto::FrankingTag([0; 32]),
        },
        &pki.broker,
    )
    .unwrap();
    member
        .endpoint
        .apply_initial_broker_notice(rtk_broker::wire::NoticeDeliver::new(
            annotation, notice, None,
        ))
        .await
        .unwrap();
    let capability = member
        .endpoint
        .request_capability(space, "send".into(), DurationMs::from_mins(5))
        .await
        .unwrap();
    let (_, request) = member
        .endpoint
        .request(RequestSpec {
            space,
            thread: info.main_thread,
            op: "send".into(),
            args: vec![],
            capability,
            deadline: pki.now().saturating_add(DurationMs::from_mins(5)),
            parent: None,
            audience: Audience::ThreadSubscribers,
            wake: WakeLevel::None,
            wake_targets: Default::default(),
        })
        .await
        .unwrap();
    let mut rng = rtk_crypto::SeededRng::from_u64(884);
    let franking = rtk_crypto::BrokerFrankingKey::generate(&mut rng);
    for seq in 2..=9 {
        let batch = member.endpoint.outbox_batch(1).await.unwrap();
        let Some((_, send)) = batch.into_iter().next() else {
            break;
        };
        let seq = rtk_types::Seq(seq);
        let annotation = rtk_proto::Signed::sign(
            rtk_proto::DeliveryAnnotation {
                wake_window: None,
                readmitted: None,
                proven_parent: None,
                request_hop_limit: None,
                claim_exhausted: false,
                space,
                seq,
                generation: Generation(1),
                delivered_at: pki.now(),
                wake_granted: WakeLevel::None,
                header_digest: send.header.digest().unwrap(),
                epoch: info.epoch,
                franking_tag: rtk_crypto::broker_tag(
                    &franking,
                    &send.header.statement.content_commitment,
                    &rtk_crypto::FrankingContext {
                        sender: member.endpoint.device(),
                        space,
                        epoch: info.epoch,
                        seq,
                    },
                ),
            },
            &pki.broker,
        )
        .unwrap();
        member
            .endpoint
            .process_delivery(rtk_proto::Deliver {
                annotation,
                header: send.header,
                mls: send.mls,
            })
            .await
            .expect("accepted own message applies atomically");
        if member
            .endpoint
            .request_snapshot(space, request)
            .await
            .unwrap()
            .is_some_and(|snapshot| snapshot.message.is_some())
        {
            let message = member
                .endpoint
                .history(space)
                .await
                .unwrap()
                .into_iter()
                .find(|entry| entry.kind == rtk_types::Kind::Request)
                .unwrap()
                .message;
            assert_eq!(
                member
                    .endpoint
                    .authorize_tool(message, "send".into(), Vec::new())
                    .await
                    .unwrap_err()
                    .outcome(),
                Outcome::PolicyInputStale
            );
            return;
        }
    }
    panic!("request projection missing after acceptance");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_source_burn_invalidates_an_offline_summary_before_any_send() {
    burned_summaries(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_burn_withholds_the_prepared_suffix_then_relinks_unaffected_text() {
    burned_summaries(true).await;
}

async fn burned_summaries(prepared: bool) {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let mut member = Member::enroll(&pki, 1900, PrincipalKind::Agent).await;
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    common::declare_summarizer(&member, &client, space, &member).await;
    let id = member
        .endpoint
        .send_text(space, thread, "retained source".into())
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    let source = member.endpoint.sent_ref(id).await.unwrap();
    let id = member
        .endpoint
        .publish_derivative_consent(space, rtk_proto::DerivativeValue::WithinSpace)
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    client.close().await;
    let draft = member
        .endpoint
        .summarize(space, thread, vec![source], "offline summary canary".into())
        .await
        .unwrap();
    assert_eq!(
        member.endpoint.outbox_status(draft).await.unwrap(),
        rtk_sdk::OutboxStatus::Queued
    );
    let second = member
        .endpoint
        .summarize(space, thread, vec![source], "second summary".into())
        .await
        .unwrap();
    let unaffected = member
        .endpoint
        .send_text(space, thread, "survives".into())
        .await
        .unwrap();
    if prepared {
        let before: Vec<_> = common::exported_messages(&member, space)
            .await
            .into_iter()
            .map(|msg| rtk_sdk::OutboxId(msg.header.statement.idempotency_key.0))
            .collect();
        assert_eq!(before, vec![draft, second, unaffected]);
    }
    member.endpoint.burn_local(source).await.unwrap();
    member.reopen(&pki).await;
    if prepared {
        let after = common::exported_messages(&member, space).await;
        assert!(after.is_empty(), "old suffix must not leave the endpoint");
    }
    // Whoever got the exported copies may still submit them, until the log shows what took their place.
    let until_settled = match prepared {
        true => Outcome::OutcomeUnknown { reason: None },
        false => Outcome::TargetBurned,
    };
    for id in [draft, second] {
        assert_eq!(
            member.endpoint.outbox_status(id).await.unwrap(),
            rtk_sdk::OutboxStatus::Failed(until_settled.clone())
        );
    }
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    client.wait_accepted(unaffected, WAIT).await.unwrap();
    let message = member.endpoint.sent_ref(unaffected).await.unwrap();
    assert!(
        matches!(member.endpoint.visible_message(message).await.unwrap().payload,rtk_proto::Payload::Text(t) if t.text=="survives")
    );
    for id in [draft, second] {
        assert_eq!(
            member.endpoint.outbox_status(id).await.unwrap(),
            rtk_sdk::OutboxStatus::Failed(Outcome::TargetBurned)
        );
    }
    client.close().await;
    assert!(
        !member
            .snapshot()
            .windows(b"offline summary canary".len())
            .any(|bytes| bytes == b"offline summary canary"),
        "the source burn also erases the queued summary plaintext"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn latest_only_register_fallback_lasts_until_its_replacement_trigger() {
    fallback_deadline(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn latest_only_register_fallback_observes_an_earlier_second_deadline() {
    fallback_deadline(true).await;
}

async fn fallback_deadline(shorten: bool) {
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(rtk_env::Clock::now(
        &rtk_env::SystemClock,
    )));
    let pki = common::Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 885, PrincipalKind::Human).await;
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let id = member
        .endpoint
        .coordinate(
            space,
            rtk_delivery::CoordinationCommand::RegisterHistory {
                register: "plan".into(),
                history: rtk_delivery::RegisterHistory::LatestOnly(
                    rtk_types::BurnTrigger::AfterDuration {
                        after: DurationMs::from_secs(10),
                    },
                ),
            },
        )
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    let id = member
        .endpoint
        .write_register(space, thread, "plan".into(), b"first".to_vec(), None)
        .await
        .unwrap();
    let first = client.wait_accepted(id, WAIT).await.unwrap();
    clock.advance(DurationMs::from_secs(1));
    let id = member
        .endpoint
        .write_register(
            space,
            thread,
            "plan".into(),
            b"second".to_vec(),
            Some(first),
        )
        .await
        .unwrap();
    let second = client.wait_accepted(id, WAIT).await.unwrap();
    let second_ref = member.endpoint.sent_ref(id).await.unwrap();
    clock.advance(DurationMs::from_secs(5));
    let id = member
        .endpoint
        .write_register(
            space,
            thread,
            "plan".into(),
            b"third".to_vec(),
            Some(second),
        )
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    member.endpoint.burn_local(second_ref).await.unwrap();
    member
        .endpoint
        .burn_local(member.endpoint.sent_ref(id).await.unwrap())
        .await
        .unwrap();
    assert_eq!(
        member
            .endpoint
            .register(space, "plan".into())
            .await
            .unwrap()
            .unwrap()
            .value,
        b"first"
    );
    // Replacing the fallback at t=6 adds a deadline at t=8 or t=16.
    // The first replacement already set one at t=11.
    if shorten {
        let mode = member
            .endpoint
            .coordinate(
                space,
                rtk_delivery::CoordinationCommand::RegisterHistory {
                    register: "plan".into(),
                    history: rtk_delivery::RegisterHistory::LatestOnly(
                        rtk_types::BurnTrigger::AfterDuration {
                            after: DurationMs::from_secs(2),
                        },
                    ),
                },
            )
            .await
            .unwrap();
        client.wait_accepted(mode, WAIT).await.unwrap();
    }
    let id = member
        .endpoint
        .write_register(
            space,
            thread,
            "plan".into(),
            b"fourth".to_vec(),
            Some(first),
        )
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    member
        .endpoint
        .burn_local(member.endpoint.sent_ref(id).await.unwrap())
        .await
        .unwrap();
    clock.advance(DurationMs::from_millis(if shorten { 1500 } else { 4500 }));
    assert_eq!(
        member
            .endpoint
            .register(space, "plan".into())
            .await
            .unwrap()
            .unwrap()
            .seq,
        first
    );
    clock.advance(DurationMs::from_secs(1));
    assert!(
        member
            .endpoint
            .register(space, "plan".into())
            .await
            .unwrap()
            .is_none()
    );
    let id = member
        .endpoint
        .write_register(
            space,
            thread,
            "plan".into(),
            b"stale CAS".to_vec(),
            Some(first),
        )
        .await
        .unwrap();
    assert_eq!(
        client.wait_accepted(id, WAIT).await.unwrap_err().outcome(),
        Outcome::CasConflict
    );
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn poison_handling_is_fenced_does_not_block_other_work_and_burn_prevents_redrive() {
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(rtk_env::Clock::now(
        &rtk_env::SystemClock,
    )));
    let pki = common::Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 886, PrincipalKind::Human).await;
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
        )
        .await
        .unwrap();
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    retry::set_retry_policy(&member, rtk_delivery::RetryPolicy::webhook(4, 2).unwrap());
    let request = submit(&member, &client, space, None).await;
    member
        .endpoint
        .begin_handling(space, request)
        .await
        .unwrap();
    assert_eq!(
        member
            .endpoint
            .report_handling(space, request, Generation(1), Some(Outcome::Failed))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::Fenced
    );
    let runner = rtk_sdk::EffectRunner::new(member.endpoint.clone());
    runner
        .claim(&client, space, request, Generation(1))
        .await
        .unwrap();
    assert_eq!(
        member
            .endpoint
            .report_handling(space, request, Generation(1), Some(Outcome::Failed))
            .await
            .unwrap()
            .state(),
        rtk_delivery::DeliveryState::RetryPending
    );
    clock.advance(DurationMs::from_secs(5));
    member
        .endpoint
        .begin_handling(space, request)
        .await
        .unwrap();
    assert_eq!(
        member
            .endpoint
            .report_handling(space, request, Generation(1), Some(Outcome::Failed))
            .await
            .unwrap()
            .state(),
        rtk_delivery::DeliveryState::Quarantined
    );
    let other = submit(&member, &client, space, None).await;
    member.endpoint.begin_handling(space, other).await.unwrap();
    let reference = member
        .endpoint
        .request_trace_message(request)
        .await
        .unwrap();
    member.endpoint.burn_local(reference).await.unwrap();
    assert_eq!(
        member
            .endpoint
            .redrive_request(space, request)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::BurnedBeforeDelivery
    );
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reclaimed_request_rejects_the_same_devices_old_handling_generation() {
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(rtk_env::Clock::now(
        &rtk_env::SystemClock,
    )));
    let pki = common::Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 899, PrincipalKind::Human).await;
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
        )
        .await
        .unwrap();
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let request = submit(&member, &client, space, None).await;
    let runner = rtk_sdk::EffectRunner::new(member.endpoint.clone());
    runner
        .claim(&client, space, request, Generation(1))
        .await
        .unwrap();
    member
        .endpoint
        .begin_handling(space, request)
        .await
        .unwrap();
    clock.advance(rtk_sdk::CLAIM_LEASE);
    member.endpoint.apply_feeds(pki.feeds(2)).await.unwrap();
    runner
        .claim(&client, space, request, Generation(2))
        .await
        .unwrap();
    let before = member
        .endpoint
        .request_delivery(space, request)
        .await
        .unwrap();
    for failure in [None, Some(Outcome::Failed)] {
        assert_eq!(
            member
                .endpoint
                .report_handling(space, request, Generation(1), failure)
                .await
                .unwrap_err()
                .outcome(),
            Outcome::Fenced
        );
        assert_eq!(
            member
                .endpoint
                .request_delivery(space, request)
                .await
                .unwrap(),
            before,
            "a stale result cannot complete or consume an attempt of the new claim"
        );
    }
    assert_eq!(
        member
            .endpoint
            .report_handling(space, request, Generation(2), None)
            .await
            .unwrap()
            .state(),
        rtk_delivery::DeliveryState::Handled
    );
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pause_dispatch_allows_running_tools_and_blocks_new_claims_while_stop_blocks_both() {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 887, PrincipalKind::Human).await;
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let request = submit(&member, &client, space, None).await;
    let pending = submit(&member, &client, space, None).await;
    rtk_sdk::EffectRunner::new(member.endpoint.clone())
        .claim(&client, space, request, Generation(1))
        .await
        .unwrap();
    let reference = member
        .endpoint
        .request_trace_message(request)
        .await
        .unwrap();
    member
        .endpoint
        .authorize_tool(reference, "send".into(), Vec::new())
        .await
        .unwrap();
    let id = member
        .endpoint
        .andon(
            space,
            rtk_sdk::AndonScope::Space,
            rtk_proto::AndonControl::PauseDispatch,
            true,
        )
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    member
        .endpoint
        .authorize_tool(reference, "send".into(), Vec::new())
        .await
        .unwrap();
    assert_eq!(
        member
            .endpoint
            .claim(space, thread, pending, Generation(1))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(
        member
            .endpoint
            .begin_handling(space, pending)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let id = member
        .endpoint
        .andon(
            space,
            rtk_sdk::AndonScope::Space,
            rtk_proto::AndonControl::StopExecution,
            true,
        )
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    assert_eq!(
        member
            .endpoint
            .authorize_tool(reference, "send".into(), Vec::new())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    client.close().await;
}

/// Taking `claim` away stops work that is already under way, at its next tool call, and the endpoint
/// decides that by itself: a tool call asks no broker (§12.1, §12.2).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn work_under_a_claim_stops_once_the_right_to_claim_is_taken_away() {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 889, PrincipalKind::Human).await;
    let endpoint = &member.endpoint;
    let template = pki.template(rtk_policy::SpaceTemplate::Team);
    let space = endpoint.create_space(template, SpaceKind::Group);
    let space = space.await.unwrap();
    let client = BrokerClient::start(endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let request = submit(&member, &client, space, None).await;
    rtk_sdk::EffectRunner::new(endpoint.clone())
        .claim(&client, space, request, Generation(1))
        .await
        .unwrap();
    let reference = endpoint.request_trace_message(request).await.unwrap();
    let uses = || endpoint.authorize_tool(reference, "send".into(), Vec::new());
    uses().await.unwrap();
    for (denied, expected) in [(Some("claim"), Err(Outcome::PolicyDenied)), (None, Ok(()))] {
        let rules = rtk_sdk::AuthorityRules {
            restrictions: rtk_policy::MandatoryRestrictions {
                denied_rights: denied
                    .into_iter()
                    .map(|right| rtk_policy::Right::new(right).unwrap())
                    .collect(),
                ..Default::default()
            },
            ..Default::default()
        };
        let ruled = endpoint.publish_authority(space, member.principal, rules);
        client
            .wait_accepted(ruled.await.unwrap(), WAIT)
            .await
            .unwrap();
        let used = uses().await.map_err(|error| error.outcome());
        assert_eq!(used, expected, "with {denied:?} denied");
    }
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interrupt_recipient_reports_are_visible_to_the_sender_and_deadlines_never_claim_a_safe_point()
 {
    use rtk_delivery::{InterruptState, SafetyCommand, SafetyView};
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(rtk_env::Clock::now(
        &rtk_env::SystemClock,
    )));
    let pki = common::Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 888, PrincipalKind::Agent).await;
    let bob = Member::enroll(&pki, 889, PrincipalKind::Agent).await;
    common::introduce(&alice, &bob).await;
    let mut a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    common::join(&pki, &alice, &a, &bob, space).await;
    alice
        .endpoint
        .acknowledge_membership(space, None)
        .await
        .unwrap();
    let mut rights = alice
        .endpoint
        .authority_view(space, alice.principal)
        .await
        .unwrap()
        .rights;
    rights.insert(rtk_policy::Right::new("interrupt").unwrap());
    let id = alice
        .endpoint
        .publish_authority(
            space,
            alice.principal,
            rtk_sdk::AuthorityRules {
                rights: Some(rights),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    common::eventually(&bob.endpoint, || async {
        bob.endpoint
            .authority_view(space, alice.principal)
            .await
            .unwrap()
            .rights
            .contains(&rtk_policy::Right::new("interrupt").unwrap())
    })
    .await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let notice_id = alice
        .endpoint
        .post_notice(
            space,
            thread,
            "Safety notice for resumed work".into(),
            "space".into(),
            pki.now().saturating_add(DurationMs::from_mins(1)),
        )
        .await
        .unwrap();
    a.wait_accepted(notice_id, WAIT).await.unwrap();
    common::eventually(&bob.endpoint, || async {
        bob.endpoint.notices(space).await.unwrap().len() == 1
    })
    .await;
    let mut native = pki
        .posture(&bob.endpoint, 2, rtk_types::EnforcementClass::X1)
        .await
        .statement;
    native.declaration.wake_tier = rtk_types::WakeTier::A;
    bob.endpoint
        .record_posture(rtk_proto::Signed::sign(native, &pki.root).unwrap())
        .await
        .unwrap();
    bob.endpoint.set_wake_ceiling(WakeLevel::Interrupt);
    let mut compose = Compose::new(
        space,
        thread,
        Payload::Interrupt(rtk_proto::InterruptPayload {
            request: None,
            reason: "yield before next tool".into(),
            deadline: pki.now().saturating_add(DurationMs::from_secs(7)),
        }),
    );
    compose.audience = Audience::Principals([bob.principal].into());
    compose.wake = WakeLevel::Interrupt;
    compose.wake_targets.insert(bob.principal);
    let id = alice.endpoint.send(compose).await.unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let interrupt = alice.endpoint.sent_ref(id).await.unwrap();
    common::eventually(&bob.endpoint, || async {
        bob.endpoint.inbox_entry(interrupt).await.unwrap().is_some()
    })
    .await;
    let dispatched = bob
        .endpoint
        .next_dispatch()
        .await
        .unwrap()
        .expect("interrupt dispatch");
    assert_eq!(dispatched.message, interrupt);
    assert_eq!(dispatched.level, WakeLevel::Interrupt);
    // Even a previous interrupt in the same window cannot cover a refused one.
    broker.grant_no_wake(1);
    let mut refused = Compose::new(
        space,
        thread,
        Payload::Interrupt(rtk_proto::InterruptPayload {
            request: None,
            reason: "no broker grant".into(),
            deadline: pki.now().saturating_add(DurationMs::from_secs(5)),
        }),
    );
    refused.audience = Audience::Principals([bob.principal].into());
    refused.wake = WakeLevel::Interrupt;
    refused.wake_targets.insert(bob.principal);
    let refused_id = alice.endpoint.send(refused).await.unwrap();
    a.wait_accepted(refused_id, WAIT).await.unwrap();
    let refused = alice.endpoint.sent_ref(refused_id).await.unwrap();
    common::eventually(&bob.endpoint, || async {
        bob.endpoint.inbox_entry(refused).await.unwrap().is_some()
    })
    .await;
    assert!(bob.endpoint.next_dispatch().await.unwrap().is_none());
    assert_eq!(
        bob.endpoint
            .cooperative_interrupt(refused)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotFound
    );
    assert!(
        dispatched
            .active_notices
            .iter()
            .any(|notice| notice.text == "Safety notice for resumed work")
    );
    let id = bob
        .endpoint
        .safety_control(space, SafetyCommand::AcknowledgeInterrupt { interrupt })
        .await
        .unwrap();
    b.wait_accepted(id, WAIT).await.unwrap();
    common::eventually(&alice.endpoint, || async {
        alice
            .endpoint
            .interrupt_reports(interrupt)
            .await
            .unwrap()
            .iter()
            .any(|report| {
                report.recipient == bob.principal
                    && report.interrupt.state() == InterruptState::Acknowledged
            })
    })
    .await;
    clock.advance(DurationMs::from_secs(7));
    let SafetyView::Interrupt(expired) =
        bob.endpoint.cooperative_interrupt(interrupt).await.unwrap()
    else {
        panic!("interrupt")
    };
    assert_eq!(expired.state(), InterruptState::DeadlineMissed);
    for (index, could_not) in [false, true, false, true, false].into_iter().enumerate() {
        let payload = if index == 2 {
            Payload::Text(TextPayload {
                text: "pause for review".into(),
                supersedes: None,
            })
        } else {
            Payload::Interrupt(rtk_proto::InterruptPayload {
                request: None,
                reason: format!("terminal report {index}"),
                deadline: pki.now().saturating_add(DurationMs::from_secs(30)),
            })
        };
        let mut compose = Compose::new(space, thread, payload);
        compose.audience = Audience::Principals([bob.principal].into());
        compose.wake = WakeLevel::Interrupt;
        compose.wake_targets.insert(bob.principal);
        let id = alice.endpoint.send(compose).await.unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        let next = alice.endpoint.sent_ref(id).await.unwrap();
        common::eventually(&bob.endpoint, || async {
            bob.endpoint.inbox_entry(next).await.unwrap().is_some()
        })
        .await;
        // Keep a real non-cancellable native call in progress while the dispatch loop runs.
        let (started, running) = tokio::sync::oneshot::channel();
        let (finish, blocked) = tokio::sync::oneshot::channel::<()>();
        let endpoint = bob.endpoint.clone();
        let busy = tokio::spawn(async move {
            if index == 3 {
                endpoint
                    .native_call(async {
                        started.send(()).unwrap();
                        blocked.await.unwrap();
                    })
                    .await
                    .unwrap();
            }
        });
        if index == 3 {
            running.await.unwrap();
        }
        let dispatched = bob.endpoint.next_dispatch().await.unwrap().unwrap();
        assert_eq!(dispatched.message, next);
        assert_eq!(dispatched.level, WakeLevel::Interrupt);
        match index {
            0 | 1 => {
                let report = if could_not {
                    SafetyCommand::CouldNotInterrupt { interrupt: next }
                } else {
                    SafetyCommand::SafePoint { interrupt: next }
                };
                let id = bob.endpoint.safety_control(space, report).await.unwrap();
                b.wait_accepted(id, WAIT).await.unwrap();
            }
            2 => {
                assert_eq!(
                    bob.endpoint
                        .authorize_tool(next, "send".into(), Vec::new())
                        .await
                        .unwrap_err()
                        .outcome(),
                    Outcome::PolicyDenied
                );
            }
            3 => {}
            _ => {
                let refused: rtk_sdk::Result<()> = bob
                    .endpoint
                    .native_call(async { panic!("model call started") })
                    .await;
                assert_eq!(refused.unwrap_err().outcome(), Outcome::PolicyDenied);
            }
        }
        let expected = if could_not {
            InterruptState::ReportedCouldNot
        } else {
            InterruptState::SafePointReached
        };
        common::eventually(&alice.endpoint, || async {
            alice
                .endpoint
                .interrupt_reports(next)
                .await
                .unwrap()
                .iter()
                .any(|report| {
                    report.recipient == bob.principal && report.interrupt.state() == expected
                })
        })
        .await;
        if index == 3 {
            finish.send(()).unwrap();
        }
        busy.await.unwrap();
    }
    // The report is sequenced on time while its observer is offline. Reading an expired
    // local view must not make that already accepted report inapplicable during catch-up.
    let mut compose = Compose::new(
        space,
        thread,
        Payload::Interrupt(rtk_proto::InterruptPayload {
            request: None,
            reason: "timely report observed late".into(),
            deadline: pki.now().saturating_add(DurationMs::from_secs(30)),
        }),
    );
    compose.audience = Audience::Principals([bob.principal].into());
    compose.wake = WakeLevel::Interrupt;
    compose.wake_targets.insert(bob.principal);
    let id = alice.endpoint.send(compose).await.unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let delayed = alice.endpoint.sent_ref(id).await.unwrap();
    common::eventually(&bob.endpoint, || async {
        bob.endpoint.inbox_entry(delayed).await.unwrap().is_some()
    })
    .await;
    assert_eq!(
        bob.endpoint.next_dispatch().await.unwrap().unwrap().message,
        delayed
    );
    a.close().await;
    let id = bob
        .endpoint
        .safety_control(space, SafetyCommand::SafePoint { interrupt: delayed })
        .await
        .unwrap();
    let report_seq = b.wait_accepted(id, WAIT).await.unwrap();
    clock.advance(DurationMs::from_secs(30));
    assert!(
        alice
            .endpoint
            .interrupt_reports(delayed)
            .await
            .unwrap()
            .iter()
            .any(|report| {
                report.recipient == bob.principal
                    && report.interrupt.state() == InterruptState::DeadlineMissed
            })
    );
    a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    common::eventually(&alice.endpoint, || async {
        alice.endpoint.space_info(space).await.unwrap().cursor >= report_seq
    })
    .await;
    assert!(
        alice
            .endpoint
            .interrupt_reports(delayed)
            .await
            .unwrap()
            .iter()
            .any(|report| {
                report.recipient == bob.principal
                    && report.interrupt.state() == InterruptState::SafePointReached
            })
    );
    let SafetyView::Interrupt(state) = bob.endpoint.cooperative_interrupt(interrupt).await.unwrap()
    else {
        panic!("interrupt")
    };
    assert_eq!(state.state(), InterruptState::DeadlineMissed);
    assert_eq!(
        bob.endpoint
            .safety_control(space, SafetyCommand::SafePoint { interrupt })
            .await
            .unwrap_err()
            .outcome(),
        Outcome::TimedOut
    );
    // Losing membership before the next boundary invalidates the outstanding stop.
    let mut compose = Compose::new(
        space,
        thread,
        Payload::Interrupt(rtk_proto::InterruptPayload {
            request: None,
            reason: "about to leave".into(),
            deadline: pki.now().saturating_add(DurationMs::from_secs(30)),
        }),
    );
    compose.audience = Audience::Principals([bob.principal].into());
    compose.wake = WakeLevel::Interrupt;
    compose.wake_targets.insert(bob.principal);
    let id = alice.endpoint.send(compose).await.unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let last = alice.endpoint.sent_ref(id).await.unwrap();
    common::eventually(&bob.endpoint, || async {
        bob.endpoint.inbox_entry(last).await.unwrap().is_some()
    })
    .await;
    let dispatched = bob.endpoint.next_dispatch().await.unwrap().unwrap();
    assert_eq!(dispatched.message, last);
    assert_eq!(dispatched.level, WakeLevel::Interrupt);
    let removal = alice
        .endpoint
        .remove_device(space, bob.device)
        .await
        .unwrap();
    a.wait_accepted(removal, WAIT).await.unwrap();
    common::eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().state == rtk_sdk::SpaceState::Removed
    })
    .await;
    assert_eq!(bob.endpoint.native_call(async { 42 }).await.unwrap(), 42);
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_reveal_persists_visible_withholding_at_the_exact_deadline() {
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(rtk_env::Clock::now(
        &rtk_env::SystemClock,
    )));
    let pki = common::Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    let mut member = Member::enroll(&pki, 890, PrincipalKind::Human).await;
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
        )
        .await
        .unwrap();
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let round = rtk_types::RequestId::from_bytes([90; 16]);
    for command in [
        rtk_delivery::CoordinationCommand::CreateRound {
            round,
            participants: [member.principal].into(),
            commit_deadline: pki.now().saturating_add(DurationMs::from_secs(10)),
            reveal_deadline: pki.now().saturating_add(DurationMs::from_secs(20)),
        },
        rtk_delivery::CoordinationCommand::Commit {
            round,
            digest: rtk_delivery::commit(b"withheld", &[9; 32]),
        },
    ] {
        let id = member.endpoint.coordinate(space, command).await.unwrap();
        client.wait_accepted(id, WAIT).await.unwrap();
    }
    client.close().await;
    member.reopen(&pki).await;
    clock.advance(DurationMs::from_secs(20));
    let rtk_delivery::CoordinationView::Round {
        round: state,
        withheld,
    } = member.endpoint.coordination(space, round).await.unwrap()
    else {
        panic!("round")
    };
    assert_eq!(state.phase(), rtk_delivery::RevealPhase::Closed);
    assert_eq!(withheld, [member.principal].into());
    member.reopen(&pki).await;
    let rtk_delivery::CoordinationView::Round { withheld, .. } =
        member.endpoint.coordination(space, round).await.unwrap()
    else {
        panic!("round")
    };
    assert_eq!(withheld, [member.principal].into());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_expired_local_round_view_accepts_an_opening_sequenced_before_its_deadline() {
    use rtk_delivery::{CoordinationCommand as C, CoordinationView, RevealPhase};
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(rtk_env::Clock::now(
        &rtk_env::SystemClock,
    )));
    let pki = common::Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    let author = Member::enroll(&pki, 897, PrincipalKind::Human).await;
    let observer = Member::enroll(&pki, 1897, PrincipalKind::Human).await;
    common::introduce(&author, &observer).await;
    let a = BrokerClient::start(author.endpoint.clone(), broker.connector());
    let mut b = BrokerClient::start(observer.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = common::direct_space(&pki, &author, &a, &observer).await;
    let round = rtk_types::RequestId::from_bytes([97; 16]);
    let answer = b"timely opening".to_vec();
    let nonce = [7; 32];
    for command in [
        C::CreateRound {
            round,
            participants: [author.principal].into(),
            commit_deadline: pki.now().saturating_add(DurationMs::from_secs(10)),
            reveal_deadline: pki.now().saturating_add(DurationMs::from_secs(20)),
        },
        C::Commit {
            round,
            digest: rtk_delivery::commit(&answer, &nonce),
        },
    ] {
        apply_coordination(&author, &a, space, command).await;
    }
    common::eventually(&observer.endpoint, || async {
        let Ok(CoordinationView::Round { round: state, .. }) =
            observer.endpoint.coordination(space, round).await
        else {
            return false;
        };
        state.commitments().contains_key(&author.principal)
    })
    .await;
    b.close().await;
    let id = author
        .endpoint
        .coordinate(
            space,
            C::Reveal {
                round,
                answer,
                nonce,
            },
        )
        .await
        .unwrap();
    let opening_seq = a.wait_accepted(id, WAIT).await.unwrap();
    clock.advance(DurationMs::from_secs(20));
    let CoordinationView::Round {
        withheld,
        round: state,
    } = observer.endpoint.coordination(space, round).await.unwrap()
    else {
        panic!("round")
    };
    assert_eq!(state.phase(), RevealPhase::Closed);
    assert_eq!(withheld, [author.principal].into());
    b = BrokerClient::start(observer.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    common::eventually(&observer.endpoint, || async {
        observer.endpoint.space_info(space).await.unwrap().cursor >= opening_seq
    })
    .await;
    let CoordinationView::Round {
        withheld,
        round: state,
    } = observer.endpoint.coordination(space, round).await.unwrap()
    else {
        panic!("round")
    };
    assert_eq!(state.phase(), RevealPhase::Closed);
    assert!(withheld.is_empty());
    assert!(
        state
            .commitments()
            .get(&author.principal)
            .unwrap()
            .opening
            .is_some()
    );
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn durable_workflow_checks_claims_real_results_and_dependencies_after_restart() {
    use rtk_delivery::{CoordinationCommand as C, CoordinationView, WorkflowStep};
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(rtk_env::Clock::now(
        &rtk_env::SystemClock,
    )));
    let pki = common::Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    let mut member = Member::enroll(&pki, 891, PrincipalKind::Human).await;
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
        )
        .await
        .unwrap();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let first = submit(&member, &client, space, None).await;
    let capability = member
        .endpoint
        .request_capability(space, "send".into(), DurationMs::from_mins(30))
        .await
        .unwrap();
    let (id, second) = member
        .endpoint
        .request(RequestSpec {
            space,
            thread,
            op: "send".into(),
            args: Vec::new(),
            capability: capability.clone(),
            deadline: pki.now().saturating_add(DurationMs::from_hours(1)),
            parent: Some(first),
            audience: Audience::ThreadSubscribers,
            wake: WakeLevel::None,
            wake_targets: Default::default(),
        })
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    let workflow = rtk_types::RequestId::from_bytes([91; 16]);
    let id = member
        .endpoint
        .coordinate(
            space,
            C::CreateWorkflow {
                workflow,
                steps: vec![
                    WorkflowStep {
                        request: first,
                        effect_class: rtk_types::EffectClass::E1,
                        compensation: None,
                        dependencies: Default::default(),
                    },
                    WorkflowStep {
                        request: second,
                        effect_class: rtk_types::EffectClass::E1,
                        compensation: None,
                        dependencies: [first].into(),
                    },
                ],
            },
        )
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    let runner = rtk_sdk::EffectRunner::new(member.endpoint.clone());
    runner
        .claim(&client, space, first, Generation(1))
        .await
        .unwrap();
    runner
        .claim(&client, space, second, Generation(1))
        .await
        .unwrap();
    let reference = member.endpoint.request_trace_message(first).await.unwrap();
    assert_eq!(
        member
            .endpoint
            .authorize_tool(reference, "send".into(), Vec::new())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::DependencyMissing
    );
    assert_eq!(
        member
            .endpoint
            .coordinate(
                space,
                C::BeginStep {
                    workflow,
                    request: second,
                    generation: Generation(1),
                    resume: false
                }
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::DependencyMissing
    );
    assert_eq!(
        member
            .endpoint
            .coordinate(
                space,
                C::BeginStep {
                    workflow,
                    request: first,
                    generation: Generation(2),
                    resume: false
                }
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::Fenced
    );
    let id = member
        .endpoint
        .coordinate(
            space,
            C::BeginStep {
                workflow,
                request: first,
                generation: Generation(1),
                resume: false,
            },
        )
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    member
        .endpoint
        .authorize_tool(reference, "send".into(), Vec::new())
        .await
        .unwrap();
    clock.advance(rtk_sdk::CLAIM_LEASE.saturating_add(DurationMs::from_millis(1)));
    member.endpoint.apply_feeds(pki.feeds(2)).await.unwrap();
    runner
        .claim(&client, space, first, Generation(2))
        .await
        .unwrap();
    assert_eq!(
        member
            .endpoint
            .authorize_tool(reference, "send".into(), Vec::new())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::Fenced,
        "a replacement claim must explicitly resume the durable step"
    );
    let id = member
        .endpoint
        .coordinate(
            space,
            C::BeginStep {
                workflow,
                request: first,
                generation: Generation(2),
                resume: true,
            },
        )
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    member
        .endpoint
        .authorize_tool(reference, "send".into(), Vec::new())
        .await
        .unwrap();
    assert_eq!(
        member
            .endpoint
            .coordinate(
                space,
                C::FinishStep {
                    workflow,
                    request: first,
                    generation: Generation(2),
                    outcome: None
                }
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::DependencyMissing
    );
    let id = member
        .endpoint
        .send_result(
            space,
            thread,
            first,
            rtk_proto::ResultStatus::Completed,
            vec![],
        )
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    let id = member
        .endpoint
        .coordinate(
            space,
            C::FinishStep {
                workflow,
                request: first,
                generation: Generation(2),
                outcome: None,
            },
        )
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    // Step two has never begun. Reclaim its expired lease so that only
    // revocation, not fencing or a missing dependency, prevents execution.
    runner
        .claim(&client, space, second, Generation(2))
        .await
        .unwrap();
    member
        .endpoint
        .revoke_grant(space, capability)
        .await
        .unwrap();
    assert_eq!(
        member
            .endpoint
            .coordinate(
                space,
                C::BeginStep {
                    workflow,
                    request: second,
                    generation: Generation(2),
                    resume: false,
                }
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let already_claimed = submit(&member, &client, space, None).await;
    runner
        .claim(&client, space, already_claimed, Generation(1))
        .await
        .unwrap();
    assert_eq!(
        member
            .endpoint
            .coordinate(
                space,
                C::CreateWorkflow {
                    workflow: rtk_types::RequestId::from_bytes([92; 16]),
                    steps: vec![WorkflowStep {
                        request: already_claimed,
                        effect_class: rtk_types::EffectClass::E1,
                        compensation: None,
                        dependencies: Default::default(),
                    }],
                },
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied,
        "binding a graph cannot reset work that has already been claimed"
    );
    client.close().await;
    member.reopen(&pki).await;
    let CoordinationView::Workflow(state) =
        member.endpoint.coordination(space, workflow).await.unwrap()
    else {
        panic!("workflow")
    };
    assert!(state.ready(second));
    assert_eq!(
        state.state(first),
        Some(rtk_delivery::WorkflowStepState::Done)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dispatch_briefings_refresh_active_notices_after_restart_and_cancellation() {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let author = Member::enroll(&pki, 893, PrincipalKind::Human).await;
    let mut member = Member::enroll(&pki, 1893, PrincipalKind::Human).await;
    common::introduce(&author, &member).await;
    let source_client = BrokerClient::start(author.endpoint.clone(), broker.connector());
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    source_client.connected(WAIT).await.unwrap();
    client.connected(WAIT).await.unwrap();
    let space = common::direct_space(&pki, &author, &source_client, &member).await;
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let id = author
        .endpoint
        .post_notice(
            space,
            thread,
            "deployment freeze".into(),
            "space".into(),
            pki.now().saturating_add(DurationMs::from_mins(5)),
        )
        .await
        .unwrap();
    source_client.wait_accepted(id, WAIT).await.unwrap();
    let notice = author.endpoint.sent_ref(id).await.unwrap();
    let request = submit(&author, &source_client, space, None).await;
    common::eventually(&member.endpoint, || async {
        member
            .endpoint
            .request_snapshot(space, request)
            .await
            .unwrap()
            .is_some()
    })
    .await;
    let constraint = rtk_policy::Constraint::NoExternalEffects;
    let id = author
        .endpoint
        .add_request_constraints(space, request, [constraint.clone()].into())
        .await
        .unwrap();
    source_client.wait_accepted(id, WAIT).await.unwrap();
    common::eventually(&member.endpoint, || async {
        member
            .endpoint
            .inherited_constraints(space, request)
            .await
            .unwrap()
            .as_set()
            .contains(&constraint)
    })
    .await;
    let message = member
        .endpoint
        .request_trace_message(request)
        .await
        .unwrap();
    let briefing = member.endpoint.dispatch(message).await.unwrap();
    assert_eq!(briefing.active_notices.len(), 1);
    assert_eq!(briefing.active_notices[0].message, notice);
    assert_eq!(briefing.active_notices[0].text, "deployment freeze");
    assert!(
        briefing
            .inherited_constraints
            .as_set()
            .contains(&constraint)
    );
    client.close().await;
    member.reopen(&pki).await;
    let briefing = member.endpoint.dispatch(message).await.unwrap();
    assert_eq!(briefing.active_notices.len(), 1);
    assert_eq!(briefing.active_notices[0].message, notice);
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let id = author.endpoint.cancel_notice(notice, thread).await.unwrap();
    source_client.wait_accepted(id, WAIT).await.unwrap();
    common::eventually(&member.endpoint, || async {
        member.endpoint.notices(space).await.unwrap().is_empty()
    })
    .await;
    assert!(
        member
            .endpoint
            .dispatch(message)
            .await
            .unwrap()
            .active_notices
            .is_empty()
    );
    client.close().await;
    source_client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_declared_causal_dependency_is_checked_again_at_the_tool_boundary() {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 894, PrincipalKind::Human).await;
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
        )
        .await
        .unwrap();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let id = member
        .endpoint
        .send(Compose::new(
            space,
            thread,
            Payload::Text(TextPayload {
                text: "dependency".into(),
                supersedes: None,
            }),
        ))
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    let source = member.endpoint.sent_ref(id).await.unwrap();
    let request = submit(&member, &client, space, None).await;
    let executing = member
        .endpoint
        .request_trace_message(request)
        .await
        .unwrap();
    let unknown = rtk_types::MessageRef {
        space: rtk_types::SpaceId::from_bytes([173; 16]),
        ..source
    };
    assert_eq!(
        member
            .endpoint
            .wait_for(
                executing,
                vec![unknown],
                pki.now().saturating_add(DurationMs::from_mins(1))
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::DependencyMissing
    );
    assert!(
        member
            .endpoint
            .wait_for(
                executing,
                vec![source],
                pki.now().saturating_add(DurationMs::from_mins(1))
            )
            .await
            .unwrap()
    );
    member
        .endpoint
        .authorize_tool(executing, "send".into(), vec![])
        .await
        .unwrap();
    member.endpoint.burn_local(source).await.unwrap();
    assert_eq!(
        member
            .endpoint
            .authorize_tool(executing, "send".into(), vec![])
            .await
            .unwrap_err()
            .outcome(),
        Outcome::DependencyBurned
    );
    client.close().await;
}

struct AmbiguousWorkflowEffect;
impl rtk_sdk::ExternalSystem for AmbiguousWorkflowEffect {
    fn declaration(&self) -> rtk_sdk::ExternalDeclaration {
        rtk_sdk::ExternalDeclaration {
            durable_external_keys: false,
            external_lookup: false,
            external_retention: DurationMs::ZERO,
            duplicate_tolerant: false,
        }
    }
    fn target(&self) -> &str {
        "https://workflow.invalid/effect"
    }
    async fn call(&self, _: &rtk_sdk::EffectPermit, _: &str, _: &[u8]) -> rtk_sdk::CallResult {
        rtk_sdk::CallResult::Ambiguous(rtk_sdk::ExternalResponse {
            status: None,
            body: vec![],
        })
    }
    async fn lookup(&self, _: &rtk_sdk::EffectPermit) -> rtk_sdk::LookupAnswer {
        rtk_sdk::LookupAnswer::Unknown
    }
}
async fn apply_coordination(
    member: &Member,
    client: &BrokerClient,
    space: rtk_types::SpaceId,
    command: rtk_delivery::CoordinationCommand,
) {
    let id = member.endpoint.coordinate(space, command).await.unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn uncertain_workflow_effects_hold_compensation_until_journaled_reconciliation() {
    use rtk_delivery::{
        CoordinationCommand as C, CoordinationView, WorkflowStep, WorkflowStepState,
    };
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    broker.serve_evidence();
    let member = Member::enroll(&pki, 895, PrincipalKind::Human).await;
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let capability = member
        .endpoint
        .grant_capability(
            space,
            member.endpoint.device_key(),
            [rtk_policy::Right::new(common::NOTIFY_E3).unwrap()].into(),
            DurationMs::from_mins(5),
        )
        .await
        .unwrap();
    let (id, request) = member
        .endpoint
        .request(RequestSpec {
            space,
            thread,
            op: common::NOTIFY_E3.into(),
            args: vec![],
            capability,
            deadline: pki.now().saturating_add(DurationMs::from_mins(5)),
            parent: None,
            audience: Audience::ThreadSubscribers,
            wake: WakeLevel::None,
            wake_targets: Default::default(),
        })
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    let next = submit(&member, &client, space, None).await;
    let undo = submit(&member, &client, space, None).await;
    let workflow = rtk_types::RequestId::from_bytes([95; 16]);
    assert_eq!(
        member
            .endpoint
            .coordinate(
                space,
                C::CreateWorkflow {
                    workflow,
                    steps: vec![WorkflowStep {
                        request,
                        effect_class: rtk_types::EffectClass::E3,
                        compensation: None,
                        dependencies: Default::default(),
                    }],
                }
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    apply_coordination(
        &member,
        &client,
        space,
        C::CreateWorkflow {
            workflow,
            steps: vec![
                WorkflowStep {
                    request,
                    effect_class: rtk_types::EffectClass::E3,
                    compensation: Some(undo),
                    dependencies: Default::default(),
                },
                WorkflowStep {
                    request: next,
                    effect_class: rtk_types::EffectClass::E1,
                    compensation: None,
                    dependencies: [request].into(),
                },
                WorkflowStep {
                    request: undo,
                    effect_class: rtk_types::EffectClass::E1,
                    compensation: None,
                    dependencies: [request].into(),
                },
            ],
        },
    )
    .await;
    let runner = rtk_sdk::EffectRunner::new(member.endpoint.clone());
    runner
        .claim(&client, space, request, Generation(1))
        .await
        .unwrap();
    apply_coordination(
        &member,
        &client,
        space,
        C::BeginStep {
            workflow,
            request,
            generation: Generation(1),
            resume: false,
        },
    )
    .await;
    let rtk_sdk::EffectOutcome::OutcomeUnknown { reason } = runner
        .run(&client, space, request, &AmbiguousWorkflowEffect)
        .await
        .unwrap()
    else {
        panic!("ambiguous external effect")
    };
    let unknown = Outcome::OutcomeUnknown { reason };
    let id = member
        .endpoint
        .send_result(
            space,
            thread,
            request,
            rtk_proto::ResultStatus::Failed(unknown.clone()),
            vec![],
        )
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    apply_coordination(
        &member,
        &client,
        space,
        C::FinishStep {
            workflow,
            request,
            generation: Generation(1),
            outcome: Some(unknown),
        },
    )
    .await;
    apply_coordination(
        &member,
        &client,
        space,
        C::CancelWorkflow { workflow, request },
    )
    .await;
    let CoordinationView::Workflow(graph) =
        member.endpoint.coordination(space, workflow).await.unwrap()
    else {
        panic!("workflow")
    };
    assert_eq!(
        graph.state(request),
        Some(WorkflowStepState::OutcomeUnknown)
    );
    assert!(!graph.ready(next));
    assert!(!graph.ready(undo));
    runner
        .reconcile(
            &client,
            space,
            request,
            rtk_proto::Resolution::ConfirmedDone,
            String::new(),
        )
        .await
        .unwrap();
    let CoordinationView::Workflow(graph) =
        member.endpoint.coordination(space, workflow).await.unwrap()
    else {
        panic!("workflow")
    };
    assert_eq!(graph.state(request), Some(WorkflowStepState::Cancelling));
    assert!(graph.ready(undo));
    for command in [
        rtk_delivery::SafetyCommand::AcknowledgeCancellation {
            request,
            generation: Generation(1),
        },
        rtk_delivery::SafetyCommand::Stopped {
            request,
            generation: Generation(1),
        },
    ] {
        let id = member
            .endpoint
            .safety_control(space, command)
            .await
            .unwrap();
        client.wait_accepted(id, WAIT).await.unwrap();
    }
    let Some(rtk_delivery::SafetyView::Cancellation(mut cancellation)) =
        member.endpoint.cancellation(space, request).await.unwrap()
    else {
        panic!("cancellation")
    };
    assert!(
        cancellation
            .force_close(Ok(()), pki.now())
            .unwrap()
            .unknown_attempts
            .is_empty(),
        "confirmed work is no longer an unknown attempt"
    );
    runner
        .claim(&client, space, undo, Generation(1))
        .await
        .unwrap();
    apply_coordination(
        &member,
        &client,
        space,
        C::BeginStep {
            workflow,
            request: undo,
            generation: Generation(1),
            resume: false,
        },
    )
    .await;
    let id = member
        .endpoint
        .send_result(
            space,
            thread,
            undo,
            rtk_proto::ResultStatus::Completed,
            vec![],
        )
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    apply_coordination(
        &member,
        &client,
        space,
        C::FinishStep {
            workflow,
            request: undo,
            generation: Generation(1),
            outcome: None,
        },
    )
    .await;
    apply_coordination(
        &member,
        &client,
        space,
        C::Compensated { workflow, request },
    )
    .await;
    let id = member
        .endpoint
        .safety_control(
            space,
            rtk_delivery::SafetyCommand::CleanedUp {
                request,
                generation: Generation(1),
            },
        )
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    let CoordinationView::Workflow(graph) =
        member.endpoint.coordination(space, workflow).await.unwrap()
    else {
        panic!("workflow")
    };
    assert_eq!(graph.state(request), Some(WorkflowStepState::Compensated));
    assert!(!graph.ready(next));
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_completed_result_cannot_finish_a_workflow_with_unresolved_e3_attempts() {
    use rtk_delivery::{
        CoordinationCommand as C, CoordinationView, WorkflowStep, WorkflowStepState,
    };
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let member = Member::enroll(&pki, 1895, PrincipalKind::Human).await;
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let capability = member
        .endpoint
        .grant_capability(
            space,
            member.endpoint.device_key(),
            [rtk_policy::Right::new(common::NOTIFY_E3).unwrap()].into(),
            DurationMs::from_mins(5),
        )
        .await
        .unwrap();
    let (id, request) = member
        .endpoint
        .request(RequestSpec {
            space,
            thread,
            op: common::NOTIFY_E3.into(),
            args: vec![],
            capability,
            deadline: pki.now().saturating_add(DurationMs::from_mins(5)),
            parent: None,
            audience: Audience::ThreadSubscribers,
            wake: WakeLevel::None,
            wake_targets: Default::default(),
        })
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    let next = submit(&member, &client, space, None).await;
    let undo = submit(&member, &client, space, None).await;
    let workflow = rtk_types::RequestId::from_bytes([95; 16]);
    apply_coordination(
        &member,
        &client,
        space,
        C::CreateWorkflow {
            workflow,
            steps: vec![
                WorkflowStep {
                    request,
                    effect_class: rtk_types::EffectClass::E3,
                    compensation: Some(undo),
                    dependencies: Default::default(),
                },
                WorkflowStep {
                    request: next,
                    effect_class: rtk_types::EffectClass::E1,
                    compensation: None,
                    dependencies: [request].into(),
                },
                WorkflowStep {
                    request: undo,
                    effect_class: rtk_types::EffectClass::E1,
                    compensation: None,
                    dependencies: [request].into(),
                },
            ],
        },
    )
    .await;
    let runner = rtk_sdk::EffectRunner::new(member.endpoint.clone());
    runner
        .claim(&client, space, request, Generation(1))
        .await
        .unwrap();
    apply_coordination(
        &member,
        &client,
        space,
        C::BeginStep {
            workflow,
            request,
            generation: Generation(1),
            resume: false,
        },
    )
    .await;

    assert!(matches!(
        runner
            .run(&client, space, request, &AmbiguousWorkflowEffect)
            .await
            .unwrap(),
        rtk_sdk::EffectOutcome::OutcomeUnknown { .. }
    ));
    let id = member
        .endpoint
        .send_result(
            space,
            thread,
            request,
            rtk_proto::ResultStatus::Completed,
            vec![],
        )
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    assert_eq!(
        member
            .endpoint
            .coordinate(
                space,
                C::FinishStep {
                    workflow,
                    request,
                    generation: Generation(1),
                    outcome: None
                }
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::OutcomeUnknown { reason: None }
    );
    let CoordinationView::Workflow(graph) =
        member.endpoint.coordination(space, workflow).await.unwrap()
    else {
        panic!("workflow");
    };
    assert_eq!(graph.state(request), Some(WorkflowStepState::Executing));
    assert_eq!(graph.state(next), Some(WorkflowStepState::Pending));
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silent_cleanup_is_reported_at_its_deadline_even_after_restart() {
    use rtk_delivery::{CancellationState, CleanupStep, SafetyCommand, SafetyView};
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(rtk_env::Clock::now(
        &rtk_env::SystemClock,
    )));
    let pki = common::Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    let mut member = Member::enroll(&pki, 896, PrincipalKind::Human).await;
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
        )
        .await
        .unwrap();
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let request = submit(&member, &client, space, None).await;
    let step = rtk_types::RequestId::from_bytes([57; 16]);
    let delay = DurationMs::from_secs(30);
    let id = member
        .endpoint
        .safety_control(
            space,
            SafetyCommand::Cancel {
                request,
                cleanup: vec![CleanupStep {
                    request: step,
                    deadline: pki.now().saturating_add(delay),
                    completed_at: None,
                }],
                reason: "end work".into(),
            },
        )
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    client.close().await;
    member.reopen(&pki).await;
    let read = async || {
        let Some(SafetyView::Cancellation(view)) =
            member.endpoint.cancellation(space, request).await.unwrap()
        else {
            panic!("expected a cancellation")
        };
        assert_eq!(view.state(), CancellationState::Stopped);
        serde_json::to_value(view).unwrap()
    };
    assert!(read().await.get("overdue_cleanup").is_none());
    assert_eq!(member.endpoint.settle_due_cleanup().await.unwrap(), 0);
    clock.advance(delay);
    assert_eq!(member.endpoint.settle_due_cleanup().await.unwrap(), 1);
    assert_eq!(member.endpoint.settle_due_cleanup().await.unwrap(), 0);
    assert_eq!(read().await["overdue_cleanup"], serde_json::json!([step]));
}

#[tokio::test]
async fn unanswered_submission_keeps_its_original_deadline_across_restart() {
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(rtk_env::Clock::now(
        &rtk_env::SystemClock,
    )));
    let pki = common::Pki::new(clock.clone());
    let mut member = Member::enroll(&pki, 896, PrincipalKind::Human).await;
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
        )
        .await
        .unwrap();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let capability = member
        .endpoint
        .request_capability(space, "send".into(), DurationMs::from_mins(30))
        .await
        .unwrap();
    let (_, request) = member
        .endpoint
        .request(RequestSpec {
            space,
            thread,
            op: "send".into(),
            args: Vec::new(),
            capability,
            deadline: member
                .endpoint
                .now()
                .saturating_add(DurationMs::from_secs(60)),
            parent: None,
            audience: Audience::ThreadSubscribers,
            wake: WakeLevel::None,
            wake_targets: Default::default(),
        })
        .await
        .unwrap();
    let status = member
        .endpoint
        .request_snapshot(space, request)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status.outcome, Some(Outcome::DurablyQueued));
    member.reopen(&pki).await;
    clock.advance(DurationMs::from_secs(60));
    let status = member
        .endpoint
        .request_snapshot(space, request)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status.outcome, Some(Outcome::TimedOut));
    assert!(!status.accepted);
    assert!(status.result.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn target_restrictions_use_the_signed_request_audience_at_the_tool_gate() {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let author = Member::enroll(&pki, 893, PrincipalKind::Human).await;
    let member = Member::enroll(&pki, 1893, PrincipalKind::Human).await;
    common::introduce(&author, &member).await;
    let source_client = BrokerClient::start(author.endpoint.clone(), broker.connector());
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    source_client.connected(WAIT).await.unwrap();
    client.connected(WAIT).await.unwrap();
    let space = common::direct_space(&pki, &author, &source_client, &member).await;
    let thread = author.endpoint.space_info(space).await.unwrap().main_thread;
    let capability = author
        .endpoint
        .request_capability(space, "send".into(), DurationMs::from_mins(30))
        .await
        .unwrap();
    let (id, request) = author
        .endpoint
        .request(RequestSpec {
            space,
            thread,
            op: "send".into(),
            args: Vec::new(),
            capability,
            deadline: author
                .endpoint
                .now()
                .saturating_add(DurationMs::from_hours(1)),
            parent: None,
            audience: Audience::Principals([member.principal].into()),
            wake: WakeLevel::None,
            wake_targets: Default::default(),
        })
        .await
        .unwrap();
    source_client.wait_accepted(id, WAIT).await.unwrap();
    for target in [member.principal, author.principal] {
        let constraint = rtk_policy::Constraint::Target(target);
        let id = author
            .endpoint
            .add_request_constraints(space, request, [constraint.clone()].into())
            .await
            .unwrap();
        source_client.wait_accepted(id, WAIT).await.unwrap();
        common::eventually(&member.endpoint, || async {
            member
                .endpoint
                .inherited_constraints(space, request)
                .await
                .is_ok_and(|c| c.as_set().contains(&constraint))
        })
        .await;
        let message = member
            .endpoint
            .request_trace_message(request)
            .await
            .unwrap();
        let decision = member
            .endpoint
            .authorize_tool(message, "send".into(), Vec::new())
            .await;
        if target == member.principal {
            decision.unwrap();
        } else {
            assert_eq!(decision.unwrap_err().outcome(), Outcome::PolicyDenied);
        }
    }
    client.close().await;
    source_client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_recipient_checks_the_sequenced_request_hop_limit() {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let author = Member::enroll(&pki, 893, PrincipalKind::Human).await;
    let member = Member::enroll(&pki, 1893, PrincipalKind::Human).await;
    common::introduce(&author, &member).await;
    let source_client = BrokerClient::start(author.endpoint.clone(), broker.connector());
    let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
    source_client.connected(WAIT).await.unwrap();
    client.connected(WAIT).await.unwrap();
    let space = common::direct_space(&pki, &author, &source_client, &member).await;
    let root = submit(&author, &source_client, space, None).await;
    let child = submit(&author, &source_client, space, Some(root)).await;
    common::eventually(&member.endpoint, || async {
        member
            .endpoint
            .request_snapshot(space, child)
            .await
            .unwrap()
            .is_some()
    })
    .await;
    client.close().await;
    let cursor = member.endpoint.space_info(space).await.unwrap().cursor;
    let grandchild = submit(&author, &source_client, space, Some(child)).await;
    let mut rejected = false;
    for mut delivery in broker.log(space).await {
        if delivery.annotation.statement.seq <= cursor {
            continue;
        }
        let target = delivery.header.statement.request_id == grandchild;
        if target {
            delivery.annotation.statement.request_hop_limit = Some(1);
            delivery.annotation = broker.signs(delivery.annotation.statement);
        }
        let reports = member.endpoint.process_delivery(delivery).await.unwrap();
        if target {
            assert_eq!(
                reports[0].denial.as_ref().unwrap().outcome,
                Outcome::PolicyDenied
            );
            rejected = true;
            break;
        }
    }
    assert!(rejected);
    source_client.close().await;
}

#[tokio::test]
async fn only_the_named_agent_can_publish_a_summary() {
    for kind in [PrincipalKind::Human, PrincipalKind::Agent] {
        let pki = system_pki();
        let broker = pki.sqlite_broker();
        let member = Member::enroll(&pki, 1961, kind).await;
        let endpoint = &member.endpoint;
        let space = endpoint
            .create_space(
                pki.template(rtk_policy::SpaceTemplate::Team),
                SpaceKind::Group,
            )
            .await
            .unwrap();
        let thread = endpoint.space_info(space).await.unwrap().main_thread;
        let client = BrokerClient::start(endpoint.clone(), broker.connector());
        client.connected(WAIT).await.unwrap();
        let sent = endpoint
            .send_text(space, thread, "plan".into())
            .await
            .unwrap();
        client.wait_accepted(sent, WAIT).await.unwrap();
        let source = endpoint.sent_ref(sent).await.unwrap();
        let consent = endpoint
            .publish_derivative_consent(space, rtk_proto::DerivativeValue::WithinSpace)
            .await
            .unwrap();
        client.wait_accepted(consent, WAIT).await.unwrap();
        let draft = || endpoint.summarize(space, thread, vec![source], "plan".into());
        assert_eq!(draft().await.unwrap_err().outcome(), Outcome::PolicyDenied);
        common::declare_summarizer(&member, &client, space, &member).await;
        if kind == PrincipalKind::Human {
            assert_eq!(draft().await.unwrap_err().outcome(), Outcome::PolicyDenied);
        } else {
            let id = draft().await.unwrap();
            client.wait_accepted(id, WAIT).await.unwrap();
            let accepted = endpoint.sent_ref(id).await.unwrap();
            assert!(
                endpoint
                    .body(accepted)
                    .await
                    .unwrap()
                    .lineage
                    .derived_from
                    .contains(&source)
            );
        }
        client.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_admins_can_send_safety_notices() {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let owner = Member::enroll(&pki, 1962, PrincipalKind::Human).await;
    let peer = Member::enroll(&pki, 1963, PrincipalKind::Agent).await;
    common::introduce(&owner, &peer).await;
    let a = BrokerClient::start(owner.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(peer.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = owner
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    common::join(&pki, &owner, &a, &peer, space).await;
    let thread = owner.endpoint.space_info(space).await.unwrap().main_thread;
    let payload: rtk_proto::NoticePayload = serde_json::from_value(serde_json::json!({
        "text": "stop deployment", "safety": true, "scope": "space",
        "expiry": pki.now().saturating_add(DurationMs::from_hours(1)), "supersedes": null
    }))
    .unwrap();
    let compose = || Compose::new(space, thread, Payload::Notice(payload.clone()));
    assert_eq!(
        peer.endpoint.send(compose()).await.unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    let id = owner.endpoint.send(compose()).await.unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    common::eventually(&peer.endpoint, || async {
        peer.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    let notices = peer.endpoint.briefing_notices().await.unwrap();
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0].1.text, "stop deployment");
    let body = peer.endpoint.body(notices[0].1.message).await.unwrap();
    let Payload::Notice(received) = body.payload else {
        panic!("notice")
    };
    assert_eq!(serde_json::to_value(received).unwrap()["safety"], true);
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn joining_brings_only_live_notices_and_briefings_follow_scope() {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let owner = Member::enroll(&pki, 1964, PrincipalKind::Human).await;
    let peer = Member::enroll(&pki, 1965, PrincipalKind::Human).await;
    common::introduce(&owner, &peer).await;
    let a = BrokerClient::start(owner.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(peer.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = owner
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    let thread = owner.endpoint.space_info(space).await.unwrap().main_thread;
    let expiry = pki.now().saturating_add(DurationMs::from_hours(1));
    let post = async |text: &str, scope: &str| {
        let id = owner
            .endpoint
            .post_notice(space, thread, text.into(), scope.into(), expiry)
            .await
            .unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        owner.endpoint.sent_ref(id).await.unwrap()
    };
    let old = post("old", "space").await;
    let replacement = owner
        .endpoint
        .post_notice_superseding(space, thread, "freeze".into(), "space".into(), expiry, old)
        .await
        .unwrap();
    a.wait_accepted(replacement, WAIT).await.unwrap();
    let current = owner.endpoint.sent_ref(replacement).await.unwrap();
    post("operators", "role:operator").await;
    post("personal", &format!("principal:{}", peer.principal)).await;
    common::join(&pki, &owner, &a, &peer, space).await;
    assert_eq!(peer.endpoint.notices(space).await.unwrap().len(), 3);
    assert!(peer.endpoint.body(old).await.is_err());
    let briefing = peer.endpoint.briefing_notices().await.unwrap();
    assert_eq!(
        briefing
            .iter()
            .map(|(_, item)| item.text.as_str())
            .collect::<Vec<_>>(),
        ["freeze", "personal"]
    );
    assert_eq!(briefing[0].1.message, current);
    let cancel = owner.endpoint.cancel_notice(current, thread).await.unwrap();
    let seq = a.wait_accepted(cancel, WAIT).await.unwrap();
    common::eventually(&peer.endpoint, || async {
        peer.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    let remaining = peer.endpoint.briefing_notices().await.unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].1.text, "personal");
    a.close().await;
    b.close().await;
}
