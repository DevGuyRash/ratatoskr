//! PRD §6.5–6.6 and §10.1 through the real daemon's authenticated local API.
#![cfg(unix)]
mod support;
use rtk_api::{dto::*, ops};
use rtk_delivery::{CoordinationCommand, CoordinationView, FloorAction, RevealPhase};
use rtk_types::{DurationMs, Generation, Outcome, RequestId, WakeLevel};
use support::{Daemon, completed};

/// Install the initial enrollment consent through the public endpoint before starting the
/// real process. The ordinary default-agent refusal is tested separately below.
async fn consenting_daemon() -> Daemon {
    let state = tempfile::tempdir().unwrap();
    let runtime = rtkd_core::endpoint::EndpointRuntime::open(state.path())
        .await
        .unwrap();
    let now = runtime.endpoint().now();
    let rules = [
        rtk_proto::ConsentAction::Dispatch,
        rtk_proto::ConsentAction::Derivatives,
    ]
    .into_iter()
    .map(|action| {
        rtk_proto::ConsentRule::new(
            rtk_proto::ConsentSubject::Anyone,
            action,
            rtk_proto::ConsentDecision::Allow,
            None,
            rtk_proto::ConsentScope::Global,
            Some(now.saturating_add(DurationMs::from_days(1))),
            false,
            None,
            None,
        )
        .unwrap()
    })
    .collect();
    runtime
        .endpoint()
        .configure_consent(
            Some(rtk_proto::ConsentManifest {
                principal: runtime.principal(),
                version: 1,
                base_version: None,
                rules,
                issued_at: now,
            }),
            Some(rtk_policy::AgentConsentPolicy {
                operation_allow_list: ["send".into()].into(),
                ..Default::default()
            }),
        )
        .await
        .unwrap();
    drop(runtime);
    Daemon::resume(state).await
}

async fn request(
    daemon: &Daemon,
    space: rtk_types::SpaceId,
    thread: rtk_types::ThreadId,
    tag: u8,
) -> RequestSubmitRequest {
    let input = submission(space, thread, tag);
    completed(daemon.call::<ops::RequestSubmit>(&input).await);
    input
}

fn submission(
    space: rtk_types::SpaceId,
    thread: rtk_types::ThreadId,
    tag: u8,
) -> RequestSubmitRequest {
    RequestSubmitRequest {
        independently_reproducible_evidence: false,
        space,
        thread,
        request: RequestId::from_bytes([tag; 16]),
        operation: "send".into(),
        args: serde_json::json!({"text":"work"}),
        capability_ref: None,
        parent_request: None,
        deadline: rtk_env::Clock::now(&rtk_env::SystemClock)
            .saturating_add(DurationMs::from_mins(10)),
        wake: WakeLevel::None,
        targets: vec![],
        idempotency_key: RequestId::from_bytes([tag.wrapping_add(1); 16]),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lifecycle_acceptance_and_dispute_are_durable_and_guarded() {
    let mut daemon = Daemon::start().await;
    let space = completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: None,
                display_name: None,
            })
            .await,
    )
    .solo
    .space;
    let thread = completed(
        daemon
            .call::<ops::ThreadList>(&PageRequest {
                space: Some(space),
                cursor: None,
                limit: 10,
            })
            .await,
    )
    .items[0]
        .thread;
    let input = request(&daemon, space, thread, 201).await;
    let reference = RequestRef {
        space,
        request: input.request,
    };
    let accept = AcceptRequest {
        space,
        request: input.request,
        evidence: vec![EvidenceRef::ArtifactHash([8; 32])],
    };
    outcome(
        daemon.call::<ops::Accept>(&accept).await,
        Outcome::PolicyDenied,
    );
    completed(
        daemon
            .call::<ops::Claim>(&ClaimRequest {
                space,
                request: input.request,
                generation: Some(Generation(1)),
                lease: rtk_sdk::CLAIM_LEASE,
            })
            .await,
    );
    let closed = completed(
        daemon
            .call::<ops::Result>(&ResultRequest {
                reply_to: None,
                space,
                generation: Generation(1),
                result: ResultInput {
                    request: input.request,
                    status: rtk_proto::ResultStatus::Completed,
                    output: serde_json::json!({}),
                },
            })
            .await,
    );
    assert_eq!(closed.state, RequestStateView::OperationallyClosed);
    outcome(
        daemon
            .call::<ops::Accept>(&AcceptRequest {
                evidence: vec![],
                ..accept.clone()
            })
            .await,
        Outcome::PolicyDenied,
    );
    let accepted = completed(daemon.call::<ops::Accept>(&accept).await);
    assert_eq!(accepted.state, RequestStateView::Accepted);
    assert!(accepted.accepted);
    daemon.restart().await;
    completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: None,
                display_name: None,
            })
            .await,
    );
    assert_eq!(
        completed(daemon.call::<ops::RequestGet>(&reference).await)
            .status
            .state,
        RequestStateView::Accepted
    );
    let dispute = DisputeRequest {
        space,
        request: input.request,
        reason: "artifact differs from requested result".into(),
        evidence: vec![],
    };
    assert_eq!(
        completed(daemon.call::<ops::RequestDispute>(&dispute).await).state,
        RequestStateView::Disputed
    );
    assert_eq!(
        completed(daemon.call::<ops::RequestResolve>(&dispute).await).state,
        RequestStateView::DisputeClosed
    );
    outcome(
        daemon.call::<ops::Accept>(&accept).await,
        Outcome::PolicyDenied,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_reveal_and_floor_use_durable_machine_state() {
    let mut daemon = Daemon::start().await;
    let up = completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: None,
                display_name: None,
            })
            .await,
    );
    let space = up.solo.space;
    let thread = completed(
        daemon
            .call::<ops::ThreadList>(&PageRequest {
                space: Some(space),
                cursor: None,
                limit: 10,
            })
            .await,
    )
    .items[0]
        .thread;
    let principal = daemon_public_principal(&daemon);
    let now = rtk_env::Clock::now(&rtk_env::SystemClock);
    let round = RequestId::from_bytes([211; 16]);
    for command in [
        CoordinationCommand::CreateRound {
            round,
            participants: [principal].into(),
            commit_deadline: now.saturating_add(DurationMs::from_mins(1)),
            reveal_deadline: now.saturating_add(DurationMs::from_mins(2)),
        },
        CoordinationCommand::Commit {
            round,
            digest: rtk_delivery::commit(b"answer", &[7; 32]),
        },
    ] {
        completed(
            daemon
                .call::<ops::CoordinationApply>(&CoordinationRequest {
                    space,
                    command: Rce::new(&command).unwrap(),
                })
                .await,
        );
    }
    outcome(
        daemon
            .call::<ops::CoordinationApply>(&CoordinationRequest {
                space,
                command: Rce::new(&CoordinationCommand::Reveal {
                    round,
                    answer: b"wrong".to_vec(),
                    nonce: [7; 32],
                })
                .unwrap(),
            })
            .await,
        Outcome::Malformed,
    );
    completed(
        daemon
            .call::<ops::CoordinationApply>(&CoordinationRequest {
                space,
                command: Rce::new(&CoordinationCommand::Reveal {
                    round,
                    answer: b"answer".to_vec(),
                    nonce: [7; 32],
                })
                .unwrap(),
            })
            .await,
    );
    daemon.restart().await;
    completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: None,
                display_name: None,
            })
            .await,
    );
    let view: CoordinationView = completed(
        daemon
            .call::<ops::CoordinationGet>(&CoordinationGetRequest { space, id: round })
            .await,
    )
    .decode()
    .unwrap();
    let CoordinationView::Round { round, .. } = view else {
        panic!("round")
    };
    assert_eq!(round.phase(), RevealPhase::Revealing);
    assert_eq!(
        round.commitments()[&principal].opening.as_deref(),
        Some(b"answer".as_slice())
    );
    completed(
        daemon
            .call::<ops::Floor>(&FloorRequest {
                space,
                action: Rce::new(&FloorAction::Enable).unwrap(),
            })
            .await,
    );
    // A non-holder cannot send, even though its ordinary role still holds `send`.
    let mut input = RequestSubmitRequest {
        independently_reproducible_evidence: false,
        space,
        thread,
        request: RequestId::from_bytes([212; 16]),
        operation: "send".into(),
        args: serde_json::json!({}),
        capability_ref: None,
        parent_request: None,
        deadline: now.saturating_add(DurationMs::from_mins(5)),
        wake: WakeLevel::None,
        targets: vec![],
        idempotency_key: RequestId::from_bytes([213; 16]),
    };
    outcome(
        daemon.call::<ops::RequestSubmit>(&input).await,
        Outcome::PolicyDenied,
    );
    for action in [
        FloorAction::Request,
        FloorAction::Grant {
            holder: principal,
            deadline: now.saturating_add(DurationMs::from_mins(4)),
        },
    ] {
        completed(
            daemon
                .call::<ops::Floor>(&FloorRequest {
                    space,
                    action: Rce::new(&action).unwrap(),
                })
                .await,
        );
    }
    input.idempotency_key = RequestId::from_bytes([214; 16]);
    input.request = RequestId::from_bytes([215; 16]);
    completed(daemon.call::<ops::RequestSubmit>(&input).await);
    completed(
        daemon
            .call::<ops::Floor>(&FloorRequest {
                space,
                action: Rce::new(&FloorAction::Yield).unwrap(),
            })
            .await,
    );
    input.idempotency_key = RequestId::from_bytes([216; 16]);
    input.request = RequestId::from_bytes([217; 16]);
    outcome(
        daemon.call::<ops::RequestSubmit>(&input).await,
        Outcome::PolicyDenied,
    );
}
fn daemon_public_principal(daemon: &Daemon) -> rtk_types::PrincipalId {
    let bootstrap: rtkd_core::endpoint::PublicBootstrap = rtk_codec::from_slice(
        &std::fs::read(daemon.state.path().join("endpoint-bootstrap.rce")).unwrap(),
    )
    .unwrap();
    bootstrap.identity.credential.statement.principal_id
}

fn outcome<T: std::fmt::Debug>(response: Response<T>, expected: Outcome) {
    let Reply::Reported { outcome, .. } = response.reply else {
        panic!("expected {expected}: {response:?}");
    };
    assert_eq!(outcome, expected);
}

async fn safety(daemon: &Daemon, space: rtk_types::SpaceId, command: rtk_delivery::SafetyCommand) {
    completed(
        daemon
            .call::<ops::SafetyApply>(&SafetyRequest {
                space,
                command: Rce::new(&command).unwrap(),
            })
            .await,
    );
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancellation_reports_are_fenced_and_force_close_retains_undone_cleanup() {
    use rtk_delivery::{CancellationState, CleanupStep, SafetyCommand, SafetyView};
    let mut daemon = Daemon::start().await;
    let space = completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: None,
                display_name: None,
            })
            .await,
    )
    .solo
    .space;
    let thread = completed(
        daemon
            .call::<ops::ThreadList>(&PageRequest {
                space: Some(space),
                cursor: None,
                limit: 10,
            })
            .await,
    )
    .items[0]
        .thread;
    let submitted = request(&daemon, space, thread, 221).await;
    let reference = RequestRef {
        space,
        request: submitted.request,
    };
    completed(
        daemon
            .call::<ops::Claim>(&ClaimRequest {
                space,
                request: submitted.request,
                generation: Some(Generation(1)),
                lease: rtk_sdk::CLAIM_LEASE,
            })
            .await,
    );
    let cleanup = RequestId::from_bytes([223; 16]);
    safety(
        &daemon,
        space,
        SafetyCommand::Cancel {
            request: submitted.request,
            cleanup: vec![CleanupStep {
                request: cleanup,
                deadline: submitted.deadline,
                completed_at: None,
            }],
            reason: "stop work".into(),
        },
    )
    .await;
    let current: SafetyView = completed(
        daemon
            .call::<ops::SafetyGet>(&SafetyGetRequest {
                space,
                request: Some(submitted.request),
                interrupt: None,
            })
            .await,
    )
    .decode()
    .unwrap();
    let SafetyView::Cancellation(current) = current else {
        panic!("cancellation")
    };
    assert_eq!(current.state(), CancellationState::Requested);
    outcome(
        daemon
            .call::<ops::SafetyApply>(&SafetyRequest {
                space,
                command: Rce::new(&SafetyCommand::AcknowledgeCancellation {
                    request: submitted.request,
                    generation: Generation(2),
                })
                .unwrap(),
            })
            .await,
        Outcome::Fenced,
    );
    for command in [
        SafetyCommand::AcknowledgeCancellation {
            request: submitted.request,
            generation: Generation(1),
        },
        SafetyCommand::Stopped {
            request: submitted.request,
            generation: Generation(1),
        },
    ] {
        safety(&daemon, space, command).await;
    }
    outcome(
        daemon
            .call::<ops::SafetyApply>(&SafetyRequest {
                space,
                command: Rce::new(&SafetyCommand::CleanedUp {
                    request: submitted.request,
                    generation: Generation(1),
                })
                .unwrap(),
            })
            .await,
        Outcome::PolicyDenied,
    );
    let report: rtk_delivery::ForceCloseRecord =
        completed(daemon.call::<ops::RequestForceClose>(&reference).await)
            .decode()
            .unwrap();
    assert_eq!(report.outstanding_cleanup, vec![cleanup]);
    daemon.restart().await;
    completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: None,
                display_name: None,
            })
            .await,
    );
    assert_eq!(
        completed(daemon.call::<ops::RequestForceCloseGet>(&reference).await)
            .decode()
            .unwrap(),
        report
    );
    assert_eq!(
        completed(daemon.call::<ops::RequestGet>(&reference).await)
            .status
            .state,
        RequestStateView::OperationallyClosed
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handling_reports_require_the_claim_generation_through_the_local_api() {
    let mut daemon = consenting_daemon().await;
    let space = completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: None,
                display_name: None,
            })
            .await,
    )
    .solo
    .space;
    let thread = completed(
        daemon
            .call::<ops::ThreadList>(&PageRequest {
                space: Some(space),
                cursor: None,
                limit: 10,
            })
            .await,
    )
    .items[0]
        .thread;
    let submitted = request(&daemon, space, thread, 231).await;
    let reference = RequestRef {
        space,
        request: submitted.request,
    };
    completed(
        daemon
            .call::<ops::Claim>(&ClaimRequest {
                space,
                request: submitted.request,
                generation: Some(Generation(1)),
                lease: rtk_sdk::CLAIM_LEASE,
            })
            .await,
    );
    outcome(
        daemon.call::<ops::HandlingBegin>(&reference).await,
        Outcome::DurablyQueued,
    );
    outcome(
        daemon
            .call::<ops::HandlingReport>(&HandlingReportRequest {
                space,
                request: submitted.request,
                generation: Generation(2),
                failure: None,
            })
            .await,
        Outcome::Fenced,
    );
    let row: rtk_delivery::DeliveryEntry = completed(
        daemon
            .call::<ops::HandlingReport>(&HandlingReportRequest {
                space,
                request: submitted.request,
                generation: Generation(1),
                failure: None,
            })
            .await,
    )
    .decode()
    .unwrap();
    assert_eq!(row.state(), rtk_delivery::DeliveryState::Handled);
    daemon.restart().await;
    let reopened = daemon
        .call::<ops::Up>(&UpRequest {
            broker: None,
            display_name: None,
        })
        .await;
    completed(reopened);
    let retained: rtk_delivery::DeliveryEntry =
        completed(daemon.call::<ops::HandlingGet>(&reference).await)
            .decode()
            .unwrap();
    assert_eq!(retained, row);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn summaries_are_readable_and_searchable_with_author_consent_and_burn_with_their_source() {
    let mut daemon = consenting_daemon().await;
    let space = completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: None,
                display_name: None,
            })
            .await,
    )
    .solo
    .space;
    assert!(matches!(
        daemon
            .call::<ops::MessageSend>(&MessageSendRequest {
                space,
                thread: None,
                text: "squirrelrawsource".into(),
                idempotency_key: RequestId::from_bytes([241; 16]),
                reply_to: None,
                automatic: None,
                quote: None,
                mentions: vec![],
                role_mentions: Vec::new(),
                refs: vec![],
                attachments: vec![],
                wake: WakeLevel::None,
                wake_targets: vec![],
                retention: None,
                burn: None,
                derivative_policy: None,
            })
            .await
            .reply,
        Reply::Completed { .. }
            | Reply::Reported {
                outcome: rtk_types::Outcome::DurablyQueued,
                ..
            }
    ));
    let source = tokio::time::timeout(support::WAIT, async {
        loop {
            let found = completed(
                daemon
                    .call::<ops::MessageSearch>(&SearchRequest {
                        space: Some(space),
                        query: "squirrelrawsource".into(),
                        page: PageRequest {
                            space: Some(space),
                            cursor: None,
                            limit: 10,
                        },
                    })
                    .await,
            );
            if let Some(source) = found.items.into_iter().next() {
                break source;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the queued source reaches the searchable local history");
    let thread = source.thread;
    let source = source.message;
    let input = SummaryRequest {
        space,
        thread,
        sources: vec![source],
        text: "squirrelbrief preserves its sources".into(),
    };
    outcome(
        daemon.call::<ops::Summarize>(&input).await,
        Outcome::PolicyStaleSyncRequired,
    );
    completed(
        daemon
            .call::<ops::DerivativeConsentPublish>(&DerivativeConsentRequest {
                space,
                value: rtk_proto::DerivativeValue::WithinSpace,
            })
            .await,
    );
    let committed = completed(daemon.call::<ops::Summarize>(&input).await);
    let found = completed(
        daemon
            .call::<ops::MessageSearch>(&SearchRequest {
                space: Some(space),
                query: "squirrelbrief".into(),
                page: PageRequest {
                    space: Some(space),
                    cursor: None,
                    limit: 10,
                },
            })
            .await,
    );
    assert_eq!(found.items.len(), 1);
    let summary = found.items[0].message;
    assert_eq!(summary.seq, committed.seq);
    assert_eq!(found.items[0].text.as_deref(), Some(input.text.as_str()));
    let lineage: rtk_proto::MessageLineage = completed(
        daemon
            .call::<ops::MessageLineage>(&MessageRequest { message: summary })
            .await,
    )
    .decode()
    .unwrap();
    assert!(lineage.derived_from.contains(&source));
    daemon.restart().await;
    completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: None,
                display_name: None,
            })
            .await,
    );
    let retained = completed(
        daemon
            .call::<ops::MessageRead>(&MessageRequest { message: summary })
            .await,
    );
    assert_eq!(retained.text.as_deref(), Some(input.text.as_str()));
    completed(
        daemon
            .call::<ops::DerivativeConsentPublish>(&DerivativeConsentRequest {
                space,
                value: rtk_proto::DerivativeValue::Deny,
            })
            .await,
    );
    outcome(
        daemon.call::<ops::Summarize>(&input).await,
        Outcome::DeclinedByRecipientPolicy,
    );
    outcome(
        daemon
            .call::<ops::DerivativeConsentPublish>(&DerivativeConsentRequest {
                space,
                value: rtk_proto::DerivativeValue::WithinSpace,
            })
            .await,
        Outcome::PolicyDenied,
    );
    outcome(
        daemon.call::<ops::Summarize>(&input).await,
        Outcome::DeclinedByRecipientPolicy,
    );
    completed(
        daemon
            .call::<ops::Burn>(&BurnRequest {
                message: source,
                preserve_for_report: None,
            })
            .await,
    );
    tokio::time::timeout(support::WAIT, async {
        loop {
            let response = daemon
                .call::<ops::MessageRead>(&MessageRequest { message: summary })
                .await;
            if matches!(
                response.reply,
                Reply::Reported {
                    outcome: Outcome::TargetBurned,
                    ..
                }
            ) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the source burn invalidates the retained summary");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owner_confirmation_survives_restart_and_only_releases_concurrency() {
    use rtk_delivery::{
        BudgetCommand as C, BudgetId, BudgetMode, BudgetView, CostInput, CredentialControl,
        PriceTable,
    };
    async fn apply(daemon: &Daemon, command: C) -> BudgetView {
        completed(
            daemon
                .call::<ops::BudgetApply>(&BudgetRequest {
                    command: Rce::new(&command).unwrap(),
                })
                .await,
        )
        .decode()
        .unwrap()
    }
    let mut daemon = Daemon::start_person().await;
    let up = UpRequest {
        broker: None,
        display_name: None,
    };
    let space = completed(daemon.call::<ops::Up>(&up).await).solo.space;
    let thread = completed(
        daemon
            .call::<ops::ThreadList>(&PageRequest {
                space: Some(space),
                cursor: None,
                limit: 10,
            })
            .await,
    )
    .items[0]
        .thread;
    let first = request(&daemon, space, thread, 211).await.request;
    let ledger = BudgetId([240; 16]);
    apply(
        &daemon,
        C::Create {
            ledger,
            mode: BudgetMode::Strict,
            control: CredentialControl::Controlled,
            ceiling: 30,
            concurrency: 1,
        },
    )
    .await;
    apply(
        &daemon,
        C::Prices {
            ledger,
            prices: PriceTable {
                version: Generation(1),
                input_price: 1,
                output_price: 2,
            },
        },
    )
    .await;
    let reserve = |request| C::Reserve {
        ledger,
        space,
        request,
        input: CostInput {
            max_input: Some(4),
            max_output: Some(3),
            provider_output_cap: true,
            tool_cost: Some(0),
        },
    };
    apply(&daemon, reserve(first)).await;
    apply(
        &daemon,
        C::Ambiguous {
            ledger,
            request: first,
        },
    )
    .await;
    let confirm = C::ConfirmGenerationEnded {
        ledger,
        request: first,
    };
    let receipt = apply(&daemon, confirm.clone())
        .await
        .generation_ended
        .unwrap();
    daemon.restart().await;
    completed(daemon.call::<ops::Up>(&up).await);
    let view = apply(&daemon, confirm).await;
    assert_eq!(view.generation_ended, Some(receipt));
    assert_eq!((view.settled, view.disputed, view.headroom), (10, 10, 20));
    let second = request(&daemon, space, thread, 213).await.request;
    let view = apply(&daemon, reserve(second)).await;
    assert_eq!(
        (view.reserved, view.settled, view.disputed, view.headroom),
        (10, 10, 10, 10)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_budget_slices_survive_restart_and_uncontrolled_spend_has_no_finite_bound() {
    use rtk_delivery::{BudgetCommand as C, BudgetId, BudgetMode, BudgetView, CredentialControl};
    let mut daemon = Daemon::start().await;
    completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: None,
                display_name: None,
            })
            .await,
    );
    let parent = BudgetId([231; 16]);
    let child = BudgetId([232; 16]);
    for command in [
        C::Create {
            ledger: parent,
            mode: BudgetMode::Strict,
            control: CredentialControl::Controlled,
            ceiling: 1000,
            concurrency: 2,
        },
        C::Delegate {
            parent,
            child,
            amount: 600,
            concurrency: 1,
        },
    ] {
        completed(
            daemon
                .call::<ops::BudgetApply>(&BudgetRequest {
                    command: Rce::new(&command).unwrap(),
                })
                .await,
        );
    }
    let parent_view: BudgetView = completed(
        daemon
            .call::<ops::BudgetGet>(&BudgetGetRequest {
                ledger: Rce::new(&parent).unwrap(),
            })
            .await,
    )
    .decode()
    .unwrap();
    assert_eq!(parent_view.headroom, 400);
    outcome(
        daemon
            .call::<ops::BudgetApply>(&BudgetRequest {
                command: Rce::new(&C::Rebalance {
                    parent,
                    child,
                    amount: 1001,
                })
                .unwrap(),
            })
            .await,
        Outcome::BudgetDenied,
    );
    daemon.restart().await;
    completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: None,
                display_name: None,
            })
            .await,
    );
    assert_eq!(
        completed(
            daemon
                .call::<ops::BudgetGet>(&BudgetGetRequest {
                    ledger: Rce::new(&parent).unwrap()
                })
                .await
        )
        .decode()
        .unwrap()
        .headroom,
        400
    );
    let advisory = BudgetId([233; 16]);
    for command in [
        C::Create {
            ledger: advisory,
            mode: BudgetMode::Advisory,
            control: CredentialControl::Uncontrolled,
            ceiling: 1,
            concurrency: 1,
        },
        C::SelfReport {
            report: rtk_types::RequestId::from_bytes([234; 16]),
            ledger: advisory,
            amount: 500,
        },
    ] {
        completed(
            daemon
                .call::<ops::BudgetApply>(&BudgetRequest {
                    command: Rce::new(&command).unwrap(),
                })
                .await,
        );
    }
    let view: BudgetView = completed(
        daemon
            .call::<ops::BudgetGet>(&BudgetGetRequest {
                ledger: Rce::new(&advisory).unwrap(),
            })
            .await,
    )
    .decode()
    .unwrap();
    assert!(view.advisory);
    assert_eq!(view.finite_overshoot_bound, None);
    assert_eq!(view.self_reported_unverified, 500);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_workflow_step_waits_for_the_one_before_it_across_a_restart() {
    use rtk_delivery::{WorkflowStep, WorkflowStepState};
    let mut daemon = Daemon::start().await;
    let solo = completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: None,
                display_name: None,
            })
            .await,
    )
    .solo;
    let thread = completed(
        daemon
            .call::<ops::ThreadList>(&PageRequest {
                space: Some(solo.space),
                cursor: None,
                limit: 10,
            })
            .await,
    )
    .items[0]
        .thread;
    let first = request(&daemon, solo.space, thread, 211).await.request;
    let second = request(&daemon, solo.space, thread, 213).await.request;
    let workflow = RequestId::from_bytes([215; 16]);
    let command = |command| CoordinationRequest {
        space: solo.space,
        command: Rce::new(&command).unwrap(),
    };
    completed(
        daemon
            .call::<ops::CoordinationApply>(&command(CoordinationCommand::CreateWorkflow {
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
            }))
            .await,
    );
    for request in [first, second] {
        completed(
            daemon
                .call::<ops::Claim>(&ClaimRequest {
                    space: solo.space,
                    request,
                    generation: Some(Generation(1)),
                    lease: rtk_sdk::CLAIM_LEASE,
                })
                .await,
        );
    }
    let begin = |request| {
        command(CoordinationCommand::BeginStep {
            workflow,
            request,
            generation: Generation(1),
            resume: false,
        })
    };
    outcome(
        daemon.call::<ops::CoordinationApply>(&begin(second)).await,
        Outcome::DependencyMissing,
    );
    // Its own request needs nobody's consent (§12.9), so nothing else holds the first step back.
    completed(daemon.call::<ops::CoordinationApply>(&begin(first)).await);
    daemon.restart().await;
    let state: CoordinationView = completed(
        daemon
            .call::<ops::CoordinationGet>(&CoordinationGetRequest {
                space: solo.space,
                id: workflow,
            })
            .await,
    )
    .decode()
    .unwrap();
    let CoordinationView::Workflow(state) = state else {
        panic!("workflow view")
    };
    assert_eq!(state.state(first), Some(WorkflowStepState::Executing));
    assert_eq!(state.state(second), Some(WorkflowStepState::Pending));
    assert!(!state.ready(second));
}

/// A real sequenced request in a solo space for the CLI transport cases (§5.1, §14.2).
async fn cli_request() -> (Daemon, RequestSubmitRequest) {
    support::binary("rtk-cli", "rtk").await;
    let daemon = Daemon::start().await;
    let space = completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: None,
                display_name: None,
            })
            .await,
    )
    .solo
    .space;
    let page = serde_json::json!({"space":space,"limit":10}).to_string();
    let (code, reply) = daemon.cli(&["thread", "list", "--args", &page], None).await;
    assert!(code.success(), "{reply}");
    let threads: Page<ThreadView> = completed(serde_json::from_value(reply).unwrap());
    let submitted = submission(space, threads.items[0].thread, 193);
    let body = serde_json::to_string(&submitted).unwrap();
    let (code, reply) = daemon
        .cli(&["request", "submit", "--args", &body], None)
        .await;
    assert!(code.success(), "{reply}");
    assert_eq!(reply["operation"], "request.submit");
    assert_eq!(
        reply["reply"]["result"]["request"],
        serde_json::json!(submitted.request)
    );
    (daemon, submitted)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_claims_expire_at_the_sequencers_deadline_and_cannot_be_revived() {
    use rtk_env::Clock;
    let (daemon, input) = cli_request().await;
    let mut args = ClaimRequest {
        space: input.space,
        request: input.request,
        generation: Some(Generation(1)),
        lease: DurationMs::from_secs(6),
    };
    let before = rtk_env::SystemClock.now();
    let (code, value) = daemon
        .cli(
            &["claim", "--args", &serde_json::to_string(&args).unwrap()],
            None,
        )
        .await;
    assert!(code.success(), "{value}");
    let held: ClaimResult = completed(serde_json::from_value(value).unwrap());
    assert!(held.expires >= before.saturating_add(args.lease));
    assert!(held.expires <= rtk_env::SystemClock.now().saturating_add(args.lease));
    args.lease = DurationMs::from_millis(1);
    let (code, value) = daemon
        .cli(
            &[
                "claim",
                "renew",
                "--args",
                &serde_json::to_string(&args).unwrap(),
            ],
            None,
        )
        .await;
    assert!(code.success(), "{value}");
    let renewed: ClaimResult = completed(serde_json::from_value(value).unwrap());
    assert_eq!(
        renewed.expires, held.expires,
        "a shorter renewal cannot shorten the live lease"
    );
    tokio::time::sleep(std::time::Duration::from_millis(
        held.expires
            .saturating_since(rtk_env::SystemClock.now())
            .as_millis()
            + 50,
    ))
    .await;
    outcome(daemon.call::<ops::ClaimRenew>(&args).await, Outcome::Fenced);
    args.generation = Some(Generation(2));
    args.lease = DurationMs::from_secs(30);
    let next = completed(daemon.call::<ops::Claim>(&args).await);
    assert_eq!(next.generation, Generation(2));
    let (code, value) = daemon
        .cli(
            &[
                "claim",
                "release",
                "--args",
                &serde_json::to_string(&args).unwrap(),
            ],
            None,
        )
        .await;
    assert!(code.success(), "{value}");
    assert_eq!(value["operation"], "claim.release");
}

fn scan_symbol(image: &std::path::Path) -> Vec<u8> {
    let scan = std::process::Command::new("zbarimg")
        .args(["--quiet", "--raw"])
        .arg(image)
        .output()
        .expect("QR integration test requires zbarimg (zbar-tools)");
    assert!(scan.status.success(), "{scan:?}");
    scan.stdout
}

/// Rasterize the first terminal symbol as portable graymap pixels for the same
/// independent reader that checks the printable export.
fn scan_terminal(output: &str, directory: &std::path::Path) {
    let rows: Vec<_> = output
        .lines()
        .skip(1)
        .map_while(|line| line.strip_prefix("\x1b[30;107m")?.strip_suffix("\x1b[0m"))
        .collect();
    assert!(!rows.is_empty(), "{output}");
    let width = rows[0].chars().count() * 6;
    let mut pixels = format!("P5\n{width} {}\n255\n", rows.len() * 12).into_bytes();
    for row in rows {
        for half in ['▀', '▄'] {
            let line: Vec<u8> = row
                .chars()
                .flat_map(|c| [if c == '█' || c == half { 0 } else { 255 }; 6])
                .collect();
            assert_eq!(line.len(), width);
            pixels.extend(line.repeat(6));
        }
    }
    let image = directory.join("terminal.pgm");
    std::fs::write(&image, pixels).unwrap();
    let scan = scan_symbol(&image);
    let payload = scan.trim_ascii_end().strip_prefix(b"RTK1:").unwrap();
    let part = data_encoding::BASE64URL_NOPAD.decode(payload).unwrap();
    assert_eq!(rtk_proto::QrPart::decode(&part).unwrap().index(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_bundle_export_and_import_preserve_files_and_replay_progress() {
    use std::os::unix::fs::PermissionsExt;
    let (mut daemon, input) = cli_request().await;
    let root = tempfile::tempdir().unwrap();
    let space = input.space.to_string();
    for qr in [false, true] {
        let dir = root.path().join(if qr { "qr" } else { "files" });
        let mut args = vec![
            "bundle",
            "export",
            "--space",
            &space,
            "--output-dir",
            dir.to_str().unwrap(),
        ];
        if qr {
            // Force the normal exporter to split a small history, without
            // printing hundreds of codes in this process test.
            request(&daemon, input.space, input.thread, 195).await;
            let current = completed(daemon.call::<ops::ConfigGet>(&Empty {}).await);
            let mut document: toml::Value = toml::from_str(&current.toml).unwrap();
            document["operational"]["bundle-max-items"] = toml::Value::Integer(1);
            completed(
                daemon
                    .call::<ops::ConfigSet>(&ConfigDocument {
                        toml: toml::to_string(&document).unwrap(),
                    })
                    .await,
            );
            daemon.restart().await;
            args.push("--qr");
        }
        let (code, result) = daemon.cli(&args, None).await;
        assert!(code.success(), "{result}");
        let transfers: Vec<CompletedTransfer> = completed(serde_json::from_value(result).unwrap());
        assert!(!transfers.is_empty());
        let mut paths: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|p| p.extension().is_some_and(|ext| ext == "rtk"))
            .collect();
        paths.sort();
        assert_eq!(paths.len(), transfers.len());
        let mut sequences = Vec::new();
        for (index, (path, t)) in paths.iter().zip(&transfers).enumerate() {
            let metadata = std::fs::metadata(path).unwrap();
            assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
            assert_eq!(metadata.len(), t.size);
            if qr {
                let part = rtk_proto::QrPart::decode(&std::fs::read(path).unwrap()).unwrap();
                if sequences.last() != Some(&part.sequence()) {
                    sequences.push(part.sequence());
                    assert_eq!(part.index(), 0);
                }
                assert_eq!(
                    path,
                    &dir.join(format!(
                        "sequence-{:06}-part-{:03}-of-{:03}.rtk",
                        sequences.len(),
                        part.index() + 1,
                        part.total()
                    ))
                );
            } else {
                assert_eq!(path, &dir.join(format!("{:06}.rtk", index + 1)));
            }
        }
        let original = std::fs::read(&paths[0]).unwrap();
        assert!(!original.windows(4).any(|w| w == b"work"));
        assert!(!daemon.cli(&args, None).await.0.success());
        assert_eq!(std::fs::read(&paths[0]).unwrap(), original);
        if qr {
            let (code, printed) = daemon
                .cli_human(&["bundle", "export", "--space", &space, "--qr"])
                .await;
            assert!(code.success(), "{printed}");
            assert!(sequences.len() >= 2, "the export must split");
            assert!(printed.starts_with("sequence-000001-part-001-of-"));
            assert!(
                printed
                    .lines()
                    .any(|line| line.starts_with("sequence-000002-part-001-of-"))
            );
            scan_terminal(&printed, root.path());
        }
        let paths = if qr {
            paths
                .into_iter()
                .map(|path| {
                    let svg = path.with_extension("svg");
                    assert_eq!(
                        std::fs::metadata(&svg).unwrap().permissions().mode() & 0o777,
                        0o600
                    );
                    let png = path.with_extension("png");
                    let converted = std::process::Command::new("rsvg-convert")
                        .arg("--output")
                        .arg(&png)
                        .arg(&svg)
                        .output()
                        .expect("QR integration test requires rsvg-convert (librsvg2-bin)");
                    assert!(converted.status.success(), "{converted:?}");
                    let scan = scan_symbol(&png);
                    let raw = std::fs::read(&path).unwrap();
                    let expected = format!("RTK1:{}", data_encoding::BASE64URL_NOPAD.encode(&raw));
                    assert_eq!(scan.trim_ascii_end(), expected.as_bytes());
                    let text = path.with_extension("txt");
                    std::fs::write(&text, scan).unwrap();
                    text
                })
                .collect::<Vec<_>>()
        } else {
            paths
        };
        // Expand one documented filename pattern per invocation.
        for number in 1..=sequences.len().max(1) {
            let prefix = format!("sequence-{number:06}-part-");
            let mut import = vec!["bundle", "import", "--file"];
            import.extend(
                paths
                    .iter()
                    .filter(|p| {
                        !qr || p
                            .file_name()
                            .unwrap()
                            .to_str()
                            .unwrap()
                            .starts_with(&prefix)
                    })
                    .map(|p| p.to_str().unwrap()),
            );
            assert!((1..=256).contains(&(import.len() - 3)));
            let (code, reply) = daemon.cli(&import, None).await;
            assert!(code.success(), "{reply}");
            let result: BundleResult = completed(serde_json::from_value(reply).unwrap());
            assert_eq!(result.rejected, 0, "{result:?}");
            assert!(
                result.accepted + result.history > 0,
                "the submitted request must travel"
            );
            let (code, reply) = daemon.cli(&import, None).await;
            assert!(code.success(), "{reply}");
            let replay: BundleResult = completed(serde_json::from_value(reply).unwrap());
            assert_eq!(result, replay);
        }
    }
}

/// §8.4: cancellation closes the work, but the request remains reportable until
/// the dispute is resolved. Read the actual original message across the transition.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dispute_resolution_burns_the_cancelled_request() {
    let daemon = Daemon::start().await;
    let solo = completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: None,
                display_name: None,
            })
            .await,
    )
    .solo;
    let space = solo.space;
    let thread = completed(
        daemon
            .call::<ops::ThreadList>(&PageRequest {
                space: Some(space),
                ..Default::default()
            })
            .await,
    )
    .items[0]
        .thread;
    completed(
        daemon
            .call::<ops::SpacePolicySetEnvelope>(&EnvelopeRequest {
                space,
                if_generation: solo.policy_generation,
                retention: rtk_types::RetentionClass::new(
                    DurationMs::ZERO,
                    Some(DurationMs::from_days(30)),
                )
                .unwrap(),
                allowed_triggers: vec![BurnTriggerKind::OnDisputeClose],
                default_burn: Some(rtk_types::BurnTrigger::OnDisputeClose),
                compact_tombstones: false,
                force_mls_update: true,
                reporting: false,
                auditor: None,
            })
            .await,
    );
    let request = request(&daemon, space, thread, 211).await.request;
    let reference = RequestRef { space, request };
    let original = completed(daemon.call::<ops::RequestGet>(&reference).await);
    let Some(ReadableMessage::Readable { message, .. }) = original.request else {
        panic!("the new request is readable");
    };
    let content = MessageRequest {
        message: message.message,
    };
    completed(
        daemon
            .call::<ops::RequestCancel>(&CancelRequest {
                space,
                request,
                reason: "work stopped".into(),
            })
            .await,
    );
    let dispute = DisputeRequest {
        space,
        request,
        reason: "check what was cancelled".into(),
        evidence: vec![],
    };
    assert_eq!(
        completed(daemon.call::<ops::RequestDispute>(&dispute).await).state,
        RequestStateView::Disputed
    );
    completed(daemon.call::<ops::MessageRead>(&content).await);
    let args = serde_json::to_string(&dispute).unwrap();
    let (status, reply) = daemon
        .cli(&["request", "resolve", "--args", &args], None)
        .await;
    assert!(status.success(), "{reply}");
    assert_eq!(
        completed(serde_json::from_value::<Response<RequestView>>(reply).unwrap()).state,
        RequestStateView::DisputeClosed
    );
    tokio::time::timeout(support::WAIT, async {
        loop {
            if let Reply::Reported {
                outcome: Outcome::TargetBurned,
                ..
            } = daemon.call::<ops::MessageRead>(&content).await.reply
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("resolved evidence burned");
    use rtk_store::PrimaryStore;
    let store =
        rtk_store::SqlitePrimaryStore::open(daemon.state.path().join("broker/primary.db")).unwrap();
    let target = content.message;
    tokio::time::timeout(support::WAIT, async {
        loop {
            let items = store.read_space_from(space, target.seq, 128).await.unwrap();
            if items.iter().all(|item| item.seq != target.seq)
                && items.iter().any(|item| matches!(rtk_broker::wire::LogRecord::decode(&item.ciphertext).unwrap(),
                    rtk_broker::wire::LogRecord::Notice(n) if n.burn_proof.as_deref().is_some_and(|(proof,_)|
                        proof.statement.message_ref().unwrap() == target &&
                        matches!(proof.statement.burn_authorization, rtk_proto::BurnAuthorization::RequestClose { .. })))) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }).await.expect("broker removed the request and published its closure proof");
}
