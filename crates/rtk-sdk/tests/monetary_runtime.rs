//! Durable uncontrolled-credential reporting through the public endpoint (PRD §14.3).
mod common;

use common::{Member, system_pki};
use rtk_delivery::{BudgetCommand, BudgetId, BudgetMode, CredentialControl};
use rtk_proto::PrincipalKind;

#[tokio::test]
async fn unverified_reports_above_u64_remain_advisory_and_survive_restart() {
    let pki = system_pki();
    let mut member = Member::enroll(&pki, 896, PrincipalKind::Human).await;
    let ledger = BudgetId([96; 16]);
    member
        .endpoint
        .monetary_budget(BudgetCommand::Create {
            ledger,
            mode: BudgetMode::Strict,
            control: CredentialControl::Uncontrolled,
            ceiling: 1,
            concurrency: 1,
        })
        .await
        .unwrap();
    for report in 0..2 {
        let view = member
            .endpoint
            .monetary_budget(BudgetCommand::SelfReport {
                report: rtk_types::RequestId::from_bytes([report; 16]),
                ledger,
                amount: u64::MAX,
            })
            .await
            .unwrap();
        assert!(view.advisory);
        assert_eq!(view.finite_overshoot_bound, None);
    }
    let report = BudgetCommand::SelfReport {
        ledger,
        report: rtk_types::RequestId::from_bytes([1; 16]),
        amount: u64::MAX,
    };
    member
        .endpoint
        .monetary_budget(report.clone())
        .await
        .unwrap();
    member.reopen(&pki).await;
    member.endpoint.monetary_budget(report).await.unwrap();
    let view = member.endpoint.monetary_budget_view(ledger).await.unwrap();
    assert!(view.advisory);
    assert_eq!(view.self_reported_unverified, 2 * u128::from(u64::MAX));
    assert_eq!(view.finite_overshoot_bound, None);
}

#[tokio::test]
async fn restart_charges_the_full_open_reservation_despite_neighboring_ledger_damage() {
    use rtk_delivery::{BudgetLedger, CostInput, PriceTable, defensible_maximum};
    use rtk_types::{AttemptId, EffectId, Generation};

    let pki = system_pki();
    let mut member = Member::enroll(&pki, 897, PrincipalKind::Human).await;
    let [broken, misplaced, good] = [1, 2, 3].map(|id| BudgetId([id; 16]));
    let mut ledger = BudgetLedger::new(
        good,
        BudgetMode::Strict,
        CredentialControl::Controlled,
        50,
        1,
    );
    let cost = defensible_maximum(
        CostInput {
            max_input: Some(2),
            max_output: Some(3),
            provider_output_cap: true,
            tool_cost: Some(1),
        },
        Some(PriceTable {
            version: Generation(1),
            input_price: 5,
            output_price: 7,
        }),
        BudgetMode::Strict,
    )
    .unwrap()
    .unwrap();
    ledger
        .reserve(
            AttemptId::from_bytes([1; 16]),
            EffectId::from_bytes([2; 32]),
            cost,
            Ok(()),
            pki.now(),
        )
        .unwrap();
    // A pre-migration snapshot with one open reservation and two bad rows before it.
    let bytes = rtk_codec::to_vec(&ledger).unwrap();
    let database = rusqlite::Connection::open(&member.db).unwrap();
    for (id, value) in [
        (broken, &[0][..]),
        (misplaced, bytes.as_slice()),
        (good, bytes.as_slice()),
    ] {
        database
            .execute(
                "INSERT INTO sdk_records(kind, key, value) VALUES ('monetary-ledger', ?1, ?2)",
                rusqlite::params![id.0.as_slice(), value],
            )
            .unwrap();
    }
    drop(database);
    for _ in 0..2 {
        member.reopen(&pki).await;
        let view = member.endpoint.monetary_budget_view(good).await.unwrap();
        // 2 × 5 + 3 × 7 + 1 = 32. A second reopen must not charge twice.
        assert_eq!(
            (view.reserved, view.settled, view.disputed, view.headroom),
            (0, 32, 32, 18)
        );
        for id in [broken, misplaced] {
            assert!(member.endpoint.monetary_budget_view(id).await.is_err());
        }
    }
}

#[tokio::test]
async fn agent_cannot_sign_a_generation_stop_even_through_the_sdk() {
    use rtk_types::{HasOutcome, Outcome, RequestId};
    let pki = system_pki();
    let member = Member::enroll(&pki, 897, PrincipalKind::Agent).await;
    assert_eq!(
        member
            .endpoint
            .monetary_budget(BudgetCommand::ConfirmGenerationEnded {
                ledger: BudgetId([97; 16]),
                request: RequestId::from_bytes([1; 16]),
            })
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
}

#[path = "common/world.rs"]
mod world;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_space_slice_is_debited_before_publication_and_cannot_also_be_spent_locally() {
    use rtk_types::{HasOutcome, Outcome};
    let w = world::world().await;
    let endpoint = &w.alice.endpoint;
    let first = world::bare_space(&w).await;
    let second = world::bare_space(&w).await;
    for space in [first, second] {
        common::eventually(endpoint, || async {
            endpoint.space_info(space).await.unwrap().cursor.0 > 0
        })
        .await;
    }
    let [parent, a, b] = [80, 81, 82].map(|id| BudgetId([id; 16]));
    endpoint
        .monetary_budget(BudgetCommand::Create {
            ledger: parent,
            mode: BudgetMode::Strict,
            control: CredentialControl::Controlled,
            ceiling: 1000,
            concurrency: 2,
        })
        .await
        .unwrap();
    let allocate = async |space, child, amount| {
        endpoint
            .allocate_space_budget(&w.client, parent, child, space, amount, 1)
            .await
    };
    let (left, right) = tokio::join!(allocate(first, a, 400), allocate(second, b, 400));
    left.unwrap();
    right.unwrap();
    assert_eq!(
        endpoint
            .monetary_budget_view(parent)
            .await
            .unwrap()
            .headroom,
        200
    );
    assert_eq!(
        endpoint
            .monetary_budget(BudgetCommand::Create {
                ledger: a,
                mode: BudgetMode::Strict,
                control: CredentialControl::Controlled,
                ceiling: 400,
                concurrency: 1,
            })
            .await
            .unwrap_err()
            .outcome(),
        Outcome::CasConflict
    );
    for (space, child) in [(first, a), (second, b)] {
        common::eventually(endpoint, || async {
            endpoint
                .space_budget(space, child)
                .await
                .unwrap()
                .is_some_and(|s| s.ceiling == 400)
        })
        .await;
    }
    assert_eq!(
        allocate(second, b, 601).await.unwrap_err().outcome(),
        Outcome::BudgetDenied
    );
    assert_eq!(allocate(first, a, 300).await.unwrap().headroom, 300);
    assert_eq!(allocate(second, b, 500).await.unwrap().headroom, 200);
    world::shutdown(w).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn swarm_reservation_arrives_with_the_request_and_exhausts_the_space_slice() {
    use common::WAIT;
    use rtk_types::{DurationMs, HasOutcome, Outcome, WakeLevel};
    let w = world::broker_world(PrincipalKind::Agent, rtk_types::KeyCustody::PrincipalHeld).await;
    let space = world::bare_space_of(&w, rtk_policy::SpaceTemplate::Swarm).await;
    let (peer, client) = world::second_member(&w, space, 8191).await;
    let (other, other_client) = world::second_member(&w, space, 8192).await;
    let sender = &w.alice.endpoint;
    sender.acknowledge_membership(space, None).await.unwrap();
    let role = sender
        .write_role(
            space,
            rtk_sdk::RoleWrite {
                role: "workers".into(),
                expected: rtk_types::Generation(0),
                holders: [peer.principal, other.principal].into(),
                rights: Default::default(),
                constraints: Default::default(),
                parents: Vec::new(),
                expires: None,
                reason: "share work".into(),
                stop: Default::default(),
            },
            rtk_sdk::RoleMutation::Create,
        )
        .await
        .unwrap();
    let ready = w.client.wait_accepted(role, WAIT).await.unwrap();
    for endpoint in [&peer.endpoint, &other.endpoint] {
        common::eventually(endpoint, || async {
            endpoint.space_info(space).await.unwrap().cursor >= ready
        })
        .await;
        endpoint.acknowledge_membership(space, None).await.unwrap();
    }
    common::permit_spend(&w.alice, &w.client, space).await;
    let parent = BudgetId([55; 16]);
    let child = BudgetId([56; 16]);
    sender
        .monetary_budget(BudgetCommand::Create {
            ledger: parent,
            mode: BudgetMode::Strict,
            control: CredentialControl::Controlled,
            ceiling: 10,
            concurrency: 2,
        })
        .await
        .unwrap();
    sender
        .allocate_space_budget(&w.client, parent, child, space, 10, 1)
        .await
        .unwrap();
    for endpoint in [sender, &peer.endpoint, &other.endpoint] {
        common::eventually(endpoint, || async {
            endpoint.space_budget(space, child).await.unwrap().is_some()
        })
        .await;
    }
    let thread = sender.space_info(space).await.unwrap().main_thread;
    let submit = async |amount, role: bool| {
        let capability = sender
            .request_capability(space, "send".into(), DurationMs::from_mins(10))
            .await
            .unwrap();
        let mut spec = rtk_sdk::RequestSpec {
            space,
            thread,
            op: "send".into(),
            args: Vec::new(),
            capability,
            deadline: sender.now().saturating_add(DurationMs::from_mins(10)),
            parent: None,
            audience: rtk_proto::Audience::Principals([peer.principal].into_iter().collect()),
            wake: WakeLevel::None,
            wake_targets: Default::default(),
        };
        let budget = Some(rtk_proto::BudgetClaim {
            ledger: "38".repeat(16),
            amount,
        });
        if !role {
            return sender.request_with_budget(spec, budget).await.unwrap();
        }
        spec.audience = rtk_proto::Audience::ThreadSubscribers;
        spec.wake = WakeLevel::Normal;
        sender
            .request_addressed_idempotent(
                spec,
                None,
                rtk_types::RequestId::from_bytes([57; 16]),
                [58; 32],
                rtk_sdk::RequestTerms {
                    budget,
                    role: Some(rtk_api::dto::RoleAddress {
                        name: "workers".into(),
                        multicast: false,
                    }),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
    };
    let (outbox, request) = submit(7, true).await;
    let seq = w.client.wait_accepted(outbox, WAIT).await.unwrap();
    let reference = sender.sent_ref(outbox).await.unwrap();
    let mut woken = 0;
    for worker in [&peer.endpoint, &other.endpoint] {
        common::eventually(worker, || async {
            worker.space_info(space).await.unwrap().cursor >= seq
        })
        .await;
        worker
            .authorize_tool(reference, "send".into(), Vec::new())
            .await
            .unwrap();
        let (_, proof) = worker
            .request_diagnostic_policy(space, request)
            .await
            .unwrap();
        assert_eq!(proof.unwrap().maximum, 7);
        if worker.message_trace(reference).await.unwrap().granted == WakeLevel::Normal {
            woken += 1;
        }
    }
    assert_eq!(woken, 1);
    let (over, _) = submit(4, false).await;
    assert_eq!(
        w.client
            .wait_accepted(over, WAIT)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::BudgetDenied
    );
    assert_eq!(
        sender
            .settle_space_request(&w.client, space, request, child)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    rtk_sdk::EffectRunner::new(peer.endpoint.clone())
        .claim(&client, space, request, rtk_types::Generation(1))
        .await
        .unwrap();
    let result = peer
        .endpoint
        .send_result(
            space,
            thread,
            request,
            rtk_proto::ResultStatus::Completed,
            Vec::new(),
        )
        .await
        .unwrap();
    let closed = client.wait_accepted(result, WAIT).await.unwrap();
    common::eventually(sender, || async {
        sender.space_info(space).await.unwrap().cursor >= closed
    })
    .await;
    for _ in 0..2 {
        let view = sender
            .settle_space_request(&w.client, space, request, child)
            .await
            .unwrap();
        assert_eq!((view.reserved, view.settled, view.headroom), (0, 7, 3));
    }
    common::eventually(&peer.endpoint, || async {
        matches!(
            peer.endpoint
                .request_budget_settlement(space, request)
                .await
                .unwrap(),
            Some((_, rtk_broker::budget::Settlement::Usage { actual: 7 }))
        )
    })
    .await;
    let (remaining, _) = submit(3, false).await;
    w.client.wait_accepted(remaining, WAIT).await.unwrap();
    other_client.close().await;
    client.close().await;
    world::shutdown(w).await;
}
