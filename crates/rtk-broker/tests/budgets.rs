//! Public WSS transactions over both stores: §14.3 reservations, settlement and §6.13's
//! endpoint-only resolution of sealed spend registers.
#![cfg(feature = "postgres")]
mod common;
use common::*;
use rtk_broker::{
    SpacePolicy,
    budget::{BudgetSlice, Settlement},
    wire::{AuthorityAck, BudgetSettle, BudgetSettled, PolicyChange},
};
use rtk_proto::{BudgetClaim, IdempotencyKey, SendAccepted};
use rtk_types::{Generation, Outcome};

on_both! {
    budget_reservations_are_atomic_bounded_and_durable => reservations;
    sealed_spending_changes_block_admission_until_projected => spending_change;
    settled_budgets_compact_past_4096_requests => compacted;
    sealed_spend_writes_resolve_in_the_brokers_single_order => sealed_registers;
}

fn priced(
    id: &Identity,
    space: rtk_types::SpaceId,
    amount: u64,
    spec: &Spec,
) -> rtk_proto::SendMessage {
    let header = altered_header(id, space, spec, b"priced request", |header| {
        header.budget_claim = Some(BudgetClaim {
            ledger: "compute".into(),
            amount,
        });
    });
    message_with(header, space, 1, b"priced request")
}

async fn spending_change(env: Env) {
    let broker = env.start(Start::default()).await;
    let owner = env.org.identity();
    let mut client = Client::connect(broker.addr, &env.ca, &owner).await;
    let space = create_space(&mut client).await;
    let second = env.org.device_of(owner.principal);
    add_members(&mut client, space, 0, &[&second]).await;
    let mut policy = SpacePolicy::new_private(owner.principal);
    policy.generation = Generation(2);
    policy.budgets.insert(
        "compute".into(),
        BudgetSlice {
            ceiling: 1,
            concurrency: 1,
        },
    );
    open_or_refusal::<AuthorityAck>(
        &client
            .call(&PolicyChange {
                space,
                policy: policy.clone(),
            })
            .await,
    )
    .unwrap();
    let edit = Spec {
        kind: rtk_types::Kind::Control,
        op_class: rtk_types::OpClass::Control,
        claim: Some((rtk_proto::StateChange::AuthorityChange, Generation(0))),
        policy_generation: Generation(2),
        ..Spec::text()
    };
    let accepted: SendAccepted = open_or_refusal(
        &client
            .call(&message(&owner, space, 1, &edit, b"sealed stop"))
            .await,
    )
    .unwrap();
    let spend = |generation| {
        priced(
            &owner,
            space,
            1,
            &Spec {
                policy_generation: Generation(generation),
                ..Spec::text()
            },
        )
    };
    assert_eq!(
        refused(&client.call(&spend(2)).await),
        Outcome::PolicyInputStale
    );
    // An unrelated policy update cannot open the gate.
    policy.generation = Generation(3);
    open_or_refusal::<AuthorityAck>(
        &client
            .call(&PolicyChange {
                space,
                policy: policy.clone(),
            })
            .await,
    )
    .unwrap();
    assert_eq!(
        refused(&client.call(&spend(3)).await),
        Outcome::PolicyInputStale
    );
    policy.generation = Generation(4);
    policy.spend_through = Some(accepted.annotation.statement.seq);
    open_or_refusal::<AuthorityAck>(&client.call(&PolicyChange { space, policy }).await).unwrap();
    open_or_refusal::<SendAccepted>(&client.call(&spend(4)).await).unwrap();
}

async fn reservations(env: Env) {
    let broker = env.start(Start::default()).await;
    let owner = env.org.identity();
    let mut clients = vec![Client::connect(broker.addr, &env.ca, &owner).await];
    let ids: Vec<_> = (0..7).map(|_| env.org.device_of(owner.principal)).collect();
    for id in &ids {
        clients.push(Client::connect(broker.addr, &env.ca, id).await);
    }
    let space = create_space(&mut clients[0]).await;
    add_members(&mut clients[0], space, 0, &ids.iter().collect::<Vec<_>>()).await;
    let mut policy = SpacePolicy::new_private(owner.principal);
    policy.generation = Generation(2);
    policy.budgets.insert(
        "compute".into(),
        BudgetSlice {
            ceiling: 10,
            concurrency: 1,
        },
    );
    open_or_refusal::<AuthorityAck>(
        &clients[0]
            .call(&PolicyChange {
                space,
                policy: policy.clone(),
            })
            .await,
    )
    .unwrap();
    let empty = priced(
        &owner,
        space,
        0,
        &Spec {
            policy_generation: Generation(2),
            ..Spec::text()
        },
    );
    assert_eq!(
        refused(&clients[0].call(&empty).await),
        Outcome::BudgetDenied
    );
    let all_ids: Vec<_> = std::iter::once(&owner).chain(ids.iter()).collect();
    let messages: Vec<_> = all_ids
        .iter()
        .map(|id| {
            priced(
                id,
                space,
                6,
                &Spec {
                    policy_generation: Generation(2),
                    ..Spec::text()
                },
            )
        })
        .collect();
    let replies = futures::future::join_all(
        clients
            .iter_mut()
            .zip(&messages)
            .map(|(client, message)| client.call(message)),
    )
    .await;
    let winners: Vec<_> = replies
        .iter()
        .enumerate()
        .filter(|(_, frame)| frame.open::<SendAccepted>().is_ok())
        .map(|(index, _)| index)
        .collect();
    assert_eq!(
        winners.len(),
        1,
        "one reservation can hold this slice's concurrency slot"
    );
    for (index, reply) in replies.iter().enumerate() {
        if index != winners[0] {
            assert_eq!(refused(reply), Outcome::BudgetDenied);
        }
    }
    let winner = winners[0];
    let again: SendAccepted =
        open_or_refusal(&clients[winner].call(&messages[winner]).await).unwrap();
    assert!(again.deduplicated, "retry consumes no second reservation");
    // A policy change cannot discard the charged maximum.
    let mut too_small = policy.clone();
    too_small.generation = Generation(3);
    too_small.budgets.get_mut("compute").unwrap().ceiling = 5;
    assert_eq!(
        refused(
            &clients[0]
                .call(&PolicyChange {
                    space,
                    policy: too_small
                })
                .await
        ),
        Outcome::BudgetDenied
    );
    let ambiguous = BudgetSettle {
        approvals: None,
        space,
        ledger: "compute".into(),
        request: messages[winner].header.statement.request_id,
        settlement: Settlement::Ambiguous,
        idempotency_key: IdempotencyKey(random16()),
    };
    let result: BudgetSettled = open_or_refusal(&clients[winner].call(&ambiguous).await).unwrap();
    assert_eq!(
        (result.reserved, result.settled, result.disputed),
        (0, 6, 6)
    );
    let retry: BudgetSettled = open_or_refusal(&clients[winner].call(&ambiguous).await).unwrap();
    assert!(retry.deduplicated);
    assert_eq!(retry.seq, result.seq);
    let five = priced(
        &owner,
        space,
        5,
        &Spec {
            policy_generation: Generation(2),
            ..Spec::text()
        },
    );
    assert_eq!(
        refused(&clients[0].call(&five).await),
        Outcome::BudgetDenied,
        "ambiguous usage remains charged at its maximum"
    );
    for client in clients {
        client.close().await;
    }
    broker.stop().await;
    let broker = env.start(Start::default()).await;
    let mut client = Client::connect(broker.addr, &env.ca, all_ids[winner]).await;
    let replay: SendAccepted = open_or_refusal(&client.call(&messages[winner]).await).unwrap();
    assert!(replay.deduplicated);
    let reconcile = BudgetSettle {
        settlement: Settlement::Reconcile { actual: 1 },
        idempotency_key: IdempotencyKey(random16()),
        ..ambiguous
    };
    let result: BudgetSettled = open_or_refusal(&client.call(&reconcile).await).unwrap();
    assert_eq!(
        (result.reserved, result.settled, result.disputed),
        (0, 1, 0)
    );
    let nine = priced(
        all_ids[winner],
        space,
        9,
        &Spec {
            policy_generation: Generation(2),
            ..Spec::text()
        },
    );
    open_or_refusal::<SendAccepted>(&client.call(&nine).await).unwrap();
    let another = priced(
        all_ids[winner],
        space,
        1,
        &Spec {
            policy_generation: Generation(2),
            ..Spec::text()
        },
    );
    assert_eq!(refused(&client.call(&another).await), Outcome::BudgetDenied);
    client.close().await;
    broker.stop().await;
}

async fn sealed_registers(env: Env) {
    let broker = env.start(Start::default()).await;
    let a = env.org.identity();
    let b = env.org.identity();
    let mut first = Client::connect(broker.addr, &env.ca, &a).await;
    let mut second = Client::connect(broker.addr, &env.ca, &b).await;
    let space = create_space(&mut first).await;
    add_members(&mut first, space, 0, &[&b]).await;
    // The two custodians both observed the initial slot. The broker cannot see the sealed
    // register or value; recipients resolve the ordered conditional writes (§6.13).
    let spec = || Spec {
        kind: rtk_types::Kind::State,
        ..Spec::text()
    };
    let ma = message(&a, space, 1, &spec(), b"sealed conditional reservation A");
    let mb = message(&b, space, 1, &spec(), b"sealed conditional reservation B");
    let (ra, rb) = tokio::join!(first.call(&ma), second.call(&mb));
    let mut positions = [
        open_or_refusal::<SendAccepted>(&ra)
            .unwrap()
            .annotation
            .statement
            .seq,
        open_or_refusal::<SendAccepted>(&rb)
            .unwrap()
            .annotation
            .statement
            .seq,
    ];
    positions.sort();
    for _endpoint in 0..2 {
        let mut register = rtk_delivery::SpendRegister::new(1);
        register
            .reserve(
                positions[0],
                rtk_types::Seq(0),
                1,
                rtk_delivery::CustodianRole::Recipient,
            )
            .unwrap();
        assert_eq!(
            rtk_types::HasOutcome::outcome(
                &register
                    .reserve(
                        positions[1],
                        rtk_types::Seq(0),
                        1,
                        rtk_delivery::CustodianRole::Recipient
                    )
                    .unwrap_err()
            ),
            Outcome::CasConflict
        );
        assert_eq!(register.total(), 1);
    }
    first.close().await;
    second.close().await;
    broker.stop().await;
}

/// Settled history cannot turn a reusable ledger into a permanent overload after 4,096 uses.
async fn compacted(env: Env) {
    let broker = env.start(Start::default()).await;
    let owner = env.org.identity();
    let mut client = Client::connect(broker.addr, &env.ca, &owner).await;
    let space = create_space(&mut client).await;
    add_members(
        &mut client,
        space,
        0,
        &[&env.org.device_of(owner.principal)],
    )
    .await;
    let mut policy = SpacePolicy::new_private(owner.principal);
    policy.generation = Generation(2);
    policy.budgets.insert(
        "compute".into(),
        BudgetSlice {
            ceiling: 5000,
            concurrency: 1,
        },
    );
    open_or_refusal::<AuthorityAck>(&client.call(&PolicyChange { space, policy }).await).unwrap();
    let spec = || Spec {
        policy_generation: Generation(2),
        ..Spec::text()
    };
    let mut first = None;
    for count in 1..=4100 {
        let request = priced(&owner, space, 1, &spec());
        open_or_refusal::<SendAccepted>(&client.call(&request).await).unwrap();
        let settle = BudgetSettle {
            approvals: None,
            space,
            ledger: "compute".into(),
            request: request.header.statement.request_id,
            settlement: Settlement::Usage { actual: 1 },
            idempotency_key: IdempotencyKey(random16()),
        };
        let result: BudgetSettled = open_or_refusal(&client.call(&settle).await).unwrap();
        assert_eq!(
            (result.reserved, result.settled, result.disputed),
            (0, count, 0)
        );
        if first.is_none() {
            first = Some((request, settle));
        }
    }
    client.close().await;
    broker.stop().await;
    let broker = env.start(Start::default()).await;
    let mut client = Client::connect(broker.addr, &env.ca, &owner).await;
    let (request, settle) = first.unwrap();
    assert!(
        open_or_refusal::<SendAccepted>(&client.call(&request).await)
            .unwrap()
            .deduplicated
    );
    assert!(
        open_or_refusal::<BudgetSettled>(&client.call(&settle).await)
            .unwrap()
            .deduplicated
    );
    let changed = BudgetSettle {
        idempotency_key: IdempotencyKey(random16()),
        ..settle
    };
    assert_eq!(refused(&client.call(&changed).await), Outcome::CasConflict);
    let last = priced(&owner, space, 900, &spec());
    open_or_refusal::<SendAccepted>(&client.call(&last).await).unwrap();
    assert_eq!(
        refused(&client.call(&priced(&owner, space, 1, &spec())).await),
        Outcome::BudgetDenied
    );
    client.close().await;
    broker.stop().await;
}
