//! §6.9: an approval is consumed by the same append as its attempt, including crash replay.
#![cfg(feature = "postgres")]
mod common;
use common::*;
use rtk_proto::{
    ApprovalDigest, AttemptAck, AttemptAppend, AttemptEvent, EvidenceEvent, Frame, SendAccepted,
};
use rtk_types::{EffectClass, Generation, Outcome, RequestId, SpaceId};

on_both! {
    a_sealed_withdrawal_fences_stale_approval_checks_at_both_commits => approval_fence;
    a_policy_follows_the_repaired_settlement => repaired_policy;
    a_secret_end_follows_the_repaired_settlement => repaired_end;
    a_burn_can_follow_a_settlement_in_the_other_journal => settlement_before_burn;
    a_settlement_at_an_occupied_position_closes_only_one_space => conflicting_settlement;
    a_settlement_cannot_take_a_burned_position_in_a_backup => settled_over_burn_in_backup;
    a_settlement_cannot_take_a_burned_position_in_the_original => settled_over_burn_in_original;
    a_missing_reservation_before_a_settlement_closes_the_space => missing_reservation;
    concurrent_attempts_cannot_consume_one_approval_twice => consume_once;
    approval_consumption_survives_a_crash_before_apply => crash_consumption;
    e1_settlement_and_consumption_have_one_winner => e1_contention;
    e1_settlement_and_consumption_survive_each_real_crash_boundary => e1_crashes;
}

fn approved(
    id: &Identity,
    space: SpaceId,
    request: RequestId,
    digest: ApprovalDigest,
) -> AttemptAppend {
    let mut append = attempt(id, space, request, Generation(1), EffectClass::E3);
    let EvidenceEvent::Attempt(event) = append.event else {
        unreachable!()
    };
    append.event = EvidenceEvent::Attempt(Box::new(
        AttemptEvent::new(event.record().clone(), None, [digest].into()).unwrap(),
    ));
    append
}

async fn claimed(client: &mut Client, id: &Identity) -> (SpaceId, RequestId) {
    let space = create_space(client).await;
    let request = Spec::request(EffectClass::E3);
    open_or_refusal::<SendAccepted>(&client.call(&message(id, space, 0, &request, b"work")).await)
        .unwrap();
    let claim = Spec::claim(
        request.request,
        rtk_proto::StateChange::Claim,
        Generation(1),
    );
    open_or_refusal::<SendAccepted>(&client.call(&message(id, space, 0, &claim, b"claim")).await)
        .unwrap();
    (space, request.request)
}

async fn withdrawal(
    client: &mut Client,
    id: &Identity,
    space: SpaceId,
    policy_generation: Generation,
) -> rtk_types::Seq {
    let spec = Spec {
        kind: rtk_types::Kind::Control,
        op_class: rtk_types::OpClass::Control,
        claim: Some((rtk_proto::StateChange::RevokeApproval, Generation(0))),
        policy_generation,
        ..Spec::text()
    };
    let sent = message(id, space, 0, &spec, b"sealed withdrawal");
    let accepted: SendAccepted = open_or_refusal(&client.call(&sent).await).unwrap();
    accepted.annotation.statement.seq
}

async fn approval_fence(env: Env) {
    use rtk_broker::wire::BudgetSettled;
    let broker = env.start(Start::default()).await;
    let id = env.org.identity();
    let mut client = Client::connect(broker.addr, &env.ca, &id).await;
    let (space, request) = claimed(&mut client, &id).await;
    let mut append = approved(&id, space, request, ApprovalDigest([1; 32]));
    // Even an unrelated withdrawal must be considered. Only the endpoint can
    // see which approval it names. A check one message behind cannot commit.
    let seq = withdrawal(&mut client, &id, space, Generation(1)).await;
    append.approvals_through = Some(rtk_types::Seq(seq.0 - 1));
    assert_eq!(
        refused(&client.call(&append).await),
        Outcome::PolicyInputStale
    );
    append.approvals_through = Some(seq);
    assert!(
        !open_or_refusal::<AttemptAck>(&client.call(&append).await)
            .unwrap()
            .deduplicated
    );
    withdrawal(&mut client, &id, space, Generation(1)).await;
    assert!(
        open_or_refusal::<AttemptAck>(&client.call(&append).await)
            .unwrap()
            .deduplicated
    );

    let space = funded(&mut client, &id).await;
    let request = reserve(&mut client, &id, space).await;
    let mut settle = e1_settle(space, request, ApprovalDigest([2; 32]));
    let seq = withdrawal(&mut client, &id, space, Generation(2)).await;
    assert_eq!(
        refused(&client.call(&settle).await),
        Outcome::PolicyInputStale
    );
    settle.approvals.as_mut().unwrap().approvals_through = Some(seq);
    assert!(
        !open_or_refusal::<BudgetSettled>(&client.call(&settle).await)
            .unwrap()
            .deduplicated
    );
    withdrawal(&mut client, &id, space, Generation(2)).await;
    assert!(
        open_or_refusal::<BudgetSettled>(&client.call(&settle).await)
            .unwrap()
            .deduplicated
    );
    client.close().await;
    broker.stop().await;
}

async fn consume_once(env: Env) {
    let broker = env.start(Start::default()).await;
    let id = env.org.identity();
    let mut client = Client::connect(broker.addr, &env.ca, &id).await;
    let (space, request) = claimed(&mut client, &id).await;
    client.close().await;
    let mut https = Https::new(broker.addr, &env.ca);
    https.establish(&id).await.unwrap();
    let digest = ApprovalDigest(rtk_crypto::sha256(b"one independently approved operation"));
    let appends: Vec<_> = (0..8)
        .map(|_| approved(&id, space, request, digest))
        .collect();
    let replies = futures::future::join_all(appends.iter().enumerate().map(|(index, append)| {
        let https = &https;
        async move {
            https
                .frames(vec![Frame::wrap(index as u64 + 1, append).unwrap()])
                .await
                .remove(0)
        }
    }))
    .await;
    let winners: Vec<_> = replies
        .iter()
        .enumerate()
        .filter(|(_, reply)| reply.open::<AttemptAck>().is_ok())
        .map(|(index, _)| index)
        .collect();
    assert_eq!(
        winners.len(),
        1,
        "the journal fence gives this approval one consumer"
    );
    for (index, reply) in replies.iter().enumerate() {
        if index != winners[0] {
            assert_eq!(refused(reply), Outcome::PolicyDenied);
        }
    }
    let retry = https
        .frames(vec![Frame::wrap(20, &appends[winners[0]]).unwrap()])
        .await;
    assert!(retry[0].open::<AttemptAck>().unwrap().deduplicated);
    let first = replies[winners[0]].open::<AttemptAck>().unwrap();
    let committed = serde_json::to_value(first).unwrap();
    let repeated = serde_json::to_value(retry[0].open::<AttemptAck>().unwrap()).unwrap();
    assert!(!committed["commit"].is_null(), "missing broker signature");
    assert_eq!(committed["commit"], repeated["commit"]);
    assert_eq!(
        env.query_count(Db::Evidence, "SELECT count(*) FROM journal_entries", &[])
            .await,
        1
    );
    broker.stop().await;
}

async fn crash_consumption(env: Env) {
    let config = write_config(&env, &env.path("broker"), "");
    let id = env.org.identity();
    let process = Process::spawn(&config, None, false).await;
    let mut client = Client::connect(process.addr, &env.ca, &id).await;
    let (space, request) = claimed(&mut client, &id).await;
    client.close().await;
    process.stop().await;
    let digest = ApprovalDigest(rtk_crypto::sha256(
        b"approval committed at its attempt append",
    ));
    let append = approved(&id, space, request, digest);
    let mut process = Process::spawn(&config, Some("journal.after_append=crash"), false).await;
    let mut client = Client::connect(process.addr, &env.ca, &id).await;
    assert!(client.try_call(&append).await.is_none());
    assert!(!process.exit().await.success());
    drop(client);
    let process = Process::spawn(&config, None, false).await;
    let mut client = Client::connect(process.addr, &env.ca, &id).await;
    assert!(
        open_or_refusal::<AttemptAck>(&client.call(&append).await)
            .unwrap()
            .deduplicated
    );
    assert_eq!(
        refused(&client.call(&approved(&id, space, request, digest)).await),
        Outcome::PolicyDenied
    );
    client.close().await;
    process.stop().await;
}

async fn funded(client: &mut Client, id: &Identity) -> SpaceId {
    let space = create_space(client).await;
    let mut policy = rtk_broker::SpacePolicy::new_private(id.principal);
    policy.generation = Generation(2);
    policy.budgets.insert(
        "compute".into(),
        rtk_broker::budget::BudgetSlice {
            ceiling: 1000,
            concurrency: 64,
        },
    );
    open_or_refusal::<rtk_broker::wire::AuthorityAck>(
        &client
            .call(&rtk_broker::wire::PolicyChange { space, policy })
            .await,
    )
    .unwrap();
    space
}
async fn reserve(client: &mut Client, id: &Identity, space: SpaceId) -> RequestId {
    let spec = Spec {
        policy_generation: Generation(2),
        ..Spec::text()
    };
    let header = altered_header(id, space, &spec, b"reservation", |h| {
        h.budget_claim = Some(rtk_proto::BudgetClaim {
            ledger: "compute".into(),
            amount: 6,
        });
    });
    let message = message_with(header, space, 0, b"reservation");
    open_or_refusal::<SendAccepted>(&client.call(&message).await).unwrap();
    spec.request
}
fn e1_settle(
    space: SpaceId,
    request: RequestId,
    approval: ApprovalDigest,
) -> rtk_broker::wire::BudgetSettle {
    rtk_broker::wire::BudgetSettle {
        space,
        ledger: "compute".into(),
        request,
        settlement: rtk_broker::budget::Settlement::Usage { actual: 1 },
        idempotency_key: rtk_proto::IdempotencyKey(random16()),
        approvals: Some(rtk_broker::wire::SettlementApprovals {
            approvals_through: None,
            digests: [approval].into(),
        }),
    }
}
async fn e1_contention(env: Env) {
    use rtk_broker::wire::BudgetSettled;
    let broker = env.start(Start::default()).await;
    let trace = std::sync::Arc::new(rtk_env::MemorySink::new());
    assert!(broker.running.trace_decisions(trace.clone()));
    let id = env.org.identity();
    let mut client = Client::connect(broker.addr, &env.ca, &id).await;
    let space = funded(&mut client, &id).await;
    let digest = ApprovalDigest(rtk_crypto::sha256(b"single-use E1 authorization"));
    let mut operations = Vec::new();
    for _ in 0..8 {
        operations.push(e1_settle(
            space,
            reserve(&mut client, &id, space).await,
            digest,
        ));
    }
    let mut excessive = operations[0].clone();
    excessive.approvals.as_mut().unwrap().digests =
        (0..33u8).map(|n| ApprovalDigest([n; 32])).collect();
    assert_eq!(
        refused(&client.call(&excessive).await),
        Outcome::Malformed,
        "one E1 settlement admits at most 32 approval digests"
    );
    client.close().await;
    let mut https = Https::new(broker.addr, &env.ca);
    https.establish(&id).await.unwrap();
    let replies = futures::future::join_all(operations.iter().enumerate().map(|(n, operation)| {
        let https = &https;
        async move {
            https
                .frames(vec![Frame::wrap(n as u64 + 1, operation).unwrap()])
                .await
                .remove(0)
        }
    }))
    .await;
    let winners: Vec<_> = replies
        .iter()
        .enumerate()
        .filter(|(_, r)| r.open::<BudgetSettled>().is_ok())
        .map(|(n, _)| n)
        .collect();
    assert_eq!(winners.len(), 1);
    let result = replies[winners[0]].open::<BudgetSettled>().unwrap();
    assert_eq!(
        (result.reserved, result.settled, result.disputed),
        (42, 1, 0)
    );
    // PRD §15.4: the pure ledger decides every recorded settlement as this server did.
    let settled = trace.take();
    let settled: Vec<_> = settled
        .iter()
        .filter(|record| record.machine == "runtime.settle")
        .collect();
    assert!(!settled.is_empty(), "the server recorded its settlement");
    for record in settled {
        let input: rtk_delivery::trace::Input = rtk_codec::from_slice(&record.input).unwrap();
        assert_eq!(input.settled(record.at).unwrap().unwrap(), record.decision);
    }
    for (n, r) in replies.iter().enumerate() {
        if n != winners[0] {
            assert_eq!(refused(r), Outcome::PolicyDenied);
        }
    }
    let reply = https
        .frames(vec![Frame::wrap(20, &operations[winners[0]]).unwrap()])
        .await;
    assert!(reply[0].open::<BudgetSettled>().unwrap().deduplicated);
    let mut replaced = operations[winners[0]].clone();
    replaced
        .approvals
        .as_mut()
        .unwrap()
        .digests
        .insert(ApprovalDigest([42; 32]));
    let reply = https
        .frames(vec![Frame::wrap(24, &replaced).unwrap()])
        .await;
    assert_eq!(refused(&reply[0]), Outcome::PolicyDenied);
    let mut changed = operations[winners[0]].clone();
    changed.settlement = rtk_broker::budget::Settlement::Usage { actual: 2 };
    let reply = https.frames(vec![Frame::wrap(23, &changed).unwrap()]).await;
    assert_eq!(
        refused(&reply[0]),
        Outcome::HeaderMismatch,
        "an idempotency key cannot acknowledge different work"
    );
    assert_eq!(
        env.query_count(Db::Evidence, "SELECT count(*) FROM journal_entries", &[])
            .await,
        1
    );
    // A failed operation consumes no approval: a fresh digest survives an invalid usage report.
    let fresh = ApprovalDigest(rtk_crypto::sha256(b"still unused after invalid operation"));
    let request = operations[(winners[0] + 1) % operations.len()].request;
    let mut invalid = e1_settle(space, request, fresh);
    invalid.settlement = rtk_broker::budget::Settlement::Usage { actual: 7 };
    let reply = https.frames(vec![Frame::wrap(21, &invalid).unwrap()]).await;
    assert_eq!(refused(&reply[0]), Outcome::BudgetDenied);
    let valid = e1_settle(space, request, fresh);
    let reply = https.frames(vec![Frame::wrap(22, &valid).unwrap()]).await;
    assert!(reply[0].open::<BudgetSettled>().is_ok());
    broker.stop().await;
    let broker = env
        .start(Start {
            restored: true,
            ..Start::default()
        })
        .await;
    let mut client = Client::connect(broker.addr, &env.ca, &id).await;
    let request = operations[(winners[0] + 2) % operations.len()].request;
    let fresh = ApprovalDigest(rtk_crypto::sha256(b"unknown after backup restore"));
    assert_eq!(
        refused(&client.call(&e1_settle(space, request, fresh)).await),
        Outcome::OutcomeUnknown {
            reason: Some(rtk_types::UnknownReason::EvidenceGap)
        },
        "LocalOnly restore cannot prove an approval remains unused"
    );
    client.close().await;
    broker.stop().await;
}
async fn e1_crashes(env: Env) {
    use rtk_broker::wire::BudgetSettled;
    let config = write_config(&env, &env.path("broker"), "");
    let id = env.org.identity();
    let process = Process::spawn(&config, None, false).await;
    let mut client = Client::connect(process.addr, &env.ca, &id).await;
    let space = funded(&mut client, &id).await;
    client.close().await;
    process.stop().await;
    for (index, boundary) in [
        "journal.before_append",
        "journal.after_append",
        "journal.after_domain_write",
        "journal.after_apply",
    ]
    .iter()
    .enumerate()
    {
        let process = Process::spawn(&config, None, false).await;
        let mut client = Client::connect(process.addr, &env.ca, &id).await;
        let request = reserve(&mut client, &id, space).await;
        let other_request = reserve(&mut client, &id, space).await;
        let digest = ApprovalDigest(rtk_crypto::sha256(boundary.as_bytes()));
        let operation = e1_settle(space, request, digest);
        let other = e1_settle(space, other_request, digest);
        client.close().await;
        process.stop().await;
        let failpoint = format!("{boundary}=crash");
        let mut process = Process::spawn(&config, Some(&failpoint), false).await;
        let mut client = Client::connect(process.addr, &env.ca, &id).await;
        assert!(client.try_call(&operation).await.is_none(), "{boundary}");
        assert!(
            !process.exit().await.success(),
            "the process really crashed at {boundary}"
        );
        drop(client);
        let process = Process::spawn(&config, None, false).await;
        let mut client = Client::connect(process.addr, &env.ca, &id).await;
        if index == 0 {
            // Before append neither side commits. The approval can still settle another row.
            assert!(
                !open_or_refusal::<BudgetSettled>(&client.call(&other).await)
                    .unwrap()
                    .deduplicated
            );
            assert_eq!(
                refused(&client.call(&operation).await),
                Outcome::PolicyDenied
            );
        } else {
            let result = open_or_refusal::<BudgetSettled>(&client.call(&operation).await).unwrap();
            assert!(
                result.deduplicated,
                "operation and consumption both replay at {boundary}"
            );
            assert_eq!(
                refused(&client.call(&other).await),
                Outcome::PolicyDenied,
                "consumption survives {boundary}"
            );
        }
        assert_eq!(
            env.query_count(Db::Evidence, "SELECT count(*) FROM journal_entries", &[])
                .await,
            index as i64 + 1,
            "one append contains both the operation and its consumption"
        );
        client.close().await;
        process.stop().await;
    }
}

async fn missing_reservation(env: Env) {
    let id = env.org.identity();
    let broker = env.start(Start::default()).await;
    let mut client = Client::connect(broker.addr, &env.ca, &id).await;
    let space = funded(&mut client, &id).await;
    client.close().await;
    broker.stop().await;
    let restored = older_primary(&env).await;
    let broker = env.start(Start::default()).await;
    let mut client = Client::connect(broker.addr, &env.ca, &id).await;
    let request = reserve(&mut client, &id, space).await;
    let operation = e1_settle(space, request, ApprovalDigest([7; 32]));
    let settled =
        open_or_refusal::<rtk_broker::wire::BudgetSettled>(&client.call(&operation).await).unwrap();
    client.close().await;
    broker.stop().await;

    let broker = env
        .start_with(&restored, env.seed, Start::default(), None)
        .await;
    // Only this space stops: some member may hold the reservation the primary lacks.
    assert_eq!(broker.mode, rtk_broker::ServingMode::Serving);
    let missing = settled.seq.0 - 1;
    assert_eq!(
        broker.report.closed_spaces,
        [(space, rtk_types::Seq(missing))]
    );
    let mut client = Client::connect(broker.addr, &env.ca, &id).await;
    assert_eq!(
        refused(&client.call(&operation).await),
        Outcome::BrokerRecordRegressed
    );
    client.close().await;
    broker.stop().await;
}

async fn settlement_before_burn(env: Env) {
    use rtk_broker::wire::BudgetSettled;
    let id = env.org.identity();
    let broker = env.start(Start::default()).await;
    let mut client = Client::connect(broker.addr, &env.ca, &id).await;
    let space = funded(&mut client, &id).await;
    let request = reserve(&mut client, &id, space).await;
    client.close().await;
    broker.stop().await;
    let restored = older_primary(&env).await;
    let broker = env.start(Start::default()).await;
    let mut client = Client::connect(broker.addr, &env.ca, &id).await;
    let operation = e1_settle(space, request, ApprovalDigest([9; 32]));
    let settled = open_or_refusal::<BudgetSettled>(&client.call(&operation).await).unwrap();
    let spec = Spec {
        policy_generation: Generation(2),
        ..Spec::text()
    };
    let sent = message(&id, space, 0, &spec, b"after settlement");
    let sent = open_or_refusal::<SendAccepted>(&client.call(&sent).await).unwrap();
    assert_eq!(sent.annotation.statement.seq.0, settled.seq.0 + 1);
    delete_message(&mut client, &sent).await;
    client.close().await;
    broker.stop().await;

    let broker = env
        .start_with(&restored, env.seed, Start::default(), None)
        .await;
    assert_eq!(broker.mode, rtk_broker::ServingMode::Serving);
    let mut client = Client::connect(broker.addr, &env.ca, &id).await;
    let page = feed_page(&mut client, &broker.key, space).await;
    assert_eq!(
        page.head.verify(&broker.key).unwrap().through.0,
        settled.seq.0 + 2
    );
    let retry = open_or_refusal::<BudgetSettled>(&client.call(&operation).await).unwrap();
    assert!(retry.deduplicated);
    assert_eq!(retry.seq, settled.seq);
    let spec = Spec {
        policy_generation: Generation(2),
        ..Spec::text()
    };
    let next = message(&id, space, 0, &spec, b"after restore");
    let next = open_or_refusal::<SendAccepted>(&client.call(&next).await).unwrap();
    assert_eq!(next.annotation.statement.seq.0, settled.seq.0 + 3);
    client.close().await;
    broker.stop().await;
}

/// PRD §19: the settlement was made on a restored copy, at a position where the server it was
/// taken from holds a message. That server keeps the message and closes only this space.
async fn conflicting_settlement(env: Env) {
    use rtk_broker::wire::BudgetSettled;
    let id = env.org.identity();
    let broker = env.start(Start::default()).await;
    let mut client = Client::connect(broker.addr, &env.ca, &id).await;
    let space = funded(&mut client, &id).await;
    let request = reserve(&mut client, &id, space).await;
    let other = create_space(&mut client).await;
    client.close().await;
    broker.stop().await;
    let copy = older_primary(&env).await;
    let broker = env.start(Start::default()).await;
    let mut client = Client::connect(broker.addr, &env.ca, &id).await;
    let spec = Spec {
        policy_generation: Generation(2),
        ..Spec::text()
    };
    let sent = message(&id, space, 0, &spec, b"original");
    let sent = open_or_refusal::<SendAccepted>(&client.call(&sent).await).unwrap();
    let occupied = sent.annotation.statement.seq;
    client.close().await;
    broker.stop().await;
    let broker = env
        .start_with(&copy, env.seed, Start::default(), None)
        .await;
    let mut client = Client::connect(broker.addr, &env.ca, &id).await;
    let operation = e1_settle(space, request, ApprovalDigest([9; 32]));
    let settled = open_or_refusal::<BudgetSettled>(&client.call(&operation).await).unwrap();
    assert_eq!(settled.seq, occupied);
    client.close().await;
    broker.stop().await;

    let broker = env.start(Start::default()).await;
    assert_eq!(broker.mode, rtk_broker::ServingMode::Serving);
    assert_eq!(broker.report.closed_spaces, [(space, occupied)]);
    assert_eq!(
        env.query_count(
            Db::Primary,
            "SELECT count(*) FROM space_log WHERE space_id=$1 AND seq=$2 AND NOT burned AND length(ciphertext)>0",
            &[
                SqlParam::Bytes(space.as_bytes().to_vec()),
                SqlParam::Int(occupied.0.try_into().unwrap()),
            ],
        )
        .await,
        1
    );
    let mut client = Client::connect(broker.addr, &env.ca, &id).await;
    send_text(&mut client, other, 0, b"unaffected").await;
    client.close().await;
    broker.stop().await;
}

async fn settled_over_burn_in_backup(env: Env) {
    settled_over_burn(env, true).await;
}
async fn settled_over_burn_in_original(env: Env) {
    settled_over_burn(env, false).await;
}

/// PRD §19: the server deleted a message, and a copy that did not know of it settled at the same
/// position. No content is left there to compare, neither in the server's own store nor in a
/// `backup` from before the message.
async fn settled_over_burn(env: Env, backup: bool) {
    use rtk_broker::wire::BudgetSettled;
    let id = env.org.identity();
    let broker = env.start(Start::default()).await;
    let mut client = Client::connect(broker.addr, &env.ca, &id).await;
    let space = funded(&mut client, &id).await;
    let request = reserve(&mut client, &id, space).await;
    let other = create_space(&mut client).await;
    client.close().await;
    broker.stop().await;
    let main = Stores::main(&env);
    let restored = older_primary(&env).await;
    // The copy has an authority journal of its own, and shares the evidence.
    let copy = Stores {
        primary: snapshot_store(&env, &main.primary, "copy_primary").await,
        authority: snapshot_store(&env, &main.authority, "copy_authority").await,
        state: "copy".into(),
        ..main.clone()
    };
    let broker = env.start(Start::default()).await;
    let mut client = Client::connect(broker.addr, &env.ca, &id).await;
    let spec = Spec {
        policy_generation: Generation(2),
        ..Spec::text()
    };
    let sent = message(&id, space, 0, &spec, b"deleted");
    let sent = open_or_refusal::<SendAccepted>(&client.call(&sent).await).unwrap();
    let burned = sent.annotation.statement.seq;
    delete_message(&mut client, &sent).await;
    client.close().await;
    broker.stop().await;

    let seed = [random16(), random16()].concat().try_into().unwrap();
    let broker = env.start_with(&copy, seed, Start::default(), None).await;
    let mut client = Client::connect(broker.addr, &env.ca, &id).await;
    let operation = e1_settle(space, request, ApprovalDigest([9; 32]));
    // Each refused attempt takes a later generation, until it passes the server's.
    let mut settled = Err(Outcome::Fenced);
    for _ in 0..8 {
        settled = open_or_refusal::<BudgetSettled>(&client.call(&operation).await);
        if settled.is_ok() {
            break;
        }
    }
    assert_eq!(settled.unwrap().seq, burned);
    client.close().await;
    broker.stop().await;

    let stores = if backup { restored } else { main };
    let broker = env
        .start_with(&stores, env.seed, Start::default(), None)
        .await;
    assert_eq!(broker.mode, rtk_broker::ServingMode::Serving);
    assert_eq!(broker.report.closed_spaces, [(space, burned)]);
    assert_eq!(
        env.query_count_in(
            &stores,
            Db::Primary,
            "SELECT count(*) FROM space_log WHERE space_id=$1 AND seq=$2 AND NOT burned",
            &[
                SqlParam::Bytes(space.as_bytes().to_vec()),
                SqlParam::Int(burned.0.try_into().unwrap()),
            ],
        )
        .await,
        0
    );
    let mut client = Client::connect(broker.addr, &env.ca, &id).await;
    send_text(&mut client, other, 0, b"unaffected").await;
    client.close().await;
    broker.stop().await;
}

async fn repaired_policy(env: Env) {
    repaired_settlement(env, false).await;
}
async fn repaired_end(env: Env) {
    repaired_settlement(env, true).await;
}

/// No intervening command may refresh the actor between the failed apply
/// and the authority decision that repairs it.
async fn repaired_settlement(env: Env, secret: bool) {
    use rtk_broker::wire::{
        AuthorityAck, BudgetSettled, PolicyChange, RevokeSubmit, SecretRevocationAck,
    };
    let state = env.path("broker");
    let config = write_config(&env, &state, "");
    let id = env.org.identity();
    let process = Process::spawn(&config, None, false).await;
    let mut client = Client::connect(process.addr, &env.ca, &id).await;
    let space = funded(&mut client, &id).await;
    let request = reserve(&mut client, &id, space).await;
    client.close().await;
    process.stop().await;
    let backup = older_primary(&env).await;
    let process = Process::spawn(&config, Some("journal.after_append=error"), false).await;
    let mut client = Client::connect(process.addr, &env.ca, &id).await;
    let operation = e1_settle(space, request, ApprovalDigest([9; 32]));
    assert!(open_or_refusal::<BudgetSettled>(&client.call(&operation).await).is_err());
    if secret {
        let revoke = RevokeSubmit {
            id: rtk_proto::RevocationId::from_bytes(random16()),
            target: rtk_proto::RevocationTarget::Secret {
                space,
                handle: rtk_types::SecretHandleId::from_bytes(random16()),
            },
            compromised_since: None,
            requested_at: now(),
        };
        open_or_refusal::<SecretRevocationAck>(&client.call(&revoke).await).unwrap();
    } else {
        let mut policy = rtk_broker::SpacePolicy::new_private(id.principal);
        policy.generation = Generation(3);
        policy.budgets.insert(
            "compute".into(),
            rtk_broker::budget::BudgetSlice {
                ceiling: 1000,
                concurrency: 64,
            },
        );
        open_or_refusal::<AuthorityAck>(&client.call(&PolicyChange { space, policy }).await)
            .unwrap();
    }
    let observed = async |client: &mut Client| {
        let settled = open_or_refusal::<BudgetSettled>(&client.call(&operation).await).unwrap();
        assert!(settled.deduplicated);
        resume(client, space, settled.seq.0).await;
        let delivered = items(client, 1, WAIT).await;
        assert!(matches!(delivered.first(), Some(Item::Notice(_))));
        assert_eq!(delivered[0].seq(), settled.seq.0 + 1);
        delivered[0].annotation().statement.clone()
    };
    let live = observed(&mut client).await;
    client.close().await;
    process.stop().await;
    let config = write_config_for(&env, &state, &backup, &[&env.org.anchor], "");
    let process = Process::spawn(&config, None, false).await;
    assert_eq!(process.mode, "Serving");
    let mut client = Client::connect(process.addr, &env.ca, &id).await;
    let restored = observed(&mut client).await;
    assert!(live.same_item(&restored), "{live:?} and {restored:?}");
    client.close().await;
    process.stop().await;
}
