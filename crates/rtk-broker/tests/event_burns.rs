//! Burns that wait for an event (PRD §8.4–§8.6): the sequencer sees the event in signed headers
//! and receipts, burns what waited for it, and publishes what lets a member check the burn.
mod common;
use common::*;
use rtk_proto::{
    BurnAuthorization, Frame, HeaderBurnClass, Issuer, Receipt, ReceiptKind, ReceiptSubject,
    Receipts, SendAccepted, Signed, StateChange,
};
use rtk_retention::request::RequestTimeline;
use rtk_types::{
    BurnClass, BurnTrigger, DurationMs, EffectClass, Generation, Kind, MessageRef, OpClass,
    Outcome, RequestId, SpaceId, Timestamp, defaults,
};
use std::sync::Arc;

on_both! {
    a_local_burn_clears_only_one_queue_even_after_restore => local_burn;
    a_conflicting_sender_closes_only_one_space => conflicting_sender;
    a_deletion_cannot_erase_another_message_at_its_position => conflicting_burn;
    a_policy_cannot_take_another_messages_position => conflicting_policy;
    a_conflicting_close_closes_only_one_space => conflicting_close;
    a_backup_between_commit_and_publication_accounts_for_both_notices => pending_notice;
    a_deferred_secret_end_keeps_its_signed_time => deferred_end;
    two_decisions_for_one_position_close_only_one_space => claimed_twice;
    replay_counts_each_missing_message_once_across_restart => several_burns;
    a_gap_closes_its_space_and_applies_every_later_decision => lost_before_burn;
    a_member_removed_behind_a_gap_stays_removed => removed_behind_gap;
    a_space_closed_by_a_gap_still_deletes_and_answers_repeats => closed_still_decides;
    receipts_behind_a_backup_leave_no_gap => receipts_restored;
    published_receipts_survive_a_restart_before_the_burn_floor => restart_before_floor;
    a_restored_server_issues_the_same_deletion_notices_again => same_notices;
    replay_reserves_the_deleted_message_number => restored_burn;
    a_lost_predecessor_of_a_close_closes_only_its_space => lost_before_close;
    idle_feed_time_and_claims_survive_clock_rollback => idle_feed;
    editors_cannot_extend_a_projected_right => editor;
    publication_rechecks_an_already_closed_request => resume_request;
    deletions_wait_for_the_sealed_hold_across_role_publication => hold;
    held_joined_wake_resumes_as_header_then_progresses => held_join;
    a_raise_without_publication_still_expires_and_withholds => abandoned;
    expired_authority_cannot_burn_or_close => ends;
    a_clock_step_back_does_not_predate_the_message => rollback;
    published_rights_end_at_the_deadline => rights_end;
    repeated_close_does_not_resolve_a_dispute => repeated_close;
    evidence_burns_only_after_the_dispute_window => dispute_close;
    evidence_burns_after_the_windows_its_request_states => stated_windows;
    a_closed_space_takes_nothing_new_and_stays_closed => space_close;
    acknowledgments_burn_when_the_last_recipient_gave_one => after_ack;
}

fn burns_on(header: &mut rtk_proto::PublicHeader, trigger: BurnTrigger) {
    header.burn_class = HeaderBurnClass {
        triggers: BurnClass::new([trigger]),
        hide_until_floor: false,
    };
}

async fn post(
    client: &mut Client,
    space: SpaceId,
    epoch: u64,
    spec: &Spec,
    alter: impl FnOnce(&mut rtk_proto::PublicHeader),
) -> Result<SendAccepted, Outcome> {
    let id = client.id.clone();
    let header = altered_header(&id, space, spec, b"event burn", alter);
    open_or_refusal(
        &client
            .call(&message_with(header, space, epoch, b"event burn"))
            .await,
    )
}

fn sequenced(accepted: &SendAccepted) -> (MessageRef, Timestamp) {
    let annotation = &accepted.annotation.statement;
    (annotation.message_ref(), annotation.delivered_at)
}

/// The authorization `target` burned under, if it burned.
async fn burned(
    client: &mut Client,
    broker: &rtk_crypto::VerifyingKey,
    target: MessageRef,
) -> Option<BurnAuthorization> {
    let page = feed_page(client, broker, target.space).await;
    page.entries.iter().find_map(|entry| {
        let (tombstone, _) = entry.verify(broker).unwrap().proof.as_ref()?;
        assert!(tombstone.statement.time <= page.head.statement.at);
        (tombstone.statement.seq == target.seq)
            .then(|| tombstone.statement.burn_authorization.clone())
    })
}
async fn burns(
    client: &mut Client,
    broker: &rtk_crypto::VerifyingKey,
    target: MessageRef,
) -> BurnAuthorization {
    tokio::time::timeout(WAIT, async {
        loop {
            if let Some(authorization) = burned(client, broker, target).await {
                break authorization;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the burn is published")
}

/// Long enough for the sequencer's maintenance to have run.
async fn settle() {
    tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
}

async fn repeated_close(env: Env) {
    let clock = Arc::new(rtk_env::ManualClock::new(now()));
    let broker = env
        .start(Start {
            clock: Some(clock.clone()),
            ..Start::default()
        })
        .await;
    let id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut owner).await;
    let request = Spec::request(EffectClass::E1);
    let sent = post(&mut owner, space, 0, &request, |header| {
        burns_on(header, BurnTrigger::OnDisputeClose)
    })
    .await
    .unwrap();
    let target = sequenced(&sent).0;
    for (change, generation) in [
        (StateChange::Claim, 1),
        (StateChange::DeadLetter, 1),
        (StateChange::Dispute, 0),
        (StateChange::DeadLetter, 1),
    ] {
        let spec = Spec::claim(request.request, change, Generation(generation));
        post(&mut owner, space, 0, &spec, |_| {}).await.unwrap();
        clock.advance(DurationMs::from_secs(1));
    }
    owner.close().await;
    clock.advance(DurationMs::from_days(45));
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    settle().await;
    assert_eq!(burned(&mut owner, &broker.key, target).await, None);
    let resolve = Spec::claim(request.request, StateChange::ResolveDispute, Generation(0));
    post(&mut owner, space, 0, &resolve, |_| {}).await.unwrap();
    burns(&mut owner, &broker.key, target).await;
    owner.close().await;
}

/// PRD §6.5, §8.4 `on-dispute-close`: evidence outlives the operational close. Its burn follows
/// the acceptance and the dispute window, and an open dispute holds it.
async fn dispute_close(env: Env) {
    let clock = Arc::new(rtk_env::ManualClock::new(now()));
    let broker = env
        .start(Start {
            clock: Some(clock.clone()),
            ..Start::default()
        })
        .await;
    let id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut owner).await;
    let mut timelines = Vec::new();
    for _ in 0..2 {
        let spec = Spec::request(EffectClass::E1);
        let sent = post(&mut owner, space, 0, &spec, |header| {
            burns_on(header, BurnTrigger::OnDisputeClose)
        })
        .await
        .unwrap();
        let mut timeline = RequestTimeline::default();
        for (change, generation) in [
            (StateChange::Claim, 1),
            (StateChange::Complete, 1),
            (StateChange::Accept, 0),
        ] {
            let spec = Spec::claim(spec.request, change, Generation(generation));
            let accepted = post(&mut owner, space, 0, &spec, |_| {}).await.unwrap();
            let (statement, at) = sequenced(&accepted);
            timeline.record(change, statement.header_digest, at);
            clock.advance(DurationMs::from_secs(1));
        }
        timelines.push((spec.request, sequenced(&sent).0, timeline));
    }
    let [(calm, quiet, accepted), (contested, disputed, mut timeline)] =
        <[_; 2]>::try_from(timelines).unwrap();
    let dispute = Spec::claim(contested, StateChange::Dispute, Generation(0));
    let statement = post(&mut owner, space, 0, &dispute, |_| {}).await.unwrap();
    let (reference, at) = sequenced(&statement);
    timeline.record(StateChange::Dispute, reference.header_digest, at);

    // Within the window nothing burns.
    clock.advance(DurationMs::from_millis(
        defaults::DISPUTE_WINDOW.as_millis() - 60_000,
    ));
    owner.close().await;
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    settle().await;
    for target in [quiet, disputed] {
        assert_eq!(burned(&mut owner, &broker.key, target).await, None);
    }
    clock.advance(DurationMs::from_secs(120));
    let authorization = burns(&mut owner, &broker.key, quiet).await;
    let closure = accepted
        .closure(calm, BurnTrigger::OnDisputeClose, clock_now(&clock))
        .unwrap()
        .unwrap();
    assert_eq!(authorization, closure.authorization());
    settle().await;
    assert_eq!(burned(&mut owner, &broker.key, disputed).await, None);

    // Resolving the dispute closes it.
    let resolve = Spec::claim(contested, StateChange::ResolveDispute, Generation(0));
    let statement = post(&mut owner, space, 0, &resolve, |_| {}).await.unwrap();
    let (reference, at) = sequenced(&statement);
    timeline.record(StateChange::ResolveDispute, reference.header_digest, at);
    let authorization = burns(&mut owner, &broker.key, disputed).await;
    let closure = timeline
        .closure(contested, BurnTrigger::OnDisputeClose, clock_now(&clock))
        .unwrap()
        .unwrap();
    assert_eq!(authorization, closure.authorization());
    owner.close().await;
    broker.stop().await;
}

/// PRD §6.5, §25 C1: the server counts what the request's signed header says.
async fn stated_windows(env: Env) {
    let clock = Arc::new(rtk_env::ManualClock::new(now()));
    let broker = env
        .start(Start {
            clock: Some(clock.clone()),
            ..Start::default()
        })
        .await;
    let id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut owner).await;
    let windows = rtk_types::ClosingWindows {
        acceptance: DurationMs::from_days(1),
        dispute: DurationMs::from_days(2),
    };
    let request = Spec::request(EffectClass::E1);
    let sent = post(&mut owner, space, 0, &request, |header| {
        burns_on(header, BurnTrigger::OnDisputeClose);
        header.claimed_state_change = Some(StateChange::Submit(windows));
    })
    .await
    .unwrap();
    for change in [StateChange::Claim, StateChange::Complete] {
        let spec = Spec::claim(request.request, change, Generation(1));
        post(&mut owner, space, 0, &spec, |_| {}).await.unwrap();
    }
    let target = sequenced(&sent).0;
    for (waited, gone) in [
        (
            DurationMs::from_days(3).saturating_sub(DurationMs::from_mins(1)),
            false,
        ),
        (DurationMs::from_mins(2), true),
    ] {
        clock.advance(waited);
        owner.close().await;
        owner = Client::connect(broker.addr, &env.ca, &id).await;
        if gone {
            burns(&mut owner, &broker.key, target).await;
        } else {
            settle().await;
            assert_eq!(burned(&mut owner, &broker.key, target).await, None);
        }
    }
    owner.close().await;
    broker.stop().await;
}

fn clock_now(clock: &rtk_env::ManualClock) -> Timestamp {
    rtk_env::Clock::now(clock)
}

fn close_statement() -> Spec {
    Spec {
        kind: Kind::Control,
        op_class: OpClass::Control,
        claim: Some((StateChange::CloseSpace, Generation(0))),
        request: RequestId::from_bytes(random16()),
        ..Spec::text()
    }
}

async fn rights_end(env: Env) {
    use rtk_broker::wire::{AuthorityAck, BurnSubmit, PolicyChange};
    let clock = Arc::new(rtk_env::ManualClock::new(now()));
    let broker = env
        .start(Start {
            clock: Some(clock.clone()),
            ..Start::default()
        })
        .await;
    let id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let mut member = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let (space, _) = space_with(&mut owner, &mut [&mut member]).await;
    let first = send_text(&mut owner, space, 1, b"one").await;
    let second = send_text(&mut owner, space, 1, b"two").await;
    let until = clock_now(&clock).saturating_add(DurationMs::from_secs(1));
    let mut policy = rtk_broker::SpacePolicy::new_private(id.principal);
    policy.generation = Generation(2);
    let rights = ["burn", "space:admin"].map(|name| rtk_policy::Right::new(name).unwrap());
    policy
        .roles
        .get_mut("member")
        .unwrap()
        .extend(rights.clone());
    policy.expires.insert(
        member.id.principal,
        rights.map(|right| (right, until)).into(),
    );
    open_or_refusal::<AuthorityAck>(&owner.call(&PolicyChange { space, policy }).await).unwrap();
    let by = member.id.clone();
    let burn = |sent: &SendAccepted| BurnSubmit {
        request: Signed::sign(
            rtk_proto::BurnRequest {
                requester: by.device,
                requested_at: clock_now(&clock),
                target: sequenced(sent).0,
            },
            &by.key,
        )
        .unwrap(),
    };
    open_or_refusal::<AuthorityAck>(&member.call(&burn(&first)).await).unwrap();
    clock.set(until);
    let denied = open_or_refusal::<AuthorityAck>(&member.call(&burn(&second)).await);
    let mut close = close_statement();
    close.policy_generation = Generation(2);
    let closed = post(&mut member, space, 1, &close, |_| {}).await;
    assert_eq!(denied.unwrap_err(), Outcome::PolicyDenied);
    assert_eq!(closed, Err(Outcome::PolicyDenied));
    post(&mut owner, space, 1, &close, |_| {}).await.unwrap();
    owner.close().await;
    member.close().await;
    broker.stop().await;
}

/// PRD §8.4 `on-space-close`: the signed statement closes the space for good, whoever sends next
/// and whatever becomes of the broker process.
async fn space_close(env: Env) {
    let broker = env.start(Start::default()).await;
    let (id, guest) = (env.org.identity(), env.org.identity());
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let mut member = Client::connect(broker.addr, &env.ca, &guest).await;
    let (space, _) = space_with(&mut owner, &mut [&mut member]).await;
    let brief = post(&mut owner, space, 1, &Spec::text(), |header| {
        burns_on(header, BurnTrigger::OnSpaceClose)
    })
    .await
    .unwrap();
    let kept = post(&mut owner, space, 1, &Spec::text(), |_| {})
        .await
        .unwrap();
    // A member without `space:admin` closes nothing, and a statement that some members would not
    // get is none.
    assert_eq!(
        post(&mut member, space, 1, &close_statement(), |_| {}).await,
        Err(Outcome::PolicyDenied)
    );
    let mut partial = close_statement();
    partial.audience = rtk_proto::Audience::Principals([id.principal].into());
    assert_eq!(
        post(&mut owner, space, 1, &partial, |_| {}).await,
        Err(Outcome::HeaderMismatch)
    );
    owner.close().await;
    member.close().await;
    broker.stop().await;
    let restored = older_primary(&env).await;
    let broker = env.start(Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let mut member = Client::connect(broker.addr, &env.ca, &guest).await;
    let closed = post(&mut owner, space, 1, &close_statement(), |_| {})
        .await
        .unwrap();
    assert_eq!(
        burns(&mut member, &broker.key, sequenced(&brief).0).await,
        BurnAuthorization::SpaceClose {
            close_statement: *closed.annotation.statement.header_digest.as_bytes(),
        }
    );
    assert_eq!(
        burned(&mut member, &broker.key, sequenced(&kept).0).await,
        None
    );
    owner.close().await;
    member.close().await;
    broker.stop().await;

    let broker = env
        .start_with(&restored, env.seed, Start::default(), None)
        .await;
    let mut offline = Client::connect(broker.addr, &env.ca, &guest).await;
    resume(&mut offline, space, sequenced(&kept).0.seq.0).await;
    // Catch-up applies the burn feed first (PRD §8.5), so the later burn arrives before the close.
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        let frame = offline.next(left).await.expect("the replayed close");
        let item = Item::from_frame(&frame).unwrap();
        if item
            .annotation()
            .statement
            .same_item(&closed.annotation.statement)
        {
            break;
        }
    }
    offline.close().await;
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    for spec in [Spec::text(), close_statement()] {
        assert_eq!(
            post(&mut owner, space, 1, &spec, |_| {}).await,
            Err(Outcome::PolicyDenied)
        );
    }
    let stranger = env.org.identity();
    let reply = owner
        .call(&commit(&id, space, 1, Generation(1), &[&stranger], &[]))
        .await;
    assert_eq!(refused(&reply), Outcome::PolicyDenied);
    owner.close().await;
    broker.stop().await;
}

/// PRD §8.4 `after-ack`: every recipient endpoint, and nobody else, decides. A recipient that
/// leaves no longer holds the burn up.
async fn restart_before_floor(env: Env) {
    let (owner, reader) = (env.org.identity(), env.org.identity());
    let clock = Arc::new(rtk_env::ManualClock::new(now()));
    let start = || Start {
        clock: Some(clock.clone()),
        ..Start::default()
    };
    let broker = env.start(start()).await;
    let mut sender = Client::connect(broker.addr, &env.ca, &owner).await;
    let mut recipient = Client::connect(broker.addr, &env.ca, &reader).await;
    let (space, _) = space_with(&mut sender, &mut [&mut recipient]).await;
    let floor = DurationMs::from_mins(1);
    let sent = post(&mut sender, space, 1, &Spec::text(), |header| {
        burns_on(header, BurnTrigger::AfterAck);
        header.retention_class =
            rtk_types::RetentionClass::new(floor, Some(DurationMs::from_hours(1))).unwrap();
        header.burn_class.hide_until_floor = true;
    })
    .await
    .unwrap();
    let (target, at) = sequenced(&sent);
    let receipt = Signed::sign(
        Receipt::new(
            ReceiptKind::AcknowledgedByAgent,
            ReceiptSubject::Message(target),
            Issuer::Device(reader.device),
            clock_now(&clock),
        )
        .unwrap(),
        &reader.key,
    )
    .unwrap();
    let digest = rtk_retention::integrity::receipt_digest(&receipt).unwrap();
    recipient
        .call(&Receipts {
            receipts: vec![receipt],
        })
        .await;
    recipient.close().await;
    sender.close().await;
    let position = target.seq.0 + 1;
    let before = notices(&env, &broker, &reader, space, position).await;
    broker.stop().await;

    let due = at.saturating_add(floor);
    clock.set(due.checked_sub(DurationMs::from_millis(1)).unwrap());
    let broker = env.start(start()).await;
    let after = notices(&env, &broker, &reader, space, position).await;
    assert!(before[&position].same_item(&after[&position]));
    let mut sender = Client::connect(broker.addr, &env.ca, &owner).await;
    assert_eq!(burned(&mut sender, &broker.key, target).await, None);
    use rtk_broker::wire::{KeptReports, Report, ReportsRead};
    let read = ReportsRead { space, taken: 0 };
    let page: KeptReports = open_or_refusal(&sender.call(&read).await).unwrap();
    let mut hidden = 0;
    for report in page.reports {
        if let Report::Receipt(signed) = report
            && matches!(signed.statement.issuer(), Issuer::Broker(_))
            && signed.statement.subject() == &ReceiptSubject::Message(target)
        {
            let receipt = signed.verify(&broker.key).unwrap();
            assert_eq!(receipt.hidden_until(), Some(due));
            assert!(!receipt.claims_deletion());
            hidden += 1;
        }
    }
    assert_eq!(hidden, 1);
    clock.set(due);
    let BurnAuthorization::AcknowledgmentBased { acknowledgments } =
        burns(&mut sender, &broker.key, target).await
    else {
        panic!("the published receipt must still authorize the burn");
    };
    assert_eq!(acknowledgments.into_iter().collect::<Vec<_>>(), [digest]);
    let page: KeptReports = open_or_refusal(&sender.call(&read).await).unwrap();
    assert!(page.reports.iter().any(|report| matches!(report,
        Report::Receipt(signed) if signed.verify(&broker.key).is_ok_and(|receipt|
            receipt.claims_deletion() && receipt.subject() == &ReceiptSubject::Message(target)
                && receipt.observed_at() >= due))));
    sender.close().await;
    broker.stop().await;
}

async fn after_ack(env: Env) {
    let broker = env.start(Start::default()).await;
    let ids: Vec<Identity> = (0..3).map(|_| env.org.identity()).collect();
    let mut owner = Client::connect(broker.addr, &env.ca, &ids[0]).await;
    let mut one = Client::connect(broker.addr, &env.ca, &ids[1]).await;
    let mut two = Client::connect(broker.addr, &env.ca, &ids[2]).await;
    let (space, _) = space_with(&mut owner, &mut [&mut one, &mut two]).await;
    let mut targets = Vec::new();
    for _ in 0..2 {
        let sent = post(&mut owner, space, 1, &Spec::text(), |header| {
            burns_on(header, BurnTrigger::AfterAck)
        })
        .await
        .unwrap();
        targets.push(sequenced(&sent).0);
    }
    let acknowledge = async |client: &mut Client, target: MessageRef| {
        let receipt = Signed::sign(
            Receipt::new(
                ReceiptKind::AcknowledgedByAgent,
                ReceiptSubject::Message(target),
                Issuer::Device(client.id.device),
                now(),
            )
            .unwrap(),
            &client.id.key,
        )
        .unwrap();
        client
            .call(&Receipts {
                receipts: vec![receipt.clone()],
            })
            .await;
        receipt
    };
    // The sender's own acknowledgment counts for nothing.
    acknowledge(&mut owner, targets[0]).await;
    let first = acknowledge(&mut one, targets[0]).await;
    acknowledge(&mut one, targets[1]).await;
    settle().await;
    for target in &targets {
        assert_eq!(burned(&mut owner, &broker.key, *target).await, None);
    }
    let second = acknowledge(&mut two, targets[0]).await;
    let BurnAuthorization::AcknowledgmentBased { acknowledgments } =
        burns(&mut owner, &broker.key, targets[0]).await
    else {
        panic!("the acknowledgments authorize the burn");
    };
    let expected: std::collections::BTreeSet<_> = [first, second]
        .iter()
        .map(|receipt| rtk_retention::integrity::receipt_digest(receipt).unwrap())
        .collect();
    assert_eq!(
        acknowledgments
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>(),
        expected
    );
    assert_eq!(burned(&mut owner, &broker.key, targets[1]).await, None);
    let left = owner
        .call(&commit(
            &ids[0],
            space,
            1,
            Generation(1),
            &[],
            &[ids[2].device],
        ))
        .await;
    open_or_refusal::<SendAccepted>(&left).unwrap();
    burns(&mut owner, &broker.key, targets[1]).await;
    owner.close().await;
    one.close().await;
    two.close().await;
    broker.stop().await;
}

/// PRD §8.4, §19: the receipts of an `after-ack` message have a notice of their own before that of
/// its deletion. The journal places both, so a backup from before them restores the whole log.
async fn receipts_restored(env: Env) {
    let (id, guest) = (env.org.identity(), env.org.identity());
    let broker = env.start(Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let mut member = Client::connect(broker.addr, &env.ca, &guest).await;
    let (space, _) = space_with(&mut owner, &mut [&mut member]).await;
    let sent = post(&mut owner, space, 1, &Spec::text(), |header| {
        burns_on(header, BurnTrigger::AfterAck)
    })
    .await
    .unwrap();
    let target = sequenced(&sent).0;
    owner.close().await;
    member.close().await;
    broker.stop().await;
    let restored = older_primary(&env).await;

    let broker = env.start(Start::default()).await;
    let mut member = Client::connect(broker.addr, &env.ca, &guest).await;
    let receipt = Signed::sign(
        Receipt::new(
            ReceiptKind::AcknowledgedByAgent,
            ReceiptSubject::Message(target),
            Issuer::Device(guest.device),
            now(),
        )
        .unwrap(),
        &guest.key,
    )
    .unwrap();
    member
        .call(&Receipts {
            receipts: vec![receipt],
        })
        .await;
    burns(&mut member, &broker.key, target).await;
    settle().await;
    member.close().await;
    let through = target.seq.0 + 2;
    let first = notices(&env, &broker, &guest, space, through).await;
    broker.stop().await;

    let broker = env
        .start_with(&restored, env.seed, Start::default(), None)
        .await;
    assert_eq!(broker.report.closed_spaces, []);
    let again = notices(&env, &broker, &guest, space, through).await;
    for seq in [through - 1, through] {
        assert!(
            first[&seq].same_item(&again[&seq]),
            "{first:?} and {again:?}"
        );
    }
    broker.stop().await;
}

async fn rollback(env: Env) {
    use rtk_broker::wire::{AuthorityAck, BurnSubmit};
    let start = now();
    let clock = Arc::new(rtk_env::ManualClock::new(start));
    let broker = env
        .start(Start {
            clock: Some(clock.clone()),
            ..Start::default()
        })
        .await;
    let id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut owner).await;
    clock.advance(DurationMs::from_secs(5));
    let sent = send_text(&mut owner, space, 0, b"before rollback").await;
    let (target, requested_at) = sequenced(&sent);
    assert!(requested_at > start);
    clock.set(start);
    let request = Signed::sign(
        rtk_proto::BurnRequest {
            target,
            requester: id.device,
            requested_at,
        },
        &id.key,
    )
    .unwrap();
    open_or_refusal::<AuthorityAck>(
        &owner
            .call(&BurnSubmit {
                request: request.clone(),
            })
            .await,
    )
    .unwrap();
    assert_eq!(
        burns(&mut owner, &broker.key, target).await,
        BurnAuthorization::Explicit(request)
    );
    owner.close().await;
    broker.stop().await;
}

async fn ends(env: Env) {
    use rtk_broker::wire::{BurnSubmit, SpaceCreate, SpaceCreated};
    let clock = Arc::new(rtk_env::ManualClock::new(now()));
    let broker = env
        .start(Start {
            clock: Some(clock.clone()),
            ..Start::default()
        })
        .await;
    let id = env.org.identity();
    let writer = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let mut member = Client::connect(broker.addr, &env.ca, &writer).await;
    let space = SpaceId::from_bytes(random16());
    let mut policy = rtk_broker::SpacePolicy::new_private(id.principal);
    let end = clock_now(&clock).saturating_add(DurationMs::from_secs(10));
    policy.expires.insert(
        id.principal,
        ["burn", "space:admin"]
            .map(|name| (rtk_policy::Right::new(name).unwrap(), end))
            .into(),
    );
    open_or_refusal::<SpaceCreated>(
        &owner
            .call(&SpaceCreate {
                space,
                epoch: 0,
                policy,
                retention: None,
            })
            .await,
    )
    .unwrap();
    let joined = add_members(&mut owner, space, 0, &[&writer]).await;
    resume(&mut member, space, 0).await;
    items_through(&mut member, joined, WAIT).await;
    let target = send_text(&mut member, space, 1, b"retained")
        .await
        .annotation
        .statement
        .message_ref();
    clock.set(end);
    let mut replacement = rtk_broker::SpacePolicy::new_private(id.principal);
    replacement.generation = Generation(2);
    assert_eq!(
        refused(
            &owner
                .call(&rtk_broker::wire::PolicyChange {
                    space,
                    policy: replacement
                })
                .await
        ),
        Outcome::PolicyDenied
    );
    let request = Signed::sign(
        rtk_proto::BurnRequest {
            target,
            requester: id.device,
            requested_at: end,
        },
        &id.key,
    )
    .unwrap();
    assert_eq!(
        refused(&owner.call(&BurnSubmit { request }).await),
        Outcome::PolicyDenied
    );
    assert_eq!(
        post(&mut owner, space, 1, &close_statement(), |_| {}).await,
        Err(Outcome::PolicyDenied)
    );
    assert_eq!(burned(&mut member, &broker.key, target).await, None);
    owner.close().await;
    member.close().await;
    broker.stop().await;
}

async fn hold(env: Env) {
    use rtk_broker::wire::{AuthorityAck, BurnSubmit, PolicyChange};
    let broker = env.start(Start::default()).await;
    let id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut owner).await;
    let target = send_text(&mut owner, space, 0, b"held")
        .await
        .annotation
        .statement
        .message_ref();
    let mut spec = close_statement();
    spec.claim = Some((
        StateChange::RaiseRetentionFloor(DurationMs::from_secs(60)),
        Generation(0),
    ));
    post(&mut owner, space, 0, &spec, |_| {}).await.unwrap();
    let request = BurnSubmit {
        request: Signed::sign(
            rtk_proto::BurnRequest {
                target,
                requester: id.device,
                requested_at: now(),
            },
            &id.key,
        )
        .unwrap(),
    };
    assert_eq!(
        refused(&owner.call(&request).await),
        Outcome::BurnConflictsRetentionFloor
    );
    let mut policy = rtk_broker::SpacePolicy::new_private(id.principal);
    policy.generation = Generation(2);
    open_or_refusal::<AuthorityAck>(
        &owner
            .call(&PolicyChange {
                space,
                policy: policy.clone(),
            })
            .await,
    )
    .unwrap();
    assert_eq!(
        refused(&owner.call(&request).await),
        Outcome::BurnConflictsRetentionFloor
    );
    policy.generation = Generation(3);
    let change = rtk_broker::retention_policy::Change {
        through: None,
        policy: PolicyChange { space, policy },
        retention: rtk_types::RetentionClass::new(DurationMs::from_secs(60), None).unwrap(),
    };
    let frame = owner.corr_frame(Frame {
        cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
        op: "retention.policy".into(),
        corr: 0,
        body: rtk_codec::to_vec(&Signed::sign(change, &id.key).unwrap()).unwrap(),
    });
    open_or_refusal::<AuthorityAck>(&owner.call_frame(frame).await).unwrap();
    assert_eq!(
        refused(&owner.call(&request).await),
        Outcome::BurnConflictsRetentionFloor
    );
    assert_eq!(burned(&mut owner, &broker.key, target).await, None);
    owner.close().await;
    broker.stop().await;
}

// PRD §8.3 and §11.5. First prove the stored row carries a joined wake.
// A trigger during the floor must still allow the cursor to move past it.
async fn held_join(env: Env) {
    use rtk_types::WakeLevel;
    let clock = Arc::new(rtk_env::ManualClock::new(now()));
    let broker = env
        .start(Start {
            clock: Some(clock.clone()),
            ..Start::default()
        })
        .await;
    let id = env.org.identity();
    let reader = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut owner).await;
    add_members(&mut owner, space, 0, &[&reader]).await;
    let wake = || Spec::text().wake(WakeLevel::Urgent, [reader.principal]);
    let first = post(&mut owner, space, 1, &wake(), |_| {}).await.unwrap();
    let second = post(&mut owner, space, 1, &wake(), |header| {
        burns_on(
            header,
            BurnTrigger::AfterDuration {
                after: DurationMs::from_secs(5),
            },
        )
    })
    .await
    .unwrap();
    let mut change = close_statement();
    change.claim = Some((
        StateChange::RaiseRetentionFloor(DurationMs::from_secs(10)),
        Generation(0),
    ));
    let marker = post(&mut owner, space, 1, &change, |_| {}).await.unwrap();
    let extra = [rtk_types::capabilities::WAKE_JOIN.parse().unwrap()];
    let mut client = Client::connect_offering(broker.addr, &env.ca, &reader, &extra).await;
    let after = sequenced(&first).0.seq;
    let read = rtk_proto::CursorRead {
        space,
        after,
        max: 1,
    };
    let proof: rtk_proto::JoinedDelivery = client.call(&read).await.open().unwrap();
    assert_eq!(
        proof.join.verify(&broker.key).unwrap().message,
        sequenced(&second).0
    );
    clock.advance(DurationMs::from_secs(8));
    resume(&mut client, space, after.0).await;
    let hidden: rtk_proto::Deliver = client.next(WAIT).await.unwrap().open().unwrap();
    assert_eq!(
        hidden.annotation.statement.message_ref(),
        sequenced(&second).0
    );
    assert!(hidden.mls.is_empty());
    let next: rtk_proto::Deliver = client.next(WAIT).await.unwrap().open().unwrap();
    assert_eq!(
        next.annotation.statement.message_ref(),
        sequenced(&marker).0
    );
    client.close().await;
    owner.close().await;
    broker.stop().await;
}

async fn abandoned(env: Env) {
    let clock = Arc::new(rtk_env::ManualClock::new(now()));
    let broker = env
        .start(Start {
            clock: Some(clock.clone()),
            ..Start::default()
        })
        .await;
    let id = env.org.identity();
    let reader = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let mut member = Client::connect(broker.addr, &env.ca, &reader).await;
    let (space, joined) = space_with(&mut owner, &mut [&mut member]).await;
    member.close().await;
    let after = DurationMs::from_secs(5);
    let send = |h: &mut rtk_proto::PublicHeader| burns_on(h, BurnTrigger::AfterDuration { after });
    let older = post(&mut owner, space, 1, &Spec::text(), send)
        .await
        .unwrap();
    clock.advance(DurationMs::from_secs(3));
    let recent = post(&mut owner, space, 1, &Spec::text(), send)
        .await
        .unwrap();
    let mut change = close_statement();
    change.claim = Some((
        StateChange::RaiseRetentionFloor(DurationMs::from_secs(10)),
        Generation(0),
    ));
    let marker = post(&mut owner, space, 1, &change, |_| {}).await.unwrap();
    owner.close().await;
    clock.advance(DurationMs::from_secs(8));
    let mut member = Client::connect(broker.addr, &env.ca, &reader).await;
    resume(&mut member, space, joined).await;
    let received = items_through(&mut member, sequenced(&marker).0.seq.0, WAIT).await;
    assert!(received.iter().any(|item| matches!(item, Item::Message(d) if d.annotation.statement.seq == sequenced(&recent).0.seq && d.mls.is_empty())));
    assert!(!received.iter().any(|item| matches!(item, Item::Message(d) if d.annotation.statement.seq <= sequenced(&recent).0.seq && !d.mls.is_empty())));
    assert!(matches!(
        burns(&mut member, &broker.key, sequenced(&older).0).await,
        BurnAuthorization::TimeBased { .. }
    ));
    assert_eq!(
        burned(&mut member, &broker.key, sequenced(&recent).0).await,
        None
    );
    clock.advance(DurationMs::from_secs(2));
    assert!(matches!(
        burns(&mut member, &broker.key, sequenced(&recent).0).await,
        BurnAuthorization::TimeBased { .. }
    ));
    member.close().await;
    broker.stop().await;
}

async fn resume_request(env: Env) {
    use rtk_broker::wire::{AuthorityAck, PolicyChange};
    let clock = Arc::new(rtk_env::ManualClock::new(now()));
    let broker = env
        .start(Start {
            clock: Some(clock.clone()),
            ..Start::default()
        })
        .await;
    let id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut owner).await;
    let spec = Spec::request(EffectClass::E1);
    let sent = post(&mut owner, space, 0, &spec, |header| {
        burns_on(header, BurnTrigger::OnOperationalClose);
        header.retention_class =
            rtk_types::RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_days(1)))
                .unwrap();
    })
    .await
    .unwrap();
    let target = sequenced(&sent).0;
    let mut marker = close_statement();
    marker.claim = Some((
        StateChange::RaiseRetentionFloor(DurationMs::from_secs(60)),
        Generation(0),
    ));
    post(&mut owner, space, 0, &marker, |_| {}).await.unwrap();
    let cancel = Spec::claim(spec.request, StateChange::Cancel, Generation(0));
    let end = post(&mut owner, space, 0, &cancel, |_| {}).await.unwrap();
    settle().await;
    assert_eq!(burned(&mut owner, &broker.key, target).await, None);
    let mut policy = rtk_broker::SpacePolicy::new_private(id.principal);
    policy.generation = Generation(2);
    let change = rtk_broker::retention_policy::Change {
        through: Some(sequenced(&end).0.seq),
        policy: PolicyChange { space, policy },
        retention: rtk_types::RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_days(2)))
            .unwrap(),
    };
    // A concurrent publisher had read the earlier request, not the hold.
    let stale = rtk_broker::retention_policy::Change {
        through: Some(target.seq),
        ..change.clone()
    };
    let frame = owner.corr_frame(Frame {
        cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
        op: "retention.policy".into(),
        corr: 0,
        body: rtk_codec::to_vec(&Signed::sign(stale, &id.key).unwrap()).unwrap(),
    });
    assert_eq!(
        refused(&owner.call_frame(frame).await),
        Outcome::PolicyInputStale
    );
    assert_eq!(burned(&mut owner, &broker.key, target).await, None);
    let frame = owner.corr_frame(Frame {
        cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
        op: "retention.policy".into(),
        corr: 0,
        body: rtk_codec::to_vec(&Signed::sign(change, &id.key).unwrap()).unwrap(),
    });
    open_or_refusal::<AuthorityAck>(&owner.call_frame(frame).await).unwrap();
    let result = burns(&mut owner, &broker.key, target).await;
    owner.close().await;
    broker.stop().await;
    assert_eq!(
        result,
        BurnAuthorization::RequestClose {
            transitions: vec![sequenced(&end).0.header_digest],
            acceptance_or_lapse: None,
            window_end: None,
        }
    );
}

async fn editor(env: Env) {
    use rtk_broker::policy::Departure;
    use rtk_broker::wire::{AuthorityAck, PolicyChange};
    let clock = Arc::new(rtk_env::ManualClock::new(now()));
    let broker = env
        .start(Start {
            clock: Some(clock.clone()),
            ..Start::default()
        })
        .await;
    let id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let mut editor = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut reader = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let (space, _) = space_with(&mut owner, &mut [&mut editor, &mut reader]).await;
    let until = clock_now(&clock).saturating_add(DurationMs::from_secs(20));
    let burn = rtk_policy::Right::new("burn").unwrap();
    let edit = rtk_policy::Right::new("role:edit").unwrap();
    let grants = Departure {
        conferred: [burn.clone(), edit].into(),
        ..Default::default()
    };
    let mut base = rtk_broker::SpacePolicy::new_private(id.principal)
        .with_departures(&[(editor.id.principal, grants.clone())].into());
    base.generation = Generation(2);
    base.expires
        .insert(editor.id.principal, [(burn.clone(), until)].into());
    open_or_refusal::<AuthorityAck>(
        &owner
            .call(&PolicyChange {
                space,
                policy: base.clone(),
            })
            .await,
    )
    .unwrap();
    let mut policy = base.with_departures(
        &[
            (editor.id.principal, grants),
            (
                reader.id.principal,
                Departure {
                    conferred: [burn.clone()].into(),
                    ..Default::default()
                },
            ),
        ]
        .into(),
    );
    policy.generation = Generation(3);
    policy.expires = base.expires;
    assert_eq!(
        refused(
            &editor
                .call(&PolicyChange {
                    space,
                    policy: policy.clone()
                })
                .await
        ),
        Outcome::PolicyDenied
    );
    policy
        .expires
        .insert(reader.id.principal, [(burn.clone(), until)].into());
    open_or_refusal::<AuthorityAck>(
        &editor
            .call(&PolicyChange {
                space,
                policy: policy.clone(),
            })
            .await,
    )
    .unwrap();
    policy.generation = Generation(4);
    policy.expires.remove(&reader.id.principal);
    assert_eq!(
        refused(
            &editor
                .call(&PolicyChange {
                    space,
                    policy: policy.clone()
                })
                .await
        ),
        Outcome::PolicyDenied
    );
    clock.set(until);
    policy.expires.insert(
        reader.id.principal,
        [(burn, until.saturating_add(DurationMs::from_secs(1)))].into(),
    );
    assert_eq!(
        refused(&editor.call(&PolicyChange { space, policy }).await),
        Outcome::PolicyDenied
    );
    owner.close().await;
    editor.close().await;
    reader.close().await;
    broker.stop().await;
}

async fn feed_time(
    client: &mut Client,
    key: &rtk_crypto::VerifyingKey,
    space: SpaceId,
) -> Timestamp {
    feed_page(client, key, space)
        .await
        .head
        .verify(key)
        .unwrap()
        .at
}

async fn idle_feed(env: Env) {
    let start = now();
    let clock = Arc::new(rtk_env::ManualClock::new(start));
    let broker = env
        .start(Start {
            clock: Some(clock.clone()),
            ..Start::default()
        })
        .await;
    let id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut owner).await;
    clock.advance(DurationMs::from_secs(10));
    let first = feed_time(&mut owner, &broker.key, space).await;
    assert_eq!(first, clock_now(&clock));
    owner.close().await;
    broker.stop().await;
    clock.set(start);
    let broker = env
        .start(Start {
            clock: Some(clock.clone()),
            ..Start::default()
        })
        .await;
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let second = feed_time(&mut owner, &broker.key, space).await;
    let request = Spec::request(EffectClass::E1);
    let sent = post(&mut owner, space, 0, &request, |_| {}).await.unwrap();
    assert_eq!(sequenced(&sent).1, first);
    let claim = Spec::claim(
        request.request,
        StateChange::ClaimFor(DurationMs::from_secs(5)),
        Generation(1),
    );
    let held = post(&mut owner, space, 0, &claim, |_| {}).await.unwrap();
    assert_eq!(sequenced(&held).1, first);
    clock.set(first.saturating_add(DurationMs::from_secs(1)));
    let done = Spec::claim(request.request, StateChange::Complete, Generation(1));
    post(&mut owner, space, 0, &done, |_| {}).await.unwrap();
    owner.close().await;
    broker.stop().await;
    assert!(
        second >= first,
        "a confirmed head would contradict the space"
    );
}

async fn lost_before_close(env: Env) {
    missing_predecessor(env, false).await;
}

async fn lost_before_burn(env: Env) {
    missing_predecessor(env, true).await;
}

/// PRD §19: the primary is older than an ordinary message or commit, and the journals name later
/// positions. What some member may hold cannot be given out again, so that space takes nothing
/// new. Everything the journals decided behind the gap still counts, and other spaces go on.
async fn missing_predecessor(env: Env, burn: bool) {
    use rtk_broker::wire::{RevokeSubmit, SecretRevocationAck};
    use rtk_proto::{RevocationId, RevocationTarget};
    let (id, guest) = (env.org.identity(), env.org.identity());
    let removed = env.org.device_of(id.principal);
    let broker = env.start(Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let mut member = Client::connect(broker.addr, &env.ca, &guest).await;
    let (space, _) = space_with(&mut owner, &mut [&mut member]).await;
    let other = create_space(&mut owner).await;
    let doomed = send_text(&mut owner, space, 1, b"deleted behind the gap").await;
    let kept = send_text(&mut owner, space, 1, b"before backup").await;
    owner.close().await;
    member.close().await;
    broker.stop().await;
    let restored = older_primary(&env).await;

    let broker = env.start(Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let handle = rtk_types::SecretHandleId::from_bytes(random16());
    let revoke = |target| RevokeSubmit {
        id: RevocationId::from_bytes(random16()),
        target,
        compromised_since: None,
        requested_at: now(),
    };
    let lost = if burn {
        let lost = send_text(&mut owner, space, 1, b"ordinary message").await;
        let lost = sequenced(&lost).0.seq.0;
        // The journal has the admission. It stands behind the gap and changes no epoch there.
        add_members(&mut owner, space, 1, &[&env.org.identity()]).await;
        let sent = send_text(&mut owner, space, 2, b"after admission").await;
        assert_eq!(sequenced(&sent).0.seq.0, lost + 2);
        delete_message(&mut owner, &sent).await;
        delete_message(&mut owner, &doomed).await;
        let secret = revoke(RevocationTarget::Secret { space, handle });
        open_or_refusal::<SecretRevocationAck>(&owner.call(&secret).await).unwrap();
        let device = revoke(RevocationTarget::Device {
            principal: id.principal,
            device: removed.device,
        });
        open_or_refusal::<rtk_broker::wire::AuthorityAck>(&owner.call(&device).await).unwrap();
        lost
    } else {
        let sent = send_text(&mut owner, space, 1, b"ordinary message").await;
        let lost = sequenced(&sent).0.seq.0;
        let closed = post(&mut owner, space, 1, &close_statement(), |_| {})
            .await
            .unwrap();
        assert_eq!(sequenced(&closed).0.seq.0, lost + 1);
        lost
    };
    owner.close().await;
    broker.stop().await;

    // The first start replays, the second finds what it stored, and the third is another node's.
    let taken_over = Stores {
        state: "another-node".into(),
        ..restored.clone()
    };
    for (start, stores) in [&restored, &restored, &taken_over].into_iter().enumerate() {
        if start == 2 {
            carry_tenure(&env.path(&restored.state), &env.path(&taken_over.state));
        }
        let broker = env
            .start_with(stores, env.seed, Start::default(), None)
            .await;
        assert_eq!(broker.mode, rtk_broker::ServingMode::Serving);
        assert_eq!(broker.report.failures, []);
        assert_eq!(broker.report.closed_spaces, [(space, rtk_types::Seq(lost))]);
        let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
        let mut member = Client::connect(broker.addr, &env.ca, &guest).await;

        // Nothing new, whoever asks: a message, a commit, a request, a deletion or a policy.
        let refusal = Err(Outcome::BrokerRecordRegressed);
        for spec in [
            Spec::text(),
            Spec::request(EffectClass::E2),
            close_statement(),
        ] {
            assert_eq!(
                post(&mut owner, space, 1, &spec, |_| {}).await.map(drop),
                refusal
            );
        }
        assert_eq!(
            post(&mut member, space, 1, &Spec::text(), |_| {})
                .await
                .map(drop),
            refusal
        );
        let stranger = env.org.identity();
        let adds = commit(&id, space, 1, Generation(1), &[&stranger], &[]);
        assert_eq!(
            refused(&owner.call(&adds).await),
            Outcome::BrokerRecordRegressed
        );
        let mut policy = rtk_broker::SpacePolicy::new_private(id.principal);
        policy.generation = Generation(2);
        let change = rtk_broker::wire::PolicyChange { space, policy };
        assert_eq!(
            refused(&owner.call(&change).await),
            Outcome::BrokerRecordRegressed
        );
        // It signs no length, and says why.
        assert_eq!(
            feed_refusal(&mut member, space).await,
            Outcome::BrokerRecordRegressed
        );

        // Every deletion is there with its proof all the same, for a member who was away.
        let mut burned = Vec::new();
        let page = closed_page(&mut member, &broker.key, space).await.unwrap();
        for entry in &page.entries {
            let record = entry.verify(&broker.key).unwrap();
            if let Some(notice) = &record.notice {
                let (tombstone, _) = record.proof.as_ref().expect("the proof of a deletion");
                assert_eq!(tombstone.statement.notice().unwrap(), *notice);
                burned.push(notice.seq);
            }
        }
        assert_eq!(burned.contains(&sequenced(&doomed).0.seq), burn);
        let last = page.entries.last().unwrap().statement.head.position;
        assert_eq!(page.head.statement.journal.position, last);
        assert_eq!(
            closed_page(&mut owner, &broker.key, other)
                .await
                .unwrap_err(),
            Outcome::PolicyInputStale,
            "a space that is whole says how long it is"
        );

        // What it still has is read, without what was deleted behind the gap.
        resume(&mut member, space, 0).await;
        let shown = items_through(&mut member, sequenced(&kept).0.seq.0, WAIT).await;
        let bodies: Vec<_> = shown.iter().filter_map(Item::body).collect();
        assert!(bodies.iter().any(|body| body == b"before backup"));
        assert_eq!(
            bodies.iter().any(|body| body == b"deleted behind the gap"),
            !burn
        );
        if burn {
            assert!(
                Client::establish(broker.addr, &env.ca, &removed, Binding::Exporter)
                    .await
                    .is_err(),
                "a device removed behind the gap stays out"
            );
            let feed = endpoint_feed(&mut member, &broker.key, space).await;
            assert!(feed.feeds.is_some());
            assert!(feed.logs.is_empty(), "no read credit for a closed log");
            // The sender already saw a position beyond the hole.
            let sent = endpoint_feed(&mut owner, &broker.key, space).await;
            assert!(sent.logs.is_empty());
            assert!(feed.revoked_secrets.iter().any(|end| end.handle == handle));
            assert!(
                feed.burns
                    .iter()
                    .any(|gone| gone.seq == sequenced(&doomed).0.seq)
            );
        }

        // The other space takes messages, and signs its length.
        let next = send_text(&mut owner, other, 0, b"after restore").await;
        let page = feed_page(&mut owner, &broker.key, other).await;
        assert_eq!(page.head.statement.through, sequenced(&next).0.seq);
        owner.close().await;
        member.close().await;
        broker.stop().await;
        assert_eq!(positions_from(&env, &restored, space, lost).await, 0);
    }
}

/// How many positions of `space` the log in `stores` holds from `first` on.
async fn positions_from(env: &Env, stores: &Stores, space: SpaceId, first: u64) -> i64 {
    env.query_count_in(
        stores,
        Db::Primary,
        "SELECT count(*) FROM space_log WHERE space_id=$1 AND seq>=$2",
        &[
            SqlParam::Bytes(space.as_bytes().to_vec()),
            SqlParam::Int(first.try_into().unwrap()),
        ],
    )
    .await
}

/// Ask with a signed question, as a device's own client does.
async fn ask<Q: rtk_proto::Statement>(client: &mut Client, op: &str, query: Q) -> Frame {
    let frame = client.corr_frame(Frame {
        cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
        op: op.into(),
        corr: 0,
        body: rtk_codec::to_vec(&Signed::sign(query, &client.id.key).unwrap()).unwrap(),
    });
    client.call_frame(frame).await
}

fn all_deletions(space: SpaceId) -> rtk_broker::burn_feed::Query {
    rtk_broker::burn_feed::Query {
        witnessed: None,
        space,
        after: 0,
        nonce: [random16(), random16()].concat().try_into().unwrap(),
    }
}

/// A gap ends the log and not the removals behind it: whoever was removed there reads nothing more
/// of the space, and the others read what the journal has.
async fn removed_behind_gap(env: Env) {
    let [owner_id, member_id, leaver_id] = [(); 3].map(|()| env.org.identity());
    let broker = env.start(Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut member = Client::connect(broker.addr, &env.ca, &member_id).await;
    let mut leaver = Client::connect(broker.addr, &env.ca, &leaver_id).await;
    let (space, _) = space_with(&mut owner, &mut [&mut member, &mut leaver]).await;
    for client in [owner, member, leaver] {
        client.close().await;
    }
    broker.stop().await;
    let restored = older_primary(&env).await;

    let broker = env.start(Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let lost = send_text(&mut owner, space, 1, b"lost").await;
    let removes = [leaver_id.device];
    let removal = commit(&owner_id, space, 1, Generation(1), &[], &removes);
    open_or_refusal::<SendAccepted>(&owner.call(&removal).await).unwrap();
    let gone = send_text(&mut owner, space, 2, b"deleted").await;
    delete_message(&mut owner, &gone).await;
    owner.close().await;
    broker.stop().await;

    for _ in 0..2 {
        let broker = env
            .start_with(&restored, env.seed, Start::default(), None)
            .await;
        assert_eq!(
            broker.report.closed_spaces,
            [(space, sequenced(&lost).0.seq)]
        );
        let mut member = Client::connect(broker.addr, &env.ca, &member_id).await;
        let mut leaver = Client::connect(broker.addr, &env.ca, &leaver_id).await;
        let page = closed_page(&mut member, &broker.key, space).await.unwrap();
        assert!(!page.entries.is_empty(), "the deletion behind the gap");
        assert!(closed_page(&mut leaver, &broker.key, space).await.is_err());
        member.close().await;
        leaver.close().await;
        broker.stop().await;
    }
}

async fn feed_refusal(client: &mut Client, space: SpaceId) -> Outcome {
    refused(&ask(client, "burn.sync", all_deletions(space)).await)
}

/// The deletions of a space for which the broker signs no length.
async fn closed_page(
    client: &mut Client,
    broker: &rtk_crypto::VerifyingKey,
    space: SpaceId,
) -> Result<rtk_broker::burn_feed::ClosedPage, Outcome> {
    let op = rtk_broker::burn_feed::CLOSED;
    let reply = ask(client, op, all_deletions(space)).await;
    if reply.op != op {
        return Err(refused(&reply));
    }
    let page: Signed<rtk_broker::burn_feed::ClosedPage> =
        rtk_codec::from_slice(&reply.body).unwrap();
    let page = page.verify(broker).unwrap();
    page.head.verify(broker).unwrap();
    Ok(page.clone())
}

async fn endpoint_feed(
    client: &mut Client,
    broker: &rtk_crypto::VerifyingKey,
    space: SpaceId,
) -> rtk_broker::endpoint_feeds::FeedSnapshot {
    let query = rtk_broker::endpoint_feeds::FeedQuery {
        control_after: None,
        nonce: [random16(), random16()].concat().try_into().unwrap(),
        device: client.id.device,
        spaces: vec![space],
        cursors: Vec::new(),
    };
    let reply = ask(client, "endpoint.feeds", query.clone()).await;
    let signed: Signed<rtk_broker::endpoint_feeds::FeedSnapshot> =
        rtk_codec::from_slice(&reply.body).unwrap();
    rtk_proto::endpoint_feeds::verified(&signed, &query, broker).unwrap();
    signed.statement
}

/// PRD §19: what the journals can settle, a space that a restore closed still answers. A deadline
/// and a person delete there, the closed feed proves it, and a repeated message gets the answer it
/// had. Nothing new takes a position, and an attempt somebody claimed before the loss starts none.
async fn closed_still_decides(env: Env) {
    let (id, guest) = (env.org.identity(), env.org.identity());
    let broker = env.start(Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let mut member = Client::connect(broker.addr, &env.ca, &guest).await;
    let (space, _) = space_with(&mut owner, &mut [&mut member]).await;
    let request = request_and_claim(&mut owner, space, EffectClass::E2).await;
    let due = now().saturating_add(DurationMs::from_secs(15));
    let timed = post(&mut owner, space, 1, &Spec::text(), |header| {
        burns_on(header, BurnTrigger::AtTime { at: due })
    })
    .await
    .unwrap();
    let unwanted = send_text(&mut owner, space, 1, b"unwanted").await;
    let repeated = message(&id, space, 1, &Spec::text(), b"stays");
    let kept: SendAccepted = open_or_refusal(&owner.call(&repeated).await).unwrap();
    owner.close().await;
    member.close().await;
    broker.stop().await;
    let restored = older_primary(&env).await;
    let broker = env.start(Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let missing = message(&id, space, 1, &Spec::text(), b"lost");
    let lost: SendAccepted = open_or_refusal(&owner.call(&missing).await).unwrap();
    let lost = sequenced(&lost).0.seq.0;
    let gone = send_text(&mut owner, space, 1, b"deleted").await;
    delete_message(&mut owner, &gone).await;
    owner.close().await;
    broker.stop().await;

    let broker = env
        .start_with(&restored, env.seed, Start::default(), None)
        .await;
    assert_eq!(broker.report.closed_spaces, [(space, rtk_types::Seq(lost))]);
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let started = attempt(&id, space, request, Generation(1), EffectClass::E2);
    assert_eq!(
        refused(&owner.call(&started).await),
        Outcome::BrokerRecordRegressed
    );
    let again: SendAccepted = open_or_refusal(&owner.call(&repeated).await).unwrap();
    assert!(again.deduplicated);
    assert_eq!(sequenced(&again).0, sequenced(&kept).0);
    assert_eq!(
        refused(&owner.call(&missing).await),
        Outcome::BrokerRecordRegressed,
        "the server lost this one"
    );
    delete_message(&mut owner, &unwanted).await;
    let wait = due.as_millis().saturating_sub(now().as_millis());
    tokio::time::sleep(std::time::Duration::from_millis(wait)).await;
    settle().await;
    let mut member = Client::connect(broker.addr, &env.ca, &guest).await;
    resume(&mut member, space, 0).await;
    let shown = items_through(&mut member, sequenced(&kept).0.seq.0, WAIT).await;
    let has_content =
        |item: &Item| matches!(item, Item::Message(deliver) if !deliver.mls.is_empty());
    assert!(
        shown
            .iter()
            .any(|item| has_content(item) && item.body().unwrap() == b"stays")
    );
    assert!(
        shown
            .iter()
            .filter(|item| {
                [&timed, &unwanted]
                    .iter()
                    .any(|gone| item.seq() == sequenced(gone).0.seq.0)
            })
            .all(|item| !has_content(item)),
        "what was deleted is not shown"
    );
    let page = closed_page(&mut member, &broker.key, space).await.unwrap();
    for deleted in [&timed, &unwanted] {
        let target = sequenced(deleted).0;
        assert!(
            page.entries
                .iter()
                .filter_map(|entry| entry.verify(&broker.key).unwrap().notice.as_ref())
                .any(|notice| notice.seq == target.seq
                    && notice.header_digest == target.header_digest),
            "members read the deletion in the journal's feed"
        );
    }
    owner.close().await;
    member.close().await;
    broker.stop().await;
    assert_eq!(positions_from(&env, &restored, space, lost).await, 0);
}

/// PRD §19: messages sent and deleted one after the other. Each notice stands between two of
/// them, so only a journal that says where it stood accounts for every position. A device that has
/// a notice from before the loss gets the same one again: the position, the time and the item.
async fn same_notices(env: Env) {
    let id = env.org.identity();
    let broker = env.start(Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut owner).await;
    send_text(&mut owner, space, 0, b"before backup").await;
    owner.close().await;
    broker.stop().await;
    let restored = older_primary(&env).await;
    let broker = env.start(Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let mut last = 0;
    for body in [b"first".as_slice(), b"second"] {
        let sent = send_text(&mut owner, space, 0, body).await;
        delete_message(&mut owner, &sent).await;
        last = sequenced(&sent).0.seq.0 + 1;
    }
    owner.close().await;
    let before = notices(&env, &broker, &id, space, last).await;
    assert_eq!(before.len(), 2);
    broker.stop().await;
    // Restored later than the notices' own time.
    settle().await;

    let broker = env
        .start_with(&restored, env.seed, Start::default(), None)
        .await;
    assert_eq!(broker.report.closed_spaces, []);
    let after = notices(&env, &broker, &id, space, last).await;
    assert_eq!(
        before.keys().collect::<Vec<_>>(),
        after.keys().collect::<Vec<_>>()
    );
    for (first, again) in before.values().zip(after.values()) {
        assert!(first.same_item(again), "{first:?} and {again:?}");
        assert_eq!(first.delivered_at, again.delivered_at);
    }
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let next = send_text(&mut owner, space, 0, b"after restore").await;
    assert_eq!(sequenced(&next).0.seq.0, last + 1);
    owner.close().await;
    broker.stop().await;
}

async fn restored_burn(env: Env) {
    restore_burns(env, false).await;
}

async fn several_burns(env: Env) {
    restore_burns(env, true).await;
}

async fn restore_burns(env: Env, several: bool) {
    let id = env.org.identity();
    let broker = env.start(Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut owner).await;
    let old = send_text(&mut owner, space, 0, b"before backup").await;
    owner.close().await;
    broker.stop().await;
    let restored = older_primary(&env).await;
    let broker = env.start(Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let sent = send_text(&mut owner, space, 0, b"ordinary message").await;
    let target = sequenced(&sent).0;
    let second = if several {
        Some(send_text(&mut owner, space, 0, b"another message").await)
    } else {
        None
    };
    // Journal order deliberately differs from the sender chain.
    let first_target = second.as_ref().unwrap_or(&sent);
    let first = delete_message(&mut owner, first_target).await;
    let notice = if second.is_some() {
        let repeated = delete_message(&mut owner, first_target).await;
        assert!(repeated.deduplicated);
        assert_eq!(repeated.position, first.position);
        delete_message(&mut owner, &sent).await;
        delete_message(&mut owner, &old).await;
        // Two missing messages, then three distinct notices.
        target.seq.0 + 4
    } else {
        target.seq.0 + 1
    };
    owner.close().await;
    broker.stop().await;

    let broker = env
        .start_with(&restored, env.seed, Start::default(), None)
        .await;
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let page = feed_page(&mut owner, &broker.key, space).await;
    assert!(page.entries.iter().any(|entry| {
        entry
            .verify(&broker.key)
            .unwrap()
            .proof
            .as_ref()
            .is_some_and(|(t, _)| t.statement.seq == target.seq)
    }));
    assert_eq!(page.head.verify(&broker.key).unwrap().through.0, notice);
    assert_eq!(
        env.query_count_in(
            &restored,
            Db::Primary,
            "SELECT count(*) FROM space_log WHERE space_id=$1 AND seq=$2",
            &[
                SqlParam::Bytes(space.as_bytes().to_vec()),
                SqlParam::Int(notice.try_into().unwrap())
            ]
        )
        .await,
        1
    );
    owner.close().await;
    broker.stop().await;
    let broker = env
        .start_with(&restored, env.seed, Start::default(), None)
        .await;
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let next = send_text(&mut owner, space, 0, b"after restore").await;
    assert_eq!(sequenced(&next).0.seq.0, notice + 1);
    owner.close().await;
    broker.stop().await;
}

enum Conflict {
    Sender,
    Burn,
    Policy,
    Close,
}
async fn conflicting_sender(env: Env) {
    divergent(env, Conflict::Sender).await;
}
async fn conflicting_burn(env: Env) {
    divergent(env, Conflict::Burn).await;
}
async fn conflicting_policy(env: Env) {
    divergent(env, Conflict::Policy).await;
}

async fn conflicting_close(env: Env) {
    divergent(env, Conflict::Close).await;
}

/// Two members continue independently from the same backup. Only the second
/// history has a journal entry. Restoring the first must preserve its messages.
async fn divergent(env: Env, conflict: Conflict) {
    let (id, guest) = (env.org.identity(), env.org.identity());
    let broker = env.start(Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let mut member = Client::connect(broker.addr, &env.ca, &guest).await;
    let (space, _) = space_with(&mut owner, &mut [&mut member]).await;
    let other = create_space(&mut owner).await;
    member.close().await;
    owner.close().await;
    broker.stop().await;
    let old = older_primary(&env).await;
    let broker = env.start(Start::default()).await;
    let mut member = Client::connect(broker.addr, &env.ca, &guest).await;
    let first = send_text(&mut member, space, 1, b"original")
        .await
        .annotation
        .statement
        .seq;
    send_text(&mut member, space, 1, b"also original").await;
    member.close().await;
    broker.stop().await;

    let broker = env.start_with(&old, env.seed, Start::default(), None).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let gap = match conflict {
        Conflict::Policy => {
            let mut policy = rtk_broker::SpacePolicy::new_private(id.principal);
            policy.generation = Generation(2);
            open_or_refusal::<rtk_broker::wire::AuthorityAck>(
                &owner
                    .call(&rtk_broker::wire::PolicyChange { space, policy })
                    .await,
            )
            .unwrap();
            first
        }
        Conflict::Close => {
            let closed = post(&mut owner, space, 1, &close_statement(), |_| {})
                .await
                .unwrap();
            assert_eq!(sequenced(&closed).0.seq, first);
            first
        }
        Conflict::Sender | Conflict::Burn => {
            let mut sent = send_text(&mut owner, space, 1, b"replacement").await;
            assert_eq!(sent.annotation.statement.seq, first);
            if matches!(conflict, Conflict::Sender) {
                send_text(&mut owner, space, 1, b"also replaced").await;
                sent = send_text(&mut owner, space, 1, b"follows both").await;
            }
            delete_message(&mut owner, &sent).await;
            sent.annotation.statement.seq
        }
    };
    owner.close().await;
    broker.stop().await;

    let broker = env.start(Start::default()).await;
    assert_eq!(broker.mode, rtk_broker::ServingMode::Serving);
    assert_eq!(env.query_count(Db::Primary,
        "SELECT count(*) FROM space_log WHERE space_id=$1 AND seq=$2 AND NOT burned AND length(ciphertext)>0",
        &[SqlParam::Bytes(space.as_bytes().to_vec()), SqlParam::Int(first.0.try_into().unwrap())]).await, 1);
    assert_eq!(broker.report.closed_spaces, [(space, gap)]);
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    send_text(&mut owner, other, 0, b"unaffected").await;
    owner.close().await;
    broker.stop().await;
}

async fn pending_notice(env: Env) {
    use rtk_broker::wire::SecretRevocationAck;
    let id = env.org.identity();
    let state = env.path("broker");
    let config = write_config(&env, &state, "");
    let process = Process::spawn(&config, None, false).await;
    let mut owner = Client::connect(process.addr, &env.ca, &id).await;
    let space = create_space(&mut owner).await;
    let base = send_text(&mut owner, space, 0, b"before")
        .await
        .annotation
        .statement
        .seq
        .0;
    owner.close().await;
    process.stop().await;
    let mut process =
        Process::spawn(&config, Some("broker.after_authority_commit=crash"), false).await;
    let mut owner = Client::connect(process.addr, &env.ca, &id).await;
    assert!(owner.try_call(&end_secret(space)).await.is_none());
    assert!(!process.exit().await.success());
    drop(owner);
    let backup = older_primary(&env).await;

    let mut before = Vec::new();
    for stores in [Stores::main(&env), backup] {
        let config = write_config_for(&env, &state, &stores, &[&env.org.anchor], "");
        let process = Process::spawn(&config, None, false).await;
        assert_eq!(process.mode, "Serving");
        let mut owner = Client::connect(process.addr, &env.ca, &id).await;
        if before.is_empty() {
            open_or_refusal::<SecretRevocationAck>(&owner.call(&end_secret(space)).await).unwrap();
        }
        resume(&mut owner, space, base).await;
        let delivered = items_through(&mut owner, base + 2, WAIT).await;
        let pair: Vec<_> = delivered.iter().filter(|item| matches!(item, Item::Notice(n) if matches!(n.notice, rtk_broker::wire::Notice::SecretRevoked(_))))
            .map(|item| item.annotation().statement.clone()).collect();
        assert_eq!(pair.len(), 2, "before restore: {before:?}");
        if before.is_empty() {
            before = pair;
        } else {
            for (again, original) in pair.iter().zip(&before) {
                assert!(again.same_item(original));
            }
            assert_eq!(
                send_text(&mut owner, space, 0, b"after")
                    .await
                    .annotation
                    .statement
                    .seq
                    .0,
                base + 3
            );
        }
        owner.close().await;
        process.stop().await;
    }
}

/// PRD §19: a restored copy ran beside the server it was taken from. Both wrote into the same
/// journals, which then name one position for two items: the copy's notice and a message that the
/// server deleted. Nobody can tell which one members hold, so that space closes there.
async fn claimed_twice(env: Env) {
    let id = env.org.identity();
    let broker = env.start(Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut owner).await;
    let other = create_space(&mut owner).await;
    send_text(&mut owner, space, 0, b"before").await;
    owner.close().await;
    broker.stop().await;
    let copy = older_primary(&env).await;
    let broker = env.start(Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let sent = send_text(&mut owner, space, 0, b"deleted later").await;
    owner.close().await;
    broker.stop().await;

    // The server runs, and nobody has used the space yet.
    let broker = env.start(Start::default()).await;
    let config = write_config_for(&env, &env.path("copy"), &copy, &[&env.org.anchor], "");
    let mut beside =
        Process::spawn(&config, Some("broker.after_authority_commit=crash"), false).await;
    let mut client = Client::connect(beside.addr, &env.ca, &id).await;
    assert!(client.try_call(&end_secret(space)).await.is_none());
    assert!(!beside.exit().await.success());
    drop(client);
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    delete_message(&mut owner, &sent).await;
    owner.close().await;
    broker.stop().await;

    let broker = env
        .start_with(&copy, env.seed, Start::default(), None)
        .await;
    assert_eq!(broker.mode, rtk_broker::ServingMode::Serving);
    assert_eq!(broker.report.failures, []);
    let contested = sequenced(&sent).0.seq;
    assert_eq!(broker.report.closed_spaces, [(space, contested)]);
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    send_text(&mut owner, other, 0, b"unaffected").await;
    owner.close().await;
    broker.stop().await;
    assert_eq!(positions_from(&env, &copy, space, contested.0).await, 0);
}

///
/// The next decision names where that notice went, so a backup from before it leaves no gap either.
async fn deferred_end(env: Env) {
    let id = env.org.identity();
    let broker = env.start(Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut owner).await;
    let deleted = send_text(&mut owner, space, 0, b"before").await;
    owner.close().await;
    broker.stop().await;
    let old = older_primary(&env).await;
    let broker = env.start(Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let later = send_text(&mut owner, space, 0, b"missing").await;
    let lost = later.annotation.statement.seq;
    delete_message(&mut owner, &deleted).await;
    owner.close().await;
    broker.stop().await;
    let copy = snapshot_primary(&env, "complete_copy").await;
    let broker = env.start_with(&old, env.seed, Start::default(), None).await;
    assert_eq!(broker.report.closed_spaces, [(space, lost)]);
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    open_or_refusal::<rtk_broker::wire::SecretRevocationAck>(&owner.call(&end_secret(space)).await)
        .unwrap();
    owner.close().await;
    broker.stop().await;
    let last = lost.0 + 2;
    let broker = env.start(Start::default()).await;
    let first = notices(&env, &broker, &id, space, last).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    delete_message(&mut owner, &later).await;
    owner.close().await;
    broker.stop().await;
    settle().await;
    let broker = env
        .start_with(&copy, env.seed, Start::default(), None)
        .await;
    assert_eq!(broker.report.closed_spaces, []);
    let again = notices(&env, &broker, &id, space, last).await;
    assert!(
        first[&last].same_item(&again[&last]),
        "{first:?} and {again:?}"
    );
    broker.stop().await;
}

/// PRD §§8.1, 8.2, 19. No delivery cursor update can account for this deletion.
async fn local_burn(env: Env) {
    use rtk_broker::wire::{Accepted, KeptReports, Report, ReportsRead};
    let (owner, reader, other) = (env.org.identity(), env.org.identity(), env.org.identity());
    let broker = env.start(Start::default()).await;
    let mut sender = Client::connect(broker.addr, &env.ca, &owner).await;
    let mut one = Client::connect(broker.addr, &env.ca, &reader).await;
    let mut two = Client::connect(broker.addr, &env.ca, &other).await;
    let (space, _) = space_with(&mut sender, &mut [&mut one, &mut two]).await;
    let target = sequenced(&send_text(&mut sender, space, 1, b"shared").await).0;
    sender.close().await;
    one.close().await;
    two.close().await;
    broker.stop().await;
    let original = Stores::main(&env);
    let restored = older_primary(&env).await;
    let queued = async |stores: &Stores, who: &Identity| {
        env.query_count_in(
            stores,
            Db::Primary,
            "SELECT count(*) FROM queue_pointers WHERE space_id=$1 AND seq=$2 AND recipient=$3",
            &[
                SqlParam::Bytes(space.as_bytes().to_vec()),
                SqlParam::Int(target.seq.0.try_into().unwrap()),
                SqlParam::Bytes(who.device.as_bytes().to_vec()),
            ],
        )
        .await
    };
    assert_eq!(queued(&restored, &reader).await, 1);
    let signed = Signed::sign(
        Receipt::new(
            ReceiptKind::Burned,
            ReceiptSubject::Message(target),
            Issuer::Device(reader.device),
            now(),
        )
        .unwrap(),
        &reader.key,
    )
    .unwrap();
    let mut first = None;
    for (stores, live) in [(&original, true), (&restored, false)] {
        let broker = env
            .start_with(stores, env.seed, Start::default(), None)
            .await;
        if live {
            let mut one = Client::connect(broker.addr, &env.ca, &reader).await;
            for _ in 0..2 {
                open_or_refusal::<Accepted>(
                    &one.call(&Receipts {
                        receipts: vec![signed.clone()],
                    })
                    .await,
                )
                .unwrap();
            }
            one.close().await;
        }
        assert_eq!(queued(stores, &reader).await, 0);
        assert_eq!(queued(stores, &other).await, 1);
        let mut sender = Client::connect(broker.addr, &env.ca, &owner).await;
        let page: KeptReports =
            open_or_refusal(&sender.call(&ReportsRead { space, taken: 0 }).await).unwrap();
        assert!(page.reports.contains(&Report::Receipt(signed.clone())));
        let claims: Vec<_> = page
            .reports
            .iter()
            .filter_map(|item| match item {
                Report::Receipt(r) if r.statement.queue_device() == Some(reader.device) => Some(r),
                _ => None,
            })
            .collect();
        assert_eq!(claims.len(), 1);
        let claim = claims[0];
        assert_eq!(
            claim.verify(&broker.key).unwrap().subject(),
            &ReceiptSubject::Message(target)
        );
        assert_eq!(first.get_or_insert_with(|| claim.clone()), claim);
        assert_eq!(burned(&mut sender, &broker.key, target).await, None);
        sender.close().await;
        broker.stop().await;
    }
}
