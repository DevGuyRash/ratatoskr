//! Burns that wait for an event (PRD §8.4–§8.6): the sequencer sees the event in signed headers
//! and receipts, burns what waited for it, and publishes what lets a member check the burn.
mod common;
use common::*;
use rtk_broker::burn_feed::{Page, Query};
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
    replay_counts_each_missing_message_once_across_restart => several_burns;
    replay_cannot_burn_past_a_missing_membership_commit => lost_before_burn;
    replay_reserves_the_deleted_message_number => restored_burn;
    a_restore_cannot_skip_a_lost_predecessor_to_close => lost_before_close;
    idle_feed_time_and_claims_survive_clock_rollback => idle_feed;
    editors_cannot_extend_a_projected_right => editor;
    publication_rechecks_an_already_closed_request => resume_request;
    deletions_wait_for_the_sealed_hold_across_role_publication => hold;
    held_joined_wake_resumes_as_header_then_progresses => held_join;
    a_raise_without_publication_still_expires_and_withholds => abandoned;
    expired_authority_cannot_burn_or_close => ends;
    a_clock_step_back_does_not_predate_the_message => rollback;
    published_rights_end_at_the_deadline => rights_end;
    evidence_burns_only_after_the_dispute_window => dispute_close;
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
    let query = Query {
        space: target.space,
        after: 0,
        nonce: random32(),
    };
    let frame = client.corr_frame(Frame {
        cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
        op: "burn.sync".into(),
        corr: 0,
        body: rtk_codec::to_vec(&Signed::sign(query, &client.id.key).unwrap()).unwrap(),
    });
    let response = client.call_frame(frame).await;
    let page: Signed<Page> = rtk_codec::from_slice(&response.body).unwrap();
    page.verify(broker)
        .unwrap()
        .entries
        .iter()
        .find_map(|entry| {
            let (tombstone, _) = entry.verify(broker).unwrap().proof.as_ref()?;
            assert!(tombstone.statement.time <= page.statement.head.statement.at);
            (tombstone.statement.seq == target.seq)
                .then(|| tombstone.statement.burn_authorization.clone())
        })
}
fn random32() -> [u8; 32] {
    let mut bytes = [0; 32];
    bytes[..16].copy_from_slice(&random16());
    bytes[16..].copy_from_slice(&random16());
    bytes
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

async fn feed_page(client: &mut Client, key: &rtk_crypto::VerifyingKey, space: SpaceId) -> Page {
    let query = Query {
        space,
        after: 0,
        nonce: random32(),
    };
    let frame = client.corr_frame(Frame {
        cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
        op: "burn.sync".into(),
        corr: 0,
        body: rtk_codec::to_vec(&Signed::sign(query, &client.id.key).unwrap()).unwrap(),
    });
    let response = client.call_frame(frame).await;
    let page: Signed<Page> = rtk_codec::from_slice(&response.body).unwrap();
    page.verify(key).unwrap();
    page.statement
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

async fn missing_predecessor(env: Env, burn: bool) {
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
    let lost = if burn {
        let lost = add_members(&mut owner, space, 0, &[&env.org.identity()]).await;
        let sent = send_text(&mut owner, space, 1, b"after admission").await;
        assert_eq!(sequenced(&sent).0.seq.0, lost + 1);
        delete_message(&mut owner, &id, &sent).await;
        lost
    } else {
        let sent = send_text(&mut owner, space, 0, b"ordinary message").await;
        let lost = sequenced(&sent).0.seq.0;
        let closed = post(&mut owner, space, 0, &close_statement(), |_| {})
            .await
            .unwrap();
        assert_eq!(sequenced(&closed).0.seq.0, lost + 1);
        lost
    };
    owner.close().await;
    broker.stop().await;
    let broker = env
        .start_with(
            &restored,
            env.seed,
            Start {
                restored: true,
                ..Start::default()
            },
            None,
        )
        .await;
    assert_eq!(broker.mode, rtk_broker::ServingMode::FailClosed);
    // Local-only restore alone also fails closed. Require the specific gap.
    assert!(broker.report.failures.contains(&(
        rtk_store::JournalKind::Authority,
        rtk_proto::Scope::Space(space),
        rtk_store::RestoreFailure::HashChainGap
    )));
    assert_eq!(
        env.query_count_in(
            &restored,
            Db::Primary,
            "SELECT count(*) FROM space_log WHERE space_id=$1 AND seq>=$2",
            &[
                SqlParam::Bytes(space.as_bytes().to_vec()),
                SqlParam::Int(lost.try_into().unwrap())
            ]
        )
        .await,
        0
    );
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
    let first = delete_message(&mut owner, &id, &sent).await;
    let notice = if let Some(second) = second {
        let repeated = delete_message(&mut owner, &id, &sent).await;
        assert!(repeated.deduplicated);
        assert_eq!(repeated.position, first.position);
        delete_message(&mut owner, &id, &second).await;
        delete_message(&mut owner, &id, &old).await;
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

async fn delete_message(
    owner: &mut Client,
    id: &Identity,
    sent: &SendAccepted,
) -> rtk_broker::wire::AuthorityAck {
    use rtk_broker::wire::BurnSubmit;
    let target = sequenced(sent).0;
    let burn = BurnSubmit {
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
    open_or_refusal(&owner.call(&burn).await).unwrap()
}
