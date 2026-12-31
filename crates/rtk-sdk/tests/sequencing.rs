//! Sequencing at the endpoint (§5, §18.2–§18.5): sequencer generations fence per space, the
//! receive cursor and sender chains follow the authenticated order, and a Welcome's position
//! is the broker-signed position of the commit that added the device.

mod common;

use std::{collections::BTreeSet, sync::Arc};

use common::{CHARGE_E2, Member, NOTIFY_E3, Pki, WAIT, direct_space, eventually, introduce};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_policy::{Right, SpaceTemplate};
use rtk_proto::{Audience, Deliver, Payload, PrincipalKind, Signed, TextPayload};
use rtk_sdk::{BrokerClient, Compose, HistoryStatus, RequestSpec, SpaceKind, SpaceState};
use rtk_types::{DurationMs, Generation, MessageRef, Outcome, Seq, SpaceId, WakeLevel};

/// The broker log's item for `message`, with its annotation re-signed by the broker key at
/// `generation` (as a successor sequencer would sign it).
async fn at_generation<P, J>(
    pki: &Pki,
    broker: &common::TestBroker<P, J>,
    message: MessageRef,
    generation: Generation,
) -> Deliver
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let item = logged(broker, message).await;
    let mut annotation = item.annotation.statement.clone();
    annotation.generation = generation;
    Deliver {
        annotation: Signed::sign(annotation, &pki.broker).unwrap(),
        header: item.header,
        mls: item.mls,
    }
}

/// The broker log's item for `message`.
async fn logged<P, J>(broker: &common::TestBroker<P, J>, message: MessageRef) -> Deliver
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    broker
        .log(message.space)
        .await
        .into_iter()
        .find(|item| item.annotation.statement.seq == message.seq)
        .unwrap()
}

/// `item` signed by the broker key as if sequenced at `seq` instead.
fn moved_to(pki: &Pki, item: &Deliver, seq: Seq) -> Deliver {
    let mut annotation = item.annotation.statement.clone();
    annotation.seq = seq;
    Deliver {
        annotation: Signed::sign(annotation, &pki.broker).unwrap(),
        header: item.header.clone(),
        mls: item.mls.clone(),
    }
}

/// Alice and Bob in a direct space; Bob goes offline and Alice sends `count` texts.
async fn offline_texts<P, J>(
    pki: &Pki,
    broker: &common::TestBroker<P, J>,
    seeds: u64,
    count: usize,
) -> (Member, Member, BrokerClient, SpaceId, Vec<MessageRef>)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let alice = Member::enroll(pki, seeds, PrincipalKind::Human).await;
    let bob = Member::enroll(pki, seeds + 1, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = direct_space(pki, &alice, &a, &bob).await;
    b.close().await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let mut sent = Vec::new();
    for n in 0..count {
        let id = alice
            .endpoint
            .send_text(space, thread, format!("message {n}"))
            .await
            .unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        sent.push(alice.endpoint.sent_ref(id).await.unwrap());
    }
    (alice, bob, a, space, sent)
}

async fn status(member: &Member, space: SpaceId, message: MessageRef) -> Option<HistoryStatus> {
    member
        .endpoint
        .history(space)
        .await
        .unwrap()
        .into_iter()
        .find(|entry| entry.message == message)
        .map(|entry| entry.status)
}

async fn a_sequencer_generation_fences_only_its_own_space_case<P, J>(
    pki: &Pki,
    broker: &common::TestBroker<P, J>,
) where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let alice = Member::enroll(pki, 501, PrincipalKind::Human).await;
    let bob = Member::enroll(pki, 502, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let one = direct_space(pki, &alice, &a, &bob).await;
    let two = direct_space(pki, &alice, &a, &bob).await;
    b.close().await;
    let mut sent = Vec::new();
    for space in [one, two, one] {
        let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
        let id = alice
            .endpoint
            .send_text(space, thread, "hello".into())
            .await
            .unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        sent.push(alice.endpoint.sent_ref(id).await.unwrap());
    }
    // Space one's sequencer moved on to generation 2.
    bob.endpoint
        .process_delivery(at_generation(pki, broker, sent[0], Generation(2)).await)
        .await
        .unwrap();
    assert_eq!(
        status(&bob, one, sent[0]).await,
        Some(HistoryStatus::Validated)
    );
    // Space two's own sequencer is still at generation 1: nothing fences it.
    bob.endpoint
        .process_delivery(at_generation(pki, broker, sent[1], Generation(1)).await)
        .await
        .unwrap();
    assert_eq!(
        status(&bob, two, sent[1]).await,
        Some(HistoryStatus::Validated)
    );
    // In space one an older generation is fenced.
    bob.endpoint
        .process_delivery(at_generation(pki, broker, sent[2], Generation(1)).await)
        .await
        .unwrap();
    assert_eq!(
        status(&bob, one, sent[2]).await,
        Some(HistoryStatus::Denied(Outcome::Fenced))
    );
    a.close().await;
}

async fn a_welcome_position_is_the_broker_signed_position_of_its_commit_case<P, J>(
    pki: &Pki,
    broker: &common::TestBroker<P, J>,
) where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let alice = Member::enroll(pki, 511, PrincipalKind::Human).await;
    let bob = Member::enroll(pki, 512, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Direct),
            rtk_sdk::SpaceKind::Direct {
                peer: bob.principal,
            },
        )
        .await
        .unwrap();
    let invitation = alice.endpoint.invite(space, bob.principal).await.unwrap();
    // The two share no space: an introduction, accepted from Bob's airlock in a ceremony.
    assert!(matches!(
        bob.endpoint.consider_invitation(invitation).await.unwrap(),
        rtk_sdk::JoinDecision::Held { .. }
    ));
    let offer = common::accept_from_airlock(&bob, space).await;
    let pending = alice.endpoint.admit(offer).await.unwrap();
    a.wait_accepted(pending.commit, WAIT).await.unwrap();
    let welcome = alice.endpoint.welcome(pending).await.unwrap();
    // Isolate the Welcome's cursor from subsequent live deliveries. Accepting it may make
    // later broker traffic receivable before the caller reads the installed space state.
    b.close().await;

    // Moving the position (to make every later delivery look already processed) breaks the
    // broker's signature over it: the Welcome is discarded unprocessed.
    let mut forged = welcome.clone();
    forged.commit.statement.seq = rtk_types::Seq(u64::MAX);
    let refused = bob.endpoint.accept_welcome(forged).await.unwrap_err();
    assert_eq!(
        rtk_types::HasOutcome::outcome(&refused),
        Outcome::SignatureInvalid
    );
    assert!(bob.endpoint.space_info(space).await.is_err());

    bob.endpoint.accept_welcome(welcome.clone()).await.unwrap();
    assert_eq!(
        bob.endpoint.space_info(space).await.unwrap().cursor,
        welcome.commit.statement.seq
    );
    a.close().await;
}

async fn a_suppressed_message_breaks_its_senders_chain_and_contradicts_the_space_case<P, J>(
    pki: &Pki,
    broker: &common::TestBroker<P, J>,
) where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let (_alice, bob, a, space, sent) = offline_texts(pki, broker, 521, 3).await;
    bob.endpoint
        .process_delivery(logged(broker, sent[0]).await)
        .await
        .unwrap();
    assert_eq!(
        bob.endpoint.space_info(space).await.unwrap().state,
        SpaceState::Active
    );
    // The broker suppresses the second message and sequences the third in its place, with a
    // valid broker signature: only the sender's chain shows the gap.
    let third = logged(broker, sent[2]).await;
    bob.endpoint
        .process_delivery(moved_to(pki, &third, sent[1].seq))
        .await
        .unwrap();
    assert_eq!(
        bob.endpoint.space_info(space).await.unwrap().state,
        SpaceState::Contradicted
    );
    // A missing message can be its sender's doing or the broker's: nobody is excluded for it.
    let trouble = bob.endpoint.trouble(space).await.unwrap();
    let (fork, acknowledged) = trouble.contradiction.unwrap();
    assert_eq!((fork.response, acknowledged), (None, None));
    assert_eq!(
        rtk_types::HasOutcome::outcome(
            &bob.endpoint
                .propose_reinitialization(
                    space,
                    None,
                    vec![],
                    pki.template(rtk_policy::SpaceTemplate::Solo)
                )
                .await
                .unwrap_err()
        ),
        Outcome::PolicyDenied
    );
    a.close().await;
}

async fn two_items_held_ahead_for_one_position_are_kept_as_equivocation_case<P, J>(
    pki: &Pki,
    broker: &common::TestBroker<P, J>,
) where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let (_alice, bob, a, space, sent) = offline_texts(pki, broker, 531, 3).await;
    // The third arrives first and is held ahead of the cursor; then a different item, also
    // broker-signed, for the same position.
    bob.endpoint
        .process_delivery(logged(broker, sent[2]).await)
        .await
        .unwrap();
    let second = logged(broker, sent[1]).await;
    bob.endpoint
        .process_delivery(moved_to(pki, &second, sent[2].seq))
        .await
        .unwrap();
    assert_eq!(
        bob.endpoint.space_info(space).await.unwrap().state,
        SpaceState::Contradicted
    );
    // Both items carry the broker's own signature: the space needs another sequencer first
    // (§18.4), and no new space is made on this one.
    assert!(matches!(
        bob.endpoint.fork_response(space).await.unwrap(),
        rtk_sdk::ForkResponse::BrokerSuccession { broker, checkpoint, .. }
            if broker == pki.broker.verifying_key()
                && checkpoint == rtk_types::Seq(sent[2].seq.0 - 1)
    ));
    let error = bob
        .endpoint
        .propose_reinitialization(
            space,
            None,
            vec![],
            pki.template(rtk_policy::SpaceTemplate::Solo),
        )
        .await
        .unwrap_err();
    assert_eq!(rtk_types::HasOutcome::outcome(&error), Outcome::Fenced);
    let reason = rtk_types::HasOutcome::explanation(&error).unwrap();
    assert!(
        reason.contains(&format!("no later than position {}", sent[1].seq.0)),
        "{reason}"
    );
    assert!(reason.contains("does not prove agreement"), "{reason}");
    // Even the position immediately before the conflict is still missing here.
    assert!(bob.endpoint.space_info(space).await.unwrap().cursor < sent[1].seq);
    a.close().await;
}

/// PRD §7.7, §18.5: the broker signs another time for an item Bob holds ahead of his cursor, and for
/// one he applied. Either way he keeps both signatures and names the broker.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_time_for_a_held_or_applied_item_is_equivocation() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    for (seeds, sent_at) in [(533, 0), (535, 1)] {
        let (_alice, bob, a, space, sent) = offline_texts(&pki, &broker, seeds, 2).await;
        let item = logged(&broker, sent[sent_at]).await;
        let mut annotation = item.annotation.statement.clone();
        annotation.delivered_at = annotation
            .delivered_at
            .saturating_add(DurationMs::from_mins(1));
        let redated = Deliver {
            annotation: Signed::sign(annotation, &pki.broker).unwrap(),
            ..item.clone()
        };
        // The same item twice is nothing.
        for item in [item.clone(), item] {
            bob.endpoint.process_delivery(item).await.unwrap();
        }
        let info = bob.endpoint.space_info(space).await.unwrap();
        assert_eq!(info.state, SpaceState::Active);
        assert_eq!(info.cursor >= sent[sent_at].seq, sent_at == 0);
        bob.endpoint.process_delivery(redated).await.unwrap();
        assert!(matches!(
            bob.endpoint.fork_response(space).await.unwrap(),
            rtk_sdk::ForkResponse::BrokerSuccession { broker, .. }
                if broker == pki.broker.verifying_key()
        ));
        a.close().await;
    }
}

async fn a_message_not_addressed_here_arrives_as_its_header_and_never_blocks_the_cursor_case<P, J>(
    pki: &Pki,
    broker: &common::TestBroker<P, J>,
) where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let alice = Member::enroll(pki, 541, PrincipalKind::Human).await;
    let bob = Member::enroll(pki, 542, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = direct_space(pki, &alice, &a, &bob).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let mut note = Compose::new(
        space,
        thread,
        Payload::Text(TextPayload {
            text: "a note to myself".into(),
            supersedes: None,
        }),
    );
    note.audience = Audience::Principals(BTreeSet::from([alice.principal]));
    let id = alice.endpoint.send(note).await.unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let hidden = alice.endpoint.sent_ref(id).await.unwrap();
    let id = alice
        .endpoint
        .send_text(space, thread, "for both of us".into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let shown = alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&bob.endpoint, || async {
        status(&bob, space, shown).await == Some(HistoryStatus::Validated)
    })
    .await;
    assert_eq!(
        status(&bob, space, hidden).await,
        Some(HistoryStatus::NotAddressed)
    );
    assert_eq!(
        bob.endpoint.space_info(space).await.unwrap().state,
        SpaceState::Active,
        "the sender's chain continues across the header"
    );
    a.close().await;
    b.close().await;
}

#[cfg(feature = "test-support")]
async fn a_commit_waiting_for_identity_facts_is_applied_once_they_arrive_case<P, J>(
    pki: &Pki,
    broker: &common::TestBroker<P, J>,
) where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let alice = Member::enroll(pki, 551, PrincipalKind::Human).await;
    let bob = Member::enroll(pki, 552, PrincipalKind::Agent).await;
    let carol = Member::enroll(pki, 553, PrincipalKind::Agent).await;
    introduce(&alice, &bob).await;
    introduce(&alice, &carol).await;
    // Carol knows Bob (she joins his group); Bob does not know Carol yet.
    carol
        .endpoint
        .record_principal(bob.facts.clone())
        .await
        .unwrap();
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    let c = BrokerClient::start(carol.endpoint.clone(), broker.connector());
    for client in [&a, &b, &c] {
        client.connected(WAIT).await.unwrap();
    }
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    common::join(pki, &alice, &a, &bob, space).await;
    let before = bob.endpoint.space_info(space).await.unwrap().epoch;
    b.close().await;
    let waiting = bob
        .endpoint
        .send_text(
            space,
            bob.endpoint.space_info(space).await.unwrap().main_thread,
            "wait for the add".into(),
        )
        .await
        .unwrap();
    // Carol is added before Bob has her identity facts: the Add carries the device claim, and no card
    // that says who she is.
    alice.endpoint.admit_without_card(space).await.unwrap();
    common::join(pki, &alice, &a, &carol, space).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send_text(space, thread, "after the add".into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let after = alice.endpoint.sent_ref(id).await.unwrap();
    let attempts = broker.send_attempts();
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    let read = b
        .read_through(space, std::time::Duration::from_millis(500))
        .await;
    assert!(matches!(
        read,
        Err(rtk_sdk::SdkError::Outcome(Outcome::TimedOut))
    ));
    assert_eq!(
        broker.send_attempts(),
        attempts,
        "even a refused stale send would be too soon"
    );
    // The commit waits at Bob's cursor: not skipped, not refused.
    let info = bob.endpoint.space_info(space).await.unwrap();
    assert_eq!(info.epoch, before);
    assert_eq!(info.state, SpaceState::Active);
    assert_eq!(status(&bob, space, after).await, None);

    bob.endpoint
        .record_principal(carol.facts.clone())
        .await
        .unwrap();
    eventually(&bob.endpoint, || async {
        status(&bob, space, after).await == Some(HistoryStatus::Validated)
    })
    .await;
    assert_eq!(
        bob.endpoint.space_info(space).await.unwrap().epoch,
        alice.endpoint.space_info(space).await.unwrap().epoch
    );
    assert!(b.wait_accepted(waiting, WAIT).await.unwrap() > after.seq);
    for client in [a, b, c] {
        client.close().await;
    }
}

async fn a_header_only_commit_accepts_its_full_retransmission_case<P, J>(
    pki: &Pki,
    broker: &common::TestBroker<P, J>,
) where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let ca = rtk_testkit::TestCa::new();
    let port = broker.listen_wss(&ca).await;
    let network = common::loopback_network(&ca, pki.clock.clone(), &[port]);
    let destination = rtk_net::Destination::parse(&format!("wss://127.0.0.1:{port}/")).unwrap();
    let connector = || {
        rtk_sdk::WssConnector::new(
            network.clone(),
            destination.clone(),
            rtk_net::Limits::default(),
        )
    };
    let alice = Member::enroll(pki, 7801, PrincipalKind::Human).await;
    let bob = Member::enroll(pki, 7802, PrincipalKind::Human).await;
    let carol = Member::enroll(pki, 7803, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    introduce(&alice, &carol).await;
    introduce(&bob, &carol).await;
    let a = BrokerClient::start(alice.endpoint.clone(), connector());
    let b = BrokerClient::start(bob.endpoint.clone(), connector());
    let c = BrokerClient::start(carol.endpoint.clone(), connector());
    for client in [&a, &b, &c] {
        client.connected(WAIT).await.unwrap();
    }
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    common::join(pki, &alice, &a, &bob, space).await;
    b.close().await;
    let before = bob.endpoint.space_info(space).await.unwrap();
    common::join(pki, &alice, &a, &carol, space).await;
    let id = alice
        .endpoint
        .send_text(
            space,
            before.main_thread,
            "after the restored commit".into(),
        )
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    let items: Vec<_> = broker
        .log(space)
        .await
        .into_iter()
        .filter(|item| item.annotation.statement.seq > before.cursor)
        .collect();
    let at = items
        .iter()
        .position(|item| item.header.statement.op_class == rtk_types::OpClass::Membership)
        .expect("the Add commit");
    for item in &items[..at] {
        bob.endpoint.process_delivery(item.clone()).await.unwrap();
    }
    let commit = items[at].clone();
    let mut header_only = commit.clone();
    header_only.mls.clear();
    bob.endpoint.process_delivery(header_only).await.unwrap();
    for item in &items[at + 1..] {
        bob.endpoint.process_delivery(item.clone()).await.unwrap();
    }
    let waiting = bob.endpoint.space_info(space).await.unwrap();
    assert_eq!(waiting.epoch, before.epoch);
    assert_eq!(waiting.cursor.0 + 1, commit.annotation.statement.seq.0);
    assert_eq!(status(&bob, space, message).await, None);

    // An unrelated signed header cannot fill the placeholder, even with its broker annotation.
    let mut mismatched = commit.clone();
    mismatched.header = items.last().unwrap().header.clone();
    assert!(
        bob.endpoint
            .process_delivery(mismatched)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        bob.endpoint.space_info(space).await.unwrap().cursor,
        waiting.cursor
    );
    let reports = bob.endpoint.process_delivery(commit.clone()).await.unwrap();
    assert!(reports.iter().all(|report| report.denial.is_none()));
    let after = bob.endpoint.space_info(space).await.unwrap();
    assert_eq!(after.epoch, before.epoch + 1);
    assert!(after.members.contains(&carol.principal));
    assert_eq!(after.cursor, message.seq);
    assert_eq!(
        status(&bob, space, message).await,
        Some(HistoryStatus::Validated)
    );
    assert!(matches!(bob.endpoint.body(message).await.unwrap().payload,
        Payload::Text(text) if text.text == "after the restored commit"));
    assert!(
        bob.endpoint
            .process_delivery(commit)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        bob.endpoint.space_info(space).await.unwrap().epoch,
        after.epoch
    );
    a.close().await;
    c.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_header_only_commit_accepts_its_full_retransmission_on_sqlite() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    a_header_only_commit_accepts_its_full_retransmission_case(&pki, &broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_header_only_commit_accepts_its_full_retransmission_on_postgresql() {
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    a_header_only_commit_accepts_its_full_retransmission_case(&pki, &broker).await;
}

async fn a_denial_survives_a_lost_connection_and_explain_names_its_step_case<P, J>(
    pki: &Pki,
    broker: &common::TestBroker<P, J>,
) where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    for busy in [false, true] {
        denial_beside_overload(pki, broker, busy).await;
    }
}

async fn denial_beside_overload<P, J>(pki: &Pki, broker: &common::TestBroker<P, J>, busy: bool)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let seeds = if busy { 563 } else { 561 };
    let (alice, bob, a, space, _) = offline_texts(pki, broker, seeds, 0).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    // A token for one operation used for another: refused at step 4.
    let capability = alice
        .endpoint
        .grant_capability(
            space,
            alice.endpoint.device_key(),
            BTreeSet::from([Right::new(CHARGE_E2).unwrap()]),
            DurationMs::from_mins(30),
        )
        .await
        .unwrap();
    let (id, _) = alice
        .endpoint
        .request(RequestSpec {
            space,
            thread,
            op: NOTIFY_E3.into(),
            args: Vec::new(),
            capability,
            deadline: alice
                .endpoint
                .now()
                .saturating_add(DurationMs::from_hours(1)),
            parent: None,
            audience: Audience::ThreadSubscribers,
            wake: WakeLevel::None,
            wake_targets: BTreeSet::new(),
        })
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    // Bob processes it with no session: the denial is queued with the item, not lost.
    bob.endpoint
        .process_delivery(logged(broker, message).await)
        .await
        .unwrap();
    assert_eq!(
        bob.endpoint.refusal(message).await.unwrap(),
        Some(rtk_sdk::Refusal {
            step: 4,
            outcome: Outcome::PolicyDenied
        })
    );
    // The same batch carries the delivery receipt and denial under different
    // correlations. Neither acceptance nor a shorter retry may cut the pause.
    let mut attempts = broker.overload_report(
        bob.endpoint.device(),
        message,
        DurationMs::from_millis(3_123),
    );
    if busy {
        broker.refuse_two_denials(message);
    }
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    eventually(&alice.endpoint, || async {
        alice.endpoint.denial(message).await.unwrap() == Some(Outcome::PolicyDenied)
    })
    .await;
    tokio::time::timeout(WAIT, async {
        let (first, ()) = attempts.recv().await.unwrap();
        let (retry, ()) = attempts.recv().await.unwrap();
        assert!(retry.duration_since(first) >= std::time::Duration::from_millis(3_123));
    })
    .await
    .expect("the receipt follows the denial");
    a.close().await;
    b.close().await;
}

async fn a_refused_send_leaves_no_gap_in_its_senders_chain_case<P, J>(
    pki: &Pki,
    broker: &common::TestBroker<P, J>,
) where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let alice = Member::enroll(pki, 571, PrincipalKind::Human).await;
    let bob = Member::enroll(pki, 572, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = direct_space(pki, &alice, &a, &bob).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let capability = alice
        .endpoint
        .grant_capability(
            space,
            alice.endpoint.device_key(),
            BTreeSet::from([Right::new(CHARGE_E2).unwrap()]),
            DurationMs::from_mins(30),
        )
        .await
        .unwrap();
    let (id, request) = alice
        .endpoint
        .request(RequestSpec {
            space,
            thread,
            op: CHARGE_E2.into(),
            args: Vec::new(),
            capability,
            deadline: alice
                .endpoint
                .now()
                .saturating_add(DurationMs::from_hours(1)),
            parent: None,
            audience: Audience::ThreadSubscribers,
            wake: WakeLevel::None,
            wake_targets: BTreeSet::new(),
        })
        .await
        .unwrap();
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    // Bob claims at a generation the broker fences: the claim is never sequenced.
    let refused = rtk_sdk::EffectRunner::new(bob.endpoint.clone())
        .claim(&b, space, request, Generation(5))
        .await
        .unwrap_err();
    assert_eq!(rtk_types::HasOutcome::outcome(&refused), Outcome::Fenced);
    // His next message links to the last one the space saw.
    let id = bob
        .endpoint
        .send_text(space, thread, "after the refusal".into())
        .await
        .unwrap();
    b.wait_accepted(id, WAIT).await.unwrap();
    let message = bob.endpoint.sent_ref(id).await.unwrap();
    eventually(&alice.endpoint, || async {
        status(&alice, space, message).await == Some(HistoryStatus::Validated)
    })
    .await;
    assert_eq!(
        alice.endpoint.space_info(space).await.unwrap().state,
        SpaceState::Active
    );
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sequencer_generation_fences_only_its_own_space() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    a_sequencer_generation_fences_only_its_own_space_case(&pki, &broker).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sequencer_generation_fences_only_its_own_space_on_postgresql() {
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    a_sequencer_generation_fences_only_its_own_space_case(&pki, &broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_welcome_position_is_the_broker_signed_position_of_its_commit() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    a_welcome_position_is_the_broker_signed_position_of_its_commit_case(&pki, &broker).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_welcome_position_is_the_broker_signed_position_of_its_commit_on_postgresql() {
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    a_welcome_position_is_the_broker_signed_position_of_its_commit_case(&pki, &broker).await;
}

/// A message this device cannot open is lost alone: its place says why, and its sender's chain, which
/// its signed header carries on, accuses nobody (§8.6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_that_does_not_open_is_lost_alone() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let (_alice, bob, a, space, sent) = offline_texts(&pki, &broker, 561, 3).await;
    let mut damaged = logged(&broker, sent[1]).await;
    *damaged.mls.last_mut().unwrap() ^= 1;
    for item in [
        logged(&broker, sent[0]).await,
        damaged,
        logged(&broker, sent[2]).await,
    ] {
        bob.endpoint.process_delivery(item).await.unwrap();
    }
    for (message, expected) in sent.iter().zip([
        HistoryStatus::Validated,
        HistoryStatus::Denied(Outcome::DecryptFailed),
        HistoryStatus::Validated,
    ]) {
        assert_eq!(status(&bob, space, *message).await, Some(expected));
    }
    assert_eq!(
        bob.endpoint.space_info(space).await.unwrap().state,
        SpaceState::Active
    );
    a.close().await;
}

/// The declaration an org makes of a member's device reaches the others in a message of their space
/// (§12.1, §12.9), and other items may wait for what it says. They are tried after that message, in
/// every space, and never from inside it: applied twice, it would count twice in its sender's chain,
/// and an honest space would end as contradicted (§8.6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_an_item_teaches_is_taken_up_after_it_and_never_applies_it_again() {
    let clock = Arc::new(ManualClock::new(SystemClock.now()));
    let pki = Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 551, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 552, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let one = direct_space(&pki, &alice, &a, &bob).await;
    let two = direct_space(&pki, &alice, &a, &bob).await;
    b.close().await;
    let say = async |space, text: &str| {
        let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
        let id = alice
            .endpoint
            .send_text(space, thread, text.into())
            .await
            .unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        alice.endpoint.sent_ref(id).await.unwrap()
    };

    // In the second space a message waits: the broker's clock ran ahead of Bob's.
    let waiting = say(two, "waiting").await;
    let mut early = logged(&broker, waiting).await;
    let mut annotation = early.annotation.statement.clone();
    annotation.delivered_at = clock.now().saturating_add(DurationMs::from_mins(61));
    early.annotation = Signed::sign(annotation, &pki.broker).unwrap();
    bob.endpoint.process_delivery(early).await.unwrap();
    assert_eq!(status(&bob, two, waiting).await, None);
    clock.advance(DurationMs::from_mins(2));
    assert_eq!(status(&bob, two, waiting).await, None);

    // Alice's org declares her device anew, and she tells her spaces before Bob reads her journal.
    let declared = pki
        .posture(&alice.endpoint, 2, rtk_types::EnforcementClass::X0)
        .await;
    let event = rtk_identity::IdentityEvent::Record(rtk_identity::IdentityRecord::Posture {
        status: None,
        principal: alice.principal,
        declaration: rtk_codec::to_vec(&declared).unwrap(),
    })
    .to_authority()
    .unwrap();
    let receipt = rtk_broker::wire::IdentitySequenced {
        principal: alice.principal,
        position: 1,
        event: event.dedup_key().unwrap().0,
        sequenced_at: clock.now(),
    };
    let receipt = Signed::sign(receipt, &pki.broker).unwrap();
    let before = broker.log(one).await.len();
    alice
        .endpoint
        .take_identity_notices(vec![rtk_sdk::IdentityNotice { receipt, event }])
        .await
        .unwrap();
    let after = say(one, "and good morning").await;
    let log = broker.log(one).await;
    assert_eq!(log.len(), before + 2, "the notice went first");
    let notice = log[before].annotation.statement.message_ref();

    bob.endpoint
        .process_delivery(log[before].clone())
        .await
        .unwrap();
    let held = bob.endpoint.posture(alice.device).await.unwrap().unwrap();
    assert_eq!(held.statement.generation, Generation(2));
    assert_eq!(
        status(&bob, one, notice).await,
        Some(HistoryStatus::Validated)
    );
    assert!(status(&bob, two, waiting).await.is_some());
    bob.endpoint
        .process_delivery(logged(&broker, after).await)
        .await
        .unwrap();
    assert_eq!(
        status(&bob, one, after).await,
        Some(HistoryStatus::Validated)
    );
    for space in [one, two] {
        assert_eq!(
            bob.endpoint.space_info(space).await.unwrap().state,
            SpaceState::Active
        );
    }
    a.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_suppressed_message_breaks_its_senders_chain_and_contradicts_the_space() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    a_suppressed_message_breaks_its_senders_chain_and_contradicts_the_space_case(&pki, &broker)
        .await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_suppressed_message_breaks_its_senders_chain_and_contradicts_the_space_on_postgresql() {
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    a_suppressed_message_breaks_its_senders_chain_and_contradicts_the_space_case(&pki, &broker)
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_items_held_ahead_for_one_position_are_kept_as_equivocation() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    two_items_held_ahead_for_one_position_are_kept_as_equivocation_case(&pki, &broker).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_items_held_ahead_for_one_position_are_kept_as_equivocation_on_postgresql() {
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    two_items_held_ahead_for_one_position_are_kept_as_equivocation_case(&pki, &broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_not_addressed_here_arrives_as_its_header_and_never_blocks_the_cursor() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    a_message_not_addressed_here_arrives_as_its_header_and_never_blocks_the_cursor_case(
        &pki, &broker,
    )
    .await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_not_addressed_here_arrives_as_its_header_and_never_blocks_the_cursor_on_postgresql()
 {
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    a_message_not_addressed_here_arrives_as_its_header_and_never_blocks_the_cursor_case(
        &pki, &broker,
    )
    .await;
}

#[cfg(feature = "test-support")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_commit_waiting_for_identity_facts_is_applied_once_they_arrive() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    a_commit_waiting_for_identity_facts_is_applied_once_they_arrive_case(&pki, &broker).await;
}
#[cfg(feature = "test-support")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_commit_waiting_for_identity_facts_is_applied_once_they_arrive_on_postgresql() {
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    a_commit_waiting_for_identity_facts_is_applied_once_they_arrive_case(&pki, &broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_denial_survives_a_lost_connection_and_explain_names_its_step() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    a_denial_survives_a_lost_connection_and_explain_names_its_step_case(&pki, &broker).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_denial_survives_a_lost_connection_and_explain_names_its_step_on_postgresql() {
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    a_denial_survives_a_lost_connection_and_explain_names_its_step_case(&pki, &broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_send_leaves_no_gap_in_its_senders_chain() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    a_refused_send_leaves_no_gap_in_its_senders_chain_case(&pki, &broker).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_send_leaves_no_gap_in_its_senders_chain_on_postgresql() {
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    a_refused_send_leaves_no_gap_in_its_senders_chain_case(&pki, &broker).await;
}

/// PRD §15.1. Hold both real openings before either can return its
/// ratchet update. The test's timeout bounds failure, not success.
#[cfg(feature = "test-support")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_groups_open_together_and_commit_in_order() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 575, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 576, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let mut spaces = Vec::new();
    for _ in 0..2 {
        let space = alice
            .endpoint
            .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
            .await
            .unwrap();
        common::join(&pki, &alice, &a, &bob, space).await;
        b.read_through(space, WAIT).await.unwrap();
        spaces.push(space);
    }
    let (entered, mut openings) = tokio::sync::mpsc::channel(2);
    let (release, wait) = std::sync::mpsc::sync_channel(2);
    let wait = std::sync::Mutex::new(wait);
    bob.endpoint.on_opening(move |space| {
        entered.try_send(space).unwrap();
        wait.lock().unwrap().recv_timeout(WAIT).unwrap();
    });
    let mut messages = Vec::new();
    for space in &spaces {
        let thread = alice
            .endpoint
            .space_position(*space)
            .await
            .unwrap()
            .main_thread;
        let id = alice
            .endpoint
            .send_text(*space, thread, "parallel".into())
            .await
            .unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        messages.push(alice.endpoint.sent_ref(id).await.unwrap());
    }
    let mut active = BTreeSet::new();
    for _ in 0..2 {
        active.insert(
            tokio::time::timeout(WAIT, openings.recv())
                .await
                .unwrap()
                .unwrap(),
        );
    }
    assert_eq!(active, spaces.iter().copied().collect());
    // Advance one group's own sending ratchet while its snapshot is
    // outstanding. The receive must reload instead of overwriting it.
    let space = spaces[0];
    let thread = bob
        .endpoint
        .space_position(space)
        .await
        .unwrap()
        .main_thread;
    let local = bob
        .endpoint
        .send_text(space, thread, "racing write".into())
        .await
        .unwrap();
    let _ = bob.endpoint.outbox_batch(1).await.unwrap();
    for _ in 0..2 {
        release.send(()).unwrap();
    }
    for message in messages {
        eventually(&bob.endpoint, || async {
            status(&bob, message.space, message).await == Some(HistoryStatus::Validated)
        })
        .await;
    }
    b.wait_accepted(local, WAIT).await.unwrap();
    let next = bob
        .endpoint
        .send_text(space, thread, "after the race".into())
        .await
        .unwrap();
    b.wait_accepted(next, WAIT).await.unwrap();
    let after = bob.endpoint.sent_ref(next).await.unwrap();
    eventually(&alice.endpoint, || async {
        status(&alice, space, after).await == Some(HistoryStatus::Validated)
    })
    .await;
    a.close().await;
    b.close().await;
}

#[cfg(feature = "test-support")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review_removal_behind_waiting_add_is_not_a_broker_restore() {
    let pki = &common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(pki, 551, PrincipalKind::Human).await;
    let bob = Member::enroll(pki, 552, PrincipalKind::Agent).await;
    let carol = Member::enroll(pki, 553, PrincipalKind::Agent).await;
    introduce(&alice, &bob).await;
    introduce(&alice, &carol).await;
    // Carol knows Bob (she joins his group); Bob does not know Carol yet.
    carol
        .endpoint
        .record_principal(bob.facts.clone())
        .await
        .unwrap();
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    let c = BrokerClient::start(carol.endpoint.clone(), broker.connector());
    for client in [&a, &b, &c] {
        client.connected(WAIT).await.unwrap();
    }
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    common::join(pki, &alice, &a, &bob, space).await;
    b.close().await;
    let thread = bob.endpoint.space_info(space).await.unwrap().main_thread;
    let exported = bob
        .endpoint
        .send_text(space, thread, "already handed out".into())
        .await
        .unwrap();
    assert!(
        bob.endpoint
            .outbox_batch(16)
            .await
            .unwrap()
            .iter()
            .any(|(id, _)| *id == exported)
    );
    let waiting = bob
        .endpoint
        .send_text(
            space,
            bob.endpoint.space_info(space).await.unwrap().main_thread,
            "wait for the add".into(),
        )
        .await
        .unwrap();
    // Carol is added before Bob has her identity facts: the Add carries the device claim, and no card
    // that says who she is.
    alice.endpoint.admit_without_card(space).await.unwrap();
    common::join(pki, &alice, &a, &carol, space).await;
    let remove = alice
        .endpoint
        .remove_device(space, bob.device)
        .await
        .unwrap();
    let until = a.wait_accepted(remove, WAIT).await.unwrap();
    broker.departed_at(space, bob.device, until);
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    // Two ordered round trips behind the driver's page and its last look.
    for _ in 0..2 {
        let page: rtk_proto::CursorEnd = b
            .request(
                &rtk_proto::CursorRead {
                    space,
                    after: Seq(until.0 - 1),
                    max: 1,
                },
                WAIT,
            )
            .await
            .unwrap();
        assert_eq!(page.through, until);
    }
    bob.endpoint
        .record_principal(carol.facts.clone())
        .await
        .unwrap();
    assert!(!bob.endpoint.broker_regressed());
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().state == SpaceState::Removed
    })
    .await;
    assert_eq!(
        bob.endpoint.space_position(space).await.unwrap().cursor,
        until
    );
    assert_eq!(
        bob.endpoint.outbox_status(waiting).await.unwrap(),
        rtk_sdk::OutboxStatus::Failed(Outcome::NotAdmitted)
    );
    assert_eq!(
        bob.endpoint.outbox_status(exported).await.unwrap(),
        rtk_sdk::OutboxStatus::Failed(Outcome::OutcomeUnknown { reason: None })
    );
    assert!(bob.endpoint.outbox_batch(16).await.unwrap().is_empty());
    for client in [a, b, c] {
        client.close().await;
    }
}
