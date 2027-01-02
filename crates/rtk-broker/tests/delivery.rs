//! Delivery over real TLS: ordered fan-out with send deduplication, cursor resume, the HTTPS
//! fallback bindings, backpressure, catch-up of a lagging recipient, concurrency, and store-once
//! fan-out. Every scenario runs on SQLite and on PostgreSQL.

mod common;

use std::collections::BTreeMap;

use common::*;
use rtk_broker::blob::{BlobChunk, BlobDelete, BlobGet, BlobPut, BlobSeal};
use rtk_broker::config::Limits;
use rtk_broker::wire::{Accepted, AuthorityAck, BurnSubmit};
use rtk_env::Clock;
use rtk_proto::{BurnRequest, Cursor, Frame, SendAccepted, SessionResume, Signed};
use rtk_types::{DurationMs, Generation, MessageRef, Outcome, Seq, Timestamp};

on_both! {
    scoped_sequencer_key_is_published_to_members => key_publication;
    an_appointment_moves_only_anchored_files => transfer_files;
    a_lost_file_authority_grants_no_access => lost_authority;
    a_transfer_sealed_to_a_retired_key_withholds_the_files => stale_transfer;
    a_stopped_deletion_outlives_every_file_timer => stopped_deletion;
    a_burn_closes_only_the_named_use => shared_burn;
    a_removed_device_reads_files_only_with_its_messages => removed_reader;
    a_hidden_message_keeps_its_file_and_serves_it_to_nobody => hidden_file;
    a_sender_learns_when_the_report_limit_was_exceeded => report_limit;
    ceiling_reports_survive_restart_and_distinguish_signed_observations => expiry_reports;
    a_floor_in_force_before_publication_survives_restart => pending_floor;
    sender_heads_recover_after_upgrade => sender_upgrade;
    concurrent_preparations_share_one_sender_position => sender_position;
    member_transport_recovers_the_cursor_and_preserves_burn_and_epoch_order => member_transport;
    pings_go_on_when_the_right_to_them_comes_back => returned_ping_right;
    legacy_burn_pages_redact_delivery_history_without_rewriting_the_journal => legacy_burn_page;
    legal_holds_supersede_old_ceilings_and_replay_before_expiry => hold_before_automatic_expiry;
    automatic_time_triggers_retain_checkable_proofs => automatic_time_burn;
    automatic_time_burns_publish_during_continuous_space_activity => busy_time_burn;
    send_commit_ambiguity_is_typed_and_retries_preserve_the_result => send_commit_ambiguity;
    acknowledged_queues_remain_bounded_across_batches_and_restart => acknowledged_queues;
    two_clients_send_and_receive_in_order_with_dedup => send_receive_in_order;
    a_reconnecting_client_resumes_from_its_cursor => reconnect_resumes_from_cursor;
    a_cursor_outside_the_sequence_domain_is_refused => cursor_domain;
    a_batch_of_reads_cannot_amplify_its_response => response_budget;
    nothing_queued_is_delivered_after_its_burn => burn_after_queueing;
    authors_burn_their_own_and_only_moderators_burn_a_report => who_burns;
    an_explicit_burn_cannot_bypass_the_signed_retention_floor => burn_retention_floor;
    https_long_poll_and_events_deliver_the_same_frames => https_fallback;
    a_flood_gets_overloaded_and_nothing_is_lost => backpressure;
    a_lagging_recipient_catches_up_by_cursor_with_burns_first => lagging_recipient;
    concurrent_senders_get_one_gap_free_order_per_space => concurrent_senders;
    a_message_to_a_large_space_is_stored_once => store_once_fan_out;
    a_removed_device_reads_up_to_its_removal_and_its_new_stay_after_it => removed_while_away;
    a_removed_device_learns_of_it_however_many_left_after_it => removed_before_many;
    a_device_that_was_away_reads_each_of_its_stays_to_the_end => stays_while_away;
    a_device_with_more_separate_stays_than_a_space_remembers_reads_its_last => separate_stays;
    what_recipients_report_waits_for_a_sender_that_is_away => reports_while_away;
    attachments_move_as_encrypted_chunks => attachments;
    kept_files_survive_expiry_and_sweep_until_the_last_use => kept_uses;
    kept_files_do_not_revive_between_equal_policy_timestamps => same_tick;
    file_repair_restored_upload => restored_upload;
    restore_counts_damaged_sealed_drafts => damaged_draft;
    lost_second_use_never_supplies_authority => lost_second_use;
    later_holds_cover_withheld_bytes => held_restore;
    repeat_restore_with_drafts_cards_and_a_returning_replica => mixed_restore;
    delayed_declarations_outlive_a_key_rotation_but_not_their_transit => delayed_declarations;
    drafts_and_cards_open_only_for_those_they_are_for => drafts_and_cards;
    file_repair_stored_introductions => stored_introductions;
    file_repair_unbound_deadline => unbound_deadline;
    file_repair_replaced_file => replaced_file;
    file_repair_message_limit => message_limit;
    file_repair_pending_hold => pending_file_hold;
    kept_files_count_from_upload_until_accepted => upload_floor;
    timed_files_keep_individual_deadlines_after_restart => durable_timers;
    timed_blob_holds_need_authority_and_a_live_file => timed_blob_holds;
    a_stalled_hold_leaves_other_spaces_timed_blobs_available => independent_deadlines;
    a_burst_past_the_fan_out_limit_gets_overloaded => fan_out_limit;
}

/// §15.1: a later publication to the same space waits for the held read.
/// An independent actor must commit and deliver before we let the read go.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_local_read_orders_only_its_space() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (broker, primary, _) = counting::start(&env, Start::default()).await;
    let id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let slow = create_space(&mut owner).await;
    let other = create_space(&mut owner).await;
    let (fast, added) = space_with(&mut owner, &mut []).await;
    let head = send_text(&mut owner, slow, 0, b"before")
        .await
        .annotation
        .statement
        .seq;
    let (entered, release) = primary.hold_page(slow, Seq(head.0 + 1));
    let read = owner.frame(&rtk_proto::CursorRead {
        space: slow,
        after: head,
        max: 10,
    });
    let reading = owner.send_frames(vec![read]).await[0];
    tokio::time::timeout(WAIT, entered).await.unwrap().unwrap();
    // A two-space operation must wait for the second space too, and a
    // subsequent request in its first space cannot overtake it.
    let both = owner.frame(&SessionResume {
        cursors: vec![
            Cursor {
                space: other,
                after: Seq(0),
            },
            Cursor {
                space: slow,
                after: head,
            },
        ],
    });
    let probe = owner.frame(&rtk_proto::CursorRead {
        space: other,
        after: Seq(0),
        max: 0,
    });
    let later = owner.frame(&message(&id, slow, 0, &Spec::text(), b"later"));
    let queued = owner.send_frames(vec![both, probe, later]).await;
    let accepted = send_text(&mut owner, fast, 1, b"independent").await;
    assert_eq!(accepted.annotation.statement.seq, Seq(added + 1));
    assert_eq!(
        items(&mut owner, 1, WAIT).await[0].body().unwrap(),
        b"independent"
    );
    for &corr in &queued {
        rtk_testkit::assert_pending(owner.response(corr)).await;
    }
    release.send(()).unwrap();
    let end: rtk_proto::CursorEnd = owner.response(reading).await.unwrap().open().unwrap();
    assert_eq!((end.space, end.through), (slow, head));
    owner
        .response(queued[0])
        .await
        .unwrap()
        .open::<Accepted>()
        .unwrap();
    let end: rtk_proto::CursorEnd = owner.response(queued[1]).await.unwrap().open().unwrap();
    assert_eq!(end.space, other);
    let sent: SendAccepted = owner.response(queued[2]).await.unwrap().open().unwrap();
    assert_eq!(sent.annotation.statement.seq, Seq(head.0 + 1));
    owner.close().await;
    broker.stop().await;
}

/// A held page must stop neither requests nor live delivery on the
/// same socket. The slow page still arrives once the store releases it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_catch_up_page_does_not_block_the_socket() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (broker, primary, _) = counting::start(&env, Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut sender = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let slow = create_space(&mut owner).await;
    let (fast, added) = space_with(&mut owner, &mut [&mut sender]).await;
    let archive = create_space(&mut owner).await;
    let stored = send_text(&mut owner, archive, 0, b"another backlog").await;
    let first = send_text(&mut owner, slow, 0, b"catch up").await;
    let after = first.annotation.statement.seq.0 - 1;
    let (entered, release) = primary.hold_page(slow, first.annotation.statement.seq);
    resume(&mut owner, slow, after).await;
    tokio::time::timeout(WAIT, entered).await.unwrap().unwrap();
    let sent = send_text(&mut owner, fast, 1, b"while reading").await;
    assert_eq!(sent.annotation.statement.seq, Seq(added + 1));
    let incoming = send_text(&mut sender, fast, 1, b"from another device").await;
    let live = items(&mut owner, 2, WAIT).await;
    assert_seqs(&live, &broker.key, &[added + 1, added + 2]);
    assert_eq!(
        live[1].annotation().statement.message_ref(),
        incoming.annotation.statement.message_ref()
    );
    assert_eq!(live[1].body().unwrap(), b"from another device");
    // Subscribing and reading another backlog must also progress.
    resume(&mut owner, archive, stored.annotation.statement.seq.0 - 1).await;
    let page = items(&mut owner, 1, WAIT).await;
    assert_eq!(
        page[0].annotation().statement.message_ref(),
        stored.annotation.statement.message_ref()
    );
    release.send(()).unwrap();
    let got = items(&mut owner, 1, WAIT).await;
    assert_eq!(
        got[0].annotation().statement.message_ref(),
        first.annotation.statement.message_ref()
    );
    assert_eq!(got[0].body().unwrap(), b"catch up");
    sender.close().await;
    owner.close().await;
    broker.stop().await;
}

/// A session whose place has to be renewed (§4.4) renews it for a delivery and for a request at
/// once, each in a transaction of the store's only writer. Neither may keep the other from its end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delivery_and_a_request_that_both_renew_the_session_go_on() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let options = Start {
        clock: Some(clock.clone()),
        ..Start::default()
    };
    let (broker, primary, _) = counting::start(&env, options).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut sender = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let (space, _) = space_with(&mut owner, &mut [&mut sender]).await;
    // Without its standing the delivery waits, and tries again all the time.
    let standing = rtk_proto::Scope::Principal(owner.id.principal);
    primary.refuse_standing(standing);
    let before = primary.standing_reads(standing);
    send_text(&mut sender, space, 1, b"waits").await;
    // The sender subscribes too. Finish its delivery before either lease can expire.
    assert_eq!(
        items(&mut sender, 1, WAIT).await[0].body().unwrap(),
        b"waits"
    );
    let deadline = tokio::time::Instant::now() + WAIT;
    let delivery = loop {
        let last = primary.standing(standing);
        if last.count > before {
            break last.task.expect("the delivery's task");
        }
        assert!(tokio::time::Instant::now() < deadline, "the delivery");
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    };
    let writer = rtk_proto::Scope::Deployment;
    // The broker's own round, which is rarer, may renew the place first, also for a time that has
    // only just come. Then the delivery has nothing to renew until the clock moves again.
    let (mut begun, release) = primary.hold_begun(writer, delivery);
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        clock.advance(DurationMs::from_secs(6));
        let next = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
        if let Ok(held) = tokio::time::timeout_at(next, &mut begun).await {
            break held.unwrap();
        }
        assert!(next < deadline, "the delivery never renews the session");
    }
    // The connection answers this one itself. The delivery has the writer and the round waits for it
    // at most once, so of two that wait one is this request.
    let request = owner.frame(&SessionResume { cursors: vec![] });
    let request = owner.send_frames(vec![request]).await[0];
    let deadline = tokio::time::Instant::now() + WAIT;
    while primary.begin_waiters(writer) < 2 {
        assert!(tokio::time::Instant::now() < deadline, "the request waits");
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    release.send(()).unwrap();
    owner.response(request).await.expect("an answer");
    primary.allow_standing();
    let got = items(&mut owner, 1, WAIT).await;
    assert_eq!(got[0].body().unwrap(), b"waits");
    sender.close().await;
    owner.close().await;
    broker.stop().await;
}

/// The fan-out is armed before the final read. If that read has already
/// taken an empty snapshot, a live item arriving meanwhile still has to
/// reach the reader without a later message to expose the gap.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_live_item_racing_the_last_catch_up_read_arrives_once() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (broker, primary, _) = counting::start(&env, Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut sender = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let (fast, _) = space_with(&mut owner, &mut [&mut sender]).await;
    let space = create_space(&mut owner).await;
    let added = add_members(&mut owner, space, 0, &[&sender.id]).await;
    let hold = || primary.hold_page(space, Seq(added + 1));
    let (notices, finish_notices) = hold();
    resume(&mut owner, space, added).await;
    tokio::time::timeout(WAIT, notices).await.unwrap().unwrap();
    let (content, finish_content) = hold();
    finish_notices.send(()).unwrap();
    tokio::time::timeout(WAIT, content).await.unwrap().unwrap();
    let (tail, release) = hold();
    finish_content.send(()).unwrap();
    tokio::time::timeout(WAIT, tail).await.unwrap().unwrap();

    let raced = send_text(&mut sender, space, 1, b"during handoff").await;
    send_text(&mut sender, fast, 1, b"still live").await;
    let live = items(&mut owner, 1, WAIT).await;
    assert_eq!(live[0].body().unwrap(), b"still live");
    release.send(()).unwrap();
    let got = items(&mut owner, 1, WAIT).await;
    assert_eq!(
        got[0].annotation().statement.message_ref(),
        raced.annotation.statement.message_ref()
    );
    assert_eq!(got[0].body().unwrap(), b"during handoff");
    assert!(items(&mut owner, 1, QUIET).await.is_empty());
    sender.close().await;
    owner.close().await;
    broker.stop().await;
}

// Pipelined POSTs have to sign the second header before the first acknowledgment.
fn second_message(
    id: &Identity,
    first: &rtk_proto::SendMessage,
    body: &[u8],
) -> rtk_proto::SendMessage {
    let space = first.header.statement.space;
    let link = rtk_proto::ChainLink::GENESIS
        .next(1, &first.header)
        .unwrap();
    let header = altered_header(id, space, &Spec::text(), body, |h| h.prev_link = link);
    message_with(header, space, 0, body)
}

/// A synchronous POST cannot overtake an earlier live request on the
/// same session. Each acknowledgment must take the requested return path.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn switching_post_mode_preserves_space_order() {
    use rtk_broker::wire::SpaceCreate;
    use rtk_proto::CursorRead;
    use rtk_types::SpaceId;
    use std::time::Duration;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (broker, primary, _) = counting::start(&env, Start::default()).await;
    let id = env.org.identity();
    let mut client = Https::new(broker.addr, &env.ca);
    client.establish(&id).await.unwrap();
    let space = SpaceId::from_bytes(random16());
    let create = SpaceCreate {
        space,
        epoch: 0,
        policy: rtk_broker::SpacePolicy::new_private(id.principal),
        retention: None,
    };
    let made = client.frames(vec![Frame::wrap(1, &create).unwrap()]).await;
    open_or_refusal::<rtk_broker::wire::SpaceCreated>(&made[0]).unwrap();
    let live = |frame: Frame| {
        client.authed(
            "POST",
            "/v1/frames?live=1",
            rtk_codec::to_vec(&vec![frame]).unwrap(),
        )
    };
    let (entered, release) = primary.hold_page(space, Seq(1));
    let read = Frame::wrap(
        2,
        &CursorRead {
            space,
            after: Seq(0),
            max: 1,
        },
    )
    .unwrap();
    let sent = message(&id, space, 0, &Spec::text(), b"first");
    let first = Frame::wrap(3, &sent).unwrap();
    let second = Frame::wrap(4, &second_message(&id, &sent, b"second")).unwrap();
    for frame in [read, first] {
        let reply = live(frame).await;
        assert_eq!(reply.status, 200);
        assert!(
            rtk_codec::from_slice::<Vec<Frame>>(&reply.body)
                .unwrap()
                .is_empty()
        );
    }
    tokio::time::timeout(WAIT, entered).await.unwrap().unwrap();
    let later = client.frames(vec![second]);
    tokio::pin!(later);
    let early = tokio::time::timeout(Duration::from_secs(2), &mut later).await;
    release.send(()).unwrap();
    let response = match early {
        Ok(response) => response,
        Err(_) => tokio::time::timeout(WAIT, later).await.unwrap(),
    };
    assert_eq!(response.len(), 1);
    assert_eq!(response[0].corr, 4);
    let second = open_or_refusal::<SendAccepted>(&response[0]).unwrap();
    let replies = tokio::time::timeout(WAIT, async {
        let mut replies = Vec::new();
        loop {
            let batch = client.poll(500).await;
            let done = batch.iter().any(|frame| frame.corr == 3);
            replies.extend(batch);
            if done {
                return replies;
            }
        }
    })
    .await
    .unwrap();
    let (first, read) = replies.split_last().unwrap();
    assert!(read.iter().all(|frame| frame.corr == 2));
    read.last().unwrap().open::<rtk_proto::CursorEnd>().unwrap();
    assert_eq!(first.corr, 3);
    let first = open_or_refusal::<SendAccepted>(first).unwrap();
    assert!(
        client.poll(100).await.is_empty(),
        "POST reply leaked onto the live stream"
    );
    broker.stop().await;
    assert_eq!(
        second.annotation.statement.seq.0,
        first.annotation.statement.seq.0 + 1
    );
}

/// A plain server supports the same live opt-in as a federating one.
/// Hold the actor at its authority append, with both sends in the same POST.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_local_actor_does_not_block_a_live_https_batch() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (broker, primary, _) = counting::start(&env, Start::default()).await;
    let id = env.org.identity();
    let mut client = Https::new(broker.addr, &env.ca);
    client.establish(&id).await.unwrap();
    let [slow, fast] = [(); 2].map(|_| rtk_types::SpaceId::from_bytes(random16()));
    let create = |space| rtk_broker::wire::SpaceCreate {
        space,
        epoch: 0,
        policy: rtk_broker::SpacePolicy::new_private(id.principal),
        retention: None,
    };
    let send = |space, body: &[u8]| message(&id, space, 0, &Spec::text(), body);
    let before = send(slow, b"before");
    let setup = client
        .frames(vec![
            Frame::wrap(1, &create(slow)).unwrap(),
            Frame::wrap(2, &create(fast)).unwrap(),
            Frame::wrap(3, &before).unwrap(),
        ])
        .await;
    let first: SendAccepted = setup[2].open().unwrap();
    let (entered, release) = primary.hold_next_authority_append(slow);
    let requests = vec![
        Frame::wrap(4, &burn_of(&id, slow, &first)).unwrap(),
        Frame::wrap(5, &second_message(&id, &before, b"later")).unwrap(),
        Frame::wrap(6, &send(fast, b"independent")).unwrap(),
    ];
    let body = rtk_codec::to_vec(&requests).unwrap();
    tokio::time::timeout(WAIT, async {
        let reply = client.authed("POST", "/v1/frames?live=1", body).await;
        assert_eq!(reply.status, 200);
        assert!(
            rtk_codec::from_slice::<Vec<Frame>>(&reply.body)
                .unwrap()
                .is_empty()
        );
        entered.await.unwrap();
        let early = client.poll(5000).await;
        assert_eq!(early.len(), 1);
        assert_eq!(early[0].corr, 6);
        let sent: SendAccepted = early[0].open().unwrap();
        assert_eq!(sent.annotation.statement.space, fast);
        release.send(()).unwrap();
        let mut late = Vec::new();
        while late.len() < 2 {
            late.extend(client.poll(500).await);
        }
        assert_eq!([late[0].corr, late[1].corr], [4, 5]);
        late[0].open::<AuthorityAck>().unwrap();
        let sent: SendAccepted = late[1].open().unwrap();
        assert_eq!(sent.annotation.statement.space, slow);
    })
    .await
    .expect("the other space can publish before the burn finishes");
    broker.stop().await;
}

async fn remove_sender_registers(env: &Env, space: rtk_types::SpaceId, id: &Identity) {
    // A pre-upgrade store has the commit and burn notice but no chain registers.
    for (label, suffix) in [
        ("sender-head", id.device.as_bytes().as_slice()),
        ("sender-heads-ready", &[]),
    ] {
        let mut bytes = Vec::new();
        rtk_codec::write_bytes(&mut bytes, label.as_bytes());
        rtk_codec::write_bytes(&mut bytes, suffix);
        let params = [
            SqlParam::Bytes(space.as_bytes().to_vec()),
            SqlParam::Bytes(rtk_crypto::sha256(&bytes).to_vec()),
        ];
        assert_eq!(
            env.query_count(
                Db::Primary,
                "SELECT count(*) FROM registers WHERE space_id=$1 AND key=$2",
                &params
            )
            .await,
            1
        );
        env.execute(
            Db::Primary,
            "DELETE FROM registers WHERE space_id=$1 AND key=$2",
            &params,
        )
        .await;
    }
}

async fn sender_upgrade(env: Env) {
    let broker = env.start(Start::default()).await;
    let id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut alice).await;
    add_members(&mut alice, space, 0, &[&env.org.identity()]).await;
    let sent = send_text(&mut alice, space, 1, b"temporary").await;
    open_or_refusal::<AuthorityAck>(&alice.call(&burn_of(&id, space, &sent)).await).unwrap();
    alice.close().await;
    broker.stop().await;

    remove_sender_registers(&env, space, &id).await;

    let broker = env.start(Start::default()).await;
    let mut alice = Client::connect(broker.addr, &env.ca, &id).await;
    send_text(&mut alice, space, 1, b"after upgrade").await;
    send_text(&mut alice, space, 1, b"next position").await;
    alice.close().await;
    broker.stop().await;
}

async fn sender_position(env: Env) {
    let broker = env.start(Start::default()).await;
    let mut alice = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let space = create_space(&mut alice).await;
    let pending = message(&alice.id, space, 0, &Spec::text(), b"draft");
    let member = env.org.identity();
    let invite = commit(&alice.id, space, 0, Generation(1), &[&member], &[]);
    let first = send_text(&mut alice, space, 0, b"first")
        .await
        .annotation
        .statement
        .seq
        .0;
    assert_eq!(
        open_or_refusal::<SendAccepted>(&alice.call(&pending).await),
        Err(Outcome::HeaderMismatch)
    );
    assert_eq!(
        open_or_refusal::<SendAccepted>(&alice.call(&invite).await),
        Err(Outcome::HeaderMismatch)
    );
    assert_eq!(
        add_members(&mut alice, space, 0, &[&member]).await,
        first + 1
    );
    assert_eq!(
        send_text(&mut alice, space, 1, b"draft")
            .await
            .annotation
            .statement
            .seq,
        Seq(first + 2)
    );
    alice.close().await;
    broker.stop().await;
}
/// An authorization captured before the storage read cannot grant
/// access to the next stay's rows, even to their high-water mark.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removal_during_a_cursor_read_limits_the_page_and_its_head() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (broker, primary, _) = counting::start(&env, Start::default()).await;
    let mut alice = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let bob_id = env.org.identity();
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let (space, added) = space_with(&mut alice, &mut [&mut bob]).await;
    bob.close().await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let (entered, release) = primary.hold_before_page(space, Seq(added + 1));
    let read = bob.frame(&rtk_proto::CursorRead {
        space,
        after: Seq(added),
        max: 16,
    });
    let corr = bob.send_frames(vec![read]).await[0];
    tokio::time::timeout(WAIT, entered).await.unwrap().unwrap();
    let remove = commit(&alice.id, space, 1, Generation(1), &[], &[bob_id.device]);
    let removed: SendAccepted = open_or_refusal(&alice.call(&remove).await).unwrap();
    let until = removed.annotation.statement.seq;
    send_text(&mut alice, space, 2, b"after the removal").await;
    release.send(()).unwrap();
    let item = bob.response(corr).await.unwrap();
    assert_eq!(Item::from_frame(&item).unwrap().seq(), until.0);
    let end: rtk_proto::CursorEnd = bob.response(corr).await.unwrap().open().unwrap();
    assert_eq!(end.through, until);
    bob.close().await;
    alice.close().await;
    broker.stop().await;
}

/// Bob is removed while he is away, and added again before he is back. He reads what was said up to
/// his removal and learns of it, and nothing from between his stays; then the same session reads
/// his new one. The other spaces he names beside it are not refused for it.
async fn removed_while_away(env: Env) {
    let broker = env.start(Start::default()).await;
    let bob_id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let (space, added) = space_with(&mut alice, &mut [&mut bob]).await;
    let (other, joined) = space_with(&mut alice, &mut [&mut bob]).await;
    bob.close().await;

    let position = |accepted: SendAccepted| accepted.annotation.statement.seq.0;
    let last = position(send_text(&mut alice, space, 1, b"for bob").await);
    let removal = commit(&alice.id, space, 1, Generation(1), &[], &[bob_id.device]);
    let removal = position(open_or_refusal(&alice.call(&removal).await).unwrap());
    let between = position(send_text(&mut alice, space, 2, b"not for bob").await);
    let elsewhere = position(send_text(&mut alice, other, 1, b"elsewhere").await);

    let cursors = |after: u64| SessionResume {
        cursors: vec![
            Cursor {
                space,
                after: Seq(after),
            },
            Cursor {
                space: other,
                after: Seq(joined),
            },
        ],
    };
    let of = |items: &[Item], space| -> Vec<u64> {
        let of = items.iter().filter(|item| item.space() == space);
        of.map(Item::seq).collect()
    };
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    open_or_refusal::<Accepted>(&bob.call(&cursors(added)).await).unwrap();
    let mut read = Vec::new();
    while of(&read, space).last() < Some(&removal) || of(&read, other).is_empty() {
        let frame = bob.next(WAIT).await.expect("bob reads to his removal");
        read.extend(Item::from_frame(&frame));
    }
    assert_eq!(of(&read, space), [last, removal]);
    assert_eq!(of(&read, other), [elsewhere]);
    // Past it the space is none of his: he may not write there, and has nothing left to read.
    let late = message(&bob.id, space, 2, &Spec::text(), b"still here");
    assert_eq!(refused(&bob.call(&late).await), Outcome::NotFound);
    let past = SessionResume {
        cursors: vec![Cursor {
            space,
            after: Seq(removal),
        }],
    };
    assert_eq!(refused(&bob.call(&past).await), Outcome::NotFound);
    bob.close().await;

    let again = add_members(&mut alice, space, 2, &[&bob_id]).await;
    let welcome = position(send_text(&mut alice, space, 3, b"welcome back").await);
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    resume(&mut bob, space, added).await;
    let read = items_through(&mut bob, removal, WAIT).await;
    assert_seqs(&read, &broker.key, &[last, removal]);
    resume(&mut bob, space, removal).await;
    let read = items_through(&mut bob, welcome, WAIT).await;
    assert_seqs(&read, &broker.key, &[again, welcome]);
    assert!(matches!(read[0], Item::Welcome(_)));
    assert!(between < again);
    alice.close().await;
    bob.close().await;
    broker.stop().await;
}

/// Bob is removed while he is away, and after him more devices than a roster names. He still reads
/// up to his removal.
async fn removed_before_many(env: Env) {
    const BATCH: usize = 65;
    let broker = env.start(Start::default()).await;
    let bob_id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let (space, added) = space_with(&mut alice, &mut [&mut bob]).await;
    bob.close().await;

    let position = |accepted: SendAccepted| accepted.annotation.statement.seq.0;
    let removal = commit(&alice.id, space, 1, Generation(1), &[], &[bob_id.device]);
    let removal = position(open_or_refusal(&alice.call(&removal).await).unwrap());
    for round in 0..4 {
        let epoch = 2 + 2 * round;
        let others: Vec<Identity> = (0..BATCH).map(|_| env.org.identity()).collect();
        let named: Vec<&Identity> = others.iter().collect();
        add_members(&mut alice, space, epoch, &named).await;
        let devices: Vec<_> = others.iter().map(|other| other.device).collect();
        let gone = commit(&alice.id, space, epoch + 1, Generation(1), &[], &devices);
        open_or_refusal::<SendAccepted>(&alice.call(&gone).await).unwrap();
    }

    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    resume(&mut bob, space, added).await;
    let read = items_through(&mut bob, removal, WAIT).await;
    assert_seqs(&read, &broker.key, &[removal]);
    // Another stay that ends before he is back takes nothing from that.
    bob.close().await;
    add_members(&mut alice, space, 10, &[&bob_id]).await;
    let gone = commit(&alice.id, space, 11, Generation(1), &[], &[bob_id.device]);
    open_or_refusal::<SendAccepted>(&alice.call(&gone).await).unwrap();
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    resume(&mut bob, space, added).await;
    let read = items_through(&mut bob, removal, WAIT).await;
    assert_seqs(&read, &broker.key, &[removal]);
    // Somebody who was never there is told no more than before.
    let mut stranger = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let read = SessionResume {
        cursors: vec![Cursor {
            space,
            after: Seq(added),
        }],
    };
    assert_eq!(refused(&stranger.call(&read).await), Outcome::NotFound);
    alice.close().await;
    bob.close().await;
    stranger.close().await;
    broker.stop().await;
}

/// A sender still gets every retained report. A gap is distinct from an ACK.
async fn report_limit(env: Env) {
    use rtk_broker::wire::{KeptReports, ReportsRead};
    use rtk_proto::{Issuer, Receipt, ReceiptKind, ReceiptSubject, Receipts};
    let broker = env.start(Start::default()).await;
    let (author, reader) = (env.org.identity(), env.org.identity());
    let mut alice = Client::connect(broker.addr, &env.ca, &author).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &reader).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;
    let message = send_text(&mut alice, space, 1, b"reported")
        .await
        .annotation
        .statement
        .message_ref();
    alice.close().await;
    let start = now();
    for offset in (0..8193_u64).step_by(128) {
        let receipts = (offset..(offset + 128).min(8193))
            .map(|i| {
                Signed::sign(
                    Receipt::new(
                        ReceiptKind::Validated,
                        ReceiptSubject::Message(message),
                        Issuer::Device(reader.device),
                        start.saturating_add(DurationMs::from_millis(i)),
                    )
                    .unwrap(),
                    &reader.key,
                )
                .unwrap()
            })
            .collect();
        open_or_refusal::<Accepted>(&bob.call(&Receipts { receipts }).await).unwrap();
    }
    let mut alice = Client::connect(broker.addr, &env.ca, &author).await;
    let mut taken = 0;
    let mut count = 0;
    loop {
        let page: KeptReports =
            open_or_refusal(&alice.call(&ReportsRead { space, taken }).await).unwrap();
        assert_eq!(page.lost_through, Some(1));
        if page.reports.is_empty() {
            break;
        }
        count += page.reports.len();
        assert_eq!(page.through, count as u64 + 1);
        taken = page.through;
    }
    assert_eq!(count, 8192);
    alice.close().await;
    bob.close().await;
    broker.stop().await;
}

/// Bob asks to be readmitted, more often than the broker keeps stays apart, and reads nothing meanwhile.
/// Alice lets him in each time, removes him, adds him, and removes him again after the broker started
/// anew. He reads each stay up to the commit that ended it, and nothing from between two of them. In
/// whichever he is, the broker counts the commits that wait for him there, so he takes none for a sign
/// that his state is an old copy.
async fn stays_while_away(env: Env) {
    use rtk_broker::endpoint_state::{DeviceState, StartupEvidence, StartupQuery};
    let broker = env.start(Start::default()).await;
    let (alice_id, bob_id) = (env.org.identity(), env.org.identity());
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let (space, added) = space_with(&mut alice, &mut [&mut bob]).await;
    let call = |op: &str, body| Frame {
        cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
        op: op.into(),
        corr: 900,
        body,
    };
    let state = |epoch| {
        let state = DeviceState {
            device: bob_id.device,
            generation: 1,
            epochs: vec![(space, epoch)],
        };
        Signed::sign(state, &bob_id.key).unwrap()
    };
    let register = call("endpoint.register", rtk_codec::to_vec(&state(1)).unwrap());
    let reply = bob.call_frame(register).await;
    rtk_codec::from_slice::<()>(&reply.body).unwrap();

    let position = |accepted: SendAccepted| accepted.annotation.statement.seq.0;
    let mut stays: Vec<(u64, u64, Vec<u64>)> = Vec::new();
    let mut from = added;
    let mut first = None;
    let returns = 67;
    for epoch in 1..=returns {
        let said = position(send_text(&mut alice, space, epoch, b"for bob").await);
        let ask = rtk_broker::wire::JoinRequestSubmit {
            space,
            sealed: b"readmit me".to_vec(),
            request: rtk_types::RequestId::from_bytes(random16()),
            response: None,
            recipient: None,
        };
        open_or_refusal::<Accepted>(&bob.call(&ask).await).unwrap();
        let removes = [bob_id.device];
        let swap = commit(&alice.id, space, epoch, Generation(1), &[&bob_id], &removes);
        let swap = position(open_or_refusal(&alice.call(&swap).await).unwrap());
        // His request has a place in the space too.
        let asked = swap - 1;
        let read = first.into_iter().chain([said, asked, swap]);
        stays.push((epoch, from, read.collect()));
        // The next stay begins with the commit that ends this one.
        (from, first) = (swap - 1, Some(swap));
    }
    bob.close().await;
    let mut removed = async |alice: &mut Client, epoch, from, first: u64| {
        let said = position(send_text(alice, space, epoch, b"for bob").await);
        let gone = commit(
            &alice.id,
            space,
            epoch,
            Generation(1),
            &[],
            &[bob_id.device],
        );
        let gone = position(open_or_refusal(&alice.call(&gone).await).unwrap());
        stays.push((epoch, from, vec![first, said, gone]));
        gone
    };
    let gone = removed(&mut alice, returns + 1, from, first.unwrap()).await;
    send_text(&mut alice, space, returns + 2, b"not for bob").await;
    let again = add_members(&mut alice, space, returns + 2, &[&bob_id]).await;
    alice.close().await;
    broker.stop().await;
    env.before_first_audit();
    let broker = env.start(Start::default()).await;
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let end = removed(&mut alice, returns + 3, gone, again).await;
    send_text(&mut alice, space, returns + 4, b"not for bob").await;

    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    for (epoch, from, expected) in stays {
        let query = StartupQuery {
            nonce: [31; 32],
            local: state(epoch),
        };
        let query = rtk_codec::to_vec(&Signed::sign(query, &bob_id.key).unwrap()).unwrap();
        let reply = bob.call_frame(call("endpoint.startup", query)).await;
        let evidence: Signed<StartupEvidence> = rtk_codec::from_slice(&reply.body).unwrap();
        let told = &evidence.verify(&broker.key).unwrap().epochs[0];
        assert_eq!((told.epoch, told.queued_handshakes), (epoch + 1, 1));
        let last = *expected.last().unwrap();
        let page = rtk_proto::CursorRead {
            space,
            after: Seq(from),
            max: 256,
        };
        let page = bob.frame(&page);
        let page = bob.send_frames(vec![page]).await[0];
        let mut read = Vec::new();
        for _ in &expected {
            read.push(Item::from_frame(&bob.response(page).await.unwrap()).unwrap());
        }
        assert_seqs(&read, &broker.key, &expected);
        let end: rtk_proto::CursorEnd = bob.response(page).await.unwrap().open().unwrap();
        assert_eq!(end.through, Seq(last));
        resume(&mut bob, space, from).await;
        let read = items_through(&mut bob, last, WAIT).await;
        assert_seqs(&read, &broker.key, &expected);
    }
    let past = SessionResume {
        cursors: vec![Cursor {
            space,
            after: Seq(end),
        }],
    };
    assert_eq!(refused(&bob.call(&past).await), Outcome::NotFound);
    alice.close().await;
    bob.close().await;
    broker.stop().await;
}

/// Bob is away while Alice removes him and adds him again 66 times, and removes him for good. The space
/// moves on between any two of his stays, so no two of them can be kept as one. The broker remembers the
/// 64 oldest and the latest. Bob reads each of those to its end. From the last of the 64 he comes to the
/// latest, and learns that he is out. The two between he never gets, nor anything from outside a stay.
async fn separate_stays(env: Env) {
    const REMEMBERED: usize = 64;
    let broker = env.start(Start::default()).await;
    let (alice_id, bob_id) = (env.org.identity(), env.org.identity());
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let (space, mut joined) = space_with(&mut alice, &mut [&mut bob]).await;
    bob.close().await;
    let position = |accepted: SendAccepted| accepted.annotation.statement.seq.0;
    let mut stays: Vec<[u64; 3]> = Vec::new();
    for stay in 0..REMEMBERED as u64 + 3 {
        let epoch = 1 + 2 * stay;
        if stay > 0 {
            joined = add_members(&mut alice, space, epoch - 1, &[&bob_id]).await;
        }
        let said = position(send_text(&mut alice, space, epoch, b"for bob").await);
        let gone = commit(
            &alice.id,
            space,
            epoch,
            Generation(1),
            &[],
            &[bob_id.device],
        );
        let gone = position(open_or_refusal(&alice.call(&gone).await).unwrap());
        send_text(&mut alice, space, epoch + 1, b"not for bob").await;
        stays.push([joined, said, gone]);
    }
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let latest = stays.pop().unwrap();
    stays.truncate(REMEMBERED);
    let mut read = stays[0][0] - 1;
    for expected in stays.into_iter().chain([latest]) {
        resume(&mut bob, space, read).await;
        let got = items_through(&mut bob, expected[2], WAIT).await;
        assert_seqs(&got, &broker.key, &expected);
        read = expected[2];
    }
    let past = SessionResume {
        cursors: vec![Cursor {
            space,
            after: Seq(read),
        }],
    };
    assert_eq!(refused(&bob.call(&past).await), Outcome::NotFound);
    alice.close().await;
    bob.close().await;
    broker.stop().await;
}

/// Alice sends and goes away. Bob acknowledges one message and refuses the other. The broker
/// restarts, and Alice reads both reports when she is back, again until she says that she has them.
async fn reports_while_away(env: Env) {
    use rtk_broker::wire::{KeptReports, Report, ReportsRead};
    let broker = env.start(Start::default()).await;
    let (alice_id, bob_id) = (env.org.identity(), env.org.identity());
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;
    let read = send_text(&mut alice, space, 1, b"read").await;
    let refusal = send_text(&mut alice, space, 1, b"refused").await;
    alice.close().await;

    let message = |accepted: &SendAccepted| accepted.annotation.statement.message_ref();
    let receipt = |message| {
        let receipt = rtk_proto::Receipt::new(
            rtk_proto::ReceiptKind::DeliveredToEndpoint,
            rtk_proto::ReceiptSubject::Message(message),
            rtk_proto::Issuer::Device(bob_id.device),
            now(),
        );
        Signed::sign(receipt.unwrap(), &bob_id.key).unwrap()
    };
    let delivered = receipt(message(&read));
    // One about a message that nobody sent is nobody's to read.
    let mut invented = message(&read);
    invented.header_digest = rtk_types::HeaderDigest::from_bytes([7; 32]);
    let receipts = rtk_proto::Receipts {
        receipts: vec![delivered.clone(), receipt(invented)],
    };
    open_or_refusal::<Accepted>(&bob.call(&receipts).await).unwrap();
    let denial = rtk_proto::Denial {
        sealed_rule: None,
        message: message(&refusal),
        outcome: Outcome::PolicyDenied,
    };
    open_or_refusal::<Accepted>(&bob.call(&denial).await).unwrap();
    bob.close().await;
    broker.stop().await;
    env.before_first_audit();

    let broker = env.start(Start::default()).await;
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    use rtk_retention::audit::{AuditKind, AuditSubject};
    let events = broker.audited(space).await;
    let deliveries: Vec<_> = events
        .iter()
        .filter(|event| event.kind == AuditKind::Delivered)
        .collect();
    assert_eq!(deliveries.len(), 1);
    assert_eq!(deliveries[0].actor, Some(bob_id.device));
    assert_eq!(deliveries[0].subject, AuditSubject::Message(message(&read)));
    let kept = [Report::Receipt(delivered), Report::Denial(denial)];
    let mut through = 0;
    for _ in 0..2 {
        let page = alice.call(&ReportsRead { space, taken: 0 }).await;
        let page: KeptReports = open_or_refusal(&page).unwrap();
        assert_eq!(page.lost_through, None);
        assert_eq!(page.reports, kept);
        through = page.through;
    }
    // They are hers alone.
    let page = bob.call(&ReportsRead { space, taken: 0 }).await;
    let page: KeptReports = open_or_refusal(&page).unwrap();
    assert!(page.reports.is_empty());
    for taken in [through, 0] {
        let page = alice.call(&ReportsRead { space, taken }).await;
        let page: KeptReports = open_or_refusal(&page).unwrap();
        assert!(page.reports.is_empty());
    }
    let mut stranger = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let page = stranger.call(&ReportsRead { space, taken: 0 }).await;
    assert_eq!(refused(&page), Outcome::NotFound);
    for client in [alice, bob, stranger] {
        client.close().await;
    }
    broker.stop().await;
}

/// The broker's clock is set back by an hour. What it sequences then is dated no earlier than what
/// came before it, because members judge an item by its time (§6.13). A session opened then lasts by
/// that clock, and not by the later time the space has reached.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_clock_set_back_dates_nothing_before_what_it_follows() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let mut start = Start {
        clock: Some(clock.clone()),
        ..Start::default()
    };
    start.limits.session_ttl_ms = DurationMs::from_hours(3).as_millis();
    let broker = env.start(start).await;
    let id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut alice).await;
    let mut last = rtk_types::Timestamp::from_millis(0);
    for (body, hours) in [(b"one", 1), (b"two", 0), (b"six", 2), (b"ten", 4)] {
        if hours == 4 {
            alice.close().await;
            clock.set(now().saturating_add(DurationMs::from_hours(hours)));
            alice = Client::connect(broker.addr, &env.ca, &id).await;
        }
        clock.set(now().saturating_add(DurationMs::from_hours(hours)));
        let sent = send_text(&mut alice, space, 0, body).await;
        let at = sent.annotation.statement.delivered_at;
        assert!(at >= last);
        last = at;
    }
    assert!(last >= clock.now());
    alice.close().await;

    clock.set(now());
    let mut alice = Client::connect(broker.addr, &env.ca, &id).await;
    assert!(alice.expires < last);
    let sent = send_text(&mut alice, space, 0, b"back").await;
    assert!(sent.annotation.statement.delivered_at >= last);
    alice.close().await;
    broker.stop().await;
}

/// Two authenticated clients interleave sends; both see one order, the broker's, with every
/// annotation signed; a resent message is deduplicated (same position, no second delivery) and
/// a different message under the same idempotency key is refused.
async fn send_receive_in_order(env: Env) {
    let broker = env.start(Start::default()).await;
    let alice_id = env.org.identity();
    let bob_id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let (space, added) = space_with(&mut alice, &mut [&mut bob]).await;

    let mut accepted: Vec<SendAccepted> = Vec::new();
    let mut sent = Vec::new();
    for round in 0..5u8 {
        let a = message(&alice.id, space, 1, &Spec::text(), &[b'a', round]);
        let reply = alice.call(&a).await;
        accepted.push(open_or_refusal(&reply).unwrap());
        sent.push((a, vec![b'a', round]));
        let b = message(&bob.id, space, 1, &Spec::text(), &[b'b', round]);
        let reply = bob.call(&b).await;
        accepted.push(open_or_refusal(&reply).unwrap());
        sent.push((b, vec![b'b', round]));
    }
    let seqs: Vec<u64> = accepted
        .iter()
        .map(|a| a.annotation.statement.seq.0)
        .collect();
    let expected: Vec<u64> = (added + 1..=added + 10).collect();
    assert_eq!(seqs, expected, "each send is sequenced next");
    for a in &accepted {
        a.annotation.verify(&broker.key).unwrap();
        a.receipt.verify(&broker.key).unwrap();
        assert!(!a.deduplicated);
    }

    let at_alice = items(&mut alice, 10, WAIT).await;
    let at_bob = items(&mut bob, 10, WAIT).await;
    assert_seqs(&at_alice, &broker.key, &expected);
    assert_seqs(&at_bob, &broker.key, &expected);
    let bodies: Vec<Vec<u8>> = at_bob.iter().filter_map(Item::body).collect();
    let sent_bodies: Vec<Vec<u8>> = sent.iter().map(|(_, body)| body.clone()).collect();
    assert_eq!(
        bodies, sent_bodies,
        "ciphertext delivered unchanged, in order"
    );

    // The same message again: deduplicated at its original position, delivered to no one.
    let (third, _) = &sent[2];
    let reply = alice.call(third).await;
    let again: SendAccepted = open_or_refusal(&reply).unwrap();
    assert!(again.deduplicated);
    assert_eq!(
        again.annotation.statement.seq,
        accepted[2].annotation.statement.seq
    );
    assert_eq!(
        again.annotation, accepted[2].annotation,
        "re-derived byte for byte"
    );
    // A different message under the same send key is refused.
    let mut spec = Spec::text();
    spec.request = third.header.statement.request_id;
    spec.idempotency = third.header.statement.idempotency_key.0;
    let other = message(&alice.id, space, 1, &spec, b"different");
    let reply = alice.call(&other).await;
    assert_eq!(refused(&reply), Outcome::HeaderMismatch);
    assert!(
        items(&mut bob, 1, QUIET).await.is_empty(),
        "no duplicate delivery"
    );
    assert!(
        items(&mut alice, 1, QUIET).await.is_empty(),
        "no duplicate delivery"
    );

    alice.close().await;
    bob.close().await;
    broker.stop().await;
}

/// A recipient whose connection drops resumes from its cursor and receives exactly what it
/// missed, in order (T-RESUME-2). A send transmitted just before a drop, whose response never
/// arrived, is retried after reconnecting with the same idempotency key and is sequenced once
/// (T-RESUME-1).
async fn reconnect_resumes_from_cursor(env: Env) {
    let broker = env.start(Start::default()).await;
    let alice_id = env.org.identity();
    let bob_id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let (space, added) = space_with(&mut alice, &mut [&mut bob]).await;

    for i in 0..3u8 {
        send_text(&mut alice, space, 1, &[i]).await;
    }
    let first = items(&mut bob, 3, WAIT).await;
    assert_seqs(&first, &broker.key, &[added + 1, added + 2, added + 3]);
    let cursor = first.last().unwrap().seq();
    // Bob's endpoint goes away without a close handshake.
    bob.abort();

    for i in 3..8u8 {
        send_text(&mut alice, space, 1, &[i]).await;
    }
    // Alice reads her own deliveries too.
    items_through(&mut alice, cursor + 5, WAIT).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    resume(&mut bob, space, cursor).await;
    let rest = items(&mut bob, 5, WAIT).await;
    let expected: Vec<u64> = (cursor + 1..=cursor + 5).collect();
    assert_seqs(&rest, &broker.key, &expected);
    let bodies: Vec<Vec<u8>> = rest.iter().filter_map(Item::body).collect();
    assert_eq!(bodies, (3..8u8).map(|i| vec![i]).collect::<Vec<_>>());
    assert!(items(&mut bob, 1, QUIET).await.is_empty(), "nothing twice");

    // A send goes out and the connection drops before its response arrives.
    let unacknowledged = message(&bob.id, space, 1, &Spec::text(), b"retried");
    let frame = bob.frame(&unacknowledged);
    bob.send_frames(vec![frame]).await;
    let landed = items(&mut alice, 1, WAIT).await;
    assert_eq!(landed.len(), 1, "the send was sequenced before the drop");
    bob.abort();
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let reply = bob.call(&unacknowledged).await;
    let retried: SendAccepted = open_or_refusal(&reply).unwrap();
    assert!(retried.deduplicated, "the retry is deduplicated");
    assert_eq!(retried.annotation.statement.seq.0, landed[0].seq());
    assert!(
        items(&mut alice, 1, QUIET).await.is_empty(),
        "the retried send is delivered once"
    );

    alice.close().await;
    bob.close().await;
    broker.stop().await;
}

/// A resume cursor is client input. Positions are signed 64-bit in both stores, so a cursor at or
/// past the last one is refused `malformed` (never a panic, a wrapped position or a failed store
/// read), a refused resume subscribes nothing, and the session keeps working; a cursor just
/// below the bound, or ahead of the head, is accepted and delivers nothing until something is
/// sequenced past it. Cursor reads follow the same rule.
async fn cursor_domain(env: Env) {
    let broker = env.start(Start::default()).await;
    let alice_id = env.org.identity();
    let bob_id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let (space, added) = space_with(&mut alice, &mut [&mut bob]).await;
    // Bob's later sessions come one at a time (two live sessions of a device are a clone).
    bob.close().await;

    let last = i64::MAX as u64;
    let mut fresh = Client::connect(broker.addr, &env.ca, &bob_id).await;
    for after in [u64::MAX, last + 1, last] {
        let reply = fresh
            .call(&SessionResume {
                cursors: vec![Cursor {
                    space,
                    after: Seq(after),
                }],
            })
            .await;
        assert_eq!(refused(&reply), Outcome::Malformed, "resume after {after}");
        let reply = fresh
            .call(&rtk_proto::CursorRead {
                space,
                after: Seq(after),
                max: 16,
            })
            .await;
        assert_eq!(refused(&reply), Outcome::Malformed, "read after {after}");
    }
    let sent = send_text(&mut alice, space, 1, b"after the refusals").await;
    let position = fresh
        .call(&rtk_proto::CursorRead {
            space,
            after: Seq(added),
            max: 0,
        })
        .await;
    let end: rtk_proto::CursorEnd = open_or_refusal(&position).unwrap();
    assert_eq!(end.through, sent.annotation.statement.seq);
    assert!(
        items(&mut fresh, 1, QUIET).await.is_empty(),
        "the refused resumes subscribed nothing"
    );
    resume(&mut fresh, space, added).await;
    let got = items_through(&mut fresh, sent.annotation.statement.seq.0, WAIT).await;
    assert_eq!(
        got.last().and_then(Item::body),
        Some(b"after the refusals".to_vec()),
        "the session still works"
    );
    fresh.close().await;

    let mut last_sent = sent.annotation.statement.seq.0;
    for after in [last - 1, last_sent + 1_000] {
        let mut ahead = Client::connect(broker.addr, &env.ca, &bob_id).await;
        resume(&mut ahead, space, after).await;
        let read = ahead
            .call(&rtk_proto::CursorRead {
                space,
                after: Seq(after),
                max: 16,
            })
            .await;
        let end: rtk_proto::CursorEnd = open_or_refusal(&read).unwrap();
        assert_eq!(
            end.through,
            Seq(last_sent),
            "the end names where the space stands, not where the reader does"
        );
        let behind = send_text(&mut alice, space, 1, b"behind the cursor").await;
        last_sent = behind.annotation.statement.seq.0;
        assert!(
            items(&mut ahead, 1, QUIET).await.is_empty(),
            "a cursor at {after} is past everything sequenced"
        );
        ahead.close().await;
    }
    alice.close().await;
    broker.stop().await;
}

/// Small requests cannot amplify into an unbounded response: a cursor read answers at most a
/// response body's worth of records (the reader continues from its `through`), and an HTTPS
/// batch stops running requests once a body's worth of responses is collected, answering the
/// rest `overloaded` so the client sends them again.
async fn response_budget(env: Env) {
    let budget = 256 * 1024;
    let broker = env
        .start(Start {
            limits: Limits {
                max_body_bytes: budget,
                compute_threads: 2,
                ..Limits::default()
            },
            ..Start::default()
        })
        .await;
    let alice_id = env.org.identity();
    let bob_id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let (space, added) = space_with(&mut alice, &mut [&mut bob]).await;
    bob.close().await;
    let mut last = 0;
    for i in 0..10u8 {
        last = send_text(&mut alice, space, 1, &vec![i; 60 * 1024])
            .await
            .annotation
            .statement
            .seq
            .0;
    }

    let mut https = Https::new(broker.addr, &env.ca);
    https.establish(&bob_id).await.unwrap();
    let read = |corr: u64, after: u64| {
        Frame::wrap(
            corr,
            &rtk_proto::CursorRead {
                space,
                after: Seq(after),
                max: 128,
            },
        )
        .unwrap()
    };
    let reply = https
        .authed(
            "POST",
            "/v1/frames",
            rtk_codec::to_vec(&(1..=64).map(|corr| read(corr, added)).collect::<Vec<_>>()).unwrap(),
        )
        .await;
    assert_eq!(reply.status, 200);
    assert!(
        reply.body.len() < 2 * budget + 64 * 1024,
        "the batch's response is bounded: {} bytes",
        reply.body.len()
    );
    let answers: Vec<Frame> = rtk_codec::from_slice(&reply.body).unwrap();
    let first: Vec<&Frame> = answers.iter().filter(|frame| frame.corr == 1).collect();
    let end: rtk_proto::CursorEnd = first.last().unwrap().open().unwrap();
    assert!(
        end.through.0 > added && end.through.0 < last,
        "one read stops at a body's worth: through {} of {last}",
        end.through.0
    );
    assert!(
        answers
            .iter()
            .any(|frame| frame.corr == 64 && refused(frame) == Outcome::Overloaded),
        "requests past the response budget are not run"
    );

    // Reading on from `through` delivers the rest.
    let mut after = end.through.0;
    let mut seen = first.len() - 1;
    while after < last {
        let answers = https.frames(vec![read(1, after)]).await;
        let end: rtk_proto::CursorEnd = answers.last().unwrap().open().unwrap();
        assert!(end.through.0 > after, "progress");
        seen += answers.len() - 1;
        after = end.through.0;
    }
    assert_eq!(seen, 10, "every message once across the reads");
    alice.close().await;
    broker.stop().await;
}

/// A burn request for the message `accepted` of `space`, signed by `by`.
fn burn_of(by: &Identity, space: rtk_types::SpaceId, accepted: &SendAccepted) -> BurnSubmit {
    BurnSubmit {
        request: Signed::sign(
            BurnRequest {
                target: MessageRef {
                    space,
                    seq: accepted.annotation.statement.seq,
                    header_digest: accepted.annotation.statement.header_digest,
                },
                requester: by.device,
                requested_at: accepted.annotation.statement.delivered_at,
            },
            &by.key,
        )
        .unwrap(),
    }
}

/// PRD §8.4, §9.4: an ordinary member burns what it wrote, and nothing else. A report is burned by
/// its reporter or its moderator, not by whoever else holds `burn`.
async fn who_burns(env: Env) {
    let broker = env.start(Start::default()).await;
    let alice_id = env.org.identity();
    let (bob_id, carol_id) = (env.org.identity(), env.org.identity());
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let mut carol = Client::connect(broker.addr, &env.ca, &carol_id).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob, &mut carol]).await;

    // Alice owns the space and holds `burn`; Bob and Carol are ordinary members.
    let bobs = send_text(&mut bob, space, 1, b"mine").await;
    assert_eq!(
        refused(&carol.call(&burn_of(&carol_id, space, &bobs)).await),
        Outcome::PolicyDenied
    );
    open_or_refusal::<AuthorityAck>(&bob.call(&burn_of(&bob_id, space, &bobs)).await).unwrap();
    let another = send_text(&mut bob, space, 1, b"mine as well").await;
    open_or_refusal::<AuthorityAck>(&alice.call(&burn_of(&alice_id, space, &another)).await)
        .unwrap();

    for by_reporter in [true, false] {
        let header = altered_header(&bob_id, space, &Spec::text(), b"a report", |h| {
            h.kind = rtk_types::Kind::Report;
            h.audience = rtk_proto::Audience::Principals([carol_id.principal].into());
        });
        let report: SendAccepted =
            open_or_refusal(&bob.call(&message_with(header, space, 1, b"a report")).await).unwrap();
        assert_eq!(
            refused(&alice.call(&burn_of(&alice_id, space, &report)).await),
            Outcome::PolicyDenied
        );
        let (client, id) = match by_reporter {
            true => (&mut bob, &bob_id),
            false => (&mut carol, &carol_id),
        };
        open_or_refusal::<AuthorityAck>(&client.call(&burn_of(id, space, &report)).await).unwrap();
    }
    let earlier = send_text(&mut bob, space, 1, b"from my first device").await;
    let next_id = env.org.device_of(bob_id.principal);
    let mut next = Client::connect(broker.addr, &env.ca, &next_id).await;
    let replace = commit(
        &alice.id,
        space,
        1,
        Generation(1),
        &[&next_id],
        &[bob_id.device],
    );
    open_or_refusal::<SendAccepted>(&alice.call(&replace).await).unwrap();
    assert_eq!(
        refused(&carol.call(&burn_of(&carol_id, space, &earlier)).await),
        Outcome::PolicyDenied
    );
    open_or_refusal::<AuthorityAck>(&next.call(&burn_of(&next_id, space, &earlier)).await).unwrap();
    for client in [alice, bob, carol, next] {
        client.close().await;
    }
    broker.stop().await;
}

async fn pending_floor(env: Env) {
    let id = env.org.identity();
    let broker = env.start(Start::default()).await;
    let mut alice = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut alice).await;
    let sent = send_text(&mut alice, space, 0, b"retain").await;
    let floor = DurationMs::from_hours(1);
    let control = Spec {
        kind: rtk_types::Kind::Control,
        op_class: rtk_types::OpClass::Control,
        claim: Some((
            rtk_proto::StateChange::RaiseRetentionFloor(floor),
            Generation(0),
        )),
        ..Spec::text()
    };
    let change = message(&id, space, 0, &control, b"policy");
    open_or_refusal::<SendAccepted>(&alice.call(&change).await).unwrap();
    alice.close().await;
    broker.stop().await;

    let broker = env.start(Start::default()).await;
    let mut alice = Client::connect(broker.addr, &env.ca, &id).await;
    let request = burn_of(&id, space, &sent);
    assert_eq!(
        open_or_refusal::<AuthorityAck>(&alice.call(&request).await).unwrap_err(),
        Outcome::BurnConflictsRetentionFloor
    );
    send_text(&mut alice, space, 0, b"still live").await;
    alice.close().await;
    broker.stop().await;
}

/// A modified client cannot turn an early explicit burn into authenticated suppression
/// (§8.3, §8.5). Both recipients keep receiving, and the exact floor boundary permits burn.
async fn burn_retention_floor(env: Env) {
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let broker = env
        .start(Start {
            clock: Some(clock.clone()),
            ..Start::default()
        })
        .await;
    let alice_id = env.org.identity();
    let bob_id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let (space, added) = space_with(&mut alice, &mut [&mut bob]).await;
    let floor = DurationMs::from_mins(1);
    let header = altered_header(&alice_id, space, &Spec::text(), b"retained", |h| {
        h.retention_class = rtk_types::RetentionClass::new(floor, None).unwrap();
    });
    let accepted: SendAccepted = open_or_refusal(
        &alice
            .call(&message_with(header, space, 1, b"retained"))
            .await,
    )
    .unwrap();
    for client in [&mut alice, &mut bob] {
        assert_eq!(
            items_through(client, added + 1, WAIT)
                .await
                .iter()
                .filter_map(Item::body)
                .collect::<Vec<_>>(),
            vec![b"retained".to_vec()]
        );
    }
    let request = burn_of(&alice_id, space, &accepted);
    for elapsed in [
        DurationMs::ZERO,
        DurationMs::from_millis(floor.as_millis() - 1),
    ] {
        clock.set(
            accepted
                .annotation
                .statement
                .delivered_at
                .checked_add(elapsed)
                .unwrap(),
        );
        assert_eq!(
            refused(&alice.call(&request).await),
            Outcome::BurnConflictsRetentionFloor
        );
    }
    let later = send_text(&mut alice, space, 1, b"still working").await;
    for client in [&mut alice, &mut bob] {
        let got = items_through(client, later.annotation.statement.seq.0, WAIT).await;
        assert_eq!(
            got.iter().filter_map(Item::body).collect::<Vec<_>>(),
            vec![b"still working".to_vec()]
        );
        assert!(!got.iter().any(|item| matches!(item, Item::Notice(n) if matches!(n.notice, rtk_broker::wire::Notice::Burn(_)))));
    }
    clock.set(
        accepted
            .annotation
            .statement
            .delivered_at
            .checked_add(floor)
            .unwrap(),
    );
    open_or_refusal::<AuthorityAck>(&alice.call(&request).await).unwrap();
    alice.close().await;
    bob.close().await;
    broker.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn burn_rechecks_a_handoff_committed_by_a_second_holder_before_journaling() {
    for legacy in [false, true] {
        race_handoff(legacy).await;
    }
}

async fn race_handoff(legacy: bool) {
    use rtk_retention::copy::CopyState;
    use rtk_store::{PrimaryStore, SequencedTxn};
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (broker, primary, _) = counting::start(&env, Start::default()).await;
    let owner = env.org.identity();
    let guest = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &owner).await;
    let space = create_space(&mut alice).await;
    add_members(&mut alice, space, 0, &[&guest]).await;
    let sent = send_text(&mut alice, space, 1, b"concurrent delivery").await;
    let target = sent.annotation.statement.message_ref();
    // The upgraded holder delivers to Alice before taking the burn snapshot.
    resume(&mut alice, space, 0).await;
    let delivered = items_through(&mut alice, target.seq.0, WAIT).await;
    assert_eq!(
        delivered.last().unwrap().body().unwrap(),
        b"concurrent delivery"
    );
    let burn = burn_of(&owner, space, &sent);
    let (waiting, release) = primary.hold_next_authority_append(space);
    let handoff = async {
        let lease = tokio::time::timeout(WAIT, waiting).await.unwrap().unwrap();
        let mut tx = primary.sequenced(space, lease).await.unwrap();
        // Exercise both on-disk formats across the two transactions.
        let mut id = target.seq.0.to_be_bytes().to_vec();
        let label = if legacy {
            id.extend_from_slice(guest.device.as_bytes());
            "delivered-recipient"
        } else {
            "delivery-history"
        };
        let mut key = Vec::new();
        rtk_codec::write_bytes(&mut key, label.as_bytes());
        rtk_codec::write_bytes(&mut key, &id);
        let key = rtk_proto::DedupKey(rtk_crypto::sha256(&key));
        let table = rtk_store::StateTable::Registers;
        let value = if legacy {
            rtk_codec::to_vec(&target).unwrap()
        } else {
            #[derive(serde::Serialize, serde::Deserialize)]
            struct History {
                target: rtk_types::MessageRef,
                delivered: std::collections::BTreeSet<rtk_types::DeviceId>,
                burned: bool,
            }
            let prior = tx.get(table, key).await.unwrap().unwrap();
            let mut history: History = rtk_codec::from_slice(&prior).unwrap();
            assert_eq!(history.target, target);
            assert!(!history.burned);
            assert!(history.delivered.contains(&owner.device));
            assert!(history.delivered.insert(guest.device));
            rtk_codec::to_vec(&history).unwrap()
        };
        tx.put(table, key, value).await.unwrap();
        tx.commit().await.unwrap();
        release.send(()).unwrap();
    };
    let (reply, ()) = tokio::join!(alice.call(&burn), handoff);
    assert_eq!(refused(&reply), Outcome::CasConflict);
    for device in [owner.device, guest.device] {
        assert_eq!(
            broker.running.delivery_outcome(target, device).await,
            Some(CopyState::Delivered)
        );
    }
    open_or_refusal::<AuthorityAck>(&alice.call(&burn).await).unwrap();
    for device in [owner.device, guest.device] {
        assert_eq!(
            broker.running.delivery_outcome(target, device).await,
            Some(CopyState::Burned)
        );
    }
    alice.close().await;
    broker.stop().await;
    let mut restored = Stores::main(&env);
    restored.primary = Stores::named(&env, "before-handoff").await.primary;
    let broker = env
        .start_with(&restored, env.seed, Start::default(), None)
        .await;
    for device in [owner.device, guest.device] {
        assert_eq!(
            broker.running.delivery_outcome(target, device).await,
            Some(CopyState::Burned)
        );
    }
    broker.stop().await;
}

/// Nothing is delivered after its burn is decided (§8.5, SEC-8.5-SEQUENCER-BURN): a recipient
/// whose session holds messages it has not fetched yet (an HTTPS session between polls) never
/// gets the ciphertext of one burned in the meantime, only the burn notice, whether the burn is
/// among the space's recent burns or so many burns came after it that the broker checks the
/// store; the messages not burned arrive.
async fn burn_after_queueing(env: Env) {
    let (broker, counter) = if let Backend::Sqlite = env.backend {
        let (broker, primary, _) = counting::start(&env, Start::default()).await;
        (broker, Some(primary))
    } else {
        (env.start(Start::default()).await, None)
    };
    let alice_id = env.org.identity();
    let bob_id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let (space, added) = space_with(&mut alice, &mut [&mut bob]).await;
    bob.close().await;
    let mut https = Https::new(broker.addr, &env.ca);
    https.establish(&bob_id).await.unwrap();
    https
        .frames(vec![
            Frame::wrap(
                1,
                &SessionResume {
                    cursors: vec![Cursor {
                        space,
                        after: Seq(added),
                    }],
                },
            )
            .unwrap(),
        ])
        .await;
    assert!(https.poll(200).await.is_empty(), "caught up");

    let kept = send_text(&mut alice, space, 1, b"kept").await;
    let early = send_text(&mut alice, space, 1, b"burned early").await;
    let mut later = Vec::new();
    for i in 0..70u8 {
        later.push(send_text(&mut alice, space, 1, &[b'x', i]).await);
    }
    let last = send_text(&mut alice, space, 1, b"burned last").await;
    items_through(&mut alice, last.annotation.statement.seq.0, WAIT).await;
    // Other space-wide registers can appear during the first burn.
    // Check the actual candidate and history rows for these messages.
    let rows = |label: &str| {
        let mut params = vec![SqlParam::Bytes(space.as_bytes().to_vec())];
        for accepted in std::iter::once(&early).chain(&later).chain([&last]) {
            let mut bytes = Vec::new();
            rtk_codec::write_bytes(&mut bytes, label.as_bytes());
            rtk_codec::write_bytes(
                &mut bytes,
                &accepted.annotation.statement.seq.0.to_be_bytes(),
            );
            params.push(SqlParam::Bytes(rtk_crypto::sha256(&bytes).to_vec()));
        }
        params
    };
    let candidates = rows("delivery-candidates");
    let history = rows("delivery-history");
    let keys = (2..=candidates.len())
        .map(|n| format!("${n}"))
        .collect::<Vec<_>>()
        .join(",");
    let query = format!("SELECT count(*) FROM registers WHERE space_id=$1 AND key IN ({keys})");
    assert_eq!(env.query_count(Db::Primary, &query, &candidates).await, 72);
    // Every burn is acknowledged before Bob fetches anything.
    open_or_refusal::<AuthorityAck>(&alice.call(&burn_of(&alice_id, space, &early)).await).unwrap();
    for accepted in &later {
        open_or_refusal::<AuthorityAck>(&alice.call(&burn_of(&alice_id, space, accepted)).await)
            .unwrap();
    }
    open_or_refusal::<AuthorityAck>(&alice.call(&burn_of(&alice_id, space, &last)).await).unwrap();
    assert_eq!(env.query_count(Db::Primary, &query, &candidates).await, 0);
    assert_eq!(env.query_count(Db::Primary, &query, &history).await, 72);
    use rtk_broker::wire::{KeptReports, Report, ReportsRead};
    let page: KeptReports =
        open_or_refusal(&alice.call(&ReportsRead { space, taken: 0 }).await).unwrap();
    assert_eq!(page.reports.len(), 72);
    let burned = std::iter::once(&early).chain(&later).chain([&last]);
    for (report, sent) in page.reports.iter().zip(burned) {
        let Report::Receipt(signed) = report else {
            panic!("expected a broker burn receipt");
        };
        let receipt = signed.verify(&broker.key).unwrap();
        assert_eq!(receipt.kind(), rtk_proto::ReceiptKind::Burned);
        assert_eq!(
            receipt.subject(),
            &rtk_proto::ReceiptSubject::Message(sent.annotation.statement.message_ref())
        );
    }

    if let Some(primary) = &counter {
        primary.take_reads();
    }
    let mut bodies = Vec::new();
    let mut notices = 0;
    let deadline = tokio::time::Instant::now() + WAIT;
    while notices < 72 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the burn notices arrive"
        );
        for frame in https.poll(1_000).await {
            match Item::from_frame(&frame) {
                Some(Item::Notice(delivered)) => {
                    if let rtk_broker::wire::Notice::Burn(burn) = &delivered.notice {
                        let (tombstone, annotation) = delivered.burn_proof.as_deref().expect(
                            "every burn remains independently checkable after ciphertext deletion",
                        );
                        assert_eq!(
                            tombstone.verify(&broker.key).unwrap().notice().unwrap(),
                            *burn
                        );
                        let target = annotation.verify(&broker.key).unwrap().message_ref();
                        assert_eq!(target.seq, burn.seq);
                        assert_eq!(target.header_digest, burn.header_digest);
                        let rtk_proto::BurnAuthorization::Explicit(request) =
                            &tombstone.statement.burn_authorization
                        else {
                            panic!("explicit burn authorization");
                        };
                        assert_eq!(
                            request
                                .verify(&alice_id.key.verifying_key())
                                .unwrap()
                                .target,
                            target
                        );
                    }
                    notices += 1;
                }
                Some(item) => bodies.extend(item.body()),
                None => {}
            }
        }
    }
    assert_eq!(
        bodies,
        vec![b"kept".to_vec()],
        "no burned ciphertext was delivered after its burn"
    );
    if let Some(primary) = counter {
        let range = kept.annotation.statement.seq.0..=last.annotation.statement.seq.0;
        let reads = primary
            .take_reads()
            .into_iter()
            .filter(|(scope, from)| {
                *scope == rtk_proto::Scope::Space(space) && range.contains(from)
            })
            .count();
        assert!(
            reads <= 2,
            "a burned run should not rescan later notices: {reads}"
        );
    }
    use rtk_retention::copy::CopyState;
    let target = |sent: &SendAccepted| sent.annotation.statement.message_ref();
    assert_eq!(
        broker
            .running
            .delivery_outcome(target(&early), bob_id.device)
            .await,
        Some(CopyState::BurnedBeforeDelivery)
    );
    assert_eq!(
        broker
            .running
            .delivery_outcome(target(&early), alice_id.device)
            .await,
        Some(CopyState::Burned)
    );
    assert_eq!(
        broker
            .running
            .delivery_outcome(target(&kept), bob_id.device)
            .await,
        Some(CopyState::Delivered)
    );
    open_or_refusal::<AuthorityAck>(&alice.call(&burn_of(&alice_id, space, &kept)).await).unwrap();
    assert_eq!(
        broker
            .running
            .delivery_outcome(target(&kept), bob_id.device)
            .await,
        Some(CopyState::Burned)
    );
    alice.close().await;
    broker.stop().await;
    let mut restored = Stores::main(&env);
    // The journal must retain the decision even if the primary backup predates delivery.
    restored.primary = Stores::named(&env, "before-delivery").await.primary;
    let broker = env
        .start_with(&restored, env.seed, Start::default(), None)
        .await;
    assert_eq!(
        broker
            .running
            .delivery_outcome(target(&early), bob_id.device)
            .await,
        Some(CopyState::BurnedBeforeDelivery)
    );
    assert_eq!(
        broker
            .running
            .delivery_outcome(target(&early), alice_id.device)
            .await,
        Some(CopyState::Burned)
    );
    assert_eq!(
        broker
            .running
            .delivery_outcome(target(&kept), bob_id.device)
            .await,
        Some(CopyState::Burned)
    );
    broker.stop().await;
}

/// With WebSockets unavailable, one recipient long-polls and another reads server-sent events;
/// both get the same frames a WSS recipient gets, byte for byte, including a message sent over
/// HTTPS request/response (T-FALLBACK-1). Opening the event stream first does not hold up the
/// resume that follows it. Every HTTPS response carries HSTS (T-TLS-3).
async fn https_fallback(env: Env) {
    let broker = env.start(Start::default()).await;
    let alice_id = env.org.identity();
    let bob_id = env.org.identity();
    let carol_id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let space = create_space(&mut alice).await;
    let added = add_members(&mut alice, space, 0, &[&bob_id, &carol_id]).await;
    resume(&mut alice, space, 0).await;
    items_through(&mut alice, added, WAIT).await;

    let mut bob = Https::new(broker.addr, &env.ca);
    bob.establish(&bob_id).await.unwrap();
    let mut carol = Https::new(broker.addr, &env.ca);
    carol.establish(&carol_id).await.unwrap();
    let resume_frame = Frame::wrap(
        1,
        &SessionResume {
            cursors: vec![Cursor {
                space,
                after: Seq(0),
            }],
        },
    )
    .unwrap();
    let mut events = carol.events().await;
    for client in [&bob, &carol] {
        let replies = client.frames(vec![resume_frame.clone()]).await;
        open_or_refusal::<Accepted>(&replies[0]).unwrap();
    }

    let mut last = 0;
    for i in 0..3u8 {
        last = send_text(&mut alice, space, 1, &[i])
            .await
            .annotation
            .statement
            .seq
            .0;
    }
    // Bob sends over HTTPS request/response.
    let from_bob = message(&bob_id, space, 1, &Spec::text(), b"over https");
    let replies = bob.frames(vec![Frame::wrap(9, &from_bob).unwrap()]).await;
    let accepted: SendAccepted = open_or_refusal(&replies[0]).unwrap();
    assert_eq!(replies[0].corr, 9);
    assert_eq!(accepted.annotation.statement.seq.0, last + 1);
    last += 1;

    let at_alice = items_through(&mut alice, last, WAIT).await;
    let mut polled: Vec<Item> = Vec::new();
    let deadline = tokio::time::Instant::now() + WAIT;
    while polled.last().is_none_or(|item| item.seq() < last) {
        assert!(tokio::time::Instant::now() < deadline, "long-poll delivers");
        polled.extend(bob.poll(2_000).await.iter().filter_map(Item::from_frame));
    }
    let mut streamed: Vec<Item> = Vec::new();
    while streamed.last().is_none_or(|item| item.seq() < last) {
        let frame = tokio::time::timeout(WAIT, events.recv())
            .await
            .expect("events within the wait")
            .expect("the event stream stays open");
        streamed.extend(Item::from_frame(&frame));
    }
    let expected: Vec<u64> = (added..=last).collect();
    assert_seqs(&polled, &broker.key, &expected);
    assert_seqs(&streamed, &broker.key, &expected);
    assert!(matches!(polled[0], Item::Welcome(_)));
    let wss: Vec<_> = at_alice
        .iter()
        .map(|item| item.annotation().clone())
        .collect();
    for over_https in [&polled, &streamed] {
        let annotations: Vec<_> = over_https[1..]
            .iter()
            .map(|item| item.annotation().clone())
            .collect();
        assert_eq!(annotations, wss, "the same annotations on every binding");
    }

    let reply = bob.authed("GET", "/v1/poll?wait_ms=1", Vec::new()).await;
    assert!(
        reply.headers.contains_key("strict-transport-security"),
        "HSTS on every HTTP surface"
    );
    let reply = bob
        .request("GET", "/v1/operator-statement", Vec::new(), &[])
        .await;
    assert!(reply.headers.contains_key("strict-transport-security"));

    alice.close().await;
    broker.stop().await;
}

/// A space whose actor mailbox holds one waiting request, flooded by six concurrent senders:
/// senders get typed `overloaded` refusals carrying the configured retry delay, retry with the
/// same idempotency key after it, and every message is sequenced exactly once and delivered
/// (AT-SCL-4: never a silent drop).
async fn backpressure(env: Env) {
    let limits = Limits {
        space_mailbox: 1,
        retry_after_ms: 20,
        compute_threads: 2,
        ..Limits::default()
    };
    let broker = env
        .start(Start {
            limits,
            ..Start::default()
        })
        .await;
    let owner_id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut senders = Vec::new();
    for _ in 0..6 {
        senders.push(Client::connect(broker.addr, &env.ca, &env.org.identity()).await);
    }
    let mut refs: Vec<&mut Client> = senders.iter_mut().collect();
    let (space, added) = space_with(&mut owner, &mut refs).await;

    const PER_SENDER: usize = 15;
    let mut tasks = tokio::task::JoinSet::new();
    for (n, mut sender) in senders.into_iter().enumerate() {
        tasks.spawn(async move {
            let mut overloaded = Vec::new();
            for i in 0..PER_SENDER {
                let body = format!("{n}:{i}").into_bytes();
                let message = message(&sender.id, space, 1, &Spec::text(), &body);
                loop {
                    let reply = sender.call(&message).await;
                    if let Some(delay) = retry_after(&reply) {
                        overloaded.push(delay);
                        tokio::time::sleep(std::time::Duration::from_millis(delay.as_millis()))
                            .await;
                        continue;
                    }
                    let accepted: SendAccepted = open_or_refusal(&reply).unwrap();
                    assert!(!accepted.deduplicated);
                    break;
                }
            }
            (sender, overloaded)
        });
    }
    let mut overloaded = Vec::new();
    let mut done = Vec::new();
    while let Some(result) = tasks.join_next().await {
        let (sender, refusals) = result.unwrap();
        overloaded.extend(refusals);
        done.push(sender);
    }
    assert!(!overloaded.is_empty(), "the flood met backpressure");
    assert!(
        overloaded
            .iter()
            .all(|delay| *delay == DurationMs::from_millis(20)),
        "overloaded carries the retry delay"
    );
    let total = 6 * PER_SENDER as u64;
    let delivered = items_through(&mut owner, added + total, WAIT).await;
    let expected: Vec<u64> = (added + 1..=added + total).collect();
    assert_seqs(&delivered, &broker.key, &expected);
    let mut bodies: Vec<Vec<u8>> = delivered.iter().filter_map(Item::body).collect();
    bodies.sort();
    bodies.dedup();
    assert_eq!(bodies.len() as u64, total, "every message exactly once");

    for sender in done {
        sender.close().await;
    }
    owner.close().await;
    broker.stop().await;
}

/// A recipient that stops polling falls behind a 300-message burst: the broker stops queueing
/// pointers at its queue limit, then catch-up delivers a burn sequenced during the pause before
/// any content after the cursor, without the burned message (§15.2, AT-SCL-3).
async fn lagging_recipient(env: Env) {
    let limits = Limits {
        subscription_buffer: 2,
        recipient_queue_limit: 8,
        catch_up_page: 16,
        compute_threads: 2,
        ..Limits::default()
    };
    let broker = env
        .start(Start {
            limits,
            ..Start::default()
        })
        .await;
    let alice_id = env.org.identity();
    let bob_id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let space = create_space(&mut alice).await;
    let added = add_members(&mut alice, space, 0, &[&bob_id]).await;
    resume(&mut alice, space, 0).await;
    items_through(&mut alice, added, WAIT).await;
    // Only a poll advances this HTTPS session's outbox. Stopping a WSS client's reads does
    // not stop the broker: it can finish the notice scan before the burn exists, then block
    // writing a content page. Use the same catch-up path with an explicit handoff boundary.
    let mut bob = Https::new(broker.addr, &env.ca);
    bob.establish(&bob_id).await.unwrap();
    let replies = bob
        .frames(vec![
            Frame::wrap(
                1,
                &SessionResume {
                    cursors: vec![Cursor {
                        space,
                        after: Seq(added),
                    }],
                },
            )
            .unwrap(),
        ])
        .await;
    open_or_refusal::<Accepted>(&replies[0]).unwrap();

    // Bob does not poll. The backlog exceeds both the queue limit and the catch-up page size.
    const COUNT: u64 = 300;
    let payload = vec![7u8; 32 * 1024];
    let mut accepted = BTreeMap::new();
    for i in 0..COUNT {
        let mut body = payload.clone();
        body[..8].copy_from_slice(&i.to_be_bytes());
        let a = send_text(&mut alice, space, 1, &body).await;
        accepted.insert(a.annotation.statement.seq.0, a);
    }
    let pointers = env
        .query_count(
            Db::Primary,
            "SELECT count(*) FROM queue_pointers WHERE space_id = $1 AND recipient = $2",
            &[
                SqlParam::Bytes(space.as_bytes().to_vec()),
                SqlParam::Bytes(bob_id.device.as_bytes().to_vec()),
            ],
        )
        .await;
    assert_eq!(
        pointers, 8,
        "queueing stops at the recipient's queue limit; the rest is read by cursor"
    );

    // While Bob lags, Alice burns a late message.
    let burned_seq = added + COUNT - 10;
    let target = &accepted[&burned_seq];
    let burn = BurnSubmit {
        request: Signed::sign(
            BurnRequest {
                target: MessageRef {
                    space,
                    seq: Seq(burned_seq),
                    header_digest: target.annotation.statement.header_digest,
                },
                requester: alice_id.device,
                requested_at: now(),
            },
            &alice_id.key,
        )
        .unwrap(),
    };
    let reply = alice.call(&burn).await;
    open_or_refusal::<AuthorityAck>(&reply).unwrap();
    let burn_notice_seq = added + COUNT + 1;

    // The burn is acknowledged before Bob's first poll, so no content may precede its notice.
    // He gets COUNT - 1 messages and the notice, with no live prefix to infer from timing.
    let mut got = Vec::new();
    tokio::time::timeout(WAIT, async {
        while got.len() < COUNT as usize {
            got.extend(bob.poll(1_000).await.iter().filter_map(Item::from_frame));
        }
    })
    .await
    .expect("catch-up finishes");
    assert_eq!(got.len(), COUNT as usize, "everything arrives");
    let notice_at = got
        .iter()
        .position(|item| matches!(item, Item::Notice(_)))
        .expect("the burn notice is delivered");
    assert_eq!(got[notice_at].seq(), burn_notice_seq);
    assert_eq!(
        notice_at, 0,
        "the burn notice precedes every catch-up message"
    );
    let expected: Vec<u64> = std::iter::once(burn_notice_seq)
        .chain((added + 1..=added + COUNT).filter(|seq| *seq != burned_seq))
        .collect();
    assert_seqs(&got, &broker.key, &expected);
    let target = target.annotation.statement.message_ref();
    assert_eq!(
        broker.running.delivery_outcome(target, bob_id.device).await,
        Some(rtk_retention::copy::CopyState::BurnedBeforeDelivery),
        "the burned message was never handed off to Bob"
    );
    assert!(
        bob.poll(QUIET.as_millis() as u64).await.is_empty(),
        "nothing twice"
    );

    alice.close().await;
    broker.stop().await;
}

/// Eight senders race into one space while a pair talks in another: the first space's order
/// is gap-free and duplicate-free with each sender's own messages in its send order, and the
/// second space sequences independently (§15.1 single-writer actor per space).
async fn concurrent_senders(env: Env) {
    let broker = env.start(Start::default()).await;
    let owner_id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let mut senders = Vec::new();
    for _ in 0..8 {
        senders.push(Client::connect(broker.addr, &env.ca, &env.org.identity()).await);
    }
    let mut refs: Vec<&mut Client> = senders.iter_mut().collect();
    let (busy, added) = space_with(&mut owner, &mut refs).await;
    let mut x = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut y = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let (quiet, quiet_added) = space_with(&mut x, &mut [&mut y]).await;

    const PER_SENDER: u8 = 20;
    let mut tasks = tokio::task::JoinSet::new();
    for (n, mut sender) in senders.into_iter().enumerate() {
        tasks.spawn(async move {
            for i in 0..PER_SENDER {
                send_text(&mut sender, busy, 1, &[n as u8, i]).await;
            }
            sender
        });
    }
    let quiet_task = tokio::spawn(async move {
        for i in 0..PER_SENDER {
            send_text(&mut x, quiet, 1, &[0xff, i]).await;
        }
        x
    });
    let mut done = Vec::new();
    while let Some(sender) = tasks.join_next().await {
        done.push(sender.unwrap());
    }
    let x = quiet_task.await.unwrap();

    let total = 8 * u64::from(PER_SENDER);
    let delivered = items_through(&mut owner, added + total, WAIT).await;
    let expected: Vec<u64> = (added + 1..=added + total).collect();
    assert_seqs(&delivered, &broker.key, &expected);
    let mut per_sender: BTreeMap<u8, Vec<u8>> = BTreeMap::new();
    for body in delivered.iter().filter_map(Item::body) {
        per_sender.entry(body[0]).or_default().push(body[1]);
    }
    assert_eq!(per_sender.len(), 8);
    for order in per_sender.values() {
        assert_eq!(
            order,
            &(0..PER_SENDER).collect::<Vec<_>>(),
            "sender order kept"
        );
    }
    let quiet_items = items_through(&mut y, quiet_added + u64::from(PER_SENDER), WAIT).await;
    let expected: Vec<u64> = (quiet_added + 1..=quiet_added + u64::from(PER_SENDER)).collect();
    assert_seqs(&quiet_items, &broker.key, &expected);

    for sender in done {
        sender.close().await;
    }
    x.close().await;
    y.close().await;
    owner.close().await;
    broker.stop().await;
}

/// A message to a 300-member space is stored once in the space log, and each recipient's
/// queue holds a pointer to it, not a copy (§15.1, SEC-15.1-FANOUT-POINTERS).
async fn store_once_fan_out(env: Env) {
    let broker = env.start(Start::default()).await;
    let owner_id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let space = create_space(&mut owner).await;
    let members: Vec<Identity> = (0..300).map(|_| env.org.identity()).collect();
    let refs: Vec<&Identity> = members.iter().collect();
    let added = add_members(&mut owner, space, 0, &refs).await;
    let accepted = send_text(&mut owner, space, 1, b"to everyone").await;
    let seq = accepted.annotation.statement.seq.0;
    assert_eq!(seq, added + 1);

    let space_bytes = SqlParam::Bytes(space.as_bytes().to_vec());
    let stored = env
        .query_count(
            Db::Primary,
            "SELECT count(*) FROM space_log WHERE space_id = $1",
            std::slice::from_ref(&space_bytes),
        )
        .await;
    assert_eq!(
        stored, seq as i64,
        "the creation notice, the commit and the message, each stored once"
    );
    let pointers = env
        .query_count(
            Db::Primary,
            "SELECT count(*) FROM queue_pointers WHERE space_id = $1 AND seq = $2",
            &[space_bytes, SqlParam::Int(seq as i64)],
        )
        .await;
    assert_eq!(pointers, 300, "one pointer per recipient");

    // A member connecting later reads the one stored ciphertext.
    let mut member = Client::connect(broker.addr, &env.ca, &members[123]).await;
    resume(&mut member, space, 0).await;
    let got = items_through(&mut member, seq, WAIT).await;
    assert_eq!(
        got.last().and_then(Item::body),
        Some(b"to everyone".to_vec())
    );

    member.close().await;
    owner.close().await;
    broker.stop().await;
}

/// Attachments move as encrypted chunks (TRN-5-HTTPS, §7.9): the sender seals a file under its
/// own key and uploads the chunks over WSS, a member downloads them over HTTPS and opens them,
/// and the broker's storage holds only ciphertext. A blob is served only once sealed and only
/// if its chunks hash to its name; a chunk is written once and only by the blob's owner; a
/// non-member gets the uniform not-found; and deleting takes the owner or `burn`.
async fn attachments(env: Env) {
    let broker = env.start(Start::default()).await;
    let alice_id = env.org.identity();
    let bob_id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;
    let mut file = b"PLAINTEXT-MARKER ".repeat(13_000);
    file.extend_from_slice(b"end of file");
    let (chunks, sealed) = rtk_crypto::seal_attachment(&mut rtk_crypto::OsRng, &file).unwrap();
    assert!(chunks.len() > 2);
    let blob = sealed.ciphertext_hash;

    for (index, chunk) in chunks.iter().enumerate() {
        let reply = alice
            .call(&BlobPut {
                cards: None,
                space,
                blob,
                index: index as u32,
                chunk: chunk.clone(),
            })
            .await;
        open_or_refusal::<Accepted>(&reply).unwrap();
    }
    let get = BlobGet {
        space,
        blob,
        index: 0,
    };
    assert_eq!(
        refused(&bob.call(&get).await),
        Outcome::NotFound,
        "not served unsealed"
    );
    let reply = bob
        .call(&BlobPut {
            cards: None,
            space,
            blob,
            index: 99,
            chunk: vec![1; 16],
        })
        .await;
    assert_eq!(refused(&reply), Outcome::PolicyDenied, "the owner's blob");
    let reply = alice
        .call(&BlobPut {
            cards: None,
            space,
            blob,
            index: 0,
            chunk: vec![0; 32],
        })
        .await;
    assert_eq!(
        refused(&reply),
        Outcome::CasConflict,
        "a chunk is written once"
    );
    let reply = alice
        .call(&BlobSeal {
            space,
            blob,
            chunks: chunks.len() as u32 - 1,
        })
        .await;
    assert_eq!(
        refused(&reply),
        Outcome::HeaderMismatch,
        "the chunks must hash to the name"
    );
    let reply = alice
        .call(&BlobSeal {
            space,
            blob,
            chunks: chunks.len() as u32,
        })
        .await;
    open_or_refusal::<Accepted>(&reply).unwrap();

    assert_eq!(refused(&bob.call(&get).await), Outcome::NotFound);
    let mut send = message(&alice_id, space, 1, &Spec::text(), b"files");
    let key = attach(&mut alice, &mut send, &[(blob, None)], now()).await;
    let accepted = open_or_refusal::<SendAccepted>(&alice.call(&send).await).unwrap();
    let target = accepted.annotation.statement.message_ref();
    assert_eq!(refused(&alice.call(&get).await), Outcome::NotFound);
    assert_eq!(refused(&bob.call(&get).await), Outcome::NotFound);
    // Bob downloads over HTTPS request/response.
    bob.close().await;
    let mut https = Https::new(broker.addr, &env.ca);
    https.establish(&bob_id).await.unwrap();
    let mut downloaded = Vec::new();
    for index in 0..chunks.len() as u32 {
        let replies = https
            .frames(vec![
                rtk_proto::Frame::wrap(
                    index.into(),
                    &rtk_broker::sequencer_key::FileRead::seal(
                        key,
                        bob_id.device,
                        target,
                        BlobGet { space, blob, index },
                    )
                    .unwrap(),
                )
                .unwrap(),
            ])
            .await;
        let chunk: BlobChunk = open_or_refusal(&replies[0]).unwrap();
        assert_eq!(chunk.chunks, chunks.len() as u32);
        downloaded.push(chunk.chunk);
    }
    let opened =
        rtk_crypto::open_attachment(&sealed.key, sealed.ciphertext_hash, &downloaded).unwrap();
    assert_eq!(opened, file);

    let mut stored = Vec::new();
    let mut pending = vec![env.path("state").join("blobs")];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else {
                stored.extend(std::fs::read(path).unwrap());
            }
        }
    }
    assert!(stored.len() >= file.len(), "the chunks are stored");
    assert!(
        !stored
            .windows(b"PLAINTEXT-MARKER".len())
            .any(|window| window == b"PLAINTEXT-MARKER"),
        "the broker stores only ciphertext"
    );

    let mut outsider = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    assert_eq!(refused(&outsider.call(&get).await), Outcome::NotFound);
    let unknown = BlobGet {
        space,
        blob: [9; 32],
        index: 0,
    };
    assert_eq!(refused(&alice.call(&unknown).await), Outcome::NotFound);
    // T-7.9-01a. Outsiders and members who guess wrong get the one answer for what is not there.
    let named = |id: &Identity, message, blob| {
        let get = BlobGet {
            space,
            blob,
            index: 0,
        };
        rtk_broker::sequencer_key::FileRead::seal(key, id.device, message, get).unwrap()
    };
    let wrong = MessageRef {
        header_digest: rtk_types::HeaderDigest::from_bytes([7; 32]),
        ..target
    };
    for answer in [
        outsider.call(&named(&outsider.id, target, blob)).await,
        alice.call(&named(&alice_id, wrong, blob)).await,
        alice.call(&named(&alice_id, target, [9; 32])).await,
    ] {
        assert_eq!(refused(&answer), Outcome::NotFound);
    }
    let delete = BlobDelete { space, blob };
    let replies = https
        .frames(vec![rtk_proto::Frame::wrap(1, &delete).unwrap()])
        .await;
    assert_eq!(
        refused(&replies[0]),
        Outcome::PolicyDenied,
        "a member without burn cannot delete another's blob"
    );
    assert_eq!(refused(&alice.call(&delete).await), Outcome::PolicyDenied);
    open_or_refusal::<AuthorityAck>(&alice.call(&burn_of(&alice_id, space, &accepted)).await)
        .unwrap();
    open_or_refusal::<Accepted>(&alice.call(&delete).await).unwrap();
    assert_eq!(
        refused(&alice.call(&get).await),
        Outcome::NotFound,
        "deleted"
    );

    // Member cards end at the time that came with their first byte.
    let start = now();
    let mut blobs = Vec::new();
    for life in [DurationMs::from_secs(1), DurationMs::from_hours(1)] {
        let until = start.saturating_add(life);
        blobs.push(put_cards(&mut alice, space, alice_id.device, until).await);
    }
    let read = |blob| BlobGet {
        space,
        blob,
        index: 0,
    };
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    assert_eq!(
        refused(&alice.call(&read(blobs[0])).await),
        Outcome::NotFound,
        "ended"
    );
    open_or_refusal::<BlobChunk>(&alice.call(&read(blobs[1])).await).unwrap();

    outsider.close().await;
    alice.close().await;
    broker.stop().await;

    // Nobody asks for it again: the broker deletes it by itself.
    let stored = |blob: [u8; 32]| {
        let space = data_encoding::HEXLOWER.encode(space.as_bytes());
        let blob = data_encoding::HEXLOWER.encode(&blob);
        env.path("state").join("blobs").join(space).join(blob)
    };
    assert!(stored(blobs[0]).exists());
    // A damaged expiry file must not stop the sweep. The other
    // inventory entry still expires, even when visited afterwards.
    std::fs::create_dir(stored(blobs[1]).join("until")).unwrap();
    let broker = env.start(Start::default()).await;
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        while stored(blobs[0]).exists() {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("an ended blob is deleted");
    assert!(stored(blobs[1]).exists());
    broker.stop().await;
}

/// Fan-out amplification is bounded (SEC-15.2-FANOUT-COALESCE): a broker process whose fan-out
/// is slowed (a failpoint) holds at most its space queue limit of accepted messages awaiting
/// fan-out; a burst from four senders into a space with subscribed members past that limit gets
/// typed `overloaded` with the configured delay, the senders retry with the same idempotency
/// key, and every message is sequenced once and reaches every member in order.
async fn fan_out_limit(env: Env) {
    let config = write_config(
        &env,
        &env.path("state"),
        "space_queue_limit = 2\nretry_after_ms = 20\n",
    );
    // The fan-out must be clearly slower than the senders even on a loaded machine (a send round
    // trip on PostgreSQL can take tens of milliseconds there), or the burst never backs up.
    let process = Process::spawn(&config, Some("broker.before_fanout=sleep(80)"), false).await;
    let owner_id = env.org.identity();
    let mut owner = Client::connect(process.addr, &env.ca, &owner_id).await;
    let mut members = Vec::new();
    for _ in 0..3 {
        members.push(Client::connect(process.addr, &env.ca, &env.org.identity()).await);
    }
    let mut senders = Vec::new();
    for _ in 0..4 {
        senders.push(Client::connect(process.addr, &env.ca, &env.org.identity()).await);
    }
    let mut everyone: Vec<&mut Client> = members.iter_mut().chain(senders.iter_mut()).collect();
    let (space, added) = space_with(&mut owner, &mut everyone).await;

    const PER_SENDER: usize = 10;
    let mut tasks = tokio::task::JoinSet::new();
    for (n, mut sender) in senders.into_iter().enumerate() {
        tasks.spawn(async move {
            let mut overloaded = Vec::new();
            for i in 0..PER_SENDER {
                let body = format!("{n}:{i}").into_bytes();
                let message = message(&sender.id, space, 1, &Spec::text(), &body);
                loop {
                    let reply = sender.call(&message).await;
                    if let Some(delay) = retry_after(&reply) {
                        overloaded.push(delay);
                        tokio::time::sleep(std::time::Duration::from_millis(delay.as_millis()))
                            .await;
                        continue;
                    }
                    open_or_refusal::<SendAccepted>(&reply).unwrap();
                    break;
                }
            }
            (sender, overloaded)
        });
    }
    let mut overloaded = Vec::new();
    let mut done = Vec::new();
    while let Some(result) = tasks.join_next().await {
        let (sender, refusals) = result.unwrap();
        overloaded.extend(refusals);
        done.push(sender);
    }
    assert!(!overloaded.is_empty(), "the burst met the fan-out limit");
    assert!(
        overloaded
            .iter()
            .all(|delay| *delay == DurationMs::from_millis(20))
    );
    let total = 4 * PER_SENDER as u64;
    let expected: Vec<u64> = (added + 1..=added + total).collect();
    for member in &mut members {
        let got = items_through(member, added + total, WAIT).await;
        let messages: Vec<Item> = got.into_iter().filter(|item| item.seq() > added).collect();
        let seqs: Vec<u64> = messages.iter().map(Item::seq).collect();
        assert_eq!(seqs, expected, "every message once, in order");
    }
    for client in done.into_iter().chain(members) {
        client.close().await;
    }
    owner.close().await;
    process.stop().await;
}

async fn acknowledged_queues(env: Env) {
    let options = || Start {
        limits: Limits {
            recipient_queue_limit: 8,
            ..Limits::default()
        },
        ..Start::default()
    };
    let broker = env.start(options()).await;
    let alice_id = env.org.identity();
    let bob_id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;
    for batch_index in 0..12 {
        let mut last = None;
        for _ in 0..8 {
            last = Some(send_text(&mut alice, space, 1, b"bounded queue").await);
        }
        let last = last.unwrap().annotation.statement;
        let queued = env
            .query_count(
                Db::Primary,
                "SELECT count(*) FROM queue_pointers WHERE space_id = $1 AND recipient = $2",
                &[
                    SqlParam::Bytes(space.as_bytes().to_vec()),
                    SqlParam::Bytes(bob_id.device.as_bytes().to_vec()),
                ],
            )
            .await;
        assert!(queued <= 8);
        let receipt = rtk_proto::Receipt::new(
            rtk_proto::ReceiptKind::DeliveredToEndpoint,
            rtk_proto::ReceiptSubject::Message(MessageRef {
                space,
                seq: last.seq,
                header_digest: last.header_digest,
            }),
            rtk_proto::Issuer::Device(bob_id.device),
            now(),
        )
        .unwrap();
        let future = rtk_proto::Receipt::new(
            rtk_proto::ReceiptKind::DeliveredToEndpoint,
            rtk_proto::ReceiptSubject::Message(MessageRef {
                space,
                seq: Seq(last.seq.0 + 10_000),
                header_digest: last.header_digest,
            }),
            rtk_proto::Issuer::Device(bob_id.device),
            now(),
        )
        .unwrap();
        if batch_index == 0 {
            use rtk_proto::ReceiptKind::*;
            for kind in [
                BridgePosted,
                SecretUsed,
                OutcomeUnknown,
                NoticeSent,
                WebhookDelivered,
            ] {
                let claim = rtk_proto::Receipt::new(
                    kind,
                    receipt.subject().clone(),
                    receipt.issuer(),
                    now(),
                )
                .unwrap();
                let batch = rtk_proto::Receipts {
                    receipts: vec![Signed::sign(claim, &bob_id.key).unwrap()],
                };
                assert_eq!(refused(&bob.call(&batch).await), Outcome::PolicyDenied);
            }
        }
        let invalid = rtk_proto::Receipts {
            receipts: vec![Signed::sign(future, &bob_id.key).unwrap()],
        };
        assert_eq!(refused(&bob.call(&invalid).await), Outcome::Malformed);
        let receipts = rtk_proto::Receipts {
            receipts: vec![Signed::sign(receipt, &bob_id.key).unwrap()],
        };
        open_or_refusal::<Accepted>(&bob.call(&receipts).await).unwrap();
        assert_eq!(
            env.query_count(
                Db::Primary,
                "SELECT count(*) FROM queue_pointers WHERE space_id = $1 AND recipient = $2",
                &[
                    SqlParam::Bytes(space.as_bytes().to_vec()),
                    SqlParam::Bytes(bob_id.device.as_bytes().to_vec())
                ]
            )
            .await,
            0,
            "acknowledged pointer rows are reclaimed in every batch"
        );
    }
    alice.close().await;
    bob.close().await;
    broker.stop().await;
    let broker = env.start(options()).await;
    assert_eq!(
        env.query_count(
            Db::Primary,
            "SELECT count(*) FROM queue_pointers WHERE space_id = $1 AND recipient = $2",
            &[
                SqlParam::Bytes(space.as_bytes().to_vec()),
                SqlParam::Bytes(bob_id.device.as_bytes().to_vec())
            ]
        )
        .await,
        0
    );
    let mut bob = Client::connect(broker.addr, &env.ca, &bob_id).await;
    let read = bob
        .call(&rtk_proto::CursorRead {
            space,
            after: Seq(0),
            max: 4,
        })
        .await;
    assert!(
        Item::from_frame(&read).is_some(),
        "pruning pointers retains cursor history"
    );
    bob.close().await;
    broker.stop().await;
}

async fn send_commit_ambiguity(env: Env) {
    let config = write_config(&env, &env.path("broker"), "");
    let id = env.org.identity();
    let process = Process::spawn(&config, None, false).await;
    let mut client = Client::connect(process.addr, &env.ca, &id).await;
    let space = create_space(&mut client).await;
    client.close().await;
    process.stop().await;
    for (boundary, expected, landed) in [
        ("broker.before_send_commit=error", Outcome::Failed, false),
        (
            "broker.after_send_commit=error",
            Outcome::OutcomeUnknown { reason: None },
            true,
        ),
    ] {
        let sent = message(&id, space, 0, &Spec::text(), b"durable result");
        let process = Process::spawn(&config, Some(boundary), false).await;
        let mut client = Client::connect(process.addr, &env.ca, &id).await;
        assert_eq!(refused(&client.call(&sent).await), expected);
        client.close().await;
        process.stop().await;
        let process = Process::spawn(&config, None, false).await;
        let mut client = Client::connect(process.addr, &env.ca, &id).await;
        let result = open_or_refusal::<SendAccepted>(&client.call(&sent).await).unwrap();
        assert_eq!(result.deduplicated, landed);
        let retry = open_or_refusal::<SendAccepted>(&client.call(&sent).await).unwrap();
        assert!(retry.deduplicated);
        assert_eq!(
            retry.annotation.statement.seq,
            result.annotation.statement.seq
        );
        client.close().await;
        process.stop().await;
    }
}

/// The production maintenance path emits an independently checkable time authorization and
/// serves it in the native journal feed; no explicit burn request is sent (PRD §8.4–§8.6).
/// PRD §8.4–§8.5: activity that reads past an already delivered message must not
/// postpone its global time burn by continually restarting the maintenance timer.
async fn busy_time_burn(env: Env) {
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let broker = env
        .start(Start {
            clock: Some(clock.clone()),
            ..Start::default()
        })
        .await;
    let id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut owner).await;
    let header = altered_header(&id, space, &Spec::text(), b"busy-space expiry", |header| {
        header.burn_class = rtk_proto::HeaderBurnClass {
            triggers: rtk_types::BurnClass::new([rtk_types::BurnTrigger::AfterDuration {
                after: DurationMs::from_secs(5),
            }]),
            hide_until_floor: false,
        };
    });
    let accepted: SendAccepted = open_or_refusal(
        &owner
            .call(&message_with(header, space, 0, b"busy-space expiry"))
            .await,
    )
    .unwrap();
    let target = accepted.annotation.statement.message_ref();
    items_through(&mut owner, target.seq.0, WAIT).await;
    clock.advance(DurationMs::from_secs(5));
    let until = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    let mut reads = 0;
    while tokio::time::Instant::now() < until {
        // This traffic keeps the actor active without requesting the expired message.
        owner
            .call(&rtk_proto::CursorRead {
                space,
                after: target.seq,
                max: 1,
            })
            .await;
        reads += 1;
    }
    assert!(reads > 1);
    let frame = owner.corr_frame(Frame {
        cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
        op: "burn.sync".into(),
        corr: 0,
        body: rtk_codec::to_vec(
            &Signed::sign(
                rtk_broker::burn_feed::Query {
                    witnessed: None,
                    space,
                    after: 0,
                    nonce: [35; 32],
                },
                &id.key,
            )
            .unwrap(),
        )
        .unwrap(),
    });
    let response = owner.call_frame(frame).await;
    let signed: Signed<rtk_broker::burn_feed::Page> =
        rtk_codec::from_slice(&response.body).unwrap();
    let page = signed.verify(&broker.key).unwrap();
    assert!(
        page.entries.iter().any(|entry| {
            entry
                .verify(&broker.key)
                .unwrap()
                .proof
                .as_ref()
                .is_some_and(|(proof, _)| proof.statement.seq == target.seq)
        }),
        "global expiry must publish while the space remains active"
    );
    owner.close().await;
    broker.stop().await;
}

async fn automatic_time_burn(env: Env) {
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let broker = env
        .start(Start {
            clock: Some(clock.clone()),
            ..Start::default()
        })
        .await;
    let owner_id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let space = create_space(&mut owner).await;
    let header = altered_header(
        &owner_id,
        space,
        &Spec::text(),
        b"expires without an explicit request",
        |h| {
            h.burn_class = rtk_proto::HeaderBurnClass {
                triggers: rtk_types::BurnClass::new([rtk_types::BurnTrigger::AfterDuration {
                    after: DurationMs::from_secs(5),
                }]),
                hide_until_floor: false,
            };
        },
    );
    let accepted: SendAccepted = open_or_refusal(
        &owner
            .call(&message_with(
                header,
                space,
                0,
                b"expires without an explicit request",
            ))
            .await,
    )
    .unwrap();
    let target = accepted.annotation.statement.message_ref();
    clock.advance(DurationMs::from_secs(5));
    let page = tokio::time::timeout(WAIT, async {
        loop {
            let query = rtk_broker::burn_feed::Query {
                witnessed: None,
                space,
                after: 0,
                nonce: [33; 32],
            };
            let frame = Frame {
                cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
                op: "burn.sync".into(),
                corr: 900,
                body: rtk_codec::to_vec(&Signed::sign(query, &owner_id.key).unwrap()).unwrap(),
            };
            let response = owner.call_frame(frame).await;
            let signed: Signed<rtk_broker::burn_feed::Page> =
                rtk_codec::from_slice(&response.body).unwrap();
            let page = signed.verify(&broker.key).unwrap().clone();
            if page.entries.iter().any(|e| e.statement.notice.is_some()) {
                break page;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    let entry = page
        .entries
        .iter()
        .find(|entry| entry.statement.notice.is_some())
        .unwrap();
    let (tombstone, annotation) = entry.statement.proof.clone().unwrap();
    assert_eq!(tombstone.statement.seq, target.seq);
    assert_eq!(
        tombstone.statement.signed_header.digest().unwrap(),
        target.header_digest
    );
    assert_head_only_snapshot(&mut owner, space, &broker.key).await;
    let envelope = rtk_retention::policy::Envelope {
        retention: tombstone.statement.signed_header.statement.retention_class,
        generation: tombstone
            .statement
            .signed_header
            .statement
            .policy_generation,
    };
    let devices = [(
        owner_id.device,
        rtk_retention::integrity::DeviceAuthority {
            principal: owner_id.principal,
            key: owner_id.key.verifying_key(),
        },
    )]
    .into();
    let burners = Default::default();
    let recipients = Default::default();
    rtk_retention::integrity::verify_tombstone(
        &tombstone,
        &rtk_retention::integrity::BurnVerification {
            prior_sequencers: &[],
            broker_key: &broker.key,
            devices: &devices,
            annotation: &annotation,
            envelope: &envelope,
            applied_generation: envelope.generation,
            effective_burn: &tombstone.statement.signed_header.statement.burn_class,
            recipient_endpoints: &recipients,
            receipts: &[],
            authorized_burners: &burners,
            own_copy_principal: None,
            secret_body: None,
            request_closure: None,
            state_messages: &[],
            authorized_space_close: None,
        },
    )
    .unwrap();
    assert!(matches!(
        tombstone.statement.burn_authorization,
        rtk_proto::BurnAuthorization::TimeBased { .. }
    ));
    owner.close().await;
    broker.stop().await;
}

/// A later legal hold is a journaled envelope change. It must supersede an old signed
/// ceiling after restart, and a fresh cursor read exercises the actual delivery guard (§8.3).
async fn hold_before_automatic_expiry(env: Env) {
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let options = || Start {
        clock: Some(clock.clone()),
        ..Start::default()
    };
    let broker = env.start(options()).await;
    let id = env.org.identity();
    let mut client = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut client).await;
    let header = altered_header(
        &id,
        space,
        &Spec::text(),
        b"held beyond its original ceiling",
        |h| {
            h.retention_class =
                rtk_types::RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_secs(5)))
                    .unwrap();
        },
    );
    let accepted: SendAccepted = open_or_refusal(
        &client
            .call(&message_with(
                header,
                space,
                0,
                b"held beyond its original ceiling",
            ))
            .await,
    )
    .unwrap();
    let target = accepted.annotation.statement.message_ref();
    clock.advance(DurationMs::from_secs(2));
    let mut policy = rtk_broker::SpacePolicy::new_private(id.principal);
    policy.generation = rtk_types::Generation(2);
    let hold =
        rtk_types::RetentionClass::new(DurationMs::from_secs(10), Some(DurationMs::from_secs(10)))
            .unwrap();
    let change = rtk_broker::retention_policy::Change {
        through: None,
        policy: rtk_broker::wire::PolicyChange { space, policy },
        retention: hold,
    };
    let frame = Frame {
        cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
        op: "retention.policy".into(),
        corr: 901,
        body: rtk_codec::to_vec(&Signed::sign(change, &id.key).unwrap()).unwrap(),
    };
    open_or_refusal::<AuthorityAck>(&client.call_frame(frame).await).unwrap();
    clock.set(
        accepted
            .annotation
            .statement
            .delivered_at
            .saturating_add(DurationMs::from_secs(5)),
    );
    let fresh = client
        .call(&rtk_proto::CursorRead {
            space,
            after: Seq(target.seq.0 - 1),
            max: 1,
        })
        .await;
    assert_eq!(
        Item::from_frame(&fresh).and_then(|item| item.body()),
        Some(b"held beyond its original ceiling".to_vec())
    );
    client.close().await;
    broker.stop().await;
    let scope = SqlParam::Bytes(rtk_codec::to_vec(&rtk_proto::Scope::Space(space)).unwrap());
    for sql in [
        "DELETE FROM journal_state WHERE kind='authority' AND scope=$1",
        "DELETE FROM journal_progress WHERE kind='authority' AND scope=$1",
    ] {
        env.execute(Db::Primary, sql, std::slice::from_ref(&scope))
            .await;
    }
    let broker = env.start(options()).await;
    let mut client = Client::connect(broker.addr, &env.ca, &id).await;
    let fresh = client
        .call(&rtk_proto::CursorRead {
            space,
            after: Seq(target.seq.0 - 1),
            max: 1,
        })
        .await;
    assert_eq!(
        Item::from_frame(&fresh).and_then(|item| item.body()),
        Some(b"held beyond its original ceiling".to_vec()),
        "journal replay must restore the hold"
    );
    clock.set(
        accepted
            .annotation
            .statement
            .delivered_at
            .saturating_add(DurationMs::from_secs(10)),
    );
    let _ = client
        .call(&rtk_proto::CursorRead {
            space,
            after: Seq(target.seq.0 - 1),
            max: 1,
        })
        .await;
    let query = rtk_broker::burn_feed::Query {
        witnessed: None,
        space,
        after: 0,
        nonce: [34; 32],
    };
    let frame = Frame {
        cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
        op: "burn.sync".into(),
        corr: 902,
        body: rtk_codec::to_vec(&Signed::sign(query, &id.key).unwrap()).unwrap(),
    };
    let response = client.call_frame(frame).await;
    let page: Signed<rtk_broker::burn_feed::Page> = rtk_codec::from_slice(&response.body).unwrap();
    let page = page.verify(&broker.key).unwrap();
    let proof = page
        .entries
        .iter()
        .find_map(|entry| entry.statement.proof.clone())
        .unwrap();
    assert_eq!(
        proof.0.statement.burn_authorization,
        rtk_proto::BurnAuthorization::Ceiling {
            policy_generation: rtk_types::Generation(2)
        }
    );
    assert!(
        proof.0.statement.time
            >= accepted
                .annotation
                .statement
                .delivered_at
                .saturating_add(DurationMs::from_secs(10))
    );
    client.close().await;
    broker.stop().await;
}

/// Pre-proof authority bytes are independent compatibility fixtures; the member response
/// hides them and their guessable hashes without rewriting the journal (PRD §8.5–§8.6, §19).
async fn legacy_burn_page(env: Env) {
    use rtk_store::JournalStore;
    use std::collections::BTreeSet;
    #[derive(serde::Serialize)]
    struct LegacyHistory {
        target: MessageRef,
        delivered: BTreeSet<rtk_types::DeviceId>,
        burned: bool,
    }
    #[derive(serde::Serialize)]
    struct LegacyData {
        card: Option<()>,
        credential: Option<()>,
        delivery: Option<LegacyHistory>,
    }
    #[derive(serde::Serialize)]
    struct LegacyRecord {
        event: rtk_proto::AuthorityEvent,
        data: LegacyData,
    }
    let broker = env.start(Start::default()).await;
    let owner_id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    let space = create_space(&mut owner).await;
    let accepted = send_text(&mut owner, space, 0, b"legacy retained content").await;
    let target = accepted.annotation.statement.message_ref();
    let request = Signed::sign(
        BurnRequest {
            target,
            requester: owner_id.device,
            requested_at: now(),
        },
        &owner_id.key,
    )
    .unwrap();
    let authorization = rtk_proto::BurnAuthorization::Explicit(request);
    let notice = rtk_proto::BurnNotice {
        space,
        seq: target.seq,
        header_digest: target.header_digest,
        trigger_class: authorization.trigger_class(),
        authorization_ref: authorization.digest().unwrap(),
    };
    let event = rtk_proto::AuthorityEvent::Burn(notice.clone());
    let body = rtk_codec::to_vec(&LegacyRecord {
        event: event.clone(),
        data: LegacyData {
            card: None,
            credential: None,
            delivery: Some(LegacyHistory {
                target,
                delivered: BTreeSet::from([owner_id.device]),
                burned: true,
            }),
        },
    })
    .unwrap();
    owner.close().await;
    broker.stop().await;
    remove_sender_registers(&env, space, &owner_id).await;
    let previous = env.journal_head(Db::Authority, event.scope()).await;
    let guessed_body = rtk_codec::to_vec(&LegacyRecord {
        event: event.clone(),
        data: LegacyData {
            card: None,
            credential: None,
            delivery: Some(LegacyHistory {
                target,
                delivered: BTreeSet::new(),
                burned: true,
            }),
        },
    })
    .unwrap();
    let guessed_empty = rtk_proto::JournalEntry::after(
        &previous,
        previous.generation,
        event.dedup_key().unwrap(),
        guessed_body,
    )
    .unwrap();
    async fn append<J: JournalStore>(
        journal: J,
        event: &rtk_proto::AuthorityEvent,
        body: Vec<u8>,
        holder: rtk_proto::BrokerId,
    ) -> rtk_proto::JournalHead {
        let head = journal.head(event.scope()).await.unwrap();
        let outcome = journal
            .append_cas(
                event.scope(),
                head.position + 1,
                rtk_store::SequencerLease::new(head.generation, holder),
                head.hash,
                event.dedup_key().unwrap(),
                body.clone(),
            )
            .await
            .unwrap();
        let entry = journal
            .read_from(event.scope(), head.position + 1, 1)
            .await
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(entry.body(), body);
        match outcome {
            rtk_store::AppendOutcome::Committed(head) => head,
            _ => panic!("new legacy entry"),
        }
    }
    let holder = rtk_broker::BrokerKeys::from_seed(&env.seed, "rtk.broker.kt")
        .unwrap()
        .broker_id();
    let original = match env.backend {
        Backend::Sqlite => {
            append(
                rtk_store::SqliteJournalStore::open(env.path("authority.db")).unwrap(),
                &event,
                body.clone(),
                holder,
            )
            .await
        }
        Backend::Postgres => {
            let pg = env.pg.as_ref().unwrap();
            let primary = rtk_store_pg::PostgresPrimaryStore::from_pool(pg.pool(&pg.primary, 2))
                .await
                .unwrap();
            let journal =
                rtk_store_pg::PostgresJournalStore::from_pool(pg.pool(&pg.authority, 2), &primary)
                    .await
                    .unwrap();
            append(journal, &event, body.clone(), holder).await
        }
    };
    let broker = env.start(Start::default()).await;
    assert_eq!(
        env.journal_head(Db::Authority, event.scope()).await,
        original
    );
    let mut owner = Client::connect(broker.addr, &env.ca, &owner_id).await;
    // A member read loads the actor and repairs the legacy notice under its new fence.
    // The projections below must leave that resulting authority head untouched.
    owner
        .call(&rtk_proto::CursorRead {
            space,
            after: Seq(0),
            max: 1,
        })
        .await;
    let before_serving = env.journal_head(Db::Authority, event.scope()).await;
    assert_eq!(before_serving.position, original.position);
    assert_eq!(before_serving.hash, original.hash);
    let query = rtk_broker::burn_feed::Query {
        witnessed: None,
        space,
        after: 0,
        nonce: [69; 32],
    };
    let response = owner
        .call_frame(Frame {
            cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
            op: "burn.sync".into(),
            corr: 450,
            body: rtk_codec::to_vec(&Signed::sign(query, &owner_id.key).unwrap()).unwrap(),
        })
        .await;
    assert!(
        !response
            .body
            .windows(b"delivery".len())
            .any(|bytes| bytes == b"delivery")
    );
    assert!(
        !response
            .body
            .windows(16)
            .any(|bytes| bytes == owner_id.device.as_bytes())
    );
    let page: Signed<rtk_broker::burn_feed::Page> = rtk_codec::from_slice(&response.body).unwrap();
    let page = page.verify(&broker.key).unwrap();
    // Both delivery sets are small public guesses. Publishing the original body digest
    // would disclose the set even after removing its cleartext fields (§8.5).
    for guess in [original.hash, guessed_empty.hash()] {
        assert!(
            !response.body.windows(32).any(|bytes| bytes == guess.0),
            "private journal hashes are not member-facing commitments"
        );
    }
    let mut feed = rtk_retention::feed::BurnFeed::new(space);
    for entry in &page.entries {
        feed.apply_record(entry, &broker.key, None, true).unwrap();
    }
    assert_eq!(feed.journal_head().position, original.position);
    assert_eq!(feed.journal_head().generation, original.generation);
    assert_ne!(feed.journal_head().hash, original.hash);
    assert_eq!(feed.notice(&target), Some(&notice));
    feed.finish_sync(&page.head, &broker.key, now()).unwrap();
    assert!(
        feed.catch_up_ready(),
        "a proofless legacy burn cannot stall synchronization"
    );
    let snapshot = owner
        .call_frame(Frame {
            cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
            op: "endpoint.feeds".into(),
            corr: 451,
            body: rtk_codec::to_vec(
                &Signed::sign(
                    rtk_broker::endpoint_feeds::FeedQuery {
                        control_after: None,
                        nonce: [70; 32],
                        device: owner_id.device,
                        spaces: vec![space],
                        cursors: Vec::new(),
                    },
                    &owner_id.key,
                )
                .unwrap(),
            )
            .unwrap(),
        })
        .await;
    let snapshot: Signed<rtk_broker::endpoint_feeds::FeedSnapshot> =
        rtk_codec::from_slice(&snapshot.body).unwrap();
    let mut raw_heads = Vec::new();
    for scope in BTreeSet::from([
        rtk_proto::Scope::Principal(owner_id.principal),
        rtk_proto::Scope::Org(env.org.id),
        rtk_proto::Scope::Deployment,
        rtk_proto::Scope::Space(space),
    ]) {
        let head = env.journal_head(Db::Authority, scope).await;
        raw_heads.push((scope, head.position, head.hash));
    }
    let unblinded =
        rtk_proto::tagged_digest("ratatoskr.sdk.authority-head-set-private/2", &raw_heads).unwrap();
    assert_ne!(
        snapshot
            .verify(&broker.key)
            .unwrap()
            .feeds
            .as_ref()
            .expect("the bounded journal fits one snapshot")
            .verify(&broker.key)
            .unwrap()
            .burn_head
            .unwrap()
            .0
            .hash,
        unblinded,
        "aggregate snapshots must not expose the same dictionary oracle"
    );
    assert!(
        snapshot
            .verify(&broker.key)
            .unwrap()
            .feeds
            .as_ref()
            .expect("the bounded journal fits one snapshot")
            .verify(&broker.key)
            .unwrap()
            .tombstones
            .is_empty()
    );
    // Only this old development layout lacks the signed header. It still
    // serves the feed, but cannot safely resume a chain from a digest alone.
    let next = message(&owner_id, space, 0, &Spec::text(), b"after legacy burn");
    assert_eq!(refused(&owner.call(&next).await), Outcome::Failed);
    owner.close().await;
    broker.stop().await;
    assert_eq!(
        env.journal_head(Db::Authority, event.scope()).await,
        before_serving
    );
    // The old private body is still in the independent journal; no hash was rewritten.
    if let Backend::Sqlite = env.backend {
        let journal = rtk_store::SqliteJournalStore::open(env.path("authority.db")).unwrap();
        assert_eq!(
            journal
                .read_from(event.scope(), original.position, 1)
                .await
                .unwrap()[0]
                .body(),
            body
        );
    }
}

async fn assert_head_only_snapshot(
    owner: &mut Client,
    space: rtk_types::SpaceId,
    key: &rtk_crypto::VerifyingKey,
) {
    let query = rtk_broker::endpoint_feeds::FeedQuery {
        control_after: None,
        nonce: [82; 32],
        device: owner.id.device,
        spaces: vec![space],
        cursors: Vec::new(),
    };
    let response = owner
        .call_frame(Frame {
            cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
            op: "endpoint.feeds".into(),
            corr: 452,
            body: rtk_codec::to_vec(&Signed::sign(query, &owner.id.key).unwrap()).unwrap(),
        })
        .await;
    let snapshot: Signed<rtk_broker::endpoint_feeds::FeedSnapshot> =
        rtk_codec::from_slice(&response.body).unwrap();
    let feeds = snapshot
        .verify(key)
        .unwrap()
        .feeds
        .as_ref()
        .expect("the bounded journal fits one snapshot")
        .verify(key)
        .unwrap();
    assert!(
        feeds.tombstones.is_empty(),
        "authority snapshots carry heads; burn.sync pages carry tombstones"
    );
}

#[tokio::test]
async fn retention_scans_only_when_the_next_deadline_is_due() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let (broker, primary, _) = counting::start(
        &env,
        Start {
            clock: Some(clock.clone()),
            ..Start::default()
        },
    )
    .await;
    let id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let plain = create_space(&mut owner).await;
    send_text(&mut owner, plain, 0, b"no deadline").await;
    let timed = create_space(&mut owner).await;
    let header = altered_header(&id, timed, &Spec::text(), b"expires later", |h| {
        h.burn_class.triggers = rtk_types::BurnClass::new([rtk_types::BurnTrigger::AtTime {
            at: clock.now().saturating_add(DurationMs::from_secs(10)),
        }]);
    });
    let accepted: SendAccepted = open_or_refusal(
        &owner
            .call(&message_with(header, timed, 0, b"expires later"))
            .await,
    )
    .unwrap();
    owner.close().await;
    let https = Https::new(broker.addr, &env.ca);
    let before = env
        .journal_head(Db::Authority, rtk_proto::Scope::Space(timed))
        .await
        .position;
    rtk_testkit::with_paused_time(async {
        // Drain startup and handoff reads before measuring maintenance alone.
        tokio::time::advance(std::time::Duration::from_secs(1)).await;
        assert_eq!(
            https.request("GET", "/r", Vec::new(), &[]).await.status,
            200
        );
        primary.take_reads();
        for _ in 0..5 {
            clock.advance(DurationMs::from_secs(1));
            tokio::time::advance(std::time::Duration::from_secs(1)).await;
            assert_eq!(
                https.request("GET", "/r", Vec::new(), &[]).await.status,
                200
            );
        }
        assert!(
            primary.take_reads().is_empty(),
            "ticks before a deadline do not scan either log"
        );
        clock.advance(DurationMs::from_secs(5));
        tokio::time::advance(std::time::Duration::from_secs(1)).await;
        // Observe the durable burn without touching the actor or its primary log.
        tokio::time::timeout(WAIT, async {
            while env
                .journal_head(Db::Authority, rtk_proto::Scope::Space(timed))
                .await
                .position
                <= before
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        // The journal append precedes primary application and the end-of-log read. A
        // public actor request is an ordering barrier after the complete retention tick.
        assert!(matches!(
            broker
                .running
                .delivery_outcome(accepted.annotation.statement.message_ref(), id.device)
                .await,
            Some(
                rtk_retention::copy::CopyState::Burned
                    | rtk_retention::copy::CopyState::BurnedBeforeDelivery
            )
        ));
        assert_eq!(
            primary.take_reads(),
            vec![
                (rtk_proto::Scope::Space(timed), 1),
                (
                    rtk_proto::Scope::Space(timed),
                    accepted.annotation.statement.seq.0 + 1
                )
            ],
            "one bounded pass visits only the space whose deadline fired"
        );
        for _ in 0..5 {
            tokio::time::advance(std::time::Duration::from_secs(1)).await;
            assert_eq!(
                https.request("GET", "/r", Vec::new(), &[]).await.status,
                200
            );
        }
        assert!(
            primary.take_reads().is_empty(),
            "a completed burn leaves no recurring scan"
        );
    })
    .await;
    broker.stop().await;
}

#[tokio::test]
async fn a_dormant_space_burns_at_its_deadline_without_any_connected_member() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let broker = env
        .start(Start {
            clock: Some(clock.clone()),
            ..Start::default()
        })
        .await;
    let baseline = broker.running.tasks();
    let id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let phantom = rtk_types::SpaceId::from_bytes(random16());
    assert_eq!(
        refused(
            &owner
                .call(&rtk_proto::CursorRead {
                    space: phantom,
                    after: Seq(0),
                    max: 1,
                })
                .await
        ),
        Outcome::NotFound
    );
    let space = create_space(&mut owner).await;
    let header = altered_header(&id, space, &Spec::text(), b"dormant ciphertext", |h| {
        h.burn_class.triggers = rtk_types::BurnClass::new([rtk_types::BurnTrigger::AtTime {
            at: clock.now().saturating_add(DurationMs::from_secs(600)),
        }]);
    });
    let accepted: SendAccepted = open_or_refusal(
        &owner
            .call(&message_with(header, space, 0, b"dormant ciphertext"))
            .await,
    )
    .unwrap();
    owner.close().await;
    let before = env
        .journal_head(Db::Authority, rtk_proto::Scope::Space(space))
        .await;
    let https = Https::new(broker.addr, &env.ca);
    rtk_testkit::with_paused_time(async {
        for _ in 0..302 {
            clock.advance(DurationMs::from_secs(1));
            tokio::time::advance(std::time::Duration::from_secs(1)).await;
            assert_eq!(
                https.request("GET", "/r", Vec::new(), &[]).await.status,
                200
            );
        }
        // The final HTTPS response can arrive before its connection task exits. Wait
        // for cleanup with time still frozen, without sending any request to the space.
        let wall_deadline = std::time::Instant::now() + WAIT;
        while broker.running.tasks() > baseline {
            assert!(
                std::time::Instant::now() < wall_deadline,
                "the dormant actor has not stopped despite its pending burn"
            );
            tokio::task::yield_now().await;
        }
        // A phantom's initial scan marker is not a pending retention deadline. If it
        // were registered, the zero-delay wake would recreate its actor after this tick.
        tokio::time::advance(std::time::Duration::from_millis(1)).await;
        assert_eq!(https.request("GET", "/r", Vec::new(), &[]).await.status, 200);
        let wall_deadline = std::time::Instant::now() + WAIT;
        while broker.running.tasks() > baseline {
            assert!(std::time::Instant::now() < wall_deadline, "an unknown-space probe was woken as retention work");
            tokio::task::yield_now().await;
        }
        assert_eq!(env.journal_head(Db::Authority, before.scope).await, before);
        clock.advance(DurationMs::from_secs(298));
        // A wall-clock jump or suspend must be noticed within the capped sleep,
        // without waiting out the old 298-second monotonic delay (PRD §8.1).
        tokio::time::advance(std::time::Duration::from_millis(60_001)).await;
        // These reads bypass the actor: no member reconnects and no space request wakes it.
        let wall_deadline = std::time::Instant::now() + WAIT;
        loop {
            if env.query_count(Db::Primary,
                "SELECT count(*) FROM space_log WHERE space_id=$1 AND seq=$2 AND burned=1 AND length(ciphertext)=0",
                &[SqlParam::Bytes(space.as_bytes().to_vec()), SqlParam::Int(accepted.annotation.statement.seq.0.try_into().unwrap())],
            ).await == 1 {
                break;
            }
            assert!(
                std::time::Instant::now() < wall_deadline,
                "the dormant retention deadline was never serviced"
            );
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert_eq!(
        env.query_count(Db::Primary,
            "SELECT count(*) FROM space_log WHERE space_id=$1 AND seq=$2 AND burned=1 AND length(ciphertext)=0",
            &[SqlParam::Bytes(space.as_bytes().to_vec()), SqlParam::Int(accepted.annotation.statement.seq.0.try_into().unwrap())],
        ).await,
        1,
        "the broker's held body is erased at the deadline"
    );
    // Only after observing dormant deletion, reconnect to read the broker's journal
    // through its owning public projection instead of decoding its private envelope.
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let frame = owner.corr_frame(Frame {
        cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
        op: "burn.sync".into(),
        corr: 0,
        body: rtk_codec::to_vec(
            &Signed::sign(
                rtk_broker::burn_feed::Query {
                    witnessed: None,
                    space,
                    after: before.position,
                    nonce: [36; 32],
                },
                &id.key,
            )
            .unwrap(),
        )
        .unwrap(),
    });
    let response = owner.call_frame(frame).await;
    let page: Signed<rtk_broker::burn_feed::Page> = rtk_codec::from_slice(&response.body).unwrap();
    assert!(
        page.verify(&broker.key)
            .unwrap()
            .entries
            .iter()
            .any(|entry| {
                entry
                    .verify(&broker.key)
                    .unwrap()
                    .notice
                    .as_ref()
                    .is_some_and(|notice| {
                        notice.seq == accepted.annotation.statement.seq
                            && notice.header_digest == accepted.annotation.statement.header_digest
                    })
            })
    );
    owner.close().await;
    broker.stop().await;
}

#[tokio::test]
async fn retention_deadlines_survive_restart_and_a_transient_actor_load_failure() {
    retention_restart(false).await;
}

#[tokio::test]
async fn pre_schedule_retention_deadlines_are_recovered_without_actor_writes() {
    retention_restart(true).await;
}

/// How many tasks a broker without traffic keeps. One without peers looks once, after its start, for
/// proven revocations to apply, and that task ends by itself.
async fn settled(broker: &TestBroker) -> usize {
    let (mut tasks, mut unchanged) = (broker.running.tasks(), 0);
    while unchanged < 5 {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let now = broker.running.tasks();
        unchanged = if now == tasks { unchanged + 1 } else { 0 };
        tasks = now;
    }
    tasks
}

async fn retention_restart(pre_schedule: bool) {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let options = || Start {
        clock: Some(clock.clone()),
        ..Start::default()
    };
    let (broker, _, _) = counting::start(&env, options()).await;
    let baseline = settled(&broker).await;
    let id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut owner).await;
    let header = altered_header(&id, space, &Spec::text(), b"restart deadline", |h| {
        h.burn_class.triggers = rtk_types::BurnClass::new([rtk_types::BurnTrigger::AtTime {
            at: clock.now().saturating_add(DurationMs::from_secs(900)),
        }]);
    });
    let accepted: SendAccepted = open_or_refusal(
        &owner
            .call(&message_with(header, space, 0, b"restart deadline"))
            .await,
    )
    .unwrap();
    // A retention-policy update must persist the real next deadline, including if
    // shutdown follows immediately, rather than a synthetic "scan now" marker.
    let mut policy = rtk_broker::SpacePolicy::new_private(id.principal);
    policy.generation = rtk_types::Generation(2);
    let change = rtk_broker::retention_policy::Change {
        through: None,
        policy: rtk_broker::wire::PolicyChange { space, policy },
        retention: rtk_types::RetentionClass::new(
            DurationMs::ZERO,
            Some(DurationMs::from_secs(1000)),
        )
        .unwrap(),
    };
    open_or_refusal::<AuthorityAck>(
        &owner
            .call_frame(Frame {
                cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
                op: "retention.policy".into(),
                corr: 901,
                body: rtk_codec::to_vec(&Signed::sign(change, &id.key).unwrap()).unwrap(),
            })
            .await,
    )
    .unwrap();
    owner.close().await;
    let scope = rtk_proto::Scope::Space(space);
    let before = env.journal_head(Db::Authority, scope).await;
    broker.stop().await;
    if pre_schedule {
        // A pre-schedule store retains the message but has no derived deadline register.
        let deadline = rtk_codec::to_vec(&Some(
            clock.now().saturating_add(DurationMs::from_secs(900)),
        ))
        .unwrap();
        let params = [
            SqlParam::Bytes(space.as_bytes().to_vec()),
            SqlParam::Bytes(deadline),
        ];
        assert_eq!(
            env.query_count(
                Db::Primary,
                "SELECT count(*) FROM registers WHERE space_id=$1 AND value=$2",
                &params
            )
            .await,
            1
        );
        env.execute(
            Db::Primary,
            "DELETE FROM registers WHERE space_id=$1 AND value=$2",
            &params,
        )
        .await;
    }
    // No member reconnects. Startup reads the stored deadline without loading the actor.
    let (broker, primary, _) = counting::start(&env, options()).await;
    assert_eq!(env.journal_head(Db::Authority, scope).await, before);
    assert_eq!(
        settled(&broker).await,
        baseline,
        "startup must not load a future space actor"
    );
    let https = Https::new(broker.addr, &env.ca);
    let params = [
        SqlParam::Bytes(space.as_bytes().to_vec()),
        SqlParam::Int(accepted.annotation.statement.seq.0.try_into().unwrap()),
    ];
    let erased = "SELECT count(*) FROM space_log WHERE space_id=$1 AND seq=$2 AND burned=1 AND length(ciphertext)=0";
    rtk_testkit::with_paused_time(async {
        for _ in 0..302 {
            clock.advance(DurationMs::from_secs(1));
            tokio::time::advance(std::time::Duration::from_secs(1)).await;
            assert_eq!(
                https.request("GET", "/r", Vec::new(), &[]).await.status,
                200
            );
        }
        let wall_deadline = std::time::Instant::now() + WAIT;
        while broker.running.tasks() > baseline {
            assert!(
                std::time::Instant::now() < wall_deadline,
                "recovered space did not idle-stop"
            );
            tokio::task::yield_now().await;
        }
        assert_eq!(env.query_count(Db::Primary, erased, &params).await, 0);
        let failed = primary.fail_next_apply(scope);
        clock.advance(DurationMs::from_secs(598));
        tokio::time::advance(std::time::Duration::from_secs(598)).await;
        tokio::time::advance(std::time::Duration::from_millis(1)).await;
        failed.await.expect("the deadline woke its dormant actor");
        assert_eq!(
            env.query_count(Db::Primary, erased, &params).await,
            0,
            "the injected store refusal precedes erasure"
        );
        for _ in 0..10 {
            assert_eq!(
                https.request("GET", "/r", Vec::new(), &[]).await.status,
                200
            );
            clock.advance(DurationMs::from_secs(1));
            tokio::time::advance(std::time::Duration::from_millis(1001)).await;
        }
        let wall_deadline = std::time::Instant::now() + WAIT;
        while env.query_count(Db::Primary, erased, &params).await != 1 {
            assert!(
                std::time::Instant::now() < wall_deadline,
                "a failed actor load lost its retention deadline"
            );
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(env.journal_head(Db::Authority, scope).await.position > before.position);
    broker.stop().await;
}

#[tokio::test]
async fn a_failed_member_actor_load_preserves_the_dormant_retention_wake() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let (broker, primary, _) = counting::start(
        &env,
        Start {
            clock: Some(clock.clone()),
            ..Start::default()
        },
    )
    .await;
    let baseline = broker.running.tasks();
    let id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut owner).await;
    let header = altered_header(&id, space, &Spec::text(), b"member load failure", |h| {
        h.burn_class.triggers = rtk_types::BurnClass::new([rtk_types::BurnTrigger::AtTime {
            at: clock.now().saturating_add(DurationMs::from_secs(900)),
        }]);
    });
    let accepted: SendAccepted = open_or_refusal(
        &owner
            .call(&message_with(header, space, 0, b"member load failure"))
            .await,
    )
    .unwrap();
    owner.close().await;
    let https = Https::new(broker.addr, &env.ca);
    rtk_testkit::with_paused_time(async {
        for _ in 0..302 {
            clock.advance(DurationMs::from_secs(1));
            tokio::time::advance(std::time::Duration::from_secs(1)).await;
            assert_eq!(https.request("GET", "/r", Vec::new(), &[]).await.status, 200);
        }
        let wall_deadline = std::time::Instant::now() + WAIT;
        while broker.running.tasks() > baseline {
            assert!(std::time::Instant::now() < wall_deadline, "actor did not idle-stop");
            tokio::task::yield_now().await;
        }
        let failed = primary.fail_next_apply(rtk_proto::Scope::Space(space));
        let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
        assert_eq!(
            refused(&owner.call(&rtk_proto::CursorRead { space, after: Seq(0), max: 1 }).await),
            Outcome::JournalUnavailable
        );
        failed.await.unwrap();
        owner.close().await;
        // No client or member request wakes this space after the failed load (PRD §8.1).
        clock.advance(DurationMs::from_secs(620));
        tokio::time::advance(std::time::Duration::from_millis(620_001)).await;
        let wall_deadline = std::time::Instant::now() + WAIT;
        while env.query_count(Db::Primary,
            "SELECT count(*) FROM space_log WHERE space_id=$1 AND seq=$2 AND burned=1 AND length(ciphertext)=0",
            &[SqlParam::Bytes(space.as_bytes().to_vec()), SqlParam::Int(accepted.annotation.statement.seq.0.try_into().unwrap())],
        ).await != 1 {
            assert!(std::time::Instant::now() < wall_deadline, "a failed member load lost the registered retention wake");
            tokio::task::yield_now().await;
        }
    }).await;
    broker.stop().await;
}

#[tokio::test]
async fn recovery_with_an_overdue_retention_deadline_does_not_advance_authority() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let broker = env
        .start(Start {
            clock: Some(clock.clone()),
            ..Start::default()
        })
        .await;
    let id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut owner).await;
    let header = altered_header(&id, space, &Spec::text(), b"read-only deadline", |h| {
        h.burn_class.triggers = rtk_types::BurnClass::new([rtk_types::BurnTrigger::AtTime {
            at: clock.now().saturating_add(DurationMs::from_secs(600)),
        }]);
    });
    let accepted: SendAccepted = open_or_refusal(
        &owner
            .call(&message_with(header, space, 0, b"read-only deadline"))
            .await,
    )
    .unwrap();
    owner.close().await;
    broker.stop().await;
    let scope = rtk_proto::Scope::Space(space);
    let before = env.journal_head(Db::Authority, scope).await;
    clock.advance(DurationMs::from_secs(601));
    let broker = env
        .start(Start {
            restored: true,
            clock: Some(clock.clone()),
            ..Start::default()
        })
        .await;
    assert_eq!(broker.mode, rtk_broker::ServingMode::FailClosed);
    // No member connects to the recovered broker (PRD §19). HTTPS only supplies I/O barriers.
    let https = Https::new(broker.addr, &env.ca);
    rtk_testkit::with_paused_time(async {
        for _ in 0..6 {
            clock.advance(DurationMs::from_secs(1));
            tokio::time::advance(std::time::Duration::from_millis(1001)).await;
            assert_eq!(
                https.request("GET", "/r", Vec::new(), &[]).await.status,
                200
            );
        }
    })
    .await;
    assert_eq!(env.journal_head(Db::Authority, scope).await, before);
    assert_eq!(env.query_count(Db::Primary,
        "SELECT count(*) FROM space_log WHERE space_id=$1 AND seq=$2 AND burned=0 AND length(ciphertext)>0",
        &[SqlParam::Bytes(space.as_bytes().to_vec()), SqlParam::Int(accepted.annotation.statement.seq.0.try_into().unwrap())],
    ).await, 1);
    broker.stop().await;
}

#[tokio::test]
async fn a_fenced_dormant_retention_load_is_left_to_the_successor() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let (broker, primary, _) = counting::start(
        &env,
        Start {
            clock: Some(clock.clone()),
            ..Start::default()
        },
    )
    .await;
    let baseline = broker.running.tasks();
    let id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut owner).await;
    let header = altered_header(&id, space, &Spec::text(), b"fenced deadline", |h| {
        h.burn_class.triggers = rtk_types::BurnClass::new([rtk_types::BurnTrigger::AtTime {
            at: clock.now().saturating_add(DurationMs::from_secs(600)),
        }]);
    });
    let accepted: SendAccepted = open_or_refusal(
        &owner
            .call(&message_with(header, space, 0, b"fenced deadline"))
            .await,
    )
    .unwrap();
    owner.close().await;
    let scope = rtk_proto::Scope::Space(space);
    let before = env.journal_head(Db::Authority, scope).await;
    let https = Https::new(broker.addr, &env.ca);
    rtk_testkit::with_paused_time(async {
        for _ in 0..302 {
            clock.advance(DurationMs::from_secs(1));
            tokio::time::advance(std::time::Duration::from_secs(1)).await;
            assert_eq!(
                https.request("GET", "/r", Vec::new(), &[]).await.status,
                200
            );
        }
        let wall_deadline = std::time::Instant::now() + WAIT;
        while broker.running.tasks() > baseline {
            assert!(std::time::Instant::now() < wall_deadline);
            tokio::task::yield_now().await;
        }
        let calls = primary.apply_calls(scope);
        let failed = primary.fail_applies(scope, Outcome::Fenced, 1);
        clock.advance(DurationMs::from_secs(298));
        tokio::time::advance(std::time::Duration::from_millis(298_001)).await;
        failed.await.unwrap();
        for _ in 0..10 {
            clock.advance(DurationMs::from_secs(1));
            tokio::time::advance(std::time::Duration::from_millis(1001)).await;
            assert_eq!(
                https.request("GET", "/r", Vec::new(), &[]).await.status,
                200
            );
        }
        assert_eq!(
            primary.apply_calls(scope),
            calls + 1,
            "a fenced maintenance load cannot contend for the successor's scope (PRD §18.3)"
        );
    })
    .await;
    assert_eq!(env.journal_head(Db::Authority, scope).await, before);
    assert_eq!(
        env.query_count(
            Db::Primary,
            "SELECT count(*) FROM space_log WHERE space_id=$1 AND seq=$2 AND burned=0",
            &[
                SqlParam::Bytes(space.as_bytes().to_vec()),
                SqlParam::Int(accepted.annotation.statement.seq.0.try_into().unwrap())
            ],
        )
        .await,
        1
    );
    broker.stop().await;
}

#[tokio::test]
async fn dormant_retention_load_failures_back_off_and_then_recover() {
    retention_retry(true).await;
}

#[tokio::test]
async fn live_retention_failures_obey_the_same_backoff_as_dormant_loads() {
    retention_retry(false).await;
}

async fn retention_retry(dormant: bool) {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let (broker, primary, _) = counting::start(
        &env,
        Start {
            clock: Some(clock.clone()),
            ..Start::default()
        },
    )
    .await;
    let baseline = broker.running.tasks();
    let id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut owner).await;
    let header = altered_header(&id, space, &Spec::text(), b"retry deadline", |h| {
        h.burn_class.triggers = rtk_types::BurnClass::new([rtk_types::BurnTrigger::AtTime {
            at: clock
                .now()
                .saturating_add(DurationMs::from_secs(if dormant { 600 } else { 10 })),
        }]);
    });
    let accepted: SendAccepted = open_or_refusal(
        &owner
            .call(&message_with(header, space, 0, b"retry deadline"))
            .await,
    )
    .unwrap();
    owner.close().await;
    let scope = rtk_proto::Scope::Space(space);
    let https = Https::new(broker.addr, &env.ca);
    rtk_testkit::with_paused_time(async {
        for _ in 0..if dormant { 302 } else { 0 } {
            clock.advance(DurationMs::from_secs(1));
            tokio::time::advance(std::time::Duration::from_secs(1)).await;
            assert_eq!(
                https.request("GET", "/r", Vec::new(), &[]).await.status,
                200
            );
        }
        let wall_deadline = std::time::Instant::now() + WAIT;
        while dormant && broker.running.tasks() > baseline {
            assert!(std::time::Instant::now() < wall_deadline);
            tokio::task::yield_now().await;
        }
        let calls = primary.apply_calls(scope);
        // A live actor's first failed commit immediately attempts journal repair too.
        // Four failed maintenance attempts therefore consume five failed transactions.
        let failed = primary.fail_applies(scope, Outcome::JournalUnavailable, if dormant { 4 } else { 5 });
        let until_due = if dormant { 298 } else { 10 };
        clock.advance(DurationMs::from_secs(until_due));
        tokio::time::advance(std::time::Duration::from_millis(until_due * 1000 + 1)).await;
        failed.await.unwrap();
        for (attempt, delay) in [1, 2, 4].into_iter().enumerate() {
            clock.advance(DurationMs::from_secs(delay));
            tokio::time::advance(std::time::Duration::from_millis(delay * 1000 + 1)).await;
            let wall_deadline = std::time::Instant::now() + WAIT;
            while primary.apply_calls(scope) < calls + attempt + if dormant { 2 } else { 3 } {
                assert!(std::time::Instant::now() < wall_deadline, "the scheduled retry never ran");
                tokio::task::yield_now().await;
            }
        }
        for _ in 0..7 {
            clock.advance(DurationMs::from_secs(1));
            tokio::time::advance(std::time::Duration::from_millis(1001)).await;
            assert_eq!(https.request("GET", "/r", Vec::new(), &[]).await.status, 200);
            assert_eq!(primary.apply_calls(scope), calls + if dormant { 4 } else { 5 }, "four failed maintenance attempts require an eight-second backoff");
        }
        clock.advance(DurationMs::from_secs(1));
        tokio::time::advance(std::time::Duration::from_millis(1001)).await;
        let wall_deadline = std::time::Instant::now() + WAIT;
        while env.query_count(Db::Primary,
            "SELECT count(*) FROM space_log WHERE space_id=$1 AND seq=$2 AND burned=1 AND length(ciphertext)=0",
            &[SqlParam::Bytes(space.as_bytes().to_vec()), SqlParam::Int(accepted.annotation.statement.seq.0.try_into().unwrap())],
        ).await != 1 {
            assert!(std::time::Instant::now() < wall_deadline, "maintenance did not recover after the backoff");
            tokio::task::yield_now().await;
        }
    }).await;
    broker.stop().await;
}

#[tokio::test]
async fn a_deposed_actor_cancels_a_retention_retry_already_registered() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let (broker, primary, _) = counting::start(
        &env,
        Start {
            clock: Some(clock.clone()),
            ..Start::default()
        },
    )
    .await;
    let id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut owner).await;
    let header = altered_header(&id, space, &Spec::text(), b"deposed retry", |h| {
        h.burn_class.triggers = rtk_types::BurnClass::new([rtk_types::BurnTrigger::AtTime {
            at: clock.now().saturating_add(DurationMs::from_secs(10)),
        }]);
    });
    let accepted: SendAccepted = open_or_refusal(
        &owner
            .call(&message_with(header, space, 0, b"deposed retry"))
            .await,
    )
    .unwrap();
    let scope = rtk_proto::Scope::Space(space);
    let before = env.journal_head(Db::Authority, scope).await;
    let https = Https::new(broker.addr, &env.ca);
    rtk_testkit::with_paused_time(async {
        // The failed commit and its immediate repair leave a retry scheduled at +1 s.
        let failed = primary.fail_applies(scope, Outcome::JournalUnavailable, 2);
        clock.advance(DurationMs::from_secs(10));
        tokio::time::advance(std::time::Duration::from_millis(10_001)).await;
        failed.await.unwrap();
        let successor = rtk_broker::BrokerKeys::from_seed(&[29; 32], "rtk.broker.kt")
            .unwrap()
            .broker_id();
        rtk_store::PrimaryStore::advance_generation(
            &primary,
            space,
            rtk_types::Generation(accepted.annotation.statement.generation.0 + 1),
            successor,
        )
        .await
        .unwrap();
        assert_eq!(
            refused(
                &owner
                    .call(&message(&id, space, 0, &Spec::text(), b"old writer"))
                    .await
            ),
            Outcome::Fenced
        );
        owner.close().await;
        let calls = primary.apply_calls(scope);
        for _ in 0..4 {
            clock.advance(DurationMs::from_secs(1));
            tokio::time::advance(std::time::Duration::from_millis(1001)).await;
            assert_eq!(
                https.request("GET", "/r", Vec::new(), &[]).await.status,
                200
            );
        }
        assert_eq!(
            primary.apply_calls(scope),
            calls,
            "deposition cancels the previously registered retry"
        );
        assert_eq!(
            env.journal_head(Db::Authority, scope).await,
            before,
            "a pending retry must not reacquire the successor's scope (PRD §18.3)"
        );
    })
    .await;
    broker.stop().await;
}

#[tokio::test]
async fn retention_ticks_do_not_extend_an_unwatched_actors_idle_deadline() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let broker = env.start(Start::default()).await;
    let baseline = broker.running.tasks();
    let id = env.org.identity();
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut owner).await;
    send_text(&mut owner, space, 0, b"no retention deadline").await;
    owner.close().await;
    let https = Https::new(broker.addr, &env.ca);
    // Advance one tick at a time with a real I/O barrier: a single 301-second jump would
    // make both old timers ready and could conceal the idle-timer reset regression.
    rtk_testkit::with_paused_time(async {
        for _ in 0..302 {
            tokio::time::advance(std::time::Duration::from_secs(1)).await;
            assert_eq!(
                https.request("GET", "/r", Vec::new(), &[]).await.status,
                200
            );
        }
    })
    .await;
    tokio::time::timeout(WAIT, async {
        while broker.running.tasks() > baseline {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("unwatched actor and fanout must release their tasks");
    // Reloading still serves the retained log after the actor and its lease were released.
    let mut owner = Client::connect(broker.addr, &env.ca, &id).await;
    let sent = send_text(&mut owner, space, 0, b"after idle stop").await;
    assert!(sent.annotation.statement.generation > rtk_types::Generation(1));
    owner.close().await;
    broker.stop().await;
}

async fn member_transport(env: Env) {
    use rtk_broker::wire::{
        MemberHook, MemberHookAction as Action, MemberHookStatus, WebhookRemove, WebhookRemoved,
    };
    use rtk_proto::{Issuer, Receipt, ReceiptKind, ReceiptSubject, Receipts};
    use rtk_webhooks::registration::State;
    let sink = rtk_testkit::WebhookSink::start(&env.ca).await;
    let network = rtk_net::Network::https(
        &[sink.url()],
        &[env.ca.cert_der().to_vec()],
        &[(
            sink.url().trim_end_matches("/hook").to_owned(),
            vec!["127.0.0.1".parse().unwrap()],
        )],
        std::sync::Arc::new(rtk_env::SystemClock),
    )
    .unwrap();
    let options = || Start {
        member_network: Some(network.clone()),
        ..Start::default()
    };
    let owner = env.org.identity();
    let member = env.org.identity();
    let broker = env.start(options()).await;
    let mut alice = Client::connect(broker.addr, &env.ca, &owner).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &member).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;
    let read = send_text(&mut alice, space, 1, b"acknowledged").await;
    let prior = read.annotation.statement.seq;
    items_through(&mut bob, prior.0, WAIT).await;
    let receipt = Receipt::new(
        ReceiptKind::DeliveredToEndpoint,
        ReceiptSubject::Message(read.annotation.statement.message_ref()),
        Issuer::Device(member.device),
        now(),
    )
    .unwrap();
    open_or_refusal::<Accepted>(
        &bob.call(&Receipts {
            receipts: vec![Signed::sign(receipt, &member.key).unwrap()],
        })
        .await,
    )
    .unwrap();
    let request = |action| MemberHook { space, action };
    let status = open_or_refusal::<MemberHookStatus>(
        &bob.call(&request(Action::Declare {
            sink_url: sink.url(),
            expires: now().saturating_add(DurationMs::from_hours(1)),
        }))
        .await,
    )
    .unwrap();
    let id = status.registration;
    let proof = status.challenge.unwrap();
    sink.install_challenge(format!("/.well-known/ratatoskr-sink/{id}"), proof.token);
    let verified =
        open_or_refusal::<MemberHookStatus>(&bob.call(&request(Action::Verify(id))).await).unwrap();
    assert_eq!(verified.state, State::Verified);
    let burned = send_text(&mut alice, space, 1, b"must not reach transport").await;
    open_or_refusal::<AuthorityAck>(&alice.call(&burn_of(&owner, space, &burned)).await).unwrap();
    // A message for somebody else comes as its header, and keeps nothing behind it back.
    let aside = altered_header(&owner, space, &Spec::text(), b"not for Bob", |h| {
        h.audience = rtk_proto::Audience::Principals([owner.principal].into());
    });
    let aside: SendAccepted = open_or_refusal(
        &alice
            .call(&message_with(aside, space, 1, b"not for Bob"))
            .await,
    )
    .unwrap();
    let change = add_members(&mut alice, space, 1, &[&env.org.identity()]).await;
    let latest = send_text(&mut alice, space, 2, b"after membership change").await;
    broker.stop().await;
    alice.abort();
    bob.abort();
    let broker = env.start(options()).await;
    let mut seen = Vec::new();
    tokio::time::timeout(WAIT, async {
        let mut count = 1;
        loop {
            let deliveries = sink.wait_for(count, WAIT).await;
            let batch: rtk_proto::FrameBatch =
                rtk_codec::from_slice(&deliveries[count - 1].body).unwrap();
            for frame in batch.frames {
                let item = Item::from_frame(&frame).unwrap();
                assert!(item.seq() > prior.0);
                assert_ne!(item.seq(), burned.annotation.statement.seq.0);
                if let Item::Notice(ref note) = item
                    && matches!(note.notice, rtk_broker::wire::Notice::Burn(_))
                {
                    seen.push("burn");
                }
                if item.seq() == aside.annotation.statement.seq.0 {
                    assert!(frame.open::<rtk_proto::Deliver>().unwrap().mls.is_empty());
                    seen.push("header");
                }
                if item.seq() == change {
                    seen.push("commit");
                }
                if item.seq() == latest.annotation.statement.seq.0 {
                    assert_eq!(item.body().unwrap(), b"after membership change");
                    return;
                }
            }
            count += 1;
        }
    })
    .await
    .unwrap();
    assert_eq!(seen, ["burn", "header", "commit"]);
    let mut bob = Client::connect(broker.addr, &env.ca, &member).await;
    open_or_refusal::<WebhookRemoved>(
        &bob.call(&WebhookRemove {
            space,
            registration: id,
        })
        .await,
    )
    .unwrap();
    assert_eq!(
        open_or_refusal::<MemberHookStatus>(&bob.call(&request(Action::Inspect)).await)
            .unwrap()
            .state,
        State::Removed
    );
    assert_eq!(
        refused(&bob.call(&request(Action::Verify(id))).await),
        Outcome::PolicyDenied
    );
    bob.close().await;
    broker.stop().await;
}

/// PRD §10.6, §12.2: a ping goes out by its registration's capability. While that right is taken away
/// none does, and once a role gives it back they go on, without a restart or a new registration.
async fn returned_ping_right(env: Env) {
    use rtk_broker::wire::{
        PingHook, PingHookAction as Action, PingHookStatus, PolicyChange, SpaceCreate, SpaceCreated,
    };
    let sink = rtk_testkit::WebhookSink::start(&env.ca).await;
    let network = rtk_net::Network::https(
        &[sink.url()],
        &[env.ca.cert_der().to_vec()],
        &[(
            sink.url().trim_end_matches("/hook").to_owned(),
            vec!["127.0.0.1".parse().unwrap()],
        )],
        std::sync::Arc::new(rtk_env::SystemClock),
    )
    .unwrap();
    let broker = env
        .start(Start {
            member_network: Some(network),
            ..Start::default()
        })
        .await;
    let owner = env.org.identity();
    let mut client = Client::connect(broker.addr, &env.ca, &owner).await;
    let space = rtk_types::SpaceId::from_bytes(random16());
    let policy = |generation, pings: bool| {
        let mut policy = rtk_broker::SpacePolicy::new_private(owner.principal);
        policy.generation = Generation(generation);
        if pings {
            let ping = rtk_policy::Right::new("webhook:register:ping").unwrap();
            policy.roles.get_mut("owner").unwrap().insert(ping);
        }
        policy
    };
    open_or_refusal::<SpaceCreated>(
        &client
            .call(&SpaceCreate {
                space,
                epoch: 0,
                policy: policy(1, true),
                retention: None,
            })
            .await,
    )
    .unwrap();
    let id = rtk_types::RegistrationId::from_bytes(random16());
    let request = |action| PingHook { space, action };
    let declared = open_or_refusal::<PingHookStatus>(
        &client
            .call(&request(Action::Declare {
                registration: id,
                sink_url: sink.url(),
                expires: now().saturating_add(DurationMs::from_hours(1)),
                signing: Default::default(),
                kind: false,
                wake_granted: false,
            }))
            .await,
    )
    .unwrap();
    sink.install_challenge(
        format!("/.well-known/ratatoskr-sink/{id}"),
        declared.challenge.unwrap().token,
    );
    open_or_refusal::<PingHookStatus>(&client.call(&request(Action::Verify(id))).await).unwrap();

    let taken = PolicyChange {
        space,
        policy: policy(2, false),
    };
    open_or_refusal::<AuthorityAck>(&client.call(&taken).await).unwrap();
    let spec = Spec {
        policy_generation: Generation(2),
        ..Spec::text()
    };
    let said = message(&owner, space, 0, &spec, b"while the right is away");
    open_or_refusal::<SendAccepted>(&client.call(&said).await).unwrap();
    // Longer than a round, so the worker has met the refusal.
    tokio::time::sleep(std::time::Duration::from_secs(12)).await;
    assert!(sink.deliveries().is_empty());
    let returned = PolicyChange {
        space,
        policy: policy(3, true),
    };
    open_or_refusal::<AuthorityAck>(&client.call(&returned).await).unwrap();
    sink.wait_for(1, std::time::Duration::from_secs(90)).await;
    client.close().await;
    broker.stop().await;
}

async fn expiry_reports(env: Env) {
    use rtk_broker::wire::{KeptReports, Report, ReportsRead};
    use rtk_proto::{Issuer, Receipt, ReceiptKind, ReceiptSubject, Receipts};
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let options = || Start {
        clock: Some(clock.clone()),
        ..Start::default()
    };
    let broker = env.start(options()).await;
    let (author, reader) = (env.org.identity(), env.org.identity());
    let mut alice = Client::connect(broker.addr, &env.ca, &author).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &reader).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;
    let mut messages = Vec::new();
    for body in [b"one", b"two", b"six"] {
        let header = altered_header(&author, space, &Spec::text(), body, |h| {
            h.retention_class =
                rtk_types::RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_secs(5)))
                    .unwrap();
        });
        let accepted: SendAccepted =
            open_or_refusal(&alice.call(&message_with(header, space, 1, body)).await).unwrap();
        messages.push(accepted.annotation.statement.message_ref());
    }
    // The author is a member but isn't a recipient.
    let scope = rtk_proto::Scope::Space(space);
    let before = env.journal_head(Db::Authority, scope).await;
    let own = Receipt::new(
        ReceiptKind::Burned,
        ReceiptSubject::Message(messages[0]),
        Issuer::Device(author.device),
        clock.now(),
    )
    .unwrap();
    open_or_refusal::<Accepted>(
        &alice
            .call(&Receipts {
                receipts: vec![Signed::sign(own, &author.key).unwrap()],
            })
            .await,
    )
    .unwrap();
    assert_eq!(env.journal_head(Db::Authority, scope).await, before);
    alice.close().await;
    // All three reached the transport. Only the last two have endpoint evidence.
    let _ = items_through(&mut bob, messages[2].seq.0, WAIT).await;
    let signed = |index: usize, kind| {
        Signed::sign(
            Receipt::new(
                kind,
                ReceiptSubject::Message(messages[index]),
                Issuer::Device(reader.device),
                clock.now(),
            )
            .unwrap(),
            &reader.key,
        )
        .unwrap()
    };
    let reports = Receipts {
        receipts: vec![
            signed(1, ReceiptKind::DeliveredToEndpoint),
            signed(2, ReceiptKind::DeliveredToEndpoint),
            signed(2, ReceiptKind::AcknowledgedByAgent),
        ],
    };
    open_or_refusal::<Accepted>(&bob.call(&reports).await).unwrap();
    clock.advance(DurationMs::from_secs(6));
    let _ = bob
        .call(&rtk_proto::CursorRead {
            space,
            after: Seq(0),
            max: 10,
        })
        .await;
    let first = signed(1, ReceiptKind::Burned);
    open_or_refusal::<Accepted>(
        &bob.call(&Receipts {
            receipts: vec![first.clone()],
        })
        .await,
    )
    .unwrap();
    let after = env.journal_head(Db::Authority, scope).await;
    clock.advance(DurationMs::from_secs(1));
    let later = signed(1, ReceiptKind::Burned);
    assert_ne!(first, later);
    open_or_refusal::<Accepted>(
        &bob.call(&Receipts {
            receipts: vec![later.clone(), later],
        })
        .await,
    )
    .unwrap();
    assert_eq!(env.journal_head(Db::Authority, scope).await, after);
    bob.close().await;
    broker.stop().await;
    let broker = env.start(options()).await;
    let mut alice = Client::connect(broker.addr, &env.ca, &author).await;
    let page: KeptReports =
        open_or_refusal(&alice.call(&ReportsRead { space, taken: 0 }).await).unwrap();
    let mut claims = BTreeMap::new();
    let mut recipient = false;
    for report in page.reports {
        let Report::Receipt(claim) = report else {
            panic!("unexpected denial")
        };
        if claim.statement.kind() != ReceiptKind::Burned {
            continue;
        }
        let ReceiptSubject::Message(target) = claim.statement.subject() else {
            panic!("wrong subject")
        };
        match claim.statement.issuer() {
            Issuer::Broker(id) => {
                assert_eq!(id, rtk_proto::BrokerId::from_key(&broker.key));
                let receipt = claim.verify(&broker.key).unwrap();
                assert!(
                    claims
                        .insert(target.seq, receipt.expiry().to_vec())
                        .is_none()
                );
            }
            Issuer::Device(id) => {
                assert_eq!(id, reader.device);
                claim.verify(&reader.key.verifying_key()).unwrap();
                assert_eq!(*target, messages[1]);
                assert!(!recipient);
                assert_eq!(claim, first);
                recipient = true;
            }
        }
    }
    assert!(recipient);
    assert_eq!(
        claims,
        BTreeMap::from([
            (
                messages[0].seq,
                vec![(reader.principal, Outcome::ExpiredUndelivered)]
            ),
            (
                messages[1].seq,
                vec![(reader.principal, Outcome::ExpiredUnacknowledged)]
            ),
            (messages[2].seq, vec![]),
        ])
    );
    // Drain the primary copy, then rebuild from the authority journal.
    let empty: KeptReports = open_or_refusal(
        &alice
            .call(&ReportsRead {
                space,
                taken: page.through,
            })
            .await,
    )
    .unwrap();
    assert!(empty.reports.is_empty());
    alice.close().await;
    broker.stop().await;
    let scope = SqlParam::Bytes(rtk_codec::to_vec(&rtk_proto::Scope::Space(space)).unwrap());
    for sql in [
        "DELETE FROM journal_state WHERE kind='authority' AND scope=$1",
        "DELETE FROM journal_progress WHERE kind='authority' AND scope=$1",
    ] {
        env.execute(Db::Primary, sql, std::slice::from_ref(&scope))
            .await;
    }
    let broker = env.start(options()).await;
    let mut alice = Client::connect(broker.addr, &env.ca, &author).await;
    let replay: KeptReports =
        open_or_refusal(&alice.call(&ReportsRead { space, taken: 0 }).await).unwrap();
    assert_eq!(replay.reports.len(), 4);
    assert!(replay.reports.contains(&Report::Receipt(first)));
    alice.close().await;
    broker.stop().await;
}

/// PRD §13.9. A busy actor is no evidence of lost membership and no
/// reason to disclose that a private space has an actor.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stalled_actor_only_delays_members() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (broker, primary, _) = counting::start(&env, Start::default()).await;
    let owner = env.org.identity();
    let member = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &owner).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &member).await;
    let mut other = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let space = create_space(&mut alice).await;
    add_members(&mut alice, space, 0, &[&member]).await;
    let sent = send_text(&mut alice, space, 1, b"waiting").await;
    let burn = burn_of(&owner, space, &sent);
    let (entered, release) = primary.hold_next_authority_append(space);
    let read = |space| rtk_proto::CursorRead {
        space,
        after: sent.annotation.statement.seq,
        max: 0,
    };
    let check = async {
        entered.await.unwrap();
        for target in [space, rtk_types::SpaceId::from_bytes(random16())] {
            assert_eq!(refused(&other.call(&read(target)).await), Outcome::NotFound);
        }
        assert_eq!(
            refused(&bob.call(&read(space)).await),
            Outcome::TargetUnavailable
        );
        release.send(()).unwrap();
    };
    let (reply, ()) = tokio::time::timeout(WAIT, async { tokio::join!(alice.call(&burn), check) })
        .await
        .unwrap();
    open_or_refusal::<AuthorityAck>(&reply).unwrap();
    assert!(bob.call(&read(space)).await.is::<rtk_proto::CursorEnd>());
    other.close().await;
    bob.close().await;
    alice.close().await;
    broker.stop().await;
}

/// PRD §8.3. Test the sequenced control as well as the journaled policy publication.
async fn timed_blob_holds(env: Env) {
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let start = || Start {
        clock: Some(clock.clone()),
        ..Default::default()
    };
    let broker = env.start(start()).await;
    let owner = env.org.identity();
    let other = env.org.identity();
    let mut retained = Vec::new();
    let mut ended = Vec::new();
    for (offset, authorized, publish) in [
        (4999, true, false),
        (4999, true, true),
        (5001, true, false),
        (4999, false, false),
    ] {
        // A fresh subscription queue keeps the previous space's deliveries
        // out of the Welcome and cursor checks in space_with.
        let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
        let mut b = Client::connect(broker.addr, &env.ca, &other).await;
        let (space, _) = space_with(&mut a, &mut [&mut b]).await;
        let until = clock.now().saturating_add(DurationMs::from_secs(5));
        let blob = upload_file(&mut a, space).await;
        let header = common::header(&owner, space, &Spec::text(), b"note");
        let mut send = message_with(header, space, 1, b"note");
        attach(&mut a, &mut send, &[(blob, Some(until))], clock.now()).await;
        let accepted = open_or_refusal::<SendAccepted>(&a.call(&send).await).unwrap();
        let floor = DurationMs::from_secs(60);
        let held_until = accepted
            .annotation
            .statement
            .delivered_at
            .saturating_add(floor);
        clock.advance(DurationMs::from_millis(offset));
        let read = BlobGet {
            space,
            blob,
            index: 0,
        };
        if publish {
            let frame = floor_frame(&owner, space, floor);
            open_or_refusal::<AuthorityAck>(&a.call_frame(frame).await).unwrap();
        } else {
            let spec = Spec {
                kind: rtk_types::Kind::Control,
                op_class: rtk_types::OpClass::Control,
                claim: Some((
                    rtk_proto::StateChange::RaiseRetentionFloor(floor),
                    Generation(0),
                )),
                ..Spec::text()
            };
            if authorized {
                open_or_refusal::<SendAccepted>(
                    &a.call(&message(&owner, space, 1, &spec, b"hold")).await,
                )
                .unwrap();
            } else {
                assert_eq!(
                    refused(&b.call(&message(&other, space, 1, &spec, b"hold")).await),
                    Outcome::PolicyDenied
                );
            }
        }
        clock.advance(DurationMs::from_millis(2));
        assert_eq!(refused(&a.call(&read).await), Outcome::NotFound);
        if authorized && offset < 5000 {
            assert_eq!(
                refused(&a.call(&BlobDelete { space, blob }).await),
                Outcome::BurnConflictsRetentionFloor
            );
            retained.push((read, held_until));
        } else {
            ended.push(read);
        }
        a.close().await;
        b.close().await;
    }
    broker.stop().await;
    let broker = env.start(start()).await;
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let bytes = |read: &BlobGet| {
        env.path("state")
            .join("blobs")
            .join(data_encoding::HEXLOWER.encode(read.space.as_bytes()))
            .join(data_encoding::HEXLOWER.encode(&read.blob))
    };
    // T-BRN-16b. A hold does not reach back to a file that ended before it.
    for read in &ended {
        wait_for_sweep(&bytes(read)).await;
    }
    for (read, end) in retained {
        clock.set(rtk_types::Timestamp::from_millis(end.as_millis() - 1));
        assert_eq!(refused(&a.call(&read).await), Outcome::NotFound);
        assert!(bytes(&read).join("0").exists());
        clock.set(end);
        assert_eq!(refused(&a.call(&read).await), Outcome::NotFound);
    }
    a.close().await;
    broker.stop().await;
}

async fn upload_file(a: &mut Client, space: rtk_types::SpaceId) -> [u8; 32] {
    upload_ciphertext(a, space).await.ciphertext_hash
}

async fn upload_ciphertext(
    a: &mut Client,
    space: rtk_types::SpaceId,
) -> rtk_crypto::SealedAttachment {
    let (chunks, file) =
        rtk_crypto::seal_attachment(&mut rtk_crypto::OsRng, b"timed file").unwrap();
    let blob = file.ciphertext_hash;
    open_or_refusal::<Accepted>(
        &a.call(&BlobPut {
            cards: None,
            space,
            blob,
            index: 0,
            chunk: chunks[0].clone(),
        })
        .await,
    )
    .unwrap();
    open_or_refusal::<Accepted>(
        &a.call(&BlobSeal {
            space,
            blob,
            chunks: 1,
        })
        .await,
    )
    .unwrap();
    file
}

async fn durable_timers(env: Env) {
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let start = || Start {
        clock: Some(clock.clone()),
        ..Default::default()
    };
    let broker = env.start(start()).await;
    let owner = env.org.identity();
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let space = create_space(&mut a).await;
    let first = clock.now().saturating_add(DurationMs::from_secs(5));
    let second = clock.now().saturating_add(DurationMs::from_secs(10));
    let early = upload_file(&mut a, space).await;
    let late = upload_file(&mut a, space).await;
    let header = common::header(&owner, space, &Spec::text(), b"two timers");
    let mut send = message_with(header, space, 0, b"two timers");
    attach(
        &mut a,
        &mut send,
        &[(early, Some(first)), (late, Some(second))],
        clock.now(),
    )
    .await;
    let accepted = open_or_refusal::<SendAccepted>(&a.call(&send).await).unwrap();
    a.close().await;
    broker.stop().await;
    clock.advance(DurationMs::from_secs(6));
    let broker = env.start(start()).await;
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let target = accepted.annotation.statement.message_ref();
    let first_read = read_for(&mut a, target, early).await;
    let second_read = read_for(&mut a, target, late).await;
    assert_eq!(refused(&a.call(&first_read).await), Outcome::NotFound);
    open_or_refusal::<BlobChunk>(&a.call(&second_read).await).unwrap();
    clock.set(second);
    assert_eq!(refused(&a.call(&second_read).await), Outcome::NotFound);
    a.close().await;
    broker.stop().await;
}

async fn kept_uses(env: Env) {
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let start = || Start {
        clock: Some(clock.clone()),
        ..Default::default()
    };
    let broker = env.start(start()).await;
    let owner = env.org.identity();
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let mut b = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let (space, _) = space_with(&mut a, &mut [&mut b]).await;
    let blob = upload_file(&mut a, space).await;
    let short = upload_file(&mut a, space).await;
    let start_at = clock.now();
    let mut first = message(&owner, space, 1, &Spec::text(), b"first");
    attach(&mut a, &mut first, &[(blob, None)], clock.now()).await;
    open_or_refusal::<SendAccepted>(&a.call(&first).await).unwrap();
    let timer = clock.now().saturating_add(DurationMs::from_secs(5));
    let timed = upload_file(&mut a, space).await;
    let header = altered_header(&owner, space, &Spec::text(), b"short", |h| {
        h.retention_class =
            rtk_types::RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_secs(2)))
                .unwrap();
    });
    let mut send = message_with(header, space, 1, b"short");
    attach(
        &mut a,
        &mut send,
        &[(short, None), (timed, Some(timer))],
        clock.now(),
    )
    .await;
    open_or_refusal::<SendAccepted>(&a.call(&send).await).unwrap();
    clock.advance(DurationMs::from_secs(2));
    let mut revival = message(&owner, space, 1, &Spec::text(), b"revival");
    attach(&mut a, &mut revival, &[(short, None)], clock.now()).await;
    assert_eq!(refused(&a.call(&revival).await), Outcome::PolicyDenied);
    for ended in [short, timed] {
        assert_eq!(
            refused(
                &b.call(&BlobGet {
                    space,
                    blob: ended,
                    index: 0
                })
                .await
            ),
            Outcome::NotFound
        );
    }
    send_text(&mut b, space, 1, b"advance").await;
    let later = clock.now();
    clock.set(start_at);
    let mut again = message(&b.id, space, 1, &Spec::text(), b"share");
    attach(&mut b, &mut again, &[(blob, None)], clock.now()).await;
    for _ in 0..2 {
        let accepted = open_or_refusal::<SendAccepted>(&b.call(&again).await).unwrap();
        assert_eq!(accepted.annotation.statement.delivered_at, later);
    }
    let mut outside = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut unauthorized = message(&outside.id, space, 1, &Spec::text(), b"outside");
    unauthorized.file_instruction = again.file_instruction.clone();
    assert_eq!(
        refused(&outside.call(&unauthorized).await),
        Outcome::NotFound
    );
    outside.close().await;
    clock.set(later);
    clock.advance(DurationMs::from_secs(1));
    open_or_refusal::<AuthorityAck>(
        &a.call_frame(floor_with_reader(
            &owner,
            space,
            DurationMs::from_secs(60),
            true,
        ))
        .await,
    )
    .unwrap();
    let current = Spec {
        policy_generation: Generation(2),
        ..Spec::text()
    };
    let mut denied = message(&b.id, space, 1, &current, b"read only");
    attach(&mut b, &mut denied, &[(blob, None)], clock.now()).await;
    assert_eq!(refused(&b.call(&denied).await), Outcome::PolicyDenied);
    b.close().await;
    a.close().await;
    broker.stop().await;

    // Startup sweeps the expired control, but the reshare lives past
    // the first use's raised floor.
    clock.advance(DurationMs::from_secs(58));
    let broker = env.start(start()).await;
    let swept = env
        .path("state")
        .join("blobs")
        .join(data_encoding::HEXLOWER.encode(space.as_bytes()))
        .join(data_encoding::HEXLOWER.encode(&short));
    tokio::time::timeout(WAIT, async {
        while swept.exists() {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let mut after = message(&owner, space, 1, &current, b"after sweep");
    attach(&mut a, &mut after, &[(short, None)], clock.now()).await;
    assert_eq!(refused(&a.call(&after).await), Outcome::PolicyDenied);
    let read = BlobGet {
        space,
        blob,
        index: 0,
    };
    assert_eq!(refused(&a.call(&read).await), Outcome::NotFound);
    assert_eq!(
        refused(&a.call(&BlobDelete { space, blob }).await),
        Outcome::BurnConflictsRetentionFloor
    );
    clock.advance(DurationMs::from_secs(1));
    assert_eq!(refused(&a.call(&read).await), Outcome::NotFound);
    a.close().await;
    broker.stop().await;
}

async fn same_tick(env: Env) {
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let start = || Start {
        clock: Some(clock.clone()),
        ..Default::default()
    };
    let broker = env.start(start()).await;
    let owner = env.org.identity();
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let space = create_space(&mut a).await;
    let mut reads = Vec::new();
    for offset in [0, 9] {
        clock.advance(DurationMs::from_secs(offset));
        let blob = upload_file(&mut a, space).await;
        let mut send = message(&owner, space, 0, &Spec::text(), b"file");
        attach(&mut a, &mut send, &[(blob, None)], clock.now()).await;
        let sent = open_or_refusal::<SendAccepted>(&a.call(&send).await).unwrap();
        reads.push((sent.annotation.statement.message_ref(), blob));
    }
    clock.advance(DurationMs::from_secs(1));
    for (generation, seconds) in [(2, 5), (3, 60)] {
        let mut policy = rtk_broker::SpacePolicy::new_private(owner.principal);
        policy.generation = Generation(generation);
        let class =
            rtk_types::RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_secs(seconds)))
                .unwrap();
        let frame = envelope_frame(&owner, space, policy, class);
        open_or_refusal::<AuthorityAck>(&a.call_frame(frame).await).unwrap();
        let early = read_for(&mut a, reads[0].0, reads[0].1).await;
        let late = read_for(&mut a, reads[1].0, reads[1].1).await;
        assert_eq!(refused(&a.call(&early).await), Outcome::NotFound);
        open_or_refusal::<BlobChunk>(&a.call(&late).await).unwrap();
    }
    a.close().await;
    broker.stop().await;
    let broker = env.start(start()).await;
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let early = read_for(&mut a, reads[0].0, reads[0].1).await;
    let late = read_for(&mut a, reads[1].0, reads[1].1).await;
    assert_eq!(refused(&a.call(&early).await), Outcome::NotFound);
    open_or_refusal::<BlobChunk>(&a.call(&late).await).unwrap();
    a.close().await;
    broker.stop().await;
}

async fn upload_floor(env: Env) {
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let start = || Start {
        clock: Some(clock.clone()),
        ..Default::default()
    };
    let broker = env.start(start()).await;
    let owner = env.org.identity();
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let mut b = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let (space, _) = space_with(&mut a, &mut [&mut b]).await;
    b.close().await;
    let floor = DurationMs::from_secs(60);
    open_or_refusal::<AuthorityAck>(&a.call_frame(floor_frame(&owner, space, floor)).await)
        .unwrap();
    let blob = upload_file(&mut a, space).await;
    let refused_blob = upload_file(&mut a, space).await;
    clock.advance(DurationMs::from_secs(5));
    // Fail after the first file has been considered. Neither the file nor
    // the message may acquire committed state from a refused send.
    let spec = Spec {
        policy_generation: Generation(2),
        ..Spec::text()
    };
    let mut refused_send = message(&owner, space, 1, &spec, b"missing sibling");
    attach(
        &mut a,
        &mut refused_send,
        &[(refused_blob, None), ([0; 32], None)],
        clock.now(),
    )
    .await;
    assert_eq!(refused(&a.call(&refused_send).await), Outcome::PolicyDenied);
    a.close().await;
    broker.stop().await;

    let broker = env.start(start()).await;
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    clock.advance(DurationMs::from_millis(54999));
    let delete = BlobDelete { space, blob };
    assert_eq!(
        refused(&a.call(&delete).await),
        Outcome::BurnConflictsRetentionFloor
    );
    clock.advance(DurationMs::from_millis(1));
    open_or_refusal::<Accepted>(&a.call(&delete).await).unwrap();
    open_or_refusal::<Accepted>(
        &a.call(&BlobDelete {
            space,
            blob: refused_blob,
        })
        .await,
    )
    .unwrap();
    a.close().await;
    broker.stop().await;
}

fn floor_frame(owner: &Identity, space: rtk_types::SpaceId, floor: DurationMs) -> Frame {
    floor_with_reader(owner, space, floor, false)
}

fn floor_with_reader(
    owner: &Identity,
    space: rtk_types::SpaceId,
    floor: DurationMs,
    read_only: bool,
) -> Frame {
    let mut policy = rtk_broker::SpacePolicy::new_private(owner.principal);
    if read_only {
        policy
            .roles
            .get_mut("member")
            .unwrap()
            .retain(|right| right.as_str() == "read");
    }
    policy.generation = Generation(2);
    envelope_frame(
        owner,
        space,
        policy,
        rtk_types::RetentionClass::new(floor, None).unwrap(),
    )
}

async fn independent_deadlines(env: Env) {
    match env.backend {
        Backend::Sqlite => {
            let (broker, primary, _) = counting::start(&env, Start::default()).await;
            stalled_hold(&env, broker, primary).await;
        }
        Backend::Postgres => {
            let (broker, primary, _) = counting::start_pg(&env, Start::default(), 8).await;
            stalled_hold(&env, broker, primary).await;
        }
    }
}

async fn stalled_hold<S>(env: &Env, broker: TestBroker, primary: counting::Counting<S>) {
    let owner = env.org.identity();
    let other = env.org.identity();
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let mut b = Client::connect(broker.addr, &env.ca, &other).await;
    let slow = create_space(&mut a).await;
    let space = create_space(&mut b).await;
    let (entered, release) = primary.hold_next_authority_append(slow);
    let independent = async {
        tokio::time::timeout(WAIT, entered).await.unwrap().unwrap();
        // Sequencing the upload must finish before A's journal resumes. Deletion must observe B's floor only.
        let until = now().saturating_add(DurationMs::from_mins(5));
        let blob = upload_file(&mut b, space).await;
        let header = common::header(&other, space, &Spec::text(), b"note");
        let mut send = message_with(header, space, 0, b"note");
        attach(&mut b, &mut send, &[(blob, Some(until))], now()).await;
        open_or_refusal::<SendAccepted>(&b.call(&send).await).unwrap();
        assert_eq!(
            refused(&b.call(&BlobDelete { space, blob }).await),
            Outcome::PolicyDenied
        );
        assert_eq!(
            refused(
                &b.call(&BlobGet {
                    space,
                    blob,
                    index: 0
                })
                .await
            ),
            Outcome::NotFound
        );
        release.send(()).unwrap();
    };
    let frame = floor_frame(&owner, slow, DurationMs::from_secs(60));
    let (reply, ()) = tokio::time::timeout(WAIT, async {
        tokio::join!(a.call_frame(frame), independent)
    })
    .await
    .expect("another space blocked on the held journal");
    open_or_refusal::<AuthorityAck>(&reply).unwrap();
    a.close().await;
    b.close().await;
    broker.stop().await;
}

async fn replaced_file(env: Env) {
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let broker = env
        .start(Start {
            clock: Some(clock.clone()),
            ..Default::default()
        })
        .await;
    let owner = env.org.identity();
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let space = create_space(&mut a).await;
    let blob = upload_file(&mut a, space).await;
    let get = BlobGet {
        space,
        blob,
        index: 0,
    };
    let file = open_or_refusal::<BlobChunk>(&a.call(&get).await).unwrap();
    let header = altered_header(&owner, space, &Spec::text(), b"short", |h| {
        h.retention_class =
            rtk_types::RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_secs(2)))
                .unwrap();
    });
    let mut send = message_with(header, space, 0, b"short");
    attach(&mut a, &mut send, &[(blob, None)], clock.now()).await;
    open_or_refusal::<SendAccepted>(&a.call(&send).await).unwrap();
    assert_eq!(
        refused(&a.call(&BlobDelete { space, blob }).await),
        Outcome::PolicyDenied
    );
    clock.advance(DurationMs::from_secs(3));
    open_or_refusal::<Accepted>(&a.call(&BlobDelete { space, blob }).await).unwrap();
    assert_eq!(
        refused(
            &a.call(&BlobPut {
                cards: None,
                space,
                blob,
                index: 0,
                chunk: file.chunk
            })
            .await
        ),
        Outcome::PolicyDenied
    );
    assert_eq!(refused(&a.call(&get).await), Outcome::NotFound);
    let replacement = upload_file(&mut a, space).await;
    assert_ne!(replacement, blob);
    open_or_refusal::<BlobChunk>(
        &a.call(&BlobGet {
            blob: replacement,
            ..get
        })
        .await,
    )
    .unwrap();
    a.close().await;
    broker.stop().await;
}

async fn message_limit(env: Env) {
    let broker = env.start(Start::default()).await;
    let owner = env.org.identity();
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let space = create_space(&mut a).await;
    let blob = upload_file(&mut a, space).await;
    let mut send = message(&owner, space, 0, &Spec::text(), b"protected");
    attach(&mut a, &mut send, &[(blob, None)], now()).await;
    let instruction = send.file_instruction.take();
    assert_eq!(refused(&a.call(&send).await), Outcome::HeaderMismatch);
    let mut other = message(&owner, space, 0, &Spec::text(), b"other");
    other.file_instruction = instruction.clone();
    assert_eq!(refused(&a.call(&other).await), Outcome::HeaderMismatch);
    attach(&mut a, &mut other, &[(blob, None)], now()).await;
    other.file_instruction = instruction.clone();
    assert_eq!(refused(&a.call(&other).await), Outcome::HeaderMismatch);
    send.file_instruction = instruction;
    assert!(
        !rtk_codec::to_vec(&send)
            .unwrap()
            .windows(32)
            .any(|w| w == blob)
    );
    let accepted = open_or_refusal::<SendAccepted>(&a.call(&send).await).unwrap();
    assert!(!accepted.deduplicated);
    let too_many: Vec<_> = (0..65)
        .map(|n| rtk_proto::files::FileUse {
            ciphertext_hash: [n; 32],
            end: rtk_proto::files::FileEnd::Message,
        })
        .collect();
    assert!(matches!(
        rtk_proto::files::commitment(
            &rtk_crypto::FileOpening::generate(&mut rtk_crypto::OsRng),
            &too_many
        ),
        Err(rtk_proto::ProtoError::Refused(Outcome::PolicyDenied))
    ));
    a.close().await;
    broker.stop().await;
}

async fn pending_file_hold(env: Env) {
    match env.backend {
        Backend::Sqlite => {
            let (broker, _, journal) = counting::start(&env, Start::default()).await;
            interrupted_hold(&env, broker, journal).await;
        }
        Backend::Postgres => {
            let (broker, _, journal) = counting::start_pg(&env, Start::default(), 8).await;
            interrupted_hold(&env, broker, journal).await;
        }
    }
}

async fn interrupted_hold<S>(env: &Env, broker: TestBroker, journal: counting::Counting<S>) {
    let owner = env.org.identity();
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let space = create_space(&mut a).await;
    let blob = upload_file(&mut a, space).await;
    let mut send = message(&owner, space, 0, &Spec::text(), b"held");
    attach(&mut a, &mut send, &[(blob, None)], now()).await;
    open_or_refusal::<SendAccepted>(&a.call(&send).await).unwrap();
    let scope = rtk_proto::Scope::Space(space);
    let before = env.journal_head(Db::Authority, scope).await;
    journal.interrupt_after_append(scope);
    let response = a
        .call_frame(floor_frame(&owner, space, DurationMs::from_secs(3600)))
        .await;
    assert!(open_or_refusal::<AuthorityAck>(&response).is_err());
    assert_eq!(
        env.journal_head(Db::Authority, scope).await.position,
        before.position + 1
    );
    assert_eq!(
        refused(&a.call(&BlobDelete { space, blob }).await),
        Outcome::BurnConflictsRetentionFloor
    );
    a.close().await;
    broker.stop().await;
}

async fn stored_introductions(env: Env) {
    unbound_sweep(env, DurationMs::from_days(28), DurationMs::from_days(30)).await;
}

async fn unbound_deadline(env: Env) {
    unbound_sweep(env, DurationMs::from_days(14), DurationMs::from_days(16)).await;
}

async fn unbound_sweep(env: Env, timer: DurationMs, floor: DurationMs) {
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let start = || Start {
        clock: Some(clock.clone()),
        ..Default::default()
    };
    let broker = env.start(start()).await;
    let owner = env.org.identity();
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let space = create_space(&mut a).await;
    open_or_refusal::<AuthorityAck>(&a.call_frame(floor_frame(&owner, space, floor)).await)
        .unwrap();
    let introduction = timer == DurationMs::from_days(28);
    let chunk = b"package".to_vec();
    let blob = rtk_crypto::sha256(&chunk);
    let cards = introduction.then_some(rtk_broker::blob::CardPackage {
        devices: [owner.device].into(),
        until: clock.now().saturating_add(timer),
    });
    open_or_refusal::<Accepted>(
        &a.call(&BlobPut {
            space,
            blob,
            index: 0,
            chunk,
            cards,
        })
        .await,
    )
    .unwrap();
    open_or_refusal::<Accepted>(
        &a.call(&BlobSeal {
            space,
            blob,
            chunks: 1,
        })
        .await,
    )
    .unwrap();
    if introduction {
        let mut send = message(
            &owner,
            space,
            0,
            &Spec {
                policy_generation: Generation(2),
                ..Spec::text()
            },
            b"not a message file",
        );
        attach(&mut a, &mut send, &[(blob, None)], clock.now()).await;
        assert_eq!(refused(&a.call(&send).await), Outcome::PolicyDenied);
    }
    a.close().await;
    broker.stop().await;
    clock.advance(DurationMs::from_millis(floor.as_millis() - 1));
    let broker = env.start(start()).await;
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    assert_eq!(
        refused(
            &a.call(&BlobGet {
                space,
                blob,
                index: 0
            })
            .await
        ),
        Outcome::NotFound
    );
    assert!(
        env.path("state")
            .join("blobs")
            .join(data_encoding::HEXLOWER.encode(space.as_bytes()))
            .join(data_encoding::HEXLOWER.encode(&blob))
            .join("0")
            .exists()
    );
    a.close().await;
    broker.stop().await;
    clock.advance(DurationMs::from_millis(1));
    let path = env
        .path("state")
        .join("blobs")
        .join(data_encoding::HEXLOWER.encode(space.as_bytes()))
        .join(data_encoding::HEXLOWER.encode(&blob));
    let broker = env.start(start()).await;
    wait_for_sweep(&path).await;
    broker.stop().await;
}

async fn wait_for_sweep(path: &std::path::Path) {
    tokio::time::timeout(WAIT, async {
        while path.exists() {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn file_repair_restore_preserves_expired_bytes() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let start = || Start {
        clock: Some(clock.clone()),
        ..Default::default()
    };
    let broker = env.start(start()).await;
    let owner = env.org.identity();
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let space = create_space(&mut a).await;
    let until = clock.now().saturating_add(DurationMs::from_secs(5));
    let blob = put_cards(&mut a, space, owner.device, until).await;
    let live = upload_file(&mut a, space).await;
    a.close().await;
    broker.stop().await;
    clock.advance(DurationMs::from_secs(6));
    let path = env
        .path("state")
        .join("blobs")
        .join(data_encoding::HEXLOWER.encode(space.as_bytes()))
        .join(data_encoding::HEXLOWER.encode(&blob));
    let broker = env
        .start(Start {
            restored: true,
            ..start()
        })
        .await;
    assert_eq!(broker.mode, rtk_broker::ServingMode::FailClosed);
    // AT-RST-3. Reading the log goes on. Files stay shut, also to their uploader.
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let gap = Outcome::OutcomeUnknown {
        reason: Some(rtk_types::UnknownReason::EvidenceGap),
    };
    let get = BlobGet {
        space,
        blob: live,
        index: 0,
    };
    assert_eq!(refused(&a.call(&get).await), gap.clone());
    let delete = BlobDelete { space, blob: live };
    assert_eq!(refused(&a.call(&delete).await), gap);
    a.close().await;
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    broker.stop().await;
    assert!(path.join("0").exists());
    let broker = env.start(start()).await;
    wait_for_sweep(&path).await;
    broker.stop().await;
}

#[cfg(unix)]
async fn pipe_writer(path: std::path::PathBuf) -> std::fs::File {
    let pipe = path.clone();
    let mut open = tokio::task::spawn_blocking(move || {
        std::fs::OpenOptions::new().write(true).open(pipe).unwrap()
    });
    match tokio::time::timeout(WAIT, &mut open).await {
        Ok(writer) => writer.unwrap(),
        Err(_) => {
            // The blocked open would keep the runtime from ever ending. A reader frees it.
            drop(std::fs::File::open(&path));
            panic!("the server never read {}", path.display());
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn file_repair_seal_rechecks_the_upload_even_for_the_same_device() {
    use std::io::Write;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let broker = env
        .start(Start {
            clock: Some(std::sync::Arc::new(rtk_env::ManualClock::new(now()))),
            ..Default::default()
        })
        .await;
    let mut a = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let space = create_space(&mut a).await;
    let blob = rtk_crypto::sha256(b"actual");
    let dir = env
        .path("state")
        .join("blobs")
        .join(data_encoding::HEXLOWER.encode(space.as_bytes()))
        .join(data_encoding::HEXLOWER.encode(&blob));
    // Stage a second upload from this device in the same clock tick.
    // Swap it in at the filesystem boundary while the first read is open.
    let replacement = env.path("replacement");
    let put = BlobPut {
        cards: None,
        space,
        blob,
        index: 0,
        chunk: b"other".to_vec(),
    };
    open_or_refusal::<Accepted>(&a.call(&put).await).unwrap();
    let chunk = dir.join("0");
    std::fs::create_dir(&replacement).unwrap();
    for file in std::fs::read_dir(&dir).unwrap() {
        let file = file.unwrap();
        std::fs::copy(file.path(), replacement.join(file.file_name())).unwrap();
    }
    std::fs::write(
        replacement.join("owner"),
        [&a.id.device.as_bytes()[..], &[7; 16]].concat(),
    )
    .unwrap();
    std::fs::remove_file(&chunk).unwrap();
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&chunk)
            .status()
            .unwrap()
            .success()
    );
    let swap = async {
        let mut writer = pipe_writer(chunk).await;
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::rename(replacement, &dir).unwrap();
        writer.write_all(b"actual").unwrap();
    };
    let seal = BlobSeal {
        space,
        blob,
        chunks: 1,
    };
    let (reply, ()) = tokio::join!(a.call(&seal), swap);
    assert_eq!(refused(&reply), Outcome::NotFound);
    assert_eq!(refused(&a.call(&seal).await), Outcome::HeaderMismatch);
    a.close().await;
    broker.stop().await;
}

// A pipe in place of the last chunk makes a long disk read deterministic.
#[cfg(unix)]
#[tokio::test]
async fn file_repair_sending_during_good_and_repeated_bad_seals() {
    use std::io::Write;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let broker = env.start(Start::default()).await;
    let mut a = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut b = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let (space, _) = space_with(&mut a, &mut [&mut b]).await;
    let other = upload_file(&mut b, space).await;
    for valid in [false, true] {
        let blob = rtk_crypto::sha256(if valid { b"actual" } else { b"wrong" });
        open_or_refusal::<Accepted>(
            &a.call(&BlobPut {
                cards: None,
                space,
                blob,
                index: 0,
                chunk: b"actual".to_vec(),
            })
            .await,
        )
        .unwrap();
        let chunk = env
            .path("state")
            .join("blobs")
            .join(data_encoding::HEXLOWER.encode(space.as_bytes()))
            .join(data_encoding::HEXLOWER.encode(&blob))
            .join("0");
        std::fs::remove_file(&chunk).unwrap();
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&chunk)
                .status()
                .unwrap()
                .success()
        );
        for _ in 0..if valid { 1 } else { 2 } {
            let seal = BlobSeal {
                space,
                blob,
                chunks: 1,
            };
            let during = async {
                let path = chunk.clone();
                let mut writer = pipe_writer(path).await;
                let mut send = message(&b.id, space, 1, &Spec::text(), b"concurrent");
                attach(&mut b, &mut send, &[(other, None)], now()).await;
                open_or_refusal::<SendAccepted>(&b.call(&send).await).unwrap();
                writer.write_all(b"actual").unwrap();
            };
            let (reply, ()) = tokio::join!(a.call(&seal), during);
            if valid {
                open_or_refusal::<Accepted>(&reply).unwrap();
            } else {
                assert_eq!(refused(&reply), Outcome::HeaderMismatch);
            }
        }
    }
    a.close().await;
    b.close().await;
    broker.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn file_repair_live_sweep_does_not_block_upload() {
    use std::io::Write;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let owner = env.org.identity();
    let broker = env.start(Start::default()).await;
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let space = create_space(&mut a).await;
    let blob = upload_file(&mut a, space).await;
    a.close().await;
    broker.stop().await;
    let path = env
        .path("state")
        .join("blobs")
        .join(data_encoding::HEXLOWER.encode(space.as_bytes()))
        .join(data_encoding::HEXLOWER.encode(&blob))
        .join("until");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .unwrap()
            .success()
    );
    let broker = env.start(Start::default()).await;
    let mut writer = pipe_writer(path).await;
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let sent = tokio::time::timeout(WAIT, upload_file(&mut a, space)).await;
    writer.write_all(&u64::MAX.to_be_bytes()).unwrap();
    drop(writer);
    sent.unwrap();
    a.close().await;
    broker.stop().await;
}

// §19. A draft surviving only in part can have been used since the backup.
async fn damaged_draft(env: Env) {
    let broker = env.start(Start::default()).await;
    let owner = env.org.identity();
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let space = create_space(&mut a).await;
    let floor = DurationMs::from_days(7);
    open_or_refusal::<AuthorityAck>(&a.call_frame(floor_frame(&owner, space, floor)).await)
        .unwrap();
    let damaged = upload_file(&mut a, space).await;
    let intact = upload_file(&mut a, space).await;
    a.close().await;
    broker.stop().await;
    let backup = older_primary(&env).await;
    let chunk = env
        .path("state")
        .join("blobs")
        .join(data_encoding::HEXLOWER.encode(space.as_bytes()))
        .join(data_encoding::HEXLOWER.encode(&damaged))
        .join("0");
    std::fs::write(&chunk, b"truncated").unwrap();
    let broker = counting::restore_files(&env, &backup, space, Start::default())
        .await
        .unwrap();
    assert_eq!(broker.report.files.missing, 1);
    assert_eq!(broker.report.files.withheld, 2);
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    for blob in [damaged, intact] {
        assert_eq!(
            refused(
                &a.call(&BlobGet {
                    space,
                    blob,
                    index: 0
                })
                .await
            ),
            Outcome::NotFound
        );
    }
    assert_eq!(std::fs::read(chunk).unwrap(), b"truncated");
    a.close().await;
    broker.stop().await;
}

async fn restored_upload(env: Env) {
    restore_gap(env, false, false).await;
}

async fn lost_second_use(env: Env) {
    restore_gap(env, true, false).await;
}

// §19. A restore that did not finish keeps its starting point for a retry. A server that then runs
// normally ends that attempt, and the next restore counts from its own start.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restore_after_normal_service_counts_from_its_own_start() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let start = || Start {
        clock: Some(clock.clone()),
        ..Default::default()
    };
    let owner = env.org.identity();
    let broker = env.start(start()).await;
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let space = create_space(&mut a).await;
    upload_file(&mut a, space).await;
    let floor = DurationMs::from_days(7);
    open_or_refusal::<AuthorityAck>(&a.call_frame(floor_frame(&owner, space, floor)).await)
        .unwrap();
    a.close().await;
    broker.stop().await;
    let backup = older_primary(&env).await;
    let root = env.path("state").join("blobs");
    let aside = env.path("aside");
    std::fs::rename(&root, &aside).unwrap();
    std::fs::write(&root, []).unwrap();
    let interrupted = counting::restore_files(&env, &backup, space, start()).await;
    assert!(interrupted.is_err());
    std::fs::remove_file(&root).unwrap();
    std::fs::rename(&aside, &root).unwrap();
    let broker = env.start_with(&backup, env.seed, start(), None).await;
    broker.stop().await;
    clock.advance(DurationMs::from_days(3));
    let broker = counting::restore_files(&env, &backup, space, start())
        .await
        .unwrap();
    assert_eq!(
        broker.report.files.deferred_until,
        Some(clock.now().saturating_add(floor))
    );
    broker.stop().await;
}

// AT-RST-12/13. A surviving upload directory is not evidence of a use.
// The same verified journal replays a burn and both sides of a policy peak.
async fn held_restore(env: Env) {
    restore_gap(env, false, true).await;
}
async fn restore_gap(env: Env, shown: bool, hold: bool) {
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let start = || Start {
        clock: Some(clock.clone()),
        ..Default::default()
    };
    let broker = env.start(start()).await;
    let owner = env.org.identity();
    let reader = env.org.identity();
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let mut b = Client::connect(broker.addr, &env.ca, &reader).await;
    let (space, _) = space_with(&mut a, &mut [&mut b]).await;
    let blob = upload_file(&mut a, space).await;
    let path = env
        .path("state")
        .join("blobs")
        .join(data_encoding::HEXLOWER.encode(space.as_bytes()))
        .join(data_encoding::HEXLOWER.encode(&blob));
    let first = if shown {
        let mut send = message(&owner, space, 1, &Spec::text(), b"shown");
        attach(&mut a, &mut send, &[(blob, None)], clock.now()).await;
        Some(open_or_refusal::<SendAccepted>(&a.call(&send).await).unwrap())
    } else {
        None
    };
    a.close().await;
    b.close().await;
    broker.stop().await;
    let backup = older_primary(&env).await;
    let head = sender_head(space, &owner);
    let broker = env.start(start()).await;
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let floor = DurationMs::from_days(7);
    let mut policy = rtk_broker::SpacePolicy::new_private(owner.principal);
    policy.generation = Generation(3);
    let peak = [
        floor_frame(&owner, space, floor),
        envelope_frame(&owner, space, policy, Default::default()),
    ];
    // A message that nothing in the journal explains comes last. One before a later decision would
    // close the space for good (`event_burns.rs`).
    let mut spec = Spec::text();
    if shown {
        for change in peak.clone() {
            open_or_refusal::<AuthorityAck>(&a.call_frame(change).await).unwrap();
        }
        spec.policy_generation = Generation(3);
    }
    let mut send = message(&owner, space, 1, &spec, b"missing");
    attach(&mut a, &mut send, &[(blob, None)], clock.now()).await;
    let lost = open_or_refusal::<SendAccepted>(&a.call(&send).await).unwrap();
    if !shown {
        open_or_refusal::<AuthorityAck>(&a.call(&burn_of(&owner, space, &lost)).await).unwrap();
        for change in peak {
            open_or_refusal::<AuthorityAck>(&a.call_frame(change).await).unwrap();
        }
    }
    a.close().await;
    broker.stop().await;
    clock.advance(DurationMs::from_days(3));
    let fence = clock.now();
    if !shown {
        clock.advance(DurationMs::from_days(1));
    }
    let restore = Start {
        file_fence: (!shown).then_some(fence),
        ..start()
    };
    let retry = env.path("retry-directory");
    if !shown && !hold {
        // Force an I/O failure after replay and retry on the same primary.
        let root = env.path("state").join("blobs");
        std::fs::rename(&root, &retry).unwrap();
        std::fs::write(&root, []).unwrap();
        let interrupted = counting::restore_files(&env, &backup, space, restore).await;
        std::fs::remove_file(&root).unwrap();
        std::fs::rename(&retry, &root).unwrap();
        assert!(interrupted.is_err());
        std::fs::rename(&path, &retry).unwrap();
    }
    let broker = counting::restore_files(
        &env,
        &backup,
        space,
        Start {
            file_fence: hold.then_some(fence),
            ..start()
        },
    )
    .await
    .unwrap();
    if !shown && !hold {
        assert_eq!(broker.report.files.missing, 1);
        std::fs::rename(&retry, &path).unwrap();
    }
    assert_eq!(
        broker.mode,
        rtk_broker::ServingMode::Serving,
        "{:?}",
        broker.report.failures
    );
    assert_eq!(broker.report.files.withheld, u64::from(!shown));
    assert_eq!(
        broker.report.files.deferred_until,
        Some(fence.saturating_add(floor))
    );
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let mut b = Client::connect(broker.addr, &env.ca, &reader).await;
    for client in [&mut a, &mut b] {
        let get = read_for(client, lost.annotation.statement.message_ref(), blob).await;
        assert_eq!(refused(&client.call(&get).await), Outcome::NotFound);
        assert_eq!(
            refused(
                &client
                    .call(&BlobGet {
                        space,
                        blob,
                        index: 0
                    })
                    .await
            ),
            Outcome::NotFound
        );
    }
    if let Some(first) = first {
        let get = read_for(&mut b, first.annotation.statement.message_ref(), blob).await;
        open_or_refusal::<BlobChunk>(&b.call(&get).await).unwrap();
        open_or_refusal::<AuthorityAck>(&a.call(&burn_of(&owner, space, &first)).await).unwrap();
        assert_eq!(refused(&b.call(&get).await), Outcome::NotFound);
    }
    let spec = Spec {
        policy_generation: Generation(3),
        ..Spec::text()
    };
    // The replayed deletion of the lost message may restore its sender's chain. Without a
    // deletion, or where it does not, the sender goes on from the backup.
    let mut refusal = Outcome::HeaderMismatch;
    for rewind in [shown, true] {
        if refusal == Outcome::HeaderMismatch {
            if rewind {
                rewind_sender(space, &owner, head);
            }
            let mut reuse = message(&owner, space, 1, &spec, b"reuse");
            attach(&mut a, &mut reuse, &[(blob, None)], clock.now()).await;
            refusal = refused(&a.call(&reuse).await);
        }
    }
    assert_eq!(refusal, Outcome::PolicyDenied);
    assert_eq!(
        refused(&a.call(&BlobDelete { space, blob }).await),
        Outcome::BurnConflictsRetentionFloor
    );
    let cards = rtk_broker::blob::CardPackage {
        devices: [owner.device].into(),
        until: clock.now().saturating_add(floor),
    };
    let relabel = BlobPut {
        space,
        blob,
        index: 0,
        chunk: b"cards".to_vec(),
        cards: Some(cards),
    };
    assert_eq!(refused(&a.call(&relabel).await), Outcome::PolicyDenied);
    let fresh = upload_file(&mut a, space).await;
    assert_ne!(blob, fresh);
    if hold {
        let mut policy = rtk_broker::SpacePolicy::new_private(owner.principal);
        policy.generation = Generation(4);
        let class = rtk_types::RetentionClass::new(DurationMs::from_days(9), None).unwrap();
        open_or_refusal::<AuthorityAck>(
            &a.call_frame(envelope_frame(&owner, space, policy, class))
                .await,
        )
        .unwrap();
    }
    a.close().await;
    b.close().await;
    broker.stop().await;
    clock.set(
        fence
            .saturating_add(floor)
            .checked_sub(DurationMs::from_millis(1))
            .unwrap(),
    );
    let broker = env.start_with(&backup, env.seed, start(), None).await;
    assert!(path.join("0").exists());
    broker.stop().await;
    clock.advance(DurationMs::from_millis(1));
    if hold {
        let broker = env.start_with(&backup, env.seed, start(), None).await;
        let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
        assert_eq!(
            refused(&a.call(&BlobDelete { space, blob }).await),
            Outcome::BurnConflictsRetentionFloor
        );
        assert!(path.join("0").exists());
        a.close().await;
        broker.stop().await;
        clock.advance(DurationMs::from_days(2));
    }
    let broker = env.start_with(&backup, env.seed, start(), None).await;
    wait_for_sweep(&path).await;
    broker.stop().await;
}

// §19: the local actor on the file server has no in-process repair
// marker for an append left behind by the space's sequencer.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn file_repair_shared_journal_fences_delete_and_sweep() {
    use std::io::Write;
    let Some(env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let pg = env.pg.as_ref().unwrap();
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let start = || Start {
        clock: Some(clock.clone()),
        lease_pool: Some((pg.pool(&pg.leases, 4), DurationMs::from_secs(60))),
        ..Default::default()
    };
    let (primary, _, journal) = counting::start_pg(&env, start(), 16).await;
    let owner = env.org.identity();
    let uploader = env.org.identity();
    let mut a = Client::connect(primary.addr, &env.ca, &owner).await;
    let mut member = Client::connect(primary.addr, &env.ca, &uploader).await;
    let (space, _) = space_with(&mut a, &mut [&mut member]).await;
    member.close().await;
    let mut stores = Stores::main(&env);
    stores.state = "file-server".into();
    let second = || env.start_with(&stores, [43; 32], start(), None);
    let files = second().await;
    let mut b = Client::connect(files.addr, &env.ca, &uploader).await;
    let draft = upload_file(&mut b, space).await;
    let timer = clock.now().saturating_add(DurationMs::from_secs(5));
    let timed = put_cards(&mut b, space, uploader.device, timer).await;
    b.close().await;
    files.stop().await;

    let path = |hash: [u8; 32]| {
        env.path(&stores.state)
            .join("blobs")
            .join(data_encoding::HEXLOWER.encode(space.as_bytes()))
            .join(data_encoding::HEXLOWER.encode(&hash))
    };
    // Stall the file server's first sweep on a timer read. Only the
    // sequencer sees the hold arrive, just before that timer expires.
    let until = path(timed).join("until");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&until)
            .status()
            .unwrap()
            .success()
    );
    clock.set(timer);
    let files = second().await;
    let mut writer = pipe_writer(until.clone()).await;
    let mut b = Client::connect(files.addr, &env.ca, &uploader).await;
    let get = |blob| BlobGet {
        space,
        blob,
        index: 0,
    };
    open_or_refusal::<BlobChunk>(&b.call(&get(draft)).await).unwrap();
    clock.set(rtk_types::Timestamp::from_millis(timer.as_millis() - 1));
    let scope = rtk_proto::Scope::Space(space);
    let before = env.journal_head(Db::Authority, scope).await;
    journal.interrupt_after_append(scope);
    let reply = a
        .call_frame(floor_frame(&owner, space, DurationMs::from_hours(1)))
        .await;
    assert!(open_or_refusal::<AuthorityAck>(&reply).is_err());
    assert_eq!(
        env.journal_head(Db::Authority, scope).await.position,
        before.position + 1
    );
    clock.set(timer);
    let delete = BlobDelete { space, blob: draft };
    let answer = b.call(&delete).await;
    std::fs::remove_file(&until).unwrap();
    let bytes = timer.as_millis().to_be_bytes();
    std::fs::write(until, bytes).unwrap();
    writer.write_all(&bytes).unwrap();
    drop(writer);
    assert_eq!(refused(&answer), Outcome::JournalUnavailable);
    b.close().await;
    files.stop().await;
    for hash in [timed, draft] {
        assert!(path(hash).join("0").exists());
    }
    a.close().await;
    primary.stop().await;
    clock.advance(DurationMs::from_secs(61));
    let files = second().await;
    let mut b = Client::connect(files.addr, &env.ca, &uploader).await;
    assert_eq!(
        refused(&b.call(&delete).await),
        Outcome::BurnConflictsRetentionFloor
    );
    // The hold keeps the bytes and gives nobody access to cards that ended (§7.9).
    assert_eq!(
        open_or_refusal::<BlobChunk>(&b.call(&get(timed)).await).unwrap_err(),
        Outcome::NotFound
    );
    assert!(path(timed).join("0").exists());
    b.close().await;
    clock.advance(DurationMs::from_hours(1));
    let mut b = Client::connect(files.addr, &env.ca, &uploader).await;
    open_or_refusal::<Accepted>(&b.call(&delete).await).unwrap();
    b.close().await;
    files.stop().await;
}

// AT-SEQ-10. Two servers, each with its own identity, share the database and the file volume.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_servers_decide_once_whether_a_file_is_used_or_removed() {
    let Some(env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let pg = env.pg.as_ref().unwrap();
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let start = || Start {
        clock: Some(clock.clone()),
        lease_pool: Some((pg.pool(&pg.leases, 4), DurationMs::from_secs(60))),
        ..Default::default()
    };
    let first = env.start(start()).await;
    let volume = env.path("state").join("blobs");
    std::fs::create_dir_all(&volume).unwrap();
    let mut stores = Stores::main(&env);
    stores.state = "second".into();
    let apart = env.path(&stores.state);
    broker_directory(&apart);
    std::os::unix::fs::symlink(&volume, apart.join("blobs")).unwrap();
    let second = env.start_with(&stores, [43; 32], start(), None).await;

    let owner = env.org.identity();
    let mut a = Client::connect(first.addr, &env.ca, &owner).await;
    let mut m = Client::connect(first.addr, &env.ca, &env.org.identity()).await;
    let (space, _) = space_with(&mut a, &mut [&mut m]).await;
    let path = |hash: [u8; 32]| {
        volume
            .join(data_encoding::HEXLOWER.encode(space.as_bytes()))
            .join(data_encoding::HEXLOWER.encode(&hash))
    };
    let member = m.id.clone();
    a.close().await;
    // The member's first use of a draft meets its removal by the owner at the other server.
    let mut a = Client::connect(second.addr, &env.ca, &owner).await;
    for round in 0..8u8 {
        let blob = upload_file(&mut m, space).await;
        let mut send = message(&m.id, space, 1, &Spec::text(), &[round; 8]);
        attach(&mut m, &mut send, &[(blob, None)], clock.now()).await;
        let delete = BlobDelete { space, blob };
        let (sent, removed) = tokio::join!(m.call(&send), a.call(&delete));
        match open_or_refusal::<SendAccepted>(&sent) {
            Ok(sent) => {
                open_or_refusal::<Accepted>(&removed).unwrap_err();
                let read = read_for(&mut m, sent.annotation.statement.message_ref(), blob).await;
                open_or_refusal::<BlobChunk>(&m.call(&read).await).unwrap();
            }
            Err(outcome) => {
                assert_eq!(outcome, Outcome::PolicyDenied);
                open_or_refusal::<Accepted>(&removed).unwrap();
                assert!(!path(blob).exists());
            }
        }
    }
    a.close().await;

    // Only the sequencing server reads who uses a file. The other one grants nothing, before the
    // burn of the last message or after it.
    let blob = upload_file(&mut m, space).await;
    let mut uses = Vec::new();
    for text in [b"first use", b"other use"] {
        let mut send = message(&m.id, space, 1, &Spec::text(), text);
        attach(&mut m, &mut send, &[(blob, None)], clock.now()).await;
        uses.push(open_or_refusal::<SendAccepted>(&m.call(&send).await).unwrap());
    }
    let draft = BlobGet {
        space,
        blob,
        index: 0,
    };
    let mut a = Client::connect(second.addr, &env.ca, &owner).await;
    assert_eq!(refused(&a.call(&draft).await), Outcome::NotFound);
    a.close().await;
    let mut a = Client::connect(first.addr, &env.ca, &owner).await;
    let mut reads = Vec::new();
    for sent in &uses {
        let read = read_for(&mut m, sent.annotation.statement.message_ref(), blob).await;
        open_or_refusal::<BlobChunk>(&m.call(&read).await).unwrap();
        reads.push(read);
    }
    let kept = path(blob).join("0");
    let bytes = std::fs::read(&kept).unwrap();
    open_or_refusal::<AuthorityAck>(&a.call(&burn_of(&owner, space, &uses[0])).await).unwrap();
    assert_eq!(refused(&m.call(&reads[0]).await), Outcome::NotFound);
    open_or_refusal::<BlobChunk>(&m.call(&reads[1]).await).unwrap();
    open_or_refusal::<AuthorityAck>(&a.call(&burn_of(&owner, space, &uses[1])).await).unwrap();
    assert_eq!(refused(&m.call(&reads[1]).await), Outcome::NotFound);
    let mut late = message(&m.id, space, 1, &Spec::text(), b"after the burn");
    attach(&mut m, &mut late, &[(blob, None)], clock.now()).await;
    assert_eq!(refused(&m.call(&late).await), Outcome::PolicyDenied);
    open_or_refusal::<Accepted>(&m.call(&BlobDelete { space, blob }).await).unwrap();

    // A server that died after the decision left the directory. The next one finishes that
    // removal and touches nothing uploaded since.
    std::fs::create_dir(path(blob)).unwrap();
    std::fs::write(&kept, bytes).unwrap();
    let fresh = upload_file(&mut m, space).await;
    m.close().await;
    a.close().await;
    first.stop().await;
    let first = env.start(start()).await;
    wait_for_sweep(&path(blob)).await;
    let mut m = Client::connect(first.addr, &env.ca, &member).await;
    let get = BlobGet {
        blob: fresh,
        ..draft
    };
    open_or_refusal::<BlobChunk>(&m.call(&get).await).unwrap();
    m.close().await;
    second.stop().await;
    first.stop().await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn file_repair_sweep_passes_a_busy_postgres_fence() {
    use std::io::Write;
    let Some(env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let start = || Start {
        clock: Some(clock.clone()),
        ..Default::default()
    };
    let broker = env.start(start()).await;
    let owner = env.org.identity();
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let timer = clock.now().saturating_add(DurationMs::from_secs(5));
    let root = env.path("state").join("blobs");
    let mut paths = Vec::new();
    for _ in 0..2 {
        let space = create_space(&mut a).await;
        let blob = put_cards(&mut a, space, owner.device, timer).await;
        paths.push((
            space,
            root.join(data_encoding::HEXLOWER.encode(space.as_bytes()))
                .join(data_encoding::HEXLOWER.encode(&blob)),
        ));
    }
    a.close().await;
    broker.stop().await;
    let first = std::fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| !path.ends_with("keys"))
        .unwrap();
    if !paths[0].1.starts_with(&first) {
        paths.swap(0, 1);
    }
    // Let startup finish before the independent transaction locks the
    // first row, while the sweep waits for that file's timer.
    let until = paths[0].1.join("until");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&until)
            .status()
            .unwrap()
            .success()
    );
    clock.set(timer);
    let broker = env.start(start()).await;
    let mut writer = pipe_writer(until.clone()).await;
    let pg = env.pg.as_ref().unwrap();
    let db = pg.cluster.connect(&pg.primary).await;
    db.batch_execute("BEGIN").await.unwrap();
    tokio::time::timeout(
        WAIT,
        db.query_one(
            "SELECT generation FROM sequencer WHERE space_id=$1 FOR UPDATE",
            &[&paths[0].0.as_bytes().as_slice()],
        ),
    )
    .await
    .expect("the sweep reads the volume without holding the space's row")
    .unwrap();
    let bytes = timer.as_millis().to_be_bytes();
    std::fs::remove_file(&until).unwrap();
    std::fs::write(until, bytes).unwrap();
    writer.write_all(&bytes).unwrap();
    drop(writer);
    wait_for_sweep(&paths[1].1).await;
    assert!(paths[0].1.join("0").exists());
    db.batch_execute("ROLLBACK").await.unwrap();
    broker.stop().await;
    let broker = env.start(start()).await;
    wait_for_sweep(&paths[0].1).await;
    broker.stop().await;
}

async fn key_publication(env: Env) {
    use rtk_broker::sequencer_key::KeyRequest;
    use rtk_proto::files::SequencerKey;
    let broker = env.start(Start::default()).await;
    let owner = env.org.identity();
    let cap = rtk_types::capabilities::FILE_USE.parse().unwrap();
    let mut client = Client::connect_offering(broker.addr, &env.ca, &owner, &[cap]).await;
    let space = create_space(&mut client).await;
    let request = KeyRequest { space };
    let mut previous = None;
    for _ in 0..2 {
        let response = open_or_refusal::<Accepted>(&client.call(&request).await).unwrap();
        let signed: Signed<SequencerKey> = rtk_codec::from_slice(&response.data.unwrap()).unwrap();
        let key = signed.verify(&broker.key).unwrap();
        assert_eq!(key.space, space);
        assert_eq!(key.broker, broker.id);
        assert!(key.starts <= now() && now() < key.expires);
        assert_eq!(
            key.retirement(),
            key.expires.saturating_add(DurationMs::from_days(7))
        );
        if let Some(old) = previous {
            assert_eq!(old, *key);
        }
        previous = Some(*key);
    }

    // T-CN-5a. A session without protected file use gets no key, and its file is refused openly.
    let blob = upload_file(&mut client, space).await;
    let mut send = message(&owner, space, 0, &Spec::text(), b"needs protection");
    attach(&mut client, &mut send, &[(blob, None)], now()).await;
    client.close().await;
    let mut plain = Client::connect_offering(broker.addr, &env.ca, &owner, &[]).await;
    assert_eq!(
        refused(&plain.call(&request).await),
        Outcome::CapabilityAbsent
    );
    assert_eq!(refused(&plain.call(&send).await), Outcome::CapabilityAbsent);
    plain.close().await;
    let mut client = Client::connect(broker.addr, &env.ca, &owner).await;
    open_or_refusal::<SendAccepted>(&client.call(&send).await).unwrap();
    client.close().await;
    broker.stop().await;
}

// T-7.9-01a. A removed device still fetches what was said before its removal, and nothing later.
async fn removed_reader(env: Env) {
    let broker = env.start(Start::default()).await;
    let (owner, member) = (env.org.identity(), env.org.identity());
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let mut b = Client::connect(broker.addr, &env.ca, &member).await;
    let (space, added) = space_with(&mut a, &mut [&mut b]).await;
    b.close().await;
    let mut files = Vec::new();
    for epoch in [1, 2] {
        let blob = upload_file(&mut a, space).await;
        let mut send = message(&owner, space, epoch, &Spec::text(), b"a file");
        attach(&mut a, &mut send, &[(blob, None)], now()).await;
        let sent = open_or_refusal::<SendAccepted>(&a.call(&send).await).unwrap();
        files.push((sent.annotation.statement.message_ref(), blob));
        if epoch == 1 {
            let removal = commit(&owner, space, 1, Generation(1), &[], &[member.device]);
            open_or_refusal::<SendAccepted>(&a.call(&removal).await).unwrap();
        }
    }
    let mut b = Client::connect(broker.addr, &env.ca, &member).await;
    let read = rtk_proto::CursorRead {
        space,
        after: Seq(added),
        max: 16,
    };
    let read = b.frame(&read);
    let corr = b.send_frames(vec![read]).await[0];
    let mut fetched = std::collections::BTreeSet::new();
    loop {
        let frame = b.response(corr).await.unwrap();
        match Item::from_frame(&frame) {
            Some(item) => fetched.insert(item.seq()),
            None => break,
        };
    }
    let request = rtk_broker::sequencer_key::KeyRequest { space };
    let reply: Accepted = open_or_refusal(&a.call(&request).await).unwrap();
    let key: Signed<rtk_proto::files::SequencerKey> =
        rtk_codec::from_slice(&reply.data.unwrap()).unwrap();
    let mut answers = Vec::new();
    for (message, blob) in files {
        let read = read_for(&mut a, message, blob).await;
        open_or_refusal::<BlobChunk>(&a.call(&read).await).unwrap();
        let get = BlobGet {
            space,
            blob,
            index: 0,
        };
        let key = key.statement;
        let read =
            rtk_broker::sequencer_key::FileRead::seal(key, member.device, message, get).unwrap();
        let answer = b.call(&read).await;
        let served = answer.open::<BlobChunk>().is_ok();
        assert_eq!(served, fetched.contains(&message.seq.0));
        if !served {
            assert_eq!(refused(&answer), Outcome::NotFound);
        }
        answers.push(served);
    }
    assert_eq!(answers, [true, false]);
    a.close().await;
    b.close().await;
    broker.stop().await;
}

// T-BRN-16. The message ends inside its floor, while every device is away.
async fn hidden_file(env: Env) {
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let start = || Start {
        clock: Some(clock.clone()),
        ..Default::default()
    };
    let broker = env.start(start()).await;
    let owner = env.org.identity();
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let space = create_space(&mut a).await;
    let blob = upload_file(&mut a, space).await;
    let begun = clock.now();
    let at = begun.saturating_add(DurationMs::from_secs(5));
    let floor = DurationMs::from_mins(1);
    let header = altered_header(&owner, space, &Spec::text(), b"hidden", |h| {
        h.retention_class = rtk_types::RetentionClass::new(floor, None).unwrap();
        h.burn_class.hide_until_floor = true;
        h.burn_class.triggers = rtk_types::BurnClass::new([rtk_types::BurnTrigger::AtTime { at }]);
    });
    let mut send = message_with(header, space, 0, b"hidden");
    attach(&mut a, &mut send, &[(blob, None)], clock.now()).await;
    let sent = open_or_refusal::<SendAccepted>(&a.call(&send).await).unwrap();
    let read = read_for(&mut a, sent.annotation.statement.message_ref(), blob).await;
    open_or_refusal::<BlobChunk>(&a.call(&read).await).unwrap();
    clock.set(at);
    assert_eq!(refused(&a.call(&read).await), Outcome::NotFound);
    a.close().await;
    broker.stop().await;
    let path = env
        .path("state")
        .join("blobs")
        .join(data_encoding::HEXLOWER.encode(space.as_bytes()))
        .join(data_encoding::HEXLOWER.encode(&blob));
    let due = begun.saturating_add(floor);
    clock.set(due.checked_sub(DurationMs::from_millis(1)).unwrap());
    let broker = env.start(start()).await;
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    assert_eq!(refused(&a.call(&read).await), Outcome::NotFound);
    let delete = BlobDelete { space, blob };
    assert_eq!(
        refused(&a.call(&delete).await),
        Outcome::BurnConflictsRetentionFloor
    );
    assert!(path.join("0").exists());
    a.close().await;
    broker.stop().await;
    clock.set(due);
    let broker = env.start(start()).await;
    wait_for_sweep(&path).await;
    broker.stop().await;
}

async fn shared_burn(env: Env) {
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let start = || Start {
        clock: Some(clock.clone()),
        ..Default::default()
    };
    let broker = env.start(start()).await;
    let owner = env.org.identity();
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let space = create_space(&mut a).await;
    let file = upload_ciphertext(&mut a, space).await;
    let blob = file.ciphertext_hash;
    let mut sent = Vec::new();
    for secs in [30, 60] {
        let mut send = message(&owner, space, 0, &Spec::text(), b"shared file");
        let until = clock.now().saturating_add(DurationMs::from_secs(secs));
        attach(&mut a, &mut send, &[(blob, Some(until))], clock.now()).await;
        let accepted = open_or_refusal::<SendAccepted>(&a.call(&send).await).unwrap();
        assert!(!accepted.deduplicated);
        sent.push(accepted);
    }
    let first = read_for(&mut a, sent[0].annotation.statement.message_ref(), blob).await;
    let second = read_for(&mut a, sent[1].annotation.statement.message_ref(), blob).await;
    let before = open_or_refusal::<BlobChunk>(&a.call(&first).await).unwrap();
    let text = message(&owner, space, 0, &Spec::text(), b"no file");
    let text: SendAccepted = open_or_refusal(&a.call(&text).await).unwrap();
    for burned in [&sent[0], &text] {
        open_or_refusal::<AuthorityAck>(&a.call(&burn_of(&owner, space, burned)).await).unwrap();
    }
    // T-BRN-16. The server claims to have deleted a message, never bytes that it still has.
    use rtk_broker::wire::{KeptReports, Report, ReportsRead};
    let page: KeptReports =
        open_or_refusal(&a.call(&ReportsRead { space, taken: 0 }).await).unwrap();
    let claims: Vec<_> = page
        .reports
        .iter()
        .map(|report| match report {
            Report::Receipt(claim) => {
                let claim = claim.verify(&broker.key).unwrap();
                (claim.kind(), claim.files_remain())
            }
            _ => panic!("expected the server's receipts"),
        })
        .collect();
    let burned = rtk_proto::ReceiptKind::Burned;
    assert_eq!(claims, [(burned, true), (burned, false)]);
    assert_eq!(refused(&a.call(&first).await), Outcome::NotFound);
    assert_eq!(
        open_or_refusal::<BlobChunk>(&a.call(&second).await).unwrap(),
        before
    );
    assert_eq!(
        rtk_crypto::open_attachment(&file.key, blob, &[before.chunk]).unwrap(),
        b"timed file"
    );
    clock.advance(DurationMs::from_secs(60));
    assert_eq!(refused(&a.call(&second).await), Outcome::NotFound);
    a.close().await;
    broker.stop().await;
    let restarted = env.start(start()).await;
    let path = env
        .path("state")
        .join("blobs")
        .join(data_encoding::HEXLOWER.encode(space.as_bytes()))
        .join(data_encoding::HEXLOWER.encode(&blob));
    wait_for_sweep(&path).await;
    restarted.stop().await;
}

async fn transfer_files(env: Env) {
    transfer_case(env, Carried::Whole).await;
}
async fn lost_authority(env: Env) {
    transfer_case(env, Carried::Nothing).await;
}
async fn stale_transfer(env: Env) {
    transfer_case(env, Carried::TooLate).await;
}

/// What the predecessor's sealed state still gives its successor.
#[derive(Clone, Copy, PartialEq)]
enum Carried {
    Whole,
    /// The predecessor is gone.
    Nothing,
    /// The key it was sealed to has retired.
    TooLate,
}

async fn transfer_case(env: Env, carried: Carried) {
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let options = Start {
        clock: Some(clock.clone()),
        ..Default::default()
    };
    match env.backend {
        Backend::Sqlite => {
            let (broker, p, j) = counting::start(&env, options).await;
            transfer(&env, broker, (p, j), &clock, carried).await;
        }
        Backend::Postgres => {
            let (broker, p, j) = counting::start_pg(&env, options, 8).await;
            transfer(&env, broker, (p, j), &clock, carried).await;
        }
    }
}

async fn transfer<P, J>(
    env: &Env,
    broker: TestBroker,
    (primary, authority): (P, J),
    clock: &std::sync::Arc<rtk_env::ManualClock>,
    carried: Carried,
) where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier,
    J: rtk_store::JournalStore,
{
    use rtk_broker::{
        BrokerKeys,
        blob::succession::{Appointment, FileServer},
    };
    use rtk_store::{SequencedTxn, SequencerLease};
    let start = || Start {
        clock: Some(clock.clone()),
        ..Default::default()
    };
    let intact = carried == Carried::Whole;
    let owner = env.org.identity();
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let space = create_space(&mut a).await;
    let blob = upload_file(&mut a, space).await;
    // Cross a page boundary between the two anchored files. The
    // successor must find both, including the one with missing bytes.
    if intact {
        for n in 0..64 {
            let file = upload_file(&mut a, space).await;
            if n < 33 {
                let mut entry = message(&owner, space, 0, &Spec::text(), b"another live file");
                attach(&mut a, &mut entry, &[(file, None)], clock.now()).await;
                open_or_refusal::<SendAccepted>(&a.call(&entry).await).unwrap();
            }
        }
    }
    let draft = upload_file(&mut a, space).await;
    let cards = put_cards(
        &mut a,
        space,
        owner.device,
        clock.now().saturating_add(DurationMs::from_days(1)),
    )
    .await;
    let lost = upload_file(&mut a, space).await;
    let mut first = message(&owner, space, 0, &Spec::text(), b"anchor");
    attach(
        &mut a,
        &mut first,
        &[(blob, None), (lost, None)],
        clock.now(),
    )
    .await;
    let one = open_or_refusal::<SendAccepted>(&a.call(&first).await).unwrap();
    let through = one.annotation.statement.message_ref();
    // A file ends by its own time while its message lives. The last message goes with its file.
    let ended = upload_file(&mut a, space).await;
    let mut timed = message(&owner, space, 0, &Spec::text(), b"outlives its file");
    let until = clock.now().saturating_add(DurationMs::from_secs(30));
    attach(&mut a, &mut timed, &[(ended, Some(until))], clock.now()).await;
    open_or_refusal::<SendAccepted>(&a.call(&timed).await).unwrap();
    let gone = upload_file(&mut a, space).await;
    let mut tail = message(&owner, space, 0, &Spec::text(), b"removed tail");
    attach(&mut a, &mut tail, &[(gone, None)], clock.now()).await;
    let tail = open_or_refusal::<SendAccepted>(&a.call(&tail).await).unwrap();
    open_or_refusal::<AuthorityAck>(&a.call(&burn_of(&owner, space, &tail)).await).unwrap();
    a.close().await;
    broker.stop().await;
    let path = env.path("state");
    let folder = |blob: &[u8]| {
        path.join("blobs")
            .join(data_encoding::HEXLOWER.encode(space.as_bytes()))
            .join(data_encoding::HEXLOWER.encode(blob))
    };
    let halfway = env.path("removal-stopped");
    std::fs::rename(folder(&gone), &halfway).unwrap();
    clock.advance(DurationMs::from_secs(60));
    let broker = env.start(start()).await;
    wait_for_sweep(&folder(&ended)).await;
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let mut second = message(&owner, space, 0, &Spec::text(), b"later");
    let key = attach(&mut a, &mut second, &[(blob, None)], clock.now()).await;
    let two = open_or_refusal::<SendAccepted>(&a.call(&second).await).unwrap();
    let before = read_for(&mut a, through, blob).await;
    let chunk = open_or_refusal::<BlobChunk>(&a.call(&before).await).unwrap();
    let old = BrokerKeys::from_seed(&env.seed, rtk_broker::KT_KEY_NAME).unwrap();
    let seed = [69; 32];
    let new = BrokerKeys::from_seed(&seed, rtk_broker::KT_KEY_NAME).unwrap();
    let former = SequencerLease::new(key.generation, old.broker_id());
    let successor = SequencerLease::new(Generation(key.generation.0 + 1), new.broker_id());
    let decision = Appointment {
        former,
        successor,
        space,
        through: tail.annotation.statement.seq,
        anchor: rtk_crypto::sha256(&rtk_codec::to_vec(&tail.annotation).unwrap()),
    };
    let source = FileServer {
        primary: &primary,
        authority: &authority,
        state_dir: &path,
        keys: &old,
    };
    let next = FileServer {
        primary: &primary,
        authority: &authority,
        state_dir: &path,
        keys: &new,
    };
    let draft_path = folder(&draft);
    let apart = env.path("stale-replica");
    let lost_path = folder(&lost);
    let absent = env.path("missing-use");
    std::fs::rename(&lost_path, &absent).unwrap();
    std::fs::rename(&draft_path, &apart).unwrap();
    let transfer = if carried != Carried::Nothing {
        let publication = next.publication(decision, clock.now()).unwrap();
        let sealed = source
            .seal(decision, &new.verifying_key(), &publication, clock.now())
            .await
            .unwrap();
        let bytes = rtk_codec::to_vec(&sealed).unwrap();
        assert!(!bytes.windows(32).any(|w| w == blob));
        Some(sealed)
    } else {
        None
    };
    let mut tx = primary.sequenced(space, former).await.unwrap();
    rtk_broker::blob::succession::freeze(&mut tx, decision)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(open_or_refusal::<BlobChunk>(&a.call(&before).await).is_err());
    a.close().await;
    broker.stop().await;
    // This removal had made its end durable and stopped before the folder went.
    std::fs::write(halfway.join("until"), 0_u64.to_be_bytes()).unwrap();
    std::fs::rename(&halfway, folder(&gone)).unwrap();
    primary
        .advance_generation(space, successor.generation, successor.holder)
        .await
        .unwrap();
    let mut other = decision;
    other.anchor[0] ^= 1;
    assert!(
        next.install(other, &old.verifying_key(), transfer.as_ref(), clock.now())
            .await
            .is_err()
    );
    assert!(
        next.install(
            decision,
            &new.verifying_key(),
            transfer.as_ref(),
            clock.now()
        )
        .await
        .is_err()
    );
    if carried == Carried::TooLate {
        clock.advance(DurationMs::from_days(60));
    }
    let report = next
        .install(
            decision,
            &old.verifying_key(),
            transfer.as_ref(),
            clock.now(),
        )
        .await
        .unwrap();
    // Only files that messages were using count. What had ended is no loss, and drafts and
    // cards are uploaded again.
    assert_eq!(report.withheld, if intact { 1 } else { 2 });
    assert_eq!(report.missing, 1);
    std::fs::rename(&apart, &draft_path).unwrap();
    std::fs::rename(&absent, &lost_path).unwrap();
    assert!(
        next.install(
            decision,
            &old.verifying_key(),
            transfer.as_ref(),
            clock.now()
        )
        .await
        .is_err()
    );
    if carried == Carried::TooLate {
        return;
    }
    // The former server comes back. Its first sweep removes nothing, not even bytes that are due.
    let kept = folder(&blob);
    #[cfg(unix)]
    {
        let mut stores = Stores::main(env);
        stores.state = "returned".into();
        let apart = env.path(&stores.state);
        carry_tenure(&path, &apart);
        std::os::unix::fs::symlink(path.join("blobs"), apart.join("blobs")).unwrap();
        let returned = env.start_with(&stores, env.seed, start(), None).await;
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        returned.stop().await;
    }
    assert!(kept.join("0").exists());

    let successor = env
        .start_with(&Stores::main(env), seed, start(), None)
        .await;
    let mut b = Client::connect(successor.addr, &env.ca, &owner).await;
    let original = read_for(&mut b, through, blob).await;
    let later = read_for(&mut b, two.annotation.statement.message_ref(), blob).await;
    assert_eq!(refused(&b.call(&later).await), Outcome::NotFound);
    let missing = read_for(&mut b, through, lost).await;
    assert_eq!(refused(&b.call(&missing).await), Outcome::NotFound);
    for blob in [cards, draft, gone] {
        assert_eq!(
            refused(
                &b.call(&BlobGet {
                    space,
                    blob,
                    index: 0
                })
                .await
            ),
            Outcome::NotFound
        );
    }
    if intact {
        assert_eq!(
            open_or_refusal::<BlobChunk>(&b.call(&original).await).unwrap(),
            chunk
        );
        open_or_refusal::<AuthorityAck>(&b.call(&burn_of(&owner, space, &one)).await).unwrap();
    }
    assert_eq!(refused(&b.call(&original).await), Outcome::NotFound);
    b.close().await;
    wait_for_sweep(&folder(&gone)).await;
    if !intact {
        wait_for_sweep(&kept).await;
    }
    successor.stop().await;
}

/// A deletion that stopped after its first write. Neither the time a draft has nor the one that the
/// cards came with brings the bytes back.
async fn stopped_deletion(env: Env) {
    let owner = env.org.identity();
    let broker = env.start(Start::default()).await;
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let space = create_space(&mut a).await;
    let until = now().saturating_add(DurationMs::from_days(1));
    let cards = put_cards(&mut a, space, owner.device, until).await;
    let draft = upload_file(&mut a, space).await;
    let read = |blob| BlobGet {
        space,
        blob,
        index: 0,
    };
    for blob in [cards, draft] {
        open_or_refusal::<BlobChunk>(&a.call(&read(blob)).await).unwrap();
    }
    a.close().await;
    broker.stop().await;
    let folder = |blob: &[u8]| {
        env.path("state")
            .join("blobs")
            .join(data_encoding::HEXLOWER.encode(space.as_bytes()))
            .join(data_encoding::HEXLOWER.encode(blob))
    };
    for blob in [cards, draft] {
        std::fs::write(folder(&blob).join("until"), 0_u64.to_be_bytes()).unwrap();
    }
    let broker = env.start(Start::default()).await;
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    for blob in [cards, draft] {
        assert_eq!(refused(&a.call(&read(blob)).await), Outcome::NotFound);
        wait_for_sweep(&folder(&blob)).await;
    }
    a.close().await;
    broker.stop().await;
}

// AT-RST-12/13. The storage replica contains more than the primary
// snapshot, and is missing a whole directory the snapshot protected.
async fn mixed_restore(env: Env) {
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let start = || Start {
        clock: Some(clock.clone()),
        ..Default::default()
    };
    let owner = env.org.identity();
    let broker = env.start(start()).await;
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let space = create_space(&mut a).await;
    let draft = upload_file(&mut a, space).await;
    let cards = put_cards(
        &mut a,
        space,
        owner.device,
        clock.now().saturating_add(DurationMs::from_days(13)),
    )
    .await;
    clock.advance(DurationMs::from_days(8));
    a.close().await;
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let live = upload_file(&mut a, space).await;
    let lost = upload_file(&mut a, space).await;
    let mut send = message(&owner, space, 0, &Spec::text(), b"before the gap");
    attach(&mut a, &mut send, &[(live, None)], clock.now()).await;
    let first = open_or_refusal::<SendAccepted>(&a.call(&send).await).unwrap();
    let mut shown = message(&owner, space, 0, &Spec::text(), b"lost directory");
    attach(&mut a, &mut shown, &[(lost, None)], clock.now()).await;
    let other = open_or_refusal::<SendAccepted>(&a.call(&shown).await).unwrap();
    let kept = upload_file(&mut a, space).await;
    let mut stays = message(&owner, space, 0, &Spec::text(), b"still there");
    attach(&mut a, &mut stays, &[(kept, None)], clock.now()).await;
    let stays = open_or_refusal::<SendAccepted>(&a.call(&stays).await).unwrap();
    a.close().await;
    broker.stop().await;
    let backup = older_primary(&env).await;
    let broker = env.start(start()).await;
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let extra = upload_file(&mut a, space).await;
    let mut later = message(&owner, space, 0, &Spec::text(), b"after the backup");
    attach(
        &mut a,
        &mut later,
        &[(live, None), (extra, None)],
        clock.now(),
    )
    .await;
    let second = open_or_refusal::<SendAccepted>(&a.call(&later).await).unwrap();
    open_or_refusal::<AuthorityAck>(&a.call(&burn_of(&owner, space, &first)).await).unwrap();
    let floor = DurationMs::from_days(7);
    open_or_refusal::<AuthorityAck>(&a.call_frame(floor_frame(&owner, space, floor)).await)
        .unwrap();
    let mut policy = rtk_broker::SpacePolicy::new_private(owner.principal);
    policy.generation = Generation(3);
    open_or_refusal::<AuthorityAck>(
        &a.call_frame(envelope_frame(&owner, space, policy, Default::default()))
            .await,
    )
    .unwrap();
    a.close().await;
    broker.stop().await;
    clock.advance(DurationMs::from_days(3));
    let due = clock.now().saturating_add(floor);
    let root = env
        .path("state")
        .join("blobs")
        .join(data_encoding::HEXLOWER.encode(space.as_bytes()));
    let path = |id: [u8; 32]| root.join(data_encoding::HEXLOWER.encode(&id));
    let stale = env.path("lost-directory");
    std::fs::rename(path(lost), &stale).unwrap();
    for retry in [false, true] {
        let broker = counting::restore_files(&env, &backup, space, start())
            .await
            .unwrap();
        assert_eq!(broker.mode, rtk_broker::ServingMode::Serving);
        assert_eq!(broker.report.files.withheld, 5);
        assert_eq!(broker.report.files.missing, u64::from(!retry));
        assert_eq!(broker.report.files.deferred_until, Some(due));
        if !retry {
            std::fs::rename(&stale, path(lost)).unwrap();
        }
        let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
        for (use_of, blob) in [
            (&first, live),
            (&second, live),
            (&second, extra),
            (&other, lost),
        ] {
            let read = read_for(&mut a, use_of.annotation.statement.message_ref(), blob).await;
            assert_eq!(refused(&a.call(&read).await), Outcome::NotFound);
        }
        // Decisions followed the lost message, so the space takes nothing new. What the backup
        // shows stays readable, with its file.
        let read = read_for(&mut a, stays.annotation.statement.message_ref(), kept).await;
        open_or_refusal::<BlobChunk>(&a.call(&read).await).unwrap();
        let more = message(&owner, space, 0, &Spec::text(), b"one more");
        assert_eq!(
            refused(&a.call(&more).await),
            Outcome::BrokerRecordRegressed
        );
        for blob in [draft, cards, extra] {
            assert_eq!(
                refused(
                    &a.call(&BlobGet {
                        space,
                        blob,
                        index: 0
                    })
                    .await
                ),
                Outcome::NotFound
            );
            assert_eq!(
                refused(
                    &a.call(&BlobSeal {
                        space,
                        blob,
                        chunks: 1
                    })
                    .await
                ),
                Outcome::PolicyDenied
            );
        }
        a.close().await;
        broker.stop().await;
    }
    clock.set(due.checked_sub(DurationMs::from_millis(1)).unwrap());
    let broker = env.start_with(&backup, env.seed, start(), None).await;
    broker.stop().await;
    let files = [live, lost, extra, cards, draft];
    for blob in files {
        assert!(path(blob).join("0").exists());
    }
    clock.set(due);
    let broker = env.start_with(&backup, env.seed, start(), None).await;
    for blob in files {
        wait_for_sweep(&path(blob)).await;
    }
    broker.stop().await;
}

async fn put_cards(
    client: &mut Client,
    space: rtk_types::SpaceId,
    invited: rtk_types::DeviceId,
    until: rtk_types::Timestamp,
) -> [u8; 32] {
    let (chunks, file) =
        rtk_crypto::seal_attachment(&mut rtk_crypto::OsRng, b"member cards").unwrap();
    let blob = file.ciphertext_hash;
    let cards = Some(rtk_broker::blob::CardPackage {
        devices: [invited].into(),
        until,
    });
    open_or_refusal::<Accepted>(
        &client
            .call(&BlobPut {
                space,
                blob,
                index: 0,
                chunk: chunks[0].clone(),
                cards,
            })
            .await,
    )
    .unwrap();
    open_or_refusal::<Accepted>(
        &client
            .call(&BlobSeal {
                space,
                blob,
                chunks: 1,
            })
            .await,
    )
    .unwrap();
    blob
}

// §7.9 "Delayed sends". The server renews its key every 21 days and a
// declaration travels for up to seven.
async fn delayed_declarations(env: Env) {
    use rtk_proto::files::{FileEnd, FileUse, commitment};
    let step = DurationMs::from_days(21).as_millis();
    let renewal = Timestamp::from_millis((now().as_millis() / step + 1) * step);
    let day = DurationMs::from_days(1);
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let broker = env
        .start(Start {
            clock: Some(clock.clone()),
            ..Default::default()
        })
        .await;
    let owner = env.org.identity();
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let member = env.org.identity();
    let mut b = Client::connect(broker.addr, &env.ca, &member).await;
    let (space, _) = space_with(&mut a, &mut [&mut b]).await;
    a.close().await;
    b.close().await;
    clock.set(renewal.checked_sub(day).unwrap().max(clock.now()));
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let mut b = Client::connect(broker.addr, &env.ca, &member).await;
    let mut files = Vec::new();
    for theirs in [false, true, false, false] {
        let client = if theirs { &mut b } else { &mut a };
        files.push(upload_file(client, space).await);
    }
    let mut first = message(&owner, space, 1, &Spec::text(), b"three days");
    let old = attach(&mut a, &mut first, &[(files[0], None)], clock.now()).await;

    let opening = rtk_crypto::FileOpening::generate(&mut rtk_crypto::OsRng);
    let uses = [FileUse {
        ciphertext_hash: files[1],
        end: FileEnd::Message,
    }];
    let header = altered_header(&member, space, &Spec::text(), b"eight days", |h| {
        h.file_commitment = Some(commitment(&opening, &uses).unwrap());
    });
    let mut second = message_with(header, space, 1, b"eight days");
    declare(&mut b, &mut second, &opening, &uses, clock.now()).await;

    clock.advance(DurationMs::from_days(3));
    a.close().await;
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let accepted = open_or_refusal::<SendAccepted>(&a.call(&first).await).unwrap();
    assert!(!accepted.deduplicated);
    clock.advance(DurationMs::from_days(4));
    clock.advance(DurationMs::from_millis(1));
    a.close().await;
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    b.close().await;
    let mut b = Client::connect(broker.addr, &env.ca, &member).await;
    assert_eq!(refused(&b.call(&second).await), Outcome::PolicyInputStale);
    // The result of an accepted send stays available without another use.
    let again = open_or_refusal::<SendAccepted>(&a.call(&first).await).unwrap();
    assert!(again.deduplicated);
    assert_eq!(again.annotation, accepted.annotation);

    let new = declare(&mut b, &mut second, &opening, &uses, clock.now()).await;
    assert_ne!(old.public, new.public);
    let accepted = open_or_refusal::<SendAccepted>(&b.call(&second).await).unwrap();
    assert!(!accepted.deduplicated);
    let read = read_for(
        &mut b,
        accepted.annotation.statement.message_ref(),
        files[1],
    )
    .await;
    open_or_refusal::<BlobChunk>(&b.call(&read).await).unwrap();

    // Devices do not agree with the server to the millisecond.
    for (file, minutes, taken) in [(files[2], 4, true), (files[3], 6, false)] {
        let ahead = clock.now().saturating_add(DurationMs::from_mins(minutes));
        let mut send = message(&owner, space, 1, &Spec::text(), b"clock ahead");
        attach(&mut a, &mut send, &[(file, None)], ahead).await;
        let answer = a.call(&send).await;
        if taken {
            open_or_refusal::<SendAccepted>(&answer).unwrap();
        } else {
            assert_eq!(refused(&answer), Outcome::PolicyInputStale);
        }
    }
    a.close().await;
    b.close().await;
    broker.stop().await;
}

// §7.9 "Upload" and "Newcomers' cards".
async fn drafts_and_cards(env: Env) {
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(now()));
    let start = || Start {
        clock: Some(clock.clone()),
        ..Default::default()
    };
    let broker = env.start(start()).await;
    let owner = env.org.identity();
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let mut invited = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut other = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let (space, _) = space_with(&mut a, &mut [&mut invited, &mut other]).await;
    let get = |blob| BlobGet {
        space,
        blob,
        index: 0,
    };

    let whole = upload_file(&mut a, space).await;
    let parts = [b"first part".to_vec(), b"second part".to_vec()];
    let partial = rtk_crypto::sha256(&parts.concat());
    let put = |index: u32| BlobPut {
        cards: None,
        space,
        blob: partial,
        index,
        chunk: parts[index as usize].clone(),
    };
    open_or_refusal::<Accepted>(&a.call(&put(0)).await).unwrap();
    assert_eq!(refused(&other.call(&get(whole)).await), Outcome::NotFound);
    let mut taken = message(&other.id, space, 1, &Spec::text(), b"not my draft");
    attach(&mut other, &mut taken, &[(whole, None)], clock.now()).await;
    assert_eq!(refused(&other.call(&taken).await), Outcome::PolicyDenied);

    let until = clock.now().saturating_add(DurationMs::from_days(20));
    let cards = put_cards(&mut a, space, invited.id.device, until).await;
    for client in [&mut a, &mut invited] {
        open_or_refusal::<BlobChunk>(&client.call(&get(cards)).await).unwrap();
    }
    assert_eq!(refused(&other.call(&get(cards)).await), Outcome::NotFound);
    let too_long = BlobPut {
        cards: Some(rtk_broker::blob::CardPackage {
            devices: [invited.id.device].into(),
            until: clock.now().saturating_add(DurationMs::from_millis(
                DurationMs::from_days(28).as_millis() + 1,
            )),
        }),
        blob: [9; 32],
        ..put(0)
    };
    assert_eq!(refused(&a.call(&too_long).await), Outcome::PolicyDenied);
    // Neither kind turns into the other, not even for its own uploader.
    let relabel = BlobPut {
        cards: Some(rtk_broker::blob::CardPackage {
            devices: [invited.id.device].into(),
            until,
        }),
        ..put(0)
    };
    assert_eq!(refused(&a.call(&relabel).await), Outcome::PolicyDenied);

    // Neither a retry nor a later chunk gives a draft more time.
    clock.advance(DurationMs::from_millis(
        DurationMs::from_days(14).as_millis() - 1,
    ));
    let guest = invited.id.clone();
    for client in [a, invited, other] {
        client.close().await;
    }
    let mut a = Client::connect(broker.addr, &env.ca, &owner).await;
    let mut invited = Client::connect(broker.addr, &env.ca, &guest).await;
    open_or_refusal::<Accepted>(&a.call(&put(0)).await).unwrap();
    open_or_refusal::<BlobChunk>(&a.call(&get(whole)).await).unwrap();
    clock.advance(DurationMs::from_millis(1));
    for index in [0, 1] {
        assert_eq!(refused(&a.call(&put(index)).await), Outcome::PolicyDenied);
    }
    assert_eq!(refused(&a.call(&get(whole)).await), Outcome::NotFound);
    let mut late = message(&owner, space, 1, &Spec::text(), b"too late");
    attach(&mut a, &mut late, &[(whole, None)], clock.now()).await;
    assert_eq!(refused(&a.call(&late).await), Outcome::PolicyDenied);

    open_or_refusal::<BlobChunk>(&invited.call(&get(cards)).await).unwrap();
    open_or_refusal::<Accepted>(&a.call(&BlobDelete { space, blob: cards }).await).unwrap();
    assert_eq!(refused(&invited.call(&get(cards)).await), Outcome::NotFound);
    a.close().await;
    invited.close().await;
    broker.stop().await;
    let broker = env.start(start()).await;
    let root = env
        .path("state")
        .join("blobs")
        .join(data_encoding::HEXLOWER.encode(space.as_bytes()));
    for blob in [whole, partial, cards] {
        wait_for_sweep(&root.join(data_encoding::HEXLOWER.encode(&blob))).await;
    }
    broker.stop().await;
}
