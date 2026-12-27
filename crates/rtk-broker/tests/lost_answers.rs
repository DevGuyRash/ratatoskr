//! A lost answer is no refusal (PRD §10.1, §19). A broker may have stored a message or a commit when
//! it stops or the session ends. Then it must not say anything the device takes for a refusal: the
//! device keeps the signed bytes, sends them again, and gets the first answer. The tests set
//! failpoints, which count for the whole process, so they run one at a time in a binary of their own.

mod common;

use std::sync::Arc;

use common::*;
use rtk_broker::config::Limits;
use rtk_env::failpoints::{self, Action};
use rtk_proto::{Frame, SendAccepted, SessionClose};
use rtk_types::{DurationMs, Generation, Outcome, RetentionClass, SpaceId};

static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Reached when the storage has a group of changes on disk and has not said so yet.
const STORED: &str = "sqlite.after_group_commit";

/// Reached when the space's actor has stored a message and has not answered yet.
const TAKEN: &str = "broker.after_send_commit";

const UNKNOWN: Outcome = Outcome::OutcomeUnknown { reason: None };

/// Holds the program at `point` for `millis`, until this is dropped.
struct Held(&'static str);

impl Held {
    fn at(point: &'static str, millis: u64) -> Self {
        failpoints::set(point, Action::Sleep(millis));
        Self(point)
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        failpoints::remove(self.0);
    }
}

/// How many positions `space` holds on disk, whatever the broker has said of them.
async fn held(env: &Env, space: SpaceId) -> i64 {
    env.query_count(
        Db::Primary,
        "SELECT count(*) FROM space_log WHERE space_id = $1",
        &[SqlParam::Bytes(space.as_bytes().to_vec())],
    )
    .await
}

async fn stored(env: &Env, space: SpaceId, count: i64) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while held(env, space).await < count {
        assert!(tokio::time::Instant::now() < deadline, "nothing was stored");
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}

/// The same bytes again get the first answer, and nothing is stored twice.
async fn first_answer(
    env: &Env,
    broker: &TestBroker,
    id: &Identity,
    request: Frame,
    space: SpaceId,
) {
    let before = held(env, space).await;
    let mut client = Client::connect(broker.addr, &env.ca, id).await;
    let again = client.corr_frame(request);
    let again = client.call_frame(again).await;
    let accepted = open_or_refusal::<SendAccepted>(&again).expect("the first answer");
    assert!(accepted.deduplicated);
    assert_eq!(held(env, space).await, before);
    client.close().await;
}

// Publication has already claimed the only session place when the ready write fails (§4.9).
on_both! {
    a_failed_ready_write_releases_the_only_session_place => lost_ready;
}

async fn lost_ready(env: Env) {
    let _alone = ONE_AT_A_TIME.lock().await;
    let mut options = Start::default();
    options.limits.max_connections = 1;
    let broker = env.start(options).await;
    let point = "broker.write_session_ready";
    failpoints::set(point, Action::Error);
    let failed =
        Client::establish(broker.addr, &env.ca, &env.org.identity(), Binding::Exporter).await;
    failpoints::remove(point);
    assert_eq!(failed.err(), Some(Outcome::TargetUnavailable));
    let mut other = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    create_space(&mut other).await;
    other.close().await;
    broker.stop().await;
}

/// The broker is told to stop when a message, or a commit, is on its disk and the answer is not
/// yet on its way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_broker_that_stops_after_storing_does_not_say_it_refused() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (id, joiner) = (env.org.identity(), env.org.identity());
    for commits in [false, true] {
        let broker = env.start(Start::default()).await;
        let mut client = Client::connect(broker.addr, &env.ca, &id).await;
        let space = create_space(&mut client).await;
        let request = if commits {
            let commit = commit(&id, space, 0, Generation(1), &[&joiner], &[]);
            Frame::wrap(0, &commit).unwrap()
        } else {
            Frame::wrap(0, &message(&id, space, 0, &Spec::text(), b"once")).unwrap()
        };
        let before = held(&env, space).await;
        let gap = Held::at(STORED, 1_500);
        let sent = client.corr_frame(request.clone());
        let corr = client.send_frames(vec![sent]).await[0];
        stored(&env, space, before + 1).await;
        let stop = tokio::spawn(broker.stop());
        // A connection that ends without an answer would say the same.
        if let Some(answer) = client.response(corr).await {
            assert_eq!(refused(&answer), UNKNOWN, "commits: {commits}");
        }
        stop.await.unwrap();
        drop(gap);

        let broker = env.start(Start::default()).await;
        first_answer(&env, &broker, &id, request, space).await;
        broker.stop().await;
    }
}

/// The session's own time runs out while the broker stores the message. The space's actor finishes
/// it all the same, so that says nothing about the message.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_that_runs_out_does_not_say_what_became_of_a_message() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let limits = Limits {
        session_ttl_ms: 5_000,
        ..Start::default().limits
    };
    let broker = env
        .start(Start {
            limits,
            ..Start::default()
        })
        .await;
    let id = env.org.identity();
    let mut client = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut client).await;
    let request = Frame::wrap(0, &message(&id, space, 0, &Spec::text(), b"once")).unwrap();
    let before = held(&env, space).await;
    let last_second = client.expires.saturating_since(now()).as_millis() - 1_000;
    tokio::time::sleep(std::time::Duration::from_millis(last_second)).await;
    let gap = Held::at(TAKEN, 2_500);
    let sent = client.corr_frame(request.clone());
    let corr = client.send_frames(vec![sent]).await[0];
    let answer = client.response(corr).await;
    assert_eq!(held(&env, space).await, before + 1, "it was stored in time");
    assert!(client.expires <= now(), "and the session ran out");
    drop(gap);
    // The WebSocket expiry timer can close the connection before dispatch answers.
    if let Some(answer) = answer {
        assert_eq!(refused(&answer), UNKNOWN);
    }
    first_answer(&env, &broker, &id, request, space).await;
    broker.stop().await;
}

/// The device ends its session while the broker stores the message, as it does when it connects anew.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_that_is_closed_does_not_say_what_became_of_a_message() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let broker = env.start(Start::default()).await;
    let id = env.org.identity();
    let mut client = Client::connect(broker.addr, &env.ca, &id).await;
    let space = create_space(&mut client).await;
    client.close().await;
    let mut https = Https::new(broker.addr, &env.ca);
    https.establish(&id).await.unwrap();
    let https = Arc::new(https);
    let request = Frame::wrap(1, &message(&id, space, 0, &Spec::text(), b"once")).unwrap();
    let before = held(&env, space).await;
    let gap = Held::at(TAKEN, 1_500);
    let (caller, sent) = (https.clone(), request.clone());
    let answers = tokio::spawn(async move { caller.frames(vec![sent]).await });
    stored(&env, space, before + 1).await;
    let close = Frame::wrap(2, &SessionClose { reason: None }).unwrap();
    https.frames(vec![close]).await;
    let answers = answers.await.unwrap();
    drop(gap);
    assert_eq!(refused(&answers[0]), UNKNOWN);
    first_answer(&env, &broker, &id, request, space).await;
    broker.stop().await;
}

/// A space actor loses the reply after creating the space. Reconcile by reading
/// its authorized head without issuing another create.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_creation_reply_is_unknown_and_the_space_exists() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let broker = env.start(Start::default()).await;
    let id = env.org.identity();
    let mut client = Client::connect(broker.addr, &env.ca, &id).await;
    let space = SpaceId::from_bytes(random16());
    let point = "broker.before_create_reply";
    failpoints::set(point, Action::Error);
    let answer = client
        .call(&rtk_broker::wire::SpaceCreate {
            space,
            epoch: 0,
            policy: rtk_broker::SpacePolicy::new_private(id.principal),
            retention: None,
        })
        .await;
    failpoints::remove(point);
    assert_eq!(refused(&answer), UNKNOWN);
    let head = client
        .call(&rtk_proto::CursorRead {
            space,
            after: rtk_types::Seq(0),
            max: 0,
        })
        .await;
    assert_eq!(
        open_or_refusal::<rtk_proto::CursorEnd>(&head)
            .unwrap()
            .space,
        space
    );
    client.close().await;
    broker.stop().await;
}

/// PRD §8.3, §19: a creation that breaks off once its policy is in the journal loses neither the policy
/// nor how long the space keeps what is said in it. Its creator repeats it, as at every start of its
/// device, and what it says then changes nothing in a space that is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_interrupted_creation_keeps_the_ceiling_of_the_space() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let broker = env.start(Start::default()).await;
    let id = env.org.identity();
    let mut client = Client::connect(broker.addr, &env.ca, &id).await;
    let days = |days| {
        let ceiling = Some(DurationMs::from_days(days));
        RetentionClass::new(DurationMs::ZERO, ceiling)
    };
    for point in [
        "journal.after_domain_write",
        "broker.after_authority_commit",
    ] {
        let mut create = rtk_broker::wire::SpaceCreate {
            space: SpaceId::from_bytes(random16()),
            epoch: 0,
            policy: rtk_broker::SpacePolicy::new_private(id.principal),
            retention: days(7),
        };
        failpoints::set(point, Action::Error);
        let answer = client.call(&create).await;
        failpoints::remove(point);
        refused(&answer);
        for retention in [days(7), days(9), None] {
            create.retention = retention;
            let answer = client.call(&create).await;
            open_or_refusal::<rtk_broker::wire::SpaceCreated>(&answer).unwrap();
            let read = rtk_broker::retention_policy::Read {
                space: create.space,
            };
            let kept: rtk_broker::retention_policy::Current =
                open_or_refusal(&client.call(&read).await).unwrap();
            assert_eq!(kept.policy.generation, Generation(1));
            assert_eq!(kept.retention, days(7), "{point}");
        }
    }
    client.close().await;
    broker.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_view_grant_is_unknown_and_retry_recovers_the_same_view() {
    use rtk_broker::read_claim::{READ_CLAIM, ReadClaimGrant, ReadClaimRequest};
    use rtk_proto::{Issuer, Receipt, ReceiptKind, ReceiptSubject, Signed};
    use rtk_types::{BurnClass, BurnTrigger};
    let _alone = ONE_AT_A_TIME.lock().await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let broker = env.start(Start::default()).await;
    let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut reader = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let (space, _) = space_with(&mut owner, &mut [&mut reader]).await;
    let header = altered_header(&owner.id, space, &Spec::text(), b"one view", |header| {
        header.burn_class = rtk_proto::HeaderBurnClass {
            triggers: BurnClass::new(vec![BurnTrigger::ViewOnce]),
            hide_until_floor: false,
        };
    });
    let sent: SendAccepted = open_or_refusal(
        &owner
            .call(&message_with(header, space, 1, b"one view"))
            .await,
    )
    .unwrap();
    let target = sent.annotation.statement.message_ref();
    items_through(&mut reader, target.seq.0, WAIT).await;
    let receipt = Signed::sign(
        Receipt::new(
            ReceiptKind::DispatchAttempted,
            ReceiptSubject::Message(target),
            Issuer::Device(reader.id.device),
            now(),
        )
        .unwrap(),
        &reader.id.key,
    )
    .unwrap();
    let request = Signed::sign(
        ReadClaimRequest {
            principal: reader.id.principal,
            receipt: receipt.clone(),
        },
        &reader.id.key,
    )
    .unwrap();
    let frame = Frame {
        cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
        op: READ_CLAIM.into(),
        corr: 0,
        body: rtk_codec::to_vec(&request).unwrap(),
    };
    let first = reader.corr_frame(frame.clone());
    let point = "broker.before_read_claim_reply";
    failpoints::set(point, Action::Error);
    let answer = reader.call_frame(first).await;
    failpoints::remove(point);
    assert_eq!(refused(&answer), UNKNOWN);
    let retry = reader.corr_frame(frame);
    let grant: Signed<ReadClaimGrant> =
        rtk_codec::from_slice(&reader.call_frame(retry).await.body).unwrap();
    assert_eq!(grant.verify(&broker.key).unwrap().receipt, receipt);
    assert_eq!(grant.statement.prior.attempts(), 0);
    reader.close().await;
    owner.close().await;
    broker.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_hook_declaration_is_unknown_and_the_registration_exists() {
    use rtk_broker::wire::{MemberHook, MemberHookAction, MemberHookStatus};
    let _alone = ONE_AT_A_TIME.lock().await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let sink = rtk_testkit::WebhookSink::start(&env.ca).await;
    let network = rtk_net::Network::https(
        &[sink.url()],
        &[env.ca.cert_der().to_vec()],
        &[(
            sink.url().trim_end_matches("/hook").to_owned(),
            vec!["127.0.0.1".parse().unwrap()],
        )],
        Arc::new(rtk_env::SystemClock),
    )
    .unwrap();
    let broker = env
        .start(Start {
            member_network: Some(network),
            ..Start::default()
        })
        .await;
    let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut reader = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let (space, _) = space_with(&mut owner, &mut [&mut reader]).await;
    let request = |action| MemberHook { space, action };
    let point = "broker.before_member_transport_reply";
    failpoints::set(point, Action::Error);
    let answer = reader
        .call(&request(MemberHookAction::Declare {
            sink_url: sink.url(),
            expires: now().saturating_add(rtk_types::DurationMs::from_hours(1)),
        }))
        .await;
    failpoints::remove(point);
    assert_eq!(refused(&answer), UNKNOWN);
    let stored: MemberHookStatus =
        open_or_refusal(&reader.call(&request(MemberHookAction::Inspect)).await).unwrap();
    assert_eq!(stored.sink_url, sink.url());
    reader.close().await;
    owner.close().await;
    broker.stop().await;
}

/// Pause inside the store after durability and before its acknowledgement.
async fn lose_log_answer(env: &Env, sender: &mut Client, space: SpaceId, frame: Frame) -> Frame {
    const POINT: &str = "sequenced.after_commit";
    let before = held(env, space).await;
    let pause = failpoints::pause(POINT);
    let corr = sender.send_frames(vec![frame]).await[0];
    paused(&pause).await;
    assert_eq!(held(env, space).await, before + 1);
    pause.fail();
    sender.response(corr).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_quiet_subscriber_gets_membership_even_when_the_commit_answer_is_lost() {
    let _alone = ONE_AT_A_TIME.lock().await;
    for backend in [Backend::Sqlite, Backend::Postgres] {
        let Some(env) = Env::new(backend).await else {
            continue;
        };
        let broker = env.start(Start::default()).await;
        let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
        let mut reader = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
        let (space, joined) = space_with(&mut owner, &mut [&mut reader]).await;
        let _ = reader.next(QUIET).await;
        let add = commit(
            &owner.id,
            space,
            1,
            Generation(1),
            &[&env.org.identity()],
            &[],
        );
        let frame = owner.frame(&add);
        let reply = lose_log_answer(&env, &mut owner, space, frame).await;
        assert_eq!(refused(&reply), UNKNOWN);
        // The retry must not be what wakes this already subscribed reader.
        let got = items_through(&mut reader, joined + 1, WAIT).await;
        assert_seqs(&got, &broker.key, &[joined + 1]);
        assert!(matches!(got.as_slice(), [Item::Message(_)]));
        let retry: SendAccepted = open_or_refusal(&owner.call(&add).await).unwrap();
        assert!(retry.deduplicated);
        assert_eq!(retry.annotation.statement.seq.0, joined + 1);
        assert!(
            items_through(&mut reader, joined + 2, QUIET)
                .await
                .is_empty()
        );
        reader.close().await;
        owner.close().await;
        broker.stop().await;
    }
}

/// The burn is journaled before its notice. A retry of notice publication
/// sees an advanced cursor when only the storage acknowledgement was lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_quiet_subscriber_gets_the_durable_burn_notice_without_another_request() {
    use rtk_broker::wire::{BurnSubmit, Notice};
    use rtk_proto::{BurnRequest, Scope, Signed};
    let _alone = ONE_AT_A_TIME.lock().await;
    for backend in [Backend::Sqlite, Backend::Postgres] {
        let Some(env) = Env::new(backend).await else {
            continue;
        };
        let broker = env.start(Start::default()).await;
        let mut owner = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
        let mut reader = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
        let (space, _) = space_with(&mut owner, &mut [&mut reader]).await;
        let sent = send_text(&mut owner, space, 1, b"explicit burn").await;
        let target = sent.annotation.statement.message_ref();
        let seq = target.seq.0;
        assert_seqs(
            &items_through(&mut reader, seq, WAIT).await,
            &broker.key,
            &[seq],
        );
        let _ = reader.next(QUIET).await;
        let before = env.journal_head(Db::Authority, Scope::Space(space)).await;
        let burn = BurnSubmit {
            request: Signed::sign(
                BurnRequest {
                    target,
                    requester: owner.id.device,
                    requested_at: now(),
                },
                &owner.id.key,
            )
            .unwrap(),
        };
        let frame = owner.frame(&burn);
        let _answer = lose_log_answer(&env, &mut owner, space, frame).await;
        let got = items_through(&mut reader, seq + 1, WAIT).await;
        assert_seqs(&got, &broker.key, &[seq + 1]);
        let Item::Notice(delivery) = &got[0] else {
            panic!("expected the burn notice")
        };
        assert!(
            matches!(&delivery.notice, Notice::Burn(n) if n.seq == target.seq && n.header_digest == target.header_digest)
        );
        assert_eq!(
            env.journal_head(Db::Authority, Scope::Space(space))
                .await
                .position,
            before.position + 1
        );
        assert!(items_through(&mut reader, seq + 2, QUIET).await.is_empty());
        reader.close().await;
        owner.close().await;
        broker.stop().await;
    }
}
