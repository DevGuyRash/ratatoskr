//! A lost answer is no refusal (PRD §10.1, §19). A broker may have stored a message or a commit when
//! it stops or the session ends. Then it must not say anything the device takes for a refusal: the
//! device keeps the signed bytes, sends them again, and gets the first answer. The tests set
//! failpoints, which count for the whole process, so they run one at a time in a binary of their own.

mod common;

use std::sync::Arc;

use common::*;
use rtk_broker::{config::Limits, wire::AuthorityAck};
use rtk_env::{
    Clock as _,
    failpoints::{self, Action},
};
use rtk_proto::{Frame, SendAccepted, SessionClose, Signed};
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
    use rtk_proto::{Issuer, Receipt, ReceiptKind, ReceiptSubject};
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

async fn until(what: &str, done: impl AsyncFn() -> bool) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while !done().await {
        assert!(tokio::time::Instant::now() < deadline, "{what}");
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}

/// A sink that keeps its worker once it was handed something (`taken`) until `free` is closed.
struct Occupied {
    taken: tokio::sync::Semaphore,
    free: tokio::sync::Semaphore,
}

impl rtk_broker::FrameSink for Occupied {
    fn key(&self) -> Vec<u8> {
        b"occupied".to_vec()
    }

    fn deliver(
        &self,
        _: rtk_types::DeviceId,
        _: Vec<Frame>,
        _: rtk_broker::Authority,
    ) -> std::pin::Pin<Box<dyn Future<Output = bool> + Send + '_>> {
        // Only what is polled holds a worker.
        Box::pin(async {
            self.taken.add_permits(1);
            let _ = self.free.acquire().await;
            true
        })
    }
}

/// The ceiling of a space is lowered to a minute after a message was sent that names none, and ends when a
/// member's webhook is about to be handed the message. The webhook gets the burn instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_webhook_gets_nothing_past_a_ceiling_that_was_lowered() {
    let _alone = ONE_AT_A_TIME.lock().await;
    for while_queued in [false, true] {
        webhook_delivery(Some(while_queued)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_socketless_member_receives_a_header_then_a_body() {
    let _alone = ONE_AT_A_TIME.lock().await;
    webhook_delivery(None).await;
}

/// With a ceiling, lower it before delivery or while the delivery waits for a worker.
async fn webhook_delivery(lower_ceiling: Option<bool>) {
    use rtk_broker::wire::{MemberHook, MemberHookAction, MemberHookStatus, Notice};
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let clock = Arc::new(rtk_env::ManualClock::new(now()));
    let sink = rtk_testkit::WebhookSink::start(&env.ca).await;
    let origin = sink.url().trim_end_matches("/hook").to_owned();
    let network = rtk_net::Network::https(
        &[sink.url()],
        &[env.ca.cert_der().to_vec()],
        &[(origin, vec!["127.0.0.1".parse().unwrap()])],
        clock.clone(),
    )
    .unwrap();
    let options = |member_network| Start {
        clock: Some(clock.clone()),
        member_network,
        limits: Limits {
            pool_workers: 1,
            ..Start::default().limits
        },
        ..Start::default()
    };
    let (owner, member) = (env.org.identity(), env.org.identity());
    let busy = env.org.identity();

    let broker = env.start(options(Some(network.clone()))).await;
    let mut alice = Client::connect(broker.addr, &env.ca, &owner).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &member).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;
    let request = |action| MemberHook { space, action };
    let declare = request(MemberHookAction::Declare {
        sink_url: sink.url(),
        expires: clock.now().saturating_add(DurationMs::from_hours(1)),
    });
    let declared: MemberHookStatus = open_or_refusal(&bob.call(&declare).await).unwrap();
    let id = declared.registration;
    let proof = declared.challenge.unwrap();
    sink.install_challenge(format!("/.well-known/ratatoskr-sink/{id}"), proof.token);
    let verify = request(MemberHookAction::Verify(id));
    open_or_refusal::<MemberHookStatus>(&bob.call(&verify).await).unwrap();
    broker.stop().await;
    alice.abort();
    bob.abort();

    // While the member is connected its webhook gets nothing, and it asks for nothing itself.
    let broker = env.start(options(None)).await;
    let bob = Client::connect(broker.addr, &env.ca, &member).await;
    let mut alice = Client::connect(broker.addr, &env.ca, &owner).await;
    let Some(while_queued) = lower_ceiling else {
        let mut spec = Spec::text();
        spec.audience = rtk_proto::Audience::Principals([owner.principal].into());
        let private = message(&owner, space, 1, &spec, b"private");
        let first: SendAccepted = open_or_refusal(&alice.call(&private).await).unwrap();
        let second = send_text(&mut alice, space, 1, b"public").await;
        broker.stop().await;
        bob.abort();
        alice.abort();
        let broker = env.start(options(Some(network))).await;
        let mut header_seen = false;
        for count in 1.. {
            let got = sink.wait_for(count, WAIT).await;
            let batch: rtk_proto::FrameBatch = rtk_codec::from_slice(&got[count - 1].body).unwrap();
            for frame in batch.frames {
                if let Item::Message(item) = Item::from_frame(&frame).unwrap() {
                    if item.annotation == first.annotation {
                        assert!(item.mls.is_empty());
                        header_seen = true;
                    }
                    if item.annotation == second.annotation {
                        assert!(header_seen && !item.mls.is_empty());
                        broker.stop().await;
                        return;
                    }
                }
            }
        }
        unreachable!();
    };
    let sent = send_text(&mut alice, space, 1, b"from before the ceiling").await;
    let sent = sent.annotation.statement;
    let mut carol = Client::connect(broker.addr, &env.ca, &busy).await;
    let elsewhere = create_space(&mut carol).await;
    send_text(&mut carol, elsewhere, 0, b"keeps the worker").await;
    let mut policy = rtk_broker::SpacePolicy::new_private(owner.principal);
    policy.generation = Generation(2);
    let change = rtk_broker::retention_policy::Change {
        through: None,
        policy: rtk_broker::wire::PolicyChange { space, policy },
        retention: RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_mins(1))).unwrap(),
    };
    let lower = Frame {
        cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
        op: "retention.policy".into(),
        corr: 0,
        body: rtk_codec::to_vec(&Signed::sign(change, &owner.key).unwrap()).unwrap(),
    };
    let lower = async |alice: &mut Client| {
        let lower = alice.corr_frame(lower.clone());
        open_or_refusal::<AuthorityAck>(&alice.call_frame(lower).await).unwrap();
    };
    if !while_queued {
        lower(&mut alice).await;
    }
    broker.stop().await;
    for client in [alice, bob, carol] {
        client.abort();
    }

    // It writes down whom it hands a message before it asks whether the message is still there.
    let mut key = Vec::new();
    rtk_codec::write_bytes(&mut key, b"delivery-history");
    rtk_codec::write_bytes(&mut key, &sent.seq.0.to_be_bytes());
    let history = [
        SqlParam::Bytes(space.as_bytes().to_vec()),
        SqlParam::Bytes(rtk_crypto::sha256(&key).to_vec()),
    ];
    let length = async || {
        let sql = "SELECT COALESCE(MAX(LENGTH(value)), 0) FROM registers WHERE space_id = $1 AND key = $2";
        env.query_count(Db::Primary, sql, &history).await
    };
    let before = length().await;
    let handed = async || length().await != before;
    // The space's answer to a webhook that asks where it stands and whether its messages are still there.
    let answer = "broker.before_member_transport_reply";
    let mut paused = failpoints::pause(answer);
    let broker = env.start(options(Some(network))).await;
    let mut alice = Client::connect(broker.addr, &env.ca, &owner).await;
    if while_queued {
        let occupied = Arc::new(Occupied {
            taken: tokio::sync::Semaphore::new(0),
            free: tokio::sync::Semaphore::new(0),
        });
        let all = vec![rtk_proto::Cursor {
            space: elsewhere,
            after: rtk_types::Seq(0),
        }];
        let webhooks = rtk_broker::PoolClass::Webhooks;
        let busy = broker
            .running
            .attach_sink(webhooks, &busy, all, occupied.clone());
        busy.await.unwrap();
        let taken = tokio::time::timeout(WAIT, occupied.taken.acquire()).await;
        taken.expect("the worker is busy").unwrap().forget();
        until("the webhook asks", async || paused.entered()).await;
        paused = failpoints::pause(answer);
        until("it fetches the message", &handed).await;
        lower(&mut alice).await;
        occupied.free.close();
    }
    // The space fetches nothing while its answer is held back. So once the message was fetched, this is
    // the answer that it is still there.
    loop {
        until("the webhook asks", async || paused.entered()).await;
        if handed().await {
            break;
        }
        paused = failpoints::pause(answer);
    }
    clock.advance(DurationMs::from_secs(61));
    drop(paused);

    let read = rtk_proto::CursorRead {
        space,
        after: rtk_types::Seq(sent.seq.0 - 1),
        max: 1,
    };
    let _ = alice.call(&read).await;
    let mut count = 1;
    'burned: loop {
        let got = sink.wait_for(count, WAIT).await;
        let batch: rtk_proto::FrameBatch = rtk_codec::from_slice(&got[count - 1].body).unwrap();
        for frame in batch.frames {
            match Item::from_frame(&frame).unwrap() {
                Item::Message(message) => {
                    let seq = message.annotation.statement.seq;
                    assert_ne!(seq, sent.seq, "the space's ceiling had passed");
                }
                Item::Notice(note) if matches!(note.notice, Notice::Burn(_)) => break 'burned,
                _ => {}
            }
        }
        count += 1;
    }
    alice.close().await;
    broker.stop().await;
}

/// A retryable failure in one local space must reach the client even when another subscription stands.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mixed_resume_reports_a_lost_subscription() {
    use rtk_proto::{Cursor, SessionResume};
    use rtk_types::Seq;

    let _alone = ONE_AT_A_TIME.lock().await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let broker = env.start(Start::default()).await;
    let id = env.org.identity();
    let mut alice = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut bob = Client::connect(broker.addr, &env.ca, &id).await;
    let (first, a) = space_with(&mut alice, &mut [&mut bob]).await;
    let (second, b) = space_with(&mut alice, &mut [&mut bob]).await;
    bob.close().await;
    let mut bob = Client::connect(broker.addr, &env.ca, &id).await;
    resume(&mut bob, first, a).await;
    let request = SessionResume {
        cursors: vec![
            Cursor {
                space: first,
                after: Seq(a),
            },
            Cursor {
                space: second,
                after: Seq(b),
            },
        ],
    };
    // Only the second space needs to submit a new subscription to its actor.
    let point = "broker.before_subscribe";
    failpoints::set(point, Action::Error);
    let reply = bob.call(&request).await;
    failpoints::remove(point);
    assert_eq!(refused(&reply), Outcome::TargetUnavailable);

    send_text(&mut alice, second, 1, b"catch up").await;
    resume(&mut bob, second, b).await;
    assert_seqs(
        &items_through(&mut bob, b + 1, WAIT).await,
        &broker.key,
        &[b + 1],
    );
    send_text(&mut alice, second, 1, b"live").await;
    assert_seqs(
        &items_through(&mut bob, b + 2, WAIT).await,
        &broker.key,
        &[b + 2],
    );
    bob.close().await;
    alice.close().await;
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

/// §15.1. A slow audience calculation does not reserve a sequence or hold
/// the space writer. Both authors still get the order committed to the log.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recipient_preparation_leaves_the_same_space_writable() {
    let _exclusive = ONE_AT_A_TIME.lock().await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let broker = env.start(Start::default()).await;
    let mut first = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let mut second = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let (space, head) = space_with(&mut first, &mut [&mut second]).await;
    let (entered, waiting) = tokio::sync::oneshot::channel();
    let (resume, released) = tokio::sync::oneshot::channel();
    failpoints::pause_once("broker.prepare_recipients", async move {
        let _ = entered.send(());
        let _ = released.await;
    });
    let slow = send_text(&mut first, space, 1, b"slow");
    let fast = async {
        waiting.await.unwrap();
        let accepted = send_text(&mut second, space, 1, b"fast").await;
        resume.send(()).unwrap();
        accepted
    };
    let (later, earlier) = tokio::time::timeout(WAIT, async { tokio::join!(slow, fast) })
        .await
        .expect("another sender can commit during preparation");
    assert_eq!(earlier.annotation.statement.seq.0, head + 1);
    assert_eq!(later.annotation.statement.seq.0, head + 2);
    first.close().await;
    second.close().await;
    broker.stop().await;
}
