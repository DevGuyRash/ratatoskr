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
use rtk_types::{Generation, Outcome, SpaceId};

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
    let answer = client.call_frame(sent).await;
    assert_eq!(held(&env, space).await, before + 1, "it was stored in time");
    assert!(client.expires <= now(), "and the session ran out");
    drop(gap);
    assert_eq!(refused(&answer), UNKNOWN);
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
