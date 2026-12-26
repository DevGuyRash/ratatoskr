//! MLS state lives in the endpoint transaction (docs/notes/openmls.md): a delivery whose
//! transaction rolls back leaves no MLS state behind, so the same item processes cleanly when it
//! comes again (a live session makes it come again), a rolled-back commit advances the epoch
//! exactly once on retry, and a refused (tampered) ciphertext does not disturb the ratchet for
//! the messages after it.
//!
//! A failed write to the endpoint's own storage is a fault of this endpoint, not a verdict on the
//! message it was applying; so is a failed read, and so is a record it stored that no longer
//! decodes, whichever check meets it (a quote's target, an andon row, the sender's facts, the
//! body it kept of a message, a role, a delegate's record): the delivery rolls back whole,
//! nothing is denied, declared void or contradicted, and the item processes cleanly when it comes
//! again. A client does not make it come again for ever
//! (§10.1: retries are bounded, a message is quarantined after N failed handling attempts): after
//! the bound it holds, with the cursor still before the item, and a client started again applies
//! the item once the medium works.
//!
//! The same holds away from the receive path. A dispatch that meets a held copy it cannot open
//! leaves the message pending; a queued message whose gate cannot be checked stays queued; a
//! restored endpoint that cannot read its own facts does not conclude that it was revoked.
//! Nothing here is told to a sender.
//!
//! The bound covers the client's own steps as well: a queued message that cannot be prepared, a
//! refusal by the broker that cannot be recorded, the spaces that cannot be read to open a
//! session, a resume that fails, and the receipts and denials that cannot be read to be reported
//! each hold the client after the bound, with nothing lost and the hold named; a connection that
//! fails is no fault of the endpoint and holds nothing.
//!
//! Failpoints are process-wide, so the tests in this binary take one lock.

mod common;
#[path = "common/damage.rs"]
mod damage;
#[path = "common/retry.rs"]
mod retry;

use common::{Member, Pki, WAIT, introduce, join};
use damage::DamagedBody;
use rtk_env::failpoints::{self, Action};
use rtk_env::{Clock, SystemClock};
use rtk_policy::{CapabilityToken, Right, SpaceTemplate};
use rtk_proto::{AndonControl, Deliver, DispatchPayload, Payload, PrincipalKind};
use rtk_sdk::{
    Andon, AndonScope, BrokerClient, ClientStatus, Connector, DelegateContext, Erasure,
    HistoryStatus, InboxState, MAX_APPLY_ATTEMPTS, OutboxId, OutboxStatus, RoleMutation, RoleWrite,
    SdkError, SessionStep, SpaceKind, SpaceState, StartupState,
};
use rtk_types::{
    DurationMs, Generation, HasOutcome, MessageRef, Outcome, PrincipalId, RequestId, Seq, SpaceId,
};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

static FAILPOINTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn text_of(member: &Member, message: MessageRef) -> String {
    let dispatched = member.endpoint.dispatch(message).await.unwrap();
    match dispatched.message_value.payload() {
        DispatchPayload::Content(Payload::Text(text)) => text.text.clone(),
        other => panic!("unexpected payload {other:?}"),
    }
}

/// The sequenced items of `space` after `after`, as the broker would deliver them.
async fn items_after(broker: &common::SqliteBroker, space: SpaceId, after: Seq) -> Vec<Deliver> {
    broker
        .log(space)
        .await
        .into_iter()
        .filter(|item| item.annotation.statement.seq > after)
        .collect()
}

/// Wait until the live session of `client` has met the failure injected into its endpoint and
/// ended. The wait only bounds when the failure is lifted, nothing after it depends on having
/// seen the session end, and it stays well short of the client's last attempt (at least a second
/// and a half of jittered backoff in), after which the client would hold.
async fn session_ended(client: &BrokerClient) {
    let _ = tokio::time::timeout(
        Duration::from_secs(1),
        client
            .status()
            .wait_for(|status| !matches!(status, ClientStatus::Connected { .. })),
    )
    .await;
}

struct Pair {
    pki: Pki,
    broker: common::SqliteBroker,
    alice: Member,
    bob: Member,
    a: BrokerClient,
    space: SpaceId,
}

fn short_backoff(member: &Member, attempts: u32) {
    retry::set_retry_policy(
        member,
        rtk_delivery::RetryPolicy {
            base: rtk_types::DurationMs::from_millis(1),
            cap: rtk_types::DurationMs::from_millis(1),
            ..rtk_delivery::RetryPolicy::webhook(attempts, 5).unwrap()
        },
    );
}

/// Alice and Bob in a team space; Bob's client is closed, so the test hands him every later
/// item itself.
async fn pair(seed: u64) -> Pair {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, seed, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, seed + 1, PrincipalKind::Human).await;
    // These cases prove local failure counts, independently of the network retry schedule.
    // Bound that schedule explicitly; the client reconnect backoff remains in force.
    for member in [&alice, &bob] {
        short_backoff(member, 8);
    }
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&pki, &alice, &a, &bob, space).await;
    // Bob takes everything the admission brought (the space's locator key included) before
    // his client closes: a marker message sent after it reaches him.
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send_text(space, thread, "marker".into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let marker = alice.endpoint.sent_ref(id).await.unwrap();
    common::eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= marker.seq
    })
    .await;
    b.close().await;
    Pair {
        pki,
        broker,
        alice,
        bob,
        a,
        space,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delivery_rolled_back_mid_apply_processes_cleanly_when_it_comes_again() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        bob,
        a,
        space,
        ..
    } = pair(81).await;
    let cursor = bob.endpoint.space_info(space).await.unwrap().cursor;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send_text(space, thread, "survives a rollback".into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    let delivery = items_after(&broker, space, cursor).await.remove(0);

    // Decrypted, recorded, then the transaction dies before it commits: the decryption's
    // ratchet step rolls back with the history row and the cursor.
    failpoints::set("endpoint.apply_delivery", Action::Error);
    let crashed = bob.endpoint.process_delivery(delivery.clone()).await;
    failpoints::remove("endpoint.apply_delivery");
    assert!(crashed.is_err());
    assert_eq!(bob.endpoint.space_info(space).await.unwrap().cursor, cursor);
    assert!(bob.endpoint.inbox_entry(message).await.unwrap().is_none());

    // The same item again: had the MLS write survived the rollback, the message key would be
    // gone and this would fail.
    let reports = bob.endpoint.process_delivery(delivery).await.unwrap();
    assert_eq!(reports.len(), 1);
    assert!(reports[0].denial.is_none());
    assert_eq!(text_of(&bob, message).await, "survives a rollback");
    a.close().await;
}

/// A live session sends an item once. When applying it fails inside the endpoint, the session
/// starts over from the cursor so the broker sends the item again; the message does not stay
/// behind a gap until some later reconnect.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_live_session_delivers_again_an_item_that_failed_to_apply() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        bob,
        a,
        space,
        ..
    } = pair(91).await;
    // Bob's live session, resuming from the cursor `pair` left him at.
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;

    failpoints::set("endpoint.apply_delivery", Action::Error);
    let id = alice
        .endpoint
        .send_text(space, thread, "comes again".into())
        .await
        .unwrap();
    // Bob's session meets the failure and starts over.
    session_ended(&b).await;
    failpoints::remove("endpoint.apply_delivery");

    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    common::eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= message.seq
    })
    .await;
    assert_eq!(text_of(&bob, message).await, "comes again");
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_commit_rolled_back_mid_merge_advances_the_epoch_exactly_once_on_retry() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        pki,
        broker,
        alice,
        bob,
        a,
        space,
    } = pair(83).await;
    let carol = Member::enroll(&pki, 85, PrincipalKind::Human).await;
    introduce(&alice, &carol).await;
    introduce(&bob, &carol).await;
    let cursor = bob.endpoint.space_info(space).await.unwrap().cursor;
    let before = bob.endpoint.space_info(space).await.unwrap().epoch;
    let c = BrokerClient::start(carol.endpoint.clone(), broker.connector());
    c.connected(WAIT).await.unwrap();
    join(&pki, &alice, &a, &carol, space).await;
    let after = alice.endpoint.space_info(space).await.unwrap().epoch;
    assert_eq!(after, before + 1);

    // Bob receives the admission data and then the commit; the commit's merge rolls back.
    let items = items_after(&broker, space, cursor).await;
    let at = items
        .iter()
        .position(|item| item.header.statement.op_class == rtk_types::OpClass::Membership)
        .expect("the Add commit");
    let commit = items[at].clone();
    for item in items[..at].iter().cloned() {
        bob.endpoint.process_delivery(item).await.unwrap();
    }
    failpoints::set("endpoint.apply_delivery", Action::Error);
    let crashed = bob.endpoint.process_delivery(commit.clone()).await;
    failpoints::remove("endpoint.apply_delivery");
    assert!(crashed.is_err());
    assert_eq!(bob.endpoint.space_info(space).await.unwrap().epoch, before);

    let reports = bob.endpoint.process_delivery(commit).await.unwrap();
    assert!(reports.iter().all(|r| r.denial.is_none()));
    let info = bob.endpoint.space_info(space).await.unwrap();
    assert_eq!(info.epoch, after, "merged exactly once");
    assert!(info.members.contains(&carol.principal));

    // A message in the new epoch decrypts at Bob.
    let thread = info.main_thread;
    let id = alice
        .endpoint
        .send_text(space, thread, "new epoch".into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    let cursor = bob.endpoint.space_info(space).await.unwrap().cursor;
    for item in items_after(&broker, space, cursor).await {
        bob.endpoint.process_delivery(item).await.unwrap();
    }
    assert_eq!(text_of(&bob, message).await, "new epoch");
    a.close().await;
    c.close().await;
}

/// Make every write to Bob's MLS state fail inside his database, as a full disk or a failing
/// medium would, until the returned handle lifts it.
struct RefuseMlsWrites(rusqlite::Connection);
impl RefuseMlsWrites {
    fn on(member: &Member) -> Self {
        let database = rusqlite::Connection::open(&member.db).unwrap();
        database.busy_timeout(Duration::from_secs(5)).unwrap();
        database
            .execute_batch(
                "CREATE TRIGGER refuse_mls_insert BEFORE INSERT ON mls_kv
                    BEGIN SELECT RAISE(ABORT, 'medium failure'); END;
                 CREATE TRIGGER refuse_mls_update BEFORE UPDATE ON mls_kv
                    BEGIN SELECT RAISE(ABORT, 'medium failure'); END;
                 CREATE TRIGGER refuse_mls_delete BEFORE DELETE ON mls_kv
                    BEGIN SELECT RAISE(ABORT, 'medium failure'); END;",
            )
            .unwrap();
        Self(database)
    }
    fn lift(self) {
        self.0
            .execute_batch(
                "DROP TRIGGER refuse_mls_insert;
                 DROP TRIGGER refuse_mls_update;
                 DROP TRIGGER refuse_mls_delete;",
            )
            .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_mls_write_is_not_a_denial_of_the_message() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        bob,
        a,
        space,
        ..
    } = pair(93).await;
    let cursor = bob.endpoint.space_info(space).await.unwrap().cursor;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send_text(space, thread, "survives a failed MLS write".into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    let delivery = items_after(&broker, space, cursor).await.remove(0);

    // Decrypting the message writes Bob's ratchet; the write fails. The message is not at fault:
    // nothing is recorded about it, the cursor stays before it, and no denial goes to Alice.
    let failure = RefuseMlsWrites::on(&bob);
    let failed = bob.endpoint.process_delivery(delivery.clone()).await;
    assert!(failed.is_err(), "the delivery reports the endpoint's fault");
    assert_eq!(bob.endpoint.space_info(space).await.unwrap().cursor, cursor);
    assert!(bob.endpoint.history_entry(message).await.unwrap().is_none());
    failure.lift();

    // It comes again, and the medium works: the message is Bob's, undenied.
    let reports = bob.endpoint.process_delivery(delivery).await.unwrap();
    assert_eq!(reports.len(), 1);
    assert!(reports[0].denial.is_none());
    assert_eq!(text_of(&bob, message).await, "survives a failed MLS write");
    a.close().await;
}

/// The same fault in a live session: the item is not denied, the session starts over from the
/// cursor, and once the medium works the message arrives like any other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_live_session_recovers_from_a_failed_mls_write() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        bob,
        a,
        space,
        ..
    } = pair(101).await;
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    b.connected(WAIT).await.unwrap();
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;

    let failure = RefuseMlsWrites::on(&bob);
    let id = alice
        .endpoint
        .send_text(space, thread, "arrives after the medium recovers".into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    session_ended(&b).await;
    assert!(bob.endpoint.history_entry(message).await.unwrap().is_none());
    failure.lift();

    common::eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= message.seq
    })
    .await;
    assert_eq!(
        text_of(&bob, message).await,
        "arrives after the medium recovers"
    );
    a.close().await;
    b.close().await;
}

/// Stored facts about the sender that cannot be read are the endpoint's fault, not stale input
/// and not a reason to deny the sender's message.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unreadable_facts_about_the_sender_do_not_deny_its_message() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        bob,
        a,
        space,
        ..
    } = pair(103).await;
    let cursor = bob.endpoint.space_info(space).await.unwrap().cursor;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send_text(space, thread, "read when the facts are".into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    let delivery = items_after(&broker, space, cursor).await.remove(0);

    let database = rusqlite::Connection::open(&bob.db).unwrap();
    database.busy_timeout(Duration::from_secs(5)).unwrap();
    let key = alice.principal.as_bytes().to_vec();
    let facts: Vec<u8> = database
        .query_row(
            "SELECT value FROM sdk_records WHERE kind='peer' AND key=?1",
            [&key],
            |row| row.get(0),
        )
        .unwrap();
    let write = |value: &[u8]| {
        database
            .execute(
                "UPDATE sdk_records SET value=?2 WHERE kind='peer' AND key=?1",
                rusqlite::params![key, value],
            )
            .unwrap();
    };
    write(&[0xff; 4]);
    assert!(
        bob.endpoint
            .process_delivery(delivery.clone())
            .await
            .is_err()
    );
    assert!(bob.endpoint.space_info(space).await.is_err());
    assert!(bob.endpoint.history_entry(message).await.unwrap().is_none());
    write(&facts);
    assert_eq!(bob.endpoint.space_info(space).await.unwrap().cursor, cursor);

    let reports = bob.endpoint.process_delivery(delivery).await.unwrap();
    assert!(reports[0].denial.is_none());
    assert_eq!(text_of(&bob, message).await, "read when the facts are");
    a.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_mls_write_merging_a_commit_does_not_contradict_the_space() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        pki,
        broker,
        alice,
        bob,
        a,
        space,
    } = pair(95).await;
    let carol = Member::enroll(&pki, 97, PrincipalKind::Human).await;
    introduce(&alice, &carol).await;
    introduce(&bob, &carol).await;
    let cursor = bob.endpoint.space_info(space).await.unwrap().cursor;
    let before = bob.endpoint.space_info(space).await.unwrap().epoch;
    let c = BrokerClient::start(carol.endpoint.clone(), broker.connector());
    c.connected(WAIT).await.unwrap();
    join(&pki, &alice, &a, &carol, space).await;

    let items = items_after(&broker, space, cursor).await;
    let at = items
        .iter()
        .position(|item| item.header.statement.op_class == rtk_types::OpClass::Membership)
        .expect("the Add commit");
    for item in items[..at].iter().cloned() {
        bob.endpoint.process_delivery(item).await.unwrap();
    }
    let commit = items[at].clone();

    // The merge writes Bob's group state; the write fails. A commit that cannot be merged here
    // because this endpoint's storage failed is not an invalid commit: the space is not
    // contradicted, the epoch stays, and the commit is not skipped.
    let failure = RefuseMlsWrites::on(&bob);
    assert!(bob.endpoint.process_delivery(commit.clone()).await.is_err());
    let info = bob.endpoint.space_info(space).await.unwrap();
    assert_eq!((info.state, info.epoch), (SpaceState::Active, before));
    failure.lift();

    let reports = bob.endpoint.process_delivery(commit).await.unwrap();
    assert!(reports.iter().all(|report| report.denial.is_none()));
    let info = bob.endpoint.space_info(space).await.unwrap();
    assert_eq!((info.state, info.epoch), (SpaceState::Active, before + 1));
    assert!(info.members.contains(&carol.principal));
    a.close().await;
    c.close().await;
}

/// Scramble the stored MLS state in Bob's database, as a medium returning the wrong bytes would,
/// until the returned handle puts it back.
struct CorruptMlsState(rusqlite::Connection);
impl CorruptMlsState {
    fn on(member: &Member) -> Self {
        let database = rusqlite::Connection::open(&member.db).unwrap();
        database.busy_timeout(Duration::from_secs(5)).unwrap();
        database
            .execute_batch(
                "CREATE TEMP TABLE mls_kv_kept AS SELECT k, v FROM mls_kv;
                 UPDATE mls_kv SET v = x'7b';",
            )
            .unwrap();
        Self(database)
    }
    fn restore(self) {
        self.0
            .execute_batch(
                "UPDATE mls_kv SET v = (SELECT v FROM mls_kv_kept WHERE mls_kv_kept.k = mls_kv.k);",
            )
            .unwrap();
    }
}

/// Opens the sessions of an inner connector and counts them.
struct Counted<C>(C, Arc<AtomicUsize>);
impl<C: Connector> Connector for Counted<C> {
    type Transport = C::Transport;

    async fn connect(&mut self) -> rtk_sdk::Result<(C::Transport, Option<[u8; 32]>)> {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.connect().await
    }
}

/// The status of `client` once it holds (a delivery it cannot apply, a queued message it cannot
/// prepare, or a step of its session it cannot take), and the proof that its driver ended: it let
/// go of its connector, the other holder of `sessions`.
async fn held(client: &BrokerClient, sessions: &Arc<AtomicUsize>) -> ClientStatus {
    let mut status = client.status();
    let held = match tokio::time::timeout(
        Duration::from_secs(60),
        status.wait_for(|status| {
            matches!(
                status,
                ClientStatus::DeliveryHeld { .. }
                    | ClientStatus::SendHeld { .. }
                    | ClientStatus::SessionHeld { .. }
            )
        }),
    )
    .await
    {
        Ok(held) => (*held.unwrap()).clone(),
        Err(_) => panic!(
            "the client kept going: {} sessions",
            sessions.load(Ordering::SeqCst)
        ),
    };
    tokio::time::timeout(WAIT, async {
        while Arc::strong_count(sessions) > 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the driver of a held client ends");
    held
}

/// An item the endpoint keeps failing to apply is not delivered again for ever: after the bound
/// the client holds and says which item, the cursor stays before it, and nothing is denied or
/// skipped. A client started again applies it once the medium works.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_item_that_keeps_failing_to_apply_holds_the_client_before_it() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        bob,
        a,
        space,
        ..
    } = pair(111).await;
    let cursor = bob.endpoint.space_info(space).await.unwrap().cursor;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send_text(space, thread, "held, not skipped".into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();

    let failure = RefuseMlsWrites::on(&bob);
    let sessions = Arc::new(AtomicUsize::new(0));
    let b = BrokerClient::start(
        bob.endpoint.clone(),
        Counted(broker.connector(), sessions.clone()),
    );
    assert_eq!(
        held(&b, &sessions).await,
        ClientStatus::DeliveryHeld {
            space,
            seq: message.seq,
            outcome: Outcome::Failed,
        }
    );
    assert_eq!(
        sessions.load(Ordering::SeqCst),
        MAX_APPLY_ATTEMPTS as usize,
        "one session for each attempt, and no more"
    );
    assert_eq!(bob.endpoint.space_info(space).await.unwrap().cursor, cursor);
    assert!(bob.endpoint.history_entry(message).await.unwrap().is_none());

    failure.lift();
    let c = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    common::eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= message.seq
    })
    .await;
    assert_eq!(text_of(&bob, message).await, "held, not skipped");
    assert!(alice.endpoint.denial(message).await.unwrap().is_none());
    a.close().await;
    b.close().await;
    c.close().await;
}

/// MLS state that is corrupt does not mend between attempts: the client holds at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn corrupt_mls_state_holds_the_client_without_further_attempts() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        bob,
        a,
        space,
        ..
    } = pair(113).await;
    let cursor = bob.endpoint.space_info(space).await.unwrap().cursor;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send_text(space, thread, "held until the state is back".into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();

    let corruption = CorruptMlsState::on(&bob);
    let sessions = Arc::new(AtomicUsize::new(0));
    let b = BrokerClient::start(
        bob.endpoint.clone(),
        Counted(broker.connector(), sessions.clone()),
    );
    assert_eq!(
        held(&b, &sessions).await,
        ClientStatus::DeliveryHeld {
            space,
            seq: message.seq,
            outcome: Outcome::Failed,
        }
    );
    assert_eq!(sessions.load(Ordering::SeqCst), 1);
    assert!(bob.endpoint.space_info(space).await.is_err());
    assert!(bob.endpoint.history_entry(message).await.unwrap().is_none());

    corruption.restore();
    assert_eq!(bob.endpoint.space_info(space).await.unwrap().cursor, cursor);
    let c = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    common::eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= message.seq
    })
    .await;
    assert_eq!(text_of(&bob, message).await, "held until the state is back");
    a.close().await;
    b.close().await;
    c.close().await;
}

/// Damage what Bob's database holds under a kind of record, or under one key, until the handle
/// puts it back: bytes that do not decode (a medium that returns them wrong), or a cell of a
/// type the endpoint's read cannot take (a read of the database that fails).
struct Damage {
    database: rusqlite::Connection,
    kind: &'static str,
    key: Option<Vec<u8>>,
}
impl Damage {
    fn new(
        member: &Member,
        kind: &'static str,
        key: Option<Vec<u8>>,
        value: impl rusqlite::ToSql,
    ) -> Self {
        let database = rusqlite::Connection::open(&member.db).unwrap();
        database.busy_timeout(Duration::from_secs(5)).unwrap();
        database
            .execute_batch("CREATE TEMP TABLE kept(kind, key, value)")
            .unwrap();
        database
            .execute(
                "INSERT INTO kept SELECT kind, key, value FROM sdk_records
                 WHERE kind=?1 AND (?2 IS NULL OR key=?2)",
                rusqlite::params![kind, key],
            )
            .unwrap();
        let changed = database
            .execute(
                "UPDATE sdk_records SET value=?3 WHERE kind=?1 AND (?2 IS NULL OR key=?2)",
                rusqlite::params![kind, key, value],
            )
            .unwrap();
        assert!(changed > 0, "a {kind} record to damage");
        Self {
            database,
            kind,
            key,
        }
    }
    /// Records of `kind` whose bytes do not decode.
    fn undecodable(member: &Member, kind: &'static str) -> Self {
        Self::new(member, kind, None, [0xffu8, 0xff].as_slice())
    }
    /// The record of `kind` under `key`, which the endpoint cannot read from its database.
    fn unreadable(member: &Member, kind: &'static str, key: Vec<u8>) -> Self {
        Self::new(member, kind, Some(key), 0i64)
    }
    fn lift(self) {
        self.database
            .execute(
                "UPDATE sdk_records SET value=(SELECT value FROM kept
                    WHERE kept.kind=sdk_records.kind AND kept.key=sdk_records.key)
                 WHERE kind=?1 AND (?2 IS NULL OR key=?2)",
                rusqlite::params![self.kind, self.key],
            )
            .unwrap();
    }
}

/// The denials Bob's endpoint holds for his clients to report to the senders, and has reported:
/// none while nothing was refused.
fn denials_queued(member: &Member) -> i64 {
    let database = rusqlite::Connection::open(&member.db).unwrap();
    database.busy_timeout(Duration::from_secs(5)).unwrap();
    database
        .query_row(
            "SELECT COUNT(*) FROM sdk_records WHERE kind IN ('denial-out','denial-sent')",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

/// An andon row that no longer decodes is a fault of the endpoint holding it, not a verdict on
/// the control that meets it (§14.5: both controls are mandatory restrictions; §5: a session
/// resumes from the cursor). The control is not denied and not skipped: the cursor stays before
/// it, and once the row reads again it takes effect on top of what the row held.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_corrupt_andon_row_does_not_deny_the_control_that_meets_it() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        bob,
        a,
        space,
        ..
    } = pair(121).await;
    let before = bob.endpoint.space_info(space).await.unwrap().cursor;

    // Bob holds an andon row once he has applied a pause.
    let pause = alice
        .endpoint
        .andon(space, AndonScope::Space, AndonControl::PauseDispatch, true)
        .await
        .unwrap();
    a.wait_accepted(pause, WAIT).await.unwrap();
    let paused = items_after(&broker, space, before).await.remove(0);
    bob.endpoint.process_delivery(paused).await.unwrap();
    let cursor = bob.endpoint.space_info(space).await.unwrap().cursor;
    assert_eq!(
        bob.endpoint.andons(space).await.unwrap(),
        [(
            AndonScope::Space,
            Andon {
                pause_dispatch: true,
                stop_execution: false
            }
        )]
    );

    // The row stops decoding, and a stop reaches Bob.
    let damage = Damage::undecodable(&bob, "andon");
    let stop = alice
        .endpoint
        .andon(space, AndonScope::Space, AndonControl::StopExecution, true)
        .await
        .unwrap();
    a.wait_accepted(stop, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(stop).await.unwrap();
    let stopped = items_after(&broker, space, cursor).await.remove(0);
    let failed = bob.endpoint.process_delivery(stopped.clone()).await;
    assert!(failed.is_err(), "the delivery reports the endpoint's fault");
    assert_eq!(bob.endpoint.space_info(space).await.unwrap().cursor, cursor);
    assert_eq!(bob.endpoint.refusal(message).await.unwrap(), None);
    assert!(bob.endpoint.history_entry(message).await.unwrap().is_none());
    damage.lift();

    // It comes again, and the stop takes effect on top of the pause.
    let reports = bob.endpoint.process_delivery(stopped).await.unwrap();
    assert!(reports[0].denial.is_none());
    assert_eq!(
        bob.endpoint.andons(space).await.unwrap(),
        [(
            AndonScope::Space,
            Andon {
                pause_dispatch: true,
                stop_execution: true
            }
        )]
    );
    a.close().await;
}

/// A failed read of the message a reply quotes is a fault of the endpoint reading it, not a
/// verdict on the reply: nothing is denied, the cursor stays before the reply, and it is applied
/// when it comes again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_read_of_the_quoted_message_does_not_deny_the_reply() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        bob,
        a,
        space,
        ..
    } = pair(123).await;
    let before = bob.endpoint.space_info(space).await.unwrap().cursor;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;

    // Bob holds the original.
    let id = alice
        .endpoint
        .send_text(space, thread, "the quick brown fox".into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let original = alice.endpoint.sent_ref(id).await.unwrap();
    let first = items_after(&broker, space, before).await.remove(0);
    bob.endpoint.process_delivery(first).await.unwrap();
    let cursor = bob.endpoint.space_info(space).await.unwrap().cursor;

    // Reading it fails in Bob's database when the reply that quotes it arrives.
    let id = alice
        .endpoint
        .reply(
            original,
            thread,
            "indeed".into(),
            Some("quick brown".into()),
        )
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let reply = alice.endpoint.sent_ref(id).await.unwrap();
    let quoting = items_after(&broker, space, cursor).await.remove(0);
    let mut key = space.as_bytes().to_vec();
    key.extend_from_slice(&original.seq.0.to_be_bytes());
    let damage = Damage::unreadable(&bob, "message", key);
    let failed = bob.endpoint.process_delivery(quoting.clone()).await;
    assert!(failed.is_err(), "the delivery reports the endpoint's fault");
    assert_eq!(bob.endpoint.space_info(space).await.unwrap().cursor, cursor);
    assert_eq!(bob.endpoint.refusal(reply).await.unwrap(), None);
    assert!(bob.endpoint.history_entry(reply).await.unwrap().is_none());
    damage.lift();

    // It comes again, and the reply is Bob's, undenied.
    let reports = bob.endpoint.process_delivery(quoting).await.unwrap();
    assert!(reports[0].denial.is_none());
    assert_eq!(text_of(&bob, reply).await, "indeed");
    a.close().await;
}

/// A record whose key is not of the shape the endpoint stored it under is a fault of its storage
/// like a record that does not decode, and the call that meets it reports it as one. It is not the
/// `malformed` that tells a caller its input was wrong, and a retry does not mend it: it is the
/// same fault until the record is put back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_andon_key_of_a_shape_it_was_not_stored_in_is_a_fault_of_the_endpoint() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        bob,
        a,
        space,
        ..
    } = pair(149).await;
    let before = bob.endpoint.space_info(space).await.unwrap().cursor;
    let pause = alice
        .endpoint
        .andon(space, AndonScope::Space, AndonControl::PauseDispatch, true)
        .await
        .unwrap();
    a.wait_accepted(pause, WAIT).await.unwrap();
    let paused = items_after(&broker, space, before).await.remove(0);
    bob.endpoint.process_delivery(paused).await.unwrap();

    let database = rusqlite::Connection::open(&bob.db).unwrap();
    database.busy_timeout(Duration::from_secs(5)).unwrap();
    let key: Vec<u8> = database
        .query_row(
            "SELECT key FROM sdk_records WHERE kind = 'andon'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let mut longer = key.clone();
    longer.push(0);
    let rekey = |from: &[u8], to: &[u8]| {
        database
            .execute(
                "UPDATE sdk_records SET key = ?2 WHERE kind = 'andon' AND key = ?1",
                rusqlite::params![from, to],
            )
            .unwrap()
    };
    assert_eq!(rekey(&key, &longer), 1, "the andon row to re-key");
    let error = bob.endpoint.andons(space).await.unwrap_err();
    assert!(matches!(error, SdkError::Store(_)), "{error:?}");
    assert_ne!(error.outcome(), Outcome::Malformed);
    rekey(&longer, &key);
    assert_eq!(bob.endpoint.andons(space).await.unwrap().len(), 1);
    a.close().await;
}

/// A quote is checked against the message it quotes. A target Bob holds and whose body his storage
/// no longer returns cannot be checked against, and that is no reason to take the quote as valid:
/// it is a fault of the endpoint, so the reply waits, nothing is denied, and it is applied, quote
/// checked, when the body reads again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_quoted_message_whose_body_is_missing_does_not_let_the_quote_pass_unchecked() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        bob,
        a,
        space,
        ..
    } = pair(147).await;
    let before = bob.endpoint.space_info(space).await.unwrap().cursor;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send_text(space, thread, "the quick brown fox".into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let original = alice.endpoint.sent_ref(id).await.unwrap();
    let first = items_after(&broker, space, before).await.remove(0);
    bob.endpoint.process_delivery(first).await.unwrap();
    let cursor = bob.endpoint.space_info(space).await.unwrap().cursor;

    let id = alice
        .endpoint
        .reply(
            original,
            thread,
            "indeed".into(),
            Some("quick brown".into()),
        )
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let reply = alice.endpoint.sent_ref(id).await.unwrap();
    let quoting = items_after(&broker, space, cursor).await.remove(0);
    let damage = DamagedBody::missing(&bob, original);
    let failed = bob.endpoint.process_delivery(quoting.clone()).await;
    assert!(failed.is_err(), "the delivery reports the endpoint's fault");
    assert_eq!(bob.endpoint.space_info(space).await.unwrap().cursor, cursor);
    assert_eq!(bob.endpoint.refusal(reply).await.unwrap(), None);
    assert!(bob.endpoint.history_entry(reply).await.unwrap().is_none());
    damage.lift();

    let reports = bob.endpoint.process_delivery(quoting).await.unwrap();
    assert!(reports[0].denial.is_none());
    assert_eq!(text_of(&bob, reply).await, "indeed");
    a.close().await;
}

/// The same holds when the message is dispatched: facts about its sender that cannot be read at
/// that boundary are a fault of the endpoint, so the message is not held and its sender is not
/// told `failed`. It stays pending, and dispatches when the facts read again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dispatch_that_meets_unreadable_facts_leaves_the_message_pending() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        bob,
        a,
        space,
        ..
    } = pair(125).await;
    let cursor = bob.endpoint.space_info(space).await.unwrap().cursor;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send_text(space, thread, "dispatched when the facts are".into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    let delivery = items_after(&broker, space, cursor).await.remove(0);
    bob.endpoint.process_delivery(delivery).await.unwrap();

    let damage = Damage::undecodable(&bob, "peer");
    assert!(bob.endpoint.dispatch(message).await.is_err());
    damage.lift();
    let entry = bob.endpoint.inbox_entry(message).await.unwrap().unwrap();
    assert_eq!(entry.state, InboxState::Pending);

    assert_eq!(
        text_of(&bob, message).await,
        "dispatched when the facts are"
    );
    a.close().await;
}

/// The body Bob stored after opening a message is his own copy: when it no longer opens, that is
/// his storage failing, not the sender's message being malformed. Dispatch does not hold the
/// message, does not tell its sender anything, and leaves it pending; once the copy reads again
/// the message dispatches.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stored_body_that_no_longer_opens_does_not_deny_the_message() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        bob,
        a,
        space,
        ..
    } = pair(127).await;
    let cursor = bob.endpoint.space_info(space).await.unwrap().cursor;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let text = "dispatched when the stored copy opens";
    let id = alice
        .endpoint
        .send_text(space, thread, text.into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    let delivery = items_after(&broker, space, cursor).await.remove(0);
    bob.endpoint.process_delivery(delivery).await.unwrap();
    assert_eq!(denials_queued(&bob), 0);

    // The stored bytes stop decoding.
    let damage = DamagedBody::new(&bob, message, |bytes| *bytes = vec![0xff, 0xff]);
    assert!(
        bob.endpoint.dispatch(message).await.is_err(),
        "the dispatch reports the endpoint's fault"
    );
    let entry = bob.endpoint.inbox_entry(message).await.unwrap().unwrap();
    assert_eq!(entry.state, InboxState::Pending);
    assert_eq!(denials_queued(&bob), 0, "nothing goes to the sender");
    damage.lift();

    assert_eq!(text_of(&bob, message).await, text);
    assert_eq!(denials_queued(&bob), 0);
    a.close().await;
}

/// The same holds when the stored body is missing. A burn leaves its record (the message turns
/// burned, and the entry settles), so a valid copy whose body storage does not return is no burn:
/// dispatch does not settle the message as burned before delivery, which it would stay after the
/// body came back, and does not tell its sender anything. The message stays pending, and
/// dispatches once the body reads again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stored_body_that_is_missing_does_not_burn_the_message() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        bob,
        a,
        space,
        ..
    } = pair(129).await;
    let cursor = bob.endpoint.space_info(space).await.unwrap().cursor;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let text = "dispatched when the stored copy is back";
    let id = alice
        .endpoint
        .send_text(space, thread, text.into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    let delivery = items_after(&broker, space, cursor).await.remove(0);
    bob.endpoint.process_delivery(delivery).await.unwrap();
    assert_eq!(denials_queued(&bob), 0);

    let damage = DamagedBody::missing(&bob, message);
    assert!(
        bob.endpoint.dispatch(message).await.is_err(),
        "the dispatch reports the endpoint's fault"
    );
    let entry = bob.endpoint.inbox_entry(message).await.unwrap().unwrap();
    assert_eq!(entry.state, InboxState::Pending);
    assert_eq!(denials_queued(&bob), 0, "nothing goes to the sender");
    damage.lift();

    assert_eq!(text_of(&bob, message).await, text);
    assert_eq!(denials_queued(&bob), 0);
    a.close().await;
}

/// PRD P8 and §6.4: an inbox entry proves that its message was held. Losing that local record
/// leaves the entry pending, queues no denial, and allows dispatch when storage reads again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_missing_held_message_record_does_not_deny_dispatch() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        bob,
        a,
        space,
        ..
    } = pair(133).await;
    let cursor = bob.endpoint.space_info(space).await.unwrap().cursor;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let text = "dispatch after the message record returns";
    let id = alice
        .endpoint
        .send_text(space, thread, text.into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    bob.endpoint
        .process_delivery(items_after(&broker, space, cursor).await.remove(0))
        .await
        .unwrap();
    assert_eq!(denials_queued(&bob), 0);

    let damage = DamagedBody::record_missing(&bob, message);
    let error = bob.endpoint.dispatch(message).await.unwrap_err();
    assert!(matches!(error, SdkError::Store(_)), "{error:?}");
    assert_eq!(
        bob.endpoint
            .inbox_entry(message)
            .await
            .unwrap()
            .unwrap()
            .state,
        InboxState::Pending
    );
    assert_eq!(denials_queued(&bob), 0);
    damage.lift();
    assert_eq!(text_of(&bob, message).await, text);
    assert_eq!(denials_queued(&bob), 0);

    let unknown = MessageRef {
        seq: Seq(u64::MAX),
        ..message
    };
    assert_eq!(
        bob.endpoint.dispatch(unknown).await.unwrap_err().outcome(),
        Outcome::NotFound
    );
    a.close().await;
}

/// PRD P8 and §14.8: validating a derived message must not turn damage to an already held
/// source into a durable verdict on the new message or move its receiver past that message.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_lineage_source_body_does_not_deny_the_derived_message() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        bob,
        a,
        space,
        ..
    } = pair(173).await;
    let cursor = bob.endpoint.space_info(space).await.unwrap().cursor;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send_text(space, thread, "source of lineage".into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let source = alice.endpoint.sent_ref(id).await.unwrap();
    bob.endpoint
        .process_delivery(items_after(&broker, space, cursor).await.remove(0))
        .await
        .unwrap();
    let mut compose = rtk_sdk::Compose::new(
        space,
        thread,
        rtk_proto::Payload::Text(rtk_proto::TextPayload {
            text: "derived from the source".into(),
            supersedes: None,
        }),
    );
    compose.derived_from.insert(source);
    let id = alice.endpoint.send(compose).await.unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    let delivery = items_after(&broker, space, source.seq).await.remove(0);
    let damage = DamagedBody::missing(&bob, source);
    let error = bob
        .endpoint
        .process_delivery(delivery.clone())
        .await
        .unwrap_err();
    assert!(matches!(error, SdkError::Store(_)), "{error:?}");
    assert_eq!(
        bob.endpoint.space_info(space).await.unwrap().cursor,
        source.seq
    );
    assert_eq!(denials_queued(&bob), 0);
    damage.lift();
    let reports = bob.endpoint.process_delivery(delivery).await.unwrap();
    assert!(
        reports
            .iter()
            .any(|report| report.message == message && report.denial.is_none())
    );
    assert_eq!(text_of(&bob, message).await, "derived from the source");
    a.close().await;
}

/// A message queued for a delegate of the gateway, behind the attribution the gateway sends
/// ahead of it, on an endpoint with no client to send it. Returns the message and the delegate.
async fn queued_for_a_delegate(alice: &Member, space: SpaceId) -> (OutboxId, PrincipalId) {
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let token = alice
        .endpoint
        .grant_capability(
            space,
            alice.endpoint.device_key(),
            BTreeSet::from([Right::new("send").unwrap()]),
            DurationMs::from_mins(30),
        )
        .await
        .unwrap();
    let principal = PrincipalId::from_bytes([73; 16]);
    alice
        .endpoint
        .set_delegate_revoked(principal, false)
        .await
        .unwrap();
    let delegate = alice.endpoint.delegate(DelegateContext::new(
        principal,
        CapabilityToken::from_bytes(token.0.clone()).unwrap(),
        alice.endpoint.device_key(),
        true,
        RequestId::from_bytes([74; 16]),
    ));
    let id = delegate
        .send_text(space, thread, "sent for a delegate".into())
        .await
        .unwrap();
    (id, principal)
}

/// A queued message fails for a verdict on it, never for a fault of the endpoint that holds it.
/// The gateway's standing record for a delegate that cannot be read, and that no retry mends, is
/// such a fault: the message is not failed `policy-denied` and nobody is told anything. The
/// client holds at once and says which message; the message stays queued and durable, and a
/// client started again sends it once the record reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_delegate_record_does_not_fail_the_queued_message() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        bob,
        a,
        space,
        ..
    } = pair(131).await;
    // Nothing is sent while the gateway's message is queued.
    a.close().await;
    let (id, _) = queued_for_a_delegate(&alice, space).await;

    // The record stops decoding, and a client takes up the outbox: it meets the fault when it
    // gates the message, after the attribution it sends ahead of it, and holds there.
    let damage = Damage::undecodable(&alice, "delegate-revoked");
    let sessions = Arc::new(AtomicUsize::new(0));
    let a = BrokerClient::start(
        alice.endpoint.clone(),
        Counted(broker.connector(), sessions.clone()),
    );
    assert_eq!(
        held(&a, &sessions).await,
        ClientStatus::SendHeld {
            space: Some(space),
            entry: Some(id),
            outcome: Outcome::Failed,
        }
    );
    assert_eq!(
        sessions.load(Ordering::SeqCst),
        1,
        "a fault that does not mend is not tried again"
    );
    assert_eq!(
        alice.endpoint.outbox_status(id).await.unwrap(),
        OutboxStatus::Queued
    );

    // The record reads again, and a client started again sends the message.
    damage.lift();
    let b = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    b.wait_accepted(id, WAIT).await.unwrap();
    assert_eq!(denials_queued(&alice), 0);
    assert_eq!(denials_queued(&bob), 0);
    a.close().await;
    b.close().await;
}

/// A message the endpoint keeps failing to prepare is not prepared again for ever (§10.1: retries
/// are bounded): after the bound the client holds and says which message, nothing is failed or
/// told to anyone, and the message stays queued. A client started again sends it once the medium
/// works.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_that_keeps_failing_to_prepare_holds_the_client_after_the_bound() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        bob,
        a,
        space,
        ..
    } = pair(149).await;
    a.close().await;
    let (id, principal) = queued_for_a_delegate(&alice, space).await;

    // The record cannot be read from the database, today and the next time.
    let damage = Damage::unreadable(&alice, "delegate-revoked", principal.as_bytes().to_vec());
    let sessions = Arc::new(AtomicUsize::new(0));
    let a = BrokerClient::start(
        alice.endpoint.clone(),
        Counted(broker.connector(), sessions.clone()),
    );
    assert_eq!(
        held(&a, &sessions).await,
        ClientStatus::SendHeld {
            space: Some(space),
            entry: Some(id),
            outcome: Outcome::Failed,
        }
    );
    assert_eq!(
        sessions.load(Ordering::SeqCst),
        MAX_APPLY_ATTEMPTS as usize,
        "one session for each attempt, and no more"
    );
    assert_eq!(
        alice.endpoint.outbox_status(id).await.unwrap(),
        OutboxStatus::Queued
    );
    assert_eq!(denials_queued(&alice), 0);

    damage.lift();
    let b = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    b.wait_accepted(id, WAIT).await.unwrap();
    assert_eq!(denials_queued(&bob), 0);
    a.close().await;
    b.close().await;
}

/// The same bound holds when the message is prepared and only its frame cannot be made: every
/// session prepares it, so the count must outlast a preparation that succeeds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_that_cannot_be_put_in_a_frame_holds_the_client_after_the_bound() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        bob,
        a,
        space,
        ..
    } = pair(151).await;
    a.close().await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send_text(space, thread, "framed when the record reads".into())
        .await
        .unwrap();

    // The record the framing of this message reads is of a type the database cannot return.
    let database = rusqlite::Connection::open(&alice.db).unwrap();
    database.busy_timeout(Duration::from_secs(5)).unwrap();
    database
        .execute(
            "INSERT INTO sdk_records(kind, key, value) VALUES ('automatic-self-remove', ?1, 0)",
            [id.0.as_slice()],
        )
        .unwrap();
    let sessions = Arc::new(AtomicUsize::new(0));
    let a = BrokerClient::start(
        alice.endpoint.clone(),
        Counted(broker.connector(), sessions.clone()),
    );
    assert_eq!(
        held(&a, &sessions).await,
        ClientStatus::SendHeld {
            space: Some(space),
            entry: Some(id),
            outcome: Outcome::Failed,
        }
    );
    assert_eq!(
        sessions.load(Ordering::SeqCst),
        MAX_APPLY_ATTEMPTS as usize,
        "one session for each attempt, and no more"
    );
    assert_eq!(
        alice.endpoint.outbox_status(id).await.unwrap(),
        OutboxStatus::Queued
    );

    database
        .execute(
            "DELETE FROM sdk_records WHERE kind='automatic-self-remove' AND key=?1",
            [id.0.as_slice()],
        )
        .unwrap();
    let b = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    b.wait_accepted(id, WAIT).await.unwrap();
    assert_eq!(denials_queued(&bob), 0);
    a.close().await;
    b.close().await;
}

/// The records of one kind that a member's database holds.
fn queued(member: &Member, kind: &str) -> i64 {
    let database = rusqlite::Connection::open(&member.db).unwrap();
    database.busy_timeout(Duration::from_secs(5)).unwrap();
    database
        .query_row(
            "SELECT COUNT(*) FROM sdk_records WHERE kind=?1",
            [kind],
            |row| row.get(0),
        )
        .unwrap()
}

/// A failpoint that stays set until it is dropped, so that a test that fails does not leave it set
/// for the tests after it.
struct Armed(&'static str);
impl Armed {
    fn new(name: &'static str) -> Self {
        failpoints::set(name, Action::Error);
        Self(name)
    }
}
impl Drop for Armed {
    fn drop(&mut self) {
        failpoints::remove(self.0);
    }
}

/// What an endpoint owes the broker, its receipts and the typed denials of what it refused, is
/// reported by its client and cleared once sent. When the endpoint keeps failing to read it the
/// client does not try for ever (§10.1: retries are bounded): after the bound it holds and names
/// the step, and everything owed stays queued and durable. A client started again reports it: the
/// broker has the receipts and the sender learns of the denial.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reports_that_keep_failing_to_be_read_hold_the_client_after_the_bound() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        bob,
        a,
        space,
        ..
    } = pair(161).await;
    let cursor = bob.endpoint.space_info(space).await.unwrap().cursor;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let mut sent = Vec::new();
    for text in ["refused", "received"] {
        let id = alice
            .endpoint
            .send_text(space, thread, text.into())
            .await
            .unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        sent.push(alice.endpoint.sent_ref(id).await.unwrap());
    }
    // Bob's endpoint takes both in, the first with its ciphertext corrupted on the way: it owes
    // the broker receipts, and the sender a denial.
    let mut items = items_after(&broker, space, cursor).await;
    let middle = items[0].mls.len() / 2;
    items[0].mls[middle] ^= 0x01;
    let mut denial = None;
    for item in items {
        for report in bob.endpoint.process_delivery(item).await.unwrap() {
            denial = denial.or(report.denial);
        }
    }
    let denial = denial.expect("the first message is refused");
    let owed = queued(&bob, "receipt-out");
    assert!(owed > 0);
    assert_eq!(queued(&bob, "denial-out"), 1);
    let received = broker.receipts();

    // The receipts can no longer be read from the database, and the denial is read with them.
    let damage = Damage::new(&bob, "receipt-out", None, 0i64);
    let sessions = Arc::new(AtomicUsize::new(0));
    let b = BrokerClient::start(
        bob.endpoint.clone(),
        Counted(broker.connector(), sessions.clone()),
    );
    assert_eq!(
        held(&b, &sessions).await,
        ClientStatus::SessionHeld {
            step: SessionStep::Reports,
            outcome: Outcome::Failed,
        }
    );
    assert_eq!(
        sessions.load(Ordering::SeqCst),
        MAX_APPLY_ATTEMPTS as usize,
        "one session for each attempt, and no more"
    );
    // Nothing was reported, and nothing owed was dropped.
    assert_eq!(queued(&bob, "receipt-out"), owed);
    assert_eq!(queued(&bob, "denial-out"), 1);
    assert_eq!(alice.endpoint.denial(sent[0]).await.unwrap(), None);

    damage.lift();
    let c = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    common::eventually(&alice.endpoint, || async {
        alice.endpoint.denial(sent[0]).await.unwrap() == Some(denial.outcome.clone())
    })
    .await;
    common::eventually(&bob.endpoint, || async {
        queued(&bob, "receipt-out") == 0 && queued(&bob, "denial-out") == 0
    })
    .await;
    assert!(broker.receipts() >= received + owed as u64);
    assert_eq!(alice.endpoint.denial(sent[1]).await.unwrap(), None);
    a.close().await;
    b.close().await;
    c.close().await;
}

/// The same bound holds on the first step of a session, which reads the spaces the endpoint
/// holds: an endpoint that keeps failing to read them does not reconnect for ever. The client
/// holds after the bound and names the step, what is queued stays queued, and a client started
/// again sends it once the spaces read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn spaces_that_keep_failing_to_be_read_hold_the_client_after_the_bound() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        bob,
        a,
        space,
        ..
    } = pair(171).await;
    a.close().await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send_text(space, thread, "sent when the space reads".into())
        .await
        .unwrap();

    // The record of the space can no longer be read from the database.
    let damage = Damage::unreadable(&alice, "space", space.as_bytes().to_vec());
    let sessions = Arc::new(AtomicUsize::new(0));
    let a = BrokerClient::start(
        alice.endpoint.clone(),
        Counted(broker.connector(), sessions.clone()),
    );
    assert_eq!(
        held(&a, &sessions).await,
        ClientStatus::SessionHeld {
            step: SessionStep::Start,
            outcome: Outcome::Failed,
        }
    );
    assert_eq!(
        sessions.load(Ordering::SeqCst),
        MAX_APPLY_ATTEMPTS as usize,
        "one session for each attempt, and no more"
    );
    assert_eq!(
        alice.endpoint.outbox_status(id).await.unwrap(),
        OutboxStatus::Queued
    );

    damage.lift();
    let b = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    b.wait_accepted(id, WAIT).await.unwrap();
    assert_eq!(denials_queued(&bob), 0);
    a.close().await;
    b.close().await;
}

/// The same bound holds on resuming the spaces from their cursors. A resume that keeps failing
/// does not end session after session for ever: the client holds after the bound and names the
/// step, the cursor stays where it was, what is queued stays queued, and a client started again
/// resumes, takes in what the broker has for it and sends what it queued.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_resume_that_keeps_failing_holds_the_client_after_the_bound() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        bob,
        a,
        space,
        ..
    } = pair(181).await;
    let cursor = bob.endpoint.space_info(space).await.unwrap().cursor;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send_text(space, thread, "for Bob when he resumes".into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    // Alice's client would meet the failure as well.
    a.close().await;
    let queued_id = bob
        .endpoint
        .send_text(space, thread, "queued while held".into())
        .await
        .unwrap();

    let failure = Armed::new("client.resume");
    let sessions = Arc::new(AtomicUsize::new(0));
    let b = BrokerClient::start(
        bob.endpoint.clone(),
        Counted(broker.connector(), sessions.clone()),
    );
    assert_eq!(
        held(&b, &sessions).await,
        ClientStatus::SessionHeld {
            step: SessionStep::Resume,
            outcome: Outcome::Failed,
        }
    );
    assert_eq!(
        sessions.load(Ordering::SeqCst),
        MAX_APPLY_ATTEMPTS as usize,
        "one session for each attempt, and no more"
    );
    assert_eq!(bob.endpoint.space_info(space).await.unwrap().cursor, cursor);
    assert_eq!(
        bob.endpoint.outbox_status(queued_id).await.unwrap(),
        OutboxStatus::Queued
    );

    drop(failure);
    let c = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    c.wait_accepted(queued_id, WAIT).await.unwrap();
    common::eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= message.seq
    })
    .await;
    assert_eq!(text_of(&bob, message).await, "for Bob when he resumes");
    b.close().await;
    c.close().await;
}

/// Opens connections that are dead on arrival, `dead` of them, and then the inner connector's.
struct DeadFirst<C> {
    inner: C,
    dead: usize,
}
impl<C: Connector<Transport = rtk_proto::MemoryTransport>> Connector for DeadFirst<C> {
    type Transport = rtk_proto::MemoryTransport;

    async fn connect(&mut self) -> rtk_sdk::Result<(rtk_proto::MemoryTransport, Option<[u8; 32]>)> {
        if self.dead == 0 {
            return self.inner.connect().await;
        }
        self.dead -= 1;
        let (client, _server) = rtk_proto::MemoryTransport::pair(8, rtk_proto::MAX_FRAME_LEN);
        Ok((client, None))
    }
}

/// A connection that fails is no fault of the endpoint: the bound on a session's steps does not
/// count it however often it fails, and the client connects once the broker is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connections_that_keep_failing_do_not_hold_the_client() {
    let _serial = FAILPOINTS.lock().await;
    let Pair { broker, bob, a, .. } = pair(191).await;
    a.close().await;
    // The bound is passed, and the client still goes on.
    let b = BrokerClient::start(
        bob.endpoint.clone(),
        DeadFirst {
            inner: broker.connector(),
            dead: MAX_APPLY_ATTEMPTS as usize + 1,
        },
    );
    b.connected(Duration::from_secs(60)).await.unwrap();
    b.close().await;
}

/// A transport on which the broker refuses every message sent over it: the sends never reach the
/// broker, and each is answered with a refusal, the outcomes in turn, counted across sessions.
struct Refusing<T> {
    inner: T,
    answers: std::collections::VecDeque<(tokio::time::Instant, rtk_proto::Frame)>,
    replies: Arc<Refusals>,
}
impl<T: rtk_proto::FrameTransport> rtk_proto::FrameTransport for Refusing<T> {
    fn max_frame_len(&self) -> usize {
        self.inner.max_frame_len()
    }

    async fn send(&mut self, frame: rtk_proto::Frame) -> Result<(), rtk_proto::TransportError> {
        if rtk_sdk::SessionBatch::is(&frame) {
            let batch = rtk_sdk::SessionBatch::open(&frame).unwrap();
            let sends: Vec<u64> = batch
                .statement
                .frames
                .iter()
                .filter(|frame| frame.is::<rtk_proto::SendMessage>())
                .map(|frame| frame.corr)
                .collect();
            if !sends.is_empty() {
                if !self.answers.is_empty() {
                    self.replies.overlap.store(true, Ordering::SeqCst);
                }
                let due = tokio::time::Instant::now() + self.replies.delay;
                for corr in sends {
                    let turn = self.replies.sent.fetch_add(1, Ordering::SeqCst);
                    let sequence = &self.replies.sequence;
                    let mut reply = rtk_broker::refusal(&sequence[turn % sequence.len()]);
                    reply.corr = corr;
                    self.answers.push_back((due, reply));
                }
                return Ok(());
            }
        }
        self.inner.send(frame).await
    }

    async fn recv(&mut self) -> Result<rtk_proto::Frame, rtk_proto::TransportError> {
        if let Some((due, _)) = self.answers.front()
            && *due > tokio::time::Instant::now()
        {
            tokio::time::sleep_until(*due).await;
        }
        if let Some((_, answer)) = self.answers.pop_front() {
            return Ok(answer);
        }
        self.inner.recv().await
    }
}

/// Keep the response sequence and counts across reconnects.
#[derive(Default)]
struct Refusals {
    sequence: Vec<rtk_broker::BrokerError>,
    delay: Duration,
    sent: AtomicUsize,
    overlap: AtomicBool,
}
struct RefusingBroker<C>(C, Arc<Refusals>);
impl<C> RefusingBroker<C> {
    fn denied(connector: C) -> Self {
        Self(
            connector,
            Arc::new(Refusals {
                sequence: vec![rtk_broker::BrokerError::Refused(Outcome::PolicyDenied)],
                ..Default::default()
            }),
        )
    }
}
impl<C: Connector> Connector for RefusingBroker<C> {
    type Transport = Refusing<C::Transport>;

    async fn connect(&mut self) -> rtk_sdk::Result<(Self::Transport, Option<[u8; 32]>)> {
        let (inner, exporter) = self.0.connect().await?;
        let transport = Refusing {
            inner,
            answers: Default::default(),
            replies: self.1.clone(),
        };
        Ok((transport, exporter))
    }
}

/// Make the write that settles a refused message fail inside a member's database, as a failing
/// medium would, until the returned handle lifts it: the message leaves the open outbox.
struct RefuseOutboxClose(rusqlite::Connection);
impl RefuseOutboxClose {
    fn on(member: &Member) -> Self {
        let database = rusqlite::Connection::open(&member.db).unwrap();
        database.busy_timeout(Duration::from_secs(5)).unwrap();
        database
            .execute_batch(
                "CREATE TRIGGER refuse_outbox_close BEFORE DELETE ON sdk_records
                    WHEN OLD.kind = 'outbox-open'
                    BEGIN SELECT RAISE(ABORT, 'medium failure'); END;",
            )
            .unwrap();
        Self(database)
    }
    fn lift(self) {
        self.0
            .execute_batch("DROP TRIGGER refuse_outbox_close;")
            .unwrap();
    }
}

/// A message the broker refuses is failed with the broker's verdict, and recording that is a
/// write to the endpoint's own storage. When the write keeps failing the message is not sent and
/// refused again for ever (§10.1: retries are bounded): after the bound the client holds and says
/// which message, the message stays queued (it is not failed, nor is anyone told), and a client
/// started again records the refusal once the medium works.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_that_cannot_be_recorded_holds_the_client_after_the_bound() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        a,
        space,
        ..
    } = pair(201).await;
    a.close().await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send_text(space, thread, "refused by the broker".into())
        .await
        .unwrap();

    let failure = RefuseOutboxClose::on(&alice);
    let sessions = Arc::new(AtomicUsize::new(0));
    let a = BrokerClient::start(
        alice.endpoint.clone(),
        Counted(RefusingBroker::denied(broker.connector()), sessions.clone()),
    );
    assert_eq!(
        held(&a, &sessions).await,
        ClientStatus::SendHeld {
            space: None,
            entry: Some(id),
            outcome: Outcome::Failed,
        }
    );
    assert_eq!(
        sessions.load(Ordering::SeqCst),
        MAX_APPLY_ATTEMPTS as usize,
        "one session for each attempt, and no more"
    );
    assert_eq!(
        alice.endpoint.outbox_status(id).await.unwrap(),
        OutboxStatus::Queued
    );

    failure.lift();
    let b = BrokerClient::start(
        alice.endpoint.clone(),
        RefusingBroker::denied(broker.connector()),
    );
    common::eventually(&alice.endpoint, || async {
        alice.endpoint.outbox_status(id).await.unwrap()
            == OutboxStatus::Failed(Outcome::PolicyDenied)
    })
    .await;
    a.close().await;
    b.close().await;
}

/// The bound counts the refusals that could not be recorded, and only a recorded refusal ends the
/// count. A broker that answers `overloaded` between them records nothing: the message goes again,
/// and the refusal it meets next is still one more that cannot be recorded. So the client holds
/// after the bound, however the broker interleaves its retryable answers, instead of sending the
/// message for ever (§10.1: retries are bounded).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refusals_that_cannot_be_recorded_hold_the_client_between_retryable_answers() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        a,
        space,
        ..
    } = pair(203).await;
    a.close().await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send_text(space, thread, "refused, and refused again".into())
        .await
        .unwrap();

    let failure = RefuseOutboxClose::on(&alice);
    let sessions = Arc::new(AtomicUsize::new(0));
    let replies = Arc::new(Refusals {
        sequence: vec![
            rtk_broker::BrokerError::Refused(Outcome::PolicyDenied),
            rtk_broker::BrokerError::Refused(Outcome::Overloaded),
        ],
        // Hold the reply across maintenance to expose a premature retransmission.
        delay: Duration::from_millis(150),
        ..Default::default()
    });
    let refusing = RefusingBroker(broker.connector(), replies.clone());
    let a = BrokerClient::start(alice.endpoint.clone(), Counted(refusing, sessions.clone()));
    assert_eq!(
        held(&a, &sessions).await,
        ClientStatus::SendHeld {
            space: None,
            entry: Some(id),
            outcome: Outcome::Failed,
        }
    );
    assert!(
        !replies.overlap.load(Ordering::SeqCst),
        "resent before the prior reply"
    );
    // A refusal for each attempt, and the answers between them: no more.
    assert_eq!(
        replies.sent.load(Ordering::SeqCst),
        2 * MAX_APPLY_ATTEMPTS as usize - 1
    );
    assert_eq!(
        alice.endpoint.outbox_status(id).await.unwrap(),
        OutboxStatus::Queued
    );

    failure.lift();
    let b = BrokerClient::start(
        alice.endpoint.clone(),
        RefusingBroker::denied(broker.connector()),
    );
    common::eventually(&alice.endpoint, || async {
        alice.endpoint.outbox_status(id).await.unwrap()
            == OutboxStatus::Failed(Outcome::PolicyDenied)
    })
    .await;
    a.close().await;
    b.close().await;
}

/// A record of `kind` that does not decode, planted in a member's database until the handle takes
/// it out.
struct PlantedRecord {
    database: rusqlite::Connection,
    kind: &'static str,
    key: Vec<u8>,
}
impl PlantedRecord {
    fn undecodable(member: &Member, kind: &'static str, space: SpaceId) -> Self {
        let database = rusqlite::Connection::open(&member.db).unwrap();
        database.busy_timeout(Duration::from_secs(5)).unwrap();
        let key = [space.as_bytes().as_slice(), &[0xff; 4]].concat();
        database
            .execute(
                "INSERT INTO sdk_records(kind, key, value) VALUES (?1, ?2, x'ffff')",
                rusqlite::params![kind, key],
            )
            .unwrap();
        Self {
            database,
            kind,
            key,
        }
    }
    fn lift(self) {
        self.database
            .execute(
                "DELETE FROM sdk_records WHERE kind=?1 AND key=?2",
                rusqlite::params![self.kind, self.key],
            )
            .unwrap();
    }
}

/// A member's removal of itself from a space is queued on the client's pass over the outbox, by
/// the peer that stays. A record of leave requests that does not decode is a fault of the
/// endpoint's own storage: the pass does not queue the removal, and goes on for the rest, but it
/// is no success. Corrupt records do not mend between tries, so the client holds after that pass,
/// saying which space, with the queued message untouched; started again once the record is
/// repaired, it sends the message.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leave_request_that_cannot_be_read_holds_the_client() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        a,
        space,
        ..
    } = pair(205).await;
    a.close().await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send_text(space, thread, "waits for the record".into())
        .await
        .unwrap();

    let planted = PlantedRecord::undecodable(&alice, "incoming-space-leave", space);
    let sessions = Arc::new(AtomicUsize::new(0));
    let a = BrokerClient::start(
        alice.endpoint.clone(),
        Counted(broker.connector(), sessions.clone()),
    );
    let status = held(&a, &sessions).await;
    assert!(
        matches!(
            status,
            ClientStatus::SendHeld {
                space: Some(_),
                entry: None,
                outcome: Outcome::Failed,
            }
        ),
        "{status:?}"
    );
    assert_eq!(sessions.load(Ordering::SeqCst), 1, "no retry mends it");
    assert_eq!(
        alice.endpoint.outbox_status(id).await.unwrap(),
        OutboxStatus::Queued
    );

    planted.lift();
    let b = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    b.wait_accepted(id, WAIT).await.unwrap();
    a.close().await;
    b.close().await;
}

/// The same when the failure is the medium's and may pass: a write that fails while the removal of
/// a member who left is queued is rolled back whole, and the pass goes on, so the other spaces
/// still send. The failure is counted all the same, and after the bound the client holds. A client
/// started once the medium works queues the removal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_self_remove_that_keeps_failing_to_be_queued_holds_the_client_after_the_bound() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        pki,
        broker,
        alice,
        bob,
        a,
        space,
    } = pair(207).await;
    a.close().await;
    // Bob asks to leave, and Alice has his request.
    let cursor = alice.endpoint.space_info(space).await.unwrap().cursor;
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    let leave = bob.endpoint.request_space_leave(space).await.unwrap();
    b.wait_accepted(leave, WAIT).await.unwrap();
    b.close().await;
    for delivery in items_after(&broker, space, cursor).await {
        alice.endpoint.process_delivery(delivery).await.unwrap();
    }
    // Another space of Alice's has a message waiting.
    let other = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let other_thread = alice.endpoint.space_info(other).await.unwrap().main_thread;
    let waiting = alice
        .endpoint
        .send_text(other, other_thread, "another space sends".into())
        .await
        .unwrap();

    let database = rusqlite::Connection::open(&alice.db).unwrap();
    database.busy_timeout(Duration::from_secs(5)).unwrap();
    database
        .execute_batch(
            "CREATE TRIGGER fail_self_remove BEFORE INSERT ON sdk_records
             WHEN NEW.kind = 'automatic-self-remove'
             BEGIN SELECT RAISE(ABORT, 'medium failure'); END;",
        )
        .unwrap();
    let sessions = Arc::new(AtomicUsize::new(0));
    let a = BrokerClient::start(
        alice.endpoint.clone(),
        Counted(broker.connector(), sessions.clone()),
    );
    // The other space goes on sending while the failures are counted.
    a.wait_accepted(waiting, WAIT).await.unwrap();
    assert_eq!(
        held(&a, &sessions).await,
        ClientStatus::SendHeld {
            space: Some(space),
            entry: None,
            outcome: Outcome::Failed,
        }
    );
    assert_eq!(
        sessions.load(Ordering::SeqCst),
        MAX_APPLY_ATTEMPTS as usize,
        "one session for each attempt, and no more"
    );

    database
        .execute_batch("DROP TRIGGER fail_self_remove")
        .unwrap();
    assert!(
        alice
            .endpoint
            .outbox_batch(128)
            .await
            .unwrap()
            .iter()
            .any(|(_, message)| {
                message.header.statement.space == space
                    && message.header.statement.op_class == rtk_types::OpClass::Membership
            }),
        "the removal is queued once the medium works"
    );
    a.close().await;
}

/// A message queued in the space of a member who left is prepared on the way to queueing the
/// member's removal. A queued message whose body the storage no longer returns is a fault of the
/// endpoint's own storage, not a verdict on the message or on the removal: the pass does not queue
/// the removal, and it is no success. It is counted like the others, so the client holds after the
/// pass, saying which space, with the message still queued; started again once the body reads, it
/// sends the message (§10.1: retries are bounded).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_queued_body_that_is_missing_holds_the_client_when_a_self_removal_is_queued() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        bob,
        a,
        space,
        ..
    } = pair(209).await;
    a.close().await;
    // Bob asks to leave, and Alice has his request.
    let cursor = alice.endpoint.space_info(space).await.unwrap().cursor;
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    let leave = bob.endpoint.request_space_leave(space).await.unwrap();
    b.wait_accepted(leave, WAIT).await.unwrap();
    b.close().await;
    for delivery in items_after(&broker, space, cursor).await {
        alice.endpoint.process_delivery(delivery).await.unwrap();
    }
    // A message of Alice's waits in the same space, and the body it keeps is gone.
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send_text(space, thread, "waits for its body".into())
        .await
        .unwrap();
    let damage = DamagedBody::pending_missing(&alice);

    let sessions = Arc::new(AtomicUsize::new(0));
    let a = BrokerClient::start(
        alice.endpoint.clone(),
        Counted(broker.connector(), sessions.clone()),
    );
    let status = held(&a, &sessions).await;
    assert!(
        matches!(
            status,
            ClientStatus::SendHeld {
                space: Some(_),
                entry: None,
                outcome: Outcome::Failed,
            }
        ),
        "{status:?}"
    );
    assert_eq!(sessions.load(Ordering::SeqCst), 1, "no retry mends it");
    assert_eq!(
        alice.endpoint.outbox_status(id).await.unwrap(),
        OutboxStatus::Queued
    );

    damage.lift();
    let b = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    b.wait_accepted(id, WAIT).await.unwrap();
    a.close().await;
    b.close().await;
}

/// A control whose effect cannot be applied is void: the message stays in the history without it.
/// That is a verdict on the control. A control that meets a record this endpoint cannot read is
/// not void, whatever it would have done: the delivery rolls back, the cursor stays before it, and
/// when it comes again the control takes effect, instead of leaving this member for good on the
/// version of the role it held.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_control_that_meets_unreadable_state_is_not_void() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        bob,
        a,
        space,
        ..
    } = pair(137).await;
    let worker = || "worker".to_owned();
    let write = |expected, rights: &[&str]| RoleWrite {
        role: worker(),
        expected: Generation(expected),
        rights: rights.iter().map(|r| Right::new(*r).unwrap()).collect(),
        constraints: BTreeSet::new(),
        holders: BTreeSet::new(),
        parents: Vec::new(),
        expires: None,
        reason: "named role".into(),
        stop: BTreeSet::new(),
    };

    // Bob holds version 1 of a role.
    let cursor = bob.endpoint.space_info(space).await.unwrap().cursor;
    let created = alice
        .endpoint
        .write_role(space, write(0, &["send"]), RoleMutation::Create)
        .await
        .unwrap();
    a.wait_accepted(created, WAIT).await.unwrap();
    let first = items_after(&broker, space, cursor).await.remove(0);
    bob.endpoint.process_delivery(first).await.unwrap();
    assert_eq!(
        bob.endpoint
            .role_record(space, worker())
            .await
            .unwrap()
            .version,
        Generation(1)
    );

    // Its record stops reading when the edit that replaces it reaches him.
    let cursor = bob.endpoint.space_info(space).await.unwrap().cursor;
    let edited = alice
        .endpoint
        .write_role(space, write(1, &["send", "claim"]), RoleMutation::Edit)
        .await
        .unwrap();
    a.wait_accepted(edited, WAIT).await.unwrap();
    let edit = items_after(&broker, space, cursor).await.remove(0);
    let damage = Damage::undecodable(&bob, "role-edit-audit");
    assert!(
        bob.endpoint.process_delivery(edit.clone()).await.is_err(),
        "the delivery reports the endpoint's fault"
    );
    assert_eq!(bob.endpoint.space_info(space).await.unwrap().cursor, cursor);
    assert_eq!(denials_queued(&bob), 0);
    damage.lift();

    // It comes again, and the edit takes effect.
    bob.endpoint.process_delivery(edit).await.unwrap();
    let role = bob.endpoint.role_record(space, worker()).await.unwrap();
    assert_eq!(role.version, Generation(2));
    assert_eq!(role.rights.len(), 2);
    a.close().await;
}

/// A header the endpoint cannot trace to a device of the sender's recorded chain is not followed;
/// a failure to read those facts is not that. While Bob cannot read them, the delivery that needs
/// them fails whole, so a refused ciphertext is not left out of its sender's chain, which would
/// make the sender's next message look like a suppressed one and contradict the space.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unreadable_facts_about_the_sender_do_not_leave_its_header_out_of_its_chain() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        bob,
        a,
        space,
        ..
    } = pair(133).await;
    let cursor = bob.endpoint.space_info(space).await.unwrap().cursor;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let mut sent = Vec::new();
    for text in ["first", "second"] {
        let id = alice
            .endpoint
            .send_text(space, thread, text.into())
            .await
            .unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        sent.push(alice.endpoint.sent_ref(id).await.unwrap());
    }
    let mut items = items_after(&broker, space, cursor).await;
    // A hostile broker corrupts the first ciphertext; header and annotation are genuine.
    let middle = items[0].mls.len() / 2;
    items[0].mls[middle] ^= 0x01;

    let damage = Damage::undecodable(&bob, "peer");
    assert!(
        bob.endpoint
            .process_delivery(items[0].clone())
            .await
            .is_err(),
        "the delivery reports the endpoint's fault"
    );
    assert!(bob.endpoint.space_info(space).await.is_err());
    assert_eq!(bob.endpoint.refusal(sent[0]).await.unwrap(), None);
    assert_eq!(denials_queued(&bob), 0);
    damage.lift();
    assert_eq!(bob.endpoint.space_info(space).await.unwrap().cursor, cursor);

    // It comes again and is refused for what it is, with its header followed: the next message
    // of the sender continues an intact chain.
    let refused = bob
        .endpoint
        .process_delivery(items[0].clone())
        .await
        .unwrap();
    assert!(refused[0].denial.is_some());
    let reports = bob
        .endpoint
        .process_delivery(items[1].clone())
        .await
        .unwrap();
    assert!(reports[0].denial.is_none());
    assert_eq!(
        bob.endpoint.space_info(space).await.unwrap().state,
        SpaceState::Active
    );
    assert_eq!(text_of(&bob, sent[1]).await, "second");
    a.close().await;
}

/// An item the broker withheld the content of is taken for its authentic header. Facts about its
/// sender that cannot be read do not make it `not-admitted`: it is not refused, the cursor stays
/// before it, and it is taken when the facts read again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unreadable_facts_about_the_sender_do_not_deny_a_header_only_item() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        bob,
        a,
        space,
        ..
    } = pair(135).await;
    let cursor = bob.endpoint.space_info(space).await.unwrap().cursor;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send_text(space, thread, "withheld".into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    let mut delivery = items_after(&broker, space, cursor).await.remove(0);
    delivery.mls = Vec::new();

    let damage = Damage::undecodable(&bob, "peer");
    assert!(
        bob.endpoint
            .process_delivery(delivery.clone())
            .await
            .is_err(),
        "the delivery reports the endpoint's fault"
    );
    assert!(bob.endpoint.space_info(space).await.is_err());
    assert_eq!(bob.endpoint.refusal(message).await.unwrap(), None);
    assert_eq!(denials_queued(&bob), 0);
    damage.lift();
    assert_eq!(bob.endpoint.space_info(space).await.unwrap().cursor, cursor);

    let reports = bob.endpoint.process_delivery(delivery).await.unwrap();
    assert!(reports[0].denial.is_none());
    assert_eq!(
        bob.endpoint.space_info(space).await.unwrap().cursor,
        message.seq
    );
    a.close().await;
}

/// A restored endpoint finds out whether its own device still stands in its principal's recorded
/// chain: that decides between resuming (`restored`) and being readmitted by another member
/// (`readmission-required`). Facts that cannot be read are not the answer "revoked". The
/// comparison fails whole and the endpoint stays unsynchronized; once the facts read again it
/// comes out as it should.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unreadable_own_facts_do_not_send_a_restored_endpoint_to_readmission() {
    let _serial = FAILPOINTS.lock().await;
    let pki = common::system_pki();
    let member = Member::enroll(&pki, 139, PrincipalKind::Human).await;
    member
        .endpoint
        .create_space(pki.template(SpaceTemplate::Solo), SpaceKind::Solo)
        .await
        .unwrap();
    let recorded = member.endpoint.device_state().await.unwrap().statement;
    // The disk is opened again by a new process, which compares itself with the broker.
    let endpoint = rtk_sdk::Endpoint::open(
        rtk_store::EndpointStore::open(&member.db).unwrap(),
        pki.config(member.keystore.clone(), 3903),
    )
    .await
    .unwrap();
    let challenge = endpoint.startup_challenge().await.unwrap();
    // The broker has seen a later state of this device than the disk holds.
    let evidence = rtk_proto::Signed::sign(
        rtk_sdk::StartupEvidence {
            device: recorded.device,
            nonce: challenge.nonce,
            generation: recorded.generation + 1,
            at: pki.now(),
            epochs: recorded
                .epochs
                .iter()
                .map(|(space, epoch)| rtk_sdk::EpochObservation {
                    space: *space,
                    epoch: *epoch,
                    queued_handshakes: 0,
                })
                .collect(),
        },
        &pki.broker,
    )
    .unwrap();

    let damage = Damage::undecodable(&member, "peer");
    assert!(
        endpoint
            .synchronize_startup(evidence.clone(), Vec::new())
            .await
            .is_err(),
        "the comparison reports the endpoint's fault"
    );
    assert_eq!(endpoint.startup_state(), StartupState::Synchronizing);
    damage.lift();

    assert_eq!(
        endpoint
            .synchronize_startup(evidence, Vec::new())
            .await
            .unwrap(),
        StartupState::Restored
    );
}

/// The server dates what it says to a device that starts. That may be up to a minute ahead of the
/// device's clock, and further apart the refusal names the clocks. The nonce keeps an old answer out,
/// and which copy is older follows from the generation, whatever the date (§4.6 step 1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_is_compared_with_a_server_whose_clock_is_a_little_ahead() {
    let start = SystemClock.now();
    let clock = Arc::new(rtk_env::ManualClock::new(start));
    let pki = Pki::new(clock);
    let millisecond = DurationMs::from_millis(1);
    let ahead = start.saturating_add(DurationMs::from_mins(1));
    let old = start.checked_sub(DurationMs::from_mins(5)).unwrap();
    for (seed, newer, state) in [
        (140, 0, StartupState::Normal),
        (141, 1, StartupState::Restored),
    ] {
        let member = Member::enroll(&pki, seed, PrincipalKind::Human).await;
        let endpoint = rtk_sdk::Endpoint::open(
            rtk_store::EndpointStore::open(&member.db).unwrap(),
            pki.config(member.keystore.clone(), 3900 + seed),
        )
        .await
        .unwrap();
        let challenge = endpoint.startup_challenge().await.unwrap();
        let recorded = challenge.local.statement;
        let compare = |nonce, at| {
            let evidence = rtk_sdk::StartupEvidence {
                device: recorded.device,
                nonce,
                generation: recorded.generation + newer,
                at,
                epochs: Vec::new(),
            };
            let evidence = rtk_proto::Signed::sign(evidence, &pki.broker).unwrap();
            endpoint.synchronize_startup(evidence, Vec::new())
        };
        for apart in [
            ahead.saturating_add(millisecond),
            old.checked_sub(millisecond).unwrap(),
        ] {
            let error = compare(challenge.nonce, apart).await.unwrap_err();
            assert_eq!(error.outcome(), Outcome::PolicyInputStale);
            assert!(error.explanation().unwrap().contains("clocks"));
        }
        let observed = Some((DurationMs::from_millis(300_001), true));
        assert_eq!(endpoint.clock_difference(), observed);
        let replayed = compare([0; 32], ahead).await.unwrap_err();
        assert_eq!(endpoint.clock_difference(), observed);
        assert_eq!(replayed.outcome(), Outcome::PolicyInputStale);
        assert_eq!(replayed.explanation(), None);
        assert_eq!(compare(challenge.nonce, ahead).await.unwrap(), state);
        assert_eq!(endpoint.clock_difference(), None);
    }
}

/// This device's own message coming back from the broker completes the outbox entry it belongs
/// to. The body that entry kept is this endpoint's own copy: when it no longer decodes, that is
/// its storage failing, not the message being refused. The message is not denied in the history,
/// the cursor stays before it, and the entry is accepted when the copy reads again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_outbox_body_does_not_deny_the_accepted_message() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        bob,
        a,
        space,
        ..
    } = pair(145).await;
    // Alice's message is sequenced while she is offline, and her endpoint has not heard so.
    a.close().await;
    let cursor = alice.endpoint.space_info(space).await.unwrap().cursor;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let text = "sequenced while offline";
    let id = alice
        .endpoint
        .send_text(space, thread, text.into())
        .await
        .unwrap();
    let (queued, send) = alice.endpoint.outbox_batch(1).await.unwrap().remove(0);
    assert_eq!(queued, id);
    broker.sequence_raw(alice.device, send).await;
    let item = items_after(&broker, space, cursor).await.remove(0);

    // The body the entry kept stops decoding when the broker's copy of the message comes back.
    let damage = DamagedBody::pending(&alice, |bytes| *bytes = vec![0xff, 0xff]);
    assert!(
        alice.endpoint.process_delivery(item.clone()).await.is_err(),
        "the delivery reports the endpoint's fault"
    );
    assert_eq!(
        alice.endpoint.space_info(space).await.unwrap().cursor,
        cursor
    );
    assert_eq!(
        alice.endpoint.outbox_status(id).await.unwrap(),
        OutboxStatus::Queued
    );
    assert_eq!(denials_queued(&alice), 0);
    damage.lift();

    alice.endpoint.process_delivery(item).await.unwrap();
    assert!(matches!(
        alice.endpoint.outbox_status(id).await.unwrap(),
        OutboxStatus::Accepted { .. }
    ));
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    let entry = alice
        .endpoint
        .history_entry(message)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(entry.status, HistoryStatus::Own);
    assert_eq!(denials_queued(&alice), 0);
    assert_eq!(denials_queued(&bob), 0);
}

/// Evidence that two items were sequenced at one position contradicts the space, and blocks its
/// group with it. While this endpoint's storage refuses writes to the group, it cannot be blocked:
/// that is a fault of the endpoint, not a space contradicted but not blocked. The evidence is not
/// recorded either, and it contradicts the space whole when the storage works.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_mls_write_does_not_leave_a_space_contradicted_but_not_blocked() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        pki,
        broker,
        alice,
        bob,
        a,
        space,
    } = pair(141).await;
    let cursor = bob.endpoint.space_info(space).await.unwrap().cursor;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    for text in ["one", "two"] {
        let id = alice
            .endpoint
            .send_text(space, thread, text.into())
            .await
            .unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
    }
    let items = items_after(&broker, space, cursor).await;
    bob.endpoint
        .process_delivery(items[0].clone())
        .await
        .unwrap();
    // A second broker-signed item for the position Bob already holds.
    let mut annotation = items[1].annotation.statement.clone();
    annotation.seq = items[0].annotation.statement.seq;
    let second = Deliver {
        annotation: rtk_proto::Signed::sign(annotation, &pki.broker).unwrap(),
        header: items[1].header.clone(),
        mls: items[1].mls.clone(),
    };

    let failure = RefuseMlsWrites::on(&bob);
    assert!(
        bob.endpoint.process_delivery(second.clone()).await.is_err(),
        "the delivery reports the endpoint's fault"
    );
    assert_eq!(
        bob.endpoint.space_info(space).await.unwrap().state,
        SpaceState::Active
    );
    failure.lift();

    bob.endpoint.process_delivery(second).await.unwrap();
    assert_eq!(
        bob.endpoint.space_info(space).await.unwrap().state,
        SpaceState::Contradicted
    );
    a.close().await;
}

/// A decision that depends on who is in a space reads the roster from its MLS group. A group this
/// endpoint cannot read is a fault of the endpoint, not a space without members: the introduction
/// is not refused as `not-visible`. The space remains listed for inspection; its current label
/// is unavailable until the damaged state reads again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_group_that_cannot_be_read_is_not_an_empty_roster() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        alice,
        bob,
        a,
        space,
        ..
    } = pair(143).await;
    let corruption = CorruptMlsState::on(&alice);
    let error = alice
        .endpoint
        .send_introduction(space, bob.principal, bob.principal, "hello".into())
        .await
        .unwrap_err();
    assert_eq!(error.outcome(), Outcome::Failed);
    // A current label cannot be earned from unreadable state. The metadata-only space list
    // remains inspectable while this richer labels surface reports the endpoint fault.
    assert!(alice.endpoint.space_info(space).await.is_err());
    assert!(alice.endpoint.spaces().await.unwrap().contains(&space));
    corruption.restore();
    assert!(
        alice
            .endpoint
            .space_info(space)
            .await
            .unwrap()
            .members
            .contains(&bob.principal)
    );
    a.close().await;
}

/// A message is reported erased only once the epoch it was sealed under has ended. A group that
/// cannot be read cannot tell that: it is a fault of this endpoint's storage, not an erasure
/// completed, so the report fails instead of saying `erased`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_group_that_cannot_be_read_does_not_report_a_message_erased() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        pki,
        broker,
        alice,
        bob,
        a,
        space,
    } = pair(147).await;
    let cursor = bob.endpoint.space_info(space).await.unwrap().cursor;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send_text(space, thread, "burned here".into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    let delivery = items_after(&broker, space, cursor).await.remove(0);
    bob.endpoint.process_delivery(delivery).await.unwrap();
    // Bob's copy burns; the epoch it was sealed under is still current.
    let feeds = pki.global_burn(&broker, &alice, message, 2).await;
    bob.endpoint.apply_feeds(feeds).await.unwrap();
    assert_eq!(
        bob.endpoint.erasure(message).await.unwrap(),
        Erasure::Burned
    );

    let corruption = CorruptMlsState::on(&bob);
    assert_eq!(
        bob.endpoint.erasure(message).await.unwrap_err().outcome(),
        Outcome::Failed
    );
    corruption.restore();
    assert_eq!(
        bob.endpoint.erasure(message).await.unwrap(),
        Erasure::Burned
    );
    a.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tampered_ciphertext_is_refused_without_disturbing_the_ratchet() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        bob,
        a,
        space,
        ..
    } = pair(87).await;
    let cursor = bob.endpoint.space_info(space).await.unwrap().cursor;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let mut sent = Vec::new();
    for text in ["first", "second"] {
        let id = alice
            .endpoint
            .send_text(space, thread, text.into())
            .await
            .unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        sent.push(alice.endpoint.sent_ref(id).await.unwrap());
    }
    let mut items = items_after(&broker, space, cursor).await;
    // A hostile broker corrupts the first ciphertext; header and annotation are genuine.
    let middle = items[0].mls.len() / 2;
    items[0].mls[middle] ^= 0x01;
    let refused = bob
        .endpoint
        .process_delivery(items[0].clone())
        .await
        .unwrap();
    assert!(
        refused[0].denial.is_some(),
        "the sender learns of the refusal"
    );
    let history = bob.endpoint.history(space).await.unwrap();
    let entry = history.iter().find(|e| e.message == sent[0]).unwrap();
    assert!(matches!(entry.status, HistoryStatus::Denied(_)));
    assert!(
        bob.endpoint
            .reputation_observations(None)
            .await
            .unwrap()
            .is_empty(),
        "what the host did to a message is no signal about its sender (§13.3)"
    );

    let reports = bob
        .endpoint
        .process_delivery(items[1].clone())
        .await
        .unwrap();
    assert!(reports[0].denial.is_none());
    assert_eq!(text_of(&bob, sent[1]).await, "second");
    a.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delivery_with_a_lost_local_commit_reply_is_loaded_from_durable_state() {
    use rtk_crypto::KeyStore;
    use rtk_types::{HasOutcome, Outcome};
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        bob,
        a,
        space,
        ..
    } = pair(7581).await;
    let cursor = bob.endpoint.space_info(space).await.unwrap().cursor;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send_text(space, thread, "committed despite the lost reply".into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    let delivery = items_after(&broker, space, cursor).await.remove(0);
    failpoints::set("endpoint.after_commit", Action::Error);
    let result = bob.endpoint.process_delivery(delivery.clone()).await;
    failpoints::remove("endpoint.after_commit");
    assert_eq!(
        result.unwrap_err().outcome(),
        Outcome::OutcomeUnknown { reason: None }
    );
    let observed = futures::future::join_all((0..8).map(|_| bob.endpoint.device_state())).await;
    let generation = observed[0].as_ref().unwrap().statement.generation;
    assert!(
        observed
            .iter()
            .all(|state| state.as_ref().unwrap().statement.generation == generation)
    );
    assert_eq!(
        bob.keystore.state_counter(),
        generation,
        "successful reads reconcile a committed generation without replaying or overshooting it"
    );
    assert_eq!(
        bob.endpoint.space_info(space).await.unwrap().cursor,
        message.seq
    );
    assert!(bob.endpoint.inbox_entry(message).await.unwrap().is_some());
    let retried = bob.endpoint.process_delivery(delivery).await.unwrap();
    assert!(
        retried.is_empty(),
        "the committed ratchet and delivery are never applied twice"
    );
    assert_eq!(
        text_of(&bob, message).await,
        "committed despite the lost reply"
    );
    a.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn device_lookup_reuses_recorded_chains_but_still_checks_the_selected_peer() {
    use rtk_explain::explain::{Item, Target};
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        pki,
        mut alice,
        bob,
        a,
        ..
    } = pair(207).await;
    let other = Member::enroll(&pki, 209, PrincipalKind::Human).await;
    introduce(&other, &bob).await;
    let device = alice.device;
    let lookup = || bob.endpoint.explain_metadata(Target::Device(device));
    let first = lookup().await.unwrap();
    assert!(
        matches!(first.detail(), Some(Item::Device(report)) if report.principal == alice.principal)
    );
    let db = rusqlite::Connection::open(&bob.db).unwrap();
    let damage = |principal: PrincipalId| {
        assert_eq!(
            db.execute(
                "UPDATE sdk_records SET value=x'ff' WHERE kind='peer' AND key=?1",
                [principal.as_bytes().as_slice()]
            )
            .unwrap(),
            1
        );
    };
    damage(other.principal);
    let known = lookup().await.unwrap();
    assert!(
        matches!(known.detail(), Some(Item::Device(report)) if report.principal == alice.principal)
    );
    let linked = alice.link_device(&pki, 210).await;
    bob.endpoint
        .record_principal(alice.facts.clone())
        .await
        .unwrap();
    // Rebuilding after the peer write must now see the unreadable row. A stale
    // positive cache hit would silently return the old chain here.
    assert!(matches!(lookup().await, Err(SdkError::Store(_))));
    db.execute(
        "UPDATE sdk_records SET value=?2 WHERE kind='peer' AND key=?1",
        rusqlite::params![
            other.principal.as_bytes().as_slice(),
            rtk_codec::to_vec(&other.facts).unwrap()
        ],
    )
    .unwrap();
    let newest = bob
        .endpoint
        .explain_metadata(Target::Device(linked.device))
        .await
        .unwrap();
    assert!(
        matches!(newest.detail(), Some(Item::Device(report)) if report.principal == alice.principal)
    );
    damage(alice.principal);
    assert!(matches!(lookup().await, Err(SdkError::Store(_))));
    a.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_native_overload_whose_refusal_cannot_be_saved_holds_the_send() {
    let _serial = FAILPOINTS.lock().await;
    let Pair {
        broker,
        alice,
        a,
        space,
        ..
    } = pair(205).await;
    a.close().await;
    // A failed counter write cannot refund an admission. Leave one network
    // attempt for recovery so the local hold is observable before exhaustion.
    short_backoff(&alice, MAX_APPLY_ATTEMPTS + 1);
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send_text(space, thread, "retry later".into())
        .await
        .unwrap();
    let db = rusqlite::Connection::open(&alice.db).unwrap();
    db.execute_batch(
        "CREATE TRIGGER refuse_counter BEFORE INSERT ON sdk_records
        WHEN NEW.kind = 'outbox-transmission-refusals'
        BEGIN SELECT RAISE(ABORT, 'medium failure'); END;",
    )
    .unwrap();
    let replies = Arc::new(Refusals {
        sequence: vec![rtk_broker::BrokerError::Overloaded {
            retry_after: rtk_types::DurationMs::from_millis(1),
        }],
        ..Default::default()
    });
    let sessions = Arc::new(AtomicUsize::new(0));
    let client = BrokerClient::start(
        alice.endpoint.clone(),
        Counted(
            RefusingBroker(broker.connector(), replies.clone()),
            sessions.clone(),
        ),
    );
    assert_eq!(
        held(&client, &sessions).await,
        ClientStatus::SendHeld {
            space: None,
            entry: Some(id),
            outcome: Outcome::Failed
        }
    );
    assert_eq!(
        replies.sent.load(Ordering::SeqCst),
        MAX_APPLY_ATTEMPTS as usize
    );
    assert_eq!(
        alice.endpoint.outbox_status(id).await.unwrap(),
        OutboxStatus::Queued
    );
    client.close().await;
    db.execute_batch("DROP TRIGGER refuse_counter").unwrap();
    let recovered = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    recovered.wait_accepted(id, WAIT).await.unwrap();
    recovered.close().await;
}
