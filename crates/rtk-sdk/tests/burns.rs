//! What a burn removes (§8.5, §8.10, §6.7, §6.13): every copy derived from a burned message's
//! content goes with it, a register falls back to its previous valid write, a quoting reply
//! loses its excerpt when its target burns (also where the target was never held), erasure is
//! reported only once nothing is left, and a time trigger that elapsed burns the copy at every
//! boundary that shows or acts on content.

mod common;
#[path = "common/damage.rs"]
mod damage;
#[path = "common/retry.rs"]
mod retry;

#[tokio::test]
async fn legacy_stored_thread_titles_survive_restart() {
    let pki = common::system_pki();
    let mut member = common::Member::enroll(&pki, 7921, PrincipalKind::Human).await;
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            rtk_sdk::SpaceKind::Solo,
        )
        .await
        .unwrap();
    #[derive(serde::Serialize)]
    struct LegacyAnnouncement {
        thread: ThreadId,
        title: String,
    }
    let thread = ThreadId::from_bytes([24; 16]);
    let old = LegacyAnnouncement {
        thread,
        title: "stored before retention support".into(),
    };
    let key = [space.as_bytes().as_slice(), thread.as_bytes().as_slice()].concat();
    rusqlite::Connection::open(&member.db)
        .unwrap()
        .execute(
            "INSERT INTO sdk_records(kind,key,value) VALUES('thread',?1,?2)",
            rusqlite::params![key, rtk_codec::to_vec(&old).unwrap()],
        )
        .unwrap();
    member.reopen(&pki).await;
    assert_eq!(
        member
            .endpoint
            .thread_title(space, thread)
            .await
            .unwrap()
            .as_deref(),
        Some(old.title.as_str())
    );
    assert!(
        member
            .endpoint
            .threads(space)
            .await
            .unwrap()
            .iter()
            .any(|(id, title)| *id == thread && title == &old.title)
    );
}

#[tokio::test]
async fn thread_title_burn_process_child() {
    let Some(dir) = std::env::var_os("RTK_SDK_PROCESS_FIXTURE") else {
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    let (endpoint, _pki) = common::process::open(&dir).await;
    let (space, thread): (SpaceId, ThreadId) =
        rtk_codec::from_slice(&std::fs::read(dir.join("title")).unwrap()).unwrap();
    let point = std::env::var("RTK_SDK_PROCESS_FAILPOINT").unwrap();
    rtk_env::failpoints::set(&point, rtk_env::failpoints::Action::Crash);
    endpoint.thread_title(space, thread).await.unwrap();
    panic!("the title read must reach the crash boundary");
}

async fn thread_titles_burn_case<P, J>(pki: &Pki, broker: &common::TestBroker<P, J>)
where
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
    let alice = Member::enroll(pki, 7901, PrincipalKind::Human).await;
    let bob = Member::enroll(pki, 7902, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), connector());
    let b = BrokerClient::start(bob.endpoint.clone(), connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = direct_space(pki, &alice, &a, &bob).await;
    let canary = "sealed thread title erased with its announcement";
    let thread = alice
        .endpoint
        .create_thread(space, canary.into())
        .await
        .unwrap();
    // Bob can receive the announcement before Alice applies her own send.
    for member in [&alice, &bob] {
        eventually(&member.endpoint, || async {
            member
                .endpoint
                .thread_title(space, thread)
                .await
                .unwrap()
                .as_deref()
                == Some(canary)
        })
        .await;
    }
    let source = broker
        .log(space)
        .await
        .last()
        .unwrap()
        .annotation
        .statement
        .message_ref();
    let feeds = pki.global_burn(broker, &alice, source, 2).await;
    for member in [&alice, &bob] {
        member.endpoint.apply_feeds(feeds.clone()).await.unwrap();
        assert_eq!(
            member.endpoint.thread_title(space, thread).await.unwrap(),
            None
        );
        assert!(
            !member
                .snapshot()
                .windows(canary.len())
                .any(|bytes| bytes == canary.as_bytes())
        );
        erased(member, source).await;
    }

    // A later title has its own lifetime; the immutable locator origin stays the first one.
    #[derive(serde::Serialize)]
    struct Announcement {
        thread: ThreadId,
        title: String,
    }
    let timed = "time limited thread title canary";
    let main = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let id = alice
        .endpoint
        .send(within_a_minute(Compose::new(
            space,
            main,
            Payload::Control(rtk_proto::ControlPayload::Domain {
                name: "rtk-sdk.thread".into(),
                body: rtk_codec::to_vec(&Announcement {
                    thread,
                    title: timed.into(),
                })
                .unwrap(),
            }),
        )))
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let timed_source = alice.endpoint.sent_ref(id).await.unwrap();
    held(&bob, timed_source).await;
    assert_eq!(
        bob.endpoint
            .thread_title(space, thread)
            .await
            .unwrap()
            .as_deref(),
        Some(timed)
    );
    b.close().await;
    // Kill a separate endpoint process at each side of the title-read transaction's commit.
    // Before commit both copies survive; after commit both are gone; retry converges in either case.
    for (point, committed) in [
        ("endpoint.before_commit", false),
        ("endpoint.after_commit", true),
    ] {
        let dir =
            common::process::snapshot(&bob, pki.now().saturating_add(DurationMs::from_mins(2)));
        std::fs::write(
            dir.path().join("title"),
            rtk_codec::to_vec(&(space, thread)).unwrap(),
        )
        .unwrap();
        let output =
            common::process::child("thread_title_burn_process_child", dir.path(), point).await;
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(point),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let (reopened, _pki) = common::process::open(dir.path()).await;
        let status = reopened
            .history(space)
            .await
            .unwrap()
            .into_iter()
            .find(|entry| entry.message == timed_source)
            .unwrap()
            .status;
        assert_eq!(
            status,
            if committed {
                HistoryStatus::Burned
            } else {
                HistoryStatus::Validated
            }
        );
        assert_eq!(reopened.thread_title(space, thread).await.unwrap(), None);
        let db = std::fs::read(dir.path().join("endpoint.db")).unwrap();
        assert!(
            !db.windows(timed.len())
                .any(|bytes| bytes == timed.as_bytes())
        );
    }
    a.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn thread_titles_burn_on_sqlite() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    thread_titles_burn_case(&pki, &broker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn thread_titles_burn_on_postgresql() {
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    thread_titles_burn_case(&pki, &broker).await;
}

/// The broker's feeds with the burn for everybody that `sender` asks for.
async fn feeds_that_burn<P, J>(
    pki: &Pki,
    broker: &common::TestBroker<P, J>,
    sender: &Member,
    source: MessageRef,
) -> rtk_proto::Signed<rtk_sdk::AuthorityFeeds>
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    let space = source.space;
    let header = broker
        .log(space)
        .await
        .into_iter()
        .find(|d| d.annotation.statement.message_ref() == source)
        .unwrap()
        .header;
    let tombstone = rtk_proto::Signed::sign(
        rtk_proto::Tombstone {
            seq: source.seq,
            signed_header: header,
            burn_authorization: rtk_proto::BurnAuthorization::Explicit(
                sender.endpoint.request_burn(source).await.unwrap(),
            ),
            time: pki.now(),
        },
        &pki.broker,
    )
    .unwrap();
    let mut feeds = pki.feeds(2).statement;
    feeds.tombstones.push(tombstone);
    rtk_proto::Signed::sign(feeds, &pki.broker).unwrap()
}

async fn pending_quotes<P, J>(pki: &Pki, broker: &common::TestBroker<P, J>)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
    J: rtk_store::JournalStore + Send + Sync + 'static,
{
    for (index, prepared) in [false, true].into_iter().enumerate() {
        let alice = Member::enroll(pki, 4401 + index as u64 * 10, PrincipalKind::Human).await;
        let bob = Member::enroll(pki, 4402 + index as u64 * 10, PrincipalKind::Human).await;
        introduce(&alice, &bob).await;
        let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
        let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
        a.connected(WAIT).await.unwrap();
        b.connected(WAIT).await.unwrap();
        let space = direct_space(pki, &alice, &a, &bob).await;
        let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
        let canary = "a structured excerpt that must disappear from the pending outbox";
        let id = alice
            .endpoint
            .send_text(space, thread, canary.into())
            .await
            .unwrap();
        a.wait_accepted(id, WAIT).await.unwrap();
        let source = alice.endpoint.sent_ref(id).await.unwrap();
        held(&bob, source).await;
        assert_eq!(
            alice
                .endpoint
                .search(space, "structured".into(), 10)
                .await
                .unwrap(),
            vec![source]
        );
        b.close().await;
        let reply = bob
            .endpoint
            .reply(
                source,
                thread,
                "the remaining reply".into(),
                Some(canary.into()),
            )
            .await
            .unwrap();
        if prepared {
            bob.endpoint
                .export_bundle(
                    space,
                    Seq(0),
                    rtk_proto::MAX_BUNDLE_LEN,
                    rtk_proto::MAX_BUNDLE_ITEMS,
                )
                .await
                .unwrap();
        }
        let feeds = feeds_that_burn(pki, broker, &alice, source).await;
        bob.endpoint.apply_feeds(feeds.clone()).await.unwrap();
        let damage = damage::DamagedBody::record_changed(
            &bob,
            "burn-tombstone",
            damage::DamagedBody::message_key(source),
            damage::alter_signature::<rtk_proto::Tombstone>,
        );
        let error = bob.endpoint.message_tombstones(source).await.unwrap_err();
        assert!(matches!(error, rtk_sdk::SdkError::Store(_)), "{error:?}");
        damage.lift();
        assert_eq!(
            bob.endpoint.message_tombstones(source).await.unwrap().len(),
            1
        );
        assert!(
            !bob.snapshot()
                .windows(canary.len())
                .any(|bytes| bytes == canary.as_bytes()),
            "a private database snapshot must not recover the pending excerpt"
        );
        alice.endpoint.apply_feeds(feeds).await.unwrap();
        eventually(&alice.endpoint, || async {
            alice.endpoint.erasure(source).await.unwrap() == Erasure::Erased
        })
        .await;
        let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
        b.connected(WAIT).await.unwrap();
        let result = b.wait_accepted(reply, WAIT).await;
        if prepared {
            assert_eq!(result.unwrap_err().outcome(), Outcome::BurnedBeforeDelivery);
        } else {
            result.unwrap();
            let reply = bob.endpoint.sent_ref(reply).await.unwrap();
            let body = bob.endpoint.body(reply).await.unwrap();
            assert!(matches!(body.payload, Payload::Text(t) if t.text == "the remaining reply"));
            assert_eq!(body.reply, Some(ReplyState::TargetBurned));
            held(&alice, reply).await;
            assert!(
                alice
                    .endpoint
                    .search(space, "structured".into(), 10)
                    .await
                    .unwrap()
                    .is_empty()
            );
            assert!(
                !alice.endpoint.replied_to(source).await.unwrap(),
                "a later reply cannot restore a notification on an erased target"
            );
            assert_eq!(
                alice.endpoint.erasure(source).await.unwrap(),
                Erasure::Erased
            );
            assert!(
                alice
                    .endpoint
                    .inbox_entry(reply)
                    .await
                    .unwrap()
                    .unwrap()
                    .replied_to,
                "the remaining reply still notifies the original author"
            );
        }
        a.close().await;
        b.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pending_quote_burns_on_sqlite() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    pending_quotes(&pki, &broker).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pending_quote_burns_on_postgresql() {
    let pki = common::system_pki();
    let Some((broker, _cluster)) = common::pg::broker(&pki).await else {
        return;
    };
    pending_quotes(&pki, &broker).await;
}

use std::collections::BTreeSet;
use std::sync::Arc;

use common::{CHARGE_E2, Member, Pki, WAIT, direct_space, eventually, introduce, join};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_policy::{Right, SpaceTemplate};
use rtk_proto::{
    Audience, Excerpt, HeaderBurnClass, Payload, PrincipalKind, Quote, RegisterWrite, TextPayload,
};
use rtk_sdk::{
    BrokerClient, Compose, EffectRunner, Erasure, HistoryStatus, OutboxStatus, Quoted, ReplyState,
    RequestSpec, SpaceKind,
};
use rtk_types::{
    BurnClass, BurnTrigger, DurationMs, Generation, HasOutcome, MessageRef, Outcome, Seq, SpaceId,
    ThreadId, WakeLevel,
};

struct Pair {
    pki: Pki,
    broker: common::SqliteBroker,
    alice: Member,
    bob: Member,
    a: BrokerClient,
    b: BrokerClient,
    space: SpaceId,
    thread: ThreadId,
}

impl Pair {
    async fn new(clock: Arc<dyn Clock>, seed: u64) -> Pair {
        Pair::within(clock, seed, false).await
    }

    /// In a direct space, or in a `team` of Alice's.
    async fn within(clock: Arc<dyn Clock>, seed: u64, team: bool) -> Pair {
        let pki = Pki::new(clock);
        let broker = pki.sqlite_broker();
        let alice = Member::enroll(&pki, seed, PrincipalKind::Human).await;
        let bob = Member::enroll(&pki, seed + 1, PrincipalKind::Human).await;
        introduce(&alice, &bob).await;
        let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
        let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
        a.connected(WAIT).await.unwrap();
        b.connected(WAIT).await.unwrap();
        let space = if team {
            let team = pki.template(SpaceTemplate::Team);
            let team = alice.endpoint.create_space(team, SpaceKind::Group);
            let team = team.await.unwrap();
            join(&pki, &alice, &a, &bob, team).await;
            team
        } else {
            direct_space(&pki, &alice, &a, &bob).await
        };
        let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
        Pair {
            pki,
            broker,
            alice,
            bob,
            a,
            b,
            space,
            thread,
        }
    }

    /// Alice sends `compose`; return it once Bob holds it.
    async fn alice_sends(&self, compose: Compose) -> MessageRef {
        let id = self.alice.endpoint.send(compose).await.unwrap();
        self.a.wait_accepted(id, WAIT).await.unwrap();
        let message = self.alice.endpoint.sent_ref(id).await.unwrap();
        held(&self.bob, message).await;
        message
    }

    async fn close(self) {
        self.a.close().await;
        self.b.close().await;
    }
}

async fn held(member: &Member, message: MessageRef) {
    eventually(&member.endpoint, || async {
        member
            .endpoint
            .history(message.space)
            .await
            .unwrap()
            .iter()
            .any(|entry| entry.message == message)
    })
    .await;
}

async fn status(member: &Member, message: MessageRef) -> HistoryStatus {
    member
        .endpoint
        .history(message.space)
        .await
        .unwrap()
        .into_iter()
        .find(|entry| entry.message == message)
        .unwrap()
        .status
}

async fn erased(member: &Member, message: MessageRef) {
    eventually(&member.endpoint, || async {
        member.endpoint.erasure(message).await.unwrap() == Erasure::Erased
    })
    .await;
}

fn text(space: SpaceId, thread: ThreadId, text: &str) -> Compose {
    Compose::new(
        space,
        thread,
        Payload::Text(TextPayload {
            text: text.into(),
            supersedes: None,
        }),
    )
}

fn write(space: SpaceId, thread: ThreadId, value: &[u8]) -> Compose {
    Compose::new(
        space,
        thread,
        Payload::State(RegisterWrite {
            register: "status".into(),
            value: value.to_vec(),
            if_seq: None,
        }),
    )
}

fn within_a_minute(mut compose: Compose) -> Compose {
    compose.burn = Some(HeaderBurnClass {
        triggers: BurnClass::new([BurnTrigger::AfterDuration {
            after: DurationMs::from_mins(1),
        }]),
        hide_until_floor: false,
    });
    compose
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_register_projection_neither_spends_nor_repeats_a_counted_view() {
    let p = Pair::new(Arc::new(SystemClock), 7511).await;
    let mut compose = write(p.space, p.thread, b"limited");
    compose.burn = Some(HeaderBurnClass {
        triggers: BurnClass::new([BurnTrigger::ViewOnce]),
        hide_until_floor: false,
    });
    let message = p.alice_sends(compose).await;
    let bob = &p.bob.endpoint;
    assert_eq!(
        bob.register(p.space, "status".into())
            .await
            .err()
            .map(|e| e.outcome()),
        Some(Outcome::NotVisible)
    );
    let refs = bob
        .register_history_refs(p.space, "status".into(), None, 10)
        .await
        .unwrap();
    assert_eq!(refs, [message]);
    assert!(matches!(
        bob.visible_message(message).await,
        Err(rtk_sdk::SdkError::Outcome(Outcome::NotVisible))
    ));
    assert!(matches!(
        bob.dispatch(message).await.unwrap().message_value.payload(),
        rtk_proto::DispatchPayload::Content(Payload::State(write)) if write.value == b"limited"
    ));
    assert!(bob.dispatch(message).await.is_err());
    assert!(bob.visible_message(message).await.is_err());
    assert_eq!(
        p.alice
            .endpoint
            .register(p.space, "status".into())
            .await
            .unwrap()
            .unwrap()
            .value,
        b"limited"
    );
    p.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replaced_register_write_expires_before_its_first_counted_view() {
    let clock = Arc::new(ManualClock::new(SystemClock.now()));
    let p = Pair::within(clock.clone(), 7513, true).await;
    let rule = p
        .alice
        .endpoint
        .coordinate(
            p.space,
            rtk_delivery::CoordinationCommand::RegisterHistory {
                register: "status".into(),
                history: rtk_delivery::RegisterHistory::LatestOnly(BurnTrigger::AfterDuration {
                    after: DurationMs::from_secs(10),
                }),
            },
        )
        .await
        .unwrap();
    p.a.wait_accepted(rule, WAIT).await.unwrap();
    let mut compose = write(p.space, p.thread, b"unopened");
    compose.burn = Some(HeaderBurnClass {
        triggers: BurnClass::new([BurnTrigger::ViewOnce]),
        hide_until_floor: false,
    });
    let old = p.alice_sends(compose).await;
    let current = p.alice_sends(write(p.space, p.thread, b"current")).await;
    clock.advance(DurationMs::from_secs(11));
    let bob = &p.bob.endpoint;
    assert_eq!(
        bob.dispatch(old).await.unwrap_err().outcome(),
        Outcome::BurnedBeforeDelivery
    );
    assert_eq!(status(&p.bob, old).await, HistoryStatus::Burned);
    assert_eq!(
        bob.register(p.space, "status".into())
            .await
            .unwrap()
            .unwrap()
            .seq,
        current.seq
    );
    p.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burned_register_write_falls_back_and_no_copy_of_it_is_left() {
    let p = Pair::new(Arc::new(SystemClock), 501).await;
    let green = p.alice_sends(write(p.space, p.thread, b"green")).await;
    let red = p.alice_sends(write(p.space, p.thread, b"red")).await;
    let value = p.bob.endpoint.register(p.space, "status".into()).await;
    assert_eq!(value.unwrap().unwrap().value, b"red");

    // The author's burn is applied everywhere; its one MLS update erases the epoch for all.
    let feeds = p.pki.global_burn(&p.broker, &p.alice, red, 2).await;
    for member in [&p.bob, &p.alice] {
        member.endpoint.apply_feeds(feeds.clone()).await.unwrap();
    }
    for member in [&p.bob, &p.alice] {
        let value = member
            .endpoint
            .register(p.space, "status".into())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (value.seq, value.value.as_slice()),
            (green.seq, &b"green"[..])
        );
        assert_eq!(status(member, red).await, HistoryStatus::Burned);
        // Erased only once nothing derived from it is left here (the author's outbox copy
        // included) and the epoch it was sealed under is gone.
        erased(member, red).await;
    }
    p.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn incident_floor_refuses_an_explicit_burn_and_both_members_keep_sending() {
    let clock = ManualClock::new(SystemClock.now());
    let pki = Pki::new(Arc::new(clock.clone()));
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 506, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 507, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let space = alice
        .endpoint
        .create_audited_space(pki.template(SpaceTemplate::Incident), bob.principal)
        .await
        .unwrap();
    join(&pki, &alice, &a, &bob, space).await;
    let info = alice.endpoint.space_info(space).await.unwrap();
    let sent = alice
        .endpoint
        .send_text(space, info.main_thread, "incident evidence".into())
        .await
        .unwrap();
    a.wait_accepted(sent, WAIT).await.unwrap();
    let target = alice.endpoint.sent_ref(sent).await.unwrap();
    held(&bob, target).await;
    assert_eq!(
        alice
            .endpoint
            .request_burn(target)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::BurnConflictsRetentionFloor
    );
    for (sender, client, recipient) in [(&alice, &a, &bob), (&bob, &b, &alice)] {
        assert_eq!(
            sender.endpoint.erasure(target).await.unwrap(),
            Erasure::Held
        );
        assert_eq!(
            sender.endpoint.space_info(space).await.unwrap().state,
            rtk_sdk::SpaceState::Active
        );
        let sent = sender
            .endpoint
            .send_text(space, info.main_thread, "still working".into())
            .await
            .unwrap();
        client.wait_accepted(sent, WAIT).await.unwrap();
        held(recipient, sender.endpoint.sent_ref(sent).await.unwrap()).await;
    }
    let mut kept = text(space, info.main_thread, "kept under the floor");
    kept.burn = Some(HeaderBurnClass {
        hide_until_floor: true,
        ..Default::default()
    });
    let id = alice.endpoint.send(kept).await.unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let kept = alice.endpoint.sent_ref(id).await.unwrap();
    held(&bob, kept).await;
    let floor = bob.endpoint.burn_own_copy(kept).await.unwrap().unwrap();
    assert_eq!(bob.endpoint.erasure(kept).await.unwrap(), Erasure::Held);
    eventually(&alice.endpoint, || async {
        alice
            .endpoint
            .signed_receipts(kept)
            .await
            .unwrap()
            .iter()
            .any(|signed| {
                signed
                    .verify(&bob.endpoint.device_key())
                    .is_ok_and(|r| r.hidden_until() == Some(floor))
            })
    })
    .await;
    assert!(
        alice
            .endpoint
            .receipts(kept)
            .await
            .unwrap()
            .iter()
            .all(|r| !r.claims_deletion())
    );
    // Incident's floor is exactly 30 days (§6.15), inclusive at the boundary (§8.3).
    clock.advance(DurationMs::from_days(30));
    bob.endpoint.burn_own_copy(kept).await.unwrap();
    let claims = bob.endpoint.signed_receipts(kept).await.unwrap();
    assert!(
        claims
            .iter()
            .any(|r| r.statement.hidden_until() == Some(floor))
    );
    assert!(claims.iter().any(|r| {
        r.verify(&bob.endpoint.device_key())
            .is_ok_and(|r| r.claims_deletion())
    }));
    assert!(alice.endpoint.request_burn(target).await.is_ok());
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn global_burn_uses_one_update_from_its_requester() {
    let p = Pair::new(Arc::new(SystemClock), 505).await;
    let target = p
        .alice_sends(text(p.space, p.thread, "one epoch update per global burn"))
        .await;
    let epoch = p.bob.endpoint.space_info(p.space).await.unwrap().epoch;
    assert!(p.bob.endpoint.outbox_batch(128).await.unwrap().is_empty());
    let feeds = p.pki.global_burn(&p.broker, &p.alice, target, 2).await;
    p.bob.endpoint.apply_feeds(feeds.clone()).await.unwrap();
    let claims = p.bob.endpoint.signed_receipts(target).await.unwrap();
    let claim = claims
        .iter()
        .find(|receipt| receipt.statement.kind() == rtk_proto::ReceiptKind::Burned)
        .unwrap();
    assert_eq!(
        claim.statement.issuer(),
        rtk_proto::Issuer::Device(p.bob.device)
    );
    assert!(claim.statement.expiry().is_empty());
    assert_eq!(
        p.bob.endpoint.erasure(target).await.unwrap(),
        Erasure::Burned
    );
    assert!(
        p.bob.endpoint.outbox_batch(128).await.unwrap().is_empty(),
        "a recipient erases its copy without proposing another MLS update"
    );
    p.alice.endpoint.apply_feeds(feeds).await.unwrap();
    for member in [&p.alice, &p.bob] {
        erased(member, target).await;
        assert_eq!(
            member.endpoint.space_info(p.space).await.unwrap().epoch,
            epoch + 1
        );
        assert!(member.endpoint.outbox_batch(128).await.unwrap().is_empty());
    }
    p.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burned_request_loses_its_arguments_and_effect_key() {
    let p = Pair::new(Arc::new(SystemClock), 511).await;
    let capability = p
        .alice
        .endpoint
        .grant_capability(
            p.space,
            p.alice.endpoint.device_key(),
            BTreeSet::from([Right::new(CHARGE_E2).unwrap()]),
            DurationMs::from_mins(30),
        )
        .await
        .unwrap();
    let (id, request) = p
        .alice
        .endpoint
        .request(RequestSpec {
            space: p.space,
            thread: p.thread,
            op: CHARGE_E2.into(),
            args: rtk_codec::to_vec(&7u32).unwrap(),
            capability,
            deadline: p
                .alice
                .endpoint
                .now()
                .saturating_add(DurationMs::from_hours(1)),
            parent: None,
            audience: Audience::ThreadSubscribers,
            wake: WakeLevel::Normal,
            wake_targets: BTreeSet::from([p.bob.principal]),
        })
        .await
        .unwrap();
    p.a.wait_accepted(id, WAIT).await.unwrap();
    let message = p.alice.endpoint.sent_ref(id).await.unwrap();
    held(&p.bob, message).await;
    let shown = p
        .bob
        .endpoint
        .approval_request(p.space, request)
        .await
        .unwrap();
    assert_eq!(shown.op, CHARGE_E2);
    assert_eq!(shown.args, rtk_codec::to_vec(&7u32).unwrap());

    p.bob.endpoint.burn_local(message).await.unwrap();
    let refused = p
        .bob
        .endpoint
        .approval_request(p.space, request)
        .await
        .unwrap_err();
    assert_eq!(refused.outcome(), Outcome::TargetBurned);
    // Nothing runs from a burned request.
    let runner = EffectRunner::new(p.bob.endpoint.clone());
    let claim = runner.claim(&p.b, p.space, request, Generation(1)).await;
    assert_eq!(claim.unwrap_err().outcome(), Outcome::TargetBurned);
    erased(&p.bob, message).await;
    // The requester's own copy is untouched by Bob's local burn.
    assert_eq!(
        p.alice
            .endpoint
            .approval_request(p.space, request)
            .await
            .unwrap()
            .args,
        rtk_codec::to_vec(&7u32).unwrap()
    );
    p.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_quoting_reply_loses_its_excerpt_when_its_target_burns_even_where_never_held() {
    never_held_quote_burn(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn direct_proofless_notices_redact_quotes_only_where_the_target_was_never_held() {
    never_held_quote_burn(Some(false)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_proofless_notices_redact_quotes_only_where_the_target_was_never_held() {
    never_held_quote_burn(Some(true)).await;
}

// None exercises the legacy snapshot; Some selects the native or direct ordered replay (§8.5).
async fn never_held_quote_burn(native: Option<bool>) {
    let pki = Pki::new(Arc::new(SystemClock));
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 521, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 522, PrincipalKind::Human).await;
    let carol = Member::enroll(&pki, 523, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    introduce(&alice, &carol).await;
    introduce(&bob, &carol).await;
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
    join(&pki, &alice, &a, &bob, space).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;

    // Bob's message reaches Alice before Carol joins: Carol never holds it.
    let id = bob
        .endpoint
        .send(text(space, thread, "the quick brown fox"))
        .await
        .unwrap();
    b.wait_accepted(id, WAIT).await.unwrap();
    let target = bob.endpoint.sent_ref(id).await.unwrap();
    held(&alice, target).await;
    join(&pki, &alice, &a, &carol, space).await;
    let id = alice
        .endpoint
        .reply(target, thread, "indeed".into(), Some("quick brown".into()))
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let reply = alice.endpoint.sent_ref(id).await.unwrap();
    held(&carol, reply).await;
    carol
        .endpoint
        .apply_burn_feed(space, Vec::new(), pki.burn_head(space, reply.seq))
        .await
        .unwrap();
    assert_eq!(
        carol.endpoint.reply_state(reply).await.unwrap(),
        ReplyState::TargetUnavailable(Some(Quoted::Unverified("quick brown".into())))
    );

    let quoted = |answer: rtk_labels::ux::DisclosureAnswer| {
        answer
            .limits
            .iter()
            .any(|line| line.contains("Quoted excerpts"))
    };
    assert!(quoted(
        alice.endpoint.message_disclosures(target).await.unwrap()
    ));

    // The author burns the target; the feed carries it to Carol, who never held it.
    let feeds = pki.global_burn(&broker, &bob, target, 2).await;
    if let Some(native) = native {
        let notice = feeds.statement.tombstones[0].statement.notice().unwrap();
        let event = rtk_proto::AuthorityEvent::Burn(notice.clone());
        let entry = rtk_proto::JournalEntry::after(
            &rtk_proto::JournalHead::genesis(rtk_proto::Scope::Space(space)),
            Generation(1),
            event.dedup_key().unwrap(),
            rtk_codec::to_vec(&event).unwrap(),
        )
        .unwrap();
        let head = rtk_proto::Signed::sign(
            rtk_retention::feed::BurnFeedHead {
                space,
                journal: rtk_proto::FeedHead {
                    position: entry.position(),
                    hash: entry.hash().0,
                },
                through: reply.seq,
                at: pki.now(),
            },
            &pki.broker,
        )
        .unwrap();
        if native {
            broker.burn_sync_page(
                space,
                Ok(rtk_broker::burn_feed::Page {
                    query: rtk_broker::burn_feed::Query {
                        witnessed: None,
                        space,
                        after: 0,
                        nonce: [0; 32],
                    },
                    entries: vec![
                        rtk_proto::Signed::sign(
                            rtk_retention::feed::BurnFeedRecord {
                                head: entry.head(),
                                prev_hash: entry.prev_hash(),
                                notice: Some(notice),
                                proof: None,
                                compacted: None,
                            },
                            &pki.broker,
                        )
                        .unwrap(),
                    ],
                    head,
                }),
            );
            c.synchronize_burns().await.unwrap();
        } else {
            carol
                .endpoint
                .apply_burn_feed(
                    space,
                    vec![rtk_sdk::BurnFeedEntry {
                        entry,
                        tombstone: None,
                        annotation: None,
                    }],
                    head,
                )
                .await
                .unwrap();
        }
        assert!(
            alice.endpoint.body(target).await.is_ok(),
            "notice-only replay supplies no deletion authority for a held target"
        );
    } else {
        carol.endpoint.apply_feeds(feeds.clone()).await.unwrap();
    }
    assert_eq!(
        carol.endpoint.reply_state(reply).await.unwrap(),
        ReplyState::TargetBurned
    );
    // The excerpt is gone from what Carol's endpoint holds, not only from its rendering.
    let dispatched = carol.endpoint.dispatch(reply).await.unwrap();
    assert!(dispatched.message_value.message().body().quote.is_none());
    assert_eq!(dispatched.reply, Some(ReplyState::TargetBurned));

    // Where the target was held, it burns and the reply's excerpt goes with it.
    alice.endpoint.apply_feeds(feeds).await.unwrap();
    assert_eq!(status(&alice, target).await, HistoryStatus::Burned);
    assert!(quoted(
        alice.endpoint.message_disclosures(target).await.unwrap()
    ));
    assert_eq!(
        alice.endpoint.reply_state(reply).await.unwrap(),
        ReplyState::TargetBurned
    );
    for client in [a, b, c] {
        client.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_elapsed_trigger_burns_the_copy_at_every_content_boundary() {
    let clock = ManualClock::new(SystemClock.now());
    let p = Pair::new(Arc::new(clock.clone()), 531).await;
    let read = p
        .alice_sends(within_a_minute(text(p.space, p.thread, "read me soon")))
        .await;
    let located = p
        .alice_sends(within_a_minute(text(p.space, p.thread, "find me soon")))
        .await;
    let quoted = p
        .alice_sends(within_a_minute(text(p.space, p.thread, "quote me soon")))
        .await;
    let green = p.alice_sends(write(p.space, p.thread, b"green")).await;
    let red = p
        .alice_sends(within_a_minute(write(p.space, p.thread, b"red")))
        .await;
    let exported = p
        .alice_sends(within_a_minute(text(p.space, p.thread, "export me soon")))
        .await;
    let (_, staged) = p
        .bob
        .endpoint
        .stage_bundle_files(p.space, Seq(exported.seq.0 - 1), 1 << 24, 10_000, false)
        .await
        .unwrap();
    let locator = p.bob.endpoint.create_locator(located).await.unwrap();
    assert!(p.bob.endpoint.body(read).await.is_ok());
    assert_eq!(
        p.bob
            .endpoint
            .register(p.space, "status".into())
            .await
            .unwrap()
            .unwrap()
            .value,
        b"red"
    );

    clock.advance(DurationMs::from_mins(2));
    // No other read or export has burned the staged message yet.
    assert_eq!(
        p.bob
            .endpoint
            .publish_bundles(vec![staged])
            .await
            .unwrap_err()
            .outcome(),
        Outcome::BundleStale
    );
    // Reading the body: refused, and the copy is burned for good.
    assert_eq!(
        p.bob.endpoint.body(read).await.unwrap_err().outcome(),
        Outcome::TargetBurned
    );
    assert_eq!(status(&p.bob, read).await, HistoryStatus::Burned);
    // Resolving a locator to it.
    assert_eq!(
        p.bob
            .endpoint
            .resolve_locator(locator)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::TargetBurned
    );
    assert_eq!(status(&p.bob, located).await, HistoryStatus::Burned);
    // Quoting it.
    assert_eq!(
        p.bob
            .endpoint
            .reply(quoted, p.thread, "so?".into(), Some("quote me".into()))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::TargetBurned
    );
    assert_eq!(status(&p.bob, quoted).await, HistoryStatus::Burned);
    // Reading the register: the expired write burns and the previous value is current.
    let value = p
        .bob
        .endpoint
        .register(p.space, "status".into())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (value.seq, value.value.as_slice()),
        (green.seq, &b"green"[..])
    );
    assert_eq!(status(&p.bob, red).await, HistoryStatus::Burned);
    // Exporting it: the copy burns first and travels as its header alone.
    p.bob
        .endpoint
        .export_bundle(p.space, Seq(0), 1 << 24, 10_000)
        .await
        .unwrap();
    assert_eq!(status(&p.bob, exported).await, HistoryStatus::Burned);
    p.close().await;
}

const SAID: &str = "what alice said to bob";
const MADE: &str = "what bob made of the message";

/// Bob has read a message of Alice's, and then went offline.
struct Read {
    broker: common::SqliteBroker,
    pki: Pki,
    alice: Member,
    bob: Member,
    a: BrokerClient,
    thread: ThreadId,
    source: MessageRef,
    /// Something Bob wrote himself before.
    own: MessageRef,
}

impl Read {
    async fn new(seed: u64) -> Read {
        Read::after(Pair::new(Arc::new(SystemClock), seed).await).await
    }

    /// In a team, where Alice lets Bob archive.
    async fn archiving(seed: u64) -> Read {
        let read = Read::after(Pair::within(Arc::new(SystemClock), seed, true).await).await;
        read.let_archive().await;
        read
    }

    async fn after(p: Pair) -> Read {
        let (space, thread) = (p.space, p.thread);
        let source = p.alice_sends(text(space, thread, SAID)).await;
        let own = p.bob.endpoint.send_text(space, thread, "a draft".into());
        let own = own.await.unwrap();
        p.b.wait_accepted(own, WAIT).await.unwrap();
        let own = p.bob.endpoint.sent_ref(own).await.unwrap();
        p.b.close().await;
        Read {
            broker: p.broker,
            pki: p.pki,
            alice: p.alice,
            bob: p.bob,
            a: p.a,
            thread,
            source,
            own,
        }
    }

    async fn made(&self) -> rtk_sdk::OutboxId {
        let sources = vec![self.source];
        let made = &self.bob.endpoint;
        let made = made.send_derived(self.source.space, self.thread, MADE.into(), sources);
        made.await.unwrap()
    }

    /// Bob learns that Alice's message burned for everybody.
    async fn burn(&self) {
        let feeds = feeds_that_burn(&self.pki, &self.broker, &self.alice, self.source).await;
        self.bob.endpoint.apply_feeds(feeds).await.unwrap();
    }

    async fn let_archive(&self) {
        let rights = ["read", "send", "declassify"].map(|right| Right::new(right).unwrap());
        let rules = rtk_sdk::AuthorityRules {
            rights: Some(rights.into()),
            ..Default::default()
        };
        let (space, bob) = (self.source.space, &self.bob);
        let alice = &self.alice.endpoint;
        let given = alice.publish_authority(space, bob.principal, rules);
        let given = self.a.wait_accepted(given.await.unwrap(), WAIT).await;
        let given = given.unwrap();
        let b = self.connect_bob();
        eventually(&bob.endpoint, || async {
            bob.endpoint.space_info(space).await.unwrap().cursor >= given
        })
        .await;
        b.close().await;
    }

    /// Whether Bob's record of his own `message` still opens what he signed, as an archive has to
    /// know.
    async fn archives(&self, message: MessageRef) -> Result<(), Outcome> {
        let (bob, space) = (&self.bob.endpoint, message.space);
        let (archive, hour) = (rtk_sdk::ArchiveId([7; 16]), DurationMs::from_hours(1));
        let until = bob.now().saturating_add(hour);
        let consent = bob.consent_to_archive(archive, space, hour, until, 1);
        let plan = rtk_sdk::ArchivePlan {
            archive,
            space,
            sources: vec![message],
            retention: hour,
            custodians: vec![consent.await.unwrap()],
        };
        let made = bob.archive_system(plan).await;
        made.map(drop).map_err(|error| error.outcome())
    }

    fn connect_bob(&self) -> BrokerClient {
        BrokerClient::start(self.bob.endpoint.clone(), self.broker.connector())
    }

    async fn bob_says(&self, id: rtk_sdk::OutboxId) -> OutboxStatus {
        self.bob.endpoint.outbox_status(id).await.unwrap()
    }
}

/// Whether the database of `member` holds `words` anywhere.
fn on_disk(member: &Member, words: &str) -> bool {
    let snapshot = member.snapshot();
    let mut places = snapshot.windows(words.len());
    places.any(|bytes| bytes == words.as_bytes())
}

const UNKNOWN: OutboxStatus = OutboxStatus::Failed(Outcome::OutcomeUnknown { reason: None });

/// Bob makes a text of Alice's message, which waits or is sealed into a file that nobody was given yet.
/// The first notice of a burn for everybody erases it, and it is not sent in any way (§8.5).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burn_for_everybody_erases_the_text_that_waits_with_its_words() {
    for (seed, sealed) in [(4431, false), (4441, true)] {
        let read = Read::new(seed).await;
        let made = read.made().await;
        let endpoint = &read.bob.endpoint;
        let mut staged = None;
        if sealed {
            let (length, items) = (rtk_proto::MAX_BUNDLE_LEN, rtk_proto::MAX_BUNDLE_ITEMS);
            let (space, after) = (read.source.space, read.source.seq);
            let files = endpoint.stage_bundle_files(space, after, length, items, true);
            staged = Some(files.await.unwrap().1);
        }
        assert!(on_disk(&read.bob, MADE));
        read.burn().await;
        assert!(!on_disk(&read.bob, MADE), "sealed: {sealed}");
        if let Some(receipt) = staged {
            let given = endpoint.publish_bundles(vec![receipt]).await;
            assert_eq!(given.unwrap_err().outcome(), Outcome::BundleStale);
        }
        let b = read.connect_bob();
        let sent = b.wait_accepted(made, WAIT).await;
        assert_eq!(sent.unwrap_err().outcome(), Outcome::TargetBurned);
        read.a.close().await;
        b.close().await;
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Made {
    Text,
    /// An edit of Bob's own message: its author has to know which version counts.
    Edit,
    /// A reply that quotes Alice.
    Reply,
}

/// Bob handed what he made of Alice's message to a transport, and does not know whether it arrived. Once
/// the message burned for everybody it is not handed out again, also after a restart, and Bob
/// says that he does not know until the log tells him. If it arrived, his record says so; if not, it is
/// gone (§8.5, §8.6, §8.8).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_left_once_does_not_leave_again_after_its_source_burned() {
    let mut seed = 4451;
    for kind in [Made::Text, Made::Edit, Made::Reply] {
        for taken in [false, true] {
            seed += 10;
            let case = format!("{kind:?}, taken: {taken}");
            let mut read = Read::new(seed).await;
            let (space, thread, source) = (read.source.space, read.thread, read.source);
            let endpoint = &read.bob.endpoint;
            let made = match kind {
                Made::Text => read.made().await,
                Made::Edit => {
                    let mut edit = text(space, thread, MADE);
                    edit.payload = Payload::Text(TextPayload {
                        text: MADE.into(),
                        supersedes: Some(read.own),
                    });
                    edit.derived_from.insert(source);
                    endpoint.send(edit).await.unwrap()
                }
                Made::Reply => {
                    let reply = endpoint.reply(source, thread, MADE.into(), Some(SAID.into()));
                    reply.await.unwrap()
                }
            };
            let (id, copy) = endpoint.outbox_batch(16).await.unwrap().remove(0);
            assert_eq!(id, made);
            if taken {
                let answer = read.broker.sequence_raw(read.bob.device, copy).await;
                assert!(answer.is::<rtk_proto::SendAccepted>(), "{case}");
            }

            read.burn().await;
            for restarted in [false, true] {
                if restarted {
                    read.bob.reopen(&read.pki).await;
                }
                let batch = read.bob.endpoint.outbox_batch(16).await.unwrap();
                assert!(batch.is_empty(), "{case}");
                assert_eq!(read.bob_says(made).await, UNKNOWN, "{case}");
                let sent = read.bob.endpoint.sent_ref(made).await.unwrap_err();
                assert!(matches!(sent.outcome(), Outcome::OutcomeUnknown { .. }));
                assert!(!on_disk(&read.bob, SAID), "{case}");
                // An edit keeps its words until Bob knows whether it counts, a reply its own.
                assert_eq!(on_disk(&read.bob, MADE), kind != Made::Text, "{case}");
            }

            let endpoint = &read.bob.endpoint;
            let later = endpoint.send_text(space, thread, "later".into());
            let later = later.await.unwrap();
            // Signed for the place that the first one gave up.
            assert_eq!(endpoint.outbox_batch(16).await.unwrap()[0].0, later);
            let b = read.connect_bob();
            b.wait_accepted(later, WAIT).await.unwrap();
            if taken {
                b.wait_accepted(made, WAIT).await.unwrap();
                let sent = endpoint.sent_ref(made).await.unwrap();
                assert!(sent.seq < endpoint.sent_ref(later).await.unwrap().seq);
                held(&read.alice, sent).await;
                let kept = endpoint.body(sent).await;
                if kind == Made::Text {
                    assert_eq!(kept.unwrap_err().outcome(), Outcome::TargetBurned);
                    assert_eq!(status(&read.bob, sent).await, HistoryStatus::Burned);
                    assert!(!on_disk(&read.bob, MADE));
                } else {
                    let kept = kept.unwrap();
                    assert!(matches!(kept.payload, Payload::Text(t) if t.text == MADE));
                    let quoted = (kind == Made::Reply).then_some(ReplyState::TargetBurned);
                    assert_eq!(kept.reply, quoted, "{case}");
                }
            } else {
                let outcome = match kind {
                    Made::Reply => Outcome::BurnedBeforeDelivery,
                    _ => Outcome::TargetBurned,
                };
                assert_eq!(read.bob_says(made).await, OutboxStatus::Failed(outcome));
                assert_eq!(on_disk(&read.bob, MADE), kind == Made::Reply, "{case}");
                let log = read.broker.log(space).await;
                let key = rtk_proto::IdempotencyKey(made.0);
                assert!(
                    log.iter()
                        .all(|item| item.header.statement.idempotency_key != key)
                );
            }
            let info = endpoint.space_info(space).await.unwrap();
            assert_eq!(info.state, rtk_sdk::SpaceState::Active, "{case}");
            b.close().await;
            read.a.close().await;
        }
    }
}

/// What Bob handed out quotes one message of Alice's and is made of another, and both burn, in either
/// order. He says that he does not know what became of it until the log tells him, and whatever that
/// is, he goes on receiving and sending (§8.5, §8.6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reply_that_lost_both_its_quote_and_its_source_holds_nothing_up() {
    let mut seed = 4571;
    for edit in [false, true] {
        for quote_first in [true, false] {
            for taken in [true, false] {
                seed += 10;
                let case = format!("edit: {edit}, quote first: {quote_first}, taken: {taken}");
                let read = Read::new(seed).await;
                let (space, thread, quoted) = (read.source.space, read.thread, read.source);
                let endpoint = &read.bob.endpoint;
                let b = read.connect_bob();
                let used = read.alice.endpoint.send_text(space, thread, "used".into());
                let used = used.await.unwrap();
                read.a.wait_accepted(used, WAIT).await.unwrap();
                let used = read.alice.endpoint.sent_ref(used).await.unwrap();
                held(&read.bob, used).await;
                b.close().await;

                let mut reply = text(space, thread, MADE);
                if edit {
                    reply.payload = Payload::Text(TextPayload {
                        text: MADE.into(),
                        supersedes: Some(read.own),
                    });
                }
                let excerpt = Excerpt::Text(SAID.into());
                reply.reply_to = Some(quoted);
                reply.quote = Some(Quote {
                    excerpt_digest: rtk_sdk::excerpt_digest(&excerpt).unwrap(),
                    excerpt,
                });
                reply.derived_from.insert(used);
                let made = endpoint.send(reply).await.unwrap();
                let (id, copy) = endpoint.outbox_batch(16).await.unwrap().remove(0);
                assert_eq!(id, made);
                if taken {
                    let answer = read.broker.sequence_raw(read.bob.device, copy).await;
                    assert!(answer.is::<rtk_proto::SendAccepted>(), "{case}");
                }
                let burned = if quote_first {
                    [quoted, used]
                } else {
                    [used, quoted]
                };
                for (message, position) in burned.into_iter().zip(2..) {
                    let burn = read
                        .pki
                        .global_burn(&read.broker, &read.alice, message, position);
                    endpoint.apply_feeds(burn.await).await.unwrap();
                    assert!(endpoint.outbox_batch(16).await.unwrap().is_empty());
                    assert_eq!(read.bob_says(made).await, UNKNOWN, "{case}");
                }
                assert!(!on_disk(&read.bob, SAID), "{case}");
                assert_eq!(on_disk(&read.bob, MADE), edit, "{case}");

                let later = endpoint.send_text(space, thread, "later".into());
                let later = later.await.unwrap();
                assert_eq!(endpoint.outbox_batch(16).await.unwrap()[0].0, later);
                let b = read.connect_bob();
                let sent = b.wait_accepted(later, WAIT).await;
                assert!(sent.is_ok(), "{case}: {sent:?}");
                if taken {
                    b.wait_accepted(made, WAIT).await.unwrap();
                    let sent = endpoint.sent_ref(made).await.unwrap();
                    held(&read.alice, sent).await;
                    assert_eq!(endpoint.body(sent).await.is_ok(), edit, "{case}");
                } else {
                    let gone = OutboxStatus::Failed(Outcome::TargetBurned);
                    assert_eq!(read.bob_says(made).await, gone, "{case}");
                    assert!(!on_disk(&read.bob, MADE), "{case}");
                }
                b.close().await;
                read.a.close().await;
            }
        }
    }
}

/// The message that Bob's reply quotes burned before he heard that the broker had the reply. His record
/// says that the excerpt was taken out of it, and is not taken for damaged (§6.7).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reply_accepted_after_its_quote_burned_is_marked() {
    for (seed, given_up) in [(4661, false), (4671, true)] {
        let read = Read::archiving(seed).await;
        let endpoint = &read.bob.endpoint;
        let reply = endpoint.reply(read.source, read.thread, MADE.into(), Some(SAID.into()));
        let reply = reply.await.unwrap();
        let copy = endpoint.outbox_batch(16).await.unwrap().remove(0).1;
        let answer = read.broker.sequence_raw(read.bob.device, copy).await;
        assert!(answer.is::<rtk_proto::SendAccepted>());
        read.burn().await;
        if given_up {
            assert!(endpoint.outbox_batch(16).await.unwrap().is_empty());
        }
        let b = read.connect_bob();
        b.wait_accepted(reply, WAIT).await.unwrap();
        let reply = endpoint.sent_ref(reply).await.unwrap();
        let body = endpoint.body(reply).await.unwrap();
        assert_eq!(body.reply, Some(ReplyState::TargetBurned));
        assert_eq!(read.archives(read.own).await, Ok(()));
        let archived = read.archives(reply).await;
        assert_eq!(archived, Err(Outcome::TargetBurned), "{given_up}");
        b.close().await;
        read.a.close().await;
    }
}

/// The broker did not answer a text whose source then burned for everybody. The next session finds out
/// whether the broker has it, without another try, also if Bob emptied his outbox before (§8.5, §10.1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unanswered_text_is_not_tried_again_after_its_source_burned() {
    let cases = [
        (4541, false, false),
        (4551, true, false),
        (4681, false, true),
        (4691, true, true),
    ];
    for (seed, taken, emptied) in cases {
        let read = Read::new(seed).await;
        let made = read.made().await;
        let (before, accepted) = (read.broker.send_attempts(), read.broker.accepted());
        if taken {
            read.broker.drop_next_acceptance();
        } else {
            read.broker.overload_sends(100, true);
        }
        let b = read.connect_bob();
        eventually(&read.bob.endpoint, || async {
            read.broker.send_attempts() > before && (!taken || read.broker.accepted() > accepted)
        })
        .await;
        b.close().await;
        read.broker.overload_sends(0, false);
        let tried = read.broker.send_attempts();
        read.burn().await;
        assert_eq!(read.bob_says(made).await, UNKNOWN);
        assert!(!on_disk(&read.bob, MADE), "taken: {taken}");
        let endpoint = &read.bob.endpoint;
        if emptied {
            assert!(endpoint.outbox_batch(16).await.unwrap().is_empty());
            assert_eq!(read.bob_says(made).await, UNKNOWN);
        }
        let epoch = async || {
            let info = endpoint.space_info(read.source.space).await;
            info.unwrap().epoch
        };
        let before = epoch().await;

        let b = read.connect_bob();
        let answer = b.wait_accepted(made, WAIT).await;
        if taken {
            answer.unwrap();
        } else {
            assert_eq!(answer.unwrap_err().outcome(), Outcome::TargetBurned);
        }
        // Reading was enough: no later commit had to settle it.
        assert_eq!(epoch().await, before);
        let made = rtk_proto::IdempotencyKey(made.0);
        let log = read.broker.log(read.source.space).await;
        let there = log.iter().map(|item| item.header.statement.idempotency_key);
        assert_eq!(there.filter(|key| *key == made).count(), usize::from(taken));
        // Whatever else Bob's device sent since, such as the update that ends the epoch, this text
        // was not among it.
        let since = read.broker.send_attempts() - tried;
        assert!(since <= u64::from(taken), "tried again: {since}");
        b.close().await;
        read.a.close().await;
    }
}

/// The broker did not answer the first budget of tries, nor the one that the next session gave the text.
/// Then its source burned, and Bob emptied his outbox. A session that reads the space to its end still
/// finds out that the broker does not have it, also after a restart, unless a file took a copy along
/// (§8.5, §10.1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_text_whose_new_tries_went_unanswered_is_settled_by_reading() {
    for (seed, in_a_file) in [(4701, false), (4711, true)] {
        let mut read = Read::new(seed).await;
        let space = read.source.space;
        let one_try = rtk_delivery::RetryPolicy {
            base: DurationMs::from_millis(10),
            cap: DurationMs::from_millis(10),
            horizon: DurationMs::from_hours(1),
            max_attempts: 1,
            poison_after: 2,
        };
        retry::set_retry_policy(&read.bob, one_try);
        let made = read.made().await;
        let before = read.broker.send_attempts();
        read.broker.overload_sends(100, true);
        for tries in [1, 2] {
            let b = read.connect_bob();
            eventually(&read.bob.endpoint, || async {
                read.broker.send_attempts() == before + tries
            })
            .await;
            b.close().await;
        }
        if in_a_file {
            let given = common::exported_messages(&read.bob, space).await;
            let given = given.iter().map(|sent| &sent.header.statement);
            let given: Vec<_> = given.map(|header| header.idempotency_key).collect();
            assert_eq!(given, [rtk_proto::IdempotencyKey(made.0)]);
        }
        read.burn().await;
        let left = read.bob.endpoint.outbox_batch(16).await.unwrap();
        assert!(left.is_empty());
        assert_eq!(read.bob_says(made).await, UNKNOWN);

        read.bob.reopen(&read.pki).await;
        assert_eq!(read.bob_says(made).await, UNKNOWN);
        let epoch = async || read.bob.endpoint.space_info(space).await.unwrap().epoch;
        let epoch_before = epoch().await;
        read.broker.overload_sends(0, false);
        let b = read.connect_bob();
        b.connected(WAIT).await.unwrap();
        b.read_through(space, WAIT).await.unwrap();
        let (within, known) = if in_a_file {
            (std::time::Duration::from_secs(2), UNKNOWN)
        } else {
            (WAIT, OutboxStatus::Failed(Outcome::TargetBurned))
        };
        b.wait_accepted(made, within).await.unwrap_err();
        assert_eq!(read.bob_says(made).await, known, "in a file: {in_a_file}");
        // No later commit had to settle it, and none did.
        assert_eq!(epoch().await, epoch_before);
        assert_eq!(read.broker.send_attempts(), before + 2);
        b.close().await;
        read.a.close().await;
    }
}

/// A reply was sealed with its excerpt and given to nobody when the message it quotes burned. It leaves,
/// and the excerpt does not (§6.7).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sealed_reply_leaves_without_the_excerpt_that_burned() {
    let read = Read::archiving(4561).await;
    let (space, thread, source) = (read.source.space, read.thread, read.source);
    let endpoint = &read.bob.endpoint;
    let reply = endpoint.reply(source, thread, MADE.into(), Some(SAID.into()));
    let reply = reply.await.unwrap();
    let (length, items) = (rtk_proto::MAX_BUNDLE_LEN, rtk_proto::MAX_BUNDLE_ITEMS);
    let files = endpoint.stage_bundle_files(space, source.seq, length, items, true);
    let receipt = files.await.unwrap().1;
    read.burn().await;
    let given = endpoint.publish_bundles(vec![receipt]).await;
    assert_eq!(given.unwrap_err().outcome(), Outcome::BundleStale);
    let b = read.connect_bob();
    b.wait_accepted(reply, WAIT).await.unwrap();
    let reply = endpoint.sent_ref(reply).await.unwrap();
    held(&read.alice, reply).await;
    // Alice's device was not told of the burn: an excerpt in the reply would still show.
    let came = read.alice.endpoint.body(reply).await.unwrap();
    assert!(matches!(came.payload, Payload::Text(t) if t.text == MADE));
    assert_eq!(came.reply, Some(ReplyState::Resolved(None)));
    // It was signed without the excerpt, so nothing is missing from it.
    assert_eq!(read.archives(reply).await, Ok(()));
    b.close().await;
    read.a.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn conditional_chain_survives_a_base_expiring_while_one_member_is_away() {
    let clock = Arc::new(ManualClock::new(SystemClock.now()));
    let pki = Pki::new(clock.clone());
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, 5311, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 5312, PrincipalKind::Human).await;
    let carol = Member::enroll(&pki, 5313, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    introduce(&alice, &carol).await;
    introduce(&bob, &carol).await;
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
    join(&pki, &alice, &a, &bob, space).await;
    join(&pki, &alice, &a, &carol, space).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let send = async |value: &str, base| {
        let id = alice
            .endpoint
            .write_register(
                space,
                thread,
                "status".into(),
                value.as_bytes().to_vec(),
                base,
            )
            .await
            .unwrap();
        a.wait_accepted(id, WAIT).await.unwrap()
    };
    let old = send("old", None).await;
    eventually(&carol.endpoint, || async {
        carol.endpoint.space_info(space).await.unwrap().cursor >= old
    })
    .await;
    c.close().await;
    let id = alice
        .endpoint
        .send(within_a_minute(write(space, thread, b"private")))
        .await
        .unwrap();
    let base = a.wait_accepted(id, WAIT).await.unwrap();
    let next = send("next", Some(base)).await;
    let last = send("last", Some(next)).await;
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= last
    })
    .await;
    clock.advance(DurationMs::from_mins(2));
    // A position newer than the head of a different register is still
    // ineligible if its deadline passed before this comparison.
    let late = alice
        .endpoint
        .write_register(space, thread, "other".into(), vec![1], Some(base))
        .await
        .unwrap();
    assert_eq!(
        a.wait_accepted(late, WAIT).await.unwrap_err().outcome(),
        Outcome::CasConflict
    );
    // Export after expiry so the courier carries only the signed header at base.
    for file in alice
        .endpoint
        .export_bundle(space, old, rtk_proto::MAX_BUNDLE_LEN, 1000)
        .await
        .unwrap()
    {
        carol.endpoint.import_bundle(file).await.unwrap();
    }
    for (member, unseen) in [(&alice, false), (&bob, false), (&carol, true)] {
        let value = member
            .endpoint
            .register(space, "status".into())
            .await
            .unwrap()
            .unwrap();
        assert_eq!((value.seq, value.value.as_slice()), (last, &b"last"[..]));
        assert_eq!(value.unseen_base, unseen);
    }
    assert!(
        carol
            .endpoint
            .register(space, "other".into())
            .await
            .unwrap()
            .is_none()
    );
    let history = carol
        .endpoint
        .register_versions(space, "status".into(), Some(old), 10)
        .await
        .unwrap();
    assert_eq!(
        history
            .iter()
            .map(|(m, unseen)| (m.seq, *unseen))
            .collect::<Vec<_>>(),
        [(next, true), (last, true)]
    );
    let reset = send("reset", None).await;
    for file in alice
        .endpoint
        .export_bundle(space, last, rtk_proto::MAX_BUNDLE_LEN, 1000)
        .await
        .unwrap()
    {
        carol.endpoint.import_bundle(file).await.unwrap();
    }
    let value = carol
        .endpoint
        .register(space, "status".into())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(value.seq, reset);
    assert!(!value.unseen_base);
    a.close().await;
    b.close().await;
}
