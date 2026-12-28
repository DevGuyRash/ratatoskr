//! What a burn removes (§8.5, §8.10, §6.7, §6.13): every copy derived from a burned message's
//! content goes with it, a register falls back to its previous valid write, a quoting reply
//! loses its excerpt when its target burns (also where the target was never held), erasure is
//! reported only once nothing is left, and a time trigger that elapsed burns the copy at every
//! boundary that shows or acts on content.

mod common;
#[path = "common/damage.rs"]
mod damage;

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
    eventually(&bob.endpoint, || async {
        bob.endpoint
            .thread_title(space, thread)
            .await
            .unwrap()
            .as_deref()
            == Some(canary)
    })
    .await;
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
use rtk_proto::{Audience, HeaderBurnClass, Payload, PrincipalKind, RegisterWrite, TextPayload};
use rtk_sdk::{
    BrokerClient, Compose, EffectRunner, Erasure, HistoryStatus, Quoted, ReplyState, RequestSpec,
    SpaceKind,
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
        let pki = Pki::new(clock);
        let broker = pki.sqlite_broker();
        let alice = Member::enroll(&pki, seed, PrincipalKind::Human).await;
        let bob = Member::enroll(&pki, seed + 1, PrincipalKind::Human).await;
        introduce(&alice, &bob).await;
        let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
        let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
        a.connected(WAIT).await.unwrap();
        b.connected(WAIT).await.unwrap();
        let space = direct_space(&pki, &alice, &a, &bob).await;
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
    // Incident's floor is exactly 30 days (§6.15), inclusive at the boundary (§8.3).
    clock.advance(DurationMs::from_days(30));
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

/// Bob makes a text of Alice's message, which waits or is sealed into a file that nobody was given yet.
/// The first notice of a burn for everybody erases it, and it is not sent in any way (§8.5).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burn_for_everybody_erases_the_text_that_waits_with_its_words() {
    let pki = common::system_pki();
    let broker = pki.sqlite_broker();
    for (seed, sealed) in [(4431, false), (4441, true)] {
        let alice = Member::enroll(&pki, seed, PrincipalKind::Human).await;
        let bob = Member::enroll(&pki, seed + 1, PrincipalKind::Human).await;
        introduce(&alice, &bob).await;
        let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
        let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
        a.connected(WAIT).await.unwrap();
        b.connected(WAIT).await.unwrap();
        let space = direct_space(&pki, &alice, &a, &bob).await;
        let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
        let said = alice.endpoint.send_text(space, thread, "said".into()).await;
        let said = said.unwrap();
        a.wait_accepted(said, WAIT).await.unwrap();
        let source = alice.endpoint.sent_ref(said).await.unwrap();
        held(&bob, source).await;
        b.close().await;

        let words = "what bob made of the message";
        let on_disk = || {
            let snapshot = bob.snapshot();
            let mut places = snapshot.windows(words.len());
            places.any(|bytes| bytes == words.as_bytes())
        };
        let endpoint = &bob.endpoint;
        let made = endpoint.send_derived(space, thread, words.into(), vec![source]);
        let made = made.await.unwrap();
        let mut staged = None;
        if sealed {
            let (length, items) = (rtk_proto::MAX_BUNDLE_LEN, rtk_proto::MAX_BUNDLE_ITEMS);
            let files = endpoint.stage_bundle_files(space, source.seq, length, items, true);
            staged = Some(files.await.unwrap().1);
        }
        assert!(on_disk());
        let feeds = feeds_that_burn(&pki, &broker, &alice, source).await;
        endpoint.apply_feeds(feeds).await.unwrap();
        assert!(!on_disk(), "sealed: {sealed}");
        if let Some(receipt) = staged {
            let given = endpoint.publish_bundles(vec![receipt]).await;
            assert_eq!(given.unwrap_err().outcome(), Outcome::BundleStale);
        }
        let b = BrokerClient::start(endpoint.clone(), broker.connector());
        let sent = b.wait_accepted(made, WAIT).await;
        assert_eq!(sent.unwrap_err().outcome(), Outcome::TargetBurned);
        a.close().await;
        b.close().await;
    }
}
