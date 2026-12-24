//! What a connected session does unasked, and what a secret use learns before it starts, against a
//! real broker (PRD §7.11 steps 1 to 3, §8.5, §15.1).
#[path = "../../rtk-bridges/tests/support/deployment.rs"]
mod deployment;
mod enrollment {
    //! What the deployment enrolls its members with.
    use super::sdk::{Member, Pki};
    pub async fn enroll_custody(
        pki: &Pki,
        seed: u64,
        kind: rtk_proto::PrincipalKind,
        custody: rtk_types::KeyCustody,
    ) -> Member {
        Member::enroll_with_custody(pki, seed, kind, pki.feeds(1), custody).await
    }
}
#[path = "common/mod.rs"]
mod sdk;
use deployment::Deployment;
use rtk_policy::SpaceTemplate;
use rtk_proto::{Frame, FrameTransport, PrincipalKind, TransportError};
use rtk_sdk::{BrokerClient, Connector, OutboxStatus, SpaceKind, WssConnector};
use rtk_types::{DurationMs, HasOutcome, MessageRef, Outcome, SpaceId};
use sdk::{Member, WAIT, close_broker_client, eventually, introduce};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

const PENDING: &str = "native-burn-pending";

async fn member(world: &Deployment, seed: u64) -> Member {
    let custody = rtk_types::KeyCustody::PrincipalHeld;
    world.member(seed, PrincipalKind::Agent, custody).await
}

/// `member`'s own space, published.
async fn solo(world: &Deployment, member: &Member, client: &BrokerClient) -> SpaceId {
    let template = world.pki.template(SpaceTemplate::Solo);
    let created = member.endpoint.create_space(template, SpaceKind::Solo);
    let space = created.await.unwrap();
    world.publish(member, client, space).await;
    space
}

/// A message `member` sent to `space`, sequenced.
async fn sent(member: &Member, client: &BrokerClient, space: SpaceId) -> MessageRef {
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let text = member.endpoint.send_text(space, thread, "to burn".into());
    let id = text.await.unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    member.endpoint.sent_ref(id).await.unwrap()
}

async fn burn(member: &Member, client: &BrokerClient, target: MessageRef) {
    let request = member.endpoint.request_burn(target).await.unwrap();
    client.burn(request).await.unwrap();
}

/// The endpoint database, beside the endpoint that has it open.
fn records(member: &Member) -> rusqlite::Connection {
    let records = rusqlite::Connection::open(&member.db).unwrap();
    records.busy_timeout(WAIT).unwrap();
    records
}

fn count(records: &rusqlite::Connection, kind: &str) -> i64 {
    let count = "SELECT count(*) FROM sdk_records WHERE kind = ?1";
    records.query_row(count, [kind], |row| row.get(0)).unwrap()
}

fn put(records: &rusqlite::Connection, kind: &str, key: &[u8], value: &impl serde::Serialize) {
    let put = "INSERT OR REPLACE INTO sdk_records(kind, key, value) VALUES (?1, ?2, ?3)";
    let value = rtk_codec::to_vec(value).unwrap();
    records.execute(put, (kind, key, value)).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_use_applies_a_burn_this_device_was_never_told_of() {
    let world = Deployment::start().await;
    let alice = member(&world, 7301).await;
    let bob = member(&world, 7302).await;
    introduce(&alice, &bob).await;
    let a = world.client(&alice).await;
    let b = world.client(&bob).await;
    let template = world.pki.template(SpaceTemplate::Team);
    let created = alice.endpoint.create_space(template, SpaceKind::Group);
    let space = created.await.unwrap();
    world.publish(&alice, &a, space).await;
    b.flush();
    world.join(&alice, &a, &bob, space).await;
    let grown = alice.endpoint.acknowledge_membership(space, None);
    grown.await.unwrap();
    let target = sent(&alice, &a, space).await;
    eventually(&bob.endpoint, || async {
        bob.endpoint.body(target).await.is_ok()
    })
    .await;
    close_broker_client(b).await;

    // A session that never resumed its spaces is sent nothing of what happens in them.
    let b = world.client(&bob).await;
    burn(&alice, &a, target).await;
    bob.endpoint.body(target).await.unwrap();
    b.refresh_use_authority().await.unwrap();
    // Whether the burn was authorized shows only in the log, which this session has not read:
    // the message is hidden until then, and not called burned.
    let hidden = bob.endpoint.body(target).await.unwrap_err();
    assert_eq!(hidden.outcome(), Outcome::NotVisible);
    b.flush();
    eventually(&bob.endpoint, || async {
        let gone = bob.endpoint.body(target).await.unwrap_err();
        gone.outcome() == Outcome::TargetBurned
    })
    .await;
    // The notice does not say that it is the last one: the burn stays open until the whole feed was
    // read, as it is before the next use.
    b.synchronize_burns().await.unwrap();
    assert_eq!(count(&records(&bob), PENDING), 0);
    close_broker_client(a).await;
    close_broker_client(b).await;
}

/// The client the phone library starts comes back to a space it already had: it reads what it missed
/// there, and what it writes goes out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_starts_sending_works_on_in_the_spaces_it_had() {
    let world = Deployment::start().await;
    let alice = member(&world, 7341).await;
    let bob = member(&world, 7342).await;
    introduce(&alice, &bob).await;
    let a = world.client(&alice).await;
    let b = world.client(&bob).await;
    let template = world.pki.template(SpaceTemplate::Team);
    let created = alice.endpoint.create_space(template, SpaceKind::Group);
    let space = created.await.unwrap();
    world.publish(&alice, &a, space).await;
    b.flush();
    world.join(&alice, &a, &bob, space).await;
    let grown = alice.endpoint.acknowledge_membership(space, None);
    grown.await.unwrap();
    close_broker_client(b).await;
    let missed = sent(&alice, &a, space).await;

    let b = BrokerClient::start(bob.endpoint.clone(), world.connector());
    b.connected(WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.body(missed).await.is_ok()
    })
    .await;
    let written = sent(&bob, &b, space).await;
    eventually(&alice.endpoint, || async {
        alice.endpoint.body(written).await.is_ok()
    })
    .await;
    b.close().await;
    close_broker_client(a).await;
}

/// Alice asks for something and goes away. Bob refuses it, Carol receives it and leaves the space
/// after that. Alice hears of all three when she is back (PRD §6.4, §9.2), although neither of the
/// others is connected then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sender_that_was_away_learns_of_refusals_and_receipts() {
    let world = Deployment::start().await;
    let alice = member(&world, 7381).await;
    let bob = member(&world, 7382).await;
    let carol = member(&world, 7383).await;
    for (one, other) in [(&alice, &bob), (&alice, &carol), (&bob, &carol)] {
        introduce(one, other).await;
    }
    let a = world.client(&alice).await;
    let b = world.client(&bob).await;
    let c = world.client(&carol).await;
    let space = world.team((&alice, &a), &[(&bob, &b), (&carol, &c)]).await;
    close_broker_client(b).await;
    close_broker_client(c).await;
    use rtk_proto::{ConsentAction, ConsentDecision, ConsentRule, ConsentScope, ConsentSubject};
    let from_alice = ConsentRule::new(
        ConsentSubject::Principal(alice.principal),
        ConsentAction::Dispatch,
        ConsentDecision::Deny,
        None,
        ConsentScope::Global,
        None,
        false,
        None,
        None,
    );
    let kept = [
        ConsentAction::Contact,
        ConsentAction::Admission,
        ConsentAction::Dispatch,
        ConsentAction::Wake,
    ];
    let narrowed = bob.narrow_consent(&world.pki, vec![from_alice.unwrap()], &kept);
    narrowed.await;

    let right = rtk_policy::Right::new("send").unwrap();
    let hour = DurationMs::from_hours(1);
    let key = alice.endpoint.device_key();
    let capability = alice
        .endpoint
        .grant_capability(space, key, [right].into(), hour);
    let request = rtk_sdk::RequestSpec {
        space,
        thread: alice.endpoint.space_info(space).await.unwrap().main_thread,
        op: "send".into(),
        args: Vec::new(),
        capability: capability.await.unwrap(),
        deadline: alice.endpoint.now().saturating_add(hour),
        parent: None,
        audience: rtk_proto::Audience::ThreadSubscribers,
        wake: rtk_types::WakeLevel::None,
        wake_targets: Default::default(),
    };
    let (id, _) = alice.endpoint.request(request).await.unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let asked = alice.endpoint.sent_ref(id).await.unwrap();
    close_broker_client(a).await;
    assert_eq!(alice.endpoint.denial(asked).await.unwrap(), None);

    let b = BrokerClient::start(bob.endpoint.clone(), world.connector());
    let c = BrokerClient::start(carol.endpoint.clone(), world.connector());
    for (member, status) in [
        (
            &bob,
            rtk_sdk::HistoryStatus::Denied(Outcome::DeclinedByExecutor),
        ),
        (&carol, rtk_sdk::HistoryStatus::Validated),
    ] {
        eventually(&member.endpoint, || async {
            let entry = member.endpoint.history_entry(asked).await.unwrap();
            entry.is_some_and(|entry| entry.status == status)
        })
        .await;
        let held = records(member);
        eventually(&member.endpoint, || async {
            count(&held, "receipt-out") + count(&held, "denial-out") == 0
        })
        .await;
    }
    carol.endpoint.request_space_leave(space).await.unwrap();
    eventually(&carol.endpoint, || async {
        let info = carol.endpoint.space_info(space).await.unwrap();
        info.state == rtk_sdk::SpaceState::Removed
    })
    .await;
    let left = carol.endpoint.space_info(space).await.unwrap().removal;
    let Some(rtk_sdk::Removal::Signed(left)) = left else {
        panic!("{left:?}");
    };
    assert_eq!(left.cause, rtk_sdk::RemovalCause::Left);
    b.close().await;
    c.close().await;

    let a = BrokerClient::start(alice.endpoint.clone(), world.connector());
    eventually(&alice.endpoint, || async {
        alice.endpoint.denial(asked).await.unwrap() == Some(Outcome::DeclinedByExecutor)
    })
    .await;
    eventually(&alice.endpoint, || async {
        let receipts = alice.endpoint.receipts(asked).await.unwrap();
        [bob.device, carol.device].iter().all(|device| {
            receipts.iter().any(|receipt| {
                receipt.issuer() == rtk_proto::Issuer::Device(*device)
                    && receipt.kind() == rtk_proto::ReceiptKind::DeliveredToEndpoint
            })
        })
    })
    .await;
    let info = alice.endpoint.space_info(space).await.unwrap();
    assert!(!info.devices.contains(&carol.device), "she left before");
    a.close().await;
}

/// Bob wrote something while he was away, and more happened than one read brings: at the end of it Alice
/// took his right to write. What he wrote does not leave before he has read that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_leaves_before_the_last_page_was_read() {
    let world = Deployment::start().await;
    let alice = member(&world, 7361).await;
    let bob = member(&world, 7362).await;
    introduce(&alice, &bob).await;
    let a = world.client(&alice).await;
    let b = world.client(&bob).await;
    let template = world.pki.template(SpaceTemplate::Team);
    let created = alice.endpoint.create_space(template, SpaceKind::Group);
    let space = created.await.unwrap();
    world.publish(&alice, &a, space).await;
    b.flush();
    world.join(&alice, &a, &bob, space).await;
    let grown = alice.endpoint.acknowledge_membership(space, None);
    grown.await.unwrap();
    close_broker_client(b).await;
    let thread = bob.endpoint.space_info(space).await.unwrap().main_thread;
    let waiting = bob.endpoint.send_text(space, thread, "too late".into());
    let waiting = waiting.await.unwrap();

    // The broker answers a read with 128 items at most.
    for _ in 0..150 {
        sent(&alice, &a, space).await;
    }
    let rules = rtk_sdk::AuthorityRules {
        rights: Some([rtk_policy::Right::new("read").unwrap()].into()),
        ..Default::default()
    };
    let change = alice
        .endpoint
        .publish_authority(space, bob.principal, rules)
        .await;
    let taken = a.wait_accepted(change.unwrap(), WAIT).await.unwrap();

    let b = BrokerClient::start(bob.endpoint.clone(), world.connector());
    b.connected(WAIT).await.unwrap();
    // An unoptimized build takes its time for so many.
    let read = async {
        while bob.endpoint.space_info(space).await.unwrap().cursor < taken {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    tokio::time::timeout(WAIT * 6, read)
        .await
        .expect("Bob reads to the end");
    tokio::time::sleep(Duration::from_secs(2)).await;
    let status = bob.endpoint.outbox_status(waiting).await.unwrap();
    assert!(
        !matches!(status, OutboxStatus::Accepted { .. }),
        "{status:?}"
    );
    b.close().await;
    close_broker_client(a).await;
}

/// Bob's machine slept for a while. What Alice asked for meanwhile counts when it wakes: his device
/// reads the authority feeds again before it reads the request (§5.1). Carol's device never reads
/// them. It takes the request as it did before, and reads on in the space.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_sent_while_a_device_slept_counts_when_it_wakes() {
    let clock = rtk_env::ManualClock::new(rtk_env::Clock::now(&rtk_env::SystemClock));
    let world = Deployment::start_on(std::sync::Arc::new(clock.clone())).await;
    let alice = member(&world, 7361).await;
    let bob = member(&world, 7362).await;
    let carol = member(&world, 7363).await;
    for (one, other) in [(&alice, &bob), (&alice, &carol), (&bob, &carol)] {
        introduce(one, other).await;
    }
    let a = world.client(&alice).await;
    let b = world.client(&bob).await;
    let c = world.client(&carol).await;
    let space = world.team((&alice, &a), &[(&bob, &b), (&carol, &c)]).await;
    b.refresh_authority().await.unwrap();
    close_broker_client(b).await;
    close_broker_client(c).await;

    clock.advance(DurationMs::from_mins(6));
    a.refresh_authority().await.unwrap();
    let right = rtk_policy::Right::new("send").unwrap();
    let hour = DurationMs::from_hours(1);
    let key = alice.endpoint.device_key();
    let capability = alice
        .endpoint
        .grant_capability(space, key, [right].into(), hour);
    let request = rtk_sdk::RequestSpec {
        space,
        thread: alice.endpoint.space_info(space).await.unwrap().main_thread,
        op: "send".into(),
        args: Vec::new(),
        capability: capability.await.unwrap(),
        deadline: alice.endpoint.now().saturating_add(hour),
        parent: None,
        audience: rtk_proto::Audience::ThreadSubscribers,
        wake: rtk_types::WakeLevel::None,
        wake_targets: Default::default(),
    };
    let (id, _) = alice.endpoint.request(request).await.unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let asked = alice.endpoint.sent_ref(id).await.unwrap();
    let after = sent(&alice, &a, space).await;
    clock.advance(DurationMs::from_mins(4));

    let b = BrokerClient::start(bob.endpoint.clone(), world.connector());
    let c = BrokerClient::start(carol.endpoint.clone(), world.connector());
    for member in [&bob, &carol] {
        eventually(&member.endpoint, || async {
            member.endpoint.body(after).await.is_ok()
        })
        .await;
    }
    let history = bob.endpoint.history(space).await.unwrap();
    let row = history.iter().find(|row| row.message == asked).unwrap();
    assert_eq!(row.status, rtk_sdk::HistoryStatus::Validated);
    close_broker_client(a).await;
    b.close().await;
    c.close().await;
}

/// An agent runs many commands at once, and each reads the feeds. Whichever answer is applied first,
/// none of them is refused for coming after a later one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn commands_at_the_same_time_all_find_current_authority() {
    let world = Deployment::start().await;
    let alice = member(&world, 7371).await;
    // A log of one entry would be as long as the one the fixture's first feeds invent.
    member(&world, 7372).await;
    let a = world.client(&alice).await;
    solo(&world, &alice, &a).await;
    for round in 0..25 {
        let reads = (0..16).map(|_| a.refresh_authority());
        for read in futures::future::join_all(reads).await {
            read.unwrap_or_else(|error| panic!("round {round}: {error:?}"));
        }
        alice.endpoint.require_fresh_authority().await.unwrap();
    }
    close_broker_client(a).await;
}

/// The log of keys could not be checked for once, and that takes its head away at once. Whoever keeps
/// the device ready sees that the feeds have to be read again, however young the rest of them is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_log_that_cannot_be_checked_leaves_nobody_waiting_for_the_next_regular_read() {
    let world = Deployment::start().await;
    let alice = member(&world, 7351).await;
    // A log of one entry would be as long as the one the fixture's first feeds invent.
    member(&world, 7352).await;
    let a = world.client(&alice).await;
    solo(&world, &alice, &a).await;
    a.refresh_authority().await.unwrap();
    alice.endpoint.require_fresh_authority().await.unwrap();
    assert!(!alice.endpoint.authority_due().await.unwrap());

    alice.endpoint.monitoring_unavailable().await.unwrap();
    let refused = alice.endpoint.require_fresh_authority().await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyInputStale);
    assert!(alice.endpoint.authority_due().await.unwrap());
    a.refresh_authority().await.unwrap();
    alice.endpoint.require_fresh_authority().await.unwrap();
    assert!(!alice.endpoint.authority_due().await.unwrap());
    close_broker_client(a).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_use_sees_a_revocation_the_broker_holds_when_it_starts() {
    let world = Deployment::start().await;
    let alice = member(&world, 7311).await;
    // The members' starting marks name a key-transparency log of one entry.
    let _another = member(&world, 7312).await;
    let a = world.client(&alice).await;
    let space = solo(&world, &alice, &a).await;
    let authority = alice
        .endpoint
        .sign_secret_authority(
            [73; 32],
            rtk_types::Generation(1),
            space,
            rtk_proto::IngestOrigin::Import,
            [0; 32],
        )
        .await
        .unwrap();
    let expires = alice
        .endpoint
        .now()
        .saturating_add(rtk_types::DurationMs::from_days(1));
    let gift = rtk_sdk::SecretGift::new(&authority.statement, expires).unwrap();
    let handle = gift.handle;
    a.refresh_use_authority().await.unwrap();
    let state = alice.endpoint.secret_use_state(gift).await;
    assert!(state.unwrap().authority_allowed);

    // Revoked elsewhere: only the broker knows, and it tells nobody unasked.
    let revoke = rtk_broker::wire::RevokeSubmit {
        id: rtk_proto::RevocationId::from_bytes([74; 16]),
        target: rtk_proto::RevocationTarget::Secret { space, handle },
        compromised_since: None,
        requested_at: alice.endpoint.now(),
    };
    let _: rtk_broker::wire::SecretRevocationAck = a.request(&revoke, WAIT).await.unwrap();
    let unaware = alice.endpoint.secret_use_state(gift).await;
    assert!(unaware.unwrap().authority_allowed);
    a.refresh_use_authority().await.unwrap();
    let refused = alice.endpoint.secret_use_state(gift).await;
    let Err(refused) = refused else {
        panic!("a revoked secret is not used");
    };
    assert_eq!(refused.outcome(), Outcome::SecretUseDenied { reason: None });
    close_broker_client(a).await;
}

/// A restored device's hold ends only once every space's burn feed was replayed (§4.6 step 5).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_use_that_ends_a_resynchronization_replays_the_burn_feeds_first() {
    let world = Deployment::start().await;
    let alice = member(&world, 7321).await;
    // The members' starting marks name a key-transparency log of one entry.
    let _another = member(&world, 7322).await;
    let a = world.client(&alice).await;
    let space = solo(&world, &alice, &a).await;
    a.refresh_authority().await.unwrap();

    let mut held = alice.endpoint.rejoin_state().await.unwrap();
    held.resync_pending = true;
    held.detected_at = Some(alice.endpoint.now());
    {
        let records = records(&alice);
        put(&records, "singleton", b"rejoin", &held);
        // Without a replay this keeps the hold.
        let failed = Outcome::PolicyInputStale;
        put(&records, "burn-sync-error", space.as_bytes(), &failed);
    }
    assert!(alice.endpoint.resync_pending().await.unwrap());
    a.refresh_use_authority().await.unwrap();
    assert!(!alice.endpoint.resync_pending().await.unwrap());
    close_broker_client(a).await;
}

/// Hears of another burn just before the answer to a replay arrives.
struct LateBurn {
    inner: WssConnector,
    db: std::path::PathBuf,
    key: Vec<u8>,
    notice: rtk_proto::BurnNotice,
}
struct LateBurnTransport {
    inner: rtk_sdk::WssTransport,
    db: std::path::PathBuf,
    key: Vec<u8>,
    notice: rtk_proto::BurnNotice,
}
impl Connector for LateBurn {
    type Transport = LateBurnTransport;
    async fn connect(&mut self) -> rtk_sdk::Result<(Self::Transport, Option<[u8; 32]>)> {
        let (inner, exporter) = self.inner.connect().await?;
        let transport = LateBurnTransport {
            inner,
            db: self.db.clone(),
            key: self.key.clone(),
            notice: self.notice.clone(),
        };
        Ok((transport, exporter))
    }
}
impl FrameTransport for LateBurnTransport {
    fn max_frame_len(&self) -> usize {
        self.inner.max_frame_len()
    }
    async fn send(&mut self, frame: Frame) -> Result<(), TransportError> {
        self.inner.send(frame).await
    }
    async fn recv(&mut self) -> Result<Frame, TransportError> {
        let frame = self.inner.recv().await?;
        if frame.op == "burn.sync" {
            let records = rusqlite::Connection::open(&self.db).unwrap();
            records.busy_timeout(WAIT).unwrap();
            put(&records, PENDING, &self.key, &self.notice);
        }
        Ok(frame)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replay_leaves_a_burn_heard_of_after_it_asked_waiting() {
    let world = Deployment::start().await;
    let alice = member(&world, 7331).await;
    let a = world.client(&alice).await;
    let space = solo(&world, &alice, &a).await;
    let target = sent(&alice, &a, space).await;
    close_broker_client(a).await;

    let mut key = space.as_bytes().to_vec();
    key.extend_from_slice(&(target.seq.0 + 1).to_be_bytes());
    let notice = rtk_proto::BurnNotice {
        space,
        seq: rtk_types::Seq(target.seq.0 + 1),
        header_digest: target.header_digest,
        trigger_class: rtk_proto::BurnTriggerClass::Explicit,
        authorization_ref: [75; 32],
    };
    let connector = LateBurn {
        inner: world.connector(),
        db: alice.db.clone(),
        key,
        notice,
    };
    let a = BrokerClient::start_bootstrap(alice.endpoint.clone(), connector);
    a.connected(WAIT).await.unwrap();
    a.synchronize_burns().await.unwrap();
    assert_eq!(count(&records(&alice), PENDING), 1);
    a.close().await;
}

/// PRD §5: the client of an app that embeds the library is started once, with nothing to prepare. It
/// catches up with what its spaces hold, and what waits goes out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_started_for_an_app_catches_up_and_sends() {
    let world = Deployment::start().await;
    let alice = member(&world, 4871).await;
    let a = world.client(&alice).await;
    let space = solo(&world, &alice, &a).await;
    sent(&alice, &a, space).await;
    close_broker_client(a).await;

    let a = BrokerClient::start(alice.endpoint.clone(), world.connector());
    a.connected(WAIT).await.unwrap();
    sent(&alice, &a, space).await;
    a.close().await;
}

/// Counts how often a session reads the records of its spaces.
struct Reads;
static READS: AtomicUsize = AtomicUsize::new(0);
impl tracing::Subscriber for Reads {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        metadata.target() == "rtk_sdk::decode"
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        struct Space;
        impl tracing::field::Visit for Space {
            fn record_str(&mut self, _: &tracing::field::Field, value: &str) {
                if value.ends_with("::SpaceRecord") {
                    READS.fetch_add(1, Ordering::Relaxed);
                }
            }
            fn record_debug(&mut self, _: &tracing::field::Field, _: &dyn std::fmt::Debug) {}
        }
        event.record(&mut Space);
    }
}

/// The other tests of this file read spaces too, so these two parts share one test, which counts
/// only in a process of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_works_on_changes_and_once_a_second_and_not_on_every_answer() {
    const CHILD: &str = "RTK_SDK_SESSION_WORK_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let name = "a_session_works_on_changes_and_once_a_second_and_not_on_every_answer";
        let child = tokio::process::Command::new(std::env::current_exe().unwrap())
            .args([name, "--exact", "--nocapture"])
            .env(CHILD, "1")
            .kill_on_drop(true)
            .output();
        let output = child.await.unwrap();
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{said}");
        return;
    }
    tracing::subscriber::set_global_default(Reads).unwrap();
    let world = Deployment::start().await;
    let alice = member(&world, 7341).await;
    let a = world.client(&alice).await;
    let space = solo(&world, &alice, &a).await;
    sent(&alice, &a, space).await;

    // Answers change nothing in this endpoint, however many a caller asks for. What is still due
    // and the pass each second read the space a few times; a pass for each answer would read it
    // at least as often as there are answers.
    const ANSWERS: usize = 200;
    let question = rtk_broker::wire::ReadmittersRead { space };
    let before = READS.load(Ordering::Relaxed);
    for _ in 0..ANSWERS {
        let _: rtk_broker::wire::Readmitters = a.request(&question, WAIT).await.unwrap();
    }
    let reads = READS.load(Ordering::Relaxed) - before;
    assert!(
        reads < ANSWERS / 2,
        "{reads} reads of the space for {ANSWERS} answers"
    );

    // Work that nothing announced: the index names a queued message again.
    let records = records(&alice);
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    close_broker_client(a).await;
    let text = alice
        .endpoint
        .send_text(space, thread, "unannounced".into());
    let id = text.await.unwrap();
    let hidden: (Vec<u8>, Vec<u8>) = records
        .query_row(
            "DELETE FROM sdk_records WHERE kind = 'outbox-open' RETURNING key, value",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    let a = world.client(&alice).await;
    a.flush();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let status = alice.endpoint.outbox_status(id).await.unwrap();
    assert_eq!(status, OutboxStatus::Queued);
    let again = "INSERT INTO sdk_records(kind, key, value) VALUES ('outbox-open', ?1, ?2)";
    records.execute(again, hidden).unwrap();
    // One pass a second finds it; the rest is this machine's load.
    let leaves = async {
        while !matches!(
            alice.endpoint.outbox_status(id).await.unwrap(),
            OutboxStatus::Accepted { .. }
        ) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    let left = tokio::time::timeout(Duration::from_secs(15), leaves).await;
    left.expect("a queued message leaves without anyone asking");
    close_broker_client(a).await;
}
