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
use rtk_types::{DurationMs, HasOutcome, MessageRef, Outcome, Seq, SpaceId};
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
    offline_reports(false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn offline_reports_after_a_reporter_restart() {
    offline_reports(true, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn offline_reports_after_a_temporary_read_refusal() {
    offline_reports(false, true).await;
}

#[path = "common/report_probe.rs"]
mod report_probe;
use report_probe::{Probe, Watch};

async fn offline_reports(cut: bool, refuse: bool) {
    let world = Deployment::start().await;
    let alice = member(&world, 7381).await;
    let mut bob = member(&world, 7382).await;
    let carol = member(&world, 7383).await;
    for (one, other) in [(&alice, &bob), (&alice, &carol), (&bob, &carol)] {
        introduce(one, other).await;
    }
    let a = world.client(&alice).await;
    let b = world.client(&bob).await;
    let c = world.client(&carol).await;
    let space = world.team((&alice, &a), &[(&bob, &b), (&carol, &c)]).await;
    let healthy = world.team((&alice, &a), &[(&carol, &c)]).await;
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

    let dial = |cut| {
        Probe::new(
            world.connector(),
            Watch::Write {
                message: asked,
                denial: true,
                cut,
            },
        )
    };
    if cut {
        let (connector, writes) = dial(true);
        let first = BrokerClient::start(bob.endpoint.clone(), connector);
        eventually(&bob.endpoint, || async {
            writes.seen.load(Ordering::SeqCst) == 1
        })
        .await;
        first.close().await;
        assert_eq!(count(&records(&bob), "denial-out"), 1);
        bob.reopen(&world.pki).await;
    }
    let (connector, writes) = dial(false);
    let b = BrokerClient::start(bob.endpoint.clone(), connector);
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
    assert!(writes.accepted.load(Ordering::SeqCst));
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
    let other = sent(&carol, &c, healthy).await;
    b.close().await;
    c.close().await;

    let (connector, reads) = Probe::new(
        world.connector(),
        Watch::Read {
            space,
            blocked: Default::default(),
        },
    );
    let a = if refuse {
        BrokerClient::start(alice.endpoint.clone(), connector)
    } else {
        BrokerClient::start(alice.endpoint.clone(), world.connector())
    };
    eventually(&alice.endpoint, || async {
        alice.endpoint.body(other).await.is_ok()
    })
    .await;
    sent(&alice, &a, healthy).await;
    eventually(&alice.endpoint, || async {
        alice.endpoint.denial(asked).await.unwrap() == Some(Outcome::DeclinedByRecipientPolicy)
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
    if refuse {
        assert!(reads.seen.load(Ordering::SeqCst) >= 2);
    }
    sent(&alice, &a, space).await;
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
/// them. It holds the request, which feeds may still come for, and reads on in the space once the
/// request's deadline has passed (§3.9: never judged by old facts, §6.5).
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
    eventually(&bob.endpoint, || async {
        bob.endpoint.body(after).await.is_ok()
    })
    .await;
    let history = bob.endpoint.history(space).await.unwrap();
    let row = history.iter().find(|row| row.message == asked).unwrap();
    assert_eq!(row.status, rtk_sdk::HistoryStatus::Validated);

    let slow = &carol.endpoint;
    c.connected(WAIT).await.unwrap();
    assert!(slow.space_info(space).await.unwrap().cursor < asked.seq);
    assert!(slow.refusal(asked).await.unwrap().is_none());
    clock.advance(hour);
    eventually(slow, || async { slow.body(after).await.is_ok() }).await;
    let refused = slow.refusal(asked).await.unwrap().unwrap();
    assert_eq!(refused.outcome, Outcome::TimedOut);
    close_broker_client(a).await;
    b.close().await;
    c.close().await;
}

/// Each device reads the journal of its own principal beside those of its spaces. Two members that
/// are equally far in all of them take each other's file as current (§5.1). One whose broker showed
/// it another journal of the space at the same place is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_exchange_a_file_and_only_a_forked_journal_is_refused() {
    let world = Deployment::start().await;
    let alice = member(&world, 7381).await;
    let bob = member(&world, 7382).await;
    introduce(&alice, &bob).await;
    let a = world.client(&alice).await;
    let b = world.client(&bob).await;
    let space = world.team((&alice, &a), &[(&bob, &b)]).await;
    a.refresh_authority().await.unwrap();
    b.refresh_authority().await.unwrap();
    close_broker_client(b).await;
    let missed = sent(&alice, &a, space).await;

    let file = alice
        .endpoint
        .export_bundle(space, Seq(0), rtk_proto::MAX_BUNDLE_LEN, 100_000)
        .await
        .unwrap()
        .remove(0);
    let read = rtk_proto::UnverifiedBundle::decode(&file)
        .unwrap()
        .verify(&alice.endpoint.device_key())
        .unwrap();
    let manifest = read.manifest().clone();
    assert!(manifest.stamp.burn_feed_head.position > 0);
    let key = rtk_crypto::KeyStore::signing_key(alice.keystore.as_ref(), rtk_sdk::DEVICE_KEY);
    let key = key.unwrap().unwrap();
    for burns in [true, false] {
        let mut stamp = manifest.stamp;
        let head = if burns {
            &mut stamp.burn_feed_head
        } else {
            &mut stamp.revocation_feed_head
        };
        head.hash[0] ^= 1;
        let items = read.items().to_vec();
        let forked = rtk_proto::Bundle::seal(&key, alice.device, space, stamp, 1, 1, items);
        let forked = forked.unwrap().encode().unwrap();
        let refused = bob.endpoint.import_bundle(forked).await.unwrap_err();
        assert_eq!(refused.outcome(), Outcome::PolicyDenied);
        assert!(bob.endpoint.body(missed).await.is_err());
    }

    let imported = bob.endpoint.import_bundle(file).await.unwrap();
    assert_eq!(imported.freshness, None);
    bob.endpoint.body(missed).await.unwrap();
    close_broker_client(a).await;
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

/// Bob's clock runs ahead while he is connected. What the server says is too old for him from the
/// moment he reads it, and he is told that it is the clock (PRD §3.9, §5.1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn news_too_old_from_the_start_names_the_clocks() {
    let mut world = Deployment::start().await;
    let his = sdk::OffClock::default();
    let right = std::mem::replace(&mut world.pki.clock, std::sync::Arc::new(his.clone()));
    let bob = member(&world, 7381).await;
    // A log of one entry would be as long as the one the fixture's first feeds invent.
    member(&world, 7382).await;
    let b = world.client(&bob).await;
    world.pki.clock = right;
    solo(&world, &bob, &b).await;
    for minutes in [0, 4] {
        his.set(minutes * 60_000);
        let read = b.refresh_authority().await;
        assert!(read.is_ok(), "{minutes} minutes ahead: {read:?}");
        assert_eq!(
            bob.endpoint.clock_difference().map(|(_, ahead)| ahead),
            (minutes != 0).then_some(true)
        );
        bob.endpoint.require_fresh_authority().await.unwrap();
    }
    for minutes in [6, 24 * 60] {
        his.set(minutes * 60_000);
        let told = b.refresh_authority().await.unwrap_err();
        assert!(matches!(told, rtk_sdk::SdkError::ClocksApart), "{told}");
        assert_eq!(told.outcome(), Outcome::PolicyInputStale);
    }
    his.set(0);
    b.refresh_authority().await.unwrap();
    assert_eq!(bob.endpoint.clock_difference(), None);
    bob.endpoint.require_fresh_authority().await.unwrap();
    close_broker_client(b).await;
}

/// Bob deletes what he just wrote, and it is gone for Alice too, though his clock differs from the
/// server's by up to a minute (PRD §3.9, §6.10, §8.4).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_is_deleted_for_everybody_though_the_clock_of_its_author_is_off() {
    let mut world = Deployment::start().await;
    let alice = member(&world, 7391).await;
    let his = sdk::OffClock::default();
    let right = std::mem::replace(&mut world.pki.clock, std::sync::Arc::new(his.clone()));
    let bob = member(&world, 7392).await;
    let b = world.client(&bob).await;
    world.pki.clock = right;
    introduce(&alice, &bob).await;
    let a = world.client(&alice).await;
    let template = world.pki.template(SpaceTemplate::Team);
    let created = alice.endpoint.create_space(template, SpaceKind::Group);
    let space = created.await.unwrap();
    world.publish(&alice, &a, space).await;
    b.flush();
    world.join(&alice, &a, &bob, space).await;
    let grown = alice.endpoint.acknowledge_membership(space, None);
    grown.await.unwrap();
    for off in [-50_000, -5_000, 5_000, 50_000] {
        his.set(off);
        let target = sent(&bob, &b, space).await;
        eventually(&alice.endpoint, || async {
            alice.endpoint.body(target).await.is_ok()
        })
        .await;
        let asked = bob.endpoint.request_burn(target).await;
        let asked = asked.unwrap_or_else(|error| panic!("{off} ms: {error:?}"));
        let burned = b.burn(asked).await;
        for member in [&alice, &bob] {
            let state = member.endpoint.space_info(space).await.unwrap().state;
            assert_eq!(state, rtk_sdk::SpaceState::Active, "{off} ms");
        }
        burned.unwrap_or_else(|error| panic!("{off} ms: {error:?}"));
        for member in [&alice, &bob] {
            eventually(&member.endpoint, || async {
                let gone = member.endpoint.body(target).await;
                gone.is_err_and(|error| error.outcome() == Outcome::TargetBurned)
            })
            .await;
        }
    }
    close_broker_client(a).await;
    close_broker_client(b).await;
}

/// A member can put any date on the burn it asks for. One the others would hold against the broker
/// is refused before anybody hears of it (§8.6), and the space goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_cannot_stop_a_space_with_the_date_of_a_deletion() {
    let world = Deployment::start().await;
    let (alice, bob) = (member(&world, 7393).await, member(&world, 7394).await);
    let carol = member(&world, 7395).await;
    introduce(&alice, &bob).await;
    introduce(&alice, &carol).await;
    introduce(&bob, &carol).await;
    let (a, b) = (world.client(&alice).await, world.client(&bob).await);
    let c = world.client(&carol).await;
    let space = world.team((&alice, &a), &[(&bob, &b), (&carol, &c)]).await;
    let target = sent(&bob, &b, space).await;
    let honest = bob.endpoint.request_burn(target).await.unwrap();
    let key = rtk_crypto::KeyStore::signing_key(&*bob.keystore, rtk_sdk::DEVICE_KEY);
    let key = key.unwrap().unwrap();
    let minute = DurationMs::from_mins(1);
    let at = honest.statement.requested_at;
    let before = rtk_types::Timestamp::from_millis(at.as_millis() - minute.as_millis());
    for requested_at in [before, at.saturating_add(minute)] {
        let request = rtk_proto::BurnRequest {
            requested_at,
            ..honest.statement.clone()
        };
        let request = rtk_proto::Signed::sign(request, &key).unwrap();
        let refused = b.burn(request).await.map(drop).unwrap_err();
        assert_eq!(refused.outcome(), Outcome::PolicyInputStale);
    }
    // What the others write and delete afterwards comes after everything the broker took before.
    let later = sent(&alice, &a, space).await;
    burn(&alice, &a, later).await;
    let last = sent(&carol, &c, space).await;
    for member in [&alice, &carol] {
        eventually(&member.endpoint, || async {
            let gone = member.endpoint.body(later).await;
            gone.is_err_and(|error| error.outcome() == Outcome::TargetBurned)
                && member.endpoint.body(last).await.is_ok()
        })
        .await;
        assert!(member.endpoint.body(target).await.is_ok());
        let state = member.endpoint.space_info(space).await.unwrap().state;
        assert_eq!(state, rtk_sdk::SpaceState::Active);
    }
    for client in [a, b, c] {
        close_broker_client(client).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sender_can_export_both_signed_deletion_claims_after_a_live_burn() {
    let world = Deployment::start().await;
    let alice = member(&world, 7391).await;
    let bob = member(&world, 7392).await;
    introduce(&alice, &bob).await;
    let a = world.client(&alice).await;
    let b = world.client(&bob).await;
    let space = world.team((&alice, &a), &[(&bob, &b)]).await;
    let target = sent(&alice, &a, space).await;
    eventually(&bob.endpoint, || async {
        bob.endpoint.body(target).await.is_ok()
    })
    .await;
    bob.endpoint.burn_own_copy(target).await.unwrap();
    eventually(&alice.endpoint, || async {
        let claims = alice.endpoint.signed_receipts(target).await.unwrap();
        claims.iter().any(|signed| {
            signed.statement.kind() == rtk_proto::ReceiptKind::Burned
                && signed.statement.queue_device() == Some(bob.device)
                && matches!(signed.statement.issuer(), rtk_proto::Issuer::Broker(_))
                && signed.verify(&world.pki.broker.verifying_key()).is_ok()
        })
    })
    .await;
    assert!(alice.endpoint.body(target).await.is_ok());
    assert!(
        alice
            .endpoint
            .message_tombstones(target)
            .await
            .unwrap()
            .is_empty()
    );
    burn(&alice, &a, target).await;
    eventually(&alice.endpoint, || async {
        let claims = alice.endpoint.signed_receipts(target).await.unwrap();
        let mut broker = false;
        let mut recipient = false;
        for claim in claims {
            if claim.statement.kind() != rtk_proto::ReceiptKind::Burned {
                continue;
            }
            assert!(claim.statement.expiry().is_empty());
            match claim.statement.issuer() {
                rtk_proto::Issuer::Broker(_) => {
                    broker |= claim.statement.queue_device().is_none()
                        && claim.verify(&world.pki.broker.verifying_key()).is_ok()
                }
                rtk_proto::Issuer::Device(id) if id == bob.device => {
                    recipient = claim.verify(&bob.endpoint.device_key()).is_ok()
                }
                _ => panic!("unexpected issuer"),
            }
        }
        broker && recipient
    })
    .await;
    close_broker_client(a).await;
    close_broker_client(b).await;
}

/// A bundle that left before the source of its summary burned can still reach the broker through
/// another member (§5.1, §8.8). Whether or not it does, and whether or not this device has signed
/// its later messages again meanwhile, its chain follows what the broker took and they all leave
/// (§8.6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burned_summary_that_left_in_a_bundle_does_not_stop_its_sender() {
    for (carried, signed_again) in [(false, false), (true, false), (true, true)] {
        let world = Deployment::start().await;
        let alice = member(&world, 7391).await;
        let bob = member(&world, 7392).await;
        introduce(&alice, &bob).await;
        let a = world.client(&alice).await;
        let b = world.client(&bob).await;
        let space = world.team((&alice, &a), &[(&bob, &b)]).await;
        a.refresh_authority().await.unwrap();
        b.refresh_authority().await.unwrap();
        sdk::declare_summarizer(&alice, &a, space, &alice).await;
        let source = sent(&alice, &a, space).await;
        let within = rtk_proto::DerivativeValue::WithinSpace;
        let consent = alice.endpoint.publish_derivative_consent(space, within);
        let consent = consent.await.unwrap();
        a.wait_accepted(consent, WAIT).await.unwrap();
        close_broker_client(a).await;

        let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
        let say = |text: &str| alice.endpoint.send_text(space, thread, text.into());
        let export = || async {
            let all = Seq(u64::MAX);
            let files = alice
                .endpoint
                .export_bundle(space, all, rtk_proto::MAX_BUNDLE_LEN, 128);
            files.await.unwrap().remove(0)
        };
        let summary = alice
            .endpoint
            .summarize(space, thread, vec![source], "carried summary".into())
            .await
            .unwrap();
        let beside = say("beside").await.unwrap();
        let file = export().await;
        alice.endpoint.burn_local(source).await.unwrap();
        let later = say("later").await.unwrap();
        if signed_again {
            // The first pass takes the summary out, the second signs what follows it.
            export().await;
            export().await;
        }
        if carried {
            let taken = b.import_bundle(file).await.unwrap();
            assert_eq!(taken.items.len(), 2);
            assert!(taken.items.iter().all(|item| item.outcome.is_none()));
        }

        let a = BrokerClient::start(alice.endpoint.clone(), world.connector());
        let mut place = Seq(0);
        for id in [beside, later, say("last").await.unwrap()] {
            let next = a.wait_accepted(id, WAIT).await.unwrap();
            assert!(next > place, "in the order they were written");
            place = next;
            let message = alice.endpoint.sent_ref(id).await.unwrap();
            eventually(&bob.endpoint, || async {
                bob.endpoint.body(message).await.is_ok()
            })
            .await;
        }
        let status = alice.endpoint.outbox_status(summary).await.unwrap();
        if carried {
            assert!(matches!(status, OutboxStatus::Accepted { .. }));
            let kept = alice.endpoint.sent_ref(summary).await.unwrap();
            assert!(alice.endpoint.body(kept).await.is_err(), "burned here");
        } else {
            assert_eq!(status, OutboxStatus::Failed(Outcome::TargetBurned));
        }
        let info = alice.endpoint.space_info(space).await.unwrap();
        assert_eq!(info.state, rtk_sdk::SpaceState::Active);
        a.close().await;
        close_broker_client(b).await;
    }
}

/// Bob copies a message of Alice's to Carol, and before he hears that the copy arrived Alice deletes
/// the message for everybody. His device has dropped the words by the time it learns where the copy
/// went. Carol was never in Alice's space, so only he can ask for the copy to be deleted (PRD §8.5,
/// §8.8).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cross_post_accepted_unheard_is_deleted_with_its_source() {
    const WORDS: &str = "for the other team as well";
    let world = Deployment::start().await;
    let human = async |seed| {
        let custody = rtk_types::KeyCustody::PrincipalHeld;
        world.member(seed, PrincipalKind::Human, custody).await
    };
    let (alice, bob, carol) = (human(7401).await, human(7402).await, human(7403).await);
    introduce(&alice, &bob).await;
    introduce(&bob, &carol).await;
    let (a, b) = (world.client(&alice).await, world.client(&bob).await);
    // What Bob does not hear for now, Carol does.
    let c = BrokerClient::start_bootstrap(carol.endpoint.clone(), world.connector());
    c.connected(WAIT).await.unwrap();
    let from = world.team((&bob, &b), &[(&alice, &a)]).await;
    let to = world.team((&bob, &b), &[(&carol, &c)]).await;
    for client in [&*a, &*b, &c] {
        client.refresh_authority().await.unwrap();
    }

    let allow = rtk_proto::DerivativeValue::Allow;
    let consent = alice.endpoint.publish_derivative_consent(from, allow);
    a.wait_accepted(consent.await.unwrap(), WAIT).await.unwrap();
    let thread = alice.endpoint.space_info(from).await.unwrap().main_thread;
    let (text, supersedes) = (WORDS.to_owned(), None);
    let words = rtk_proto::Payload::Text(rtk_proto::TextPayload { text, supersedes });
    let mut words = rtk_sdk::Compose::new(from, thread, words);
    words.derivative_policy.cross_post = allow;
    let words = alice.endpoint.send(words).await.unwrap();
    a.wait_accepted(words, WAIT).await.unwrap();
    let source = alice.endpoint.sent_ref(words).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.body(source).await.is_ok()
    })
    .await;

    let there = bob.endpoint.space_info(to).await.unwrap();
    let declassify = rtk_policy::Right::new("declassify").unwrap();
    let grant = rtk_sdk::ExportGrant {
        right: declassify.clone(),
        source_thread: Some(thread),
        destination: to,
        audience: there.members.clone(),
        issued_at: world.pki.now(),
        expiry: world.pki.now().saturating_add(DurationMs::from_mins(30)),
    };
    let rules = rtk_sdk::AuthorityRules {
        export_grants: vec![grant],
        ..Default::default()
    };
    let granted = bob.endpoint.publish_authority(from, bob.principal, rules);
    b.wait_accepted(granted.await.unwrap(), WAIT).await.unwrap();
    let plan = rtk_sdk::ExportSelection {
        separate_export: false,
        sources: vec![source],
        destination: to,
        thread: there.main_thread,
        selection_rule: "explicit message selection".into(),
        audience: there.members,
        projection: false,
    };
    let system = bob.endpoint.export_system(plan.clone()).await.unwrap();
    let (key, rights) = (bob.endpoint.device_key(), [declassify].into());
    let lifetime = DurationMs::from_mins(10);
    let capability = bob.endpoint.grant_capability(from, key, rights, lifetime);
    let asked = bob.endpoint.request(rtk_sdk::RequestSpec {
        space: from,
        thread,
        op: "cross-post".into(),
        args: rtk_codec::to_vec(&plan).unwrap(),
        capability: capability.await.unwrap(),
        deadline: world.pki.now().saturating_add(lifetime),
        parent: None,
        audience: rtk_proto::Audience::ThreadSubscribers,
        wake: rtk_types::WakeLevel::None,
        wake_targets: Default::default(),
    });
    let (id, request) = asked.await.unwrap();
    b.wait_accepted(id, WAIT).await.unwrap();
    let runner = rtk_sdk::EffectRunner::new(bob.endpoint.clone());
    let first = rtk_types::Generation(1);
    runner.claim(&b, from, request, first).await.unwrap();
    // It shows the message to somebody new, so another member has to agree.
    runner.run(&b, from, request, &system).await.unwrap_err();
    let agreed = agree(&world, &alice, &a, from, request).await;
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(from).await.unwrap().cursor >= agreed
    })
    .await;

    world.held.send_replace(deployment::Held {
        spaces: vec![to],
        ..Default::default()
    });
    let done = runner.run(&b, from, request, &system).await.unwrap();
    let rtk_sdk::EffectOutcome::Done { response, .. } = done else {
        panic!("the copy is made")
    };
    let copy: rtk_sdk::OutboxId = rtk_codec::from_slice(&response.body).unwrap();
    let arrived = async || {
        let history = carol.endpoint.history(to).await.unwrap();
        let mut copies = history
            .iter()
            .filter(|entry| entry.kind == rtk_types::Kind::External);
        copies.next().map(|entry| entry.message)
    };
    eventually(&carol.endpoint, || async { arrived().await.is_some() }).await;
    let there = arrived().await.unwrap();
    let shown = carol.endpoint.derived_content(there).await.unwrap();
    assert_eq!(shown.text().unwrap().as_deref(), Some(WORDS));

    burn(&alice, &a, source).await;
    eventually(&bob.endpoint, || async {
        let gone = bob.endpoint.body(source).await;
        gone.is_err_and(|error| error.outcome() == Outcome::TargetBurned)
    })
    .await;
    let unknown = OutboxStatus::Failed(Outcome::OutcomeUnknown { reason: None });
    let status = bob.endpoint.outbox_status(copy).await.unwrap();
    assert_eq!(status, unknown, "he has not heard of the copy");
    let kept = || {
        let snapshot = bob.snapshot();
        let mut places = snapshot.windows(WORDS.len());
        places.any(|bytes| bytes == WORDS.as_bytes())
    };
    assert!(!kept());

    world.held.send_replace(Default::default());
    b.wait_accepted(copy, WAIT).await.unwrap();
    assert_eq!(bob.endpoint.sent_ref(copy).await.unwrap(), there);
    let own = bob.endpoint.body(there).await.unwrap_err();
    assert_eq!(own.outcome(), Outcome::TargetBurned);
    // The driver of a client asks like this for as long as it runs.
    eventually(&bob.endpoint, || async {
        b.burn_copies().await.unwrap() == 1
    })
    .await;
    eventually(&carol.endpoint, || async {
        let gone = carol.endpoint.body(there).await;
        gone.is_err_and(|error| error.outcome() == Outcome::TargetBurned)
    })
    .await;
    assert_eq!(b.burn_copies().await.unwrap(), 0);
    assert!(!kept());
    let copies = carol.endpoint.history(to).await.unwrap();
    let copies = copies
        .iter()
        .filter(|e| e.kind == rtk_types::Kind::External);
    assert_eq!(copies.count(), 1, "it was not sent again");
    close_broker_client(a).await;
    close_broker_client(b).await;
    c.close().await;
}

/// `member`'s human agrees to `request`, confirmed on a separate device.
async fn agree(
    world: &Deployment,
    member: &Member,
    client: &BrokerClient,
    space: SpaceId,
    request: rtk_types::RequestId,
) -> Seq {
    let (endpoint, now) = (&member.endpoint, world.pki.now());
    let update = sdk::release::update(3, now, &[1, 2]);
    let release = endpoint.verify_client_release(sdk::release::reviewed(3), update, 0);
    release.await.unwrap();
    eventually(endpoint, || async {
        endpoint.approval_request(space, request).await.is_ok()
    })
    .await;
    let ask = endpoint.approval_request(space, request).await.unwrap();
    let until = now.saturating_add(DurationMs::from_mins(10));
    let yes = rtk_proto::ApprovalDecision::Approve;
    let ceremony = endpoint.approve(ask, yes, until).await.unwrap_err();
    let rtk_sdk::SdkError::CeremonyRequired(proposal) = ceremony else {
        panic!("a ceremony: {ceremony:?}")
    };
    let rendered = endpoint.proposal(proposal).await.unwrap();
    let confirmed = endpoint.confirm_proposal(
        rendered.proposal,
        rtk_proto::CeremonyDecision::Confirm,
        rtk_proto::CeremonyChannel::SeparateDevice,
    );
    let confirmed = confirmed.await.unwrap();
    let id = endpoint.approve_with_ceremony(proposal, confirmed).await;
    client.wait_accepted(id.unwrap(), WAIT).await.unwrap()
}
