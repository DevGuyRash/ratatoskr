//! Probes of role wake limits between devices and a real broker (PRD §11.2, §11.3, §12.2).
mod common;
#[path = "common/retry.rs"]
mod retry;
#[path = "common/world.rs"]
mod world;

use common::{Member, WAIT, eventually};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_policy::{Constraint, Right};
use rtk_proto::{Payload, PrincipalKind, TextPayload};
use rtk_sdk::{BrokerClient, Compose, RoleMutation, RoleWrite};
use rtk_types::{
    DurationMs, Generation, HasOutcome, MessageRef, Outcome, SpaceId, Timestamp, WakeLevel,
};
use world::{World, bare_space, broker_pki_at, session, shutdown};

struct Probe {
    clock: ManualClock,
    world: World,
    space: SpaceId,
    bob: Member,
    b: BrokerClient,
    carol: Member,
    c: BrokerClient,
}

/// Alice's space on a real broker, with Carol and then Bob in it.
async fn probe() -> Probe {
    probe_with(rtk_broker::config::Limits::default()).await
}

async fn probe_with(limits: rtk_broker::config::Limits) -> Probe {
    // MLS reads the real clock for a KeyPackage, so this one stays behind it.
    let start = SystemClock.now().as_millis() - DurationMs::from_mins(30).as_millis();
    let clock = ManualClock::new(Timestamp::from_millis(start));
    let pki = broker_pki_at(std::sync::Arc::new(clock.clone()));
    let alice = Member::enroll(&pki, 311, PrincipalKind::Human).await;
    let dir = tempfile::tempdir().unwrap();
    let primary = rtk_store::SqlitePrimaryStore::open(dir.path().join("primary.db")).unwrap();
    let world = world::with_limits(
        pki,
        alice,
        dir,
        primary,
        std::sync::Arc::new(clock.clone()),
        limits,
    )
    .await;
    let space = bare_space(&world).await;
    let carol = Member::enroll(&world.pki, 313, PrincipalKind::Human).await;
    let bob = Member::enroll(&world.pki, 312, PrincipalKind::Human).await;
    let c = session(&world, &carol).await;
    let b = session(&world, &bob).await;
    common::introduce(&world.alice, &carol).await;
    common::introduce(&world.alice, &bob).await;
    common::introduce(&bob, &carol).await;
    common::join(&world.pki, &world.alice, &world.client, &carol, space).await;
    common::join(&world.pki, &world.alice, &world.client, &bob, space).await;
    let alice = &world.alice.endpoint;
    alice
        .publish_managed_policy(&world.client, space)
        .await
        .unwrap();
    Probe {
        clock,
        world,
        space,
        bob,
        b,
        carol,
        c,
    }
}

impl Probe {
    /// The first answer that is not "nothing to publish", within five seconds.
    async fn align(&self, member: &Member, client: &BrokerClient) -> Result<bool, Outcome> {
        for _ in 0..100 {
            let aligned = member.endpoint.align_broker_rights(client, self.space);
            let answer = aligned.await.map_err(|error| error.outcome());
            // The notice of the last change may still be on its way to this member.
            if !matches!(answer, Ok(false) | Err(Outcome::PolicyInputStale)) {
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                return answer;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        Ok(false)
    }

    /// Alice writes a role, and the sequencer is told what it changes.
    async fn role(&self, name: &str, rights: &[&str], limit: Option<Constraint>, holder: &Member) {
        let role = RoleWrite {
            role: name.into(),
            expected: Generation(0),
            rights: rights.iter().map(|r| Right::new(*r).unwrap()).collect(),
            constraints: limit.into_iter().collect(),
            holders: [holder.principal].into(),
            parents: Vec::new(),
            expires: None,
            reason: "a probe".into(),
            stop: Default::default(),
        };
        let alice = &self.world.alice;
        let written = alice
            .endpoint
            .write_role(self.space, role, RoleMutation::Create)
            .await;
        let client = &self.world.client;
        let seq = client.wait_accepted(written.unwrap(), WAIT).await.unwrap();
        assert_eq!(self.align(alice, client).await, Ok(true), "the role");
        eventually(&self.bob.endpoint, || async {
            let info = self.bob.endpoint.space_info(self.space).await.unwrap();
            info.cursor >= seq
        })
        .await;
    }

    /// What the real broker grants a wake that Alice asks for.
    async fn wake(&self, to: &Member, level: WakeLevel) -> (WakeLevel, MessageRef) {
        let alice = &self.world.alice.endpoint;
        let thread = alice.space_info(self.space).await.unwrap().main_thread;
        let text = TextPayload {
            text: "wake up".into(),
            supersedes: None,
        };
        let mut compose = Compose::new(self.space, thread, Payload::Text(text));
        compose.wake = level;
        compose.wake_targets = [to.principal].into();
        let id = alice.send(compose).await.unwrap();
        self.world.client.wait_accepted(id, WAIT).await.unwrap();
        let message = alice.sent_ref(id).await.unwrap();
        (alice.wake_granted(id).await.unwrap(), message)
    }

    async fn close(self) {
        self.b.stop().await.ok();
        self.c.stop().await.ok();
        shutdown(self.world).await;
    }
}

/// Bob edits roles and does not administer the space. He grants Alice `right` and withdraws it.
/// Answers what the broker grants Alice's urgent wake after the grant, what aligning after the
/// withdrawal says to Bob, the wake then, and the same two for Alice, who administers the space.
async fn withdrawal(right: &str) -> (WakeLevel, [(Result<bool, Outcome>, WakeLevel); 2]) {
    let p = probe().await;
    let alice = &p.world.alice;
    p.role("lead", &["role:edit", "grant:issue", right], None, &p.bob)
        .await;
    let urgent = async || {
        p.clock.advance(DurationMs::from_secs(3));
        p.wake(&p.carol, WakeLevel::Urgent).await.0
    };
    assert_eq!(urgent().await, WakeLevel::Normal, "before any grant");
    let expiry = p.clock.now().saturating_add(DurationMs::from_mins(20));
    let issue = async |expiry| {
        let mut granted = None;
        for _ in 0..100 {
            let rights = [Right::new(right).unwrap()].into();
            let key = alice.endpoint.device_key();
            match p
                .b
                .issue_grant(p.space, alice.principal, key, rights, expiry, None)
                .await
            {
                Ok(capability) => {
                    granted = Some(capability);
                    break;
                }
                // Bob has not applied the newest item yet.
                Err(error) if error.outcome() == Outcome::Fenced => {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                Err(error) => panic!("{error:?}"),
            }
        }
        granted.unwrap()
    };
    let granted = issue(expiry).await;
    // For a wake right the client did this itself; for another nobody has yet.
    p.align(&p.bob, &p.b).await.unwrap();
    let with = urgent().await;
    let bob = &p.bob.endpoint;
    if right == "wake:urgent" {
        // Extending a temporary right, then removing only the longer source,
        // must leave the shorter grant usable until its own withdrawal.
        let longer = issue(expiry.saturating_add(DurationMs::from_mins(1))).await;
        let gone = bob.queue_grant_revocation(p.space, longer).await.unwrap();
        let seq = p.b.wait_accepted(gone, WAIT).await.unwrap();
        eventually(bob, || async {
            bob.space_info(p.space).await.unwrap().cursor >= seq
        })
        .await;
        assert_eq!(p.align(&p.bob, &p.b).await, Ok(true));
        assert_eq!(urgent().await, WakeLevel::Urgent);
    }
    let gone = bob.queue_grant_revocation(p.space, granted).await.unwrap();
    let gone = p.b.wait_accepted(gone, WAIT).await.unwrap();
    for member in [alice, &p.bob] {
        eventually(&member.endpoint, || async {
            member.endpoint.space_info(p.space).await.unwrap().cursor >= gone
        })
        .await;
    }
    let his = (p.align(&p.bob, &p.b).await, urgent().await);
    let hers = (p.align(alice, &p.world.client).await, urgent().await);
    p.close().await;
    (with, [his, hers])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_editor_withdraws_a_right_that_has_no_wake_limits() {
    let (_, [his, _]) = withdrawal("wake:multicast").await;
    assert_eq!(his.0, Ok(true));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_editor_withdraws_a_wake_right() {
    let (with, answers) = withdrawal("wake:urgent").await;
    assert_eq!(with, WakeLevel::Urgent, "the broker took the grant");
    let done = WakeLevel::Normal;
    assert_eq!(answers, [(Ok(true), done), (Ok(false), done)]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn editor_tightens_and_only_admin_releases_the_limit() {
    let p = probe().await;
    p.role(
        "lead",
        &["role:create", "role:edit", "grant:issue", "send"],
        None,
        &p.bob,
    )
    .await;
    let alice = &p.world.alice;
    for (version, maximum) in [(0, 2), (1, 1), (2, 3)] {
        let role = RoleWrite {
            role: "limited".into(),
            expected: Generation(version),
            rights: [Right::new("send").unwrap()].into(),
            constraints: std::iter::once(Constraint::WakeBudget(maximum))
                .chain((version == 2).then(|| Constraint::WakeTargets([p.carol.principal].into())))
                .collect(),
            holders: [alice.principal].into(),
            parents: Vec::new(),
            expires: None,
            reason: "adjust wake budget".into(),
            stop: Default::default(),
        };
        let mutation = if version == 0 {
            RoleMutation::Create
        } else {
            RoleMutation::Edit
        };
        let id = p
            .bob
            .endpoint
            .write_role(p.space, role, mutation)
            .await
            .unwrap();
        let seq = p.b.wait_accepted(id, WAIT).await.unwrap();
        eventually(&alice.endpoint, || async {
            alice.endpoint.space_info(p.space).await.unwrap().cursor >= seq
        })
        .await;
        let result = p.align(&p.bob, &p.b).await;
        assert_eq!(
            result,
            if version == 2 {
                Err(Outcome::PolicyDenied)
            } else {
                Ok(true)
            }
        );
        if version == 2 {
            p.clock.advance(DurationMs::from_secs(61));
            assert_eq!(p.wake(&p.bob, WakeLevel::Normal).await.0, WakeLevel::None);
            assert_eq!(
                p.wake(&p.carol, WakeLevel::Normal).await.0,
                WakeLevel::Normal
            );
        }
        p.clock.advance(DurationMs::from_secs(3));
        assert_eq!(
            p.wake(&p.carol, WakeLevel::Normal).await.0,
            if version == 0 {
                WakeLevel::Normal
            } else {
                WakeLevel::None
            }
        );
    }
    assert_eq!(p.align(alice, &p.world.client).await, Ok(true));
    p.clock.advance(DurationMs::from_secs(3));
    assert_eq!(
        p.wake(&p.carol, WakeLevel::Normal).await.0,
        WakeLevel::Normal
    );
    p.close().await;
}
/// Alice wakes Carol, and Bob 57, 61 and 64 seconds later. Answers for each wake of Bob what the
/// broker granted and what his endpoint dispatched at default limits, then what one more got.
async fn across_a_window(cap: Option<u32>) -> (Vec<(WakeLevel, WakeLevel)>, WakeLevel) {
    let p = probe().await;
    if let Some(cap) = cap {
        let limit = Some(Constraint::WakeBudget(cap));
        p.role("capped", &["send"], limit, &p.world.alice).await;
    }
    assert_eq!(
        p.wake(&p.carol, WakeLevel::Normal).await.0,
        WakeLevel::Normal
    );
    let mut wakes = Vec::new();
    for wait in [57, 4, 3] {
        p.clock.advance(DurationMs::from_secs(wait));
        let (granted, message) = p.wake(&p.bob, WakeLevel::Normal).await;
        let bob = &p.bob.endpoint;
        eventually(bob, || async {
            bob.inbox_entry(message).await.unwrap().is_some()
        })
        .await;
        wakes.push((granted, bob.dispatch(message).await.unwrap().level));
    }
    p.clock.advance(DurationMs::from_secs(3));
    let beyond = p.wake(&p.carol, WakeLevel::Normal).await.0;
    p.close().await;
    (wakes, beyond)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wakes_across_a_window_without_a_cap() {
    let (wakes, beyond) = across_a_window(None).await;
    assert_eq!(wakes, [(WakeLevel::Normal, WakeLevel::Normal); 3]);
    assert_eq!(beyond, WakeLevel::Normal);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wakes_across_a_window_under_a_cap() {
    let (wakes, beyond) = across_a_window(Some(2)).await;
    assert_eq!(beyond, WakeLevel::None, "the broker has the cap");
    assert_eq!(wakes, [(WakeLevel::Normal, WakeLevel::Normal); 3]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn returning_device_dispatches_grants_from_separate_windows() {
    let mut p = probe().await;
    p.role(
        "limited",
        &["send"],
        Some(Constraint::WakeBudget(1)),
        &p.world.alice,
    )
    .await;
    p.b.stop().await.unwrap();
    let mut messages = Vec::new();
    for _ in 0..3 {
        let (grant, message) = p.wake(&p.bob, WakeLevel::Normal).await;
        assert_eq!(grant, WakeLevel::Normal);
        messages.push(message);
        p.clock.advance(DurationMs::from_secs(61));
    }
    p.b = world::connect(&p.world, &p.bob);
    p.b.connected(WAIT).await.unwrap();
    let bob = &p.bob.endpoint;
    for message in messages {
        eventually(bob, || async {
            bob.inbox_entry(message).await.unwrap().is_some()
        })
        .await;
        assert_eq!(
            bob.dispatch(message).await.unwrap().level,
            WakeLevel::Normal
        );
    }
    p.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sender_learns_of_device_budget_without_its_details() {
    let mut p = probe().await;
    p.b.close().await;
    p.bob
        .reopen_with_wake(
            &p.world.pki,
            rtk_sdk::WakeLimits {
                per_sender: 0,
                ..Default::default()
            },
        )
        .await;
    p.b = world::connect(&p.world, &p.bob);
    p.b.connected(WAIT).await.unwrap();
    let alice = &p.world.alice.endpoint;
    let thread = alice.space_info(p.space).await.unwrap().main_thread;
    let mut compose = Compose::new(
        p.space,
        thread,
        Payload::Text(TextPayload {
            text: "wake".into(),
            supersedes: None,
        }),
    );
    compose.wake = WakeLevel::Normal;
    compose.wake_targets = [p.bob.principal].into();
    let id = alice.send(compose).await.unwrap();
    p.world.client.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.sent_ref(id).await.unwrap();
    assert_eq!(alice.wake_granted(id).await.unwrap(), WakeLevel::Normal);
    let bob = &p.bob.endpoint;
    eventually(bob, || async {
        bob.inbox_entry(message).await.unwrap().is_some()
    })
    .await;
    assert_eq!(bob.dispatch(message).await.unwrap().level, WakeLevel::None);
    eventually(alice, || async {
        alice.wake_outcome(id).await.unwrap()
            == Some(Outcome::WakeDowngraded {
                reason: Some(rtk_types::WakeReason::RecipientPolicy),
            })
    })
    .await;
    assert_eq!(alice.wake_granted(id).await.unwrap(), WakeLevel::None);
    p.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn device_enforces_a_cap_the_broker_has_not_seen() {
    enforce_unpublished(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restart_preserves_the_signed_window_count() {
    enforce_unpublished(true).await;
}

async fn enforce_unpublished(restart: bool) {
    let mut p = probe().await;
    let alice = &p.world.alice;
    let bob = &p.bob.endpoint;
    let role = RoleWrite {
        role: "local".into(),
        expected: Generation(0),
        rights: [Right::new("send").unwrap()].into(),
        constraints: [Constraint::WakeBudget(1)].into(),
        holders: [alice.principal].into(),
        parents: Vec::new(),
        expires: None,
        reason: "enforce at dispatch before publication".into(),
        stop: Default::default(),
    };
    let id = alice
        .endpoint
        .write_role(p.space, role, RoleMutation::Create)
        .await
        .unwrap();
    let seq = p.world.client.wait_accepted(id, WAIT).await.unwrap();
    eventually(bob, || async {
        bob.space_info(p.space).await.unwrap().cursor >= seq
    })
    .await;
    for expected in [WakeLevel::Normal, WakeLevel::None] {
        if restart && expected == WakeLevel::None {
            p.b.close().await;
            p.bob.reopen(&p.world.pki).await;
            p.b = world::connect(&p.world, &p.bob);
            p.b.connected(WAIT).await.unwrap();
        }
        let bob = &p.bob.endpoint;
        p.clock.advance(DurationMs::from_secs(3));
        let (grant, message) = p.wake(&p.bob, WakeLevel::Normal).await;
        assert_eq!(grant, WakeLevel::Normal);
        eventually(bob, || async {
            bob.inbox_entry(message).await.unwrap().is_some()
        })
        .await;
        assert_eq!(bob.dispatch(message).await.unwrap().level, expected);
        if expected == WakeLevel::None {
            eventually(&alice.endpoint, || async {
                alice
                    .endpoint
                    .receipts(message)
                    .await
                    .unwrap()
                    .iter()
                    .any(|receipt| receipt.reduced_wake() == Some(WakeLevel::None))
            })
            .await;
        }
    }
    p.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_join_needs_room_in_the_same_role_window() {
    for cap in [1, 2] {
        let p = probe().await;
        p.role(
            "brief",
            &["send"],
            Some(Constraint::WakeBudget(cap)),
            &p.world.alice,
        )
        .await;
        let bob = &p.bob.endpoint;
        for expected in [true, cap == 2] {
            let (admitted, message) = p.wake(&p.bob, WakeLevel::Normal).await;
            assert_eq!(admitted == WakeLevel::Normal, expected);
            eventually(bob, || async {
                bob.inbox_entry(message).await.unwrap().is_some()
            })
            .await;
            assert_eq!(
                !bob.take_wakes(1).await.unwrap().is_empty(),
                expected,
                "cap {cap}"
            );
        }
        p.clock.advance(DurationMs::from_secs(3));
        assert_eq!(p.wake(&p.carol, WakeLevel::Normal).await.0, WakeLevel::None);
        p.close().await;
    }
}

impl Probe {
    /// As [`Probe::wake`], in answer to `reply`.
    async fn say(&self, level: WakeLevel, reply: Option<MessageRef>) -> MessageRef {
        let alice = &self.world.alice.endpoint;
        let thread = alice.space_info(self.space).await.unwrap().main_thread;
        let text = TextPayload {
            text: "a word".into(),
            supersedes: None,
        };
        let mut compose = Compose::new(self.space, thread, Payload::Text(text));
        compose.reply_to = reply;
        if level != WakeLevel::None {
            compose.wake = level;
            compose.wake_targets = [self.bob.principal].into();
        }
        let id = alice.send(compose).await.unwrap();
        self.world.client.wait_accepted(id, WAIT).await.unwrap();
        let message = alice.sent_ref(id).await.unwrap();
        self.arrived(message).await;
        message
    }

    async fn arrived(&self, message: MessageRef) {
        let bob = &self.bob.endpoint;
        eventually(bob, || async {
            bob.inbox_entry(message).await.unwrap().is_some()
        })
        .await;
    }

    async fn restart_bob(&mut self) {
        self.b.stop().await.unwrap();
        self.bob.reopen(&self.world.pki).await;
        self.b = world::connect(&self.world, &self.bob);
        self.b.connected(WAIT).await.unwrap();
    }
}

/// Force a storage failure in reply rendering, after all wake checks.
async fn failed_reply(p: &Probe) -> MessageRef {
    let bob = &p.bob.endpoint;
    let target = p.say(WakeLevel::None, None).await;
    assert!(bob.next_dispatch().await.unwrap().is_none());
    let reply = p.say(WakeLevel::Normal, Some(target)).await;
    {
        let key = [p.space.as_bytes().as_slice(), &target.seq.0.to_be_bytes()].concat();
        let db = rusqlite::Connection::open(&p.bob.db).unwrap();
        let read = "SELECT value FROM sdk_records WHERE kind='copy' AND key=?1";
        let write = "UPDATE sdk_records SET value=?1 WHERE kind='copy' AND key=?2";
        let original: Vec<u8> = db.query_row(read, [&key], |row| row.get(0)).unwrap();
        db.execute(write, rusqlite::params![vec![255u8], key])
            .unwrap();
        let first = bob.next_dispatch().await.unwrap();
        assert!(first.is_none(), "PROBE SETUP: the damage did not fail it");
        let state = bob.inbox_entry(reply).await.unwrap().unwrap().state;
        assert_eq!(
            state,
            rtk_sdk::InboxState::Pending,
            "PROBE SETUP: due again"
        );
        db.execute(write, rusqlite::params![original, key]).unwrap();
        p.clock.advance(DurationMs::from_secs(10));
    }
    reply
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn regression_a_late_failure_is_retried() {
    let p = probe().await;
    let reply = failed_reply(&p).await;
    let next = p
        .bob
        .endpoint
        .next_dispatch()
        .await
        .unwrap()
        .map(|d| d.message);
    assert_eq!(next, Some(reply));
    p.close().await;
}

/// After a late failure and a restart, another message tries to take the only
/// local slot before the original retry. It is already spent on the reply.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn regression_another_message_cannot_take_a_failed_attempts_payment() {
    let mut p = probe().await;
    let one = rtk_sdk::WakeLimits {
        per_sender: 1,
        ..Default::default()
    };
    let reopen = async |p: &mut Probe| {
        p.b.stop().await.unwrap();
        p.bob.reopen_with_wake(&p.world.pki, one).await;
        p.b = world::connect(&p.world, &p.bob);
        p.b.connected(WAIT).await.unwrap();
    };
    reopen(&mut p).await;
    let reply = failed_reply(&p).await;
    reopen(&mut p).await;
    let (granted, other) = p.wake(&p.bob, WakeLevel::Normal).await;
    assert_eq!(granted, WakeLevel::Normal);
    p.arrived(other).await;
    let bob = &p.bob.endpoint;
    assert_eq!(bob.dispatch(other).await.unwrap().level, WakeLevel::None);
    assert_eq!(bob.next_dispatch().await.unwrap().unwrap().message, reply);
    p.close().await;
}

/// Opening the first wake after a restart leaves the second slot available.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn regression_opening_again_after_a_restart_costs_nothing() {
    let mut p = probe().await;
    let two = Some(Constraint::WakeBudget(2));
    p.role("two", &["send"], two, &p.world.alice).await;
    let first = p.say(WakeLevel::Normal, None).await;
    p.clock.advance(DurationMs::from_secs(3));
    let second = p.say(WakeLevel::Normal, None).await;
    let level = p.bob.endpoint.dispatch(first).await.unwrap().level;
    assert_eq!(level, WakeLevel::Normal);
    p.restart_bob().await;
    p.bob.endpoint.dispatch(first).await.unwrap();
    let level = p.bob.endpoint.dispatch(second).await.unwrap().level;
    assert_eq!(level, WakeLevel::Normal);
    p.close().await;
}

/// Reading a lowered message much later tells its sender nothing new.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn regression_reading_later_is_not_reported() {
    let mut p = probe().await;
    p.b.close().await;
    let none = rtk_sdk::WakeLimits {
        per_sender: 0,
        ..Default::default()
    };
    p.bob.reopen_with_wake(&p.world.pki, none).await;
    p.b = world::connect(&p.world, &p.bob);
    p.b.connected(WAIT).await.unwrap();
    let message = p.say(WakeLevel::Normal, None).await;
    let delivered = p.clock.now();
    p.clock.advance(DurationMs::from_secs(10));
    assert!(p.bob.endpoint.next_dispatch().await.unwrap().is_none());
    let alice = &p.world.alice.endpoint;
    let seen = async || {
        let receipts = alice.receipts(message).await.unwrap();
        let lowered = receipts.iter().filter(|r| r.reduced_wake().is_some());
        lowered.map(|r| r.observed_at()).max()
    };
    eventually(alice, || async { seen().await.is_some() }).await;
    let before = seen().await;
    p.clock.advance(DurationMs::from_mins(5));
    p.bob.endpoint.dispatch(message).await.unwrap();
    p.b.flush();
    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    let after = seen().await;
    assert_eq!(before, after);
    assert_eq!(before, Some(delivered));
    p.close().await;
}

/// Bob takes a permanent wake right from the space's creator, who still holds a grant of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn regression_a_permanent_right_becomes_temporary() {
    let p = probe().await;
    let rights = ["role:create", "role:edit", "grant:issue", "wake:urgent"];
    p.role("lead", &rights, None, &p.bob).await;
    let alice = &p.world.alice;
    let bob = &p.bob.endpoint;
    let settle = async |id| {
        let seq = p.b.wait_accepted(id, WAIT).await.unwrap();
        for member in [alice, &p.bob] {
            eventually(&member.endpoint, || async {
                member.endpoint.space_info(p.space).await.unwrap().cursor >= seq
            })
            .await;
        }
    };
    let role = |version, rights: &[&str]| RoleWrite {
        role: "caller".into(),
        expected: Generation(version),
        rights: rights.iter().map(|r| Right::new(*r).unwrap()).collect(),
        constraints: Default::default(),
        holders: [alice.principal].into(),
        parents: Vec::new(),
        expires: None,
        reason: "a probe".into(),
        stop: Default::default(),
    };
    let write = bob.write_role(
        p.space,
        role(0, &["send", "wake:urgent"]),
        RoleMutation::Create,
    );
    settle(write.await.unwrap()).await;
    assert_eq!(p.align(&p.bob, &p.b).await, Ok(true), "PROBE SETUP");
    {
        let mut granted = false;
        for _ in 0..100 {
            let expiry = p.clock.now().saturating_add(DurationMs::from_mins(20));
            let urgent = [Right::new("wake:urgent").unwrap()].into();
            let key = alice.endpoint.device_key();
            match p
                .b
                .issue_grant(p.space, alice.principal, key, urgent, expiry, None)
                .await
            {
                Ok(_) => {
                    granted = true;
                    break;
                }
                Err(error) if error.outcome() == Outcome::Fenced => {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                Err(error) => panic!("{error:?}"),
            }
        }
        assert!(granted, "PROBE SETUP");
    }
    let write = bob.write_role(p.space, role(1, &["send"]), RoleMutation::Edit);
    settle(write.await.unwrap()).await;
    let answer = p.align(&p.bob, &p.b).await;
    p.clock.advance(DurationMs::from_mins(21));
    let later = p.wake(&p.carol, WakeLevel::Urgent).await.0;
    assert_eq!((answer, later), (Ok(true), WakeLevel::Normal));
    p.close().await;
}

/// A new interval uses the same monotone time as the signed delivery.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn regression_clock_is_set_back() {
    let p = probe().await;
    let start = p.clock.now();
    let first = p.say(WakeLevel::Normal, None).await;
    let level = p.bob.endpoint.dispatch(first).await.unwrap().level;
    assert_eq!(level, WakeLevel::Normal);
    p.clock.advance(DurationMs::from_secs(200));
    p.say(WakeLevel::None, None).await;
    p.clock.set(start.saturating_add(DurationMs::from_secs(90)));
    let (granted, message) = p.wake(&p.bob, WakeLevel::Normal).await;
    p.arrived(message).await;
    let level = p.bob.endpoint.dispatch(message).await.unwrap().level;
    assert_eq!((granted, level), (WakeLevel::Normal, WakeLevel::Normal));
    p.close().await;
}

/// A short operator interval cannot release the space's role limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn regression_operator_window_cannot_lift_the_role_limit() {
    let p = probe_with(rtk_broker::config::Limits {
        wake_budget_window_ms: 1,
        ..Default::default()
    })
    .await;
    let alice = &p.world.alice;
    let role = RoleWrite {
        role: "minute".into(),
        expected: Generation(0),
        rights: [Right::new("send").unwrap()].into(),
        constraints: [Constraint::WakeBudget(1)].into(),
        holders: [alice.principal].into(),
        parents: vec![],
        expires: None,
        reason: "one wake a minute".into(),
        stop: Default::default(),
    };
    let id = alice
        .endpoint
        .write_role(p.space, role, RoleMutation::Create)
        .await
        .unwrap();
    let seq = p.world.client.wait_accepted(id, WAIT).await.unwrap();
    let bob = &p.bob.endpoint;
    eventually(bob, || async {
        bob.space_info(p.space).await.unwrap().cursor >= seq
    })
    .await;
    for expected in [WakeLevel::Normal, WakeLevel::None] {
        let (grant, message) = p.wake(&p.bob, WakeLevel::Normal).await;
        assert_eq!(
            grant,
            WakeLevel::Normal,
            "the broker does not know the limit"
        );
        p.arrived(message).await;
        assert_eq!(bob.dispatch(message).await.unwrap().level, expected);
        p.clock.advance(DurationMs::from_secs(3));
    }
    // The device also checks a server running the ordinary one-minute
    // interval while members already have a signed two-minute limit.
    let edit = RoleWrite {
        role: "minute".into(),
        expected: Generation(1),
        rights: [Right::new("send").unwrap()].into(),
        constraints: [serde_json::from_value::<Constraint>(serde_json::json!({
            "WakeBudgetOver":{"maximum":1,"window":120_000}
        }))
        .unwrap()]
        .into(),
        holders: [alice.principal].into(),
        parents: vec![],
        expires: None,
        reason: "one wake every two minutes".into(),
        stop: Default::default(),
    };
    let id = alice
        .endpoint
        .write_role(p.space, edit, RoleMutation::Edit)
        .await
        .unwrap();
    let seq = p.world.client.wait_accepted(id, WAIT).await.unwrap();
    eventually(bob, || async {
        bob.space_info(p.space).await.unwrap().cursor >= seq
    })
    .await;
    p.clock.advance(DurationMs::from_secs(61));
    let (grant, message) = p.wake(&p.bob, WakeLevel::Normal).await;
    assert_eq!(grant, WakeLevel::Normal);
    p.arrived(message).await;
    assert_eq!(bob.dispatch(message).await.unwrap().level, WakeLevel::None);
    assert_eq!(p.align(alice, &p.world.client).await, Ok(true));
    assert_eq!(p.wake(&p.carol, WakeLevel::Normal).await.0, WakeLevel::None);
    p.close().await;
}

/// A settled interval no longer needs a counter once all of its wakes have a durable decision.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn regression_old_counters_retire_without_recharging_reopened_messages() {
    let mut p = probe().await;
    p.role(
        "minute",
        &["send"],
        Some(Constraint::WakeBudget(2)),
        &p.world.alice,
    )
    .await;
    let mut messages = Vec::new();
    for _ in 0..4 {
        let first = p.say(WakeLevel::Normal, None).await;
        p.clock.advance(DurationMs::from_secs(3));
        let second = p.say(WakeLevel::Normal, None).await;
        assert_eq!(
            p.bob.endpoint.dispatch(second).await.unwrap().level,
            WakeLevel::Normal
        );
        messages.push(first);
        p.clock.advance(DurationMs::from_mins(1));
    }
    p.restart_bob().await;
    for first in messages.into_iter().rev() {
        assert_eq!(
            p.bob.endpoint.dispatch(first).await.unwrap().level,
            WakeLevel::Normal
        );
    }
    let last = p.say(WakeLevel::Normal, None).await;
    assert_eq!(
        p.bob.endpoint.dispatch(last).await.unwrap().level,
        WakeLevel::Normal
    );
    let db = rusqlite::Connection::open(&p.bob.db).unwrap();
    let count: i64 = db
        .query_row(
            "SELECT count(*) FROM sdk_records WHERE kind='wake-role-charges'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(count <= 1, "{count} counters");
    p.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn regression_one_refused_target_does_not_hide_another_reduction() {
    let p = probe().await;
    let alice = &p.world.alice;
    p.role(
        "multicast",
        &["wake:multicast"],
        Some(Constraint::WakeTargets([p.bob.principal].into())),
        alice,
    )
    .await;
    let thread = alice
        .endpoint
        .space_info(p.space)
        .await
        .unwrap()
        .main_thread;
    let mut compose = Compose::new(
        p.space,
        thread,
        Payload::Text(TextPayload {
            text: "two".into(),
            supersedes: None,
        }),
    );
    compose.wake = WakeLevel::Normal;
    compose.wake_targets = [p.bob.principal, p.carol.principal].into();
    p.bob.endpoint.set_wake_ceiling(WakeLevel::None);
    let sender = &alice.endpoint;
    let id = sender.send(compose).await.unwrap();
    p.world.client.wait_accepted(id, WAIT).await.unwrap();
    assert_eq!(sender.wake_granted(id).await.unwrap(), WakeLevel::None);
    let message = sender.sent_ref(id).await.unwrap();
    p.arrived(message).await;
    assert!(p.bob.endpoint.take_wakes(1).await.unwrap().is_empty());
    eventually(sender, || async {
        sender
            .receipts(message)
            .await
            .unwrap()
            .iter()
            .any(|r| r.reduced_wake() == Some(WakeLevel::None))
    })
    .await;
    assert_eq!(
        sender.wake_outcome(id).await.unwrap(),
        Some(Outcome::WakeDowngraded {
            reason: Some(rtk_types::WakeReason::RecipientPolicy)
        })
    );
    p.close().await;
}

/// Let the real sequencer take the grant, then lose the answer and stay offline
/// past the retry horizon. No other write goes through this connection.
struct CutAfterGrant<T>(T, ManualClock);

impl rtk_sdk::Connector for CutAfterGrant<Option<rtk_sdk::WssConnector>> {
    type Transport = CutAfterGrant<rtk_sdk::WssTransport>;

    async fn connect(&mut self) -> rtk_sdk::Result<(Self::Transport, Option<[u8; 32]>)> {
        let mut connector = self.0.take().ok_or(rtk_proto::TransportError::Closed)?;
        let (inner, exporter) = rtk_sdk::Connector::connect(&mut connector).await?;
        Ok((CutAfterGrant(inner, self.1.clone()), exporter))
    }
}

impl rtk_proto::FrameTransport for CutAfterGrant<rtk_sdk::WssTransport> {
    fn max_frame_len(&self) -> usize {
        rtk_proto::FrameTransport::max_frame_len(&self.0)
    }

    async fn send(&mut self, frame: rtk_proto::Frame) -> Result<(), rtk_proto::TransportError> {
        rtk_proto::FrameTransport::send(&mut self.0, frame).await
    }

    async fn recv(&mut self) -> Result<rtk_proto::Frame, rtk_proto::TransportError> {
        let frame = rtk_proto::FrameTransport::recv(&mut self.0).await?;
        if frame.open::<rtk_proto::SendAccepted>().is_ok() {
            self.1.advance(DurationMs::from_secs(2));
            return Err(rtk_proto::TransportError::Closed);
        }
        Ok(frame)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn regression_unanswered_grant_can_be_revoked_by_the_returned_reference() {
    let mut p = probe().await;
    p.role("lender", &["grant:issue", "wake:urgent"], None, &p.bob)
        .await;
    p.b.stop().await.unwrap();
    retry::set_retry_policy(
        &p.bob,
        rtk_delivery::RetryPolicy {
            base: DurationMs::from_secs(1),
            cap: DurationMs::from_secs(4),
            horizon: DurationMs::from_secs(1),
            max_attempts: 100,
            poison_after: 2,
        },
    );
    let port = p.world.port;
    let connector = rtk_sdk::WssConnector::new(
        common::loopback_network(&p.world.ca, p.world.pki.clock.clone(), &[port]),
        rtk_net::Destination::parse(&format!("wss://127.0.0.1:{port}/v1/ws")).unwrap(),
        rtk_net::Limits::default(),
    );
    p.b = BrokerClient::start_bootstrap(
        p.bob.endpoint.clone(),
        CutAfterGrant(Some(connector), p.clock.clone()),
    );
    p.b.connected(WAIT).await.unwrap();
    p.b.flush();
    let alice = &p.world.alice;
    let start = p.clock.now();
    let issued =
        p.b.issue_grant(
            p.space,
            alice.principal,
            alice.endpoint.device_key(),
            [Right::new("wake:urgent").unwrap()].into(),
            start.saturating_add(DurationMs::from_mins(20)),
            None,
        )
        .await;
    assert!(p.clock.now() > start, "the broker accepted the grant");
    let capability = issued.unwrap();
    p.b.stop().await.ok();
    p.b = world::connect(&p.world, &p.bob);
    p.b.connected(WAIT).await.unwrap();
    for endpoint in [&alice.endpoint, &p.bob.endpoint] {
        eventually(endpoint, || async {
            endpoint.grant_records(p.space).await.unwrap().len() == 1
        })
        .await;
        assert_eq!(
            endpoint.grant_records(p.space).await.unwrap()[0].capability,
            capability
        );
    }
    let queued = p
        .bob
        .endpoint
        .queue_grant_revocation(p.space, capability)
        .await
        .unwrap();
    p.b.wait_accepted(queued, WAIT).await.unwrap();
    eventually(&alice.endpoint, || async {
        alice
            .endpoint
            .grant_records(p.space)
            .await
            .unwrap()
            .is_empty()
    })
    .await;
    p.close().await;
}

/// The same editor may make the signed window longer, but shortening it
/// needs an administrator. All sends use a broker with the ordinary one-minute operator limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn regression_window_edits_follow_the_limit_and_keep_current_charges() {
    let p = probe().await;
    p.role(
        "editor",
        &["role:edit", "role:create", "send"],
        None,
        &p.bob,
    )
    .await;
    let edit = async |version, millis: u64| {
        let constraint: Constraint = serde_json::from_value(serde_json::json!({
            "WakeBudgetOver": {"maximum":1,"window":millis}
        }))
        .unwrap();
        let write = RoleWrite {
            role: "interval".into(),
            expected: Generation(version),
            rights: [Right::new("send").unwrap()].into(),
            constraints: [constraint].into(),
            holders: [p.world.alice.principal].into(),
            parents: vec![],
            expires: None,
            reason: "adjust wake interval".into(),
            stop: Default::default(),
        };
        let mutation = if version == 0 {
            RoleMutation::Create
        } else {
            RoleMutation::Edit
        };
        let id = p
            .bob
            .endpoint
            .write_role(p.space, write, mutation)
            .await
            .unwrap();
        let seq = p.b.wait_accepted(id, WAIT).await.unwrap();
        let alice = &p.world.alice.endpoint;
        eventually(alice, || async {
            alice.space_info(p.space).await.unwrap().cursor >= seq
        })
        .await;
        p.align(&p.bob, &p.b).await
    };
    assert_eq!(edit(0, 10_000).await, Ok(true));
    let first = p.say(WakeLevel::Normal, None).await;
    assert_eq!(
        p.bob.endpoint.dispatch(first).await.unwrap().level,
        WakeLevel::Normal
    );
    p.clock.advance(DurationMs::from_secs(3));
    assert_eq!(edit(1, 30_000).await, Ok(true));
    assert_eq!(p.wake(&p.bob, WakeLevel::Normal).await.0, WakeLevel::None);
    p.clock.advance(DurationMs::from_secs(9));
    assert_eq!(p.wake(&p.bob, WakeLevel::Normal).await.0, WakeLevel::None);
    assert_eq!(edit(2, 10_000).await, Err(Outcome::PolicyDenied));
    assert_eq!(p.wake(&p.bob, WakeLevel::Normal).await.0, WakeLevel::None);
    assert_eq!(p.align(&p.world.alice, &p.world.client).await, Ok(true));
    let next = p.say(WakeLevel::Normal, None).await;
    assert_eq!(
        p.bob.endpoint.dispatch(next).await.unwrap().level,
        WakeLevel::Normal
    );
    p.close().await;
}

impl Probe {
    async fn lend_urgent(&self, holder: &Member) {
        let right = Right::new("wake:urgent").unwrap();
        let expiry = self.clock.now().saturating_add(DurationMs::from_mins(20));
        let deadline = tokio::time::Instant::now() + WAIT;
        let grant = loop {
            let result = self
                .b
                .issue_grant(
                    self.space,
                    holder.principal,
                    holder.endpoint.device_key(),
                    [right.clone()].into(),
                    expiry,
                    None,
                )
                .await;
            // The lender may still be applying the broker's last policy notice.
            // Retry only a stale fence refusal, never a grant with a reference.
            match result {
                Err(error)
                    if error.outcome() == Outcome::PolicyInputStale
                        && tokio::time::Instant::now() < deadline =>
                {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                other => break other.unwrap(),
            }
        };
        for member in [holder, &self.bob] {
            eventually(&member.endpoint, || async {
                member
                    .endpoint
                    .grant_records(self.space)
                    .await
                    .unwrap()
                    .iter()
                    .any(|record| record.capability == grant)
            })
            .await;
        }
    }

    async fn edit_interval(&self, window: DurationMs) {
        let edit = RoleWrite {
            role: "interval".into(),
            expected: Generation(1),
            rights: [Right::new("send").unwrap()].into(),
            constraints: [Constraint::WakeBudgetOver { maximum: 5, window }].into(),
            holders: [self.world.alice.principal].into(),
            parents: vec![],
            expires: None,
            reason: "adjust a live interval".into(),
            stop: Default::default(),
        };
        let id = self
            .bob
            .endpoint
            .write_role(self.space, edit, RoleMutation::Edit)
            .await
            .unwrap();
        let seq = self.b.wait_accepted(id, WAIT).await.unwrap();
        for member in [&self.world.alice, &self.bob] {
            eventually(&member.endpoint, || async {
                member.endpoint.space_info(self.space).await.unwrap().cursor >= seq
            })
            .await;
        }
    }

    async fn check_wake(&self, asked: WakeLevel, server: WakeLevel, device: WakeLevel) {
        let (grant, message) = self.wake(&self.bob, asked).await;
        assert_eq!(grant, server, "broker grant for {asked:?}");
        self.arrived(message).await;
        assert_eq!(
            self.bob.endpoint.dispatch(message).await.unwrap().level,
            device,
            "device admission for {asked:?}"
        );
    }

    async fn send_normal(
        &self,
        from: &Member,
        client: &BrokerClient,
        to: &Member,
    ) -> (WakeLevel, MessageRef) {
        let thread = from
            .endpoint
            .space_info(self.space)
            .await
            .unwrap()
            .main_thread;
        let mut compose = Compose::new(
            self.space,
            thread,
            Payload::Text(TextPayload {
                text: "wake".into(),
                supersedes: None,
            }),
        );
        compose.wake = WakeLevel::Normal;
        compose.wake_targets = [to.principal].into();
        let id = from.endpoint.send(compose).await.unwrap();
        client.wait_accepted(id, WAIT).await.unwrap();
        (
            from.endpoint.wake_granted(id).await.unwrap(),
            from.endpoint.sent_ref(id).await.unwrap(),
        )
    }
}

fn daily() -> Constraint {
    Constraint::WakeBudgetOver {
        maximum: 1,
        window: DurationMs::from_days(1),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wake_last_a_publisher_offline_during_a_loan() {
    let p = probe().await;
    p.role(
        "lender",
        &["grant:issue", "wake:urgent"],
        Some(daily()),
        &p.bob,
    )
    .await;
    p.world.client.stop().await.unwrap();
    p.lend_urgent(&p.carol).await;
    p.carol
        .endpoint
        .acknowledge_membership(p.space, None)
        .await
        .ok();
    common::confirm_growth(&p.carol, p.space).await;
    for _ in 0..2 {
        let (grant, message) = p.send_normal(&p.carol, &p.c, &p.bob).await;
        assert_eq!(grant, WakeLevel::Normal);
        p.arrived(message).await;
        assert_eq!(
            p.bob.endpoint.dispatch(message).await.unwrap().level,
            WakeLevel::Normal
        );
        p.clock.advance(DurationMs::from_mins(2));
    }
    p.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wake_last_b_server_minute_ends_before_publication() {
    use WakeLevel::Normal;
    let p = probe().await;
    p.role("editor", &["role:edit", "send"], None, &p.bob).await;
    p.role(
        "interval",
        &["send"],
        Some(Constraint::WakeBudget(5)),
        &p.world.alice,
    )
    .await;
    p.check_wake(Normal, Normal, Normal).await;
    p.edit_interval(DurationMs::from_hours(1)).await;
    p.clock.advance(DurationMs::from_secs(61));
    p.check_wake(Normal, Normal, Normal).await;
    assert_eq!(p.align(&p.bob, &p.b).await, Ok(true));
    for expected in [Normal, Normal, Normal, WakeLevel::None] {
        p.clock.advance(DurationMs::from_secs(3));
        p.check_wake(Normal, Normal, expected).await;
    }
    p.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wake_last_c_shortening_waits_with_an_undecided_wake() {
    use WakeLevel::Normal;
    let p = probe().await;
    p.role("editor", &["role:edit", "send"], None, &p.bob).await;
    p.role(
        "interval",
        &["send"],
        Some(Constraint::WakeBudgetOver {
            maximum: 5,
            window: DurationMs::from_hours(1),
        }),
        &p.world.alice,
    )
    .await;
    let (grant, first) = p.wake(&p.bob, Normal).await;
    assert_eq!(grant, Normal);
    p.arrived(first).await;
    p.edit_interval(DurationMs::from_mins(1)).await;
    assert_eq!(p.align(&p.bob, &p.b).await, Err(Outcome::PolicyDenied));
    p.clock.advance(DurationMs::from_secs(61));
    p.check_wake(Normal, Normal, Normal).await;
    assert_eq!(p.bob.endpoint.dispatch(first).await.unwrap().level, Normal);
    p.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wake_last_direct_and_borrowed_charges_are_independent() {
    use WakeLevel::{Normal, Urgent};
    let mut p = probe().await;
    let alice = &p.world.alice;
    p.role("direct", &["send"], Some(Constraint::WakeBudget(2)), alice)
        .await;
    p.role(
        "lender",
        &["grant:issue", "wake:urgent"],
        Some(daily()),
        &p.bob,
    )
    .await;
    p.lend_urgent(alice).await;
    assert_eq!(p.align(alice, &p.world.client).await, Ok(true));
    p.check_wake(Normal, Normal, Normal).await;
    p.clock.advance(DurationMs::from_secs(3));
    p.check_wake(Urgent, Urgent, Urgent).await;
    p.clock.advance(DurationMs::from_secs(3));
    p.check_wake(Normal, WakeLevel::None, WakeLevel::None).await;
    p.restart_bob().await;
    p.clock.advance(DurationMs::from_mins(2));
    p.check_wake(Urgent, Normal, Normal).await;
    p.clock.advance(DurationMs::from_secs(3));
    p.check_wake(Normal, Normal, Normal).await;
    p.clock.advance(DurationMs::from_mins(1));
    // Reopening leaves effect-starting operations held until the broker's
    // feeds and execution evidence have been synchronized (§4.6).
    p.b.refresh_authority().await.unwrap();
    p.lend_urgent(&p.world.alice).await;
    assert_eq!(p.align(&p.world.alice, &p.world.client).await, Ok(true));
    p.check_wake(Urgent, Urgent, Urgent).await;
    p.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wake_last_loop_ends_only_after_quiet_across_restart() {
    use WakeLevel::Normal;
    let mut p = probe().await;
    // Bob observes eight requests, but the server coalesces his burst into one.
    for _ in 0..8 {
        let (grant, _) = p.send_normal(&p.bob, &p.b, &p.world.alice).await;
        assert_eq!(grant, Normal);
    }
    for i in 0..8 {
        p.clock.advance(DurationMs::from_secs(3));
        p.check_wake(
            Normal,
            Normal,
            if i == 7 { WakeLevel::None } else { Normal },
        )
        .await;
    }
    for _ in 0..2 {
        p.clock.advance(DurationMs::from_secs(90));
        p.check_wake(Normal, Normal, WakeLevel::None).await;
    }
    p.restart_bob().await;
    p.clock.advance(DurationMs::from_secs(120));
    p.check_wake(Normal, Normal, Normal).await;
    p.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wake_last_lowered_request_pays_at_handling_retry() {
    let p = probe().await;
    let alice = &p.world.alice.endpoint;
    let bob = &p.bob.endpoint;
    p.role(
        "once",
        &["send"],
        Some(Constraint::WakeBudget(1)),
        &p.world.alice,
    )
    .await;
    bob.set_wake_ceiling(WakeLevel::None);
    let capability = alice
        .request_capability(p.space, "send".into(), DurationMs::from_mins(10))
        .await
        .unwrap();
    let (sent, request) = alice
        .request(rtk_sdk::RequestSpec {
            space: p.space,
            thread: alice.space_info(p.space).await.unwrap().main_thread,
            op: "send".into(),
            args: Vec::new(),
            capability,
            deadline: p.clock.now().saturating_add(DurationMs::from_hours(1)),
            parent: None,
            audience: rtk_proto::Audience::ThreadSubscribers,
            wake: WakeLevel::Normal,
            wake_targets: [p.bob.principal].into(),
        })
        .await
        .unwrap();
    p.world.client.wait_accepted(sent, WAIT).await.unwrap();
    let message = alice.sent_ref(sent).await.unwrap();
    assert_eq!(alice.wake_granted(sent).await.unwrap(), WakeLevel::Normal);
    p.arrived(message).await;
    assert!(bob.next_dispatch().await.unwrap().is_none());
    assert_eq!(
        bob.inbox_entry(message).await.unwrap().unwrap().state,
        rtk_sdk::InboxState::InboxOnly
    );
    p.clock.advance(DurationMs::from_secs(61));
    rtk_sdk::EffectRunner::new(bob.clone())
        .claim(&p.b, p.space, request, Generation(1))
        .await
        .unwrap();
    bob.begin_handling(p.space, request).await.unwrap();
    let failed = bob
        .report_handling(p.space, request, Generation(1), Some(Outcome::Failed))
        .await
        .unwrap();
    assert_eq!(failed.state(), rtk_delivery::DeliveryState::RetryPending);
    bob.set_wake_ceiling(WakeLevel::Urgent);
    p.clock.advance(DurationMs::from_secs(5));
    let retry = bob.next_dispatch().await.unwrap();
    assert_eq!(
        retry.map(|d| (d.message, d.level)),
        Some((message, WakeLevel::Normal))
    );
    // The server's first minute is over. The retry consumed the device's new minute.
    p.check_wake(WakeLevel::Normal, WakeLevel::Normal, WakeLevel::None)
        .await;
    p.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wake_last_future_local_bucket_expires_across_restart() {
    let mut p = probe().await;
    let start = p.clock.now();
    for seconds in [40, 10] {
        p.b.stop().await.unwrap();
        p.bob
            .reopen_with_wake(
                &p.world.pki,
                rtk_sdk::WakeLimits {
                    per_sender: 1,
                    per_recipient: 1,
                    ..Default::default()
                },
            )
            .await;
        p.b = world::connect(&p.world, &p.bob);
        p.b.connected(WAIT).await.unwrap();
        let (grant, message) = p.wake(&p.bob, WakeLevel::Normal).await;
        assert_eq!(grant, WakeLevel::Normal);
        p.arrived(message).await;
        // Move only the time of dispatch. Both deliveries have valid server stamps.
        p.clock
            .set(start.saturating_add(DurationMs::from_secs(seconds)));
        assert_eq!(
            p.bob.endpoint.dispatch(message).await.unwrap().level,
            WakeLevel::Normal
        );
    }
    p.clock.advance(DurationMs::from_secs(35));
    p.check_wake(WakeLevel::Normal, WakeLevel::Normal, WakeLevel::None)
        .await;
    p.close().await;
}

/// The same urgent right also funds a normal wake outside the role's target list.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wake_loan_pays_for_another_target_and_shares_its_fallback_levels() {
    use WakeLevel::{Normal, Urgent};
    let p = probe().await;
    let alice = &p.world.alice;
    p.role(
        "direct",
        &["send"],
        Some(Constraint::WakeTargets([p.carol.principal].into())),
        alice,
    )
    .await;
    p.role(
        "lender",
        &["grant:issue", "wake:urgent"],
        Some(daily()),
        &p.bob,
    )
    .await;
    p.lend_urgent(alice).await;
    assert_eq!(p.align(alice, &p.world.client).await, Ok(true));
    assert_eq!(p.wake(&p.carol, Normal).await.0, Normal);
    p.check_wake(Normal, Normal, Normal).await;
    p.clock.advance(DurationMs::from_secs(3));
    p.check_wake(Urgent, WakeLevel::None, WakeLevel::None).await;
    assert_eq!(p.wake(&p.carol, Urgent).await.0, Normal);
    p.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn future_broker_intervals_share_one_local_allowance() {
    let mut p = probe().await;
    p.role(
        "short",
        &["send"],
        Some(Constraint::WakeBudgetOver {
            maximum: 1,
            window: DurationMs::from_secs(5),
        }),
        &p.world.alice,
    )
    .await;
    p.b.stop().await.unwrap();
    let mut config = p.world.pki.config(p.bob.keystore.clone(), 9652);
    config.clock = std::sync::Arc::new(ManualClock::new(p.clock.now()));
    p.bob.reopen_with_config(&p.world.pki, config).await;
    p.b = world::connect(&p.world, &p.bob);
    p.b.connected(WAIT).await.unwrap();
    for device in [WakeLevel::Normal, WakeLevel::None, WakeLevel::None] {
        p.clock.advance(DurationMs::from_secs(6));
        p.check_wake(WakeLevel::Normal, WakeLevel::Normal, device)
            .await;
    }
    p.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_request_releases_its_wake_reservation() {
    let p = probe().await;
    let alice = &p.world.alice.endpoint;
    let bob = &p.bob.endpoint;
    let capability = alice
        .request_capability(p.space, "send".into(), DurationMs::from_mins(10))
        .await
        .unwrap();
    let (sent, _) = alice
        .request(rtk_sdk::RequestSpec {
            space: p.space,
            thread: alice.space_info(p.space).await.unwrap().main_thread,
            op: "send".into(),
            args: vec![],
            capability,
            deadline: p.clock.now().saturating_add(DurationMs::from_mins(5)),
            parent: None,
            audience: rtk_proto::Audience::ThreadSubscribers,
            wake: WakeLevel::Normal,
            wake_targets: [p.bob.principal].into(),
        })
        .await
        .unwrap();
    p.world.client.wait_accepted(sent, WAIT).await.unwrap();
    let message = alice.sent_ref(sent).await.unwrap();
    p.arrived(message).await;
    assert!(
        bob.inbox_entry(message)
            .await
            .unwrap()
            .unwrap()
            .pending_window
            .is_some()
    );
    let mut next = common::consent::manifest(&p.bob).await;
    next.base_version = Some(next.version);
    next.version += 1;
    next.rules.push(common::consent::rule(
        rtk_proto::ConsentSubject::Anyone,
        rtk_proto::ConsentAction::Dispatch,
        rtk_proto::ConsentDecision::Deny,
    ));
    bob.narrow_consent(next).await.unwrap();
    assert!(bob.dispatch(message).await.is_err());
    let held = bob.inbox_entry(message).await.unwrap().unwrap();
    assert!(matches!(held.state, rtk_sdk::InboxState::Held(_)));
    assert!(held.pending_window.is_none());
    p.close().await;
}

/// §11.3, §12.2: whatever a role gives for a time ends at the sequencer at that time too, though
/// nobody publishes the space's rights again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_sequencer_ends_every_right_of_a_role_when_the_role_ends() {
    let p = probe().await;
    let lent = ["link:create:L2", "invite", "reconcile", "send"];
    let ends = p.clock.now().saturating_add(DurationMs::from_mins(10));
    let role = RoleWrite {
        role: "for-the-evening".into(),
        expected: Generation(0),
        rights: lent.iter().map(|r| Right::new(*r).unwrap()).collect(),
        constraints: Default::default(),
        holders: [p.bob.principal].into(),
        parents: Vec::new(),
        expires: Some(ends),
        reason: "a probe".into(),
        stop: Default::default(),
    };
    let alice = &p.world.alice;
    let written = alice
        .endpoint
        .write_role(p.space, role, RoleMutation::Create)
        .await;
    let client = &p.world.client;
    client.wait_accepted(written.unwrap(), WAIT).await.unwrap();
    assert_eq!(p.align(alice, client).await, Ok(true));

    // What the sequencer keeps, as it applies it to whoever asks it directly.
    let stored = rusqlite::Connection::open(p.world._dir.path().join("primary.db")).unwrap();
    let policy: rtk_broker::SpacePolicy = stored
        .prepare("SELECT value FROM journal_state")
        .unwrap()
        .query_map([], |row| row.get::<_, Vec<u8>>(0))
        .unwrap()
        .filter_map(|value| rtk_codec::from_slice(&value.unwrap()).ok())
        .find(|policy: &rtk_broker::SpacePolicy| {
            !policy.rights_at(p.bob.principal, p.clock.now()).is_empty()
        })
        .unwrap();
    let holds = |right: &str, at| {
        let held = policy.rights_at(p.bob.principal, at);
        held.contains(&Right::new(right).unwrap())
    };
    let before = ends.checked_sub(DurationMs::from_mins(1)).unwrap();
    assert!(holds("link:create:L2", before) && holds("invite", before));
    assert!(!holds("link:create:L2", ends) && !holds("invite", ends));
    // What every member has by default doesn't rest on the role.
    assert!(holds("claim", before) && holds("claim", ends) && holds("send", ends));
    p.close().await;
}
