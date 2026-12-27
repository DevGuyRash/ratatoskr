//! Probes of role wake limits between devices and a real broker (PRD §11.2, §11.3, §12.2).
mod common;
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
            let (_, message) = p.wake(&p.bob, WakeLevel::Normal).await;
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

/// A dispatch that fails after its wake was admitted is tried again and still wakes.
async fn retry_after_late_failure(damage: bool) -> Option<MessageRef> {
    let p = probe().await;
    let bob = &p.bob.endpoint;
    let target = p.say(WakeLevel::None, None).await;
    assert!(bob.next_dispatch().await.unwrap().is_none());
    let reply = p.say(WakeLevel::Normal, Some(target)).await;
    if damage {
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
    let next = bob.next_dispatch().await.unwrap().map(|d| d.message);
    println!(
        "PROBE late failure damage={damage}: {next:?} {:?}",
        bob.inbox_entry(reply).await.unwrap().unwrap().state
    );
    p.close().await;
    next.filter(|message| *message == reply)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn regression_a_late_failure_is_retried() {
    assert!(retry_after_late_failure(true).await.is_some());
}

/// Two lawful wakes in one interval; the first is opened again, with or without a restart.
async fn opened_again(restart: bool) -> WakeLevel {
    let mut p = probe().await;
    let two = Some(Constraint::WakeBudget(2));
    p.role("two", &["send"], two, &p.world.alice).await;
    let first = p.say(WakeLevel::Normal, None).await;
    p.clock.advance(DurationMs::from_secs(3));
    let second = p.say(WakeLevel::Normal, None).await;
    let level = p.bob.endpoint.dispatch(first).await.unwrap().level;
    assert_eq!(level, WakeLevel::Normal);
    if restart {
        p.restart_bob().await;
    }
    p.bob.endpoint.dispatch(first).await.unwrap();
    let level = p.bob.endpoint.dispatch(second).await.unwrap().level;
    println!("PROBE opened again restart={restart}: {level:?}");
    p.close().await;
    level
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn regression_opening_again_after_a_restart_costs_nothing() {
    assert_eq!(opened_again(true).await, WakeLevel::Normal);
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
    println!("PROBE reading later: {before:?} {after:?}");
    assert_eq!(before, after);
    p.close().await;
}

/// Bob takes a permanent wake right from the space's creator, who still holds a grant of it.
async fn permanent_to_temporary(with_grant: bool) -> (Result<bool, Outcome>, WakeLevel) {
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
    if with_grant {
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
                Err(error) => {
                    println!("PROBE grant: {error:?}");
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            }
        }
        assert!(granted, "PROBE SETUP");
    }
    let write = bob.write_role(p.space, role(1, &["send"]), RoleMutation::Edit);
    settle(write.await.unwrap()).await;
    let answer = p.align(&p.bob, &p.b).await;
    p.clock.advance(DurationMs::from_mins(21));
    let later = p.wake(&p.carol, WakeLevel::Urgent).await.0;
    println!("PROBE permanent to temporary grant={with_grant}: {answer:?}, later {later:?}");
    p.close().await;
    (answer, later)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn regression_a_permanent_right_becomes_temporary() {
    let done = (Ok(true), WakeLevel::Normal);
    assert_eq!(permanent_to_temporary(true).await, done);
}

/// The broker's clock is set back past a sender's last interval.
async fn clock_back(back: bool) -> (WakeLevel, WakeLevel) {
    let p = probe().await;
    let start = p.clock.now();
    let first = p.say(WakeLevel::Normal, None).await;
    let level = p.bob.endpoint.dispatch(first).await.unwrap().level;
    assert_eq!(level, WakeLevel::Normal);
    p.clock.advance(DurationMs::from_secs(200));
    p.say(WakeLevel::None, None).await;
    if back {
        p.clock.set(start.saturating_add(DurationMs::from_secs(90)));
    }
    let (granted, message) = p.wake(&p.bob, WakeLevel::Normal).await;
    p.arrived(message).await;
    let level = p.bob.endpoint.dispatch(message).await.unwrap().level;
    println!("PROBE clock back={back}: granted {granted:?}, dispatched {level:?}");
    p.close().await;
    (granted, level)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn regression_clock_is_set_back() {
    let both = (WakeLevel::Normal, WakeLevel::Normal);
    assert_eq!(clock_back(true).await, both);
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
        stop: vec![],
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
    let count: usize = db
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
