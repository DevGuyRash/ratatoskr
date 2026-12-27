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
use world::{World, bare_space, broker_pki_at, connect_world, session, shutdown};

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
    // MLS reads the real clock for a KeyPackage, so this one stays behind it.
    let start = SystemClock.now().as_millis() - DurationMs::from_mins(30).as_millis();
    let clock = ManualClock::new(Timestamp::from_millis(start));
    let pki = broker_pki_at(std::sync::Arc::new(clock.clone()));
    let alice = Member::enroll(&pki, 311, PrincipalKind::Human).await;
    let world = connect_world(pki, alice).await;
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
