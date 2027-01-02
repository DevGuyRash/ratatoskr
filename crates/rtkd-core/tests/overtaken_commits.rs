#![cfg(unix)]
//! What the daemon's local API answers when the broker does not take a commit of this device,
//! because another member's ended its epoch (PRD §7.4) or because no answer came, and what becomes
//! of that decision.
//!
//! The delays these tests need hold up every broker of the process, so they have a program of their
//! own.
#[path = "support/ops_l_api.rs"]
mod api;
#[path = "support/identity.rs"]
mod identity;
#[path = "support/governance.rs"]
mod support;

use identity::{
    approve_link, confirmation, enroll, install, new_device, posture, proposed, reported,
};
use rtk_api::{dto::*, ops};
use rtk_env::failpoints;
use rtk_types::Outcome;
use rtkd_core::endpoint::{EndpointRuntime, RemoteBrokerProvision};
use std::sync::Arc;
use support::{Fixture, WAIT, admit, until};

static FAILPOINTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// While it lives, every broker holds still for a while at one place, or fails there.
struct Held(&'static str);
impl Held {
    /// Every device hears late what the broker took.
    const UNHEARD: &str = "broker.before_fanout";
    /// The broker takes late a commit that a device made in a space.
    const UNTAKEN: &str = "broker.before_membership_commit";
    /// The broker takes late a message that a device sent to a space.
    const UNREAD: &str = "broker.before_send_commit";
    fn until(place: &'static str, millis: u64) -> Self {
        failpoints::set(place, failpoints::Action::Sleep(millis));
        Self(place)
    }
    /// The broker takes no commit that a device makes in a space.
    fn failing() -> Self {
        Self::failing_at(Self::UNTAKEN)
    }
    fn failing_at(place: &'static str) -> Self {
        failpoints::set(place, failpoints::Action::Error);
        Self(place)
    }
}
impl Drop for Held {
    fn drop(&mut self) {
        failpoints::remove(self.0);
    }
}

/// A road to the fixture's broker that can be cut.
struct Road {
    open: tokio::sync::watch::Sender<bool>,
    port: u16,
    task: tokio::task::JoinHandle<()>,
}
impl Road {
    async fn to(target: u16) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (open, cut) = tokio::sync::watch::channel(true);
        let task = tokio::spawn(async move {
            while let Ok((mut near, _)) = listener.accept().await {
                let mut cut = cut.clone();
                tokio::spawn(async move {
                    if !*cut.borrow() {
                        return;
                    }
                    let to = ("127.0.0.1", target);
                    let mut far = tokio::net::TcpStream::connect(to).await.unwrap();
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut near, &mut far) => {}
                        _ = cut.wait_for(|open| !open) => {}
                    }
                });
            }
        });
        Self { open, port, task }
    }
}
impl Drop for Road {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn let_bob_administer(f: &Fixture) {
    let rights = ["space:admin", "invite"].map(|right| rtk_policy::Right::new(right).unwrap());
    let client = f.members[0].sequencer().await.unwrap();
    let given = f.members[0]
        .endpoint()
        .extend_authority(&client, f.space, f.members[1].principal(), rights.into())
        .await
        .unwrap();
    client.wait_accepted(given, WAIT).await.unwrap();
}
/// The broker takes a commit of Bob's, and Alice hears of it `late` milliseconds later: whatever
/// she commits until then is of an epoch that is over.
async fn overtaken_by_bob(f: &Fixture, late: u64) -> Held {
    let (alice, bob) = (f.members[0].endpoint(), f.members[1].endpoint());
    until(async || {
        let at = async |who: &rtk_sdk::Endpoint| who.space_info(f.space).await.unwrap().cursor;
        at(bob).await == at(alice).await
    })
    .await;
    let unheard = Held::until(Held::UNHEARD, late);
    let mut group = bob.managed_group_policy(f.space).await.unwrap();
    group.required.insert("link.l2".parse().unwrap());
    let change = rtk_sdk::space_management::PolicyChange {
        group: Some(group),
        ..Default::default()
    };
    let base = bob.space_info(f.space).await.unwrap().policy_generation;
    let (commit, _) = bob
        .change_space_policy(f.space, base, change)
        .await
        .unwrap();
    let client = f.members[1].sequencer().await.unwrap();
    client.flush();
    bob.commit_native_change(&client, commit).await.unwrap();
    unheard
}

/// Alice has two devices that are lost and one that replaces them. The first lost one is in two
/// spaces with the device she still has, and Bob administers one of them.
struct Lost {
    f: Fixture,
    a: api::Api,
    first: Arc<EndpointRuntime>,
    first_api: api::Api,
    second: rtk_types::DeviceId,
    replacement: rtk_types::DeviceId,
    apart: rtk_types::SpaceId,
    others: Vec<(tempfile::TempDir, Arc<EndpointRuntime>, api::Api)>,
    _first_dir: tempfile::TempDir,
}
impl Lost {
    async fn new() -> Self {
        let f = Fixture::new().await;
        let (alice, bob) = (f.members[0].endpoint(), f.members[1].endpoint());
        let principal = f.members[0].principal();
        let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
        let_bob_administer(&f).await;

        let (first_dir, first) = new_device(&f).await;
        let first_api = api::Api::start(first_dir.path(), first.clone()).await;
        let approval = approve_link(&f, &a, &first_api).await;
        let (first, first_api) = install(&f, &first_dir, first_api, first, approval).await;
        f.list(&first).await;
        // Alice's device and Bob's hold the linked one's authenticated facts, and each the postures.
        let facts = first.endpoint().identity_facts(principal).await.unwrap();
        for endpoint in [alice, bob] {
            endpoint.record_principal(facts.clone()).await.unwrap();
        }
        let controllers = alice.controller_set().await.unwrap();
        for (endpoint, device) in [
            (first.endpoint(), first.device()),
            (first.endpoint(), f.members[0].device()),
            (alice, first.device()),
            (bob, first.device()),
        ] {
            endpoint
                .record_posture(posture(&f, principal, device, &controllers, endpoint.now()))
                .await
                .unwrap();
        }
        support::synchronize(
            first.endpoint(),
            &f.broker_signer,
            &f.feeds,
            &f.dirs[0].path().join("broker").join("evidence.db"),
        )
        .await;
        // The first device is in two spaces with Alice's, and Bob administers one of them.
        let team = rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Team);
        let apart = first
            .endpoint()
            .create_space(team, rtk_sdk::SpaceKind::Group)
            .await
            .unwrap();
        first.publish_space(apart).await.unwrap();
        admit(&first, &f.members[0], &first, apart).await;
        let consent = alice.consent_manifest(principal).await.unwrap();
        let policy = rtk_policy::AgentConsentPolicy {
            own_org: Some(facts.credential.statement.org),
            ..Default::default()
        };
        first
            .endpoint()
            .configure_consent(consent.map(|signed| signed.statement), Some(policy))
            .await
            .unwrap();
        admit(&f.members[0], &first, &f.members[0], f.space).await;
        let (second_dir, second) = new_device(&f).await;
        let second_api = api::Api::start(second_dir.path(), second.clone()).await;
        let approval = approve_link(&f, &a, &second_api).await;
        let second_device = approval.decode().unwrap().certificate.statement.device;
        let (d_dir, d_runtime) = new_device(&f).await;
        let d = api::Api::start(d_dir.path(), d_runtime.clone()).await;
        let approval = approve_link(&f, &a, &d).await;
        let replacement = approval.decode().unwrap().certificate.statement.device;
        Self {
            f,
            a,
            first,
            first_api,
            second: second_device,
            replacement,
            apart,
            others: vec![(second_dir, second, second_api), (d_dir, d_runtime, d)],
            _first_dir: first_dir,
        }
    }
    fn alice(&self) -> &rtk_sdk::Endpoint {
        self.f.members[0].endpoint()
    }
    fn devices(&self) -> [rtk_types::DeviceId; 2] {
        [self.first.device(), self.second]
    }
    /// Whether the first lost device is in `space` still, as Alice's device sees it.
    async fn is_in(&self, space: rtk_types::SpaceId) -> bool {
        let info = self.alice().space_info(space).await.unwrap();
        info.devices.contains(&self.first.device())
    }
    /// Which of the lost devices are devices of Alice's still.
    async fn left(&self) -> Vec<rtk_types::DeviceId> {
        let principal = self.f.members[0].principal();
        let devices = self.alice().identity_devices(principal).await.unwrap();
        let mut left = self.devices().to_vec();
        left.retain(|lost| devices.iter().any(|held| held.statement.device == *lost));
        left
    }
    /// The recovery from the loss of both, as Alice's person confirmed it.
    async fn recovery(&self) -> ConfirmRequest {
        let recover = RecoverRequest {
            principal: self.f.members[0].principal(),
            lost_devices: self.devices().into(),
        };
        let proposal = proposed(
            self.a.call::<ops::Recover>(&recover).await,
            Outcome::CeremonyRequired,
        );
        let device = &self.f.devices[0];
        ConfirmRequest {
            secret_grants: vec![],
            confirmation: Some(confirmation(&self.a, self.alice(), device, proposal).await),
            proposal,
        }
    }
    async fn maintain_until_out(&self) {
        until(async || {
            // It may be on its way back to its broker.
            let _ = rtkd_core::identity::maintain(&self.f.members[0]).await;
            !self.is_in(self.f.space).await && !self.is_in(self.apart).await
        })
        .await;
    }
    async fn close(self) {
        for (_dir, runtime, api) in self.others {
            api.close().await;
            drop(runtime);
        }
        self.first_api.close().await;
        self.a.close().await;
        drop(self.first);
        self.f.close().await;
    }
}

/// Two devices are lost, and another member's commit ends the epoch in which the first is taken out of
/// a space. Both are revoked and the replacement is announced all the same; the space follows with
/// the next round of maintenance.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_lost_device_is_revoked_although_a_space_refuses_the_removal_of_the_first() {
    let _serial = FAILPOINTS.lock().await;
    let lost = Lost::new().await;
    let (f, a, alice) = (&lost.f, &lost.a, lost.alice());
    let bob = f.members[1].endpoint();
    let confirm = lost.recovery().await;
    until(async || {
        let info = bob.space_info(f.space).await.unwrap();
        info.devices.contains(&lost.first.device())
    })
    .await;
    // Alice's device hears of Bob's commit only once it has tried the removal.
    let unheard = overtaken_by_bob(f, 4000).await;
    // Every step of the recovery waits for that delay.
    let confirmed = a.client.call::<ops::Confirm>(&confirm, WAIT * 3);
    let announced = async {
        until(async || !alice.identity_state().await.unwrap().recoveries.is_empty()).await;
        lost.is_in(lost.apart).await
    };
    let (confirmed, before_the_removals) = tokio::join!(confirmed, announced);
    drop(unheard);

    let left = lost.left().await;
    assert!(left.is_empty(), "still a device of Alice's: {left:?}");
    reported(confirmed.unwrap(), Outcome::DurablyQueued);
    let state = alice.identity_state().await.unwrap();
    let event = state.recoveries.last().unwrap().event.as_ref().unwrap();
    assert_eq!(event.device, Some(lost.replacement));
    assert!(before_the_removals, "the announcement waited for a space");
    // The refusal in one space did not stop the removal in the other.
    assert!(!lost.is_in(lost.apart).await);
    lost.maintain_until_out().await;
    lost.close().await;
}

/// Alice removes Carol right after a commit of Bob's that has not reached her. The person does not
/// have to ask twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removal_that_another_commit_overtook_is_made_again() {
    let _serial = FAILPOINTS.lock().await;
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let_bob_administer(&f).await;
    admit(&f.members[0], &f.members[2], &f.members[1], f.space).await;
    let carol = RemoveRequest {
        space: f.space,
        principal: f.members[2].principal(),
        since: None,
        device: None,
    };
    let unheard = overtaken_by_bob(&f, 1500).await;
    let removed = api::completed(a.call::<ops::SpaceRemove>(&carol).await);
    drop(unheard);
    let info = f.members[0].endpoint().space_info(f.space).await.unwrap();
    assert!(!info.members.contains(&carol.principal));
    assert!(info.cursor >= removed.seq);
    a.close().await;
    f.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leave_waits_for_the_remove_that_reached_the_broker_first() {
    let _serial = FAILPOINTS.lock().await;
    let f = Fixture::new().await;
    let [alice, bob] = [0, 1].map(|who| &f.members[who]);
    let b = api::Api::start(f.dirs[1].path(), bob.clone()).await;
    let client = alice.sequencer().await.unwrap();
    let (removed, publish) = hold_publication();
    let id = alice
        .endpoint()
        .queue_native_removal(f.space, bob.device())
        .await
        .unwrap();
    alice
        .endpoint()
        .commit_native_change(&client, id)
        .await
        .unwrap();
    tokio::time::timeout(WAIT, removed).await.unwrap().unwrap();
    let release = async {
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        publish.send(()).unwrap();
    };
    let leave = SpaceLeaveRequest {
        space: f.space,
        leave_unadministered: true,
    };
    let answer = b.client.call::<ops::SpaceLeave>(&leave, WAIT * 3);
    api::completed(tokio::join!(answer, release).0.unwrap());
    assert_eq!(
        bob.endpoint().space_info(f.space).await.unwrap().state,
        rtk_sdk::SpaceState::Removed
    );
    b.close().await;
    drop(client);
    f.close().await;
}

/// Stop one publication without holding up commits or cursor reads.
fn hold_publication() -> (
    tokio::sync::oneshot::Receiver<()>,
    tokio::sync::oneshot::Sender<()>,
) {
    let (entered, seen) = tokio::sync::oneshot::channel();
    let (release, wait) = tokio::sync::oneshot::channel();
    failpoints::pause_once(Held::UNHEARD, async move {
        let _ = entered.send(());
        let _ = wait.await;
    });
    (seen, release)
}

/// Bob removes Alice, who has two devices in the space. While the removal of the first waits, he
/// has not heard yet that the second was taken out and let in again. That is a newer decision than
/// his, so the second stays, and he is told that somebody else changed the space.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_was_let_in_again_after_the_order_to_remove_it_stays() {
    let _serial = FAILPOINTS.lock().await;
    let lost = Lost::new().await;
    let (f, first) = (&lost.f, &lost.first);
    let bob = f.members[1].endpoint();
    let b = api::Api::start(f.dirs[1].path(), f.members[1].clone()).await;
    let has = async |who: &rtk_sdk::Endpoint, device| {
        let info = who.space_info(f.space).await.unwrap();
        info.devices.contains(&device)
    };
    until(async || has(bob, first.device()).await).await;
    let since = bob
        .space_info(f.space)
        .await
        .unwrap()
        .member_classes
        .into_iter()
        .find(|m| m.device == first.device())
        .unwrap()
        .since;
    let (removed, publish) = hold_publication();
    removed_and_let_in_again(&f.members[0], first, f.space).await;
    assert!(has(bob, first.device()).await);
    let order = RemoveRequest {
        space: f.space,
        principal: f.members[0].principal(),
        since: None,
        device: None,
    };
    tokio::time::timeout(WAIT, removed).await.unwrap().unwrap();
    let ordered = async {
        until(async || {
            bob.removal_pending(f.space, vec![first.device()])
                .await
                .unwrap()
        })
        .await;
        publish.send(()).unwrap();
    };
    let answer = b.client.call::<ops::SpaceRemove>(&order, WAIT * 3);
    reported(
        tokio::join!(answer, ordered).0.unwrap(),
        Outcome::CasConflict,
    );
    assert!(!has(bob, f.members[0].device()).await);
    let stale = RemoveRequest {
        device: Some(first.device()),
        since: Some(since.0),
        ..order
    };
    reported(
        b.client
            .call::<ops::SpaceRemove>(&stale, WAIT)
            .await
            .unwrap(),
        Outcome::CasConflict,
    );
    assert!(has(bob, first.device()).await);
    b.close().await;
    lost.close().await;
}

/// `by` takes `whom` out of `space` and lets it in again, once the broker has both.
async fn removed_and_let_in_again(
    by: &EndpointRuntime,
    whom: &EndpointRuntime,
    space: rtk_types::SpaceId,
) {
    let client = by.sequencer().await.unwrap();
    let out = by.endpoint().queue_native_removal(space, whom.device());
    let out = out.await.unwrap();
    let out = by.endpoint().commit_native_change(&client, out);
    out.await.unwrap();
    let_in_again(by, whom, space).await;
}

async fn let_in_again(by: &EndpointRuntime, whom: &EndpointRuntime, space: rtk_types::SpaceId) {
    let client = by.sequencer().await.unwrap();
    let invitation = by.endpoint().invite(space, whom.principal()).await;
    let asked = whom.endpoint().consider_invitation(invitation.unwrap());
    let rtk_sdk::JoinDecision::Offer(offer) = asked.await.unwrap() else {
        panic!("the device's manifest allows the join");
    };
    let pending = by.endpoint().admit(*offer).await.unwrap();
    client.wait_accepted(pending.commit, WAIT).await.unwrap();
}

/// Bob let Carol in again. Alice, who orders her removal, has heard of neither step, and then of the
/// first alone: she is not told that Carol is out while Carol is in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_was_let_in_again_unheard_is_not_said_to_be_out() {
    let _serial = FAILPOINTS.lock().await;
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let_bob_administer(&f).await;
    let [alice, bob, carol] = [0, 1, 2].map(|who| &f.members[who]);
    admit(alice, carol, bob, f.space).await;
    // The broker is told of Bob's right.
    rtkd_core::identity::maintain(alice).await.unwrap();
    until(async || {
        let at = async |who: &EndpointRuntime| {
            let info = who.endpoint().space_info(f.space).await.unwrap();
            info.cursor
        };
        at(bob).await == at(alice).await
    })
    .await;
    let order = RemoveRequest {
        space: f.space,
        principal: carol.principal(),
        since: None,
        device: None,
    };
    let (removed, publish) = hold_publication();
    removed_and_let_in_again(bob, carol, f.space).await;
    tokio::time::timeout(WAIT, removed).await.unwrap().unwrap();
    // Fan-out runs in sequence. Once the daemon has recorded Carol's original admission,
    // publish the removal alone. Only a cursor read can reveal the later admission.
    let (added, release) = hold_publication();
    let ordered = async {
        until(async || {
            alice
                .endpoint()
                .removal_pending(f.space, vec![carol.device()])
                .await
                .unwrap()
        })
        .await;
        publish.send(()).unwrap();
        tokio::time::timeout(WAIT, added).await.unwrap().unwrap();
    };
    let answer = a.client.call::<ops::SpaceRemove>(&order, WAIT * 3);
    reported(
        tokio::join!(answer, ordered).0.unwrap(),
        Outcome::CasConflict,
    );
    release.send(()).unwrap();
    // Now that she has heard of both, the order is about Carol's new membership.
    api::completed(a.call::<ops::SpaceRemove>(&order).await);
    let info = alice.endpoint().space_info(f.space).await.unwrap();
    assert!(!info.members.contains(&order.principal));
    // This time Alice has seen the Remove, but the Add is still on its way.
    until(async || {
        !bob.endpoint()
            .space_info(f.space)
            .await
            .unwrap()
            .members
            .contains(&order.principal)
    })
    .await;
    let (added, release) = hold_publication();
    let_in_again(bob, carol, f.space).await;
    tokio::time::timeout(WAIT, added).await.unwrap().unwrap();
    assert!(
        !alice
            .endpoint()
            .space_info(f.space)
            .await
            .unwrap()
            .members
            .contains(&order.principal)
    );
    let answer = a.client.call::<ops::SpaceRemove>(&order, WAIT * 3).await;
    reported(answer.unwrap(), Outcome::CasConflict);
    release.send(()).unwrap();
    assert!(
        alice
            .endpoint()
            .space_info(f.space)
            .await
            .unwrap()
            .members
            .contains(&order.principal)
    );
    api::completed(a.call::<ops::SpaceRemove>(&order).await);
    reported(a.call::<ops::SpaceRemove>(&order).await, Outcome::NotFound);
    a.close().await;
    f.close().await;
}

/// Alice's other device took her main one out and let it in again. Bob, who orders her removal, has
/// heard of the first step alone: her main device is not among those he takes out, and he is not told
/// that she is out while it is in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_came_back_with_another_device_is_not_said_to_be_out() {
    let _serial = FAILPOINTS.lock().await;
    let lost = Lost::new().await;
    let (f, first) = (&lost.f, &lost.first);
    let main = &f.members[0];
    let bob = f.members[1].endpoint();
    let b = api::Api::start(f.dirs[1].path(), f.members[1].clone()).await;
    let has = async |who: &rtk_sdk::Endpoint, device| {
        let info = who.space_info(f.space).await.unwrap();
        info.devices.contains(&device)
    };
    until(async || has(bob, first.device()).await).await;
    until(async || has(first.endpoint(), main.device()).await).await;
    let order = RemoveRequest {
        space: f.space,
        principal: main.principal(),
        since: None,
        device: None,
    };
    // Bob hears of the two steps one after the other, and tries for five seconds.
    let unheard = Held::until(Held::UNHEARD, 1500);
    removed_and_let_in_again(first, main, f.space).await;
    until(async || !has(bob, main.device()).await).await;
    let answer = b.client.call::<ops::SpaceRemove>(&order, WAIT * 3).await;
    drop(unheard);
    reported(answer.unwrap(), Outcome::CasConflict);
    assert!(has(bob, main.device()).await && !has(bob, first.device()).await);
    api::completed(b.call::<ops::SpaceRemove>(&order).await);
    assert!(!has(bob, main.device()).await);
    b.close().await;
    lost.close().await;
}

/// Bob removes Alice, who has two devices in the space. The broker does not answer about the first:
/// his daemon finishes both original admissions without another order.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_answer_says_which_removals_the_daemon_goes_on_with() {
    let _serial = FAILPOINTS.lock().await;
    let lost = Lost::new().await;
    let f = &lost.f;
    let bob = f.members[1].endpoint();
    let b = api::Api::start(f.dirs[1].path(), f.members[1].clone()).await;
    let hers = [f.members[0].device(), lost.first.device()];
    let inside = async || {
        let info = bob.space_info(f.space).await.unwrap();
        let inside = hers.iter().filter(|device| info.devices.contains(device));
        inside.count()
    };
    until(async || inside().await == 2).await;
    let order = RemoveRequest {
        space: f.space,
        principal: f.members[0].principal(),
        since: None,
        device: None,
    };
    let remove = async || {
        let answer = b.client.call::<ops::SpaceRemove>(&order, WAIT * 3).await;
        answer.unwrap().reply
    };
    let failing = Held::failing();
    let answer = remove().await;
    drop(failing);
    let Reply::Reported {
        outcome: Outcome::OutcomeUnknown { .. },
        reason: Some(reason),
        ..
    } = answer
    else {
        panic!("{answer:?}");
    };
    assert!(reason.contains("original admissions"), "{reason}");
    let maintain = async || {
        let _ = rtkd_core::identity::maintain(&f.members[1]).await;
        inside().await
    };
    until(async || maintain().await == 0).await;
    b.close().await;
    lost.close().await;
}

/// What stands between Alice's device and an answer about the removal it sent.
enum Unanswered {
    /// The broker fails to take it, which is no answer for good.
    Failed,
    /// The connection is lost while the broker is at the first removal.
    Cut,
}
/// Whose decision takes the devices out.
#[derive(Clone, Copy)]
enum By {
    Confirm,
    Revoke,
}

/// A removal the broker gave no final answer to is finished by maintenance, and what Alice writes
/// in those spaces goes out after it.
async fn a_removal_without_an_answer_is_finished(by: By, unanswered: Unanswered) {
    let _serial = FAILPOINTS.lock().await;
    let lost = Lost::new().await;
    let (f, a, alice) = (&lost.f, &lost.a, lost.alice());
    let spaces = [f.space, lost.apart];
    // Alice's device comes back over a road that can be cut.
    let target = f.broker.local_addr().port();
    let road = Road::to(target).await;
    let path = f.dirs[0].path().join("remote-broker.rce");
    let provision: RemoteBrokerProvision =
        rtk_codec::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let endpoint = format!("wss://127.0.0.1:{}/v1/ws", road.port);
    let provision = RemoteBrokerProvision {
        server_rotations: Vec::new(),
        endpoint: endpoint.clone(),
        ..provision
    };
    std::fs::write(&path, rtk_codec::to_vec(&provision).unwrap()).unwrap();
    support::connect(&f.members[0], &endpoint).await;

    let confirm = lost.recovery().await;
    let first = DeviceRequest {
        device: lost.first.device(),
    };
    let decide = async {
        match by {
            By::Confirm => reported(
                a.client
                    .call::<ops::Confirm>(&confirm, WAIT * 3)
                    .await
                    .unwrap(),
                Outcome::DurablyQueued,
            ),
            By::Revoke => reported(
                a.client
                    .call::<ops::DeviceRevoke>(&first, WAIT * 3)
                    .await
                    .unwrap(),
                Outcome::DurablyQueued,
            ),
        }
    };
    match unanswered {
        Unanswered::Failed => {
            let failing = Held::failing();
            decide.await;
            assert!(lost.is_in(lost.apart).await && lost.is_in(f.space).await);
            drop(failing);
        }
        Unanswered::Cut => {
            let pause = failpoints::set_sleep(Held::UNTAKEN, 4000);
            let held = Held(Held::UNTAKEN);
            let cut = async {
                // Every step before the spaces has its answer by then.
                match by {
                    By::Confirm => {
                        until(async || {
                            !alice.identity_state().await.unwrap().recoveries.is_empty()
                        })
                        .await;
                    }
                    By::Revoke => {
                        until(async || !lost.left().await.contains(&first.device)).await;
                    }
                }
                until(async || pause.is_held()).await;
                assert!(
                    road.open.receiver_count() > 1,
                    "the road carries a connection"
                );
                road.open.send_replace(false);
                // Only the listener keeps a receiver after the relays exit.
                until(async || road.open.receiver_count() == 1).await;
                assert!(pause.is_held(), "the connection closed before commit");
                road.open.send_replace(true);
            };
            tokio::join!(decide, cut);
            drop(held);
        }
    }
    // The decision stands, whether or not the spaces have followed it.
    assert!(!lost.left().await.contains(&first.device));
    let mut written = Vec::new();
    for space in spaces {
        let thread = alice.space_info(space).await.unwrap().main_thread;
        let text = "after the loss".to_owned();
        written.push(alice.send_text(space, thread, text).await.unwrap());
    }

    lost.maintain_until_out().await;
    let client = f.members[0].sequencer().await.unwrap();
    for message in written {
        client.wait_accepted(message, WAIT).await.unwrap();
    }
    lost.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recovery_that_the_broker_failed_to_take_is_finished() {
    a_removal_without_an_answer_is_finished(By::Confirm, Unanswered::Failed).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recovery_whose_connection_was_lost_is_finished() {
    a_removal_without_an_answer_is_finished(By::Confirm, Unanswered::Cut).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_that_the_broker_failed_to_take_is_finished() {
    a_removal_without_an_answer_is_finished(By::Revoke, Unanswered::Failed).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_whose_connection_was_lost_is_finished() {
    a_removal_without_an_answer_is_finished(By::Revoke, Unanswered::Cut).await;
}

/// The broker is slow to take a device out of both its spaces. Whoever revoked it has an answer before
/// the command line gives up, and it says that the spaces follow.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_does_not_wait_for_one_space_after_the_other() {
    let _serial = FAILPOINTS.lock().await;
    let lost = Lost::new().await;
    let first = DeviceRequest {
        device: lost.first.device(),
    };
    // Longer than one request waits for its answer.
    let slow = Held::until(Held::UNTAKEN, 25_000);
    let asked = std::time::Instant::now();
    let revoked = lost.a.client.call::<ops::DeviceRevoke>(&first, WAIT * 3);
    reported(revoked.await.unwrap(), Outcome::DurablyQueued);
    let took = asked.elapsed();
    assert!(took < std::time::Duration::from_secs(35), "{took:?}");
    drop(slow);
    assert!(!lost.left().await.contains(&first.device));
    lost.maintain_until_out().await;
    lost.close().await;
}

/// The broker fails while it takes a change that Alice makes. It may still be made, so she is told
/// that nobody knows yet, and her daemon finishes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_without_an_answer_is_said_to_be_unknown_and_is_finished() {
    let _serial = FAILPOINTS.lock().await;
    let f = Fixture::new().await;
    let alice = f.members[0].endpoint();
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    admit(&f.members[0], &f.members[2], &f.members[1], f.space).await;
    let unknown = Outcome::OutcomeUnknown { reason: None };
    let maintain = async || {
        let _ = rtkd_core::identity::maintain(&f.members[0]).await;
        alice.space_info(f.space).await.unwrap()
    };

    let before = alice.space_info(f.space).await.unwrap().policy_generation;
    let update: SpaceUpdateRequest = serde_json::from_value(serde_json::json!({
        "space": f.space, "if_generation": before, "required_capabilities": ["link.l2"],
    }))
    .unwrap();
    let failing = Held::failing();
    reported(a.call::<ops::SpaceUpdate>(&update).await, unknown.clone());
    drop(failing);
    until(async || maintain().await.policy_generation > before).await;

    let carol = RemoveRequest {
        space: f.space,
        principal: f.members[2].principal(),
        since: None,
        device: None,
    };
    let failing = Held::failing();
    reported(a.call::<ops::SpaceRemove>(&carol).await, unknown);
    drop(failing);
    until(async || !maintain().await.members.contains(&carol.principal)).await;
    a.close().await;
    f.close().await;
}

/// Alice changes her space, the broker fails to take it, and nobody has sent it again yet.
async fn cut_off(f: &Fixture, a: &api::Api) -> rtk_types::Generation {
    let info = f.members[0].endpoint().space_info(f.space).await.unwrap();
    let update: SpaceUpdateRequest = serde_json::from_value(serde_json::json!({
        "space": f.space, "if_generation": info.policy_generation,
        "required_capabilities": ["link.l2"],
    }))
    .unwrap();
    let failing = Held::failing();
    let unknown = Outcome::OutcomeUnknown { reason: None };
    reported(a.call::<ops::SpaceUpdate>(&update).await, unknown);
    drop(failing);
    info.policy_generation
}

/// Alice's device cannot read her identity journal, in any round. A change of a space that was cut off
/// is finished all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_is_finished_although_the_identity_journal_stays_unreadable() {
    let _serial = FAILPOINTS.lock().await;
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let before = cut_off(&f, &a).await;
    let store = rusqlite::Connection::open(f.dirs[0].path().join("endpoint.db")).unwrap();
    for event in ["INSERT", "UPDATE"] {
        store
            .execute_batch(&format!(
                "CREATE TRIGGER unread_{event} BEFORE {event} ON sdk_records \
                 WHEN NEW.kind = 'singleton' AND NEW.key = CAST('identity-cursor' AS BLOB) \
                 BEGIN SELECT RAISE(ABORT, 'unreadable'); END;"
            ))
            .unwrap();
    }
    until(async || {
        let round = rtkd_core::identity::maintain(&f.members[0]).await;
        assert!(round.is_err(), "the journal was read");
        let info = f.members[0].endpoint().space_info(f.space).await.unwrap();
        info.policy_generation > before
    })
    .await;
    drop(store);
    a.close().await;
    f.close().await;
}

/// Alice confirms another device of hers while the broker does not answer about one of her spaces.
/// She has an answer long before the command line gives up, and the log names the device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_decision_is_published_and_answered_although_a_space_does_not_answer() {
    let _serial = FAILPOINTS.lock().await;
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let (dir, laptop) = new_device(&f).await;
    let d = api::Api::start(dir.path(), laptop.clone()).await;
    let invite = enroll(EnrollLink::Invite);
    let invitation = api::completed(a.call::<ops::Enroll>(&invite).await).invitation;
    let invitation = invitation.unwrap();
    let offer = enroll(EnrollLink::Offer {
        invitation: invitation.clone(),
    });
    let offer = api::completed(d.call::<ops::Enroll>(&offer).await).offer;
    let approve = enroll(EnrollLink::Approve {
        invitation,
        offer: offer.unwrap(),
    });
    let proposal = proposed(
        a.call::<ops::Enroll>(&approve).await,
        Outcome::CeremonyRequired,
    );
    let alice = f.members[0].endpoint();
    let confirm = ConfirmRequest {
        secret_grants: vec![],
        confirmation: Some(confirmation(&a, alice, &f.devices[0], proposal).await),
        proposal,
    };
    let _ = rtkd_core::identity::maintain(&f.members[0]).await.unwrap();
    cut_off(&f, &a).await;

    // Longer than a round waits for the spaces.
    let slow = Held::until(Held::UNTAKEN, 40_000);
    let asked = std::time::Instant::now();
    let confirmed = a.client.call::<ops::Confirm>(&confirm, WAIT * 3).await;
    let took = asked.elapsed();
    drop(slow);
    reported(confirmed.unwrap(), Outcome::DurablyQueued);
    assert!(took < std::time::Duration::from_secs(28), "{took:?}");
    let left = rtkd_core::identity::maintain(&f.members[0]).await.unwrap();
    assert!(left.is_none(), "the log did not name the device yet");
    d.close().await;
    a.close().await;
    drop(laptop);
    f.close().await;
}

fn listed_as(f: &Fixture, before: rtk_types::Generation, to: &str) -> SpaceUpdateRequest {
    let asked = serde_json::json!({
        "space": f.space, "if_generation": before, "discoverability": to, "goes_public": true,
    });
    serde_json::from_value(asked).unwrap()
}

/// Who may see a space is changed by a message and not by a commit. The broker takes longer to take
/// it than the request waits: the answer is the same, and the change is made when the broker has it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_of_visibility_that_the_broker_takes_late_is_said_to_be_unknown() {
    let _serial = FAILPOINTS.lock().await;
    let f = Fixture::new().await;
    let alice = f.members[0].endpoint();
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let generation = async || alice.space_info(f.space).await.unwrap().policy_generation;
    let before = generation().await;
    let slow = Held::until(Held::UNREAD, 25_000);
    let update = listed_as(&f, before, "unlisted");
    let answer = a.client.call::<ops::SpaceUpdate>(&update, WAIT * 3).await;
    reported(answer.unwrap(), Outcome::OutcomeUnknown { reason: None });
    drop(slow);
    until(async || generation().await > before).await;
    a.close().await;
    f.close().await;
}

/// A change of Alice's that hides the space again, and that the broker fails to take while she waits.
/// It is a commit, since it changes what members need as well.
async fn hidden_late(f: &Fixture, a: &api::Api, needed: &[&str]) {
    let alice = f.members[0].endpoint();
    let before = alice.space_info(f.space).await.unwrap().policy_generation;
    let mut hide = listed_as(f, before, "private");
    hide.required_capabilities = Some(needed.iter().map(|cap| cap.parse().unwrap()).collect());
    interrupted_update(a, &hide).await;
}

async fn interrupted_update(a: &api::Api, hide: &SpaceUpdateRequest) {
    let failing = Held::failing();
    let unknown = Outcome::OutcomeUnknown { reason: None };
    reported(a.call::<ops::SpaceUpdate>(hide).await, unknown);
    drop(failing);
}
/// Whether `who` reads that the broker shows the space as its members decided.
async fn shown_as_decided(f: &Fixture, who: usize, visibility: rtk_types::Discoverability) -> bool {
    let sdk = f.members[who].endpoint();
    let decided = sdk.space_listing(f.space).await.unwrap().visibility;
    decided == visibility && !sdk.published_visibility_differs(f.space).await.unwrap()
}

/// The broker decides by a policy of its own whom it shows a space. When a change is finished later,
/// maintenance gives it that policy too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_that_is_finished_later_reaches_what_the_broker_shows() {
    use rtk_types::Discoverability::{Private, Unlisted};
    let _serial = FAILPOINTS.lock().await;
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let alice = f.members[0].endpoint();
    let before = alice.space_info(f.space).await.unwrap().policy_generation;
    api::completed(
        a.call::<ops::SpaceUpdate>(&listed_as(&f, before, "unlisted"))
            .await,
    );
    assert!(shown_as_decided(&f, 0, Unlisted).await);
    let held = alice.managed_policy(f.space).await.unwrap();
    let mut hide = listed_as(&f, held.generation, "private");
    hide.required_capabilities = Some(vec!["link.l2".parse().unwrap()]);
    let mut policy = held.policy;
    policy.webhooks_allowed = false;
    hide.policy = Some(policy);
    let floor = rtk_types::DurationMs::from_millis(42);
    hide.retention = rtk_types::RetentionClass::new(floor, None);
    interrupted_update(&a, &hide).await;
    until(async || {
        let _ = rtkd_core::identity::maintain(&f.members[0]).await;
        shown_as_decided(&f, 0, Private).await && shown_as_decided(&f, 1, Private).await
    })
    .await;
    let client = f.members[0].sequencer().await.unwrap();
    let current: rtk_broker::retention_policy::Current = client
        .request(&rtk_broker::retention_policy::Read { space: f.space }, WAIT)
        .await
        .unwrap();
    assert_eq!(current.retention.unwrap().floor(), floor);
    assert!(!current.policy.webhooks);
    a.close().await;
    f.close().await;
}

/// The members have Alice's change, and the broker fails to take it for its own policy. She is told
/// both, and her daemon gives it to the broker later.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_that_only_the_broker_does_not_have_is_said_to_be_made() {
    use rtk_types::Discoverability::Unlisted;
    let _serial = FAILPOINTS.lock().await;
    let f = Fixture::new().await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let alice = f.members[0].endpoint();
    let generation = async || alice.space_info(f.space).await.unwrap().policy_generation;
    let before = generation().await;
    let failing = Held::failing_at("journal.before_append");
    let update = listed_as(&f, before, "unlisted");
    let answer = a.call::<ops::SpaceUpdate>(&update).await.reply;
    drop(failing);
    let Reply::Reported {
        outcome: Outcome::OutcomeUnknown { .. },
        reason: Some(reason),
        ..
    } = answer
    else {
        panic!("{answer:?}");
    };
    assert!(reason.contains("members have this change"), "{reason}");
    assert!(generation().await > before);
    until(async || {
        let _ = rtkd_core::identity::maintain(&f.members[0]).await;
        shown_as_decided(&f, 0, Unlisted).await
    })
    .await;
    a.close().await;
    f.close().await;
}

/// Alice loses the publication after the members have decided. Bob's maintenance
/// publishes it. Resuming Alice's original foreground call must confirm that same
/// generation, even though she has no publication receipt of her own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_writer_recognizes_a_publication_finished_by_another_administrator() {
    use rtk_broker::retention_policy::{Current, Read};
    use rtk_types::Discoverability::Unlisted;
    let _serial = FAILPOINTS.lock().await;
    let f = Fixture::with_members(2).await;
    let_bob_administer(&f).await;
    let (alice, bob) = (f.members[0].endpoint(), f.members[1].endpoint());
    let hers = f.members[0].sequencer().await.unwrap();
    let his = f.members[1].sequencer().await.unwrap();
    let read = Read { space: f.space };
    let before: Current = hers.request(&read, WAIT).await.unwrap();
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let base = alice.managed_policy(f.space).await.unwrap().generation;
    let update = listed_as(&f, base, "unlisted");
    let failing = Held::failing_at("journal.before_append");
    let answer = a.call::<ops::SpaceUpdate>(&update).await.reply;
    drop(failing);
    assert!(matches!(
        answer,
        Reply::Reported {
            outcome: Outcome::OutcomeUnknown { .. },
            ..
        }
    ));
    until(async || bob.published_visibility_differs(f.space).await.unwrap()).await;
    let interrupted: Current = hers.request(&read, WAIT).await.unwrap();
    assert_eq!(interrupted.policy.generation, before.policy.generation);

    until(async || {
        bob.publish_finished_changes(&his).await.unwrap();
        shown_as_decided(&f, 1, Unlisted).await
    })
    .await;
    let finished: Current = his.request(&read, WAIT).await.unwrap();
    assert_eq!(
        finished.policy.generation,
        before.policy.generation.next().unwrap()
    );
    assert_eq!(finished.policy.visibility, Unlisted);

    alice.publish_managed_policy(&hers, f.space).await.unwrap();
    assert!(shown_as_decided(&f, 0, Unlisted).await);
    let resumed: Current = hers.request(&read, WAIT).await.unwrap();
    assert_eq!(resumed.policy.generation, finished.policy.generation);
    a.close().await;
    f.close().await;
}

/// Alice hides her space and the broker's own policy is not told of it yet. Her next change is refused,
/// because Bob removed Carol first: the one that stands reaches the broker all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_that_is_refused_does_not_hide_an_earlier_one_from_the_broker() {
    use rtk_types::Discoverability::{Private, Unlisted};
    let _serial = FAILPOINTS.lock().await;
    let f = Fixture::new().await;
    let_bob_administer(&f).await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    admit(&f.members[0], &f.members[2], &f.members[1], f.space).await;
    let (alice, bob) = (f.members[0].endpoint(), f.members[1].endpoint());
    let hers = f.members[0].sequencer().await.unwrap();
    let his = f.members[1].sequencer().await.unwrap();
    let generation = async || alice.space_info(f.space).await.unwrap().policy_generation;
    let shown = listed_as(&f, generation().await, "unlisted");
    api::completed(a.call::<ops::SpaceUpdate>(&shown).await);
    assert!(shown_as_decided(&f, 0, Unlisted).await);
    let before = generation().await;
    hidden_late(&f, &a, &["link.l2"]).await;
    until(async || {
        alice.finish_native_changes(&hers).await.unwrap();
        generation().await > before
    })
    .await;

    until(async || {
        let at = async |who: &rtk_sdk::Endpoint| who.space_info(f.space).await.unwrap().cursor;
        at(bob).await == at(alice).await
    })
    .await;
    let unheard = Held::until(Held::UNHEARD, 1500);
    let out = bob.queue_native_removal(f.space, f.members[2].device());
    bob.commit_native_change(&his, out.await.unwrap())
        .await
        .unwrap();
    let mut next = listed_as(&f, generation().await, "private");
    next.required_capabilities = Some(vec!["locator".parse().unwrap(), "link.l2".parse().unwrap()]);
    reported(a.call::<ops::SpaceUpdate>(&next).await, Outcome::EpochStale);
    drop(unheard);
    until(async || {
        let _ = rtkd_core::identity::maintain(&f.members[0]).await;
        shown_as_decided(&f, 0, Private).await
    })
    .await;
    assert_eq!(alice.publish_finished_changes(&hers).await.unwrap(), 0);
    a.close().await;
    f.close().await;
}

/// Bob decides otherwise before Alice's daemon has told the broker what she had decided: his decision
/// stands. And when he closed the space, the broker refuses her daemon for good, which gives it up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_that_is_finished_later_yields_to_a_newer_one_and_to_a_refusal() {
    use rtk_types::Discoverability::Unlisted;
    let _serial = FAILPOINTS.lock().await;
    let f = Fixture::new().await;
    let_bob_administer(&f).await;
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let b = api::Api::start(f.dirs[1].path(), f.members[1].clone()).await;
    let (alice, bob) = (f.members[0].endpoint(), f.members[1].endpoint());
    let hers = f.members[0].sequencer().await.unwrap();
    let his = f.members[1].sequencer().await.unwrap();
    until(async || bob.align_broker_rights(&his, f.space).await.is_ok()).await;
    let generation = async |who: &rtk_sdk::Endpoint| {
        let info = who.space_info(f.space).await.unwrap();
        info.policy_generation
    };
    // Her change is made, and nothing tells the broker's own policy of it.
    let finished = async |needed: &[&str]| {
        let before = generation(alice).await;
        hidden_late(&f, &a, needed).await;
        until(async || {
            alice.finish_native_changes(&hers).await.unwrap();
            generation(alice).await > before
        })
        .await;
        until(async || generation(bob).await == generation(alice).await).await;
    };
    let show = async || {
        let update = listed_as(&f, generation(bob).await, "unlisted");
        api::completed(b.call::<ops::SpaceUpdate>(&update).await);
        until(async || shown_as_decided(&f, 0, Unlisted).await).await;
    };
    show().await;
    finished(&["link.l2"]).await;
    show().await;
    until(async || alice.publish_finished_changes(&hers).await.unwrap() == 0).await;
    for who in [0, 1] {
        assert!(shown_as_decided(&f, who, Unlisted).await);
    }

    finished(&["link.l2", "locator"]).await;
    let closed = bob.close_space(f.space).await.unwrap();
    his.wait_accepted(closed, WAIT).await.unwrap();
    until(async || alice.publish_finished_changes(&hers).await.unwrap() == 0).await;
    assert!(alice.published_visibility_differs(f.space).await.unwrap());
    a.close().await;
    b.close().await;
    f.close().await;
}

/// Another device of Alice's removed the first lost one before. That is no reason to leave the
/// second in, and the recovery succeeds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_device_that_is_out_already_does_not_stop_the_recovery() {
    let _serial = FAILPOINTS.lock().await;
    let lost = Lost::new().await;
    let (f, alice) = (&lost.f, lost.alice());
    let gone = DeviceRequest {
        device: lost.second,
    };
    api::completed(lost.first_api.call::<ops::DeviceRevoke>(&gone).await);
    let confirm = lost.recovery().await;
    until(async || {
        rtkd_core::identity::maintain(&f.members[0]).await.unwrap();
        !lost.left().await.contains(&gone.device)
    })
    .await;
    let confirmed = lost.a.client.call::<ops::Confirm>(&confirm, WAIT);
    reported(confirmed.await.unwrap(), Outcome::DurablyQueued);
    assert!(lost.left().await.is_empty());
    let state = alice.identity_state().await.unwrap();
    let event = state.recoveries.last().unwrap().event.as_ref().unwrap();
    assert_eq!(event.device, Some(lost.replacement));
    lost.close().await;
}
