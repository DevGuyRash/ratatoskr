//! A commit of this device whose fate it never learned holds up everything else it does in that
//! space. Maintenance sends the same one again, whatever it changed and wherever it was cut off
//! (PRD §7.4, §8.6).

mod common;

use common::{Member, WAIT, confirm_growth, eventually, introduce, join};
use rtk_policy::SpaceTemplate;
use rtk_proto::PrincipalKind;
use rtk_sdk::{BrokerClient, JoinDecision, OutboxId, PendingAdmission, SpaceKind, SpaceState};
use rtk_types::{HasOutcome, Outcome, SpaceId};
use std::time::Duration;

/// Where a commit was cut off.
#[derive(Clone, Copy, Debug, PartialEq)]
enum CutOff {
    /// The program stopped before it sent it.
    Unsent,
    /// The broker held no lease of the space just then, and took nothing.
    Fenced,
    /// The broker took it, and could not say so.
    Unheard,
    /// The broker says nothing, and the call that waited for it ended.
    Silent,
}

struct Trio {
    pki: common::Pki,
    broker: common::SqliteBroker,
    alice: Member,
    a: BrokerClient,
    bob: Member,
    b: BrokerClient,
    carol: Member,
    c: BrokerClient,
    space: SpaceId,
}
impl Trio {
    /// Alice's space with Bob in it, and Carol, whom both know.
    async fn new(seed: u64) -> Self {
        let pki = common::system_pki();
        let broker = pki.sqlite_broker();
        let mut people = Vec::new();
        for index in 0..3 {
            let member = Member::enroll(&pki, seed + index, PrincipalKind::Human).await;
            for (other, _) in &people {
                introduce(other, &member).await;
            }
            let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
            client.connected(WAIT).await.unwrap();
            people.push((member, client));
        }
        let mut people = people.into_iter();
        let mut next = || people.next().unwrap();
        let ((alice, a), (bob, b), (carol, c)) = (next(), next(), next());
        let team = pki.template(SpaceTemplate::Team);
        let made = alice.endpoint.create_space(team, SpaceKind::Group).await;
        let space = made.unwrap();
        join(&pki, &alice, &a, &bob, space).await;
        Self {
            pki,
            broker,
            alice,
            a,
            bob,
            b,
            carol,
            c,
            space,
        }
    }
    /// Wait until nobody sends anything by itself any more.
    async fn quiet(&self) {
        let mut before = self.broker.send_attempts();
        loop {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let now = self.broker.send_attempts();
            if now == before {
                return;
            }
            before = now;
        }
    }
    /// Alice's `commit` is cut off, and her daemon's next round finishes it. Until then she can
    /// change nothing else, and what she writes waits.
    async fn finished_after(&self, cut_off: CutOff, commit: OutboxId) {
        let alice = &self.alice.endpoint;
        self.a.flush();
        self.quiet().await;
        let tried = self.broker.send_attempts();
        match cut_off {
            CutOff::Unsent => {}
            CutOff::Fenced => {
                self.broker.fence_next(1);
                let refused = alice.commit_native_change(&self.a, commit).await;
                assert_eq!(refused.unwrap_err().outcome(), Outcome::Fenced);
            }
            CutOff::Unheard => {
                self.broker.unknown_next_acceptance();
                let unheard = alice.commit_native_change(&self.a, commit).await;
                let unknown = Outcome::OutcomeUnknown { reason: None };
                assert_eq!(unheard.unwrap_err().outcome(), unknown);
            }
            CutOff::Silent => {
                self.broker.overload_sends(1, true);
                let waiting = alice.commit_native_change(&self.a, commit);
                let meanwhile = async {
                    while self.broker.send_attempts() == tried {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    // A round of maintenance leaves it to the call that waits for it.
                    alice.finish_native_changes(&self.a).await.unwrap();
                    assert_eq!(self.broker.send_attempts(), tried + 1);
                };
                tokio::select! {
                    answered = waiting => panic!("the broker was silent: {answered:?}"),
                    () = meanwhile => {}
                }
            }
        }
        let busy = alice.remove_device(self.space, self.bob.device).await;
        assert_eq!(busy.unwrap_err().outcome(), Outcome::CasConflict);

        alice.finish_native_changes(&self.a).await.unwrap();
        let took = self.a.wait_accepted(commit, WAIT).await.unwrap();
        let log = self.broker.log(self.space).await;
        assert!(log.iter().any(|item| item.annotation.statement.seq == took));
        confirm_growth(&self.alice, self.space).await;
        let thread = alice.space_info(self.space).await.unwrap().main_thread;
        let text = alice.send_text(self.space, thread, "goes on".into()).await;
        self.a.wait_accepted(text.unwrap(), WAIT).await.unwrap();
        self.agree().await;
    }
    /// Alice and Bob are in the same state: the commit was made once.
    async fn agree(&self) {
        let of = async |member: &Member| {
            let info = member.endpoint.space_info(self.space).await.unwrap();
            assert_eq!(info.state, SpaceState::Active);
            (info.epoch, info.cursor, info.devices)
        };
        eventually(&self.bob.endpoint, async || {
            of(&self.alice).await == of(&self.bob).await
        })
        .await;
    }
    async fn is_in(&self, member: &Member) -> bool {
        let info = self.alice.endpoint.space_info(self.space).await.unwrap();
        info.devices.contains(&member.device)
    }
    /// Alice's admission of Carol, ready to be sent.
    async fn admission(&self) -> PendingAdmission {
        let (alice, carol) = (&self.alice.endpoint, &self.carol.endpoint);
        let asked = alice.invite(self.space, self.carol.principal).await;
        let offer = match carol.consider_invitation(asked.unwrap()).await.unwrap() {
            JoinDecision::Offer(offer) => *offer,
            JoinDecision::Held { .. } => common::accept_from_airlock(&self.carol, self.space).await,
            JoinDecision::Declined => panic!("Carol's manifest allows the join"),
        };
        alice
            .prepare_introductions(&self.a, None, self.space, self.carol.principal)
            .await
            .unwrap();
        self.quiet().await;
        let pending = alice.admit(offer).await.unwrap();
        alice.bind_native_admission(pending).await.unwrap();
        pending
    }
    async fn close(self) {
        for client in [self.a, self.b, self.c] {
            client.close().await;
        }
        drop(self.pki);
    }
}

/// An admission, a change of policy and a removal are each cut off at the same place.
async fn every_kind_of_change_is_finished(seed: u64, cut_off: CutOff) {
    let t = Trio::new(seed).await;
    let (alice, carol) = (&t.alice.endpoint, &t.carol);
    // Whoever admitted Carol still holds her Welcome.
    let pending = t.admission().await;
    t.finished_after(cut_off, pending.commit).await;
    assert!(t.is_in(carol).await);
    let welcome = alice.welcome(pending).await.unwrap();
    carol.endpoint.accept_welcome(welcome).await.unwrap();

    let mut group = alice.managed_group_policy(t.space).await.unwrap();
    // A caller replacing its own requirements need not repeat the implicit controls.
    let controls: rtk_types::CapabilityId = "space.controls/1".parse().unwrap();
    assert!(group.required.remove(&controls));
    group.required.insert("link.l2".parse().unwrap());
    let change = rtk_sdk::space_management::PolicyChange {
        group: Some(group.clone()),
        ..Default::default()
    };
    let base = alice.space_info(t.space).await.unwrap().policy_generation;
    let (change, _) = alice
        .change_space_policy(t.space, base, change)
        .await
        .unwrap();
    t.finished_after(cut_off, change).await;
    let now = alice.managed_group_policy(t.space).await.unwrap();
    group.required.insert(controls);
    assert_eq!(now.required, group.required);

    t.quiet().await;
    let removal = alice.queue_native_removal(t.space, carol.device).await;
    t.finished_after(cut_off, removal.unwrap()).await;
    assert!(!t.is_in(carol).await);
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_commit_that_was_never_sent_is_finished() {
    every_kind_of_change_is_finished(11_100, CutOff::Unsent).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_commit_that_found_no_sequencer_is_finished() {
    every_kind_of_change_is_finished(11_110, CutOff::Fenced).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_commit_whose_acceptance_was_not_heard_is_finished() {
    every_kind_of_change_is_finished(11_120, CutOff::Unheard).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_commit_that_nobody_waits_for_any_more_is_finished() {
    every_kind_of_change_is_finished(11_130, CutOff::Silent).await;
}

/// A removal that has to be repeated is meant for the membership it was decided about. Carol is out
/// by another one meanwhile, and then somebody lets her in again: she is not removed for the first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_repeated_removal_is_not_of_a_later_admission() {
    let t = Trio::new(11_150).await;
    let (alice, device) = (&t.alice.endpoint, t.carol.device);
    let admit = async || {
        let pending = t.admission().await;
        let admitted = alice.commit_native_change(&t.a, pending.commit).await;
        admitted.unwrap()
    };
    let first = Some(admit().await);
    assert_eq!(alice.admitted_at(t.space, device).await.unwrap(), first);
    let removal = async || alice.queue_removal_of(t.space, device, first).await;
    let queued = removal().await.unwrap().unwrap();
    // Asked again, it is the same one.
    assert_eq!(removal().await.unwrap(), Some(queued));
    alice.commit_native_change(&t.a, queued).await.unwrap();
    assert_eq!(removal().await.unwrap(), None);
    assert_ne!(Some(admit().await), first);
    let refused = removal().await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::CasConflict);
    assert!(t.is_in(&t.carol).await);
    t.close().await;
}

/// Carol was let in by a commit that was cut off, and her Welcome went nowhere. She is taken out
/// and asked anew, and joins.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_whose_welcome_was_lost_can_be_asked_anew() {
    let t = Trio::new(11_140).await;
    let alice = &t.alice.endpoint;
    let lost = t.admission().await;
    t.finished_after(CutOff::Unheard, lost.commit).await;
    let removal = alice.queue_native_removal(t.space, t.carol.device).await;
    let removed = alice.commit_native_change(&t.a, removal.unwrap()).await;
    removed.unwrap();
    let pending = t.admission().await;
    let admitted = alice.commit_native_change(&t.a, pending.commit).await;
    admitted.unwrap();
    let welcome = alice.welcome(pending).await.unwrap();
    t.carol.endpoint.accept_welcome(welcome).await.unwrap();
    eventually(&t.carol.endpoint, async || {
        t.carol.endpoint.create_space_locator(t.space).await.is_ok()
    })
    .await;
    t.agree().await;
    t.close().await;
}
