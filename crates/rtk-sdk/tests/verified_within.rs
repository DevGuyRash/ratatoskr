//! `verified-within T` (PRD §7.7, SEC-7.7-VERIFY-STATES): a space can require that content leaves a
//! member only within `T` of a comparison with another member that agreed, and a host-confidential
//! space requires it by default. What waits is queued, says `verification-stale` and leaves by
//! itself once a comparison agrees; what maintains the space, and the comparison, still leave.

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;

use common::{Member, Pki, WAIT, eventually, introduce, join};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_kt::VerificationState;
use rtk_policy::{Right, SpaceTemplate};
use rtk_proto::PrincipalKind;
use rtk_sdk::space_management::PolicyChange;
use rtk_sdk::{
    BrokerClient, OutboxId, OutboxStatus, RoleMutation, RoleWrite, SpaceKind, StateConfirmation,
    VerifiedWithin,
};
use rtk_types::{DurationMs, Generation, HasOutcome, Kind, Outcome, SpaceId, Timestamp};

const HOUR: DurationMs = DurationMs::from_hours(1);
const BRIEF: std::time::Duration = std::time::Duration::from_secs(2);

struct Team {
    pki: Pki,
    clock: Arc<ManualClock>,
    broker: common::SqliteBroker,
    alice: Member,
    bob: Member,
    a: BrokerClient,
    b: Option<BrokerClient>,
    space: SpaceId,
    feed: u64,
}

impl Team {
    /// Alice and Bob in a team space, whose template aims at `host-confidential`. With `witnessed`
    /// both have seen a KT head that independent witnesses signed.
    async fn new(seed: u64, witnessed: bool) -> Self {
        // In the past throughout: OpenMLS compares a leaf's lifetime with the host's clock too.
        let start = Timestamp::from_millis(SystemClock.now().as_millis() - 12 * 3_600_000);
        let clock = Arc::new(ManualClock::new(start));
        let pki = Pki::new(clock.clone());
        let broker = pki.sqlite_broker();
        let alice = Member::enroll(&pki, seed, PrincipalKind::Human).await;
        let bob = Member::enroll(&pki, seed + 1, PrincipalKind::Human).await;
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
        let mut team = Self {
            pki,
            clock,
            broker,
            alice,
            bob,
            a,
            b: Some(b),
            space,
            feed: 1,
        };
        if witnessed {
            team.witness(true, true).await;
        }
        assert_eq!(
            team.alice.endpoint.verified_within(space).await.unwrap(),
            (None, false),
            "alone, there is nobody to compare with"
        );
        join(&team.pki, &team.alice, &team.a, &team.bob, space).await;
        team
    }

    /// The witnesses sign the KT log as it is now, and the named members read that.
    async fn witness(&mut self, alice: bool, bob: bool) {
        let proof = self
            .pki
            .kt(self.alice.facts.chain[0].certificate.statement.clone());
        self.feed += 1;
        for member in [alice.then_some(&self.alice), bob.then_some(&self.bob)]
            .into_iter()
            .flatten()
        {
            member
                .endpoint
                .apply_feeds(self.pki.feeds_without_kt(self.feed))
                .await
                .unwrap();
            read_kt(&self.pki, member, &proof.checkpoint).await;
        }
    }

    async fn say(&self, member: &Member, text: &str) -> OutboxId {
        let thread = self.info(member).await.main_thread;
        member
            .endpoint
            .send_text(self.space, thread, text.into())
            .await
            .unwrap()
    }
    async fn info(&self, member: &Member) -> rtk_sdk::SpaceInfo {
        member.endpoint.space_info(self.space).await.unwrap()
    }
    async fn verified(&self, member: &Member) {
        eventually(&member.endpoint, || async {
            matches!(
                self.info(member).await.verification,
                VerificationState::Verified { .. }
            )
        })
        .await;
    }
    /// `id` waits at Alice for a comparison, and says so to whoever asks or waits for it.
    async fn held(&self, id: OutboxId) {
        assert_eq!(
            self.alice.endpoint.outbox_status(id).await.unwrap(),
            OutboxStatus::Held(Outcome::VerificationStale)
        );
        assert_eq!(
            self.a.wait_accepted(id, BRIEF).await.unwrap_err().outcome(),
            Outcome::VerificationStale
        );
    }
    async fn texts(&self, from: &Member) -> usize {
        self.broker
            .log(self.space)
            .await
            .iter()
            .filter(|item| {
                item.header.statement.sender_device == from.device
                    && item.header.statement.kind == Kind::Text
            })
            .count()
    }
    async fn away(&mut self) {
        self.b.take().unwrap().close().await;
    }
    async fn back(&mut self) {
        let b = BrokerClient::start(self.bob.endpoint.clone(), self.broker.connector());
        b.connected(WAIT).await.unwrap();
        self.b = Some(b);
    }
    /// A batch offers only the first eligible entry per space (outbox::first_open).
    /// After Bob disconnects, read his last comparisons and wait for a checkpoint
    /// queued behind Alice's replies. The broker head alone misses an unsent reply.
    async fn alice_holds(&mut self) {
        self.a.read_through(self.space, WAIT).await.unwrap();
        let checkpoint = self
            .alice
            .endpoint
            .send_checkpoint(self.space)
            .await
            .unwrap();
        self.a.wait_accepted(checkpoint, WAIT).await.unwrap();
        self.a.read_through(self.space, WAIT).await.unwrap();
        let holding =
            BrokerClient::start_bootstrap(self.alice.endpoint.clone(), self.broker.connector());
        std::mem::replace(&mut self.a, holding).close().await;
    }
    async fn require(&self, within: VerifiedWithin) -> OutboxId {
        self.alice
            .endpoint
            .change_space_policy(
                self.space,
                self.info(&self.alice).await.policy_generation,
                PolicyChange {
                    verified_within: Some(within),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .0
    }
    async fn close(self) {
        self.a.close().await;
        if let Some(b) = self.b {
            b.close().await;
        }
    }
}

/// `member`'s monitor reads the witnessed `note` and its proof from the head it knew.
async fn read_kt(pki: &Pki, member: &Member, note: &rtk_kt::CheckpointNote) {
    let known = member.endpoint.monitoring_inputs().await.unwrap().2;
    let proof = known.map_or_else(Vec::new, |known| pki.kt_consistency(known.head()));
    member
        .endpoint
        .apply_kt_checkpoint(note.clone(), proof)
        .await
        .unwrap();
}

/// A host-confidential space requires it without being told. Its members compare by themselves;
/// when the only other one is away for longer than the time allows, content waits and says why,
/// while the space can still be administered. The next comparison releases it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_confidential_space_holds_content_until_a_fresh_comparison() {
    let mut t = Team::new(10_101, true).await;
    for member in [&t.alice, &t.bob] {
        t.verified(member).await;
        let info = t.info(member).await;
        assert_eq!(
            (info.verified_within, info.content_held),
            (Some(HOUR), false)
        );
    }
    let before = t.say(&t.alice, "before").await;
    t.a.wait_accepted(before, WAIT).await.unwrap();

    t.away().await;
    t.clock.advance(DurationMs::from_mins(61));
    t.witness(true, true).await;
    let info = t.info(&t.alice).await;
    assert!(matches!(
        info.verification,
        VerificationState::Stale {
            last_verified: Some(_)
        }
    ));
    assert!(info.content_held);
    let waiting = t.say(&t.alice, "waiting").await;
    t.held(waiting).await;
    assert_eq!(t.texts(&t.alice).await, 1, "nothing of it was sent");
    // Who may do what is still Alice's to change.
    let role = t
        .alice
        .endpoint
        .write_role(
            t.space,
            RoleWrite {
                role: "on-call".into(),
                expected: Generation(0),
                rights: BTreeSet::from([Right::new("wake:urgent").unwrap()]),
                constraints: BTreeSet::new(),
                holders: BTreeSet::from([t.bob.principal]),
                parents: Vec::new(),
                expires: None,
                reason: "nights".into(),
                stop: BTreeSet::new(),
            },
            RoleMutation::Create,
        )
        .await
        .unwrap();
    t.a.wait_accepted(role, WAIT).await.unwrap();

    t.back().await;
    let seq = t.a.wait_accepted(waiting, WAIT).await.unwrap();
    t.verified(&t.alice).await;
    eventually(&t.bob.endpoint, || async {
        t.info(&t.bob).await.cursor >= seq
    })
    .await;
    assert_eq!(t.texts(&t.alice).await, 2);
    t.close().await;
}

/// Once a courier has the signed bytes, a later verification expiry
/// cannot give maintenance the same position on the sender chain.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_courier_can_deliver_the_original_link_after_verification_expires() {
    let mut t = Team::new(10_106, true).await;
    t.verified(&t.alice).await;
    t.verified(&t.bob).await;
    t.away().await;
    t.alice_holds().await;

    let sealed = t.say(&t.alice, "sealed in time").await;
    let (_, original) = t
        .alice
        .endpoint
        .outbox_batch(16)
        .await
        .unwrap()
        .into_iter()
        .find(|(id, _)| *id == sealed)
        .unwrap();
    t.clock.advance(DurationMs::from_mins(61));
    t.witness(true, true).await;
    let change = t.require(VerifiedWithin::Within(HOUR)).await;
    let batch = t.alice.endpoint.outbox_batch(16).await.unwrap();
    assert!(
        batch
            .iter()
            .any(|(id, send)| *id == sealed && send.header == original.header)
    );
    assert!(!batch.iter().any(|(id, _)| *id == change));
    let accepted = t
        .broker
        .sequence_raw(t.alice.device, original)
        .await
        .open::<rtk_proto::SendAccepted>()
        .unwrap();
    let sending = BrokerClient::start(t.alice.endpoint.clone(), t.broker.connector());
    std::mem::replace(&mut t.a, sending).close().await;
    t.a.connected(WAIT).await.unwrap();
    let seq = t.a.wait_accepted(change, WAIT).await.unwrap();
    assert!(seq > accepted.annotation.statement.seq);
    assert_eq!(
        t.a.wait_accepted(sealed, WAIT).await.unwrap(),
        accepted.annotation.statement.seq
    );
    assert_eq!(t.texts(&t.alice).await, 1);
    t.back().await;
    eventually(&t.bob.endpoint, || async {
        t.info(&t.bob).await.cursor >= seq
    })
    .await;
    assert_eq!(t.info(&t.bob).await.state, rtk_sdk::SpaceState::Active);
    t.close().await;
}

/// A host that keeps a member from the witnesses gains nothing: the space does not stop requiring
/// verification because the member can no longer see that its KT head is witnessed, and a member
/// whose KT head is stale verifies nothing, however well connected it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn losing_the_witnesses_does_not_lift_the_requirement() {
    let mut t = Team::new(10_111, true).await;
    t.verified(&t.alice).await;
    t.verified(&t.bob).await;
    for member in [&t.alice, &t.bob] {
        member.endpoint.monitoring_unavailable().await.unwrap();
    }
    for member in [&t.alice, &t.bob] {
        let info = t.info(member).await;
        assert!(matches!(
            info.verification,
            VerificationState::Stale {
                last_verified: Some(_)
            }
        ));
        assert!(!info.content_held);
    }
    let early = t.say(&t.alice, "still within the window").await;
    t.a.wait_accepted(early, WAIT).await.unwrap();
    t.clock.advance(DurationMs::from_mins(61));
    let waiting = t.say(&t.alice, "in the dark").await;
    t.held(waiting).await;
    assert_eq!(t.info(&t.alice).await.verified_within, Some(HOUR));
    // The witnesses are back in reach.
    t.witness(true, true).await;
    t.clock.advance(DurationMs::from_mins(5));
    t.alice.endpoint.exchange_comparisons().await.unwrap();
    t.a.wait_accepted(waiting, WAIT).await.unwrap();
    t.close().await;
}

/// Without independent witnesses no space is host-confidential (§7.6) and no default applies. A
/// space can still demand verification, and an administrator can withdraw the demand while it
/// holds content.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_space_sets_its_own_requirement_and_can_withdraw_it() {
    let mut t = Team::new(10_121, false).await;
    assert_eq!(t.info(&t.alice).await.verified_within, None);
    assert_eq!(
        t.alice
            .endpoint
            .change_space_policy(
                t.space,
                t.info(&t.alice).await.policy_generation,
                PolicyChange {
                    verified_within: Some(VerifiedWithin::Within(DurationMs::from_secs(5))),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::Malformed,
        "shorter than a comparison takes"
    );
    t.away().await;
    let ten = DurationMs::from_mins(10);
    let id = t.require(VerifiedWithin::Within(ten)).await;
    t.a.wait_accepted(id, WAIT).await.unwrap();
    assert_eq!(t.info(&t.alice).await.verified_within, Some(ten));
    let waiting = t.say(&t.alice, "for bob").await;
    t.held(waiting).await;
    let id = t.require(VerifiedWithin::Off).await;
    t.a.wait_accepted(id, WAIT).await.unwrap();
    t.a.wait_accepted(waiting, WAIT).await.unwrap();
    assert_eq!(t.info(&t.alice).await.verified_within, None);
    t.close().await;
}

/// A newcomer whose state only its committer vouches for stays `unchecked` in what is shown and
/// takes part as any member: the comparison the space requires is about epoch, chains and KT, and
/// the committer can agree on those.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unconfirmed_newcomer_sends_once_it_compared_with_its_committer() {
    let mut t = Team::new(10_131, true).await;
    t.verified(&t.alice).await;
    let carol = Member::enroll(&t.pki, 10_133, PrincipalKind::Human).await;
    introduce(&t.alice, &carol).await;
    introduce(&t.bob, &carol).await;
    let c = BrokerClient::start(carol.endpoint.clone(), t.broker.connector());
    c.connected(WAIT).await.unwrap();
    t.away().await;
    // The three read the log at the same head.
    t.witness(true, false).await;
    let head = t
        .alice
        .endpoint
        .monitoring_inputs()
        .await
        .unwrap()
        .2
        .unwrap();
    read_kt(&t.pki, &carol, &head).await;
    join(&t.pki, &t.alice, &t.a, &carol, t.space).await;
    let said = t.say(&carol, "hello").await;
    c.wait_accepted(said, WAIT).await.unwrap();
    let info = t.info(&carol).await;
    assert!(matches!(
        info.confirmation,
        StateConfirmation::Unchecked { .. }
    ));
    assert_eq!(info.verification, VerificationState::Unchecked);
    let compared = |device| {
        info.member_classes
            .iter()
            .find(|row| row.device == device)
            .unwrap()
            .comparison
            .as_ref()
    };
    assert!(matches!(
        compared(t.alice.device),
        Some(VerificationState::Verified { .. })
    ));
    assert_eq!(compared(t.bob.device), Some(&VerificationState::Unchecked));
    assert_eq!(compared(carol.device), None);
    assert_eq!(
        (info.verified_within, info.content_held),
        (Some(HOUR), false)
    );
    c.close().await;
    t.close().await;
}

/// A view is compared at the position and the epoch it was made at, so traffic and commits that
/// overtake it do not spoil it; one from this device itself says nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_view_overtaken_by_messages_and_a_commit_still_verifies() {
    let t = Team::new(10_141, true).await;
    t.verified(&t.alice).await;
    t.verified(&t.bob).await;
    let first = t.info(&t.alice).await.verification;
    t.clock.advance(DurationMs::from_mins(3));
    let view = t.bob.endpoint.comparison(t.space).await.unwrap();
    for n in 0..5 {
        let id = t.say(&t.alice, &format!("{n}")).await;
        t.a.wait_accepted(id, WAIT).await.unwrap();
    }
    let own = t.alice.endpoint.comparison(t.space).await.unwrap();
    assert_eq!(
        t.alice.endpoint.compare_peer(own).await.unwrap(),
        first,
        "no agreement with oneself"
    );
    let carol = Member::enroll(&t.pki, 10_143, PrincipalKind::Human).await;
    introduce(&t.alice, &carol).await;
    introduce(&t.bob, &carol).await;
    let c = BrokerClient::start(carol.endpoint.clone(), t.broker.connector());
    c.connected(WAIT).await.unwrap();
    join(&t.pki, &t.alice, &t.a, &carol, t.space).await;
    let now = t.pki.now();
    assert_eq!(
        t.alice.endpoint.compare_peer(view.clone()).await.unwrap(),
        VerificationState::Verified { at: now }
    );
    // The same view with another epoch authenticator is a conflict, not a stale one.
    let mut forged = view;
    forged.checkpoint.statement.epoch_authenticator[0] ^= 1;
    use rtk_crypto::KeyStore;
    let key = t
        .bob
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    forged.checkpoint = rtk_proto::Signed::sign(forged.checkpoint.statement, &key).unwrap();
    assert!(matches!(
        t.alice.endpoint.compare_peer(forged).await.unwrap(),
        VerificationState::Contradicted { .. }
    ));
    c.close().await;
    t.close().await;
}

/// A comparison that comes back from a backup agreed once, and only the backup says when. It
/// verifies nothing now: the space stays stale, and what waits for a comparison goes on waiting.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_comparison_restored_from_a_backup_verifies_nothing() {
    let mut t = Team::new(10_201, true).await;
    t.verified(&t.alice).await;
    let recovery = rtk_crypto::X25519Secret::generate(&mut rtk_crypto::SeededRng::from_u64(10_203));
    let plan = rtk_sdk::BackupPlan {
        space: t.space,
        history: Vec::new(),
        recovery: Some(recovery.public_key()),
        expires: t.pki.now().saturating_add(DurationMs::from_days(2)),
    };
    let alice = t.alice.endpoint.clone();
    let backup = alice.create_backup(plan, None).await.unwrap().envelope;
    t.away().await;
    t.clock.advance(DurationMs::from_mins(61));
    t.witness(true, true).await;
    let opened = alice.open_backup(backup, recovery).await.unwrap();
    assert!(!opened.metadata.verification.is_empty());
    let before = t.info(&t.alice).await.verification;
    alice.restore_backup(opened).await.unwrap();

    let info = t.info(&t.alice).await;
    assert!(matches!(info.verification, VerificationState::Stale { .. }));
    assert_eq!(info.verification, before);
    assert!(info.content_held);
    let waiting = t.say(&t.alice, "waiting").await;
    t.held(waiting).await;
    t.close().await;
}

/// §7.7 and §9.1. Even a fresh space accepts an explicit comparison request.
/// A direct channel shared by the same two devices also carries their views.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn on_demand_comparison_also_travels_over_the_direct_channel() {
    let t = Team::new(10_221, true).await;
    t.verified(&t.alice).await;
    t.verified(&t.bob).await;
    let direct = common::direct_space(&t.pki, &t.alice, &t.a, &t.bob).await;
    t.a.read_through(direct, WAIT).await.unwrap();
    let before = t.alice.endpoint.space_info(direct).await.unwrap().cursor;
    t.clock.advance(DurationMs::from_mins(3));
    let now = t.clock.now();
    let id = t.alice.endpoint.send_checkpoint(t.space).await.unwrap();
    t.a.wait_accepted(id, WAIT).await.unwrap();
    eventually(&t.alice.endpoint, || async {
        t.info(&t.alice).await.verification == (VerificationState::Verified { at: now })
            && t.bob.endpoint.space_info(direct).await.unwrap().cursor > before
    })
    .await;
    t.close().await;
}

/// §9.1. A recent comparison is not the exchange required for a named operation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_named_send_requires_a_new_peer_response_even_while_verified() {
    let mut t = Team::new(10_231, true).await;
    t.verified(&t.alice).await;
    t.verified(&t.bob).await;
    let info = t.info(&t.alice).await;
    let mut policy = serde_json::to_value(&info.template_policy).unwrap();
    policy["checkpoint_before"] = serde_json::json!(["text"]);
    let (change, _) = t
        .alice
        .endpoint
        .change_space_policy(
            t.space,
            info.policy_generation,
            PolicyChange {
                policy: Some(serde_json::from_value(policy).unwrap()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    t.a.wait_accepted(change, WAIT).await.unwrap();
    t.away().await;
    t.clock.advance(DurationMs::from_mins(3));
    t.verified(&t.alice).await;
    let waiting = t.say(&t.alice, "after another comparison").await;
    t.held(waiting).await;
    assert_eq!(t.texts(&t.alice).await, 0);
    t.back().await;
    t.a.wait_accepted(waiting, WAIT).await.unwrap();
    assert_eq!(t.texts(&t.alice).await, 1);
    t.close().await;
}

/// §7.6. A candidate's still-timely proof is no substitute for the
/// committer's contact with the witnesses.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn isolation_stops_admission_before_the_send_window_expires() {
    let mut t = Team::new(10_241, true).await;
    t.verified(&t.alice).await;
    let carol = Member::enroll(&t.pki, 10_243, PrincipalKind::Human).await;
    introduce(&t.alice, &carol).await;
    introduce(&t.bob, &carol).await;
    let invite = t
        .alice
        .endpoint
        .invite(t.space, carol.principal)
        .await
        .unwrap();
    let offer = match carol.endpoint.consider_invitation(invite).await.unwrap() {
        rtk_sdk::JoinDecision::Offer(offer) => *offer,
        rtk_sdk::JoinDecision::Held { .. } => common::accept_from_airlock(&carol, t.space).await,
        rtk_sdk::JoinDecision::Declined => panic!("the invited member agrees"),
    };
    t.alice
        .endpoint
        .prepare_introductions(&t.a, None, t.space, carol.principal)
        .await
        .unwrap();
    t.alice.endpoint.monitoring_unavailable().await.unwrap();
    assert_eq!(
        t.alice
            .endpoint
            .admit(offer.clone())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    t.witness(true, true).await;
    let admitted = t.alice.endpoint.admit(offer).await.unwrap();
    t.a.wait_accepted(admitted.commit, WAIT).await.unwrap();
    t.close().await;
}
