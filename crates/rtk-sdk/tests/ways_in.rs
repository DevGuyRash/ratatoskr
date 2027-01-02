//! Who may still get into a space after the permission for it ended (PRD §4.3, §12.3, §13.2, §13.8,
//! §13.9). Carol's client is not ours: it keeps what it was sent, answers late, answers one
//! exchange with what it got in another, and puts answers together from several.

mod common;
#[path = "common/world.rs"]
mod world;

use common::{Member, WAIT, eventually};
use rtk_env::Clock;
use rtk_policy::{Right, SpaceTemplate};
use rtk_proto::{CeremonyDecision, JoinMode, PrincipalKind, Signed};
use rtk_sdk::space_management::PolicyChange;
use rtk_sdk::{
    AuthorityRules, BrokerClient, Endpoint, Invitation, JoinDecision, JoinHandoff, JoinOffer,
    JoinStatus, OutboxStatus, SdkError, SpaceState, Welcome,
};
use rtk_types::{
    ConfidentialityLabel, HasOutcome, Outcome, PrincipalId, ProposalId, RequestId, SpaceId,
};
use world::*;

/// Alice's community, and Carol, who asks to come in through the broker.
struct Asking {
    world: World,
    space: SpaceId,
    carol: Member,
    client: BrokerClient,
}
impl Asking {
    async fn new(seed: u64) -> Self {
        Self::at(world().await, seed).await
    }
    async fn at(world: World, seed: u64) -> Self {
        let space = bare_space_of(&world, SpaceTemplate::Community).await;
        let alice = &world.alice.endpoint;
        eventually(alice, || async {
            let upkeep = alice.maintain_admission_keys(&world.client).await;
            upkeep.is_ok() && alice.admission_public_key(space).await.is_ok()
        })
        .await;
        let carol = Member::enroll(&world.pki, seed, PrincipalKind::Human).await;
        let client = session(&world, &carol).await;
        common::introduce(&world.alice, &carol).await;
        Self {
            world,
            space,
            carol,
            client,
        }
    }
    fn alice(&self) -> &Endpoint {
        &self.world.alice.endpoint
    }
    async fn drive(&self) {
        let driven = self.alice().drive_pending_joins(&self.world.client).await;
        driven.unwrap();
        self.world.client.flush();
    }
    async fn exchange(
        &self,
        request: RequestId,
        sealed: Vec<u8>,
        answer: Option<JoinHandoff>,
    ) -> Option<Vec<u8>> {
        let answer = answer.map(|answer| rtk_codec::to_vec(&answer).unwrap());
        let to = answer.is_some().then_some(self.world.alice.principal);
        let sent = self
            .client
            .join_request(self.space, request, sealed, answer, to, WAIT);
        sent.await.unwrap()
    }
    /// Carol asks, Alice approves, and Carol holds the invitation without answering.
    async fn approved(&self, number: u8) -> (RequestId, Signed<Invitation>) {
        let request = self.asked(number).await;
        self.alice()
            .queue_join_decision(request, true)
            .await
            .unwrap();
        (request, self.invited(request).await)
    }
    async fn asked(&self, number: u8) -> RequestId {
        let request = RequestId::from_bytes([number; 16]);
        let key = self.alice().admission_public_key(self.space).await.unwrap();
        let sealed = self
            .carol
            .endpoint
            .prepare_join_request_with_key(self.space, request, key, "please".into())
            .await
            .unwrap();
        self.exchange(request, sealed, None).await;
        eventually(self.alice(), || async {
            let waiting = self.alice().join_requests(self.space).await.unwrap();
            waiting.iter().any(|waiting| waiting.request == request)
        })
        .await;
        request
    }
    /// Alice approves and is told to compare codes with Carol first, who reads the same one.
    async fn to_compare(&self, request: RequestId) -> (ProposalId, String) {
        let refused = self.alice().queue_join_decision(request, true).await;
        let Err(SdkError::CeremonyRequired(proposal)) = refused else {
            panic!("codes have to be compared: {refused:?}");
        };
        let asked = self.alice().join_request(request).await.unwrap();
        assert_eq!((asked.proposal, asked.approved), (Some(proposal), false));
        let code = asked.code.expect("a code to compare");
        let own = self.carol.endpoint.join_request(request).await.unwrap();
        assert_eq!(own.code.as_ref(), Some(&code), "both sides read one code");
        let shown = self.alice().proposal(proposal).await.unwrap();
        assert!(shown.text.contains(&code), "{}", shown.text);
        (proposal, code)
    }
    async fn invited(&self, request: RequestId) -> Signed<Invitation> {
        for _ in 0..200 {
            self.drive().await;
            if let Some(bytes) = self.exchange(request, Vec::new(), None).await {
                let JoinHandoff::Invitation(invitation, _) = rtk_codec::from_slice(&bytes).unwrap()
                else {
                    panic!("an invitation");
                };
                return invitation;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("the invitation did not arrive");
    }
    async fn offer(&self, invitation: &Signed<Invitation>) -> JoinOffer {
        offer(&self.carol, invitation.clone()).await
    }
    async fn answer(&self, request: RequestId, handoff: JoinHandoff) {
        self.exchange(request, Vec::new(), Some(handoff)).await;
    }
    async fn status(&self, request: RequestId) -> JoinStatus {
        let progress = self.alice().join_progress(request).await.unwrap();
        progress.unwrap().status
    }
    /// Alice's side goes on until the exchange is over there and Carol was told.
    async fn refused(&self, request: RequestId, what: &str) {
        eventually(self.alice(), || async {
            self.drive().await;
            self.status(request).await != JoinStatus::Pending
        })
        .await;
        for _ in 0..3 {
            self.drive().await;
        }
        assert_eq!(
            self.status(request).await,
            JoinStatus::NotAdmitted,
            "{what}"
        );
        assert_eq!(
            self.members().await,
            [self.world.alice.principal].into(),
            "{what}"
        );
        let shown = self.alice().join_requests(self.space).await.unwrap();
        assert!(
            !shown.iter().any(|shown| shown.request == request),
            "{what}"
        );
    }
    /// Alice's side goes on until Carol has her Welcome.
    async fn welcomed(&self, request: RequestId) -> Welcome {
        for _ in 0..200 {
            self.drive().await;
            if let Some(bytes) = self.exchange(request, Vec::new(), None).await
                && let Ok(JoinHandoff::Welcome(welcome)) = rtk_codec::from_slice(&bytes)
            {
                return welcome;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("no Welcome: {:?}", self.status(request).await);
    }
    async fn members(&self) -> std::collections::BTreeSet<PrincipalId> {
        self.alice().space_info(self.space).await.unwrap().members
    }
    async fn change(&self, change: PolicyChange) {
        let base = self.alice().space_info(self.space).await.unwrap();
        let (id, _) = self
            .alice()
            .change_space_policy(self.space, base.policy_generation, change)
            .await
            .unwrap();
        self.applied(id).await;
    }
    async fn join_mode(&self, mode: JoinMode) {
        self.policy(|policy| policy.join_mode = mode).await;
    }
    /// From now on the space demands that its host cannot read it.
    async fn host_confidential(&self) {
        self.policy(|policy| policy.min_label = ConfidentialityLabel::HostConfidential)
            .await;
    }
    async fn policy(&self, edit: impl FnOnce(&mut rtk_policy::TemplatePolicy)) {
        let mut policy = self
            .alice()
            .managed_policy(self.space)
            .await
            .unwrap()
            .policy;
        edit(&mut policy);
        let policy = Some(policy);
        self.change(PolicyChange {
            policy,
            ..Default::default()
        })
        .await;
    }
    async fn rule(&self) {
        let anyone = rtk_sdk::AutoAdmitRule {
            agent: self.world.alice.principal,
            agent_operator: None,
            orgs: Default::default(),
        };
        self.change(PolicyChange {
            auto_admit: Some((anyone, ConfidentialityLabel::OpenSealed)),
            ..Default::default()
        })
        .await;
    }
    async fn applied(&self, id: rtk_sdk::OutboxId) {
        let seq = self.world.client.wait_accepted(id, WAIT).await.unwrap();
        eventually(self.alice(), || async {
            self.alice().space_info(self.space).await.unwrap().cursor >= seq
        })
        .await;
    }
    async fn close(self) {
        self.client.stop().await.ok();
        shutdown(self.world).await;
    }
}

async fn offer(who: &Member, invitation: Signed<Invitation>) -> JoinOffer {
    let space = invitation.statement.space;
    match who.endpoint.consider_invitation(invitation).await.unwrap() {
        JoinDecision::Offer(offer) => *offer,
        JoinDecision::Held { .. } => common::accept_from_airlock(who, space).await,
        JoinDecision::Declined => panic!("her manifest allows it"),
    }
}
async fn rights_of(endpoint: &Endpoint, space: SpaceId, who: PrincipalId) -> AuthorityRules {
    let rights = endpoint.authority_view(space, who).await.unwrap().rights;
    AuthorityRules {
        rights: Some(rights),
        ..Default::default()
    }
}
fn without(rules: &AuthorityRules, right: &str) -> AuthorityRules {
    let mut rules = rules.clone();
    let held = rules.rights.as_mut().unwrap();
    assert!(held.remove(&Right::new(right).unwrap()), "{right} was held");
    rules
}
/// Take `who` out of the space and wait until that is applied at `by`.
async fn remove(by: &Member, client: &BrokerClient, space: SpaceId, who: &Member) {
    let removal = by
        .endpoint
        .queue_native_removal(space, who.device)
        .await
        .unwrap();
    client.flush();
    by.endpoint
        .commit_native_change(client, removal)
        .await
        .unwrap();
    eventually(&by.endpoint, || async {
        let info = by.endpoint.space_info(space).await.unwrap();
        !info.devices.contains(&who.device)
    })
    .await;
}

/// The first request was approved, and Carol declined after she had kept its invitation. The
/// second was approved and taken back. She answers the second with the invitation of the first and
/// the KeyPackage of the second.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_put_together_from_two_requests_lets_nobody_in() {
    let asking = Asking::new(9811).await;
    let (first, kept) = asking.approved(1).await;
    asking.answer(first, JoinHandoff::Declined).await;
    asking.refused(first, "she declined").await;
    let (second, invitation) = asking.approved(2).await;
    let honest = asking.offer(&invitation).await;
    asking
        .alice()
        .queue_join_decision(second, false)
        .await
        .unwrap();
    assert_eq!(asking.status(second).await, JoinStatus::NotAdmitted);
    let forged = JoinOffer {
        invitation: kept,
        ..honest
    };
    asking.answer(second, JoinHandoff::Offer(forged)).await;
    asking.refused(second, "taken back").await;

    // She asks once more, and what is approved now lets her in.
    let (third, invitation) = asking.approved(3).await;
    let honest = asking.offer(&invitation).await;
    asking.answer(third, JoinHandoff::Offer(honest)).await;
    let welcome = asking.welcomed(third).await;
    asking.carol.endpoint.accept_welcome(welcome).await.unwrap();
    assert!(asking.members().await.contains(&asking.carol.principal));
    asking.close().await;
}

/// An approval is for the device that asked and for the KeyPackage it named. Another device of
/// hers that holds the same invitation, and another KeyPackage of the same device, stay out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approval_is_for_the_device_and_the_key_package_that_asked() {
    let mut asking = Asking::new(9851).await;
    let tablet = asking.carol.link_device(&asking.world.pki, 9852).await;
    let alice = asking.alice();
    alice
        .record_principal(asking.carol.facts.clone())
        .await
        .unwrap();
    common::introduce(&asking.world.alice, &tablet).await;

    let (first, invitation) = asking.approved(1).await;
    let other_device = offer(&tablet, invitation.clone()).await;
    asking.answer(first, JoinHandoff::Offer(other_device)).await;
    asking.refused(first, "another device").await;

    // Each request names a KeyPackage of its own. The consent to a plain invitation is over a third.
    let (second, invitation) = asking.approved(2).await;
    let plain = alice
        .invite(asking.space, asking.carol.principal)
        .await
        .unwrap();
    let other_package = JoinOffer {
        invitation,
        ..asking.offer(&plain).await
    };
    asking
        .answer(second, JoinHandoff::Offer(other_package))
        .await;
    asking.refused(second, "another KeyPackage").await;
    asking.close().await;
}

/// Two requests are approved, and two invitations sent. Whoever came in by one of them and was
/// removed does not come back by the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_person_does_not_return_by_a_second_permission() {
    let asking = Asking::new(9821).await;
    let (first, one) = asking.approved(1).await;
    let (second, other) = asking.approved(2).await;
    let (one, other) = (asking.offer(&one).await, asking.offer(&other).await);
    asking.answer(first, JoinHandoff::Offer(one)).await;
    asking.welcomed(first).await;
    let (alice, client) = (&asking.world.alice, &asking.world.client);
    remove(alice, client, asking.space, &asking.carol).await;
    asking.answer(second, JoinHandoff::Offer(other)).await;
    asking.refused(second, "removed since").await;

    let mut offers = Vec::new();
    for _ in 0..2 {
        let invited = alice
            .endpoint
            .invite(asking.space, asking.carol.principal)
            .await;
        offers.push(asking.offer(&invited.unwrap()).await);
    }
    let late = offers.pop().unwrap();
    let pending = alice.endpoint.admit(offers.pop().unwrap()).await.unwrap();
    client.wait_accepted(pending.commit, WAIT).await.unwrap();
    alice.endpoint.welcome(pending).await.unwrap();
    remove(alice, client, asking.space, &asking.carol).await;
    let refused = alice.endpoint.admit(late).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::NotAdmitted);
    assert_eq!(asking.members().await, [alice.principal].into());
    asking.close().await;
}

/// Into a host-confidential space Carol comes only after Alice compared a code with her (§13.9 step
/// 4). A no refuses her, and a yes counts for the KeyPackage whose code was compared.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_yes_after_comparing_codes_is_for_the_key_package_that_was_compared() {
    let asking = Asking::new(9871).await;
    asking.host_confidential().await;
    let (bob, bob_client) = second_member(&asking.world, asking.space, 312).await;
    let (alice, me) = (asking.alice(), &asking.world.alice);

    let request = asking.asked(1).await;
    let (proposal, _) = asking.to_compare(request).await;
    let no = common::answered(me, me, proposal, CeremonyDecision::Decline).await;
    alice.confirm_redemption(proposal, no).await.unwrap();
    eventually(alice, || async {
        asking.drive().await;
        asking.status(request).await != JoinStatus::Pending
    })
    .await;
    assert_eq!(asking.status(request).await, JoinStatus::NotAdmitted);
    let members = [me.principal, bob.principal];
    assert_eq!(asking.members().await, members.into());

    // The request comes once more, with another KeyPackage, before Alice's yes arrives.
    let request = asking.asked(2).await;
    let (proposal, code) = asking.to_compare(request).await;
    let yes = common::confirmed(me, proposal).await;
    let key = alice.admission_public_key(asking.space).await.unwrap();
    let again = asking
        .carol
        .endpoint
        .prepare_join_request_with_key(asking.space, request, key, "please".into())
        .await
        .unwrap();
    alice.receive_join_request(again).await.unwrap();
    let refused = alice.confirm_redemption(proposal, yes).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::NotFound);
    let (anew, other_code) = asking.to_compare(request).await;
    assert_ne!((anew, &other_code), (proposal, &code));
    let yes = common::confirmed(me, anew).await;
    alice.confirm_redemption(anew, yes).await.unwrap();
    let invitation = asking.invited(request).await;
    let honest = asking.offer(&invitation).await;
    asking.answer(request, JoinHandoff::Offer(honest)).await;
    asking.welcomed(request).await;
    // Bob compared nothing himself and lets her in by what came with the Add.
    eventually(&bob.endpoint, || async {
        let info = bob.endpoint.space_info(asking.space).await.unwrap();
        info.members.contains(&asking.carol.principal)
    })
    .await;
    bob_client.stop().await.ok();
    asking.close().await;
}

/// Alice confirms on a phone that Bob has not heard of. He waits until he knows it, and does not
/// take the admission for a forged one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_waits_for_the_device_that_confirmed_the_comparison() {
    let mut asking = Asking::new(9881).await;
    asking.host_confidential().await;
    let (bob, bob_client) = second_member(&asking.world, asking.space, 312).await;
    let phone = asking
        .world
        .alice
        .link_device(&asking.world.pki, 9882)
        .await;
    common::introduce(&asking.world.alice, &phone).await;
    let (alice, me) = (asking.alice(), &asking.world.alice);

    let request = asking.asked(1).await;
    let (proposal, _) = asking.to_compare(request).await;
    let yes = common::answered(me, &phone, proposal, CeremonyDecision::Confirm).await;
    alice.confirm_redemption(proposal, yes).await.unwrap();
    let invitation = asking.invited(request).await;
    let honest = asking.offer(&invitation).await;
    asking.answer(request, JoinHandoff::Offer(honest)).await;
    asking.welcomed(request).await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let info = bob.endpoint.space_info(asking.space).await.unwrap();
    assert_eq!(info.state, SpaceState::Active);

    bob.endpoint
        .record_principal(me.facts.clone())
        .await
        .unwrap();
    eventually(&bob.endpoint, || async {
        let info = bob.endpoint.space_info(asking.space).await.unwrap();
        info.members.contains(&asking.carol.principal)
    })
    .await;
    bob_client.stop().await.ok();
    asking.close().await;
}

/// The time, as a clock tells it that somebody can move ahead.
#[derive(Clone, Default)]
struct Ahead(std::sync::Arc<std::sync::atomic::AtomicU64>);
impl Clock for Ahead {
    fn now(&self) -> rtk_types::Timestamp {
        let by = self.0.load(std::sync::atomic::Ordering::Relaxed);
        rtk_env::SystemClock
            .now()
            .saturating_add(rtk_types::DurationMs::from_millis(by))
    }
}

/// Alice's laptop runs two minutes ahead of the host. With it she links a phone and confirms there
/// at once, so both are dated after the Add. Bob, who knows the phone, lets Carol in all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_comparison_confirmed_by_a_clock_ahead_counts_for_every_member() {
    let laptop = Ahead::default();
    let mut pki = broker_pki();
    let clock = std::mem::replace(&mut pki.clock, std::sync::Arc::new(laptop.clone()));
    let alice = Member::enroll(&pki, 311, PrincipalKind::Human).await;
    pki.clock = clock;
    let mut asking = Asking::at(connect_world(pki, alice).await, 9901).await;
    asking.host_confidential().await;
    let (bob, bob_client) = second_member(&asking.world, asking.space, 312).await;
    let request = asking.asked(1).await;

    laptop
        .0
        .store(120_000, std::sync::atomic::Ordering::Relaxed);
    let phone = asking
        .world
        .alice
        .link_device(&asking.world.pki, 9902)
        .await;
    for member in [&asking.world.alice, &bob] {
        common::introduce(member, &phone).await;
    }
    let (alice, me) = (asking.alice(), &asking.world.alice);
    let (proposal, _) = asking.to_compare(request).await;
    let yes = common::answered(me, &phone, proposal, CeremonyDecision::Confirm).await;
    alice.confirm_redemption(proposal, yes).await.unwrap();
    let invitation = asking.invited(request).await;
    let honest = asking.offer(&invitation).await;
    asking.answer(request, JoinHandoff::Offer(honest)).await;
    asking.welcomed(request).await;
    eventually(&bob.endpoint, || async {
        let info = bob.endpoint.space_info(asking.space).await.unwrap();
        info.members.contains(&asking.carol.principal)
    })
    .await;
    let info = bob.endpoint.space_info(asking.space).await.unwrap();
    assert_eq!(info.state, SpaceState::Active);
    bob_client.stop().await.ok();
    asking.close().await;
}

/// Alice's client is not ours and lets Carol in without comparing codes. Bob's refuses that.
#[cfg(feature = "test-support")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_member_refuses_an_admission_without_the_comparison() {
    let asking = Asking::new(9891).await;
    asking.host_confidential().await;
    let (bob, bob_client) = second_member(&asking.world, asking.space, 312).await;
    let alice = asking.alice();
    alice.admit_without_comparison(asking.space).await.unwrap();
    let (request, invitation) = asking.approved(1).await;
    let honest = asking.offer(&invitation).await;
    asking.answer(request, JoinHandoff::Offer(honest)).await;
    eventually(&bob.endpoint, || async {
        asking.drive().await;
        let info = bob.endpoint.space_info(asking.space).await.unwrap();
        info.state == SpaceState::Contradicted
    })
    .await;
    let info = bob.endpoint.space_info(asking.space).await.unwrap();
    assert!(!info.members.contains(&asking.carol.principal));
    bob_client.stop().await.ok();
    asking.close().await;
}

/// Carol holds her answer back. What she was approved under ends, and is as before again when she
/// sends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ending_that_was_undone_stays_an_ending() {
    let asking = Asking::new(9831).await;
    let (alice, space) = (asking.alice(), asking.space);

    let (request, invitation) = asking.approved(1).await;
    let held = asking.offer(&invitation).await;
    asking.join_mode(JoinMode::InviteOnly).await;
    asking.join_mode(JoinMode::RequestToJoin).await;
    asking.answer(request, JoinHandoff::Offer(held)).await;
    asking.refused(request, "invite-only, then open").await;

    // Alice is the admission agent and answers by the rule.
    asking.rule().await;
    let request = asking.asked(2).await;
    let held = asking.offer(&asking.invited(request).await).await;
    asking.join_mode(JoinMode::RequestToJoin).await;
    asking.rule().await;
    asking.answer(request, JoinHandoff::Offer(held)).await;
    asking.refused(request, "the rule off, then on").await;
    asking.join_mode(JoinMode::RequestToJoin).await;

    let (request, invitation) = asking.approved(3).await;
    let held = asking.offer(&invitation).await;
    let me = asking.world.alice.principal;
    let before = rights_of(alice, space, me).await;
    for rules in [without(&before, "admit"), before] {
        let id = alice.publish_authority(space, me, rules).await.unwrap();
        asking.applied(id).await;
    }
    asking.answer(request, JoinHandoff::Offer(held)).await;
    asking.refused(request, "`admit` lost, then regained").await;

    // Nothing of that stands in the way of a new yes.
    let (request, invitation) = asking.approved(4).await;
    let honest = asking.offer(&invitation).await;
    asking.answer(request, JoinHandoff::Offer(honest)).await;
    asking.welcomed(request).await;
    asking.close().await;
}

/// A change of the giver's own is on its way when an invitation is answered: nobody is judged by
/// what it replaces, and then it ends the invitation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_waits_for_the_givers_own_change_and_is_refused_after_it() {
    let asking = Asking::new(9841).await;
    let (alice, space, me) = (asking.alice(), asking.space, asking.world.alice.principal);
    let invitation = alice.invite(space, asking.carol.principal).await.unwrap();
    let held = asking.offer(&invitation).await;
    let before = rights_of(alice, space, me).await;
    common::stopped(&asking.world.client).await;
    let id = alice
        .publish_authority(space, me, without(&before, "invite"))
        .await
        .unwrap();
    let early = alice.admit(held.clone()).await.unwrap_err();
    assert_eq!(early.outcome(), Outcome::CasConflict);
    let client = connect(&asking.world, &asking.world.alice);
    client.connected(WAIT).await.unwrap();
    client.flush();
    let seq = client.wait_accepted(id, WAIT).await.unwrap();
    eventually(alice, || async {
        alice.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    let late = alice.admit(held).await.unwrap_err();
    assert_eq!(late.outcome(), Outcome::NotAdmitted);
    client.stop().await.ok();
    asking.close().await;
}

/// Bob invited Carol and is letting her in when his connection breaks. Meanwhile the owner, or
/// Bob on his other device, ends the invitation. His Add comes after that and is refused, and so is
/// every later one by that invitation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_owner_and_the_givers_other_device_end_what_he_permitted() {
    for by_owner in [true, false] {
        let world = world().await;
        let space = bare_space(&world).await;
        let alice = &world.alice.endpoint;
        let (mut bob, bob_client) = second_member(&world, space, 312).await;
        let rights = ["read", "send", "invite"].map(|right| Right::new(right).unwrap());
        let given = alice
            .extend_authority(&world.client, space, bob.principal, rights.into())
            .await
            .unwrap();
        let seq = world.client.wait_accepted(given, WAIT).await.unwrap();
        eventually(&bob.endpoint, || async {
            bob.endpoint.space_info(space).await.unwrap().cursor >= seq
        })
        .await;
        let phone = bob.link_device(&world.pki, 313).await;
        let facts = bob.facts.clone();
        alice.record_principal(facts).await.unwrap();
        common::introduce(&world.alice, &phone).await;
        let phone_client = second_session(&world, &bob, &phone).await;
        common::join(&world.pki, &world.alice, &world.client, &phone, space).await;
        let carol = Member::enroll(&world.pki, 314, PrincipalKind::Human).await;
        let carol_client = session(&world, &carol).await;
        for member in [&world.alice, &bob, &phone] {
            common::introduce(member, &carol).await;
        }
        let head = alice.space_info(space).await.unwrap().cursor;
        eventually(&bob.endpoint, || async {
            bob.endpoint.space_info(space).await.unwrap().cursor >= head
        })
        .await;

        let invitation = bob.endpoint.invite(space, carol.principal).await.unwrap();
        let held = offer(&carol, invitation).await;
        common::stopped(&bob_client).await;
        let pending = bob.endpoint.admit(held.clone()).await.unwrap();
        // Whoever holds no such invitation ends it through the space.
        let (by, client) = if by_owner {
            (&world.alice, &world.client)
        } else {
            (&phone, &phone_client)
        };
        let before = by.endpoint.space_info(space).await.unwrap().cursor;
        by.endpoint
            .withdraw_invitation(space, carol.principal)
            .await
            .unwrap();
        client.flush();
        eventually(&by.endpoint, || async {
            by.endpoint.space_info(space).await.unwrap().cursor > before
        })
        .await;

        let bob_client = connect(&world, &bob);
        bob_client.connected(WAIT).await.unwrap();
        bob_client.flush();
        eventually(&bob.endpoint, || async {
            matches!(
                bob.endpoint.outbox_status(pending.commit).await.unwrap(),
                OutboxStatus::Failed(_)
            )
        })
        .await;
        let refused = bob.endpoint.admit(held).await.unwrap_err();
        assert_eq!(refused.outcome(), Outcome::NotAdmitted, "owner {by_owner}");
        for member in [&world.alice, &bob, &phone] {
            let info = member.endpoint.space_info(space).await.unwrap();
            assert_eq!(info.state, SpaceState::Active);
            assert!(!info.members.contains(&carol.principal));
        }
        // He may invite her again, and that counts.
        let invitation = bob.endpoint.invite(space, carol.principal).await.unwrap();
        let anew = offer(&carol, invitation).await;
        bob.endpoint
            .prepare_introductions(&bob_client, None, space, carol.principal)
            .await
            .unwrap();
        let pending = bob.endpoint.admit(anew).await.unwrap();
        bob_client
            .wait_accepted(pending.commit, WAIT)
            .await
            .unwrap();
        for client in [bob_client, phone_client, carol_client] {
            client.stop().await.ok();
        }
        shutdown(world).await;
    }
}

/// §13.9: whoever became an administrator after the key for requests was shared has not read it.
/// That says nothing against the card, which goes on naming the key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_administrator_leaves_the_key_that_requests_are_sealed_to() {
    let world = world().await;
    let space = bare_space_of(&world, SpaceTemplate::Community).await;
    let alice = &world.alice.endpoint;
    let carol = Member::enroll(&world.pki, 9811, PrincipalKind::Human).await;
    let client = session(&world, &carol).await;
    common::introduce(&world.alice, &carol).await;
    let asks = async || client.space_join_key(&carol.endpoint, space, None).await;
    eventually(alice, || async {
        alice.maintain_admission_keys(&world.client).await.is_ok() && asks().await.is_ok()
    })
    .await;

    let (bob, theirs) = second_member(&world, space, 9812).await;
    give_role(&world, space, &bob, &["space:admin"]).await;
    eventually(&bob.endpoint, || async {
        let held = rights_of(&bob.endpoint, space, bob.principal).await.rights;
        held.unwrap().contains(&Right::new("space:admin").unwrap())
    })
    .await;
    for _ in 0..20 {
        let upkeep = bob.endpoint.maintain_admission_keys(&theirs).await;
        upkeep.unwrap();
        asks().await.expect("the space can be asked");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// §13.9: whoever could decide a request leaves while a new administrator was not online yet. The
/// key ends with that, and the next one goes to whoever is there. The new administrator is told of
/// the request it cannot read, and gets it with the first key that it can read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_administrator_gets_the_requests_that_came_before() {
    let asking = Asking::new(9871).await;
    let (world, space) = (&asking.world, asking.space);
    let (bob, bobs) = second_member(world, space, 9872).await;
    let (dave, daves) = second_member(world, space, 9873).await;
    for member in [&bob, &dave] {
        let rights = [Right::new("invite").unwrap()].into();
        let given = asking
            .alice()
            .extend_authority(&world.client, space, member.principal, rights)
            .await
            .unwrap();
        asking.applied(given).await;
    }
    let named = async || {
        let card = asking
            .client
            .space_join_key(&asking.carol.endpoint, space, None)
            .await;
        card.ok().map(|key| key.public)
    };
    let first = named().await.expect("the space can be asked");
    // Bob gets the key. Dave's device takes no step yet, so his receiving key is known to nobody.
    eventually(asking.alice(), || async {
        let _ = bob.endpoint.maintain_admission_keys(&bobs).await;
        let _ = asking.alice().maintain_admission_keys(&world.client).await;
        named().await.is_some_and(|key| key != first)
    })
    .await;
    let second = named().await.unwrap();
    let request = asking.asked(1).await;
    eventually(&dave.endpoint, || async {
        let unread = dave.endpoint.unread_join_requests(Some(space)).await;
        unread.unwrap().is_some()
    })
    .await;
    let told = dave.endpoint.unread_join_requests(Some(space)).await;
    let told = told.unwrap().unwrap();
    assert!(told.contains("may still wait: 1."), "{told}");
    assert_eq!(
        dave.endpoint.admission_notice(Some(space)).await.unwrap(),
        Some(told)
    );
    let listed = dave.endpoint.join_requests(space).await.unwrap();
    assert!(listed.is_empty());

    remove(&world.alice, &world.client, space, &bob).await;
    eventually(asking.alice(), || async {
        let _ = asking.alice().maintain_admission_keys(&world.client).await;
        named().await.is_some_and(|key| key != second)
    })
    .await;
    let still = dave.endpoint.unread_join_requests(Some(space)).await;
    assert!(still.unwrap().is_some(), "only Alice can read it");

    eventually(&dave.endpoint, || async {
        let _ = dave.endpoint.maintain_admission_keys(&daves).await;
        let _ = asking.alice().maintain_admission_keys(&world.client).await;
        let listed = dave.endpoint.join_requests(space).await.unwrap();
        listed.iter().any(|waiting| waiting.request == request)
    })
    .await;
    let read = dave.endpoint.join_request(request).await.unwrap();
    assert_eq!(
        (read.requester, read.note.as_str()),
        (asking.carol.principal, "please")
    );
    let told = dave.endpoint.unread_join_requests(Some(space)).await;
    assert_eq!(told.unwrap(), None);
    for client in [bobs, daves] {
        client.stop().await.ok();
    }
    asking.close().await;
}

/// Carol asked to come in, and was invited as well. The invitation is withdrawn; what she asked was
/// decided by nobody yet, so it waits on, and can be approved.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withdrawal_leaves_an_undecided_request_to_be_decided() {
    let asking = Asking::new(9861).await;
    let (_bob, bob_client) = second_member(&asking.world, asking.space, 312).await;
    let alice = asking.alice();
    let request = asking.asked(1).await;
    let person = asking.carol.principal;
    let invitation = alice.invite(asking.space, person).await.unwrap();
    let held = asking.offer(&invitation).await;
    let withdrawn = alice.withdraw_invitation(asking.space, person).await;
    assert_eq!(withdrawn.unwrap(), rtk_sdk::Withdrawn::OnItsWay);
    let refused = alice.admit(held).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::NotAdmitted);
    alice.queue_join_decision(request, true).await.unwrap();
    let invitation = asking.invited(request).await;
    let honest = asking.offer(&invitation).await;
    asking.answer(request, JoinHandoff::Offer(honest)).await;
    asking.welcomed(request).await;
    bob_client.stop().await.ok();
    asking.close().await;
}

/// Who may not end what others permitted is told so, and nothing ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_without_the_right_ends_nobody_elses_invitation() {
    let world = world().await;
    let space = bare_space(&world).await;
    let (bob, bob_client) = second_member(&world, space, 312).await;
    let carol = Member::enroll(&world.pki, 314, PrincipalKind::Human).await;
    let carol_client = session(&world, &carol).await;
    common::introduce(&world.alice, &carol).await;
    common::introduce(&bob, &carol).await;
    let alice = &world.alice.endpoint;
    let invitation = alice.invite(space, carol.principal).await.unwrap();
    let held = offer(&carol, invitation).await;
    let refused = bob.endpoint.withdraw_invitation(space, carol.principal);
    assert_eq!(refused.await.unwrap_err().outcome(), Outcome::NotFound);
    let pending = alice.admit(held).await.unwrap();
    world
        .client
        .wait_accepted(pending.commit, WAIT)
        .await
        .unwrap();
    for client in [bob_client, carol_client] {
        client.stop().await.ok();
    }
    shutdown(world).await;
}

/// The members go on in a new space without the one the evidence names, and everybody who
/// answered is in it (§7.7).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_survivor_comes_into_the_space_a_recovery_makes() {
    recovered_group(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_survivor_confirms_the_exception_to_controller_separation() {
    recovered_group(true).await;
}

async fn recovered_group(exception: bool) {
    let world = world().await;
    let alice = &world.alice.endpoint;
    let space = if exception {
        let team = world.pki.template(SpaceTemplate::Team);
        let mut policy = team.policy.clone();
        policy.floor.max_separation = rtk_types::ControllerSeparation::Cc3;
        let space = alice
            .create_named_space(
                team,
                rtk_sdk::SpaceKind::Group,
                rtk_sdk::space_management::CreationOptions {
                    name: "Recovering team".into(),
                    policy: Some(policy),
                    confidentiality: rtk_types::Confidentiality::Sealed,
                    discoverability: rtk_types::Discoverability::Private,
                    default_burn: None,
                    retention: None,
                    group: Default::default(),
                    witness_k: None,
                    kt_max_staleness: None,
                    verified_within: None,
                },
            )
            .await
            .unwrap();
        alice.publish_space(&world.client, space).await.unwrap();
        world.client.register_endpoint_state().await.unwrap();
        world.client.flush();
        space
    } else {
        bare_space(&world).await
    };
    let (bob, bob_client) = second_member(&world, space, 312).await;
    let (carol, carol_client) = second_member(&world, space, 314).await;
    common::introduce(&bob, &carol).await;
    let head = alice.space_info(space).await.unwrap().cursor;
    for member in [&bob, &carol] {
        eventually(&member.endpoint, || async {
            member.endpoint.space_info(space).await.unwrap().cursor >= head
        })
        .await;
    }
    // Bob claims two states of one epoch.
    let signer = rtk_crypto::KeyStore::signing_key(&*bob.keystore, rtk_sdk::DEVICE_KEY);
    let signer = signer.unwrap().unwrap();
    let thread = bob.endpoint.space_info(space).await.unwrap().main_thread;
    let first = bob
        .endpoint
        .chain_checkpoint(space)
        .await
        .unwrap()
        .statement;
    let mut second = first.clone();
    second.epoch_authenticator[0] ^= 1;
    for claim in [first, second] {
        let claim = rtk_proto::Payload::Checkpoint(Signed::sign(claim, &signer).unwrap());
        let sent = rtk_sdk::Compose::new(space, thread, claim);
        let id = bob.endpoint.send(sent).await.unwrap();
        bob_client.wait_accepted(id, WAIT).await.unwrap();
    }
    for member in [alice, &carol.endpoint] {
        eventually(member, || async {
            member.fork_response(space).await.is_ok()
        })
        .await;
    }

    let team = world.pki.template(SpaceTemplate::Team);
    let proposed = alice
        .propose_reinitialization(space, None, vec![], team)
        .await
        .unwrap();
    let warning = "without controller separation";
    assert_eq!(
        alice
            .proposal(proposed.proposal)
            .await
            .unwrap()
            .text
            .contains(warning),
        exception
    );
    let confirmation = common::confirmed(&world.alice, proposed.proposal).await;
    alice
        .confirm_recovery(proposed.proposal, confirmation)
        .await
        .unwrap();
    let [(to, invited)] = proposed.invitations.as_slice() else {
        panic!("one invitation");
    };
    assert_eq!(*to, carol.principal);
    let mut changed = invited.clone();
    changed.plan.without_separation = !exception;
    assert_eq!(
        carol
            .endpoint
            .answer_reinitialization(changed)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let asked = carol
        .endpoint
        .answer_reinitialization(invited.clone())
        .await;
    let Err(rtk_sdk::SdkError::CeremonyRequired(proposal)) = asked else {
        panic!("Carol's human decides");
    };
    assert_eq!(
        carol
            .endpoint
            .proposal(proposal)
            .await
            .unwrap()
            .text
            .contains(warning),
        exception
    );
    let confirmation = common::confirmed(&carol, proposal).await;
    let endpoint = &carol.endpoint;
    endpoint
        .confirm_recovery(proposal, confirmation)
        .await
        .unwrap();
    let answer = endpoint
        .answer_reinitialization(invited.clone())
        .await
        .unwrap();
    let destination = proposed.plan.destination;
    let mut welcomes = alice
        .complete_reinitialization(&world.client, destination, vec![answer])
        .await
        .unwrap();
    let (who, welcome) = welcomes.pop().unwrap();
    assert_eq!((who, welcomes.len()), (carol.principal, 0));
    endpoint.join_reinitialized(welcome).await.unwrap();
    for member in [alice, endpoint] {
        let info = member.space_info(destination).await.unwrap();
        assert_eq!(info.label_text.contains(warning), exception);
        assert_eq!(
            info.members,
            [world.alice.principal, carol.principal].into()
        );
    }
    // Its terms change without a word from the broker, and Carol still writes there.
    let changed = alice
        .publish_authority(destination, world.alice.principal, Default::default())
        .await
        .unwrap();
    world.client.wait_accepted(changed, WAIT).await.unwrap();
    let terms = alice.space_info(destination).await.unwrap();
    eventually(endpoint, || async {
        let held = endpoint.space_info(destination).await.unwrap();
        held.policy_generation == terms.policy_generation
    })
    .await;
    let written = endpoint
        .send_text(destination, terms.main_thread, "still here".into())
        .await
        .unwrap();
    carol_client.wait_accepted(written, WAIT).await.unwrap();
    for client in [bob_client, carol_client] {
        client.stop().await.ok();
    }
    shutdown(world).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removing_a_holder_suspends_intake_before_any_maintenance() {
    let asking = Asking::new(9871).await;
    let world = &asking.world;
    let space = asking.space;
    let alice = asking.alice();
    let (bob, client) = second_member(world, space, 9872).await;
    give_role(world, space, &bob, &["invite"]).await;
    let read = async || {
        asking
            .client
            .space_join_key(&asking.carol.endpoint, space, None)
            .await
    };
    eventually(alice, || async {
        let _ = bob.endpoint.maintain_admission_keys(&client).await;
        let _ = alice.maintain_admission_keys(&world.client).await;
        let Ok(key) = bob.endpoint.admission_public_key(space).await else {
            return false;
        };
        read()
            .await
            .is_ok_and(|published| published.public == key.public)
    })
    .await;
    let key = read().await.unwrap();
    let request = RequestId::from_bytes([87; 16]);
    let sealed = asking
        .carol
        .endpoint
        .prepare_join_request_with_key(space, request, key.clone(), "please".into())
        .await
        .unwrap();
    let remove = alice.remove_device(space, bob.device).await.unwrap();
    world.client.wait_accepted(remove, WAIT).await.unwrap();
    assert!(read().await.is_err());
    let result = asking
        .client
        .join_request(space, request, sealed, None, None, WAIT)
        .await;
    assert_eq!(result.unwrap_err().outcome(), Outcome::NotAdmitted);
    eventually(alice, || async {
        let _ = alice.maintain_admission_keys(&world.client).await;
        read().await.is_ok_and(|fresh| fresh.public != key.public)
    })
    .await;
    client.stop().await.ok();
    asking.close().await;
}

/// Two administrators can both queue a revision against the same generation.
/// The sequencer orders their sealed controls. Each member compares the base
/// again before installing the whole signed policy. A stale control consumes
/// its log position but fails its author's outbox entry, so the author cannot
/// mistake transport acceptance for a successful change or publish a mixture.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_older_policy_edit_cannot_overwrite_or_mix_with_a_concurrent_revision() {
    let world = world().await;
    let space = bare_space(&world).await;
    let alice = &world.alice.endpoint;
    let (bob, client) = second_member(&world, space, 9831).await;
    common::confirm_growth(&world.alice, space).await;
    give_role(&world, space, &bob, &["space:admin"]).await;
    eventually(&bob.endpoint, || async {
        let held = rights_of(&bob.endpoint, space, bob.principal).await.rights;
        held.unwrap().contains(&Right::new("space:admin").unwrap())
    })
    .await;
    let base = alice.space_info(space).await.unwrap().policy_generation;
    assert_eq!(
        bob.endpoint
            .space_info(space)
            .await
            .unwrap()
            .policy_generation,
        base
    );
    let revision = |description: &str, operation: &str| PolicyChange {
        card: Some(rtk_sdk::CardEdit {
            description: Some(description.into()),
            accepted_operations: Some(vec![operation.into()]),
            ..Default::default()
        }),
        ..Default::default()
    };
    // Pin the order without sleeps. Bob has signed his change, but his
    // transport cannot take it until the other revision is published.
    client.close().await;
    let (stale, _) = bob
        .endpoint
        .change_space_policy(space, base, revision("draft", "edit"))
        .await
        .unwrap();
    let (winner, generation) = alice
        .change_space_policy(space, base, revision("published", "read"))
        .await
        .unwrap();
    world.client.wait_accepted(winner, WAIT).await.unwrap();
    alice
        .publish_managed_policy(&world.client, space)
        .await
        .unwrap();
    assert_eq!(
        alice
            .change_space_policy(space, base, revision("old", "write"))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );

    let client = connect(&world, &bob);
    client.connected(WAIT).await.unwrap();
    assert_eq!(
        client
            .wait_accepted(stale, WAIT)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    // Both have crossed the losing entry before inspecting either policy.
    let after = bob.endpoint.space_info(space).await.unwrap().cursor;
    eventually(alice, || async {
        alice.space_info(space).await.unwrap().cursor >= after
    })
    .await;
    for member in [alice, &bob.endpoint] {
        let policy = member.managed_policy(space).await.unwrap();
        assert_eq!(policy.generation, generation);
        assert_eq!(policy.card.description, "published");
        assert_eq!(policy.card.accepted_operations, ["read"]);
    }
    client.close().await;
    shutdown(world).await;
}
