//! Invitations to a private group space over a real broker (PRD §4.3, §12.9): from a member's
//! `invite` to a newcomer that reads and writes, for people who share no space before it, and
//! every way in which an invitation admits nobody.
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
#[path = "common/large_cards.rs"]
mod large_cards;
#[path = "common/mod.rs"]
mod sdk;

use deployment::Deployment;
use rtk_env::failpoints::{self, Action};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_policy::SpaceTemplate;
use rtk_proto::{
    ConsentAction, ConsentDecision, ConsentRule, ConsentScope, ConsentSubject, PrincipalKind,
};
use rtk_sdk::{BrokerClient, IntroductionStatus, SpaceKind};
use rtk_types::{
    DeviceId, DurationMs, HasOutcome, IntroductionId, KeyCustody, Outcome, SpaceId, Timestamp,
};
use sdk::{Member, close_broker_client, recovery};
use std::sync::Arc;
use std::time::Duration;

static FAILPOINTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const STEP: &str = "introduction.after_step";
const ALICE: usize = 0;
const BOB: usize = 1;
const CAROL: usize = 2;
const DAVE: usize = 3;
const AWAY: DurationMs = DurationMs::from_days(15);

/// A clock on which [`AWAY`] can pass and the day is today then.
fn earlier() -> Arc<ManualClock> {
    let start = SystemClock.now().as_millis() - AWAY.as_millis();
    Arc::new(ManualClock::new(Timestamp::from_millis(start)))
}

/// While it lives, every broker holds still for a while at one place, or fails there.
struct Held(&'static str);
impl Held {
    /// Every member hears four seconds late what the broker sequenced.
    fn unheard() -> Self {
        Self::at("broker.before_fanout", Action::Sleep(4000))
    }
    /// The broker fails while it takes a change of who is in a space.
    fn failing() -> Self {
        Self::at("broker.before_membership_commit", Action::Error)
    }
    fn at(place: &'static str, action: Action) -> Self {
        failpoints::set(place, action);
        Self(place)
    }
}
impl Drop for Held {
    fn drop(&mut self) {
        failpoints::remove(self.0);
    }
}

fn rule(
    action: ConsentAction,
    decision: ConsentDecision,
    expiry: Option<Timestamp>,
) -> ConsentRule {
    let (anyone, scope) = (ConsentSubject::Anyone, ConsentScope::Global);
    ConsentRule::new(
        anyone, action, decision, None, scope, expiry, false, None, None,
    )
    .unwrap()
}

/// A `team` space of Alice's, and people who share no space with her or each other.
struct Team {
    world: Deployment,
    members: Vec<Member>,
    clients: Vec<Arc<BrokerClient>>,
    space: SpaceId,
}
/// `member`'s client, released as a daemon releases its own once it is attached: until then it
/// neither sends nor reads a space.
async fn connect(world: &Deployment, member: &Member) -> Arc<BrokerClient> {
    let client = world.client(member).await;
    client.flush();
    client
}
/// Somebody who shares no space with anybody yet.
async fn enter(world: &Deployment, seed: u64) -> (Member, Arc<BrokerClient>) {
    let (human, held) = (PrincipalKind::Human, KeyCustody::PrincipalHeld);
    let member = world.member(seed, human, held).await;
    let client = connect(world, &member).await;
    // Everybody publishes how a stranger reaches it.
    let first = member.endpoint.drive_introductions(&client, None).await;
    first.unwrap();
    (member, client)
}
impl Team {
    async fn new(seed: u64, people: u64) -> Self {
        Self::new_on(Arc::new(SystemClock), seed, people).await
    }
    async fn new_on(clock: Arc<dyn Clock>, seed: u64, people: u64) -> Self {
        let world = Deployment::start_on(clock).await;
        let mut members = Vec::new();
        let mut clients = Vec::new();
        for index in 0..people {
            let (member, client) = enter(&world, seed + index).await;
            members.push(member);
            clients.push(client);
        }
        let space = members[ALICE]
            .endpoint
            .create_space(world.pki.template(SpaceTemplate::Team), SpaceKind::Group)
            .await
            .unwrap();
        world.publish(&members[ALICE], &clients[ALICE], space).await;
        Self {
            world,
            members,
            clients,
            space,
        }
    }
    /// Alice and Bob, whose machine goes by `clock`.
    async fn with_bob_on(clock: &sdk::OffClock, seed: u64) -> Self {
        let mut team = Self::new(seed, 1).await;
        let right = std::mem::replace(&mut team.world.pki.clock, Arc::new(clock.clone()));
        let (bob, client) = enter(&team.world, seed + 1).await;
        team.world.pki.clock = right;
        team.members.push(bob);
        team.clients.push(client);
        team
    }
    /// Bob is invited and consents, and Alice's device adds his: his Welcome waits for him.
    async fn let_bob_in(&self) {
        let after = self.size(ALICE).await + 1;
        self.invite(ALICE, BOB).await;
        self.pass(ALICE).await.unwrap();
        self.pass(BOB).await.unwrap();
        self.until_alone(ALICE, async || self.size(ALICE).await == after)
            .await;
        self.pass(ALICE).await.unwrap();
    }
    /// From here on it is about the note-to-self that `owner` makes.
    async fn note_to_self(&mut self, owner: usize) -> SpaceId {
        let member = &self.members[owner];
        let template = self.world.pki.template(SpaceTemplate::Solo);
        let made = member.endpoint.create_space(template, SpaceKind::Solo);
        let space = made.await.unwrap();
        self.world
            .publish(member, &self.clients[owner], space)
            .await;
        self.space = space;
        space
    }
    async fn invite(&self, by: usize, whom: usize) {
        self.members[by]
            .endpoint
            .invite_member(self.space, self.members[whom].principal, None)
            .await
            .unwrap();
    }
    async fn pass(&self, who: usize) -> rtk_sdk::Result<()> {
        let endpoint = &self.members[who].endpoint;
        endpoint.drive_introductions(&self.clients[who], None).await
    }
    /// `who` may from here on do what `rights` say.
    async fn give(&self, who: usize, rights: &[&str]) {
        let rights = rights
            .iter()
            .map(|right| rtk_policy::Right::new(*right).unwrap());
        let (alice, client) = (&self.members[ALICE].endpoint, &self.clients[ALICE]);
        let principal = self.members[who].principal;
        let given = alice.extend_authority(client, self.space, principal, rights.collect());
        let accepted = client.wait_accepted(given.await.unwrap(), sdk::WAIT);
        accepted.await.unwrap();
    }
    /// `by` removes `whom` with a commit of the space, once the broker has it.
    async fn remove(&self, by: usize, whom: usize) {
        let (endpoint, client) = (&self.members[by].endpoint, &self.clients[by]);
        let device = self.members[whom].device;
        let removal = endpoint.queue_native_removal(self.space, device).await;
        client.flush();
        let committed = endpoint.commit_native_change(client, removal.unwrap());
        committed.await.unwrap();
    }
    /// Alice takes one pass right after Carol's removal of Dave was sequenced, of which her device
    /// has not heard: whatever that pass commits is of an epoch that is over.
    async fn pass_overtaken(&self) {
        let abreast = async || self.at(CAROL).await == self.at(ALICE).await;
        // Carol's own commit is made in the epoch the space is in.
        sdk::eventually(&self.members[CAROL].endpoint, abreast).await;
        let unheard = Held::unheard();
        self.remove(CAROL, DAVE).await;
        let _ = self.pass(ALICE).await;
        drop(unheard);
        sdk::eventually(&self.members[ALICE].endpoint, abreast).await;
    }
    /// What `by` is told of its invitation of `whom`: how it stands, and whether a device that refused
    /// to join is in the space still.
    async fn told(&self, by: usize, whom: usize) -> Option<(IntroductionStatus, bool)> {
        let sent = self.members[by].endpoint.sent_introductions().await;
        sent.unwrap()
            .into_iter()
            .find(|sent| sent.recipient == self.members[whom].principal)
            .map(|sent| (sent.status, !sent.refused.is_empty()))
    }
    /// The devices of `whom` that `by` let in and does not know to have joined.
    async fn unheard(&self, by: usize, whom: usize) -> Vec<DeviceId> {
        let sent = self.members[by].endpoint.sent_introductions().await;
        sent.unwrap()
            .into_iter()
            .filter(|sent| sent.recipient == self.members[whom].principal)
            .flat_map(|sent| sent.unheard)
            .collect()
    }
    /// Connect Alice and Bob, who are not.
    async fn connect_both(&mut self) {
        for who in [ALICE, BOB] {
            let client = connect(&self.world, &self.members[who]).await;
            self.clients.push(client);
        }
    }
    /// Take some passes at everybody, in which nobody may be taken out of the space.
    async fn nobody_goes(&self) {
        let everybody: Vec<_> = (0..self.members.len()).collect();
        self.nobody_goes_by(&everybody).await;
    }
    /// The same, with passes at `whom` alone.
    async fn nobody_goes_by(&self, whom: &[usize]) {
        let size = self.size(ALICE).await;
        for _ in 0..20 {
            for who in whom {
                let _ = self.pass(*who).await;
                assert!(self.size(ALICE).await >= size, "somebody was removed");
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    /// 15 days pass, more than anybody can be handed a Welcome for, and everybody starts again.
    async fn long_after(&mut self, clock: &ManualClock) {
        clock.advance(AWAY);
        for who in 0..self.members.len() {
            // The size of the log they name is made up. As large as the broker's own log of these
            // people, it would contradict that one, and Alice could admit nobody.
            let feeds = self.world.pki.feeds(1);
            self.members[who].endpoint.apply_feeds(feeds).await.unwrap();
            self.restart(who).await;
        }
        self.consult_log().await;
    }
    /// Take passes at everybody until `done`.
    async fn until(&self, what: &str, done: impl AsyncFn() -> bool) {
        for _ in 0..100 {
            if done().await {
                return;
            }
            for who in 0..self.members.len() {
                let _ = self.pass(who).await;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("{what} did not come about");
    }
    /// Take passes at `who` alone until `done`.
    async fn until_alone(&self, who: usize, done: impl AsyncFn() -> bool) {
        for _ in 0..100 {
            if done().await {
                return;
            }
            let _ = self.pass(who).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("it did not come about");
    }
    async fn status(&self, by: usize, whom: usize) -> Option<IntroductionStatus> {
        let sent = self.members[by].endpoint.sent_introductions().await;
        sent.unwrap()
            .into_iter()
            .find(|sent| sent.recipient == self.members[whom].principal)
            .map(|sent| sent.status)
    }
    /// Take passes until what `by` sent `whom` is over.
    async fn settled(&self, by: usize, whom: usize) -> IntroductionStatus {
        self.until("an end", async || {
            !matches!(
                self.status(by, whom).await,
                None | Some(IntroductionStatus::Pending)
            )
        })
        .await;
        self.status(by, whom).await.unwrap()
    }
    async fn is_in(&self, who: usize) -> bool {
        let info = self.members[who].endpoint.space_info(self.space).await;
        info.is_ok_and(|info| info.state == rtk_sdk::SpaceState::Active)
    }
    /// Whether an invitation waits for the word of `who`.
    async fn is_asked(&self, who: usize) -> bool {
        let held = self.members[who].endpoint.airlock().await;
        !held.unwrap().is_empty()
    }
    /// Where `who` stands in the space.
    async fn at(&self, who: usize) -> (u64, rtk_types::Seq) {
        let info = self.members[who].endpoint.space_info(self.space).await;
        info.map(|info| (info.epoch, info.cursor)).unwrap()
    }
    async fn size(&self, seen_by: usize) -> usize {
        let info = self.members[seen_by].endpoint.space_info(self.space).await;
        info.unwrap().devices.len()
    }
    /// `who`'s manifest answers `action` with `decision`.
    async fn answer(&self, who: usize, action: ConsentAction, decision: ConsentDecision) {
        let member = &self.members[who];
        let held = member.endpoint.consent_manifest(member.principal).await;
        let mut next = held.unwrap().unwrap().statement;
        let of_action = |rule: &ConsentRule| rule.action() == action;
        let expiry = next
            .rules
            .iter()
            .find(|rule| of_action(rule))
            .and_then(ConsentRule::expiry);
        next.rules.retain(|rule| !of_action(rule));
        next.rules.push(rule(action, decision, expiry));
        self.narrow(who, next).await;
    }
    /// `who` refuses to be added to any space for an hour, and is asked after that.
    async fn refuse_for_an_hour(&self, who: usize) {
        let member = &self.members[who];
        let held = member.endpoint.consent_manifest(member.principal).await;
        let mut next = held.unwrap().unwrap().statement;
        let until = member
            .endpoint
            .now()
            .saturating_add(DurationMs::from_mins(60));
        let deny = ConsentDecision::Deny;
        next.rules
            .push(rule(ConsentAction::Admission, deny, Some(until)));
        self.narrow(who, next).await;
    }
    /// That hour is over, and another one.
    async fn long_enough(&self, clock: &ManualClock) {
        clock.advance(DurationMs::from_mins(120));
        for member in &self.members {
            let feeds = self.world.pki.feeds(2);
            member.endpoint.apply_feeds(feeds).await.unwrap();
        }
        self.consult_log().await;
    }
    async fn narrow(&self, who: usize, mut next: rtk_proto::ConsentManifest) {
        let member = &self.members[who];
        next.base_version = Some(next.version);
        next.version += 1;
        next.issued_at = member.endpoint.now();
        member.endpoint.narrow_consent(next).await.unwrap();
    }
    /// `from` writes, and everybody in `to` reads it.
    async fn say(&self, from: usize, to: &[usize]) {
        let sender = &self.members[from].endpoint;
        // Who joined since is shown to its human first.
        sdk::confirm_growth(&self.members[from], self.space).await;
        let thread = sender.space_info(self.space).await.unwrap().main_thread;
        let text = format!("hello from {from}");
        let id = sender.send_text(self.space, thread, text).await.unwrap();
        let client = &self.clients[from];
        client.wait_accepted(id, sdk::WAIT).await.unwrap();
        let message = sender.sent_ref(id).await.unwrap();
        for reader in to {
            let endpoint = &self.members[*reader].endpoint;
            let read = async || endpoint.body(message).await;
            for _ in 0..400 {
                if read().await.is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            if let Err(error) = read().await {
                panic!(
                    "{reader} does not read {message:?} of {from}: {error:?}\nclient of {reader}: {:?}\nclient of {from}: {:?}\n{reader} has {:#?}\n{from} has {:#?}",
                    self.clients[*reader].status().borrow().clone(),
                    client.status().borrow().clone(),
                    endpoint.space_info(self.space).await,
                    sender.space_info(self.space).await,
                );
            }
        }
    }
    /// Give `who` another device, which takes the next place in the team's members and shows itself
    /// at the broker.
    async fn link(&mut self, who: usize, seed: u64) -> usize {
        let device = self.link_unseen(who, seed).await;
        self.pass(device).await.unwrap();
        device
    }
    /// As [`Self::link`], with a device that has shown nobody its introduction card yet.
    async fn link_unseen(&mut self, who: usize, seed: u64) -> usize {
        let device = self.members[who].link_device(&self.world.pki, seed).await;
        self.logged(who, device).await
    }
    /// `device` of `who` takes the next place in the team's members, and the log names it.
    async fn logged(&mut self, who: usize, device: Member) -> usize {
        let mut devices = Vec::new();
        for member in self
            .members
            .iter()
            .filter(|m| m.principal == self.members[who].principal)
            .chain([&device])
        {
            devices.push(
                member
                    .endpoint
                    .identity()
                    .await
                    .unwrap()
                    .certificate
                    .statement,
            );
        }
        let credential = &device.facts.credential.statement;
        self.world
            .broker
            .kt_append(
                rtk_kt::LookupIdentifier::Principal(device.principal),
                rtk_kt::KtEntry {
                    principal: device.principal,
                    devices,
                    custodian_keys: Vec::new(),
                    credentials: vec![credential.clone()],
                    controller_set: credential.controller_set.clone(),
                    attributes: Vec::new(),
                },
                self.world.pki.now(),
            )
            .await
            .unwrap();
        let client = connect(&self.world, &device).await;
        self.members.push(device);
        self.clients.push(client);
        self.members.len() - 1
    }
    /// Everybody here reads anew what the log says of everybody. A daemon does so by itself;
    /// these passes have no log to ask.
    async fn consult_log(&self) {
        for subject in &self.members {
            let devices = |member: &&Member| member.principal == subject.principal;
            let longest = self.members.iter().filter(devices);
            let mut facts = longest
                .max_by_key(|member| member.facts.chain.len())
                .unwrap()
                .facts
                .clone();
            facts.kt.push(self.world.pki.kt_current(subject.principal));
            for member in &self.members {
                let endpoint = &member.endpoint;
                endpoint.record_principal(facts.clone()).await.unwrap();
            }
        }
    }
    /// End the process of `who` and start it again.
    async fn restart(&mut self, who: usize) {
        close_broker_client(self.clients.remove(who)).await;
        self.members[who].reopen(&self.world.pki).await;
        let client = connect(&self.world, &self.members[who]).await;
        self.clients.insert(who, client);
    }
    async fn close(self) {
        for client in self.clients {
            close_broker_client(client).await;
        }
        self.world.broker.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn strangers_join_a_team_and_talk() {
    let _serial = FAILPOINTS.lock().await;
    let team = Team::new(7301, 3).await;
    team.invite(ALICE, BOB).await;
    assert_eq!(team.settled(ALICE, BOB).await, IntroductionStatus::Accepted);
    team.until("Bob's join", async || team.is_in(BOB).await)
        .await;
    team.say(BOB, &[ALICE]).await;

    // Carol and Bob never met either.
    team.invite(ALICE, CAROL).await;
    assert_eq!(
        team.settled(ALICE, CAROL).await,
        IntroductionStatus::Accepted
    );
    team.until("Carol's join", async || team.is_in(CAROL).await)
        .await;
    for who in [ALICE, BOB, CAROL] {
        team.until("three members", async || team.size(who).await == 3)
            .await;
    }
    team.say(CAROL, &[ALICE, BOB]).await;
    team.say(ALICE, &[BOB, CAROL]).await;
    team.close().await;
}

/// The invitee's controller sees who invites it, to what, and with which label. Whether it says no
/// or its manifest did, the inviter reads the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_controller_decides_and_a_refusal_says_no_more_than_that() {
    let _serial = FAILPOINTS.lock().await;
    let team = Team::new(7311, 3).await;
    team.answer(BOB, ConsentAction::Admission, ConsentDecision::Ask)
        .await;
    team.answer(CAROL, ConsentAction::Admission, ConsentDecision::Deny)
        .await;
    let bob = &team.members[BOB].endpoint;
    team.members[ALICE]
        .endpoint
        .invite_member(
            team.space,
            team.members[BOB].principal,
            Some("join us".into()),
        )
        .await
        .unwrap();
    team.invite(ALICE, CAROL).await;
    team.until("Bob's airlock", async || {
        !bob.airlock().await.unwrap().is_empty()
    })
    .await;
    let item = bob.airlock().await.unwrap().remove(0);
    let policy = team.members[ALICE].endpoint.managed_policy(team.space);
    let policy = policy.await.unwrap();
    assert_eq!(item.inviter, team.members[ALICE].principal);
    assert_eq!(item.space, team.space);
    assert_eq!(item.label, policy.label);
    assert_eq!(item.name, policy.name);
    assert_eq!(item.note.as_deref(), Some("join us"));
    assert!(item.introduction && !item.direct);
    let shown = bob.proposal(item.proposal).await.unwrap().text;
    assert!(shown.contains(&policy.label.to_string()), "{shown}");
    assert!(
        !shown.contains("join us"),
        "a peer's words are not rendered"
    );
    assert_eq!(
        team.status(ALICE, BOB).await,
        Some(IntroductionStatus::Pending)
    );

    bob.decline_from_airlock(team.space).await.unwrap();
    let declined = IntroductionStatus::Ended(Outcome::DeclinedByRecipientPolicy);
    assert_eq!(team.settled(ALICE, BOB).await, declined);
    assert_eq!(team.settled(ALICE, CAROL).await, declined);

    // It is asked again, and now its controller accepts.
    team.invite(ALICE, BOB).await;
    team.until("Bob's airlock", async || {
        !bob.airlock().await.unwrap().is_empty()
    })
    .await;
    sdk::accept_from_airlock(&team.members[BOB], team.space).await;
    assert_eq!(team.settled(ALICE, BOB).await, IntroductionStatus::Accepted);
    team.until("Bob's join", async || team.is_in(BOB).await)
        .await;
    assert_eq!(team.size(ALICE).await, 2);
    team.close().await;
}

/// Who refuses contact with strangers is not reached by a stranger's invitation to a group either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_principal_closed_to_strangers_is_not_added_by_one() {
    let _serial = FAILPOINTS.lock().await;
    let team = Team::new(7321, 2).await;
    team.answer(BOB, ConsentAction::Contact, ConsentDecision::Deny)
        .await;
    team.invite(ALICE, BOB).await;
    assert_eq!(
        team.settled(ALICE, BOB).await,
        IntroductionStatus::Ended(Outcome::DeclinedByRecipientPolicy)
    );
    assert!(!team.is_in(BOB).await);
    team.close().await;
}

/// Bob consents, and then Alice withdraws: his consent admits nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withdrawn_invitation_admits_nobody() {
    let _serial = FAILPOINTS.lock().await;
    let team = Team::new(7331, 3).await;
    let alice = &team.members[ALICE].endpoint;
    team.answer(CAROL, ConsentAction::Admission, ConsentDecision::Ask)
        .await;
    team.invite(ALICE, BOB).await;
    team.invite(ALICE, CAROL).await;
    team.pass(ALICE).await.unwrap();
    team.pass(BOB).await.unwrap();
    team.pass(CAROL).await.unwrap();
    let carol = &team.members[CAROL].endpoint;
    assert_eq!(carol.airlock().await.unwrap().len(), 1);
    for whom in [BOB, CAROL] {
        let principal = team.members[whom].principal;
        alice
            .withdraw_invitation(team.space, principal)
            .await
            .unwrap();
        assert_eq!(team.status(ALICE, whom).await, None);
    }
    for _ in 0..5 {
        for who in [ALICE, BOB, CAROL] {
            team.pass(who).await.unwrap();
        }
    }
    assert!(!team.is_in(BOB).await);
    assert_eq!(team.size(ALICE).await, 1);
    assert!(carol.airlock().await.unwrap().is_empty());
    // There is nothing left to withdraw, and Bob can be invited again.
    let again = alice.withdraw_invitation(team.space, team.members[BOB].principal);
    assert_eq!(again.await.unwrap_err().outcome(), Outcome::NotFound);
    team.invite(ALICE, BOB).await;
    assert_eq!(team.settled(ALICE, BOB).await, IntroductionStatus::Accepted);
    team.close().await;
}

/// Every reply of the broker is lost once, and the process that waited for it starts again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_at_any_step_costs_nobody_the_space() {
    let _serial = FAILPOINTS.lock().await;
    let mut team = Team::new(7341, 2).await;
    team.invite(ALICE, BOB).await;
    let mut lost = 0;
    let mut steps = Vec::new();
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        for who in [ALICE, BOB] {
            failpoints::set(STEP, Action::Error);
            let step = team.pass(who).await;
            failpoints::remove(STEP);
            steps.push(format!("{who}: {step:?}"));
            if step.is_err_and(|error| matches!(error, rtk_sdk::SdkError::Failpoint(_))) {
                lost += 1;
                team.restart(who).await;
                let _ = team.pass(who).await;
            }
        }
        if team.is_in(BOB).await
            && team.status(ALICE, BOB).await == Some(IntroductionStatus::Accepted)
        {
            break;
        }
    }
    // The invitation, the answer, the Welcome and the end.
    assert!(lost >= 4, "{lost} replies were lost: {steps:#?}");
    team.until("Bob's join", async || team.is_in(BOB).await)
        .await;
    assert_eq!(team.settled(ALICE, BOB).await, IntroductionStatus::Accepted);
    team.say(BOB, &[ALICE]).await;
    team.close().await;
}

/// The inviter is away for longer than a join-consent lasts, and then the invitee is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn either_side_may_be_away_for_hours() {
    let _serial = FAILPOINTS.lock().await;
    let start = SystemClock.now().as_millis() - DurationMs::from_days(1).as_millis();
    let clock = Arc::new(ManualClock::new(Timestamp::from_millis(start)));
    let team = Team::new_on(clock.clone(), 7351, 2).await;
    let refresh = async |position| {
        for member in &team.members {
            let feeds = team.world.pki.feeds(position);
            member.endpoint.apply_feeds(feeds).await.unwrap();
        }
        team.consult_log().await;
    };
    team.invite(ALICE, BOB).await;
    team.pass(ALICE).await.unwrap();
    team.pass(BOB).await.unwrap();
    clock.advance(DurationMs::from_mins(90));
    refresh(2).await;
    // The consent lapsed meanwhile: it admits nobody, and Bob signs it again when he is there.
    for _ in 0..20 {
        let _ = team.pass(ALICE).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(team.size(ALICE).await, 1);
    team.pass(BOB).await.unwrap();
    for _ in 0..100 {
        let _ = team.pass(ALICE).await;
        if team.size(ALICE).await == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(team.size(ALICE).await, 2);
    clock.advance(DurationMs::from_mins(150));
    refresh(3).await;
    team.until("Bob's join", async || team.is_in(BOB).await)
        .await;
    team.say(BOB, &[ALICE]).await;
    team.close().await;
}

/// A daemon that ran for a while without doing anything else holds stale authority. It reads what
/// counts now before it admits somebody, and does not wait for a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_inviter_that_was_idle_admits_all_the_same() {
    let _serial = FAILPOINTS.lock().await;
    let start = SystemClock.now().as_millis() - DurationMs::from_hours(1).as_millis();
    let clock = Arc::new(ManualClock::new(Timestamp::from_millis(start)));
    let team = Team::new_on(clock.clone(), 7491, 2).await;
    clock.advance(DurationMs::from_mins(20));
    let alice = &team.members[ALICE].endpoint;
    assert!(alice.require_fresh_authority().await.is_err());
    team.invite(ALICE, BOB).await;
    assert_eq!(team.settled(ALICE, BOB).await, IntroductionStatus::Accepted);
    team.until("Bob's join", async || team.is_in(BOB).await)
        .await;
    team.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_expired_invitation_admits_nobody() {
    let _serial = FAILPOINTS.lock().await;
    let window = DurationMs::from_days(15);
    let start = SystemClock.now().as_millis() - window.as_millis();
    let clock = Arc::new(ManualClock::new(Timestamp::from_millis(start)));
    let team = Team::new_on(clock.clone(), 7361, 2).await;
    team.answer(BOB, ConsentAction::Admission, ConsentDecision::Ask)
        .await;
    team.invite(ALICE, BOB).await;
    team.pass(ALICE).await.unwrap();
    team.pass(BOB).await.unwrap();
    let bob = &team.members[BOB];
    let confirmation = sdk::confirm_airlock(bob, team.space).await;
    clock.advance(window);
    let late = bob
        .endpoint
        .accept_from_airlock(team.space, confirmation)
        .await;
    assert_eq!(late.unwrap_err().outcome(), Outcome::NotFound);
    for _ in 0..3 {
        let _ = team.pass(ALICE).await;
        let _ = team.pass(BOB).await;
    }
    assert_eq!(team.status(ALICE, BOB).await, None);
    assert_eq!(team.size(ALICE).await, 1);
    assert!(!team.is_in(BOB).await);
    team.close().await;
}

/// Bob's manifest turns against it after he consented and was added: he reads nothing of the
/// Welcome, and his device leaves the group again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_welcome_takes_the_device_out_again() {
    let _serial = FAILPOINTS.lock().await;
    let team = Team::new(7371, 2).await;
    team.invite(ALICE, BOB).await;
    team.pass(ALICE).await.unwrap();
    team.pass(BOB).await.unwrap();
    team.pass(ALICE).await.unwrap();
    assert_eq!(team.size(ALICE).await, 2, "Bob's device was added");
    team.answer(BOB, ConsentAction::Admission, ConsentDecision::Deny)
        .await;
    // His refusal arrives and he does not hear so. Whatever he says next, before Alice looks, does
    // not hide it.
    failpoints::set(STEP, Action::Error);
    let lost = team.pass(BOB).await;
    failpoints::remove(STEP);
    assert!(matches!(lost, Err(rtk_sdk::SdkError::Failpoint(_))));
    team.pass(BOB).await.unwrap();
    team.until("the removal", async || team.size(ALICE).await == 1)
        .await;
    assert!(!team.is_in(BOB).await);
    team.until("an end", async || {
        team.status(ALICE, BOB).await
            == Some(IntroductionStatus::Ended(
                Outcome::DeclinedByRecipientPolicy,
            ))
    })
    .await;
    team.close().await;
}

/// §4.1. Carol's device has the number of Bob's, who is in the space. Her refusal is hers: it takes
/// her device out again and leaves his.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_welcome_leaves_the_other_holder_of_the_number() {
    let _serial = FAILPOINTS.lock().await;
    let mut team = Team::new(7391, 1).await;
    team.world.pki.same_number = Some([66; 16]);
    for seed in [7392, 7393] {
        let (member, client) = enter(&team.world, seed).await;
        team.members.push(member);
        team.clients.push(client);
    }
    assert_eq!(team.members[BOB].device, team.members[CAROL].device);
    team.let_bob_in().await;
    team.until("Bob to join", async || team.is_in(BOB).await)
        .await;

    // A list of device numbers shows one for the two of them.
    let inside = async || {
        let info = team.members[ALICE].endpoint.space_info(team.space).await;
        info.unwrap().members
    };
    let [alice, bob, carol] = [ALICE, BOB, CAROL].map(|who| team.members[who].principal);
    team.invite(ALICE, CAROL).await;
    team.pass(ALICE).await.unwrap();
    team.pass(CAROL).await.unwrap();
    team.until_alone(ALICE, async || inside().await.contains(&carol))
        .await;
    team.pass(ALICE).await.unwrap();
    team.answer(CAROL, ConsentAction::Admission, ConsentDecision::Deny)
        .await;
    team.until("the removal", async || !inside().await.contains(&carol))
        .await;
    assert!(!team.is_in(CAROL).await);
    assert_eq!(inside().await, [alice, bob].into());
    let text = team.members[BOB].endpoint.space_info(team.space).await;
    let text = team.members[BOB].endpoint.send_text(
        team.space,
        text.unwrap().main_thread,
        "still here".into(),
    );
    let sent = team.clients[BOB].wait_accepted(text.await.unwrap(), sdk::WAIT);
    sent.await.unwrap();
    team.close().await;
}

/// The offer has expired locally, but the broker still has the signed answer about the Add.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_after_the_invitation_deadline_still_removes_the_device() {
    let _serial = FAILPOINTS.lock().await;
    let window = DurationMs::from_secs(10);
    let start = SystemClock.now().as_millis() - window.as_millis();
    let clock = Arc::new(ManualClock::new(Timestamp::from_millis(start)));
    let team = Team::new_on(clock.clone(), 7771, 2).await;
    let alice = &team.members[ALICE].endpoint;
    let mut settings = alice.operational_defaults().await.unwrap();
    settings.airlock_window = window;
    alice
        .configure_operational_defaults(settings)
        .await
        .unwrap();
    team.let_bob_in().await;
    team.answer(BOB, ConsentAction::Admission, ConsentDecision::Deny)
        .await;
    clock.advance(window);
    team.pass(BOB).await.unwrap();
    assert_eq!(team.size(ALICE).await, 2);
    team.until("the late refusal to take effect", async || {
        team.size(ALICE).await == 1
    })
    .await;
    assert!(!team.is_in(BOB).await);
    team.close().await;
}

/// How far the clock of a machine is behind for which Alice's credential, made some seconds ago, is
/// not valid yet.
const BEHIND: i64 = -30_000;

/// Bob's clock is behind by less than the minute that holds everywhere, so what he is handed is dated
/// ahead of it. He waits for that time and comes in: when he is invited, and when he is welcomed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_whose_clock_is_a_little_behind_waits_and_joins() {
    let _serial = FAILPOINTS.lock().await;
    for (seed, at_the_welcome) in [(7701, false), (7711, true)] {
        let clock = sdk::OffClock::new(0);
        let team = Team::with_bob_on(&clock, seed).await;
        match at_the_welcome {
            true => team.let_bob_in().await,
            false => {
                team.invite(ALICE, BOB).await;
                team.pass(ALICE).await.unwrap();
            }
        }
        clock.set(BEHIND);
        for _ in 0..3 {
            let waits = team.pass(BOB).await;
            assert!(
                matches!(waits, Err(rtk_sdk::SdkError::DatedAhead)),
                "{waits:?}"
            );
        }
        // As far behind as before, once that time has come by it.
        clock.set(-1_000);
        team.until("Bob's join", async || team.is_in(BOB).await)
            .await;
        assert_eq!(team.settled(ALICE, BOB).await, IntroductionStatus::Accepted);
        team.close().await;
    }
}

/// Bob's clock is behind by more than that. He is told that the clocks are apart, and nothing he sees
/// by such a clock says that he does not want to join: Alice is told that he is not known to have
/// joined, nobody removes him, and he comes in once his clock is right.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_whose_clock_is_wrong_is_told_and_not_removed() {
    let _serial = FAILPOINTS.lock().await;
    for (seed, behind) in [(7721, -300_000), (7731, -7_200_000)] {
        let clock = sdk::OffClock::new(0);
        let team = Team::with_bob_on(&clock, seed).await;
        team.let_bob_in().await;
        clock.set(behind);
        for _ in 0..3 {
            let told = team.pass(BOB).await.unwrap_err();
            assert!(matches!(told, rtk_sdk::SdkError::ClocksApart), "{told:?}");
        }
        team.nobody_goes().await;
        let accepted = Some((IntroductionStatus::Accepted, false));
        assert_eq!(team.told(ALICE, BOB).await, accepted);
        assert_eq!(team.unheard(ALICE, BOB).await, [team.members[BOB].device]);
        clock.set(0);
        team.until("Bob's join", async || team.is_in(BOB).await)
            .await;
        team.until("his word", async || {
            team.unheard(ALICE, BOB).await.is_empty()
        })
        .await;
        team.close().await;
    }
}

/// Bob's rules allow others to add him until a day next month, and his clock jumps past it while he is
/// online. By that clock his rules forbid it, and when he was added they did not: nobody removes him.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_whose_clock_jumps_past_the_end_of_a_rule_is_not_removed() {
    let _serial = FAILPOINTS.lock().await;
    let clock = sdk::OffClock::new(0);
    let team = Team::with_bob_on(&clock, 7741).await;
    team.let_bob_in().await;
    let bob = &team.members[BOB];
    let held = bob.endpoint.consent_manifest(bob.principal).await;
    let rules = held.unwrap().unwrap().statement.rules;
    let ends = rules.iter().filter_map(ConsentRule::expiry).max().unwrap();
    let past = ends.saturating_since(SystemClock.now()).as_millis() + 1_000;
    clock.set(i64::try_from(past).unwrap());
    let _ = team.pass(BOB).await.unwrap_err();
    team.nobody_goes().await;
    assert_eq!(team.unheard(ALICE, BOB).await, [bob.device]);
    clock.set(0);
    team.until("Bob's join", async || team.is_in(BOB).await)
        .await;
    team.close().await;
}

/// Bob let nobody add him for a moment, and accepted Alice's invitation by hand when that was over.
/// Then his clock falls back by less than the minute that holds everywhere, into that moment. When he
/// was added nothing forbade it: nobody removes him.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_whose_clock_falls_back_before_the_end_of_a_rule_is_not_removed() {
    let _serial = FAILPOINTS.lock().await;
    let clock = sdk::OffClock::new(0);
    let team = Team::with_bob_on(&clock, 7751).await;
    let bob = &team.members[BOB];
    let held = bob.endpoint.consent_manifest(bob.principal).await;
    let mut next = held.unwrap().unwrap().statement;
    // All that Alice's card says is older than that by then.
    let ends = SystemClock.now().saturating_add(DurationMs::from_secs(3));
    let deny = ConsentDecision::Deny;
    next.rules
        .push(rule(ConsentAction::Admission, deny, Some(ends)));
    team.narrow(BOB, next).await;
    tokio::time::sleep(Duration::from_millis(3_500)).await;

    team.invite(ALICE, BOB).await;
    team.pass(ALICE).await.unwrap();
    team.pass(BOB).await.unwrap();
    sdk::accept_from_airlock(bob, team.space).await;
    team.pass(BOB).await.unwrap();
    team.until_alone(ALICE, async || team.size(ALICE).await == 2)
        .await;
    team.pass(ALICE).await.unwrap();
    // It stands still a second before the end while his device looks.
    for _ in 0..5 {
        let since = SystemClock.now().saturating_since(ends).as_millis();
        clock.set(-i64::try_from(since).unwrap() - 1_000);
        let _ = team.pass(BOB).await.unwrap_err();
    }
    clock.set(0);
    team.nobody_goes_by(&[ALICE]).await;
    assert!(!team.is_in(BOB).await);
    team.until("Bob's join", async || team.is_in(BOB).await)
        .await;
    team.close().await;
}

/// Bob refuses his Welcome, and his removal is made in an epoch that another member's commit ended.
/// The broker refuses it, and Alice's device removes him in the next one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_welcome_takes_the_device_out_although_another_commit_came_first() {
    let _serial = FAILPOINTS.lock().await;
    let team = Team::new(7501, 4).await;
    for whom in [CAROL, DAVE] {
        team.invite(ALICE, whom).await;
        team.until("a join", async || team.is_in(whom).await).await;
        team.settled(ALICE, whom).await;
    }
    team.give(CAROL, &["read", "send", "invite", "remove", "space:admin"])
        .await;
    team.invite(ALICE, BOB).await;
    team.pass(ALICE).await.unwrap();
    team.pass(BOB).await.unwrap();
    team.until_alone(ALICE, async || team.size(ALICE).await == 4)
        .await;
    team.pass(ALICE).await.unwrap();
    let sees_bob = async || team.size(CAROL).await == 4;
    sdk::eventually(&team.members[CAROL].endpoint, sees_bob).await;
    team.answer(BOB, ConsentAction::Admission, ConsentDecision::Deny)
        .await;
    team.pass(BOB).await.unwrap();
    team.pass_overtaken().await;
    let declined = IntroductionStatus::Ended(Outcome::DeclinedByRecipientPolicy);
    assert_eq!(team.told(ALICE, BOB).await, Some((declined.clone(), true)));
    team.until("Bob's removal", async || team.size(ALICE).await == 2)
        .await;
    team.until("the end", async || {
        team.told(ALICE, BOB).await == Some((declined.clone(), false))
    })
    .await;
    assert!(!team.is_in(BOB).await);
    team.close().await;
}

/// Bob was invited by a member that may not remove anybody, was added and refused his Welcome. That
/// member is told that his device is in the space still, until an administrator took it out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_its_inviter_may_not_remove_is_shown_until_it_is_out() {
    let _serial = FAILPOINTS.lock().await;
    let team = Team::new(7511, 3).await;
    team.invite(ALICE, CAROL).await;
    team.until("Carol's join", async || team.is_in(CAROL).await)
        .await;
    team.settled(ALICE, CAROL).await;
    team.give(CAROL, &["read", "send", "invite"]).await;
    let (carol, bob) = (&team.members[CAROL].endpoint, team.members[BOB].principal);
    let may_invite = async || carol.invite(team.space, bob).await.is_ok();
    sdk::eventually(carol, may_invite).await;
    team.invite(CAROL, BOB).await;
    team.pass(CAROL).await.unwrap();
    team.pass(BOB).await.unwrap();
    team.until_alone(CAROL, async || team.size(CAROL).await == 3)
        .await;
    team.pass(CAROL).await.unwrap();
    team.answer(BOB, ConsentAction::Admission, ConsentDecision::Deny)
        .await;
    team.pass(BOB).await.unwrap();
    for _ in 0..3 {
        team.pass(CAROL).await.unwrap();
    }
    let declined = IntroductionStatus::Ended(Outcome::DeclinedByRecipientPolicy);
    let told = Some((declined.clone(), true));
    assert_eq!(team.told(CAROL, BOB).await, told);
    let sees_bob = async || team.size(ALICE).await == 3;
    sdk::eventually(&team.members[ALICE].endpoint, sees_bob).await;
    let admin = &team.members[ALICE].endpoint;
    sdk::eventually(admin, || async {
        admin
            .space_info(team.space)
            .await
            .unwrap()
            .member_classes
            .iter()
            .any(|m| {
                m.principal == bob
                    && m.join_notice
                        .as_ref()
                        .is_some_and(|notice| notice.contains("Not joined"))
            })
    })
    .await;
    assert!(
        team.members[BOB]
            .endpoint
            .admission_notice(None)
            .await
            .unwrap()
            .unwrap()
            .contains("fresh invitation")
    );
    team.pass(ALICE).await.unwrap();

    let told = Some((declined, false));
    team.until("the end", async || team.told(CAROL, BOB).await == told)
        .await;
    assert_eq!(team.size(CAROL).await, 2);
    assert!(
        carol
            .admission_notice(Some(team.space))
            .await
            .unwrap()
            .unwrap()
            .contains(&format!("rtk invite {} {bob}", team.space))
    );
    team.close().await;
}

/// Alice has read that Bob refused, and his removal did not go through. He thinks better of it and
/// she invites him again: his device is taken out first, that removal does not end what she decided
/// after it, and he comes in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invitation_made_while_a_device_that_refused_is_still_in_counts() {
    let _serial = FAILPOINTS.lock().await;
    let clock = earlier();
    let team = Team::new_on(clock.clone(), 7591, 4).await;
    for whom in [CAROL, DAVE] {
        team.invite(ALICE, whom).await;
        team.until("a join", async || team.is_in(whom).await).await;
        team.settled(ALICE, whom).await;
    }
    team.give(CAROL, &["read", "send", "invite", "remove", "space:admin"])
        .await;
    team.invite(ALICE, BOB).await;
    team.pass(ALICE).await.unwrap();
    team.pass(BOB).await.unwrap();
    team.until_alone(ALICE, async || team.size(ALICE).await == 4)
        .await;
    team.pass(ALICE).await.unwrap();
    let sees_bob = async || team.size(CAROL).await == 4;
    sdk::eventually(&team.members[CAROL].endpoint, sees_bob).await;
    team.refuse_for_an_hour(BOB).await;
    team.pass(BOB).await.unwrap();
    team.pass_overtaken().await;
    assert!(team.told(ALICE, BOB).await.unwrap().1);
    team.long_enough(&clock).await;
    team.invite(ALICE, BOB).await;
    assert_eq!(
        team.told(ALICE, BOB).await,
        Some((IntroductionStatus::Pending, true))
    );
    let asked = async || team.is_asked(BOB).await;
    team.until("the question", asked).await;
    sdk::accept_from_airlock(&team.members[BOB], team.space).await;
    team.until("Bob's join", async || team.is_in(BOB).await)
        .await;
    assert_eq!(team.settled(ALICE, BOB).await, IntroductionStatus::Accepted);
    team.say(BOB, &[ALICE]).await;
    team.close().await;
}

/// The parts of a step of an invitation, as whoever carries it can put them together.
#[path = "common/introduction_wire.rs"]
mod forged;

impl Team {
    /// Whoever carries the steps of an invitation puts `handoff` in place of Bob's answer to Alice:
    /// both cards are public. What it holds is made from the name of the invitation.
    async fn put_in(&self, handoff: impl FnOnce(IntroductionId) -> rtk_sdk::JoinHandoff) {
        use rtk_broker::wire::{
            Accepted, IntroductionCardRead, IntroductionCards, IntroductionList, IntroductionStep,
            IntroductionSubmit, Introductions,
        };
        let client = &self.clients[BOB];
        let [alice, bob] = [ALICE, BOB].map(|who| self.members[who].principal);
        let card = async |principal| {
            let read = IntroductionCardRead { principal };
            let cards: IntroductionCards = client.request(&read, sdk::WAIT).await.unwrap();
            rtk_codec::from_slice::<forged::Card>(&cards.cards[0].1).unwrap()
        };
        let listed: Introductions = client
            .request(&IntroductionList {}, sdk::WAIT)
            .await
            .unwrap();
        let id = listed.introductions[0].id;
        let aad = rtk_codec::to_vec(&(id, bob, alice)).unwrap();
        let key = rtk_crypto::AeadKey::from_bytes(zeroize::Zeroizing::new([7; 32]));
        let nonce = rtk_crypto::AeadNonce([7; 12]);
        let step = forged::Step {
            card: card(bob).await,
            handoff: handoff(id),
        };
        let to = card(alice).await.key.statement;
        let info = b"ratatoskr.introduction";
        let share = rtk_crypto::hpke_seal(&to.key, info, &aad, key.expose_secret()).unwrap();
        let sealed = forged::Sealed {
            shares: [(to.device, share)].into(),
            nonce: nonce.0,
            body: key
                .seal(&nonce, &aad, &rtk_codec::to_vec(&step).unwrap())
                .unwrap(),
        };
        let refusal = IntroductionSubmit {
            recipient: bob,
            id,
            step: IntroductionStep::Refuse(rtk_codec::to_vec(&sealed).unwrap().into()),
        };
        let _: Accepted = client.request(&refusal, sdk::WAIT).await.unwrap();
    }
}

/// Whoever carries the steps of an invitation has all that a refusal of an earlier version was made
/// of. Such a one ends the invitation, and nobody is removed for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_that_the_device_did_not_sign_removes_nobody() {
    let _serial = FAILPOINTS.lock().await;
    let team = Team::new(7601, 2).await;
    team.let_bob_in().await;
    team.put_in(|_| rtk_sdk::JoinHandoff::Declined).await;

    let declined = IntroductionStatus::Ended(Outcome::DeclinedByRecipientPolicy);
    team.until_alone(ALICE, async || {
        team.told(ALICE, BOB).await == Some((declined.clone(), false))
    })
    .await;
    team.nobody_goes().await;
    assert_eq!(team.unheard(ALICE, BOB).await, [team.members[BOB].device]);
    team.close().await;
}

/// Bob's device is removed for a refusal that it signed over this very admission. One that somebody
/// else signed, or that it signed over another invitation, space or device, removes nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_a_refusal_that_the_device_signed_over_this_admission_removes_it() {
    use rtk_crypto::KeyStore as _;
    use rtk_sdk::WelcomeRefusal;
    type Case = (&'static str, usize, fn(&mut WelcomeRefusal));
    let _serial = FAILPOINTS.lock().await;
    let cases: [Case; 5] = [
        ("signed by Alice", ALICE, |_| {}),
        ("another invitation", BOB, |refusal| {
            refusal.introduction = IntroductionId::from_bytes([9; 16]);
        }),
        ("another space", BOB, |refusal| {
            refusal.space = SpaceId::from_bytes([9; 16]);
        }),
        ("another device", BOB, |refusal| {
            refusal.device = DeviceId::from_bytes([9; 16]);
        }),
        ("his own", BOB, |_| {}),
    ];
    for (index, (what, signer, change)) in cases.into_iter().enumerate() {
        let team = Team::new(7611 + 10 * index as u64, 2).await;
        team.let_bob_in().await;
        let (space, device) = (team.space, team.members[BOB].device);
        let key = team.members[signer]
            .keystore
            .signing_key(rtk_sdk::DEVICE_KEY);
        let key = key.unwrap().unwrap();
        team.put_in(|introduction| {
            let mut refusal = WelcomeRefusal {
                introduction,
                space,
                device,
            };
            change(&mut refusal);
            rtk_sdk::JoinHandoff::Refused(rtk_proto::Signed::sign(refusal, &key).unwrap())
        })
        .await;
        if what == "his own" {
            team.until_alone(ALICE, async || team.size(ALICE).await == 1)
                .await;
        } else {
            team.until_alone(ALICE, async || {
                matches!(
                    team.status(ALICE, BOB).await,
                    Some(IntroductionStatus::Ended(_))
                )
            })
            .await;
            assert!(!team.told(ALICE, BOB).await.unwrap().1, "{what}");
            team.nobody_goes().await;
            assert_eq!(team.unheard(ALICE, BOB).await, [device], "{what}");
        }
        team.close().await;
    }
}

/// Bob's device is added and then away until nobody can hand it its Welcome any more. Alice is told
/// that it is not known whether it joined, however often she invites him, and nothing takes it out
/// but her own word. After that he can be invited again, and comes in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn somebody_who_was_added_and_stayed_away_is_shown_until_a_person_decides() {
    let _serial = FAILPOINTS.lock().await;
    let clock = earlier();
    let mut team = Team::new_on(clock.clone(), 7441, 2).await;
    team.invite(ALICE, BOB).await;
    team.pass(ALICE).await.unwrap();
    team.pass(BOB).await.unwrap();
    team.until_alone(ALICE, async || team.size(ALICE).await == 2)
        .await;
    team.pass(ALICE).await.unwrap();
    let device = team.members[BOB].device;
    let accepted = Some(IntroductionStatus::Accepted);
    assert_eq!(team.status(ALICE, BOB).await, accepted);
    assert_eq!(team.unheard(ALICE, BOB).await, [device]);
    team.long_after(&clock).await;
    for _ in 0..2 {
        team.nobody_goes().await;
        assert_eq!(team.status(ALICE, BOB).await, accepted);
        assert_eq!(team.unheard(ALICE, BOB).await, [device]);
        team.invite(ALICE, BOB).await;
    }
    assert!(!team.is_in(BOB).await);

    team.remove(ALICE, BOB).await;
    sdk::eventually(&team.members[ALICE].endpoint, async || {
        team.size(ALICE).await == 1
    })
    .await;
    assert!(team.unheard(ALICE, BOB).await.is_empty());
    team.invite(ALICE, BOB).await;
    team.until("Bob's join", async || team.is_in(BOB).await)
        .await;
    assert_eq!(team.settled(ALICE, BOB).await, IntroductionStatus::Accepted);
    team.until("his word", async || {
        team.unheard(ALICE, BOB).await.is_empty()
    })
    .await;
    team.say(BOB, &[ALICE]).await;
    team.close().await;
}

/// Carol may invite and not remove. Bob was added by her and refused, an administrator took him out
/// and let him in again, of which his device has not heard yet. When Carol may remove members, her
/// device leaves him in: what he refused was another admission. He joins by this one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_was_let_in_again_is_not_removed_for_an_earlier_refusal() {
    let _serial = FAILPOINTS.lock().await;
    let clock = earlier();
    let mut team = Team::new_on(clock.clone(), 7541, 3).await;
    team.invite(ALICE, CAROL).await;
    team.until("Carol's join", async || team.is_in(CAROL).await)
        .await;
    team.settled(ALICE, CAROL).await;
    team.give(CAROL, &["read", "send", "invite"]).await;
    let (carol, bob) = (&team.members[CAROL].endpoint, team.members[BOB].principal);
    let may_invite = async || carol.invite(team.space, bob).await.is_ok();
    sdk::eventually(carol, may_invite).await;
    team.invite(CAROL, BOB).await;
    team.pass(CAROL).await.unwrap();
    team.pass(BOB).await.unwrap();
    team.until_alone(CAROL, async || team.size(CAROL).await == 3)
        .await;
    team.pass(CAROL).await.unwrap();
    team.refuse_for_an_hour(BOB).await;
    team.pass(BOB).await.unwrap();
    team.pass(CAROL).await.unwrap();
    assert!(team.told(CAROL, BOB).await.unwrap().1);

    // Carol's device is off while the others go on without it.
    let three = async |team: &Team| team.size(ALICE).await == 3;
    sdk::eventually(&team.members[ALICE].endpoint, async || three(&team).await).await;
    close_broker_client(team.clients.pop().unwrap()).await;
    team.remove(ALICE, BOB).await;
    let gone = async || team.size(ALICE).await == 2;
    sdk::eventually(&team.members[ALICE].endpoint, gone).await;
    team.long_enough(&clock).await;
    team.invite(ALICE, BOB).await;
    for _ in 0..100 {
        let _ = team.pass(ALICE).await;
        if three(&team).await {
            break;
        }
        let _ = team.pass(BOB).await;
        if team.is_asked(BOB).await {
            sdk::accept_from_airlock(&team.members[BOB], team.space).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // Bob's device is let in and has not said anything about it yet.
    assert!(three(&team).await && !team.is_in(BOB).await);
    sdk::confirm_growth(&team.members[ALICE], team.space).await;
    team.give(CAROL, &["read", "send", "invite", "remove", "space:admin"])
        .await;

    let client = connect(&team.world, &team.members[CAROL]).await;
    team.clients.push(client);
    let carol = &team.members[CAROL].endpoint;
    // She may remove members from here on: such a removal would be made.
    sdk::eventually(carol, async || {
        carol.check_space_administration(team.space).await.is_ok()
    })
    .await;
    team.nobody_goes_by(&[ALICE, CAROL]).await;
    assert!(!team.told(CAROL, BOB).await.is_some_and(|told| told.1));
    team.until("Bob's join", async || team.is_in(BOB).await)
        .await;
    team.say(BOB, &[ALICE, CAROL]).await;
    team.close().await;
}

/// Bob joins, and Alice's device is off until nobody can tell it so any more. She invites him again
/// and withdraws that, and only then reads what he wrote: he did join, and stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_joined_unnoticed_stays_when_a_later_invitation_is_withdrawn() {
    let _serial = FAILPOINTS.lock().await;
    let away = DurationMs::from_days(15);
    let start = SystemClock.now().as_millis() - away.as_millis();
    let clock = Arc::new(ManualClock::new(Timestamp::from_millis(start)));
    let mut team = Team::new_on(clock.clone(), 7551, 2).await;
    team.invite(ALICE, BOB).await;
    team.pass(ALICE).await.unwrap();
    team.pass(BOB).await.unwrap();
    team.until_alone(ALICE, async || team.size(ALICE).await == 2)
        .await;
    team.pass(ALICE).await.unwrap();
    team.until_alone(BOB, async || team.is_in(BOB).await).await;
    clock.advance(away);
    for who in [ALICE, BOB] {
        let feeds = team.world.pki.feeds(1);
        team.members[who].endpoint.apply_feeds(feeds).await.unwrap();
        team.restart(who).await;
    }
    team.consult_log().await;
    let _ = team.pass(ALICE).await;
    team.invite(ALICE, BOB).await;
    let (alice, bob) = (&team.members[ALICE].endpoint, team.members[BOB].principal);
    alice.withdraw_invitation(team.space, bob).await.unwrap();
    team.say(BOB, &[ALICE]).await;
    for _ in 0..10 {
        for who in [ALICE, BOB] {
            let _ = team.pass(who).await;
        }
    }
    assert!(team.is_in(BOB).await);
    assert_eq!(team.size(ALICE).await, 2);
    assert_eq!(team.told(ALICE, BOB).await, None);
    team.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invitation_stops_waiting_for_a_definitively_failed_removal() {
    let _serial = FAILPOINTS.lock().await;
    let mut team = Team::new(7521, 4).await;
    for who in [BOB, CAROL, DAVE] {
        team.invite(ALICE, who).await;
        team.until("join", async || team.is_in(who).await).await;
        team.settled(ALICE, who).await;
    }
    team.pass(ALICE).await.unwrap();
    team.give(CAROL, &["read", "send", "invite", "remove", "space:admin"])
        .await;
    let alice = &team.members[ALICE].endpoint;
    let carol = &team.members[CAROL].endpoint;
    sdk::eventually(carol, || async {
        team.at(CAROL).await == team.at(ALICE).await
    })
    .await;
    let remove = alice
        .queue_native_removal(team.space, team.members[BOB].device)
        .await
        .unwrap();
    team.invite(ALICE, BOB).await;
    assert_eq!(
        team.status(ALICE, BOB).await,
        Some(IntroductionStatus::Pending)
    );
    // Save the original permission in the layout used before leave tracking.
    let db = rusqlite::Connection::open(&team.members[ALICE].db).unwrap();
    let old: Vec<u8> = db
        .query_row(
            "SELECT value FROM sdk_records WHERE kind='admission-permission'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    // An inconclusive attempt keeps both the commit and the wait.
    let unavailable = Held::failing();
    let attempt = alice
        .commit_native_change(&team.clients[ALICE], remove)
        .await;
    drop(unavailable);
    assert_eq!(attempt.unwrap_err().outcome(), Outcome::Failed);
    assert!(alice.is_undecided(remove).await.unwrap());
    assert_eq!(
        team.status(ALICE, BOB).await,
        Some(IntroductionStatus::Pending)
    );
    // A different change wins. No other device is trying to remove Bob.
    let late = Held::unheard();
    team.remove(CAROL, DAVE).await;
    let refused = alice
        .commit_native_change(&team.clients[ALICE], remove)
        .await;
    drop(late);
    assert!(refused.is_err());
    sdk::eventually(alice, || async {
        matches!(
            alice.outbox_status(remove).await.unwrap(),
            rtk_sdk::OutboxStatus::Failed(_)
        ) && team.size(ALICE).await == 3
    })
    .await;
    assert!(team.is_in(BOB).await);
    assert_eq!(
        team.status(ALICE, BOB).await,
        Some(IntroductionStatus::Accepted)
    );
    // Older versions left the failed commit on disk in this permission.
    assert_eq!(
        db.execute(
            "UPDATE sdk_records SET value=?1 WHERE kind='admission-permission' AND value<>?1",
            [&old]
        )
        .unwrap(),
        1
    );
    drop(db);
    team.restart(ALICE).await;
    assert_eq!(team.settled(ALICE, BOB).await, IntroductionStatus::Accepted);
    team.close().await;
}

/// A missing outbox row by itself is not proof that somebody has left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_missing_removal_needs_the_roster_to_show_the_departure() {
    let _serial = FAILPOINTS.lock().await;
    let mut team = Team::new(7541, 2).await;
    team.invite(ALICE, BOB).await;
    team.until("join", async || team.is_in(BOB).await).await;
    team.settled(ALICE, BOB).await;
    team.pass(ALICE).await.unwrap();
    let alice = &team.members[ALICE].endpoint;
    let removal = alice
        .queue_native_removal(team.space, team.members[BOB].device)
        .await
        .unwrap();
    team.invite(ALICE, BOB).await;
    let db = rusqlite::Connection::open(&team.members[ALICE].db).unwrap();
    let old: Vec<u8> = db
        .query_row(
            "SELECT value FROM sdk_records WHERE kind='admission-permission'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let hide = "UPDATE sdk_records SET kind='held-index' WHERE kind='outbox-id' AND key=?1";
    assert_eq!(db.execute(hide, [&removal.0]).unwrap(), 1);
    assert_eq!(
        team.status(ALICE, BOB).await,
        Some(IntroductionStatus::Pending)
    );
    // Losing the group snapshot as well is still not evidence of departure.
    db.execute_batch(
        "CREATE TEMP TABLE original AS SELECT k, v FROM mls_kv;
                      UPDATE mls_kv SET v = x'7b';",
    )
    .unwrap();
    let _ = team.pass(ALICE).await;
    db.execute_batch("UPDATE mls_kv SET v = (SELECT v FROM original WHERE original.k = mls_kv.k);")
        .unwrap();
    assert!(!alice.sent_introductions().await.unwrap()[0].submitted);
    assert_eq!(
        db.execute(
            "UPDATE sdk_records SET kind='outbox-id' WHERE kind='held-index'",
            []
        )
        .unwrap(),
        1
    );
    alice
        .commit_native_change(&team.clients[ALICE], removal)
        .await
        .unwrap();
    sdk::eventually(alice, || async { team.size(ALICE).await == 1 }).await;
    assert_eq!(db.execute(hide, [&removal.0]).unwrap(), 1);
    assert_eq!(
        db.execute(
            "UPDATE sdk_records SET value=?1 WHERE kind='admission-permission'",
            [&old]
        )
        .unwrap(),
        1
    );
    drop(db);
    team.restart(ALICE).await;
    team.until("the return after removal", async || {
        team.is_in(BOB).await && team.size(ALICE).await == 2
    })
    .await;
    team.close().await;
}

/// The join acknowledgment is still at the broker when the invitation to return is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_join_acknowledgment_does_not_answer_a_return_invitation() {
    let _serial = FAILPOINTS.lock().await;
    for leave in [false, true] {
        let mut team = Team::new(7551, 2).await;
        team.let_bob_in().await;
        team.until_alone(BOB, async || team.is_in(BOB).await).await;
        let alice = &team.members[ALICE].endpoint;
        let bob = &team.members[BOB];
        let held = Held::failing();
        let removal = if leave {
            bob.endpoint.request_space_leave(team.space).await.unwrap();
            team.clients[BOB].flush();
            sdk::eventually(alice, || async {
                alice.is_departing(team.space, bob.principal).await.unwrap()
            })
            .await;
            None
        } else {
            Some(
                alice
                    .queue_native_removal(team.space, bob.device)
                    .await
                    .unwrap(),
            )
        };
        team.invite(ALICE, BOB).await;
        assert_eq!(
            team.status(ALICE, BOB).await,
            Some(IntroductionStatus::Pending)
        );
        drop(held);
        if let Some(id) = removal {
            alice
                .commit_native_change(&team.clients[ALICE], id)
                .await
                .unwrap();
        }
        sdk::eventually(alice, || async { team.size(ALICE).await == 1 }).await;
        team.restart(ALICE).await;
        team.until("return after the late acknowledgment", async || {
            team.size(ALICE).await == 2 && team.is_in(BOB).await
        })
        .await;
        team.close().await;
    }
}

/// Losing a race to remove a device cannot hide its signed refusal to join.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_welcome_refusal_survives_a_failed_removal() {
    let _serial = FAILPOINTS.lock().await;
    let team = Team::new(7581, 4).await;
    for whom in [CAROL, DAVE] {
        team.invite(ALICE, whom).await;
        team.until("a join", async || team.is_in(whom).await).await;
        team.settled(ALICE, whom).await;
    }
    team.give(CAROL, &["read", "send", "invite", "remove", "space:admin"])
        .await;
    team.let_bob_in().await;
    let carol = &team.members[CAROL].endpoint;
    sdk::eventually(carol, || async {
        team.at(CAROL).await == team.at(ALICE).await
    })
    .await;
    team.answer(BOB, ConsentAction::Admission, ConsentDecision::Deny)
        .await;
    team.pass(BOB).await.unwrap();
    let alice = &team.members[ALICE].endpoint;
    let removal = alice
        .queue_native_removal(team.space, team.members[BOB].device)
        .await
        .unwrap();
    team.invite(ALICE, BOB).await;
    let late = Held::unheard();
    team.remove(CAROL, DAVE).await;
    assert!(
        alice
            .commit_native_change(&team.clients[ALICE], removal)
            .await
            .is_err()
    );
    drop(late);
    sdk::eventually(alice, || async { team.size(ALICE).await == 3 }).await;
    team.until("removal of the device that refused", async || {
        team.size(ALICE).await == 2
    })
    .await;
    team.close().await;
}

/// The earlier Welcome was refused. Its answer belongs to the previous stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_welcome_refusal_does_not_end_a_return_invitation() {
    let _serial = FAILPOINTS.lock().await;
    let clock = earlier();
    let mut team = Team::new_on(clock.clone(), 7571, 3).await;
    team.let_bob_in().await;
    team.refuse_for_an_hour(BOB).await;
    team.pass(BOB).await.unwrap();
    let alice = &team.members[ALICE].endpoint;
    alice
        .end_invitations(team.space, team.members[BOB].principal)
        .await
        .unwrap();
    let removal = alice
        .queue_native_removal(team.space, team.members[BOB].device)
        .await
        .unwrap();
    team.invite(ALICE, BOB).await;
    assert_eq!(
        team.status(ALICE, BOB).await,
        Some(IntroductionStatus::Pending)
    );
    alice
        .commit_native_change(&team.clients[ALICE], removal)
        .await
        .unwrap();
    team.restart(ALICE).await;
    team.long_enough(&clock).await;
    team.until("another question", async || team.is_asked(BOB).await)
        .await;
    sdk::accept_from_airlock(&team.members[BOB], team.space).await;
    team.until("a new stay", async || team.is_in(BOB).await)
        .await;
    assert_eq!(team.settled(ALICE, BOB).await, IntroductionStatus::Accepted);
    team.close().await;
}

/// Membership before removal does not answer a later invitation while the card is unreadable.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_return_waits_for_current_device_card_after_removal() {
    let _serial = FAILPOINTS.lock().await;
    use rtk_broker::wire::{
        Accepted, IntroductionCardPublish, IntroductionCardRead, IntroductionCards,
    };
    let team = Team::new(7561, 2).await;
    team.invite(ALICE, BOB).await;
    team.until("join", async || team.is_in(BOB).await).await;
    team.settled(ALICE, BOB).await;
    team.pass(ALICE).await.unwrap();
    let alice = &team.members[ALICE].endpoint;
    let removal = alice
        .queue_native_removal(team.space, team.members[BOB].device)
        .await
        .unwrap();
    team.invite(ALICE, BOB).await;
    alice
        .commit_native_change(&team.clients[ALICE], removal)
        .await
        .unwrap();
    sdk::eventually(alice, || async { team.size(ALICE).await == 1 }).await;
    // Only an unreadable card is available after the removal. A later publication repairs it.
    let client = &team.clients[BOB];
    let cards: IntroductionCards = client
        .request(
            &IntroductionCardRead {
                principal: team.members[BOB].principal,
            },
            sdk::WAIT,
        )
        .await
        .unwrap();
    let publish = async |card| {
        let _: Accepted = client
            .request(&IntroductionCardPublish { card }, sdk::WAIT)
            .await
            .unwrap();
    };
    publish(vec![0]).await;
    let _ = team.pass(ALICE).await;
    assert_eq!(
        team.status(ALICE, BOB).await,
        Some(IntroductionStatus::Pending)
    );
    publish(cards.cards[0].1.to_vec()).await;
    team.until("return after card publication", async || {
        team.size(ALICE).await == 2 && team.is_in(BOB).await
    })
    .await;
    team.close().await;
}

/// Alice removes Bob, and invites him again before that removal left her device: the invitation is
/// what she decided last, so the removal does not end it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invitation_made_while_a_removal_is_under_way_counts() {
    let _serial = FAILPOINTS.lock().await;
    let team = Team::new(7481, 2).await;
    team.invite(ALICE, BOB).await;
    team.until("Bob's join", async || team.is_in(BOB).await)
        .await;
    team.settled(ALICE, BOB).await;
    team.pass(ALICE).await.unwrap();
    let alice = &team.members[ALICE].endpoint;
    let removal = alice
        .queue_native_removal(team.space, team.members[BOB].device)
        .await
        .unwrap();
    team.invite(ALICE, BOB).await;
    let committed = alice.commit_native_change(&team.clients[ALICE], removal);
    committed.await.unwrap();
    let bob = &team.members[BOB].endpoint;
    sdk::eventually(bob, || async { !team.is_in(BOB).await }).await;
    team.until("Bob's return", async || team.is_in(BOB).await)
        .await;
    team.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_return_waits_even_when_another_device_is_already_outside() {
    let _serial = FAILPOINTS.lock().await;
    let mut team = Team::new(7511, 2).await;
    team.invite(ALICE, BOB).await;
    team.until("Bob joins", async || team.is_in(BOB).await)
        .await;
    team.settled(ALICE, BOB).await;
    team.pass(ALICE).await.unwrap();
    let phone = team.link(BOB, 7519).await;
    team.consult_log().await;
    let alice = &team.members[ALICE].endpoint;
    let bob = team.members[BOB].principal;
    let nobody = Held::failing();
    team.members[BOB]
        .endpoint
        .request_space_leave(team.space)
        .await
        .unwrap();
    team.clients[BOB].flush();
    sdk::eventually(alice, || async {
        alice.is_departing(team.space, bob).await.unwrap()
    })
    .await;
    team.invite(ALICE, BOB).await;
    team.pass(ALICE).await.unwrap();
    let entries = alice.sent_introductions().await.unwrap();
    let sent = entries.iter().find(|s| s.recipient == bob).unwrap();
    assert!(!sent.submitted, "the invitation is for after Bob leaves");
    assert_eq!(sent.status, IntroductionStatus::Pending);
    drop(nobody);
    sdk::eventually(alice, || async { team.size(ALICE).await == 1 }).await;
    team.until("both devices return", async || {
        team.is_in(BOB).await && team.is_in(phone).await
    })
    .await;
    team.close().await;
}

/// Bob asks to leave with the one device he has in the space. His other one comes in by an earlier
/// invitation before anybody took the first out, and did not ask to leave. Alice invites him again:
/// once the first is out nothing is left to wait for, and it returns.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_return_does_not_wait_for_a_device_that_never_asked_to_leave() {
    let _serial = FAILPOINTS.lock().await;
    let clock = earlier();
    let mut team = Team::new_on(clock.clone(), 7531, 2).await;
    team.invite(ALICE, BOB).await;
    team.until("Bob joins", async || team.is_in(BOB).await)
        .await;
    team.settled(ALICE, BOB).await;
    team.pass(ALICE).await.unwrap();
    let phone = team.link(BOB, 7539).await;
    team.consult_log().await;
    let alice = &team.members[ALICE].endpoint;
    let bob = team.members[BOB].principal;
    // The phone answered, and Alice's device has not read that yet.
    team.invite(ALICE, BOB).await;
    team.pass(ALICE).await.unwrap();
    team.pass(phone).await.unwrap();
    let nobody = Held::failing();
    team.members[BOB]
        .endpoint
        .request_space_leave(team.space)
        .await
        .unwrap();
    team.clients[BOB].flush();
    sdk::eventually(alice, || async {
        alice.is_departing(team.space, bob).await.unwrap()
    })
    .await;
    // Wait for the recorded refusal. Keep the retry clock still until the phone is in.
    sdk::eventually(alice, || async {
        rusqlite::Connection::open(&team.members[ALICE].db).unwrap()
            .query_row("SELECT EXISTS(SELECT 1 FROM sdk_records WHERE kind='incoming-space-leave-refused')", [], |row| row.get::<_, bool>(0)).unwrap()
    }).await;
    team.say(ALICE, &[]).await;
    drop(nobody);
    team.until_alone(ALICE, async || team.size(ALICE).await == 3)
        .await;
    let nobody = Held::failing();
    team.until("the phone joins", async || team.is_in(phone).await)
        .await;
    for _ in 0..10 {
        let _ = team.pass(phone).await;
        let _ = team.pass(ALICE).await;
    }
    assert_eq!(
        team.size(ALICE).await,
        3,
        "arrangement: the first is in still"
    );
    assert!(alice.is_departing(team.space, bob).await.unwrap());
    team.invite(ALICE, BOB).await;
    assert_eq!(
        team.status(ALICE, BOB).await,
        Some(IntroductionStatus::Pending),
        "arrangement: the invitation is for after the leave"
    );
    drop(nobody);
    clock.advance(DurationMs::from_secs(2));
    team.clients[ALICE].flush();
    sdk::eventually(alice, || async { team.size(ALICE).await == 2 }).await;
    let laptop = &team.members[BOB].endpoint;
    sdk::eventually(laptop, || async {
        laptop.space_info(team.space).await.unwrap().state == rtk_sdk::SpaceState::Removed
    })
    .await;
    assert!(
        !laptop
            .history(team.space)
            .await
            .unwrap()
            .iter()
            .any(|entry| entry.kind == rtk_types::Kind::Text)
    );
    team.until("the first device's return", async || {
        team.is_in(BOB).await && team.size(ALICE).await == 3
    })
    .await;
    team.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg(feature = "test-support")]
async fn a_leave_lands_between_reading_the_roster_and_finishing_the_invitation() {
    let _serial = FAILPOINTS.lock().await;
    let team = Team::new(7501, 3).await;
    for who in [BOB, CAROL] {
        team.invite(ALICE, who).await;
        team.until("the join", async || team.is_in(who).await).await;
        team.settled(ALICE, who).await;
    }
    team.pass(ALICE).await.unwrap();
    let alice = &team.members[ALICE].endpoint;
    let bob = team.members[BOB].principal;
    let nobody = Held::failing();
    team.members[BOB]
        .endpoint
        .request_space_leave(team.space)
        .await
        .unwrap();
    team.clients[BOB].flush();
    sdk::eventually(alice, || async {
        alice.is_departing(team.space, bob).await.unwrap()
    })
    .await;
    team.invite(ALICE, BOB).await;
    assert_eq!(
        team.status(ALICE, BOB).await,
        Some(IntroductionStatus::Pending)
    );
    {
        let pause = Held::at("introduction.hold_empty_roster", Action::Error);
        let pass = team.pass(ALICE);
        tokio::pin!(pass);
        let entered = async {
            while failpoints::eval("introduction.read_empty_roster").is_ok() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        // A driver that defers before reading cards can finish this pass immediately.
        let paused = tokio::select! {
            () = entered => true,
            result = &mut pass => { result.unwrap(); false },
            () = tokio::time::sleep(sdk::WAIT) => panic!("no decision"),
        };
        drop(nobody);
        sdk::eventually(alice, || async { team.size(ALICE).await == 2 }).await;
        drop(pause);
        failpoints::remove("introduction.read_empty_roster");
        if paused {
            pass.await.unwrap();
        }
    }
    team.until("Bob returns", async || {
        team.is_in(BOB).await && team.size(ALICE).await == 3
    })
    .await;
    team.close().await;
}

/// Bob asks to leave, and Alice invites him again while her device takes him out. Carol's device
/// carries his leave out first: it is the removal Alice's invitation came after, so Bob returns.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invitation_made_while_somebody_leaves_counts_whoever_takes_them_out() {
    let _serial = FAILPOINTS.lock().await;
    let mut team = Team::new(7501, 3).await;
    for who in [BOB, CAROL] {
        team.invite(ALICE, who).await;
        team.until("the join", async || team.is_in(who).await).await;
        team.settled(ALICE, who).await;
    }
    team.pass(ALICE).await.unwrap();
    let alice = team.members[ALICE].endpoint.clone();
    let bob = team.members[BOB].principal;

    let nobody = Held::failing();
    let left = team.members[BOB].endpoint.request_space_leave(team.space);
    left.await.unwrap();
    team.clients[BOB].flush();
    sdk::eventually(&alice, || async {
        alice.is_departing(team.space, bob).await.unwrap()
    })
    .await;
    // Her device is about to take him out, and the broker does not hear it.
    close_broker_client(team.clients.remove(ALICE)).await;
    sdk::eventually(&alice, || async {
        !alice.outbox_batch(8).await.unwrap().is_empty()
    })
    .await;
    team.invite(ALICE, BOB).await;
    // He is inside still, and that is not what the invitation is about.
    let status = team.status(ALICE, BOB).await;
    assert_eq!(status, Some(IntroductionStatus::Pending));
    drop(nobody);
    let carol = &team.members[CAROL].endpoint;
    sdk::eventually(carol, || async { team.size(CAROL).await == 2 }).await;

    let client = connect(&team.world, &team.members[ALICE]).await;
    team.clients.insert(ALICE, client);
    team.until("Bob's return", async || {
        assert!(
            !matches!(
                team.status(ALICE, BOB).await,
                Some(IntroductionStatus::Ended(_))
            ),
            "nothing ended the invitation"
        );
        team.is_in(BOB).await && team.size(ALICE).await == 3
    })
    .await;
    team.close().await;
}

/// Alice publishes the server's rules again before the log showed her the change before. She follows
/// each of them, and goes on reading and writing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rules_published_one_after_the_other_are_all_followed() {
    let _serial = FAILPOINTS.lock().await;
    let team = Team::new(7493, 2).await;
    team.invite(ALICE, BOB).await;
    team.until("Bob's join", async || team.is_in(BOB).await)
        .await;
    let (alice, bob) = (&team.members[ALICE], &team.members[BOB]);
    let client = &team.clients[ALICE];
    let mut last = None;
    for _ in 0..6 {
        let rights = ["read", "send", "invite"].map(|right| rtk_policy::Right::new(right).unwrap());
        let given = alice
            .endpoint
            .extend_authority(client, team.space, bob.principal, rights.into())
            .await;
        last = Some(given.unwrap());
    }
    let accepted = client
        .wait_accepted(last.unwrap(), sdk::WAIT)
        .await
        .unwrap();
    for member in [alice, bob] {
        sdk::eventually(&member.endpoint, || async {
            let info = member.endpoint.space_info(team.space).await.unwrap();
            info.cursor >= accepted
        })
        .await;
    }
    team.close().await;
}

/// Alice and Bob both invited Carol. Alice, who administers the space, withdraws hers, and with it
/// ends Bob's: Carol is in by neither, and Bob reads who ended it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_administrators_withdrawal_ends_what_another_member_sent_too() {
    let _serial = FAILPOINTS.lock().await;
    let team = Team::new(7491, 3).await;
    team.answer(CAROL, ConsentAction::Admission, ConsentDecision::Ask)
        .await;
    team.invite(ALICE, BOB).await;
    team.until("Bob's join", async || team.is_in(BOB).await)
        .await;
    team.settled(ALICE, BOB).await;
    let (alice, bob) = (&team.members[ALICE], &team.members[BOB]);
    let rights = ["read", "send", "invite"].map(|right| rtk_policy::Right::new(right).unwrap());
    let given = alice
        .endpoint
        .extend_authority(
            &team.clients[ALICE],
            team.space,
            bob.principal,
            rights.into(),
        )
        .await
        .unwrap();
    let accepted = team.clients[ALICE].wait_accepted(given, sdk::WAIT).await;
    let accepted = accepted.unwrap();
    sdk::eventually(&bob.endpoint, || async {
        let info = bob.endpoint.space_info(team.space).await.unwrap();
        info.cursor >= accepted
    })
    .await;
    team.invite(ALICE, CAROL).await;
    team.invite(BOB, CAROL).await;
    let carol = &team.members[CAROL];
    team.until("both invitations", async || {
        carol.endpoint.airlock().await.unwrap().len() == 2
    })
    .await;
    let withdrawn = alice
        .endpoint
        .withdraw_invitation(team.space, carol.principal)
        .await;
    assert_eq!(withdrawn.unwrap(), rtk_sdk::Withdrawn::OnItsWay);
    team.until("the end of both", async || {
        carol.endpoint.airlock().await.unwrap().is_empty()
    })
    .await;
    let sent = bob.endpoint.sent_introductions().await.unwrap();
    let [his] = sent.as_slice() else {
        panic!("he sent one: {sent:?}");
    };
    assert_eq!(his.status, IntroductionStatus::Ended(Outcome::NotAdmitted));
    assert_eq!(his.ended_by, Some(alice.principal));
    assert_eq!(team.status(ALICE, CAROL).await, None);
    assert!(!team.is_in(CAROL).await);
    team.close().await;
}

/// Bob is invited with two devices. The first is in and he is removed; the second answers what it
/// was sent before that, and stays out. Alice invites him again, and he comes in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_device_does_not_return_after_the_persons_removal() {
    let _serial = FAILPOINTS.lock().await;
    let mut team = Team::new(7471, 2).await;
    let phone = team.link(BOB, 7478).await;
    // This test carries the invitation by hand, so nobody met anybody on the way.
    for who in [BOB, phone] {
        sdk::introduce(&team.members[ALICE], &team.members[who]).await;
    }
    team.consult_log().await;
    let alice = &team.members[ALICE].endpoint;
    let bob = team.members[BOB].principal;
    let invitation = alice.invite(team.space, bob).await.unwrap();
    let kept = async |who: usize| {
        let endpoint = &team.members[who].endpoint;
        let decided = endpoint.consider_invitation(invitation.clone()).await;
        match decided.unwrap() {
            rtk_sdk::JoinDecision::Offer(offer) => *offer,
            rtk_sdk::JoinDecision::Held { .. } => {
                sdk::accept_from_airlock(&team.members[who], team.space).await
            }
            rtk_sdk::JoinDecision::Declined => panic!("his manifest allows it"),
        }
    };
    let (first, second) = (kept(BOB).await, kept(phone).await);
    alice
        .prepare_introductions(&team.clients[ALICE], None, team.space, bob)
        .await
        .unwrap();
    let pending = alice.admit(first).await.unwrap();
    alice.bind_native_admission(pending).await.unwrap();
    alice
        .commit_native_change(&team.clients[ALICE], pending.commit)
        .await
        .unwrap();
    let welcome = alice.welcome(pending).await.unwrap();
    team.members[BOB]
        .endpoint
        .accept_welcome(welcome)
        .await
        .unwrap();
    let removal = alice
        .queue_native_removal(team.space, team.members[BOB].device)
        .await
        .unwrap();
    team.clients[ALICE].flush();
    alice
        .commit_native_change(&team.clients[ALICE], removal)
        .await
        .unwrap();
    sdk::eventually(alice, || async { team.size(ALICE).await == 1 }).await;
    let refused = alice.admit(second).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::NotAdmitted);
    sdk::eventually(&team.members[BOB].endpoint, || async {
        !team.is_in(BOB).await
    })
    .await;
    team.invite(ALICE, BOB).await;
    team.until("Bob's return", async || team.is_in(BOB).await)
        .await;
    team.close().await;
}

/// Alice's device is off while Bob joins, and until nobody can tell it so any more. `writes`: he also
/// writes. Nobody is connected yet when this returns.
async fn joined_unnoticed(seed: u64, writes: bool) -> Team {
    let clock = earlier();
    let mut team = Team::new_on(clock.clone(), seed, 2).await;
    team.invite(ALICE, BOB).await;
    team.pass(ALICE).await.unwrap();
    team.pass(BOB).await.unwrap();
    team.until_alone(ALICE, async || team.size(ALICE).await == 2)
        .await;
    team.pass(ALICE).await.unwrap();
    close_broker_client(team.clients.remove(ALICE)).await;
    let client = team.clients.remove(0);
    let bob = &team.members[BOB].endpoint;
    bob.drive_introductions(&client, None).await.unwrap();
    assert!(team.is_in(BOB).await);
    if writes {
        sdk::confirm_growth(&team.members[BOB], team.space).await;
        let thread = bob.space_info(team.space).await.unwrap().main_thread;
        let text = "here I am".to_owned();
        let id = bob.send_text(team.space, thread, text).await.unwrap();
        client.wait_accepted(id, sdk::WAIT).await.unwrap();
    }
    close_broker_client(client).await;

    clock.advance(AWAY);
    for who in [ALICE, BOB] {
        let feeds = team.world.pki.feeds(2);
        team.members[who].endpoint.apply_feeds(feeds).await.unwrap();
        team.members[who].reopen(&team.world.pki).await;
    }
    team.consult_log().await;
    team
}

/// Bob wrote as well. She invites him again before she has read the space. `withdrawn`: she takes
/// that back at once.
async fn joined_unheard(seed: u64, withdrawn: bool) -> Team {
    let mut team = joined_unnoticed(seed, true).await;
    let alice = &team.members[ALICE].endpoint;
    let before = team.world.client(&team.members[ALICE]).await;
    let _ = alice.drive_introductions(&before, None).await;
    close_broker_client(before).await;
    team.invite(ALICE, BOB).await;
    if withdrawn {
        let bob = team.members[BOB].principal;
        let ended = alice.withdraw_invitation(team.space, bob);
        ended.await.unwrap();
        // Whether he joined is not known here yet, and that is what she is told.
        assert_eq!(team.unheard(ALICE, BOB).await, [team.members[BOB].device]);
    }
    for who in [ALICE, BOB] {
        let client = connect(&team.world, &team.members[who]).await;
        team.clients.push(client);
    }
    team
}

/// Before Alice has read the space she knows nothing of Bob's join, and she does not remove him for
/// that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_who_joined_unheard_stays_when_it_is_invited_again() {
    let _serial = FAILPOINTS.lock().await;
    let team = joined_unheard(7481, false).await;
    assert_eq!(team.settled(ALICE, BOB).await, IntroductionStatus::Accepted);
    assert!(team.is_in(BOB).await);
    assert_eq!(team.size(ALICE).await, 2);
    team.say(ALICE, &[BOB]).await;
    team.close().await;
}

/// The same, when she withdrew that invitation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_who_joined_unheard_stays_when_the_next_invitation_is_withdrawn() {
    let _serial = FAILPOINTS.lock().await;
    let team = joined_unheard(7561, true).await;
    let alice = &team.members[ALICE].endpoint;
    let removed = async || {
        let _ = team.pass(ALICE).await;
        team.size(ALICE).await != 2
    };
    for _ in 0..30 {
        assert!(!removed().await, "Bob was removed");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    sdk::eventually(alice, async || team.at(ALICE).await == team.at(BOB).await).await;
    assert_eq!(team.told(ALICE, BOB).await, None);
    team.say(ALICE, &[BOB]).await;
    team.close().await;
}

/// Bob joins while Alice's device is off, and only reads. After the window nothing tells her so. She
/// invites him again and withdraws that, and invites him again for a laptop: the laptop comes in and
/// his first device is left alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_who_only_reads_stays_whatever_becomes_of_later_invitations() {
    let _serial = FAILPOINTS.lock().await;
    let mut team = joined_unnoticed(7571, false).await;
    let bob = team.members[BOB].principal;
    assert_eq!(team.unheard(ALICE, BOB).await, [team.members[BOB].device]);
    team.connect_both().await;
    team.nobody_goes().await;

    team.invite(ALICE, BOB).await;
    team.nobody_goes().await;
    let laptop = team.link(BOB, 7578).await;
    team.consult_log().await;
    team.invite(ALICE, BOB).await;
    let alice = &team.members[ALICE].endpoint;
    alice.withdraw_invitation(team.space, bob).await.unwrap();
    team.nobody_goes().await;
    team.invite(ALICE, BOB).await;
    for _ in 0..100 {
        for who in 0..team.members.len() {
            let _ = team.pass(who).await;
            assert!(team.size(ALICE).await >= 2, "Bob was removed");
        }
        if team.is_in(laptop).await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(team.is_in(laptop).await);
    assert!(team.is_in(BOB).await);
    assert_eq!(team.size(ALICE).await, 3);
    team.close().await;
}

/// Bob joined while Alice's device was off, and only reads. What she writes his device receives, and
/// by its receipt she knows that it joined.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_receipt_shows_that_a_device_joined() {
    let _serial = FAILPOINTS.lock().await;
    let mut team = joined_unnoticed(7611, false).await;
    assert_eq!(team.unheard(ALICE, BOB).await, [team.members[BOB].device]);
    team.connect_both().await;
    team.say(ALICE, &[BOB]).await;
    team.until("his receipt", async || {
        team.unheard(ALICE, BOB).await.is_empty()
    })
    .await;
    team.close().await;
}

/// The broker fails while it takes Carol's admission, and the invitation cannot be closed while
/// nobody knows what became of that. Bob's goes out all the same, and both come in later.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_admission_without_an_answer_keeps_no_other_invitation_waiting() {
    let _serial = FAILPOINTS.lock().await;
    let team = Team::new(7581, 3).await;
    // The passes go by the order of the recipients.
    let (mut first, mut second) = (BOB, CAROL);
    if team.members[first].principal > team.members[second].principal {
        (first, second) = (second, first);
    }
    team.invite(ALICE, first).await;
    team.pass(ALICE).await.unwrap();
    team.pass(first).await.unwrap();
    let failing = Held::failing();
    team.pass(ALICE).await.unwrap_err();
    team.invite(ALICE, second).await;
    team.pass(ALICE).await.unwrap_err();
    let sent = team.members[ALICE].endpoint.sent_introductions().await;
    let recipient = team.members[second].principal;
    let went_out = |sent: &rtk_sdk::SentIntroduction| sent.recipient == recipient && sent.submitted;
    assert!(sent.unwrap().iter().any(went_out));
    assert_eq!(
        team.status(ALICE, first).await,
        Some(IntroductionStatus::Pending)
    );
    drop(failing);
    team.until("both joins", async || {
        team.is_in(first).await && team.is_in(second).await
    })
    .await;
    team.say(ALICE, &[first, second]).await;
    team.close().await;
}

/// Alice invites again while her earlier invitation, which ended, is still being closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invitation_made_while_the_last_one_closes_is_sent() {
    let _serial = FAILPOINTS.lock().await;
    let team = Team::new(7451, 2).await;
    team.answer(BOB, ConsentAction::Admission, ConsentDecision::Ask)
        .await;
    team.invite(ALICE, BOB).await;
    team.pass(ALICE).await.unwrap();
    team.pass(BOB).await.unwrap();
    let bob = team.members[BOB].principal;
    let alice = &team.members[ALICE].endpoint;
    let airlock = async || team.members[BOB].endpoint.airlock().await.unwrap();
    let first = airlock().await[0].proposal;
    alice.withdraw_invitation(team.space, bob).await.unwrap();
    // The end reaches the broker, and its reply is held up while she invites again.
    // submit blocks its calling thread, so run that pass independently.
    let pause = failpoints::set_sleep(STEP, 60_000);
    let endpoint = alice.clone();
    let client = team.clients[ALICE].clone();
    let runtime = tokio::runtime::Handle::current();
    let closing = tokio::task::spawn_blocking(move || {
        runtime.block_on(endpoint.drive_introductions(&client, None))
    });
    let pause = tokio::task::spawn_blocking(move || {
        assert!(pause.wait_until_held(sdk::WAIT));
        pause
    })
    .await
    .unwrap();
    team.invite(ALICE, BOB).await;
    assert!(pause.is_held(), "the earlier invitation is still closing");
    failpoints::remove(STEP);
    closing.await.unwrap().unwrap();
    team.until(
        "the second invitation",
        async || matches!(&airlock().await[..], [held] if held.proposal != first),
    )
    .await;
    sdk::accept_from_airlock(&team.members[BOB], team.space).await;
    assert_eq!(team.settled(ALICE, BOB).await, IntroductionStatus::Accepted);
    team.close().await;
}

/// What the invitee is told about a space is checked at the invitee, whatever the inviter's client
/// let through (§20.1), and whoever has a separated device decides there, although the space would
/// take less (§25 F1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invitee_checks_what_it_is_told_and_decides_where_it_can() {
    use rtk_crypto::KeyStore;
    let _serial = FAILPOINTS.lock().await;
    let mut team = Team::new(7461, 2).await;
    let without = |keys| {
        let template = team.world.pki.template(SpaceTemplate::Team);
        let mut policy = template.policy.clone();
        policy.floor.max_separation = rtk_types::ControllerSeparation::Cc3;
        policy.floor.min_controller_keys = keys;
        let options = rtk_sdk::space_management::CreationOptions {
            name: "without separation".into(),
            policy: Some(policy),
            confidentiality: rtk_types::Confidentiality::Sealed,
            discoverability: rtk_types::Discoverability::Private,
            default_burn: None,
            retention: None,
            group: Default::default(),
            witness_k: None,
            kt_max_staleness: None,
            verified_within: None,
        };
        let alice = &team.members[ALICE].endpoint;
        alice.create_named_space(template, SpaceKind::Group, options)
    };
    assert!(without(1).await.is_err(), "two controller keys stay");
    let space = without(2).await.unwrap();
    team.space = space;
    let (alice, bob) = (&team.members[ALICE], &team.members[BOB]);
    team.world.publish(alice, &team.clients[ALICE], space).await;

    sdk::introduce(alice, bob).await;
    let honest = alice.endpoint.invite(space, bob.principal).await.unwrap();
    let key = alice.keystore.signing_key(rtk_sdk::DEVICE_KEY);
    let key = key.unwrap().unwrap();
    let mut shows_more = honest.statement.clone();
    shows_more.group.history = rtk_mls::HistoryPolicy::ReShare;
    let mut talks_more = honest.statement.clone();
    talks_more.note = Some("x".repeat(5_000));
    for forged in [shows_more, talks_more] {
        let forged = rtk_proto::Signed::sign(forged, &key).unwrap();
        assert!(bob.endpoint.consider_invitation(forged).await.is_err());
    }
    bob.endpoint.consider_invitation(honest).await.unwrap();

    team.answer(BOB, ConsentAction::Admission, ConsentDecision::Ask)
        .await;
    team.invite(ALICE, BOB).await;
    team.until("Bob's airlock", async || {
        !bob.endpoint.airlock().await.unwrap().is_empty()
    })
    .await;
    let item = bob.endpoint.airlock().await.unwrap().remove(0);
    assert!(item.without_separation);
    let told = bob.endpoint.proposal(item.proposal).await.unwrap().text;
    assert!(told.contains("without controller separation"), "{told}");
    let mut shell = sdk::confirm_airlock(bob, space).await.statement;
    shell.channel = rtk_proto::CeremonyChannel::SharedShell;
    let key = bob.keystore.signing_key(rtk_sdk::DEVICE_KEY);
    let shell = rtk_proto::Signed::sign(shell, &key.unwrap().unwrap()).unwrap();
    let refused = bob.endpoint.accept_from_airlock(space, shell).await;
    assert_eq!(refused.unwrap_err().outcome(), Outcome::SeparationRequired);
    sdk::accept_from_airlock(bob, space).await;
    assert_eq!(team.settled(ALICE, BOB).await, IntroductionStatus::Accepted);
    team.close().await;
}

/// Bob has a laptop whose key his agents can use, and a phone. What the laptop signs is not the
/// phone's word, whatever channel it names (§20.1), although the space asks for no separation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agents_machine_does_not_confirm_as_the_separated_device() {
    use rtk_crypto::KeyStore;
    let _serial = FAILPOINTS.lock().await;
    let mut team = Team::new(7471, 2).await;
    let phone = team.link(BOB, 7478).await;
    let laptop = &team.members[BOB];
    let phone = &team.members[phone];
    let separated = phone.endpoint.posture(phone.device).await.unwrap().unwrap();
    laptop.endpoint.record_posture(separated).await.unwrap();
    let posture = laptop.endpoint.posture(laptop.device).await.unwrap();
    let mut posture = posture.unwrap().statement;
    posture.generation = rtk_types::Generation(posture.generation.0 + 1);
    posture.declaration.controller_separation = rtk_types::ControllerSeparation::Cc3;
    for controller in &mut posture.controllers {
        controller.separation = rtk_types::ControllerSeparation::Cc3;
        controller.on_agent_host = true;
    }
    let posture = rtk_proto::Signed::sign(posture, &team.world.pki.root).unwrap();
    laptop.endpoint.record_posture(posture).await.unwrap();

    team.answer(BOB, ConsentAction::Admission, ConsentDecision::Ask)
        .await;
    team.invite(ALICE, BOB).await;
    team.pass(ALICE).await.unwrap();
    team.pass(BOB).await.unwrap();
    // The laptop says that a separated device confirmed, and signs that itself.
    let claimed = sdk::confirm_airlock(laptop, team.space).await;
    let mut confirmed = claimed.statement.clone();
    let refused = laptop.endpoint.accept_from_airlock(team.space, claimed);
    assert_eq!(
        refused.await.unwrap_err().outcome(),
        Outcome::SeparationRequired
    );
    // The same decision from the phone counts.
    confirmed.device = phone.device;
    let key = phone.keystore.signing_key(rtk_sdk::DEVICE_KEY);
    let confirmed = rtk_proto::Signed::sign(confirmed, &key.unwrap().unwrap()).unwrap();
    let accepted = laptop.endpoint.accept_from_airlock(team.space, confirmed);
    assert!(matches!(
        accepted.await.unwrap(),
        rtk_sdk::JoinDecision::Offer(_)
    ));
    team.close().await;
}

/// Two members invite the same person at the same moment, and it accepts both: it is added once,
/// and both read that it joined.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_members_may_invite_the_same_person_at_once() {
    let _serial = FAILPOINTS.lock().await;
    let team = Team::new(7381, 4).await;
    team.invite(ALICE, BOB).await;
    assert_eq!(team.settled(ALICE, BOB).await, IntroductionStatus::Accepted);
    team.until("Bob's join", async || team.is_in(BOB).await)
        .await;
    // Bob may invite too.
    let rules = rtk_sdk::AuthorityRules {
        rights: Some(
            ["read", "send", "invite"]
                .map(|right| rtk_policy::Right::new(right).unwrap())
                .into(),
        ),
        ..Default::default()
    };
    let bob = team.members[BOB].principal;
    let alice = &team.members[ALICE].endpoint;
    let edit = alice.publish_authority(team.space, bob, rules).await;
    let accepted = team.clients[ALICE].wait_accepted(edit.unwrap(), sdk::WAIT);
    accepted.await.unwrap();
    let endpoint = &team.members[BOB].endpoint;
    let may_invite = async || {
        endpoint
            .invite(team.space, team.members[DAVE].principal)
            .await
    };
    for _ in 0..200 {
        if may_invite().await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if let Err(error) = may_invite().await {
        panic!(
            "Bob holds no `invite`: {error:?}\nclient of Bob: {:?}\nBob has {:#?}\nAlice has {:#?}",
            team.clients[BOB].status().borrow().clone(),
            endpoint.space_info(team.space).await,
            alice.space_info(team.space).await,
        );
    }

    team.answer(CAROL, ConsentAction::Admission, ConsentDecision::Ask)
        .await;
    for by in [ALICE, BOB] {
        team.invite(by, CAROL).await;
        team.invite(by, DAVE).await;
    }
    let carol = &team.members[CAROL].endpoint;
    team.until("both invitations", async || {
        carol.airlock().await.unwrap().len() == 2
    })
    .await;
    let inviters: Vec<_> = carol.airlock().await.unwrap();
    assert_ne!(inviters[0].inviter, inviters[1].inviter);
    sdk::accept_from_airlock(&team.members[CAROL], team.space).await;
    for by in [ALICE, BOB] {
        for whom in [CAROL, DAVE] {
            assert_eq!(team.settled(by, whom).await, IntroductionStatus::Accepted);
        }
    }
    for who in [ALICE, BOB, CAROL, DAVE] {
        team.until("four members", async || {
            team.is_in(who).await && team.size(who).await == 4
        })
        .await;
    }
    assert!(carol.airlock().await.unwrap().is_empty());
    team.say(CAROL, &[ALICE, BOB, DAVE]).await;
    team.close().await;
}

/// F1: a lowering is visible even when separation is still required.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_and_invitees_see_both_reduced_controller_requirements() {
    use rtk_types::ControllerSeparation::{Cc1, Cc2};
    let _serial = FAILPOINTS.lock().await;
    let team = Team::new(7891, 3).await;
    team.invite(ALICE, BOB).await;
    assert_eq!(team.settled(ALICE, BOB).await, IntroductionStatus::Accepted);
    team.until("Bob's join", async || team.is_in(BOB).await)
        .await;
    let space = team.space;
    let alice = &team.members[ALICE].endpoint;
    let bob = &team.members[BOB].endpoint;
    let revise = async |class, keys| {
        let base = alice.managed_policy(space).await.unwrap();
        let mut policy = base.policy;
        policy.floor.max_separation = class;
        policy.floor.min_controller_keys = keys;
        let (id, revision) = alice
            .change_space_policy(
                space,
                base.generation,
                rtk_sdk::space_management::PolicyChange {
                    policy: Some(policy),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        team.clients[ALICE]
            .wait_accepted(id, sdk::WAIT)
            .await
            .unwrap();
        team.until("Bob reads the new floor", async || {
            bob.managed_policy(space).await.unwrap().generation == revision
        })
        .await;
        let applied = bob.managed_policy(space).await.unwrap();
        assert_eq!(applied.policy.floor.max_separation, class);
        assert_eq!(applied.policy.floor.min_controller_keys, keys);
        bob.space_info(space).await.unwrap().label_text
    };
    let raised = revise(Cc1, 3).await;
    assert!(
        raised.contains("at least 3 controller keys and separation CC-1"),
        "{raised}"
    );
    let lowered = revise(Cc2, 2).await;
    let check = |text: &str| {
        assert!(
            text.contains("at least 2 controller keys and separation CC-2"),
            "{text}"
        );
        assert!(text.contains("lowered from CC-1 to CC-2"), "{text}");
        assert!(text.contains("lowered from 3 to 2"), "{text}");
        assert!(!text.contains("without controller separation"), "{text}");
    };
    check(&lowered);
    team.answer(CAROL, ConsentAction::Admission, ConsentDecision::Ask)
        .await;
    team.invite(ALICE, CAROL).await;
    team.until("Carol's invitation", async || team.is_asked(CAROL).await)
        .await;
    let carol = &team.members[CAROL].endpoint;
    let invitation = carol.airlock().await.unwrap().remove(0);
    check(&carol.proposal(invitation.proposal).await.unwrap().text);
    team.close().await;
}

/// The space's terms change after Bob consented: he is asked again, about what it is now, and
/// nobody is added on the old answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn changed_terms_are_asked_again() {
    let _serial = FAILPOINTS.lock().await;
    let team = Team::new(7391, 2).await;
    team.answer(BOB, ConsentAction::Admission, ConsentDecision::Ask)
        .await;
    team.invite(ALICE, BOB).await;
    team.pass(ALICE).await.unwrap();
    team.pass(BOB).await.unwrap();
    sdk::accept_from_airlock(&team.members[BOB], team.space).await;
    team.pass(BOB).await.unwrap();

    let alice = &team.members[ALICE].endpoint;
    let policy = alice.managed_policy(team.space).await.unwrap();
    // A signed lowering changes the terms, but cannot waive the key count.
    let mut lower = policy.policy.clone();
    lower.floor.max_separation = rtk_types::ControllerSeparation::Cc3;
    let mut invalid = lower.clone();
    invalid.floor.min_controller_keys = 1;
    assert!(
        alice
            .change_space_policy(
                team.space,
                policy.generation,
                rtk_sdk::space_management::PolicyChange {
                    policy: Some(invalid),
                    ..Default::default()
                }
            )
            .await
            .is_err()
    );
    let (id, _) = alice
        .change_space_policy(
            team.space,
            policy.generation,
            rtk_sdk::space_management::PolicyChange {
                kt_max_staleness: Some(DurationMs::from_mins(30)),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    team.clients[ALICE].flush();
    team.clients[ALICE]
        .wait_accepted(id, sdk::WAIT)
        .await
        .unwrap();
    team.pass(ALICE).await.unwrap();
    assert_eq!(team.size(ALICE).await, 1, "his answer was to other terms");
    let bob = &team.members[BOB].endpoint;
    team.until("the new question", async || {
        !bob.airlock().await.unwrap().is_empty()
    })
    .await;
    assert_eq!(
        team.status(ALICE, BOB).await,
        Some(IntroductionStatus::Pending)
    );
    sdk::accept_from_airlock(&team.members[BOB], team.space).await;
    assert_eq!(team.settled(ALICE, BOB).await, IntroductionStatus::Accepted);
    team.until("Bob's join", async || team.is_in(BOB).await)
        .await;
    let joined = bob.managed_policy(team.space).await.unwrap();
    assert_eq!(joined.kt_max_staleness, DurationMs::from_mins(30));
    let (id, revision) = alice
        .change_space_policy(
            team.space,
            joined.generation,
            rtk_sdk::space_management::PolicyChange {
                policy: Some(lower),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    team.clients[ALICE]
        .wait_accepted(id, sdk::WAIT)
        .await
        .unwrap();
    team.until("Bob reads the sequenced lowering", async || {
        bob.managed_policy(team.space).await.unwrap().generation == revision
    })
    .await;
    assert!(
        bob.managed_policy(team.space)
            .await
            .unwrap()
            .policy
            .floor
            .without_separation()
    );
    assert!(
        bob.space_info(team.space)
            .await
            .unwrap()
            .label_text
            .contains("without controller separation")
    );
    team.close().await;
}

/// Both of Bob's devices come in after one invitation, and Alice brings in her own second device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_device_of_both_sides_comes_in() {
    let _serial = FAILPOINTS.lock().await;
    let mut team = Team::new(7401, 2).await;
    let bobs_phone = team.link(BOB, 7408).await;
    team.consult_log().await;
    team.invite(ALICE, BOB).await;
    team.until("Bob's devices", async || {
        team.is_in(BOB).await && team.is_in(bobs_phone).await
    })
    .await;
    assert_eq!(team.settled(ALICE, BOB).await, IntroductionStatus::Accepted);
    let alices_phone = team.link(ALICE, 7409).await;
    team.consult_log().await;
    team.invite(ALICE, ALICE).await;
    team.until("Alice's phone", async || team.is_in(alices_phone).await)
        .await;
    for _ in 0..200 {
        let mut seen = Vec::new();
        for who in [ALICE, BOB, bobs_phone, alices_phone] {
            seen.push(team.size(who).await);
        }
        if seen == [4; 4] {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    for who in [ALICE, BOB, bobs_phone, alices_phone] {
        let info = team.members[who].endpoint.space_info(team.space).await;
        let info = info.unwrap();
        assert_eq!(info.devices.len(), 4, "{who}: {info:#?}");
    }
    team.say(alices_phone, &[ALICE, BOB, bobs_phone]).await;
    team.close().await;
}

/// Alice invites herself for a computer she has just linked, before that computer was heard of at
/// the broker. The invitation waits for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ones_own_invitation_waits_for_a_device_that_was_just_linked() {
    let _serial = FAILPOINTS.lock().await;
    let mut team = Team::new(7441, 2).await;
    let laptop = team.link_unseen(ALICE, 7448).await;
    team.consult_log().await;
    team.invite(ALICE, ALICE).await;
    for _ in 0..3 {
        team.pass(ALICE).await.unwrap();
    }
    team.until("Alice's laptop", async || team.is_in(laptop).await)
        .await;
    team.close().await;
}

/// A phone already has a card when the laptop links. Only the laptop should be asked,
/// even across a restart while waiting for its card (§4.3, §6.11).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_invites_only_the_new_computer_to_the_note_to_self() {
    let _serial = FAILPOINTS.lock().await;
    let mut team = Team::new(7481, 1).await;
    let phone = team.link(ALICE, 7482).await;
    let laptop = team.link_unseen(ALICE, 7483).await;
    team.consult_log().await;
    let notes = team.note_to_self(ALICE).await;
    for who in [phone, laptop] {
        team.answer(who, ConsentAction::Admission, ConsentDecision::Ask)
            .await;
    }
    team.members[ALICE]
        .endpoint
        .invite_linked_computer(notes, team.members[laptop].device)
        .await
        .unwrap();
    team.pass(ALICE).await.unwrap();
    team.pass(phone).await.unwrap();
    team.restart(ALICE).await;
    team.until("the laptop alone is asked", async || {
        !team.members[laptop]
            .endpoint
            .airlock()
            .await
            .unwrap()
            .is_empty()
    })
    .await;
    assert!(
        team.members[phone]
            .endpoint
            .airlock()
            .await
            .unwrap()
            .is_empty()
    );
    sdk::accept_from_airlock(&team.members[laptop], notes).await;
    assert_eq!(
        team.settled(ALICE, ALICE).await,
        IntroductionStatus::Accepted
    );
    assert!(team.is_in(laptop).await);
    team.pass(phone).await.unwrap();
    assert!(
        team.members[phone]
            .endpoint
            .airlock()
            .await
            .unwrap()
            .is_empty()
    );
    team.close().await;
}

/// A second link can finish while the first device is offline. The phone is not a target.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_links_wait_for_their_own_computers() {
    let _serial = FAILPOINTS.lock().await;
    let mut team = Team::new(7521, 1).await;
    let phone = team.link(ALICE, 7522).await;
    let first = team.link_unseen(ALICE, 7523).await;
    team.consult_log().await;
    let notes = team.note_to_self(ALICE).await;
    let owner = team.members[ALICE].endpoint.clone();
    owner
        .invite_linked_computer(notes, team.members[first].device)
        .await
        .unwrap();
    let second = team.link(ALICE, 7524).await;
    team.consult_log().await;
    owner
        .invite_linked_computer(notes, team.members[second].device)
        .await
        .unwrap();
    for _ in 0..60 {
        let _ = team.pass(ALICE).await;
        let _ = team.pass(second).await;
        let _ = team.pass(phone).await;
        if team.is_in(second).await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(team.is_in(second).await);
    assert!(!team.is_in(phone).await && !team.is_asked(phone).await);
    team.close().await;
}

/// The first computer waits for a link that was given up. An invitation by hand still has to
/// reach the person's other computer (§4.3, §6.11).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invitation_by_hand_reaches_another_computer_than_the_linked_one() {
    let _serial = FAILPOINTS.lock().await;
    let mut team = Team::new(7491, 1).await;
    let given_up = team.link_unseen(ALICE, 7492).await;
    team.consult_log().await;
    let notes = team.note_to_self(ALICE).await;
    team.members[ALICE]
        .endpoint
        .invite_linked_computer(notes, team.members[given_up].device)
        .await
        .unwrap();
    team.pass(ALICE).await.unwrap();
    let laptop = team.link(ALICE, 7493).await;
    team.consult_log().await;
    team.invite(ALICE, ALICE).await;
    for _ in 0..60 {
        let _ = team.pass(ALICE).await;
        let _ = team.pass(laptop).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        team.is_in(laptop).await,
        "the invitation by hand did nothing"
    );
    team.close().await;
}

/// A person's note-to-self is on every computer of theirs that they let into it (§6.11), also where
/// that computer made one of its own before. The invitation counts as accepted once the computer is
/// in, and as refused where it says no.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ones_own_second_computer_comes_into_the_note_to_self() {
    let _serial = FAILPOINTS.lock().await;
    let mut team = Team::new(7451, 1).await;
    let laptop = team.link(ALICE, 7458).await;
    team.consult_log().await;
    team.note_to_self(laptop).await;
    let notes = team.note_to_self(ALICE).await;
    let ask = ConsentAction::Admission;
    team.answer(laptop, ask, ConsentDecision::Ask).await;

    let computer = team.members[laptop].endpoint.clone();
    let held = async || !computer.airlock().await.unwrap().is_empty();
    team.invite(ALICE, ALICE).await;
    let pending = Some(IntroductionStatus::Pending);
    assert_eq!(team.status(ALICE, ALICE).await, pending);
    team.until("the laptop's airlock", held).await;
    assert_eq!(team.status(ALICE, ALICE).await, pending);
    computer.decline_from_airlock(notes).await.unwrap();
    assert_eq!(
        team.settled(ALICE, ALICE).await,
        IntroductionStatus::Ended(Outcome::DeclinedByRecipientPolicy)
    );
    assert!(!team.is_in(laptop).await);

    team.invite(ALICE, ALICE).await;
    team.until("the laptop's airlock", held).await;
    assert_eq!(team.status(ALICE, ALICE).await, pending);
    sdk::accept_from_airlock(&team.members[laptop], notes).await;
    assert_eq!(
        team.settled(ALICE, ALICE).await,
        IntroductionStatus::Accepted
    );
    assert!(team.is_in(laptop).await);
    team.until("two computers", async || {
        team.size(ALICE).await == 2 && team.size(laptop).await == 2
    })
    .await;
    team.say(ALICE, &[laptop]).await;
    team.say(laptop, &[ALICE]).await;

    // Everything of hers is in, so asking once more asks nobody.
    team.invite(ALICE, ALICE).await;
    assert_eq!(
        team.settled(ALICE, ALICE).await,
        IntroductionStatus::Accepted
    );
    team.close().await;
}

/// A computer that the recovery code let in is not even asked into the note-to-self once another
/// device of the person objected to that recovery (§4.6), although it is a device of theirs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_computer_that_was_objected_to_is_not_asked_into_the_note_to_self() {
    let _serial = FAILPOINTS.lock().await;
    let mut team = Team::new(7471, 1).await;
    let principal = team.members[ALICE].principal;
    let code = recovery::with_code(&mut team.members[ALICE]).await;
    let phone = team.link(ALICE, 7475).await;
    let first = team.members[ALICE].endpoint.clone();
    let key_of = |keystore: &rtk_crypto::MemoryKeyStore| {
        rtk_crypto::KeyStore::signing_key(keystore, rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap()
    };

    // The thief's computer runs our program and has everything a device of Alice's has. Only her
    // first computer reads of the objection: the thief's has nothing by which to refuse an
    // invitation itself.
    let made = sdk::NewDevice::create(&team.world.pki, 7476).await;
    let thief = recovery::Device {
        id: made.endpoint.device(),
        key: key_of(&made.keystore),
    };
    let recovered_at = team.world.pki.now();
    let certificate = thief.recovered(principal, &code, recovered_at);
    let recovered = thief.announcement(&certificate, &code);
    let veto = recovery::objection(
        &certificate,
        recovered_at,
        &key_of(&team.members[phone].keystore),
    );
    let read = async |team: &Team, position, at, record| {
        let notice = recovery::journaled(&team.world.pki, position, at, record);
        first.take_identity_notices(vec![notice]).await.unwrap();
    };
    read(&team, 1, recovered_at, recovered).await;
    let mut facts = first.identity_facts(principal).await.unwrap();
    let logged = team.world.pki.kt(certificate.statement.clone());
    facts.kt.push(logged);
    let signer = code.verifying_key();
    let device = made.install(&team.world.pki, facts, certificate, signer);
    let device = device.await;
    let stolen = team.logged(ALICE, device).await;
    team.pass(stolen).await.unwrap();
    team.consult_log().await;
    read(&team, 2, team.world.pki.now(), veto).await;
    for (device, withheld) in [(phone, false), (stolen, true)] {
        let device = team.members[device].device;
        let held = first.high_risk_withheld(principal, device).await;
        assert_eq!(held.unwrap(), withheld);
    }

    team.note_to_self(ALICE).await;
    let ask = ConsentAction::Admission;
    for device in [phone, stolen] {
        team.answer(device, ask, ConsentDecision::Ask).await;
    }
    let asked = async |who: usize| {
        !team.members[who]
            .endpoint
            .airlock()
            .await
            .unwrap()
            .is_empty()
    };
    team.invite(ALICE, ALICE).await;
    team.until("the phone's airlock", async || asked(phone).await)
        .await;
    for _ in 0..3 {
        let _ = team.pass(ALICE).await;
        let _ = team.pass(stolen).await;
    }
    assert!(!asked(stolen).await);
    team.close().await;
}

/// Nobody is let into another's note-to-self, and nobody is even asked whether they want to be: not
/// another person, and not an agent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_else_comes_into_a_note_to_self() {
    let _serial = FAILPOINTS.lock().await;
    let mut team = Team::new(7461, 2).await;
    let kind = PrincipalKind::Agent;
    let agent = team.world.member(7465, kind, KeyCustody::PrincipalHeld);
    let agent = agent.await;
    let client = connect(&team.world, &agent).await;
    let first = agent.endpoint.drive_introductions(&client, None).await;
    first.unwrap();
    team.members.push(agent);
    team.clients.push(client);
    team.note_to_self(ALICE).await;
    for other in [BOB, 2] {
        team.answer(other, ConsentAction::Admission, ConsentDecision::Ask)
            .await;
        let who = team.members[other].principal;
        let alice = &team.members[ALICE].endpoint;
        let refused = alice.invite_member(team.space, who, None).await;
        assert_eq!(refused.unwrap_err().outcome(), Outcome::PolicyDenied);
        for _ in 0..3 {
            let _ = team.pass(ALICE).await;
            let _ = team.pass(other).await;
        }
        let asked = team.members[other].endpoint.airlock().await.unwrap();
        assert!(asked.is_empty(), "{asked:?}");
        assert!(!team.is_in(other).await);
    }
    assert_eq!(team.size(ALICE).await, 1);
    team.close().await;
}

/// Who was removed can be invited again, on the same device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_member_can_return() {
    let _serial = FAILPOINTS.lock().await;
    let team = Team::new(7411, 2).await;
    team.invite(ALICE, BOB).await;
    team.until("Bob's join", async || team.is_in(BOB).await)
        .await;
    assert_eq!(team.settled(ALICE, BOB).await, IntroductionStatus::Accepted);
    team.pass(ALICE).await.unwrap();
    team.say(ALICE, &[BOB]).await;
    let alice = &team.members[ALICE].endpoint;
    let removal = alice
        .queue_native_removal(team.space, team.members[BOB].device)
        .await
        .unwrap();
    team.clients[ALICE].flush();
    alice
        .commit_native_change(&team.clients[ALICE], removal)
        .await
        .unwrap();
    let bob = &team.members[BOB].endpoint;
    sdk::eventually(bob, || async { !team.is_in(BOB).await }).await;
    team.invite(ALICE, BOB).await;
    team.until("Bob's return", async || team.is_in(BOB).await)
        .await;
    team.say(BOB, &[ALICE]).await;
    team.say(ALICE, &[BOB]).await;
    team.close().await;
}

/// Bob's manifest refuses, and ends the exchange before Alice hears that her invitation arrived.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_is_heard_although_the_reply_before_it_was_lost() {
    let _serial = FAILPOINTS.lock().await;
    let team = Team::new(7421, 2).await;
    team.answer(BOB, ConsentAction::Admission, ConsentDecision::Deny)
        .await;
    team.invite(ALICE, BOB).await;
    failpoints::set(STEP, Action::Error);
    let lost = team.pass(ALICE).await;
    failpoints::remove(STEP);
    assert!(matches!(lost, Err(rtk_sdk::SdkError::Failpoint(_))));
    team.pass(BOB).await.unwrap();
    team.pass(ALICE).await.unwrap();
    assert_eq!(
        team.status(ALICE, BOB).await,
        Some(IntroductionStatus::Ended(
            Outcome::DeclinedByRecipientPolicy
        ))
    );
    team.close().await;
}

/// The laptop cannot take the invitation, for a reason of its own. The phone holds it for Bob, who
/// may still accept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_cannot_join_does_not_answer_for_the_others() {
    let _serial = FAILPOINTS.lock().await;
    let mut team = Team::new(7431, 2).await;
    let phone = team.link(BOB, 7438).await;
    let locator: rtk_types::CapabilityId = "locator".parse().unwrap();
    team.space = team.members[ALICE]
        .endpoint
        .create_named_space(
            team.world.pki.template(SpaceTemplate::Team),
            SpaceKind::Group,
            rtk_sdk::space_management::CreationOptions {
                name: "requires".into(),
                policy: None,
                confidentiality: rtk_types::Confidentiality::Sealed,
                discoverability: rtk_types::Discoverability::Private,
                default_burn: None,
                retention: None,
                group: rtk_mls::GroupPolicy {
                    required: [locator.clone()].into(),
                    ..Default::default()
                },
                witness_k: None,
                kt_max_staleness: None,
                verified_within: None,
            },
        )
        .await
        .unwrap();
    let alice = (&team.members[ALICE], &team.clients[ALICE]);
    team.world.publish(alice.0, alice.1, team.space).await;
    let withdrawal = rtk_policy::CapabilityWithdrawal {
        capability: locator,
        withdrawn_at: team.world.pki.now(),
        reason: "found broken".into(),
    };
    let signed = rtk_proto::Signed::sign(withdrawal, &team.world.pki.release).unwrap();
    let laptop = &team.members[BOB].endpoint;
    laptop.withdraw_capability(signed).await.unwrap();
    team.answer(phone, ConsentAction::Admission, ConsentDecision::Ask)
        .await;

    team.invite(ALICE, BOB).await;
    team.pass(ALICE).await.unwrap();
    team.pass(phone).await.unwrap();
    let _ = team.pass(BOB).await;
    let _ = team.pass(BOB).await;
    team.pass(ALICE).await.unwrap();
    assert_eq!(
        team.status(ALICE, BOB).await,
        Some(IntroductionStatus::Pending)
    );
    team.pass(phone).await.unwrap();
    sdk::accept_from_airlock(&team.members[phone], team.space).await;
    team.until("the phone's join", async || team.is_in(phone).await)
        .await;
    assert_eq!(team.settled(ALICE, BOB).await, IntroductionStatus::Accepted);
    assert!(!team.is_in(BOB).await);
    team.close().await;
}

/// What stands against a space of Alice's for Bob only until the next message arrives.
#[derive(Clone, Copy)]
enum Passing {
    /// He takes nobody he shares no space with, and she is out of the one they share.
    Apart,
    /// He takes nobody who holds a role that she was given.
    Role,
}
/// Bob accepted an invitation of Alice's by hand. Her device added his, and before he reads his
/// Welcome something about her changes for a moment in a space of Carol's that they are all in. His
/// device removes nobody for that, and joins when it is over.
async fn a_passing_state_is_waited_out(seed: u64, passing: Passing) {
    let _serial = FAILPOINTS.lock().await;
    let mut team = Team::new(seed, 3).await;
    let hers = team.space;
    let carol = &team.members[CAROL];
    let template = team.world.pki.template(SpaceTemplate::Team);
    let shared = carol.endpoint.create_space(template, SpaceKind::Group);
    let shared = shared.await.unwrap();
    team.world
        .publish(carol, &team.clients[CAROL], shared)
        .await;
    team.space = shared;
    for who in [ALICE, BOB] {
        team.invite(CAROL, who).await;
        assert_eq!(team.settled(CAROL, who).await, IntroductionStatus::Accepted);
        team.until("a join", async || team.is_in(who).await).await;
    }
    let abreast = async |team: &Team| team.at(BOB).await == team.at(CAROL).await;
    sdk::eventually(&team.members[BOB].endpoint, async || abreast(&team).await).await;
    let (ask, deny) = (ConsentDecision::Ask, ConsentDecision::Deny);
    team.answer(BOB, ConsentAction::Admission, ask).await;
    match passing {
        Passing::Apart => team.answer(BOB, ConsentAction::Contact, deny).await,
        Passing::Role => {
            let bob = &team.members[BOB];
            let held = bob.endpoint.consent_manifest(bob.principal).await;
            let mut next = held.unwrap().unwrap().statement;
            let role = ConsentSubject::Role {
                space: shared,
                role: "moderator".into(),
            };
            let global = ConsentScope::Global;
            let admission = ConsentAction::Admission;
            let rule =
                ConsentRule::new(role, admission, deny, None, global, None, false, None, None);
            next.rules.push(rule.unwrap());
            team.narrow(BOB, next).await;
        }
    }

    team.space = hers;
    team.invite(ALICE, BOB).await;
    team.pass(ALICE).await.unwrap();
    team.pass(BOB).await.unwrap();
    sdk::accept_from_airlock(&team.members[BOB], hers).await;
    team.pass(BOB).await.unwrap();
    team.until_alone(ALICE, async || team.size(ALICE).await == 2)
        .await;
    team.pass(ALICE).await.unwrap();

    let moderators = async |team: &Team, before: u64, holders: &[usize]| {
        let write = rtk_sdk::RoleWrite {
            role: "moderator".into(),
            expected: rtk_types::Generation(before),
            rights: [rtk_policy::Right::new("invite").unwrap()].into(),
            constraints: Default::default(),
            holders: holders
                .iter()
                .map(|who| team.members[*who].principal)
                .collect(),
            parents: Vec::new(),
            expires: None,
            reason: "for a moment".into(),
            stop: Default::default(),
        };
        let mutation = match before {
            0 => rtk_sdk::RoleMutation::Create,
            _ => rtk_sdk::RoleMutation::Edit,
        };
        let written = team.members[CAROL]
            .endpoint
            .write_role(shared, write, mutation);
        let written = written.await.unwrap();
        let accepted = team.clients[CAROL].wait_accepted(written, sdk::WAIT);
        accepted.await.unwrap();
    };
    team.space = shared;
    match passing {
        Passing::Apart => team.remove(CAROL, ALICE).await,
        Passing::Role => moderators(&team, 0, &[ALICE]).await,
    }
    sdk::eventually(&team.members[CAROL].endpoint, async || {
        abreast(&team).await && (team.size(CAROL).await == 2) == matches!(passing, Passing::Apart)
    })
    .await;
    team.space = hers;
    assert!(team.pass(BOB).await.is_err(), "nothing stood against it");
    team.nobody_goes_by(&[ALICE, BOB]).await;
    assert!(!team.is_in(BOB).await);

    team.space = shared;
    match passing {
        Passing::Apart => {
            team.invite(CAROL, ALICE).await;
            let again = async || team.size(BOB).await == 3;
            team.until("her return", again).await;
        }
        Passing::Role => moderators(&team, 1, &[]).await,
    }
    team.space = hers;
    team.until("Bob's join", async || team.is_in(BOB).await)
        .await;
    team.say(BOB, &[ALICE]).await;
    team.close().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_shares_no_space_with_the_inviter_for_a_moment_is_not_removed() {
    a_passing_state_is_waited_out(7701, Passing::Apart).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_takes_nobody_of_a_role_is_not_removed_while_the_inviter_holds_it() {
    a_passing_state_is_waited_out(7711, Passing::Role).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answered_invitation_joins_by_bundle_without_a_side_channel() {
    let _serial = FAILPOINTS.lock().await;
    let mut team = Team::new(7831, 2).await;
    team.let_bob_in().await;
    close_broker_client(team.clients.remove(BOB)).await;
    assert!(!team.is_in(BOB).await);
    let alice = &team.members[ALICE].endpoint;
    let bob = &team.members[BOB].endpoint;
    let files = alice
        .export_bundle_with_options(
            team.space,
            rtk_types::Seq(0),
            rtk_proto::MAX_BUNDLE_LEN,
            1,
            false,
        )
        .await
        .unwrap();
    let welcome = &files[0];
    let report = bob.import_bundle(welcome.clone()).await.unwrap();
    assert_eq!(report.items[0].outcome, None);
    assert!(team.is_in(BOB).await);
    let joined = team.at(BOB).await;
    assert_eq!(joined.0, team.at(ALICE).await.0);
    assert_eq!(team.size(BOB).await, 2);
    assert_eq!(
        bob.import_bundle(welcome.clone()).await.unwrap().items,
        report.items
    );
    assert_eq!(team.at(BOB).await, joined);
    team.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refusing_a_bundled_welcome_keeps_the_request_for_removal() {
    let _serial = FAILPOINTS.lock().await;
    let team = Team::new(7835, 2).await;
    team.let_bob_in().await;
    let alice = &team.members[ALICE].endpoint;
    let bob = &team.members[BOB].endpoint;
    let files = alice
        .export_bundle_with_options(
            team.space,
            rtk_types::Seq(0),
            rtk_proto::MAX_BUNDLE_LEN,
            1,
            false,
        )
        .await
        .unwrap();
    team.answer(BOB, ConsentAction::Admission, ConsentDecision::Deny)
        .await;
    let report = bob.import_bundle(files[0].clone()).await.unwrap();
    assert_eq!(
        report.items[0].outcome,
        Some(Outcome::DeclinedByRecipientPolicy)
    );
    assert!(!team.is_in(BOB).await);
    bob.drive_pending_joins(&team.clients[BOB]).await.unwrap();
    team.until_alone(ALICE, async || team.size(ALICE).await == 1)
        .await;
    team.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bundle_introduces_members_whose_cards_did_not_fit_the_network_welcome() {
    let _serial = FAILPOINTS.lock().await;
    let mut team = Team::new(7841, 6).await;
    let alice = &team.members[ALICE].endpoint;
    for who in CAROL..team.members.len() {
        team.invite(ALICE, who).await;
        team.until("member admitted", async || team.is_in(who).await)
            .await;
    }
    large_cards::grow(&team.world.pki, alice, &team.members[CAROL..]).await;
    team.invite(ALICE, BOB).await;
    team.pass(ALICE).await.unwrap();
    team.pass(BOB).await.unwrap();
    team.until_alone(ALICE, async || team.size(ALICE).await == 6)
        .await;
    team.pass(ALICE).await.unwrap();
    close_broker_client(team.clients.remove(BOB)).await;
    let files = alice
        .export_bundle_with_options(
            team.space,
            rtk_types::Seq(0),
            rtk_proto::MAX_BUNDLE_LEN,
            1,
            false,
        )
        .await
        .unwrap();
    let bob = &team.members[BOB].endpoint;
    assert!(!team.is_in(BOB).await);
    let report = bob.import_bundle(files[0].clone()).await.unwrap();
    assert_eq!(report.items[0].outcome, None);
    assert_eq!(team.size(BOB).await, 6);
    team.close().await;
}

/// Pause Alice's first signed policy write after her read. All frames, including
/// the stale-generation refusal, come from the real client and broker.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_administrator_publishes_between_the_writers_read_and_write() {
    use rtk_broker::retention_policy::{Current, Read};
    use rtk_proto::{Frame, FrameTransport, TransportError};
    use rtk_sdk::{Connector, WssConnector, WssTransport};
    use rtk_types::Discoverability::Unlisted;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::sync::Notify;

    #[derive(Default)]
    struct Race {
        ready: Notify,
        release: Notify,
        stale: AtomicBool,
        reads: AtomicUsize,
        writes: AtomicUsize,
    }
    struct Paused<T> {
        inner: T,
        race: Arc<Race>,
        pending: Option<u64>,
    }
    impl Connector for Paused<WssConnector> {
        type Transport = Paused<WssTransport>;
        async fn connect(&mut self) -> rtk_sdk::Result<(Self::Transport, Option<[u8; 32]>)> {
            let (inner, exporter) = self.inner.connect().await?;
            Ok((
                Paused {
                    inner,
                    race: self.race.clone(),
                    pending: None,
                },
                exporter,
            ))
        }
    }
    impl FrameTransport for Paused<WssTransport> {
        fn max_frame_len(&self) -> usize {
            self.inner.max_frame_len()
        }
        async fn send(&mut self, frame: Frame) -> Result<(), TransportError> {
            if let Ok(batch) = rtk_sdk::SessionBatch::open(&frame) {
                for sent in batch.statement.frames {
                    if sent.is::<Read>() {
                        self.race.reads.fetch_add(1, Ordering::SeqCst);
                    }
                    if sent.op == "retention.policy"
                        && self.race.writes.fetch_add(1, Ordering::SeqCst) == 0
                    {
                        self.pending = Some(sent.corr);
                        self.race.ready.notify_one();
                        self.race.release.notified().await;
                    }
                }
            }
            self.inner.send(frame).await
        }
        async fn recv(&mut self) -> Result<Frame, TransportError> {
            let frame = self.inner.recv().await?;
            if self.pending == Some(frame.corr) {
                self.pending = None;
                let stale = frame
                    .open::<rtk_proto::Refused>()
                    .is_ok_and(|reply| reply.outcome == Outcome::PolicyInputStale);
                self.race.stale.store(stale, Ordering::SeqCst);
            }
            Ok(frame)
        }
    }

    let _serial = FAILPOINTS.lock().await;
    let mut team = Team::new(7895, 2).await;
    team.invite(ALICE, BOB).await;
    assert_eq!(team.settled(ALICE, BOB).await, IntroductionStatus::Accepted);
    team.until("Bob's join", async || team.is_in(BOB).await)
        .await;
    team.give(BOB, &["space:admin"]).await;
    let space = team.space;
    let alice = &team.members[ALICE].endpoint;
    let bob = &team.members[BOB].endpoint;
    let base = alice.managed_policy(space).await.unwrap().generation;
    let (id, revision) = alice
        .change_space_policy(
            space,
            base,
            rtk_sdk::space_management::PolicyChange {
                discoverability: Some(Unlisted),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    team.clients[ALICE]
        .wait_accepted(id, sdk::WAIT)
        .await
        .unwrap();
    team.until("Bob reads Alice's decision", async || {
        bob.managed_policy(space).await.unwrap().generation == revision
    })
    .await;

    close_broker_client(team.clients.remove(ALICE)).await;
    let race = Arc::new(Race::default());
    let connector = Paused {
        inner: team.world.connector(),
        race: race.clone(),
        pending: None,
    };
    let hers = BrokerClient::start_bootstrap(alice.clone(), connector);
    hers.connected(sdk::WAIT).await.unwrap();
    hers.flush();
    hers.read_through(space, sdk::WAIT).await.unwrap();
    team.clients.insert(ALICE, Arc::new(hers));
    let his = &team.clients[BOB];
    let read = Read { space };
    let before: Current = his.request(&read, sdk::WAIT).await.unwrap();
    let competing = async {
        race.ready.notified().await;
        assert_eq!(race.reads.load(Ordering::SeqCst), 1);
        bob.publish_managed_policy(his, space).await.unwrap();
        race.release.notify_one();
    };
    let writer = alice.publish_managed_policy(&team.clients[ALICE], space);
    let (answer, ()) = tokio::time::timeout(sdk::WAIT, async { tokio::join!(writer, competing) })
        .await
        .unwrap();
    assert!(race.stale.load(Ordering::SeqCst));
    answer.unwrap();
    assert_eq!(race.reads.load(Ordering::SeqCst), 2);
    assert_eq!(race.writes.load(Ordering::SeqCst), 1);
    let after: Current = his.request(&read, sdk::WAIT).await.unwrap();
    assert_eq!(
        after.policy.generation,
        before.policy.generation.next().unwrap()
    );
    assert_eq!(after.policy.visibility, Unlisted);
    assert!(!alice.published_visibility_differs(space).await.unwrap());
    team.close().await;
}

impl Team {
    async fn propose(&self, by: usize, to: usize, new: bool) -> SpaceId {
        let from = &self.members[by].endpoint;
        let template = self.world.pki.template(SpaceTemplate::Direct);
        let opened = from
            .open_direct(template, self.members[to].principal, new, None)
            .await
            .unwrap();
        let rtk_sdk::DirectSpace::Proposed { space, invitation } = opened else {
            panic!("expected a proposal")
        };
        from.introduce(*invitation).await.unwrap();
        space
    }
}

/// Neither side knows of the other proposal when it asks. Only one controller
/// should be asked, unless a second topic was explicitly requested.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn conversations_crossed_proposals_respect_new() {
    let _serial = FAILPOINTS.lock().await;
    for new in [false, true] {
        let team = Team::new(18021, 2).await;
        for who in [ALICE, BOB] {
            team.answer(who, ConsentAction::Contact, ConsentDecision::Ask)
                .await;
        }
        let first = team.propose(ALICE, BOB, false).await;
        let second = team.propose(BOB, ALICE, new).await;
        for who in [ALICE, BOB, ALICE, BOB] {
            team.pass(who).await.unwrap();
        }
        let mut questions = Vec::new();
        for (who, space) in [(ALICE, second), (BOB, first)] {
            if team.is_asked(who).await {
                questions.push((who, space));
            }
        }
        assert_eq!(questions.len(), if new { 2 } else { 1 });
        for &(who, space) in &questions {
            sdk::accept_from_airlock(&team.members[who], space).await;
        }
        for (_, space) in questions {
            team.until("both sides open the same conversation", async || {
                team.members[ALICE].endpoint.space_info(space).await.is_ok()
                    && team.members[BOB].endpoint.space_info(space).await.is_ok()
            })
            .await;
            if !new {
                for (who, peer) in [(ALICE, BOB), (BOB, ALICE)] {
                    let endpoint = &team.members[who].endpoint;
                    assert_eq!(
                        endpoint
                            .direct_space(team.members[peer].principal)
                            .await
                            .unwrap(),
                        Some(space)
                    );
                    let other = if space == first { second } else { first };
                    assert!(endpoint.space_info(other).await.is_err());
                }
            }
        }
        team.close().await;
    }
}

/// The non-creator's new device needs its own consent. It gets the existing
/// conversation and can write to both other devices without anyone inviting it by hand.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn conversations_new_device_is_asked_once_and_joins_after_consent() {
    let _serial = FAILPOINTS.lock().await;
    let clock = Arc::new(ManualClock::new(SystemClock.now()));
    let mut team = Team::new_on(clock.clone(), 18031, 2).await;
    team.space = team.propose(ALICE, BOB, false).await;
    team.pass(ALICE).await.unwrap();
    team.pass(BOB).await.unwrap();
    sdk::accept_from_airlock(&team.members[BOB], team.space).await;
    team.until("first pair", async || team.is_in(BOB).await)
        .await;
    let laptop = team.link(BOB, 18033).await;
    team.answer(laptop, ConsentAction::Admission, ConsentDecision::Ask)
        .await;
    team.consult_log().await;
    team.until("the new device is asked", async || {
        team.is_asked(laptop).await
    })
    .await;
    let held = team.members[laptop].endpoint.airlock().await.unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].space, team.space);
    assert_eq!(held[0].inviter, team.members[BOB].principal);
    assert!(!held[0].introduction);
    assert!(!team.is_in(laptop).await);
    assert_eq!(team.size(BOB).await, 2);
    sdk::accept_from_airlock(&team.members[laptop], team.space).await;
    team.until("three devices in the pair", async || {
        team.is_in(laptop).await && team.size(ALICE).await == 3 && team.size(BOB).await == 3
    })
    .await;
    team.say(laptop, &[ALICE, BOB]).await;
    // Only the higher-numbered member takes passes after the next link.
    let other = if team.members[BOB].device > team.members[laptop].device {
        BOB
    } else {
        laptop
    };
    let third = team.link(BOB, 18034).await;
    team.answer(third, ConsentAction::Admission, ConsentDecision::Ask)
        .await;
    team.consult_log().await;
    team.pass(other).await.unwrap();
    team.pass(third).await.unwrap();
    assert!(!team.is_asked(third).await);
    clock.advance(DurationMs::from_secs(61));
    team.pass(other).await.unwrap();
    team.until_alone(third, async || team.is_asked(third).await)
        .await;
    sdk::accept_from_airlock(&team.members[third], team.space).await;
    team.pass(third).await.unwrap();
    team.until_alone(other, async || team.size(other).await == 4)
        .await;
    team.pass(other).await.unwrap();
    team.until_alone(third, async || team.is_in(third).await)
        .await;
    team.say(third, &[ALICE, other]).await;
    team.close().await;
}

/// A disclosed global contact denial still excludes a stranger. A current
/// co-member can ask about another group, subject to the admission rule.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn conversations_closed_to_introductions_still_takes_a_members_invitation() {
    let _serial = FAILPOINTS.lock().await;
    let mut team = Team::new(18041, 3).await;
    team.invite(ALICE, BOB).await;
    team.until("a shared space", async || team.is_in(BOB).await)
        .await;
    team.answer(BOB, ConsentAction::Contact, ConsentDecision::Deny)
        .await;
    let bob = &team.members[BOB];
    let manifest = bob
        .endpoint
        .consent_manifest(bob.principal)
        .await
        .unwrap()
        .unwrap();
    let rule = manifest
        .statement
        .rules
        .iter()
        .position(|rule| rule.action() == ConsentAction::Contact)
        .unwrap();
    bob.endpoint
        .publish_broker_consent(&team.clients[BOB], [rule].into(), None)
        .await
        .unwrap();
    for by in [CAROL, ALICE] {
        let owner = &team.members[by];
        let template = team.world.pki.template(SpaceTemplate::Team);
        team.space = owner
            .endpoint
            .create_space(template, SpaceKind::Group)
            .await
            .unwrap();
        team.world
            .publish(owner, &team.clients[by], team.space)
            .await;
        team.invite(by, BOB).await;
        let sent = async || {
            owner
                .endpoint
                .sent_introductions()
                .await
                .unwrap()
                .into_iter()
                .find(|item| item.space == team.space)
                .unwrap()
                .status
        };
        if by == CAROL {
            let refusal = team.pass(by).await.unwrap_err();
            assert_eq!(refusal.outcome(), Outcome::DeclinedByRecipientPolicy);
            assert!(!team.is_in(BOB).await);
        } else {
            team.until("the member's invitation", async || team.is_in(BOB).await)
                .await;
            assert_eq!(sent().await, IntroductionStatus::Accepted);
            team.say(BOB, &[ALICE]).await;
        }
    }
    team.close().await;
}
