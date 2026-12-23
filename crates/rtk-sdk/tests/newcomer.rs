//! What a newly admitted device holds (PRD §7.7, §11.3, §12.1–§12.3, §4.3): the authority state
//! the space's members hold, from the moment it joins, whoever admits it and whoever is away. It
//! is `unchecked` until a holder other than its committer confirms it, and works meanwhile. No
//! single member can make it take another state as confirmed, no set of members can while an
//! honest one speaks, and every false statement ends at evidence that names its signer. The cases
//! are those of `docs/notes/newcomer-state.md`.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use common::{Member, Pki, WAIT, eventually, introduce, join};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_policy::{Right, SpaceTemplate};
use rtk_proto::{AndonControl, ControlPayload, Payload, PrincipalKind, Signed};
use rtk_sdk::{
    AndonScope, AuthorityAction, AuthorityRules, BrokerClient, Compose, FalseState, Invitation,
    JoinDecision, RoleEdit, RoleMutation, RoleWrite, SdkError, SpaceKind, SpaceState,
    StateConfirmation, Welcome,
};
use rtk_types::{
    DurationMs, Generation, HasOutcome, Outcome, PrincipalId, Seq, SpaceId, Timestamp,
};

const ANCHOR: &str = "rtk-sdk.state-anchor/1";

struct Team {
    pki: Pki,
    alice: Member,
    bob: Member,
    a: BrokerClient,
    b: Option<BrokerClient>,
    space: SpaceId,
    broker: common::SqliteBroker,
}

async fn team(seed: u64) -> Team {
    team_on(common::system_pki(), seed).await
}

/// Alice, who creates the space, and Bob, both online.
async fn team_on(pki: Pki, seed: u64) -> Team {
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
    join(&pki, &alice, &a, &bob, space).await;
    Team {
        pki,
        alice,
        bob,
        a,
        b: Some(b),
        space,
        broker,
    }
}

fn rights(names: &[&str]) -> BTreeSet<Right> {
    names
        .iter()
        .map(|name| Right::new(*name).unwrap())
        .collect()
}

fn write(role: &str, expected: u64, names: &[&str], holders: &[PrincipalId]) -> RoleWrite {
    RoleWrite {
        role: role.into(),
        expected: Generation(expected),
        rights: rights(names),
        constraints: BTreeSet::new(),
        holders: holders.iter().copied().collect(),
        parents: Vec::new(),
        expires: None,
        reason: format!("{role} at version {}", expected + 1),
        stop: BTreeSet::new(),
    }
}

fn device_key(member: &Member) -> rtk_crypto::SigningKey {
    use rtk_crypto::KeyStore;
    member
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap()
}

impl Team {
    /// Alice writes a role; it is applied at every member in `at`.
    async fn role(&self, mutation: RoleMutation, write: RoleWrite, at: &[&Member]) {
        let role = write.role.clone();
        let version = Generation(write.expected.0 + 1);
        let id = self
            .alice
            .endpoint
            .write_role(self.space, write, mutation)
            .await
            .unwrap();
        self.a.wait_accepted(id, WAIT).await.unwrap();
        for member in at {
            eventually(&member.endpoint, || async {
                member
                    .endpoint
                    .role_record(self.space, role.clone())
                    .await
                    .is_ok_and(|record| record.version == version)
            })
            .await;
        }
    }

    /// The decision `member`'s endpoint reaches for Bob's `operation`.
    async fn decision(
        &self,
        member: &Member,
        operation: &str,
    ) -> Result<Option<Outcome>, SdkError> {
        Ok(member
            .endpoint
            .authority(
                self.space,
                self.bob.principal,
                Some(AuthorityAction {
                    operation: operation.into(),
                    thread: None,
                }),
            )
            .await?
            .decision
            .unwrap()
            .1)
    }

    /// Admit `guest` with `invitation` (Alice's, possibly altered), up to the Welcome.
    async fn welcome(&self, guest: &Member, invitation: Signed<Invitation>) -> (Seq, Welcome) {
        let offer = match guest
            .endpoint
            .consider_invitation(invitation)
            .await
            .unwrap()
        {
            JoinDecision::Offer(offer) => *offer,
            JoinDecision::Held { .. } => common::accept_from_airlock(guest, self.space).await,
            other => panic!("{other:?}"),
        };
        let pending = self.alice.endpoint.admit(offer).await.unwrap();
        let seq = self.a.wait_accepted(pending.commit, WAIT).await.unwrap();
        (seq, self.alice.endpoint.welcome(pending).await.unwrap())
    }

    /// Alice admits `guest`.
    async fn admit(&self, guest: &Member) -> Seq {
        let invitation = self.invitation(guest).await;
        let (seq, welcome) = self.welcome(guest, invitation).await;
        guest.endpoint.accept_welcome(welcome).await.unwrap();
        seq
    }

    async fn invitation(&self, guest: &Member) -> Signed<Invitation> {
        self.alice
            .endpoint
            .invite(self.space, guest.principal)
            .await
            .unwrap()
    }

    /// The signed current version of `role`, as members hold it.
    async fn held_role(&self, guest: &Member, role: &str) -> Signed<RoleEdit> {
        self.invitation(guest).await.statement.policy.roles[role].clone()
    }

    /// Bob goes away: he hears and sends nothing until [`back`](Self::back).
    async fn away(&mut self) {
        self.b.take().unwrap().close().await;
    }

    async fn back(&mut self) {
        let b = BrokerClient::start(self.bob.endpoint.clone(), self.broker.connector());
        b.connected(WAIT).await.unwrap();
        self.b = Some(b);
    }

    /// Every one of `members` has applied everything sequenced so far.
    async fn caught_up(&self, members: &[&Member]) {
        let tip = self
            .broker
            .log(self.space)
            .await
            .last()
            .unwrap()
            .annotation
            .statement
            .seq;
        for member in members {
            eventually(&member.endpoint, || async {
                member
                    .endpoint
                    .space_info(self.space)
                    .await
                    .is_ok_and(|info| info.cursor >= tip)
            })
            .await;
        }
    }

    async fn confirmed(&self, member: &Member) {
        eventually(&member.endpoint, || async {
            self.is_confirmed(member).await
        })
        .await;
    }
    async fn is_confirmed(&self, member: &Member) -> bool {
        member
            .endpoint
            .state_confirmation(self.space)
            .await
            .unwrap()
            == StateConfirmation::Confirmed
    }

    async fn contradicted(&self, member: &Member) {
        eventually(&member.endpoint, || async {
            self.state(member).await == SpaceState::Contradicted
        })
        .await;
    }
    async fn state(&self, member: &Member) -> SpaceState {
        member.endpoint.space_info(self.space).await.unwrap().state
    }

    /// Everything one member holds that decides who may do what, as its endpoint reports it.
    async fn authority(&self, member: &Member) -> String {
        let endpoint = &member.endpoint;
        let members = endpoint.space_info(self.space).await.unwrap().members;
        let mut views = Vec::new();
        for principal in members {
            views.push(
                endpoint
                    .authority(self.space, principal, None)
                    .await
                    .unwrap(),
            );
        }
        let roles = endpoint.role_records(self.space).await.unwrap();
        let andons = endpoint.andons(self.space).await.unwrap();
        format!("{views:#?} {roles:#?} {andons:#?}")
    }
    async fn agree(&self, members: &[&Member]) {
        self.caught_up(members).await;
        let expected = self.authority(members[0]).await;
        for member in &members[1..] {
            assert_eq!(self.authority(member).await, expected);
        }
    }

    /// `member` sends a control with a body of its own making.
    async fn send_raw(&self, member: &Member, name: &str, body: Vec<u8>) -> rtk_sdk::OutboxId {
        let thread = member
            .endpoint
            .space_info(self.space)
            .await
            .unwrap()
            .main_thread;
        member
            .endpoint
            .send(Compose::new(
                self.space,
                thread,
                Payload::Control(ControlPayload::Domain {
                    name: name.into(),
                    body,
                }),
            ))
            .await
            .unwrap()
    }

    /// A `caller` role that lets Bob start calls, then tightened to nothing. Returns the version
    /// from before the tightening.
    async fn tightened_caller(&self, guest: &Member) -> Signed<RoleEdit> {
        let both = [&self.alice, &self.bob];
        self.role(
            RoleMutation::Create,
            write("caller", 0, &["call:start"], &[self.bob.principal]),
            &both,
        )
        .await;
        let before = self.held_role(guest, "caller").await;
        self.role(
            RoleMutation::Edit,
            write("caller", 1, &[], &[self.bob.principal]),
            &both,
        )
        .await;
        before
    }

    async fn close(self, guests: Vec<BrokerClient>) {
        for client in guests.into_iter().chain(self.b) {
            client.close().await;
        }
        self.a.close().await;
    }
}

/// A handoff that lies about `roles` only. The speaking policy exists in builds with calls.
#[allow(clippy::needless_update)]
fn false_roles(roles: BTreeMap<String, Signed<RoleEdit>>) -> FalseState {
    FalseState {
        roles,
        ..Default::default()
    }
}

/// A person who knows every one of `others`, with a broker connection, not yet a member.
async fn person(t: &Team, seed: u64, others: &[&Member]) -> (Member, BrokerClient) {
    let member = Member::enroll(&t.pki, seed, PrincipalKind::Human).await;
    for other in others {
        introduce(other, &member).await;
    }
    let client = BrokerClient::start(member.endpoint.clone(), t.broker.connector());
    client.connected(WAIT).await.unwrap();
    (member, client)
}

async fn carol_of(t: &Team, seed: u64) -> (Member, BrokerClient) {
    person(t, seed, &[&t.alice, &t.bob]).await
}

/// The whole authority state reaches a newcomer: a tightened role, a role with a restriction and
/// a parent, a grant, a revocation, a restriction on a member and an andon. It holds it at once
/// and is confirmed by the member who did not admit it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_holds_the_members_authority_state() {
    let t = team(9801).await;
    let (carol, c) = carol_of(&t, 9803).await;
    let both = [&t.alice, &t.bob];
    t.tightened_caller(&carol).await;
    let mut limited = write("limited", 0, &["call:join"], &[t.bob.principal]);
    limited.constraints = BTreeSet::from([rtk_policy::Constraint::NoExternalEffects]);
    limited.parents = vec!["caller".into()];
    t.role(RoleMutation::Create, limited, &both).await;
    t.role(
        RoleMutation::Create,
        write(
            "host",
            0,
            &["call:join", "call:start"],
            &[t.alice.principal],
        ),
        &both,
    )
    .await;
    let mut grants = Vec::new();
    for right in ["call:start", "call:join"] {
        grants.push(
            t.alice
                .endpoint
                .issue_grant(
                    t.space,
                    t.bob.principal,
                    t.bob.endpoint.device_key(),
                    rights(&[right]),
                    t.alice
                        .endpoint
                        .now()
                        .saturating_add(DurationMs::from_mins(30)),
                    None,
                    None,
                )
                .await
                .unwrap(),
        );
    }
    t.alice
        .endpoint
        .revoke_grant(t.space, grants.remove(0))
        .await
        .unwrap();
    let restricted = AuthorityRules {
        restrictions: rtk_policy::MandatoryRestrictions {
            denied_rights: rights(&["notice:post"]),
            ..Default::default()
        },
        ..Default::default()
    };
    t.alice
        .endpoint
        .publish_authority(t.space, t.bob.principal, restricted)
        .await
        .unwrap();
    let last = t
        .alice
        .endpoint
        .andon(
            t.space,
            AndonScope::Principal(t.bob.principal),
            AndonControl::PauseDispatch,
            true,
        )
        .await
        .unwrap();
    t.a.wait_accepted(last, WAIT).await.unwrap();
    t.caught_up(&both).await;

    t.admit(&carol).await;
    // At once, before anyone else has spoken.
    let held = t.authority(&carol).await;
    assert_eq!(held, t.authority(&t.alice).await);
    assert!(held.contains("limited") && held.contains("pause_dispatch: true"));
    t.confirmed(&carol).await;
    t.agree(&[&t.alice, &t.bob, &carol]).await;
    // And from then on it follows like any member.
    t.role(
        RoleMutation::Edit,
        write("host", 1, &["call:start"], &[t.alice.principal]),
        &[&t.alice, &t.bob, &carol],
    )
    .await;
    t.agree(&[&t.alice, &t.bob, &carol]).await;
    for member in [&t.alice, &t.bob, &carol] {
        assert_eq!(t.state(member).await, SpaceState::Active);
    }
    t.close(vec![c]).await;
}

/// The committer falls silent for good once its Welcome is out: the newcomer has its state, and
/// the other holder confirms it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_is_confirmed_when_its_committer_is_gone_after_the_welcome() {
    let t = team(9811).await;
    let (carol, c) = carol_of(&t, 9813).await;
    t.tightened_caller(&carol).await;
    let invitation = t.invitation(&carol).await;
    let (_, welcome) = t.welcome(&carol, invitation).await;
    let Team {
        a, b, bob, space, ..
    } = t;
    a.close().await;
    carol.endpoint.accept_welcome(welcome).await.unwrap();
    eventually(&carol.endpoint, || async {
        carol.endpoint.state_confirmation(space).await.unwrap() == StateConfirmation::Confirmed
    })
    .await;
    assert_eq!(
        carol.endpoint.role_records(space).await.unwrap(),
        bob.endpoint.role_records(space).await.unwrap()
    );
    b.unwrap().close().await;
    c.close().await;
}

/// With the only other holder away the newcomer is unchecked, says so, and works: it reads and
/// changes authority, posts, and admits someone itself. When the holder is back, everyone's
/// state is confirmed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unchecked_newcomer_works_until_the_absent_holder_confirms_it() {
    let mut t = team(9821).await;
    let (carol, c) = carol_of(&t, 9823).await;
    let (dave, d) = person(&t, 9824, &[&t.alice, &t.bob, &carol]).await;
    let both = [&t.alice, &t.bob];
    t.role(
        RoleMutation::Create,
        write(
            "hosts",
            0,
            &["role:create", "invite", "call:start"],
            &[t.alice.principal],
        ),
        &both,
    )
    .await;
    t.away().await;
    let added = t.admit(&carol).await;
    let unchecked = StateConfirmation::Unchecked {
        source: t.alice.principal,
        since: added,
    };
    assert_eq!(
        carol.endpoint.state_confirmation(t.space).await.unwrap(),
        unchecked
    );
    assert_eq!(
        carol
            .endpoint
            .space_info(t.space)
            .await
            .unwrap()
            .confirmation,
        unchecked,
        "the space says how sure this device is of it"
    );
    t.role(
        RoleMutation::Edit,
        write(
            "hosts",
            1,
            &["role:create", "invite", "call:start"],
            &[t.alice.principal, carol.principal],
        ),
        &[&t.alice, &carol],
    )
    .await;
    // Nothing is refused for being unchecked.
    assert_eq!(t.decision(&carol, "send").await.unwrap(), None);
    let created = carol
        .endpoint
        .write_role(
            t.space,
            write("mine", 0, &["call:join"], &[t.bob.principal]),
            RoleMutation::Create,
        )
        .await
        .unwrap();
    c.wait_accepted(created, WAIT).await.unwrap();
    let thread = carol
        .endpoint
        .space_info(t.space)
        .await
        .unwrap()
        .main_thread;
    let text = carol
        .endpoint
        .send_text(t.space, thread, "at work".into())
        .await
        .unwrap();
    c.wait_accepted(text, WAIT).await.unwrap();
    t.caught_up(&[&t.alice, &carol]).await;
    join(&t.pki, &carol, &c, &dave, t.space).await;
    // Alice stands behind Carol's state, so her word about Dave's would be the same word twice.
    t.caught_up(&[&t.alice, &carol, &dave]).await;
    assert!(!t.is_confirmed(&dave).await);
    assert!(!t.is_confirmed(&carol).await);

    t.back().await;
    t.confirmed(&carol).await;
    t.confirmed(&dave).await;
    t.agree(&[&t.alice, &t.bob, &carol, &dave]).await;
    t.close(vec![c, d]).await;
}

/// An absent holder that is removed holds nothing up any more: the committer is the sole holder
/// left, whose word is the state.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removing_the_absent_holder_settles_a_pending_admission() {
    let mut t = team(9831).await;
    let (carol, c) = carol_of(&t, 9833).await;
    let (dave, d) = person(&t, 9834, &[&t.alice, &t.bob, &carol]).await;
    t.away().await;
    t.admit(&carol).await;
    // Dave joins while Carol's own admission is open, so neither can confirm the other.
    t.admit(&dave).await;
    t.caught_up(&[&t.alice, &carol, &dave]).await;
    assert!(!t.is_confirmed(&carol).await);
    let removal = t
        .alice
        .endpoint
        .remove_device(t.space, t.bob.device)
        .await
        .unwrap();
    t.a.wait_accepted(removal, WAIT).await.unwrap();
    t.confirmed(&carol).await;
    // Carol is a holder now, and confirms Dave.
    t.confirmed(&dave).await;
    t.agree(&[&t.alice, &carol, &dave]).await;
    t.close(vec![c, d]).await;
}

/// A newcomer removed while its admission is open leaves nothing pending, and starts afresh when
/// it is admitted again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_removed_while_unchecked_starts_afresh_when_it_returns() {
    let mut t = team(9841).await;
    let (carol, c) = carol_of(&t, 9843).await;
    let (dave, d) = person(&t, 9844, &[&t.alice, &t.bob, &carol]).await;
    t.away().await;
    t.admit(&carol).await;
    let removal = t
        .alice
        .endpoint
        .remove_device(t.space, carol.device)
        .await
        .unwrap();
    t.a.wait_accepted(removal, WAIT).await.unwrap();
    t.admit(&dave).await;
    t.back().await;
    t.confirmed(&dave).await;
    t.agree(&[&t.alice, &t.bob, &dave]).await;
    t.close(vec![c, d]).await;
}

/// A sole existing holder defines the state: there is nothing it could differ from.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sole_holders_word_is_the_state() {
    let t = team(9846).await;
    let space = t
        .alice
        .endpoint
        .create_space(t.pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&t.pki, &t.alice, &t.a, &t.bob, space).await;
    assert_eq!(
        t.bob.endpoint.state_confirmation(space).await.unwrap(),
        StateConfirmation::Confirmed
    );
    t.close(vec![]).await;
}

/// The state is the one at the Add, not the one the invitation was signed with: a rolled-back
/// role an inviter re-signs into it changes nothing, and an authority change sequenced after it
/// is there, so that the next one applies in order.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_invitations_copy_of_the_state_does_not_count() {
    let t = team(9851).await;
    let (carol, c) = carol_of(&t, 9853).await;
    let old = t.tightened_caller(&carol).await;
    let mut stale = t.invitation(&carol).await.statement;
    stale.policy.roles.insert("caller".into(), old);
    let stale = Signed::sign(stale, &device_key(&t.alice)).unwrap();
    let publish = async |names: &[&str], expected: Option<Outcome>, at: &[&Member]| {
        let rules = AuthorityRules {
            rights: Some(rights(names)),
            ..Default::default()
        };
        let id = t
            .alice
            .endpoint
            .publish_authority(t.space, t.bob.principal, rules)
            .await
            .unwrap();
        t.a.wait_accepted(id, WAIT).await.unwrap();
        for member in at {
            eventually(&member.endpoint, || async {
                t.decision(member, "call:join").await.ok() == Some(expected.clone())
            })
            .await;
        }
    };
    publish(&["send", "call:join"], None, &[&t.alice, &t.bob]).await;
    let (_, welcome) = t.welcome(&carol, stale).await;
    carol.endpoint.accept_welcome(welcome).await.unwrap();
    let denied = Some(Outcome::PolicyDenied);
    assert_eq!(t.decision(&carol, "call:start").await.unwrap(), denied);
    assert_eq!(t.decision(&carol, "call:join").await.unwrap(), None);
    t.confirmed(&carol).await;
    publish(&["send"], denied, &[&t.alice, &t.bob, &carol]).await;
    t.agree(&[&t.alice, &t.bob, &carol]).await;
    t.close(vec![c]).await;
}

/// A role whose editor has since lost the right to write it, and left, still counts at a newcomer
/// as it does at every member: the newcomer is shown who the editor was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_counts_a_role_whose_editor_left_since() {
    let t = team(9861).await;
    let (editor, e) = person(&t, 9864, &[&t.alice, &t.bob]).await;
    t.admit(&editor).await;
    t.caught_up(&[&t.alice, &t.bob, &editor]).await;
    let all = [&t.alice, &t.bob, &editor];
    t.role(
        RoleMutation::Create,
        write("editors", 0, &["role:create"], &[editor.principal]),
        &all,
    )
    .await;
    let id = editor
        .endpoint
        .write_role(
            t.space,
            write("caller", 0, &["call:start"], &[t.bob.principal]),
            RoleMutation::Create,
        )
        .await
        .unwrap();
    e.wait_accepted(id, WAIT).await.unwrap();
    t.caught_up(&all).await;
    let removal = t
        .alice
        .endpoint
        .remove_device(t.space, editor.device)
        .await
        .unwrap();
    t.a.wait_accepted(removal, WAIT).await.unwrap();
    // Carol never met the editor.
    let (carol, c) = carol_of(&t, 9863).await;
    t.admit(&carol).await;
    assert_eq!(t.decision(&carol, "call:start").await.unwrap(), None);
    t.confirmed(&carol).await;
    t.agree(&[&t.alice, &t.bob, &carol]).await;
    t.close(vec![c, e]).await;
}

/// The policy bundle in force may be the work of a member that no longer administers the space.
/// Its signature shows who wrote it; that it could then is what the members' log showed them, so
/// it keeps nobody out who is admitted later.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_takes_a_policy_whose_author_no_longer_administers_the_space() {
    let t = team(9971).await;
    let (carol, c) = carol_of(&t, 9973).await;
    let both = [&t.alice, &t.bob];
    t.role(
        RoleMutation::Create,
        write("deputy", 0, &["space:admin"], &[t.bob.principal]),
        &both,
    )
    .await;
    let info = t.bob.endpoint.space_info(t.space).await.unwrap();
    let (id, generation) = t
        .bob
        .endpoint
        .change_space_policy(
            t.space,
            info.policy_generation,
            rtk_sdk::space_management::PolicyChange {
                kt_max_staleness: Some(DurationMs::from_mins(30)),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    t.b.as_ref().unwrap().wait_accepted(id, WAIT).await.unwrap();
    t.caught_up(&both).await;
    t.role(
        RoleMutation::Edit,
        write("deputy", 1, &["space:admin"], &[]),
        &both,
    )
    .await;
    t.admit(&carol).await;
    let held = carol.endpoint.managed_policy(t.space).await.unwrap();
    assert_eq!(held.generation, generation);
    assert_eq!(held.kt_max_staleness, DurationMs::from_mins(30));
    t.confirmed(&carol).await;
    t.agree(&[&t.alice, &t.bob, &carol]).await;
    t.close(vec![c]).await;
}

/// A committer that keeps to its lie, in the handoff and in an anchor, gains nothing while
/// another member holds the state: the newcomer takes no confirmation from it, and stops when
/// the honest member states its digest, even though the liar spoke first and ends the epoch at
/// once to keep it from being heard.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_committer_that_lies_consistently_is_found_out() {
    let mut t = team(9871).await;
    let (carol, c) = carol_of(&t, 9873).await;
    let (dave, d) = person(&t, 9874, &[&t.alice, &t.bob, &carol]).await;
    t.admit(&dave).await;
    t.caught_up(&[&t.alice, &t.bob, &dave]).await;
    // Dave takes no further part: he is only somebody to remove.
    d.close().await;
    let before = t.tightened_caller(&carol).await;
    t.alice
        .endpoint
        .falsify_state(
            t.space,
            false_roles(BTreeMap::from([("caller".to_owned(), before)])),
        )
        .await
        .unwrap();
    t.away().await;
    t.admit(&carol).await;
    let lie = t.alice.endpoint.false_anchor(t.space).await.unwrap();
    let lie = t.send_raw(&t.alice, ANCHOR, lie).await;
    let lie = t.a.wait_accepted(lie, WAIT).await.unwrap();
    eventually(&carol.endpoint, || async {
        carol.endpoint.space_info(t.space).await.unwrap().cursor >= lie
    })
    .await;
    // Carol works with the false state, and knows that nobody but Alice vouches for it.
    assert_eq!(t.decision(&carol, "call:start").await.unwrap(), None);
    assert!(!t.is_confirmed(&carol).await);
    let removal = t
        .alice
        .endpoint
        .remove_device(t.space, dave.device)
        .await
        .unwrap();
    t.a.wait_accepted(removal, WAIT).await.unwrap();

    t.back().await;
    t.contradicted(&t.bob).await;
    t.contradicted(&carol).await;
    // What Carol stopped at is Bob's signed statement; he then said nothing more.
    let said = || async {
        t.broker
            .log(t.space)
            .await
            .iter()
            .filter(|item| {
                item.header.statement.sender_device == t.bob.device
                    && item.annotation.statement.seq > lie
            })
            .count()
    };
    assert_eq!(said().await, 1);
    let thread = t
        .bob
        .endpoint
        .space_info(t.space)
        .await
        .unwrap()
        .main_thread;
    assert!(
        t.bob
            .endpoint
            .send_text(t.space, thread, "more".into())
            .await
            .is_err()
    );
    assert_eq!(said().await, 1);
    t.close(vec![c]).await;
}

/// Two members who agree on a lie can get it confirmed only for as long as no honest member
/// speaks. When one does, the newcomer stops, with the conflicting statements as evidence.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_colluding_members_do_not_outvote_an_honest_one() {
    let mut t = team(9881).await;
    let (dave, d) = person(&t, 9884, &[&t.alice, &t.bob]).await;
    t.admit(&dave).await;
    t.confirmed(&dave).await;
    let (carol, c) = person(&t, 9883, &[&t.alice, &t.bob, &dave]).await;
    let before = t.tightened_caller(&carol).await;
    t.caught_up(&[&t.alice, &t.bob, &dave]).await;
    let lie = || false_roles(BTreeMap::from([("caller".to_owned(), before.clone())]));
    // Bob is honest and away. Alice hands over the lie and Dave swears to it.
    t.away().await;
    for liar in [&t.alice, &dave] {
        liar.endpoint.falsify_state(t.space, lie()).await.unwrap();
    }
    t.admit(&carol).await;
    t.caught_up(&[&t.alice, &dave, &carol]).await;
    let sworn = dave.endpoint.false_anchor(t.space).await.unwrap();
    let sworn = t.send_raw(&dave, ANCHOR, sworn).await;
    d.wait_accepted(sworn, WAIT).await.unwrap();
    t.caught_up(&[&carol]).await;
    t.back().await;
    t.contradicted(&carol).await;
    t.contradicted(&t.bob).await;
    t.close(vec![c, d]).await;
}

/// The handed state is not taken on trust alone: a role altered after it was signed, one signed by
/// nobody who could, and one for another space are refused with the whole Welcome, before
/// anything of it is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_handed_document_that_does_not_verify_is_refused_with_the_welcome() {
    let t = team(9891).await;
    let (carol, c) = carol_of(&t, 9893).await;
    let old = t.tightened_caller(&carol).await;
    let mut altered = old.clone();
    altered.statement.rights = rights(&["call:start", "space:admin"]);
    let mut elsewhere = old.statement.clone();
    elsewhere.space = SpaceId::from_bytes([7; 16]);
    let elsewhere = Signed::sign(elsewhere, &device_key(&t.alice)).unwrap();
    let mut impostor = old.statement.clone();
    impostor.editor = t.bob.principal;
    let impostor = Signed::sign(impostor, &device_key(&t.alice)).unwrap();
    for forged in [altered, elsewhere, impostor] {
        t.alice
            .endpoint
            .falsify_state(
                t.space,
                false_roles(BTreeMap::from([("caller".to_owned(), forged)])),
            )
            .await
            .unwrap();
        let invitation = t.invitation(&carol).await;
        let (_, welcome) = t.welcome(&carol, invitation).await;
        assert_eq!(
            carol
                .endpoint
                .accept_welcome(welcome)
                .await
                .unwrap_err()
                .outcome(),
            Outcome::HeaderMismatch
        );
        assert_eq!(
            carol
                .endpoint
                .space_info(t.space)
                .await
                .unwrap_err()
                .outcome(),
            Outcome::NotFound
        );
        let removal = t
            .alice
            .endpoint
            .remove_device(t.space, carol.device)
            .await
            .unwrap();
        t.a.wait_accepted(removal, WAIT).await.unwrap();
    }
    t.close(vec![c]).await;
}

/// The host relays the Welcome and keeps it for days. It can neither read the state in it nor
/// drop or change it unnoticed, and the genuine Welcome still admits after a spoiled one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_host_neither_reads_nor_alters_the_handed_state() {
    let t = team(9896).await;
    let (carol, c) = carol_of(&t, 9898).await;
    let invitation = t.invitation(&carol).await;
    // Written after the invitation, which discloses its own copy of the policy.
    t.role(
        RoleMutation::Create,
        write("night-watch", 0, &["call:start"], &[t.bob.principal]),
        &[&t.alice, &t.bob],
    )
    .await;
    let (_, welcome) = t.welcome(&carol, invitation).await;
    let relayed = rtk_codec::to_vec(&welcome).unwrap();
    assert!(!relayed.windows(11).any(|bytes| bytes == b"night-watch"));
    let mut dropped = welcome.clone();
    dropped.state.clear();
    let mut altered = welcome.clone();
    altered.state[40] ^= 1;
    for spoiled in [dropped, altered] {
        assert_eq!(
            carol
                .endpoint
                .accept_welcome(spoiled)
                .await
                .unwrap_err()
                .outcome(),
            Outcome::HeaderMismatch
        );
    }
    carol.endpoint.accept_welcome(welcome).await.unwrap();
    t.confirmed(&carol).await;
    t.agree(&[&t.alice, &t.bob, &carol]).await;
    t.close(vec![c]).await;
}

/// A commit that is not an Add lands between a newcomer's Add and the anchor made for it. The
/// anchor names a cut nothing can change any more, so it confirms the newcomer all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_anchor_overtaken_by_another_commit_still_confirms() {
    let mut t = team(9901).await;
    let (carol, c) = carol_of(&t, 9903).await;
    let (dave, d) = person(&t, 9904, &[&t.alice, &t.bob, &carol]).await;
    t.admit(&dave).await;
    t.confirmed(&dave).await;
    d.close().await;
    t.caught_up(&[&t.alice, &t.bob]).await;
    t.away().await;
    let from = t.bob.endpoint.space_info(t.space).await.unwrap().cursor;
    let added = t.admit(&carol).await;
    // Bob takes the Add from a bundle's worth of deliveries: his anchor is made, not sent.
    for item in t.broker.log(t.space).await {
        let seq = item.annotation.statement.seq;
        if seq > from && seq <= added {
            t.bob.endpoint.process_delivery(item).await.unwrap();
        }
    }
    let removal = t
        .alice
        .endpoint
        .remove_device(t.space, dave.device)
        .await
        .unwrap();
    t.a.wait_accepted(removal, WAIT).await.unwrap();
    assert!(!t.is_confirmed(&carol).await);
    t.back().await;
    t.confirmed(&carol).await;
    t.agree(&[&t.alice, &t.bob, &carol]).await;
    // One anchor was enough.
    let anchors = t
        .broker
        .log(t.space)
        .await
        .iter()
        .filter(|item| {
            item.header.statement.sender_device == t.bob.device
                && item.annotation.statement.seq > added
        })
        .count();
    assert_eq!(anchors, 1);
    t.close(vec![c]).await;
}

/// Nothing an unchecked newcomer says counts for or against anybody: it vouches for nobody, and
/// a false anchor from it halts the members with its own signed message as the evidence.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unchecked_newcomer_vouches_for_nobody_and_only_incriminates_itself() {
    let mut t = team(9911).await;
    let (carol, c) = carol_of(&t, 9913).await;
    let (dave, d) = person(&t, 9914, &[&t.alice, &t.bob, &carol]).await;
    t.away().await;
    t.admit(&carol).await;
    t.admit(&dave).await;
    t.caught_up(&[&t.alice, &carol, &dave]).await;
    let honest = carol.endpoint.false_anchor(t.space).await.unwrap();
    let voided = t.send_raw(&carol, ANCHOR, honest).await;
    assert_eq!(
        c.wait_accepted(voided, WAIT).await.unwrap_err().outcome(),
        Outcome::PolicyInputStale
    );
    t.caught_up(&[&dave]).await;
    assert!(!t.is_confirmed(&dave).await);
    assert_eq!(t.state(&t.alice).await, SpaceState::Active);

    // The body of a false anchor, as the endpoint would encode it.
    #[derive(serde::Serialize)]
    struct Anchor {
        epoch: u64,
        digest: [u8; 32],
    }
    let epoch = carol.endpoint.space_info(t.space).await.unwrap().epoch;
    let forged = rtk_codec::to_vec(&Anchor {
        epoch,
        digest: [7; 32],
    })
    .unwrap();
    let forged = t.send_raw(&carol, ANCHOR, forged).await;
    let _ = c.wait_accepted(forged, WAIT).await;
    t.contradicted(&t.alice).await;
    t.contradicted(&dave).await;
    let evidence = t
        .broker
        .log(t.space)
        .await
        .iter()
        .rfind(|item| item.header.statement.sender_device == carol.device)
        .unwrap()
        .annotation
        .statement
        .seq;
    assert!(evidence > Seq(0));
    t.close(vec![c, d]).await;
}

/// A member that catches up from a bundle older than its own marks holds its content as history
/// only (§5.1), and still follows the space's state: the next steps of it are in there and nowhere
/// else. Left out, they would part it from the members for good.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_bundle_brings_the_spaces_state_up_to_date() {
    let mut t = team(9961).await;
    let (carol, c) = carol_of(&t, 9963).await;
    t.away().await;
    t.role(
        RoleMutation::Create,
        write("caller", 0, &["call:start"], &[t.bob.principal]),
        &[&t.alice],
    )
    .await;
    let bundles = t
        .alice
        .endpoint
        .export_bundle(t.space, Seq(0), rtk_proto::MAX_BUNDLE_LEN, 100_000)
        .await
        .unwrap();
    t.bob.endpoint.apply_feeds(t.pki.feeds(5)).await.unwrap();
    for bundle in bundles {
        let imported = t.bob.endpoint.import_bundle(bundle).await.unwrap();
        assert_eq!(imported.freshness, Some(Outcome::BundleStale));
    }
    assert_eq!(t.decision(&t.bob, "call:start").await.unwrap(), None);
    t.back().await;
    t.admit(&carol).await;
    t.confirmed(&carol).await;
    t.agree(&[&t.alice, &t.bob, &carol]).await;
    assert_eq!(t.state(&t.bob).await, SpaceState::Active);
    t.close(vec![c]).await;
}

/// A clock that runs apart from the others', shared by nobody.
fn clock_at(offset: i64) -> Arc<ManualClock> {
    let now = SystemClock.now().as_millis();
    Arc::new(ManualClock::new(Timestamp::from_millis(
        now.saturating_add_signed(offset),
    )))
}

/// Members whose clocks differ, and one that reads the log late, hold one authority state: each
/// change is judged at the time the sequencer gave it. The issuer's clock runs ahead of every
/// other; Bob's runs behind; Dave catches up after a role and a posture have expired.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_whose_clocks_differ_hold_the_same_state() {
    // In the past throughout: OpenMLS compares a leaf's lifetime with the host's own clock too.
    let base = clock_at(-30 * 60 * 1000);
    let mut pki = Pki::new(base.clone());
    let broker = pki.sqlite_broker();
    let mut enroll = async |seed| {
        let clock = clock_at(0);
        clock.set(base.now());
        pki.clock = clock.clone();
        let member = Member::enroll(&pki, seed, PrincipalKind::Human).await;
        pki.clock = base.clone();
        (member, clock)
    };
    let (alice, alices) = enroll(9921).await;
    let (bob, bobs) = enroll(9922).await;
    let (dave, daves) = enroll(9924).await;
    let (carol, carols) = enroll(9923).await;
    // The issuer's clock runs three seconds ahead of the sequencer's, Bob's two behind it.
    for (clock, by) in [
        (&base, 120),
        (&alices, 123),
        (&bobs, 118),
        (&daves, 120),
        (&carols, 120),
    ] {
        clock.advance(DurationMs::from_secs(by));
    }
    let people = [&alice, &bob, &dave, &carol];
    for (index, one) in people.iter().enumerate() {
        for other in &people[index + 1..] {
            introduce(one, other).await;
        }
    }
    let connect =
        |member: &Member| BrokerClient::start(member.endpoint.clone(), broker.connector());
    let a = connect(&alice);
    let b = connect(&bob);
    let d = connect(&dave);
    for client in [&a, &b, &d] {
        client.connected(WAIT).await.unwrap();
    }
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&pki, &alice, &a, &bob, space).await;
    join(&pki, &alice, &a, &dave, space).await;
    d.close().await;
    let mut t = Team {
        pki,
        alice,
        bob,
        a,
        b: Some(b),
        space,
        broker,
    };
    let both = [&t.alice, &t.bob];
    let mut brief = write(
        "caller",
        0,
        &["call:start", "grant:issue", "role:create"],
        &[t.alice.principal, t.bob.principal],
    );
    brief.expires = Some(base.now().saturating_add(DurationMs::from_mins(4)));
    t.role(RoleMutation::Create, brief, &both).await;
    t.alice
        .endpoint
        .issue_grant(
            space,
            t.bob.principal,
            t.bob.endpoint.device_key(),
            rights(&["call:start"]),
            t.alice
                .endpoint
                .now()
                .saturating_add(DurationMs::from_mins(30)),
            None,
            None,
        )
        .await
        .unwrap();
    // Bob confirms that Dave joined, so that what he writes goes out (§4.3), and holds the right to
    // write this one only through the role that expires.
    common::confirm_growth(&t.bob, space).await;
    let id = t
        .bob
        .endpoint
        .write_role(
            space,
            write("made-in-time", 0, &["send"], &[t.alice.principal]),
            RoleMutation::Create,
        )
        .await
        .unwrap();
    t.b.as_ref().unwrap().wait_accepted(id, WAIT).await.unwrap();
    t.caught_up(&both).await;
    for member in both {
        assert_eq!(member.endpoint.role_records(space).await.unwrap().len(), 2);
        assert_eq!(
            member.endpoint.grant_records(space).await.unwrap().len(),
            1,
            "a grant from an issuer whose clock runs ahead counts everywhere"
        );
    }
    // The role gone, so is what it let Bob do (his clock says so to him).
    bobs.advance(DurationMs::from_secs(250));
    t.pki.clock = bobs.clone();
    t.bob.endpoint.apply_feeds(t.pki.feeds(2)).await.unwrap();
    t.pki.clock = base.clone();
    assert_eq!(
        t.bob
            .endpoint
            .write_role(
                space,
                write("too-late", 0, &["send"], &[t.alice.principal]),
                RoleMutation::Create,
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    // Dave reads all of it after the role expired.
    daves.advance(DurationMs::from_mins(10));
    let d = BrokerClient::start(dave.endpoint.clone(), t.broker.connector());
    d.connected(WAIT).await.unwrap();
    t.caught_up(&[&dave]).await;
    assert_eq!(dave.endpoint.role_records(space).await.unwrap().len(), 2);
    // Their digests agree, which the next admission puts to the test for all of them.
    let c = BrokerClient::start(carol.endpoint.clone(), t.broker.connector());
    c.connected(WAIT).await.unwrap();
    t.admit(&carol).await;
    t.confirmed(&carol).await;
    t.caught_up(&[&t.alice, &t.bob, &dave, &carol]).await;
    for member in [&t.alice, &t.bob, &dave, &carol] {
        assert_eq!(t.state(member).await, SpaceState::Active);
        assert_eq!(
            member.endpoint.role_records(space).await.unwrap(),
            t.alice.endpoint.role_records(space).await.unwrap()
        );
    }
    t.close(vec![c, d]).await;
}

/// The members not asked first answer when the newcomer asks: with the three that answer unasked
/// away, one request brings a fourth.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_that_asks_reaches_the_holders_that_were_not_expected_to_answer() {
    let clock = clock_at(0);
    let t = team_on(Pki::new(clock.clone()), 9931).await;
    let mut members = Vec::new();
    for seed in 9932..9936 {
        let known: Vec<&Member> = [&t.alice, &t.bob]
            .into_iter()
            .chain(members.iter().map(|(member, _)| member))
            .collect();
        let person = person(&t, seed + 10, &known).await;
        t.admit(&person.0).await;
        t.confirmed(&person.0).await;
        members.push(person);
    }
    let known: Vec<&Member> = [&t.alice, &t.bob]
        .into_iter()
        .chain(members.iter().map(|(member, _)| member))
        .collect();
    let (carol, c) = person(&t, 9950, &known).await;
    t.caught_up(&known).await;
    // Five holders could answer. All go away; the admission is made; two come back in turn, and
    // whoever was not among the three expected stays silent until asked.
    let Team {
        alice,
        bob,
        a,
        b,
        space,
        broker,
        pki,
    } = t;
    b.unwrap().close().await;
    let mut holders = vec![bob];
    for (member, client) in members {
        client.close().await;
        holders.push(member);
    }
    let mut t = Team {
        bob: holders.remove(0),
        alice,
        a,
        b: None,
        space,
        broker,
        pki,
    };
    let added = t.admit(&carol).await;
    let mut quiet = None;
    for holder in [&t.bob].into_iter().chain(&holders) {
        // What each would say is in its outbox once it has applied the admission.
        let from = holder.endpoint.space_info(t.space).await.unwrap().cursor;
        for item in t.broker.log(t.space).await {
            if item.annotation.statement.seq > from {
                holder.endpoint.process_delivery(item).await.unwrap();
            }
        }
        let owes = holder
            .endpoint
            .outbox_batch(4)
            .await
            .unwrap()
            .iter()
            .any(|(_, m)| m.header.statement.kind == rtk_types::Kind::Control);
        if !owes {
            quiet = Some(holder);
        }
    }
    let quiet = quiet.expect("with five holders two are not asked first");
    let q = BrokerClient::start(quiet.endpoint.clone(), t.broker.connector());
    q.connected(WAIT).await.unwrap();
    // Too early to ask: an answer may still be on its way.
    assert!(
        carol
            .endpoint
            .request_state_confirmations()
            .await
            .unwrap()
            .is_empty()
    );
    assert!(!t.is_confirmed(&carol).await);
    clock.advance(DurationMs::from_mins(6));
    let asked = carol.endpoint.request_state_confirmations().await.unwrap();
    assert_eq!(asked.len(), 1);
    c.wait_accepted(asked[0], WAIT).await.unwrap();
    t.confirmed(&carol).await;
    assert!(
        carol
            .endpoint
            .request_state_confirmations()
            .await
            .unwrap()
            .is_empty()
    );
    assert!(added > Seq(0));
    q.close().await;
    t.b = None;
    t.close(vec![c]).await;
}
