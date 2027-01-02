//! What a newly admitted device holds (PRD §7.7, §11.3, §12.1–§12.3, §4.3): the authority state
//! the space's members hold, from the moment it joins, whoever admits it and whoever is away. It
//! is `unchecked` until a holder other than its committer confirms it, and works meanwhile. No
//! single member can make it take another state as confirmed, no set of members can while an
//! honest one speaks, and every false statement ends at evidence that names its signer. The cases
//! are those of `docs/notes/newcomer-state.md`.

mod common;
use common as sdk;
#[path = "common/bridge_case.rs"]
mod bridge_case;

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
    DurationMs, Generation, HasOutcome, MessageRef, Outcome, PrincipalId, Seq, SpaceId, Timestamp,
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
    team_with(pki, seed, false).await
}

/// [`team_on`], in a space that asks for no controller separation if `unseparated` (§25 F1).
async fn team_with(pki: Pki, seed: u64, unseparated: bool) -> Team {
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, seed, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, seed + 1, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let a = BrokerClient::start(alice.endpoint.clone(), broker.connector());
    let b = BrokerClient::start(bob.endpoint.clone(), broker.connector());
    a.connected(WAIT).await.unwrap();
    b.connected(WAIT).await.unwrap();
    let template = pki.template(SpaceTemplate::Team);
    let mut policy = template.policy.clone();
    if unseparated {
        policy.floor.max_separation = rtk_types::ControllerSeparation::Cc3;
    }
    let options = rtk_sdk::space_management::CreationOptions {
        name: "team".into(),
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
    let space = alice
        .endpoint
        .create_named_space(template, SpaceKind::Group, options)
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

    /// The test moved the clock, and nobody admits or confers on what a feed said long ago.
    async fn heard_the_feeds(&self, members: &[&Member]) {
        for member in members {
            let feeds = self.pki.feeds(2);
            member.endpoint.apply_feeds(feeds).await.unwrap();
        }
    }

    /// Every one of `members` has applied everything sequenced so far.
    /// Alice tells the space that the org's root changed, and Bob has heard it. The log does not say
    /// so: her message may not be there yet.
    async fn rotate_root(&self, statement: rtk_sdk::OrgRootStatement) {
        let relayed = self.alice.endpoint.relay_org_root(statement).await;
        assert!(relayed.unwrap());
        for member in [&self.alice, &self.bob] {
            eventually(&member.endpoint, || async {
                let held = member.endpoint.org_root(self.pki.org).await.unwrap();
                held.generation() == 1
            })
            .await;
        }
    }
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
    async fn info_cursor(&self, member: &Member) -> Seq {
        member.endpoint.space_info(self.space).await.unwrap().cursor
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
    // Alice invited her before she tightened the role.
    let both = [&t.alice, &t.bob];
    let caller = write("caller", 0, &["call:start"], &[t.bob.principal]);
    t.role(RoleMutation::Create, caller, &both).await;
    let stale = t.invitation(&carol).await;
    let tightened = write("caller", 1, &[], &[t.bob.principal]);
    t.role(RoleMutation::Edit, tightened, &both).await;
    let told = &stale.statement.policy.roles["caller"].statement;
    assert_eq!(told.version, Generation(1));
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

/// Carol met the editor before it had the device that wrote the role, and it left since. What she
/// holds of it grows by what the others know (§4.3), and the role counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_counts_a_role_from_a_device_its_editor_added_since() {
    let t = team(10_141).await;
    let (mut editor, e) = person(&t, 10_144, &[&t.alice, &t.bob]).await;
    t.admit(&editor).await;
    let known = editor.facts.clone();
    let tablet = editor.link_device(&t.pki, 10_145).await;
    for member in [&t.alice, &t.bob] {
        introduce(member, &tablet).await;
    }
    let tc = BrokerClient::start(tablet.endpoint.clone(), t.broker.connector());
    tc.connected(WAIT).await.unwrap();
    t.admit(&tablet).await;
    let all = [&t.alice, &t.bob, &editor, &tablet];
    let editors = write("editors", 0, &["role:create"], &[editor.principal]);
    t.role(RoleMutation::Create, editors, &all).await;
    common::confirm_growth(&tablet, t.space).await;
    let caller = write("caller", 0, &["call:start"], &[t.bob.principal]);
    let id = tablet
        .endpoint
        .write_role(t.space, caller, RoleMutation::Create)
        .await
        .unwrap();
    tc.wait_accepted(id, WAIT).await.unwrap();
    t.caught_up(&all).await;
    for device in [tablet.device, editor.device] {
        let removal = t.alice.endpoint.remove_device(t.space, device).await;
        t.a.wait_accepted(removal.unwrap(), WAIT).await.unwrap();
    }
    let (carol, c) = carol_of(&t, 10_143).await;
    carol.endpoint.record_principal(known).await.unwrap();
    t.admit(&carol).await;
    assert_eq!(t.decision(&carol, "call:start").await.unwrap(), None);
    t.confirmed(&carol).await;
    t.agree(&[&t.alice, &t.bob, &carol]).await;
    t.close(vec![c, e, tc]).await;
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

    let epoch = carol.endpoint.space_info(t.space).await.unwrap().epoch;
    let forged = common::false_anchor(epoch);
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
    common::consent::blocks(&t.alice, t.bob.principal).await;
    let contact = t
        .alice
        .endpoint
        .publish_contact_consent(t.space)
        .await
        .unwrap();
    t.a.wait_accepted(contact, WAIT).await.unwrap();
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
    let intro = t
        .bob
        .endpoint
        .send_introduction(t.space, t.alice.principal, t.bob.principal, "hello".into())
        .await;
    assert_eq!(
        intro.unwrap_err().outcome(),
        Outcome::DeclinedByRecipientPolicy
    );
    t.back().await;
    t.admit(&carol).await;
    t.confirmed(&carol).await;
    t.agree(&[&t.alice, &t.bob, &carol]).await;
    assert_eq!(t.state(&t.bob).await, SpaceState::Active);
    t.close(vec![c]).await;
}

/// The body of a control that confers something, as a member that writes its own encodes it.
fn conferral<S: serde::Serialize>(statement: Signed<S>) -> Vec<u8>
where
    Signed<S>: serde::Serialize,
{
    #[derive(serde::Serialize)]
    struct Conferral<T> {
        statement: T,
        postures: Vec<()>,
    }
    rtk_codec::to_vec(&Conferral {
        statement,
        postures: Vec::new(),
    })
    .unwrap()
}

/// The first version of a role that lets Alice start calls, by `editor`, signed by `device`.
fn new_role(t: &Team, name: &str, editor: &Member, device: &Member) -> Vec<u8> {
    conferral(Signed::sign(role_edit(t, name, editor, device), &device_key(device)).unwrap())
}
fn role_edit(t: &Team, name: &str, editor: &Member, device: &Member) -> RoleEdit {
    RoleEdit {
        space: t.space,
        editor: editor.principal,
        issuer: device.device,
        issued_at: editor.endpoint.now(),
        role: name.into(),
        version: Generation(1),
        rights: rights(&["call:start"]),
        constraints: BTreeSet::new(),
        holders: BTreeSet::from([t.alice.principal]),
        parents: Vec::new(),
        expires: None,
        mutation: RoleMutation::Create,
        reason: "by its own client".into(),
        authority_generation: Generation(1),
        stop: BTreeSet::new(),
    }
}

const ROLE: &str = "rtk-sdk.role/3";

impl Team {
    /// A message of Bob's own making: `change` alters the draft, `alter` the body once every check
    /// of his client has passed.
    async fn bob_sends(
        &self,
        name: &str,
        body: Vec<u8>,
        change: impl FnOnce(&mut Compose),
        alter: impl FnOnce(&mut rtk_proto::SealedBody) + Send + 'static,
    ) -> Result<Seq, Outcome> {
        let info = self.bob.endpoint.space_info(self.space).await.unwrap();
        let mut compose = Compose::new(
            self.space,
            info.main_thread,
            Payload::Control(ControlPayload::Domain {
                name: name.into(),
                body,
            }),
        );
        change(&mut compose);
        let id = self
            .bob
            .endpoint
            .send_altered(compose, alter)
            .await
            .unwrap();
        self.b
            .as_ref()
            .unwrap()
            .wait_accepted(id, WAIT)
            .await
            .map_err(|error| error.outcome())
    }

    /// Bob may create roles, and Carol is a confirmed member.
    async fn with_an_editor(&self, carol: &Member) {
        self.role(
            RoleMutation::Create,
            write("editors", 0, &["role:create"], &[self.bob.principal]),
            &[&self.alice, &self.bob],
        )
        .await;
        self.admit(carol).await;
        self.confirmed(carol).await;
        self.caught_up(&[&self.alice, &self.bob, carol]).await;
        common::confirm_growth(&self.bob, self.space).await;
    }

    /// Dave, whom Alice admits now, is confirmed, and nobody contradicts anybody: every digest
    /// agrees.
    async fn digests_agree(&self, seed: u64, members: &[&Member]) -> (Member, BrokerClient) {
        let (dave, d) = person(self, seed, members).await;
        self.admit(&dave).await;
        self.confirmed(&dave).await;
        self.caught_up(members).await;
        self.caught_up(&[&dave]).await;
        for member in members.iter().copied().chain([&dave]) {
            assert_eq!(self.state(member).await, SpaceState::Active);
        }
        (dave, d)
    }
}

/// Members hold different histories, so a control that one of them could refuse by its own would
/// part them. One with a lineage only Alice can check, one addressed to Alice alone, and one that
/// burns before a member that is away can read it, apply nowhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_control_only_some_members_can_judge_applies_nowhere() {
    let t = team(10_001).await;
    let (carol, c) = carol_of(&t, 10_003).await;
    t.with_an_editor(&carol).await;
    // A message of a space only Alice is in, as somebody who heard of it could misquote it.
    let elsewhere = t
        .alice
        .endpoint
        .create_space(t.pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    let thread = t
        .alice
        .endpoint
        .space_info(elsewhere)
        .await
        .unwrap()
        .main_thread;
    let id = t
        .alice
        .endpoint
        .send_text(elsewhere, thread, "private".into())
        .await
        .unwrap();
    t.a.wait_accepted(id, WAIT).await.unwrap();
    let mut private = t.alice.endpoint.sent_ref(id).await.unwrap();
    private.header_digest = rtk_types::HeaderDigest::from_bytes([9; 32]);
    let everyone = [&t.alice, &t.bob, &carol];

    let role = new_role(&t, "misquoted", &t.bob, &t.bob);
    let refused = t
        .bob_sends(
            ROLE,
            role,
            |_| {},
            move |body| {
                body.lineage.derived_from.insert(private);
            },
        )
        .await;
    assert_eq!(refused, Err(Outcome::HeaderMismatch));
    let role = new_role(&t, "whispered", &t.bob, &t.bob);
    let alone = [t.alice.principal, t.bob.principal].into();
    let refused = t
        .bob_sends(
            ROLE,
            role,
            |draft| draft.audience = rtk_proto::Audience::Principals(alone),
            |_| {},
        )
        .await;
    assert_eq!(refused, Err(Outcome::PolicyDenied));
    let role = new_role(&t, "fleeting", &t.bob, &t.bob);
    let role = domain(&t, &t.bob, ROLE, role).await;
    let sent = t.bob.endpoint.send_under(
        role,
        (
            rtk_types::RetentionClass::default(),
            burning_after(DurationMs::from_hours(1)),
        ),
    );
    let b = t.b.as_ref().unwrap();
    let refused = b.wait_accepted(sent.await.unwrap(), WAIT).await;
    assert_eq!(refused.unwrap_err().outcome(), Outcome::HeaderMismatch);
    // The sequencer orders commits by what the header says, so a change says that it is one.
    let role = new_role(&t, "unannounced", &t.bob, &t.bob);
    let refused = t
        .bob_sends(
            ROLE,
            role,
            |draft| {
                draft.request = Some(rtk_sdk::RequestHeader {
                    request_id: rtk_types::RequestId::from_bytes([8; 16]),
                    parent: None,
                    op_class: rtk_types::OpClass::Inform,
                    effect_class: None,
                    capability: None,
                    effect_key: None,
                });
            },
            |_| {},
        )
        .await;
    assert_eq!(refused, Err(Outcome::HeaderMismatch));
    t.agree(&everyone).await;
    assert_eq!(
        t.alice.endpoint.role_records(t.space).await.unwrap().len(),
        1,
        "only the role that made Bob an editor"
    );
    // The same role from a client that plays by the rules counts everywhere.
    let role = new_role(&t, "plain", &t.bob, &t.bob);
    t.bob_sends(ROLE, role, |_| {}, |_| {}).await.unwrap();
    t.agree(&everyone).await;
    let (_dave, d) = t.digests_agree(10_004, &everyone).await;
    t.close(vec![c, d]).await;
}

/// Bob publishes his decision about derivatives again, under a header that does not say what it is. Every
/// member refuses it unread, so it changes nothing for his own device either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_decision_that_does_not_say_what_it_is_changes_nothing_for_its_sender() {
    let t = team(10_131).await;
    let (carol, c) = person(&t, 10_133, &[&t.alice, &t.bob]).await;
    t.admit(&carol).await;
    t.confirmed(&carol).await;
    common::confirm_growth(&t.bob, t.space).await;
    let everyone = [&t.alice, &t.bob, &carol];
    let endpoint = &t.bob.endpoint;
    let value = rtk_proto::DerivativeValue::WithinSpace;
    let said = endpoint.publish_derivative_consent(t.space, value);
    let b = t.b.as_ref().unwrap();
    b.wait_accepted(said.await.unwrap(), WAIT).await.unwrap();
    t.agree(&everyone).await;
    let held = async |member: &Member| {
        let held = member
            .endpoint
            .consent_projections(t.space, [t.bob.principal].into());
        let day = DurationMs::from_days(1);
        let held = held.await.unwrap();
        held.fresh(t.bob.principal, t.space, endpoint.now(), day)
            .cloned()
            .unwrap()
    };
    let before = held(&t.bob).await;
    let mut again = before.clone();
    again.cg += 1;
    again.published_at = endpoint.now();
    let refused = t
        .bob_sends(
            "rtk-sdk.derivative-consent",
            rtk_codec::to_vec(&again).unwrap(),
            |draft| {
                draft.request = Some(rtk_sdk::RequestHeader {
                    request_id: rtk_types::RequestId::from_bytes([8; 16]),
                    parent: None,
                    op_class: rtk_types::OpClass::Inform,
                    effect_class: None,
                    capability: None,
                    effect_key: None,
                });
            },
            |_| {},
        )
        .await;
    assert_eq!(refused, Err(Outcome::HeaderMismatch));
    t.agree(&everyone).await;
    for member in everyone {
        assert_eq!(held(member).await, before);
    }
    let (_dave, d) = t.digests_agree(10_134, &everyone).await;
    t.close(vec![c, d]).await;
}

/// A document is its sender's own. Alice knows Bob's second device and Carol does not; one that it
/// signed and Bob's first device sends counts for neither.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_document_of_another_device_applies_nowhere() {
    let mut t = team(10_011).await;
    let (carol, c) = carol_of(&t, 10_013).await;
    t.with_an_editor(&carol).await;
    let tablet = t.bob.link_device(&t.pki, 10_015).await;
    t.alice
        .endpoint
        .record_principal(t.bob.facts.clone())
        .await
        .unwrap();
    let role = new_role(&t, "by-the-tablet", &t.bob, &tablet);
    assert_eq!(
        t.bob_sends(ROLE, role, |_| {}, |_| {}).await,
        Err(Outcome::PolicyDenied)
    );
    let everyone = [&t.alice, &t.bob, &carol];
    t.agree(&everyone).await;
    assert_eq!(t.decision(&carol, "role:create").await.unwrap(), None);
    let (_dave, d) = t.digests_agree(10_014, &everyone).await;
    t.close(vec![c, d]).await;
}

/// A sequenced revocation, as the SDK encodes it.
#[derive(serde::Serialize)]
struct GrantRevocation {
    space: SpaceId,
    issuer: rtk_types::DeviceId,
    ids: Vec<Vec<u8>>,
}
impl rtk_proto::Statement for GrantRevocation {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new(
            "ratatoskr.sdk.grant-revocation",
            rtk_crypto::KeyClass::Device,
        )
    }
}

/// A member that may issue grants fills the space with revocations of tokens that never were. It
/// uses up its own allowance and nothing else: every tightening against it applies, somebody else
/// still revokes, and newcomers are admitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn flooding_revocations_blocks_neither_a_tightening_nor_an_admission() {
    let t = team(10_021).await;
    let both = [&t.alice, &t.bob];
    let issuer = write(
        "issuer",
        0,
        &["grant:issue", "call:start"],
        &[t.bob.principal],
    );
    t.role(RoleMutation::Create, issuer, &both).await;
    let flood = async |first: u32, count: u32| {
        let ids = (first..first + count)
            .map(|n| [n.to_be_bytes().as_slice(), &[1; 60]].concat())
            .collect();
        let revocation = GrantRevocation {
            space: t.space,
            issuer: t.bob.device,
            ids,
        };
        let body = Signed::sign(revocation, &device_key(&t.bob)).unwrap();
        t.bob_sends(
            "rtk-sdk.grant-revoke",
            rtk_codec::to_vec(&body).unwrap(),
            |_| {},
            |_| {},
        )
        .await
    };
    for batch in 0..5 {
        assert_eq!(flood(batch * 1024, 1024).await, Err(Outcome::Overloaded));
    }
    flood(0, 128).await.unwrap();
    assert_eq!(flood(128, 1).await, Err(Outcome::Overloaded));
    // Bob's own grant can still be ended, by him as by anybody.
    let grant = t
        .bob
        .endpoint
        .issue_grant(
            t.space,
            t.alice.principal,
            t.alice.endpoint.device_key(),
            rights(&["call:start"]),
            t.bob
                .endpoint
                .now()
                .saturating_add(DurationMs::from_mins(30)),
            None,
        )
        .await
        .unwrap();
    t.bob.endpoint.revoke_grant(t.space, grant).await.unwrap();
    let token = t
        .alice
        .endpoint
        .grant_capability(
            t.space,
            t.alice.endpoint.device_key(),
            rights(&["send"]),
            DurationMs::from_mins(5),
        )
        .await
        .unwrap();
    t.alice.endpoint.revoke_grant(t.space, token).await.unwrap();

    let emptied = write("issuer", 1, &[], &[t.bob.principal]);
    t.role(RoleMutation::Edit, emptied, &both).await;
    let denied = Some(Outcome::PolicyDenied);
    assert_eq!(t.decision(&t.bob, "call:start").await.unwrap(), denied);
    let revoked = t
        .alice
        .endpoint
        .publish_authority(
            t.space,
            t.bob.principal,
            AuthorityRules {
                revoked: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    t.a.wait_accepted(revoked, WAIT).await.unwrap();
    t.agree(&both).await;
    assert_eq!(t.decision(&t.bob, "send").await.unwrap(), denied);
    let (_carol, c) = t.digests_agree(10_023, &both).await;
    t.close(vec![c]).await;
}

/// The state has a size a Welcome can carry. Somebody who may create roles can fill it, and from
/// then on nothing is added, but whatever takes something away applies and newcomers are admitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_state_still_takes_a_tightening_and_fits_a_welcome() {
    let t = team(10_031).await;
    let (carol, c) = carol_of(&t, 10_033).await;
    let both = [&t.alice, &t.bob];
    let bulky = |n: usize| {
        let names: Vec<_> = (0..120).map(|m| format!("x{n}:{m:0>100}")).collect();
        let names: Vec<_> = names.iter().map(String::as_str).collect();
        let mut write = write(&format!("bulk-{n}"), 0, &names, &[t.bob.principal]);
        write.reason = "x".repeat(1000);
        write
    };
    let mut full = 0;
    for n in 0..64 {
        let id = t
            .alice
            .endpoint
            .write_role(t.space, bulky(n), RoleMutation::Create)
            .await
            .unwrap();
        match t.a.wait_accepted(id, WAIT).await {
            Ok(_) => full = n + 1,
            Err(error) => {
                assert_eq!(error.outcome(), Outcome::Overloaded);
                break;
            }
        }
    }
    assert!((5..64).contains(&full), "{full} roles fit");
    let mut narrowed = write("bulk-0", 1, &[], &[t.bob.principal]);
    narrowed.constraints = BTreeSet::from([rtk_policy::Constraint::NoExternalEffects]);
    // Alice raises an andon while the state is full, too.
    let andon = t
        .alice
        .endpoint
        .andon(
            t.space,
            AndonScope::Space,
            AndonControl::PauseDispatch,
            true,
        )
        .await
        .unwrap();
    t.a.wait_accepted(andon, WAIT).await.unwrap();
    let invitation = t.invitation(&carol).await;
    let (_, welcome) = t.welcome(&carol, invitation).await;
    let handed = rtk_codec::to_vec(&rtk_sdk::JoinHandoff::Welcome(welcome.clone())).unwrap();
    let frame = rtk_broker::config::Limits::default().max_frame_bytes;
    // Room for the tree of a group of 300 beside it (about a kilobyte a member).
    assert!(handed.len() + 300 * 1024 < frame, "{}", handed.len());
    carol.endpoint.accept_welcome(welcome).await.unwrap();
    t.role(RoleMutation::Edit, narrowed, &both).await;
    t.confirmed(&carol).await;
    t.agree(&[&t.alice, &t.bob, &carol]).await;
    t.close(vec![c]).await;
}

/// A deputy's change of the group's policy never got its commit, and the deputy is gone. It keeps
/// nobody out, not even somebody who never met the deputy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_abandoned_policy_change_keeps_no_newcomer_out() {
    let t = team(10_041).await;
    let (deputy, e) = person(&t, 10_044, &[&t.alice, &t.bob]).await;
    t.admit(&deputy).await;
    let all = [&t.alice, &t.bob, &deputy];
    t.confirmed(&deputy).await;
    t.role(
        RoleMutation::Create,
        write("deputies", 0, &["space:admin"], &[deputy.principal]),
        &all,
    )
    .await;
    e.close().await;
    let info = deputy.endpoint.space_info(t.space).await.unwrap();
    let mut group = deputy.endpoint.managed_group_policy(t.space).await.unwrap();
    group.required.insert("link.l2".parse().unwrap());
    deputy
        .endpoint
        .change_space_policy(
            t.space,
            info.policy_generation,
            rtk_sdk::space_management::PolicyChange {
                group: Some(group),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    deputy.endpoint.abandon_commit(t.space).await.unwrap();
    let before = t.broker.log(t.space).await.len();
    let e = BrokerClient::start(deputy.endpoint.clone(), t.broker.connector());
    e.connected(WAIT).await.unwrap();
    // The change, and then the epoch of its own that the deputy starts in place of the lost commit.
    // A removal made before that one is sequenced is refused as stale.
    eventually(&deputy.endpoint, || async {
        t.broker.log(t.space).await.len() > before + 1
    })
    .await;
    t.caught_up(&all).await;
    let removal = t
        .alice
        .endpoint
        .remove_device(t.space, deputy.device)
        .await
        .unwrap();
    t.a.wait_accepted(removal, WAIT).await.unwrap();
    let (_carol, c) = t.digests_agree(10_043, &[&t.alice, &t.bob]).await;
    t.close(vec![c, e]).await;
}

/// Bob administers the space through a role, holds a grant and more rights than a member has. He
/// is expelled and invited back, with another device: he is a member like any other until somebody who may confers
/// something on him again. What was taken from him stays taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_expelled_member_returns_without_what_it_held() {
    let mut t = team(10_051).await;
    let (carol, c) = carol_of(&t, 10_053).await;
    t.with_an_editor(&carol).await;
    let before = [&t.alice, &t.bob, &carol];
    t.role(
        RoleMutation::Create,
        write("deputies", 0, &["space:admin"], &[t.bob.principal]),
        &before,
    )
    .await;
    let mut own = rights(&["send", "read", "react", "call:start"]);
    own.insert(Right::new("call:join").unwrap());
    let raised = t
        .alice
        .endpoint
        .publish_authority(
            t.space,
            t.bob.principal,
            AuthorityRules {
                rights: Some(own),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    t.a.wait_accepted(raised, WAIT).await.unwrap();
    t.alice
        .endpoint
        .issue_grant(
            t.space,
            t.bob.principal,
            t.bob.endpoint.device_key(),
            rights(&["andon"]),
            t.alice
                .endpoint
                .now()
                .saturating_add(DurationMs::from_mins(30)),
            None,
        )
        .await
        .unwrap();
    t.caught_up(&before).await;
    for operation in ["call:start", "andon"] {
        assert_eq!(t.decision(&carol, operation).await.unwrap(), None);
    }
    let removal = t
        .alice
        .endpoint
        .remove_device(t.space, t.bob.device)
        .await
        .unwrap();
    t.a.wait_accepted(removal, WAIT).await.unwrap();
    let tablet = t.bob.link_device(&t.pki, 10_055).await;
    for other in [&t.alice, &carol] {
        introduce(other, &tablet).await;
    }
    let e = BrokerClient::start(tablet.endpoint.clone(), t.broker.connector());
    e.connected(WAIT).await.unwrap();
    let all = [&t.alice, &tablet, &carol];
    // He is not a member, so no role can name him.
    let named = write("again", 0, &["send"], &[t.bob.principal]);
    assert_eq!(
        t.alice
            .endpoint
            .write_role(t.space, named, RoleMutation::Create)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    t.admit(&tablet).await;
    t.confirmed(&tablet).await;
    t.agree(&all).await;
    let denied = Some(Outcome::PolicyDenied);
    for member in all {
        let view = member
            .endpoint
            .authority_view(t.space, t.bob.principal)
            .await
            .unwrap();
        assert!(view.roles.is_empty() && view.grants.is_empty());
        // A member's rights, less those the snapshot had not left him.
        assert_eq!(view.rights, rights(&["send", "read", "react"]));
        for operation in ["call:start", "andon", "space:admin"] {
            assert_eq!(t.decision(member, operation).await.unwrap(), denied);
        }
    }
    let record = t.alice.endpoint.role_record(t.space, "deputies".into());
    assert!(record.await.unwrap().holders.is_empty());
    // Named again, he holds it again.
    t.role(
        RoleMutation::Edit,
        write("deputies", 1, &["space:admin"], &[t.bob.principal]),
        &all,
    )
    .await;
    let view = carol.endpoint.authority_view(t.space, t.bob.principal);
    assert!(
        view.await
            .unwrap()
            .rights
            .contains(&Right::new("space:admin").unwrap())
    );
    t.agree(&all).await;
    t.close(vec![c, e]).await;
}

/// A missed role followed by a commit requires readmission. A missing thread
/// announcement has no bearing on whether Carol may vouch for the space.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_kept_from_a_control_blames_nobody() {
    for (seed, role, damaged) in [
        (10_061, true, false),
        (10_071, false, false),
        (10_151, true, true),
        (10_161, false, true),
    ] {
        let clock = clock_at(0);
        let t = team_on(Pki::new(clock.clone()), seed).await;
        let (carol, c) = carol_of(&t, seed + 2).await;
        t.with_an_editor(&carol).await;
        c.close().await;
        let from = t.info_cursor(&carol).await;
        let withheld = if role {
            let role = new_role(&t, "unheard", &t.bob, &t.bob);
            t.bob_sends(ROLE, role, |_| {}, |_| {}).await.unwrap()
        } else {
            t.bob
                .endpoint
                .create_thread(t.space, "aside".into())
                .await
                .unwrap();
            t.caught_up(&[&t.alice]).await;
            eventually(&t.alice.endpoint, || async {
                t.info_cursor(&t.alice).await > from
            })
            .await;
            t.info_cursor(&t.alice).await
        };
        for mut item in t.broker.log(t.space).await {
            if item.annotation.statement.seq > from {
                if item.annotation.statement.seq == withheld {
                    match item.mls.last_mut() {
                        Some(byte) if damaged => *byte ^= 1,
                        _ => item.mls.clear(),
                    }
                }
                carol.endpoint.process_delivery(item).await.unwrap();
            }
        }
        if role {
            assert_eq!(
                carol.endpoint.state_confirmation(t.space).await.unwrap(),
                StateConfirmation::Unchecked {
                    source: carol.principal,
                    since: withheld
                }
            );
        } else {
            assert!(t.is_confirmed(&carol).await);
        }
        let c = BrokerClient::start(carol.endpoint.clone(), t.broker.connector());
        c.connected(WAIT).await.unwrap();
        let (dave, d) = person(&t, seed + 3, &[&t.alice, &t.bob, &carol]).await;
        t.admit(&dave).await;
        t.confirmed(&dave).await;
        if role {
            if damaged {
                t.caught_up(&[&carol]).await;
                assert_eq!(t.state(&carol).await, SpaceState::Active);
            }
            t.asks_to_return(&carol, &t.alice).await;
            let welcome = returning(&t, &carol, (&t.alice, &t.a)).await;
            let reasons = carol.endpoint.contradictions(t.space).await.unwrap();
            assert_eq!(reasons, ["missing-control"]);
            carol.endpoint.accept_welcome(welcome).await.unwrap();
        } else {
            t.confirmed(&carol).await;
        }
        t.caught_up(&[&t.alice, &t.bob, &dave]).await;
        for member in [&t.alice, &t.bob, &dave] {
            assert_eq!(t.state(member).await, SpaceState::Active);
        }
        t.close(vec![c, d]).await;
    }
}

/// What a stolen device issued stops counting at a member as soon as it learns that the device was
/// revoked, before any commit removes it (§4.7), and that is no disagreement about the state.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_revoked_device_issued_counts_nowhere_it_is_known_to_be_revoked() {
    let t = team(10_081).await;
    let (carol, c) = carol_of(&t, 10_083).await;
    let both = [&t.alice, &t.bob];
    let issuer = write(
        "issuer",
        0,
        &["grant:issue", "call:start"],
        &[t.alice.principal, t.bob.principal],
    );
    t.role(RoleMutation::Create, issuer, &both).await;
    t.admit(&carol).await;
    t.confirmed(&carol).await;
    common::confirm_growth(&t.bob, t.space).await;
    t.bob
        .endpoint
        .issue_grant(
            t.space,
            carol.principal,
            carol.endpoint.device_key(),
            rights(&["call:start"]),
            t.bob
                .endpoint
                .now()
                .saturating_add(DurationMs::from_mins(30)),
            None,
        )
        .await
        .unwrap();
    let start = async |member: &Member| {
        let action = AuthorityAction {
            operation: "call:start".into(),
            thread: None,
        };
        let view = member
            .endpoint
            .authority(t.space, carol.principal, Some(action))
            .await
            .unwrap();
        view.decision.unwrap().1
    };
    for member in [&t.alice, &carol] {
        eventually(&member.endpoint, || async { start(member).await.is_none() }).await;
    }
    let key = device_key(&t.bob);
    let removal = Signed::sign(
        rtk_identity::DeviceSetRemoval {
            ground: None,
            principal: t.bob.principal,
            device: t.bob.device,
            removed_at: t.pki.now(),
        },
        &key,
    )
    .unwrap();
    t.alice
        .endpoint
        .record_device_removal(removal, key.verifying_key())
        .await
        .unwrap();
    assert_eq!(start(&t.alice).await, Some(Outcome::PolicyDenied));
    assert_eq!(start(&carol).await, None, "she has not heard of it");
    // A control the sequencer still took from it is judged alike by both.
    let role = write("late", 0, &["send"], &[t.alice.principal]);
    let id = t
        .alice
        .endpoint
        .write_role(t.space, role, RoleMutation::Create)
        .await
        .unwrap();
    t.a.wait_accepted(id, WAIT).await.unwrap();
    t.caught_up(&[&t.alice, &carol]).await;
    assert_eq!(
        t.alice.endpoint.role_records(t.space).await.unwrap(),
        carol.endpoint.role_records(t.space).await.unwrap()
    );
    t.close(vec![c]).await;
}

/// Carol's disk comes back from a snapshot and her device is readmitted with a fresh leaf (§4.6).
/// She keeps her role. While she was out Bob certified her public issuing key as his own, so she
/// issues under a new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_readmitted_device_keeps_its_standing_and_not_a_stolen_issuing_key() {
    let t = team(10_091).await;
    let (mut carol, c) = carol_of(&t, 10_093).await;
    t.admit(&carol).await;
    t.confirmed(&carol).await;
    common::confirm_growth(&t.bob, t.space).await;
    t.role(
        RoleMutation::Create,
        write("editors", 0, &["role:create"], &[carol.principal]),
        &[&t.alice, &t.bob, &carol],
    )
    .await;
    let ask = async |carol: &Member| {
        carol
            .endpoint
            .request_capability(t.space, "send".into(), DurationMs::from_mins(5))
            .await
            .unwrap();
    };
    let device = carol.device;
    let certified = async || {
        let policy = t.alice.endpoint.managed_policy(t.space).await.unwrap();
        let signed = policy.issuers.get(&device)?;
        Some(signed.statement.clone())
    };
    ask(&carol).await;
    eventually(&t.alice.endpoint, || async { certified().await.is_some() }).await;
    t.caught_up(&[&t.alice, &t.bob, &carol]).await;
    let old = certified().await.unwrap();
    let snapshot = carol.snapshot();
    let thread = carol
        .endpoint
        .space_info(t.space)
        .await
        .unwrap()
        .main_thread;
    let id = carol
        .endpoint
        .send_text(t.space, thread, "after the snapshot".into())
        .await
        .unwrap();
    c.wait_accepted(id, WAIT).await.unwrap();
    c.close().await;
    carol.restore(&t.pki, &snapshot).await;
    let c = BrokerClient::start(carol.endpoint.clone(), t.broker.connector());
    c.connected(WAIT).await.unwrap();
    let request = carol
        .endpoint
        .rejoin_request(t.space, t.alice.principal)
        .await
        .unwrap();
    let pending = t.alice.endpoint.readmit(request).await.unwrap();
    t.a.wait_accepted(pending.commit, WAIT).await.unwrap();
    t.caught_up(&[&t.bob]).await;
    let mut taken = old.clone();
    taken.principal = t.bob.principal;
    taken.device = t.bob.device;
    let taken = Signed::sign(taken, &device_key(&t.bob)).unwrap();
    let taken = rtk_codec::to_vec(&taken).unwrap();
    t.bob_sends("rtk-sdk.capability-issuer/1", taken, |_| {}, |_| {})
        .await
        .unwrap();
    t.caught_up(&[&t.alice]).await;
    let welcome = t.alice.endpoint.welcome(pending).await.unwrap();
    carol.endpoint.accept_welcome(welcome).await.unwrap();
    t.confirmed(&carol).await;
    // Bob vouched for her state before he certified the key.
    t.caught_up(&[&carol]).await;
    ask(&carol).await;
    eventually(&t.alice.endpoint, || async { certified().await.is_some() }).await;
    assert_ne!(certified().await.unwrap().root, old.root);
    for member in [&t.alice, &t.bob, &carol] {
        let view = member.endpoint.authority_view(t.space, carol.principal);
        assert_eq!(view.await.unwrap().roles.len(), 1, "still an editor");
    }
    t.agree(&[&t.alice, &t.bob, &carol]).await;
    t.close(vec![c]).await;
}

/// A clock that runs apart from the others', shared by nobody.
fn clock_at(offset: i64) -> Arc<ManualClock> {
    let now = SystemClock.now().as_millis();
    Arc::new(ManualClock::new(Timestamp::from_millis(
        now.saturating_add_signed(offset),
    )))
}

const ATTACHED: &str = rtk_sdk::BRIDGE_ATTACHMENT_CONTROL;

impl Team {
    /// Alice may attach bridges here, and `bridge` is a member.
    async fn with_a_bridge(&self, bridge: &Member) {
        let mut own = self
            .alice
            .endpoint
            .authority_view(self.space, self.alice.principal)
            .await
            .unwrap()
            .rights;
        own.insert(Right::new("bridge:attach").unwrap());
        let raised = self.alice.endpoint.publish_authority(
            self.space,
            self.alice.principal,
            AuthorityRules {
                rights: Some(own),
                ..Default::default()
            },
        );
        self.a
            .wait_accepted(raised.await.unwrap(), WAIT)
            .await
            .unwrap();
        self.admit(bridge).await;
        self.caught_up(&[&self.alice, &self.bob, bridge]).await;
        for member in [&self.alice, &self.bob] {
            common::confirm_growth(member, self.space).await;
        }
    }

    /// The announcement of an attachment of `bridge` that Bob approved, as Alice seals it.
    async fn approved_attachment(&self, bridge: &Member) -> (rtk_types::RegistrationId, Vec<u8>) {
        use rtk_labels::inventory::{Destination, DestinationId, DestinationKind, Placement};
        let registration = rtk_types::RegistrationId::from_bytes([41; 16]);
        let mut destination = Destination {
            id: DestinationId([0; 16]),
            name: "Slack".into(),
            kind: DestinationKind::Bridge {
                platform: "slack".into(),
                mode: rtk_proto::BridgeMode::Mirror,
            },
            placement: Placement::Service {
                operator: Some("Acme Bridges".parse().unwrap()),
                infrastructure: None,
            },
        };
        destination.id = destination.expected_id().unwrap();
        let declaration = rtk_sdk::BridgeDeclaration {
            registration,
            generation: Generation(1),
            space: self.space,
            registrant: self.alice.principal,
            device: self.alice.device,
            destination,
            expires: self.pki.now().saturating_add(DurationMs::from_days(1)),
            approval_text: "Slack".into(),
        };
        let announcement = bridge_case::approve(
            &self.alice.endpoint,
            &self.bob.endpoint,
            self.b.as_ref().unwrap(),
            declaration,
            bridge.principal,
        )
        .await;
        (registration, rtk_codec::to_vec(&announcement).unwrap())
    }

    /// Each of `members` holds exactly `expected` as the attachments that stand.
    async fn attached(&self, members: &[&Member], expected: &[rtk_types::RegistrationId]) {
        self.caught_up(members).await;
        for member in members {
            let held = member.endpoint.bridge_attachments(self.space).await;
            let held: Vec<_> = held
                .unwrap()
                .iter()
                .map(|row| row.attachment.registration)
                .collect();
            assert_eq!(held, expected);
        }
    }
}

/// An attached bridge is part of what the members of a space agree on. It was judged once, where it
/// was sequenced: a threshold that rises afterwards changes nothing, whoever joins is handed it and
/// has it confirmed by a second holder, and once it ended a second copy of its announcement does not
/// bring it back. No clock decides any of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attachments_are_part_of_the_state() {
    let base = clock_at(-30 * 60 * 1000);
    let mut pki = Pki::new(base.clone());
    let broker = pki.sqlite_broker();
    let mut enroll = async |seed, ahead: i64| {
        let clock = clock_at(0);
        clock.set(base.now());
        pki.clock = clock.clone();
        let member = Member::enroll(&pki, seed, PrincipalKind::Human).await;
        pki.clock = base.clone();
        clock.advance(DurationMs::from_secs(120_u64.saturating_add_signed(ahead)));
        let client = BrokerClient::start(member.endpoint.clone(), broker.connector());
        (member, client)
    };
    // Alice's clock runs three seconds ahead of the sequencer's, Bob's two behind it.
    let (alice, a) = enroll(10_301, 3).await;
    let (bob, b) = enroll(10_302, -2).await;
    let (bridge, m) = enroll(10_303, 0).await;
    let (dave, d) = enroll(10_304, 1).await;
    let (erin, e) = enroll(10_305, -1).await;
    base.advance(DurationMs::from_secs(120));
    let people = [&alice, &bob, &bridge, &dave, &erin];
    for (index, one) in people.iter().enumerate() {
        for other in &people[index + 1..] {
            introduce(one, other).await;
        }
    }
    for client in [&a, &b, &m, &d, &e] {
        client.connected(WAIT).await.unwrap();
    }
    let space = alice
        .endpoint
        .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&pki, &alice, &a, &bob, space).await;
    let t = Team {
        pki,
        alice,
        bob,
        a,
        b: Some(b),
        space,
        broker,
    };
    t.with_a_bridge(&bridge).await;
    let (id, announcement) = t.approved_attachment(&bridge).await;
    let said = t.send_raw(&t.alice, ATTACHED, announcement.clone()).await;
    t.a.wait_accepted(said, WAIT).await.unwrap();
    t.attached(&[&t.alice, &t.bob, &bridge], &[id]).await;

    let info = t.alice.endpoint.space_info(space).await.unwrap();
    let (raised, _) = t
        .alice
        .endpoint
        .change_space_policy(
            space,
            info.policy_generation,
            rtk_sdk::space_management::PolicyChange {
                approval_threshold: Some(2),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    t.a.wait_accepted(raised, WAIT).await.unwrap();
    t.attached(&[&t.alice, &t.bob, &bridge], &[id]).await;
    t.admit(&dave).await;
    t.confirmed(&dave).await;
    let members = [&t.alice, &t.bob, &bridge, &dave];
    t.attached(&members, &[id]).await;

    common::confirm_growth(&t.alice, space).await;
    let ended = t.alice.endpoint.announce_detached(space, id).await.unwrap();
    t.a.wait_accepted(ended, WAIT).await.unwrap();
    t.attached(&members, &[]).await;
    let again = t.send_raw(&t.alice, ATTACHED, announcement).await;
    let again = t.a.wait_accepted(again, WAIT).await.unwrap_err();
    assert_eq!(again.outcome(), Outcome::CasConflict);
    t.admit(&erin).await;
    t.confirmed(&erin).await;
    let members = [&t.alice, &t.bob, &bridge, &dave, &erin];
    t.attached(&members, &[]).await;
    for member in members {
        assert_eq!(t.state(member).await, SpaceState::Active);
    }
    t.close(vec![m, d, e]).await;
}

/// Alice wrote to Bob alone, with a burn, and to everybody, and was cut off. When she hears that Dave
/// joined, both wait for her to confirm it. The end of the bridge's attachment goes ahead of them, and
/// so does saying it again, with the queue changed once already. Each text still leaves under the
/// header it was written for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_goes_ahead_leaves_every_text_with_its_own_header() {
    let mut t = team(10_331).await;
    let (bridge, m) = person(&t, 10_333, &[&t.alice, &t.bob]).await;
    t.with_a_bridge(&bridge).await;
    let hire = write("hire", 0, &["invite"], &[t.bob.principal]);
    t.role(RoleMutation::Create, hire, &[&t.alice, &t.bob, &bridge])
        .await;
    let (id, announcement) = t.approved_attachment(&bridge).await;
    let said = t.send_raw(&t.alice, ATTACHED, announcement).await;
    t.a.wait_accepted(said, WAIT).await.unwrap();
    t.attached(&[&t.alice, &t.bob, &bridge], &[id]).await;

    let spare = t.alice_away(10_335).await;
    let alice = &t.alice.endpoint;
    let thread = alice.space_info(t.space).await.unwrap().main_thread;
    let text = |text: &str| {
        Payload::Text(rtk_proto::TextPayload {
            text: text.into(),
            supersedes: None,
        })
    };
    let mut private = Compose::new(t.space, thread, text("for Bob alone, and not for long"));
    private.audience = rtk_proto::Audience::Principals([t.bob.principal].into());
    let burn = rtk_proto::HeaderBurnClass {
        triggers: rtk_types::BurnClass::new([rtk_types::BurnTrigger::AfterDuration {
            after: DurationMs::from_days(2),
        }]),
        hide_until_floor: false,
    };
    private.burn = Some(burn.clone());
    let private = alice.send(private).await.unwrap();
    let open = Compose::new(t.space, thread, text("for everybody"));
    let open = alice.send(open).await.unwrap();

    let (dave, d) = person(&t, 10_336, &[&t.alice, &t.bob, &bridge]).await;
    let invitation = t.bob.endpoint.invite(t.space, dave.principal).await;
    let JoinDecision::Offer(offer) = dave
        .endpoint
        .consider_invitation(invitation.unwrap())
        .await
        .unwrap()
    else {
        panic!("Dave's manifest allows the join");
    };
    let pending = t.bob.endpoint.admit(*offer).await.unwrap();
    let b = t.b.as_ref().unwrap();
    b.wait_accepted(pending.commit, WAIT).await.unwrap();
    let welcome = t.bob.endpoint.welcome(pending).await.unwrap();
    dave.endpoint.accept_welcome(welcome).await.unwrap();
    deliver_altered(&t, &t.alice, &[], withhold).await;

    let ended = alice.announce_detached(t.space, id).await.unwrap();
    t.alice_back(spare).await;
    t.a.wait_accepted(ended, WAIT).await.unwrap();
    let everyone = [&t.alice, &t.bob, &bridge, &dave];
    t.attached(&everyone, &[]).await;
    let alice = &t.alice.endpoint;
    let again = alice.announce_detached(t.space, id).await.unwrap();
    t.a.wait_accepted(again, WAIT).await.unwrap();
    for waiting in [private, open] {
        let status = alice.outbox_status(waiting).await.unwrap();
        assert!(
            !matches!(
                status,
                rtk_sdk::OutboxStatus::Accepted { .. } | rtk_sdk::OutboxStatus::Failed(_)
            ),
            "{status:?}"
        );
    }

    common::confirm_growth(&t.alice, t.space).await;
    let mut sent = Vec::new();
    for waiting in [private, open] {
        t.a.wait_accepted(waiting, WAIT).await.unwrap();
        sent.push(alice.sent_ref(waiting).await.unwrap());
    }
    assert!(sent[0].seq < sent[1].seq, "in the order they were written");
    t.caught_up(&everyone).await;
    let log = t.broker.log(t.space).await;
    let header = |message: rtk_types::MessageRef| {
        let item = log
            .iter()
            .find(|item| item.annotation.statement.seq == message.seq)
            .unwrap();
        let header = &item.header.statement;
        (header.audience.clone(), header.burn_class.clone())
    };
    let to_bob = rtk_proto::Audience::Principals([t.bob.principal].into());
    assert_eq!(header(sent[0]), (to_bob, burn));
    assert_eq!(header(sent[1]).0, rtk_proto::Audience::ThreadSubscribers);
    assert_ne!(header(sent[1]).1, header(sent[0]).1);
    let read = async |member: &Member, message| {
        let body = member.endpoint.body(message).await;
        body.map(|body| body.payload)
    };
    assert_eq!(
        read(&t.bob, sent[0]).await.unwrap(),
        text("for Bob alone, and not for long")
    );
    for member in [&t.bob, &dave] {
        assert_eq!(read(member, sent[1]).await.unwrap(), text("for everybody"));
    }
    assert!(read(&dave, sent[0]).await.is_err(), "it was not for Dave");
    t.close(vec![m, d]).await;
}

/// An announcement as it travels, open for a forger to change.
#[derive(serde::Serialize, serde::Deserialize)]
struct Announced {
    declaration: rtk_sdk::BridgeDeclaration,
    bridge: PrincipalId,
    approved: Option<Approved>,
}
#[derive(serde::Serialize, serde::Deserialize)]
struct Approved {
    reach_bound: u64,
    approval: Approvals,
    relay_certificate: Option<String>,
}
#[derive(serde::Serialize, serde::Deserialize)]
struct Approvals {
    generation: Generation,
    approvals: Vec<Given>,
}
#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct Given {
    approval: Signed<rtk_proto::Approval>,
    device: rtk_types::DeviceId,
    ceremony: Option<Ceremony>,
    devices: History,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    posture: Option<Signed<rtk_sdk::MemberPosture>>,
}
#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct Ceremony {
    approval: rtk_proto::ApprovalDigest,
    signed_approval: Signed<rtk_proto::Approval>,
    proposal: rtk_proto::Proposal,
    confirmation: Signed<rtk_proto::CeremonyConfirmation>,
}
#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct History {
    chain: Vec<rtk_sdk::ChainEntry>,
    recovery_key: Option<rtk_crypto::VerifyingKey>,
    recovery_binding: Option<Signed<rtk_identity::RecoveryBinding>>,
    recovery_changes: Vec<rtk_sdk::RecoveryChange>,
    removals: Vec<rtk_sdk::DeviceRemoval>,
    rotations: Vec<rtk_sdk::KeyRotationRecord>,
}
fn history(facts: &rtk_sdk::PrincipalFacts) -> History {
    History {
        chain: facts.chain.clone(),
        recovery_key: facts.recovery_key,
        recovery_binding: facts.recovery_binding.clone(),
        recovery_changes: facts.recovery_changes.clone(),
        removals: facts.removals.clone(),
        rotations: facts.rotations.clone(),
    }
}

/// Alice may attach bridges and announces one that no human approved: the confirmation is not signed
/// by the approver, by a device that somebody else put into the approver's history, or by an agent
/// that approved it itself. Every member refuses each alike and goes on. Words that another build
/// showed the person part nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_takes_an_attachment_no_human_approved() {
    let t = team(10_321).await;
    let (bridge, m) = person(&t, 10_323, &[&t.alice, &t.bob]).await;
    t.with_a_bridge(&bridge).await;
    // An agent with the rights every member has, `approval:sign` among them.
    let agent = Member::enroll(&t.pki, 10_324, PrincipalKind::Agent).await;
    for other in [&t.alice, &t.bob, &bridge] {
        introduce(other, &agent).await;
    }
    let g = BrokerClient::start(agent.endpoint.clone(), t.broker.connector());
    g.connected(WAIT).await.unwrap();
    t.admit(&agent).await;
    t.confirmed(&agent).await;
    for member in [&t.alice, &t.bob] {
        common::confirm_growth(member, t.space).await;
    }
    let everyone = [&t.alice, &t.bob, &bridge, &agent];
    let (id, genuine) = t.approved_attachment(&bridge).await;
    let genuine: Announced = rtk_codec::from_slice(&genuine).unwrap();
    let approved = genuine.approved.unwrap();
    let given = approved.approval.approvals[0].clone();
    let ceremony = given.ceremony.clone().unwrap();
    let with = |given: Vec<Given>| {
        rtk_codec::to_vec(&Announced {
            declaration: genuine.declaration.clone(),
            bridge: genuine.bridge,
            approved: Some(Approved {
                reach_bound: approved.reach_bound,
                approval: Approvals {
                    generation: approved.approval.generation,
                    approvals: given,
                },
                relay_certificate: None,
            }),
        })
        .unwrap()
    };
    let said = ceremony.confirmation.statement.clone();
    let confirmed = |by: &Member, statement| Ceremony {
        confirmation: Signed::sign(statement, &device_key(by)).unwrap(),
        ..ceremony.clone()
    };

    let mut unsigned = given.clone();
    unsigned.ceremony = Some(confirmed(&t.alice, said.clone()));

    // A device of the forger's making, put into Bob's history behind his first one.
    let mut slipped = given.clone();
    let mut certificate = slipped.devices.chain[0].certificate.statement.clone();
    certificate.device = t.alice.device;
    certificate.device_key = device_key(&t.alice).verifying_key();
    certificate.admitted_by = rtk_proto::Admitter::Device(t.bob.device);
    slipped.devices.chain.push({
        let certificate = Signed::sign(certificate, &device_key(&t.alice)).unwrap();
        rtk_sdk::ChainEntry {
            proof: rtk_identity::DeviceProof::direct(&certificate, &device_key(&t.alice)).unwrap(),
            certificate,
            signer: device_key(&t.alice).verifying_key(),
        }
    });
    let mut own = said.clone();
    own.device = t.alice.device;
    slipped.ceremony = Some(confirmed(&t.alice, own));

    let mut machine = given.clone();
    let mut approval = given.approval.statement.clone();
    approval.approver_principal = agent.principal;
    let mut decision: rtk_sdk::TypedDecision =
        rtk_codec::from_slice(&ceremony.proposal.decision).unwrap();
    let rtk_sdk::TypedDecision::HumanApproval(decided) = &mut decision else {
        panic!("an attachment is a human approval");
    };
    decided.approval = approval.clone();
    machine.approval = Signed::sign(approval, &device_key(&agent)).unwrap();
    machine.device = agent.device;
    machine.devices = history(&agent.facts);
    let mut own = said.clone();
    own.device = agent.device;
    let mut by_itself = confirmed(&agent, own);
    by_itself.proposal.principal = agent.principal;
    by_itself.proposal.decision = rtk_codec::to_vec(&decision).unwrap();
    by_itself.approval = machine.approval.digest().unwrap();
    by_itself.signed_approval = machine.approval.clone();
    machine.ceremony = Some(by_itself);

    let mut missing = given.clone();
    missing.ceremony = None;
    let mut undeclared = given.clone();
    undeclared.posture = None;
    for (forged, what) in [
        (missing, "no confirmation"),
        (undeclared, "no signed device posture"),
        (unsigned, "somebody else's signature"),
        (slipped, "a device nobody of Bob's admitted"),
        (machine.clone(), "an agent's own approval"),
    ] {
        let said = t.send_raw(&t.alice, ATTACHED, with(vec![forged])).await;
        assert!(t.a.wait_accepted(said, WAIT).await.is_err(), "{what}");
        t.attached(&everyone, &[]).await;
    }

    // Beside a genuine approval the agent's changes nothing, whatever its history says.
    machine.devices.chain.clear();
    let mut reworded = given.clone();
    let mut own = said;
    own.rendered = rtk_proto::RenderedDigest([7; 32]);
    reworded.ceremony = Some(confirmed(&t.bob, own));
    let said = t
        .send_raw(&t.alice, ATTACHED, with(vec![machine, reworded]))
        .await;
    t.a.wait_accepted(said, WAIT).await.unwrap();
    t.attached(&everyone, &[id]).await;
    let (dave, d) = person(&t, 10_325, &everyone).await;
    t.admit(&dave).await;
    t.confirmed(&dave).await;
    for member in everyone {
        assert_eq!(t.state(member).await, SpaceState::Active);
    }
    t.close(vec![m, g, d]).await;
}

/// Only the bridge has followed a rotation that recertified the same authority
/// after the confirming device was named (§18.6). The name travels in the approval.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attachment_keeps_its_device_name_across_a_root_rotation() {
    let t = team(10_351).await;
    let (bridge, m) = person(&t, 10_353, &[&t.alice, &t.bob]).await;
    t.with_a_bridge(&bridge).await;
    let (id, bytes) = t.approved_attachment(&bridge).await;
    let announcement = named_attachment(&t, &bytes);
    let decoded: Announced = rtk_codec::from_slice(&announcement).unwrap();
    let given = &decoded.approved.as_ref().unwrap().approval.approvals[0];
    let since = given
        .posture
        .as_ref()
        .unwrap()
        .statement
        .at
        .saturating_add(DurationMs::from_millis(1));

    // The fixture's introductions carry the first root's posture. Meet Dave
    // before the rotation but admit him only after the announcement.
    let (dave, d) = person(&t, 10_356, &[&t.alice, &t.bob, &bridge]).await;
    let (erin, e) = person(&t, 10_354, &[&bridge]).await;
    let elsewhere = erin
        .endpoint
        .create_space(t.pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&t.pki, &erin, &e, &bridge, elsewhere).await;
    let (rotation, _, _) = rotated_root_since(&t.pki, 10_355, since);
    erin.endpoint.relay_org_root(rotation).await.unwrap();
    eventually(&bridge.endpoint, || async {
        bridge
            .endpoint
            .org_root(t.pki.org)
            .await
            .unwrap()
            .generation()
            == 1
    })
    .await;
    assert_eq!(
        t.alice
            .endpoint
            .org_root(t.pki.org)
            .await
            .unwrap()
            .generation(),
        0
    );
    let sent = t.send_raw(&t.alice, ATTACHED, announcement).await;
    t.a.wait_accepted(sent, WAIT).await.unwrap();
    let members = [&t.alice, &t.bob, &bridge];
    t.attached(&members, &[id]).await;
    t.admit(&dave).await;
    t.confirmed(&dave).await;
    t.attached(&[&dave], &[id]).await;
    t.close(vec![m, e, d]).await;
}

/// The host keeps the end of an attachment from Bob. He goes on believing in the bridge, and says
/// that he may be behind, and asks to be let in again after the next member joined. That is Erin, who was
/// removed while the bridge was attached: what she held from then does not come back with her.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_missed_a_detach_knows_it() {
    let mut t = team(10_311).await;
    let (bridge, m) = person(&t, 10_313, &[&t.alice, &t.bob]).await;
    t.with_a_bridge(&bridge).await;
    let (erin, e) = person(&t, 10_314, &[&t.alice, &t.bob, &bridge]).await;
    t.admit(&erin).await;
    t.confirmed(&erin).await;
    for member in [&t.alice, &t.bob] {
        common::confirm_growth(member, t.space).await;
    }
    let (id, announcement) = t.approved_attachment(&bridge).await;
    let said = t.send_raw(&t.alice, ATTACHED, announcement).await;
    t.a.wait_accepted(said, WAIT).await.unwrap();
    t.attached(&[&t.alice, &t.bob, &bridge, &erin], &[id]).await;
    e.close().await;
    let removal = t.alice.endpoint.remove_device(t.space, erin.device).await;
    t.a.wait_accepted(removal.unwrap(), WAIT).await.unwrap();
    deliver_altered(&t, &erin, &[], withhold).await;
    assert_eq!(t.state(&erin).await, SpaceState::Removed);

    t.caught_up(&[&t.bob]).await;
    t.away().await;
    let ended = t.alice.endpoint.announce_detached(t.space, id).await;
    t.a.wait_accepted(ended.unwrap(), WAIT).await.unwrap();
    let missing = t.info_cursor(&t.alice).await;
    deliver_altered(&t, &t.bob, &[missing], withhold).await;
    t.attached(&[&t.alice], &[]).await;
    t.attached(&[&t.bob], &[id]).await;
    assert_eq!(
        t.bob.endpoint.state_confirmation(t.space).await.unwrap(),
        StateConfirmation::Unchecked {
            source: t.bob.principal,
            since: missing
        }
    );
    t.back().await;

    let e = BrokerClient::start(erin.endpoint.clone(), t.broker.connector());
    e.connected(WAIT).await.unwrap();
    t.admit(&erin).await;
    t.confirmed(&erin).await;
    t.attached(&[&erin], &[]).await;
    t.caught_up(&[&t.bob]).await;
    t.asks_to_return(&t.bob, &t.alice).await;
    for member in [&t.alice, &bridge, &erin] {
        assert_eq!(t.state(member).await, SpaceState::Active);
    }
    t.close(vec![m, e]).await;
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

/// The org's root changes hands: the statement that says so, the key the org re-certified under the
/// new root, and that root.
fn rotated_root(
    pki: &Pki,
    seed: u64,
) -> (
    rtk_sdk::OrgRootStatement,
    rtk_identity::IdentityAuthorityKeyCertificate,
    rtk_crypto::SigningKey,
) {
    rotated_root_since(pki, seed, pki.authority_cert.issued_at)
}

/// [`rotated_root`], where the authority's certificate under the new root begins at `since`.
fn rotated_root_since(
    pki: &Pki,
    seed: u64,
    since: rtk_types::Timestamp,
) -> (
    rtk_sdk::OrgRootStatement,
    rtk_identity::IdentityAuthorityKeyCertificate,
    rtk_crypto::SigningKey,
) {
    let now = pki.now();
    let root = rtk_crypto::SigningKey::generate(
        &mut rtk_crypto::SeededRng::from_u64(seed),
        rtk_crypto::KeyClass::OrgRoot,
    );
    let authority = rtk_identity::IdentityAuthorityKeyCertificate::sign(
        pki.org,
        pki.authority.verifying_key(),
        since,
        now.saturating_add(DurationMs::from_days(30)),
        &root,
    )
    .unwrap();
    let mut rotation = rtk_identity::SignedOrgRootRotation::sign(
        rtk_identity::OrgRootRotation {
            org: pki.org,
            old_root: pki.root.verifying_key(),
            new_root: root.verifying_key(),
            generation: 1,
            issued_at: now,
            agreed_by: pki.signers(),
            signers: pki.signers(),
            authorities: vec![authority.clone()],
        },
        &pki.root,
        &root,
    )
    .unwrap();
    rotation.add_signer(&pki.authority).unwrap();
    let statement = rtk_sdk::OrgRootStatement::Rotation { rotation };
    (statement, authority, root)
}

/// `member`'s posture as it is, signed anew under `root`.
async fn posture_under(
    member: &Member,
    root: &rtk_crypto::SigningKey,
) -> Signed<rtk_sdk::MemberPosture> {
    let signed = member.endpoint.posture(member.device).await.unwrap();
    let mut posture = signed.unwrap().statement;
    posture.generation = Generation(posture.generation.0 + 1);
    Signed::sign(posture, root).unwrap()
}

/// Members learn that an org's root rotated at different times (§18.6). Bob hears of it in another
/// space. What Alice confers under the posture the old root signed counts at both, and so does what
/// Bob confers under one the new root signed, because he tells the space of the new root first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_root_rotation_only_some_have_heard_of_parts_nobody() {
    let t = team(10_101).await;
    let (carol, c) = carol_of(&t, 10_103).await;
    t.admit(&carol).await;
    t.confirmed(&carol).await;
    common::confirm_growth(&t.bob, t.space).await;
    let (statement, _, root) = rotated_root(&t.pki, 10_109);
    let (erin, e) = person(&t, 10_104, &[&t.bob]).await;
    let elsewhere = erin
        .endpoint
        .create_space(t.pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&t.pki, &erin, &e, &t.bob, elsewhere).await;
    erin.endpoint.relay_org_root(statement).await.unwrap();
    let live = async |member: &Member| {
        let root = member.endpoint.org_root(t.pki.org).await.unwrap();
        root.generation()
    };
    eventually(&t.bob.endpoint, || async { live(&t.bob).await == 1 }).await;
    assert_eq!(live(&t.alice).await, 0);

    let all = [&t.alice, &t.bob, &carol];
    let editors = write(
        "editors",
        0,
        &["role:create", "role:edit"],
        &[t.bob.principal],
    );
    t.role(RoleMutation::Create, editors, &all).await;
    t.agree(&all).await;

    // Bob has no posture of hers under the root he knows until the org signs one.
    let confer = async || {
        let write = write("deputies", 0, &["role:edit"], &[carol.principal]);
        t.bob
            .endpoint
            .write_role(t.space, write, RoleMutation::Create)
            .await
    };
    assert_eq!(
        confer().await.unwrap_err().outcome(),
        Outcome::PolicyInputStale
    );
    let posture = posture_under(&carol, &root).await;
    t.bob.endpoint.record_posture(posture).await.unwrap();
    let id = confer().await.unwrap();
    let b = t.b.as_ref().unwrap();
    b.wait_accepted(id, WAIT).await.unwrap();
    t.agree(&all).await;
    for member in [&t.alice, &carol] {
        assert_eq!(live(member).await, 1);
    }
    let deputies = t.alice.endpoint.role_record(t.space, "deputies".into());
    assert_eq!(deputies.await.unwrap().version, Generation(1));
    for member in all {
        assert_eq!(t.state(member).await, SpaceState::Active);
        assert!(t.is_confirmed(member).await);
    }
    t.close(vec![c, e]).await;
}

/// Carol was installed after the rotation and knows only the new root. A posture the old one signed
/// is one she cannot judge, and the others can: she says that she may be behind, and asks to be let in
/// again. It stops nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_cannot_judge_a_posture_blames_nobody() {
    let clock = clock_at(0);
    let mut t = team_on(Pki::new(clock.clone()), 10_111).await;
    let (statement, authority, root) = rotated_root(&t.pki, 10_119);
    let before = t.bob.endpoint.posture(t.bob.device).await.unwrap().unwrap();
    t.rotate_root(statement).await;
    t.pki.root = root;
    t.pki.authority_cert = authority.clone();
    for member in [&mut t.alice, &mut t.bob] {
        let posture = posture_under(member, &t.pki.root).await;
        member.endpoint.record_posture(posture).await.unwrap();
        member.facts.authority = authority.clone();
    }
    introduce(&t.alice, &t.bob).await;
    let (carol, c) = carol_of(&t, 10_113).await;
    t.admit(&carol).await;
    t.confirmed(&carol).await;

    #[derive(serde::Serialize)]
    struct Conferral<T, P> {
        statement: T,
        postures: Vec<P>,
    }
    let edit = RoleEdit {
        space: t.space,
        editor: t.alice.principal,
        issuer: t.alice.device,
        issued_at: t.alice.endpoint.now(),
        role: "editors".into(),
        version: Generation(1),
        rights: rights(&["role:edit"]),
        constraints: BTreeSet::new(),
        holders: BTreeSet::from([t.bob.principal]),
        parents: Vec::new(),
        expires: None,
        mutation: RoleMutation::Create,
        reason: "under the posture from before".into(),
        authority_generation: Generation(1),
        stop: BTreeSet::new(),
    };
    let body = rtk_codec::to_vec(&Conferral {
        statement: Signed::sign(edit, &device_key(&t.alice)).unwrap(),
        postures: vec![before],
    })
    .unwrap();
    let id = t.send_raw(&t.alice, ROLE, body).await;
    let seq = t.a.wait_accepted(id, WAIT).await.unwrap();
    t.caught_up(&[&t.alice, &t.bob, &carol]).await;
    t.agree(&[&t.alice, &t.bob]).await;
    assert_eq!(
        carol.endpoint.state_confirmation(t.space).await.unwrap(),
        StateConfirmation::Unchecked {
            source: carol.principal,
            since: seq
        }
    );
    let (dave, d) = person(&t, 10_114, &[&t.alice, &t.bob, &carol]).await;
    t.admit(&dave).await;
    t.confirmed(&dave).await;
    t.asks_to_return(&carol, &t.alice).await;
    t.caught_up(&[&t.alice, &t.bob, &dave]).await;
    for member in [&t.alice, &t.bob, &dave] {
        assert_eq!(t.state(member).await, SpaceState::Active);
    }
    t.close(vec![c, d]).await;
}

/// A manual invitation does not carry over a member's earlier speech. The
/// Welcome must agree with the checkpoint in both directions.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hand_invitation_starts_a_new_stay_at_the_checkpoint() {
    for position in [None, Some(0), Some(u64::MAX)] {
        let t = team(10_131).await;
        let (carol, c) = carol_of(&t, 10_133).await;
        t.admit(&carol).await;
        t.confirmed(&carol).await;
        let thread = carol
            .endpoint
            .space_info(t.space)
            .await
            .unwrap()
            .main_thread;
        let said = carol
            .endpoint
            .send_text(t.space, thread, "before".into())
            .await
            .unwrap();
        c.wait_accepted(said, WAIT).await.unwrap();
        let alice = &t.alice.endpoint;
        let heard = || async {
            alice
                .heard_bridge_this_stay(t.space, carol.principal)
                .await
                .unwrap()
        };
        eventually(alice, heard).await;
        c.close().await;
        let removal = alice.remove_device(t.space, carol.device).await.unwrap();
        t.a.wait_accepted(removal, WAIT).await.unwrap();
        let from = t.info_cursor(&carol).await;
        for item in t.broker.log(t.space).await {
            if item.annotation.statement.seq > from {
                carol.endpoint.process_delivery(item).await.unwrap();
            }
        }
        assert_eq!(t.state(&carol).await, SpaceState::Removed);
        if let Some(position) = position {
            alice
                .falsify_state(
                    t.space,
                    FalseState {
                        at_add: Some((carol.device, position)),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
        }
        let c = t.connect(&carol).await;
        let (_, welcome) = t.welcome(&carol, t.invitation(&carol).await).await;
        assert!(!heard().await);
        let accepted = carol.endpoint.accept_welcome(welcome).await;
        if position.is_some() {
            assert_eq!(accepted.unwrap_err().outcome(), Outcome::HeaderMismatch);
        } else {
            accepted.unwrap();
            assert!(
                !carol
                    .endpoint
                    .heard_bridge_this_stay(t.space, carol.principal)
                    .await
                    .unwrap()
            );
        }
        t.close(vec![c]).await;
    }
}

/// Carol is removed and invited again (§4.3). The device she had joins as a new member does: with
/// default rights, no trace of what it had queued for the members of that time, and a sender chain
/// everybody can follow. The Welcome from before her removal admits her to nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_device_joins_the_same_space_again() {
    let t = team(10_121).await;
    let (carol, c) = carol_of(&t, 10_123).await;
    let invitation = t.invitation(&carol).await;
    let (_, first) = t.welcome(&carol, invitation).await;
    carol.endpoint.accept_welcome(first.clone()).await.unwrap();
    t.confirmed(&carol).await;
    let everyone = [&t.alice, &t.bob, &carol];
    common::confirm_growth(&t.bob, t.space).await;
    let role = write("editors", 0, &["role:create"], &[carol.principal]);
    t.role(RoleMutation::Create, role, &everyone).await;
    let thread = carol
        .endpoint
        .space_info(t.space)
        .await
        .unwrap()
        .main_thread;
    let say = async |text: &str| {
        carol
            .endpoint
            .send_text(t.space, thread, text.into())
            .await
            .unwrap()
    };
    let said = say("before").await;
    c.wait_accepted(said, WAIT).await.unwrap();

    c.close().await;
    let unsent = say("never sent").await;
    let removal = t.alice.endpoint.remove_device(t.space, carol.device).await;
    t.a.wait_accepted(removal.unwrap(), WAIT).await.unwrap();
    let from = t.info_cursor(&carol).await;
    for item in t.broker.log(t.space).await {
        if item.annotation.statement.seq > from {
            carol.endpoint.process_delivery(item).await.unwrap();
        }
    }
    assert_eq!(t.state(&carol).await, SpaceState::Removed);
    assert!(carol.endpoint.accept_welcome(first).await.is_err());

    let c = BrokerClient::start(carol.endpoint.clone(), t.broker.connector());
    c.connected(WAIT).await.unwrap();
    t.admit(&carol).await;
    t.confirmed(&carol).await;
    t.agree(&everyone).await;
    assert_eq!(t.state(&carol).await, SpaceState::Active);
    let view = t.bob.endpoint.authority_view(t.space, carol.principal);
    assert!(view.await.unwrap().roles.is_empty());
    assert_eq!(
        carol.endpoint.outbox_status(unsent).await.unwrap(),
        rtk_sdk::OutboxStatus::Failed(Outcome::NotAdmitted)
    );
    let said = say("after").await;
    c.wait_accepted(said, WAIT).await.unwrap();
    let message = carol.endpoint.sent_ref(said).await.unwrap();
    for member in [&t.alice, &t.bob] {
        eventually(&member.endpoint, || async {
            member.endpoint.body(message).await.is_ok()
        })
        .await;
    }
    // The members compare sender chains too, and hers is the same at everybody.
    let (_dave, d) = t.digests_agree(10_124, &everyone).await;
    for member in everyone {
        assert_eq!(t.state(member).await, SpaceState::Active);
    }
    t.close(vec![c, d]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unsent_allowance_gets_a_new_boundary_after_readmission() {
    use rtk_proto::{ConsentAction, ConsentDecision, ConsentRule, ConsentScope, ConsentSubject};
    let t = team(10_421).await;
    let (carol, c) = carol_of(&t, 10_423).await;
    t.admit(&carol).await;
    t.confirmed(&carol).await;
    common::confirm_growth(&t.alice, t.space).await;
    let endpoint = &carol.endpoint;
    let mut manifest = common::consent::manifest(&carol).await;
    manifest.base_version = Some(manifest.version);
    manifest.version += 1;
    let allow = manifest
        .rules
        .iter_mut()
        .find(|rule| rule.action() == ConsentAction::Dispatch)
        .unwrap();
    *allow = ConsentRule::new(
        ConsentSubject::Principal(carol.principal),
        ConsentAction::Dispatch,
        ConsentDecision::Allow,
        None,
        ConsentScope::Global,
        allow.expiry(),
        false,
        None,
        None,
    )
    .unwrap();
    endpoint.narrow_consent(manifest).await.unwrap();
    let thread = endpoint.space_info(t.space).await.unwrap().main_thread;
    let fence = endpoint
        .send_text(t.space, thread, "before".into())
        .await
        .unwrap();
    c.wait_accepted(fence, WAIT).await.unwrap();
    c.close().await;
    let (old, _) = request_of(&t, &t.alice, &t.a).await;
    let mut policy = endpoint.agent_policy().await.unwrap().unwrap();
    policy.operation_allow_list.insert("send".into());
    endpoint.set_agent_policy(policy.clone()).await.unwrap();
    let removal = t
        .alice
        .endpoint
        .remove_device(t.space, carol.device)
        .await
        .unwrap();
    t.a.wait_accepted(removal, WAIT).await.unwrap();
    let from = t.info_cursor(&carol).await;
    for item in t.broker.log(t.space).await {
        if item.annotation.statement.seq > from {
            endpoint.process_delivery(item).await.unwrap();
        }
    }
    assert_eq!(t.state(&carol).await, SpaceState::Removed);
    let c = common::consent::online(&t.broker, &carol).await;
    t.admit(&carol).await;
    t.confirmed(&carol).await;
    common::confirm_growth(&t.alice, t.space).await;
    policy.operation_allow_list.insert(common::NOTIFY_E3.into());
    endpoint.set_agent_policy(policy).await.unwrap();
    let fence = endpoint
        .send_text(t.space, thread, "after".into())
        .await
        .unwrap();
    c.wait_accepted(fence, WAIT).await.unwrap();
    let (new, _) = request_of(&t, &t.alice, &t.a).await;
    eventually(endpoint, || async {
        endpoint.inbox_entry(new).await.unwrap().is_some()
    })
    .await;
    assert!(endpoint.inbox_entry(old).await.unwrap().is_none());
    t.close(vec![c]).await;
}

/// Leaving is asked for once per stay (§12.4): Carol leaves, is admitted again, and leaves again.
/// The first leave, long carried out, does not answer for the second.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_joined_again_can_leave_again() {
    let t = team(10_281).await;
    let (carol, mut c) = carol_of(&t, 10_283).await;
    let mut before = None;
    for _ in 0..2 {
        t.admit(&carol).await;
        t.confirmed(&carol).await;
        assert_eq!(t.state(&carol).await, SpaceState::Active);
        let leave = carol.endpoint.request_space_leave(t.space).await.unwrap();
        assert_eq!(t.state(&carol).await, SpaceState::Leaving);
        assert_ne!(before.replace(leave), Some(leave));
        // Asking twice is one leave.
        let repeated = carol.endpoint.request_space_leave(t.space).await.unwrap();
        assert_eq!(repeated, leave);
        c.flush();
        eventually(&carol.endpoint, || async {
            t.state(&carol).await == SpaceState::Removed
        })
        .await;
        for member in [&t.alice, &t.bob] {
            eventually(&member.endpoint, || async {
                let info = member.endpoint.space_info(t.space).await.unwrap();
                !info.members.contains(&carol.principal)
            })
            .await;
        }
        c.close().await;
        c = BrokerClient::start(carol.endpoint.clone(), t.broker.connector());
        c.connected(WAIT).await.unwrap();
    }
    t.close(vec![c]).await;
}

/// While the sequencer lets nobody carry out a leave, the members ask it now and then, not as
/// often as they can (§10.1), and somebody carries it out once it does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_removal_of_somebody_who_leaves_is_not_repeated_at_once() {
    let t = team(10_311).await;
    let (carol, c) = carol_of(&t, 10_313).await;
    t.admit(&carol).await;
    t.confirmed(&carol).await;
    t.broker.keep(&[carol.device]);
    carol.endpoint.request_space_leave(t.space).await.unwrap();
    c.flush();
    eventually(&t.alice.endpoint, || async {
        t.broker.refused_removals() >= 2
    })
    .await;
    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    // Alice and Bob each asked at once, after 2 seconds and after another 4.
    assert!(t.broker.refused_removals() <= 6);
    assert_eq!(t.state(&carol).await, SpaceState::Leaving);
    t.broker.keep(&[]);
    eventually(&carol.endpoint, || async {
        t.state(&carol).await == SpaceState::Removed
    })
    .await;
    t.close(vec![c]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repeated_leave_does_not_extend_the_commit_deadline() {
    let clock = clock_at(0);
    let t = team_on(Pki::new(clock.clone()), 10_331).await;
    let (carol, c) = carol_of(&t, 10_333).await;
    t.admit(&carol).await;
    t.confirmed(&carol).await;
    t.broker.keep(&[carol.device]);
    carol.endpoint.request_space_leave(t.space).await.unwrap();
    c.flush();
    eventually(&t.alice.endpoint, || async {
        t.broker.refused_removals() >= 2
    })
    .await;
    let due = clock.now().saturating_add(DurationMs::from_hours(1));
    for member in [&carol, &t.alice] {
        let info = member.endpoint.space_info(t.space).await.unwrap();
        assert_eq!(info.pending_leaves[&carol.principal], (due, false));
    }
    clock.advance(DurationMs::from_hours(1));
    carol.endpoint.request_space_leave(t.space).await.unwrap();
    for member in [&carol, &t.alice] {
        let info = member.endpoint.space_info(t.space).await.unwrap();
        assert_eq!(info.pending_leaves[&carol.principal], (due, true));
    }
    t.close(vec![c]).await;
}

/// Carol leaves right after she wrote, before she heard that her text was sequenced. Her leave comes
/// after it in her chain, so the others see nothing twice in one place (§6.3).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leave_follows_a_text_whose_answer_is_still_out() {
    let t = team(10_331).await;
    let (carol, c) = carol_of(&t, 10_333).await;
    t.admit(&carol).await;
    t.confirmed(&carol).await;
    let thread = carol.endpoint.space_info(t.space).await.unwrap();
    let thread = thread.main_thread;
    let sequenced = async || {
        let log = t.broker.log(t.space).await;
        let hers = |item: &&rtk_proto::Deliver| item.header.statement.sender_device == carol.device;
        log.iter().filter(hers).count()
    };
    let before = sequenced().await;
    t.broker.drop_next_acceptance();
    let text = carol
        .endpoint
        .send_text(t.space, thread, "goodbye".into())
        .await
        .unwrap();
    c.flush();
    eventually(&t.alice.endpoint, || async { sequenced().await > before }).await;
    assert!(!matches!(
        carol.endpoint.outbox_status(text).await.unwrap(),
        rtk_sdk::OutboxStatus::Accepted { .. }
    ));

    carol.endpoint.request_space_leave(t.space).await.unwrap();
    // The answer was lost with the connection.
    t.broker.cut();
    c.flush();
    eventually(&carol.endpoint, || async {
        t.state(&carol).await == SpaceState::Removed
    })
    .await;
    t.caught_up(&[&t.alice, &t.bob]).await;
    for member in [&t.alice, &t.bob] {
        assert_eq!(t.state(member).await, SpaceState::Active);
        let reasons = member.endpoint.contradictions(t.space).await.unwrap();
        assert!(reasons.is_empty(), "{reasons:?}");
        let info = member.endpoint.space_info(t.space).await.unwrap();
        assert!(!info.members.contains(&carol.principal));
    }
    t.close(vec![c]).await;
}

/// Alice removes Carol while a text of her own is still being tried again. The removal follows the
/// text in her chain, so it waits for it, and Bob sees no gap (§6.3).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removal_waits_for_what_was_signed_before_it() {
    let t = team(10_341).await;
    let (carol, c) = carol_of(&t, 10_343).await;
    t.admit(&carol).await;
    t.confirmed(&carol).await;
    common::confirm_growth(&t.alice, t.space).await;
    let thread = t.alice.endpoint.space_info(t.space).await.unwrap();
    let thread = thread.main_thread;
    let tried = t.broker.send_attempts();
    t.broker.overload_sends(1, false);
    let alice = &t.alice.endpoint;
    let text = alice.send_text(t.space, thread, "one moment".into()).await;
    t.a.flush();
    eventually(alice, || async { t.broker.send_attempts() > tried }).await;
    let removal = alice
        .queue_native_removal(t.space, carol.device)
        .await
        .unwrap();
    let removed = alice.commit_native_change(&t.a, removal).await.unwrap();
    assert!(t.a.wait_accepted(text.unwrap(), WAIT).await.unwrap() < removed);
    t.caught_up(&[&t.alice, &t.bob]).await;
    assert_eq!(t.state(&t.bob).await, SpaceState::Active);
    let reasons = t.bob.endpoint.contradictions(t.space).await.unwrap();
    assert!(reasons.is_empty(), "{reasons:?}");
    let info = t.bob.endpoint.space_info(t.space).await.unwrap();
    assert!(!info.members.contains(&carol.principal));
    t.close(vec![c]).await;
}

/// Carol leaves with two devices, one of them switched off: that one asked for nothing yet, so the
/// sequencer keeps it. The other is out, comes back by a new invitation, and stays, while the
/// members go on trying to take out the first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_comes_back_while_another_of_its_principal_still_leaves() {
    let t = team(10_321).await;
    let (mut carol, c) = carol_of(&t, 10_323).await;
    t.admit(&carol).await;
    let tablet = carol.link_device(&t.pki, 10_324).await;
    for member in [&t.alice, &t.bob] {
        introduce(member, &tablet).await;
    }
    let tc = BrokerClient::start(tablet.endpoint.clone(), t.broker.connector());
    tc.connected(WAIT).await.unwrap();
    t.admit(&tablet).await;
    t.caught_up(&[&t.alice, &t.bob, &carol, &tablet]).await;
    tc.close().await;

    t.broker.keep(&[tablet.device]);
    carol.endpoint.request_space_leave(t.space).await.unwrap();
    c.flush();
    eventually(&carol.endpoint, || async {
        t.state(&carol).await == SpaceState::Removed
    })
    .await;
    c.close().await;
    let c = BrokerClient::start(carol.endpoint.clone(), t.broker.connector());
    c.connected(WAIT).await.unwrap();
    // Alice must see Carol's removal first. Her outbox can still be trying to remove the
    // tablet when she admits Carol again.
    t.caught_up(&[&t.alice]).await;
    common::join_beside_a_change(&t.alice, &t.a, &carol, t.space).await;
    t.confirmed(&carol).await;

    let tried = t.broker.refused_removals();
    eventually(&t.alice.endpoint, || async {
        t.broker.refused_removals() >= tried + 3
    })
    .await;
    assert_eq!(t.state(&carol).await, SpaceState::Active);
    for member in [&t.alice, &t.bob, &carol] {
        let info = member.endpoint.space_info(t.space).await.unwrap();
        assert!(info.devices.contains(&carol.device));
        assert!(info.devices.contains(&tablet.device));
    }
    t.agree(&[&t.alice, &t.bob, &carol]).await;
    t.close(vec![c]).await;
}

/// Carol knows who Alice is, and never got the org's word on where Alice keeps her keys, which she
/// need not know to join a space that asks for no separation. Alice's right to invite rests on it
/// all the same (§25 F1), so her admission of Dave presents it: Carol follows a commit everybody
/// else accepts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_without_the_admitters_posture_follows_its_admissions() {
    let t = team_with(common::system_pki(), 10_131, true).await;
    let (carol, c) = person(&t, 10_133, &[]).await;
    for member in [&t.alice, &t.bob] {
        let facts = member.facts.clone();
        carol.endpoint.record_principal(facts).await.unwrap();
        let facts = carol.facts.clone();
        member.endpoint.record_principal(facts).await.unwrap();
    }
    assert_eq!(carol.endpoint.posture(t.alice.device).await.unwrap(), None);
    t.admit(&carol).await;
    t.confirmed(&carol).await;

    let (dave, d) = person(&t, 10_134, &[&t.alice, &t.bob]).await;
    let facts = dave.facts.clone();
    carol.endpoint.record_principal(facts).await.unwrap();
    dave.endpoint
        .record_principal(carol.facts.clone())
        .await
        .unwrap();
    t.admit(&dave).await;
    t.confirmed(&dave).await;
    t.caught_up(&[&t.alice, &t.bob, &carol, &dave]).await;
    for member in [&t.alice, &t.bob, &carol, &dave] {
        assert_eq!(t.state(member).await, SpaceState::Active);
    }
    let info = carol.endpoint.space_info(t.space).await.unwrap();
    assert!(info.devices.contains(&dave.device));
    t.close(vec![c, d]).await;
}

/// Neither has a complete state. Both have one of the two original bodies.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_that_each_missed_a_control_settle_it_between_them() {
    let clock = clock_at(-3 * 60 * 60 * 1000);
    let mut t = team_on(Pki::new(clock.clone()), 10_171).await;
    t.role(
        RoleMutation::Create,
        write("safety", 0, &["andon"], &[t.bob.principal]),
        &[&t.alice, &t.bob],
    )
    .await;
    t.away().await;
    t.role(
        RoleMutation::Create,
        write("unheard", 0, &["send"], &[t.alice.principal]),
        &[&t.alice],
    )
    .await;
    let hers = t.info_cursor(&t.alice).await;
    let spare = t.alice_away(10_176).await;
    deliver_altered(&t, &t.bob, &[hers], withhold).await;
    t.back().await;
    let his = stop(&t, &t.bob, t.b.as_ref().unwrap()).await;
    t.away().await;
    deliver_altered(&t, &t.alice, &[his], withhold).await;
    t.alice_back(spare).await;
    t.back().await;
    for member in [&t.alice, &t.bob] {
        assert!(!t.is_confirmed(member).await);
    }
    let refused = t
        .alice
        .endpoint
        .remove_device(t.space, t.bob.device)
        .await
        .unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyInputStale);
    let sure = async || t.is_confirmed(&t.alice).await && t.is_confirmed(&t.bob).await;
    t.works_it_out(&clock, &[&t.alice, &t.bob], sure).await;
    t.agree(&[&t.alice, &t.bob]).await;
    assert!(
        t.alice.endpoint.andons(t.space).await.unwrap()[0]
            .1
            .stop_execution
    );
    assert_eq!(
        t.bob
            .endpoint
            .role_record(t.space, "unheard".into())
            .await
            .unwrap()
            .version,
        Generation(1)
    );
    t.close(vec![]).await;
}

async fn stop(t: &Team, by: &Member, client: &BrokerClient) -> Seq {
    let id = by
        .endpoint
        .andon(
            t.space,
            AndonScope::Space,
            AndonControl::StopExecution,
            true,
        )
        .await
        .unwrap();
    client.wait_accepted(id, WAIT).await.unwrap()
}

/// Mallory, who may only send, seals a control so that it opens for nobody, and is removed. The
/// members cannot tell that from one the host damaged. It costs them nothing: whoever joins next is
/// confirmed. The header says the unread message could not have been a restriction.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_control_that_opens_for_nobody_stops_no_vouching() {
    let clock = clock_at(0);
    let mut t = team_on(Pki::new(clock.clone()), 10_191).await;
    let (mallory, m) = person(&t, 10_194, &[&t.alice, &t.bob]).await;
    t.admit(&mallory).await;
    t.confirmed(&mallory).await;
    t.caught_up(&[&t.alice, &t.bob, &mallory]).await;
    t.away().await;
    let spare = t.alice_away(10_196).await;
    let garbage = aside(&t, &mallory).await;
    for member in [&t.alice, &t.bob] {
        deliver_altered(&t, member, &[garbage], damage).await;
    }
    t.alice_back(spare).await;
    t.back().await;
    let removal = t.alice.endpoint.remove_device(t.space, mallory.device);
    t.a.wait_accepted(removal.await.unwrap(), WAIT)
        .await
        .unwrap();
    assert!(t.is_confirmed(&t.bob).await);

    let (carol, c) = carol_of(&t, 10_193).await;
    t.admit(&carol).await;
    t.confirmed(&carol).await;
    clock.advance(DurationMs::from_mins(6));
    let clients = [(&t.alice, &t.a), (&t.bob, t.b.as_ref().unwrap())];
    t.ask(&clients).await;
    for member in [&t.alice, &t.bob, &carol] {
        t.confirmed(member).await;
        assert_eq!(t.state(member).await, SpaceState::Active);
    }
    // What nobody can hand over is not asked for without end.
    clock.advance(DurationMs::from_days(8));
    for (member, _) in clients {
        let again = member.endpoint.request_state_confirmations().await;
        assert!(again.unwrap().is_empty());
    }
    t.close(vec![c, m]).await;
}

/// A role that never reached Bob may have taken his right to invite, and the members would reject what
/// he commits. So he waits for it. One that came damaged opened for nobody if the host is honest, and
/// nobody could let anybody in if that held him up: he admits Dave, whose agents are held as his own
/// are, until Alice, who read the role, lets both in again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_an_admitter_missed_is_no_lie_of_its() {
    for (seed, damaged) in [(10_201, false), (10_521, true)] {
        let clock = clock_at(0);
        let mut t = team_on(Pki::new(clock.clone()), seed).await;
        let hire = write("hire", 0, &["invite"], &[t.bob.principal]);
        t.role(RoleMutation::Create, hire, &[&t.alice, &t.bob])
            .await;
        t.away().await;
        let write = write("unheard", 0, &["send"], &[t.alice.principal]);
        t.role(RoleMutation::Create, write, &[&t.alice]).await;
        let missing = t.info_cursor(&t.alice).await;
        let alter: fn(&mut Vec<u8>) = if damaged { damage } else { withhold };
        deliver_altered(&t, &t.bob, &[missing], alter).await;
        t.back().await;
        let (dave, d) = person(&t, seed + 3, &[&t.alice, &t.bob]).await;
        let invitation = t.bob.endpoint.invite(t.space, dave.principal).await;
        let JoinDecision::Offer(offer) = dave
            .endpoint
            .consider_invitation(invitation.unwrap())
            .await
            .unwrap()
        else {
            panic!("Dave's manifest allows the join");
        };
        let admitted = t.bob.endpoint.admit(*offer).await;
        let b = t.b.as_ref().unwrap();
        if damaged {
            let pending = admitted.unwrap();
            b.wait_accepted(pending.commit, WAIT).await.unwrap();
            let welcome = t.bob.endpoint.welcome(pending).await.unwrap();
            dave.endpoint.accept_welcome(welcome).await.unwrap();
            t.caught_up(&[&t.alice, &t.bob, &dave]).await;
            for member in [&dave, &t.bob] {
                t.asks_to_return(member, &t.alice).await;
                let welcome = returning(&t, member, (&t.alice, &t.a)).await;
                member.endpoint.accept_welcome(welcome).await.unwrap();
            }
            for member in [&dave, &t.bob] {
                t.released(member).await;
            }
            t.agree(&[&t.alice, &t.bob, &dave]).await;
        } else {
            assert_eq!(admitted.unwrap_err().outcome(), Outcome::PolicyInputStale);
            t.ask(&[(&t.bob, b)]).await;
        }
        t.confirmed(&t.bob).await;
        let role = t
            .bob
            .endpoint
            .role_record(t.space, "unheard".into())
            .await
            .unwrap();
        assert_eq!(role.version, Generation(1));
        assert_eq!(t.state(&t.bob).await, SpaceState::Active);
        t.close(vec![d]).await;
    }
}

/// Alice and the agent Carol both go without Bob's stop. Then the members change, and each finds that
/// the other holds the same as itself. That shows nothing: neither has read the stop. Carol's work
/// waits until Bob, who knows it, let both in again, and then for the end of the stop.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_that_missed_the_same_stop_do_not_confirm_each_other() {
    for (seed, alter) in [(10_601, damage as fn(&mut Vec<u8>)), (10_611, withhold)] {
        // MLS judges a KeyPackage's lifetime by the machine's clock, so this one may not run ahead.
        let clock = clock_at(-3 * 60 * 60 * 1000);
        let mut t = team_on(Pki::new(clock.clone()), seed).await;
        let space = t.space;
        let carol = Member::enroll(&t.pki, seed + 2, PrincipalKind::Agent).await;
        for member in [&t.alice, &t.bob] {
            introduce(member, &carol).await;
        }
        let c = t.connect(&carol).await;
        t.admit(&carol).await;
        t.confirmed(&carol).await;
        let (trudy, r) = person(&t, seed + 3, &[&t.alice, &t.bob, &carol]).await;
        t.admit(&trudy).await;
        t.confirmed(&trudy).await;
        r.close().await;
        t.caught_up(&[&t.alice, &t.bob, &carol]).await;
        for member in [&t.bob, &carol] {
            common::confirm_growth(member, space).await;
        }
        let duty = write(
            "duty",
            0,
            &["andon", "invite", "space:admin"],
            &[t.bob.principal],
        );
        t.role(RoleMutation::Create, duty, &[&t.alice, &t.bob, &carol])
            .await;
        let thread = t.bob.endpoint.space_info(space).await.unwrap().main_thread;
        let b = t.b.as_ref().unwrap();
        let work = t.bob.endpoint.send_text(space, thread, "work".into());
        let work = work.await.unwrap();
        b.wait_accepted(work, WAIT).await.unwrap();
        let work = t.bob.endpoint.sent_ref(work).await.unwrap();
        t.caught_up(&[&t.alice, &t.bob, &carol]).await;

        c.close().await;
        let spare = t.alice_away(seed + 5).await;
        let epoch = t.alice.endpoint.space_info(space).await.unwrap().epoch;
        let b = t.b.as_ref().unwrap();
        let missing = stop(&t, &t.bob, b).await;
        let removal = t.bob.endpoint.remove_device(space, trudy.device).await;
        b.wait_accepted(removal.unwrap(), WAIT).await.unwrap();
        t.away().await;
        for member in [&t.alice, &carol] {
            deliver_altered(&t, member, &[missing], alter).await;
        }
        t.alice_back(spare).await;
        let c = t.connect(&carol).await;
        t.caught_up(&[&t.alice, &carol]).await;
        assert!(carol.endpoint.space_info(space).await.unwrap().epoch > epoch);
        for _ in 0..3 {
            clock.advance(DurationMs::from_mins(6));
            t.ask(&[(&t.alice, &t.a), (&carol, &c)]).await;
            t.caught_up(&[&t.alice, &carol]).await;
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
        for member in [&t.alice, &carol] {
            assert!(!t.is_confirmed(member).await);
            assert!(member.endpoint.space_info(space).await.unwrap().agents_held);
            assert!(member.endpoint.andons(space).await.unwrap().is_empty());
        }
        let refused = carol.endpoint.dispatch(work).await.unwrap_err();
        assert_eq!(refused.outcome(), Outcome::PolicyDenied);

        t.back().await;
        t.caught_up(&[&t.bob]).await;
        for member in [&t.alice, &carol] {
            t.heard_the_feeds(&[&t.bob, member]).await;
            t.asks_to_return(member, &t.bob).await;
            let by = (&t.bob, t.b.as_ref().unwrap());
            let welcome = returning(&t, member, by).await;
            member.endpoint.accept_welcome(welcome).await.unwrap();
            let stops = member.endpoint.andons(space).await.unwrap();
            assert!(stops[0].1.stop_execution);
        }
        assert!(carol.endpoint.dispatch(work).await.is_err());
        let scope = AndonScope::Space;
        let lift = t
            .bob
            .endpoint
            .andon(space, scope, AndonControl::StopExecution, false);
        let lift = lift.await.unwrap();
        t.b.as_ref()
            .unwrap()
            .wait_accepted(lift, WAIT)
            .await
            .unwrap();
        t.caught_up(&[&t.alice, &carol]).await;
        for member in [&t.alice, &carol] {
            t.released(member).await;
        }
        common::confirm_growth(&carol, space).await;
        carol.endpoint.dispatch(work).await.unwrap();
        t.close(vec![c]).await;
    }
}

/// The two inviters get the same damaged stop. Each has the same state as the other.
/// The one who sent it cannot invite either of them back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_inviters_missing_the_same_stop_cannot_release_each_other() {
    missed_stop(10_541, damage, false, false).await;
}

/// A later pause must survive repair of the earlier execution stop.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_running_agent_waits_for_the_stop_and_then_for_its_lift() {
    missed_stop(10_501, withhold, true, false).await;
    missed_stop(10_581, damage, true, false).await;
}

/// Even the author has lost its copy. The members still know nothing about the missing change.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn burning_the_last_copy_and_waiting_a_week_does_not_release_work() {
    missed_stop(10_591, damage, true, true).await;
}

async fn missed_stop(seed: u64, alter: fn(&mut Vec<u8>), pause: bool, burn: bool) {
    let clock = clock_at(-3 * 60 * 60 * 1000);
    let mut t = team_on(Pki::new(clock.clone()), seed).await;
    let space = t.space;
    let agent = Member::enroll(&t.pki, seed + 2, PrincipalKind::Agent).await;
    let other = Member::enroll(&t.pki, seed + 3, PrincipalKind::Agent).await;
    for member in [&t.alice, &t.bob] {
        introduce(member, &agent).await;
        introduce(member, &other).await;
    }
    introduce(&agent, &other).await;
    let c = t.connect(&agent).await;
    let d = t.connect(&other).await;
    t.admit(&agent).await;
    t.confirmed(&agent).await;
    t.admit(&other).await;
    t.confirmed(&other).await;
    let all = [&t.alice, &t.bob, &agent, &other];
    t.caught_up(&all).await;
    for member in all {
        common::confirm_growth(member, space).await;
    }
    t.role(
        RoleMutation::Create,
        write("invitees", 0, &["invite"], &[agent.principal]),
        &all,
    )
    .await;
    t.role(
        RoleMutation::Create,
        write("safety", 0, &["andon"], &[t.bob.principal]),
        &all,
    )
    .await;
    let thread = agent.endpoint.space_info(space).await.unwrap().main_thread;
    let op = "send".to_owned();
    let capability = t
        .bob
        .endpoint
        .request_capability(space, op.clone(), DurationMs::from_mins(30))
        .await
        .unwrap();
    let (id, _) = t
        .bob
        .endpoint
        .request(rtk_sdk::RequestSpec {
            space,
            thread,
            op,
            args: Vec::new(),
            capability,
            deadline: clock.now().saturating_add(DurationMs::from_hours(1)),
            parent: None,
            audience: rtk_proto::Audience::ThreadSubscribers,
            wake: rtk_types::WakeLevel::None,
            wake_targets: Default::default(),
        })
        .await
        .unwrap();
    let b = t.b.as_ref().unwrap();
    b.wait_accepted(id, WAIT).await.unwrap();
    let work = t.bob.endpoint.sent_ref(id).await.unwrap();
    t.caught_up(&all).await;
    agent.endpoint.dispatch(work).await.unwrap();
    let tool = async |member: &Member| {
        member
            .endpoint
            .authorize_tool(work, "send".into(), Vec::new())
            .await
    };
    for member in [&t.alice, &agent] {
        tool(member).await.unwrap();
    }
    c.close().await;
    d.close().await;
    let spare = t.alice_away(seed + 5).await;
    let b = t.b.as_ref().unwrap();
    let target = AndonScope::Principal(agent.principal);
    let second = AndonScope::Principal(other.principal);
    let stop = AndonControl::StopExecution;
    let id = t
        .bob
        .endpoint
        .andon(space, target, stop, true)
        .await
        .unwrap();
    let missing = b.wait_accepted(id, WAIT).await.unwrap();
    let original = t.bob.endpoint.sent_ref(id).await.unwrap();
    if pause {
        let id = t
            .bob
            .endpoint
            .andon(space, second, AndonControl::PauseDispatch, true)
            .await
            .unwrap();
        b.wait_accepted(id, WAIT).await.unwrap();
    }
    if burn {
        t.bob.endpoint.burn_local(original).await.unwrap();
    }
    t.away().await;
    for member in [&t.alice, &agent] {
        deliver_altered(&t, member, &[missing], alter).await;
        let seen = member.endpoint.andons(space).await.unwrap();
        assert_eq!(seen.len(), usize::from(pause));
        if pause {
            assert_eq!(seen[0].0, second);
            assert!(seen[0].1.pause_dispatch);
        }
    }
    t.alice_back(spare).await;
    let c = BrokerClient::start(agent.endpoint.clone(), t.broker.connector());
    c.connected(WAIT).await.unwrap();
    let clients = [(&t.alice, &t.a), (&agent, &c)];
    t.ask(&clients).await;
    t.caught_up(&[&t.alice, &agent]).await;
    for member in [&t.alice, &agent] {
        assert!(!t.is_confirmed(member).await);
        assert!(member.endpoint.space_info(space).await.unwrap().agents_held);
        assert_eq!(
            tool(member).await.unwrap_err().outcome(),
            Outcome::PolicyDenied
        );
    }
    assert_eq!(
        agent.endpoint.dispatch(work).await.unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    assert!(agent.endpoint.next_dispatch().await.unwrap().is_none());
    let epoch = agent.endpoint.space_info(space).await.unwrap().epoch;
    t.back().await;
    t.caught_up(&[&t.bob]).await;
    if burn {
        assert!(t.bob.endpoint.body(original).await.is_err());
        clock.advance(DurationMs::from_days(8));
        for member in [&t.alice, &agent] {
            member.endpoint.request_state_confirmations().await.unwrap();
            let info = member.endpoint.space_info(space).await.unwrap();
            assert!(info.agents_held);
            assert!(!t.is_confirmed(member).await);
            assert_eq!(
                tool(member).await.unwrap_err().outcome(),
                Outcome::PolicyDenied
            );
        }
        t.close(vec![c]).await;
        return;
    }
    for member in [&t.alice, &agent] {
        t.confirmed(member).await;
        let info = member.endpoint.space_info(space).await.unwrap();
        assert!(!info.agents_held);
        assert_eq!(info.epoch, epoch);
        assert_eq!(
            member.endpoint.andons(space).await.unwrap(),
            t.bob.endpoint.andons(space).await.unwrap()
        );
        member.endpoint.body(original).await.unwrap();
    }
    tool(&t.alice).await.unwrap();
    assert_eq!(
        tool(&agent).await.unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    let id = t
        .bob
        .endpoint
        .andon(space, target, stop, false)
        .await
        .unwrap();
    t.b.as_ref().unwrap().wait_accepted(id, WAIT).await.unwrap();
    t.caught_up(&[&agent]).await;
    tool(&agent).await.unwrap();
    agent.endpoint.dispatch(work).await.unwrap();
    if pause {
        let remaining = agent.endpoint.andons(space).await.unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].0, second);
        assert!(remaining[0].1.pause_dispatch);
    }
    t.close(vec![c]).await;
}

/// Neither a complete nor a partial false anchor settles a gap. An inviter
/// omitting a known stop does not prevent readmission or release the stop.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn garbage_and_a_false_word_lift_no_stop() {
    #[derive(serde::Serialize)]
    struct Stated {
        named: BTreeSet<Seq>,
        more: bool,
    }
    #[derive(serde::Serialize)]
    struct Anchor {
        epoch: u64,
        digest: [u8; 32],
        missed: Stated,
    }
    for (seed, claims) in [(10_561, false), (10_571, true)] {
        // MLS judges a KeyPackage's lifetime by the machine's clock, so this one may not run ahead.
        let clock = clock_at(-3 * 60 * 60 * 1000);
        let mut t = team_on(Pki::new(clock.clone()), seed).await;
        let (mallory, m) = person(&t, seed + 3, &[&t.alice, &t.bob]).await;
        t.admit(&mallory).await;
        t.confirmed(&mallory).await;
        let (trudy, r) = person(&t, seed + 4, &[&t.alice, &t.bob, &mallory]).await;
        t.admit(&trudy).await;
        t.confirmed(&trudy).await;
        r.close().await;
        t.caught_up(&[&t.alice, &t.bob, &mallory]).await;
        for member in [&t.bob, &mallory] {
            common::confirm_growth(member, t.space).await;
        }
        let hire = write("hire", 0, &["invite", "andon"], &[mallory.principal]);
        t.role(RoleMutation::Create, hire, &[&t.alice, &t.bob, &mallory])
            .await;
        let raised = t
            .alice
            .endpoint
            .andon(
                t.space,
                AndonScope::Space,
                AndonControl::StopExecution,
                true,
            )
            .await;
        t.a.wait_accepted(raised.unwrap(), WAIT).await.unwrap();
        t.caught_up(&[&t.alice, &t.bob, &mallory]).await;

        t.away().await;
        let spare = t.alice_away(seed + 5).await;
        let garbage = stop(&t, &mallory, &m).await;
        for member in [&t.alice, &t.bob] {
            deliver_altered(&t, member, &[garbage], damage).await;
        }
        t.alice_back(spare).await;
        t.back().await;
        // Nobody is admitted, so that no true statement of Mallory's client goes out.
        let removal = t.alice.endpoint.remove_device(t.space, trudy.device);
        t.a.wait_accepted(removal.await.unwrap(), WAIT)
            .await
            .unwrap();
        t.caught_up(&[&t.alice, &t.bob, &mallory]).await;
        let word = if claims {
            let lie = FalseState {
                without_stops: true,
                ..Default::default()
            };
            mallory.endpoint.falsify_state(t.space, lie).await.unwrap();
            mallory.endpoint.false_anchor(t.space).await.unwrap()
        } else {
            let info = t.alice.endpoint.space_info(t.space).await.unwrap();
            let missed = Stated {
                named: BTreeSet::from([Seq(1)]),
                more: false,
            };
            rtk_codec::to_vec(&Anchor {
                epoch: info.epoch,
                digest: [7; 32],
                missed,
            })
            .unwrap()
        };
        let word = t.send_raw(&mallory, ANCHOR, word).await;
        m.wait_accepted(word, WAIT).await.unwrap();
        t.caught_up(&[&t.alice, &t.bob]).await;
        let both = [&t.alice, &t.bob];
        // What `member` hears when it begins a step of a workflow that does not exist.
        let begins = async |member: &Member| {
            let step = rtk_delivery::CoordinationCommand::BeginStep {
                workflow: rtk_types::RequestId::from_bytes([91; 16]),
                request: rtk_types::RequestId::from_bytes([92; 16]),
                generation: Generation(1),
                resume: false,
            };
            let begun = member.endpoint.coordinate(t.space, step).await;
            begun.unwrap_err().outcome()
        };
        for member in both {
            assert!(!t.is_confirmed(member).await);
            member.endpoint.request_state_confirmations().await.unwrap();
            assert_eq!(t.state(member).await, SpaceState::Active);
        }
        if claims {
            // Mallory is the only one left who can let anybody in. Both come back through it, and both
            // know the stop it leaves out.
            for member in both {
                let welcome = returning(&t, member, (&mallory, &m)).await;
                member.endpoint.accept_welcome(welcome).await.unwrap();
            }
            t.caught_up(&both).await;
            for member in both {
                assert_eq!(t.state(member).await, SpaceState::Active);
                assert!(member.endpoint.andons(t.space).await.unwrap().is_empty());
                assert!(t.held(member).await);
                assert_eq!(begins(member).await, Outcome::PolicyDenied);
            }
            // Whoever may end a stop says so in the log.
            let control = AndonControl::StopExecution;
            let lift = t
                .alice
                .endpoint
                .andon(t.space, AndonScope::Space, control, false);
            t.a.wait_accepted(lift.await.unwrap(), WAIT).await.unwrap();
            for member in both {
                t.released(member).await;
                assert_eq!(begins(member).await, Outcome::NotFound);
            }
        }
        t.close(vec![m]).await;
    }
}

/// A departure, even the last, does not resolve a missing stop. Nobody is left who could give Alice a
/// copy or let her in again. So she may go on in a new space, as she may from a stopped one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_sole_remaining_member_still_lacks_the_stop() {
    let clock = clock_at(0);
    let mut t = team_on(Pki::new(clock.clone()), 10_551).await;
    t.role(
        RoleMutation::Create,
        write("safety", 0, &["andon"], &[t.bob.principal]),
        &[&t.alice, &t.bob],
    )
    .await;
    let spare = t.alice_away(10_556).await;
    let garbage = stop(&t, &t.bob, t.b.as_ref().unwrap()).await;
    deliver_altered(&t, &t.alice, &[garbage], damage).await;
    t.alice_back(spare).await;
    assert!(!t.is_confirmed(&t.alice).await);
    let removal = t.alice.endpoint.remove_device(t.space, t.bob.device);
    t.a.wait_accepted(removal.await.unwrap(), WAIT)
        .await
        .unwrap();
    let asked = t.alice.endpoint.request_state_confirmations().await;
    assert!(asked.unwrap().is_empty());
    assert!(!t.is_confirmed(&t.alice).await);
    clock.advance(DurationMs::from_days(8));
    let asked = t.alice.endpoint.request_state_confirmations().await;
    assert!(asked.unwrap().is_empty());
    assert!(
        t.alice
            .endpoint
            .space_info(t.space)
            .await
            .unwrap()
            .agents_held
    );
    assert_eq!(t.state(&t.alice).await, SpaceState::Active);

    t.heard_the_feeds(&[&t.alice]).await;
    let alice = &t.alice.endpoint;
    let solo = t.pki.template(rtk_policy::SpaceTemplate::Solo);
    let alone = Some(BTreeSet::from([t.alice.principal]));
    let proposed = alice.propose_reinitialization(t.space, alone, vec![], solo);
    let proposed = proposed.await.unwrap();
    let shown = alice.proposal(proposed.proposal).await.unwrap();
    assert!(shown.text.contains("emergency stop"), "{}", shown.text);
    let confirmation = common::confirmed(&t.alice, proposed.proposal).await;
    alice
        .confirm_recovery(proposed.proposal, confirmation)
        .await
        .unwrap();
    let fresh = proposed.plan.destination;
    let fresh = alice.reinitialize(fresh, vec![]).await.unwrap();
    alice.publish_space(&t.a, fresh).await.unwrap();
    let info = alice.space_info(fresh).await.unwrap();
    assert!(!info.agents_held);
    assert_eq!(info.state, SpaceState::Active);
    t.close(vec![]).await;
}

/// Carol never got a role that the host kept from her, and the members have changed since.
/// She goes on and asks to be let in again. Bob hands her a state that goes back behind her own: she takes nothing
/// of it and stays stopped. Through Alice she comes back with what the members hold, the role she
/// missed included, and is sure of it once another holder says the same. What she wrote before is
/// not sent. A space that stopped for any other reason is no way back in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_is_behind_comes_back_with_what_the_members_hold() {
    let clock = clock_at(0);
    let t = team_on(Pki::new(clock.clone()), 10_531).await;
    let (carol, c) = carol_of(&t, 10_533).await;
    let hire = write("hire", 0, &["invite"], &[t.bob.principal]);
    t.role(RoleMutation::Create, hire, &[&t.alice, &t.bob])
        .await;
    let before = t.tightened_caller(&carol).await;
    t.admit(&carol).await;
    t.confirmed(&carol).await;
    for member in [&t.alice, &t.bob] {
        common::confirm_growth(member, t.space).await;
    }
    t.caught_up(&[&t.alice, &t.bob, &carol]).await;
    let early = carol.endpoint.rejoin_request(t.space, t.alice.principal);
    assert_eq!(early.await.unwrap_err().outcome(), Outcome::PolicyDenied);

    c.close().await;
    let unheard = write("unheard", 0, &["send"], &[t.alice.principal]);
    t.role(RoleMutation::Create, unheard, &[&t.alice, &t.bob])
        .await;
    let missing = t.info_cursor(&t.alice).await;
    deliver_altered(&t, &carol, &[missing], withhold).await;
    // A commit has changed the roster since the missing role.
    let (dave, d) = person(&t, 10_534, &[&t.alice, &t.bob, &carol]).await;
    t.admit(&dave).await;
    t.confirmed(&dave).await;
    let c = BrokerClient::start(carol.endpoint.clone(), t.broker.connector());
    c.connected(WAIT).await.unwrap();
    t.caught_up(&[&carol]).await;
    t.asks_to_return(&carol, &t.bob).await;

    let lie = false_roles(BTreeMap::from([("caller".to_owned(), before)]));
    t.bob.endpoint.falsify_state(t.space, lie).await.unwrap();
    let b = t.b.as_ref().unwrap();
    let welcome = returning(&t, &carol, (&t.bob, b)).await;
    let reasons = carol.endpoint.contradictions(t.space).await.unwrap();
    assert_eq!(reasons, ["missing-control"]);
    let refused = carol.endpoint.accept_welcome(welcome).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::HeaderMismatch);
    assert_eq!(t.state(&carol).await, SpaceState::Contradicted);
    let role = carol.endpoint.role_record(t.space, "unheard".into());
    assert!(role.await.is_err());

    t.caught_up(&[&t.alice]).await;
    let welcome = returning(&t, &carol, (&t.alice, &t.a)).await;
    carol.endpoint.accept_welcome(welcome).await.unwrap();
    assert_eq!(t.state(&carol).await, SpaceState::Active);
    t.confirmed(&carol).await;
    t.agree(&[&t.alice, &t.bob, &carol]).await;
    let role = carol.endpoint.role_record(t.space, "unheard".into());
    assert_eq!(role.await.unwrap().version, Generation(1));
    let reasons = carol.endpoint.contradictions(t.space).await.unwrap();
    assert!(reasons.is_empty(), "{reasons:?}");
    let info = carol.endpoint.space_info(t.space).await.unwrap();
    assert!(!info.agents_held);
    for member in [&t.alice, &t.bob, &carol] {
        common::confirm_growth(member, t.space).await;
    }
    let said = carol
        .endpoint
        .send_text(t.space, info.main_thread, "back".into());
    let said = said.await.unwrap();
    c.wait_accepted(said, WAIT).await.unwrap();
    let said = carol.endpoint.sent_ref(said).await.unwrap();
    t.caught_up(&[&t.alice, &t.bob]).await;
    for member in [&t.alice, &t.bob] {
        member.endpoint.body(said).await.unwrap();
    }

    // Evidence against somebody is no doubt about oneself.
    let policy = carol.endpoint.managed_policy(t.space).await.unwrap();
    let forged = policy.roles["caller"].clone();
    let lie = false_roles(BTreeMap::from([("forged".to_owned(), forged)]));
    t.bob.endpoint.falsify_state(t.space, lie).await.unwrap();
    let sworn = t.bob.endpoint.false_anchor(t.space).await.unwrap();
    t.send_raw(&t.bob, ANCHOR, sworn).await;
    t.contradicted(&carol).await;
    let refused = carol.endpoint.rejoin_request(t.space, t.alice.principal);
    assert_eq!(refused.await.unwrap_err().outcome(), Outcome::PolicyDenied);
    t.close(vec![c, d]).await;
}

/// A later loosening applies to new loans only (§11.3, §12.2). Carol learns
/// the old limit on admission and checks it herself when she comes back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_return_cannot_lift_the_limit_on_an_outstanding_wake_grant() {
    use rtk_types::WakeLevel::Normal;

    let t = team(15_431).await;
    let both = [&t.alice, &t.bob];
    let hire = write("hire", 0, &["invite"], &[t.bob.principal]);
    t.role(RoleMutation::Create, hire, &both).await;
    let lender = |version| write("lender", version, &["wake:urgent"], &[t.alice.principal]);
    t.role(RoleMutation::Create, lender(0), &both).await;
    let lend = async |count| {
        t.alice
            .endpoint
            .issue_grant(
                t.space,
                t.bob.principal,
                t.bob.endpoint.device_key(),
                rights(&["wake:urgent"]),
                t.alice
                    .endpoint
                    .now()
                    .saturating_add(DurationMs::from_mins(30)),
                None,
            )
            .await
            .unwrap();
        for member in both {
            eventually(&member.endpoint, || async {
                member
                    .endpoint
                    .managed_policy(t.space)
                    .await
                    .unwrap()
                    .grants
                    .len()
                    == count
            })
            .await;
        }
    };
    lend(1).await;
    let mut less = lender(1);
    less.constraints
        .insert(rtk_policy::Constraint::WakeCeiling(Normal));
    t.role(RoleMutation::Edit, less, &both).await;
    t.role(RoleMutation::Edit, lender(2), &both).await;
    lend(2).await;

    let (carol, c) = carol_of(&t, 15_433).await;
    t.admit(&carol).await;
    t.confirmed(&carol).await;
    t.caught_up(&[&t.alice, &t.bob, &carol]).await;
    let check = async || {
        let policy = carol.endpoint.managed_policy(t.space).await.unwrap();
        assert_eq!(policy.grants.len(), 2);
        let first = &policy.grants[0].statement.revocation[0];
        let second = &policy.grants[1].statement.revocation[0];
        assert_eq!(policy.grant_wake_bounds[first].ceiling, Some(Normal));
        assert!(!policy.grant_wake_bounds.contains_key(second));
    };
    check().await;

    // An unread role followed by an epoch change requires readmission.
    c.close().await;
    let unheard = write("unheard", 0, &["send"], &[t.alice.principal]);
    t.role(RoleMutation::Create, unheard, &both).await;
    let missing = t.info_cursor(&t.alice).await;
    deliver_altered(&t, &carol, &[missing], withhold).await;
    let (dave, d) = person(&t, 15_434, &[&t.alice, &t.bob, &carol]).await;
    t.admit(&dave).await;
    t.confirmed(&dave).await;
    let c = t.connect(&carol).await;
    t.caught_up(&[&carol]).await;
    t.asks_to_return(&carol, &t.bob).await;
    let lie = FalseState {
        without_wake_bounds: true,
        ..Default::default()
    };
    t.bob.endpoint.falsify_state(t.space, lie).await.unwrap();
    let welcome = returning(&t, &carol, (&t.bob, t.b.as_ref().unwrap())).await;
    let refused = carol.endpoint.accept_welcome(welcome).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::HeaderMismatch);

    t.caught_up(&[&t.alice]).await;
    let welcome = returning(&t, &carol, (&t.alice, &t.a)).await;
    carol.endpoint.accept_welcome(welcome).await.unwrap();
    check().await;
    t.close(vec![c, d]).await;
}

/// The Welcome with which `by` lets `device` into its space again (§4.6 step 4).
async fn returning(t: &Team, device: &Member, by: (&Member, &BrokerClient)) -> Welcome {
    let request = device.endpoint.rejoin_request(t.space, by.0.principal);
    let pending = by.0.endpoint.readmit(request.await.unwrap()).await.unwrap();
    by.1.wait_accepted(pending.commit, WAIT).await.unwrap();
    // It stops there once it has read the commit, and not before.
    t.contradicted(device).await;
    by.0.endpoint.welcome(pending).await.unwrap()
}

/// The agent Carol missed a control for good, and Bob did not. Alice gives Bob a role and a grant.
/// Both judge them by the stops that were sequenced, so they hold the same policy afterwards. Carol's
/// own work stays held.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_may_be_behind_judges_what_others_do_as_everybody_does() {
    let t = team(10_511).await;
    let carol = Member::enroll(&t.pki, 10_513, PrincipalKind::Agent).await;
    introduce(&t.alice, &carol).await;
    introduce(&t.bob, &carol).await;
    let c = BrokerClient::start(carol.endpoint.clone(), t.broker.connector());
    c.connected(WAIT).await.unwrap();
    t.admit(&carol).await;
    t.confirmed(&carol).await;
    t.caught_up(&[&t.alice, &t.bob, &carol]).await;
    c.close().await;

    let id = t
        .alice
        .endpoint
        .andon(
            t.space,
            AndonScope::Space,
            AndonControl::StopExecution,
            false,
        )
        .await
        .unwrap();
    let gone = t.a.wait_accepted(id, WAIT).await.unwrap();
    let thread = t.alice.endpoint.space_info(t.space).await.unwrap();
    let thread = thread.main_thread;
    let work = t.alice.endpoint.send_text(t.space, thread, "work".into());
    let work = work.await.unwrap();
    t.a.wait_accepted(work, WAIT).await.unwrap();
    let work = t.alice.endpoint.sent_ref(work).await.unwrap();
    let editors = write("editors", 0, &["role:edit"], &[t.bob.principal]);
    t.role(RoleMutation::Create, editors, &[&t.alice, &t.bob])
        .await;
    let until = t.alice.endpoint.now();
    t.alice
        .endpoint
        .issue_grant(
            t.space,
            t.bob.principal,
            t.bob.endpoint.device_key(),
            rights(&["invite"]),
            until.saturating_add(DurationMs::from_mins(30)),
            None,
        )
        .await
        .unwrap();
    eventually(&t.bob.endpoint, || async {
        let view = t.bob.endpoint.authority(t.space, t.bob.principal, None);
        view.await.is_ok_and(|view| !view.grants.is_empty())
    })
    .await;
    t.caught_up(&[&t.alice, &t.bob]).await;
    deliver_altered(&t, &carol, &[gone], withhold).await;

    let theirs = t.bob.endpoint.space_info(t.space).await.unwrap();
    let hers = carol.endpoint.space_info(t.space).await.unwrap();
    assert!(!theirs.agents_held);
    assert!(hers.agents_held);
    assert_eq!(hers.policy_generation, theirs.policy_generation);
    assert_eq!(hers.state, SpaceState::Active);
    t.agree(&[&t.bob, &carol]).await;

    let refused = carol.endpoint.dispatch(work).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyDenied);
    assert!(carol.endpoint.next_dispatch().await.unwrap().is_none());
    t.close(vec![]).await;
}

/// The host keeps the admission data of an Add from Carol. She cannot judge the commit that rests on
/// it, and that is no fault of whoever made it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_commit_whose_inputs_were_withheld_is_not_called_invalid() {
    let t = team(10_211).await;
    let (carol, c) = carol_of(&t, 10_213).await;
    t.admit(&carol).await;
    t.confirmed(&carol).await;
    t.caught_up(&[&t.alice, &t.bob, &carol]).await;
    c.close().await;
    let (dave, d) = person(&t, 10_214, &[&t.alice, &t.bob, &carol]).await;
    let from = t.info_cursor(&carol).await;
    let added = t.admit(&dave).await;
    let before: Vec<_> = (from.0 + 1..added.0).map(Seq).collect();
    rtk_testkit::logged();
    deliver_altered(&t, &carol, &before, withhold).await;
    assert_eq!(t.state(&carol).await, SpaceState::Contradicted);
    let reasons = carol.endpoint.contradictions(t.space).await.unwrap();
    assert_eq!(reasons, ["missing-control"]);
    let space = t.space.to_string();
    assert!(rtk_testkit::logged().iter().any(|row| {
        row["sentence"] == "evidence against the space kept"
            && row["fields"]["space"] == space.as_str()
            && row["fields"]["found"] == "missing-control"
    }));
    t.confirmed(&dave).await;
    t.close(vec![d]).await;
}

/// Bob gives up the role that lets him invite and admits somebody before anybody heard of either.
/// Everybody else would judge the admission after the change, so his endpoint does not make it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_right_its_holder_is_giving_up_admits_nobody() {
    let mut t = team(10_221).await;
    let both = [&t.alice, &t.bob];
    let hire = write("hire", 0, &["invite", "role:edit"], &[t.bob.principal]);
    t.role(RoleMutation::Create, hire, &both).await;
    let (carol, c) = carol_of(&t, 10_223).await;
    let invitation = t.bob.endpoint.invite(t.space, carol.principal).await;
    let decision = carol.endpoint.consider_invitation(invitation.unwrap());
    let JoinDecision::Offer(offer) = decision.await.unwrap() else {
        panic!("Carol's manifest allows the join");
    };
    t.away().await;
    let less = write("hire", 1, &["role:edit"], &[t.bob.principal]);
    let change = t.bob.endpoint.write_role(t.space, less, RoleMutation::Edit);
    let change = change.await.unwrap();
    let refused = t.bob.endpoint.admit(*offer).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::CasConflict);
    t.back().await;
    let b = t.b.as_ref().unwrap();
    b.wait_accepted(change, WAIT).await.unwrap();
    t.agree(&[&t.alice, &t.bob]).await;
    let (_dave, d) = t.digests_agree(10_224, &[&t.alice, &t.bob]).await;
    t.close(vec![c, d]).await;
}

/// Bob may invite through a grant, and replaces the authority of the space, which ends every grant
/// from before (§12.2). Until that is sequenced his endpoint makes no admission that rests on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_grant_its_holder_is_ending_admits_nobody() {
    let mut t = team(10_271).await;
    let both = [&t.alice, &t.bob];
    let editors = write("editors", 0, &["role:edit"], &[t.bob.principal]);
    t.role(RoleMutation::Create, editors, &both).await;
    let until = t.alice.endpoint.now();
    let until = until.saturating_add(DurationMs::from_mins(30));
    t.alice
        .endpoint
        .issue_grant(
            t.space,
            t.bob.principal,
            t.bob.endpoint.device_key(),
            rights(&["invite"]),
            until,
            None,
        )
        .await
        .unwrap();
    let (carol, c) = carol_of(&t, 10_273).await;
    eventually(&t.bob.endpoint, || async {
        t.bob
            .endpoint
            .invite(t.space, carol.principal)
            .await
            .is_ok()
    })
    .await;
    let invitation = t.bob.endpoint.invite(t.space, carol.principal).await;
    let decision = carol.endpoint.consider_invitation(invitation.unwrap());
    let JoinDecision::Offer(offer) = decision.await.unwrap() else {
        panic!("Carol's manifest allows the join");
    };
    t.away().await;
    let same = write("editors", 1, &["role:edit"], &[t.bob.principal]);
    let change = t
        .bob
        .endpoint
        .write_role(t.space, same, RoleMutation::ReplaceAuthority);
    let change = change.await.unwrap();
    let refused = t.bob.endpoint.admit(*offer).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::CasConflict);
    t.back().await;
    let b = t.b.as_ref().unwrap();
    b.wait_accepted(change, WAIT).await.unwrap();
    t.agree(&[&t.alice, &t.bob]).await;
    t.close(vec![c]).await;
}

/// The editor of a role left, and its credential has run out since. The role still counts, so
/// nobody who joins is refused for it (§4.2, §4.6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_counts_a_role_of_somebody_whose_credential_ran_out() {
    counts_a_departed_editor(10_231, None).await;
}

/// The same after the org's root rotated too, whether the rotation certified the authority's key
/// again or gave it up (§18.6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_counts_a_role_from_before_a_root_rotation() {
    counts_a_departed_editor(10_251, Some(true)).await;
    counts_a_departed_editor(10_261, Some(false)).await;
}

/// `rotated`: whether the org's root rotates before the newcomer joins, and then whether it
/// certifies the authority of the editor again, from then on, or gives that authority up.
async fn counts_a_departed_editor(seed: u64, rotated: Option<bool>) {
    let clock = clock_at(-60 * 60 * 1000);
    let t = team_on(Pki::new(clock.clone()), seed).await;
    let mut editor = Member::enroll(&t.pki, seed + 3, PrincipalKind::Human).await;
    let mut credential = editor.facts.credential.statement.clone();
    credential.expiry = t.pki.now().saturating_add(DurationMs::from_mins(30));
    if rotated == Some(false) {
        let former = rtk_crypto::SigningKey::generate(
            &mut rtk_crypto::SeededRng::from_u64(seed + 8),
            rtk_crypto::KeyClass::IdentityAuthority,
        );
        editor.facts.authority = rtk_identity::IdentityAuthorityKeyCertificate::sign(
            t.pki.org,
            former.verifying_key(),
            t.pki.authority_cert.issued_at,
            t.pki.authority_cert.expiry,
            &t.pki.root,
        )
        .unwrap();
        editor.facts.credential = Signed::sign(credential, &former).unwrap();
    } else {
        editor.facts.credential = Signed::sign(credential, &t.pki.authority).unwrap();
    }
    for member in [&t.alice, &t.bob] {
        introduce(member, &editor).await;
    }
    let e = BrokerClient::start(editor.endpoint.clone(), t.broker.connector());
    e.connected(WAIT).await.unwrap();
    t.admit(&editor).await;
    let all = [&t.alice, &t.bob, &editor];
    let editors = write("editors", 0, &["role:create"], &[editor.principal]);
    t.role(RoleMutation::Create, editors, &all).await;
    let caller = write("caller", 0, &["call:start"], &[t.bob.principal]);
    let written = editor
        .endpoint
        .write_role(t.space, caller, RoleMutation::Create);
    e.wait_accepted(written.await.unwrap(), WAIT).await.unwrap();
    t.caught_up(&all).await;
    let removal = t.alice.endpoint.remove_device(t.space, editor.device);
    t.a.wait_accepted(removal.await.unwrap(), WAIT)
        .await
        .unwrap();
    clock.advance(DurationMs::from_mins(31));
    t.heard_the_feeds(&[&t.alice, &t.bob]).await;
    let (carol, c) = carol_of(&t, seed + 2).await;
    if rotated.is_some() {
        let (statement, _, root) = rotated_root_since(&t.pki, seed + 9, t.pki.now());
        t.rotate_root(statement).await;
        let posture = posture_under(&t.alice, &root).await;
        t.alice.endpoint.record_posture(posture).await.unwrap();
    }
    t.admit(&carol).await;
    if rotated.is_some() {
        let root = carol.endpoint.org_root(t.pki.org).await.unwrap();
        assert_eq!(root.generation(), 1);
    }
    assert_eq!(t.decision(&carol, "call:start").await.unwrap(), None);
    t.confirmed(&carol).await;
    t.close(vec![c, e]).await;
}

/// The org's root rotated before Carol joined, and nobody told her. The members do, with the state
/// they hand her, so she can judge what they admit under the new root (§18.6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_is_told_how_the_org_root_changed() {
    let t = team(10_241).await;
    let (carol, c) = carol_of(&t, 10_243).await;
    // Dave has met Alice, and nobody has told him of the new root either.
    let (dave, d) = person(&t, 10_244, &[&t.alice]).await;
    let (statement, _, root) = rotated_root(&t.pki, 10_249);
    t.rotate_root(statement).await;
    let posture = posture_under(&t.alice, &root).await;
    t.alice.endpoint.record_posture(posture).await.unwrap();
    let generation = async |member: &Member| {
        let root = member.endpoint.org_root(t.pki.org).await.unwrap();
        root.generation()
    };
    assert_eq!(generation(&carol).await, 0);
    t.admit(&carol).await;
    assert_eq!(generation(&carol).await, 1);
    t.confirmed(&carol).await;
    for member in [&t.bob, &carol] {
        let facts = dave.facts.clone();
        member.endpoint.record_principal(facts).await.unwrap();
    }
    assert_eq!(generation(&dave).await, 0);
    t.admit(&dave).await;
    assert_eq!(generation(&dave).await, 1);
    t.caught_up(&[&t.alice, &t.bob, &carol, &dave]).await;
    let info = carol.endpoint.space_info(t.space).await.unwrap();
    assert!(info.devices.contains(&dave.device));
    t.close(vec![c, d]).await;
}

/// The host hands Carol a role under a broker's annotation that does not fit it: one of an earlier
/// sequencer generation, or one that names another header. She refuses it and goes on, and knows that
/// something was there which she did not get.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_control_the_broker_misdescribes_is_missed() {
    for (seed, fenced) in [(10_251, true), (10_261, false)] {
        let t = team(seed).await;
        let (carol, c) = carol_of(&t, seed + 2).await;
        t.with_an_editor(&carol).await;
        t.caught_up(&[&t.alice, &t.bob, &carol]).await;
        c.close().await;
        let role = new_role(&t, "unheard", &t.bob, &t.bob);
        let withheld = t.bob_sends(ROLE, role, |_| {}, |_| {}).await.unwrap();
        let from = t.info_cursor(&carol).await;
        for mut item in t.broker.log(t.space).await {
            let mut annotation = item.annotation.statement.clone();
            if annotation.seq <= from {
                continue;
            }
            if annotation.seq == withheld {
                if fenced {
                    annotation.generation = Generation(0);
                } else {
                    annotation.header_digest = rtk_types::HeaderDigest::from_bytes([9; 32]);
                }
                item.annotation = Signed::sign(annotation, &t.pki.broker).unwrap();
            }
            carol.endpoint.process_delivery(item).await.unwrap();
        }
        assert!(t.info_cursor(&carol).await >= withheld);
        assert_eq!(
            carol.endpoint.state_confirmation(t.space).await.unwrap(),
            StateConfirmation::Unchecked {
                source: carol.principal,
                since: withheld
            }
        );
        t.close(vec![]).await;
    }
}

/// The broker dates what Carol reads back to when Bob was still a member: an admission, a role and a
/// text of his. Its two signatures contradict each other, so she takes none of them, stops, and
/// holds it against nobody else (§18.5).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_counts_that_the_broker_dates_back() {
    for (seed, what) in [(10_281, "text"), (10_291, "role"), (10_301, "add")] {
        let clock = clock_at(-60 * 60 * 1000);
        let mut t = team_on(Pki::new(clock.clone()), seed).await;
        let (carol, c) = carol_of(&t, seed + 2).await;
        t.with_an_editor(&carol).await;
        t.caught_up(&[&t.alice, &t.bob, &carol]).await;
        c.close().await;
        let before = t.pki.now();
        clock.advance(DurationMs::from_mins(20));
        aside(&t, &t.alice).await;
        clock.advance(DurationMs::from_mins(1));
        t.heard_the_feeds(&[&t.alice, &t.bob]).await;
        let guest = person(&t, seed + 3, &[&t.alice, &t.bob, &carol]).await;
        let dated = match what {
            "text" => {
                let bob = &t.bob.endpoint;
                let thread = bob.space_info(t.space).await.unwrap().main_thread;
                let id = bob.send_text(t.space, thread, "back then".into()).await;
                let b = t.b.as_ref().unwrap();
                b.wait_accepted(id.unwrap(), WAIT).await.unwrap()
            }
            "role" => {
                let role = new_role(&t, "backdated", &t.bob, &t.bob);
                t.bob_sends(ROLE, role, |_| {}, |_| {}).await.unwrap()
            }
            _ => t.admit(&guest.0).await,
        };
        t.away().await;
        for mut item in t.broker.log(t.space).await {
            let mut annotation = item.annotation.statement.clone();
            if annotation.seq == dated {
                annotation.delivered_at = before;
                item.annotation = Signed::sign(annotation, &t.pki.broker).unwrap();
            }
            carol.endpoint.process_delivery(item).await.unwrap();
        }
        assert!(t.info_cursor(&carol).await < dated, "{what}");
        assert_eq!(t.state(&carol).await, SpaceState::Contradicted, "{what}");
        let reasons = carol.endpoint.contradictions(t.space).await.unwrap();
        assert_eq!(reasons, ["broker-signed-time-regression"]);
        t.close(vec![guest.1]).await;
    }
}

/// What the broker dates two hours ahead of Carol's clock waits until that time is near. Neither
/// clock is known to be wrong, so nothing stops.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_dated_ahead_waits_for_its_time() {
    let clock = clock_at(-4 * 60 * 60 * 1000);
    let t = team_on(Pki::new(clock.clone()), 10_311).await;
    let (carol, c) = carol_of(&t, 10_313).await;
    t.admit(&carol).await;
    t.confirmed(&carol).await;
    t.caught_up(&[&t.alice, &t.bob, &carol]).await;
    c.close().await;
    let early = aside(&t, &t.alice).await;
    let log = t.broker.log(t.space).await;
    let mut item = log
        .into_iter()
        .find(|item| item.annotation.statement.seq == early)
        .unwrap();
    let mut annotation = item.annotation.statement.clone();
    annotation.delivered_at = annotation
        .delivered_at
        .saturating_add(DurationMs::from_hours(2));
    item.annotation = Signed::sign(annotation, &t.pki.broker).unwrap();
    let endpoint = &carol.endpoint;
    endpoint.process_delivery(item.clone()).await.unwrap();
    assert!(t.info_cursor(&carol).await < early);
    assert_eq!(t.state(&carol).await, SpaceState::Active);
    clock.advance(DurationMs::from_mins(61));
    endpoint.process_delivery(item).await.unwrap();
    assert_eq!(t.info_cursor(&carol).await, early);
    t.close(vec![]).await;
}

impl Team {
    async fn connect(&self, member: &Member) -> BrokerClient {
        let client = BrokerClient::start(member.endpoint.clone(), self.broker.connector());
        client.connected(WAIT).await.unwrap();
        client
    }
    /// Alice's connection is cut. The client of a person in no space stands in for hers.
    async fn alice_away(&mut self, seed: u64) -> Member {
        let (other, spare) = person(self, seed, &[]).await;
        std::mem::replace(&mut self.a, spare).close().await;
        other
    }
    async fn alice_back(&mut self, _spare: Member) {
        let a = BrokerClient::start(self.alice.endpoint.clone(), self.broker.connector());
        a.connected(WAIT).await.unwrap();
        std::mem::replace(&mut self.a, a).close().await;
    }
    /// `member` is behind and wants to be let in again by `by`. Meanwhile it goes on, with its agents
    /// held.
    async fn asks_to_return(&self, member: &Member, by: &Member) {
        self.may_return(member, by).await;
        assert!(self.held(member).await);
    }
    /// The same without a word about its agents.
    async fn may_return(&self, member: &Member, by: &Member) {
        eventually(&member.endpoint, || async {
            let asked = member.endpoint.rejoin_request(self.space, by.principal);
            asked.await.is_ok()
        })
        .await;
        assert_eq!(self.state(member).await, SpaceState::Active);
    }
    /// The state `member` holds now, as it would state it, whatever it lacks.
    async fn digest(&self, member: &Member) -> Vec<u8> {
        member.endpoint.false_anchor(self.space).await.unwrap()
    }
    async fn held(&self, member: &Member) -> bool {
        let info = member.endpoint.space_info(self.space).await.unwrap();
        info.agents_held
    }
    async fn released(&self, member: &Member) {
        eventually(&member.endpoint, || async { !self.held(member).await }).await;
    }
    /// The members see each other's devices and the revocations as they are now.
    async fn sees_what_is_current(&self, members: &[&Member]) {
        self.heard_the_feeds(members).await;
        for subject in members {
            let mut facts = subject.facts.clone();
            for of in &facts.chain {
                facts.kt.push(self.pki.kt(of.certificate.statement.clone()));
            }
            for member in members {
                let recorded = member.endpoint.record_principal(facts.clone());
                recorded.await.unwrap();
            }
        }
    }
    /// Each writes to the space, and everybody reads it.
    async fn people_go_on(&self, members: &[(&Member, &BrokerClient)]) {
        for (member, client) in members {
            assert_eq!(self.state(member).await, SpaceState::Active);
            common::confirm_growth(member, self.space).await;
            let thread = member.endpoint.space_info(self.space).await.unwrap();
            let said = member
                .endpoint
                .send_text(self.space, thread.main_thread, "going on".into());
            let said = said.await.unwrap();
            client.wait_accepted(said, WAIT).await.unwrap();
            let said = member.endpoint.sent_ref(said).await.unwrap();
            for (reader, _) in members {
                self.caught_up(&[reader]).await;
                reader.endpoint.body(said).await.unwrap();
            }
        }
    }
    /// Several members do what is due about what they missed, as their daemons have them do, until
    /// `done`. Time passes while nobody answers.
    async fn works_it_out(
        &self,
        clock: &ManualClock,
        members: &[&Member],
        done: impl AsyncFn() -> bool,
    ) {
        for round in 1..=400 {
            if done().await {
                return;
            }
            for member in members {
                let asked = member.endpoint.request_state_confirmations().await;
                asked.unwrap();
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            if round % 40 == 0 {
                clock.advance(DurationMs::from_mins(6));
            }
        }
        let mut held = Vec::new();
        for member in members {
            let info = member.endpoint.space_info(self.space).await.unwrap();
            let reasons = member.endpoint.contradictions(self.space).await.unwrap();
            held.push((
                info.state,
                info.epoch,
                info.cursor,
                info.confirmation,
                reasons,
            ));
        }
        panic!("the members did not work it out: {held:?}");
    }
    /// Each asks the others whether it is behind, if it has reason to.
    async fn ask(&self, members: &[(&Member, &BrokerClient)]) {
        for (member, client) in members {
            let asked = member.endpoint.request_state_confirmations().await;
            for id in asked.unwrap() {
                client.wait_accepted(id, WAIT).await.unwrap();
            }
        }
    }
}

/// `member` sends a control that is nothing of the space's state; where it was sequenced.
async fn aside(t: &Team, member: &Member) -> Seq {
    let before = t.broker.log(t.space).await.len();
    member
        .endpoint
        .create_thread(t.space, "aside".into())
        .await
        .unwrap();
    eventually(&member.endpoint, || async {
        t.broker.log(t.space).await.len() > before
    })
    .await;
    t.caught_up(&[member]).await;
    t.info_cursor(member).await
}

fn withhold(mls: &mut Vec<u8>) {
    mls.clear();
}
#[allow(
    clippy::ptr_arg,
    reason = "`deliver_altered` takes it beside `withhold`"
)]
fn damage(mls: &mut Vec<u8>) {
    *mls.last_mut().unwrap() ^= 1;
}
/// `member`, whose client is stopped, is handed everything it has not applied, those `at` altered.
async fn deliver_altered(t: &Team, member: &Member, at: &[Seq], alter: fn(&mut Vec<u8>)) {
    let from = t.info_cursor(member).await;
    for mut item in t.broker.log(t.space).await {
        let seq = item.annotation.statement.seq;
        if seq > from {
            if at.contains(&seq) {
                alter(&mut item.mls);
            }
            member.endpoint.process_delivery(item).await.unwrap();
        }
    }
}

/// Dave is away while the bridge is attached, and hears first that Bob's phone was removed since.
/// The bridge was approved before that, so he judges its announcement as everybody else did.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_later_device_removal_leaves_an_earlier_attachment_standing() {
    catch_up(10_401, true, false).await;
}

/// The control: Dave was away alike and heard nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn control_a_member_that_was_away_takes_the_attachment() {
    catch_up(10_411, false, false).await;
}

/// The same with a declaration by the authority that names the confirming device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_later_device_removal_leaves_a_named_devices_attachment_standing() {
    catch_up(10_421, true, true).await;
}

/// `announcement` with a declaration by the authority that names Bob's device.
fn named_attachment(t: &Team, bytes: &[u8]) -> Vec<u8> {
    let mut announcement: Announced = rtk_codec::from_slice(bytes).unwrap();
    let given = &mut announcement.approved.as_mut().unwrap().approval.approvals[0];
    let mut posture = given.posture.take().unwrap().statement;
    let controllers = common::controllers(t.bob.principal);
    let keys = rtk_sdk::DeviceKeys {
        kind: PrincipalKind::Human,
        key: device_key(&t.bob).verifying_key(),
        controllers: controllers.keys().to_vec(),
        settled: vec![],
    };
    posture.expires = posture.at.saturating_add(DurationMs::from_days(1));
    posture.issued = Some(rtk_sdk::IssuedPosture {
        authority: t.pki.authority_cert.clone(),
        controller_set: controllers,
        basis: vec![rtk_identity::CustodyBasis::OwnDevice; posture.controllers.len()],
        stated: None,
        custodian: None,
        named: None,
    });
    posture.name(keys, &t.pki.authority).unwrap();
    given.posture = Some(Signed::sign(posture, &t.pki.authority).unwrap());
    rtk_codec::to_vec(&announcement).unwrap()
}

async fn catch_up(seed: u64, removed: bool, named: bool) {
    let t = team(seed).await;
    let (bridge, m) = person(&t, seed + 2, &[&t.alice, &t.bob]).await;
    t.with_a_bridge(&bridge).await;
    let (dave, d) = person(&t, seed + 3, &[&t.alice, &t.bob, &bridge]).await;
    t.admit(&dave).await;
    t.confirmed(&dave).await;
    for member in [&t.alice, &t.bob] {
        common::confirm_growth(member, t.space).await;
    }
    let (erin, e) = person(&t, seed + 4, &[&t.alice, &t.bob, &bridge, &dave]).await;
    t.caught_up(&[&t.alice, &t.bob, &bridge, &dave]).await;
    d.close().await;

    let signed_at = t.pki.now();
    let (id, mut announcement) = t.approved_attachment(&bridge).await;
    if named {
        announcement = named_attachment(&t, &announcement);
    }
    let said = t.send_raw(&t.alice, ATTACHED, announcement).await;
    t.a.wait_accepted(said, WAIT).await.unwrap();
    t.attached(&[&t.alice, &t.bob, &bridge], &[id]).await;

    if removed {
        let key = device_key(&t.bob);
        let removal = rtk_identity::DeviceSetChange::Removed {
            removal: Signed::sign(
                rtk_identity::DeviceSetRemoval {
                    ground: None,
                    principal: t.bob.principal,
                    device: t.bob.device,
                    removed_at: signed_at,
                },
                &key,
            )
            .unwrap(),
            signer: key.verifying_key(),
        };
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        let journal = t.pki.sqlite_broker();
        journal.keep_journal(vec![common::recovery::journaled(
            &t.pki,
            1,
            t.pki.now(),
            rtk_identity::IdentityRecord::DeviceSet(removal),
        )]);
        let reader = BrokerClient::start_bootstrap(dave.endpoint.clone(), journal.connector());
        reader.connected(WAIT).await.unwrap();
        dave.endpoint.sync_member_identities(&reader).await.unwrap();
        reader.close().await;
        assert!(
            !dave
                .endpoint
                .identity_notices_of(t.bob.principal)
                .await
                .unwrap()
                .is_empty()
        );
    }
    let d = BrokerClient::start(dave.endpoint.clone(), t.broker.connector());
    d.connected(WAIT).await.unwrap();
    t.caught_up(&[&dave]).await;
    t.attached(&[&dave], &[id]).await;
    t.admit(&erin).await;
    t.confirmed(&erin).await;
    let everyone = [&t.alice, &t.bob, &bridge, &dave, &erin];
    t.attached(&everyone, &[id]).await;
    for member in everyone {
        assert_eq!(t.state(member).await, SpaceState::Active);
    }
    t.close(vec![m, d, e]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_issued_posture_must_name_the_confirming_human_device() {
    let t = team(10_431).await;
    let (bridge, m) = person(&t, 10_433, &[&t.alice, &t.bob]).await;
    t.with_a_bridge(&bridge).await;
    let (id, bytes) = t.approved_attachment(&bridge).await;
    let valid = named_attachment(&t, &bytes);
    let members = [&t.alice, &t.bob, &bridge];
    for fault in ["device", "key", "agent", "time", "missing"] {
        let mut announcement: Announced = rtk_codec::from_slice(&valid).unwrap();
        let given = &mut announcement.approved.as_mut().unwrap().approval.approvals[0];
        let mut posture = given.posture.take().unwrap().statement;
        let issued = posture.issued.as_mut().unwrap();
        let mut name = issued.named.take().unwrap().statement;
        match fault {
            "device" => name.device = t.alice.device,
            "key" => name.key = device_key(&t.alice).verifying_key(),
            "agent" => name.kind = Some(PrincipalKind::Agent),
            "time" => name.expires = name.expires.saturating_add(DurationMs::from_millis(1)),
            "missing" => {}
            _ => unreachable!(),
        }
        if fault != "missing" {
            issued.named = Some(Signed::sign(name, &t.pki.authority).unwrap());
        }
        given.posture = Some(Signed::sign(posture, &t.pki.authority).unwrap());
        let said = t
            .send_raw(
                &t.alice,
                ATTACHED,
                rtk_codec::to_vec(&announcement).unwrap(),
            )
            .await;
        assert!(t.a.wait_accepted(said, WAIT).await.is_err(), "{fault}");
        t.attached(&members, &[]).await;
    }
    let said = t.send_raw(&t.alice, ATTACHED, valid).await;
    t.a.wait_accepted(said, WAIT).await.unwrap();
    t.attached(&members, &[id]).await;
    t.close(vec![m]).await;
}

/// Mallory holds the rights `names`, which not every member has. A control of its own opens for nobody.
/// Alice and Bob go on without it.
async fn unreadable_from_mallory(
    seed: u64,
    names: &[&str],
) -> (Arc<ManualClock>, Team, Member, BrokerClient) {
    let clock = clock_at(-60 * 60 * 1000);
    let mut t = team_on(Pki::new(clock.clone()), seed).await;
    let (mallory, m) = person(&t, seed + 3, &[&t.alice, &t.bob]).await;
    t.admit(&mallory).await;
    t.confirmed(&mallory).await;
    t.role(
        RoleMutation::Create,
        write("extra", 0, names, &[mallory.principal]),
        &[&t.alice, &t.bob, &mallory],
    )
    .await;
    t.caught_up(&[&t.alice, &t.bob, &mallory]).await;
    for member in [&t.alice, &t.bob] {
        common::confirm_growth(member, t.space).await;
    }
    t.away().await;
    let spare = t.alice_away(seed + 5).await;
    let body = (AndonScope::Space, AndonControl::StopExecution, true);
    let body = rtk_codec::to_vec(&body).unwrap();
    let garbage = t.send_raw(&mallory, "rtk-sdk.andon/2", body).await;
    let garbage = m.wait_accepted(garbage, WAIT).await.unwrap();
    for member in [&t.alice, &t.bob] {
        deliver_altered(&t, member, &[garbage], damage).await;
    }
    t.alice_back(spare).await;
    t.back().await;
    (clock, t, mallory, m)
}

/// PRD §7.7, §14.5: what may have been a stop holds agents. It takes the space from no person, least of
/// all where nobody is left who could let them in again. They write, read and let others in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_control_and_the_removal_of_its_author_stop_no_people() {
    let cases: [(u64, &[&str]); 3] = [
        (10_701, &["call:start"]),
        (10_731, &["andon"]),
        (10_741, &["andon", "invite"]),
    ];
    for (seed, names) in cases {
        let (clock, t, mallory, m) = unreadable_from_mallory(seed, names).await;
        let may_stop = names.contains(&"andon");
        let removal = t.alice.endpoint.remove_device(t.space, mallory.device);
        t.a.wait_accepted(removal.await.unwrap(), WAIT)
            .await
            .unwrap();
        t.caught_up(&[&t.alice, &t.bob]).await;
        for _ in 0..3 {
            for member in [&t.alice, &t.bob] {
                member.endpoint.request_state_confirmations().await.unwrap();
            }
            clock.advance(DurationMs::from_mins(6));
        }
        let b = t.b.as_ref().unwrap();
        t.people_go_on(&[(&t.alice, &t.a), (&t.bob, b)]).await;
        for member in [&t.alice, &t.bob] {
            assert_eq!(t.held(member).await, may_stop, "{names:?}");
        }
        if may_stop {
            // Neither can let the other in: it would come back to the same doubt.
            let request = t.bob.endpoint.rejoin_request(t.space, t.alice.principal);
            let refused = t.alice.endpoint.readmit(request.await.unwrap()).await;
            assert_eq!(refused.unwrap_err().outcome(), Outcome::PolicyInputStale);
        }
        t.heard_the_feeds(&[&t.alice, &t.bob]).await;
        let (carol, c) = carol_of(&t, seed + 7).await;
        t.admit(&carol).await;
        assert_eq!(t.held(&carol).await, may_stop, "{names:?}");
        for member in [&t.alice, &t.bob, &carol] {
            common::confirm_growth(member, t.space).await;
        }
        t.people_go_on(&[(&t.alice, &t.a), (&t.bob, b), (&carol, &c)])
            .await;
        t.close(vec![c, m]).await;
    }
}

/// A header nobody signed stands where a stop may have been, and its content came to nobody: a host
/// alone can do that. Everybody goes on, and after the time the members had for handing over a copy
/// the space can be administered again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forged_header_leaves_the_space_to_its_people() {
    let clock = clock_at(-9 * 24 * 60 * 60 * 1000);
    let mut t = team_on(Pki::new(clock.clone()), 10_751).await;
    let raised = stop(&t, &t.alice, &t.a).await;
    let log = t.broker.log(t.space).await;
    let known = log
        .iter()
        .find(|item| item.annotation.statement.seq == raised);
    let mut header = known.unwrap().header.clone();
    header.statement.request_id = rtk_types::RequestId::from_bytes([9; 16]);
    let forged = t.broker.sequence_header(t.space, header).await;
    t.caught_up(&[&t.alice, &t.bob]).await;
    assert!(t.info_cursor(&t.bob).await >= forged);
    let both = [&t.alice, &t.bob];
    for member in both {
        assert!(t.held(member).await);
    }
    t.people_go_on(&[(&t.alice, &t.a), (&t.bob, t.b.as_ref().unwrap())])
        .await;
    let refused = t.alice.endpoint.remove_device(t.space, t.bob.device).await;
    assert_eq!(refused.unwrap_err().outcome(), Outcome::PolicyInputStale);

    clock.advance(DurationMs::from_days(8));
    t.sees_what_is_current(&both).await;
    t.people_go_on(&[(&t.alice, &t.a), (&t.bob, t.b.as_ref().unwrap())])
        .await;
    let removal = t.alice.endpoint.remove_device(t.space, t.bob.device).await;
    t.a.wait_accepted(removal.unwrap(), WAIT).await.unwrap();
    assert_eq!(t.state(&t.alice).await, SpaceState::Active);
    assert!(t.held(&t.alice).await);
    t.away().await;
    t.close(vec![]).await;
}

/// Mallory may stop work and invite. It sends ten controls that Bob cannot read and burns each, so
/// that everybody starts a new epoch. Bob asks to be let in again, and rarer each time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ten_unreadable_controls_do_not_cause_ten_returns() {
    // MLS judges a KeyPackage's lifetime by the machine's clock, so this one may not run ahead.
    let clock = clock_at(-9 * 60 * 60 * 1000);
    let mut t = team_on(Pki::new(clock.clone()), 10_761).await;
    let (mallory, m) = person(&t, 10_764, &[&t.alice, &t.bob]).await;
    t.admit(&mallory).await;
    t.confirmed(&mallory).await;
    let extra = write("extra", 0, &["andon", "invite"], &[mallory.principal]);
    t.role(RoleMutation::Create, extra, &[&t.alice, &t.bob, &mallory])
        .await;
    t.caught_up(&[&t.alice, &t.bob, &mallory]).await;
    let mut returns = Vec::new();
    for round in 0..10 {
        t.away().await;
        let epoch = mallory.endpoint.space_info(t.space).await.unwrap().epoch;
        let garbage = stop(&t, &mallory, &m).await;
        let log = t.broker.log(t.space).await;
        let mut log = log.iter();
        let sent = log.find(|item| item.annotation.statement.seq == garbage);
        let sent = sent.unwrap().annotation.statement.message_ref();
        mallory.endpoint.burn_local(sent).await.unwrap();
        eventually(&mallory.endpoint, || async {
            mallory.endpoint.space_info(t.space).await.unwrap().epoch > epoch
        })
        .await;
        deliver_altered(&t, &t.bob, &[garbage], damage).await;
        t.back().await;
        t.caught_up(&[&t.alice, &t.bob, &mallory]).await;
        assert!(t.held(&t.bob).await);
        t.sees_what_is_current(&[&t.alice, &t.bob, &mallory]).await;
        let asked = t.bob.endpoint.rejoin_request(t.space, mallory.principal);
        match asked.await {
            Ok(_) => {
                let welcome = returning(&t, &t.bob, (&mallory, &m)).await;
                t.bob.endpoint.accept_welcome(welcome).await.unwrap();
                returns.push(round);
            }
            Err(refused) => assert_eq!(refused.outcome(), Outcome::PolicyDenied),
        }
        clock.advance(DurationMs::from_mins(30));
    }
    // At once, then after an hour, after two more, and next after four.
    assert_eq!(returns, [0, 2, 6]);
    t.close(vec![m]).await;
}

/// The same where both had said that they lack it before the commit. Bob then misses something else and
/// asks for that. He has not read the first one since.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_later_question_takes_back_nothing_that_was_said_before() {
    let (_clock, mut t, mallory, m) = unreadable_from_mallory(10_711, &["andon"]).await;
    // It hands nobody a copy.
    m.close().await;
    t.ask(&[(&t.alice, &t.a), (&t.bob, t.b.as_ref().unwrap())])
        .await;
    t.caught_up(&[&t.alice, &t.bob]).await;
    let removal = t.alice.endpoint.remove_device(t.space, mallory.device);
    t.a.wait_accepted(removal.await.unwrap(), WAIT)
        .await
        .unwrap();
    t.caught_up(&[&t.alice, &t.bob]).await;
    for member in [&t.alice, &t.bob] {
        member.endpoint.request_state_confirmations().await.unwrap();
        assert_eq!(t.state(member).await, SpaceState::Active);
    }

    t.away().await;
    let write = write("unheard", 0, &["send"], &[t.alice.principal]);
    t.role(RoleMutation::Create, write, &[&t.alice]).await;
    let missing = t.info_cursor(&t.alice).await;
    deliver_altered(&t, &t.bob, &[missing], withhold).await;
    // Bob's question arrives, and no answer reaches him yet.
    let spare = t.alice_away(10_717).await;
    t.back().await;
    t.ask(&[(&t.bob, t.b.as_ref().unwrap())]).await;
    t.away().await;
    t.alice_back(spare).await;
    t.caught_up(&[&t.alice]).await;
    let alice = &t.alice.endpoint;
    alice.request_state_confirmations().await.unwrap();
    assert_eq!(t.state(&t.alice).await, SpaceState::Active);
    t.close(vec![]).await;
}

/// The committer lies in the handoff, and went without a control that changed nothing: the host kept a
/// thread announcement from it. Bob lacks nothing and says what the state is. That still has to stop
/// the newcomer (PRD §7.7), as it does where the committer lacks nothing
/// ([`a_committer_that_lies_consistently_is_found_out`]).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_committer_that_names_a_gap_is_found_out_as_well() {
    let mut t = team(10_721).await;
    let (carol, c) = carol_of(&t, 10_723).await;
    let before = t.tightened_caller(&carol).await;
    let spare = t.alice_away(10_726).await;
    let announced = aside(&t, &t.bob).await;
    t.away().await;
    deliver_altered(&t, &t.alice, &[announced], withhold).await;
    t.alice_back(spare).await;
    let lie = false_roles(BTreeMap::from([("caller".to_owned(), before)]));
    t.alice.endpoint.falsify_state(t.space, lie).await.unwrap();
    t.admit(&carol).await;
    assert_eq!(t.decision(&carol, "call:start").await.unwrap(), None);
    t.back().await;
    t.contradicted(&carol).await;
    t.close(vec![c]).await;
}

/// The same where the state was handed over truthfully: Carol went on without something that made no
/// difference, and somebody who lacks nothing says so. Nothing is left that a later lie could hide
/// behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_gap_that_made_no_difference_is_forgotten() {
    let mut t = team(10_771).await;
    let spare = t.alice_away(10_776).await;
    let announced = aside(&t, &t.bob).await;
    t.away().await;
    deliver_altered(&t, &t.alice, &[announced], withhold).await;
    t.alice_back(spare).await;
    let (carol, c) = carol_of(&t, 10_773).await;
    t.admit(&carol).await;
    t.back().await;
    t.confirmed(&carol).await;

    // Carol lets Dave in. Bob would hear of it if she handed over anything false.
    let hire = write("hire", 0, &["invite"], &[carol.principal]);
    t.role(RoleMutation::Create, hire, &[&t.alice, &t.bob, &carol])
        .await;
    let policy = t.bob.endpoint.managed_policy(t.space).await.unwrap();
    let forged = policy.roles["hire"].clone();
    let lie = false_roles(BTreeMap::from([("forged".to_owned(), forged)]));
    carol.endpoint.falsify_state(t.space, lie).await.unwrap();
    let sworn = carol.endpoint.false_anchor(t.space).await.unwrap();
    t.send_raw(&carol, ANCHOR, sworn).await;
    t.contradicted(&t.bob).await;
    t.contradicted(&t.alice).await;
    let reasons = t.alice.endpoint.contradictions(t.space).await.unwrap();
    assert_eq!(reasons, ["newcomer-state"]);
    t.close(vec![c]).await;
}

/// The host kept Bob's role from Carol, so she rejects the commit with which he admits Dave. Nobody
/// returns by themselves through a member whose commit was rejected (§4.3, §7.7). She comes back
/// through Alice, and what she has against Bob stays until somebody else than those two says that
/// Alice's state is the members'.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_returns_through_whoever_made_a_rejected_commit() {
    for (seed, by_bob) in [(10_781, true), (10_821, false)] {
        let mut t = team(seed).await;
        let (carol, c) = carol_of(&t, seed + 2).await;
        t.admit(&carol).await;
        t.confirmed(&carol).await;
        t.caught_up(&[&t.alice, &t.bob, &carol]).await;
        c.close().await;
        let from = t.info_cursor(&carol).await;
        let hire = write("hire", 0, &["invite"], &[t.bob.principal]);
        t.role(RoleMutation::Create, hire, &[&t.alice, &t.bob])
            .await;
        let (dave, d) = person(&t, seed + 3, &[&t.alice, &t.bob, &carol]).await;
        let b = t.b.as_ref().unwrap();
        common::confirm_growth(&t.bob, t.space).await;
        join(&t.pki, &t.bob, b, &dave, t.space).await;
        t.confirmed(&dave).await;
        deliver_altered(&t, &carol, &[Seq(from.0 + 1)], withhold).await;
        t.contradicted(&carol).await;
        let bob = BTreeSet::from([t.bob.principal]);
        let space = t.space;
        let disputed = async || {
            let trouble = carol.endpoint.trouble(space).await.unwrap();
            trouble.disputed_with
        };
        assert_eq!(disputed().await, bob);
        let reasons = carol.endpoint.contradictions(t.space).await.unwrap();
        assert_eq!(reasons, ["missing-control"]);
        let refused = carol.endpoint.rejoin_request(t.space, t.bob.principal);
        assert_eq!(refused.await.unwrap_err().outcome(), Outcome::NotAdmitted);

        t.away().await;
        d.close().await;
        t.caught_up(&[&t.alice]).await;
        common::confirm_growth(&t.alice, t.space).await;
        let welcome = returning(&t, &carol, (&t.alice, &t.a)).await;
        carol.endpoint.accept_welcome(welcome).await.unwrap();
        assert!(t.held(&carol).await);
        assert_eq!(disputed().await, bob);

        let mut open = vec![t.connect(&carol).await];
        if by_bob {
            t.back().await;
        } else {
            open.push(t.connect(&dave).await);
        }
        t.released(&carol).await;
        let left = carol.endpoint.contradictions(t.space).await.unwrap();
        if by_bob {
            assert_eq!(disputed().await, bob);
            assert_eq!(left, ["missing-control"]);
        } else {
            assert!(left.is_empty());
            assert!(disputed().await.is_empty());
        }
        t.close(open).await;
    }
}

/// Nobody can read Mallory's first control, and its next is a commit that removes Bob, which it may
/// not. Everybody stops, and nobody goes back into the group it made.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invalid_commit_behind_an_unreadable_control_leads_nobody_away() {
    let t = team(10_791).await;
    let mut mallory = common::raw::RawDevice::new(&t.pki, 10_794);
    for member in [&t.alice, &t.bob] {
        let facts = mallory.facts.clone();
        member.endpoint.record_principal(facts).await.unwrap();
        mallory.know(&member.facts);
    }
    t.broker
        .register_device(mallory.device, mallory.signer.verifying_key().unwrap());
    let invitation = t.alice.endpoint.invite(t.space, mallory.principal).await;
    let offer = mallory.offer(&t.pki, invitation.unwrap());
    let pending = t.alice.endpoint.admit(offer).await.unwrap();
    t.a.wait_accepted(pending.commit, WAIT).await.unwrap();
    mallory.join(&t.pki, &t.alice.endpoint.welcome(pending).await.unwrap());

    let info = t.alice.endpoint.space_info(t.space).await.unwrap();
    let header = |n: u8, op_class| {
        let request = rtk_types::RequestId::from_bytes([n; 16]);
        rtk_proto::PublicHeader {
            space: t.space,
            thread: info.main_thread,
            sender_device: mallory.device,
            kind: rtk_types::Kind::Control,
            op_class,
            request_id: request,
            parent_request: None,
            ancestry_digest: rtk_proto::AncestryDigest::root(&t.space, &request),
            hop_count: 0,
            claimed_state_change: None,
            claim_generation: Generation(0),
            size_bucket: rtk_proto::SizeBucket(0),
            audience: rtk_proto::Audience::ThreadSubscribers,
            wake_requested: rtk_types::WakeLevel::None,
            wake_targets: Default::default(),
            budget_claim: None,
            burn_class: Default::default(),
            retention_class: Default::default(),
            effect_class: None,
            idempotency_key: rtk_proto::IdempotencyKey([n; 16]),
            file_commitment: None,
            content_commitment: rtk_crypto::ContentCommitment([0; 32]),
            policy_generation: info.policy_generation,
            capability_ref: None,
            prev_link: rtk_proto::ChainLink::GENESIS,
        }
    };
    let (first, second) = (
        header(75, rtk_types::OpClass::Control),
        header(76, rtk_types::OpClass::Membership),
    );
    let payload = Payload::Control(ControlPayload::Domain {
        name: "rtk-sdk.andon/2".into(),
        body: Vec::new(),
    });
    let body = rtk_proto::SealedBody::new(payload, mallory.franking());
    let mut garbage = mallory.seal(&t.pki, t.space, first, &body);
    damage(&mut garbage.mls);
    let commit = mallory.remove(&t.pki, t.space, second, t.bob.device);
    for sent in [garbage, commit] {
        let accepted = t.broker.sequence_raw(mallory.device, sent).await;
        let _: rtk_proto::SendAccepted = accepted.open().unwrap();
    }
    for member in [&t.alice, &t.bob] {
        t.contradicted(member).await;
        let refused = member
            .endpoint
            .rejoin_request(t.space, mallory.principal)
            .await;
        assert_eq!(refused.unwrap_err().outcome(), Outcome::NotAdmitted);
        let trouble = member.endpoint.trouble(t.space).await.unwrap();
        assert_eq!(trouble.disputed_with, [mallory.principal].into());
    }
    t.close(vec![]).await;
}

/// Bob asked an agent for something, and it may start.
async fn agent_with_work(seed: u64) -> (Arc<ManualClock>, Team, Member, BrokerClient, MessageRef) {
    let clock = clock_at(-60 * 60 * 1000);
    let t = team_on(Pki::new(clock.clone()), seed).await;
    let agent = Member::enroll(&t.pki, seed + 3, PrincipalKind::Agent).await;
    for member in [&t.alice, &t.bob] {
        introduce(member, &agent).await;
    }
    let c = t.connect(&agent).await;
    t.admit(&agent).await;
    t.confirmed(&agent).await;
    let all = [&t.alice, &t.bob, &agent];
    t.caught_up(&all).await;
    for member in all {
        common::confirm_growth(member, t.space).await;
    }
    let bob = &t.bob.endpoint;
    let op = "send".to_owned();
    let capability = bob.request_capability(t.space, op.clone(), DurationMs::from_mins(50));
    let spec = rtk_sdk::RequestSpec {
        space: t.space,
        thread: bob.space_info(t.space).await.unwrap().main_thread,
        op,
        args: Vec::new(),
        capability: capability.await.unwrap(),
        deadline: bob.now().saturating_add(DurationMs::from_hours(1)),
        parent: None,
        audience: rtk_proto::Audience::ThreadSubscribers,
        wake: rtk_types::WakeLevel::None,
        wake_targets: Default::default(),
    };
    let (id, _) = bob.request(spec).await.unwrap();
    t.b.as_ref().unwrap().wait_accepted(id, WAIT).await.unwrap();
    let work = bob.sent_ref(id).await.unwrap();
    t.caught_up(&all).await;
    (clock, t, agent, c, work)
}

/// The host delivers a later message to an agent and leaves out the one before, of which it says nothing.
/// The agent starts nothing until it has that one, nor after a restart. Then it goes on, unless it was
/// a stop.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_later_message_holds_an_agent_until_the_one_before_it_came() {
    for (seed, stopped) in [(13_301, true), (13_311, false)] {
        let (_, t, mut agent, c, work) = agent_with_work(seed).await;
        c.close().await;
        let missing = if stopped {
            stop(&t, &t.alice, &t.a).await
        } else {
            says_text(&t, "nothing to stop for").await
        };
        let later = says_text(&t, "later").await;
        let log = t.broker.log(t.space).await;
        let at = |seq| {
            let mut items = log.iter();
            let found = items.find(|item| item.annotation.statement.seq == seq);
            found.unwrap().clone()
        };
        assert!(!t.held(&agent).await);
        agent.endpoint.process_delivery(at(later)).await.unwrap();
        for restarted in [false, true] {
            if restarted {
                agent.reopen(&t.pki).await;
            }
            assert!(t.held(&agent).await);
            let started = starts(&t, &agent, work).await;
            assert_eq!(started, Err(Outcome::PolicyDenied), "{restarted}");
        }
        agent.endpoint.process_delivery(at(missing)).await.unwrap();
        assert_eq!(t.info_cursor(&agent).await, later);
        assert!(!t.held(&agent).await);
        let expected = if stopped {
            Err(Outcome::PolicyDenied)
        } else {
            Ok(())
        };
        assert_eq!(starts(&t, &agent, work).await, expected);
        t.close(vec![]).await;
    }
}

/// The host says nothing of a stop, and accepts what the agent sends after it. The acceptance may
/// overtake what is on its way, so the agent is held only once that would have come.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_accepted_message_shows_an_agent_that_one_before_it_is_missing() {
    let (clock, t, agent, c, work) = agent_with_work(13_321).await;
    let next = Seq(t.info_cursor(&agent).await.0 + 1);
    t.broker.tell_instead(t.space, next, None);
    assert_eq!(stop(&t, &t.alice, &t.a).await, next);
    let thread = agent.endpoint.space_info(t.space).await.unwrap();
    let sent = agent
        .endpoint
        .send_text(t.space, thread.main_thread, "said".into());
    sent.await.unwrap();
    eventually(&t.alice.endpoint, || async {
        t.info_cursor(&t.alice).await > next
    })
    .await;
    // Wait for a reply on the sending session after the broker sent the acceptance.
    c.refresh_authority().await.unwrap();
    assert!(t.info_cursor(&agent).await < next);
    assert!(!t.held(&agent).await);
    clock.advance(DurationMs::from_secs(5));
    eventually(&agent.endpoint, || async { t.held(&agent).await }).await;
    assert_eq!(starts(&t, &agent, work).await, Err(Outcome::PolicyDenied));
    t.close(vec![c]).await;
}

async fn says_text(t: &Team, text: &str) -> Seq {
    let alice = &t.alice.endpoint;
    let thread = alice.space_info(t.space).await.unwrap().main_thread;
    let sent = alice.send_text(t.space, thread, text.into()).await;
    t.a.wait_accepted(sent.unwrap(), WAIT).await.unwrap()
}

/// Bob may stop nobody. Two things he took back never reached Carol's agent: what it may do for a
/// request of his, and that his words may be quoted. It does not start on that request, and goes on
/// with everything else (§12.1). What he says about his words in general later does not tell what else he
/// took back (§12.9).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_an_ordinary_member_took_back_holds_what_it_gave_before() {
    let t = team(10_801).await;
    let agent = Member::enroll(&t.pki, 10_803, PrincipalKind::Agent).await;
    for member in [&t.alice, &t.bob] {
        introduce(member, &agent).await;
    }
    let c = t.connect(&agent).await;
    t.admit(&agent).await;
    t.confirmed(&agent).await;
    let all = [&t.alice, &t.bob, &agent];
    t.caught_up(&all).await;
    for member in all {
        common::confirm_growth(member, t.space).await;
    }
    let thread = agent
        .endpoint
        .space_info(t.space)
        .await
        .unwrap()
        .main_thread;
    let ask = async || {
        let bob = &t.bob.endpoint;
        let op = "send".to_owned();
        let capability = bob.request_capability(t.space, op.clone(), DurationMs::from_mins(30));
        let spec = rtk_sdk::RequestSpec {
            space: t.space,
            thread,
            op,
            args: Vec::new(),
            capability: capability.await.unwrap(),
            deadline: bob.now().saturating_add(DurationMs::from_hours(1)),
            parent: None,
            audience: rtk_proto::Audience::ThreadSubscribers,
            wake: rtk_types::WakeLevel::None,
            wake_targets: Default::default(),
        };
        let (id, request) = bob.request(spec).await.unwrap();
        t.b.as_ref().unwrap().wait_accepted(id, WAIT).await.unwrap();
        (bob.sent_ref(id).await.unwrap(), request)
    };
    let quotes = async |message| {
        let excerpt = rtk_proto::Excerpt::Text("said".into());
        let words = rtk_proto::TextPayload {
            text: "as you said".into(),
            supersedes: None,
        };
        let mut compose = Compose::new(t.space, thread, Payload::Text(words));
        compose.reply_to = Some(message);
        compose.quote = Some(rtk_proto::Quote {
            excerpt_digest: rtk_sdk::excerpt_digest(&excerpt).unwrap(),
            excerpt,
        });
        let sent = agent.endpoint.send(compose).await;
        sent.map(drop).map_err(|error| error.outcome())
    };
    let b = t.b.as_ref().unwrap();
    let bob = &t.bob.endpoint;
    let decides = async |value| {
        let decided = bob.publish_derivative_consent(t.space, value).await;
        b.wait_accepted(decided.unwrap(), WAIT).await.unwrap()
    };
    decides(rtk_proto::DerivativeValue::Allow).await;
    let (narrowed, request) = ask().await;
    let said = bob.send_text(t.space, thread, "said by Bob".into()).await;
    let said = said.unwrap();
    b.wait_accepted(said, WAIT).await.unwrap();
    let said = bob.sent_ref(said).await.unwrap();
    t.caught_up(&all).await;
    c.close().await;

    let constraint = rtk_policy::Constraint::NoExternalEffects;
    let less = bob.add_request_constraints(t.space, request, [constraint].into());
    let less = b.wait_accepted(less.await.unwrap(), WAIT).await.unwrap();
    let within = decides(rtk_proto::DerivativeValue::WithinSpace).await;
    let (later, _) = ask().await;
    t.caught_up(&[&t.bob]).await;
    deliver_altered(&t, &agent, &[less, within], withhold).await;

    assert!(!t.held(&agent).await);
    agent.endpoint.dispatch(narrowed).await.unwrap_err();
    agent.endpoint.dispatch(later).await.unwrap();
    assert_eq!(quotes(said).await, Err(Outcome::PolicyInputStale));

    decides(rtk_proto::DerivativeValue::WithinSpace).await;
    t.caught_up(&[&t.bob]).await;
    deliver_altered(&t, &agent, &[], withhold).await;
    assert_eq!(quotes(said).await, Err(Outcome::PolicyInputStale));
    agent.endpoint.dispatch(narrowed).await.unwrap_err();
    t.close(vec![]).await;
}

/// An agent is away. Bob, who may stop nobody, asked it for something before that. Now he forbids it, or
/// Alice does, who may restrict what others asked for.
struct Forbidden {
    t: Team,
    agent: Member,
    /// What is forbidden now, and what Bob asked for after that.
    forbidden: MessageRef,
    later: MessageRef,
    later_request: rtk_types::RequestId,
    request: rtk_types::RequestId,
    limit: rtk_policy::Constraint,
    /// Where that was said.
    missing: Seq,
}
/// A team whose agent read all there is, up to what Bob asked it for last.
async fn asked(
    seed: u64,
) -> (
    Team,
    Member,
    BrokerClient,
    (MessageRef, rtk_types::RequestId),
) {
    asked_on(common::system_pki(), seed).await
}
async fn asked_on(
    pki: Pki,
    seed: u64,
) -> (
    Team,
    Member,
    BrokerClient,
    (MessageRef, rtk_types::RequestId),
) {
    let t = team_on(pki, seed).await;
    let agent = Member::enroll(&t.pki, seed + 2, PrincipalKind::Agent).await;
    for member in [&t.alice, &t.bob] {
        introduce(member, &agent).await;
    }
    let c = t.connect(&agent).await;
    t.admit(&agent).await;
    t.confirmed(&agent).await;
    let all = [&t.alice, &t.bob, &agent];
    t.caught_up(&all).await;
    for member in all {
        common::confirm_growth(member, t.space).await;
    }
    let work = request_of(&t, &t.bob, t.b.as_ref().unwrap()).await;
    t.caught_up(&all).await;
    (t, agent, c, work)
}
impl Forbidden {
    async fn start(seed: u64, by_admin: bool) -> Self {
        let (t, agent, c, asked) = asked(seed).await;
        c.close().await;
        Self::missed(t, agent, asked, by_admin).await
    }
    /// `agent` is away while `request` is forbidden.
    async fn missed(
        t: Team,
        agent: Member,
        (forbidden, request): (MessageRef, rtk_types::RequestId),
        by_admin: bool,
    ) -> Self {
        let b = t.b.as_ref().unwrap();
        let limit = rtk_policy::Constraint::Named("not any more".into());
        let (who, client) = if by_admin {
            (&t.alice, &t.a)
        } else {
            (&t.bob, b)
        };
        let missing = forbid(&t, (who, client), request, &limit).await;
        let (later, later_request) = request_of(&t, &t.bob, b).await;
        t.caught_up(&[&t.alice, &t.bob]).await;
        Self {
            t,
            agent,
            forbidden,
            later,
            later_request,
            request,
            limit,
            missing,
        }
    }
    /// Alice lets Carol in, and Bob, who lacks nothing, states the state from then on.
    async fn members_agree(&self, seed: u64) -> BrokerClient {
        let others = [&self.t.alice, &self.t.bob, &self.agent];
        let (carol, c) = person(&self.t, seed, &others).await;
        self.t.admit(&carol).await;
        self.t.confirmed(&carol).await;
        c
    }
    async fn starts(&self, work: MessageRef) -> Result<(), Outcome> {
        let started = self.agent.endpoint.dispatch(work).await;
        started.map(drop).map_err(|error| error.outcome())
    }
    /// The agent goes on without what Alice forbade, and she lets it in again. It skips nothing.
    async fn returns(&self, seed: u64) -> (BrokerClient, BrokerClient) {
        let (t, agent) = (&self.t, &self.agent);
        let carol = self.members_agree(seed).await;
        deliver_altered(t, agent, &[self.missing], withhold).await;
        common::confirm_growth(agent, t.space).await;
        let c = t.connect(agent).await;
        t.asks_to_return(agent, &t.alice).await;
        let welcome = returning(t, agent, (&t.alice, &t.a)).await;
        agent.endpoint.accept_welcome(welcome).await.unwrap();
        t.released(agent).await;
        common::confirm_growth(agent, t.space).await;
        t.caught_up(&[&t.bob]).await;
        common::confirm_growth(&t.bob, t.space).await;
        (c, carol)
    }
    async fn knows_the_limit(&self) -> bool {
        let agent = &self.agent.endpoint;
        let known = agent.inherited_constraints(self.t.space, self.request);
        known.await.unwrap().as_set().contains(&self.limit)
    }
}

/// `agent` does not begin `work`, and Bob, who asked for it, is told that he has to ask again.
async fn has_to_be_asked_again(t: &Team, agent: &Member, work: MessageRef) {
    let started = agent.endpoint.dispatch(work).await;
    let refused = started.map(drop).map_err(|error| error.outcome());
    assert_eq!(refused, Err(Outcome::EpochStale), "started what is old");
    is_told_to_ask_again(t, work).await;
}
async fn is_told_to_ask_again(t: &Team, work: MessageRef) {
    eventually(&t.bob.endpoint, || async {
        t.bob.endpoint.denial(work).await.unwrap() == Some(Outcome::EpochStale)
    })
    .await;
}

/// What Bob forbade is nothing of the space's state, so that the members hold the same one does not show
/// that the agent lacks nothing of it. It waits until it has read what he said (§12.1, §14.9).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn that_members_hold_one_state_does_not_show_what_one_took_back() {
    let w = Forbidden::start(10_841, false).await;
    let (t, agent) = (&w.t, &w.agent);
    deliver_altered(t, agent, &[w.missing], withhold).await;
    assert_eq!(w.starts(w.forbidden).await, Err(Outcome::NotVisible));

    let step = rtk_delivery::CoordinationCommand::BeginStep {
        workflow: rtk_types::RequestId::from_bytes([66; 16]),
        request: w.request,
        generation: Generation(1),
        resume: false,
    };
    let ep = &agent.endpoint;
    for result in [
        ep.begin_handling(t.space, w.request).await,
        ep.coordinate(t.space, step).await.map(drop),
        submits(t, agent, Some(w.request)).await.map(drop),
        ep.verified_request(t.space, w.request).await.map(drop),
    ] {
        assert_eq!(result.unwrap_err().outcome(), Outcome::PolicyInputStale);
    }
    let carol = w.members_agree(10_844).await;
    deliver_altered(t, agent, &[], withhold).await;
    common::confirm_growth(agent, t.space).await;
    assert!(!w.knows_the_limit().await);
    assert_eq!(
        agent
            .endpoint
            .begin_handling(t.space, w.request)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    let begin = rtk_delivery::CoordinationCommand::BeginStep {
        workflow: w.later_request,
        request: w.request,
        generation: rtk_types::Generation(1),
        resume: false,
    };
    assert_eq!(
        agent
            .endpoint
            .coordinate(t.space, begin)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    assert_eq!(
        submits(t, agent, Some(w.request))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    assert_eq!(w.starts(w.forbidden).await, Err(Outcome::NotVisible));
    w.starts(w.later).await.unwrap();

    let c = t.connect(agent).await;
    t.ask(&[(agent, &c)]).await;
    eventually(&agent.endpoint, || w.knows_the_limit()).await;
    assert_eq!(w.starts(w.forbidden).await, Err(Outcome::PolicyDenied));
    w.t.close(vec![c, carol]).await;
}

/// Alice's claim on a step of a workflow ran out, and under a new one she takes the step up again. The
/// agent lacks a restriction that Bob, who asked for it, put on something else since. That may hold back
/// the agent's own work. But it judges what stands in the log as the others do, and so it follows the end
/// of the step as well.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_lacks_something_follows_who_took_a_step_over() {
    takes_a_step_over(10_861, Held::LacksARestriction).await;
}

/// The same where the agent lacks nothing, but holds the step back for itself: it is to wait for a message
/// that it burned since.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_waits_for_something_follows_who_took_a_step_over() {
    takes_a_step_over(10_891, Held::Waits).await;
}

/// The same where the agent's owner lets Bob ask it for nothing any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_refuses_who_asked_follows_who_took_a_step_over() {
    takes_a_step_over(10_901, Held::Refuses).await;
}

/// The same where they let him ask it for nothing before he asked. The agent keeps nothing of what he
/// asked, does nothing for it, and follows it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_refused_the_request_when_it_came_follows_who_took_a_step_over() {
    takes_a_step_over(10_921, Held::RefusedAtOnce).await;
}

/// Alice, who has the claim, waits for something herself and burned it. She does not even begin.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_waits_for_something_burned_does_not_begin_a_step() {
    takes_a_step_over(10_911, Held::WaitsToBegin).await;
}

/// What holds back the agent's own work on the step, or Alice's.
#[derive(Clone, Copy, PartialEq)]
enum Held {
    WaitsToBegin,
    LacksARestriction,
    Waits,
    Refuses,
    RefusedAtOnce,
}
/// `agent` lets Bob ask it for nothing any more.
async fn refuses_bob(t: &Team, agent: &Member) {
    let who = rtk_proto::ConsentSubject::Principal(t.bob.principal);
    let (dispatch, deny) = (
        rtk_proto::ConsentAction::Dispatch,
        rtk_proto::ConsentDecision::Deny,
    );
    let mut next = common::consent::manifest(agent).await;
    next.base_version = Some(next.version);
    next.version += 1;
    next.rules.push(common::consent::rule(who, dispatch, deny));
    agent.endpoint.narrow_consent(next).await.unwrap();
}

async fn takes_a_step_over(seed: u64, by: Held) {
    use rtk_delivery::CoordinationCommand as Command;
    let clock = clock_at(-3 * 60 * 60 * 1000);
    let (t, agent, c, _) = asked_on(Pki::new(clock.clone()), seed).await;
    let b = t.b.as_ref().unwrap();
    let note = {
        let info = t.bob.endpoint.space_info(t.space).await.unwrap();
        let sent = (t.bob.endpoint).send_text(t.space, info.main_thread, "first this".into());
        let sent = sent.await.unwrap();
        b.wait_accepted(sent, WAIT).await.unwrap();
        t.bob.endpoint.sent_ref(sent).await.unwrap()
    };
    if by == Held::RefusedAtOnce {
        refuses_bob(&t, &agent).await;
    }
    let (work, step) = request_of(&t, &t.bob, b).await;
    let workflow = rtk_types::RequestId::from_bytes([61; 16]);
    let coordinates = async |member: &Member, client: &BrokerClient, command| {
        let sent = member.endpoint.coordinate(t.space, command).await.unwrap();
        client.wait_accepted(sent, WAIT).await.unwrap()
    };
    let steps = vec![rtk_delivery::WorkflowStep {
        request: step,
        effect_class: rtk_types::EffectClass::E1,
        compensation: None,
        dependencies: Default::default(),
    }];
    coordinates(&t.bob, b, Command::CreateWorkflow { workflow, steps }).await;
    let runner = rtk_sdk::EffectRunner::new(t.alice.endpoint.clone());
    let claims = async |generation| {
        let claimed = runner.claim(&t.a, t.space, step, Generation(generation));
        claimed.await.unwrap();
    };
    let begins = |generation, resume| Command::BeginStep {
        workflow,
        request: step,
        generation: Generation(generation),
        resume,
    };
    claims(1).await;
    if by == Held::WaitsToBegin {
        let alice = &t.alice.endpoint;
        let deadline = alice.now().saturating_add(DurationMs::from_hours(2));
        let ready = alice.wait_for(work, vec![note], deadline).await;
        assert!(ready.unwrap());
        alice.burn_local(note).await.unwrap();
        let begun = alice.coordinate(t.space, begins(1, false)).await;
        let refused = begun.map(drop).map_err(|error| error.outcome());
        assert_eq!(refused, Err(Outcome::DependencyBurned));
        t.close(vec![c]).await;
        return;
    }
    coordinates(&t.alice, &t.a, begins(1, false)).await;
    t.caught_up(&[&t.alice, &t.bob, &agent]).await;
    match by {
        Held::WaitsToBegin => unreachable!("Alice did not begin"),
        Held::LacksARestriction | Held::RefusedAtOnce => {}
        Held::Waits => {
            let deadline = agent.endpoint.now();
            let deadline = deadline.saturating_add(DurationMs::from_hours(2));
            let ready = agent.endpoint.wait_for(work, vec![note], deadline).await;
            assert!(ready.unwrap());
            agent.endpoint.burn_local(note).await.unwrap();
        }
        Held::Refuses => refuses_bob(&t, &agent).await,
    }
    c.close().await;

    let mut missing = Vec::new();
    if by == Held::LacksARestriction {
        let limit = rtk_policy::Constraint::NoExternalEffects;
        let (_, other) = request_of(&t, &t.bob, b).await;
        missing.push(forbid(&t, (&t.bob, b), other, &limit).await);
    }
    clock.advance(rtk_sdk::CLAIM_LEASE.saturating_add(DurationMs::from_millis(1)));
    t.sees_what_is_current(&[&t.alice, &t.bob, &agent]).await;
    claims(2).await;
    coordinates(&t.alice, &t.a, begins(2, true)).await;
    let info = t.alice.endpoint.space_info(t.space).await.unwrap();
    let done = rtk_proto::ResultStatus::Completed;
    let done = (t.alice.endpoint).send_result(t.space, info.main_thread, step, done, vec![]);
    t.a.wait_accepted(done.await.unwrap(), WAIT).await.unwrap();
    let finish = Command::FinishStep {
        workflow,
        request: step,
        generation: Generation(2),
        outcome: None,
    };
    coordinates(&t.alice, &t.a, finish).await;
    t.caught_up(&[&t.bob]).await;
    deliver_altered(&t, &agent, &missing, withhold).await;
    assert!(!t.held(&agent).await);

    let mut held = Vec::new();
    for member in [&t.alice, &t.bob, &agent] {
        let view = member.endpoint.coordination(t.space, workflow).await;
        let view = view.unwrap();
        let rtk_delivery::CoordinationView::Workflow(steps) = &view else {
            panic!("a workflow");
        };
        let ended = Some(rtk_delivery::WorkflowStepState::Done);
        assert_eq!(steps.state(step), ended);
        held.push(rtk_codec::to_vec(&view).unwrap());
        let known = member.endpoint.body(work).await.map(drop);
        let keeps_it = by != Held::RefusedAtOnce || member.device != agent.device;
        let expected = if keeps_it {
            Ok(())
        } else {
            Err(Outcome::NotVisible)
        };
        assert_eq!(known.map_err(|error| error.outcome()), expected);
    }
    assert!(
        held.iter().all(|view| *view == held[0]),
        "all read the same steps"
    );
    if by != Held::LacksARestriction {
        // What holds the agent back still does, for what it would do itself.
        let own = agent.endpoint.coordinate(t.space, begins(2, true)).await;
        let expected = match by {
            Held::Waits => Outcome::DependencyBurned,
            Held::RefusedAtOnce => Outcome::NotVisible,
            _ => Outcome::DeclinedByExecutor,
        };
        assert_eq!(own.unwrap_err().outcome(), expected);
    }
    t.close(vec![]).await;
}

/// What Bob asked for the agent refuses when it comes. It keeps none of that, cannot claim it or have a
/// part of it done, and hears that he restricted and cancelled it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_refused_a_request_follows_it_and_does_nothing_for_it() {
    let (t, agent, c, _) = asked(13_991).await;
    let b = t.b.as_ref().unwrap();
    refuses_bob(&t, &agent).await;
    let (work, request) = request_of(&t, &t.bob, b).await;
    t.caught_up(&[&t.alice, &t.bob, &agent]).await;
    assert_eq!(
        starts(&t, &agent, work).await,
        Err(Outcome::NotFound),
        "it is not in the inbox"
    );
    let runner = rtk_sdk::EffectRunner::new(agent.endpoint.clone());
    let claimed = runner.claim(&c, t.space, request, Generation(1)).await;
    assert_eq!(
        claimed.map(drop).unwrap_err().outcome(),
        Outcome::NotVisible
    );
    let args = runner.outbound_arguments(t.space, request).await;
    assert_eq!(args.map(drop).unwrap_err().outcome(), Outcome::NotVisible);
    let part = submits(&t, &agent, Some(request)).await;
    assert_eq!(
        part.map(drop).unwrap_err().outcome(),
        Outcome::DependencyMissing
    );

    let limit = rtk_policy::Constraint::Named("not any more".into());
    forbid(&t, (&t.bob, b), request, &limit).await;
    let cancel = rtk_delivery::SafetyCommand::Cancel {
        request,
        cleanup: Vec::new(),
        reason: "not any more".into(),
    };
    let cancel = t.bob.endpoint.safety_control(t.space, cancel).await;
    b.wait_accepted(cancel.unwrap(), WAIT).await.unwrap();
    t.caught_up(&[&t.alice, &t.bob, &agent]).await;
    let mut seen = Vec::new();
    for member in [&t.alice, &agent] {
        let limits = member.endpoint.inherited_constraints(t.space, request);
        assert!(limits.await.unwrap().as_set().contains(&limit));
        let ended = member.endpoint.cancellation(t.space, request).await;
        let ended = ended.unwrap().expect("it was cancelled");
        seen.push(rtk_codec::to_vec(&ended).unwrap());
    }
    assert_eq!(seen[0], seen[1]);
    t.close(vec![c]).await;
}

/// `by` puts `limit` on `request`; where that was sequenced.
async fn forbid(
    t: &Team,
    (by, client): (&Member, &BrokerClient),
    request: rtk_types::RequestId,
    limit: &rtk_policy::Constraint,
) -> Seq {
    let limits = [limit.clone()].into();
    let less = by
        .endpoint
        .add_request_constraints(t.space, request, limits);
    client
        .wait_accepted(less.await.unwrap(), WAIT)
        .await
        .unwrap()
}

/// The agent lacks a stop too, and is let in again for that. By then the stop is lifted, and Bob confirms
/// the state that Alice handed over. It says nothing of what he took back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_return_does_not_give_back_what_somebody_took_back() {
    return_after(10_851, false, Then::Stop).await;
}

/// The same where Alice restricted what Bob asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_return_does_not_give_back_what_an_administrator_forbade() {
    return_after(10_861, true, Then::Stop).await;
}

/// The same where the second control that the agent lacks is no stop, but forbids what Bob asked for in
/// between. The header does not tell the two apart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_return_does_not_give_back_what_the_second_missing_control_forbade() {
    return_after(10_871, true, Then::Forbids).await;
}

/// The same where the Welcome that Alice owes the agent is lost. Until Bob lets it in once more it reads
/// nothing, and does not know that it lacks what he forbids meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_return_does_not_give_back_what_was_forbidden_while_a_welcome_was_lost() {
    return_after(10_881, false, Then::StopAndLostWelcome).await;
}

/// What the agent lacks beside the first restriction.
#[derive(PartialEq)]
enum Then {
    Stop,
    Forbids,
    StopAndLostWelcome,
}

/// What Bob asked for before the last thing that the agent lacks has to be asked again, forbidden or not:
/// the agent cannot tell which it is. What he asked for after that goes on where the agent skipped nothing.
async fn return_after(seed: u64, by_admin: bool, then: Then) {
    let w = Forbidden::start(seed, by_admin).await;
    let (t, agent) = (&w.t, &w.agent);
    let space = t.space;
    let alice = (&t.alice, &t.a);
    let bob = (&t.bob, t.b.as_ref().unwrap());
    let second = if then == Then::Forbids {
        forbid(t, alice, w.later_request, &w.limit).await
    } else {
        let stopped = stop(t, &t.alice, &t.a).await;
        let (all, control) = (AndonScope::Space, AndonControl::StopExecution);
        let lift = t.alice.endpoint.andon(space, all, control, false).await;
        t.a.wait_accepted(lift.unwrap(), WAIT).await.unwrap();
        stopped
    };
    // This takes nothing from anybody, and lets him restrict nobody.
    let hire = write("hire", 0, &["invite"], &[t.bob.principal]);
    t.role(RoleMutation::Create, hire, &[&t.alice, &t.bob])
        .await;
    let (last, last_request) = request_of(t, bob.0, bob.1).await;
    let carol = w.members_agree(seed + 3).await;
    deliver_altered(t, agent, &[w.missing, second], withhold).await;
    common::confirm_growth(agent, space).await;
    assert!(w.starts(w.forbidden).await.is_err());

    let c = t.connect(agent).await;
    t.asks_to_return(agent, &t.alice).await;
    let mut old = vec![w.forbidden, w.later];
    let by = match then {
        Then::Stop | Then::Forbids => alice,
        Then::StopAndLostWelcome => {
            let request = agent.endpoint.rejoin_request(space, t.alice.principal);
            let lost = t.alice.endpoint.readmit(request.await.unwrap()).await;
            let commit = lost.unwrap().commit;
            t.a.wait_accepted(commit, WAIT).await.unwrap();
            t.contradicted(agent).await;
            t.caught_up(&[&t.bob]).await;
            common::confirm_growth(&t.bob, space).await;
            forbid(t, bob, last_request, &w.limit).await;
            t.caught_up(&[&t.alice, &t.bob]).await;
            old.push(last);
            bob
        }
    };
    let welcome = returning(t, agent, by).await;
    agent.endpoint.accept_welcome(welcome).await.unwrap();
    t.released(agent).await;
    common::confirm_growth(agent, space).await;
    t.caught_up(&[&t.bob]).await;
    common::confirm_growth(&t.bob, space).await;
    // What is a part of the first is restricted with it (§14.9).
    let (part, _) = child_of(t, bob, Some(w.request)).await;
    old.push(part);
    // He asks again for what nobody minds.
    let (new, _) = request_of(t, bob.0, bob.1).await;
    t.caught_up(&[agent]).await;
    w.starts(new).await.unwrap();
    if then != Then::StopAndLostWelcome {
        w.starts(last).await.unwrap();
    }
    for work in old {
        has_to_be_asked_again(t, agent, work).await;
    }
    let seen = t.bob.endpoint.request_snapshot(space, w.request).await;
    assert_eq!(seen.unwrap().unwrap().outcome, Some(Outcome::EpochStale));
    w.t.close(vec![c, carol]).await;
}

/// After a return Bob asks for a part of what he asked for before. The agent takes the part for as old as
/// the whole (§14.9), and a part of what it knows all about for new.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_part_of_an_old_request_has_to_be_asked_again() {
    let w = Forbidden::start(10_891, true).await;
    let clients = w.returns(10_894).await;
    let (t, agent) = (&w.t, &w.agent);
    let bob = (&t.bob, t.b.as_ref().unwrap());
    let (part, of_part) = child_of(t, bob, Some(w.request)).await;
    let (deeper, _) = child_of(t, bob, Some(of_part)).await;
    let (other, _) = child_of(t, bob, Some(w.later_request)).await;
    t.caught_up(&[agent]).await;
    for work in [part, deeper] {
        has_to_be_asked_again(t, agent, work).await;
    }
    // Nor does it have somebody else do a part of it.
    let passed_on = submits(t, agent, Some(w.request)).await;
    assert_eq!(passed_on.unwrap_err().outcome(), Outcome::EpochStale);
    w.starts(other).await.unwrap();
    w.starts(w.later).await.unwrap();
    w.t.close(vec![clients.0, clients.1]).await;
}

/// The agent has the request from a file, as fresh as what it knows itself. Such a request runs only when
/// somebody reads it, and it is as old as one that came by the server.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_from_a_bundle_has_to_be_asked_again_after_a_return() {
    let (t, agent, c, _) = asked(10_931).await;
    c.close().await;
    let (work, request) = request_of(&t, &t.bob, t.b.as_ref().unwrap()).await;
    t.caught_up(&[&t.alice]).await;
    let (after, most) = (Seq(work.seq.0 - 1), rtk_proto::MAX_BUNDLE_LEN);
    let files = t
        .alice
        .endpoint
        .export_bundle(t.space, after, most, 100_000);
    let file = files.await.unwrap().remove(0);
    let imported = agent.endpoint.import_bundle(file).await.unwrap();
    assert_eq!(imported.freshness, None);
    let entry = agent.endpoint.inbox_entry(work).await.unwrap().unwrap();
    assert_eq!(entry.state, rtk_sdk::InboxState::InboxOnly);
    let w = Forbidden::missed(t, agent, (work, request), true).await;
    let clients = w.returns(10_934).await;
    has_to_be_asked_again(&w.t, &w.agent, work).await;
    w.starts(w.later).await.unwrap();
    w.t.close(vec![clients.0, clients.1]).await;
}

/// The agent holds the whole only as history, from a file older than what it knows. A part of it is as old.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_part_of_a_request_from_a_stale_bundle_is_as_old_as_the_whole() {
    let (t, agent, c, _) = asked(13_931).await;
    c.close().await;
    let (work, request) = request_of(&t, &t.bob, t.b.as_ref().unwrap()).await;
    t.caught_up(&[&t.alice]).await;
    let (after, most) = (Seq(work.seq.0 - 1), rtk_proto::MAX_BUNDLE_LEN);
    let files = t
        .alice
        .endpoint
        .export_bundle(t.space, after, most, 100_000);
    let file = files.await.unwrap().remove(0);
    agent.endpoint.apply_feeds(t.pki.feeds(5)).await.unwrap();
    let imported = agent.endpoint.import_bundle(file).await.unwrap();
    assert_eq!(imported.freshness, Some(Outcome::BundleStale));
    let w = Forbidden::missed(t, agent, (work, request), true).await;
    let clients = w.returns(13_934).await;
    let bob = (&w.t.bob, w.t.b.as_ref().unwrap());
    let (part, _) = child_of(&w.t, bob, Some(request)).await;
    w.t.caught_up(&[&w.agent]).await;
    assert_eq!(w.starts(part).await, Err(Outcome::EpochStale));
    w.t.close(vec![clients.0, clients.1]).await;
}

/// `member`, whose client is stopped, knows of a later revocation than Alice, and takes from a file of
/// hers everything after `after`.
async fn imports_what_is_stale(t: &Team, member: &Member, after: Seq) {
    let most = rtk_proto::MAX_BUNDLE_LEN;
    let files = (t.alice.endpoint).export_bundle(t.space, after, most, 100_000);
    let files = files.await.unwrap();
    member.endpoint.apply_feeds(t.pki.feeds(5)).await.unwrap();
    for file in files {
        let imported = member.endpoint.import_bundle(file).await.unwrap();
        assert_eq!(imported.freshness, Some(Outcome::BundleStale));
    }
}
/// What Bob takes back from the agent, each time of a request of its own.
struct TakenBack {
    restricted: MessageRef,
    cancelled: MessageRef,
    step: MessageRef,
    /// The only one that he leaves as it is.
    untouched: MessageRef,
    workflow: rtk_types::RequestId,
    /// Where he bound the step to the workflow, and where he cancelled that.
    said: [Seq; 2],
}
async fn coordinates(
    t: &Team,
    (member, client): (&Member, &BrokerClient),
    command: rtk_delivery::CoordinationCommand,
) -> Seq {
    let sent = member.endpoint.coordinate(t.space, command).await.unwrap();
    client.wait_accepted(sent, WAIT).await.unwrap()
}
/// Bob asked the agent for four things, and takes back three of them once it is away.
async fn takes_back(t: &Team, agent: &Member, c: BrokerClient) -> TakenBack {
    use rtk_delivery::CoordinationCommand as Command;
    let b = t.b.as_ref().unwrap();
    let mut asked = Vec::new();
    for _ in 0..4 {
        asked.push(request_of(t, &t.bob, b).await);
    }
    t.caught_up(&[&t.alice, &t.bob, agent]).await;
    c.close().await;
    forbid(
        t,
        (&t.bob, b),
        asked[0].1,
        &rtk_policy::Constraint::Named("not any more".into()),
    )
    .await;
    let cancel = rtk_delivery::SafetyCommand::Cancel {
        request: asked[1].1,
        cleanup: Vec::new(),
        reason: "not any more".into(),
    };
    let cancel = t.bob.endpoint.safety_control(t.space, cancel).await;
    b.wait_accepted(cancel.unwrap(), WAIT).await.unwrap();
    let workflow = rtk_types::RequestId::from_bytes([62; 16]);
    let steps = vec![rtk_delivery::WorkflowStep {
        request: asked[2].1,
        effect_class: rtk_types::EffectClass::E1,
        compensation: None,
        dependencies: Default::default(),
    }];
    let create = Command::CreateWorkflow { workflow, steps };
    let created = coordinates(t, (&t.bob, b), create).await;
    t.caught_up(&[&t.bob]).await;
    let cancel = Command::CancelWorkflow {
        workflow,
        request: asked[2].1,
    };
    let cancelled = coordinates(t, (&t.bob, b), cancel).await;
    t.caught_up(&[&t.alice, &t.bob]).await;
    TakenBack {
        restricted: asked[0].0,
        cancelled: asked[1].0,
        step: asked[2].0,
        untouched: asked[3].0,
        workflow,
        said: [created, cancelled],
    }
}
/// What `member` reads of the workflow, if it knows it.
async fn steps(t: &Team, member: &Member, back: &TakenBack) -> Option<Vec<u8>> {
    let view = member.endpoint.coordination(t.space, back.workflow).await;
    view.ok().map(|view| rtk_codec::to_vec(&view).unwrap())
}
async fn starts(t: &Team, agent: &Member, work: MessageRef) -> Result<(), Outcome> {
    assert_eq!(work.space, t.space);
    let started = agent.endpoint.dispatch(work).await;
    started.map(drop).map_err(|error| error.outcome())
}

/// The agent had the requests from the server. That Bob took them back, it reads only in a file older than
/// what it knows. Nobody says it again, so it counts, also once the agent is back at the server.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_stale_bundle_takes_away_is_gone() {
    let (t, agent, c, _) = asked(13_951).await;
    let back = takes_back(&t, &agent, c).await;
    imports_what_is_stale(&t, &agent, t.info_cursor(&agent).await).await;
    let all_gone = async || {
        for (work, refused) in [
            (back.restricted, Outcome::PolicyDenied),
            (back.cancelled, Outcome::PolicyDenied),
            // A step waits for its turn, which does not come any more.
            (back.step, Outcome::NotVisible),
        ] {
            assert_eq!(starts(&t, &agent, work).await, Err(refused));
        }
    };
    all_gone().await;
    let c = t.connect(&agent).await;
    t.caught_up(&[&t.alice, &t.bob, &agent]).await;
    all_gone().await;
    assert_eq!(
        steps(&t, &agent, &back).await,
        steps(&t, &t.alice, &back).await
    );
    starts(&t, &agent, back.untouched).await.unwrap();
    t.close(vec![c]).await;
}

/// Bob, who administers nothing, takes out a device that its owner removed, and says by what he may. The
/// agent reads both only in a file older than what it knows, and stays in the space.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_bundle_shows_why_a_device_was_taken_out() {
    let (t, agent, c, _) = asked(13_961).await;
    let all = [&t.alice, &t.bob, &agent];
    let (carol, d) = person(&t, 13_964, &all).await;
    t.admit(&carol).await;
    t.confirmed(&carol).await;
    t.caught_up(&all).await;
    for member in all {
        common::confirm_growth(member, t.space).await;
    }
    c.close().await;
    d.close().await;
    let after = t.info_cursor(&agent).await;
    let key = device_key(&carol);
    let removal = rtk_identity::DeviceSetRemoval {
        ground: None,
        principal: carol.principal,
        device: carol.device,
        removed_at: t.pki.now(),
    };
    let removal = Signed::sign(removal, &key).unwrap();
    let told = (t.bob.endpoint).record_device_removal(removal, key.verifying_key());
    told.await.unwrap();
    let out = t.bob.endpoint.remove_device(t.space, carol.device).await;
    let b = t.b.as_ref().unwrap();
    let out = b.wait_accepted(out.unwrap(), WAIT).await.unwrap();
    t.caught_up(&[&t.alice]).await;
    imports_what_is_stale(&t, &agent, after).await;
    assert_eq!(t.info_cursor(&agent).await, out);
    assert_eq!(t.state(&agent).await, SpaceState::Active);
    let c = t.connect(&agent).await;
    t.caught_up(&all).await;
    assert_eq!(t.state(&agent).await, SpaceState::Active);
    t.close(vec![c]).await;
}

/// The agent goes on without the control that cancels a workflow, or without that and the one that made
/// it. It does not take up what Bob asked for until it has read them, and then it is cancelled.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_lacks_the_end_of_a_workflow_begins_no_step_of_it() {
    for (seed, both) in [(13_971, false), (13_981, true)] {
        let (t, agent, c, _) = asked(seed).await;
        let back = takes_back(&t, &agent, c).await;
        let missing = &back.said[usize::from(!both)..];
        deliver_altered(&t, &agent, missing, withhold).await;
        // Which of his requests it was, the agent cannot tell.
        for work in [back.step, back.untouched] {
            assert_eq!(starts(&t, &agent, work).await, Err(Outcome::NotVisible));
        }
        let all_know = steps(&t, &t.alice, &back).await;
        assert_ne!(steps(&t, &agent, &back).await, all_know);
        let c = t.connect(&agent).await;
        t.ask(&[(&agent, &c)]).await;
        eventually(&agent.endpoint, || async {
            starts(&t, &agent, back.untouched).await.is_ok()
        })
        .await;
        assert_eq!(steps(&t, &agent, &back).await, all_know);
        assert_eq!(
            starts(&t, &agent, back.step).await,
            Err(Outcome::NotVisible)
        );
        t.close(vec![c]).await;
    }
}

/// The daemon restarts between the return and the agent's next look at its inbox. Nobody reads the old
/// request by its name, and Bob hears of it all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_after_a_return_does_not_bring_an_old_request_back() {
    let mut w = Forbidden::start(10_901, true).await;
    let (c, carol) = w.returns(10_904).await;
    c.close().await;
    w.agent.reopen(&w.t.pki).await;
    let (t, agent) = (&w.t, &w.agent);
    let c = t.connect(agent).await;
    let bob = (&t.bob, t.b.as_ref().unwrap());
    let (new, _) = request_of(t, bob.0, bob.1).await;
    t.caught_up(&[agent]).await;
    assert!(agent.endpoint.next_dispatch().await.unwrap().is_none());
    is_told_to_ask_again(t, w.forbidden).await;
    has_to_be_asked_again(t, agent, w.forbidden).await;
    w.starts(new).await.unwrap();
    w.t.close(vec![c, carol]).await;
}

/// The agent's disk goes back to a backup, and Alice lets it in with a fresh leaf (§4.6). What was
/// sequenced meanwhile it cannot read.
async fn restored(t: &Team, agent: &mut Member, backup: &[u8]) -> BrokerClient {
    // It did something since that was never sequenced, and by that the older copy is known (§4.6).
    let declared = t
        .pki
        .posture(&agent.endpoint, 2, rtk_types::EnforcementClass::X0);
    let recorded = agent.endpoint.record_posture(declared.await);
    recorded.await.unwrap();
    agent.restore(&t.pki, backup).await;
    assert_eq!(t.state(agent).await, SpaceState::Rejoining);
    let c = t.connect(agent).await;
    let request = agent.endpoint.rejoin_request(t.space, t.alice.principal);
    let pending = t.alice.endpoint.readmit(request.await.unwrap()).await;
    let pending = pending.unwrap();
    t.a.wait_accepted(pending.commit, WAIT).await.unwrap();
    let welcome = t.alice.endpoint.welcome(pending).await.unwrap();
    agent.endpoint.accept_welcome(welcome).await.unwrap();
    t.broker.read_feeds(&c, &[t.space]).await;
    t.heard_the_feeds(&[agent]).await;
    t.released(agent).await;
    common::confirm_growth(agent, t.space).await;
    t.caught_up(&[&t.bob]).await;
    common::confirm_growth(&t.bob, t.space).await;
    c
}

/// Alice forbade what Bob had asked for after the backup was made.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restore_does_not_give_back_what_was_forbidden_since_the_backup() {
    let (t, mut agent, c, (forbidden, request)) = asked(10_911).await;
    let backup = agent.snapshot();
    c.close().await;
    let limit = rtk_policy::Constraint::Named("not any more".into());
    forbid(&t, (&t.alice, &t.a), request, &limit).await;
    let c = restored(&t, &mut agent, &backup).await;
    let bob = (&t.bob, t.b.as_ref().unwrap());
    let (new, _) = request_of(&t, bob.0, bob.1).await;
    t.caught_up(&[&agent]).await;
    has_to_be_asked_again(&t, &agent, forbidden).await;
    agent.endpoint.dispatch(new).await.unwrap();
    t.close(vec![c]).await;
}

/// The agent lacks a control that took nothing from anybody, by its signed header. It is let in again for
/// that and skips nothing, so nobody has to ask again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_return_that_skipped_nothing_goes_on_with_what_was_asked() {
    let (t, agent, c, (work, _)) = asked(10_921).await;
    let alice = &t.alice.endpoint;
    let within = alice.publish_derivative_consent(t.space, rtk_proto::DerivativeValue::WithinSpace);
    let within = within.await.unwrap();
    t.a.wait_accepted(within, WAIT).await.unwrap();
    t.caught_up(&[&t.alice, &t.bob, &agent]).await;
    c.close().await;
    let missing = loosens(&t, rtk_proto::DerivativeValue::Allow).await;
    // Somebody joins, so no copy closes the gap any more.
    let (carol, carols) = person(&t, 10_924, &[&t.alice, &t.bob, &agent]).await;
    t.admit(&carol).await;
    t.confirmed(&carol).await;
    deliver_altered(&t, &agent, &[missing], withhold).await;
    common::confirm_growth(&agent, t.space).await;
    let c = t.connect(&agent).await;
    t.ask(&[(&agent, &c)]).await;
    t.may_return(&agent, &t.alice).await;
    let welcome = returning(&t, &agent, (&t.alice, &t.a)).await;
    // Between the commit and the Welcome nothing is decided about what waits.
    assert!(agent.endpoint.next_dispatch().await.unwrap().is_none());
    agent.endpoint.dispatch(work).await.unwrap_err();
    agent.endpoint.accept_welcome(welcome).await.unwrap();
    t.released(&agent).await;
    common::confirm_growth(&agent, t.space).await;
    agent.endpoint.dispatch(work).await.unwrap();
    let tool = agent
        .endpoint
        .authorize_tool(work, "send".into(), Vec::new());
    tool.await.unwrap();
    assert_eq!(t.bob.endpoint.denial(work).await.unwrap(), None);
    t.close(vec![c, carols]).await;
}

/// A device of an agent missed a stop for good, and Alice lets it in again without a word of the one
/// it did read. It keeps to that one, and hands nothing out through a link (§12.1, §14.5).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_that_whoever_let_it_in_left_out_still_holds_an_agents_links() {
    let t = team(10_831).await;
    let agent = Member::enroll(&t.pki, 10_833, PrincipalKind::Agent).await;
    for member in [&t.alice, &t.bob] {
        introduce(member, &agent).await;
    }
    let c = t.connect(&agent).await;
    t.admit(&agent).await;
    t.confirmed(&agent).await;
    let names = ["link:create:L1", "declassify", "request:root"];
    let publishers = write("publishers", 0, &names, &[agent.principal]);
    t.role(RoleMutation::Create, publishers, &[&t.alice, &agent])
        .await;
    let link = || rtk_sdk::links::LinkCreate {
        space: t.space,
        level: rtk_links::LinkLevel::L1,
        verb: rtk_links::LinkVerb::Post,
        mode: rtk_links::RetrievalMode::Repeatable,
        messages: Vec::new(),
        expiry: t.pki.now().saturating_add(DurationMs::from_hours(2)),
        rights: Default::default(),
        paste: false,
        drop: Some(rtk_sdk::links::DropSpec {
            offer: None,
            uses: 1,
            secret_receiver: None,
        }),
        shortener: None,
        join: None,
        enroll: None,
    };
    let prepare = async || {
        let origin = "https://127.0.0.1:1".into();
        let prepared = agent.endpoint.prepare_link(link(), origin, None).await;
        prepared.map(drop).map_err(|error| error.outcome())
    };

    // Nobody else is left who could say more than Alice does.
    let alice = &t.alice.endpoint;
    let removal = alice.remove_device(t.space, t.bob.device).await;
    t.a.wait_accepted(removal.unwrap(), WAIT).await.unwrap();
    stop(&t, &t.alice, &t.a).await;
    t.caught_up(&[&agent]).await;
    c.close().await;
    let pause = AndonControl::PauseDispatch;
    let missed = alice.andon(t.space, AndonScope::Space, pause, true).await;
    let missed = missed.unwrap();
    let withheld = t.a.wait_accepted(missed, WAIT).await.unwrap();
    let epoch = alice.space_info(t.space).await.unwrap().epoch;
    let missed = alice.sent_ref(missed).await.unwrap();
    alice.burn_local(missed).await.unwrap();
    eventually(alice, || async {
        alice.space_info(t.space).await.unwrap().epoch > epoch
    })
    .await;
    deliver_altered(&t, &agent, &[withheld], withhold).await;

    let lie = FalseState {
        without_stops: true,
        ..Default::default()
    };
    alice.falsify_state(t.space, lie).await.unwrap();
    let c = t.connect(&agent).await;
    let welcome = returning(&t, &agent, (&t.alice, &t.a)).await;
    agent.endpoint.accept_welcome(welcome).await.unwrap();
    assert!(agent.endpoint.andons(t.space).await.unwrap().is_empty());
    assert_eq!(prepare().await, Err(Outcome::PolicyDenied));

    let lift = alice.andon(
        t.space,
        AndonScope::Space,
        AndonControl::StopExecution,
        false,
    );
    t.a.wait_accepted(lift.await.unwrap(), WAIT).await.unwrap();
    t.released(&agent).await;
    assert_eq!(prepare().await, Ok(()));
    t.close(vec![c]).await;
}

/// `member` changes the space's state and takes nothing from anybody by it. Returns where that was
/// sequenced.
async fn harmless(t: &Team, member: &Member) -> Seq {
    common::confirm_growth(member, t.space).await;
    let from = t.info_cursor(member).await;
    let (op, valid) = ("send".to_owned(), DurationMs::from_mins(30));
    let capability = member.endpoint.request_capability(t.space, op, valid);
    capability.await.unwrap();
    eventually(&member.endpoint, || async {
        t.info_cursor(member).await > from
    })
    .await;
    t.info_cursor(member).await
}

/// Everybody is honest. The host kept from Alice the control with which Bob certified his issuing key,
/// and he can restrict nobody. She asks for it all the same, because it is of the state. Whoever she lets in after that holds what Bob does. Where a commit came
/// first, she is let in again for it: only once a copy showed that it matters, and with her agents
/// going on all the while.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_harmless_gap_of_the_state_is_closed_and_stops_no_newcomer() {
    for (seed, overtaken) in [(11_001, false), (11_011, true)] {
        let clock = clock_at(-3 * 60 * 60 * 1000);
        let mut t = team_on(Pki::new(clock.clone()), seed).await;
        let hire = write("hire", 0, &["invite"], &[t.bob.principal]);
        t.role(RoleMutation::Create, hire, &[&t.alice, &t.bob])
            .await;
        let (erin, e) = person(&t, seed + 2, &[&t.alice, &t.bob]).await;
        t.admit(&erin).await;
        t.confirmed(&erin).await;
        let (dave, d) = person(&t, seed + 4, &[&t.alice, &t.bob, &erin]).await;
        t.admit(&dave).await;
        t.confirmed(&dave).await;
        t.caught_up(&[&t.alice, &t.bob, &erin, &dave]).await;
        let spare = t.alice_away(seed + 6).await;
        let missing = harmless(&t, &t.bob).await;
        t.caught_up(&[&dave]).await;
        d.close().await;
        deliver_altered(&t, &t.alice, &[missing], withhold).await;
        t.alice_back(spare).await;
        if overtaken {
            let removal = t.alice.endpoint.remove_device(t.space, erin.device).await;
            t.a.wait_accepted(removal.unwrap(), WAIT).await.unwrap();
            t.caught_up(&[&t.alice, &t.bob]).await;
            let early = t.alice.endpoint.rejoin_request(t.space, t.bob.principal);
            early.await.map(drop).unwrap_err();
        } else {
            let alice = &t.alice.endpoint;
            let info = alice.space_info(t.space).await.unwrap();
            let (_, message) = says(&t, (&t.alice, &t.a), info.main_thread).await;
            alice.burn_local(message).await.unwrap();
            eventually(alice, || async {
                alice.space_info(t.space).await.unwrap().epoch > info.epoch
            })
            .await;
        }
        t.ask(&[(&t.alice, &t.a)]).await;
        if overtaken {
            t.may_return(&t.alice, &t.bob).await;
            assert!(!t.held(&t.alice).await);
            let b = t.b.as_ref().unwrap();
            let welcome = returning(&t, &t.alice, (&t.bob, b)).await;
            t.alice.endpoint.accept_welcome(welcome).await.unwrap();
            // Only Dave could confirm what Bob handed her, and he is away.
            assert!(!t.is_confirmed(&t.alice).await);
            assert!(!t.held(&t.alice).await);
        }
        let d = t.connect(&dave).await;
        t.confirmed(&t.alice).await;
        eventually(&t.alice.endpoint, || async {
            t.digest(&t.alice).await == t.digest(&t.bob).await
        })
        .await;
        let (carol, c) = person(&t, seed + 3, &[&t.alice, &t.bob, &dave]).await;
        t.admit(&carol).await;
        t.confirmed(&carol).await;
        assert!(!t.held(&carol).await);
        t.caught_up(&[&t.alice, &t.bob, &carol]).await;
        for member in [&t.alice, &t.bob, &carol] {
            assert_eq!(t.state(member).await, SpaceState::Active);
        }
        t.close(vec![c, d, e]).await;
    }
}

/// Alice and Bob lack one control of Mallory's, which opened for nobody or came damaged, and Mallory is
/// gone. Alice lies to Carol. Bob lacks exactly what she says that she lacks, so nothing explains why
/// he holds something else.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_unreadable_message_hides_no_later_lie() {
    for (seed, damaged) in [(11_021, true), (11_031, false)] {
        let mut t = team(seed).await;
        let (mallory, m) = person(&t, seed + 2, &[&t.alice, &t.bob]).await;
        t.admit(&mallory).await;
        t.confirmed(&mallory).await;
        let (carol, c) = person(&t, seed + 3, &[&t.alice, &t.bob, &mallory]).await;
        let before = t.tightened_caller(&carol).await;
        t.caught_up(&[&t.alice, &t.bob, &mallory]).await;
        let spare = t.alice_away(seed + 6).await;
        t.away().await;
        let garbage = aside(&t, &mallory).await;
        let alter: fn(&mut Vec<u8>) = if damaged { damage } else { withhold };
        for member in [&t.alice, &t.bob] {
            deliver_altered(&t, member, &[garbage], alter).await;
        }
        t.alice_back(spare).await;
        m.close().await;
        let lie = false_roles(BTreeMap::from([("caller".to_owned(), before)]));
        t.alice.endpoint.falsify_state(t.space, lie).await.unwrap();
        t.admit(&carol).await;
        assert_eq!(t.decision(&carol, "call:start").await.unwrap(), None);
        t.back().await;
        t.contradicted(&carol).await;
        let reasons = carol.endpoint.contradictions(t.space).await.unwrap();
        assert_eq!(reasons, ["newcomer-state"]);
        t.close(vec![c]).await;
    }
}

/// Two members that say they lack the same are held to one state. So those who are honest must hold
/// one, however each came to lack it: Alice missed Mallory's control live, and so did Bob, whose
/// program started again since. Carol missed a role as well and read a copy of it late. Dave was let in
/// by Alice. Erin missed the role for good and was let in again by Alice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_lacks_the_same_holds_the_same_state_however_it_came_to_that() {
    let clock = clock_at(-3 * 60 * 60 * 1000);
    let mut t = team_on(Pki::new(clock.clone()), 11_101).await;
    let (mallory, m) = person(&t, 11_103, &[&t.alice, &t.bob]).await;
    t.admit(&mallory).await;
    t.confirmed(&mallory).await;
    let (carol, c) = person(&t, 11_104, &[&t.alice, &t.bob, &mallory]).await;
    t.admit(&carol).await;
    t.confirmed(&carol).await;
    let known = [&t.alice, &t.bob, &mallory, &carol];
    let (erin, e) = person(&t, 11_105, &known).await;
    t.admit(&erin).await;
    t.confirmed(&erin).await;
    t.caught_up(&[&t.alice, &t.bob, &mallory, &carol, &erin])
        .await;

    let spare = t.alice_away(11_108).await;
    t.away().await;
    c.close().await;
    e.close().await;
    let unread = harmless(&t, &mallory).await;
    let truth = t.digest(&mallory).await;
    m.close().await;
    for member in [&t.alice, &t.bob] {
        deliver_altered(&t, member, &[unread], withhold).await;
    }
    t.alice_back(spare).await;
    let role = write("later", 0, &["send"], &[t.bob.principal]);
    t.role(RoleMutation::Create, role, &[&t.alice]).await;
    let role = t.info_cursor(&t.alice).await;
    deliver_altered(&t, &carol, &[unread, role], withhold).await;
    deliver_altered(&t, &erin, &[unread, role], withhold).await;
    let c = t.connect(&carol).await;
    common::confirm_growth(&carol, t.space).await;
    t.ask(&[(&carol, &c)]).await;
    t.released(&carol).await;

    let known = [&t.alice, &t.bob, &mallory, &carol, &erin];
    let (dave, d) = person(&t, 11_106, &known).await;
    t.admit(&dave).await;
    let e = t.connect(&erin).await;
    t.asks_to_return(&erin, &t.alice).await;
    let welcome = returning(&t, &erin, (&t.alice, &t.a)).await;
    erin.endpoint.accept_welcome(welcome).await.unwrap();
    t.back().await;
    t.caught_up(&[&t.bob]).await;
    t.away().await;
    t.bob.reopen(&t.pki).await;
    t.back().await;

    for member in [&dave, &erin] {
        t.confirmed(member).await;
    }
    let all = [&t.alice, &t.bob, &carol, &dave, &erin];
    t.caught_up(&all).await;
    let expected = t.digest(&t.alice).await;
    assert_ne!(expected, truth, "what they lack makes a difference");
    for member in all {
        assert_eq!(t.digest(member).await, expected);
        assert_eq!(t.state(member).await, SpaceState::Active);
    }
    // Whoever comes next hears it from several of them.
    let known = [&t.alice, &t.bob, &mallory, &carol, &dave, &erin];
    let (frank, f) = person(&t, 11_107, &known).await;
    t.admit(&frank).await;
    t.confirmed(&frank).await;
    t.caught_up(&all).await;
    for member in all.into_iter().chain([&frank]) {
        assert_eq!(t.digest(member).await, t.digest(&t.alice).await);
        assert_eq!(t.state(member).await, SpaceState::Active);
    }
    t.close(vec![c, d, e, f]).await;
}

/// The host damaged a control of Erin's for Bob and Dave alone, and she is gone. Alice, who read it, lets
/// Carol in and hands over the truth. They hold something else than Carol does, and name what they lack:
/// nobody is accused and nobody stops. They are let in again, and once Erin is back all are sure.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_honest_admitter_is_not_accused_by_those_who_lack_a_control() {
    let clock = clock_at(-3 * 60 * 60 * 1000);
    let mut t = team_on(Pki::new(clock.clone()), 11_121).await;
    let (dave, d) = person(&t, 11_123, &[&t.alice, &t.bob]).await;
    t.admit(&dave).await;
    t.confirmed(&dave).await;
    let (erin, e) = person(&t, 11_125, &[&t.alice, &t.bob, &dave]).await;
    t.admit(&erin).await;
    t.confirmed(&erin).await;
    t.caught_up(&[&t.alice, &t.bob, &dave, &erin]).await;
    t.away().await;
    d.close().await;
    let damaged = harmless(&t, &erin).await;
    t.caught_up(&[&t.alice]).await;
    e.close().await;
    for member in [&t.bob, &dave] {
        deliver_altered(&t, member, &[damaged], damage).await;
    }
    let (carol, c) = person(&t, 11_124, &[&t.alice, &t.bob, &dave, &erin]).await;
    t.admit(&carol).await;
    t.back().await;
    let d = t.connect(&dave).await;
    let all = [&t.alice, &t.bob, &carol, &dave];
    t.caught_up(&all).await;
    assert!(!t.is_confirmed(&carol).await);
    for member in all {
        assert_eq!(t.state(member).await, SpaceState::Active);
    }

    clock.advance(DurationMs::from_mins(30));
    t.sees_what_is_current(&[&t.alice, &t.bob, &dave, &carol])
        .await;
    for member in [&t.bob, &dave] {
        // Three of the four others answer the first question, drawn by a digest, and Alice alone holds
        // what is missing. The next question reaches them all.
        t.works_it_out(&clock, &[member], async || {
            let asked = member.endpoint.rejoin_request(t.space, t.alice.principal);
            asked.await.is_ok()
        })
        .await;
        t.sees_what_is_current(&[&t.alice, &t.bob, &dave, &carol])
            .await;
        t.may_return(member, &t.alice).await;
        let welcome = returning(&t, member, (&t.alice, &t.a)).await;
        member.endpoint.accept_welcome(welcome).await.unwrap();
    }
    let e = t.connect(&erin).await;
    t.works_it_out(&clock, &all, async || {
        let mut sure = true;
        for member in all {
            sure &= t.is_confirmed(member).await && !t.held(member).await;
        }
        sure
    })
    .await;
    for member in all {
        assert_eq!(t.state(member).await, SpaceState::Active);
        assert_eq!(t.digest(member).await, t.digest(&t.alice).await);
    }
    t.close(vec![c, d, e]).await;
}

/// Zoe says something that Alice, Bob and Dave never read, and is gone. Alice lets Carol in and keeps
/// to herself that she lacks it. Bob and Dave name it. That they hold what Carol was handed shows her
/// only that they lack it too: she is not sure of anything, and her agents wait. Then Zoe, who lacks
/// nothing, holds the same as well.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agreement_of_those_who_lack_what_the_admitter_hid_settles_nothing() {
    let clock = clock_at(-3 * 60 * 60 * 1000);
    let mut t = team_on(Pki::new(clock.clone()), 11_141).await;
    let (dave, d) = person(&t, 11_143, &[&t.alice, &t.bob]).await;
    t.admit(&dave).await;
    t.confirmed(&dave).await;
    let (zoe, z) = person(&t, 11_144, &[&t.alice, &t.bob, &dave]).await;
    t.admit(&zoe).await;
    t.confirmed(&zoe).await;
    t.caught_up(&[&t.alice, &t.bob, &dave, &zoe]).await;
    let spare = t.alice_away(11_148).await;
    t.away().await;
    d.close().await;
    let hidden = aside(&t, &zoe).await;
    z.close().await;
    for member in [&t.alice, &t.bob, &dave] {
        deliver_altered(&t, member, &[hidden], withhold).await;
    }
    t.alice_back(spare).await;
    let lie = FalseState {
        gaps: Some(BTreeSet::new()),
        ..Default::default()
    };
    t.alice.endpoint.falsify_state(t.space, lie).await.unwrap();
    let (carol, c) = person(&t, 11_145, &[&t.alice, &t.bob, &dave, &zoe]).await;
    t.admit(&carol).await;
    assert!(!t.held(&carol).await);
    t.back().await;
    let d = t.connect(&dave).await;
    for _ in 0..3 {
        t.caught_up(&[&t.bob, &dave, &carol]).await;
        for member in [&t.bob, &dave, &carol] {
            member.endpoint.request_state_confirmations().await.unwrap();
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        clock.advance(DurationMs::from_mins(6));
    }
    t.caught_up(&[&t.bob, &dave, &carol]).await;
    assert!(!t.is_confirmed(&carol).await);
    assert!(t.held(&carol).await);
    assert_eq!(t.state(&carol).await, SpaceState::Active);
    assert_eq!(t.digest(&carol).await, t.digest(&t.bob).await);

    let z = t.connect(&zoe).await;
    let settled = async || t.is_confirmed(&carol).await && !t.held(&carol).await;
    t.works_it_out(&clock, &[&t.bob, &dave, &carol, &zoe], settled)
        .await;
    assert_eq!(t.state(&carol).await, SpaceState::Active);
    t.close(vec![c, d, z]).await;
}

/// The same, and Alice also hands over a role that Bob and Dave know to have been tightened. They name
/// what they lack, which could explain the difference as well. Until Zoe is back Carol can tell no
/// more than that something is wrong, and her agents wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lie_that_only_those_who_lack_something_notice_holds_the_newcomers_agents() {
    let mut t = team(11_161).await;
    let (dave, d) = person(&t, 11_163, &[&t.alice, &t.bob]).await;
    t.admit(&dave).await;
    t.confirmed(&dave).await;
    let (zoe, z) = person(&t, 11_164, &[&t.alice, &t.bob, &dave]).await;
    t.admit(&zoe).await;
    t.confirmed(&zoe).await;
    let (carol, c) = person(&t, 11_165, &[&t.alice, &t.bob, &dave, &zoe]).await;
    let before = t.tightened_caller(&carol).await;
    t.caught_up(&[&t.alice, &t.bob, &dave, &zoe]).await;
    let spare = t.alice_away(11_168).await;
    t.away().await;
    d.close().await;
    let hidden = aside(&t, &zoe).await;
    z.close().await;
    for member in [&t.alice, &t.bob, &dave] {
        deliver_altered(&t, member, &[hidden], withhold).await;
    }
    t.alice_back(spare).await;
    let lie = FalseState {
        gaps: Some(BTreeSet::new()),
        ..false_roles(BTreeMap::from([("caller".to_owned(), before)]))
    };
    t.alice.endpoint.falsify_state(t.space, lie).await.unwrap();
    t.admit(&carol).await;
    t.back().await;
    let d = t.connect(&dave).await;
    eventually(&carol.endpoint, || async { t.held(&carol).await }).await;
    assert!(!t.is_confirmed(&carol).await);
    assert_eq!(t.state(&carol).await, SpaceState::Active);

    let z = t.connect(&zoe).await;
    t.contradicted(&carol).await;
    t.close(vec![c, d, z]).await;
}

/// Mallory may only send. Ten times it sends something that opens for nobody, somebody starts a new
/// epoch, and it swears that it lacks nothing and holds another state. Bob cannot tell, and asks to be
/// let in again, rarer each time. He goes on meanwhile, and so do his agents.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ten_claims_of_another_state_do_not_cause_ten_returns() {
    // MLS judges a KeyPackage's lifetime by the machine's clock, so this one may not run ahead.
    let clock = clock_at(-9 * 60 * 60 * 1000);
    let mut t = team_on(Pki::new(clock.clone()), 11_181).await;
    let (mallory, m) = person(&t, 11_183, &[&t.alice, &t.bob]).await;
    t.admit(&mallory).await;
    t.confirmed(&mallory).await;
    let extra = write("extra", 0, &["send"], &[mallory.principal]);
    t.role(RoleMutation::Create, extra, &[&t.alice, &t.bob, &mallory])
        .await;
    let policy = t.bob.endpoint.managed_policy(t.space).await.unwrap();
    let forged = policy.roles["extra"].clone();
    let lie = false_roles(BTreeMap::from([("forged".to_owned(), forged)]));
    mallory.endpoint.falsify_state(t.space, lie).await.unwrap();
    let all = [&t.alice, &t.bob, &mallory];
    t.caught_up(&all).await;
    let mut returns = Vec::new();
    for round in 0..10 {
        let spare = t.alice_away(11_190 + round).await;
        t.away().await;
        let garbage = aside(&t, &mallory).await;
        for member in [&t.alice, &t.bob] {
            deliver_altered(&t, member, &[garbage], damage).await;
        }
        t.alice_back(spare).await;
        t.back().await;
        let epoch = t.alice.endpoint.space_info(t.space).await.unwrap().epoch;
        let said = t.alice.endpoint.space_info(t.space).await.unwrap();
        for member in [&t.alice, &t.bob, &mallory] {
            common::confirm_growth(member, t.space).await;
        }
        let said = t
            .alice
            .endpoint
            .send_text(t.space, said.main_thread, "soon gone".into())
            .await
            .unwrap();
        t.a.wait_accepted(said, WAIT).await.unwrap();
        let said = t.alice.endpoint.sent_ref(said).await.unwrap();
        t.alice.endpoint.burn_local(said).await.unwrap();
        eventually(&t.alice.endpoint, || async {
            t.alice.endpoint.space_info(t.space).await.unwrap().epoch > epoch
        })
        .await;
        t.caught_up(&[&t.alice, &t.bob, &mallory]).await;
        let sworn = t.digest(&mallory).await;
        let sworn = t.send_raw(&mallory, ANCHOR, sworn).await;
        m.wait_accepted(sworn, WAIT).await.unwrap();
        t.caught_up(&[&t.alice, &t.bob]).await;
        t.sees_what_is_current(&[&t.alice, &t.bob, &mallory]).await;
        let asked = t.bob.endpoint.rejoin_request(t.space, t.alice.principal);
        match asked.await {
            Ok(_) => {
                let welcome = returning(&t, &t.bob, (&t.alice, &t.a)).await;
                t.bob.endpoint.accept_welcome(welcome).await.unwrap();
                returns.push(round);
            }
            Err(refused) => assert_eq!(refused.outcome(), Outcome::PolicyDenied),
        }
        for member in [&t.alice, &t.bob] {
            assert!(!t.held(member).await);
            assert_eq!(t.state(member).await, SpaceState::Active);
        }
        clock.advance(DurationMs::from_mins(30));
    }
    // At once, then after an hour, after two more, and next after four.
    assert_eq!(returns, [0, 2, 6]);
    t.close(vec![m]).await;
}

/// Mallory lacks nothing, asks for forty roles of Alice's, and asks again at once. A few members answer
/// beside her, and each hands out so many copies within an hour and no more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_question_is_answered_by_few_and_within_bounds() {
    let t = team(11_041).await;
    let mut others = Vec::new();
    let mut clients = Vec::new();
    for n in 0..5 {
        let known: Vec<_> = [&t.alice, &t.bob].into_iter().chain(&others).collect();
        let (other, client) = person(&t, 11_043 + n, &known).await;
        t.admit(&other).await;
        t.confirmed(&other).await;
        others.push(other);
        clients.push(client);
    }
    let (mallory, m) = (&others[0], &clients[0]);
    let all: Vec<_> = [&t.alice, &t.bob].into_iter().chain(&others).collect();
    t.caught_up(&all).await;
    let from = t.info_cursor(&t.alice).await;
    for n in 0..40 {
        let role = write(&format!("role{n}"), 0, &["send"], &[]);
        t.role(RoleMutation::Create, role, &[&t.alice]).await;
    }
    t.caught_up(&all).await;
    for member in &all {
        common::confirm_growth(member, t.space).await;
    }
    #[derive(serde::Serialize)]
    struct Question {
        lacks: BTreeSet<Seq>,
    }
    let before = t.broker.log(t.space).await.len();
    for _ in 0..4 {
        let question = Question {
            lacks: (from.0 + 1..=from.0 + 40).map(Seq).collect(),
        };
        let body = rtk_codec::to_vec(&question).unwrap();
        let id = t.send_raw(mallory, "rtk-sdk.missed-controls/1", body).await;
        m.wait_accepted(id, WAIT).await.unwrap();
    }
    // Until nobody says anything more.
    let mut last = 0;
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        let now = t.broker.log(t.space).await.len();
        if now == last {
            break;
        }
        last = now;
    }
    let mut answers = BTreeMap::new();
    let copy = rtk_proto::Audience::Principals([mallory.principal].into());
    for item in t.broker.log(t.space).await.iter().skip(before) {
        let header = &item.header.statement;
        if header.audience == copy {
            *answers.entry(header.sender_device).or_insert(0u32) += 1;
        }
    }
    assert_eq!(answers.get(&t.alice.device), Some(&32), "she sent them");
    assert!((3..=4).contains(&answers.len()), "{answers:?}");
    assert!(answers.values().all(|copies| *copies <= 32), "{answers:?}");
    t.close(clients).await;
}

/// The host kept forty roles from Bob, more than Alice hands anybody within an hour. He gets them all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_lacks_more_than_one_hour_brings_gets_it_all_in_the_end() {
    let clock = clock_at(-5 * 60 * 60 * 1000);
    let mut t = team_on(Pki::new(clock.clone()), 11_061).await;
    t.away().await;
    let from = t.info_cursor(&t.bob).await;
    for n in 0..40 {
        let role = write(&format!("role{n}"), 0, &["send"], &[]);
        t.role(RoleMutation::Create, role, &[&t.alice]).await;
    }
    let to = t.info_cursor(&t.alice).await;
    let missing: Vec<_> = (from.0 + 1..=to.0).map(Seq).collect();
    deliver_altered(&t, &t.bob, &missing, withhold).await;
    t.back().await;
    assert!(t.held(&t.bob).await);
    let handed = async || {
        let log = t.broker.log(t.space).await;
        let later = log.iter().filter(|i| i.annotation.statement.seq > to);
        let hers = |i: &&rtk_proto::Deliver| i.header.statement.sender_device == t.alice.device;
        later.filter(hers).count()
    };
    let whole = async || !t.held(&t.bob).await;
    for _ in 0..20 {
        t.bob.endpoint.request_state_confirmations().await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        t.caught_up(&[&t.alice, &t.bob]).await;
    }
    assert!(!whole().await);
    assert_eq!(handed().await, 32);
    clock.advance(DurationMs::from_mins(60));
    t.works_it_out(&clock, &[&t.bob], whole).await;
    t.agree(&[&t.alice, &t.bob]).await;
    t.close(vec![]).await;
}

/// A host sequences a header that nobody signed. Nobody can tell whose word is missing there, and no
/// later word ends that. Members go on quoting each other. What would leave the space waits. Where a
/// member did sign the header, its words are not quoted either
/// ([`what_an_ordinary_member_took_back_holds_what_it_gave_before`]).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forged_header_holds_back_what_leaves_the_space_and_no_quote() {
    let t = team(11_071).await;
    let both = [&t.alice, &t.bob];
    let alice = &t.alice.endpoint;
    for member in both {
        common::confirm_growth(member, t.space).await;
    }
    let within = alice.publish_derivative_consent(t.space, rtk_proto::DerivativeValue::WithinSpace);
    t.a.wait_accepted(within.await.unwrap(), WAIT)
        .await
        .unwrap();
    let widening = alice.derivative_widening(t.space, rtk_proto::DerivativeValue::Allow);
    let statement = rtk_proto::ControllerStatement {
        principal: t.alice.principal,
        body: widening.await.unwrap(),
        signed_at: alice.now(),
    };
    let keys = common::controller_keys(t.alice.principal);
    let keys: Vec<_> = keys.iter().collect();
    let decision = rtk_proto::SignedControllerStatement::sign_ed25519(statement, &keys);
    let widened = alice.widen_derivative_consent(decision.unwrap()).await;
    t.a.wait_accepted(widened.unwrap(), WAIT).await.unwrap();
    let thread = alice.space_info(t.space).await.unwrap().main_thread;
    let words = |text: &str| {
        Payload::Text(rtk_proto::TextPayload {
            text: text.into(),
            supersedes: None,
        })
    };
    let mut open = Compose::new(t.space, thread, words("said by Alice"));
    open.derivative_policy.snapshot = rtk_proto::DerivativeValue::Allow;
    let said = alice.send(open).await.unwrap();
    t.a.wait_accepted(said, WAIT).await.unwrap();
    let said = alice.sent_ref(said).await.unwrap();
    t.caught_up(&both).await;
    let quotes = async || {
        let excerpt = rtk_proto::Excerpt::Text("said".into());
        let mut compose = Compose::new(t.space, thread, words("as you said"));
        compose.reply_to = Some(said);
        compose.quote = Some(rtk_proto::Quote {
            excerpt_digest: rtk_sdk::excerpt_digest(&excerpt).unwrap(),
            excerpt,
        });
        t.bob.endpoint.send(compose).await.map(drop)
    };
    let leaves = async || {
        let link = rtk_policy::LinkRequest::default();
        let looked = t
            .bob
            .endpoint
            .preflight_link_inputs(t.space, vec![said], link);
        looked.await.unwrap().author_allows
    };
    quotes().await.unwrap();
    assert!(leaves().await);

    let mut header = t.broker.log(t.space).await[0].header.clone();
    header.statement.kind = rtk_types::Kind::Control;
    header.statement.request_id = rtk_types::RequestId::from_bytes([9; 16]);
    t.broker.sequence_header(t.space, header).await;
    t.caught_up(&both).await;
    assert!(t.held(&t.bob).await, "it may have been a stop");
    quotes().await.unwrap();
    assert!(!leaves().await);
    t.close(vec![]).await;
}

/// Bob lacks a control that took nothing from anybody and is let in again for it. He reads nothing from
/// that commit on until a Welcome comes, and it never does: Alice is lost before she hands it over, or
/// Mallory keeps it. Alice raises a stop. Mallory lets him in once more and leaves the stop out, in the
/// last case also with a gap that is not there. Whatever Bob knew at the first commit, he cannot tell
/// what came after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_after_the_commit_that_lets_a_device_in_again_does_not_stay_hidden() {
    for (seed, kept, invented) in [
        (11_201, false, false),
        (11_211, true, false),
        (11_221, true, true),
    ] {
        let clock = clock_at(-9 * 60 * 60 * 1000);
        let mut t = team_on(Pki::new(clock.clone()), seed).await;
        let (mallory, m) = person(&t, seed + 2, &[&t.alice, &t.bob]).await;
        t.admit(&mallory).await;
        t.confirmed(&mallory).await;
        let (erin, e) = person(&t, seed + 3, &[&t.alice, &t.bob, &mallory]).await;
        t.admit(&erin).await;
        t.confirmed(&erin).await;
        let hire = write("hire", 0, &["invite"], &[mallory.principal]);
        t.role(
            RoleMutation::Create,
            hire,
            &[&t.alice, &t.bob, &mallory, &erin],
        )
        .await;
        t.away().await;
        let missing = harmless(&t, &erin).await;
        deliver_altered(&t, &t.bob, &[missing], withhold).await;
        t.back().await;
        let removal = t.alice.endpoint.remove_device(t.space, erin.device).await;
        t.a.wait_accepted(removal.unwrap(), WAIT).await.unwrap();
        t.caught_up(&[&t.alice, &t.bob, &mallory]).await;
        t.ask(&[(&t.bob, t.b.as_ref().unwrap())]).await;
        t.may_return(&t.bob, &t.alice).await;
        assert!(!t.held(&t.bob).await);

        let (first, client) = if kept {
            (&mallory, &m)
        } else {
            (&t.alice, &t.a)
        };
        let request = t.bob.endpoint.rejoin_request(t.space, first.principal);
        let pending = first.endpoint.readmit(request.await.unwrap()).await;
        let commit = pending.unwrap().commit;
        client.wait_accepted(commit, WAIT).await.unwrap();
        t.contradicted(&t.bob).await;
        stop(&t, &t.alice, &t.a).await;
        t.caught_up(&[&t.alice, &mallory]).await;
        let spare = t.alice_away(seed + 6).await;
        let lie = FalseState {
            without_stops: true,
            gaps: invented.then(|| BTreeSet::from([Seq(1)])),
            ..Default::default()
        };
        mallory.endpoint.falsify_state(t.space, lie).await.unwrap();
        let welcome = returning(&t, &t.bob, (&mallory, &m)).await;
        t.bob.endpoint.accept_welcome(welcome).await.unwrap();
        t.caught_up(&[&t.bob]).await;
        assert!(t.bob.endpoint.andons(t.space).await.unwrap().is_empty());
        assert!(!t.is_confirmed(&t.bob).await);
        assert!(t.held(&t.bob).await);

        t.alice_back(spare).await;
        if invented {
            // What Mallory named may explain why Alice holds another state. He takes hers in time.
            // Let Alice see the admission, then pass the first return's one-hour
            // cooldown without fitting sixty feed refreshes into the polling timeout.
            t.caught_up(&[&t.alice, &t.bob]).await;
            clock.advance(DurationMs::from_hours(1));
            t.sees_what_is_current(&[&t.alice, &t.bob]).await;
            t.may_return(&t.bob, &t.alice).await;
            assert!(t.held(&t.bob).await);
            let welcome = returning(&t, &t.bob, (&t.alice, &t.a)).await;
            t.bob.endpoint.accept_welcome(welcome).await.unwrap();
            assert_eq!(t.bob.endpoint.andons(t.space).await.unwrap().len(), 1);
        } else {
            t.contradicted(&t.bob).await;
        }
        t.close(vec![m, e]).await;
    }
}

/// Whether `holder` is among the three that answer the admission at `seq` unasked, beside `others`.
fn answers_unasked(t: &Team, seq: Seq, holder: &Member, others: &[&Member]) -> bool {
    let rank = |member: &Member| {
        let of = (t.space, seq, member.principal);
        rtk_proto::tagged_digest("ratatoskr.sdk.state-answering", &of).unwrap()
    };
    let own = rank(holder);
    others.iter().filter(|other| rank(other) < own).count() < 3
}

/// Mallory may only send. Alice and Bob lack something of Mallory's that opens for nobody and is no
/// stop, and Alice says so to Carol. Mallory swears to the true state and names a control that nobody
/// lacks. Whoever was to answer Carol unasked is away for good. Bob is there, and lacks no more than
/// Alice said: once Carol asks, his word ends what Mallory's began.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_doubt_ends_by_the_word_of_any_member_that_lacks_only_what_was_said() {
    #[derive(serde::Serialize, serde::Deserialize)]
    struct Stated {
        named: BTreeSet<Seq>,
        more: bool,
    }
    #[derive(serde::Serialize, serde::Deserialize)]
    struct Anchor {
        epoch: u64,
        digest: [u8; 32],
        missed: Stated,
    }
    let clock = clock_at(-3 * 60 * 60 * 1000);
    let mut t = team_on(Pki::new(clock.clone()), 11_231).await;
    let (mallory, m) = person(&t, 11_233, &[&t.alice, &t.bob]).await;
    t.admit(&mallory).await;
    t.confirmed(&mallory).await;
    let mut absent: Vec<Member> = Vec::new();
    let mut clients = Vec::new();
    for n in 0..8 {
        let known = all_of(&t, &mallory, &absent);
        let (member, client) = person(&t, 11_241 + n, &known).await;
        t.admit(&member).await;
        t.confirmed(&member).await;
        absent.push(member);
        clients.push(client);
    }
    t.caught_up(&all_of(&t, &mallory, &absent)).await;
    for client in clients {
        client.close().await;
    }
    let spare = t.alice_away(11_237).await;
    t.away().await;
    common::confirm_growth(&mallory, t.space).await;
    let garbage = aside(&t, &mallory).await;
    for member in [&t.alice, &t.bob] {
        deliver_altered(&t, member, &[garbage], damage).await;
    }
    t.alice_back(spare).await;
    t.back().await;
    t.caught_up(&[&t.alice, &t.bob, &mallory]).await;
    // Mallory's program would say what is true.
    m.close().await;
    // Where the admission is sequenced decides who answers it unasked. It is tried until neither Bob nor
    // Mallory does.
    let mut found = None;
    for n in 0..8 {
        let (carol, c) = person(&t, 11_251 + n, &all_of(&t, &mallory, &absent)).await;
        t.away().await;
        let seq = t.admit(&carol).await;
        t.back().await;
        let beside = |other| -> Vec<&Member> { absent.iter().chain([other]).collect() };
        if !answers_unasked(&t, seq, &t.bob, &beside(&mallory))
            && !answers_unasked(&t, seq, &mallory, &beside(&t.bob))
        {
            found = Some((carol, c));
            break;
        }
        let removal = t.alice.endpoint.remove_device(t.space, carol.device);
        let removal = removal.await.unwrap();
        t.a.wait_accepted(removal, WAIT).await.unwrap();
        t.caught_up(&[&t.alice, &t.bob]).await;
        c.close().await;
    }
    let (carol, c) = found.expect("an admission that neither of them answers unasked");
    t.caught_up(&[&t.bob, &carol]).await;
    assert!(!t.is_confirmed(&carol).await && !t.held(&carol).await);

    let m = t.connect(&mallory).await;
    t.caught_up(&[&mallory]).await;
    let mut word: Anchor = rtk_codec::from_slice(&t.digest(&mallory).await).unwrap();
    word.missed.named = BTreeSet::from([Seq(1)]);
    let word = rtk_codec::to_vec(&word).unwrap();
    let word = t.send_raw(&mallory, ANCHOR, word).await;
    m.wait_accepted(word, WAIT).await.unwrap();
    m.close().await;
    t.caught_up(&[&t.alice, &t.bob, &carol]).await;
    assert!(t.held(&carol).await);

    // The first she asks may all be away. Four times as many answer each further time.
    let end = clock.now().saturating_add(DurationMs::from_mins(60));
    while !t.is_confirmed(&carol).await && clock.now() < end {
        carol.endpoint.request_state_confirmations().await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        t.caught_up(&[&t.alice, &t.bob, &carol]).await;
        clock.advance(DurationMs::from_mins(5));
    }
    assert!(t.is_confirmed(&carol).await);
    assert!(!t.held(&carol).await);
    t.close(vec![c]).await;
}
fn all_of<'a>(t: &'a Team, mallory: &'a Member, others: &'a [Member]) -> Vec<&'a Member> {
    [&t.alice, &t.bob, mallory]
        .into_iter()
        .chain(others)
        .collect()
}

/// Everybody is honest. Alice lacks what Bob did, which took nothing from anybody, and he is away. She
/// lets Carol in before anybody could give her a copy. So Carol was handed another state than Bob
/// holds. When he speaks she asks for a handoff covering the disclosed gap.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_asks_its_admitter_for_a_state_covering_the_disclosed_gap() {
    let clock = clock_at(-3 * 60 * 60 * 1000);
    let mut t = team_on(Pki::new(clock.clone()), 11_261).await;
    let spare = t.alice_away(11_266).await;
    let missing = harmless(&t, &t.bob).await;
    t.away().await;
    deliver_altered(&t, &t.alice, &[missing], withhold).await;
    t.alice_back(spare).await;
    let (carol, c) = carol_of(&t, 11_263).await;
    t.admit(&carol).await;
    assert_ne!(t.digest(&t.alice).await, t.digest(&t.bob).await);
    t.back().await;
    t.contradicted(&carol).await;
    let reasons = carol.endpoint.contradictions(t.space).await.unwrap();
    assert_eq!(reasons, ["missing-control"]);
    let asked = carol
        .endpoint
        .rejoin_request(t.space, t.alice.principal)
        .await
        .unwrap();
    assert_eq!(asked.missing, Some(missing));
    let early = t.alice.endpoint.readmit(asked).await;
    assert_eq!(
        early.map(drop).unwrap_err().outcome(),
        Outcome::PolicyInputStale
    );
    // Alice comes back through Bob, and holds what he does.
    common::confirm_growth(&t.bob, t.space).await;
    t.ask(&[(&t.alice, &t.a)]).await;
    eventually(&t.alice.endpoint, || async {
        let asked = t.alice.endpoint.rejoin_request(t.space, t.bob.principal);
        asked.await.is_ok()
    })
    .await;
    let hire = write("hire", 0, &["invite"], &[t.bob.principal]);
    t.role(RoleMutation::Create, hire, &[&t.alice, &t.bob])
        .await;
    let b = t.b.as_ref().unwrap();
    let welcome = returning(&t, &t.alice, (&t.bob, b)).await;
    t.alice.endpoint.accept_welcome(welcome).await.unwrap();

    t.confirmed(&t.alice).await;
    t.caught_up(&[&t.alice, &t.bob]).await;
    let welcome = returning(&t, &carol, (&t.alice, &t.a)).await;
    carol.endpoint.accept_welcome(welcome).await.unwrap();
    t.confirmed(&carol).await;
    assert!(!t.held(&carol).await);
    t.caught_up(&[&t.alice, &t.bob, &carol]).await;
    assert_eq!(t.digest(&carol).await, t.digest(&t.bob).await);
    for (member, client) in [
        (&t.alice, &t.a),
        (&t.bob, t.b.as_ref().unwrap()),
        (&carol, &c),
    ] {
        t.people_go_on(&[(member, client)]).await;
    }
    t.close(vec![c]).await;
}

/// Bob went without more controls of Mallory's than one question names, and then without what may have
/// been a stop. He asks for that one first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_may_have_been_a_stop_is_asked_for_before_everything_else() {
    let mut t = team(11_271).await;
    let (mallory, m) = person(&t, 11_273, &[&t.alice, &t.bob]).await;
    t.admit(&mallory).await;
    t.confirmed(&mallory).await;
    t.caught_up(&[&t.alice, &t.bob, &mallory]).await;
    common::confirm_growth(&mallory, t.space).await;
    let from = t.info_cursor(&t.bob).await;
    t.away().await;
    let mut last = None;
    for _ in 0..257 {
        last = Some(t.send_raw(&mallory, "rtk-sdk.nothing/1", vec![]).await);
    }
    m.wait_accepted(last.unwrap(), WAIT * 4).await.unwrap();
    let hidden = stop(&t, &t.alice, &t.a).await;
    let missed: Vec<_> = (from.0 + 1..=hidden.0).map(Seq).collect();
    deliver_altered(&t, &t.bob, &missed, withhold).await;
    assert!(t.held(&t.bob).await);
    assert!(t.bob.endpoint.andons(t.space).await.unwrap().is_empty());
    t.back().await;
    t.ask(&[(&t.bob, t.b.as_ref().unwrap())]).await;
    eventually(&t.bob.endpoint, || async {
        t.bob.endpoint.andons(t.space).await.unwrap().len() == 1
    })
    .await;
    assert!(!t.held(&t.bob).await, "he knows the stop now");
    t.close(vec![m]).await;
}

/// An agent went without more controls of Bob's than one question names. Nobody answers for them,
/// because they leave nothing behind. After them Bob, who may stop nobody, restricted what he had asked
/// for. A later question asks for that as well.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_stands_behind_a_full_question_is_asked_for_with_a_later_one() {
    let clock = clock_at(-3 * 60 * 60 * 1000);
    let (t, agent, c, (_, request)) = asked_on(Pki::new(clock.clone()), 11_281).await;
    c.close().await;
    let from = t.info_cursor(&agent).await;
    let b = t.b.as_ref().unwrap();
    let mut last = None;
    for _ in 0..257 {
        last = Some(t.send_raw(&t.bob, "rtk-sdk.nothing/1", vec![]).await);
    }
    b.wait_accepted(last.unwrap(), WAIT * 4).await.unwrap();
    let limit = rtk_policy::Constraint::NoExternalEffects;
    let hidden = forbid(&t, (&t.bob, b), request, &limit).await;
    let missed: Vec<_> = (from.0 + 1..=hidden.0).map(Seq).collect();
    deliver_altered(&t, &agent, &missed, withhold).await;
    assert!(!t.held(&agent).await, "he may restrict nobody else");
    let known = async || {
        let known = agent.endpoint.inherited_constraints(t.space, request).await;
        known.unwrap().as_set().contains(&limit)
    };
    assert!(!known().await);
    let c = t.connect(&agent).await;
    t.works_it_out(&clock, &[&agent], known).await;
    t.close(vec![c]).await;
}

/// Bob went without a restriction that Dave put on a request, which is nothing of the state. After a
/// commit Mallory swears that it lacks nothing and holds another state. That may be a reason to be let
/// in again. Dave's copy still tells Bob what they restricted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_copy_counts_whatever_somebody_swore_before_it_came() {
    let mut t = team(11_281).await;
    let (mallory, m) = person(&t, 11_283, &[&t.alice, &t.bob]).await;
    t.admit(&mallory).await;
    t.confirmed(&mallory).await;
    let (dave, d) = person(&t, 11_284, &[&t.alice, &t.bob, &mallory]).await;
    t.admit(&dave).await;
    t.confirmed(&dave).await;
    let (erin, e) = person(&t, 11_285, &[&t.alice, &t.bob, &mallory, &dave]).await;
    t.admit(&erin).await;
    t.confirmed(&erin).await;
    let extra = write("extra", 0, &["send"], &[mallory.principal]);
    t.role(RoleMutation::Create, extra, &[&t.alice, &t.bob, &mallory])
        .await;
    let policy = t.bob.endpoint.managed_policy(t.space).await.unwrap();
    let forged = policy.roles["extra"].clone();
    let lie = false_roles(BTreeMap::from([("forged".to_owned(), forged)]));
    mallory.endpoint.falsify_state(t.space, lie).await.unwrap();
    let all = [&t.alice, &t.bob, &mallory, &dave, &erin];
    t.caught_up(&all).await;
    for member in [&t.alice, &t.bob, &mallory, &dave] {
        common::confirm_growth(member, t.space).await;
    }
    let thread = dave.endpoint.space_info(t.space).await.unwrap().main_thread;
    let op = "send".to_owned();
    let lifetime = DurationMs::from_mins(30);
    let capability = dave
        .endpoint
        .request_capability(t.space, op.clone(), lifetime);
    let spec = rtk_sdk::RequestSpec {
        space: t.space,
        thread,
        op,
        args: Vec::new(),
        capability: capability.await.unwrap(),
        deadline: dave
            .endpoint
            .now()
            .saturating_add(DurationMs::from_hours(1)),
        parent: None,
        audience: rtk_proto::Audience::ThreadSubscribers,
        wake: rtk_types::WakeLevel::None,
        wake_targets: Default::default(),
    };
    let (asked, request) = dave.endpoint.request(spec).await.unwrap();
    d.wait_accepted(asked, WAIT).await.unwrap();
    t.caught_up(&all).await;
    e.close().await;

    // Nobody but Mallory read this, so nobody else is held to what Mallory swears.
    let spare = t.alice_away(11_288).await;
    t.away().await;
    d.close().await;
    let garbage = aside(&t, &mallory).await;
    for member in [&t.alice, &t.bob, &dave] {
        deliver_altered(&t, member, &[garbage], damage).await;
    }
    t.alice_back(spare).await;
    let d = t.connect(&dave).await;
    let limit = rtk_policy::Constraint::NoExternalEffects;
    let less = dave
        .endpoint
        .add_request_constraints(t.space, request, [limit.clone()].into());
    let less = d.wait_accepted(less.await.unwrap(), WAIT).await.unwrap();
    deliver_altered(&t, &t.bob, &[less], withhold).await;
    t.back().await;
    let removal = t.alice.endpoint.remove_device(t.space, erin.device).await;
    t.a.wait_accepted(removal.unwrap(), WAIT).await.unwrap();
    t.caught_up(&[&t.alice, &t.bob, &mallory, &dave]).await;
    let sworn = t.digest(&mallory).await;
    let sworn = t.send_raw(&mallory, ANCHOR, sworn).await;
    m.wait_accepted(sworn, WAIT).await.unwrap();
    t.caught_up(&[&t.alice, &t.bob, &dave]).await;
    t.may_return(&t.bob, &t.alice).await;

    let restricted = async || {
        let known = t.bob.endpoint.inherited_constraints(t.space, request).await;
        known.unwrap().as_set().contains(&limit)
    };
    assert!(!restricted().await);
    t.ask(&[(&t.bob, t.b.as_ref().unwrap())]).await;
    eventually(&t.bob.endpoint, &restricted).await;
    t.close(vec![m, d]).await;
}

/// Bob links his phone, and Alice lets it in. Nobody else is there. His first device read everything that
/// she did and holds the same state, so the phone is sure of it, and its agents go on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_device_of_the_same_principal_confirms_what_a_newcomer_was_handed() {
    let mut t = team(11_301).await;
    let phone = t.bob.link_device(&t.pki, 11_303).await;
    introduce(&t.alice, &phone).await;
    let p = t.connect(&phone).await;
    t.admit(&phone).await;
    t.confirmed(&phone).await;
    assert!(!t.held(&phone).await);
    assert_eq!(t.digest(&phone).await, t.digest(&t.bob).await);
    t.close(vec![p]).await;
}

/// The same, but Bob's first device did not get something of Alice's that took nothing from anybody, and
/// says so. She did not mention it, so the phone's agents wait, and her own word cannot end that. Once
/// Bob's first device has its copy and the phone asks, its word does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_device_of_the_same_principal_ends_the_doubt_it_raised() {
    let clock = clock_at(-3 * 60 * 60 * 1000);
    let mut t = team_on(Pki::new(clock.clone()), 11_311).await;
    t.away().await;
    let missing = aside(&t, &t.alice).await;
    deliver_altered(&t, &t.bob, &[missing], withhold).await;
    let phone = t.bob.link_device(&t.pki, 11_313).await;
    introduce(&t.alice, &phone).await;
    let p = t.connect(&phone).await;
    t.admit(&phone).await;
    t.back().await;
    eventually(&phone.endpoint, || async { t.held(&phone).await }).await;
    assert!(!t.is_confirmed(&phone).await);

    let repaired = async || t.digest(&t.bob).await == t.digest(&t.alice).await;
    t.works_it_out(&clock, &[&t.alice, &t.bob], repaired).await;
    assert!(t.held(&phone).await);
    let settled = async || t.is_confirmed(&phone).await && !t.held(&phone).await;
    t.works_it_out(&clock, &[&phone], settled).await;
    t.close(vec![p]).await;
}

/// PRD §12.1, §14.5: the host kept from the agent the control in which Bob certified the key he issues
/// grants under. Its header says that it takes nothing away. Bob's grant of `andon` to Dave, and Dave's
/// stop, rest on it. Everybody else stops, and so does the agent, until it can judge both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_under_an_unread_key() {
    stop_under_unread_key(12_100, false, false, false).await;
}

/// After a commit no copy takes effect any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_under_an_unread_key_before_a_join() {
    stop_under_unread_key(12_110, true, false, false).await;
}

/// The stop is missing too. As far as the agent knows, Dave may stop nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_missing_stop_under_an_unread_key() {
    stop_under_unread_key(12_120, false, true, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_missing_stop_under_an_unread_key_before_a_join() {
    stop_under_unread_key(12_130, true, true, false).await;
}

/// Bob certified the key as an ordinary member, and got his rights after that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_under_an_unread_key_certified_before_the_issuer_had_the_right() {
    stop_under_unread_key(12_140, false, false, true).await;
}

/// An agent whose connection is cut in the middle of a request, in a space with Alice, Bob and Dave.
struct Working {
    clock: Arc<ManualClock>,
    t: Team,
    agent: Member,
    dave: Member,
    d: BrokerClient,
    work: rtk_types::MessageRef,
}
impl Working {
    async fn start(seed: u64, role: Option<RoleWrite>) -> Self {
        let clock = clock_at(-3 * 60 * 60 * 1000);
        let t = team_on(Pki::new(clock.clone()), seed).await;
        let agent = Member::enroll(&t.pki, seed + 2, PrincipalKind::Agent).await;
        for member in [&t.alice, &t.bob] {
            introduce(member, &agent).await;
        }
        let c = t.connect(&agent).await;
        t.admit(&agent).await;
        t.confirmed(&agent).await;
        let (dave, d) = person(&t, seed + 3, &[&t.alice, &t.bob, &agent]).await;
        t.admit(&dave).await;
        t.confirmed(&dave).await;
        let all = [&t.alice, &t.bob, &agent, &dave];
        t.caught_up(&all).await;
        for member in all {
            common::confirm_growth(member, t.space).await;
        }
        if let Some(mut role) = role {
            role.holders = [t.bob.principal].into();
            t.role(RoleMutation::Create, role, &all).await;
        }
        let work = running_request(&t).await;
        t.caught_up(&all).await;
        agent.endpoint.dispatch(work).await.unwrap();
        c.close().await;
        let this = Self {
            clock,
            t,
            agent,
            dave,
            d,
            work,
        };
        this.next_tool().await.unwrap();
        this
    }
    fn all(&self) -> [&Member; 4] {
        [&self.t.alice, &self.t.bob, &self.agent, &self.dave]
    }
    /// What the agent hears when it wants to use its next tool.
    async fn next_tool(&self) -> Result<(), Outcome> {
        let asked = self
            .agent
            .endpoint
            .authorize_tool(self.work, "send".into(), Vec::new());
        asked.await.map(drop).map_err(|error| error.outcome())
    }
    /// Dave stops everybody's agents, and everybody who read all of the log holds that.
    async fn dave_stops_all(&self) -> Seq {
        let others = [&self.t.alice, &self.t.bob, &self.dave];
        let stopped = stop(&self.t, &self.dave, &self.d).await;
        self.t.caught_up(&others).await;
        for member in others {
            let held = member.endpoint.andons(self.t.space).await.unwrap();
            assert!(held[0].1.stop_execution, "everybody else holds the stop");
        }
        stopped
    }
}

async fn stop_under_unread_key(seed: u64, joins: bool, missing_stop: bool, key_first: bool) {
    let lead = write("lead", 0, &["grant:issue", "andon"], &[]);
    let w = Working::start(seed, (!key_first).then(|| lead.clone())).await;
    let (t, agent, dave, d) = (&w.t, &w.agent, &w.dave, &w.d);
    let space = t.space;
    let others = [&t.alice, &t.bob, dave];
    let certificate = if key_first {
        let key = harmless(t, &t.bob).await;
        let mut lead = lead;
        lead.holders = [t.bob.principal].into();
        t.role(RoleMutation::Create, lead, &others).await;
        key
    } else {
        Seq(t.info_cursor(&t.bob).await.0 + 1)
    };
    let valid = DurationMs::from_mins(30);
    let grant = t.bob.endpoint.issue_grant(
        space,
        dave.principal,
        dave.endpoint.device_key(),
        rights(&["andon"]),
        t.bob.endpoint.now().saturating_add(valid),
        None,
    );
    grant.await.unwrap();
    eventually(&dave.endpoint, || async {
        let policy = dave.endpoint.managed_policy(space).await.unwrap();
        policy.grants.len() == 1
    })
    .await;
    let stopped = w.dave_stops_all().await;
    let mut missing = vec![certificate];
    missing.extend(missing_stop.then_some(stopped));
    let mut erin = None;
    if joins {
        let joined = person(t, seed + 4, &w.all()).await;
        t.admit(&joined.0).await;
        erin = Some(joined);
    }
    deliver_altered(t, agent, &missing, withhold).await;
    assert!(t.info_cursor(agent).await >= stopped, "it is past the stop");
    if joins {
        common::confirm_growth(agent, space).await;
    }
    assert_eq!(w.next_tool().await, Err(Outcome::PolicyDenied));

    let c = t.connect(agent).await;
    if joins {
        t.asks_to_return(agent, &t.alice).await;
        let welcome = returning(t, agent, (&t.alice, &t.a)).await;
        agent.endpoint.accept_welcome(welcome).await.unwrap();
    }
    t.works_it_out(&w.clock, &w.all(), async || !t.held(agent).await)
        .await;
    let stops = agent.endpoint.andons(space).await.unwrap();
    assert!(stops[0].1.stop_execution);
    assert_eq!(w.next_tool().await, Err(Outcome::PolicyDenied));
    common::confirm_growth(dave, space).await;
    let lift = dave
        .endpoint
        .andon(space, AndonScope::Space, AndonControl::StopExecution, false);
    d.wait_accepted(lift.await.unwrap(), WAIT).await.unwrap();
    t.caught_up(&[agent]).await;
    common::confirm_growth(agent, space).await;
    if joins {
        // It came back without a word of what it had missed, and that may have concerned this request.
        // Since that was decided, it goes on only with what is asked again.
        assert_eq!(w.next_tool().await, Err(Outcome::EpochStale));
        common::confirm_growth(&t.alice, space).await;
        let again = running_request(t).await;
        t.caught_up(&[agent]).await;
        agent.endpoint.dispatch(again).await.unwrap();
        let tool = agent
            .endpoint
            .authorize_tool(again, "send".into(), Vec::new());
        tool.await.unwrap();
    } else {
        w.next_tool().await.unwrap();
    }
    let Working { t, d, .. } = w;
    t.close([c, d].into_iter().chain(erin.map(|erin| erin.1)).collect())
        .await;
}

/// Bob may list the space and nothing else. That takes a generation of the policy, and whoever missed
/// it refuses the next one: Alice's word that Dave may stop agents, and with it his stop.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_by_whoever_got_the_right_after_an_unread_listing() {
    let w = Working::start(12_160, Some(write("lister", 0, &["list"], &[]))).await;
    let (t, agent, dave) = (&w.t, &w.agent, &w.dave);
    let base = t.bob.endpoint.space_info(t.space).await.unwrap();
    let change = rtk_sdk::space_management::PolicyChange {
        discoverability: Some(rtk_types::Discoverability::Listed),
        ..Default::default()
    };
    let listed = t
        .bob
        .endpoint
        .change_space_policy(t.space, base.policy_generation, change);
    let b = t.b.as_ref().unwrap();
    let (listed, generation) = listed.await.unwrap();
    let listed = b.wait_accepted(listed, WAIT).await.unwrap();
    t.caught_up(&[&t.alice]).await;
    let mut held = t
        .alice
        .endpoint
        .managed_policy(t.space)
        .await
        .unwrap()
        .rights[&dave.principal]
        .clone();
    held.extend(rights(&["andon"]));
    let given =
        t.alice
            .endpoint
            .change_authority(t.space, dave.principal, generation, |rules, _| {
                rules.rights = Some(held);
            });
    t.a.wait_accepted(given.await.unwrap(), WAIT).await.unwrap();
    t.caught_up(&[dave]).await;
    w.dave_stops_all().await;
    deliver_altered(t, agent, &[listed], withhold).await;
    assert_eq!(w.next_tool().await, Err(Outcome::PolicyDenied));
    let c = t.connect(agent).await;
    t.works_it_out(&w.clock, &w.all(), async || !t.held(agent).await)
        .await;
    let stops = agent.endpoint.andons(t.space).await.unwrap();
    assert!(stops[0].1.stop_execution);
    let Working { t, d, .. } = w;
    t.close(vec![c, d]).await;
}

/// What the rule above does not cost. Dave may only send. A control of his opens for nobody, so no copy
/// ever ends that gap. Neither a stop he may not raise nor a role with which Bob came too late holds an
/// agent after it: both are void whatever the gap was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_void_whatever_is_missing_holds_no_agent() {
    let w = Working::start(12_170, Some(write("editors", 0, &["role:create"], &[]))).await;
    let (t, agent, dave) = (&w.t, &w.agent, &w.dave);
    let garbage = aside(t, dave).await;
    let body = (AndonScope::Space, AndonControl::StopExecution, true);
    let body = rtk_codec::to_vec(&body).unwrap();
    let stop = t.send_raw(dave, "rtk-sdk.andon/2", body).await;
    let stop = w.d.wait_accepted(stop, WAIT).await.unwrap();
    let late = new_role(t, "editors", &t.bob, &t.bob);
    let late = t.bob_sends(ROLE, late, |_| (), |_| ()).await;
    assert_eq!(late, Err(Outcome::CasConflict));
    let last = t.info_cursor(&t.bob).await;
    assert!(
        last > stop,
        "it is in the log, and Bob's own device holds it void"
    );
    deliver_altered(t, agent, &[garbage], damage).await;
    assert_eq!(t.info_cursor(agent).await, last);
    assert!(!t.held(agent).await);
    w.next_tool().await.unwrap();
    let Working { t, d, .. } = w;
    t.close(vec![d]).await;
}

/// Carol may invite. The key under which Bob granted something never reached her, so a grantee of his
/// may have taken that right from her, and the members would reject her commit. She waits for the copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_grant_under_an_unread_key_holds_up_a_commit() {
    let clock = clock_at(-3 * 60 * 60 * 1000);
    let t = team_on(Pki::new(clock.clone()), 12_181).await;
    let (carol, c) = carol_of(&t, 12_183).await;
    t.admit(&carol).await;
    t.confirmed(&carol).await;
    let all = [&t.alice, &t.bob, &carol];
    let lead = write("lead", 0, &["grant:issue", "role:edit"], &[t.bob.principal]);
    t.role(RoleMutation::Create, lead, &all).await;
    let hire = write("hire", 0, &["invite"], &[carol.principal]);
    t.role(RoleMutation::Create, hire, &all).await;
    t.caught_up(&all).await;
    c.close().await;
    let missing = harmless(&t, &t.bob).await;
    let grant = t.bob.endpoint.issue_grant(
        t.space,
        t.alice.principal,
        t.alice.endpoint.device_key(),
        rights(&["role:edit"]),
        t.bob
            .endpoint
            .now()
            .saturating_add(DurationMs::from_mins(30)),
        None,
    );
    grant.await.unwrap();
    eventually(&t.alice.endpoint, || async {
        let policy = t.alice.endpoint.managed_policy(t.space).await.unwrap();
        policy.grants.len() == 1
    })
    .await;
    deliver_altered(&t, &carol, &[missing], withhold).await;
    let (dave, d) = person(&t, 12_184, &all).await;
    let invitation = carol.endpoint.invite(t.space, dave.principal).await;
    let decided = dave.endpoint.consider_invitation(invitation.unwrap()).await;
    let JoinDecision::Offer(offer) = decided.unwrap() else {
        panic!("Dave's manifest allows the join");
    };
    let early = carol.endpoint.admit((*offer).clone()).await.unwrap_err();
    assert_eq!(early.outcome(), Outcome::PolicyInputStale);
    let c = t.connect(&carol).await;
    t.works_it_out(&clock, &all, async || !t.held(&carol).await)
        .await;
    join(&t.pki, &carol, &c, &dave, t.space).await;
    t.close(vec![c, d]).await;
}

/// A control may name each member instead of addressing all of them, and is of the state then too.
/// Whoever missed it asks for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_missing_control_that_names_every_member_is_asked_for() {
    let t = team(12_191).await;
    let (carol, c) = carol_of(&t, 12_193).await;
    t.admit(&carol).await;
    t.confirmed(&carol).await;
    let all = [&t.alice, &t.bob, &carol];
    t.caught_up(&all).await;
    for member in all {
        common::confirm_growth(member, t.space).await;
    }
    c.close().await;
    let bob = &t.bob;
    let thread = bob.endpoint.space_info(t.space).await.unwrap().main_thread;
    let said = says(&t, (bob, t.b.as_ref().unwrap()), thread).await;
    let subset = t
        .bob_sends(
            "rtk-sdk.of-a-later-build/1",
            vec![0],
            |sent| {
                sent.audience =
                    rtk_proto::Audience::Principals([bob.principal, carol.principal].into());
                sent.request = Some(rtk_sdk::RequestHeader {
                    request_id: rtk_types::RequestId::from_bytes([77; 16]),
                    parent: None,
                    op_class: rtk_types::OpClass::Control,
                    effect_class: None,
                    capability: None,
                    effect_key: None,
                });
            },
            |_| (),
        )
        .await
        .unwrap();
    deliver_altered(&t, &carol, &[subset], withhold).await;
    quotes(&t, &carol, said).await.unwrap();
    let everybody = all.map(|member| member.principal).into();
    let to_everybody =
        |sent: &mut Compose| sent.audience = rtk_proto::Audience::Principals(everybody);
    let name = "rtk-sdk.of-a-later-build/1";
    let missing = t.bob_sends(name, vec![0], to_everybody, |_| ()).await;
    deliver_altered(&t, &carol, &[missing.unwrap()], withhold).await;
    let asked = carol.endpoint.request_state_confirmations().await;
    assert_eq!(asked.unwrap().len(), 1);
    t.close(vec![]).await;
}

/// Bob may let others in and nothing else. He lets Carol in again and hands her a state in which he gave
/// himself a role. She refuses it, and comes back through Alice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_lets_a_device_in_again_cannot_hand_itself_a_role() {
    let clock = clock_at(0);
    let t = team_on(Pki::new(clock.clone()), 12_201).await;
    let hire = write("hire", 0, &["invite"], &[t.bob.principal]);
    t.role(RoleMutation::Create, hire, &[&t.alice, &t.bob])
        .await;
    let post = write("post", 0, &["andon"], &[t.bob.principal]);
    t.role(RoleMutation::Create, post, &[&t.alice, &t.bob])
        .await;
    let taken = t.held_role(&t.bob, "post").await;
    let (carol, c) = carol_of(&t, 12_203).await;
    t.admit(&carol).await;
    t.confirmed(&carol).await;
    t.caught_up(&[&t.alice, &t.bob, &carol]).await;
    c.close().await;
    let unheard = write("unheard", 0, &["send"], &[t.alice.principal]);
    t.role(RoleMutation::Create, unheard, &[&t.alice, &t.bob])
        .await;
    let missing = t.info_cursor(&t.alice).await;
    // Carol reads that Bob lost the other role, but after what she misses.
    let post = write("post", 1, &["andon"], &[]);
    t.role(RoleMutation::Edit, post, &[&t.alice, &t.bob]).await;
    deliver_altered(&t, &carol, &[missing], withhold).await;
    let (dave, d) = person(&t, 12_204, &[&t.alice, &t.bob, &carol]).await;
    t.admit(&dave).await;
    let c = t.connect(&carol).await;
    t.caught_up(&[&t.alice, &t.bob, &carol]).await;
    t.asks_to_return(&carol, &t.bob).await;

    let mut own = role_edit(&t, "own", &t.bob, &t.bob);
    (own.rights, own.holders) = (rights(&["andon"]), [t.bob.principal].into());
    let own = Signed::sign(own, &device_key(&t.bob)).unwrap();
    for (name, role) in [("own", own), ("post", taken)] {
        let lie = false_roles(BTreeMap::from([(name.to_owned(), role)]));
        t.bob.endpoint.falsify_state(t.space, lie).await.unwrap();
        let welcome = returning(&t, &carol, (&t.bob, t.b.as_ref().unwrap())).await;
        let refused = carol.endpoint.accept_welcome(welcome).await.unwrap_err();
        assert_eq!(refused.outcome(), Outcome::HeaderMismatch, "{name}");
    }

    t.caught_up(&[&t.alice]).await;
    let welcome = returning(&t, &carol, (&t.alice, &t.a)).await;
    carol.endpoint.accept_welcome(welcome).await.unwrap();
    assert_eq!(t.state(&carol).await, SpaceState::Active);
    t.close(vec![c, d]).await;
}

/// Bob loses the right to grant and gets it back. What he granted before stays void for everybody: for
/// Dave, who read it all, and for the agent, which judged it once more after it got the copy of something
/// it had missed before. Whoever asks a device what is revoked, as the custodian of a secret does, hears
/// of it, although nobody revoked the grant itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_grant_that_ended_with_a_right_stays_ended() {
    let w = Working::start(12_361, None).await;
    let (t, agent) = (&w.t, &w.agent);
    let all = [&t.alice, &t.bob, &w.dave];
    let may = ["grant:issue", "andon"];
    let lead = |version, may: &[&str]| write("lead", version, may, &[t.bob.principal]);
    t.role(RoleMutation::Create, lead(0, &may), &all).await;
    harmless(t, &t.bob).await;
    grants_alice_andon(t).await;
    let policy = t.alice.endpoint.managed_policy(t.space).await.unwrap();
    let ids = policy.grants[0].statement.revocation.clone();
    let unheard = write("unheard", 0, &["send"], &[t.alice.principal]);
    t.role(RoleMutation::Create, unheard, &all).await;
    let missing = t.info_cursor(&t.alice).await;
    t.role(RoleMutation::Edit, lead(1, &["andon"]), &all).await;
    t.role(RoleMutation::Edit, lead(2, &may), &all).await;
    deliver_altered(t, agent, &[missing], withhold).await;
    assert!(t.held(agent).await);
    let c = t.connect(agent).await;
    t.works_it_out(&w.clock, &w.all(), async || !t.held(agent).await)
        .await;
    t.agree(&[&t.alice, &w.dave, agent]).await;
    t.heard_the_feeds(&w.all()).await;
    for member in w.all() {
        let endpoint = &member.endpoint;
        let policy = endpoint.managed_policy(t.space).await.unwrap();
        assert!(policy.grants.is_empty());
        let gate = endpoint.secret_gate_state(t.space, "secret:use".into());
        let revoked = gate.await.unwrap().revoked;
        assert!(!ids.is_empty() && ids.iter().all(|id| revoked.contains(id)));
    }
    let Working { t, d, .. } = w;
    t.close(vec![c, d]).await;
}

/// Alice and Bob each write the second version of a role, and Alice's is sequenced first. The agent never
/// got that one, so for it Bob's counts, and what follows from it: a new authority generation, by which
/// every grant from before ends, or that Bob may grant nothing any more, by which his grant to the agent
/// is revoked. Everybody is honest. Whether the agent gets the copy or, after a commit, is let in again,
/// it holds the same as the others in the end, and the grant counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_followed_the_losing_edit_of_a_role_comes_back() {
    for (seed, replaces, commit) in [
        (12_301, false, false),
        (12_311, false, true),
        (12_321, true, false),
        (12_331, true, true),
    ] {
        let w = Working::start(seed, None).await;
        let (t, agent) = (&w.t, &w.agent);
        let all = [&t.alice, &t.bob, &w.dave];
        let bob = [t.bob.principal];
        let leads = ["grant:issue", "call:start"];
        for role in [
            write("editors", 0, &["role:edit"], &bob),
            write("lead", 0, &leads, &bob),
        ] {
            t.role(RoleMutation::Create, role, &all).await;
        }
        harmless(t, &t.bob).await;
        let until = t.bob.endpoint.now();
        let grant = t.bob.endpoint.issue_grant(
            t.space,
            agent.principal,
            agent.endpoint.device_key(),
            rights(&["call:start"]),
            until.saturating_add(DurationMs::from_mins(50)),
            None,
        );
        grant.await.unwrap();
        eventually(&t.alice.endpoint, || async {
            let policy = t.alice.endpoint.managed_policy(t.space).await.unwrap();
            policy.grants.len() == 1
        })
        .await;
        deliver_altered(t, agent, &[], withhold).await;
        let granted = async || agent.endpoint.grant_records(t.space).await.unwrap().len();
        assert_eq!(granted().await, 1);

        let wins = write("lead", 1, &["grant:issue", "call:start", "call:join"], &bob);
        t.role(RoleMutation::Edit, wins, &all).await;
        let missing = t.info_cursor(&t.alice).await;
        let mut loses = role_edit(t, "lead", &t.bob, &t.bob);
        (loses.version, loses.holders) = (Generation(2), bob.into());
        (loses.mutation, loses.rights) = (RoleMutation::Edit, rights(&["call:start"]));
        if replaces {
            (loses.mutation, loses.rights) = (RoleMutation::ReplaceAuthority, rights(&leads));
            loses.authority_generation = Generation(2);
        }
        let loses = Signed::sign(loses, &device_key(&t.bob)).unwrap();
        let void = t.bob_sends(ROLE, conferral(loses), |_| (), |_| ()).await;
        assert_eq!(void, Err(Outcome::CasConflict));
        deliver_altered(t, agent, &[missing], withhold).await;
        let lead = agent.endpoint.role_record(t.space, "lead".into());
        assert!(
            !lead
                .await
                .unwrap()
                .rights
                .contains(&Right::new("call:join").unwrap())
        );
        assert_eq!(granted().await, usize::from(replaces));
        t.heard_the_feeds(&[agent]).await;

        let mut clients = Vec::new();
        if commit {
            let others = [&t.alice, &t.bob, &w.dave, agent];
            let (erin, e) = person(t, seed + 4, &others).await;
            t.admit(&erin).await;
            clients.push(e);
        }
        clients.push(t.connect(agent).await);
        if commit {
            t.caught_up(&[agent]).await;
            t.asks_to_return(agent, &t.alice).await;
            let welcome = returning(t, agent, (&t.alice, &t.a)).await;
            agent.endpoint.accept_welcome(welcome).await.unwrap();
            assert_eq!(t.state(agent).await, SpaceState::Active);
        }
        t.works_it_out(&w.clock, &w.all(), async || !t.held(agent).await)
            .await;
        t.agree(&[&t.alice, agent]).await;
        assert_eq!(granted().await, 1, "{replaces} {commit}");
        // Nor does it name the place of the losing edit for the role that Bob writes under.
        common::confirm_growth(&t.bob, t.space).await;
        let thread = t
            .bob
            .endpoint
            .space_info(t.space)
            .await
            .unwrap()
            .main_thread;
        let said = t.bob.endpoint.send_text(t.space, thread, "hello".into());
        let said = said.await.unwrap();
        t.b.as_ref()
            .unwrap()
            .wait_accepted(said, WAIT)
            .await
            .unwrap();
        t.caught_up(&[agent]).await;
        let said = t.bob.endpoint.sent_ref(said).await.unwrap();
        let trace = agent.endpoint.message_trace(said).await.unwrap();
        let mut roles = trace.roles.unwrap().into_iter();
        let lead = roles.find(|role| role.name == "lead").unwrap();
        assert_eq!(lead.binding_seq, (!commit).then_some(missing));
        let Working { t, d, .. } = w;
        clients.push(d);
        t.close(clients).await;
    }
}

/// Alice granted Bob that he may create roles, and Carol missed it. Bob created one. Where the grant is
/// for the whole space, the state that Carol is handed shows by itself that he was entitled. One for a
/// single thread entitles him to nothing, and whoever lets her in with a role by it is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_grant_in_the_handed_state_shows_who_was_entitled() {
    for (seed, whole) in [(12_341, true), (12_351, false)] {
        let t = team(seed).await;
        let hire = write("hire", 0, &["invite"], &[t.bob.principal]);
        t.role(RoleMutation::Create, hire, &[&t.alice, &t.bob])
            .await;
        let (carol, c) = carol_of(&t, seed + 2).await;
        t.admit(&carol).await;
        t.confirmed(&carol).await;
        t.caught_up(&[&t.alice, &t.bob, &carol]).await;
        common::confirm_growth(&t.bob, t.space).await;
        // Alice certifies nothing: the space's own key is hers.
        c.close().await;
        let info = t.alice.endpoint.space_info(t.space).await.unwrap();
        let now = t.alice.endpoint.now();
        let grant = t.alice.endpoint.issue_grant(
            t.space,
            t.bob.principal,
            t.bob.endpoint.device_key(),
            rights(&["role:create"]),
            now.saturating_add(DurationMs::from_mins(10)),
            (!whole).then_some(info.main_thread),
        );
        grant.await.unwrap();
        eventually(&t.bob.endpoint, || async {
            let policy = t.bob.endpoint.managed_policy(t.space).await.unwrap();
            policy.grants.len() == 1
        })
        .await;
        let missing = t.info_cursor(&t.bob).await;
        let own = role_edit(&t, "own", &t.bob, &t.bob);
        let own = Signed::sign(own, &device_key(&t.bob)).unwrap();
        let created = t.bob_sends(ROLE, conferral(own.clone()), |_| (), |_| ());
        assert_eq!(created.await.is_ok(), whole);
        deliver_altered(&t, &carol, &[missing], withhold).await;
        let (dave, d) = person(&t, seed + 3, &[&t.alice, &t.bob, &carol]).await;
        t.admit(&dave).await;
        let c = t.connect(&carol).await;
        t.caught_up(&[&t.alice, &t.bob, &carol]).await;
        t.asks_to_return(&carol, &t.bob).await;
        if !whole {
            let lie = false_roles(BTreeMap::from([("own".to_owned(), own)]));
            t.bob.endpoint.falsify_state(t.space, lie).await.unwrap();
        }
        let welcome = returning(&t, &carol, (&t.bob, t.b.as_ref().unwrap())).await;
        let taken = carol.endpoint.accept_welcome(welcome).await;
        let refused = taken.map(drop).map_err(|error| error.outcome());
        assert_eq!(refused.err(), (!whole).then_some(Outcome::HeaderMismatch));
        t.close(vec![c, d]).await;
    }
}

/// Whoever could create roles cannot hand Carol one that they gave themself after somebody took
/// that back: Alice took them out of the role that let them, denied them the right, revoked the grant, or
/// replaced the authority it was given under, and Carol read it. That she missed something before that is no
/// matter, nor that they say something else about the place of the replacement, or that the role was changed
/// once more. Of a replacement she did not read, the role itself says that it is newer than the grant.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_was_taken_back_entitles_nobody() {
    // Under which generation of the space's authority they give it to themself.
    for (seed, how, generation) in [
        (12_421, "replaced", 2),
        (12_431, "replaced", 1),
        (12_461, "replaced elsewhere", 1),
        (12_441, "replaced unheard", 2),
        (12_471, "role changed again", 1),
        (12_411, "role", 1),
        (12_381, "denied", 1),
        (12_371, "revoked", 1),
    ] {
        let t = team(seed).await;
        let all = [&t.alice, &t.bob];
        let hire = write("hire", 0, &["invite"], &[t.bob.principal]);
        t.role(RoleMutation::Create, hire, &all).await;
        let (carol, c) = carol_of(&t, seed + 2).await;
        t.admit(&carol).await;
        t.confirmed(&carol).await;
        t.caught_up(&[&t.alice, &t.bob, &carol]).await;
        common::confirm_growth(&t.bob, t.space).await;
        let makers = |version, holders: &[_]| write("makers", version, &["role:create"], holders);
        let mut grant = None;
        if how.starts_with("role") {
            let makers = makers(0, &[t.bob.principal]);
            t.role(RoleMutation::Create, makers, &all).await;
        } else {
            grant = Some(grants_roles(&t, &t.alice, &t.a, &t.bob).await);
        }
        t.caught_up(&[&t.bob, &carol]).await;
        c.close().await;
        let unheard = write("unheard", 0, &["send"], &[t.alice.principal]);
        t.role(RoleMutation::Create, unheard, &all).await;
        let mut missing = vec![t.info_cursor(&t.alice).await];
        if how.starts_with("replaced") {
            let hire = write("hire", 1, &["invite"], &[t.bob.principal]);
            t.role(RoleMutation::ReplaceAuthority, hire, &all).await;
            if how == "replaced unheard" {
                let next = write("unheard", 1, &["send"], &[t.alice.principal]);
                missing = vec![t.info_cursor(&t.alice).await];
                t.role(RoleMutation::Edit, next, &all).await;
            }
        } else if how.starts_with("role") {
            t.role(RoleMutation::Edit, makers(1, &[]), &all).await;
            if how == "role changed again" {
                let alice = makers(2, &[t.alice.principal]);
                t.role(RoleMutation::Edit, alice, &all).await;
                missing.push(t.info_cursor(&t.alice).await);
            }
        } else if how == "revoked" {
            let endpoint = &t.alice.endpoint;
            endpoint
                .revoke_grant(t.space, grant.unwrap())
                .await
                .unwrap();
        } else {
            let policy = t.alice.endpoint.managed_policy(t.space).await.unwrap();
            let deny = |rules: &mut rtk_sdk::AuthorityRules, _| {
                rules.restrictions.denied_operations = ["role:create".to_owned()].into();
            };
            let (bob, base) = (t.bob.principal, policy.generation);
            let denied = t.alice.endpoint.change_authority(t.space, bob, base, deny);
            t.a.wait_accepted(denied.await.unwrap(), WAIT)
                .await
                .unwrap();
        }
        eventually(&t.alice.endpoint, || async {
            t.info_cursor(&t.alice).await > missing[0]
        })
        .await;
        deliver_altered(&t, &carol, &missing, withhold).await;
        let (dave, d) = person(&t, seed + 3, &[&t.alice, &t.bob, &carol]).await;
        t.admit(&dave).await;
        let c = t.connect(&carol).await;
        t.caught_up(&[&t.alice, &t.bob, &carol]).await;
        t.asks_to_return(&carol, &t.bob).await;
        let mut own = role_edit(&t, "own", &t.bob, &t.bob);
        own.authority_generation = Generation(generation);
        let own = Signed::sign(own, &device_key(&t.bob)).unwrap();
        let mut lie = false_roles(BTreeMap::from([("own".to_owned(), own)]));
        lie.replaced_at = (how == "replaced elsewhere").then_some(Seq(1));
        t.bob.endpoint.falsify_state(t.space, lie).await.unwrap();
        let welcome = returning(&t, &carol, (&t.bob, t.b.as_ref().unwrap())).await;
        let refused = carol.endpoint.accept_welcome(welcome).await.unwrap_err();
        assert_eq!(
            refused.outcome(),
            Outcome::HeaderMismatch,
            "{how} {generation}"
        );
        t.close(vec![c, d]).await;
    }
}

/// `issuer` lets `to` create roles everywhere in the space.
async fn grants_roles(
    t: &Team,
    issuer: &Member,
    client: &BrokerClient,
    to: &Member,
) -> rtk_proto::CapabilityRef {
    let before = t.info_cursor(issuer).await;
    let until = issuer.endpoint.now();
    let grant = issuer.endpoint.issue_grant(
        t.space,
        to.principal,
        to.endpoint.device_key(),
        rights(&["role:create"]),
        until.saturating_add(DurationMs::from_mins(30)),
        None,
    );
    let grant = grant.await.unwrap();
    client.connected(WAIT).await.unwrap();
    eventually(&issuer.endpoint, || async {
        t.info_cursor(issuer).await > before
    })
    .await;
    grant
}

/// Carol missed something. Then she read that Alice let Dave grant others the right to create roles, but
/// not that he granted it to Bob, who created one. Everybody is honest. The state she is handed shows the
/// grant, and what she read shows that Dave could give it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_was_read_shows_who_could_give_what_was_missed() {
    let t = team(12_391).await;
    let (carol, c) = carol_of(&t, 12_393).await;
    t.admit(&carol).await;
    t.confirmed(&carol).await;
    let (dave, d) = person(&t, 12_394, &[&t.alice, &t.bob, &carol]).await;
    t.admit(&dave).await;
    t.confirmed(&dave).await;
    let all = [&t.alice, &t.bob, &dave];
    t.caught_up(&all).await;
    t.caught_up(&[&carol]).await;
    for member in all {
        common::confirm_growth(member, t.space).await;
    }
    harmless(&t, &dave).await;
    t.caught_up(&[&carol]).await;
    c.close().await;
    let unheard = write("unheard", 0, &["send"], &[t.alice.principal]);
    t.role(RoleMutation::Create, unheard, &all).await;
    let first = t.info_cursor(&t.alice).await;
    let may = ["grant:issue", "role:create"];
    let chief = write("chief", 0, &may, &[dave.principal]);
    t.role(RoleMutation::Create, chief, &all).await;
    grants_roles(&t, &dave, &d, &t.bob).await;
    let second = t.info_cursor(&dave).await;
    t.caught_up(&all).await;
    let own =
        conferral(Signed::sign(role_edit(&t, "own", &t.bob, &t.bob), &device_key(&t.bob)).unwrap());
    t.bob_sends(ROLE, own, |_| (), |_| ()).await.unwrap();
    deliver_altered(&t, &carol, &[first, second], withhold).await;
    let (erin, e) = person(&t, 12_395, &[&t.alice, &t.bob, &carol, &dave]).await;
    t.admit(&erin).await;
    let c = t.connect(&carol).await;
    t.caught_up(&[&t.alice, &carol]).await;
    t.asks_to_return(&carol, &t.alice).await;
    let welcome = returning(&t, &carol, (&t.alice, &t.a)).await;
    carol.endpoint.accept_welcome(welcome).await.unwrap();
    t.agree(&[&t.alice, &carol]).await;
    t.close(vec![c, d, e]).await;
}

/// A revocation as a modified client makes it, which does not ask whether it may.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Revocation {
    space: SpaceId,
    issuer: rtk_types::DeviceId,
    ids: Vec<Vec<u8>>,
}
impl rtk_proto::Statement for Revocation {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new(
            "ratatoskr.sdk.grant-revocation",
            rtk_crypto::KeyClass::Device,
        )
    }
}

/// Alice takes the right to grant from Bob. The agent misses that, takes Bob's edit of the same number for
/// valid, and then that he revokes what Alice granted the agent. For everybody else both are void. Once
/// the agent has the copy, the grant is there again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_that_turns_out_void_is_forgotten() {
    let w = Working::start(12_401, None).await;
    let (t, agent) = (&w.t, &w.agent);
    let all = [&t.alice, &t.bob, &w.dave];
    let bob = [t.bob.principal];
    for role in [
        write("editors", 0, &["role:edit"], &bob),
        write("lead", 0, &["grant:issue"], &bob),
    ] {
        t.role(RoleMutation::Create, role, &all).await;
    }
    grants_roles(t, &t.alice, &t.a, agent).await;
    deliver_altered(t, agent, &[], withhold).await;
    let granted = async || agent.endpoint.grant_records(t.space).await.unwrap().len();
    assert_eq!(granted().await, 1);
    let policy = t.alice.endpoint.managed_policy(t.space).await.unwrap();
    let ids = policy.grants[0].statement.revocation.clone();

    let wins = write("lead", 1, &["call:join"], &bob);
    t.role(RoleMutation::Edit, wins, &all).await;
    let missing = t.info_cursor(&t.alice).await;
    assert_eq!(t.bob_edits_lead().await, Err(Outcome::CasConflict));
    assert_eq!(t.bob_revokes(ids).await, Err(Outcome::PolicyDenied));
    deliver_altered(t, agent, &[missing], withhold).await;
    assert_eq!(granted().await, 0);

    let c = t.connect(agent).await;
    t.works_it_out(&w.clock, &w.all(), async || !t.held(agent).await)
        .await;
    t.agree(&[&t.alice, agent]).await;
    assert_eq!(granted().await, 1);
    let Working { t, d, .. } = w;
    t.close(vec![c, d]).await;
}

/// As before, but the agent itself revoked the grant while it had no connection. That Bob's revocation is void
/// changes nothing about its own, which nobody else has heard of yet.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_own_revocation_outlasts_a_void_one_of_the_same_grant() {
    let w = Working::start(12_451, None).await;
    let Working {
        clock,
        t,
        agent,
        dave,
        d,
        ..
    } = w;
    let bob = [t.bob.principal];
    for role in [
        write("editors", 0, &["role:edit"], &bob),
        write("lead", 0, &["grant:issue"], &bob),
        write("agents", 0, &["grant:issue"], &[agent.principal]),
    ] {
        let others = [&t.alice, &t.bob, &dave];
        t.role(RoleMutation::Create, role, &others).await;
    }
    grants_roles(&t, &t.alice, &t.a, &agent).await;
    t.caught_up(&[&dave]).await;
    deliver_altered(&t, &agent, &[], withhold).await;
    let granted = async || agent.endpoint.grant_records(t.space).await.unwrap().len();
    assert_eq!(granted().await, 1);
    let policy = t.alice.endpoint.managed_policy(t.space).await.unwrap();
    let grant = policy.grants[0].statement.clone();

    // Dave misses the same edit. The copy that he asks for reaches the agent too.
    d.close().await;
    let wins = write("lead", 1, &["call:join"], &bob);
    t.role(RoleMutation::Edit, wins, &[&t.alice, &t.bob]).await;
    let missing = t.info_cursor(&t.alice).await;
    assert_eq!(t.bob_edits_lead().await, Err(Outcome::CasConflict));
    let revoked = agent.endpoint.revoke_grant(t.space, grant.capability);
    revoked.await.unwrap();
    let void = t.bob_revokes(grant.revocation).await;
    assert_eq!(void, Err(Outcome::PolicyDenied));
    for member in [&agent, &dave] {
        deliver_altered(&t, member, &[missing], withhold).await;
        assert!(t.held(member).await);
    }
    let d = t.connect(&dave).await;
    let asks = [&t.alice, &t.bob, &dave];
    t.works_it_out(&clock, &asks, async || !t.held(&dave).await)
        .await;
    deliver_altered(&t, &agent, &[], withhold).await;
    assert!(!t.held(&agent).await);
    assert_eq!(granted().await, 0);

    let c = t.connect(&agent).await;
    eventually(&t.alice.endpoint, || async {
        let policy = t.alice.endpoint.managed_policy(t.space).await.unwrap();
        policy.grants.is_empty()
    })
    .await;
    t.agree(&[&t.alice, &agent]).await;
    assert_eq!(granted().await, 0);
    t.close(vec![c, d]).await;
}

impl Team {
    /// Bob's client edits the role `lead` as if it still had its first version.
    async fn bob_edits_lead(&self) -> Result<(), Outcome> {
        let mut edit = role_edit(self, "lead", &self.bob, &self.bob);
        (edit.version, edit.holders) = (Generation(2), [self.bob.principal].into());
        (edit.mutation, edit.rights) = (RoleMutation::Edit, rights(&["grant:issue"]));
        let edit = conferral(Signed::sign(edit, &device_key(&self.bob)).unwrap());
        self.bob_sends(ROLE, edit, |_| (), |_| ()).await.map(drop)
    }
    /// Bob's client revokes `ids`, whether or not he may.
    async fn bob_revokes(&self, ids: Vec<Vec<u8>>) -> Result<(), Outcome> {
        let revocation = Revocation {
            space: self.space,
            issuer: self.bob.device,
            ids,
        };
        let revocation = Signed::sign(revocation, &device_key(&self.bob)).unwrap();
        let revocation = rtk_codec::to_vec(&revocation).unwrap();
        let sent = self.bob_sends("rtk-sdk.grant-revoke", revocation, |_| (), |_| ());
        sent.await.map(drop)
    }
}

async fn running_request(t: &Team) -> MessageRef {
    request_of(t, &t.alice, &t.a).await.0
}
/// `member` asks the whole space for something.
async fn request_of(
    t: &Team,
    member: &Member,
    client: &BrokerClient,
) -> (MessageRef, rtk_types::RequestId) {
    child_of(t, (member, client), None).await
}
/// The same, as a part of `parent`.
async fn child_of(
    t: &Team,
    (member, client): (&Member, &BrokerClient),
    parent: Option<rtk_types::RequestId>,
) -> (MessageRef, rtk_types::RequestId) {
    let (id, request) = submits(t, member, parent).await.unwrap();
    client.wait_accepted(id, WAIT).await.unwrap();
    (member.endpoint.sent_ref(id).await.unwrap(), request)
}
async fn submits(
    t: &Team,
    member: &Member,
    parent: Option<rtk_types::RequestId>,
) -> rtk_sdk::Result<(rtk_sdk::OutboxId, rtk_types::RequestId)> {
    let (space, endpoint) = (t.space, &member.endpoint);
    let op = "send".to_owned();
    let valid = DurationMs::from_mins(30);
    let capability = endpoint.request_capability(space, op.clone(), valid);
    let spec = rtk_sdk::RequestSpec {
        space,
        thread: endpoint.space_info(space).await.unwrap().main_thread,
        op,
        args: Vec::new(),
        capability: capability.await.unwrap(),
        deadline: endpoint.now().saturating_add(DurationMs::from_hours(1)),
        parent,
        audience: rtk_proto::Audience::ThreadSubscribers,
        wake: rtk_types::WakeLevel::None,
        wake_targets: Default::default(),
    };
    endpoint.request(spec).await
}

/// Carol missed that Bob granted Dave something. Bob has lost the right to grant since, which she
/// read. Everybody is honest. Alice lets her in again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_return_after_a_grant_whose_issuer_lost_the_right() {
    #[derive(Clone, Copy, PartialEq)]
    enum Right {
        Stays,
        RanOut,
        WasTaken,
    }
    for (seed, right) in [
        (12_011, Right::Stays),
        (12_021, Right::RanOut),
        (12_031, Right::WasTaken),
    ] {
        let clock = clock_at(-3 * 60 * 60 * 1000);
        let t = team_on(Pki::new(clock.clone()), seed).await;
        let (carol, c) = carol_of(&t, seed + 2).await;
        t.admit(&carol).await;
        t.confirmed(&carol).await;
        let (dave, d) = person(&t, seed + 3, &[&t.alice, &t.bob, &carol]).await;
        t.admit(&dave).await;
        t.confirmed(&dave).await;
        let all = [&t.alice, &t.bob, &carol, &dave];
        t.caught_up(&all).await;
        for member in all {
            common::confirm_growth(member, t.space).await;
        }
        let mut lead = write(
            "lead",
            0,
            &["grant:issue", "call:start"],
            &[t.bob.principal],
        );
        let end = t
            .alice
            .endpoint
            .now()
            .saturating_add(DurationMs::from_mins(10));
        lead.expires = (right == Right::RanOut).then_some(end);
        t.role(RoleMutation::Create, lead, &all).await;
        // Bob certifies his key now, so that only the grant is missing later.
        harmless(&t, &t.bob).await;
        t.caught_up(&all).await;
        c.close().await;
        let until = t.bob.endpoint.now();
        let grant = t.bob.endpoint.issue_grant(
            t.space,
            dave.principal,
            dave.endpoint.device_key(),
            rights(&["call:start"]),
            until.saturating_add(DurationMs::from_mins(30)),
            None,
        );
        grant.await.unwrap();
        eventually(&t.alice.endpoint, || async {
            let policy = t.alice.endpoint.managed_policy(t.space).await.unwrap();
            policy.grants.len() == 1
        })
        .await;
        let missing = t.info_cursor(&t.alice).await;
        if right == Right::WasTaken {
            let less = write("lead", 1, &["call:start"], &[t.bob.principal]);
            let others = [&t.alice, &t.bob, &dave];
            t.role(RoleMutation::Edit, less, &others).await;
        }
        deliver_altered(&t, &carol, &[missing], withhold).await;
        // Somebody joins, which takes nothing from anybody.
        let (erin, e) = person(&t, seed + 4, &[&t.alice, &t.bob, &carol, &dave]).await;
        t.admit(&erin).await;
        let c = t.connect(&carol).await;
        t.caught_up(&[&t.alice, &t.bob, &carol]).await;
        assert_eq!(t.state(&carol).await, SpaceState::Active);
        clock.advance(DurationMs::from_mins(11));
        t.sees_what_is_current(&[&t.alice, &t.bob, &carol, &dave, &erin])
            .await;
        t.asks_to_return(&carol, &t.alice).await;
        let welcome = returning(&t, &carol, (&t.alice, &t.a)).await;
        carol.endpoint.accept_welcome(welcome).await.unwrap();
        assert_eq!(t.state(&carol).await, SpaceState::Active);
        let policy = carol.endpoint.managed_policy(t.space).await.unwrap();
        // For everybody the grant goes with the right to it.
        assert_eq!(policy.grants.len(), usize::from(right != Right::WasTaken));
        let view = carol
            .endpoint
            .authority(t.space, dave.principal, None)
            .await
            .unwrap();
        assert_eq!(view.grants.is_empty(), right != Right::Stays);
        t.close(vec![c, d, e]).await;
    }
}

/// A team with Mallory, who holds the rights `names` beside what every member may. Everybody has read
/// everything, and the clock stands far enough back that a test can let days pass.
async fn with_mallory(seed: u64, names: &[&str]) -> (Arc<ManualClock>, Team, Member, BrokerClient) {
    let clock = clock_at(-60 * 24 * 60 * 60 * 1000);
    let t = team_on(Pki::new(clock.clone()), seed).await;
    let (mallory, m) = person(&t, seed + 3, &[&t.alice, &t.bob]).await;
    t.admit(&mallory).await;
    t.confirmed(&mallory).await;
    let all = [&t.alice, &t.bob, &mallory];
    if !names.is_empty() {
        let extra = write("extra", 0, names, &[mallory.principal]);
        t.role(RoleMutation::Create, extra, &all).await;
    }
    t.caught_up(&all).await;
    for member in all {
        common::confirm_growth(member, t.space).await;
    }
    (clock, t, mallory, m)
}
fn at_most(ceiling: DurationMs) -> rtk_types::RetentionClass {
    rtk_types::RetentionClass::new(DurationMs::ZERO, Some(ceiling)).unwrap()
}
fn burning_after(after: DurationMs) -> rtk_proto::HeaderBurnClass {
    let trigger = rtk_types::BurnTrigger::AfterDuration { after };
    rtk_proto::HeaderBurnClass {
        triggers: rtk_types::BurnClass::new([trigger]),
        hide_until_floor: false,
    }
}
fn stop_body(set: bool) -> Vec<u8> {
    let body = (AndonScope::Space, AndonControl::StopExecution, set);
    rtk_codec::to_vec(&body).unwrap()
}
async fn domain(t: &Team, by: &Member, name: &str, body: Vec<u8>) -> Compose {
    let thread = by.endpoint.space_info(t.space).await.unwrap().main_thread;
    let name = name.into();
    let payload = Payload::Control(ControlPayload::Domain { name, body });
    Compose::new(t.space, thread, payload)
}
const STOP: &str = "rtk-sdk.andon/2";
const MINUTE: DurationMs = DurationMs::from_mins(1);

/// Whoever writes a control chooses its header. Mallory may stop agents, and makes a stop whose content
/// goes after a minute, by a ceiling or by a burn trigger. It stops nobody, neither those who read it in
/// time nor Alice, who came too late: the header tells her so, and she lacks nothing. However often
/// Mallory does that, it is removed. No client of ours sends such a control.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_control_that_goes_early_is_void_for_everybody() {
    let (clock, mut t, mallory, m) = with_mallory(13_001, &["andon"]).await;
    let forever = rtk_types::RetentionClass::default();
    let none = rtk_proto::HeaderBurnClass::default();
    let shapes = [(at_most(MINUTE), none), (forever, burning_after(MINUTE))];
    for (round, (retention, burn)) in (0..).zip(shapes) {
        let mut asked = domain(&t, &mallory, STOP, stop_body(true)).await;
        asked.retention = Some(retention);
        asked.burn = (burn != Default::default()).then(|| burn.clone());
        let refused = mallory.endpoint.send(asked).await.unwrap_err();
        assert_eq!(refused.outcome(), Outcome::PolicyDenied);

        let spare = t.alice_away(13_011 + round).await;
        let stop = domain(&t, &mallory, STOP, stop_body(true)).await;
        let sent = mallory.endpoint.send_under(stop, (retention, burn)).await;
        let refused = m.wait_accepted(sent.unwrap(), WAIT).await.unwrap_err();
        assert_eq!(refused.outcome(), Outcome::HeaderMismatch);
        let gone = t.info_cursor(&mallory).await;
        t.caught_up(&[&t.bob]).await;
        clock.advance(DurationMs::from_mins(10));
        t.sees_what_is_current(&[&t.alice, &t.bob, &mallory]).await;
        deliver_altered(&t, &t.alice, &[gone], withhold).await;
        t.alice_back(spare).await;
        t.caught_up(&[&t.alice]).await;
        for member in [&t.alice, &t.bob, &mallory] {
            let stops = member.endpoint.andons(t.space).await.unwrap();
            assert!(stops.is_empty(), "nobody is stopped");
            assert!(!t.held(member).await);
            assert!(t.is_confirmed(member).await, "nobody lacks anything");
        }
        // Nor does she ask for it, however long she waits.
        clock.advance(DurationMs::from_mins(30));
        t.sees_what_is_current(&[&t.alice, &t.bob, &mallory]).await;
        let asked = t.alice.endpoint.request_state_confirmations().await;
        assert!(asked.unwrap().is_empty());
    }
    let removed = t
        .alice
        .endpoint
        .remove_device(t.space, mallory.device)
        .await;
    t.a.wait_accepted(removed.unwrap(), WAIT).await.unwrap();
    t.close(vec![m]).await;
}

/// Alice lets the space keep everything for `hours` at most.
async fn set_ceiling(t: &Team, hours: u64) -> Seq {
    let base = t.alice.endpoint.space_info(t.space).await.unwrap();
    let change = rtk_sdk::space_management::PolicyChange {
        retention: Some(at_most(DurationMs::from_hours(hours))),
        ..Default::default()
    };
    let set = t
        .alice
        .endpoint
        .change_space_policy(t.space, base.policy_generation, change);
    let (id, _) = set.await.unwrap();
    t.a.wait_accepted(id, WAIT).await.unwrap()
}
async fn stops_agents(t: &Team, member: &Member) -> bool {
    let held = member.endpoint.andons(t.space).await.unwrap();
    held.first().is_some_and(|(_, held)| held.stop_execution)
}

/// A control says nothing of when its content goes, be it as late as the space's ceiling or a year from
/// now. Bob never read that Alice lowered the ceiling. Nevertheless a stop that names one is void for him
/// as for the others, before he has the copy and after. A stop that names none counts for everybody,
/// also from a thread that keeps less.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_control_that_names_any_ceiling_is_void_for_everybody() {
    let (clock, mut t, mallory, m) = with_mallory(13_101, &["andon"]).await;
    set_ceiling(&t, 4).await;
    t.caught_up(&[&t.alice, &t.bob, &mallory]).await;
    t.away().await;
    let lowered = set_ceiling(&t, 2).await;
    t.caught_up(&[&mallory]).await;
    for hours in [2, 4, 365 * 24] {
        let kept = at_most(DurationMs::from_hours(hours));
        let mut asked = domain(&t, &mallory, STOP, stop_body(true)).await;
        asked.retention = Some(kept);
        let refused = mallory.endpoint.send(asked).await.unwrap_err();
        assert_eq!(refused.outcome(), Outcome::PolicyDenied, "{hours} hours");
        let stop = domain(&t, &mallory, STOP, stop_body(true)).await;
        let sent = mallory
            .endpoint
            .send_under(stop, (kept, Default::default()));
        let void = m.wait_accepted(sent.await.unwrap(), WAIT).await;
        let void = void.unwrap_err().outcome();
        assert_eq!(void, Outcome::HeaderMismatch, "{hours} hours");
    }
    t.caught_up(&[&t.alice]).await;
    deliver_altered(&t, &t.bob, &[lowered], withhold).await;
    assert!(t.held(&t.bob).await, "he lacks what Alice changed");
    for member in [&t.alice, &t.bob, &mallory] {
        assert!(!stops_agents(&t, member).await);
    }
    t.back().await;
    let all = [&t.alice, &t.bob, &mallory];
    t.works_it_out(&clock, &all, async || !t.held(&t.bob).await)
        .await;
    assert!(!stops_agents(&t, &t.bob).await, "the copy changes nothing");

    let brief =
        mallory
            .endpoint
            .create_retained_thread(t.space, "brief".into(), Some(at_most(MINUTE)));
    let brief = brief.await.unwrap();
    let mut stop = domain(&t, &mallory, STOP, stop_body(true)).await;
    stop.thread = brief;
    let stop = mallory.endpoint.send(stop).await.unwrap();
    let stop = m.wait_accepted(stop, WAIT).await.unwrap();
    t.caught_up(&all).await;
    for member in all {
        assert!(stops_agents(&t, member).await);
    }
    let log = t.broker.log(t.space).await;
    let mut sent = log.iter();
    let sent = sent.find(|item| item.annotation.statement.seq == stop);
    let named = sent.unwrap().header.statement.retention_class;
    assert_eq!(named.ceiling(), None);
    t.close(vec![m]).await;
}

/// Bob lacks Alice's stop and gets a copy of it. Dave, who may only send, sent a control that opens for
/// nobody. While the stop was missing it might have been anything, and Dave might have had the right to
/// it. Once Bob has the copy he knows that Dave had none, and his agents go on, wherever Dave's control
/// stands.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_gap_after_a_hole_that_closed_holds_nobody() {
    for (seed, after) in [(13_201, false), (13_301, true)] {
        let (clock, mut t, dave, d) = with_mallory(seed, &[]).await;
        t.away().await;
        let early = if after {
            Some(stop(&t, &t.alice, &t.a).await)
        } else {
            None
        };
        let spare = t.alice_away(seed + 11).await;
        let sent = t.send_raw(&dave, STOP, stop_body(true)).await;
        let garbage = d.wait_accepted(sent, WAIT).await.unwrap();
        deliver_altered(&t, &t.alice, &[garbage], damage).await;
        t.alice_back(spare).await;
        let missing = match early {
            Some(missing) => missing,
            None => stop(&t, &t.alice, &t.a).await,
        };
        let lift = t.alice.endpoint.andon(
            t.space,
            AndonScope::Space,
            AndonControl::StopExecution,
            false,
        );
        t.a.wait_accepted(lift.await.unwrap(), WAIT).await.unwrap();
        d.close().await;
        assert!(!t.held(&t.alice).await, "she lacks only what Dave sent");
        let from = t.info_cursor(&t.bob).await;
        for mut item in t.broker.log(t.space).await {
            let seq = item.annotation.statement.seq;
            if seq == missing {
                withhold(&mut item.mls);
            } else if seq == garbage {
                damage(&mut item.mls);
            }
            if seq > from {
                t.bob.endpoint.process_delivery(item).await.unwrap();
            }
        }
        assert!(t.held(&t.bob).await);
        t.back().await;
        t.works_it_out(&clock, &[&t.alice, &t.bob], async || !t.held(&t.bob).await)
            .await;
        t.close(vec![]).await;
    }
}

/// `signer`, a device of Bob's, lets Dave stop agents by a capability that `key` signs in the name of
/// Bob's device `named`.
async fn grants_andon(
    t: &Team,
    by: (&Member, rtk_types::DeviceId, &rtk_policy::CapabilityIssuer),
    dave: &Member,
) -> Vec<u8> {
    grants_andon_part(t, by, dave, None).await
}

/// The device key of `member`, which its endpoint drew from the member's seed.
fn drawn_key(member: &Member) -> rtk_policy::PrivateKey {
    use rtk_crypto::rand_core::RngCore;
    let mut drawn = [0; 1024];
    rtk_crypto::SeededRng::from_u64(member.seed).fill_bytes(&mut drawn);
    let held = member.endpoint.device_key().to_bytes();
    let mut keys = drawn.windows(32).map(|key| {
        rtk_policy::PrivateKey::from_bytes(key, rtk_policy::Algorithm::Ed25519).unwrap()
    });
    keys.find(|key| key.public().to_bytes() == held).unwrap()
}

/// As [`grants_andon`], or the `part`-th that Dave made for himself of the capability `minted` then. These
/// share their first identifier.
async fn grants_andon_part(
    t: &Team,
    (signer, named, key): (&Member, rtk_types::DeviceId, &rtk_policy::CapabilityIssuer),
    dave: &Member,
    part: Option<(rtk_types::Timestamp, u64)>,
) -> Vec<u8> {
    use rtk_policy::{CapabilityClaims, GrantTarget, OperationRegistry, ScopedGrant};
    let (bob, space) = (&t.bob, t.space);
    let registry = OperationRegistry::core();
    let now = part.map_or(bob.endpoint.now(), |(minted, _)| minted);
    let until = now.saturating_add(DurationMs::from_mins(30));
    let view = bob.endpoint.authority(space, bob.principal, None).await;
    let generation = view.unwrap().authority_generation;
    let holder = dave.endpoint.device_key().to_bytes();
    let mut claims = CapabilityClaims::new(
        format!("device:{}", named.to_bare_string()),
        format!("space:{}", space.to_bare_string()),
        holder,
        rights(&["andon"]),
        now,
        until,
    );
    claims.scopes = [format!("space:{space}")].into();
    claims.authority_generation = generation;
    let mut rng = rtk_crypto::SeededRng::from_u64(9);
    let mut token = key.mint(&registry, now, &claims, &mut rng).unwrap();
    if let Some((_, part)) = part {
        let less = rtk_policy::Attenuation::default();
        let mut rng = rtk_crypto::SeededRng::from_u64(part);
        let root = key.root().unwrap();
        let own = drawn_key(dave);
        token = (token.attenuate_to(root, &own, holder, &less, &mut rng)).unwrap();
    }
    let right = Right::new("andon").unwrap();
    let target = GrantTarget::Space(space);
    let grant = ScopedGrant::new(
        &registry,
        dave.principal,
        right,
        target,
        now,
        until,
        generation,
    );
    let grant = rtk_sdk::GrantIssuance {
        wake_bounds: None,
        space,
        issuer: bob.principal,
        device: signer.device,
        grants: vec![grant.unwrap()],
        revocation: token.revocation_ids(key.root().unwrap()).unwrap(),
        capability: rtk_proto::CapabilityRef(token.to_bytes()),
        constraints: BTreeSet::new(),
    };
    conferral(Signed::sign(grant, &device_key(signer)).unwrap())
}
const CERTIFICATE: &str = "rtk-sdk.capability-issuer/1";
const GRANT: &str = "rtk-sdk.grant/2";
/// `member` certifies `key` as the one it issues capabilities under.
fn certificate_of(t: &Team, member: &Member, key: &rtk_policy::CapabilityIssuer) -> Vec<u8> {
    let certificate = rtk_sdk::IssuerKey {
        space: t.space,
        principal: member.principal,
        device: member.device,
        root: key.root().unwrap(),
    };
    rtk_codec::to_vec(&Signed::sign(certificate, &device_key(member)).unwrap()).unwrap()
}

/// Bob's phone sends a grant of his under the key that his first device certified. A member that lacks
/// that certificate would look for it among what the phone sent, and find nothing missing. So a grant
/// counts for nobody unless it comes from the device whose key it uses, whatever one has read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_grant_counts_only_from_the_device_whose_key_it_uses() {
    use rtk_policy::CapabilityIssuer;
    let mut t = team(13_801).await;
    let phone = t.bob.link_device(&t.pki, 13_803).await;
    introduce(&t.alice, &phone).await;
    let (dave, d) = person(&t, 13_804, &[&t.alice, &t.bob, &phone]).await;
    let p = t.connect(&phone).await;
    for guest in [&phone, &dave] {
        t.admit(guest).await;
        t.confirmed(guest).await;
    }
    let all = [&t.alice, &t.bob, &phone, &dave];
    t.caught_up(&all).await;
    for member in all {
        common::confirm_growth(member, t.space).await;
    }
    let lead = write("lead", 0, &["grant:issue", "andon"], &[t.bob.principal]);
    t.role(RoleMutation::Create, lead, &all).await;
    let key = CapabilityIssuer::from_bytes(&[8; 32]);
    let certificate = certificate_of(&t, &t.bob, &key);
    let sent = t.bob_sends("rtk-sdk.capability-issuer/1", certificate, |_| (), |_| ());
    sent.await.unwrap();
    t.caught_up(&all).await;

    for (signer, client, counts) in [(&phone, &p, 0), (&t.bob, t.b.as_ref().unwrap(), 1)] {
        let grant = grants_andon(&t, (signer, t.bob.device, &key), &dave).await;
        let sent = t.send_raw(signer, "rtk-sdk.grant/2", grant).await;
        // What is void for everybody is refused at its sender as well.
        let _ = client.wait_accepted(sent, WAIT).await;
        t.caught_up(&all).await;
        for member in all {
            let policy = member.endpoint.managed_policy(t.space).await.unwrap();
            assert_eq!(policy.grants.len(), counts);
        }
    }
    t.close(vec![p, d]).await;
}

/// Dave, who may only send, certified a key. Bob certified the same one, which counts for nobody who
/// read that, and then another. The agent lacks Dave's, so it takes Bob's first for his and his second for
/// void, and with it what he grants Dave. Nothing of Bob's is missing. All the same the agent waits,
/// because somebody else's certificate decides which of his counts, and stops with the others.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_grant_under_an_unknown_key_waits_for_what_anybody_sent_before() {
    use rtk_policy::CapabilityIssuer;
    let lead = write("lead", 0, &["grant:issue", "andon"], &[]);
    let w = Working::start(13_821, Some(lead)).await;
    let (t, agent, dave, d) = (&w.t, &w.agent, &w.dave, &w.d);
    let taken = CapabilityIssuer::from_bytes(&[9; 32]);
    let own = CapabilityIssuer::from_bytes(&[10; 32]);
    let first = t.send_raw(dave, CERTIFICATE, certificate_of(t, dave, &taken));
    let first = d.wait_accepted(first.await, WAIT).await.unwrap();
    t.caught_up(&[&t.bob]).await;
    let copied = certificate_of(t, &t.bob, &taken);
    let void = t.bob_sends(CERTIFICATE, copied, |_| (), |_| ()).await;
    assert_eq!(void, Err(Outcome::PolicyDenied));
    let certificate = certificate_of(t, &t.bob, &own);
    let sent = t.bob_sends(CERTIFICATE, certificate, |_| (), |_| ()).await;
    sent.unwrap();
    let grant = grants_andon(t, (&t.bob, t.bob.device, &own), dave).await;
    let sent = t.bob_sends("rtk-sdk.grant/2", grant, |_| (), |_| ()).await;
    sent.unwrap();
    t.caught_up(&[dave]).await;
    w.dave_stops_all().await;

    deliver_altered(t, agent, &[first], withhold).await;
    assert!(t.held(agent).await);
    assert_eq!(w.next_tool().await, Err(Outcome::PolicyDenied));
    let c = t.connect(agent).await;
    t.works_it_out(&w.clock, &w.all(), async || !t.held(agent).await)
        .await;
    let stops = agent.endpoint.andons(t.space).await.unwrap();
    assert!(stops[0].1.stop_execution, "it holds what the others hold");
    assert_eq!(w.next_tool().await, Err(Outcome::PolicyDenied));
    let Working { t, d, .. } = w;
    t.close(vec![c, d]).await;
}

/// The same, and Bob's phone certified his second key too, which is void where his first device's counts.
/// For the agent it is the other way round. So it knows the key of Bob's grant to Dave, but as that of
/// another device than the one that signed the grant. That settles nothing, and the agent waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_known_as_that_of_another_device_settles_nothing() {
    use rtk_policy::CapabilityIssuer;
    let lead = write("lead", 0, &["grant:issue", "andon"], &[]);
    let mut w = Working::start(13_841, Some(lead)).await;
    let phone = w.t.bob.link_device(&w.t.pki, 13_849).await;
    let (t, agent, dave, d) = (&w.t, &w.agent, &w.dave, &w.d);
    let others = [&t.alice, &t.bob, dave];
    for member in [&t.alice, dave, agent] {
        introduce(member, &phone).await;
    }
    let p = t.connect(&phone).await;
    t.admit(&phone).await;
    t.confirmed(&phone).await;
    t.caught_up(&others).await;
    deliver_altered(t, agent, &[], withhold).await;
    for member in others.into_iter().chain([agent, &phone]) {
        common::confirm_growth(member, t.space).await;
    }
    w.next_tool().await.unwrap();

    let taken = CapabilityIssuer::from_bytes(&[11; 32]);
    let own = CapabilityIssuer::from_bytes(&[12; 32]);
    let first = t.send_raw(dave, CERTIFICATE, certificate_of(t, dave, &taken));
    let first = d.wait_accepted(first.await, WAIT).await.unwrap();
    t.caught_up(&[&t.bob, &phone]).await;
    for (key, counts) in [(&taken, false), (&own, true)] {
        let key = certificate_of(t, &t.bob, key);
        let sent = t.bob_sends(CERTIFICATE, key, |_| (), |_| ()).await;
        assert_eq!(sent.is_ok(), counts);
    }
    let copied = t.send_raw(&phone, CERTIFICATE, certificate_of(t, &phone, &own));
    p.wait_accepted(copied.await, WAIT).await.unwrap_err();
    let grant = grants_andon(t, (&t.bob, t.bob.device, &own), dave).await;
    let sent = t.bob_sends("rtk-sdk.grant/2", grant, |_| (), |_| ()).await;
    sent.unwrap();
    t.caught_up(&[dave]).await;
    w.dave_stops_all().await;

    deliver_altered(t, agent, &[first], withhold).await;
    assert!(t.held(agent).await);
    assert_eq!(w.next_tool().await, Err(Outcome::PolicyDenied));
    let c = t.connect(agent).await;
    t.works_it_out(&w.clock, &w.all(), async || !t.held(agent).await)
        .await;
    let stops = agent.endpoint.andons(t.space).await.unwrap();
    assert!(stops[0].1.stop_execution, "it holds what the others hold");
    assert_eq!(w.next_tool().await, Err(Outcome::PolicyDenied));
    let Working { t, d, .. } = w;
    t.close(vec![c, d, p]).await;
}

/// Dave certified a key, and then Bob the same one, which counts for nobody who read Dave's. So nobody
/// counts what Bob grants Dave under it, nor that Dave lifts Alice's stop. The agent lacks Dave's
/// certificate and holds the key for Bob's. That was settled after something was missing, so it settles
/// nothing, and the agent waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_certified_after_something_missing_settles_nothing() {
    use rtk_policy::CapabilityIssuer;
    let lead = write("lead", 0, &["grant:issue", "andon"], &[]);
    let w = Working::start(13_861, Some(lead)).await;
    let (t, agent, dave, d) = (&w.t, &w.agent, &w.dave, &w.d);
    let others = [&t.alice, &t.bob, dave];
    let key = CapabilityIssuer::from_bytes(&[13; 32]);
    let first = t.send_raw(dave, CERTIFICATE, certificate_of(t, dave, &key));
    let first = d.wait_accepted(first.await, WAIT).await.unwrap();
    t.caught_up(&[&t.bob]).await;
    let copied = certificate_of(t, &t.bob, &key);
    let void = t.bob_sends(CERTIFICATE, copied, |_| (), |_| ()).await;
    assert_eq!(void, Err(Outcome::PolicyDenied));
    stop(t, &t.alice, &t.a).await;
    let grant = grants_andon(t, (&t.bob, t.bob.device, &key), dave).await;
    let void = t.bob_sends("rtk-sdk.grant/2", grant, |_| (), |_| ()).await;
    void.unwrap_err();
    let lift = t.send_raw(dave, STOP, stop_body(false)).await;
    let _ = d.wait_accepted(lift, WAIT).await;
    let stopped = async |member: &Member| {
        let stops = member.endpoint.andons(t.space).await.unwrap();
        stops.first().is_some_and(|(_, held)| held.stop_execution)
    };
    t.caught_up(&others).await;
    for member in others {
        assert!(stopped(member).await, "for them Dave lifted nothing");
    }

    deliver_altered(t, agent, &[first], withhold).await;
    assert!(t.held(agent).await);
    assert_eq!(w.next_tool().await, Err(Outcome::PolicyDenied));
    let c = t.connect(agent).await;
    t.works_it_out(&w.clock, &w.all(), async || !t.held(agent).await)
        .await;
    assert!(stopped(agent).await, "it holds what the others hold");
    assert_eq!(w.next_tool().await, Err(Outcome::PolicyDenied));
    let Working { t, d, .. } = w;
    t.close(vec![c, d]).await;
}

/// What that rule costs. The agent missed something of Dave's. Then Bob certified his key and granted
/// something under it. What is missing could have been a certificate of the same key, so the agent waits.
/// It was a role, which Dave may not create, or what others may make of his messages. Once the agent has the
/// copy, it goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_waited_for_what_was_no_certificate_goes_on() {
    for (seed, of_the_state) in [(13_881, true), (13_891, false)] {
        let lead = write("lead", 0, &["grant:issue", "andon"], &[]);
        let w = Working::start(seed, Some(lead)).await;
        let (t, agent, dave) = (&w.t, &w.agent, &w.dave);
        let (name, body) = match of_the_state {
            true => (ROLE, new_role(t, "own", dave, dave)),
            false => {
                let mut fewer = dave.endpoint.consent_for_narrowing().await.unwrap();
                fewer.rules.clear();
                let fewer = Signed::sign(fewer, &device_key(dave)).unwrap();
                let body = rtk_codec::to_vec(&fewer).unwrap();
                ("rtk-sdk.derivative-narrowing", body)
            }
        };
        let from = t.info_cursor(dave).await;
        t.send_raw(dave, name, body).await;
        let missing = Seq(from.0 + 1);
        eventually(&dave.endpoint, || async {
            t.info_cursor(dave).await >= missing
        })
        .await;
        t.caught_up(&[&t.bob]).await;
        harmless(t, &t.bob).await;
        grants_alice_andon(t).await;
        deliver_altered(t, agent, &[missing], withhold).await;
        assert!(t.held(agent).await);
        assert_eq!(w.next_tool().await, Err(Outcome::PolicyDenied));
        let c = t.connect(agent).await;
        t.works_it_out(&w.clock, &w.all(), async || !t.held(agent).await)
            .await;
        let policy = agent.endpoint.managed_policy(t.space).await.unwrap();
        assert_eq!(policy.grants.len(), 1);
        w.next_tool().await.unwrap();
        let Working { t, d, .. } = w;
        t.close(vec![c, d]).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_role_that_might_not_have_fit_waits_for_a_withheld_entry() {
    let w = Working::start(13_408, None).await;
    let t = &w.t;
    let first = harmless(t, &t.bob).await;
    let lead = write("lead", 0, &["andon"], &[w.dave.principal]);
    t.role(RoleMutation::Create, lead, &[&t.alice, &t.bob, &w.dave])
        .await;
    deliver_altered(t, &w.agent, &[first], withhold).await;
    assert!(t.held(&w.agent).await);
    let client = t.connect(&w.agent).await;
    t.works_it_out(&w.clock, &w.all(), async || !t.held(&w.agent).await)
        .await;
    let Working { t, d, .. } = w;
    t.close(vec![client, d]).await;
}

/// Bob certified two keys. The first one counts, so for everybody who read both the grant under the
/// second is void, and so is what Dave does by it: he lifts Alice's stop. The agent never got the first
/// key. It cannot tell that the second is void, but that an earlier one of Bob's may be missing, and
/// waits for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_grant_under_the_second_key_of_an_issuer_waits_for_the_first() {
    use rtk_policy::CapabilityIssuer;
    let w = Working::start(13_401, None).await;
    let (t, agent, dave, d) = (&w.t, &w.agent, &w.dave, &w.d);
    let (bob, space) = (&t.bob, t.space);
    let first = harmless(t, bob).await;
    let lead = write("lead", 0, &["grant:issue", "andon"], &[bob.principal]);
    let others = [&t.alice, bob, dave];
    t.role(RoleMutation::Create, lead, &others).await;

    let second = CapabilityIssuer::from_bytes(&[7; 32]);
    let key = certificate_of(t, bob, &second);
    let void = t
        .bob_sends("rtk-sdk.capability-issuer/1", key, |_| (), |_| ())
        .await;
    assert_eq!(void, Err(Outcome::CasConflict));
    let grant = grants_andon(t, (bob, bob.device, &second), dave).await;
    let void = t.bob_sends("rtk-sdk.grant/2", grant, |_| (), |_| ()).await;
    void.unwrap_err();
    stop(t, &t.alice, &t.a).await;
    let lift = t.send_raw(dave, STOP, stop_body(false)).await;
    d.wait_accepted(lift, WAIT).await.unwrap();
    let stopped = async |member: &Member| {
        let stops = member.endpoint.andons(space).await.unwrap();
        stops.first().is_some_and(|(_, held)| held.stop_execution)
    };
    t.caught_up(&others).await;
    for member in others {
        assert!(stopped(member).await, "for them Dave lifted nothing");
    }

    deliver_altered(t, agent, &[first], withhold).await;
    assert!(t.held(agent).await);
    assert_eq!(w.next_tool().await, Err(Outcome::PolicyDenied));
    let c = t.connect(agent).await;
    t.works_it_out(&w.clock, &w.all(), async || !t.held(agent).await)
        .await;
    assert!(stopped(agent).await, "it holds what the others hold");
    assert_eq!(w.next_tool().await, Err(Outcome::PolicyDenied));
    // Nor does it show anybody that Dave lifted something.
    #[cfg(feature = "surface")]
    {
        let lift = dave.endpoint.sent_ref(lift).await.unwrap();
        for reader in [&t.alice, agent] {
            let shown = reader.endpoint.message_view(lift).await.unwrap();
            let nothing = Some(rtk_api::dto::MessageContent::Unverified);
            assert_eq!(shown.content, nothing);
        }
    }
    let Working { t, d, .. } = w;
    t.close(vec![c, d]).await;
}

/// Bob lets Alice stop agents, and she has read it.
async fn grants_alice_andon(t: &Team) {
    let until = t.bob.endpoint.now();
    let grant = t.bob.endpoint.issue_grant(
        t.space,
        t.alice.principal,
        t.alice.endpoint.device_key(),
        rights(&["andon"]),
        until.saturating_add(DurationMs::from_mins(30)),
        None,
    );
    grant.await.unwrap();
    eventually(&t.alice.endpoint, || async {
        let policy = t.alice.endpoint.managed_policy(t.space).await.unwrap();
        policy.grants.len() == 1
    })
    .await;
}

/// What the rules above do not cost. Dave, who may only send, sent a control before Bob's grant that
/// opens for nobody. Whether that was after Bob certified his key or before, the agent goes on: Dave
/// could otherwise hold everybody's agents, and no copy would ever end it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_others_sent_before_a_grant_holds_nobody() {
    for (seed, before_the_key) in [(13_501, false), (13_511, true)] {
        let lead = write("lead", 0, &["grant:issue", "andon"], &[]);
        let w = Working::start(seed, Some(lead)).await;
        let (t, agent, dave) = (&w.t, &w.agent, &w.dave);
        if !before_the_key {
            harmless(t, &t.bob).await;
        }
        let garbage = aside(t, dave).await;
        if before_the_key {
            t.caught_up(&[&t.bob]).await;
            harmless(t, &t.bob).await;
        }
        grants_alice_andon(t).await;
        // The sender itself supplied an invalid MLS packet. A host changing
        // it without this key cannot produce the same evidence.
        let from = t.info_cursor(agent).await;
        for mut item in t.broker.log(t.space).await {
            if item.annotation.statement.seq <= from {
                continue;
            }
            if item.annotation.statement.seq == garbage {
                item.mls
                    .truncate(item.header.frame_content(&item.mls).unwrap().len());
                damage(&mut item.mls);
                item.header
                    .bind_frame(&device_key(dave), &mut item.mls)
                    .unwrap();
            }
            agent.endpoint.process_delivery(item).await.unwrap();
        }
        let policy = agent.endpoint.managed_policy(t.space).await.unwrap();
        assert_eq!(policy.grants.len(), 1);
        assert!(!t.held(agent).await);
        w.next_tool().await.unwrap();
        let Working { t, d, .. } = w;
        t.close(vec![d]).await;
    }
}

/// Carol knows of Bob's missing certificate only from Alice's handoff.
/// A second certificate in that handoff cannot vouch for a later grant.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_grant_under_a_key_that_only_the_handoff_called_missing() {
    for (seed, two) in [(13_601, false), (13_621, true)] {
        let (clock, mut t, dave, d) = with_mallory(seed, &[]).await;
        let spare = t.alice_away(seed + 10).await;
        let missing = harmless(&t, &t.bob).await;
        let second = rtk_policy::CapabilityIssuer::from_bytes(&[7; 32]);
        if two {
            let key = certificate_of(&t, &t.bob, &second);
            let void = t.bob_sends(CERTIFICATE, key, |_| (), |_| ()).await;
            assert_eq!(void, Err(Outcome::CasConflict));
        }
        t.caught_up(&[&dave]).await;
        d.close().await;
        t.away().await;
        deliver_altered(&t, &t.alice, &[missing], withhold).await;
        t.alice_back(spare).await;
        let carol = Member::enroll(&t.pki, seed + 4, PrincipalKind::Agent).await;
        for member in [&t.alice, &t.bob, &dave] {
            introduce(member, &carol).await;
        }
        let c = t.connect(&carol).await;
        t.admit(&carol).await;
        t.caught_up(&[&carol]).await;
        assert!(!t.held(&carol).await);
        // The right itself might not have fit. Alice learns this from her
        // acceptance, Carol from delivery after the incomplete Welcome.
        let lead = write(
            "lead",
            0,
            &["grant:issue", "andon", "invite"],
            &[t.bob.principal],
        );
        t.role(RoleMutation::Create, lead, &[&t.alice, &carol])
            .await;
        assert!(t.held(&t.alice).await);
        assert!(t.held(&carol).await);
        t.back().await;
        t.caught_up(&[&t.bob]).await;
        common::confirm_growth(&t.bob, t.space).await;
        if two {
            let grant = grants_andon(&t, (&t.bob, t.bob.device, &second), &dave).await;
            t.bob_sends(GRANT, grant, |_| (), |_| ()).await.unwrap_err();
        } else {
            let until = t.bob.endpoint.now();
            let grant = t.bob.endpoint.issue_grant(
                t.space,
                dave.principal,
                dave.endpoint.device_key(),
                rights(&["andon"]),
                until.saturating_add(DurationMs::from_mins(30)),
                None,
            );
            grant.await.unwrap();
        }
        t.caught_up(&[&t.bob, &carol]).await;
        assert!(t.held(&carol).await);
        t.works_it_out(&clock, &[&t.alice, &t.bob, &carol], async || {
            carol
                .endpoint
                .rejoin_request(t.space, t.bob.principal)
                .await
                .is_ok()
        })
        .await;
        let welcome = returning(&t, &carol, (&t.bob, t.b.as_ref().unwrap())).await;
        carol.endpoint.accept_welcome(welcome).await.unwrap();
        let policy = carol.endpoint.managed_policy(t.space).await.unwrap();
        assert_eq!(policy.grants.len(), usize::from(!two));
        t.close(vec![c]).await;
    }
}

/// The same holds for what is not of the state, where a commit or a right rests on it: the data that an
/// Add is checked against, and what ends an approval. Whoever came too late would otherwise judge the
/// commit, or the right, by something else than those who read it in time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_commit_or_a_right_rests_on_does_not_go_early() {
    let (_clock, t, _mallory, m) = with_mallory(13_701, &[]).await;
    let admission = "rtk-sdk.admission";
    let mut data = None;
    for item in t.broker.log(t.space).await {
        let message = item.annotation.statement.message_ref();
        if let Ok(body) = t.bob.endpoint.body(message).await
            && let Payload::Control(ControlPayload::Domain { name, body }) = body.payload
            && name == admission
        {
            data = Some(body);
        }
    }
    let data = data.expect("Alice let Mallory in by it");
    for (name, body) in [(admission, data), ("rtk-sdk.approval-revoke", vec![0])] {
        let mut asked = domain(&t, &t.alice, name, body.clone()).await;
        asked.retention = Some(at_most(MINUTE));
        let refused = t.alice.endpoint.send(asked).await.unwrap_err();
        assert_eq!(refused.outcome(), Outcome::PolicyDenied);
        let brief = domain(&t, &t.alice, name, body).await;
        let under = (at_most(MINUTE), rtk_proto::HeaderBurnClass::default());
        let sent = t.alice.endpoint.send_under(brief, under).await;
        let void = t.a.wait_accepted(sent.unwrap(), WAIT).await.unwrap_err();
        assert_eq!(void.outcome(), Outcome::HeaderMismatch, "{name}");
        let seq = t.info_cursor(&t.alice).await;
        t.caught_up(&[&t.bob]).await;
        let item = t.broker.log(t.space).await;
        let item = item
            .iter()
            .find(|item| item.annotation.statement.seq == seq);
        let message = item.unwrap().annotation.statement.message_ref();
        let refusal = t.bob.endpoint.refusal(message).await.unwrap().unwrap();
        assert_eq!(refusal.outcome, Outcome::HeaderMismatch, "{name}");
    }
    t.close(vec![m]).await;
}

/// Alice raised the space's ceiling, and the control in which she did never reached Bob. He knows that he
/// lacks something. He stops everybody's agents, and that counts for everybody.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_missed_that_the_ceiling_was_raised_can_still_stop_agents() {
    let mut t = team(13_801).await;
    let write = write("stopper", 0, &["andon"], &[t.bob.principal]);
    t.role(RoleMutation::Create, write, &[&t.alice, &t.bob])
        .await;
    set_ceiling(&t, 2).await;
    t.caught_up(&[&t.alice, &t.bob]).await;
    t.away().await;
    let raised = set_ceiling(&t, 4).await;
    deliver_altered(&t, &t.bob, &[raised], withhold).await;
    assert!(t.held(&t.bob).await);
    t.back().await;
    stop(&t, &t.bob, t.b.as_ref().unwrap()).await;
    t.caught_up(&[&t.alice]).await;
    assert!(stops_agents(&t, &t.alice).await);
    t.close(vec![]).await;
}

/// Alice raised the ceiling and quotes what she wrote. Bob never read that she raised it, so the quote
/// seems to outlive its source. It waits, and is there once he has the copy of the change.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_quote_under_a_ceiling_that_was_missed_is_judged_when_it_is_known() {
    let mut t = team(13_851).await;
    set_ceiling(&t, 2).await;
    t.caught_up(&[&t.alice, &t.bob]).await;
    t.away().await;
    let raised = set_ceiling(&t, 4).await;
    let info = t.alice.endpoint.space_info(t.space).await.unwrap();
    let said = says(&t, (&t.alice, &t.a), info.main_thread).await;
    // The quote ends with its source, later than it began.
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    let before = t.broker.log(t.space).await.len();
    quotes(&t, &t.alice, said).await.unwrap();
    eventually(&t.alice.endpoint, || async {
        t.broker.log(t.space).await.len() > before
    })
    .await;
    let quote = t.broker.log(t.space).await[before]
        .annotation
        .statement
        .message_ref();
    deliver_altered(&t, &t.bob, &[raised], withhold).await;
    assert!(t.held(&t.bob).await);
    let bob = &t.bob.endpoint;
    assert!(bob.body(quote).await.is_err());
    assert_eq!(bob.refusal(quote).await.unwrap(), None);
    t.back().await;
    t.ask(&[(&t.bob, t.b.as_ref().unwrap())]).await;
    t.released(&t.bob).await;
    let bob = &t.bob.endpoint;
    eventually(bob, || async { bob.body(quote).await.is_ok() }).await;
    let shown = bob.body(quote).await.unwrap().reply;
    assert!(matches!(
        shown,
        Some(rtk_sdk::ReplyState::Resolved(Some(_)))
    ));
    t.close(vec![]).await;
}

/// Alice's ceiling was four hours and is two, and she lets others copy what she writes. Bob never read
/// that she lowered it.
async fn bob_missed_that_the_ceiling_was_lowered(seed: u64) -> (Team, Seq) {
    let mut t = team(seed).await;
    decides_on_copies(&t, rtk_proto::DerivativeValue::Allow).await;
    set_ceiling(&t, 4).await;
    t.caught_up(&[&t.alice, &t.bob]).await;
    t.away().await;
    let lowered = set_ceiling(&t, 2).await;
    (t, lowered)
}
/// Alice decides on copies of her words in the space; where that was sequenced.
async fn decides_on_copies(t: &Team, value: rtk_proto::DerivativeValue) -> Seq {
    let decided = t.alice.endpoint.publish_derivative_consent(t.space, value);
    let decided = decided.await.unwrap();
    t.a.wait_accepted(decided, WAIT).await.unwrap()
}
/// What `member` holds of Alice's decision on copies.
async fn decision_of_alice(t: &Team, member: &Member) -> Option<rtk_proto::DerivativeValue> {
    let author = t.alice.principal;
    let held = member
        .endpoint
        .consent_projections(t.space, [author].into());
    let held = held.await.unwrap();
    let (now, day) = (member.endpoint.now(), DurationMs::from_days(1));
    let held = held.fresh(author, t.space, now, day);
    held.map(|held| held.value)
}

/// Bob missed that Alice lowered the ceiling, and nothing else. That she takes her consent back counts
/// for him at once, and after he has the copy of the change.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_missed_that_the_ceiling_was_lowered_obeys_a_withdrawn_consent() {
    use rtk_proto::DerivativeValue::{Allow, WithinSpace};
    let (t, lowered) = bob_missed_that_the_ceiling_was_lowered(14_001).await;
    assert_eq!(decision_of_alice(&t, &t.bob).await, Some(Allow));
    decides_on_copies(&t, WithinSpace).await;
    assert_eq!(decision_of_alice(&t, &t.alice).await, Some(WithinSpace));
    deliver_altered(&t, &t.bob, &[lowered], withhold).await;
    assert!(t.held(&t.bob).await);
    assert_eq!(decision_of_alice(&t, &t.bob).await, Some(WithinSpace));
    t.close(vec![]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withdrawn_consent_still_counts_once_the_missed_ceiling_is_known() {
    use rtk_proto::DerivativeValue::WithinSpace;
    let (mut t, lowered) = bob_missed_that_the_ceiling_was_lowered(14_011).await;
    decides_on_copies(&t, WithinSpace).await;
    deliver_altered(&t, &t.bob, &[lowered], withhold).await;
    t.back().await;
    t.ask(&[(&t.bob, t.b.as_ref().unwrap())]).await;
    t.released(&t.bob).await;
    assert_eq!(decision_of_alice(&t, &t.bob).await, Some(WithinSpace));
    t.close(vec![]).await;
}

/// The same with the data that an Add is checked against. If Bob took that for void, he would hold
/// Alice's honest commit against the space, and it would stop for him.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_missed_that_the_ceiling_was_lowered_follows_an_admission() {
    let (t, lowered) = bob_missed_that_the_ceiling_was_lowered(14_021).await;
    let (carol, c) = carol_of(&t, 14_023).await;
    t.admit(&carol).await;
    deliver_altered(&t, &t.bob, &[lowered], withhold).await;
    let reasons = t.bob.endpoint.contradictions(t.space).await.unwrap();
    assert!(reasons.is_empty(), "{reasons:?}");
    assert_eq!(t.state(&t.bob).await, SpaceState::Active);
    t.close(vec![c]).await;
}

/// Alice's controllers let others copy more of what she writes than she said last. Returns where that was
/// sequenced.
async fn loosens(t: &Team, value: rtk_proto::DerivativeValue) -> Seq {
    let alice = &t.alice.endpoint;
    let widening = alice.derivative_widening(t.space, value).await;
    let statement = rtk_proto::ControllerStatement {
        principal: t.alice.principal,
        body: widening.unwrap(),
        signed_at: alice.now(),
    };
    let keys = common::controller_keys(t.alice.principal);
    let keys: Vec<_> = keys.iter().collect();
    let decision = rtk_proto::SignedControllerStatement::sign_ed25519(statement, &keys);
    let widened = alice.widen_derivative_consent(decision.unwrap()).await;
    t.a.wait_accepted(widened.unwrap(), WAIT).await.unwrap()
}

/// Alice let others copy what she writes, took that back, and lets them quote again. Bob missed that
/// she took it back, so he could not take the last word for her own.
async fn bob_missed_that_alice_took_it_back(seed: u64) -> (Arc<ManualClock>, Team) {
    use rtk_proto::DerivativeValue::{Allow, Deny, WithinSpace};
    let clock = clock_at(-3 * 60 * 60 * 1000);
    let mut t = team_on(Pki::new(clock.clone()), seed).await;
    decides_on_copies(&t, Allow).await;
    t.caught_up(&[&t.alice, &t.bob]).await;
    t.away().await;
    let missing = decides_on_copies(&t, Deny).await;
    loosens(&t, WithinSpace).await;
    t.caught_up(&[&t.alice]).await;
    deliver_altered(&t, &t.bob, &[missing], withhold).await;
    assert!(t.held(&t.bob).await);
    assert_ne!(decision_of_alice(&t, &t.bob).await, Some(WithinSpace));
    t.back().await;
    (clock, t)
}

/// A real gap repair is held by both devices. A duplicate can arrive even after the
/// reader has erased the original and no longer has a gap to fill.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repairs_follow_local_deletion_on_both_devices_and_on_late_arrival() {
    #[derive(serde::Serialize, serde::Deserialize)]
    struct Repair {
        seq: Seq,
        body: serde_bytes::ByteBuf,
    }
    let (_clock, t) = bob_missed_that_alice_took_it_back(14_035).await;
    t.ask(&[(&t.bob, t.b.as_ref().unwrap())]).await;
    t.released(&t.bob).await;
    let log = t.broker.log(t.space).await;
    let name = "rtk-sdk.missed-copy/1";
    let mut found = None;
    for item in &log {
        let message = item.annotation.statement.message_ref();
        if let Ok(body) = t.bob.endpoint.body(message).await
            && let Payload::Control(ControlPayload::Domain {
                name: control,
                body,
            }) = body.payload
            && control == name
        {
            let repair: Repair = rtk_codec::from_slice(&body).unwrap();
            assert!(!repair.body.is_empty());
            let original = log
                .iter()
                .find(|entry| entry.annotation.statement.seq == repair.seq)
                .unwrap();
            found = Some((original.annotation.statement.message_ref(), message, body));
            break;
        }
    }
    let (original, copy, bytes) = found.expect("the missing decision was repaired");
    for member in [&t.alice, &t.bob] {
        member.endpoint.body(original).await.unwrap();
        member.endpoint.body(copy).await.unwrap();
    }
    t.bob.endpoint.burn_local(original).await.unwrap();
    t.alice.endpoint.body(copy).await.unwrap();
    let again = t.send_raw(&t.alice, name, bytes).await;
    t.a.wait_accepted(again, WAIT).await.unwrap();
    let late = t.alice.endpoint.sent_ref(again).await.unwrap();
    t.caught_up(&[&t.alice, &t.bob]).await;
    t.alice.endpoint.burn_local(original).await.unwrap();
    for member in [&t.alice, &t.bob] {
        for message in [original, copy, late] {
            assert_ne!(
                member.endpoint.erasure(message).await.unwrap(),
                rtk_sdk::Erasure::Held,
                "{message:?}"
            );
            assert!(member.endpoint.body(message).await.is_err());
        }
    }
    t.close(vec![]).await;
}

/// A copy of what he missed brings Bob to what Alice decided last.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_copy_of_a_withdrawn_consent_brings_the_last_one_with_it() {
    let (_clock, t) = bob_missed_that_alice_took_it_back(14_031).await;
    t.ask(&[(&t.bob, t.b.as_ref().unwrap())]).await;
    t.released(&t.bob).await;
    let last = Some(rtk_proto::DerivativeValue::WithinSpace);
    assert_eq!(decision_of_alice(&t, &t.bob).await, last);
    t.agree(&[&t.alice, &t.bob]).await;
    t.close(vec![]).await;
}

/// After a commit no copy helps any more, and Alice lets him in again. What he kept under the number of
/// her last decision does not stand against it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_return_after_a_missed_withdrawal_takes_the_last_consent() {
    let (_clock, t) = bob_missed_that_alice_took_it_back(14_041).await;
    let (carol, c) = carol_of(&t, 14_043).await;
    t.admit(&carol).await;
    t.caught_up(&[&t.alice, &t.bob]).await;
    t.asks_to_return(&t.bob, &t.alice).await;
    let welcome = returning(&t, &t.bob, (&t.alice, &t.a)).await;
    t.bob.endpoint.accept_welcome(welcome).await.unwrap();
    assert_eq!(t.state(&t.bob).await, SpaceState::Active);
    let last = Some(rtk_proto::DerivativeValue::WithinSpace);
    assert_eq!(decision_of_alice(&t, &t.bob).await, last);
    t.close(vec![c]).await;
}

/// What a device of `author` publishes under the number `cg`, dated `ahead` of its clock.
fn decision_on_copies(
    t: &Team,
    author: &Member,
    (cg, value): (u64, rtk_proto::DerivativeValue),
    ahead: DurationMs,
) -> rtk_policy::ConsentProjection {
    rtk_policy::ConsentProjection {
        principal: author.principal,
        space: t.space,
        cg,
        value,
        bridge_attachments: Default::default(),
        published_at: author.endpoint.now().saturating_add(ahead),
        bridge_threads: Default::default(),
    }
}
/// `author` publishes `decision` as it is; where that was sequenced.
async fn publishes_as_it_is(
    t: &Team,
    (author, client): (&Member, &BrokerClient),
    decision: &rtk_policy::ConsentProjection,
) -> Seq {
    let body = rtk_codec::to_vec(decision).unwrap();
    let sent = t.send_raw(author, "rtk-sdk.derivative-consent", body).await;
    let _ = client.wait_accepted(sent, WAIT).await;
    let log = t.broker.log(t.space).await;
    let last = log
        .iter()
        .rfind(|item| item.header.statement.sender_device == author.device);
    last.unwrap().annotation.statement.seq
}
/// What `member` holds of `author`.
async fn decision_of(
    t: &Team,
    member: &Member,
    author: &Member,
) -> Option<(u64, rtk_proto::DerivativeValue)> {
    let of = [author.principal].into();
    let held = member.endpoint.consent_projections(t.space, of);
    // Where something of the author's may be missing, it is held and shown as old.
    let (now, ever) = (member.endpoint.now(), DurationMs::from_days(1_000_000));
    let held = held.await.unwrap();
    let held = held.fresh(author.principal, t.space, now, ever);
    held.map(|held| (held.cg, held.value))
}
/// A second device of Alice's, a member as well.
async fn phone_of_alice(t: &mut Team, seed: u64) -> (Member, BrokerClient) {
    let phone = t.alice.link_device(&t.pki, seed).await;
    introduce(&t.alice, &phone).await;
    introduce(&t.bob, &phone).await;
    let p = t.connect(&phone).await;
    t.admit(&phone).await;
    t.confirmed(&phone).await;
    t.caught_up(&[&t.alice, &t.bob, &phone]).await;
    for member in [&t.alice, &t.bob, &phone] {
        common::confirm_growth(member, t.space).await;
    }
    (phone, p)
}

/// The first that Alice says about copies is dated ahead, so everybody refuses it and remembers its
/// number. A device that misses it takes what she had said before that for her first word. When it is let
/// in again it holds what the others do, and her delayed word counts for nothing, now and later.
async fn returns_to_a_refused_first_decision(seed: u64, own: bool) {
    use rtk_proto::DerivativeValue::Allow;
    let clock = clock_at(-3 * 60 * 60 * 1000);
    let mut t = team_on(Pki::new(clock.clone()), seed).await;
    let (phone, p) = phone_of_alice(&mut t, seed + 5).await;
    p.close().await;
    t.away().await;
    let late = decision_on_copies(&t, &t.alice, (3, Allow), DurationMs::ZERO);
    let ahead = decision_on_copies(&t, &t.alice, (4, Allow), DurationMs::from_days(1));
    let missing = publishes_as_it_is(&t, (&t.alice, &t.a), &ahead).await;
    publishes_as_it_is(&t, (&t.alice, &t.a), &late).await;
    assert_eq!(decision_of(&t, &t.alice, &t.alice).await, None);
    let (behind, other) = if own {
        (&phone, &t.bob)
    } else {
        (&t.bob, &phone)
    };
    deliver_altered(&t, behind, &[missing], withhold).await;
    assert_eq!(
        decision_of(&t, behind, &t.alice).await,
        Some((3, Allow)),
        "what the others refused"
    );
    let (b, o) = (t.connect(behind).await, t.connect(other).await);
    let (carol, c) = person(&t, seed + 3, &[&t.alice, &t.bob, &phone]).await;
    t.admit(&carol).await;
    t.caught_up(&[&t.alice, &t.bob, &phone]).await;
    t.may_return(behind, &t.alice).await;
    let welcome = returning(&t, behind, (&t.alice, &t.a)).await;
    behind.endpoint.accept_welcome(welcome).await.unwrap();
    assert_eq!(t.state(behind).await, SpaceState::Active);
    publishes_as_it_is(&t, (&t.alice, &t.a), &late).await;
    t.caught_up(&[&t.alice, &t.bob, &phone, &carol]).await;
    for member in [&t.alice, &t.bob, &phone, &carol] {
        assert_eq!(decision_of(&t, member, &t.alice).await, None);
    }
    t.close(vec![b, o, c]).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_return_gives_up_a_first_decision_that_the_others_refused() {
    returns_to_a_refused_first_decision(14_101, false).await;
}
/// The same for another device of hers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_return_gives_up_an_own_first_decision_that_the_others_refused() {
    returns_to_a_refused_first_decision(14_111, true).await;
}

/// Bob knows the number of Carol's first decision, which was refused. He comes back for a stop that he
/// missed, and what Alice hands him says something else of Carol. Only a later decision of hers takes the
/// place of what he knows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_return_does_not_undo_the_number_of_a_refused_first_decision() {
    use rtk_proto::DerivativeValue::Allow;
    for (seed, handed) in [
        (14_121, Some(4)),
        (14_131, Some(3)),
        (14_141, None),
        (14_151, Some(5)),
    ] {
        let mut t = team(seed).await;
        let (carol, c) = carol_of(&t, seed + 3).await;
        t.admit(&carol).await;
        t.confirmed(&carol).await;
        t.caught_up(&[&t.alice, &t.bob, &carol]).await;
        for member in [&t.alice, &t.bob, &carol] {
            common::confirm_growth(member, t.space).await;
        }
        let ahead = decision_on_copies(&t, &carol, (4, Allow), DurationMs::from_days(1));
        publishes_as_it_is(&t, (&carol, &c), &ahead).await;
        t.caught_up(&[&t.alice, &t.bob]).await;
        t.away().await;
        let missing = stop(&t, &t.alice, &t.a).await;
        deliver_altered(&t, &t.bob, &[missing], withhold).await;
        t.back().await;
        let others = [&t.alice, &t.bob, &carol];
        let (dave, d) = person(&t, seed + 5, &others).await;
        t.admit(&dave).await;
        t.caught_up(&[&t.alice, &t.bob]).await;
        t.asks_to_return(&t.bob, &t.alice).await;
        let says = handed.map(|cg| decision_on_copies(&t, &carol, (cg, Allow), DurationMs::ZERO));
        let lie = FalseState {
            decisions: [(carol.principal, says)].into(),
            ..Default::default()
        };
        t.alice.endpoint.falsify_state(t.space, lie).await.unwrap();
        let welcome = returning(&t, &t.bob, (&t.alice, &t.a)).await;
        let accepted = t.bob.endpoint.accept_welcome(welcome.clone()).await;
        let accepted = accepted.map(drop).map_err(|error| error.outcome());
        let expected = if handed == Some(5) {
            Ok(())
        } else {
            Err(Outcome::PolicyInputStale)
        };
        assert_eq!(accepted, expected, "{handed:?}");
        if handed == Some(3) {
            let endpoint = &t.bob.endpoint;
            let proposal = endpoint
                .propose_acknowledgment(rtk_sdk::Acknowledge::Contradiction(t.space))
                .await
                .unwrap();
            endpoint
                .confirm_recovery(proposal, common::confirmed(&t.bob, proposal).await)
                .await
                .unwrap();
            endpoint.accept_welcome(welcome).await.unwrap();
            let protected = decision_of(&t, &t.bob, &carol).await;
            assert!(protected.is_none_or(|(cg, value)| cg >= 4 && value != Allow));
        }
        t.close(vec![c, d]).await;
    }
}

/// Both lack something: Bob a stop, and Alice the first decision of Carol's, which was refused. So Alice
/// takes what Carol had said before that for her word, and Bob cannot come back through her. He hears that
/// asking again can help. It does, also after a restart: Carol lacks nothing and lets him in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_is_refused_by_one_that_is_behind_comes_back_through_another() {
    use rtk_proto::DerivativeValue::Allow;
    let mut t = team(14_181).await;
    let (carol, c) = carol_of(&t, 14_184).await;
    t.admit(&carol).await;
    t.confirmed(&carol).await;
    let members = [&t.alice, &t.bob, &carol];
    t.caught_up(&members).await;
    for member in members {
        common::confirm_growth(member, t.space).await;
    }
    let inviters = write("inviters", 0, &["invite"], &[carol.principal]);
    t.role(RoleMutation::Create, inviters, &members).await;
    t.caught_up(&members).await;
    t.away().await;
    let stopped = stop(&t, &t.alice, &t.a).await;
    let spare = t.alice_away(14_189).await;
    let late = decision_on_copies(&t, &carol, (3, Allow), DurationMs::ZERO);
    let ahead = decision_on_copies(&t, &carol, (4, Allow), DurationMs::from_days(1));
    let missing = publishes_as_it_is(&t, (&carol, &c), &ahead).await;
    publishes_as_it_is(&t, (&carol, &c), &late).await;
    deliver_altered(&t, &t.alice, &[missing], withhold).await;
    deliver_altered(&t, &t.bob, &[stopped], withhold).await;
    assert_eq!(decision_of(&t, &t.alice, &carol).await, Some((3, Allow)));
    assert_eq!(decision_of(&t, &t.bob, &carol).await, None);
    t.alice_back(spare).await;
    t.back().await;
    let others = [&t.alice, &t.bob, &carol];
    let (dave, d) = person(&t, 14_186, &others).await;
    t.admit(&dave).await;
    t.caught_up(&[&t.alice, &t.bob]).await;
    t.asks_to_return(&t.bob, &t.alice).await;
    let welcome = returning(&t, &t.bob, (&t.alice, &t.a)).await;
    let refused = t.bob.endpoint.accept_welcome(welcome).await;
    let refused = refused.map(drop).map_err(|error| error.outcome());
    assert_eq!(refused, Err(Outcome::PolicyInputStale));

    t.away().await;
    t.bob.reopen(&t.pki).await;
    t.back().await;
    t.caught_up(&[&carol]).await;
    let welcome = returning(&t, &t.bob, (&carol, &c)).await;
    t.bob.endpoint.accept_welcome(welcome).await.unwrap();
    assert_eq!(t.state(&t.bob).await, SpaceState::Active);
    publishes_as_it_is(&t, (&carol, &c), &late).await;
    t.caught_up(&[&t.bob, &carol]).await;
    for member in [&t.bob, &carol] {
        assert_eq!(decision_of(&t, member, &carol).await, None);
    }
    t.close(vec![c, d]).await;
}

/// Alice's laptop renews her permission, and is gone. Her phone lacks that, so it takes the no she says
/// there for the word that counts, while the others refuse it for its number. When the phone gets a copy
/// of the renewal, it says no once more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_no_that_a_copy_shows_to_be_lost_is_said_again() {
    use rtk_proto::DerivativeValue::{Allow, Deny};
    let mut t = team(14_161).await;
    let (phone, p) = phone_of_alice(&mut t, 14_166).await;
    decides_on_copies(&t, Allow).await;
    t.caught_up(&[&t.bob, &phone]).await;
    p.close().await;
    let renewed = decision_on_copies(&t, &t.alice, (2, Allow), DurationMs::ZERO);
    let missing = publishes_as_it_is(&t, (&t.alice, &t.a), &renewed).await;
    let _spare = t.alice_away(14_169).await;
    let no = phone.endpoint.publish_derivative_consent(t.space, Deny);
    no.await.unwrap();
    deliver_altered(&t, &phone, &[missing], withhold).await;
    let before = t.broker.log(t.space).await.len();
    let p = t.connect(&phone).await;
    eventually(&phone.endpoint, || async {
        t.broker.log(t.space).await.len() > before
    })
    .await;
    t.caught_up(&[&t.bob, &phone]).await;
    assert_eq!(decision_of(&t, &t.bob, &t.alice).await, Some((2, Allow)));
    assert_eq!(decision_of(&t, &phone, &t.alice).await, Some((2, Deny)));
    t.ask(&[(&phone, &p)]).await;
    eventually(&t.bob.endpoint, || async {
        decision_of(&t, &t.bob, &t.alice).await == Some((3, Deny))
    })
    .await;
    t.caught_up(&[&phone]).await;
    assert_eq!(decision_of(&t, &phone, &t.alice).await, Some((3, Deny)));
    t.close(vec![p]).await;
}

/// Alice allows copies on her laptop, and her phone, a member as well, is offline from then on. Bob may
/// invite, so that he can let the phone in again.
async fn phone_is_offline(seed: u64) -> (Team, Member) {
    phone_goes_offline(team(seed).await, seed, 1, None).await
}
/// The same in the team `t`, where she allows it under the number `cg`, also to `bridge`.
async fn phone_goes_offline(
    mut t: Team,
    seed: u64,
    cg: u64,
    bridge: Option<rtk_types::RegistrationId>,
) -> (Team, Member) {
    let (phone, p) = phone_of_alice(&mut t, seed + 5).await;
    let members = [&t.alice, &t.bob, &phone];
    let inviters = write("inviters", 0, &["invite"], &[t.bob.principal]);
    t.role(RoleMutation::Create, inviters, &members).await;
    allows(&t, cg, bridge).await;
    t.caught_up(&members).await;
    p.close().await;
    let held = decision_of(&t, &t.bob, &t.alice).await;
    assert_eq!(held, Some((cg, rtk_proto::DerivativeValue::Allow)));
    (t, phone)
}
/// The laptop publishes under the number `cg` that Alice allows copies, also to `bridge`; where that was
/// sequenced.
async fn allows(t: &Team, cg: u64, bridge: Option<rtk_types::RegistrationId>) -> Seq {
    let allow = (cg, rtk_proto::DerivativeValue::Allow);
    let mut allowed = decision_on_copies(t, &t.alice, allow, DurationMs::ZERO);
    allowed.bridge_attachments.extend(bridge);
    publishes_as_it_is(t, (&t.alice, &t.a), &allowed).await
}
/// The laptop renews what Alice allowed under the number `cg`; where that was sequenced.
async fn renews(t: &Team, cg: u64) -> Seq {
    allows(t, cg, None).await
}
/// Offline, Alice says `value` on her phone. It reads the log without what is `missing`, and sends that.
/// It takes it for the word that counts.
async fn phone_says(
    t: &Team,
    phone: &Member,
    value: rtk_proto::DerivativeValue,
    missing: &[Seq],
) -> Seq {
    let said = phone.endpoint.publish_derivative_consent(t.space, value);
    let said = said.await.unwrap();
    deliver_altered(t, phone, missing, withhold).await;
    let p = t.connect(phone).await;
    let seq = p.wait_accepted(said, WAIT).await.unwrap();
    t.caught_up(&[phone]).await;
    p.close().await;
    let held = decision_of(t, phone, &t.alice).await;
    assert_eq!(held.map(|held| held.1), Some(value));
    seq
}
/// Somebody joins, so no copy helps the phone any more, and Bob lets it in again. It is offline all the
/// time, and starts anew right after it took the Welcome.
async fn phone_returns(
    t: &Team,
    phone: &mut Member,
    seed: u64,
    others: &[&Member],
) -> (Member, BrokerClient) {
    let b = t.b.as_ref().unwrap();
    let mut known = vec![&t.alice, &t.bob, &*phone];
    known.extend(others);
    let (carol, c) = person(t, seed, &known).await;
    known.push(&carol);
    t.sees_what_is_current(&known).await;
    common::join(&t.pki, &t.bob, b, &carol, t.space).await;
    deliver_altered(t, phone, &[], withhold).await;
    eventually(&phone.endpoint, || async {
        let asked = phone.endpoint.rejoin_request(t.space, t.bob.principal);
        asked.await.is_ok()
    })
    .await;
    let request = phone.endpoint.rejoin_request(t.space, t.bob.principal);
    let pending = t.bob.endpoint.readmit(request.await.unwrap()).await;
    let pending = pending.unwrap();
    b.wait_accepted(pending.commit, WAIT).await.unwrap();
    deliver_altered(t, phone, &[], withhold).await;
    t.contradicted(phone).await;
    let welcome = t.bob.endpoint.welcome(pending).await.unwrap();
    phone.endpoint.accept_welcome(welcome).await.unwrap();
    assert_eq!(t.state(phone).await, SpaceState::Active);
    phone.reopen(&t.pki).await;
    (carol, c)
}
/// The phone goes online and says something, so whatever it had to say before that is in the log. Bob and
/// the phone read all of it, and hold `last` of Alice.
async fn phone_ends_with(t: &Team, phone: &Member, last: (u64, rtk_proto::DerivativeValue)) {
    let p = t.connect(phone).await;
    common::confirm_growth(phone, t.space).await;
    let main = phone.endpoint.space_info(t.space).await.unwrap();
    let said = phone
        .endpoint
        .send_text(t.space, main.main_thread, "back".into());
    p.wait_accepted(said.await.unwrap(), WAIT).await.unwrap();
    t.caught_up(&[&t.bob, phone]).await;
    for member in [&t.bob, phone] {
        assert_eq!(decision_of(t, member, &t.alice).await, Some(last));
    }
    // Nothing that was given up counts for what the phone itself does next.
    let policy = phone
        .endpoint
        .default_derivative_policy(t.space, None)
        .await;
    assert_eq!(policy.unwrap().project, last.1);
    p.close().await;
}

/// Alice says no on her phone, which missed that her laptop renewed her permission, once or twice. The
/// others refuse the no for its number, and the phone learns that only when it is let in again. It says no
/// once more, whatever number the others hold by then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_no_that_a_return_shows_to_be_lost_is_said_again() {
    use rtk_proto::DerivativeValue::{Allow, Deny};
    for (seed, renewals) in [(14_201, 1), (14_211, 2)] {
        let (mut t, mut phone) = phone_is_offline(seed).await;
        let mut missing = Vec::new();
        for cg in 2..2 + renewals {
            missing.push(renews(&t, cg).await);
        }
        let _spare = t.alice_away(seed + 8).await;
        phone_says(&t, &phone, Deny, &missing).await;
        t.caught_up(&[&t.bob]).await;
        let renewed = 1 + renewals;
        let held = decision_of(&t, &t.bob, &t.alice).await;
        assert_eq!(held, Some((renewed, Allow)));
        let (_, c) = phone_returns(&t, &mut phone, seed + 6, &[]).await;
        phone_ends_with(&t, &phone, (renewed + 1, Deny)).await;
        t.close(vec![c]).await;
    }
}

/// Everybody holds Alice's no. The phone misses that her controllers opened it again and one renewal, and
/// reads the next one, which raises the number of the no it holds. The no was said before the opening
/// all the same, so the phone closes nothing when it is let in again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_return_leaves_open_what_the_controllers_opened_after_the_no() {
    use rtk_proto::DerivativeValue::{Allow, Deny};
    let (mut t, mut phone) = phone_is_offline(14_221).await;
    decides_on_copies(&t, Deny).await;
    deliver_altered(&t, &phone, &[], withhold).await;
    let missing = [loosens(&t, Allow).await, renews(&t, 4).await];
    renews(&t, 5).await;
    let _spare = t.alice_away(14_229).await;
    deliver_altered(&t, &phone, &missing, withhold).await;
    assert_eq!(decision_of(&t, &phone, &t.alice).await, Some((5, Deny)));
    let (_, c) = phone_returns(&t, &mut phone, 14_227, &[]).await;
    phone_ends_with(&t, &phone, (5, Allow)).await;
    t.close(vec![c]).await;
}

/// The phone's first no lost to a renewal it missed, and a second, stricter one was still waiting when it
/// was let in again. What waited fails then, but not without being said.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_waiting_no_that_fails_on_a_return_is_said_again_with_the_lost_one() {
    use rtk_proto::DerivativeValue::{Allow, Deny, WithinSpace};
    let (mut t, mut phone) = phone_is_offline(14_231).await;
    let missing = renews(&t, 2).await;
    let _spare = t.alice_away(14_239).await;
    phone_says(&t, &phone, WithinSpace, &[missing]).await;
    t.caught_up(&[&t.bob]).await;
    let held = decision_of(&t, &t.bob, &t.alice).await;
    assert_eq!(held, Some((2, Allow)));
    let waits = phone.endpoint.publish_derivative_consent(t.space, Deny);
    waits.await.unwrap();
    let (_, c) = phone_returns(&t, &mut phone, 14_237, &[]).await;
    phone_ends_with(&t, &phone, (3, Deny)).await;
    t.close(vec![c]).await;
}

/// The phone's no lost to a renewal it missed. The laptop said it again, and then Alice's controllers
/// opened. The phone gets one copy after the other, and the first shows it the loss alone. It closes
/// nothing, whether it had read the opening before or gets that as the last copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn copies_that_come_one_by_one_close_nothing_that_was_opened_later() {
    use rtk_proto::DerivativeValue::{Allow, Deny};
    for (seed, read_the_opening) in [(14_241, true), (14_251, false)] {
        let (mut t, phone) = phone_is_offline(seed).await;
        let renewed = renews(&t, 2).await;
        // The laptop answers only once the phone is offline again.
        let spare = t.alice_away(seed + 7).await;
        phone_says(&t, &phone, Deny, &[renewed]).await;
        t.alice_back(spare).await;
        eventually(&t.bob.endpoint, || async {
            decision_of(&t, &t.bob, &t.alice).await == Some((3, Deny))
        })
        .await;
        t.caught_up(&[&t.alice]).await;
        let again = t.info_cursor(&t.alice).await;
        let opened = loosens(&t, Allow).await;
        let missing = if read_the_opening {
            vec![again]
        } else {
            vec![again, opened]
        };
        deliver_altered(&t, &phone, &missing, withhold).await;
        // It reads all the answers before it can send anything else.
        let spare = t.alice_away(seed + 8).await;
        t.away().await;
        let p = t.connect(&phone).await;
        t.ask(&[(&phone, &p)]).await;
        p.close().await;
        t.alice_back(spare).await;
        t.back().await;
        eventually(&t.bob.endpoint, || async {
            deliver_altered(&t, &phone, &[], withhold).await;
            decision_of(&t, &phone, &t.alice).await == Some((4, Allow))
        })
        .await;
        phone_ends_with(&t, &phone, (4, Allow)).await;
        t.close(vec![]).await;
    }
}

/// Everybody holds Alice's no, and the phone missed that her controllers opened again. It takes the
/// permission from a bridge by itself, under the number of that opening, so the others refuse that. Her no
/// is only copied there, and stays older than the opening. But an opening gives no bridge anything. So the
/// phone takes the permission from the bridge once more and leaves the rest open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_opening_does_not_hide_that_a_bridge_lost_the_permission() {
    use rtk_proto::DerivativeValue::{Allow, Deny};
    let bridge = rtk_types::RegistrationId::from_bytes([7; 16]);
    // Only the first publication of all can name a bridge that no manifest names.
    let (mut t, mut phone) = phone_goes_offline(team(14_261).await, 14_261, 2, Some(bridge)).await;
    assert!(names_a_bridge(&t, &phone).await);
    decides_on_copies(&t, Deny).await;
    deliver_altered(&t, &phone, &[], withhold).await;
    let missing = [loosens(&t, Allow).await, allows(&t, 5, Some(bridge)).await];
    let _spare = t.alice_away(14_269).await;
    let gives_up = phone.endpoint.sync_bridge_consent(t.space, vec![]).await;
    let gives_up = gives_up.unwrap().expect("a withdrawal");
    deliver_altered(&t, &phone, &missing, withhold).await;
    let p = t.connect(&phone).await;
    p.wait_accepted(gives_up, WAIT).await.unwrap();
    t.caught_up(&[&t.bob, &phone]).await;
    p.close().await;
    assert!(!names_a_bridge(&t, &phone).await);
    assert!(names_a_bridge(&t, &t.bob).await);
    let (_, c) = phone_returns(&t, &mut phone, 14_267, &[]).await;
    phone_ends_with(&t, &phone, (6, Allow)).await;
    for member in [&t.bob, &phone] {
        assert!(!names_a_bridge(&t, member).await);
    }
    t.close(vec![c]).await;
}
/// The phone said its lost no again when it was let in, and that was sequenced. Then Alice's controllers
/// opened, which the phone missed. A second return says nothing more against that. A device waits an hour
/// before it asks to be let in once more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_no_that_was_said_again_does_not_close_a_later_opening_on_the_next_return() {
    use rtk_proto::DerivativeValue::{Allow, Deny};
    let clock = clock_at(-3 * 60 * 60 * 1000);
    let t = team_on(Pki::new(clock.clone()), 14_271).await;
    let (mut t, mut phone) = phone_goes_offline(t, 14_271, 1, None).await;
    let missing = renews(&t, 2).await;
    let spare = t.alice_away(14_279).await;
    phone_says(&t, &phone, Deny, &[missing]).await;
    let (carol, c) = phone_returns(&t, &mut phone, 14_277, &[]).await;
    phone_ends_with(&t, &phone, (3, Deny)).await;
    introduce(&t.alice, &carol).await;
    t.alice_back(spare).await;
    t.caught_up(&[&t.alice]).await;
    common::confirm_growth(&t.alice, t.space).await;
    let missing = [loosens(&t, Allow).await, renews(&t, 5).await];
    deliver_altered(&t, &phone, &missing, withhold).await;
    let held = decision_of(&t, &phone, &t.alice).await;
    assert_eq!(held.map(|held| held.1), Some(Deny));
    clock.advance(DurationMs::from_mins(61));
    let (_, d) = phone_returns(&t, &mut phone, 14_278, &[&carol]).await;
    phone_ends_with(&t, &phone, (5, Allow)).await;
    t.close(vec![c, d]).await;
}

/// Alice's phone and her tablet both counted a no that the others had refused. The phone is let in again
/// first and says it once more. The tablet comes later and has nothing left to say.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_second_device_that_returns_does_not_say_the_same_no_again() {
    use rtk_proto::DerivativeValue::Deny;
    let (mut t, mut phone) = phone_is_offline(14_281).await;
    let (mut tablet, p) = phone_of_alice(&mut t, 14_290).await;
    p.close().await;
    phone.facts = tablet.facts.clone();
    introduce(&phone, &tablet).await;
    let missing = renews(&t, 2).await;
    let _spare = t.alice_away(14_289).await;
    phone_says(&t, &phone, Deny, &[missing]).await;
    deliver_altered(&t, &tablet, &[missing], withhold).await;
    assert_eq!(decision_of(&t, &tablet, &t.alice).await, Some((2, Deny)));
    let (carol, c) = phone_returns(&t, &mut phone, 14_287, &[&tablet]).await;
    phone_ends_with(&t, &phone, (3, Deny)).await;
    let (_, d) = phone_returns(&t, &mut tablet, 14_288, &[&phone, &carol]).await;
    phone_ends_with(&t, &tablet, (3, Deny)).await;
    t.close(vec![c, d]).await;
}
/// Alice's tablet was away while her phone's no lost to a renewal, her laptop said it again and her
/// controllers opened after that. The tablet reads all of it in one go. It wants to repeat the no when it
/// comes to that, and by the end there is nothing left to say.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_reads_late_closes_nothing_that_was_opened_later() {
    use rtk_proto::DerivativeValue::{Allow, Deny};
    let (mut t, phone) = phone_is_offline(14_301).await;
    let (tablet, p) = phone_of_alice(&mut t, 14_310).await;
    p.close().await;
    let renewed = renews(&t, 2).await;
    let spare = t.alice_away(14_309).await;
    phone_says(&t, &phone, Deny, &[renewed]).await;
    t.alice_back(spare).await;
    eventually(&t.bob.endpoint, || async {
        decision_of(&t, &t.bob, &t.alice).await == Some((3, Deny))
    })
    .await;
    t.caught_up(&[&t.alice]).await;
    loosens(&t, Allow).await;
    deliver_altered(&t, &tablet, &[], withhold).await;
    phone_ends_with(&t, &tablet, (4, Allow)).await;
    t.close(vec![]).await;
}
/// Whether a bridge may carry what Alice writes, as `member` holds it.
async fn names_a_bridge(t: &Team, member: &Member) -> bool {
    let author = t.alice.principal;
    let held = member
        .endpoint
        .consent_projections(t.space, [author].into());
    let held = held.await.unwrap();
    let (now, day) = (member.endpoint.now(), DurationMs::from_days(1));
    let held = held.fresh(author, t.space, now, day).unwrap();
    !held.bridge_attachments.is_empty()
}

/// Alice says no on her laptop, which is offline. Before that is sent, the laptop reads that a first word
/// of her phone was refused, under a higher number. She has said no all the same: opening takes her
/// controllers, no bridge is let in beside it, and the no ends in force.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_no_that_waits_counts_for_its_author_whatever_number_was_refused() {
    use rtk_proto::DerivativeValue::{Allow, Deny};
    let mut t = team(14_171).await;
    let (phone, p) = phone_of_alice(&mut t, 14_176).await;
    let spare = t.alice_away(14_179).await;
    let laptop = &t.alice.endpoint;
    laptop
        .publish_derivative_consent(t.space, Deny)
        .await
        .unwrap();
    let ahead = decision_on_copies(&t, &phone, (4, Allow), DurationMs::from_days(1));
    publishes_as_it_is(&t, (&phone, &p), &ahead).await;
    deliver_altered(&t, &t.alice, &[], withhold).await;
    let opened = laptop.publish_derivative_consent(t.space, Allow).await;
    let refused = opened.map(drop).map_err(|error| error.outcome());
    assert_eq!(refused, Err(Outcome::CeremonyRequired));
    t.alice_back(spare).await;
    let last = Some((5, Deny));
    eventually(&t.bob.endpoint, || async {
        decision_of(&t, &t.bob, &t.alice).await == last
    })
    .await;
    t.caught_up(&[&t.alice, &phone]).await;
    for member in [&t.alice, &phone] {
        assert_eq!(decision_of(&t, member, &t.alice).await, last);
    }
    t.close(vec![p]).await;
}

/// Nobody may copy from `thread` any more, says `author`; where that was sequenced.
async fn closes(t: &Team, author: &Member, thread: rtk_types::ThreadId) -> Seq {
    use rtk_proto::{ConsentAction, ConsentDecision, ConsentRule, ConsentScope, ConsentSubject};
    let endpoint = &author.endpoint;
    let held = endpoint.consent_manifest(author.principal).await.unwrap();
    let mut next = held.unwrap().statement;
    next.base_version = Some(next.version);
    next.version += 1;
    let (action, scope) = (
        ConsentAction::Derivatives,
        ConsentScope::Thread(t.space, thread),
    );
    let deny = ConsentDecision::Deny;
    let rule = ConsentRule::new(
        ConsentSubject::Anyone,
        action,
        deny,
        None,
        scope,
        None,
        false,
        None,
        None,
    );
    next.rules.push(rule.unwrap());
    let before = t.info_cursor(author).await;
    let said = async || {
        let name = "rtk-sdk.derivative-narrowing".into();
        let said = endpoint.control_records(t.space, name, before, 1).await;
        said.unwrap().first().map(|record| record.message.seq)
    };
    endpoint.narrow_consent(next).await.unwrap();
    eventually(endpoint, || async { said().await.is_some() }).await;
    said().await.unwrap()
}

/// A message in one thread.
type Said = (rtk_types::ThreadId, MessageRef);
fn some_words(text: &str) -> Payload {
    Payload::Text(rtk_proto::TextPayload {
        text: text.into(),
        supersedes: None,
    })
}
/// `author` writes something that may be copied for all it says about that there.
async fn says(
    t: &Team,
    (author, client): (&Member, &BrokerClient),
    thread: rtk_types::ThreadId,
) -> Said {
    let mut open = Compose::new(t.space, thread, some_words("said by the author"));
    open.derivative_policy.snapshot = rtk_proto::DerivativeValue::Allow;
    let sent = author.endpoint.send(open).await.unwrap();
    client.wait_accepted(sent, WAIT).await.unwrap();
    (thread, author.endpoint.sent_ref(sent).await.unwrap())
}
/// `member` quotes `said` in its thread.
async fn quotes(t: &Team, member: &Member, (thread, message): Said) -> Result<(), Outcome> {
    let excerpt = rtk_proto::Excerpt::Text("said".into());
    let mut compose = Compose::new(t.space, thread, some_words("as you said"));
    compose.reply_to = Some(message);
    compose.quote = Some(rtk_proto::Quote {
        excerpt_digest: rtk_sdk::excerpt_digest(&excerpt).unwrap(),
        excerpt,
    });
    let sent = member.endpoint.send(compose).await;
    sent.map(drop).map_err(|error| error.outcome())
}
/// Whether `member` may let `message` leave the space through a link, by what it knows of its author.
async fn leaves(t: &Team, member: &Member, (_, message): Said) -> bool {
    let link = rtk_policy::LinkRequest::default();
    let looked = member
        .endpoint
        .preflight_link_inputs(t.space, vec![message], link);
    looked.await.unwrap().author_allows
}

/// Bob missed something that Alice said about copies of her words. What she says of the other kind
/// later leaves that open, also where her device only says the same again: he copies nothing of hers. It
/// ends once he has the missed one, or once she said both anew (§12.9).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_an_author_says_later_ends_only_what_it_takes_the_place_of() {
    use rtk_proto::DerivativeValue::{Allow, WithinSpace};
    for (seed, missed_thread, by_copy) in [
        (14_051, true, true),
        (14_061, true, false),
        (14_071, false, false),
    ] {
        let mut t = team(seed).await;
        let both = [&t.alice, &t.bob];
        for member in both {
            common::confirm_growth(member, t.space).await;
        }
        let alice = &t.alice.endpoint;
        decides_on_copies(&t, Allow).await;
        let main = alice.space_info(t.space).await.unwrap().main_thread;
        let aside = alice.create_thread(t.space, "aside".into()).await.unwrap();
        let other = alice.create_thread(t.space, "other".into()).await.unwrap();
        let mut said = Vec::new();
        for thread in [main, aside] {
            said.push(says(&t, (&t.alice, &t.a), thread).await);
        }
        t.caught_up(&both).await;
        for message in &said {
            assert_eq!(quotes(&t, &t.bob, *message).await, Ok(()));
            assert!(leaves(&t, &t.bob, *message).await);
        }

        t.away().await;
        let missed = if missed_thread {
            let missed = closes(&t, &t.alice, aside).await;
            decides_on_copies(&t, Allow).await;
            missed
        } else {
            let missed = decides_on_copies(&t, WithinSpace).await;
            closes(&t, &t.alice, aside).await;
            missed
        };
        t.caught_up(&[&t.alice]).await;
        deliver_altered(&t, &t.bob, &[missed], withhold).await;
        for message in &said {
            assert_eq!(
                quotes(&t, &t.bob, *message).await,
                Err(Outcome::PolicyInputStale)
            );
            assert!(!leaves(&t, &t.bob, *message).await);
        }

        if by_copy {
            t.back().await;
            t.ask(&[(&t.bob, t.b.as_ref().unwrap())]).await;
            t.released(&t.bob).await;
        } else {
            if missed_thread {
                closes(&t, &t.alice, other).await;
            } else {
                decides_on_copies(&t, WithinSpace).await;
            }
            t.caught_up(&[&t.alice]).await;
            deliver_altered(&t, &t.bob, &[], withhold).await;
        }
        assert_eq!(quotes(&t, &t.bob, said[0]).await, Ok(()));
        assert_eq!(leaves(&t, &t.bob, said[0]).await, missed_thread);
        let refused = Err(Outcome::DeclinedByRecipientPolicy);
        assert_eq!(quotes(&t, &t.bob, said[1]).await, refused);
        assert!(!leaves(&t, &t.bob, said[1]).await);
        t.close(vec![]).await;
    }
}

/// Alice made the space, so its own key is hers, and her phone grants under a key of its own. The phone is
/// removed, and that key goes with it. What it granted Bob ends for everybody, because nobody who comes
/// later could check it, and what stands under the space's key stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_the_creators_removed_phone_granted_ends_with_its_key() {
    let mut t = team(13_901).await;
    let phone = t.alice.link_device(&t.pki, 13_903).await;
    introduce(&t.alice, &phone).await;
    introduce(&t.bob, &phone).await;
    let p = t.connect(&phone).await;
    t.admit(&phone).await;
    t.confirmed(&phone).await;
    let all = [&t.alice, &t.bob, &phone];
    t.caught_up(&all).await;
    for member in all {
        common::confirm_growth(member, t.space).await;
    }
    let until = t.bob.endpoint.now();
    let until = until.saturating_add(DurationMs::from_mins(30));
    let bob = (t.bob.principal, t.bob.endpoint.device_key());
    for (count, (issuer, right)) in [(&t.alice, "role:create"), (&phone, "andon")]
        .into_iter()
        .enumerate()
    {
        let grant =
            (issuer.endpoint).issue_grant(t.space, bob.0, bob.1, rights(&[right]), until, None);
        grant.await.unwrap();
        for member in all {
            eventually(&member.endpoint, || async {
                let policy = member.endpoint.managed_policy(t.space).await.unwrap();
                policy.grants.len() == count + 1
            })
            .await;
        }
    }
    stop(&t, &t.bob, t.b.as_ref().unwrap()).await;
    t.caught_up(&all).await;

    p.close().await;
    let removal = t.alice.endpoint.remove_device(t.space, phone.device).await;
    t.a.wait_accepted(removal.unwrap(), WAIT).await.unwrap();
    t.caught_up(&[&t.alice, &t.bob]).await;
    for member in [&t.alice, &t.bob] {
        let policy = member.endpoint.managed_policy(t.space).await.unwrap();
        let mut left = policy.grants.iter().map(|grant| &grant.statement);
        assert_eq!(left.next().unwrap().device, t.alice.device);
        assert_eq!(left.next(), None, "the phone's grant outlived its key");
    }
    let (all_agents, stops) = (AndonScope::Space, AndonControl::StopExecution);
    let lift = t.bob.endpoint.andon(t.space, all_agents, stops, false);
    assert_eq!(
        lift.await.unwrap_err().outcome(),
        Outcome::PolicyDenied,
        "Bob lifts a stop by what the removed phone granted"
    );
    let (carol, c) = carol_of(&t, 13_904).await;
    t.admit(&carol).await;
    t.confirmed(&carol).await;
    t.agree(&[&t.alice, &t.bob, &carol]).await;
    t.close(vec![c]).await;
}

/// The signed grant in the body that [`grants_andon`] makes.
fn grant_in(body: &[u8]) -> Signed<rtk_sdk::GrantIssuance> {
    #[derive(serde::Serialize, serde::Deserialize)]
    struct Conferral {
        statement: Signed<rtk_sdk::GrantIssuance>,
        #[serde(rename = "postures")]
        _postures: Vec<()>,
    }
    rtk_codec::from_slice::<Conferral>(body).unwrap().statement
}

/// Alice hands Carol a state in which a grant of hers stands beside its revocation. Both are signed, but
/// no member holds both: Carol refuses the state, or Bob could lift a stop for her that stands for
/// everybody else.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_state_with_a_grant_beside_its_revocation_is_refused() {
    let t = team(13_911).await;
    let until = t.bob.endpoint.now();
    let grant = t.alice.endpoint.issue_grant(
        t.space,
        t.bob.principal,
        t.bob.endpoint.device_key(),
        rights(&["andon"]),
        until.saturating_add(DurationMs::from_mins(30)),
        None,
    );
    let capability = grant.await.unwrap();
    let policy = async || t.alice.endpoint.managed_policy(t.space).await.unwrap();
    eventually(&t.alice.endpoint, || async {
        policy().await.grants.len() == 1
    })
    .await;
    let signed = policy().await.grants.remove(0);
    let revoked = t.alice.endpoint.revoke_grant(t.space, capability).await;
    revoked.unwrap();
    eventually(&t.alice.endpoint, || async {
        policy().await.grants.is_empty()
    })
    .await;
    let held = policy().await.revoked;
    let mut ids = signed.statement.revocation.iter();
    assert!(ids.all(|id| held.contains_key(id)));

    let lie = FalseState {
        grants: vec![signed],
        ..Default::default()
    };
    t.alice.endpoint.falsify_state(t.space, lie).await.unwrap();
    let (carol, c) = carol_of(&t, 13_913).await;
    let invitation = t.invitation(&carol).await;
    let (_, welcome) = t.welcome(&carol, invitation).await;
    let taken = carol.endpoint.accept_welcome(welcome).await;
    let refused = taken.map(drop).map_err(|error| error.outcome());
    assert_eq!(refused, Err(Outcome::HeaderMismatch));
    t.close(vec![c]).await;
}

/// A revocation is not lost because the grant it names comes after it, nor because it names one of two
/// grants of the same capability. Everybody then holds the revocation and no such grant, so whoever comes
/// later takes the state.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_ends_what_comes_after_it_and_what_shares_its_capability() {
    let t = team(13_921).await;
    let (dave, d) = carol_of(&t, 13_923).await;
    t.admit(&dave).await;
    t.confirmed(&dave).await;
    let all = [&t.alice, &t.bob, &dave];
    t.caught_up(&all).await;
    common::confirm_growth(&t.bob, t.space).await;
    let lead = write("lead", 0, &["grant:issue", "andon"], &[t.bob.principal]);
    t.role(RoleMutation::Create, lead, &all).await;
    let key = rtk_policy::CapabilityIssuer::from_bytes(&[8; 32]);
    let certificate = certificate_of(&t, &t.bob, &key);
    let sent = t.bob_sends(CERTIFICATE, certificate, |_| (), |_| ()).await;
    sent.unwrap();
    let bob = (&t.bob, t.bob.device, &key);
    let held = async |count: usize| {
        t.caught_up(&all).await;
        for member in all {
            let policy = member.endpoint.managed_policy(t.space).await.unwrap();
            assert_eq!(policy.grants.len(), count);
        }
    };

    let minted = t.bob.endpoint.now();
    let mut parts = Vec::new();
    for part in [1, 2] {
        let grant = grants_andon_part(&t, bob, &dave, Some((minted, part))).await;
        parts.push(grant_in(&grant).statement.revocation);
        let sent = t.bob_sends(GRANT, grant, |_| (), |_| ()).await;
        sent.unwrap();
    }
    assert_eq!(parts[0][0], parts[1][0]);
    assert_ne!(parts[0][1], parts[1][1]);
    held(2).await;
    t.bob_revokes(vec![parts[0][1].clone()]).await.unwrap();
    held(0).await;

    let grant = grants_andon(&t, bob, &dave).await;
    let ids = grant_in(&grant).statement.revocation;
    t.bob_revokes(ids).await.unwrap();
    let _ = t.bob_sends(GRANT, grant, |_| (), |_| ()).await;
    held(0).await;

    // A late grant can reveal the common root even after all ordinary slots filled.
    let earlier = rtk_types::Timestamp::from_millis(minted.as_millis() - 10_000);
    let late = grants_andon_part(&t, bob, &dave, Some((earlier, 7))).await;
    let ids = grant_in(&late).statement.revocation;
    t.bob_revokes(vec![ids[1].clone()]).await.unwrap();
    t.caught_up(&all).await;
    for member in all {
        member
            .endpoint
            .fill_grant_reservation(t.space)
            .await
            .unwrap();
    }
    t.bob_sends(GRANT, late, |_| (), |_| ()).await.unwrap();
    held(0).await;
    for member in all {
        let policy = member.endpoint.managed_policy(t.space).await.unwrap();
        assert!(policy.revoked.contains_key(&ids[0]));
    }
    let (erin, e) = person(&t, 13_924, &all).await;
    t.admit(&erin).await;
    t.confirmed(&erin).await;
    t.close(vec![d, e]).await;
}

/// Two grants of one capability and a revocation that names only the first of them. In whatever order the
/// three come, everybody ends up with neither, and whoever joins later as well. Dave, who may not grant
/// anything, ends nothing by naming a grant before it comes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_ends_the_same_grants_in_whatever_order_they_come() {
    enum Sent {
        First,
        Second,
        End,
    }
    use Sent::{End, First, Second};
    let t = team(13_941).await;
    let (dave, d) = carol_of(&t, 13_943).await;
    t.admit(&dave).await;
    t.confirmed(&dave).await;
    let all = [&t.alice, &t.bob, &dave];
    t.caught_up(&all).await;
    common::confirm_growth(&t.bob, t.space).await;
    let lead = write("lead", 0, &["grant:issue", "andon"], &[t.bob.principal]);
    t.role(RoleMutation::Create, lead, &all).await;
    let key = rtk_policy::CapabilityIssuer::from_bytes(&[8; 32]);
    let certificate = certificate_of(&t, &t.bob, &key);
    let sent = t.bob_sends(CERTIFICATE, certificate, |_| (), |_| ()).await;
    sent.unwrap();
    let bob = (&t.bob, t.bob.device, &key);
    // Each time of another capability, minted in another second.
    let start = t.bob.endpoint.now().as_millis();
    let parts = async |of: u64| {
        let minted = rtk_types::Timestamp::from_millis(start - of * 1000);
        let first = grants_andon_part(&t, bob, &dave, Some((minted, 1))).await;
        let second = grants_andon_part(&t, bob, &dave, Some((minted, 2))).await;
        let ids = [&first, &second].map(|grant| grant_in(grant).statement.revocation);
        assert_eq!(ids[0][0], ids[1][0]);
        assert_ne!(ids[0][1], ids[1][1]);
        (first, second, ids)
    };

    let orders = [
        [First, Second, End],
        [Second, End, First],
        [First, End, Second],
        [End, First, Second],
        [End, Second, First],
    ];
    let mut shared = Vec::new();
    for (of, order) in (1..).zip(orders) {
        let (first, second, ids) = parts(of).await;
        for sent in order {
            match sent {
                First => drop(t.bob_sends(GRANT, first.clone(), |_| (), |_| ()).await),
                Second => drop(t.bob_sends(GRANT, second.clone(), |_| (), |_| ()).await),
                End => t.bob_revokes(vec![ids[0][1].clone()]).await.unwrap(),
            }
        }
        t.caught_up(&all).await;
        for member in all {
            let policy = member.endpoint.managed_policy(t.space).await.unwrap();
            assert!(policy.grants.is_empty(), "a grant is left in order {of}");
        }
        assert!(!shared.contains(&ids[0][0]), "the same capability again");
        shared.push(ids[0][0].clone());
    }

    let (first, second, ids) = parts(20).await;
    t.bob_sends(GRANT, second, |_| (), |_| ()).await.unwrap();
    let ends = Revocation {
        space: t.space,
        issuer: dave.device,
        ids: vec![ids[0][1].clone()],
    };
    let ends = Signed::sign(ends, &device_key(&dave)).unwrap();
    let ends = rtk_codec::to_vec(&ends).unwrap();
    let ends = t.send_raw(&dave, "rtk-sdk.grant-revoke", ends).await;
    let ended = d.wait_accepted(ends, WAIT).await.map(drop);
    assert_eq!(
        ended.map_err(|error| error.outcome()),
        Err(Outcome::PolicyDenied)
    );
    t.bob_sends(GRANT, first, |_| (), |_| ()).await.unwrap();

    let (erin, e) = person(&t, 13_944, &all).await;
    t.admit(&erin).await;
    t.confirmed(&erin).await;
    let all = [&t.alice, &t.bob, &dave, &erin];
    t.caught_up(&all).await;
    for member in all {
        let policy = member.endpoint.managed_policy(t.space).await.unwrap();
        let held: Vec<_> = (policy.grants.iter())
            .map(|grant| grant.statement.revocation[1].clone())
            .collect();
        assert_eq!(held, [ids[1][1].clone(), ids[0][1].clone()]);
        assert!(shared.iter().all(|id| policy.revoked.contains_key(id)));
    }
    t.close(vec![d, e]).await;
}

/// What Bob may do is the same at every member, and so is what his claim did to a request. The agent
/// missed that Alice gave him the right to claim back, and he claimed her request after that. Once the
/// agent gets the copy, it holds what the others do. It follows him to the end of the request, and the
/// next commit confirms it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_claim_counts_once_the_missed_right_to_it_is_known() {
    missed_claim(12_801, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancellation_waits_for_the_claim_that_a_missed_control_allowed() {
    missed_claim(12_821, true).await;
}

async fn missed_claim(seed: u64, cancel: bool) {
    let (t, agent, c, _) = asked(seed).await;
    let b = t.b.as_ref().unwrap();
    let all = [&t.alice, &t.bob, &agent];
    let (_, request) = request_of(&t, &t.alice, &t.a).await;
    let thread = t
        .alice
        .endpoint
        .space_info(t.space)
        .await
        .unwrap()
        .main_thread;
    let input = if cancel {
        let mut input = Compose::new(
            t.space,
            thread,
            Payload::Text(rtk_proto::TextPayload {
                text: "working input".into(),
                supersedes: None,
            }),
        );
        input.request = Some(rtk_sdk::RequestHeader {
            request_id: request,
            parent: None,
            op_class: rtk_types::OpClass::Inform,
            effect_class: None,
            capability: None,
            effect_key: None,
        });
        input.retention =
            rtk_types::RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_days(90)));
        input.burn = Some(rtk_proto::HeaderBurnClass {
            triggers: rtk_types::BurnClass::new([rtk_types::BurnTrigger::OnOperationalClose]),
            hide_until_floor: false,
        });
        let id = t.alice.endpoint.send(input).await.unwrap();
        t.a.wait_accepted(id, WAIT).await.unwrap();
        Some(t.alice.endpoint.sent_ref(id).await.unwrap())
    } else {
        None
    };
    let rules = async |denied: &[&str]| {
        let rules = AuthorityRules {
            restrictions: rtk_policy::MandatoryRestrictions {
                denied_rights: rights(denied),
                ..Default::default()
            },
            ..Default::default()
        };
        let set = (t.alice.endpoint).publish_authority(t.space, t.bob.principal, rules);
        t.a.wait_accepted(set.await.unwrap(), WAIT).await.unwrap()
    };
    rules(&["claim"]).await;
    t.caught_up(&all).await;
    assert_eq!(t.digest(&agent).await, t.digest(&t.alice).await);
    c.close().await;

    let missing = rules(&[]).await;
    t.caught_up(&[&t.alice, &t.bob]).await;
    let bob = &t.bob.endpoint;
    let claim = bob.claim(t.space, thread, request, Generation(1)).await;
    b.wait_accepted(claim.unwrap(), WAIT).await.unwrap();
    t.caught_up(&[&t.alice, &t.bob]).await;
    if cancel {
        let command = rtk_delivery::SafetyCommand::Cancel {
            request,
            cleanup: vec![],
            reason: "stop".into(),
        };
        let id = t
            .alice
            .endpoint
            .safety_control(t.space, command)
            .await
            .unwrap();
        t.a.wait_accepted(id, WAIT).await.unwrap();
        t.caught_up(&[&t.alice, &t.bob]).await;
    }
    let held = t.digest(&t.alice).await;
    assert_eq!(t.digest(&t.bob).await, held);

    deliver_altered(&t, &agent, &[missing], withhold).await;
    assert_ne!(t.digest(&agent).await, held);
    if let Some(input) = input {
        assert!(
            agent
                .endpoint
                .cancellation(t.space, request)
                .await
                .unwrap()
                .is_some()
        );
        agent.endpoint.settle_due_burns().await.unwrap();
        agent
            .endpoint
            .body(input)
            .await
            .expect("the holder has not stopped");
    }
    let c = t.connect(&agent).await;
    t.ask(&[(&agent, &c)]).await;
    t.released(&agent).await;
    t.agree(&[&t.alice, &agent]).await;
    assert_eq!(t.digest(&agent).await, t.digest(&t.alice).await);

    if let Some(input) = input {
        agent
            .endpoint
            .body(input)
            .await
            .expect("the replay found a running claim");
        let id = bob
            .release_claim(t.space, thread, request, Generation(1))
            .await
            .unwrap();
        b.wait_accepted(id, WAIT).await.unwrap();
        t.caught_up(&all).await;
        for member in all {
            assert_eq!(
                member.endpoint.body(input).await.unwrap_err().outcome(),
                Outcome::TargetBurned
            );
        }
        t.close(vec![c]).await;
        return;
    }

    // This burns what the request brought, and with it begins a new epoch.
    let done = rtk_proto::ResultStatus::Completed;
    let done = bob
        .send_result(t.space, thread, request, done, vec![])
        .await;
    b.wait_accepted(done.unwrap(), WAIT).await.unwrap();
    let (carol, d) = person(&t, 12_804, &all).await;
    t.admit(&carol).await;
    t.caught_up(&all).await;
    for member in [&t.alice, &t.bob, &agent, &carol] {
        t.confirmed(member).await;
    }
    t.close(vec![c, d]).await;
}

/// The host withheld the cancellation of a request from the agent. Its signed header says enough to
/// stop what belongs to that request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withheld_cancellation_still_stops_the_parts_of_a_request() {
    let (t, agent, c, _) = asked(12_811).await;
    let (_, parent) = request_of(&t, &t.alice, &t.a).await;
    let (_, child) = child_of(&t, (&t.alice, &t.a), Some(parent)).await;
    t.caught_up(&[&agent]).await;
    c.close().await;
    let cancel = rtk_delivery::SafetyCommand::Cancel {
        request: parent,
        cleanup: vec![],
        reason: "not any more".into(),
    };
    let id = t.alice.endpoint.safety_control(t.space, cancel).await;
    let missing = t.a.wait_accepted(id.unwrap(), WAIT).await.unwrap();
    deliver_altered(&t, &agent, &[missing], withhold).await;
    for request in [parent, child] {
        let stopped = agent.endpoint.cancellation(t.space, request).await;
        assert!(stopped.unwrap().is_some());
        let known = agent.endpoint.request_snapshot(t.space, request).await;
        assert_eq!(
            known.unwrap().unwrap().state,
            rtk_delivery::RequestState::OperationallyClosed
        );
    }
    t.close(vec![]).await;
}

/// Alice holds the full sender chains, but missed a consent change just before Bob's request.
/// Compacting his burned message must leave the replay enough to reconstruct the shared state.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_compacted_request_still_counts_after_a_missed_control() {
    use rtk_sdk::space_management::{PolicyChange, RetentionOptions};
    let mut t = team(12_831).await;
    let space = t.space;
    t.role(
        RoleMutation::Create,
        write("deputy", 0, &["space:admin"], &[t.bob.principal]),
        &[&t.alice, &t.bob],
    )
    .await;
    let base = t
        .alice
        .endpoint
        .space_info(space)
        .await
        .unwrap()
        .policy_generation;
    let (edit, _) = t
        .alice
        .endpoint
        .change_space_policy(
            space,
            base,
            PolicyChange {
                retention_options: Some(RetentionOptions {
                    allowed_triggers: Default::default(),
                    compact_tombstones: true,
                    force_mls_update: false,
                    reporting: true,
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    t.a.wait_accepted(edit, WAIT).await.unwrap();
    t.caught_up(&[&t.alice, &t.bob]).await;
    let spare = t.alice_away(12_833).await;
    let b = t.b.as_ref().unwrap();
    let edit = t
        .bob
        .endpoint
        .publish_derivative_consent(space, rtk_proto::DerivativeValue::Deny)
        .await
        .unwrap();
    let missing = b.wait_accepted(edit, WAIT).await.unwrap();
    let (message, _) = request_of(&t, &t.bob, b).await;
    deliver_altered(&t, &t.alice, &[missing], withhold).await;
    let alice = &t.alice.endpoint;
    let feed = t.pki.global_burn(&t.broker, &t.bob, message, 2).await;
    alice.apply_feeds(feed).await.unwrap();
    let certificate = t.bob.facts.chain[0].certificate.statement.clone();
    let log = t.pki.kt(certificate).checkpoint;
    for member in [alice, &t.bob.endpoint] {
        let known = member.monitoring_inputs().await.unwrap().2;
        let proof = known.map_or_else(Vec::new, |known| t.pki.kt_consistency(known.head()));
        let read = member.apply_kt_checkpoint(log.clone(), proof).await;
        read.unwrap();
    }
    let view = t.bob.endpoint.comparison(space).await.unwrap();
    alice.compare_peer(view).await.unwrap();
    assert_eq!(alice.compact_tombstones().await.unwrap(), 1);
    assert!(alice.history_entry(message).await.unwrap().is_none());
    t.alice_back(spare).await;
    t.ask(&[(&t.alice, &t.a)]).await;
    t.released(&t.alice).await;
    t.caught_up(&[&t.alice, &t.bob]).await;
    assert_eq!(t.digest(&t.alice).await, t.digest(&t.bob).await);
    assert_eq!(
        t.alice.endpoint.body(message).await.unwrap_err().outcome(),
        Outcome::TargetBurned
    );
    t.close(vec![]).await;
}

/// The laptop repeats WithinSpace at 3. The phone missed that retry and independently says Deny at 3.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_different_no_at_the_retry_number_is_heard() {
    use rtk_proto::DerivativeValue::{Deny, WithinSpace};
    let (mut t, phone) = phone_is_offline(15_401).await;
    let renewed = renews(&t, 2).await;
    let spare = t.alice_away(15_408).await;
    phone_says(&t, &phone, WithinSpace, &[renewed]).await;
    t.alice_back(spare).await;
    eventually(&t.bob.endpoint, || async {
        decision_of(&t, &t.bob, &t.alice).await == Some((3, WithinSpace))
    })
    .await;
    t.caught_up(&[&t.alice]).await;
    let retry = t.info_cursor(&t.alice).await;
    phone_says(&t, &phone, Deny, &[retry]).await;
    assert_eq!(decision_of(&t, &phone, &phone).await, Some((3, Deny)));
    t.caught_up(&[&t.alice]).await;
    let thread = t
        .alice
        .endpoint
        .space_info(t.space)
        .await
        .unwrap()
        .main_thread;
    let after = t
        .alice
        .endpoint
        .send_text(t.space, thread, "after".into())
        .await
        .unwrap();
    t.a.wait_accepted(after, WAIT).await.unwrap();
    t.caught_up(&[&t.bob]).await;
    assert_eq!(decision_of(&t, &t.bob, &t.alice).await, Some((4, Deny)));
    t.close(vec![]).await;
}

/// A gap in Bob's decisions forces the phone to return before Alice's first decision leaves it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_first_unsent_no_survives_readmission() {
    use rtk_proto::DerivativeValue::Deny;
    let mut t = team(15_411).await;
    let (mut phone, p) = phone_of_alice(&mut t, 15_416).await;
    let inviters = write("inviters", 0, &["invite"], &[t.bob.principal]);
    t.role(RoleMutation::Create, inviters, &[&t.alice, &t.bob, &phone])
        .await;
    t.caught_up(&[&phone]).await;
    p.close().await;
    phone
        .endpoint
        .publish_derivative_consent(t.space, Deny)
        .await
        .unwrap();
    let no = t
        .bob
        .endpoint
        .publish_derivative_consent(t.space, Deny)
        .await
        .unwrap();
    let missing = t.b.as_ref().unwrap().wait_accepted(no, WAIT).await.unwrap();
    deliver_altered(&t, &phone, &[missing], withhold).await;
    let (_, c) = phone_returns(&t, &mut phone, 15_417, &[]).await;
    assert_eq!(decision_of(&t, &t.bob, &t.alice).await, None);
    phone_ends_with(&t, &phone, (1, Deny)).await;
    t.close(vec![c]).await;
}

/// Alice lets others copy her words, but none of the main thread. Whoever joins after that, and Bob, who
/// missed it and is let in again, refuse the same copies as somebody who was there all along.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whoever_is_let_in_keeps_to_what_an_author_closed_before() {
    for (seed, missed) in [(14_081, false), (14_091, true)] {
        let mut t = team(seed).await;
        for member in [&t.alice, &t.bob] {
            common::confirm_growth(member, t.space).await;
        }
        decides_on_copies(&t, rtk_proto::DerivativeValue::Allow).await;
        let alice = &t.alice.endpoint;
        let main = alice.space_info(t.space).await.unwrap().main_thread;
        let aside = alice.create_thread(t.space, "aside".into()).await.unwrap();
        t.caught_up(&[&t.alice]).await;
        says(&t, (&t.alice, &t.a), aside).await;
        t.caught_up(&[&t.alice, &t.bob]).await;
        if missed {
            t.away().await;
            let closed = closes(&t, &t.alice, main).await;
            deliver_altered(&t, &t.bob, &[closed], withhold).await;
            t.back().await;
        } else {
            closes(&t, &t.alice, main).await;
            t.caught_up(&[&t.bob]).await;
        }
        let (carol, c) = carol_of(&t, seed + 2).await;
        t.admit(&carol).await;
        t.caught_up(&[&t.alice, &t.bob, &carol]).await;
        if missed {
            t.asks_to_return(&t.bob, &t.alice).await;
            let welcome = returning(&t, &t.bob, (&t.alice, &t.a)).await;
            t.bob.endpoint.accept_welcome(welcome).await.unwrap();
        }
        let members = [&t.alice, &t.bob, &carol];
        t.caught_up(&members).await;
        for member in members {
            common::confirm_growth(member, t.space).await;
        }
        let (closed, open) = (
            says(&t, (&t.alice, &t.a), main).await,
            says(&t, (&t.alice, &t.a), aside).await,
        );
        t.caught_up(&members).await;
        for member in [&t.bob, &carol] {
            let refused = Err(Outcome::DeclinedByRecipientPolicy);
            assert_eq!(quotes(&t, member, closed).await, refused);
            assert!(!leaves(&t, member, closed).await);
            assert_eq!(quotes(&t, member, open).await, Ok(()));
            assert!(leaves(&t, member, open).await);
        }
        t.close(vec![c]).await;
    }
}

/// Bob closed a thread to copies. Alice's device and Carol's missed it, and the state of both is the
/// members' all the same. When Carol is let in again for something else, by Alice or by Dave, who was let
/// in by her since, she still copies nothing of Bob's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_state_that_agrees_does_not_settle_what_an_author_closed() {
    missing_author(14_101, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_inherits_the_missing_author_and_gets_only_the_restriction() {
    missing_author(14_121, true).await;
}

async fn missing_author(seed: u64, by_newcomer: bool) {
    let mut t = team(seed).await;
    let (carol, c) = carol_of(&t, seed + 2).await;
    t.admit(&carol).await;
    t.confirmed(&carol).await;
    for member in [&t.alice, &t.bob, &carol] {
        common::confirm_growth(member, t.space).await;
    }
    let allow = rtk_proto::DerivativeValue::Allow;
    let allowed = t.bob.endpoint.publish_derivative_consent(t.space, allow);
    let bobs = t.b.as_ref().unwrap();
    bobs.wait_accepted(allowed.await.unwrap(), WAIT)
        .await
        .unwrap();
    let info = t.bob.endpoint.space_info(t.space).await.unwrap();
    let said = says(&t, (&t.bob, bobs), info.main_thread).await;
    t.caught_up(&[&t.alice, &t.bob, &carol]).await;
    assert_eq!(quotes(&t, &carol, said).await, Ok(()));
    assert!(leaves(&t, &carol, said).await);
    t.caught_up(&[&t.alice, &t.bob, &carol]).await;

    let spare = t.alice_away(seed + 3).await;
    c.close().await;
    let closed = closes(&t, &t.bob, info.main_thread).await;
    for member in [&t.alice, &carol] {
        deliver_altered(&t, member, &[closed], withhold).await;
    }
    t.alice_back(spare).await;
    let c = t.connect(&carol).await;
    // Only Bob, who lacks nothing, can confirm the state each of the two is handed.
    let known = [&t.alice, &t.bob, &carol];
    let (erin, e) = person(&t, seed + 4, &known).await;
    t.admit(&erin).await;
    t.confirmed(&erin).await;
    let (dave, d) = person(&t, seed + 5, &[&t.alice, &t.bob, &carol, &erin]).await;
    t.admit(&dave).await;
    t.confirmed(&dave).await;
    let all = [&t.alice, &t.bob, &carol, &erin, &dave];
    t.caught_up(&all).await;
    for member in all {
        common::confirm_growth(member, t.space).await;
    }
    let host = write("host", 0, &["invite"], &[dave.principal]);
    t.role(RoleMutation::Create, host, &all).await;
    let refused = Err(Outcome::PolicyInputStale);
    assert_eq!(quotes(&t, &carol, said).await, refused);
    t.caught_up(&all).await;

    if by_newcomer {
        // A new member missed no delivery of its own. It still inherits the lock.
        common::confirm_growth(&t.bob, t.space).await;
        let fresh = says(&t, (&t.bob, t.b.as_ref().unwrap()), info.main_thread).await;
        t.caught_up(&[&erin, &carol]).await;
        common::confirm_growth(&erin, t.space).await;
        assert_eq!(quotes(&t, &erin, fresh).await, refused);
        assert!(!leaves(&t, &erin, fresh).await);
        t.ask(&[(&erin, &e)]).await;
        eventually(&erin.endpoint, || async {
            quotes(&t, &erin, fresh).await == Err(Outcome::DeclinedByRecipientPolicy)
        })
        .await;
        assert!(!leaves(&t, &erin, fresh).await);
        let history = erin.endpoint.history(t.space).await.unwrap();
        assert!(
            !history
                .iter()
                .any(|entry| entry.message.seq == closed || entry.message == said.1)
        );
    }

    c.close().await;
    let stopped = stop(&t, &t.alice, &t.a).await;
    deliver_altered(&t, &carol, &[stopped], withhold).await;
    let known = [&t.alice, &t.bob, &carol, &erin, &dave];
    let (frank, f) = person(&t, seed + 6, &known).await;
    t.admit(&frank).await;
    let c = t.connect(&carol).await;
    t.caught_up(&[&t.alice, &t.bob, &carol, &dave]).await;
    let by = match by_newcomer {
        true => (&dave, &d),
        false => (&t.alice, &t.a),
    };
    t.asks_to_return(&carol, by.0).await;
    let welcome = returning(&t, &carol, by).await;
    carol.endpoint.accept_welcome(welcome).await.unwrap();
    assert_eq!(t.state(&carol).await, SpaceState::Active);
    common::confirm_growth(&carol, t.space).await;
    assert_eq!(quotes(&t, &carol, said).await, refused);
    assert!(!leaves(&t, &carol, said).await);
    common::confirm_growth(&t.bob, t.space).await;
    // A return changes the admission date. Bob can still answer this question.
    t.ask(&[(&carol, &c)]).await;
    eventually(&carol.endpoint, || async {
        quotes(&t, &carol, said).await == Err(Outcome::DeclinedByRecipientPolicy)
    })
    .await;
    assert!(!leaves(&t, &carol, said).await);
    t.close(vec![c, d, e, f]).await;
}

/// Make a projected device statement directly so two branches can use the very same base.
async fn branch_rules(t: &Team, threads: &[rtk_types::ThreadId]) -> rtk_proto::ConsentManifest {
    use rtk_proto::{ConsentAction, ConsentDecision, ConsentRule, ConsentScope, ConsentSubject};
    let mut next = t.bob.endpoint.consent_for_narrowing().await.unwrap();
    next.base_version = Some(next.version);
    next.version += 1;
    next.rules.retain(|rule| {
        rule.action() == ConsentAction::Derivatives && rule.decision() != ConsentDecision::Allow
    });
    for thread in threads {
        next.rules.push(
            ConsentRule::new(
                ConsentSubject::Anyone,
                ConsentAction::Derivatives,
                ConsentDecision::Deny,
                None,
                ConsentScope::Thread(t.space, *thread),
                None,
                false,
                None,
                None,
            )
            .unwrap(),
        );
    }
    next
}

async fn send_branch(
    t: &Team,
    (author, client): (&Member, &BrokerClient),
    manifest: rtk_proto::ConsentManifest,
) -> Result<Seq, SdkError> {
    let signed = Signed::sign(manifest, &device_key(author)).unwrap();
    let body = rtk_codec::to_vec(&signed).unwrap();
    let id = t
        .send_raw(author, "rtk-sdk.derivative-narrowing", body)
        .await;
    client.wait_accepted(id, WAIT).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_thread_restrictions_survive_admission_in_either_order() {
    for (seed, reverse) in [(14_151, false), (14_161, true)] {
        let mut t = team(seed).await;
        let phone = t.bob.link_device(&t.pki, seed + 2).await;
        introduce(&t.alice, &phone).await;
        let p = t.connect(&phone).await;
        t.admit(&phone).await;
        t.confirmed(&phone).await;
        let bob = (&t.bob, t.b.as_ref().unwrap());
        let main = t
            .alice
            .endpoint
            .space_info(t.space)
            .await
            .unwrap()
            .main_thread;
        let aside = t
            .alice
            .endpoint
            .create_thread(t.space, "aside".into())
            .await
            .unwrap();
        let open = t
            .alice
            .endpoint
            .create_thread(t.space, "open".into())
            .await
            .unwrap();
        t.caught_up(&[&t.bob, &phone]).await;
        for member in [&t.bob, &phone] {
            common::confirm_growth(member, t.space).await;
        }
        let allow = t
            .bob
            .endpoint
            .publish_derivative_consent(t.space, rtk_proto::DerivativeValue::Allow);
        bob.1
            .wait_accepted(allow.await.unwrap(), WAIT)
            .await
            .unwrap();
        let mut branches = [
            (bob, branch_rules(&t, &[main]).await),
            ((&phone, &p), branch_rules(&t, &[aside]).await),
        ];
        if reverse {
            branches.reverse();
        }
        for (author, manifest) in branches {
            send_branch(&t, author, manifest).await.unwrap();
        }
        t.caught_up(&[&t.alice, &t.bob, &phone]).await;
        let (carol, c) = carol_of(&t, seed + 3).await;
        t.admit(&carol).await;
        let all = [&t.alice, &t.bob, &phone, &carol];
        t.caught_up(&all).await;
        for member in all {
            common::confirm_growth(member, t.space).await;
        }
        for thread in [main, aside, open] {
            let said = says(&t, bob, thread).await;
            t.caught_up(&all).await;
            for member in [&t.alice, &phone, &carol] {
                let expected = if thread == open {
                    Ok(())
                } else {
                    Err(Outcome::DeclinedByRecipientPolicy)
                };
                assert_eq!(quotes(&t, member, said).await, expected);
                assert_eq!(leaves(&t, member, said).await, thread == open);
            }
        }
        t.close(vec![p, c]).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn incomparable_device_branches_close_only_the_threads_they_name() {
    let t = team(14_171).await;
    let bob = (&t.bob, t.b.as_ref().unwrap());
    let alice = &t.alice.endpoint;
    let main = alice.space_info(t.space).await.unwrap().main_thread;
    let threads = [
        alice.create_thread(t.space, "aside".into()).await.unwrap(),
        alice.create_thread(t.space, "other".into()).await.unwrap(),
    ];
    t.caught_up(&[&t.bob]).await;
    for thread in threads {
        send_branch(&t, bob, branch_rules(&t, &[thread]).await)
            .await
            .unwrap();
    }
    t.caught_up(&[&t.alice]).await;
    let (carol, c) = carol_of(&t, 14_173).await;
    t.admit(&carol).await;
    t.caught_up(&[&t.bob]).await;
    common::confirm_growth(&t.bob, t.space).await;
    let said = says(&t, bob, main).await;
    let closed = [
        says(&t, bob, threads[0]).await,
        says(&t, bob, threads[1]).await,
    ];
    t.caught_up(&[&t.alice, &carol]).await;
    for member in [&t.alice, &carol] {
        common::confirm_growth(member, t.space).await;
        assert_eq!(quotes(&t, member, said).await, Ok(()));
        for message in closed {
            assert_eq!(
                quotes(&t, member, message).await,
                Err(Outcome::DeclinedByRecipientPolicy)
            );
        }
    }
    let mut successor = branch_rules(&t, &threads).await;
    successor.base_version = Some(successor.version);
    successor.version += 1;
    send_branch(&t, bob, successor).await.unwrap();
    t.caught_up(&[&t.alice, &carol]).await;
    for member in [&t.alice, &carol] {
        assert_eq!(quotes(&t, member, said).await, Ok(()));
    }
    t.close(vec![c]).await;
}

fn thread_ids(n: u32) -> Vec<rtk_types::ThreadId> {
    (0..n)
        .map(|i| {
            let mut id = [7; 16];
            id[..4].copy_from_slice(&i.to_be_bytes());
            rtk_types::ThreadId::from_bytes(id)
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_oversized_projection_never_closes_admission_even_after_removal() {
    let t = team(14_181).await;
    let big = branch_rules(&t, &thread_ids(4472)).await;
    let mut full = t.bob.endpoint.consent_for_narrowing().await.unwrap();
    full.rules.extend(
        big.rules
            .iter()
            .filter(|rule| rule.decision() == rtk_proto::ConsentDecision::Deny)
            .cloned(),
    );
    full.base_version = Some(full.version);
    full.version += 1;
    let error = t
        .bob
        .endpoint
        .narrow_consent(full.clone())
        .await
        .unwrap_err();
    assert_eq!(error.outcome(), Outcome::Overloaded);
    let reason = error.explanation().unwrap();
    assert!(reason.contains("16 KiB") && reason.contains("whole space"));
    // A sender can bypass the local check. Members still judge the bytes at sequencing.
    let signed = Signed::sign(big, &device_key(&t.bob)).unwrap();
    let id = t
        .send_raw(
            &t.bob,
            "rtk-sdk.derivative-narrowing",
            rtk_codec::to_vec(&signed).unwrap(),
        )
        .await;
    let sent = t.b.as_ref().unwrap().wait_accepted(id, WAIT).await;
    assert_eq!(sent.unwrap_err().outcome(), Outcome::Overloaded);
    t.caught_up(&[&t.alice, &t.bob]).await;
    for member in [&t.alice, &t.bob] {
        let held = member
            .endpoint
            .derivative_narrowing(t.space, t.bob.principal);
        assert_eq!(held.await.unwrap(), None);
    }
    // The suggested fallback also fits when the thread list itself does not.
    full.rules.push(
        rtk_proto::ConsentRule::new(
            rtk_proto::ConsentSubject::Anyone,
            rtk_proto::ConsentAction::Derivatives,
            rtk_proto::ConsentDecision::Deny,
            None,
            rtk_proto::ConsentScope::Space(t.space),
            None,
            false,
            None,
            None,
        )
        .unwrap(),
    );
    t.bob.endpoint.narrow_consent(full).await.unwrap();
    eventually(&t.alice.endpoint, || async {
        t.alice
            .endpoint
            .derivative_narrowing(t.space, t.bob.principal)
            .await
            .unwrap()
            .is_some_and(|signed| {
                signed.statement.rules.len() == 1
                    && signed.statement.rules[0].scope() == rtk_proto::ConsentScope::Space(t.space)
            })
    })
    .await;
    let (carol, c) = carol_of(&t, 14_183).await;
    t.admit(&carol).await;
    let removal = t
        .alice
        .endpoint
        .remove_device(t.space, t.bob.device)
        .await
        .unwrap();
    t.a.wait_accepted(removal, WAIT).await.unwrap();
    let (dave, d) = person(&t, 14_184, &[&t.alice, &carol]).await;
    t.admit(&dave).await;
    t.close(vec![c, d]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_page_of_departed_authors_delays_only_copies() {
    let t = team(14_191).await;
    let main = t
        .alice
        .endpoint
        .space_info(t.space)
        .await
        .unwrap()
        .main_thread;
    let mut authors = Vec::new();
    for seed in 14_193..14_196 {
        let (author, client) = carol_of(&t, seed).await;
        t.admit(&author).await;
        t.confirmed(&author).await;
        let mut rules = branch_rules(&t, &thread_ids(80)).await;
        rules.principal = author.principal;
        send_branch(&t, (&author, &client), rules).await.unwrap();
        t.caught_up(&[&t.alice, &t.bob]).await;
        let removal = t
            .alice
            .endpoint
            .remove_device(t.space, author.device)
            .await
            .unwrap();
        t.a.wait_accepted(removal, WAIT).await.unwrap();
        authors.push(author.principal);
        client.close().await;
    }
    let (carol, c) = carol_of(&t, 14_196).await;
    t.admit(&carol).await;
    let all = [&t.alice, &t.bob, &carol];
    t.caught_up(&all).await;
    for member in all {
        common::confirm_growth(member, t.space).await;
    }
    let said = says(&t, (&t.alice, &t.a), main).await;
    t.caught_up(&all).await;
    assert_eq!(
        quotes(&t, &carol, said).await,
        Err(Outcome::PolicyInputStale)
    );
    t.ask(&[(&carol, &c)]).await;
    eventually(&carol.endpoint, || async {
        for author in &authors {
            let held = carol.endpoint.derivative_narrowing(t.space, *author);
            if held.await.unwrap().is_none() {
                return false;
            }
        }
        true
    })
    .await;
    assert_eq!(quotes(&t, &carol, said).await, Ok(()));
    t.close(vec![c]).await;
}

/// An authenticated key may already have signed statements while introductions
/// still show the old certificate. Keep reading through both and after the Add.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotated_restriction_does_not_stop_admission() {
    rotated_restrictions(14_211, 1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_rotated_restrictions_do_not_stop_delivery_or_admission() {
    rotated_restrictions(14_201, 2).await;
}

async fn rotated_restrictions(seed: u64, changes: usize) {
    let t = team(seed).await;
    let (carol, c) = carol_of(&t, seed + 2).await;
    let mut rng = rtk_crypto::SeededRng::from_u64(seed + 3);
    let next = rtk_crypto::SigningKey::generate(&mut rng, rtk_crypto::KeyClass::Device);
    for member in [&t.alice, &t.bob] {
        let mut facts = member
            .endpoint
            .identity_facts(t.bob.principal)
            .await
            .unwrap();
        facts.rotations.push(rtk_sdk::KeyRotationRecord {
            after_certificates: facts.chain.len(),
            rotation: rtk_identity::DeviceKeyRotation::sign(
                t.bob.principal,
                t.bob.device,
                &device_key(&t.bob),
                &next,
                t.pki.now(),
            )
            .unwrap(),
        });
        member.endpoint.record_principal(facts).await.unwrap();
    }
    let main = t
        .alice
        .endpoint
        .space_info(t.space)
        .await
        .unwrap()
        .main_thread;
    let bob = (&t.bob, t.b.as_ref().unwrap());
    let mut manifest = branch_rules(&t, &[main]).await;
    for count in 1..=changes {
        let signed = Signed::sign(manifest.clone(), &next).unwrap();
        let id = t
            .send_raw(
                &t.bob,
                "rtk-sdk.derivative-narrowing",
                rtk_codec::to_vec(&signed).unwrap(),
            )
            .await;
        bob.1.wait_accepted(id, WAIT).await.unwrap();
        t.caught_up(&[&t.alice, &t.bob]).await;
        if count < changes {
            manifest = branch_rules(&t, &[main, rtk_types::ThreadId::from_bytes([8; 16])]).await;
            manifest.base_version = Some(manifest.version);
            manifest.version += 1;
        }
    }
    t.admit(&carol).await;
    let all = [&t.alice, &t.bob, &carol];
    t.caught_up(&all).await;
    for member in all {
        if member.device == t.bob.device {
            // This fixture installed the rotation in the device set alone.
            common::confirm_growth_with_key(member, t.space, &next).await;
        } else {
            common::confirm_growth(member, t.space).await;
        }
        let held = member
            .endpoint
            .derivative_narrowing(t.space, t.bob.principal)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(held.verify(&next.verifying_key()).unwrap(), &manifest);
    }
    let said = says(&t, bob, main).await;
    t.caught_up(&all).await;
    for member in [&t.alice, &carol] {
        assert_eq!(
            quotes(&t, member, said).await,
            Err(Outcome::DeclinedByRecipientPolicy)
        );
    }
    t.close(vec![c]).await;
}

/// Bob closes a thread, lets a bridge carry his words, and closes another thread. What he never closed
/// stays open to the others.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_opt_in_between_two_closed_threads_closes_nothing_else() {
    let t = team(14_301).await;
    t.broker
        .serve_journal_pages(common::broker::JournalPage::Kept);
    let bob = (&t.bob, t.b.as_ref().unwrap());
    let main = t
        .alice
        .endpoint
        .space_info(t.space)
        .await
        .unwrap()
        .main_thread;
    let threads = thread_ids(2);
    closes(&t, &t.bob, threads[0]).await;
    let opt_in = rtk_proto::ControllerStatementBody::BridgeOptIn {
        target: rtk_proto::BridgeTarget::Attachment(rtk_types::RegistrationId::from_bytes([9; 16])),
        space: None,
        expiry: t
            .bob
            .endpoint
            .now()
            .saturating_add(DurationMs::from_days(7)),
    };
    common::consent::submits(bob.0, bob.1, common::consent::decided(bob.0, opt_in)).await;
    closes(&t, &t.bob, threads[1]).await;
    t.caught_up(&[&t.alice]).await;
    for member in [&t.alice, &t.bob] {
        common::confirm_growth(member, t.space).await;
    }
    let said = says(&t, bob, main).await;
    t.caught_up(&[&t.alice]).await;
    assert_eq!(quotes(&t, &t.alice, said).await, Ok(()));
    let held = t
        .alice
        .endpoint
        .derivative_narrowing(t.space, t.bob.principal)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(held.statement.rules.len(), 2);
    assert!(
        held.statement
            .rules
            .iter()
            .all(|rule| rule.decision() == rtk_proto::ConsentDecision::Deny)
    );
    assert!(
        common::consent::manifest(&t.bob)
            .await
            .rules
            .iter()
            .any(|r| r.bridge().is_some())
    );
    t.close(vec![]).await;
}

/// Bob missed what Alice closed. Carol answers with Alice's genuine statement and a made-up note beside
/// it that nobody signed for. Alice can still let Bob in again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_altered_answer_keeps_nobody_from_coming_back() {
    #[derive(serde::Serialize)]
    struct Handed {
        seq: Seq,
        device: rtk_types::DeviceId,
        key: rtk_crypto::VerifyingKey,
        rotation: Option<rtk_identity::DeviceKeyRotation>,
        signed: Signed<rtk_proto::ConsentManifest>,
    }
    #[derive(serde::Serialize)]
    enum Reply {
        Restriction(Handed),
    }
    #[derive(serde::Serialize)]
    struct Answer {
        seq: Seq,
        #[serde(with = "serde_bytes")]
        body: Vec<u8>,
    }
    let mut t = team(14_311).await;
    let (carol, c) = carol_of(&t, 14_313).await;
    t.admit(&carol).await;
    t.confirmed(&carol).await;
    for member in [&t.alice, &t.bob, &carol] {
        common::confirm_growth(member, t.space).await;
    }
    t.caught_up(&[&t.alice, &t.bob, &carol]).await;
    let main = t.alice.endpoint.space_info(t.space).await.unwrap();
    t.away().await;
    let closed = closes(&t, &t.alice, main.main_thread).await;
    let held = t
        .alice
        .endpoint
        .derivative_narrowing(t.space, t.alice.principal);
    let mut rng = rtk_crypto::SeededRng::from_u64(14_315);
    let [old, new] =
        [(); 2].map(|()| rtk_crypto::SigningKey::generate(&mut rng, rtk_crypto::KeyClass::Device));
    let made_up = rtk_identity::DeviceKeyRotation::sign(
        t.alice.principal,
        t.alice.device,
        &old,
        &new,
        t.pki.now(),
    );
    let reply = Reply::Restriction(Handed {
        seq: closed,
        device: t.alice.device,
        key: device_key(&t.alice).verifying_key(),
        rotation: Some(made_up.unwrap()),
        signed: held.await.unwrap().unwrap(),
    });
    let answer = Answer {
        seq: Seq(0),
        body: rtk_codec::to_vec(&reply).unwrap(),
    };
    let answer = rtk_codec::to_vec(&answer).unwrap();
    let sent = t.send_raw(&carol, "rtk-sdk.missed-copy/1", answer).await;
    c.wait_accepted(sent, WAIT).await.unwrap();
    deliver_altered(&t, &t.bob, &[closed], withhold).await;
    // It was taken: otherwise this shows nothing.
    let known = t
        .bob
        .endpoint
        .derivative_narrowing(t.space, t.alice.principal);
    assert!(known.await.unwrap().is_some());
    t.back().await;
    let (dave, d) = person(&t, 14_316, &[&t.alice, &t.bob, &carol]).await;
    t.admit(&dave).await;
    t.caught_up(&[&t.alice, &t.bob]).await;
    t.asks_to_return(&t.bob, &t.alice).await;
    let welcome = returning(&t, &t.bob, (&t.alice, &t.a)).await;
    t.bob.endpoint.accept_welcome(welcome).await.unwrap();
    t.close(vec![c, d]).await;
}

/// The fifth independent branch is void. A later successor still replaces the
/// first, also for a reader that gets the first position last.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn four_branches_count_in_log_order_even_after_a_late_copy() {
    late_branch(14_321, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn four_branches_count_when_the_first_is_missing_at_admission() {
    late_branch(14_361, true).await;
}

async fn late_branch(seed: u64, inherited: bool) {
    let mut t = team(seed).await;
    let spare = t.alice_away(seed + 2).await;
    let bob = (&t.bob, t.b.as_ref().unwrap());
    let threads = thread_ids(6);
    let mut expected = Vec::new();
    let first = branch_rules(&t, &threads[..1]).await;
    let missing = send_branch(&t, bob, first).await.unwrap();
    for thread in &threads[1..4] {
        let branch = branch_rules(&t, &[*thread]).await;
        send_branch(&t, bob, branch.clone()).await.unwrap();
        expected.push(branch);
    }
    let fifth = branch_rules(&t, &threads[4..5]).await;
    let _ = send_branch(&t, bob, fifth).await;
    let mut successor = branch_rules(&t, &[threads[0], threads[5]]).await;
    successor.base_version = Some(successor.version);
    successor.version += 1;
    send_branch(&t, bob, successor.clone()).await.unwrap();
    expected.push(successor);
    let author = t.bob.principal;
    let space = t.space;
    let agrees = async |member: &Member| {
        member
            .endpoint
            .derivative_narrowings(space, author)
            .await
            .is_ok_and(|held| {
                held.len() == 4
                    && expected
                        .iter()
                        .all(|m| held.iter().any(|h| &h.statement == m))
            })
    };
    assert!(agrees(&t.bob).await);
    deliver_altered(&t, &t.alice, &[missing], withhold).await;
    t.alice_back(spare).await;
    if !inherited {
        t.ask(&[(&t.alice, &t.a)]).await;
        eventually(&t.alice.endpoint, || agrees(&t.alice)).await;
    }
    let (carol, c) = carol_of(&t, seed + 3).await;
    t.admit(&carol).await;
    if inherited {
        let all = [&t.alice, &t.bob, &carol];
        t.caught_up(&all).await;
        for member in all {
            common::confirm_growth(member, t.space).await;
        }
        let main = t
            .alice
            .endpoint
            .space_info(space)
            .await
            .unwrap()
            .main_thread;
        let said = says(&t, (&t.alice, &t.a), main).await;
        t.caught_up(&all).await;
        assert_eq!(quotes(&t, &carol, said).await, Ok(()));
        t.ask(&[(&carol, &c)]).await;
        eventually(&carol.endpoint, || agrees(&carol)).await;
    }
    assert!(agrees(&carol).await);
    t.close(vec![c]).await;
}

/// A controller may change the private base between ordinary device edits.
/// Previously published restrictions still count, without spending another slot.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn taking_back_private_rules_does_not_exhaust_the_four_branches() {
    let t = team(14_331).await;
    t.broker
        .serve_journal_pages(common::broker::JournalPage::Kept);
    let b = t.b.as_ref().unwrap();
    for (i, thread) in thread_ids(6).into_iter().enumerate() {
        if i > 0 {
            let mut next = common::consent::manifest(&t.bob).await;
            next.base_version = Some(next.version);
            next.version += 1;
            next.rules
                .retain(|r| r.decision() != rtk_proto::ConsentDecision::Deny);
            let body = rtk_proto::ControllerStatementBody::ConsentReplace(next);
            common::consent::submits(&t.bob, b, common::consent::decided(&t.bob, body)).await;
            assert!(
                !common::consent::manifest(&t.bob)
                    .await
                    .rules
                    .iter()
                    .any(|r| r.decision() == rtk_proto::ConsentDecision::Deny)
            );
        }
        closes(&t, &t.bob, thread).await;
    }
    t.caught_up(&[&t.alice]).await;
    let held = t
        .alice
        .endpoint
        .derivative_narrowing(t.space, t.bob.principal)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(held.statement.rules.len(), 6);
    t.close(vec![]).await;
}

/// Alice missed a limit on a request. Carol needs only Bob's word about
/// copying, and must learn nothing of the request from before her admission.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_inherited_gap_about_a_request_ends_on_the_authors_word() {
    request_gap(14_341, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_admitting_device_can_answer_for_a_departed_author() {
    request_gap(14_351, true).await;
}

async fn request_gap(seed: u64, departed: bool) {
    let (mut t, agent, c, (_, request)) = asked(seed).await;
    let spare = t.alice_away(seed + 3).await;
    let limit = rtk_policy::Constraint::NoExternalEffects;
    let missing = forbid(&t, (&t.bob, t.b.as_ref().unwrap()), request, &limit).await;
    deliver_altered(&t, &t.alice, &[missing], withhold).await;
    t.alice_back(spare).await;
    let (carol, d) = person(&t, seed + 4, &[&t.alice, &t.bob, &agent]).await;
    t.admit(&carol).await;
    let all = [&t.alice, &t.bob, &agent, &carol];
    t.caught_up(&all).await;
    for member in all {
        common::confirm_growth(member, t.space).await;
    }
    let main = t
        .bob
        .endpoint
        .space_info(t.space)
        .await
        .unwrap()
        .main_thread;
    let said = says(&t, (&t.bob, t.b.as_ref().unwrap()), main).await;
    t.caught_up(&all).await;
    assert_eq!(
        quotes(&t, &carol, said).await,
        Err(Outcome::PolicyInputStale)
    );
    if departed {
        #[derive(serde::Serialize)]
        enum Reply {
            NoRestriction(Seq),
        }
        #[derive(serde::Serialize)]
        struct Answer {
            seq: Seq,
            #[serde(with = "serde_bytes")]
            body: Vec<u8>,
        }
        let answer = Answer {
            seq: Seq(0),
            body: rtk_codec::to_vec(&Reply::NoRestriction(missing)).unwrap(),
        };
        let bytes = rtk_codec::to_vec(&answer).unwrap();
        let answers = async |member: &Member, client: &BrokerClient| {
            let id = t
                .send_raw(member, "rtk-sdk.missed-copy/1", bytes.clone())
                .await;
            client.wait_accepted(id, WAIT).await.unwrap();
            t.caught_up(&[&carol]).await;
        };
        // Even the committer cannot answer while Bob is here.
        answers(&t.alice, &t.a).await;
        assert_eq!(
            quotes(&t, &carol, said).await,
            Err(Outcome::PolicyInputStale)
        );
        let remove = t
            .alice
            .endpoint
            .remove_device(t.space, t.bob.device)
            .await
            .unwrap();
        t.a.wait_accepted(remove, WAIT).await.unwrap();
        t.caught_up(&[&t.alice, &agent, &carol]).await;
        answers(&agent, &c).await;
        assert_eq!(
            quotes(&t, &carol, said).await,
            Err(Outcome::PolicyInputStale)
        );
        answers(&t.alice, &t.a).await;
    } else {
        t.ask(&[(&carol, &d)]).await;
    }
    eventually(&carol.endpoint, || async {
        quotes(&t, &carol, said).await.is_ok()
    })
    .await;
    let history = carol.endpoint.history(t.space).await.unwrap();
    assert!(!history.iter().any(|entry| entry.message.seq == missing));
    t.close(vec![c, d]).await;
}

/// Only the named earlier publication stops closing one thread. A newcomer
/// learns the same decision, and a later narrowing still counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_controller_reopens_one_thread_for_existing_and_later_members() {
    let t = team(14_501).await;
    t.broker
        .serve_journal_pages(common::broker::JournalPage::Kept);
    common::confirm_growth(&t.alice, t.space).await;
    let author = &t.alice.endpoint;
    let main = author.space_info(t.space).await.unwrap().main_thread;
    let aside = author.create_thread(t.space, "aside".into()).await.unwrap();
    closes(&t, &t.alice, aside).await;
    let seq = closes(&t, &t.alice, main).await;
    t.caught_up(&[&t.bob]).await;
    let said = says(&t, (&t.alice, &t.a), main).await;
    t.caught_up(&[&t.bob]).await;
    let denied = Err(Outcome::DeclinedByRecipientPolicy);
    assert_eq!(quotes(&t, &t.bob, said).await, denied);
    let mut next = common::consent::manifest(&t.alice).await;
    next.rules
        .retain(|r| r.scope() != rtk_proto::ConsentScope::Thread(t.space, main));
    next.base_version = Some(next.version);
    next.version += 1;
    let replace = rtk_proto::ControllerStatementBody::ConsentReplace(next);
    common::consent::submits(&t.alice, &t.a, common::consent::decided(&t.alice, replace)).await;

    let held = author
        .derivative_narrowing(t.space, t.alice.principal)
        .await
        .unwrap()
        .unwrap();
    let digest = rtk_proto::tagged_digest("ratatoskr.sdk.copy-base", &held).unwrap();
    let body = serde_json::from_value(serde_json::json!({"lift-thread": {
        "space": t.space, "generation": author.space_info(t.space).await.unwrap().policy_generation,
        "thread": main, "position": seq, "digest": digest
    }}))
    .unwrap();
    assert_eq!(author.thread_release(t.space, main).await.unwrap(), body);
    let signed = common::consent::as_it_reads(&t.alice, body);
    let id = author
        .widen_derivative_consent(signed.clone())
        .await
        .unwrap();
    t.a.wait_accepted(id, WAIT).await.unwrap();
    let (later, c) = carol_of(&t, 14_503).await;
    t.admit(&later).await;
    let all = [&t.alice, &t.bob, &later];
    t.caught_up(&all).await;
    for member in all {
        common::confirm_growth(member, t.space).await;
    }
    let opened = says(&t, (&t.alice, &t.a), main).await;
    let closed = says(&t, (&t.alice, &t.a), aside).await;
    t.caught_up(&all).await;
    for member in [&t.bob, &later] {
        assert_eq!(quotes(&t, member, opened).await, Ok(()));
        assert_eq!(quotes(&t, member, closed).await, denied);
    }
    closes(&t, &t.alice, main).await;
    t.caught_up(&all).await;
    assert!(author.widen_derivative_consent(signed).await.is_err());
    assert_eq!(quotes(&t, &later, opened).await, denied);
    t.close(vec![c]).await;
}

/// Who joins after a move between servers was not there when somebody brought an unknown
/// restriction. A member tells of it, and the newcomer's decision counts for everybody (§18.4).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn somebody_who_joined_after_a_move_decides_on_what_waits() {
    let mut team = team(7710).await;
    let (space, bob) = (team.space, team.bob.principal);
    let alice = &team.alice.endpoint;
    alice
        .hold_late_removal(space, bob, team.alice.principal)
        .await
        .unwrap();
    assert!(
        alice.tell_late().await.unwrap().is_empty(),
        "nobody is new yet"
    );

    let carol = Member::enroll(&team.pki, 7712, PrincipalKind::Human).await;
    introduce(&team.alice, &carol).await;
    introduce(&team.bob, &carol).await;
    team.admit(&carol).await;
    let c = BrokerClient::start(carol.endpoint.clone(), team.broker.connector());
    c.connected(WAIT).await.unwrap();
    let waits = async || carol.endpoint.waiting_changes(space).await.unwrap();
    assert!(waits().await.is_empty());
    assert_eq!(team.alice.endpoint.tell_late().await.unwrap(), [space]);
    team.a.flush();
    eventually(&carol.endpoint, || async { !waits().await.is_empty() }).await;
    let list = waits().await.remove(0);
    assert_eq!(list.changes, [format!("{bob} was removed")]);
    assert_eq!(
        (list.by, list.told),
        (team.alice.principal, Some(team.alice.principal))
    );
    assert!(!list.proven && !list.may_decide);
    let position = list.message.seq;
    let refused = carol.endpoint.decide_late(space, position, true).await;
    assert_eq!(refused.unwrap_err().outcome(), Outcome::PolicyDenied);
    // Everybody new has heard it now.
    team.caught_up(&[&team.alice, &carol]).await;
    assert!(team.alice.endpoint.tell_late().await.unwrap().is_empty());

    let rights = ["space:admin"];
    let deputy = write("deputy", 0, &rights, &[carol.principal]);
    team.role(RoleMutation::Create, deputy, &[&team.alice, &carol])
        .await;
    assert!(waits().await[0].may_decide);
    let id = carol
        .endpoint
        .decide_late(space, position, true)
        .await
        .unwrap();
    c.wait_accepted(id, WAIT).await.unwrap();
    eventually(&carol.endpoint, || async {
        carol.endpoint.late_due().await.unwrap() == [space]
    })
    .await;
    // The one who was there at the move follows the decision, and leaves it to Carol first.
    team.caught_up(&[&team.alice]).await;
    assert!(
        team.alice
            .endpoint
            .waiting_changes(space)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(team.alice.endpoint.late_due().await.unwrap().is_empty());
    let step = carol.endpoint.take_late(space).await.unwrap().queued;
    let Some((_, rtk_sdk::LateStep::Commit(commit))) = step else {
        panic!("the removal is a commit");
    };
    carol
        .endpoint
        .commit_native_change(&c, commit)
        .await
        .unwrap();
    for member in [&team.alice, &carol] {
        eventually(&member.endpoint, || async {
            let info = member.endpoint.space_info(space).await.unwrap();
            !info.members.contains(&bob)
        })
        .await;
    }
    let left = carol.endpoint.take_late(space).await.unwrap();
    assert!(left.queued.is_none() && left.refused.is_empty());
    team.away().await;
}

/// §13.1. Availability from previous participants can outnumber the
/// present roster. Inspect the signed controls delivered to the newcomer,
/// before the public directory filters out people who have left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn availability_beyond_one_control_reaches_the_newcomer() {
    use rtk_crypto::KeyStore;
    const NAME: &str = "rtk-sdk.availability";
    let t = team(31_000).await;
    let mut declarations = Vec::new();
    for seed in 31_010..31_267 {
        let signer = Member::enroll(&t.pki, seed, PrincipalKind::Human).await;
        t.alice
            .endpoint
            .record_principal(signer.facts.clone())
            .await
            .unwrap();
        let key = signer
            .keystore
            .signing_key(rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap();
        let declaration = rtk_sdk::MemberAvailability {
            space: t.space,
            device: signer.device,
            principal: signer.principal,
            declared: rtk_sdk::Availability {
                version: 1,
                dormant_capable: true,
                accepts_introductions: Some(true),
                quiet_hours: None,
                declared_at: t.pki.now(),
            },
        };
        declarations.push(Signed::sign(declaration, &key).unwrap());
    }
    for part in declarations.chunks(128) {
        let id = t
            .send_raw(&t.alice, NAME, rtk_codec::to_vec(&part).unwrap())
            .await;
        t.a.wait_accepted(id, WAIT).await.unwrap();
    }
    let (guest, client) = carol_of(&t, 31_268).await;
    let start = t.admit(&guest).await;
    let pages = async || {
        guest
            .endpoint
            .control_records(t.space, NAME.into(), start, 3)
            .await
            .unwrap()
    };
    eventually(&guest.endpoint, || async { pages().await.len() >= 2 }).await;
    let mut received = Vec::new();
    for page in pages().await {
        let entries: Vec<Signed<rtk_sdk::MemberAvailability>> =
            rtk_codec::from_slice(&page.body).unwrap();
        assert!(entries.len() <= 256);
        received.extend(entries);
    }
    declarations.sort_by_key(|d| d.statement.principal);
    received.sort_by_key(|d| d.statement.principal);
    assert_eq!(received, declarations);
    t.close(vec![client]).await;
}
