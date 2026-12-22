//! A newly admitted device holds the authority state the space's members hold (PRD §11.3, §12.2,
//! §12.3): the role and grant state its invitation carries establishes nothing, it is
//! unestablished (and its authority-dependent operations answer `policy-input-stale`) until two
//! members present at its admission vouch for the same state in the space's sequence, and no
//! single member can make it take an older or different state.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::{Member, Pki, WAIT, eventually, introduce, join};
use rtk_policy::{Right, SpaceTemplate};
use rtk_proto::{ControlPayload, Payload, PrincipalKind, Signed};
use rtk_sdk::{
    AuthorityAction, BrokerClient, Compose, Invitation, JoinDecision, RoleEdit, RoleMutation,
    RoleWrite, SdkError, SpaceKind,
};
use rtk_types::{DeviceId, Generation, HasOutcome, Outcome, PrincipalId, Seq, SpaceId, Timestamp};
use serde::Serialize;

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
    let pki = common::system_pki();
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

    /// Admit Carol with `invitation` (Alice's, possibly altered) and process the Welcome,
    /// without waiting for her authority state.
    async fn admit(&self, carol: &Member, invitation: Signed<Invitation>) -> Seq {
        let offer = match carol
            .endpoint
            .consider_invitation(invitation)
            .await
            .unwrap()
        {
            JoinDecision::Offer(offer) => *offer,
            JoinDecision::Held { .. } => common::accept_from_airlock(carol, self.space).await,
            other => panic!("{other:?}"),
        };
        let pending = self.alice.endpoint.admit(offer).await.unwrap();
        let seq = self.a.wait_accepted(pending.commit, WAIT).await.unwrap();
        carol
            .endpoint
            .accept_welcome(self.alice.endpoint.welcome(pending).await.unwrap())
            .await
            .unwrap();
        seq
    }

    /// An invitation for Carol from Alice whose carried `caller` role is `carried`, re-signed by
    /// Alice's device as a dishonest inviter would.
    async fn rolled_back(&self, carol: &Member, carried: Signed<RoleEdit>) -> Signed<Invitation> {
        let mut invitation = self
            .alice
            .endpoint
            .invite(self.space, carol.principal)
            .await
            .unwrap()
            .statement;
        invitation.policy.roles.insert("caller".into(), carried);
        Signed::sign(invitation, &device_key(&self.alice)).unwrap()
    }

    /// The signed current version of `role` as an invitation for `carol` carries it.
    async fn carried(&self, carol: &Member, role: &str) -> Signed<RoleEdit> {
        self.alice
            .endpoint
            .invite(self.space, carol.principal)
            .await
            .unwrap()
            .statement
            .policy
            .roles
            .get(role)
            .cloned()
            .unwrap()
    }
}

async fn carol_of(t: &Team, seed: u64) -> (Member, BrokerClient) {
    let carol = Member::enroll(&t.pki, seed, PrincipalKind::Human).await;
    introduce(&t.alice, &carol).await;
    introduce(&t.bob, &carol).await;
    let c = BrokerClient::start(carol.endpoint.clone(), t.broker.connector());
    c.connected(WAIT).await.unwrap();
    (carol, c)
}

/// The tightened state wins over the one an invitation carries: the inviter re-signs an
/// invitation that carries the role's version from before a tightening, and the newcomer still
/// ends with the version every member holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_takes_the_members_role_state_not_its_invitations_rolled_back_one() {
    let t = team(9801).await;
    let (carol, c) = carol_of(&t, 9803).await;
    t.role(
        RoleMutation::Create,
        write("caller", 0, &["call:start"], &[t.bob.principal]),
        &[&t.alice, &t.bob],
    )
    .await;
    let before_tightening = t.carried(&carol, "caller").await;
    t.role(
        RoleMutation::Edit,
        write("caller", 1, &[], &[t.bob.principal]),
        &[&t.alice, &t.bob],
    )
    .await;
    assert_eq!(
        t.decision(&t.alice, "call:start").await.unwrap(),
        Some(Outcome::PolicyDenied)
    );
    let invitation = t.rolled_back(&carol, before_tightening).await;
    t.admit(&carol, invitation).await;
    eventually(&carol.endpoint, || async {
        carol
            .endpoint
            .authority_established(t.space)
            .await
            .unwrap_or(false)
    })
    .await;
    assert_eq!(
        t.decision(&carol, "call:start").await.unwrap(),
        Some(Outcome::PolicyDenied),
        "the newcomer holds the tightened version every member holds"
    );
    assert_eq!(
        carol
            .endpoint
            .role_record(t.space, "caller".into())
            .await
            .unwrap()
            .version,
        Generation(2)
    );
    c.close().await;
    t.a.close().await;
}

/// A role written by an editor who has since lost the right to write it still counts at a
/// newcomer, as it does at every member.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_counts_a_role_whose_editor_lost_the_right_since() {
    let t = team(9811).await;
    let (carol, c) = carol_of(&t, 9813).await;
    t.role(
        RoleMutation::Create,
        write("editors", 0, &["role:create"], &[t.bob.principal]),
        &[&t.alice, &t.bob],
    )
    .await;
    let id = t
        .bob
        .endpoint
        .write_role(
            t.space,
            write("caller", 0, &["call:start"], &[t.bob.principal]),
            RoleMutation::Create,
        )
        .await
        .unwrap();
    t.b.as_ref().unwrap().wait_accepted(id, WAIT).await.unwrap();
    eventually(&t.alice.endpoint, || async {
        t.alice
            .endpoint
            .role_record(t.space, "caller".into())
            .await
            .is_ok()
    })
    .await;
    t.role(
        RoleMutation::Edit,
        write("editors", 1, &["role:create"], &[]),
        &[&t.alice, &t.bob],
    )
    .await;
    assert_eq!(t.decision(&t.alice, "call:start").await.unwrap(), None);
    join(&t.pki, &t.alice, &t.a, &carol, t.space).await;
    assert_eq!(
        t.decision(&carol, "call:start").await.unwrap(),
        None,
        "the newcomer counts the role as every member does"
    );
    c.close().await;
    t.a.close().await;
}

/// One member's word establishes nothing where two were present: with Bob away, Carol stays
/// unestablished after Alice vouched, and her authority-dependent operations are refused until
/// Bob is back and vouches too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_is_unestablished_until_two_present_members_agree() {
    let mut t = team(9821).await;
    let (carol, c) = carol_of(&t, 9823).await;
    t.role(
        RoleMutation::Create,
        write("caller", 0, &["call:start"], &[t.bob.principal]),
        &[&t.alice, &t.bob],
    )
    .await;
    t.b.take().unwrap().close().await;
    let invitation = t
        .alice
        .endpoint
        .invite(t.space, carol.principal)
        .await
        .unwrap();
    t.admit(&carol, invitation).await;
    // Alice's vouch precedes this message in her own order, so once Carol holds it she has
    // counted Alice's vouch.
    let thread = t
        .alice
        .endpoint
        .space_info(t.space)
        .await
        .unwrap()
        .main_thread;
    let marker = t
        .alice
        .endpoint
        .send_text(t.space, thread, "after the vouch".into())
        .await
        .unwrap();
    let marker = t.a.wait_accepted(marker, WAIT).await.unwrap();
    eventually(&carol.endpoint, || async {
        carol
            .endpoint
            .space_info(t.space)
            .await
            .is_ok_and(|info| info.cursor >= marker)
    })
    .await;
    assert!(!carol.endpoint.authority_established(t.space).await.unwrap());
    let stale = Some(Outcome::PolicyInputStale);
    assert_eq!(
        t.decision(&carol, "call:start")
            .await
            .err()
            .map(|e| e.outcome()),
        stale
    );
    assert_eq!(
        carol
            .endpoint
            .role_records(t.space)
            .await
            .err()
            .map(|e| e.outcome()),
        stale
    );
    assert_eq!(
        carol
            .endpoint
            .write_role(
                t.space,
                write("mine", 0, &["send"], &[carol.principal]),
                RoleMutation::Create,
            )
            .await
            .err()
            .map(|e| e.outcome()),
        stale
    );
    assert_eq!(
        carol
            .endpoint
            .invite(t.space, t.bob.principal)
            .await
            .err()
            .map(|e| e.outcome()),
        stale
    );
    // Asking again is harmless; Bob's return settles it.
    carol
        .endpoint
        .request_authority_state(t.space)
        .await
        .unwrap()
        .unwrap();
    let b = BrokerClient::start(t.bob.endpoint.clone(), t.broker.connector());
    b.connected(WAIT).await.unwrap();
    eventually(&carol.endpoint, || async {
        carol
            .endpoint
            .authority_established(t.space)
            .await
            .unwrap_or(false)
    })
    .await;
    assert_eq!(t.decision(&carol, "call:start").await.unwrap(), None);
    assert_eq!(
        carol
            .endpoint
            .request_authority_state(t.space)
            .await
            .unwrap(),
        None,
        "nothing left to ask for"
    );
    b.close().await;
    c.close().await;
    t.a.close().await;
}

/// A vouch exactly as the endpoint encodes it (canonical encoding keys fields by name), carrying
/// a state of the sender's choosing.
#[derive(Serialize)]
struct ForgedVouch {
    space: SpaceId,
    device: DeviceId,
    admission: Seq,
    as_of: Seq,
    state: ForgedState,
}

#[derive(Serialize)]
struct ForgedState {
    generation: Generation,
    authority: BTreeMap<PrincipalId, ()>,
    roles: BTreeMap<String, Signed<RoleEdit>>,
    audits: BTreeMap<String, rtk_policy::RoleEditRecord>,
    legacy: BTreeMap<String, ()>,
    grants: Vec<()>,
    replacement: Option<()>,
    revoked: BTreeMap<Vec<u8>, Timestamp>,
}

/// A member that vouches for an older state cannot make the newcomer take it: its word does not
/// agree with the other present member's, so the newcomer stays unestablished; the next
/// governance step clears the vouches, both vouch afresh, and the newcomer takes the state they
/// both hold.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lying_member_cannot_give_a_newcomer_an_older_state() {
    let mut t = team(9831).await;
    let (carol, c) = carol_of(&t, 9833).await;
    t.role(
        RoleMutation::Create,
        write("caller", 0, &["call:start"], &[t.bob.principal]),
        &[&t.alice, &t.bob],
    )
    .await;
    let old_role = t.carried(&carol, "caller").await;
    let old_audit = t
        .alice
        .endpoint
        .role_record(t.space, "caller".into())
        .await
        .unwrap()
        .edit
        .unwrap();
    t.role(
        RoleMutation::Edit,
        write("caller", 1, &[], &[t.bob.principal]),
        &[&t.alice, &t.bob],
    )
    .await;
    // Bob is away while Carol is admitted, and has his false vouch queued before he applies the
    // admission, so it is his first word on it.
    t.b.take().unwrap().close().await;
    let invitation = t
        .alice
        .endpoint
        .invite(t.space, carol.principal)
        .await
        .unwrap();
    let admission = t.admit(&carol, invitation).await;
    let thread = t
        .bob
        .endpoint
        .space_info(t.space)
        .await
        .unwrap()
        .main_thread;
    let forged = ForgedVouch {
        space: t.space,
        device: carol.device,
        admission,
        as_of: Seq(u64::MAX),
        state: ForgedState {
            generation: Generation(1),
            authority: BTreeMap::new(),
            roles: BTreeMap::from([("caller".to_owned(), old_role)]),
            audits: BTreeMap::from([("caller".to_owned(), old_audit)]),
            legacy: BTreeMap::new(),
            grants: Vec::new(),
            replacement: None,
            revoked: BTreeMap::new(),
        },
    };
    let forged = t
        .bob
        .endpoint
        .send(Compose::new(
            t.space,
            thread,
            Payload::Control(ControlPayload::Domain {
                name: "rtk-sdk.authority-vouch".into(),
                body: rtk_codec::to_vec(&forged).unwrap(),
            }),
        ))
        .await
        .unwrap();
    let b = BrokerClient::start(t.bob.endpoint.clone(), t.broker.connector());
    b.connected(WAIT).await.unwrap();
    let forged = b.wait_accepted(forged, WAIT).await.unwrap();
    // Alice sends after she holds Bob's false vouch, so once Carol holds Alice's message she has
    // counted Alice's vouch and Bob's first word.
    eventually(&t.alice.endpoint, || async {
        t.alice
            .endpoint
            .space_info(t.space)
            .await
            .is_ok_and(|info| info.cursor >= forged)
    })
    .await;
    let main = t
        .alice
        .endpoint
        .space_info(t.space)
        .await
        .unwrap()
        .main_thread;
    let marker = t
        .alice
        .endpoint
        .send_text(t.space, main, "after Bob's word".into())
        .await
        .unwrap();
    let marker = t.a.wait_accepted(marker, WAIT).await.unwrap();
    eventually(&carol.endpoint, || async {
        carol
            .endpoint
            .space_info(t.space)
            .await
            .is_ok_and(|info| info.cursor >= marker)
    })
    .await;
    assert!(
        !carol.endpoint.authority_established(t.space).await.unwrap(),
        "one present member's word does not establish a state the other does not hold"
    );
    // A governance step clears every vouch; both present members vouch afresh and agree.
    t.role(
        RoleMutation::Create,
        write("reviewer", 0, &["send"], &[t.alice.principal]),
        &[&t.alice, &t.bob],
    )
    .await;
    eventually(&carol.endpoint, || async {
        carol
            .endpoint
            .authority_established(t.space)
            .await
            .unwrap_or(false)
    })
    .await;
    assert_eq!(
        t.decision(&carol, "call:start").await.unwrap(),
        Some(Outcome::PolicyDenied),
        "the newcomer holds the state every member holds, not the older one"
    );
    let roles: BTreeSet<String> = carol
        .endpoint
        .role_records(t.space)
        .await
        .unwrap()
        .into_iter()
        .map(|record| record.role)
        .collect();
    assert_eq!(
        roles,
        BTreeSet::from(["caller".to_owned(), "reviewer".to_owned()])
    );
    b.close().await;
    c.close().await;
    t.a.close().await;
}

/// An authority change sequenced between a newcomer's invitation and its Add reaches the
/// newcomer, although the invitation was signed before it (diagnosis of calls sync, §1.6): the
/// newcomer holds the snapshot every member applied, and the next snapshot applies there in
/// order instead of waiting for a generation it never saw.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_authority_change_between_invitation_and_add_reaches_the_newcomer() {
    let t = team(9851).await;
    let (carol, c) = carol_of(&t, 9853).await;
    let invitation = t
        .alice
        .endpoint
        .invite(t.space, carol.principal)
        .await
        .unwrap();
    let snapshot = |names: &[&str]| rtk_sdk::AuthorityRules {
        rights: Some(rights(names)),
        ..Default::default()
    };
    let publish = async |names: &[&str], expected: Option<Outcome>, at: &[&Member]| {
        let id = t
            .alice
            .endpoint
            .publish_authority(t.space, t.bob.principal, snapshot(names))
            .await
            .unwrap();
        t.a.wait_accepted(id, WAIT).await.unwrap();
        for member in at {
            eventually(&member.endpoint, || async {
                t.decision(member, "call:start").await.ok() == Some(expected.clone())
            })
            .await;
        }
    };
    assert_eq!(
        t.decision(&t.alice, "call:start").await.unwrap(),
        Some(Outcome::PolicyDenied)
    );
    publish(&["send", "call:start"], None, &[&t.alice, &t.bob]).await;
    t.admit(&carol, invitation).await;
    eventually(&carol.endpoint, || async {
        carol
            .endpoint
            .authority_established(t.space)
            .await
            .unwrap_or(false)
    })
    .await;
    assert_eq!(t.decision(&carol, "call:start").await.unwrap(), None);
    publish(
        &["send"],
        Some(Outcome::PolicyDenied),
        &[&t.alice, &t.bob, &carol],
    )
    .await;
    c.close().await;
}
