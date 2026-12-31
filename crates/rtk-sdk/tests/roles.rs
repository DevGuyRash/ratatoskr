//! Role edits and scoped grants change real authority (PRD §12.1–§12.3): a named role confers its
//! rights on the members that hold it at every member, a tightening reaches every outstanding
//! grant and in-flight action at its next boundary, a loosening reaches only what is issued after
//! it, and replacement authority advances a generation that old tokens and grants cannot use
//! while in-flight requests continue unless the operator stopped them.

mod common;

use std::collections::BTreeSet;

use common::{CHARGE_E2, Member, Pki, WAIT, eventually, introduce, join};
use rtk_policy::{Right, RoleEditKind, SpaceTemplate};
use rtk_proto::{Audience, CapabilityRef, PrincipalKind};
use rtk_sdk::{
    AuthorityAction, BrokerClient, Compose, RequestSpec, RoleMutation, RoleWrite, SdkError,
    SpaceKind,
};
use rtk_types::{
    DurationMs, Generation, HasOutcome, MessageRef, Outcome, PrincipalId, RequestId, SpaceId,
    ThreadId, WakeLevel,
};

struct Team {
    pki: Pki,
    alice: Member,
    bob: Member,
    a: BrokerClient,
    b: BrokerClient,
    space: SpaceId,
    thread: ThreadId,
    _broker: common::SqliteBroker,
}

async fn team(seed: u64) -> Team {
    team_of(seed, false).await
}

/// Alice's space with Bob in it, who is of the same org or of another.
async fn team_of(seed: u64, two_orgs: bool) -> Team {
    let mut pki = common::system_pki();
    let other = two_orgs.then(|| {
        let mut other = pki.peer_org(9);
        // One broker serves both.
        other.broker = pki.broker.clone();
        other
    });
    let broker = pki.sqlite_broker();
    let alice = Member::enroll(&pki, seed, PrincipalKind::Human).await;
    let home = other.as_ref().unwrap_or(&pki);
    let bob = Member::enroll(home, seed + 1, PrincipalKind::Human).await;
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
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    Team {
        pki,
        alice,
        bob,
        a,
        b,
        space,
        thread,
        _broker: broker,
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

/// A conferring control as a member that writes its own body encodes it: the signed statement and
/// no device posture.
fn conferral<S: serde::Serialize>(statement: rtk_proto::Signed<S>) -> Vec<u8>
where
    rtk_proto::Signed<S>: serde::Serialize,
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

impl Team {
    /// Sequence a role write from Alice and wait until both members applied it.
    async fn role(&self, mutation: RoleMutation, write: RoleWrite) {
        let role = write.role.clone();
        let version = Generation(write.expected.0 + 1);
        let id = self
            .alice
            .endpoint
            .write_role(self.space, write, mutation)
            .await
            .unwrap();
        self.a.wait_accepted(id, WAIT).await.unwrap();
        for member in [&self.alice, &self.bob] {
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

    /// The effective-authority decision for `principal` at `member`'s endpoint.
    async fn decision(
        &self,
        member: &Member,
        principal: PrincipalId,
        operation: &str,
        thread: Option<ThreadId>,
    ) -> Option<Outcome> {
        member
            .endpoint
            .authority(
                self.space,
                principal,
                Some(AuthorityAction {
                    operation: operation.into(),
                    thread,
                }),
            )
            .await
            .unwrap()
            .decision
            .unwrap()
            .1
    }

    /// Wait until Bob's endpoint reaches `expected` for Bob's `operation`.
    async fn bob_reaches(
        &self,
        operation: &str,
        thread: Option<ThreadId>,
        expected: Option<Outcome>,
    ) {
        eventually(&self.bob.endpoint, || async {
            self.decision(&self.bob, self.bob.principal, operation, thread)
                .await
                == expected
        })
        .await;
    }

    /// Alice grants Bob `names` for half an hour.
    async fn grant(
        &self,
        names: &[&str],
        thread: Option<ThreadId>,
    ) -> Result<CapabilityRef, SdkError> {
        self.alice
            .endpoint
            .issue_grant(
                self.space,
                self.bob.principal,
                self.bob.endpoint.device_key(),
                rights(names),
                self.alice
                    .endpoint
                    .now()
                    .saturating_add(DurationMs::from_mins(30)),
                thread,
            )
            .await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_role_confers_its_rights_on_its_holders_until_a_tightening_removes_them() {
    let t = team(9701).await;
    let denied = Some(Outcome::PolicyDenied);
    assert_eq!(
        t.decision(&t.bob, t.bob.principal, "call:start", None)
            .await,
        denied,
        "no template confers call rights"
    );
    t.role(
        RoleMutation::Create,
        write(
            "caller",
            0,
            &["call:start", "call:join"],
            &[t.bob.principal],
        ),
    )
    .await;
    // Every member derives the same rights from the sequenced version.
    for member in [&t.alice, &t.bob] {
        let view = member
            .endpoint
            .authority(t.space, t.bob.principal, None)
            .await
            .unwrap();
        assert!(
            view.rights
                .is_superset(&rights(&["call:start", "call:join", "send"]))
        );
        assert_eq!(view.roles, vec![("caller".to_owned(), Generation(1))]);
        assert_eq!(
            t.decision(member, t.bob.principal, "call:start", None)
                .await,
            None
        );
        assert_eq!(
            t.decision(member, t.alice.principal, "call:start", None)
                .await,
            denied,
            "a role confers nothing on a member that does not hold it"
        );
    }
    let created = t
        .bob
        .endpoint
        .role_record(t.space, "caller".into())
        .await
        .unwrap();
    let audit = created.edit.unwrap();
    assert_eq!(audit.editor, t.alice.principal);
    assert_eq!(audit.reason, "caller at version 1");
    assert_eq!(audit.added_holders, BTreeSet::from([t.bob.principal]));
    assert_eq!(audit.added_rights, rights(&["call:start", "call:join"]));
    assert_eq!(audit.kind(), RoleEditKind::Loosening);

    // Removing a right is a tightening: it applies at Bob's next check.
    t.role(
        RoleMutation::Edit,
        write("caller", 1, &["call:join"], &[t.bob.principal]),
    )
    .await;
    assert_eq!(
        t.decision(&t.bob, t.bob.principal, "call:start", None)
            .await,
        denied
    );
    assert_eq!(
        t.decision(&t.bob, t.bob.principal, "call:join", None).await,
        None
    );
    let audit = t
        .alice
        .endpoint
        .role_record(t.space, "caller".into())
        .await
        .unwrap()
        .edit
        .unwrap();
    assert_eq!(audit.removed_rights, rights(&["call:start"]));
    assert_eq!(audit.kind(), RoleEditKind::Tightening);

    // Removing the holder is a tightening as well.
    t.role(RoleMutation::Edit, write("caller", 2, &["call:join"], &[]))
        .await;
    assert_eq!(
        t.decision(&t.bob, t.bob.principal, "call:join", None).await,
        denied
    );

    // An edit needs its reason, and a member without `role:edit` cannot write one.
    let mut unexplained = write("caller", 3, &["call:join"], &[t.bob.principal]);
    unexplained.reason = " ".into();
    assert_eq!(
        t.alice
            .endpoint
            .write_role(t.space, unexplained, RoleMutation::Edit)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::Malformed
    );
    assert_eq!(
        t.bob
            .endpoint
            .write_role(
                t.space,
                write("caller", 3, &["call:join"], &[t.bob.principal]),
                RoleMutation::Edit
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    t.a.close().await;
    t.b.close().await;
}

/// A signed role version from a member without `role:create` reaches the sequencer but every
/// member refuses it, so it confers nothing anywhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unauthorized_role_version_is_refused_at_every_member() {
    use rtk_crypto::KeyStore;
    let t = team(9711).await;
    t.role(
        RoleMutation::Create,
        write("speaker", 0, &["send"], &[t.bob.principal]),
    )
    .await;
    let forged = rtk_proto::Signed::sign(
        rtk_sdk::RoleEdit {
            space: t.space,
            editor: t.bob.principal,
            issuer: t.bob.device,
            issued_at: t.bob.endpoint.now(),
            role: "self-made".into(),
            version: Generation(1),
            rights: rights(&["call:start"]),
            constraints: BTreeSet::new(),
            holders: BTreeSet::from([t.bob.principal]),
            parents: Vec::new(),
            expires: None,
            mutation: RoleMutation::Create,
            reason: "mine".into(),
            authority_generation: Generation(1),
            stop: BTreeSet::new(),
        },
        &t.bob
            .keystore
            .signing_key(rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    let id = t
        .bob
        .endpoint
        .send(Compose::new(
            t.space,
            t.thread,
            rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                name: "rtk-sdk.role/3".into(),
                body: conferral(forged),
            }),
        ))
        .await
        .unwrap();
    assert_eq!(
        t.b.wait_accepted(id, WAIT).await.unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    let marker = t
        .alice
        .endpoint
        .send_text(t.space, t.thread, "after the forgery".into())
        .await
        .unwrap();
    t.a.wait_accepted(marker, WAIT).await.unwrap();
    let seen = t.alice.endpoint.sent_ref(marker).await.unwrap();
    eventually(&t.bob.endpoint, || async {
        t.bob.endpoint.space_info(t.space).await.unwrap().cursor >= seen.seq
    })
    .await;
    for member in [&t.alice, &t.bob] {
        let refused = member
            .endpoint
            .history(t.space)
            .await
            .unwrap()
            .into_iter()
            .find(|row| {
                row.sender == t.bob.principal
                    && row.status == rtk_sdk::HistoryStatus::Denied(Outcome::PolicyDenied)
            })
            .expect("the refused role edit");
        let trace = member
            .endpoint
            .message_trace(refused.message)
            .await
            .unwrap();
        assert_eq!(trace.role_version(), Some(Generation(1)));
        assert_eq!(trace.roles.unwrap()[0].name, "speaker");
        assert_eq!(
            member
                .endpoint
                .role_record(t.space, "self-made".into())
                .await
                .unwrap_err()
                .outcome(),
            Outcome::NotFound
        );
        assert_eq!(
            t.decision(member, t.bob.principal, "call:start", None)
                .await,
            Some(Outcome::PolicyDenied)
        );
    }
    t.a.close().await;
    t.b.close().await;
}

/// The body of a role edit by Alice, as a modified client that signs it itself writes it.
#[cfg(feature = "test-support")]
fn edit_by_alice(t: &Team, version: u64, mutation: RoleMutation, names: &[&str]) -> Compose {
    use rtk_crypto::KeyStore;
    let edit = rtk_sdk::RoleEdit {
        space: t.space,
        editor: t.alice.principal,
        issuer: t.alice.device,
        issued_at: t.alice.endpoint.now(),
        role: "keeper".into(),
        version: Generation(version),
        rights: rights(names),
        constraints: BTreeSet::new(),
        holders: BTreeSet::from([t.bob.principal]),
        parents: Vec::new(),
        expires: None,
        mutation,
        reason: "as it says".into(),
        authority_generation: Generation(1),
        stop: BTreeSet::new(),
    };
    let key = t.alice.keystore.signing_key(rtk_sdk::DEVICE_KEY);
    let signed = rtk_proto::Signed::sign(edit, &key.unwrap().unwrap()).unwrap();
    Compose::new(
        t.space,
        t.thread,
        rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
            name: "rtk-sdk.role/3".into(),
            body: conferral(signed),
        }),
    )
}

/// §7.11: a custodian takes the word of a change of rights for what it takes away until there are new
/// grants. Whoever may edit roles can write something else there, and then nobody applies the edit.
#[cfg(feature = "test-support")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_edit_that_hides_from_the_custodians_what_it_does_counts_for_nobody() {
    use rtk_proto::custody::Shift;
    type Lie = fn(&mut Shift);
    let t = team(9716).await;
    let (keeps, narrow) = (["secret:use", "send"], ["send"]);
    t.role(
        RoleMutation::Create,
        write("keeper", 0, &keeps, &[t.bob.principal]),
    )
    .await;
    let send = async |mutation, names: &[&str], lie: Lie| {
        let edit = edit_by_alice(&t, 2, mutation, names);
        let altered = t.alice.endpoint.send_altered(edit, move |body| {
            let rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain { body, .. }) =
                &mut body.payload
            else {
                panic!("a control");
            };
            let (shift, own) = Shift::split(body).unwrap();
            let mut shift = shift.expect("what the edit does");
            lie(&mut shift);
            *body = shift.wrap(own).unwrap();
        });
        t.a.wait_accepted(altered.await.unwrap(), WAIT).await
    };
    let hides: [(RoleMutation, &[&str], Lie); 3] = [
        (RoleMutation::Edit, &narrow, |shift| shift.loses.clear()),
        // Nor does it help to know nothing of the space's earlier changes: they are Alice's own.
        (RoleMutation::Edit, &narrow, |shift| {
            shift.loses.clear();
            shift.seen = rtk_types::Seq(0);
        }),
        (
            RoleMutation::Edit,
            &["secret:use", "secret:share", "send"],
            |shift| shift.gives = false,
        ),
    ];
    for (mutation, names, lie) in hides {
        assert_eq!(
            send(mutation, names, lie).await.unwrap_err().outcome(),
            Outcome::HeaderMismatch
        );
    }
    // One that names more than it takes only makes somebody wait.
    let alice = t.alice.principal;
    let edit = edit_by_alice(&t, 2, RoleMutation::Edit, &narrow);
    let altered = t.alice.endpoint.send_altered(edit, move |body| {
        let rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain { body, .. }) =
            &mut body.payload
        else {
            panic!("a control");
        };
        let (shift, own) = Shift::split(body).unwrap();
        let mut shift = shift.unwrap();
        assert!(shift.loses.insert(alice));
        *body = shift.wrap(own).unwrap();
    });
    t.a.wait_accepted(altered.await.unwrap(), WAIT)
        .await
        .unwrap();
    for member in [&t.alice, &t.bob] {
        eventually(&member.endpoint, || async {
            let record = member.endpoint.role_record(t.space, "keeper".into()).await;
            record.is_ok_and(|record| record.version == Generation(2))
        })
        .await;
        let denied = member.endpoint.history(t.space).await.unwrap();
        let denied = denied
            .iter()
            .filter(|row| row.status == rtk_sdk::HistoryStatus::Denied(Outcome::HeaderMismatch));
        assert_eq!(denied.count(), hides.len());
    }
    t.a.close().await;
    t.b.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_grant_counts_in_its_scope_until_revoked_or_its_issuer_is_tightened() {
    let t = team(9721).await;
    let other = t
        .alice
        .endpoint
        .create_thread(t.space, "elsewhere".into())
        .await
        .unwrap();
    // A grant never confers what its issuer does not hold.
    assert_eq!(
        t.grant(&["call:join"], Some(t.thread))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    t.role(
        RoleMutation::Create,
        write("host", 0, &["call:join"], &[t.alice.principal]),
    )
    .await;
    let first = t.grant(&["call:join"], Some(t.thread)).await.unwrap();
    t.bob_reaches("call:join", Some(t.thread), None).await;
    // Scope: only the granted thread.
    for thread in [None, Some(other)] {
        assert_eq!(
            t.decision(&t.bob, t.bob.principal, "call:join", thread)
                .await,
            Some(Outcome::PolicyDenied)
        );
    }
    let listed = t.bob.endpoint.grant_records(t.space).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].capability, first);
    let at = t.bob.endpoint.now();
    assert_eq!(
        t.bob
            .endpoint
            .grant_expiries_at(t.space, Some(t.bob.device), at)
            .await
            .unwrap(),
        [listed[0].expiry].into()
    );
    assert!(
        t.bob
            .endpoint
            .grant_expiries_at(t.space, Some(t.alice.device), at)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(listed[0].rights, rights(&["call:join"]));

    // Revocation stops it at every member.
    t.alice.endpoint.revoke_grant(t.space, first).await.unwrap();
    t.bob_reaches("call:join", Some(t.thread), Some(Outcome::PolicyDenied))
        .await;
    assert!(
        t.bob
            .endpoint
            .grant_records(t.space)
            .await
            .unwrap()
            .is_empty()
    );

    // Tightening the issuer reaches the grant it issued...
    let second = t.grant(&["call:join"], None).await.unwrap();
    t.bob_reaches("call:join", None, None).await;
    t.role(RoleMutation::Edit, write("host", 1, &["call:join"], &[]))
        .await;
    t.bob_reaches("call:join", None, Some(Outcome::PolicyDenied))
        .await;
    // ...and loosening it again does not revive that grant: only a later grant has it.
    t.role(
        RoleMutation::Edit,
        write("host", 2, &["call:join"], &[t.alice.principal]),
    )
    .await;
    assert_eq!(
        t.decision(&t.bob, t.bob.principal, "call:join", None).await,
        Some(Outcome::PolicyDenied)
    );
    assert!(
        t.bob
            .endpoint
            .grant_records(t.space)
            .await
            .unwrap()
            .iter()
            .all(|grant| grant.capability != second)
    );
    t.grant(&["call:join"], None).await.unwrap();
    t.bob_reaches("call:join", None, None).await;
    t.a.close().await;
    t.b.close().await;
}

async fn charge(t: &Team, capability: CapabilityRef) -> (MessageRef, RequestId) {
    charge_under(t, capability, None).await
}

async fn charge_under(
    t: &Team,
    capability: CapabilityRef,
    parent: Option<RequestId>,
) -> (MessageRef, RequestId) {
    let (id, request) = t
        .alice
        .endpoint
        .request(RequestSpec {
            space: t.space,
            thread: t.thread,
            op: CHARGE_E2.into(),
            args: rtk_codec::to_vec(&5u32).unwrap(),
            capability,
            deadline: t
                .alice
                .endpoint
                .now()
                .saturating_add(DurationMs::from_hours(1)),
            parent,
            audience: Audience::ThreadSubscribers,
            wake: WakeLevel::Normal,
            wake_targets: BTreeSet::from([t.bob.principal]),
        })
        .await
        .unwrap();
    t.a.wait_accepted(id, WAIT).await.unwrap();
    let message = t.alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&t.bob.endpoint, || async {
        t.bob.endpoint.inbox_entry(message).await.unwrap().is_some()
    })
    .await;
    (message, request)
}

async fn token(t: &Team) -> CapabilityRef {
    t.alice
        .endpoint
        .grant_capability(
            t.space,
            t.alice.endpoint.device_key(),
            rights(&[CHARGE_E2]),
            DurationMs::from_mins(30),
        )
        .await
        .unwrap()
}

async fn tool(t: &Team, request: MessageRef) -> Result<(), SdkError> {
    t.bob
        .endpoint
        .authorize_tool(request, CHARGE_E2.into(), rtk_codec::to_vec(&5u32).unwrap())
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replacement_authority_fences_old_tokens_and_grants_but_in_flight_work_continues() {
    let t = team(9741).await;
    t.role(
        RoleMutation::Create,
        write("host", 0, &["call:join"], &[t.alice.principal]),
    )
    .await;
    t.grant(&["call:join"], None).await.unwrap();
    t.bob_reaches("call:join", None, None).await;
    let old = token(&t).await;
    let (continuing, _) = charge(&t, old.clone()).await;
    let (stopped, stopped_id) = charge(&t, old.clone()).await;
    tool(&t, continuing).await.unwrap();
    tool(&t, stopped).await.unwrap();

    // Emergency loosening: replacement authority under generation 2, stopping one request.
    let mut replace = write(
        "host",
        1,
        &["call:join", "call:start"],
        &[t.alice.principal],
    );
    replace.stop = BTreeSet::from([stopped_id]);
    t.role(RoleMutation::ReplaceAuthority, replace).await;
    let view = t
        .bob
        .endpoint
        .authority(t.space, t.bob.principal, None)
        .await
        .unwrap();
    assert_eq!(view.authority_generation, Generation(2));
    // The grant issued under generation 1 no longer counts.
    assert_eq!(
        t.decision(&t.bob, t.bob.principal, "call:join", None).await,
        Some(Outcome::PolicyDenied)
    );
    // An in-flight request continues under its original limits by default; the one the
    // operator named stops at its next boundary.
    tool(&t, continuing).await.unwrap();
    assert_eq!(
        tool(&t, stopped).await.unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    // A request sent now under a token from before the replacement is refused; one under a
    // token of the new generation proceeds.
    let late = charge_or_denial(&t, old).await;
    assert!(late.is_err(), "an old-generation token starts no new work");
    let (fresh, child) = charge_under(&t, token(&t).await, Some(stopped_id)).await;
    tool(&t, fresh).await.unwrap();
    let lineage = t
        .bob
        .endpoint
        .request_diagnostic_lineage(t.space, child)
        .await
        .unwrap();
    assert_eq!(lineage.len(), 1);
    assert_eq!((lineage[0].0, lineage[0].3), (stopped_id, Generation(1)));
    assert_eq!(lineage[0].2, Some(Generation(1)));
    assert_eq!(
        t.bob
            .endpoint
            .message_trace(fresh)
            .await
            .unwrap()
            .role_version(),
        Some(Generation(2))
    );
    assert_eq!(
        t.bob
            .endpoint
            .message_trace(fresh)
            .await
            .unwrap()
            .generation,
        Generation(2)
    );
    assert_eq!(
        tool(&t, stopped).await.unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    // A grant issued under the new generation counts.
    t.grant(&["call:join"], None).await.unwrap();
    t.bob_reaches("call:join", None, None).await;
    t.a.close().await;
    t.b.close().await;
}

/// Send a charge request and return it once Bob holds it, or Bob's denial.
async fn charge_or_denial(t: &Team, capability: CapabilityRef) -> Result<MessageRef, Outcome> {
    let (id, _) = t
        .alice
        .endpoint
        .request(RequestSpec {
            space: t.space,
            thread: t.thread,
            op: CHARGE_E2.into(),
            args: rtk_codec::to_vec(&5u32).unwrap(),
            capability,
            deadline: t
                .alice
                .endpoint
                .now()
                .saturating_add(DurationMs::from_hours(1)),
            parent: None,
            audience: Audience::ThreadSubscribers,
            wake: WakeLevel::Normal,
            wake_targets: BTreeSet::from([t.bob.principal]),
        })
        .await
        .unwrap();
    let seq = match t.a.wait_accepted(id, WAIT).await {
        Ok(seq) => seq,
        Err(error) => return Err(error.outcome()),
    };
    let message = t.alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&t.bob.endpoint, || async {
        t.bob.endpoint.space_info(t.space).await.unwrap().cursor >= seq
    })
    .await;
    match t.bob.endpoint.inbox_entry(message).await.unwrap() {
        Some(_) => match tool(t, message).await {
            Ok(()) => Ok(message),
            Err(error) => Err(error.outcome()),
        },
        None => Err(Outcome::PolicyDenied),
    }
}

/// A mandatory restriction on an issuer reaches what it issued (§12.1, §12.2): once Alice's
/// sequenced authority denies her `call:join` and `role:create`, the grant of `call:join` she
/// issued stops counting at every member, she cannot issue it again, and she cannot create a
/// role.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mandatory_restriction_on_an_issuer_reaches_its_grants_and_its_edits() {
    let t = team(9761).await;
    t.role(
        RoleMutation::Create,
        write("host", 0, &["call:join"], &[t.alice.principal]),
    )
    .await;
    t.grant(&["call:join"], None).await.unwrap();
    t.bob_reaches("call:join", None, None).await;
    let id = t
        .alice
        .endpoint
        .publish_authority(
            t.space,
            t.alice.principal,
            rtk_sdk::AuthorityRules {
                restrictions: rtk_policy::MandatoryRestrictions {
                    denied_rights: rights(&["call:join", "role:create"]),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .await
        .unwrap();
    t.a.wait_accepted(id, WAIT).await.unwrap();
    eventually(&t.alice.endpoint, || async {
        t.decision(&t.alice, t.alice.principal, "call:join", None)
            .await
            == Some(Outcome::PolicyDenied)
    })
    .await;
    t.bob_reaches("call:join", None, Some(Outcome::PolicyDenied))
        .await;
    assert_eq!(
        t.grant(&["call:join"], None).await.unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(
        t.alice
            .endpoint
            .write_role(
                t.space,
                write("caller", 0, &["call:start"], &[t.bob.principal]),
                RoleMutation::Create,
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    t.a.close().await;
    t.b.close().await;
}

/// The template floor (§25 F1) holds for a grant as for a role: a member whose controllers are
/// not separated (CC-3) is given `role:edit` neither by a role nor by a scoped grant.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_grant_cannot_confer_a_floor_right_on_a_member_below_the_floor() {
    use rtk_proto::Signed;
    let t = team(9771).await;
    let mut posture = t
        .bob
        .endpoint
        .posture(t.bob.device)
        .await
        .unwrap()
        .unwrap()
        .statement;
    posture.generation = Generation(posture.generation.0 + 1);
    posture.declaration.controller_separation = rtk_types::ControllerSeparation::Cc3;
    for key in &mut posture.controllers {
        key.separation = rtk_types::ControllerSeparation::Cc3;
        key.on_agent_host = true;
    }
    let signed = Signed::sign(posture, &t.pki.root).unwrap();
    for member in [&t.alice, &t.bob] {
        member
            .endpoint
            .record_posture(signed.clone())
            .await
            .unwrap();
    }
    assert_eq!(
        t.alice
            .endpoint
            .write_role(
                t.space,
                write("editor", 0, &["role:edit"], &[t.bob.principal]),
                RoleMutation::Create,
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::SeparationRequired
    );
    assert_eq!(
        t.grant(&["role:edit"], None).await.unwrap_err().outcome(),
        Outcome::SeparationRequired
    );
    t.a.close().await;
    t.b.close().await;
}

/// A sequenced grant binds its revocation identifiers to its capability (§12.3): a device-signed
/// issuance that pairs a real capability with other identifiers counts nowhere, so revoking the
/// capability ends every grant that carries it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_grant_whose_revocation_does_not_match_its_capability_counts_nowhere() {
    use rtk_crypto::KeyStore;
    use rtk_proto::{ControlPayload, Payload, Signed};
    let t = team(9781).await;
    t.role(
        RoleMutation::Create,
        write("host", 0, &["call:join"], &[t.alice.principal]),
    )
    .await;
    let capability = t.grant(&["call:join"], None).await.unwrap();
    t.bob_reaches("call:join", None, None).await;
    let now = t.alice.endpoint.now();
    let generation = t
        .alice
        .endpoint
        .authority(t.space, t.alice.principal, None)
        .await
        .unwrap()
        .authority_generation;
    let forged = rtk_sdk::GrantIssuance {
        space: t.space,
        issuer: t.alice.principal,
        device: t.alice.device,
        grants: vec![
            rtk_policy::ScopedGrant::new(
                &rtk_policy::OperationRegistry::core(),
                t.bob.principal,
                Right::new("call:join").unwrap(),
                rtk_policy::GrantTarget::Space(t.space),
                now,
                now.saturating_add(DurationMs::from_mins(30)),
                generation,
            )
            .unwrap(),
        ],
        capability: capability.clone(),
        revocation: vec![vec![17; 32]],
        wake_bounds: None,
        constraints: BTreeSet::new(),
    };
    let key = t
        .alice
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let id = t
        .alice
        .endpoint
        .send(Compose::new(
            t.space,
            t.thread,
            Payload::Control(ControlPayload::Domain {
                name: "rtk-sdk.grant/2".into(),
                body: conferral(Signed::sign(forged, &key).unwrap()),
            }),
        ))
        .await
        .unwrap();
    // The forged record is refused, here before it is sent or at every member that receives it.
    let _ = t.a.wait_accepted(id, WAIT).await;
    t.alice
        .endpoint
        .revoke_grant(t.space, capability)
        .await
        .unwrap();
    t.bob_reaches("call:join", None, Some(Outcome::PolicyDenied))
        .await;
    t.a.close().await;
    t.b.close().await;
}

/// A member that is given `grant:issue` grants what it holds, and any member makes requests on
/// its own rights, without the space creator's key (§12.1, §12.3): each signs under a key of its
/// own that every member learned in the space's sequence. What it signed is worth exactly what it
/// may do now, for a member admitted later as well, and nothing once it left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_issues_under_its_own_key_what_it_may_do_itself() {
    let t = team(9801).await;
    let to_alice = async |names: &[&str]| {
        t.bob
            .endpoint
            .issue_grant(
                t.space,
                t.alice.principal,
                t.alice.endpoint.device_key(),
                rights(names),
                t.bob
                    .endpoint
                    .now()
                    .saturating_add(DurationMs::from_mins(30)),
                None,
            )
            .await
            .map_err(|error| error.outcome())
    };
    let reaches = async |member: &Member, expected: Option<Outcome>| {
        eventually(&member.endpoint, || async {
            t.decision(member, t.alice.principal, "call:join", None)
                .await
                == expected
        })
        .await;
    };
    let denied = Some(Outcome::PolicyDenied);
    assert_eq!(to_alice(&["call:join"]).await, Err(Outcome::PolicyDenied));
    let holders = [t.bob.principal];
    t.role(
        RoleMutation::Create,
        write("payer", 0, &["call:join", CHARGE_E2], &holders),
    )
    .await;
    // Holding a right is not the right to pass it on...
    assert_eq!(to_alice(&["call:join"]).await, Err(Outcome::PolicyDenied));
    // ...but it is enough to ask for something oneself.
    let own = t
        .bob
        .endpoint
        .request_capability(t.space, CHARGE_E2.into(), DurationMs::from_mins(30))
        .await
        .unwrap();
    let asks = async |capability: &CapabilityRef| {
        let (id, _) = t
            .bob
            .endpoint
            .request(RequestSpec {
                space: t.space,
                thread: t.thread,
                op: CHARGE_E2.into(),
                args: rtk_codec::to_vec(&5u32).unwrap(),
                capability: capability.clone(),
                deadline: t
                    .bob
                    .endpoint
                    .now()
                    .saturating_add(DurationMs::from_hours(1)),
                parent: None,
                audience: Audience::ThreadSubscribers,
                wake: WakeLevel::Normal,
                wake_targets: BTreeSet::from([t.alice.principal]),
            })
            .await
            .unwrap();
        t.b.wait_accepted(id, WAIT).await.unwrap();
        let message = t.bob.endpoint.sent_ref(id).await.unwrap();
        eventually(&t.alice.endpoint, || async {
            t.alice.endpoint.space_info(t.space).await.unwrap().cursor >= message.seq
        })
        .await;
        message
    };
    let serves = async |request: MessageRef| {
        t.alice
            .endpoint
            .authorize_tool(request, CHARGE_E2.into(), rtk_codec::to_vec(&5u32).unwrap())
            .await
            .map_err(|error| error.outcome())
    };
    let request = asks(&own).await;
    assert_eq!(serves(request).await, Ok(()));

    t.role(
        RoleMutation::Edit,
        write(
            "payer",
            1,
            &["call:join", CHARGE_E2, "grant:issue"],
            &holders,
        ),
    )
    .await;
    assert_eq!(to_alice(&["call:start"]).await, Err(Outcome::PolicyDenied));
    to_alice(&["call:join"]).await.unwrap();
    for member in [&t.alice, &t.bob] {
        reaches(member, None).await;
    }
    let carol = Member::enroll(&t.pki, 9803, PrincipalKind::Human).await;
    introduce(&t.alice, &carol).await;
    introduce(&t.bob, &carol).await;
    let c = BrokerClient::start(carol.endpoint.clone(), t._broker.connector());
    c.connected(WAIT).await.unwrap();
    join(&t.pki, &t.alice, &t.a, &carol, t.space).await;
    assert_eq!(
        t.decision(&carol, t.alice.principal, "call:join", None)
            .await,
        None
    );

    // A member that certifies Bob's key as its own does not become the issuer of what he signs.
    let copied = {
        use rtk_crypto::KeyStore;
        let policy = t.alice.endpoint.managed_policy(t.space).await.unwrap();
        let mut statement = policy.issuers[&t.bob.device].statement.clone();
        statement.principal = carol.principal;
        statement.device = carol.device;
        let key = carol
            .keystore
            .signing_key(rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap();
        rtk_proto::Signed::sign(statement, &key).unwrap()
    };
    let id = carol
        .endpoint
        .send(Compose::new(
            t.space,
            t.thread,
            rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                name: "rtk-sdk.capability-issuer/1".into(),
                body: rtk_codec::to_vec(&copied).unwrap(),
            }),
        ))
        .await
        .unwrap();
    assert_eq!(
        c.wait_accepted(id, WAIT).await.unwrap_err().outcome(),
        Outcome::PolicyDenied
    );

    // What Bob may no longer do, nothing he signed does either: not his own request under way,
    // and not the grant.
    t.role(
        RoleMutation::Edit,
        write("payer", 2, &["call:join", "grant:issue"], &holders),
    )
    .await;
    assert_eq!(serves(request).await, Err(Outcome::PolicyDenied));
    reaches(&t.alice, None).await;
    let removal = t
        .alice
        .endpoint
        .remove_device(t.space, t.bob.device)
        .await
        .unwrap();
    t.a.wait_accepted(removal, WAIT).await.unwrap();
    for member in [&t.alice, &carol] {
        reaches(member, denied.clone()).await;
        assert!(
            member
                .endpoint
                .grant_records(t.space)
                .await
                .unwrap()
                .is_empty()
        );
    }
    t.a.close().await;
    t.b.close().await;
    c.close().await;
}

/// A role carries restrictions as well as rights (§12.1, §12.2). They bind its holders whatever
/// else gives them the right, follow into what a holder issues, and end with the version that
/// drops them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_roles_restrictions_bind_its_holders_and_what_they_issue() {
    let t = team(9811).await;
    let before = token(&t).await;
    let (request, _) = charge(&t, before.clone()).await;
    tool(&t, request).await.unwrap();
    // Dispatch and applying the edit serialize at the endpoint. Both requests were
    // accepted under the same authority, but only the first crosses the gate before it.
    let (queued, _) = charge(&t, before.clone()).await;
    t.bob.endpoint.dispatch(request).await.unwrap();
    let mut trainee = write("trainee", 0, &["call:join"], &[t.alice.principal]);
    trainee.constraints = BTreeSet::from([rtk_policy::Constraint::NoExternalEffects]);
    t.role(RoleMutation::Create, trainee.clone()).await;
    let denied = t
        .bob
        .endpoint
        .dispatch(queued)
        .await
        .expect_err("role tightened");
    assert_eq!(denied.outcome(), Outcome::PolicyDenied);
    eventually(&t.alice.endpoint, || async {
        t.alice.endpoint.denial(queued).await.unwrap() == Some(Outcome::PolicyDenied)
    })
    .await;
    let held = t
        .bob
        .endpoint
        .role_record(t.space, "trainee".into())
        .await
        .unwrap();
    assert_eq!(held.constraints, trainee.constraints);
    assert_eq!(held.edit.unwrap().added_constraints, trainee.constraints);
    // An external effect stops at its next boundary, also under a token from before.
    assert_eq!(
        tool(&t, request).await.unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(
        t.decision(&t.bob, t.alice.principal, "call:join", None)
            .await,
        Some(Outcome::PolicyDenied),
        "whatever gives the holder the right, this role included"
    );
    assert_eq!(
        t.decision(&t.bob, t.alice.principal, "send", None).await,
        None,
        "the restriction reaches nothing else"
    );
    // Lifting it is a loosening, which reaches what is issued from then on.
    trainee.expected = Generation(1);
    trainee.constraints.clear();
    t.role(RoleMutation::Edit, trainee).await;
    let (fresh, _) = charge(&t, token(&t).await).await;
    tool(&t, fresh).await.unwrap();
    t.a.close().await;
    t.b.close().await;
}

/// Every mandatory restriction on an issuer bounds what it issued (§12.1), and no more than it
/// says: an andon and a denied operation stop its grants for as long as they stand, and denying
/// one right of a wider one leaves the rest.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_andon_or_a_denied_operation_on_an_issuer_reaches_its_grants() {
    let t = team(9821).await;
    let denied = Some(Outcome::PolicyDenied);
    t.role(
        RoleMutation::Create,
        write("host", 0, &["call:*"], &[t.alice.principal]),
    )
    .await;
    t.role(
        RoleMutation::Create,
        write("steward", 0, &["andon"], &[t.bob.principal]),
    )
    .await;
    for right in ["call:join", "call:start"] {
        t.grant(&[right], None).await.unwrap();
        t.bob_reaches(right, None, None).await;
    }
    let scope = rtk_sdk::AndonScope::Principal(t.alice.principal);
    let stop = rtk_proto::AndonControl::StopExecution;
    let andon = async |raised| {
        let id = t
            .bob
            .endpoint
            .andon(t.space, scope, stop, raised)
            .await
            .unwrap();
        t.b.wait_accepted(id, WAIT).await.unwrap();
    };
    andon(true).await;
    eventually(&t.bob.endpoint, || async {
        t.decision(&t.bob, t.bob.principal, "call:join", None)
            .await
            .is_some()
    })
    .await;
    eventually(&t.alice.endpoint, || async {
        !t.alice.endpoint.andons(t.space).await.unwrap().is_empty()
    })
    .await;
    assert!(t.grant(&["call:join"], None).await.is_err());
    andon(false).await;
    t.bob_reaches("call:join", None, None).await;

    let restrict = async |restrictions| {
        let id = t
            .alice
            .endpoint
            .publish_authority(
                t.space,
                t.alice.principal,
                rtk_sdk::AuthorityRules {
                    restrictions,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        t.a.wait_accepted(id, WAIT).await.unwrap();
    };
    restrict(rtk_policy::MandatoryRestrictions {
        denied_operations: ["call:join".to_owned()].into(),
        ..Default::default()
    })
    .await;
    t.bob_reaches("call:join", None, denied.clone()).await;
    t.bob_reaches("call:start", None, None).await;
    restrict(rtk_policy::MandatoryRestrictions {
        denied_rights: rights(&["call:start"]),
        ..Default::default()
    })
    .await;
    t.bob_reaches("call:start", None, denied).await;
    assert_eq!(
        t.decision(&t.alice, t.alice.principal, "call:join", None)
            .await,
        None,
        "the wider right keeps what was not denied"
    );
    // The denied operation is allowed again, and with it what the issuer had granted.
    t.bob_reaches("call:join", None, None).await;
    t.grant(&["call:join"], None).await.unwrap();
    assert_eq!(
        t.grant(&["call:start"], None).await.unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    t.a.close().await;
    t.b.close().await;
}

/// A grant's record says no more than its capability (§12.3): one that names another member, or
/// the whole space for a capability of one thread, is refused everywhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_grant_record_cannot_name_another_holder_or_a_wider_scope() {
    use rtk_crypto::KeyStore;
    use rtk_proto::{ControlPayload, Payload, Signed};
    let t = team(9831).await;
    t.role(
        RoleMutation::Create,
        write("host", 0, &["call:join"], &[t.alice.principal]),
    )
    .await;
    let carol = Member::enroll(&t.pki, 9833, PrincipalKind::Human).await;
    introduce(&t.alice, &carol).await;
    introduce(&t.bob, &carol).await;
    let c = BrokerClient::start(carol.endpoint.clone(), t._broker.connector());
    c.connected(WAIT).await.unwrap();
    join(&t.pki, &t.alice, &t.a, &carol, t.space).await;
    t.grant(&["call:join"], Some(t.thread)).await.unwrap();
    t.bob_reaches("call:join", Some(t.thread), None).await;
    let held = t
        .alice
        .endpoint
        .managed_policy(t.space)
        .await
        .unwrap()
        .grants
        .into_iter()
        .next()
        .unwrap()
        .statement;
    let key = t
        .alice
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    for (grantee, target) in [
        (
            carol.principal,
            rtk_policy::GrantTarget::Thread(t.space, t.thread),
        ),
        (t.bob.principal, rtk_policy::GrantTarget::Space(t.space)),
    ] {
        let mut forged = held.clone();
        for grant in &mut forged.grants {
            grant.grantee = grantee;
            grant.target = target.clone();
        }
        let id = t
            .alice
            .endpoint
            .send(Compose::new(
                t.space,
                t.thread,
                Payload::Control(ControlPayload::Domain {
                    name: "rtk-sdk.grant/2".into(),
                    body: conferral(Signed::sign(forged, &key).unwrap()),
                }),
            ))
            .await
            .unwrap();
        assert!(t.a.wait_accepted(id, WAIT).await.is_err());
    }
    let seq = t.alice.endpoint.space_info(t.space).await.unwrap().cursor;
    eventually(&t.bob.endpoint, || async {
        t.bob.endpoint.space_info(t.space).await.unwrap().cursor >= seq
    })
    .await;
    for member in [&t.alice, &t.bob] {
        for (principal, thread) in [(carol.principal, Some(t.thread)), (t.bob.principal, None)] {
            assert_eq!(
                t.decision(member, principal, "call:join", thread).await,
                Some(Outcome::PolicyDenied)
            );
        }
    }
    t.a.close().await;
    t.b.close().await;
    c.close().await;
}

/// Bob asks for a charge under `capability`; Alice's endpoint has read it when this returns.
async fn bob_asks(t: &Team, capability: CapabilityRef) -> MessageRef {
    let (id, _) = t
        .bob
        .endpoint
        .request(RequestSpec {
            space: t.space,
            thread: t.thread,
            op: CHARGE_E2.into(),
            args: rtk_codec::to_vec(&5u32).unwrap(),
            capability,
            deadline: t
                .bob
                .endpoint
                .now()
                .saturating_add(DurationMs::from_hours(1)),
            parent: None,
            audience: Audience::ThreadSubscribers,
            wake: WakeLevel::Normal,
            wake_targets: BTreeSet::from([t.alice.principal]),
        })
        .await
        .unwrap();
    t.b.wait_accepted(id, WAIT).await.unwrap();
    let message = t.bob.endpoint.sent_ref(id).await.unwrap();
    eventually(&t.alice.endpoint, || async {
        t.alice.endpoint.space_info(t.space).await.unwrap().cursor >= message.seq
    })
    .await;
    message
}
async fn alice_serves(t: &Team, request: MessageRef) -> Result<(), Outcome> {
    t.alice
        .endpoint
        .authorize_tool(request, CHARGE_E2.into(), rtk_codec::to_vec(&5u32).unwrap())
        .await
        .map_err(|error| error.outcome())
}
/// Alice, who pays, grants Bob the charge, held by `holder`.
async fn payer_grants(t: &Team, holder: rtk_crypto::VerifyingKey) -> CapabilityRef {
    t.role(
        RoleMutation::Create,
        write("payer", 0, &[CHARGE_E2], &[t.alice.principal]),
    )
    .await;
    let until = t
        .alice
        .endpoint
        .now()
        .saturating_add(DurationMs::from_mins(30));
    let capability = t
        .alice
        .endpoint
        .issue_grant(
            t.space,
            t.bob.principal,
            holder,
            rights(&[CHARGE_E2]),
            until,
            None,
        )
        .await
        .unwrap();
    t.bob_reaches(CHARGE_E2, None, None).await;
    capability
}

/// A capability attenuated from a grant's is still that grant (§12.3): the holder passes it on
/// narrowed, and what stops the grants of the one who issued it stops that too, although the
/// space's own key signed it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_capability_attenuated_from_a_grant_is_worth_what_its_issuer_is() {
    use rtk_crypto::rand_core::RngCore;
    let t = team(9851).await;
    // A grant is held by a device of its grantee. A device of this fixture draws its ID and then
    // its key from its seed.
    let mut rng = rtk_crypto::SeededRng::from_u64(t.bob.seed);
    let (mut id, mut key) = ([0; 16], [0; 32]);
    rng.fill_bytes(&mut id);
    rng.fill_bytes(&mut key);
    let holder = rtk_policy::PrivateKey::from_bytes(&key, rtk_policy::Algorithm::Ed25519).unwrap();
    let device = t.bob.endpoint.device_key();
    assert_eq!(holder.public().to_bytes(), device.to_bytes());
    let capability = payer_grants(&t, device).await;
    let policy = t.alice.endpoint.managed_policy(t.space).await.unwrap();
    let narrowed = rtk_policy::CapabilityToken::from_bytes(capability.0)
        .unwrap()
        .attenuate_to(
            policy.capability_root,
            &holder,
            device.to_bytes(),
            &rtk_policy::Attenuation {
                expires: Some(
                    t.bob
                        .endpoint
                        .now()
                        .saturating_add(DurationMs::from_mins(5)),
                ),
                ..Default::default()
            },
            &mut rtk_crypto::SeededRng::from_u64(9853),
        )
        .unwrap();
    let request = bob_asks(&t, CapabilityRef(narrowed.to_bytes())).await;
    assert_eq!(alice_serves(&t, request).await, Ok(()));
    let restricted = t
        .alice
        .endpoint
        .publish_authority(
            t.space,
            t.alice.principal,
            rtk_sdk::AuthorityRules {
                restrictions: rtk_policy::MandatoryRestrictions {
                    denied_operations: [CHARGE_E2.to_owned()].into(),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .await
        .unwrap();
    t.a.wait_accepted(restricted, WAIT).await.unwrap();
    assert_eq!(alice_serves(&t, request).await, Err(Outcome::PolicyDenied));
    t.a.close().await;
    t.b.close().await;
}

/// What a member has only through a grant, the grant's own capability serves. A token of its own
/// for it would be refused by everybody, so it is refused when it is asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_mints_nothing_from_a_right_it_holds_through_a_grant() {
    let t = team(9861).await;
    let capability = payer_grants(&t, t.bob.endpoint.device_key()).await;
    assert_eq!(
        t.bob
            .endpoint
            .request_capability(t.space, CHARGE_E2.into(), DurationMs::from_mins(5))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let request = bob_asks(&t, capability).await;
    assert_eq!(alice_serves(&t, request).await, Ok(()));
    t.a.close().await;
    t.b.close().await;
}

/// §18.6: Bob may write roles in Alice's space. Of her org, he hands on what the space lets a role
/// carry; of another org, only what the space's policy gave him.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_role_from_another_org_reaches_no_further_than_its_issuers_rights() {
    for (seed, two_orgs) in [(9701, false), (9711, true)] {
        let t = team_of(seed, two_orgs).await;
        t.role(
            RoleMutation::Create,
            write("author", 0, &["role:create"], &[t.bob.principal]),
        )
        .await;
        let hands_on = async |role: &str, right: &str| {
            let write = write(role, 0, &[right], &[t.alice.principal, t.bob.principal]);
            let endpoint = &t.bob.endpoint;
            endpoint
                .write_role(t.space, write, RoleMutation::Create)
                .await
        };
        let wider = hands_on("wider", "invite").await;
        if two_orgs {
            assert_eq!(wider.unwrap_err().outcome(), Outcome::PolicyDenied);
        } else {
            t.b.wait_accepted(wider.unwrap(), WAIT).await.unwrap();
        }
        let held = hands_on("readers", "read").await.unwrap();
        t.b.wait_accepted(held, WAIT).await.unwrap();
    }
}

#[path = "common/world.rs"]
mod world;

/// The authority journal alone must carry the sealed downgrade, even before publication of a
/// derived broker policy. A policy generation or a hash of the role cannot restore the message.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_role_tightening_is_journaled_before_its_acceptance() {
    use rtk_store::{JournalStore, PrimaryStore, SqliteJournalStore};
    let world = world::world().await;
    let space = world::bare_space(&world).await;
    let (bob, client) = world::second_member(&world, space, 9842).await;
    let alice = &world.alice.endpoint;
    world::give_role(&world, space, &bob, &["burn"]).await;
    eventually(alice, || async {
        alice.role_record(space, "helpers".into()).await.is_ok()
    })
    .await;
    let journal = SqliteJournalStore::open(world._dir.path().join("authority.db")).unwrap();
    let scope = rtk_proto::Scope::Space(space);
    let before = journal.head(scope).await.unwrap().position;
    let id = alice
        .write_role(
            space,
            write("helpers", 1, &["burn"], &[]),
            RoleMutation::Edit,
        )
        .await
        .unwrap();
    let seq = world.client.wait_accepted(id, WAIT).await.unwrap();
    let log = world.primary.read_space_from(space, seq, 1).await.unwrap();
    let sealed = &log[0].ciphertext;
    let entries = journal.read_from(scope, before + 1, 64).await.unwrap();
    assert!(
        entries.iter().any(|entry| entry
            .body()
            .windows(sealed.len())
            .any(|window| window == sealed.as_slice())),
        "missing sealed edit at {seq:?}"
    );
    eventually(&bob.endpoint, || async {
        bob.endpoint
            .role_record(space, "helpers".into())
            .await
            .is_ok_and(|role| role.version == Generation(2) && role.holders.is_empty())
    })
    .await;
    client.close().await;
    world::shutdown(world).await;
}

/// A delegate has no MLS leaf. Its member proxy submits the encrypted reply, and the other member
/// sees who wrote it. The public capability is verifiable by the sequencer too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_nonmember_can_send_through_a_proxy_without_joining() {
    use rtk_store::PrimaryStore;
    let world = world::world().await;
    let space = world::bare_space(&world).await;
    let (bob, client) = world::second_member(&world, space, 9843).await;
    let alice = &world.alice.endpoint;
    let thread = alice.space_info(space).await.unwrap().main_thread;
    let principal = common::local_delegate(alice, space, thread, alice.now()).await;
    let delegate = alice
        .as_local_delegate(principal, RequestId::from_bytes([41; 16]))
        .await
        .unwrap();
    let id = delegate
        .send_text(space, thread, "in scope".into())
        .await
        .unwrap();
    let seq = world.client.wait_accepted(id, WAIT).await.unwrap();
    let sent = alice.sent_ref(id).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.inbox_entry(sent).await.unwrap().is_some()
    })
    .await;
    assert!(
        !bob.endpoint
            .space_info(space)
            .await
            .unwrap()
            .members
            .contains(&principal)
    );
    let attribution = bob
        .endpoint
        .delegate_attribution(sent)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(attribution.principal, principal);
    bob.endpoint.dispatch(sent).await.unwrap();
    let log = world.primary.read_space_from(space, seq, 1).await.unwrap();
    let rtk_broker::wire::LogRecord::Message(message) =
        rtk_broker::wire::LogRecord::decode(&log[0].ciphertext).unwrap()
    else {
        panic!("expected a message")
    };
    let proof = message.header.statement.capability_ref.unwrap();
    let (root, holder, token): (rtk_policy::CapabilityRoot, [u8; 32], CapabilityRef) =
        rtk_codec::from_slice(&proof.0).unwrap();
    assert_eq!(holder, attribution.holder.to_bytes());
    let claims = rtk_policy::CapabilityToken::from_bytes(token.0)
        .unwrap()
        .claims(root)
        .unwrap();
    assert!(claims.scopes.contains(&format!("thread:{thread}")));
    client.close().await;
    world::shutdown(world).await;
}

/// §4.10 T-CAP-8. Reconnecting changes only the holder session. Its original
/// request is still verifiable by the recipient, but it cannot authorize new work.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_online_request_capability_stops_at_the_session_that_minted_it() {
    let world = world::world().await;
    let space = world::bare_space(&world).await;
    let (bob, client) = world::second_member(&world, space, 9844).await;
    let alice = &world.alice.endpoint;
    let thread = alice.space_info(space).await.unwrap().main_thread;
    let lifetime = DurationMs::from_mins(5);
    let cap = alice
        .request_capability(space, "send".into(), lifetime)
        .await
        .unwrap();
    let submit = async |capability| {
        let (id, _) = alice
            .request(RequestSpec {
                space,
                thread,
                capability,
                op: "send".into(),
                args: Vec::new(),
                deadline: alice.now().saturating_add(lifetime),
                parent: None,
                audience: Audience::ThreadSubscribers,
                wake: WakeLevel::None,
                wake_targets: Default::default(),
            })
            .await
            .unwrap();
        world.client.wait_accepted(id, WAIT).await?;
        alice.sent_ref(id).await
    };
    let accepted = submit(cap.clone()).await.unwrap();
    let mut status = world.client.status();
    let previous = *match &*status.borrow() {
        rtk_sdk::ClientStatus::Connected { session } => session,
        _ => panic!("expected a live session"),
    };
    world.client.reconnect();
    tokio::time::timeout(WAIT, status.wait_for(|state| matches!(state, rtk_sdk::ClientStatus::Connected {session} if *session != previous))).await.unwrap().unwrap();
    assert_eq!(
        submit(cap).await.unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    eventually(&bob.endpoint, || async {
        bob.endpoint.inbox_entry(accepted).await.unwrap().is_some()
    })
    .await;
    bob.endpoint.dispatch(accepted).await.unwrap();
    let fresh = alice
        .request_capability(space, "send".into(), lifetime)
        .await
        .unwrap();
    submit(fresh).await.unwrap();
    client.close().await;
    world::shutdown(world).await;
}
