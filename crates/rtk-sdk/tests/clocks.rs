//! What a member dates by a clock that is a little ahead of the broker's counts for every member
//! alike. An item's place in the log is fixed, so nobody can take it later instead: it is judged at
//! the time the broker gave it, and its signer's clock may be ahead of that by the five minutes that
//! roles and grants have (PRD §9.1, §12.9, §7.10, §12.3, §14.1).
mod common;

use std::sync::Arc;

use common::{Member, OffClock, Pki, SqliteBroker, WAIT, eventually, introduce, join};
use rtk_policy::{Right, SpaceTemplate};
use rtk_proto::{ControlPayload, DerivativeValue, Payload, PrincipalKind, Signed};
use rtk_sdk::{BrokerClient, Compose, SpaceKind};
use rtk_types::{DurationMs, Generation, HasOutcome, Outcome, SpaceId};

const FOUR: DurationMs = DurationMs::from_mins(4);
const SIX: DurationMs = DurationMs::from_mins(6);

/// Alice's space with Bob in it, whose clock the test moves, and Carol.
struct Room {
    pki: Pki,
    broker: SqliteBroker,
    /// What Bob's machine takes the time to be.
    his: OffClock,
    alice: Member,
    bob: Member,
    carol: Member,
    clients: [BrokerClient; 3],
    space: SpaceId,
}

impl Room {
    async fn open(seed: u64) -> Self {
        let mut pki = common::system_pki();
        let broker = pki.sqlite_broker();
        let alice = Member::enroll(&pki, seed, PrincipalKind::Human).await;
        let carol = Member::enroll(&pki, seed + 1, PrincipalKind::Human).await;
        let his = OffClock::default();
        let right = std::mem::replace(&mut pki.clock, Arc::new(his.clone()));
        let bob = Member::enroll(&pki, seed + 2, PrincipalKind::Human).await;
        pki.clock = right;
        introduce(&alice, &bob).await;
        introduce(&alice, &carol).await;
        introduce(&bob, &carol).await;
        let clients = [&alice, &bob, &carol]
            .map(|member| BrokerClient::start(member.endpoint.clone(), broker.connector()));
        for client in &clients {
            client.connected(WAIT).await.unwrap();
        }
        let space = alice
            .endpoint
            .create_space(pki.template(SpaceTemplate::Team), SpaceKind::Group)
            .await
            .unwrap();
        join(&pki, &alice, &clients[0], &bob, space).await;
        join(&pki, &alice, &clients[0], &carol, space).await;
        let room = Self {
            pki,
            broker,
            his,
            alice,
            bob,
            carol,
            clients,
            space,
        };
        room.level().await;
        room.bob
            .endpoint
            .acknowledge_membership(space, None)
            .await
            .ok();
        common::confirm_growth(&room.bob, space).await;
        room
    }

    fn members(&self) -> [&Member; 3] {
        [&self.alice, &self.bob, &self.carol]
    }

    /// Everybody has read as far as the one that has read most.
    async fn level(&self) {
        let mut latest = rtk_types::Seq(0);
        for member in self.members() {
            let info = member.endpoint.space_info(self.space).await.unwrap();
            latest = latest.max(info.cursor);
        }
        for member in self.members() {
            eventually(&member.endpoint, || async {
                let info = member.endpoint.space_info(self.space).await.unwrap();
                info.cursor >= latest
            })
            .await;
        }
    }

    /// Bob sends the control `name`, and everybody reads it. What it came to for him.
    async fn says<T: serde::Serialize>(&self, name: &str, body: &T) -> Result<(), Outcome> {
        let info = self.bob.endpoint.space_info(self.space).await.unwrap();
        let control = Payload::Control(ControlPayload::Domain {
            name: name.into(),
            body: rtk_codec::to_vec(body).unwrap(),
        });
        let compose = Compose::new(self.space, info.main_thread, control);
        let sent = self.bob.endpoint.send(compose).await.unwrap();
        let came_to = self.clients[1].wait_accepted(sent, WAIT).await;
        self.level().await;
        came_to.map(drop).map_err(|error| error.outcome())
    }

    /// The number of Bob's decision about derivatives each member holds, and what it says.
    async fn decided(&self) -> [Option<(u64, DerivativeValue)>; 3] {
        let bob = self.bob.principal;
        let mut held = [None; 3];
        for (held, member) in held.iter_mut().zip(self.members()) {
            let decisions = member
                .endpoint
                .consent_projections(self.space, [bob].into())
                .await
                .unwrap();
            let later = member.endpoint.now().saturating_add(SIX);
            *held = decisions
                .fresh(bob, self.space, later, DurationMs::from_days(1))
                .map(|decision| (decision.cg, decision.value));
        }
        held
    }

    fn signs<T: rtk_proto::Statement>(&self, statement: T) -> Signed<T> {
        let key = rtk_crypto::KeyStore::signing_key(&*self.bob.keystore, rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap();
        Signed::sign(statement, &key).unwrap()
    }

    async fn close(self) {
        for client in self.clients {
            client.close().await;
        }
    }
}

/// Bob, whose clock is a little ahead, takes back what he allowed: it counts for everybody.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withdrawal_counts_for_everybody_though_its_authors_clock_is_ahead() {
    for (seed, ahead) in [(8_401, DurationMs::from_secs(2)), (8_411, FOUR)] {
        let room = Room::open(seed).await;
        let publish = async |value| {
            let bob = &room.bob.endpoint;
            let sent = bob.publish_derivative_consent(room.space, value).await;
            room.clients[1]
                .wait_accepted(sent.unwrap(), WAIT)
                .await
                .unwrap();
            room.level().await;
        };
        publish(DerivativeValue::Allow).await;
        assert_eq!(room.decided().await, [Some((1, DerivativeValue::Allow)); 3]);
        room.his.set(ahead.as_millis() as i64);
        publish(DerivativeValue::Deny).await;
        assert_eq!(room.decided().await, [Some((2, DerivativeValue::Deny)); 3]);
        room.close().await;
    }
}

/// The number decides which of two decisions is the newer one, never the date: a withdrawal dated
/// before the wider decision it takes back counts, and that decision does not come back by its
/// later date. More than five minutes ahead, nobody takes one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_number_and_not_the_date_says_which_decision_is_newer() {
    let room = Room::open(8_421).await;
    let decision = |cg, value, ahead| rtk_policy::ConsentProjection {
        principal: room.bob.principal,
        space: room.space,
        cg,
        value,
        bridge_attachments: Default::default(),
        published_at: room.pki.now().saturating_add(ahead),
    };
    let name = "rtk-sdk.derivative-consent";
    let far = decision(1, DerivativeValue::Deny, SIX);
    assert_eq!(room.says(name, &far).await, Err(Outcome::PolicyDenied));
    assert_eq!(room.decided().await, [None; 3]);

    let wide = decision(1, DerivativeValue::Allow, FOUR);
    assert_eq!(room.says(name, &wide).await, Ok(()));
    assert_eq!(room.decided().await, [Some((1, DerivativeValue::Allow)); 3]);
    let withdrawn = decision(2, DerivativeValue::Deny, DurationMs::ZERO);
    assert!(withdrawn.published_at < wide.published_at);
    assert_eq!(room.says(name, &withdrawn).await, Ok(()));
    assert!(room.says(name, &wide).await.is_err());
    assert_eq!(room.decided().await, [Some((2, DerivativeValue::Deny)); 3]);
    room.close().await;
}

/// What Bob discloses, and the links he makes, are in everybody's books though his clock is ahead.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disclosures_and_links_are_booked_by_everybody_though_their_authors_clock_is_ahead() {
    let room = Room::open(8_431).await;
    let info = room.bob.endpoint.space_info(room.space).await.unwrap();
    for (n, ahead, booked) in [
        (1, DurationMs::from_secs(2), true),
        (2, FOUR, true),
        (3, SIX, false),
    ] {
        let expected = if booked {
            Ok(())
        } else {
            Err(Outcome::PolicyDenied)
        };
        let at = room.pki.now().saturating_add(ahead);
        let ledger = rtk_proto::LedgerId::from_bytes([n; 16]);
        let intent = room.signs(rtk_proto::DisclosureIntent {
            ledger_id: ledger,
            attempt_id: rtk_types::AttemptId::from_bytes([n; 16]),
            space: room.space,
            object: rtk_proto::DisclosedObject::Space,
            path: rtk_proto::DisclosurePath::Projection,
            recipient_class: rtk_proto::RecipientClass::NamedSink,
            host_operated: false,
            actor: room.bob.device,
            time: at,
            expiry: None,
        });
        assert_eq!(room.says("rtk-sdk.disclosure", &intent).await, expected);
        let link = rtk_types::LinkId::from_bytes([n; 16]);
        let declaration = rtk_links::machine::Declaration {
            link,
            space: room.space,
            creator: room.bob.principal,
            device: room.bob.device,
            creator_revocation_ids: Vec::new(),
            ledger,
            level: rtk_types::LinkLevel::L1,
            verb: rtk_policy::LinkVerb::View,
            mode: rtk_policy::RetrievalMode::Repeatable,
            scope: rtk_proto::ApprovalScope::Resolved(Vec::new()),
            skipped: Vec::new(),
            created_at: at,
            expiry: at.saturating_add(DurationMs::from_hours(1)),
            uses: None,
            gateway: None,
            shortener: None,
            approve_on_redeem: false,
            join_target: None,
            guest_threads: Default::default(),
            enrollment_org: None,
            receiver: None,
            source_label: info.label,
            serving_only: false,
            admission_key: None,
        };
        assert_eq!(room.says("link-created", &declaration).await, expected);
        for member in room.members() {
            let books = member.endpoint.disclosures(room.space, None, 10).await;
            let has = books
                .unwrap()
                .iter()
                .any(|entry| entry.intent.statement.ledger_id == ledger);
            assert_eq!(has, booked, "disclosure {n}");
            let paths: i64 = rusqlite::Connection::open(&member.db)
                .unwrap()
                .query_row(
                    "SELECT count(*) FROM sdk_records WHERE kind='standing-plaintext-path'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(paths, i64::from(if booked { n } else { n - 1 }), "link {n}");
        }
    }
    room.close().await;
}

/// A declaration of its destinations that a member dated ahead, and that the others took, keeps
/// nobody from joining after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_takes_the_declarations_the_members_took() {
    let room = Room::open(8_441).await;
    room.his.set(FOUR.as_millis() as i64);
    let info = room.bob.endpoint.space_info(room.space).await.unwrap();
    let declaration = rtk_labels::inventory::EgressDeclaration {
        space: room.space,
        member: room.bob.principal,
        device: room.bob.device,
        policy_generation: info.policy_generation,
        issued_at: room.bob.endpoint.now(),
        refresh_interval: DurationMs::from_days(1),
        destinations: Vec::new(),
        persists_plaintext_to_disk: true,
        user_backup: false,
        backup_includes_custodian_keys: false,
        unmediated_paths: Vec::new(),
        unknown_paths: Vec::new(),
    };
    let bob = &room.bob.endpoint;
    let sent = bob.publish_egress_declaration(declaration, None).await;
    room.clients[1]
        .wait_accepted(sent.unwrap(), WAIT)
        .await
        .unwrap();
    room.level().await;
    let dave = Member::enroll(&room.pki, 8_444, PrincipalKind::Human).await;
    for member in room.members() {
        introduce(member, &dave).await;
    }
    let client = BrokerClient::start(dave.endpoint.clone(), room.broker.connector());
    client.connected(WAIT).await.unwrap();
    join(&room.pki, &room.alice, &room.clients[0], &dave, room.space).await;
    client.close().await;
    room.close().await;
}

/// A role that needs a declared device counts though the declaration shown with it, and the role
/// itself, are dated a little ahead.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_role_counts_though_the_posture_shown_with_it_is_dated_ahead() {
    let room = Room::open(8_451).await;
    // Bob, who gives the role, administers a space of his own.
    let (bob, carol) = (&room.bob.endpoint, &room.carol.endpoint);
    let space = bob
        .create_space(room.pki.template(SpaceTemplate::Team), SpaceKind::Group)
        .await
        .unwrap();
    join(&room.pki, &room.bob, &room.clients[1], &room.carol, space).await;
    for (version, ahead) in [(1, DurationMs::from_secs(2)), (2, FOUR)] {
        room.his.set(ahead.as_millis() as i64);
        let class = rtk_types::EnforcementClass::X0;
        let posture = room.pki.posture(carol, version + 1, class).await;
        let mut posture = posture.statement;
        posture.at = bob.now();
        let posture = Signed::sign(posture, &room.pki.root).unwrap();
        bob.record_posture(posture).await.unwrap();
        let role = format!("editor-{version}");
        let write = rtk_sdk::RoleWrite {
            role: role.clone(),
            expected: Generation(0),
            rights: [Right::new("role:edit").unwrap()].into(),
            constraints: Default::default(),
            holders: [room.carol.principal].into(),
            parents: Vec::new(),
            expires: None,
            reason: "she edits roles".into(),
            stop: Default::default(),
        };
        let create = rtk_sdk::RoleMutation::Create;
        let sent = bob.write_role(space, write, create).await.unwrap();
        room.clients[1].wait_accepted(sent, WAIT).await.unwrap();
        eventually(carol, || async {
            carol.role_record(space, role.clone()).await.is_ok()
        })
        .await;
    }
    room.close().await;
}
