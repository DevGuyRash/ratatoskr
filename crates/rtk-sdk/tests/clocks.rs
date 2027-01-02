//! What a member dates by a clock that is a little ahead of the broker's counts for every member
//! alike. An item's place in the log is fixed, so nobody can take it later instead: it is judged at
//! the time the broker gave it, and its signer's clock may be ahead of that by the five minutes that
//! roles and grants have (PRD §9.1, §12.9, §7.10, §12.3, §14.1).
mod common;

use std::sync::Arc;

use common::{Member, OffClock, Pki, SqliteBroker, WAIT, eventually, introduce, join};
use rtk_policy::{Right, SpaceTemplate};
use rtk_proto::{ControlPayload, DerivativeValue, Payload, PrincipalKind, Signed};
use rtk_sdk::{BrokerClient, Compose, RequestSpec, SpaceKind};
use rtk_types::{
    BurnTrigger, DurationMs, Generation, HasOutcome, MessageRef, Outcome, RequestId, SpaceId,
    WakeLevel,
};

const FOUR: DurationMs = DurationMs::from_mins(4);
const SIX: DurationMs = DurationMs::from_mins(6);

/// Alice's space with Bob in it, whose clock the test moves, and Carol.
struct Room {
    pki: Pki,
    broker: SqliteBroker,
    /// What everybody else's machine and the broker's take the time to be.
    theirs: OffClock,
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
        Self::with_bob(seed, PrincipalKind::Human).await
    }
    async fn with_bob(seed: u64, kind: PrincipalKind) -> Self {
        let theirs = OffClock::default();
        let mut pki = Pki::new(Arc::new(theirs.clone()));
        let broker = pki.sqlite_broker();
        let alice = Member::enroll(&pki, seed, PrincipalKind::Human).await;
        let carol = Member::enroll(&pki, seed + 1, PrincipalKind::Human).await;
        let his = OffClock::default();
        let right = std::mem::replace(&mut pki.clock, Arc::new(his.clone()));
        let bob = Member::enroll(&pki, seed + 2, kind).await;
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
            theirs,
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

    /// Bob writes something, Alice reads it, and quotes it.
    async fn quoted(&self) -> Result<(), Outcome> {
        let thread = self.bob.endpoint.space_info(self.space).await.unwrap();
        let text = |text: &str| {
            let (text, supersedes) = (text.to_owned(), None);
            let words = Payload::Text(rtk_proto::TextPayload { text, supersedes });
            Compose::new(self.space, thread.main_thread, words)
        };
        let sent = self.bob.endpoint.send(text("the plan is ready")).await;
        let sent = sent.unwrap();
        self.clients[1].wait_accepted(sent, WAIT).await.unwrap();
        self.level().await;
        let excerpt = rtk_proto::Excerpt::Text("plan".into());
        let mut reply = text("which one?");
        reply.reply_to = Some(self.bob.endpoint.sent_ref(sent).await.unwrap());
        reply.quote = Some(rtk_proto::Quote {
            excerpt_digest: rtk_sdk::excerpt_digest(&excerpt).unwrap(),
            excerpt,
        });
        let quoted = self.alice.endpoint.send(reply).await;
        quoted.map(drop).map_err(|error| error.outcome())
    }

    /// The number of Bob's decision about derivatives each member goes by now, and what it says.
    async fn decided(&self) -> [Option<(u64, DerivativeValue)>; 3] {
        let bob = self.bob.principal;
        let mut held = [None; 3];
        for (held, member) in held.iter_mut().zip(self.members()) {
            let decisions = member
                .endpoint
                .consent_projections(self.space, [bob].into())
                .await
                .unwrap();
            let (now, hour) = (member.endpoint.now(), DurationMs::from_hours(1));
            *held = decisions
                .fresh(bob, self.space, now, hour)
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

    /// Alice asks Bob for work, under a capability token that lasts a minute, and Bob has read it.
    async fn asks(&self) -> (MessageRef, RequestId) {
        self.asks_under((&self.alice, &self.clients[0]), DurationMs::from_mins(1))
            .await
    }

    /// `sender` asks Bob for work under a capability token that ends after `lasts`.
    async fn asks_under(
        &self,
        (sender, client): (&Member, &BrokerClient),
        lasts: DurationMs,
    ) -> (MessageRef, RequestId) {
        let sender = &sender.endpoint;
        let capability = sender
            .request_capability(self.space, "send".into(), lasts)
            .await
            .unwrap();
        let spec = RequestSpec {
            space: self.space,
            thread: sender.space_info(self.space).await.unwrap().main_thread,
            op: "send".into(),
            args: Vec::new(),
            capability,
            deadline: self.pki.now().saturating_add(DurationMs::from_hours(1)),
            parent: None,
            audience: rtk_proto::Audience::ThreadSubscribers,
            wake: WakeLevel::Normal,
            wake_targets: [self.bob.principal].into(),
        };
        let (sent, request) = sender.request(spec).await.unwrap();
        client.wait_accepted(sent, WAIT).await.unwrap();
        self.level().await;
        (sender.sent_ref(sent).await.unwrap(), request)
    }

    async fn close(self) {
        for client in self.clients {
            client.close().await;
        }
    }
}

/// Bob, whose clock is a little ahead, allows something and takes it back: each counts for everybody
/// at once.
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
        room.his.set(ahead.as_millis() as i64);
        publish(DerivativeValue::Allow).await;
        assert_eq!(room.decided().await, [Some((1, DerivativeValue::Allow)); 3]);
        assert_eq!(room.quoted().await, Ok(()));
        publish(DerivativeValue::Deny).await;
        assert_eq!(room.decided().await, [Some((2, DerivativeValue::Deny)); 3]);
        assert_eq!(room.quoted().await, Err(Outcome::QuoteDeniedByAuthor));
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
        bridge_threads: Default::default(),
    };
    let name = "rtk-sdk.derivative-consent";
    let far = decision(1, DerivativeValue::Deny, SIX);
    assert_eq!(room.says(name, &far).await, Err(Outcome::PolicyDenied));
    assert_eq!(room.decided().await, [None; 3]);

    // The refused one used up its number.
    let wide = decision(2, DerivativeValue::Allow, FOUR);
    assert_eq!(room.says(name, &wide).await, Ok(()));
    assert_eq!(room.decided().await, [Some((2, DerivativeValue::Allow)); 3]);
    let withdrawn = decision(3, DerivativeValue::Deny, DurationMs::ZERO);
    assert!(withdrawn.published_at < wide.published_at);
    assert_eq!(room.says(name, &withdrawn).await, Ok(()));
    assert!(room.says(name, &wide).await.is_err());
    assert_eq!(room.decided().await, [Some((3, DerivativeValue::Deny)); 3]);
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
            webhook: None,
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
    // Even this empty list adds Bob's diagnostic log (§7.5). Alice must
    // review it before her locator key can go to Dave (§4.3).
    let alice = &room.alice.endpoint;
    let proposal = alice
        .propose_egress_acknowledgment(room.space)
        .await
        .unwrap();
    let shown = alice.proposal(proposal).await.unwrap();
    assert!(shown.text.contains(rtk_env::log::NOTICE), "{}", shown.text);
    let decision = common::confirmed(&room.alice, proposal).await;
    let ack = alice
        .approve_with_ceremony(proposal, decision)
        .await
        .unwrap();
    room.clients[0].wait_accepted(ack, WAIT).await.unwrap();
    let dave = Member::enroll(&room.pki, 8_444, PrincipalKind::Human).await;
    for member in room.members() {
        introduce(member, &dave).await;
    }
    let client = BrokerClient::start(dave.endpoint.clone(), room.broker.connector());
    client.connected(WAIT).await.unwrap();
    join(&room.pki, &room.alice, &room.clients[0], &dave, room.space).await;
    for reader in [&room.alice, &dave] {
        let held = reader.endpoint.space_inventories(room.space).await.unwrap();
        assert!(held.declarations.iter().any(|(_, d)| {
            d.statement.device == room.bob.device && d.statement.persists_plaintext_to_disk
        }));
    }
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

/// Bob, whose clock is up to a minute behind, begins what he is asked at the first try, and so does
/// an agent of his (PRD §3.9, §6.4, §12.1). A right ends for him when it ends for everybody.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn work_begins_at_the_first_try_though_the_clock_is_behind() {
    let room = Room::open(9_861).await;
    let bob = &room.bob.endpoint;
    for behind in [400, 50_000] {
        room.his.set(-behind);
        let (message, request) = room.asks().await;
        // An extension takes it over by the same rule.
        bob.verified_request(room.space, request).await.unwrap();
        bob.begin_handling(room.space, request).await.unwrap();
        let used = bob.authorize_tool(message, "send".into(), Vec::new()).await;
        used.unwrap();
        // The same work a second time is refused by any clock: it has begun.
        let again = bob.begin_handling(room.space, request).await.unwrap_err();
        assert_eq!(again.outcome(), Outcome::CasConflict);
        assert!(again.explanation().unwrap().contains("rtk handling get"));

        let (message, _) = room.asks().await;
        let given = bob.next_dispatch().await.unwrap().expect("work to do");
        assert_eq!(given.message, message);
    }
    // Three minutes later his clock is two minutes behind. That is wrong, and he goes by it.
    room.theirs.set(180_000);
    room.his.set(60_000);
    let (message, request) = room.asks().await;
    let early = bob.authorize_tool(message, "send".into(), Vec::new()).await;
    assert_eq!(early.unwrap_err().outcome(), Outcome::PolicyDenied);
    let early = bob.begin_handling(room.space, request).await.unwrap_err();
    assert_eq!(early.outcome(), Outcome::PolicyDenied);
    // By a clock that is right again he can begin it, until the token ends.
    room.his.set(180_000 + 61_000);
    let late = bob.begin_handling(room.space, request).await.unwrap_err();
    assert_eq!(late.outcome(), Outcome::PolicyDenied);
    room.his.set(180_000);
    bob.begin_handling(room.space, request).await.unwrap();
    // An agent two minutes behind is not given work it would be refused, and loses none by it.
    room.his.set(60_000);
    let alice = (&room.alice, &room.clients[0]);
    let (message, _) = room.asks_under(alice, DurationMs::from_mins(5)).await;
    assert!(bob.next_dispatch().await.unwrap().is_none());
    room.his.set(180_000);
    let given = bob.next_dispatch().await.unwrap().expect("the work waited");
    assert_eq!(given.message, message);
    room.close().await;
}

/// Bob's clock is behind, and by it the token he asks under is still good. When the server took his
/// request it had ended. That counts for him too, as it does for everybody (PRD §3.9, §12.1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_right_that_had_ended_when_the_server_took_the_request_starts_no_work() {
    let room = Room::open(9_871).await;
    room.his.set(-50_000);
    let bob = (&room.bob, &room.clients[1]);
    let (message, request) = room.asks_under(bob, DurationMs::from_secs(40)).await;
    let bob = &room.bob.endpoint;
    let begun = bob.begin_handling(room.space, request).await;
    assert_eq!(begun.unwrap_err().outcome(), Outcome::PolicyDenied);
    let used = bob.authorize_tool(message, "send".into(), Vec::new()).await;
    assert_eq!(used.unwrap_err().outcome(), Outcome::PolicyDenied);
    for member in [&room.alice, &room.carol] {
        let request = member
            .endpoint
            .request_snapshot(room.space, request)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(request.message, Some(message));
        assert!(member.endpoint.body(message).await.is_err());
    }
    // Under one that lasts long enough he begins his own work at the first try.
    let bob = (&room.bob, &room.clients[1]);
    let (_, request) = room.asks_under(bob, DurationMs::from_mins(5)).await;
    let begun = room.bob.endpoint.begin_handling(room.space, request).await;
    begun.unwrap();
    room.close().await;
}

/// A quoted reply and a summary go out and end with their source even when Bob's
/// clock is behind (§3.9, §6.7, §8.8). He can also prepare a cross-post. The approved
/// export and its destination deadline are exercised in derivations.rs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_made_of_a_message_goes_out_though_the_clock_is_behind() {
    let room = Room::with_bob(9_891, PrincipalKind::Agent).await;
    common::declare_summarizer(&room.alice, &room.clients[0], room.space, &room.bob).await;
    let (bob, client) = (&room.bob.endpoint, &room.clients[1]);
    let thread = bob.space_info(room.space).await.unwrap().main_thread;
    let lasts = DurationMs::from_mins(10);
    let words = |space, thread, text: &str| {
        let (text, supersedes) = (text.to_owned(), None);
        let mut compose = Compose::new(
            space,
            thread,
            Payload::Text(rtk_proto::TextPayload { text, supersedes }),
        );
        compose.derivative_policy.cross_post = DerivativeValue::Allow;
        compose.derivative_policy.project = DerivativeValue::Allow;
        compose.burn = Some(rtk_proto::HeaderBurnClass {
            triggers: rtk_types::BurnClass::new(vec![BurnTrigger::AfterDuration { after: lasts }]),
            hide_until_floor: false,
        });
        compose
    };
    let mut own = Vec::new();
    for _ in 0..2 {
        let template = room.pki.template(SpaceTemplate::Team);
        let space = bob.create_space(template, SpaceKind::Group).await.unwrap();
        own.push((space, bob.space_info(space).await.unwrap().main_thread));
    }
    let [(from, there), (to, here)] = own[..] else {
        unreachable!()
    };

    let grant = rtk_sdk::ExportGrant {
        right: Right::new("declassify").unwrap(),
        source_thread: None,
        destination: to,
        audience: [room.bob.principal].into(),
        issued_at: room.pki.now(),
        expiry: room.pki.now().saturating_add(DurationMs::from_mins(10)),
    };
    let rules = rtk_sdk::AuthorityRules {
        export_grants: vec![grant],
        ..Default::default()
    };
    let granted = bob.publish_authority(from, room.bob.principal, rules);
    let granted = granted.await.unwrap();
    client.wait_accepted(granted, WAIT).await.unwrap();
    // Alice lets others summarize what she writes, and Bob lets it be copied. That was three minutes ago.
    let alice = &room.alice.endpoint;
    let allowed = alice.publish_derivative_consent(room.space, DerivativeValue::Allow);
    let allowed = allowed.await.unwrap();
    room.clients[0].wait_accepted(allowed, WAIT).await.unwrap();
    let allowed = bob.publish_derivative_consent(from, DerivativeValue::Allow);
    let allowed = allowed.await.unwrap();
    client.wait_accepted(allowed, WAIT).await.unwrap();
    room.level().await;
    room.theirs.set(180_000);
    for behind in [5_000, 50_000, 120_000] {
        room.his.set(180_000 - behind);
        let sent = alice.send(words(room.space, thread, "the plan is ready"));
        let sent = sent.await.unwrap();
        room.clients[0].wait_accepted(sent, WAIT).await.unwrap();
        room.level().await;
        let message = alice.sent_ref(sent).await.unwrap();
        let excerpt = rtk_proto::Excerpt::Text("plan".into());
        let mut reply = words(room.space, thread, "which one?");
        reply.reply_to = Some(message);
        reply.quote = Some(rtk_proto::Quote {
            excerpt_digest: rtk_sdk::excerpt_digest(&excerpt).unwrap(),
            excerpt,
        });
        let mut made = vec![bob.send(reply).await.unwrap()];
        let summary = bob.summarize(room.space, thread, vec![message], "a plan".into());
        made.push(summary.await.unwrap());
        for made in made {
            client.wait_accepted(made, WAIT).await.unwrap();
            let made = bob.sent_ref(made).await.unwrap();
            room.level().await;
            // It ends with the message, by the server's time, to the millisecond.
            let ends = room.broker.ends(message).await.unwrap();
            assert_eq!(
                room.broker.ends(made).await.unwrap(),
                ends,
                "{behind} ms behind"
            );
        }

        let sent = bob.send(words(from, there, "for the others"));
        let sent = sent.await.unwrap();
        client.wait_accepted(sent, WAIT).await.unwrap();
        let sources = vec![bob.sent_ref(sent).await.unwrap()];
        let copy = bob.export_system(rtk_sdk::ExportSelection {
            separate_export: false,
            sources,
            destination: to,
            thread: here,
            selection_rule: "this one".into(),
            audience: [room.bob.principal].into(),
            projection: false,
        });
        copy.await.map(drop).unwrap();
    }
    room.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_projection_allows_in_space_quotes_but_keeps_a_deny() {
    let room = Room::open(9_891).await;
    assert_eq!(room.quoted().await, Ok(()));
    for (cg, value) in [
        (1, DerivativeValue::WithinSpace),
        (2, DerivativeValue::Deny),
    ] {
        let stale = rtk_policy::ConsentProjection {
            principal: room.bob.principal,
            space: room.space,
            cg,
            value,
            bridge_attachments: Default::default(),
            bridge_threads: Default::default(),
            published_at: rtk_types::Timestamp::UNIX_EPOCH,
        };
        room.says("rtk-sdk.derivative-consent", &stale)
            .await
            .unwrap();
        assert_eq!(room.decided().await, [None; 3]);
        let expected = if cg == 1 {
            Ok(())
        } else {
            Err(Outcome::QuoteDeniedByAuthor)
        };
        assert_eq!(room.quoted().await, expected);
    }
    room.close().await;
}
