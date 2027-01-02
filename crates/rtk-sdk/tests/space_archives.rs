//! What a member may say of an archive it did not make (PRD §7.3, §7.9): it holds everything only
//! when each message the space sequenced without it is held or accounted for, and every custodian
//! has answered. Over a real broker, one upkeep pass at a time.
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
#[path = "common/mod.rs"]
mod sdk;

use deployment::Deployment;
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_mls::{GroupPolicy, HistoryPolicy};
use rtk_policy::SpaceTemplate;
use rtk_proto::{DerivativePolicy, DerivativeValue, Payload, PrincipalKind, TextPayload};
use rtk_sdk::space_management::CreationOptions;
use rtk_sdk::{BrokerClient, Compose, SpaceArchive, SpaceKind, SpaceState};
use rtk_types::{DurationMs, HasOutcome as _, RetentionClass, Seq, SpaceId, Timestamp};
use sdk::{Member, WAIT, close_broker_client, eventually, introduce};
use std::sync::Arc;

const WEEK: DurationMs = DurationMs::from_days(7);

struct World<P = rtk_store::SqlitePrimaryStore, J = rtk_store::SqliteJournalStore> {
    deployment: Deployment<P, J>,
    clock: Arc<ManualClock>,
    /// Every enrolled member's endpoint.
    endpoints: std::sync::Mutex<Vec<rtk_sdk::Endpoint>>,
}
type Seat<'a> = (&'a Member, &'a BrokerClient);

impl World {
    /// The clock starts `back` ago: MLS judges KeyPackages by the machine's.
    async fn start(back: DurationMs) -> Self {
        let start = SystemClock.now().as_millis() - back.as_millis();
        let clock = Arc::new(ManualClock::new(Timestamp::from_millis(start)));
        Self {
            deployment: Deployment::start_on(clock.clone()).await,
            clock,
            endpoints: Default::default(),
        }
    }
}

impl<P, J> World<P, J>
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Clone + 'static,
    J: rtk_store::JournalStore + Clone + 'static,
{
    async fn members<const N: usize>(&self, seed: u64) -> [Member; N] {
        let mut members = Vec::new();
        for n in 0..N as u64 {
            let custody = rtk_types::KeyCustody::PrincipalHeld;
            let member = self
                .deployment
                .member(seed + n, PrincipalKind::Agent, custody)
                .await;
            for other in &members {
                introduce(other, &member).await;
            }
            self.endpoints.lock().unwrap().push(member.endpoint.clone());
            members.push(member);
        }
        members.try_into().ok().unwrap()
    }
    /// Alice's space, archived for a week by `custodians`.
    async fn space(&self, alice: Seat<'_>, custodians: &[&Member]) -> SpaceId {
        self.with_history(
            alice,
            HistoryPolicy::Archive {
                custodians: custodians.iter().map(|c| c.principal).collect(),
                retention: WEEK,
            },
        )
        .await
    }

    async fn with_history(&self, alice: Seat<'_>, history: HistoryPolicy) -> SpaceId {
        let template = self.deployment.pki.template(SpaceTemplate::Team);
        let options = CreationOptions {
            name: "archived".into(),
            policy: None,
            confidentiality: rtk_types::Confidentiality::Sealed,
            discoverability: rtk_types::Discoverability::Private,
            verified_within: None,
            default_burn: None,
            retention: None,
            group: GroupPolicy {
                history,
                ..Default::default()
            },
            witness_k: None,
            kt_max_staleness: None,
        };
        let space = alice
            .0
            .endpoint
            .create_named_space(template, SpaceKind::Group, options)
            .await
            .unwrap();
        self.deployment.publish(alice.0, alice.1, space).await;
        space
    }
    async fn join(&self, alice: Seat<'_>, member: Seat<'_>, space: SpaceId) {
        member.1.flush();
        // Time has passed: whoever judges the join needs a current view of the newcomer's device,
        // and whoever admits it one of the authority feeds.
        let mut facts = member.0.facts.clone();
        let newest = facts.chain.last().unwrap().certificate.statement.clone();
        facts.kt.push(self.deployment.pki.kt(newest));
        let endpoints = self.endpoints.lock().unwrap().clone();
        for endpoint in endpoints {
            endpoint.record_principal(facts.clone()).await.unwrap();
        }
        for (seat, client) in [alice, member] {
            refresh((seat, client)).await;
        }
        self.deployment
            .join(alice.0, alice.1, member.0, space)
            .await;
    }
    /// Take upkeep passes of `seats` alone, a quarter of an hour apart, until `member` no longer
    /// waits for `custodian`.
    async fn answered(
        &self,
        member: &Member,
        custodian: &Member,
        seats: &[Seat<'_>],
        space: SpaceId,
    ) -> SpaceArchive {
        for _ in 0..12 {
            for _ in 0..10 {
                for (seat, client) in seats {
                    let _ = seat.endpoint.maintain_archives().await;
                    client.flush();
                }
                let archive = member.endpoint.space_archive(space).await.unwrap();
                if !archive.unanswered.contains(&custodian.principal) {
                    return archive;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            self.clock.advance(DurationMs::from_mins(15));
            for seat in seats {
                refresh(*seat).await;
            }
        }
        panic!("the custodian was never asked, or never answered")
    }
}

/// Read the authority feeds, once the session of a client that lapsed is a new one.
async fn refresh((member, client): Seat<'_>) {
    eventually(&member.endpoint, || async {
        client.refresh_authority().await.is_ok()
    })
    .await;
}

/// Send `text` from one member; where it was sequenced.
async fn say(from: Seat<'_>, space: SpaceId, text: &str, shape: impl FnOnce(&mut Compose)) -> Seq {
    let (member, client) = from;
    // An agent sends to a grown space once its policy took note of the growth.
    member
        .endpoint
        .acknowledge_membership(space, None)
        .await
        .unwrap();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let supersedes = None;
    let text = text.into();
    let payload = Payload::Text(TextPayload { text, supersedes });
    let mut compose = Compose::new(space, thread, payload);
    shape(&mut compose);
    let id = member.endpoint.send(compose).await.unwrap();
    client.wait_accepted(id, WAIT).await.unwrap()
}
async fn texts(member: &Member, space: SpaceId) -> Vec<String> {
    let held = member.endpoint.archived_messages(space, Seq(0), 64).await;
    held.unwrap()
        .into_iter()
        .map(|message| match message.body.payload {
            Payload::Text(text) => text.text,
            other => panic!("a text: {other:?}"),
        })
        .collect()
}
/// Archive what `custodian` received so far.
async fn archived(custodian: &Member, space: SpaceId, count: usize) {
    eventually(&custodian.endpoint, || async {
        custodian.endpoint.maintain_archives().await.unwrap();
        texts(custodian, space).await.len() == count
    })
    .await;
}
async fn remove(alice: Seat<'_>, member: &Member, space: SpaceId) {
    let endpoint = &alice.0.endpoint;
    let out = endpoint.queue_native_removal(space, member.device).await;
    endpoint
        .commit_native_change(alice.1, out.unwrap())
        .await
        .unwrap();
    eventually(&member.endpoint, || async {
        member.endpoint.space_info(space).await.unwrap().state == SpaceState::Removed
    })
    .await;
}
fn entries(member: &Member) -> rusqlite::Connection {
    rusqlite::Connection::open(&member.db).unwrap()
}

/// A custodian that joined late answers with what little it has, and one whose archive lost a
/// message says that there is none. Neither answer passes for the whole archive.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_archive_is_complete_only_when_everything_sent_is_accounted_for_by_every_custodian() {
    let world = World::start(DurationMs::from_hours(12)).await;
    let [alice, bob, dora, carol, erin] = world.members(7301).await;
    let a = world.deployment.client(&alice).await;
    let b = world.deployment.client(&bob).await;
    let d = world.deployment.client(&dora).await;
    let c = world.deployment.client(&carol).await;
    let e = world.deployment.client(&erin).await;
    let space = world.space((&alice, &a), &[&bob, &dora]).await;
    world.join((&alice, &a), (&bob, &b), space).await;
    say((&alice, &a), space, "first", |_| {}).await;
    say((&alice, &a), space, "second", |_| {}).await;
    archived(&bob, space, 2).await;
    world.join((&alice, &a), (&dora, &d), space).await;
    world.join((&alice, &a), (&carol, &c), space).await;

    // Dora answers before she has fetched anything herself; Bob is away.
    let seats: [Seat<'_>; 2] = [(&carol, &c), (&dora, &d)];
    let archive = world.answered(&carol, &dora, &seats, space).await;
    assert!(!archive.complete && archive.owed > 0);
    assert_eq!(archive.unanswered, [bob.principal]);
    assert!(texts(&carol, space).await.is_empty());
    let seats: [Seat<'_>; 2] = [(&carol, &c), (&bob, &b)];
    let archive = world.answered(&carol, &bob, &seats, space).await;
    assert!(archive.complete, "{archive:?}");
    assert_eq!(texts(&carol, space).await, ["first", "second"]);
    let seats: [Seat<'_>; 2] = [(&dora, &d), (&bob, &b)];
    world.answered(&dora, &bob, &seats, space).await;
    assert_eq!(texts(&dora, space).await, ["first", "second"]);

    // Bob withholds one from Erin. Dora's answer shows it.
    let forget = "DELETE FROM sdk_records WHERE key = (SELECT key FROM sdk_records
        WHERE kind = 'archive-entry' ORDER BY key LIMIT 1) AND kind = 'archive-entry'";
    assert_eq!(entries(&bob).execute(forget, []).unwrap(), 1);
    world.join((&alice, &a), (&erin, &e), space).await;
    let seats: [Seat<'_>; 2] = [(&erin, &e), (&bob, &b)];
    let archive = world.answered(&erin, &bob, &seats, space).await;
    assert!(!archive.complete);
    assert_eq!(archive.unanswered, [dora.principal]);
    assert_eq!(texts(&erin, space).await, ["second"]);
    let withheld = archive.omitted;
    let seats: [Seat<'_>; 2] = [(&erin, &e), (&dora, &d)];
    let archive = world.answered(&erin, &dora, &seats, space).await;
    assert!(archive.complete);
    assert_eq!(archive.omitted, withheld - 1);
    assert_eq!(texts(&erin, space).await, ["first", "second"]);
    for client in [a, b, c, d, e] {
        close_broker_client(client).await;
    }
}

/// PRD §6.12: a reference opens for whoever can see its target, and a member that joined later sees
/// in its archive what was said before. The key that sealed the reference was replaced by then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reference_from_before_a_join_opens_what_the_archive_holds() {
    use rtk_sdk::LocatorResolution::{Resolved, Superseded};
    let world = World::start(DurationMs::from_hours(12)).await;
    let [alice, bob, carol] = world.members(7321).await;
    let a = world.deployment.client(&alice).await;
    let b = world.deployment.client(&bob).await;
    let c = world.deployment.client(&carol).await;
    let space = world.space((&alice, &a), &[&bob]).await;
    world.join((&alice, &a), (&bob, &b), space).await;
    let first = say((&alice, &a), space, "first", |_| {}).await;
    let second = say((&alice, &a), space, "second", |_| {}).await;
    archived(&bob, space, 2).await;
    let held = bob
        .endpoint
        .archived_messages(space, Seq(0), 64)
        .await
        .unwrap();
    let at = |seq| held.iter().find(|held| held.message.seq == seq).unwrap();
    let (first, second) = (at(first).message, at(second).message);
    let links = [
        alice.endpoint.create_locator(first).await.unwrap(),
        alice.endpoint.create_locator(second).await.unwrap(),
    ];
    let edit = async |text: &str| {
        let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
        let id = alice
            .endpoint
            .edit(first, thread, text.into())
            .await
            .unwrap();
        a.wait_accepted(id, WAIT).await.unwrap()
    };
    let before = edit("first, corrected").await;
    let rotated = alice.endpoint.rotate_locator_key(space).await.unwrap();
    a.wait_accepted(rotated, WAIT).await.unwrap();
    archived(&bob, space, 3).await;

    world.join((&alice, &a), (&carol, &c), space).await;
    let opened = async |link: &String| carol.endpoint.resolve_locator(link.clone()).await;
    // It holds neither message yet, and is not told that they exist.
    assert_eq!(
        opened(&links[1]).await.unwrap_err().outcome(),
        rtk_types::Outcome::NotVisible
    );
    let seats: [Seat<'_>; 2] = [(&carol, &c), (&bob, &b)];
    world.answered(&carol, &bob, &seats, space).await;
    eventually(&carol.endpoint, || async {
        matches!(opened(&links[1]).await, Ok(Resolved(found)) if found == second)
    })
    .await;
    let shown = carol.endpoint.archived_message(second).await.unwrap();
    assert!(matches!(shown.body.payload, Payload::Text(text) if text.text == "second"));
    let Superseded { original, latest } = opened(&links[0]).await.unwrap() else {
        panic!("the first message was edited");
    };
    assert_eq!((original, latest.seq), (first, before));
    // An edit after the join is an ordinary message there.
    let after = edit("first, corrected again").await;
    eventually(&carol.endpoint, || async {
        matches!(opened(&links[0]).await, Ok(Superseded { latest, .. }) if latest.seq == after)
    })
    .await;

    // A member of another space sent a key of its own under the same ID, which anybody reads in
    // a locator. The space's reference still opens.
    let planted = "INSERT INTO sdk_records(kind, key, value, secret)
        SELECT kind, zeroblob(16) || substr(key, 17), value, zeroblob(32)
        FROM sdk_records WHERE kind = 'locator-key'";
    assert!(entries(&carol).execute(planted, []).unwrap() >= 2);
    assert_eq!(opened(&links[1]).await.unwrap(), Resolved(second));
    for client in [a, b, c] {
        close_broker_client(client).await;
    }
}

/// The only custodian that holds the archive leaves before it answered Carol. Another that had not
/// heard from it either when it answered her has since, so Carol asks that one again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_custodian_that_left_handed_on_still_reaches_a_later_member() {
    let world = World::start(DurationMs::from_hours(12)).await;
    let [alice, bob, dora, carol] = world.members(7311).await;
    let a = world.deployment.client(&alice).await;
    let b = world.deployment.client(&bob).await;
    let d = world.deployment.client(&dora).await;
    let c = world.deployment.client(&carol).await;
    let space = world.space((&alice, &a), &[&bob, &dora]).await;
    world.join((&alice, &a), (&bob, &b), space).await;
    say((&alice, &a), space, "first", |_| {}).await;
    archived(&bob, space, 1).await;
    world.join((&alice, &a), (&dora, &d), space).await;
    // What Carol asks of Bob is lost on his side.
    let device: String = carol
        .device
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let lose = format!(
        "CREATE TRIGGER lose AFTER INSERT ON sdk_records
         WHEN NEW.kind = 'space-archive-asked' AND substr(NEW.key, 17) = x'{device}'
         BEGIN DELETE FROM sdk_records WHERE kind = NEW.kind AND key = NEW.key; END"
    );
    entries(&bob).execute_batch(&lose).unwrap();
    world.join((&alice, &a), (&carol, &c), space).await;
    let seats: [Seat<'_>; 2] = [(&carol, &c), (&dora, &d)];
    let archive = world.answered(&carol, &dora, &seats, space).await;
    assert_eq!(archive.unanswered, [bob.principal]);
    let seats: [Seat<'_>; 2] = [(&dora, &d), (&bob, &b)];
    world.answered(&dora, &bob, &seats, space).await;

    remove((&alice, &a), &bob, space).await;
    eventually(&carol.endpoint, || async {
        let archive = carol.endpoint.space_archive(space).await.unwrap();
        archive.unanswered == [dora.principal] && !archive.complete
    })
    .await;
    let seats: [Seat<'_>; 2] = [(&carol, &c), (&dora, &d)];
    let archive = world.answered(&carol, &dora, &seats, space).await;
    assert!(archive.complete, "{archive:?}");
    assert_eq!(texts(&carol, space).await, ["first"]);
    for client in [a, b, c, d] {
        close_broker_client(client).await;
    }
}

/// Two devices of one custodian are two archives: the second fetches from the first what came
/// before it, and says it is incomplete until it has.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_custodians_second_device_fetches_what_the_first_archived() {
    let world = World::start(DurationMs::from_hours(12)).await;
    let [alice, mut bob] = world.members(7321).await;
    let a = world.deployment.client(&alice).await;
    let b = world.deployment.client(&bob).await;
    let space = world.space((&alice, &a), &[&bob]).await;
    world.join((&alice, &a), (&bob, &b), space).await;
    say((&alice, &a), space, "first", |_| {}).await;
    archived(&bob, space, 1).await;
    a.synchronize_evidence(space).await.unwrap();
    let inventory = alice.endpoint.space_inventories(space).await.unwrap();
    assert_eq!(inventory.exported.live.get("archive"), Some(&1));

    let pki = &world.deployment.pki;
    let second = bob.link_device(pki, 7329).await;
    alice
        .endpoint
        .record_principal(bob.facts.clone())
        .await
        .unwrap();
    introduce(&alice, &second).await;
    let identity = bob.endpoint.identity().await.unwrap();
    let chain = bob.facts.chain.iter();
    world
        .deployment
        .broker
        .kt_append(
            rtk_kt::LookupIdentifier::Principal(bob.principal),
            rtk_kt::KtEntry {
                principal: bob.principal,
                devices: chain.map(|c| c.certificate.statement.clone()).collect(),
                custodian_keys: Vec::new(),
                credentials: vec![identity.credential.statement.clone()],
                controller_set: identity.credential.statement.controller_set.clone(),
                attributes: Vec::new(),
            },
            pki.now(),
        )
        .await
        .unwrap();
    let s = world.deployment.client(&second).await;
    world.join((&alice, &a), (&second, &s), space).await;
    let archive = second.endpoint.space_archive(space).await.unwrap();
    assert!(archive.custodian && !archive.complete);
    let seats: [Seat<'_>; 2] = [(&second, &s), (&bob, &b)];
    let archive = world.answered(&second, &bob, &seats, space).await;
    assert!(archive.complete);
    assert_eq!(texts(&second, space).await, ["first"]);
    // Only the imported entry should be readable. A retained receiving key
    // would also open the entire page in history after that entry burns.
    let discarded: bool = entries(&second)
        .query_row(
            "SELECT secret IS NULL FROM sdk_records WHERE kind = 'space-archive-fetch' AND key = ?1",
            [space.as_bytes().as_slice()],
            |row| row.get(0),
        )
        .unwrap();
    assert!(discarded, "the answered request still opens its page");
    for client in [a, b, s] {
        close_broker_client(client).await;
    }
}

/// A restored member is owed what was sent while its disk was behind, and gets it from the
/// archive (§4.6(c)). Whoever left keeps its copies no longer than the space did. An author's
/// deny, sealed in the message, keeps it out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_member_recovers_its_gap_and_a_member_that_left_erases_what_lapsed() {
    let world = World::start(DurationMs::from_hours(12)).await;
    let [alice, bob, mut carol] = world.members(7331).await;
    let a = world.deployment.client(&alice).await;
    let b = world.deployment.client(&bob).await;
    let c = world.deployment.client(&carol).await;
    let space = world.space((&alice, &a), &[&bob]).await;
    world.join((&alice, &a), (&bob, &b), space).await;
    world.join((&alice, &a), (&carol, &c), space).await;
    // Her retrieval of what came before her join is over when her disk is copied.
    let seats: [Seat<'_>; 2] = [(&carol, &c), (&bob, &b)];
    let archive = world.answered(&carol, &bob, &seats, space).await;
    assert!(archive.complete);
    let before = say((&alice, &a), space, "before", |_| {}).await;
    eventually(&carol.endpoint, || async {
        carol.endpoint.space_info(space).await.unwrap().cursor >= before
    })
    .await;
    let snapshot = carol.snapshot();
    say((&carol, &c), space, "from the lost disk", |_| {}).await;
    say((&alice, &a), space, "while it was away", |_| {}).await;
    say((&alice, &a), space, "not for copies", |compose| {
        compose.derivative_policy = DerivativePolicy {
            snapshot: DerivativeValue::Deny,
            ..Default::default()
        };
    })
    .await;
    say((&alice, &a), space, "last", |compose| {
        compose.retention = RetentionClass::new(DurationMs::ZERO, Some(WEEK));
    })
    .await;
    archived(&bob, space, 4).await;
    close_broker_client(c).await;
    carol.restore(&world.deployment.pki, &snapshot).await;
    let c = world.deployment.client(&carol).await;
    eventually(&carol.endpoint, || async {
        let _ = carol.endpoint.drive_rejoin(&c).await;
        let _ = alice.endpoint.drive_readmissions(&a).await;
        carol.endpoint.space_info(space).await.unwrap().state == SpaceState::Active
    })
    .await;
    let archive = carol.endpoint.space_archive(space).await.unwrap();
    assert!(!archive.complete && archive.owed >= 4);
    let seats: [Seat<'_>; 2] = [(&carol, &c), (&bob, &b)];
    let archive = world.answered(&carol, &bob, &seats, space).await;
    assert!(archive.complete, "{archive:?}");
    let gap = ["from the lost disk", "while it was away", "last"];
    assert_eq!(texts(&carol, space).await, gap);

    remove((&alice, &a), &bob, space).await;
    let kept = "SELECT count(*) FROM sdk_records WHERE kind = 'archive-entry'";
    let count = || -> i64 { entries(&bob).query_row(kept, [], |row| row.get(0)).unwrap() };
    assert_eq!(count(), 4);
    world.clock.advance(DurationMs::from_days(8));
    bob.endpoint.maintain_archives().await.unwrap();
    assert_eq!(count(), 0);
    for client in [a, b, c] {
        close_broker_client(client).await;
    }
}

/// A custodian's copy of a reply lost its excerpt when the quoted message burned, so no member
/// could check it against its author's signature. It stays out of the archive, and what was said
/// after it is archived all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reply_whose_quoted_message_burned_holds_up_no_archive() {
    let world = World::start(DurationMs::from_hours(12)).await;
    let [alice, bob] = world.members(7341).await;
    let a = world.deployment.client(&alice).await;
    let b = world.deployment.client(&bob).await;
    let space = world.space((&alice, &a), &[&bob]).await;
    world.join((&alice, &a), (&bob, &b), space).await;
    let from: Seat<'_> = (&alice, &a);
    let words = "the quick brown fox";
    let seq = say(from, space, words, |_| {}).await;
    let history = alice.endpoint.history(space).await.unwrap();
    let said = history.iter().find(|entry| entry.message.seq == seq);
    let target = said.unwrap().message;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let excerpt = Some("quick brown".into());
    let reply = alice
        .endpoint
        .reply(target, thread, "indeed".into(), excerpt)
        .await
        .unwrap();
    a.wait_accepted(reply, WAIT).await.unwrap();
    let reply = alice.endpoint.sent_ref(reply).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.body(reply).await.is_ok()
    })
    .await;
    let request = alice.endpoint.request_burn(target).await.unwrap();
    a.burn(request).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.reply_state(reply).await.unwrap() == rtk_sdk::ReplyState::TargetBurned
    })
    .await;
    say(from, space, "later", |_| {}).await;
    archived(&bob, space, 1).await;
    assert_eq!(texts(&bob, space).await, ["later"]);
    for client in [a, b] {
        close_broker_client(client).await;
    }
}

/// §7.9, §12.5: whoever fetches a message from the archive learns that a delegate wrote it, though
/// the statement that says so was sent before they joined.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_archived_message_names_the_delegate_that_wrote_it() {
    let world = World::start(DurationMs::from_hours(12)).await;
    let [alice, bob, carol] = world.members(7341).await;
    let a = world.deployment.client(&alice).await;
    let b = world.deployment.client(&bob).await;
    let c = world.deployment.client(&carol).await;
    let space = world.space((&alice, &a), &[&bob]).await;
    world.join((&alice, &a), (&bob, &b), space).await;
    say((&alice, &a), space, "mine", |_| {}).await;
    refresh((&alice, &a)).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let delegate = sdk::local_delegate(&alice.endpoint, space, thread, world.clock.now()).await;
    let id = alice
        .endpoint
        .as_local_delegate(delegate, rtk_types::RequestId::from_bytes([1; 16]))
        .await
        .unwrap()
        .send_text(space, thread, "my helper's".into())
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    archived(&bob, space, 2).await;
    world.join((&alice, &a), (&carol, &c), space).await;
    let seats: [Seat<'_>; 2] = [(&carol, &c), (&bob, &b)];
    world.answered(&carol, &bob, &seats, space).await;
    for member in [&bob, &carol] {
        let held = member
            .endpoint
            .archived_messages(space, Seq(0), 64)
            .await
            .unwrap();
        let writers: Vec<_> = held
            .iter()
            .map(|held| (held.sender, held.on_behalf_of))
            .collect();
        assert_eq!(
            writers,
            [(alice.principal, None), (alice.principal, Some(delegate))]
        );
        #[cfg(feature = "surface")]
        {
            use rtk_api::dto::CopyAttribution;
            let copies: Vec<_> = held
                .into_iter()
                .map(|message| {
                    let view = member.endpoint.archived_view(message.into()).unwrap();
                    (view.on_behalf_of, view.copy_attribution)
                })
                .collect();
            assert_eq!(
                copies,
                [
                    (None, Some(CopyAttribution::Unknown)),
                    (Some(delegate), Some(CopyAttribution::AuthorSigned)),
                ]
            );
        }
    }
    for client in [a, b, c] {
        close_broker_client(client).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn timed_access_ends_on_both_devices_without_losing_text_or_sibling() {
    use rtk_sdk::BlobTransport;
    use rtk_types::{HasOutcome, Outcome};

    let world = World::start(DurationMs::from_hours(12)).await;
    let clock = &world.clock;
    let [alice, bob] = world.members(7381).await;
    let a = world.deployment.client(&alice).await;
    let b = world.deployment.client(&bob).await;
    let space = world.space((&alice, &a), &[&bob]).await;
    world.join((&alice, &a), (&bob, &b), space).await;
    alice
        .endpoint
        .acknowledge_membership(space, None)
        .await
        .unwrap();
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let mut compose = Compose::new(
        space,
        thread,
        Payload::Text(TextPayload {
            text: "keep this note".into(),
            supersedes: None,
        }),
    );
    let deadline = clock.now().saturating_add(DurationMs::from_secs(5));
    let mut conflict = Compose::new(space, thread, compose.payload.clone());
    conflict.retention = RetentionClass::new(DurationMs::from_secs(10), Some(WEEK));
    let too_soon = alice
        .endpoint
        .prepare_attachment(
            space,
            std::io::Cursor::new(vec![1]),
            "early".into(),
            "text/plain".into(),
            1,
            a.as_ref(),
        )
        .await
        .unwrap();
    conflict
        .attachments
        .push(too_soon.expire_at(deadline).unwrap());
    assert_eq!(
        alice.endpoint.send(conflict).await.unwrap_err().outcome(),
        Outcome::BurnConflictsRetentionFloor
    );
    for (name, data) in [("first", b"brief"), ("second", b"other")] {
        let file = alice
            .endpoint
            .prepare_attachment(
                space,
                std::io::Cursor::new(data.to_vec()),
                name.into(),
                "text/plain".into(),
                5,
                a.as_ref(),
            )
            .await
            .unwrap();
        compose.attachments.push(if name == "first" {
            file.expire_after(DurationMs::from_secs(5)).unwrap()
        } else {
            file
        });
    }
    let hash = compose.attachments[0].info().ciphertext_hash;
    let id = alice.endpoint.send(compose).await.unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.inbox_entry(message).await.unwrap().is_some()
    })
    .await;
    // The custodian must pass over this entire signed body and still archive the next.
    say((&alice, &a), space, "archive this", |_| {}).await;
    archived(&bob, space, 1).await;
    assert_eq!(texts(&bob, space).await, ["archive this"]);
    clock.advance(DurationMs::from_millis(4999));
    let (range, _) = bob
        .endpoint
        .read_attachment_range(message, 0, 0, 5, b.as_ref())
        .await
        .unwrap();
    assert_eq!(range.as_slice(), b"brief");
    let copy = bob
        .endpoint
        .copy_stored_attachment(
            message,
            0,
            space,
            "other".into(),
            "text/plain".into(),
            5,
            b.as_ref(),
        )
        .await;
    assert_eq!(copy.unwrap().info().expires_at, Some(deadline));

    clock.advance(DurationMs::from_millis(1));
    assert_eq!(
        b.get(space, hash, 0).await.unwrap_err().outcome(),
        Outcome::NotFound
    );
    for (member, client) in [(&alice, a.as_ref()), (&bob, b.as_ref())] {
        let view = member.endpoint.body(message).await.unwrap();
        assert!(matches!(view.payload, Payload::Text(ref t) if t.text == "keep this note"));
        assert_eq!(view.attachments.len(), 2);
        assert_eq!(view.attachments[0].expires_at, Some(deadline));
        assert!(view.attachments[0].erased);
        assert!(!view.attachments[1].erased);
        assert_eq!(
            member
                .endpoint
                .read_attachment_range(message, 0, 0, 5, client)
                .await
                .unwrap_err()
                .outcome(),
            Outcome::TargetBurned
        );
        assert_eq!(
            member
                .endpoint
                .read_attachment(message, 0, 5, client)
                .await
                .unwrap_err()
                .outcome(),
            Outcome::TargetBurned
        );
        assert_eq!(
            member
                .endpoint
                .read_attachment(message, 1, 5, client)
                .await
                .unwrap()
                .as_slice(),
            b"other"
        );
    }
    let dispatched = bob.endpoint.dispatch(message).await.unwrap();
    assert!(
        matches!(dispatched.message_value.payload(), rtk_proto::DispatchPayload::Content(Payload::Text(t)) if t.text == "keep this note")
    );
    close_broker_client(a).await;
    close_broker_client(b).await;
}

/// Queue offline so only the sequencer can settle the race against the retention floor.
async fn queued_attachment(
    world: &World,
    alice: &Member,
    bob: &Member,
) -> (SpaceId, rtk_sdk::OutboxId) {
    let a = world.deployment.client(alice).await;
    let b = world.deployment.client(bob).await;
    let space = world.space((alice, &a), &[bob]).await;
    world.join((alice, &a), (bob, &b), space).await;
    alice
        .endpoint
        .acknowledge_membership(space, None)
        .await
        .unwrap();
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let mut compose = Compose::new(
        space,
        thread,
        Payload::Text(TextPayload {
            text: "queued note".into(),
            supersedes: None,
        }),
    );
    compose.retention = RetentionClass::new(DurationMs::from_secs(10), Some(WEEK));
    // The second file, not the first, constrains acceptance.
    for seconds in [30, 11] {
        let at = world
            .clock
            .now()
            .saturating_add(DurationMs::from_secs(seconds));
        let file = alice
            .endpoint
            .prepare_attachment(
                space,
                std::io::Cursor::new(b"file".to_vec()),
                format!("{seconds}.txt"),
                "text/plain".into(),
                4,
                a.as_ref(),
            )
            .await
            .unwrap();
        compose.attachments.push(file.expire_at(at).unwrap());
    }
    close_broker_client(b).await;
    close_broker_client(a).await;
    let id = alice.endpoint.send(compose).await.unwrap();
    (space, id)
}

async fn sequencer_head(client: &BrokerClient, space: SpaceId) -> Seq {
    let end: rtk_proto::CursorEnd = client
        .request(
            &rtk_proto::CursorRead {
                space,
                after: Seq(0),
                max: 0,
            },
            WAIT,
        )
        .await
        .unwrap();
    end.through
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_attachment_send_is_refused_before_the_broker_appends_it() {
    use rtk_types::{HasOutcome, Outcome};
    let world = World::start(DurationMs::from_hours(12)).await;
    let [alice, bob] = world.members(7391).await;
    let (space, id) = queued_attachment(&world, &alice, &bob).await;
    world.clock.advance(DurationMs::from_secs(2));
    let a = world.deployment.client(&alice).await;
    let before = sequencer_head(&a, space).await;
    assert!(before.0 > 0, "the membership commit is already sequenced");
    assert_eq!(
        a.wait_accepted(id, WAIT).await.unwrap_err().outcome(),
        Outcome::BurnConflictsRetentionFloor
    );
    assert_eq!(sequencer_head(&a, space).await, before);
    close_broker_client(a).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn timely_attachment_acceptance_survives_late_delivery() {
    let world = World::start(DurationMs::from_hours(12)).await;
    let [alice, bob] = world.members(7393).await;
    let (space, id) = queued_attachment(&world, &alice, &bob).await;
    // Exactly ten seconds remain, so the signed floor fits.
    let accepted = world.clock.advance(DurationMs::from_secs(1));
    let a = world.deployment.client(&alice).await;
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    assert_eq!(message.space, space);
    assert!(bob.endpoint.history_entry(message).await.unwrap().is_none());
    world.clock.advance(DurationMs::from_secs(11));
    let b = world.deployment.client(&bob).await;
    b.flush();
    eventually(&bob.endpoint, || async {
        bob.endpoint.history_entry(message).await.unwrap().is_some()
    })
    .await;
    for member in [&alice, &bob] {
        assert_eq!(
            member
                .endpoint
                .history_entry(message)
                .await
                .unwrap()
                .unwrap()
                .at,
            accepted
        );
        let view = member.endpoint.body(message).await.unwrap();
        assert!(matches!(view.payload, Payload::Text(t) if t.text == "queued note"));
        assert!(!view.attachments[0].erased);
        assert!(view.attachments[1].erased);
    }
    close_broker_client(a).await;
    close_broker_client(b).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reproducible_request_rejects_short_lived_attachment() {
    use rtk_types::{HasOutcome, Outcome, RequestId};
    let world = World::start(DurationMs::from_hours(12)).await;
    let [alice, bob] = world.members(7397).await;
    let a = world.deployment.client(&alice).await;
    let b = world.deployment.client(&bob).await;
    let space = world.space((&alice, &a), &[&bob]).await;
    world.join((&alice, &a), (&bob, &b), space).await;
    let endpoint = &alice.endpoint;
    endpoint.acknowledge_membership(space, None).await.unwrap();
    let thread = endpoint.space_info(space).await.unwrap().main_thread;
    let now = world.clock.now();
    let capability = endpoint
        .request_capability(space, "send".into(), DurationMs::from_mins(5))
        .await
        .unwrap();
    let make = |id| {
        let mut compose = Compose::new(
            space,
            thread,
            Payload::Request(rtk_proto::RequestPayload {
                feedback_key: None,
                op: "send".into(),
                args: rtk_codec::to_vec(&std::collections::BTreeMap::from([(
                    "text",
                    "test evidence",
                )]))
                .unwrap(),
                deadline: now.saturating_add(DurationMs::from_mins(1)),
                independently_reproducible_evidence: true,
            }),
        );
        compose.request = Some(rtk_sdk::RequestHeader {
            request_id: RequestId::from_bytes([id; 16]),
            parent: None,
            op_class: sdk::operations().resolve("send").op_class,
            effect_class: Some(rtk_types::EffectClass::E1),
            capability: Some(capability.clone()),
            effect_key: None,
        });
        compose
    };
    let file = endpoint
        .prepare_attachment(
            space,
            std::io::Cursor::new(b"pass".to_vec()),
            "output.txt".into(),
            "text/plain".into(),
            4,
            a.as_ref(),
        )
        .await
        .unwrap();
    let mut short = make(47);
    short.attachments.push(
        file.expire_at(now.saturating_add(DurationMs::from_hours(1)))
            .unwrap(),
    );
    endpoint
        .send(make(48))
        .await
        .expect("the enclosing policy permits reproducible evidence");
    let result = endpoint.send(short).await;
    close_broker_client(a).await;
    close_broker_client(b).await;
    assert_eq!(
        result.unwrap_err().outcome(),
        Outcome::BurnConflictsAcceptanceContract
    );
}

/// PRD §8.3. A hold protects bytes without extending access.
/// Use two independent deadlines so an already gone file cannot return.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hold_between_two_file_deadlines_protects_only_the_live_file() {
    hold_between_deadlines(World::start(DurationMs::from_hours(12)).await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hold_between_two_file_deadlines_on_postgresql() {
    if let Some((world, _cluster)) = postgres_world().await {
        hold_between_deadlines(world).await;
    }
}

async fn postgres_world() -> Option<(
    World<rtk_store_pg::PostgresPrimaryStore, rtk_store_pg::PostgresJournalStore>,
    rtk_testkit::PgCluster,
)> {
    let (primary, authority, evidence, cluster) = sdk::pg::broker_stores().await?;
    let start = SystemClock.now().as_millis() - DurationMs::from_hours(12).as_millis();
    let clock = Arc::new(ManualClock::new(Timestamp::from_millis(start)));
    let deployment = Deployment::with_stores(
        clock.clone(),
        deployment::SEED,
        primary,
        authority,
        evidence,
        tempfile::tempdir().unwrap(),
    )
    .await;
    Some((
        World {
            deployment,
            clock,
            endpoints: Default::default(),
        },
        cluster,
    ))
}

async fn hold_between_deadlines<P, J>(world: World<P, J>)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Clone + 'static,
    J: rtk_store::JournalStore + Clone + 'static,
{
    use rtk_sdk::BlobTransport;
    use rtk_types::{HasOutcome, Outcome};
    let [mut alice, bob, carol] = world.members(7411).await;
    let a = world.deployment.client(&alice).await;
    let b = world.deployment.client(&bob).await;
    let c = world.deployment.client(&carol).await;
    let space = world
        .with_history((&alice, &a), HistoryPolicy::ReShare)
        .await;
    world.join((&alice, &a), (&bob, &b), space).await;
    world.join((&alice, &a), (&carol, &c), space).await;
    eventually(&bob.endpoint, || async {
        bob.endpoint
            .space_info(space)
            .await
            .unwrap()
            .members
            .contains(&carol.principal)
    })
    .await;
    bob.endpoint
        .acknowledge_membership(space, None)
        .await
        .unwrap();
    alice
        .endpoint
        .acknowledge_membership(space, None)
        .await
        .unwrap();
    // The upload alone will be old enough for deletion at the hold.
    // Only the accepted send can protect this ordinary file.
    let mut uploads = vec![];
    for _ in 0..2 {
        uploads.push(
            alice
                .endpoint
                .prepare_attachment(
                    space,
                    std::io::Cursor::new(b"plain".to_vec()),
                    "plain.txt".into(),
                    "text/plain".into(),
                    5,
                    a.as_ref(),
                )
                .await
                .unwrap(),
        );
    }
    // Force the held deletion to sort first in the device queue.
    uploads.sort_by_key(|file| file.info().ciphertext_hash);
    let other = uploads.pop().unwrap();
    let plain = uploads.pop().unwrap();
    let blob = plain.info().ciphertext_hash;
    let unrelated = other.info().ciphertext_hash;
    world.clock.advance(DurationMs::from_secs(6));
    let ordinary = say((&alice, &a), space, "ordinary", |compose| {
        compose.attachments.push(plain)
    })
    .await;
    close_broker_client(a).await;
    alice.reopen(&world.deployment.pki).await;
    let a = world.deployment.client(&alice).await;
    let other = say((&alice, &a), space, "unrelated", |compose| {
        compose.attachments.push(other)
    })
    .await;
    let other = alice
        .endpoint
        .history(space)
        .await
        .unwrap()
        .into_iter()
        .find(|row| row.message.seq == other)
        .unwrap()
        .message;
    let start = world.clock.now();
    let mut files = vec![];
    for ms in [4999, 5001] {
        let file = alice
            .endpoint
            .prepare_attachment(
                space,
                std::io::Cursor::new(b"brief".to_vec()),
                format!("{ms}.txt"),
                "text/plain".into(),
                5,
                a.as_ref(),
            )
            .await
            .unwrap();
        files.push(
            file.expire_at(start.saturating_add(DurationMs::from_millis(ms)))
                .unwrap(),
        );
    }
    let seq = say((&alice, &a), space, "retain text", |compose| {
        compose.attachments = files
    })
    .await;
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    let message = alice
        .endpoint
        .history(space)
        .await
        .unwrap()
        .into_iter()
        .find(|row| row.message.seq == seq)
        .unwrap()
        .message;
    bob.endpoint
        .read_attachment_range(message, 1, 0, 5, b.as_ref())
        .await
        .unwrap();
    world.clock.advance(DurationMs::from_secs(5));
    let generation = alice
        .endpoint
        .managed_policy(space)
        .await
        .unwrap()
        .generation;
    let change = || rtk_sdk::space_management::PolicyChange {
        retention: RetentionClass::new(DurationMs::from_secs(10), Some(WEEK)),
        ..Default::default()
    };
    assert_eq!(
        bob.endpoint
            .change_space_policy(space, generation, change())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let (id, _) = alice
        .endpoint
        .change_space_policy(space, generation, change())
        .await
        .unwrap();
    let applied = a.wait_accepted(id, WAIT).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= applied
    })
    .await;
    world.clock.advance(DurationMs::from_millis(1));
    let delete = rtk_broker::blob::BlobDelete { space, blob };
    assert_eq!(
        a.request::<_, rtk_broker::wire::Accepted>(&delete, WAIT)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::BurnConflictsRetentionFloor
    );
    let ordinary = bob
        .endpoint
        .history(space)
        .await
        .unwrap()
        .into_iter()
        .find(|row| row.message.seq == ordinary)
        .unwrap()
        .message;
    assert_eq!(
        bob.endpoint
            .read_attachment(ordinary, 0, 5, b.as_ref())
            .await
            .unwrap()
            .as_slice(),
        b"plain"
    );
    assert_eq!(
        alice
            .endpoint
            .request_burn(ordinary)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::BurnConflictsRetentionFloor
    );
    let shared = bob
        .endpoint
        .reshare(
            vec![ordinary],
            [carol.principal].into(),
            rtk_types::RequestId::from_bytes([7; 16]),
            [7; 32],
        )
        .await
        .unwrap()[0];
    let copy = b.wait_accepted(shared, WAIT).await.unwrap();
    eventually(&carol.endpoint, || async {
        carol.endpoint.space_info(space).await.unwrap().cursor >= copy
    })
    .await;
    for (member, client) in [(&alice, a.as_ref()), (&bob, b.as_ref())] {
        assert_eq!(
            member
                .endpoint
                .read_attachment(message, 0, 5, client)
                .await
                .unwrap_err()
                .outcome(),
            Outcome::TargetBurned
        );
        assert_eq!(
            member
                .endpoint
                .read_attachment(message, 1, 5, client)
                .await
                .unwrap_err()
                .outcome(),
            Outcome::TargetBurned
        );
        assert_eq!(
            member
                .endpoint
                .read_attachment_range(message, 1, 0, 5, client)
                .await
                .unwrap_err()
                .outcome(),
            Outcome::TargetBurned
        );
    }
    world.clock.advance(DurationMs::from_millis(4999));
    // The original can burn, but its deletion queue must not take
    // the copy's ciphertext with it before the second minimum.
    a.burn(alice.endpoint.request_burn(ordinary).await.unwrap())
        .await
        .unwrap();
    a.burn(alice.endpoint.request_burn(other).await.unwrap())
        .await
        .unwrap();
    let gone = rtk_broker::blob::BlobGet {
        space,
        blob: unrelated,
        index: 0,
    };
    assert_eq!(
        a.request::<_, rtk_broker::blob::BlobChunk>(&gone, WAIT)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotFound
    );
    let get = rtk_broker::blob::BlobGet {
        space,
        blob,
        index: 0,
    };
    assert_eq!(
        a.get_for(ordinary, blob, 0).await.unwrap_err().outcome(),
        Outcome::NotFound
    );
    world.clock.advance(DurationMs::from_millis(6001));
    assert_eq!(
        a.request::<_, rtk_broker::blob::BlobChunk>(&get, WAIT)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotFound
    );
    for member in [&alice, &bob] {
        let body = member.endpoint.body(message).await.unwrap();
        assert!(body.attachments.iter().all(|file| file.erased));
    }
    refresh((&alice, &a)).await;
    // An ordinary draft that outlives the upload ceiling must surface
    // the refusal to the sending device, even before the hourly sweep.
    let generation = alice
        .endpoint
        .managed_policy(space)
        .await
        .unwrap()
        .generation;
    let (id, _) = alice
        .endpoint
        .change_space_policy(
            space,
            generation,
            rtk_sdk::space_management::PolicyChange {
                retention: RetentionClass::new(
                    DurationMs::from_secs(10),
                    Some(DurationMs::from_secs(30)),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    alice
        .endpoint
        .publish_managed_policy(&a, space)
        .await
        .unwrap();
    let file = alice
        .endpoint
        .prepare_attachment(
            space,
            std::io::Cursor::new(b"draft".to_vec()),
            "draft.txt".into(),
            "text/plain".into(),
            5,
            a.as_ref(),
        )
        .await
        .unwrap();
    let mut draft = Compose::new(
        space,
        alice.endpoint.space_info(space).await.unwrap().main_thread,
        Payload::Text(TextPayload {
            text: "late draft".into(),
            supersedes: None,
        }),
    );
    draft.attachments.push(file);
    close_broker_client(a).await;
    let id = alice.endpoint.send(draft).await.unwrap();
    world.clock.advance(DurationMs::from_secs(31));
    let a = world.deployment.client(&alice).await;
    assert_eq!(
        a.wait_accepted(id, WAIT).await.unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    close_broker_client(a).await;
    close_broker_client(b).await;
    close_broker_client(c).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_reader_keeps_the_quote_and_the_other_file() {
    file_and_quote(World::start(DurationMs::from_hours(12)).await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_reader_keeps_the_quote_and_the_other_file_on_postgresql() {
    if let Some((world, _cluster)) = postgres_world().await {
        file_and_quote(world).await;
    }
}

// T-BRN-16c. Only the re-shared file inherits the relative end. The
// original text, a sibling file and a text-only quote outlive it.
async fn file_and_quote<P, J>(world: World<P, J>)
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Clone + 'static,
    J: rtk_store::JournalStore + Clone + 'static,
{
    use rtk_sdk::{BlobTransport, ReplyState};
    use rtk_types::{HasOutcome, Outcome};
    let [alice, bob, late] = world.members(7430).await;
    let a = world.deployment.client(&alice).await;
    let b = world.deployment.client(&bob).await;
    let c = world.deployment.client(&late).await;
    let space = world
        .with_history((&alice, &a), HistoryPolicy::ReShare)
        .await;
    world.join((&alice, &a), (&bob, &b), space).await;
    world.join((&alice, &a), (&late, &c), space).await;
    close_broker_client(c).await;
    let half = DurationMs::from_secs(3);
    let life = DurationMs::from_secs(6);
    let deadline = world.clock.now().saturating_add(life);
    let mut files = Vec::new();
    for data in ["brief", "other"] {
        let file = alice
            .endpoint
            .prepare_attachment(
                space,
                std::io::Cursor::new(data.as_bytes().to_vec()),
                data.into(),
                "text/plain".into(),
                5,
                a.as_ref(),
            )
            .await
            .unwrap();
        files.push(if data == "brief" {
            file.expire_after(life).unwrap()
        } else {
            file
        });
    }
    let first = files[0].info().ciphertext_hash;
    let second = files[1].info().ciphertext_hash;
    let seq = say((&alice, &a), space, "keep this text", |msg| {
        msg.attachments = files
    })
    .await;
    let source = alice
        .endpoint
        .history(space)
        .await
        .unwrap()
        .into_iter()
        .find(|row| row.message.seq == seq)
        .unwrap()
        .message;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let reply = alice
        .endpoint
        .reply(
            source,
            thread,
            "still here".into(),
            Some("this text".into()),
        )
        .await
        .unwrap();
    a.wait_accepted(reply, WAIT).await.unwrap();
    let reply = alice.endpoint.sent_ref(reply).await.unwrap();
    world.clock.advance(half);
    let id = alice
        .endpoint
        .reshare(
            vec![source],
            [bob.principal].into(),
            rtk_types::RequestId::from_bytes([28; 16]),
            [29; 32],
        )
        .await
        .unwrap()[0];
    let seq = a.wait_accepted(id, WAIT).await.unwrap();
    let copy = alice.endpoint.sent_ref(id).await.unwrap();
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    assert_eq!(
        bob.endpoint
            .read_attachment(copy, 0, 5, b.as_ref())
            .await
            .unwrap()
            .as_slice(),
        b"brief"
    );
    assert_eq!(
        bob.endpoint.body(copy).await.unwrap().attachments[0].expires_at,
        Some(deadline)
    );
    world.clock.advance(half);
    for message in [source, copy] {
        assert_eq!(
            b.get_for(message, first, 0).await.unwrap_err().outcome(),
            Outcome::NotFound
        );
        assert_eq!(
            bob.endpoint
                .read_attachment(message, 0, 5, b.as_ref())
                .await
                .unwrap_err()
                .outcome(),
            Outcome::TargetBurned
        );
    }
    let c = world.deployment.client(&late).await;
    c.flush();
    eventually(&late.endpoint, || async {
        late.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    for (member, client) in [(&late, c.as_ref()), (&bob, b.as_ref())] {
        let body = member.endpoint.body(source).await.unwrap();
        assert!(matches!(body.payload,Payload::Text(t) if t.text=="keep this text"));
        assert!(body.attachments[0].erased);
        assert_eq!(
            member
                .endpoint
                .read_attachment(source, 1, 5, client)
                .await
                .unwrap()
                .as_slice(),
            b"other"
        );
        assert!(matches!(
            member.endpoint.reply_state(reply).await.unwrap(),
            ReplyState::Resolved(Some(_))
        ));
        assert!(
            member
                .endpoint
                .message_tombstones(source)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            member
                .endpoint
                .history_entry(source)
                .await
                .unwrap()
                .unwrap()
                .status,
            rtk_sdk::HistoryStatus::Validated
        );
    }
    a.burn(alice.endpoint.request_burn(source).await.unwrap())
        .await
        .unwrap();
    eventually(&late.endpoint, || async {
        late.endpoint.reply_state(reply).await.unwrap() == ReplyState::TargetBurned
    })
    .await;
    assert_eq!(
        late.endpoint
            .message_tombstones(source)
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        c.get_for(source, second, 0).await.unwrap_err().outcome(),
        Outcome::NotFound
    );
    for client in [a, b, c] {
        close_broker_client(client).await;
    }
}

/// §8.3, §7.9. The confirmed limit reaches back exactly to the editor's position: in the custodian's
/// archive and in the copy that a later member imported without ever holding the message. What was
/// sent after it stays, also in both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_confirmed_time_limit_retires_archived_keys_before_the_chat_copy() {
    use rtk_sdk::space_management::PolicyChange;
    use rtk_types::{BurnClass, BurnTrigger};

    let world = World::start(DurationMs::from_hours(12)).await;
    let [alice, bob, carol] = world.members(7431).await;
    let a = world.deployment.client(&alice).await;
    let b = world.deployment.client(&bob).await;
    let c = world.deployment.client(&carol).await;
    let space = world.space((&alice, &a), &[&bob]).await;
    world.join((&alice, &a), (&bob, &b), space).await;
    let seq = say((&alice, &a), space, "not for the archive", |_| {}).await;
    archived(&bob, space, 1).await;
    world.join((&alice, &a), (&carol, &c), space).await;
    let seats: [Seat<'_>; 2] = [(&carol, &c), (&bob, &b)];
    world.answered(&carol, &bob, &seats, space).await;
    assert_eq!(texts(&carol, space).await, ["not for the archive"]);
    let message = bob
        .endpoint
        .history(space)
        .await
        .unwrap()
        .into_iter()
        .find(|entry| entry.message.seq == seq)
        .unwrap()
        .message;
    let after = BurnTrigger::AfterDuration {
        after: DurationMs::from_secs(5),
    };
    let limit = |tighten_existing, triggers: Vec<BurnTrigger>| PolicyChange {
        tighten_existing,
        default_burn: Some(rtk_proto::HeaderBurnClass {
            triggers: BurnClass::new(triggers),
            hide_until_floor: false,
        }),
        ..Default::default()
    };
    let reached = async |member: &Member, generation| {
        eventually(&member.endpoint, || async {
            let info = member.endpoint.space_info(space).await.unwrap();
            info.policy_generation == generation
        })
        .await;
    };
    let before = alice
        .endpoint
        .space_info(space)
        .await
        .unwrap()
        .policy_generation;
    let (id, generation) = alice
        .endpoint
        .change_space_policy(space, before, limit(true, vec![after]))
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    reached(&bob, generation).await;
    reached(&carol, generation).await;
    // The change itself erases them. No upkeep pass ran since.
    assert!(texts(&bob, space).await.is_empty());
    assert!(texts(&carol, space).await.is_empty());
    assert!(bob.endpoint.body(message).await.is_ok());
    // Past the cut an ordinary default decides, and only for what is sent from then on.
    let (id, generation) = alice
        .endpoint
        .change_space_policy(space, generation, limit(false, vec![]))
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    reached(&bob, generation).await;
    // An edit comes after the cut and still takes no more time than the message has left.
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let words = "the same in other words".into();
    let id = alice.endpoint.edit(message, thread, words).await.unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let edit = alice.endpoint.sent_ref(id).await.unwrap();
    assert!(
        !alice
            .endpoint
            .message_facts(edit)
            .await
            .unwrap()
            .burn
            .is_none()
    );
    say((&alice, &a), space, "after the limit", |_| {}).await;
    archived(&bob, space, 1).await;
    let (id, generation) = alice
        .endpoint
        .change_space_policy(space, generation, limit(false, vec![after]))
        .await
        .unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    reached(&bob, generation).await;
    bob.endpoint.maintain_archives().await.unwrap();
    assert_eq!(texts(&bob, space).await, ["after the limit"]);
    close_broker_client(c).await;
    close_broker_client(a).await;
    close_broker_client(b).await;
    world.clock.advance(DurationMs::from_secs(5));
    for member in [&alice, &bob] {
        member.endpoint.settle_due_burns().await.unwrap();
        assert_ne!(
            member.endpoint.erasure(message).await.unwrap(),
            rtk_sdk::Erasure::Held
        );
    }
}
