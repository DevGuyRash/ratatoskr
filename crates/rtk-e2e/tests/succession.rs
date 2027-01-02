//! A replacement takes over a direct conversation at its intact tip (PRD §18.4, §19, C3).
//! Serialize the journeys because failure injection is process-wide.
#![cfg(unix)]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "../../rtk-broker/tests/support/live_links.rs"]
mod live_links;
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod sdk;

use std::net::SocketAddr;
use std::sync::Arc;

use common::{Backend, Env, Start, Stores};
use rtk_broker::succession::{Appointment, Proposal, propose};
use rtk_broker::{Broker, BrokerBuilder, BrokerKeys, Leases, wire};
use rtk_crypto::{KeyStore, SigningKey};
use rtk_env::failpoints::{self, Action};
use rtk_proto::{BrokerId, CeremonyChannel, CeremonyDecision, Scope};
use rtk_retention::audit::{AuditEvent, AuditKind, AuditSubject};
use rtk_sdk::{BrokerClient, SdkError, SpaceKind};
use rtk_store::{
    JournalApplier, JournalKind, JournalStore, PrimaryStore, SequencerLease, SqliteJournalStore,
    SqlitePrimaryStore,
};
use rtk_types::{Generation, HasOutcome, Outcome, Seq, SpaceId};

struct Seat {
    member: sdk::Member,
    client: BrokerClient,
}

/// Nothing that the programs of `seats` do by themselves is under way: the policy says what the
/// roles say, which the first of them may see to, and each has sent and read all that there is.
async fn at_rest(seats: &[&Seat], space: SpaceId) {
    let first = &seats[0].member.endpoint;
    sdk::eventually(first, || async {
        if !matches!(
            first.align_broker_rights(&seats[0].client, space).await,
            Ok(false)
        ) {
            return false;
        }
        let mut ends = std::collections::BTreeSet::new();
        for seat in seats {
            let endpoint = &seat.member.endpoint;
            if endpoint.owes(space).await.unwrap() {
                return false;
            }
            seat.client.read_through(space, sdk::WAIT).await.unwrap();
            ends.insert(endpoint.space_info(space).await.unwrap().cursor);
        }
        ends.len() == 1
    })
    .await;
}

/// `owner` admits `newcomer`, as the shipped daemons do it.
async fn joins(owner: &Seat, newcomer: &Seat, space: SpaceId) {
    // A change that is sequenced meanwhile outdates the admission, which the daemons make again then.
    at_rest(&[owner], space).await;
    let (a, b) = (&owner.member.endpoint, &newcomer.member.endpoint);
    let invitation = a.invite(space, newcomer.member.principal).await.unwrap();
    let offer = match b.consider_invitation(invitation).await.unwrap() {
        rtk_sdk::JoinDecision::Offer(offer) => *offer,
        rtk_sdk::JoinDecision::Held { .. } => {
            sdk::accept_from_airlock(&newcomer.member, space).await
        }
        rtk_sdk::JoinDecision::Declined => panic!("their manifest allows it"),
    };
    let people = a.prepare_introductions(&owner.client, None, space, newcomer.member.principal);
    people.await.unwrap();
    let pending = a.admit(offer).await.unwrap();
    a.bind_native_admission(pending).await.unwrap();
    let committed = a.commit_native_change(&owner.client, pending.commit);
    committed.await.unwrap();
    let welcome = a.welcome(pending).await.unwrap();
    b.accept_welcome(welcome).await.unwrap();
    if b.has_successor(space).await.unwrap() {
        owner.client.flush();
        return;
    }
    newcomer.client.flush();
    owner.client.flush();
    // They are in once they hold the key the committer sends right after the commit.
    sdk::eventually(b, || async { b.create_space_locator(space).await.is_ok() }).await;
}

fn trusting(pki: &sdk::Pki) -> Start {
    let anchor = rtk_broker::TrustAnchor {
        org: pki.org,
        root: pki.root.verifying_key(),
        authorities: vec![pki.authority_cert.clone()],
        namespace: None,
        probationary: false,
        generation: 0,
        signers: None,
    };
    Start {
        trust: Some(vec![anchor]),
        ..Start::default()
    }
}

fn connector(env: &Env, pki: &sdk::Pki, addr: SocketAddr) -> rtk_sdk::WssConnector {
    rtk_sdk::WssConnector::new(
        sdk::loopback_network(&env.ca, pki.clock.clone(), &[addr.port()]),
        rtk_net::Destination::parse(&format!("wss://{addr}/v1/ws")).unwrap(),
        rtk_net::Limits {
            request_bytes: rtk_proto::MAX_FRAME_LEN,
            response_bytes: rtk_proto::MAX_FRAME_LEN,
            ..Default::default()
        },
    )
}

/// The program proves its own release each time it starts, or it may not take a decision (§20.1).
async fn verifies_release(member: &sdk::Member, pki: &sdk::Pki) {
    let update = sdk::release::update(3, pki.now(), &[1, 2]);
    let verified = member
        .endpoint
        .verify_client_release(sdk::release::reviewed(3), update, 0);
    verified.await.unwrap();
}

impl Seat {
    async fn reopens(&mut self, pki: &sdk::Pki) {
        self.member.reopen(pki).await;
        verifies_release(&self.member, pki).await;
    }

    async fn new<P: JournalApplier + Clone + 'static, J: JournalStore + Clone + 'static>(
        env: &Env,
        pki: &sdk::Pki,
        first: &Broker<P, J>,
        seed: u64,
    ) -> Self {
        let addr = first.local_addr();
        let member = sdk::Member::enroll(pki, seed, rtk_proto::PrincipalKind::Human).await;
        // A person's own device signs the certificate. The original identity
        // authority publishes the binding before the first session.
        let identity = member.endpoint.identity().await.unwrap();
        let mut entry = common::kt_entry_of(
            member.principal,
            &identity.credential,
            &[&identity.certificate],
        );
        entry
            .controller_set
            .clone_from(&identity.credential.statement.controller_set);
        first
            .kt_append(
                rtk_kt::LookupIdentifier::Principal(member.principal),
                entry,
                pki.now(),
            )
            .await
            .unwrap();
        verifies_release(&member, pki).await;
        let client =
            BrokerClient::start_bootstrap(member.endpoint.clone(), connector(env, pki, addr));
        client.connected(sdk::WAIT).await.unwrap();
        Self { member, client }
    }

    async fn say(&self, space: SpaceId, text: &str) -> Seq {
        let endpoint = &self.member.endpoint;
        let thread = endpoint.space_info(space).await.unwrap().main_thread;
        let id = endpoint
            .send_text(space, thread, text.into())
            .await
            .unwrap();
        self.client.wait_accepted(id, sdk::WAIT).await.unwrap()
    }

    async fn sees(&self, space: SpaceId, seq: Seq, expected: &[&str]) {
        let e = &self.member.endpoint;
        sdk::eventually(e, || async {
            e.space_info(space).await.unwrap().cursor >= seq
        })
        .await;
        let mut texts = Vec::new();
        for item in e.history(space).await.unwrap() {
            if item.kind == rtk_types::Kind::Text
                && let rtk_proto::Payload::Text(text) = e.body(item.message).await.unwrap().payload
            {
                texts.push(text.text);
            }
        }
        assert_eq!(texts, expected);
    }

    async fn vote(&self, proposal: &Proposal) -> rtk_delivery::SuccessionVote {
        let e = &self.member.endpoint;
        let refused = e
            .approve_succession(proposal.clone(), None)
            .await
            .unwrap_err();
        let SdkError::CeremonyRequired(id) = refused else {
            panic!("the principal must confirm the appointment: {refused:?}")
        };
        let rendered = e.proposal(id).await.unwrap();
        assert!(rendered.text.contains("Appoint broker"));
        assert_ne!(
            rendered.text.contains("ordering checkpoint only"),
            rendered.text.contains("reported checking")
        );
        let yes = e
            .confirm_proposal(
                rendered.proposal,
                CeremonyDecision::Confirm,
                CeremonyChannel::SeparateDevice,
            )
            .await
            .unwrap();
        e.approve_succession(proposal.clone(), Some(yes))
            .await
            .unwrap()
    }

    async fn connect<P, J>(&mut self, world: &World<P, J>, space: SpaceId, addr: SocketAddr) {
        self.client = BrokerClient::start_successor(
            self.member.endpoint.clone(),
            connector(&world.env, &world.pki, addr),
            space,
        );
        if let Err(error) = self.client.connected(sdk::WAIT).await {
            panic!(
                "successor connection failed: {error}, status {:?}",
                *self.client.status().borrow()
            );
        }
    }
}

struct World<P, J> {
    listen: SocketAddr,
    /// The state directory with the surviving files, under the directory of `env`.
    state: &'static str,
    /// The servers whose answers about originals this one passes on (§8.5).
    replacements: Vec<rtk_broker::LogSource>,
    env: Env,
    pki: sdk::Pki,
    clock: sdk::OffClock,
    push: Arc<rtk_broker::RecordingPush>,
    primary: P,
    authority: J,
    evidence: J,
}

impl World<SqlitePrimaryStore, SqliteJournalStore> {
    async fn new() -> Self {
        let env = Env::new(Backend::Sqlite).await.unwrap();
        let db = Stores::main(&env);
        Self::with_stores(
            SqlitePrimaryStore::open(env.path(&db.primary)).unwrap(),
            SqliteJournalStore::open(env.path(&db.authority)).unwrap(),
            SqliteJournalStore::open(env.path(&db.evidence)).unwrap(),
            env,
        )
    }
}

impl World<SqlitePrimaryStore, SqliteJournalStore> {
    /// Replace the keys of a stopped server as its operator does, with whatever its stores show.
    async fn change_keys(&self, seed: [u8; 32]) -> rtk_broker::ServerKeyRotation {
        let state = self.env.path(self.state);
        let trust = trusting(&self.pki).trust.unwrap();
        let file = common::write_config_for(
            &self.env,
            &state,
            &Stores::main(&self.env),
            &[&trust[0]],
            "",
        );
        let mut config = rtk_broker::BrokerConfig::load(&file).unwrap();
        if seed == SECOND {
            config.state.successor = std::num::NonZeroU32::new(2);
        }
        // The launcher claims the directory at the first start, which the servers here go without.
        let place = state.canonicalize().unwrap();
        rtk_broker::place::claim(&state, &place).unwrap();
        let held = rtk_broker::place::hold(&state).unwrap().unwrap();
        rtk_broker::change_keys(&config, None, &held, |_| Ok(()))
            .await
            .unwrap()
    }

    /// Everything the lost server left, a second time, for a replacement of its own.
    fn copied(&self) -> (SqlitePrimaryStore, [SqliteJournalStore; 2]) {
        let db = Stores::main(&self.env);
        let [primary, authority, evidence] = [db.primary, db.authority, db.evidence].map(|name| {
            let copy = self.env.path(&format!("other-{name}"));
            rusqlite::Connection::open(self.env.path(&name))
                .unwrap()
                .execute("VACUUM INTO ?1", [copy.to_str().unwrap()])
                .unwrap();
            copy
        });
        copy_files(&self.env.path(self.state), &self.env.path("other"));
        (
            SqlitePrimaryStore::open(primary).unwrap(),
            [authority, evidence].map(|path| SqliteJournalStore::open(path).unwrap()),
        )
    }
}

fn copy_files(from: &std::path::Path, to: &std::path::Path) {
    common::broker_directory(to);
    for entry in std::fs::read_dir(from).unwrap() {
        let path = entry.unwrap().path();
        let copy = to.join(path.file_name().unwrap());
        if path.is_dir() {
            copy_files(&path, &copy);
        } else {
            std::fs::copy(&path, copy).unwrap();
        }
    }
}

impl<P: JournalApplier + Clone + 'static, J: JournalStore + Clone + 'static> World<P, J> {
    fn with_stores(primary: P, authority: J, evidence: J, env: Env) -> Self {
        let clock = sdk::OffClock::default();
        let mut pki = sdk::Pki::new(Arc::new(clock.clone()));
        pki.broker = signer(&env.seed);
        Self {
            listen: "127.0.0.1:0".parse().unwrap(),
            state: "first",
            replacements: Vec::new(),
            primary,
            authority,
            evidence,
            env,
            clock,
            push: Arc::new(rtk_broker::RecordingPush::new()),
            pki,
        }
    }

    async fn start(
        &self,
        seed: [u8; 32],
        appointment: Option<Appointment>,
    ) -> rtk_broker::BrokerResult<Broker<P, J>> {
        // The server may have replaced its keys since.
        let keys = BrokerKeys::load_or_create(&self.leave_seed(&seed), "rtk.broker.kt")?;
        let leases = Leases::single(keys.broker_id());
        let mut builder = BrokerBuilder::new(
            self.primary.clone(),
            self.authority.clone(),
            self.evidence.clone(),
            keys,
            leases,
            self.pki.clock.clone(),
            self.env.tls(),
            self.listen,
            rtk_broker::operator_statement(&common::operator()),
            if seed == SECOND {
                self.push.clone()
            } else {
                Arc::new(rtk_broker::RecordingPush::new())
            },
            self.env.path(if seed == self.env.seed {
                self.state
            } else if seed == SECOND {
                "second"
            } else if seed == THIRD {
                "third"
            } else {
                "fourth"
            }),
        )
        .postgres(self.env.pg.is_some())
        .replacements(self.replacements.clone())
        .trust(trusting(&self.pki).trust.unwrap());
        if seed != self.env.seed {
            builder = builder.surviving_files(self.env.path(self.state));
        }
        if let Some(decision) = appointment {
            builder = builder.succeed(decision);
        }
        builder.start().await
    }

    /// Every server leaves its seed with the surviving files, as the launcher does. Returns where
    /// its keys are.
    fn leave_seed(&self, seed: &[u8; 32]) -> std::path::PathBuf {
        use std::io::Write;
        let first = self.env.path(self.state);
        let dir = match *seed {
            SECOND => first.join("sequencer-2"),
            THIRD => first.join("sequencer-3"),
            FOURTH => first.join("sequencer-4"),
            _ => first,
        };
        let file = dir.join("broker.seed");
        if !file.exists() {
            std::fs::create_dir_all(&dir).unwrap();
            rtk_crypto::private_fs::create(file)
                .unwrap()
                .write_all(seed)
                .unwrap();
        }
        dir
    }

    async fn propose(&self, space: SpaceId, seed: [u8; 32]) -> rtk_broker::BrokerResult<Proposal> {
        propose(
            &self.primary,
            &self.authority,
            &self.evidence,
            &self.pki.pool,
            space,
            BrokerKeys::from_seed(&seed, "rtk.broker.kt")?.verifying_key(),
            &self.env.path(self.state),
        )
        .await
    }

    async fn fenced(&self, space: SpaceId, old: SequencerLease, new: SequencerLease) {
        assert!(matches!(
            self.primary.sequenced(space, old).await,
            Err(rtk_store::StoreError::Fenced)
        ));
        assert!(matches!(
            self.primary.sequenced(space, new).await,
            Err(rtk_store::StoreError::Fenced)
        ));
        let higher = Leases::single(old.holder)
            .acquire(Scope::Space(space), new.generation)
            .await
            .unwrap();
        assert!(matches!(
            self.primary
                .advance_generation(space, higher.generation, old.holder)
                .await,
            Err(rtk_store::StoreError::Fenced)
        ));
    }
}

#[path = "support/succession_signer.rs"]
mod succession_signer;
use succession_signer::signer;

const SECOND: [u8; 32] = [91; 32];
const THIRD: [u8; 32] = [92; 32];
const FOURTH: [u8; 32] = [94; 32];

// The failpoint registry is process-wide. Use the shipped worker stack
// for the real broker and keep the journey off the test thread's stack.
fn run_journey<F: Future<Output = ()>>(journey: impl FnOnce() -> F + Send + 'static) {
    static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _alone = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    static LOGGED: std::sync::Once = std::sync::Once::new();
    LOGGED.call_once(|| rtk_crypto::log::init(rtk_env::log::Program::Daemon, Some(std::env::temp_dir().join("moves-diag"))));
    std::thread::Builder::new()
        .stack_size(rtk_env::STACK)
        .spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .thread_stack_size(rtk_env::STACK)
                .enable_all()
                .build()
                .unwrap()
                .block_on(Box::pin(journey()))
        })
        .unwrap()
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
}

#[test]
fn only_both_members_can_move_the_intact_direct_space() {
    run_journey(|| async {
        journey(World::new().await, false).await;
    });
}

#[test]
fn interrupted_deposits_survive_the_move() {
    run_journey(interrupted_posts);
}

#[test]
fn intact_refusals_show_the_fresh_recovery_entry_point() {
    use rtk_broker::succession::HistoryGap;
    for gap in [
        HistoryGap::Conflict { last_before: 4 },
        HistoryGap::Discard { first: 5, last: 8 },
        HistoryGap::Behind { first: 5, last: 8 },
        HistoryGap::Different { position: 5 },
    ] {
        let text = gap.to_string();
        assert!(
            text.contains("rtk space recover") && text.contains("fresh"),
            "{text}"
        );
        assert!(!text.contains("This version cannot"), "{text}");
    }
}

#[test]
fn a_current_home_binding_and_the_quorum_allow_a_later_invitation() {
    run_journey(|| async {
        invite_after_move(World::new().await).await;
        if let Some(world) = postgres_world().await {
            invite_after_move(world).await;
        }
    });
}

async fn invite_after_move<
    P: JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
>(
    world: World<P, J>,
) {
    let first = world.start(world.env.seed, None).await.unwrap();
    let mut a = Seat::new(&world.env, &world.pki, &first, 9301).await;
    let mut b = Seat::new(&world.env, &world.pki, &first, 9302).await;
    let late = Seat::new(&world.env, &world.pki, &first, 9303).await;
    sdk::introduce(&a.member, &b.member).await;
    sdk::introduce(&a.member, &late.member).await;
    let owner = &a.member.endpoint;
    let space = owner
        .create_space(
            world.pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    owner.publish_space(&a.client, space).await.unwrap();
    name_successor(&a, space).await;
    // A second conversation shares the disk and audit chain. Its policy
    // grants this server no authority to serve it.
    let other = owner
        .create_space(
            world.pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    owner.publish_space(&a.client, other).await.unwrap();
    a.say(other, "kept at home").await;
    a.say(space, "before admission").await;
    a.client.register_endpoint_state().await.unwrap();
    b.client.refresh_authority().await.unwrap();
    late.client.stop().await.unwrap();
    b.client.stop().await.unwrap();
    a.client.stop().await.unwrap();
    first.shutdown().await;
    let second = moves(&world, &a, space, SECOND).await;
    a.connect(&world, space, second.local_addr()).await;
    a.client.refresh_authority().await.unwrap();
    assert!(second.installed(other).await.is_err());
    joins(&a, &b, space).await;
    b.connect(&world, space, second.local_addr()).await;
    let after = a.say(space, "after admission").await;
    b.sees(space, after, &["after admission"]).await;
    // Whom the lost home server did not confirm in time cannot come in any more. The inviter
    // hears that, and what to do, before anything is sent.
    let host = &a.member.endpoint;
    let asked = host.invite(space, late.member.principal).await.unwrap();
    let guest = &late.member.endpoint;
    let offer = match guest.consider_invitation(asked).await.unwrap() {
        rtk_sdk::JoinDecision::Offer(offer) => *offer,
        rtk_sdk::JoinDecision::Held { .. } => sdk::accept_from_airlock(&late.member, space).await,
        rtk_sdk::JoinDecision::Declined => panic!("their manifest allows it"),
    };
    let refused = host.admit(offer).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyInputStale);
    assert!(refused.explanation().unwrap().contains("Start a new one"));
    a.client.stop().await.unwrap();
    b.client.stop().await.unwrap();
    second.shutdown().await;
}

/// §13.3: only the home speaks about a person's probation. A server that takes over a conversation
/// learns it from what the home signed for each device, and one that knows nothing of it doesn't end
/// it at the person's own device.
#[test]
fn a_replacement_holds_to_what_the_home_said_of_a_probation() {
    run_journey(probation_after_move);
}

async fn probation_after_move() {
    let world = World::new().await;
    let first = world.start(world.env.seed, None).await.unwrap();
    let mut a = Seat::new(&world.env, &world.pki, &first, 9311).await;
    let mut b = Seat::new(&world.env, &world.pki, &first, 9312).await;
    let mut c = Seat::new(&world.env, &world.pki, &first, 9313).await;
    for guest in [&b, &c] {
        sdk::introduce(&a.member, &guest.member).await;
    }
    let status = wire::PrincipalStatus {
        principal: b.member.principal,
        org: world.pki.authority_cert.org,
        version: 1,
        probationary: true,
        issued_at: world.pki.now(),
    };
    let status = rtk_proto::Signed::sign(status, &world.pki.authority).unwrap();
    a.client
        .request::<_, wire::AuthorityAck>(&wire::PrincipalStatusSubmit { status }, sdk::WAIT)
        .await
        .unwrap();
    let on_probation = async |seat: &Seat| {
        let own = seat.member.endpoint.own_probation().await.unwrap();
        own.is_some()
    };
    sdk::eventually(&b.member.endpoint, || on_probation(&b)).await;

    let owner = a.member.endpoint.clone();
    let space = owner
        .create_space(
            world.pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    owner.publish_space(&a.client, space).await.unwrap();
    name_successor(&a, space).await;
    a.client.register_endpoint_state().await.unwrap();
    for seat in [&a, &b, &c] {
        seat.client.refresh_authority().await.unwrap();
        seat.client.stop().await.unwrap();
    }
    first.shutdown().await;

    // Nothing the replacement holds says that anybody is on probation.
    let stored =
        rusqlite::Connection::open(world.env.path(&Stores::main(&world.env).primary)).unwrap();
    let rows: Vec<(i64, Vec<u8>)> = stored
        .prepare("SELECT rowid, value FROM journal_state")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let statuses: Vec<i64> = rows
        .into_iter()
        .filter(|(_, value)| {
            rtk_codec::from_slice::<rtk_proto::Signed<wire::PrincipalStatus>>(value).is_ok()
        })
        .map(|(row, _)| row)
        .collect();
    assert_eq!(statuses.len(), 1);
    stored
        .execute("DELETE FROM journal_state WHERE rowid = ?1", [statuses[0]])
        .unwrap();
    drop(stored);

    let second = moves(&world, &a, space, SECOND).await;
    a.connect(&world, space, second.local_addr()).await;
    a.client.refresh_authority().await.unwrap();
    for guest in [&mut b, &mut c] {
        joins(&a, guest, space).await;
        guest.connect(&world, space, second.local_addr()).await;
    }
    assert!(on_probation(&b).await);
    assert!(!on_probation(&a).await && !on_probation(&c).await);

    // Both may wake several members at once by their role. Nobody on probation does.
    let role = rtk_sdk::RoleWrite {
        role: "caller".into(),
        expected: Generation(0),
        rights: [rtk_policy::Right::new("wake:multicast").unwrap()].into(),
        constraints: Default::default(),
        holders: [a.member.principal, b.member.principal].into(),
        parents: Vec::new(),
        expires: None,
        reason: "call everybody".into(),
        stop: Default::default(),
    };
    let id = owner
        .write_role(space, role, rtk_sdk::RoleMutation::Create)
        .await
        .unwrap();
    let seq = a.client.wait_accepted(id, sdk::WAIT).await.unwrap();
    for seat in [&a, &b, &c] {
        let endpoint = &seat.member.endpoint;
        sdk::eventually(endpoint, || async {
            endpoint.space_info(space).await.unwrap().cursor >= seq
        })
        .await;
    }
    // The program does the same by itself, and only one of the two comes first.
    sdk::eventually(&owner, || async {
        owner.align_broker_rights(&a.client, space).await.is_ok()
    })
    .await;
    let calls = async |from: &Seat, to: [&Seat; 2]| {
        let endpoint = &from.member.endpoint;
        let thread = endpoint.space_info(space).await.unwrap().main_thread;
        let text = rtk_proto::TextPayload {
            text: "everyone up".into(),
            supersedes: None,
        };
        let mut compose = rtk_sdk::Compose::new(space, thread, rtk_proto::Payload::Text(text));
        compose.wake = rtk_types::WakeLevel::Normal;
        compose.wake_targets = to.map(|seat| seat.member.principal).into();
        let id = endpoint.send(compose).await.unwrap();
        from.client.wait_accepted(id, sdk::WAIT).await.unwrap();
        endpoint.wake_granted(id).await.unwrap()
    };
    assert_eq!(calls(&a, [&b, &c]).await, rtk_types::WakeLevel::Normal);
    // Somebody came after them, which they confirm before they send (§4.3).
    sdk::confirm_growth(&b.member, space).await;
    assert_eq!(calls(&b, [&a, &c]).await, rtk_types::WakeLevel::None);
    for seat in [a, b, c] {
        seat.client.stop().await.unwrap();
    }
    second.shutdown().await;
}

#[test]
fn a_transparent_group_protects_bundles_after_restart_without_its_home() {
    run_journey(|| async {
        let world = World::new().await;
        let first = world.start(world.env.seed, None).await.unwrap();
        let mut a = Seat::new(&world.env, &world.pki, &first, 9263).await;
        let owner = &a.member.endpoint;
        let space = owner
            .create_space(
                world.pki.template(rtk_policy::SpaceTemplate::Forum),
                SpaceKind::Group,
            )
            .await
            .unwrap();
        owner.publish_space(&a.client, space).await.unwrap();
        name_successor(&a, space).await;
        let before = a.say(space, "original").await;
        a.sees(space, before, &["original"]).await;
        a.client.register_endpoint_state().await.unwrap();
        a.client.stop().await.unwrap();
        first.shutdown().await;
        let proposal = world.propose(space, SECOND).await.unwrap();
        let vote = a.vote(&proposal).await;
        let decision = Appointment {
            changes: Default::default(),
            continuity: None,
            statement: vote.statement.decision.clone(),
            votes: vec![vote],
        };
        let second = world.start(SECOND, Some(decision.clone())).await.unwrap();
        owner
            .adopt_succession(proposal, decision, second.installed(space).await.unwrap())
            .await
            .unwrap();
        // Reopen without simulating a startup response from the lost home.
        let db = rtk_store::EndpointStore::open(&a.member.db).unwrap();
        let config = world.pki.config(a.member.keystore.clone(), 10263);
        a.member.endpoint = rtk_sdk::Endpoint::open(db, config).await.unwrap();
        a.connect(&world, space, second.local_addr()).await;
        let text = "the replacement can read this but the courier cannot";
        let after = a.say(space, text).await;
        a.sees(space, after, &["original", text]).await;
        let owner = &a.member.endpoint;
        let files = owner
            .export_bundle(space, before, rtk_proto::MAX_BUNDLE_LEN, 100)
            .await
            .unwrap();
        let mut found = false;
        for file in files {
            assert!(!file.windows(text.len()).any(|w| w == text.as_bytes()));
            let bundle = rtk_proto::UnverifiedBundle::decode(&file)
                .unwrap()
                .verify(&owner.device_key())
                .unwrap();
            found |= bundle.items().iter().any(|item| matches!(item,
                rtk_proto::BundleItem::Sequenced(d) if d.annotation.statement.seq == after && !d.mls.is_empty()
            ));
        }
        assert!(found, "the protected message must travel in the bundle");
        a.client.stop().await.unwrap();
        second.shutdown().await;
    });
}

/// §7.9, §8.8, §18.4. Losing its quote does not change which server signed the reply.
#[test]
fn a_redacted_reply_in_a_backup_survives_succession() {
    run_journey(|| async {
        let world = World::new().await;
        let first = world.start(world.env.seed, None).await.unwrap();
        let a = Seat::new(&world.env, &world.pki, &first, 9269).await;
        let owner = &a.member.endpoint;
        let template = world.pki.template(rtk_policy::SpaceTemplate::Team);
        let space = owner
            .create_space(template, SpaceKind::Group)
            .await
            .unwrap();
        owner.publish_space(&a.client, space).await.unwrap();
        let thread = owner.space_info(space).await.unwrap().main_thread;
        let send = owner
            .send_text(space, thread, "original".into())
            .await
            .unwrap();
        let seq = a.client.wait_accepted(send, sdk::WAIT).await.unwrap();
        a.sees(space, seq, &["original"]).await;
        let original = owner.sent_ref(send).await.unwrap();
        let id = owner
            .reply(original, thread, "answer".into(), Some("original".into()))
            .await
            .unwrap();
        let seq = a.client.wait_accepted(id, sdk::WAIT).await.unwrap();
        a.sees(space, seq, &["original", "answer"]).await;
        let reply = owner.sent_ref(id).await.unwrap();
        owner.burn_own_copy(original).await.unwrap();
        assert_eq!(
            owner.reply_state(reply).await.unwrap(),
            rtk_sdk::ReplyState::TargetBurned
        );

        let recovery = rtk_crypto::X25519Secret::generate(&mut rand_core::OsRng);
        let plan = rtk_sdk::BackupPlan {
            space,
            history: vec![reply],
            recovery: Some(recovery.public_key()),
            expires: owner
                .now()
                .saturating_add(rtk_types::DurationMs::from_days(1)),
        };
        let backup = owner.create_backup(plan, None).await.unwrap();
        name_successor(&a, space).await;
        a.client.register_endpoint_state().await.unwrap();
        a.client.stop().await.unwrap();
        first.shutdown().await;
        let second = moves(&world, &a, space, SECOND).await;
        let opened = owner.open_backup(backup.envelope, recovery).await.unwrap();
        assert_eq!(opened.messages(), [reply]);
        assert_eq!(owner.restore_backup(opened).await.unwrap().messages, 1);
        let restored = owner.restored_messages(None, 2).await.unwrap();
        assert_eq!(restored[0].message, reply);
        assert!(
            matches!(&restored[0].body.payload, rtk_proto::Payload::Text(text) if text.text == "answer")
        );
        second.shutdown().await;
    });
}

/// §18.4, §7.11: the custodian of a member's secrets knows its organization's server and nobody else.
/// It takes the move by what the member's device kept of the former server and of the vote. That the
/// secrets are then used on the successor's word is
/// `a_secret_follows_its_space_to_the_server_its_members_appointed`.
#[test]
fn a_custodian_takes_the_move_its_member_took() {
    use rtk_custodian::protocol::{GateAnswer, GateCall};
    run_journey(|| async {
        let world = World::new().await;
        let first = world.start(world.env.seed, None).await.unwrap();
        let a = Seat::new(&world.env, &world.pki, &first, 9268).await;
        let owner = &a.member.endpoint;
        let template = world.pki.template(rtk_policy::SpaceTemplate::Team);
        let space = owner
            .create_space(template, SpaceKind::Group)
            .await
            .unwrap();
        owner.publish_space(&a.client, space).await.unwrap();
        name_successor(&a, space).await;
        // No secret of the space exists yet. One that is made after the move needs the same proof.
        let query = rtk_proto::endpoint_feeds::FeedQuery {
            control_after: Some(Seq(u64::MAX)),
            nonce: [7; 32],
            device: a.member.device,
            spaces: vec![space],
            cursors: vec![],
        };
        let page = a.client.custodian_feed(query).await.unwrap();
        assert!(
            page.openings.is_some(),
            "naming a successor signs the grants"
        );
        assert!(owner.moved_from_home(space).await.unwrap().is_empty());
        a.client.register_endpoint_state().await.unwrap();
        a.client.stop().await.unwrap();
        first.shutdown().await;
        let second = moves(&world, &a, space, SECOND).await;

        let moves = owner.moved_from_home(space).await.unwrap();
        assert_eq!(moves.len(), 1);
        let appointed = second.verifying_key();
        second.shutdown().await;
        let dir = world.env.path("first/sequencer-2");
        let keys = BrokerKeys::load(&dir, "rtk.broker.kt").unwrap();
        assert_eq!(keys.verifying_key(), appointed);
        let cut = rtk_broker::cut::Cut::new(appointed, Vec::new());
        let change = keys.rotate(&dir, None, None, &cut, owner.now()).unwrap();
        let rotated = change.verify().unwrap().broker;
        let mut answers = Vec::new();
        for server in [world.pki.broker.verifying_key(), appointed] {
            let home = rtk_testkit::private_tempdir().unwrap();
            let custodian = custodian(home.path()).await;
            custodian.pin_feed(server).unwrap();
            let call = GateCall::Follow {
                space,
                moves: moves.clone(),
            };
            answers.push(rtk_custodian::serve::answer_gate(&custodian, call.clone()).await);
            if server != appointed {
                // The SDK keeps showing the original appointment after a key change.
                custodian
                    .follow_history(rotated, std::slice::from_ref(&change))
                    .await
                    .unwrap();
                assert_eq!(
                    rtk_custodian::serve::answer_gate(&custodian, call).await,
                    GateAnswer::Done
                );
            }
        }
        let stranger = GateAnswer::Refused(Outcome::SignatureInvalid);
        assert_eq!(answers, [GateAnswer::Done, stranger]);
    });
}

/// The server changes its key and is lost before the member's device connects again. The device
/// holds the server's last word about the space under the key before (§7.6, §7.11).
#[test]
fn a_custodian_takes_a_move_from_a_server_lost_right_after_its_key_change() {
    use rtk_custodian::protocol::{GateAnswer, GateCall};
    run_journey(|| async {
        let world = World::new().await;
        let first = world.start(world.env.seed, None).await.unwrap();
        let a = Seat::new(&world.env, &world.pki, &first, 9269).await;
        let owner = &a.member.endpoint;
        let template = world.pki.template(rtk_policy::SpaceTemplate::Team);
        let space = owner
            .create_space(template, SpaceKind::Group)
            .await
            .unwrap();
        owner.publish_space(&a.client, space).await.unwrap();
        name_successor(&a, space).await;
        let query = rtk_proto::endpoint_feeds::FeedQuery {
            control_after: Some(Seq(u64::MAX)),
            nonce: [8; 32],
            device: a.member.device,
            spaces: vec![space],
            cursors: vec![],
        };
        a.client.custodian_feed(query).await.unwrap();
        a.client.register_endpoint_state().await.unwrap();
        a.client.stop().await.unwrap();
        let old = first.verifying_key();
        first.shutdown().await;

        let change = world.change_keys(world.env.seed).await;
        let present = change.verify().unwrap().broker;
        let line = rtk_broker::KeyLine::new(vec![change.clone()]);
        owner.take_server_changes(old, line).await.unwrap();
        let proposal = world.propose(space, SECOND).await.unwrap();
        let page: rtk_proto::Signed<rtk_proto::endpoint_feeds::FeedSnapshot> =
            rtk_codec::from_slice(&proposal.custody_page).unwrap();
        assert_eq!(page.verify(&present).unwrap().spaces, [space]);
        moves(&world, &a, space, SECOND).await.shutdown().await;

        let moves = owner.moved_from_home(space).await.unwrap();
        assert_eq!(moves.len(), 1);
        let home = rtk_testkit::private_tempdir().unwrap();
        let custodian = custodian(home.path()).await;
        custodian.pin_feed(old).unwrap();
        custodian
            .follow_history(present, std::slice::from_ref(&change))
            .await
            .unwrap();
        let mut stale = moves.clone();
        stale[0].page = Vec::new();
        let call = |moves| GateCall::Follow { space, moves };
        let without = rtk_custodian::serve::answer_gate(&custodian, call(stale)).await;
        assert!(matches!(without, GateAnswer::Refused(_)), "{without:?}");
        assert_eq!(
            rtk_custodian::serve::answer_gate(&custodian, call(moves)).await,
            GateAnswer::Done
        );
    });
}

/// The server serves on under its new key. The device keeps a fresh page signed with it, and that
/// page alone leads the custodian to a later server: nothing is left of the last one that the old
/// key gave out (§7.6, §7.11).
#[test]
fn a_page_kept_after_a_key_change_leads_a_custodian_to_the_next_server() {
    use rtk_custodian::protocol::{GateAnswer, GateCall};
    run_journey(|| async {
        let mut world = World::new().await;
        let first = world.start(world.env.seed, None).await.unwrap();
        let mut a = Seat::new(&world.env, &world.pki, &first, 9271).await;
        let owner = a.member.endpoint.clone();
        let template = world.pki.template(rtk_policy::SpaceTemplate::Team);
        let space = owner
            .create_space(template, SpaceKind::Group)
            .await
            .unwrap();
        owner.publish_space(&a.client, space).await.unwrap();
        name_successor(&a, space).await;
        a.say(space, "under the first key").await;
        let old = first.verifying_key();
        sdk::eventually(&owner, || async {
            owner.page_signed_by(space, old).await.unwrap()
        })
        .await;
        a.client.stop().await.unwrap();
        first.shutdown().await;

        // A server keeps the key that proves names when it changes the others, and its members go on
        // only then. They were enrolled by another log here.
        world.pki.kt_trust.vrf = BrokerKeys::from_seed(&world.env.seed, "rtk.broker.kt")
            .unwrap()
            .transparency_vrf();
        a.reopens(&world.pki).await;
        let owner = a.member.endpoint.clone();
        let change = world.change_keys(world.env.seed).await;
        let present = change.verify().unwrap().broker;
        let line = rtk_broker::KeyLine::new(vec![change.clone()]);
        owner.take_server_changes(old, line).await.unwrap();
        assert!(!owner.page_signed_by(space, present).await.unwrap());
        let changed = world.start(world.env.seed, None).await.unwrap();
        a.client = BrokerClient::start(
            owner.clone(),
            connector(&world.env, &world.pki, changed.local_addr()),
        );
        a.client.connected(sdk::WAIT).await.unwrap();
        a.say(space, "under the second key").await;
        sdk::eventually(&owner, || async {
            owner.page_signed_by(space, present).await.unwrap()
        })
        .await;
        a.client.register_endpoint_state().await.unwrap();
        a.client.stop().await.unwrap();
        changed.shutdown().await;

        // What the change itself left for this case would hide a missing fresh page.
        std::fs::remove_file(world.env.path("first").join("custody-pages.rce")).unwrap();
        let proposal = world.propose(space, SECOND).await.unwrap();
        assert!(proposal.custody_page.is_empty());
        moves(&world, &a, space, SECOND).await.shutdown().await;
        let moves = owner.moved_from_home(space).await.unwrap();
        assert_eq!(moves.len(), 1);
        let home = rtk_testkit::private_tempdir().unwrap();
        let custodian = custodian(home.path()).await;
        custodian.pin_feed(old).unwrap();
        custodian
            .follow_history(present, std::slice::from_ref(&change))
            .await
            .unwrap();
        assert_eq!(
            rtk_custodian::serve::answer_gate(&custodian, GateCall::Follow { space, moves }).await,
            GateAnswer::Done
        );
    });
}

async fn custodian(home: &std::path::Path) -> rtk_custodian::Custodian {
    use std::num::NonZeroUsize;
    let clock = Arc::new(rtk_env::SystemClock);
    rtk_custodian::Custodian::open(rtk_custodian::CustodianConfig {
        deployment_keys: None,
        verifier: None,
        store: rtk_custodian::StoreConfig::Sqlite(home.join("custodian.db")),
        key_store: Arc::new(rtk_crypto::MemoryKeyStore::new()),
        clock: clock.clone(),
        network: None,
        compute: Arc::new(
            rtk_crypto::ComputePool::new(NonZeroUsize::MIN, NonZeroUsize::new(16).unwrap())
                .unwrap(),
        ),
        conformance: rtk_custodian::ConformanceInput {
            issued_at: rtk_env::Clock::now(&*clock),
            facts: rtk_secrets::custody::Conformance {
                claimed: rtk_types::CustodianClass::Sc3,
                signed_build_statement: false,
                kt_digest_bound: false,
                every_construction_listed: false,
                reproducible_harness_pass: false,
                pinned_vendor_attestation: false,
                key_build_binding: false,
                attested_until: None,
            },
            build_digest: [7; 32],
            constructions: vec![],
        },
        cells: rtk_custodian::CellBackend::Unavailable,
        rng: Box::new(rtk_crypto::OsRng),
        bounds: rtk_types::SecurityBounds::default(),
        designations: Default::default(),
        reviewed_adapters: Default::default(),
    })
    .await
    .unwrap()
}

#[test]
fn one_missing_file_is_withheld_alone() {
    run_journey(|| async { files_part_ways(World::new().await, true).await });
}

#[test]
fn a_lost_server_key_withholds_every_file_and_no_message() {
    run_journey(|| async { files_part_ways(World::new().await, false).await });
}

#[test]
fn one_missing_file_is_withheld_alone_on_postgresql() {
    run_journey(|| async {
        if let Some(world) = postgres_world().await {
            files_part_ways(world, true).await;
        }
    });
}

/// §18.4 AT-SUC-11. One file is missing. Another one had ended by its own time and was swept
/// while its message lives. The last message was deleted with its file. The takeover goes on
/// with the rest, wherever it is interrupted.
/// The original and its copy move to the replacement one after the other. The person who made the
/// copy never comes back, and the only other reader of the copy has never seen the original's space.
#[test]
fn a_copy_ends_with_its_original_after_both_spaces_moved() {
    run_journey(|| copy_follows(Move::Together));
}

#[test]
fn a_copy_stays_when_the_former_key_is_lost() {
    run_journey(|| copy_follows(Move::KeyLost));
}

/// Two replacements took the spaces. The server of the copy asks the one its operator listed.
#[test]
fn a_copy_ends_with_its_original_at_another_replacement() {
    run_journey(|| copy_follows(Move::Apart));
}

/// The old key's word for the new one is beside the keys, and the server stopped before it reached
/// the stores. The reader follows from the lost server to the last key.
#[test]
fn a_copy_ends_after_its_server_stopped_between_two_key_changes() {
    run_journey(|| copy_follows(Move::Rekeyed));
}

#[derive(Clone, Copy, PartialEq)]
enum Move {
    Together,
    KeyLost,
    Apart,
    Rekeyed,
}

/// Every group of a lost server has its own members and its own vote (§18.4).
#[test]
fn every_group_of_a_lost_server_goes_on_at_one_replacement() {
    run_journey(groups_move_one_by_one);
}

/// The plan names the server by the key it had when the plan was published. The server is lost
/// before the members connect again.
#[test]
fn a_plan_that_names_an_old_key_still_moves_the_group() {
    run_journey(moves_under_a_changed_key);
}

async fn moves_under_a_changed_key() {
    use rtk_broker::cut::Cut;
    let world = World::new().await;
    let first = world.start(world.env.seed, None).await.unwrap();
    let mut a = Seat::new(&world.env, &world.pki, &first, 9321).await;
    let owner = a.member.endpoint.clone();
    let template = world.pki.template(rtk_policy::SpaceTemplate::Team);
    let space = owner
        .create_space(template, SpaceKind::Group)
        .await
        .unwrap();
    owner.publish_space(&a.client, space).await.unwrap();
    name_successor(&a, space).await;
    a.say(space, "before").await;
    a.client.register_endpoint_state().await.unwrap();
    a.client.stop().await.unwrap();
    first.shutdown().await;

    let dir = world.env.path("first");
    let stolen = tempfile::tempdir().unwrap();
    std::fs::copy(dir.join("broker.seed"), stolen.path().join("broker.seed")).unwrap();
    let change = |dir: &std::path::Path| {
        let keys = BrokerKeys::load_or_create(dir, "rtk.broker.kt").unwrap();
        let cut = Cut::new(keys.verifying_key(), Vec::new());
        keys.rotate(dir, None, None, &cut, world.pki.clock.now())
            .unwrap()
    };
    let old = change(&dir).verify().unwrap().previous;
    // The plan in its stores names its old key, and the server serves under the new one.
    let changed = world.start(world.env.seed, None).await.unwrap();
    assert_ne!(changed.verifying_key(), old);
    changed.shutdown().await;

    let honest = world.propose(space, SECOND).await.unwrap();
    assert_ne!(honest.previous, BrokerId::from_key(&old));
    // Independent witnesses alone tell two changes of one key apart, and nobody can show their
    // word any more. So the member's operator hands over the signed change.
    let unheard = owner.approve_succession(honest.clone(), None).await;
    assert_eq!(unheard.unwrap_err().outcome(), Outcome::PolicyInputStale);
    let line = BrokerKeys::load_or_create(&dir, "rtk.broker.kt")
        .unwrap()
        .line();
    owner.take_server_changes(old, line).await.unwrap();
    let asked = owner.approve_succession(honest.clone(), None).await;
    assert_eq!(asked.unwrap_err().outcome(), Outcome::CeremonyRequired);
    // Whoever kept the old key signs another change away from it, and a plan that follows it.
    let forged = change(stolen.path());
    let thief = forged.verify().unwrap().broker;
    let mut plan = honest;
    plan.previous = BrokerId::from_key(&thief);
    plan.changes = vec![rtk_broker::KeyLine::new(vec![forged])];
    let refused = owner.approve_succession(plan, None).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::Fenced);

    let second = moves(&world, &a, space, SECOND).await;
    a.connect(&world, space, second.local_addr()).await;
    let seq = a.say(space, "after").await;
    a.sees(space, seq, &["before", "after"]).await;
    a.client.stop().await.unwrap();
    second.shutdown().await;
}

async fn groups_move_one_by_one() {
    let world = World::new().await;
    let first = world.start(world.env.seed, None).await.unwrap();
    let mut a = Seat::new(&world.env, &world.pki, &first, 9311).await;
    let mut b = Seat::new(&world.env, &world.pki, &first, 9312).await;
    let mut groups = Vec::new();
    for owner in [&a, &b] {
        let endpoint = &owner.member.endpoint;
        let template = world.pki.template(rtk_policy::SpaceTemplate::Team);
        let space = endpoint
            .create_space(template, SpaceKind::Group)
            .await
            .unwrap();
        endpoint.publish_space(&owner.client, space).await.unwrap();
        name_successors_of(owner, space, &[SECOND, THIRD]).await;
        owner.say(space, "before").await;
        groups.push(space);
    }
    let [ours, theirs] = <[_; 2]>::try_from(groups).unwrap();
    for seat in [&a, &b] {
        seat.client.register_endpoint_state().await.unwrap();
        seat.client.stop().await.unwrap();
    }
    first.shutdown().await;

    // The second group's vote comes later. Until then it stays closed.
    let second = moves(&world, &a, ours, SECOND).await;
    a.connect(&world, ours, second.local_addr()).await;
    a.say(ours, "at the second").await;
    a.client.stop().await.unwrap();
    assert!(second.installed(theirs).await.is_err());
    second.shutdown().await;
    let second = moves(&world, &b, theirs, SECOND).await;
    a.connect(&world, ours, second.local_addr()).await;
    b.connect(&world, theirs, second.local_addr()).await;
    let seq = a.say(ours, "beside the others").await;
    a.sees(ours, seq, &["before", "at the second", "beside the others"])
        .await;
    b.say(theirs, "at the second").await;
    // Being served by the same replacement opens nobody else's group. An honest program doesn't even
    // ask, so this one is told that it takes part in that move. The server doesn't even open a session.
    b.client.stop().await.unwrap();
    let records = "main.sdk_records(kind, key, value)";
    let (of_a, of_b) = (&a.member.db, &b.member.db);
    let db = rusqlite::Connection::open(of_b).unwrap();
    db.execute("ATTACH ?1 AS other", [of_a.to_str().unwrap()])
        .unwrap();
    let taken = db.execute(
        &format!(
            "INSERT INTO {records} SELECT kind, key, value FROM other.sdk_records
             WHERE kind = 'succession-moves' AND key = ?1"
        ),
        [ours.as_bytes()],
    );
    assert_eq!(taken.unwrap(), 1);
    let snooping = BrokerClient::start_successor(
        b.member.endpoint.clone(),
        connector(&world.env, &world.pki, second.local_addr()),
        ours,
    );
    let mut status = snooping.status();
    let refused = status.wait_for(|status| {
        let stranger = Outcome::NotAdmitted;
        matches!(status, rtk_sdk::ClientStatus::Disconnected(Some(why)) if *why == stranger)
    });
    tokio::time::timeout(sdk::WAIT, refused)
        .await
        .unwrap()
        .unwrap();
    snooping.stop().await.unwrap();
    db.execute(
        "DELETE FROM main.sdk_records WHERE kind = 'succession-moves' AND key = ?1",
        [ours.as_bytes()],
    )
    .unwrap();
    drop(db);
    for seat in [&a, &b] {
        seat.client.stop().await.unwrap();
    }
    second.shutdown().await;

    // That server is lost, too. Both groups wait and move again, in the other order.
    let third = moves(&world, &b, theirs, THIRD).await;
    b.connect(&world, theirs, third.local_addr()).await;
    b.say(theirs, "at the third").await;
    b.client.stop().await.unwrap();
    third.shutdown().await;
    let returned = world.start(SECOND, None).await;
    assert_eq!(returned.err().unwrap().outcome(), Outcome::Fenced);
    let third = moves(&world, &a, ours, THIRD).await;
    a.connect(&world, ours, third.local_addr()).await;
    let seq = a.say(ours, "at the third").await;
    let said = [
        "before",
        "at the second",
        "beside the others",
        "at the third",
    ];
    a.sees(ours, seq, &said).await;
    a.client.stop().await.unwrap();
    third.shutdown().await;
}

/// The audit log is written from the journals from time to time, so a server that was lost may not
/// have come to a space yet. The move goes through, and the replacement adds what is lacking,
/// marked as recorded late. A log that was changed still stops the move (§18.4).
#[test]
fn a_replacement_completes_the_audit_log_of_the_lost_server() {
    run_journey(|| async {
        let world = World::new().await;
        let first = world.start(world.env.seed, None).await.unwrap();
        let mut a = Seat::new(&world.env, &world.pki, &first, 9341).await;
        let owner = a.member.endpoint.clone();
        let template = world.pki.template(rtk_policy::SpaceTemplate::Team);
        let space = owner
            .create_space(template, SpaceKind::Group)
            .await
            .unwrap();
        owner.publish_space(&a.client, space).await.unwrap();
        name_successor(&a, space).await;
        let before = a.say(space, "before").await;
        a.client.register_endpoint_state().await.unwrap();
        a.client.stop().await.unwrap();
        first.shutdown().await;

        let second = moves(&world, &a, space, SECOND).await;
        a.connect(&world, space, second.local_addr()).await;
        let after = a.say(space, "after").await;
        let records = second.audit_records(Scope::Space(space), 1).await.unwrap();
        let late = |seq| {
            let sent = records.iter().find_map(|record| {
                let record = record.verify(&second.verifying_key()).unwrap();
                let event: AuditEvent = rtk_codec::from_slice(record.entry.body()).unwrap();
                let named = matches!(event.subject, AuditSubject::Message(said) if said.seq == seq);
                (event.kind == AuditKind::Sent && named).then_some(event)
            });
            sent.expect("both messages are in the log")
                .recorded_after_move
        };
        assert!(late(before));
        assert!(!late(after));
        a.client.stop().await.unwrap();
        second.shutdown().await;
    });
}

#[test]
fn a_damaged_audit_log_stops_the_move() {
    run_journey(|| async {
        let world = World::new().await;
        let first = world.start(world.env.seed, None).await.unwrap();
        let a = Seat::new(&world.env, &world.pki, &first, 9342).await;
        let owner = a.member.endpoint.clone();
        let template = world.pki.template(rtk_policy::SpaceTemplate::Team);
        let space = owner
            .create_space(template, SpaceKind::Group)
            .await
            .unwrap();
        owner.publish_space(&a.client, space).await.unwrap();
        name_successor(&a, space).await;
        a.say(space, "in the log").await;
        let scope = Scope::Space(space);
        assert!(!first.audit_records(scope, 1).await.unwrap().is_empty());
        a.client.register_endpoint_state().await.unwrap();
        a.client.stop().await.unwrap();
        first.shutdown().await;

        let proposal = world.propose(space, SECOND).await.unwrap();
        let vote = a.vote(&proposal).await;
        let decision = Appointment {
            changes: Default::default(),
            continuity: None,
            statement: vote.statement.decision.clone(),
            votes: vec![vote],
        };
        let log = rusqlite::Connection::open(world.env.path("first").join("audit.db")).unwrap();
        let scope = rtk_codec::to_vec(&scope).unwrap();
        let taken: (i64, Vec<u8>, Vec<u8>) = log
            .query_row(
                "SELECT position,source,record FROM audit_records WHERE scope=?1 ORDER BY position DESC LIMIT 1",
                [&scope],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        log.execute(
            "DELETE FROM audit_records WHERE scope=?1 AND position=?2",
            rusqlite::params![scope, taken.0],
        )
        .unwrap();
        let refused = world.start(SECOND, Some(decision.clone())).await;
        assert!(matches!(
            refused.err().unwrap(),
            rtk_broker::BrokerError::Failed("missing or damaged signed space audit history")
        ));
        log.execute(
            "INSERT INTO audit_records(scope,position,source,record) VALUES(?1,?2,?3,?4)",
            rusqlite::params![scope, taken.0, taken.1, taken.2],
        )
        .unwrap();
        drop(log);
        let second = world.start(SECOND, Some(decision)).await.unwrap();
        second.installed(space).await.unwrap();
        second.shutdown().await;
    });
}

/// The later server signed the log of these stores. A group that stayed at the first one waits until
/// what the later one served has moved (§18.4).
#[test]
fn a_group_waits_for_the_one_that_a_later_server_served() {
    run_journey(|| async {
        use rtk_broker::{BrokerError, succession::HistoryGap};
        let world = World::new().await;
        let first = world.start(world.env.seed, None).await.unwrap();
        let mut seats = Vec::new();
        for seed in [9331, 9332] {
            let seat = Seat::new(&world.env, &world.pki, &first, seed).await;
            let endpoint = &seat.member.endpoint;
            let template = world.pki.template(rtk_policy::SpaceTemplate::Team);
            let space = endpoint
                .create_space(template, SpaceKind::Group)
                .await
                .unwrap();
            endpoint.publish_space(&seat.client, space).await.unwrap();
            name_successors_of(&seat, space, &[SECOND, THIRD]).await;
            seat.say(space, "before").await;
            seat.client.register_endpoint_state().await.unwrap();
            seat.client.stop().await.unwrap();
            seats.push((seat, space));
        }
        first.shutdown().await;
        let [(mut moved, ours), (mut stayed, theirs)] =
            <[_; 2]>::try_from(seats).unwrap_or_else(|_| panic!("two groups"));
        let second = moves(&world, &moved, ours, SECOND).await;
        second.shutdown().await;

        let proposal = world.propose(theirs, THIRD).await.unwrap();
        let vote = stayed.vote(&proposal).await;
        let decision = Appointment {
            changes: Default::default(),
            continuity: None,
            statement: vote.statement.decision.clone(),
            votes: vec![vote],
        };
        let early = world.start(THIRD, Some(decision.clone())).await;
        let early = early.err().unwrap();
        assert!(
            matches!(
                early,
                BrokerError::SuccessionHistory(HistoryGap::EarlierServer)
            ),
            "{early:?}"
        );
        moves(&world, &moved, ours, THIRD).await.shutdown().await;
        let third = world.start(THIRD, Some(decision.clone())).await.unwrap();
        let installed = third.installed(theirs).await.unwrap();
        stayed
            .member
            .endpoint
            .adopt_succession(proposal, decision, installed)
            .await
            .unwrap();
        for (seat, space) in [(&mut moved, ours), (&mut stayed, theirs)] {
            seat.connect(&world, space, third.local_addr()).await;
            let seq = seat.say(space, "after").await;
            seat.sees(space, seq, &["before", "after"]).await;
            seat.client.stop().await.unwrap();
        }
        third.shutdown().await;
    });
}

async fn copy_follows(kind: Move) {
    let predecessor = kind != Move::KeyLost;
    let mut world = World::new().await;
    let first = world.start(world.env.seed, None).await.unwrap();
    let mut author = Seat::new(&world.env, &world.pki, &first, 9265).await;
    let copier = Seat::new(&world.env, &world.pki, &first, 9266).await;
    let mut reader = Seat::new(&world.env, &world.pki, &first, 9267).await;
    let mut spaces = Vec::new();
    for owner in [&author, &reader] {
        let endpoint = &owner.member.endpoint;
        let template = world.pki.template(rtk_policy::SpaceTemplate::Team);
        let space = endpoint
            .create_space(template, SpaceKind::Group)
            .await
            .unwrap();
        endpoint.publish_space(&owner.client, space).await.unwrap();
        sdk::introduce(&owner.member, &copier.member).await;
        joins(owner, &copier, space).await;
        name_successors_of(owner, space, &[SECOND, THIRD]).await;
        spaces.push(space);
    }
    let [source, destination] = <[_; 2]>::try_from(spaces).unwrap();
    let (original, copy) = copies(&world.pki, &author, &copier, &reader, source, destination).await;
    at_rest(&[&author, &copier], source).await;
    at_rest(&[&reader, &copier], destination).await;
    for seat in [&author, &copier, &reader] {
        seat.client.register_endpoint_state().await.unwrap();
        seat.client.stop().await.unwrap();
    }
    first.shutdown().await;
    if !predecessor {
        std::fs::remove_file(world.env.path("first/broker.seed")).unwrap();
    }

    // The spaces move one after the other. The reader of the copy never belonged to the
    // original's space.
    let copy_stores = (kind == Move::Apart).then(|| world.copied());
    let mut second = moves(&world, &author, source, SECOND).await;
    let mut third = None;
    if let Some((primary, [authority, evidence])) = copy_stores {
        world.state = "other";
        (world.primary, world.authority, world.evidence) = (primary, authority, evidence);
        let asked = second.local_addr();
        world.replacements = vec![rtk_broker::LogSource {
            origin: format!("https://{asked}"),
            ca: world.env.ca.cert_der().as_ref().to_vec(),
            addresses: vec![asked.ip()],
        }];
        third = Some(moves(&world, &reader, destination, THIRD).await);
    } else {
        second.shutdown().await;
        second = moves(&world, &reader, destination, SECOND).await;
    }
    if kind == Move::Rekeyed {
        let appointed = second.verifying_key();
        second.shutdown().await;
        for _ in 0..2 {
            world.change_keys(SECOND).await;
        }
        second = world.start(SECOND, None).await.unwrap();
        assert_ne!(second.verifying_key(), appointed);
        let line =
            BrokerKeys::load_or_create(&world.env.path("first/sequencer-2"), "rtk.broker.kt")
                .unwrap()
                .line();
        for seat in [&author, &reader] {
            let endpoint = &seat.member.endpoint;
            endpoint
                .take_server_changes(appointed, line.clone())
                .await
                .unwrap();
        }
    }
    author.connect(&world, source, second.local_addr()).await;
    let burn = author.member.endpoint.request_burn(original).await.unwrap();
    author.client.burn(burn).await.unwrap();
    // The first question about a copy is due by now.
    world.clock.set(120_000);
    let holder = third.as_ref().unwrap_or(&second).local_addr();
    reader.connect(&world, destination, holder).await;
    let holds = &reader.member.endpoint;
    if predecessor {
        // The copy has a file of its own, which moved with the copy's space.
        let read = holds.read_attachment(copy, 0, 4096, &reader.client).await;
        assert_eq!(read.unwrap().as_slice(), COPIED);
        sdk::eventually(holds, || async {
            reader.client.burn_copies().await.unwrap();
            holds.projection_manifest(copy).await.is_err()
        })
        .await;
        assert_eq!(
            holds.projection_manifest(copy).await.unwrap_err().outcome(),
            Outcome::TargetBurned
        );
        let read = holds.read_attachment(copy, 0, 4096, &reader.client).await;
        assert_eq!(read.unwrap_err().outcome(), Outcome::TargetBurned);
    } else {
        // Nobody vouches for the replacement, so its word alone deletes nothing.
        assert_eq!(reader.client.burn_copies().await.unwrap(), 0);
        holds.projection_manifest(copy).await.unwrap();
    }
    assert_eq!(
        holds.space_info(source).await.unwrap_err().outcome(),
        Outcome::NotFound
    );
    for seat in [author, reader] {
        seat.client.stop().await.unwrap();
    }
    second.shutdown().await;
    if let Some(third) = third {
        third.shutdown().await;
    }
}

/// PRD §8.6, §18.4. A message that burned once everybody had read it leaves only its number and link.
/// The receipts it burned by are gone from the server too, and both members still find its whole
/// record in order when another server takes over.
#[test]
fn the_receipts_of_a_reduced_deletion_are_accounted_for_at_the_move() {
    run_journey(|| receipts_reduced(false));
}

/// The same with a server that was restored from before the message (§19).
#[test]
fn the_receipts_of_a_reduced_deletion_are_accounted_for_after_a_restore() {
    run_journey(|| receipts_reduced(true));
}

/// The receipts that the log of `space` publishes.
async fn published(primary: &SqlitePrimaryStore, space: SpaceId) -> Vec<rtk_proto::Receipts> {
    let log = primary.read_space_from(space, Seq(1), 4096).await.unwrap();
    log.iter()
        .filter_map(
            |item| match rtk_broker::wire::LogRecord::decode(&item.ciphertext).unwrap() {
                rtk_broker::wire::LogRecord::Notice(notice) => match notice.notice {
                    rtk_broker::wire::Notice::Acknowledged {
                        acknowledgments, ..
                    } => Some(rtk_proto::Receipts {
                        receipts: acknowledgments,
                    }),
                    _ => None,
                },
                _ => None,
            },
        )
        .collect()
}

async fn receipts_reduced(restored: bool) {
    let mut world = World::new().await;
    let first = world.start(world.env.seed, None).await.unwrap();
    let mut a = Seat::new(&world.env, &world.pki, &first, 9271).await;
    let mut b = Seat::new(&world.env, &world.pki, &first, 9272).await;
    sdk::introduce(&a.member, &b.member).await;
    let owner = &a.member.endpoint;
    let template = world.pki.template(rtk_policy::SpaceTemplate::Team);
    let space = owner
        .create_space(template, SpaceKind::Group)
        .await
        .unwrap();
    owner.publish_space(&a.client, space).await.unwrap();
    joins(&a, &b, space).await;
    // Both have to agree to the move, so both check the whole record.
    let role = rtk_sdk::RoleWrite {
        role: "deputy".into(),
        expected: Generation(0),
        rights: [rtk_policy::Right::new("space:admin").unwrap()].into(),
        constraints: Default::default(),
        holders: [b.member.principal].into(),
        parents: Vec::new(),
        expires: None,
        reason: "second administrator".into(),
        stop: Default::default(),
    };
    let id = owner
        .write_role(space, role, rtk_sdk::RoleMutation::Create)
        .await
        .unwrap();
    let seq = a.client.wait_accepted(id, sdk::WAIT).await.unwrap();
    a.sees(space, seq, &[]).await;
    let change = rtk_sdk::space_management::PolicyChange {
        retention_options: Some(rtk_sdk::space_management::RetentionOptions {
            allowed_triggers: [rtk_sdk::space_management::TriggerKind::AfterAck].into(),
            compact_tombstones: true,
            force_mls_update: false,
            reporting: true,
        }),
        ..Default::default()
    };
    let generation = owner.space_info(space).await.unwrap().policy_generation;
    let changed = owner.change_space_policy(space, generation, change).await;
    let seq = a.client.wait_accepted(changed.unwrap().0, sdk::WAIT).await;
    a.sees(space, seq.unwrap(), &[]).await;
    name_successor(&a, space).await;
    let kept = a.say(space, "stays").await;
    b.sees(space, kept, &["stays"]).await;
    let older = common::older_primary(&world.env).await;

    let thread = owner.space_info(space).await.unwrap().main_thread;
    let text = rtk_proto::TextPayload {
        text: "burns once it is read".into(),
        supersedes: None,
    };
    let mut compose = rtk_sdk::Compose::new(space, thread, rtk_proto::Payload::Text(text));
    compose.burn = Some(rtk_proto::HeaderBurnClass {
        triggers: rtk_types::BurnClass::new([rtk_types::BurnTrigger::AfterAck]),
        hide_until_floor: false,
    });
    let id = owner.send(compose).await.unwrap();
    a.client.wait_accepted(id, sdk::WAIT).await.unwrap();
    let gone = owner.sent_ref(id).await.unwrap();
    let reader = &b.member.endpoint;
    sdk::eventually(reader, || async { reader.body(gone).await.is_ok() }).await;
    reader.acknowledge(gone).await.unwrap();
    b.client.flush();
    for seat in [&a, &b] {
        let endpoint = &seat.member.endpoint;
        sdk::eventually(endpoint, || async {
            seat.client.synchronize_burns().await.unwrap();
            endpoint.erasure(gone).await.unwrap() != rtk_sdk::Erasure::Held
        })
        .await;
    }
    let told = published(&world.primary, space).await;
    let [told] = &told[..] else {
        panic!("the log publishes what the deletion follows from: {told:?}")
    };
    let [receipt] = &told.receipts[..] else {
        panic!("one other device read it: {told:?}")
    };
    let receipt = rtk_codec::to_vec(receipt).unwrap();

    sdk::eventually(owner, || async {
        for seat in [&a, &b] {
            seat.client.agree_to_compact().await.unwrap();
        }
        published(&world.primary, space).await.is_empty()
    })
    .await;
    let main = Stores::main(&world.env);
    let held = [common::SqlParam::Bytes(receipt)];
    for (what, sql) in [
        (
            "log",
            "SELECT count(*) FROM space_log WHERE instr(ciphertext,$1)>0",
        ),
        (
            "receipts",
            "SELECT count(*) FROM receipts WHERE instr(value,$1)>0",
        ),
    ] {
        let found = world
            .env
            .query_count_in(&main, common::Db::Primary, sql, &held);
        assert_eq!(found.await, 0, "{what}");
    }
    let end = async |seat: &Seat| {
        let info = seat.member.endpoint.space_info(space).await.unwrap();
        info.cursor
    };
    let log = world.primary.read_space_from(space, Seq(1), 4096).await;
    let last = log.unwrap().last().unwrap().seq;
    for seat in [&a, &b] {
        seat.client.synchronize_burns().await.unwrap();
        sdk::eventually(&seat.member.endpoint, || async { end(seat).await >= last }).await;
        seat.client.register_endpoint_state().await.unwrap();
        seat.client.stop().await.unwrap();
    }
    first.shutdown().await;
    if restored {
        world.primary = SqlitePrimaryStore::open(world.env.path(&older.primary)).unwrap();
        let again = world.start(world.env.seed, None).await.unwrap();
        assert!(
            again.restore_report().closed_spaces.is_empty(),
            "nothing is missing"
        );
        again.shutdown().await;
        assert!(published(&world.primary, space).await.is_empty());
    }

    let proposal = world.propose(space, SECOND).await.unwrap();
    let votes = vec![a.vote(&proposal).await, b.vote(&proposal).await];
    let decision = Appointment {
        changes: Default::default(),
        continuity: None,
        statement: votes[0].statement.decision.clone(),
        votes,
    };
    let second = world.start(SECOND, Some(decision.clone())).await.unwrap();
    let installed = second.installed(space).await.unwrap();
    for seat in [&mut a, &mut b] {
        let endpoint = &seat.member.endpoint;
        endpoint
            .adopt_succession(proposal.clone(), decision.clone(), installed.clone())
            .await
            .unwrap();
        seat.connect(&world, space, second.local_addr()).await;
    }
    let seq = a.say(space, "goes on").await;
    b.sees(space, seq, &["stays", "goes on"]).await;
    for seat in [a, b] {
        seat.client.stop().await.unwrap();
    }
    second.shutdown().await;
}

const COPIED: &[u8] = b"the file of the original";

/// Move `space` to the server of `seed` with the vote of its only administrator.
async fn moves<P: JournalApplier + Clone + 'static, J: JournalStore + Clone + 'static>(
    world: &World<P, J>,
    owner: &Seat,
    space: SpaceId,
    seed: [u8; 32],
) -> Broker<P, J> {
    let proposal = world.propose(space, seed).await.unwrap();
    let vote = owner.vote(&proposal).await;
    let decision = Appointment {
        changes: Default::default(),
        continuity: None,
        statement: vote.statement.decision.clone(),
        votes: vec![vote],
    };
    let server = world.start(seed, Some(decision.clone())).await.unwrap();
    let installed = server.installed(space).await.unwrap();
    owner
        .member
        .endpoint
        .adopt_succession(proposal, decision, installed)
        .await
        .unwrap();
    server
}

/// `copier` posts a message of `author` in the space of `reader`, with the author's leave.
async fn copies(
    pki: &sdk::Pki,
    author: &Seat,
    copier: &Seat,
    reader: &Seat,
    source: SpaceId,
    destination: SpaceId,
) -> (rtk_types::MessageRef, rtk_types::MessageRef) {
    use rtk_types::DurationMs;
    let (from, by) = (&author.member.endpoint, &copier.member.endpoint);
    let thread = from.space_info(source).await.unwrap().main_thread;
    let mut compose = rtk_sdk::Compose::new(
        source,
        thread,
        rtk_proto::Payload::Text(rtk_proto::TextPayload {
            text: "the original".into(),
            supersedes: None,
        }),
    );
    compose.derivative_policy.cross_post = rtk_proto::DerivativeValue::Allow;
    let file = from
        .prepare_attachment(
            source,
            std::io::Cursor::new(COPIED.to_vec()),
            "copied.txt".into(),
            "text/plain".into(),
            4096,
            &author.client,
        )
        .await
        .unwrap();
    compose.attachments.push(file);
    let said = from.send(compose).await.unwrap();
    author.client.wait_accepted(said, sdk::WAIT).await.unwrap();
    let original = from.sent_ref(said).await.unwrap();
    let consent = from.publish_derivative_consent(source, rtk_proto::DerivativeValue::Allow);
    let consent = consent.await.unwrap();
    author
        .client
        .wait_accepted(consent, sdk::WAIT)
        .await
        .unwrap();
    let declassify = rtk_policy::Right::new("declassify").unwrap();
    let audience: std::collections::BTreeSet<_> =
        [copier.member.principal, reader.member.principal].into();
    let rights = [
        "read",
        "send",
        "claim",
        "approval:sign",
        "approval:verify",
        "declassify",
    ];
    let granted = from
        .publish_authority(
            source,
            copier.member.principal,
            rtk_sdk::AuthorityRules {
                rights: Some(
                    rights
                        .map(|right| rtk_policy::Right::new(right).unwrap())
                        .into(),
                ),
                export_grants: vec![rtk_sdk::ExportGrant {
                    right: declassify.clone(),
                    source_thread: Some(thread),
                    destination,
                    audience: audience.clone(),
                    issued_at: pki.now(),
                    expiry: pki.now().saturating_add(DurationMs::from_mins(10)),
                }],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    author
        .client
        .wait_accepted(granted, sdk::WAIT)
        .await
        .unwrap();
    let selection = rtk_sdk::ExportSelection {
        separate_export: false,
        sources: vec![original],
        destination,
        thread: by.space_info(destination).await.unwrap().main_thread,
        selection_rule: "explicit message selection".into(),
        audience,
        projection: false,
    };
    let capability = from
        .grant_capability(
            source,
            from.device_key(),
            [declassify].into(),
            DurationMs::from_mins(10),
        )
        .await
        .unwrap();
    let (asked, request) = from
        .request(rtk_sdk::RequestSpec {
            space: source,
            thread,
            op: "cross-post".into(),
            args: rtk_codec::to_vec(&selection).unwrap(),
            capability,
            deadline: pki.now().saturating_add(DurationMs::from_mins(10)),
            parent: None,
            audience: rtk_proto::Audience::ThreadSubscribers,
            wake: rtk_types::WakeLevel::None,
            wake_targets: Default::default(),
        })
        .await
        .unwrap();
    let seq = author.client.wait_accepted(asked, sdk::WAIT).await.unwrap();
    sdk::eventually(by, || async {
        by.space_info(source).await.unwrap().cursor >= seq
    })
    .await;
    let system = by
        .export_system_with_blobs(selection, 4096, &copier.client)
        .await
        .unwrap();
    let runner = rtk_sdk::EffectRunner::new(by.clone());
    runner
        .claim(&copier.client, source, request, Generation(1))
        .await
        .unwrap();
    let unasked = runner.run(&copier.client, source, request, &system).await;
    assert_eq!(unasked.unwrap_err().outcome(), Outcome::PolicyDenied);
    let until = pki.now().saturating_add(DurationMs::from_mins(10));
    let ask = by.approval_request(source, request).await.unwrap();
    let approve = rtk_proto::ApprovalDecision::Approve;
    let refused = by.approve(ask, approve, until).await.unwrap_err();
    let SdkError::CeremonyRequired(proposal) = refused else {
        panic!("a person must confirm the copy: {refused:?}")
    };
    let rendered = by.proposal(proposal).await.unwrap();
    let yes = by
        .confirm_proposal(
            rendered.proposal,
            CeremonyDecision::Confirm,
            CeremonyChannel::SeparateDevice,
        )
        .await
        .unwrap();
    let approved = by.approve_with_ceremony(proposal, yes).await.unwrap();
    copier
        .client
        .wait_accepted(approved, sdk::WAIT)
        .await
        .unwrap();
    let done = runner.run(&copier.client, source, request, &system).await;
    let rtk_sdk::EffectOutcome::Done { response, .. } = done.unwrap() else {
        panic!("the copy must be posted")
    };
    let posted: rtk_sdk::OutboxId = rtk_codec::from_slice(&response.body).unwrap();
    copier
        .client
        .wait_accepted(posted, sdk::WAIT)
        .await
        .unwrap();
    let copy = by.sent_ref(posted).await.unwrap();
    let holds = &reader.member.endpoint;
    sdk::eventually(holds, || async {
        holds.projection_manifest(copy).await.is_ok()
    })
    .await;
    (original, copy)
}

async fn files_part_ways<P: JournalApplier + Clone + 'static, J: JournalStore + Clone + 'static>(
    world: World<P, J>,
    predecessor: bool,
) {
    let env = &world.env;
    let first = world.start(env.seed, None).await.unwrap();
    let mut a = Seat::new(env, &world.pki, &first, 9264).await;
    let space = a
        .member
        .endpoint
        .create_space(
            world.pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    a.member
        .endpoint
        .publish_space(&a.client, space)
        .await
        .unwrap();
    a.client.register_endpoint_state().await.unwrap();
    name_successor(&a, space).await;
    let hex = data_encoding::HEXLOWER;
    let folders = env.path("first/blobs").join(hex.encode(space.as_bytes()));
    let mut kept = Vec::new();
    for files in [&["kept", "lost", "timed"][..], &["deleted"]] {
        let owner = &a.member.endpoint;
        let mut compose = rtk_sdk::Compose::new(
            space,
            owner.space_info(space).await.unwrap().main_thread,
            rtk_proto::Payload::Text(rtk_proto::TextPayload {
                text: files[0].into(),
                supersedes: None,
            }),
        );
        let mut paths = Vec::new();
        for name in files {
            let mut file = owner
                .prepare_attachment(
                    space,
                    std::io::Cursor::new(name.as_bytes().to_vec()),
                    format!("{name}.txt"),
                    "text/plain".into(),
                    4096,
                    &a.client,
                )
                .await
                .unwrap();
            paths.push(folders.join(hex.encode(&file.info().ciphertext_hash)));
            if *name == "timed" {
                file = file
                    .expire_after(rtk_types::DurationMs::from_mins(1))
                    .unwrap();
            }
            compose.attachments.push(file);
        }
        let id = owner.send(compose).await.unwrap();
        let seq = a.client.wait_accepted(id, sdk::WAIT).await.unwrap();
        sdk::eventually(owner, || async {
            owner.space_info(space).await.unwrap().cursor >= seq
        })
        .await;
        kept.push((owner.sent_ref(id).await.unwrap(), paths));
    }
    let [(message, files), (last, deleted)] = <[_; 2]>::try_from(kept).unwrap();
    let burn = a.member.endpoint.request_burn(last).await.unwrap();
    a.client.burn(burn).await.unwrap();
    a.client.synchronize_burns().await.unwrap();
    // This one is uploaded, and its message waits for the server that takes over.
    let owner = &a.member.endpoint;
    let upload = std::io::Cursor::new(b"left behind".to_vec());
    let (name, media) = ("left.txt".into(), "text/plain".into());
    let left = owner
        .prepare_attachment(space, upload, name, media, 4096, &a.client)
        .await
        .unwrap();
    a.client.stop().await.unwrap();
    let mut compose = rtk_sdk::Compose::new(
        space,
        owner.space_info(space).await.unwrap().main_thread,
        rtk_proto::Payload::Text(rtk_proto::TextPayload {
            text: "waits".into(),
            supersedes: None,
        }),
    );
    compose.attachments.push(left);
    let waits = owner.send(compose).await.unwrap();
    first.shutdown().await;
    // The next start of the old server sweeps what has ended.
    world.clock.set(120_000);
    let swept = world.start(env.seed, None).await.unwrap();
    tokio::time::timeout(sdk::WAIT, async {
        while files[2].exists() || deleted[0].exists() {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the old server removed the ended files");
    swept.shutdown().await;
    std::fs::remove_dir_all(&files[1]).unwrap();
    assert!(files[0].exists());
    if !predecessor {
        std::fs::remove_file(env.path("first/broker.seed")).unwrap();
    }

    let proposal = world.propose(space, SECOND).await.unwrap();
    let vote = a.vote(&proposal).await;
    let decision = Appointment {
        changes: Default::default(),
        continuity: None,
        statement: vote.statement.decision.clone(),
        votes: vec![vote],
    };
    for point in [
        "succession.after_primary",
        "succession.after_authority_fence",
        "succession.after_evidence_fence",
        // Its entry is in the journal, so the next start applies it and goes on with the files.
        "journal.after_domain_write",
        "succession.after_files",
    ] {
        failpoints::set(point, Action::Error);
        let stopped = world.start(SECOND, Some(decision.clone())).await;
        failpoints::remove(point);
        assert!(stopped.is_err(), "{point}");
        // Neither what travels nor what the new server keeps names a file.
        for (table, column) in [("space_log", "ciphertext"), ("registers", "value")] {
            let present = match env.backend {
                Backend::Sqlite => format!("instr({column},$1)>0"),
                Backend::Postgres => format!("position($1::bytea in {column})>0"),
            };
            let sql = format!("SELECT count(*) FROM {table} WHERE {present}");
            let name = files[0].file_name().unwrap().to_str().unwrap();
            let hash = hex.decode(name.as_bytes()).unwrap();
            let found = env
                .query_count_in(
                    &Stores::main(env),
                    common::Db::Primary,
                    &sql,
                    &[common::SqlParam::Bytes(hash)],
                )
                .await;
            assert_eq!(found, 0, "{point} {table}");
        }
    }
    let mut second = world.start(SECOND, Some(decision.clone())).await.unwrap();
    a.member
        .endpoint
        .adopt_succession(proposal, decision, second.installed(space).await.unwrap())
        .await
        .unwrap();
    // The first file stays while its folder does. Then it is reported as well, and still
    // neither the server nor the messages are held up.
    for (round, withheld, missing) in [(0, 1, 1), (1, 1, 1), (2, 2, 2)] {
        let withheld = if predecessor { withheld } else { 2 };
        let missing = if predecessor { missing } else { 1 };
        if round > 0 {
            a.client.stop().await.unwrap();
            second.shutdown().await;
            if round == 2 && predecessor {
                std::fs::remove_dir_all(&files[0]).unwrap();
            }
            second = world.start(SECOND, None).await.unwrap();
        }
        a.connect(&world, space, second.local_addr()).await;
        let owner = &a.member.endpoint;
        let lost = owner.lost_files(space).await.unwrap().unwrap();
        assert_eq!(
            (lost.withheld, lost.missing),
            (withheld, missing),
            "{round}"
        );
        for (index, text) in [b"kept".as_slice(), b"lost", b"timed"].iter().enumerate() {
            let read = owner.read_attachment(message, index, 4096, &a.client).await;
            if index == 0 && predecessor && round < 2 {
                assert_eq!(read.unwrap().as_slice(), *text);
                continue;
            }
            let error = read.unwrap_err();
            if index == 2 {
                assert_eq!(error.outcome(), Outcome::TargetBurned);
            } else {
                assert_eq!(error.outcome(), Outcome::NotFound);
                assert!(error.explanation().unwrap().contains("share it again"));
            }
        }
        let rtk_proto::Payload::Text(text) = owner.body(message).await.unwrap().payload else {
            panic!("the message itself moved")
        };
        assert_eq!(text.text, "kept");
    }
    let refused = a.client.wait_accepted(waits, sdk::WAIT).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyDenied);
    let why = refused.explanation().unwrap();
    assert!(why.contains("Attach the file again"), "{why}");
    a.say(space, "the conversation goes on").await;
    a.client.stop().await.unwrap();
    second.shutdown().await;
}

#[test]
fn no_intact_offer_or_installation_after_a_restore_closed_the_space() {
    run_journey(|| async {
        let mut world = World::new().await;
        let first = world.start(world.env.seed, None).await.unwrap();
        let a = Seat::new(&world.env, &world.pki, &first, 9262).await;
        let owner = &a.member.endpoint;
        let space = owner
            .create_space(
                world.pki.template(rtk_policy::SpaceTemplate::Team),
                SpaceKind::Group,
            )
            .await
            .unwrap();
        owner.publish_space(&a.client, space).await.unwrap();
        a.client.register_endpoint_state().await.unwrap();
        name_successor(&a, space).await;
        let seq = a.say(space, "before backup").await;
        a.sees(space, seq, &["before backup"]).await;
        let older = common::older_primary(&world.env).await;
        let lost = a.say(space, "missing from backup").await;
        let end = rtk_broker::wire::RevokeSubmit {
            id: rtk_proto::RevocationId::from_bytes([8; 16]),
            target: rtk_proto::RevocationTarget::Secret {
                space,
                handle: rtk_types::SecretHandleId::from_bytes([7; 16]),
            },
            compromised_since: None,
            requested_at: owner.now(),
        };
        let answer: rtk_broker::wire::SecretRevocationAck =
            a.client.request(&end, sdk::WAIT).await.unwrap();
        assert!(matches!(
            answer,
            rtk_broker::wire::SecretRevocationAck::Committed { .. }
        ));
        sdk::eventually(owner, || async {
            owner.space_info(space).await.unwrap().cursor > lost
        })
        .await;
        a.client.stop().await.unwrap();
        first.shutdown().await;
        let proposal = world.propose(space, SECOND).await.unwrap();
        let vote = a.vote(&proposal).await;
        let decision = Appointment {
            changes: Default::default(),
            continuity: None,
            statement: vote.statement.decision.clone(),
            votes: vec![vote],
        };
        // The journals still have the revocation, but no record that
        // could reconstruct the intervening ordinary message.
        world.primary = SqlitePrimaryStore::open(world.env.path(&older.primary)).unwrap();
        let failed = world.start(SECOND, Some(decision)).await.err().unwrap();
        assert_eq!(failed.outcome(), Outcome::BrokerRecordRegressed);
        assert_eq!(
            world.propose(space, SECOND).await.unwrap_err().outcome(),
            Outcome::BrokerRecordRegressed
        );
    });
}

#[test]
fn conflicts_before_and_after_voting() {
    run_journey(|| async {
        conflict_at_vote(false, false).await;
        conflict_at_vote(true, false).await;
        conflict_at_vote(true, true).await;
    });
}

#[test]
fn interrupted_removal_after_succession() {
    run_journey(|| interrupted_removal(false));
}

#[test]
fn unanswered_removal_at_the_inspected_tip_survives_once() {
    run_journey(|| interrupted_removal(true));
}

#[test]
fn old_anchors_and_renewed_agreements() {
    run_journey(|| long_tail(false));
}

#[test]
fn a_subscription_comparison_and_erasure_update_may_follow_the_anchor() {
    run_journey(|| long_tail(true));
}

/// §18.4 counts administrators at the fenced decision. Expiry on
/// opposite sides of that lock must give opposite answers on restart.
#[test]
fn administrator_expires_before_transfer() {
    run_journey(|| temporary_administrator(true));
}

#[test]
fn administrator_expires_after_transfer() {
    run_journey(|| temporary_administrator(false));
}

#[test]
fn postgres_direct_space_transfer() {
    run_journey(|| postgres_journey(false));
}

#[test]
fn postgres_pending_transfer_requires_quorum() {
    run_journey(|| postgres_journey(true));
}

async fn name_successor(a: &Seat, space: SpaceId) {
    name_successors_of(a, space, &[SECOND]).await;
}

async fn name_successors_of(a: &Seat, space: SpaceId, seeds: &[[u8; 32]]) {
    let owner = &a.member.endpoint;
    let successors = seeds
        .iter()
        .map(|seed| {
            BrokerKeys::from_seed(seed, "rtk.broker.kt")
                .unwrap()
                .broker_id()
        })
        .collect();
    let (id, _) = owner
        .change_space_policy(
            space,
            owner.space_info(space).await.unwrap().policy_generation,
            rtk_sdk::space_management::PolicyChange {
                successors: Some(successors),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let seq = a.client.wait_accepted(id, sdk::WAIT).await.unwrap();
    sdk::eventually(owner, || async {
        owner.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    owner
        .publish_managed_policy(&a.client, space)
        .await
        .unwrap();
}

async fn linked_members(
    world: &World<SqlitePrimaryStore, SqliteJournalStore>,
    first: &Broker<SqlitePrimaryStore, SqliteJournalStore>,
) -> (Seat, Vec<Seat>, SpaceId) {
    let pki = &world.pki;
    let a = Seat::new(&world.env, pki, first, 9271).await;
    let mut desk = sdk::Member::enroll(pki, 9272, rtk_proto::PrincipalKind::Human).await;
    let phone = desk.link_device(pki, 9273).await;
    let mut entry = common::kt_entry_of(
        desk.principal,
        &desk.facts.credential,
        &desk
            .facts
            .chain
            .iter()
            .map(|cert| &cert.certificate)
            .collect::<Vec<_>>(),
    );
    entry
        .controller_set
        .clone_from(&desk.facts.credential.statement.controller_set);
    first
        .kt_append(
            rtk_kt::LookupIdentifier::Principal(desk.principal),
            entry,
            pki.now(),
        )
        .await
        .unwrap();
    sdk::introduce(&desk, &phone).await;
    let mut other = Vec::new();
    for member in [desk, phone] {
        sdk::introduce(&a.member, &member).await;
        verifies_release(&member, pki).await;
        let client = BrokerClient::start_bootstrap(
            member.endpoint.clone(),
            connector(&world.env, pki, first.local_addr()),
        );
        client.connected(sdk::WAIT).await.unwrap();
        other.push(Seat { member, client });
    }
    let e = a.member.endpoint.clone();
    let space = e
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    e.publish_space(&a.client, space).await.unwrap();
    for seat in &other {
        joins(&a, seat, space).await;
    }
    (a, other, space)
}

/// The second administrator has two enrolled leaves. Only one can vote
/// while both are active. After its journaled retirement, the other votes.
#[test]
fn an_administrators_replacement_leaf_can_vote_once() {
    run_journey(|| async {
        use rtk_identity::{DeviceSetChange, DeviceSetRemoval, IdentityRecord};
        let world = World::new().await;
        let first = world.start(world.env.seed, None).await.unwrap();
        let (a, mut other, space) = linked_members(&world, &first).await;
        let home = &other[0];
        let linked = home.member.facts.chain.last().unwrap().clone();
        home.member
            .endpoint
            .submit_identity_record(
                &home.client,
                IdentityRecord::DeviceSet(DeviceSetChange::Admitted {
                    proof: linked.proof,
                    certificate: linked.certificate,
                    signer: linked.signer,
                }),
            )
            .await
            .unwrap();
        let principal = home.member.principal;
        let role = rtk_sdk::RoleWrite {
            role: "deputy".into(),
            expected: Generation(0),
            rights: [rtk_policy::Right::new("space:admin").unwrap()].into(),
            constraints: Default::default(),
            holders: [principal].into(),
            parents: Vec::new(),
            expires: None,
            reason: "second voter".into(),
            stop: Default::default(),
        };
        let e = &a.member.endpoint;
        let id = e
            .write_role(space, role, rtk_sdk::RoleMutation::Create)
            .await
            .unwrap();
        a.client.wait_accepted(id, sdk::WAIT).await.unwrap();
        name_successor(&a, space).await;
        let mark = a.say(space, "before replacement").await;
        for seat in &other {
            seat.sees(space, mark, &["before replacement"]).await;
        }
        other.sort_by_key(|seat| seat.member.device);
        let old = other.remove(0);
        let mut new = other.remove(0);
        let initial = world.propose(space, SECOND).await.unwrap();
        assert!(matches!(
            new.member.endpoint.approve_succession(initial, None).await,
            Err(SdkError::SuccessionHistory(
                rtk_broker::succession::HistoryGap::VotingDevice { .. }
            ))
        ));
        old.client.stop().await.unwrap();
        let id = e
            .remove_member_device(space, principal, old.member.device)
            .await
            .unwrap();
        let seq = a.client.wait_accepted(id, sdk::WAIT).await.unwrap();
        new.sees(space, seq, &["before replacement"]).await;
        assert_eq!(
            world.propose(space, SECOND).await.unwrap_err().outcome(),
            Outcome::Fenced
        );
        let signer = new
            .member
            .keystore
            .signing_key(rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap();
        new.member
            .endpoint
            .submit_identity_record(
                &new.client,
                IdentityRecord::DeviceSet(DeviceSetChange::Removed {
                    removal: rtk_proto::Signed::sign(
                        DeviceSetRemoval {
                            ground: None,
                            principal,
                            device: old.member.device,
                            removed_at: world.pki.now(),
                        },
                        &signer,
                    )
                    .unwrap(),
                    signer: signer.verifying_key(),
                }),
            )
            .await
            .unwrap();
        let tip = a.say(space, "retired").await;
        new.sees(space, tip, &["before replacement", "retired"])
            .await;
        at_rest(&[&a, &new], space).await;
        new.client.stop().await.unwrap();
        a.client.stop().await.unwrap();
        first.shutdown().await;
        let proposal = world.propose(space, SECOND).await.unwrap();
        let votes = vec![a.vote(&proposal).await, new.vote(&proposal).await];
        let decision = Appointment {
            changes: Default::default(),
            continuity: None,
            statement: votes[0].statement.decision.clone(),
            votes,
        };
        let second = world.start(SECOND, Some(decision.clone())).await.unwrap();
        let installed = second.installed(space).await.unwrap();
        new.member
            .endpoint
            .adopt_succession(proposal, decision, installed)
            .await
            .unwrap();
        new.connect(&world, space, second.local_addr()).await;
        assert!(new.say(space, "from the replacement").await > tip);
        new.client.stop().await.unwrap();
        second.shutdown().await;
    });
}

/// PRD §4.7, §18.4. A nonvoting member has two admissions. The
/// administrator stops after the first commit, before preparing the second.
async fn interrupted_removal(before_loss: bool) {
    let world = World::new().await;
    let first = world.start(world.env.seed, None).await.unwrap();
    let (a, other, space) = linked_members(&world, &first).await;
    let pki = &world.pki;
    let e = a.member.endpoint.clone();
    name_successor(&a, space).await;
    let before = e.space_info(space).await.unwrap();
    assert_eq!(before.devices.len(), 3);
    for seat in &other {
        seat.client.stop().await.unwrap();
    }
    a.client.stop().await.unwrap();
    // Complete the signed audit pass before stopping the original service.
    assert!(
        !first
            .audit_records(Scope::Space(space), 1)
            .await
            .unwrap()
            .is_empty()
    );
    first.shutdown().await;
    let proposal = world.propose(space, SECOND).await.unwrap();
    let pending = if before_loss {
        let order = e
            .order_removal(space, other[0].member.principal, None)
            .await
            .unwrap();
        let id = e.queue_native_removal(space, order[0].0).await.unwrap();
        assert!(e.commit_native_change(&a.client, id).await.is_err());
        assert!(e.is_undecided(id).await.unwrap());
        let mut inspection = rtk_broker::succession::Offer {
            files: None,
            vouched: Vec::new(),
            unaudited: 0,
            lost: None,
            checked_at: pki.now(),
            epoch: before.epoch + 1,
            generations: Default::default(),
            proposal: proposal.clone(),
        };
        let signed = |report| rtk_proto::Signed::sign(report, &signer(&SECOND)).unwrap();
        assert_eq!(
            e.inspect_succession(signed(inspection.clone()))
                .await
                .unwrap_err()
                .outcome(),
            Outcome::Fenced
        );
        inspection.epoch = before.epoch;
        e.inspect_succession(signed(inspection)).await.unwrap();
        Some((order, id))
    } else {
        None
    };
    let vote = a.vote(&proposal).await;
    let decision = Appointment {
        changes: Default::default(),
        continuity: None,
        statement: vote.statement.decision.clone(),
        votes: vec![vote],
    };
    let second = world.start(SECOND, Some(decision.clone())).await.unwrap();
    let installed = second.installed(space).await.unwrap();
    e.adopt_succession(proposal.clone(), decision.clone(), installed.clone())
        .await
        .unwrap();
    let (order, id) = if let Some(pending) = pending {
        pending
    } else {
        let order = e
            .order_removal(space, other[0].member.principal, None)
            .await
            .unwrap();
        let id = e.queue_native_removal(space, order[0].0).await.unwrap();
        (order, id)
    };
    assert_eq!(order.len(), 2);
    let ordered: Vec<_> = order.iter().map(|(device, _)| *device).collect();
    // A wrong connection must not prepare, consume or lock an order. The right one carries them out
    // by itself as soon as it stands.
    let before_retry = e.device_state().await.unwrap().statement;
    e.finish_native_changes(&a.client).await.unwrap();
    let after_retry = e.device_state().await.unwrap().statement;
    assert_eq!(after_retry.generation, before_retry.generation);
    assert!(e.removal_pending(space, ordered.clone()).await.unwrap());
    // The appointment ends the former history. Each removal now has its own
    // authority entry and ends enrollment tickets for exactly the stay it removed.
    let scope = Scope::Space(space);
    let installed_at = world.authority.head(scope).await.unwrap().position;
    assert_eq!(installed_at, proposal.authority.position + 1);
    let client = BrokerClient::start_successor(
        e.clone(),
        connector(&world.env, pki, second.local_addr()),
        space,
    );
    client.connected(sdk::WAIT).await.unwrap();
    let removed = e.commit_native_change(&client, id).await.unwrap();
    assert_eq!(
        world
            .primary
            .read_register(space, rtk_links::tickets::departure_key(order[0].0))
            .await
            .unwrap(),
        Some(rtk_codec::to_vec(&removed).unwrap())
    );
    sdk::eventually(&e, || async {
        e.finish_native_changes(&client).await.unwrap();
        !e.removal_pending(space, ordered.clone()).await.unwrap()
    })
    .await;
    let after = e.space_info(space).await.unwrap();
    assert_eq!(after.epoch, before.epoch + 2);
    assert_eq!(after.devices.len(), 1);
    assert!(after.devices.contains(&a.member.device));
    e.finish_native_changes(&client).await.unwrap();
    assert_eq!(e.space_info(space).await.unwrap().epoch, after.epoch);
    // One entry for each removal. The program brings the policy in line with them by itself, before
    // or after this.
    let since = world.authority.read_from(scope, installed_at + 1, 16);
    let since = since.await.unwrap();
    let names = |entry: &rtk_proto::JournalEntry, kind: &str| {
        let kind = rtk_codec::to_vec(kind).unwrap();
        let mut parts = entry.body().windows(kind.len());
        parts.any(|part| part == kind)
    };
    let removals = since.iter().filter(|entry| names(entry, "membership"));
    let policies = since
        .iter()
        .filter(|entry| names(entry, "policy-generation"));
    assert_eq!((removals.count(), policies.count()), (2, since.len() - 2));
    client.close().await;
    second.shutdown().await;
    if !before_loss {
        // The signature on a second installation is evidence even when
        // the stale quorum package accompanying it cannot be adopted.
        let mut other = installed.statement;
        other.0.anchor.hash[0] ^= 1;
        let unrelated = rtk_proto::Signed::sign(other.clone(), &signer(&THIRD)).unwrap();
        assert!(
            e.adopt_succession(proposal.clone(), decision.clone(), unrelated)
                .await
                .is_err()
        );
        assert_eq!(
            e.space_info(space).await.unwrap().state,
            rtk_sdk::SpaceState::Active
        );
        let conflicting = rtk_proto::Signed::sign(other, &signer(&SECOND)).unwrap();
        assert!(
            e.adopt_succession(proposal, decision, conflicting)
                .await
                .is_err()
        );
        assert_eq!(
            e.space_info(space).await.unwrap().state,
            rtk_sdk::SpaceState::Contradicted
        );
    }
}

/// §7.7, §18.4. A second signature at the same position changes no cursor
/// or length. It must still stop a saved appointment, also after restart.
async fn conflict_at_vote(already_voted: bool, replace: bool) {
    let world = World::new().await;
    let first = world.start(world.env.seed, None).await.unwrap();
    let mut a = Seat::new(&world.env, &world.pki, &first, 9261).await;
    let e = &a.member.endpoint;
    let space = e
        .create_space(
            world.pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    e.publish_space(&a.client, space).await.unwrap();
    a.client.register_endpoint_state().await.unwrap();
    name_successor(&a, space).await;
    let seq = a.say(space, "one position").await;
    a.sees(space, seq, &["one position"]).await;
    a.client.stop().await.unwrap();
    // Complete the signed audit pass before stopping the original service.
    assert!(
        !first
            .audit_records(Scope::Space(space), 1)
            .await
            .unwrap()
            .is_empty()
    );
    first.shutdown().await;
    let proposal = world.propose(space, SECOND).await.unwrap();
    let prior = if already_voted {
        let vote = a.vote(&proposal).await;
        assert_eq!(
            e.succession_vote(space).await.unwrap().unwrap().statement,
            vote.statement
        );
        assert!(e.succession_routes().await.unwrap().contains(&space));
        Some(vote)
    } else {
        None
    };

    let row = world
        .primary
        .read_space_from(space, seq, 1)
        .await
        .unwrap()
        .pop()
        .unwrap();
    let rtk_broker::wire::LogRecord::Message(item) =
        rtk_broker::wire::LogRecord::decode(&row.ciphertext).unwrap()
    else {
        panic!("the stored text");
    };
    let annotation = rtk_proto::DeliveryAnnotation {
        claim_exhausted: false,
        readmitted: None,
        proven_parent: None,
        request_hop_limit: None,
        wake_window: None,
        space,
        seq,
        generation: row.generation,
        delivered_at: item
            .accepted_at
            .saturating_add(rtk_types::DurationMs::from_mins(1)),
        wake_granted: rtk_types::WakeLevel::None,
        header_digest: item.header.digest().unwrap(),
        epoch: item.epoch,
        franking_tag: rtk_crypto::FrankingTag([0; 32]),
    };
    e.process_delivery(rtk_proto::Deliver {
        annotation: rtk_proto::Signed::sign(annotation, &world.pki.broker).unwrap(),
        header: item.header,
        mls: item.mls,
    })
    .await
    .unwrap();
    assert!(matches!(
        e.fork_response(space).await.unwrap(),
        rtk_sdk::ForkResponse::BrokerSuccession { .. }
    ));
    let Some(vote) = prior.filter(|_| !replace) else {
        // Even after an intact vote this evidence belongs in the appointment.
        // The common checkpoint must end before the disputed position,
        // even if the last retained row agrees with the inspection.
        let inspected = rtk_proto::Signed::sign(
            rtk_broker::succession::Offer {
                files: None,
                vouched: Vec::new(),
                unaudited: 0,
                lost: None,
                checked_at: world.pki.now(),
                epoch: e.space_info(space).await.unwrap().epoch,
                generations: Default::default(),
                proposal,
            },
            &signer(&SECOND),
        )
        .unwrap();
        let history = e.succession_history(inspected.clone()).await.unwrap();
        assert!(history.statement.conflict.is_some());
        let draft = rtk_sdk::FreshDraft {
            later: Vec::new(),
            offer: inspected.clone(),
            reports: vec![history],
            members: None,
        };
        let agreements = vec![agree_to_roster(e, draft.clone()).await];
        if replace {
            // Even a proved conflict cannot release a vote unilaterally.
            assert!(matches!(
                e.appoint_fresh(draft.clone(), agreements.clone()).await,
                Err(error) if error.outcome() == Outcome::CasConflict
            ));
            let request = e.retire_vote(space).await.unwrap();
            let key = signer(&SECOND);
            let receipt = rtk_proto::Signed::sign(
                rtk_delivery::Retirement {
                    decision: request.statement.0.statement.decision,
                    server: key.verifying_key(),
                    changes: rtk_codec::to_vec(&rtk_broker::KeyLine::default()).unwrap(),
                },
                &key,
            )
            .unwrap();
            e.record_retirement(receipt).await.unwrap();
        }
        let (plan, review) = e
            .appoint_fresh(draft.clone(), agreements.clone())
            .await
            .unwrap();
        assert_eq!(plan.fork, Some(seq));
        assert_eq!(plan.statement.anchor.seq, Seq(seq.0 - 1));
        let id = review.unwrap_err();
        let pending = e.proposal(id).await.unwrap();
        assert!(
            pending
                .text
                .contains(&format!("conflicting records at position {}", seq.0))
        );
        let yes = e
            .confirm_proposal(
                pending.proposal,
                CeremonyDecision::Confirm,
                CeremonyChannel::SeparateDevice,
            )
            .await
            .unwrap();
        e.confirm_fresh(id, yes).await.unwrap();
        let ballot = e.appoint_fresh(draft, agreements).await.unwrap().1.unwrap();
        e.certify_fresh(rtk_broker::succession::fresh::Certificate {
            offer: inspected,
            ballots: vec![ballot],
        })
        .await
        .unwrap();
        a.reopens(&world.pki).await;
        let e = &a.member.endpoint;
        assert_eq!(e.appointed_space(space).await.unwrap().0, plan);
        assert!(matches!(
            e.fork_response(space).await.unwrap(),
            rtk_sdk::ForkResponse::BrokerSuccession { .. }
        ));
        return;
    };
    assert_eq!(
        e.succession_vote(space).await.unwrap_err().outcome(),
        Outcome::Fenced
    );
    a.reopens(&world.pki).await;
    let e = &a.member.endpoint;
    assert!(!e.succession_routes().await.unwrap().contains(&space));
    assert!(!e.has_successor(space).await.unwrap());
    for error in [
        e.succession_vote(space).await.unwrap_err(),
        e.approve_succession(proposal.clone(), None)
            .await
            .unwrap_err(),
        e.check_succession_votes(proposal, vec![vote])
            .await
            .unwrap_err(),
    ] {
        assert_eq!(error.outcome(), Outcome::Fenced);
        assert!(
            error
                .explanation()
                .unwrap()
                .contains("fresh encrypted group")
        );
    }
    assert_eq!(
        e.sequencer_key(space).await.unwrap(),
        world.pki.broker.verifying_key()
    );
}

/// The first post lost its landing report, the second its redemption
/// answer. A poster repeating the same ciphertext must learn one landing
/// for each, even when its receipt and annotation have different signers.
async fn interrupted_posts() {
    use rtk_sdk::links::{DropSpec, LinkCreate, LinkCredential};
    let mut world = World::new().await;
    let first = world.start(world.env.seed, None).await.unwrap();
    world.listen = first.local_addr();
    let mut a = Seat::new(&world.env, &world.pki, &first, 9251).await;
    let stranger = Seat::new(&world.env, &world.pki, &first, 9252).await;
    sdk::introduce(&a.member, &stranger.member).await;
    let e = a.member.endpoint.clone();
    let space = e
        .create_space(
            world.pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    e.publish_space(&a.client, space).await.unwrap();
    a.client.register_endpoint_state().await.unwrap();
    name_successor(&a, space).await;
    let network = sdk::loopback_network(
        &world.env.ca,
        world.pki.clock.clone(),
        &[world.listen.port()],
    );
    let origin = format!("https://{}", world.listen);
    let input = LinkCreate {
        space,
        level: rtk_types::LinkLevel::L1,
        verb: rtk_links::LinkVerb::Post,
        mode: rtk_links::RetrievalMode::Repeatable,
        messages: Vec::new(),
        expiry: e.now().saturating_add(rtk_types::DurationMs::from_hours(2)),
        rights: Default::default(),
        paste: false,
        drop: Some(DropSpec {
            offer: None,
            uses: 5,
            secret_receiver: None,
        }),
        shortener: None,
        join: None,
        enroll: None,
    };
    let link = e
        .prepare_link(input.clone(), origin.clone(), None)
        .await
        .unwrap()
        .link;
    let created = a.client.create_link(link).await.unwrap();
    let url = LinkCredential::parse(created.credential.as_ref().unwrap())
        .unwrap()
        .share_url()
        .unwrap()
        .to_string();
    let descriptor = e.open_drop_box(&url, None, &network).await.unwrap();
    let outside = &stranger.member.endpoint;
    outside.open_drop_box(&url, None, &network).await.unwrap();
    stranger.client.stop().await.unwrap();
    let receiver: rtk_crypto::ClassicAgeRecipient =
        descriptor.receiver.age_recipient.parse().unwrap();
    let bodies = [b"landed before".as_slice(), b"accepted before", b"new post"]
        .map(|bytes| age::encrypt(&receiver, bytes).unwrap());
    failpoints::set("dropbox.before_landing", Action::Error);
    for (n, bytes) in bodies[..2].iter().enumerate() {
        if n == 1 {
            failpoints::set("dropbox.after_redemption", Action::Error);
        }
        let reached = async {
            loop {
                a.client.drive_deposits().await.unwrap();
                if a.client
                    .link_get(space, link, origin.clone())
                    .await
                    .unwrap()
                    .redemptions
                    == n as u32 + 1
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        };
        tokio::select! {
            result = e.post_deposit(link, bytes.clone(), &network) => panic!("premature answer {result:?}"),
            waited = tokio::time::timeout(sdk::WAIT, reached) => waited.unwrap(),
        }
    }
    failpoints::remove("dropbox.before_landing");
    failpoints::remove("dropbox.after_redemption");
    let external = |items: Vec<rtk_sdk::HistoryEntry>| {
        items
            .into_iter()
            .filter(|item| item.kind == rtk_types::Kind::External)
            .map(|item| item.message)
            .collect::<Vec<_>>()
    };
    let original = external(e.history(space).await.unwrap());
    assert_eq!(original.len(), 1);
    a.client.read_through(space, sdk::WAIT).await.unwrap();
    a.client.synchronize_evidence(space).await.unwrap();
    a.client.stop().await.unwrap();
    // Complete the signed audit pass before stopping the original service.
    assert!(
        !first
            .audit_records(Scope::Space(space), 1)
            .await
            .unwrap()
            .is_empty()
    );
    first.shutdown().await;
    let proposal = world.propose(space, SECOND).await.unwrap();
    let vote = a.vote(&proposal).await;
    let decision = Appointment {
        changes: Default::default(),
        continuity: None,
        statement: vote.statement.decision.clone(),
        votes: vec![vote],
    };
    let second = world.start(SECOND, Some(decision.clone())).await.unwrap();
    e.adopt_succession(proposal, decision, second.installed(space).await.unwrap())
        .await
        .unwrap();
    a.connect(&world, space, second.local_addr()).await;
    a.client.refresh_authority().await.unwrap();
    let mut landed = Vec::new();
    let repeat = bodies[2].clone();
    for (i, bytes) in bodies.into_iter().enumerate() {
        if i == 2 {
            // Home is gone. After its heads age, the third post still
            // reaches the old box but no new box can be created.
            world.clock.set(6 * 60 * 1000);
            a.client.refresh_authority().await.unwrap();
            // Repeating the original intent retrieves its durable result.
            let same = e
                .prepare_link(input.clone(), origin.clone(), None)
                .await
                .unwrap();
            assert_eq!(same.link, link);
            let mut another = input.clone();
            another.expiry = e.now().saturating_add(rtk_types::DurationMs::from_hours(1));
            let Err(error) = e.prepare_link(another, origin.clone(), None).await else {
                panic!("a new box requires home authority");
            };
            assert_eq!(error.outcome(), Outcome::PolicyInputStale);
        }
        let summary = a
            .client
            .link_get(space, link, origin.clone())
            .await
            .unwrap();
        assert_eq!(summary.redemptions, 2);
        assert_eq!(summary.state, rtk_links::machine::State::Live);
        let drive = async {
            loop {
                a.client.drive_deposits().await.unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        };
        let annotation = tokio::select! {
            result = e.post_deposit(link, bytes, &network) => result.unwrap_or_else(|error| panic!("deposit {i}: {error}")),
            () = drive => unreachable!(),
        };
        landed.push(annotation.statement.message_ref());
    }
    assert_eq!(landed[0], original[0]);
    // A bearer can make the same post but cannot confer a new server
    // pin. Only the member has verified this appointment.
    assert!(matches!(
        outside
            .post_deposit(link, repeat, &network)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::OutcomeUnknown { .. }
    ));
    assert_eq!(landed, external(e.history(space).await.unwrap()));
    assert_eq!(
        a.client
            .link_get(space, link, origin)
            .await
            .unwrap()
            .redemptions,
        3
    );
    a.client.stop().await.unwrap();
    second.shutdown().await;
}

async fn agree_to_roster(
    endpoint: &rtk_sdk::Endpoint,
    draft: impl Into<rtk_sdk::FreshDraft>,
) -> rtk_proto::Signed<rtk_sdk::RecoveryAgreement> {
    let draft = draft.into();
    let id = match endpoint.agree_draft(draft.clone()).await.unwrap().1 {
        Ok(signed) => return signed,
        Err(id) => id,
    };
    let pending = endpoint.proposal(id).await.unwrap();
    let yes = endpoint
        .confirm_proposal(
            pending.proposal,
            CeremonyDecision::Confirm,
            CeremonyChannel::SeparateDevice,
        )
        .await
        .unwrap();
    endpoint.confirm_membership(id, yes).await.unwrap();
    endpoint.agree_draft(draft).await.unwrap().1.unwrap()
}

/// The endpoint can check intact signed history on both sides of the
/// in-memory sender-chain cache boundary (§§7.7, 9.1, 18.4).
async fn long_tail(controls: bool) {
    let world = World::new().await;
    let broker = world.start(world.env.seed, None).await.unwrap();
    let mut a = Seat::new(&world.env, &world.pki, &broker, 9290).await;
    let mut b = Seat::new(&world.env, &world.pki, &broker, 9291).await;
    sdk::introduce(&a.member, &b.member).await;
    let owner = &a.member.endpoint.clone();
    let space = owner
        .create_space(
            world.pki.template(rtk_policy::SpaceTemplate::Direct),
            SpaceKind::Direct {
                peer: b.member.principal,
            },
        )
        .await
        .unwrap();
    owner.publish_space(&a.client, space).await.unwrap();
    joins(&a, &b, space).await;
    name_successor(&a, space).await;
    if controls {
        // More than the former 4096-position maximum, through the actual
        // sequencer. Keep the first and last authenticated pages in scope.
        for _ in 0..4096 {
            a.say(space, "before the checkpoint").await;
        }
    }
    let agreed = a.say(space, "last common message").await;
    if controls {
        sdk::eventually(&b.member.endpoint, || async {
            b.member.endpoint.space_info(space).await.unwrap().cursor >= agreed
        })
        .await;
    } else {
        b.sees(space, agreed, &["last common message"]).await;
    }
    b.client.stop().await.unwrap();
    if controls {
        let before = owner.space_info(space).await.unwrap();
        let subscription = owner
            .set_subscription(space, before.main_thread, true)
            .await
            .unwrap();
        a.client
            .wait_accepted(subscription, sdk::WAIT)
            .await
            .unwrap();
        // Introducing the second member already recorded the later KT head.
        let comparison = owner.send_checkpoint(space).await.unwrap();
        a.client.wait_accepted(comparison, sdk::WAIT).await.unwrap();
        let discard = a.say(space, "temporary").await;
        sdk::eventually(owner, || async {
            owner.space_info(space).await.unwrap().cursor == discard
        })
        .await;
        let target = owner
            .history(space)
            .await
            .unwrap()
            .into_iter()
            .find(|m| m.message.seq == discard)
            .unwrap()
            .message;
        a.client
            .burn(owner.request_burn(target).await.unwrap())
            .await
            .unwrap();
        sdk::eventually(owner, || async {
            owner.space_info(space).await.unwrap().epoch == before.epoch + 1
        })
        .await;
        let proposal = world.propose(space, SECOND).await.unwrap();
        assert!(proposal.tip().0 > 4096);
        assert!(proposal.pages.len() > 2);
        let mut changed = proposal.clone();
        changed.pages.values_mut().nth(1).unwrap()[0] ^= 1;
        assert!(
            owner
                .approve_succession(changed, None)
                .await
                .unwrap_err()
                .explanation()
                .is_some()
        );
        let offer = rtk_proto::Signed::sign(
            rtk_broker::succession::Offer {
                files: None,
                vouched: Vec::new(),
                unaudited: 0,
                lost: None,
                checked_at: world.pki.now(),
                epoch: before.epoch + 1,
                generations: Default::default(),
                proposal,
            },
            &signer(&SECOND),
        )
        .unwrap();
        let reports = vec![
            owner.succession_history(offer.clone()).await.unwrap(),
            b.member
                .endpoint
                .succession_history(offer.clone())
                .await
                .unwrap(),
        ];
        assert!(
            reports
                .iter()
                .all(|report| report.statement.verified_through.is_some()
                    && report.statement.records.len() < 512)
        );
        let draft = rtk_sdk::FreshDraft {
            later: Vec::new(),
            offer,
            reports,
            members: None,
        };
        for e in [owner, &b.member.endpoint] {
            let plan = e.draft_fresh(draft.clone()).await.unwrap();
            assert_eq!(plan.statement.anchor.seq, agreed);
        }
        a.client.close().await;
        broker.shutdown().await;
        return;
    }
    for count in 1..=256 {
        let seq = a.say(space, "after the checkpoint").await;
        if count < 255 {
            continue;
        }
        assert_eq!(seq.0, agreed.0 + count);
        sdk::eventually(owner, || async {
            owner.space_info(space).await.unwrap().cursor == seq
        })
        .await;
        // Compare at both lengths. Commit the decision only at the final tip.
        let proposal = world.propose(space, SECOND).await.unwrap();
        let offer = rtk_proto::Signed::sign(
            rtk_broker::succession::Offer {
                files: None,
                vouched: Vec::new(),
                unaudited: 0,
                lost: None,
                checked_at: world.pki.now(),
                epoch: 1,
                generations: Default::default(),
                proposal,
            },
            &signer(&SECOND),
        )
        .unwrap();
        let reports = vec![
            owner.succession_history(offer.clone()).await.unwrap(),
            b.member
                .endpoint
                .succession_history(offer.clone())
                .await
                .unwrap(),
        ];
        let draft = rtk_sdk::FreshDraft {
            later: Vec::new(),
            offer: offer.clone(),
            reports: reports.clone(),
            members: None,
        };
        let left = owner.draft_fresh(draft.clone()).await.unwrap();
        let right = b.member.endpoint.draft_fresh(draft.clone()).await.unwrap();
        assert_eq!(left, right);
        assert_eq!(left.statement.anchor.seq, agreed);
        assert_eq!(left.end, seq);
        if count == 256 {
            use rtk_broker::succession::fresh::Certificate;
            let people = [owner, &b.member.endpoint];
            let mut ballots = vec![];
            let mut agreements = vec![];
            for e in people {
                agreements.push(agree_to_roster(e, draft.clone()).await);
            }
            for e in people {
                let id = e
                    .appoint_fresh(draft.clone(), agreements.clone())
                    .await
                    .unwrap()
                    .1
                    .unwrap_err();
                let pending = e.proposal(id).await.unwrap();
                let yes = e
                    .confirm_proposal(
                        pending.proposal,
                        CeremonyDecision::Confirm,
                        CeremonyChannel::SeparateDevice,
                    )
                    .await
                    .unwrap();
                e.confirm_fresh(id, yes).await.unwrap();
                ballots.push(
                    e.appoint_fresh(draft.clone(), agreements.clone())
                        .await
                        .unwrap()
                        .1
                        .unwrap(),
                );
            }
            // The original broker still has the first omitted message. Its
            // real signed delivery must not change the shorter voter's report.
            let late = Seq(agreed.0 + 1);
            let row = world
                .primary
                .read_space_from(space, late, 1)
                .await
                .unwrap()
                .pop()
                .unwrap();
            let rtk_broker::wire::LogRecord::Message(item) =
                rtk_broker::wire::LogRecord::decode(&row.ciphertext).unwrap()
            else {
                panic!("expected the first omitted message")
            };
            let annotation = reports[0]
                .statement
                .records
                .iter()
                .find(|r| r.statement.seq == late)
                .unwrap()
                .clone();
            let peer = &b.member.endpoint;
            let received = peer
                .process_delivery(rtk_proto::Deliver {
                    annotation,
                    header: item.header,
                    mls: item.mls,
                })
                .await
                .unwrap();
            assert_eq!(peer.space_info(space).await.unwrap().cursor, agreed);
            assert!(received.is_empty());
            let mut certificate = Certificate { offer, ballots };
            for late in [false, true] {
                if late {
                    b.reopens(&world.pki).await;
                    world.clock.set(61 * 60 * 1000);
                    let mut inspection = certificate.offer.statement.clone();
                    inspection.checked_at = world.pki.now();
                    certificate.offer =
                        rtk_proto::Signed::sign(inspection, &signer(&SECOND)).unwrap();
                }
                let people = [owner, &b.member.endpoint];
                let mut approvals = Vec::new();
                for e in people {
                    approvals.push(agree_to_roster(e, certificate.clone()).await);
                }
                // Bob's process stops before assembly. When he resumes,
                // both sides can use renewed agreements to the same plan.
                for e in people.into_iter().take(if late { 2 } else { 1 }) {
                    let prepared = e
                        .assemble_fresh(certificate.clone(), approvals.clone())
                        .await
                        .unwrap();
                    assert_eq!(prepared, left);
                }
            }
            // Neither of a pair may invite anybody, so either of them can be the one who does it here.
            let (host, guest) = if left.organizer == a.member.principal {
                (owner.clone(), &mut b)
            } else {
                (b.member.endpoint.clone(), &mut a)
            };
            // A consent waiting for a controller must not be renewed from
            // the archive alone. The absent person can return on day three
            // without changing the appointment or asking the others again.
            use rtk_proto::{
                ConsentAction, ConsentDecision, ConsentRule, ConsentScope, ConsentSubject,
            };
            guest
                .member
                .narrow_consent(
                    &world.pki,
                    vec![
                        ConsentRule::new(
                            ConsentSubject::Anyone,
                            ConsentAction::Contact,
                            ConsentDecision::Ask,
                            None,
                            ConsentScope::Global,
                            Some(
                                world
                                    .pki
                                    .now()
                                    .saturating_add(rtk_types::DurationMs::from_days(29)),
                            ),
                            false,
                            None,
                            None,
                        )
                        .unwrap(),
                    ],
                    &[
                        ConsentAction::Admission,
                        ConsentAction::Dispatch,
                        ConsentAction::Wake,
                    ],
                )
                .await;
            let letters = host.fresh_invitations(left.destination).await.unwrap();
            assert_eq!(letters.len(), 1);
            assert_eq!(letters[0].0, guest.member.principal);
            let letter = &letters[0].1;
            let first = guest
                .member
                .endpoint
                .consent_fresh(letter.clone())
                .await
                .unwrap();
            world.clock.set(3 * 24 * 60 * 60 * 1000);
            guest.reopens(&world.pki).await;
            let returned = &guest.member.endpoint;
            assert!(first.consent.statement.expiry < world.pki.now());
            assert_eq!(
                returned
                    .consent_fresh(letter.clone())
                    .await
                    .unwrap_err()
                    .outcome(),
                Outcome::CeremonyRequired
            );
            let mut inspection = certificate.offer.statement.clone();
            inspection.checked_at = world.pki.now();
            certificate.offer = rtk_proto::Signed::sign(inspection, &signer(&SECOND)).unwrap();
            let renewal = agree_to_roster(returned, certificate).await;
            assert_eq!(renewal.statement.plan, left.agreement_id().unwrap());
            let second = returned.consent_fresh(letter.clone()).await.unwrap();
            assert_eq!(second.consent.statement.space, left.destination);
            assert!(second.consent.statement.expiry > world.pki.now());
            assert_ne!(
                first.consent.statement.key_package_ref,
                second.consent.statement.key_package_ref
            );
            assert_eq!(
                second,
                returned.consent_fresh(letter.clone()).await.unwrap()
            );
        }
    }
    a.client.stop().await.unwrap();
    broker.shutdown().await;
}

#[test]
fn changes_that_only_one_member_got_count_if_they_take_away() {
    run_journey(one_sided_changes);
}

/// The server and its stores are gone. One administrator never got the other's last changes, which
/// a hostile server can arrange. What they take away counts, what they give doesn't, and both are
/// listed for everybody who agrees (PRD §18.4).
async fn one_sided_changes() {
    let world = World::new().await;
    let broker = world.start(world.env.seed, None).await.unwrap();
    let a = Seat::new(&world.env, &world.pki, &broker, 9243).await;
    let b = Seat::new(&world.env, &world.pki, &broker, 9244).await;
    let c = Seat::new(&world.env, &world.pki, &broker, 9245).await;
    sdk::introduce(&a.member, &b.member).await;
    sdk::introduce(&a.member, &c.member).await;
    let (owner, other) = (&a.member.endpoint, &b.member.endpoint);
    let space = owner
        .create_space(
            world.pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    owner.publish_space(&a.client, space).await.unwrap();
    joins(&a, &b, space).await;
    let role = |expected, rights: &[&str]| rtk_sdk::RoleWrite {
        role: "helper".into(),
        expected: Generation(expected),
        rights: rights
            .iter()
            .map(|name| rtk_policy::Right::new(*name).unwrap())
            .collect(),
        constraints: Default::default(),
        holders: [b.member.principal].into(),
        parents: Vec::new(),
        expires: None,
        reason: "help with the group".into(),
        stop: Default::default(),
    };
    let id = owner
        .write_role(
            space,
            role(0, &["space:admin", "invite"]),
            rtk_sdk::RoleMutation::Create,
        )
        .await
        .unwrap();
    let seq = a.client.wait_accepted(id, sdk::WAIT).await.unwrap();
    a.sees(space, seq, &[]).await;
    name_successor(&a, space).await;
    let tip = a.say(space, "what both have").await;
    b.sees(space, tip, &["what both have"]).await;
    b.client.stop().await.unwrap();
    let agreed = other.space_info(space).await.unwrap().cursor;

    // Nothing of this reaches the other administrator.
    let id = owner
        .write_role(
            space,
            role(1, &["space:admin", "role:edit"]),
            rtk_sdk::RoleMutation::Edit,
        )
        .await
        .unwrap();
    a.client.wait_accepted(id, sdk::WAIT).await.unwrap();
    let stop = rtk_sdk::AndonScope::Principal(b.member.principal);
    let id = owner
        .andon(space, stop, rtk_proto::AndonControl::PauseDispatch, true)
        .await
        .unwrap();
    let seq = a.client.wait_accepted(id, sdk::WAIT).await.unwrap();
    a.sees(space, seq, &["what both have"]).await;
    joins(&a, &c, space).await;
    a.client.stop().await.unwrap();
    c.client.stop().await.unwrap();
    broker.shutdown().await;

    let successor = signer(&SECOND).verifying_key();
    let offered = async |through| {
        let report = owner.rebuild_lost(space, successor, through).await.unwrap();
        let report = report.statement;
        rtk_proto::Signed::sign(
            rtk_broker::succession::Offer {
                files: None,
                vouched: Vec::new(),
                unaudited: 0,
                lost: Some(Box::new(report.space)),
                checked_at: world.pki.now(),
                epoch: report.epoch,
                generations: Default::default(),
                proposal: report.proposal,
            },
            &signer(&SECOND),
        )
        .unwrap()
    };
    // The rules of the end that only one of them has are not the other's.
    let refused = other
        .succession_history(offered(None).await)
        .await
        .unwrap_err();
    assert!(
        refused
            .explanation()
            .is_some_and(|text| text.contains(&format!("set to {}", agreed.0))),
        "{refused}"
    );
    let offer = offered(Some(agreed)).await;
    let mut draft = rtk_sdk::FreshDraft {
        reports: vec![
            owner.succession_history(offer.clone()).await.unwrap(),
            other.succession_history(offer.clone()).await.unwrap(),
        ],
        later: vec![other.later_changes(offer.clone()).await.unwrap().unwrap()],
        offer: offer.clone(),
        members: None,
    };
    // Whoever knows of a restriction agrees to nothing that leaves it out.
    let silent = owner.draft_fresh(draft.clone()).await.unwrap_err();
    assert!(
        silent
            .explanation()
            .is_some_and(|text| text.contains("takes something away")),
        "{silent}"
    );
    draft
        .later
        .push(owner.later_changes(offer).await.unwrap().unwrap());
    let plan = owner.draft_fresh(draft.clone()).await.unwrap();
    assert_eq!(plan, other.draft_fresh(draft).await.unwrap());
    assert_eq!(plan.statement.anchor.seq, agreed);
    // Somebody who came after the common point is not taken along.
    assert_eq!(
        plan.members,
        [a.member.principal, b.member.principal].into()
    );
    let told = |applied: bool, text: &str| {
        plan.later.iter().any(|change| {
            change.applied == applied
                && change.text.contains(text)
                && change.known_to == [a.member.principal].into()
        })
    };
    assert!(told(true, "the role helper was limited"), "{plan:?}");
    assert!(told(false, "the role helper gained"), "{plan:?}");
    assert!(
        told(true, &format!("a stop of {}'s work", b.member.principal)),
        "{plan:?}"
    );
    assert!(
        told(false, &format!("{} joined", c.member.principal)),
        "{plan:?}"
    );
    assert!(plan.later.iter().all(|change| change.position > agreed));
    // Nobody waited for the third person, and everybody is told so.
    assert_eq!(plan.unheard, [c.member.principal].into());
}

/// Two people whose devices have one number lose their server with its stores. Each agrees, votes and
/// comes in as the person they are, and both write in the new conversation (§4.1, §18.4).
#[test]
fn two_people_with_one_device_number_go_on_in_a_new_conversation() {
    run_journey(shared_number_opening);
}

/// Confirm `asked` on a separate device.
async fn confirms(seat: &Seat, asked: rtk_types::ProposalId) -> SignedConfirmation {
    let endpoint = &seat.member.endpoint;
    let rendered = endpoint.proposal(asked).await.unwrap();
    endpoint
        .confirm_proposal(
            rendered.proposal,
            CeremonyDecision::Confirm,
            CeremonyChannel::SeparateDevice,
        )
        .await
        .unwrap()
}
type SignedConfirmation = rtk_proto::Signed<rtk_proto::CeremonyConfirmation>;

/// The replacement, on a machine of its own with empty stores.
async fn elsewhere<P, J>(world: &World<P, J>) -> rtk_broker::BrokerConfig {
    let dir = world.env.path("elsewhere");
    let stores = Stores::named(&world.env, "elsewhere").await;
    let anchor = trusting(&world.pki).trust.unwrap().remove(0);
    let path = common::write_config_for(&world.env, &dir, &stores, &[&anchor], "");
    let text = std::fs::read_to_string(&path).unwrap().replacen(
        "[state]\n",
        "[state]\nsuccessor = 2\n",
        1,
    );
    std::fs::write(&path, text).unwrap();
    let config = rtk_broker::BrokerConfig::load(&path).unwrap();
    std::fs::create_dir_all(config.signing_directory()).unwrap();
    common::private_file(&config.signing_directory().join("broker.seed"), &SECOND);
    config
}

/// `seat`'s ballot for the plan that `draft` leads to.
async fn appoints(
    seat: &Seat,
    draft: &rtk_sdk::FreshDraft,
    agreements: &[rtk_proto::Signed<rtk_sdk::RecoveryAgreement>],
) -> rtk_broker::succession::fresh::Ballot {
    let endpoint = &seat.member.endpoint;
    let vote = || endpoint.appoint_fresh(draft.clone(), agreements.to_vec());
    let asked = vote().await.unwrap().1.unwrap_err();
    let yes = confirms(seat, asked).await;
    endpoint.confirm_fresh(asked, yes).await.unwrap();
    vote().await.unwrap().1.unwrap()
}

async fn shared_number_opening() {
    use rtk_broker::succession::fresh::{Assembly, Certificate};
    let mut world = World::new().await;
    world.pki.same_number = Some([63; 16]);
    let broker = world.start(world.env.seed, None).await.unwrap();
    let mut a = Seat::new(&world.env, &world.pki, &broker, 9246).await;
    let mut b = Seat::new(&world.env, &world.pki, &broker, 9247).await;
    assert_eq!(a.member.device, b.member.device);
    assert_ne!(a.member.principal, b.member.principal);
    sdk::introduce(&a.member, &b.member).await;
    let space = a
        .member
        .endpoint
        .create_space(
            world.pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    a.member
        .endpoint
        .publish_space(&a.client, space)
        .await
        .unwrap();
    joins(&a, &b, space).await;
    let role = rtk_sdk::RoleWrite {
        role: "deputy".into(),
        expected: Generation(0),
        rights: ["space:admin", "invite"]
            .map(|name| rtk_policy::Right::new(name).unwrap())
            .into(),
        constraints: Default::default(),
        holders: [b.member.principal].into(),
        parents: Vec::new(),
        expires: None,
        reason: "answer for the group too".into(),
        stop: Default::default(),
    };
    let id = a
        .member
        .endpoint
        .write_role(space, role, rtk_sdk::RoleMutation::Create)
        .await
        .unwrap();
    let seq = a.client.wait_accepted(id, sdk::WAIT).await.unwrap();
    a.sees(space, seq, &[]).await;

    let config = elsewhere(&world).await;
    let successor = signer(&SECOND).verifying_key();
    name_successor(&a, space).await;
    let tip = a.say(space, "before the loss").await;
    b.sees(space, tip, &["before the loss"]).await;
    a.client.stop().await.unwrap();
    b.client.stop().await.unwrap();
    broker.shutdown().await;

    let report = a
        .member
        .endpoint
        .rebuild_lost(space, successor, None)
        .await
        .unwrap();
    assert_eq!(report.statement.space.roster.len(), 2, "each has a place");
    let rebuild = rtk_broker::Rebuild {
        report,
        former: None,
        home: None,
    };
    let offer = Box::pin(rtk_broker::rebuild_succession(&config, rebuild))
        .await
        .unwrap();
    let mut draft = rtk_sdk::FreshDraft {
        reports: Vec::new(),
        later: Vec::new(),
        offer: offer.clone(),
        members: None,
    };
    for seat in [&a, &b] {
        let endpoint = &seat.member.endpoint;
        let history = endpoint.succession_history(offer.clone()).await.unwrap();
        draft.reports.push(history);
        let later = endpoint.later_changes(offer.clone()).await.unwrap();
        draft.later.extend(later);
    }
    let mut agreements = Vec::new();
    for seat in [&a, &b] {
        let endpoint = &seat.member.endpoint;
        let (plan, asked) = endpoint.agree_draft(draft.clone()).await.unwrap();
        assert_eq!(
            plan.members,
            [a.member.principal, b.member.principal].into()
        );
        let asked = asked.unwrap_err();
        let yes = confirms(seat, asked).await;
        endpoint.confirm_membership(asked, yes).await.unwrap();
        let (_, agreed) = endpoint.agree_draft(draft.clone()).await.unwrap();
        agreements.push(agreed.unwrap());
    }
    agreements.sort_by_key(|agreement| agreement.statement.principal);
    let mut ballots = Vec::new();
    for seat in [&a, &b] {
        ballots.push(appoints(seat, &draft, &agreements).await);
    }
    let certificate = Certificate { offer, ballots };
    let (plan, certificate) = a.member.endpoint.certify_fresh(certificate).await.unwrap();
    let next = plan.destination;
    for seat in [&a, &b] {
        let assembled = seat
            .member
            .endpoint
            .assemble_fresh(certificate.clone(), agreements.clone());
        assert_eq!(assembled.await.unwrap().destination, next);
    }
    let mut shown = Assembly {
        certificate,
        agreements,
    };
    for ballot in &mut shown.certificate.ballots {
        ballot.later.clear();
    }
    let (_, work) = Box::pin(rtk_broker::accept_fresh_agreements(&config, shown))
        .await
        .unwrap();
    let work = work.into_iter().next().unwrap();

    let (organizer, other) = if plan.organizer == a.member.principal {
        (&mut a, &mut b)
    } else {
        (&mut b, &mut a)
    };
    let (first, second) = (&organizer.member.endpoint, &other.member.endpoint);
    let letters = first.fresh_invitations(next).await.unwrap();
    let [(invited, letter)] = letters.try_into().unwrap();
    assert_eq!(invited, other.member.principal);
    let answer = second.consent_fresh(letter).await.unwrap();
    first.take_lost_home(next, work).await.unwrap();
    let opening = first.fresh_opening(next).await.unwrap();
    let receipt = Box::pin(rtk_broker::open_successor(&config, opening))
        .await
        .unwrap();
    first.activate_fresh(receipt.clone()).await.unwrap();
    let server = Box::pin(rtk_broker::launch(&config, false)).await.unwrap();
    organizer.connect(&world, next, server.local_addr).await;
    let first = &organizer.member.endpoint;
    let welcome = first.admit_fresh(&organizer.client, answer).await.unwrap();
    second.enter_fresh(receipt, welcome).await.unwrap();
    other.connect(&world, next, server.local_addr).await;

    let seq = organizer.say(next, "the organizer is here").await;
    other.sees(next, seq, &["the organizer is here"]).await;
    let seq = other.say(next, "and so is the other").await;
    let both = ["the organizer is here", "and so is the other"];
    organizer.sees(next, seq, &both).await;
    let info = organizer.member.endpoint.space_info(next).await.unwrap();
    assert_eq!(info.members, plan.members);
    organizer.client.stop().await.unwrap();
    other.client.stop().await.unwrap();
    server.shutdown().await;
}

/// The stores are gone and somebody voted for a server that replaces its key afterwards. The vote can
/// be withdrawn there, and the next one still opens the conversation after one more new key (PRD
/// §§18.4, 19).
#[test]
fn a_vote_without_the_old_stores_is_withdrawn_and_outlives_a_new_key() {
    run_journey(lost_vote_and_new_keys);
}

/// The candidate's operator replaces its key. Returns the former one and every signed change.
fn rekeyed(
    world: &World<SqlitePrimaryStore, SqliteJournalStore>,
    config: &rtk_broker::BrokerConfig,
) -> (rtk_crypto::VerifyingKey, rtk_broker::KeyLine) {
    let dir = config.signing_directory();
    let keys = || BrokerKeys::load_or_create(&dir, "rtk.broker.kt").unwrap();
    let old = keys().verifying_key();
    let cut = rtk_broker::cut::Cut::new(old, Vec::new());
    keys()
        .rotate(&dir, None, None, &cut, world.pki.clock.now())
        .unwrap();
    (old, keys().line())
}

async fn lost_vote_and_new_keys() {
    use rtk_broker::succession::fresh::{Assembly, Certificate};
    let world = World::new().await;
    let broker = world.start(world.env.seed, None).await.unwrap();
    let mut a = Seat::new(&world.env, &world.pki, &broker, 9248).await;
    let owner = a.member.endpoint.clone();
    let template = world.pki.template(rtk_policy::SpaceTemplate::Team);
    let space = owner
        .create_space(template, SpaceKind::Group)
        .await
        .unwrap();
    owner.publish_space(&a.client, space).await.unwrap();
    name_successor(&a, space).await;
    let tip = a.say(space, "before the loss").await;
    a.sees(space, tip, &["before the loss"]).await;
    a.client.stop().await.unwrap();
    broker.shutdown().await;

    let config = elsewhere(&world).await;
    let drafted = async |successor| {
        let report = owner.rebuild_lost(space, successor, None).await.unwrap();
        let rebuild = rtk_broker::Rebuild {
            report,
            former: None,
            home: None,
        };
        let offer = Box::pin(rtk_broker::rebuild_succession(&config, rebuild))
            .await
            .unwrap();
        let draft = rtk_sdk::FreshDraft {
            reports: vec![owner.succession_history(offer.clone()).await.unwrap()],
            later: Vec::from_iter(owner.later_changes(offer.clone()).await.unwrap()),
            offer,
            members: None,
        };
        let agreements = vec![agree_to_roster(&owner, draft.clone()).await];
        (draft, agreements)
    };
    let (draft, agreements) = drafted(signer(&SECOND).verifying_key()).await;
    appoints(&a, &draft, &agreements).await;

    // The server has another key by the time the vote is withdrawn.
    let (old, line) = rekeyed(&world, &config);
    let current = line.last().unwrap();
    assert_ne!(current, old);
    let request = owner.retire_vote(space).await.unwrap();
    let receipt = Box::pin(rtk_broker::retire_vote(&config, request.clone()))
        .await
        .unwrap();
    assert_eq!(receipt.statement.server, current);
    // Repeating the request after a lost answer changes nothing.
    Box::pin(rtk_broker::retire_vote(&config, request))
        .await
        .unwrap();
    let withdrawn = receipt.statement.decision.clone();
    assert_eq!(owner.record_retirement(receipt).await.unwrap(), space);

    // The next vote names the present key, and the key changes once more before anything opens.
    owner.take_server_changes(old, line).await.unwrap();
    let (draft, agreements) = drafted(current).await;
    let ballot = appoints(&a, &draft, &agreements).await;
    assert_ne!(ballot.vote.statement.decision, withdrawn);
    let certificate = Certificate {
        offer: draft.offer,
        ballots: vec![ballot],
    };
    let (plan, certificate) = owner.certify_fresh(certificate).await.unwrap();
    let next = plan.destination;
    owner
        .assemble_fresh(certificate.clone(), agreements.clone())
        .await
        .unwrap();
    let (_, line) = rekeyed(&world, &config);
    let shown = Assembly {
        certificate,
        agreements,
    };
    let (_, work) = Box::pin(rtk_broker::accept_fresh_agreements(&config, shown))
        .await
        .unwrap();
    assert!(owner.fresh_invitations(next).await.unwrap().is_empty());
    let work = work.into_iter().next().unwrap();
    owner.take_lost_home(next, work).await.unwrap();
    let opening = owner.fresh_opening(next).await.unwrap();
    let receipt = Box::pin(rtk_broker::open_successor(&config, opening))
        .await
        .unwrap();
    owner.activate_fresh(receipt).await.unwrap();
    let server = Box::pin(rtk_broker::launch(&config, false)).await.unwrap();
    assert_eq!(server.broker_id, BrokerId::from_key(&line.last().unwrap()));
    a.connect(&world, next, server.local_addr).await;
    let seq = a.say(next, "on the new server").await;
    a.sees(next, seq, &["on the new server"]).await;
    a.client.stop().await.unwrap();
    server.shutdown().await;
}

/// Somebody who agreed enters after the others learned of a restriction on them and changed a rule.
/// Everything is there with the admission, before they connect (PRD §18.4).
#[test]
fn a_late_entry_brings_every_restriction_before_anything_is_read() {
    run_journey(|| late_entry(false));
}

/// A removal that the others agreed to after the vote keeps the person out.
#[test]
fn somebody_removed_before_entering_does_not_come_in() {
    run_journey(|| late_entry(true));
}

async fn late_entry(removed: bool) {
    use rtk_broker::succession::fresh::{Assembly, Certificate};
    let world = World::new().await;
    let broker = world.start(world.env.seed, None).await.unwrap();
    let mut a = Seat::new(&world.env, &world.pki, &broker, 9249).await;
    let mut b = Seat::new(&world.env, &world.pki, &broker, 9250).await;
    let c = Seat::new(&world.env, &world.pki, &broker, 9251).await;
    sdk::introduce(&a.member, &b.member).await;
    sdk::introduce(&a.member, &c.member).await;
    sdk::introduce(&b.member, &c.member).await;
    let owner = a.member.endpoint.clone();
    let template = world.pki.template(rtk_policy::SpaceTemplate::Team);
    let space = owner
        .create_space(template, SpaceKind::Group)
        .await
        .unwrap();
    owner.publish_space(&a.client, space).await.unwrap();
    joins(&a, &b, space).await;
    joins(&a, &c, space).await;
    let deputies = |generation, rights: &[&str]| rtk_sdk::RoleWrite {
        role: "deputy".into(),
        expected: Generation(generation),
        rights: rights
            .iter()
            .map(|name| rtk_policy::Right::new(*name).unwrap())
            .collect(),
        constraints: Default::default(),
        holders: [b.member.principal, c.member.principal].into(),
        parents: Vec::new(),
        expires: None,
        reason: "answer for the group too".into(),
        stop: Default::default(),
    };
    let role = deputies(0, &["space:admin", "invite", "andon"]);
    let id = owner
        .write_role(space, role, rtk_sdk::RoleMutation::Create)
        .await
        .unwrap();
    let seq = a.client.wait_accepted(id, sdk::WAIT).await.unwrap();
    a.sees(space, seq, &[]).await;
    name_successor(&a, space).await;
    let agreed = a.say(space, "what all have").await;
    for seat in [&a, &b, &c] {
        seat.sees(space, agreed, &["what all have"]).await;
    }
    b.client.stop().await.unwrap();
    // The organizer read further than the position that those who go on agree to.
    let seq = a.say(space, "what two have").await;
    for seat in [&a, &c] {
        seat.sees(space, seq, &["what all have", "what two have"])
            .await;
    }
    a.client.stop().await.unwrap();

    // Only the third person gets what they changed before the server and its stores are gone.
    let third = &c.member.endpoint;
    let stop = rtk_sdk::AndonScope::Principal(b.member.principal);
    let id = third
        .andon(space, stop, rtk_proto::AndonControl::PauseDispatch, true)
        .await
        .unwrap();
    let seq = c.client.wait_accepted(id, sdk::WAIT).await.unwrap();
    c.sees(space, seq, &["what all have", "what two have"])
        .await;
    let before = third.space_info(space).await.unwrap();
    let short = rtk_types::RetentionClass::new(
        rtk_types::DurationMs::from_millis(0),
        Some(rtk_types::DurationMs::from_days(3)),
    )
    .unwrap();
    assert!(before.retention != short);
    let shorter = rtk_sdk::space_management::PolicyChange {
        retention: Some(short),
        approval_threshold: Some(3),
        ..Default::default()
    };
    let (id, _) = third
        .change_space_policy(space, before.policy_generation, shorter)
        .await
        .unwrap();
    let seq = c.client.wait_accepted(id, sdk::WAIT).await.unwrap();
    c.sees(space, seq, &["what all have", "what two have"])
        .await;
    if removed {
        // The server answers the change of rules with its own new ones. A removal that they overtake
        // is refused, and whoever wants it asks again.
        let removal = async {
            loop {
                let id = third
                    .remove_member_device(space, b.member.principal, b.member.device)
                    .await
                    .unwrap();
                match c.client.wait_accepted(id, sdk::WAIT).await {
                    Ok(seq) => break seq,
                    Err(error) => assert!(
                        matches!(
                            error.outcome(),
                            Outcome::EpochStale | Outcome::PolicyInputStale
                        ),
                        "{error}"
                    ),
                }
            }
        };
        let seq = tokio::time::timeout(sdk::WAIT, removal).await.unwrap();
        c.sees(space, seq, &["what all have", "what two have"])
            .await;
    }
    c.client.stop().await.unwrap();
    broker.shutdown().await;

    let config = elsewhere(&world).await;
    let rebuild = rtk_broker::Rebuild {
        report: owner
            .rebuild_lost(space, signer(&SECOND).verifying_key(), None)
            .await
            .unwrap(),
        former: None,
        home: None,
    };
    let offer = Box::pin(rtk_broker::rebuild_succession(&config, rebuild))
        .await
        .unwrap();
    let mut draft = rtk_sdk::FreshDraft {
        reports: Vec::new(),
        later: Vec::new(),
        offer: offer.clone(),
        // Nobody waits for the third person.
        members: Some([a.member.principal, b.member.principal].into()),
    };
    for seat in [&a, &b] {
        let endpoint = &seat.member.endpoint;
        let history = endpoint.succession_history(offer.clone()).await.unwrap();
        draft.reports.push(history);
        let later = endpoint.later_changes(offer.clone()).await.unwrap();
        draft.later.extend(later);
    }
    let mut agreements = vec![
        agree_to_roster(&owner, draft.clone()).await,
        agree_to_roster(&b.member.endpoint, draft.clone()).await,
    ];
    agreements.sort_by_key(|agreement| agreement.statement.principal);
    let ballots = vec![
        appoints(&a, &draft, &agreements).await,
        appoints(&b, &draft, &agreements).await,
    ];
    let (plan, certificate) = owner
        .certify_fresh(Certificate {
            offer: offer.clone(),
            ballots,
        })
        .await
        .unwrap();
    assert_eq!(plan.organizer, a.member.principal);
    assert_eq!(plan.unheard, [c.member.principal].into());
    let next = plan.destination;
    let second = b.member.endpoint.clone();
    for endpoint in [&owner, &second] {
        endpoint
            .assemble_fresh(certificate.clone(), agreements.clone())
            .await
            .unwrap();
    }
    let shown = Assembly {
        certificate,
        agreements,
    };
    let (_, work) = Box::pin(rtk_broker::accept_fresh_agreements(&config, shown))
        .await
        .unwrap();
    let letters = owner.fresh_invitations(next).await.unwrap();
    let [(_, letter)] = letters.try_into().unwrap();
    let answer = second.consent_fresh(letter).await.unwrap();
    let work = work.into_iter().next().unwrap();
    owner.take_lost_home(next, work).await.unwrap();
    let opening = owner.fresh_opening(next).await.unwrap();
    let receipt = Box::pin(rtk_broker::open_successor(&config, opening))
        .await
        .unwrap();
    owner.activate_fresh(receipt.clone()).await.unwrap();
    let server = Box::pin(rtk_broker::launch(&config, false)).await.unwrap();
    a.connect(&world, next, server.local_addr).await;
    a.say(next, "one is here already").await;

    // The third person comes with what they know while the second has not entered yet.
    let missed = third.missed_changes(offer).await.unwrap().unwrap();
    let (_, queued) = owner.bring_late(next, missed).await.unwrap();
    let seq = a
        .client
        .wait_accepted(queued.unwrap(), sdk::WAIT)
        .await
        .unwrap();
    a.sees(next, seq, &["one is here already"]).await;
    for list in owner.waiting_changes(next).await.unwrap() {
        let yes = owner
            .decide_late(next, list.message.seq, true)
            .await
            .unwrap();
        let seq = a.client.wait_accepted(yes, sdk::WAIT).await.unwrap();
        a.sees(next, seq, &["one is here already"]).await;
    }
    loop {
        let made = owner.take_late(next).await.unwrap();
        assert!(made.refused.is_empty(), "{:?}", made.refused);
        assert!(made.failed.is_empty(), "{:?}", made.failed);
        let Some((_, rtk_sdk::LateStep::Commit(id) | rtk_sdk::LateStep::Message(id))) = made.queued
        else {
            break;
        };
        let seq = a.client.wait_accepted(id, sdk::WAIT).await.unwrap();
        a.sees(next, seq, &["one is here already"]).await;
    }
    // Two people can't give three approvals, and messages still go earlier.
    assert_eq!(owner.space_info(next).await.unwrap().retention, short);
    let stopped = async |endpoint: &rtk_sdk::Endpoint| {
        let held = endpoint.andons(next).await.unwrap();
        held.iter()
            .any(|(scope, held)| *scope == stop && held.pause_dispatch)
    };
    assert!(stopped(&owner).await);
    if removed {
        let refused = owner.admit_fresh(&a.client, answer).await.unwrap_err();
        assert_eq!(refused.outcome(), Outcome::NotAdmitted, "{refused}");
        assert!(owner.fresh_invitations(next).await.unwrap().is_empty());
        let members = owner.space_info(next).await.unwrap().members;
        assert_eq!(members, [a.member.principal].into());
    } else {
        // An ordinary change of rules doesn't shut out whoever agreed under the earlier ones.
        let mut role = deputies(1, &["space:admin", "invite"]);
        role.holders = [b.member.principal].into();
        let id = owner
            .write_role(next, role, rtk_sdk::RoleMutation::Edit)
            .await
            .unwrap();
        let seq = a.client.wait_accepted(id, sdk::WAIT).await.unwrap();
        a.sees(next, seq, &["one is here already"]).await;
        let welcome = owner.admit_fresh(&a.client, answer).await.unwrap();
        second.enter_fresh(receipt, welcome).await.unwrap();
        assert!(stopped(&second).await, "the stop comes with the admission");
        let info = second.space_info(next).await.unwrap();
        assert_eq!(info.retention, short);
        assert!(second.waiting_changes(next).await.unwrap().is_empty());
        b.connect(&world, next, server.local_addr).await;
        let seq = b.say(next, "now both are").await;
        a.sees(next, seq, &["one is here already", "now both are"])
            .await;
        b.client.stop().await.unwrap();
    }
    a.client.stop().await.unwrap();
    server.shutdown().await;
}

async fn temporary_administrator(expire_before_transfer: bool) {
    let world = World::new().await;
    let first = world.start(world.env.seed, None).await.unwrap();
    let a = Seat::new(&world.env, &world.pki, &first, 9241).await;
    let b = Seat::new(&world.env, &world.pki, &first, 9242).await;
    sdk::introduce(&a.member, &b.member).await;
    let owner = &a.member.endpoint;
    let space = owner
        .create_space(
            world.pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    owner.publish_space(&a.client, space).await.unwrap();
    joins(&a, &b, space).await;
    let end = owner
        .now()
        .saturating_add(rtk_types::DurationMs::from_mins(10));
    let role = rtk_sdk::RoleWrite {
        role: "deputy".into(),
        expected: Generation(0),
        rights: [rtk_policy::Right::new("space:admin").unwrap()].into(),
        constraints: Default::default(),
        holders: [b.member.principal].into(),
        parents: Vec::new(),
        expires: Some(end),
        reason: "temporary administrator".into(),
        stop: Default::default(),
    };
    let id = owner
        .write_role(space, role, rtk_sdk::RoleMutation::Create)
        .await
        .unwrap();
    let seq = a.client.wait_accepted(id, sdk::WAIT).await.unwrap();
    a.sees(space, seq, &[]).await;
    name_successor(&a, space).await;
    let tip = a.say(space, "before the deadline").await;
    b.sees(space, tip, &["before the deadline"]).await;
    a.client.stop().await.unwrap();
    b.client.stop().await.unwrap();
    // Complete the signed audit pass before stopping the original service.
    assert!(
        !first
            .audit_records(Scope::Space(space), 1)
            .await
            .unwrap()
            .is_empty()
    );
    first.shutdown().await;
    let proposal = world.propose(space, SECOND).await.unwrap();
    if expire_before_transfer {
        // Even a second administrator attesting to the same current rules
        // cannot justify discarding the role change that established them.
        let offer = rtk_proto::Signed::sign(
            rtk_broker::succession::Offer {
                files: None,
                vouched: Vec::new(),
                unaudited: 0,
                lost: None,
                checked_at: world.pki.now(),
                epoch: owner.space_info(space).await.unwrap().epoch,
                generations: Default::default(),
                proposal: proposal.clone(),
            },
            &signer(&SECOND),
        )
        .unwrap();
        let full = owner.succession_history(offer.clone()).await.unwrap();
        let mut shorter = b
            .member
            .endpoint
            .succession_history(offer.clone())
            .await
            .unwrap()
            .statement;
        shorter.records.retain(|row| row.statement.seq < seq);
        let key = b
            .member
            .keystore
            .signing_key(rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap();
        let draft = rtk_sdk::FreshDraft {
            later: Vec::new(),
            offer,
            reports: vec![full, rtk_proto::Signed::sign(shorter, &key).unwrap()],
            members: None,
        };
        assert!(matches!(
            owner.draft_fresh(draft).await,
            Err(SdkError::SuccessionHistory(rtk_broker::succession::HistoryGap::Governance { position })) if position == seq.0
        ));
    }
    let votes = vec![a.vote(&proposal).await, b.vote(&proposal).await];
    let decision = Appointment {
        changes: Default::default(),
        continuity: None,
        statement: votes[0].statement.decision.clone(),
        votes,
    };
    if expire_before_transfer {
        world.clock.set(660_000);
        let refused = world.start(SECOND, Some(decision)).await;
        let refusal = refused.err().unwrap();
        assert_eq!(refusal.outcome(), Outcome::PolicyDenied, "{refusal:?}");
        let lease = SequencerLease::new(proposal.authority.generation, proposal.previous);
        drop(world.primary.sequenced(space, lease).await.unwrap());
        return;
    }
    failpoints::set("succession.after_primary", Action::Error);
    let interrupted = world.start(SECOND, Some(decision.clone())).await;
    failpoints::remove("succession.after_primary");
    assert!(matches!(
        interrupted,
        Err(rtk_broker::BrokerError::Refused(Outcome::Fenced))
    ));
    world.clock.set(660_000);
    let second = world.start(SECOND, None).await.unwrap();
    let installed = second.installed(space).await.unwrap();
    assert!(installed.statement.1 < end);
    assert!(owner.now() >= end);
    for seat in [&a, &b] {
        seat.member
            .endpoint
            .adopt_succession(proposal.clone(), decision.clone(), installed.clone())
            .await
            .unwrap();
        assert_eq!(
            seat.member.endpoint.sequencer_key(space).await.unwrap(),
            second.verifying_key()
        );
    }
    second.shutdown().await;
}

async fn postgres_journey(lose_quorum: bool) {
    if let Some(world) = postgres_world().await {
        journey(world, lose_quorum).await;
    }
}

async fn postgres_world()
-> Option<World<rtk_store_pg::PostgresPrimaryStore, rtk_store_pg::PostgresJournalStore>> {
    let env = Env::new(Backend::Postgres).await?;
    let pg = env.pg.as_ref().unwrap();
    let primary = rtk_store_pg::PostgresPrimaryStore::from_pool(pg.pool(&pg.primary, 16))
        .await
        .unwrap();
    let authority =
        rtk_store_pg::PostgresJournalStore::from_pool(pg.pool(&pg.authority, 8), &primary)
            .await
            .unwrap();
    let evidence =
        rtk_store_pg::PostgresJournalStore::from_pool(pg.pool(&pg.evidence, 8), &primary)
            .await
            .unwrap();
    Some(World::with_stores(primary, authority, evidence, env))
}

// A genuine signature and a self-consistent chain are insufficient. A new
// replay must extend both the endpoint's records and the quorum's checkpoint.
async fn rejected_replay(
    member: &sdk::Member,
    pki: &sdk::Pki,
    key: &SigningKey,
    space: SpaceId,
    generation: Generation,
    entries: Vec<rtk_proto::JournalEntry>,
) {
    let endpoint = &member.endpoint;
    let nonce = endpoint.begin_evidence_replay(space).await.unwrap();
    let mut head = endpoint.replay_evidence(space, entries).await.unwrap();
    head.generation = generation;
    let proof = rtk_proto::Signed::sign(
        rtk_sdk::EvidenceHead {
            space,
            nonce,
            head,
            at: pki.now(),
            gaps: Default::default(),
            claims: Default::default(),
        },
        key,
    )
    .unwrap();
    assert_eq!(
        endpoint
            .finish_evidence_replay(proof, None)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::OutcomeUnknown {
            reason: Some(rtk_types::UnknownReason::EvidenceGap)
        }
    );
}

// Keep the folder through startup sweeps too. The early exit when
// PostgreSQL loses its quorum must also lift this process-wide fault.
struct PendingUnlink;

impl PendingUnlink {
    const POINT: &'static str = "blob.after_inventory_delete";

    fn interrupt() -> Self {
        failpoints::set(Self::POINT, Action::Error);
        Self
    }
}

impl Drop for PendingUnlink {
    fn drop(&mut self) {
        failpoints::remove(Self::POINT);
    }
}

/// Both files of the first message still open, and nothing was reported lost.
async fn files_stay(seat: &Seat, space: SpaceId, message: rtk_types::MessageRef) -> bool {
    let endpoint = &seat.member.endpoint;
    for (index, text) in [b"before the move".as_slice(), b"still here"]
        .iter()
        .enumerate()
    {
        let read = endpoint
            .read_attachment(message, index, 4096, &seat.client)
            .await;
        assert_eq!(read.unwrap().as_slice(), *text);
    }
    endpoint.lost_files(space).await.unwrap().is_none()
}

async fn journey<P: JournalApplier + Clone + 'static, J: JournalStore + Clone + 'static>(
    world: World<P, J>,
    lose_quorum: bool,
) {
    let World {
        listen: _,
        state: _,
        replacements: _,
        push,
        clock,
        env,
        pki,
        primary,
        authority,
        evidence,
    } = &world;
    let first = world.start(env.seed, None).await.unwrap();
    assert_eq!(first.verifying_key(), pki.broker.verifying_key());
    let mut a = Seat::new(env, pki, &first, 9201).await;
    let mut b = Seat::new(env, pki, &first, 9202).await;
    sdk::introduce(&a.member, &b.member).await;
    let owner = &a.member.endpoint;
    let platform = rtk_sdk::PushPlatform::Apns;
    b.member
        .endpoint
        .register_push(platform, vec![38; 32])
        .await
        .unwrap();
    sdk::eventually(&b.member.endpoint, || async {
        b.member.endpoint.push_status().await.unwrap() == rtk_sdk::PushStatus::Registered(platform)
    })
    .await;
    let space = owner
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Direct),
            SpaceKind::Direct {
                peer: b.member.principal,
            },
        )
        .await
        .unwrap();
    let scope = Scope::Space(space);
    owner.publish_space(&a.client, space).await.unwrap();
    a.client.flush();
    joins(&a, &b, space).await;
    assert_eq!(
        world.propose(space, SECOND).await.unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    let successors = [SECOND, THIRD, FOURTH].map(|seed| {
        BrokerKeys::from_seed(&seed, "rtk.broker.kt")
            .unwrap()
            .broker_id()
    });
    let generation = owner.space_info(space).await.unwrap().policy_generation;
    // Naming a replacement cannot grant general policy administration.
    assert_eq!(
        owner
            .change_space_policy(
                space,
                generation,
                rtk_sdk::space_management::PolicyChange {
                    successors: Some(successors.into()),
                    approval_threshold: Some(2),
                    ..Default::default()
                }
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    let (change, _) = owner
        .change_space_policy(
            space,
            generation,
            rtk_sdk::space_management::PolicyChange {
                successors: Some(successors.into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    a.client.flush();
    a.client.wait_accepted(change, sdk::WAIT).await.unwrap();
    // Publication can stop on either side of the atomic name change.
    // A retry must find either no file or the complete projection.
    if env.backend == Backend::Sqlite {
        for (point, published) in [
            ("succession.before_feed_write", false),
            ("succession.after_feed_publish", true),
        ] {
            failpoints::set(point, Action::Error);
            let result = owner.publish_managed_policy(&a.client, space).await;
            failpoints::remove(point);
            assert!(result.is_err(), "{point}");
            assert_eq!(env.path("first/member-feed.key").exists(), published);
        }
    }
    owner
        .publish_managed_policy(&a.client, space)
        .await
        .unwrap();
    // A previously authorized drop box. Direct chat does not confer a
    // general right to create links, so use the signed broker fixture.
    let identity = owner.identity().await.unwrap();
    let voter = common::Identity {
        principal: a.member.principal,
        device: a.member.device,
        key: a
            .member
            .keystore
            .signing_key(rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap(),
        certificate: identity.certificate,
        credential: identity.credential,
    };
    let (creation, declaration, _) =
        live_links::make_box(evidence, space, &voter, first.broker_id(), false).await;
    let link = declaration.link;
    a.client
        .domain_request(
            rtk_links::endpoint::capability(rtk_links::LinkLevel::L1)
                .parse()
                .unwrap(),
            rtk_links::endpoint::CREATE.into(),
            creation.statement,
        )
        .await
        .unwrap();
    assert!(
        a.client
            .link_inventory(space)
            .await
            .unwrap()
            .contains_key(&link)
    );
    a.client.synchronize_evidence(space).await.unwrap();
    let known = evidence.head(scope).await.unwrap();
    assert_eq!(known.position, 1);
    let (other_creation, other, _) =
        live_links::make_box(evidence, space, &voter, first.broker_id(), false).await;
    a.client
        .domain_request(
            rtk_links::endpoint::capability(rtk_links::LinkLevel::L1)
                .parse()
                .unwrap(),
            rtk_links::endpoint::CREATE.into(),
            other_creation.statement,
        )
        .await
        .unwrap();
    let entries = evidence.read_from(scope, 1, 128).await.unwrap();
    assert_eq!(entries.len(), 2);
    a.client.synchronize_evidence(space).await.unwrap();
    // An authorized end survives the restart, and is no evidence of data loss.
    let attachment = owner
        .prepare_attachment(
            space,
            std::io::Cursor::new(vec![1; 16]),
            "temporary.bin".into(),
            "application/octet-stream".into(),
            4096,
            &a.client,
        )
        .await
        .unwrap();
    let blob = attachment.info().ciphertext_hash;
    let _: rtk_broker::wire::Accepted = a
        .client
        .request(&rtk_broker::blob::BlobDelete { space, blob }, sdk::WAIT)
        .await
        .unwrap();
    let gone: rtk_sdk::Result<rtk_broker::blob::BlobChunk> = a
        .client
        .request(
            &rtk_broker::blob::BlobGet {
                space,
                blob,
                index: 0,
            },
            sdk::WAIT,
        )
        .await;
    assert_eq!(gone.unwrap_err().outcome(), Outcome::NotFound);
    let file = owner
        .prepare_attachment(
            space,
            std::io::Cursor::new(b"before the move".to_vec()),
            "before.txt".into(),
            "text/plain".into(),
            4096,
            &a.client,
        )
        .await
        .unwrap();
    let mut compose = rtk_sdk::Compose::new(
        space,
        owner.space_info(space).await.unwrap().main_thread,
        rtk_proto::Payload::Text(rtk_proto::TextPayload {
            text: "one".into(),
            supersedes: None,
        }),
    );
    compose.attachments.push(file);
    compose.attachments.push(
        owner
            .prepare_attachment(
                space,
                std::io::Cursor::new(b"still here".to_vec()),
                "second.txt".into(),
                "text/plain".into(),
                4096,
                &a.client,
            )
            .await
            .unwrap(),
    );
    // The draft's own time is still in the future after the takeover.
    // Its deletion must win while the folder survives a stop.
    let deadline = pki
        .now()
        .saturating_add(rtk_types::DurationMs::from_days(1));
    let retiring = owner
        .prepare_attachment(
            space,
            std::io::Cursor::new(b"retired before the move".to_vec()),
            "retired.txt".into(),
            "text/plain".into(),
            4096,
            &a.client,
        )
        .await
        .unwrap();
    let retired = retiring.info().ciphertext_hash;
    let id = owner.send(compose).await.unwrap();
    let one = a.client.wait_accepted(id, sdk::WAIT).await.unwrap();
    let attached = owner.sent_ref(id).await.unwrap();
    b.sees(space, one, &["one"]).await;
    let tip = b.say(space, "two").await;
    a.sees(space, tip, &["one", "two"]).await;
    a.client.synchronize_burns().await.unwrap();
    assert_eq!(
        a.member.endpoint.space_info(space).await.unwrap().state,
        rtk_sdk::SpaceState::Active
    );
    let deletion = rtk_broker::blob::BlobDelete {
        space,
        blob: retired,
    };
    let read = rtk_broker::blob::BlobGet {
        space,
        blob: retired,
        index: 0,
    };
    let chunk = env
        .path("first/blobs")
        .join(data_encoding::HEXLOWER.encode(space.as_bytes()))
        .join(data_encoding::HEXLOWER.encode(&retired))
        .join("0");
    let _: rtk_broker::blob::BlobChunk = a.client.request(&read, sdk::WAIT).await.unwrap();
    let interrupted = PendingUnlink::interrupt();
    let reply: rtk_sdk::Result<rtk_broker::wire::Accepted> =
        a.client.request(&deletion, sdk::WAIT).await;
    assert!(reply.is_err());
    let ended: rtk_sdk::Result<rtk_broker::blob::BlobChunk> =
        a.client.request(&read, sdk::WAIT).await;
    assert_eq!(ended.unwrap_err().outcome(), Outcome::NotFound);
    assert!(chunk.is_file());
    a.client.stop().await.unwrap();
    b.client.stop().await.unwrap();
    let audit = first.audit_records(scope, 1).await.unwrap();
    assert!(!audit.is_empty());
    for row in &audit {
        row.verify(&first.verifying_key()).unwrap();
    }
    first.shutdown().await;
    // The low-level link fixture appends its attempts directly. Before losing
    // the old process permanently, let the ordinary restart replay them.
    let replay = world.start(env.seed, None).await.unwrap();
    replay.shutdown().await;
    assert!(chunk.is_file());
    let applied = primary
        .applied_head(JournalKind::Evidence, scope)
        .await
        .unwrap();
    let durable = evidence.head(scope).await.unwrap();
    assert!(durable.position >= 2);
    assert_eq!(
        (applied.position, applied.hash),
        (durable.position, durable.hash)
    );
    let last = primary
        .read_space_from(space, tip, 1)
        .await
        .unwrap()
        .remove(0);
    assert_eq!(last.seq, tip);
    // Two successive losses before writing any new item. First only the
    // primary advanced. Then the primary and the authority journal did.
    let holder = first.broker_id();
    let first_acquisition = Leases::single(holder)
        .acquire(scope, authority.head(scope).await.unwrap().generation)
        .await
        .unwrap();
    primary
        .advance_generation(space, first_acquisition.generation, holder)
        .await
        .unwrap();
    // An earlier ballot arrives during an interrupted old lease acquisition.
    // A refusal must not even finish the old lease on the two journals.
    let before = (
        authority.head(scope).await.unwrap(),
        evidence.head(scope).await.unwrap(),
    );
    let obsolete = rtk_delivery::SuccessionStatement {
        selection: None,
        space,
        new_broker: successors[0],
        generation: first_acquisition.generation,
        anchor: rtk_delivery::Anchor {
            seq: Seq(tip.0 - 1),
            hash: [61; 32],
        },
    };
    let old_vote = rtk_proto::Signed::sign(
        rtk_delivery::BindingVote {
            retirement: None,
            device: a.member.device,
            decision: obsolete.clone(),
        },
        &voter.key,
    )
    .unwrap();
    let refused = world
        .start(
            SECOND,
            Some(Appointment {
                changes: Default::default(),
                continuity: None,
                statement: obsolete,
                votes: vec![old_vote],
            }),
        )
        .await;
    let error = refused.err().unwrap();
    assert_eq!(error.outcome(), Outcome::Fenced);
    assert!(
        error
            .explanation()
            .unwrap()
            .contains(&format!("positions {} through {}", tip.0, tip.0))
    );
    assert_eq!(
        (
            authority.head(scope).await.unwrap(),
            evidence.head(scope).await.unwrap()
        ),
        before
    );
    drop(primary.sequenced(space, first_acquisition).await.unwrap());
    let kept = primary.read_space_from(space, tip, 1).await.unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].ciphertext, last.ciphertext);
    let repaired = world.propose(space, SECOND).await.unwrap();
    assert_eq!(repaired.authority.generation, first_acquisition.generation);
    assert_eq!(repaired.evidence.generation, first_acquisition.generation);
    let old = Leases::single(holder)
        .acquire(scope, first_acquisition.generation)
        .await
        .unwrap();
    primary
        .advance_generation(space, old.generation, holder)
        .await
        .unwrap();
    authority
        .advance_generation(scope, old.generation, holder)
        .await
        .unwrap();
    assert_eq!(
        evidence.head(scope).await.unwrap().generation,
        first_acquisition.generation
    );
    let proposal = world.propose(space, SECOND).await.unwrap();
    assert_eq!(proposal.history.len() as u64, tip.0);
    let inspection = rtk_broker::succession::Offer {
        files: None,
        vouched: Vec::new(),
        unaudited: 0,
        lost: None,
        epoch: 1,
        generations: Default::default(),
        checked_at: pki
            .now()
            .checked_sub(rtk_types::DurationMs::from_mins(6))
            .unwrap(),
        proposal: proposal.clone(),
    };
    let stale = rtk_proto::Signed::sign(inspection.clone(), &signer(&SECOND)).unwrap();
    assert_eq!(
        owner.inspect_succession(stale).await.unwrap_err().outcome(),
        Outcome::PolicyStaleSyncRequired
    );
    let untrusted = rtk_proto::Signed::sign(inspection, &pki.broker).unwrap();
    assert_eq!(
        owner
            .inspect_succession(untrusted)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::SignatureInvalid
    );
    assert_eq!(
        world.propose(space, [93; 32]).await.unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    // Even with every message present, this would silently lose evidence.
    for prefix in [true, false] {
        let mut wrong = proposal.clone();
        if prefix {
            wrong.evidence.position = known.position;
            wrong.evidence.hash = known.hash;
        } else {
            wrong.evidence.hash.0[0] ^= 1;
        }
        let error = owner.approve_succession(wrong, None).await.unwrap_err();
        assert_eq!(error.outcome(), Outcome::Fenced);
        assert!(error.explanation().unwrap().contains("execution evidence"));
        assert!(owner.succession_vote(space).await.unwrap().is_none());
    }
    // A shorter report, a local gap, and a disagreement inside the
    // overlap are distinct. Neither side can choose a convenient prefix.
    let mut short = proposal.clone();
    short.history.truncate(usize::try_from(tip.0 - 2).unwrap());
    let mut long = proposal.clone();
    long.history.extend([[91; 32], [92; 32]]);
    let mut different = short.clone();
    different.history[0][0] ^= 1;
    for (wrong, expected, detail) in [
        (
            short,
            Outcome::Fenced,
            format!("leave out positions {} through {}", tip.0 - 1, tip.0),
        ),
        (
            long,
            Outcome::Fenced,
            format!("missing positions {} through {}", tip.0 + 1, tip.0 + 2),
        ),
        (
            different,
            Outcome::HeaderMismatch,
            "differ at position 1".to_owned(),
        ),
    ] {
        let error = owner.approve_succession(wrong, None).await.unwrap_err();
        assert_eq!(error.outcome(), expected);
        assert!(error.explanation().unwrap().contains(&detail), "{error}");
        assert!(owner.succession_vote(space).await.unwrap().is_none());
        assert!(owner.succession_routes().await.unwrap().is_empty());
        assert_eq!(owner.space_info(space).await.unwrap().cursor, tip);
    }
    // Verification of one inspection does not extend to a confirmation
    // after it expired, or to the ordering-only proposal for another server.
    let third_proposal = world.propose(space, THIRD).await.unwrap();
    let at = pki
        .now()
        .checked_sub(rtk_types::DurationMs::from_mins(4))
        .unwrap();
    let report = rtk_broker::succession::Offer {
        files: None,
        vouched: Vec::new(),
        unaudited: 0,
        lost: None,
        checked_at: at,
        epoch: 1,
        generations: Default::default(),
        proposal: third_proposal.clone(),
    };
    owner
        .inspect_succession(rtk_proto::Signed::sign(report, &signer(&THIRD)).unwrap())
        .await
        .unwrap();
    let Err(SdkError::CeremonyRequired(review)) =
        owner.approve_succession(third_proposal, None).await
    else {
        panic!("review required")
    };
    let displayed = owner.proposal(review).await.unwrap();
    assert!(displayed.text.contains(&at.rfc3339()));
    let approval = owner
        .confirm_proposal(
            displayed.proposal,
            CeremonyDecision::Confirm,
            CeremonyChannel::SeparateDevice,
        )
        .await
        .unwrap();
    clock.set(120_000);
    assert_eq!(
        owner
            .confirm_succession(review, approval)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyStaleSyncRequired
    );
    clock.set(0);
    assert!(owner.succession_vote(space).await.unwrap().is_none());
    let vote = a.vote(&proposal).await;
    let retry = owner
        .approve_succession(proposal.clone(), None)
        .await
        .unwrap();
    assert_eq!(retry, vote);
    assert_eq!(
        vote.statement.decision.generation,
        Generation(old.generation.0 + 1)
    );
    let new = SequencerLease::new(vote.statement.decision.generation, successors[0]);
    let mut appointment = Appointment {
        changes: Default::default(),
        continuity: None,
        statement: vote.statement.decision.clone(),
        votes: vec![vote.clone()],
    };
    assert!(
        world
            .start(SECOND, Some(appointment.clone()))
            .await
            .is_err()
    );
    appointment.votes.push(vote);
    assert!(
        world
            .start(SECOND, Some(appointment.clone()))
            .await
            .is_err()
    );
    let competing = world.propose(space, THIRD).await.unwrap();
    assert_eq!(
        owner
            .approve_succession(competing, None)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::CasConflict
    );
    appointment.votes[1] = b.vote(&proposal).await;
    // Even both signatures do not establish a source space in empty stores.
    let empty = World::new().await;
    // Supply even the original projection file. It cannot establish membership.
    std::fs::create_dir_all(empty.env.path("first")).unwrap();
    std::fs::copy(
        env.path("first/member-feed.key"),
        empty.env.path("first/member-feed.key"),
    )
    .unwrap();
    let absent = empty.start(SECOND, Some(appointment.clone())).await;
    assert_eq!(absent.err().unwrap().outcome(), Outcome::PolicyDenied);
    assert_eq!(empty.authority.head(scope).await.unwrap().position, 0);
    drop(empty);
    // A vote replayed with the other member's device ID contributes no signature.
    let mut invented = appointment.clone();
    invented.votes[1].signature = invented.votes[0].signature;
    assert!(world.start(SECOND, Some(invented)).await.is_err());
    let mut stale = appointment.clone();
    stale.statement.generation = old.generation;
    assert!(world.start(SECOND, Some(stale)).await.is_err());
    assert!(world.start(THIRD, Some(appointment.clone())).await.is_err());
    assert_eq!(authority.head(scope).await.unwrap(), proposal.authority);
    drop(primary.sequenced(space, old).await.unwrap());

    // Simulate an unreadable row in the surviving storage, then restore access.
    let missing = async |flag: bool| {
        if let Some(pg) = &env.pg {
            let conn = pg.pool(&pg.primary, 1).get().await.unwrap();
            assert_eq!(
                conn.execute(
                    "UPDATE space_log SET burned=$1 WHERE space_id=$2 AND seq=1",
                    &[&flag, &space.as_bytes().as_slice()]
                )
                .await
                .unwrap(),
                1
            );
            return;
        }
        let db = rusqlite::Connection::open(env.path(&Stores::main(env).primary)).unwrap();
        assert_eq!(
            db.execute(
                "UPDATE space_log SET burned=?1 WHERE space_id=?2 AND seq=1",
                rusqlite::params![flag, space.as_bytes()]
            )
            .unwrap(),
            1
        );
    };
    missing(true).await;
    assert!(
        world
            .start(SECOND, Some(appointment.clone()))
            .await
            .is_err()
    );
    missing(false).await;
    drop(primary.sequenced(space, old).await.unwrap());
    for (point, auth, proof) in [
        ("succession.after_primary", old, old),
        ("succession.after_authority_fence", new, old),
        ("succession.after_evidence_fence", new, new),
        ("journal.after_domain_write", new, new),
    ] {
        failpoints::set(point, Action::Error);
        let failed = world.start(SECOND, Some(appointment.clone())).await;
        failpoints::remove(point);
        assert!(failed.is_err(), "{point}");
        if lose_quorum && point == "succession.after_primary" {
            let pg = env.pg.as_ref().unwrap();
            // Disposable cluster. A physical slot without synchronous standbys
            // makes this primary async-only. No replica promotion is simulated.
            pg.execute(
                &pg.primary,
                "SELECT pg_create_physical_replication_slot('succession_async')",
            )
            .await;
            assert_eq!(
                primary.primary_durability().await.unwrap(),
                rtk_store::Durability::AsyncOnly
            );
            let before = authority.head(scope).await.unwrap();
            let retry = world.start(SECOND, Some(appointment.clone())).await;
            let after = authority.head(scope).await.unwrap();
            if let Ok(server) = &retry {
                server.shutdown().await;
            }
            assert_eq!(after, before, "advanced the journal while async-only");
            assert_eq!(retry.err().unwrap().outcome(), Outcome::CapabilityAbsent);
            // This probe ends with an intentionally unavailable quorum.
            return;
        }
        if point != "journal.after_domain_write" {
            let returned = world.start(env.seed, None).await;
            assert_eq!(returned.err().unwrap().outcome(), Outcome::Fenced);
        }
        world.fenced(space, old, new).await;
        let head = authority.head(scope).await.unwrap();
        assert_eq!(head.generation, auth.generation);
        assert_eq!(
            evidence.head(scope).await.unwrap().generation,
            proof.generation
        );
        assert_eq!(
            head.position,
            proposal.authority.position + u64::from(point == "journal.after_domain_write")
        );
        assert_eq!(
            primary
                .applied_head(JournalKind::Authority, scope)
                .await
                .unwrap()
                .position,
            proposal.authority.position
        );
    }
    let second = world.start(SECOND, None).await.unwrap();
    let installed = second.installed(space).await.unwrap();
    assert_eq!(installed.statement.0, appointment.statement);
    let mut short = appointment.clone();
    short.votes.pop();
    assert!(
        owner
            .adopt_succession(proposal.clone(), short, installed.clone())
            .await
            .is_err()
    );
    assert_eq!(
        owner.sequencer_key(space).await.unwrap(),
        first.verifying_key()
    );
    let head = authority.head(scope).await.unwrap();
    assert_eq!(head.position, proposal.authority.position + 1);
    assert_eq!(
        primary
            .applied_head(JournalKind::Authority, scope)
            .await
            .unwrap(),
        head
    );
    for seat in [&mut a, &mut b] {
        seat.member
            .endpoint
            .adopt_succession(proposal.clone(), appointment.clone(), installed.clone())
            .await
            .unwrap();
        assert_eq!(
            seat.member.endpoint.sequencer_key(space).await.unwrap(),
            second.verifying_key()
        );
        seat.connect(&world, space, second.local_addr()).await;
        seat.client.synchronize_burns().await.unwrap();
        assert_eq!(
            seat.member.endpoint.space_info(space).await.unwrap().state,
            rtk_sdk::SpaceState::Active
        );
        seat.client.refresh_authority().await.unwrap();
        assert_eq!(
            seat.member.endpoint.space_info(space).await.unwrap().state,
            rtk_sdk::SpaceState::Active
        );
    }
    // Read over the replacement connection, not the recipient's cache.
    assert!(pki.now() < deadline);
    let ended: rtk_sdk::Result<rtk_broker::blob::BlobChunk> =
        a.client.request(&read, sdk::WAIT).await;
    assert_eq!(ended.unwrap_err().outcome(), Outcome::NotFound);
    assert!(chunk.is_file());
    drop(interrupted);
    let _: rtk_broker::wire::Accepted = a.client.request(&deletion, sdk::WAIT).await.unwrap();
    assert!(!chunk.exists());
    // The other endpoint had no independent replay of these attempts.
    // Its very first replay still has to include the voted journal.
    rejected_replay(
        &b.member,
        pki,
        &signer(&SECOND),
        space,
        appointment.statement.generation,
        vec![entries[0].clone()],
    )
    .await;
    b.client.synchronize_evidence(space).await.unwrap();
    // Live explanations check the voted prefix from the disposable replay.
    // The durable staging rows have already been cleared.
    b.member
        .endpoint
        .diagnose_message(attached, false, None, Some(&b.client))
        .await
        .unwrap();
    // A longer, freshly signed replay also has to extend the appointment.
    // Two real attempts presented in reverse order, then one more.
    let mut previous = rtk_proto::JournalHead::genesis(scope);
    let mut other_order = Vec::new();
    for event in entries.iter().rev() {
        let next = rtk_proto::JournalEntry::after(
            &previous,
            event.generation(),
            event.dedup_key(),
            event.body().to_vec(),
        )
        .unwrap();
        previous = next.head();
        other_order.push(next);
    }
    let extra = live_links::make(
        evidence,
        space,
        &voter,
        second.broker_id(),
        rtk_links::LinkLevel::L1,
        rtk_links::RetrievalMode::Repeatable,
        false,
    )
    .await;
    let extra = rtk_proto::EvidenceEvent::Attempt(Box::new(extra.creation.statement.attempt));
    let generation = evidence.head(scope).await.unwrap().generation;
    other_order.push(
        rtk_proto::JournalEntry::after(
            &previous,
            generation,
            extra.dedup_key().unwrap(),
            extra.to_body().unwrap(),
        )
        .unwrap(),
    );
    rejected_replay(
        &b.member,
        pki,
        &signer(&SECOND),
        space,
        generation,
        other_order,
    )
    .await;
    b.client.synchronize_evidence(space).await.unwrap();
    let former = rtk_kt::sign_operator_statement(
        rtk_broker::operator_statement(&common::operator()),
        &pki.broker,
    )
    .unwrap();
    assert_eq!(
        a.member
            .endpoint
            .record_successor_operator(space, former, "https://localhost".into())
            .await
            .unwrap_err()
            .outcome(),
        Outcome::SignatureInvalid
    );
    let preserved = second.audit_records(scope, 1).await.unwrap();
    assert!(preserved.starts_with(&audit));
    // The recipient has never fetched these bytes. Ask the replacement now.
    assert_eq!(
        b.member
            .endpoint
            .read_attachment(attached, 0, 4096, &b.client)
            .await
            .unwrap()
            .as_slice(),
        b"before the move"
    );
    assert_eq!(
        b.member
            .endpoint
            .read_attachment(attached, 1, 4096, &b.client)
            .await
            .unwrap()
            .as_slice(),
        b"still here"
    );
    assert!(
        b.client
            .link_inventory(space)
            .await
            .unwrap()
            .contains_key(&link)
    );
    // The same signed invalidation as the background worker (§13.8), routed
    // through both the endpoint and server's per-space session gates.
    assert!(
        b.client
            .link_inventory(space)
            .await
            .unwrap()
            .contains_key(&other.link)
    );
    a.client
        .domain_request(
            rtk_links::endpoint::capability(rtk_links::LinkLevel::L1)
                .parse()
                .unwrap(),
            rtk_links::endpoint::INVALIDATE.into(),
            rtk_links::wire::InvalidateLink {
                link: other.link,
                space,
                device: voter.device,
                cause: rtk_links::wire::InvalidationCause::CreatorAuthorityLost,
            },
        )
        .await
        .unwrap();
    assert!(
        !b.client
            .link_inventory(space)
            .await
            .unwrap()
            .contains_key(&other.link)
    );
    let listed = a
        .client
        .link_list(space, None, 32, "https://localhost".into())
        .await
        .unwrap();
    // Inventory advertises live links. The creator's list retains ended links too.
    use rtk_links::machine::State;
    assert_eq!(listed.len(), 2);
    assert!(
        listed
            .iter()
            .any(|l| l.declaration.link == link && l.state == State::Live)
    );
    assert!(
        listed
            .iter()
            .any(|l| l.declaration.link == other.link && l.state == State::ServingRevoked)
    );
    // Control requests about other spaces cannot use this connection.
    let outside = SpaceId::from_bytes([188; 16]);
    let refused: rtk_sdk::Result<rtk_proto::CursorEnd> = a
        .client
        .request(
            &rtk_proto::CursorRead {
                space: outside,
                after: Seq(0),
                max: 1,
            },
            sdk::WAIT,
        )
        .await;
    assert_eq!(refused.unwrap_err().outcome(), Outcome::Fenced);
    // Even a claimed jump in generation gives the retired key no new position.
    let notice = rtk_broker::wire::Notice::Policy(Box::new(rtk_broker::SpacePolicy::new_private(
        a.member.principal,
    )));
    let late = rtk_proto::Signed::sign(
        rtk_proto::DeliveryAnnotation {
            claim_exhausted: false,
            readmitted: None,
            proven_parent: None,
            request_hop_limit: None,
            wake_window: None,
            space,
            seq: Seq(tip.0 + 1),
            generation: Generation(999),
            delivered_at: pki.now(),
            wake_granted: rtk_types::WakeLevel::None,
            header_digest: notice.digest().unwrap(),
            epoch: 1,
            franking_tag: rtk_crypto::FrankingTag([0; 32]),
        },
        &pki.broker,
    )
    .unwrap();
    assert_eq!(
        a.member
            .endpoint
            .apply_initial_broker_notice(rtk_broker::wire::NoticeDeliver::new(late, notice, None))
            .await
            .unwrap_err()
            .outcome(),
        Outcome::SignatureInvalid
    );
    sdk::eventually(&b.member.endpoint, || async {
        b.member.endpoint.push_status_for(space).await.unwrap()
            == rtk_sdk::PushStatus::Registered(platform)
    })
    .await;
    b.client.stop().await.unwrap();
    let mut wake = rtk_sdk::Compose::new(
        space,
        a.member
            .endpoint
            .space_info(space)
            .await
            .unwrap()
            .main_thread,
        rtk_proto::Payload::Text(rtk_proto::TextPayload {
            text: "three".into(),
            supersedes: None,
        }),
    );
    wake.wake = rtk_types::WakeLevel::Normal;
    wake.wake_targets.insert(b.member.principal);
    let sent = a.member.endpoint.send(wake).await.unwrap();
    let next = a.client.wait_accepted(sent, sdk::WAIT).await.unwrap();
    tokio::time::timeout(sdk::WAIT, async {
        while !push.pings().iter().any(|ping| {
            ping.device == (b.member.principal, b.member.device)
                && ping.broker == second.broker_id()
                && ping.platform == platform
        }) {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("the replacement woke the sleeping recipient");
    b.connect(&world, space, second.local_addr()).await;
    assert_eq!(
        b.client.receive_push_ping(sdk::WAIT).await.unwrap(),
        rtk_sdk::PingDecision::Fetch
    );
    assert_eq!(next, Seq(tip.0 + 1));
    b.sees(space, next, &["one", "two", "three"]).await;
    b.member.endpoint.withdraw_push().await.unwrap();
    let ping = *push.pings().last().unwrap();
    tokio::time::timeout(sdk::WAIT, async {
        while rtk_broker::PushDispatcher::ping(&**push, ping)
            .await
            .is_ok()
        {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("the replacement forgot the registration");
    let fourth = b.say(space, "four").await;
    a.sees(space, fourth, &["one", "two", "three", "four"])
        .await;
    a.client.stop().await.unwrap();
    b.client.stop().await.unwrap();
    // The signed link invalidation after appointment is itself a
    // journaled decision. A restart cannot append either event again.
    let before_restart = authority.head(scope).await.unwrap();
    assert_eq!(before_restart.position, head.position + 1);
    second.shutdown().await;
    assert!(world.start(env.seed, None).await.is_err());
    let second = world.start(SECOND, Some(appointment)).await.unwrap();
    let resumed = authority.head(scope).await.unwrap();
    assert_eq!(
        (resumed.position, resumed.hash),
        (before_restart.position, before_restart.hash)
    );
    assert_eq!(second.installed(space).await.unwrap(), installed);
    a.connect(&world, space, second.local_addr()).await;
    assert!(files_stay(&a, space, attached).await);
    let again = a.say(space, "five").await;
    assert_eq!(again, Seq(fourth.0 + 1));
    sdk::eventually(&a.member.endpoint, || async {
        a.member.endpoint.space_info(space).await.unwrap().cursor == again
    })
    .await;
    // If the second broker stopped now, a and b still know exactly
    // which records the first and second servers signed. Inspect only.
    // Reopening a writer can advance its lease without appending any
    // events. The next appointment follows the live journal generation.
    let at_inspection = authority.head(scope).await.unwrap();
    assert_eq!(
        at_inspection.generation,
        evidence.head(scope).await.unwrap().generation
    );
    let replacement = world.propose(space, THIRD).await.unwrap();
    let inspection = rtk_proto::Signed::sign(
        rtk_broker::succession::Offer {
            files: None,
            vouched: Vec::new(),
            unaudited: 0,
            lost: None,
            checked_at: world.pki.now(),
            epoch: a.member.endpoint.space_info(space).await.unwrap().epoch,
            generations: Default::default(),
            proposal: replacement,
        },
        &signer(&THIRD),
    )
    .unwrap();
    let reports = vec![
        a.member
            .endpoint
            .succession_history(inspection.clone())
            .await
            .unwrap(),
        b.member
            .endpoint
            .succession_history(inspection.clone())
            .await
            .unwrap(),
    ];
    for e in [&a.member.endpoint, &b.member.endpoint] {
        let plan = e
            .draft_fresh(rtk_sdk::FreshDraft {
                later: Vec::new(),
                offer: inspection.clone(),
                reports: reports.clone(),
                members: None,
            })
            .await
            .unwrap();
        assert_eq!(plan.statement.anchor.seq, fourth);
        assert_eq!(plan.previous, second.broker_id());
        assert_eq!(plan.statement.generation.0, at_inspection.generation.0 + 1);
    }
    // The intact transfer still works after inspection and catch-up.
    b.connect(&world, space, second.local_addr()).await;
    b.sees(space, again, &["one", "two", "three", "four", "five"])
        .await;
    a.client.stop().await.unwrap();
    b.client.stop().await.unwrap();
    second.shutdown().await;

    // Lose the reply after applying a second appointment. Retrying must not
    // consume a second journal position or require the former server to sign.
    let proposal = world.propose(space, THIRD).await.unwrap();
    assert_eq!(proposal.previous, second.broker_id());
    let votes = vec![a.vote(&proposal).await, b.vote(&proposal).await];
    let later = Appointment {
        changes: Default::default(),
        continuity: None,
        statement: votes[0].statement.decision.clone(),
        votes,
    };
    failpoints::set("succession.after_apply", Action::Error);
    let lost = world.start(THIRD, Some(later.clone())).await;
    failpoints::remove("succession.after_apply");
    assert!(lost.is_err());
    let committed = authority.head(scope).await.unwrap();
    assert_eq!(committed.position, proposal.authority.position + 1);
    assert_eq!(committed.generation, later.statement.generation);
    let third = world.start(THIRD, Some(later.clone())).await.unwrap();
    assert_eq!(
        authority.head(scope).await.unwrap().position,
        committed.position
    );
    let installed = third.installed(space).await.unwrap();
    for seat in [&mut a, &mut b] {
        seat.member
            .endpoint
            .adopt_succession(proposal.clone(), later.clone(), installed.clone())
            .await
            .unwrap();
        seat.connect(&world, space, third.local_addr()).await;
    }
    let earlier = installed;
    let last = b.say(space, "six").await;
    assert_eq!(last, Seq(again.0 + 1));
    a.sees(space, last, &["one", "two", "three", "four", "five", "six"])
        .await;
    // Both people already read this message under the first broker.
    let burn = a.member.endpoint.request_burn(attached).await.unwrap();
    let notice = a.client.burn(burn).await.unwrap();
    assert!(notice.statement.seq > last);
    b.client.read_through(space, sdk::WAIT).await.unwrap();
    for seat in [&a, &b] {
        assert!(
            seat.member
                .endpoint
                .body(attached)
                .await
                .is_err_and(|e| e.outcome() == Outcome::TargetBurned)
        );
    }
    a.client.revoke_link(space, link).await.unwrap();
    assert!(
        !b.client
            .link_inventory(space)
            .await
            .unwrap()
            .contains_key(&link)
    );
    // A second burn commits before the predecessor stops. Its notice
    // has not reached the log, so inspection must use the journal itself.
    for seat in [&a, &b] {
        // A burn can force an epoch update and reconnect. Resume the
        // read from the applied cursor without issuing another burn.
        sdk::eventually(&seat.member.endpoint, || async {
            match seat.client.read_through(space, sdk::WAIT).await {
                Ok(()) => true,
                Err(e) if e.outcome() == Outcome::TargetUnavailable => false,
                Err(e) => panic!("reading the final positions: {e}"),
            }
        })
        .await;
    }
    let target = b
        .member
        .endpoint
        .history(space)
        .await
        .unwrap()
        .into_iter()
        .find(|item| item.message.seq == last)
        .unwrap()
        .message;
    let request = b.member.endpoint.request_burn(target).await.unwrap();
    a.client.stop().await.unwrap();
    let before = world.propose(space, FOURTH).await.unwrap();
    assert!(before.history.starts_with(&proposal.history));
    let count = async || {
        world
            .primary
            .read_space_from(space, last, 64)
            .await
            .unwrap()
            .into_iter()
            .filter(|row| {
                matches!(rtk_broker::wire::LogRecord::decode(&row.ciphertext).unwrap(),
                rtk_broker::wire::LogRecord::Notice(n) if matches!(&n.notice,
                rtk_broker::wire::Notice::Burn(b) if b.seq == last))
            })
            .count()
    };
    // A background sync must not race the simulated stop and repair it.
    failpoints::set("broker.before_burn_notice", Action::Error);
    failpoints::set("broker.after_authority_commit", Action::Error);
    let lost = b.client.burn(request).await;
    third.shutdown().await;
    failpoints::remove("broker.after_authority_commit");
    failpoints::remove("broker.before_burn_notice");
    assert!(lost.is_err());
    b.client.stop().await.unwrap();
    assert_eq!(count().await, 0);
    let committed = authority.head(scope).await.unwrap();
    assert_eq!(committed.position, before.authority.position + 1);
    for erased in [attached.seq, last] {
        assert!(
            primary
                .read_space_from(space, erased, 1)
                .await
                .unwrap()
                .iter()
                .all(|row| row.seq != erased)
        );
    }
    let after = world.propose(space, FOURTH).await.unwrap();
    assert_eq!(after.history, before.history);
    assert_eq!(after.authority, committed);
    let votes = vec![a.vote(&after).await, b.vote(&after).await];
    let next = Appointment {
        changes: Default::default(),
        continuity: None,
        statement: votes[0].statement.decision.clone(),
        votes,
    };
    let fourth = world.start(FOURTH, Some(next.clone())).await.unwrap();
    let installed = fourth.installed(space).await.unwrap();
    for seat in [&mut a, &mut b] {
        seat.member
            .endpoint
            .adopt_succession(after.clone(), next.clone(), installed.clone())
            .await
            .unwrap();
        seat.connect(&world, space, fourth.local_addr()).await;
        seat.client.read_through(space, sdk::WAIT).await.unwrap();
        sdk::eventually(&seat.member.endpoint, || async {
            seat.member
                .endpoint
                .body(target)
                .await
                .is_err_and(|e| e.outcome() == Outcome::TargetBurned)
        })
        .await;
    }
    assert_eq!(count().await, 1);
    a.client.close().await;
    b.client.close().await;
    fourth.shutdown().await;
    let fourth = world.start(FOURTH, Some(next)).await.unwrap();
    assert_eq!(fourth.installed(space).await.unwrap(), installed);
    assert_eq!(count().await, 1);
    fourth.shutdown().await;
    // Read the stored pin before a fresh process has compared startup state.
    let db = rtk_store::EndpointStore::open(&a.member.db).unwrap();
    let config = pki.config(a.member.keystore.clone(), 12001);
    drop(a.member.endpoint);
    let reopened = rtk_sdk::Endpoint::open(db, config).await.unwrap();
    assert_eq!(
        reopened.sequencer_key(space).await.unwrap(),
        fourth.verifying_key()
    );
    reopened
        .compare_installation(earlier.clone())
        .await
        .unwrap();
    assert_eq!(
        reopened.space_info(space).await.unwrap().state,
        rtk_sdk::SpaceState::Active
    );
    // An unrelated server cannot stop the space. Two different eligible
    // signers stop it without proving either one individually equivocated.
    let peer = &b.member.endpoint;
    for (seed, expected) in [
        ([99; 32], rtk_sdk::SpaceState::Active),
        (FOURTH, rtk_sdk::SpaceState::Contradicted),
    ] {
        let key = signer(&seed);
        let mut other = earlier.statement.clone();
        other.2 = key.verifying_key();
        other.0.new_broker = BrokerId::from_key(&other.2);
        let proof = rtk_proto::Signed::sign(other, &key).unwrap();
        assert!(peer.compare_installation(proof).await.is_err());
        assert_eq!(peer.space_info(space).await.unwrap().state, expected);
    }
    let trouble = peer.trouble(space).await.unwrap();
    let fork = trouble.contradiction.unwrap().0;
    assert_eq!(fork.kind, "conflicting-succession");
    assert!(fork.response.is_none());
    let mut conflicting = earlier.statement;
    conflicting.0.anchor.hash[0] ^= 1;
    let proof = rtk_proto::Signed::sign(conflicting, &signer(&THIRD)).unwrap();
    assert_eq!(
        reopened
            .compare_installation(proof)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::Fenced
    );
    assert!(
        matches!(reopened.fork_response(space).await.unwrap(), rtk_sdk::ForkResponse::BrokerSuccession { broker, .. } if broker == signer(&THIRD).verifying_key())
    );
}

#[test]
fn an_electorate_change_preserves_the_approved_threshold() {
    use rtk_broker::succession::{AdministratorVote, Plan};
    use rtk_types::PrincipalId;
    let [a, b, c, d] = [1, 2, 3, 4].map(|n| PrincipalId::from_bytes([n; 16]));
    let mut plan = Plan {
        origin: signer(&SECOND).verifying_key(),
        brokers: [BrokerId::from_key(&signer(&THIRD).verifying_key())].into(),
        group: Some(AdministratorVote {
            principals: [a, b].into(),
            required: 2,
        }),
        pair: None,
    };
    plan.electorate([a, c, d].into()).unwrap();
    let held = plan.clone();
    assert_eq!(held.group.as_ref().unwrap().principals, [a, c, d].into());
    assert_eq!(held.group.as_ref().unwrap().required, 2);
    for invalid in [vec![a], vec![a, b, c, d]] {
        assert_eq!(
            plan.electorate(invalid.into_iter().collect())
                .unwrap_err()
                .outcome(),
            Outcome::PolicyDenied
        );
        assert_eq!(plan, held);
    }
}
