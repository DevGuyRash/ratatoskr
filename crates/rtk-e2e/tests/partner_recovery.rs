//! Recovery across an unwitnessed E3 attempt (PRD §19 step 4).
#![cfg(unix)]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "support/witness.rs"]
mod support;
use common::peers::{PeerCa, Site, wait_peered};
use common::*;
use rtk_broker::mirror::{Source, inspect, recover};
use rtk_types::{EffectClass, Generation};
use std::time::Duration;
use support::witness;

const TABLES: &str = r#"
[journal]
witnessing = "witnessing.rce"
[journal.object_store]
endpoint = "ENDPOINT"
region = "eu-central-1"
credentials = "object-store.credentials"
ca = "ca.pem"
addresses = ["127.0.0.1"]
retention_days = 37
synchronous_ack_domains = ["zone-a", "zone-b"]
[journal.object_store.primary]
storage = ["broker-disk"]
credentials = ["broker-user"]
backup_repositories = ["backup-bucket"]
[journal.object_store.journal]
storage = ["journal-bucket"]
credentials = ["journal-role"]
"#;

fn total(heads: &[rtk_kt::WitnessedJournalHead]) -> u64 {
    heads.iter().map(|h| h.journal_head.position).sum()
}

#[test]
fn lost_attempt_is_marked_and_cannot_repeat() {
    run_journey(Return::Crash);
}
#[test]
fn object_journal_replication_reads_pages() {
    run_journey(Return::Publish);
}

#[test]
fn incomplete_log_can_run_on_and_restart() {
    run_journey(Return::Incomplete);
}

#[test]
fn restoring_the_same_backup_again_keeps_the_lost_attempt_blocked() {
    run_journey(Return::Again);
}

/// §19 step 4: the stores say themselves that a return is unfinished. With heads that are older than
/// the partner's, a partly filled journal looks whole.
#[test]
fn a_fresh_directory_does_not_serve_journals_that_a_return_filled_in_part() {
    run_journey(Return::Cut);
}

#[test]
fn a_fresh_directory_finishes_a_return_that_stopped_before_its_marks() {
    run_journey(Return::Early);
}

/// The partner copied the first return’s gap batch.
#[test]
fn a_second_return_from_the_same_partner_keeps_the_marks_of_the_first() {
    run_journey(Return::Twice);
}

/// The return was closed for a backup that does not know the request. A later backup does.
#[test]
fn a_later_backup_over_returned_journals_keeps_the_lost_attempt_blocked() {
    run_journey(Return::Later);
}

/// Nobody can tell from a failed read that the later backup's requests are marked already.
#[test]
fn an_unreadable_recovery_record_keeps_the_marks_of_a_later_backup() {
    run_journey(Return::Unread);
}

/// The partner's copy holds earlier gap marks and a removal these journals lack.
/// Neither a matching prefix nor the earlier note makes the new copy whole.
#[test]
fn an_earlier_returns_records_do_not_pass_for_the_state_of_a_later_one() {
    run_journey(Return::Behind);
}

/// §18.3: nothing is marked, so the member needs no majority before it starts.
#[test]
fn a_cluster_member_without_open_requests_returns_and_restarts() {
    run_journey(Return::Member(Marks::None));
}

#[test]
fn a_cluster_marks_what_a_return_left_open_before_any_member_serves() {
    run_journey(Return::Member(Marks::Open));
}

#[test]
fn a_cluster_finishes_a_return_without_the_member_that_imported_it() {
    run_journey(Return::Member(Marks::Lost));
}

#[test]
fn a_cluster_member_returns_with_marks_that_are_journaled_already() {
    run_journey(Return::Member(Marks::Journaled));
}

#[test]
fn repeating_the_verified_import_does_not_start_another_return() {
    run_journey(Return::Repeat);
}

#[test]
fn the_first_shared_write_pins_the_offer_before_any_entry() {
    run_journey(Return::Pinned);
}

#[test]
fn a_genuine_note_cannot_authorize_a_missing_removal() {
    run_journey(Return::OldNote);
}

#[test]
fn a_return_extends_a_matching_fence_without_changing_history() {
    run_journey(Return::Fence);
}

#[test]
fn an_importer_arriving_after_service_cannot_mark_new_work() {
    run_journey(Return::Late);
}

#[test]
fn a_newer_checkpoint_survives_a_late_importer() {
    run_journey(Return::Newer);
}

#[test]
fn a_delayed_member_cannot_mark_work_accepted_by_the_majority() {
    run_journey(Return::Member(Marks::Delayed));
}

#[test]
fn a_member_paused_after_enumeration_must_recheck_before_marking() {
    run_journey(Return::Member(Marks::Enumerated));
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Marks {
    None,
    Open,
    /// As `Open`, and the member that imported the journals loses its Raft state.
    Lost,
    Journaled,
    Delayed,
    Enumerated,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Return {
    Crash,
    Incomplete,
    Publish,
    Again,
    Cut,
    Early,
    Twice,
    Later,
    Unread,
    Behind,
    OldNote,
    Pinned,
    Repeat,
    Fence,
    Late,
    Newer,
    Member(Marks),
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Head {
    head: rtk_proto::JournalHead,
    holder: rtk_proto::BrokerId,
    revision: u64,
}

fn recovery_record(store: &rtk_testkit::s3::FakeStore) -> rtk_store::Recovery {
    let objects = store.objects.lock().unwrap();
    let (body, _) = &objects["/bucket/journals/evidence/recovery/head"];
    rtk_codec::from_slice(&body[32..]).unwrap()
}

fn object_head(
    store: &rtk_testkit::s3::FakeStore,
    journal: &str,
    scope: rtk_proto::Scope,
) -> Option<Head> {
    let name = data_encoding::HEXLOWER.encode(&rtk_codec::to_vec(&scope).unwrap());
    let (bucket, journal) = journal.split_once('/').unwrap_or(("journals", journal));
    let path = format!("/bucket/{bucket}/{journal}/{name}/head");
    store.objects.lock().unwrap().get(&path).map(|(body, _)| {
        let head: Head = rtk_codec::from_slice(&body[32..]).unwrap();
        assert!(head.revision > 0);
        assert_eq!(head.head.scope, scope);
        head
    })
}

/// Start again from the same backup: a directory without the note of the return, and a primary
/// without its marks. The journals stay as they are.
fn put_back(backup: &std::path::Path, directory: &std::path::Path, primary: &std::path::Path) {
    std::fs::remove_dir_all(directory).unwrap();
    broker_directory(directory);
    for entry in std::fs::read_dir(backup.join("state")).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), directory.join(entry.file_name())).unwrap();
    }
    for end in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{end}", primary.display()));
    }
    std::fs::copy(backup.join("primary"), primary).unwrap();
}

/// Send until the cluster has a majority. Before that every space is refused as `fenced`.
async fn when_led<T: rtk_proto::FrameBody>(
    client: &mut Client,
    request: &impl rtk_proto::FrameBody,
) -> Result<T, rtk_types::Outcome> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(90);
    loop {
        match open_or_refusal::<T>(&client.call(request).await) {
            Err(rtk_types::Outcome::Fenced) => {
                assert!(tokio::time::Instant::now() < deadline, "no majority");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            answer => return answer,
        }
    }
}

/// What the partner holds once it has more evidence than `known`.
async fn copied(state: &std::path::Path, key: &rtk_crypto::VerifyingKey, known: u64) -> [u64; 2] {
    tokio::time::timeout(Duration::from_secs(180), async {
        loop {
            if let Ok(held) = inspect(state, key)
                && held[1] > known
            {
                return held;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the partner copies the new entries")
}

/// Keep both journals of the broker configured at `path` in the object store.
fn in_object_store(path: &std::path::Path, tables: &str) {
    let text = std::fs::read_to_string(path).unwrap();
    let (before, rest) = text.split_once("[journal.authority]").unwrap();
    let (_, after) = rest.split_once("[trust]").unwrap();
    std::fs::write(path, format!("{before}{tables}\n[trust]{after}")).unwrap();
}

/// Three members over one primary and one pair of journals. The first is `home`, which has the
/// backup, the witnesses and the partner.
async fn members(
    env: &Env,
    ca: &PeerCa,
    home: &Site,
    partner: rtk_broker::federation::Peer,
    anchors: &[&rtk_broker::TrustAnchor],
    tables: &str,
) -> Vec<std::path::PathBuf> {
    let mut sites = Vec::new();
    for name in ["second.peers.test", "third-member.peers.test"] {
        let mut site = Site::other(env, ca, name, env.org.id, "owner.example").await;
        site.stores.primary = home.stores.primary.clone();
        sites.push(site);
    }
    // The two active members must include the designated bootstrap voter.
    sites.sort_by_key(Site::id);
    let all: Vec<&Site> = std::iter::once(home).chain(&sites).collect();
    let voters = all
        .iter()
        .map(|site| {
            format!(
                "\"{}\"",
                data_encoding::HEXLOWER.encode(site.id().as_bytes())
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let lease = format!(
        "[lease]\ncoordinator = \"raft\"\npath = \"raft.db\"\nmembers = [{voters}]\nttl_ms = 9000\n"
    );
    let tables = tables.replace(
        "credentials = \"object-store.credentials\"\n",
        "credentials = \"object-store.credentials\"\nkey = \"journal.key\"\n",
    );
    let key = data_encoding::HEXLOWER.encode(&[random16(), random16()].concat());
    let credentials = std::fs::read(
        env.path(&format!("{}-process", home.name))
            .join("object-store.credentials"),
    )
    .unwrap();
    let mut paths = Vec::new();
    for own in &all {
        let mut peers: Vec<_> = all
            .iter()
            .filter(|site| site.name != own.name)
            .map(|site| {
                let mut peer = site.as_peer(ca);
                peer.orgs.clear();
                peer.handle_domains.clear();
                peer.kt.clear();
                peer
            })
            .collect();
        let first = own.name == home.name;
        if first {
            peers.push(partner.clone());
        }
        let path = own.config(env, ca, &peers, anchors, &lease);
        let tables = if first {
            tables.clone()
        } else {
            tables.replace("witnessing = \"witnessing.rce\"\n", "")
        };
        in_object_store(&path, &tables);
        let directory = path.parent().unwrap();
        private_file(&directory.join("journal.key"), key.as_bytes());
        private_file(&directory.join("object-store.credentials"), &credentials);
        paths.push(path);
    }
    paths
}

/// The returned stores under three real members: the start of the first, a majority, new work and
/// an ordinary restart of all. `alice_id` sent nothing that the backup lacks, so the space still
/// takes new ones from there.
async fn serve_as_cluster(
    env: &Env,
    paths: &[std::path::PathBuf],
    [alice_id, bob_id]: [&Identity; 2],
    space: rtk_types::SpaceId,
    marked: Option<rtk_types::RequestId>,
    store: &rtk_testkit::s3::FakeStore,
    marks: Marks,
) {
    let gap = rtk_types::Outcome::OutcomeUnknown {
        reason: Some(rtk_types::UnknownReason::EvidenceGap),
    };
    let effect = |id, request| attempt(id, space, request, Generation(1), EffectClass::E3);
    let taken = paths[0].parent().unwrap().join("generation");
    let keys = rtk_broker::BrokerKeys::from_seed(&env.seed, "rtk.broker.kt").unwrap();
    let digest =
        rtk_proto::tagged_digest("ratatoskr.broker.kt-log", &keys.transparency_key()).unwrap();
    let log = rtk_proto::Scope::Org(rtk_types::OrgId::from_bytes(
        digest[..16].try_into().unwrap(),
    ));
    let authority = if marks == Marks::Journaled {
        "again/authority"
    } else {
        "authority"
    };
    let initial = object_head(store, authority, log).unwrap().head.generation;
    assert!(initial.0 > 0);
    let saved = initial.0 - 1;
    std::fs::write(&taken, saved.to_string()).unwrap();
    let mut later = None;
    for returned in [true, false] {
        let mut running = Vec::new();
        let delay = match marks {
            Marks::Delayed => Some("scan"),
            Marks::Enumerated => Some("enumerated"),
            _ => None,
        }
        .filter(|_| returned);
        let paused = if let Some(step) = delay {
            let mut config = rtk_broker::BrokerConfig::load(&paths[2]).unwrap();
            let pinned = config.state.dir.join("pinned.rce");
            std::fs::copy(
                paths[0].parent().unwrap().join("partner-recovery.rce"),
                &pinned,
            )
            .unwrap();
            config.journal.witnessed_heads = Some(pinned);
            let id = data_encoding::HEXLOWER.encode(&recovery_record(store).id.0);
            let name = format!("mirror.{step}.{id}");
            let held = rtk_env::failpoints::set_sleep(&name, 180_000);
            let launch = tokio::task::spawn_blocking(move || {
                tokio::runtime::Handle::current()
                    .block_on(Box::pin(rtk_broker::launch(&config, false)))
            });
            let barrier = held.clone();
            assert!(
                tokio::task::spawn_blocking(
                    move || barrier.wait_until_held(Duration::from_secs(60))
                )
                .await
                .unwrap(),
                "{step} was not reached"
            );
            Some((name, held, launch))
        } else {
            None
        };
        if returned && marks == Marks::None {
            let alone = Process::spawn(&paths[0], None, true).await;
            assert_eq!(alone.mode, "Serving");
            alone.stop().await;
            assert_eq!(std::fs::read_to_string(&taken).unwrap(), saved.to_string());
            assert_eq!(
                object_head(store, authority, log).unwrap().head.generation,
                initial
            );
            let (status, error) = Process::refused(&paths[0]).await;
            assert!(
                !status.success() && error.contains("went on without it"),
                "{error}"
            );
            let mut wrote = Process::spawn(
                &paths[0],
                Some("mirror.generation_file=sleep(180000)"),
                true,
            )
            .await;
            let peer = Process::spawn(&paths[1], None, false).await;
            tokio::time::timeout(Duration::from_secs(90), async {
                while std::fs::read_to_string(&taken).unwrap().trim() == saved.to_string() {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .unwrap();
            wrote.child.kill().await.unwrap();
            peer.stop().await;
            assert_eq!(
                object_head(store, authority, log).unwrap().head.generation,
                initial
            );
            // A covering file allows a restart even though this grant never reached the journal.
            Process::spawn(&paths[0], None, false).await.stop().await;
        }
        if returned && marks == Marks::Open {
            // Alone it has no majority, so it serves nobody and gives nothing up.
            let alone = Process::spawn(&paths[0], None, true);
            assert!(
                tokio::time::timeout(Duration::from_secs(15), alone)
                    .await
                    .is_err(),
                "a member served without the marks"
            );
            assert!(
                paths[0]
                    .parent()
                    .unwrap()
                    .join("partner-recovery.rce")
                    .exists()
            );
            running = futures::future::join_all(
                paths
                    .iter()
                    .enumerate()
                    .map(|(index, path)| Process::spawn(path, None, index == 0)),
            )
            .await;
            for broker in &running {
                assert_eq!(broker.mode, "Serving");
            }
        }
        for (index, path) in paths
            .iter()
            .take(if paused.is_some() { 2 } else { 3 })
            .enumerate()
            .skip(running.len())
        {
            let broker = Process::spawn(path, None, returned && index == 0).await;
            assert_eq!(broker.mode, "Serving", "member {index}");
            running.push(broker);
        }
        let mut alice = Client::connect(running[0].addr, &env.ca, alice_id).await;
        let text = message(alice_id, space, 1, &Spec::text(), b"with a majority");
        when_led::<rtk_proto::SendAccepted>(&mut alice, &text)
            .await
            .unwrap();
        if let Some(request) = marked {
            let mut bob = Client::connect(running[0].addr, &env.ca, bob_id).await;
            let again = when_led::<rtk_proto::AttemptAck>(&mut bob, &effect(bob_id, request)).await;
            assert_eq!(again.unwrap_err(), gap);
            bob.close().await;
        }
        // A request claimed after the return is nobody's uncertain work, also not later.
        if returned {
            later = Some(request_and_claim(&mut alice, space, EffectClass::E3).await);
            if let Some((name, held, launch)) = paused {
                assert!(held.is_held());
                rtk_env::failpoints::remove(&name);
                match launch.await.unwrap() {
                    Ok(launched) => launched.shutdown().await,
                    Err(error) => assert!(
                        error
                            .to_string()
                            .contains("another start began or finished this recovery"),
                        "{error}"
                    ),
                }
                let request = later.unwrap();
                let result =
                    when_led::<rtk_proto::AttemptAck>(&mut alice, &effect(alice_id, request)).await;
                assert!(result.is_ok(), "a late member marked new work: {result:?}");
                later = Some(request_and_claim(&mut alice, space, EffectClass::E3).await);
            }
            // The returned member takes its own generation once there is a majority. Stopped before
            // that it would still be a copy, and an ordinary start would refuse.
            tokio::time::timeout(Duration::from_secs(60), async {
                loop {
                    let head = object_head(store, authority, log).unwrap();
                    if head.head.generation > initial {
                        assert_eq!(head.holder, keys.broker_id());
                        assert_eq!(
                            std::fs::read_to_string(&taken).unwrap().trim(),
                            head.head.generation.0.to_string()
                        );
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            })
            .await
            .expect("the member takes its generation");
        } else {
            when_led::<rtk_proto::AttemptAck>(&mut alice, &effect(alice_id, later.unwrap()))
                .await
                .unwrap();
        }
        alice.close().await;
        for broker in running {
            broker.stop().await;
        }
    }
}

/// The members agreed before, and then the first loses what it had agreed to. The other two finish
/// the return on the stores that it filled.
async fn finish_without_the_importer(
    env: &Env,
    paths: &[std::path::PathBuf],
    bob_id: &Identity,
    space: rtk_types::SpaceId,
    marked: rtk_types::RequestId,
) {
    let importer = paths[0].clone();
    let first = tokio::spawn(async move {
        Process::spawn(&importer, Some("mirror.reported=sleep(180000)"), true).await
    });
    let stopped = Some("mirror.reported=error");
    let others = tokio::join!(
        Process::refused_with(&paths[1], stopped),
        Process::refused_with(&paths[2], stopped)
    );
    for (status, said) in [others.0, others.1] {
        assert!(
            !status.success() && said.contains("interrupted partner restore"),
            "{said}"
        );
    }
    first.abort();
    assert!(first.await.is_err());
    let state = paths[0].parent().unwrap();
    for file in ["raft.db", "raft.db-wal", "raft.db-shm"] {
        if let Err(error) = std::fs::remove_file(state.join(file)) {
            assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
        }
    }
    let (status, said) = Process::refused(&paths[0]).await;
    assert!(
        !status.success() && said.contains("lost its Raft state"),
        "{said}"
    );
    let running = futures::future::join_all(
        paths[1..]
            .iter()
            .map(|path| Process::spawn(path, None, false)),
    )
    .await;
    for broker in &running {
        assert_eq!(broker.mode, "Serving");
    }
    let mut bob = Client::connect(running[0].addr, &env.ca, bob_id).await;
    let again = attempt(bob_id, space, marked, Generation(1), EffectClass::E3);
    assert_eq!(
        when_led::<rtk_proto::AttemptAck>(&mut bob, &again)
            .await
            .unwrap_err(),
        rtk_types::Outcome::OutcomeUnknown {
            reason: Some(rtk_types::UnknownReason::EvidenceGap),
        }
    );
    bob.close().await;
    for broker in running {
        broker.stop().await;
    }
}

// These journeys start the object-store broker in the test process. Give
// its unoptimized startup path the same stack as the standalone broker.
fn run_journey(case: Return) {
    std::thread::Builder::new()
        .stack_size(rtk_env::STACK)
        .spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .thread_stack_size(rtk_env::STACK)
                .enable_all()
                .build()
                .unwrap()
                .block_on(Box::pin(journey(case)));
        })
        .unwrap()
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
}

async fn journey(case: Return) {
    let publish = !matches!(case, Return::Crash | Return::Incomplete);
    let binary = tokio::task::spawn_blocking(|| rtk_testkit::bin_path("rtkd", "rtkd"))
        .await
        .unwrap();
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let independent = tempfile::tempdir().unwrap();
    let ca = PeerCa::new();
    let other = Org::new(false);
    let mut home = Site::main(&env, &ca, "owner.peers.test", env.org.id, "owner.example");
    let remote = Site::other(&env, &ca, "holder.peers.test", other.id, "holder.example").await;
    let keys = rtk_broker::BrokerKeys::from_seed(&env.seed, "rtk.broker.kt").unwrap();
    let log = rtkd_core::roles::WitnessLogRegistration {
        origin: "owner.example/journals".into(),
        key: keys.transparency_key(),
    };
    let (_one, s1, w1, a1) = witness(&binary, 81, log.clone(), &env.ca).await;
    let (_two, s2, w2, a2) = witness(&binary, 82, log.clone(), &env.ca).await;
    let configuration = rtk_broker::witnessing::JournalWitnessing {
        origin: log.origin.clone(),
        policy: rtk_kt::WitnessPolicy::new(
            2,
            vec![w1, w2],
            rtk_kt::IndependenceStatement {
                controlling_entity: "owner".into(),
                administrators: vec!["owner-admin".into()],
                hosting_account: "owner-account".into(),
                state_backend: "owner-state".into(),
                infrastructure: vec!["owner-infra".into()],
            },
        )
        .unwrap(),
        retained_heads: independent.path().join("heads.rce"),
        network: rtk_broker::witnessing::WitnessNetwork {
            ca: vec![env.ca.cert_der().as_ref().to_vec()],
            internal_destinations: vec![
                (format!("https://{a1}"), vec![a1.ip()]),
                (format!("https://{a2}"), vec![a2.ip()]),
            ],
        },
    };
    let options = || Start {
        trust: Some(vec![env.org.anchor.clone(), other.anchor.clone()]),
        ..Start::default()
    };
    let owner = home
        .start(
            &env,
            vec![remote.as_peer(&ca)],
            Start {
                witnessing: Some(configuration.clone()),
                ..options()
            },
        )
        .await;
    let alice_id = env.org.identity();
    let bob_id = env.org.identity();
    let mut alice = Client::connect(owner.addr, &env.ca, &alice_id).await;
    let mut bob = Client::connect(owner.addr, &env.ca, &bob_id).await;
    let (space, _) = space_with(&mut alice, &mut [&mut bob]).await;
    let save = |name: &str| {
        rusqlite::Connection::open(env.path("primary.db"))
            .unwrap()
            .execute("VACUUM INTO ?1", [env.path(name).to_str().unwrap()])
            .unwrap();
    };
    // This backup knows the space and nothing that anybody claimed in it.
    let unaware = matches!(
        case,
        Return::Member(Marks::None | Marks::Delayed | Marks::Enumerated)
            | Return::Later
            | Return::Unread
            | Return::Late
            | Return::Newer
    );
    if case == Return::Member(Marks::Enumerated) {
        request_and_claim(&mut bob, space, EffectClass::E1).await;
    }
    if unaware {
        save("restored-primary.db");
    }
    let first = request_and_claim(&mut bob, space, EffectClass::E3).await;
    let open = request_and_claim(&mut bob, space, EffectClass::E3).await;
    owner.running.checkpoint_journals().await.unwrap();
    let older = std::fs::read(&configuration.retained_heads).unwrap();
    open_or_refusal::<rtk_proto::AttemptAck>(
        &bob.call(&attempt(
            &bob_id,
            space,
            first,
            Generation(1),
            EffectClass::E3,
        ))
        .await,
    )
    .unwrap();
    let snapshot = owner.running.checkpoint_journals().await.unwrap();
    let latest = std::fs::read(&configuration.retained_heads).unwrap();
    let counts = [total(&snapshot.authority), total(&snapshot.evidence)];
    let mut source_pin = home.as_peer(&ca);
    source_pin.kt.insert(
        env.org.id,
        rtk_broker::PeerKt {
            origin: log.origin.clone(),
            log_key: keys.transparency_key(),
            witnesses: configuration.policy.clone(),
            checkpoint: snapshot.evidence[0].checkpoint.clone(),
            source: None,
        },
    );
    let pins = vec![source_pin];
    let holder = remote.start(&env, pins.clone(), options()).await;
    wait_peered(&holder, home.id()).await;
    let state = env.path(&remote.stores.state);
    tokio::time::timeout(Duration::from_secs(120), async {
        while inspect(&state, &home.key).ok() != Some(counts) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    holder.stop().await;
    // The backup holds the claim of `open`. Then its effect is carried out, and the server is lost
    // before the next heads.
    save(if unaware {
        "later-primary.db"
    } else {
        "restored-primary.db"
    });
    open_or_refusal::<rtk_proto::AttemptAck>(
        &bob.call(&attempt(
            &bob_id,
            space,
            open,
            Generation(1),
            EffectClass::E3,
        ))
        .await,
    )
    .unwrap();
    assert_eq!(
        std::fs::read(&configuration.retained_heads).unwrap(),
        latest
    );
    alice.close().await;
    bob.close().await;
    owner.stop().await;

    let secret = data_encoding::HEXLOWER.encode(&[random16(), random16()].concat());
    let (endpoint, store, _s3) = rtk_testkit::s3::serve_s3(
        &env.ca,
        rtk_testkit::s3::Authentication::SigV4(secret.clone()),
    )
    .await;
    home.stores = Stores::named(&env, "restored").await;
    let third_org = Org::new(false);
    let third = Site::other(&env, &ca, "third.peers.test", third_org.id, "third.example").await;
    let mut partners = vec![remote.as_peer(&ca)];
    if !publish {
        partners.push(third.as_peer(&ca));
    }
    let path = home.config(&env, &ca, &partners, &[&env.org.anchor, &other.anchor], "");
    let tables = TABLES.replace("ENDPOINT", &format!("{endpoint}/bucket/journals"));
    in_object_store(&path, &tables);
    let directory = path.parent().unwrap().to_owned();
    std::fs::write(
        directory.join("witnessing.rce"),
        rtk_codec::to_vec(&configuration).unwrap(),
    )
    .unwrap();
    private_file(
        &directory.join("object-store.credentials"),
        format!("{}\n{secret}\n", rtk_testkit::credential_api::S3_ACCESS_KEY).as_bytes(),
    );
    assert_ne!(older, latest);
    let earlier = independent.path().join("earlier");
    std::fs::write(
        &earlier,
        [
            &(older.len() as u32).to_be_bytes()[..],
            &older,
            &(older.len() as u32).to_be_bytes()[..],
            &older,
        ]
        .concat(),
    )
    .unwrap();
    if case == Return::Pinned {
        // Export precisely the sealed prefix named by the older signed heads.
        use std::io::Write;
        let name = data_encoding::HEXLOWER.encode(home.id().as_bytes());
        let db = rusqlite::Connection::open(state.join("peer-heads").join(format!("{name}.db")))
            .unwrap();
        let old: rtk_broker::WitnessedHeads = rtk_codec::from_slice(&older).unwrap();
        let mut output = std::fs::OpenOptions::new()
            .append(true)
            .open(&earlier)
            .unwrap();
        for (evidence, heads) in [(false, old.authority), (true, old.evidence)] {
            for head in heads {
                let stream = rtk_codec::to_vec(&(evidence, head.journal_head.scope)).unwrap();
                for position in 1..=head.journal_head.position {
                    let entry: Vec<u8> = db
                        .query_row(
                            "SELECT sealed FROM entries WHERE stream=? AND pos=?",
                            rusqlite::params![&stream, i64::try_from(position).unwrap()],
                            |row| row.get(0),
                        )
                        .unwrap();
                    output
                        .write_all(&(entry.len() as u32).to_be_bytes())
                        .unwrap();
                    output.write_all(&entry).unwrap();
                }
            }
        }
    }
    std::fs::write(&configuration.retained_heads, &older).unwrap();
    let backup = tempfile::tempdir().unwrap();
    let primary = env.path("restored-primary.db");
    if publish {
        let state = backup.path().join("state");
        std::fs::create_dir(&state).unwrap();
        for entry in std::fs::read_dir(&directory).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_file() {
                std::fs::copy(entry.path(), state.join(entry.file_name())).unwrap();
            }
        }
        std::fs::copy(&primary, backup.path().join("primary")).unwrap();
    }
    let anchors = [&env.org.anchor, &other.anchor];
    let cluster = match case {
        Return::Member(
            Marks::None | Marks::Open | Marks::Lost | Marks::Delayed | Marks::Enumerated,
        ) => members(&env, &ca, &home, remote.as_peer(&ca), &anchors, &tables).await,
        _ => Vec::new(),
    };
    let config = rtk_broker::BrokerConfig::load(&path).unwrap();
    let holder = remote.start(&env, pins.clone(), options()).await;
    let third_holder = if !publish {
        // The third partner holds a set of heads that is not of this log at all.
        let scope = rtk_proto::Scope::Deployment;
        let foreign = witnessed(&[rtk_proto::JournalHead::genesis(scope)], &log_key(7));
        let name = data_encoding::HEXLOWER.encode(home.id().as_bytes());
        let folder = env.path(&third.stores.state).join("peer-heads");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(
            folder.join(format!("{name}.rce")),
            rtk_codec::to_vec(&foreign).unwrap(),
        )
        .unwrap();
        rusqlite::Connection::open(folder.join(format!("{name}.db")))
            .unwrap()
            .execute_batch("CREATE TABLE entries(stream BLOB NOT NULL, pos INTEGER NOT NULL, sealed BLOB NOT NULL, PRIMARY KEY(stream,pos)) WITHOUT ROWID;")
            .unwrap();
        Some(third.start(&env, pins.clone(), options()).await)
    } else {
        None
    };
    let error = recover(&config, Source::File(&earlier)).await.unwrap_err();
    assert!(
        error.to_string().contains("ahead") && error.to_string().contains(&remote.name),
        "{error}"
    );
    let recovery = || recovery_record(&store);
    let pending = directory.join("partner-recovery.rce");
    if case == Return::Pinned {
        let binary =
            tokio::task::spawn_blocking(|| rtk_testkit::bin_path("rtk-broker", "rtk-broker"))
                .await
                .unwrap();
        let cut = tokio::process::Command::new(binary)
            .env("RTK_FAILPOINTS", "mirror.fenced=error")
            .args(["--recover-journals", &remote.name])
            .arg(&path)
            .output()
            .await
            .unwrap();
        assert!(
            !cut.status.success()
                && String::from_utf8_lossy(&cut.stderr).contains("interrupted partner restore"),
            "{cut:?}"
        );
        let copying = recovery();
        assert!(!copying.whole);
        assert!(object_head(&store, "evidence", rtk_proto::Scope::Space(space)).is_none());
        std::fs::remove_file(&pending).unwrap();
        // No other live server now supplies a higher floor.
        holder.stop().await;
        let offline = rtk_broker::BrokerConfig::load(&path).unwrap();
        let rejected = recover(&offline, Source::File(&earlier)).await;
        assert!(
            rejected
                .as_ref()
                .is_err_and(|error| error.to_string().contains("same target")),
            "accepted a downgrade or failed before comparing the selected target: {rejected:?}"
        );
        assert_eq!(recovery(), copying);
        let holder = remote.start(&env, pins.clone(), options()).await;
        assert_eq!(
            recover(&config, Source::Partner(&remote.name))
                .await
                .unwrap(),
            counts
        );
        holder.stop().await;
        s1.shutdown().await.unwrap();
        s2.shutdown().await.unwrap();
        return;
    }
    if case == Return::Fence {
        let binary =
            tokio::task::spawn_blocking(|| rtk_testkit::bin_path("rtk-broker", "rtk-broker"))
                .await
                .unwrap();
        let cut = tokio::process::Command::new(binary)
            .env("RTK_FAILPOINTS", "mirror.generation=error")
            .args(["--recover-journals", &remote.name])
            .arg(&path)
            .output()
            .await
            .unwrap();
        assert!(
            !cut.status.success()
                && String::from_utf8_lossy(&cut.stderr).contains("interrupted partner restore"),
            "{cut:?}"
        );
        let head = object_head(&store, "evidence", rtk_proto::Scope::Space(space)).unwrap();
        assert_eq!(head.head.position, 0);
        assert_eq!(head.holder, home.id());
        assert_eq!(
            head.head.generation,
            snapshot
                .evidence
                .iter()
                .find(|h| h.journal_head.scope == head.head.scope)
                .unwrap()
                .journal_head
                .generation
        );
        store.copy(
            "/bucket/journals/",
            "/bucket/again/",
            "/bucket/journals/evidence/recovery/",
        );
    }
    if case == Return::Cut {
        let binary =
            tokio::task::spawn_blocking(|| rtk_testkit::bin_path("rtk-broker", "rtk-broker"))
                .await
                .unwrap();
        let cut = tokio::process::Command::new(binary)
            .env("RTK_FAILPOINTS", "mirror.evidence=error")
            .args(["--recover-journals", &remote.name])
            .arg(&path)
            .output()
            .await
            .unwrap();
        assert!(
            String::from_utf8_lossy(&cut.stderr).contains("interrupted partner restore"),
            "{cut:?}"
        );
        put_back(backup.path(), &directory, &primary);
        match rtk_broker::launch(&config, true).await {
            Ok(served) => {
                let mode = served.mode();
                served.shutdown().await;
                panic!("a partly filled store started as {mode:?}");
            }
            Err(error) => assert!(
                error.to_string().contains("began to fill these journals"),
                "{error}"
            ),
        }
    }
    assert_eq!(
        recover(&config, Source::Partner(&remote.name))
            .await
            .unwrap(),
        counts
    );
    let genuine = std::fs::read(&pending).unwrap();
    if case == Return::Repeat {
        let before = recovery();
        assert!(before.whole);
        assert_eq!(
            recover(&config, Source::Partner(&remote.name))
                .await
                .unwrap(),
            counts
        );
        assert_eq!(before, recovery(), "same source started a second return");
    }
    if matches!(case, Return::Behind | Return::OldNote) {
        // Journals with the same beginning that no return has filled yet.
        store.copy(
            "/bucket/journals/",
            "/bucket/again/",
            "/bucket/journals/evidence/recovery/",
        );
    }
    let summary = std::fs::read_to_string(directory.join("partner-return.txt")).unwrap();
    assert!(summary.contains("seconds old") && summary.contains("additional entries"));
    if let Some(third_holder) = third_holder {
        assert!(
            summary.contains("third.peers.test could not be compared"),
            "{summary}"
        );
        third_holder.stop().await;
    }
    if let Return::Member(
        marks @ (Marks::None | Marks::Open | Marks::Lost | Marks::Delayed | Marks::Enumerated),
    ) = case
    {
        if marks == Marks::Lost {
            finish_without_the_importer(&env, &cluster, &bob_id, space, open).await;
        } else {
            serve_as_cluster(
                &env,
                &cluster,
                [&alice_id, &bob_id],
                space,
                (marks == Marks::Open).then_some(open),
                &store,
                marks,
            )
            .await;
            assert!(!pending.exists());
        }
        holder.stop().await;
        s1.shutdown().await.unwrap();
        s2.shutdown().await.unwrap();
        return;
    }
    if matches!(case, Return::Late | Return::Newer) {
        std::fs::remove_file(&pending).unwrap();
        let first = Box::pin(rtk_broker::launch(&config, true)).await.unwrap();
        assert_eq!(first.mode(), rtk_broker::ServingMode::Serving);
        let mut alice = Client::connect(first.local_addr, &env.ca, &alice_id).await;
        let fresh = request_and_claim(&mut alice, space, EffectClass::E3).await;
        alice.close().await;
        let after = std::fs::read(&configuration.retained_heads).unwrap();
        first.shutdown().await;
        if case == Return::Late {
            std::fs::write(&configuration.retained_heads, &older).unwrap();
        } else {
            assert_ne!(after, older);
        }
        let before = recovery();
        std::fs::write(&pending, &genuine).unwrap();
        let late = Box::pin(rtk_broker::launch(&config, true)).await.unwrap();
        let mut alice = Client::connect(late.local_addr, &env.ca, &alice_id).await;
        let result = open_or_refusal::<rtk_proto::AttemptAck>(
            &alice
                .call(&attempt(
                    &alice_id,
                    space,
                    fresh,
                    Generation(1),
                    EffectClass::E3,
                ))
                .await,
        );
        alice.close().await;
        late.shutdown().await;
        assert!(result.is_ok(), "late importer marked a new job: {result:?}");
        assert_eq!(recovery(), before);
        assert!(!pending.exists());
        holder.stop().await;
        s1.shutdown().await.unwrap();
        s2.shutdown().await.unwrap();
        return;
    }
    if matches!(case, Return::Later | Return::Unread) {
        let first = Box::pin(rtk_broker::launch(&config, true)).await.unwrap();
        assert_eq!(first.report.mode, rtk_broker::ServingMode::Serving);
        assert!(first.report.evidence_gaps.is_empty());
        first.shutdown().await;
        assert!(!pending.exists());
        // The journals stay. The later backup holds the claim, and nobody has its attempt. The
        // second start is an ordinary one: the marks have to last.
        std::fs::copy(env.path("later-primary.db"), backup.path().join("primary")).unwrap();
        put_back(backup.path(), &directory, &primary);
        let copied = object_head(&store, "evidence", rtk_proto::Scope::Space(space)).unwrap();
        if case == Return::Unread {
            let path = "/bucket/journals/evidence/recovery/head".to_string();
            assert!(store.objects.lock().unwrap().contains_key(&path));
            *store.fail_read.lock().unwrap() = Some(path);
            std::fs::write(&pending, &genuine).unwrap();
            let unread = Box::pin(rtk_broker::launch(&config, true)).await.unwrap();
            assert_eq!(unread.report.mode, rtk_broker::ServingMode::FailClosed);
            assert!(
                unread
                    .report
                    .failures
                    .iter()
                    .any(|(kind, scope, _)| *kind == rtk_store::JournalKind::Evidence
                        && *scope == rtk_proto::Scope::Deployment)
            );
            assert!(
                unread
                    .report
                    .evidence_gaps
                    .iter()
                    .any(|(_, gap)| gap.request_id == open)
            );
            unread.shutdown().await;
            assert_eq!(std::fs::read(&pending).unwrap(), genuine);
            assert!(store.fail_read.lock().unwrap().is_none());
        }
        for restored in [true, false] {
            let later = Box::pin(rtk_broker::launch(&config, restored))
                .await
                .unwrap();
            assert_eq!(later.report.mode, rtk_broker::ServingMode::Serving);
            assert!(!pending.exists());
            let head = object_head(&store, "evidence", rtk_proto::Scope::Space(space)).unwrap();
            assert_eq!(
                head.head.position,
                copied.head.position + 1,
                "the later backup still needed to journal its marks"
            );
            let mut bob = Client::connect(later.local_addr, &env.ca, &bob_id).await;
            let again = open_or_refusal::<rtk_proto::AttemptAck>(
                &bob.call(&attempt(
                    &bob_id,
                    space,
                    open,
                    Generation(1),
                    EffectClass::E3,
                ))
                .await,
            );
            bob.close().await;
            later.shutdown().await;
            assert_eq!(
                again.unwrap_err(),
                rtk_types::Outcome::OutcomeUnknown {
                    reason: Some(rtk_types::UnknownReason::EvidenceGap),
                }
            );
        }
        holder.stop().await;
        s1.shutdown().await.unwrap();
        s2.shutdown().await.unwrap();
        return;
    }
    if case == Return::Early {
        assert!(pending.exists());
        put_back(backup.path(), &directory, &primary);
        assert!(!pending.exists());
    }
    let standalone =
        tokio::task::spawn_blocking(|| rtk_testkit::bin_path("rtk-broker", "rtk-broker"))
            .await
            .unwrap();
    if !publish {
        if matches!(case, Return::Crash) {
            for step in [
                "mirror.reported",
                "journal.after_append",
                "mirror.marked",
                "mirror.completed",
            ] {
                let cut = tokio::process::Command::new(&standalone)
                    .env("RTK_FAILPOINTS", format!("{step}=error"))
                    .args(["--restore", "--parent-stdin"])
                    .arg(&path)
                    .output()
                    .await
                    .unwrap();
                let expected = if step == "journal.after_append" {
                    "outcome-unknown"
                } else {
                    "interrupted partner restore"
                };
                assert!(
                    !cut.status.success()
                        && String::from_utf8_lossy(&cut.stderr).contains(expected),
                    "{step}: {cut:?}"
                );
                assert!(pending.exists());
            }
        }
        let before = std::fs::read(&configuration.retained_heads).unwrap();
        let crash = matches!(case, Return::Crash);
        let mut child = tokio::process::Command::new(&standalone)
            .env(
                "RTK_FAILPOINTS",
                if crash {
                    "mirror.claimed=sleep(120000)"
                } else {
                    "broker.initial_kt_recovery=error"
                },
            )
            .args(["--restore", "--parent-stdin"])
            .arg(&path)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        // Reproduce the old claim/unlink cut only once publication actually advanced.
        tokio::time::timeout(Duration::from_secs(90), async {
            while rtk_broker::place::standing(&directory).unwrap()
                != rtk_broker::place::Standing::Here
                || std::fs::read(&configuration.retained_heads).unwrap() == before
            {
                assert!(child.try_wait().unwrap().is_none());
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        if crash {
            child.kill().await.unwrap();
        } else {
            drop(child.stdin.take());
            let output = child.wait_with_output().await.unwrap();
            assert!(output.status.success(), "{output:?}");
            let report = String::from_utf8_lossy(&output.stdout);
            assert!(
                report.contains("mode Serving") && report.contains("key-transparency incomplete"),
                "{report}"
            );
        }
        assert!(!pending.exists());
    }
    let launched = rtk_broker::launch(&config, publish).await.unwrap();
    assert_eq!(launched.report.mode, rtk_broker::ServingMode::Serving);
    assert!(launched.report.kt_complete);
    assert!(!pending.exists());
    assert!(!directory.join("partner-verified.rce").exists());
    if publish {
        assert!(
            launched
                .report
                .evidence_gaps
                .iter()
                .any(|(id, gap)| *id == space && gap.request_id == open)
        );
    }
    let gaps = std::fs::read_to_string(directory.join("partner-gaps.txt")).unwrap();
    assert!(
        gaps.lines().any(|line| line.starts_with(&format!(
            "evidence-gap space={space} request={open} outcome="
        ))),
        "{gaps}"
    );
    let mut bob = Client::connect(launched.local_addr, &env.ca, &bob_id).await;
    let again = open_or_refusal::<rtk_proto::AttemptAck>(
        &bob.call(&attempt(
            &bob_id,
            space,
            open,
            Generation(1),
            EffectClass::E3,
        ))
        .await,
    );
    let gap = rtk_types::Outcome::OutcomeUnknown {
        reason: Some(rtk_types::UnknownReason::EvidenceGap),
    };
    assert_eq!(again.unwrap_err(), gap);
    if matches!(case, Return::Cut | Return::Early | Return::Repeat) {
        bob.close().await;
        launched.shutdown().await;
        holder.stop().await;
        s1.shutdown().await.unwrap();
        s2.shutdown().await.unwrap();
        return;
    }
    if case == Return::Crash {
        // Three starts stopped around the marks, one of them between append and apply.
        let held = copied(&state, &home.key, counts[1]).await;
        assert_eq!(held[1] - counts[1], 1, "one batch of marks");
    }
    if matches!(case, Return::Behind | Return::OldNote) {
        bob.close().await;
        // After the first return a device is removed. Then the server and its journals are lost.
        let phone = env.org.device_of(alice_id.principal);
        let mut alice = Client::connect(launched.local_addr, &env.ca, &alice_id).await;
        let removal = rtk_broker::wire::RevokeSubmit {
            id: rtk_proto::RevocationId::from_bytes(random16()),
            target: rtk_proto::RevocationTarget::Device {
                principal: phone.principal,
                device: phone.device,
            },
            compromised_since: None,
            requested_at: now(),
        };
        open_or_refusal::<rtk_broker::wire::AuthorityAck>(&alice.call(&removal).await).unwrap();
        alice.close().await;
        let held = tokio::time::timeout(Duration::from_secs(180), async {
            loop {
                if let Ok(held) = inspect(&state, &home.key)
                    && held[0] > counts[0]
                    && held[1] > counts[1]
                {
                    return held;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("the partner copies the removal");
        launched.shutdown().await;
        std::fs::write(&configuration.retained_heads, &older).unwrap();
        let tables = TABLES.replace("ENDPOINT", &format!("{endpoint}/bucket/again"));
        let other_directory = || {
            put_back(backup.path(), &directory, &primary);
            home.config(&env, &ca, &partners, &anchors, "");
            in_object_store(&path, &tables);
            rtk_broker::BrokerConfig::load(&path).unwrap()
        };
        other_directory();
        // The prior gap batch precedes the removal in this import.
        // Its genuine note must never authorize serving this prefix.
        let cuts: &[&str] = if case == Return::OldNote {
            &["evidence"]
        } else {
            &["fenced", "evidence", "authority", "fill_fence"]
        };
        for stop in cuts {
            let cut = tokio::process::Command::new(&standalone)
                .env("RTK_FAILPOINTS", format!("mirror.{stop}=error"))
                .args(["--recover-journals", &remote.name])
                .arg(&path)
                .output()
                .await
                .unwrap();
            assert!(
                String::from_utf8_lossy(&cut.stderr).contains("interrupted partner restore"),
                "{cut:?}"
            );
            let config = other_directory();
            if case == Return::OldNote {
                std::fs::write(&pending, &genuine).unwrap();
            }
            match Box::pin(rtk_broker::launch(&config, true)).await {
                Ok(served) => {
                    let mode = served.mode();
                    let removed =
                        Client::establish(served.local_addr, &env.ca, &phone, Binding::Exporter)
                            .await
                            .is_err();
                    served.shutdown().await;
                    panic!(
                        "{stop}: during a new import it started as {mode:?}, device removed: {removed}"
                    );
                }
                Err(error) => assert!(
                    error.to_string().contains("began to fill these journals"),
                    "{stop}: {error}"
                ),
            }
        }
        let config = rtk_broker::BrokerConfig::load(&path).unwrap();
        assert_eq!(
            recover(&config, Source::Partner(&remote.name))
                .await
                .unwrap(),
            held
        );
        let second = Box::pin(rtk_broker::launch(&config, true)).await.unwrap();
        assert_eq!(second.report.mode, rtk_broker::ServingMode::Serving);
        assert_eq!(
            Client::establish(second.local_addr, &env.ca, &phone, Binding::Exporter)
                .await
                .err(),
            Some(rtk_types::Outcome::PolicyDenied),
            "the removal holds"
        );
        let mut bob = Client::connect(second.local_addr, &env.ca, &bob_id).await;
        let repeated = open_or_refusal::<rtk_proto::AttemptAck>(
            &bob.call(&attempt(
                &bob_id,
                space,
                open,
                Generation(1),
                EffectClass::E3,
            ))
            .await,
        );
        assert_eq!(repeated.unwrap_err(), gap);
        bob.close().await;
        second.shutdown().await;
        holder.stop().await;
        s1.shutdown().await.unwrap();
        s2.shutdown().await.unwrap();
        return;
    }
    if case == Return::Fence {
        bob.close().await;
        let held = copied(&state, &home.key, counts[1]).await;
        launched.shutdown().await;
        put_back(backup.path(), &directory, &primary);
        std::fs::write(&configuration.retained_heads, &older).unwrap();
        home.config(&env, &ca, &partners, &anchors, "");
        in_object_store(&path, &tables.replace("/bucket/journals", "/bucket/again"));
        let second = rtk_broker::BrokerConfig::load(&path).unwrap();
        let resumed = recover(&second, Source::Partner(&remote.name)).await;
        assert_eq!(resumed.unwrap(), held);
        holder.stop().await;
        s1.shutdown().await.unwrap();
        s2.shutdown().await.unwrap();
        return;
    }
    if matches!(case, Return::Twice | Return::Member(Marks::Journaled)) {
        bob.close().await;
        let held = copied(&state, &home.key, counts[1]).await;
        launched.shutdown().await;
        assert_eq!(held[1] - counts[1], 1);
        // The server and its journals are lost again. The backup and the operator's heads are
        // still the old ones.
        put_back(backup.path(), &directory, &primary);
        std::fs::write(&configuration.retained_heads, &older).unwrap();
        let tables = TABLES.replace("ENDPOINT", &format!("{endpoint}/bucket/again"));
        let cluster = if case == Return::Twice {
            home.config(&env, &ca, &partners, &anchors, "");
            in_object_store(&path, &tables);
            Vec::new()
        } else {
            members(&env, &ca, &home, remote.as_peer(&ca), &anchors, &tables).await
        };
        let config = rtk_broker::BrokerConfig::load(&path).unwrap();
        assert_eq!(
            recover(&config, Source::Partner(&remote.name))
                .await
                .unwrap(),
            held
        );
        if case == Return::Twice {
            let second = Box::pin(rtk_broker::launch(&config, true)).await.unwrap();
            assert_eq!(second.report.mode, rtk_broker::ServingMode::Serving);
            let mut bob = Client::connect(second.local_addr, &env.ca, &bob_id).await;
            let repeated = open_or_refusal::<rtk_proto::AttemptAck>(
                &bob.call(&attempt(
                    &bob_id,
                    space,
                    open,
                    Generation(1),
                    EffectClass::E3,
                ))
                .await,
            );
            assert_eq!(repeated.unwrap_err(), gap);
            bob.close().await;
            let position = object_head(&store, "evidence", rtk_proto::Scope::Space(space));
            assert!(position.is_some());
            let name = data_encoding::HEXLOWER
                .encode(&rtk_codec::to_vec(&rtk_proto::Scope::Space(space)).unwrap());
            let data = store.objects.lock().unwrap()
                [&format!("/bucket/again/evidence/{name}/head")]
                .0
                .clone();
            let end: Head = rtk_codec::from_slice(&data[32..]).unwrap();
            second.shutdown().await;
            assert_eq!(
                end.head.position,
                position.unwrap().head.position,
                "no second batch of marks"
            );
        } else {
            serve_as_cluster(
                &env,
                &cluster,
                [&alice_id, &bob_id],
                space,
                Some(open),
                &store,
                Marks::Journaled,
            )
            .await;
        }
        holder.stop().await;
        s1.shutdown().await.unwrap();
        s2.shutdown().await.unwrap();
        return;
    }
    if matches!(case, Return::Again) {
        bob.close().await;
        launched.shutdown().await;
        holder.stop().await;
        // Put the original backup back without the report, recovery note or
        // primary marks. Keep the independent store the first return filled.
        put_back(backup.path(), &directory, &primary);
        assert!(!pending.exists());
        let second = Box::pin(rtk_broker::launch(&config, true)).await.unwrap();
        assert_eq!(second.report.mode, rtk_broker::ServingMode::Serving);
        assert!(
            second
                .report
                .evidence_gaps
                .iter()
                .any(|(id, mark)| *id == space && mark.request_id == open)
        );
        assert!(
            std::fs::read_to_string(directory.join("partner-gaps.txt"))
                .unwrap()
                .contains(&open.to_string())
        );
        let mut bob = Client::connect(second.local_addr, &env.ca, &bob_id).await;
        let repeated = open_or_refusal::<rtk_proto::AttemptAck>(
            &bob.call(&attempt(
                &bob_id,
                space,
                open,
                Generation(1),
                EffectClass::E3,
            ))
            .await,
        );
        bob.close().await;
        second.shutdown().await;
        s1.shutdown().await.unwrap();
        s2.shutdown().await.unwrap();
        assert_eq!(repeated.unwrap_err(), gap);
        return;
    }
    if publish {
        // Publish a multi-page tail from the object journal. Count only replication traffic.
        holder.stop().await;
        let base = inspect(&state, &home.key).unwrap();
        for _ in 0..200 {
            let request = request_and_claim(&mut bob, space, EffectClass::E3).await;
            open_or_refusal::<rtk_proto::AttemptAck>(
                &bob.call(&attempt(
                    &bob_id,
                    space,
                    request,
                    Generation(1),
                    EffectClass::E3,
                ))
                .await,
            )
            .unwrap();
        }
        let requests = || store.requests.load(std::sync::atomic::Ordering::SeqCst);
        let before = requests();
        let holder = remote.start(&env, pins, options()).await;
        tokio::time::timeout(Duration::from_secs(180), async {
            loop {
                if let Ok(n) = inspect(&state, &home.key)
                    // The holder now has the gap batch as well as all new attempts.
                    && n[1] >= counts[1] + 1 + 200
                {
                    let added = (n[0] - base[0]) + (n[1] - base[1]);
                    assert!(
                        (requests() - before) as u64 <= 10 * added + 128,
                        "{} requests for {added} entries",
                        requests() - before
                    );
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .unwrap();
        holder.stop().await;
        bob.close().await;
        launched.shutdown().await;
        s1.shutdown().await.unwrap();
        s2.shutdown().await.unwrap();
        return;
    }
    bob.close().await;
    launched.shutdown().await;
    let output = tokio::process::Command::new(standalone)
        .args(["--continue-journal-log", "owner.example/journals/2"])
        .arg(&path)
        .output()
        .await
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let steps: Vec<rtk_proto::Signed<rtk_broker::mirror::Succession>> =
        rtk_codec::from_slice(&std::fs::read(directory.join("journal-successions.rce")).unwrap())
            .unwrap();
    assert_eq!(
        steps[0].verify(&home.key).unwrap().to,
        "owner.example/journals/2"
    );
    let mut next = configuration;
    next.origin = "owner.example/journals/2".into();
    next.retained_heads = independent.path().join("heads-2.rce");
    std::fs::write(
        directory.join("witnessing.rce"),
        rtk_codec::to_vec(&next).unwrap(),
    )
    .unwrap();
    let started = rtk_broker::launch(&config, false).await.unwrap();
    assert_eq!(started.mode(), rtk_broker::ServingMode::Serving);
    started.shutdown().await;
    holder.stop().await;
    s1.shutdown().await.unwrap();
    s2.shutdown().await.unwrap();
}

/// §19. A backup can predate the change of log name. A partial copy still
/// proves the existence of a later entry even though it cannot supply it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn later_heads_under_a_newer_log_name_and_relabelled_or_refenced_heads() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let ca = PeerCa::new();
    let other = Org::new(false);
    let home = Site::main(&env, &ca, "owner.peers.test", env.org.id, "owner.example");
    let remote = Site::other(&env, &ca, "holder.peers.test", other.id, "holder.example").await;
    let path = home.config(
        &env,
        &ca,
        &[remote.as_peer(&ca)],
        &[&env.org.anchor, &other.anchor],
        "",
    );
    let text = std::fs::read_to_string(&path).unwrap().replace(
        "[journal.authority]",
        "[journal]\nwitnessing = \"witnessing.rce\"\n[journal.authority]",
    );
    std::fs::write(&path, text).unwrap();
    let config = rtk_broker::BrokerConfig::load(&path).unwrap();
    let mut seed = [0; 32];
    rtk_crypto::hkdf_sha256(
        b"ratatoskr.broker.keys/1",
        &env.seed,
        b"ratatoskr.broker.kt-log",
        &mut seed,
    )
    .unwrap();
    let key =
        rtk_kt::TransparencySigningKey::from_seed("rtk.broker.kt", rtk_kt::NoteRole::Log, &seed)
            .unwrap();
    let first = rtk_proto::JournalHead::genesis(rtk_proto::Scope::Deployment);
    let known = witnessed(&[first], &key);
    let pins = rtk_broker::witnessing::JournalWitnessing {
        policy: known.policy.clone(),
        origin: known.origin.clone(),
        retained_heads: env.path("independent.rce"),
        network: rtk_broker::witnessing::WitnessNetwork {
            ca: vec![],
            internal_destinations: vec![],
        },
    };
    std::fs::write(
        config.state.dir.join("witnessing.rce"),
        rtk_codec::to_vec(&pins).unwrap(),
    )
    .unwrap();
    let bytes = rtk_codec::to_vec(&known).unwrap();
    std::fs::write(&pins.retained_heads, &bytes).unwrap();
    let file = env.path("complete");
    let record = [&(bytes.len() as u32).to_be_bytes()[..], &bytes].concat();
    std::fs::write(&file, record.repeat(2)).unwrap();

    let later = rtk_proto::JournalEntry::after(
        &first,
        Generation(1),
        rtk_proto::DedupKey([42; 32]),
        vec![1],
    )
    .unwrap()
    .head();
    let folder = env.path(&remote.stores.state).join("peer-heads");
    std::fs::create_dir_all(&folder).unwrap();
    let name = data_encoding::HEXLOWER.encode(home.id().as_bytes());
    let mut offered = known.clone();
    offered.origin = "owner.example/journals/2".into();
    let log = cosigned_log(
        &offered.origin,
        &[rtk_kt::encode_journal_head(rtk_kt::JournalKind::Authority, &later).unwrap()],
        &key,
    );
    offered.authority[0] = rtk_kt::WitnessedJournalHead {
        kind: rtk_kt::JournalKind::Authority,
        journal_head: later,
        checkpoint: log.note,
        kt_index: 0,
        inclusion_proof: log.proofs[0].clone(),
    };
    std::fs::write(
        folder.join(format!("{name}.rce")),
        rtk_codec::to_vec(&offered).unwrap(),
    )
    .unwrap();
    let holder = remote
        .start(
            &env,
            vec![home.as_peer(&ca)],
            Start {
                trust: Some(vec![env.org.anchor.clone(), other.anchor.clone()]),
                ..Start::default()
            },
        )
        .await;
    let error = recover(&config, Source::File(&file))
        .await
        .unwrap_err()
        .to_string();
    assert!(
        error.contains(&remote.name) && error.contains("ahead"),
        "{error}"
    );
    assert!(!config.state.dir.join("partner-recovery.rce").exists());
    let error = recover(&config, Source::Partner(&remote.name))
        .await
        .unwrap_err()
        .to_string();
    assert!(
        error.contains(&remote.name)
            && error.contains("different journal log")
            && error.contains("backup"),
        "{error}"
    );
    let export = rtk_codec::to_vec(&offered).unwrap();
    let record = [&(export.len() as u32).to_be_bytes()[..], &export].concat();
    std::fs::write(&file, record.repeat(2)).unwrap();
    let error = recover(&config, Source::File(&file))
        .await
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("different journal log") && error.contains("backup"),
        "{error}"
    );

    // A file missing its first entry gets through comparison unless another
    // partner has a genuinely later head or contradicts it.
    // Each fixture log declares its witnesses anew, so keep the configured policy.
    let pair = |authority| rtk_broker::WitnessedHeads {
        policy: pins.policy.clone(),
        ..witnessed_pair(&[authority], &[later], &key)
    };
    let known = pair(first);
    let bytes = rtk_codec::to_vec(&known).unwrap();
    std::fs::write(&pins.retained_heads, &bytes).unwrap();
    let record = [&(bytes.len() as u32).to_be_bytes()[..], &bytes].concat();
    std::fs::write(&file, record.repeat(2)).unwrap();
    let mut swapped = known.clone();
    std::mem::swap(&mut swapped.authority, &mut swapped.evidence);
    let mut fenced = first;
    fenced.generation = Generation(1);
    let refenced = pair(fenced);
    for heads in [&known, &swapped, &refenced] {
        std::fs::write(
            folder.join(format!("{name}.rce")),
            rtk_codec::to_vec(heads).unwrap(),
        )
        .unwrap();
        let error = recover(&config, Source::File(&file)).await.unwrap_err();
        if heads == &refenced {
            let error = error.to_string();
            assert!(
                error.contains(&remote.name)
                    && error.contains("ahead")
                    && error.contains("generation 1"),
                "{error}"
            );
        } else {
            assert!(
                matches!(
                    error,
                    rtk_broker::BrokerError::MirrorGap {
                        kind: "evidence",
                        position: 1,
                        ..
                    }
                ),
                "{error}"
            );
        }
    }
    holder.stop().await;
}
