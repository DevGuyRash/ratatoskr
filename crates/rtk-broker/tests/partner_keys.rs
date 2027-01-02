//! A partner server that replaced its keys keeps its link, its place in this server's stores and
//! its name, without anybody editing the entry (PRD §18.1, §7.6).
mod common;

use common::peers::{FakePeer, PeerCa, Site, wait_peered};
use common::*;
use rtk_broker::cut::{Cut, CutItem, Vouched};
use rtk_broker::{BrokerKeys, KT_KEY_NAME, KeyNews};
use rtk_kt::{CheckpointNote, NoteRole, TransparencyLog, TransparencySigningKey};
use rtk_proto::BrokerId;
use rtk_testkit::server_keys::signer;

fn keys(dir: &std::path::Path) -> BrokerKeys {
    BrokerKeys::load_or_create(dir, KT_KEY_NAME).unwrap()
}

/// The key of the log that the private files in `dir` hold.
fn log_signer(dir: &std::path::Path) -> TransparencySigningKey {
    let seed = rtk_testkit::server_keys::log_seed(dir);
    let key = TransparencySigningKey::from_seed(KT_KEY_NAME, NoteRole::Log, &seed).unwrap();
    assert_eq!(key.public_key(), keys(dir).transparency_key());
    key
}

/// A server's log, whose heads independent witnesses sign.
struct Log(TransparencyLog<rtk_kt::MemoryStore>);

impl Log {
    fn new() -> Self {
        let vrf = rtk_kt::VrfKey::from_secret(&[0x32; 32]);
        let store = rtk_kt::MemoryStore::new();
        Self(TransparencyLog::open(rtk_broker::KT_ORIGIN, vrf, store).unwrap())
    }

    /// Change the keys in `dir` and enter it, as the server does when it starts again.
    fn change(&mut self, dir: &std::path::Path) {
        let change = rotated(dir);
        let change = change.verify().unwrap().digest().unwrap();
        self.0.append_key_change(change, now()).unwrap();
    }

    /// What the server in `dir` then shows of all its changes.
    fn news(&self, dir: &std::path::Path) -> KeyNews {
        let line = keys(dir).line();
        KeyNews {
            logged: line
                .since(&line.first().unwrap())
                .unwrap()
                .iter()
                .map(|step| {
                    let change = step.verify().unwrap().digest().unwrap();
                    self.0.logged_key_change(&change).unwrap().unwrap()
                })
                .collect(),
            line,
            head: cosigned(self.0.head(), &log_signer(dir)),
        }
    }

    /// How a partner pins it, with the key that it has now.
    fn pins(&self, dir: &std::path::Path) -> rtk_broker::PeerKt {
        rtk_broker::PeerKt {
            origin: rtk_broker::KT_ORIGIN.into(),
            log_key: keys(dir).transparency_key(),
            witnesses: independent_witnesses(),
            checkpoint: cosigned(self.0.head(), &log_signer(dir)),
            source: None,
        }
    }
}

fn rotated(dir: &std::path::Path) -> rtk_broker::ServerKeyRotation {
    let old = keys(dir);
    let cut = Cut::new(old.verifying_key(), Vec::new());
    old.rotate(dir, None, None, &cut, now()).unwrap()
}

fn shown(news: &KeyNews) -> Vec<u8> {
    rtk_codec::to_vec(news).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_partner_is_followed_to_its_new_key_and_nobody_else_is() {
    let Some(env) = Env::new(Backend::Sqlite).await else {
        return;
    };
    let ca = PeerCa::new();
    let here = Site::main(&env, &ca, "here.test", env.org.id, "here.test");
    let org = rtk_types::OrgId::from_bytes([7; 16]);
    let there = Site::other(&env, &ca, "there.test", org, "there.test").await;
    let (own, thief) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let first = BrokerKeys::load_or_create(own.path(), KT_KEY_NAME).unwrap();
    // Somebody took a copy of the private file before the change.
    let seed = "broker.seed";
    std::fs::copy(own.path().join(seed), thief.path().join(seed)).unwrap();
    let mut entry = there.as_peer(&ca);
    entry.key = first.verifying_key();
    let mut log = Log::new();
    entry.kt.insert(org, log.pins(own.path()));
    let broker = here
        .start(&env, vec![entry.clone()], Start::default())
        .await;
    let cert = &there.cert;
    let old = signer(own.path());
    let link = FakePeer::connect_changed(&here, &ca, cert, old, Vec::new()).await;
    wait_peered(&broker, BrokerId::from_key(&first.verifying_key())).await;
    drop(link);

    // Somebody with the copy can sign a change of their own. What the witnesses said of the log
    // says nothing of it, and neither does a log that the entry does not pin.
    let stolen = copied(thief.path());
    let before = log.pins(own.path()).checkpoint;
    rotated(stolen.path());
    let borrowed = KeyNews {
        line: keys(stolen.path()).line(),
        head: added(&before, stolen.path()),
        logged: Vec::new(),
    };
    let elsewhere = copied(thief.path());
    let other_log = elsewhere.path().join("cluster.seed");
    let mut other_log = rtk_crypto::private_fs::create(other_log).unwrap();
    std::io::Write::write_all(&mut other_log, &[random16(), random16()].concat()).unwrap();
    let mut unwatched = Log::new();
    unwatched.change(elsewhere.path());
    for (dir, news) in [
        (&stolen, borrowed),
        (&elsewhere, unwatched.news(elsewhere.path())),
    ] {
        let key = signer(dir.path());
        let link = FakePeer::connect_changed(&here, &ca, cert, key, shown(&news)).await;
        assert!(link.is_none(), "no witness ever saw this change");
    }

    // Two changes while the link was down are followed together, once the log holds them both.
    log.change(own.path());
    log.change(own.path());
    let news = log.news(own.path());
    let places = log.news(own.path()).logged;
    for logged in [Vec::new(), vec![places[0].clone(); 2]] {
        let unproven = KeyNews {
            logged,
            ..log.news(own.path())
        };
        let key = signer(own.path());
        let link = FakePeer::connect_changed(&here, &ca, cert, key, shown(&unproven)).await;
        assert!(link.is_none(), "one change is not shown in the log");
    }
    let new = signer(own.path());
    let id = BrokerId::from_key(&new.verifying_key());
    let silent = FakePeer::connect_changed(&here, &ca, cert, signer(own.path()), Vec::new()).await;
    assert!(
        silent.is_none(),
        "a new key without its changes is a stranger"
    );
    let link = FakePeer::connect_changed(&here, &ca, cert, new, shown(&news)).await;
    assert!(link.is_some());
    wait_peered(&broker, id).await;
    drop(link);

    // The old key counts no more, and leads nowhere else.
    let old = FakePeer::connect_changed(&here, &ca, cert, signer(thief.path()), Vec::new()).await;
    assert!(old.is_none());
    rotated(thief.path());
    let forged = KeyNews {
        line: keys(thief.path()).line(),
        head: added(&news.head, thief.path()),
        logged: places[..1].to_vec(),
    };
    let key = signer(thief.path());
    let second = FakePeer::connect_changed(&here, &ca, cert, key, shown(&forged)).await;
    assert!(second.is_none(), "a second change away from the same key");

    // The change outlives a restart, with the entry as it was written.
    broker.stop().await;
    let broker = here.start(&env, vec![entry], Start::default()).await;
    let link = FakePeer::connect_changed(&here, &ca, cert, signer(own.path()), Vec::new()).await;
    assert!(link.is_some());
    wait_peered(&broker, id).await;
}

/// Another copy of the private file in `dir`.
fn copied(dir: &std::path::Path) -> tempfile::TempDir {
    let copy = tempfile::tempdir().unwrap();
    std::fs::copy(dir.join("broker.seed"), copy.path().join("broker.seed")).unwrap();
    copy
}

/// A head that others signed, with the signature of the log key in `dir` beside theirs.
fn added(head: &CheckpointNote, dir: &std::path::Path) -> CheckpointNote {
    let own = CheckpointNote::sign(head.head().clone(), &log_signer(dir)).unwrap();
    head.with_signature(own.signatures()[0].clone()).unwrap()
}

/// A request goes on at another server after the one that ordered it replaced its key (§6.4). The
/// old key's word counts only with the proof that it was given before the change.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_parent_ordered_under_a_replaced_key_needs_the_proof_that_it_is_older() {
    let Some(env) = Env::new(Backend::Sqlite).await else {
        return;
    };
    let ca = PeerCa::new();
    let here = Site::main(&env, &ca, "here.test", env.org.id, "here.test");
    let org = rtk_types::OrgId::from_bytes([7; 16]);
    let there = Site::other(&env, &ca, "there.test", org, "there.test").await;
    let own = tempfile::tempdir().unwrap();
    let old = BrokerKeys::load_or_create(own.path(), KT_KEY_NAME).unwrap();
    let mut entry = there.as_peer(&ca);
    entry.key = old.verifying_key();
    let mut log = Log::new();
    entry.kt.insert(org, log.pins(own.path()));
    let broker = here.start(&env, vec![entry], Start::default()).await;

    // What the old key ordered, and what whoever has a copy of it can sign at any time.
    let elsewhere = rtk_types::SpaceId::from_bytes(random16());
    let author = env.org.identity();
    let key = signer(own.path());
    let ordered = |seq: u64, body: &[u8]| {
        let spec = Spec::request(rtk_types::EffectClass::E1);
        let header = message(&author, elsewhere, 0, &spec, body).header;
        let annotation = rtk_proto::DeliveryAnnotation {
            space: elsewhere,
            seq: rtk_types::Seq(seq),
            generation: rtk_types::Generation(1),
            header_digest: header.digest().unwrap(),
            delivered_at: now(),
            wake_granted: rtk_types::WakeLevel::None,
            wake_window: None,
            claim_exhausted: false,
            request_hop_limit: None,
            proven_parent: None,
            epoch: 0,
            readmitted: None,
            franking_tag: rtk_crypto::FrankingTag([0; 32]),
        };
        let annotation = rtk_proto::Signed::sign(annotation, &key).unwrap();
        (spec.request, header, annotation)
    };
    let (genuine, forged) = (ordered(4, b"root"), ordered(5, b"forged"));
    let cut = Cut::new(
        old.verifying_key(),
        vec![Vouched::Item(CutItem::of(&genuine.2.statement))],
    );
    let step = old.rotate(own.path(), None, None, &cut, now()).unwrap();
    let change = step.verify().unwrap().clone();
    let paths = Cut::prove([(change, cut)], elsewhere, &[genuine.2.statement.seq]).unwrap();
    assert_eq!(paths.len(), 1);
    let paths = rtk_codec::to_vec(&paths).unwrap();
    let entered = step.verify().unwrap().digest().unwrap();
    log.0.append_key_change(entered, now()).unwrap();
    let news = shown(&log.news(own.path()));
    let new = signer(own.path());
    let id = BrokerId::from_key(&new.verifying_key());
    let link = FakePeer::connect_changed(&here, &ca, &there.cert, new, news).await;
    assert!(link.is_some());
    wait_peered(&broker, id).await;

    let person = env.org.identity();
    let mut client = Client::connect(broker.addr, &env.ca, &person).await;
    let space = create_space(&mut client).await;
    for (parent, vouched, counts) in [
        (&genuine, Vec::new(), false),
        (&forged, paths.clone(), false),
        (&genuine, paths, true),
    ] {
        let (request, header, annotation) = parent;
        let mut spec = Spec::request(rtk_types::EffectClass::E1);
        spec.parent = Some((*request, header.statement.ancestry_digest, 0));
        let child = rtk_broker::wire::ChildSend {
            message: message(&person, space, 0, &spec, b"child"),
            parent: rtk_proto::ParentProof {
                annotation: annotation.clone(),
                header: header.clone(),
                vouched,
            },
        };
        let reply = client.call(&child).await;
        if counts {
            let _: rtk_proto::SendAccepted = open_or_refusal(&reply).unwrap();
        } else {
            assert_eq!(refused(&reply), rtk_types::Outcome::PolicyDenied);
        }
    }
    client.close().await;
    broker.stop().await;
}

/// Witnesses sign the log as a whole, so a server enters each of its changes there when it starts
/// again (§7.6), once, and shows everybody where it stands.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_enters_its_own_changes_into_its_log_once() {
    let Some(env) = Env::new(Backend::Sqlite).await else {
        return;
    };
    let state = env.path("broker");
    let config = write_config(&env, &state, "");
    Process::spawn(&config, None, false).await.stop().await;
    let first = keys(&state).verifying_key();
    let parsed = rtk_broker::BrokerConfig::load(&config).unwrap();
    for changes in 1..=2 {
        let held = rtk_broker::place::hold(&state).unwrap().unwrap();
        rtk_broker::change_keys(&parsed, None, &held, |_| Ok(()))
            .await
            .unwrap();
        drop(held);
        for _start in 0..2 {
            let process = Process::spawn(&config, None, false).await;
            let (addr, ca) = (process.addr, &env.ca);
            let entered = async {
                loop {
                    let path = "/v1/kt/key-changes";
                    let answer = Https::new(addr, ca)
                        .request("GET", path, Vec::new(), &[])
                        .await;
                    let news = KeyNews::decode(&answer.body).unwrap();
                    if !news.logged.is_empty() {
                        return news;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            };
            let wait = std::time::Duration::from_secs(30);
            let news = tokio::time::timeout(wait, entered).await.unwrap();
            let steps = news.line.since(&first).unwrap();
            assert_eq!((steps.len(), news.logged.len()), (changes, changes));
            assert_eq!(news.head.head().size, changes as u64, "each is there once");
            for (step, place) in steps.iter().zip(&news.logged) {
                let change = step.verify().unwrap().digest().unwrap();
                place.verify(news.head.head(), &change).unwrap();
            }
            process.stop().await;
        }
    }
}
