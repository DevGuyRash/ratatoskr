//! A partner server that replaced its keys keeps its link, its place in this server's stores and
//! its name, without anybody editing the entry (PRD §18.1, §7.6).
mod common;

use common::peers::{FakePeer, PeerCa, Site, wait_peered};
use common::*;
use rtk_broker::cut::{Cut, CutItem, Vouched};
use rtk_broker::{BrokerKeys, KT_KEY_NAME, KeyNews};
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_proto::BrokerId;

/// The signing key that the private file in `dir` holds, which the library hands to nobody.
fn signer(dir: &std::path::Path) -> SigningKey {
    let file = std::fs::read(dir.join("broker.seed")).unwrap();
    // A changed file starts with its mark. The seed follows.
    let seed: [u8; 32] = match file.strip_prefix(b"RTK-BROKER-2") {
        Some(rest) => rest[..32].try_into().unwrap(),
        None => file.try_into().unwrap(),
    };
    let mut derived = [0; 32];
    rtk_crypto::hkdf_sha256(
        b"ratatoskr.broker.keys/1",
        &seed,
        b"ratatoskr.broker.signing",
        &mut derived,
    )
    .unwrap();
    let key = SigningKey::generate(&mut SeededRng::from_seed(derived), KeyClass::Broker);
    let keys = BrokerKeys::load_or_create(dir, KT_KEY_NAME).unwrap();
    assert_eq!(key.verifying_key(), keys.verifying_key());
    key
}

/// Change the keys in `dir`, and what the server then shows of all its changes.
fn change(dir: &std::path::Path) -> Vec<u8> {
    let keys = BrokerKeys::load_or_create(dir, KT_KEY_NAME).unwrap();
    let cut = Cut::new(keys.verifying_key(), Vec::new());
    keys.rotate(dir, None, None, &cut, now()).unwrap();
    let line = BrokerKeys::load_or_create(dir, KT_KEY_NAME).unwrap().line();
    // The entry pins another log than this server's, so nobody looks at the head.
    let org = rtk_types::OrgId::from_bytes([9; 16]);
    let head = peer_kt([org]).remove(&org).unwrap().checkpoint;
    rtk_codec::to_vec(&KeyNews { line, head }).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_partner_is_followed_to_its_new_key_and_nobody_else_is() {
    let Some(env) = Env::new(Backend::Sqlite).await else {
        return;
    };
    let ca = PeerCa::new();
    let here = Site::main(&env, &ca, "here.test", env.org.id, "here.test");
    let there = Site::other(
        &env,
        &ca,
        "there.test",
        rtk_types::OrgId::from_bytes([7; 16]),
        "there.test",
    )
    .await;
    let (own, thief) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let first = BrokerKeys::load_or_create(own.path(), KT_KEY_NAME).unwrap();
    // Somebody took a copy of the private file before the change.
    let seed = "broker.seed";
    std::fs::copy(own.path().join(seed), thief.path().join(seed)).unwrap();
    let mut entry = there.as_peer(&ca);
    entry.key = first.verifying_key();
    let broker = here
        .start(&env, vec![entry.clone()], Start::default())
        .await;
    let cert = &there.cert;
    let old = signer(own.path());
    let link = FakePeer::connect_changed(&here, &ca, cert, old, Vec::new()).await;
    wait_peered(&broker, BrokerId::from_key(&first.verifying_key())).await;
    drop(link);

    // Two changes while the link was down are followed together.
    change(own.path());
    let news = change(own.path());
    let new = signer(own.path());
    let id = BrokerId::from_key(&new.verifying_key());
    let silent = FakePeer::connect_changed(&here, &ca, cert, signer(own.path()), Vec::new()).await;
    assert!(
        silent.is_none(),
        "a new key without its changes is a stranger"
    );
    let link = FakePeer::connect_changed(&here, &ca, cert, new, news).await;
    assert!(link.is_some());
    wait_peered(&broker, id).await;
    drop(link);

    // The old key counts no more, and leads nowhere else.
    let old = FakePeer::connect_changed(&here, &ca, cert, signer(thief.path()), Vec::new()).await;
    assert!(old.is_none());
    let forged = change(thief.path());
    let second = FakePeer::connect_changed(&here, &ca, cert, signer(thief.path()), forged).await;
    assert!(second.is_none(), "a second change away from the same key");

    // The change outlives a restart, with the entry as it was written.
    broker.stop().await;
    let broker = here.start(&env, vec![entry], Start::default()).await;
    let link = FakePeer::connect_changed(&here, &ca, cert, signer(own.path()), Vec::new()).await;
    assert!(link.is_some());
    wait_peered(&broker, id).await;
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
    let line = BrokerKeys::load_or_create(own.path(), KT_KEY_NAME)
        .unwrap()
        .line();
    let head = peer_kt([org]).remove(&org).unwrap().checkpoint;
    let news = rtk_codec::to_vec(&KeyNews { line, head }).unwrap();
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
