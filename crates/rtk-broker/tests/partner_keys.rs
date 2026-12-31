//! A partner server that replaced its keys keeps its link, its place in this server's stores and
//! its name, without anybody editing the entry (PRD §18.1, §7.6).
mod common;

use common::peers::{FakePeer, PeerCa, Site, wait_peered};
use common::*;
use rtk_broker::cut::Cut;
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
