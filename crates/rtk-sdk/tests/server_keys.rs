//! A server that replaced its keys (§7.6): the endpoint follows the change that both keys signed,
//! once, and a thief of the old key moves nobody afterwards.
mod common;

use rtk_broker::KeyNews;
use rtk_broker::cut::Cut;
use rtk_broker::{BrokerKeys, KT_KEY_NAME, KeyLine, ServerKeyRotation};
use rtk_crypto::MemoryKeyStore;
use rtk_kt::{CheckpointNote, NoteRole, TransparencyLog, TransparencySigningKey};
use rtk_proto::{BrokerChallenge, ClientHello, Frame, FrameTransport, MemoryTransport, Signed};
use rtk_sdk::{BrokerClient, ClientStatus, Connector, Endpoint};
use rtk_store::EndpointStore;
use rtk_types::{HasOutcome, Outcome, Timestamp};
use std::path::Path;
use std::sync::Arc;

fn change(dir: &Path) -> ServerKeyRotation {
    let keys = BrokerKeys::load_or_create(dir, KT_KEY_NAME).unwrap();
    let cut = Cut::new(keys.verifying_key(), Vec::new());
    keys.rotate(dir, None, None, &cut, Timestamp::from_millis(1000))
        .unwrap()
}

#[tokio::test]
async fn an_endpoint_follows_a_server_once_and_keeps_to_it() {
    let pki = common::system_pki();
    let own = tempfile::tempdir().unwrap();
    let keys = BrokerKeys::load_or_create(own.path(), KT_KEY_NAME).unwrap();
    let pinned = keys.verifying_key();
    // Whoever copied the server's directory before the change holds the old key as well.
    let thief = tempfile::tempdir().unwrap();
    let mut copy = rtk_crypto::private_fs::create(thief.path().join("broker.seed")).unwrap();
    std::io::Write::write_all(
        &mut copy,
        &std::fs::read(own.path().join("broker.seed")).unwrap(),
    )
    .unwrap();

    let state = tempfile::tempdir().unwrap();
    let database = state.path().join("endpoint.db");
    let keystore = Arc::new(MemoryKeyStore::new());
    let config = || {
        let mut config = pki.config(keystore.clone(), 9901);
        config.trust.broker = pinned;
        config.trust.kt.log_key = keys.transparency_key();
        config.trust.kt.vrf = keys.transparency_vrf();
        config
    };
    let endpoint = Endpoint::create(EndpointStore::open(&database).unwrap(), config())
        .await
        .unwrap();

    // Away through two changes: both are taken at once.
    let steps = vec![change(own.path()), change(own.path())];
    let line = KeyLine::new(steps.clone());
    let present = steps[1].verify().unwrap().broker;
    assert_eq!(
        endpoint
            .take_server_changes(pinned, line.clone())
            .await
            .unwrap(),
        present
    );
    assert_eq!(endpoint.server_key_line().await.unwrap(), line);

    // The thief's change is signed by both of its keys, and comes too late.
    let forged = KeyLine::new(vec![change(thief.path())]);
    let refused = endpoint
        .take_server_changes(pinned, forged)
        .await
        .unwrap_err();
    assert_eq!(refused.outcome(), Outcome::Fenced);
    // A line that doesn't name what is trusted proves nothing.
    let other = tempfile::tempdir().unwrap();
    let foreign = KeyLine::new(vec![change(other.path())]);
    let refused = endpoint
        .take_server_changes(pinned, foreign)
        .await
        .unwrap_err();
    assert_eq!(refused.outcome(), Outcome::SignatureInvalid);
    assert_eq!(endpoint.server_key_line().await.unwrap(), line);

    // The installed pin is still the first one. The endpoint goes on from what it followed.
    drop(endpoint);
    let endpoint = Endpoint::create(EndpointStore::open(&database).unwrap(), config())
        .await
        .unwrap();
    assert_eq!(endpoint.server_key_line().await.unwrap(), line);
}

/// The organization's signed list hands on a partner's change. A list whose line leaves the same
/// key for another one is the work of whoever else holds that key, and leaves no partner at all.
#[tokio::test]
async fn a_partner_changes_its_key_once() {
    let home = common::system_pki();
    let east = home.separate_org(9);
    let member = common::Member::enroll(&home, 9902, rtk_proto::PrincipalKind::Human).await;
    let own = tempfile::tempdir().unwrap();
    BrokerKeys::load_or_create(own.path(), KT_KEY_NAME).unwrap();
    let thief = tempfile::tempdir().unwrap();
    let mut copy = rtk_crypto::private_fs::create(thief.path().join("broker.seed")).unwrap();
    std::io::Write::write_all(
        &mut copy,
        &std::fs::read(own.path().join("broker.seed")).unwrap(),
    )
    .unwrap();
    let listed = |dir: &Path, steps: Vec<ServerKeyRotation>| {
        let keys = BrokerKeys::load_or_create(dir, KT_KEY_NAME).unwrap();
        let mut partner = east.connection("127.0.0.1:9443".parse().unwrap(), Vec::new());
        partner.broker.broker = keys.verifying_key();
        partner.broker.server_rotations = steps;
        partner.kt.log_key = keys.transparency_key();
        partner.kt.vrf = keys.transparency_vrf();
        home.partners(vec![partner])
    };
    let endpoint = &member.endpoint;
    endpoint
        .trust_partners(Some(listed(own.path(), Vec::new())))
        .await
        .unwrap();
    let steps = vec![change(own.path())];
    endpoint
        .trust_partners(Some(listed(own.path(), steps)))
        .await
        .unwrap();
    assert_eq!(endpoint.partners().await.unwrap().unwrap().len(), 1);
    let steps = vec![change(thief.path())];
    let refused = endpoint
        .trust_partners(Some(listed(thief.path(), steps)))
        .await
        .unwrap_err();
    assert_eq!(refused.outcome(), Outcome::Fenced);
    assert_eq!(endpoint.partners().await.unwrap(), Err(Outcome::Fenced));
}

/// A server that answers every hello with its challenge, and what it shows of its changes.
struct Shows {
    key: Arc<rtk_crypto::SigningKey>,
    news: Vec<u8>,
}

impl Connector for Shows {
    type Transport = MemoryTransport;

    async fn connect(&mut self) -> rtk_sdk::Result<(MemoryTransport, Option<[u8; 32]>)> {
        let (near, mut far) = MemoryTransport::pair(4, rtk_proto::MAX_FRAME_LEN);
        let (key, news) = (self.key.clone(), self.news.clone());
        tokio::spawn(async move {
            let hello: ClientHello = far.recv().await.unwrap().open().unwrap();
            let challenge = BrokerChallenge {
                broker: rtk_proto::BrokerId::from_key(&key.verifying_key()),
                session: rtk_types::SessionId::from_bytes([3; 16]),
                hello: hello.digest().unwrap(),
                nonce: [4; 32],
                offer: hello.offer.clone(),
                selection: rtk_proto::negotiate(&hello.offer, &hello.offer).unwrap(),
                issued_at: Timestamp::from_millis(1000),
                key_changes: news,
            };
            let challenge = Signed::sign(challenge, &key).unwrap();
            let _ = far.send(Frame::wrap(1, &challenge).unwrap()).await;
            // The endpoint made up its mind before it proves itself, or hangs up.
            let _ = far.recv().await;
        });
        Ok((near, None))
    }
}

/// §7.6. An endpoint was away while its server changed its keys twice. It follows when it connects,
/// if the witnesses it pins signed a log that holds both changes. Whoever copied the old key and
/// answers first shows it a change that no witness saw, and leads it nowhere.
#[tokio::test]
async fn an_endpoint_that_was_away_follows_only_what_the_witnesses_saw() {
    let pki = common::system_pki();
    let [own, thief] = std::array::from_fn(|_| tempfile::tempdir().unwrap());
    let keys = |dir: &Path| BrokerKeys::load_or_create(dir, KT_KEY_NAME).unwrap();
    let first = keys(own.path());
    std::fs::copy(
        own.path().join("broker.seed"),
        thief.path().join("broker.seed"),
    )
    .unwrap();
    let state = tempfile::tempdir().unwrap();
    let mut config = pki.config(Arc::new(MemoryKeyStore::new()), 9903);
    config.trust.broker = first.verifying_key();
    config.trust.kt.log_key = first.transparency_key();
    config.trust.kt.vrf = first.transparency_vrf();
    let origin = config.trust.kt.origin.clone();
    assert!(!config.trust.kt.witnesses.is_member_operated());
    let store = EndpointStore::open(state.path().join("endpoint.db")).unwrap();
    let endpoint = Endpoint::create(store, config).await.unwrap();

    let log_key = |dir: &Path| {
        let seed = rtk_testkit::server_keys::log_seed(dir);
        TransparencySigningKey::from_seed(KT_KEY_NAME, NoteRole::Log, &seed).unwrap()
    };
    let cosigned = |head: rtk_kt::LogHead, key: &TransparencySigningKey| {
        let mut note = CheckpointNote::sign(head, key).unwrap();
        for witness in [1, 2].map(common::release::witness_key) {
            let signed = rtk_kt::Cosignature::sign(&witness, &note, pki.now()).unwrap();
            let signed = signed.to_note_signature(&witness.public_key());
            note = note.with_signature(signed).unwrap();
        }
        note
    };
    let vrf = rtk_kt::VrfKey::from_secret(&[0x32; 32]);
    let mut log = TransparencyLog::open(origin, vrf, rtk_kt::MemoryStore::new()).unwrap();
    let before = cosigned(log.head(), &log_key(own.path()));
    let steps = vec![change(own.path()), change(own.path())];
    let mut digests = Vec::new();
    for step in &steps {
        let digest = step.verify().unwrap().digest().unwrap();
        log.append_key_change(digest, pki.now()).unwrap();
        digests.push(digest);
    }
    let genuine = KeyNews {
        line: KeyLine::new(steps.clone()),
        head: cosigned(log.head(), &log_key(own.path())),
        logged: digests
            .iter()
            .map(|digest| log.logged_key_change(digest).unwrap().unwrap())
            .collect(),
    };

    let stolen = change(thief.path());
    let added = CheckpointNote::sign(before.head().clone(), &log_key(thief.path())).unwrap();
    let borrowed = KeyNews {
        line: KeyLine::new(vec![stolen]),
        head: before
            .with_signature(added.signatures()[0].clone())
            .unwrap(),
        logged: Vec::new(),
    };
    // The genuine changes too, while the log doesn't show both of them.
    let early = KeyNews {
        logged: genuine.logged[..1].to_vec(),
        ..genuine.clone()
    };
    for (dir, news) in [(&thief, borrowed), (&own, early)] {
        let client = BrokerClient::start(endpoint.clone(), shows(dir.path(), &news));
        let mut status = client.status();
        let ended = |status: &ClientStatus| {
            matches!(
                status,
                ClientStatus::Disconnected(Some(Outcome::SignatureInvalid))
            )
        };
        tokio::time::timeout(common::WAIT, status.wait_for(ended))
            .await
            .unwrap()
            .unwrap();
        client.stop().await.unwrap();
        assert!(endpoint.server_key_line().await.unwrap().is_empty());
    }

    let client = BrokerClient::start(endpoint.clone(), shows(own.path(), &genuine));
    let followed = async {
        while endpoint.server_key_line().await.unwrap() != genuine.line {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(common::WAIT, followed).await.unwrap();
    client.stop().await.unwrap();
}

fn shows(dir: &Path, news: &KeyNews) -> Shows {
    Shows {
        key: Arc::new(rtk_testkit::server_keys::signer(dir)),
        news: rtk_codec::to_vec(news).unwrap(),
    }
}
