//! A server that replaced its keys (§7.6): the endpoint follows the change that both keys signed,
//! once, and a thief of the old key moves nobody afterwards.
mod common;

use rtk_broker::cut::Cut;
use rtk_broker::{BrokerKeys, KT_KEY_NAME, KeyLine, ServerKeyRotation};
use rtk_crypto::MemoryKeyStore;
use rtk_sdk::Endpoint;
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
