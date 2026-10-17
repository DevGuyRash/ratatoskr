//! Member reads of the identity journals of the other principals of an endpoint's spaces (§4.6,
//! §12.9, §18.1): one bound per maintenance round for all of them together, taken in turn from
//! where the last round stopped, and receipts verified with the key of the broker that homes
//! each principal.

mod common;

use common::*;
use rtk_crypto::{KeyClass, SigningKey};
use rtk_proto::PrincipalKind;
use rtk_sdk::BrokerClient;

/// An endpoint and three principals it shares a direct space with, all connected to `broker`.
async fn members(pki: &Pki, broker: &SqliteBroker) -> (Member, BrokerClient, Vec<Member>) {
    let reader = Member::enroll(pki, 9301, PrincipalKind::Human).await;
    let client = BrokerClient::start(reader.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    let mut others = Vec::new();
    for seed in [9302, 9303, 9304] {
        let other = Member::enroll(pki, seed, PrincipalKind::Human).await;
        introduce(&reader, &other).await;
        let other_client = BrokerClient::start(other.endpoint.clone(), broker.connector());
        other_client.connected(WAIT).await.unwrap();
        direct_space(pki, &reader, &client, &other).await;
        others.push(other);
    }
    (reader, client, others)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_round_reads_at_most_64_member_pages_in_turn_and_the_next_resumes_after_its_last() {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let (mut reader, client, others) = members(&pki, &broker).await;
    let mut principals: Vec<_> = others.iter().map(|other| other.principal).collect();
    principals.sort();
    broker.take_identity_reads();
    // Every journal always holds one more page: a round stops at its bound, one page of each
    // member in turn, in principal order.
    reader
        .endpoint
        .sync_member_identities(&client)
        .await
        .unwrap();
    let first = broker.take_identity_reads();
    assert_eq!(first.len(), 64);
    for (index, (principal, org)) in first.iter().enumerate() {
        assert_eq!(*principal, principals[index % 3]);
        // Each read names the member's org, for a sequencer that does not home it (§18.1).
        assert_eq!(*org, Some(pki.org));
    }
    // Reopened, the endpoint's next round starts with the member after the one the last round
    // stopped at, and keeps the same bound.
    drop(client);
    reader.reopen(&pki).await;
    let client = BrokerClient::start(reader.endpoint.clone(), broker.connector());
    client.connected(WAIT).await.unwrap();
    reader
        .endpoint
        .sync_member_identities(&client)
        .await
        .unwrap();
    let second = broker.take_identity_reads();
    assert_eq!(second.len(), 64);
    for (index, (principal, _)) in second.iter().enumerate() {
        assert_eq!(*principal, principals[(64 + index) % 3]);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_homed_members_receipts_verify_with_the_key_the_broker_names_for_its_org() {
    let pki = system_pki();
    let broker = pki.sqlite_broker();
    let (reader, client, others) = members(&pki, &broker).await;
    let pages = async || {
        let mut held = 0;
        for other in &others {
            held += reader
                .endpoint
                .identity_events(other.principal)
                .await
                .unwrap()
                .statements
                .len();
        }
        held
    };
    // A peer of the broker homes the members' org: their journals' receipts are the peer's.
    let peer = SigningKey::generate(&mut rtk_crypto::SeededRng::from_u64(9305), KeyClass::Broker);
    broker.set_peers(vec![rtk_broker::wire::PeerKey {
        key: peer.verifying_key(),
        orgs: vec![pki.org],
    }]);
    broker.sign_identity_logs_with(peer.clone());
    reader
        .endpoint
        .sync_member_identities(&client)
        .await
        .unwrap();
    assert_eq!(pages().await, 64);
    // Receipts signed with the broker's own key, or with a key it does not name for the org,
    // are refused: nothing more is held.
    for signer in [
        pki.broker.clone(),
        SigningKey::generate(&mut rtk_crypto::SeededRng::from_u64(9306), KeyClass::Broker),
    ] {
        broker.sign_identity_logs_with(signer);
        reader
            .endpoint
            .sync_member_identities(&client)
            .await
            .unwrap();
        assert_eq!(pages().await, 64);
    }
    // With no peer named for the org, the members' journals are the broker's own again.
    broker.set_peers(Vec::new());
    broker.sign_identity_logs_with(pki.broker.clone());
    reader
        .endpoint
        .sync_member_identities(&client)
        .await
        .unwrap();
    assert_eq!(pages().await, 128);
}
