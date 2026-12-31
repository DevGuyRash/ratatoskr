#![cfg(unix)]
//! Directory owner and listing verification through the daemon API (PRD §13.1).
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod common;
#[path = "support/ops_l_api.rs"]
mod support;
use common::{Member, WAIT, introduce};
use rtk_api::{dto::*, ops};
use rtk_crypto::{KeyStore, Signature};
use rtk_proto::{Card, CardSubject, PrincipalKind, Signed};
use rtk_types::{ConfidentialityLabel, Outcome};
use std::sync::{Arc, Mutex};
use support::{Api, completed};

type DirectoryResponse = Arc<Mutex<(http::StatusCode, Vec<u8>)>>;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pinned_directory_origin_cannot_supply_a_forged_owner_or_signature_or_hide_a_server_failure()
 {
    let pki = common::system_pki();
    let alice = Member::enroll(&pki, 8861, PrincipalKind::Human).await;
    let bob = Member::enroll(&pki, 8862, PrincipalKind::Human).await;
    let stranger = Member::enroll(&pki, 8863, PrincipalKind::Human).await;
    introduce(&alice, &bob).await;
    let broker = pki.sqlite_broker();
    let client = Arc::new(rtk_sdk::BrokerClient::start(
        bob.endpoint.clone(),
        broker.connector(),
    ));
    client.connected(WAIT).await.unwrap();
    let state = tempfile::tempdir().unwrap();
    let card = Card {
        subject: CardSubject::Principal(alice.principal),
        owner: alice.principal,
        version: 1,
        name: "authenticated card".into(),
        description: String::new(),
        capabilities: vec![],
        accepted_operations: vec![],
        join_mode: None,
        admission_key: None,
        label: Some(ConfidentialityLabel::Sealed),
        label_history: "sealed since publication".into(),
        egress: Some(Default::default()),
        availability: Some(rtk_proto::CardAvailability {
            wake_tier: Some(rtk_types::WakeTier::E),
            declared_enforcement: Some(rtk_types::EnforcementClass::X2),
            declared_reach: Some(rtk_types::ReachClass::R1),
        }),
        gateway: None,
        handle: None,
        issued_at: pki.now(),
    };
    let alice_key = alice
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let bob_key = bob
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    let valid = Signed::sign(card.clone(), &alice_key).unwrap();
    let mut flipped = valid.clone();
    let mut signature = flipped.signature.to_bytes();
    signature[0] ^= 1;
    flipped.signature = Signature::from_bytes(&signature);
    let wrong_owner = Signed::sign(card.clone(), &bob_key).unwrap();
    let response: DirectoryResponse = Arc::new(Mutex::new((
        http::StatusCode::OK,
        rtk_codec::to_vec(&vec![flipped, wrong_owner]).unwrap(),
    )));
    let asked = Arc::new(Mutex::new(String::new()));
    let seen = asked.clone();
    let router =
        axum::Router::new()
            .fallback(
                axum::routing::get(
                    move |axum::extract::RawQuery(query): axum::extract::RawQuery,
                          axum::extract::State(response): axum::extract::State<
                        DirectoryResponse,
                    >| async move {
                        *seen.lock().unwrap() = query.unwrap_or_default();
                        response.lock().unwrap().clone()
                    },
                ),
            )
            .with_state(response.clone());
    let ca = rtk_testkit::TestCa::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(ca.issue_localhost().server_config()));
    let stop = tokio_util::sync::CancellationToken::new();
    let cancel = stop.clone();
    let server = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                accepted = listener.accept() => {
                    let (tcp, _) = accepted.unwrap();
                    let acceptor = acceptor.clone();
                    let router = router.clone();
                    connections.spawn(async move {
                        let tls = acceptor.accept(tcp).await.unwrap();
                        let _ = hyper::server::conn::http1::Builder::new().serve_connection(hyper_util::rt::TokioIo::new(tls),
                            hyper_util::service::TowerToHyperService::new(router)).await;
                    });
                }
            }
            while connections.try_join_next().is_some() {}
        }
        connections.shutdown().await;
    });
    // As in a deployment, the daemon is provisioned for its broker before it starts.
    let identity = bob.endpoint.identity().await.unwrap();
    let provision = rtkd_core::endpoint::RemoteBrokerProvision {
        server_rotations: Vec::new(),
        endpoint: format!("wss://{address}/v1/ws"),
        ca: ca.cert_der().to_vec(),
        broker: pki.broker.verifying_key(),
        anchor: rtk_sdk::local_broker::TrustAnchor {
            org: identity.credential.statement.org,
            root: pki.root.verifying_key(),
            authorities: vec![identity.authority],
            namespace: None,
            probationary: false,
            generation: 0,
            signers: None,
        },
        addresses: vec![std::net::Ipv4Addr::LOCALHOST.into()],
        behind_proxy: false,
    };
    std::fs::write(
        state.path().join("remote-broker.rce"),
        rtk_codec::to_vec(&provision).unwrap(),
    )
    .unwrap();
    let runtime = Arc::new(
        rtkd_core::endpoint::EndpointRuntime::from_endpoint(
            bob.endpoint.clone(),
            rtk_crypto::SigningKey::generate(
                &mut rand_core::OsRng,
                rtk_crypto::KeyClass::ReleaseSigner,
            ),
            pki.root.verifying_key(),
            state.path().to_owned(),
            Some(client.clone()),
        )
        .await
        .unwrap(),
    );
    let api = Api::start(state.path(), runtime.clone()).await;
    let search = DirectorySearchRequest {
        direct_fetch_disclosed: true,
        query: "authenticated".into(),
        page: PageRequest {
            space: None,
            cursor: None,
            limit: 10,
        },
    };
    let mut undisclosed = search.clone();
    undisclosed.direct_fetch_disclosed = false;
    let refused = api.call::<ops::DirectorySearch>(&undisclosed).await;
    match refused.reply {
        Reply::Reported {
            outcome, reason, ..
        } => {
            assert_eq!(outcome, Outcome::PolicyDenied);
            assert_eq!(reason.as_deref(), Some("The host sees the fetch IP."));
        }
        reply => panic!("direct fetch without disclosure: {reply:?}"),
    }
    assert!(
        completed(api.call::<ops::DirectorySearch>(&search).await)
            .items
            .is_empty()
    );
    *response.lock().unwrap() = (
        http::StatusCode::OK,
        rtk_codec::to_vec(&vec![valid.clone()]).unwrap(),
    );
    let cards = completed(api.call::<ops::DirectorySearch>(&search).await).items;
    assert_eq!(cards.len(), 1);
    assert_eq!(cards[0].card.decode().unwrap(), card);
    assert_eq!(cards[0].name, "authenticated card");
    assert_eq!(cards[0].principal, Some(alice.principal));
    let disclosure = cards[0].declared_disclosure.as_ref().unwrap();
    assert_eq!(disclosure.history, "sealed since publication");
    assert_eq!(disclosure.label, ConfidentialityLabel::Sealed);
    assert_eq!(cards[0].declared_wake_tier, Some(rtk_types::WakeTier::E));
    assert_eq!(
        cards[0].declared_enforcement,
        Some(rtk_types::EnforcementClass::X2)
    );
    assert_eq!(cards[0].declared_reach, Some(rtk_types::ReachClass::R1));
    let listed = bob
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            rtk_sdk::SpaceKind::Group,
        )
        .await
        .unwrap();
    let (changed, _) = bob
        .endpoint
        .change_space_policy(
            listed,
            rtk_types::Generation(1),
            rtk_sdk::space_management::PolicyChange {
                discoverability: Some(rtk_types::Discoverability::Listed),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    client.wait_accepted(changed, WAIT).await.unwrap();
    let listed_card = Card {
        subject: CardSubject::Space(listed),
        owner: bob.principal,
        name: "authenticated listed space".into(),
        ..card.clone()
    };
    let wrong_creator = Card {
        owner: alice.principal,
        ..listed_card.clone()
    };
    let unresolved = Signed::sign(
        Card {
            subject: CardSubject::Principal(stranger.principal),
            owner: stranger.principal,
            ..card.clone()
        },
        &stranger
            .keystore
            .signing_key(rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    *response.lock().unwrap() = (
        http::StatusCode::OK,
        rtk_codec::to_vec(&vec![
            unresolved.clone(),
            valid.clone(),
            Signed::sign(wrong_creator, &alice_key).unwrap(),
            Signed::sign(listed_card.clone(), &bob_key).unwrap(),
        ])
        .unwrap(),
    );
    let partial = api.call::<ops::DirectorySearch>(&search).await;
    let Reply::Reported {
        outcome: Outcome::TargetUnavailable,
        result: Some(page),
        reason: Some(reason),
        ..
    } = partial.reply
    else {
        panic!("directory search must report skipped owners with its verified cards: {partial:?}");
    };
    assert_eq!(
        reason,
        "1 directory cards skipped: authenticated owner/device resolution unavailable"
    );
    let cards = page.items;
    assert_eq!(
        cards
            .iter()
            .map(|item| item.card.decode().unwrap())
            .collect::<Vec<_>>(),
        vec![card, listed_card.clone()]
    );
    let filtered = DirectorySearchRequest {
        direct_fetch_disclosed: true,
        page: PageRequest {
            space: Some(listed),
            ..search.page.clone()
        },
        ..search.clone()
    };
    let cards = completed(api.call::<ops::DirectorySearch>(&filtered).await).items;
    assert_eq!(cards.len(), 1);
    assert_eq!(cards[0].card.decode().unwrap(), listed_card);
    *response.lock().unwrap() = (
        http::StatusCode::OK,
        rtk_codec::to_vec(&vec![unresolved]).unwrap(),
    );
    let unavailable = api.call::<ops::DirectorySearch>(&search).await;
    let Reply::Reported {
        outcome: Outcome::TargetUnavailable,
        result: Some(page),
        reason: Some(reason),
        ..
    } = unavailable.reply
    else {
        panic!("unresolved owner must be reported to the searcher: {unavailable:?}");
    };
    assert!(page.items.is_empty());
    assert!(reason.contains("1 directory cards skipped"));
    // A full answer says that more may follow, and the cursor leads into the next one.
    *response.lock().unwrap() = (
        http::StatusCode::OK,
        rtk_codec::to_vec(&vec![valid.clone(); 50]).unwrap(),
    );
    for (cursor, next, from) in [("10", "20", "0"), ("40", "50", "0"), ("50", "60", "50")] {
        let mut request = search.clone();
        request.page.cursor = Some(cursor.into());
        let page = completed(api.call::<ops::DirectorySearch>(&request).await);
        assert_eq!(page.items.len(), 10);
        assert_eq!(page.next_cursor.as_deref(), Some(next));
        assert_eq!(
            *asked.lock().unwrap(),
            format!("q=authenticated&from={from}")
        );
    }
    *response.lock().unwrap() = (http::StatusCode::INTERNAL_SERVER_ERROR, vec![]);
    assert!(matches!(
        api.call::<ops::DirectorySearch>(&search).await.reply,
        Reply::Reported {
            outcome: Outcome::TargetUnavailable,
            ..
        }
    ));
    api.close().await;
    drop(runtime);
    common::close_broker_client(client).await;
    stop.cancel();
    server.await.unwrap();
}
