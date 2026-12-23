#![cfg(all(unix, feature = "lan"))]
#[path = "support/ops_l_api.rs"]
mod support;

use rtk_api::{dto::*, ops};
use rtk_net::tls::{TlsIdentity, TrustRoots};
use rtk_sdk::Connector;
use rtkd_core::{
    endpoint::EndpointRuntime,
    lan::{LanPeer, LanService},
};
use std::{path::Path, sync::Arc, time::Duration};

fn tls(path: &Path) -> TlsIdentity {
    TlsIdentity::from_pkcs8(
        vec![std::fs::read(path.join("tls.der")).unwrap().into()],
        zeroize::Zeroizing::new(std::fs::read(path.join("tls-key.der")).unwrap()),
    )
    .unwrap()
}
fn roots(path: &Path) -> TrustRoots {
    TrustRoots::Private(vec![std::fs::read(path.join("tls.der")).unwrap().into()])
}
fn peer(server: &Path, client: &Path, port: u16) -> LanPeer {
    let destination =
        rtk_net::Destination::parse(&format!("wss://127.0.0.1:{port}/v1/ws")).unwrap();
    let mut policy = rtk_net::NetworkPolicy::default();
    policy.allowed_ports.insert((rtk_net::Protocol::Wss, port));
    policy
        .internal_destinations
        .push(rtk_net::InternalDestination {
            origin: destination.origin().clone(),
            addresses: [std::net::Ipv4Addr::LOCALHOST.into()].into(),
        });
    LanPeer {
        destination,
        roots: roots(server),
        identity: tls(client),
        policy,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_requires_client_tls_and_delivers_a_local_api_send() {
    let state = tempfile::tempdir().unwrap();
    let runtime = Arc::new(EndpointRuntime::open(state.path()).await.unwrap());
    let (space, _) = runtime.ensure_solo().await.unwrap();
    let server = state.path().join("broker");
    let client = state.path().join("client-tls");
    let anchor = runtime.broker_anchor().await.unwrap();
    rtk_sdk::local_broker::prepare(&server, anchor.clone(), 34999).unwrap();
    rtk_sdk::local_broker::prepare(&client, anchor, 34998).unwrap();
    rtk_sdk::local_broker::provision_identity(
        &server,
        &runtime.endpoint().identity().await.unwrap(),
    )
    .await
    .unwrap();
    let clock: Arc<dyn rtk_env::Clock> = Arc::new(rtk_env::SystemClock);
    let broker = rtk_sdk::local_broker::listen(
        &server,
        &tls(&server),
        Some(roots(&client)),
        clock.clone(),
        ([127, 0, 0, 1], 0).into(),
    )
    .await
    .unwrap();
    let port = broker.local_addr().port();
    // A pinned server certificate alone cannot establish this LAN session.
    let mut missing_client =
        rtk_sdk::local_broker::connector(&server, port, clock.clone()).unwrap();
    assert!(missing_client.connect().await.is_err());
    let service = LanService {
        fullname: "untrusted multicast text".into(),
        addresses: vec![std::net::Ipv4Addr::LOCALHOST.into()],
        port,
    };
    let mut forged = service.clone();
    forged.addresses.push("10.10.10.10".parse().unwrap());
    assert!(
        forged
            .connect(
                runtime.endpoint().clone(),
                peer(&server, &client, port),
                clock.clone()
            )
            .await
            .is_err(),
        "discovery cannot add an address to operator policy"
    );
    let connection = service
        .connect(
            runtime.endpoint().clone(),
            peer(&server, &client, port),
            clock,
        )
        .await
        .unwrap();
    let api = support::Api::start(state.path(), runtime.clone()).await;
    let sent = api
        .call::<ops::MessageSend>(&MessageSendRequest {
            space,
            thread: None,
            text: "mutual TLS delivery proof".into(),
            idempotency_key: rtk_types::RequestId::from_bytes([95; 16]),
            reply_to: None,
            automatic: None,
            quote: None,
            mentions: vec![],
            role_mentions: Vec::new(),
            refs: vec![],
            attachments: vec![],
            wake: rtk_types::WakeLevel::None,
            wake_targets: vec![],
            retention: None,
            burn: None,
            derivative_policy: None,
        })
        .await;
    assert!(matches!(
        sent.reply,
        Reply::Reported {
            outcome: rtk_types::Outcome::DurablyQueued,
            ..
        }
    ));
    let delivered = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let messages = support::completed(
                api.call::<ops::MessageSearch>(&SearchRequest {
                    space: Some(space),
                    query: "mutual TLS delivery proof".into(),
                    page: PageRequest {
                        space: Some(space),
                        cursor: None,
                        limit: 10,
                    },
                })
                .await,
            );
            if !messages.items.is_empty() {
                assert_eq!(
                    messages.items[0].text.as_deref(),
                    Some("mutual TLS delivery proof")
                );
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await;
    assert!(
        delivered.is_ok(),
        "LAN delivery failed: status {:?}; cursor {:?}; queued {:?}; history {:?}",
        *connection.status().borrow(),
        runtime
            .endpoint()
            .space_info(space)
            .await
            .map(|info| info.cursor),
        runtime
            .endpoint()
            .outbox_batch(16)
            .await
            .map(|entries| entries.into_iter().map(|(id, _)| id).collect::<Vec<_>>()),
        runtime
            .endpoint()
            .history(space)
            .await
            .map(|entries| entries.len())
    );
    api.close().await;
    connection.close().await;
    broker.shutdown().await;
}
