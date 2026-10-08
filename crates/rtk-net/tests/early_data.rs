mod common;

use common::*;
use rtk_net::{HttpRequest, Limits, SendProgress};
use std::{io::Write, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::{TlsAcceptor, TlsConnector};

#[tokio::test]
async fn real_early_data_is_rejected_and_never_reaches_the_application() {
    let ca = Ca::new();
    let production = ca.server();
    // A permissive fixture issues a real resumable ticket. Its cache is shared with
    // the production profile so rejection cannot be explained by an unknown ticket.
    let mut issuer = (*production).clone();
    issuer.max_early_data_size = 1024;
    issuer.send_tls13_tickets = 1;
    let issuer = Arc::new(issuer);
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.root.clone()).unwrap();
    let mut client = rustls::ClientConfig::builder_with_details(
        Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        production.time_provider.clone(),
    )
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    client.enable_early_data = true;
    let connector = TlsConnector::from(Arc::new(client));
    let listener = listener().await;
    let address = listener.local_addr().unwrap();
    let server = async {
        for config in [issuer, production] {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = TlsAcceptor::from(config).accept(tcp).await.unwrap();
            assert!(tls.get_mut().1.early_data().is_none());
            let mut payload = [0; 4];
            tls.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"late");
            tls.write_all(b"ack").await.unwrap();
            tls.shutdown().await.unwrap();
        }
    };
    let client = async {
        for attempt in 0..2 {
            let tcp = tokio::net::TcpStream::connect(address).await.unwrap();
            let mut tls = connector
                .connect_with("sink.test".try_into().unwrap(), tcp, |session| {
                    if attempt == 1 {
                        // Real encrypted application records are queued before the
                        // handshake. Do not enable tokio-rustls' automatic 1-RTT replay.
                        session
                            .early_data()
                            .expect("fixture issued an early-data ticket")
                            .write_all(b"must-not-be-dispatched")
                            .unwrap();
                    }
                })
                .await
                .unwrap();
            assert!(!tls.get_ref().1.is_early_data_accepted());
            if attempt == 1 {
                assert_eq!(
                    tls.get_ref().1.handshake_kind(),
                    Some(rustls::HandshakeKind::Resumed)
                );
            }
            tls.write_all(b"late").await.unwrap();
            let mut response = Vec::new();
            tls.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, b"ack");
        }
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn network_send_does_not_resume_or_offer_early_data() {
    let ca = Ca::new();
    let mut issuer = (*ca.server()).clone();
    issuer.max_early_data_size = 1024;
    issuer.send_tls13_tickets = 1;
    let issuer = Arc::new(issuer);
    let listener = listener().await;
    let target = destination(&listener, "https", "/");
    let net = network(&ca, &[target.origin().clone()], FakeDns::loopback());
    let server = async {
        for attempt in 0..2 {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = TlsAcceptor::from(issuer.clone()).accept(tcp).await.unwrap();
            if attempt == 1 {
                assert_eq!(
                    tls.get_ref().1.handshake_kind(),
                    Some(rustls::HandshakeKind::Full)
                );
                assert!(tls.get_mut().1.early_data().is_none());
            }
            let (_headers, _body) = read_http(&mut tls).await;
            write_http(&mut tls, 200, &[], b"ok").await;
        }
    };
    let client = async {
        for _ in 0..2 {
            let response = net
                .send(
                    HttpRequest::new(
                        http::Method::GET,
                        target.clone(),
                        zeroize::Zeroizing::new(Vec::new()),
                    ),
                    Limits::default(),
                    SendProgress::default(),
                )
                .await
                .unwrap();
            assert_eq!(&*response.body, b"ok");
        }
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}
