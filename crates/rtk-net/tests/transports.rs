mod common;
use common::*;
use futures::{SinkExt, StreamExt};
use rtk_net::tls::{ClientTls, SpkiPin, SpkiPins, TrustRoots};
use rtk_net::*;
use rtk_types::{DurationMs, HasOutcome, Outcome};
use std::sync::{Arc, atomic::Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

fn request(destination: Destination) -> HttpRequest {
    HttpRequest::new(
        http::Method::POST,
        destination,
        Zeroizing::new(b"payload".to_vec()),
    )
}

#[tokio::test]
async fn http_and_reqwest_pin_dns_enforce_host_sni_and_do_not_redirect() {
    for fetch in [false, true] {
        let ca = Ca::new();
        let listener = listener().await;
        let target = destination(&listener, "https", "/path?query=1");
        let expected_host = format!("host: sink.test:{}", target.port());
        let dns = FakeDns::new(vec![
            vec!["127.0.0.1".parse().unwrap()],
            vec!["10.0.0.1".parse().unwrap()],
        ]);
        let net = network(&ca, &[target.origin().clone()], dns.clone());
        let acceptor = TlsAcceptor::from(ca.server());
        let task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            assert_eq!(tls.get_ref().1.server_name(), Some("sink.test"));
            assert_eq!(
                tls.get_ref().1.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_3)
            );
            let (headers, body) = read_http(&mut tls).await;
            assert!(headers.to_lowercase().contains(&expected_host));
            assert!(headers.contains("Ratatoskr/0.1"));
            assert!(headers.contains("/path?query=1"));
            if !fetch {
                assert_eq!(body, b"payload");
            }
            write_http(
                &mut tls,
                302,
                &[("location", "https://169.254.169.254/latest")],
                b"",
            )
            .await;
        });
        let error = if fetch {
            net.fetch(target.clone(), Limits::default())
                .await
                .err()
                .unwrap()
        } else {
            net.send(
                request(target.clone()),
                Limits::webhook(),
                SendProgress::default(),
            )
            .await
            .err()
            .unwrap()
        };
        assert_eq!(error.kind, ErrorKind::Redirect);
        assert!(error.first_byte_written);
        assert_eq!(error.response_status, Some(302));
        assert_eq!(dns.calls.load(Ordering::SeqCst), 1);
        joined(task).await;
        // Retry starts a new policy check; the changed answer gets no connection.
        let error = net
            .send(request(target), Limits::webhook(), SendProgress::default())
            .await
            .err()
            .unwrap();
        assert_eq!(error.kind, ErrorKind::AddressDenied);
        assert!(error.is_pre_send());
        assert_eq!(dns.calls.load(Ordering::SeqCst), 2);
    }
}

#[tokio::test]
async fn private_ca_and_backup_spki_work_wrong_pins_ca_and_name_fail_before_send() {
    for case in 0..5 {
        let ca = Ca::new();
        let other_ca = Ca::new();
        let listener = listener().await;
        let target = destination(&listener, "https", "/");
        let pin = SpkiPin::from_certificate(ca.identity.certificates()[0].as_ref()).unwrap();
        let backup = SpkiPin([9; 32]);
        let pins = match case {
            0 | 4 => None,
            1 => Some(SpkiPins::new(backup, vec![pin]).unwrap()),
            _ => Some(SpkiPins::new(backup, vec![SpkiPin([8; 32])]).unwrap()),
        };
        let client = if case == 3 {
            other_ca.client(None)
        } else {
            ca.client(pins)
        };
        let target = if case == 4 {
            Destination::parse(&target.url().replace("sink.test", "wrong.test")).unwrap()
        } else {
            target
        };
        let net = Network::new(
            policy(&[target.origin().clone()]),
            FakeDns::loopback(),
            client,
        );
        let acceptor = TlsAcceptor::from(ca.server());
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            if let Ok(mut tls) = acceptor.accept(tcp).await {
                read_http(&mut tls).await;
                write_http(&mut tls, 200, &[], b"ok").await;
            }
        });
        let progress = SendProgress::default();
        let result = net
            .send(request(target), Limits::webhook(), progress.clone())
            .await;
        if case <= 1 {
            assert_eq!(&*result.unwrap().body, b"ok");
            assert!(progress.first_byte_written());
        } else {
            let error = result.err().unwrap();
            assert_eq!(error.kind, ErrorKind::Tls);
            assert!(error.is_pre_send());
            assert!(!progress.first_byte_written());
        }
        joined(server).await;
    }
}

#[tokio::test]
async fn tls12_is_refused_early_data_is_off_hsts_is_present() {
    let ca = Ca::new();
    let server_config = ca.server();
    assert_eq!(server_config.max_early_data_size, 0);
    assert_eq!(server_config.send_tls13_tickets, 0);
    let listener = listener().await;
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        assert!(TlsAcceptor::from(server_config).accept(tcp).await.is_err());
    });
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.root).unwrap();
    let client = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS12])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let stream = tokio::net::TcpStream::connect(address).await.unwrap();
    assert!(
        tokio_rustls::TlsConnector::from(Arc::new(client))
            .connect("sink.test".try_into().unwrap(), stream)
            .await
            .is_err()
    );
    joined(server).await;
    let mut headers = http::HeaderMap::new();
    tls::insert_hsts(&mut headers);
    assert_eq!(
        headers
            .get(http::header::STRICT_TRANSPORT_SECURITY)
            .unwrap(),
        tls::HSTS_VALUE
    );
}

#[tokio::test]
async fn body_caps_and_pre_send_rejections_are_typed() {
    let ca = Ca::new();
    let net = network(&ca, &[], FakeDns::loopback());
    let mut req = request(Destination::parse("https://sink.test/").unwrap());
    req.headers
        .insert(http::header::HOST, "evil.test".parse().unwrap());
    assert_eq!(
        net.send(req, Limits::webhook(), SendProgress::default())
            .await
            .err()
            .unwrap()
            .kind,
        ErrorKind::InvalidRequest
    );
    let req = HttpRequest::new(
        http::Method::POST,
        Destination::parse("https://sink.test/").unwrap(),
        Zeroizing::new(vec![0; 4097]),
    );
    assert_eq!(
        net.send(req, Limits::ping(), SendProgress::default())
            .await
            .err()
            .unwrap()
            .outcome()
            .to_string(),
        "bound-violated:ping-max-size"
    );
    for chunked in [false, true] {
        let listener = listener().await;
        let target = destination(&listener, "https", "/");
        let net = network(&ca, &[target.origin().clone()], FakeDns::loopback());
        let acceptor = TlsAcceptor::from(ca.server());
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            read_http(&mut tls).await;
            let bytes: &[u8] = if chunked {
                b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\n12345\r\n0\r\n\r\n"
            } else {
                b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\n12345"
            };
            tls.write_all(bytes).await.unwrap();
            let _ = tls.shutdown().await;
        });
        let err = net
            .send(
                request(target),
                Limits {
                    response_bytes: 4,
                    ..Limits::webhook()
                },
                SendProgress::default(),
            )
            .await
            .err()
            .unwrap();
        assert_eq!(err.kind, ErrorKind::ResponseTooLarge);
        assert_eq!(err.response_status, Some(200));
        assert!(!err.is_pre_send());
        joined(server).await;
    }
}

#[tokio::test]
async fn connect_timeout_is_pre_send_but_reset_deadline_and_cancellation_after_write_are_ambiguous()
{
    let ca = Ca::new();
    let listener = listener().await;
    let target = destination(&listener, "https", "/");
    let net = network(&ca, &[target.origin().clone()], FakeDns::loopback());
    let (hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let (_tcp, _) = listener.accept().await.unwrap();
        let _ = hold_rx.await;
    });
    let progress = SendProgress::default();
    let err = net
        .send(
            request(target),
            Limits {
                connect_tls: DurationMs::from_millis(25),
                absolute: DurationMs::from_millis(200),
                ..Limits::default()
            },
            progress.clone(),
        )
        .await
        .err()
        .unwrap();
    assert_eq!(err.kind, ErrorKind::Deadline);
    assert!(err.is_pre_send());
    assert!(!progress.first_byte_written());
    let _ = hold_tx.send(());
    joined(server).await;
    for mode in ["reset", "timeout", "cancel"] {
        let listener = common::listener().await;
        let target = destination(&listener, "https", "/");
        let net = network(&ca, &[target.origin().clone()], FakeDns::loopback());
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let acceptor = TlsAcceptor::from(ca.server());
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            read_http(&mut tls).await;
            started_tx.send(()).unwrap();
            if mode != "reset" {
                let _ = stop_rx.await;
            }
        });
        let progress = SendProgress::default();
        let mut client = Box::pin(net.send(
            request(target),
            Limits {
                absolute: DurationMs::from_millis(200),
                ..Limits::webhook()
            },
            progress.clone(),
        ));
        if mode == "cancel" {
            tokio::select! { _ = started_rx => {}, _ = &mut client => panic!("server must receive request before cancellation") }
            drop(client);
        } else {
            let error = client.await.err().unwrap();
            assert_eq!(error.outcome(), Outcome::OutcomeUnknown { reason: None });
            assert!(error.first_byte_written);
        }
        assert!(progress.first_byte_written());
        let _ = stop_tx.send(());
        joined(server).await;
    }
}

#[tokio::test]
async fn websocket_smtp_and_imap_use_the_same_pinned_tls_path() {
    let ca = Ca::new();
    for protocol in ["smtps", "imaps", "wss"] {
        let listener = listener().await;
        let target = destination(&listener, protocol, "/");
        let dns = FakeDns::loopback();
        let net = network(&ca, &[target.origin().clone()], dns.clone());
        let acceptor = TlsAcceptor::from(ca.server());
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            if protocol == "wss" {
                let mut ws = tokio_tungstenite::accept_async(tls).await.unwrap();
                let message = ws.next().await.unwrap().unwrap();
                ws.send(message).await.unwrap();
            } else {
                let mut data = [0; 4];
                tls.read_exact(&mut data).await.unwrap();
                assert_eq!(&data, b"PING");
                tls.write_all(b"PONG").await.unwrap();
                tls.shutdown().await.unwrap();
            }
        });
        let progress = SendProgress::default();
        if protocol == "wss" {
            let mut ws = net
                .connect_websocket(target, Limits::default(), progress)
                .await
                .unwrap();
            let progress = SendProgress::default();
            ws.send(
                WebSocketMessage::Binary(b"hello".to_vec().into()),
                progress.clone(),
            )
            .await
            .unwrap();
            assert_eq!(
                ws.receive().await.unwrap().unwrap().into_data(),
                b"hello"[..]
            );
            assert!(progress.first_byte_written());
        } else {
            let mut stream = if protocol == "smtps" {
                net.connect_smtp(target, Limits::default(), progress.clone())
                    .await
                    .unwrap()
            } else {
                net.connect_imap(target, Limits::default(), progress.clone())
                    .await
                    .unwrap()
            };
            assert!(!progress.first_byte_written());
            stream.write_all(b"PING").await.unwrap();
            stream.flush().await.unwrap();
            let mut response = [0; 4];
            stream.read_exact(&mut response).await.unwrap();
            assert_eq!(&response, b"PONG");
            assert!(progress.first_byte_written());
            assert!(stream.internal_exception().is_some());
        }
        assert_eq!(dns.calls.load(Ordering::SeqCst), 1);
        joined(server).await;
    }
}

#[tokio::test]
async fn every_emitter_denies_mixed_dns_answers_before_connecting() {
    let ca = Ca::new();
    for scheme in ["https", "wss", "smtps", "imaps"] {
        let target = Destination::parse(&format!("{scheme}://sink.test:443/")).unwrap();
        let net = Network::new(
            NetworkPolicy::default(),
            FakeDns::new(vec![vec![
                "8.8.8.8".parse().unwrap(),
                "::1".parse().unwrap(),
            ]]),
            ca.client(None),
        );
        let error = match scheme {
            "https" => net
                .send(
                    request(target.clone()),
                    Limits::default(),
                    SendProgress::default(),
                )
                .await
                .err()
                .unwrap(),
            "wss" => net
                .connect_websocket(target.clone(), Limits::default(), SendProgress::default())
                .await
                .err()
                .unwrap(),
            "smtps" => net
                .connect_smtp(target.clone(), Limits::default(), SendProgress::default())
                .await
                .err()
                .unwrap(),
            _ => net
                .connect_imap(target.clone(), Limits::default(), SendProgress::default())
                .await
                .err()
                .unwrap(),
        };
        assert_eq!(error.kind, ErrorKind::AddressDenied);
        assert!(error.is_pre_send());
        if scheme == "https" {
            assert_eq!(
                net.fetch(target, Limits::default())
                    .await
                    .err()
                    .unwrap()
                    .kind,
                ErrorKind::AddressDenied
            );
        }
    }
}

#[test]
fn tls_parser_bad_input_is_fallible_and_pins_require_backup() {
    assert!(SpkiPin::from_certificate(b"invalid").is_err());
    assert!(SpkiPins::new(SpkiPin([0; 32]), vec![]).is_err());
    assert!(SpkiPins::new(SpkiPin([0; 32]), vec![SpkiPin([0; 32])]).is_err());
    assert!(
        ClientTls::new(
            TrustRoots::Private(vec![]),
            None,
            None,
            Arc::new(rtk_env::ManualClock::new(NOW))
        )
        .is_err()
    );
}

proptest::proptest! {
    #[test]
    fn spki_parser_is_total(input in proptest::collection::vec(proptest::prelude::any::<u8>(),0..2048)) { let _ = SpkiPin::from_certificate(&input); }
}
