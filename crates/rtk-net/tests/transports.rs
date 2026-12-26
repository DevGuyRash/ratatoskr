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
async fn http_get_and_post_pin_dns_enforce_host_sni_and_do_not_redirect() {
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
            net.send(
                HttpRequest::new(
                    http::Method::GET,
                    target.clone(),
                    Zeroizing::new(Vec::new()),
                ),
                Limits::default(),
                SendProgress::default(),
            )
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
async fn tls12_is_refused_and_server_early_data_is_disabled() {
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
                for _ in 0..2 {
                    let message = ws.next().await.unwrap().unwrap();
                    ws.send(message).await.unwrap();
                }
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
            let body: Vec<u8> = (0..=255).cycle().take(32 * 1024 + 13).collect();
            ws.send(
                WebSocketMessage::Binary(body.clone().into()),
                SendProgress::default(),
            )
            .await
            .unwrap();
            assert_eq!(ws.receive().await.unwrap().unwrap().into_data(), body);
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
        let mut operator_policy = NetworkPolicy::default();
        operator_policy
            .allowed_ports
            .insert((target.protocol(), target.port()));
        let net = Network::new(
            operator_policy,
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

struct StalledDns;
impl Dns for StalledDns {
    fn resolve<'a>(
        &'a self,
        _: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Vec<std::net::IpAddr>, Error>> + Send + 'a>,
    > {
        Box::pin(std::future::pending())
    }
}

#[tokio::test(start_paused = true)]
async fn c1_dns_connect_tls_share_exactly_five_seconds() {
    let ca = Ca::new();
    let net = Network::new(
        NetworkPolicy::default(),
        Arc::new(StalledDns),
        ca.client(None),
    );
    let start = tokio::time::Instant::now();
    let progress = SendProgress::default();
    let error = net
        .send(
            request(Destination::parse("https://sink.test/").unwrap()),
            Limits::webhook(),
            progress.clone(),
        )
        .await
        .err()
        .unwrap();
    assert_eq!(start.elapsed(), std::time::Duration::from_secs(5));
    assert_eq!(error.kind, ErrorKind::Deadline);
    assert!(error.is_pre_send());
    assert!(!progress.first_byte_written());
}

#[tokio::test]
async fn c1_response_progress_never_restarts_the_twenty_second_attempt_clock() {
    let ca = Ca::new();
    let listener = listener().await;
    let target = destination(&listener, "https", "/");
    let net = network(&ca, &[target.origin().clone()], FakeDns::loopback());
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (headers_tx, headers_rx) = tokio::sync::oneshot::channel();
    let (sent_tx, sent_rx) = tokio::sync::oneshot::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let acceptor = TlsAcceptor::from(ca.server());
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(tcp).await.unwrap();
        read_http(&mut stream).await;
        started_tx.send(()).unwrap();
        headers_rx.await.unwrap();
        stream
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nx")
            .await
            .unwrap();
        stream.flush().await.unwrap();
        sent_tx.send(()).unwrap();
        let _ = stop_rx.await;
    });
    let start = tokio::time::Instant::now();
    let progress = SendProgress::default();
    let mut client = Box::pin(net.send(request(target), Limits::webhook(), progress.clone()));
    tokio::select! { _ = started_rx => {}, _ = &mut client => panic!("request ended before server received it") }
    tokio::time::pause();
    tokio::time::advance(std::time::Duration::from_secs(12)).await;
    headers_tx.send(()).unwrap();
    tokio::select! { _ = sent_rx => {}, _ = &mut client => panic!("request ended before response headers") }
    // Wait on the real I/O wakeup, not a fixed number of scheduler yields.
    futures::future::poll_fn(|cx| {
        assert!(std::future::Future::poll(client.as_mut(), cx).is_pending());
        if progress.response_status().is_some() {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await;
    // Pass the total 20 s budget even if Tokio rounds its deadline up by a millisecond.
    tokio::time::advance(std::time::Duration::from_millis(8002)).await;
    let error = client.await.err().unwrap();
    assert!(start.elapsed() >= std::time::Duration::from_secs(20));
    assert!(start.elapsed() < std::time::Duration::from_secs(21));
    assert_eq!(error.response_status, Some(200));
    assert!(error.first_byte_written);
    assert_eq!(error.outcome(), Outcome::OutcomeUnknown { reason: None });
    tokio::time::resume();
    stop_tx.send(()).unwrap();
    joined(server).await;
}

#[tokio::test]
async fn mutual_tls_accepts_operator_ca_client_identity() {
    let ca = Ca::new();
    let listener = listener().await;
    let target = destination(&listener, "https", "/");
    let server_config = tls::server_config(
        &ca.identity,
        Some(TrustRoots::Private(vec![ca.root.clone()])),
        ca.clock.clone(),
    )
    .unwrap();
    let client_tls = ClientTls::new(
        TrustRoots::Private(vec![ca.root.clone()]),
        None,
        Some(&ca.identity),
        ca.clock.clone(),
    )
    .unwrap();
    let net = Network::new(
        policy(&[target.origin().clone()]),
        FakeDns::loopback(),
        client_tls,
    );
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut stream = TlsAcceptor::from(server_config).accept(tcp).await.unwrap();
        assert!(stream.get_ref().1.peer_certificates().is_some());
        read_http(&mut stream).await;
        write_http(&mut stream, 200, &[], b"authenticated").await;
    });
    assert_eq!(
        &*net
            .send(request(target), Limits::default(), SendProgress::default())
            .await
            .unwrap()
            .body,
        b"authenticated"
    );
    joined(server).await;
}

#[tokio::test]
async fn websocket_redirects_are_refused_after_the_upgrade_request() {
    let ca = Ca::new();
    let listener = listener().await;
    let target = destination(&listener, "wss", "/socket");
    let net = network(&ca, &[target.origin().clone()], FakeDns::loopback());
    let acceptor = TlsAcceptor::from(ca.server());
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(tcp).await.unwrap();
        read_http(&mut stream).await;
        write_http(
            &mut stream,
            302,
            &[("location", "wss://169.254.169.254/socket")],
            b"",
        )
        .await;
    });
    let error = net
        .connect_websocket(target, Limits::default(), SendProgress::default())
        .await
        .err()
        .unwrap();
    assert_eq!(error.kind, ErrorKind::Redirect);
    assert!(error.first_byte_written);
    joined(server).await;
}

#[tokio::test]
async fn mail_stream_caps_allow_exact_eof_and_poison_overflow() {
    let ca = Ca::new();
    for response_len in [4, 5] {
        let listener = listener().await;
        let target = destination(&listener, "imaps", "/");
        let net = network(&ca, &[target.origin().clone()], FakeDns::loopback());
        let acceptor = TlsAcceptor::from(ca.server());
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut stream = acceptor.accept(tcp).await.unwrap();
            let mut request = [0; 4];
            stream.read_exact(&mut request).await.unwrap();
            stream.write_all(&vec![b'x'; response_len]).await.unwrap();
            stream.shutdown().await.unwrap();
        });
        let progress = SendProgress::default();
        let mut connection = net
            .connect_imap(
                target,
                Limits {
                    request_bytes: 4,
                    response_bytes: 4,
                    ..Limits::default()
                },
                progress.clone(),
            )
            .await
            .unwrap();
        connection.write_all(b"PING").await.unwrap();
        connection.flush().await.unwrap();
        let mut response = Vec::new();
        let result = connection.read_to_end(&mut response).await;
        assert_eq!(response, b"xxxx");
        assert!(progress.first_byte_written());
        if response_len == 4 {
            assert!(result.is_ok());
        } else {
            assert!(result.is_err());
            assert_eq!(connection.error().kind, ErrorKind::ResponseTooLarge);
            assert!(
                connection
                    .begin_operation(Limits::default(), SendProgress::default())
                    .is_err()
            );
        }
        joined(server).await;
    }
}

#[tokio::test]
async fn validated_address_fallback_happens_before_any_application_write() {
    let ca = Ca::new();
    let listener = listener().await;
    let target = destination(&listener, "https", "/");
    let dns = FakeDns::new(vec![vec![
        "127.0.0.2".parse().unwrap(),
        "127.0.0.1".parse().unwrap(),
    ]]);
    let mut policy = policy(&[target.origin().clone()]);
    policy.internal_destinations[0]
        .addresses
        .insert("127.0.0.2".parse().unwrap());
    let net = Network::new(policy, dns.clone(), ca.client(None));
    let acceptor = TlsAcceptor::from(ca.server());
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(tcp).await.unwrap();
        read_http(&mut stream).await;
        write_http(&mut stream, 200, &[], b"second address").await;
    });
    let response = net
        .send(request(target), Limits::default(), SendProgress::default())
        .await
        .unwrap();
    assert_eq!(&*response.body, b"second address");
    assert_eq!(dns.calls.load(Ordering::SeqCst), 1);
    joined(server).await;
}

#[tokio::test]
async fn a_slow_first_address_gets_a_share_of_the_connect_budget() {
    let ca = Ca::new();
    let stalled = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = stalled.local_addr().unwrap().port();
    let good = tokio::net::TcpListener::bind(("127.0.0.2", port))
        .await
        .unwrap();
    let target = Destination::parse(&format!("https://sink.test:{port}/")).unwrap();
    let dns = FakeDns::new(vec![vec![
        "127.0.0.1".parse().unwrap(),
        "127.0.0.2".parse().unwrap(),
    ]]);
    let mut policy = policy(&[target.origin().clone()]);
    policy.internal_destinations[0]
        .addresses
        .insert("127.0.0.2".parse().unwrap());
    let net = Network::new(policy, dns.clone(), ca.client(None));
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    let stalled_server = tokio::spawn(async move {
        let (mut tcp, _) = stalled.accept().await.unwrap();
        // Wait until the first address is in its TLS handshake, before advancing time.
        tcp.read_u8().await.unwrap();
        ready_tx.send(()).unwrap();
        stop_rx.await.unwrap();
    });
    let acceptor = TlsAcceptor::from(ca.server());
    let good_server = tokio::spawn(async move {
        let (tcp, _) = good.accept().await.unwrap();
        let mut stream = acceptor.accept(tcp).await.unwrap();
        read_http(&mut stream).await;
        write_http(&mut stream, 200, &[], b"second address").await;
    });
    let progress = SendProgress::default();
    let mut client = Box::pin(net.send(request(target), Limits::webhook(), progress.clone()));
    tokio::select! {
        result = ready_rx => result.unwrap(),
        _ = &mut client => panic!("request ended before the first TLS handshake stalled"),
    }
    assert!(!progress.first_byte_written());
    tokio::time::pause();
    // Two addresses split C1's five seconds. Only the first share has expired.
    tokio::time::advance(std::time::Duration::from_secs(3)).await;
    let result = futures::poll!(&mut client);
    tokio::time::resume();
    let response = match result {
        std::task::Poll::Ready(result) => result,
        std::task::Poll::Pending => client.await,
    }
    .unwrap();
    assert_eq!(&*response.body, b"second address");
    assert_eq!(dns.calls.load(Ordering::SeqCst), 1);
    assert!(progress.first_byte_written());
    stop_tx.send(()).unwrap();
    joined(good_server).await;
    joined(stalled_server).await;
}

#[tokio::test]
async fn custom_ping_caps_keep_their_parameter_and_oversize_headers_are_malformed() {
    let ca = Ca::new();
    let net = network(&ca, &[], FakeDns::loopback());
    let target = Destination::parse("https://sink.test/").unwrap();
    let request = HttpRequest::new(
        http::Method::POST,
        target.clone(),
        Zeroizing::new(vec![0; 8193]),
    );
    let error = net
        .send(
            request,
            Limits {
                request_bytes: 8192,
                ..Limits::ping()
            },
            SendProgress::default(),
        )
        .await
        .err()
        .unwrap();
    assert_eq!(error.outcome().to_string(), "bound-violated:ping-max-size");
    let mut request = HttpRequest::new(http::Method::GET, target, Zeroizing::new(Vec::new()));
    request.headers.insert(
        "x-large",
        http::HeaderValue::from_bytes(&vec![b'x'; 16385]).unwrap(),
    );
    let error = net
        .send(request, Limits::default(), SendProgress::default())
        .await
        .err()
        .unwrap();
    assert_eq!(error.outcome().to_string(), "malformed");
}

#[tokio::test]
async fn websocket_oversize_message_returns_the_response_bound() {
    let ca = Ca::new();
    let listener = listener().await;
    let target = destination(&listener, "wss", "/");
    let net = network(&ca, &[target.origin().clone()], FakeDns::loopback());
    let acceptor = TlsAcceptor::from(ca.server());
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(tcp).await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(tls).await.unwrap();
        ws.send(WebSocketMessage::Binary(vec![0; 5].into()))
            .await
            .unwrap();
    });
    let mut ws = net
        .connect_websocket(
            target,
            Limits {
                response_bytes: 4,
                ..Limits::default()
            },
            SendProgress::default(),
        )
        .await
        .unwrap();
    let error = ws.receive().await.err().unwrap();
    assert_eq!(
        error.outcome().to_string(),
        "bound-violated:response-body-read-max"
    );
    joined(server).await;
}

#[tokio::test]
async fn websocket_upgrade_headers_are_bounded_before_framing() {
    let ca = Ca::new();
    for header_bytes in [16 * 1024, 16 * 1024 + 1] {
        let listener = listener().await;
        let target = destination(&listener, "wss", "/");
        let net = network(&ca, &[target.origin().clone()], FakeDns::loopback());
        let acceptor = TlsAcceptor::from(ca.server());
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut stream = acceptor.accept(tcp).await.unwrap();
            let (request, _) = read_http(&mut stream).await;
            let key = request
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("sec-websocket-key")
                        .then_some(value.trim())
                })
                .unwrap();
            let accept =
                tokio_tungstenite::tungstenite::handshake::derive_accept_key(key.as_bytes());
            let mut header = format!(
                "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: {accept}\r\nx-padding: "
            );
            header.push_str(&"x".repeat(header_bytes - header.len() - 4));
            header.push_str("\r\n\r\n");
            stream.write_all(header.as_bytes()).await.unwrap();
            stream.flush().await.unwrap();
        });
        let result = net
            .connect_websocket(target, Limits::default(), SendProgress::default())
            .await;
        if header_bytes == 16 * 1024 {
            assert!(result.is_ok());
        } else {
            let error = result.err().unwrap();
            assert_eq!(error.kind, ErrorKind::ResponseTooLarge);
            assert!(error.first_byte_written);
            assert_eq!(error.outcome(), Outcome::OutcomeUnknown { reason: None });
        }
        joined(server).await;
    }
}

#[tokio::test]
async fn native_https_and_websocket_requests_use_the_connections_tls_exporter() {
    let ca = Ca::new();
    for websocket in [false, true] {
        let listener = listener().await;
        let target = destination(
            &listener,
            if websocket { "wss" } else { "https" },
            "/session",
        );
        let net = network(&ca, &[target.origin().clone()], FakeDns::loopback());
        let acceptor = TlsAcceptor::from(ca.server());
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut stream = acceptor.accept(tcp).await.unwrap();
            let mut exporter = [0; 32];
            stream
                .get_ref()
                .1
                .export_keying_material(&mut exporter, b"EXPORTER-rtk-session", Some(b"challenge"))
                .unwrap();
            if websocket {
                let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
                assert_eq!(&ws.next().await.unwrap().unwrap().into_data()[..], exporter);
                ws.send(WebSocketMessage::Binary(exporter.to_vec().into()))
                    .await
                    .unwrap();
            } else {
                let (_, body) = read_http(&mut stream).await;
                assert_eq!(body, exporter);
                write_http(&mut stream, 200, &[], &exporter).await;
            }
        });
        let mut exporter = [0; 32];
        if websocket {
            let mut ws = net
                .connect_websocket(target, Limits::default(), SendProgress::default())
                .await
                .unwrap();
            ws.export_keying_material(&mut exporter, b"EXPORTER-rtk-session", Some(b"challenge"))
                .unwrap();
            ws.send(
                WebSocketMessage::Binary(exporter.to_vec().into()),
                SendProgress::default(),
            )
            .await
            .unwrap();
            assert_eq!(
                &ws.receive().await.unwrap().unwrap().into_data()[..],
                exporter
            );
        } else {
            let stream = net
                .connect_https(target.clone(), Limits::default(), SendProgress::default())
                .await
                .unwrap();
            stream
                .export_keying_material(&mut exporter, b"EXPORTER-rtk-session", Some(b"challenge"))
                .unwrap();
            let response = stream
                .send_http(
                    HttpRequest::new(
                        http::Method::POST,
                        target,
                        Zeroizing::new(exporter.to_vec()),
                    ),
                    Limits::default(),
                )
                .await
                .unwrap();
            assert_eq!(&*response.body, &exporter);
        }
        assert_ne!(exporter, [0; 32]);
        joined(server).await;
    }
}

#[tokio::test]
async fn established_https_connection_refuses_a_different_origin() {
    let ca = Ca::new();
    let listener = listener().await;
    let target = destination(&listener, "https", "/");
    let net = network(&ca, &[target.origin().clone()], FakeDns::loopback());
    let acceptor = TlsAcceptor::from(ca.server());
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let _stream = acceptor.accept(tcp).await.unwrap();
        stop_rx.await.unwrap();
    });
    let progress = SendProgress::default();
    let stream = net
        .connect_https(target, Limits::default(), progress.clone())
        .await
        .unwrap();
    let error = stream
        .send_http(
            request(Destination::parse("https://other.test/").unwrap()),
            Limits::default(),
        )
        .await
        .err()
        .unwrap();
    assert_eq!(error.kind, ErrorKind::InvalidDestination);
    assert!(!progress.first_byte_written());
    stop_tx.send(()).unwrap();
    joined(server).await;
}

#[tokio::test]
async fn websocket_upgrade_has_a_short_deadline_independent_of_session_operations() {
    let ca = Ca::new();
    let listener = listener().await;
    let target = destination(&listener, "wss", "/");
    let net = network(&ca, &[target.origin().clone()], FakeDns::loopback());
    let acceptor = TlsAcceptor::from(ca.server());
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(tcp).await.unwrap();
        read_http(&mut stream).await;
        ready_tx.send(()).unwrap();
        stop_rx.await.unwrap();
    });
    let progress = SendProgress::default();
    let mut client = Box::pin(net.connect_websocket(
        target,
        Limits {
            absolute: DurationMs::from_secs(60),
            connect_tls: DurationMs::from_secs(5),
            ..Limits::default()
        },
        progress.clone(),
    ));
    tokio::select! { _ = ready_rx => {}, _ = &mut client => panic!("upgrade ended prematurely") }
    tokio::time::pause();
    // Tokio rounds timer deadlines up to the next millisecond; stay well below 60 s.
    tokio::time::advance(std::time::Duration::from_millis(5002)).await;
    let result = futures::poll!(&mut client);
    tokio::time::resume();
    stop_tx.send(()).unwrap();
    joined(server).await;
    let std::task::Poll::Ready(Err(error)) = result else {
        panic!("upgrade outlived the connection deadline")
    };
    assert_eq!(error.kind, ErrorKind::Deadline);
    assert!(progress.first_byte_written());
}

#[tokio::test]
async fn ip_literal_connections_skip_dns_and_sni() {
    let ca = Ca::new();
    let listener = listener().await;
    let target = Destination::parse(&format!(
        "https://127.0.0.1:{}/",
        listener.local_addr().unwrap().port()
    ))
    .unwrap();
    let dns = FakeDns::new(vec![]);
    let net = network(&ca, &[target.origin().clone()], dns.clone());
    let acceptor = TlsAcceptor::from(ca.server());
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(tcp).await.unwrap();
        assert!(stream.get_ref().1.server_name().is_none());
        read_http(&mut stream).await;
        write_http(&mut stream, 200, &[], b"response").await;
    });
    let response = net
        .send(request(target), Limits::default(), SendProgress::default())
        .await
        .unwrap();
    assert_eq!(&*response.body, b"response");
    assert_eq!(dns.calls.load(Ordering::SeqCst), 0);
    joined(server).await;
}

#[test]
fn hsts_helper_replaces_a_weaker_policy() {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        http::header::STRICT_TRANSPORT_SECURITY,
        "max-age=0".parse().unwrap(),
    );
    tls::insert_hsts(&mut headers);
    assert_eq!(
        headers[http::header::STRICT_TRANSPORT_SECURITY],
        "max-age=31536000; includeSubDomains"
    );
}

#[tokio::test]
async fn mutual_tls_refuses_a_client_without_an_identity() {
    let ca = Ca::new();
    let listener = listener().await;
    let target = destination(&listener, "https", "/");
    let net = network(&ca, &[target.origin().clone()], FakeDns::loopback());
    let config = tls::server_config(
        &ca.identity,
        Some(TrustRoots::Private(vec![ca.root.clone()])),
        ca.clock.clone(),
    )
    .unwrap();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        assert!(TlsAcceptor::from(config).accept(tcp).await.is_err());
    });
    assert!(
        net.send(request(target), Limits::default(), SendProgress::default())
            .await
            .is_err()
    );
    joined(server).await;
}

#[tokio::test]
async fn websocket_session_operations_outlive_the_upgrade_budget_but_have_an_idle_cap() {
    let ca = Ca::new();
    let listener = listener().await;
    let target = destination(&listener, "wss", "/");
    let net = network(&ca, &[target.origin().clone()], FakeDns::loopback());
    let acceptor = TlsAcceptor::from(ca.server());
    let (send_tx, send_rx) = tokio::sync::oneshot::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let stream = acceptor.accept(tcp).await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
        send_rx.await.unwrap();
        ws.send(WebSocketMessage::Binary(b"alive".to_vec().into()))
            .await
            .unwrap();
        stop_rx.await.unwrap();
    });
    let mut ws = net
        .connect_websocket(
            target,
            Limits {
                connect_tls: DurationMs::from_secs(5),
                absolute: DurationMs::from_secs(60),
                ..Limits::default()
            },
            SendProgress::default(),
        )
        .await
        .unwrap();
    tokio::time::pause();
    tokio::time::advance(std::time::Duration::from_secs(10)).await;
    tokio::time::resume();
    send_tx.send(()).unwrap();
    assert_eq!(
        ws.receive().await.unwrap().unwrap().into_data(),
        &b"alive"[..]
    );
    let mut idle = Box::pin(ws.receive());
    assert!(futures::poll!(&mut idle).is_pending());
    tokio::time::pause();
    // Pass the idle budget including Tokio's millisecond timer rounding.
    tokio::time::advance(std::time::Duration::from_millis(60002)).await;
    assert_eq!(idle.await.err().unwrap().kind, ErrorKind::Deadline);
    tokio::time::resume();
    assert_eq!(ws.receive().await.err().unwrap().kind, ErrorKind::Deadline);
    stop_tx.send(()).unwrap();
    joined(server).await;
}

#[tokio::test(start_paused = true)]
async fn configured_c1_limits_reach_the_actual_connector_and_preserve_typed_caps() {
    let ca = Ca::new();
    let net = Network::new(
        NetworkPolicy::default(),
        Arc::new(StalledDns),
        ca.client(None),
    );
    let settings = rtk_types::OperationalDefaults {
        webhook_connect_deadline: DurationMs::from_millis(321),
        webhook_attempt_deadline: DurationMs::from_secs(2),
        egress_event_max_size: 6,
        ping_max_size: 5,
        ..Default::default()
    };
    for (limits, parameter) in [
        (
            Limits::webhook_with_defaults(&settings).unwrap(),
            rtk_types::Param::EgressEventMaxSize,
        ),
        (
            Limits::ping_with_defaults(&settings).unwrap(),
            rtk_types::Param::PingMaxSize,
        ),
    ] {
        let error = net
            .send(
                request(Destination::parse("https://sink.test/").unwrap()),
                limits,
                SendProgress::default(),
            )
            .await
            .err()
            .unwrap();
        assert_eq!(error.outcome(), Outcome::BoundViolated { parameter });
        assert!(error.is_pre_send());
    }
    let start = tokio::time::Instant::now();
    let mut req = request(Destination::parse("https://sink.test/").unwrap());
    req.body.clear();
    let error = net
        .send(
            req,
            Limits::webhook_with_defaults(&settings).unwrap(),
            SendProgress::default(),
        )
        .await
        .err()
        .unwrap();
    assert_eq!(start.elapsed(), std::time::Duration::from_millis(321));
    assert_eq!(error.kind, ErrorKind::Deadline);
    assert!(error.is_pre_send());
}

#[test]
fn configured_url_limits_can_be_tightened_or_raised_without_bypassing_canonical_checks() {
    let long = format!("https://sink.test/{}", "a".repeat(2100));
    assert!(Destination::parse(&long).is_err());
    let mut settings = rtk_types::OperationalDefaults {
        sink_url_max_length: 2200,
        ..Default::default()
    };
    assert!(Destination::parse_with_defaults(&long, &settings).is_ok());
    settings.sink_url_max_length = 20;
    assert_eq!(
        Destination::parse_with_defaults("https://sink.test/long", &settings)
            .unwrap_err()
            .outcome(),
        Outcome::BoundViolated {
            parameter: rtk_types::Param::SinkUrlMaxLength
        }
    );
    settings.sink_url_max_length = 2200;
    assert!(Destination::parse_with_defaults("https://sink.test/#credential", &settings).is_err());
    assert!(
        Destination::parse_with_defaults(
            &["https://user", ":password", "@sink.test/"].concat(),
            &settings
        )
        .is_err()
    );
}

/// PRD §5. A single TLS connection carries keep-alive comments. A silent
/// server hits the idle deadline, and a chatty one still hits the lifetime.
#[tokio::test]
async fn events_renew_only_the_idle_deadline() {
    use std::time::Duration;
    use tokio::time::{advance, pause, resume, timeout};

    for active in [false, true] {
        let ca = Ca::new();
        let listener = listener().await;
        let target = destination(&listener, "https", "/v1/events");
        let net = network(&ca, &[target.origin().clone()], FakeDns::loopback());
        let acceptor = TlsAcceptor::from(ca.server());
        let limits = Limits::default().event_stream();
        let (chunks, mut received) = tokio::sync::mpsc::channel(1);
        let reader = tokio::spawn(async move {
            let request = HttpRequest::new(http::Method::GET, target, Zeroizing::new(Vec::new()));
            net.connect_https(request.destination.clone(), limits, SendProgress::default())
                .await
                .unwrap()
                .receive_events(request, limits, chunks)
                .await
        });
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        read_http(&mut tls).await;
        tls.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        // Keep real I/O outside paused time. A received chunk is the barrier
        // proving that the previous heartbeat reached the HTTP reader.
        let beats = if active { 15 } else { 1 };
        for beat in 0..beats {
            if beat != 0 {
                pause();
                advance(Duration::from_secs(20)).await;
                resume();
            }
            let comment = b": keep-alive\n\n";
            tls.write_all(comment).await.unwrap();
            tls.flush().await.unwrap();
            let mut bytes = Vec::new();
            while bytes.len() < comment.len() {
                bytes.extend(received.recv().await.unwrap());
            }
            assert_eq!(bytes.as_slice(), comment);
        }
        // 280 + 21 exceeds the lifetime despite the last heartbeat being
        // recent. With no further data, 36 seconds exceeds just the idle cap.
        pause();
        advance(Duration::from_secs(if active { 21 } else { 36 })).await;
        resume();
        let error = timeout(Duration::from_secs(3), reader)
            .await
            .expect("event stream deadline")
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind, ErrorKind::Deadline);
        assert_eq!(error.response_status, Some(200));
    }
}
