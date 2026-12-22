mod common;

use bytes::Bytes;
use common::*;
use http::{Method, Request, Response};
use rtk_net::{ErrorKind, HttpRequest, Limits, SendProgress, USER_AGENT};
use rtk_types::{HasOutcome, Outcome};
use std::{sync::Arc, time::Duration};
use tokio::io::AsyncReadExt;
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

fn server_config(ca: &Ca) -> Arc<rustls::ServerConfig> {
    let mut config = (*ca.server()).clone();
    config.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(config)
}

#[tokio::test]
async fn h2_checks_request_bounds_and_certificates_before_sending() {
    let ca = Ca::new();
    let listener = listener().await;
    let target = destination(&listener, "https", "/");
    let net = network(&Ca::new(), &[target.origin().clone()], FakeDns::loopback());
    let error = net
        .send_http2(
            HttpRequest::new(Method::POST, target.clone(), Zeroizing::new(vec![0; 4])),
            Limits {
                request_bytes: 3,
                ..Limits::ping()
            },
            SendProgress::default(),
        )
        .await
        .err()
        .unwrap();
    assert_eq!(error.outcome().to_string(), "bound-violated:ping-max-size");
    assert!(error.is_pre_send());
    let server = async {
        let (tcp, _) = listener.accept().await.unwrap();
        assert!(
            TlsAcceptor::from(server_config(&ca))
                .accept(tcp)
                .await
                .is_err()
        );
    };
    let client = async {
        let error = net
            .send_http2(
                HttpRequest::new(Method::GET, target, Zeroizing::new(Vec::new())),
                Limits::default(),
                SendProgress::default(),
            )
            .await
            .err()
            .unwrap();
        assert_eq!(error.kind, ErrorKind::Tls);
        assert_eq!(error.outcome(), Outcome::TargetUnavailable);
        assert!(error.is_pre_send());
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h2_absolute_deadline_closes_a_stalled_response_with_ambiguous_outcome() {
    const DEADLINE: Duration = Duration::from_secs(5);
    let ca = Ca::new();
    let listener = listener().await;
    let target = destination(&listener, "https", "/");
    let net = network(&ca, &[target.origin().clone()], FakeDns::loopback());
    let server = async {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = TlsAcceptor::from(server_config(&ca))
            .accept(tcp)
            .await
            .unwrap();
        let mut conn = h2::server::handshake(tls).await.unwrap();
        let (_request, _respond) = conn.accept().await.unwrap().unwrap();
        // Use real I/O for the handshake and shutdown. Only advance the clock
        // once the peer holds a request and is withholding the response.
        tokio::time::pause();
        tokio::time::advance(DEADLINE).await;
        tokio::time::resume();
        assert!(!matches!(conn.accept().await, Some(Ok(_))));
    };
    let client = async {
        let progress = SendProgress::default();
        let error = net
            .send_http2(
                HttpRequest::new(Method::GET, target, Zeroizing::new(Vec::new())),
                Limits {
                    absolute: rtk_types::DurationMs::from_secs(DEADLINE.as_secs()),
                    ..Limits::default()
                },
                progress.clone(),
            )
            .await
            .err()
            .unwrap();
        assert_eq!(error.kind, ErrorKind::Deadline);
        assert_eq!(error.outcome().to_string(), "outcome-unknown");
        assert!(error.first_byte_written);
        assert!(progress.first_byte_written());
        assert_eq!(progress.response_status(), None);
    };
    tokio::time::timeout(DEADLINE + Duration::from_secs(10), async {
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn apns_style_post_uses_h2_tls13_pinned_authority_and_flow_control() {
    let ca = Ca::new();
    let listener = listener().await;
    let target = destination(&listener, "https", "/3/device/example?mode=ping");
    let authority = format!("sink.test:{}", listener.local_addr().unwrap().port());
    let source = if cfg!(target_os = "linux") {
        "127.0.0.2"
    } else {
        "127.0.0.1"
    }
    .parse()
    .unwrap();
    let net = network(&ca, &[target.origin().clone()], FakeDns::loopback())
        .with_source_address(source)
        .unwrap();
    let config = server_config(&ca);
    let server = async {
        let (tcp, peer) = listener.accept().await.unwrap();
        assert_eq!(peer.ip(), source);
        let tls = TlsAcceptor::from(config).accept(tcp).await.unwrap();
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        assert_eq!(
            tls.get_ref().1.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(tls.get_ref().1.server_name(), Some("sink.test"));
        let mut conn = h2::server::handshake(tls).await.unwrap();
        let (request, mut respond) = conn.accept().await.unwrap().unwrap();
        let work = async {
            assert_eq!(request.method(), Method::POST);
            assert_eq!(request.version(), http::Version::HTTP_2);
            assert_eq!(request.uri().scheme_str(), Some("https"));
            assert_eq!(request.uri().authority().unwrap().as_str(), authority);
            assert_eq!(
                request.uri().path_and_query().unwrap().as_str(),
                "/3/device/example?mode=ping"
            );
            assert_eq!(request.headers()["apns-topic"], "example.app");
            assert_eq!(request.headers()["user-agent"], USER_AGENT);
            assert!(!request.headers().contains_key("connection"));
            let mut body = request.into_body();
            let mut count = 0;
            while let Some(chunk) = body.data().await {
                let chunk = chunk.unwrap();
                assert!(chunk.iter().all(|b| *b == b'p'));
                count += chunk.len();
                body.flow_control().release_capacity(chunk.len()).unwrap();
            }
            assert_eq!(count, 100_000);
            let mut body = respond
                .send_response(Response::builder().status(200).body(()).unwrap(), false)
                .unwrap();
            body.send_data(Bytes::from(vec![b'r'; 100_000]), true)
                .unwrap();
        };
        tokio::pin!(work);
        tokio::select! {
            _ = &mut work => {},
            _ = conn.accept() => panic!("unexpected second request or disconnect"),
        }
        assert!(!matches!(conn.accept().await, Some(Ok(_))));
    };
    let client = async {
        let mut request = HttpRequest::new(
            Method::POST,
            target.clone(),
            Zeroizing::new(vec![b'p'; 100_000]),
        );
        request
            .headers
            .insert("apns-topic", "example.app".parse().unwrap());
        let progress = SendProgress::default();
        let response = net
            .send_http2(
                request,
                Limits {
                    response_bytes: 100_000,
                    request_bytes: usize::MAX,
                    ..Limits::default()
                },
                progress.clone(),
            )
            .await
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(&*response.body, &vec![b'r'; 100_000]);
        assert!(response.first_byte_written);
        assert_eq!(response.internal_exception.as_ref(), Some(target.origin()));
        assert_eq!(progress.response_status(), Some(200));
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h2_refuses_redirects_and_caps_responses_with_send_evidence() {
    for status in [302, 200] {
        let ca = Ca::new();
        let listener = listener().await;
        let target = destination(&listener, "https", "/");
        let net = network(&ca, &[target.origin().clone()], FakeDns::loopback());
        let config = server_config(&ca);
        let server = async {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = TlsAcceptor::from(config).accept(tcp).await.unwrap();
            let mut conn = h2::server::handshake(tls).await.unwrap();
            let (_, mut respond) = conn.accept().await.unwrap().unwrap();
            let mut body = respond
                .send_response(
                    Response::builder()
                        .status(status)
                        .header("location", "https://other.test/")
                        .body(())
                        .unwrap(),
                    false,
                )
                .unwrap();
            body.send_data(Bytes::from_static(b"too large"), true)
                .unwrap();
            assert!(!matches!(conn.accept().await, Some(Ok(_))));
        };
        let client = async {
            let error = net
                .send_http2(
                    HttpRequest::new(Method::GET, target, Zeroizing::new(Vec::new())),
                    Limits {
                        response_bytes: 3,
                        ..Limits::default()
                    },
                    SendProgress::default(),
                )
                .await
                .err()
                .unwrap();
            assert_eq!(
                error.kind,
                if status == 302 {
                    ErrorKind::Redirect
                } else {
                    ErrorKind::ResponseTooLarge
                }
            );
            assert_eq!(error.response_status, Some(status));
            assert_eq!(error.outcome().to_string(), "outcome-unknown");
        };
        tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(server, client);
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn h2_rejects_response_headers_over_the_protocol_bound_after_request_write() {
    let ca = Ca::new();
    let listener = listener().await;
    let target = destination(&listener, "https", "/");
    let net = network(&ca, &[target.origin().clone()], FakeDns::loopback());
    let server = async {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = TlsAcceptor::from(server_config(&ca))
            .accept(tcp)
            .await
            .unwrap();
        let mut conn = h2::server::handshake(tls).await.unwrap();
        let (_, mut respond) = conn.accept().await.unwrap().unwrap();
        let oversized = "h".repeat(20 * 1024);
        let response = Response::builder()
            .status(200)
            .header("x-oversized", oversized)
            .body(())
            .unwrap();
        let _ = respond.send_response(response, true);
        let _ = conn.accept().await;
    };
    let client = async {
        let error = net
            .send_http2(
                HttpRequest::new(Method::GET, target, Zeroizing::new(Vec::new())),
                Limits::default(),
                SendProgress::default(),
            )
            .await
            .err()
            .unwrap();
        assert!(error.first_byte_written);
        assert_eq!(error.outcome().to_string(), "outcome-unknown");
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h2_rejects_connection_specific_headers_before_connecting() {
    for (name, value) in [("keep-alive", "timeout=5"), ("te", "gzip")] {
        let ca = Ca::new();
        let listener = listener().await;
        let target = destination(&listener, "https", "/");
        let net = network(&ca, &[target.origin().clone()], FakeDns::loopback());
        let mut request = HttpRequest::new(Method::GET, target, Zeroizing::new(Vec::new()));
        request.headers.insert(name, value.parse().unwrap());
        let error = net
            .send_http2(request, Limits::default(), SendProgress::default())
            .await
            .err()
            .unwrap();
        assert_eq!(error.kind, ErrorKind::InvalidRequest);
        assert!(!error.first_byte_written);
        assert_eq!(error.outcome(), Outcome::Malformed);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn h2_requires_alpn_and_validated_dns_before_sending() {
    let ca = Ca::new();
    let listener = listener().await;
    let target = destination(&listener, "https", "/");
    let net = network(&ca, &[target.origin().clone()], FakeDns::loopback());
    let server = async {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = TlsAcceptor::from(ca.server()).accept(tcp).await.unwrap();
        let mut bytes = Vec::new();
        // Closing without close_notify is also acceptable: neither can carry HTTP.
        let _ = tls.read_to_end(&mut bytes).await;
        assert!(bytes.is_empty());
    };
    let client = async {
        let progress = SendProgress::default();
        let error = net
            .send_http2(
                HttpRequest::new(Method::GET, target.clone(), Zeroizing::new(Vec::new())),
                Limits::default(),
                progress.clone(),
            )
            .await
            .err()
            .unwrap();
        assert_eq!(error.kind, ErrorKind::Tls);
        assert!(error.is_pre_send());
        assert_eq!(error.outcome(), Outcome::TargetUnavailable);
        assert!(!progress.first_byte_written());
        assert_eq!(progress.response_status(), None);
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(server, client);
    })
    .await
    .unwrap();
    let net = network(
        &ca,
        &[target.origin().clone()],
        FakeDns::new(vec![vec![
            "127.0.0.1".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
        ]]),
    );
    let error = net
        .send_http2(
            HttpRequest::new(Method::GET, target, Zeroizing::new(Vec::new())),
            Limits::default(),
            SendProgress::default(),
        )
        .await
        .err()
        .unwrap();
    assert_eq!(error.kind, ErrorKind::AddressDenied);
    assert!(error.is_pre_send());
    assert_eq!(error.outcome(), Outcome::PolicyDenied);
}

#[tokio::test]
async fn cancelling_h2_closes_the_owned_driver_and_preserves_progress() {
    let ca = Ca::new();
    let listener = listener().await;
    let target = destination(&listener, "https", "/");
    let net = network(&ca, &[target.origin().clone()], FakeDns::loopback());
    let (received, notice) = tokio::sync::oneshot::channel();
    let server = async {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = TlsAcceptor::from(server_config(&ca))
            .accept(tcp)
            .await
            .unwrap();
        let mut conn = h2::server::handshake(tls).await.unwrap();
        let (_request, _respond): (Request<_>, _) = conn.accept().await.unwrap().unwrap();
        received.send(()).unwrap();
        assert!(!matches!(conn.accept().await, Some(Ok(_))));
    };
    let client = async {
        let progress = SendProgress::default();
        {
            let send = net.send_http2(
                HttpRequest::new(Method::GET, target, Zeroizing::new(Vec::new())),
                Limits::default(),
                progress.clone(),
            );
            tokio::pin!(send);
            tokio::select! {
                _ = notice => {},
                _ = &mut send => panic!("server has not answered"),
            }
        }
        assert!(progress.first_byte_written());
        assert_eq!(progress.response_status(), None);
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}
