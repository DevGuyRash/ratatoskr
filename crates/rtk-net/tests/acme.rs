#![cfg(feature = "acme")]
mod common;
use common::*;
use instant_acme::{ChallengeType, OrderStatus};
use rtk_net::{acme::*, *};
use rtk_types::{DurationMs, HasOutcome, Outcome, Timestamp};
use tokio::io::AsyncWriteExt;
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

#[test]
fn renewal_at_one_third_alerts_keeps_current_certificate_and_stops_at_expiry() {
    let start = Timestamp::from_millis(300);
    let end = Timestamp::from_millis(1200);
    assert!(!renewal_due(start, end, Timestamp::from_millis(899)).unwrap());
    assert!(renewal_due(start, end, Timestamp::from_millis(900)).unwrap());
    assert!(renewal_due(end, start, start).is_err());
    let ca = Ca::new();
    let mut lifecycle = CertificateLifecycle::new(&ca.identity, ca.clock.clone()).unwrap();
    let old = lifecycle.current().unwrap();
    let error = lifecycle.install(&ca.identity).unwrap_err();
    assert_eq!(error.outcome(), Outcome::Failed);
    assert!(std::sync::Arc::ptr_eq(&old, &lifecycle.current().unwrap()));
    let expires = error.serving_current_until.unwrap();
    ca.clock.set(expires);
    assert!(lifecycle.current().is_none());
    assert!(lifecycle.due());
    assert!(lifecycle.renewal_failed().serving_current_until.is_none());
}

#[tokio::test]
async fn acme_account_challenge_finalize_certificate_and_restore_use_policy_transport() {
    for finish in ["valid", "invalid", "stalled", "reused", "mixed", "revoked"] {
        let ca = Ca::new();
        let listener = listener().await;
        // A peer can disappear before TLS completes; the next ACME connection must work.
        drop(
            tokio::net::TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap(),
        );
        let directory = destination(&listener, "https", "/directory");
        let origin = directory.origin().as_str().to_owned();
        let net = network(&ca, &[directory.origin().clone()], FakeDns::loopback());
        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
        let (pending_tx, pending_rx) = tokio::sync::oneshot::channel();
        let acceptor = TlsAcceptor::from(ca.server());
        let issuer = ca.issuer.clone();
        let server = tokio::spawn(async move {
            let mut pending_tx = Some(pending_tx);
            let mut phase = if finish == "reused" {
                "ready"
            } else {
                "pending"
            };
            let mut issued_pem = String::new();
            let mut order_polls = 0;
            loop {
                let accepted = tokio::select! {
                    // Stop before accepting any request abandoned by renewal's deadline.
                    biased;
                    _ = &mut stop_rx => break,
                    accepted = listener.accept() => accepted.unwrap(),
                };
                let Ok(mut stream) = acceptor.accept(accepted.0).await else {
                    // Renewal's deadline can abandon a request during its TLS handshake.
                    continue;
                };
                let Ok((headers, body)) = try_read_http(&mut stream).await else {
                    continue;
                };
                let path = headers.split_whitespace().nth(1).unwrap();
                if headers.starts_with("POST ") {
                    let jws: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    assert!(!jws["signature"].as_str().unwrap().is_empty());
                    assert!(jws["protected"].is_string());
                }
                let mut status = 200;
                let mut location = None;
                let value = match path {
                    "/directory" => {
                        serde_json::json!({"newNonce":format!("{origin}/nonce"),"newAccount":format!("{origin}/account"),"newOrder":format!("{origin}/new-order")})
                    }
                    "/nonce" => serde_json::json!({}),
                    "/account" => {
                        status = 201;
                        location = Some(format!("{origin}/account/1"));
                        serde_json::json!({"status":"valid"})
                    }
                    "/authz" => {
                        if matches!(finish, "reused" | "mixed" | "revoked") {
                            serde_json::json!({"identifier":{"type":"dns","value":"sink.test"},"status":"valid","challenges":[{"type":"dns-01","url":format!("{origin}/challenge"),"token":"dns-token","status":"valid"}]})
                        } else {
                            serde_json::json!({"identifier":{"type":"dns","value":"sink.test"},"status":"pending","challenges":[{"type":"http-01","url":format!("{origin}/challenge"),"token":"challenge-token","status":"pending"}]})
                        }
                    }
                    "/authz-pending" => {
                        let status = if finish == "revoked" {
                            "revoked"
                        } else {
                            "pending"
                        };
                        let challenges = if finish == "revoked" {
                            serde_json::json!([])
                        } else {
                            serde_json::json!([{"type":"http-01","url":format!("{origin}/challenge"),"token":"challenge-token","status":"pending"}])
                        };
                        serde_json::json!({"identifier":{"type":"dns","value":"gateway.test"},"status":status,"challenges":challenges})
                    }
                    "/challenge" => {
                        phase = if finish == "invalid" {
                            "invalid"
                        } else {
                            "pending"
                        };
                        serde_json::json!({"type":"http-01","url":format!("{origin}/challenge"),"token":"challenge-token","status":"valid"})
                    }
                    "/new-order" | "/order" | "/finalize" => {
                        if path == "/order" {
                            order_polls += 1;
                            if matches!(finish, "valid" | "mixed")
                                && order_polls >= 2
                                && phase == "pending"
                            {
                                phase = "ready";
                            }
                            if phase == "processing" && order_polls >= 5 {
                                phase = "valid";
                            }
                        }
                        if path == "/new-order" {
                            status = 201;
                            location = Some(format!("{origin}/order"));
                        }
                        if path == "/finalize" {
                            let jws: serde_json::Value = serde_json::from_slice(&body).unwrap();
                            let payload = data_encoding::BASE64URL_NOPAD
                                .decode(jws["payload"].as_str().unwrap().as_bytes())
                                .unwrap();
                            let payload: serde_json::Value =
                                serde_json::from_slice(&payload).unwrap();
                            let csr = data_encoding::BASE64URL_NOPAD
                                .decode(payload["csr"].as_str().unwrap().as_bytes())
                                .unwrap();
                            let mut csr =
                                rcgen::CertificateSigningRequestParams::from_der(&csr.into())
                                    .unwrap();
                            csr.params.not_before = rcgen::date_time_ymd(2026, 1, 1);
                            csr.params.not_after = rcgen::date_time_ymd(2028, 1, 1);
                            issued_pem = csr.signed_by(&issuer).unwrap().pem();
                            phase = "processing";
                        }
                        let mut authorizations = vec![format!("{origin}/authz")];
                        if matches!(finish, "mixed" | "revoked") {
                            authorizations.push(format!("{origin}/authz-pending"));
                        }
                        serde_json::json!({"status":phase,"authorizations":authorizations,"finalize":format!("{origin}/finalize"),"certificate":format!("{origin}/certificate")})
                    }
                    "/certificate" => {
                        let _ = try_write_http(
                            &mut stream,
                            200,
                            &[("replay-nonce", "nonce")],
                            issued_pem.as_bytes(),
                        )
                        .await;
                        continue;
                    }
                    _ => panic!("unexpected ACME resource"),
                };
                let mut response_headers = vec![
                    ("content-type", "application/json"),
                    ("replay-nonce", "nonce"),
                ];
                if let Some(location) = &location {
                    response_headers.push(("location", location));
                }
                let body = if path == "/nonce" {
                    Vec::new()
                } else {
                    serde_json::to_vec(&value).unwrap()
                };
                if try_write_http(&mut stream, status, &response_headers, &body)
                    .await
                    .is_err()
                {
                    continue;
                }
                if finish == "stalled"
                    && path == "/order"
                    && let Some(tx) = pending_tx.take()
                {
                    tx.send(()).unwrap();
                }
            }
        });
        // Abandon requests after TLS, both before headers finish and partway through a body.
        for partial_request in [
            &b"GET /directory HTTP/1.1\r\n"[..],
            &b"POST /account HTTP/1.1\r\ncontent-length: 2\r\n\r\nx"[..],
        ] {
            let mut stream = net
                .connect_https(
                    directory.clone(),
                    Limits::default(),
                    SendProgress::default(),
                )
                .await
                .unwrap();
            stream.write_all(partial_request).await.unwrap();
        }
        let (account, credentials) = AcmeAccount::create(
            net.clone(),
            directory,
            &["mailto:operator@example.test"],
            true,
        )
        .await
        .unwrap();
        let mut domains = vec!["sink.test".to_owned()];
        if matches!(finish, "mixed" | "revoked") {
            domains.push("gateway.test".to_owned());
        }
        let mut order = account.order(&domains).await.unwrap();
        if finish == "revoked" {
            let error = order.challenges(ChallengeType::Http01).await.err().unwrap();
            assert_eq!(error.kind, ErrorKind::Acme);
            assert_eq!(error.outcome(), Outcome::Failed);
            stop_tx.send(()).unwrap();
            joined(server).await;
            continue;
        }
        if finish == "reused" {
            assert!(
                order
                    .challenges(ChallengeType::Dns01)
                    .await
                    .unwrap()
                    .is_empty()
            );
            assert!(
                order
                    .challenges(ChallengeType::Http01)
                    .await
                    .unwrap()
                    .is_empty()
            );
        } else {
            assert!(order.challenges(ChallengeType::Dns01).await.is_err());
            let challenges = order.challenges(ChallengeType::Http01).await.unwrap();
            assert_eq!(challenges.len(), 1);
            let challenge = &challenges[0];
            assert_eq!(
                challenge.identifier,
                if finish == "mixed" {
                    "gateway.test"
                } else {
                    "sink.test"
                }
            );
            assert!(challenge.key_authorization.starts_with("challenge-token."));
            order
                .challenge_ready(&challenge.identifier, ChallengeType::Http01)
                .await
                .unwrap();
        }
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(domains).unwrap();
        let csr = params.serialize_request(&key).unwrap();
        let mut lifecycle = CertificateLifecycle::new(&ca.identity, ca.clock.clone()).unwrap();
        let previous = lifecycle.current().unwrap();
        let mut renewal = Box::pin(lifecycle.renew(
            &mut order,
            csr.der(),
            Zeroizing::new(key.serialize_der()),
            DurationMs::from_secs(5),
        ));
        let mut paused_at = None;
        if finish == "stalled" {
            tokio::select! {
                _ = pending_rx => {},
                _ = &mut renewal => panic!("renewal ended before the CA returned a pending order"),
            }
            tokio::time::pause();
            paused_at = Some(tokio::time::Instant::now());
            // Tokio rounds timer deadlines up to the next millisecond.
            tokio::time::advance(std::time::Duration::from_millis(5002)).await;
        }
        let renewed = renewal.await;
        if let Some(paused_at) = paused_at {
            // The renewal budget, not per-request limits or retry backoff, must end a stalled renewal.
            assert!(paused_at.elapsed() < std::time::Duration::from_secs(6));
        }
        if finish == "stalled" {
            tokio::time::resume();
        }
        if matches!(finish, "invalid" | "stalled") {
            let alert = renewed.unwrap_err();
            assert_eq!(alert.outcome(), Outcome::Failed);
            assert!(alert.serving_current_until.is_some());
            assert!(std::sync::Arc::ptr_eq(
                &previous,
                &lifecycle.current().unwrap()
            ));
            stop_tx.send(()).unwrap();
            joined(server).await;
            continue;
        }
        renewed.unwrap();
        assert!(!std::sync::Arc::ptr_eq(
            &previous,
            &lifecycle.current().unwrap()
        ));
        let restored = AcmeAccount::restore(net, &credentials).await.unwrap();
        let mut resumed = restored
            .resume_order(Destination::parse(order.url()).unwrap())
            .await
            .unwrap();
        assert_eq!(resumed.status().await.unwrap(), OrderStatus::Valid);
        stop_tx.send(()).unwrap();
        joined(server).await;
        // The issued certificate, including its CSR-generated key, serves a real TLS request.
        let listener = common::listener().await;
        let target = destination(&listener, "https", "/renewed");
        let net = network(&ca, &[target.origin().clone()], FakeDns::loopback());
        let acceptor = TlsAcceptor::from(lifecycle.current().unwrap());
        let renewed = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut stream = acceptor.accept(tcp).await.unwrap();
            read_http(&mut stream).await;
            write_http(&mut stream, 200, &[], b"renewed certificate").await;
        });
        assert_eq!(
            &*net
                .send(
                    HttpRequest::new(http::Method::GET, target, Zeroizing::new(Vec::new())),
                    Limits::default(),
                    SendProgress::default()
                )
                .await
                .unwrap()
                .body,
            b"renewed certificate"
        );
        joined(renewed).await;
    }
}

#[tokio::test]
async fn acme_fixture_read_preserves_io_error() {
    let (writer, mut reader) = tokio::io::duplex(64);
    drop(writer);
    let error = try_read_http(&mut reader).await.unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
}

#[tokio::test]
async fn malicious_acme_directory_cannot_dial_internal_urls() {
    let ca = Ca::new();
    let listener = listener().await;
    let directory = destination(&listener, "https", "/directory");
    let net = network(&ca, &[directory.origin().clone()], FakeDns::loopback());
    let acceptor = TlsAcceptor::from(ca.server());
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(tcp).await.unwrap();
        read_http(&mut stream).await;
        write_http(&mut stream,200,&[],br#"{"newNonce":"https://169.254.169.254/nonce","newAccount":"https://169.254.169.254/account","newOrder":"https://169.254.169.254/order"}"#).await;
    });
    let error = AcmeAccount::create(net, directory, &[], true)
        .await
        .err()
        .unwrap();
    assert_eq!(error.kind, ErrorKind::AddressDenied);
    joined(server).await;
}

proptest::proptest! {
    #[test]
    fn renewal_arithmetic_is_total(start in proptest::prelude::any::<u64>(), end in proptest::prelude::any::<u64>(), now in proptest::prelude::any::<u64>()) {
        let _ = renewal_due(Timestamp::from_millis(start),Timestamp::from_millis(end),Timestamp::from_millis(now));
    }
}
