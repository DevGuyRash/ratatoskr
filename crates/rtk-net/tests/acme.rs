#![cfg(feature = "acme")]
mod common;
use common::*;
use instant_acme::{ChallengeType, OrderStatus};
use rtk_net::{acme::*, *};
use rtk_types::{HasOutcome, Outcome, Timestamp};
use tokio_rustls::TlsAcceptor;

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
    let ca = Ca::new();
    let listener = listener().await;
    let directory = destination(&listener, "https", "/directory");
    let origin = directory.origin().as_str().to_owned();
    let net = network(&ca, &[directory.origin().clone()], FakeDns::loopback());
    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
    let acceptor = TlsAcceptor::from(ca.server());
    let server = tokio::spawn(async move {
        let mut phase = "pending";
        let mut signed_requests = 0;
        loop {
            let accepted = tokio::select! { _ = &mut stop_rx => break, accepted = listener.accept() => accepted.unwrap() };
            let mut stream = acceptor.accept(accepted.0).await.unwrap();
            let (headers, body) = read_http(&mut stream).await;
            let path = headers.split_whitespace().nth(1).unwrap();
            if headers.starts_with("POST ") {
                let jws: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert!(!jws["signature"].as_str().unwrap().is_empty());
                assert!(jws["protected"].is_string());
                signed_requests += 1;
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
                    serde_json::json!({"identifier":{"type":"dns","value":"sink.test"},"status":"pending","challenges":[{"type":"http-01","url":format!("{origin}/challenge"),"token":"challenge-token","status":"pending"}]})
                }
                "/challenge" => {
                    phase = "ready";
                    serde_json::json!({"type":"http-01","url":format!("{origin}/challenge"),"token":"challenge-token","status":"valid"})
                }
                "/new-order" | "/order" | "/finalize" => {
                    if path == "/new-order" {
                        status = 201;
                        location = Some(format!("{origin}/order"));
                    }
                    if path == "/finalize" {
                        phase = "valid";
                    }
                    serde_json::json!({"status":phase,"authorizations":[format!("{origin}/authz")],"finalize":format!("{origin}/finalize"),"certificate":format!("{origin}/certificate")})
                }
                "/certificate" => {
                    write_http(
                        &mut stream,
                        200,
                        &[("replay-nonce", "nonce")],
                        b"test certificate chain",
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
            write_http(&mut stream, status, &response_headers, &body).await;
        }
        assert!(signed_requests >= 7);
    });
    let (account, credentials) = AcmeAccount::create(
        net.clone(),
        directory,
        &["mailto:operator@example.test"],
        true,
    )
    .await
    .unwrap();
    let mut order = account.order(&["sink.test".to_owned()]).await.unwrap();
    let challenge = order
        .challenges(ChallengeType::Http01)
        .await
        .unwrap()
        .remove(0);
    assert_eq!(challenge.identifier, "sink.test");
    assert!(challenge.key_authorization.starts_with("challenge-token."));
    order
        .challenge_ready("sink.test", ChallengeType::Http01)
        .await
        .unwrap();
    assert_eq!(order.status().await.unwrap(), OrderStatus::Ready);
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec!["sink.test".to_owned()]).unwrap();
    let csr = params.serialize_request(&key).unwrap();
    order.finalize_csr(csr.der()).await.unwrap();
    assert_eq!(
        order.certificate_pem().await.unwrap().unwrap(),
        "test certificate chain"
    );
    let restored = AcmeAccount::restore(net, &credentials).await.unwrap();
    let mut resumed = restored
        .resume_order(Destination::parse(order.url()).unwrap())
        .await
        .unwrap();
    assert_eq!(resumed.status().await.unwrap(), OrderStatus::Valid);
    stop_tx.send(()).unwrap();
    joined(server).await;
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
    assert_eq!(error.kind, ErrorKind::Acme);
    joined(server).await;
}

proptest::proptest! {
    #[test]
    fn renewal_arithmetic_is_total(start in proptest::prelude::any::<u64>(), end in proptest::prelude::any::<u64>(), now in proptest::prelude::any::<u64>()) {
        let _ = renewal_due(Timestamp::from_millis(start),Timestamp::from_millis(end),Timestamp::from_millis(now));
    }
}
