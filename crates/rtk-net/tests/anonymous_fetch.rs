//! PRD §5/A4: a visible, origin-bound disclosure precedes every direct native read.
mod common;
use common::*;
use rtk_net::{
    HttpRequest, Limits,
    fetch::{DirectFetchNotice, FetchProtection, UnauthenticatedClient},
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use zeroize::Zeroizing;

#[tokio::test]
async fn direct_fetch_requires_prior_disclosure_and_refuses_authenticated_or_session_requests() {
    let pki = Ca::new();
    let listener = listener().await;
    let destination = destination(&listener, "https", "/r");
    let network = network(&pki, &[destination.origin().clone()], FakeDns::loopback());
    let client = UnauthenticatedClient::new(network, pki.clock.clone());
    let disclosed = Arc::new(AtomicBool::new(false));
    let received = Arc::new(AtomicUsize::new(0));
    let server = {
        let disclosed = disclosed.clone();
        let received = received.clone();
        let acceptor = tokio_rustls::TlsAcceptor::from(pki.server());
        tokio::spawn(async move {
            let socket = listener.accept().await.unwrap().0;
            let mut tls = acceptor.accept(socket).await.unwrap();
            let (headers, _) = try_read_http(&mut tls).await.unwrap();
            assert!(
                disclosed.load(Ordering::SeqCst),
                "the notice is displayed before request bytes arrive"
            );
            assert!(headers.starts_with("GET /r "));
            received.fetch_add(1, Ordering::SeqCst);
            write_http(&mut tls, 200, &[], b"public page").await;
        })
    };
    let error = client
        .get(destination.clone(), Limits::default(), |notice| {
            assert_eq!(notice.text(), "The host sees the fetch IP.");
            Err(rtk_net::Error::new(
                rtk_net::ErrorKind::DirectFetchDisclosureRequired,
            ))
        })
        .await
        .err()
        .unwrap();
    assert_eq!(
        error.kind,
        rtk_net::ErrorKind::DirectFetchDisclosureRequired
    );
    assert!(error.is_pre_send());
    assert_eq!(received.load(Ordering::SeqCst), 0);
    let mut authenticated = HttpRequest::new(
        http::Method::GET,
        destination.clone(),
        Zeroizing::new(Vec::new()),
    );
    authenticated.headers.insert(
        http::header::AUTHORIZATION,
        http::HeaderValue::from_static("do-not-forward"),
    );
    assert_eq!(
        client
            .send(authenticated, Limits::default(), |_| panic!(
                "authenticated request"
            ))
            .await
            .err()
            .unwrap()
            .kind,
        rtk_net::ErrorKind::InvalidRequest
    );
    let session =
        rtk_net::Destination::parse(&format!("{}/v1/frames", destination.origin().as_str()))
            .unwrap();
    assert_eq!(
        client
            .send(
                HttpRequest::new(http::Method::POST, session, Zeroizing::new(Vec::new())),
                Limits::default(),
                |_| panic!("session request")
            )
            .await
            .err()
            .unwrap()
            .kind,
        rtk_net::ErrorKind::InvalidRequest
    );
    let wrong =
        DirectFetchNotice::new(rtk_net::Origin::parse("https://other.test").unwrap()).displayed();
    assert_eq!(
        client
            .get(destination.clone(), Limits::default(), |_| Ok(wrong))
            .await
            .err()
            .unwrap()
            .kind,
        rtk_net::ErrorKind::DirectFetchDisclosureRequired
    );
    let response = client
        .get(destination, Limits::default(), |notice| {
            disclosed.store(true, Ordering::SeqCst);
            Ok(notice.displayed())
        })
        .await
        .unwrap();
    assert_eq!(response.protection, FetchProtection::Direct);
    assert_eq!(response.response.body.as_slice(), b"public page");
    assert!(response.response.first_byte_written);
    assert_eq!(received.load(Ordering::SeqCst), 1);
    server.await.unwrap();
}
