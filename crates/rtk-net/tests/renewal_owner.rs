//! PRD §4.9/§5: public renewal ownership, crash recovery and preserved TLS client roots.
#![cfg(feature = "acme")]
#[path = "common/acme_ca.rs"]
mod acme_ca;
mod common;
use common::*;
use rtk_net::{acme::CertificateLifecycle, renewal::CertificateRenewal};
use std::{
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

#[tokio::test]
async fn one_owner_cancels_pending_io_resumes_the_same_order_and_restores_after_bootstrap_expiry() {
    let pki = Ca::new();
    let state = tempfile::tempdir().unwrap();
    let reserved = listener().await;
    let challenge_address = reserved.local_addr().unwrap();
    drop(reserved);
    let mut ca = acme_ca::AcmeCa::start(&pki, challenge_address, acme_ca::HOLD).await;
    let config = acme_ca::config(&ca, state.path(), challenge_address, &pki);
    let owner =
        CertificateRenewal::new(config.clone(), Some(&pki.identity), None, pki.clock.clone())
            .unwrap();
    let observer = owner.tls();
    let original = observer.current().unwrap();
    assert!(
        CertificateRenewal::new(config.clone(), Some(&pki.identity), None, pki.clock.clone())
            .is_err(),
        "the state has exactly one renewal owner"
    );
    let stop = CancellationToken::new();
    let task = tokio::spawn(owner.run(stop.clone()));
    ca.event("challenged").await;
    stop.cancel();
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap();
    assert!(Arc::ptr_eq(&original, &observer.current().unwrap()));
    let reserved = tokio::net::TcpListener::bind(challenge_address)
        .await
        .unwrap();
    drop(reserved);
    let saved = std::fs::read(config.state_dir.join("order")).unwrap();
    assert!(
        !saved
            .windows(ca.directory.len())
            .any(|w| w == ca.directory.as_bytes()),
        "pending order metadata and private key are encrypted"
    );
    ca.mode.store(acme_ca::ISSUE, Ordering::SeqCst);
    let owner =
        CertificateRenewal::new(config.clone(), Some(&pki.identity), None, pki.clock.clone())
            .unwrap();
    let observer = owner.tls();
    let before_restart = observer.current().unwrap();
    let stop = CancellationToken::new();
    let task = tokio::spawn(owner.run(stop.clone()));
    ca.event("issued").await;
    {
        use x509_parser::prelude::FromDer;
        let issued = ca.issued.lock().unwrap();
        let (_, leaf) = x509_parser::certificate::X509Certificate::from_der(&issued).unwrap();
        assert!(
            leaf.subject().iter().next().is_none(),
            "ACME CSR has an empty subject"
        );
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if !Arc::ptr_eq(&before_restart, &observer.current().unwrap()) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        ca.orders.load(Ordering::SeqCst),
        1,
        "retry resumes the persisted URL, CSR and key"
    );
    stop.cancel();
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap();
    pki.clock
        .set(rtk_types::Timestamp::from_millis(1_798_761_600_001)); // 2027-01-01 plus 1 ms
    assert!(CertificateLifecycle::new(&pki.identity, pki.clock.clone()).is_err());
    let restored =
        CertificateRenewal::new(config, Some(&pki.identity), None, pki.clock.clone()).unwrap();
    assert!(
        restored.tls().current().is_some(),
        "persisted renewal is loaded before checking the expired bootstrap certificate"
    );
    drop(restored);
    ca.shutdown().await;
}

#[tokio::test]
async fn atomic_replacement_preserves_required_client_certificate_authentication() {
    let pki = Ca::new();
    let mut lifecycle = CertificateLifecycle::with_client_roots(
        &pki.identity,
        Some(rtk_net::tls::TrustRoots::Private(vec![pki.root.clone()])),
        pki.clock.clone(),
    )
    .unwrap();
    let observer = lifecycle.clone();
    let old = observer.current().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["sink.test".into()]).unwrap();
    params.not_before = rcgen::date_time_ymd(2026, 1, 1);
    params.not_after = rcgen::date_time_ymd(2028, 1, 1);
    let cert = params.signed_by(&key, &pki.issuer).unwrap();
    let next = rtk_net::tls::TlsIdentity::from_pkcs8(
        vec![cert.der().clone()],
        Zeroizing::new(key.serialize_der()),
    )
    .unwrap();
    lifecycle.install(&next).unwrap();
    assert!(!Arc::ptr_eq(&old, &observer.current().unwrap()));
    let listener = listener().await;
    let destination = destination(&listener, "https", "/r");
    let config = observer.current().unwrap();
    let server = tokio::spawn(async move {
        let acceptor = tokio_rustls::TlsAcceptor::from(config);
        for _ in 0..2 {
            let socket = listener.accept().await.unwrap().0;
            if let Ok(mut tls) = acceptor.accept(socket).await {
                let _ = read_http(&mut tls).await;
                write_http(&mut tls, 200, &[], b"mutually authenticated").await;
            }
        }
    });
    for authenticated in [false, true] {
        let tls = rtk_net::tls::ClientTls::new(
            rtk_net::tls::TrustRoots::Private(vec![pki.root.clone()]),
            None,
            authenticated.then_some(&pki.identity),
            pki.clock.clone(),
        )
        .unwrap();
        let network = rtk_net::Network::new(
            policy(&[destination.origin().clone()]),
            FakeDns::loopback(),
            tls,
        );
        let response = network
            .send(
                rtk_net::HttpRequest::new(
                    http::Method::GET,
                    destination.clone(),
                    Zeroizing::new(Vec::new()),
                ),
                rtk_net::Limits::default(),
                rtk_net::SendProgress::default(),
            )
            .await;
        if authenticated {
            assert_eq!(response.unwrap().body.as_slice(), b"mutually authenticated");
        } else {
            assert!(
                response.is_err(),
                "renewal must retain proxy/private-client CA enforcement"
            );
        }
    }
    server.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn owner_waits_until_one_third_remains_before_opening_a_challenge_or_order() {
    let pki = Ca::new();
    // The fixture's 90-day lifetime starts 61 days before NOW: the boundary is NOW - 1 day.
    pki.clock.set(rtk_types::Timestamp::from_millis(
        NOW.as_millis() - 2 * 86_400_000,
    ));
    let state = tempfile::tempdir().unwrap();
    let reserved = listener().await;
    let challenge_address = reserved.local_addr().unwrap();
    drop(reserved);
    let mut ca = acme_ca::AcmeCa::start(&pki, challenge_address, acme_ca::HOLD).await;
    let owner = CertificateRenewal::new(
        acme_ca::config(&ca, state.path(), challenge_address, &pki),
        Some(&pki.identity),
        None,
        pki.clock.clone(),
    )
    .unwrap();
    let stop = CancellationToken::new();
    let task = tokio::spawn(owner.run(stop.clone()));
    for _ in 0..5 {
        tokio::time::advance(Duration::from_secs(60)).await;
        tokio::task::yield_now().await;
        drop(
            tokio::net::TcpListener::bind(challenge_address)
                .await
                .expect("no renewal before the threshold"),
        );
        assert_eq!(ca.orders.load(Ordering::SeqCst), 0);
    }
    pki.clock.set(rtk_types::Timestamp::from_millis(
        NOW.as_millis() - 86_400_000,
    ));
    tokio::time::advance(Duration::from_secs(60)).await;
    tokio::time::resume();
    ca.event("challenged").await;
    assert_eq!(ca.orders.load(Ordering::SeqCst), 1);
    stop.cancel();
    task.await.unwrap();
    ca.shutdown().await;
}

#[tokio::test]
async fn expired_and_absent_bootstraps_recover_after_ca_outage_and_restore_without_bootstrap() {
    for absent in [false, true] {
        let pki = Ca::new();
        let expired = {
            let mut params = rcgen::CertificateParams::new(vec!["sink.test".into()]).unwrap();
            params.not_before = rcgen::date_time_ymd(2025, 1, 1);
            params.not_after = rcgen::date_time_ymd(2026, 1, 1);
            let key = rcgen::KeyPair::generate().unwrap();
            let cert = params.signed_by(&key, &pki.issuer).unwrap();
            rtk_net::tls::TlsIdentity::from_pkcs8(
                vec![cert.der().clone()],
                Zeroizing::new(key.serialize_der()),
            )
            .unwrap()
        };
        let state = tempfile::tempdir().unwrap();
        let reserved = listener().await;
        let address = reserved.local_addr().unwrap();
        drop(reserved);
        let mut ca = acme_ca::AcmeCa::start(&pki, address, acme_ca::FAIL).await;
        let config = acme_ca::config(&ca, state.path(), address, &pki);
        let owner = CertificateRenewal::new(
            config.clone(),
            (!absent).then_some(&expired),
            None,
            pki.clock.clone(),
        )
        .unwrap();
        let observer = owner.tls();
        assert!(observer.current().is_none());
        let stop = CancellationToken::new();
        let task = tokio::spawn(owner.run(stop.clone()));
        ca.event("failed").await;
        assert!(
            observer.current().is_none(),
            "outage must not enable an expired certificate"
        );
        stop.cancel();
        task.await.unwrap();
        ca.mode.store(acme_ca::SHORT_LIVED, Ordering::SeqCst);
        let owner = CertificateRenewal::new(config.clone(), None, None, pki.clock.clone()).unwrap();
        let observer = owner.tls();
        let stop = CancellationToken::new();
        let task = tokio::spawn(owner.run(stop.clone()));
        ca.event("issued").await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while observer.current().is_none() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        stop.cancel();
        task.await.unwrap();
        assert!(
            CertificateRenewal::new(config.clone(), None, None, pki.clock.clone())
                .unwrap()
                .tls()
                .current()
                .is_some()
        );
        // The persisted leaf expires in 90 minutes. Prefer whichever currently
        // valid identity lasts longer, including an operator's outage stop-gap.
        let shorter = Ca::at(rtk_types::Timestamp::from_millis(
            NOW.as_millis() - 29 * 86_400_000 + 3_600_000,
        ));
        let future = Ca::at(rtk_types::Timestamp::from_millis(
            NOW.as_millis() + 62 * 86_400_000,
        ));
        let later = rtk_types::Timestamp::from_millis(NOW.as_millis() + 2 * 3_600_000);
        for (at, bootstrap, expected) in [
            (
                NOW,
                Some(&shorter.identity),
                Some(NOW.as_millis() + 90 * 60_000),
            ),
            (
                NOW,
                Some(&pki.identity),
                Some(NOW.as_millis() + 29 * 86_400_000),
            ),
            (
                NOW,
                Some(&future.identity),
                Some(NOW.as_millis() + 90 * 60_000),
            ),
            (
                later,
                Some(&pki.identity),
                Some(NOW.as_millis() + 29 * 86_400_000),
            ),
            (later, None, None),
        ] {
            pki.clock.set(at);
            let owner = CertificateRenewal::new(config.clone(), bootstrap, None, pki.clock.clone())
                .unwrap();
            let rtk_net::tls::ServerTls::Managed(lifecycle) = owner.tls() else {
                unreachable!("renewal owns managed TLS");
            };
            assert_eq!(lifecycle.current().is_some(), expected.is_some());
            assert_eq!(
                lifecycle.renewal_failed().serving_current_until,
                expected.map(rtk_types::Timestamp::from_millis),
                "serving identity at {at:?} must be currently valid and expire last"
            );
        }
        ca.shutdown().await;
    }
}

#[tokio::test]
async fn invalid_acme_configuration_and_state_report_the_failed_condition() {
    let pki = Ca::new();
    let state = tempfile::tempdir().unwrap();
    let reserved = listener().await;
    let address = reserved.local_addr().unwrap();
    drop(reserved);
    let ca = acme_ca::AcmeCa::start(&pki, address, acme_ca::HOLD).await;
    let config = acme_ca::config(&ca, state.path(), address, &pki);
    let mut invalid = config.clone();
    invalid.domains.clear();
    assert_eq!(
        CertificateRenewal::new(invalid, None, None, pki.clock.clone())
            .err()
            .unwrap()
            .kind,
        rtk_net::ErrorKind::AcmeConfiguration
    );
    let mut invalid = config.clone();
    invalid.accept_terms = false;
    assert_eq!(
        CertificateRenewal::new(invalid, None, None, pki.clock.clone())
            .err()
            .unwrap()
            .kind,
        rtk_net::ErrorKind::AcmeConfiguration
    );
    let owner = CertificateRenewal::new(config.clone(), None, None, pki.clock.clone()).unwrap();
    assert_eq!(
        CertificateRenewal::new(config.clone(), None, None, pki.clock.clone())
            .err()
            .unwrap()
            .kind,
        rtk_net::ErrorKind::AcmeStateLocked
    );
    drop(owner);
    std::fs::write(config.state_dir.join("state.key"), [0; 3]).unwrap();
    assert_eq!(
        CertificateRenewal::new(config.clone(), None, None, pki.clock.clone())
            .err()
            .unwrap()
            .kind,
        rtk_net::ErrorKind::AcmeStateKey
    );
    std::fs::remove_file(config.state_dir.join("state.key")).unwrap();
    for name in ["identity", "account", "order"] {
        let path = config.state_dir.join(name);
        std::fs::write(&path, b"existing state").unwrap();
        for bootstrap in [None, Some(&pki.identity)] {
            assert_eq!(
                CertificateRenewal::new(config.clone(), bootstrap, None, pki.clock.clone())
                    .err()
                    .unwrap()
                    .kind,
                rtk_net::ErrorKind::AcmeState,
                "existing {name} without its state key must refuse startup"
            );
            assert!(!config.state_dir.join("state.key").exists());
            assert_eq!(std::fs::read(&path).unwrap(), b"existing state");
        }
        std::fs::remove_file(path).unwrap();
    }
    ca.shutdown().await;
}

async fn attempt_stopped(address: std::net::SocketAddr) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(listener) = tokio::net::TcpListener::bind(address).await {
                drop(listener);
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn failed_attempts_back_off_exponentially_up_to_one_hour() {
    let pki = Ca::new();
    let state = tempfile::tempdir().unwrap();
    let reserved = listener().await;
    let address = reserved.local_addr().unwrap();
    drop(reserved);
    let mut ca = acme_ca::AcmeCa::start(&pki, address, acme_ca::FAIL).await;
    let config = acme_ca::config(&ca, state.path(), address, &pki);
    let owner = CertificateRenewal::new(config, None, None, pki.clock.clone()).unwrap();
    let observer = owner.tls();
    let stop = CancellationToken::new();
    let task = tokio::spawn(owner.run(stop.clone()));
    ca.event("failed").await;
    for delay in [60, 120, 240, 480, 960, 1920, 3600, 3600] {
        attempt_stopped(address).await;
        let before = ca.orders.load(Ordering::SeqCst);
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(delay - 1)).await;
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        assert_eq!(ca.orders.load(Ordering::SeqCst), before, "backoff {delay}");
        // A failed attempt must not bind its listener during the backoff either.
        drop(tokio::net::TcpListener::bind(address).await.unwrap());
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::time::resume();
        ca.event("failed").await;
        assert_eq!(ca.orders.load(Ordering::SeqCst), before + 1);
    }
    attempt_stopped(address).await;
    ca.mode.store(acme_ca::SHORT_LIVED, Ordering::SeqCst);
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(3600)).await;
    tokio::time::resume();
    ca.event("issued").await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while observer.current().is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    attempt_stopped(address).await;
    // An hour after issuance, the short-lived replacement is due again.
    pki.clock.set(rtk_types::Timestamp::from_millis(
        NOW.as_millis() + 3_600_000,
    ));
    ca.mode.store(acme_ca::FAIL, Ordering::SeqCst);
    for _ in 0..2 {
        attempt_stopped(address).await;
        let before = ca.orders.load(Ordering::SeqCst);
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(59)).await;
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        assert_eq!(ca.orders.load(Ordering::SeqCst), before);
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::time::resume();
        ca.event("failed").await;
        assert_eq!(
            ca.orders.load(Ordering::SeqCst),
            before + 1,
            "success resets failure backoff to one minute"
        );
    }
    stop.cancel();
    task.await.unwrap();
    ca.shutdown().await;
}

#[tokio::test]
async fn challenge_listener_bounds_connections_headers_idle_time_and_attempt_duration() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let pki = Ca::new();
    let state = tempfile::tempdir().unwrap();
    let reserved = listener().await;
    let address = reserved.local_addr().unwrap();
    drop(reserved);
    let mut ca = acme_ca::AcmeCa::start(&pki, address, acme_ca::HOLD).await;
    let owner = CertificateRenewal::new(
        acme_ca::config(&ca, state.path(), address, &pki),
        None,
        None,
        pki.clock.clone(),
    )
    .unwrap();
    let stop = CancellationToken::new();
    let task = tokio::spawn(owner.run(stop.clone()));
    ca.event("challenged").await;
    let get = b"GET /.well-known/acme-challenge/probe-token HTTP/1.1\r\nHost: sink.test\r\n\r\n";
    let mut oversized = tokio::net::TcpStream::connect(address).await.unwrap();
    let mut header = get[..get.len() - 2].to_vec();
    header.resize(4096, b'x');
    oversized.write_all(&header).await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), oversized.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(
        response.starts_with(b"HTTP/1.1 404"),
        "a truncated oversized header cannot authorize a challenge"
    );
    let mut idle = Vec::new();
    for _ in 0..16 {
        let mut socket = tokio::net::TcpStream::connect(address).await.unwrap();
        socket.write_all(b"G").await.unwrap();
        idle.push(socket);
    }
    let mut queued = tokio::net::TcpStream::connect(address).await.unwrap();
    queued.write_all(get).await.unwrap();
    let mut response = Vec::new();
    assert!(
        tokio::time::timeout(
            Duration::from_millis(200),
            queued.read_to_end(&mut response)
        )
        .await
        .is_err(),
        "the seventeenth connection is queued"
    );
    tokio::time::timeout(Duration::from_secs(6), queued.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(response.starts_with(b"HTTP/1.1 200"));
    for mut socket in idle {
        let mut byte = [0];
        assert_eq!(
            socket.read(&mut byte).await.unwrap(),
            0,
            "idle connection was closed within five seconds"
        );
    }
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(120)).await;
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    drop(
        tokio::net::TcpListener::bind(address)
            .await
            .expect("the attempt budget closes the listener"),
    );
    tokio::time::resume();
    stop.cancel();
    task.await.unwrap();
    ca.shutdown().await;
}
