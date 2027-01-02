//! PRD §5/A4: native configuration verification, registration, disclosure and sticky suspension.
#![cfg(feature = "ohttp")]
#[path = "../../rtk-net/tests/common/mod.rs"]
mod common;
#[path = "common/public_fetch.rs"]
mod inputs;
use common::*;
use rtk_net::{
    HttpRequest, Limits,
    fetch::FetchProtection,
    oblivious::{Gateway, GatewaySeed, UtcDay},
};
use rtk_sdk::public_fetch::{PublicFetcher, RelayPreference};
use rtk_types::{HasOutcome, Outcome};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use zeroize::Zeroizing;

#[tokio::test]
async fn native_fetch_verifies_its_inputs_before_io_and_preserves_daily_suspension_across_restart()
{
    let pki = Ca::new();
    let state = tempfile::tempdir().unwrap();
    let direct_listener = listener().await;
    let target = destination(&direct_listener, "https", "/r");
    let request = || {
        HttpRequest::new(
            http::Method::GET,
            target.clone(),
            Zeroizing::new(Vec::new()),
        )
    };
    let listener = listener().await;
    let relay_url = format!("https://{}/relay", listener.local_addr().unwrap());
    let gateway_url = format!("{}/v1/ohttp", target.origin().as_str());
    let origin = target.origin().clone();
    let gateway = Gateway::new(
        UtcDay::at(NOW),
        origin.clone(),
        GatewaySeed::from_storage(Zeroizing::new([31; 32])),
    )
    .unwrap();
    // AT-A4-04 also holds across UTC midnight with a 40-minute-old witnessed head.
    let now =
        rtk_types::Timestamp::from_millis(NOW.as_millis() / 86_400_000 * 86_400_000 + 600_000);
    pki.clock.set(now);
    let operator = inputs::operator([7; 32], &gateway_url, gateway.configuration(), now);
    let good = inputs::proof(
        operator,
        gateway.configuration(),
        &relay_url,
        rtk_types::Timestamp::from_millis(now.as_millis() - 2_400_000),
    );
    let mut settings = inputs::install(
        state.path(),
        origin.as_str(),
        inputs::signer(70, rtk_crypto::KeyClass::Broker).verifying_key(),
        &good,
        &pki.issuer.pem(),
    );
    let stop = tokio_util::sync::CancellationToken::new();
    let received = Arc::new(AtomicUsize::new(0));
    let relay_failed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let server = {
        let failed = relay_failed.clone();
        let stop = stop.clone();
        let count = received.clone();
        let target_url = target.url().to_owned();
        let acceptor = tokio_rustls::TlsAcceptor::from(pki.server());
        tokio::spawn(async move {
            loop {
                let socket = tokio::select! { () = stop.cancelled() => break, value = listener.accept() => value.unwrap().0 };
                let operation = async {
                    let Ok(mut tls) = acceptor.accept(socket).await else {
                        return;
                    };
                    let (_, body) = try_read_http(&mut tls).await.unwrap();
                    count.fetch_add(1, Ordering::SeqCst);
                    if failed.load(Ordering::SeqCst) {
                        let _ = try_write_http(&mut tls, 503, &[], b"unavailable").await;
                        return;
                    }
                    let (request, response) =
                        gateway.decapsulate_public_request(&body, now).unwrap();
                    let body = if request.destination.url().ends_with("/v1/kt/lookup") {
                        response
                            .encapsulate(
                                http::StatusCode::TOO_MANY_REQUESTS,
                                b"kt-lookup-relay-limit",
                            )
                            .unwrap()
                    } else {
                        assert_eq!(request.destination.url(), target_url);
                        response
                            .encapsulate(http::StatusCode::OK, b"public instruction page")
                            .unwrap()
                    };
                    let _ = try_write_http(
                        &mut tls,
                        200,
                        &[("content-type", "message/ohttp-res")],
                        &body,
                    )
                    .await;
                };
                tokio::select! { () = stop.cancelled() => break, () = operation => {} }
            }
        })
    };
    let network = network(&pki, std::slice::from_ref(&origin), FakeDns::loopback());
    let client =
        || PublicFetcher::new(network.clone(), state.path().to_owned(), pki.clock.clone()).unwrap();
    let fetcher = client();
    let result = fetcher
        .send(request(), Limits::default(), |_| {
            panic!("independent registered relay")
        })
        .await
        .unwrap();
    assert_eq!(result.response.body.as_slice(), b"public instruction page");
    assert_eq!(result.protection, FetchProtection::ObliviousConditional);
    let lookup = HttpRequest::new(
        http::Method::POST,
        destination(&direct_listener, "https", "/v1/kt/lookup"),
        Zeroizing::new(
            rtk_codec::to_vec(&rtk_kt::LookupIdentifier::Handle(
                "missing@example.test".into(),
            ))
            .unwrap(),
        ),
    );
    let limited = fetcher
        .send(lookup, Limits::default(), |_| panic!("no direct retry"))
        .await
        .err()
        .unwrap();
    assert_eq!(limited.outcome(), Outcome::Overloaded);
    assert!(
        limited
            .explanation()
            .unwrap()
            .contains("shared KT lookup limit")
    );
    relay_failed.store(true, Ordering::SeqCst);
    assert_eq!(
        fetcher
            .send(request(), Limits::default(), |_| panic!(
                "a failed relay never retries directly"
            ))
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::TargetUnavailable
    );
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_millis(100),
            direct_listener.accept()
        )
        .await
        .is_err(),
        "a failed relay never reaches the listening target origin"
    );
    relay_failed.store(false, Ordering::SeqCst);
    let count = received.load(Ordering::SeqCst);

    let mut forged = good.clone();
    forged.release_signatures.pop();
    inputs::refresh(state.path(), &forged);
    assert_eq!(
        fetcher
            .send(request(), Limits::default(), |_| panic!(
                "forged lists never authorize direct fallback"
            ))
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::SignatureInvalid
    );
    let mut forged = good.clone();
    forged.gateway_key_config[5] ^= 1;
    inputs::refresh(state.path(), &forged);
    assert_eq!(
        fetcher
            .send(request(), Limits::default(), |_| panic!(
                "forged gateway bytes"
            ))
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::SignatureInvalid
    );
    let mut late = good.clone();
    late = inputs::proof(
        late.operator.clone(),
        &late.gateway_key_config,
        &late.release_relays[0].endpoint,
        now,
    );
    late.publication = late.current.clone();
    inputs::refresh(state.path(), &late);
    let mut notices = 0;
    assert!(
        fetcher
            .send(request(), Limits::default(), |notice| {
                notices += 1;
                assert_eq!(notice.text(), "The host sees the fetch IP.");
                Err(rtk_net::Error::new(
                    rtk_net::ErrorKind::DirectFetchDisclosureRequired,
                ))
            })
            .await
            .is_err()
    );
    assert_eq!(notices, 1);
    assert_eq!(
        received.load(Ordering::SeqCst),
        count,
        "invalid public inputs cause no network request"
    );
    inputs::refresh(state.path(), &good);
    assert!(
        fetcher
            .send(request(), Limits::default(), |_| panic!(
                "a forged key must not poison the saved valid day"
            ))
            .await
            .is_ok()
    );

    let mut unregistered = good.clone();
    unregistered.registrations.clear();
    inputs::refresh(state.path(), &unregistered);
    let before = received.load(Ordering::SeqCst);
    let mut notices = 0;
    let error = fetcher
        .send(request(), Limits::default(), |notice| {
            notices += 1;
            assert_eq!(notice.text(), "The host sees the fetch IP.");
            Err(rtk_net::Error::new(
                rtk_net::ErrorKind::DirectFetchDisclosureRequired,
            ))
        })
        .await
        .err()
        .unwrap();
    assert_eq!(notices, 1);
    assert_eq!(error.outcome(), Outcome::PolicyDenied);
    assert_eq!(
        received.load(Ordering::SeqCst),
        before,
        "a signed list without a registration supplies no default relay"
    );
    inputs::refresh(state.path(), &good);
    settings.preference = RelayPreference::UserSet(relay_url);
    std::fs::write(
        state.path().join("public-fetch.rce"),
        rtk_codec::to_vec(&settings).unwrap(),
    )
    .unwrap();
    let mut disclosed = false;
    let result = fetcher
        .send(request(), Limits::default(), |notice| {
            disclosed = true;
            assert!(notice.text().starts_with("The host sees the fetch IP."));
            assert!(
                notice.text().contains("user-set"),
                "whoever reads it can tell a relay entered by hand from none"
            );
            Ok(notice.displayed())
        })
        .await
        .unwrap();
    assert!(disclosed);
    assert_eq!(
        result.protection,
        FetchProtection::UserSet,
        "hand-entry cannot inherit the signed list's oblivious label"
    );
    settings.preference = RelayPreference::Automatic;
    std::fs::write(
        state.path().join("public-fetch.rce"),
        rtk_codec::to_vec(&settings).unwrap(),
    )
    .unwrap();

    // A duplicate endpoint can be registered through the org list while its release
    // record is unregistered. Projection must never upgrade the selected declaration.
    let org = inputs::signer(93, rtk_crypto::KeyClass::OrgRoot);
    let registration_key = inputs::signer(94, rtk_crypto::KeyClass::Broker);
    settings.org_relay_key = Some(org.verifying_key());
    settings.preference = RelayPreference::Endpoint(good.release_relays[0].endpoint.clone());
    std::fs::write(
        state.path().join("public-fetch.rce"),
        rtk_codec::to_vec(&settings).unwrap(),
    )
    .unwrap();
    for shared_infrastructure in ["target-host", "target-infra"] {
        let mut duplicate = good.clone();
        let mut org_record = good.release_relays[0].clone();
        org_record.operator = Some("org relay operator".into());
        org_record.infrastructure = Some(shared_infrastructure.into());
        org_record.registration_key = registration_key.verifying_key();
        duplicate.org_relays = vec![org_record];
        duplicate.org_signature =
            Some(rtk_kt::sign_relay_list(&org, &duplicate.org_relays).unwrap());
        duplicate.registrations = vec![
            rtk_proto::Signed::sign(
                rtk_kt::RelayRegistration {
                    broker: [7; 32],
                    relay_endpoint: good.release_relays[0].endpoint.clone(),
                    gateway: gateway_url.clone(),
                },
                &registration_key,
            )
            .unwrap(),
        ];
        inputs::refresh(state.path(), &duplicate);
        let before = received.load(Ordering::SeqCst);
        let mut disclosed = false;
        let result = fetcher
            .send(request(), Limits::default(), |_| {
                disclosed = true;
                Err(rtk_net::Error::new(
                    rtk_net::ErrorKind::DirectFetchDisclosureRequired,
                ))
            })
            .await;
        assert!(
            disclosed,
            "matching-endpoint declarations cannot manufacture an oblivious label"
        );
        assert_eq!(result.err().unwrap().outcome(), Outcome::PolicyDenied);
        assert_eq!(received.load(Ordering::SeqCst), before);
    }
    settings.preference = RelayPreference::Automatic;
    std::fs::write(
        state.path().join("public-fetch.rce"),
        rtk_codec::to_vec(&settings).unwrap(),
    )
    .unwrap();
    inputs::refresh(state.path(), &good);

    let second = Gateway::new(
        UtcDay::at(now),
        origin,
        GatewaySeed::from_storage(Zeroizing::new([32; 32])),
    )
    .unwrap();
    let changed = inputs::proof(
        inputs::operator([7; 32], &gateway_url, second.configuration(), now),
        second.configuration(),
        &good.release_relays[0].endpoint,
        now,
    );
    inputs::refresh(state.path(), &changed);
    let before = received.load(Ordering::SeqCst);
    let mut notices = 0;
    assert_eq!(
        fetcher
            .send(request(), Limits::default(), |notice| {
                notices += 1;
                assert_eq!(notice.text(), "The host sees the fetch IP.");
                Err(rtk_net::Error::new(
                    rtk_net::ErrorKind::DirectFetchDisclosureRequired,
                ))
            })
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::PolicyDenied
    );
    inputs::refresh(state.path(), &good);
    assert_eq!(
        client()
            .send(request(), Limits::default(), |notice| {
                notices += 1;
                assert_eq!(notice.text(), "The host sees the fetch IP.");
                Err(rtk_net::Error::new(
                    rtk_net::ErrorKind::DirectFetchDisclosureRequired,
                ))
            })
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(received.load(Ordering::SeqCst), before);
    assert_eq!(notices, 2);

    // A signed, included revocation remains sticky even if its accompanying current
    // checkpoint is unusable. Replaying yesterday's still-fresh proof cannot undo it.
    let revoked_state = tempfile::tempdir().unwrap();
    inputs::install(
        revoked_state.path(),
        target.origin().as_str(),
        settings.operator_key,
        &good,
        &pki.issuer.pem(),
    );
    let mut statement = good.operator.statement.clone();
    statement.gateway_configs[0].revoked = true;
    let signed = rtk_kt::sign_operator_statement(
        statement,
        &inputs::signer(70, rtk_crypto::KeyClass::Broker),
    )
    .unwrap();
    let mut revoked = inputs::proof(
        signed,
        &good.gateway_key_config,
        &good.release_relays[0].endpoint,
        now,
    );
    revoked.current = good.current.clone();
    inputs::refresh(revoked_state.path(), &revoked);
    let revoked_client = || {
        PublicFetcher::new(
            network.clone(),
            revoked_state.path().to_owned(),
            pki.clock.clone(),
        )
        .unwrap()
    };
    assert_eq!(
        revoked_client()
            .send(request(), Limits::default(), |notice| {
                notices += 1;
                assert_eq!(notice.text(), "The host sees the fetch IP.");
                Err(rtk_net::Error::new(
                    rtk_net::ErrorKind::DirectFetchDisclosureRequired,
                ))
            })
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::PolicyDenied
    );
    inputs::refresh(revoked_state.path(), &good);
    assert_eq!(
        revoked_client()
            .send(request(), Limits::default(), |notice| {
                notices += 1;
                assert_eq!(notice.text(), "The host sees the fetch IP.");
                Err(rtk_net::Error::new(
                    rtk_net::ErrorKind::DirectFetchDisclosureRequired,
                ))
            })
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(received.load(Ordering::SeqCst), before);
    assert_eq!(notices, 4);
    stop.cancel();
    server.await.unwrap();
}

#[tokio::test]
async fn rejected_daily_configs_fetch_directly_only_after_one_notice() {
    let pki = Ca::new();
    let state = tempfile::tempdir().unwrap();
    let listener = listener().await;
    let target = destination(&listener, "https", "/r");
    let relay = format!("{}/relay", target.origin().as_str());
    let gateway_url = format!("{}/v1/ohttp", target.origin().as_str());
    let gateway = Gateway::new(
        UtcDay::at(NOW),
        target.origin().clone(),
        GatewaySeed::from_storage(Zeroizing::new([31; 32])),
    )
    .unwrap();
    let good = inputs::proof(
        inputs::operator([7; 32], &gateway_url, gateway.configuration(), NOW),
        gateway.configuration(),
        &relay,
        NOW,
    );
    inputs::install(
        state.path(),
        target.origin().as_str(),
        inputs::signer(70, rtk_crypto::KeyClass::Broker).verifying_key(),
        &good,
        &pki.issuer.pem(),
    );
    let acceptor = tokio_rustls::TlsAcceptor::from(pki.server());
    let stop = tokio_util::sync::CancellationToken::new();
    let received = Arc::new(AtomicUsize::new(0));
    let server = {
        let stop = stop.clone();
        let received = received.clone();
        tokio::spawn(async move {
            loop {
                let socket = tokio::select! { () = stop.cancelled() => break, value = listener.accept() => value.unwrap().0 };
                received.fetch_add(1, Ordering::SeqCst);
                let operation = async {
                    let mut tls = acceptor.accept(socket).await.unwrap();
                    let (headers, _) = read_http(&mut tls).await;
                    assert!(
                        headers.starts_with("GET /r "),
                        "no relay request on rejected config"
                    );
                    write_http(&mut tls, 200, &[], b"disclosed public page").await;
                };
                tokio::select! { () = stop.cancelled() => break, () = operation => {} }
            }
        })
    };
    let network = network(&pki, &[target.origin().clone()], FakeDns::loopback());
    let fetcher = PublicFetcher::new(network, state.path().to_owned(), pki.clock.clone()).unwrap();
    let mut late = good.clone();
    late.publication = late.current.clone();
    let other_log =
        rtk_kt::TransparencySigningKey::from_seed("other-log", rtk_kt::NoteRole::Log, &[7; 32])
            .unwrap();
    let mut forged_current = late.clone();
    forged_current.current =
        rtk_kt::CheckpointNote::sign(late.current.head().clone(), &other_log).unwrap();
    let mut malformed_consistency = late.clone();
    malformed_consistency.consistency = vec![1, 2, 3];
    let mut tampered_statement = late.clone();
    tampered_statement.operator.statement.jurisdiction = "ZZ".into();
    let mut tampered_inclusion = late.clone();
    tampered_inclusion.inclusion = vec![0; 32];
    for (name, proof, outcome) in [
        (
            "current log signature",
            forged_current,
            Outcome::SignatureInvalid,
        ),
        ("consistency", malformed_consistency, Outcome::Malformed),
        (
            "operator statement",
            tampered_statement,
            Outcome::SignatureInvalid,
        ),
        ("inclusion", tampered_inclusion, Outcome::SignatureInvalid),
    ] {
        inputs::refresh(state.path(), &proof);
        let mut notices = 0;
        let result = fetcher
            .send(
                HttpRequest::new(
                    http::Method::GET,
                    target.clone(),
                    Zeroizing::new(Vec::new()),
                ),
                Limits::default(),
                |notice| {
                    notices += 1;
                    Ok(notice.displayed())
                },
            )
            .await;
        assert_eq!(notices, 0, "forged {name} must refuse without disclosure");
        assert_eq!(
            received.load(Ordering::SeqCst),
            0,
            "forged {name} must not reach the target"
        );
        assert_eq!(result.err().unwrap().outcome(), outcome, "forged {name}");
    }
    let stale_at = rtk_types::Timestamp::from_millis(NOW.as_millis() - 7_200_000);
    let stale = inputs::proof(
        good.operator.clone(),
        gateway.configuration(),
        &relay,
        stale_at,
    );
    let yesterday = rtk_types::Timestamp::from_millis(NOW.as_millis() - 86_400_000);
    let old = inputs::proof(
        inputs::operator([7; 32], &gateway_url, gateway.configuration(), yesterday),
        gateway.configuration(),
        &relay,
        NOW,
    );
    for proof in [late, stale, old] {
        inputs::refresh(state.path(), &proof);
        let mut notices = 0;
        let response = fetcher
            .send(
                HttpRequest::new(
                    http::Method::GET,
                    target.clone(),
                    Zeroizing::new(Vec::new()),
                ),
                Limits::default(),
                |notice| {
                    notices += 1;
                    assert_eq!(notice.text(), "The host sees the fetch IP.");
                    Ok(notice.displayed())
                },
            )
            .await
            .unwrap();
        assert_eq!(notices, 1);
        assert_eq!(response.protection, FetchProtection::Direct);
        assert_eq!(response.response.body.as_slice(), b"disclosed public page");
    }
    assert_eq!(received.load(Ordering::SeqCst), 3);
    stop.cancel();
    server.await.unwrap();
}
