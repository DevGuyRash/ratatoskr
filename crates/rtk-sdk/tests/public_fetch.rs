//! PRD §5/A4: native configuration verification, registration, disclosure and sticky suspension.
#![cfg(feature = "ohttp")]
#[path = "../../rtk-net/tests/common/mod.rs"]
mod common;
#[path = "common/public_fetch.rs"]
mod inputs;
use common::*;
use rtk_net::{
    Destination, HttpRequest, Limits,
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

fn request() -> HttpRequest {
    HttpRequest::new(
        http::Method::GET,
        Destination::parse("https://sink.test/r").unwrap(),
        Zeroizing::new(Vec::new()),
    )
}
#[tokio::test]
async fn native_fetch_verifies_its_inputs_before_io_and_preserves_daily_suspension_across_restart()
{
    let pki = Ca::new();
    let state = tempfile::tempdir().unwrap();
    let listener = listener().await;
    let relay_url = format!("https://{}/relay", listener.local_addr().unwrap());
    let gateway_url = "https://sink.test/v1/ohttp";
    let origin = rtk_net::Origin::parse("https://sink.test").unwrap();
    let gateway = Gateway::new(
        UtcDay::at(NOW),
        origin.clone(),
        GatewaySeed::from_storage(Zeroizing::new([31; 32])),
    )
    .unwrap();
    let operator = inputs::operator([7; 32], gateway_url, gateway.configuration(), NOW);
    let good = inputs::proof(operator, gateway.configuration(), &relay_url, NOW);
    let mut settings = inputs::install(
        state.path(),
        origin.as_str(),
        inputs::signer(70, rtk_crypto::KeyClass::Broker).verifying_key(),
        &good,
        &pki.issuer.pem(),
    );
    let stop = tokio_util::sync::CancellationToken::new();
    let received = Arc::new(AtomicUsize::new(0));
    let server = {
        let stop = stop.clone();
        let count = received.clone();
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
                    let (request, response) =
                        gateway.decapsulate_public_request(&body, NOW).unwrap();
                    assert_eq!(request.destination.url(), "https://sink.test/r");
                    let body = response
                        .encapsulate(http::StatusCode::OK, b"public instruction page")
                        .unwrap();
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
    late.publication = late.current.clone();
    inputs::refresh(state.path(), &late);
    assert!(
        fetcher
            .send(request(), Limits::default(), |_| panic!("late publication"))
            .await
            .is_err()
    );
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
                    gateway: gateway_url.into(),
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
        UtcDay::at(NOW),
        origin,
        GatewaySeed::from_storage(Zeroizing::new([32; 32])),
    )
    .unwrap();
    let changed = inputs::proof(
        inputs::operator([7; 32], gateway_url, second.configuration(), NOW),
        second.configuration(),
        &good.release_relays[0].endpoint,
        NOW,
    );
    inputs::refresh(state.path(), &changed);
    let before = received.load(Ordering::SeqCst);
    assert_eq!(
        fetcher
            .send(request(), Limits::default(), |_| panic!(
                "conflicting configuration"
            ))
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::PolicyDenied
    );
    inputs::refresh(state.path(), &good);
    assert_eq!(
        client()
            .send(request(), Limits::default(), |_| panic!(
                "restart must remember suspension"
            ))
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(received.load(Ordering::SeqCst), before);

    // A signed, included revocation remains sticky even if its accompanying current
    // checkpoint is unusable. Replaying yesterday's still-fresh proof cannot undo it.
    let revoked_state = tempfile::tempdir().unwrap();
    inputs::install(
        revoked_state.path(),
        "https://sink.test",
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
        NOW,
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
            .send(request(), Limits::default(), |_| panic!(
                "revoked configuration"
            ))
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::PolicyDenied
    );
    inputs::refresh(revoked_state.path(), &good);
    assert_eq!(
        revoked_client()
            .send(request(), Limits::default(), |_| panic!(
                "revocation survives restart"
            ))
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(received.load(Ordering::SeqCst), before);
    stop.cancel();
    server.await.unwrap();
}
