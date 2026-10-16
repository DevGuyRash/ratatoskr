//! PRD §4.9/§5: the shipped gateway reloads a renewed TLS identity on new accepts.
#[path = "../../../rtk-net/tests/common/acme_ca.rs"]
mod acme_ca;
#[path = "../../../rtk-net/tests/common/mod.rs"]
mod common;
use std::{
    path::Path,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::io::AsyncWriteExt;

async fn try_connect(
    pki: &common::Ca,
    address: std::net::SocketAddr,
) -> std::io::Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(pki.root.clone()).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(
            "sink.test".try_into().unwrap(),
            tokio::net::TcpStream::connect(address).await.unwrap(),
        )
        .await
}
async fn connect(
    pki: &common::Ca,
    address: std::net::SocketAddr,
) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    try_connect(pki, address).await.unwrap()
}
pub async fn exercise(original: &super::GatewayConfig, config_file: &Path) {
    let pki = common::Ca::at(rtk_env::Clock::now(&rtk_env::SystemClock));
    let mut config = original.clone();
    config.origin = format!("https://sink.test:{}", config.listen.port());
    config.delegates.clear();
    config.links.clear();
    config.tls_certificate = config.state.join("renewal-bootstrap.crt");
    config.tls_key = config.state.join("renewal-bootstrap.key");
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["sink.test".into()]).unwrap();
    let at = rcgen::date_time_ymd(1970, 1, 1)
        + Duration::from_millis(rtk_env::Clock::now(pki.clock.as_ref()).as_millis());
    params.not_before = at - Duration::from_secs(61 * 86_400);
    params.not_after = at + Duration::from_secs(29 * 86_400);
    let cert = params.signed_by(&key, &pki.issuer).unwrap();
    std::fs::write(&config.tls_certificate, cert.pem()).unwrap();
    super::private(&config.tls_key, key.serialize_pem().as_bytes());
    let listener = common::listener().await;
    let challenge_address = listener.local_addr().unwrap();
    drop(listener);
    let mut ca = acme_ca::AcmeCa::start(&pki, challenge_address, acme_ca::HOLD).await;
    config.acme = Some(acme_ca::config(&ca, &config.state, challenge_address, &pki));
    super::json(config_file, &config);
    let child = super::start(config_file).await;
    let old = connect(&pki, config.listen).await;
    assert_eq!(
        old.get_ref().1.peer_certificates().unwrap()[0].as_ref(),
        cert.der().as_ref()
    );
    drop(old);
    ca.event("challenged").await;
    ca.mode.store(acme_ca::ISSUE, Ordering::SeqCst);
    ca.event("issued").await;
    let issued = ca.issued.lock().unwrap().clone();
    let mut current = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let tls = connect(&pki, config.listen).await;
            if tls.get_ref().1.peer_certificates().unwrap()[0].as_ref() == issued {
                break tls;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    current
        .write_all(
            format!(
                "GET / HTTP/1.1\r\nHost: sink.test:{}\r\nConnection: close\r\n\r\n",
                config.listen.port()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    assert!(super::raw_reply(current).await.starts_with("HTTP/1.1 200"));
    super::stop(child).await;
    // Initial issuance and restart recovery both withhold handshakes through an outage.
    for absent in [true, false] {
        config.acme.as_mut().unwrap().state_dir = config.state.join(if absent {
            "absent-acme"
        } else {
            "expired-acme"
        });
        if absent {
            std::fs::remove_file(&config.tls_certificate).unwrap();
        } else {
            let at = rcgen::date_time_ymd(1970, 1, 1)
                + Duration::from_millis(rtk_env::Clock::now(pki.clock.as_ref()).as_millis());
            params.not_before = at - Duration::from_secs(90 * 86_400);
            params.not_after = at - Duration::from_secs(86_400);
            std::fs::write(
                &config.tls_certificate,
                params.signed_by(&key, &pki.issuer).unwrap().pem(),
            )
            .unwrap();
        }
        ca.mode.store(acme_ca::FAIL, Ordering::SeqCst);
        super::json(config_file, &config);
        let child = super::start(config_file).await;
        ca.event("failed").await;
        assert!(try_connect(&pki, config.listen).await.is_err());
        super::stop(child).await;
        ca.mode.store(acme_ca::ISSUE, Ordering::SeqCst);
        let child = super::start(config_file).await;
        ca.event("issued").await;
        let tls = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Ok(tls) = try_connect(&pki, config.listen).await {
                    break tls;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        drop(tls);
        super::stop(child).await;
    }
    ca.shutdown().await;
    super::json(config_file, original);
}
