//! PRD §4.9/§5: certificate renewal failure, live replacement and restart through
//! the actual standalone broker and daemon broker role, with a real ACME/TLS CA.
#![cfg(unix)]
#[path = "../../rtk-net/tests/common/acme_ca.rs"]
mod acme_ca;
#[path = "../../rtk-net/tests/common/mod.rs"]
mod common;
mod support;

use rtk_env::Clock;
use std::{
    path::Path,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::io::AsyncWriteExt;

fn broker_config(
    state: &Path,
    pki: &common::Ca,
    acme: Option<&rtk_net::renewal::AcmeConfig>,
) -> std::path::PathBuf {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params =
        rcgen::CertificateParams::new(vec!["sink.test".into(), "127.0.0.1".into()]).unwrap();
    params.not_before = rcgen::date_time_ymd(2026, 1, 1);
    params.not_after = rcgen::date_time_ymd(2027, 1, 1);
    let cert = params.signed_by(&key, &pki.issuer).unwrap();
    std::fs::write(state.join("cert.pem"), cert.pem()).unwrap();
    support::private(&state.join("key.pem"), key.serialize_pem().as_bytes());
    let text = format!(
        r#"
[server]
listen = "127.0.0.1:0"
tls_cert = "cert.pem"
tls_key = "key.pem"
[state]
dir = {:?}
[store]
backend = "sqlite"
path = "primary.db"
[journal.authority]
backend = "sqlite"
path = "authority.db"
[journal.evidence]
backend = "sqlite"
path = "evidence.db"
[operator]
operator = "network test operator"
jurisdiction = "US"
client_ip_retention = "none"
session_log_retention = "none"
audit_log_retention = "none"
delivery_record_retention = "none"
link_webhook_log_retention = "none"
join_request_retention = "none"
call_metadata_retention = "none"
at_rest_encryption = "test volume"
legal_demand_policy = "published"
transparency_report_cadence = "yearly"
[limits]
compute_threads = 1
handshake_timeout_ms = 120000
"#,
        state.to_str().unwrap(),
    );
    let text = match acme {
        Some(acme) => format!("{text}\n[acme]\n{}", toml::to_string(acme).unwrap()),
        None => text,
    };
    let path = state.join("broker.toml");
    std::fs::write(&path, text).unwrap();
    rtk_broker::BrokerConfig::load(&path).unwrap();
    path
}

async fn connect(
    pki: &common::Ca,
    address: std::net::SocketAddr,
) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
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
        .unwrap()
}

async fn page(stream: &mut tokio_rustls::client::TlsStream<tokio::net::TcpStream>) {
    stream
        .write_all(b"GET /r HTTP/1.1\r\nHost: sink.test\r\n\r\n")
        .await
        .unwrap();
    let (headers, body) = common::try_read_http(stream).await.unwrap();
    assert!(headers.starts_with("HTTP/1.1 200"));
    assert!(
        String::from_utf8(body)
            .unwrap()
            .contains("Open this locator with Ratatoskr")
    );
}

async fn spawn(
    config: &Path,
    captures: &Path,
    daemon_role: bool,
) -> (support::Process, std::net::SocketAddr) {
    if !daemon_role {
        let (process, address, _) = support::Process::broker(config, captures, None, false).await;
        return (process, address);
    }
    let binary = support::binary("rtkd", "rtkd").await;
    let mut command = std::process::Command::new(binary);
    command.args(["broker", "--config"]).arg(config).env_clear();
    let mut process = support::Process::spawn(command, captures, "daemon-broker");
    let address = rtk_broker::BrokerConfig::load(config)
        .unwrap()
        .server
        .listen;
    assert_ne!(address.port(), 0);
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            assert!(
                process.child.try_wait().unwrap().is_none(),
                "daemon broker startup: {}",
                String::from_utf8_lossy(&process.stderr())
            );
            if tokio::net::TcpStream::connect(address).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    (process, address)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shipped_servers_keep_valid_tls_after_a_renewal_alert_then_swap_and_restore() {
    for daemon_role in [false, true] {
        let state = tempfile::tempdir().unwrap();
        let pki = common::Ca::new();
        // This independent test certificate spans Jan 2026--Jan 2027. The shipped
        // runtime is past September, the hand-worked two-thirds renewal boundary.
        assert!(rtk_env::SystemClock.now() > rtk_types::Timestamp::from_millis(1_788_220_800_000));
        let challenge = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let challenge_address = challenge.local_addr().unwrap();
        drop(challenge);
        let mut ca = acme_ca::AcmeCa::start(
            &pki,
            challenge_address,
            if daemon_role {
                acme_ca::HOLD
            } else {
                acme_ca::FAIL
            },
        )
        .await;
        let acme = acme_ca::config(&ca, state.path(), challenge_address, &pki);
        let config = broker_config(state.path(), &pki, Some(&acme));
        if daemon_role {
            let reserved = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = reserved.local_addr().unwrap();
            let text = std::fs::read_to_string(&config).unwrap().replace(
                "listen = \"127.0.0.1:0\"",
                &format!("listen = \"{address}\""),
            );
            std::fs::write(&config, text).unwrap();
            drop(reserved);
        }
        let (mut process, mut address) = spawn(&config, state.path(), daemon_role).await;
        let mut existing = connect(&pki, address).await;
        let original = existing.get_ref().1.peer_certificates().unwrap()[0].to_vec();
        page(&mut existing).await;
        if !daemon_role {
            ca.event("failed").await;
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if String::from_utf8_lossy(&process.stderr())
                        .contains("certificate renewal failed")
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            let current = connect(&pki, address).await;
            assert_eq!(
                current.get_ref().1.peer_certificates().unwrap()[0].as_ref(),
                original
            );
            assert_eq!(
                ca.orders.load(Ordering::SeqCst),
                1,
                "renewals have one bounded owner and a retry delay"
            );
            ca.mode.store(acme_ca::WRONG_NAME, Ordering::SeqCst);
            ca.event("issued").await;
            tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    if String::from_utf8_lossy(&process.stderr())
                        .contains("InvalidTlsConfiguration")
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            let current = connect(&pki, address).await;
            assert_eq!(
                current.get_ref().1.peer_certificates().unwrap()[0].as_ref(),
                original,
                "an unusable issued identity must not replace the valid certificate"
            );
            ca.mode.store(acme_ca::HOLD, Ordering::SeqCst);
            process.signal(nix::sys::signal::Signal::SIGINT);
            assert!(process.wait().await.success());
            drop(process);
            drop(existing);
            (process, address) = spawn(&config, state.path(), daemon_role).await;
            existing = connect(&pki, address).await;
            ca.event("challenged").await;
            ca.mode.store(acme_ca::ISSUE, Ordering::SeqCst);
            assert_eq!(
                ca.orders.load(Ordering::SeqCst),
                3,
                "a terminal bad certificate is retried with a fresh order after restart"
            );
        }
        if daemon_role {
            ca.event("challenged").await;
            ca.mode.store(acme_ca::ISSUE, Ordering::SeqCst);
        }
        ca.event("issued").await;
        let replacement = ca.issued.lock().unwrap().clone();
        assert_ne!(replacement, original);
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let current = connect(&pki, address).await;
                if current.get_ref().1.peer_certificates().unwrap()[0].as_ref() == replacement {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        // A pre-renewal TLS session still serves through the same HTTP handler.
        page(&mut existing).await;
        process.signal(nix::sys::signal::Signal::SIGINT);
        assert!(process.wait().await.success());
        drop(process);
        drop(existing);
        let bound = tokio::net::TcpListener::bind(challenge_address)
            .await
            .unwrap();
        drop(bound);
        let orders = ca.orders.load(Ordering::SeqCst);
        let (mut process, address) = spawn(&config, state.path(), daemon_role).await;
        let current = connect(&pki, address).await;
        assert_eq!(
            current.get_ref().1.peer_certificates().unwrap()[0].as_ref(),
            replacement
        );
        assert_eq!(
            ca.orders.load(Ordering::SeqCst),
            orders,
            "restart restores the installed identity before serving"
        );
        process.signal(nix::sys::signal::Signal::SIGINT);
        assert!(process.wait().await.success());
        ca.shutdown().await;
    }
}
