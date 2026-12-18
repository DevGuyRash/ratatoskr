mod common;

use common::*;
use rtk_net::{ErrorKind, Limits, SendProgress};
use rtk_types::{HasOutcome, Outcome};
#[cfg(target_os = "linux")]
use std::time::Duration;
#[cfg(target_os = "linux")]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(target_os = "linux")]
use tokio_rustls::TlsAcceptor;

#[cfg(target_os = "linux")]
#[tokio::test]
async fn selected_source_is_observed_by_https_mail_ssh_and_postgres_peers() {
    let ca = Ca::new();
    let source = "127.0.0.2".parse().unwrap();
    for scheme in ["https", "smtps", "imaps", "ssh", "postgresql"] {
        let listener = listener().await;
        let target = destination(&listener, scheme, "/");
        let net = network(&ca, &[target.origin().clone()], FakeDns::loopback())
            .with_source_address(source)
            .unwrap();
        let server = async {
            let (mut tcp, peer) = listener.accept().await.unwrap();
            assert_eq!(peer.ip(), source);
            if scheme == "ssh" {
                assert_eq!(tcp.read_u8().await.unwrap(), b'x');
                tcp.write_all(b"y").await.unwrap();
                tcp.shutdown().await.unwrap();
                return;
            }
            if scheme == "postgresql" {
                // PostgreSQL's SSLRequest: eight bytes, protocol request code 80877103.
                assert_eq!(tcp.read_u32().await.unwrap(), 8);
                assert_eq!(tcp.read_u32().await.unwrap(), 80_877_103);
                tcp.write_all(b"S").await.unwrap();
            }
            let mut tls = TlsAcceptor::from(ca.server()).accept(tcp).await.unwrap();
            assert_eq!(tls.read_u8().await.unwrap(), b'x');
            tls.write_all(b"y").await.unwrap();
            tls.shutdown().await.unwrap();
        };
        let client = async {
            let progress = SendProgress::default();
            let mut stream = match scheme {
                "https" => {
                    net.connect_https(target, Limits::default(), progress.clone())
                        .await
                }
                "smtps" => {
                    net.connect_smtp(target, Limits::default(), progress.clone())
                        .await
                }
                "ssh" => {
                    net.connect_ssh(target, Limits::default(), progress.clone())
                        .await
                }
                "postgresql" => {
                    net.connect_postgres(target, Limits::default(), progress.clone())
                        .await
                }
                _ => {
                    net.connect_imap(target, Limits::default(), progress.clone())
                        .await
                }
            }
            .unwrap();
            assert_eq!(stream.local_addr().unwrap().ip(), source);
            assert!(!progress.first_byte_written());
            stream.write_all(b"x").await.unwrap();
            assert!(progress.first_byte_written());
            assert_eq!(stream.read_u8().await.unwrap(), b'y');
        };
        tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(server, client);
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn source_binding_never_falls_back_and_all_dns_answers_still_must_pass_policy() {
    let ca = Ca::new();
    let listener = listener().await;
    let target = destination(&listener, "https", "/");
    for source in ["::1", "192.0.2.99"] {
        let net = network(&ca, &[target.origin().clone()], FakeDns::loopback())
            .with_source_address(source.parse().unwrap())
            .unwrap();
        let error = net
            .connect_https(target.clone(), Limits::default(), SendProgress::default())
            .await
            .err()
            .unwrap();
        assert_eq!(error.kind, ErrorKind::Connect);
        assert!(error.is_pre_send());
        assert_eq!(error.outcome(), Outcome::TargetUnavailable);
    }
    let net = network(
        &ca,
        &[target.origin().clone()],
        FakeDns::new(vec![vec![
            "127.0.0.1".parse().unwrap(),
            "fd00::1".parse().unwrap(),
        ]]),
    )
    .with_source_address("127.0.0.1".parse().unwrap())
    .unwrap();
    let error = net
        .connect_https(target, Limits::default(), SendProgress::default())
        .await
        .err()
        .unwrap();
    assert_eq!(error.kind, ErrorKind::AddressDenied);
    assert!(error.is_pre_send());
    for source in ["0.0.0.0", "::", "224.0.0.1", "ff02::1", "255.255.255.255"] {
        let error = network(&ca, &[], FakeDns::loopback())
            .with_source_address(source.parse().unwrap())
            .err()
            .unwrap();
        assert_eq!(error.outcome(), Outcome::Malformed);
    }
}
