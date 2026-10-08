mod common;

use common::*;
use proptest::prelude::*;
use rtk_net::{Connection, Destination, Error, ErrorKind, Limits, Network, SendProgress};
use rtk_types::{DurationMs, HasOutcome, Outcome};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use tokio_rustls::TlsAcceptor;

async fn command(tcp: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n") {
        assert!(bytes.len() < 512);
        bytes.push(tcp.read_u8().await.unwrap());
    }
    bytes
}

async fn upgrade(tcp: &mut TcpStream, smtp: bool) {
    if smtp {
        tcp.write_all(b"220-mail.test\r\n220 ready\r\n")
            .await
            .unwrap();
        assert!(command(tcp).await.starts_with(b"EHLO ["));
        tcp.write_all(b"250-mail.test\r\n250-STARTTLS\r\n250 SIZE 1000\r\n")
            .await
            .unwrap();
        assert_eq!(command(tcp).await, b"STARTTLS\r\n");
        tcp.write_all(b"220 ready for TLS\r\n").await.unwrap();
    } else {
        tcp.write_all(b"* OK [CAPABILITY IMAP4rev1 STARTTLS] ready\r\n")
            .await
            .unwrap();
        assert_eq!(command(tcp).await, b"rtk0 STARTTLS\r\n");
        tcp.write_all(b"* OK begin upgrade\r\nrtk0 OK start TLS\r\n")
            .await
            .unwrap();
    }
}

async fn connect(
    net: &Network,
    target: Destination,
    limits: Limits,
    progress: SendProgress,
) -> Result<Connection, Error> {
    if target.protocol() == rtk_net::Protocol::Smtp {
        net.connect_smtp(target, limits, progress).await
    } else {
        net.connect_imap(target, limits, progress).await
    }
}

#[tokio::test]
async fn smtp_and_imap_upgrade_the_pinned_socket_before_any_application_write() {
    let ca = Ca::new();
    for scheme in ["smtp", "imap"] {
        let listener = listener().await;
        let target = destination(&listener, scheme, "/");
        let dns = FakeDns::loopback();
        let net = network(&ca, &[target.origin().clone()], dns.clone());
        let server = async {
            let (mut tcp, _) = listener.accept().await.unwrap();
            upgrade(&mut tcp, scheme == "smtp").await;
            let mut tls = TlsAcceptor::from(ca.server()).accept(tcp).await.unwrap();
            assert_eq!(
                tls.get_ref().1.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_3)
            );
            assert_eq!(tls.get_ref().1.server_name(), Some("sink.test"));
            let mut bytes = [0; 4];
            tls.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"late");
            tls.write_all(b"ack").await.unwrap();
            tls.shutdown().await.unwrap();
        };
        let client = async {
            let progress = SendProgress::default();
            let mut stream = connect(&net, target.clone(), Limits::default(), progress.clone())
                .await
                .unwrap();
            assert!(
                !progress.first_byte_written(),
                "upgrade negotiation is not an application effect"
            );
            assert_eq!(stream.internal_exception(), Some(target.origin()));
            assert_eq!(stream.peer_addr(), listener.local_addr().unwrap());
            if scheme == "smtp" {
                let expected = b"220-mail.test\r\n220 ready\r\n";
                let mut greeting = vec![0; expected.len()];
                stream.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting, expected);
            }
            stream.write_all(b"late").await.unwrap();
            let mut response = Vec::new();
            stream.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, b"ack");
            assert!(progress.first_byte_written());
            assert_eq!(dns.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        };
        tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(server, client);
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn starttls_stripping_negative_responses_and_malformed_replies_fail_closed() {
    for (scheme, reply) in [
        ("smtp", b"250 mail.test no extension\r\n".to_vec()),
        (
            "smtp",
            b"250-STARTTLS\r\n550 mismatched multiline status\r\n".to_vec(),
        ),
        ("smtp", b"250 STARTTLS\n".to_vec()),
        ("smtp", vec![b'x'; 513]),
        ("imap", b"rtk0 NO TLS not available\r\n".to_vec()),
        ("imap", b"wrongtag OK begin TLS\r\n".to_vec()),
        ("imap", b"* BYE closed\r\n".to_vec()),
        ("imap", b"* OK never finishing\r\n".repeat(1000)),
    ] {
        let ca = Ca::new();
        let listener = listener().await;
        let target = destination(&listener, scheme, "/");
        let net = network(&ca, &[target.origin().clone()], FakeDns::loopback());
        let server = async {
            let (mut tcp, _) = listener.accept().await.unwrap();
            tcp.write_all(if scheme == "smtp" {
                b"220 ready\r\n"
            } else {
                b"* OK ready\r\n"
            })
            .await
            .unwrap();
            let cmd = command(&mut tcp).await;
            if scheme == "smtp" {
                assert!(cmd.starts_with(b"EHLO ["));
            } else {
                assert_eq!(cmd, b"rtk0 STARTTLS\r\n");
            }
            let _ = tcp.write_all(&reply).await;
            let mut further = Vec::new();
            let _ = tcp.read_to_end(&mut further).await;
            assert!(
                further.is_empty(),
                "no fallback or authentication after refusal"
            );
        };
        let client = async {
            let error = connect(&net, target, Limits::default(), SendProgress::default())
                .await
                .err()
                .unwrap();
            assert_eq!(error.kind, ErrorKind::Tls);
            assert!(error.is_pre_send());
            assert_eq!(error.outcome(), Outcome::TargetUnavailable);
        };
        tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(server, client);
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn starttls_checks_certificates_and_negotiation_uses_the_connect_deadline() {
    for scheme in ["smtp", "imap"] {
        for stall in [false, true] {
            let ca = Ca::new();
            let listener = listener().await;
            let target = destination(&listener, scheme, "/");
            let net = network(&Ca::new(), &[target.origin().clone()], FakeDns::loopback());
            let server = async {
                let (mut tcp, _) = listener.accept().await.unwrap();
                if stall {
                    let mut bytes = Vec::new();
                    tcp.read_to_end(&mut bytes).await.unwrap();
                    assert!(bytes.is_empty());
                } else {
                    upgrade(&mut tcp, scheme == "smtp").await;
                    assert!(TlsAcceptor::from(ca.server()).accept(tcp).await.is_err());
                }
            };
            let client = async {
                let limits = Limits {
                    connect_tls: DurationMs::from_secs(1),
                    ..Limits::default()
                };
                let error = connect(&net, target, limits, SendProgress::default())
                    .await
                    .err()
                    .unwrap();
                assert_eq!(
                    error.kind,
                    if stall {
                        ErrorKind::Deadline
                    } else {
                        ErrorKind::Tls
                    }
                );
                assert!(error.is_pre_send());
                assert_eq!(error.outcome(), Outcome::TargetUnavailable);
            };
            tokio::time::timeout(Duration::from_secs(10), async {
                tokio::join!(server, client);
            })
            .await
            .unwrap();
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]
    #[test]
    fn hostile_cleartext_upgrade_replies_never_yield_a_connection(bytes in proptest::collection::vec(any::<u8>(), 0..20_000), smtp in any::<bool>()) {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
            let ca = Ca::new();
            let listener = listener().await;
            let target = destination(&listener, if smtp { "smtp" } else { "imap" }, "/");
            let net = network(&ca, &[target.origin().clone()], FakeDns::loopback());
            let server = async {
                let (mut tcp, _) = listener.accept().await.unwrap();
                let _ = tcp.write_all(&bytes).await;
                // EOF makes incomplete or accidental valid prefixes fail boundedly.
                let _ = tcp.shutdown().await;
            };
            let client = async {
                let error = connect(&net, target, Limits::default(), SendProgress::default()).await.err().unwrap();
                assert!(error.is_pre_send());
                assert_eq!(error.outcome(), Outcome::TargetUnavailable);
            };
            tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(server, client); }).await.unwrap();
        });
    }
}
