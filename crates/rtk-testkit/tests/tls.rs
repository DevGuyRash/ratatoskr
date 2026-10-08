//! Certificates from the test CA complete TLS 1.3 handshakes with clients that pin the CA.

use std::sync::Arc;

use rtk_testkit::TestCa;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// Serves one TLS connection with `server_ca`'s localhost certificate and echoes one byte;
/// returns the client's view of the handshake.
async fn handshake(server_ca: &TestCa, client_ca: &TestCa, name: &str) -> std::io::Result<u8> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let acceptor = TlsAcceptor::from(Arc::new(server_ca.issue_localhost().server_config()));
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await?;
        let mut tls = acceptor.accept(tcp).await?;
        let byte = tls.read_u8().await?;
        tls.write_u8(byte).await?;
        tls.flush().await
    });

    let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
    let connector = TlsConnector::from(Arc::new(client_ca.client_config()));
    let server_name = ServerName::try_from(name.to_owned()).expect("server name");
    let mut tls = connector.connect(server_name, tcp).await?;
    assert_eq!(
        tls.get_ref().1.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    tls.write_u8(42).await?;
    let echoed = tls.read_u8().await?;
    server.abort();
    Ok(echoed)
}

#[tokio::test]
async fn issued_certificate_is_trusted_for_localhost_names_and_addresses() {
    let ca = TestCa::new();
    for name in ["localhost", "127.0.0.1"] {
        assert_eq!(handshake(&ca, &ca, name).await.expect(name), 42);
    }
}

#[tokio::test]
async fn client_pinning_another_ca_rejects_the_certificate() {
    let (server_ca, other_ca) = (TestCa::new(), TestCa::new());

    let error = handshake(&server_ca, &other_ca, "localhost")
        .await
        .expect_err("handshake must fail");

    assert!(
        error.to_string().contains("invalid peer certificate"),
        "unexpected error: {error}"
    );
}

#[tokio::test]
async fn certificate_does_not_cover_other_names() {
    let ca = TestCa::new();

    let error = handshake(&ca, &ca, "example.com")
        .await
        .expect_err("handshake must fail");

    assert!(
        error.to_string().contains("not valid for name"),
        "unexpected error: {error}"
    );
}

#[test]
fn pem_forms_are_available_for_processes_configured_by_file() {
    let ca = TestCa::new();
    let cert = ca.issue_localhost();

    assert!(ca.cert_pem().starts_with("-----BEGIN CERTIFICATE-----"));
    assert!(cert.cert_pem().starts_with("-----BEGIN CERTIFICATE-----"));
    assert!(
        cert.key_pem()
            .starts_with(concat!("-----BEGIN ", "PRIVATE KEY-----"))
    );
    assert_ne!(ca.cert_der(), cert.chain()[0]);
}
