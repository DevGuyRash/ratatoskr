#![allow(dead_code)]
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use rtk_env::ManualClock;
use rtk_net::{
    Destination, Dns, InternalDestination, Network, NetworkPolicy, Origin,
    tls::{ClientTls, SpkiPins, TlsIdentity, TrustRoots},
};
use rtk_types::Timestamp;
use std::{io, sync::Arc};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
};
use zeroize::Zeroizing;

pub const NOW: Timestamp = Timestamp::from_millis(1_791_000_000_000);

pub struct Ca {
    pub issuer: Arc<CertifiedIssuer<'static, KeyPair>>,
    pub root: rustls::pki_types::CertificateDer<'static>,
    pub identity: TlsIdentity,
    pub clock: Arc<ManualClock>,
}
impl Ca {
    pub fn new() -> Self {
        Self::at(NOW)
    }
    pub fn at(now: Timestamp) -> Self {
        let mut params = CertificateParams::new(vec!["test root".to_owned()]).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca =
            Arc::new(CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap());
        let mut params = CertificateParams::new(vec![
            "sink.test".to_owned(),
            "relay.test".to_owned(),
            "gateway.test".to_owned(),
            "127.0.0.1".to_owned(),
        ])
        .unwrap();
        let at =
            rcgen::date_time_ymd(1970, 1, 1) + std::time::Duration::from_millis(now.as_millis());
        params.not_before = at - std::time::Duration::from_secs(61 * 86_400);
        params.not_after = at + std::time::Duration::from_secs(29 * 86_400);
        let key = KeyPair::generate().unwrap();
        let leaf = params.signed_by(&key, &ca).unwrap();
        Self {
            root: ca.der().clone(),
            identity: TlsIdentity::from_pkcs8(
                vec![leaf.der().clone()],
                Zeroizing::new(key.serialize_der()),
            )
            .unwrap(),
            clock: Arc::new(ManualClock::new(now)),
            issuer: ca,
        }
    }
    pub fn client(&self, pins: Option<SpkiPins>) -> ClientTls {
        ClientTls::new(
            TrustRoots::Private(vec![self.root.clone()]),
            pins,
            None,
            self.clock.clone(),
        )
        .unwrap()
    }
    pub fn server(&self) -> Arc<rustls::ServerConfig> {
        rtk_net::tls::server_config(&self.identity, None, self.clock.clone()).unwrap()
    }
}

#[allow(unused_imports)] // Also included by rtk-links tests that do not need DNS scripting.
pub use rtk_testkit::FakeDns;

pub async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}
pub fn destination(listener: &TcpListener, scheme: &str, path: &str) -> Destination {
    Destination::parse(&format!(
        "{scheme}://sink.test:{}{path}",
        listener.local_addr().unwrap().port()
    ))
    .unwrap()
}
pub fn policy(origins: &[Origin]) -> NetworkPolicy {
    let mut policy = NetworkPolicy::default();
    for origin in origins {
        let destination = Destination::parse(origin.as_str()).unwrap();
        policy
            .allowed_ports
            .insert((destination.protocol(), destination.port()));
        policy.internal_destinations.push(InternalDestination {
            origin: origin.clone(),
            addresses: ["127.0.0.1".parse().unwrap()].into(),
        });
    }
    policy
}
pub fn network(ca: &Ca, origins: &[Origin], dns: Arc<dyn Dns>) -> Network {
    Network::new(policy(origins), dns, ca.client(None))
}

pub async fn read_http(stream: &mut (impl AsyncRead + Unpin)) -> (String, Vec<u8>) {
    try_read_http(stream).await.unwrap()
}
pub async fn try_read_http(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<(String, Vec<u8>)> {
    let mut bytes = Vec::new();
    let end = loop {
        let b = stream.read_u8().await?;
        bytes.push(b);
        assert!(bytes.len() <= 32768);
        if bytes.ends_with(b"\r\n\r\n") {
            break bytes.len();
        }
    };
    let headers = String::from_utf8(bytes[..end].to_vec()).unwrap();
    let size = headers
        .lines()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .map(|value| value.trim().parse::<usize>().unwrap())
        })
        .unwrap_or(0);
    let mut body = vec![0; size];
    stream.read_exact(&mut body).await?;
    Ok((headers, body))
}
pub async fn write_http(
    stream: &mut (impl AsyncWrite + Unpin),
    status: u16,
    headers: &[(&str, &str)],
    body: &[u8],
) {
    try_write_http(stream, status, headers, body).await.unwrap();
}
pub async fn try_write_http(
    stream: &mut (impl AsyncWrite + Unpin),
    status: u16,
    headers: &[(&str, &str)],
    body: &[u8],
) -> io::Result<()> {
    let mut response = format!(
        "HTTP/1.1 {status} Result\r\ncontent-length: {}\r\nconnection: close\r\n",
        body.len()
    );
    for (name, value) in headers {
        response.push_str(&format!("{name}: {value}\r\n"));
    }
    response.push_str("\r\n");
    stream.write_all(response.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.shutdown().await
}
pub async fn joined<T>(task: tokio::task::JoinHandle<T>) -> T {
    tokio::time::timeout(std::time::Duration::from_secs(10), task)
        .await
        .unwrap()
        .unwrap()
}
