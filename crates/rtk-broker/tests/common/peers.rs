//! Federation fixtures: a CA whose certificates serve both ends of a mutually authenticated
//! peer link, broker sites (peer name, homed orgs, hosted handle domains, key seed, peer port,
//! certificate and stores), and a scripted peer that speaks the link protocol, so a test can
//! play a broker that misroutes, replays or stops reading.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use rtk_broker::BrokerKeys;
use rtk_broker::federation::{FederationSettings, Peer, PeerHello, PeerMessage};
use rtk_crypto::{KeyClass, OsRng, SigningKey, VerifyingKey};
use rtk_proto::{BrokerId, Signed};
use rtk_types::OrgId;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;

use super::{Env, Start, Stores, TestBroker, Tls, WAIT, now};

/// A CA for broker federation certificates.
pub struct PeerCa {
    issuer: CertifiedIssuer<'static, KeyPair>,
}

impl PeerCa {
    pub fn new() -> Self {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params
            .distinguished_name
            .push(DnType::CommonName, "Ratatoskr federation test CA");
        let key = KeyPair::generate().unwrap();
        Self {
            issuer: CertifiedIssuer::self_signed(params, key).unwrap(),
        }
    }

    /// The CA certificate peers pin.
    pub fn root(&self) -> CertificateDer<'static> {
        self.issuer.der().clone()
    }

    /// The CA certificate (PEM), for brokers configured through files.
    pub fn root_pem(&self) -> String {
        self.issuer.pem()
    }

    /// A certificate for `name`, good for TLS server and client authentication.
    pub fn issue(&self, name: &str) -> PeerCert {
        let mut params = CertificateParams::new(vec![name.to_owned()]).unwrap();
        params.distinguished_name.push(DnType::CommonName, name);
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        params.use_authority_key_identifier_extension = true;
        let key = KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        PeerCert {
            cert: cert.der().clone(),
            cert_pem: cert.pem(),
            key: key.serialize_der(),
            key_pem: key.serialize_pem(),
        }
    }
}

/// A peer certificate with its PKCS#8 key.
pub struct PeerCert {
    pub cert: CertificateDer<'static>,
    pub cert_pem: String,
    key: Vec<u8>,
    key_pem: String,
}

impl PeerCert {
    /// The private key (PKCS#8 PEM), for brokers configured through files.
    pub fn key_pem(&self) -> &str {
        &self.key_pem
    }

    /// The broker-side identity.
    pub fn identity(&self) -> rtk_net::tls::TlsIdentity {
        rtk_net::tls::TlsIdentity::from_pkcs8(
            vec![self.cert.clone()],
            zeroize::Zeroizing::new(self.key.clone()),
        )
        .unwrap()
    }
}

/// A TLS 1.3 client configuration trusting `root` and presenting `cert` (or no certificate).
pub fn client_config(
    cert: Option<&PeerCert>,
    root: CertificateDer<'static>,
) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(root).unwrap();
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots);
    match cert {
        Some(cert) => builder
            .with_client_auth_cert(
                vec![cert.cert.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key.clone())),
            )
            .unwrap(),
        None => builder.with_no_client_auth(),
    }
}

/// One broker of a federation.
pub struct Site {
    /// The DNS name its peer certificate is issued for.
    pub name: String,
    /// The orgs whose principals it homes.
    pub orgs: BTreeSet<OrgId>,
    /// The handle domains whose KT it hosts.
    pub domains: BTreeSet<String>,
    /// Its broker key seed.
    pub seed: [u8; 32],
    /// Its broker signing key's public half.
    pub key: VerifyingKey,
    /// Its peer port.
    pub port: u16,
    /// Its peer certificate.
    pub cert: PeerCert,
    /// Its stores.
    pub stores: Stores,
}

impl Site {
    /// The world's own broker (its stores and key seed), named `name`, homing `org` and
    /// hosting `domain`.
    pub fn main(env: &Env, ca: &PeerCa, name: &str, org: OrgId, domain: &str) -> Self {
        Self::with(ca, name, org, domain, env.seed, Stores::main(env))
    }

    /// Another broker with its own stores and key.
    pub async fn other(env: &Env, ca: &PeerCa, name: &str, org: OrgId, domain: &str) -> Self {
        let mut seed = [0u8; 32];
        rtk_crypto::rand_core::RngCore::fill_bytes(&mut OsRng, &mut seed);
        let label = name.split('.').next().unwrap_or(name);
        Self::with(ca, name, org, domain, seed, Stores::named(env, label).await)
    }

    fn with(
        ca: &PeerCa,
        name: &str,
        org: OrgId,
        domain: &str,
        seed: [u8; 32],
        stores: Stores,
    ) -> Self {
        Self {
            name: name.to_owned(),
            orgs: [org].into(),
            domains: [domain.to_owned()].into(),
            seed,
            key: BrokerKeys::from_seed(&seed, "rtk.broker.kt")
                .unwrap()
                .verifying_key(),
            port: rtk_testkit::free_port(),
            cert: ca.issue(name),
            stores,
        }
    }

    pub fn id(&self) -> BrokerId {
        BrokerId::from_key(&self.key)
    }

    pub fn address(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.port))
    }

    /// How another broker pins this one.
    pub fn as_peer(&self, ca: &PeerCa) -> Peer {
        Peer {
            key: self.key,
            name: self.name.clone(),
            address: self.address(),
            roots: vec![ca.root()],
            orgs: self.orgs.clone(),
            handle_domains: self.domains.clone(),
            kt: super::peer_kt(self.orgs.iter().copied()),
        }
    }

    /// Start this broker in `env`, peered with `peers`.
    pub async fn start(&self, env: &Env, peers: Vec<Peer>, options: Start) -> TestBroker {
        let settings = FederationSettings {
            listen: self.address(),
            identity: self.cert.identity(),
            peers,
        };
        env.start_with(&self.stores, self.seed, options, Some(settings))
            .await
    }

    /// Configure this same site as a real broker process, keeping its keys and stores.
    pub fn config(
        &self,
        env: &Env,
        ca: &PeerCa,
        peers: &[Peer],
        anchors: &[&rtk_broker::TrustAnchor],
        extra: &str,
    ) -> std::path::PathBuf {
        let state = env.path(&format!("{}-process", self.name));
        super::broker_directory(&state);
        super::private_file(&state.join("broker.seed"), &self.seed);
        super::private_file(&state.join("peer-key.pem"), self.cert.key_pem().as_bytes());
        std::fs::write(state.join("peer-cert.pem"), &self.cert.cert_pem).unwrap();
        std::fs::write(state.join("peer-ca.pem"), ca.root_pem()).unwrap();
        let mut section = format!(
            "{extra}\n[federation]\nlisten = \"{}\"\n\
             tls_cert = \"peer-cert.pem\"\ntls_key = \"peer-key.pem\"\n",
            self.address()
        );
        for (index, peer) in peers.iter().enumerate() {
            let kt = format!("peer-{index}-kt.rce");
            std::fs::write(state.join(&kt), rtk_codec::to_vec(&peer.kt).unwrap()).unwrap();
            section.push_str(&format!(
                "[[federation.peers]]\nkey = \"{}\"\nname = {:?}\n\
                 address = \"{}\"\nca = \"peer-ca.pem\"\n\
                 orgs = {:?}\nhandle_domains = {:?}\nkt = {kt:?}\n",
                data_encoding::HEXLOWER.encode(&peer.key.to_bytes()),
                peer.name,
                peer.address,
                peer.orgs
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>(),
                peer.handle_domains.iter().collect::<Vec<_>>(),
            ));
        }
        super::write_config_for(env, &state, &self.stores, anchors, &section)
    }
}

/// Wait until `broker` has a link to `peer`.
pub async fn wait_peered(broker: &TestBroker, peer: BrokerId) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while !broker.running.peered(peer) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the peer link came up"
        );
        tokio::task::yield_now().await;
    }
}

/// A TLS connection to `site`'s peer port trusting `root` and presenting `cert` (or none).
pub async fn peer_tls(
    site: &Site,
    root: CertificateDer<'static>,
    cert: Option<&PeerCert>,
    receive_buffer: Option<u32>,
) -> std::io::Result<Tls> {
    let socket = tokio::net::TcpSocket::new_v4()?;
    if let Some(size) = receive_buffer {
        socket.set_recv_buffer_size(size)?;
    }
    let tcp = socket.connect(site.address()).await?;
    let name = rustls::pki_types::ServerName::try_from(site.name.clone()).unwrap();
    tokio_rustls::TlsConnector::from(Arc::new(client_config(cert, root)))
        .connect(name, tcp)
        .await
}

/// Whether the WebSocket upgrade on `/v1/federation` over `tls` succeeds.
pub async fn upgrades(site: &Site, tls: Tls) -> Option<WebSocketStream<Tls>> {
    let url = format!("wss://{}:{}/v1/federation", site.name, site.port);
    tokio::time::timeout(WAIT, tokio_tungstenite::client_async(url, tls))
        .await
        .ok()?
        .ok()
        .map(|(ws, response)| {
            assert_eq!(
                response.headers()["strict-transport-security"],
                "max-age=31536000; includeSubDomains"
            );
            ws
        })
}

/// A scripted peer: it completes the mutual TLS handshake and the signed hello like a broker,
/// then sends and receives whatever the test says.
pub struct FakePeer {
    pub resumed: std::collections::BTreeMap<rtk_proto::Scope, (u64, rtk_proto::EntryHash)>,
    pub checkpoints: std::collections::BTreeMap<rtk_proto::Scope, (u64, rtk_proto::EntryHash)>,
    pub checkpoint_batches: usize,
    pub id: BrokerId,
    pub key: SigningKey,
    ws: WebSocketStream<Tls>,
    pending: std::collections::VecDeque<PeerMessage>,
}

impl FakePeer {
    /// A broker key whose ID sorts below `below`, so that broker waits for this peer to dial
    /// it rather than dialing.
    pub fn key_below(below: BrokerId) -> SigningKey {
        loop {
            let key = SigningKey::generate(&mut OsRng, KeyClass::Broker);
            if BrokerId::from_key(&key.verifying_key()) < below {
                return key;
            }
        }
    }

    /// Connect to `site`'s peer port presenting `cert`, sign the hello with `key` over the
    /// connection's exporter, and check the broker's hello. With `receive_buffer` the socket
    /// buffer is fixed small, so a peer that stops reading backs the broker's link up quickly.
    pub async fn connect(
        site: &Site,
        ca: &PeerCa,
        cert: &PeerCert,
        key: SigningKey,
        receive_buffer: Option<u32>,
    ) -> Self {
        Self::try_connect(site, ca, cert, key, receive_buffer)
            .await
            .expect("the broker answers the hello")
    }

    /// [`FakePeer::connect`]; `None` when the broker ends the link instead of answering the
    /// hello.
    pub async fn try_connect(
        site: &Site,
        ca: &PeerCa,
        cert: &PeerCert,
        key: SigningKey,
        receive_buffer: Option<u32>,
    ) -> Option<Self> {
        Self::handshake(
            site,
            ca,
            cert,
            key,
            receive_buffer,
            true,
            Default::default(),
        )
        .await
    }

    pub async fn connect_unsynced(
        site: &Site,
        ca: &PeerCa,
        cert: &PeerCert,
        key: SigningKey,
    ) -> Self {
        Self::handshake(site, ca, cert, key, None, false, Default::default())
            .await
            .unwrap()
    }

    pub async fn connect_resuming(
        site: &Site,
        ca: &PeerCa,
        cert: &PeerCert,
        key: SigningKey,
        positions: std::collections::BTreeMap<rtk_proto::Scope, (u64, rtk_proto::EntryHash)>,
    ) -> Self {
        Self::handshake(site, ca, cert, key, None, true, positions)
            .await
            .unwrap()
    }

    async fn handshake(
        site: &Site,
        ca: &PeerCa,
        cert: &PeerCert,
        key: SigningKey,
        receive_buffer: Option<u32>,
        synced: bool,
        positions: std::collections::BTreeMap<rtk_proto::Scope, (u64, rtk_proto::EntryHash)>,
    ) -> Option<Self> {
        let mut peer = Self::greet(site, ca, cert, key, receive_buffer, false).await?;
        peer.send(&PeerMessage::AuthorityResume { positions }).await;
        if !synced {
            return Some(peer);
        }
        peer.send(&PeerMessage::AuthoritySynced).await;
        peer.finish_sync().await?;
        Some(peer)
    }

    /// Stop after the authenticated hello, before ordinary replay or a recovery request.
    pub async fn greet(
        site: &Site,
        ca: &PeerCa,
        cert: &PeerCert,
        key: SigningKey,
        receive_buffer: Option<u32>,
        fetch: bool,
    ) -> Option<Self> {
        Self::greet_with(site, ca, cert, key, receive_buffer, fetch, Vec::new()).await
    }

    /// [`Self::greet`] and an ordinary link, showing `key_changes` in the hello.
    pub async fn connect_changed(
        site: &Site,
        ca: &PeerCa,
        cert: &PeerCert,
        key: SigningKey,
        key_changes: Vec<u8>,
    ) -> Option<Self> {
        let mut peer = Self::greet_with(site, ca, cert, key, None, false, key_changes).await?;
        let positions = Default::default();
        peer.send(&PeerMessage::AuthorityResume { positions }).await;
        peer.send(&PeerMessage::AuthoritySynced).await;
        peer.finish_sync().await?;
        Some(peer)
    }

    async fn greet_with(
        site: &Site,
        ca: &PeerCa,
        cert: &PeerCert,
        key: SigningKey,
        receive_buffer: Option<u32>,
        fetch: bool,
        key_changes: Vec<u8>,
    ) -> Option<Self> {
        let tls = peer_tls(site, ca.root(), Some(cert), receive_buffer)
            .await
            .unwrap();
        let mut exporter = [0u8; 32];
        tls.get_ref()
            .1
            .export_keying_material(&mut exporter, rtk_broker::EXPORTER_LABEL, None)
            .unwrap();
        let ws = upgrades(site, tls).await.expect("the peer upgrade");
        let id = BrokerId::from_key(&key.verifying_key());
        let mut peer = Self {
            id,
            key,
            ws,
            pending: Default::default(),
            resumed: Default::default(),
            checkpoints: Default::default(),
            checkpoint_batches: 0,
        };
        let hello = peer.hello_with(site.id(), exporter, key_changes);
        let hello = match hello {
            PeerMessage::Hello(signed) if fetch => PeerMessage::FetchJournals(signed),
            other => other,
        };
        peer.send(&hello).await;
        match peer.recv(WAIT).await? {
            PeerMessage::Hello(hello) => {
                let statement = hello.verify(&site.key).unwrap();
                assert_eq!(statement.to, id);
                assert_eq!(statement.exporter, exporter, "bound to this connection");
            }
            other => panic!("expected the broker's hello, got {other:?}"),
        }
        Some(peer)
    }

    pub async fn expect_resume(&mut self, within: Duration) {
        let frame = tokio::time::timeout(within, self.ws.next())
            .await
            .expect("resume deadline")
            .unwrap()
            .unwrap();
        let Message::Binary(bytes) = frame else {
            panic!("expected a binary resume")
        };
        assert!(matches!(
            PeerMessage::decode(&bytes).unwrap(),
            PeerMessage::AuthorityResume { .. }
        ));
    }

    /// Observe an actual disconnect, distinguishing it from a quiet socket.
    pub async fn expect_reset(&mut self, within: Duration) {
        tokio::time::timeout(within, async {
            while let Some(Ok(frame)) = self.ws.next().await {
                if let Message::Binary(bytes) = frame {
                    assert!(
                        matches!(
                            PeerMessage::decode(&bytes).unwrap(),
                            PeerMessage::Ping
                                | PeerMessage::AuthorityResume { .. }
                                | PeerMessage::AuthorityReady
                        ),
                        "traffic escaped before replay"
                    );
                }
            }
        })
        .await
        .expect("the broker left the link open");
    }

    /// Complete the §18.6 authority replay handshake before waiting for link readiness.
    pub async fn finish_sync(&mut self) -> Option<()> {
        loop {
            let frame = tokio::time::timeout(WAIT, self.ws.next())
                .await
                .expect("authority replay handshake")?
                .ok()?;
            let Message::Binary(bytes) = frame else {
                continue;
            };
            match PeerMessage::decode(&bytes).unwrap() {
                PeerMessage::AuthoritySynced => {
                    self.send(&PeerMessage::AuthorityReady).await;
                    break;
                }
                PeerMessage::AuthorityReady | PeerMessage::Ping => {}
                PeerMessage::AuthorityPosition { positions } => {
                    self.checkpoints.extend(positions);
                    self.checkpoint_batches += 1;
                }
                PeerMessage::AuthorityResume { positions } => {
                    self.resumed = positions;
                }
                message => self.pending.push_back(message),
            }
        }
        Some(())
    }

    /// This peer's signed hello to `to` over a connection with `exporter`.
    pub fn hello(&self, to: BrokerId, exporter: [u8; 32]) -> PeerMessage {
        self.hello_with(to, exporter, Vec::new())
    }

    fn hello_with(&self, to: BrokerId, exporter: [u8; 32], key_changes: Vec<u8>) -> PeerMessage {
        PeerMessage::Hello(
            Signed::sign(
                PeerHello {
                    from: self.id,
                    to,
                    exporter,
                    at: now(),
                    key_changes,
                },
                &self.key,
            )
            .unwrap(),
        )
    }

    pub async fn send(&mut self, message: &PeerMessage) {
        self.ws
            .send(Message::Binary(message.encode().unwrap().into()))
            .await
            .unwrap();
    }

    /// The next message other than a heartbeat within `wait`; `None` when none came or the link
    /// ended.
    pub async fn recv(&mut self, wait: Duration) -> Option<PeerMessage> {
        if let Some(message) = self.pending.pop_front() {
            return Some(message);
        }
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let message = tokio::time::timeout(remaining, self.ws.next())
                .await
                .ok()??
                .ok()?;
            match message {
                Message::Binary(bytes) => match PeerMessage::decode(&bytes).unwrap() {
                    PeerMessage::Ping => {}
                    PeerMessage::AuthoritySynced => {
                        self.send(&PeerMessage::AuthorityReady).await;
                    }
                    PeerMessage::AuthorityReady => {}
                    PeerMessage::AuthorityPosition { positions } => {
                        self.checkpoints.extend(positions);
                        self.checkpoint_batches += 1;
                    }
                    PeerMessage::AuthorityResume { positions } => {
                        self.resumed = positions;
                    }
                    message => return Some(message),
                },
                Message::Close(_) => return None,
                _ => {}
            }
        }
    }
}
