//! Gateway custody on a second machine (PRD §17.5, §25 B2/F2).
use rtk_net::tls::{SpkiPin, TlsIdentity, TrustRoots};
use rtk_sdk::services::{custodian, custody::Conformance, identity::HostMark};
use rtk_types::CustodianClass;

pub struct Remote {
    _files: tempfile::TempDir,
    pub peer: custodian::Custodian,
    pub creator: custodian::Custodian,
    pub config: custodian::RemoteConfig,
    pub entry: rtk_kt::KtEntry,
    pub unmarked: std::sync::Arc<std::sync::atomic::AtomicBool>,
    hold: std::sync::Arc<std::sync::Mutex<Option<Hold>>>,
    stop: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<custodian::Result<()>>,
}

/// Says that a call arrived, and waits before it is answered.
type Hold = (
    tokio::sync::oneshot::Sender<()>,
    std::sync::mpsc::Receiver<()>,
);

impl Remote {
    /// The next call waits at the custodian until the sender is used or dropped.
    pub fn hold_next(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    ) {
        let (entered, arrived) = tokio::sync::oneshot::channel();
        let (release, released) = std::sync::mpsc::channel();
        *self.hold.lock().unwrap() = Some((entered, released));
        (arrived, release)
    }

    pub async fn start(
        pki: &super::sdk::Pki,
        endpoint: &rtk_sdk::Endpoint,
        network: custodian::NetworkConfig,
    ) -> Self {
        let files = rtk_testkit::private_tempdir().unwrap();
        let sender = super::group::creator(pki, files.path());
        let creator = custodian::Custodian::open(sender).await.unwrap();
        let peer = custodian::Custodian::open(custodian::CustodianConfig {
            store: custodian::StoreConfig::Sqlite(files.path().join("custody.db")),
            network: Some(network),
            conformance: custodian::ConformanceInput {
                issued_at: pki.now(),
                build_digest: [7; 32],
                constructions: vec!["remote-use-api".into()],
                facts: Conformance {
                    claimed: CustodianClass::Sc1,
                    signed_build_statement: true,
                    kt_digest_bound: true,
                    every_construction_listed: true,
                    reproducible_harness_pass: true,
                    pinned_vendor_attestation: false,
                    key_build_binding: false,
                    attested_until: None,
                },
            },
            reviewed_adapters: [custodian::adapter::review_identity("github-actions")].into(),
            ..super::group::creator(pki, files.path())
        })
        .await
        .unwrap();
        peer.pin_feed(pki.broker.verifying_key()).unwrap();
        let identity = peer.identity();
        let digest = peer.statement().unwrap().statement.digest().unwrap();
        endpoint
            .certify_custodian(
                identity.custodian_key,
                identity.statement_key,
                vec![],
                CustodianClass::Sc1,
                digest,
            )
            .await
            .unwrap();
        let entry = endpoint.kt_entry(None, 1).await.unwrap().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ca = rtk_testkit::TestCa::new();
        let client = ca.issue_client("gateway.test");
        let server = ca.issue_localhost();
        let pin = SpkiPin::from_certificate(&server.chain()[0]).unwrap();
        let hex = data_encoding::HEXLOWER;
        let config = custodian::RemoteConfig {
            endpoint: format!("https://{addr}"),
            addresses: vec![addr.ip()],
            ca: files.path().join("ca.der"),
            bridge: false,
            ownership: Some(
                custodian::Ownership::sign(
                    custodian::Placement::at(
                        SpkiPin::from_certificate(&client.chain()[0]).unwrap().0,
                        identity.statement_key,
                        |id| HostMark::new(id, Some(b"second machine"), None),
                    )
                    .unwrap(),
                    ["fixture-a".into(), "fixture-b".into()],
                    &rtk_crypto::SigningKey::generate(
                        &mut rtk_crypto::OsRng,
                        rtk_crypto::KeyClass::OrgRoot,
                    ),
                )
                .unwrap()
                .encode()
                .unwrap(),
            ),
            client_certificate: files.path().join("client.der"),
            client_key: files.path().join("client.key"),
            spki: vec![hex.encode(&pin.0), hex.encode(&[17; 32])],
            custodian_key: hex.encode(&identity.custodian_key.to_bytes()),
            statement_key: hex.encode(&identity.statement_key.to_bytes()),
        };
        super::private(&config.ca, ca.cert_der().as_ref());
        super::private(&config.client_certificate, client.chain()[0].as_ref());
        super::private(&config.client_key, client.key_der().secret_der());
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let unmarked = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let missing = unmarked.clone();
        let hold = std::sync::Arc::new(std::sync::Mutex::new(None::<Hold>));
        let held = hold.clone();
        let task = tokio::spawn(custodian::remote::serve_remote(
            peer.clone(),
            listener,
            TlsIdentity::from_pkcs8(
                server.chain(),
                zeroize::Zeroizing::new(server.key_der().secret_der().to_vec()),
            )
            .unwrap(),
            TrustRoots::Private(vec![ca.cert_der()]),
            vec![SpkiPin::from_certificate(&client.chain()[0]).unwrap()],
            // The other machine is represented by independent marks, never by a class switch.
            move |name| {
                let unmarked = missing.load(std::sync::atomic::Ordering::Acquire);
                let next = held.lock().unwrap().take();
                if let Some((entered, released)) = next {
                    let _ = entered.send(());
                    let _ = tokio::task::block_in_place(|| released.recv_timeout(super::WAIT));
                }
                if unmarked {
                    HostMark::new(name, None, None)
                } else {
                    HostMark::new(name, Some(b"second machine"), Some(b"second boot"))
                }
            },
            async {
                let _ = stopped.await;
            },
        ));
        Self {
            unmarked,
            hold,
            _files: files,
            peer,
            creator,
            config,
            entry,
            stop,
            task,
        }
    }
    pub async fn close(self) {
        self.stop.send(()).unwrap();
        self.task.await.unwrap().unwrap();
    }
}
