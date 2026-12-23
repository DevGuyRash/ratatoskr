//! Install from an independent HTTPS channel through the shipped binary (PRD §7.8).
#![cfg(unix)]
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_env::Clock;
use rtk_kt::*;
use rtk_types::DurationMs;
use rtkd_core::release::{ReleaseConfiguration, ReleasePackage};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
#[cfg(target_os = "linux")]
#[path = "support/user_service.rs"]
mod user_service;

fn key(seed: u8, class: KeyClass) -> SigningKey {
    SigningKey::generate(&mut SeededRng::from_seed([seed; 32]), class)
}
fn witness(seed: u8) -> WitnessRecord {
    let name = format!("release-w{seed}");
    let declaration = key(seed, KeyClass::Witness);
    WitnessRecord {
        name: name.clone(),
        public_key: TransparencySigningKey::from_seed(name, NoteRole::Witness, &[seed; 32])
            .unwrap()
            .public_key(),
        declared_operator: format!("operator-{seed}"),
        declared_infrastructure: format!("infra-{seed}"),
        cosigning_endpoint: format!("https://w{seed}.example"),
        independence: IndependenceStatement {
            controlling_entity: format!("operator-{seed}"),
            administrators: vec![format!("admin-{seed}")],
            hosting_account: format!("account-{seed}"),
            state_backend: format!("state-{seed}"),
            infrastructure: vec![format!("infra-{seed}")],
        },
        declaration_key: declaration.verifying_key(),
        declaration_signature: None,
    }
    .sign_declaration(&declaration)
    .unwrap()
}
fn package(
    log: &mut RecordLog<MemoryStore>,
    version: u64,
    bytes: &[u8],
    previous: Option<&LogHead>,
) -> ReleasePackage {
    let now = rtk_env::SystemClock.now();
    let artifact = ReleaseArtifact {
        version,
        digest: rtk_crypto::sha256(bytes),
    };
    let leaf = ReleaseLogLeaf {
        artifact: artifact.clone(),
        logged_at: now,
    }
    .encode()
    .unwrap();
    let index = log.append(leaf.clone()).unwrap();
    let log_key =
        TransparencySigningKey::from_seed("release-log", NoteRole::Log, &[9; 32]).unwrap();
    let mut checkpoint = log.checkpoint(&log_key).unwrap();
    for seed in [1, 2] {
        let key = TransparencySigningKey::from_seed(
            format!("release-w{seed}"),
            NoteRole::Witness,
            &[seed; 32],
        )
        .unwrap();
        let sig = Cosignature::sign(&key, &checkpoint, now)
            .unwrap()
            .to_note_signature(&key.public_key());
        checkpoint = checkpoint.with_signature(sig).unwrap();
    }
    ReleasePackage {
        update: ReleaseUpdate {
            signatures: vec![
                sign_release(&key(7, KeyClass::ReleaseSigner), &artifact).unwrap(),
                sign_release(&key(8, KeyClass::ReleaseSigner), &artifact).unwrap(),
            ],
            artifact,
            log_leaf: leaf,
            log_index: index,
            inclusion_proof: log.inclusion(index).unwrap(),
            checkpoint,
            consistency_proof: previous
                .map_or_else(Vec::new, |head| log.consistency(head).unwrap()),
            downgrade: None,
        },
        rotations: vec![],
        artifact: bytes.to_vec(),
    }
}
/// An HTTPS channel of its own that serves whatever package it holds.
struct Channel {
    served: Arc<Mutex<Vec<u8>>>,
    configuration: ReleaseConfiguration,
    cancel: tokio_util::sync::CancellationToken,
    server: tokio::task::JoinHandle<()>,
}
impl Channel {
    async fn start(first: &ReleasePackage) -> Self {
        let served = Arc::new(Mutex::new(rtk_codec::to_vec(first).unwrap()));
        let ca = rtk_testkit::TestCa::new();
        let certificate = ca.issue_localhost();
        let identity = rtk_net::tls::TlsIdentity::from_pkcs8(
            certificate.chain(),
            zeroize::Zeroizing::new(certificate.key_der().secret_der().to_vec()),
        )
        .unwrap();
        let tls = tokio_rustls::TlsAcceptor::from(
            rtk_net::tls::server_config(&identity, None, Arc::new(rtk_env::SystemClock)).unwrap(),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let state = served.clone();
        let cancel = tokio_util::sync::CancellationToken::new();
        let shutdown = cancel.clone();
        let first_download = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let server = tokio::spawn(async move {
            let mut tasks = tokio::task::JoinSet::new();
            loop {
                tokio::select! { _=shutdown.cancelled()=>break, accepted=listener.accept()=>{
                    let (stream,_)=accepted.unwrap();let tls=tls.clone();let state=state.clone();let first_download=first_download.clone();
                    tasks.spawn(async move {
                        let stream=tokio::time::timeout(Duration::from_secs(5),tls.accept(stream)).await.unwrap().unwrap();
                        let service=hyper::service::service_fn(move |_:hyper::Request<hyper::body::Incoming>| {
                            let bytes=state.lock().unwrap().clone();
                            let slow=first_download.swap(false,std::sync::atomic::Ordering::SeqCst);
                            async move {
                                // A valid package may take longer than the ordinary 10-second HTTP budget.
                                if slow { tokio::time::sleep(Duration::from_secs(11)).await; }
                                Ok::<_,std::convert::Infallible>(hyper::Response::new(http_body_util::Full::new(bytes::Bytes::from(bytes))))
                            }
                        });
                        let _=hyper::server::conn::http1::Builder::new().serve_connection(hyper_util::rt::TokioIo::new(stream),service).await;
                    });
                }, Some(_)=tasks.join_next(),if !tasks.is_empty()=>{} }
            }
            tasks.shutdown().await;
        });
        let trust = ReleaseTrust {
            signers: ReleaseSignerSet::new(
                vec![
                    key(7, KeyClass::ReleaseSigner).verifying_key(),
                    key(8, KeyClass::ReleaseSigner).verifying_key(),
                ],
                2,
            )
            .unwrap(),
            witnesses: WitnessPolicy::new(2, vec![witness(1), witness(2)], witness(3).independence)
                .unwrap(),
            origin: "release.example/log".into(),
            log_key: TransparencySigningKey::from_seed("release-log", NoteRole::Log, &[9; 32])
                .unwrap()
                .public_key(),
            max_staleness: DurationMs::from_hours(1),
        };
        let configuration = ReleaseConfiguration {
            trust,
            installer_artifact: None,
            endpoint: format!("https://{address}/channel"),
            ca: vec![ca.cert_der().as_ref().to_vec()],
            addresses: vec![address.ip()],
        };
        Self {
            served,
            configuration,
            cancel,
            server,
        }
    }
    fn serve(&self, package: &ReleasePackage) {
        *self.served.lock().unwrap() = rtk_codec::to_vec(package).unwrap();
    }
    async fn stop(self) {
        self.cancel.cancel();
        self.server.await.unwrap();
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_installer_verifies_delivered_bytes_and_persisted_downgrade_authority() {
    let binary = tokio::task::spawn_blocking(|| rtk_testkit::bin_path("rtkd", "rtkd"))
        .await
        .unwrap();
    let directory = tempfile::tempdir().unwrap();
    let mut log = RecordLog::open("release.example/log".into(), MemoryStore::new()).unwrap();
    let first = package(&mut log, 2, b"signed native release two", None);
    let configuration = directory.path().join("channel.rce");
    let installed = directory.path().join("installed");
    let mut channel = Channel::start(&first).await;
    std::fs::write(
        &configuration,
        rtk_codec::to_vec(&channel.configuration).unwrap(),
    )
    .unwrap();
    let run = || {
        let mut cmd = tokio::process::Command::new(&binary);
        cmd.arg("release-update")
            .arg("--state-dir")
            .arg(directory.path().join("installer"))
            .arg("--channel")
            .arg(&configuration)
            .arg("--install")
            .arg(&installed);
        cmd
    };
    let accepted = run().output().await.unwrap();
    assert!(
        accepted.status.success(),
        "{}",
        String::from_utf8_lossy(&accepted.stderr)
    );
    assert_eq!(std::fs::read(&installed).unwrap(), first.artifact);
    let mut offered = package(
        &mut log,
        1,
        b"signed native release one",
        Some(first.update.checkpoint.head()),
    );
    channel.serve(&offered);
    assert!(!run().output().await.unwrap().status.success());
    assert_eq!(
        std::fs::read(&installed).unwrap(),
        first.artifact,
        "restart cannot forget the installed version"
    );
    offered.update.downgrade = Some(DowngradeStatement {
        from_version: 2,
        to_version: 1,
        digest: offered.update.artifact.digest,
        signatures: vec![
            sign_downgrade(
                &key(7, KeyClass::ReleaseSigner),
                2,
                &offered.update.artifact,
            )
            .unwrap(),
            sign_downgrade(
                &key(8, KeyClass::ReleaseSigner),
                2,
                &offered.update.artifact,
            )
            .unwrap(),
        ],
    });
    let mut substituted = offered.clone();
    substituted.artifact = b"different delivered bytes".to_vec();
    channel.serve(&substituted);
    assert!(!run().output().await.unwrap().status.success());
    assert_eq!(std::fs::read(&installed).unwrap(), first.artifact);
    channel.serve(&offered);
    let accepted = run().output().await.unwrap();
    assert!(
        accepted.status.success(),
        "{}",
        String::from_utf8_lossy(&accepted.stderr)
    );
    assert_eq!(std::fs::read(&installed).unwrap(), offered.artifact);
    // A separately installed native artifact already has a version, even with no updater DB.
    let installer = package(&mut log, 3, b"installer release three", None);
    let existing = directory.path().join("existing-installation");
    std::fs::write(&existing, &installer.artifact).unwrap();
    let fresh_state = directory.path().join("new-updater-state");
    let first_update = || {
        let mut cmd = tokio::process::Command::new(&binary);
        cmd.arg("release-update")
            .arg("--state-dir")
            .arg(&fresh_state)
            .arg("--channel")
            .arg(&configuration)
            .arg("--install")
            .arg(&existing);
        cmd
    };
    channel.serve(&first);
    assert!(
        !first_update().output().await.unwrap().status.success(),
        "unknown installed versions must fail closed"
    );
    assert_eq!(std::fs::read(&existing).unwrap(), installer.artifact);
    channel.configuration.installer_artifact = Some(installer.update.artifact);
    std::fs::write(
        &configuration,
        rtk_codec::to_vec(&channel.configuration).unwrap(),
    )
    .unwrap();
    assert!(
        !first_update().output().await.unwrap().status.success(),
        "a fresh updater cannot roll installer version three back to two"
    );
    assert_eq!(std::fs::read(&existing).unwrap(), installer.artifact);
    let newest = package(&mut log, 4, b"release four", None);
    channel.serve(&newest);
    let accepted = first_update().output().await.unwrap();
    assert!(
        accepted.status.success(),
        "{}",
        String::from_utf8_lossy(&accepted.stderr)
    );
    assert_eq!(std::fs::read(existing).unwrap(), newest.artifact);
    channel.stop().await;
}
