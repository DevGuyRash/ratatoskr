//! Install from an independent HTTPS channel through the shipped binary (PRD §7.8).
#![cfg(unix)]
#[path = "support/release.rs"]
mod support;
use rtk_crypto::KeyClass;
use rtk_kt::*;
use rtkd_core::release::{ReleaseConfiguration, ReleasePackage};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use support::{key, package, trust};
#[cfg(target_os = "linux")]
#[path = "support/user_service.rs"]
mod user_service;

/// An HTTPS channel of its own that serves whatever package it holds.
struct Channel {
    served: Arc<Mutex<Vec<u8>>>,
    configuration: ReleaseConfiguration,
    /// Until somebody asks for a package. That first download is slow.
    first_download: Arc<std::sync::atomic::AtomicBool>,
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
        let unasked = first_download.clone();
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
        let configuration = ReleaseConfiguration {
            trust: trust(),
            genesis: None,
            installer_artifact: None,
            endpoint: format!("https://{address}/channel"),
            ca: vec![ca.cert_der().as_ref().to_vec()],
            addresses: vec![address.ip()],
        };
        Self {
            served,
            configuration,
            first_download: unasked,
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
    let update = tokio::spawn(run().output());
    tokio::time::timeout(Duration::from_secs(60), async {
        while channel
            .first_download
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the first update asks for its package");
    // Two updates of one installation could put an older release over a newer one, so the second
    // is refused while the first is anywhere between its download and its end.
    let second = run().output().await.unwrap();
    let said = String::from_utf8_lossy(&second.stderr);
    assert!(
        !second.status.success() && said.contains("another update of this installation"),
        "{said}"
    );
    assert!(!installed.exists());
    let accepted = update.await.unwrap().unwrap();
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
                support::ORIGIN,
                0,
                2,
                &offered.update.artifact,
            )
            .unwrap(),
            sign_downgrade(
                &key(8, KeyClass::ReleaseSigner),
                support::ORIGIN,
                0,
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
    let interrupted = first_update()
        .env("RTK_FAILPOINTS", "release.accepted=crash")
        .output()
        .await
        .unwrap();
    assert!(!interrupted.status.success());
    assert_eq!(std::fs::read(&existing).unwrap(), installer.artifact);
    assert_eq!(
        ReleaseChannel::accepted_at(fresh_state.join("release.db")).unwrap(),
        Some(newest.update.artifact.clone())
    );
    let accepted = first_update().output().await.unwrap();
    assert!(
        accepted.status.success(),
        "{}",
        String::from_utf8_lossy(&accepted.stderr)
    );
    assert_eq!(std::fs::read(&existing).unwrap(), newest.artifact);
    // What somebody else put there since stays, also when the updater has a history.
    std::fs::write(&existing, b"written by hand").unwrap();
    let fifth = package(&mut log, 5, b"release five", None);
    channel.serve(&fifth);
    let refused = first_update().output().await.unwrap();
    assert!(!refused.status.success());
    assert_eq!(std::fs::read(&existing).unwrap(), b"written by hand");
    std::fs::remove_file(&existing).unwrap();
    assert!(first_update().output().await.unwrap().status.success());
    assert_eq!(std::fs::read(&existing).unwrap(), fifth.artifact);
    channel.stop().await;
}

/// §7.8, §7.11: a user install has two programs with a release line each. Updating the daemon with
/// the channel files of its package brings both.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_of_the_daemon_brings_the_cell_init_of_the_same_package() {
    let binary = tokio::task::spawn_blocking(|| rtk_testkit::bin_path("rtkd", "rtkd"))
        .await
        .unwrap();
    let mut log = RecordLog::open("release.example/log".into(), MemoryStore::new()).unwrap();
    let first = package(&mut log, 1, b"release one", None);
    let channel = Channel::start(&first).await;
    let directory = rtk_testkit::private_tempdir().unwrap();
    let channels = directory.path().join("channels");
    std::fs::create_dir(&channels).unwrap();
    // One served file stands for both lines.
    for line in ["rtkd", "rtk-cell-init"] {
        std::fs::write(
            channels.join(format!("{line}.rce")),
            rtk_codec::to_vec(&channel.configuration).unwrap(),
        )
        .unwrap();
    }
    let state = directory.path().join("state");
    let bin = state.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let update = || {
        rtkd(
            &binary,
            &[
                "release-update",
                "--state-dir",
                state.to_str().unwrap(),
                "--channel",
                channels.join("rtkd.rce").to_str().unwrap(),
                "--install",
                bin.join("rtkd").to_str().unwrap(),
            ],
        )
    };
    update().unwrap();
    assert_eq!(std::fs::read(bin.join("rtkd")).unwrap(), first.artifact);
    let second = package(&mut log, 2, b"release two", None);
    channel.serve(&second);
    let printed = String::from_utf8(update().unwrap()).unwrap();
    assert_eq!(printed.lines().count(), 2, "{printed}");
    for program in ["rtkd", "rtk-cell-init"] {
        assert_eq!(std::fs::read(bin.join(program)).unwrap(), second.artifact);
    }
    // One that cannot be replaced leaves both as they are.
    std::fs::write(bin.join("rtk-cell-init"), b"written by hand").unwrap();
    let third = package(&mut log, 3, b"release three", None);
    channel.serve(&third);
    assert!(update().is_err());
    assert_eq!(std::fs::read(bin.join("rtkd")).unwrap(), second.artifact);
    channel.stop().await;
}

/// Run `rtkd` and return what it printed, or the refusal.
fn rtkd(binary: &std::path::Path, arguments: &[&str]) -> Result<Vec<u8>, String> {
    let output = std::process::Command::new(binary)
        .args(arguments)
        .output()
        .unwrap();
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(String::from_utf8_lossy(&output.stderr).into_owned())
    }
}

/// §7.8 and §25 A2 as separate parties run them: each signer, the log's operator and each witness
/// has a state directory of its own, and only what the commands print passes between them.
#[test]
fn separate_signers_a_log_and_running_witnesses_publish_what_an_installation_accepts() {
    let binary = rtk_testkit::bin_path("rtkd", "rtkd");
    let room = tempfile::tempdir().unwrap();
    let path = |name: &str| room.path().join(name).to_str().unwrap().to_owned();
    let run = |arguments: &[&str]| rtkd(&binary, arguments);
    let save = |name: &str, arguments: &[&str]| {
        std::fs::write(path(name), run(arguments).unwrap()).unwrap();
        path(name)
    };
    let origin = "release.example/ratatoskr/test";

    for party in ["s1", "s2", "s3", "s4"] {
        save(
            &format!("{party}.key"),
            &["release", "signer-key", "--state-dir", &path(party)],
        );
    }
    // The log key exists only together with its copy, whose passphrase is shown once.
    let log_state = path("log");
    let key_of_log = ["release", "log-key", "--state-dir", &log_state, "--origin"];
    assert!(run(&[&key_of_log[..], &[origin]].concat()).is_err());
    let made = std::process::Command::new(&binary)
        .args([&key_of_log[..], &[origin, "--copy", &path("log.copy")]].concat())
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
    let passphrase = String::from_utf8(made.stderr).unwrap();
    let passphrase = passphrase.lines().last().unwrap().to_owned();
    let log_key = save("log.key", &[&key_of_log[..], &[origin]].concat());
    assert_eq!(std::fs::read(&log_key).unwrap(), made.stdout);
    // The same secret gives the next line another public key.
    let other_origin = "release.example/rtk-gateway/test";
    let other_key = save("other.key", &[&key_of_log[..], &[other_origin]].concat());
    assert_ne!(
        std::fs::read(&log_key).unwrap(),
        std::fs::read(&other_key).unwrap()
    );
    let ca = rtk_testkit::TestCa::new();
    let certificate = ca.issue_localhost();
    std::fs::write(path("ca.der"), ca.cert_der().as_ref()).unwrap();
    let mut chain = Vec::new();
    for (index, link) in certificate.chain().iter().enumerate() {
        chain.push(path(&format!("chain{index}.der")));
        std::fs::write(&chain[index], link.as_ref()).unwrap();
    }
    let facts = |name: &str| {
        serde_json::json!({
            "controlling_entity": name, "administrators": [format!("{name} admin")],
            "hosting_account": format!("{name} account"), "state_backend": format!("{name} state"),
            "infrastructure": [format!("{name} site")]
        })
    };
    std::fs::write(path("operator.json"), facts("log operator").to_string()).unwrap();

    let witness = |name: &str, logs: &[(&str, &str)]| {
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap().to_string();
        drop(socket);
        std::fs::write(
            path(&format!("{name}.declaration")),
            serde_json::json!({
                "name": name, "operator": name, "infrastructure": name,
                "endpoint": format!("https://{address}/witness"), "independence": facts(name)
            })
            .to_string(),
        )
        .unwrap();
        let state = path(name);
        let declaration = path(&format!("{name}.declaration"));
        let mut arguments = vec![
            "witness-configure",
            "--state-dir",
            &state,
            "--declaration",
            &declaration,
            "--listen",
            &address,
        ];
        for (origin, key) in logs {
            arguments.extend(["--log-origin", origin, "--log-key", key]);
        }
        for link in &chain {
            arguments.extend(["--certificate", link]);
        }
        let mistaken: Vec<&str> = arguments
            .iter()
            .map(|argument| match *argument {
                key if key == other_key => log_key.as_str(),
                other => other,
            })
            .collect();
        if mistaken != arguments {
            assert!(run(&mistaken).is_err(), "one key given for both lines");
        }
        save(&format!("{name}.record"), &arguments);
        let key = std::path::Path::new(&state).join("witness/tls-key.der");
        std::fs::write(&key, certificate.key_der().secret_der()).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        (
            Witness::start(&binary, &state, &address),
            format!("https://{address}=127.0.0.1"),
        )
    };
    let lines = [
        (origin, log_key.as_str()),
        (other_origin, other_key.as_str()),
    ];
    let (mut witnesses, addresses): (Vec<_>, Vec<_>) = ["w1", "w2"]
        .map(|name| witness(name, &lines))
        .into_iter()
        .unzip();

    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("https://{}/package.rce", server.local_addr().unwrap());
    let signers = save(
        "signers.json",
        &[
            "release",
            "signers",
            "--threshold",
            "2",
            "--signer",
            &path("s1.key"),
            "--signer",
            &path("s2.key"),
            "--signer",
            &path("s3.key"),
        ],
    );
    assert!(
        run(&[
            "release",
            "signers",
            "--threshold",
            "1",
            "--signer",
            &path("s1.key"),
            "--signer",
            &path("s2.key"),
        ])
        .is_err(),
        "no single person releases"
    );
    let channel = |origin: &str, key: &str, package: &str, output: &str| {
        run(&[
            "release",
            "channel",
            "--signers",
            &signers,
            "--origin",
            origin,
            "--log-key",
            key,
            "--witness",
            &path("w1.record"),
            "--witness",
            &path("w2.record"),
            "--operator",
            &path("operator.json"),
            "--endpoint",
            &endpoint,
            "--ca",
            &path("ca.der"),
            "--address",
            "127.0.0.1",
            "--package-version",
            package,
            "--output",
            output,
        ])
    };
    channel(origin, &log_key, "1", &path("channel.rce")).unwrap();
    channel(origin, &log_key, "3", &path("later.rce")).unwrap();
    channel(other_origin, &other_key, "1", &path("gateway.rce")).unwrap();
    assert!(channel(other_origin, &log_key, "1", &path("mistaken.rce")).is_err());
    // Two of four witnesses are no majority: two pairs could confirm two different logs.
    let four: Vec<String> = ["w3", "w4"]
        .iter()
        .map(|name| {
            let declaration = path(&format!("{name}.declaration"));
            let facts = serde_json::json!({
                "name": name, "operator": name, "infrastructure": name,
                "endpoint": format!("https://{name}.example/witness"), "independence": facts(name)
            });
            std::fs::write(&declaration, facts.to_string()).unwrap();
            save(
                &format!("{name}.record"),
                &[
                    "witness-configure",
                    "--state-dir",
                    &path(name),
                    "--declaration",
                    &declaration,
                    "--log-origin",
                    origin,
                    "--log-key",
                    &log_key,
                    "--listen",
                    "127.0.0.1:443",
                    "--certificate",
                    &chain[0],
                ],
            )
        })
        .collect();
    let with_four = |required: &str| {
        run(&[
            "release",
            "channel",
            "--signers",
            &signers,
            "--origin",
            origin,
            "--log-key",
            &log_key,
            "--witness",
            &path("w1.record"),
            "--witness",
            &path("w2.record"),
            "--witness",
            &four[0],
            "--witness",
            &four[1],
            "--required-witnesses",
            required,
            "--operator",
            &path("operator.json"),
            "--endpoint",
            &endpoint,
            "--ca",
            &path("ca.der"),
            "--output",
            &path("four.rce"),
        ])
    };
    assert!(with_four("2").is_err());
    with_four("3").unwrap();

    // A signer can see in a channel file whom it makes an installation trust.
    let shown = |channel: &str| {
        String::from_utf8(run(&["release", "show", "--channel", &path(channel)]).unwrap()).unwrap()
    };
    let words = shown("channel.rce");
    for party in ["s1", "s2", "s3"] {
        let key: rtk_crypto::VerifyingKey =
            serde_json::from_slice(&std::fs::read(path(&format!("{party}.key"))).unwrap()).unwrap();
        assert!(words.contains(&data_encoding::HEXLOWER.encode(&key.to_bytes())));
    }
    for part in [
        origin,
        &endpoint,
        "Signers: 2 of these 3",
        "\"w1\"",
        "\"w2\"",
    ] {
        assert!(words.contains(part), "{part}: {words}");
    }
    assert_ne!(words, shown("gateway.rce"));

    let sign_in = |party: &str, version: &str, channel: &str, signers: &str| {
        let bytes = format!("package bytes {version}");
        let list = serde_json::json!({"packages": [{
            "name": "ratatoskr", "file": format!("package{version}"),
            "version": version.parse::<u64>().unwrap(),
            "sha256": data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(bytes.as_bytes())),
        }]});
        std::fs::write(path(&format!("package{version}")), bytes).unwrap();
        std::fs::write(path("packages.json"), list.to_string()).unwrap();
        run(&[
            "release",
            "sign",
            "--state-dir",
            &path(party),
            "--channel",
            &path(channel),
            "--signers",
            signers,
            "--packages",
            &path("packages.json"),
            "--name",
            "ratatoskr",
        ])
        .map(|printed| {
            let file = path(&format!("{party}.sig{version}"));
            std::fs::write(&file, printed).unwrap();
            file
        })
    };
    let signers_in_force = std::cell::RefCell::new(signers.clone());
    let sign = |party: &str, version: &str| {
        sign_in(party, version, "channel.rce", &signers_in_force.borrow()).unwrap()
    };
    let publish = |extra: &[&str]| {
        let mut arguments = vec!["release", "publish"];
        let owned = [
            path("log"),
            path("channel.rce"),
            path("ca.der"),
            path("out"),
            addresses[0].clone(),
            addresses[1].clone(),
        ];
        for (flag, value) in [
            "--state-dir",
            "--channel",
            "--witness-ca",
            "--output",
            "--witness-address",
            "--witness-address",
        ]
        .into_iter()
        .zip(&owned)
        {
            arguments.extend([flag, value.as_str()]);
        }
        arguments.extend(extra);
        run(&arguments)
    };
    let release = |version: &str, parties: &[&str]| {
        let artifact = path(&format!("package{version}"));
        let signatures: Vec<String> = parties.iter().map(|party| sign(party, version)).collect();
        let mut extra = vec!["--artifact", artifact.as_str()];
        for signature in &signatures {
            extra.extend(["--signature", signature]);
        }
        publish(&extra)
    };

    assert!(publish(&[]).unwrap_err().contains("not-found"));
    for parties in [&["s1"][..], &["s1", "s1"]] {
        assert!(
            release("1", parties).is_err(),
            "{parties:?} are not two of the three signers"
        );
    }
    let publish_two = |first: &str, second: &str| {
        let artifact = path("package1");
        publish(&[
            "--artifact",
            &artifact,
            "--signature",
            first,
            "--signature",
            second,
        ])
    };
    // A stranger can sign only as a member of a set of their own.
    assert!(sign_in("s4", "1", "channel.rce", &signers).is_err());
    let own_set = save(
        "own.json",
        &[
            "release",
            "signers",
            "--threshold",
            "2",
            "--signer",
            &path("s1.key"),
            "--signer",
            &path("s4.key"),
        ],
    );
    let stranger = sign_in("s4", "1", "channel.rce", &own_set).unwrap();
    assert!(publish_two(&sign("s1", "1"), &stranger).is_err());
    // What both signed for another line is not a release of this one, though the log's operator
    // holds both logs.
    let gateway = [
        sign_in("s1", "1", "gateway.rce", &signers).unwrap(),
        sign_in("s2", "1", "gateway.rce", &signers).unwrap(),
    ];
    assert!(publish_two(&gateway[0], &gateway[1]).is_err());
    assert!(!std::path::Path::new(&path("out/package.rce")).exists());

    let log_size = |printed: Vec<u8>| {
        serde_json::from_slice::<serde_json::Value>(&printed).unwrap()["log_size"]
            .as_u64()
            .unwrap()
    };
    assert_eq!(
        log_size(release("1", &["s1", "s2"]).unwrap()),
        1,
        "refusals are not logged"
    );

    // A harness that two signers tested, listed on a line that releases nothing (§17.1, §25 E2).
    let harness = b"a tested harness";
    std::fs::write(path("harness"), harness).unwrap();
    let listing = rtk_adapters::pty::TierCListing {
        harness: "test-harness".into(),
        version: "1".into(),
        build_digest: rtk_crypto::sha256(harness),
        envelope: rtk_adapters::pty::TierCEnvelope::new("C", Vec::new()).unwrap(),
        idle_screen: rtk_adapters::pty::ScreenPattern::literal("READY").unwrap(),
        signed_at: rtk_env::Clock::now(&rtk_env::SystemClock),
    };
    std::fs::write(path("listing.json"), serde_json::to_vec(&listing).unwrap()).unwrap();
    let list = |party: &str, artifact: &str| {
        run(&[
            "release",
            "sign-listing",
            "--state-dir",
            &path(party),
            "--listing",
            &path("listing.json"),
            "--artifact",
            &path(artifact),
        ])
        .map(|printed| {
            let file = path(&format!("{party}.listing"));
            std::fs::write(&file, printed).unwrap();
            file
        })
    };
    assert!(list("s1", "package1").is_err(), "not the harness it names");
    let tested = ["s1", "s2"].map(|party| list(party, "harness").unwrap());
    let log_listing = |channel: &str, signatures: &[&str]| {
        let mut arguments: Vec<String> = [
            "release",
            "log-listing",
            "--state-dir",
            &path("log"),
            "--channel",
            &path(channel),
            "--witness-ca",
            &path("ca.der"),
            "--witness-address",
            &addresses[0],
            "--witness-address",
            &addresses[1],
            "--output",
            &path("listing.rce"),
        ]
        .map(str::to_owned)
        .into();
        for signature in signatures {
            arguments.extend(["--signature".to_owned(), (*signature).to_owned()]);
        }
        run(&arguments.iter().map(String::as_str).collect::<Vec<_>>())
    };
    assert!(
        log_listing("gateway.rce", &[&tested[0]]).is_err(),
        "one of two"
    );
    assert!(log_listing("gateway.rce", &[&tested[0], &tested[0]]).is_err());
    assert!(
        log_listing("channel.rce", &[&tested[0], &tested[1]]).is_err(),
        "the package's line keeps its release at the end"
    );
    assert!(!std::path::Path::new(&path("listing.rce")).exists());
    // Once more, and the witnesses only confirm the same entry again.
    for _ in 0..2 {
        log_listing("gateway.rce", &[&tested[0], &tested[1]]).unwrap();
        let record: rtkd_core::release::ListingRecord =
            rtk_codec::from_slice(&std::fs::read(path("listing.rce")).unwrap()).unwrap();
        let trust = rtk_codec::from_slice::<ReleaseConfiguration>(
            &std::fs::read(path("gateway.rce")).unwrap(),
        )
        .unwrap()
        .trust;
        assert_eq!(record.listing, listing);
        assert_eq!(record.release.log_index, 0);
        assert_eq!(record.release.checkpoint.head().size, 1);
        record
            .release
            .verify(
                &record.signers(&trust.signers).unwrap(),
                &trust.witnesses,
                rtk_env::Clock::now(&rtk_env::SystemClock),
                trust.max_staleness,
                &trust.origin,
                &trust.log_key,
            )
            .unwrap();
    }

    // An installation that fetches what is served, over HTTPS.
    let served = path("out/package.rce");
    let identity = rtk_net::tls::TlsIdentity::from_pkcs8(
        certificate.chain(),
        zeroize::Zeroizing::new(certificate.key_der().secret_der().to_vec()),
    )
    .unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.spawn(serve(server, identity, served));
    let update = |channel: &str, state: &str| {
        run(&[
            "release-update",
            "--state-dir",
            &path(state),
            "--channel",
            &path(channel),
            "--install",
            &path(&format!("{state}.package")),
        ])
        .map(|_| std::fs::read_to_string(path(&format!("{state}.package"))).unwrap())
    };
    assert_eq!(update("channel.rce", "home").unwrap(), "package bytes 1");
    assert!(
        update("later.rce", "newer").is_err(),
        "a package of version 3 accepts nothing older"
    );

    // The trust alone, which a system install pins, reads like the channel it belongs to.
    run(&[
        "release",
        "channel",
        "--signers",
        &signers,
        "--origin",
        origin,
        "--log-key",
        &log_key,
        "--witness",
        &path("w1.record"),
        "--witness",
        &path("w2.record"),
        "--operator",
        &path("operator.json"),
        "--endpoint",
        &endpoint,
        "--ca",
        &path("ca.der"),
        "--address",
        "127.0.0.1",
        "--package-version",
        "1",
        "--output",
        &path("again.rce"),
        "--trust-output",
        &path("trust.rce"),
    ])
    .unwrap();

    let packed = || -> ReleasePackage {
        rtk_codec::from_slice(&std::fs::read(path("out/package.rce")).unwrap()).unwrap()
    };
    let mut kept = vec![packed()];

    // Two releases later, the installation that skipped one still has its proof.
    assert_eq!(update("channel.rce", "victim").unwrap(), "package bytes 1");
    release("2", &["s2", "s3"]).unwrap();
    kept.push(packed());
    assert!(
        release("1", &["s1", "s2"]).is_err(),
        "an older release needs its downgrade"
    );
    assert_eq!(log_size(release("3", &["s1", "s3"]).unwrap()), 3);
    assert_eq!(
        log_size(publish(&[]).unwrap()),
        3,
        "witnessing again logs nothing"
    );
    assert_eq!(update("channel.rce", "home").unwrap(), "package bytes 3");
    assert_eq!(update("later.rce", "newer").unwrap(), "package bytes 3");
    let printed = run(&[
        "release-update",
        "--state-dir",
        &path("home"),
        "--channel",
        &path("channel.rce"),
        "--install",
        &path("home.package"),
    ])
    .unwrap();
    let printed: serde_json::Value = serde_json::from_slice(&printed).unwrap();
    assert_eq!(printed["version"], 3);
    assert_eq!(
        printed["evidence"]["witnesses"],
        serde_json::json!(["w1", "w2"])
    );
    assert_eq!(
        printed["evidence"]["signers"].as_array().map(Vec::len),
        Some(2)
    );

    // What a download server can try with everything it ever served. Release 2 under today's head,
    // to an installation that has not seen release 3:
    kept.push(packed());
    let genuine = std::fs::read(path("out/package.rce")).unwrap();
    let offer = |package: &ReleasePackage| {
        std::fs::write(path("out/package.rce"), rtk_codec::to_vec(package).unwrap()).unwrap();
    };
    let mut log = RecordLog::open(origin.into(), MemoryStore::new()).unwrap();
    for package in &kept {
        log.append(package.update.log_leaf.clone()).unwrap();
    }
    let mut replaced = kept[1].clone();
    replaced.update.checkpoint = kept[2].update.checkpoint.clone();
    replaced.update.inclusion_proof = log.inclusion(1).unwrap();
    replaced.consistency = kept[2].consistency.clone();
    offer(&replaced);
    assert!(update("channel.rce", "victim").is_err());
    // The installed release again, under a head that no witness vouches for:
    let mut unwitnessed = kept[2].clone();
    let note = unwitnessed.update.checkpoint.as_bytes().to_vec();
    let note = String::from_utf8(note).unwrap();
    let (text, signatures) = note.split_once("\n\n").unwrap();
    let own = signatures.lines().next().unwrap();
    unwitnessed.update.checkpoint =
        CheckpointNote::from_note(format!("{text}\n\n{own}\n").into_bytes()).unwrap();
    offer(&unwitnessed);
    assert!(update("channel.rce", "home").is_err());
    std::fs::write(path("out/package.rce"), genuine).unwrap();
    assert_eq!(update("channel.rce", "victim").unwrap(), "package bytes 3");

    let alone = run(&["release", "show", "--trust", &path("trust.rce")]).unwrap();
    let alone = String::from_utf8(alone).unwrap();
    assert!(shown("channel.rce").starts_with(&alone), "{alone}");
    let trust: rtk_kt::ReleaseTrust =
        rtk_codec::from_slice(&std::fs::read(path("trust.rce")).unwrap()).unwrap();
    assert_eq!(trust.origin, origin);

    // Two signers say that a proof of exactly this program lets it earn SC-2.
    let program = path("package3");
    let digest = |bytes: &[u8]| data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(bytes));
    let prove = |construction: &str, build: String| {
        let proof =
            serde_json::json!({"passed": true, "construction": construction, "build": build});
        std::fs::write(path("proof.json"), proof.to_string()).unwrap();
    };
    let conform = |party: &str, issued_at: Option<&str>| {
        let (state, proof) = (path(party), path("proof.json"));
        let mut arguments = vec![
            "release",
            "sign-conformance",
            "--state-dir",
            &state,
            "--program",
            &program,
            "--proof",
            &proof,
        ];
        if let Some(time) = issued_at {
            arguments.extend(["--issued-at", time, "--own-proof", &proof]);
        }
        run(&arguments).map(|printed| {
            std::fs::write(path(&format!("{party}.conformance")), &printed).unwrap();
            serde_json::from_slice::<serde_json::Value>(&printed).unwrap()
        })
    };
    prove("fixture", digest(b"another build"));
    assert!(conform("s1", None).is_err());
    prove("fixture", digest(b"package bytes 3"));
    let issued = conform("s1", None).unwrap()["conformance"]["issued_at"].to_string();
    let join = || {
        run(&[
            "release",
            "conformance",
            "--signature",
            &path("s1.conformance"),
            "--signature",
            &path("s2.conformance"),
            "--output",
            &path("conformance.rce"),
        ])
    };
    conform("s2", Some("1")).unwrap();
    assert!(join().is_err(), "the two statements differ");
    conform("s2", Some(&issued)).unwrap();
    join().unwrap();
    let record: rtk_sdk::installation::ConformanceRecord =
        rtk_codec::from_slice(&std::fs::read(path("conformance.rce")).unwrap()).unwrap();
    record
        .check(
            "fixture",
            rtk_crypto::sha256(b"package bytes 3"),
            &trust.signers,
        )
        .unwrap();

    // §17.5 "Linux, user install": one for ordinary installs travels with the release, also when it
    // is only witnessed again, and an update leaves it for the custodian. No other does.
    let joined = path("conformance.rce");
    let with_record = || publish(&["--conformance", &joined]);
    assert!(with_record().is_err(), "a record of another construction");
    assert!(packed().conformance.is_none());
    prove(rtk_custodian::CONFINEMENT, digest(b"package bytes 3"));
    let issued = conform("s1", None).unwrap()["conformance"]["issued_at"].to_string();
    conform("s2", Some(&issued)).unwrap();
    join().unwrap();
    with_record().unwrap();
    publish(&[]).unwrap();
    assert_eq!(update("channel.rce", "home").unwrap(), "package bytes 3");
    let kept = std::path::Path::new(&path("home")).join("conformance.rce");
    assert_eq!(
        std::fs::read(&kept).unwrap(),
        std::fs::read(&joined).unwrap()
    );

    // One signer is compromised: the two that stay replace it.
    let next = save(
        "next.json",
        &[
            "release",
            "signers",
            "--threshold",
            "2",
            "--signer",
            &path("s1.key"),
            "--signer",
            &path("s2.key"),
            "--signer",
            &path("s4.key"),
            "--replaces",
            &signers,
        ],
    );
    let rotations: Vec<String> = ["s1", "s2"]
        .iter()
        .map(|party| {
            save(
                &format!("{party}.rotation"),
                &[
                    "release",
                    "sign-rotation",
                    "--state-dir",
                    &path(party),
                    "--current",
                    &signers,
                    "--next",
                    &next,
                ],
            )
        })
        .collect();
    signers_in_force.replace(next.clone());
    let (package, first, second) = (path("package4"), sign("s2", "4"), sign("s4", "4"));
    let rotated = [
        "--artifact",
        &package,
        "--signature",
        &first,
        "--signature",
        &second,
        "--rotation",
        &rotations[0],
        "--rotation",
        &rotations[1],
    ];
    // Without a second witness nothing new is served, and the next run completes the release.
    witnesses.pop();
    assert!(publish(&rotated).is_err());
    assert_eq!(update("channel.rce", "home").unwrap(), "package bytes 3");
    let address = addresses[1]
        .trim_start_matches("https://")
        .trim_end_matches("=127.0.0.1");
    witnesses.push(Witness::start(&binary, &path("w2"), address));
    assert_eq!(log_size(publish(&[]).unwrap()), 4);
    assert_eq!(
        log_size(publish(&rotated).unwrap()),
        4,
        "repeating the interrupted command adds nothing"
    );
    assert_eq!(update("channel.rce", "home").unwrap(), "package bytes 4");

    // The log's machine dies. What is left is the copy of the key and one of the public log.
    std::fs::rename(path("log"), path("dead")).unwrap();
    let restore = |passphrase: &str| {
        use std::io::Write;
        let mut child = std::process::Command::new(&binary)
            .args(["release", "restore-log-key", "--state-dir", &path("log")])
            .args(["--copy", &path("log.copy")])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(child.stdin.take().unwrap(), "{passphrase}").unwrap();
        child.wait().unwrap().success()
    };
    assert!(!restore("not the passphrase"));
    assert!(restore(&passphrase));
    assert!(!restore(&passphrase), "it replaces no key");
    for line in std::fs::read_dir(path("dead/release-lines")).unwrap() {
        let line = line.unwrap();
        let copy = std::path::PathBuf::from(path("log/release-lines")).join(line.file_name());
        std::fs::create_dir_all(&copy).unwrap();
        for file in std::fs::read_dir(line.path()).unwrap() {
            let file = file.unwrap();
            std::fs::copy(file.path(), copy.join(file.file_name())).unwrap();
        }
    }
    assert_eq!(log_size(publish(&[]).unwrap()), 4);
    assert_eq!(update("channel.rce", "home").unwrap(), "package bytes 4");
    signers_in_force.replace(signers.clone());
    assert!(
        release("5", &["s2", "s3"]).is_err(),
        "a removed signer no longer counts, nor does the old set"
    );

    // The log key is stolen. A new witness has no history yet, so the existing
    // witnesses have to carry the change to the replacement log.
    assert_eq!(update("channel.rce", "offline").unwrap(), "package bytes 4");
    let before_theft = std::fs::read(path("out/package.rce")).unwrap();
    let new_origin = "release.example/ratatoskr/test/2";
    let new_key = save(
        "new-log.key",
        &[
            "release",
            "log-key",
            "--state-dir",
            &path("log2"),
            "--origin",
            new_origin,
            "--copy",
            &path("log2.copy"),
        ],
    );
    let (_w5, _) = witness("w5", &[(new_origin, &new_key)]);
    let make_channel = |origin: &str, key: &str, second: &str, output: &str| {
        run(&[
            "release",
            "channel",
            "--signers",
            &signers,
            "--origin",
            origin,
            "--log-key",
            key,
            "--witness",
            &path("w1.record"),
            "--witness",
            &path(second),
            "--operator",
            &path("operator.json"),
            "--endpoint",
            &endpoint,
            "--ca",
            &path("ca.der"),
            "--address",
            "127.0.0.1",
            "--package-version",
            "5",
            "--output",
            &path(output),
        ])
        .unwrap();
    };
    make_channel(new_origin, &new_key, "w5.record", "unreviewed.rce");
    assert!(
        run(&[
            "release",
            "sign-trust",
            "--state-dir",
            &path("s1"),
            "--current",
            &path("channel.rce"),
            "--next",
            &path("unreviewed.rce"),
            "--signers",
            &next,
        ])
        .is_err()
    );
    make_channel(new_origin, &new_key, "w2.record", "new.rce");
    let sign_change = |party: &str, signers: &str, current: &str, next_channel: &str| {
        save(
            &format!("{party}-{next_channel}.trust"),
            &[
                "release",
                "sign-trust",
                "--state-dir",
                &path(party),
                "--current",
                &path(current),
                "--next",
                &path(next_channel),
                "--signers",
                signers,
            ],
        )
    };
    let agree = |party: &str, signers: &str| sign_change(party, signers, "channel.rce", "new.rce");
    let change_trust = |signatures: &[&str], previous: Option<&str>| {
        let (state, ca) = (path("log2"), path("ca.der"));
        let mut arguments = vec!["release", "change-trust", "--state-dir", &state];
        arguments.extend(["--witness-ca", &ca]);
        for address in &addresses {
            arguments.extend(["--witness-address", address]);
        }
        for signature in signatures {
            arguments.extend(["--signature", signature]);
        }
        if let Some(previous) = previous {
            arguments.extend(["--previous-state-dir", previous]);
        }
        run(&arguments)
    };
    let (one, four_agrees) = (agree("s1", &next), agree("s4", &next));
    let removed = agree("s3", &signers);
    let (one, four_agrees, removed) = (one.as_str(), four_agrees.as_str(), removed.as_str());
    let old_log = path("log");
    assert!(
        change_trust(&[one, four_agrees], None)
            .unwrap_err()
            .contains("the log that is given up")
    );
    for signatures in [&[one][..], &[one, one], &[one, removed]] {
        assert!(
            change_trust(signatures, Some(&old_log)).is_err(),
            "{signatures:?} are not two of the signers in force"
        );
    }
    // Both witnesses of the list that is replaced have to confirm it.
    witnesses.pop();
    assert!(change_trust(&[one, four_agrees], Some(&old_log)).is_err());
    witnesses.push(Witness::start(&binary, &path("w2"), address));
    change_trust(&[one, four_agrees], Some(&old_log)).unwrap();

    let publish_new = |file: &str, extra: &[&str]| {
        let (state, channel, ca, out) = (path("log2"), path(file), path("ca.der"), path("out"));
        let mut arguments = vec!["release", "publish", "--state-dir", &state];
        arguments.extend(["--channel", &channel, "--witness-ca", &ca, "--output", &out]);
        for address in [&addresses[0], &addresses[1]] {
            arguments.extend(["--witness-address", address]);
        }
        arguments.extend(extra);
        run(&arguments)
    };
    let release_new =
        |file: &str, version: &str, parties: [&str; 2], signers: &str, extra: &[&str]| {
            let signatures = parties.map(|party| sign_in(party, version, file, signers).unwrap());
            let artifact = path(&format!("package{version}"));
            let mut arguments = vec!["--artifact", artifact.as_str()];
            for signature in &signatures {
                arguments.extend(["--signature", signature]);
            }
            arguments.extend(extra);
            publish_new(file, &arguments)
        };
    assert_eq!(
        log_size(release_new("new.rce", "5", ["s2", "s4"], &next, &[]).unwrap()),
        2,
        "the change of trust and the release"
    );
    // An installation follows with the channel file it has, and with the one of a new package.
    let followed = run(&[
        "release-update",
        "--state-dir",
        &path("home"),
        "--channel",
        &path("channel.rce"),
        "--install",
        &path("home.package"),
    ])
    .unwrap();
    let followed: serde_json::Value = serde_json::from_slice(&followed).unwrap();
    assert_eq!(followed["version"], 5);
    assert_eq!(followed["new_trust"], new_origin);
    assert_eq!(
        followed["evidence"]["witnesses"],
        serde_json::json!(["w1", "w2"])
    );
    for (channel, state) in [
        ("new.rce", "victim"),
        ("new.rce", "home"),
        ("channel.rce", "victim"),
        ("new.rce", "bought-today"),
        ("channel.rce", "old-package"),
    ] {
        assert_eq!(
            update(channel, state).unwrap(),
            "package bytes 5",
            "{state}"
        );
    }
    // A file alone moves nobody to another trust.
    let mut own: ReleaseConfiguration =
        rtk_codec::from_slice(&std::fs::read(path("new.rce")).unwrap()).unwrap();
    own.trust.max_staleness = rtk_types::DurationMs::from_hours(23);
    std::fs::write(path("own.rce"), rtk_codec::to_vec(&own).unwrap()).unwrap();
    assert!(
        update("own.rce", "home")
            .unwrap_err()
            .contains("no change that the release signers signed")
    );
    // What the stolen log served, all of it genuine, no longer installs anything here.
    let genuine = std::fs::read(path("out/package.rce")).unwrap();
    std::fs::write(path("out/package.rce"), before_theft).unwrap();
    assert!(update("channel.rce", "home").is_err());
    std::fs::write(path("out/package.rce"), genuine).unwrap();
    assert_eq!(update("channel.rce", "home").unwrap(), "package bytes 5");

    // Move once more, keeping both histories in the operator's state directory.
    // Only s1 and s2 sign this step, so the next rotation needs a repair on the first step alone.
    let third = "release.example/ratatoskr/test/3";
    let key = save(
        "third.key",
        &[
            "release",
            "log-key",
            "--state-dir",
            &path("log2"),
            "--origin",
            third,
        ],
    );
    make_channel(third, &key, "w2.record", "third.rce");
    let [a, b] = ["s1", "s2"].map(|party| sign_change(party, &next, "new.rce", "third.rce"));
    run(&[
        "release",
        "change-trust",
        "--state-dir",
        &path("log2"),
        "--signature",
        &a,
        "--signature",
        &b,
        "--witness-ca",
        &path("ca.der"),
        "--witness-address",
        &addresses[0],
        "--witness-address",
        &addresses[1],
    ])
    .unwrap();

    // s4 is replaced later. It signed the change of trust, so s2 has to stand in for it there
    // before the rotation is served: installations count only the signers in force.
    let last = save(
        "last.json",
        &[
            "release",
            "signers",
            "--threshold",
            "2",
            "--signer",
            &path("s1.key"),
            "--signer",
            &path("s2.key"),
            "--signer",
            &path("s3.key"),
            "--replaces",
            &next,
        ],
    );
    let rotations = ["s1", "s2"].map(|party| {
        save(
            &format!("{party}.rotation2"),
            &[
                "release",
                "sign-rotation",
                "--state-dir",
                &path(party),
                "--current",
                &next,
                "--next",
                &last,
            ],
        )
    });
    let rotate = ["--rotation", &rotations[0], "--rotation", &rotations[1]];
    assert!(
        release_new("third.rce", "6", ["s1", "s2"], &last, &rotate)
            .unwrap_err()
            .contains("change-trust")
    );
    let two_agrees = agree("s2", &next);
    let repair = |channel: &str, signature: &str| {
        run(&[
            "release",
            "change-trust",
            "--state-dir",
            &path("log2"),
            "--active-channel",
            &path(channel),
            "--signature",
            signature,
        ])
    };
    assert!(
        repair("new.rce", &a).is_err(),
        "a repair cannot create a transition"
    );
    change_trust(&[&two_agrees], None).unwrap();
    assert!(
        release_new("third.rce", "6", ["s1", "s2"], &last, &rotate)
            .unwrap_err()
            .contains("change-trust")
    );
    repair("third.rce", &two_agrees).unwrap();
    release_new("third.rce", "6", ["s1", "s2"], &last, &rotate).unwrap();
    for (channel, state) in [
        ("channel.rce", "home"),
        ("channel.rce", "offline"),
        ("channel.rce", "first-after-rotation"),
        ("new.rce", "new-after-rotation"),
    ] {
        assert_eq!(
            update(channel, state).unwrap(),
            "package bytes 6",
            "{state}"
        );
    }
    // A broker declaration follows the package in this same log, under the same witnesses.
    let digest = rtk_crypto::sha256(b"operator declaration");
    run(&[
        "release",
        "operator",
        "--state-dir",
        &path("log2"),
        "--channel",
        &path("third.rce"),
        "--digest",
        &data_encoding::HEXLOWER.encode(&digest),
        "--witness-ca",
        &path("ca.der"),
        "--witness-address",
        &addresses[0],
        "--witness-address",
        &addresses[1],
        "--output",
        &path("operator.rce"),
    ])
    .unwrap();
    // Decode the handoff independently of the producing command.
    #[derive(serde::Serialize, serde::Deserialize)]
    struct Publication {
        inclusion: rtk_broker::OperatorInclusion,
        consistency: std::collections::BTreeMap<u64, Vec<u8>>,
    }
    let publication: Publication =
        rtk_codec::from_slice(&std::fs::read(path("operator.rce")).unwrap()).unwrap();
    let proof = publication.inclusion;
    let channel: ReleaseConfiguration =
        rtk_codec::from_slice(&std::fs::read(path("third.rce")).unwrap()).unwrap();
    let trust = channel.trust;
    let now = rtk_env::Clock::now(&rtk_env::SystemClock);
    evaluate_freshness(
        &proof.checkpoint,
        None,
        &[],
        &trust.witnesses,
        now,
        trust.max_staleness,
        &trust.origin,
        &trust.log_key,
    )
    .unwrap()
    .require_fresh(now)
    .unwrap();
    verify_inclusion(
        proof.checkpoint.head(),
        proof.log_index,
        &digest,
        &proof.inclusion_proof,
    )
    .unwrap();
    assert!(proof.log_index > 0);
    assert!(publication.consistency.contains_key(&proof.log_index));
}

/// A running `rtkd witness`, stopped when dropped.
struct Witness(std::process::Child);
impl Witness {
    fn start(binary: &std::path::Path, state: &str, address: &str) -> Self {
        let child = std::process::Command::new(binary)
            .args(["witness", "--state-dir", state])
            .spawn()
            .unwrap();
        let witness = Self(child);
        let started = std::time::Instant::now();
        while std::net::TcpStream::connect(address).is_err() {
            assert!(
                started.elapsed() < Duration::from_secs(60),
                "witness did not start"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        witness
    }
}
impl Drop for Witness {
    fn drop(&mut self) {
        let _ = nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(self.0.id() as i32),
            nix::sys::signal::Signal::SIGTERM,
        );
        let _ = self.0.wait();
    }
}

/// Serve one file, as it is at each request.
async fn serve(listener: std::net::TcpListener, identity: rtk_net::tls::TlsIdentity, file: String) {
    listener.set_nonblocking(true).unwrap();
    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
    let tls = tokio_rustls::TlsAcceptor::from(
        rtk_net::tls::server_config(&identity, None, Arc::new(rtk_env::SystemClock)).unwrap(),
    );
    loop {
        let (stream, _) = listener.accept().await.unwrap();
        let Ok(stream) = tls.accept(stream).await else {
            continue;
        };
        let file = file.clone();
        let service =
            hyper::service::service_fn(move |_: hyper::Request<hyper::body::Incoming>| {
                let bytes = std::fs::read(&file).unwrap();
                async move {
                    Ok::<_, std::convert::Infallible>(hyper::Response::new(
                        http_body_util::Full::new(bytes::Bytes::from(bytes)),
                    ))
                }
            });
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
            .await;
    }
}
