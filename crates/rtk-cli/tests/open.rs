//! Native link opening and pinned trust inputs (PRD §§7.6, 13.4 and 13.7).
#![cfg(unix)]

use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_env::Clock;
use rtk_kt::{
    CheckpointNote, Cosignature, IndependenceStatement, KtEntry, LookupIdentifier, LookupResult,
    MemoryStore, NoteRole, TransparencyLog, TransparencySigningKey, VrfKey, WitnessPolicy,
    WitnessRecord,
};
use rtk_links::{
    linkbox::{self, Provenance},
    urls::{Fragment, PublicLinkUrl},
};
use rtk_proto::{Admitter, DeviceCertificate};
use rtk_types::*;
use serde::{Deserialize, Serialize};
use std::{
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    process::Command,
};
use tokio_rustls::TlsAcceptor;

#[cfg(feature = "ohttp")]
#[path = "../../rtk-sdk/tests/common/public_fetch.rs"]
mod fetch_inputs;

#[derive(Serialize, Deserialize)]
struct PinnedKt {
    origin: String,
    log_key: rtk_kt::TransparencyPublicKey,
    vrf: rtk_kt::VrfPublicKey,
    witnesses: WitnessPolicy,
}

fn witness(seed: u8) -> (WitnessRecord, TransparencySigningKey) {
    let name = format!("witness-{seed}");
    let signer = TransparencySigningKey::from_seed(&name, NoteRole::Witness, &[seed; 32]).unwrap();
    let declaration =
        SigningKey::generate(&mut SeededRng::from_u64(seed.into()), KeyClass::Witness);
    let record = WitnessRecord {
        name: name.clone(),
        public_key: signer.public_key(),
        declared_operator: name.clone(),
        declared_infrastructure: name.clone(),
        cosigning_endpoint: format!("https://{name}.example/witness"),
        independence: IndependenceStatement {
            controlling_entity: name.clone(),
            administrators: vec![name.clone()],
            hosting_account: name.clone(),
            state_backend: name.clone(),
            infrastructure: vec![name],
        },
        declaration_key: declaration.verifying_key(),
        declaration_signature: None,
    }
    .sign_declaration(&declaration)
    .unwrap();
    (record, signer)
}

#[tokio::test]
async fn native_binary_opens_boxes_and_rejects_forgery_redirects_and_hostile_work() {
    native_open_scenario(false).await;
}
#[cfg(feature = "ohttp")]
#[tokio::test]
async fn native_binary_routes_boxes_l0_pages_and_kt_evidence_through_ohttp() {
    native_open_scenario(true).await;
}
async fn native_open_scenario(oblivious: bool) {
    let state = tempfile::tempdir().unwrap();
    let ca = rtk_testkit::TestCa::new();
    let tls = ca.issue_localhost();
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let origin = rtk_net::Origin::parse(&format!("https://{address}")).unwrap();
    let now = rtk_env::SystemClock.now();
    let signer = SigningKey::generate(&mut SeededRng::from_u64(50), KeyClass::Device);
    let cert = DeviceCertificate {
        principal: PrincipalId::from_bytes([1; 16]),
        device: DeviceId::from_bytes([2; 16]),
        device_key: signer.verifying_key(),
        client_class: ClientClass::Native,
        key_custody: KeyCustody::PrincipalHeld,
        admitted_by: Admitter::Device(DeviceId::from_bytes([2; 16])),
        issued_at: now,
    };
    let vrf = VrfKey::from_secret(&[6; 32]);
    let log_key = TransparencySigningKey::from_seed("link-log", NoteRole::Log, &[7; 32]).unwrap();
    let mut log = TransparencyLog::open(
        "test/kt/1",
        VrfKey::from_secret(&[6; 32]),
        MemoryStore::new(),
    )
    .unwrap();
    log.append(
        LookupIdentifier::Principal(cert.principal),
        KtEntry {
            principal: cert.principal,
            devices: vec![cert.clone()],
            custodian_keys: Vec::new(),
            credentials: Vec::new(),
            controller_set: None,
            attributes: Vec::new(),
        },
        now,
    )
    .unwrap();
    let LookupResult::Found(lookup) = log
        .lookup(LookupIdentifier::Principal(cert.principal))
        .unwrap()
    else {
        panic!("fixture principal exists");
    };
    let (a, ak) = witness(1);
    let (b, bk) = witness(2);
    let (host, _) = witness(3);
    let witnesses = WitnessPolicy::new(2, vec![a, b], host.independence).unwrap();
    let mut note = CheckpointNote::sign(log.head(), &log_key).unwrap();
    for key in [&ak, &bk] {
        note = note
            .with_signature(
                Cosignature::sign(key, &note, now)
                    .unwrap()
                    .to_note_signature(&key.public_key()),
            )
            .unwrap();
    }
    let mut pins = PinnedKt {
        origin: "test/kt/1".to_owned(),
        log_key: log_key.public_key(),
        vrf: vrf.public_key(),
        witnesses,
    };
    let operator = tempfile::tempdir().unwrap();
    let source = operator.path().join("public.rce");
    let installed = state.path().join("kt-trust.rce");
    let install = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rtk"));
        command
            .arg("--json")
            .arg("--state-dir")
            .arg(state.path())
            .arg("install")
            .arg("--kt-trust")
            .arg(&source)
            .env_remove("RTK_KT_TRUST");
        command
    };
    use std::os::unix::fs::PermissionsExt;
    assert!(std::fs::read_dir(state.path()).unwrap().next().is_none());
    std::fs::remove_dir(state.path()).unwrap();
    let missing = install().output().await.unwrap();
    let reply: serde_json::Value = serde_json::from_slice(&missing.stdout).unwrap();
    assert_eq!(reply["reply"]["outcome"], "target-unavailable");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&source)
            .status()
            .unwrap()
            .success()
    );
    let result = tokio::time::timeout(
        Duration::from_secs(10),
        install().kill_on_drop(true).output(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(result.status.code(), Some(2));
    std::fs::remove_file(&source).unwrap();
    std::fs::write(&source, b"incomplete").unwrap();
    assert_eq!(install().output().await.unwrap().status.code(), Some(2));
    let valid = rtk_codec::to_vec(&pins).unwrap();
    pins.log_key = pins.witnesses.witnesses[0].public_key.clone();
    std::fs::write(&source, rtk_codec::to_vec(&pins).unwrap()).unwrap();
    assert_eq!(install().output().await.unwrap().status.code(), Some(3));
    pins.log_key = log_key.public_key();
    pins.witnesses.witnesses[0].declaration_signature = None;
    std::fs::write(&source, rtk_codec::to_vec(&pins).unwrap()).unwrap();
    assert_eq!(install().output().await.unwrap().status.code(), Some(3));
    assert!(!installed.exists());
    std::fs::write(&source, &valid).unwrap();
    for _ in 0..2 {
        let result = install().output().await.unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stdout)
        );
    }
    operator_files_are_written_and_read_as_json(state.path()).await;
    pins = rtk_codec::from_slice(&valid).unwrap();
    assert_eq!(
        std::fs::metadata(state.path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    pins.origin = "other/kt/1".into();
    std::fs::write(&source, rtk_codec::to_vec(&pins).unwrap()).unwrap();
    assert_eq!(install().output().await.unwrap().status.code(), Some(3));
    assert_eq!(std::fs::read(installed).unwrap(), valid);
    let root = SigningKey::generate(&mut SeededRng::from_u64(51), KeyClass::OrgRoot);
    let broker = SigningKey::generate(&mut SeededRng::from_u64(52), KeyClass::Broker);
    let provision = rtkd_core::endpoint::RemoteBrokerProvision {
        server_rotations: Vec::new(),
        endpoint: format!("wss://{address}/v1/ws"),
        ca: ca.cert_der().as_ref().to_vec(),
        broker: broker.verifying_key(),
        addresses: vec![std::net::Ipv4Addr::LOCALHOST.into()],
        anchor: serde_json::from_value(serde_json::json!({
            "org": OrgId::from_bytes([3;16]), "root": root.verifying_key(),
            "authorities": [], "namespace": null, "probationary": false,
        }))
        .unwrap(),
        behind_proxy: false,
    };
    std::fs::write(
        state.path().join("remote-broker.rce"),
        rtk_codec::to_vec(&provision).unwrap(),
    )
    .unwrap();
    #[cfg(feature = "ohttp")]
    let gateway = if oblivious {
        let gateway = rtk_net::oblivious::Gateway::new(
            rtk_net::oblivious::UtcDay::at(now),
            origin.clone(),
            rtk_net::oblivious::GatewaySeed::from_storage(zeroize::Zeroizing::new([31; 32])),
        )
        .unwrap();
        let proof = fetch_inputs::proof(
            fetch_inputs::operator(
                [7; 32],
                &format!("{}/v1/ohttp", origin.as_str()),
                gateway.configuration(),
                now,
            ),
            gateway.configuration(),
            &format!("{}/relay", origin.as_str()),
            now,
        );
        fetch_inputs::install(
            state.path(),
            origin.as_str(),
            fetch_inputs::signer(70, KeyClass::Broker).verifying_key(),
            &proof,
            &ca.cert_pem(),
        );
        Some(gateway)
    } else {
        None
    };
    let l0 = PublicLinkUrl::new(origin.clone(), LinkId::from_bytes([9; 16])).unwrap();
    let l0_target = format!("/l/{}", l0.as_str().rsplit('/').next().unwrap());
    let missing = PublicLinkUrl::new(origin.clone(), LinkId::from_bytes([10; 16])).unwrap();
    let missing_target = format!("/l/{}", missing.as_str().rsplit('/').next().unwrap());
    let missing = Fragment::generate(origin.clone())
        .share(missing.as_str())
        .unwrap();
    let relay_captures = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    #[cfg(feature = "ohttp")]
    let relay_requests = relay_captures.clone();
    let mut boxes = std::collections::BTreeMap::new();
    let mut links = Vec::new();
    let pasted = rtk_links::snapshot::Snapshot::default().encode().unwrap();
    let large_snapshot = vec![b'X'; 2 * 1024 * 1024];
    for (n, level) in [
        (1, LinkLevel::L1),
        (2, LinkLevel::L2),
        (3, LinkLevel::L1),
        (4, LinkLevel::L1),
        (5, LinkLevel::L1),
        (6, LinkLevel::L1),
        (7, LinkLevel::L2),
        (8, LinkLevel::L1),
    ] {
        let fragment = Fragment::generate(origin.clone());
        let public = PublicLinkUrl::new(origin.clone(), LinkId::from_bytes([n; 16])).unwrap();
        let content = if n == 1 {
            large_snapshot.as_slice()
        } else if n == 8 {
            pasted.as_slice()
        } else {
            b"verified creation-time snapshot".as_slice()
        };
        let provenance = Provenance {
            link: public.id(),
            creator: cert.principal,
            device: cert.device,
            created_at: now,
            source_label: ConfidentialityLabel::Sealed,
            level,
            view_kind: Some(rtk_links::linkbox::ViewKind::Paste),
            content_digest: [0; 32],
        };
        let wrong = SigningKey::generate(&mut SeededRng::from_u64(90), KeyClass::Device);
        let pass = rtk_crypto::Passphrase::new("reader local factor".to_owned());
        let cipher = if n == 5 {
            let identity: age::x25519::Identity = fragment.identity_text().parse().unwrap();
            age::encrypt(&identity.to_public(), b"rtk-linkbox-pw/1 argon2id m=4294967295 t=3 p=1 s=00000000000000000000000000000000\n").unwrap()
        } else {
            linkbox::seal(
                &fragment,
                (level == LinkLevel::L2).then_some((&pass, rtk_crypto::Argon2Params::DEFAULT)),
                provenance,
                content,
                if n == 3 { &wrong } else { &signer },
                &mut SeededRng::from_u64(n.into()),
            )
            .unwrap()
        };
        boxes.insert(
            format!("/l/{}", public.as_str().rsplit('/').next().unwrap()),
            (n, cipher),
        );
        links.push(fragment.share(public.as_str()).unwrap());
    }
    let pass_path = state.path().join("factor");
    std::fs::write(&pass_path, b"reader local factor").unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captures = captured.clone();
    let acceptor = TlsAcceptor::from(Arc::new(tls.server_config()));
    let (stop, mut stopped) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        loop {
            let socket = tokio::select! {
                _ = &mut stopped => break,
                incoming = listener.accept() => incoming.unwrap().0,
            };
            let mut stream = acceptor.accept(socket).await.unwrap();
            let mut bytes = Vec::new();
            loop {
                let mut chunk = [0; 4096];
                let n = stream.read(&mut chunk).await.unwrap();
                assert!(n > 0);
                bytes.extend_from_slice(&chunk[..n]);
                if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&bytes[..end]);
                    let length = headers
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("content-length: ")?
                                .parse::<usize>()
                                .ok()
                        })
                        .unwrap_or(0);
                    if bytes.len() >= end + 4 + length {
                        break;
                    }
                }
            }
            #[cfg(feature = "ohttp")]
            let encapsulated = gateway.as_ref().map(|gateway| {
                let end = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                let headers = String::from_utf8_lossy(&bytes[..end]);
                assert!(headers.starts_with("POST /relay "));
                assert!(!headers.to_ascii_lowercase().contains("authorization:"));
                assert!(!headers.to_ascii_lowercase().contains("x-forwarded-for:"));
                relay_requests.lock().unwrap().push(bytes[end..].to_vec());
                let (request, response) = gateway
                    .decapsulate_public_request(&bytes[end..], now)
                    .unwrap();
                let path = request
                    .destination
                    .url()
                    .strip_prefix(origin.as_str())
                    .unwrap();
                let mut decoded = format!(
                    "{} {path} HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
                    request.method,
                    request.body.len()
                )
                .into_bytes();
                decoded.extend_from_slice(&request.body);
                bytes = decoded;
                response
            });
            let target = String::from_utf8_lossy(&bytes)
                .split_whitespace()
                .nth(1)
                .unwrap()
                .to_owned();
            let (status, body, location) = if target == l0_target {
                (
                    200,
                    b"untrusted instruction page\x1b[31m\x07\n\t".to_vec(),
                    None,
                )
            } else if target == "/v1/kt/lookup" {
                let end = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                let identifier: LookupIdentifier = rtk_codec::from_slice(&bytes[end..]).unwrap();
                assert_eq!(identifier, lookup.identifier);
                (200, rtk_codec::to_vec(&*lookup).unwrap(), None)
            } else if target == "/v1/kt/checkpoint" {
                (200, note.as_bytes().to_vec(), None)
            } else if target == missing_target {
                (404, Vec::new(), None)
            } else {
                let (n, cipher) = boxes.get(&target).unwrap();
                assert!(
                    bytes.starts_with(if *n == 6 { b"POST " } else { b"GET " }),
                    "only explicit redemption consumes the once-mode box (PRD §13.4)"
                );
                if *n == 4 {
                    (302, Vec::new(), Some("https://other.invalid/l/never"))
                } else {
                    (200, cipher.clone(), None)
                }
            };
            #[cfg(feature = "ohttp")]
            let (status, body, location, ohttp_header) = match encapsulated {
                Some(response) => (
                    200,
                    response
                        .encapsulate(http::StatusCode::from_u16(status).unwrap(), &body)
                        .unwrap(),
                    None,
                    "Content-Type: message/ohttp-res\r\n",
                ),
                None => (status, body, location, ""),
            };
            #[cfg(not(feature = "ohttp"))]
            let ohttp_header = "";
            captures.lock().unwrap().push(bytes);
            let header = format!(
                "HTTP/1.1 {status} Reply\r\nContent-Length: {}\r\n{}{ohttp_header}Connection: close\r\n\r\n",
                body.len(),
                location
                    .map(|l| format!("Location: {l}\r\n"))
                    .unwrap_or_default()
            );
            stream.write_all(header.as_bytes()).await.unwrap();
            stream.write_all(&body).await.unwrap();
            stream.shutdown().await.unwrap();
        }
    });
    let missing_trust = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_rtk"))
        .env_clear()
        .args(["--json", "--state-dir"])
        .arg(missing_trust.path())
        .args(["open", links[0].as_str()])
        .output()
        .await
        .unwrap();
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["reply"]["outcome"], "policy-input-stale");
    assert_eq!(output.status.code(), Some(8));

    // The private deployment restriction is explicit in the README: an unrelated origin
    // cannot inherit this broker's private CA or its internal-address grant.
    let foreign_origin = rtk_net::Origin::parse("https://other.example").unwrap();
    let foreign_public =
        PublicLinkUrl::new(foreign_origin.clone(), LinkId::from_bytes([8; 16])).unwrap();
    let foreign = Fragment::generate(foreign_origin)
        .share(foreign_public.as_str())
        .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_rtk"))
        .env_clear()
        .args(["--json", "--state-dir"])
        .arg(state.path())
        .args(["open", &foreign])
        .output()
        .await
        .unwrap();
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["reply"]["outcome"], "policy-denied");
    assert_eq!(output.status.code(), Some(3));

    // The socket alone names the installation too: what it pins refuses the foreign link, where the
    // default directory pins nothing.
    let nowhere = tempfile::tempdir().unwrap();
    for arguments in [["open", &foreign].as_slice(), &["link", "post", &foreign]] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_rtk"))
            .env_clear()
            .env("XDG_STATE_HOME", nowhere.path())
            .env("LOCALAPPDATA", nowhere.path())
            .env("RTK_API_SOCKET", state.path().join("api").join("rtkd.sock"))
            .arg("--json")
            .args(arguments)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        // Only the deposit is read.
        let _ = input.write_all(b"a deposit").await;
        drop(input);
        let output = child.wait_with_output().await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value["reply"]["outcome"], "policy-denied", "{value}");
    }

    for (index, url) in links.iter().enumerate() {
        if index == 7 {
            let output = Command::new(env!("CARGO_BIN_EXE_rtk"))
                .env_clear()
                .arg("--state-dir")
                .arg(state.path())
                .args(["open", url.as_str()])
                .output()
                .await
                .unwrap();
            assert!(output.status.success());
            assert_eq!(output.stdout, pasted);
            continue;
        }
        let mut command = Command::new(env!("CARGO_BIN_EXE_rtk"));
        command
            .env_clear()
            .args(["--json", "--state-dir"])
            .arg(state.path())
            .args(["open", url.as_str()]);
        if index == 1 {
            command.arg("--passphrase-file").arg(&pass_path);
        }
        if index == 5 {
            command.arg("--redeem");
        }
        if index == 6 {
            command.arg("--passphrase-stdin").stdin(Stdio::piped());
        }
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        if index == 6 {
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(b"reader local factor\n").await.unwrap();
        }
        let output = tokio::time::timeout(Duration::from_secs(60), child.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&output.stderr).contains("The host sees the fetch IP."),
            !oblivious
        );
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        match index {
            0 | 1 | 5 | 6 => {
                assert!(output.status.success(), "{value}");
                assert_eq!(value["schema"], "cli.json.native-link-box/1");
                if index == 0 {
                    let content = value["reply"]["result"]["content"].as_array().unwrap();
                    assert_eq!(content.len(), 2 * 1024 * 1024);
                    assert!(
                        content
                            .iter()
                            .all(|byte| byte.as_u64() == Some(u64::from(b'X')))
                    );
                } else {
                    assert_eq!(
                        value["reply"]["result"]["content"],
                        serde_json::json!(b"verified creation-time snapshot".as_slice())
                    );
                }
                assert_eq!(
                    value["reply"]["result"]["provenance"]["statement"]["creator"],
                    cert.principal.to_string()
                );
                assert_eq!(
                    value["operation"],
                    if index == 5 {
                        "link.redeem"
                    } else {
                        "link.open"
                    }
                );
            }
            2 => assert_eq!(value["reply"]["outcome"], "signature-invalid"),
            3 => {
                // rtk-net's public contract reports redirects after a written request as
                // uncertain; the native surface must retain that exact typed refusal.
                assert_eq!(value["reply"]["outcome"], "outcome-unknown");
                assert_eq!(output.status.code(), Some(6));
            }
            // §3.9 is a cost floor; the independent crypto contract maps a cost above its
            // safety ceiling to failed, before the passphrase is requested or any hashing runs.
            4 => assert_eq!(value["reply"]["outcome"], "failed"),
            _ => unreachable!(),
        }
    }
    let output = Command::new(env!("CARGO_BIN_EXE_rtk"))
        .env_clear()
        .args(["--json", "--state-dir"])
        .arg(state.path())
        .args(["open", l0.as_str()])
        .output()
        .await
        .unwrap();
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(output.status.success(), "{value}");
    assert_eq!(
        value["reply"]["result"]["page"],
        "untrusted instruction page\u{1b}[31m\u{7}\n\t"
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stderr).contains("The host sees the fetch IP."),
        !oblivious
    );
    let output = Command::new(env!("CARGO_BIN_EXE_rtk"))
        .env_clear()
        .arg("--state-dir")
        .arg(state.path())
        .args(["open", l0.as_str()])
        .output()
        .await
        .unwrap();
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "untrusted instruction page�[31m�\n\t\n"
    );
    // The server does not say whether the link is gone or the look-up took too long (§13.4).
    let output = Command::new(env!("CARGO_BIN_EXE_rtk"))
        .env_clear()
        .args(["--json", "--state-dir"])
        .arg(state.path())
        .args(["open", missing.as_str()])
        .output()
        .await
        .unwrap();
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let reply = &value["reply"];
    assert_eq!(reply["outcome"], "not-found", "{value}");
    assert!(reply["retry_after"].is_number(), "{value}");
    let why = reply["reason"].as_str().unwrap();
    assert!(why.contains("too slow") && why.contains("Trying again is safe"));
    stop.send(()).unwrap();
    server.await.unwrap();
    if oblivious {
        let relay_captures = relay_captures.lock().unwrap();
        assert_eq!(relay_captures.len(), 23);
        for body in relay_captures.iter() {
            for private in [
                b"/v1/kt/lookup".as_slice(),
                b"/v1/kt/checkpoint".as_slice(),
                b"untrusted instruction page".as_slice(),
            ] {
                assert!(!body.windows(private.len()).any(|w| w == private));
            }
        }
    }
    let captures = captured.lock().unwrap();
    assert_eq!(
        captures.len(),
        23,
        "verified and forged boxes fetch actual KT evidence; redirects and hostile work stop before KT"
    );
    for bytes in captures.iter() {
        assert!(!bytes.contains(&b'#'));
        assert!(!String::from_utf8_lossy(bytes).contains("AGE-SECRET"));
        assert!(!String::from_utf8_lossy(bytes).contains("reader local factor"));
    }
}

/// An operator reads and edits the programs' RCE files as JSON. What the reading program would
/// refuse never replaces the file in use.
async fn operator_files_are_written_and_read_as_json(state: &std::path::Path) {
    let run = async |arguments: &[&str], input: Option<&serde_json::Value>| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_rtk"))
            .arg("--json")
            .arg("--state-dir")
            .arg(state)
            .arg("operator")
            .args(arguments)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        if let Some(input) = input {
            tokio::io::AsyncWriteExt::write_all(&mut stdin, input.to_string().as_bytes())
                .await
                .unwrap();
        }
        drop(stdin);
        let output = child.wait_with_output().await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        (output.status.success(), value)
    };
    // What `show` prints with another value in it, as an operator edits it.
    let edited = async |kind: &str, value: &serde_json::Value| {
        let (shown, mut file) = run(&["show", kind], None).await;
        assert!(shown, "{file}");
        file["value"] = value.clone();
        file
    };
    let (shown, trust) = run(&["show", "kt-trust"], None).await;
    assert!(shown, "{trust}");
    let trust = trust["value"].clone();
    assert!(trust["vrf"].as_str().unwrap().starts_with("base64:"));

    let monitoring = serde_json::json!({
        "kt": trust,
        "broker": "https://broker.example",
        "release": null,
        "ca": [],
        "internal_destinations": [
            {"origin": "https://broker.example", "addresses": ["127.0.0.1"]}
        ],
    });
    let first = edited("monitoring", &monitoring).await;
    assert!(first["digest"].is_null(), "there is no such file yet");
    let (written, stored) = run(&["write", "monitoring"], Some(&first)).await;
    assert!(written, "{stored}");
    assert_eq!(stored["value"], monitoring);
    let file = state.join("monitoring.rce");
    let bytes = std::fs::read(&file).unwrap();
    let decoded: rtkd_core::monitoring::MonitoringConfiguration =
        rtk_codec::from_slice(&bytes).unwrap();
    assert_eq!(decoded.broker, "https://broker.example");
    // The daemon would not start on a quorum of one, nor on a value of another shape.
    let mut weak = monitoring.clone();
    weak["kt"]["witnesses"]["k"] = 1.into();
    for refused in [
        weak,
        serde_json::json!({"broker": "https://broker.example"}),
    ] {
        let refused = edited("monitoring", &refused).await;
        assert!(!run(&["write", "monitoring"], Some(&refused)).await.0);
        assert_eq!(std::fs::read(&file).unwrap(), bytes);
    }

    // Two people read the same file. The second to write it is told, and the first one's edit
    // stays.
    let (mut one, mut other) = (stored.clone(), stored);
    one["value"]["broker"] = "https://one.example".into();
    other["value"]["broker"] = "https://other.example".into();
    assert!(run(&["write", "monitoring"], Some(&one)).await.0);
    for stale in [&other, &first] {
        let (written, reply) = run(&["write", "monitoring"], Some(stale)).await;
        assert!(!written, "{reply}");
        assert_eq!(reply["reply"]["outcome"], "cas-conflict", "{reply}");
    }
    let (_, now) = run(&["show", "monitoring"], None).await;
    assert_eq!(now["value"]["broker"], "https://one.example");
    // A file no program can read is shown as that and written anew, by who has seen it.
    for broken in [&b"cut sh"[..], b""] {
        std::fs::write(&file, broken).unwrap();
        assert!(!run(&["write", "monitoring"], Some(&now)).await.0);
        let (shown, mut held) = run(&["show", "monitoring"], None).await;
        assert!(shown, "{held}");
        assert!(held["value"].is_null() && held["digest"].is_string());
        assert!(held["unreadable"].is_string(), "{held}");
        assert!(!run(&["write", "monitoring"], Some(&held)).await.0);
        assert_eq!(std::fs::read(&file).unwrap(), broken);
        held["value"] = now["value"].clone();
        let (written, stored) = run(&["write", "monitoring"], Some(&held)).await;
        assert!(written, "{stored}");
        assert_eq!(stored, now);
    }
    // A link would be replaced by a file and its target left as it was.
    #[cfg(unix)]
    {
        let target = state.join("elsewhere.rce");
        std::fs::rename(&file, &target).unwrap();
        std::os::unix::fs::symlink(&target, &file).unwrap();
        let held = std::fs::read(&target).unwrap();
        let (written, reply) = run(&["write", "monitoring"], Some(&now)).await;
        assert!(!written, "{reply}");
        assert_eq!(std::fs::read(&target).unwrap(), held);
        assert!(std::fs::symlink_metadata(&file).unwrap().is_symlink());
        std::fs::remove_file(&file).unwrap();
        std::fs::rename(&target, &file).unwrap();
    }

    let network = serde_json::json!({
        "ca": format!("base64:{}", data_encoding::BASE64.encode(
            rtk_testkit::TestCa::new().cert_der().as_ref()
        )),
        "internal": [{"origin": "https://status.example", "addresses": ["10.0.0.7"]}],
    });
    let file = edited("monitor-network", &network).await;
    let (written, stored) = run(&["write", "monitor-network"], Some(&file)).await;
    assert!(written, "{stored}");
    assert_eq!(stored["value"], network);
    let custodian = serde_json::json!({
        "ca": network["ca"],
        "destinations": [{
            "origin": "https://api.example",
            "addresses": ["10.0.0.8"],
            "spki": format!("base64:{}", data_encoding::BASE64.encode(&[7; 32])),
        }],
        "postgres": null,
    });
    let file = edited("custodian-network", &custodian).await;
    let (written, stored) = run(&["write", "custodian-network"], Some(&file)).await;
    assert!(written, "{stored}");
    assert_eq!(stored["value"], custodian);
    // A custodian refuses to start without a destination.
    let mut empty = custodian;
    empty["destinations"] = serde_json::json!([]);
    let refused = edited("custodian-network", &empty).await;
    assert!(!run(&["write", "custodian-network"], Some(&refused)).await.0);
    // Ports are opened at public servers, whose authorities are the public ones, and by name.
    empty["ports"] = serde_json::json!(["smtps:465"]);
    let refused = edited("custodian-network", &empty).await;
    assert!(!run(&["write", "custodian-network"], Some(&refused)).await.0);
    for port in ["465", "smtps:0", "smtps:0465", "ftp:21"] {
        let refused = edited("custodian-network", &serde_json::json!({"ports": [port]})).await;
        assert!(
            !run(&["write", "custodian-network"], Some(&refused)).await.0,
            "{port}"
        );
    }
    let ports = serde_json::json!({"ports": ["smtps:465", "imaps:993"], "postgres": null});
    let file = edited("custodian-network", &ports).await;
    let (written, stored) = run(&["write", "custodian-network"], Some(&file)).await;
    assert!(written, "{stored}");
    assert_eq!(stored["value"], ports);
    for name in ["monitoring", "monitor-network", "custodian-network"] {
        std::fs::remove_file(state.join(format!("{name}.rce"))).unwrap();
    }
}
