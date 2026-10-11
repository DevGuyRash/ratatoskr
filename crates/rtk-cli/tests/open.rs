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
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    process::Command,
};
use tokio_rustls::TlsAcceptor;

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
    std::fs::write(
        state.path().join("kt-trust.rce"),
        rtk_codec::to_vec(&PinnedKt {
            origin: "test/kt/1".to_owned(),
            log_key: log_key.public_key(),
            vrf: vrf.public_key(),
            witnesses,
        })
        .unwrap(),
    )
    .unwrap();
    let root = SigningKey::generate(&mut SeededRng::from_u64(51), KeyClass::OrgRoot);
    let broker = SigningKey::generate(&mut SeededRng::from_u64(52), KeyClass::Broker);
    let provision = rtkd_core::endpoint::RemoteBrokerProvision {
        endpoint: format!("wss://{address}/v1/ws"),
        ca: ca.cert_der().as_ref().to_vec(),
        broker: broker.verifying_key(),
        addresses: vec![std::net::Ipv4Addr::LOCALHOST.into()],
        anchor: serde_json::from_value(serde_json::json!({
            "org": OrgId::from_bytes([3;16]), "root": root.verifying_key(),
            "authorities": [], "namespace": null, "probationary": false,
        }))
        .unwrap(),
    };
    std::fs::write(
        state.path().join("remote-broker.rce"),
        rtk_codec::to_vec(&provision).unwrap(),
    )
    .unwrap();
    let mut boxes = std::collections::BTreeMap::new();
    let mut links = Vec::new();
    for (n, level) in [
        (1, LinkLevel::L1),
        (2, LinkLevel::L2),
        (3, LinkLevel::L1),
        (4, LinkLevel::L1),
        (5, LinkLevel::L1),
    ] {
        let fragment = Fragment::generate(origin.clone());
        let public = PublicLinkUrl::new(origin.clone(), LinkId::from_bytes([n; 16])).unwrap();
        let content = b"verified creation-time snapshot";
        let provenance = Provenance {
            link: public.id(),
            creator: cert.principal,
            device: cert.device,
            created_at: now,
            source_label: ConfidentialityLabel::Sealed,
            level,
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
            let target = String::from_utf8_lossy(&bytes)
                .split_whitespace()
                .nth(1)
                .unwrap()
                .to_owned();
            let (status, body, location) = if target == "/v1/kt/lookup" {
                let end = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                let identifier: LookupIdentifier = rtk_codec::from_slice(&bytes[end..]).unwrap();
                assert_eq!(identifier, lookup.identifier);
                (200, rtk_codec::to_vec(&*lookup).unwrap(), None)
            } else if target == "/v1/kt/checkpoint" {
                (200, note.as_bytes().to_vec(), None)
            } else {
                let (n, cipher) = boxes.get(&target).unwrap();
                if *n == 4 {
                    (302, Vec::new(), Some("https://other.invalid/l/never"))
                } else {
                    (200, cipher.clone(), None)
                }
            };
            captures.lock().unwrap().push(bytes);
            let header = format!(
                "HTTP/1.1 {status} Reply\r\nContent-Length: {}\r\n{}Connection: close\r\n\r\n",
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
    for (index, url) in links.iter().enumerate() {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rtk"));
        command
            .env_clear()
            .args(["--json", "--state-dir"])
            .arg(state.path())
            .args(["open", url.as_str()]);
        if index == 1 {
            command.arg("--passphrase-file").arg(&pass_path);
        }
        let output = tokio::time::timeout(Duration::from_secs(60), command.output())
            .await
            .unwrap()
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        match index {
            0 | 1 => {
                assert!(output.status.success(), "{value}");
                assert_eq!(value["schema"], "cli.json.native-link-box/1");
                assert_eq!(
                    value["reply"]["result"]["content"],
                    serde_json::json!(b"verified creation-time snapshot".as_slice())
                );
                assert_eq!(
                    value["reply"]["result"]["provenance"]["statement"]["creator"],
                    cert.principal.to_string()
                );
            }
            2 => assert_eq!(value["reply"]["outcome"], "signature-invalid"),
            3 => assert!(
                !output.status.success(),
                "a pinned-origin redirect is refused: {value}"
            ),
            // §3.9 is a cost floor; the independent crypto contract maps a cost above its
            // safety ceiling to failed, before the passphrase is requested or any hashing runs.
            4 => assert_eq!(value["reply"]["outcome"], "failed"),
            _ => unreachable!(),
        }
    }
    stop.send(()).unwrap();
    server.await.unwrap();
    let captures = captured.lock().unwrap();
    assert_eq!(
        captures.len(),
        11,
        "verified and forged boxes fetch actual KT evidence; redirects and hostile work stop before KT"
    );
    for bytes in captures.iter() {
        assert!(!bytes.contains(&b'#'));
        assert!(!String::from_utf8_lossy(bytes).contains("AGE-SECRET"));
        assert!(!String::from_utf8_lossy(bytes).contains("reader local factor"));
    }
}
