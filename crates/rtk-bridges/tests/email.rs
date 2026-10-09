#![cfg(feature = "email")]
use rtk_net::{Destination, InternalDestination, Limits, Network, NetworkPolicy, SendProgress};
use rtk_testkit::TestCa;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct NoDns;
impl rtk_net::Dns for NoDns {
    fn resolve(
        &self,
        _: &str,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<Vec<std::net::IpAddr>, rtk_net::Error>>
                + Send
                + '_,
        >,
    > {
        Box::pin(async { Ok(vec![]) })
    }
}
fn network(ca: &TestCa, destination: &Destination) -> Network {
    let mut policy = NetworkPolicy::default();
    policy
        .allowed_ports
        .insert((destination.protocol(), destination.port()));
    policy.internal_destinations.push(InternalDestination {
        origin: destination.origin().clone(),
        addresses: ["127.0.0.1".parse().unwrap()].into(),
    });
    Network::new(
        policy,
        Arc::new(NoDns),
        rtk_net::tls::ClientTls::new(
            rtk_net::tls::TrustRoots::Private(vec![ca.cert_der()]),
            None,
            None,
            Arc::new(rtk_env::SystemClock),
        )
        .unwrap(),
    )
}
async fn read_line(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> Vec<u8> {
    let mut data = Vec::new();
    loop {
        let b = stream.read_u8().await.unwrap();
        data.push(b);
        if b == b'\n' {
            return data;
        }
        assert!(data.len() < 8192);
    }
}

#[tokio::test]
async fn smtp_and_imap_use_real_starttls_before_mail_bytes() {
    let ca = TestCa::new();
    for smtp in [true, false] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let scheme = if smtp { "smtp" } else { "imap" };
        let destination = Destination::parse(&format!("{scheme}://127.0.0.1:{port}")).unwrap();
        let net = network(&ca, &destination);
        let cert = Arc::new(ca.issue_localhost().server_config());
        let server = async {
            let (mut tcp, _) = listener.accept().await.unwrap();
            if smtp {
                tcp.write_all(b"220 fixture\r\n").await.unwrap();
                assert!(read_line(&mut tcp).await.starts_with(b"EHLO "));
                tcp.write_all(b"250-fixture\r\n250 STARTTLS\r\n")
                    .await
                    .unwrap();
                assert_eq!(read_line(&mut tcp).await, b"STARTTLS\r\n");
                tcp.write_all(b"220 upgrade\r\n").await.unwrap();
            } else {
                tcp.write_all(b"* OK fixture\r\n").await.unwrap();
                assert_eq!(read_line(&mut tcp).await, b"rtk0 STARTTLS\r\n");
                tcp.write_all(b"rtk0 OK upgrade\r\n").await.unwrap();
            }
            let mut tls = tokio_rustls::TlsAcceptor::from(cert)
                .accept(tcp)
                .await
                .unwrap();
            assert_eq!(
                tls.get_ref().1.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_3)
            );
            if smtp {
                assert_eq!(read_line(&mut tls).await, b"EHLO localhost\r\n");
                tls.write_all(b"250 fixture\r\n").await.unwrap();
                assert_eq!(
                    read_line(&mut tls).await,
                    b"MAIL FROM:<bridge@example.test>\r\n"
                );
                tls.write_all(b"250 ok\r\n").await.unwrap();
                assert_eq!(
                    read_line(&mut tls).await,
                    b"RCPT TO:<human@example.test>\r\n"
                );
                tls.write_all(b"250 ok\r\n").await.unwrap();
                assert_eq!(read_line(&mut tls).await, b"DATA\r\n");
                tls.write_all(b"354 send\r\n").await.unwrap();
                let mut data = Vec::new();
                loop {
                    let line = read_line(&mut tls).await;
                    if line == b".\r\n" {
                        break;
                    }
                    data.extend(line);
                }
                assert!(String::from_utf8_lossy(&data).contains("..leading dot"));
                tls.write_all(b"250 accepted\r\n").await.unwrap();
            } else {
                assert_eq!(
                    read_line(&mut tls).await,
                    b"rtk1 UID FETCH 7 (BODY.PEEK[])\r\n"
                );
                tls.write_all(b"* 1 FETCH (UID 7 BODY[] {5}\r\nhello)\r\nrtk1 OK done\r\n")
                    .await
                    .unwrap();
            }
        };
        let client = async {
            if smtp {
                let mut connection = net
                    .connect_smtp(destination, Limits::default(), SendProgress::default())
                    .await
                    .unwrap();
                rtk_bridges::email::smtp_hello(&mut connection)
                    .await
                    .unwrap();
                let result = rtk_bridges::email::smtp_send(
                    &mut connection,
                    "bridge@example.test",
                    "human@example.test",
                    b"Subject: fixture\r\n\r\n.leading dot\r\n",
                )
                .await;
                assert!(matches!(result, rtk_sdk::CallResult::Done(_)));
            } else {
                let mut connection = net
                    .connect_imap(destination, Limits::default(), SendProgress::default())
                    .await
                    .unwrap();
                assert_eq!(
                    rtk_bridges::email::imap_fetch(&mut connection, 7)
                        .await
                        .unwrap(),
                    b"hello"
                );
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            tokio::join!(server, client);
        })
        .await
        .unwrap();
    }
}

#[cfg(feature = "openpgp")]
#[test]
fn protected_email_hides_subject_filenames_and_mime_structure() {
    use pgp::{
        composed::EncryptionCaps,
        composed::{KeyType, Message, SecretKeyParamsBuilder, SubkeyParamsBuilder},
        crypto::ecc_curve::ECCCurve,
        types::{KeyDetails, Password},
    };
    let mut rng = rtk_crypto::SeededRng::from_u64(7);
    let secret = SecretKeyParamsBuilder::default()
        .key_type(KeyType::Ed25519Legacy)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id("Human <human@example.test>".into())
        .subkey(
            SubkeyParamsBuilder::default()
                .key_type(KeyType::ECDH(ECCCurve::Curve25519Legacy))
                .can_encrypt(EncryptionCaps::All)
                .build()
                .unwrap(),
        )
        .build()
        .unwrap()
        .generate(&mut rng)
        .unwrap();
    let public = secret.to_public_key();
    let now = rtk_types::Timestamp::from_millis(1000);
    let key = rtk_bridges::email::BoundEncryptionKey::parse(
        &public.to_armored_string(Default::default()).unwrap(),
        public.public_subkeys[0].key.fingerprint().as_bytes(),
        rtk_types::PrincipalId::from_bytes([1; 16]),
        now.saturating_add(rtk_types::DurationMs::from_hours(1)),
    )
    .unwrap();
    let file = rtk_bridges::outbound::File {
        name: "plan.pdf".into(),
        media_type: "application/pdf".into(),
        bytes: b"private attachment".to_vec(),
    };
    let mail = rtk_bridges::email::protect(
        "bridge@example.test",
        "human@example.test",
        "Thu, 9 Oct 2026 00:00:00 +0000",
        "Q3 plan",
        "inner text",
        &[file],
        &key,
        now,
        &mut rng,
        None,
    )
    .unwrap();
    let wire = std::str::from_utf8(mail.bytes()).unwrap();
    assert!(!wire.contains("Q3 plan"));
    assert!(!wire.contains("plan.pdf"));
    assert!(!wire.contains("private attachment"));
    assert!(wire.contains("Subject: Encrypted message\r\n"));
    let start = wire.find("-----BEGIN PGP MESSAGE-----").unwrap();
    let end = wire.find("-----END PGP MESSAGE-----").unwrap() + "-----END PGP MESSAGE-----".len();
    let (message, _) =
        Message::from_armor(std::io::BufReader::new(&wire.as_bytes()[start..end])).unwrap();
    let mut decrypted = message.decrypt(&Password::empty(), &secret).unwrap();
    let clear = String::from_utf8(decrypted.as_data_vec().unwrap()).unwrap();
    assert!(clear.contains("plan.pdf"));
    assert!(clear.contains(&data_encoding::BASE64.encode(b"Q3 plan")));
    assert!(clear.contains("protected-headers=\"v1\""));
    let signer = rtk_bridges::email::BoundEmailSigner::parse(
        &public.to_armored_string(Default::default()).unwrap(),
        public.primary_key.fingerprint().as_bytes().to_vec(),
        rtk_types::PrincipalId::from_bytes([1; 16]),
        now.saturating_add(rtk_types::DurationMs::from_hours(1)),
    )
    .unwrap();
    let sig = pgp::composed::DetachedSignature::sign_binary_data(
        &mut rng,
        &secret.primary_key,
        &Password::empty(),
        pgp::crypto::hash::HashAlgorithm::Sha256,
        clear.as_bytes(),
    )
    .unwrap()
    .to_armored_string(Default::default())
    .unwrap();
    assert!(matches!(
        signer.verify_mime(clear.as_bytes(), &sig, now).unwrap(),
        rtk_bridges::ingest::Trust::MemberVerified { .. }
    ));
    assert!(signer.verify_mime(b"tampered", &sig, now).is_err());
    let entity = b"Content-Type: text/plain\r\n\r\nsigned content";
    let signature = pgp::composed::DetachedSignature::sign_binary_data(
        &mut rng,
        &secret.primary_key,
        &Password::empty(),
        pgp::crypto::hash::HashAlgorithm::Sha256,
        &entity[..],
    )
    .unwrap()
    .to_armored_string(Default::default())
    .unwrap();
    let signed_mail = format!(
        "From: attacker@example.test\r\nSubject: rtk burn innocent\r\nMIME-Version: 1.0\r\nContent-Type: multipart/signed; boundary=\"signed-boundary\"; protocol=\"application/pgp-signature\"\r\n\r\n--signed-boundary\r\n{}\r\n--signed-boundary\r\nContent-Type: application/pgp-signature\r\n\r\n{signature}\r\n--signed-boundary--\r\n",
        std::str::from_utf8(entity).unwrap()
    );
    let verified = rtk_bridges::email::ReceivedMail::parse(signed_mail.as_bytes())
        .unwrap()
        .verify(signed_mail.as_bytes(), &signer, now)
        .unwrap();
    assert_eq!(verified.text, "signed content");
    assert!(
        verified.operation.is_none(),
        "an unsigned outer subject cannot inherit the signature"
    );
    assert!(matches!(
        verified.trust,
        rtk_bridges::ingest::Trust::MemberVerified { .. }
    ));
    assert!(matches!(
        rtk_bridges::email::domain_authenticated_provenance(),
        rtk_bridges::ingest::Trust::BridgeAsserted
    ));
    let reply = rtk_bridges::email::protect(
        "bridge@example.test",
        "human@example.test",
        "Thu, 9 Oct 2026 00:00:00 +0000",
        "Reply",
        "reply text",
        &[],
        &key,
        now,
        &mut rng,
        Some(mail.thread()),
    )
    .unwrap();
    let headers = std::str::from_utf8(reply.bytes()).unwrap();
    assert!(headers.contains(&format!(
        "In-Reply-To: <{}@ratatoskr.invalid>\r\n",
        mail.thread().id()
    )));
    assert!(headers.contains(&format!(
        "References: <{}@ratatoskr.invalid>\r\n",
        mail.thread().id()
    )));
    assert_ne!(reply.thread().id(), mail.thread().id());
    assert_eq!(
        rtk_bridges::email::EVIDENCE,
        rtk_types::EvidenceStatus::Unreviewed
    );
}

#[test]
fn mailbox_mime_carries_native_files_and_subject_commands_remain_proposals() {
    let files = vec![rtk_bridges::outbound::File {
        name: "plan.txt".into(),
        media_type: "text/plain".into(),
        bytes: b"a file from email".to_vec(),
    }];
    let mime = rtk_bridges::email::mirror_mail(
        "sender@example.test",
        "bridge@example.test",
        "hello",
        &files,
    )
    .unwrap();
    let parsed = rtk_bridges::email::ReceivedMail::parse(&mime).unwrap();
    assert_eq!(parsed.from, "sender@example.test");
    assert_eq!(parsed.text, "hello");
    assert_eq!(parsed.files.len(), 1);
    assert_eq!(parsed.files[0].name, "plan.txt");
    assert_eq!(parsed.files[0].bytes, b"a file from email");
    assert_eq!(parsed.trust, rtk_bridges::ingest::Trust::BridgeAsserted);
    let command=b"From: human@example.test\r\nTo: bridge@example.test\r\nSubject: rtk burn request-12\r\n\r\nconfirm this";
    let parsed = rtk_bridges::email::ReceivedMail::parse(command).unwrap();
    assert_eq!(parsed.operation.unwrap().name, "burn");
    assert_eq!(parsed.trust, rtk_bridges::ingest::Trust::BridgeAsserted);
}
proptest::proptest! {
    #[test]
    fn malformed_mail_never_panics(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(),0..8192)) {
        let _=rtk_bridges::email::ReceivedMail::parse(&bytes);
    }
}
