#![cfg(feature = "email")]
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
        name: "plan + résumé.txt".into(),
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
    assert!(
        std::str::from_utf8(&mime)
            .unwrap()
            .contains("filename*=UTF-8''plan%20%2B%20r%C3%A9sum%C3%A9.txt")
    );
    let parsed = rtk_bridges::email::ReceivedMail::parse(&mime).unwrap();
    assert_eq!(parsed.from, rtk_bridges::email::UNAUTHENTICATED_SENDER);
    assert_eq!(parsed.text, "hello");
    assert_eq!(parsed.files.len(), 1);
    assert_eq!(parsed.files[0].name, "plan + résumé.txt");
    assert_eq!(parsed.files[0].bytes, b"a file from email");
    assert_eq!(parsed.trust, rtk_bridges::ingest::Trust::BridgeAsserted);
    let forged_authentication = b"From: sender@example.test\r\nAuthentication-Results: mx.example.test; dkim=pass header.d=example.test\r\n\r\nhello";
    assert_eq!(
        rtk_bridges::email::ReceivedMail::parse(forged_authentication)
            .unwrap()
            .from,
        rtk_bridges::email::UNAUTHENTICATED_SENDER
    );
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
