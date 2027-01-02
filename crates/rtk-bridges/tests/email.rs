#![cfg(feature = "email")]
#[cfg(feature = "openpgp")]
#[path = "support/certificates.rs"]
mod certificates;
#[cfg(feature = "openpgp")]
#[path = "support/gnupg.rs"]
mod gnupg;
#[cfg(feature = "openpgp")]
#[path = "support/mail.rs"]
mod mail;

/// §21.4: an independent OpenPGP implementation opens what the bridge seals, finds the protected
/// headers in it, and signs what the bridge verifies.
#[cfg(feature = "openpgp")]
#[test]
fn gnupg_opens_protected_mail_and_signs_what_the_bridge_verifies() {
    use mailparse::MailHeaderMap;
    let peer = gnupg::Peer::new("human@example.test");
    let now = rtk_env::Clock::now(&rtk_env::SystemClock);
    let expiry = now.saturating_add(rtk_types::DurationMs::from_hours(1));
    let principal = rtk_types::PrincipalId::from_bytes([1; 16]);
    let key = rtk_bridges::email::BoundEncryptionKey::parse(
        &peer.certificate,
        &peer.encryption,
        principal,
        expiry,
    )
    .unwrap();
    let mail = rtk_bridges::email::protect(
        "bridge@example.test",
        "human@example.test",
        "Thu, 9 Oct 2026 00:00:00 +0000",
        "Q3 plan",
        "inner text",
        &[],
        &key,
        now,
        &mut rtk_crypto::SeededRng::from_u64(8),
        None,
    )
    .unwrap();
    let wire = std::str::from_utf8(mail.bytes()).unwrap();
    let start = wire.find("-----BEGIN PGP MESSAGE-----").unwrap();
    let clear = peer.run(&["--decrypt"], &wire.as_bytes()[start..]);
    let payload = mailparse::parse_mail(&clear).unwrap();
    assert_eq!(payload.ctype.params["hp"], "cipher");
    assert_eq!(
        payload.headers.get_first_value("Subject").unwrap(),
        "Q3 plan"
    );
    assert!(
        payload
            .headers
            .get_all_values("HP-Outer")
            .contains(&"Subject: Encrypted message".to_owned())
    );
    assert_eq!(payload.subparts[0].get_body().unwrap(), "inner text");

    let signer = rtk_bridges::email::BoundEmailSigner::parse(
        &peer.certificate,
        peer.primary.clone(),
        principal,
        expiry,
    )
    .unwrap();
    let signature = peer.run(&["--armor", "--detach-sign"], &clear);
    let signature = std::str::from_utf8(&signature).unwrap();
    assert!(matches!(
        signer.verify_mime(&clear, signature, now).unwrap(),
        rtk_bridges::ingest::Trust::MemberVerified { .. }
    ));
    assert!(signer.verify_mime(b"tampered", signature, now).is_err());
}

#[cfg(feature = "openpgp")]
#[test]
fn protected_email_hides_subject_filenames_and_mime_structure() {
    use pgp::{
        composed::Message,
        types::{KeyDetails, Password},
    };
    let mut rng = rtk_crypto::SeededRng::from_u64(7);
    let secret = mail::recipient(&mut rng);
    let public = secret.to_public_key();
    let now = rtk_env::Clock::now(&rtk_env::SystemClock);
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
    use mailparse::MailHeaderMap;
    let payload = mailparse::parse_mail(clear.as_bytes()).unwrap();
    assert_eq!(payload.ctype.params["hp"], "cipher");
    assert_eq!(
        payload.headers.get_first_value("Subject").unwrap(),
        "Q3 plan"
    );
    assert_eq!(
        payload.headers.get_all_values("HP-Outer"),
        [
            "From: bridge@example.test".to_owned(),
            "To: human@example.test".into(),
            "Date: Thu, 9 Oct 2026 00:00:00 +0000".into(),
            "Subject: Encrypted message".into(),
            format!("Message-ID: <{}@ratatoskr.invalid>", mail.thread().id())
        ]
    );
    assert!(!wire.contains("HP-Outer:"));
    assert_eq!(payload.subparts[0].get_body().unwrap(), "inner text");
    assert_eq!(
        payload.subparts[1].get_body_raw().unwrap(),
        b"private attachment"
    );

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
        .verify(signed_mail.as_bytes(), &signer, "bridge@example.test", now)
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
        &"Reply ü🎵 ".repeat(24),
        &"reply text".repeat(200),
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
    let armor = headers.split_once("-----BEGIN PGP MESSAGE-----").unwrap().1;
    let armor = format!("-----BEGIN PGP MESSAGE-----{armor}");
    let (message, _) = Message::from_armor(std::io::BufReader::new(armor.as_bytes())).unwrap();
    let mut decrypted = message.decrypt(&Password::empty(), &secret).unwrap();
    let clear = decrypted.as_data_vec().unwrap();
    for line in std::str::from_utf8(&clear)
        .unwrap()
        .lines()
        .filter(|line| line.contains("=?UTF-8?B?"))
    {
        assert!(line.len() <= 76, "encoded Subject line {line}");
    }
    let payload = mailparse::parse_mail(&clear).unwrap();
    assert_eq!(
        payload.headers.get_first_value("Subject").unwrap(),
        "Reply ü🎵 ".repeat(24)
    );
    assert_eq!(
        payload.subparts[0].get_body().unwrap(),
        "reply text".repeat(200)
    );
    let copies = payload.headers.get_all_values("HP-Outer");
    assert_eq!(copies.len(), 7);
    for name in ["In-Reply-To", "References"] {
        assert!(copies.contains(&format!(
            "{name}: <{}@ratatoskr.invalid>",
            mail.thread().id()
        )));
    }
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
        None,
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

/// Relay-sealed mail goes only to the encryption subkey of the certificate a live mail-encryption
/// binding names; a certificate the binding does not name is refused whoever supplies it.
#[cfg(feature = "openpgp")]
#[test]
fn only_the_certificate_a_mail_encryption_binding_names_gives_its_encryption_key() {
    use pgp::types::KeyDetails;
    let mut rng = rtk_crypto::SeededRng::from_u64(11);
    let bound = mail::recipient(&mut rng).to_public_key();
    let other = mail::recipient(&mut rng).to_public_key();
    let primary = bound.primary_key.fingerprint().as_bytes().to_vec();
    let principal = rtk_types::PrincipalId::from_bytes([3; 16]);
    let binding = rtk_sdk::MailEncryptionBinding {
        principal,
        fingerprint: rtk_proto::KeyMaterial::OpenPgp {
            fingerprint: primary.clone(),
            primary,
        }
        .id()
        .unwrap()
        .0
        .to_vec(),
        expires_at: Some(rtk_types::Timestamp::from_millis(10_000)),
    };
    let key = rtk_bridges::email::BoundEncryptionKey::from_binding(
        &bound.to_armored_string(Default::default()).unwrap(),
        &binding,
        rtk_types::Timestamp::from_millis(5_000),
    )
    .unwrap();
    assert_eq!(key.principal, principal);
    assert_eq!(key.valid_until, rtk_types::Timestamp::from_millis(10_000));
    for (certificate, binding) in [
        (&other, binding.clone()),
        (
            &bound,
            rtk_sdk::MailEncryptionBinding {
                fingerprint: vec![9; 32],
                ..binding.clone()
            },
        ),
    ] {
        assert_eq!(
            rtk_bridges::email::BoundEncryptionKey::from_binding(
                &certificate.to_armored_string(Default::default()).unwrap(),
                &binding,
                rtk_types::Timestamp::from_millis(5_000),
            )
            .err()
            .map(|error| rtk_types::HasOutcome::outcome(&error)),
            Some(rtk_types::Outcome::SignatureInvalid)
        );
    }
}

/// Review MINOR-2 (PRD §17.6): an encryption subkey its holder revoked, listed before the current
/// one, never decides where relay-sealed mail goes: the current subkey does.
#[cfg(feature = "openpgp")]
#[test]
fn a_revoked_encryption_subkey_listed_first_gives_way_to_the_current_one() {
    use pgp::{
        packet::{SignatureConfig, SignatureType, Subpacket, SubpacketData},
        types::{KeyDetails, Password, Timestamp},
    };
    let mut rng = rtk_crypto::SeededRng::from_u64(12);
    let secret = mail::recipient_with_two_encryption_subkeys(&mut rng);
    let mut public = secret.to_public_key();
    let mut config = SignatureConfig::from_key(
        &mut rng,
        &secret.primary_key,
        SignatureType::SubkeyRevocation,
    )
    .unwrap();
    config.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(
            secret.primary_key.fingerprint(),
        ))
        .unwrap(),
    ];
    let revocation = config
        .sign_subkey_binding(
            &secret.primary_key,
            secret.primary_key.public_key(),
            &Password::empty(),
            &public.public_subkeys[0].key,
        )
        .unwrap();
    public.public_subkeys[0].signatures.push(revocation);
    let primary = public.primary_key.fingerprint().as_bytes().to_vec();
    let binding = rtk_sdk::MailEncryptionBinding {
        principal: rtk_types::PrincipalId::from_bytes([4; 16]),
        fingerprint: rtk_proto::KeyMaterial::OpenPgp {
            fingerprint: primary.clone(),
            primary,
        }
        .id()
        .unwrap()
        .0
        .to_vec(),
        expires_at: Some(rtk_types::Timestamp::from_millis(10_000)),
    };
    let key = rtk_bridges::email::BoundEncryptionKey::from_binding(
        &public.to_armored_string(Default::default()).unwrap(),
        &binding,
        rtk_types::Timestamp::from_millis(5_000),
    );
    assert!(
        key.is_ok(),
        "{:?}",
        key.err()
            .map(|error| rtk_types::HasOutcome::outcome(&error))
    );
}

/// PRD §17.6, §4.11: mail is encrypted only to X25519 subkeys and RSA ones of at least 3072 bits,
/// the signing key floor. Prefer an allowed key even when a newer unsupported subkey exists.
#[cfg(feature = "openpgp")]
#[test]
fn mail_is_encrypted_only_to_keys_on_the_encryption_list() {
    use pgp::{composed::KeyType, crypto::ecc_curve::ECCCurve, types::KeyDetails};
    let now = rtk_types::Timestamp::from_millis(5_000);
    let expires_at = rtk_types::Timestamp::from_millis(10_000);
    let principal = rtk_types::PrincipalId::from_bytes([5; 16]);
    let mut rng = rtk_crypto::SeededRng::from_u64(13);
    // What the binding of a certificate gives, and what naming its last subkey outright gives.
    let mut keys = |subkeys: Vec<KeyType>| {
        let certificate = mail::recipient_with(&mut rng, subkeys).to_public_key();
        let armored = certificate.to_armored_string(Default::default()).unwrap();
        let primary = certificate.primary_key.fingerprint().as_bytes().to_vec();
        let binding = rtk_sdk::MailEncryptionBinding {
            principal,
            fingerprint: rtk_proto::KeyMaterial::OpenPgp {
                fingerprint: primary.clone(),
                primary,
            }
            .id()
            .unwrap()
            .0
            .to_vec(),
            expires_at: Some(expires_at),
        };
        let subkeys: Vec<Vec<u8>> = certificate
            .public_subkeys
            .iter()
            .map(|subkey| subkey.key.fingerprint().as_bytes().to_vec())
            .collect();
        let outcome = |key: rtk_bridges::Result<rtk_bridges::email::BoundEncryptionKey>| {
            key.map(|_| ())
                .map_err(|error| rtk_types::HasOutcome::outcome(&error))
        };
        let bound = rtk_bridges::email::BoundEncryptionKey::from_binding(&armored, &binding, now);
        let named = rtk_bridges::email::BoundEncryptionKey::parse(
            &armored,
            subkeys.last().unwrap(),
            principal,
            expires_at,
        );
        let chosen = rtk_crypto::OpenPgpCert::from_armored(&armored)
            .unwrap()
            .encryption_subkey(std::time::UNIX_EPOCH)
            .map(|(fingerprint, _)| subkeys.iter().position(|key| *key == fingerprint));
        (outcome(bound), outcome(named), chosen)
    };
    let refused = Err(rtk_types::Outcome::PolicyDenied);
    for refused_key in [
        KeyType::ECDH(ECCCurve::P256),
        KeyType::ECDH(ECCCurve::P384),
        KeyType::ECDH(ECCCurve::P521),
        KeyType::X448,
        KeyType::Rsa(2048),
    ] {
        assert_eq!(
            keys(vec![refused_key.clone()]),
            (
                refused.clone(),
                refused.clone(),
                Err(rtk_crypto::CryptoError::UnsupportedAlgorithm)
            ),
            "{refused_key:?}"
        );
        assert_eq!(
            keys(vec![KeyType::X25519, refused_key.clone()]),
            (Ok(()), refused.clone(), Ok(Some(0))),
            "{refused_key:?} beside X25519"
        );
    }
    for accepted in [
        KeyType::ECDH(ECCCurve::Curve25519Legacy),
        KeyType::X25519,
        KeyType::Rsa(3072),
    ] {
        assert_eq!(
            keys(vec![accepted.clone()]),
            (Ok(()), Ok(()), Ok(Some(0))),
            "{accepted:?}"
        );
    }
}

#[cfg(feature = "openpgp")]
fn deliver_to_first_subkey(secret: &pgp::composed::SignedSecretKey, armored: &str) {
    use pgp::{
        composed::Message,
        types::{KeyDetails, Password},
    };
    use rtk_bridges::email::{BoundEncryptionKey, protect};
    let now = rtk_types::Timestamp::from_millis(5000);
    let primary = secret.primary_key.fingerprint().as_bytes().to_vec();
    let until = rtk_types::Timestamp::from_millis(10000);
    let binding = rtk_sdk::MailEncryptionBinding {
        principal: rtk_types::PrincipalId::from_bytes([5; 16]),
        fingerprint: rtk_proto::KeyMaterial::OpenPgp {
            fingerprint: primary.clone(),
            primary,
        }
        .id()
        .unwrap()
        .0
        .to_vec(),
        expires_at: Some(until),
    };
    let fingerprint = secret.secret_subkeys[0].key.fingerprint();
    let mut rng = rtk_crypto::SeededRng::from_u64(42);
    for key in [
        BoundEncryptionKey::parse(armored, fingerprint.as_bytes(), binding.principal, until)
            .unwrap(),
        BoundEncryptionKey::from_binding(armored, &binding, now).unwrap(),
    ] {
        let mail = protect(
            "bridge@example.test",
            "human@example.test",
            "Thu, 9 Oct 2026 00:00:00 +0000",
            "Private",
            "message",
            &[],
            &key,
            now,
            &mut rng,
            None,
        )
        .unwrap();
        let wire = std::str::from_utf8(mail.bytes()).unwrap();
        let start = wire.find("-----BEGIN PGP MESSAGE-----").unwrap();
        let end =
            wire.find("-----END PGP MESSAGE-----").unwrap() + "-----END PGP MESSAGE-----".len();
        let (message, _) =
            Message::from_armor(std::io::BufReader::new(&wire.as_bytes()[start..end])).unwrap();
        let mut clear = message.decrypt(&Password::empty(), secret).unwrap();
        let body = String::from_utf8(clear.as_data_vec().unwrap()).unwrap();
        assert!(body.contains(&data_encoding::BASE64.encode(b"Private")));
    }
}

#[cfg(feature = "openpgp")]
#[test]
fn unknown_subkey_after_a_usable_recipient_keeps_its_binding_separate() {
    let mut rng = rtk_crypto::SeededRng::from_u64(21);
    let secret = mail::recipient_with_two_encryption_subkeys(&mut rng);
    let armored = certificates::unknown_last_subkey(secret.to_public_key());
    deliver_to_first_subkey(&secret, &armored);
}

#[cfg(feature = "openpgp")]
#[test]
fn third_party_p256_certification_neither_blocks_mail_nor_replaces_self_certification() {
    use pgp::{composed::KeyType, crypto::ecc_curve::ECCCurve, types::KeyDetails};
    let mut rng = rtk_crypto::SeededRng::from_u64(22);
    for kind in [
        KeyType::ECDSA(ECCCurve::P384),
        KeyType::ECDSA(ECCCurve::P521),
        KeyType::Ed25519Legacy,
    ] {
        let secret = mail::recipient_key(
            &mut rng,
            kind,
            vec![KeyType::ECDH(ECCCurve::Curve25519Legacy)],
        );
        let mut public = secret.to_public_key();
        certificates::certify_with_p256(&mut rng, &mut public);
        let armored = public.to_armored_string(Default::default()).unwrap();
        let cert = rtk_crypto::OpenPgpCert::from_armored(&armored).unwrap();
        cert.signing_key_expiry(&cert.fingerprint()).unwrap();
        deliver_to_first_subkey(&secret, &armored);
        public.details.users[0].signatures.remove(0);
        assert!(
            rtk_bridges::email::BoundEncryptionKey::parse(
                &public.to_armored_string(Default::default()).unwrap(),
                public.public_subkeys[0].key.fingerprint().as_bytes(),
                rtk_types::PrincipalId::from_bytes([5; 16]),
                rtk_types::Timestamp::from_millis(10000),
            )
            .is_err()
        );
    }
}
