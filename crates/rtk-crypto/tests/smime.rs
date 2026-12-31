#![cfg(feature = "smime")]
//! S/MIME keys as external signers (PRD §4.11, §17.6): a mail signature proves a key signed these
//! bytes and nothing about who holds it.
use rtk_crypto::{CryptoError, SmimeRecipient, verify_smime_detached};
use rtk_testkit::smime::MailKey;
use rtk_types::{DurationMs, Timestamp};

fn now() -> Timestamp {
    rtk_env::Clock::now(&rtk_env::SystemClock)
}
const MAIL: &[u8] = b"Content-Type: text/plain\r\n\r\nhello\r\n";

#[test]
fn a_mail_signature_names_the_key_that_made_it_and_covers_exactly_these_bytes() {
    let key = MailKey::new("member@example.test");
    for signature in [key.sign(MAIL), key.sign_streaming(MAIL)] {
        let signer = verify_smime_detached(MAIL, &signature, now()).unwrap();
        assert_eq!(signer.spki, key.spki());
        assert!(signer.not_after > now());
        for changed in [&b"Content-Type: text/plain\r\n\r\nHello\r\n"[..], b""] {
            assert!(verify_smime_detached(changed, &signature, now()).is_err());
        }
    }
    // When it was made is the signer's word, under the signature. Without it there is none.
    let at = |seconds: Option<i64>| {
        verify_smime_detached(MAIL, &key.sign_streaming_at(MAIL, seconds), now())
            .unwrap()
            .signed_at
    };
    assert_eq!(
        at(Some(1_700_000_000)),
        Some(Timestamp::from_millis(1_700_000_000_000))
    );
    assert_eq!(at(None), None);
    // Another key's signature names that key: who is meant is the binding's to say.
    let other = MailKey::new("member@example.test");
    let signer = verify_smime_detached(MAIL, &other.sign(MAIL), now()).unwrap();
    assert_ne!(signer.spki, key.spki());
}

#[test]
fn a_certificate_out_of_its_time_or_for_another_purpose_signs_no_mail() {
    let key = MailKey::new("member@example.test");
    let signature = key.sign(MAIL);
    for at in [
        now().saturating_add(DurationMs::from_days(30)),
        Timestamp::from_millis(1_000),
    ] {
        assert_eq!(
            verify_smime_detached(MAIL, &signature, at).unwrap_err(),
            CryptoError::VerificationFailed
        );
    }
    let server = MailKey::for_purpose(
        "member@example.test",
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
    );
    assert_eq!(
        verify_smime_detached(MAIL, &server.sign(MAIL), now()).unwrap_err(),
        CryptoError::VerificationFailed
    );
}

#[test]
fn mail_encrypted_to_a_key_is_read_with_that_key_alone_and_only_unchanged() {
    let mut rng = rtk_crypto::SeededRng::from_u64(7);
    let holders = [
        MailKey::new("member@example.test"),
        MailKey::on_curve("member@example.test", &rcgen::PKCS_ECDSA_P384_SHA384),
        MailKey::on_curve("member@example.test", &rcgen::PKCS_ECDSA_P521_SHA512),
        MailKey::rsa("member@example.test", rcgen::RsaKeySize::_3072),
    ];
    let stranger = MailKey::new("member@example.test");
    for holder in &holders {
        let to = SmimeRecipient::from_pem(&holder.certificate(), now()).unwrap();
        assert_eq!(to.spki().unwrap(), holder.spki());
        let sealed = to.encrypt(MAIL, &mut rng).unwrap();
        assert_eq!(holder.open(&sealed).as_deref(), Some(MAIL));
        assert!(!sealed.windows(5).any(|part| part == b"hello"));
        let mut changed = sealed.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert_eq!(holder.open(&changed), None);
    }
    let to = SmimeRecipient::from_pem(&holders[0].certificate(), now()).unwrap();
    let sealed = to.encrypt(MAIL, &mut rng).unwrap();
    assert_eq!(stranger.open(&sealed), None);
    assert_ne!(sealed, to.encrypt(MAIL, &mut rng).unwrap());
}

#[test]
fn a_certificate_that_is_not_for_receiving_mail_is_refused() {
    let read = |key: &MailKey, at| {
        SmimeRecipient::from_pem(&key.certificate(), at)
            .map(|_| ())
            .unwrap_err()
    };
    let key = MailKey::new("member@example.test");
    let later = now().saturating_add(DurationMs::from_days(30));
    assert_eq!(read(&key, later), CryptoError::VerificationFailed);
    let address = "member@example.test";
    let signs = MailKey::limited_to(address, vec![rcgen::KeyUsagePurpose::DigitalSignature]);
    assert_eq!(read(&signs, now()), CryptoError::VerificationFailed);
    let server = MailKey::for_purpose(address, rcgen::ExtendedKeyUsagePurpose::ServerAuth);
    assert_eq!(read(&server, now()), CryptoError::VerificationFailed);
    let small = MailKey::rsa(address, rcgen::RsaKeySize::_2048);
    assert_eq!(read(&small, now()), CryptoError::UnsupportedAlgorithm);
    // Which of two is meant would be a guess.
    let two = [key.certificate(), key.certificate()].concat();
    assert!(SmimeRecipient::from_pem(&two, now()).is_err());
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(256))]
    /// A signature is attacker-made input: any damage is refused, never a panic.
    #[test]
    fn a_damaged_signature_is_refused(
        at in 0usize..4096,
        byte in proptest::num::u8::ANY,
        cut in 0usize..4096,
        noise in proptest::collection::vec(proptest::num::u8::ANY, 0..256),
    ) {
        static SIGNED: std::sync::OnceLock<(Vec<u8>, Vec<u8>)> = std::sync::OnceLock::new();
        let (signature, spki) = SIGNED.get_or_init(|| {
            let key = MailKey::new("member@example.test");
            (key.sign_streaming(MAIL), key.spki())
        });
        let _ = verify_smime_detached(MAIL, &noise, now());
        let _ = verify_smime_detached(MAIL, &signature[..cut.min(signature.len())], now());
        let mut damaged = signature.clone();
        let at = at % damaged.len();
        damaged[at] = byte;
        if let Ok(signer) = verify_smime_detached(MAIL, &damaged, now()) {
            // Certificate fields nobody relies on may change; the key and the content may not.
            proptest::prop_assert_eq!(&signer.spki, spki);
        }
    }
}
