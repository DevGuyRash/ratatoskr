use proptest::prelude::*;
use rtk_authority::*;
use serde::{Serialize, de::DeserializeOwned};

fn canonical<T: Serialize + DeserializeOwned>(bytes: &[u8]) {
    if let Ok(value) = rtk_codec::from_slice_with_limits::<T>(
        bytes,
        rtk_codec::Limits {
            max_size: 4096,
            max_depth: 16,
            max_seq_len: 128,
        },
    ) {
        assert_eq!(rtk_codec::to_vec(&value).unwrap(), bytes);
    }
}
proptest! {
    #![proptest_config(ProptestConfig { rng_seed: proptest::test_runner::RngSeed::Fixed(719), failure_persistence: None, ..ProptestConfig::default() })]
    #[test]
    fn hostile_handler_messages_are_bounded_and_canonical(bytes in prop::collection::vec(any::<u8>(),0..4096)) {
        canonical::<rtk_proto::Signed<OperatorCommand<IssueTicket>>>(&bytes);
        canonical::<rtk_proto::Signed<CodeSelection>>(&bytes);
        canonical::<rtk_proto::Signed<DeviceCodePoll>>(&bytes);
        canonical::<rtk_proto::Signed<CommitRequest>>(&bytes);
        canonical::<CosignRequest>(&bytes);
        canonical::<ForwardRequest>(&bytes);
        canonical::<MonitorRegistration>(&bytes);
        canonical::<VerifierConfiguration>(&bytes);
        canonical::<VerifierTransition>(&bytes);
        canonical::<AnchoredVerifierTransition>(&bytes);
        canonical::<BindingAuthorization>(&bytes);
    }
    #[test]
    fn structured_signed_decisions_roundtrip_and_reject_corruption(seed in any::<u64>(), principal in any::<[u8;16]>(), nonce in any::<[u8;16]>(), name in "[a-z]{1,16}", offset in any::<usize>()) {
        use rtk_crypto::{KeyClass, SeededRng, SigningKey};
        use rtk_proto::Signed;
        use rtk_types::{PrincipalId, Timestamp};
        let mut rng = SeededRng::from_u64(seed);
        let signer = SigningKey::generate(&mut rng, KeyClass::Controller);
        let principal = PrincipalId::from_bytes(principal);
        let value = Signed::sign(ControllerHandleRequest { principal, action: HandleAction::Rename { principal, new_handle: format!("{name}@example.org") }, nonce, issued_at: Timestamp::from_millis(1), expiry: Timestamp::from_millis(60_001) }, &signer).unwrap();
        let bytes = rtk_codec::to_vec(&value).unwrap();
        let decoded: Signed<ControllerHandleRequest> = rtk_codec::from_slice(&bytes).unwrap();
        prop_assert_eq!(&decoded, &value);
        prop_assert!(decoded.verify(&signer.verifying_key()).is_ok());
        let cut = offset % bytes.len();
        prop_assert!(rtk_codec::from_slice::<Signed<ControllerHandleRequest>>(&bytes[..cut]).is_err());
        let mut corrupt = bytes.clone(); corrupt[cut] ^= 1;
        if let Ok(decoded) = rtk_codec::from_slice::<Signed<ControllerHandleRequest>>(&corrupt) {
            prop_assert!(decoded.verify(&signer.verifying_key()).is_err());
        }
        let mut extra = bytes; extra.push(0);
        prop_assert!(rtk_codec::from_slice::<Signed<ControllerHandleRequest>>(&extra).is_err());
    }
    #[test]
    fn normalization_never_panics_and_accepted_handles_are_idempotent(input in ".{0,512}") {
        if let Ok(handle)=rtk_identity::normalize_handle(&input) {
            prop_assert_eq!(rtk_identity::normalize_handle(&handle.as_str()).unwrap(),handle);
        }
    }
}

#[cfg(feature = "openpgp")]
#[test]
fn openpgp_revocation_is_self_authenticating_and_key_bound() {
    let live = include_bytes!("../../rtk-crypto/tests/fixtures/openpgp-cert.asc");
    let revoked = include_bytes!("../../rtk-crypto/tests/fixtures/openpgp-cert-revoked.asc");
    let cert = rtk_crypto::OpenPgpCert::from_armored(std::str::from_utf8(live).unwrap()).unwrap();
    let key = rtk_proto::KeyMaterial::OpenPgp {
        fingerprint: cert.fingerprint(),
        primary: cert.fingerprint(),
    };
    assert!(verify_external_revocation(&key, live).unwrap().is_none());
    let evidence = verify_external_revocation(&key, revoked).unwrap().unwrap();
    assert_eq!(evidence.document_digest, rtk_crypto::sha256(revoked));
    assert!(
        verify_external_revocation(
            &rtk_proto::KeyMaterial::OpenPgp {
                fingerprint: vec![1; 20],
                primary: vec![1; 20]
            },
            revoked
        )
        .is_err()
    );
}

#[cfg(feature = "openpgp")]
proptest! {
    #![proptest_config(ProptestConfig { rng_seed: proptest::test_runner::RngSeed::Fixed(719), failure_persistence: None, ..ProptestConfig::default() })]
    #[test]
    fn untrusted_external_documents_never_panic(bytes in prop::collection::vec(any::<u8>(),0..4096)) {
        let key=rtk_proto::KeyMaterial::OpenPgp {fingerprint:vec![1;20],primary:vec![1;20]};
        let _=verify_external_revocation(&key,&bytes);
    }
}

#[cfg(feature = "openpgp")]
#[test]
fn subkey_revocation_verifies_the_primary_signature_and_compromise_time() {
    use pgp::{
        composed::{ArmorOptions, KeyType, SignedKeyDetails, SignedPublicKey, SignedPublicSubKey},
        packet::{
            PubKeyInner, PublicKey, PublicSubkey, RevocationCode, SecretKey, SignatureConfig,
            SignatureType, Subpacket, SubpacketData,
        },
        types::{KeyDetails, KeyVersion, Password, Timestamp},
    };
    let mut rng = rtk_crypto::SeededRng::from_u64(202);
    let created = Timestamp::from_secs(1_700_000_000);
    let compromised = Timestamp::from_secs(1_700_001_000);
    let (public, secret) = KeyType::Ed25519.generate(&mut rng).unwrap();
    let primary = PublicKey::from_inner(
        PubKeyInner::new(
            KeyVersion::V6,
            KeyType::Ed25519.to_alg(),
            created,
            None,
            public,
        )
        .unwrap(),
    )
    .unwrap();
    let secret = SecretKey::new(primary.clone(), secret).unwrap();
    let (public, _) = KeyType::Ed25519.generate(&mut rng).unwrap();
    let subkey = PublicSubkey::from_inner(
        PubKeyInner::new(
            KeyVersion::V6,
            KeyType::Ed25519.to_alg(),
            created,
            None,
            public,
        )
        .unwrap(),
    )
    .unwrap();
    let mut config = SignatureConfig::from_key(&mut rng, &secret, SignatureType::Key).unwrap();
    config.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(created)).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
    ];
    let direct = config
        .sign_key(&secret, &Password::empty(), &primary)
        .unwrap();
    let mut config =
        SignatureConfig::from_key(&mut rng, &secret, SignatureType::SubkeyBinding).unwrap();
    config.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(created)).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
    ];
    let binding = config
        .sign_subkey_binding(&secret, &primary, &Password::empty(), &subkey)
        .unwrap();
    let mut certificate = SignedPublicKey::new(
        primary.clone(),
        SignedKeyDetails::new(vec![], vec![direct], vec![], vec![]),
        vec![SignedPublicSubKey::new(subkey.clone(), vec![binding])],
    );
    let material = rtk_proto::KeyMaterial::OpenPgp {
        fingerprint: subkey.fingerprint().as_bytes().to_vec(),
        primary: primary.fingerprint().as_bytes().to_vec(),
    };
    let live = certificate
        .to_armored_bytes(ArmorOptions::default())
        .unwrap();
    assert!(
        verify_external_revocation(&material, &live)
            .unwrap()
            .is_none()
    );
    let mut config =
        SignatureConfig::from_key(&mut rng, &secret, SignatureType::SubkeyRevocation).unwrap();
    config.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(compromised)).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
        Subpacket::regular(SubpacketData::RevocationReason(
            RevocationCode::KeyCompromised,
            b"compromised".to_vec().into(),
        ))
        .unwrap(),
    ];
    let metadata = config.hashed_subpackets.clone();
    let signature = config
        .sign_subkey_binding(&secret, &primary, &Password::empty(), &subkey)
        .unwrap();
    let (wrong_public, wrong_secret) = KeyType::Ed25519.generate(&mut rng).unwrap();
    let wrong_public = PublicKey::from_inner(
        PubKeyInner::new(
            KeyVersion::V6,
            KeyType::Ed25519.to_alg(),
            created,
            None,
            wrong_public,
        )
        .unwrap(),
    )
    .unwrap();
    let wrong_secret = SecretKey::new(wrong_public, wrong_secret).unwrap();
    let mut forged =
        SignatureConfig::from_key(&mut rng, &wrong_secret, SignatureType::SubkeyRevocation)
            .unwrap();
    forged.hashed_subpackets = metadata;
    let forged = forged
        .sign_subkey_binding(&wrong_secret, &primary, &Password::empty(), &subkey)
        .unwrap();
    certificate.public_subkeys[0].signatures.push(forged);
    assert!(
        verify_external_revocation(
            &material,
            &certificate
                .to_armored_bytes(ArmorOptions::default())
                .unwrap()
        )
        .unwrap()
        .is_none()
    );
    certificate.public_subkeys[0].signatures.pop();
    certificate.public_subkeys[0].signatures.push(signature);
    let revoked = certificate
        .to_armored_bytes(ArmorOptions::default())
        .unwrap();
    let evidence = verify_external_revocation(&material, &revoked)
        .unwrap()
        .unwrap();
    assert_eq!(
        evidence.compromised_since,
        Some(rtk_types::Timestamp::from_millis(
            u64::from(compromised.as_secs()) * 1000
        ))
    );
    let primary_material = rtk_proto::KeyMaterial::OpenPgp {
        fingerprint: primary.fingerprint().as_bytes().to_vec(),
        primary: primary.fingerprint().as_bytes().to_vec(),
    };
    assert!(
        verify_external_revocation(&primary_material, &revoked)
            .unwrap()
            .is_none()
    );
}
