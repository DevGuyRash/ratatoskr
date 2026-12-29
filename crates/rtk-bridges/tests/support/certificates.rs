//! PRD §17.6. Public recipient certificates with additional OpenPGP packets.
use super::mail;
use pgp::composed::SignedPublicKey;

pub fn unknown_last_subkey(mut public: SignedPublicKey) -> String {
    use pgp::ser::Serialize;
    let last = public.public_subkeys.pop().unwrap();
    let mut bytes = public.to_bytes().unwrap();
    let mut extra = last.to_bytes().unwrap();
    // New-format header with one length octet, followed by the v4 version.
    assert_eq!(extra[0], 0xce);
    assert_eq!(extra[2], 4);
    extra[2] = 5;
    bytes.extend(extra);
    format!(
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n{}\n-----END PGP PUBLIC KEY BLOCK-----\n",
        data_encoding::BASE64.encode(&bytes)
    )
}

pub fn certify_with_p256(rng: &mut rtk_crypto::SeededRng, public: &mut SignedPublicKey) {
    use pgp::{
        composed::KeyType,
        crypto::{ecc_curve::ECCCurve, hash::HashAlgorithm},
        packet::{SignatureConfig, SignatureType, Subpacket, SubpacketData},
        types::{KeyDetails, Password, Tag, Timestamp},
    };
    let other = mail::recipient_key(rng, KeyType::ECDSA(ECCCurve::P256), vec![]);
    let issuer = &other.primary_key;
    let user = &mut public.details.users[0];
    let mut config = SignatureConfig::v4(
        SignatureType::CertPositive,
        issuer.algorithm(),
        HashAlgorithm::Sha256,
    );
    config.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(issuer.fingerprint())).unwrap(),
    ];
    let sig = config
        .sign_certification_third_party(
            issuer,
            &Password::empty(),
            &public.primary_key,
            Tag::UserId,
            &user.id,
        )
        .unwrap();
    sig.verify_third_party_certification(
        &public.primary_key,
        issuer.public_key(),
        Tag::UserId,
        &user.id,
    )
    .unwrap();
    user.signatures.push(sig);
}
