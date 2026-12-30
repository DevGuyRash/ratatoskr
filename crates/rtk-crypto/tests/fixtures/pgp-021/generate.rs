//! GitHub Actions run 52098256141 generated the five public .pgp files with pgp 0.21.0.
//! §4.11 compatibility fixtures. Copy to crates/rtk-crypto/tests/generate.rs
//! at 3451865a2 and run cargo test -p rtk-crypto --features openpgp --test generate
//! -- --nocapture --test-threads=1. Hex-decode each fixture line to the named file in pgp-021.
//! Each run uses fresh keys and emits only public packets.
use pgp::composed::{
    DetachedSignature, EncryptionCaps, KeyType, SecretKeyParamsBuilder, SubkeyParamsBuilder,
};
use pgp::crypto::hash::HashAlgorithm;
use pgp::packet::{
    KeyFlags, Packet, RevocationCode, SignatureConfig, SignatureType, Subpacket, SubpacketData,
};
use pgp::ser::Serialize;
use pgp::types::{Duration, KeyDetails, Password, Timestamp};
use rand_core::OsRng;

fn emit(name: &str, packet: &impl Serialize) {
    let bytes = packet.to_bytes().unwrap();
    print!("fixture {name}.pgp ");
    for byte in bytes {
        print!("{byte:02x}");
    }
    println!();
}

#[test]
fn generate() {
    let key = SecretKeyParamsBuilder::default()
        .key_type(KeyType::Ed25519)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id("Compatibility".into())
        .subkey(
            SubkeyParamsBuilder::default()
                .key_type(KeyType::Ed25519)
                .can_sign(true)
                .build()
                .unwrap(),
        )
        .subkey(
            SubkeyParamsBuilder::default()
                .key_type(KeyType::X25519)
                .can_encrypt(EncryptionCaps::All)
                .build()
                .unwrap(),
        )
        .build()
        .unwrap()
        .generate(OsRng)
        .unwrap();
    let primary = &key.primary_key;
    let hash = HashAlgorithm::Sha256;
    let password = Password::empty();
    let data = include_bytes!("fixtures/statement.bin");
    emit("full", &key.to_public_key());
    emit(
        "subkey-sig",
        &DetachedSignature::sign_binary_data(
            OsRng,
            &key.secret_subkeys[0].key,
            &password,
            hash,
            &data[..],
        )
        .unwrap(),
    );
    let sign = |typ, extra: Vec<Subpacket>| {
        let mut config = SignatureConfig::v4(typ, primary.algorithm(), hash);
        config.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
                primary.created_at().as_secs() + 1,
            )))
            .unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
        ];
        config.hashed_subpackets.extend(extra);
        let sig = config
            .sign_key(primary, &password, primary.public_key())
            .unwrap();
        sig.verify_key(primary.public_key()).unwrap();
        Packet::Signature(sig)
    };
    emit(
        "revocation",
        &sign(
            SignatureType::KeyRevocation,
            vec![
                Subpacket::regular(SubpacketData::RevocationReason(
                    RevocationCode::KeyCompromised,
                    "lost".into(),
                ))
                .unwrap(),
            ],
        ),
    );
    let mut flags = KeyFlags::default();
    flags.set_sign(true);
    for (name, critical) in [("regular", false), ("critical", true)] {
        let make = if critical {
            Subpacket::critical
        } else {
            Subpacket::regular
        };
        let mut fields = vec![
            Subpacket::regular(SubpacketData::KeyFlags(flags.clone())).unwrap(),
            // The writer refuses critical Other. Its raw experimental variant
            // emits the same type octet. Both readers decode 99 as Other.
            make(SubpacketData::Experimental(99, vec![1].into())).unwrap(),
        ];
        for seconds in [0, 60, 120] {
            fields.push(
                Subpacket::regular(SubpacketData::SignatureExpirationTime(Duration::from_secs(
                    seconds,
                )))
                .unwrap(),
            );
        }
        emit(name, &sign(SignatureType::Key, fields));
    }
}
