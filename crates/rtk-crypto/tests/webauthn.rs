//! Passkey assertions for a relying party (§4.2, §4.11; spec 02 T-BYO-2), checked against the
//! W3C WebAuthn Level 3 test vectors (§16.2 "ES256 Credential with No Attestation", §16.7
//! "Packed Attestation with ES256 Credential", §16.11 "Packed Attestation with Ed25519
//! Credential"): relying party `example.org`, origin `https://example.org`.
#![cfg(feature = "webauthn")]

use rtk_crypto::{CryptoError, WebAuthnRelyingParty};

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// One assertion of a test vector, with the credential it was made with.
struct Assertion {
    credential_id: Vec<u8>,
    cose_key: Vec<u8>,
    challenge: Vec<u8>,
    authenticator_data: Vec<u8>,
    client_data_json: Vec<u8>,
    signature: Vec<u8>,
}

impl Assertion {
    fn verify(&self, party: &WebAuthnRelyingParty) -> Result<(), CryptoError> {
        party.verify_assertion(
            &self.credential_id,
            &self.cose_key,
            &self.challenge,
            &self.authenticator_data,
            &self.client_data_json,
            &self.signature,
        )
    }
}

/// §16.7: user presence and user verification set (flags `0x0d`).
fn packed_es256() -> Assertion {
    Assertion {
        credential_id: hex("c9a6f5b3462d02873fea0c56862234f99f081728084e511bb7760201a89054a5"),
        cose_key: hex(concat!(
            "a50102032620012158201cf27f25da591208a4239c2e324f104f585525479a29edeedd830f48e77aeae5",
            "22582059e4b7da6c0106e206ce390c93ab98a15a5ec3887e57f0cc2bece803b920c423"
        )),
        challenge: hex("b1106fa46a57bef1781511c0557dc898a03413d5f0f17d244630c194c7e1adb5"),
        authenticator_data: hex(
            "bfabc37432958b063360d3ad6461c9c4735ae7f8edd46592a5e0f01452b2e4b50d00000000",
        ),
        client_data_json: hex(concat!(
            "7b2274797065223a22776562617574686e2e676574222c226368616c6c656e6765223a2273524276",
            "704770587676463446524841565833496d4b4130453958773858306b526a44426c4d666872625522",
            "2c226f726967696e223a2268747470733a2f2f6578616d706c652e6f7267222c2263726f73734f72",
            "6967696e223a66616c73652c22657874726144617461223a22636c69656e74446174614a534f4e20",
            "6d617920626520657874656e6465642077697468206164646974696f6e616c206669656c64732069",
            "6e20746865206675747572652c207375636820617320746869733a20415a4d77794d784962443",
            "82d756775464e7036723851227d"
        )),
        signature: hex(concat!(
            "30450220694969d3ee928de6f02ef23a9c644d7d779916451734a94b432542f498a1ebe90221008b",
            "0819c824218a97152cd099c55bfb1477b29d900a49a64018314f9bfccda163"
        )),
    }
}

/// §16.2: user presence without user verification (flags `0x19`).
fn none_es256() -> Assertion {
    Assertion {
        credential_id: hex("f91f391db4c9b2fde0ea70189cba3fb63f579ba6122b33ad94ff3ec330084be4"),
        cose_key: hex(concat!(
            "a5010203262001215820afefa16f97ca9b2d23eb86ccb64098d20db90856062eb249c33a9b672f26df61",
            "225820930a56b87a2fca66334b03458abf879717c12cc68ed73290af2e2664796b9220"
        )),
        challenge: hex("39c0e7521417ba54d43e8dc95174f423dee9bf3cd804ff6d65c857c9abf4d408"),
        authenticator_data: hex(
            "bfabc37432958b063360d3ad6461c9c4735ae7f8edd46592a5e0f01452b2e4b51900000000",
        ),
        client_data_json: hex(concat!(
            "7b2274797065223a22776562617574686e2e676574222c226368616c6c656e6765223a224f63446e",
            "55685158756c5455506f334a5558543049393770767a7a59425039745a6368587961763031416722",
            "2c226f726967696e223a2268747470733a2f2f6578616d706c652e6f7267222c2263726f73734f72",
            "6967696e223a66616c73657d"
        )),
        signature: hex(concat!(
            "3046022100f50a4e2e4409249c4a853ba361282f09841df4dd4547a13a87780218deffcd38022100",
            "8480ac0f0b93538174f575bf11a1dd5d78c6e486013f937295ea13653e331e87"
        )),
    }
}

fn example_org() -> WebAuthnRelyingParty {
    WebAuthnRelyingParty::new("example.org", "https://example.org").unwrap()
}

/// A passkey on a software authenticator: an ES256 key that signs assertions for `example.org`
/// over whatever authenticator data it is given.
struct SoftwarePasskey(rcgen::KeyPair);

impl SoftwarePasskey {
    fn new() -> Self {
        SoftwarePasskey(rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap())
    }

    /// Its correctly signed assertion whose authenticator data is the RP ID hash, `flags`, a
    /// signature counter and then `tail`.
    fn assert(&self, flags: u8, tail: &[u8]) -> Assertion {
        let point = self.0.public_key_raw();
        let challenge = vec![0x42; 32];
        let authenticator_data = [
            rtk_crypto::sha256(b"example.org").as_slice(),
            &[flags],
            &1u32.to_be_bytes(),
            tail,
        ]
        .concat();
        let client_data_json = format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://example.org","crossOrigin":false}}"#,
            data_encoding::BASE64URL_NOPAD.encode(&challenge)
        )
        .into_bytes();
        let signature = rcgen::SigningKey::sign(
            &self.0,
            &[
                authenticator_data.as_slice(),
                &rtk_crypto::sha256(&client_data_json),
            ]
            .concat(),
        )
        .unwrap();
        Assertion {
            credential_id: vec![0x5a; 32],
            cose_key: [
                &[0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20][..],
                &point[1..33],
                &[0x22, 0x58, 0x20],
                &point[33..65],
            ]
            .concat(),
            challenge,
            authenticator_data,
            client_data_json,
            signature,
        }
    }
}

#[test]
fn an_assertion_made_with_user_verification_verifies() {
    let party = example_org();
    assert_eq!(
        (party.rp_id(), party.origin()),
        ("example.org", "https://example.org")
    );
    packed_es256().verify(&party).unwrap();
}

#[test]
fn an_assertion_for_another_challenge_origin_or_relying_party_is_refused() {
    let mut assertion = packed_es256();
    assertion.challenge[0] ^= 1;
    assert_eq!(
        assertion.verify(&example_org()),
        Err(CryptoError::VerificationFailed)
    );
    // The same relying party with its ceremonies on another origin of the domain.
    let login = WebAuthnRelyingParty::new("example.org", "https://login.example.org").unwrap();
    assert_eq!(
        packed_es256().verify(&login),
        Err(CryptoError::VerificationFailed)
    );
    // Another relying party.
    let other = WebAuthnRelyingParty::new("example.com", "https://example.com").unwrap();
    assert_eq!(
        packed_es256().verify(&other),
        Err(CryptoError::VerificationFailed)
    );
}

#[test]
fn an_assertion_without_user_verification_is_refused() {
    assert_eq!(
        none_es256().verify(&example_org()),
        Err(CryptoError::VerificationFailed)
    );
}

#[test]
fn a_tampered_malformed_or_disallowed_assertion_is_refused() {
    let party = example_org();
    let mut tampered = packed_es256();
    let last = tampered.signature.len() - 1;
    tampered.signature[last] ^= 1;
    assert_eq!(
        tampered.verify(&party),
        Err(CryptoError::VerificationFailed)
    );
    let mut tampered = packed_es256();
    tampered.authenticator_data[33] ^= 1;
    assert_eq!(
        tampered.verify(&party),
        Err(CryptoError::VerificationFailed)
    );
    let mut truncated = packed_es256();
    truncated.authenticator_data.truncate(36);
    assert_eq!(truncated.verify(&party), Err(CryptoError::Malformed));
    let mut garbage = packed_es256();
    garbage.client_data_json = b"{\"type\":".to_vec();
    assert_eq!(garbage.verify(&party), Err(CryptoError::VerificationFailed));
    let mut empty = packed_es256();
    empty.credential_id.clear();
    assert_eq!(empty.verify(&party), Err(CryptoError::Malformed));
    // §16.11's Ed25519 credential is off the allowed list.
    let mut eddsa = packed_es256();
    eddsa.cose_key = hex(concat!(
        "a401010327200621582044e06ddd331c36a8dc667bab52bcae63486c916aa5e339e6acebaa84934bf8",
        "32"
    ));
    assert_eq!(eddsa.verify(&party), Err(CryptoError::UnsupportedAlgorithm));
}

#[test]
fn authenticator_data_that_is_no_complete_envelope_is_refused_though_correctly_signed() {
    // Flags: user present and verified; extension data included; attested credential data
    // included.
    const PRESENT_VERIFIED: u8 = 0x05;
    const EXTENSIONS: u8 = 0x80;
    const ATTESTED: u8 = 0x40;
    let party = example_org();
    let passkey = SoftwarePasskey::new();
    // An authenticator extension output: {"hmac-secret": true}.
    let map = [&[0xa1, 0x6b][..], b"hmac-secret", &[0xf5]].concat();
    // Complete envelopes verify: the fixed part alone, or with one extension map to the end.
    passkey
        .assert(PRESENT_VERIFIED, &[])
        .verify(&party)
        .unwrap();
    passkey
        .assert(PRESENT_VERIFIED | EXTENSIONS, &map)
        .verify(&party)
        .unwrap();
    for (flags, tail) in [
        // Extension data flagged and absent.
        (PRESENT_VERIFIED | EXTENSIONS, vec![]),
        // An extension map followed by more bytes, or cut short.
        (
            PRESENT_VERIFIED | EXTENSIONS,
            [map.as_slice(), &[0x00]].concat(),
        ),
        (PRESENT_VERIFIED | EXTENSIONS, map[..map.len() - 1].to_vec()),
        // Extension data that is no map: an integer, an empty array.
        (PRESENT_VERIFIED | EXTENSIONS, vec![0x01]),
        (PRESENT_VERIFIED | EXTENSIONS, vec![0x80]),
        // Bytes after the fixed part with no extension data flagged.
        (PRESENT_VERIFIED, map.clone()),
        (PRESENT_VERIFIED, vec![0x00]),
        // Attested credential data, which an assertion never carries.
        (PRESENT_VERIFIED | ATTESTED, vec![0; 18]),
    ] {
        assert_eq!(
            passkey.assert(flags, &tail).verify(&party),
            Err(CryptoError::Malformed),
            "flags {flags:#04x}, {tail:02x?}"
        );
    }
}

#[test]
fn a_relying_party_is_a_domain_with_an_exact_origin_on_it() {
    for (rp_id, origin) in [
        ("https://example.org", "https://example.org"),
        ("example.org:443", "https://example.org"),
        ("Example.org", "https://example.org"),
        ("", "https://example.org"),
        ("example.org", "http://example.org"),
        ("example.org", "https://example.org/"),
        ("example.org", "https://evil.org"),
        ("example.org", "https://notexample.org"),
        ("localhost", "ftp://localhost"),
    ] {
        assert_eq!(
            WebAuthnRelyingParty::new(rp_id, origin).unwrap_err(),
            CryptoError::Malformed,
            "{rp_id} {origin}"
        );
    }
    WebAuthnRelyingParty::new("example.org", "https://login.example.org:8443").unwrap();
    WebAuthnRelyingParty::new("localhost", "http://localhost:8080").unwrap();
}

/// Bytes near a valid input: some replaced, then cut or lengthened.
fn mutated(valid: Vec<u8>) -> impl proptest::strategy::Strategy<Value = Vec<u8>> {
    use proptest::prelude::*;
    let length = valid.len();
    (
        proptest::collection::vec((0..length, any::<u8>()), 0..6),
        0..=length,
        proptest::collection::vec(any::<u8>(), 0..24),
        any::<bool>(),
    )
        .prop_map(move |(edits, cut, tail, shorten)| {
            let mut bytes = valid.clone();
            for (position, byte) in edits {
                bytes[position] = byte;
            }
            if shorten {
                bytes.truncate(cut);
            }
            bytes.extend(tail);
            bytes
        })
}

proptest::proptest! {
    /// §22.8: what a browser sends is untrusted. Nothing panics, and only the unchanged assertion
    /// verifies.
    #[test]
    fn arbitrary_and_mutated_assertions_never_panic_or_verify(
        data in mutated(packed_es256().authenticator_data),
        client in mutated(packed_es256().client_data_json),
        signature in mutated(packed_es256().signature),
        key in mutated(packed_es256().cose_key),
        noise in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..512),
        field in 0..8,
    ) {
        let party = example_org();
        let valid = packed_es256();
        let mut sent = packed_es256();
        match field {
            0 => sent.authenticator_data = data,
            1 => sent.client_data_json = client,
            2 => sent.signature = signature,
            3 => sent.cose_key = key,
            4 => sent.authenticator_data = noise,
            5 => sent.client_data_json = noise,
            6 => sent.signature = noise,
            _ => sent.cose_key = noise,
        }
        let unchanged = sent.authenticator_data == valid.authenticator_data
            && sent.client_data_json == valid.client_data_json
            && sent.signature == valid.signature
            && sent.cose_key == valid.cose_key;
        proptest::prop_assert_eq!(sent.verify(&party).is_ok(), unchanged);
    }

    /// The same for what registers a passkey.
    #[test]
    fn arbitrary_registrations_never_panic_or_register(
        attestation in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..512),
        client in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..512),
        id in "[A-Za-z0-9_-]{0,64}",
        raw in ".{0,64}",
    ) {
        let party = example_org();
        let (_, registration) = party.start_registration(b"user", "name");
        let encode = |bytes: &[u8]| data_encoding::BASE64URL_NOPAD.encode(bytes);
        for attestation in [encode(&attestation), raw] {
            proptest::prop_assert!(
                party
                    .finish_registration(&registration, &id, &attestation, &encode(&client))
                    .is_err()
            );
        }
    }
}
