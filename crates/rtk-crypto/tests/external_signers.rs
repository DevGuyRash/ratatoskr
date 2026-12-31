//! External keys as signers of domain-separated statements (§4.11), checked against signatures
//! made by the reference tools: OpenSSH's `ssh-keygen -Y sign` and GnuPG. The fixtures and the
//! script that regenerates them are in `tests/fixtures/`.
#![cfg(any(feature = "sshsig", feature = "openpgp"))]

use rtk_crypto::{KeyClass, StatementClass, signed_bytes};

const CONTROLLER_TEST: StatementClass =
    StatementClass::new("ratatoskr.controller-test", KeyClass::Controller);
const OTHER_CLASS: StatementClass =
    StatementClass::new("ratatoskr.other-test", KeyClass::Controller);

fn statement() -> (&'static str, u64) {
    ("principal-P", 1_700_000_000)
}

fn fixture(name: &str) -> String {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{path}: {error}"))
}

#[test]
fn the_fixtures_sign_exactly_the_domain_separated_statement() {
    let path = format!(
        "{}/tests/fixtures/statement.bin",
        env!("CARGO_MANIFEST_DIR")
    );
    assert_eq!(
        signed_bytes(CONTROLLER_TEST, &statement()).unwrap(),
        std::fs::read(path).unwrap()
    );
}

/// Wrap arbitrary bytes in an armor block, so hostile input reaches the packet parsers.
fn armor(label: &str, bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut body = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().fold(0u32, |n, b| (n << 8) | u32::from(*b)) << (8 * (3 - chunk.len()));
        for i in 0..4 {
            if i <= chunk.len() {
                body.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                body.push('=');
            }
        }
    }
    format!("-----BEGIN {label}-----\n\n{body}\n-----END {label}-----\n")
}

#[cfg(feature = "sshsig")]
mod sshsig {
    use proptest::prelude::*;
    use rtk_crypto::{CryptoError, SSHSIG_CONTROLLER_NAMESPACE, SshPublicKey, verify_sshsig};

    use super::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn hostile_ssh_input_never_panics(
            line in ".{0,200}",
            bytes in proptest::collection::vec(any::<u8>(), 0..400),
        ) {
            let _ = SshPublicKey::from_openssh(&line);
            let key = SshPublicKey::from_openssh(&fixture("ssh-ed25519.pub")).unwrap();
            let armored = armor("SSH SIGNATURE", &bytes);
            prop_assert!(verify_sshsig(&key, SSHSIG_CONTROLLER_NAMESPACE, CONTROLLER_TEST, &statement(), &armored, false).is_err());
        }
    }

    /// §21.4: the installed OpenSSH signs a statement with a key it makes, and only that statement
    /// verifies.
    #[test]
    fn stock_ssh_keygen_signs_what_this_crate_verifies() {
        let directory = tempfile::tempdir().unwrap();
        let ssh_keygen = |arguments: &str| {
            let status = std::process::Command::new("ssh-keygen")
                .current_dir(directory.path())
                .args(arguments.split(' '))
                .status()
                .expect("OpenSSH is required for interoperability");
            assert!(status.success(), "ssh-keygen {arguments}");
        };
        let read = |name: &str| std::fs::read_to_string(directory.path().join(name)).unwrap();
        let signed = signed_bytes(CONTROLLER_TEST, &statement()).unwrap();
        std::fs::write(directory.path().join("statement"), signed).unwrap();
        // An empty argument after `-N`: the key has no passphrase.
        ssh_keygen("-q -t ed25519 -N  -f key");
        ssh_keygen(&format!(
            "-q -Y sign -n {SSHSIG_CONTROLLER_NAMESPACE} -f key statement"
        ));
        let key = SshPublicKey::from_openssh(&read("key.pub")).unwrap();
        let signature = read("statement.sig");
        let verify = |class| {
            verify_sshsig(
                &key,
                SSHSIG_CONTROLLER_NAMESPACE,
                class,
                &statement(),
                &signature,
                false,
            )
        };
        assert_eq!(verify(CONTROLLER_TEST), Ok(()));
        assert_eq!(verify(OTHER_CLASS), Err(CryptoError::VerificationFailed));
    }

    #[test]
    fn an_openssh_signature_verifies_in_the_controller_namespace() {
        let key = SshPublicKey::from_openssh(&fixture("ssh-ed25519.pub")).unwrap();
        assert!(key.fingerprint().starts_with("SHA256:"));
        let signature = fixture("sshsig-controller.sig");
        assert_eq!(
            verify_sshsig(
                &key,
                SSHSIG_CONTROLLER_NAMESPACE,
                CONTROLLER_TEST,
                &statement(),
                &signature,
                false
            ),
            Ok(())
        );
        // Another statement class, another value, or another namespace fails.
        let refused = Err(CryptoError::VerificationFailed);
        assert_eq!(
            verify_sshsig(
                &key,
                SSHSIG_CONTROLLER_NAMESPACE,
                OTHER_CLASS,
                &statement(),
                &signature,
                false
            ),
            refused
        );
        assert_eq!(
            verify_sshsig(
                &key,
                SSHSIG_CONTROLLER_NAMESPACE,
                CONTROLLER_TEST,
                &("principal-Q", 1_700_000_000u64),
                &signature,
                false
            ),
            refused
        );
        assert_eq!(
            verify_sshsig(
                &key,
                SSHSIG_CONTROLLER_NAMESPACE,
                CONTROLLER_TEST,
                &statement(),
                &fixture("sshsig-wrong-namespace.sig"),
                false
            ),
            refused
        );
        // A plain key has no authenticator data, so it cannot show user verification.
        assert_eq!(
            verify_sshsig(
                &key,
                SSHSIG_CONTROLLER_NAMESPACE,
                CONTROLLER_TEST,
                &statement(),
                &signature,
                true
            ),
            refused
        );
    }

    #[test]
    fn keys_off_the_allowed_list_and_garbage_are_refused() {
        assert_eq!(
            SshPublicKey::from_openssh(&fixture("ssh-ecdsa.pub")),
            Err(CryptoError::UnsupportedAlgorithm)
        );
        assert_eq!(
            SshPublicKey::from_openssh("ssh-ed25519 not-base64"),
            Err(CryptoError::Malformed)
        );
        let key = SshPublicKey::from_openssh(&fixture("ssh-ed25519.pub")).unwrap();
        assert_eq!(
            verify_sshsig(
                &key,
                "ratatoskr-controller",
                CONTROLLER_TEST,
                &statement(),
                "x",
                false
            ),
            Err(CryptoError::Malformed)
        );
    }

    const APPLICATION: &str = "ssh:";

    /// A FIDO authenticator's `sk-ssh-ed25519` sshsig over the test statement with `flags` in
    /// its signed authenticator data, made the way OpenSSH's security-key middleware does.
    fn fido_signed(flags: u8) -> (SshPublicKey, String) {
        use ed25519_dalek::Signer;
        use ssh_key::public::{Ed25519PublicKey, KeyData, SkEd25519};
        use ssh_key::{Algorithm, HashAlg, LineEnding, SshSig};

        let authenticator = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let key = KeyData::SkEd25519(SkEd25519::new(
            Ed25519PublicKey(authenticator.verifying_key().to_bytes()),
            APPLICATION,
        ));
        let message = signed_bytes(CONTROLLER_TEST, &statement()).unwrap();
        let signed_data =
            SshSig::signed_data(SSHSIG_CONTROLLER_NAMESPACE, HashAlg::Sha512, &message).unwrap();
        let counter = 9u32.to_be_bytes();
        let mut assertion = rtk_crypto::sha256(APPLICATION.as_bytes()).to_vec();
        assertion.push(flags);
        assertion.extend_from_slice(&counter);
        assertion.extend_from_slice(&rtk_crypto::sha256(&signed_data));
        let mut data = authenticator.sign(&assertion).to_bytes().to_vec();
        data.push(flags);
        data.extend_from_slice(&counter);
        let signature = ssh_key::Signature::new(Algorithm::SkEd25519, data).unwrap();
        let sshsig = SshSig::new(
            key.clone(),
            SSHSIG_CONTROLLER_NAMESPACE,
            HashAlg::Sha512,
            signature,
        )
        .unwrap();
        let line = ssh_key::PublicKey::from(key).to_openssh().unwrap();
        (
            SshPublicKey::from_openssh(&line).unwrap(),
            sshsig.to_pem(LineEnding::LF).unwrap(),
        )
    }

    #[test]
    fn fido_signatures_need_user_presence_and_verification_when_required() {
        let verify = |flags: u8, require_user_verification: bool| {
            let (key, signature) = fido_signed(flags);
            verify_sshsig(
                &key,
                SSHSIG_CONTROLLER_NAMESPACE,
                CONTROLLER_TEST,
                &statement(),
                &signature,
                require_user_verification,
            )
        };
        let refused = Err(CryptoError::VerificationFailed);
        // Presence alone: enough unless the role requires verification.
        assert_eq!(verify(0x01, false), Ok(()));
        assert_eq!(verify(0x01, true), refused);
        // Presence and verification: enough either way.
        assert_eq!(verify(0x05, false), Ok(()));
        assert_eq!(verify(0x05, true), Ok(()));
        // Correctly signed, but without presence (a `no-touch-required` key): refused.
        assert_eq!(verify(0x00, false), refused);
        assert_eq!(verify(0x04, true), refused);
    }

    #[test]
    fn small_order_ed25519_keys_are_refused() {
        use ssh_key::public::{Ed25519PublicKey, KeyData, SkEd25519};
        use ssh_key::{Algorithm, HashAlg, SshSig};

        // The identity point: with R = identity and s = 0, the permissive Ed25519 equation holds
        // for every message, so anyone can "sign" for this key.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let plain = KeyData::Ed25519(Ed25519PublicKey(identity));
        let fido = KeyData::SkEd25519(SkEd25519::new(Ed25519PublicKey(identity), APPLICATION));

        let message = signed_bytes(CONTROLLER_TEST, &statement()).unwrap();
        let mut forged = [0u8; 64];
        forged[0] = 1;
        let forgery = SshSig::new(
            plain.clone(),
            SSHSIG_CONTROLLER_NAMESPACE,
            HashAlg::Sha512,
            ssh_key::Signature::new(Algorithm::Ed25519, forged.to_vec()).unwrap(),
        )
        .unwrap();
        // The adopted verifier alone accepts the forgery ...
        let parsed = ssh_key::PublicKey::from(plain.clone());
        assert!(
            parsed
                .verify(SSHSIG_CONTROLLER_NAMESPACE, &message, &forgery)
                .is_ok()
        );
        // ... so such keys are refused before any signature is considered.
        for key in [plain, fido] {
            let line = ssh_key::PublicKey::from(key).to_openssh().unwrap();
            assert_eq!(
                SshPublicKey::from_openssh(&line),
                Err(CryptoError::InvalidKey)
            );
        }
    }
}

#[cfg(feature = "openpgp")]
mod openpgp {
    use std::time::{Duration, UNIX_EPOCH};

    use proptest::prelude::*;
    use rtk_crypto::{CryptoError, OpenPgpCert, verify_openpgp_detached};

    use super::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn hostile_openpgp_input_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
            let _ = OpenPgpCert::from_armored(&armor("PGP PUBLIC KEY BLOCK", &bytes));
            let cert = OpenPgpCert::from_armored(&fixture("openpgp-cert.asc")).unwrap();
            let primary = cert.fingerprint();
            let armored = armor("PGP SIGNATURE", &bytes);
            prop_assert!(verify_openpgp_detached(&cert, &primary, CONTROLLER_TEST, &statement(), &armored).is_err());
        }

        #[test]
        fn mutated_real_signatures_never_panic(index in any::<usize>(), byte in any::<u8>()) {
            let cert = OpenPgpCert::from_armored(&fixture("openpgp-cert.asc")).unwrap();
            let primary = cert.fingerprint();
            let mut mutated = dearmor(&fixture("openpgp-sig-primary.asc"));
            let at = index % mutated.len();
            mutated[at] = byte;
            // A v4 signature's unhashed subpackets (such as the issuer key ID) are not signed, so
            // some single-byte edits still verify; they cannot change what was signed. The
            // property here is only that no edit panics.
            let _ = verify_openpgp_detached(&cert, &primary, CONTROLLER_TEST, &statement(), &armor("PGP SIGNATURE", &mutated));
        }
    }

    /// The packet bytes inside an armored block (base64 body, without the CRC24 footer).
    fn dearmor(text: &str) -> Vec<u8> {
        let body: String = text
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('=') && !line.starts_with("-----"))
            .collect();
        let value = |c: u8| match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            _ => 63,
        };
        let mut out = Vec::new();
        for chunk in body.trim_end_matches('=').as_bytes().chunks(4) {
            let n = chunk
                .iter()
                .fold(0u32, |n, c| (n << 6) | u32::from(value(*c)))
                << (6 * (4 - chunk.len()));
            out.extend_from_slice(&n.to_be_bytes()[1..chunk.len()]);
        }
        out
    }

    fn fingerprints() -> Vec<Vec<u8>> {
        fixture("openpgp-fingerprints.txt")
            .lines()
            .map(hex)
            .collect()
    }

    fn hex(text: &str) -> Vec<u8> {
        let text = text.trim();
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    // Split at the first packet of this type, keeping the surrounding bytes intact.
    fn split_packet(bytes: &[u8], tag: pgp::types::Tag) -> (&[u8], Vec<u8>, &[u8]) {
        use std::io::Read;
        let mut rest = bytes;
        loop {
            let offset = bytes.len() - rest.len();
            let mut packet = pgp::packet::PacketParser::new(rest)
                .next_owned()
                .unwrap()
                .unwrap();
            let mut body = Vec::new();
            packet.read_to_end(&mut body).unwrap();
            let found = packet.packet_header().tag() == tag;
            rest = packet.into_inner().unwrap();
            if found {
                return (&bytes[..offset], body, rest);
            }
        }
    }

    fn packet(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0xc0 | tag, 255];
        bytes.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(body);
        bytes
    }

    #[test]
    fn excess_revocation_or_subkey_bytes_invalidate_the_entire_certificate() {
        use pgp::types::Tag;
        for (name, tag) in [
            ("openpgp-cert-revoked.asc", Tag::Signature),
            ("openpgp-cert.asc", Tag::PublicSubkey),
        ] {
            let bytes = dearmor(&fixture(name));
            let (before, mut body, after) = split_packet(&bytes, tag);
            if tag == Tag::Signature {
                assert_eq!(body[1], 0x20);
            }
            let rebuild = |b: &[u8]| [before, &packet(tag.into(), b), after].concat();
            OpenPgpCert::from_binary(&rebuild(&body)).unwrap();
            body.push(0);
            assert!(
                matches!(
                    OpenPgpCert::from_binary(&rebuild(&body)),
                    Err(CryptoError::Malformed)
                ),
                "{name}"
            );
        }
    }

    #[test]
    fn ignorable_packets_preserve_the_statement_and_certificate_revocation() {
        use pgp::types::Tag;
        let bytes = dearmor(&fixture("openpgp-cert-revoked.asc"));
        let (prefix, _, _) = split_packet(&bytes, Tag::Signature);
        let key = OpenPgpCert::from_armored(&fixture("openpgp-cert.asc")).unwrap();
        let sig = dearmor(&fixture("openpgp-sig-primary.asc"));
        for extra in [packet(10, b"PGP"), packet(50, &[1]), packet(61, &[2])] {
            let with_extra = [prefix, &extra, &bytes[prefix.len()..]].concat();
            let revoked = OpenPgpCert::from_binary(&with_extra).unwrap();
            assert_eq!(revoked.subkey_fingerprints(), key.subkey_fingerprints());
            assert_eq!(
                revoked.signing_key_expiry(&key.fingerprint()),
                Err(CryptoError::VerificationFailed)
            );
            let text = armor("PGP SIGNATURE", &[extra.as_slice(), &sig].concat());
            verify_openpgp_detached(
                &key,
                &key.fingerprint(),
                CONTROLLER_TEST,
                &statement(),
                &text,
            )
            .unwrap();
        }
        let unknown = packet(39, &[1]);
        assert!(matches!(
            OpenPgpCert::from_binary(&[bytes, unknown.clone()].concat()),
            Err(CryptoError::Malformed)
        ));
        assert_eq!(
            verify_openpgp_detached(
                &key,
                &key.fingerprint(),
                CONTROLLER_TEST,
                &statement(),
                &armor("PGP SIGNATURE", &[sig, unknown].concat())
            ),
            Err(CryptoError::Malformed)
        );
    }

    #[test]
    fn unknown_subkey_version_leaves_known_subkeys_and_revocation_intact() {
        let bytes = dearmor(&fixture("openpgp-cert-revoked.asc"));
        let original = OpenPgpCert::from_binary(&bytes).unwrap();
        for tag in [pgp::types::Tag::PublicSubkey, pgp::types::Tag::Signature] {
            let (before, _, _) = split_packet(&bytes, tag);
            for version in [5, 42] {
                let extra = packet(14, &[version, 0x66, 0, 0, 0, 8, 0, 0, 0, 4, 1, 2, 3, 4]);
                let cert =
                    OpenPgpCert::from_binary(&[before, &extra, &bytes[before.len()..]].concat())
                        .unwrap();
                assert_eq!(cert.subkey_fingerprints(), original.subkey_fingerprints());
                assert_eq!(
                    cert.signing_key_expiry(&original.fingerprint()),
                    Err(CryptoError::VerificationFailed)
                );
            }
        }
    }

    #[test]
    fn armor_spacing_is_harmless_but_two_certificates_are_ambiguous() {
        let key = dearmor(&fixture("openpgp-cert.asc"));
        let cert = OpenPgpCert::from_binary(&key).unwrap();
        let sig = dearmor(&fixture("openpgp-sig-primary.asc"));
        let mut text = armor("PGP SIGNATURE", &sig);
        text.insert_str(text.find("\n\n").unwrap() + 12, " \t ");
        verify_openpgp_detached(
            &cert,
            &cert.fingerprint(),
            CONTROLLER_TEST,
            &statement(),
            &text,
        )
        .unwrap();
        let pair = [key, dearmor(&fixture("openpgp-cert-rsa3072.asc"))].concat();
        assert!(matches!(
            OpenPgpCert::from_armored(&armor("PGP PUBLIC KEY BLOCK", &pair)),
            Err(CryptoError::Malformed)
        ));
    }

    #[test]
    fn one_openpgp_object_must_not_hide_more_data() {
        let key = fixture("pgp-021/ed25519-cert.asc");
        let sig = fixture("pgp-021/ed25519-sig.asc");
        let cert = OpenPgpCert::from_armored(&key).unwrap();
        let signature = dearmor(&sig);
        for text in [
            format!("{sig}extra"),
            armor("PGP SIGNATURE", &signature.repeat(2)),
        ] {
            assert_eq!(
                verify_openpgp_detached(
                    &cert,
                    &cert.fingerprint(),
                    CONTROLLER_TEST,
                    &statement(),
                    &text
                ),
                Err(CryptoError::Malformed)
            );
        }
        let mut packets = dearmor(&key);
        // Public subkey packet with an empty body.
        packets.extend_from_slice(&[0xce, 0]);
        for text in [
            format!("{key}extra"),
            armor("PGP PUBLIC KEY BLOCK", &packets),
        ] {
            assert!(matches!(
                OpenPgpCert::from_armored(&text),
                Err(CryptoError::Malformed)
            ));
        }
    }

    #[test]
    fn pgp_021_requires_a_valid_binding() {
        for name in ["missing", "wrong"] {
            let mut key = dearmor(&fixture(&format!("pgp-021/{name}-cert.asc")));
            if name == "wrong" {
                // Damage only the direct-key signature, leaving the detached signature intact.
                *key.last_mut().unwrap() ^= 1;
            }
            let cert = OpenPgpCert::from_armored(&armor("PGP PUBLIC KEY BLOCK", &key)).unwrap();
            let signature = fixture(&format!("pgp-021/{name}-sig.asc"));
            assert_eq!(
                verify_openpgp_detached(
                    &cert,
                    &cert.fingerprint(),
                    CONTROLLER_TEST,
                    &statement(),
                    &signature
                ),
                Err(CryptoError::VerificationFailed),
                "{name}"
            );
        }
    }

    fn historical(name: &str) -> Vec<u8> {
        std::fs::read(format!(
            "{}/tests/fixtures/pgp-021/{name}.pgp",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    }

    fn with_direct_signature(cert: &[u8], signature: &[u8]) -> Vec<u8> {
        let (primary, _, _) = split_packet(cert, pgp::types::Tag::UserId);
        [primary, signature, &cert[primary.len()..]].concat()
    }

    #[test]
    fn primary_revocation_survives_every_packet_boundary_and_trust() {
        use pgp::packet::PacketParser;
        let full = historical("full");
        let revocation = historical("revocation");
        let trust = packet(12, &[0]);
        let original = OpenPgpCert::from_binary(&full).unwrap();
        let signer = &original.subkey_fingerprints()[0];
        let statement_sig = armor("PGP SIGNATURE", &historical("subkey-sig"));
        let mut tail = full.as_slice();
        loop {
            let prefix = &full[..full.len() - tail.len()];
            for gap in [&[][..], trust.as_slice()] {
                let bytes = [prefix, gap, &revocation, tail].concat();
                let cert = OpenPgpCert::from_binary(&bytes).unwrap();
                assert_eq!(cert.subkey_fingerprints(), original.subkey_fingerprints());
                assert_eq!(
                    cert.signing_key_expiry(&original.fingerprint()),
                    Err(CryptoError::VerificationFailed)
                );
                assert_eq!(
                    verify_openpgp_detached(
                        &cert,
                        signer,
                        CONTROLLER_TEST,
                        &statement(),
                        &statement_sig
                    ),
                    Err(CryptoError::VerificationFailed)
                );
                assert_eq!(
                    cert.encryption_subkey(UNIX_EPOCH),
                    Err(CryptoError::VerificationFailed)
                );
                assert_eq!(
                    cert.into_public_key().details.revocation_signatures.len(),
                    1
                );
            }
            if tail.is_empty() {
                break;
            }
            tail = PacketParser::new(tail)
                .next_owned()
                .unwrap()
                .unwrap()
                .skip()
                .unwrap();
        }
    }

    #[test]
    fn unrelated_trailing_primary_revocation_is_refused() {
        let mut bytes = dearmor(&fixture("openpgp-cert.asc"));
        bytes.extend(historical("revocation"));
        assert!(matches!(
            OpenPgpCert::from_binary(&bytes),
            Err(CryptoError::OpenPgpUnassignedRevocation)
        ));
    }

    #[test]
    fn pgp_021_user_id_binds_signing_and_encryption_subkeys_until_revocation() {
        use pgp::types::KeyDetails;
        let bytes = historical("full");
        let cert = OpenPgpCert::from_binary(&bytes).unwrap();
        let [signing, encryption] = cert.subkey_fingerprints().try_into().unwrap();
        let signature = armor("PGP SIGNATURE", &historical("subkey-sig"));
        verify_openpgp_detached(&cert, &signing, CONTROLLER_TEST, &statement(), &signature)
            .unwrap();
        assert_eq!(cert.encryption_subkey(UNIX_EPOCH), Ok((encryption, None)));
        let revocation = historical("revocation");
        let compromised = cert
            .verify_revocation(&signing, &armor("PGP SIGNATURE", &revocation))
            .unwrap();
        let key = cert.into_public_key();
        assert_eq!(key.details.users.len(), 1);
        let created = u64::from(key.primary_key.created_at().as_secs());
        assert_eq!(
            compromised,
            Some(UNIX_EPOCH + Duration::from_secs(created + 1))
        );
        let revoked =
            OpenPgpCert::from_binary(&with_direct_signature(&bytes, &revocation)).unwrap();
        assert_eq!(
            verify_openpgp_detached(
                &revoked,
                &signing,
                CONTROLLER_TEST,
                &statement(),
                &signature
            ),
            Err(CryptoError::VerificationFailed)
        );
        assert_eq!(
            revoked.encryption_subkey(UNIX_EPOCH),
            Err(CryptoError::VerificationFailed)
        );
    }

    #[test]
    fn pgp_021_signed_unknown_subpacket_only_invalidates_a_critical_signature() {
        use pgp::types::KeyDetails;
        let full = historical("full");
        // Isolate the primary so no user ID can provide a fallback self-signature.
        let (primary, _, _) = split_packet(&full, pgp::types::Tag::UserId);
        let parse =
            |name| OpenPgpCert::from_binary(&[primary, &historical(name)].concat()).unwrap();
        let regular = parse("regular");
        let fingerprint = regular.fingerprint();
        let expiry = regular.signing_key_expiry(&fingerprint);
        let key = regular.into_public_key();
        let created = u64::from(key.primary_key.created_at().as_secs());
        // Signed one second after creation, with signature lifetimes 0, 60 and 120.
        assert_eq!(
            expiry,
            Ok(Some(UNIX_EPOCH + Duration::from_secs(created + 61)))
        );
        assert_eq!(
            parse("critical").signing_key_expiry(&fingerprint),
            Err(CryptoError::VerificationFailed)
        );
    }

    const SHORT_DIGEST: &str =
        "The OpenPGP signature digest is too short for the primary key's ECDSA curve.";

    #[test]
    fn short_digest_self_signatures_and_revocations_are_refused_before_verification() {
        use pgp::types::Tag;
        // Exercise the parser's digest policy, not signature validity. Changing the
        // signed header invalidates the signature. The specific error matters.
        for (curve, expected, short) in [("p384", 9, 8), ("p521", 10, 9)] {
            let bytes = dearmor(&fixture(&format!("pgp-021/{curve}-cert.asc")));
            let cert = OpenPgpCert::from_binary(&bytes).unwrap();
            let (primary, mut body, _) = split_packet(&bytes, Tag::Signature);
            assert_eq!(&body[..4], &[4, 0x1f, 19, expected]);
            body[3] = short;
            for typ in [0x1f, 0x20] {
                body[1] = typ;
                let sig = packet(2, &body);
                let combined = [primary, &sig, &bytes[primary.len()..]].concat();
                let error = OpenPgpCert::from_binary(&combined).err().unwrap();
                assert_eq!(error.to_string(), SHORT_DIGEST, "{curve} {typ}");
            }
            let doc = armor("PGP SIGNATURE", &packet(2, &body));
            let error = cert
                .verify_revocation(&cert.fingerprint(), &doc)
                .unwrap_err();
            assert_eq!(error.to_string(), SHORT_DIGEST, "{curve}");
        }
    }

    #[test]
    fn short_digest_issuer_rules_depend_on_signature_type() {
        use pgp::types::Tag;
        // As above, exercise policy before verification. Replace both v4
        // subpacket areas with either no hints or a foreign issuer key ID.
        for curve in ["p384", "p521"] {
            let bytes = dearmor(&fixture(&format!("pgp-021/{curve}-cert.asc")));
            let (primary, body, _) = split_packet(&bytes, Tag::Signature);
            let end = |i: usize| i + 2 + usize::from(u16::from_be_bytes([body[i], body[i + 1]]));
            let values = &body[end(end(4))..];
            for foreign in [false, true] {
                for (typ, algorithm) in [
                    (0x18, 19),
                    (0x28, 19),
                    (0x18, 17),
                    (0x28, 17),
                    (0x1f, 19),
                    (0x20, 19),
                ] {
                    let mut header = vec![4, typ, algorithm, 8, 0, 0];
                    if foreign {
                        header.extend([0, 10, 9, 16, 1, 2, 3, 4, 5, 6, 7, 8]);
                    } else {
                        header.extend([0, 0]);
                    }
                    header.extend_from_slice(values);
                    let sig = packet(2, &header);
                    let bytes = [primary, &sig, &bytes[primary.len()..]].concat();
                    let result = OpenPgpCert::from_binary(&bytes);
                    if foreign && typ == 0x1f {
                        result.unwrap();
                    } else if foreign && typ == 0x20 {
                        assert!(matches!(
                            result,
                            Err(CryptoError::OpenPgpUnassignedRevocation)
                        ));
                    } else {
                        assert!(
                            matches!(result, Err(CryptoError::OpenPgpDigestTooShort)),
                            "{curve} {typ} {algorithm} {foreign}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn pgp_021_signatures_keep_their_statement_and_expiry() {
        for name in [
            "legacy", "ed25519", "p256", "p384", "p521", "rsa3072", "expiry", "reverse", "zero",
            "future",
        ] {
            let cert =
                OpenPgpCert::from_armored(&fixture(&format!("pgp-021/{name}-cert.asc"))).unwrap();
            let signature = fixture(&format!("pgp-021/{name}-sig.asc"));
            let signer = cert.fingerprint();
            for (class, expected) in [
                (CONTROLLER_TEST, Ok(())),
                (OTHER_CLASS, Err(CryptoError::VerificationFailed)),
            ] {
                assert_eq!(
                    verify_openpgp_detached(&cert, &signer, class, &statement(), &signature),
                    expected,
                    "{name}"
                );
            }
            // Both orders of one and two hours, and no limit followed by one hour.
            // Verification itself is clock-free, including for future and expired keys.
            let expiry = matches!(name, "expiry" | "reverse" | "zero")
                .then_some(UNIX_EPOCH + Duration::from_secs(1_700_003_600));
            assert_eq!(cert.signing_key_expiry(&signer), Ok(expiry), "{name}");
        }
    }

    #[test]
    fn only_the_named_third_party_can_certify_a_bound_identity() {
        use pgp::composed::{KeyType, SecretKeyParamsBuilder};
        use pgp::packet::SignatureType;
        use pgp::ser::Serialize;
        use pgp::types::Password;
        let generate = |seed| {
            SecretKeyParamsBuilder::default()
                .key_type(KeyType::Ed25519)
                .can_certify(true)
                .can_sign(true)
                .primary_user_id("Admission test".to_owned())
                .build()
                .unwrap()
                .generate(&mut rtk_crypto::SeededRng::from_u64(seed))
                .unwrap()
        };
        let signer = generate(201);
        let named = OpenPgpCert::from_binary(&signer.to_public_key().to_bytes().unwrap()).unwrap();
        let other =
            OpenPgpCert::from_binary(&generate(202).to_public_key().to_bytes().unwrap()).unwrap();
        let mut subject = generate(203).to_public_key();
        let signed = subject.details.users[0]
            .id
            .sign_third_party(
                &mut rtk_crypto::SeededRng::from_u64(204),
                &signer.primary_key,
                &Password::empty(),
                &subject.primary_key,
                SignatureType::CertPositive,
            )
            .unwrap();
        subject.details.users[0]
            .signatures
            .extend(signed.signatures);
        let subject = OpenPgpCert::from_binary(&subject.to_bytes().unwrap()).unwrap();
        let at = std::time::SystemTime::now();
        assert_eq!(subject.certification_issuers(), vec![named.fingerprint()]);
        assert!(subject.certified_by(&named, at));
        assert!(!subject.certified_by(&other, at));
        assert!(!subject.certified_by(&named, UNIX_EPOCH));
    }

    #[test]
    fn signatures_by_the_primary_or_a_cross_certified_signing_subkey_verify() {
        let cert = OpenPgpCert::from_armored(&fixture("openpgp-cert.asc")).unwrap();
        let [primary, signing_subkey, _, _, _] = fingerprints().try_into().unwrap();
        assert_eq!(cert.fingerprint(), primary);
        assert!(cert.subkey_fingerprints().contains(&signing_subkey));

        assert!(!cert.certified_by(
            &cert,
            std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_790_000_000)
        ));
        let by_primary = fixture("openpgp-sig-primary.asc");
        assert_eq!(
            verify_openpgp_detached(&cert, &primary, CONTROLLER_TEST, &statement(), &by_primary),
            Ok(())
        );
        let by_subkey = fixture("openpgp-sig-subkey.asc");
        assert_eq!(
            verify_openpgp_detached(
                &cert,
                &signing_subkey,
                CONTROLLER_TEST,
                &statement(),
                &by_subkey
            ),
            Ok(())
        );
    }

    #[test]
    fn the_binding_names_exactly_one_signing_key() {
        let cert = OpenPgpCert::from_armored(&fixture("openpgp-cert.asc")).unwrap();
        let [
            primary,
            signing_subkey,
            encryption_subkey,
            authentication_subkey,
            _,
        ] = fingerprints().try_into().unwrap();
        let refused = Err(CryptoError::VerificationFailed);
        let by_subkey = fixture("openpgp-sig-subkey.asc");
        // A subkey's signature does not verify as the primary's, and vice versa.
        assert_eq!(
            verify_openpgp_detached(&cert, &primary, CONTROLLER_TEST, &statement(), &by_subkey),
            refused
        );
        assert_eq!(
            verify_openpgp_detached(
                &cert,
                &signing_subkey,
                CONTROLLER_TEST,
                &statement(),
                &fixture("openpgp-sig-primary.asc")
            ),
            refused
        );
        // An encryption-only subkey is not a signing algorithm at all. The authentication-only
        // subkey really made its signature (while it was still bound for signing), but its
        // current binding has no signing flag.
        assert_eq!(
            verify_openpgp_detached(
                &cert,
                &encryption_subkey,
                CONTROLLER_TEST,
                &statement(),
                &by_subkey
            ),
            Err(CryptoError::UnsupportedAlgorithm)
        );
        assert_eq!(
            verify_openpgp_detached(
                &cert,
                &authentication_subkey,
                CONTROLLER_TEST,
                &statement(),
                &fixture("openpgp-sig-auth-subkey.asc")
            ),
            refused
        );
        // An unknown fingerprint, another class, or another value fails.
        assert_eq!(
            verify_openpgp_detached(&cert, &[0; 20], CONTROLLER_TEST, &statement(), &by_subkey),
            refused
        );
        assert_eq!(
            verify_openpgp_detached(
                &cert,
                &signing_subkey,
                OTHER_CLASS,
                &statement(),
                &by_subkey
            ),
            refused
        );
    }

    #[test]
    fn a_signing_key_expires_with_its_own_or_its_primarys_expiry() {
        let at = |secs: &str| UNIX_EPOCH + Duration::from_secs(secs.trim().parse().unwrap());
        let expiry = fixture("openpgp-expiry.txt");
        let [primary_expiry, subkey_expiry] =
            expiry.lines().collect::<Vec<_>>().try_into().unwrap();
        let (primary_expiry, subkey_expiry) = (at(primary_expiry), at(subkey_expiry));
        assert!(subkey_expiry < primary_expiry);

        let cert = OpenPgpCert::from_armored(&fixture("openpgp-cert.asc")).unwrap();
        let [
            primary,
            signing_subkey,
            encryption_subkey,
            authentication_subkey,
            expiring_subkey,
        ] = fingerprints().try_into().unwrap();
        assert_eq!(cert.signing_key_expiry(&primary), Ok(Some(primary_expiry)));
        // A subkey that never expires on its own still ends with its primary.
        assert_eq!(
            cert.signing_key_expiry(&signing_subkey),
            Ok(Some(primary_expiry))
        );
        assert_eq!(
            cert.signing_key_expiry(&expiring_subkey),
            Ok(Some(subkey_expiry))
        );
        // Keys that cannot sign have no signing expiry.
        assert_eq!(
            cert.signing_key_expiry(&encryption_subkey),
            Err(CryptoError::UnsupportedAlgorithm)
        );
        assert_eq!(
            cert.signing_key_expiry(&authentication_subkey),
            Err(CryptoError::VerificationFailed)
        );
        assert_eq!(
            cert.signing_key_expiry(&[0; 20]),
            Err(CryptoError::VerificationFailed)
        );
        let revoked = OpenPgpCert::from_armored(&fixture("openpgp-cert-revoked.asc")).unwrap();
        assert_eq!(
            revoked.signing_key_expiry(&primary),
            Err(CryptoError::VerificationFailed)
        );

        let never = OpenPgpCert::from_armored(&fixture("openpgp-cert-rsa3072.asc")).unwrap();
        assert_eq!(
            never.signing_key_expiry(&hex(&fixture("openpgp-rsa3072-fingerprint.txt"))),
            Ok(None)
        );
    }

    #[test]
    fn revoked_keys_text_signatures_and_small_rsa_keys_are_refused() {
        let primary = fingerprints().remove(0);
        let revoked = OpenPgpCert::from_armored(&fixture("openpgp-cert-revoked.asc")).unwrap();
        assert_eq!(
            verify_openpgp_detached(
                &revoked,
                &primary,
                CONTROLLER_TEST,
                &statement(),
                &fixture("openpgp-sig-primary.asc")
            ),
            Err(CryptoError::VerificationFailed)
        );

        let cert = OpenPgpCert::from_armored(&fixture("openpgp-cert.asc")).unwrap();
        assert_eq!(
            verify_openpgp_detached(
                &cert,
                &primary,
                CONTROLLER_TEST,
                &statement(),
                &fixture("openpgp-sig-textmode.asc")
            ),
            Err(CryptoError::VerificationFailed)
        );

        let small = OpenPgpCert::from_armored(&fixture("openpgp-cert-rsa2048.asc")).unwrap();
        assert_eq!(
            verify_openpgp_detached(
                &small,
                &hex(&fixture("openpgp-rsa2048-fingerprint.txt")),
                CONTROLLER_TEST,
                &statement(),
                &fixture("openpgp-sig-rsa2048.asc")
            ),
            Err(CryptoError::UnsupportedAlgorithm)
        );
        let rsa = OpenPgpCert::from_armored(&fixture("openpgp-cert-rsa3072.asc")).unwrap();
        assert_eq!(
            verify_openpgp_detached(
                &rsa,
                &hex(&fixture("openpgp-rsa3072-fingerprint.txt")),
                CONTROLLER_TEST,
                &statement(),
                &fixture("openpgp-sig-rsa3072.asc")
            ),
            Ok(())
        );
    }

    #[test]
    fn garbage_is_refused_without_panicking() {
        assert_eq!(
            OpenPgpCert::from_armored("not a key").map(|_| ()),
            Err(CryptoError::Malformed)
        );
        let cert = OpenPgpCert::from_armored(&fixture("openpgp-cert.asc")).unwrap();
        let primary = cert.fingerprint();
        assert_eq!(
            verify_openpgp_detached(&cert, &primary, CONTROLLER_TEST, &statement(), "garbage"),
            Err(CryptoError::Malformed)
        );
        // Corrupting any line never panics; corrupting the packet data (not the optional CRC24
        // footer, which RFC 9580 tells receivers to ignore) never verifies.
        let signature = fixture("openpgp-sig-primary.asc");
        let lines: Vec<&str> = signature.lines().collect();
        for index in 0..lines.len() {
            let reversed: String = lines[index].chars().rev().collect();
            let mut corrupted: Vec<String> = lines.iter().map(|line| line.to_string()).collect();
            corrupted[index] = reversed.clone();
            let result = verify_openpgp_detached(
                &cert,
                &primary,
                CONTROLLER_TEST,
                &statement(),
                &corrupted.join("\n"),
            );
            let packet_data = !lines[index].is_empty()
                && !lines[index].starts_with('=')
                && !lines[index].starts_with("-----");
            if packet_data && reversed != lines[index] {
                assert!(result.is_err(), "line {index}");
            }
        }
    }
}
