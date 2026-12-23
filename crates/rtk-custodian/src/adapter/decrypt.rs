//! Decryption adapters (§7.11): `age`, HPKE and OpenPGP with integrity protection required.
//! Only CCA-secure formats are accepted, and every failure (malformed input, a wrong key, a
//! mauled ciphertext, a passphrase-encrypted age file, OpenPGP without integrity protection, an
//! OpenPGP key that is not X25519 with Ed25519) is the one `decrypt-failed` outcome. The
//! plaintext returns to the caller: the use is a read right over everything encrypted to that
//! key, and the handle says so.
use super::schema::{
    AdapterManifest, FieldType, age_decrypt, hpke_decrypt, openpgp_decrypt, outside,
};
use super::{BoundAdapter, Finish, Plan, PlanInput, StepResult};
use crate::error::{Error, Result};
use crate::value::SecretValue;
use rtk_secrets::custody::DecryptionFormat;
use rtk_types::Outcome;
use std::io::Read;
use std::sync::Arc;
use zeroize::Zeroizing;

pub(crate) fn adapters() -> Vec<Arc<dyn BoundAdapter>> {
    vec![
        Arc::new(Decryptor {
            manifest: &age_decrypt::MANIFEST,
        }),
        Arc::new(Decryptor {
            manifest: &hpke_decrypt::MANIFEST,
        }),
        Arc::new(Decryptor {
            manifest: &openpgp_decrypt::MANIFEST,
        }),
    ]
}

fn failed() -> Error {
    Error::new(Outcome::DecryptFailed, "decryption failed")
}

/// The format a decryption adapter accepts.
pub(crate) fn format(manifest_id: &str) -> Option<DecryptionFormat> {
    match manifest_id {
        "age-decrypt" => Some(DecryptionFormat::Age),
        "hpke-decrypt" => Some(DecryptionFormat::Hpke),
        "openpgp-decrypt" => Some(DecryptionFormat::OpenPgp {
            integrity_protected: true,
        }),
        _ => None,
    }
}

/// Decrypt `ciphertext` with the key under the adapter's format. Every failure is the same.
pub(crate) fn decrypt(
    manifest_id: &str,
    value: &SecretValue,
    ciphertext: &[u8],
    domain: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    let manifest = match manifest_id {
        "age-decrypt" => &age_decrypt::MANIFEST,
        "hpke-decrypt" => &hpke_decrypt::MANIFEST,
        "openpgp-decrypt" => &openpgp_decrypt::MANIFEST,
        _ => return Err(failed()),
    };
    let FieldType::Text { max } = manifest.operation("decrypt")?.projection[0].ty else {
        return Err(failed());
    };
    // Base64 expands in groups of four; include the JSON object's fixed overhead.
    let limit = (max as usize).min(manifest.max_response_bytes as usize - 16) / 4 * 3;
    let plain = match manifest_id {
        "age-decrypt" => age(value, ciphertext, limit),
        "hpke-decrypt" => hpke(value, ciphertext, domain),
        _ => openpgp(value, ciphertext, limit),
    }?;
    if plain.len() > limit {
        return Err(failed());
    }
    Ok(plain)
}

fn bounded_plain(reader: impl Read, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut plain = Zeroizing::new(vec![0; limit + 1]);
    let mut reader = reader.take((limit + 1) as u64);
    let mut length = 0;
    while length < plain.len() {
        let read = reader.read(&mut plain[length..]).map_err(|_| failed())?;
        if read == 0 {
            break;
        }
        length += read;
    }
    if length > limit {
        return Err(failed());
    }
    plain.truncate(length);
    Ok(plain)
}

fn age(value: &SecretValue, ciphertext: &[u8], limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    let text = std::str::from_utf8(value.expose()).map_err(|_| failed())?;
    let identity: age::x25519::Identity = text.trim().parse().map_err(|_| failed())?;
    let decryptor = age::Decryptor::new_buffered(ciphertext).map_err(|_| failed())?;
    if decryptor.is_scrypt() {
        return Err(failed());
    }
    let reader = decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .map_err(|_| failed())?;
    bounded_plain(reader, limit)
}

fn hpke(value: &SecretValue, ciphertext: &[u8], domain: &str) -> Result<Zeroizing<Vec<u8>>> {
    use hpke_rs_crypto::types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
    let key: [u8; 32] = value.expose().try_into().map_err(|_| failed())?;
    let (enc, ct) = ciphertext.split_at_checked(32).ok_or_else(failed)?;
    let hpke = hpke_rs::Hpke::<hpke_rs_rust_crypto::HpkeRustCrypto>::new(
        hpke_rs::Mode::Base,
        KemAlgorithm::DhKem25519,
        KdfAlgorithm::HkdfSha256,
        AeadAlgorithm::ChaCha20Poly1305,
    );
    let secret = hpke_rs::HpkePrivateKey::new(key.to_vec());
    hpke.open(enc, &secret, domain.as_bytes(), b"", ct, None, None, None)
        .map(Zeroizing::new)
        .map_err(|_| failed())
}

fn openpgp(value: &SecretValue, ciphertext: &[u8], limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    use pgp::composed::{Deserializable, Message, SignedSecretKey};
    use pgp::types::Password;
    let text = std::str::from_utf8(value.expose()).map_err(|_| failed())?;
    if !curve25519_only(text)? {
        return Err(failed());
    }
    let (key, _) = SignedSecretKey::from_string(text).map_err(|_| failed())?;
    let message = if ciphertext.starts_with(b"-----BEGIN PGP MESSAGE-----") {
        Message::from_armor(ciphertext).map_err(|_| failed())?.0
    } else {
        Message::from_bytes(ciphertext).map_err(|_| failed())?
    };
    // `decrypt` refuses packets without integrity protection (SED); only SEIPD is opened.
    let mut message = message
        .decrypt(&Password::empty(), &key)
        .map_err(|_| failed())?;
    if message.is_compressed() {
        message = message.decompress().map_err(|_| failed())?;
    }
    bounded_plain(message, limit)
}

/// Whether every secret key in the armored block is an X25519 or Ed25519 key.
///
/// Private-key operations of the other algorithms leak through timing in the implementations
/// `pgp` uses, to whoever may submit ciphertexts and measure: RSA (RUSTSEC-2023-0071, Marvin),
/// and ECDH and ECDSA on the NIST curves, X448 and Ed448 (RUSTSEC-2026-0387, `crypto-bigint`
/// 0.5). Parsing such a secret already computes with it, so this reads only the public key that
/// each secret-key packet starts with (RFC 9580 §5.5.3) and skips the rest unparsed.
fn curve25519_only(armored: &str) -> Result<bool> {
    use pgp::packet::{PacketHeader, PacketParser, PublicKey};
    use pgp::types::{EcdhPublicParams, EddsaLegacyPublicParams, KeyDetails, PublicParams, Tag};
    let armor = pgp::armor::Dearmor::new(armored.as_bytes());
    let mut packets = PacketParser::new(std::io::BufReader::new(armor));
    while let Some(packet) = packets.next_ref() {
        let mut body = packet.map_err(|_| failed())?;
        if matches!(
            body.packet_header().tag(),
            Tag::SecretKey | Tag::SecretSubkey
        ) {
            // The header only names the packet type here; the fields are read from the body.
            let key =
                PublicKey::try_from_reader(PacketHeader::new_fixed(Tag::PublicKey, 0), &mut body)
                    .map_err(|_| failed())?;
            if !matches!(
                key.public_params(),
                PublicParams::X25519(_)
                    | PublicParams::Ed25519(_)
                    | PublicParams::ECDH(EcdhPublicParams::Curve25519Legacy { .. })
                    | PublicParams::EdDSALegacy(EddsaLegacyPublicParams::Ed25519 { .. })
            ) {
                return Ok(false);
            }
        }
        std::io::copy(&mut body, &mut std::io::sink()).map_err(|_| failed())?;
    }
    Ok(true)
}

struct Decryptor {
    manifest: &'static AdapterManifest,
}
impl BoundAdapter for Decryptor {
    fn manifest(&self) -> &'static AdapterManifest {
        self.manifest
    }
    fn plan(&self, input: &PlanInput<'_>) -> Result<Plan> {
        match self.manifest.id {
            "age-decrypt" => {
                age_decrypt::Operation::parse(input.operation.name, input.params)?;
            }
            "hpke-decrypt" => {
                hpke_decrypt::Operation::parse(input.operation.name, input.params)?;
            }
            _ => {
                openpgp_decrypt::Operation::parse(input.operation.name, input.params)?;
            }
        }
        Ok(Plan::Decrypt(input.content.ok_or_else(outside)?.to_vec()))
    }
    fn finish(&self, _input: &PlanInput<'_>, result: StepResult<'_>) -> Result<Finish> {
        let StepResult::Plaintext(plain) = result else {
            return Err(failed());
        };
        let json = serde_json::json!({"plaintext": data_encoding::BASE64.encode(plain)});
        let projection = match self.manifest.id {
            "age-decrypt" => age_decrypt::project("decrypt", &json),
            "hpke-decrypt" => hpke_decrypt::project("decrypt", &json),
            _ => openpgp_decrypt::project("decrypt", &json),
        }
        .map_err(|_| failed())?;
        if projection.release(|_| true).len() > self.manifest.max_response_bytes as usize {
            return Err(failed());
        }
        Ok(Finish::Output(projection))
    }
}
