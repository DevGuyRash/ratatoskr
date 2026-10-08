//! Decryption adapters (§7.11): `age`, HPKE and OpenPGP with integrity protection required.
//! Only CCA-secure formats are accepted, and every failure (malformed input, a wrong key, a
//! mauled ciphertext, a passphrase-encrypted age file, OpenPGP without integrity protection, an
//! RSA key) is the one `decrypt-failed` outcome. The plaintext returns to the caller: the use is
//! a read right over everything encrypted to that key, and the handle says so.
use super::schema::{
    AdapterManifest, ProjectedValue, Projection, age_decrypt, hpke_decrypt, openpgp_decrypt,
    outside,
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
    match manifest_id {
        "age-decrypt" => age(value, ciphertext),
        "hpke-decrypt" => hpke(value, ciphertext, domain),
        "openpgp-decrypt" => openpgp(value, ciphertext),
        _ => Err(failed()),
    }
}

fn age(value: &SecretValue, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let text = std::str::from_utf8(value.expose()).map_err(|_| failed())?;
    let identity: age::x25519::Identity = text.trim().parse().map_err(|_| failed())?;
    let decryptor = age::Decryptor::new_buffered(ciphertext).map_err(|_| failed())?;
    if decryptor.is_scrypt() {
        return Err(failed());
    }
    let mut reader = decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .map_err(|_| failed())?;
    let mut plain = Zeroizing::new(Vec::new());
    reader.read_to_end(&mut plain).map_err(|_| failed())?;
    Ok(plain)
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

fn openpgp(value: &SecretValue, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    use pgp::composed::{Deserializable, Message, SignedSecretKey};
    use pgp::types::{KeyDetails, Password};
    let text = std::str::from_utf8(value.expose()).map_err(|_| failed())?;
    let (key, _) = SignedSecretKey::from_string(text).map_err(|_| failed())?;
    // RSA private-key operations are never performed (RUSTSEC-2023-0071, Marvin).
    let rsa = |a: pgp::crypto::public_key::PublicKeyAlgorithm| {
        matches!(
            a,
            pgp::crypto::public_key::PublicKeyAlgorithm::RSA
                | pgp::crypto::public_key::PublicKeyAlgorithm::RSAEncrypt
                | pgp::crypto::public_key::PublicKeyAlgorithm::RSASign
        )
    };
    if rsa(key.primary_key.algorithm()) || key.secret_subkeys.iter().any(|s| rsa(s.key.algorithm()))
    {
        return Err(failed());
    }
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
    message
        .as_data_vec()
        .map(Zeroizing::new)
        .map_err(|_| failed())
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
        Ok(Finish::Output(Projection::new(
            "decrypt",
            vec![(
                "plaintext",
                ProjectedValue::Text(data_encoding::BASE64.encode(plain)),
            )],
        )))
    }
}
