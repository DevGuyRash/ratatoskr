//! The native client of a person's recovery code (PRD §4.6, §4.2, §20.1): the only place a code is
//! shown, and the only place it is typed.
//!
//! - [`save`], on the person's second device: the daemon releases the code its device made at
//!   enrollment, sealed to a key made here, once the person confirmed that here.
//! - [`spend`], on any device of the person that hosts no agent, when every device of the principal
//!   is lost: the new device's request and the code go in; a certificate for that device and the
//!   change to a fresh code come out. The person has the fresh code before anything signed with the
//!   old one leaves this process, so an interruption never costs both.
//!
//! - [`add_key`] and [`remove_key`], on the second device: an OpenPGP key or card, or an Ed25519 key
//!   in an HSM or cloud KMS, that can stand in for the code (§4.11), and the end of one. The key
//!   signs in the program its holder uses for it; only the bytes and the signature pass here.
//! - [`wrap`]: the code sealed under the secret a FIDO2 key derives (`hmac-secret`), for keeping
//!   where paper would not be safe. A FIDO2 key signs no recovery; it opens the code.
//!
//! No code, and nothing it is derived from, is written to a file, an argument or a daemon.

use crate::{Error, Result, ops::domain, secret_confirmation::DeviceInput};
use rtk_crypto::{HpkeEnvelope, OsRng, VerifyingKey, X25519Secret};
use rtk_identity::{
    RecoveryCode, RecoveryKeyChange, RecoveryKeyRotation, RecoveryProof, RecoveryRequest,
    recovery_keys,
};
use rtk_proto::{
    Admitter, BindingRole, ControllerSignature, ControllerStatement, ControllerStatementBody,
    DeviceCertificate, KeyMaterial, RoleBinding, Signed,
};
use rtk_sdk::{RecoverySetupDecision, TypedDecision};
use rtk_types::{ClientClass, DurationMs, KeyCustody, Outcome, PrincipalId};
use serde::{Serialize, de::DeserializeOwned};
use std::{path::Path, time::Duration};
use zeroize::Zeroizing;

const MAX_TEXT: usize = 256 * 1024;
const CODE_BYTES: usize = 16;
/// How long a person has to type a code, or to have a card or an HSM sign.
const PERSON: Duration = Duration::from_secs(15 * 60);

/// The code as a person writes it down: its 128 bits and a check byte, in groups of four.
pub fn written(code: &[u8; CODE_BYTES]) -> Zeroizing<String> {
    let mut bytes = Zeroizing::new([0; CODE_BYTES + 1]);
    bytes[..CODE_BYTES].copy_from_slice(code);
    bytes[CODE_BYTES] = rtk_crypto::sha256(code)[0];
    let text = Zeroizing::new(data_encoding::BASE32_NOPAD.encode(bytes.as_ref()));
    let mut grouped = Zeroizing::new(String::with_capacity(text.len() * 2));
    for (index, symbol) in text.chars().enumerate() {
        if index > 0 && index % 4 == 0 {
            grouped.push('-');
        }
        grouped.push(symbol);
    }
    grouped
}

/// The code a person typed. A slip in one symbol is found here, before anything is signed.
pub fn typed(text: &str) -> Result<Zeroizing<[u8; CODE_BYTES]>> {
    let wrong = || Error::malformed("recovery code: compare it with what you wrote down");
    // Base32 has no 0, 1 or 8: what looks like them is O, I or B.
    let text: Zeroizing<String> = Zeroizing::new(
        text.chars()
            .filter(|symbol| !symbol.is_whitespace() && *symbol != '-')
            .map(|symbol| match symbol.to_ascii_uppercase() {
                '0' => 'O',
                '1' => 'I',
                '8' => 'B',
                symbol => symbol,
            })
            .collect(),
    );
    let bytes = Zeroizing::new(
        data_encoding::BASE32_NOPAD
            .decode(text.as_bytes())
            .map_err(|_| wrong())?,
    );
    let (code, check) = bytes.split_first_chunk::<CODE_BYTES>().ok_or_else(wrong)?;
    if check != &rtk_crypto::sha256(code)[..1] {
        return Err(wrong());
    }
    Ok(Zeroizing::new(*code))
}

/// Print one line for the person or the next step.
fn print(value: &serde_json::Value) -> Result<()> {
    use std::io::Write;
    let mut output = std::io::stdout().lock();
    writeln!(output, "{value}")?;
    output.flush()?;
    Ok(())
}

/// One record a daemon printed: its text, or the CLI's reply that holds it at `result/field`.
async fn carried<T: DeserializeOwned + Serialize>(
    input: &mut DeviceInput,
    field: &str,
    what: &'static str,
) -> Result<T> {
    let line = input.text(MAX_TEXT, what).await?;
    let line = std::str::from_utf8(&line)
        .map_err(|_| Error::malformed(what))?
        .trim();
    let reply = serde_json::from_str::<serde_json::Value>(line).ok();
    let encoded = match &reply {
        Some(reply) => reply
            .pointer(&format!("/reply/result/{field}"))
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| Error::malformed(what))?,
        None => line,
    };
    let bytes = data_encoding::BASE64
        .decode(encoded.as_bytes())
        .map_err(|_| Error::malformed(what))?;
    rtk_codec::from_slice(&bytes).map_err(|_| Error::malformed(what))
}

fn text<T: Serialize>(value: &T) -> Result<String> {
    Ok(data_encoding::BASE64.encode(&rtk_codec::to_vec(value).map_err(domain)?))
}

/// What the person keeps. Whoever holds it can take over the identity, and it says so (§4.6).
fn sheet(principal: PrincipalId, code: &[u8; CODE_BYTES]) -> serde_json::Value {
    serde_json::json!({
        "principal": principal,
        "code": written(code).as_str(),
        "note": "Write down the principal and the code and keep them apart from your devices. Anyone who holds the code can recover as you; type it only into `rtkd recovery` on a device of your own.",

    })
}

/// On the person's second device: receive the recovery code of its principal, once.
pub async fn save(state: &Path) -> Result<()> {
    let device = crate::secret_confirmation::ConfirmingDevice::open(state).await?;
    let mut input = DeviceInput::stdin();
    // No proposal can name this key before now, and it is gone when this process ends.
    let recipient = X25519Secret::generate(&mut OsRng);
    print(&serde_json::json!({
        "recipient": data_encoding::HEXLOWER.encode(&recipient.public_key().to_bytes()),
        "device": device.endpoint.device(),
    }))?;
    let proposal = input.proposal("recovery proposal").await?;
    let TypedDecision::RecoverySetup(RecoverySetupDecision {
        key,
        recipient: Some(named),
    }) = rtk_codec::from_slice(&proposal.decision)
        .map_err(|_| Error::malformed("recovery proposal"))?
    else {
        return Err(Error::malformed("recovery proposal"));
    };
    // One that names another key would release the code to whoever holds that one.
    if named != recipient.public_key() {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "the proposal releases the code to another client",
        ));
    }
    let confirmation = device.confirm(&mut input, &proposal).await?;
    print(&serde_json::json!({ "confirmation": text(&confirmation)? }))?;
    let sealed: HpkeEnvelope = carried(&mut input, "recovery_code", "sealed recovery code").await?;
    let code = rtk_crypto::hpke_open(
        &recipient,
        rtk_sdk::RECOVERY_CODE_CONTEXT,
        proposal.id.as_bytes(),
        &sealed,
    )
    .map_err(|_| Error::refused(Outcome::DecryptFailed, "sealed recovery code"))?;
    let code: Zeroizing<[u8; CODE_BYTES]> = Zeroizing::new(
        code.as_slice()
            .try_into()
            .map_err(|_| Error::malformed("recovery code"))?,
    );
    if signer(&code)?.verifying_key() != key {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "this is not the code the principal's devices know",
        ));
    }
    print(&sheet(proposal.principal, &code))
}

fn signer(code: &[u8; CODE_BYTES]) -> Result<RecoveryCode> {
    RecoveryCode::from_bytes(code).map_err(domain)
}

fn fingerprint(key: &VerifyingKey) -> String {
    data_encoding::HEXLOWER.encode(&key.to_bytes()[..8])
}

/// A key that recovers beside the code, as its holder names it.
pub enum HeldKey {
    /// An OpenPGP certificate file, and the signing subkey's fingerprint where it is not the
    /// primary key that signs.
    OpenPgp {
        certificate: std::path::PathBuf,
        signer: Option<String>,
    },
    /// An Ed25519 public key in hexadecimal, whose private half an HSM or a KMS keeps.
    Ed25519(String),
}

struct Material {
    key: KeyMaterial,
    certificate: Option<String>,
}

impl HeldKey {
    fn load(&self) -> Result<Material> {
        let wrong = || Error::malformed("recovery key");
        let bytes = |text: &str| {
            data_encoding::HEXLOWER_PERMISSIVE
                .decode(text.replace(' ', "").as_bytes())
                .map_err(|_| wrong())
        };
        match self {
            Self::OpenPgp {
                certificate,
                signer,
            } => {
                let armored = std::fs::read_to_string(certificate)?;
                let parsed =
                    rtk_identity::OpenPgpCert::from_armored(&armored).map_err(|_| wrong())?;
                let primary = parsed.fingerprint();
                Ok(Material {
                    key: KeyMaterial::OpenPgp {
                        fingerprint: match signer {
                            Some(signer) => bytes(signer)?,
                            None => primary.clone(),
                        },
                        primary,
                    },
                    certificate: Some(armored),
                })
            }
            Self::Ed25519(key) => {
                let key: [u8; 32] = bytes(key)?.try_into().map_err(|_| wrong())?;
                Ok(Material {
                    key: KeyMaterial::ExternalEd25519(
                        VerifyingKey::from_bytes(&key).map_err(|_| wrong())?,
                    ),
                    certificate: None,
                })
            }
        }
    }
}

impl Material {
    /// Have the holder sign `value` outside: the exact bytes go out, the signature comes back.
    async fn sign<T: Serialize>(
        &self,
        input: &mut DeviceInput,
        rendered: String,
        class: rtk_crypto::StatementClass,
        value: &T,
    ) -> Result<ControllerSignature> {
        let bytes = rtk_crypto::signed_bytes(class, value)
            .map_err(|_| Error::malformed("recovery statement"))?;
        let how = match &self.key {
            KeyMaterial::OpenPgp { fingerprint, .. } => format!(
                "base64 -d | gpg --armor --detach-sign --local-user {}! | base64 -w0",
                data_encoding::HEXUPPER.encode(fingerprint)
            ),
            _ => "sign the decoded bytes with Ed25519 (PKCS#11 CKM_EDDSA) and encode the 64 bytes of the signature as base64".into(),
        };
        print(&serde_json::json!({
            "rendered": rendered,
            "sign": data_encoding::BASE64.encode(&bytes),
            "how": how,
        }))?;
        let wrong = || Error::malformed("signature");
        let line = input.text_within(MAX_TEXT, "signature", PERSON).await?;
        let signature = data_encoding::BASE64
            .decode(line.trim_ascii())
            .map_err(|_| wrong())?;
        Ok(match &self.key {
            KeyMaterial::OpenPgp { .. } => ControllerSignature::OpenPgp(signature),
            _ => ControllerSignature::Ed25519(rtk_crypto::Signature::from_bytes(
                &signature.try_into().map_err(|_| wrong())?,
            )),
        })
    }

    fn named(&self) -> String {
        match &self.key {
            KeyMaterial::OpenPgp { fingerprint, .. } => {
                format!(
                    "OpenPGP key {}",
                    data_encoding::HEXUPPER.encode(fingerprint)
                )
            }
            KeyMaterial::ExternalEd25519(key) => {
                format!(
                    "Ed25519 key {}",
                    data_encoding::HEXLOWER.encode(&key.to_bytes())
                )
            }
            _ => "recovery key".into(),
        }
    }
}

/// Ask for the recovery code and read it.
async fn ask_code(
    input: &mut DeviceInput,
    rendered: String,
) -> Result<Zeroizing<[u8; CODE_BYTES]>> {
    print(&serde_json::json!({ "rendered": rendered }))?;
    let line = input.text_within(256, "recovery code", PERSON).await?;
    typed(std::str::from_utf8(&line).map_err(|_| Error::malformed("recovery code"))?)
}

/// On the person's second device: let `held` recover them beside the code, for `lifetime`.
pub async fn add_key(state: &Path, held: &HeldKey, lifetime: DurationMs) -> Result<()> {
    let device = crate::secret_confirmation::ConfirmingDevice::open(state).await?;
    let mut input = DeviceInput::stdin();
    let material = held.load()?;
    let at = device.endpoint.endpoint().now();
    let authorization = ControllerStatement {
        principal: device.endpoint.principal(),
        body: ControllerStatementBody::RoleBinding(RoleBinding {
            role: BindingRole::RecoverySigner,
            key: material.key.clone(),
            validity_start: at,
            expiry: at.saturating_add(lifetime),
            status_sources: Vec::new(),
        }),
        signed_at: at,
    };
    let code = signer(
        &*ask_code(
            &mut input,
            format!(
                "Whoever holds {} can then recover principal {} without the code, for {} days. Type the recovery code to allow it.",
                material.named(),
                authorization.principal,
                lifetime.as_millis() / DurationMs::from_days(1).as_millis(),
            ),
        )
        .await?,
    )?;
    let acceptance = material
        .sign(
            &mut input,
            format!(
                "{} accepts to recover {}.",
                material.named(),
                authorization.principal
            ),
            recovery_keys::RECOVERY_KEY_ACCEPTANCE,
            &authorization,
        )
        .await?;
    let change = RecoveryKeyChange::Bound(recovery_keys::RecoveryKeyBinding {
        device_signature: device.sign(
            rtk_identity::DEVICE_ROLE_BINDING_AUTHORIZATION,
            &authorization,
        )?,
        recovery_signature: code
            .sign_as(
                rtk_identity::RECOVERY_ROLE_BINDING_AUTHORIZATION,
                &authorization,
            )
            .map_err(domain)?,
        acceptance,
        openpgp_certificate: material.certificate,
        authorization,
    });
    print(&serde_json::json!({ "handover": text(&change)? }))
}

/// On the person's second device: end `held`'s role. A lost card or key recovers nothing after.
pub async fn remove_key(state: &Path, held: &HeldKey) -> Result<()> {
    let device = crate::secret_confirmation::ConfirmingDevice::open(state).await?;
    let mut input = DeviceInput::stdin();
    let material = held.load()?;
    let revocation = recovery_keys::RecoveryKeyRevocation {
        principal: device.endpoint.principal(),
        key: material.key.clone(),
        revoked_at: device.endpoint.endpoint().now(),
    };
    let code = signer(
        &*ask_code(
            &mut input,
            format!(
                "{} can no longer recover principal {}. Type the recovery code to revoke it.",
                material.named(),
                revocation.principal,
            ),
        )
        .await?,
    )?;
    let change = RecoveryKeyChange::Revoked {
        device_signature: device
            .sign(recovery_keys::RECOVERY_KEY_REVOCATION_DEVICE, &revocation)?,
        recovery_signature: code
            .sign_as(recovery_keys::RECOVERY_KEY_REVOCATION_RECOVERY, &revocation)
            .map_err(domain)?,
        revocation,
    };
    print(&serde_json::json!({ "handover": text(&change)? }))
}

/// A recovery code sealed under a FIDO2 key's `hmac-secret` output.
#[derive(Serialize, serde::Deserialize)]
struct WrappedCode {
    salt: [u8; 32],
    #[serde(with = "serde_bytes")]
    sealed: Vec<u8>,
}

/// The key a FIDO2 key's 32-byte `hmac-secret` output for `salt` yields.
async fn fido2_key(input: &mut DeviceInput, salt: &[u8; 32]) -> Result<rtk_crypto::AeadKey> {
    print(&serde_json::json!({
        "salt": data_encoding::BASE64.encode(salt),
        "how": "have your FIDO2 key derive its hmac-secret for this salt (fido2-assert -G -h) and paste the secret as base64",
    }))?;
    let wrong = || Error::malformed("hmac-secret");
    let line = input.text_within(256, "hmac-secret", PERSON).await?;
    let secret = Zeroizing::new(
        data_encoding::BASE64
            .decode(line.trim_ascii())
            .map_err(|_| wrong())?,
    );
    if secret.len() != 32 {
        return Err(wrong());
    }
    let mut key = Zeroizing::new([0; 32]);
    rtk_crypto::hkdf_sha256(salt, &secret, WRAP_INFO, key.as_mut()).map_err(|_| wrong())?;
    Ok(rtk_crypto::AeadKey::from_bytes(key))
}
const WRAP_INFO: &[u8] = b"ratatoskr.recovery-code.fido2";

/// Seal the code typed on the input under a FIDO2 key. The code itself stays valid: destroy the
/// paper only if losing the key as well may lose the identity (§4.11).
pub async fn wrap() -> Result<()> {
    let mut input = DeviceInput::stdin();
    let code = ask_code(
        &mut input,
        "Type the recovery code to seal under your FIDO2 key.".into(),
    )
    .await?;
    let mut salt = [0; 32];
    rtk_crypto::rand_core::RngCore::fill_bytes(&mut OsRng, &mut salt);
    let key = fido2_key(&mut input, &salt).await?;
    // The salt is new, so this key seals nothing else.
    let sealed = key
        .seal(&rtk_crypto::AeadNonce::ZERO, WRAP_INFO, code.as_ref())
        .map_err(|_| Error::malformed("recovery code"))?;
    print(&serde_json::json!({
        "sealed_code": text(&WrappedCode { salt, sealed })?,
        "note": "Only this text and your FIDO2 key together give the code back. If either is lost and you have no other copy of the code, losing every device loses this identity.",
    }))
}

/// How a person recovers.
pub enum With {
    /// With the code, typed.
    Code,
    /// With a code sealed under a FIDO2 key.
    Fido2,
    /// With a key bound beside the code.
    Key(HeldKey),
}

/// The signer of this recovery, and the word of the key that named it where no code was used.
async fn recovering(
    input: &mut DeviceInput,
    with: &With,
    principal: PrincipalId,
    rendered: String,
    at: rtk_types::Timestamp,
) -> Result<(RecoveryCode, Option<RecoveryKeyChange>)> {
    match with {
        With::Code => Ok((
            signer(&*ask_code(input, format!("{rendered} Type the recovery code.")).await?)?,
            None,
        )),
        With::Fido2 => {
            print(&serde_json::json!({
                "rendered": format!("{rendered} Paste the sealed code."),
            }))?;
            let line = input.text_within(MAX_TEXT, "sealed code", PERSON).await?;
            let wrong = || Error::malformed("sealed code");
            let wrapped: WrappedCode = data_encoding::BASE64
                .decode(line.trim_ascii())
                .ok()
                .and_then(|bytes| rtk_codec::from_slice(&bytes).ok())
                .ok_or_else(wrong)?;
            let code = fido2_key(input, &wrapped.salt)
                .await?
                .open(&rtk_crypto::AeadNonce::ZERO, WRAP_INFO, &wrapped.sealed)
                .map_err(|_| {
                    Error::refused(
                        Outcome::DecryptFailed,
                        "this FIDO2 key did not seal the code",
                    )
                })?;
            let code: Zeroizing<[u8; CODE_BYTES]> =
                Zeroizing::new(code.as_slice().try_into().map_err(|_| wrong())?);
            Ok((signer(&code)?, None))
        }
        With::Key(held) => {
            let material = held.load()?;
            // It signs for this recovery and is gone when this process ends.
            let interim = RecoveryCode::generate(&mut OsRng);
            let succession = recovery_keys::RecoverySuccession {
                principal,
                key: material.key.clone(),
                new_key: interim.verifying_key(),
                signed_at: at,
            };
            let signature = material
                .sign(
                    input,
                    rendered,
                    recovery_keys::RECOVERY_SUCCESSION,
                    &succession,
                )
                .await?;
            Ok((
                interim,
                Some(RecoveryKeyChange::Succeeded {
                    succession,
                    signature,
                }),
            ))
        }
    }
}

/// Recover onto the device whose request comes first on the input, with what the person kept.
pub async fn spend(with: &With) -> Result<()> {
    let mut input = DeviceInput::stdin();
    let request: RecoveryRequest = carried(&mut input, "handover", "recovery request").await?;
    let at = rtk_env::Clock::now(&rtk_env::SystemClock);
    let (old, succession) = recovering(
        &mut input,
        with,
        request.principal,
        format!(
            "Recover principal {} onto the new device {} (key {}).",
            request.principal,
            request.device,
            fingerprint(&request.device_key),
        ),
        at,
    )
    .await?;
    let mut next = Zeroizing::new([0; CODE_BYTES]);
    rtk_crypto::rand_core::RngCore::fill_bytes(&mut OsRng, next.as_mut());
    // The chain orders what one instant holds by its dates: the succession, then what it signs.
    let at = rtk_env::Clock::now(&rtk_env::SystemClock)
        .max(at.saturating_add(DurationMs::from_millis(1)));
    let certificate = DeviceCertificate {
        device: request.device,
        principal: request.principal,
        device_key: request.device_key,
        client_class: ClientClass::Native,
        key_custody: KeyCustody::PrincipalHeld,
        admitted_by: Admitter::RecoverySigner(request.principal),
        issued_at: at,
    };
    let rotation = RecoveryKeyRotation {
        principal: request.principal,
        new_key: signer(&next)?.verifying_key(),
        rotated_at: at,
    };
    print(&sheet(request.principal, &next))?;
    let digest = data_encoding::HEXLOWER.encode(
        &rtk_proto::tagged_digest("ratatoskr.daemon.recovery", &(&certificate, &rotation))
            .map_err(domain)?[..8],
    );
    print(&serde_json::json!({
        "rendered": "This uses the old code up. Confirm once you have written down the new one: without it the next loss of every device is final.",
        "digest": digest,
    }))?;
    input
        .confirmed_by_human(&digest, tokio::time::Instant::now() + PERSON)
        .await?;
    let proof = RecoveryProof {
        certificate: Signed {
            signature: old.sign(&certificate).map_err(domain)?,
            statement: certificate,
        },
        rotation: Signed {
            signature: old.sign(&rotation).map_err(domain)?,
            statement: rotation,
        },
        succession,
    };
    print(&serde_json::json!({ "handover": text(&proof)? }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_written_code_reads_back_and_a_slip_is_found() {
        for seed in 0..32u8 {
            let code: [u8; CODE_BYTES] = rtk_crypto::sha256(&[seed])[..CODE_BYTES]
                .try_into()
                .unwrap();
            let text = written(&code);
            assert_eq!(*typed(&text).unwrap(), code);
            let careless = text.to_lowercase().replace('-', " ").replace('o', "0");
            assert_eq!(*typed(&careless).unwrap(), code);
        }
        let text = written(&[7; CODE_BYTES]);
        let slip = |at: usize| {
            let mut symbols: Vec<char> = text.chars().collect();
            symbols[at] = if symbols[at] == 'A' { 'C' } else { 'A' };
            symbols.into_iter().collect::<String>()
        };
        let found = (0..text.len())
            .filter(|at| text.as_bytes()[*at] != b'-')
            .filter(|at| typed(&slip(*at)).is_err())
            .count();
        // One byte of check misses about one slip in 256.
        assert!(found >= 26, "{found} of 28 slips found");
        assert!(typed("").is_err() && typed(&text[..text.len() - 1]).is_err());
    }
}
