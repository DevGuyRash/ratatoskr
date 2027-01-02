//! A recovery code that a FIDO2 security key keeps (PRD §4.6, §4.11: "the key wraps the signer").
//!
//! A security key signs only for web sign-ins, so it cannot sign a recovery itself. It opens the code
//! instead: [`seal`] writes a file that holds the code under a secret that the key derives
//! (`hmac-secret`), and [`open`] gives the code back. From there a recovery is one with the code, and
//! nobody who checks it learns that a key was used: neither the broker nor the readers of the
//! principal's journal have a second kind of signer to judge.
//!
//! The file alone opens nothing, and neither does the key without its PIN. A key that is lost or stolen
//! has no role to take back: once another code is in force, what the file holds counts no more.
//!
//! libfido2's own programs talk to the key and ask for its PIN on the terminal. They have to be done
//! with that before anything else reads the terminal, so both functions run before the person is asked
//! for anything else.

use crate::{Error, Result, recovery, secret_confirmation::DeviceInput};
use rtk_crypto::{AeadKey, AeadNonce, OsRng};
use rtk_identity::{FidoRecoveryEnrollment, RecoveryCode, UnrecoverableAsset};
use rtk_types::{Outcome, PrincipalId};
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use zeroize::Zeroizing;

/// Whom the credentials made here are for. No web site can ask for them.
const RELYING_PARTY: &str = "ratatoskr.recovery";
const CONTEXT: &[u8] = b"ratatoskr.recovery-code.fido2";
const NO_ANSWER: &str = "the security key did not answer. It needs a PIN (set one with `fido2-token -S DEVICE`), its touch, and support for hmac-secret";

/// A sealed code and the key that opens it, as a person names them.
#[derive(Clone, Debug)]
pub struct Sealed {
    pub file: PathBuf,
    /// The key's device, where more than one is plugged in.
    pub device: Option<String>,
}

/// What the file holds. Nothing in it is secret without the key.
#[derive(Serialize, Deserialize)]
struct SealedCode {
    /// Whose code it is, which a person needs for a recovery as well.
    principal: PrincipalId,
    /// The credential on the key.
    credential: String,
    salt: String,
    sealed: String,
}

pub(crate) fn text(bytes: &[u8]) -> String {
    data_encoding::BASE64.encode(bytes)
}

pub(crate) fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    rtk_crypto::rand_core::RngCore::fill_bytes(&mut OsRng, &mut bytes);
    bytes
}

/// What libfido2's `program` prints on `input`. It asks for the PIN on the terminal itself.
pub(crate) fn ask(
    program: &str,
    arguments: &[&str],
    input: &[String],
) -> Result<Zeroizing<Vec<u8>>> {
    let mut child = Command::new(program)
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::NotFound => Error::refused(
                Outcome::CapabilityAbsent,
                "a security key needs libfido2's programs fido2-token, fido2-cred and fido2-assert: install them first",
            ),
            _ => error.into(),
        })?;
    if let Some(mut stdin) = child.stdin.take() {
        // One that ended before it read this says why itself.
        let _ = stdin.write_all((input.join("\n") + "\n").as_bytes());
    }
    let output = child.wait_with_output()?;
    let said = Zeroizing::new(output.stdout);
    if !output.status.success() {
        return Err(Error::refused(Outcome::CeremonyRequired, NO_ANSWER));
    }
    Ok(said)
}

/// The value in line `index` of what a program printed.
pub(crate) fn value(said: &[u8], index: usize) -> Result<Zeroizing<Vec<u8>>> {
    said.split(|byte| *byte == b'\n')
        .nth(index)
        .map(<[u8]>::trim_ascii)
        .filter(|line| !line.is_empty())
        .and_then(|line| data_encoding::BASE64.decode(line).ok())
        .map(Zeroizing::new)
        .ok_or_else(|| Error::refused(Outcome::CapabilityAbsent, NO_ANSWER))
}

/// The security keys that are plugged in.
pub(crate) fn plugged() -> Result<Vec<String>> {
    let said = ask("fido2-token", &["-L"], &[])?;
    Ok(String::from_utf8_lossy(&said)
        .lines()
        .filter_map(|line| line.split_once(": vendor="))
        .map(|(device, _)| device.to_owned())
        .collect())
}

/// The key that is plugged in, or the one named `device`.
fn key_device(device: Option<&str>) -> Result<String> {
    if let Some(device) = device {
        return Ok(device.to_owned());
    }
    let mut found = plugged()?.into_iter();
    match (found.next(), found.next()) {
        (Some(device), None) => Ok(device),
        (None, _) => Err(Error::refused(
            Outcome::NotFound,
            "no security key is plugged in",
        )),
        (Some(_), Some(_)) => Err(Error::refused(
            Outcome::Malformed,
            "more than one security key is plugged in: name one with --key-device, as `fido2-token -L` lists them",
        )),
    }
}

/// The AEAD key that the security key on `device` yields for `credential` and `salt`. It is another one
/// with the PIN than without it, so the PIN is always asked for.
fn derived(device: &str, credential: &[u8], salt: &[u8; 32]) -> Result<AeadKey> {
    eprintln!(
        "rtkd: type the PIN of your security key when it is asked for, and touch the key when it blinks"
    );
    let said = ask(
        "fido2-assert",
        &["-G", "-h", "-v", device],
        &[
            text(&random::<32>()),
            RELYING_PARTY.to_owned(),
            text(credential),
            text(salt),
        ],
    )?;
    // The client data hash, the relying party, the authenticator data and the signature come first.
    let secret = value(&said, 4)?;
    if secret.len() != 32 {
        return Err(Error::refused(Outcome::CapabilityAbsent, NO_ANSWER));
    }
    let mut key = Zeroizing::new([0; 32]);
    rtk_crypto::hkdf_sha256(salt, &secret, CONTEXT, key.as_mut())
        .map_err(|_| Error::malformed("security key secret"))?;
    Ok(AeadKey::from_bytes(key))
}

fn bound_to(principal: PrincipalId) -> Vec<u8> {
    [CONTEXT, principal.as_bytes()].concat()
}

/// Write the recovery code of `principal`, which the person types, to the file of `kept`, sealed under
/// their security key. The code on paper stays as good as it was.
pub async fn seal(principal: PrincipalId, kept: &Sealed) -> Result<()> {
    if kept.file.try_exists()? {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "this file exists already: name a new one",
        ));
    }
    let device = key_device(kept.device.as_deref())?;
    let (credential, salt, key) = make_credential(&device, "recovery code")?;
    let mut input = DeviceInput::stdin();
    recovery::print(&serde_json::json!({
        "rendered": format!("Seal the recovery code of principal {principal} under your security key. Type the recovery code."),
    }))?;
    let code = recovery::typed_code(&mut input).await?;
    let sealed = key
        .seal(&AeadNonce::ZERO, &bound_to(principal), code.as_ref())
        .map_err(|_| Error::malformed("recovery code"))?;
    let enrollment = FidoRecoveryEnrollment {
        principal,
        credential: rtk_proto::ControllerKeyId::from_bytes(rtk_crypto::sha256(&credential)),
        unrecoverable: [UnrecoverableAsset::Identity].into_iter().collect(),
    };
    input
        .confirmed_by_human(None, |confirm| {
            recovery::print(&serde_json::json!({
                "rendered": format!(
                    "{} It opens the code only together with the file {}. Confirm that you understood this.",
                    enrollment.rendered(),
                    kept.file.display(),
                ),
                "code": confirm,
            }))
        })
        .await?;
    let record = SealedCode {
        principal,
        credential: text(&credential),
        salt: text(&salt),
        sealed: text(&sealed),
    };
    let record =
        serde_json::to_vec_pretty(&record).map_err(|_| Error::malformed("sealed recovery code"))?;
    let mut file = rtk_crypto::private_fs::create(&kept.file)?;
    file.write_all(&record)?;
    file.sync_all()?;
    recovery::print(&serde_json::json!({
        "sealed": kept.file,
        "note": "Keep a copy of this file where a loss of your devices does not reach it. It holds the code you typed: whenever you get a new code, seal that one.",
    }))
}

/// The recovery code in the file of `kept`, and whose it is. The security key opens it.
pub(crate) fn open(kept: &Sealed) -> Result<(PrincipalId, RecoveryCode)> {
    let wrong = || Error::malformed("sealed recovery code");
    let record: SealedCode = serde_json::from_slice(&read(&kept.file)?).map_err(|_| wrong())?;
    let bytes = |text: &str| {
        data_encoding::BASE64
            .decode(text.as_bytes())
            .map_err(|_| wrong())
    };
    let salt: [u8; 32] = bytes(&record.salt)?.try_into().map_err(|_| wrong())?;
    let device = key_device(kept.device.as_deref())?;
    let code = derived(&device, &bytes(&record.credential)?, &salt)?
        .open(
            &AeadNonce::ZERO,
            &bound_to(record.principal),
            &bytes(&record.sealed)?,
        )
        .map_err(|_| {
            Error::refused(
                Outcome::DecryptFailed,
                "this security key does not open this file",
            )
        })?;
    let code = RecoveryCode::from_bytes(&code).map_err(|_| wrong())?;
    Ok((record.principal, code))
}

/// A file of this kind has a few hundred bytes.
fn read(file: &Path) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(file)?
        .take(64 * 1024)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Credential ID and salt may travel with the backup. Only the authenticator returns the
/// verified hmac-secret (the FIDO2 primitive behind WebAuthn PRF, §4.2).
pub fn backup_passkey(file: &Path, create: bool) -> Result<AeadKey> {
    let device = key_device(None)?;
    let key = if create {
        let (credential, salt, key) = make_credential(&device, "endpoint backup")?;
        let bytes = rtk_codec::to_vec(&(credential.as_slice(), salt))
            .map_err(|_| Error::malformed("passkey"))?;
        let mut output = std::fs::File::create_new(file)?;
        output.write_all(&bytes)?;
        output.sync_all()?;
        key
    } else {
        let (credential, salt): (Vec<u8>, [u8; 32]) = rtk_codec::from_slice(&read(file)?)
            .map_err(|_| Error::malformed("backup passkey file"))?;
        derived(&device, &credential, &salt)?
    };
    let mut backup = Zeroizing::new([0; 32]);
    rtk_crypto::hkdf_sha256(
        &[],
        key.expose_secret(),
        b"ratatoskr.endpoint-backup.fido2",
        backup.as_mut(),
    )
    .map_err(|_| Error::malformed("backup passkey"))?;
    Ok(AeadKey::from_bytes(backup))
}

fn make_credential(device: &str, name: &str) -> Result<(Zeroizing<Vec<u8>>, [u8; 32], AeadKey)> {
    eprintln!(
        "rtkd: your security key is asked three times: for a new credential, and twice for its secret"
    );
    let made = ask(
        "fido2-cred",
        &["-M", "-h", "-v", device],
        &[
            text(&random::<32>()),
            RELYING_PARTY.to_owned(),
            name.to_owned(),
            text(&random::<16>()),
        ],
    )?;
    // The client data hash, the relying party, the format and the authenticator data come first.
    let credential = value(&made, 4)?;
    let salt = random::<32>();
    // The salt is new, so this key seals nothing else.
    let key = derived(device, &credential, &salt)?;
    // Nobody may find out only after a loss that the key does not say the same again.
    if derived(device, &credential, &salt)?.expose_secret() != key.expose_secret() {
        return Err(Error::refused(
            Outcome::CapabilityAbsent,
            "the security key did not give the same secret twice, so nothing was sealed",
        ));
    }

    Ok((credential, salt, key))
}
