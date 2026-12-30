//! §4.11 and §25 F1. Ed25519 through the signing machine's configured OpenSSL
//! PKCS#11 provider. Only an object label is selectable, never a PIN or module.
use rtk_crypto::{CryptoError, KeyClass, Signature, SigningKey, VerifyingKey};
type Result<T> = std::result::Result<T, CryptoError>;
fn unavailable() -> CryptoError {
    CryptoError::SignerUnavailable
}
use std::{
    io::{Seek, Write},
    process::{Command, Stdio},
};

#[derive(Clone)]
pub(crate) struct Object(String);

impl Object {
    pub fn new(label: String) -> Result<Self> {
        if label.is_empty()
            || label.len() > 128
            || !label
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
        {
            return Err(CryptoError::Malformed);
        }
        Ok(Self(label))
    }
    fn invoke(&self, operation: &[&str], input: Stdio) -> Result<Vec<u8>> {
        let output = Command::new("/usr/bin/openssl")
            .args(operation)
            .arg(format!("pkcs11:object={};type=private", self.0))
            .args(["-provider", "default", "-provider", "pkcs11"])
            .stdin(input)
            .stderr(Stdio::null())
            .output()
            .map_err(|_| unavailable())?;
        if !output.status.success() {
            return Err(unavailable());
        }
        Ok(output.stdout)
    }
}

impl Object {
    pub fn public_key(&self) -> Result<VerifyingKey> {
        let der = self.invoke(
            &["pkey", "-pubout", "-outform", "DER", "-in"],
            Stdio::null(),
        )?;
        // RFC 8410 Ed25519 SubjectPublicKeyInfo, absent algorithm parameters.
        let raw = der
            .strip_prefix(&[0x30, 0x2a, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 3, 0x21, 0])
            .ok_or_else(unavailable)?;
        VerifyingKey::from_bytes(raw.try_into().map_err(|_| unavailable())?)
            .map_err(|_| unavailable())
    }
    pub fn sign(&self, message: &[u8]) -> Result<Signature> {
        // Ed25519 is a one-shot operation. OpenSSL 3.0 needs a stat-able
        // input, so give it a seekable, anonymous file as standard input.
        let mut file = tempfile::tempfile().map_err(|_| unavailable())?;
        file.write_all(message)
            .and_then(|()| file.rewind())
            .map_err(|_| unavailable())?;
        let bytes = self.invoke(
            &["pkeyutl", "-sign", "-rawin", "-in", "/dev/stdin", "-inkey"],
            file.into(),
        )?;
        Ok(Signature::from_bytes(
            bytes.as_slice().try_into().map_err(|_| unavailable())?,
        ))
    }
}

/// A configured desk never silently substitutes a local signing key.
pub(crate) fn offline(
    directory: &std::path::Path,
    name: &str,
    class: KeyClass,
) -> crate::Result<Option<SigningKey>> {
    let path = directory.join(format!("{name}.pkcs11.json"));
    if !path.try_exists()? {
        return Ok(None);
    }
    selected(&path, class).map(Some)
}

pub(crate) fn selected(path: &std::path::Path, class: KeyClass) -> crate::Result<SigningKey> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Selection {
        object: String,
        public_key: VerifyingKey,
        operator: Option<String>,
    }
    let selected: Selection = serde_json::from_str(&crate::external_signing::public_file(path)?)
        .map_err(|_| crate::Error::malformed("offline PKCS#11 selection"))?;
    let object = Object::new(selected.object).map_err(crate::ops::domain)?;
    let key = object.public_key().map_err(crate::ops::domain)?;
    if key != selected.public_key {
        return Err(crate::Error::denied(
            "the provider did not return the pinned signing key",
        ));
    }
    if let Some(operator) = selected.operator {
        let operator: rtk_types::OperatingParty = operator
            .parse()
            .map_err(|_| crate::Error::malformed("KMS operator"))?;
        eprintln!(
            "The KMS operator {operator} can use this key whenever its access policy allows."
        );
    }
    rtk_env::log::note!(
        Info,
        rtk_env::log::Step::Admission,
        "offline signing desk matched the provider to its pinned public key"
    );
    SigningKey::offline_provider(class, key, move |bytes| object.sign(bytes))
        .map_err(crate::ops::domain)
}
