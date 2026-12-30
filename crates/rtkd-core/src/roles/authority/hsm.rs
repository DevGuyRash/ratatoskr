//! Org approval service (§25 F1). OpenSSL's configured PKCS#11 provider owns
//! login and token selection. No request chooses a URI, module, PIN or algorithm.
use rtk_authority::{ApprovalSigner, Error, Result};
use rtk_crypto::{Signature, VerifyingKey};
use rtk_proto::{ControllerStatement, Statement};
use rtk_types::{OrgId, Outcome, PrincipalId};
use std::{
    io::{Seek, Write},
    process::{Command, Stdio},
};

pub(super) struct Hsm(pub(super) OrgId);

fn unavailable() -> Error {
    Error::Refused(Outcome::TargetUnavailable)
}

impl Hsm {
    fn uri(&self, principal: PrincipalId) -> String {
        format!(
            "pkcs11:object=rtk-{}-{};type=private",
            self.0.to_bare_string(),
            principal.to_bare_string()
        )
    }
    fn invoke(&self, principal: PrincipalId, operation: &[&str], input: Stdio) -> Result<Vec<u8>> {
        let output = Command::new("/usr/bin/openssl")
            .args(operation)
            .arg(self.uri(principal))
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

impl ApprovalSigner for Hsm {
    fn public_key(&self, principal: PrincipalId) -> Result<VerifyingKey> {
        let der = self.invoke(
            principal,
            &["pkey", "-pubout", "-outform", "DER", "-in"],
            Stdio::null(),
        )?;
        // RFC 8410 Ed25519 SubjectPublicKeyInfo, absent algorithm parameters.
        let raw = der
            .strip_prefix(&[0x30, 0x2a, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 3, 0x21, 0])
            .ok_or_else(unavailable)?;
        Ok(VerifyingKey::from_bytes(
            raw.try_into().map_err(|_| unavailable())?,
        )?)
    }
    fn sign(&self, statement: &ControllerStatement) -> Result<Signature> {
        // Ed25519 is a one-shot operation. OpenSSL 3.0 needs a stat-able
        // input, so give it a seekable, anonymous file as standard input.
        let mut file = tempfile::tempfile().map_err(|_| unavailable())?;
        let message = rtk_crypto::signed_bytes(statement.statement_class(), statement)?;
        file.write_all(&message)
            .and_then(|()| file.rewind())
            .map_err(|_| unavailable())?;
        let bytes = self.invoke(
            statement.principal,
            &["pkeyutl", "-sign", "-rawin", "-in", "/dev/stdin", "-inkey"],
            file.into(),
        )?;
        Ok(Signature::from_bytes(
            bytes.as_slice().try_into().map_err(|_| unavailable())?,
        ))
    }
}
