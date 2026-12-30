//! Org approval service (§25 F1). OpenSSL's configured PKCS#11 provider owns
//! login and token selection. No request chooses a URI, module, PIN or algorithm.
use crate::provider::Object;
use rtk_authority::{ApprovalSigner, Error, Result};
use rtk_crypto::{Signature, VerifyingKey};
use rtk_proto::{ControllerStatement, Statement};
use rtk_types::{OrgId, Outcome, PrincipalId};
pub(super) struct Hsm(pub(super) OrgId);

impl Hsm {
    fn object(&self, principal: PrincipalId) -> Result<Object> {
        Object::new(format!(
            "rtk-{}-{}",
            self.0.to_bare_string(),
            principal.to_bare_string()
        ))
        .map_err(|_| Error::Refused(Outcome::TargetUnavailable))
    }
}

impl ApprovalSigner for Hsm {
    fn public_key(&self, principal: PrincipalId) -> Result<VerifyingKey> {
        Ok(self.object(principal)?.public_key()?)
    }

    fn sign(&self, statement: &ControllerStatement) -> Result<Signature> {
        let bytes = rtk_crypto::signed_bytes(statement.statement_class(), statement)?;
        Ok(self.object(statement.principal)?.sign(&bytes)?)
    }
}
