//! Signed distribution verification at the native installer boundary (§20.1, §7.8).
use crate::{Endpoint, Result};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_proto::{Signed, Statement};
use rtk_types::{Outcome, Timestamp};
use serde::{Deserialize, Serialize};

/// Release-signed artifact metadata. The signature covers the exact executable bytes and
/// validity interval; a caller cannot introduce a new trusted signer with this artifact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistributionArtifact {
    pub executable: String,
    pub sha256: [u8; 32],
    pub not_before: Timestamp,
    pub expires: Timestamp,
}
impl Statement for DistributionArtifact {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.distribution-artifact/1", KeyClass::ReleaseSigner)
    }
}
impl DistributionArtifact {
    /// Whether `artifact` is a configured release signer's statement that the executable named
    /// `executable` has exactly the bytes hashing to `digest`, valid at `now`.
    pub fn check(
        artifact: &Signed<Self>,
        executable: &str,
        digest: [u8; 32],
        now: Timestamp,
        release_signers: &[rtk_crypto::VerifyingKey],
    ) -> Result<()> {
        let value = &artifact.statement;
        if value.executable != executable
            || value.sha256 != digest
            || value.not_before > now
            || value.expires <= now
            || !release_signers
                .iter()
                .any(|key| artifact.verify(key).is_ok())
        {
            return Err(Outcome::SignatureInvalid.into());
        }
        Ok(())
    }
}
impl Endpoint {
    /// Verify a signed distribution artifact for `executable` against this endpoint's clock.
    pub async fn verify_distribution_artifact(
        &self,
        artifact: Signed<DistributionArtifact>,
        executable: &'static str,
        digest: [u8; 32],
        release_signers: Vec<rtk_crypto::VerifyingKey>,
    ) -> Result<()> {
        self.run(move |ctx| {
            DistributionArtifact::check(&artifact, executable, digest, ctx.now, &release_signers)
        })
        .await
    }
}
