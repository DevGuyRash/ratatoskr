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
/// A release signer's custodian conformance record for one exact build (§25 F2): whoever ships a
/// custodian signs which §17.5 constructions the §21.2 harness proved with exactly these bytes.
/// Without it a custodian of this build earns no class above SC-3.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildConformance {
    /// The executable's exact bytes.
    pub sha256: [u8; 32],
    /// The construction IDs proved with it, as `rtk_labels::platform` names them.
    pub constructions: std::collections::BTreeSet<String>,
    /// The digest of the `rtk-cell-init` that T-CELL was proved with beside this build (§7.11).
    pub cell_init: Option<[u8; 32]>,
    /// The digest of the harness result this record rests on.
    pub proof: [u8; 32],
    /// When it was signed; a custodian's own statement carries this time, so that it is the same
    /// document at every start.
    pub issued_at: Timestamp,
}
impl Statement for BuildConformance {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new(
            "ratatoskr.custodian-build-conformance/1",
            KeyClass::ReleaseSigner,
        )
    }
}
/// A [`BuildConformance`] under the same threshold of release signers as the release itself
/// (§7.8): one of them alone neither ships a custodian nor says what it earns.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConformanceRecord {
    pub conformance: BuildConformance,
    pub signatures: Vec<rtk_kt::ReleaseSignature>,
}
impl ConformanceRecord {
    /// Whether the release signers state that `construction` was proved with the build hashing to
    /// `digest`.
    pub fn check(
        &self,
        construction: &str,
        digest: [u8; 32],
        signers: &rtk_kt::ReleaseSignerSet,
    ) -> Result<()> {
        if self.conformance.sha256 != digest
            || !self.conformance.constructions.contains(construction)
        {
            return Err(Outcome::SignatureInvalid.into());
        }
        signers.verify(
            self.conformance.statement_class(),
            &self.conformance,
            &self.signatures,
        )?;
        Ok(())
    }
}
/// Sign `conformance` as one of the release signers.
pub fn sign_conformance(
    key: &rtk_crypto::SigningKey,
    conformance: &BuildConformance,
) -> Result<rtk_kt::ReleaseSignature> {
    Ok(rtk_kt::ReleaseSignature {
        signer: key.verifying_key(),
        signature: key.sign(conformance.statement_class(), conformance)?,
    })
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
