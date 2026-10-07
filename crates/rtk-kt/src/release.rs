//! Release transparency, threshold signatures, downgrade protection, and tested listings.

use crate::crypto::{TransparencyPublicKey, TransparencySigningKey};
use crate::error::KtError;
use crate::log::{CheckpointNote, LogHead, verify_inclusion};
use crate::policy::{KtFreshness, evaluate_freshness};
use crate::witness::WitnessPolicy;
use rtk_types::{DurationMs, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// A native release identified by its reproducible artifact digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseArtifact {
    /// Monotonic release version.
    pub version: u64,
    /// SHA-256 digest of the complete release artifact.
    pub digest: [u8; 32],
}

/// A release-signer signature over an artifact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseSignature {
    /// Signer name.
    pub signer: String,
    /// Key id.
    pub key_id: u32,
    /// Strict Ed25519 signature.
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

/// A threshold signer set pinned by the installer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseSignerSet {
    /// Pinned public keys.
    pub keys: Vec<TransparencyPublicKey>,
    /// Required distinct signatures.
    pub threshold: u8,
}

impl ReleaseSignerSet {
    /// Construct a threshold set with a fitting non-zero threshold.
    pub fn new(keys: Vec<TransparencyPublicKey>, threshold: u8) -> Result<Self, KtError> {
        if threshold == 0 || usize::from(threshold) > keys.len() {
            return Err(KtError::Bound(rtk_types::Param::KtWitnessK));
        }
        Ok(Self { keys, threshold })
    }

    /// Verify distinct signatures over a release artifact.
    pub fn verify_release(
        &self,
        artifact: &ReleaseArtifact,
        signatures: &[ReleaseSignature],
    ) -> Result<(), KtError> {
        let message = release_message(artifact);
        let mut verified = BTreeSet::new();
        for signature in signatures {
            let Some(key) = self
                .keys
                .iter()
                .find(|key| key.name() == signature.signer && key.key_id() == signature.key_id)
            else {
                continue;
            };
            if key.verify_message(&message, &signature.signature) {
                verified.insert(signature.signer.clone());
            }
        }
        if verified.len() >= usize::from(self.threshold) {
            Ok(())
        } else {
            Err(KtError::ReleaseSignatureInvalid)
        }
    }
}

/// Sign a release artifact with one release signer.
pub fn sign_release(
    signer: &TransparencySigningKey,
    artifact: &ReleaseArtifact,
) -> ReleaseSignature {
    ReleaseSignature {
        signer: signer.name().to_owned(),
        key_id: signer.public_key().key_id(),
        signature: signer.sign_message(&release_message(artifact)).to_vec(),
    }
}

fn release_message(artifact: &ReleaseArtifact) -> Vec<u8> {
    [
        b"ratatoskr-release/v1\n".as_slice(),
        artifact.version.to_string().as_bytes(),
        b"\n",
        &artifact.digest,
    ]
    .concat()
}

/// A threshold-signed statement authorizing a rollback.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DowngradeStatement {
    /// Installed/current version from which rollback is permitted.
    pub from_version: u64,
    /// Target older version.
    pub to_version: u64,
    /// Target artifact digest.
    pub digest: [u8; 32],
    /// Signatures from the release signer set.
    pub signatures: Vec<ReleaseSignature>,
}

impl DowngradeStatement {
    /// Verify the signed rollback statement against the pinned release root.
    pub fn verify(&self, signer_set: &ReleaseSignerSet) -> Result<(), KtError> {
        if self.to_version >= self.from_version {
            return Err(KtError::ReleaseRollbackRefused);
        }
        let artifact = ReleaseArtifact {
            version: self.to_version,
            digest: self.digest,
        };
        let message = [
            b"ratatoskr-downgrade/v1\n".as_slice(),
            self.from_version.to_string().as_bytes(),
            b"\n",
            &release_message(&artifact),
        ]
        .concat();
        let mut verified = BTreeSet::new();
        for signature in &self.signatures {
            let Some(key) = signer_set
                .keys
                .iter()
                .find(|key| key.name() == signature.signer && key.key_id() == signature.key_id)
            else {
                continue;
            };
            if key.verify_message(&message, &signature.signature) {
                verified.insert(signature.signer.clone());
            }
        }
        if verified.len() >= usize::from(signer_set.threshold) {
            Ok(())
        } else {
            Err(KtError::ReleaseRollbackRefused)
        }
    }
}

/// Sign one release-signer authorization for a downgrade statement.
pub fn sign_downgrade(
    signer: &TransparencySigningKey,
    from_version: u64,
    artifact: &ReleaseArtifact,
) -> ReleaseSignature {
    let message = [
        b"ratatoskr-downgrade/v1\n".as_slice(),
        from_version.to_string().as_bytes(),
        b"\n",
        &release_message(artifact),
    ]
    .concat();
    ReleaseSignature {
        signer: signer.name().to_owned(),
        key_id: signer.public_key().key_id(),
        signature: signer.sign_message(&message).to_vec(),
    }
}

/// A release transparency leaf. The log stores this canonical value, then witnesses its head.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseLogLeaf {
    /// Artifact represented by the leaf.
    pub artifact: ReleaseArtifact,
    /// Timestamp at which it was logged.
    pub logged_at: Timestamp,
}

impl ReleaseLogLeaf {
    /// Canonical bytes stored as a release-log leaf.
    pub fn encode(&self) -> Result<Vec<u8>, KtError> {
        Ok(rtk_codec::to_vec(self)?)
    }
}

/// The data a client receives before installing a release.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseUpdate {
    /// Release artifact.
    pub artifact: ReleaseArtifact,
    /// Threshold signatures.
    pub signatures: Vec<ReleaseSignature>,
    /// Canonical release-log leaf bytes.
    #[serde(with = "serde_bytes")]
    pub log_leaf: Vec<u8>,
    /// Position of the leaf.
    pub log_index: u64,
    /// Inclusion proof for `log_leaf`.
    #[serde(with = "serde_bytes")]
    pub inclusion_proof: Vec<u8>,
    /// Witnessed release-log head.
    pub head: LogHead,
    /// Signed checkpoint note carrying witness signatures.
    pub checkpoint: CheckpointNote,
    /// Proof from the previously accepted release head, when there is one.
    #[serde(with = "serde_bytes")]
    pub consistency_proof: Vec<u8>,
    /// Optional rollback authorization.
    pub downgrade: Option<DowngradeStatement>,
}

/// Verify signature threshold, log inclusion, witness freshness, and rollback policy.
pub fn verify_release_update(
    update: &ReleaseUpdate,
    installed_version: u64,
    signer_set: &ReleaseSignerSet,
    witness_policy: &WitnessPolicy,
    previous_head: Option<&LogHead>,
    now: Timestamp,
    max_staleness: DurationMs,
) -> Result<(), KtError> {
    signer_set.verify_release(&update.artifact, &update.signatures)?;
    if update.checkpoint.head != update.head {
        return Err(KtError::ReleaseNotLogged);
    }
    if update.artifact.version < installed_version {
        let Some(downgrade) = &update.downgrade else {
            return Err(KtError::ReleaseRollbackRefused);
        };
        downgrade.verify(signer_set)?;
    }
    let leaf: ReleaseLogLeaf = rtk_codec::from_slice(&update.log_leaf)
        .map_err(|_| KtError::Malformed("release log leaf"))?;
    if leaf.artifact != update.artifact || update.head.origin.is_empty() {
        return Err(KtError::ReleaseNotLogged);
    }
    verify_inclusion(
        &update.head,
        update.log_index,
        &update.log_leaf,
        &update.inclusion_proof,
    )
    .map_err(|_| KtError::ReleaseNotLogged)?;
    let state = evaluate_freshness(
        &update.checkpoint,
        previous_head,
        &update.consistency_proof,
        witness_policy,
        now,
        max_staleness,
    );
    if !matches!(state, KtFreshness::Fresh { .. }) {
        return Err(match state {
            KtFreshness::Contradicted { .. } => KtError::Contradicted,
            _ => KtError::ReleaseNotLogged,
        });
    }
    Ok(())
}

/// A dated tested-list record for a gateway/adapter component.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestedListing {
    /// Component name.
    pub component: String,
    /// Build digest.
    pub build_digest: [u8; 32],
    /// Configuration/envelope digest.
    pub envelope_digest: [u8; 32],
    /// Whether the listing is for a hosted tool (30-day lapse applies).
    pub hosted: bool,
    /// Last passing test time.
    pub last_pass: Timestamp,
    /// Threshold signatures over the canonical listing digest.
    pub signatures: Vec<ReleaseSignature>,
    /// Inclusion proof in the release channel.
    #[serde(with = "serde_bytes")]
    pub log_leaf: Vec<u8>,
    pub log_index: u64,
    #[serde(with = "serde_bytes")]
    pub inclusion_proof: Vec<u8>,
    pub head: LogHead,
    pub checkpoint: CheckpointNote,
}

impl TestedListing {
    /// Canonical digest over the listing fields excluding signatures and proof transport.
    pub fn digest(&self) -> Result<[u8; 32], KtError> {
        Ok(rtk_crypto::sha256(&rtk_codec::to_vec(&(
            &self.component,
            &self.build_digest,
            &self.envelope_digest,
            &self.hosted,
            &self.last_pass,
        ))?))
    }

    /// Verify threshold/log inclusion and the 30-day hosted-tool expiry.
    pub fn verify(
        &self,
        signer_set: &ReleaseSignerSet,
        witness_policy: &WitnessPolicy,
        now: Timestamp,
        max_staleness: DurationMs,
    ) -> Result<(), KtError> {
        let artifact = ReleaseArtifact {
            version: 0,
            digest: self.digest()?,
        };
        signer_set.verify_release(&artifact, &self.signatures)?;
        verify_inclusion(
            &self.head,
            self.log_index,
            &self.log_leaf,
            &self.inclusion_proof,
        )
        .map_err(|_| KtError::ReleaseNotLogged)?;
        if self.log_leaf != self.digest()?.as_slice() {
            return Err(KtError::ReleaseNotLogged);
        }
        let state = evaluate_freshness(
            &self.checkpoint,
            None,
            &[],
            witness_policy,
            now,
            max_staleness,
        );
        if !matches!(state, KtFreshness::Fresh { .. }) {
            return Err(KtError::ReleaseNotLogged);
        }
        if self.hosted && now.saturating_since(self.last_pass) > DurationMs::from_days(30) {
            return Err(KtError::ReleaseNotLogged);
        }
        Ok(())
    }
}
