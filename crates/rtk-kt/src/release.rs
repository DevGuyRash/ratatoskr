//! Threshold-signed releases, rollback authorizations, signer rotation and dated listings.

use crate::policy::{KtFreshness, evaluate_freshness};
use crate::{CheckpointNote, KtError, WitnessPolicy, verify_inclusion};
use rtk_crypto::{KeyClass, Signature, SigningKey, StatementClass, VerifyingKey};
use rtk_types::{DurationMs, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const RELEASE: StatementClass =
    StatementClass::new("ratatoskr.kt.release", KeyClass::ReleaseSigner);
pub const DOWNGRADE: StatementClass =
    StatementClass::new("ratatoskr.kt.downgrade", KeyClass::ReleaseSigner);
pub const TESTED_LISTING: StatementClass =
    StatementClass::new("ratatoskr.kt.tested-listing", KeyClass::ReleaseSigner);
pub const RELEASE_SIGNER_ROTATION: StatementClass = StatementClass::new(
    "ratatoskr.kt.release-signer-rotation",
    KeyClass::ReleaseSigner,
);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseArtifact {
    pub version: u64,
    pub digest: [u8; 32],
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseSignature {
    pub signer: VerifyingKey,
    pub signature: Signature,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseSignerSet {
    pub keys: Vec<VerifyingKey>,
    pub threshold: u8,
    pub generation: u64,
}
impl ReleaseSignerSet {
    pub fn new(keys: Vec<VerifyingKey>, threshold: u8) -> Result<Self, KtError> {
        let set = Self {
            keys,
            threshold,
            generation: 0,
        };
        set.validate()?;
        Ok(set)
    }
    pub(crate) fn validate(&self) -> Result<(), KtError> {
        let distinct = self
            .keys
            .iter()
            .map(VerifyingKey::to_bytes)
            .collect::<BTreeSet<_>>();
        if self.threshold == 0
            || usize::from(self.threshold) > distinct.len()
            || distinct.len() != self.keys.len()
        {
            return Err(KtError::Malformed("release threshold or duplicate key"));
        }
        Ok(())
    }
    /// Whether at least the threshold of distinct keys signed `value` as a statement of `class`.
    pub fn verify<T: Serialize + ?Sized>(
        &self,
        class: StatementClass,
        value: &T,
        signatures: &[ReleaseSignature],
    ) -> Result<(), KtError> {
        self.validate()?;
        let verified = signatures
            .iter()
            .filter(|signature| {
                self.keys.contains(&signature.signer)
                    && signature
                        .signer
                        .verify(class, value, &signature.signature)
                        .is_ok()
            })
            .map(|signature| signature.signer.to_bytes())
            .collect::<BTreeSet<_>>();
        if verified.len() < usize::from(self.threshold) {
            return Err(KtError::ReleaseSignatureInvalid);
        }
        Ok(())
    }
    /// Whether the threshold of this generation released `artifact` in the log `origin`.
    pub fn verify_release(
        &self,
        origin: &str,
        artifact: &ReleaseArtifact,
        signatures: &[ReleaseSignature],
    ) -> Result<(), KtError> {
        self.verify(RELEASE, &(origin, self.generation, artifact), signatures)
    }
    /// Keys removed by the rotation do not contribute to its remaining threshold.
    pub fn accept_rotation(
        &self,
        next: &Self,
        signatures: &[ReleaseSignature],
    ) -> Result<(), KtError> {
        self.validate()?;
        next.validate()?;
        if self.generation.checked_add(1) != Some(next.generation) {
            return Err(KtError::ReleaseSignatureInvalid);
        }
        let remaining = signatures
            .iter()
            .filter(|signature| next.keys.contains(&signature.signer))
            .cloned()
            .collect::<Vec<_>>();
        self.verify(RELEASE_SIGNER_ROTATION, &(self, next), &remaining)
    }
}
fn sign<T: Serialize + ?Sized>(
    key: &SigningKey,
    class: StatementClass,
    value: &T,
) -> Result<ReleaseSignature, KtError> {
    Ok(ReleaseSignature {
        signer: key.verifying_key(),
        signature: key.sign(class, value)?,
    })
}
/// Release `artifact` in the log `origin`, as one of the signers of `generation`. The origin keeps
/// the log's operator from offering one package line as another. The generation keeps a server
/// from hiding that the signers changed: who does not know of the change cannot verify what the
/// next signers release.
pub fn sign_release(
    key: &SigningKey,
    origin: &str,
    generation: u64,
    artifact: &ReleaseArtifact,
) -> Result<ReleaseSignature, KtError> {
    sign(key, RELEASE, &(origin, generation, artifact))
}
pub fn sign_release_signer_rotation(
    key: &SigningKey,
    current: &ReleaseSignerSet,
    next: &ReleaseSignerSet,
) -> Result<ReleaseSignature, KtError> {
    sign(key, RELEASE_SIGNER_ROTATION, &(current, next))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DowngradeStatement {
    pub from_version: u64,
    pub to_version: u64,
    pub digest: [u8; 32],
    pub signatures: Vec<ReleaseSignature>,
}
impl DowngradeStatement {
    pub fn verify(&self, set: &ReleaseSignerSet, origin: &str) -> Result<(), KtError> {
        if self.to_version >= self.from_version {
            return Err(KtError::ReleaseRollbackRefused);
        }
        set.verify(
            DOWNGRADE,
            &(
                origin,
                set.generation,
                self.from_version,
                self.to_version,
                self.digest,
            ),
            &self.signatures,
        )
        .map_err(|_| KtError::ReleaseRollbackRefused)
    }
}
/// Let installations of version `from` go back to `artifact`, in the scope of [`sign_release`].
pub fn sign_downgrade(
    key: &SigningKey,
    origin: &str,
    generation: u64,
    from: u64,
    artifact: &ReleaseArtifact,
) -> Result<ReleaseSignature, KtError> {
    sign(
        key,
        DOWNGRADE,
        &(origin, generation, from, artifact.version, artifact.digest),
    )
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseLogLeaf {
    pub artifact: ReleaseArtifact,
    pub logged_at: Timestamp,
}
impl ReleaseLogLeaf {
    pub fn encode(&self) -> Result<Vec<u8>, KtError> {
        Ok(rtk_codec::to_vec(self)?)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseUpdate {
    pub artifact: ReleaseArtifact,
    pub signatures: Vec<ReleaseSignature>,
    #[serde(with = "serde_bytes")]
    pub log_leaf: Vec<u8>,
    pub log_index: u64,
    #[serde(with = "serde_bytes")]
    pub inclusion_proof: Vec<u8>,
    pub checkpoint: CheckpointNote,
    #[serde(with = "serde_bytes")]
    pub consistency_proof: Vec<u8>,
    pub downgrade: Option<DowngradeStatement>,
}

/// What an accepted release was checked against, for the person who installs it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseEvidence {
    /// The signers in force whose signatures hold, how many there have to be, and how often the
    /// signers have changed since the installer's.
    pub signers: Vec<VerifyingKey>,
    pub threshold: u8,
    pub signer_generation: u64,
    /// The witnesses that co-signed the log in time, and the oldest of those times.
    pub witnesses: Vec<String>,
    pub witnessed_at: Timestamp,
    pub log_size: u64,
}
impl ReleaseEvidence {
    /// Name what `verify_release_update` counted in `update`, which it has accepted.
    pub(crate) fn of(
        update: &ReleaseUpdate,
        signers: &ReleaseSignerSet,
        witnesses: &WitnessPolicy,
        origin: &str,
        now: Timestamp,
        max_staleness: DurationMs,
    ) -> Self {
        let value = (origin, signers.generation, &update.artifact);
        let signed = |key: &&VerifyingKey| {
            update.signatures.iter().any(|signature| {
                signature.signer == **key
                    && key.verify(RELEASE, &value, &signature.signature).is_ok()
            })
        };
        let note = &update.checkpoint;
        let times = witnesses
            .witnesses
            .iter()
            .filter_map(|witness| {
                note.signatures()
                    .iter()
                    .filter_map(|line| crate::Cosignature::from_note_signature(line).ok())
                    .filter(|cosignature| {
                        cosignature.is_timely(now, max_staleness)
                            && cosignature.verify(note.text(), &witness.public_key)
                    })
                    .map(|cosignature| cosignature.timestamp)
                    .max()
                    .map(|time| (witness.name.clone(), time))
            })
            .collect::<Vec<_>>();
        Self {
            signers: signers.keys.iter().filter(signed).cloned().collect(),
            threshold: signers.threshold,
            signer_generation: signers.generation,
            witnessed_at: Timestamp::from_millis(
                times
                    .iter()
                    .map(|(_, time)| *time)
                    .min()
                    .unwrap_or_default()
                    .saturating_mul(1000),
            ),
            witnesses: times.into_iter().map(|(name, _)| name).collect(),
            log_size: note.head().size,
        }
    }
}

// These arguments are independent trust anchors and inputs; no speculative policy wrapper.
#[allow(clippy::too_many_arguments)]
pub fn verify_release_update(
    update: &ReleaseUpdate,
    installed_version: u64,
    signer_set: &ReleaseSignerSet,
    witness_policy: &WitnessPolicy,
    previous_head: Option<&CheckpointNote>,
    now: Timestamp,
    max_staleness: DurationMs,
    release_origin: &str,
    release_log_key: &crate::TransparencyPublicKey,
) -> Result<(), KtError> {
    signer_set.verify_release(release_origin, &update.artifact, &update.signatures)?;
    if update.artifact.version < installed_version {
        let downgrade = update
            .downgrade
            .as_ref()
            .ok_or(KtError::ReleaseRollbackRefused)?;
        if downgrade.to_version != update.artifact.version
            || downgrade.digest != update.artifact.digest
            || downgrade.from_version < installed_version
        {
            return Err(KtError::ReleaseRollbackRefused);
        }
        downgrade.verify(signer_set, release_origin)?;
    }
    let leaf: ReleaseLogLeaf = rtk_codec::from_slice(&update.log_leaf)?;
    if leaf.artifact != update.artifact {
        return Err(KtError::ReleaseNotLogged);
    }
    let head = update.checkpoint.head();
    if head.origin != release_origin {
        return Err(KtError::ReleaseNotLogged);
    }
    update.checkpoint.verify_log_signature(release_log_key)?;
    verify_inclusion(
        head,
        update.log_index,
        &update.log_leaf,
        &update.inclusion_proof,
    )
    .map_err(|_| KtError::ReleaseNotLogged)?;
    witness_policy.validate()?;
    let freshness = evaluate_freshness(
        &update.checkpoint,
        previous_head,
        &update.consistency_proof,
        witness_policy,
        now,
        max_staleness,
        release_origin,
        release_log_key,
    )?;
    if !matches!(freshness, KtFreshness::Fresh(_)) {
        return Err(KtError::ReleaseNotLogged);
    }
    Ok(())
}

/// What the release signers sign of a tested listing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListingStatement {
    pub component: String,
    pub build_digest: [u8; 32],
    pub envelope_digest: [u8; 32],
    pub hosted: bool,
    pub last_pass: Timestamp,
}
impl ListingStatement {
    /// Also the listing's entry in the release log.
    pub fn digest(&self) -> Result<[u8; 32], KtError> {
        Ok(rtk_crypto::sha256(&rtk_crypto::signed_bytes(
            TESTED_LISTING,
            &(
                &self.component,
                self.build_digest,
                self.envelope_digest,
                self.hosted,
                self.last_pass,
            ),
        )?))
    }
    pub fn sign(&self, key: &SigningKey) -> Result<ReleaseSignature, KtError> {
        sign(key, TESTED_LISTING, &self.digest()?)
    }
    /// Whether the threshold of `signers` signed it.
    pub fn verify(
        &self,
        signers: &ReleaseSignerSet,
        signatures: &[ReleaseSignature],
    ) -> Result<(), KtError> {
        signers.verify(TESTED_LISTING, &self.digest()?, signatures)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestedListing {
    pub component: String,
    pub build_digest: [u8; 32],
    pub envelope_digest: [u8; 32],
    pub hosted: bool,
    pub last_pass: Timestamp,
    pub signatures: Vec<ReleaseSignature>,
    #[serde(with = "serde_bytes")]
    pub log_leaf: Vec<u8>,
    pub log_index: u64,
    #[serde(with = "serde_bytes")]
    pub inclusion_proof: Vec<u8>,
    pub checkpoint: CheckpointNote,
}
impl TestedListing {
    pub fn statement(&self) -> ListingStatement {
        ListingStatement {
            component: self.component.clone(),
            build_digest: self.build_digest,
            envelope_digest: self.envelope_digest,
            hosted: self.hosted,
            last_pass: self.last_pass,
        }
    }
    pub fn digest(&self) -> Result<[u8; 32], KtError> {
        self.statement().digest()
    }
    #[allow(clippy::too_many_arguments)]
    pub fn verify(
        &self,
        signer_set: &ReleaseSignerSet,
        witness_policy: &WitnessPolicy,
        now: Timestamp,
        max_staleness: DurationMs,
        release_origin: &str,
        release_log_key: &crate::TransparencyPublicKey,
    ) -> Result<(), KtError> {
        self.statement().verify(signer_set, &self.signatures)?;
        if self.last_pass > now
            || (self.hosted && now.saturating_since(self.last_pass) >= DurationMs::from_days(30))
        {
            return Err(KtError::ListingLapsed);
        }
        if self.checkpoint.head().origin != release_origin
            || self.log_leaf != self.digest()?.as_slice()
        {
            return Err(KtError::ReleaseNotLogged);
        }
        self.checkpoint.verify_log_signature(release_log_key)?;
        verify_inclusion(
            self.checkpoint.head(),
            self.log_index,
            &self.log_leaf,
            &self.inclusion_proof,
        )
        .map_err(|_| KtError::ReleaseNotLogged)?;
        witness_policy.validate()?;
        if !matches!(
            evaluate_freshness(
                &self.checkpoint,
                None,
                &[],
                witness_policy,
                now,
                max_staleness,
                release_origin,
                release_log_key
            )?,
            KtFreshness::Fresh(_)
        ) {
            return Err(KtError::ReleaseNotLogged);
        }
        Ok(())
    }
}
pub fn sign_tested_listing(
    key: &SigningKey,
    listing: &TestedListing,
) -> Result<ReleaseSignature, KtError> {
    listing.statement().sign(key)
}
