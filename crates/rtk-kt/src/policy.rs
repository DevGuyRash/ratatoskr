//! Freshness state, witness-list rotation, and the shared A3 independence test.

use crate::crypto::TransparencyPublicKey;
use crate::error::KtError;
use crate::log::{CheckpointNote, LogHead};
use crate::witness::{WitnessPolicy, WitnessRecord, validate_staleness_bound};
use rtk_types::{DurationMs, EvidenceStatus, Timestamp};
use serde::{Deserialize, Serialize};

/// Evidence status for this Ratatoskr-designed construction.
pub const KT_EVIDENCE_STATUS: EvidenceStatus = EvidenceStatus::Unreviewed;

/// The state of a client view of one KT log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KtFreshness {
    /// A head has enough actual independent timely signatures.
    Fresh { head: LogHead, counted: usize },
    /// The log cannot currently meet its witness/freshness policy.
    Stale { reason: StaleReason },
    /// A consistency proof or same-size root comparison failed.
    Contradicted { reason: String },
    /// No head has yet been accepted.
    Unchecked,
}

/// Why KT is stale.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StaleReason {
    /// Fewer than k independent witnesses signed.
    WitnessQuorum,
    /// All signatures were outside the configured freshness window.
    WitnessesTimely,
}

/// Evaluate consistency, actual signature count, and freshness without reading a clock.
pub fn evaluate_freshness(
    note: &CheckpointNote,
    previous: Option<&LogHead>,
    consistency_proof: &[u8],
    policy: &WitnessPolicy,
    now: Timestamp,
    max_staleness: DurationMs,
) -> KtFreshness {
    if validate_staleness_bound(max_staleness).is_err() {
        return KtFreshness::Stale {
            reason: StaleReason::WitnessQuorum,
        };
    }
    if let Some(previous) = previous
        && crate::log::verify_consistency(previous, &note.head, consistency_proof).is_err()
    {
        return KtFreshness::Contradicted {
            reason: "a KT inconsistency".to_owned(),
        };
    }
    let counted = policy.count_independent(note, now, max_staleness);
    if counted < usize::from(policy.k) {
        return KtFreshness::Stale {
            reason: if counted == 0 {
                StaleReason::WitnessesTimely
            } else {
                StaleReason::WitnessQuorum
            },
        };
    }
    KtFreshness::Fresh {
        head: note.head.clone(),
        counted,
    }
}

pub const WITNESS_LIST: rtk_crypto::StatementClass = rtk_crypto::StatementClass::new(
    "ratatoskr.kt.witness-list",
    rtk_crypto::KeyClass::ReleaseSigner,
);

/// A release-authenticated installer genesis, or a list sequenced under its predecessor's witnesses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessList {
    pub version: u64,
    pub k: u8,
    pub witnesses: Vec<WitnessRecord>,
    pub previous_digest: Option<[u8; 32]>,
    /// Only installer-genesis authentication uses release signatures. Rotation uses the actual
    /// old-list C2SP cosignatures on the checkpoint containing the next list.
    pub signatures: Vec<crate::release::ReleaseSignature>,
}
impl WitnessList {
    pub fn new(
        version: u64,
        k: u8,
        witnesses: Vec<WitnessRecord>,
        previous_digest: Option<[u8; 32]>,
    ) -> Self {
        Self {
            version,
            k,
            witnesses,
            previous_digest,
            signatures: Vec::new(),
        }
    }
    pub fn digest(&self) -> Result<[u8; 32], KtError> {
        Ok(rtk_crypto::sha256(&rtk_codec::to_vec(&(
            self.version,
            self.k,
            &self.witnesses,
            self.previous_digest,
        ))?))
    }
    fn validate_members(&self, now: Timestamp, minimum: usize) -> Result<(), KtError> {
        if self.k < 2 || self.witnesses.iter().any(|w| !w.eligible_for_listing(now)) {
            return Err(KtError::WitnessListInvalid);
        }
        let statements = self
            .witnesses
            .iter()
            .map(|w| w.independence.clone())
            .collect::<Vec<_>>();
        let distinct_keys = self
            .witnesses
            .iter()
            .map(|w| w.public_key.to_bytes())
            .collect::<std::collections::BTreeSet<_>>();
        if crate::count_independent(&statements, &[]) < minimum.max(usize::from(self.k))
            || distinct_keys.len() != self.witnesses.len()
        {
            return Err(KtError::WitnessListInvalid);
        }
        Ok(())
    }
    pub fn validate_genesis(
        &self,
        now: Timestamp,
        release_set: &crate::release::ReleaseSignerSet,
    ) -> Result<(), KtError> {
        if self.version != 0 || self.previous_digest.is_some() {
            return Err(KtError::WitnessListInvalid);
        }
        self.validate_members(now, 3)?;
        release_set.verify(WITNESS_LIST, &self.digest()?, &self.signatures)
    }
    /// Retaining a previous list permits verification of the heads it signed after removal.
    pub fn verify_head(
        &self,
        note: &CheckpointNote,
        log_key: &TransparencyPublicKey,
        origin: &str,
        now: Timestamp,
        max_staleness: DurationMs,
    ) -> Result<(), KtError> {
        if note.head().origin != origin {
            return Err(KtError::SignatureInvalid);
        }
        note.verify_log_signature(log_key)?;
        let policy = WitnessPolicy::new(self.k, self.witnesses.clone())?;
        policy.accepts(note, None, &[], now, max_staleness)
    }
}
pub fn sign_witness_list(
    key: &rtk_crypto::SigningKey,
    list: &WitnessList,
) -> Result<crate::release::ReleaseSignature, KtError> {
    Ok(crate::release::ReleaseSignature {
        signer: key.verifying_key(),
        signature: key.sign(WITNESS_LIST, &list.digest()?)?,
    })
}

/// A new genesis requires a re-pinned installer. There is no rotation flag that bypasses trust.
#[allow(clippy::too_many_arguments)]
pub fn accept_witness_list_rotation(
    current: &WitnessList,
    next: &WitnessList,
    note: &CheckpointNote,
    log_index: u64,
    inclusion_proof: &[u8],
    log_key: &TransparencyPublicKey,
    origin: &str,
    now: Timestamp,
    max_staleness: DurationMs,
) -> Result<(), KtError> {
    if current.version.checked_add(1) != Some(next.version)
        || next.previous_digest != Some(current.digest()?)
    {
        return Err(KtError::WitnessListInvalid);
    }
    next.validate_members(now, usize::from(next.k))?;
    // The cosigners belong to n, even if every operator migrates out of n+1.
    current.verify_head(note, log_key, origin, now, max_staleness)?;
    crate::verify_inclusion(note.head(), log_index, &next.digest()?, inclusion_proof)
        .map_err(|_| KtError::WitnessListInvalid)
}
