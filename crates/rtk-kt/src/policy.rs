//! Freshness state, witness-list rotation, and the shared A3 independence test.

use crate::crypto::TransparencyPublicKey;
use crate::error::KtError;
use crate::log::{CheckpointNote, LogHead};
use crate::witness::{WitnessPolicy, WitnessRecord, validate_staleness_bound};
use rtk_types::{DurationMs, EvidenceStatus, Timestamp};
use serde::{Deserialize, Serialize};

/// Evidence status for this Ratatoskr-designed construction.
pub const KT_EVIDENCE_STATUS: EvidenceStatus = EvidenceStatus::Unreviewed;

/// A verified freshness result cannot be built or deserialized by a caller as a claim.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FreshHead {
    note: CheckpointNote,
    cosigned: Option<CheckpointNote>,
    counted: usize,
    #[serde(skip)]
    observations: Vec<([u8; 32], Timestamp)>,
    checked_at: Timestamp,
    expires_at: Timestamp,
}
impl FreshHead {
    pub fn head(&self) -> &LogHead {
        self.note.head()
    }
    pub fn checkpoint(&self) -> &CheckpointNote {
        &self.note
    }
    /// The largest observed prefix carrying an actual independent quorum (PRD §7.6).
    /// A consistent, log-signed extension can be monitored without becoming a trust anchor.
    pub fn cosigned_checkpoint(&self) -> Option<&CheckpointNote> {
        self.cosigned.as_ref()
    }
    /// Pinned keys actually reached and the time of their valid signatures. A
    /// space can require a different subset and lifetime from the deployment.
    pub fn observations(&self) -> &[([u8; 32], Timestamp)] {
        &self.observations
    }
    pub fn counted(&self) -> usize {
        self.counted
    }
    pub fn expires_at(&self) -> Timestamp {
        self.expires_at
    }
    pub fn require_current(&self, now: Timestamp) -> Result<(), KtError> {
        if now < self.checked_at || now > self.expires_at {
            return Err(KtError::Stale);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum KtFreshness {
    Fresh(FreshHead),
    Stale {
        reason: StaleReason,
    },
    /// Only two authenticated same-size conflicting heads prove equivocation by this log.
    Contradicted {
        left: CheckpointNote,
        right: CheckpointNote,
    },
    Unchecked,
}
impl KtFreshness {
    pub fn require_fresh(&self, now: Timestamp) -> Result<&FreshHead, KtError> {
        match self {
            Self::Fresh(head) => {
                head.require_current(now)?;
                Ok(head)
            }
            Self::Contradicted { .. } => Err(KtError::Contradicted),
            _ => Err(KtError::Stale),
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StaleReason {
    WitnessQuorum,
    WitnessesTimely,
    ReplayedHead,
    InvalidConsistencyProof,
}

/// Verify the pinned log signature and actual independent timely cosignatures. Bad configuration
/// returns its bound error; network/proof failures never manufacture authenticated fork evidence.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_freshness(
    note: &CheckpointNote,
    previous: Option<&CheckpointNote>,
    consistency_proof: &[u8],
    policy: &WitnessPolicy,
    now: Timestamp,
    max_staleness: DurationMs,
    origin: &str,
    log_key: &TransparencyPublicKey,
) -> Result<KtFreshness, KtError> {
    evaluate_observed_freshness(
        note,
        previous,
        consistency_proof,
        policy,
        None,
        now,
        max_staleness,
        origin,
        log_key,
    )
}

/// [`evaluate_observed_freshness`], from a head that the caller verified itself when it took it
/// in and kept since. The log may have replaced its key in between. The new key never signed that
/// head, but what it says still binds the log: a fork from it is a fork, and a later head has to
/// extend it. Never for a head somebody only claims.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_from_held(
    note: &CheckpointNote,
    held: Option<&CheckpointNote>,
    consistency_proof: &[u8],
    policy: &WitnessPolicy,
    direct: Option<&[(String, CheckpointNote, Vec<u8>)]>,
    now: Timestamp,
    max_staleness: DurationMs,
    origin: &str,
    log_key: &TransparencyPublicKey,
) -> Result<KtFreshness, KtError> {
    let replaced = held.filter(|old| old.verify_log_signature(log_key).is_err());
    let previous = if replaced.is_some() { None } else { held };
    let proof = if replaced.is_some() {
        &[]
    } else {
        consistency_proof
    };
    let judged = evaluate_observed_freshness(
        note,
        previous,
        proof,
        policy,
        direct,
        now,
        max_staleness,
        origin,
        log_key,
    )?;
    let Some(old) = replaced else {
        return Ok(judged);
    };
    let (from, to) = (old.head(), note.head());
    if from.origin != origin {
        return Err(KtError::SignatureInvalid);
    }
    if from.size > to.size {
        return Ok(KtFreshness::Stale {
            reason: StaleReason::ReplayedHead,
        });
    }
    if from.size == to.size && from.root != to.root {
        return Ok(KtFreshness::Contradicted {
            left: old.clone(),
            right: note.clone(),
        });
    }
    if crate::verify_consistency(from, to, consistency_proof).is_err() {
        return Ok(KtFreshness::Stale {
            reason: StaleReason::InvalidConsistencyProof,
        });
    }
    Ok(judged)
}

/// Count directly reached witnesses at the current head or a consistency-verified prefix
/// (PRD §7.6). A prefix's actual cosignature time determines freshness of the extension.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_observed_freshness(
    note: &CheckpointNote,
    previous: Option<&CheckpointNote>,
    consistency_proof: &[u8],
    policy: &WitnessPolicy,
    direct: Option<&[(String, CheckpointNote, Vec<u8>)]>,
    now: Timestamp,
    max_staleness: DurationMs,
    origin: &str,
    log_key: &TransparencyPublicKey,
) -> Result<KtFreshness, KtError> {
    policy.validate_log()?;
    validate_staleness_bound(max_staleness)?;
    if note.head().origin != origin {
        return Err(KtError::SignatureInvalid);
    }
    note.verify_log_signature(log_key)?;
    policy.check_signatures(note)?;
    if let Some(old) = previous {
        if old.head().origin != origin {
            return Err(KtError::SignatureInvalid);
        }
        old.verify_log_signature(log_key)?;
        policy.check_signatures(old)?;
        if old.head().size > note.head().size {
            return Ok(KtFreshness::Stale {
                reason: StaleReason::ReplayedHead,
            });
        }
        if old.head().size == note.head().size && old.head().root != note.head().root {
            return Ok(KtFreshness::Contradicted {
                left: old.clone(),
                right: note.clone(),
            });
        }
        if crate::verify_consistency(old.head(), note.head(), consistency_proof).is_err() {
            return Ok(KtFreshness::Stale {
                reason: StaleReason::InvalidConsistencyProof,
            });
        }
    }
    let mut observations = Vec::new();
    match direct {
        None => observations.push((note, None)),
        Some(direct) => {
            for (name, observed, proof) in direct {
                if observed.head().origin != origin
                    || observed.verify_log_signature(log_key).is_err()
                {
                    continue;
                }
                if observed.head().size == note.head().size
                    && observed.head().root != note.head().root
                {
                    return Ok(KtFreshness::Contradicted {
                        left: note.clone(),
                        right: observed.clone(),
                    });
                }
                // The log's own signature proves a second history. A line that somebody else
                // spoiled only keeps the note from counting, or a server could hide one with it.
                if policy.check_signatures(observed).is_err() {
                    continue;
                }
                if crate::verify_consistency(observed.head(), note.head(), proof).is_ok() {
                    observations.push((observed, Some(name.as_str())));
                }
            }
        }
    }
    let counted = policy.count_observations(&observations, now, max_staleness);
    if !policy.satisfied(&observations, now, max_staleness) {
        return Ok(KtFreshness::Stale {
            reason: if counted == 0 {
                StaleReason::WitnessesTimely
            } else {
                StaleReason::WitnessQuorum
            },
        });
    }
    // Expire when the actual quorum expires, never now + max_staleness. A nonessential old
    // signature cannot shorten the lifetime of a still-complete independent quorum.
    let mut expiries = observations
        .iter()
        .flat_map(|(note, _)| note.signatures().iter())
        .filter_map(|signature| crate::Cosignature::from_note_signature(signature).ok())
        .filter(|cosig| cosig.is_timely(now, max_staleness))
        .map(|cosig| {
            Timestamp::from_millis(cosig.timestamp.saturating_mul(1000))
                .saturating_add(max_staleness)
        })
        .collect::<Vec<_>>();
    expiries.sort_unstable();
    expiries.dedup();
    let expires_at = expiries
        .into_iter()
        .rev()
        .find(|at| policy.satisfied(&observations, *at, max_staleness))
        .ok_or(KtError::NoQuorum)?;
    // Direct witnesses may return separate signature lines for the same head. Combine
    // only identical checkpoint texts, then use the owning independence verifier (§7.6).
    let mut candidates = std::iter::once(note)
        .chain(observations.iter().map(|(note, _)| *note))
        .collect::<Vec<_>>();
    // Preserve compact quorum notes before considering a witness's optional extra lines.
    candidates.sort_by_key(|candidate| candidate.as_bytes().len());
    let mut prefixes = std::collections::BTreeMap::new();
    for candidate in candidates {
        let combined = prefixes
            .entry((candidate.head().size, candidate.head().root))
            .or_insert_with(|| candidate.clone());
        let mut merged = combined.clone();
        let mut fits = true;
        for signature in candidate.signatures() {
            if !merged.signatures().contains(signature) {
                let Ok(next) = merged.with_signature(signature.clone()) else {
                    fits = false;
                    break;
                };
                merged = next;
            }
        }
        if fits {
            *combined = merged;
        }
    }
    let cosigned = prefixes
        .into_values()
        .rev()
        .find(|candidate| policy.satisfied(&[(candidate, None)], now, max_staleness));
    Ok(KtFreshness::Fresh(FreshHead {
        note: note.clone(),
        cosigned,
        counted,
        observations: policy
            .witnesses
            .iter()
            .filter_map(|record| {
                let latest = observations
                    .iter()
                    .filter(|(_, name)| name.is_none_or(|n| n == record.name))
                    .filter_map(|(head, _)| record.timely_signature(head, now, max_staleness))
                    .filter_map(|signature| crate::Cosignature::from_note_signature(signature).ok())
                    .map(|signature| {
                        Timestamp::from_millis(signature.timestamp.saturating_mul(1000))
                    })
                    .max()?;
                Some((record.public_key.to_bytes(), latest))
            })
            .collect(),
        checked_at: now,
        expires_at,
    }))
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
    fn validate_members(
        &self,
        now: Timestamp,
        minimum: usize,
        pool: &crate::WitnessPool,
    ) -> Result<(), KtError> {
        if self.k < 2 {
            return Err(KtError::WitnessListInvalid);
        }
        pool.require_eligible(&self.witnesses, now)?;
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
        pool: &crate::WitnessPool,
    ) -> Result<(), KtError> {
        if self.version != 0 || self.previous_digest.is_some() {
            return Err(KtError::WitnessListInvalid);
        }
        self.validate_members(now, 3, pool)?;
        pool.release_signers
            .verify(WITNESS_LIST, &self.digest()?, &self.signatures)
    }
    /// Retaining a previous list permits verification of the heads it signed after removal.
    pub fn verify_head(
        &self,
        note: &CheckpointNote,
        log_key: &TransparencyPublicKey,
        origin: &str,
        now: Timestamp,
        max_staleness: DurationMs,
        host_operator: &crate::IndependenceStatement,
    ) -> Result<(), KtError> {
        if note.head().origin != origin {
            return Err(KtError::SignatureInvalid);
        }
        note.verify_log_signature(log_key)?;
        let policy = WitnessPolicy::new(self.k, self.witnesses.clone(), host_operator.clone())?;
        evaluate_freshness(
            note,
            None,
            &[],
            &policy,
            now,
            max_staleness,
            origin,
            log_key,
        )?
        .require_fresh(now)
        .map(|_| ())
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
    pool: &crate::WitnessPool,
    host_operator: &crate::IndependenceStatement,
) -> Result<(), KtError> {
    if current.version.checked_add(1) != Some(next.version)
        || next.previous_digest != Some(current.digest()?)
    {
        return Err(KtError::WitnessListInvalid);
    }
    next.validate_members(now, usize::from(next.k), pool)?;
    // The cosigners belong to n, even if every operator migrates out of n+1.
    current.verify_head(note, log_key, origin, now, max_staleness, host_operator)?;
    crate::verify_inclusion(note.head(), log_index, &next.digest()?, inclusion_proof)
        .map_err(|_| KtError::WitnessListInvalid)
}
