//! Freshness state, witness-list rotation, and the shared A3 independence test.

use crate::crypto::TransparencyPublicKey;
use crate::error::KtError;
use crate::log::{CheckpointNote, LogHead};
use crate::witness::{
    IndependenceStatement, WitnessPolicy, WitnessRecord, validate_staleness_bound,
};
use rtk_types::{DurationMs, EvidenceStatus, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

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
    /// The caller could not reach the witness path.
    Unreachable,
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

/// A party that can occupy either the V or witness role in A3.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndependentParty {
    /// Stable role-local name.
    pub name: String,
    /// Declared operator.
    pub operator: String,
    /// Shared independence facts.
    pub statement: IndependenceStatement,
    /// V or witness role.
    pub role: PartyRole,
}

/// The role used only for evidence and diagnostics; the independence algorithm is unified.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PartyRole {
    /// Key-transparency witness.
    Witness,
    /// Independent verifier.
    Verifier,
}

/// Count independent parties after removing anything operated by a blocked party. Parties sharing
/// any A3 fact count once, regardless of whether one is a V and the other a witness.
pub fn count_independent_parties(
    parties: &[IndependentParty],
    blocked_operators: &BTreeSet<String>,
) -> usize {
    let mut components: Vec<BTreeSet<String>> = Vec::new();
    for party in parties {
        if blocked_operators.contains(&party.operator) {
            continue;
        }
        let facts = party.statement_facts();
        if components
            .iter()
            .any(|component| !component.is_disjoint(&facts))
        {
            continue;
        }
        components.push(facts);
    }
    components.len()
}

impl IndependentParty {
    fn statement_facts(&self) -> BTreeSet<String> {
        let mut facts = self.statement.clone().facts_for_policy();
        facts.insert(format!("operator:{}", self.operator));
        facts
    }
}

// Kept as a trait extension so the facts remain one implementation shared with witnesses.
trait FactsForPolicy {
    fn facts_for_policy(&self) -> BTreeSet<String>;
}

impl FactsForPolicy for IndependenceStatement {
    fn facts_for_policy(&self) -> BTreeSet<String> {
        let mut facts = BTreeSet::new();
        if !self.controlling_entity.is_empty() {
            facts.insert(format!("control:{}", self.controlling_entity));
        }
        if !self.hosting_account.is_empty() {
            facts.insert(format!("hosting:{}", self.hosting_account));
        }
        if !self.state_backend.is_empty() {
            facts.insert(format!("state:{}", self.state_backend));
        }
        for value in self.administrators.iter().chain(self.infrastructure.iter()) {
            if !value.is_empty() {
                facts.insert(value.clone());
            }
        }
        facts
    }
}

/// A threshold signature over a witness-list digest, using a release-signing public key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigestSignature {
    /// Key name.
    pub signer: String,
    /// C2SP key ID (diagnostic and duplicate guard).
    pub key_id: u32,
    /// Ed25519 signature over the digest bytes.
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

/// Sign a witness-list digest with one release signer or replacing witness.
pub fn sign_digest(
    signer: &crate::crypto::TransparencySigningKey,
    digest: [u8; 32],
) -> DigestSignature {
    DigestSignature {
        signer: signer.name().to_owned(),
        key_id: signer.public_key().key_id(),
        signature: signer.sign_message(&digest).to_vec(),
    }
}

/// A signed witness-list chain node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessList {
    /// Monotonically increasing list version.
    pub version: u64,
    /// k-of-n threshold for this list.
    pub k: u8,
    /// Pinned members.
    pub witnesses: Vec<WitnessRecord>,
    /// Previous list digest, absent only for the installer genesis.
    pub previous_digest: Option<[u8; 32]>,
    /// Signatures by release signers (genesis/installer) or the replaced list (rotation).
    pub signatures: Vec<DigestSignature>,
}

impl WitnessList {
    /// Build an unsigned list node. Callers add signatures after computing [`Self::digest`].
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
}

impl WitnessList {
    /// Canonical digest excluding signatures.
    pub fn digest(&self) -> Result<[u8; 32], KtError> {
        let unsigned = (
            &self.version,
            &self.k,
            &self.witnesses,
            &self.previous_digest,
        );
        Ok(rtk_crypto::sha256(&rtk_codec::to_vec(&unsigned)?))
    }

    /// Validate the installer genesis list against a release threshold.
    pub fn validate_genesis(
        &self,
        now: Timestamp,
        release_keys: &[TransparencyPublicKey],
        release_threshold: usize,
    ) -> Result<(), KtError> {
        if self.version != 0
            || self.previous_digest.is_some()
            || self.k < 2
            || self.witnesses.len() < 3
            || self
                .witnesses
                .iter()
                .filter(|w| w.eligible_for_listing(now))
                .count()
                < 3
        {
            return Err(KtError::WitnessListInvalid);
        }
        verify_digest_threshold(
            self.digest()?,
            &self.signatures,
            release_keys,
            release_threshold,
        )
    }
}

/// Check a later list against the one it replaces. If fewer than k old witnesses survive, only a
/// re-pinned installer may call this with `re_pinned = true`.
pub fn accept_witness_list_rotation(
    current: &WitnessList,
    next: &WitnessList,
    now: Timestamp,
    re_pinned: bool,
) -> Result<(), KtError> {
    if next.version != current.version.saturating_add(1)
        || next.previous_digest != Some(current.digest()?)
        || next.k < 2
        || next.witnesses.len() < usize::from(next.k)
        || next
            .witnesses
            .iter()
            .any(|witness| !witness.eligible_for_listing(now))
    {
        return Err(KtError::WitnessListInvalid);
    }
    let mut survivors = Vec::new();
    for old in &current.witnesses {
        if next
            .witnesses
            .iter()
            .any(|candidate| candidate.public_key == old.public_key)
            && old.eligible_for_listing(now)
        {
            survivors.push(old.clone());
        }
    }
    if survivors.len() < usize::from(current.k) && !re_pinned {
        return Err(KtError::WitnessListInvalid);
    }
    let digest = next.digest()?;
    let mut verified = BTreeSet::new();
    for signature in &next.signatures {
        let Some(witness) = survivors
            .iter()
            .find(|w| w.name == signature.signer && w.public_key.key_id() == signature.key_id)
        else {
            continue;
        };
        if witness
            .public_key
            .verify_message(&digest, &signature.signature)
        {
            verified.insert(signature.signer.clone());
        }
    }
    if verified.len() < usize::from(current.k) && !re_pinned {
        return Err(KtError::WitnessListInvalid);
    }
    Ok(())
}

fn verify_digest_threshold(
    digest: [u8; 32],
    signatures: &[DigestSignature],
    keys: &[TransparencyPublicKey],
    threshold: usize,
) -> Result<(), KtError> {
    let mut verified = BTreeSet::new();
    for signature in signatures {
        let Some(key) = keys
            .iter()
            .find(|key| key.name() == signature.signer && key.key_id() == signature.key_id)
        else {
            continue;
        };
        if key.verify_message(&digest, &signature.signature) {
            verified.insert(signature.signer.clone());
        }
    }
    if verified.len() >= threshold {
        Ok(())
    } else {
        Err(KtError::ReleaseSignatureInvalid)
    }
}
