//! The change from one release trust to the next (PRD §7.8, §25 A2): another log and log key after
//! a theft, or another list of witnesses.
//!
//! Two parties have to agree, and no single key is enough for either. The threshold of the release
//! signers in force signs both trusts in full. And the change stands in the log of the next trust
//! under co-signatures of `k` witnesses of the list it replaces, so that nobody makes it in
//! secret. The log it leaves has no say: its key may be the one that was stolen.
use crate::{
    CheckpointNote, Cosignature, KtError, ReleaseSignature, ReleaseSignerSet, ReleaseTrust,
    policy::{KtFreshness, evaluate_freshness},
    verify_inclusion,
};
use rtk_crypto::{KeyClass, SigningKey, StatementClass};
use rtk_types::Timestamp;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const RELEASE_TRUST_CHANGE: StatementClass =
    StatementClass::new("ratatoskr.kt.release-trust-change", KeyClass::ReleaseSigner);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustChange {
    pub previous: ReleaseTrust,
    pub next: ReleaseTrust,
    pub signatures: Vec<ReleaseSignature>,
    /// Independently threshold-signed reviews for the records newly admitted by this step.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reviews: Vec<crate::CuratedPoolMember>,
    /// Its place in the log of `next`, under a head that witnesses of `previous` co-signed.
    pub log_index: u64,
    #[serde(with = "serde_bytes")]
    pub inclusion_proof: Vec<u8>,
    pub checkpoint: CheckpointNote,
}

impl TrustChange {
    /// The log entry of the change from `previous` to `next`: the bytes that its signers sign.
    pub fn leaf(previous: &ReleaseTrust, next: &ReleaseTrust) -> Result<Vec<u8>, KtError> {
        Ok(rtk_crypto::signed_bytes(
            RELEASE_TRUST_CHANGE,
            &(previous, next),
        )?)
    }

    /// Whether one trust may follow the other. The signers change by a rotation, which has rules
    /// of its own. A new log key comes with a new name for the log, because releases are signed
    /// for the name: those of the log that was given up count for nothing in the new one.
    fn check(previous: &ReleaseTrust, next: &ReleaseTrust) -> Result<(), KtError> {
        previous.validate()?;
        next.validate()?;
        if previous == next
            || previous.signers != next.signers
            || (previous.origin == next.origin) != (previous.log_key == next.log_key)
        {
            return Err(KtError::Malformed("release trust change"));
        }
        Ok(())
    }

    /// Whether the threshold of `signers`, the set in force, signed the change. A signer that a
    /// rotation removed since then no longer counts.
    pub fn verify_signatures(
        previous: &ReleaseTrust,
        next: &ReleaseTrust,
        signatures: &[ReleaseSignature],
        signers: &ReleaseSignerSet,
    ) -> Result<(), KtError> {
        Self::check(previous, next)?;
        signers.verify(RELEASE_TRUST_CHANGE, &(previous, next), signatures)
    }

    /// §25 A2. Before listing, a newcomer must already have co-signed the release line
    /// in force. A replacement log may not even exist during that qualifying period.
    /// Retain only exact records, since a name alone does not identify a key or operator.
    pub fn verify_new_witnesses(
        previous: &ReleaseTrust,
        next: &ReleaseTrust,
        reviews: &[crate::CuratedPoolMember],
        signers: &ReleaseSignerSet,
        at: Timestamp,
    ) -> Result<(), KtError> {
        next.witnesses.validate_pins()?;
        let incoming = next
            .witnesses
            .witnesses
            .iter()
            .filter(|record| !previous.witnesses.witnesses.contains(record));
        if incoming.clone().count() != reviews.len()
            || next
                .witnesses
                .witnesses
                .iter()
                .any(|w| w.public_key.to_bytes() == next.log_key.to_bytes())
        {
            return Err(KtError::WitnessListInvalid);
        }
        if reviews.is_empty() {
            return Ok(());
        }
        let pool = crate::WitnessPool::new(
            reviews.to_vec(),
            signers.clone(),
            &previous.origin,
            previous.log_key.clone(),
        )?;
        pool.require_eligible(incoming, at)
    }

    /// Check the whole change. The co-signatures may be old, because an installation can come back
    /// after any time: they only have to be of one time, and not of the future. How recent the
    /// next log's head is, the release that follows has to show.
    pub fn verify(&self, signers: &ReleaseSignerSet, now: Timestamp) -> Result<(), KtError> {
        let (previous, next) = (&self.previous, &self.next);
        Self::verify_signatures(previous, next, &self.signatures, signers)?;
        verify_inclusion(
            self.checkpoint.head(),
            self.log_index,
            &Self::leaf(previous, next)?,
            &self.inclusion_proof,
        )
        .map_err(|_| KtError::ReleaseNotLogged)?;
        // Only times that a witness of the list really signed: anybody can add lines to a note.
        let times: BTreeSet<u64> =
            self.checkpoint
                .signatures()
                .iter()
                .filter_map(|line| Cosignature::from_note_signature(line).ok())
                .filter(|cosignature| {
                    previous.witnesses.witnesses.iter().any(|witness| {
                        cosignature.verify(self.checkpoint.text(), &witness.public_key)
                    })
                })
                .map(|cosignature| cosignature.timestamp)
                .collect();
        for time in times {
            let at = Timestamp::from_millis(time.saturating_mul(1000));
            if at <= now
                && let KtFreshness::Fresh(_) = evaluate_freshness(
                    &self.checkpoint,
                    None,
                    &[],
                    &previous.witnesses,
                    at,
                    previous.max_staleness,
                    &next.origin,
                    &next.log_key,
                )?
            {
                // A late installation must judge eligibility when the old quorum
                // witnessed the change, even if later evidence is valid today.
                return Self::verify_new_witnesses(previous, next, &self.reviews, signers, at);
            }
        }
        Err(KtError::ReleaseNotLogged)
    }
}

/// Sign, as one of the release signers in force, that `next` takes the place of `previous`.
pub fn sign_trust_change(
    key: &SigningKey,
    previous: &ReleaseTrust,
    next: &ReleaseTrust,
) -> Result<ReleaseSignature, KtError> {
    TrustChange::check(previous, next)?;
    Ok(ReleaseSignature {
        signer: key.verifying_key(),
        signature: key.sign(RELEASE_TRUST_CHANGE, &(previous, next))?,
    })
}
