//! Curated witness admission from signed declarations and actual release-head history (A2/A3).

use crate::{
    CheckpointNote, Cosignature, IndependenceStatement, KtError, OperatorRole, ReleaseSignature,
    ReleaseSignerSet, SignedOperatorStatement, TransparencyPublicKey, WitnessPolicy, WitnessRecord,
    count_independent, verify_consistency,
};
use rtk_crypto::{KeyClass, SigningKey, StatementClass, VerifyingKey};
use rtk_types::{DurationMs, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const CURATION: StatementClass =
    StatementClass::new("ratatoskr.kt.pool-curation", KeyClass::ReleaseSigner);
/// Release curators authenticate the external identity/state review. The crate checks the signed
/// review and declarations and recomputes the 30-day history from actual witness cosignatures.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CuratedPoolMember {
    /// A separately operated service key for this operator's verifier role (§25 A3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verifier_key: Option<VerifyingKey>,
    pub witness: WitnessRecord,
    pub operator_statement: SignedOperatorStatement,
    pub operator_key: VerifyingKey,
    pub identity_review_record: String,
    pub durable_state_review_record: String,
    pub release_history: [CheckpointNote; 2],
    #[serde(with = "serde_bytes")]
    pub consistency_proof: Vec<u8>,
    pub signatures: Vec<ReleaseSignature>,
}
impl CuratedPoolMember {
    pub fn digest(&self) -> Result<[u8; 32], KtError> {
        // Keep existing curator signatures valid for a witness without a verifier role.
        let review = (
            &self.witness,
            &self.operator_statement,
            self.operator_key,
            &self.identity_review_record,
            &self.durable_state_review_record,
            &self.release_history,
            &self.consistency_proof,
        );
        let bytes = match self.verifier_key {
            None => rtk_codec::to_vec(&review)?,
            Some(key) => rtk_codec::to_vec(&(review, key))?,
        };
        Ok(rtk_crypto::sha256(&bytes))
    }
    fn verify(&self, pool: &WitnessPool, now: Timestamp) -> Result<(), KtError> {
        pool.release_signers
            .verify(CURATION, &self.digest()?, &self.signatures)?;
        self.check(
            &pool.release_signers.keys,
            &pool.release_origin,
            &pool.log_key,
            now,
        )
    }
    /// Everything a program can check about this review, whoever signed it so far. A signer calls
    /// this before signing.
    pub fn check(
        &self,
        release_signers: &[VerifyingKey],
        release_origin: &str,
        log_key: &TransparencyPublicKey,
        now: Timestamp,
    ) -> Result<(), KtError> {
        self.witness.verify_declaration()?;
        let statement = self.operator_statement.verify(&self.operator_key)?;
        if self.identity_review_record.trim().is_empty()
            || self.durable_state_review_record.trim().is_empty()
            || statement.jurisdiction.trim().is_empty()
            || statement.client_ip_retention.trim().is_empty()
            || statement.operator != self.witness.declared_operator
            || statement.independence != self.witness.independence
            || !statement.roles.contains(&OperatorRole::KtWitness)
            || self.verifier_key.is_some_and(|key| {
                !statement.roles.contains(&OperatorRole::Verifier)
                    || key == self.operator_key
                    || key == self.witness.declaration_key
                    || key.to_bytes() == self.witness.public_key.to_bytes()
                    || key.to_bytes() == log_key.to_bytes()
                    || release_signers.contains(&key)
            })
            || statement.roles.contains(&OperatorRole::ReleaseSigner)
            || statement.roles.contains(&OperatorRole::ReleaseLogOperator)
            || self.witness.public_key.to_bytes() == log_key.to_bytes()
            || release_signers.contains(&self.operator_key)
        {
            return Err(KtError::PoolRegistrationDenied);
        }
        for note in &self.release_history {
            if note.head().origin != release_origin {
                return Err(KtError::PoolRegistrationDenied);
            }
            note.verify_log_signature(log_key)?;
        }
        verify_consistency(
            self.release_history[0].head(),
            self.release_history[1].head(),
            &self.consistency_proof,
        )?;
        let times = self
            .release_history
            .iter()
            .map(|note| {
                note.signatures()
                    .iter()
                    .filter(|sig| {
                        sig.name == self.witness.name
                            && sig.key_id == self.witness.public_key.key_id_with_type(4)
                    })
                    .filter_map(|sig| Cosignature::from_note_signature(sig).ok())
                    .filter(|sig| sig.verify(note.text(), &self.witness.public_key))
                    .map(|sig| Timestamp::from_millis(sig.timestamp.saturating_mul(1000)))
                    .filter(|time| *time <= now)
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        if !times[0].iter().any(|first| {
            times[1].iter().any(|last| {
                last.checked_since(*first)
                    .is_some_and(|elapsed| elapsed >= DurationMs::from_days(30))
            })
        }) {
            return Err(KtError::PoolRegistrationDenied);
        }
        Ok(())
    }
}
pub fn sign_pool_curation(
    key: &SigningKey,
    member: &CuratedPoolMember,
) -> Result<ReleaseSignature, KtError> {
    Ok(ReleaseSignature {
        signer: key.verifying_key(),
        signature: key.sign(CURATION, &member.digest()?)?,
    })
}

/// A locally pinned release-channel pool. Removal requires conflicting authenticated witness
/// artifacts; the next logged list applies it to clients. Old lists still verify old heads.
#[derive(Clone, Debug)]
pub struct WitnessPool {
    members: Vec<CuratedPoolMember>,
    pub(crate) release_signers: ReleaseSignerSet,
    release_origin: String,
    log_key: TransparencyPublicKey,
    removed: BTreeSet<String>,
}
impl WitnessPool {
    pub fn new(
        members: Vec<CuratedPoolMember>,
        release_signers: ReleaseSignerSet,
        release_origin: impl Into<String>,
        log_key: TransparencyPublicKey,
    ) -> Result<Self, KtError> {
        release_signers.validate()?;
        Ok(Self {
            members,
            release_signers,
            release_origin: release_origin.into(),
            log_key,
            removed: BTreeSet::new(),
        })
    }
    pub fn eligible(&self, now: Timestamp) -> Vec<&CuratedPoolMember> {
        self.members
            .iter()
            .filter(|member| {
                !self.removed.contains(&member.witness.name) && member.verify(self, now).is_ok()
            })
            .collect()
    }
    /// Each required record must match a reviewed member in full, including its
    /// signed declaration. Evaluate each review once even for a multi-member list.
    pub(crate) fn require_eligible<'a>(
        &self,
        records: impl IntoIterator<Item = &'a WitnessRecord>,
        at: Timestamp,
    ) -> Result<(), KtError> {
        let eligible = self.eligible(at);
        if records
            .into_iter()
            .all(|record| eligible.iter().any(|m| &m.witness == record))
        {
            Ok(())
        } else {
            Err(KtError::WitnessListInvalid)
        }
    }
    pub fn policy(
        &self,
        k: u8,
        now: Timestamp,
        host_operator: IndependenceStatement,
    ) -> Result<WitnessPolicy, KtError> {
        WitnessPolicy::new(
            k,
            self.eligible(now)
                .iter()
                .map(|member| member.witness.clone())
                .collect(),
            host_operator,
        )
    }
    pub fn independent_operators(&self, now: Timestamp) -> usize {
        count_independent(
            &self
                .eligible(now)
                .iter()
                .map(|m| m.witness.independence.clone())
                .collect::<Vec<IndependenceStatement>>(),
            &[],
        )
    }
    pub fn remove_equivocator(
        &mut self,
        witness: &str,
        left: &CheckpointNote,
        right: &CheckpointNote,
    ) -> Result<(), KtError> {
        let member = self
            .members
            .iter()
            .find(|member| member.witness.name == witness)
            .ok_or(KtError::PoolRegistrationDenied)?;
        if left.head().origin != right.head().origin
            || left.head().size != right.head().size
            || left.head().root == right.head().root
        {
            return Err(KtError::PoolRegistrationDenied);
        }
        for note in [left, right] {
            if !note
                .signatures()
                .iter()
                .filter(|sig| sig.key_id == member.witness.public_key.key_id_with_type(4))
                .filter_map(|sig| Cosignature::from_note_signature(sig).ok())
                .any(|sig| sig.verify(note.text(), &member.witness.public_key))
            {
                return Err(KtError::SignatureInvalid);
            }
        }
        self.removed.insert(witness.to_owned());
        Ok(())
    }
}
