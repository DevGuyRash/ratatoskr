//! Curated witness/V pool admission and registration rules (A2/A3).

use crate::error::KtError;
use crate::witness::WitnessRecord;
use rtk_types::Timestamp;
use serde::{Deserialize, Serialize};

/// A curated pool member's additional A2/A3 declarations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CuratedPoolMember {
    /// Witness identity and key.
    pub witness: WitnessRecord,
    /// Verified real-world identity exists.
    pub identity_verified: bool,
    /// Availability commitment is signed.
    pub availability_commitment: bool,
    /// Signed statement says what the verifier sees and excludes values/policies/destinations.
    pub signed_what_it_sees: bool,
    /// Never a release signer or release-log operator.
    pub release_role_separate: bool,
}

impl CuratedPoolMember {
    /// All curation terms and the 30-day co-signing prerequisite hold.
    pub fn eligible(&self, now: Timestamp) -> bool {
        self.identity_verified
            && self.availability_commitment
            && self.signed_what_it_sees
            && self.release_role_separate
            && self.witness.eligible_for_listing(now)
    }
}

/// A curated public witness/V pool.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessPool {
    /// Candidate members.
    pub members: Vec<CuratedPoolMember>,
}

impl WitnessPool {
    /// Construct a pool.
    pub fn new(members: Vec<CuratedPoolMember>) -> Self {
        Self { members }
    }

    /// Return only members satisfying every curation term.
    pub fn eligible(&self, now: Timestamp) -> Vec<&CuratedPoolMember> {
        self.members
            .iter()
            .filter(|member| member.eligible(now))
            .collect()
    }

    /// Register a deployment under a selected eligible witness. Transport is owned by a higher
    /// tier; this record is the auditable registration decision.
    pub fn register(
        &self,
        witness_name: &str,
        deployment: &str,
        now: Timestamp,
    ) -> Result<PoolRegistration, KtError> {
        let member = self
            .members
            .iter()
            .find(|member| member.witness.name == witness_name && member.eligible(now))
            .ok_or(KtError::PoolRegistrationDenied)?;
        Ok(PoolRegistration {
            witness: member.witness.name.clone(),
            deployment: deployment.to_owned(),
            registered_at: now,
        })
    }
}

/// Durable registration evidence that a pool witness accepted a deployment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolRegistration {
    /// Witness name.
    pub witness: String,
    /// Deployment identifier.
    pub deployment: String,
    /// Registration time.
    pub registered_at: Timestamp,
}
