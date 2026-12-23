//! C3 deployment facts supplied by the installation/operator-statement verifier. S3 cannot
//! discover the primary's storage, IAM or backup topology, nor prove a provider's durability
//! contract. These are resource identities and the synchronous acknowledgement contract, not
//! an `independent` flag. The adapter additionally probes CAS and checks actual object locks.
use crate::{StoreError, StoreResult};
use std::collections::BTreeSet;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreResources {
    /// Stable infrastructure identities, including replicas; never local aliases.
    pub storage: BTreeSet<String>,
    /// Credential/role identities, never credential values.
    pub credentials: BTreeSet<String>,
    #[serde(default)]
    pub backup_repositories: BTreeSet<String>,
}

#[derive(Clone, Debug)]
pub struct ObjectJournalDeployment {
    pub primary: StoreResources,
    pub journal: StoreResources,
    /// Distinct failure domains that MUST durably acknowledge every successful write.
    /// An asynchronous replica must not be listed here.
    pub synchronous_ack_domains: BTreeSet<String>,
    pub backup_retention_days: u64,
    pub compliance_retention_days: u64,
}
impl ObjectJournalDeployment {
    pub(crate) fn validate(&self) -> StoreResult<()> {
        let valid_ids = |ids: &BTreeSet<String>| ids.iter().all(|id| !id.trim().is_empty());
        for resources in [&self.primary, &self.journal] {
            if resources.storage.is_empty()
                || resources.credentials.is_empty()
                || !valid_ids(&resources.storage)
                || !valid_ids(&resources.credentials)
                || !valid_ids(&resources.backup_repositories)
            {
                return Err(StoreError::Invalid(
                    "object journal requires complete resource identities".into(),
                ));
            }
        }
        if !self.primary.storage.is_disjoint(&self.journal.storage)
            || !self
                .primary
                .credentials
                .is_disjoint(&self.journal.credentials)
            || !self
                .primary
                .backup_repositories
                .is_disjoint(&self.journal.backup_repositories)
        {
            return Err(StoreError::Invalid(
                "object journal shares primary storage, credentials or backup repository".into(),
            ));
        }
        if self.synchronous_ack_domains.len() < 2 || !valid_ids(&self.synchronous_ack_domains) {
            return Err(StoreError::Invalid(
                "object journal requires synchronous durability in a second failure domain".into(),
            ));
        }
        let required = self
            .backup_retention_days
            .checked_add(7)
            .ok_or_else(|| StoreError::Invalid("backup retention overflow".into()))?;
        if self.compliance_retention_days < required
            || self.compliance_retention_days > i64::MAX as u64 / 86_400
        {
            return Err(StoreError::Invalid(
                "object journal compliance lock must cover B + 7 days".into(),
            ));
        }
        Ok(())
    }
}
