//! Endpoint self-monitoring, admission proof gates, epoch comparison, and journal mirroring.

use crate::error::KtError;
use crate::log::{KtEntry, LogHead, verify_inclusion};
use crate::policy::KtFreshness;
use rtk_proto::JournalHead;
use rtk_types::{DeviceId, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};

/// A local expected principal state used by the self-monitor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrincipalMonitorState {
    /// Principal whose own endpoints perform the check.
    pub principal: PrincipalId,
    /// Last locally authorized KT entry.
    pub expected: KtEntry,
}

/// An unexpected change that must alert the principal's endpoints.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MonitorAlert {
    /// A device appeared without a local authorization.
    UnexpectedDevice(DeviceId),
    /// A custodian key or class changed unexpectedly.
    UnexpectedCustodianKey,
    /// Controller set changed unexpectedly.
    UnexpectedControllerSet,
    /// A handle or external-key binding changed unexpectedly.
    UnexpectedAttribute,
}

/// Compare a locally authorized entry with a fresh witnessed entry.
pub fn monitor_principal(expected: &KtEntry, observed: &KtEntry) -> Vec<MonitorAlert> {
    let mut alerts = Vec::new();
    for device in &observed.devices {
        if !expected
            .devices
            .iter()
            .any(|known| known.device == device.device)
        {
            alerts.push(MonitorAlert::UnexpectedDevice(device.device));
        }
    }
    if expected.custodian_keys != observed.custodian_keys {
        alerts.push(MonitorAlert::UnexpectedCustodianKey);
    }
    if expected.controller_set != observed.controller_set {
        alerts.push(MonitorAlert::UnexpectedControllerSet);
    }
    if expected.attributes != observed.attributes {
        alerts.push(MonitorAlert::UnexpectedAttribute);
    }
    alerts
}

/// Require a fresh KT head and verify the device/custodian inclusion proof before admission or
/// sealing. Network isolation is `stale`; a bad proof is a contradiction.
pub fn require_inclusion_at_fresh_head(
    freshness: &KtFreshness,
    head: &LogHead,
    index: u64,
    leaf: &[u8],
    inclusion_proof: &[u8],
) -> Result<(), KtError> {
    match freshness {
        KtFreshness::Fresh { head: accepted, .. } if accepted == head => {
            verify_inclusion(head, index, leaf, inclusion_proof)
        }
        KtFreshness::Contradicted { .. } => Err(KtError::Contradicted),
        _ => Err(KtError::Stale),
    }
}

/// Compare MLS epoch authenticators through a direct member path.
pub fn compare_epoch_authenticators(left: [u8; 32], right: [u8; 32]) -> Result<(), KtError> {
    if left == right {
        Ok(())
    } else {
        Err(KtError::Contradicted)
    }
}

/// A witness-anchored journal head and its KT inclusion evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessedJournalHead {
    /// The journal head that was witnessed.
    pub journal_head: JournalHead,
    /// KT head carrying the journal-head leaf.
    pub kt_head: LogHead,
    /// KT leaf index.
    pub kt_index: u64,
    /// Canonical journal-head leaf bytes.
    #[serde(with = "serde_bytes")]
    pub leaf: Vec<u8>,
    /// Inclusion proof at `kt_head`.
    #[serde(with = "serde_bytes")]
    pub inclusion_proof: Vec<u8>,
    /// Time observed by the driver.
    pub observed_at: Timestamp,
}

/// Detect a journal that starts behind its last witnessed head.
pub fn check_journal_mirror(
    last_witnessed: &WitnessedJournalHead,
    current: &JournalHead,
) -> Result<(), KtError> {
    if current.scope != last_witnessed.journal_head.scope
        || current.position < last_witnessed.journal_head.position
        || (current.position == last_witnessed.journal_head.position
            && current.hash != last_witnessed.journal_head.hash)
    {
        return Err(KtError::Contradicted);
    }
    Ok(())
}
