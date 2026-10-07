//! Verification-state transitions, contradiction evidence, send gating, and fork response.

use crate::error::KtError;
use crate::log::LogHead;
use rtk_types::{DurationMs, Timestamp};
use serde::{Deserialize, Serialize};

/// One authenticated set of values members compare.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComparisonArtifacts {
    /// MLS epoch authenticator.
    pub epoch_authenticator: [u8; 32],
    /// Sender-chain checkpoint digest.
    pub sender_chain_checkpoint: [u8; 32],
    /// KT head observed directly from witnesses.
    pub kt_head: LogHead,
}

/// The four exact verification states from §7.7.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VerificationState {
    /// Fresh agreement on all three authenticated artifacts.
    Verified { at: Timestamp },
    /// No comparison has happened yet.
    Unchecked,
    /// Last successful comparison exceeded policy freshness.
    Stale { last_verified: Option<Timestamp> },
    /// Authenticated evidence conflicts.
    Contradicted {
        evidence: Box<ContradictionEvidence>,
    },
}

/// Evidence retained for a contradiction and exported by explain surfaces.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContradictionEvidence {
    /// Which authenticated artifact conflicted.
    pub kind: ContradictionKind,
    /// First view.
    pub left: ComparisonArtifacts,
    /// Conflicting view.
    pub right: ComparisonArtifacts,
    /// Sequence/KT position at which the conflict begins, when known.
    pub fork_point: Option<u64>,
    /// Attributed party when an authenticated signature identifies one.
    pub attributed_party: Option<String>,
}

/// Contradiction classes named by the fork response.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ContradictionKind {
    /// Broker/sequencer signed two histories.
    BrokerSequence,
    /// Member signed conflicting commits.
    MemberCommit,
    /// One custodian reused an ordinal.
    CustodianOrdinal,
    /// KT consistency/root conflict.
    KtInconsistency,
    /// Another authenticated mismatch.
    Other,
}

/// Compare two member views. Matching all artifacts yields `verified`; any mismatch preserves both
/// authenticated views as contradiction evidence.
pub fn compare_views(
    left: &ComparisonArtifacts,
    right: &ComparisonArtifacts,
    now: Timestamp,
) -> VerificationState {
    if left == right {
        VerificationState::Verified { at: now }
    } else {
        let kind = if left.kt_head != right.kt_head {
            ContradictionKind::KtInconsistency
        } else if left.epoch_authenticator != right.epoch_authenticator {
            ContradictionKind::MemberCommit
        } else {
            ContradictionKind::Other
        };
        VerificationState::Contradicted {
            evidence: Box::new(ContradictionEvidence {
                kind,
                left: left.clone(),
                right: right.clone(),
                fork_point: None,
                attributed_party: None,
            }),
        }
    }
}

/// Apply the age transition to a previous state.
pub fn refresh_state(
    state: &VerificationState,
    now: Timestamp,
    max_age: DurationMs,
) -> VerificationState {
    match state {
        VerificationState::Verified { at } if now.saturating_since(*at) > max_age => {
            VerificationState::Stale {
                last_verified: Some(*at),
            }
        }
        _ => state.clone(),
    }
}

/// Gate a send under a `verified-within T` space policy.
pub fn gate_send(
    state: &VerificationState,
    now: Timestamp,
    verified_within: Option<DurationMs>,
) -> Result<(), KtError> {
    match state {
        VerificationState::Contradicted { .. } => Err(KtError::Contradicted),
        VerificationState::Unchecked if verified_within.is_some() => Err(KtError::Stale),
        VerificationState::Stale { .. } if verified_within.is_some() => Err(KtError::Stale),
        VerificationState::Verified { at }
            if verified_within.is_some_and(|within| now.saturating_since(*at) > within) =>
        {
            Err(KtError::Stale)
        }
        _ => Ok(()),
    }
}

/// The required response to a contradiction, after a ceremony acknowledgement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ForkResponse {
    /// Broker attribution: succession and reinitialization from an agreed checkpoint.
    BrokerSuccession { checkpoint: u64 },
    /// Member attribution: reinitialize without the equivocating member.
    MemberReinitialize { member: String, checkpoint: u64 },
    /// Custodian ordinal reuse: revoke its key and rotate the source credential.
    CustodianRevoke { custodian: String, checkpoint: u64 },
}

/// Turn preserved evidence into the fixed fork response. A non-ceremony caller receives the
/// exact ceremony-required refusal.
pub fn respond_to_fork(
    evidence: &ContradictionEvidence,
    ceremony_confirmed: bool,
    member: Option<String>,
    custodian: Option<String>,
) -> Result<ForkResponse, KtError> {
    if !ceremony_confirmed {
        return Err(KtError::CeremonyRequired);
    }
    let checkpoint = evidence.fork_point.unwrap_or(0);
    match evidence.kind {
        ContradictionKind::BrokerSequence | ContradictionKind::KtInconsistency => {
            Ok(ForkResponse::BrokerSuccession { checkpoint })
        }
        ContradictionKind::MemberCommit => Ok(ForkResponse::MemberReinitialize {
            member: member.ok_or(KtError::Malformed("fork member"))?,
            checkpoint,
        }),
        ContradictionKind::CustodianOrdinal => Ok(ForkResponse::CustodianRevoke {
            custodian: custodian.ok_or(KtError::Malformed("fork custodian"))?,
            checkpoint,
        }),
        ContradictionKind::Other => Err(KtError::Contradicted),
    }
}

/// A small evidence store that survives the state machine's transition and can be serialized.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ContradictionStore {
    /// Preserved records, append-only.
    pub records: Vec<ContradictionEvidence>,
}

impl ContradictionStore {
    /// Preserve one contradiction.
    pub fn record(&mut self, evidence: ContradictionEvidence) {
        self.records.push(evidence);
    }
}
