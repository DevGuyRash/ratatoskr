//! The single published outcome → CLI exit-code table (§6.5, §17.2).
//! Zero without an Outcome means a completed result. Codes are categories, not a
//! bijection: decode the exact Outcome string from --json, never infer it from a code.
use rtk_types::{MeterAxis, Outcome, Param, SecretUseDeniedReason, UnknownReason, WakeReason};
use schemars::{Schema, json_schema};
use serde::{Deserialize, Serialize};

/// Discriminants for sets of outcomes, including every value of parameterized variants.
/// These are registry metadata; the wire always carries rtk_types::Outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum OutcomeFamily {
    UnregisteredTarget,
    TargetUnavailable,
    DurablyQueued,
    PolicyDenied,
    PolicyInputStale,
    BudgetDenied,
    BudgetUnboundable,
    DeclinedByRecipientPolicy,
    DeclinedByExecutor,
    NoWillingExecutor,
    BurnedBeforeDelivery,
    ExpiredUndelivered,
    ExpiredUnacknowledged,
    EpochStale,
    UnsupportedRequirementUnqualified,
    UnsupportedForRecipient,
    UnsupportedForReachClass,
    CapabilityAbsent,
    Overloaded,
    JournalUnavailable,
    Fenced,
    SecretBudgetExhausted,
    SecretBudgetUnreachable,
    CasConflict,
    NotAdmitted,
    NotVisible,
    CeremonyRequired,
    TimedOut,
    Unknown,
    Failed,
    BundleStale,
    OfflineStale,
    Fired,
    ExpiredUnmet,
    Withheld,
    DependencyMissing,
    DependencyBurned,
    BurnConflictsRetentionFloor,
    BurnConflictsAcceptanceContract,
    ViewConsumedUnconfirmed,
    QuoteWeakensClass,
    QuoteNotInTarget,
    QuoteDeniedByAuthor,
    QuoteHiddenSyncRequired,
    MentionUnresolved,
    NotNotifiedRecipientPolicy,
    ValidNotDelivered,
    TargetBurned,
    TargetMismatch,
    PolicyStaleSyncRequired,
    LeavePending,
    SeparationRequired,
    HandleUnavailable,
    HandleRetired,
    DeviceDuplicate,
    BrokerRecordRegressed,
    CellWouldSeal,
    SecretBudgetZeroVeiledRefused,
    TwinNotDistinct,
    TwinNotIndependent,
    DecryptFailed,
    ImportedPendingActivation,
    IssuanceAborted,
    NotFound,
    Malformed,
    SignatureInvalid,
    HeaderMismatch,
    WakeDenied,
    WakeDowngraded,
    BoundViolated,
    UnsupportedRequirement,
    SecretUseDenied,
    OutcomeUnknown,
    CapabilityWithdrawn,
    ProhibitedCombination,
    ExtensionBudgetExceeded,
}

impl OutcomeFamily {
    pub const ALL: [Self; 76] = [
        Self::UnregisteredTarget,
        Self::TargetUnavailable,
        Self::DurablyQueued,
        Self::PolicyDenied,
        Self::PolicyInputStale,
        Self::BudgetDenied,
        Self::BudgetUnboundable,
        Self::DeclinedByRecipientPolicy,
        Self::DeclinedByExecutor,
        Self::NoWillingExecutor,
        Self::BurnedBeforeDelivery,
        Self::ExpiredUndelivered,
        Self::ExpiredUnacknowledged,
        Self::EpochStale,
        Self::UnsupportedRequirementUnqualified,
        Self::UnsupportedForRecipient,
        Self::UnsupportedForReachClass,
        Self::CapabilityAbsent,
        Self::Overloaded,
        Self::JournalUnavailable,
        Self::Fenced,
        Self::SecretBudgetExhausted,
        Self::SecretBudgetUnreachable,
        Self::CasConflict,
        Self::NotAdmitted,
        Self::NotVisible,
        Self::CeremonyRequired,
        Self::TimedOut,
        Self::Unknown,
        Self::Failed,
        Self::BundleStale,
        Self::OfflineStale,
        Self::Fired,
        Self::ExpiredUnmet,
        Self::Withheld,
        Self::DependencyMissing,
        Self::DependencyBurned,
        Self::BurnConflictsRetentionFloor,
        Self::BurnConflictsAcceptanceContract,
        Self::ViewConsumedUnconfirmed,
        Self::QuoteWeakensClass,
        Self::QuoteNotInTarget,
        Self::QuoteDeniedByAuthor,
        Self::QuoteHiddenSyncRequired,
        Self::MentionUnresolved,
        Self::NotNotifiedRecipientPolicy,
        Self::ValidNotDelivered,
        Self::TargetBurned,
        Self::TargetMismatch,
        Self::PolicyStaleSyncRequired,
        Self::LeavePending,
        Self::SeparationRequired,
        Self::HandleUnavailable,
        Self::HandleRetired,
        Self::DeviceDuplicate,
        Self::BrokerRecordRegressed,
        Self::CellWouldSeal,
        Self::SecretBudgetZeroVeiledRefused,
        Self::TwinNotDistinct,
        Self::TwinNotIndependent,
        Self::DecryptFailed,
        Self::ImportedPendingActivation,
        Self::IssuanceAborted,
        Self::NotFound,
        Self::Malformed,
        Self::SignatureInvalid,
        Self::HeaderMismatch,
        Self::WakeDenied,
        Self::WakeDowngraded,
        Self::BoundViolated,
        Self::UnsupportedRequirement,
        Self::SecretUseDenied,
        Self::OutcomeUnknown,
        Self::CapabilityWithdrawn,
        Self::ProhibitedCombination,
        Self::ExtensionBudgetExceeded,
    ];
    /// Stable documented category. Parameter values never change a code.
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::Fired => 0,
            Self::Failed | Self::DecryptFailed | Self::IssuanceAborted => 1,
            Self::Malformed
            | Self::HeaderMismatch
            | Self::SignatureInvalid
            | Self::BoundViolated
            | Self::TargetMismatch
            | Self::QuoteNotInTarget => 2,
            Self::PolicyDenied
            | Self::BudgetDenied
            | Self::BudgetUnboundable
            | Self::DeclinedByRecipientPolicy
            | Self::DeclinedByExecutor
            | Self::NoWillingExecutor
            | Self::SecretUseDenied
            | Self::SecretBudgetExhausted
            | Self::NotAdmitted
            | Self::NotVisible
            | Self::NotFound
            | Self::BurnConflictsRetentionFloor
            | Self::BurnConflictsAcceptanceContract
            | Self::QuoteWeakensClass
            | Self::QuoteDeniedByAuthor
            | Self::SeparationRequired
            | Self::ProhibitedCombination
            | Self::UnsupportedForRecipient
            | Self::UnsupportedForReachClass
            | Self::CellWouldSeal
            | Self::SecretBudgetZeroVeiledRefused
            | Self::TwinNotDistinct
            | Self::TwinNotIndependent => 3,
            Self::UnregisteredTarget
            | Self::TargetUnavailable
            | Self::UnsupportedRequirementUnqualified
            | Self::CapabilityAbsent
            | Self::UnsupportedRequirement
            | Self::CapabilityWithdrawn
            | Self::SecretBudgetUnreachable
            | Self::JournalUnavailable
            | Self::DependencyMissing
            | Self::DependencyBurned
            | Self::HandleUnavailable
            | Self::HandleRetired => 4,
            Self::Fenced
            | Self::CasConflict
            | Self::DeviceDuplicate
            | Self::BrokerRecordRegressed
            | Self::BundleStale
            | Self::EpochStale => 5,
            Self::TimedOut
            | Self::Unknown
            | Self::OutcomeUnknown
            | Self::ViewConsumedUnconfirmed => 6,
            Self::CeremonyRequired => 7,
            Self::DurablyQueued
            | Self::PolicyInputStale
            | Self::Overloaded
            | Self::OfflineStale
            | Self::Withheld
            | Self::QuoteHiddenSyncRequired
            | Self::PolicyStaleSyncRequired
            | Self::LeavePending
            | Self::ImportedPendingActivation => 8,
            Self::WakeDenied
            | Self::WakeDowngraded
            | Self::MentionUnresolved
            | Self::NotNotifiedRecipientPolicy
            | Self::ValidNotDelivered => 9,
            Self::BurnedBeforeDelivery
            | Self::ExpiredUndelivered
            | Self::ExpiredUnacknowledged
            | Self::ExpiredUnmet
            | Self::TargetBurned => 10,
            Self::ExtensionBudgetExceeded => 11,
        }
    }
    pub fn examples(self) -> Vec<Outcome> {
        match self {
            Self::UnregisteredTarget => vec![Outcome::UnregisteredTarget],
            Self::TargetUnavailable => vec![Outcome::TargetUnavailable],
            Self::DurablyQueued => vec![Outcome::DurablyQueued],
            Self::PolicyDenied => vec![Outcome::PolicyDenied],
            Self::PolicyInputStale => vec![Outcome::PolicyInputStale],
            Self::BudgetDenied => vec![Outcome::BudgetDenied],
            Self::BudgetUnboundable => vec![Outcome::BudgetUnboundable],
            Self::DeclinedByRecipientPolicy => vec![Outcome::DeclinedByRecipientPolicy],
            Self::DeclinedByExecutor => vec![Outcome::DeclinedByExecutor],
            Self::NoWillingExecutor => vec![Outcome::NoWillingExecutor],
            Self::BurnedBeforeDelivery => vec![Outcome::BurnedBeforeDelivery],
            Self::ExpiredUndelivered => vec![Outcome::ExpiredUndelivered],
            Self::ExpiredUnacknowledged => vec![Outcome::ExpiredUnacknowledged],
            Self::EpochStale => vec![Outcome::EpochStale],
            Self::UnsupportedRequirementUnqualified => {
                vec![Outcome::UnsupportedRequirementUnqualified]
            }
            Self::UnsupportedForRecipient => vec![Outcome::UnsupportedForRecipient],
            Self::UnsupportedForReachClass => vec![Outcome::UnsupportedForReachClass],
            Self::CapabilityAbsent => vec![Outcome::CapabilityAbsent],
            Self::Overloaded => vec![Outcome::Overloaded],
            Self::JournalUnavailable => vec![Outcome::JournalUnavailable],
            Self::Fenced => vec![Outcome::Fenced],
            Self::SecretBudgetExhausted => vec![Outcome::SecretBudgetExhausted],
            Self::SecretBudgetUnreachable => vec![Outcome::SecretBudgetUnreachable],
            Self::CasConflict => vec![Outcome::CasConflict],
            Self::NotAdmitted => vec![Outcome::NotAdmitted],
            Self::NotVisible => vec![Outcome::NotVisible],
            Self::CeremonyRequired => vec![Outcome::CeremonyRequired],
            Self::TimedOut => vec![Outcome::TimedOut],
            Self::Unknown => vec![Outcome::Unknown],
            Self::Failed => vec![Outcome::Failed],
            Self::BundleStale => vec![Outcome::BundleStale],
            Self::OfflineStale => vec![Outcome::OfflineStale],
            Self::Fired => vec![Outcome::Fired],
            Self::ExpiredUnmet => vec![Outcome::ExpiredUnmet],
            Self::Withheld => vec![Outcome::Withheld],
            Self::DependencyMissing => vec![Outcome::DependencyMissing],
            Self::DependencyBurned => vec![Outcome::DependencyBurned],
            Self::BurnConflictsRetentionFloor => vec![Outcome::BurnConflictsRetentionFloor],
            Self::BurnConflictsAcceptanceContract => vec![Outcome::BurnConflictsAcceptanceContract],
            Self::ViewConsumedUnconfirmed => vec![Outcome::ViewConsumedUnconfirmed],
            Self::QuoteWeakensClass => vec![Outcome::QuoteWeakensClass],
            Self::QuoteNotInTarget => vec![Outcome::QuoteNotInTarget],
            Self::QuoteDeniedByAuthor => vec![Outcome::QuoteDeniedByAuthor],
            Self::QuoteHiddenSyncRequired => vec![Outcome::QuoteHiddenSyncRequired],
            Self::MentionUnresolved => vec![Outcome::MentionUnresolved],
            Self::NotNotifiedRecipientPolicy => vec![Outcome::NotNotifiedRecipientPolicy],
            Self::ValidNotDelivered => vec![Outcome::ValidNotDelivered],
            Self::TargetBurned => vec![Outcome::TargetBurned],
            Self::TargetMismatch => vec![Outcome::TargetMismatch],
            Self::PolicyStaleSyncRequired => vec![Outcome::PolicyStaleSyncRequired],
            Self::LeavePending => vec![Outcome::LeavePending],
            Self::SeparationRequired => vec![Outcome::SeparationRequired],
            Self::HandleUnavailable => vec![Outcome::HandleUnavailable],
            Self::HandleRetired => vec![Outcome::HandleRetired],
            Self::DeviceDuplicate => vec![Outcome::DeviceDuplicate],
            Self::BrokerRecordRegressed => vec![Outcome::BrokerRecordRegressed],
            Self::CellWouldSeal => vec![Outcome::CellWouldSeal],
            Self::SecretBudgetZeroVeiledRefused => vec![Outcome::SecretBudgetZeroVeiledRefused],
            Self::TwinNotDistinct => vec![Outcome::TwinNotDistinct],
            Self::TwinNotIndependent => vec![Outcome::TwinNotIndependent],
            Self::DecryptFailed => vec![Outcome::DecryptFailed],
            Self::ImportedPendingActivation => vec![Outcome::ImportedPendingActivation],
            Self::IssuanceAborted => vec![Outcome::IssuanceAborted],
            Self::NotFound => vec![Outcome::NotFound],
            Self::Malformed => vec![Outcome::Malformed],
            Self::SignatureInvalid => vec![Outcome::SignatureInvalid],
            Self::HeaderMismatch => vec![Outcome::HeaderMismatch],
            Self::WakeDenied => std::iter::once(Outcome::WakeDenied { reason: None })
                .chain(
                    WakeReason::ALL
                        .iter()
                        .map(|r| Outcome::WakeDenied { reason: Some(*r) }),
                )
                .collect(),
            Self::WakeDowngraded => std::iter::once(Outcome::WakeDowngraded { reason: None })
                .chain(
                    WakeReason::ALL
                        .iter()
                        .map(|r| Outcome::WakeDowngraded { reason: Some(*r) }),
                )
                .collect(),
            Self::SecretUseDenied => std::iter::once(Outcome::SecretUseDenied { reason: None })
                .chain(
                    SecretUseDeniedReason::ALL
                        .iter()
                        .map(|r| Outcome::SecretUseDenied { reason: Some(*r) }),
                )
                .collect(),
            Self::OutcomeUnknown => std::iter::once(Outcome::OutcomeUnknown { reason: None })
                .chain(
                    UnknownReason::ALL
                        .iter()
                        .map(|r| Outcome::OutcomeUnknown { reason: Some(*r) }),
                )
                .collect(),
            Self::BoundViolated => Param::ALL
                .iter()
                .map(|parameter| Outcome::BoundViolated {
                    parameter: *parameter,
                })
                .collect(),
            Self::ExtensionBudgetExceeded => MeterAxis::ALL
                .iter()
                .map(|axis| Outcome::ExtensionBudgetExceeded { axis: *axis })
                .collect(),
            Self::UnsupportedRequirement => vec![Outcome::UnsupportedRequirement {
                id: rtk_types::capabilities::lookup("cli.json.inbox")
                    .expect("tier-0 CLI capability exists")
                    .capability_id(),
            }],
            Self::CapabilityWithdrawn => vec![Outcome::CapabilityWithdrawn {
                id: rtk_types::capabilities::lookup("secret.s2")
                    .expect("tier-0 withdrawn capability exists")
                    .capability_id(),
            }],
            Self::ProhibitedCombination => vec![Outcome::ProhibitedCombination {
                rule: "PC-01".parse().expect("static rule id"),
            }],
        }
    }
}

/// Classifies every current variant. An unknown future variant fails closed (code 6).
pub fn family(outcome: &Outcome) -> Option<OutcomeFamily> {
    Some(match outcome {
        Outcome::UnregisteredTarget => OutcomeFamily::UnregisteredTarget,
        Outcome::TargetUnavailable => OutcomeFamily::TargetUnavailable,
        Outcome::DurablyQueued => OutcomeFamily::DurablyQueued,
        Outcome::PolicyDenied => OutcomeFamily::PolicyDenied,
        Outcome::PolicyInputStale => OutcomeFamily::PolicyInputStale,
        Outcome::BudgetDenied => OutcomeFamily::BudgetDenied,
        Outcome::BudgetUnboundable => OutcomeFamily::BudgetUnboundable,
        Outcome::DeclinedByRecipientPolicy => OutcomeFamily::DeclinedByRecipientPolicy,
        Outcome::DeclinedByExecutor => OutcomeFamily::DeclinedByExecutor,
        Outcome::NoWillingExecutor => OutcomeFamily::NoWillingExecutor,
        Outcome::BurnedBeforeDelivery => OutcomeFamily::BurnedBeforeDelivery,
        Outcome::ExpiredUndelivered => OutcomeFamily::ExpiredUndelivered,
        Outcome::ExpiredUnacknowledged => OutcomeFamily::ExpiredUnacknowledged,
        Outcome::EpochStale => OutcomeFamily::EpochStale,
        Outcome::UnsupportedRequirementUnqualified => {
            OutcomeFamily::UnsupportedRequirementUnqualified
        }
        Outcome::UnsupportedForRecipient => OutcomeFamily::UnsupportedForRecipient,
        Outcome::UnsupportedForReachClass => OutcomeFamily::UnsupportedForReachClass,
        Outcome::CapabilityAbsent => OutcomeFamily::CapabilityAbsent,
        Outcome::Overloaded => OutcomeFamily::Overloaded,
        Outcome::JournalUnavailable => OutcomeFamily::JournalUnavailable,
        Outcome::Fenced => OutcomeFamily::Fenced,
        Outcome::SecretBudgetExhausted => OutcomeFamily::SecretBudgetExhausted,
        Outcome::SecretBudgetUnreachable => OutcomeFamily::SecretBudgetUnreachable,
        Outcome::CasConflict => OutcomeFamily::CasConflict,
        Outcome::NotAdmitted => OutcomeFamily::NotAdmitted,
        Outcome::NotVisible => OutcomeFamily::NotVisible,
        Outcome::CeremonyRequired => OutcomeFamily::CeremonyRequired,
        Outcome::TimedOut => OutcomeFamily::TimedOut,
        Outcome::Unknown => OutcomeFamily::Unknown,
        Outcome::Failed => OutcomeFamily::Failed,
        Outcome::BundleStale => OutcomeFamily::BundleStale,
        Outcome::OfflineStale => OutcomeFamily::OfflineStale,
        Outcome::Fired => OutcomeFamily::Fired,
        Outcome::ExpiredUnmet => OutcomeFamily::ExpiredUnmet,
        Outcome::Withheld => OutcomeFamily::Withheld,
        Outcome::DependencyMissing => OutcomeFamily::DependencyMissing,
        Outcome::DependencyBurned => OutcomeFamily::DependencyBurned,
        Outcome::BurnConflictsRetentionFloor => OutcomeFamily::BurnConflictsRetentionFloor,
        Outcome::BurnConflictsAcceptanceContract => OutcomeFamily::BurnConflictsAcceptanceContract,
        Outcome::ViewConsumedUnconfirmed => OutcomeFamily::ViewConsumedUnconfirmed,
        Outcome::QuoteWeakensClass => OutcomeFamily::QuoteWeakensClass,
        Outcome::QuoteNotInTarget => OutcomeFamily::QuoteNotInTarget,
        Outcome::QuoteDeniedByAuthor => OutcomeFamily::QuoteDeniedByAuthor,
        Outcome::QuoteHiddenSyncRequired => OutcomeFamily::QuoteHiddenSyncRequired,
        Outcome::MentionUnresolved => OutcomeFamily::MentionUnresolved,
        Outcome::NotNotifiedRecipientPolicy => OutcomeFamily::NotNotifiedRecipientPolicy,
        Outcome::ValidNotDelivered => OutcomeFamily::ValidNotDelivered,
        Outcome::TargetBurned => OutcomeFamily::TargetBurned,
        Outcome::TargetMismatch => OutcomeFamily::TargetMismatch,
        Outcome::PolicyStaleSyncRequired => OutcomeFamily::PolicyStaleSyncRequired,
        Outcome::LeavePending => OutcomeFamily::LeavePending,
        Outcome::SeparationRequired => OutcomeFamily::SeparationRequired,
        Outcome::HandleUnavailable => OutcomeFamily::HandleUnavailable,
        Outcome::HandleRetired => OutcomeFamily::HandleRetired,
        Outcome::DeviceDuplicate => OutcomeFamily::DeviceDuplicate,
        Outcome::BrokerRecordRegressed => OutcomeFamily::BrokerRecordRegressed,
        Outcome::CellWouldSeal => OutcomeFamily::CellWouldSeal,
        Outcome::SecretBudgetZeroVeiledRefused => OutcomeFamily::SecretBudgetZeroVeiledRefused,
        Outcome::TwinNotDistinct => OutcomeFamily::TwinNotDistinct,
        Outcome::TwinNotIndependent => OutcomeFamily::TwinNotIndependent,
        Outcome::DecryptFailed => OutcomeFamily::DecryptFailed,
        Outcome::ImportedPendingActivation => OutcomeFamily::ImportedPendingActivation,
        Outcome::IssuanceAborted => OutcomeFamily::IssuanceAborted,
        Outcome::NotFound => OutcomeFamily::NotFound,
        Outcome::Malformed => OutcomeFamily::Malformed,
        Outcome::SignatureInvalid => OutcomeFamily::SignatureInvalid,
        Outcome::HeaderMismatch => OutcomeFamily::HeaderMismatch,
        Outcome::WakeDenied { .. } => OutcomeFamily::WakeDenied,
        Outcome::WakeDowngraded { .. } => OutcomeFamily::WakeDowngraded,
        Outcome::BoundViolated { .. } => OutcomeFamily::BoundViolated,
        Outcome::UnsupportedRequirement { .. } => OutcomeFamily::UnsupportedRequirement,
        Outcome::SecretUseDenied { .. } => OutcomeFamily::SecretUseDenied,
        Outcome::OutcomeUnknown { .. } => OutcomeFamily::OutcomeUnknown,
        Outcome::CapabilityWithdrawn { .. } => OutcomeFamily::CapabilityWithdrawn,
        Outcome::ProhibitedCombination { .. } => OutcomeFamily::ProhibitedCombination,
        Outcome::ExtensionBudgetExceeded { .. } => OutcomeFamily::ExtensionBudgetExceeded,
        _ => return None,
    })
}
pub fn exit_code(outcome: &Outcome) -> u8 {
    family(outcome).map_or(6, OutcomeFamily::exit_code)
}

/// Deterministic schemas use native enum spellings. Unbounded capability/rule IDs
/// retain their syntax and the Outcome parser's total 256-byte bound.
pub fn schema(families: &[OutcomeFamily]) -> Schema {
    let mut exact = Vec::new();
    let mut alternatives = Vec::new();
    for family in families {
        let pattern = match family {
            OutcomeFamily::UnsupportedRequirement => Some(
                "^unsupported-requirement:[a-z](?:[a-z0-9_/-]|\\.[a-z0-9_/-])*\\.?[a-z0-9]$|^unsupported-requirement:[a-z]$",
            ),
            OutcomeFamily::CapabilityWithdrawn => Some(
                "^capability-withdrawn:[a-z](?:[a-z0-9_/-]|\\.[a-z0-9_/-])*\\.?[a-z0-9]$|^capability-withdrawn:[a-z]$",
            ),
            OutcomeFamily::ProhibitedCombination => {
                Some("^prohibited-combination:[A-Za-z0-9._-]{1,64}$")
            }
            _ => None,
        };
        if let Some(pattern) = pattern {
            let max = match family {
                OutcomeFamily::UnsupportedRequirement => 152,
                OutcomeFamily::CapabilityWithdrawn => 149,
                _ => 87,
            };
            alternatives
                .push(serde_json::json!({"type":"string", "pattern":pattern, "maxLength": max}));
        } else {
            exact.extend(family.examples().into_iter().map(|v| v.to_string()));
        }
    }
    exact.sort();
    exact.dedup();
    if !exact.is_empty() {
        alternatives.push(serde_json::json!({"type":"string", "enum": exact}));
    }
    if alternatives.is_empty() {
        return false.into();
    }
    json_schema!({"anyOf": alternatives})
}

/// All rows, suitable for CLI help generation and machine-readable documentation.
pub fn exit_code_table() -> Vec<(OutcomeFamily, u8, Vec<Outcome>)> {
    OutcomeFamily::ALL
        .iter()
        .map(|f| (*f, f.exit_code(), f.examples()))
        .collect()
}
