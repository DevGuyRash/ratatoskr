//! One native outcome-to-exit-code match and one sample catalogue for schemas and tests.
use rtk_types::{MeterAxis, Outcome, Param, SecretUseDeniedReason, UnknownReason, WakeReason};
use schemars::{Schema, json_schema};

/// Unknown future variants remain uncertain (6); they never silently become success.
pub const fn exit_code(outcome: &Outcome) -> u8 {
    match outcome {
        Outcome::Fired => 0,
        Outcome::Failed | Outcome::DecryptFailed | Outcome::IssuanceAborted => 1,
        Outcome::Malformed
        | Outcome::HeaderMismatch
        | Outcome::SignatureInvalid
        | Outcome::BoundViolated { .. }
        | Outcome::TargetMismatch
        | Outcome::QuoteNotInTarget => 2,
        Outcome::PolicyDenied
        | Outcome::BudgetDenied
        | Outcome::BudgetUnboundable
        | Outcome::DeclinedByRecipientPolicy
        | Outcome::DeclinedByExecutor
        | Outcome::NoWillingExecutor
        | Outcome::SecretUseDenied { .. }
        | Outcome::SecretBudgetExhausted
        | Outcome::NotAdmitted
        | Outcome::NotVisible
        | Outcome::NotFound
        | Outcome::BurnConflictsRetentionFloor
        | Outcome::BurnConflictsAcceptanceContract
        | Outcome::QuoteWeakensClass
        | Outcome::QuoteDeniedByAuthor
        | Outcome::SeparationRequired
        | Outcome::ProhibitedCombination { .. }
        | Outcome::UnsupportedForRecipient
        | Outcome::UnsupportedForReachClass
        | Outcome::CellWouldSeal
        | Outcome::SecretBudgetZeroVeiledRefused
        | Outcome::TwinNotDistinct
        | Outcome::TwinNotIndependent => 3,
        Outcome::UnregisteredTarget
        | Outcome::TargetUnavailable
        | Outcome::UnsupportedRequirementUnqualified
        | Outcome::CapabilityAbsent
        | Outcome::UnsupportedRequirement { .. }
        | Outcome::CapabilityWithdrawn { .. }
        | Outcome::SecretBudgetUnreachable
        | Outcome::JournalUnavailable
        | Outcome::DependencyMissing
        | Outcome::DependencyBurned
        | Outcome::HandleUnavailable
        | Outcome::HandleRetired => 4,
        Outcome::Fenced
        | Outcome::CasConflict
        | Outcome::DeviceDuplicate
        | Outcome::BrokerRecordRegressed
        | Outcome::BundleStale
        | Outcome::EpochStale => 5,
        Outcome::TimedOut
        | Outcome::Unknown
        | Outcome::OutcomeUnknown { .. }
        | Outcome::ViewConsumedUnconfirmed => 6,
        Outcome::CeremonyRequired => 7,
        Outcome::DurablyQueued
        | Outcome::PolicyInputStale
        | Outcome::VerificationStale
        | Outcome::Overloaded
        | Outcome::OfflineStale
        | Outcome::Withheld
        | Outcome::QuoteHiddenSyncRequired
        | Outcome::PolicyStaleSyncRequired
        | Outcome::LeavePending
        | Outcome::ImportedPendingActivation => 8,
        Outcome::WakeDenied { .. }
        | Outcome::WakeDowngraded { .. }
        | Outcome::MentionUnresolved
        | Outcome::NotNotifiedRecipientPolicy
        | Outcome::ValidNotDelivered => 9,
        Outcome::BurnedBeforeDelivery
        | Outcome::ExpiredUndelivered
        | Outcome::ExpiredUnacknowledged
        | Outcome::ExpiredUnmet
        | Outcome::TargetBurned => 10,
        Outcome::ExtensionBudgetExceeded { .. } => 11,
        _ => 6,
    }
}

/// Every currently supported spelling; open-ended capability/rule parameters have examples.
pub fn samples() -> Vec<Outcome> {
    let mut result = vec![
        Outcome::UnregisteredTarget,
        Outcome::TargetUnavailable,
        Outcome::DurablyQueued,
        Outcome::PolicyDenied,
        Outcome::PolicyInputStale,
        Outcome::VerificationStale,
        Outcome::BudgetDenied,
        Outcome::BudgetUnboundable,
        Outcome::DeclinedByRecipientPolicy,
        Outcome::DeclinedByExecutor,
        Outcome::NoWillingExecutor,
        Outcome::BurnedBeforeDelivery,
        Outcome::ExpiredUndelivered,
        Outcome::ExpiredUnacknowledged,
        Outcome::EpochStale,
        Outcome::UnsupportedRequirementUnqualified,
        Outcome::UnsupportedForRecipient,
        Outcome::UnsupportedForReachClass,
        Outcome::CapabilityAbsent,
        Outcome::Overloaded,
        Outcome::JournalUnavailable,
        Outcome::Fenced,
        Outcome::SecretBudgetExhausted,
        Outcome::SecretBudgetUnreachable,
        Outcome::CasConflict,
        Outcome::NotAdmitted,
        Outcome::NotVisible,
        Outcome::CeremonyRequired,
        Outcome::TimedOut,
        Outcome::Unknown,
        Outcome::Failed,
        Outcome::BundleStale,
        Outcome::OfflineStale,
        Outcome::Fired,
        Outcome::ExpiredUnmet,
        Outcome::Withheld,
        Outcome::DependencyMissing,
        Outcome::DependencyBurned,
        Outcome::BurnConflictsRetentionFloor,
        Outcome::BurnConflictsAcceptanceContract,
        Outcome::ViewConsumedUnconfirmed,
        Outcome::QuoteWeakensClass,
        Outcome::QuoteNotInTarget,
        Outcome::QuoteDeniedByAuthor,
        Outcome::QuoteHiddenSyncRequired,
        Outcome::MentionUnresolved,
        Outcome::NotNotifiedRecipientPolicy,
        Outcome::ValidNotDelivered,
        Outcome::TargetBurned,
        Outcome::TargetMismatch,
        Outcome::PolicyStaleSyncRequired,
        Outcome::LeavePending,
        Outcome::SeparationRequired,
        Outcome::HandleUnavailable,
        Outcome::HandleRetired,
        Outcome::DeviceDuplicate,
        Outcome::BrokerRecordRegressed,
        Outcome::CellWouldSeal,
        Outcome::SecretBudgetZeroVeiledRefused,
        Outcome::TwinNotDistinct,
        Outcome::TwinNotIndependent,
        Outcome::DecryptFailed,
        Outcome::ImportedPendingActivation,
        Outcome::IssuanceAborted,
        Outcome::NotFound,
        Outcome::Malformed,
        Outcome::SignatureInvalid,
        Outcome::HeaderMismatch,
    ];
    result.extend(
        std::iter::once(Outcome::WakeDenied { reason: None })
            .chain(
                WakeReason::ALL
                    .iter()
                    .map(|r| Outcome::WakeDenied { reason: Some(*r) }),
            )
            .collect::<Vec<_>>(),
    );
    result.extend(
        std::iter::once(Outcome::WakeDowngraded { reason: None })
            .chain(
                WakeReason::ALL
                    .iter()
                    .map(|r| Outcome::WakeDowngraded { reason: Some(*r) }),
            )
            .collect::<Vec<_>>(),
    );
    result.extend(
        std::iter::once(Outcome::SecretUseDenied { reason: None })
            .chain(
                SecretUseDeniedReason::ALL
                    .iter()
                    .map(|r| Outcome::SecretUseDenied { reason: Some(*r) }),
            )
            .collect::<Vec<_>>(),
    );
    result.extend(
        std::iter::once(Outcome::OutcomeUnknown { reason: None })
            .chain(
                UnknownReason::ALL
                    .iter()
                    .map(|r| Outcome::OutcomeUnknown { reason: Some(*r) }),
            )
            .collect::<Vec<_>>(),
    );
    result.extend(
        Param::ALL
            .iter()
            .map(|parameter| Outcome::BoundViolated {
                parameter: *parameter,
            })
            .collect::<Vec<_>>(),
    );
    result.extend(
        MeterAxis::ALL
            .iter()
            .map(|axis| Outcome::ExtensionBudgetExceeded { axis: *axis })
            .collect::<Vec<_>>(),
    );
    result.extend(vec![Outcome::UnsupportedRequirement {
        id: rtk_types::capabilities::lookup("cli.json.inbox")
            .expect("tier-0 CLI capability exists")
            .capability_id(),
    }]);
    result.extend(vec![Outcome::CapabilityWithdrawn {
        id: rtk_types::capabilities::lookup("secret.s2")
            .expect("tier-0 withdrawn capability exists")
            .capability_id(),
    }]);
    result.extend(vec![Outcome::ProhibitedCombination {
        rule: "PC-01".parse().expect("static rule id"),
    }]);
    result
}

/// Human-readable family names are metadata; membership uses the native discriminant.
pub fn family(outcome: &Outcome) -> String {
    outcome
        .to_string()
        .split(':')
        .next()
        .unwrap_or_default()
        .to_owned()
}
pub fn same_family(a: &Outcome, b: &Outcome) -> bool {
    std::mem::discriminant(a) == std::mem::discriminant(b)
}

/// Shared Outcome schema, with RE2-compatible syntax for open-ended parameters.
pub fn schema() -> Schema {
    let exact: Vec<_> = samples()
        .into_iter()
        .filter(|v| {
            !matches!(
                v,
                Outcome::UnsupportedRequirement { .. }
                    | Outcome::CapabilityWithdrawn { .. }
                    | Outcome::ProhibitedCombination { .. }
            )
        })
        .map(|v| v.to_string())
        .collect();
    json_schema!({"anyOf":[
        {"type":"string","enum":exact},
        {"type":"string","pattern":"^unsupported-requirement:[a-z](?:[a-z0-9_/-]|\\.[a-z0-9_/-])*\\.?[a-z0-9]$|^unsupported-requirement:[a-z]$","maxLength":152},
        {"type":"string","pattern":"^capability-withdrawn:[a-z](?:[a-z0-9_/-]|\\.[a-z0-9_/-])*\\.?[a-z0-9]$|^capability-withdrawn:[a-z]$","maxLength":149},
        {"type":"string","pattern":"^prohibited-combination:[A-Za-z0-9._-]{1,64}$","maxLength":87}
    ]})
}
pub fn exit_code_table() -> Vec<(Outcome, u8)> {
    samples()
        .into_iter()
        .map(|outcome| {
            let code = exit_code(&outcome);
            (outcome, code)
        })
        .collect()
}
