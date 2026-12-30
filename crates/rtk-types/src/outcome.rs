//! The typed outcome vocabulary (P8, §6.5) and the `HasOutcome` trait.
//!
//! One enum covers every typed outcome the PRD names: the §6.5 catalog plus the outcomes
//! other sections add. States and labels (receipts, ledger states, verification states,
//! evidence statuses, label text) are not outcomes and live in their own types.
//! `Display`, `FromStr`, and serde all use the PRD's exact strings. A variant may be added
//! later; renaming one is a breaking change to the wire and the exit-code table.
//!
//! A few variants have **implementation-local** names: the PRD requires a typed error in
//! those places but names no string. They are marked as such and kept to the cases no
//! PRD-named outcome covers.

use crate::capabilities::CapabilityId;
use crate::defaults::Param;
use crate::error::ParseError;
use crate::macros::{serde_via_str, string_enum};
use core::fmt;
use core::str::FromStr;

/// Every public error type maps to exactly one typed outcome.
pub trait HasOutcome {
    /// The outcome a caller reports for this error.
    fn outcome(&self) -> Outcome;

    /// The proposal a human completes in a ceremony, when this error is the `ceremony-required`
    /// that names one (§20.1).
    fn proposal(&self) -> Option<crate::ProposalId> {
        None
    }

    /// Why, for the person who asked, where the outcome alone leaves them guessing. It names nothing
    /// they gave as input.
    fn explanation(&self) -> Option<String> {
        None
    }

    /// After how long the same request may succeed, where a program cannot tell from the outcome
    /// that it may.
    fn retry_after(&self) -> Option<crate::DurationMs> {
        None
    }
}

impl HasOutcome for Outcome {
    fn outcome(&self) -> Outcome {
        self.clone()
    }
}

/// Longest outcome string `FromStr` will look at. Longer input is rejected unread.
const MAX_OUTCOME_LEN: usize = 256;

string_enum! {
    /// Why a wake was denied or downgraded (§11.2, §12.9).
    pub enum WakeReason {
        /// The sender's role grants no wake right for this level.
        NoRight => "no-right",
        /// A wake budget or rate limit reduced it.
        RateLimit => "rate-limit",
        /// The recipient's own policy reduced it; never says which rule (§12.9).
        RecipientPolicy => "recipient-policy",
        /// The target is no member of the space, or no longer.
        NotInSpace => "not-in-space",
        /// The signed grant was lower but the broker supplied no usable explanation.
        Unreported => "unreported",
    }
}

string_enum! {
    /// Why an effect's outcome is unknown (§10.3).
    pub enum UnknownReason {
        /// A restore could not show the execution-evidence journal complete (§19).
        EvidenceGap => "evidence-gap",
    }
}

string_enum! {
    /// Why a secret use was denied, where the PRD names it (§7.11).
    pub enum SecretUseDeniedReason {
        /// The request falls outside the bound-use adapter's closed grammar.
        OutsideAdapter => "outside adapter",
        /// The pinned shared server did not report a listed version (Appendix E5).
        UnlistedShlink => "unlisted shlink version",
        /// This custodian's sliding window for the use is full (§7.11).
        RateLimit => "rate-limit",
    }
}

string_enum! {
    /// The eight metering axes of an extension invocation or instance (§16.3).
    pub enum MeterAxis {
        /// Guest instructions.
        Fuel => "fuel",
        /// Total time, including time blocked in host calls.
        WallClock => "wall-clock",
        /// The guest's memory cap.
        LinearMemory => "linear-memory",
        /// Bytes the host allocates on the extension's behalf.
        HostAllocation => "host-allocation",
        /// Open resources: streams, sockets, timers, subscriptions.
        Handles => "handles",
        /// Bytes returned, bytes logged, messages emitted.
        Output => "output",
        /// Concurrent invocations and outstanding asynchronous host calls.
        Concurrency => "concurrency",
        /// Request count and bytes per window for each granted destination.
        ExternalRequests => "external-requests",
    }
}

/// A stable rule identifier from the prohibited-combination registry (§23.3), such as
/// `PC-01`. One to 64 characters of ASCII letters, digits, `.`, `_`, `-`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RuleId(String);

impl RuleId {
    /// The identifier text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for RuleId {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let ok = (1..=64).contains(&s.len())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if ok {
            Ok(Self(s.to_owned()))
        } else {
            Err(ParseError::new("RuleId"))
        }
    }
}

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

serde_via_str!(RuleId);

/// Generates the outcome enum so every fieldless variant's string is written exactly once.
macro_rules! outcome_enum {
    (
        $(#[$emeta:meta])*
        pub enum $name:ident {
            units {
                $( $(#[$um:meta])* $uv:ident => $us:literal, )+
            }
            params {
                $( $(#[$pm:meta])* $pv:ident { $( $(#[$fm:meta])* $pf:ident : $pt:ty ),+ $(,)? }, )+
            }
        }
    ) => {
        $(#[$emeta])*
        pub enum $name {
            $( $(#[$um])* $uv, )+
            $( $(#[$pm])* $pv { $( $(#[$fm])* $pf : $pt ),+ }, )+
        }

        impl $name {
            /// Number of variants, for exhaustiveness checks in tests.
            #[cfg(test)]
            pub(crate) const VARIANT_COUNT: usize = [$(stringify!($uv),)+ $(stringify!($pv),)+].len();

            /// Every fieldless variant.
            #[cfg(test)]
            pub(crate) fn unit_variants() -> Vec<Self> {
                vec![$(Self::$uv),+]
            }

            /// A closed outcome name with no caller-supplied qualifiers (§9.3).
            pub fn diagnostic_name(&self) -> &'static str {
                match self {
                    $(Self::$uv => $us,)+
                    Self::WakeDenied { .. } => WAKE_DENIED,
                    Self::WakeDowngraded { .. } => WAKE_DOWNGRADED,
                    Self::BoundViolated { .. } => BOUND_VIOLATED.trim_end_matches(':'),
                    Self::UnsupportedRequirement { .. } => UNSUPPORTED_REQUIREMENT.trim_end_matches(':'),
                    Self::SecretUseDenied { .. } => SECRET_USE_DENIED,
                    Self::OutcomeUnknown { .. } => OUTCOME_UNKNOWN,
                    Self::CapabilityWithdrawn { .. } => CAPABILITY_WITHDRAWN.trim_end_matches(':'),
                    Self::ProhibitedCombination { .. } => PROHIBITED_COMBINATION.trim_end_matches(':'),
                    Self::ExtensionBudgetExceeded { .. } => EXTENSION_BUDGET_EXCEEDED.trim_end_matches(':'),
                }
            }

            fn unit_str(&self) -> Option<&'static str> {
                match self {
                    $(Self::$uv => Some($us),)+
                    _ => None,
                }
            }

            fn unit_from_str(s: &str) -> Option<Self> {
                match s {
                    $($us => Some(Self::$uv),)+
                    _ => None,
                }
            }
        }
    };
}

outcome_enum! {
    /// A typed outcome (§6.5): every denial, downgrade, fallback, and unknown is one of these.
    ///
    /// "When the system cannot know, it reports `unknown`, never success" (P8): uncertainty
    /// has its own variants (`timed-out (state unknown)`, `outcome-unknown`, `unknown`) that
    /// are never a failure and never a success.
    #[non_exhaustive]
    #[derive(Clone, Debug, PartialEq, Eq, Hash)]
    pub enum Outcome {
        units {
            // §6.5, in the PRD's order.
            /// The target is not registered.
            UnregisteredTarget => "unregistered-target",
            /// The target exists but cannot be reached now.
            TargetUnavailable => "target-unavailable",
            /// Accepted and durably queued; not yet delivered.
            DurablyQueued => "durably-queued",
            /// Authority does not permit this operation.
            PolicyDenied => "policy-denied",
            /// A decision input is older than its freshness bound; fails closed (§4.10).
            PolicyInputStale => "policy-input-stale",
            /// The budget reservation failed (§14.3).
            BudgetDenied => "budget-denied",
            /// The cost cannot be bounded under a strict budget (§14.3).
            BudgetUnboundable => "budget-unboundable",
            /// The recipient's consent declined it, without saying which rule (§12.9).
            DeclinedByRecipientPolicy => "declined-by-recipient-policy",
            /// The executor declined under its own consent (§12.9).
            DeclinedByExecutor => "declined-by-executor",
            /// Every eligible executor declined (§12.9).
            NoWillingExecutor => "no-willing-executor",
            /// Burned before it was delivered; never injected (§8.5).
            BurnedBeforeDelivery => "burned-before-delivery",
            /// The ceiling arrived before delivery (§8.3).
            ExpiredUndelivered => "expired-undelivered",
            /// The ceiling arrived before acknowledgment (§8.3).
            ExpiredUnacknowledged => "expired-unacknowledged",
            /// Sent from a stale MLS epoch; re-send (§5.1).
            EpochStale => "epoch-stale",
            /// A named cryptographic profile is unavailable in this build (§7.2).
            UnsupportedRequirementUnqualified => "unsupported-requirement",
            /// The recipient cannot receive this (for example S2 to an X0 or SC-3 member).
            UnsupportedForRecipient => "unsupported-for-recipient",
            /// The member's reach class cannot perform this operation (§17.4).
            UnsupportedForReachClass => "unsupported-for-reach-class",
            /// An optional capability is absent at the point of use (§23.4).
            CapabilityAbsent => "capability-absent",
            /// Backpressure; retry after the stated delay (§15.2).
            Overloaded => "overloaded",
            /// The independent journal is unreachable; no external call was made (§10.3).
            JournalUnavailable => "journal-unavailable",
            /// A stale claim or sequencer generation was fenced off (§10.4, §19).
            Fenced => "fenced",
            /// The secret's sequenced budget is exhausted (§7.11).
            SecretBudgetExhausted => "secret-budget-exhausted",
            /// The secret's sequenced budget cannot be reached, for example offline (§7.11).
            SecretBudgetUnreachable => "secret-budget-unreachable",
            /// A compare-and-set lost (§6.13).
            CasConflict => "cas-conflict",
            /// Admission was declined or lapsed (§13.9).
            NotAdmitted => "not-admitted",
            /// One uniform answer for a target the caller may not see (§6.12).
            NotVisible => "not-visible",
            /// A human decision is needed through a ceremony channel (§20.1).
            CeremonyRequired => "ceremony-required",

            // Uncertainty (§6.5, §10, P8).
            /// The deadline passed; the state is unknown. Never the same as a failure.
            TimedOut => "timed-out (state unknown)",
            /// The system cannot know; never reported as success (P8).
            Unknown => "unknown",
            /// A definite failure with no more specific outcome; nothing took effect.
            Failed => "failed",

            // Offline and bundles (§5.1).
            /// The bundle would roll state back; its content is accepted only as history.
            BundleStale => "bundle-stale",
            /// Content accepted on an endpoint with no high-water marks yet.
            OfflineStale => "offline-stale",

            // Derived patterns (§6.6).
            /// A quorum wake condition was satisfied.
            Fired => "fired",
            /// A quorum wake deadline passed without the quorum.
            ExpiredUnmet => "expired-unmet",
            /// A commit-reveal participant did not open by the reveal deadline.
            Withheld => "withheld",
            /// A `wait-for` dependency did not arrive by its deadline, or is unknown.
            DependencyMissing => "dependency-missing",
            /// A `wait-for` dependency was burned.
            DependencyBurned => "dependency-burned",

            // Retention and burn (§8.3, §8.4).
            /// A burn trigger would fire before the retention floor.
            BurnConflictsRetentionFloor => "burn-conflicts-retention-floor",
            /// Evidence would burn before dispute closure.
            BurnConflictsAcceptanceContract => "burn-conflicts-acceptance-contract",
            /// A view-once dispatch was attempted but never confirmed; not re-injected.
            ViewConsumedUnconfirmed => "view-consumed-unconfirmed",

            // Replies, mentions, locators (§6.7, §6.8, §6.12).
            /// A quote would weaken the quoted message's retention or burn class.
            QuoteWeakensClass => "quote-weakens-class",
            /// The quoted excerpt is not in the target.
            QuoteNotInTarget => "quote-not-in-target",
            /// The target's author does not allow quoting; the quote is dropped.
            QuoteDeniedByAuthor => "quote-denied-by-author",
            /// The burn feed is too stale to render the excerpt.
            QuoteHiddenSyncRequired => "quote-hidden: sync-required",
            /// The mention names no roster member in scope; never notifies.
            MentionUnresolved => "mention-unresolved",
            /// The mention's target consent blocks notification.
            NotNotifiedRecipientPolicy => "not-notified: recipient-policy",
            /// A valid mention of a member who is not subscribed.
            ValidNotDelivered => "valid, not delivered",
            /// The locator's target was burned.
            TargetBurned => "target-burned",
            /// The locator does not match its target.
            TargetMismatch => "target-mismatch",

            // Consent, membership, identity (§4, §12.9, §25 F1, §25 F4).
            /// The author's consent policy is not held fresh; export refused (§12.9).
            PolicyStaleSyncRequired => "policy-stale: sync required",
            /// The member has left; removal awaits its commit (§12.9).
            LeavePending => "leave-pending",
            /// A CC-3 key cannot approve a human-required decision (§25 F1).
            SeparationRequired => "separation-required",
            /// The handle cannot be issued; names no other handle and gives no reason (§25 F4).
            HandleUnavailable => "handle-unavailable",
            /// The handle was retired and is never re-bound (§25 F4).
            HandleRetired => "handle-retired",
            /// Two live sessions present the same device key (§4.4).
            DeviceDuplicate => "device-duplicate",
            /// The broker's record is older than the endpoint's state (§4.6, §19).
            BrokerRecordRegressed => "broker-record-regressed",

            // Secrets (§7.11).
            /// The lineage budget is below the cell's declared release need.
            CellWouldSeal => "cell-would-seal",
            /// A Tier-L secret cannot be used veiled with agent-read output.
            SecretBudgetZeroVeiledRefused => "secret-budget-zero-veiled-refused",
            /// Twin gating refused: equal fingerprints or the same lineage.
            TwinNotDistinct => "twin-not-distinct",
            /// Twin gating refused: no issuer evidence of independent minting.
            TwinNotIndependent => "twin-not-independent",
            /// A decryption adapter collapses every failure to this one outcome.
            DecryptFailed => "decrypt-failed",
            /// The uniform acknowledgment of every cross-register import submission.
            ImportedPendingActivation => "imported, pending-activation",
            /// An issuance instance whose policy was revoked or narrowed was aborted: the
            /// created authority was sealed into the closure and revoked. One charged C3
            /// symbol.
            IssuanceAborted => "issuance-aborted",

            // Implementation-local: the PRD requires a typed error here but names no string.
            /// Uniform not-found for unknown, private, or invisible identifiers (§13.4, §13.9).
            NotFound => "not-found",
            /// Input that does not decode or validate as its type.
            Malformed => "malformed",
            /// A signature or header binding did not verify (§6.4 step 1).
            SignatureInvalid => "signature-invalid",
            /// The body does not match its header (§6.3 header honesty).
            HeaderMismatch => "header-mismatch",
            /// The space requires a recent comparison with another member before content leaves,
            /// and the last one is missing or too old (§7.7). Never the same as being offline.
            VerificationStale => "verification-stale",
        }
        params {
            /// A wake was denied, optionally with the reason (§11.2): `wake-denied: no-right`.
            WakeDenied { reason: Option<WakeReason> },
            /// A wake was downgraded, optionally with the reason: `wake-downgraded: rate-limit`.
            WakeDowngraded { reason: Option<WakeReason> },
            /// A configuration or operation is outside a bound (§3.9): `bound-violated:Q_L`.
            BoundViolated { parameter: Param },
            /// A required capability is missing (§23.4): `unsupported-requirement:register`.
            UnsupportedRequirement { id: CapabilityId },
            /// A secret use was refused (§7.11): `secret-use-denied: outside adapter`.
            SecretUseDenied { reason: Option<SecretUseDeniedReason> },
            /// An ambiguous effect (§10): `outcome-unknown` or `outcome-unknown: evidence-gap`.
            OutcomeUnknown { reason: Option<UnknownReason> },
            /// Implementation-local. A withdrawn capability identifier was offered or required
            /// (§23.4): `capability-withdrawn:secret.s2`.
            CapabilityWithdrawn { id: CapabilityId },
            /// Implementation-local. A prohibited combination was configured (§23.3):
            /// `prohibited-combination:PC-01`.
            ProhibitedCombination { rule: RuleId },
            /// Implementation-local. An extension exceeded a metered axis (§16.3):
            /// `extension-budget-exceeded:fuel`.
            ExtensionBudgetExceeded { axis: MeterAxis },
        }
    }
}

const BOUND_VIOLATED: &str = "bound-violated:";
const UNSUPPORTED_REQUIREMENT: &str = "unsupported-requirement:";
const CAPABILITY_WITHDRAWN: &str = "capability-withdrawn:";
const PROHIBITED_COMBINATION: &str = "prohibited-combination:";
const EXTENSION_BUDGET_EXCEEDED: &str = "extension-budget-exceeded:";
const WAKE_DENIED: &str = "wake-denied";
const WAKE_DOWNGRADED: &str = "wake-downgraded";
const SECRET_USE_DENIED: &str = "secret-use-denied";
const OUTCOME_UNKNOWN: &str = "outcome-unknown";

fn write_qualified<T: fmt::Display>(
    f: &mut fmt::Formatter<'_>,
    base: &str,
    reason: Option<T>,
) -> fmt::Result {
    match reason {
        Some(r) => write!(f, "{base}: {r}"),
        None => f.write_str(base),
    }
}

/// Parses `base` or `base: <reason>`.
fn parse_qualified<T: FromStr>(s: &str, base: &str) -> Option<Option<T>> {
    let rest = s.strip_prefix(base)?;
    if rest.is_empty() {
        return Some(None);
    }
    let reason = rest.strip_prefix(": ")?;
    reason.parse().ok().map(Some)
}

fn parse_param<T: FromStr>(s: &str, prefix: &str) -> Option<T> {
    s.strip_prefix(prefix)?.parse().ok()
}

impl Outcome {
    fn parse_with_fields(s: &str) -> Option<Self> {
        if let Some(parameter) = parse_param(s, BOUND_VIOLATED) {
            return Some(Self::BoundViolated { parameter });
        }
        if let Some(id) = parse_param(s, UNSUPPORTED_REQUIREMENT) {
            return Some(Self::UnsupportedRequirement { id });
        }
        if let Some(id) = parse_param(s, CAPABILITY_WITHDRAWN) {
            return Some(Self::CapabilityWithdrawn { id });
        }
        if let Some(rule) = parse_param(s, PROHIBITED_COMBINATION) {
            return Some(Self::ProhibitedCombination { rule });
        }
        if let Some(axis) = parse_param(s, EXTENSION_BUDGET_EXCEEDED) {
            return Some(Self::ExtensionBudgetExceeded { axis });
        }
        if let Some(reason) = parse_qualified(s, WAKE_DENIED) {
            return Some(Self::WakeDenied { reason });
        }
        if let Some(reason) = parse_qualified(s, WAKE_DOWNGRADED) {
            return Some(Self::WakeDowngraded { reason });
        }
        if let Some(reason) = parse_qualified(s, SECRET_USE_DENIED) {
            return Some(Self::SecretUseDenied { reason });
        }
        if let Some(reason) = parse_qualified(s, OUTCOME_UNKNOWN) {
            return Some(Self::OutcomeUnknown { reason });
        }
        None
    }
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(s) = self.unit_str() {
            return f.write_str(s);
        }
        match self {
            Self::WakeDenied { reason } => write_qualified(f, WAKE_DENIED, *reason),
            Self::WakeDowngraded { reason } => write_qualified(f, WAKE_DOWNGRADED, *reason),
            Self::BoundViolated { parameter } => write!(f, "{BOUND_VIOLATED}{parameter}"),
            Self::UnsupportedRequirement { id } => write!(f, "{UNSUPPORTED_REQUIREMENT}{id}"),
            Self::SecretUseDenied { reason } => write_qualified(f, SECRET_USE_DENIED, *reason),
            Self::OutcomeUnknown { reason } => write_qualified(f, OUTCOME_UNKNOWN, *reason),
            Self::CapabilityWithdrawn { id } => write!(f, "{CAPABILITY_WITHDRAWN}{id}"),
            Self::ProhibitedCombination { rule } => write!(f, "{PROHIBITED_COMBINATION}{rule}"),
            Self::ExtensionBudgetExceeded { axis } => {
                write!(f, "{EXTENSION_BUDGET_EXCEEDED}{axis}")
            }
            // Every fieldless variant returned above through `unit_str`.
            _ => fmt::Debug::fmt(self, f),
        }
    }
}

impl FromStr for Outcome {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.len() > MAX_OUTCOME_LEN {
            return Err(ParseError::new("Outcome"));
        }
        Self::unit_from_str(s)
            .or_else(|| Self::parse_with_fields(s))
            .ok_or(ParseError::new("Outcome"))
    }
}

serde_via_str!(Outcome);

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn samples() -> Vec<Outcome> {
        let mut all = Outcome::unit_variants();
        all.extend([
            Outcome::WakeDenied { reason: None },
            Outcome::WakeDowngraded {
                reason: Some(WakeReason::RateLimit),
            },
            Outcome::BoundViolated {
                parameter: Param::QL,
            },
            Outcome::UnsupportedRequirement {
                id: "register".parse().unwrap(),
            },
            Outcome::SecretUseDenied {
                reason: Some(SecretUseDeniedReason::OutsideAdapter),
            },
            Outcome::OutcomeUnknown {
                reason: Some(UnknownReason::EvidenceGap),
            },
            Outcome::CapabilityWithdrawn {
                id: "secret.s2".parse().unwrap(),
            },
            Outcome::ProhibitedCombination {
                rule: "PC-01".parse().unwrap(),
            },
            Outcome::ExtensionBudgetExceeded {
                axis: MeterAxis::Fuel,
            },
        ]);
        all
    }

    #[test]
    fn every_variant_round_trips_through_its_exact_string() {
        let samples = samples();
        let variants: HashSet<_> = samples.iter().map(std::mem::discriminant).collect();
        assert_eq!(
            variants.len(),
            Outcome::VARIANT_COUNT,
            "a variant has no sample"
        );

        let mut strings = HashSet::new();
        for outcome in samples {
            let text = outcome.to_string();
            assert!(strings.insert(text.clone()), "duplicate string {text}");
            assert_eq!(text.parse::<Outcome>(), Ok(outcome.clone()), "{text}");
            let json = serde_json::to_string(&outcome).unwrap();
            assert_eq!(json, format!("\"{text}\""));
            assert_eq!(serde_json::from_str::<Outcome>(&json).unwrap(), outcome);
        }
    }
}
