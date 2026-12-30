//! The typed outcome vocabulary speaks the PRD's exact strings in both directions.

use proptest::prelude::*;
use rtk_types::{HasOutcome, Outcome, Param, ParseError, UnknownReason, WakeReason};

/// Every outcome string the PRD names, exactly as written there.
const PRD_OUTCOMES: &[&str] = &[
    // §6.5
    "unregistered-target",
    "target-unavailable",
    "durably-queued",
    "wake-denied",
    "wake-downgraded",
    "policy-denied",
    "policy-input-stale",
    "budget-denied",
    "budget-unboundable",
    "declined-by-recipient-policy",
    "declined-by-executor",
    "no-willing-executor",
    "burned-before-delivery",
    "expired-undelivered",
    "expired-unacknowledged",
    "epoch-stale",
    "unsupported-requirement",
    "unsupported-for-recipient",
    "unsupported-for-reach-class",
    "capability-absent",
    "overloaded",
    "journal-unavailable",
    "fenced",
    "secret-use-denied",
    "secret-budget-exhausted",
    "secret-budget-unreachable",
    "cas-conflict",
    "not-admitted",
    "not-visible",
    "ceremony-required",
    "timed-out (state unknown)",
    "outcome-unknown",
    "unknown",
    // Parameterized and qualified forms.
    "bound-violated:Q_L",
    "bound-violated:kt-max-staleness",
    "bound-violated:burn-sync-max-staleness",
    "unsupported-requirement:register",
    "unsupported-requirement:call.sframe",
    "outcome-unknown: evidence-gap",
    "wake-denied: no-right",
    "wake-denied: recipient-policy",
    "wake-downgraded: rate-limit",
    "secret-use-denied: outside adapter",
    "secret-use-denied: rate-limit",
    // Other sections.
    "bundle-stale",
    "offline-stale",
    "fired",
    "expired-unmet",
    "withheld",
    "dependency-missing",
    "dependency-burned",
    "burn-conflicts-retention-floor",
    "burn-conflicts-acceptance-contract",
    "view-consumed-unconfirmed",
    "quote-weakens-class",
    "quote-not-in-target",
    "quote-denied-by-author",
    "quote-hidden: sync-required",
    "mention-unresolved",
    "not-notified: recipient-policy",
    "valid, not delivered",
    "target-burned",
    "target-mismatch",
    "policy-stale: sync required",
    "leave-pending",
    "separation-required",
    "handle-unavailable",
    "handle-retired",
    "device-duplicate",
    "broker-record-regressed",
    "cell-would-seal",
    "secret-budget-zero-veiled-refused",
    "twin-not-distinct",
    "twin-not-independent",
    "decrypt-failed",
    "imported, pending-activation",
    "issuance-aborted",
];

#[test]
fn every_prd_outcome_string_parses_and_displays_identically() {
    for &text in PRD_OUTCOMES {
        let outcome: Outcome = text
            .parse()
            .unwrap_or_else(|_| panic!("{text} did not parse"));
        assert_eq!(outcome.to_string(), text);
        let json = serde_json::to_string(&outcome).unwrap();
        assert_eq!(json, format!("\"{text}\""));
        assert_eq!(serde_json::from_str::<Outcome>(&json).unwrap(), outcome);
    }
}

#[test]
fn parameterized_outcomes_carry_their_data() {
    assert_eq!(
        "bound-violated:Q_L".parse::<Outcome>(),
        Ok(Outcome::BoundViolated {
            parameter: Param::QL
        })
    );
    assert_eq!(
        "unsupported-requirement:register".parse::<Outcome>(),
        Ok(Outcome::UnsupportedRequirement {
            id: "register".parse().unwrap()
        })
    );
    assert_eq!(
        "outcome-unknown: evidence-gap".parse::<Outcome>(),
        Ok(Outcome::OutcomeUnknown {
            reason: Some(UnknownReason::EvidenceGap)
        })
    );
    assert_eq!(
        "outcome-unknown".parse::<Outcome>(),
        Ok(Outcome::OutcomeUnknown { reason: None })
    );
    assert_eq!(
        "wake-denied: no-right".parse::<Outcome>(),
        Ok(Outcome::WakeDenied {
            reason: Some(WakeReason::NoRight)
        })
    );
    assert_eq!(
        "timed-out (state unknown)".parse::<Outcome>(),
        Ok(Outcome::TimedOut)
    );
    assert_eq!(
        "issuance-aborted".parse::<Outcome>(),
        Ok(Outcome::IssuanceAborted)
    );
}

#[test]
fn implementation_local_outcomes_round_trip() {
    for text in [
        "capability-withdrawn:secret.s2",
        "prohibited-combination:PC-01",
        "extension-budget-exceeded:wall-clock",
        "not-found",
        "malformed",
        "signature-invalid",
        "header-mismatch",
        "verification-stale",
        "failed",
    ] {
        let outcome: Outcome = text.parse().unwrap();
        assert_eq!(outcome.to_string(), text);
    }
}

#[test]
fn states_labels_and_malformed_strings_are_not_outcomes() {
    for text in [
        // States, receipts, ledger states and labels are separate types.
        "contradicted",
        "delivered",
        "accepted-by-broker",
        "confirmed-done",
        "possible",
        "unreviewed",
        "sealed",
        // Malformed or unknown forms.
        "",
        "bound-violated",
        "bound-violated:",
        "bound-violated:no-such-parameter",
        "unsupported-requirement:",
        "unsupported-requirement:Bad Id",
        "wake-denied:",
        "wake-denied: ",
        "wake-denied:no-right",
        "wake-denied: bogus",
        "Policy-Denied",
        " policy-denied",
        "policy-denied ",
        "timed-out",
    ] {
        assert!(text.parse::<Outcome>().is_err(), "{text:?} parsed");
    }
    let long = format!("prohibited-combination:{}", "a".repeat(300));
    assert!(long.parse::<Outcome>().is_err());
}

#[test]
fn parse_errors_report_malformed() {
    let err: ParseError = "nope".parse::<Outcome>().unwrap_err();
    assert_eq!(err.outcome(), Outcome::Malformed);
    assert_eq!(err.what(), "Outcome");
}

proptest! {
    #[test]
    fn parsing_arbitrary_text_never_panics_and_accepts_only_canonical_forms(text in ".{0,300}") {
        if let Ok(outcome) = text.parse::<Outcome>() {
            prop_assert_eq!(outcome.to_string(), text);
        }
    }

    #[test]
    fn parsing_near_misses_of_parameterized_forms_never_panics(
        prefix in prop::sample::select(vec![
            "bound-violated:", "unsupported-requirement:", "capability-withdrawn:",
            "prohibited-combination:", "extension-budget-exceeded:", "wake-denied: ",
            "secret-use-denied: ", "outcome-unknown: ",
        ]),
        rest in "[ -~]{0,80}",
    ) {
        let text = format!("{prefix}{rest}");
        if let Ok(outcome) = text.parse::<Outcome>() {
            prop_assert_eq!(outcome.to_string(), text);
        }
    }
}
