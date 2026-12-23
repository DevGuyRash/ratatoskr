//! The bounds registry holds every §3.9 row and §25 C1 value, and its checks refuse looser
//! configurations with `bound-violated:⟨parameter⟩`.

use rtk_types::defaults::{
    self, Bound, BoundKind, Coverage, DefaultValue, Value, check_dedup_retention, check_q_l,
    check_v_quorum, l_cap,
};
use rtk_types::{DurationMs, Outcome, Param};

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;

fn mins(m: u64) -> Value {
    Value::Duration(DurationMs::from_mins(m))
}
fn hours(h: u64) -> Value {
    Value::Duration(DurationMs::from_hours(h))
}
fn days(d: u64) -> Value {
    Value::Duration(DurationMs::from_days(d))
}

fn violated(param: Param) -> Result<(), Outcome> {
    Err(Outcome::BoundViolated { parameter: param })
}

/// (parameter, default, bound) exactly as the §3.9 table states them, for the rows whose
/// bound is a single comparison. The rule rows are checked in their own tests.
fn section_3_9() -> Vec<(Param, DefaultValue, Bound)> {
    use Bound::{AtLeast, AtMost};
    let v = DefaultValue::Value;
    vec![
        (Param::KtMaxStaleness, v(hours(1)), AtMost(hours(24))),
        (
            Param::KtWitnessK,
            v(Value::Count(2)),
            AtLeast(Value::Count(2)),
        ),
        (
            Param::CapabilityTokenLifetime,
            v(hours(1)),
            AtMost(hours(24)),
        ),
        (
            Param::CapabilityTokenLifetimeSensitive,
            v(hours(1)),
            AtMost(hours(1)),
        ),
        (Param::RevocationFeedFreshness, v(mins(5)), AtMost(mins(15))),
        (Param::ConsentFreshness, v(hours(1)), AtMost(hours(24))),
        (Param::BurnSyncMaxStaleness, v(mins(15)), AtMost(hours(24))),
        (Param::MailSignatureWindow, v(days(7)), AtMost(days(7))),
        (
            Param::ControllerObjectionWindow,
            v(hours(72)),
            AtLeast(hours(24)),
        ),
        (
            Param::ExternalKeyRoleBindingLifetime,
            v(days(90)),
            AtMost(days(365)),
        ),
        (
            Param::ExternalKeyStatusPolling,
            v(hours(24)),
            AtMost(days(7)),
        ),
        (
            Param::PassphraseEntropy,
            v(Value::Bits(96)),
            AtLeast(Value::Bits(80)),
        ),
        (
            Param::Argon2idMemory,
            v(Value::Bytes(256 * MIB)),
            AtLeast(Value::Bytes(64 * MIB)),
        ),
        (
            Param::Argon2idPasses,
            v(Value::Count(3)),
            AtLeast(Value::Count(3)),
        ),
        (
            Param::SecretUseRate,
            DefaultValue::Declared("the secret's creator"),
            Bound::Required,
        ),
        (Param::AirlockWindow, v(days(14)), Bound::Unbounded),
        (
            Param::BackupRetention,
            DefaultValue::Declared("the operator"),
            Bound::Unbounded,
        ),
        (
            Param::TwinGateReissue,
            v(Value::Count(1)),
            AtMost(Value::Count(1)),
        ),
        (
            Param::TwinComparisonCoverage,
            v(Value::Coverage(Coverage::EveryCall)),
            AtLeast(Value::Coverage(Coverage::EveryCall)),
        ),
        (
            Param::UnevidencedLiveValuesPerSlot,
            v(Value::Count(2)),
            AtMost(Value::Count(2)),
        ),
        (Param::OrpMonitorCadence, v(mins(5)), AtMost(mins(15))),
        (
            Param::ResidualSecurityMargin,
            v(Value::Bits(80)),
            AtLeast(Value::Bits(64)),
        ),
        (Param::NTry, v(Value::Count(5)), AtMost(Value::Count(10))),
        (
            Param::NImport,
            v(Value::Count(20)),
            AtMost(Value::Count(100)),
        ),
        (
            Param::GateMintedAuthorityLifetime,
            v(hours(24)),
            AtMost(days(7)),
        ),
    ]
}

#[test]
fn every_section_3_9_row_has_its_prd_default_and_bound() {
    for (param, default, bound) in section_3_9() {
        let spec = param.spec();
        assert_eq!(spec.param, param);
        assert_eq!(spec.default, default, "{param} default");
        assert_eq!(spec.bound, bound, "{param} bound");
        assert!(spec.source.contains("§3.9"), "{param} source");
    }
    for rule_row in [Param::VQuorum, Param::DedupRetention, Param::QL] {
        assert!(
            matches!(rule_row.spec().bound, Bound::Rule(_)),
            "{rule_row} is checked by its own function"
        );
        assert!(rule_row.spec().source.contains("§3.9"));
    }
    assert_eq!(Param::DedupRetention.default_value(), Some(days(30)));
    assert!(matches!(Param::QL.spec().default, DefaultValue::Derived(_)));
}

#[test]
fn the_obligation_set_rows_are_security_bounds() {
    for param in [
        Param::KtMaxStaleness,
        Param::QL,
        Param::VQuorum,
        Param::SecretUseRate,
        Param::NImport,
    ] {
        assert_eq!(param.spec().kind, BoundKind::Security, "{param}");
    }
    for param in [
        Param::AirlockWindow,
        Param::BackupRetention,
        Param::BurnCeiling,
        Param::BundleMaxSize,
    ] {
        assert_eq!(param.spec().kind, BoundKind::Operational, "{param}");
    }
}

#[test]
fn prd_named_parameters_keep_their_prd_identifiers() {
    for (param, id) in [
        (Param::KtMaxStaleness, "kt-max-staleness"),
        (Param::ConsentFreshness, "consent-freshness"),
        (Param::BurnSyncMaxStaleness, "burn-sync-max-staleness"),
        (Param::MailSignatureWindow, "mail-signature-window"),
        (Param::TwinGateReissue, "twin-gate-reissue"),
        (
            Param::UnevidencedLiveValuesPerSlot,
            "unevidenced-live-values-per-slot",
        ),
        (Param::OrpMonitorCadence, "orp-monitor-cadence"),
        (Param::ResidualSecurityMargin, "M"),
        (Param::NTry, "N_try"),
        (Param::NImport, "N_import"),
        (Param::QL, "Q_L"),
        (Param::AcceptanceDeadline, "acceptance-deadline"),
        (Param::LedgerDetailRetention, "ledger-detail-retention"),
        (Param::MaxAutoReplyDepth, "max-auto-reply-depth"),
    ] {
        assert_eq!(param.to_string(), id);
        assert_eq!(id.parse::<Param>().unwrap(), param);
    }
    let mut ids: Vec<&str> = Param::ALL.iter().map(|p| p.as_str()).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(
        ids.len(),
        Param::ALL.len(),
        "parameter identifiers are unique"
    );
    assert_eq!(defaults::all().count(), Param::ALL.len());
}

#[test]
fn every_fixed_default_satisfies_its_own_bound() {
    for spec in defaults::all() {
        if let (DefaultValue::Value(value), false) =
            (spec.default, matches!(spec.bound, Bound::Rule(_)))
        {
            assert_eq!(
                spec.check(value),
                Ok(()),
                "{} default violates its bound",
                spec.param
            );
        }
    }
    let shipped_horizon = defaults::RETRY_HORIZON.saturating_add(defaults::REDRIVE_WINDOW);
    assert_eq!(
        check_dedup_retention(
            defaults::DEDUP_RETENTION,
            shipped_horizon,
            DurationMs::from_mins(5)
        ),
        Ok(())
    );
}

#[test]
fn rule_rows_refuse_every_value_without_their_context() {
    // A context-free check cannot see the horizon or the lineage, so it never approves.
    assert_eq!(
        Param::DedupRetention.check(days(30)),
        violated(Param::DedupRetention)
    );
    assert_eq!(Param::QL.check(Value::Bits(20)), violated(Param::QL));
    assert_eq!(
        Param::VQuorum.check(Value::Count(3)),
        violated(Param::VQuorum)
    );
}

#[test]
fn stricter_values_pass_and_looser_values_fail_bound_violated() {
    assert_eq!(Param::KtMaxStaleness.check(mins(30)), Ok(()));
    assert_eq!(Param::KtMaxStaleness.check(hours(24)), Ok(()));
    let looser = Param::KtMaxStaleness.check(hours(25));
    assert_eq!(looser, violated(Param::KtMaxStaleness));
    assert_eq!(
        looser.unwrap_err().to_string(),
        "bound-violated:kt-max-staleness"
    );

    assert_eq!(Param::KtWitnessK.check(Value::Count(3)), Ok(()));
    assert_eq!(
        Param::KtWitnessK.check(Value::Count(1)),
        violated(Param::KtWitnessK)
    );
    assert_eq!(
        Param::CapabilityTokenLifetimeSensitive.check(hours(2)),
        violated(Param::CapabilityTokenLifetimeSensitive)
    );
    assert_eq!(Param::CapabilityTokenLifetime.check(hours(2)), Ok(()));
    assert_eq!(
        Param::DedupRetention.check(days(6)),
        violated(Param::DedupRetention)
    );
    assert_eq!(
        Param::ControllerObjectionWindow.check(hours(23)),
        violated(Param::ControllerObjectionWindow)
    );
    assert_eq!(
        Param::Argon2idMemory.check(Value::Bytes(32 * MIB)),
        violated(Param::Argon2idMemory)
    );
    assert_eq!(
        Param::PassphraseEntropy.check(Value::Bits(79)),
        violated(Param::PassphraseEntropy)
    );
    assert_eq!(
        Param::ResidualSecurityMargin.check(Value::Bits(63)),
        violated(Param::ResidualSecurityMargin)
    );
    assert_eq!(Param::NTry.check(Value::Count(11)), violated(Param::NTry));
    assert_eq!(
        Param::TwinGateReissue.check(Value::Count(2)),
        violated(Param::TwinGateReissue)
    );
    assert_eq!(
        Param::TwinComparisonCoverage.check(Value::Coverage(Coverage::Sampled)),
        violated(Param::TwinComparisonCoverage)
    );
    assert_eq!(Param::QL.check(Value::Bits(49)), violated(Param::QL));
    assert_eq!(
        Param::GateMintedAuthorityLifetime.check(days(8)),
        violated(Param::GateMintedAuthorityLifetime)
    );
}

#[test]
fn a_value_of_the_wrong_unit_fails_closed() {
    assert_eq!(
        Param::KtMaxStaleness.check(Value::Count(1)),
        violated(Param::KtMaxStaleness)
    );
    assert_eq!(Param::NTry.check(mins(1)), violated(Param::NTry));
}

#[test]
fn secret_use_rate_requires_a_rate_and_has_no_upper_bound() {
    let any_rate = Value::Rate {
        count: 1_000_000,
        per: DurationMs::from_secs(1),
    };
    assert_eq!(Param::SecretUseRate.check(any_rate), Ok(()));
    let deny_all = Value::Rate {
        count: 0,
        per: DurationMs::from_secs(1),
    };
    assert_eq!(Param::SecretUseRate.check(deny_all), Ok(()));
    let zero_window = Value::Rate {
        count: 1,
        per: DurationMs::ZERO,
    };
    assert_eq!(
        Param::SecretUseRate.check(zero_window),
        violated(Param::SecretUseRate),
        "a rate over no time bounds nothing"
    );
    assert_eq!(Param::SecretUseRate.default_value(), None);
    assert_eq!(Param::SecretUseRate.spec().bound, Bound::Required);
}

#[test]
fn operational_defaults_are_tuned_freely_except_stated_maxima() {
    assert_eq!(Param::BundleMaxSize.check(Value::Bytes(1024 * MIB)), Ok(()));
    assert_eq!(Param::AirlockWindow.check(days(1)), Ok(()));
    assert_eq!(Param::LinkL3Lifetime.check(hours(24)), Ok(()));
    assert_eq!(
        Param::LinkL3Lifetime.check(hours(25)),
        violated(Param::LinkL3Lifetime)
    );
    assert_eq!(
        Param::LinkL0Lifetime.check(days(366)),
        violated(Param::LinkL0Lifetime)
    );
    assert_eq!(
        Param::LinkL1Lifetime.check(days(31)),
        violated(Param::LinkL1Lifetime)
    );
    assert_eq!(Param::LinkL2Lifetime.check(days(30)), Ok(()));
    assert_eq!(
        Param::TicketLifetime.check(days(8)),
        violated(Param::TicketLifetime)
    );
    assert_eq!(
        Param::IngestBodyMaxSize.check(Value::Bytes(25 * MIB)),
        Ok(())
    );
    assert_eq!(
        Param::IngestBodyMaxSize.check(Value::Bytes(25 * MIB + 1)),
        violated(Param::IngestBodyMaxSize)
    );
}

#[test]
fn c1_operational_defaults_have_their_decided_values() {
    let expect = [
        (Param::BurnCeiling, days(90)),
        (Param::DisputeWindow, days(30)),
        (Param::AcceptanceDeadline, days(14)),
        (Param::LedgerDetailRetention, days(90)),
        (Param::LinkL0Lifetime, days(90)),
        (Param::LinkL1Lifetime, days(7)),
        (Param::LinkL2Lifetime, days(7)),
        (Param::LinkL3Lifetime, hours(1)),
        (Param::TicketLifetime, hours(24)),
        (Param::AirlockWindow, days(14)),
        (Param::MaxAutoReplyDepth, Value::Count(8)),
        (
            Param::UnverifiedDepthAutoReplies,
            Value::Rate {
                count: 4,
                per: DurationMs::from_hours(24),
            },
        ),
        (
            Param::WebhookAttemptDeadline,
            Value::Duration(DurationMs::from_secs(20)),
        ),
        (
            Param::WebhookConnectDeadline,
            Value::Duration(DurationMs::from_secs(5)),
        ),
        (
            Param::IngestAckDeadline,
            Value::Duration(DurationMs::from_secs(3)),
        ),
        (
            Param::RetryBackoffBase,
            Value::Duration(DurationMs::from_secs(5)),
        ),
        (Param::RetryBackoffCap, hours(1)),
        (Param::RetryHorizon, hours(24)),
        (Param::RedriveWindow, days(7)),
        (Param::SignatureFreshness, mins(5)),
        (Param::ResponseBodyReadMax, Value::Bytes(64 * KIB)),
        (Param::PingMaxSize, Value::Bytes(4 * KIB)),
        (Param::EgressEventMaxSize, Value::Bytes(MIB)),
        (Param::IngestBodyMaxSize, Value::Bytes(MIB)),
        (Param::SinkUrlMaxLength, Value::Count(2_048)),
        (Param::ChallengeReverifyInterval, days(7)),
        (Param::ChallengeReverifyLead, hours(24)),
        (Param::BundleMaxSize, Value::Bytes(256 * MIB)),
        (Param::BundleMaxItems, Value::Count(100_000)),
        (Param::BundleMaxQrParts, Value::Count(256)),
        (Param::BundleReassemblyTimeout, mins(10)),
    ];
    for (param, value) in expect {
        assert_eq!(param.default_value(), Some(value), "{param}");
    }
    assert_eq!(defaults::BURN_CEILING, DurationMs::from_days(90));
    // The C1 lifecycle values fit: 46 d deadline + 14 d acceptance + 30 d dispute = 90 d.
    let evidence_end = DurationMs::from_days(46)
        .saturating_add(defaults::ACCEPTANCE_DEADLINE)
        .saturating_add(defaults::DISPUTE_WINDOW);
    assert_eq!(evidence_end, defaults::BURN_CEILING);
}

#[test]
fn q_l_is_capped_at_l_and_never_rises() {
    assert_eq!(l_cap(128, 80), 48, "Tier H");
    assert_eq!(l_cap(100, 80), 20, "Tier M");
    assert_eq!(l_cap(80, 80), 0);
    assert_eq!(l_cap(70, 80), 0, "Tier L");

    assert_eq!(check_q_l(48, None, 128, 80), Ok(()));
    assert_eq!(check_q_l(49, None, 200, 80), violated(Param::QL));
    assert_eq!(check_q_l(21, None, 100, 80), violated(Param::QL));
    assert_eq!(
        check_q_l(10, Some(20), 100, 80),
        Ok(()),
        "lowering is allowed"
    );
    let rising = check_q_l(30, Some(20), 128, 80);
    assert_eq!(rising, violated(Param::QL));
    assert_eq!(rising.unwrap_err().to_string(), "bound-violated:Q_L");
}

#[test]
fn v_quorum_needs_an_independent_majority_or_a_hardware_counter() {
    let refused = violated(Param::VQuorum);
    assert_eq!(
        check_v_quorum(0, 0, false),
        refused,
        "the operator-run bootstrap V"
    );
    assert_eq!(check_v_quorum(1, 1, false), Ok(()));
    assert_eq!(check_v_quorum(2, 3, false), Ok(()));
    assert_eq!(check_v_quorum(1, 2, false), refused);
    assert_eq!(check_v_quorum(4, 3, false), refused);
    assert_eq!(check_v_quorum(0, 0, true), Ok(()));
    // Majority at the largest counts: 2^63 of 2^64 - 1 is more than half; 2^63 - 1 is not.
    assert_eq!(check_v_quorum(1 << 63, u64::MAX, false), Ok(()));
    assert_eq!(check_v_quorum((1 << 63) - 1, u64::MAX, false), refused);
    assert_eq!(check_v_quorum(u64::MAX, u64::MAX, false), Ok(()));
}

#[test]
fn dedup_retention_covers_the_horizon_and_skew_and_at_least_seven_days() {
    let horizon = DurationMs::from_hours(24).saturating_add(DurationMs::from_days(7));
    let skew = DurationMs::from_mins(5);
    assert_eq!(
        check_dedup_retention(defaults::DEDUP_RETENTION, horizon, skew),
        Ok(())
    );
    assert_eq!(
        check_dedup_retention(DurationMs::from_days(8), horizon, skew),
        violated(Param::DedupRetention)
    );
    assert_eq!(
        check_dedup_retention(DurationMs::from_days(6), DurationMs::from_hours(1), skew),
        violated(Param::DedupRetention)
    );
    // The 7-day floor alone does not cover the shipped 24 h retry horizon + 7 d redrive.
    let shipped_horizon = defaults::RETRY_HORIZON.saturating_add(defaults::REDRIVE_WINDOW);
    assert_eq!(
        check_dedup_retention(defaults::DEDUP_RETENTION_FLOOR, shipped_horizon, skew),
        violated(Param::DedupRetention)
    );
    // A horizon plus skew past the largest duration is never covered.
    let max = DurationMs::from_millis(u64::MAX);
    let one = DurationMs::from_millis(1);
    assert_eq!(
        check_dedup_retention(max, max, one),
        violated(Param::DedupRetention)
    );
    assert_eq!(
        check_dedup_retention(max, DurationMs::from_millis(u64::MAX - 1), one),
        Ok(())
    );
}
