#[path = "../examples/support/stack.rs"]
mod stack;
use rtk_harness::{Coverage, ScenarioResult, scenario_registry};
use rtk_types::EvidenceStatus;

fn run_scenarios(seed: u64) -> stack::CoverageResult<Vec<ScenarioResult>> {
    stack::on_coverage_stack(move || Ok(rtk_harness::run_scenarios(seed)?))
}

#[test]
fn all_102_standing_scenarios_execute_and_pass() {
    let report = run_scenarios(19).unwrap();
    assert_eq!(report.len(), 102);
    assert!(
        report
            .iter()
            .map(|r| r.id.as_str())
            .eq(scenario_registry().iter().copied())
    );
    for result in &report {
        assert_eq!(
            result.coverage,
            Coverage::Rehearsed,
            "{} {:?}",
            result.id,
            result.checks
        );
        assert_eq!(result.evidence, EvidenceStatus::Rehearsed);
        assert!(result.missing.is_empty());
        assert!(!result.checks.is_empty());
        assert!(
            result
                .checks
                .iter()
                .all(|(name, ok)| !name.is_empty() && *ok)
        );
    }
    let probes = report.iter().find(|r| r.id == "H-RPL-6").unwrap();
    assert!(
        probes
            .checks
            .iter()
            .any(|(name, ok)| name.contains("bridge-asserted") && *ok)
    );
    let files = report.iter().find(|r| r.id == "H-EFF-2").unwrap();
    for required in [
        "interrupted view",
        "burn between chunks",
        "effect retry",
        "restore preserves shared bytes",
    ] {
        assert!(
            files
                .checks
                .iter()
                .any(|(name, ok)| name.contains(required) && *ok),
            "{required}"
        );
    }
    let authority = report
        .iter()
        .find(|result| result.id == "H-RACE-3")
        .unwrap();
    for required in [
        "role tightening before dispatch stops queued work",
        "dispatch before role tightening uses the earlier version",
    ] {
        assert!(
            authority
                .checks
                .iter()
                .any(|(name, ok)| name == required && *ok),
            "{required}"
        );
    }
    let swap = report
        .iter()
        .find(|scenario| scenario.id == "H-FED-2")
        .unwrap();
    for required in [
        "E2 swap forbids a second call while lookup is pending",
        "E2 swap recovers the original sink result",
    ] {
        assert!(
            swap.checks
                .iter()
                .any(|(name, passed)| name == required && *passed),
            "{required}"
        );
    }
    let mut failed = report[0].clone();
    failed.record_check("failed surface check".into(), false);
    failed.record_check("later passing surface check".into(), true);
    assert_eq!(failed.coverage, Coverage::Partial);
    assert_eq!(failed.evidence, EvidenceStatus::ImplementedUnproven);
    assert_eq!(failed.missing.len(), 1);
}

#[test]
fn standing_rehearsals_cover_the_crash_and_restore_axes_and_admission_rules() {
    let report = run_scenarios(17).unwrap();
    for (id, expected) in [
        (
            "H-REST-3",
            &[
                "fresh leaf",
                "broker regression",
                "discards every local slice",
            ][..],
        ),
        (
            "H-REST-5",
            &["requires new enrollment", "rolled-back copy", "fresh leaf"][..],
        ),
        (
            "H-FED-4",
            &["winning commit", "re-send delivers", "reproposed"][..],
        ),
        (
            "H-CNT-4",
            &[
                "500-agent",
                "coalesce",
                "typed overload",
                "releases exactly one",
            ][..],
        ),
        ("H-ADV-8", &["timed refusal", "reserved and unissued"][..]),
        ("H-FED-3", &["complete idle", "untrusted content"][..]),
        (
            "H-REST-1",
            &[
                "link revocation stops redemption",
                "secret revocation denies use",
                "webhook removal stops delivery",
                "bridge detachment stops admission",
                "notify removal stops admission",
                "replaced controller",
                "lost authority",
            ][..],
        ),
        (
            "H-REST-6",
            &["synchronous promotion", "asynchronous loss"][..],
        ),
        ("H-REST-7", &["deposed writer", "same-lease writers"][..]),
        (
            "H-LNK-5",
            &[
                "mixed DNS",
                "origin challenge",
                "every redirect",
                "TLS POST",
            ][..],
        ),
        ("H-EFF-4", &["restored copies", "backup limits"][..]),
        (
            "H-LNK-8",
            &[
                "requires operated custody",
                "substituted invitation",
                "platform-only account",
                "pair label discloses",
                "cannot attach to direct",
            ][..],
        ),
        (
            "H-FED-1",
            &[
                "retains only the anchored queue",
                "E1 fails under revoked authority",
                "E1 revalidation permits",
                "refuses an actual retry",
            ][..],
        ),
        (
            "H-CNT-2",
            &[
                "timed-out",
                "minority fences grants",
                "minority fences new claims",
                "cannot renew",
            ][..],
        ),
        (
            "H-LNK-10",
            &[
                "initial exposes",
                "reply exposes",
                "distinct random Message-ID",
                "encrypted payload",
            ][..],
        ),
        (
            "H-RPL-12",
            &[
                "monitor poll goes stale",
                "published but unseen",
                "compromise interval",
                "KT order",
            ][..],
        ),
        (
            "H-CNT-1",
            &[
                "Pb1",
                "Pb2",
                "Pb3",
                "Pb4",
                "Pb5",
                "BeforeAppend",
                "AfterAppend",
                "DuringApply",
                "AfterApply",
            ][..],
        ),
        (
            "H-REST-2",
            &[
                "AtMostOnce, JournalsIntact",
                "AtMostOnce, EvidenceJournalLost",
                "AtLeastOnce, JournalsIntact",
                "AtLeastOnce, EvidenceJournalLost",
            ][..],
        ),
        (
            "H-ADM-4",
            &["credential proxy", "custodian", "gateway", "bridge"][..],
        ),
        ("H-ADM-2", &["admission", "history"][..]),
        (
            "H-ADV-1",
            &[
                "same signed chain",
                "competing signed winners",
                "fences the repeated position",
            ][..],
        ),
        (
            "H-ADV-9",
            &["unlogged retention change", "unchecked head"][..],
        ),
        (
            "H-LNK-3",
            &[
                "PassphraseOnly",
                "PassphraseOutsideIdentityLayer",
                "SecretInQuery",
                "CredentialInPath",
                "work factor",
            ][..],
        ),
        (
            "H-EFF-7",
            &["default webhook", "E2 lookup", "one duplicate"][..],
        ),
        (
            "H-EFF-8",
            &["durable append", "crash without a signed outcome"][..],
        ),
    ] {
        let result = report.iter().find(|item| item.id == id).unwrap();
        assert_eq!(
            result.evidence,
            EvidenceStatus::Rehearsed,
            "{id}: {result:?}"
        );
        for case in expected {
            assert!(
                result
                    .checks
                    .iter()
                    .any(|(name, passed)| *passed && name.contains(case)),
                "{id} omitted {case}"
            );
        }
    }
}

#[test]
fn merged_retention_and_approval_machines_execute_their_standing_regressions() {
    for seed in [0, 1, 29, u64::MAX] {
        let report = run_scenarios(seed).unwrap();
        for id in [
            "H-ADV-2", "H-ADV-3", "H-ADV-4", "H-ADV-5", "H-RPL-1", "H-RPL-2", "H-RPL-3", "H-RPL-4",
            "H-RPL-5", "H-APR-1", "H-APR-2", "H-APR-3", "H-ADM-1", "H-ADM-6", "H-ADM-7", "H-ADM-8",
            "H-LNK-4", "H-RPL-7", "H-RPL-13", "H-SEC-1", "H-REST-4", "H-RPL-14", "H-RPL-15",
            "H-CNT-3", "H-RACE-3", "H-RACE-9", "H-RPL-11", "H-OFF-3", "H-SEC-9", "H-LNK-1",
            "H-RACE-6", "H-RACE-2", "H-EFF-5", "H-RCH-2", "H-LNK-6", "H-LNK-9", "H-RACE-7",
            "H-SEC-8", "H-RPL-17", "H-LNK-2", "H-RACE-5",
        ] {
            let result = report.iter().find(|r| r.id == id).unwrap();
            assert_eq!(
                result.coverage,
                Coverage::Rehearsed,
                "{id}: {:?}",
                result.missing
            );
            assert!(
                result.checks.iter().all(|(_, passed)| *passed),
                "{id}: {:?}",
                result.checks
            );
            assert!(!result.checks.is_empty());
            if id == "H-RACE-9" {
                for hour in [72, 73, 74] {
                    let expected = format!(
                        "delayed propagation of veto at hour {hour}, 576 two-device orders"
                    );
                    assert!(
                        result
                            .checks
                            .iter()
                            .any(|(name, passed)| *passed && name == &expected)
                    );
                }
            }
        }
    }
}

#[test]
fn merged_outbound_federation_and_kt_machines_are_executed() {
    let report = run_scenarios(23).unwrap();
    for id in [
        "H-REST-3", "H-REST-5", "H-EFF-5", "H-EFF-6", "H-EFF-7", "H-LNK-8", "H-LNK-9", "H-FED-1",
        "H-ADM-9", "H-ADV-9",
    ] {
        let result = report.iter().find(|r| r.id == id).unwrap();
        assert_ne!(result.coverage, Coverage::NotRun, "{id}");
        assert!(
            result.checks.iter().all(|(_, ok)| *ok),
            "{id}: {:?}",
            result.checks
        );
    }
}
