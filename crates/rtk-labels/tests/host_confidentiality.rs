//! The label of a space and the answer about its guarantee are one computation (§3.4, §3.5): they
//! never disagree, whatever the cause.
use rtk_labels::basis;
use rtk_labels::guarantees::Observations;
use rtk_labels::host_confidentiality::Assessed;
use rtk_labels::inventory::{DeclarationFreshness, DeclarationView};
use rtk_labels::labels::{self, AdmissionPolicy, KtStatus, LabelInputs, OperatorStatementEffects};
use rtk_labels::{ConfigFacts, PlaintextInventory};
use rtk_types::{ConfidentialityLabel, DeviceId, DurationMs, Param, PrincipalId, Timestamp};
use std::collections::BTreeSet;

const NOW: Timestamp = Timestamp::from_millis(7_200_000);

struct Case {
    input: LabelInputs,
    facts: ConfigFacts,
    inventory: PlaintextInventory,
    bridged: Option<&'static str>,
}

fn member(byte: u8, freshness: DeclarationFreshness, age: DurationMs) -> DeclarationView {
    DeclarationView {
        member: PrincipalId::from_bytes([byte; 16]),
        device: DeviceId::from_bytes([byte; 16]),
        freshness,
        age: Some(age),
        assurance: None,
        org_signature: None,
        unknown_paths: vec![],
    }
}

/// Everything §3.5 asks for: two members with current declarations, a witnessed log, a server
/// that said what it runs.
fn closed() -> Case {
    Case {
        input: LabelInputs {
            broker_readable: false,
            admission: AdmissionPolicy::HostIndependent,
            join_links: vec![],
            roster: vec![],
            plaintext_services: vec![],
            host_parties: BTreeSet::new(),
            standing_host_readable_paths: vec![],
            host_readable_exports_enabled: false,
            kt: KtStatus {
                head_at: Some(NOW),
                max_staleness: DurationMs::from_hours(1),
                required_witnesses: 2,
                independent_witnesses: 2,
            },
            release_trust_independent: true,
            member_embedded_sequencer: false,
            operator: OperatorStatementEffects {
                held: true,
                ..Default::default()
            },
            violated_bounds: BTreeSet::new(),
            profile: Default::default(),
        },
        facts: ConfigFacts {
            witnesses_independent: true,
            ..Default::default()
        },
        inventory: PlaintextInventory {
            destinations: vec![],
            notify: vec![],
            members: vec![
                member(1, DeclarationFreshness::Current, DurationMs::from_mins(5)),
                member(2, DeclarationFreshness::Current, DurationMs::from_mins(50)),
            ],
        },
        bridged: None,
    }
}

/// The label as shown, and the answer from the same decision.
fn both(case: &Case) -> (Option<ConfidentialityLabel>, Observations) {
    let mut decision = labels::evaluate(&case.input, NOW);
    rtk_labels::combinations::apply_reductions(&mut decision, &case.facts);
    let mut answer = Observations::default();
    answer.host_confidentiality(
        &Assessed {
            input: &case.input,
            decision: &decision,
            bridged: case.bridged,
            inventory: &case.inventory,
            admission_known: true,
        },
        NOW,
    );
    let label = match case.bridged {
        Some(_) => Some(decision.label.max(ConfidentialityLabel::Sealed)),
        None => decision.presentable_label(),
    };
    (label, answer)
}

fn holds(answer: &Observations) -> Option<bool> {
    let view = answer.view("host-confidentiality", None).unwrap();
    let states = view.states();
    if states.values().any(|state| *state == Some(false)) {
        Some(false)
    } else if states.values().any(Option::is_none) {
        None
    } else {
        Some(true)
    }
}

#[test]
fn it_holds_as_far_as_declared_and_names_the_declarations_and_their_age() {
    let (label, answer) = both(&closed());
    assert_eq!(label, Some(ConfidentialityLabel::HostConfidential));
    assert_eq!(holds(&answer), Some(true));
    let basis = &answer.bases[basis::NO_HOST_PATH];
    assert!(basis.seen.starts_with("as far as declared"), "{basis}");
    assert!(basis.seen.contains("undeclared one cannot be seen"));
    for byte in [1, 2] {
        let device = DeviceId::from_bytes([byte; 16]).to_string();
        assert!(basis.seen.contains(&device), "{basis}");
    }
    // The oldest declaration, not the newest, says how current the answer is.
    assert_eq!(basis.age, Some(DurationMs::from_mins(50)));
}

#[test]
fn a_missing_or_stale_declaration_leaves_it_unknown_and_the_label_says_which_kind() {
    for (freshness, said) in [
        (DeclarationFreshness::Missing, "missing"),
        (DeclarationFreshness::Stale, "out of date"),
    ] {
        let mut case = closed();
        case.inventory.members[1].freshness = freshness;
        case.facts.member_declaration_missing = true;
        let mut decision = labels::evaluate(&case.input, NOW);
        rtk_labels::combinations::apply_reductions(&mut decision, &case.facts);
        assert!(
            decision
                .render()
                .contains("a member's declaration is missing")
        );
        let (_, answer) = both(&case);
        assert_eq!(holds(&answer), None);
        let basis = &answer.bases[basis::NO_HOST_PATH];
        assert!(basis.seen.contains(said), "{basis}");
        let device = case.inventory.members[1].device.to_string();
        assert!(basis.seen.contains(&device), "{basis}");
    }
    let mut unnamed = closed();
    unnamed.inventory.members[0].unknown_paths = vec!["a delegate's model".into()];
    let (_, answer) = both(&unnamed);
    assert_eq!(holds(&answer), None);
    let mut unstated = closed();
    unstated.input.operator.held = false;
    let (_, answer) = both(&unstated);
    assert_eq!(holds(&answer), None);
    assert!(
        answer.bases[basis::NO_HOST_PATH]
            .seen
            .contains("signed statement")
    );
}

#[test]
fn every_cause_that_lowers_the_label_also_fails_or_opens_the_answer() {
    type Cause = (&'static str, fn(&mut Case), Option<bool>);
    let causes: &[Cause] = &[
        (
            "declared service",
            |c| c.input.operator.declares_plaintext_services = vec!["credential proxy".into()],
            Some(false),
        ),
        (
            "standing path",
            |c| c.input.standing_host_readable_paths = vec!["webhook".into()],
            Some(false),
        ),
        (
            "exports",
            |c| c.input.host_readable_exports_enabled = true,
            Some(false),
        ),
        (
            "server in clear",
            |c| c.input.broker_readable = true,
            Some(false),
        ),
        (
            "archive key of the host",
            |c| c.facts.escrow_key_host = true,
            Some(false),
        ),
        (
            "ingest read by the host",
            |c| c.facts.host_terminated_ingest = true,
            Some(false),
        ),
        (
            "bridged pair",
            |c| c.bridged = Some("The bridge operator reads everything here."),
            Some(false),
        ),
        (
            "admission",
            |c| c.input.admission = AdmissionPolicy::Open,
            Some(false),
        ),
        (
            "enrollment",
            |c| {
                c.input.operator.declares_enrollment_service = true;
                c.facts.enrollment_service_host = true;
            },
            Some(false),
        ),
        (
            "release signer",
            |c| {
                c.input.operator.declares_release_signer = true;
                c.facts.release_signer_host = true;
            },
            Some(false),
        ),
        (
            "release signers unchecked",
            |c| c.input.release_trust_independent = false,
            None,
        ),
        (
            "old key log",
            |c| {
                c.input.kt.head_at = Some(Timestamp::UNIX_EPOCH);
                c.facts.kt_stale = true;
            },
            Some(false),
        ),
        (
            "no key log",
            |c| {
                c.input.kt.head_at = None;
                c.facts.kt_stale = true;
            },
            None,
        ),
        (
            "witnesses",
            |c| {
                c.input.kt.independent_witnesses = 1;
                c.facts.witnesses_independent = false;
            },
            Some(false),
        ),
        (
            "bound",
            |c| c.input.violated_bounds = [Param::KtWitnessK].into(),
            Some(false),
        ),
    ];
    for (name, apply, expected) in causes {
        let mut case = closed();
        apply(&mut case);
        let (label, answer) = both(&case);
        assert_ne!(
            label,
            Some(ConfidentialityLabel::HostConfidential),
            "{name}"
        );
        assert_eq!(holds(&answer), *expected, "{name}");
        let view = answer.view("host-confidentiality", None).unwrap();
        assert!(view.assurance.is_none(), "{name}");
    }
    // The bound keeps its own outcome.
    let mut case = closed();
    case.input.violated_bounds = [Param::KtMaxStaleness].into();
    let failed = both(&case).1.view("host-confidentiality", None).unwrap();
    let outcome = failed.unavailable.unwrap().outcome.unwrap();
    assert_eq!(
        outcome,
        rtk_types::Outcome::BoundViolated {
            parameter: Param::KtMaxStaleness
        }
    );
}
