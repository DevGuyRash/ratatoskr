use rtk_labels::{
    ConfigFacts,
    combinations::{self, apply_reductions, validate},
    labels::LabelDecision,
};
use rtk_types::{ConfidentialityLabel, DurationMs, Outcome, Param, Timestamp};
use std::collections::BTreeSet;

fn neutral() -> ConfigFacts {
    ConfigFacts {
        host_confidential: true,
        admission_host_independent: true,
        witnesses_independent: true,
        contained_use_has_rate: true,
        ..ConfigFacts::default()
    }
}

#[test]
fn every_owned_prohibited_predicate_has_a_positive_and_negative_case() {
    macro_rules! cases {
        ($($id:literal => {$($field:ident: $value:expr),*}),* $(,)?) => { vec![$(($id, ConfigFacts { $($field: $value,)* ..neutral() })),*] };
    }
    let cases = cases![
        "PC-01" => {admission_host_independent: false},
        "PC-02" => {host_trusting_device: true},
        "PC-03" => {host_operated_plaintext: true},
        "PC-04" => {witnesses_independent: false},
        "PC-05" => {host_readable_disclosure: true},
        "PC-06" => {clears_history_or_mark: true},
        "PC-07" => {operator_raises_label: true},
        "PC-08" => {bound_violated: true, bound_parameter: Some(Param::KtMaxStaleness)},
        "PC-09" => {capability_token_lifetime: Some(DurationMs::from_hours(25))},
        "PC-13" => {long_term_without_hybrid: true, unsupported_requirement: Some("call.sframe".parse().unwrap())},
        "PC-14" => {e3_ambiguous_retry: true},
        "PC-16" => {attempt_acknowledged: true},
        "PC-17" => {authority_acknowledged_or_applied: true},
        "PC-21" => {tier_c_interrupt: true},
        "PC-22" => {sender_privacy_requested: true},
        "PC-27" => {direct_space_third_principal: true},
        "PC-28" => {bridge_pair_described_direct: true},
        "PC-29" => {mirror_on_direct_space: true},
        "PC-30" => {consent_loosened_by_agent: true},
        "PC-33" => {stale_projection_export: true},
        "PC-34" => {unopted_bridge_message: true},
        "PC-41" => {s2_delivery: true, s2_recipient_unsupported: true},
        "PC-43" => {secret_use_policy_present: true},
        "PC-45" => {contained_secret_use: true, contained_use_has_rate: false},
        "PC-59" => {link_present: true},
        "PC-61" => {join_link_present: true},
        "PC-65" => {egress_webhook_or_bridge_export: true, view_once_or_after_n_reads: true},
        "PC-75" => {host_confidential_ingest: true},
        "PC-78" => {mutable_reference_approved: true},
        "PC-80" => {no_journal_reachability: true},
    ];
    let mut covered = BTreeSet::new();
    for (id, facts) in cases {
        let report = validate(&facts);
        assert_eq!(report.prohibited.len(), 1, "{id}");
        assert_eq!(report.prohibited[0].id.as_str(), id);
        let expected = match id {
            "PC-08" => Outcome::BoundViolated {
                parameter: Param::KtMaxStaleness,
            },
            "PC-09" => Outcome::BoundViolated {
                parameter: Param::CapabilityTokenLifetime,
            },
            "PC-13" => Outcome::UnsupportedRequirement {
                id: "call.sframe".parse().unwrap(),
            },
            "PC-41" => Outcome::UnsupportedForRecipient,
            _ => Outcome::ProhibitedCombination {
                rule: id.parse().unwrap(),
            },
        };
        assert_eq!(report.prohibited[0].outcome, expected);
        assert_eq!(combinations::reject(&facts).unwrap_err().outcome, expected);
        assert!(validate(&neutral()).prohibited.is_empty());
        assert!(!report.not_evaluated.iter().any(|other| other == id));
        covered.insert(id);
    }
    for id in combinations::DELEGATED_PROHIBITED {
        assert!(covered.insert(id), "duplicate {id}");
    }
    assert_eq!(
        covered,
        combinations::PROHIBITED
            .iter()
            .map(|rule| rule.id)
            .collect()
    );
}

#[test]
fn compound_predicates_accept_safe_values_and_cover_both_branches() {
    let safe = ConfigFacts {
        capability_token_lifetime: Some(DurationMs::from_hours(1)),
        token_sensitive_rights: true,
        attempt_acknowledged: true,
        evidence_journal_independent_durable: true,
        authority_acknowledged_or_applied: true,
        authority_journal_independent_durable: true,
        s2_delivery: true,
        s2_recipient_unsupported: false,
        secret_use_policy_present: true,
        secret_use_expiry: Some(Timestamp::from_millis(100)),
        contained_secret_use: true,
        contained_use_to_agent: true,
        reveal_equivalent_acknowledged: true,
        link_present: true,
        link_expiry: Some(Timestamp::from_millis(100)),
        join_link_present: true,
        join_approve_on_redeem: true,
        egress_webhook_or_bridge_export: true,
        view_once_or_after_n_reads: false,
        ..neutral()
    };
    assert!(validate(&safe).prohibited.is_empty());
    for (id, f) in [
        (
            "PC-01",
            ConfigFacts {
                present_host_satisfiable_member: true,
                ..neutral()
            },
        ),
        (
            "PC-27",
            ConfigFacts {
                direct_space_bridge: true,
                ..neutral()
            },
        ),
        (
            "PC-09",
            ConfigFacts {
                capability_token_lifetime: Some(DurationMs::from_hours(2)),
                ..safe.clone()
            },
        ),
        (
            "PC-45",
            ConfigFacts {
                reveal_equivalent_acknowledged: false,
                ..safe.clone()
            },
        ),
        (
            "PC-59",
            ConfigFacts {
                link_grants_ceiling_right: true,
                ..safe.clone()
            },
        ),
        (
            "PC-61",
            ConfigFacts {
                direct_solo_or_bridged_pair: true,
                ..safe
            },
        ),
    ] {
        assert_eq!(validate(&f).prohibited[0].id.as_str(), id);
    }
}

#[test]
fn every_label_reduction_is_named_and_never_raises_a_label() {
    macro_rules! cases {
        ($($id:literal => $field:ident: $value:expr),* $(,)?) => { vec![$(($id, ConfigFacts { $field: $value, ..neutral() })),*] };
    }
    let cases = cases![
        "LR-01" => release_signer_host: true, "LR-02" => enrollment_service_host: true,
        "LR-03" => escrow_key_host: true, "LR-04" => kt_stale: true,
        "LR-05" => witnesses_independent: false, "LR-06" => member_declaration_missing: true,
        "LR-07" => live_join_link_without_approval: true, "LR-08" => l3_gateway_or_delegate: true,
        "LR-09" => gateway_custodian: true, "LR-10" => mirror_or_relay_bridge: true,
        "LR-11" => bridged_pair: true, "LR-12" => notify_registration: true,
        "LR-13" => contained_secret_use: true, "LR-14" => host_terminated_ingest: true,
        "LR-15" => shortener_or_broker_consent: true, "LR-16" => opaque_backup: true,
        "LR-17" => speaking_visible: true, "LR-18" => embedded_sequencer_without_witnesses: true,
        "LR-19" => s2_recipient_unsupported: true, "LR-20" => one_key_controller: true,
        "LR-21" => external_role_stale: true, "LR-22" => async_replication_only: true,
        "LR-23" => no_ceremony_channel: true,
    ];
    assert_eq!(cases.len(), combinations::LABEL_REDUCING.len());
    for (id, facts) in cases {
        let report = validate(&facts);
        assert_eq!(report.reductions.len(), 1, "{id}");
        assert_eq!(report.reductions[0].id.as_str(), id);
        assert!(validate(&neutral()).reductions.is_empty());
        for initial in [
            ConfidentialityLabel::Transparent,
            ConfidentialityLabel::OpenSealed,
            ConfidentialityLabel::Sealed,
            ConfidentialityLabel::HostConfidential,
        ] {
            let mut label = LabelDecision {
                label: initial,
                open_paths: vec![],
                unavailable_bounds: BTreeSet::new(),
                operator_statements: vec![],
                member_embedded_without_witnesses: false,
            };
            apply_reductions(&mut label, &facts);
            let ceiling = match id {
                "LR-01" | "LR-02" | "LR-03" | "LR-04" | "LR-05" | "LR-14" | "LR-18" => {
                    ConfidentialityLabel::Sealed
                }
                "LR-07" => ConfidentialityLabel::OpenSealed,
                _ => initial,
            };
            assert_eq!(label.label, initial.max(ceiling), "{id}");
            assert!(
                label
                    .open_paths
                    .iter()
                    .any(|path| path.description.starts_with(id))
            );
        }
    }
}
