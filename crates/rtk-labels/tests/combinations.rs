use rtk_labels::{
    ConfigFacts,
    combinations::{self, apply_reductions, validate},
    labels::LabelDecision,
};
use rtk_types::{ConfidentialityLabel, DurationMs, Param, Timestamp};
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
fn the_validator_evaluates_the_entire_prohibited_registry() {
    assert!(validate(&neutral()).not_evaluated.is_empty());
}

// One independently selectable integration test per stable rule ID. Expectations come from
// PRD §23.3 and the more specific operation outcomes, not from the registry implementation.
macro_rules! prohibited_cases {
    ($($test:ident, $id:literal, $outcome:literal => {$($field:ident: $value:expr),* $(,)?});* $(;)?) => {
        const TESTED_RULES: &[&str] = &[$($id),*];
        $(#[test]
        fn $test() {
            let facts = ConfigFacts { $($field: $value,)* ..neutral() };
            let report = validate(&facts);
            let violation = report.prohibited.iter().find(|v| v.id.as_str() == $id).expect($id);
            assert_eq!(violation.outcome.to_string(), $outcome);
            assert_eq!(combinations::reject(&facts).unwrap_err().outcome.to_string(), $outcome);
            assert!(report.not_evaluated.is_empty());
            assert!(validate(&neutral()).prohibited.is_empty());
            assert!(combinations::reject(&neutral()).is_ok());
        })*
    }
}
prohibited_cases! {
    pc_01, "PC-01", "prohibited-combination:PC-01" => {admission_host_independent: false};
    pc_02, "PC-02", "prohibited-combination:PC-02" => {host_trusting_device: true};
    pc_03, "PC-03", "prohibited-combination:PC-03" => {host_operated_plaintext: true};
    pc_04, "PC-04", "prohibited-combination:PC-04" => {witnesses_independent: false};
    pc_05, "PC-05", "prohibited-combination:PC-05" => {host_readable_disclosure: true};
    pc_06, "PC-06", "prohibited-combination:PC-06" => {clears_history_or_mark: true};
    pc_07, "PC-07", "prohibited-combination:PC-07" => {operator_raises_label: true};
    pc_08, "PC-08", "bound-violated:kt-max-staleness" => {host_confidential: false, bound_violated: true, bound_parameter: Some(Param::KtMaxStaleness)};
    pc_09, "PC-09", "bound-violated:capability-token-lifetime" => {capability_token_lifetime: Some(DurationMs::from_hours(25))};
    pc_10, "PC-10", "burn-conflicts-retention-floor" => {retention_floor: Some(DurationMs::from_hours(1)), trigger_may_fire_before_floor: true};
    pc_11, "PC-11", "prohibited-combination:PC-11" => {ack_or_request_trigger: true, infinite_retention_ceiling: true};
    pc_12, "PC-12", "burn-conflicts-acceptance-contract" => {acceptance_requires_reproducible_evidence: true, evidence_burns_before_dispute_close: true};
    pc_13, "PC-13", "unsupported-requirement" => {long_term_without_hybrid: true};
    pc_14, "PC-14", "prohibited-combination:PC-14" => {e3_ambiguous_retry: true};
    pc_15, "PC-15", "prohibited-combination:PC-15" => {journal_bare_argument_digest: true};
    pc_16, "PC-16", "journal-unavailable" => {attempt_acknowledged: true};
    pc_17, "PC-17", "journal-unavailable" => {authority_acknowledged_or_applied: true};
    pc_18, "PC-18", "prohibited-combination:PC-18" => {sequenced_write: true};
    pc_19, "PC-19", "prohibited-combination:PC-19" => {e1_claim: true, replicated_store: true};
    pc_20, "PC-20", "budget-unboundable" => {strict_budget: true, operation_cost_unboundable: true};
    pc_21, "PC-21", "prohibited-combination:PC-21" => {tier_c_interrupt: true};
    pc_22, "PC-22", "prohibited-combination:PC-22" => {sender_privacy_requested: true};
    pc_23, "PC-23", "prohibited-combination:PC-23" => {broker_extension_reads_sealed: true};
    pc_24, "PC-24", "quote-weakens-class" => {quote_header_weaker_than_target: true};
    pc_25, "PC-25", "quote-hidden: sync-required" => {rendering_quoted_excerpt: true};
    pc_26, "PC-26", "prohibited-combination:PC-26" => {adds_leaf: true};
    pc_27, "PC-27", "prohibited-combination:PC-27" => {direct_space_third_principal: true};
    pc_28, "PC-28", "prohibited-combination:PC-28" => {bridge_pair_described_direct: true};
    pc_29, "PC-29", "prohibited-combination:PC-29" => {mirror_on_direct_space: true};
    pc_30, "PC-30", "prohibited-combination:PC-30" => {consent_loosened_by_agent: true};
    pc_31, "PC-31", "prohibited-combination:PC-31" => {controller_set_change: true};
    pc_32, "PC-32", "prohibited-combination:PC-32" => {external_controller_or_recovery_statement: true, external_role_kt_fresh: true};
    pc_33, "PC-33", "policy-stale: sync required" => {stale_projection_export: true};
    pc_34, "PC-34", "prohibited-combination:PC-34" => {unopted_bridge_message: true};
    pc_35, "PC-35", "prohibited-combination:PC-35" => {declassification_overrides_author_policy: true};
    pc_36, "PC-36", "prohibited-combination:PC-36" => {notify_notice: true};
    pc_37, "PC-37", "prohibited-combination:PC-37" => {relay_sealed_email: true};
    pc_38, "PC-38", "prohibited-combination:PC-38" => {secret_value_in_output: true};
    pc_39, "PC-39", "prohibited-combination:PC-39" => {secret_metadata_in_bridge_or_notify: true};
    pc_40, "PC-40", "prohibited-combination:PC-40" => {managed_secret_derivative: true};
    pc_41, "PC-41", "unsupported-for-recipient" => {s2_delivery: true, s2_recipient_unsupported: true};
    pc_42, "PC-42", "secret-use-denied" => {secret_use: true};
    pc_43, "PC-43", "prohibited-combination:PC-43" => {secret_use_policy_present: true};
    pc_44, "PC-44", "prohibited-combination:PC-44" => {raw_crypto_on_agent_bytes: true};
    pc_45, "PC-45", "prohibited-combination:PC-45" => {contained_secret_use: true, contained_use_has_rate: false};
    pc_46, "PC-46", "prohibited-combination:PC-46" => {opaque_bound_use_claim: true};
    pc_47, "PC-47", "prohibited-combination:PC-47" => {counted_secret: true, secret_custodian_count: 2};
    pc_48, "PC-48", "prohibited-combination:PC-48" => {secret_value_cli_argument: true};
    pc_49, "PC-49", "prohibited-combination:PC-49" => {locator_content_or_excerpt: true};
    pc_50, "PC-50", "prohibited-combination:PC-50" => {listing: true};
    pc_51, "PC-51", "prohibited-combination:PC-51" => {private_unknown_responses_differ: true};
    pc_52, "PC-52", "ceremony-required" => {approving_join_request: true};
    pc_53, "PC-53", "prohibited-combination:PC-53" => {paste: true};
    pc_54, "PC-54", "prohibited-combination:PC-54" => {secret_in_url_query: true};
    pc_55, "PC-55", "prohibited-combination:PC-55" => {passphrase_only_host_stored_key: true};
    pc_56, "PC-56", "prohibited-combination:PC-56" => {broker_passphrase_authentication: true};
    pc_57, "PC-57", "prohibited-combination:PC-57" => {external_key_as_device_or_leaf: true};
    pc_58, "PC-58", "prohibited-combination:PC-58" => {identity_attestation_claim: true};
    pc_59, "PC-59", "prohibited-combination:PC-59" => {link_present: true};
    pc_60, "PC-60", "prohibited-combination:PC-60" => {snapshot_link: true, view_once_or_after_n_reads: true};
    pc_61, "PC-61", "prohibited-combination:PC-61" => {join_link_present: true};
    pc_62, "PC-62", "prohibited-combination:PC-62" => {broker_plaintext_link: true};
    pc_63, "PC-63", "prohibited-combination:PC-63" => {shortener_holds_secret: true};
    pc_64, "PC-64", "prohibited-combination:PC-64" => {get_consumes_link: true};
    pc_65, "PC-65", "prohibited-combination:PC-65" => {egress_webhook_or_bridge_export: true, view_once_or_after_n_reads: true};
    pc_66, "PC-66", "prohibited-combination:PC-66" => {bridge_identity_ceiling_right: true};
    pc_67, "PC-67", "ceremony-required" => {bridge_typed_operation: true};
    pc_68, "PC-68", "ceremony-required" => {ceremony_completed: true};
    pc_69, "PC-69", "capability-absent" => {elevated_platform_class_claim: true};
    pc_70, "PC-70", "prohibited-combination:PC-70" => {forwarder_holds_media_keys: true};
    pc_71, "PC-71", "prohibited-combination:PC-71" => {sealed_space_feed: true};
    pc_72, "PC-72", "prohibited-combination:PC-72" => {host_origin_presented_native: true};
    pc_73, "PC-73", "prohibited-combination:PC-73" => {broker_webhook_sealed_content: true};
    pc_74, "PC-74", "prohibited-combination:PC-74" => {inbound_webhook_typed_operation: true};
    pc_75, "PC-75", "prohibited-combination:PC-75" => {host_confidential_ingest: true};
    pc_76, "PC-76", "prohibited-combination:PC-76" => {destination_restricted_address: true};
    pc_77, "PC-77", "prohibited-combination:PC-77" => {retry_changes_payload_same_event: true};
    pc_78, "PC-78", "prohibited-combination:PC-78" => {mutable_reference_approved: true};
    pc_79, "PC-79", "prohibited-combination:PC-79" => {bundle_exceeds_parser_limits: true};
    pc_80, "PC-80", "journal-unavailable" => {no_journal_reachability: true};
    pc_81, "PC-81", "prohibited-combination:PC-81" => {template_present: true, consent_grants_right: true};
    pc_82, "PC-82", "prohibited-combination:PC-82" => {consent_grants_right: true};
    pc_83, "PC-83", "prohibited-combination:PC-83" => {user_password_server_checked_link: true};
}

#[test]
fn every_registered_rule_has_its_own_behavior_test() {
    assert_eq!(
        TESTED_RULES.iter().copied().collect::<BTreeSet<_>>(),
        combinations::PROHIBITED.iter().map(|r| r.id).collect()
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
        "LR-15" => shortener_attached: true, "LR-16" => opaque_backup: true,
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

#[test]
fn permitted_exceptions_do_not_trigger_prohibitions() {
    let facts = ConfigFacts {
        retention_floor: Some(DurationMs::from_hours(1)),
        trigger_may_fire_before_floor: true,
        hide_until_floor: true,
        ack_or_request_trigger: true,
        acceptance_requires_reproducible_evidence: true,
        e3_ambiguous_retry: true,
        e3_duplicate_tolerant: true,
        sequenced_write: true,
        sequencer_row_locked: true,
        e1_claim: true,
        replicated_store: true,
        synchronous_durability: true,
        strict_budget: true,
        rendering_quoted_excerpt: true,
        burn_feed_fresh: true,
        adds_leaf: true,
        invitee_join_consent: true,
        controller_set_change: true,
        unvetoed_objection_window: true,
        one_key_controller: true,
        one_key_takeover_label_shown: true,
        external_controller_or_recovery_statement: true,
        external_role_binding_live: true,
        external_role_kt_fresh: true,
        notify_notice: true,
        notify_ledger_intent: true,
        relay_sealed_email: true,
        relay_header_protection: true,
        secret_use: true,
        use_destination_and_form_named: true,
        key_adapter_domains: 1,
        decryption_adapter: true,
        decryption_cca_secure: true,
        decryption_errors_indistinguishable: true,
        opaque_bound_use_claim: true,
        adapter_reviewed: true,
        reflection_declaration_reviewed: true,
        counted_secret: true,
        secret_custodian_count: 2,
        explicit_budget_slices: true,
        listing: true,
        list_right: true,
        approving_join_request: true,
        short_code_compared: true,
        paste: true,
        paste_creator_present: true,
        identity_attestation_claim: true,
        attestation_both_directions: true,
        snapshot_link: true,
        bridge_typed_operation: true,
        bridge_operation_confirmed: true,
        ceremony_completed: true,
        conforming_ceremony_client: true,
        elevated_platform_class_claim: true,
        platform_construction_listed: true,
        destination_restricted_address: true,
        operator_authorized_internal_destination: true,
        e2_e3_or_secret_use: true,
        template_present: true,
        ..neutral()
    };
    assert!(validate(&facts).prohibited.is_empty());
    assert!(combinations::reject(&facts).is_ok());
    assert!(
        combinations::reject(&ConfigFacts {
            explicit_budget_slices: false,
            sequenced_secret_budget: true,
            controller_change_threshold_met: true,
            unvetoed_objection_window: false,
            ..facts
        })
        .is_ok()
    );
}

#[test]
fn disjunctive_clauses_and_shared_bound_refusals_are_not_skipped() {
    macro_rules! clauses {
        ($($id:literal => {$($field:ident: $value:expr),*});* $(;)?) => {
            $(assert!(validate(&ConfigFacts { $($field: $value,)* ..neutral() }).prohibited.iter().any(|v| v.id.as_str() == $id), $id);)*
        }
    }
    clauses! {
        "PC-04" => {bound_violated: true};
        "PC-15" => {journal_argument_value: true};
        "PC-18" => {sequenced_write: true, sequencer_row_locked: true, decision_from_cached_state: true};
        "PC-27" => {direct_space_gateway: true};
        "PC-27" => {direct_space_unlocked: true};
        "PC-28" => {bridged_pair_second_bridge: true};
        "PC-28" => {bridged_pair_other_principal: true};
        "PC-29" => {mirror_or_relay_on_solo_space: true};
        "PC-31" => {one_key_controller: true};
        "PC-32" => {external_controller_or_recovery_statement: true, external_role_binding_live: true};
        "PC-32" => {external_controller_or_recovery_statement: true, external_role_kt_fresh: true};
        "PC-32" => {external_controller_or_recovery_statement: true, external_role_binding_live: true, external_role_kt_fresh: true, external_statement_uses_signer_time: true};
        "PC-36" => {notify_notice: true, notify_ledger_intent: true, notify_extra_fields: true};
        "PC-36" => {notify_notice: true, notify_ledger_intent: true, notify_foreign_string: true};
        "PC-36" => {notify_for_other_principal: true};
        "PC-37" => {relay_e2e_claim_without_bridge: true};
        "PC-42" => {relay_widens_policy: true};
        "PC-42" => {relay_adds_contained_use: true};
        "PC-44" => {key_adapter_domains: 2};
        "PC-44" => {decryption_adapter: true, decryption_errors_indistinguishable: true};
        "PC-44" => {decryption_adapter: true, decryption_cca_secure: true};
        "PC-46" => {opaque_bound_use_claim: true, adapter_reviewed: true};
        "PC-46" => {opaque_bound_use_claim: true, reflection_declaration_reviewed: true};
        "PC-47" => {partitioned_allowance_copied: true};
        "PC-47" => {partitioned_slice_in_backup: true};
        "PC-48" => {secret_creation_via_endpoint: true};
        "PC-49" => {locator_authority: true};
        "PC-49" => {locator_resolution_operation: true};
        "PC-50" => {listing: true, list_right: true, listing_is_side_effect: true};
        "PC-54" => {credential_in_url_path: true};
        "PC-55" => {passphrase_outside_identity_layer: true};
        "PC-56" => {non_opaque_passphrase_verifier: true};
        "PC-60" => {snapshot_link: true, snapshot_of_secret: true};
        "PC-63" => {shortened_ticket: true};
        "PC-64" => {link_fetch_operation: true};
        "PC-66" => {bridge_identity_approval_vote: true};
        "PC-66" => {bridge_identity_controller: true};
        "PC-68" => {ceremony_claimed_without_completion: true};
        "PC-75" => {host_terminated_ingest: true};
        "PC-79" => {bundle_rolls_back_high_water: true};
        "PC-80" => {e2_e3_or_secret_use: true, authority_stale: true};
        "PC-81" => {template_present: true, bound_violated: true};
    }
    let bound = ConfigFacts {
        bound_violated: true,
        bound_parameter: Some(Param::KtMaxStaleness),
        ..neutral()
    };
    assert_eq!(
        combinations::reject(&bound)
            .unwrap_err()
            .outcome
            .to_string(),
        "bound-violated:kt-max-staleness"
    );
    let stale = ConfigFacts {
        e2_e3_or_secret_use: true,
        authority_stale: true,
        ..neutral()
    };
    assert_eq!(
        combinations::reject(&stale)
            .unwrap_err()
            .outcome
            .to_string(),
        "policy-input-stale"
    );
}

#[test]
fn specific_combination_outcomes_leave_other_clauses_generic() {
    let stale_authority = ConfigFacts {
        external_controller_or_recovery_statement: true,
        external_role_binding_live: true,
        external_role_kt_fresh: false,
        ..neutral()
    };
    assert_eq!(
        validate(&stale_authority)
            .prohibited
            .iter()
            .find(|violation| violation.id.as_str() == "PC-32")
            .unwrap()
            .outcome
            .to_string(),
        "policy-input-stale"
    );

    let missing_binding = ConfigFacts {
        external_controller_or_recovery_statement: true,
        external_role_kt_fresh: true,
        ..neutral()
    };
    assert_eq!(
        validate(&missing_binding)
            .prohibited
            .iter()
            .find(|violation| violation.id.as_str() == "PC-32")
            .unwrap()
            .outcome
            .to_string(),
        "prohibited-combination:PC-32"
    );

    let rollback = ConfigFacts {
        bundle_rolls_back_high_water: true,
        ..neutral()
    };
    assert_eq!(
        validate(&rollback)
            .prohibited
            .iter()
            .find(|violation| violation.id.as_str() == "PC-79")
            .unwrap()
            .outcome
            .to_string(),
        "bundle-stale"
    );

    let parser_limit = ConfigFacts {
        bundle_exceeds_parser_limits: true,
        ..neutral()
    };
    assert_eq!(
        validate(&parser_limit)
            .prohibited
            .iter()
            .find(|violation| violation.id.as_str() == "PC-79")
            .unwrap()
            .outcome
            .to_string(),
        "prohibited-combination:PC-79"
    );
}

#[test]
fn pc80_stale_authority_without_an_effect_is_allowed() {
    let facts = ConfigFacts {
        authority_stale: true,
        ..neutral()
    };
    assert!(
        validate(&facts)
            .prohibited
            .iter()
            .all(|violation| violation.id.as_str() != "PC-80")
    );
}

#[test]
fn pc75_and_pc52_only_apply_to_host_confidential_spaces() {
    let ingest = ConfigFacts {
        host_confidential: false,
        host_terminated_ingest: true,
        ..neutral()
    };
    assert!(
        validate(&ingest)
            .prohibited
            .iter()
            .all(|violation| violation.id.as_str() != "PC-75")
    );

    let join = ConfigFacts {
        host_confidential: false,
        approving_join_request: true,
        ..neutral()
    };
    assert!(
        validate(&join)
            .prohibited
            .iter()
            .all(|violation| violation.id.as_str() != "PC-52")
    );
}

#[test]
fn pc10_zero_retention_floor_is_not_a_conflict() {
    let facts = ConfigFacts {
        retention_floor: Some(DurationMs::ZERO),
        trigger_may_fire_before_floor: true,
        ..neutral()
    };
    assert!(
        validate(&facts)
            .prohibited
            .iter()
            .all(|violation| violation.id.as_str() != "PC-10")
    );
}

#[test]
fn controller_separation_is_independent_of_secret_custody() {
    for (cc3, sc3) in [(true, false), (false, true), (true, true)] {
        let facts = ConfigFacts {
            controller_unseparated: cc3,
            s2_recipient_unsupported: sc3,
            s2_delivery: true,
            ..neutral()
        };
        let report = validate(&facts);
        assert_eq!(
            report.prohibited.iter().any(|v| v.id.as_str() == "PC-41"),
            sc3
        );
        let reason = &report
            .reductions
            .iter()
            .find(|r| r.id.as_str() == "LR-19")
            .unwrap()
            .description;
        assert_eq!(reason.contains("CC-3"), cc3);
        assert_eq!(reason.contains("SC-3"), sc3);
        assert_eq!(reason.contains("S2"), sc3);
    }
}
