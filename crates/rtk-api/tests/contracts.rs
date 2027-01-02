use std::collections::BTreeSet;

use rtk_api::{Operation, OperationId, Request, dto::*, operation, operations, ops, outcomes};
use rtk_types::{Outcome, ProposalId, SpaceId};
use serde_json::json;

#[test]
fn published_registry_is_unique_and_excludes_forbidden_primitives() {
    let mut ids = BTreeSet::new();
    let mut schemas = BTreeSet::new();
    for spec in operations() {
        assert!(ids.insert(spec.id));
        assert!(schemas.insert(spec.schema_id()));
        assert_eq!(spec.id.to_string().parse::<OperationId>().unwrap(), spec.id);
        assert_eq!(operation(spec.id.as_str()).unwrap().id, spec.id);
    }
    assert_eq!(ids.len(), OperationId::ALL.len());
    // Inspect what is actually published, including MCP names and capability IDs.
    let names = operations()
        .iter()
        .map(|s| s.id.to_string())
        .chain(rtk_api::mcp_tools().into_iter().map(|t| t.name))
        .chain(operations().iter().map(|s| s.schema_id().to_string()))
        .chain(rtk_types::capabilities::all().map(|c| c.id().to_owned()));
    for name in names {
        let words: Vec<_> = name.split(['.', '_', '/', '-']).collect();
        for forbidden in ["presence", "typing", "crdt", "anonymous", "currency"] {
            assert!(
                !words.contains(&forbidden),
                "excluded primitive exposed by {name}"
            );
        }
        if name.contains("search") {
            let search_name = name.strip_prefix("cli.json.").unwrap_or(&name);
            assert!(
                search_name.starts_with("message")
                    || search_name.starts_with("directory")
                    // The posts of a transparent space (PRD §6.2, §6.10).
                    || words.ends_with(&["space", "search"])
                    || search_name == "space.search/1"
                    || name == "local-search",
                "people search: {name}"
            );
        }
        for verb in ["sign", "mac", "decrypt"] {
            assert!(!words.contains(&verb), "raw secret oracle: {name}");
        }
        assert!(
            !(words.contains(&"sealed") && words.contains(&"sender")),
            "sealed sender exposed by {name}"
        );
    }
}

#[test]
fn exit_table_is_total_unambiguous_and_round_trips() {
    let validator =
        jsonschema::validator_for(&serde_json::to_value(outcomes::schema()).unwrap()).unwrap();
    let mut spellings = BTreeSet::new();
    for (outcome, code) in outcomes::exit_code_table() {
        assert_eq!(outcomes::exit_code(&outcome), code);
        assert!(spellings.insert(outcome.to_string()));
        assert_eq!(outcome.to_string().parse::<Outcome>().unwrap(), outcome);
        assert!(validator.is_valid(&json!(outcome)));
    }
    // Outcome is non_exhaustive and exports no variant catalogue. Pin the owner source's
    // declaration, independently of this crate's samples, so added variants fail this test.
    let owner = include_str!("../../rtk-types/src/outcome.rs");
    let declaration = owner
        .split("pub enum Outcome {")
        .nth(1)
        .unwrap()
        .split("const BOUND_VIOLATED")
        .next()
        .unwrap();
    let variants = declaration
        .lines()
        .filter(|line| {
            let line = line.trim();
            line.chars().next().is_some_and(char::is_uppercase)
                && (line.contains("=>") || line.contains(" {"))
        })
        .count();
    let covered: std::collections::HashSet<_> = outcomes::samples()
        .iter()
        .map(std::mem::discriminant)
        .collect();
    assert_eq!(
        covered.len(),
        variants,
        "new native Outcome variant needs a code and sample"
    );
    for line in declaration.lines().filter(|line| line.contains("=>")) {
        let spelling = line.split('"').nth(1).unwrap();
        assert!(
            spellings.contains(spelling),
            "missing native outcome {spelling}"
        );
    }
    for unknown in [
        Outcome::Unknown,
        Outcome::TimedOut,
        Outcome::OutcomeUnknown { reason: None },
        Outcome::ViewConsumedUnconfirmed,
    ] {
        assert_eq!(outcomes::exit_code(&unknown), 6);
    }
}

#[test]
fn dto_round_trip_preserves_native_ids_and_ceremony() {
    let request = SpaceRequest {
        space: SpaceId::from_bytes([17; 16]),
    };
    let bytes = serde_json::to_vec(&request).unwrap();
    let Request::SpaceGet(decoded) = ops::SpaceGet::spec().decode_request(&bytes).unwrap() else {
        panic!("wrong dispatch variant")
    };
    assert_eq!(decoded, request);
    let proposal = ProposalId::from_bytes([23; 16]);
    let response = ops::Confirm::response(Reply::ceremony(proposal)).unwrap();
    let encoded = serde_json::to_vec(&response).unwrap();
    assert_eq!(
        serde_json::from_slice::<Response<Committed>>(&encoded).unwrap(),
        response
    );
    ops::Confirm::spec().validate_response(&encoded).unwrap();
    assert_eq!(response.reply.exit_code(), 7);
    assert_eq!(response.reply.outcome(), Some(&Outcome::CeremonyRequired));
    assert!(Reply::<Empty>::refused(Outcome::CeremonyRequired).is_err());
}

#[test]
fn malformed_or_mismatched_contracts_are_rejected() {
    assert!(
        ops::SpaceGet::spec()
            .decode_request(br#"{"space":"not-an-id"}"#)
            .is_err()
    );
    let mut request = serde_json::to_value(SpaceRequest {
        space: SpaceId::from_bytes([0; 16]),
    })
    .unwrap();
    request["unexpected"] = json!(true);
    assert!(
        ops::SpaceGet::spec()
            .decode_request(&serde_json::to_vec(&request).unwrap())
            .is_err()
    );
    assert!(Request::from_json(br#"{"operation":"people.search","arguments":{}}"#).is_err());
    let mut response = serde_json::to_value(
        ops::DaemonStop::response(Reply::refused(Outcome::PolicyDenied).unwrap()).unwrap(),
    )
    .unwrap();
    response["schema"] = json!("cli.json.inbox");
    assert!(
        ops::DaemonStop::spec()
            .validate_response(&serde_json::to_vec(&response).unwrap())
            .is_err()
    );
    assert!(ops::Pair::response(Reply::Completed { result: Empty {} }).is_err());
    let refused = ops::Pair::response(Reply::Reported {
        outcome: Outcome::CapabilityAbsent,
        result: None,
        proposal_id: None,
        retry_after: None,
        reason: Some("no-vetting-record:cpace".into()),
    })
    .unwrap();
    ops::Pair::spec()
        .validate_response(&serde_json::to_vec(&refused).unwrap())
        .unwrap();
}

#[test]
fn page_bounds_and_view_once_unknown_are_part_of_the_contract() {
    for limit in [0, MAX_PAGE_ITEMS + 1] {
        assert!(
            ops::SpaceList::spec()
                .decode_request(
                    &serde_json::to_vec(&PageRequest {
                        limit,
                        ..PageRequest::default()
                    })
                    .unwrap()
                )
                .is_err()
        );
    }
    assert!(ops::MessageRead::spec().allows(&Outcome::ViewConsumedUnconfirmed));
}

#[test]
fn read_operations_can_report_transport_uncertainty_without_rewriting_it() {
    for spec in operations().iter().filter(|s| s.read_only()) {
        for outcome in [Outcome::TimedOut, Outcome::OutcomeUnknown { reason: None }] {
            assert!(spec.allows(&outcome), "{} must preserve {outcome}", spec.id);
        }
    }
}

#[test]
fn parameterized_outcome_schemas_accept_every_registered_capability_and_short_segments() {
    let schema = serde_json::to_value(outcomes::schema()).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    let mut ids: Vec<_> = rtk_types::capabilities::all()
        .map(|c| c.capability_id())
        .collect();
    ids.extend(
        ["a", "a.b", "a./b", &format!("a{}z", ".b".repeat(63))]
            .into_iter()
            .map(|s| s.parse::<rtk_types::CapabilityId>().unwrap()),
    );
    for id in ids {
        for outcome in [
            Outcome::UnsupportedRequirement { id: id.clone() },
            Outcome::CapabilityWithdrawn { id },
        ] {
            assert!(validator.is_valid(&json!(outcome)), "{outcome}");
        }
    }
}

#[test]
fn template_preview_carries_the_full_existing_signed_policy_document() {
    let document = rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Team);
    let value = json!({
        "id":"template.team", "description":"Team", "confidentiality":"sealed", "discoverability":"private", "required_capabilities":[],
        "document":Rce::new(&document).unwrap(), "publisher":{"by":"program"}
    });
    let dto: TemplateView = serde_json::from_value(value.clone()).unwrap();
    let reply = Reply::refused(Outcome::SignatureInvalid).unwrap();
    ops::TemplateGet::response(reply).unwrap();
    assert_eq!(serde_json::to_value(dto).unwrap(), value);
}

#[test]
fn inapplicable_outcomes_are_rejected_by_constructor_and_decoder() {
    let reply = Reply::<InboxPage>::refused(Outcome::SecretBudgetExhausted).unwrap();
    assert!(ops::Inbox::response(reply.clone()).is_err());
    let response = Response {
        operation: OperationId::Inbox,
        schema: ops::Inbox::spec().schema_id(),
        reply,
    };
    assert!(serde_json::to_vec(&response).is_err());
    assert_eq!(ops::Inbox::spec().schema_id().as_str(), "cli.json.inbox/9");
}

#[test]
fn secret_use_reports_budget_and_rate_refusals_under_revision_four() {
    let spec = ops::SecretUse::spec();
    for outcome in [
        Outcome::BudgetDenied,
        Outcome::BudgetUnboundable,
        Outcome::SecretUseDenied {
            reason: Some(rtk_types::SecretUseDeniedReason::RateLimit),
        },
    ] {
        let response = ops::SecretUse::response(Reply::refused(outcome).unwrap()).unwrap();
        let mut wire = serde_json::to_value(response).unwrap();
        assert_eq!(wire["schema"], "cli.json.secret.use/4");
        spec.validate_response(&serde_json::to_vec(&wire).unwrap())
            .unwrap();
        wire["schema"] = json!("cli.json.secret.use/3");
        assert!(
            spec.validate_response(&serde_json::to_vec(&wire).unwrap())
                .is_err()
        );
    }
}

#[test]
fn revocation_report_lists_pending_and_irreversible_suspect_actions() {
    let value = json!({
        "stopped_immediately":["new grants"], "outstanding_tokens_until":5000,
        "stops_at_expiry":["existing read grant"], "suspect_range_actions":["approved deployment before revocation"],
        "readable_epochs":[], "custodian_held_secrets":[], "contained_use_secrets":[], "disclosures":[], "advice":["Rotate at source"]
    });
    let report: RevocationTrace = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(report).unwrap(), value);
}

fn json_trees() -> impl proptest::strategy::Strategy<Value = serde_json::Value> {
    use proptest::prelude::*;
    use serde_json::Value;
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<u64>().prop_map(|value| json!(value)),
        any::<i64>().prop_map(|value| json!(value)),
        any::<f64>().prop_map(|value| json!(value)),
        ".{0,32}".prop_map(Value::String),
    ];
    leaf.prop_recursive(4, 64, 8, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..8).prop_map(Value::Array),
            proptest::collection::btree_map(".{0,16}", inner, 0..8)
                .prop_map(|fields| Value::Object(fields.into_iter().collect())),
        ]
    })
}

proptest::proptest! {
    #[test]
    fn untrusted_request_parser_is_total(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..4096)) {
        let _ = Request::from_json(&bytes);
        let _ = ops::SecretPut::spec().decode_request(&bytes);
    }

    #[test]
    fn json_shaped_request_parsers_are_total_and_agree(tree in json_trees()) {
        use rtk_types::HasOutcome;
        for (id, shaped) in [
            (OperationId::SecretPut, json!({"metadata":{"policy":{"q_l":tree}}})),
            (OperationId::SecretRelay, json!({"relay":{"narrowing":{"q_l":tree}}})),
            (OperationId::Preflight, json!({"action":{"operation":"secret.put","arguments":{"metadata":{"policy":{"q_l":tree}}}}})),
            (OperationId::BundleImport, json!({"uploads":tree})),
        ] {
            // Exercise both arbitrary JSON and the nested shapes reached by bound recovery.
            for args in [&tree, &shaped] {
                let direct = id.spec().decode_request(&serde_json::to_vec(args).unwrap());
                let envelope = serde_json::to_vec(&json!({"operation":id,"arguments":args})).unwrap();
                let dispatched = Request::from_json(&envelope);
                proptest::prop_assert_eq!(
                    direct.map_err(|error| error.outcome()),
                    dispatched.map_err(|error| error.outcome())
                );
            }
        }
    }
}

#[test]
fn declarations_waiting_for_sequence_can_report_the_durable_queue() {
    for operation in [
        OperationId::EgressPublish,
        OperationId::EgressRefresh,
        OperationId::AdmissionReattest,
    ] {
        let spec = operation.spec();
        let body = json!({
            "operation": operation,
            "schema": spec.schema_id(),
            "reply": {
                "status": "reported",
                "outcome": "durably-queued",
                "result": null,
                "proposal_id": null,
                "retry_after": null,
                "reason": null
            }
        });
        spec.validate_response(&serde_json::to_vec(&body).unwrap())
            .unwrap();
    }
    assert!(!ops::EgressPrepareJoin::spec().allows(&Outcome::DurablyQueued));
}

#[test]
fn serialization_enforces_outcomes_and_mandatory_details() {
    for outcome in [
        Outcome::CeremonyRequired,
        Outcome::Overloaded,
        Outcome::TargetBurned,
    ] {
        let response = Response::<Empty> {
            operation: OperationId::DaemonStatus,
            schema: ops::DaemonStatus::spec().schema_id(),
            reply: Reply::Reported {
                outcome,
                result: None,
                proposal_id: None,
                retry_after: None,
                reason: None,
            },
        };
        assert!(serde_json::to_vec(&response).is_err());
    }
    for id in [
        OperationId::DaemonStatus,
        OperationId::TemplateList,
        OperationId::GatewayStatus,
    ] {
        for outcome in [
            Outcome::ViewConsumedUnconfirmed,
            Outcome::TargetBurned,
            Outcome::DecryptFailed,
        ] {
            assert!(!id.spec().allows(&outcome), "{id}: {outcome}");
        }
    }
    for id in [
        OperationId::Ack,
        OperationId::ThreadCreate,
        OperationId::StateWrite,
        OperationId::Andon,
    ] {
        assert!(id.spec().allows(&Outcome::DurablyQueued), "{id}");
    }
    for id in [
        OperationId::StateWrite,
        OperationId::SpaceUpdate,
        OperationId::SpaceRemove,
        OperationId::SpaceAutoAdmit,
        OperationId::DirectoryList,
        OperationId::DirectoryEdit,
        OperationId::DirectoryUnlist,
    ] {
        assert!(id.spec().allows(&Outcome::EpochStale), "{id}");
    }
}

#[test]
fn calls_are_executor_decisions_and_pair_arguments_reach_the_build_refusal() {
    for spec in operations()
        .iter()
        .filter(|s| s.id.as_str().starts_with("call."))
    {
        assert!(
            spec.build_refusal().is_none(),
            "{} must reach the executor",
            spec.id
        );
        assert!(spec.allows(&Outcome::CapabilityAbsent));
        assert!(spec.allows(&Outcome::PolicyDenied));
    }
    assert!(
        ops::Pair::spec()
            .decode_request(br#"{"code":"123-456"}"#)
            .is_ok()
    );
}

#[test]
fn schema_ids_have_revisions_and_collections_accept_pages() {
    for spec in operations() {
        assert!(
            spec.schema_id()
                .as_str()
                .ends_with(&format!("/{}", spec.schema_revision)),
            "{}",
            spec.id
        );
    }
    for id in [
        OperationId::TemplateList,
        OperationId::DeviceList,
        OperationId::KeyList,
    ] {
        assert!(
            id.spec().request_schema()["properties"]
                .get("limit")
                .is_some(),
            "{id}"
        );
    }
}

/// PRD §4.2/§22.8: a canonical artifact retains its typed unsupported-version refusal.
#[test]
fn canonical_artifacts_preserve_record_version_refusals() {
    use rtk_types::{HasOutcome, Outcome};
    let unsupported = rtk_codec::to_vec(&(0u32, 0u8)).unwrap();
    let error =
        rtk_api::dto::Rce::<rtk_labels::inventory::OrgEgressAttestation>::from_bytes(unsupported)
            .unwrap_err();
    assert_eq!(error.outcome(), Outcome::CapabilityAbsent);
}

#[test]
fn join_preserves_an_unlisted_ticket_origin_refusal() {
    assert!(
        rtk_api::OperationId::Join
            .spec()
            .allows(&rtk_types::Outcome::TargetMismatch)
    );
}

#[test]
fn resolving_a_handle_reports_a_name_whose_proof_fails() {
    assert!(
        rtk_api::OperationId::HandleResolve
            .spec()
            .allows(&rtk_types::Outcome::SignatureInvalid)
    );
}

#[test]
fn secret_operations_preserve_publication_and_effect_outcomes() {
    use OperationId::*;
    for (outcome, ids) in [
        (
            Outcome::DurablyQueued,
            &[SecretPut, SecretRelay, SecretReveal, SecretBackup][..],
        ),
        (Outcome::DecryptFailed, &[SecretPut, Confirm, Run]),
        (Outcome::SignatureInvalid, &[SecretList, CustodianGet]),
    ] {
        for id in ids {
            assert!(id.spec().allows(&outcome), "{id}: {outcome}");
        }
    }
    for id in [SecretPut, Confirm, SecretBackup] {
        for outcome in [
            Outcome::TargetBurned,
            Outcome::TargetMismatch,
            Outcome::BudgetDenied,
        ] {
            assert!(id.spec().allows(&outcome), "{id}: {outcome}");
        }
    }
}

#[test]
fn confirm_reports_an_unsupported_secret_recipient() {
    assert!(
        rtk_api::OperationId::Confirm
            .spec()
            .allows(&rtk_types::Outcome::UnsupportedForRecipient)
    );
}

#[test]
fn decoder_locates_bad_arguments_without_printing_values() {
    let spec = ops::MessageSearch::spec();
    assert_eq!(
        spec.invalid_argument_path(br#"{"query":"q","page":{"limit":2,"limit\u0060old":3}}"#)
            .as_deref(),
        Some("/page/limit`old")
    );
    assert_eq!(
        spec.invalid_argument_path(br#"{"query":"q","page":{"~/`, expected bad":3}}"#)
            .as_deref(),
        Some("/page/~0~1`, expected bad")
    );
    assert_eq!(
        spec.invalid_argument_path(br#"{"query":"q","page":{"old":1,"limit":2,"old":3}}"#)
            .as_deref(),
        Some("/page/old")
    );
    for bytes in [
        br#"{"query":"q","page":{"limit":"private"}}"#.as_slice(),
        b"{\n  \"query\":\"q\",\n  \"page\":{}\n}",
        br#"{"query":"q","page":{"limit":257  }}"#,
        br#"{"query":"q","page":{"limit":"bad"},"page":{"limit":2}}"#,
    ] {
        assert_eq!(
            spec.invalid_argument_path(bytes).as_deref(),
            Some("/page/limit"),
            "input {bytes:?}"
        );
    }
}
