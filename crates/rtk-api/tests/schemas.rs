use rtk_api::{Operation, dto::*, mcp_tools, openapi, operations, ops};
use rtk_types::{Outcome, SpaceId};
use serde_json::{Value, json};
use std::{collections::BTreeSet, path::Path};

fn golden(name: &str, value: &impl serde::Serialize) {
    let actual = serde_json::to_value(value).unwrap();
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(name);
    if std::env::var_os("RTK_BLESS_GOLDEN").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, serde_json::to_string_pretty(value).unwrap() + "\n").unwrap();
    }
    assert!(
        std::fs::read(&path).is_ok_and(|expected| {
            serde_json::from_slice::<Value>(&expected).is_ok_and(|expected| expected == actual)
        }),
        "schema changed: {} (new semantics require a new capability ID)",
        path.display()
    );
}

#[test]
fn openapi_and_mcp_golden() {
    golden("openapi.json", &openapi());
    golden("mcp.json", &mcp_tools());
    golden("exit-codes.json", &rtk_api::outcomes::exit_code_table());
    assert_eq!(openapi(), openapi());
    assert_eq!(mcp_tools(), mcp_tools());
}

#[test]
fn recovery_reports_an_incomplete_spend_register() {
    let spec = ops::SpaceRecover::spec();
    let response = json!({"operation": "space.recover", "schema": spec.schema_id(), "reply": {
        "status": "reported", "outcome": "secret-budget-unreachable", "result": null,
        "proposal_id": null, "retry_after": null, "reason": null
    }});
    assert!(spec.allows(&Outcome::SecretBudgetUnreachable));
    spec.validate_response(&serde_json::to_vec(&response).unwrap())
        .unwrap();
}

#[test]
fn carried_secret_answers_preserve_source_and_policy_refusals() {
    let spec = ops::SecurityAnswer::spec();
    for outcome in [
        Outcome::TargetBurned,
        Outcome::BurnedBeforeDelivery,
        Outcome::UnsupportedForRecipient,
        Outcome::SecretUseDenied { reason: None },
    ] {
        let reply = ops::SecurityAnswer::response(Reply::refused(outcome).unwrap()).unwrap();
        spec.validate_response(&serde_json::to_vec(&reply).unwrap())
            .unwrap();
    }
}

#[test]
fn managed_derivatives_and_reservations_keep_source_refusals_typed() {
    // PRD §6.6, §8.8 and §14.3: a source read/burn refusal must survive API encoding.
    for id in [
        "space.fork",
        "message.cross-post",
        "message.derived",
        "summarize",
        "message.lineage",
        "budget.apply",
        "request.submit",
    ] {
        let spec = rtk_api::operation(id).unwrap();
        let outcomes = if id == "request.submit" {
            vec![Outcome::TargetMismatch]
        } else {
            vec![
                Outcome::TargetBurned,
                Outcome::NotVisible,
                Outcome::TargetMismatch,
            ]
        };
        for outcome in outcomes {
            let response = json!({"operation": id, "schema": spec.schema_id(), "reply": {
                "status": "reported", "outcome": outcome, "result": null,
                "proposal_id": null, "retry_after": null, "reason": null
            }});
            assert!(spec.allows(&outcome), "{id}: {outcome}");
            spec.validate_response(&serde_json::to_vec(&response).unwrap())
                .unwrap();
            assert!(
                jsonschema::validator_for(&spec.response_schema())
                    .unwrap()
                    .is_valid(&response)
            );
        }
    }
}

#[test]
fn every_operation_has_the_same_http_mcp_and_json_contract() {
    let api = openapi();
    let tools = mcp_tools();
    assert_eq!(api["openapi"], "3.1.0");
    assert_eq!(
        api["paths"].as_object().unwrap().len(),
        operations().len() + 1
    );
    assert_eq!(tools.len(), operations().len());
    let mut names = BTreeSet::new();
    for spec in operations() {
        let tool = tools.iter().find(|t| t.name == spec.mcp_name()).unwrap();
        assert_eq!(rtk_api::operation_for_tool(&tool.name).unwrap().id, spec.id);
        assert!(names.insert(tool.name.clone()));
        assert_eq!(tool.input_schema, spec.request_schema());
        jsonschema::validator_for(&tool.input_schema).unwrap();
        let route = &api["paths"][spec.path()]["post"];
        assert_eq!(route["operationId"], spec.id.as_str());
        assert_eq!(route["x-rtk-json-capability"], json!(spec.schema_id()));
        let mime = if spec.streaming {
            "text/event-stream"
        } else {
            "application/json"
        };
        assert!(route["responses"]["200"]["content"].get(mime).is_some());
        let validator = jsonschema::validator_for(&spec.response_schema()).unwrap();
        // Every documented refusal must be representable on every surface.
        for outcome in rtk_api::outcomes::samples()
            .into_iter()
            .filter(|o| spec.allows(o))
        {
            let envelope = json!({"operation":spec.id, "schema":spec.schema_id(), "reply":{
                "status":"reported", "outcome":outcome, "result":null,
                "proposal_id": if outcome == Outcome::CeremonyRequired { json!(rtk_types::ProposalId::from_bytes([1;16])) } else { Value::Null },
                "reason": spec.build_refusal_reason(),
                "retry_after": if outcome == Outcome::Overloaded { json!(1000) } else { Value::Null }
            }});
            assert!(validator.is_valid(&envelope), "{}: {}", spec.id, outcome);
            spec.validate_response(&serde_json::to_vec(&envelope).unwrap())
                .unwrap();
        }
    }
}

#[test]
fn schemas_match_real_dtos_and_reject_wrong_ids_or_ceremony() {
    let request = SpaceRequest {
        space: SpaceId::from_bytes([42; 16]),
    };
    let validator = jsonschema::validator_for(&ops::SpaceGet::spec().request_schema()).unwrap();
    assert!(validator.is_valid(&json!(request)));
    assert!(!validator.is_valid(&json!({"space":"sp:invalid"})));
    let spec = ops::Confirm::spec();
    let validator = jsonschema::validator_for(&spec.response_schema()).unwrap();
    let mut reply = json!({"operation":spec.id,"schema":spec.schema_id(),"reply":{"status":"reported","outcome":"ceremony-required","result":null,"proposal_id":null,"retry_after":null}});
    assert!(!validator.is_valid(&reply));
    reply["reply"]["proposal_id"] = json!(rtk_types::ProposalId::from_bytes([3; 16]));
    assert!(validator.is_valid(&reply));
    reply["operation"] = json!("inbox");
    assert!(!validator.is_valid(&reply));
}

fn check_integer_bounds(node: &Value) {
    match node {
        Value::Object(map) => {
            let kind = &node["type"];
            if kind == "integer"
                || kind
                    .as_array()
                    .is_some_and(|types| types.iter().any(|t| t == "integer"))
            {
                assert!(
                    node["minimum"].is_number() && node["maximum"].is_number(),
                    "{node}"
                );
            }
            map.values().for_each(check_integer_bounds);
        }
        Value::Array(values) => values.iter().for_each(check_integer_bounds),
        _ => {}
    }
}

#[test]
fn integer_bounds_cover_responses_and_native_retention_durations() {
    let api = openapi();
    let tools = mcp_tools();
    check_integer_bounds(&api);
    for tool in &tools {
        check_integer_bounds(&tool.input_schema);
    }
    let beyond_u64: Value = serde_json::from_str("18446744073709551616").unwrap();
    for spec in operations() {
        check_integer_bounds(&spec.request_schema());
        check_integer_bounds(&spec.response_schema());
        let mime = if spec.streaming {
            "text/event-stream"
        } else {
            "application/json"
        };
        let content = &api["paths"][spec.path()]["post"]["responses"]["200"]["content"][mime];
        let mut http = content[if spec.streaming {
            "x-rtk-event-schema"
        } else {
            "schema"
        }]
        .clone();
        http["components"] = api["components"].clone();
        let schemas = [spec.response_schema(), http];
        let validators: Vec<_> = schemas
            .iter()
            .map(|schema| jsonschema::validator_for(schema).unwrap())
            .collect();
        for (retry_after, valid) in [(json!(u64::MAX), true), (beyond_u64.clone(), false)] {
            let reply = json!({"operation":spec.id,"schema":spec.schema_id(),"reply":{
                "status":"reported","outcome":spec.build_refusal().unwrap_or(Outcome::Overloaded),
                "result":null,"proposal_id":null,"reason":spec.build_refusal_reason(),"retry_after":retry_after
            }});
            assert_eq!(
                spec.validate_response(&serde_json::to_vec(&reply).unwrap())
                    .is_ok(),
                valid,
                "{}",
                spec.id
            );
            for validator in &validators {
                assert_eq!(validator.is_valid(&reply), valid, "{}: {reply}", spec.id);
            }
        }
    }
    let spec = ops::SpaceCreate::spec();
    let mut request = corpus::requests()["space.create"].clone();
    let mut http = api["paths"][spec.path()]["post"]["requestBody"]["content"]["application/json"]
        ["schema"]
        .clone();
    http["components"] = api["components"].clone();
    let mcp = tools
        .iter()
        .find(|tool| tool.name == spec.mcp_name())
        .unwrap()
        .input_schema
        .clone();
    for schema in [spec.request_schema(), http, mcp] {
        let validator = jsonschema::validator_for(&schema).unwrap();
        for (retention, valid) in [
            (json!({"floor":u64::MAX,"ceiling":null}), true),
            (json!({"floor":0,"ceiling":u64::MAX}), true),
            (json!({"floor":beyond_u64,"ceiling":null}), false),
            (json!({"floor":0,"ceiling":beyond_u64}), false),
        ] {
            request["retention"] = retention;
            assert_eq!(
                spec.decode_request(&serde_json::to_vec(&request).unwrap())
                    .is_ok(),
                valid
            );
            assert_eq!(validator.is_valid(&request), valid, "{request}");
        }
    }
}

#[test]
fn mcp_exposes_root_parameters_without_repeated_output_schemas() {
    let tools = mcp_tools();
    let ack = tools.iter().find(|t| t.name == "ack").unwrap();
    assert!(ack.input_schema["properties"].get("message").is_some());
    for tool in &tools {
        assert!(
            serde_json::to_value(tool)
                .unwrap()
                .get("outputSchema")
                .is_none()
        );
    }
    assert!(serde_json::to_vec(&tools).unwrap().len() < 600_000);
}

#[test]
fn schema_names_artifacts_and_hints_are_meaningful() {
    let api = openapi();
    for name in api["components"]["schemas"].as_object().unwrap().keys() {
        for prefix in ["Response", "Reply", "Page"] {
            assert!(
                !name.strip_prefix(prefix).is_some_and(
                    |tail| !tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit())
                ),
                "ordinal schema: {name}"
            );
        }
    }
    assert!(
        api["components"]["schemas"]
            .get("Page_BridgeView")
            .is_some()
    );
    for spec in operations() {
        let families = api["paths"][spec.path()]["post"]["x-rtk-outcome-families"]
            .as_array()
            .unwrap();
        let unique: BTreeSet<_> = families.iter().map(|v| v.as_str().unwrap()).collect();
        assert_eq!(unique.len(), families.len(), "{}", spec.id);
    }
    let confirm = ops::Confirm::spec().request_schema();
    assert!(
        confirm["properties"]["confirmation"]["description"]
            .as_str()
            .unwrap_or_default()
            .contains("Signed<CeremonyConfirmation>")
    );
    let locate = ops::LocatorResolve::spec().request_schema();
    assert!(
        locate["properties"]["locator"]["description"]
            .as_str()
            .unwrap_or_default()
            .contains("Locator")
    );
    for tool in mcp_tools() {
        let spec = rtk_api::operation_for_tool(&tool.name).unwrap();
        if spec.allows(&Outcome::ViewConsumedUnconfirmed) {
            assert!(!tool.annotations.read_only_hint, "{}", spec.id);
        }
    }
    assert!(ops::Preflight::spec().read_only());
    assert!(ops::Evidence::spec().read_only());
}

#[test]
fn space_witnesses_use_their_own_key_references() {
    let schema = ops::SpaceCreate::spec().request_schema();
    let policy = &schema["$defs"]["SpaceWitnessPolicy"];
    assert_eq!(
        policy["properties"]["witnesses"]["items"]["$ref"],
        "#/$defs/WitnessKeyId"
    );
    let validator = jsonschema::validator_for(&schema["$defs"]["WitnessKeyId"]).unwrap();
    assert!(validator.is_valid(&json!("ab".repeat(32))));
    assert!(!validator.is_valid(&json!(vec![0xab; 32])));
}

#[test]
fn openapi_is_valid_against_the_official_31_document_schema() {
    // OpenAPI Initiative schema, pinned by $id in the fixture; no network resolution.
    let schema: Value = serde_json::from_str(include_str!("golden/openapi-meta.json")).unwrap();
    let api = openapi();
    let validator = jsonschema::validator_for(&schema).unwrap();
    let errors: Vec<_> = validator.iter_errors(&api).map(|e| e.to_string()).collect();
    assert!(errors.is_empty(), "{errors:#?}");
    assert_eq!(api["security"], json!([{"perClientToken":[]}, {}]));
    assert!(api["paths"]["/openapi.json"]["get"].is_object());
}

#[path = "support/corpus.rs"]
mod corpus;

#[test]
fn an_unsigned_key_binding_survives_forwarding_without_evidence() {
    let fixture: KeyBindRequest =
        serde_json::from_value(corpus::requests().remove("key.bind").unwrap()).unwrap();
    let statement = fixture.statement.decode().unwrap().statement;
    let asked = json!({"statement":{"principal":statement.principal, "body":statement.body}});
    let spec = ops::KeyBind::spec();
    let schema = jsonschema::validator_for(&spec.request_schema()).unwrap();
    assert!(schema.is_valid(&asked));
    let request = spec
        .decode_request(&serde_json::to_vec(&asked).unwrap())
        .unwrap();
    let args = request.arguments_json().unwrap();
    let forwarded: Value = serde_json::from_slice(&args).unwrap();
    assert!(forwarded.get("evidence").is_none());
    assert!(schema.is_valid(&forwarded));
    assert_eq!(spec.decode_request(&args).unwrap(), request);
    let mut invalid = asked;
    invalid["evidence"] = json!("");
    assert!(
        spec.decode_request(&serde_json::to_vec(&invalid).unwrap())
            .is_err()
    );
}

#[test]
fn independent_request_corpus_agrees_with_serde_http_and_mcp() {
    let fixtures = corpus::requests();
    let api = openapi();
    let tools = mcp_tools();
    assert_eq!(fixtures.len(), operations().len());
    for (id, value) in fixtures {
        let spec = rtk_api::operation(&id).unwrap();
        let request = spec
            .decode_request(&serde_json::to_vec(&value).unwrap())
            .unwrap_or_else(|e| panic!("{id}: {e}"));
        let envelope = serde_json::to_vec(&request).unwrap();
        assert_eq!(rtk_api::Request::from_json(&envelope).unwrap(), request);
        let canonical: Value = serde_json::from_slice(&request.arguments_json().unwrap()).unwrap();
        let tool = tools.iter().find(|t| t.name == spec.mcp_name()).unwrap();
        assert!(
            jsonschema::validator_for(&tool.input_schema)
                .unwrap()
                .is_valid(&canonical),
            "MCP {id}: {canonical}"
        );
        let mut http = api["paths"][spec.path()]["post"]["requestBody"]["content"]["application/json"]["schema"].clone();
        http["components"] = api["components"].clone();
        assert!(
            jsonschema::validator_for(&http)
                .unwrap()
                .is_valid(&canonical),
            "HTTP {id}"
        );
    }
}

#[test]
fn completed_response_corpus_agrees_with_serde_and_both_schemas() {
    let fixtures = corpus::responses();
    let api = openapi();
    assert_eq!(fixtures.len(), operations().len());
    for (id, value) in fixtures {
        let spec = rtk_api::operation(&id).unwrap();
        spec.validate_response(&serde_json::to_vec(&value).unwrap())
            .unwrap_or_else(|e| panic!("{id}: {e}"));
        assert_eq!(
            value["reply"]["status"],
            if spec.build_refusal().is_some() {
                "reported"
            } else {
                "completed"
            }
        );
        let content = &api["paths"][spec.path()]["post"]["responses"]["200"]["content"];
        let mut http = if spec.streaming {
            content["text/event-stream"]["x-rtk-event-schema"].clone()
        } else {
            content["application/json"]["schema"].clone()
        };
        http["components"] = api["components"].clone();
        for schema in [spec.response_schema(), http] {
            let validator = jsonschema::validator_for(&schema).unwrap();
            let errors: Vec<_> = validator
                .iter_errors(&value)
                .map(|e| e.to_string())
                .collect();
            assert!(errors.is_empty(), "{id}: {errors:?}");
            let mut invalid = value.clone();
            invalid["reply"] = json!({"status":"completed","result":null});
            assert!(
                !validator.is_valid(&invalid),
                "{id}: missing completed result accepted"
            );
            assert!(
                spec.validate_response(&serde_json::to_vec(&invalid).unwrap())
                    .is_err()
            );
        }
    }
}

#[test]
fn evidence_result_records_agree_with_serde_and_response_schemas() {
    use rtk_labels::evidence::{EvidenceKind, EvidenceRun, ResultRecord, ResultTarget, RunOutcome};
    use rtk_types::Timestamp;

    let spec = ops::Evidence::spec();
    let api = openapi();
    let mut http = api["paths"][spec.path()]["post"]["responses"]["200"]["content"]
        ["application/json"]["schema"]
        .clone();
    http["components"] = api["components"].clone();
    let validators =
        [spec.response_schema(), http].map(|schema| jsonschema::validator_for(&schema).unwrap());
    let targets = [
        ResultTarget::Capability("space.direct".parse().unwrap()),
        ResultTarget::Pair {
            first: "space.direct".parse().unwrap(),
            first_class: "default".into(),
            second: "store.postgres.fenced".parse().unwrap(),
            second_class: "postgres".into(),
        },
        ResultTarget::Group("storage-recovery".into()),
        ResultTarget::ExtensionRuntime("wasmi".into()),
    ];
    let kinds = [
        EvidenceKind::Implementation,
        EvidenceKind::Rehearsal,
        EvidenceKind::RuntimeFaultInjectionAndTrace,
        EvidenceKind::Interoperability {
            implementations: ["reference".into()].into(),
            required_implementations: ["reference".into()].into(),
        },
        EvidenceKind::IndependentReview {
            reviewer: "review fixture".into(),
            scope: "schema serialization".into(),
            usability_record: Some("fixture/record".into()),
        },
        EvidenceKind::OperationalDrill,
    ];
    for (index, kind) in kinds.into_iter().enumerate() {
        let run = EvidenceRun {
            build_hash: [7; 32],
            configuration: "schema fixture".into(),
            case: "evidence record serialization".into(),
            completed_at: Timestamp::from_millis(1000),
            target: targets[index % targets.len()].clone(),
            kind,
            outcome: [
                RunOutcome::Passed,
                RunOutcome::Failed,
                RunOutcome::Skipped,
                RunOutcome::NotApplicable,
            ][index % 4],
        };
        let record =
            ResultRecord::from_artifact("fixture/result", &rtk_codec::to_vec(&run).unwrap())
                .unwrap();
        let mut value = corpus::responses().remove("evidence").unwrap();
        value["reply"]["result"]["manifest"]["results"] = json!([record]);
        value["reply"]["result"]["manifest"]["cosignatures"] = json!([vec![7u8; 64]]);
        let mut short = value.clone();
        short["reply"]["result"]["manifest"]["cosignatures"] = json!([vec![7u8; 63]]);
        assert!(
            spec.validate_response(&serde_json::to_vec(&short).unwrap())
                .is_err()
        );
        value["reply"]["result"]["extension_runtimes"] = json!([{
            "capability":"extension.endpoint", "runtime":"wasmtime", "evidence":"unproven in this build"
        }]);
        spec.validate_response(&serde_json::to_vec(&value).unwrap())
            .unwrap();
        for validator in &validators {
            assert!(validator.is_valid(&value), "{:?}", run.kind);
            assert!(!validator.is_valid(&short));
        }
        value["reply"]["result"]["manifest"]["results"][0]["run"]
            .as_object_mut()
            .unwrap()
            .remove("completed_at");
        assert!(
            spec.validate_response(&serde_json::to_vec(&value).unwrap())
                .is_err()
        );
        for validator in &validators {
            assert!(!validator.is_valid(&value));
        }
    }
}

#[test]
fn compact_per_operation_schema_digests() {
    use sha2::{Digest, Sha256};
    let digest = |value: &Value| {
        let mut sorted = value.clone();
        sorted.sort_all_objects();
        data_encoding::HEXLOWER.encode(&Sha256::digest(serde_json::to_vec(&sorted).unwrap()))
    };
    let rows: std::collections::BTreeMap<_, _> = operations().iter().map(|spec| {
        (spec.id.as_str(), json!({"schema":spec.schema_id(),"request":digest(&spec.request_schema()),"response":digest(&spec.response_schema()),"outcomes":digest(&json!(spec.outcomes().iter().map(rtk_api::outcomes::family).collect::<Vec<_>>()))}))
    }).collect();
    let expected: Value =
        serde_json::from_str(include_str!("golden/operation-digests.json")).unwrap();
    for (id, actual) in &rows {
        if expected[*id] != *actual {
            eprintln!("digest {id} {actual}");
        }
    }
    golden("operation-digests.json", &rows);
}

#[test]
fn governance_mutations_can_report_their_durable_queue_status() {
    use rtk_api::OperationId::*;
    for operation in [
        RoleCreate,
        RoleEdit,
        RoleReplaceAuthority,
        AuthoritySet,
        GrantRevoke,
        JoinApprove,
        ConsentNarrow,
        ConsentWithdraw,
        ConsentLoosen,
        ConsentReplace,
        ConsentBridgeOptIn,
        ConsentAnswer,
        ConsentDerivativeRelax,
        ControllerChange,
        ControllerVeto,
        ControllerRevert,
        IdentityVeto,
        Confirm,
    ] {
        assert!(operation.spec().allows(&Outcome::DurablyQueued));
    }
}
