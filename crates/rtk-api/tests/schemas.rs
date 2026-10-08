use rtk_api::{Operation, dto::*, mcp_tools, openapi, operations, ops};
use rtk_types::{Outcome, SpaceId};
use serde_json::{Value, json};
use std::{collections::BTreeSet, path::Path};

fn golden(name: &str, value: &impl serde::Serialize) {
    let actual = serde_json::to_string_pretty(value).unwrap() + "\n";
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(name);
    if std::env::var_os("RTK_BLESS_GOLDEN").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &actual).unwrap();
    }
    assert!(
        std::fs::read_to_string(&path).is_ok_and(|expected| expected == actual),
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
fn every_operation_has_the_same_http_mcp_and_json_contract() {
    let api = openapi();
    let tools = mcp_tools();
    assert_eq!(api["openapi"], "3.1.0");
    assert_eq!(api["paths"].as_object().unwrap().len(), operations().len());
    assert_eq!(tools.len(), operations().len());
    let mut names = BTreeSet::new();
    for (spec, tool) in operations().iter().zip(tools) {
        assert_eq!(rtk_api::operation_for_tool(&tool.name).unwrap().id, spec.id);
        assert!(names.insert(tool.name));
        assert_eq!(tool.input_schema, spec.request_schema());
        assert_eq!(tool.output_schema, spec.response_schema());
        let route = &api["paths"][spec.path()]["post"];
        assert_eq!(route["operationId"], spec.id.as_str());
        assert_eq!(route["x-rtk-json-capability"], json!(spec.schema_id()));
        let mime = if spec.streaming {
            "text/event-stream"
        } else {
            "application/json"
        };
        assert!(route["responses"]["200"]["content"].get(mime).is_some());
        jsonschema::validator_for(&tool.input_schema).unwrap();
        let validator = jsonschema::validator_for(&tool.output_schema).unwrap();
        // Every documented refusal must be representable on every surface.
        for family in spec.outcomes() {
            for outcome in family.examples() {
                let envelope = json!({"operation":spec.id, "schema":spec.schema_id(), "reply":{
                    "status":"reported", "outcome":outcome, "result":null,
                    "proposal_id": if outcome == Outcome::CeremonyRequired { json!(rtk_types::ProposalId::from_bytes([1;16])) } else { Value::Null },
                    "retry_after":null
                }});
                assert!(validator.is_valid(&envelope), "{}: {}", spec.id, outcome);
                spec.validate_response(&serde_json::to_vec(&envelope).unwrap())
                    .unwrap();
            }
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
