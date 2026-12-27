//! Operation revisions follow changes to the JSON contract (PRD §23.4).

use serde_json::{Value, json};
use std::process::Command;
use xtask::contracts::compare;

fn document() -> Value {
    let operation = |id: &str| {
        json!({"post": {
            "operationId": id, "x-rtk-json-capability": format!("cli.json.{id}/2"),
            "x-rtk-outcome-families": ["bound-violated"],
            "requestBody": {"content": {"application/json": {"schema": {"type":"object"}}}},
            "responses": {"200": {"content": {"application/json": {"schema": {"$ref":"#/components/schemas/View"}}}}}
        }})
    };
    json!({
        "paths": {"/a":operation("a"), "/b":operation("b")},
        "components":{"schemas":{
            "View":{"properties":{"nested":{"$ref":"#/components/schemas/Detail"}}},
            "Detail":{"properties":{"description":{"type":"string","description":"old"}}}
        }}
    })
}

#[test]
fn field_and_outcomes_need_a_higher_revision() {
    let mut now = document();
    let post = &mut now["paths"]["/a"]["post"];
    post["requestBody"]["content"]["application/json"]["schema"]["properties"] =
        json!({"n":{"type":"integer"}});
    post["x-rtk-outcome-families"] = json!(["policy-denied"]);
    assert_eq!(
        compare(document(), now.clone()).unwrap(),
        ["a: request, outcomes changed at revision 2, raise the revision"]
    );
    now["paths"]["/a"]["post"]["x-rtk-json-capability"] = json!("cli.json.a/3");
    assert!(compare(document(), now).unwrap().is_empty());
}

#[test]
fn shared_field_counts_for_both_operations_but_prose_and_key_order_do_not() {
    let mut now = document();
    let field = "/components/schemas/Detail/properties/description";
    *now.pointer_mut(field).unwrap() =
        serde_json::from_str(r#"{"description":"new","type":"string"}"#).unwrap();
    assert!(compare(document(), now.clone()).unwrap().is_empty());
    now.pointer_mut(field).unwrap()["type"] = json!("integer");
    assert_eq!(
        compare(document(), now).unwrap(),
        [
            "a: response changed at revision 2, raise the revision",
            "b: response changed at revision 2, raise the revision",
        ]
    );
}

#[test]
fn additions_pass_but_removal_and_rollback_fail() {
    let mut fewer = document();
    fewer["paths"].as_object_mut().unwrap().remove("/b");
    assert!(compare(fewer.clone(), document()).unwrap().is_empty());
    fewer["paths"]["/a"]["post"]["x-rtk-json-capability"] = json!("cli.json.a/1");
    assert_eq!(
        compare(document(), fewer).unwrap(),
        ["a: revision decreased from 2 to 1", "b: operation removed",]
    );
}

#[test]
fn budget_outcomes_shipped_under_the_old_secret_use_revision() {
    let read = |rev: &str| {
        let output = Command::new("git")
            .args([
                "show",
                &format!("{rev}:crates/rtk-api/tests/golden/openapi.json"),
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    };
    assert_eq!(
        compare(read("75a7a3fc7^"), read("75a7a3fc7")).unwrap(),
        ["secret.use: outcomes changed at revision 2, raise the revision"]
    );
}

#[test]
fn gate_against_main() {
    let output = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .arg("contracts")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn missing_commit_fails_closed() {
    let output = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["contracts", "no-such-revision"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("no-such-revision"));
}
