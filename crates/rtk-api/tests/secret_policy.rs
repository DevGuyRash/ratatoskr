use rtk_api::{Request, dto::SecretPolicyInput, operation};
use rtk_types::{PrincipalId, RequestId, SecretHandleId, SpaceId};
use serde_json::{Value, json};

fn policy() -> Value {
    json!({"budget":{"mode":"none"},"expiry":1000})
}

fn inputs(policy: Value) -> Vec<(&'static str, Value)> {
    let put = json!({"metadata":{
        "space":SpaceId::from_bytes([1;16]),"display_name":"service","kind":"token",
        "origin":"import","declared_entropy_bits":128,"policy":policy,
        "recipients":[PrincipalId::from_bytes([2;16]),PrincipalId::from_bytes([3;16])],"value_len":32
    }});
    vec![
        ("secret.put", put.clone()),
        (
            "secret.relay",
            json!({"relay":{
                "handle":SecretHandleId::from_bytes([4;16]),"to":{"principal":PrincipalId::from_bytes([2;16])},
                "uses":2,"narrowing":policy,"request_id":RequestId::from_bytes([5;16])
            }}),
        ),
        (
            "preflight",
            json!({"action":{"operation":"secret.put","arguments":put},"cached_only":false}),
        ),
    ]
}

fn check_input(id: &str, args: &Value, valid: bool) {
    let spec = operation(id).unwrap();
    assert_eq!(
        spec.decode_request(&serde_json::to_vec(args).unwrap())
            .is_ok(),
        valid,
        "{id}: {args}"
    );
    assert_eq!(
        serde_json::from_value::<Request>(json!({"operation":id,"arguments":args})).is_ok(),
        valid,
        "serde {id}: {args}"
    );
    assert_eq!(
        jsonschema::validator_for(&spec.request_schema())
            .unwrap()
            .is_valid(args),
        valid,
        "schema {id}: {args}"
    );
}

fn check_policy(policy: Value, valid: bool) {
    assert_eq!(
        serde_json::from_value::<SecretPolicyInput>(policy.clone()).is_ok(),
        valid
    );
    for (id, args) in inputs(policy) {
        check_input(id, &args, valid);
    }
}

#[test]
fn partitioned_budgets_carry_each_recipients_stated_slice() {
    let mut policy = policy();
    policy["budget"] = json!({"mode":"partitioned","uses":5,"slices":[
        {"recipient":PrincipalId::from_bytes([2;16]),"size":2},
        {"recipient":PrincipalId::from_bytes([3;16]),"size":3}
    ]});
    check_policy(policy.clone(), true);
    let decoded: SecretPolicyInput = serde_json::from_value(policy.clone()).unwrap();
    assert_eq!(
        serde_json::to_value(decoded).unwrap()["budget"],
        policy["budget"]
    );
    policy["budget"]["slices"][0]["recipient"] = json!("not-a-principal");
    check_policy(policy, false);
}

#[test]
fn creator_can_acknowledge_same_host_custody() {
    let mut policy = policy();
    policy["acknowledgments"] = json!(["acknowledged: same-host-custody"]);
    check_policy(policy, true);
}

#[test]
fn creator_can_require_attested_custody() {
    let mut policy = policy();
    policy["require_attested"] = json!(true);
    check_policy(policy, true);
}

#[test]
fn creator_can_declare_high_value() {
    let mut policy = policy();
    policy["high_value"] = json!(true);
    check_policy(policy, true);
}

fn check_metadata_declaration(field: &str) {
    for (id, mut args) in inputs(policy()) {
        let metadata = match id {
            "secret.put" => &mut args["metadata"],
            "preflight" => &mut args["action"]["arguments"]["metadata"],
            _ => continue,
        };
        metadata[field] = json!(true);
        check_input(id, &args, true);
    }
}

#[test]
fn creator_can_tag_production_credentials() {
    check_metadata_declaration("production");
}

#[test]
fn creator_can_declare_issuer_minting_capability() {
    check_metadata_declaration("creator_declares_minting");
}

#[test]
fn unused_policy_clauses_default_without_widening_permissions() {
    check_policy(policy(), true);
    let decoded: SecretPolicyInput = serde_json::from_value(policy()).unwrap();
    let value = serde_json::to_value(decoded).unwrap();
    for field in [
        "bound_uses",
        "contained_uses",
        "veiled_uses",
        "relay_to",
        "acknowledgments",
    ] {
        assert_eq!(value[field], json!([]));
    }
    for field in ["require_charged", "high_value", "require_attested"] {
        assert_eq!(value[field], false);
    }
    assert_eq!(value["max_relay_depth"], 0);
    assert_eq!(value["reveal"], "never");
}

#[test]
fn budgets_refuse_contradictory_or_missing_fields() {
    for budget in [
        json!({"mode":"none","uses":5}),
        json!({"mode":"none","slices":[]}),
        json!({"mode":"partitioned","uses":null,"slices":[]}),
        json!({"mode":"partitioned","uses":5}),
        json!({"mode":"sequenced","uses":null}),
        json!({"mode":"sequenced","uses":5,"slices":[]}),
    ] {
        let mut policy = policy();
        policy["budget"] = budget;
        check_policy(policy, false);
    }
    for budget in [json!({"mode":"none"}), json!({"mode":"sequenced","uses":5})] {
        let mut policy = policy();
        policy["budget"] = budget;
        check_policy(policy, true);
    }
}

#[test]
fn lifetime_leakage_ceiling_is_at_most_48_bits() {
    for (ceiling, valid) in [
        (json!(null), true),
        (json!(0), true),
        (json!(48), true),
        (json!(49), false),
        (json!(999), false),
    ] {
        let mut policy = policy();
        policy["q_l"] = ceiling;
        check_policy(policy, valid);
    }
}

#[test]
fn leakage_bound_rejections_keep_the_exact_outcome() {
    use rtk_types::{HasOutcome, Outcome, Param};
    let mut policy = policy();
    policy["q_l"] = json!(49);
    for (id, args) in inputs(policy) {
        let spec = operation(id).unwrap();
        let envelope = json!({"operation":id,"arguments":args});
        for error in [
            spec.decode_request(&serde_json::to_vec(&args).unwrap())
                .unwrap_err(),
            Request::from_json(&serde_json::to_vec(&envelope).unwrap()).unwrap_err(),
        ] {
            assert_eq!(
                error.outcome(),
                Outcome::BoundViolated {
                    parameter: Param::QL
                }
            );
            assert_eq!(error.outcome().to_string(), "bound-violated:Q_L");
        }
    }
}

#[test]
fn bound_parameters_use_closed_rules_instead_of_json_schema() {
    for rule in [
        json!({"pattern":".*"}),
        json!({"$ref":"https://example.test/schema"}),
        json!({"kind":"boolean","pattern":".*"}),
        json!({"kind":"arbitrary"}),
    ] {
        let mut policy = policy();
        policy["bound_uses"] = json!([{"adapter":"http","operation":"get-record","parameters":{"id":rule},"charged":true,"twin":null}]);
        check_policy(policy, false);
    }
    let mut policy = policy();
    policy["bound_uses"] = json!([{"adapter":"http","operation":"get-record","parameters":{
        "offset":{"kind":"integer","min":0,"max":100},
        "id":{"kind":"text","max_bytes":64},
        "format":{"kind":"enumeration","values":["json","text"]},
        "archived":{"kind":"boolean"}
    },"charged":true,"twin":null}]);
    check_policy(policy.clone(), true);
    let decoded: SecretPolicyInput = serde_json::from_value(policy.clone()).unwrap();
    assert_eq!(
        serde_json::to_value(decoded).unwrap()["bound_uses"],
        policy["bound_uses"]
    );
}

#[test]
fn process_use_clauses_pin_exact_argument_vectors() {
    for (arguments, valid) in [
        (json!({"const":["inspect"]}), false),
        (json!(["inspect", 3]), false),
        (json!([]), true),
        (json!(["inspect", "--format", "json"]), true),
    ] {
        let mut policy = policy();
        policy["contained_uses"] = json!([{"form":{"kind":"stdin"},"destination":{"kind":"executable","digest":"01".repeat(32),"arguments":arguments},"rate":{"uses":1,"per":60000}}]);
        check_policy(policy.clone(), valid);
        policy["contained_uses"] = json!([]);
        policy["veiled_uses"] = json!([{"form":{"kind":"stdin"},"executable_digest":"01".repeat(32),"arguments":arguments}]);
        check_policy(policy, valid);
    }
}
