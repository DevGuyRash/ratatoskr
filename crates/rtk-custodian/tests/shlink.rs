//! Public bound-adapter behavior: no fragment reaches the service, exact immutable response
//! binding, original journal key, honest E3 ambiguity and no shared-server shortcut.
#![cfg(feature = "adapter-http")]

use rtk_custodian::adapter::{
    BoundAdapter, Finish, Plan, PlanInput, ProjectedValue, StepResult, shlink::Adapter,
};
use rtk_proto::ExtKey;
use rtk_secrets::ledger::Charge;
use rtk_secrets::policy::{Destination, Parameter, UseClause, UseForm};
use rtk_types::{EffectClass, LinkId, MraClass, Outcome, PrincipalId, Timestamp, UseClass};
use std::collections::BTreeMap;

const NOW: Timestamp = Timestamp::from_millis(1_791_000_000_000);
const EXPIRY: Timestamp = Timestamp::from_millis(1_791_003_600_999);

fn long() -> String {
    rtk_links::urls::PublicLinkUrl::new(
        rtk_net::Origin::parse("https://broker.example").unwrap(),
        LinkId::from_bytes([1; 16]),
    )
    .unwrap()
    .as_str()
    .into()
}

fn params() -> BTreeMap<String, Parameter> {
    BTreeMap::from([
        (
            "hosting".into(),
            Parameter::Text("principal-own-instance".into()),
        ),
        ("long_url".into(), Parameter::Text(long())),
        (
            "expiry_ms".into(),
            Parameter::Integer(EXPIRY.as_millis() as i64),
        ),
        ("max_visits".into(), Parameter::Integer(7)),
        (
            "tags_json".into(),
            Parameter::Text(serde_json::to_string(&["ratatoskr"]).unwrap()),
        ),
    ])
}

fn clause(name: &str) -> UseClause {
    UseClause {
        name: format!("bound:shlink:{name}"),
        form: UseForm::Bound {
            adapter: "shlink".into(),
            operation: name.into(),
            domain: "shlink".into(),
        },
        destination: Destination::Origin {
            origin: "https://short.example".into(),
            identity_pin: [2; 32],
        },
        class: UseClass::Mediated(MraClass::Mra3),
        parameters: BTreeMap::new(),
        effect: match name {
            "create" => EffectClass::E3,
            "delete" => EffectClass::E2,
            _ => EffectClass::E1,
        },
        charged: false,
        response_alphabet: Charge::bits(1).unwrap(),
        rate: None,
        twin: None,
    }
}

fn plan_input<'a>(
    name: &str,
    params: &'a BTreeMap<String, Parameter>,
    clause: &'a UseClause,
    ext_key: Option<ExtKey>,
) -> PlanInput<'a> {
    PlanInput {
        model_reservation: None,
        operation: Adapter.manifest().operation(name).unwrap(),
        params,
        content: None,
        clause,
        domain: "shlink",
        caller: PrincipalId::from_bytes([3; 16]),
        now: NOW,
        expires: EXPIRY,
        ext_key,
        fence: None,
    }
}

fn http_plan(input: &PlanInput<'_>) -> rtk_custodian::adapter::HttpPlan {
    match Adapter.plan(input).unwrap() {
        Plan::Http(request) => request,
        _ => panic!("closed HTTP plan expected"),
    }
}

fn response(slug: &str) -> serde_json::Value {
    serde_json::json!({
        "shortCode":slug,
        "shortUrl":format!("https://short.example/{slug}"),
        "longUrl":long(),
        "meta": {"validUntil":rtk_links::shortener::expiry_text(EXPIRY).unwrap(),"maxVisits":7},
        "hasRedirectRules":false,
        "tags":["ratatoskr"],
    })
}

#[test]
fn create_uses_the_original_journal_key_and_only_public_url() {
    let params = params();
    let clause = clause("create");
    let input = plan_input("create", &params, &clause, Some(ExtKey([4; 32])));
    let request = http_plan(&input);
    assert_eq!(request.method, http::Method::POST);
    assert_eq!(request.path, "/rest/v3/short-urls");
    assert!(request.credential);
    assert!(request.headers.iter().all(|(name, _)| name != "x-api-key"));
    let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
    assert_eq!(body["longUrl"], long());
    assert_eq!(body["maxVisits"], 7);
    assert_eq!(body["forwardQuery"], false);
    assert_eq!(body["findIfExists"], false);
    assert_eq!(body["crawlable"], false);
    assert_eq!(body["tags"], serde_json::json!(["ratatoskr"]));
    assert_eq!(request.body, http_plan(&input).body);
    assert_eq!(input.operation.effect, EffectClass::E3);
    assert!(!input.operation.safe_idempotent);
    let other = plan_input("create", &params, &clause, Some(ExtKey([5; 32])));
    assert_ne!(request.body, http_plan(&other).body);
    let slug = body["customSlug"].as_str().unwrap();
    let bytes = serde_json::to_vec(&response(slug)).unwrap();
    let Finish::Output(projected) = Adapter
        .finish(
            &input,
            StepResult::Http {
                status: 201,
                body: &bytes,
            },
        )
        .unwrap()
    else {
        panic!("projected output expected");
    };
    assert_eq!(
        projected.get("short_url"),
        Some(&ProjectedValue::Text(format!(
            "https://short.example/{slug}"
        )))
    );
}

#[test]
fn fragments_queries_shared_scope_and_unjournaled_writes_refuse() {
    let clause = clause("create");
    let original = params();
    assert!(
        Adapter
            .plan(&plan_input("create", &original, &clause, None))
            .is_err()
    );
    for bad in [
        format!("{}#private", long()),
        format!("{}?token=private", long()),
    ] {
        let mut params = original.clone();
        params.insert("long_url".into(), Parameter::Text(bad));
        assert!(
            Adapter
                .plan(&plan_input(
                    "create",
                    &params,
                    &clause,
                    Some(ExtKey([4; 32]))
                ))
                .is_err()
        );
    }
    let mut params = original.clone();
    params.insert("hosting".into(), Parameter::Text("shared-operator".into()));
    assert!(
        Adapter
            .plan(&plan_input(
                "create",
                &params,
                &clause,
                Some(ExtKey([4; 32]))
            ))
            .is_err()
    );
    params = original;
    params.insert(
        "expiry_ms".into(),
        Parameter::Integer(EXPIRY.as_millis() as i64 + 1),
    );
    assert!(
        Adapter
            .plan(&plan_input(
                "create",
                &params,
                &clause,
                Some(ExtKey([4; 32]))
            ))
            .is_err()
    );
}

/// §10.6: a short URL is deleted after its link ended, which is mostly after it expired. Whether
/// it is gone can be asked then too, and nothing can be created any more.
#[test]
fn a_lookup_goes_on_after_the_link_expired() {
    let mut lookup = params();
    lookup.remove("tags_json");
    lookup.insert("slug".into(), Parameter::Text("a".repeat(52)));
    let (created, asked) = (clause("create"), clause("lookup"));
    let original = params();
    let mut create = plan_input("create", &original, &created, Some(ExtKey([4; 32])));
    create.now = EXPIRY;
    assert!(Adapter.plan(&create).is_err());
    let mut input = plan_input("lookup", &lookup, &asked, None);
    input.now = EXPIRY;
    assert_eq!(http_plan(&input).method, http::Method::GET);
    let Finish::Output(projected) = Adapter
        .finish(
            &input,
            StepResult::Http {
                status: 404,
                body: b"{}",
            },
        )
        .unwrap()
    else {
        panic!("projected output expected");
    };
    assert_eq!(
        projected.get("found"),
        Some(&ProjectedValue::Boolean(false))
    );
}

/// §10.6: a short URL may be deleted only while its name still leads to the link. The lookup says
/// so without telling where the name leads now, and an answer that shows neither settles nothing.
#[test]
fn a_lookup_tells_a_name_that_leads_elsewhere_from_the_links_own() {
    let slug = "a".repeat(52);
    let mut asked = params();
    asked.remove("tags_json");
    asked.insert("slug".into(), Parameter::Text(slug.clone()));
    let clause = clause("lookup");
    let mut input = plan_input("lookup", &asked, &clause, None);
    // Also after the link expired, when the shortener still has the name.
    input.now = EXPIRY;
    let found = |response: &serde_json::Value| {
        let body = serde_json::to_vec(response).unwrap();
        let result = StepResult::Http {
            status: 200,
            body: &body,
        };
        let Finish::Output(projected) = Adapter.finish(&input, result).ok()? else {
            panic!("projected output expected");
        };
        let released = projected.release(|_| true);
        assert!(!String::from_utf8(released).unwrap().contains("elsewhere"));
        match projected.get("found") {
            Some(ProjectedValue::Boolean(found)) => Some(*found),
            _ => panic!("a lookup says whether the name was found"),
        }
    };
    let own = response(&slug);
    assert_eq!(found(&own), Some(true));
    let mut moved = own.clone();
    moved["longUrl"] = "https://elsewhere.example/page".into();
    assert_eq!(found(&moved), Some(false));
    let mut unlimited = moved.clone();
    unlimited["meta"] = serde_json::json!({"validUntil": null, "maxVisits": null});
    assert_eq!(found(&unlimited), Some(false));
    for (field, value) in [
        ("shortCode", serde_json::json!("b".repeat(52))),
        ("shortUrl", serde_json::json!("https://other.example/x")),
        ("hasRedirectRules", serde_json::json!(true)),
        ("longUrl", serde_json::json!("")),
    ] {
        let mut unclear = moved.clone();
        unclear[field] = value;
        assert_eq!(found(&unclear), None, "{field}");
    }
}

#[test]
fn mismatched_mapping_and_fractional_lifetime_are_ambiguous_writes() {
    let params = params();
    let clause = clause("create");
    let input = plan_input("create", &params, &clause, Some(ExtKey([4; 32])));
    let body: serde_json::Value = serde_json::from_slice(&http_plan(&input).body).unwrap();
    let slug = body["customSlug"].as_str().unwrap();
    for changed in [
        "shortUrl",
        "longUrl",
        "maxVisits",
        "hasRedirectRules",
        "validUntil",
    ] {
        let mut response = response(slug);
        match changed {
            "shortUrl" => {
                response[changed] = serde_json::json!(format!("https://other.example/{slug}"))
            }
            "longUrl" => response[changed] = serde_json::json!(format!("{}#private", long())),
            "maxVisits" => response["meta"][changed] = serde_json::json!(8),
            "hasRedirectRules" => response[changed] = serde_json::json!(true),
            _ => {
                let text = rtk_links::shortener::expiry_text(EXPIRY).unwrap();
                response["meta"][changed] = serde_json::json!(text.replace('Z', ".500Z"));
            }
        }
        let bytes = serde_json::to_vec(&response).unwrap();
        let error = Adapter
            .finish(
                &input,
                StepResult::Http {
                    status: 201,
                    body: &bytes,
                },
            )
            .err()
            .unwrap();
        assert_eq!(error.outcome, Outcome::OutcomeUnknown { reason: None });
    }
    let error = Adapter
        .finish(
            &input,
            StepResult::Http {
                status: 503,
                body: b"diagnostic",
            },
        )
        .err()
        .unwrap();
    assert_eq!(error.outcome, Outcome::OutcomeUnknown { reason: None });
}

#[test]
fn lookup_and_cleanup_use_only_the_exact_pinned_alias() {
    let params = params();
    let create_clause = clause("create");
    let create = plan_input("create", &params, &create_clause, Some(ExtKey([4; 32])));
    let body: serde_json::Value = serde_json::from_slice(&http_plan(&create).body).unwrap();
    let slug = body["customSlug"].as_str().unwrap();
    let mut lookup_params = params.clone();
    // The closed grammar of a lookup has no tags.
    lookup_params.remove("tags_json");
    lookup_params.insert("slug".into(), Parameter::Text(slug.into()));
    let lookup_clause = clause("lookup");
    let lookup = plan_input("lookup", &lookup_params, &lookup_clause, None);
    assert_eq!(
        http_plan(&lookup).path,
        format!("/rest/v3/short-urls/{slug}")
    );
    assert_eq!(http_plan(&lookup).method, http::Method::GET);
    let Finish::Output(missing) = Adapter
        .finish(
            &lookup,
            StepResult::Http {
                status: 404,
                body: b"not reflected",
            },
        )
        .unwrap()
    else {
        panic!("projected output expected");
    };
    assert_eq!(missing.get("found"), Some(&ProjectedValue::Boolean(false)));
    let cleanup_clause = clause("delete");
    let mut cleanup_params = BTreeMap::from([
        (
            "hosting".into(),
            Parameter::Text("principal-own-instance".into()),
        ),
        (
            "short_url".into(),
            Parameter::Text(format!("https://short.example/{slug}")),
        ),
    ]);
    let cleanup = plan_input(
        "delete",
        &cleanup_params,
        &cleanup_clause,
        Some(ExtKey([6; 32])),
    );
    assert_eq!(http_plan(&cleanup).method, http::Method::DELETE);
    assert_eq!(cleanup.operation.effect, EffectClass::E2);
    let lost = StepResult::Http {
        status: 503,
        body: b"",
    };
    let error = Adapter.finish(&cleanup, lost).err().unwrap();
    assert_eq!(error.outcome, Outcome::OutcomeUnknown { reason: None });
    assert!(
        Adapter
            .finish(
                &cleanup,
                StepResult::Http {
                    status: 404,
                    body: b""
                }
            )
            .is_ok()
    );
    cleanup_params.insert(
        "short_url".into(),
        Parameter::Text(format!("https://other.example/{slug}")),
    );
    assert!(
        Adapter
            .plan(&plan_input(
                "delete",
                &cleanup_params,
                &cleanup_clause,
                Some(ExtKey([6; 32]))
            ))
            .is_err()
    );
}

proptest::proptest! {
    #[test]
    fn untrusted_public_url_never_escapes_the_closed_grammar(value in ".{0,4096}") {
        let mut params = params();
        params.insert("long_url".into(), Parameter::Text(value.clone()));
        let clause = clause("create");
        if let Ok(Plan::Http(request)) = Adapter.plan(&plan_input("create", &params, &clause, Some(ExtKey([4; 32])))) {
            proptest::prop_assert!(rtk_links::urls::PublicLinkUrl::parse(&value).is_ok());
            proptest::prop_assert!(!request.body.contains(&b'#'));
            proptest::prop_assert_eq!(request.path, "/rest/v3/short-urls");
        }
    }
}

#[test]
fn requested_tags_are_exact_and_noncanonical_or_repeated_tags_refuse() {
    let clause = clause("create");
    let mut parameters = params();
    parameters.insert("tags_json".into(), Parameter::Text("[]".into()));
    let input = plan_input("create", &parameters, &clause, Some(ExtKey([4; 32])));
    let request = http_plan(&input);
    let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
    assert_eq!(body["tags"], serde_json::json!([]));
    let slug = body["customSlug"].as_str().unwrap();
    let mismatched = serde_json::to_vec(&response(slug)).unwrap();
    assert!(
        Adapter
            .finish(
                &input,
                StepResult::Http {
                    status: 200,
                    body: &mismatched
                }
            )
            .is_err()
    );
    for encoded in ["[ ]", "[\"same\",\"same\"]", "[\"bad\\nlabel\"]"] {
        parameters.insert("tags_json".into(), Parameter::Text(encoded.into()));
        assert!(
            Adapter
                .plan(&plan_input(
                    "create",
                    &parameters,
                    &clause,
                    Some(ExtKey([4; 32]))
                ))
                .is_err(),
            "{encoded}"
        );
    }
}
