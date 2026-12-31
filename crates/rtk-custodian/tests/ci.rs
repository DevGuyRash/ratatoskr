//! DEC-E1-ADAPTER-QUEUE, DMN-17.5-ADAPTER-PRIORITY: the CI-runner adapter, GitHub Actions first
//! (§25 E1 queue 7), against a fake of the GitHub REST API. The token goes only in the
//! `authorization` header toward the pinned origin; only typed projections return.
mod common;

use common::*;
use rtk_proto::{ExtKey, ExternalClass, UseEffect};
use rtk_secrets::policy::{ParameterRule, UseClause};
use rtk_types::{AttemptId, EffectClass, MraClass, Outcome, SecretKind, SecretUseDeniedReason};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

const OWNER: &str = "acme";
const REPO: &str = "widgets";
const WORKFLOW: &str = "deploy.yml";
const HEAD: &str = "0123456789abcdef0123456789abcdef01234567";

fn fixed(value: &str) -> ParameterRule {
    ParameterRule::Enumeration(BTreeSet::from([value.to_owned()]))
}

fn clause(destination: rtk_secrets::policy::Destination, operation: &str) -> UseClause {
    // Without a twin a read is admitted as MRA-3 (§7.11 "bearer read without a twin").
    let effect = match operation {
        "get_run" => EffectClass::E1,
        _ => EffectClass::E3,
    };
    let class = MraClass::Mra3;
    let mut clause = bound(
        "github-actions",
        operation,
        "ci",
        destination,
        class,
        effect,
    );
    clause.parameters = BTreeMap::from([
        ("owner".to_owned(), fixed(OWNER)),
        ("repo".to_owned(), fixed(REPO)),
    ]);
    match operation {
        "dispatch" => {
            clause
                .parameters
                .insert("workflow".to_owned(), fixed(WORKFLOW));
            clause
                .parameters
                .insert("ref".to_owned(), ParameterRule::Text { max_bytes: 255 });
        }
        _ => {
            clause.parameters.insert(
                "run_id".to_owned(),
                ParameterRule::Integer {
                    min: 1,
                    max: 9_007_199_254_740_991,
                },
            );
        }
    }
    clause
}

fn journaled() -> UseEffect {
    UseEffect::Journaled {
        class: ExternalClass::E3,
        attempt_id: AttemptId::from_bytes(random16()),
        ext_key: ExtKey(random32()),
        claim_generation: None,
    }
}

#[tokio::test]
async fn github_actions_dispatches_reads_and_cancels_only_the_pinned_workflow() {
    let env = Env::new();
    let token = ["gh", "s_", &data_encoding::HEXLOWER.encode(&random16())].concat();
    let conclusion = Arc::new(Mutex::new(serde_json::Value::Null));
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, {
        let (token, conclusion) = (token.clone(), conclusion.clone());
        move |seen| {
            if seen.authorization.as_deref() != Some(format!("Bearer {token}").as_str())
                || !seen
                    .headers
                    .iter()
                    .any(|(name, value)| name == "x-github-api-version" && value == "2022-11-28")
            {
                return Reply::Json(401, json!({"message": "Bad credentials"}));
            }
            let base = format!("/repos/{OWNER}/{REPO}/actions");
            match (seen.method.as_str(), seen.path.strip_prefix(&base)) {
                ("POST", Some(path)) if path == format!("/workflows/{WORKFLOW}/dispatches") => {
                    Reply::Raw(204, vec![], vec![])
                }
                ("GET", Some("/runs/42")) => Reply::Json(
                    200,
                    json!({"id": 42, "status": "completed", "conclusion": *conclusion.lock().unwrap(),
                           "run_number": 7, "event": "workflow_dispatch", "head_sha": HEAD,
                           "url": format!("https://api.github.test/{token}")}),
                ),
                // A run that names another id is not the run asked for.
                ("GET", Some("/runs/43")) => Reply::Json(
                    200,
                    json!({"id": 44, "status": "queued", "conclusion": null, "run_number": 8,
                           "event": "push", "head_sha": HEAD}),
                ),
                ("POST", Some("/runs/42/cancel")) => Reply::Json(202, json!({})),
                _ => Reply::Json(404, json!({"message": "Not Found"})),
            }
        }
    })
    .await;
    let mut config = env.config();
    config.network = Some(network(&ca, &[fake.origin.as_str()], env.clock.clone()));
    config.reviewed_adapters = [reviewed("github-actions")].into();
    let custodian = rtk_custodian::Custodian::open(config).await.unwrap();
    let creator = Creator::new(1);
    let uses = ["dispatch", "get_run", "cancel_run"]
        .map(|operation| clause(fake.destination(), operation))
        .to_vec();
    let policy = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::Token,
        uses,
        None,
        env.now(),
    );
    import(&custodian, &creator, &policy, token.as_bytes(), env.now()).await;
    let cell = Cell::each_use(&custodian, env.now()).await;
    let call = |operation: &str, params, effect| {
        cell.call(
            &creator,
            &policy,
            &format!("bound:github-actions:{operation}"),
            &params,
            effect,
            None,
            env.now(),
        )
    };
    let dispatch = |reference: &str| {
        params(&[
            ("owner", text(OWNER)),
            ("repo", text(REPO)),
            ("workflow", text(WORKFLOW)),
            ("ref", text(reference)),
        ])
    };
    let run = |id: i64| {
        params(&[
            ("owner", text(OWNER)),
            ("repo", text(REPO)),
            ("run_id", rtk_secrets::policy::Parameter::Integer(id)),
        ])
    };
    let never_the_token = |answer: &rtk_custodian::protocol::UseAnswer| {
        let bytes = rtk_codec::to_vec(answer).unwrap();
        assert!(
            !bytes
                .windows(token.len())
                .any(|window| window == token.as_bytes())
        );
    };

    let answer = custodian
        .use_secret(call("dispatch", dispatch("main"), journaled()))
        .await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&done(&answer)).unwrap(),
        json!({"outcome": "dispatched"})
    );
    never_the_token(&answer);
    let seen = fake.seen();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&seen[0].body).unwrap(),
        json!({"ref": "main"})
    );

    // A run in progress has no conclusion yet; the URL field that echoes the token is not
    // projected.
    let answer = custodian
        .use_secret(call("get_run", run(42), UseEffect::Internal))
        .await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&done(&answer)).unwrap(),
        json!({"id": 42, "status": "completed", "conclusion": "none", "run_number": 7,
               "event": "workflow_dispatch", "head_sha": HEAD})
    );
    never_the_token(&answer);
    *conclusion.lock().unwrap() = json!("success");
    let answer = custodian
        .use_secret(call("get_run", run(42), UseEffect::Internal))
        .await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&done(&answer)).unwrap()["conclusion"],
        "success"
    );
    // Another run than the one asked for is the one fixed error.
    assert_eq!(
        refusal(
            &custodian
                .use_secret(call("get_run", run(43), UseEffect::Internal))
                .await
        ),
        Outcome::Failed
    );

    let answer = custodian
        .use_secret(call("cancel_run", run(42), journaled()))
        .await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&done(&answer)).unwrap(),
        json!({"outcome": "cancel-requested"})
    );

    // A ref git does not allow, or another workflow than the pinned one, never leaves custody.
    let before = fake.seen().len();
    for reference in ["../main", "-x", "main..dev", "refs/heads/a b"] {
        assert_eq!(
            refusal(
                &custodian
                    .use_secret(call("dispatch", dispatch(reference), journaled()))
                    .await
            ),
            Outcome::SecretUseDenied {
                reason: Some(SecretUseDeniedReason::OutsideAdapter)
            },
            "{reference}"
        );
    }
    let mut other = dispatch("main");
    other.insert("workflow".into(), text("release.yml"));
    assert!(matches!(
        refusal(
            &custodian
                .use_secret(call("dispatch", other, journaled()))
                .await
        ),
        Outcome::SecretUseDenied { .. }
    ));
    assert_eq!(fake.seen().len(), before);
}
