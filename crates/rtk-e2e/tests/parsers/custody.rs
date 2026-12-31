//! What reaches the custodian: calls, policies, contained requests, and every provider's answer.
use super::{Target, choice};
use rtk_custodian::PolicyBundle;
use rtk_custodian::adapter::{
    Charset, OperationManifest, ParamType, PlanInput, StepResult,
    harness::{compiled, manifests},
};
use rtk_custodian::protocol::{GateAnswer, GateCall, IngestAnswer};
use rtk_custodian::sidecar::HttpUse;
use rtk_proto::{ExtKey, IngestRequest};
use rtk_secrets::policy::{ContainedForm, Destination, Parameter, UseClause, UseForm};
use rtk_types::{EffectClass, MraClass, PrincipalId, Timestamp, UseClass};
use std::collections::BTreeMap;

const ORIGIN: &str = "https://provider.example";

pub fn targets() -> Vec<Target> {
    vec![
        Target {
            name: "provider-answer",
            seeds: || {
                let bodies = [
                    r#"{"id":"1","status":"ok","token":"t","access_token":"t","expires_in":60,"url":"https://provider.example/1"}"#,
                    r#"{"ok":false,"error":"denied","data":[{"id":"1"}]}"#,
                    "[]",
                ];
                (0..operations().len())
                    .map(|operation| {
                        let body = bodies[operation % bodies.len()].as_bytes();
                        [&[operation as u8, (operation / 256) as u8, 0], body].concat()
                    })
                    .collect()
            },
            run: provider_answer,
        },
        Target {
            name: "custodian-call",
            seeds: || {
                let request = HttpUse {
                    origin: ORIGIN.into(),
                    method: "POST".into(),
                    path: "/v1/items?a=b".into(),
                    headers: vec![("authorization".into(), "Bearer placeholder".into())],
                    body: b"{}".to_vec(),
                    placeholder: "placeholder".into(),
                };
                vec![rtk_codec::to_vec(&request).unwrap()]
            },
            run: |input| {
                let _ = rtk_codec::from_slice::<GateCall>(input);
                let _ = rtk_codec::from_slice::<GateAnswer>(input);
                let _ = rtk_codec::from_slice::<IngestRequest>(input);
                let _ = rtk_codec::from_slice::<IngestAnswer>(input);
                let _ = PolicyBundle::decode(input);
                for (form, position) in [
                    (ContainedForm::HttpHeader, "authorization"),
                    (ContainedForm::HttpBasic, "authorization"),
                    (ContainedForm::FormFill, "password"),
                ] {
                    let clause = clause(UseForm::Contained {
                        form,
                        position: position.into(),
                        method: Some("POST".into()),
                        path_prefix: Some("/v1/".into()),
                    });
                    let _ = rtk_custodian::sidecar::check_request(input, &clause);
                }
            },
        },
    ]
}

type Operation = (&'static str, &'static str, &'static OperationManifest);

/// Every operation of every adapter this build has.
fn operations() -> &'static [Operation] {
    static OPERATIONS: std::sync::OnceLock<Vec<Operation>> = std::sync::OnceLock::new();
    OPERATIONS.get_or_init(|| {
        manifests()
            .into_iter()
            .flat_map(|adapter| {
                adapter
                    .operations
                    .iter()
                    .map(|operation| (adapter.id, adapter.domain, operation))
            })
            .collect()
    })
}

fn clause(form: UseForm) -> UseClause {
    UseClause {
        name: "use".into(),
        form,
        destination: Destination::Origin {
            origin: ORIGIN.into(),
            identity_pin: [2; 32],
        },
        class: UseClass::Mediated(MraClass::Mra4),
        parameters: BTreeMap::new(),
        effect: EffectClass::E2,
        charged: false,
        response_alphabet: rtk_secrets::ledger::Charge::bits(1).unwrap(),
        rate: None,
        twin: None,
    }
}

/// Two bytes name the operation, one the status or the kind of the result; the rest is what the
/// provider answered.
fn provider_answer(input: &[u8]) {
    let [low, high, result, body @ ..] = input else {
        return;
    };
    let operations = operations();
    let index = usize::from(u16::from_le_bytes([*low, *high])) % operations.len();
    let (adapter, domain, operation) = operations[index];
    let content = b"{}";
    let params = operation
        .params
        .iter()
        .map(|param| {
            let value = match param.ty {
                ParamType::Text { .. } if param.name == "content_sha256" => {
                    Parameter::Text(data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(content)))
                }
                ParamType::Text { max, charset } => {
                    let text = match charset {
                        Charset::Email => "a@b.example",
                        _ => "a",
                    };
                    Parameter::Text(text[..text.len().min(max as usize)].to_owned())
                }
                ParamType::Integer { min, .. } => Parameter::Integer(min),
                ParamType::Boolean => Parameter::Boolean(true),
                ParamType::Enum(values) => Parameter::Text(values[0].to_owned()),
            };
            (param.name.to_owned(), value)
        })
        .collect();
    let clause = clause(UseForm::Bound {
        adapter: adapter.into(),
        operation: operation.name.into(),
        domain: domain.into(),
    });
    let input = PlanInput {
        model_reservation: None,
        operation,
        params: &params,
        content: operation.content_max.map(|_| &content[..]),
        clause: &clause,
        domain,
        caller: PrincipalId::from_bytes([0; 16]),
        now: Timestamp::from_millis(0),
        expires: Timestamp::from_millis(1000),
        ext_key: Some(ExtKey([3; 32])),
        fence: None,
    };
    let statuses = [200, 201, 202, 204, 302, 400, 401, 404, 409, 429, 500];
    let (kind, _) = choice(&[*result], statuses.len() + 2);
    let result = match statuses.get(kind) {
        Some(status) => StepResult::Http {
            status: *status,
            body,
        },
        None if kind == statuses.len() => StepResult::Signature(body),
        None => StepResult::Plaintext(body),
    };
    // What comes back is the adapter's own projection or its one fixed error.
    let _ = compiled(adapter).unwrap().finish(&input, result);
}
