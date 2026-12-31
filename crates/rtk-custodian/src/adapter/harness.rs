//! The reflection-declaration harness (§7.11 adapter part 6, §21.2): run an operation against a
//! fake of the destination's documented API under two distinct test credentials and report
//! every projected field through which the fake returns a function of the credential. A
//! violation is a broken condition: opacity fails for that adapter and the label names it.
//! Tests and the rehearsal harness drive it; production custodians never call it.
use super::schema::{FieldRuleSpec, FieldType, OperationManifest, ParamMap, ParamType};
use super::{BoundAdapter, Finish, Plan, PlanInput, StepResult};
use crate::error::{Error, Result};
use rtk_secrets::policy::UseClause;
use rtk_types::{PrincipalId, Timestamp};
use std::sync::Arc;

/// A request as the fake destination sees it, with the test credential in place.
pub struct FakeRequest<'a> {
    /// The method.
    pub method: &'a ::http::Method,
    /// Path and query.
    pub path: &'a str,
    /// Headers, including the placed test credential.
    pub headers: &'a [(String, Vec<u8>)],
    /// The body.
    pub body: &'a [u8],
}

/// The fake's answer.
pub struct FakeResponse {
    /// Status code.
    pub status: u16,
    /// Body.
    pub body: Vec<u8>,
}

/// What the harness found for one operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReflectionReport {
    /// `secret.adapter.<id>`.
    pub adapter: &'static str,
    /// The operation.
    pub operation: &'static str,
    /// Projected fields whose value depends on the credential, or that carry it.
    pub broken: Vec<String>,
    /// Both replies fit the operation's schema, so there was something to compare.
    pub projected: bool,
}

impl ReflectionReport {
    /// The broken condition for the label, if the declaration was violated.
    pub fn condition(&self) -> Option<String> {
        (!self.broken.is_empty()).then(|| {
            format!(
                "broken condition: {}:{} reflects a function of the credential through {}; opacity fails for this adapter",
                self.adapter,
                self.operation,
                self.broken.join(", ")
            )
        })
    }
}

/// A compiled adapter by id, for harness runs.
pub fn compiled(id: &str) -> Option<Arc<dyn BoundAdapter>> {
    crate::adapter::registry::Registry::compiled()
        .get(id)
        .cloned()
}

/// Exercise one generated HTTP operation against a local fake with a synthetic marker.
/// Return only the adapter projection, never the request or the raw response.
pub fn project_http(
    adapter: &dyn BoundAdapter,
    input: &PlanInput<'_>,
    credential: &[u8],
    fake: impl FnOnce(&FakeRequest<'_>) -> FakeResponse,
) -> Result<Option<super::Projection>> {
    let Plan::Http(plan) = adapter.plan(input)? else {
        return Err(Error::failed("the reflection harness runs HTTP operations"));
    };
    let mut headers: Vec<(String, Vec<u8>)> = plan
        .headers
        .iter()
        .map(|(k, v)| (k.as_str().to_owned(), v.as_bytes().to_vec()))
        .collect();
    if let super::CredentialPlacement::Header { name, prefix } = adapter.manifest().placement {
        let mut value = prefix.as_bytes().to_vec();
        value.extend_from_slice(credential);
        headers.push((name.to_owned(), value));
    }
    let response = fake(&FakeRequest {
        method: &plan.method,
        path: &plan.path,
        headers: &headers,
        body: &plan.body,
    });
    match adapter.finish(
        input,
        StepResult::Http {
            status: response.status,
            body: &response.body,
        },
    ) {
        Ok(Finish::Output(p)) => Ok(Some(p)),
        Ok(_) | Err(_) => Ok(None),
    }
}

/// Run `operation` under each of two distinct credentials against `fake` and compare the
/// projections field by field.
pub fn check_reflection(
    adapter: &dyn BoundAdapter,
    operation: &str,
    params: &ParamMap,
    clause: &UseClause,
    credentials: [&[u8]; 2],
    mut fake: impl FnMut(&FakeRequest<'_>) -> FakeResponse,
) -> Result<ReflectionReport> {
    let manifest = adapter.manifest();
    let op = manifest.operation(operation)?;
    let mut projections = Vec::new();
    for credential in credentials {
        let input = PlanInput {
            model_reservation: None,
            operation: op,
            params,
            content: None,
            clause,
            domain: manifest.domain,
            caller: PrincipalId::from_bytes([0; 16]),
            now: Timestamp::from_millis(0),
            expires: Timestamp::from_millis(u64::MAX / 2),
            ext_key: None,
            fence: None,
        };
        let projection = project_http(adapter, &input, credential, &mut fake)?;
        projections.push((credential, projection));
    }
    let mut broken = Vec::new();
    for field in op.projection {
        // Volatile and twin-variant fields still reach twinless reads. Only fields
        // unconditionally removed by the generated projection can be excluded.
        if matches!(field.rule, FieldRuleSpec::SecretDerived) {
            continue;
        }
        let values: Vec<_> = projections
            .iter()
            .map(|(_, p)| {
                p.as_ref()
                    .and_then(|p| p.get(field.name))
                    .map(|v| v.canonical())
            })
            .collect();
        let differs = values[0] != values[1];
        let carries = projections.iter().any(|(credential, p)| {
            p.as_ref()
                .and_then(|p| p.get(field.name))
                .is_some_and(|v| crate::scrub::contains_encoded(&v.canonical(), credential))
        });
        if differs || carries {
            broken.push(field.name.to_owned());
        }
    }
    Ok(ReflectionReport {
        projected: projections.iter().all(|(_, p)| p.is_some()),
        adapter: manifest.id,
        operation: op.name,
        broken,
    })
}

/// One admitted value of each of `operation`'s parameters.
fn admitted(operation: &OperationManifest) -> ParamMap {
    use rtk_secrets::policy::Parameter;
    operation
        .params
        .iter()
        .map(|spec| {
            let value = match spec.ty {
                ParamType::Text { .. } => Parameter::Text("a1".into()),
                ParamType::Integer { min, .. } => Parameter::Integer(min),
                ParamType::Boolean => Parameter::Boolean(true),
                ParamType::Enum(values) => Parameter::Text(values[0].into()),
            };
            (spec.name.to_owned(), value)
        })
        .collect()
}

/// A documented reply to `operation`, in which only the field `reflecting` follows `turn`.
fn documented(operation: &OperationManifest, reflecting: Option<&str>, turn: bool) -> Vec<u8> {
    let fields = operation.projection.iter().map(|field| {
        let other = turn && reflecting == Some(field.name);
        let value = match field.ty {
            FieldType::Text { .. } => if other { "b" } else { "a" }.into(),
            FieldType::Integer { min, .. } => (min + i64::from(other)).into(),
            FieldType::Boolean => other.into(),
            FieldType::List { .. } => vec![if other { "b" } else { "a" }].into(),
            FieldType::Enum(values) => values[usize::from(other)].into(),
        };
        (field.name.to_owned(), value)
    });
    serde_json::Value::Object(fields.collect())
        .to_string()
        .into_bytes()
}

/// Send every operation of `adapter` as an admitted request to a fake whose reply first ignores
/// the credential and then follows it in one projected field after another. Return, for each
/// operation, the first field whose reflection went unnoticed or was reported without cause.
/// An operation that is no HTTP request of plain parameters is not in the answer: its own service
/// test covers it.
pub fn reflecting_fields(
    adapter: &dyn BoundAdapter,
    clause: &UseClause,
) -> Vec<(&'static str, Option<&'static str>)> {
    let manifest = adapter.manifest();
    let mut answer = Vec::new();
    for operation in manifest.operations {
        let params = admitted(operation);
        let mut clause = clause.clone();
        clause.form = rtk_secrets::policy::UseForm::Bound {
            adapter: manifest.id.to_owned(),
            operation: operation.name.to_owned(),
            domain: manifest.domain.to_owned(),
        };
        let report = |reflecting: Option<&str>| {
            let mut turn = false;
            check_reflection(
                adapter,
                operation.name,
                &params,
                &clause,
                [b"public-a", b"public-b"],
                |_| {
                    let body = documented(operation, reflecting, turn);
                    turn = true;
                    FakeResponse { status: 200, body }
                },
            )
        };
        let Ok(quiet) = report(None) else {
            continue;
        };
        if !quiet.projected {
            continue;
        }
        let missed = operation
            .projection
            .iter()
            .filter(|field| {
                !matches!(field.rule, FieldRuleSpec::SecretDerived)
                    && !matches!(field.ty, FieldType::Enum(values) if values.len() < 2)
            })
            .map(|field| field.name)
            .find(|field| {
                !quiet.broken.is_empty()
                    || !report(Some(field)).is_ok_and(|report| report.broken == [*field])
            });
        answer.push((operation.name, missed));
    }
    answer
}

/// Reflection declarations in this build, including feature-selected adapters (§21.2).
pub fn manifests() -> Vec<&'static super::AdapterManifest> {
    super::registry::Registry::compiled().manifests().collect()
}

/// Public two-symbol fixtures (§21.2). The harness receives only verdicts.
pub struct EchoObservation {
    pub channel: &'static str,
    pub detected: bool,
    pub replaced: bool,
    pub distinguishable: bool,
}

/// Run the real response scrubber against replies that a helping destination makes of two public
/// markers. The whole way through the sidecar is a service test of its own.
pub fn echo_observations() -> Vec<EchoObservation> {
    let markers = [b"public rehearsal color A", b"public rehearsal color B"];
    let scrubbers = markers.map(|marker| crate::scrub::Scrubber::new(marker));
    let examine = |channel, pair: [Vec<u8>; 2]| {
        let [(left, a), (right, b)] = [0, 1].map(|i| scrubbers[i].scrub(&pair[i], b"handle"));
        EchoObservation {
            channel,
            detected: a && b,
            replaced: left == b"handle" && right == b"handle",
            distinguishable: left != right,
        }
    };
    vec![
        examine("plain", markers.map(|m| m.to_vec())),
        examine(
            "base64",
            markers.map(|m| data_encoding::BASE64.encode(m).into_bytes()),
        ),
        examine(
            "hex",
            markers.map(|m| data_encoding::HEXLOWER.encode(m).into_bytes()),
        ),
        examine("constant response", [b"ok".to_vec(), b"ok".to_vec()]),
        examine(
            "pieces",
            markers.map(|m| m.chunks(5).collect::<Vec<_>>().join(&b'/')),
        ),
        examine(
            "reversed",
            markers.map(|m| m.iter().rev().copied().collect()),
        ),
        examine(
            "reader-selected encryption",
            markers.map(|m| m.iter().zip(1u8..).map(|(byte, key)| byte ^ key).collect()),
        ),
        examine(
            "comparison",
            markers.map(|m| {
                let yes = m.as_slice() > b"public rehearsal color A".as_slice();
                if yes { "yes" } else { "no" }.into()
            }),
        ),
        examine(
            "transformed process output",
            markers.map(|m| rtk_crypto::sha256(m).to_vec()),
        ),
    ]
}
