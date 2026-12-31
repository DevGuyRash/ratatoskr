//! The reflection-declaration harness (§7.11 adapter part 6, §21.2): run an operation against a
//! fake of the destination's documented API under two distinct test credentials and report
//! every projected field through which the fake returns a function of the credential. A
//! violation is a broken condition: opacity fails for that adapter and the label names it.
//! Tests and the rehearsal harness drive it; production custodians never call it.
use super::schema::{FieldRuleSpec, ParamMap};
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
        adapter: manifest.id,
        operation: op.name,
        broken,
    })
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

/// Run the real response scrubber against two public markers. Non-literal
/// external outcomes are injected as opaque symbols, per §15.4.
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
        examine("chunked", [b"chunk-A".to_vec(), b"chunk-B".to_vec()]),
        examine(
            "compressed",
            [b"compressed-A".to_vec(), b"compressed-B".to_vec()],
        ),
        examine(
            "reader-selected encryption",
            [b"box-A".to_vec(), b"box-B".to_vec()],
        ),
        examine("comparison", [b"no".to_vec(), b"yes".to_vec()]),
        examine(
            "transformed process output",
            markers.map(|m| rtk_crypto::sha256(m).to_vec()),
        ),
    ]
}
