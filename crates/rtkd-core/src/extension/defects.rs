//! Defect reports from extensions, and the error-watcher template (PRD §11.8, §16).
//!
//! A module that names [`DESTINATION`] among its output destinations hands its output to this
//! endpoint, which sends each item as a `defect-report` to the owner role of the space the module
//! runs in, under the endpoint's own authority. The module chooses what recurs; it cannot choose
//! another space, another audience or a stronger wake than an escalation to that role.
use crate::{Error, Result};
use rtk_proto::DefectReport;
use rtk_sdk::{Endpoint, ObservedError};
use rtk_types::{
    E3Stance, EffectClass, ExtensionKind, HasOutcome, OpClass, RequestId, SpaceId, ThreadId,
};
use rtk_wasm::{Capability, InvocationResult, Manifest, OperationDescriptor, Side, StateSchema};

/// The output destination this endpoint turns into defect reports.
pub(crate) const DESTINATION: &str = "defect-report";
/// The namespace of the error-watcher template.
pub const ERROR_WATCHER: &str = "ratatoskr.error-watcher";
/// Assembled from `extensions/error-watcher.wat`; the `error_watcher` test of `rtk-wasm` checks that it
/// still is.
pub const ERROR_WATCHER_MODULE: &[u8] = include_bytes!("../../extensions/error-watcher.wasm");

/// The error watcher's manifest: it reads one error, keeps its counts and writes to
/// [`DESTINATION`], and can reach nothing else.
pub fn error_watcher() -> Result<Manifest> {
    let name = |name: &str| {
        name.parse()
            .map_err(|_| Error::malformed("error-watcher name"))
    };
    Ok(Manifest {
        namespace: ERROR_WATCHER.into(),
        side: Side::Endpoint,
        capabilities: [Capability::Plaintext, Capability::Output, Capability::State].into(),
        kinds: Default::default(),
        operations: vec![OperationDescriptor {
            name: name(rtk_sdk::WATCH_OPERATION)?,
            export: "run".into(),
            arguments_schema: serde_json::json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["target", "steps", "observed", "expected", "severity"],
                "properties": {
                    "target": {"type": "string"},
                    "steps": {"type": "array", "items": {"type": "string"}},
                    "observed": {"type": "string"},
                    "expected": {"type": "string"},
                    "severity": {"enum": ["low", "medium", "high", "critical"]},
                },
            })
            .to_string(),
            required_rights: ["defect:watch".to_owned()].into(),
            op_class: OpClass::Act,
            effect_class: Some(EffectClass::E1),
            e3_stance: E3Stance::AtMostOnce,
            duplicate_tolerant: false,
            external_retention: None,
            outcome_lookup: None,
            approval_required: false,
            human_ceremony: false,
            completion: Default::default(),
        }],
        state: Some(StateSchema {
            name: name(&format!("{ERROR_WATCHER}.counts-v1"))?,
            max_bytes: 4096,
        }),
        reentrant: false,
        output_destinations: [DESTINATION.to_owned()].into(),
        log_destinations: Default::default(),
    })
}

/// Send every defect report `result` carries. Each is queued once for its place in `request`'s
/// output, so an invocation that is repeated after a crash reports nothing twice.
pub(super) async fn dispatch(
    endpoint: &Endpoint,
    origin: &rtk_proto::ExtensionOrigin,
    space: SpaceId,
    thread: ThreadId,
    request: RequestId,
    result: &InvocationResult,
) -> Result<Vec<rtk_sdk::OutboxId>> {
    let mut sent = Vec::new();
    for (index, output) in result.output.iter().enumerate() {
        // One with a kind goes out as a message of that kind.
        if output.kind.is_some() {
            continue;
        }
        let (report, occurrences) = decode(origin.operation.namespace(), &output.bytes)?;
        let intent = rtk_proto::tagged_digest(
            "ratatoskr.extension.defect-report/1",
            &(request, index as u64),
        )
        .map_err(refused)?;
        let mut key = [0; 16];
        key.copy_from_slice(&intent[..16]);
        sent.push(
            endpoint
                .report_defect_by(
                    space,
                    Some(thread),
                    report,
                    occurrences > 1,
                    Some(origin.clone()),
                    RequestId::from_bytes(key),
                    intent,
                )
                .await
                .map_err(refused)?,
        );
    }
    Ok(sent)
}

fn refused(error: impl HasOutcome) -> Error {
    Error::refused(error.outcome(), "extension defect report")
}

/// One output item: the fingerprint and the occurrence count, little-endian, then the observed
/// error in its canonical encoding.
fn decode(namespace: &str, bytes: &[u8]) -> Result<(DefectReport, u64)> {
    let malformed = || Error::malformed("extension defect report");
    let (head, body) = bytes.split_at_checked(16).ok_or_else(malformed)?;
    let word = |part: &[u8]| part.try_into().map(u64::from_le_bytes);
    let fingerprint = word(&head[..8]).map_err(|_| malformed())?;
    let occurrences = word(&head[8..]).map_err(|_| malformed())?;
    let seen: ObservedError = rtk_codec::from_slice(body).map_err(|_| malformed())?;
    let observed = if occurrences > 1 {
        format!("{} (seen {occurrences} times)", seen.observed)
    } else {
        seen.observed
    };
    let report = DefectReport {
        target: seen.target,
        steps: seen.steps,
        observed,
        expected: seen.expected,
        severity: seen.severity,
        // The owner sees which extension vouches for the fingerprint (§16.2c).
        fingerprint: format!("{namespace}:{fingerprint:016x}"),
    };
    Ok((report, occurrences))
}
