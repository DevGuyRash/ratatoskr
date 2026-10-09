use super::*;

fn diagnostics_capability_absent(operation: OperationId, reason: &'static str) -> Result<Value> {
    crate::api::reported(operation, Outcome::CapabilityAbsent, None, Some(reason))
}

pub async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    match (operation, request) {
        (OperationId::Pair, Request::Pair(_)) => crate::api::reported(
            operation,
            Outcome::CapabilityAbsent,
            None,
            Some("no-vetting-record:cpace"),
        ),
        (OperationId::Evidence, Request::Evidence(_)) => {
            let configuration = context.config.get()?.toml;
            let mut identity = b"rtkd.evidence-manifest/1".to_vec();
            identity.extend_from_slice(env!("CARGO_PKG_VERSION").as_bytes());
            identity.extend_from_slice(configuration.as_bytes());
            let manifest =
                rtk_labels::EvidenceManifest::new(rtk_crypto::sha256(&identity), configuration);
            crate::api::completed(operation, rtk_api::dto::EvidenceResult { manifest })
        }
        (OperationId::Explain, Request::Explain(_))
        | (OperationId::Preflight, Request::Preflight(_)) => {
            diagnostics_capability_absent(operation, "diagnostic executor assembly")
        }
        (OperationId::Rehearse, Request::Rehearse(_)) => {
            diagnostics_capability_absent(operation, "rehearsal harness is not linked into rtkd")
        }
        (OperationId::StateRead, Request::StateRead(_))
        | (OperationId::StateWrite, Request::StateWrite(_))
        | (OperationId::StateHistory, Request::StateHistory(_))
        | (OperationId::StateWatch, Request::StateWatch(_)) => {
            diagnostics_capability_absent(operation, "register projection assembly")
        }
        _ => unavailable(operation, "diagnostic operation mismatch"),
    }
}
