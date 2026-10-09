use super::*;

/// Dispatch the call family.
///
/// The call machine is deliberately present in `rtk-calls`, but its production `BuildGate`
/// remains closed until the independent §22.4 media review record exists. The daemon therefore
/// answers every call operation with the lower crate's exact typed refusal and never fabricates a
/// call announcement or media state.
pub async fn dispatch(
    operation: OperationId,
    request: Request,
    _context: Arc<DispatchContext>,
) -> Result<Value> {
    if request.operation() != operation {
        return Err(Error::malformed("call operation mismatch"));
    }

    match request {
        Request::CallStart(_)
        | Request::CallJoin(_)
        | Request::CallLeave(_)
        | Request::CallEnd(_)
        | Request::CallMute(_)
        | Request::CallRecord(_)
        | Request::CallSetSpeakingMode(_) => {
            if !matches!(
                operation,
                OperationId::CallStart
                    | OperationId::CallJoin
                    | OperationId::CallLeave
                    | OperationId::CallEnd
                    | OperationId::CallMute
                    | OperationId::CallRecord
                    | OperationId::CallSetSpeakingMode
            ) {
                return Err(Error::malformed("call operation mismatch"));
            }
            crate::api::reported(
                operation,
                Outcome::CapabilityAbsent,
                None,
                Some("unproven in this build"),
            )
        }
        _ => Err(Error::malformed("call operation mismatch")),
    }
}
