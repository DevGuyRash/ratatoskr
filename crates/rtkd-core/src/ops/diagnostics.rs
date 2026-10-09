use super::*;
pub async fn dispatch(
    operation: OperationId,
    _request: Request,
    _context: Arc<DispatchContext>,
) -> Result<Value> {
    if operation == OperationId::Pair {
        return crate::api::reported(
            operation,
            Outcome::CapabilityAbsent,
            None,
            Some("no-vetting-record:cpace"),
        );
    }
    unavailable(operation, "diagnostic executor assembly")
}
