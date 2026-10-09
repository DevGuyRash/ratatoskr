use super::*;
pub async fn dispatch(
    operation: OperationId,
    _request: Request,
    _context: Arc<DispatchContext>,
) -> Result<Value> {
    unavailable(operation, "governance and ceremony assembly")
}
